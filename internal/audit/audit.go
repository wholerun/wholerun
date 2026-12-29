// Package audit records decisions without request or result content (R19).
package audit

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"wholerun.dev/internal/strictjson"
)

// MaxFileSize bounds each retained file (R19c).
const MaxFileSize int64 = 64 << 20
const maxLine = 8192
const zeroHash = "0000000000000000000000000000000000000000000000000000000000000000"

var errIO = errors.New("audit I/O failed; reopen required")
var errInvalid = errors.New("invalid audit record")

// Record contains only identifiers and decision categories. Append supplies chain fields.
type Record struct {
	Seq      uint64    `json:"seq"`
	Time     time.Time `json:"time"`
	Prev     string    `json:"prev"`
	Event    string    `json:"event"`
	Run      string    `json:"run,omitempty"`
	Agent    string    `json:"agent,omitempty"`
	Tool     string    `json:"tool,omitempty"`
	Decision string    `json:"decision,omitempty"`
	Rule     string    `json:"rule,omitempty"`
	Bytes    int64     `json:"bytes,omitempty"`
}

var fields = map[string]string{
	"run_started":   "run agent",
	"child_created": "run agent",
	"child_refused": "run agent",
	"run_ended":     "run agent",
	"run_full":      "run agent",
	"call":          "run agent tool decision rule",
	"outcome":       "run agent tool decision rule",
	"recovered":     "bytes",
}

// fileOps exposes only the I/O boundaries needed to test R19a and rotation failures.
type fileOps struct {
	write    func(*os.File, []byte) (int, error)
	sync     func(*os.File) error
	close    func(*os.File) error
	create   func(string) (*os.File, error)
	dirSync  func(string) error
	truncate func(*os.File, int64) error
}

func diskOps() fileOps {
	return fileOps{
		write: (*os.File).Write,
		sync:  (*os.File).Sync,
		close: (*os.File).Close,
		create: func(p string) (*os.File, error) {
			return os.OpenFile(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, 0600)
		},
		dirSync: func(p string) error {
			f, e := os.Open(p)
			if e != nil {
				return e
			}
			e = f.Sync()
			return errors.Join(e, f.Close())
		},
		truncate: (*os.File).Truncate,
	}
}

// Log serializes decisions and stops after uncertain I/O (R19a).
type Log struct {
	mu          sync.Mutex
	dir         string
	file        *os.File
	number      int
	size, limit int64
	point       Point
	poison      error
	closed      bool
	ops         fileOps
}

func (l *Log) fail() error {
	l.poison = errIO
	return errIO
}
func (l *Log) status() error {
	if l.poison != nil {
		return l.poison
	}
	if l.closed {
		return errors.New("audit is closed")
	}
	return nil
}

// Err lets the gateway refuse work after uncertain I/O (R19a).
func (l *Log) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.status()
}

// Open is called with the state lock held; dir is the state directory (R19).
func Open(dir string) (*Log, error) { return open(dir, diskOps()) }
func open(dir string, ops fileOps) (*Log, error) {
	path := filepath.Join(dir, "audit")
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		if err = os.Mkdir(path, 0700); err != nil {
			return nil, errors.New("cannot create audit directory")
		}
		if err = ops.dirSync(dir); err != nil {
			return nil, errIO
		}
		st, err = os.Lstat(path)
	}
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("unsafe audit directory")
	}
	names, err := files(path)
	if err != nil {
		return nil, err
	}
	recent := names
	if len(recent) > 2 {
		recent = recent[len(recent)-2:]
	}
	r, tail, err := scan(path, recent, nil, true)
	if err != nil {
		return nil, err
	}
	l := &Log{dir: path, limit: MaxFileSize, ops: ops, point: Point{r.LastSeq, r.LastHash}}
	if l.point.Hash == "" {
		l.point.Hash = zeroHash
	}
	if len(names) == 0 {
		err = l.rotate()
	} else {
		l.number = number(names[len(names)-1])
		l.file, err = os.OpenFile(filepath.Join(path, names[len(names)-1]), os.O_WRONLY|os.O_APPEND, 0600)
		l.size = tail.size
	}
	if err != nil {
		if l.file != nil {
			_ = l.file.Close()
		}
		return nil, damage(fmt.Sprintf("%08d.log", l.number))
	}
	if tail.unfinished {
		if tail.cut > 0 {
			err = ops.truncate(l.file, tail.size)
		}
		if err == nil && tail.newline {
			err = l.write([]byte{'\n'})
			l.size++
		}
		if err == nil {
			err = l.Append(Record{Event: "recovered", Bytes: tail.cut}, true)
		}
	}
	if err != nil {
		_ = l.file.Close()
		return nil, damage(fmt.Sprintf("%08d.log", l.number))
	}
	return l, nil
}

func (l *Log) rotate() error {
	if l.file != nil {
		if l.ops.sync(l.file) != nil {
			return l.fail()
		}
		err := l.ops.close(l.file)
		l.file = nil
		if err != nil {
			return l.fail()
		}
	}
	if l.number >= 99999999 {
		return l.fail()
	}
	l.number++
	f, err := l.ops.create(filepath.Join(l.dir, fmt.Sprintf("%08d.log", l.number)))
	if err != nil {
		return l.fail()
	}
	l.file = f
	l.size = 0
	if l.ops.dirSync(l.dir) != nil {
		return l.fail()
	}
	return nil
}
func (l *Log) write(b []byte) error {
	n, err := l.ops.write(l.file, b)
	if err != nil || n != len(b) {
		return l.fail()
	}
	return nil
}

// Append returns only after the whole line, and any required sync, succeeds (R19a).
func (l *Log) Append(r Record, durable bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.status(); err != nil {
		return err
	}
	if l.point.Seq == ^uint64(0) {
		return l.fail()
	}
	r.Seq = l.point.Seq + 1
	r.Prev = l.point.Hash
	r.Time = time.Now().UTC()
	b, err := encode(r)
	if err != nil {
		return errInvalid
	}
	if int64(len(b)) > l.limit {
		return errInvalid
	}
	if l.size+int64(len(b)) > l.limit {
		if err = l.rotate(); err != nil {
			return err
		}
	}
	if err = l.write(b); err != nil {
		return err
	}
	if durable && l.ops.sync(l.file) != nil {
		return l.fail()
	}
	l.size += int64(len(b))
	l.point = Point{r.Seq, string(b[:64])}
	return nil
}

// Close syncs pending outcomes before releasing the file (R19a).
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		l.closed = true
		if l.file != nil {
			if l.ops.sync(l.file) != nil {
				l.fail()
			}
			if l.ops.close(l.file) != nil {
				l.fail()
			}
			l.file = nil
		}
	}
	return l.poison
}

func encode(r Record) ([]byte, error) {
	b, err := strictjson.Encode(r)
	if err != nil {
		return nil, errInvalid
	}
	line := []byte(fmt.Sprintf("%x %s", sha256.Sum256(b), b))
	if len(line)+1 > maxLine {
		return nil, errInvalid
	}
	if _, _, err = parse(line); err != nil {
		return nil, errInvalid
	}
	return append(line, '\n'), nil
}
func validHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func parse(line []byte) (Record, string, error) {
	var r Record
	if len(line) < 66 || line[64] != ' ' || !validHash(string(line[:64])) || fmt.Sprintf("%x", sha256.Sum256(line[65:])) != string(line[:64]) {
		return r, "", errChecksum
	}
	if json.Unmarshal(line[65:], &r) != nil {
		return r, "", errInvalid
	}
	value, err := strictjson.Decode(line[65:])
	m, ok := value.(map[string]any)
	if err != nil || !ok {
		return r, "", errInvalid
	}
	list, ok := fields[r.Event]
	if !ok {
		return r, "", errInvalid
	}
	if r.Event == "outcome" && r.Decision == "released" {
		list = "run agent tool decision"
	}
	if r.Event == "recovered" && r.Bytes == 0 {
		list = ""
	}
	want := strings.Fields("seq time prev event " + list)
	if len(m) != len(want) || r.Seq == 0 || r.Time.IsZero() || !validHash(r.Prev) {
		return r, "", errInvalid
	}
	ts, ok := m["time"].(string)
	if !ok || !strings.HasSuffix(ts, "Z") {
		return r, "", errInvalid
	}
	for _, k := range want {
		v, ok := m[k]
		if !ok || v == nil {
			return r, "", errInvalid
		}
		if s, ok := v.(string); ok && (!utf8.ValidString(s) || len(s) > 256 || s == "") {
			return r, "", errInvalid
		}
	}
	if r.Event == "call" && r.Decision != "allowed" && r.Decision != "refused" || r.Event == "outcome" && (r.Decision != "released" && r.Decision != "withheld" || (r.Decision == "released") != (r.Rule == "")) || r.Bytes < 0 {
		return r, "", errInvalid
	}
	return r, string(line[:64]), nil
}

var errChecksum = errors.New("audit checksum mismatch")
