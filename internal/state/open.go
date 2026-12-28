package state

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// recoveryPlan records repairs without changing any file until all files validate (R16).
type recoveryPlan struct {
	name    string
	r       *run
	cut     int64
	newline bool
	remove  bool
}

// Open locks and validates the entire directory before making any repairs (R16).
func Open(dir string, lifetime time.Duration) (*Store, error) {
	if !supported {
		return nil, errors.New("platform is unsupported")
	}
	if lifetime <= 0 {
		return nil, ErrInvalid
	}
	if err := prepareDirectory(dir); err != nil {
		return nil, err
	}
	lock, err := takeDirectoryLock(dir)
	if err != nil {
		return nil, err
	}
	s := &Store{
		dir:      dir,
		lifetime: lifetime,
		roots:    make(map[string]*run),
		tokens:   make(map[string]*run),
		lock:     lock,
		clock:    time.Now,
	}
	s.ops = fileOps{
		write: func(f *os.File, b []byte) (int, error) {
			return f.Write(b)
		},
		sync: func(f *os.File) error {
			return f.Sync()
		},
		remove: os.Remove,
		dirSync: func() error {
			return syncDirectory(dir)
		},
	}
	success := false
	defer func() {
		if !success {
			_ = s.Close()
		}
	}()
	plans, err := s.readRecoveryPlans()
	if err != nil {
		return nil, err
	}
	if err = s.applyRepairs(plans); err != nil {
		return nil, err
	}
	success = true
	return s, nil
}

func directoryError(dir, reason string) error {
	return fmt.Errorf("state directory %q: %s; must be a real directory that only its owner can access (chmod 700)", dir, reason)
}

func prepareDirectory(dir string) error {
	st, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		if mkdirErr := os.Mkdir(dir, 0700); mkdirErr != nil {
			if os.IsNotExist(mkdirErr) {
				return directoryError(dir, "parent directory does not exist; create the parent directory first")
			}
			return directoryError(dir, "cannot create directory")
		}
		// Persist creation before a run can depend on the new directory (R14b).
		if syncErr := syncDirectory(filepath.Dir(dir)); syncErr != nil {
			return directoryError(dir, "cannot sync parent directory")
		}
		st, err = os.Lstat(dir)
	}
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return directoryError(dir, "cannot use directory")
	}
	return nil
}

func takeDirectoryLock(dir string) (*os.File, error) {
	path := filepath.Join(dir, "lock")
	lock, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if os.IsExist(err) {
		if checkErr := checkFile(path); checkErr != nil {
			return nil, errors.New("unsafe lock file")
		}
		lock, err = os.OpenFile(path, os.O_RDWR, 0600)
	}
	if err != nil {
		return nil, errors.New("cannot open state lock")
	}
	if err = lockDirectory(lock); err != nil {
		_ = lock.Close()
		return nil, errors.New("state directory is locked")
	}
	return lock, nil
}

// readRecoveryPlans validates every file and cross-file identity before any repairs (R16).
func (s *Store) readRecoveryPlans() ([]recoveryPlan, error) {
	files, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, directoryError(s.dir, "cannot read directory")
	}
	plans := []recoveryPlan{}
	hashes := map[string]bool{}
	ids := map[string]bool{}
	now := s.clock().Round(0)
	live := 0
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".run") {
			continue
		}
		path := filepath.Join(s.dir, f.Name())
		damaged := fmt.Errorf("damaged state file %q", f.Name())
		if checkErr := checkFile(path); checkErr != nil {
			return nil, damaged
		}
		st, statErr := os.Stat(path)
		if statErr != nil || st.Size() > MaxFileSize {
			return nil, damaged
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil, damaged
		}
		p, replayErr := readRun(f.Name(), data)
		if replayErr != nil {
			return nil, damaged
		}
		for h := range p.r.hashes {
			if hashes[h] {
				return nil, damaged
			}
			hashes[h] = true
		}
		for id := range p.r.nodes {
			if ids[id] {
				return nil, damaged
			}
			ids[id] = true
		}
		if p.r.root != nil && !now.Before(p.r.root.info.Expires) {
			p.remove = true
		}
		if !p.remove {
			live++
			if live > MaxRoots {
				return nil, damaged
			}
		}
		plans = append(plans, p)
	}
	return plans, nil
}

func (s *Store) applyRepairs(plans []recoveryPlan) error {
	for _, p := range plans {
		path := filepath.Join(s.dir, p.name)
		if p.remove {
			if removeErr := s.ops.remove(path); removeErr != nil {
				return errors.New("state recovery remove failed")
			}
			if syncErr := s.ops.dirSync(); syncErr != nil {
				return errors.New("state recovery remove failed")
			}
			continue
		}
		f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND, 0600)
		if err != nil {
			return errors.New("cannot open run file")
		}
		p.r.file = f
		s.roots[p.r.root.info.ID] = p.r
		if repairErr := s.repairTail(f, p); repairErr != nil {
			return repairErr
		}
		for _, n := range p.r.nodes {
			s.tokens[n.hash] = p.r
		}
	}
	return nil
}

func (s *Store) repairTail(f *os.File, p recoveryPlan) error {
	if p.cut < 0 {
		return nil
	}
	err := f.Truncate(p.cut)
	if err == nil && p.newline {
		var n int
		n, err = s.ops.write(f, []byte{'\n'})
		if err == nil && n != 1 {
			err = io.ErrShortWrite
		}
	}
	if err == nil {
		err = s.ops.sync(f)
	}
	if err != nil {
		return errors.New("state recovery sync failed")
	}
	return nil
}

func readRun(name string, data []byte) (recoveryPlan, error) {
	p := recoveryPlan{name: name, r: newRun(), cut: -1}
	if len(data) > MaxFileSize {
		return p, errDamage
	}
	offset := 0
	for offset < len(data) {
		rest := data[offset:]
		end := bytes.IndexByte(rest, '\n')
		complete := end >= 0
		if !complete {
			end = len(rest)
		}
		line := rest[:end]
		e, err := parseEntry(line)
		// Missing newline: keep a complete last entry, which may already be acknowledged.
		// Torn newline: keep it if dropping one trailing byte restores the entry.
		tornNewline := false
		if !complete && errors.Is(err, errChecksum) && len(line) > 0 {
			e, err = parseEntry(line[:len(line)-1])
			tornNewline = !errors.Is(err, errChecksum)
		}
		if errors.Is(err, errChecksum) && !complete {
			// Unfinished entry: drop the tail because no call depended on it (R16).
			p.cut = int64(offset)
			break
		}
		if err != nil {
			return p, errDamage
		}
		// A valid checksum means the entry was written whole, so from here on
		// anything wrong is damage, even in an unterminated last entry.
		bound := MaxFileSize - EndHeadroom
		if e.Type == "end" {
			bound = MaxFileSize
		}
		length := end + 1
		if tornNewline {
			length--
		}
		if offset+length > bound || p.r.apply(e) != nil || p.r.root.info.ID+".run" != name {
			return p, errDamage
		}
		if !complete {
			p.cut = int64(offset + end)
			if tornNewline {
				p.cut--
			}
			p.newline = true
			offset += end
			break
		}
		offset += end + 1
	}
	p.r.size = int64(offset)
	if p.cut >= 0 {
		p.r.size = p.cut
		if p.newline {
			p.r.size++
		}
	}
	p.remove = p.r.root == nil
	return p, nil
}

func checkFile(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return errors.New("unsafe state file")
	}
	return nil
}

func syncDirectory(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = f.Sync()
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}
