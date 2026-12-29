package audit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func newLog(t *testing.T) *Log {
	t.Helper()
	l, e := Open(t.TempDir())
	must(t, e)
	t.Cleanup(func() { _ = l.Close() })
	return l
}
func event() Record { return Record{Event: "run_started", Run: "run1", Agent: "agent1"} }
func read(t *testing.T, p string) []byte {
	t.Helper()
	b, e := os.ReadFile(p)
	must(t, e)
	return b
}

func TestOrderAndFailures(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"ok", "write", "short", "sync", "rotate-sync", "close", "create", "directory", "close-sync", "close-close"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			l := newLog(t)
			real := l.ops
			var order []string
			fail := errors.New("private content")
			l.ops.write = func(f *os.File, b []byte) (int, error) {
				order = append(order, "write")
				if stage == "write" {
					return 0, fail
				}
				if stage == "short" {
					return len(b) - 1, nil
				}
				return real.write(f, b)
			}
			l.ops.sync = func(f *os.File) error {
				order = append(order, "sync")
				if stage == "sync" || stage == "rotate-sync" || stage == "close-sync" {
					return fail
				}
				return real.sync(f)
			}
			l.ops.close = func(f *os.File) error {
				order = append(order, "close")
				e := real.close(f)
				if stage == "close" || stage == "close-close" {
					return fail
				}
				return e
			}
			l.ops.create = func(p string) (*os.File, error) {
				order = append(order, "create")
				if stage == "create" {
					return nil, fail
				}
				return real.create(p)
			}
			l.ops.dirSync = func(p string) error {
				order = append(order, "directory")
				if stage == "directory" {
					return fail
				}
				return real.dirSync(p)
			}
			if stage == "rotate-sync" || stage == "close" || stage == "create" || stage == "directory" {
				l.size = l.limit
			}
			var err error
			if strings.HasPrefix(stage, "close-") {
				err = l.Close()
			} else {
				err = l.Append(event(), true)
			}
			order = append(order, "return")
			if stage == "ok" {
				must(t, err)
				if strings.Join(order, ",") != "write,sync,return" {
					t.Fatal(order)
				}
				return
			}
			if !errors.Is(err, errIO) || !errors.Is(l.Err(), errIO) || !errors.Is(l.Append(event(), false), errIO) || !errors.Is(l.Close(), errIO) {
				t.Fatal("failure did not poison log")
			}
			if strings.Contains(err.Error(), "private") {
				t.Fatal("error exposed content")
			}
		})
	}
}

func TestParallelRotationAndVerify(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	l.limit = 1100
	start := make(chan struct{})
	done := make(chan struct{})
	doneWriting := make(chan struct{})
	errs := make(chan error, 1)
	go func() {
		<-start
		defer close(done)
		for {
			select {
			case <-doneWriting:
				return
			default:
			}
			_, e := Verify(filepath.Dir(l.dir), nil)
			if e != nil {
				errs <- e
				return
			}
		}
	}()
	close(start)
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			for range 30 {
				if e := l.Append(event(), false); e != nil {
					t.Error(e)
					return
				}
			}
		})
	}
	wg.Wait()
	close(doneWriting)
	<-done
	select {
	case e := <-errs:
		t.Fatal(e)
	default:
	}
	must(t, l.Close())
	r, e := Verify(filepath.Dir(l.dir), nil)
	must(t, e)
	if r.Records != 180 || r.FirstSeq != 1 || r.LastSeq != 180 || r.Files < 2 {
		t.Fatal(r)
	}
}

func fixture(t *testing.T) ([]byte, []byte) {
	t.Helper()
	var lines [][]byte
	prev := zeroHash
	for i := 1; i <= 4; i++ {
		r := event()
		r.Seq = uint64(i)
		r.Prev = prev
		r.Time = time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC)
		b, e := encode(r)
		must(t, e)
		lines = append(lines, b)
		prev = string(b[:64])
	}
	return bytes.Join(lines[:2], nil), bytes.Join(lines[2:], nil)
}
func put(t *testing.T, dir string, a, b []byte) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Join(dir, "audit"), 0700))
	must(t, os.WriteFile(filepath.Join(dir, "audit", "00000001.log"), a, 0600))
	must(t, os.WriteFile(filepath.Join(dir, "audit", "00000002.log"), b, 0600))
}
func TestEveryCutAndFlip(t *testing.T) {
	t.Parallel()
	a, b := fixture(t)
	for _, operation := range []string{"cut", "flip"} {
		for file := range 2 {
			t.Run(fmt.Sprintf("%s/%d", operation, file), func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				original := [][]byte{a, b}
				data := original[file]
				for at := 0; at < len(data); at++ {
					changed := append([]byte(nil), data...)
					if operation == "cut" {
						changed = changed[:at]
					} else {
						changed[at] ^= 1
					}
					pair := [][]byte{a, b}
					pair[file] = changed
					put(t, dir, pair[0], pair[1])
					unfinished := len(changed) > 0 && changed[len(changed)-1] != '\n'
					verifyOK := file == 1 && operation == "cut" || file == 1 && operation == "flip" && at == len(data)-1
					_, err := Verify(dir, nil)
					if (err == nil) != verifyOK {
						t.Fatalf("%d verify: %v", at, err)
					}
					// Open recovers only a torn newest tail, or an intact prefix at its end.
					openOK := verifyOK
					l, err := Open(dir)
					if (err == nil) != openOK {
						t.Fatalf("%d open: %v (unfinished %v)", at, err, unfinished)
					}
					if err == nil {
						must(t, l.Close())
						_, e := Verify(dir, nil)
						must(t, e)
					} else {
						for n := range 2 {
							if !bytes.Equal(read(t, filepath.Join(dir, "audit", fmt.Sprintf("%08d.log", n+1))), pair[n]) {
								t.Fatal("damaged log changed")
							}
						}
					}
				}
			})
		}
	}
}

func TestEditsAndCheckpoints(t *testing.T) {
	t.Parallel()
	a, b := fixture(t)
	lines := bytes.SplitAfter(b, []byte{'\n'})
	point := Point{4, string(lines[1][:64])}
	for _, kind := range []string{"remove", "remove-middle", "repeat", "swap", "cut-end", "forge-one", "rebuild", "archive", "gap"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			modified := b
			switch kind {
			case "remove", "cut-end":
				modified = lines[0]
			case "remove-middle":
				modified = lines[1]
			case "repeat":
				modified = append(append([]byte{}, lines[0]...), b...)
			case "swap":
				modified = append(append([]byte{}, lines[1]...), lines[0]...)
			case "forge-one":
				// Its own hash is right, so only the next record's prev can show it.
				rec, _, e := parse(lines[0][:len(lines[0])-1])
				must(t, e)
				rec.Run = "other-run"
				x, e := encode(rec)
				must(t, e)
				modified = append(x, lines[1]...)
			case "rebuild":
				rec, _, e := parse(lines[0][:len(lines[0])-1])
				must(t, e)
				rec.Run = "other-run"
				x, e := encode(rec)
				must(t, e)
				rec, _, e = parse(lines[1][:len(lines[1])-1])
				must(t, e)
				rec.Prev = string(x[:64])
				y, e := encode(rec)
				must(t, e)
				modified = append(x, y...)
			}
			put(t, dir, a, modified)
			if kind == "archive" {
				must(t, os.Remove(filepath.Join(dir, "audit", "00000001.log")))
			}
			if kind == "gap" {
				must(t, os.Rename(filepath.Join(dir, "audit", "00000002.log"), filepath.Join(dir, "audit", "00000003.log")))
			}
			_, err := Verify(dir, nil)
			good := kind == "cut-end" || kind == "remove" || kind == "rebuild" || kind == "archive"
			if (err == nil) != good {
				t.Fatal(kind, err)
			}
			_, err = Verify(dir, &point)
			if kind == "archive" {
				must(t, err)
				_, err = Verify(dir, &Point{1, string(a[:64])})
				if err == nil || !strings.Contains(err.Error(), "cannot be checked") {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("checkpoint failed to detect edit")
			}
			l, err := Open(dir)
			if (err == nil) != good {
				t.Fatal(kind, err)
			}
			if l != nil {
				must(t, l.Close())
			}
		})
	}
}

func TestStrictRecords(t *testing.T) {
	t.Parallel()
	r := event()
	r.Seq = 1
	r.Prev = zeroHash
	r.Time = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	line, e := encode(r)
	must(t, e)
	for _, json := range []string{
		strings.Replace(string(line[65:len(line)-1]), `"run":"run1"`, `"run":""`, 1),
		strings.Replace(string(line[65:len(line)-1]), `"run":"run1",`, "", 1),
		strings.Replace(string(line[65:len(line)-1]), `"run":"run1"`, `"Run":"run1"`, 1),
		strings.Replace(string(line[65:len(line)-1]), `"run":"run1"`, `"run":null`, 1),
		strings.Replace(string(line[65:len(line)-1]), `"run":"run1"`, `"run":"run1","run":"run2"`, 1),
		strings.Replace(string(line[65:len(line)-1]), `"event":"run_started"`, `"event":"unknown"`, 1),
	} {
		_, _, err := parse(checksummed([]byte(json)))
		if err == nil {
			t.Fatal("accepted invalid fields")
		}
	}
	for name, list := range fields {
		rec := r
		rec.Event = name
		rec.Run = ""
		rec.Agent = ""
		rec.Tool = ""
		rec.Decision = ""
		rec.Rule = ""
		for _, key := range strings.Fields(list) {
			switch key {
			case "run":
				rec.Run = "r"
			case "agent":
				rec.Agent = "a"
			case "tool":
				rec.Tool = "t"
			case "decision":
				rec.Decision = "allowed"
			case "rule":
				rec.Rule = "category"
			}
		}
		if name == "outcome" {
			rec.Decision = "released"
			rec.Rule = ""
		}
		_, err := encode(rec)
		must(t, err)
	}
}

func TestPermissionsAndLinks(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"directory-mode", "directory-link", "file-mode", "file-link", "file-directory"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			l := newLog(t)
			dir := filepath.Dir(l.dir)
			must(t, l.Close())
			path := filepath.Join(l.dir, "00000001.log")
			switch kind {
			case "directory-mode":
				must(t, os.Chmod(l.dir, 0755))
				t.Cleanup(func() { _ = os.Chmod(l.dir, 0700) })
			case "directory-link":
				must(t, os.Rename(l.dir, l.dir+"-real"))
				must(t, os.Symlink(l.dir+"-real", l.dir))
			case "file-mode":
				must(t, os.Chmod(path, 0644))
			case "file-link":
				must(t, os.Rename(path, filepath.Join(dir, "target")))
				must(t, os.Symlink(filepath.Join(dir, "target"), path))
			case "file-directory":
				must(t, os.Remove(path))
				must(t, os.Mkdir(path, 0700))
			}
			if _, e := Open(dir); e == nil {
				t.Fatal("unsafe open")
			}
			if _, e := Verify(dir, nil); e == nil {
				t.Fatal("unsafe verify")
			}
		})
	}
}

func TestRecoveryAndFailurePoints(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"empty", "newline", "partial", "truncate-fail", "newline-fail", "recovery-write-fail", "recovery-sync-fail", "parent-sync-fail", "initial-create-fail", "initial-directory-fail"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			a, b := fixture(t)
			ops := diskOps()
			fail := errors.New("failure")
			if strings.HasPrefix(kind, "initial-") || kind == "parent-sync-fail" {
				if kind == "initial-create-fail" {
					ops.create = func(string) (*os.File, error) { return nil, fail }
				}
				real := ops.dirSync
				ops.dirSync = func(p string) error {
					if kind == "parent-sync-fail" || kind == "initial-directory-fail" && p == filepath.Join(dir, "audit") {
						return fail
					}
					return real(p)
				}
			} else {
				if kind == "empty" {
					b = nil
				} else if kind == "partial" || kind == "truncate-fail" {
					b = append(b, []byte("torn")...)
				} else {
					b = b[:len(b)-1]
				}
				put(t, dir, a, b)
				switch kind {
				case "truncate-fail":
					ops.truncate = func(*os.File, int64) error { return fail }
				case "newline-fail":
					ops.write = func(*os.File, []byte) (int, error) { return 0, fail }
				case "recovery-write-fail":
					real := ops.write
					ops.write = func(f *os.File, b []byte) (int, error) {
						if len(b) > 1 {
							return 0, fail
						}
						return real(f, b)
					}
				case "recovery-sync-fail":
					ops.sync = func(*os.File) error { return fail }
				}
			}
			l, err := open(dir, ops)
			if strings.HasSuffix(kind, "fail") {
				if err == nil {
					_ = l.Close()
					t.Fatal("injected failure ignored")
				}
				return
			}
			must(t, err)
			must(t, l.Close())
			r, e := Verify(dir, nil)
			must(t, e)
			want := 5
			if kind == "empty" {
				want = 2
			}
			if r.Records != want {
				t.Fatal(r)
			}
		})
	}
}

func FuzzVerify(f *testing.F) {
	r := event()
	r.Seq = 1
	r.Prev = zeroHash
	r.Time = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	line, _ := encode(r)
	f.Add(line)
	f.Add(line[65 : len(line)-1])
	f.Add([]byte("unfinished"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if int64(len(data)) > MaxFileSize {
			return
		}
		for _, repair := range []bool{false, true} {
			var r Report
			checked := false
			_, _ = readFile(bytes.NewReader(data), "00000001.log", true, repair, &r, nil, &checked)
			r = Report{}
			checked = false
			_, _ = readFile(bytes.NewReader(append(checksummed(data), '\n')), "00000001.log", true, repair, &r, nil, &checked)
		}
	})
}

func TestBoundedReader(t *testing.T) {
	t.Parallel()
	var r Report
	checked := false
	_, e := readFile(io.LimitReader(strings.NewReader(strings.Repeat("x", maxLine+1)), maxLine+1), "00000001.log", true, false, &r, nil, &checked)
	if e == nil {
		t.Fatal("unbounded line accepted")
	}
}

func TestSyncBeforeReturn(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	returned := make(chan error, 1)
	real := l.ops.sync
	l.ops.sync = func(f *os.File) error {
		close(entered)
		<-release
		return real(f)
	}
	go func() { returned <- l.Append(event(), true) }()
	<-entered
	select {
	case <-returned:
		t.Fatal("append returned before sync")
	default:
	}
	close(release)
	must(t, <-returned)
	l.ops.sync = real
	writes, syncs := 0, 0
	write := l.ops.write
	l.ops.write = func(f *os.File, b []byte) (int, error) {
		writes++
		return write(f, b)
	}
	l.ops.sync = func(f *os.File) error {
		syncs++
		return real(f)
	}
	must(t, l.Append(event(), false))
	if writes != 1 || syncs != 0 {
		t.Fatal("non-durable append order")
	}
}

func TestDamageBehindValidChecksum(t *testing.T) {
	t.Parallel()
	a, b := fixture(t)
	parts := bytes.SplitAfter(b, []byte{'\n'})
	raw := string(parts[1][65 : len(parts[1])-1])
	raw = strings.Replace(raw, `"seq":4`, `"seq":9`, 1)
	changed := append(append([]byte{}, parts[0]...), checksummed([]byte(raw))...)
	dir := t.TempDir()
	put(t, dir, a, changed)
	if l, e := Open(dir); e == nil {
		_ = l.Close()
		t.Fatal("recovered a complete invalid tail")
	}
	if !bytes.Equal(read(t, filepath.Join(dir, "audit", "00000002.log")), changed) {
		t.Fatal("damage changed")
	}
}
