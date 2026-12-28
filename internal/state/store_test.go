//go:build darwin || linux || freebsd || netbsd || openbsd || dragonfly

package state

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "state"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = s.Close()
	})
	return s
}

func startTest(t *testing.T, s *Store) (string, Info) {
	t.Helper()
	token, info, err := s.Start("account", []string{"read", "write", "read"})
	if err != nil {
		t.Fatal(err)
	}
	return token, info
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func setClock(s *Store, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clock = func() time.Time {
		return now
	}
}

func TestOrder(t *testing.T) {
	t.Parallel()
	s := openTest(t)
	var events []string
	real := s.ops
	s.ops.write = func(f *os.File, b []byte) (int, error) {
		events = append(events, "write")
		return real.write(f, b)
	}
	s.ops.sync = func(f *os.File) error {
		events = append(events, "sync")
		return real.sync(f)
	}
	s.ops.remove = func(p string) error {
		events = append(events, "remove")
		return real.remove(p)
	}
	s.ops.dirSync = func() error {
		events = append(events, "directory")
		return real.dirSync()
	}
	check := func(want ...string) {
		t.Helper()
		events = append(events, "send")
		if !reflect.DeepEqual(events, want) {
			t.Fatalf("order %v, want %v", events, want)
		}
		events = nil
	}
	token, _ := startTest(t, s)
	check("write", "sync", "directory", "send")
	child, _, err := s.Child(token, []string{"read"})
	must(t, err)
	check("write", "sync", "send")
	must(t, s.Admit(child, Call{Tool: "read", Taint: true, Limit: &Limit{Key: "order", Amount: 1, Max: 10}}))
	check("write", "sync", "send")
	must(t, s.Remember(child, []Value{remembered("order", "record"), remembered("order", "second")}))
	check("write", "sync", "send")
	must(t, s.Admit(token, Call{Tool: "read", Taint: true}))
	must(t, s.Remember(token, []Value{remembered("order", "record")}))
	check("send")
	must(t, s.End(child))
	check("write", "sync", "send")
	must(t, s.End(token))
	check("remove", "directory", "send")
}

func allRefuse(t *testing.T, s *Store, token string) {
	t.Helper()
	if s.Err() == nil {
		t.Fatal("store not poisoned")
	}
	_, _, a := s.Start("account", []string{"read"})
	_, _, b := s.Child(token, []string{"read"})
	_, c := s.Lookup(token)
	_, d := s.Total(token, "key")
	_, e := s.Tainted(token)
	_, f := testSeen(s, token, remembered("kind", "value"))
	for _, err := range []error{a, b, c, d, e, f, s.End(token), s.Sweep(), s.Admit(token, Call{Tool: "read", Limit: &Limit{Key: "key", Amount: 1, Max: 10}}), s.Admit(token, Call{Tool: "read", Taint: true}), s.Remember(token, []Value{remembered("kind", "value")})} {
		if err == nil {
			t.Fatal("poisoned method succeeded")
		}
	}
}

func TestFailures(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"start", "child", "reserve", "taint", "remember", "end-child", "end-root"} {
		points := []string{"write", "short", "sync"}
		if operation == "start" {
			points = append(points, "directory")
		}
		if operation == "end-root" {
			points = []string{"remove", "directory"}
		}
		for _, point := range points {
			t.Run(operation+"/"+point, func(t *testing.T) {
				t.Parallel()
				s := openTest(t)
				token, info := startTest(t, s)
				child, _, err := s.Child(token, []string{"read"})
				must(t, err)
				must(t, s.Admit(token, Call{Tool: "read", Limit: &Limit{Key: "ack", Amount: 7, Max: 100}}))
				must(t, s.Remember(token, []Value{remembered("ack", "value")}))
				must(t, s.Admit(token, Call{Tool: "read", Taint: true}))
				real := s.ops
				boom := errors.New("injected I/O failure")
				switch point {
				case "write":
					s.ops.write = func(*os.File, []byte) (int, error) {
						return 0, boom
					}
				case "short":
					s.ops.write = func(f *os.File, b []byte) (int, error) {
						return real.write(f, b[:len(b)/2])
					}
				case "sync":
					s.ops.sync = func(*os.File) error {
						return boom
					}
				case "remove":
					s.ops.remove = func(string) error {
						return boom
					}
				case "directory":
					s.ops.dirSync = func() error {
						return boom
					}
				}
				switch operation {
				case "start":
					_, _, err = s.Start("other", []string{"read"})
				case "child":
					_, _, err = s.Child(token, []string{"read"})
				case "reserve":
					err = s.Admit(token, Call{Tool: "read", Limit: &Limit{Key: "new", Amount: 1, Max: 100}})
				case "taint":
					// Use another root because the acknowledged root is already tainted.
					s.ops = real
					var fresh string
					fresh, _, err = s.Start("other", []string{"read"})
					must(t, err)
					if point == "sync" {
						s.ops.sync = func(*os.File) error {
							return boom
						}
					} else if point == "write" {
						s.ops.write = func(*os.File, []byte) (int, error) {
							return 0, boom
						}
					} else {
						s.ops.write = func(f *os.File, b []byte) (int, error) {
							return real.write(f, b[:len(b)/2])
						}
					}
					err = s.Admit(fresh, Call{Tool: "read", Taint: true})
				case "remember":
					err = s.Remember(token, []Value{remembered("new", "value")})
				case "end-child":
					err = s.End(child)
				case "end-root":
					err = s.End(token)
				}
				if err == nil {
					t.Fatal("failure was ignored")
				}
				allRefuse(t, s, token)
				_ = s.Close()
				reopened, err := Open(s.dir, time.Hour)
				must(t, err)
				defer reopened.Close()
				if _, err = reopened.Lookup(token); err == nil {
					total, err := reopened.Total(token, "ack")
					must(t, err)
					if total < 7 {
						t.Fatal("acknowledged amount lost")
					}
					seen, err := testSeen(reopened, token, remembered("ack", "value"))
					must(t, err)
					taint, err := reopened.Tainted(token)
					must(t, err)
					if !seen || !taint {
						t.Fatal("acknowledged state lost")
					}
				} else if operation != "end-root" || point != "directory" {
					t.Fatalf("acknowledged run lost %s: %v", info.ID, err)
				}
			})
		}
	}
}

func TestRestartAndExpiry(t *testing.T) {
	t.Parallel()
	s := openTest(t)
	token, info := startTest(t, s)
	child, _, err := s.Child(token, []string{"read"})
	must(t, err)
	grand, _, err := s.Child(child, []string{"read"})
	must(t, err)
	must(t, s.Admit(grand, Call{Tool: "read", Limit: &Limit{Key: "key", Amount: 8, Max: 10}}))
	must(t, s.Admit(grand, Call{Tool: "read", Taint: true}))
	must(t, s.Remember(grand, []Value{remembered("kind", "value")}))
	must(t, s.End(child))
	must(t, s.Close())
	s, err = Open(s.dir, time.Minute)
	must(t, err)
	defer s.Close()
	got, err := s.Lookup(token)
	must(t, err)
	if !got.Expires.Equal(info.Expires) {
		t.Fatal("expiry changed")
	}
	for _, dead := range []string{child, grand} {
		if _, err = s.Lookup(dead); !errors.Is(err, ErrNoRun) {
			t.Fatal("ended token revived")
		}
	}
	total, err := s.Total(token, "key")
	must(t, err)
	seen, err := testSeen(s, token, remembered("kind", "value"))
	must(t, err)
	taint, err := s.Tainted(token)
	must(t, err)
	if total != 8 || !seen || !taint {
		t.Fatal("shared state lost")
	}
	setClock(s, info.Expires)
	if _, err = s.Lookup(token); !errors.Is(err, ErrNoRun) {
		t.Fatal("expired token accepted")
	}
	setClock(s, info.Expires.Add(-time.Hour))
	if _, err = s.Lookup(token); !errors.Is(err, ErrNoRun) {
		t.Fatal("expired token revived after clock rollback")
	}
	must(t, s.Close())
	s, err = Open(s.dir, time.Hour)
	must(t, err)
	defer s.Close()
	if _, err = s.Lookup(token); !errors.Is(err, ErrNoRun) {
		t.Fatal("expired token revived on restart")
	}
}

func TestParallelAdmission(t *testing.T) {
	t.Parallel()
	s := openTest(t)
	token, _ := startTest(t, s)
	a, _, err := s.Child(token, []string{"read"})
	must(t, err)
	b, _, err := s.Child(token, []string{"read"})
	must(t, err)
	for round := range 40 {
		key := fmt.Sprint(round)
		var successes atomic.Int64
		var wg sync.WaitGroup
		for i := range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				who := a
				if i%2 != 0 {
					who = b
				}
				err := s.Admit(who, Call{Tool: "read", Limit: &Limit{Key: key, Amount: 3, Max: 30}})
				if err == nil {
					successes.Add(1)
				} else if !errors.Is(err, ErrLimit) {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		total, err := s.Total(token, key)
		must(t, err)
		if successes.Load() != 10 || total != 30 {
			t.Fatal("limit not atomic")
		}
	}
}

func TestRefusedWritesAndTools(t *testing.T) {
	t.Parallel()
	s := openTest(t)
	token, info := startTest(t, s)
	path := filepath.Join(s.dir, info.ID+".run")
	before, err := os.ReadFile(path)
	must(t, err)
	_, _, err = s.Child(token, []string{"other"})
	if !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	for _, err := range []error{s.Admit(token, Call{Tool: "read", Limit: &Limit{Key: "key", Amount: 0, Max: 10}}), s.Admit(token, Call{Tool: "read", Limit: &Limit{Key: "key", Amount: 1, Max: 0}}), s.Admit(token, Call{Tool: "read", Limit: &Limit{Key: "", Amount: 1, Max: 10}}), s.Remember(token, []Value{remembered("", "value")})} {
		if !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid accepted")
		}
	}
	if err = s.Admit(token, Call{Tool: "read", Limit: &Limit{Key: "key", Amount: math.MaxInt64, Max: 1}}); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("refusal wrote data")
	}
	must(t, s.Admit(token, Call{Tool: "read", Limit: &Limit{Key: "key", Amount: math.MaxInt64, Max: math.MaxInt64}}))
	if err = s.Admit(token, Call{Tool: "read", Limit: &Limit{Key: "key", Amount: 1, Max: math.MaxInt64}}); !errors.Is(err, ErrLimit) {
		t.Fatal("overflow")
	}
	info.Tools[0] = "modified"
	info2, err := s.Lookup(token)
	must(t, err)
	if info2.Tools[0] != "read" {
		t.Fatal("caller mutated tools")
	}
	data, err := os.ReadFile(path)
	must(t, err)
	for i := 0; i+8 <= len(token); i++ {
		if bytes.Contains(data, []byte(token[i:i+8])) {
			t.Fatal("bearer material on disk")
		}
	}
}

func TestEndConcurrent(t *testing.T) {
	t.Parallel()
	s := openTest(t)
	token, _ := startTest(t, s)
	child, _, err := s.Child(token, []string{"read"})
	must(t, err)
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				err := s.Admit(child, Call{Tool: "read", Limit: &Limit{Key: "key", Amount: 1, Max: 100000}})
				if errors.Is(err, ErrNoRun) {
					return
				}
				if err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	must(t, s.End(token))
	wg.Wait()
	if err = s.Admit(child, Call{Tool: "read", Taint: true}); !errors.Is(err, ErrNoRun) {
		t.Fatal("operation after end succeeded")
	}
}

func TestIndependentRuns(t *testing.T) {
	t.Parallel()
	s := openTest(t)
	a, _ := startTest(t, s)
	b, _ := startTest(t, s)
	entered, release := make(chan struct{}), make(chan struct{})
	real := s.ops.sync
	var once sync.Once
	s.ops.sync = func(f *os.File) error {
		if filepath.Base(f.Name()) == s.tokens[hash(a)].root.info.ID+".run" {
			once.Do(func() {
				close(entered)
				<-release
			})
		}
		return real(f)
	}
	done := make(chan error, 1)
	go func() {
		done <- s.Admit(a, Call{Tool: "read", Taint: true})
	}()
	<-entered
	must(t, s.Admit(b, Call{Tool: "read", Taint: true}))
	close(release)
	must(t, <-done)
}

func TestPermissions(t *testing.T) {
	t.Parallel()
	for _, mode := range []os.FileMode{0750, 0701, 0777} {
		dir := filepath.Join(t.TempDir(), "state")
		must(t, os.Mkdir(dir, mode))
		must(t, os.Chmod(dir, mode))
		if s, err := Open(dir, time.Hour); err == nil {
			s.Close()
			t.Fatal("unsafe directory accepted")
		}
	}
	s := openTest(t)
	_, info := startTest(t, s)
	path := filepath.Join(s.dir, info.ID+".run")
	must(t, s.Close())
	must(t, os.Chmod(path, 0640))
	if reopened, err := Open(s.dir, time.Hour); err == nil {
		reopened.Close()
		t.Fatal("unsafe file accepted")
	}
}

func TestBounds(t *testing.T) {
	t.Parallel()
	s := openTest(t)
	for _, principal := range []string{"", string([]byte{255})} {
		if _, _, err := s.Start(principal, []string{"read"}); !errors.Is(err, ErrInvalid) {
			t.Fatal("principal bound")
		}
	}
	for _, tools := range [][]string{nil, {""}} {
		if _, _, err := s.Start("account", tools); !errors.Is(err, ErrInvalid) {
			t.Fatal("tool bound")
		}
	}
	if _, _, err := s.Start(strings.Repeat("p", MaxNameBytes+1), []string{"read"}); !errors.Is(err, ErrInvalid) {
		t.Fatal("principal byte bound")
	}
	if _, _, err := s.Start("account", []string{strings.Repeat("t", MaxNameBytes+1)}); !errors.Is(err, ErrInvalid) {
		t.Fatal("tool byte bound")
	}

	tools := make([]string, MaxTools+1)
	for i := range tools {
		tools[i] = fmt.Sprintf("t%04d", i)
	}
	if _, _, err := s.Start("account", tools); !errors.Is(err, ErrInvalid) {
		t.Fatal("tools bound")
	}
	token, info := startTest(t, s)
	current := token
	for range MaxDepth {
		var err error
		current, _, err = s.Child(current, []string{"read"})
		must(t, err)
	}
	if _, _, err := s.Child(current, []string{"read"}); !errors.Is(err, ErrFull) {
		t.Fatal("depth bound")
	}
	for i := MaxDepth; i < MaxChildren; i++ {
		c, _, err := s.Child(token, []string{"read"})
		must(t, err)
		must(t, s.End(c))
	}
	if _, _, err := s.Child(token, []string{"read"}); !errors.Is(err, ErrFull) {
		t.Fatal("children bound")
	}
	if err := s.Admit(token, Call{Tool: "read", Limit: &Limit{Key: strings.Repeat("k", MaxValueBytes+1), Amount: 1, Max: 1}}); !errors.Is(err, ErrInvalid) {
		t.Fatal("key bound")
	}
	if err := s.Remember(token, []Value{remembered("kind", strings.Repeat("v", MaxValueBytes+1))}); !errors.Is(err, ErrInvalid) {
		t.Fatal("value bound")
	}
	r := s.tokens[hash(token)]
	r.mu.Lock()
	for i := range MaxLimitKeys {
		r.totals[fmt.Sprint(i)] = 1
	}
	for i := range MaxSeenValues {
		r.seen[Value{"kind", fmt.Sprint(i)}] = true
	}
	r.mu.Unlock()
	if err := s.Admit(token, Call{Tool: "read", Limit: &Limit{Key: "extra", Amount: 1, Max: 2}}); !errors.Is(err, ErrFull) {
		t.Fatal("keys bound")
	}
	if err := s.Remember(token, []Value{remembered("extra", "value")}); !errors.Is(err, ErrFull) {
		t.Fatal("seen bound")
	}
	r.mu.Lock()
	r.size = MaxFileSize - EndHeadroom
	r.mu.Unlock()
	if err := s.Admit(token, Call{Tool: "read", Taint: true}); !errors.Is(err, ErrFull) {
		t.Fatal("file bound")
	}
	must(t, s.End(current))
	if s.Err() != nil {
		t.Fatal("full poisoned store")
	}
	setClock(s, info.Expires.Add(-time.Minute))
}

func TestRootBoundAndSweep(t *testing.T) {
	t.Parallel()
	s := openTest(t)
	now := time.Now().Round(0)
	setClock(s, now)
	for range MaxRoots {
		_, _, err := s.Start("account", []string{"read"})
		must(t, err)
	}
	if _, _, err := s.Start("account", []string{"read"}); !errors.Is(err, ErrFull) {
		t.Fatal("root bound not enforced")
	}
	if s.Err() != nil {
		t.Fatal("full poisoned store")
	}
	setClock(s, now.Add(time.Hour))
	token, _, err := s.Start("account", []string{"read"})
	must(t, err)
	if len(s.roots) != 1 {
		t.Fatal("full store did not sweep expired runs")
	}
	_, err = s.Lookup(token)
	must(t, err)
}

func TestBoundariesAccepted(t *testing.T) {
	t.Parallel()
	s := openTest(t)
	tools := make([]string, MaxTools)
	for i := range tools {
		tools[i] = fmt.Sprintf("%0256d", i)
	}
	token, _, err := s.Start(strings.Repeat("p", MaxNameBytes), tools)
	must(t, err)
	key := strings.Repeat("k", MaxValueBytes)
	must(t, s.Admit(token, Call{Tool: tools[0], Limit: &Limit{Key: key, Amount: 1, Max: 1}}))
	must(t, s.Remember(token, []Value{remembered(strings.Repeat("k", MaxValueBytes), strings.Repeat("v", MaxValueBytes-2))}))
	must(t, s.Close())
	s, err = Open(s.dir, time.Hour)
	must(t, err)
	defer s.Close()
	_, err = s.Lookup(token)
	must(t, err)
}

func TestExpiryViaEndedChildAndSweep(t *testing.T) {
	t.Parallel()
	for _, sweep := range []bool{false, true} {
		s := openTest(t)
		token, info := startTest(t, s)
		child, _, err := s.Child(token, []string{"read"})
		must(t, err)
		must(t, s.End(child))
		setClock(s, info.Expires)
		if sweep {
			must(t, s.Sweep())
		} else {
			_, err = s.Lookup(child)
			if !errors.Is(err, ErrNoRun) {
				t.Fatal(err)
			}
		}
		if _, err = os.Stat(filepath.Join(s.dir, info.ID+".run")); !os.IsNotExist(err) {
			t.Fatal("expiry did not delete file")
		}
		setClock(s, info.Expires.Add(-time.Hour))
		if _, err = s.Lookup(token); !errors.Is(err, ErrNoRun) {
			t.Fatal("expired root revived")
		}
	}
}

func TestUnsafeFilesAndIgnoredNames(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"directory", "symlink", "permission", "lock"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join(t.TempDir(), "state")
			must(t, os.Mkdir(dir, 0700))
			path := filepath.Join(dir, "invalid.run")
			switch kind {
			case "directory":
				must(t, os.Mkdir(path, 0700))
			case "symlink":
				target := filepath.Join(t.TempDir(), "target")
				must(t, os.WriteFile(target, nil, 0600))
				must(t, os.Symlink(target, path))
			case "permission":
				must(t, os.WriteFile(path, nil, 0600))
				must(t, os.Chmod(path, 0604))
			case "lock":
				must(t, os.Mkdir(filepath.Join(dir, "lock"), 0700))
			}
			if s, err := Open(dir, time.Hour); err == nil {
				s.Close()
				t.Fatal("unsafe file accepted")
			}
		})
	}
	dir := filepath.Join(t.TempDir(), "state")
	must(t, os.Mkdir(dir, 0700))
	must(t, os.WriteFile(filepath.Join(dir, "ignored"), []byte("invalid"), 0666))
	s, err := Open(dir, time.Hour)
	must(t, err)
	must(t, s.Close())
	path := filepath.Join(t.TempDir(), "file")
	must(t, os.WriteFile(path, nil, 0600))
	if s, err := Open(path, time.Hour); err == nil {
		s.Close()
		t.Fatal("file used as state directory")
	}
}

func TestPoisonWhileWaitingForRun(t *testing.T) {
	t.Parallel()
	s := openTest(t)
	token, _ := startTest(t, s)
	r := s.tokens[hash(token)]
	r.mu.Lock()
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		done <- s.Admit(token, Call{Tool: "read", Taint: true})
	}()
	<-started
	s.fail(errors.New("injected failure"))
	r.mu.Unlock()
	if err := <-done; err == nil {
		t.Fatal("waiter ignored poison")
	}
}

func TestDirectoryGuidance(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"permissions", "file", "symlink", "missing parent"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join(t.TempDir(), "state")
			switch kind {
			case "permissions":
				must(t, os.Mkdir(dir, 0755))
				must(t, os.Chmod(dir, 0755))
			case "file":
				must(t, os.WriteFile(dir, nil, 0600))
			case "symlink":
				must(t, os.Symlink(t.TempDir(), dir))
			case "missing parent":
				dir = filepath.Join(dir, "missing", "state")
			}
			s, err := Open(dir, time.Hour)
			if err == nil {
				s.Close()
				t.Fatal("bad directory accepted")
			}
			for _, text := range []string{dir, "real directory", "only its owner", "chmod 700"} {
				if !strings.Contains(err.Error(), text) {
					t.Errorf("directory error lacks %q", text)
				}
			}
			if kind == "missing parent" && !strings.Contains(err.Error(), "parent directory does not exist") {
				t.Error("missing parent not explained")
			}
		})
	}
}

func TestOversizedInputs(t *testing.T) {
	t.Parallel()
	s := openTest(t)
	token, _ := startTest(t, s)
	long := strings.Repeat("x", MaxValueBytes+1)
	for _, check := range []func() error{
		func() error {
			return s.Remember(token, []Value{remembered(long, "value")})
		},
		func() error {
			_, err := testSeen(s, token, remembered(long, "value"))
			return err
		},
		func() error {
			_, err := testSeen(s, token, remembered("kind", long))
			return err
		},
		func() error {
			_, err := s.Total(token, long)
			return err
		},
		func() error {
			_, _, err := s.Child(token, []string{long})
			return err
		},
		func() error {
			tools := make([]string, MaxTools+1)
			for i := range tools {
				tools[i] = "read"
			}
			_, _, err := s.Child(token, tools)
			return err
		},
	} {
		if err := check(); !errors.Is(err, ErrInvalid) {
			t.Error("oversized input must be invalid")
		}
	}
	if s.Err() != nil {
		t.Error("invalid input poisoned store")
	}
}

func remembered(kind, text string) Value {
	return Value{Kind: kind, JSON: strconv.Quote(text)}
}

func testSeen(s *Store, token string, v Value) (bool, error) {
	err := s.Admit(token, Call{Tool: "read", Seen: []Value{v}})
	if errors.Is(err, ErrNotSeen) {
		return false, nil
	}
	return err == nil, err
}
