//go:build darwin || linux || freebsd || netbsd || openbsd || dragonfly

package state

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// ledgerEntry records acknowledged effects independently of the state files.
type ledgerEntry struct {
	Op      string
	Token   string
	Parent  string
	Value   string
	Expires time.Time
}

func TestProcessLock(t *testing.T) {
	if os.Getenv("WHOLERUN_LOCK_CHILD") == "1" {
		s, err := Open(os.Getenv("WHOLERUN_STATE"), time.Hour)
		if err == nil {
			s.Close()
			os.Exit(2)
		}
		os.Exit(0)
	}
	t.Parallel()
	s := openTest(t)
	if other, err := Open(s.dir, time.Hour); err == nil {
		other.Close()
		t.Fatal("second store opened")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestProcessLock$")
	cmd.Env = append(os.Environ(), "WHOLERUN_LOCK_CHILD=1", "WHOLERUN_STATE="+s.dir)
	must(t, cmd.Run())
}

func TestCrash(t *testing.T) {
	if os.Getenv("WHOLERUN_CRASH_CHILD") == "1" {
		crashWorker()
		return
	}
	t.Parallel()
	var landed, acknowledgedRounds atomic.Int64
	for d := range 3 {
		t.Run(fmt.Sprint(d), func(t *testing.T) {
			t.Parallel()
			s := openTest(t)
			token, info := startTest(t, s)
			dir := s.dir
			must(t, s.Close())
			ledger := filepath.Join(t.TempDir(), "ledger")
			must(t, os.WriteFile(ledger, nil, 0600))
			previousCount := 0
			for iteration := range 20 {
				cmd := exec.Command(os.Args[0], "-test.run=^TestCrash$")
				cmd.Env = append(os.Environ(), "WHOLERUN_CRASH_CHILD=1", "WHOLERUN_STATE="+dir, "WHOLERUN_LEDGER="+ledger, "WHOLERUN_TOKEN="+token, "WHOLERUN_EPOCH="+strconv.Itoa(iteration))
				stdout, err := cmd.StdoutPipe()
				must(t, err)
				var stderr bytes.Buffer
				cmd.Stderr = &stderr
				must(t, cmd.Start())
				ready := make(chan struct{})
				finished := make(chan int, 1)
				go func() {
					scan := bufio.NewScanner(stdout)
					pending := 0
					announced := false
					for scan.Scan() {
						switch scan.Text() {
						case "ready":
							if !announced {
								close(ready)
								announced = true
							}
						case "+":
							pending++
						case "-":
							pending--
						}
					}
					finished <- pending
				}()
				// The wait only catches a hang, so it is long: a busy disk can make
				// the first sync slow. A worker that exits early is reported at once.
				select {
				case <-ready:
				case pending := <-finished:
					t.Fatalf("round %d: worker stopped before its first save: %v, %d pending, stderr %q", iteration, cmd.Wait(), pending, stderr.String())
				case <-time.After(time.Minute):
					_ = cmd.Process.Kill()
					t.Fatalf("round %d: no save within a minute: %v, stderr %q", iteration, cmd.Wait(), stderr.String())
				}
				// This timer chooses the crash instant; it does not synchronize worker operations.
				timer := time.NewTimer(time.Duration(2+(iteration*7)%19) * time.Millisecond)
				<-timer.C
				must(t, cmd.Process.Signal(syscall.SIGKILL))
				err = cmd.Wait()
				if err == nil {
					t.Fatal("worker exited without kill")
				}
				pending := <-finished
				if pending > 0 {
					landed.Add(1)
				}
				s, err = Open(dir, time.Hour)
				must(t, err)
				count := checkLedger(t, s, token, info, ledger)
				if count > previousCount {
					acknowledgedRounds.Add(1)
				}
				previousCount = count
				must(t, s.Close())
			}
		})
	}
	t.Cleanup(func() {
		if t.Failed() {
			return // The round counts below only mean something for complete runs.
		}
		t.Logf("kills during operations: %d/60; rounds with new acknowledgements: %d/60", landed.Load(), acknowledgedRounds.Load())
		if count := landed.Load(); count < 30 {
			t.Errorf("only %d of 60 kills landed with an operation in progress; need at least 30", count)
		}
		if count := acknowledgedRounds.Load(); count < 57 {
			t.Errorf("only %d of 60 rounds acknowledged new operations; need at least 57", count)
		}
	})
}

func crashWorker() {
	s, err := Open(os.Getenv("WHOLERUN_STATE"), time.Hour)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(3)
	}
	f, err := os.OpenFile(os.Getenv("WHOLERUN_LEDGER"), os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		os.Exit(4)
	}
	marker := func(s string) {
		_, _ = io.WriteString(os.Stdout, s+"\n")
	}
	var ready sync.Once
	record := func(e ledgerEntry) {
		b, err := json.Marshal(e)
		if err != nil {
			os.Exit(5)
		}
		b = append(b, '\n')
		n, err := f.Write(b)
		if err != nil || n != len(b) {
			os.Exit(6)
		}
		// Start the crash timer only after this process acknowledges fresh work.
		if e.Op == "reserve" {
			ready.Do(func() {
				marker("ready")
			})
		}
	}
	call := func(fn func() error) error {
		marker("+")
		callErr := fn()
		marker("-")
		return callErr
	}
	root, epoch := os.Getenv("WHOLERUN_TOKEN"), os.Getenv("WHOLERUN_EPOCH")
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				err := call(func() error {
					return s.Reserve(root, "crash", 1, 1_000_000_000_000)
				})
				if err != nil {
					os.Exit(7)
				}
				record(ledgerEntry{Op: "reserve"})
			}
		})
	}
	wg.Go(func() {
		for i := 0; ; i++ {
			v := epoch + "/" + strconv.Itoa(i)
			err := call(func() error {
				return s.Remember(root, "crash", v)
			})
			if errors.Is(err, ErrFull) {
				continue
			}
			if err != nil {
				os.Exit(8)
			}
			record(ledgerEntry{Op: "seen", Value: v})
		}
	})
	wg.Go(func() {
		if call(func() error {
			return s.Taint(root)
		}) != nil {
			os.Exit(9)
		}
		record(ledgerEntry{Op: "taint"})
	})
	wg.Go(func() {
		for {
			var token, child string
			var info Info
			err := call(func() error {
				var startErr error
				token, info, startErr = s.Start("account", []string{"read"})
				return startErr
			})
			if err != nil {
				os.Exit(10)
			}
			record(ledgerEntry{Op: "live", Token: token, Expires: info.Expires})
			err = call(func() error {
				var childErr error
				child, info, childErr = s.Child(token, []string{"read"})
				return childErr
			})
			if err != nil {
				os.Exit(11)
			}
			record(ledgerEntry{Op: "live", Token: child, Parent: token, Expires: info.Expires})
			// Intent distinguishes an unacknowledged revocation from a token promised to stay live.
			record(ledgerEntry{Op: "ending", Token: child})
			if call(func() error {
				return s.End(child)
			}) != nil {
				os.Exit(12)
			}
			record(ledgerEntry{Op: "ended", Token: child})
			record(ledgerEntry{Op: "ending", Token: token})
			if call(func() error {
				return s.End(token)
			}) != nil {
				os.Exit(13)
			}
			record(ledgerEntry{Op: "ended", Token: token})
		}
	})
	wg.Wait()
}

func checkLedger(t *testing.T, s *Store, root string, original Info, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	must(t, err)
	lines := bytes.Split(data, []byte{'\n'})
	entries := []ledgerEntry{}
	for _, line := range lines[:len(lines)-1] {
		var e ledgerEntry
		must(t, json.Unmarshal(line, &e))
		entries = append(entries, e)
	}
	count := int64(0)
	taint := false
	live := map[string]ledgerEntry{}
	dead := map[string]bool{}
	uncertain := map[string]bool{}
	for _, e := range entries {
		switch e.Op {
		case "reserve":
			count++
		case "taint":
			taint = true
		case "seen":
			ok, err := s.Seen(root, "crash", e.Value)
			must(t, err)
			if !ok {
				t.Fatal("acknowledged seen value lost")
			}
		case "live":
			live[e.Token] = e
		case "ending":
			uncertain[e.Token] = true
		case "ended":
			dead[e.Token] = true
		}
	}
	total, err := s.Total(root, "crash")
	must(t, err)
	if total < count || total > 1_000_000_000_000 {
		t.Fatal("acknowledged count lost or limit exceeded")
	}
	if taint {
		ok, err := s.Tainted(root)
		must(t, err)
		if !ok {
			t.Fatal("acknowledged taint lost")
		}
	}
	info, err := s.Lookup(root)
	must(t, err)
	if !info.Expires.Equal(original.Expires) {
		t.Fatal("root expiry changed")
	}
	for token, e := range live {
		ending := uncertain[token] || uncertain[e.Parent]
		ended := dead[token] || dead[e.Parent]
		info, err := s.Lookup(token)
		if ended {
			if !errors.Is(err, ErrNoRun) {
				t.Fatal("acknowledged ended token works")
			}
		} else if !ending {
			must(t, err)
			if !info.Expires.Equal(e.Expires) {
				t.Fatal("child expiry changed")
			}
		}
	}
	return len(entries)
}
