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

	"wholerun.dev/internal/testprocess"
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
	for attempt := range 3 {
		cmd := exec.Command(os.Args[0], "-test.run=^TestProcessLock$")
		cmd.Env = append(os.Environ(), "WHOLERUN_LOCK_CHILD=1", "WHOLERUN_STATE="+s.dir)
		output, err := cmd.CombinedOutput()
		if err != nil && cmd.ProcessState != nil && attempt < 2 && testprocess.DiedBeforeRunning(cmd, string(output)) {
			t.Log("the race detector crashed a launch; trying again")
			continue
		}
		must(t, err)
		break
	}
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
				for attempt := 0; ; attempt++ {
					cmd := exec.Command(os.Args[0], "-test.run=^TestCrash$")
					cmd.Env = append(os.Environ(), "WHOLERUN_CRASH_CHILD=1", "WHOLERUN_STATE="+dir, "WHOLERUN_LEDGER="+ledger, "WHOLERUN_TOKEN="+token, "WHOLERUN_EPOCH="+strconv.Itoa(iteration))
					stdout, err := cmd.StdoutPipe()
					must(t, err)
					var stderr, output bytes.Buffer
					cmd.Stderr = &stderr
					must(t, cmd.Start())
					ready := make(chan struct{})
					finished := make(chan int, 1)
					go func() {
						scan := bufio.NewScanner(io.TeeReader(stdout, &output))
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
						err := cmd.Wait()
						if attempt < 2 && testprocess.DiedBeforeRunning(cmd, output.String()+stderr.String()) {
							t.Log("the race detector crashed a launch; trying again")
							continue
						}
						t.Fatalf("round %d: worker stopped before its first save: %v, %d pending, stderr %q", iteration, err, pending, stderr.String())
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
					break
				}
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
					return s.Admit(root, Call{Tool: "read", Taint: true, Limit: &Limit{Key: "crash", Amount: 1, Max: 1_000_000_000_000}})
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
				return s.Remember(root, []Value{remembered("crash", v)})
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
			return s.Admit(root, Call{Tool: "read", Taint: true})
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
			taint = true
		case "taint":
			taint = true
		case "seen":
			ok, err := testSeen(s, root, remembered("crash", e.Value))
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

// Unlike the load test, these kills target each admission I/O boundary directly.
func TestCrashAdmission(t *testing.T) {
	if stage := os.Getenv("WHOLERUN_ADMISSION_STAGE"); stage != "" {
		s, err := Open(os.Getenv("WHOLERUN_STATE"), time.Hour)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(20)
		}
		stop := func() {
			fmt.Fprintln(os.Stdout, "ready")
			// The parent kills the worker while it is inside the selected boundary.
			var b [1]byte
			_, _ = os.Stdin.Read(b[:])
			os.Exit(22)
		}
		real := s.ops
		s.ops.write = func(f *os.File, b []byte) (int, error) {
			if stage == "before-write" {
				stop()
			}
			if stage == "partial-write" {
				n, err := real.write(f, b[:len(b)/2])
				if err != nil {
					return n, err
				}
				stop()
			}
			n, err := real.write(f, b)
			if stage == "after-write" {
				stop()
			}
			return n, err
		}
		s.ops.sync = func(f *os.File) error {
			if stage == "before-sync" {
				stop()
			}
			err := real.sync(f)
			if stage == "after-sync" {
				stop()
			}
			return err
		}
		err = s.Admit(os.Getenv("WHOLERUN_TOKEN"), Call{Tool: "read", Taint: true, Limit: &Limit{Key: "key", Amount: 1, Max: 1}})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(21)
		}
		stop()
	}
	t.Parallel()
	for _, stage := range []string{"before-write", "partial-write", "after-write", "before-sync", "after-sync", "admitted"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			s := openTest(t)
			token, _ := startTest(t, s)
			must(t, s.Close())
			for attempt := 0; ; attempt++ {
				cmd := exec.Command(os.Args[0], "-test.run=^TestCrashAdmission$")
				cmd.Env = append(os.Environ(), "WHOLERUN_ADMISSION_STAGE="+stage, "WHOLERUN_STATE="+s.dir, "WHOLERUN_TOKEN="+token)
				stdout, err := cmd.StdoutPipe()
				must(t, err)
				stdin, err := cmd.StdinPipe()
				must(t, err)
				defer stdin.Close()
				var stderr, output bytes.Buffer
				cmd.Stderr = &stderr
				must(t, cmd.Start())
				t.Cleanup(func() { _ = cmd.Process.Kill() })
				ready := make(chan bool, 1)
				go func() {
					scan := bufio.NewScanner(io.TeeReader(stdout, &output))
					ready <- scan.Scan() && scan.Text() == "ready"
				}()
				select {
				case ok := <-ready:
					if !ok {
						err := cmd.Wait()
						if attempt < 2 && testprocess.DiedBeforeRunning(cmd, output.String()+stderr.String()) {
							t.Log("the race detector crashed a launch; trying again")
							continue
						}
						t.Fatalf("worker stopped before boundary: %v, stderr %q", err, stderr.String())
					}
				case <-time.After(time.Minute):
					_ = cmd.Process.Kill()
					t.Fatalf("worker hung before boundary: %v, stderr %q", cmd.Wait(), stderr.String())
				}
				must(t, cmd.Process.Signal(syscall.SIGKILL))
				if err := cmd.Wait(); err == nil {
					t.Fatal("worker exited without kill")
				}
				break
			}
			reopened, err := Open(s.dir, time.Hour)
			must(t, err)
			defer reopened.Close()
			assertCombined(t, reopened, token)
			total, err := reopened.Total(token, "key")
			must(t, err)
			want := int64(1)
			if stage == "before-write" || stage == "partial-write" {
				want = 0
			}
			if total != want {
				t.Fatal("unexpected admission recovery")
			}
		})
	}
}
