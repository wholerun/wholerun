package audit

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wholerun.dev/internal/testprocess"
)

func TestKill(t *testing.T) {
	if stage := os.Getenv("AUDIT_CRASH_STAGE"); stage != "" {
		killWorker(stage)
		return
	}
	t.Parallel()
	for _, stage := range []string{"durable", "non-durable", "rotation-sync", "rotation-close", "rotation-create", "rotation-directory", "rotation-ready", "partial", "written"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			l, e := Open(dir)
			must(t, e)
			must(t, l.Append(event(), true))
			must(t, l.Close())
			for attempt := 0; ; attempt++ {
				cmd := exec.Command(os.Args[0], "-test.run=^TestKill$")
				cmd.Env = append(os.Environ(), "AUDIT_CRASH_STAGE="+stage, "AUDIT_CRASH_DIR="+dir)
				out, e := cmd.StdoutPipe()
				must(t, e)
				in, e := cmd.StdinPipe()
				must(t, e)
				defer in.Close()
				var stderr, output bytes.Buffer
				cmd.Stderr = &stderr
				must(t, cmd.Start())
				t.Cleanup(func() { _ = cmd.Process.Kill() })
				ready := make(chan bool, 1)
				go func() {
					s := bufio.NewScanner(io.TeeReader(out, &output))
					ready <- s.Scan() && s.Text() == "ready"
				}()
				select {
				case ok := <-ready:
					if !ok {
						err := cmd.Wait()
						if attempt < 2 && testprocess.DiedBeforeRunning(cmd, output.String()+stderr.String()) {
							t.Log("the race detector crashed a launch; trying again")
							continue
						}
						t.Fatalf("worker exited: %v %s", err, stderr.String())
					}
				case <-time.After(30 * time.Second):
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
					t.Fatal("worker did not reach boundary")
				}
				must(t, cmd.Process.Kill())
				if cmd.Wait() == nil {
					t.Fatal("worker was not killed")
				}
				break
			}
			l, e = Open(dir)
			must(t, e)
			must(t, l.Close())
			r, e := Verify(dir, nil)
			must(t, e)
			want := 2
			if strings.HasPrefix(stage, "rotation-") {
				want = 1
			}
			if r.Records != want {
				t.Fatalf("records %d, want %d", r.Records, want)
			}
			if !strings.HasPrefix(stage, "rotation-") {
				data := read(t, filepath.Join(dir, "audit", "00000001.log"))
				lines := bytes.Split(bytes.TrimSuffix(data, []byte{'\n'}), []byte{'\n'})
				last, _, err := parse(lines[len(lines)-1])
				must(t, err)
				if stage == "partial" {
					if last.Event != "recovered" || last.Bytes == 0 {
						t.Fatal("torn write was not recorded")
					}
				} else if last.Event != "run_started" || last.Run != "run1" {
					t.Fatal("completed write was lost")
				}
			}
			if strings.HasPrefix(stage, "rotation-") {
				l, e = Open(dir)
				must(t, e)
				must(t, l.Append(event(), true))
				must(t, l.Close())
				r, e = Verify(dir, nil)
				must(t, e)
				if r.Records != 2 {
					t.Fatal(r)
				}
			}
		})
	}
}
func killWorker(stage string) {
	l, e := Open(os.Getenv("AUDIT_CRASH_DIR"))
	if e != nil {
		os.Exit(2)
	}
	stop := func() {
		fmt.Println("ready")
		var b [1]byte
		_, _ = os.Stdin.Read(b[:])
		os.Exit(3)
	}
	real := l.ops
	if strings.HasPrefix(stage, "rotation-") {
		l.size = l.limit
		l.ops.sync = func(f *os.File) error {
			e := real.sync(f)
			if stage == "rotation-sync" {
				stop()
			}
			return e
		}
		l.ops.close = func(f *os.File) error {
			e := real.close(f)
			if stage == "rotation-close" {
				stop()
			}
			return e
		}
		l.ops.create = func(p string) (*os.File, error) {
			f, e := real.create(p)
			if stage == "rotation-create" {
				stop()
			}
			return f, e
		}
		l.ops.dirSync = func(p string) error {
			if stage == "rotation-directory" {
				stop()
			}
			e := real.dirSync(p)
			if stage == "rotation-ready" {
				stop()
			}
			return e
		}
	}
	if stage == "partial" || stage == "written" {
		l.ops.write = func(f *os.File, b []byte) (int, error) {
			if stage == "partial" {
				b = b[:len(b)/2]
			}
			n, e := real.write(f, b)
			stop()
			return n, e
		}
	}
	if l.Append(event(), stage != "non-durable") != nil {
		os.Exit(4)
	}
	stop()
}

func TestRotationExclusion(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	must(t, l.Append(event(), true))
	l.size = l.limit
	p := filepath.Join(l.dir, "00000002.log")
	must(t, os.WriteFile(p, []byte("existing"), 0600))
	if l.Append(event(), true) == nil {
		t.Fatal("reused existing rotation file")
	}
	if string(read(t, p)) != "existing" {
		t.Fatal("existing file changed")
	}
}
