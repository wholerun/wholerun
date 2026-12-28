//go:build darwin || linux || freebsd || netbsd || openbsd || dragonfly

package state

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSiblingAdmissionOrder(t *testing.T) {
	t.Parallel()
	s := openTest(t)
	for round := range 100 {
		token, _ := startTest(t, s)
		a, _, err := s.Child(token, []string{"read"})
		must(t, err)
		b, _, err := s.Child(token, []string{"read"})
		must(t, err)
		real := s.ops.write
		counter, riskyOrder, taintOrder := 0, 0, 0
		// Both counters are taken under the run lock, before either admission returns.
		s.ops.write = func(f *os.File, data []byte) (int, error) {
			e, err := parseEntry(bytes.TrimSuffix(data, []byte{'\n'}))
			if err != nil {
				return 0, err
			}
			counter++
			if e.Taint {
				taintOrder = counter
			} else {
				riskyOrder = counter
			}
			return real(f, data)
		}
		start := make(chan struct{})
		risky, taint := make(chan error, 1), make(chan error, 1)
		go func() {
			<-start
			risky <- s.Admit(a, Call{Tool: "read", Untainted: true, Limit: &Limit{Key: "risky", Amount: 1, Max: 1}})
		}()
		go func() {
			<-start
			taint <- s.Admit(b, Call{Tool: "read", Taint: true})
		}()
		close(start)
		riskyErr := <-risky
		must(t, <-taint)
		s.ops.write = real
		total, err := s.Total(token, "risky")
		must(t, err)
		if riskyErr == nil {
			if riskyOrder != 1 || taintOrder != 2 || total != 1 {
				t.Fatalf("round %d: admitted after taint", round)
			}
		} else if !errors.Is(riskyErr, ErrTainted) || riskyOrder != 0 || taintOrder != 1 || total != 0 {
			t.Fatalf("round %d: invalid refusal order", round)
		}
	}
}

func TestAdmissionRefusalsWriteNothing(t *testing.T) {
	t.Parallel()
	s := openTest(t)
	token, info := startTest(t, s)
	child, _, err := s.Child(token, []string{"read"})
	must(t, err)
	must(t, s.End(child))
	path := filepath.Join(s.dir, info.ID+".run")
	check := func(token string, c Call, want error) {
		t.Helper()
		before, err := os.ReadFile(path)
		must(t, err)
		if err := s.Admit(token, c); !errors.Is(err, want) {
			t.Fatalf("refusal: %v, want %v", err, want)
		}
		after, err := os.ReadFile(path)
		must(t, err)
		if !bytes.Equal(before, after) {
			t.Fatal("refusal changed file")
		}
	}
	limit := &Limit{Key: "key", Amount: 1, Max: 1}
	check("unknown", Call{Tool: "read", Taint: true, Limit: limit}, ErrNoRun)
	check(child, Call{Tool: "read", Taint: true, Limit: limit}, ErrNoRun)
	check(token, Call{Tool: "other", Taint: true, Limit: limit}, ErrDenied)
	check(token, Call{Taint: true, Limit: limit}, ErrDenied)
	check(token, Call{Tool: "read", Seen: []Value{remembered("kind", "missing")}, Taint: true, Limit: limit}, ErrNotSeen)
	check(token, Call{Tool: "read", Taint: true, Untainted: true, Limit: limit}, ErrInvalid)
	check(token, Call{Tool: "read", Taint: true, Limit: &Limit{Key: "key", Amount: 2, Max: 1}}, ErrLimit)
	check(token, Call{Tool: "read", Taint: true, Limit: &Limit{Key: "key", Amount: 0, Max: 1}}, ErrInvalid)
	check(token, Call{Tool: "read", Seen: []Value{{Kind: "kind", JSON: "invalid"}}, Taint: true}, ErrInvalid)
	taint, err := s.Tainted(token)
	must(t, err)
	if taint {
		t.Fatal("refused call tainted run")
	}
	r := s.tokens[hash(token)]
	for i := range MaxLimitKeys {
		r.totals[fmt.Sprint(i)] = 1
	}
	check(token, Call{Tool: "read", Taint: true, Limit: limit}, ErrFull)
	clear(r.totals)
	size := r.size
	r.size = MaxFileSize - EndHeadroom
	check(token, Call{Tool: "read", Taint: true, Limit: limit}, ErrFull)
	r.size = size
	must(t, s.Admit(token, Call{Tool: "read", Taint: true}))
	check(token, Call{Tool: "read", Untainted: true, Limit: limit}, ErrTainted)
	// Check precedence when several rule checks could refuse the same call.
	check(token, Call{Tool: "other", Seen: []Value{remembered("kind", "missing")}, Untainted: true, Limit: limit}, ErrDenied)
	check(token, Call{Tool: "read", Seen: []Value{remembered("kind", "missing")}, Untainted: true, Limit: limit}, ErrNotSeen)
	check(token, Call{Tool: "read", Untainted: true, Limit: &Limit{Key: "key", Amount: 2, Max: 1}}, ErrTainted)
	before, err := os.ReadFile(path)
	must(t, err)
	must(t, s.Admit(token, Call{Tool: "read", Taint: true}))
	must(t, s.Admit(token, Call{Tool: "read"}))
	must(t, s.Remember(token, nil))
	after, err := os.ReadFile(path)
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("no-op wrote data")
	}
	must(t, s.Admit(token, Call{Tool: "read", Taint: true, Limit: limit}))
}

func TestRememberBatch(t *testing.T) {
	t.Parallel()
	s := openTest(t)
	token, info := startTest(t, s)
	values := make([]Value, 500)
	for i := range values {
		values[i] = Value{Kind: "order", JSON: fmt.Sprint(i)}
	}
	real := s.ops
	writes, syncs := 0, 0
	s.ops.write = func(f *os.File, data []byte) (int, error) {
		writes++
		return real.write(f, data)
	}
	s.ops.sync = func(f *os.File) error {
		syncs++
		if len(s.tokens[hash(token)].seen) != 0 {
			t.Error("seen updated before sync")
		}
		return real.sync(f)
	}
	must(t, s.Remember(token, append(append([]Value(nil), values...), values...)))
	if writes != 1 || syncs != 1 {
		t.Fatal("batch required more than one write and sync")
	}
	s.ops = real
	must(t, s.Remember(token, values))
	must(t, s.Close())
	s, err := Open(s.dir, time.Hour)
	must(t, err)
	defer s.Close()
	for _, v := range values {
		must(t, s.Admit(token, Call{Tool: "read", Seen: []Value{v}}))
	}
	if err := s.Admit(token, Call{Tool: "read", Seen: []Value{remembered("order", "1")}}); !errors.Is(err, ErrNotSeen) {
		t.Fatal("string matched number")
	}
	other, _ := startTest(t, s)
	if err := s.Admit(other, Call{Tool: "read", Seen: values[:1]}); !errors.Is(err, ErrNotSeen) {
		t.Fatal("value crossed runs")
	}
	must(t, s.Remember(token, []Value{values[1], remembered("order", "1"), remembered("order", "1")}))
	must(t, s.Admit(token, Call{Tool: "read", Seen: []Value{values[1], remembered("order", "1")}}))
	path := filepath.Join(s.dir, info.ID+".run")
	before, err := os.ReadFile(path)
	must(t, err)
	if err := s.Remember(token, []Value{remembered("new", "value"), {Kind: "kind", JSON: "invalid"}}); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid batch accepted")
	}
	after, err := os.ReadFile(path)
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("partial batch saved")
	}
	must(t, s.End(token))
	if err := s.Remember(token, nil); !errors.Is(err, ErrNoRun) {
		t.Fatal("empty remember accepted ended run")
	}
}

func TestRememberBatchBounds(t *testing.T) {
	t.Parallel()
	for _, bound := range []string{"count", "file"} {
		t.Run(bound, func(t *testing.T) {
			t.Parallel()
			s := openTest(t)
			token, info := startTest(t, s)
			r := s.tokens[hash(token)]
			if bound == "count" {
				for i := range MaxSeenValues - 1 {
					r.seen[Value{Kind: "kind", JSON: fmt.Sprint(i)}] = true
				}
			} else {
				r.size = MaxFileSize - EndHeadroom
			}
			before, err := os.ReadFile(filepath.Join(s.dir, info.ID+".run"))
			must(t, err)
			count := len(r.seen)
			if err := s.Remember(token, []Value{remembered("new", "a"), remembered("new", "b")}); !errors.Is(err, ErrFull) {
				t.Fatal("batch exceeded bound")
			}
			after, err := os.ReadFile(filepath.Join(s.dir, info.ID+".run"))
			must(t, err)
			if len(r.seen) != count || !bytes.Equal(before, after) {
				t.Fatal("partial batch saved at bound")
			}
			if bound == "count" {
				v := remembered("new", "a")
				must(t, s.Remember(token, []Value{v, v}))
				must(t, s.Remember(token, []Value{v}))
				if len(r.seen) != MaxSeenValues {
					t.Fatal("duplicate consumed capacity")
				}
			}
			must(t, s.Remember(token, nil))
		})
	}
}

func TestCombinedAdmissionFailures(t *testing.T) {
	t.Parallel()
	line, err := encodeEntry(entry{Seq: 2, Type: "admit", Taint: true, Key: "key", Amount: 1})
	must(t, err)
	for cut := 0; cut <= len(line)+1; cut++ {
		t.Run(fmt.Sprint(cut), func(t *testing.T) {
			t.Parallel()
			s := openTest(t)
			token, _ := startTest(t, s)
			real := s.ops
			if cut <= len(line) {
				s.ops.write = func(f *os.File, data []byte) (int, error) {
					n, err := real.write(f, data[:cut])
					if err != nil {
						return n, err
					}
					return n, errors.New("injected write failure")
				}
			} else {
				s.ops.sync = func(*os.File) error { return errors.New("injected sync failure") }
			}
			if err := s.Admit(token, Call{Tool: "read", Taint: true, Limit: &Limit{Key: "key", Amount: 1, Max: 1}}); err == nil {
				t.Fatal("injected failure ignored")
			}
			r := s.tokens[hash(token)]
			if r.taint || r.totals["key"] != 0 {
				t.Fatal("failed admission changed memory")
			}
			allRefuse(t, s, token)
			_ = s.Close()
			reopened, err := Open(s.dir, time.Hour)
			must(t, err)
			defer reopened.Close()
			assertCombined(t, reopened, token)
		})
	}
}

func assertCombined(t *testing.T, s *Store, token string) {
	t.Helper()
	total, err := s.Total(token, "key")
	must(t, err)
	taint, err := s.Tainted(token)
	must(t, err)
	if total < 0 || total > 1 || taint != (total == 1) {
		t.Fatal("taint and reservation separated")
	}
}
