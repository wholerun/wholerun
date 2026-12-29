package state

import (
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCallCountSharedAndReset(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "state")
	s, err := Open(dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	token, _, err := s.Start("private-counter-principal", []string{"tool"})
	if err != nil {
		t.Fatal(err)
	}
	child, _, err := s.Child(token, []string{"tool"})
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := s.Start("private-counter-other", []string{"tool"})
	if err != nil {
		t.Fatal(err)
	}
	var allowed, first atomic.Int64
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			acting := token
			if i%2 == 0 {
				acting = child
			}
			full, err := s.CountCall(acting, 3)
			if full {
				first.Add(1)
			}
			if err == nil {
				allowed.Add(1)
			} else if !errors.Is(err, ErrFull) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if allowed.Load() != 3 || first.Load() != 1 {
		t.Fatal("counter did not share root bound")
	}
	if full, err := s.CountCall(other, 3); full || err != nil {
		t.Fatal("other run affected")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if full, err := s.CountCall(child, 3); full || err != nil {
		t.Fatal("counter survived restart")
	}
}
