//go:build !darwin && !linux && !freebsd && !netbsd && !openbsd && !dragonfly

package state

import (
	"strings"
	"testing"
	"time"
)

func TestUnsupportedPlatform(t *testing.T) {
	t.Parallel()
	if _, err := Open(t.TempDir(), time.Hour); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatal("unsupported platform accepted")
	}
}
