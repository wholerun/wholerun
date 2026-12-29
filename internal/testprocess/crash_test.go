package testprocess

import (
	"os/exec"
	"testing"
)

func TestDiedBeforeRunning(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		command string
		want    bool
	}{
		{"exit 66", true}, {"kill -SEGV $$", true},
		{"printf output; exit 66", false}, {"printf output >&2; exit 66", false},
		{"exit 1", false}, {"kill -KILL $$", false}, {"exit 0", false},
	} {
		t.Run(tc.command, func(t *testing.T) {
			t.Parallel()
			cmd := exec.Command("sh", "-c", tc.command)
			output, _ := cmd.CombinedOutput()
			if cmd.ProcessState == nil {
				t.Fatal("child did not start")
			}
			if got := DiedBeforeRunning(cmd, string(output)); got != tc.want {
				t.Fatalf("retry = %v, want %v", got, tc.want)
			}
		})
	}
}
