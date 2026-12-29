// Package testprocess identifies silent failures before a test child runs.
package testprocess

import (
	"os/exec"
	"syscall"
)

// DiedBeforeRunning matches the race detector's occasional fork failure.
// Any output excludes a retry so real program failures remain visible.
func DiedBeforeRunning(cmd *exec.Cmd, output string) bool {
	status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	crashed := ok && (status.Signaled() && status.Signal() == syscall.SIGSEGV || status.ExitStatus() == 66)
	return crashed && output == ""
}
