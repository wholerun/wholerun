//go:build darwin || linux || freebsd || netbsd || openbsd || dragonfly

package state

import (
	"os"
	"syscall"
)

const supported = true

func lockDirectory(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

func unlockDirectory(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
