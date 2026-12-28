//go:build !darwin && !linux && !freebsd && !netbsd && !openbsd && !dragonfly

package state

import (
	"errors"
	"os"
)

const supported = false

func lockDirectory(*os.File) error {
	return errors.New("platform is unsupported")
}

func unlockDirectory(*os.File) error {
	return errors.New("platform is unsupported")
}
