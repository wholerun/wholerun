package state

import (
	"errors"
	"time"
)

// Errors callers can match. Every other error means state could not be saved,
// and the store refuses all further work until it is reopened (R14a).
var (
	ErrNoRun   = errors.New("no live run for this token")      // unknown, ended, or expired
	ErrDenied  = errors.New("not allowed")                     // wider tools, or over a limit
	ErrFull    = errors.New("a bound on stored state is full") // R17
	ErrInvalid = errors.New("invalid value")
)

// Info describes one live run or sub-agent. It never contains a token.
type Info struct {
	ID        string // random, safe to log
	RootID    string // ID of the root run; equal to ID for a root
	Principal string
	Tools     []string // sorted, no duplicates
	Expires   time.Time
}
