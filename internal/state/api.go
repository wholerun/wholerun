package state

import (
	"errors"
	"time"
)

// Errors callers can match. Every other error means state could not be saved,
// and the store refuses all further work until it is reopened (R14a).
var (
	ErrNoRun   = errors.New("no live run for this token") // unknown, ended, or expired
	ErrDenied  = errors.New("not allowed")                // tool or child tools exceed the token
	ErrNotSeen = errors.New("required value not remembered")
	ErrTainted = errors.New("run is tainted")
	ErrLimit   = errors.New("limit exceeded")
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

// Value preserves a remembered value's kind and strict JSON encoding (R13).
type Value struct {
	Kind string `json:"kind"`
	JSON string `json:"json"`
}

// Limit reserves Amount under Key, never beyond Max (R5).
type Limit struct {
	Key         string
	Amount, Max int64
}

// Call holds every check and mutation needed before sending one tool call.
type Call struct {
	Tool      string
	Seen      []Value
	Untainted bool
	Taint     bool
	Limit     *Limit
}
