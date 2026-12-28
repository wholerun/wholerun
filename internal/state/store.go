package state

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Bounds keep one run's storage and replay work finite (R17).
const (
	MaxRoots      = 1000
	MaxTools      = 1000
	MaxNameBytes  = 256
	MaxValueBytes = 1024
	MaxLimitKeys  = 10000
	MaxSeenValues = 10000
	MaxChildren   = 100
	MaxDepth      = 8
	MaxFileSize   = 16 << 20
	// Each of the at most 100 children can still append its end entry at capacity.
	EndHeadroom = MaxChildren * 256
)

// fileOps lets tests fail durable writes at each required boundary (R14a).
type fileOps struct {
	write   func(*os.File, []byte) (int, error)
	sync    func(*os.File) error
	remove  func(string) error
	dirSync func() error
}

// node holds one token identity and its place in the run tree.
type node struct {
	info   Info
	hash   string
	parent *node
	depth  int
	ended  bool
}

// seenKey preserves both the rule kind and the exact remembered value (R13).
type seenKey struct {
	kind, value string
}

// run owns the shared state and append lock for a whole tree (R5, R14).
type run struct {
	mu     sync.Mutex
	nodes  map[string]*node
	hashes map[string]bool
	root   *node
	totals map[string]int64
	seen   map[seenKey]bool
	taint  bool
	seq    uint64
	size   int64
	file   *os.File
	dead   bool
}

// Store serializes each run separately and refuses all work after uncertain I/O (R14a).
type Store struct {
	mu       sync.Mutex
	dir      string
	lifetime time.Duration
	roots    map[string]*run
	tokens   map[string]*run
	poison   error
	closed   bool
	lock     *os.File
	clock    func() time.Time
	ops      fileOps
}

func validateString(s string, max int) error {
	if s == "" || !utf8.ValidString(s) {
		return ErrInvalid
	}
	if len(s) > max {
		return ErrInvalid
	}
	return nil
}

func hash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func toolsList(tools []string) ([]string, error) {
	if len(tools) == 0 || len(tools) > MaxTools {
		return nil, ErrInvalid
	}
	out := append([]string(nil), tools...)
	for _, t := range out {
		if err := validateString(t, MaxNameBytes); err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	out = slices.Compact(out)
	return out, nil
}

func subset(a, b []string) bool {
	for _, s := range a {
		i := sort.SearchStrings(b, s)
		if i == len(b) || b[i] != s {
			return false
		}
	}
	return true
}

func validID(s string) bool {
	if len(s) != 26 {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= '2' && c <= '7') {
			return false
		}
	}
	return true
}

func validHash(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && strings.ToLower(s) == s
}

func copyInfo(n *node) Info {
	v := n.info
	v.Tools = append([]string(nil), v.Tools...)
	return v
}

func (s *Store) status() error {
	if s.poison != nil {
		return s.poison
	}
	if s.closed {
		return errors.New("store is closed")
	}
	return nil
}

func (s *Store) fail(err error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failLocked(err)
}

func (s *Store) failLocked(_ error) error {
	if s.poison == nil {
		// Filesystem errors can contain supplied paths; keep the public error fixed (R18).
		s.poison = errors.New("state I/O failed")
	}
	return s.poison
}

// Err reports whether uncertain storage has stopped the store (R14a).
func (s *Store) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status()
}

// Close releases the directory lock after all operations in flight finish.
func (s *Store) Close() error {
	s.mu.Lock()
	if s.closed {
		err := s.poison
		s.mu.Unlock()
		return err
	}
	s.closed = true
	runs := make([]*run, 0, len(s.roots))
	for _, r := range s.roots {
		runs = append(runs, r)
	}
	s.mu.Unlock()
	var err error
	for _, r := range runs {
		r.mu.Lock()
		if r.file != nil {
			err = errors.Join(err, r.file.Close())
			r.file = nil
		}
		r.mu.Unlock()
	}
	// Explicit unlock also releases a descriptor briefly inherited by a concurrent fork.
	err = errors.Join(err, unlockDirectory(s.lock), s.lock.Close())
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.failLocked(err)
	}
	return s.poison
}

// Start durably creates a root before returning its bearer token (R14b).
func (s *Store) Start(principal string, tools []string) (string, Info, error) {
	if err := s.Err(); err != nil {
		return "", Info{}, err
	}
	if err := validateString(principal, MaxNameBytes); err != nil {
		return "", Info{}, err
	}
	ts, err := toolsList(tools)
	if err != nil {
		return "", Info{}, err
	}
	token, id := rand.Text(), rand.Text()
	s.mu.Lock()
	if len(s.roots) >= MaxRoots {
		s.mu.Unlock()
		if err = s.Sweep(); err != nil {
			return "", Info{}, err
		}
		s.mu.Lock()
	}
	defer s.mu.Unlock()
	if err = s.status(); err != nil {
		return "", Info{}, err
	}
	if len(s.roots) >= MaxRoots {
		return "", Info{}, ErrFull
	}
	expires := s.clock().Round(0).Add(s.lifetime)
	e := entry{
		Seq:       1,
		Type:      "run",
		ID:        id,
		Principal: principal,
		Tools:     ts,
		Hash:      hash(token),
		Expires:   expires,
	}
	r := newRun()
	if err = r.apply(e); err != nil {
		return "", Info{}, err
	}
	line, err := encodeEntry(e)
	if err != nil {
		return "", Info{}, err
	}
	// Creation and deletion hold the store lock across sync to make root count and indexes atomic.
	f, err := os.OpenFile(filepath.Join(s.dir, id+".run"), os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0600)
	if err != nil {
		return "", Info{}, s.failLocked(errors.New("create failed"))
	}
	r.file = f
	n, err := s.ops.write(f, line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = s.ops.sync(f)
	}
	if err == nil {
		err = s.ops.dirSync()
	}
	if err != nil {
		_ = f.Close()
		return "", Info{}, s.failLocked(err)
	}
	r.size = int64(len(line))
	s.roots[id] = r
	s.tokens[e.Hash] = r
	return token, copyInfo(r.root), nil
}

func (s *Store) acquire(token string) (*run, *node, error) {
	h := hash(token)
	s.mu.Lock()
	err := s.status()
	r := s.tokens[h]
	s.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	if r == nil {
		return nil, nil, ErrNoRun
	}
	r.mu.Lock()
	s.mu.Lock()
	err = s.status()
	now := s.clock().Round(0)
	s.mu.Unlock()
	if err != nil {
		r.mu.Unlock()
		return nil, nil, err
	}
	var n *node
	for _, v := range r.nodes {
		if v.hash == h {
			n = v
			break
		}
	}
	if r.dead || n == nil {
		r.mu.Unlock()
		return nil, nil, ErrNoRun
	}
	if !now.Before(r.root.info.Expires) {
		err = s.deleteRun(r)
		r.mu.Unlock()
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, ErrNoRun
	}
	if n.ended {
		r.mu.Unlock()
		return nil, nil, ErrNoRun
	}
	return r, n, nil
}

func (s *Store) append(r *run, e entry) error {
	e.Seq = r.seq + 1
	line, err := encodeEntry(e)
	if err != nil {
		return err
	}
	bound := int64(MaxFileSize - EndHeadroom)
	if e.Type == "end" {
		bound = MaxFileSize
	}
	if r.size+int64(len(line)) > bound {
		return ErrFull
	}
	n, err := s.ops.write(r.file, line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = s.ops.sync(r.file)
	}
	if err != nil {
		return s.fail(err)
	}
	// All callers validate before appending; memory changes only after durable I/O.
	if err = r.apply(e); err != nil {
		return s.fail(errors.New("invalid committed transition"))
	}
	r.size += int64(len(line))
	return nil
}

// Child narrows tools and shares its root's lifetime and state (R3, R4b).
func (s *Store) Child(token string, tools []string) (string, Info, error) {
	r, n, err := s.acquire(token)
	if err != nil {
		return "", Info{}, err
	}
	defer r.mu.Unlock()
	ts, err := toolsList(tools)
	if err != nil {
		return "", Info{}, err
	}
	if !subset(ts, n.info.Tools) {
		return "", Info{}, ErrDenied
	}
	if n.depth >= MaxDepth || len(r.nodes)-1 >= MaxChildren {
		return "", Info{}, ErrFull
	}
	child, id := rand.Text(), rand.Text()
	e := entry{
		Type:   "child",
		ID:     id,
		Parent: n.info.ID,
		Tools:  ts,
		Hash:   hash(child),
	}
	if err = s.append(r, e); err != nil {
		return "", Info{}, err
	}
	s.mu.Lock()
	s.tokens[e.Hash] = r
	s.mu.Unlock()
	return child, copyInfo(r.nodes[id]), nil
}

// Lookup returns a live token's authority, deleting expired roots (R4a).
func (s *Store) Lookup(token string) (Info, error) {
	r, n, err := s.acquire(token)
	if err != nil {
		return Info{}, err
	}
	defer r.mu.Unlock()
	return copyInfo(n), nil
}

func (s *Store) deleteRun(r *run) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.status(); err != nil {
		return err
	}
	r.dead = true
	delete(s.roots, r.root.info.ID)
	for _, n := range r.nodes {
		delete(s.tokens, n.hash)
	}
	if r.file != nil {
		err := r.file.Close()
		r.file = nil
		if err != nil {
			return s.failLocked(err)
		}
	}
	if err := s.ops.remove(filepath.Join(s.dir, r.root.info.ID+".run")); err != nil {
		return s.failLocked(err)
	}
	if err := s.ops.dirSync(); err != nil {
		return s.failLocked(err)
	}
	return nil
}

// End revokes a subtree without returning its reservations (R4b, R14b).
func (s *Store) End(token string) error {
	r, n, err := s.acquire(token)
	if err != nil {
		return err
	}
	defer r.mu.Unlock()
	if n == r.root {
		return s.deleteRun(r)
	}
	return s.append(r, entry{Type: "end", ID: n.info.ID})
}

// Sweep permanently removes roots whose absolute expiry has passed (R4a).
func (s *Store) Sweep() error {
	s.mu.Lock()
	if err := s.status(); err != nil {
		s.mu.Unlock()
		return err
	}
	runs := make([]*run, 0, len(s.roots))
	for _, r := range s.roots {
		runs = append(runs, r)
	}
	s.mu.Unlock()
	for _, r := range runs {
		r.mu.Lock()
		s.mu.Lock()
		err := s.status()
		now := s.clock().Round(0)
		s.mu.Unlock()
		if err == nil && !r.dead && !now.Before(r.root.info.Expires) {
			err = s.deleteRun(r)
		}
		r.mu.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

// Reserve checks and counts a positive amount atomically across a tree (R5).
func (s *Store) Reserve(token, key string, amount, max int64) error {
	r, _, err := s.acquire(token)
	if err != nil {
		return err
	}
	defer r.mu.Unlock()
	if err = validateString(key, MaxValueBytes); err != nil {
		return err
	}
	if amount <= 0 || max <= 0 {
		return ErrInvalid
	}
	total := r.totals[key]
	if amount > max || total > max-amount {
		return ErrDenied
	}
	if _, ok := r.totals[key]; !ok && len(r.totals) >= MaxLimitKeys {
		return ErrFull
	}
	return s.append(r, entry{Type: "reserve", Key: key, Amount: amount})
}

// Total reads the reservations shared by a root and all its descendants.
func (s *Store) Total(token, key string) (int64, error) {
	r, _, err := s.acquire(token)
	if err != nil {
		return 0, err
	}
	defer r.mu.Unlock()
	if err = validateString(key, MaxValueBytes); err != nil {
		return 0, err
	}
	return r.totals[key], nil
}

// Taint durably marks the whole tree before an untrusted read (R12, R14).
func (s *Store) Taint(token string) error {
	r, _, err := s.acquire(token)
	if err != nil {
		return err
	}
	defer r.mu.Unlock()
	if r.taint {
		return nil
	}
	return s.append(r, entry{Type: "taint"})
}

// Tainted reads the shared, irreversible taint bit.
func (s *Store) Tainted(token string) (bool, error) {
	r, _, err := s.acquire(token)
	if err != nil {
		return false, err
	}
	defer r.mu.Unlock()
	return r.taint, nil
}

// Remember persists an allowed value before releasing its result (R14).
func (s *Store) Remember(token, kind, value string) error {
	r, _, err := s.acquire(token)
	if err != nil {
		return err
	}
	defer r.mu.Unlock()
	if err = validateString(kind, MaxValueBytes); err != nil {
		return err
	}
	if err = validateString(value, MaxValueBytes); err != nil {
		return err
	}
	if r.seen[seenKey{kind, value}] {
		return nil
	}
	if len(r.seen) >= MaxSeenValues {
		return ErrFull
	}
	return s.append(r, entry{Type: "seen", Kind: kind, Value: value})
}

// Seen checks values shared by the tree, including ended descendants (R4b).
func (s *Store) Seen(token, kind, value string) (bool, error) {
	r, _, err := s.acquire(token)
	if err != nil {
		return false, err
	}
	defer r.mu.Unlock()
	if err = validateString(kind, MaxValueBytes); err != nil {
		return false, err
	}
	if err = validateString(value, MaxValueBytes); err != nil {
		return false, err
	}
	return r.seen[seenKey{kind, value}], nil
}
