package state

import (
	"errors"
	"fmt"
	"hash/crc32"
	"math"
	"strconv"
	"strings"
	"time"

	"wholerun.dev/internal/strictjson"
)

// entry is one checksummed transition in the append-only run file (R14).
type entry struct {
	Seq       uint64    `json:"seq"`
	Type      string    `json:"type"`
	ID        string    `json:"id,omitempty"`
	Principal string    `json:"principal,omitempty"`
	Tools     []string  `json:"tools,omitempty"`
	Hash      string    `json:"hash,omitempty"`
	Expires   time.Time `json:"expires,omitzero"`
	Parent    string    `json:"parent,omitempty"`
	Key       string    `json:"key,omitempty"`
	Amount    int64     `json:"amount,omitempty"`
	Taint     bool      `json:"taint,omitempty"`
	Values    []Value   `json:"values,omitempty"`
}

// entryFields lists the exact required fields beyond seq and type for each entry.
// Rejecting missing and extra fields keeps replay independent of zero values.
var entryFields = map[string]string{
	"run":   "id principal tools hash expires",
	"child": "id parent tools hash",
	"end":   "id",
	"admit": "",
	"seen":  "values",
}

var crcTable = crc32.MakeTable(crc32.Castagnoli)
var errDamage = errors.New("damaged state")

// errChecksum means an entry was not written whole. Only that can excuse an
// unterminated last entry (R16).
var errChecksum = errors.New("checksum does not match")

func newRun() *run {
	return &run{
		nodes:  make(map[string]*node),
		hashes: make(map[string]bool),
		totals: make(map[string]int64),
		seen:   make(map[Value]bool),
	}
}

func encodeEntry(e entry) ([]byte, error) {
	b, err := strictjson.Encode(e)
	if err != nil {
		return nil, err
	}
	return []byte(fmt.Sprintf("%08x %s\n", crc32.Checksum(b, crcTable), b)), nil
}

func parseEntry(line []byte) (entry, error) {
	var e entry
	if len(line) < 10 || line[8] != ' ' {
		return e, errChecksum
	}
	sum, err := strconv.ParseUint(string(line[:8]), 16, 32)
	if err != nil || uint32(sum) != crc32.Checksum(line[9:], crcTable) {
		return e, errChecksum
	}
	if err = strictjson.Into(line[9:], &e); err != nil {
		return e, errDamage
	}
	v, err := strictjson.Decode(line[9:])
	if err != nil {
		return e, errDamage
	}
	m, ok := v.(map[string]any)
	if !ok {
		return e, errDamage
	}
	list, ok := entryFields[e.Type]
	if !ok {
		return e, errDamage
	}
	if e.Type == "admit" {
		if _, ok := m["taint"]; ok {
			list += "taint "
		}
		_, key := m["key"]
		_, amount := m["amount"]
		if key != amount || (!key && !e.Taint) || (key && e.Key == "") {
			return e, errDamage
		}
		if key {
			list += "key amount"
		}
		if _, ok := m["taint"]; ok && !e.Taint {
			return e, errDamage
		}
	}
	allowed := strings.Fields("seq type " + list)
	if len(m) != len(allowed) {
		return e, errDamage
	}
	for _, key := range allowed {
		if m[key] == nil {
			return e, errDamage
		}
	}
	if e.Type == "seen" {
		values, ok := m["values"].([]any)
		if !ok {
			return e, errDamage
		}
		for _, v := range values {
			fields, ok := v.(map[string]any)
			if !ok || len(fields) != 2 || fields["kind"] == nil || fields["json"] == nil {
				return e, errDamage
			}
		}
	}
	return e, nil
}

// apply is used both after durable appends and during replay, so transitions agree.
func (r *run) apply(e entry) error {
	if e.Seq != r.seq+1 || e.Seq == 0 {
		return errDamage
	}
	if r.root == nil && e.Type != "run" {
		return errDamage
	}
	switch e.Type {
	case "run", "child":
		if !validID(e.ID) || !validHash(e.Hash) || r.nodes[e.ID] != nil || r.hashes[e.Hash] {
			return errDamage
		}
		ts, err := toolsList(e.Tools)
		if err != nil || len(ts) != len(e.Tools) {
			return errDamage
		}
		for i := range ts {
			if ts[i] != e.Tools[i] {
				return errDamage
			}
		}
		n := &node{
			hash: e.Hash,
			info: Info{ID: e.ID, Tools: ts},
		}
		if e.Type == "run" {
			if r.root != nil || validateString(e.Principal, MaxNameBytes) != nil || e.Expires.IsZero() {
				return errDamage
			}
			n.info.RootID = e.ID
			n.info.Principal = e.Principal
			n.info.Expires = e.Expires
			r.root = n
		} else {
			p := r.nodes[e.Parent]
			if p == nil || p.ended || p.depth >= MaxDepth || len(r.nodes)-1 >= MaxChildren || !subset(ts, p.info.Tools) {
				return errDamage
			}
			n.parent = p
			n.depth = p.depth + 1
			n.info.RootID = r.root.info.ID
			n.info.Principal = p.info.Principal
			n.info.Expires = p.info.Expires
		}
		r.nodes[e.ID] = n
		r.hashes[e.Hash] = true
	case "end":
		n := r.nodes[e.ID]
		if n == nil || n == r.root || n.ended {
			return errDamage
		}
		for _, c := range r.nodes {
			for p := c; p != nil; p = p.parent {
				if p == n {
					c.ended = true
					break
				}
			}
		}
	case "admit":
		if (!e.Taint && e.Key == "") || (e.Taint && r.taint) {
			return errDamage
		}
		if e.Key != "" {
			if validateString(e.Key, MaxValueBytes) != nil || e.Amount <= 0 || r.totals[e.Key] > math.MaxInt64-e.Amount {
				return errDamage
			}
			if _, ok := r.totals[e.Key]; !ok && len(r.totals) >= MaxLimitKeys {
				return errDamage
			}
		} else if e.Amount != 0 {
			return errDamage
		}
		if e.Key != "" {
			r.totals[e.Key] += e.Amount
		}
		r.taint = r.taint || e.Taint
	case "seen":
		if len(e.Values) == 0 || len(e.Values) > MaxSeenValues-len(r.seen) {
			return errDamage
		}
		added := make(map[Value]bool, len(e.Values))
		for _, v := range e.Values {
			if validateValue(v) != nil || r.seen[v] || added[v] {
				return errDamage
			}
			added[v] = true
		}
		for _, v := range e.Values {
			r.seen[v] = true
		}
	default:
		return errDamage
	}
	r.seq = e.Seq
	return nil
}
