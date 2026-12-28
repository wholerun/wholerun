//go:build darwin || linux || freebsd || netbsd || openbsd || dragonfly

package state

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"hash/crc32"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"wholerun.dev/internal/strictjson"
)

func history(t *testing.T) (string, []byte, []entry) {
	t.Helper()
	s := openTest(t)
	token, info := startTest(t, s)
	must(t, s.Admit(token, Call{Tool: "read", Limit: &Limit{Key: "key", Amount: 2, Max: 10}}))
	must(t, s.Admit(token, Call{Tool: "read", Taint: true}))
	must(t, s.Remember(token, []Value{remembered("kind", "value")}))
	must(t, s.Close())
	b, err := os.ReadFile(filepath.Join(s.dir, info.ID+".run"))
	must(t, err)
	var entries []entry
	for _, line := range bytes.Split(bytes.TrimSuffix(b, []byte{'\n'}), []byte{'\n'}) {
		e, err := parseEntry(line)
		must(t, err)
		entries = append(entries, e)
	}
	return info.ID + ".run", b, entries
}

func encoded(t *testing.T, es []entry) []byte {
	t.Helper()
	var b []byte
	for _, e := range es {
		line, err := encodeEntry(e)
		must(t, err)
		b = append(b, line...)
	}
	return b
}

func install(t *testing.T, name string, b []byte) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	must(t, os.Mkdir(dir, 0700))
	must(t, os.WriteFile(filepath.Join(dir, name), b, 0600))
	return dir
}

func TestEveryCutAndFlip(t *testing.T) {
	t.Parallel()
	name, data, _ := history(t)
	dir := install(t, name, nil)
	path := filepath.Join(dir, name)
	for cut := 0; cut <= len(data); cut++ {
		must(t, os.WriteFile(path, data[:cut], 0600))
		s, err := Open(dir, time.Hour)
		must(t, err)
		if len(s.roots) > 0 {
			r := s.roots[name[:len(name)-4]]
			if r == nil || r.seq < 1 || r.seq > 4 || r.totals["key"] > 2 {
				t.Fatalf("invalid prefix at %d", cut)
			}
		}
		must(t, s.Close())
		b, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		must(t, err)
		if len(b) > 0 && b[len(b)-1] != '\n' {
			t.Fatal("tail not repaired")
		}
		p, err := readRun(name, b)
		must(t, err)
		if p.cut != -1 {
			t.Fatal("repair not stable")
		}
	}
	for i := range data {
		b := bytes.Clone(data)
		b[i] ^= 1
		must(t, os.WriteFile(path, b, 0600))
		s, err := Open(dir, time.Hour)
		if err != nil {
			continue
		}
		r := s.roots[name[:len(name)-4]]
		if r == nil || r.totals["key"] != 2 || !r.taint || !r.seen[remembered("kind", "value")] {
			s.Close()
			t.Fatalf("corruption lost committed history at byte %d", i)
		}
		must(t, s.Close())
	}
	// Every possible damaged final newline still preserves the complete entry.
	for c := 0; c < 256; c++ {
		b := bytes.Clone(data)
		b[len(b)-1] = byte(c)
		p, err := readRun(name, b)
		must(t, err)
		if p.r.seq != 4 {
			t.Fatalf("final terminator %d lost entry", c)
		}
	}
}

func TestDamage(t *testing.T) {
	t.Parallel()
	name, _, es := history(t)
	cases := map[string]func() []byte{
		"crc": func() []byte {
			b := encoded(t, es)
			b[0] ^= 1
			return b
		},
		"sequence": func() []byte {
			x := append([]entry(nil), es...)
			x[1].Seq++
			return encoded(t, x)
		},
		"missing": func() []byte {
			return encoded(t, append(append([]entry(nil), es[:1]...), es[2:]...))
		},
		"unknown-type": func() []byte {
			x := append([]entry(nil), es...)
			x[1].Type = "other"
			return encoded(t, x)
		},
		"unknown-field": func() []byte {
			b, _ := strictjson.Encode(es[0])
			b = append(b[:len(b)-1], []byte(`,"other":true}`)...)
			return []byte(fmt.Sprintf("%08x %s\n", checksum(b), b))
		},
		"filename": func() []byte {
			x := append([]entry(nil), es...)
			x[0].ID = rand.Text()
			return encoded(t, x)
		},
		"negative": func() []byte {
			x := append([]entry(nil), es...)
			x[1].Amount = -1
			return encoded(t, x)
		},
		"zero": func() []byte {
			x := append([]entry(nil), es...)
			x[1].Amount = 0
			return encoded(t, x)
		},
		"overflow": func() []byte {
			x := append([]entry(nil), es[:2]...)
			x[1].Amount = math.MaxInt64
			x = append(x, entry{Seq: 3, Type: "admit", Key: "key", Amount: 1})
			return encoded(t, x)
		},
		"parent": func() []byte {
			return encoded(t, append(append([]entry(nil), es[:1]...), entry{Seq: 2, Type: "child", ID: rand.Text(), Parent: rand.Text(), Hash: hash("child"), Tools: []string{"read"}}))
		},
		"wider": func() []byte {
			return encoded(t, append(append([]entry(nil), es[:1]...), entry{Seq: 2, Type: "child", ID: rand.Text(), Parent: es[0].ID, Hash: hash("child"), Tools: []string{"other"}}))
		},
		"duplicate-id": func() []byte {
			return encoded(t, append(append([]entry(nil), es[:1]...), entry{Seq: 2, Type: "child", ID: es[0].ID, Parent: es[0].ID, Hash: hash("child"), Tools: []string{"read"}}))
		},
		"duplicate-hash": func() []byte {
			return encoded(t, append(append([]entry(nil), es[:1]...), entry{Seq: 2, Type: "child", ID: rand.Text(), Parent: es[0].ID, Hash: es[0].Hash, Tools: []string{"read"}}))
		},
		"unknown-end": func() []byte {
			return encoded(t, append(append([]entry(nil), es[:1]...), entry{Seq: 2, Type: "end", ID: rand.Text()}))
		},
		"end-root": func() []byte {
			return encoded(t, append(append([]entry(nil), es[:1]...), entry{Seq: 2, Type: "end", ID: es[0].ID}))
		},
		"extra-run": func() []byte {
			x := es[0]
			x.Seq = 2
			x.ID = rand.Text()
			x.Hash = hash("other")
			return encoded(t, []entry{es[0], x})
		},
		"duplicate-taint": func() []byte {
			return encoded(t, append(append([]entry(nil), es...), entry{Seq: 5, Type: "admit", Taint: true}))
		},
		"duplicate-seen": func() []byte {
			x := es[3]
			x.Seq = 5
			return encoded(t, append(append([]entry(nil), es...), x))
		},
	}
	for label, makeData := range cases {
		t.Run(label, func(t *testing.T) {
			b := makeData()
			dir := install(t, name, b)
			if s, err := Open(dir, time.Hour); err == nil {
				s.Close()
				t.Fatal("damage loaded")
			}
			after, err := os.ReadFile(filepath.Join(dir, name))
			must(t, err)
			if !bytes.Equal(b, after) {
				t.Fatal("damaged startup modified file")
			}
		})
	}
}

func checksum(b []byte) uint32 {
	return crc32.Checksum(b, crcTable)
}

func TestValidateBeforeRepair(t *testing.T) {
	t.Parallel()
	name, data, _ := history(t)
	dir := install(t, name, data[:len(data)-1])
	bad := rand.Text() + ".run"
	must(t, os.WriteFile(filepath.Join(dir, bad), []byte("invalid\n"), 0600))
	if s, err := Open(dir, time.Hour); err == nil {
		s.Close()
		t.Fatal("damaged second file loaded")
	}
	after, err := os.ReadFile(filepath.Join(dir, name))
	must(t, err)
	if !bytes.Equal(after, data[:len(data)-1]) {
		t.Fatal("repaired before validating all files")
	}
}

func TestReplayExpiry(t *testing.T) {
	t.Parallel()
	name, _, es := history(t)
	es[0].Expires = time.Now().Add(-time.Hour).Round(0)
	dir := install(t, name, encoded(t, es))
	s, err := Open(dir, time.Hour)
	must(t, err)
	defer s.Close()
	if len(s.roots) != 0 {
		t.Fatal("expired root loaded")
	}
	if _, err = os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
		t.Fatal("expired file remains")
	}
}

func FuzzReplay(f *testing.F) {
	root := entry{Seq: 1, Type: "run", ID: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", Principal: "account", Tools: []string{"read"}, Hash: hash("seed"), Expires: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)}
	var history []byte
	for _, e := range []entry{
		root,
		{Seq: 2, Type: "child", ID: "AAAAAAAAAAAAAAAAAAAAAAAAAA", Parent: root.ID, Tools: []string{"read"}, Hash: hash("child")},
		{Seq: 3, Type: "admit", Key: "key", Amount: 7, Taint: true},
		{Seq: 4, Type: "admit", Key: "key", Amount: 1},
		{Seq: 5, Type: "seen", Values: []Value{remembered("kind", "value"), {Kind: "kind", JSON: "1001"}, {Kind: "kind", JSON: `{"id":1001}`}}},
		{Seq: 6, Type: "end", ID: "AAAAAAAAAAAAAAAAAAAAAAAAAA"},
	} {
		line, err := strictjson.Encode(e)
		if err != nil {
			f.Fatal("cannot encode seed")
		}
		if len(history) > 0 {
			history = append(history, '\n')
		}
		history = append(history, line...)
		// Every prefix is a real history; exercise intact and damaged tails.
		for selector := uint8(0); selector < 8; selector++ {
			f.Add(bytes.Clone(history), selector)
		}
	}
	taint, err := strictjson.Encode(entry{Seq: 2, Type: "admit", Taint: true})
	if err != nil {
		f.Fatal("cannot encode taint seed")
	}
	start, err := strictjson.Encode(root)
	if err != nil {
		f.Fatal("cannot encode run seed")
	}
	f.Add(append(append(start, '\n'), taint...), uint8(0))
	f.Add([]byte("invalid"), uint8(0))
	f.Fuzz(func(t *testing.T, lines []byte, selector uint8) {
		if len(lines) > MaxFileSize {
			return
		}
		var data []byte
		parts := bytes.Split(lines, []byte{'\n'})
		for i, line := range parts {
			sum := checksum(line)
			// Keep checksum failures reachable without screening out JSON mutations.
			if selector&1 != 0 && i == int(selector>>3)%len(parts) {
				sum ^= 1
			}
			data = fmt.Appendf(data, "%08x %s\n", sum, line)
		}
		if selector&2 != 0 {
			data = data[:len(data)-1]
			if selector&4 != 0 {
				data = append(data, 'x') // Torn final newline (R16).
			}
		}
		name := root.ID + ".run"
		p, err := readRun(name, data)
		if err != nil {
			return
		}
		r := p.r
		if len(r.nodes) > MaxChildren+1 || len(r.totals) > MaxLimitKeys || len(r.seen) > MaxSeenValues || len(r.hashes) != len(r.nodes) {
			t.Fatal("replay exceeded state bounds")
		}
		for _, total := range r.totals {
			if total <= 0 {
				t.Fatal("nonpositive total")
			}
		}
		for v := range r.seen {
			if validateValue(v) != nil {
				t.Fatal("invalid remembered JSON")
			}
		}
		for _, n := range r.nodes {
			if n.depth < 0 || n.depth > MaxDepth || len(n.info.Tools) == 0 || len(n.info.Tools) > MaxTools {
				t.Fatal("replay exceeded node bounds")
			}
			if n.parent != nil && (!subset(n.info.Tools, n.parent.info.Tools) || n.depth != n.parent.depth+1) {
				t.Fatal("child widened access or has invalid depth")
			}
		}
		if p.cut >= 0 {
			if p.cut > int64(len(data)) {
				t.Fatal("invalid recovery cut")
			}
			data = data[:p.cut]
			if p.newline {
				data = append(data, '\n')
			}
		}
		after, err := readRun(name, data)
		must(t, err)
		if after.cut != -1 || after.newline || after.remove != p.remove || r.size != int64(len(data)) || after.r.size != r.size || !bytes.Equal(snapshot(t, r), snapshot(t, after.r)) {
			t.Fatal("replay changed after recovery")
		}
	})
}

func snapshot(t *testing.T, r *run) []byte {
	t.Helper()
	// Files and mutexes are process-local; compare only replayed logical state.
	// state contains only persisted fields for replay comparisons.
	type state struct {
		Seq     uint64
		Totals  map[string]int64
		Taint   bool
		Seen    map[string][]string
		Nodes   map[string]Info
		Ended   map[string]bool
		Parents map[string]string
		Hashes  map[string]string
	}
	x := state{Seq: r.seq, Totals: r.totals, Taint: r.taint, Seen: map[string][]string{}, Nodes: map[string]Info{}, Ended: map[string]bool{}, Parents: map[string]string{}, Hashes: map[string]string{}}
	for id, n := range r.nodes {
		x.Nodes[id] = n.info
		x.Ended[id] = n.ended
		x.Hashes[id] = n.hash
		if n.parent != nil {
			x.Parents[id] = n.parent.info.ID
		}
	}
	for k := range r.seen {
		x.Seen[k.Kind] = append(x.Seen[k.Kind], k.JSON)
	}
	for _, values := range x.Seen {
		sort.Strings(values)
	}
	b, err := strictjson.Encode(x)
	must(t, err)
	return b
}

func TestReplayBounds(t *testing.T) {
	t.Parallel()
	name, _, es := history(t)
	base := es[0]
	cases := map[string]func() []entry{
		"depth": func() []entry {
			x := []entry{base}
			parent := base.ID
			for i := 0; i <= MaxDepth; i++ {
				id := rand.Text()
				x = append(x, entry{Seq: uint64(i + 2), Type: "child", ID: id, Parent: parent, Hash: hash(fmt.Sprint(i)), Tools: []string{"read"}})
				parent = id
			}
			return x
		},
		"children": func() []entry {
			x := []entry{base}
			for i := 0; i <= MaxChildren; i++ {
				x = append(x, entry{Seq: uint64(i + 2), Type: "child", ID: rand.Text(), Parent: base.ID, Hash: hash(fmt.Sprint(i)), Tools: []string{"read"}})
			}
			return x
		},
		"tools": func() []entry {
			x := base
			x.Tools = make([]string, MaxTools+1)
			for i := range x.Tools {
				x.Tools[i] = fmt.Sprintf("%04d", i)
			}
			return []entry{x}
		},
		"principal": func() []entry {
			x := base
			x.Principal = strings.Repeat("p", MaxNameBytes+1)
			return []entry{x}
		},
		"tool-name": func() []entry {
			x := base
			x.Tools = []string{strings.Repeat("t", MaxNameBytes+1)}
			return []entry{x}
		},
		"empty-tools": func() []entry {
			x := base
			x.Tools = nil
			return []entry{x}
		},
		"keys": func() []entry {
			x := []entry{base}
			for i := 0; i <= MaxLimitKeys; i++ {
				x = append(x, entry{Seq: uint64(i + 2), Type: "admit", Key: fmt.Sprint(i), Amount: 1})
			}
			return x
		},
		"seen": func() []entry {
			x := []entry{base}
			for i := 0; i <= MaxSeenValues; i++ {
				x = append(x, entry{Seq: uint64(i + 2), Type: "seen", Values: []Value{remembered("kind", fmt.Sprint(i))}})
			}
			return x
		},
		"key-size": func() []entry {
			return []entry{base, {Seq: 2, Type: "admit", Key: strings.Repeat("k", MaxValueBytes+1), Amount: 1}}
		},
		"kind-size": func() []entry {
			return []entry{base, {Seq: 2, Type: "seen", Values: []Value{remembered(strings.Repeat("k", MaxValueBytes+1), "value")}}}
		},
		"value-size": func() []entry {
			return []entry{base, {Seq: 2, Type: "seen", Values: []Value{remembered("kind", strings.Repeat("v", MaxValueBytes+1))}}}
		},
		"unsorted": func() []entry {
			x := base
			x.Tools = []string{"write", "read"}
			return []entry{x}
		},
		"duplicate-tools": func() []entry {
			x := base
			x.Tools = []string{"read", "read"}
			return []entry{x}
		},
		"ended-parent": func() []entry {
			child := rand.Text()
			return []entry{base, {Seq: 2, Type: "child", ID: child, Parent: base.ID, Hash: hash("child"), Tools: []string{"read"}}, {Seq: 3, Type: "end", ID: child}, {Seq: 4, Type: "child", ID: rand.Text(), Parent: child, Hash: hash("grand"), Tools: []string{"read"}}}
		},
	}
	for label, makeEntries := range cases {
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			b := encoded(t, makeEntries())
			if _, err := readRun(name, b); err == nil {
				t.Fatal("replay bound accepted")
			}
		})
	}
	if _, err := readRun(name, make([]byte, MaxFileSize+1)); err == nil {
		t.Fatal("file bound accepted")
	}
}

func TestEndHeadroom(t *testing.T) {
	t.Parallel()
	s := openTest(t)
	token, info := startTest(t, s)
	child, _, err := s.Child(token, []string{"read"})
	must(t, err)
	path := filepath.Join(s.dir, info.ID+".run")
	must(t, s.Close())
	prefix, err := os.ReadFile(path)
	must(t, err)
	e := entry{Seq: 3, Type: "admit", Key: "key", Amount: 1}
	b, err := strictjson.Encode(e)
	must(t, err)
	padding := MaxFileSize - EndHeadroom - len(prefix) - 10 - len(b)
	b = append(b, bytes.Repeat([]byte{' '}, padding)...)
	line := []byte(fmt.Sprintf("%08x %s\n", checksum(b), b))
	must(t, os.WriteFile(path, append(prefix, line...), 0600))
	s, err = Open(s.dir, time.Hour)
	must(t, err)
	defer s.Close()
	if err = s.Admit(token, Call{Tool: "read", Taint: true}); !errors.Is(err, ErrFull) {
		t.Fatal("file capacity not enforced")
	}
	must(t, s.End(child))
	must(t, s.Close())
	s, err = Open(s.dir, time.Hour)
	must(t, err)
	defer s.Close()
	if _, err = s.Lookup(child); !errors.Is(err, ErrNoRun) {
		t.Fatal("end in headroom lost")
	}
	total, err := s.Total(token, "key")
	must(t, err)
	if total != 1 {
		t.Fatal("count lost at capacity")
	}
}

func TestCrossFileDuplicates(t *testing.T) {
	t.Parallel()
	name, data, es := history(t)
	for _, sameID := range []bool{false, true} {
		dir := install(t, name, data)
		other := es[0]
		other.ID = rand.Text()
		other.Hash = hash("other")
		var extra []entry
		if sameID {
			extra = []entry{other, {Seq: 2, Type: "child", ID: es[0].ID, Parent: other.ID, Tools: []string{"read"}, Hash: hash("child")}}
		} else {
			other.Hash = es[0].Hash
			extra = []entry{other}
		}
		must(t, os.WriteFile(filepath.Join(dir, other.ID+".run"), encoded(t, extra), 0600))
		if s, err := Open(dir, time.Hour); err == nil {
			s.Close()
			t.Fatal("cross-file duplicate accepted")
		}
	}
}

// A valid checksum proves the last entry was written whole. If it does not
// follow from the entries before it, something is missing or wrong (R16).
// TestEveryCutAndFlip covers tails that really are unfinished.
func TestInvalidWholeTail(t *testing.T) {
	t.Parallel()
	name, _, es := history(t)
	for _, last := range []entry{
		{Seq: 2, Type: "unknown"},
		{Seq: 9, Type: "admit", Taint: true},
		{Seq: 2, Type: "admit", Key: "key", Amount: -1},
		{Seq: 2, Type: "child", ID: rand.Text(), Parent: rand.Text(), Tools: []string{"read"}, Hash: hash("child")},
	} {
		data := encoded(t, []entry{es[0], last})
		for _, tail := range [][]byte{data[:len(data)-1], append(bytes.Clone(data[:len(data)-1]), 'x')} {
			dir := install(t, name, tail)
			if s, err := Open(dir, time.Hour); err == nil {
				s.Close()
				t.Fatalf("invalid whole entry %q was dropped", last.Type)
			}
			after, err := os.ReadFile(filepath.Join(dir, name))
			must(t, err)
			if !bytes.Equal(after, tail) {
				t.Fatal("a damaged file was changed")
			}
		}
	}
}

func TestAdmissionAndBatchDamage(t *testing.T) {
	t.Parallel()
	name, _, es := history(t)
	for label, body := range map[string]string{
		"empty-admit":           `{"seq":2,"type":"admit"}`,
		"false-taint":           `{"seq":2,"type":"admit","taint":false}`,
		"false-taint-limit":     `{"seq":2,"type":"admit","taint":false,"key":"key","amount":1}`,
		"null-taint":            `{"seq":2,"type":"admit","taint":null,"key":"key","amount":1}`,
		"missing-key":           `{"seq":2,"type":"admit","taint":true,"amount":1}`,
		"missing-amount":        `{"seq":2,"type":"admit","taint":true,"key":"key"}`,
		"empty-zero-limit":      `{"seq":2,"type":"admit","taint":true,"key":"","amount":0}`,
		"empty-key":             `{"seq":2,"type":"admit","taint":true,"key":"","amount":1}`,
		"null-key":              `{"seq":2,"type":"admit","taint":true,"key":null,"amount":1}`,
		"null-amount":           `{"seq":2,"type":"admit","taint":true,"key":"key","amount":null}`,
		"zero-amount":           `{"seq":2,"type":"admit","taint":true,"key":"key","amount":0}`,
		"negative-amount":       `{"seq":2,"type":"admit","taint":true,"key":"key","amount":-1}`,
		"extra-field":           `{"seq":2,"type":"admit","taint":true,"key":"key","amount":1,"values":[]}`,
		"old-reserve":           `{"seq":2,"type":"reserve","key":"key","amount":1}`,
		"old-taint":             `{"seq":2,"type":"taint"}`,
		"old-seen":              `{"seq":2,"type":"seen","kind":"kind","value":"value"}`,
		"empty-seen":            `{"seq":2,"type":"seen","values":[]}`,
		"null-seen":             `{"seq":2,"type":"seen","values":null}`,
		"missing-kind":          `{"seq":2,"type":"seen","values":[{"json":"1"}]}`,
		"missing-json":          `{"seq":2,"type":"seen","values":[{"kind":"kind"}]}`,
		"null-value":            `{"seq":2,"type":"seen","values":[null]}`,
		"null-kind":             `{"seq":2,"type":"seen","values":[{"kind":null,"json":"1"}]}`,
		"null-json":             `{"seq":2,"type":"seen","values":[{"kind":"kind","json":null}]}`,
		"folded-kind":           `{"seq":2,"type":"seen","values":[{"Kind":"kind","json":"1"}]}`,
		"folded-json":           `{"seq":2,"type":"seen","values":[{"kind":"kind","JSON":"1"}]}`,
		"extra-value-field":     `{"seq":2,"type":"seen","values":[{"kind":"kind","json":"1","extra":true}]}`,
		"invalid-json":          `{"seq":2,"type":"seen","values":[{"kind":"kind","json":"invalid"}]}`,
		"duplicate-json-key":    `{"seq":2,"type":"seen","values":[{"kind":"kind","json":"{\"id\":1,\"id\":2}"}]}`,
		"duplicate-batch-value": `{"seq":2,"type":"seen","values":[{"kind":"kind","json":"1"},{"kind":"kind","json":"1"}]}`,
		"invalid-last-value":    `{"seq":2,"type":"seen","values":[{"kind":"kind","json":"1"},{"kind":"kind","json":"invalid"}]}`,
	} {
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			data := append(encoded(t, es[:1]), []byte(fmt.Sprintf("%08x %s\n", checksum([]byte(body)), body))...)
			dir := install(t, name, data)
			if s, err := Open(dir, time.Hour); err == nil {
				s.Close()
				t.Fatal("damaged transition accepted")
			}
			after, err := os.ReadFile(filepath.Join(dir, name))
			must(t, err)
			if !bytes.Equal(data, after) {
				t.Fatal("damaged file changed")
			}
		})
	}
}

func TestInvalidTransitionsLeaveMemoryAlone(t *testing.T) {
	t.Parallel()
	_, _, es := history(t)
	for _, e := range []entry{
		{Seq: 2, Type: "admit", Taint: true, Key: "key", Amount: -1},
		{Seq: 2, Type: "admit", Taint: true, Key: "key"},
		{Seq: 2, Type: "seen", Values: []Value{{Kind: "kind", JSON: "1"}, {Kind: "kind", JSON: "invalid"}}},
		{Seq: 2, Type: "seen", Values: []Value{{Kind: "kind", JSON: "1"}, {Kind: "kind", JSON: "1"}}},
	} {
		r := newRun()
		must(t, r.apply(es[0]))
		before := snapshot(t, r)
		if r.apply(e) == nil {
			t.Fatal("invalid transition accepted")
		}
		if !bytes.Equal(before, snapshot(t, r)) {
			t.Fatal("invalid transition changed memory")
		}
	}
}
