package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStartupReadsOnlyLastTwo(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	for range 3 {
		must(t, l.Append(event(), false))
		if l.number < 3 {
			must(t, l.rotate())
		}
	}
	must(t, l.Close())
	path := filepath.Join(l.dir, "00000001.log")
	must(t, os.WriteFile(path, []byte("damage\n"), 0600))
	reopened, err := Open(filepath.Dir(l.dir))
	must(t, err)
	must(t, reopened.Close())
	_, err = Verify(filepath.Dir(l.dir), nil)
	if err == nil || !strings.Contains(err.Error(), "00000001.log") {
		t.Fatal("verify did not name old damage")
	}
}

func TestStrayNamesAndEmptyVerify(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_, err := Verify(dir, nil)
	if err == nil || !strings.Contains(err.Error(), "no audit files") {
		t.Fatal("missing audit must be reported")
	}
	l, err := Open(dir)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(l.dir, ".DS_Store"), nil, 0600))
	must(t, l.Close())
	reopened, err := Open(dir)
	must(t, err)
	must(t, reopened.Close())
	must(t, os.WriteFile(filepath.Join(l.dir, "wrong.log"), nil, 0600))
	if _, err := Open(dir); err == nil {
		t.Fatal("wrong log name accepted")
	}
}

func TestOptionalFieldsAndTypicalSize(t *testing.T) {
	t.Parallel()
	r := Record{Seq: 100000, Time: time.Date(2026, 1, 1, 0, 0, 0, 123456789, time.UTC), Prev: zeroHash,
		Event: "call", Run: strings.Repeat("A", 26), Agent: strings.Repeat("B", 26), Tool: "shop/refund_order", Decision: "allowed", Rule: "seen,limit"}
	call, err := encode(r)
	must(t, err)
	r.Seq++
	r.Event = "outcome"
	r.Decision = "released"
	r.Rule = ""
	outcome, err := encode(r)
	must(t, err)
	if strings.Contains(string(outcome), `"rule"`) {
		t.Fatal("released rule must be absent")
	}
	r = Record{Seq: 1, Time: r.Time, Prev: zeroHash, Event: "recovered"}
	recovery, err := encode(r)
	must(t, err)
	if strings.Contains(string(recovery), `"bytes"`) {
		t.Fatal("zero bytes must be absent")
	}
	t.Logf("typical call=%d outcome=%d pair=%d; 100000 calls=%d bytes", len(call), len(outcome), len(call)+len(outcome), 100000*(len(call)+len(outcome)))
}
