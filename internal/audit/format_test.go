package audit

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func checksummed(b []byte) []byte { return []byte(fmt.Sprintf("%x %s", sha256.Sum256(b), b)) }
func TestDocumentExample(t *testing.T) {
	t.Parallel()
	r := Record{Seq: 1, Time: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Prev: zeroHash, Event: "run_started", Run: "run1", Agent: "agent1"}
	b, e := encode(r)
	must(t, e)
	doc, e := os.ReadFile("../../docs/audit-format.md")
	must(t, e)
	if !strings.Contains(string(doc), string(b)) {
		t.Fatal("document example differs from encoding")
	}
}
