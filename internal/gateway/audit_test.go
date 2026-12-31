package gateway

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"wholerun.dev/internal/audit"
	"wholerun.dev/internal/settings"
	"wholerun.dev/internal/state"
)

// auditProbe separates write completion from sync completion without timing assumptions.
type auditProbe struct {
	mu                     sync.Mutex
	writer                 AuditWriter
	event, decision, phase string
	entered, release       chan struct{}
	records                []audit.Record
	durable                []bool
}

func (p *auditProbe) Err() error { return nil }

func (p *auditProbe) Append(r audit.Record, durable bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.records = append(p.records, r)
	p.durable = append(p.durable, durable)
	fail := r.Event == p.event && (p.decision == "" || r.Decision == p.decision)
	if fail && p.phase == "write" {
		return errors.New("write failed")
	}
	if err := p.writer.Append(r, durable && !(fail && p.phase == "sync")); err != nil {
		return err
	}
	if r.Event == "call" && r.Decision == "allowed" && p.entered != nil {
		close(p.entered)
		<-p.release
	}
	if fail {
		return errors.New("sync or completion failed")
	}
	return nil
}

func TestAuditSyncedBeforeShop(t *testing.T) {
	t.Parallel()
	var ledger atomic.Int64
	f := newFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		ledger.Add(1)
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
	})
	p := &auditProbe{writer: f.gateway.audit, entered: make(chan struct{}), release: make(chan struct{})}
	f.gateway.audit = p
	root := f.start(t, "shop/refund")
	client := f.client(t, root.Token)
	done := make(chan error, 1)
	go func() {
		_, err := client.CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__refund"})
		done <- err
	}()
	<-p.entered
	if ledger.Load() != 0 {
		t.Error("shop ran before durable append completed")
	}
	close(p.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if ledger.Load() != 1 {
		t.Fatal("shop did not run")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.records) != 3 || p.records[1].Decision != "allowed" || !p.durable[1] || p.durable[0] || p.durable[2] {
		t.Fatal("wrong durability order")
	}
}

func TestAuditFailuresStopRunWork(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"run_started", "child_created", "child_refused", "run_ended", "refusal", "allowed-write", "allowed-sync", "released-write", "released-after-write", "withheld", "run_full"} {
		for _, owner := range []bool{false, true} {
			t.Run(stage+map[bool]string{false: "", true: "/owner"}[owner], func(t *testing.T) {
				t.Parallel()
				var ledger atomic.Int64
				policy := map[string]settings.Rule{"refund": {Limit: &settings.Limit{Sum: settings.Path{"amount_cents"}, Max: 100}}}
				if owner {
					r := policy["refund"]
					r.Owner = settings.Path{"customer_id"}
					policy["refund"] = r
				}
				f := newPolicyFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					ledger.Add(10)
					customer := principal
					if stage == "withheld" {
						customer = "foreign-private-result"
					}
					return &mcp.CallToolResult{StructuredContent: map[string]any{"customer_id": customer}}, nil
				}, policy)
				root := f.start(t, "shop/refund")
				other := f.start(t, "shop/refund")
				client := f.client(t, root.Token)
				otherClient := f.client(t, other.Token)
				p := &auditProbe{writer: f.gateway.audit, phase: "write"}
				switch stage {
				case "allowed-write", "allowed-sync":
					p.event, p.decision = "call", "allowed"
					if stage == "allowed-sync" {
						p.phase = "sync"
					}
				case "released-write", "released-after-write":
					p.event, p.decision = "outcome", "released"
					if stage == "released-after-write" {
						p.phase = "after"
					}
				case "withheld":
					p.event, p.decision = "outcome", "withheld"
					if !owner {
						// An ended run withholds the result even without an owner rule.
						f.hook = func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
							ledger.Add(10)
							if err := f.store.End(root.Token); err != nil {
								t.Error(err)
							}
							return &mcp.CallToolResult{StructuredContent: map[string]any{"ok": true}}, nil
						}
					}
				case "refusal":
					p.event, p.decision = "call", "refused"
				default:
					p.event = stage
				}
				f.gateway.audit = p
				wantLedger := int64(0)
				switch stage {
				case "run_started":
					f.request(t, "POST", "/runs", testKey, `{"principal":"private-second-principal","tools":["shop/refund"]}`, 503)
				case "child_created":
					f.child(t, root.Token, 503, "shop/refund")
				case "child_refused":
					f.child(t, root.Token, 503, "shop/private-unconfigured-tool")
				case "run_ended":
					f.request(t, "DELETE", "/runs", root.Token, "", 503)
				case "run_full":
					f.gateway.callCap = 0
					callTool(t, client, "refund", map[string]any{"amount_cents": 10}, true)
				default:
					amount := 10
					if stage == "refusal" {
						amount = 101
					}
					result := callTool(t, client, "refund", map[string]any{"amount_cents": amount}, true)
					if strings.HasPrefix(stage, "released") || stage == "withheld" {
						wantLedger = 10
						if owner && result.Content[0].(*mcp.TextContent).Text != ownerRefusal {
							t.Fatal("owner failure text changed")
						}
						if stage != "withheld" || owner {
							total, err := f.store.Total(root.Token, `["shop/refund"]`)
							if err != nil || total != 10 {
								t.Fatalf("reservation lost: total=%d err=%v", total, err)
							}
						}
					}
				}
				if ledger.Load() != wantLedger {
					t.Fatalf("ledger=%d want=%d", ledger.Load(), wantLedger)
				}
				// The probe deliberately reports no error from Err: the gateway must latch it.
				later := callTool(t, otherClient, "refund", map[string]any{"amount_cents": 10}, true)
				if later.Content[0].(*mcp.TextContent).Text != stateRefusal(errors.New("audit unavailable")) {
					t.Fatal("later call did not get storage refusal")
				}
				f.request(t, "POST", "/runs", testKey, `{"principal":"private-later-principal","tools":["shop/refund"]}`, 503)
				f.child(t, other.Token, 503, "shop/refund")
				f.request(t, "DELETE", "/runs", other.Token, "", 503)
				f.request(t, "GET", "/mcp", other.Token, "", 503)
				if ledger.Load() != wantLedger {
					t.Fatal("shop ran after audit failure")
				}
			})
		}
	}
}

func auditRecords(t *testing.T, dir string) []audit.Record {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, "audit", "*.log"))
	if err != nil {
		t.Fatal(err)
	}
	var records []audit.Record
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := scanner.Bytes()
			var r audit.Record
			if len(line) < 66 || json.Unmarshal(line[65:], &r) != nil {
				t.Fatal("bad audit record")
			}
			records = append(records, r)
		}
		if err := scanner.Err(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return records
}

func TestAuditCapSharedWithChild(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Hour, nil)
	f.gateway.callCap = 2
	root := f.start(t, "shop/refund")
	child := f.child(t, root.Token, 201, "shop/refund")
	other := f.start(t, "shop/refund")
	parentClient := f.client(t, root.Token)
	childClient := f.client(t, child.Token)
	callTool(t, parentClient, "refund", nil, false)
	callTool(t, childClient, "refund", nil, false)
	callTool(t, childClient, "refund", nil, true)
	callTool(t, parentClient, "refund", nil, true)
	callTool(t, f.client(t, other.Token), "refund", nil, false)
	var events []string
	for _, r := range auditRecords(t, f.stateDir) {
		if r.Run == root.RunID {
			events = append(events, r.Event)
		}
	}
	if !reflect.DeepEqual(events, []string{"run_started", "child_created", "call", "outcome", "call", "outcome", "run_full"}) {
		t.Fatal(events)
	}
	if _, err := audit.Verify(f.stateDir, nil); err != nil {
		t.Fatal(err)
	}
}

func TestAuditRunSequenceAndPrivacy(t *testing.T) {
	t.Parallel()
	const recordID = "private-audit-record-id"
	const resultValue = "private-audit-result-value"
	var foreign atomic.Bool
	p := policy()
	p["hidden"] = settings.Rule{}
	f := newPolicyFixture(t, time.Hour, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if req.Params.Name == "lookup" {
			customer := principal
			if foreign.Load() {
				customer = "private-foreign-principal"
			}
			return &mcp.CallToolResult{StructuredContent: map[string]any{"customer_id": customer, "order_id": recordID, "note": resultValue}}, nil
		}
		return &mcp.CallToolResult{StructuredContent: map[string]any{"note": resultValue}}, nil
	}, p)
	root := f.start(t, "shop/lookup", "shop/refund", "shop/read_page", "shop/send_email")
	child := f.child(t, root.Token, 201, "shop/refund", "shop/read_page")
	f.child(t, child.Token, 403, "shop/lookup")
	client := f.client(t, root.Token)
	childClient := f.client(t, child.Token)
	callTool(t, client, "lookup", map[string]any{"note": secretArgument}, false)
	callTool(t, childClient, "refund", map[string]any{"order_id": recordID, "amount_cents": 9000}, false)
	callTool(t, client, "refund", map[string]any{"order_id": recordID, "amount_cents": 2000}, true)
	callTool(t, client, "refund", map[string]any{"order_id": "private-unseen-id", "amount_cents": 1}, true)
	callTool(t, client, "refund", map[string]any{"order_id": recordID, "amount_cents": 0}, true)
	callTool(t, client, "send_email", nil, false)
	callTool(t, childClient, "read_page", nil, false)
	callTool(t, client, "send_email", nil, true)
	callTool(t, client, "hidden", nil, true)
	unknown := "private-unknown-tool-value"
	result, err := client.CallTool(context.Background(), &mcp.CallToolParams{Name: unknown})
	if err != nil || !result.IsError {
		t.Fatal("unknown tool accepted")
	}
	foreign.Store(true)
	callTool(t, client, "lookup", nil, true)
	f.request(t, "DELETE", "/runs", child.Token, "", 204)
	f.request(t, "DELETE", "/runs", root.Token, "", 204)
	before := len(auditRecords(t, f.stateDir))
	f.request(t, "POST", "/mcp", root.Token, `{}`, 401)
	f.request(t, "POST", "/mcp", "private-invalid-token", `{}`, 401)
	records := auditRecords(t, f.stateDir)
	if len(records) != before {
		t.Fatal("dead token was audited")
	}
	var got []string
	for _, r := range records {
		got = append(got, strings.Join([]string{r.Event, r.Decision, r.Rule}, "/"))
		if r.Run != root.RunID {
			t.Fatal("child did not use root ID")
		}
	}
	want := []string{
		"run_started//", "child_created//", "child_refused//",
		"call/allowed/owner,remember", "outcome/released/",
		"call/allowed/seen,limit", "outcome/released/",
		"call/refused/limit", "call/refused/seen", "call/refused/arguments",
		"call/allowed/tainted", "outcome/released/",
		"call/allowed/taints", "outcome/released/", "call/refused/tainted",
		"call/refused/tool", "call/refused/tool", "call/allowed/owner,remember",
		"outcome/withheld/owner: foreign", "run_ended//", "run_ended//",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("sequence:\n%q\nwant:\n%q", got, want)
	}
	if records[16].Tool != "unknown" || records[5].Agent != child.RunID {
		t.Fatal("wrong tool or acting agent")
	}
	if err := f.gateway.audit.(*audit.Log).Close(); err != nil {
		t.Fatal(err)
	}
	assertAuditPrivate(t, f.stateDir, []string{principal, "private-foreign-principal", root.Token, child.Token, testKey, upstreamToken, recordID, secretArgument, resultValue, "private-unseen-id", unknown, "private-invalid-token"})
	if _, err := audit.Verify(f.stateDir, nil); err != nil {
		t.Fatal(err)
	}
}

func assertAuditPrivate(t *testing.T, dir string, values []string) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "audit", "*.log"))
	if err != nil || len(files) == 0 {
		t.Fatal("audit files missing")
	}
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range values {
			if strings.Contains(string(b), value) {
				t.Fatal("sensitive value in audit")
			}
		}
	}
}

func TestAuditRotationDuringParallelCalls(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Hour, nil)
	if err := f.gateway.audit.(*audit.Log).Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.stateDir, "audit", "00000001.log")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	writer := bufio.NewWriter(file)
	r := audit.Record{Time: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Prev: strings.Repeat("0", 64), Event: "call", Run: strings.Repeat("r", 256), Agent: strings.Repeat("a", 256), Tool: strings.Repeat("t", 256), Decision: "allowed", Rule: strings.Repeat("c", 256)}
	var size int64
	for {
		r.Seq++
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		hash := fmt.Sprintf("%x", sha256.Sum256(b))
		line := hash + " " + string(b) + "\n"
		if size+int64(len(line)) > audit.MaxFileSize-256 {
			r.Seq--
			break
		}
		if _, err := writer.WriteString(line); err != nil {
			t.Fatal(err)
		}
		size += int64(len(line))
		r.Prev = hash
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(f.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	f.gateway.audit = log
	root := f.start(t, "shop/refund")
	clients := make([]*mcp.ClientSession, 8)
	for i := range clients {
		clients[i] = f.client(t, root.Token)
	}
	var wg sync.WaitGroup
	for _, client := range clients {
		wg.Go(func() { callTool(t, client, "refund", nil, false) })
	}
	wg.Wait()
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	report, err := audit.Verify(f.stateDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.Files < 2 || report.LastSeq != r.Seq+17 {
		t.Fatalf("rotation report: %+v", report)
	}
	assertAuditPrivate(t, f.stateDir, []string{principal, root.Token, testKey, upstreamToken})
}

func TestAuditResponseCategories(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		fault           int
		event, category string
	}{
		{0, "call", "connect"}, {9, "call", "catalog"}, {1, "outcome", "transport"}, {5, "outcome", "rpc_error"}, {6, "outcome", "unreadable"}, {7, "outcome", "too_large"}, {8, "outcome", "unmatched"},
	} {
		t.Run(tc.category, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, time.Hour, nil)
			root := f.start(t, "shop/refund")
			client := f.client(t, root.Token)
			f.fault.Store(int32(tc.fault))
			if tc.fault == 0 {
				f.remote.Close()
			}
			callTool(t, client, "refund", nil, true)
			records := auditRecords(t, f.stateDir)
			last := records[len(records)-1]
			if last.Event != tc.event || last.Rule != tc.category {
				t.Fatalf("decision=%s/%s", last.Event, last.Rule)
			}
			if _, err := audit.Verify(f.stateDir, nil); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAuditAmbiguousCallAndRefusedCap(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Hour, nil)
	f.gateway.callCap = 2
	root := f.start(t, "shop/refund")
	client := f.client(t, root.Token)
	f.request(t, "POST", "/mcp", root.Token, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shop__refund","arguments":{"note":"private-duplicate-argument","note":"private-duplicate-result"}}}`, 400)
	callTool(t, client, "lookup", nil, true)
	callTool(t, client, "refund", nil, true)
	callTool(t, client, "refund", nil, true)
	records := auditRecords(t, f.stateDir)
	if len(records) != 4 || records[1].Rule != "arguments" || records[1].Tool != "unknown" || records[2].Rule != "tool" || records[3].Event != "run_full" {
		t.Fatal("refused requests not counted")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) != 0 {
		t.Fatal("capped call reached shop")
	}
	assertAuditPrivate(t, f.stateDir, []string{"private-duplicate-argument", "private-duplicate-result", root.Token, principal, testKey})
}

func TestAuditChildDepthRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Hour, nil)
	root := f.start(t, "shop/refund")
	token := root.Token
	for range state.MaxDepth {
		child := f.child(t, token, 201, "shop/refund")
		token = child.Token
	}
	f.child(t, token, 503, "shop/refund")
	records := auditRecords(t, f.stateDir)
	if len(records) != state.MaxDepth+2 || records[len(records)-1].Event != "child_refused" {
		t.Fatal("bound refusal missing")
	}
}

func TestAuditRefusedChildrenShareCallCap(t *testing.T) {
	t.Parallel()
	for _, depthBound := range []bool{false, true} {
		t.Run(fmt.Sprint(depthBound), func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, time.Hour, nil)
			f.gateway.callCap = 2
			root := f.start(t, "shop/refund")
			child := f.child(t, root.Token, 201, "shop/refund")
			acting := child.Token
			if depthBound {
				for range state.MaxDepth - 1 {
					acting = f.child(t, acting, 201, "shop/refund").Token
				}
			}
			client := f.client(t, root.Token)
			callTool(t, client, "refund", nil, false)
			tool, status := "shop/lookup", 403
			if depthBound {
				tool, status = "shop/refund", 503
			}
			f.child(t, acting, status, tool)
			f.child(t, acting, status, tool)
			f.child(t, acting, status, tool)
			f.child(t, root.Token, 403, "shop/lookup")
			callTool(t, client, "refund", nil, true)
			// Successful creations consume no audit budget, even after the cap.
			f.child(t, root.Token, 201, "shop/refund")
			var events []string
			for _, r := range auditRecords(t, f.stateDir) {
				if r.Event != "child_created" {
					events = append(events, r.Event)
				}
			}
			if !reflect.DeepEqual(events, []string{"run_started", "call", "outcome", "child_refused", "run_full"}) {
				t.Fatalf("refused child requests escaped shared cap: %v", events)
			}
			if _, err := audit.Verify(f.stateDir, nil); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestConfiguredOwnerAuditRefusalHTTP(t *testing.T) {
	const text = "No order is available on this account."
	for _, outcome := range []string{"released", "withheld"} {
		t.Run(outcome, func(t *testing.T) {
			f := newPolicyFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				if outcome == "withheld" {
					return &mcp.CallToolResult{IsError: true}, nil
				}
				return orderResult(1001), nil
			}, map[string]settings.Rule{"lookup": {Owner: settings.Path{"customer_id"}, OwnerRefusal: text}})
			root := f.start(t, "shop/lookup")
			f.gateway.audit = &auditProbe{writer: f.gateway.audit, event: "outcome", decision: outcome, phase: "write"}
			result := callTool(t, f.client(t, root.Token), "lookup", nil, true)
			if len(result.Content) != 1 || result.Content[0].(*mcp.TextContent).Text != text || result.StructuredContent != nil {
				t.Fatal("audit refusal differs")
			}
			if strings.Contains(f.logs.String(), text) {
				t.Fatal("text logged")
			}
			assertAuditPrivate(t, f.stateDir, []string{text})
		})
	}
}
