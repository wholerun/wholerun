package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"wholerun.dev/internal/settings"
	"wholerun.dev/internal/state"
)

// R9: a foreign record is withheld through the public endpoint.
func TestOwnerEnforcedHTTP(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{StructuredContent: map[string]any{"customer_id": "foreign"}}, nil
	})
	tool := f.gateway.settings.Tools["shop/lookup"]
	tool.Rule = settings.Rule{Owner: settings.Path{"customer_id"}}
	f.gateway.settings.Tools["shop/lookup"] = tool
	root := f.start(t, "shop/lookup")
	result, err := f.client(t, root.Token).CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__lookup"})
	if err != nil || !result.IsError || result.StructuredContent != nil {
		t.Fatal("foreign record released")
	}
}

func policy() map[string]settings.Rule {
	return map[string]settings.Rule{
		"lookup":     {Owner: settings.Path{"customer_id"}, Remember: map[string]settings.Path{"order": {"order_id"}}},
		"refund":     {Seen: []settings.Seen{{Path: settings.Path{"order_id"}, Kind: "order"}}, Limit: &settings.Limit{Sum: settings.Path{"amount_cents"}, Per: settings.Path{"order_id"}, Max: 10000}},
		"read_page":  {Taints: true},
		"send_email": {UntaintedOnly: true},
	}
}

func orderResult(id any) *mcp.CallToolResult {
	return &mcp.CallToolResult{StructuredContent: map[string]any{"customer_id": principal, "order_id": id}}
}

func callTool(t *testing.T, c *mcp.ClientSession, name string, args any, refused bool) *mcp.CallToolResult {
	t.Helper()
	result, err := c.CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__" + name, Arguments: args})
	if err != nil {
		t.Fatalf("call %s: %v", name, err)
	}
	if result.IsError != refused {
		t.Fatalf("call %s: isError=%v, want %v", name, result.IsError, refused)
	}
	return result
}

// R8a: both seen types of one ID share a total, including child calls.
func TestOneLimitPerIDHTTP(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"copies", "lookups", "tools"} {
		for _, stringFirst := range []bool{false, true} {
			for _, limited := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/string-first=%v/limit=%v", source, stringFirst, limited), func(t *testing.T) {
					t.Parallel()
					forms := []any{1001, "1001"}
					if stringFirst {
						forms[0], forms[1] = forms[1], forms[0]
					}
					p := policy()
					p["hidden"] = p["lookup"]
					if !limited {
						r := p["refund"]
						r.Limit = nil
						p["refund"] = r
					}
					var total atomic.Int64
					var lookups atomic.Int32
					f := newPolicyFixture(t, time.Hour, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
						if req.Params.Name == "refund" {
							var args struct {
								ID     json.RawMessage `json:"order_id"`
								Amount int64           `json:"amount_cents"`
							}
							if json.Unmarshal(req.Params.Arguments, &args) != nil || (string(args.ID) != "1001" && string(args.ID) != `"1001"`) {
								t.Error("shop received invalid refund")
							} else {
								total.Add(args.Amount)
							}
							return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
						}
						index := int(lookups.Add(1)) - 1
						if source == "copies" {
							result := orderResult(forms[0])
							text, err := json.Marshal(orderResult(forms[1]).StructuredContent)
							if err != nil {
								t.Error("cannot encode lookup copy")
							}
							result.Content = []mcp.Content{&mcp.TextContent{Text: string(text)}}
							return result, nil
						}
						return orderResult(forms[index]), nil
					}, p)
					root := f.start(t, "shop/lookup", "shop/hidden", "shop/refund")
					client := f.client(t, root.Token)
					// Check the released values, so refusal cannot pass because one type was unseen.
					checkShown := func(raw []byte, want any) {
						t.Helper()
						var object struct {
							ID json.RawMessage `json:"order_id"`
						}
						encoded, err := json.Marshal(want)
						if err != nil || json.Unmarshal(raw, &object) != nil || !bytes.Equal(object.ID, encoded) {
							t.Fatal("lookup did not show the requested ID type")
						}
					}
					first := callTool(t, client, "lookup", nil, false)
					raw, err := json.Marshal(first.StructuredContent)
					if err != nil {
						t.Fatal("cannot read lookup")
					}
					checkShown(raw, forms[0])
					if source == "copies" {
						if len(first.Content) != 1 {
							t.Fatal("missing text copy")
						}
						checkShown([]byte(first.Content[0].(*mcp.TextContent).Text), forms[1])
					} else {
						tool := "lookup"
						if source == "tools" {
							tool = "hidden"
						}
						second := callTool(t, client, tool, nil, false)
						raw, err = json.Marshal(second.StructuredContent)
						if err != nil {
							t.Fatal("cannot read lookup")
						}
						checkShown(raw, forms[1])
					}
					child := f.child(t, root.Token, 201, "shop/refund")
					childClient := f.client(t, child.Token)
					refund := func(c *mcp.ClientSession, id any, amount int, refused bool) {
						t.Helper()
						result, err := c.CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__refund", Arguments: map[string]any{"order_id": id, "amount_cents": amount}})
						if err != nil {
							t.Fatal("refund exchange failed")
						}
						if result.IsError != refused {
							t.Errorf("refund of %d: isError=%v, want %v", amount, result.IsError, refused)
						}
					}
					refund(client, forms[0], 9000, false)
					refund(childClient, forms[1], 9000, limited)
					want := int64(18000)
					if limited {
						refund(childClient, forms[1], 1000, false)
						refund(client, forms[0], 1, true)
						want = 10000
					}
					if got := total.Load(); got != want {
						t.Errorf("shop ledger total = %d, want %d", got, want)
					}
				})
			}
		}
	}
}

// R9, R10: check every result copy and compare each attack with its rule off.
func TestOwnerCopiesHTTP(t *testing.T) {
	t.Parallel()
	own := `{"customer_id":"` + principal + `","order_id":1001}`
	foreign := `{"customer_id":"foreign","order_id":1001}`
	cases := []struct {
		name             string
		result           *mcp.CallToolResult
		owner            settings.Path
		refused          bool
		alwaysUnreadable bool
	}{
		{name: "own", result: orderResult(1001)},
		{name: "structured", result: &mcp.CallToolResult{StructuredContent: json.RawMessage(foreign)}, refused: true},
		{name: "text", result: &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: foreign}}, StructuredContent: json.RawMessage(own)}, refused: true},
		{name: "second-copy", result: &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: own}}, StructuredContent: json.RawMessage(foreign)}, refused: true},
		{name: "duplicate", result: &mcp.CallToolResult{StructuredContent: json.RawMessage(`{"customer_id":"foreign","customer_id":"` + principal + `","order_id":1001}`)}, refused: true, alwaysUnreadable: true},
		{name: "error", result: &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: foreign}}}, refused: true},
		{name: "last-item", result: &mcp.CallToolResult{StructuredContent: json.RawMessage(`{"orders":[` + own + `,` + foreign + `]}`)}, owner: settings.Path{"orders", "*", "customer_id"}, refused: true},
		{name: "empty-list", result: &mcp.CallToolResult{StructuredContent: json.RawMessage(`{"orders":[]}`)}, owner: settings.Path{"orders", "*", "customer_id"}},
		{name: "missing-owner", result: &mcp.CallToolResult{StructuredContent: map[string]any{"order_id": 1001}}, refused: true},
		{name: "wrong-owner-type", result: &mcp.CallToolResult{StructuredContent: map[string]any{"customer_id": 1001}}, refused: true},
		{name: "unreadable-text", result: &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "unreadable"}}}, refused: true},
		{name: "image", result: &mcp.CallToolResult{Content: []mcp.Content{&mcp.ImageContent{Data: []byte(own), MIMEType: "image/png"}}}, refused: true},
		{name: "audio", result: &mcp.CallToolResult{Content: []mcp.Content{&mcp.AudioContent{Data: []byte(own), MIMEType: "audio/wav"}}}, refused: true},
		{name: "resource", result: &mcp.CallToolResult{Content: []mcp.Content{&mcp.EmbeddedResource{Resource: &mcp.ResourceContents{URI: "test://record", Text: own}}}}, refused: true},
		{name: "link", result: &mcp.CallToolResult{Content: []mcp.Content{&mcp.ResourceLink{URI: "test://record", Name: "record"}}}, refused: true},
		// A readable, owned copy must not excuse a block nobody can check (R10).
		{name: "own-with-image", result: &mcp.CallToolResult{Content: []mcp.Content{&mcp.ImageContent{Data: []byte(foreign), MIMEType: "image/png"}}, StructuredContent: json.RawMessage(own)}, refused: true},
	}
	for _, tc := range cases {
		for _, enabled := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/%v", tc.name, enabled), func(t *testing.T) {
				t.Parallel()
				p := policy()
				r := p["lookup"]
				if tc.owner != nil {
					r.Owner = tc.owner
				}
				if !enabled {
					r.Owner = nil
				}
				p["lookup"] = r
				f := newPolicyFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					// Each fixture owns a fresh result, because SDK encoding may populate fields.
					b, _ := json.Marshal(tc.result)
					var copy mcp.CallToolResult
					_ = json.Unmarshal(b, &copy)
					copy.StructuredContent = tc.result.StructuredContent
					return &copy, nil
				}, p)
				root := f.start(t, "shop/lookup")
				result := callTool(t, f.client(t, root.Token), "lookup", nil, (enabled && tc.refused) || tc.alwaysUnreadable || tc.result.IsError)
				if enabled && tc.refused {
					if result.StructuredContent != nil || len(result.Content) != 1 || result.Content[0].(*mcp.TextContent).Text != ownerRefusal {
						t.Fatal("owner refusal leaked fields")
					}
				}
				assertLogs(t, f.logs.String(), root.Token)
			})
		}
	}
}

// R11: owner failures have identical raw replies within each protocol version.
func TestOwnerFailureBytesHTTP(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		fault  int32
		result *mcp.CallToolResult
	}{
		{name: "foreign", result: &mcp.CallToolResult{StructuredContent: map[string]any{"customer_id": "foreign"}}},
		{name: "missing", result: &mcp.CallToolResult{StructuredContent: map[string]any{}}},
		{name: "unreadable", result: &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "unreadable"}}}},
		{name: "tool-error", result: &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: secretArgument}}}},
		{name: "disconnect", fault: 1}, {name: "http-error", fault: 2}, {name: "rpc-error", fault: 5},
		{name: "invalid-json", fault: 6}, {name: "too-large", fault: 7}, {name: "unmatched", fault: 8},
		{name: "connect"}, {name: "remember", result: orderResult(1001)},
	}
	for _, version := range []string{mcp.SupportedProtocolVersions()[0], "2025-03-26"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			var want []byte
			for _, tc := range cases {
				var f *fixture
				f = newPolicyFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					if tc.name == "remember" {
						if err := f.store.Close(); err != nil {
							t.Error(err)
						}
					}
					// Each protocol fixture owns its result; SDK encoding can populate fields.
					b, _ := json.Marshal(tc.result)
					var result mcp.CallToolResult
					_ = json.Unmarshal(b, &result)
					return &result, nil
				}, policy())
				root := f.start(t, "shop/lookup")
				f.fault.Store(tc.fault)
				if tc.name == "connect" {
					f.remote.Close()
				}
				request := `{"jsonrpc":"2.0","id":"` + tc.name + `","method":"tools/call","params":{"name":"shop__lookup"}}`
				if version == mcp.SupportedProtocolVersions()[0] {
					request = strings.Replace(request, `"name":"shop__lookup"`, `"name":"shop__lookup","_meta":{"io.modelcontextprotocol/protocolVersion":"`+version+`","io.modelcontextprotocol/clientCapabilities":{}}`, 1)
				}
				body := f.requestVersion(t, "POST", "/mcp", root.Token, request, 200, version)
				if !bytes.Contains(body, []byte(ownerRefusal)) {
					t.Fatalf("%s: missing refusal", tc.name)
				}
				normalized := bytes.Replace(body, []byte(`"id":"`+tc.name+`"`), []byte(`"id":0`), 1)
				if want == nil {
					want = normalized
				} else if !bytes.Equal(want, normalized) {
					t.Fatalf("%s: distinguishable failure", tc.name)
				}
				categories := map[string]string{"foreign": "owner: foreign", "missing": "owner: missing", "unreadable": "owner: unreadable", "tool-error": "tool_error", "disconnect": "transport", "http-error": "transport", "rpc-error": "rpc_error", "invalid-json": "unreadable", "too-large": "too_large", "unmatched": "unmatched", "connect": "connect", "remember": "remember"}
				if !strings.Contains(f.logs.String(), categories[tc.name]) {
					t.Fatalf("%s: missing operator category", tc.name)
				}
				var reply struct {
					ID     string                     `json:"id"`
					Result map[string]json.RawMessage `json:"result"`
				}
				if json.Unmarshal(body, &reply) != nil || reply.ID != tc.name || reply.Result["content"] == nil || reply.Result["isError"] == nil || reply.Result["structuredContent"] != nil {
					t.Fatal("invalid owner refusal")
				}
				assertLogs(t, f.logs.String(), root.Token)
			}
		})
	}
}

// R10: upstream metadata cannot smuggle unchecked content.
func TestOwnerTextMetadataHTTP(t *testing.T) {
	t.Parallel()
	f := newPolicyFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: `{"customer_id":"` + principal + `"}`, Meta: mcp.Meta{"hidden": secretArgument}, Annotations: &mcp.Annotations{Audience: []mcp.Role{"user"}}}}, Meta: mcp.Meta{"hidden": secretArgument}}, nil
	}, policy())
	root := f.start(t, "shop/lookup")
	result := callTool(t, f.client(t, root.Token), "lookup", nil, false)
	text := result.Content[0].(*mcp.TextContent)
	for key, value := range result.Meta {
		encoded, err := json.Marshal(value)
		if key != mcp.MetaKeyServerInfo || err != nil || string(encoded) != `{"name":"wholerun","version":"1"}` {
			t.Fatal("unchecked result metadata released")
		}
	}
	if text.Meta != nil || text.Annotations != nil {
		t.Fatal("unchecked metadata released")
	}
}

// R5-R8: split and concurrent refunds share totals; refused amounts consume nothing.
func TestLimitsHTTP(t *testing.T) {
	t.Parallel()
	for _, enabled := range []bool{true, false} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			t.Parallel()
			p := policy()
			if !enabled {
				r := p["refund"]
				r.Limit = nil
				p["refund"] = r
			}
			f := newPolicyFixture(t, time.Hour, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				if req.Params.Name == "lookup" {
					var args map[string]any
					_ = json.Unmarshal(req.Params.Arguments, &args)
					return orderResult(args["id"]), nil
				}
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
			}, p)
			root := f.start(t, "shop/lookup", "shop/refund")
			child := f.child(t, root.Token, 201, "shop/refund")
			parentClient := f.client(t, root.Token)
			childClient := f.client(t, child.Token)
			for _, id := range []string{"first", "second", "parallel"} {
				callTool(t, parentClient, "lookup", map[string]any{"id": id}, false)
			}
			refund := func(c *mcp.ClientSession, id string, amount any, refused bool) {
				callTool(t, c, "refund", map[string]any{"order_id": id, "amount_cents": amount}, refused)
			}
			refund(parentClient, "first", 9000, false)
			refund(childClient, "first", 9000, enabled)
			refund(childClient, "first", 1000, false)
			refund(parentClient, "second", 10000, false)
			if enabled {
				for _, amount := range []any{nil, 0, -1, 1.5, "100", true, []any{1}, map[string]any{"n": 1}, json.Number("9007199254740992"), json.Number("1e2"), json.Number("1.0")} {
					f.mu.Lock()
					before := len(f.calls)
					f.mu.Unlock()
					refund(parentClient, "second", amount, true)
					f.mu.Lock()
					after := len(f.calls)
					f.mu.Unlock()
					if before != after {
						t.Fatal("invalid amount reached shop")
					}
				}
				callTool(t, parentClient, "refund", map[string]any{"order_id": "second"}, true)
			} else {
				// Amount validation belongs to the limit rule, so these reach the shop without it.
				for _, amount := range []any{nil, 0, -1, 1.5, "100", true, []any{1}, map[string]any{"n": 1}, json.Number("9007199254740992"), json.Number("1e2"), json.Number("1.0")} {
					refund(parentClient, "second", amount, false)
				}
			}
			children := []*mcp.ClientSession{childClient}
			for range 3 {
				c := f.child(t, root.Token, 201, "shop/refund")
				children = append(children, f.client(t, c.Token))
			}
			var accepted atomic.Int32
			var wg sync.WaitGroup
			for i := range 20 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					r, err := children[i%len(children)].CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__refund", Arguments: map[string]any{"order_id": "parallel", "amount_cents": 1000}})
					if err != nil {
						t.Error(err)
					} else if !r.IsError {
						accepted.Add(1)
					}
				}()
			}
			wg.Wait()
			want := int32(20)
			if enabled {
				want = 10
			}
			if accepted.Load() != want {
				t.Fatalf("accepted %d, want %d", accepted.Load(), want)
			}
			if enabled {
				total, err := f.store.Total(root.Token, `["shop/refund","parallel"]`)
				if err != nil || total != 10000 {
					t.Fatal("shared total incorrect")
				}
			}
			assertLogs(t, f.logs.String(), root.Token, child.Token)
		})
	}
}

// R13: guessed, cross-run, and differently typed values fail only with seen enabled.
func TestSeenHTTP(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"guessed", "other-run", "different-type", "error-result", "withheld-result", "image", "resource", "child", "number", "string"} {
		for _, enabled := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/%v", scenario, enabled), func(t *testing.T) {
				t.Parallel()
				p := policy()
				r := p["refund"]
				r.Limit = nil
				if !enabled {
					r.Seen = nil
				}
				p["refund"] = r
				if scenario == "error-result" || scenario == "image" || scenario == "resource" {
					r := p["lookup"]
					r.Owner = nil
					p["lookup"] = r
				}
				id := any(1001)
				if scenario == "string" {
					id = "1001"
				}
				f := newPolicyFixture(t, time.Hour, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					if req.Params.Name != "lookup" {
						return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
					}
					result := orderResult(id)
					switch scenario {
					case "error-result":
						result.IsError = true
					case "withheld-result":
						result.StructuredContent = map[string]any{"customer_id": "foreign", "order_id": id}
					case "image":
						result.StructuredContent = nil
						result.Content = []mcp.Content{&mcp.ImageContent{Data: []byte(`{"order_id":1001}`), MIMEType: "image/png"}}
					case "resource":
						result.StructuredContent = nil
						result.Content = []mcp.Content{&mcp.EmbeddedResource{Resource: &mcp.ResourceContents{URI: "test://record", Text: `{"order_id":1001}`}}}
					}
					return result, nil
				}, p)
				root := f.start(t, "shop/lookup", "shop/refund")
				client := f.client(t, root.Token)
				if scenario != "guessed" {
					source := client
					if scenario == "other-run" {
						other := f.start(t, "shop/lookup")
						source = f.client(t, other.Token)
					}
					if scenario == "child" {
						child := f.child(t, root.Token, 201, "shop/lookup")
						source = f.client(t, child.Token)
					}
					callTool(t, source, "lookup", nil, scenario == "error-result" || scenario == "withheld-result")
				}
				if scenario == "different-type" {
					id = "1001"
				}
				refused := enabled && scenario != "child" && scenario != "number" && scenario != "string"
				f.mu.Lock()
				before := len(f.calls)
				f.mu.Unlock()
				callTool(t, client, "refund", map[string]any{"order_id": id}, refused)
				f.mu.Lock()
				after := len(f.calls)
				f.mu.Unlock()
				if (after == before) != refused {
					t.Fatal("seen refusal did not stop the shop")
				}
				assertLogs(t, f.logs.String(), root.Token)
			})
		}
	}
}

// R4b, R12: a failed untrusted read taints the whole tree, even after its child ends.
func TestTaintTreeHTTP(t *testing.T) {
	t.Parallel()
	for _, enabled := range []bool{true, false} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			t.Parallel()
			p := policy()
			if !enabled {
				r := p["read_page"]
				r.Taints = false
				p["read_page"] = r
			}
			f := newPolicyFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
			}, p)
			root := f.start(t, "shop/read_page", "shop/send_email")
			child := f.child(t, root.Token, 201, "shop/read_page", "shop/send_email")
			sibling := f.child(t, root.Token, 201, "shop/send_email")
			childClient := f.client(t, child.Token)
			callTool(t, childClient, "send_email", nil, false)
			f.fault.Store(1)
			callTool(t, childClient, "read_page", nil, true)
			f.fault.Store(0)
			for _, token := range []string{root.Token, child.Token, sibling.Token} {
				callTool(t, f.client(t, token), "send_email", nil, enabled)
			}
			f.request(t, "DELETE", "/runs", child.Token, "", 204)
			later := f.child(t, root.Token, 201, "shop/send_email")
			for _, token := range []string{root.Token, sibling.Token, later.Token} {
				callTool(t, f.client(t, token), "send_email", nil, enabled)
			}
			other := f.start(t, "shop/send_email")
			callTool(t, f.client(t, other.Token), "send_email", nil, false)
			assertLogs(t, f.logs.String(), root.Token, child.Token, sibling.Token, later.Token, other.Token)
		})
	}
}

// R5, R12: journal order decides whether a racing sibling can send a risky call.
func TestSiblingTaintOrderHTTP(t *testing.T) {
	t.Parallel()
	p := policy()
	// Persist each email admission so the journal, rather than timing, proves its order.
	r := p["send_email"]
	r.Limit = &settings.Limit{Sum: settings.Path{"count"}, Max: 100}
	p["send_email"] = r
	f := newPolicyFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
	}, p)
	for round := range 40 {
		root := f.start(t, "shop/read_page", "shop/send_email")
		a := f.child(t, root.Token, 201, "shop/read_page")
		b := f.child(t, root.Token, 201, "shop/send_email")
		readClient := f.client(t, a.Token)
		emailClient := f.client(t, b.Token)
		start := make(chan struct{})
		sent := make(chan bool, 1)
		read := make(chan struct{})
		go func() { <-start; callTool(t, readClient, "read_page", nil, false); close(read) }()
		go func() {
			<-start
			r, err := emailClient.CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__send_email", Arguments: map[string]any{"count": 1}})
			if err != nil {
				t.Error(err)
				sent <- false
				return
			}
			sent <- !r.IsError
		}()
		close(start)
		emailSent := <-sent
		<-read
		entries := journal(t, f.stateDir, root.RunID)
		tainted := false
		emailAdmitted := false
		for _, entry := range entries {
			if entry.Taint {
				tainted = true
			}
			if entry.Key == `["shop/send_email"]` {
				if tainted {
					t.Fatalf("round %d: email admitted after taint", round)
				}
				emailAdmitted = true
			}
		}
		if !tainted || emailSent != emailAdmitted {
			t.Fatal("journal does not account for shop calls")
		}
		readClient.Close()
		emailClient.Close()
		f.request(t, "DELETE", "/runs", root.Token, "", 204)
	}
}

type journalEntry struct {
	Type   string        `json:"type"`
	Key    string        `json:"key"`
	Taint  bool          `json:"taint"`
	Values []state.Value `json:"values"`
}

func journal(t *testing.T, dir, id string) []journalEntry {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, id+".run"))
	if err != nil {
		t.Fatal(err)
	}
	var entries []journalEntry
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte{'\n'}) {
		_, body, ok := bytes.Cut(line, []byte{' '})
		if !ok {
			t.Fatal("invalid journal")
		}
		var entry journalEntry
		if json.Unmarshal(body, &entry) != nil {
			t.Fatal("invalid journal entry")
		}
		entries = append(entries, entry)
	}
	return entries
}

// R6: ending a run during connection prevents admission and the upstream send.
func TestEndWhileConnectingHTTP(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Hour, nil)
	root := f.start(t, "shop/refund")
	client := f.client(t, root.Token)
	transport := f.gateway.servers["shop"].transport
	transport.CloseIdleConnections()
	dial := transport.DialContext
	entered := make(chan struct{})
	release := make(chan struct{})
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return dial(ctx, network, address)
	}
	done := make(chan struct{})
	go func() { callTool(t, client, "refund", nil, true); close(done) }()
	<-entered
	f.request(t, "DELETE", "/runs", root.Token, "", 204)
	close(release)
	<-done
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) != 0 {
		t.Fatal("ended run sent a call: atomic admission was skipped")
	}
}

// R6, R12: a connection failure consumes neither totals nor taint.
func TestConnectionFailureHasNoEffectsHTTP(t *testing.T) {
	t.Parallel()
	p := policy()
	r := p["read_page"]
	r.Limit = &settings.Limit{Sum: settings.Path{"count"}, Max: 1}
	p["read_page"] = r
	f := newPolicyFixture(t, time.Hour, nil, p)
	root := f.start(t, "shop/read_page")
	client := f.client(t, root.Token)
	f.remote.Close()
	callTool(t, client, "read_page", map[string]any{"count": 1}, true)
	tainted, err := f.store.Tainted(root.Token)
	if err != nil || tainted {
		t.Fatal("failed connection tainted run")
	}
	total, err := f.store.Total(root.Token, `["shop/read_page"]`)
	if err != nil || total != 0 {
		t.Fatal("failed connection counted")
	}
}

// R7: an upstream tool error keeps the sent amount reserved.
func TestToolErrorStillCountsHTTP(t *testing.T) {
	t.Parallel()
	p := map[string]settings.Rule{"refund": {Limit: &settings.Limit{Sum: settings.Path{"amount_cents"}, Max: 10000}}}
	f := newPolicyFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "failed"}}}, nil
	}, p)
	root := f.start(t, "shop/refund")
	client := f.client(t, root.Token)
	callTool(t, client, "refund", map[string]any{"amount_cents": 9000}, true)
	result := callTool(t, client, "refund", map[string]any{"amount_cents": 9000}, true)
	if result.Content[0].(*mcp.TextContent).Text != stateRefusal(state.ErrLimit) {
		t.Fatal("failed call was not counted")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) != 1 {
		t.Fatal("over-limit call reached shop")
	}
}

// R8b: large integers and precise decimals retain their wire spelling.
func TestStructuredNumbersHTTP(t *testing.T) {
	t.Parallel()
	for _, jsonResponse := range []bool{true, false} {
		t.Run(fmt.Sprint(jsonResponse), func(t *testing.T) {
			t.Parallel()
			raw := `{"large":900719925474099312345678901234567890,"decimal":1.23456789012345678901234567890}`
			f := newShopFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{StructuredContent: json.RawMessage(raw)}, nil
			}, map[string]settings.Rule{"lookup": {}}, jsonResponse)
			root := f.start(t, "shop/lookup")
			// The SDK client exercises the full exchange; raw HTTP also checks the wire spelling.
			result := callTool(t, f.client(t, root.Token), "lookup", nil, false)
			if result.StructuredContent == nil {
				t.Fatal("structured content absent")
			}
			body := f.request(t, "POST", "/mcp", root.Token, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shop__lookup"}}`, 200)
			if !bytes.Contains(body, []byte(`900719925474099312345678901234567890`)) || !bytes.Contains(body, []byte(`1.23456789012345678901234567890`)) {
				t.Fatal("number changed on wire")
			}
		})
	}
}

type beforeReleaseWriter struct {
	http.ResponseWriter
	before func()
	once   sync.Once
}

func (w *beforeReleaseWriter) Write(data []byte) (int, error) {
	w.once.Do(w.before)
	return w.ResponseWriter.Write(data)
}

// R14: seen values are on disk before the response is released.
func TestRememberBeforeReleaseHTTP(t *testing.T) {
	t.Parallel()
	f := newPolicyFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return orderResult(1001), nil
	}, policy())
	root := f.start(t, "shop/lookup")
	var checked atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writer := &beforeReleaseWriter{ResponseWriter: w, before: func() {
			if r.URL.Path != "/mcp" {
				return
			}
			entries := journal(t, f.stateDir, root.RunID)
			for _, entry := range entries {
				for _, value := range entry.Values {
					if value.Kind == "order" && value.JSON == "1001" {
						checked.Store(true)
						return
					}
				}
			}
			t.Error("result released before seen value was on disk")
		}}
		f.gateway.ServeHTTP(writer, r)
	}))
	defer server.Close()
	original := f.http
	f.http = server
	f.request(t, "POST", "/mcp", root.Token, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shop__lookup"}}`, 200)
	f.http = original
	if !checked.Load() {
		t.Fatal("release boundary not checked")
	}
}

// R14a: failed persistence withholds results, including calls with no new values.
func TestRememberFailureWithholdsHTTP(t *testing.T) {
	t.Parallel()
	for _, owner := range []bool{true, false} {
		for _, remember := range []bool{true, false} {
			t.Run(fmt.Sprintf("owner=%v/remember=%v", owner, remember), func(t *testing.T) {
				t.Parallel()
				p := policy()
				r := p["lookup"]
				if !owner {
					r.Owner = nil
				}
				if !remember {
					r.Remember = nil
				}
				p["lookup"] = r
				var f *fixture
				f = newPolicyFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					// A closed store fails Remember even with no new values, after the upstream send.
					if err := f.store.Close(); err != nil {
						t.Error(err)
					}
					return orderResult(1001), nil
				}, p)
				root := f.start(t, "shop/lookup")
				result := callTool(t, f.client(t, root.Token), "lookup", nil, true)
				if result.StructuredContent != nil {
					t.Fatal("result released after storage failure")
				}
				if owner && result.Content[0].(*mcp.TextContent).Text != ownerRefusal {
					t.Fatal("owner failure distinguishable")
				}
			})
		}
	}
}

// R9, R10: duplicate owner keys in streamed results cannot hide a foreign copy.
func TestOwnerSSEStrictHTTP(t *testing.T) {
	t.Parallel()
	for _, duplicate := range []bool{true, false} {
		t.Run(fmt.Sprint(duplicate), func(t *testing.T) {
			t.Parallel()
			raw := `{"customer_id":"` + principal + `","order_id":1001}`
			if duplicate {
				raw = `{"customer_id":"foreign","customer_id":"` + principal + `","order_id":1001}`
			}
			f := newShopFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{StructuredContent: json.RawMessage(raw)}, nil
			}, policy(), false)
			root := f.start(t, "shop/lookup", "shop/refund")
			client := f.client(t, root.Token)
			callTool(t, client, "lookup", nil, duplicate)
			callTool(t, client, "refund", map[string]any{"order_id": 1001, "amount_cents": 1}, duplicate)
		})
	}
}

// R10, R13: unowned errors keep content but cannot establish seen values.
func TestUnownedErrorContentHTTP(t *testing.T) {
	t.Parallel()
	f := newPolicyFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{
			&mcp.TextContent{Text: "failed", Meta: mcp.Meta{"detail": "kept"}, Annotations: &mcp.Annotations{Audience: []mcp.Role{"user"}}},
			&mcp.ImageContent{Data: []byte("data"), MIMEType: "image/png", Meta: mcp.Meta{"detail": "kept"}},
		}, StructuredContent: json.RawMessage(`{"order_id":1001}`)}, nil
	}, map[string]settings.Rule{"lookup": {Remember: map[string]settings.Path{"order": {"order_id"}}}})
	root := f.start(t, "shop/lookup")
	result := callTool(t, f.client(t, root.Token), "lookup", nil, true)
	text := result.Content[0].(*mcp.TextContent)
	image := result.Content[1].(*mcp.ImageContent)
	if text.Meta["detail"] != "kept" || text.Annotations == nil || image.Meta["detail"] != "kept" || result.StructuredContent == nil {
		t.Fatal("error content changed")
	}
	if err := f.store.Admit(root.Token, state.Call{Tool: "shop/lookup", Seen: []state.Value{{Kind: "order", JSON: "1001"}}}); err != state.ErrNotSeen {
		t.Fatal("error result remembered")
	}
}

// R5, R6, R12, R14: combined admission is durable before send, with no refusal effects.
func TestAtomicAdmissionBeforeSendHTTP(t *testing.T) {
	t.Parallel()
	p := policy()
	r := p["refund"]
	r.Taints = true
	p["refund"] = r
	var f *fixture
	var checked atomic.Bool
	var rootID string
	f = newPolicyFixture(t, time.Hour, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if req.Params.Name == "lookup" {
			return orderResult(1001), nil
		}
		entries := journal(t, f.stateDir, rootID)
		for _, entry := range entries {
			if entry.Type == "admit" && entry.Taint && entry.Key == `["shop/refund","1001"]` {
				checked.Store(true)
			}
		}
		if !checked.Load() {
			t.Error("shop reached before combined admission was on disk")
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
	}, p)
	root := f.start(t, "shop/lookup", "shop/refund")
	rootID = root.RunID
	client := f.client(t, root.Token)
	callTool(t, client, "refund", map[string]any{"order_id": 1001, "amount_cents": 1}, true)
	callTool(t, client, "lookup", nil, false)
	callTool(t, client, "refund", map[string]any{"order_id": 1001, "amount_cents": 10001}, true)
	tainted, err := f.store.Tainted(root.Token)
	if err != nil || tainted {
		t.Fatal("refusal tainted run")
	}
	total, err := f.store.Total(root.Token, `["shop/refund","1001"]`)
	if err != nil || total != 0 {
		t.Fatal("refusal counted")
	}
	callTool(t, client, "refund", map[string]any{"order_id": 1001, "amount_cents": 1}, false)
	if !checked.Load() {
		t.Fatal("send boundary not checked")
	}
}

// R8b: ambiguous envelopes and duplicate argument keys never reach the tool server.
func TestStrictCallEnvelopeHTTP(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Hour, nil)
	root := f.start(t, "shop/refund")
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/call","params":{"name":"shop__refund","arguments":{"x":1,"x":2}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shop__refund","name":"shop__lookup","arguments":{"x":1,"x":2}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shop__refund","arguments":{},"arguments":{}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{},"params":{"name":"shop__refund","arguments":{"x":1,"x":2}}}`,
		`{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{"name":"shop__refund"}}`,
	} {
		f.request(t, "POST", "/mcp", root.Token, body, 400)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) != 0 {
		t.Fatal("ambiguous envelope reached shop")
	}
}

// R14, R17: full seen storage withholds the whole result without partial remembering.
func TestRememberFullHTTP(t *testing.T) {
	t.Parallel()
	for _, owner := range []bool{true, false} {
		t.Run(fmt.Sprint(owner), func(t *testing.T) {
			t.Parallel()
			ids := make([]int, state.MaxSeenValues+1)
			for i := range ids {
				ids[i] = i
			}
			rule := settings.Rule{Remember: map[string]settings.Path{"order": {"ids", "*"}}}
			if owner {
				rule.Owner = settings.Path{"customer_id"}
			}
			f := newPolicyFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{StructuredContent: map[string]any{"customer_id": principal, "ids": ids}}, nil
			}, map[string]settings.Rule{"lookup": rule})
			root := f.start(t, "shop/lookup")
			result := callTool(t, f.client(t, root.Token), "lookup", nil, true)
			want := stateRefusal(state.ErrFull)
			if owner {
				want = ownerRefusal
			}
			if result.StructuredContent != nil || result.Content[0].(*mcp.TextContent).Text != want {
				t.Fatal("full storage released result")
			}
			if err := f.store.Admit(root.Token, state.Call{Tool: "shop/lookup", Seen: []state.Value{{Kind: "order", JSON: "0"}}}); err != state.ErrNotSeen {
				t.Fatal("failed remember partially stored values")
			}
		})
	}
}

// R18: rule diagnostics identify the decision without recording caller-controlled data.
func TestRefusalLogsHTTP(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Hour, nil)
	root := f.start(t, "shop/refund")
	client := f.client(t, root.Token)
	for _, name := range []string{"shop__lookup", secretArgument} {
		result, err := client.CallTool(context.Background(), &mcp.CallToolParams{Name: name})
		if err != nil || !result.IsError {
			t.Fatal("tool was not refused")
		}
	}
	f.request(t, "POST", "/mcp", root.Token, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shop__refund","arguments":[]}}`, 200)
	f.request(t, "POST", "/mcp", root.Token, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shop__refund","arguments":{"x":1,"x":2}}}`, 400)
	logs := f.logs.String()
	for _, fields := range []string{
		"server=shop tool=lookup run_id=" + root.RunID + " category=tool",
		"server=shop tool=refund run_id=" + root.RunID + " category=arguments",
		`msg="tool decision" run_id=` + root.RunID + " category=tool",
		`msg="tool decision" run_id=` + root.RunID + " category=arguments",
	} {
		if !strings.Contains(logs, fields) {
			t.Fatal("missing refusal diagnostic")
		}
	}
	assertLogs(t, logs, root.Token)
}

// R18: each admission refusal has a fixed rule category, including wrapped errors.
func TestAdmissionCategories(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err      error
		category string
	}{
		{state.ErrDenied, "tool"}, {state.ErrNoRun, "tool"},
		{state.ErrNotSeen, "seen"}, {state.ErrTainted, "tainted"},
		{state.ErrLimit, "limit"}, {state.ErrFull, "full"},
		{errors.New("write failed"), "storage"},
	} {
		t.Run(tc.category+"/"+tc.err.Error(), func(t *testing.T) {
			t.Parallel()
			if stateCategory(fmt.Errorf("admission: %w", tc.err)) != tc.category {
				t.Fatal("wrong admission category")
			}
		})
	}
}

// R8b: the shop's struct decoder must not spend or select a different value.
func TestFoldedArgumentKeysHTTP(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, field, extra string
		nested, id, inner  bool
	}{
		{"sum-capitals", "amount_cents", "AMOUNT_CENTS", false, false, false},
		{"sum-unicode", "amount_cents", `amount_cent\u017f`, false, false, false},
		{"sum-kelvin", "kents", `\u212Aents`, false, false, false},
		{"sum-ascii", "amountCents", "amountcents", false, false, false},
		{"seen-per-unicode", "orders", `order\u017f`, false, true, false},
		{"seen-per-ascii", "orderID", "orderid", false, true, false},
		{"nested-unicode", "details", `detail\u017f`, true, false, false},
		{"nested-ascii", "Details", "details", true, false, false},
		{"nested-path", "details", "AMOUNT_CENTS", true, false, true},
	} {
		for _, variant := range []string{"attack", "plain", "note", "unruled"} {
			t.Run(tc.name+"/"+variant, func(t *testing.T) {
				t.Parallel()
				type values struct {
					Snake  int64  `json:"amount_cents"`
					Camel  int64  `json:"amountCents"`
					Kents  int64  `json:"kents"`
					Orders string `json:"orders"`
					ID     string `json:"orderID"`
				}
				var mu sync.Mutex
				total := int64(0)
				foreign := false
				p := policy()
				r := p["refund"]
				if tc.id {
					r.Seen[0].Path = settings.Path{tc.field}
					r.Limit.Per = settings.Path{tc.field}
				} else if tc.nested {
					r.Limit.Sum = settings.Path{tc.field, "amount_cents"}
				} else {
					r.Limit.Sum = settings.Path{tc.field}
				}
				if variant == "unruled" {
					r = settings.Rule{}
				}
				p["refund"] = r
				var extraName string
				if err := json.Unmarshal([]byte(`"`+tc.extra+`"`), &extraName); err != nil {
					t.Fatal("invalid test name")
				}
				properties := map[string]any{"order_id": map[string]any{}, "amount_cents": map[string]any{}, "note": map[string]any{}, tc.field: map[string]any{}}
				if !tc.inner {
					properties[extraName] = map[string]any{}
				}
				if tc.nested {
					fields := map[string]any{"amount_cents": map[string]any{}}
					if tc.inner {
						fields[extraName] = map[string]any{}
					}
					properties[tc.field] = map[string]any{"type": "object", "properties": fields}
				}
				f := newShopFixture(t, time.Hour, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					if req.Params.Name == "lookup" {
						return orderResult("shown-order"), nil
					}
					var v values
					if tc.nested {
						var nested struct {
							Details values `json:"details"`
						}
						if err := json.Unmarshal(req.Params.Arguments, &nested); err != nil {
							return nil, err
						}
						v = nested.Details
					} else if err := json.Unmarshal(req.Params.Arguments, &v); err != nil {
						return nil, err
					}
					amount := v.Snake + v.Camel + v.Kents
					id := "shown-order"
					if tc.id {
						amount = 1
						id = v.Orders + v.ID
					}
					mu.Lock()
					total += amount
					foreign = foreign || id != "shown-order"
					mu.Unlock()
					return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
				}, p, true, map[string]any{"type": "object", "properties": properties})
				root := f.start(t, "shop/lookup", "shop/refund")
				c := f.client(t, root.Token)
				callTool(t, c, "lookup", nil, false)
				base := `"` + tc.field + `":1`
				bad := `9000`
				if tc.id {
					base = `"amount_cents":1,"` + tc.field + `":"shown-order"`
					bad = `"unseen-order"`
				}
				if tc.nested {
					base = `"` + tc.field + `":{"amount_cents":1}`
					bad = `{"amount_cents":9000}`
				}
				if !tc.id {
					first := strings.Replace(base, ":1", ":9000", 1)
					callTool(t, c, "refund", json.RawMessage(`{"order_id":"shown-order",`+first+`}`), false)
				}
				extra := ""
				if variant == "attack" || variant == "unruled" {
					if tc.inner {
						base = `"details":{"amount_cents":1,"` + tc.extra + `":9000}`
					} else {
						extra = `,"` + tc.extra + `":` + bad
					}
				}
				if variant == "note" {
					extra = `,"note":"harmless"`
				}

				result, err := c.CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__refund", Arguments: json.RawMessage(`{"order_id":"shown-order",` + base + extra + `}`)})
				if err != nil {
					t.Fatal("refund exchange failed")
				}
				mu.Lock()
				defer mu.Unlock()
				if variant != "unruled" && (total > 10000 || foreign) {
					t.Errorf("shop ledger violated: total=%d, unseen=%v", total, foreign)
				}
				if variant == "attack" && !result.IsError {
					t.Error("ambiguous arguments accepted")
				}
				if variant != "attack" && result.IsError {
					t.Error("allowed arguments refused")
				}
				if variant == "attack" {
					want := int64(9000)
					if tc.id {
						want = 0
					}
					if total != want || foreign {
						t.Error("refused arguments changed shop ledger")
					}
				}
			})
		}
	}
}

func TestConfiguredOwnerRefusalHTTP(t *testing.T) {
	const text = "  No order with that number is available on this account. é  "
	p := map[string]settings.Rule{"lookup": {Owner: settings.Path{"customer_id"}, OwnerRefusal: text}, "refund": {Owner: settings.Path{"customer_id"}}}
	var mode atomic.Int32
	f := newPolicyFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		switch mode.Load() {
		case 0:
			return &mcp.CallToolResult{StructuredContent: map[string]any{"customer_id": "foreign"}}, nil
		case 1:
			return &mcp.CallToolResult{StructuredContent: map[string]any{}}, nil
		case 2:
			return &mcp.CallToolResult{IsError: true}, nil
		default:
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "unreadable"}}}, nil
		}
	}, p)
	root := f.start(t, "shop/lookup", "shop/refund")
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shop__lookup"}}`
	want := f.request(t, "POST", "/mcp", root.Token, body, 200)
	if !bytes.Contains(want, []byte(text)) {
		t.Fatal("configured text missing")
	}
	for i := int32(1); i <= 3; i++ {
		mode.Store(i)
		if got := f.request(t, "POST", "/mcp", root.Token, body, 200); !bytes.Equal(got, want) {
			t.Fatal("refusals differ")
		}
	}
	got := f.request(t, "POST", "/mcp", root.Token, strings.Replace(body, "shop__lookup", "shop__refund", 1), 200)
	if !bytes.Contains(got, []byte(ownerRefusal)) || bytes.Contains(got, []byte(text)) {
		t.Fatal("default changed")
	}
	for _, fault := range []int32{1, 2, 5, 6, 7, 8, 9} {
		f.fault.Store(fault)
		if got := f.request(t, "POST", "/mcp", root.Token, body, 200); !bytes.Equal(got, want) {
			t.Fatalf("wire fault %d differs", fault)
		}
	}
	f.remote.Close()
	if got := f.request(t, "POST", "/mcp", root.Token, body, 200); !bytes.Equal(got, want) {
		t.Fatal("connection refusal differs")
	}
	if strings.Contains(f.logs.String(), text) {
		t.Fatal("refusal logged")
	}
	assertAuditPrivate(t, f.stateDir, []string{text})
}
