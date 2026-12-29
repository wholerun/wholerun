package gateway

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"wholerun.dev/internal/settings"
)

// R8c: published names bound arguments even when additional properties are allowed.
func TestPublishedArgumentNamesHTTP(t *testing.T) {
	t.Parallel()
	for _, additional := range []bool{false, true} {
		for _, mode := range []string{"seen", "limit", "both", "unruled"} {
			t.Run(fmt.Sprintf("additional=%v/%s", additional, mode), func(t *testing.T) {
				t.Parallel()
				p := policy()
				r := p["refund"]
				switch mode {
				case "seen":
					r.Limit = nil
				case "limit":
					r.Seen = nil
					r.Limit.Per = nil
				case "unruled":
					r = settings.Rule{}
				}
				p["refund"] = r
				var total atomic.Int64
				f := newShopFixture(t, time.Hour, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					if req.Params.Name == "lookup" {
						return orderResult(1001), nil
					}
					total.Add(1)
					return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
				}, p, true, map[string]any{"type": "object", "properties": map[string]any{
					"order_id": map[string]any{}, "amount_cents": map[string]any{}, "note": map[string]any{},
				}, "additionalProperties": additional})
				root := f.start(t, "shop/lookup", "shop/refund")
				client := f.client(t, root.Token)
				callTool(t, client, "lookup", nil, false)
				// Count all requests after startup and lookup, not just tool calls.
				requests := f.requests.Load()
				result, err := client.CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__refund", Arguments: map[string]any{"order_id": 1001, "amount_cents": 1, "orderId": 1001}})
				if err != nil {
					t.Fatal("refund exchange failed")
				}
				if mode != "unruled" {
					if !result.IsError || result.Content[0].(*mcp.TextContent).Text != argumentsRefusal {
						t.Error("unlisted argument accepted")
					}
					if total.Load() != 0 || f.requests.Load() != requests {
						t.Error("unlisted argument reached shop")
					}
					if !strings.Contains(f.logs.String(), "category=arguments") {
						t.Error("missing arguments diagnostic")
					}
				} else if result.IsError || total.Load() != 1 {
					t.Error("unruled call not forwarded")
				}
				callTool(t, client, "refund", map[string]any{"order_id": 1001, "amount_cents": 1}, false)
				callTool(t, client, "refund", map[string]any{"order_id": 1001, "amount_cents": 1, "note": "optional"}, false)
				want := int64(2)
				if mode == "unruled" {
					want++
				}
				if total.Load() != want {
					t.Error("allowed calls missing from shop ledger")
				}
			})
		}
	}
}

// R8c: startup errors identify only the tool and settings location, never schema content.
func TestPublishedArgumentPathsHTTP(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, field, path string
		rule              settings.Rule
		properties        map[string]any
	}{
		{"absent", "seen", "/order_id", settings.Rule{Seen: []settings.Seen{{Path: settings.Path{"order_id"}, Kind: "order"}}}, nil},
		{"empty", "limit.sum", "/amount_cents", settings.Rule{Limit: &settings.Limit{Sum: settings.Path{"amount_cents"}, Max: 1}}, map[string]any{}},
		{"seen-typo", "seen", "/orderId", settings.Rule{Seen: []settings.Seen{{Path: settings.Path{"orderId"}, Kind: "order"}}}, map[string]any{"order_id": map[string]any{}}},
		{"sum-typo", "limit.sum", "/amount", settings.Rule{Limit: &settings.Limit{Sum: settings.Path{"amount"}, Max: 1}}, map[string]any{"amount_cents": map[string]any{}}},
		{"per-typo", "limit.per", "/orderId", settings.Rule{Limit: &settings.Limit{Sum: settings.Path{"amount_cents"}, Per: settings.Path{"orderId"}, Max: 1}}, map[string]any{"order_id": map[string]any{}, "amount_cents": map[string]any{}}},
		{"case", "seen", "/ORDER_ID", settings.Rule{Seen: []settings.Seen{{Path: settings.Path{"ORDER_ID"}, Kind: "order"}}}, map[string]any{"order_id": map[string]any{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			schema := map[string]any{"type": "object", "description": "private-schema-marker"}
			if tc.properties != nil {
				schema["properties"] = tc.properties
			}
			server := newServer()
			server.AddTool(&mcp.Tool{Name: "refund", InputSchema: schema}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) { return nil, nil })
			remote := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, Logger: quiet}))
			defer remote.Close()
			cfg := &settings.Settings{Servers: map[string]settings.Server{"shop": {URL: remote.URL}}, Tools: map[string]settings.Tool{"shop/refund": {Server: "shop", Name: "refund", AgentName: "shop__refund", Rule: tc.rule}}}
			g, err := New(context.Background(), cfg, nil, nil, testKey, nil)
			if err == nil {
				g.Close()
				t.Fatal("startup accepted invalid argument names")
			}
			want := fmt.Sprintf("tools.shop/refund.%s: argument path %q not published", tc.field, tc.path)
			if err.Error() != want {
				t.Errorf("startup error did not contain only tool and settings location: %s", err)
			}
		})
	}
}
