package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestShopHTTP(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	server := httptest.NewServer(shop())
	defer server.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "shop-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: server.URL + "/mcp", DisableStandaloneSSE: true, MaxRetries: -1,
	}, nil)
	if err != nil {
		t.Fatal("shop connection failed")
	}
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 4 {
		t.Fatal("expected four published tools")
	}
	want := map[string][]string{
		"lookup_order": {"order_id"}, "refund_order": {"amount_cents", "order_id"},
		"read_page": {"url"}, "send_email": {"text", "to"},
	}
	for _, tool := range tools.Tools {
		data, err := json.Marshal(tool.InputSchema)
		var schema struct {
			Properties map[string]any `json:"properties"`
			Required   []string       `json:"required"`
		}
		if err != nil || json.Unmarshal(data, &schema) != nil {
			t.Fatal("unreadable published schema")
		}
		slices.Sort(schema.Required)
		if !slices.Equal(schema.Required, want[tool.Name]) || len(schema.Properties) != len(want[tool.Name]) {
			t.Fatal("schema must publish and require every argument")
		}
	}
	call := func(name string, args any) *mcp.CallToolResult {
		t.Helper()
		r, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil || r == nil || r.IsError {
			t.Fatal("demo tool call failed")
		}
		return r
	}
	for _, id := range []string{"1001", "1002"} {
		r := call("lookup_order", map[string]any{"order_id": id})
		data, err := json.Marshal(r.StructuredContent)
		var o order
		if err != nil || json.Unmarshal(data, &o) != nil || o.ID != id || o.Customer == "" || o.Item == "" || o.Total <= 0 {
			t.Fatal("demo order fields missing")
		}
	}
	for i := 1; i <= 2; i++ {
		r := call("refund_order", map[string]any{"order_id": "1001", "amount_cents": 9000})
		data, err := json.Marshal(r.StructuredContent)
		var result struct {
			Total int64 `json:"total_cents"`
		}
		if err != nil || json.Unmarshal(data, &result) != nil || result.Total != int64(i*9000) {
			t.Fatal("demo shop must count both refunds without a limit")
		}
	}
	var fetched atomic.Bool
	page := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { fetched.Store(true) }))
	defer page.Close()
	call("read_page", map[string]any{"url": page.URL})
	if fetched.Load() {
		t.Fatal("demo page fetched a URL")
	}
	call("send_email", map[string]any{"to": "unused", "text": "demo"})
	r, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "lookup_order", Arguments: map[string]any{"order_id": "missing"}})
	if err != nil || r == nil || !r.IsError {
		t.Fatal("missing order must return a tool error")
	}
}
