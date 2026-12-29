package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"wholerun.dev/internal/audit"
	"wholerun.dev/internal/settings"
	"wholerun.dev/internal/state"
)

// BenchmarkGateway includes loopback HTTP, real files and the production syncs
// (R14, R19a). Parallel cases measure refunds, with exactly eight MCP clients.
func BenchmarkGateway(b *testing.B) {
	for _, tc := range []struct {
		name                   string
		direct, refund, shared bool
		clients                int
	}{
		{name: "direct", direct: true, clients: 1},
		{name: "no_rules", clients: 1},
		{name: "seen_limit", refund: true, clients: 1},
		{name: "eight_one_run", refund: true, shared: true, clients: 8},
		{name: "eight_own_runs", refund: true, clients: 8},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.StopTimer()
			ctx, cancel := context.WithTimeout(b.Context(), 20*time.Minute)
			defer cancel()
			s := mcp.NewServer(&mcp.Implementation{Name: "bench-shop", Version: "1"}, &mcp.ServerOptions{Logger: quiet})
			for _, name := range []string{"lookup", "refund"} {
				s.AddTool(&mcp.Tool{Name: name, InputSchema: map[string]any{
					"type": "object", "properties": map[string]any{"order_id": map[string]any{"type": "string"}, "amount_cents": map[string]any{"type": "integer"}},
				}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					return &mcp.CallToolResult{StructuredContent: map[string]any{"order_id": "1001"}}, nil
				})
			}
			remote := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s },
				&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, Logger: quiet}))
			defer remote.Close()
			dir := filepath.Join(b.TempDir(), "state")
			store, err := state.Open(dir, 24*time.Hour)
			if err != nil {
				b.Fatal("state open failed")
			}
			defer func() {
				if store.Close() != nil {
					b.Error("state close failed")
				}
			}()
			log, err := audit.Open(dir)
			if err != nil {
				b.Fatal("audit open failed")
			}
			defer func() {
				if log.Close() != nil {
					b.Error("audit close failed")
				}
			}()
			cfg := &settings.Settings{Servers: map[string]settings.Server{"shop": {URL: remote.URL}}, Tools: map[string]settings.Tool{}}
			lookup := settings.Rule{}
			if tc.refund {
				lookup.Remember = map[string]settings.Path{"order": {"order_id"}}
			}
			cfg.Tools["shop/lookup"] = settings.Tool{Server: "shop", Name: "lookup", AgentName: "shop__lookup", Rule: lookup}
			if tc.refund {
				cfg.Tools["shop/refund"] = settings.Tool{Server: "shop", Name: "refund", AgentName: "shop__refund", Rule: settings.Rule{
					Seen:  []settings.Seen{{Path: settings.Path{"order_id"}, Kind: "order"}},
					Limit: &settings.Limit{Sum: settings.Path{"amount_cents"}, Per: settings.Path{"order_id"}, Max: settings.MaxInteger},
				}}
			}
			g, err := New(ctx, cfg, store, log, testKey, quiet)
			if err != nil {
				b.Fatal("gateway startup failed")
			}
			defer g.Close()
			front := httptest.NewServer(g)
			defer front.Close()
			call := func(session *mcp.ClientSession, name string) bool {
				r, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: map[string]any{"order_id": "1001", "amount_cents": 1}})
				return err == nil && r != nil && !r.IsError && r.StructuredContent != nil
			}
			// Rotate well below the call and file bounds. Setup and teardown are
			// untimed; the context also keeps every run below its 24-hour lifetime.
			for done := 0; done < b.N; {
				n := b.N - done
				if !tc.direct {
					n = min(8000, n)
				}
				var tokens []string
				sessions := make([]*mcp.ClientSession, tc.clients)
				transports := make([]*http.Transport, tc.clients)
				for i := range sessions {
					endpoint, token := remote.URL, ""
					if !tc.direct {
						if !tc.shared || i == 0 {
							var info state.Info
							tools := []string{"shop/lookup"}
							if tc.refund {
								tools = append(tools, "shop/refund")
							}
							token, info, err = store.Start("customer", tools)
							if err != nil || g.lifecycle("run_started", info) != nil {
								b.Fatal("run start failed")
							}
							tokens = append(tokens, token)
						} else {
							token = tokens[0]
						}
						endpoint = front.URL
					}
					tr := http.DefaultTransport.(*http.Transport).Clone()
					transports[i] = tr
					client := mcp.NewClient(&mcp.Implementation{Name: "benchmark", Version: "1"}, &mcp.ClientOptions{Logger: quiet})
					sessions[i], err = client.Connect(ctx, &mcp.StreamableClientTransport{
						Endpoint: endpoint + "/mcp", HTTPClient: &http.Client{Transport: authTransport{token: token, base: tr}},
						DisableStandaloneSSE: true, MaxRetries: -1,
					}, nil)
					if err != nil {
						b.Fatal("session connect failed")
					}
					if tc.refund && !call(sessions[i], "shop__lookup") {
						b.Fatal("lookup failed")
					}
				}
				name := "shop__lookup"
				if tc.direct {
					name = "lookup"
				} else if tc.refund {
					name = "shop__refund"
				}
				var wg sync.WaitGroup
				b.StartTimer()
				for i, session := range sessions {
					wg.Add(1)
					go func() {
						defer wg.Done()
						for j := i; j < n; j += tc.clients {
							if !call(session, name) {
								b.Error("call failed or refused")
								return
							}
						}
					}()
				}
				wg.Wait()
				b.StopTimer()
				for i, session := range sessions {
					if session.Close() != nil {
						b.Error("session close failed")
					}
					transports[i].CloseIdleConnections()
				}
				for _, token := range tokens {
					if store.End(token) != nil {
						b.Fatal("run end failed")
					}
				}
				if b.Failed() {
					b.FailNow()
				}
				done += n
			}
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "calls/s")
		})
	}
}
