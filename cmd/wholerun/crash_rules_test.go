//go:build darwin || linux || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"wholerun.dev/internal/state"
)

// crashLedger is independent of gateway state and records effects before returning.
type crashLedger struct {
	mu     sync.Mutex
	totals map[string]int64
	pages  map[string]bool
	gate   *callGate
}

type callGate struct {
	entered chan string
	release chan struct{}
	active  atomic.Int32
}

func (l *crashLedger) call(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	var args struct {
		Order  string `json:"order_id"`
		Amount int64  `json:"amount_cents"`
	}
	if json.Unmarshal(req.Params.Arguments, &args) != nil {
		return nil, fmt.Errorf("unreadable arguments")
	}
	l.mu.Lock()
	gate := l.gate
	switch req.Params.Name {
	case "refund":
		l.totals[args.Order] += args.Amount
	case "read_page":
		l.pages[args.Order] = true
	}
	l.mu.Unlock()
	if gate != nil && req.Params.Name != "use_order" {
		gate.active.Add(1)
		defer gate.active.Add(-1)
		gate.entered <- req.Params.Name
		select {
		case <-gate.release:
		case <-ctx.Done():
		}
	}
	if req.Params.Name == "lookup" {
		return &mcp.CallToolResult{StructuredContent: map[string]any{"customer_id": binaryPrincipal, "order_id": args.Order}}, nil
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
}

func crashClient(t *testing.T, address, token string) *mcp.ClientSession {
	t.Helper()
	tr := http.DefaultTransport.(*http.Transport).Clone()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	client := mcp.NewClient(&mcp.Implementation{Name: "crash-client", Version: "1"}, &mcp.ClientOptions{Logger: logger})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: address + "/mcp", HTTPClient: &http.Client{Transport: bearerTransport{token, tr}, Timeout: 5 * time.Second},
		DisableStandaloneSSE: true, MaxRetries: -1,
	}, nil)
	if err != nil {
		tr.CloseIdleConnections()
		t.Fatal("crash client connection failed")
	}
	t.Cleanup(func() { session.Close(); tr.CloseIdleConnections() })
	return session
}

func crashCall(t *testing.T, client *mcp.ClientSession, name, id string) {
	t.Helper()
	result, err := client.CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__" + name, Arguments: map[string]any{"order_id": id}})
	if err != nil || result.IsError {
		t.Fatalf("%s did not work across restart", name)
	}
}

func TestBinaryRulesCrash(t *testing.T) {
	t.Parallel()
	buildDir := t.TempDir()
	binary := filepath.Join(buildDir, "wholerun")
	build := exec.Command("go", "build", "-race", "-o", binary, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, output)
	}
	started := time.Now()
	var kills atomic.Int32
	t.Cleanup(func() {
		elapsed := time.Since(started)
		t.Logf("25 crash rounds across five directories: %s; kills during calls: %d", elapsed.Round(time.Millisecond), kills.Load())
		if kills.Load() < 20 {
			t.Error("most kills did not land during a call")
		}
		if elapsed > 40*time.Second {
			t.Error("crash rounds exceeded 40 seconds")
		}
	})
	for worker := range 5 {
		t.Run(fmt.Sprint(worker), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			ledger := &crashLedger{totals: make(map[string]int64), pages: make(map[string]bool)}
			quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
			shop := mcp.NewServer(&mcp.Implementation{Name: "crash-shop", Version: "1"}, &mcp.ServerOptions{Logger: quiet, SupportedProtocolVersions: []string{"2025-11-25"}})
			for _, name := range []string{"lookup", "refund", "read_page", "use_order"} {
				shop.AddTool(&mcp.Tool{Name: name, InputSchema: map[string]any{"type": "object", "properties": map[string]any{"order_id": map[string]any{}, "amount_cents": map[string]any{}}}}, ledger.call)
			}
			handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return shop }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, Logger: quiet})
			remote := httptest.NewServer(handler)
			defer func() { remote.Close() }()
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			listen := listener.Addr().String()
			listener.Close()
			address := "http://" + listen
			path := filepath.Join(dir, "settings.json")
			config := fmt.Sprintf(`{"listen":%q,"state":"state","servers":{"shop":{"url":%q}},"tools":{
    "shop/lookup":{"owner":"/customer_id","remember":{"order":"/order_id"}},
    "shop/refund":{"seen":{"/order_id":"order"},"limit":{"sum":"/amount_cents","per":"/order_id","max":10000}},
    "shop/read_page":{"taints":true},"shop/use_order":{"seen":{"/order_id":"order"}}
   }}`, listen, remote.URL)
			if err := os.WriteFile(path, []byte(config), 0600); err != nil {
				t.Fatal(err)
			}
			tr := http.DefaultTransport.(*http.Transport).Clone()
			defer tr.CloseIdleConnections()
			httpClient := &http.Client{Transport: tr, Timeout: 5 * time.Second}
			current := startProcess(t, binary, path, binaryKey)
			current.ready(t)
			for round := range 5 {
				id := fmt.Sprintf("order-%d-%d", worker, round)
				root := create(t, httpClient, address, "/runs", binaryKey, `{"principal":"`+binaryPrincipal+`","tools":["shop/lookup","shop/refund","shop/read_page","shop/use_order"]}`)
				children := make([]runReply, 3)
				clients := make([]*mcp.ClientSession, 3)
				for i := range children {
					children[i] = create(t, httpClient, address, "/runs/children", root.Token, `{"tools":["shop/lookup","shop/refund","shop/read_page","shop/use_order"]}`)
					clients[i] = crashClient(t, address, children[i].Token)
				}
				// This ID was received by a child before the kill and must remain usable by its parent.
				crashCall(t, clients[0], "lookup", id)
				gate := &callGate{entered: make(chan string, 64), release: make(chan struct{})}
				ledger.mu.Lock()
				ledger.gate = gate
				ledger.mu.Unlock()
				ctx, cancel := context.WithCancel(context.Background())
				var calls sync.WaitGroup
				for i := range 28 {
					calls.Add(1)
					go func() {
						defer calls.Done()
						name := "refund"
						if i >= 20 && i < 24 {
							name = "read_page"
						}
						if i >= 24 {
							name = "lookup"
						}
						_, _ = clients[i%len(clients)].CallTool(ctx, &mcp.CallToolParams{Name: "shop__" + name, Arguments: map[string]any{"order_id": id, "amount_cents": 1000}})
					}()
				}
				reached := make(map[string]bool)
				deadline := time.NewTimer(10 * time.Second)
				for len(reached) < 3 {
					select {
					case name := <-gate.entered:
						reached[name] = true
					case <-current.done:
						close(gate.release)
						cancel()
						calls.Wait()
						t.Fatalf("round %d: process stopped early: %v", round, current.err)
					case <-deadline.C:
						close(gate.release)
						cancel()
						calls.Wait()
						t.Fatalf("round %d: load did not reach all tools", round)
					}
				}
				deadline.Stop()
				if gate.active.Load() > 0 {
					kills.Add(1)
				}
				// SIGKILL while effects are pending at the shop, with other admissions racing on disk.
				current.stop(t, os.Kill, false)
				cancel()
				close(gate.release)
				calls.Wait()
				for _, client := range clients {
					client.Close()
				}
				// Drain even requests buffered before the kill, so the independent ledger is final.
				remote.Close()
				ledger.mu.Lock()
				ledger.gate = nil
				shopTotal := ledger.totals[id]
				pageReached := ledger.pages[id]
				ledger.mu.Unlock()
				store, err := state.Open(filepath.Join(dir, "state"), 24*time.Hour)
				if err != nil {
					t.Fatalf("round %d: reopen failed", round)
				}
				key, _ := json.Marshal([]string{"shop/refund", id})
				total, err := store.Total(root.Token, string(key))
				if err != nil {
					t.Fatal("total unavailable after kill")
				}
				if total < shopTotal || shopTotal > 10000 {
					t.Fatalf("round %d: reservation ledger mismatch", round)
				}
				tainted, err := store.Tainted(root.Token)
				if err != nil || (pageReached && !tainted) {
					t.Fatal("sent page lost its taint")
				}
				encodedID, _ := json.Marshal(id)
				if err := store.Admit(root.Token, state.Call{Tool: "shop/use_order", Seen: []state.Value{{Kind: "order", JSON: string(encodedID)}}}); err != nil {
					t.Fatal("received ID lost from state")
				}
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
				values := []string{binaryKey, binaryPrincipal, binaryArgument, id, root.Token}
				for _, child := range children {
					values = append(values, child.Token)
				}
				for _, value := range values {
					if strings.Contains(current.logs.String(), value) {
						t.Fatal("private value in crash logs")
					}
				}
				tr.CloseIdleConnections()
				// Keep the drained ledger, but avoid racing other tests for the freed port.
				previousURL := remote.URL
				remote = httptest.NewServer(handler)
				config = strings.Replace(config, previousURL, remote.URL, 1)
				if err := os.WriteFile(path, []byte(config), 0600); err != nil {
					t.Fatal(err)
				}
				current = startProcess(t, binary, path, binaryKey)
				current.ready(t)
				parentClient := crashClient(t, address, root.Token)
				crashCall(t, parentClient, "use_order", id)
				parentClient.Close()
			}
			current.stop(t, os.Kill, false)
		})
	}
}
