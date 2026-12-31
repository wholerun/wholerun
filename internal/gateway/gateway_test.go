package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"wholerun.dev/internal/audit"
	"wholerun.dev/internal/settings"
	"wholerun.dev/internal/state"
	"wholerun.dev/internal/strictjson"
)

const testKey = "start-key-for-integration-tests"
const principal = "private-principal-value"
const secretArgument = "private-argument-value"
const upstreamToken = "private-upstream-credential"

// lockedBuffer is also used when a real server writes logs concurrently.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// fixture records HTTP traffic and durable state for integration tests.
type fixture struct {
	gateway     *Gateway
	http        *httptest.Server
	remote      *httptest.Server
	store       *state.Store
	stateDir    string
	logs        lockedBuffer
	mu          sync.Mutex
	calls       []string
	args        []string
	sessions    []string
	hook        func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error)
	requests    atomic.Int64
	fault       atomic.Int32
	redirects   atomic.Int32
	destination *httptest.Server
}

func newFixture(
	t *testing.T,
	lifetime time.Duration,
	hook func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error),
) *fixture {
	t.Helper()
	return newPolicyFixture(t, lifetime, hook, nil)
}

func newPolicyFixture(t *testing.T, lifetime time.Duration, hook func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error), policy map[string]settings.Rule) *fixture {
	t.Helper()
	return newShopFixture(t, lifetime, hook, policy, true)
}

func newShopFixture(t *testing.T, lifetime time.Duration, hook func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error), policy map[string]settings.Rule, jsonResponse bool, schemas ...map[string]any) *fixture {
	t.Helper()
	f := &fixture{hook: hook}
	server := mcp.NewServer(
		&mcp.Implementation{Name: "test-server", Version: "1"},
		&mcp.ServerOptions{
			Logger:                    quiet,
			PageSize:                  1,
			SupportedProtocolVersions: []string{"2025-11-25"},
		},
	)
	for _, name := range []string{"refund", "lookup", "hidden", "read_page", "send_email"} {
		schema := map[string]any{"type": "object", "properties": map[string]any{
			"order_id": map[string]any{}, "amount_cents": map[string]any{}, "note": map[string]any{}, "count": map[string]any{},
		}}
		if len(schemas) != 0 {
			schema = schemas[0]
		}
		server.AddTool(&mcp.Tool{
			Name:         name,
			Description:  "description for " + name,
			InputSchema:  schema,
			OutputSchema: map[string]any{"type": "object"},
			Meta:         mcp.Meta{"private": "metadata"},
		}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			f.mu.Lock()
			f.calls = append(f.calls, req.Params.Name)
			f.args = append(f.args, string(req.Params.Arguments))
			f.sessions = append(f.sessions, req.Session.ID())
			f.mu.Unlock()
			if f.hook != nil {
				return f.hook(ctx, req)
			}
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{
					Text: "ok",
					Meta: mcp.Meta{"private": "metadata"},
				}},
				StructuredContent: map[string]any{"ok": true},
				Meta:              mcp.Meta{"private": "metadata"},
				IsError:           false,
			}, nil
		})
	}
	handler := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{JSONResponse: jsonResponse, Logger: quiet},
	)
	f.destination = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.redirects.Add(1)
		http.Error(w, "unexpected redirect", 500)
	}))
	t.Cleanup(f.destination.Close)
	f.remote = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		if r.URL.Path == "/redirected" {
			f.redirects.Add(1)
			http.Error(w, "unexpected redirect", 500)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+upstreamToken {
			http.Error(w, "missing credential", 401)
			return
		}
		if r.Method == "POST" {
			b, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(b))
			var envelope struct {
				Method string          `json:"method"`
				ID     json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(b, &envelope)
			if envelope.Method == "tools/list" && f.fault.Load() == 9 {
				writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": envelope.ID, "error": map[string]any{"code": -32603, "message": secretArgument}})
				return
			}
			if envelope.Method == "tools/call" && f.fault.Load() != 0 {
				f.mu.Lock()
				f.calls = append(f.calls, "received")
				f.mu.Unlock()
				switch f.fault.Load() {
				case 1:
					conn, _, err := w.(http.Hijacker).Hijack()
					if err == nil {
						conn.Close()
					}
				case 2:
					http.Error(w, "remote error "+secretArgument, 500)
				case 3:
					http.Redirect(w, r, f.destination.URL, http.StatusTemporaryRedirect)
				case 4:
					http.Redirect(w, r, "/redirected", http.StatusTemporaryRedirect)
				case 5:
					writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": envelope.ID, "error": map[string]any{"code": -32603, "message": secretArgument}})
				case 6:
					w.Header().Set("Content-Type", "application/json")
					io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(envelope.ID)+`,"result":{`)
				case 7:
					w.Header().Set("Content-Length", fmt.Sprint((16<<20)+1))
					w.WriteHeader(200)
				case 8:
					writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": "unmatched", "result": map[string]any{"content": []any{}}})
				}
				return
			}
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(f.remote.Close)
	var err error
	f.stateDir = filepath.Join(t.TempDir(), "state")
	f.store, err = state.Open(f.stateDir, lifetime)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.store.Close() })
	cfg := &settings.Settings{
		Servers: map[string]settings.Server{"shop": {URL: f.remote.URL, Token: upstreamToken}},
		Tools:   map[string]settings.Tool{},
	}
	if policy == nil {
		policy = map[string]settings.Rule{"lookup": {}, "refund": {}}
	}
	for name, rule := range policy {
		cfg.Tools["shop/"+name] = settings.Tool{Server: "shop", Name: name, AgentName: "shop__" + name, Rule: rule}
	}
	auditLog, err := audit.Open(f.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = auditLog.Close() })
	f.gateway, err = New(context.Background(), cfg, f.store, auditLog, testKey, slog.New(slog.NewTextHandler(&f.logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	f.http = httptest.NewServer(f.gateway)
	f.http.Client().Timeout = time.Minute
	t.Cleanup(f.gateway.Close)
	t.Cleanup(f.http.Close)
	return f
}

// credentials decodes a run creation response.
type credentials struct {
	RunID   string    `json:"run_id"`
	Token   string    `json:"token"`
	Expires time.Time `json:"expires_at"`
}

func (f *fixture) request(t *testing.T, method, path, token, body string, status int) []byte {
	t.Helper()
	return f.requestVersion(t, method, path, token, body, status, "")
}

func (f *fixture) requestVersion(t *testing.T, method, path, token, body string, status int, version string) []byte {
	t.Helper()
	req, err := http.NewRequest(method, f.http.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if version != "" {
		req.Header.Set("MCP-Protocol-Version", version)
		var call struct {
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		if json.Unmarshal([]byte(body), &call) != nil {
			t.Fatal("invalid versioned request")
		}
		req.Header.Set("Mcp-Method", call.Method)
		req.Header.Set("Mcp-Name", call.Params.Name)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	res, err := f.http.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != status {
		t.Fatalf("%s %s: got %d, want %d", method, path, res.StatusCode, status)
	}
	if status == 201 && res.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("token reply may be cached")
	}
	return b
}

func (f *fixture) start(t *testing.T, tools ...string) credentials {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"principal": principal, "tools": tools})
	var c credentials
	if err := json.Unmarshal(f.request(t, "POST", "/runs", testKey, string(b), 201), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func (f *fixture) child(t *testing.T, token string, status int, tools ...string) credentials {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"tools": tools})
	data := f.request(t, "POST", "/runs/children", token, string(b), status)
	var c credentials
	if status == 201 {
		if err := json.Unmarshal(data, &c); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// authTransport authenticates the test client.
type authTransport struct {
	token string
	base  http.RoundTripper
}

func (a authTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+a.token)
	return a.base.RoundTrip(r)
}

func (f *fixture) client(t *testing.T, token string) *mcp.ClientSession {
	t.Helper()
	tr := http.DefaultTransport.(*http.Transport).Clone()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, &mcp.ClientOptions{Logger: quiet})
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             f.http.URL + "/mcp",
		HTTPClient:           &http.Client{Transport: authTransport{token: token, base: tr}},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		tr.CloseIdleConnections()
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close(); tr.CloseIdleConnections() })
	return session
}

func listed(t *testing.T, c *mcp.ClientSession) []string {
	t.Helper()
	r, err := c.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, tool := range r.Tools {
		names = append(names, tool.Name)
		if tool.OutputSchema != nil || tool.Meta != nil || tool.Description == "" || tool.InputSchema == nil {
			t.Fatal("tool metadata was not filtered")
		}
	}
	return names
}

func TestRuns(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Hour, nil)
	unauthorized := f.request(t, "POST", "/runs", "", `{}`, 401)
	for _, token := range []string{"wrong", testKey + "x"} {
		if !bytes.Equal(unauthorized, f.request(t, "POST", "/runs", token, `{}`, 401)) {
			t.Fatal("different unauthorized response")
		}
	}
	root := f.start(t, "shop/refund", "shop/lookup")
	f.request(t, "POST", "/runs", root.Token, `{}`, 401)
	for _, path := range []string{"/mcp", "/runs/children"} {
		f.request(t, "POST", path, testKey, `{}`, 401)
	}
	f.request(t, "POST", "/runs", testKey, `{"principal":"p","tools":["shop/hidden"]}`, 400)
	f.request(t, "POST", "/runs/children", root.Token, `{"tools":["shop/refund"],"principal":"replacement"}`, 400)
	child := f.child(t, root.Token, 201, "shop/refund")
	if !child.Expires.Equal(root.Expires) {
		t.Fatal("child changed expiry")
	}
	grandchild := f.child(t, child.Token, 201, "shop/refund")
	f.child(t, child.Token, 403, "shop/lookup")
	f.child(t, child.Token, 403, "shop/hidden")
	if got := listed(t, f.client(t, root.Token)); !slices.Equal(got, []string{"shop__lookup", "shop__refund"}) {
		t.Fatal(got)
	}
	if got := listed(t, f.client(t, child.Token)); !slices.Equal(got, []string{"shop__refund"}) {
		t.Fatal(got)
	}
	second := f.start(t, "shop/lookup")
	if got := listed(t, f.client(t, second.Token)); !slices.Equal(got, []string{"shop__lookup"}) {
		t.Fatal(got)
	}
	token := grandchild.Token
	for depth := 2; depth < state.MaxDepth; depth++ {
		token = f.child(t, token, 201, "shop/refund").Token
	}
	f.child(t, token, 503, "shop/refund")
	f.request(t, "DELETE", "/runs", grandchild.Token, "", 204)
	if !bytes.Equal(unauthorized, f.request(t, "POST", "/mcp", grandchild.Token, `{}`, 401)) {
		t.Fatal("ended response differs")
	}
	f.request(t, "POST", "/mcp", token, `{}`, 401)
	listed(t, f.client(t, child.Token))
	listed(t, f.client(t, root.Token))
	f.request(t, "DELETE", "/runs", child.Token, "", 204)
	f.request(t, "POST", "/mcp", child.Token, `{}`, 401)
	listed(t, f.client(t, root.Token))
	f.request(t, "DELETE", "/runs", root.Token, "", 204)
	f.request(t, "POST", "/mcp", root.Token, `{}`, 401)
	listed(t, f.client(t, second.Token))
	assertLogs(t, f.logs.String(), root.Token, child.Token, grandchild.Token, second.Token, token)
}

func assertLogs(t *testing.T, logs string, tokens ...string) {
	t.Helper()
	for _, value := range append(tokens, testKey, principal, secretArgument, upstreamToken) {
		if value != "" && strings.Contains(logs, value) {
			t.Fatal("sensitive value in logs")
		}
	}
}

func TestPrivateCacheScope(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Hour, nil)
	root := f.start(t, "shop/refund")
	for _, method := range []string{"tools/list", "server/discover"} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			version := mcp.SupportedProtocolVersions()[0]
			body, err := json.Marshal(map[string]any{
				"jsonrpc": "2.0", "id": 1, "method": method,
				"params": map[string]any{"_meta": mcp.Meta{
					mcp.MetaKeyProtocolVersion:    version,
					mcp.MetaKeyClientCapabilities: &mcp.ClientCapabilities{},
					mcp.MetaKeyClientInfo:         &mcp.Implementation{Name: "cache-test", Version: "1"},
				}},
			})
			if err != nil {
				t.Fatal("cannot encode request")
			}
			req, err := http.NewRequest(http.MethodPost, f.http.URL+"/mcp", bytes.NewReader(body))
			if err != nil {
				t.Fatal("cannot create request")
			}
			req.Header.Set("Authorization", "Bearer "+root.Token)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("MCP-Protocol-Version", version)
			req.Header.Set("MCP-Method", method)
			res, err := f.http.Client().Do(req)
			if err != nil {
				t.Fatal("request failed")
			}
			defer res.Body.Close()
			data, err := io.ReadAll(res.Body)
			if err != nil || res.StatusCode != http.StatusOK {
				t.Fatalf("cannot read successful reply: status=%d", res.StatusCode)
			}
			var reply struct {
				Result struct {
					CacheScope string `json:"cacheScope"`
				} `json:"result"`
				Error json.RawMessage `json:"error"`
			}
			if err := json.Unmarshal(data, &reply); err != nil {
				t.Fatal("invalid JSON reply")
			}
			if len(reply.Error) != 0 || reply.Result.CacheScope != "private" {
				t.Fatalf("%s did not return a private cache scope", method)
			}
		})
	}
}

func TestDenyByDefault(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Hour, nil)
	root := f.start(t, "shop/refund")
	c := f.client(t, root.Token)
	for _, name := range []string{"shop__hidden", "shop/hidden", "shop__lookup", "shop/lookup", "shop/refund", "refund", "other__refund"} {
		result, err := c.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: map[string]any{}})
		if err != nil || !result.IsError || result.Content[0].(*mcp.TextContent).Text != refusal {
			t.Fatalf("%s was not refused with fixed message", name)
		}
	}
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"Name":"shop__lookup"}}`,
	} {
		if reply := f.request(t, "POST", "/mcp", root.Token, body, 200); !bytes.Contains(reply, []byte(refusal)) {
			t.Fatal("alternate spelling bypassed fixed refusal")
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) != 0 {
		t.Fatal("denied call reached server")
	}
}

func TestStrictArguments(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Hour, nil)
	root := f.start(t, "shop/refund")
	c := f.client(t, root.Token)
	for _, args := range []string{`{"x":1,"x":2}`, `{"x":{"a":1,"a":2}}`, `{"x":[{"a":1,"a":2}]}`, `null`, `[]`, `1`} {
		// Raw HTTP preserves duplicate members that a normal SDK client would collapse.
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shop__refund","arguments":` + args + `}}`
		status := 200
		if strings.HasPrefix(args, "{") {
			status = 400
		}
		reply := f.request(t, "POST", "/mcp", root.Token, body, status)
		if status == 200 && !bytes.Contains(reply, []byte(argumentsRefusal)) {
			t.Fatal("invalid arguments accepted")
		}
	}
	f.mu.Lock()
	n := len(f.calls)
	f.mu.Unlock()
	if n != 0 {
		t.Fatal("invalid call reached server")
	}
	args := `{ "z": 900719925474099312345678901234567890, ` +
		`"decimal": 1.23456789012345678901234567890, "value":"` + secretArgument +
		`", "markup":"<&>", "a": [1.00,1e+100] }`
	result, err := c.CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__refund", Arguments: json.RawMessage(args)})
	if err != nil || result.IsError || result.StructuredContent == nil {
		t.Fatalf("ordinary call failed: %v", err)
	}
	if result.Meta["private"] != nil || result.Content[0].(*mcp.TextContent).Meta["private"] != "metadata" {
		t.Fatal("result metadata was not forwarded correctly")
	}
	value, _ := strictjson.Decode([]byte(args))
	want, _ := strictjson.Encode(value)
	f.mu.Lock()
	got := f.args[0]
	f.mu.Unlock()
	if got != string(want) {
		t.Fatal("server did not receive the checked encoding")
	}
	_, err = c.CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__refund"})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.args[1] != "{}" {
		t.Fatal("absent arguments not normalized")
	}
	if f.sessions[0] == f.sessions[1] {
		t.Fatal("upstream session reused")
	}
	assertLogs(t, f.logs.String(), root.Token)
}

func TestToolErrorForwarded(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Hour, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			Content:           []mcp.Content{&mcp.TextContent{Text: secretArgument}},
			StructuredContent: map[string]any{"failed": true},
			IsError:           true,
			Meta:              mcp.Meta{"private": "metadata"},
		}, nil
	})
	root := f.start(t, "shop/refund")
	result, err := f.client(t, root.Token).CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__refund"})
	if err != nil || !result.IsError || result.Content[0].(*mcp.TextContent).Text != secretArgument ||
		result.StructuredContent.(map[string]any)["failed"] != true || result.Meta["private"] != nil {
		t.Fatal("tool error was not forwarded correctly")
	}
	assertLogs(t, f.logs.String(), root.Token)
}

func TestStrictRequests(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Hour, nil)
	for _, body := range []string{
		`null`, `[]`,
		`{"principal":"a","principal":"b","tools":["shop/refund"]}`,
		`{"principal":"a","Principal":"b","tools":["shop/refund"]}`,
		`{"principal":"a","tools":["shop/refund"],"extra":true}`,
		strings.Repeat(" ", settings.MaxBytes) + `{}`,
	} {
		f.request(t, "POST", "/runs", testKey, body, 400)
	}
	root := f.start(t, "shop/refund")
	f.request(t, "POST", "/runs/children", root.Token, `{"tools":["shop/refund"],"tools":["shop/refund"]}`, 400)
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"x":{"k":1,"k":2}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call"}`,
	} {
		f.request(t, "POST", "/mcp", root.Token, body, 400)
	}
}

func TestPrincipalTooLong(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Hour, nil)
	body, err := json.Marshal(map[string]any{
		"principal": strings.Repeat("x", state.MaxNameBytes+1),
		"tools":     []string{"shop/refund"},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.request(t, "POST", "/runs", testKey, string(body), http.StatusBadRequest)
}

func TestNoRetryOrRedirect(t *testing.T) {
	t.Parallel()
	for mode := int32(1); mode <= 4; mode++ {
		t.Run(fmt.Sprint(mode), func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, time.Hour, nil)
			root := f.start(t, "shop/refund")
			c := f.client(t, root.Token)
			f.fault.Store(mode)
			result, err := c.CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__refund", Arguments: map[string]any{"value": secretArgument}})
			if err != nil || !result.IsError || result.Content[0].(*mcp.TextContent).Text != callFailure {
				t.Fatal("transport error was not fixed")
			}
			f.mu.Lock()
			n := len(f.calls)
			f.mu.Unlock()
			if n != 1 || f.redirects.Load() != 0 {
				t.Fatalf("calls=%d redirects=%d", n, f.redirects.Load())
			}
			if !strings.Contains(f.logs.String(), "category=transport") {
				t.Fatal("missing safe diagnostic")
			}
			assertLogs(t, f.logs.String(), root.Token)
		})
	}
}

func TestEndDuringCall(t *testing.T) {
	t.Parallel()
	entered := make(chan struct{})
	release := make(chan struct{})
	f := newFixture(t, time.Hour, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: secretArgument}}}, nil
	})
	root := f.start(t, "shop/refund")
	c := f.client(t, root.Token)
	done := make(chan error, 1)
	go func() {
		result, err := c.CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__refund"})
		if err == nil && result.IsError {
			err = fmt.Errorf("withheld")
		}
		done <- err
	}()
	<-entered
	f.request(t, "DELETE", "/runs", root.Token, "", 204)
	close(release)
	if err := <-done; err == nil || strings.Contains(err.Error(), secretArgument) {
		t.Fatal("ended result released")
	}
	assertLogs(t, f.logs.String(), root.Token)
}

func TestExpiredToken(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 20*time.Millisecond, nil)
	root := f.start(t, "shop/refund")
	deadline := time.Now().Add(time.Minute)
	for time.Now().Before(root.Expires) {
		if time.Now().After(deadline) {
			t.Fatal("expiry deadline exceeded")
		}
		runtime.Gosched()
	}
	f.request(t, "POST", "/mcp", root.Token, `{}`, 401)
}

func TestInvalidStartKey(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Hour, nil)
	for _, key := range []string{
		"", strings.Repeat("x", 19),
		strings.Repeat("x", 20) + "\n",
		strings.Repeat("x", 20) + "\t",
		strings.Repeat("x", 20) + " ",
		strings.Repeat("界", 7),
	} {
		g, err := New(context.Background(), f.gateway.settings, f.store, nil, key, quiet)
		if err == nil {
			g.Close()
			t.Fatal("invalid start key accepted")
		}
		if !strings.Contains(err.Error(), "WHOLERUN_START_KEY") {
			t.Fatal("start key error did not name the environment variable")
		}
	}
}

func TestHostAndOrigin(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Hour, nil)
	for _, method := range []string{"GET", "POST", "DELETE"} {
		for _, path := range []string{"/runs", "/runs/children", "/mcp", "/other"} {
			for _, attack := range []string{"host", "origin", "fetch"} {
				req, _ := http.NewRequest(method, f.http.URL+path, strings.NewReader(`{}`))
				req.Header.Set("Authorization", "Bearer "+testKey)
				switch attack {
				case "host":
					req.Host = "evil.test"
				case "origin":
					req.Header.Set("Origin", "https://evil.test")
				case "fetch":
					req.Header.Set("Sec-Fetch-Site", "cross-site")
				}
				res, err := f.http.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				if res.StatusCode != 403 {
					t.Fatalf("%s %s accepted", path, attack)
				}
			}
		}
	}
}

func TestFailedStore(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"closed", "failed"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, time.Hour, nil)
			root := f.start(t, "shop/refund")
			c := f.client(t, root.Token)
			if failure == "closed" {
				if err := f.store.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Remove(filepath.Join(f.stateDir, root.RunID+".run")); err != nil {
					t.Fatal(err)
				}
				f.request(t, "DELETE", "/runs", root.Token, "", 503)
				if f.store.Err() == nil {
					t.Fatal("storage failure did not stop store")
				}
			}
			f.request(t, "POST", "/runs", testKey, `{}`, 503)
			f.request(t, "POST", "/runs/children", root.Token, `{"tools":["shop/refund"]}`, 503)
			f.request(t, "DELETE", "/runs", root.Token, "", 503)
			f.request(t, "POST", "/mcp", root.Token, `{}`, 503)
			if _, err := c.CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__refund"}); err == nil {
				t.Fatal("failed storage accepted call")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.calls) != 0 {
				t.Fatal("call reached server with failed storage")
			}
			assertLogs(t, f.logs.String(), root.Token)
		})
	}
}

func TestCatalogErrors(t *testing.T) {
	t.Parallel()
	for _, schema := range []string{`null`, `{"type":"array"}`, `{"type":"object"}`} {
		t.Run(schema, func(t *testing.T) {
			t.Parallel()
			// A wire server can advertise schemas which the SDK's AddTool would reject.
			remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				w.Header().Set("Content-Type", "application/json")
				var result any
				switch req.Method {
				case "initialize":
					result = map[string]any{
						"protocolVersion": "2025-11-25",
						"capabilities":    map[string]any{"tools": map[string]any{}},
						"serverInfo":      map[string]any{"name": "test", "version": "1"},
					}
				case "tools/list":
					result = map[string]any{"tools": []any{map[string]any{"name": "refund", "inputSchema": json.RawMessage(schema)}}}
				default:
					w.WriteHeader(202)
					return
				}
				writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
			}))
			defer remote.Close()
			store, err := state.Open(filepath.Join(t.TempDir(), "state"), time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			name := "refund"
			if schema == `{"type":"object"}` {
				name = "missing"
			}
			cfg := &settings.Settings{
				Servers: map[string]settings.Server{"shop": {URL: remote.URL}},
				Tools: map[string]settings.Tool{
					"shop/" + name: {
						Server:    "shop",
						Name:      name,
						AgentName: "shop__" + name,
					},
				},
			}
			g, err := New(context.Background(), cfg, store, nil, testKey, quiet)
			if err == nil {
				g.Close()
				t.Fatal("invalid catalog accepted")
			}
			if !strings.Contains(err.Error(), "shop/"+name) {
				t.Fatal("error did not name tool")
			}
		})
	}
}

func TestResponseLimit(t *testing.T) {
	t.Parallel()
	for _, known := range []bool{true, false} {
		t.Run(fmt.Sprint(known), func(t *testing.T) {
			t.Parallel()
			remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if known {
					w.Header().Set("Content-Length", fmt.Sprint((16<<20)+1))
				}
				_, _ = io.CopyN(w, strings.NewReader(strings.Repeat("x", (16<<20)+1)), (16<<20)+1)
			}))
			defer remote.Close()
			tr := http.DefaultTransport.(*http.Transport).Clone()
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: remoteTransport{base: tr}}
			res, err := client.Get(remote.URL)
			if err == nil {
				_, err = io.Copy(io.Discard, res.Body)
				res.Body.Close()
			}
			if err == nil {
				t.Fatal("oversized response accepted")
			}
		})
	}
}

func TestGoroutinesClose(t *testing.T) {
	// Run alone so other parallel fixtures do not distort the baseline.
	before := runtime.NumGoroutine()
	for mode := int32(0); mode <= 4; mode++ {
		t.Run(fmt.Sprint(mode), func(t *testing.T) {
			f := newFixture(t, time.Hour, nil)
			root := f.start(t, "shop/refund")
			c := f.client(t, root.Token)
			f.fault.Store(mode)
			result, err := c.CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__refund"})
			if err != nil || result.IsError != (mode != 0) {
				t.Fatal("unexpected lifecycle call result")
			}
		})
	}
	deadline := time.Now().Add(time.Minute)
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			n := runtime.Stack(buf, true)
			t.Fatalf("goroutines: before %d after %d\n%s", before, runtime.NumGoroutine(), buf[:n])
		}
		runtime.Gosched()
	}
}

func TestHeaderMismatchNotRetried(t *testing.T) {
	t.Parallel()
	for _, mismatch := range []bool{false, true} {
		t.Run(fmt.Sprint(mismatch), func(t *testing.T) {
			t.Parallel()
			server := mcp.NewServer(&mcp.Implementation{Name: "header-test", Version: "1"}, &mcp.ServerOptions{Logger: quiet})
			add := func(header string) {
				server.AddTool(&mcp.Tool{
					Name:        "refund",
					Description: "refund",
					InputSchema: map[string]any{
						"type": "object",
						"properties": map[string]any{
							"zone": map[string]any{"type": "string", "x-mcp-header": header},
						},
					},
				}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
				})
			}
			add("Zone")
			handler := mcp.NewStreamableHTTPHandler(
				func(*http.Request) *mcp.Server { return server },
				&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, Logger: quiet},
			)
			var calls atomic.Int32
			remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(b))
				var req struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
				}
				_ = json.Unmarshal(b, &req)
				switch req.Method {
				case "initialize":
					// A peer may negotiate a newer version than the client's proposal.
					writeJSON(w, 200, map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"result": map[string]any{
							"protocolVersion": mcp.SupportedProtocolVersions()[0],
							"capabilities":    map[string]any{"tools": map[string]any{}},
							"serverInfo":      map[string]any{"name": "header-test", "version": "1"},
						},
					})
				case "tools/call":
					calls.Add(1)
					if mismatch {
						add("Changed-Zone")
						writeJSON(w, 200, map[string]any{
							"jsonrpc": "2.0", "id": req.ID,
							"error": map[string]any{
								"code": mcp.CodeHeaderMismatch, "message": "header mismatch",
							},
						})
					} else {
						handler.ServeHTTP(w, r)
					}
				default:
					handler.ServeHTTP(w, r)
				}
			}))
			t.Cleanup(remote.Close)
			store, err := state.Open(filepath.Join(t.TempDir(), "state"), time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			cfg := &settings.Settings{
				Servers: map[string]settings.Server{"shop": {URL: remote.URL}},
				Tools: map[string]settings.Tool{
					"shop/refund": {
						Server:    "shop",
						Name:      "refund",
						AgentName: "shop__refund",
					},
				},
			}
			auditLog, err := audit.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = auditLog.Close() })
			f := &fixture{store: store}
			f.gateway, err = New(context.Background(), cfg, store, auditLog, testKey, slog.New(slog.NewTextHandler(&f.logs, nil)))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(f.gateway.Close)
			f.http = httptest.NewServer(f.gateway)
			t.Cleanup(f.http.Close)
			root := f.start(t, "shop/refund")
			client := f.client(t, root.Token)
			if _, err := client.ListTools(context.Background(), nil); err != nil {
				t.Fatal("tool listing failed")
			}
			result, err := client.CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__refund", Arguments: map[string]any{"zone": "local"}})
			if mismatch && (err != nil || !result.IsError) {
				t.Fatal("header mismatch was not refused")
			}
			if !mismatch && (err != nil || result.IsError) {
				t.Fatal("ordinary header-bound tool did not work")
			}
			if got := calls.Load(); got != 1 {
				t.Fatalf("sent %d calls after a header mismatch, want one", got)
			}
			assertLogs(t, f.logs.String(), root.Token)
		})
	}
}

func TestSendPrincipalHTTP(t *testing.T) {
	f := newFixture(t, time.Hour, nil)
	type observed struct {
		principal             []string
		method, session, body string
	}
	var mu sync.Mutex
	var requests []observed
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var envelope struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(b, &envelope)
		method := envelope.Method
		if r.Method == "DELETE" {
			method = "close"
		}
		mu.Lock()
		requests = append(requests, observed{r.Header.Values("Wholerun-Principal"), method, r.Header.Get("Mcp-Session-Id"), string(b)})
		mu.Unlock()
		req, err := http.NewRequestWithContext(r.Context(), r.Method, f.remote.URL, bytes.NewReader(b))
		if err != nil {
			t.Error(err)
			return
		}
		req.Header = r.Header.Clone()
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		defer res.Body.Close()
		for name, values := range res.Header {
			w.Header()[name] = values
		}
		w.WriteHeader(res.StatusCode)
		_, _ = io.Copy(w, res.Body)
	}))
	defer proxy.Close()
	cfg := f.gateway.settings
	cfg.Servers = map[string]settings.Server{
		"shop":  {URL: proxy.URL, Token: upstreamToken, SendPrincipal: true},
		"plain": {URL: proxy.URL, Token: upstreamToken},
	}
	cfg.Tools["plain/refund"] = settings.Tool{Server: "plain", Name: "refund", AgentName: "plain__refund"}
	tool := cfg.Tools["shop/refund"]
	tool.Rule = settings.Rule{Limit: &settings.Limit{Sum: settings.Path{"amount_cents"}, Max: 10}, Taints: true}
	cfg.Tools["shop/refund"] = tool
	g, err := New(context.Background(), cfg, f.store, f.gateway.audit, testKey, slog.New(slog.NewTextHandler(&f.logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	server := httptest.NewServer(g)
	defer server.Close()
	f.http = server
	mu.Lock()
	if len(requests) == 0 {
		t.Fatal("startup not observed")
	}
	for _, r := range requests {
		if len(r.principal) != 0 {
			t.Fatal("startup sent principal")
		}
	}
	requests = nil
	mu.Unlock()
	start := func(p string) credentials {
		b, _ := json.Marshal(map[string]any{"principal": p, "tools": []string{"shop/refund", "shop/lookup", "plain/refund"}})
		var c credentials
		if err := json.Unmarshal(f.request(t, "POST", "/runs", testKey, string(b), 201), &c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	a, b := start(principal), start("!another-private-principal~")
	child := f.child(t, a.Token, 201, "shop/lookup")
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shop__lookup","arguments":{"Wholerun-Principal":"agent-value","note":"private-principal-value"}}}`
	// An agent header and argument cannot replace the run's value.
	req, _ := http.NewRequest("POST", server.URL+"/mcp", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+child.Token)
	req.Header.Set("Wholerun-Principal", "agent-value")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	res, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || bytes.Contains(data, []byte(`"isError":true`)) {
		t.Fatal("child call failed")
	}
	var wg sync.WaitGroup
	for _, c := range []credentials{a, b} {
		wg.Add(1)
		go func(c credentials) {
			defer wg.Done()
			callBody := body
			if c.Token == b.Token {
				callBody = strings.ReplaceAll(body, principal, "!another-private-principal~")
			}
			f.request(t, "POST", "/mcp", c.Token, callBody, 200)
		}(c)
	}
	wg.Wait()
	mu.Lock()
	counts := map[string]map[string]int{}
	sessions := map[string]string{}
	for _, r := range requests {
		if len(r.principal) != 1 || (r.principal[0] != principal && r.principal[0] != "!another-private-principal~") {
			t.Errorf("incorrect header count or value")
			continue
		}
		p := r.principal[0]
		if r.method == "tools/call" {
			var call struct {
				Params struct {
					Arguments struct {
						Note string `json:"note"`
					} `json:"arguments"`
				} `json:"params"`
			}
			if json.Unmarshal([]byte(r.body), &call) != nil || call.Params.Arguments.Note != p {
				t.Error("call principal mixed")
			}
		}
		if counts[p] == nil {
			counts[p] = map[string]int{}
		}
		counts[p][r.method]++
		if r.session != "" {
			if old := sessions[r.session]; old != "" && old != p {
				t.Error("session principals mixed")
			}
			sessions[r.session] = p
		}
	}
	for p, n := range map[string]int{principal: 2, "!another-private-principal~": 1} {
		for _, method := range []string{"initialize", "notifications/initialized", "tools/list", "tools/call", "close"} {
			expected := n
			if method == "tools/list" {
				expected *= 5
			} // Fixture paginates its five tools.
			if counts[p][method] != expected {
				t.Errorf("%s count: got %d want %d", method, counts[p][method], expected)
			}
		}
	}
	requests = nil
	mu.Unlock()
	f.request(t, "POST", "/mcp", a.Token, strings.Replace(body, "shop__lookup", "plain__refund", 1), 200)
	mu.Lock()
	if len(requests) == 0 {
		t.Fatal("plain server not reached")
	}
	for _, r := range requests {
		if len(r.principal) != 0 {
			t.Error("unconfigured server received principal")
		}
	}
	requests = nil
	mu.Unlock()
	// Invalid starts must leave both state and audit unchanged.
	before, _ := os.ReadDir(f.stateDir)
	auditBefore := auditRecords(t, f.stateDir)
	for _, p := range []string{"", "has space", "é", "line\nfeed", "\x7f", "\x1f", "\t", "\r", "\x00"} {
		raw, _ := json.Marshal(map[string]any{"principal": p, "tools": []string{"shop/lookup"}})
		f.request(t, "POST", "/runs", testKey, string(raw), 400)
	}
	after, _ := os.ReadDir(f.stateDir)
	if len(before) != len(after) || len(auditRecords(t, f.stateDir)) != len(auditBefore) {
		t.Fatal("invalid starts changed state or audit")
	}
	// Persist and reopen an old run whose principal predates the setting.
	token, _, err := f.store.Start("old principal", []string{"shop/refund", "plain/refund"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	f.store, err = state.Open(f.stateDir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer f.store.Close()
	g.store = f.store
	badBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shop__refund","arguments":{"amount_cents":1}}}`
	got := f.request(t, "POST", "/mcp", token, badBody, 200)
	if !bytes.Contains(got, []byte(callFailure)) {
		t.Fatal("old principal accepted")
	}
	total, err := f.store.Total(token, `["shop/refund"]`)
	tainted, taintErr := f.store.Tainted(token)
	if err != nil || taintErr != nil || total != 0 || tainted {
		t.Fatal("refused call admitted")
	}
	mu.Lock()
	if len(requests) != 0 {
		t.Error("old principal reached upstream")
	}
	mu.Unlock()
	plain := f.request(t, "POST", "/mcp", token, strings.Replace(badBody, "shop__refund", "plain__refund", 1), 200)
	if bytes.Contains(plain, []byte(`"isError":true`)) {
		t.Fatal("old principal refused on unconfigured server")
	}
	allowed := f.request(t, "POST", "/mcp", a.Token, badBody, 200)
	if bytes.Contains(allowed, []byte(`"isError":true`)) {
		t.Fatal("valid principal refused")
	}
	total, err = f.store.Total(a.Token, `["shop/refund"]`)
	tainted, taintErr = f.store.Tainted(a.Token)
	if err != nil || taintErr != nil || total != 1 || !tainted {
		t.Fatal("admission control did not count and taint")
	}
	if !strings.Contains(f.logs.String(), "category=connect") {
		t.Fatal("missing connect refusal")
	}
	for _, p := range []string{principal, "!another-private-principal~", "old principal"} {
		if strings.Contains(f.logs.String(), p) {
			t.Fatal("principal logged")
		}
	}
	assertAuditPrivate(t, f.stateDir, []string{principal, "!another-private-principal~", "old principal", "agent-value"})
}

func TestPrincipalTransportReplacesHeader(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := r.Header.Values("Wholerun-Principal")
		if len(values) != 1 || values[0] != principal {
			t.Error("transport did not replace principal headers")
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	req, err := http.NewRequest("POST", server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Add("Wholerun-Principal", "agent-one")
	req.Header.Add("Wholerun-Principal", "agent-two")
	transport := remoteTransport{base: http.DefaultTransport, principal: principal}
	res, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
}
