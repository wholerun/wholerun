package main

import (
	"bytes"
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
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"wholerun.dev/internal/state"
)

const binaryKey = "binary-test-start-key-long-enough"
const binaryPrincipal = "binary-private-principal"
const binaryArgument = "binary-private-argument"

// processLogs signals startup while collecting concurrent process output.
type processLogs struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	ready chan struct{}
	once  sync.Once
}

func (l *processLogs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n, err := l.buf.Write(p)
	if strings.Contains(l.buf.String(), "msg=listening") {
		l.once.Do(func() { close(l.ready) })
	}
	return n, err
}

func (l *processLogs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// process tracks a binary until exit.
type process struct {
	cmd  *exec.Cmd
	logs *processLogs
	done chan struct{}
	err  error
}

func startProcess(t *testing.T, binary, path, key string) *process {
	t.Helper()
	logs := &processLogs{ready: make(chan struct{})}
	cmd := exec.Command(binary, path)
	for _, env := range os.Environ() {
		if !strings.HasPrefix(env, "WHOLERUN_START_KEY=") {
			cmd.Env = append(cmd.Env, env)
		}
	}
	cmd.Env = append(cmd.Env, "WHOLERUN_START_KEY="+key)
	cmd.Stdout = logs
	cmd.Stderr = logs
	p := &process{cmd: cmd, logs: logs, done: make(chan struct{})}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { p.err = cmd.Wait(); close(p.done) }()
	t.Cleanup(func() {
		select {
		case <-p.done:
		default:
			_ = p.cmd.Process.Kill()
			<-p.done
		}
	})
	return p
}

func (p *process) ready(t *testing.T) {
	t.Helper()
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	select {
	case <-p.logs.ready:
	case <-p.done:
		t.Fatal("process failed during startup")
	case <-timer.C:
		t.Fatal("startup deadline exceeded")
	}
}

func (p *process) stop(t *testing.T, signal os.Signal, wantSuccess bool) {
	t.Helper()
	if err := p.cmd.Process.Signal(signal); err != nil {
		t.Fatal(err)
	}
	p.wait(t)
	if (p.err == nil) != wantSuccess {
		t.Fatalf("unexpected process exit: %v", p.err)
	}
}

func (p *process) wait(t *testing.T) {
	t.Helper()
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	select {
	case <-p.done:
	case <-timer.C:
		t.Fatal("process exit deadline exceeded")
	}
}

// runReply decodes persisted run credentials.
type runReply struct {
	ID      string    `json:"run_id"`
	Token   string    `json:"token"`
	Expires time.Time `json:"expires_at"`
}

func request(t *testing.T, client *http.Client, address, method, path, token, body string, status int) []byte {
	t.Helper()
	r, err := http.NewRequest(method, address+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	res, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != status {
		t.Fatalf("%s %s: %d, want %d", method, path, res.StatusCode, status)
	}
	return b
}

func create(t *testing.T, client *http.Client, address, path, token, body string) runReply {
	t.Helper()
	var r runReply
	if err := json.Unmarshal(request(t, client, address, "POST", path, token, body, 201), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// bearerTransport authenticates binary integration requests.
type bearerTransport struct {
	token string
	base  *http.Transport
}

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

func checkTools(t *testing.T, address, token string, want []string) {
	t.Helper()
	tr := http.DefaultTransport.(*http.Transport).Clone()
	defer tr.CloseIdleConnections()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	client := mcp.NewClient(&mcp.Implementation{Name: "binary-test", Version: "1"}, &mcp.ClientOptions{Logger: logger})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             address + "/mcp",
		HTTPClient:           &http.Client{Transport: bearerTransport{token, tr}},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	result, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, tool := range result.Tools {
		got = append(got, tool.Name)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("tools %v, want %v", got, want)
	}
	if _, err := session.CallTool(ctx, &mcp.CallToolParams{Name: want[0], Arguments: map[string]any{"value": binaryArgument}}); err != nil {
		t.Fatal(err)
	}
}

func TestBinaryPersistence(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	binary := filepath.Join(dir, "wholerun")
	build := exec.Command("go", "build", "-race", "-o", binary, ".")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, b)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	remoteServer := mcp.NewServer(&mcp.Implementation{Name: "binary-remote", Version: "1"}, &mcp.ServerOptions{Logger: quiet})
	for _, name := range []string{"lookup", "refund"} {
		remoteServer.AddTool(&mcp.Tool{
			Name:        name,
			InputSchema: map[string]any{"type": "object"},
		}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
		})
	}
	remote := httptest.NewServer(mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return remoteServer },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, Logger: quiet},
	))
	defer remote.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	path := filepath.Join(dir, "settings.json")
	text := fmt.Sprintf(
		`{"listen":%q,"state":"state","servers":{"shop":{"url":%q}},`+
			`"tools":{"shop/lookup":{},"shop/refund":{}}}`, address, remote.URL,
	)
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	address = "http://" + address
	tr := http.DefaultTransport.(*http.Transport).Clone()
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	first := startProcess(t, binary, path, binaryKey)
	first.ready(t)
	if !strings.Contains(first.logs.String(), "server has no token") {
		t.Fatal("missing startup warning")
	}
	root := create(t, client, address, "/runs", binaryKey, `{"principal":"`+binaryPrincipal+`","tools":["shop/refund","shop/lookup"]}`)
	child := create(t, client, address, "/runs/children", root.Token, `{"tools":["shop/refund"]}`)
	ended := create(t, client, address, "/runs/children", root.Token, `{"tools":["shop/refund"]}`)
	request(t, client, address, "DELETE", "/runs", ended.Token, "", 204)
	endedRoot := create(t, client, address, "/runs", binaryKey, `{"principal":"`+binaryPrincipal+`","tools":["shop/lookup"]}`)
	request(t, client, address, "DELETE", "/runs", endedRoot.Token, "", 204)
	second := startProcess(t, binary, path, binaryKey)
	second.wait(t)
	if second.err == nil || !strings.Contains(second.logs.String(), "state open failed") {
		t.Fatal("second process did not refuse state before listening")
	}
	checkTools(t, address, root.Token, []string{"shop__lookup", "shop__refund"})
	checkTools(t, address, child.Token, []string{"shop__refund"})
	first.stop(t, os.Kill, false)
	tr.CloseIdleConnections()
	restarted := startProcess(t, binary, path, binaryKey)
	restarted.ready(t)
	checkTools(t, address, root.Token, []string{"shop__lookup", "shop__refund"})
	checkTools(t, address, child.Token, []string{"shop__refund"})
	after := create(t, client, address, "/runs/children", child.Token, `{"tools":["shop/refund"]}`)
	if !after.Expires.Equal(root.Expires) || !after.Expires.Equal(child.Expires) {
		t.Fatal("expiry changed across restart")
	}
	for _, token := range []string{ended.Token, endedRoot.Token} {
		request(t, client, address, "POST", "/mcp", token, `{}`, 401)
	}
	restarted.stop(t, syscall.SIGTERM, true)
	// Complete, newline-terminated damage must not be treated as an unfinished tail.
	files, err := filepath.Glob(filepath.Join(dir, "state", "*.run"))
	if err != nil || len(files) == 0 {
		t.Fatal("run file missing")
	}
	file, err := os.OpenFile(files[0], os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.WriteString("damaged entry\n")
	if err != nil {
		t.Fatal(err)
	}
	file.Close()
	damaged := startProcess(t, binary, path, binaryKey)
	damaged.wait(t)
	if damaged.err == nil || !strings.Contains(damaged.logs.String(), filepath.Base(files[0])) {
		t.Fatal("damaged file not named at startup")
	}
	if err := os.RemoveAll(filepath.Join(dir, "state")); err != nil {
		t.Fatal(err)
	}
	tr.CloseIdleConnections()
	fresh := startProcess(t, binary, path, binaryKey)
	fresh.ready(t)
	for _, token := range []string{root.Token, child.Token, after.Token, ended.Token, endedRoot.Token} {
		request(t, client, address, "POST", "/mcp", token, `{}`, 401)
	}
	fresh.stop(t, os.Interrupt, true)
	badKey := startProcess(t, binary, path, "short-key")
	badKey.wait(t)
	if badKey.err == nil {
		t.Fatal("short start key accepted")
	}
	for _, p := range []*process{first, second, restarted, damaged, fresh, badKey} {
		logs := p.logs.String()
		for _, value := range []string{
			binaryKey, "short-key", binaryPrincipal, binaryArgument,
			root.Token, child.Token, after.Token, ended.Token, endedRoot.Token,
		} {
			if strings.Contains(logs, value) {
				t.Fatal("sensitive value in binary logs")
			}
		}
	}
}

func TestListenFailure(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	store, err := state.Open(filepath.Join(t.TempDir(), "state"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	address := listener.Addr().String()
	if code := serve(context.Background(), address, http.NotFoundHandler(), store, log); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	for _, want := range []string{"listen failed", "address=" + address, "error=", "bind:"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("listen diagnostic missing %q", want)
		}
	}
}
