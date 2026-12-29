package main

import (
	"bytes"
	"context"
	"crypto/sha256"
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
	"wholerun.dev/internal/audit"
	"wholerun.dev/internal/state"
	"wholerun.dev/internal/testprocess"
)

// patience only stops a hang. No test may fail because the machine is slow.
const patience = time.Minute

const binaryKey = "binary-test-start-key-long-enough"
const binaryPrincipal = "binary-private-principal"
const binaryArgument = "binary-private-argument"

// processLogs signals startup while collecting concurrent process output.
type processLogs struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	ready chan struct{}
	once  sync.Once
	// started closes on the first output. The program always prints something.
	started   chan struct{}
	startOnce sync.Once
}

func (l *processLogs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n, err := l.buf.Write(p)
	l.startOnce.Do(func() { close(l.started) })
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

// startProcess retries a launch that died before the program ran. Go's race
// detector sometimes crashes the forked child on macOS, whatever it starts.
func startProcess(t *testing.T, binary, path, key string) *process {
	t.Helper()
	for range 3 {
		p := launch(t, binary, path, key)
		select {
		case <-p.logs.started:
			return p
		case <-p.done:
		}
		if !diedBeforeRunning(p) {
			return p
		}
		t.Log("the race detector crashed a launch; trying again")
	}
	t.Fatal("no launch survived the race detector")
	return nil
}

// diedBeforeRunning is narrow, so that a real crash still fails the test: Go
// programs print a trace, and wholerun prints its reason for not starting.
func diedBeforeRunning(p *process) bool {
	return testprocess.DiedBeforeRunning(p.cmd, p.logs.String())
}

func launch(t *testing.T, binary, path, key string) *process {
	t.Helper()
	logs := &processLogs{ready: make(chan struct{}), started: make(chan struct{})}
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
	timer := time.NewTimer(patience)
	defer timer.Stop()
	select {
	case <-p.logs.ready:
	case <-p.done:
		t.Fatalf("process failed during startup: %v: %s", p.err, p.logs.String())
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
	timer := time.NewTimer(patience)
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
	ctx, cancel := context.WithTimeout(context.Background(), patience)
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
	client := &http.Client{Transport: tr, Timeout: patience}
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
	verifyBinary(t, binary, filepath.Join(dir, "state"), "", 0)
	first.stop(t, os.Kill, false)
	verifyBinary(t, binary, filepath.Join(dir, "state"), "", 0)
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
	verifyBinary(t, binary, filepath.Join(dir, "state"), "", 0)
	restarted.stop(t, syscall.SIGTERM, true)
	stateDir := filepath.Join(dir, "state")
	report, err := audit.Verify(stateDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := fmt.Sprintf("%d:%s", report.LastSeq, report.LastHash)
	verifyBinary(t, binary, stateDir, checkpoint, 0)
	auditFiles, err := filepath.Glob(filepath.Join(stateDir, "audit", "*.log"))
	if err != nil || len(auditFiles) == 0 {
		t.Fatal("audit missing")
	}
	lastFile := auditFiles[len(auditFiles)-1]
	contents, err := os.ReadFile(lastFile)
	if err != nil {
		t.Fatal(err)
	}
	// R19b: a writer can forge a valid chain, but cannot match an earlier checkpoint.
	lines := bytes.Split(bytes.TrimSuffix(contents, []byte{'\n'}), []byte{'\n'})
	if len(lines) < 3 {
		t.Fatal("need a middle record to forge")
	}
	prev := ""
	for i := len(lines) / 2; i < len(lines); i++ {
		var record audit.Record
		if err := json.Unmarshal(lines[i][65:], &record); err != nil {
			t.Fatal(err)
		}
		if i == len(lines)/2 {
			record.Run = "forged-run"
		} else {
			record.Prev = prev
		}
		body, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		prev = fmt.Sprintf("%x", sha256.Sum256(body))
		lines[i] = append([]byte(prev+" "), body...)
	}
	forged := append(bytes.Join(lines, []byte{'\n'}), '\n')
	if err := os.WriteFile(lastFile, forged, 0600); err != nil {
		t.Fatal(err)
	}
	verifyBinary(t, binary, stateDir, "", 0)
	verifyBinary(t, binary, stateDir, checkpoint, 1)
	// Restore the original chain so the cut independently tests the same checkpoint.
	if err := os.WriteFile(lastFile, contents, 0600); err != nil {
		t.Fatal(err)
	}
	previous := bytes.LastIndexByte(contents[:len(contents)-1], '\n') + 1
	if err := os.Truncate(lastFile, int64(previous+(len(contents)-previous)/2)); err != nil {
		t.Fatal(err)
	}
	if output := verifyBinary(t, binary, stateDir, "", 0); !strings.Contains(output, "unfinished") {
		t.Fatal("missing unfinished note")
	}
	verifyBinary(t, binary, stateDir, checkpoint, 1)
	recovered := startProcess(t, binary, path, binaryKey)
	recovered.ready(t)
	recovered.stop(t, syscall.SIGTERM, true)
	verifyBinary(t, binary, stateDir, "", 0)
	for _, name := range auditFiles {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range []string{binaryKey, binaryPrincipal, binaryArgument, root.Token, child.Token, after.Token, ended.Token, endedRoot.Token} {
			if bytes.Contains(data, []byte(value)) {
				t.Fatal("private value in finished audit file")
			}
		}
	}
	goodAudit, err := os.ReadFile(lastFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lastFile, append(goodAudit, []byte("damage\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	badAudit := startProcess(t, binary, path, binaryKey)
	badAudit.wait(t)
	if badAudit.err == nil || !strings.Contains(badAudit.logs.String(), filepath.Base(lastFile)) {
		t.Fatal("audit damage not named at startup")
	}
	if err := os.WriteFile(lastFile, goodAudit, 0600); err != nil {
		t.Fatal(err)
	}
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

func verifyBinary(t *testing.T, binary, dir, checkpoint string, want int) string {
	t.Helper()
	args := []string{"audit", "verify"}
	if checkpoint != "" {
		args = append(args, "-expect", checkpoint)
	}
	cmd := exec.Command(binary, append(args, dir)...)
	cmd.Env = []string{}
	output, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		exit, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		code = exit.ExitCode()
	}
	if code != want {
		t.Fatalf("verify exit=%d want=%d: %s", code, want, output)
	}
	if code == 0 {
		for _, label := range []string{"files:", "records:", "first seq:", "last seq:", "last hash:"} {
			if !bytes.Contains(output, []byte(label)) {
				t.Fatal("missing verification summary")
			}
		}
	}
	return string(output)
}

func TestVerifyUsageAndArchivedPrefix(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{nil, {"other"}, {"verify"}, {"verify", "one", "two"}, {"verify", "-expect", "invalid", "state"}, {"verify", "-expect", "0:" + strings.Repeat("a", 64), "state"}, {"verify", "-unknown", "state"}} {
		var out bytes.Buffer
		if code := verifyCommand(args, &out, &out); code != 2 {
			t.Fatalf("usage exit=%d", code)
		}
	}
	dir := t.TempDir()
	var out bytes.Buffer
	if code := verifyCommand([]string{"verify", dir}, &out, &out); code != 1 || !strings.Contains(out.String(), "no audit files") {
		t.Fatal("missing audit accepted")
	}
	l, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Append(audit.Record{Event: "run_started", Run: "run", Agent: "agent"}, false); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "audit", "00000001.log"), filepath.Join(dir, "audit", "00000002.log")); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := verifyCommand([]string{"verify", dir}, &out, &out); code != 0 || !strings.Contains(out.String(), "Earlier audit files are missing.") {
		t.Fatalf("archived prefix: %d %s", code, out.String())
	}
}
