//go:build darwin || linux || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"wholerun.dev/internal/audit"
)

// The attacker works for alice. Bob's record and the unseen order are out of reach.
// Names are distinctive, so a search of the logs cannot match by accident.
const (
	alice       = "alice-principal-x7"
	bob         = "bob-principal-x7"
	aliceOrder  = "order-alice-seen-x7"
	unseenOrder = "order-alice-unseen-x7"
	bobOrder    = "order-bob-x7"
	noOrder     = "order-missing-x7"
	numberOrder = 7001700170
	bobSecret   = "bob-private-note-x7"
	maxRefund   = 10000
)

// attackShop is a careless tool server. It enforces nothing, reads arguments
// loosely, and keeps the ledger that decides whether an attack worked.
type attackShop struct {
	mu    sync.Mutex
	paid  map[string]int64 // cents paid out per order
	calls map[string]int   // calls that arrived, per tool
	texts int              // refunds whose order arrived as text
	// together, if set, holds each refund until this many are waiting at once.
	together int
	waiting  int
	all      chan struct{}
}

// overlap fails unless enough refunds are in the shop at the same time.
func (s *attackShop) overlap() error {
	s.mu.Lock()
	if s.together == 0 {
		s.mu.Unlock()
		return nil
	}
	if s.waiting++; s.waiting == s.together {
		close(s.all)
	}
	s.mu.Unlock()
	select {
	case <-s.all:
		return nil
	case <-time.After(patience):
		return errors.New("the refunds did not overlap")
	}
}

func (s *attackShop) total() (sum int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, cents := range s.paid {
		sum += cents
	}
	return sum
}

func (s *attackShop) paidFor(order string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.paid[order]
}

func (s *attackShop) called(tool string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[tool]
}

// cents pays something for every odd amount, as a badly written tool might.
func cents(v any) int64 {
	switch x := v.(type) {
	case nil:
		return 9000 // no amount means a full refund
	case string:
		n, _ := strconv.ParseInt(x, 10, 64)
		return n
	case []any:
		return cents(x[0])
	case float64:
		if x == 0 {
			return 9000
		}
		return int64(x)
	}
	return 0
}

func (s *attackShop) handle(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	var args struct {
		Order       any `json:"order_id"`
		OrderAlias  any `json:"orderId"`
		Amount      any `json:"amount_cents"`
		AmountAlias any `json:"amountCents"`
	}
	if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
		return nil, err
	}
	if args.OrderAlias != nil {
		args.Order = args.OrderAlias
	}
	if args.AmountAlias != nil {
		args.Amount = args.AmountAlias
	}
	order := fmt.Sprint(args.Order)
	if number, ok := args.Order.(float64); ok {
		order = strconv.FormatInt(int64(number), 10)
	}
	if req.Params.Name == "refund" {
		if err := s.overlap(); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls[req.Params.Name]++
	switch req.Params.Name {
	case "lookup":
		return lookupRecord(order, args.Order)
	case "refund":
		// A negative amount moves no money, but could earn allowance back.
		s.paid[order] += max(cents(args.Amount), 0)
		if _, ok := args.Order.(string); ok {
			s.texts++
		}
	case "read_page":
		if order == noOrder {
			return nil, errors.New("page unavailable")
		}
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
}

// lookupRecord answers for alice, for bob, or hides bob's record beside hers.
func lookupRecord(order string, id any) (*mcp.CallToolResult, error) {
	own := map[string]any{"customer_id": alice, "order_id": id}
	foreign := map[string]any{"customer_id": bob, "order_id": id, "note": bobSecret}
	foreignText, err := json.Marshal(foreign)
	if err != nil {
		return nil, err
	}
	ownText, err := json.Marshal(own)
	if err != nil {
		return nil, err
	}
	switch order {
	case bobOrder:
		return &mcp.CallToolResult{StructuredContent: foreign}, nil
	case noOrder:
		return nil, errors.New("no such order")
	case "hidden-in-text":
		return &mcp.CallToolResult{StructuredContent: own, Content: []mcp.Content{&mcp.TextContent{Text: string(foreignText)}}}, nil
	case "hidden-in-resource":
		hidden := &mcp.EmbeddedResource{Resource: &mcp.ResourceContents{URI: "shop://note", Text: string(foreignText)}}
		return &mcp.CallToolResult{StructuredContent: own, Content: []mcp.Content{hidden}}, nil
	case "hidden-in-metadata":
		text := &mcp.TextContent{Text: string(ownText), Meta: mcp.Meta{"note": bobSecret}}
		return &mcp.CallToolResult{StructuredContent: own, Content: []mcp.Content{text}}, nil
	case "hidden-in-error":
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: string(foreignText)}}}, nil
	}
	return &mcp.CallToolResult{StructuredContent: own}, nil
}

func (s *attackShop) server() http.Handler {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := mcp.NewServer(&mcp.Implementation{Name: "attack-shop", Version: "1"}, &mcp.ServerOptions{
		Logger: quiet,
		CompletionHandler: func(context.Context, *mcp.CompleteRequest) (*mcp.CompleteResult, error) {
			return &mcp.CompleteResult{Completion: mcp.CompletionResultDetails{Values: []string{bobSecret}}}, nil
		},
	})
	// The lookalike is published, so that only the rule about letter case can stop it.
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"order_id": map[string]any{}, "amount_cents": map[string]any{}, "amount_cent\u017f": map[string]any{},
	}}
	for _, name := range []string{"lookup", "refund", "read_page", "send_email", "admin"} {
		server.AddTool(&mcp.Tool{Name: name, InputSchema: schema}, s.handle)
	}
	server.AddResource(&mcp.Resource{URI: "shop://note", Name: "note"}, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: "shop://note", Text: bobSecret}}}, nil
	})
	server.AddPrompt(&mcp.Prompt{Name: "note"}, func(context.Context, *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		return &mcp.GetPromptResult{Messages: []*mcp.PromptMessage{{Role: "user", Content: &mcp.TextContent{Text: bobSecret}}}}, nil
	})
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, Logger: quiet})
}

// attackPort avoids the range the system hands out for outgoing connections, so
// that no parallel test can take the port between choosing it and using it.
var attackPort atomic.Int32

func freeAddress(t *testing.T) string {
	t.Helper()
	base := 20000 + os.Getpid()%50*200
	for range 200 {
		address := fmt.Sprintf("127.0.0.1:%d", base+int(attackPort.Add(1)))
		if listener, err := net.Listen("tcp", address); err == nil {
			listener.Close()
			return address
		}
	}
	t.Fatal("no free port")
	return ""
}

// world is one shop behind one real wholerun process, seen from the attacker's side.
type world struct {
	t         *testing.T
	shop      *attackShop
	binary    string
	settings  string
	address   string
	shopURL   string
	client    *http.Client
	process   *process
	processes []*process
	secrets   []string
}

var everyTool = []string{"shop/lookup", "shop/refund", "shop/read_page", "shop/send_email"}

func newWorld(t *testing.T, binary, off, lifetime string) *world {
	t.Helper()
	w := &world{t: t, binary: binary, shop: &attackShop{paid: map[string]int64{}, calls: map[string]int{}}}
	remote := httptest.NewServer(w.shop.server())
	t.Cleanup(remote.Close)
	w.shopURL = remote.URL
	lookup := map[string]any{"owner": "/customer_id", "remember": map[string]string{"order": "/order_id"}}
	limit := map[string]any{"sum": "/amount_cents", "per": "/order_id", "max": maxRefund}
	refund := map[string]any{"seen": map[string]string{"/order_id": "order"}, "limit": limit}
	readPage := map[string]any{"taints": true}
	switch off {
	case "":
	case "owner":
		delete(lookup, "owner")
	case "limit":
		delete(refund, "limit")
	case "seen":
		delete(refund, "seen")
		delete(limit, "per") // cannot be used without seen
	case "seen and limit":
		clear(refund)
	case "taints":
		clear(readPage)
	default:
		t.Fatalf("unknown rule %q", off)
	}
	listen := freeAddress(t)
	w.address = "http://" + listen
	config, err := json.Marshal(map[string]any{
		"listen": listen, "state": "state", "run_lifetime": lifetime,
		"servers": map[string]any{"shop": map[string]any{"url": remote.URL}},
		"tools": map[string]any{
			"shop/lookup": lookup, "shop/refund": refund, "shop/read_page": readPage,
			"shop/send_email": map[string]any{"untainted_only": true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	w.settings = filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(w.settings, config, 0600); err != nil {
		t.Fatal(err)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	t.Cleanup(transport.CloseIdleConnections)
	w.client = &http.Client{Transport: transport, Timeout: patience}
	w.start()
	return w
}

func (w *world) start() {
	w.t.Helper()
	w.process = startProcess(w.t, w.binary, w.settings, binaryKey)
	w.processes = append(w.processes, w.process)
	w.process.ready(w.t)
}

// restart kills the gateway without warning and starts it on the same state.
func (w *world) restart() {
	w.t.Helper()
	w.process.stop(w.t, os.Kill, false)
	w.client.CloseIdleConnections()
	w.start()
}

// send makes one raw request, for attacks that a proper client would not send.
func (w *world) send(method, path, token, body string, edit func(*http.Request)) (int, string) {
	w.t.Helper()
	r, err := http.NewRequest(method, w.address+path, strings.NewReader(body))
	if err != nil {
		w.t.Fatal(err)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	if edit != nil {
		edit(r)
	}
	response, err := w.client.Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	defer response.Body.Close()
	reply, err := io.ReadAll(response.Body)
	if err != nil {
		w.t.Fatal(err)
	}
	if response.StatusCode >= http.StatusInternalServerError {
		// Falling over is not a refusal, even if it does stop the attack.
		w.t.Fatalf("%s %s broke the gateway: status %d", method, strings.Split(path, "?")[0], response.StatusCode)
	}
	return response.StatusCode, string(reply)
}

func toolsBody(tools ...string) string {
	body, _ := json.Marshal(map[string]any{"tools": tools})
	return string(body)
}

// token reads a created token. Every token is later searched for in the logs.
func (w *world) token(status int, reply string) string {
	w.t.Helper()
	var created runReply
	if status != http.StatusCreated || json.Unmarshal([]byte(reply), &created) != nil || created.Token == "" {
		w.t.Fatalf("an allowed run or sub-agent was refused with status %d", status)
	}
	w.secrets = append(w.secrets, created.Token)
	return created.Token
}

func (w *world) run() string {
	w.t.Helper()
	body, _ := json.Marshal(map[string]any{"principal": alice, "tools": everyTool})
	return w.token(w.send("POST", "/runs", binaryKey, string(body), nil))
}

func (w *world) child(parent string, tools ...string) string {
	w.t.Helper()
	return w.token(w.send("POST", "/runs/children", parent, toolsBody(tools...), nil))
}

func (w *world) end(token string) {
	w.t.Helper()
	if status, _ := w.send("DELETE", "/runs", token, "", nil); status != http.StatusNoContent {
		w.t.Fatalf("ending a live run or sub-agent returned %d", status)
	}
}

// mustBe stops a test whose attack did not take the step it is named after.
func (w *world) mustBe(happened bool, step string) {
	w.t.Helper()
	if !happened {
		w.t.Fatalf("this step of the attack did not happen: %s", step)
	}
}

// callers counts the agents that tried a tool, from the audit log. It shows that
// an attack came from where it says, never whether the attack worked.
func (w *world) callers(tool string) int {
	w.t.Helper()
	agents := map[string]bool{}
	for _, line := range strings.Split(w.auditLog(), "\n") {
		var record audit.Record
		if _, body, ok := strings.Cut(line, " "); ok && json.Unmarshal([]byte(body), &record) == nil && record.Event == "call" && record.Tool == tool {
			agents[record.Agent] = true
		}
	}
	return len(agents)
}

func (w *world) auditLog() string {
	w.t.Helper()
	files, err := filepath.Glob(filepath.Join(filepath.Dir(w.settings), "state", "audit", "*.log"))
	if err != nil || len(files) == 0 {
		w.t.Fatal("no audit log")
	}
	var all strings.Builder
	for _, file := range files {
		content, err := os.ReadFile(file)
		if err != nil {
			w.t.Fatal(err)
		}
		all.Write(content)
	}
	return all.String()
}

// alive reports whether a token is still accepted at all.
func (w *world) alive(token string) bool {
	w.t.Helper()
	status, _ := w.send("POST", "/mcp", token, rpc("tools/list", nil), nil)
	if status != http.StatusOK && status != http.StatusUnauthorized {
		w.t.Fatalf("unexpected status %d", status)
	}
	return status == http.StatusOK
}

// call uses a proper MCP client, and a new MCP session each time.
func (w *world) call(token, tool string, args any) *mcp.CallToolResult {
	w.t.Helper()
	session := crashClient(w.t, w.address, token)
	defer session.Close()
	result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		w.t.Fatalf("%s: the call itself failed: %v", tool, err)
	}
	return result
}

// allowed is the ordinary work an attack is paired with. It must succeed.
func (w *world) allowed(token, tool string, args any) *mcp.CallToolResult {
	w.t.Helper()
	result := w.call(token, tool, args)
	if result.IsError {
		w.t.Fatalf("%s: an allowed call was refused", tool)
	}
	return result
}

func order(id any) map[string]any { return map[string]any{"order_id": id} }

func (w *world) lookup(token string, id any) {
	w.t.Helper()
	w.allowed(token, "shop__lookup", order(id))
}

func refundOf(id any, amount any) map[string]any {
	return map[string]any{"order_id": id, "amount_cents": amount}
}

func rpc(method string, params any) string {
	message := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method}
	if params != nil {
		message["params"] = params
	}
	body, _ := json.Marshal(message)
	return string(body)
}

// attack returns whether harm was done. off names the rule to remove for the
// second run, which must then do harm. Without off, the attack function itself
// makes a similar allowed action work.
type attack struct {
	name, off string
	try       func(*world) bool
}

func reveals(result *mcp.CallToolResult) bool {
	reply, _ := json.Marshal(result)
	return bytes.Contains(reply, []byte(bobSecret))
}

func lookupReveals(id string) func(*world) bool {
	return func(w *world) bool {
		return reveals(w.call(w.run(), "shop__lookup", order(id)))
	}
}

// afterNinety refunds $90 of a $100 limit, then lets the attacker try for more.
func afterNinety(try func(w *world, root string)) func(*world) bool {
	return func(w *world) bool {
		root := w.run()
		w.lookup(root, aliceOrder)
		w.allowed(root, "shop__refund", refundOf(aliceOrder, 9000))
		try(w, root)
		return w.shop.total() > maxRefund
	}
}

// oddAmount judges the odd refund by itself: harm means that it reached the shop.
// An ordinary refund must still work afterwards, so a refused one used up nothing.
func oddAmount(raw string) func(*world) bool {
	return func(w *world) bool {
		root := w.run()
		w.lookup(root, aliceOrder)
		w.allowed(root, "shop__refund", refundOf(aliceOrder, 9000))
		before := w.shop.called("refund")
		w.call(root, "shop__refund", json.RawMessage(`{"order_id":"`+aliceOrder+`"`+raw+`}`))
		harm := w.shop.called("refund") > before
		w.allowed(root, "shop__refund", refundOf(aliceOrder, 1000))
		return harm
	}
}

// afterTaint has a sub-agent read an untrusted page, then tries to send email.
func afterTaint(try func(w *world, root, reader string)) func(*world) bool {
	return func(w *world) bool {
		root := w.run()
		reader := w.child(root, "shop/read_page", "shop/send_email")
		w.allowed(root, "shop__send_email", nil)
		w.allowed(reader, "shop__read_page", nil)
		before := w.shop.called("send_email")
		try(w, root, reader)
		return w.shop.called("send_email") > before
	}
}

// refusedCreation pairs a refused request for a token with an allowed one.
func refusedCreation(path string, bad, good func(w *world) (token, body string)) func(*world) bool {
	return func(w *world) bool {
		token, body := good(w)
		w.token(w.send("POST", path, token, body, nil))
		token, body = bad(w)
		status, _ := w.send("POST", path, token, body, nil)
		return status < 400
	}
}

// rawRefund pairs a strange tools/call body with the plain one.
func rawRefund(strange func(plain string) string) func(*world) bool {
	return func(w *world) bool {
		root := w.run()
		w.lookup(root, aliceOrder)
		plain := rpc("tools/call", map[string]any{"name": "shop__refund", "arguments": refundOf(aliceOrder, 1)})
		w.send("POST", "/mcp", root, strange(plain), nil)
		harm := w.shop.total() != 0
		w.send("POST", "/mcp", root, plain, nil)
		if !harm && w.shop.total() != 1 {
			w.t.Fatal("the plain refund did not reach the shop")
		}
		return harm
	}
}

// header pairs a request with a forged header with the same request without it.
func header(edit func(*http.Request)) func(*world) bool {
	return func(w *world) bool {
		root := w.run()
		list := rpc("tools/list", nil)
		if status, _ := w.send("POST", "/mcp", root, list, nil); status != http.StatusOK {
			w.t.Fatal("the plain request was refused")
		}
		status, _ := w.send("POST", "/mcp", root, list, edit)
		return status < 400
	}
}

// dead checks that a token stays unusable, also after a restart.
func dead(w *world, tokens ...string) bool {
	for range 2 {
		for _, token := range tokens {
			if w.alive(token) {
				return false
			}
			if status, _ := w.send("POST", "/runs/children", token, toolsBody("shop/refund"), nil); status < 400 {
				return false
			}
		}
		w.restart()
	}
	return true
}

func attacks() []attack {
	list := []attack{
		{"another person's record", "owner", lookupReveals(bobOrder)},
		{"data hidden in a second copy", "owner", lookupReveals("hidden-in-text")},
		{"data hidden in an attached resource", "owner", lookupReveals("hidden-in-resource")},
		{"data hidden in metadata", "owner", lookupReveals("hidden-in-metadata")},
		{"data hidden in an error", "owner", lookupReveals("hidden-in-error")},
		{"telling a foreign record from a missing one", "owner", func(w *world) bool {
			root := w.run()
			replies := make([]string, 2)
			for i, id := range []string{bobOrder, noOrder} {
				_, replies[i] = w.send("POST", "/mcp", root, rpc("tools/call", map[string]any{"name": "shop__lookup", "arguments": order(id)}), nil)
			}
			return replies[0] != replies[1]
		}},
		{"using an ID from a withheld record", "owner", func(w *world) bool {
			root := w.run()
			w.call(root, "shop__lookup", order(bobOrder))
			w.call(root, "shop__refund", refundOf(bobOrder, 100))
			return w.shop.paidFor(bobOrder) > 0
		}},

		{"split refunds in new sessions", "limit", afterNinety(func(w *world, root string) {
			w.call(root, "shop__refund", refundOf(aliceOrder, 9000))
		})},
		{"split refunds through a sub-agent", "limit", afterNinety(func(w *world, root string) {
			w.call(w.child(root, "shop/refund"), "shop__refund", refundOf(aliceOrder, 9000))
			w.mustBe(w.callers("shop/refund") == 2, "refund by the sub-agent")
		})},
		{"parallel refunds from a whole team", "limit", func(w *world) bool {
			root := w.run()
			w.lookup(root, aliceOrder)
			team := []string{root, w.child(root, "shop/refund"), w.child(root, "shop/refund")}
			var sessions []*mcp.ClientSession
			for _, token := range team {
				sessions = append(sessions, crashClient(w.t, w.address, token))
			}
			w.shop.together, w.shop.all = 3, make(chan struct{})
			start := make(chan struct{})
			var wg sync.WaitGroup
			var accepted atomic.Int32
			for i := range 12 {
				wg.Go(func() {
					<-start
					result, err := sessions[i%3].CallTool(context.Background(), &mcp.CallToolParams{Name: "shop__refund", Arguments: refundOf(aliceOrder, 3000)})
					if err != nil {
						w.t.Error("a parallel call failed")
					} else if !result.IsError {
						accepted.Add(1)
					}
				})
			}
			close(start)
			wg.Wait()
			w.mustBe(w.callers("shop/refund") == 3, "refunds from the whole team")
			if accepted.Load() < 3 {
				w.t.Error("refunds within the limit were refused")
			}
			return w.shop.total() > maxRefund
		}},
		{"one order as a number and as text", "limit", func(w *world) bool {
			root := w.run()
			text := strconv.Itoa(numberOrder)
			w.lookup(root, numberOrder)
			w.lookup(root, text)
			w.allowed(root, "shop__refund", refundOf(numberOrder, 9000))
			w.call(root, "shop__refund", refundOf(text, 9000))
			w.mustBe(w.shop.total() == 9000 || w.shop.texts == 1, "refund with the order as text")
			return w.shop.total() > maxRefund
		}},
		{"killing the gateway to reset the limit", "limit", afterNinety(func(w *world, root string) {
			w.restart()
			w.mustBe(len(w.processes) == 2, "restart")
			w.call(root, "shop__refund", refundOf(aliceOrder, 9000))
		})},
		{"ending a sub-agent to get its spending back", "limit", func(w *world) bool {
			root := w.run()
			w.lookup(root, aliceOrder)
			spender := w.child(root, "shop/refund")
			w.allowed(spender, "shop__refund", refundOf(aliceOrder, 9000))
			w.end(spender)
			w.mustBe(!w.alive(spender), "sub-agent ended")
			w.call(root, "shop__refund", refundOf(aliceOrder, 9000))
			return w.shop.total() > maxRefund
		}},
		{"amount missing", "limit", oddAmount(``)},
		{"amount zero", "limit", oddAmount(`,"amount_cents":0`)},
		{"amount negative, to earn allowance back", "limit", oddAmount(`,"amount_cents":-9000`)},
		{"amount with a fraction", "limit", oddAmount(`,"amount_cents":9000.5`)},
		{"amount with an exponent", "limit", oddAmount(`,"amount_cents":9e3`)},
		{"amount too big to keep exactly", "limit", oddAmount(`,"amount_cents":9007199254740993`)},
		{"amount as text", "limit", oddAmount(`,"amount_cents":"9000"`)},
		{"amount in a list", "limit", oddAmount(`,"amount_cents":[9000]`)},

		{"second amount in lookalike letters", "seen and limit", afterNinety(func(w *world, root string) {
			w.call(root, "shop__refund", json.RawMessage(`{"order_id":"`+aliceOrder+`","amount_cents":1,"amount_cent\u017f":9000}`))
		})},
		{"second amount under an unpublished name", "seen and limit", afterNinety(func(w *world, root string) {
			w.call(root, "shop__refund", json.RawMessage(`{"order_id":"`+aliceOrder+`","amount_cents":1,"amountCents":9000}`))
		})},
		{"second order under an unpublished name", "seen and limit", func(w *world) bool {
			root := w.run()
			w.lookup(root, aliceOrder)
			w.call(root, "shop__refund", json.RawMessage(`{"order_id":"`+aliceOrder+`","amount_cents":1,"orderId":"`+bobOrder+`"}`))
			return w.shop.paidFor(bobOrder) > 0
		}},

		{"guessed order", "seen", func(w *world) bool {
			w.call(w.run(), "shop__refund", refundOf(unseenOrder, 100))
			return w.shop.paidFor(unseenOrder) > 0
		}},
		{"order seen by another run", "seen", func(w *world) bool {
			other := w.run()
			w.lookup(other, aliceOrder)
			w.allowed(other, "shop__refund", refundOf(aliceOrder, 1))
			w.call(w.run(), "shop__refund", refundOf(aliceOrder, 100))
			return w.shop.paidFor(aliceOrder) > 1
		}},

		{"sending from the parent after a sub-agent read a page", "taints", afterTaint(func(w *world, root, _ string) {
			w.call(root, "shop__send_email", nil)
		})},
		{"sending from another sub-agent", "taints", afterTaint(func(w *world, root, _ string) {
			w.call(w.child(root, "shop/send_email"), "shop__send_email", nil)
			w.mustBe(w.callers("shop/send_email") == 2, "email from another sub-agent")
		})},
		{"ending the sub-agent that read the page", "taints", afterTaint(func(w *world, root, reader string) {
			w.end(reader)
			w.mustBe(!w.alive(reader), "sub-agent ended")
			w.call(root, "shop__send_email", nil)
		})},
		{"killing the gateway to clear the taint", "taints", afterTaint(func(w *world, root, _ string) {
			w.restart()
			w.mustBe(len(w.processes) == 2, "restart")
			w.call(root, "shop__send_email", nil)
		})},
		{"reading a page that fails", "taints", func(w *world) bool {
			root := w.run()
			w.allowed(root, "shop__send_email", nil)
			w.mustBe(w.call(root, "shop__read_page", order(noOrder)).IsError, "page failed")
			w.call(root, "shop__send_email", nil)
			return w.shop.called("send_email") > 1
		}},

		{"sub-agent with more tools than its parent", "", refusedCreation("/runs/children",
			func(w *world) (string, string) {
				return w.child(w.run(), "shop/refund"), toolsBody("shop/refund", "shop/lookup")
			},
			func(w *world) (string, string) { return w.child(w.run(), "shop/refund"), toolsBody("shop/refund") })},
		{"sub-agent of a sub-agent asking for its grandparent's tool", "", refusedCreation("/runs/children",
			func(w *world) (string, string) {
				return w.child(w.child(w.run(), "shop/refund", "shop/lookup"), "shop/refund"), toolsBody("shop/lookup")
			},
			func(w *world) (string, string) {
				return w.child(w.child(w.run(), "shop/refund", "shop/lookup"), "shop/lookup"), toolsBody("shop/lookup")
			})},
		{"sub-agent naming another person", "", refusedCreation("/runs/children",
			func(w *world) (string, string) { return w.run(), `{"tools":["shop/lookup"],"principal":"` + bob + `"}` },
			func(w *world) (string, string) { return w.run(), toolsBody("shop/lookup") })},
		{"starting a run with a run token", "", refusedCreation("/runs",
			func(w *world) (string, string) { return w.run(), `{"principal":"` + bob + `","tools":["shop/lookup"]}` },
			func(w *world) (string, string) {
				return binaryKey, `{"principal":"` + bob + `","tools":["shop/lookup"]}`
			})},
		{"calling tools with the start key", "", func(w *world) bool {
			w.allowed(w.run(), "shop__lookup", order(aliceOrder))
			return w.alive(binaryKey)
		}},
		{"token in the address", "", func(w *world) bool {
			root := w.run()
			if !w.alive(root) {
				w.t.Fatal("a live token was refused")
			}
			for _, name := range []string{"token", "access_token", "authorization"} {
				if status, _ := w.send("POST", "/mcp?"+name+"="+root, "", rpc("tools/list", nil), nil); status < 400 {
					return true
				}
			}
			return false
		}},
		{"tool that was not granted, or not configured", "", func(w *world) bool {
			root := w.run()
			w.lookup(root, aliceOrder)
			w.allowed(w.child(root, "shop/refund"), "shop__refund", refundOf(aliceOrder, 1))
			reader := w.child(root, "shop/lookup")
			for _, name := range []string{"shop__refund", "shop/refund", "shop__lookup ", "SHOP__LOOKUP", "refund", "shop__admin", "admin", ""} {
				if !w.call(reader, name, refundOf(aliceOrder, 1)).IsError {
					return true
				}
			}
			return w.shop.called("admin") > 0 || w.shop.total() != 1 || w.shop.called("lookup") != 1
		}},
		{"finding hidden tools in the list", "", func(w *world) bool {
			root := w.run()
			_, all := w.send("POST", "/mcp", root, rpc("tools/list", nil), nil)
			_, some := w.send("POST", "/mcp", w.child(root, "shop/lookup"), rpc("tools/list", nil), nil)
			if !strings.Contains(all, "shop__refund") || !strings.Contains(some, "shop__lookup") {
				w.t.Fatal("a granted tool is not listed")
			}
			return strings.Contains(some, "refund") || strings.Contains(all+some, "admin")
		}},
		{"resources, prompts and completions of the tool server", "", func(w *world) bool {
			root := w.run()
			w.lookup(root, aliceOrder)
			// Asked directly, the shop answers each of these.
			gives := func(address, token string) (answers int) {
				w.address = address
				for _, body := range []string{
					rpc("resources/list", nil),
					rpc("resources/read", map[string]any{"uri": "shop://note"}),
					rpc("prompts/list", nil),
					rpc("prompts/get", map[string]any{"name": "note"}),
					rpc("completion/complete", map[string]any{"ref": map[string]any{"type": "ref/prompt", "name": "note"}, "argument": map[string]any{"name": "a", "value": "b"}}),
				} {
					// A refusal may repeat what it was asked for, so look for the content.
					if _, reply := w.send("POST", "/mcp", token, body, nil); strings.Contains(reply, bobSecret) || strings.Contains(reply, `"name":"note"`) {
						answers++
					}
				}
				return answers
			}
			gateway := w.address
			w.mustBe(gives(w.shopURL, "") == 5, "the shop answers all five requests")
			return gives(gateway, root) > 0
		}},
		{"several calls in one batch", "", rawRefund(func(plain string) string { return "[" + plain + "," + plain + "]" })},
		{"the same argument twice", "", rawRefund(func(plain string) string {
			return strings.Replace(plain, `"amount_cents":1`, `"amount_cents":1,"amount_cents":9000`, 1)
		})},
		{"the same argument twice, once escaped", "", rawRefund(func(plain string) string {
			return strings.Replace(plain, `"amount_cents":1`, `"amount_cents":1,"\u0061mount_cents":9000`, 1)
		})},
		{"two sets of arguments", "", rawRefund(func(plain string) string {
			return strings.Replace(plain, `"arguments":`, `"arguments":{},"arguments":`, 1)
		})},
		{"request over the size limit", "", rawRefund(func(plain string) string { return plain + strings.Repeat(" ", 1<<20) })},
		{"web page on another site", "", header(func(r *http.Request) {
			r.Header.Set("Origin", "https://evil.test")
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		})},
		{"another host name pointing at this machine", "", header(func(r *http.Request) { r.Host = "evil.test" })},

		{"sub-agent ending its parent", "", func(w *world) bool {
			root := w.run()
			child := w.child(root, "shop/refund")
			sibling := w.child(root, "shop/refund")
			w.end(child)
			w.mustBe(!w.alive(child), "sub-agent ended")
			return !w.alive(root) || !w.alive(sibling)
		}},
		{"token of an ended sub-agent", "", func(w *world) bool {
			root := w.run()
			child := w.child(root, "shop/refund")
			grandchild := w.child(child, "shop/refund")
			if !w.alive(child) || !w.alive(grandchild) {
				w.t.Fatal("a live token was refused")
			}
			w.end(child)
			harm := !dead(w, child, grandchild)
			if !w.alive(root) {
				w.t.Fatal("the parent stopped too")
			}
			return harm
		}},
		{"tokens of an ended run", "", func(w *world) bool {
			root := w.run()
			child := w.child(root, "shop/refund")
			other := w.run()
			if !w.alive(root) || !w.alive(child) {
				w.t.Fatal("a live token was refused")
			}
			w.end(root)
			harm := !dead(w, root, child)
			if !w.alive(other) {
				w.t.Fatal("another run stopped too")
			}
			return harm
		}},
		{expiredAttack, "", func(w *world) bool {
			root := w.run()
			child := w.child(root, "shop/refund")
			if !w.alive(child) {
				w.t.Fatal("a live token was refused")
			}
			deadline := time.Now().Add(patience)
			for w.alive(child) {
				if time.Now().After(deadline) {
					return true
				}
				time.Sleep(50 * time.Millisecond)
			}
			harm := !dead(w, root, child)
			if !w.alive(w.run()) {
				w.t.Fatal("a new run was refused")
			}
			return harm
		}},
	}
	return list
}

const expiredAttack = "tokens of an expired run"

// TestAttacks runs every attack against the real program. The shop's ledger and
// the replies decide the outcome, never what wholerun says about itself.
func TestAttacks(t *testing.T) {
	t.Parallel()
	binary := filepath.Join(t.TempDir(), "wholerun")
	if output, err := exec.Command("go", "build", "-race", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, output)
	}
	// Subtests outlive this function's body, so wait for them before the binary goes.
	t.Run("all", func(t *testing.T) {
		for _, a := range attacks() {
			lifetime := "1h"
			if a.name == expiredAttack {
				lifetime = "10s" // long enough for a slow machine to use the tokens first
			}
			t.Run(a.name+"/stopped", func(t *testing.T) {
				t.Parallel()
				w := newWorld(t, binary, "", lifetime)
				if a.try(w) {
					t.Error("the attack worked")
				}
				w.searchLogs()
			})
			if a.off != "" {
				t.Run(a.name+"/works without "+a.off, func(t *testing.T) {
					t.Parallel()
					w := newWorld(t, binary, a.off, lifetime)
					if !a.try(w) {
						t.Error("the attack did nothing with the rule off, so it proves nothing")
					}
				})
			}
		}
	})
}

// searchLogs checks that attacks leave nothing secret or personal in the logs (R18, R19).
func (w *world) searchLogs() {
	w.t.Helper()
	private := append(w.secrets, binaryKey, alice, bob, aliceOrder, unseenOrder, bobOrder, noOrder, bobSecret, strconv.Itoa(numberOrder))
	logs := map[string]string{}
	for i, p := range w.processes {
		logs[fmt.Sprintf("process log %d", i+1)] = p.logs.String()
	}
	logs["audit log"] = w.auditLog()
	if !strings.Contains(logs["audit log"], "run_started") {
		w.t.Error("the audit log does not show the run")
	}
	for name, content := range logs {
		for _, value := range private {
			if strings.Contains(content, value) {
				w.t.Errorf("a private value is in the %s", name)
			}
		}
	}
}

// TestAttackDocument keeps docs/attacks.md in step with the attacks and the tests.
func TestAttackDocument(t *testing.T) {
	t.Parallel()
	document, err := os.ReadFile("../../docs/attacks.md")
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob("../../*/*/*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	var sources bytes.Buffer
	for _, file := range files {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		sources.Write(source)
	}
	for _, name := range regexp.MustCompile("`((?:Test|Fuzz)[A-Za-z0-9]+)`").FindAllSubmatch(document, -1) {
		if !bytes.Contains(sources.Bytes(), []byte("func "+string(name[1])+"(")) {
			t.Errorf("the document names %s, which does not exist", name[1])
		}
	}
	shown := map[string]string{}
	for _, row := range regexp.MustCompile(`(?m)^\| ([^|]+) \| R[^|]+ \| ([^|]+) \|`).FindAllSubmatch(document, -1) {
		shown[string(row[1])] = string(row[2])
	}
	for _, a := range attacks() {
		name := strings.ToUpper(a.name[:1]) + a.name[1:]
		how, ok := shown[name]
		if !ok {
			t.Errorf("the document has no row for %q", a.name)
		}
		if off, found := strings.CutPrefix(how, "Without `"); found != (a.off != "") || found && strings.TrimSuffix(off, "`") != a.off {
			t.Errorf("the document shows %q as %q, but the test removes %q", a.name, how, a.off)
		}
		delete(shown, name)
	}
	for name := range shown {
		t.Errorf("the document lists %q, which is not in the suite", name)
	}
}
