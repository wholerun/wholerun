package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"wholerun.dev/internal/rules"
	"wholerun.dev/internal/settings"
	"wholerun.dev/internal/state"
	"wholerun.dev/internal/strictjson"
)

// upstream owns a tool server client and its idle connections.
type upstream struct {
	config    settings.Server
	client    *http.Client
	transport *http.Transport
}

func newUpstream(server settings.Server) *upstream {
	tr := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     30 * time.Second,
	}
	return &upstream{
		config:    server,
		transport: tr,
		client: &http.Client{
			Transport: remoteTransport{base: tr, token: server.Token},
			Timeout:   2 * time.Minute,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (u *upstream) connect(ctx context.Context, wire *wireResult, principal string) (*mcp.ClientSession, error) {
	client := mcp.NewClient(&mcp.Implementation{Name: "wholerun", Version: "1"}, &mcp.ClientOptions{Logger: quiet})
	// R13a: stop SDK header-mismatch recovery before it can send a second call.
	var sent atomic.Bool
	client.AddSendingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "tools/call" && sent.Swap(true) {
				return nil, errors.New(callFailure)
			}
			return next(ctx, method, req)
		}
	})
	httpClient := *u.client
	httpClient.Transport = remoteTransport{base: u.transport, token: u.config.Token, wire: wire, principal: principal}
	return client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             u.config.URL,
		HTTPClient:           &httpClient,
		MaxRetries:           -1,
		DisableStandaloneSSE: true,
		MaxEventSize:         16 << 20,
	}, nil)
}

func toolError(text string) (*mcp.CallToolResult, error) {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil
}

// R11, R11a: one text for every case, so it never tells them apart.
func ownerRefusalText(rule settings.Rule) string {
	if rule.OwnerRefusal != "" {
		return rule.OwnerRefusal
	}
	return ownerRefusal
}

func stateRefusal(err error) string {
	switch {
	case errors.Is(err, state.ErrNotSeen):
		return "Refused: this run has not been shown that value."
	case errors.Is(err, state.ErrTainted):
		return "Refused: this run has read untrusted content."
	case errors.Is(err, state.ErrLimit):
		return "Refused: the limit for this run would be exceeded."
	case errors.Is(err, state.ErrFull):
		return "Refused: this run's storage is full."
	case errors.Is(err, state.ErrNoRun), errors.Is(err, state.ErrDenied):
		return refusal
	default:
		return "Refused: this run's storage is unavailable."
	}
}

func stateValues(values []rules.Value) []state.Value {
	out := make([]state.Value, len(values))
	for i, value := range values {
		out[i] = state.Value{Kind: value.Kind, JSON: value.JSON}
	}
	return out
}

func (g *Gateway) prepareArguments(full string, configured settings.Tool, args json.RawMessage) ([]byte, state.Call, error) {
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	value, err := strictjson.Decode(args)
	if _, ok := value.(map[string]any); err != nil || !ok {
		return nil, state.Call{}, errors.New(argumentsRefusal)
	}
	if names := g.argumentNames[full]; names != nil {
		for name := range value.(map[string]any) {
			if _, ok := names[name]; !ok {
				return nil, state.Call{}, errors.New(argumentsRefusal)
			}
		}
	}
	admission, err := rules.Arguments(full, configured.Rule, value)
	if err != nil {
		return nil, state.Call{}, err
	}
	encoded, err := strictjson.Encode(value)
	call := state.Call{Tool: full, Seen: stateValues(admission.Seen), Taint: configured.Rule.Taints, Untainted: configured.Rule.UntaintedOnly}
	if configured.Rule.Limit != nil {
		call.Limit = &state.Limit{Key: admission.LimitKey, Amount: admission.Amount, Max: configured.Rule.Limit.Max}
	}
	return encoded, call, err
}

func (g *Gateway) call(ctx context.Context, token, full string, info state.Info, args json.RawMessage) (*mcp.CallToolResult, error) {
	configured := g.settings.Tools[full]
	principal := ""
	if g.servers[configured.Server].config.SendPrincipal {
		if !validPrincipal(info.Principal) {
			return g.decisionRefusal(full, info, "connect", errors.New(callFailure), false)
		}
		principal = info.Principal
	}
	encoded, admission, err := g.prepareArguments(full, configured, args)
	if err != nil {
		return g.decisionRefusal(full, info, "arguments", err, false)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	connectCtx, connectCancel := context.WithTimeout(ctx, 10*time.Second)
	var wire wireResult
	session, err := g.servers[configured.Server].connect(connectCtx, &wire, principal)
	connectCancel()
	if err != nil {
		return g.decisionRefusal(full, info, "connect", err, false)
	}
	// R8b, R13a: a fresh session and catalog avoid header recovery retrying a sent call.
	defer session.Close()
	for _, err := range session.Tools(ctx, nil) {
		if err != nil {
			return g.decisionRefusal(full, info, "catalog", err, false)
		}
	}
	// R5, R12, R14: the entire admission is durable before the only send.
	if err := g.store.Admit(token, admission); err != nil {
		return g.decisionRefusal(full, info, stateCategory(err), err, false)
	}
	if g.decision("call", "allowed", full, checkedRules(configured.Rule), info, true) != nil {
		return g.auditRefusal(full, info, false)
	}
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: configured.Name, Arguments: json.RawMessage(encoded)})
	if err != nil {
		return g.decisionRefusal(full, info, responseCategory(err), err, true)
	}
	remembered, err := checkResult(configured.Rule, info.Principal, result, &wire)
	if err != nil {
		// Result errors contain only fixed categories, never result values.
		return g.decisionRefusal(full, info, err.Error(), err, true)
	}
	// R14: even an empty set proves the run still lives before anything is released.
	if err := g.store.Remember(token, stateValues(remembered)); err != nil {
		return g.decisionRefusal(full, info, "remember", err, true)
	}
	if g.decision("outcome", "released", full, "", info, false) != nil {
		return g.auditRefusal(full, info, true)
	}
	return &mcp.CallToolResult{Content: result.Content, StructuredContent: result.StructuredContent, IsError: result.IsError}, nil
}

func checkResult(rule settings.Rule, principal string, result *mcp.CallToolResult, wire *wireResult) ([]rules.Value, error) {
	structured, present, valid := wire.structured()
	if !valid {
		return nil, errors.New("unreadable")
	}
	result.StructuredContent = nil
	if present {
		raw, err := strictjson.Encode(structured)
		if err != nil {
			return nil, errors.New("unreadable")
		}
		result.StructuredContent = json.RawMessage(raw)
	}
	if result.IsError {
		if rule.Owner != nil {
			return nil, errors.New("tool_error")
		}
		return nil, nil
	}
	copies := rules.Copies{Structured: structured, HasStructured: present}
	for _, part := range result.Content {
		text, ok := part.(*mcp.TextContent)
		block := rules.Block{IsText: ok}
		if ok {
			block.Text = text.Text
		}
		copies.Content = append(copies.Content, block)
	}
	checked, err := rules.Result(rule, principal, copies)
	if err != nil {
		return nil, err
	}
	if rule.Owner != nil {
		result.Content = nil
		for _, block := range checked.Copies.Content {
			result.Content = append(result.Content, &mcp.TextContent{Text: block.Text})
		}
		result.StructuredContent = checked.Copies.Structured
	}
	return checked.Remembered, nil
}

func stateCategory(err error) string {
	switch {
	case errors.Is(err, state.ErrNoRun), errors.Is(err, state.ErrDenied):
		return "tool"
	case errors.Is(err, state.ErrNotSeen):
		return "seen"
	case errors.Is(err, state.ErrTainted):
		return "tainted"
	case errors.Is(err, state.ErrLimit):
		return "limit"
	case errors.Is(err, state.ErrFull):
		return "full"
	default:
		return "storage"
	}
}

func responseCategory(err error) string {
	switch {
	case errors.Is(err, errResponseTooLarge):
		return "too_large"
	case errors.Is(err, errToolResponse):
		return "rpc_error"
	case errors.Is(err, errUnmatchedResponse):
		return "unmatched"
	case errors.Is(err, errUnreadableResponse):
		return "unreadable"
	default:
		return "transport"
	}
}

func (g *Gateway) callRefusal(tool settings.Tool, runID, category string, err error) (*mcp.CallToolResult, error) {
	g.diagnostic(tool, runID, category)
	text := callFailure
	switch category {
	case "arguments":
		text = argumentsRefusal
	case "tool", "seen", "tainted", "limit", "full", "storage":
		text = stateRefusal(err)
	default:
		if tool.Rule.Owner != nil {
			text = ownerRefusalText(tool.Rule)
		} else if category == "remember" {
			text = stateRefusal(err)
		}
	}
	return toolError(text)
}

func (g *Gateway) diagnostic(tool settings.Tool, runID, category string) {
	g.log.Warn("tool decision", "server", tool.Server, "tool", tool.Name, "run_id", runID, "category", category)
}

// remoteTransport bounds each response and adds credentials only to the configured origin.
type remoteTransport struct {
	base      http.RoundTripper
	token     string
	principal string
	wire      *wireResult
}

func (t remoteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	id := callID(r)
	if t.principal != "" {
		r.Header.Set("Wholerun-Principal", t.principal)
	}
	if t.token != "" {
		r.Header.Set("Authorization", "Bearer "+t.token)
	}
	// Do not let net/http replay a request on a stale reused connection (R13a).
	r.GetBody = nil
	response, err := t.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if response.ContentLength > 16<<20 {
		response.Body.Close()
		return nil, errResponseTooLarge
	}
	response.Body = &boundedBody{ReadCloser: response.Body, remaining: 16 << 20}
	if t.wire != nil && id != "" {
		if response.StatusCode != http.StatusOK {
			response.Body.Close()
			return nil, errors.New(callFailure)
		}
		if err := t.wire.capture(response, id); err != nil {
			response.Body.Close()
			return nil, err
		}
	}
	return response, nil
}

// boundedBody limits streamed responses even when their size is unknown.
type boundedBody struct {
	io.ReadCloser
	remaining int64
}

func (b *boundedBody) Read(p []byte) (int, error) {
	if b.remaining == 0 {
		var one [1]byte
		n, err := b.ReadCloser.Read(one[:])
		if n > 0 {
			return 0, errResponseTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.ReadCloser.Read(p)
	b.remaining -= int64(n)
	return n, err
}

// R13c: HTTP can trim or reject any other character.
func validPrincipal(principal string) bool {
	if principal == "" {
		return false
	}
	for i := 0; i < len(principal); i++ {
		if principal[i] < 0x21 || principal[i] > 0x7e {
			return false
		}
	}
	return true
}
