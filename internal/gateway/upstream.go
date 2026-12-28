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
	"wholerun.dev/internal/settings"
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

func (u *upstream) connect(ctx context.Context) (*mcp.ClientSession, error) {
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
	return client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             u.config.URL,
		HTTPClient:           u.client,
		MaxRetries:           -1,
		DisableStandaloneSSE: true,
		MaxEventSize:         16 << 20,
	}, nil)
}

func (g *Gateway) call(ctx context.Context, token, full string, args json.RawMessage) (*mcp.CallToolResult, error) {
	if g.store.Err() != nil {
		return nil, errors.New(callFailure)
	}
	info, err := g.store.Lookup(token)
	if err != nil {
		return nil, errors.New(refusal)
	}
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	value, err := strictjson.Decode(args)
	if _, ok := value.(map[string]any); err != nil || !ok {
		return nil, errors.New(refusal)
	}
	encoded, err := strictjson.Encode(value)
	if err != nil {
		return nil, errors.New(refusal)
	}
	configured := g.settings.Tools[full]
	u := g.servers[configured.Server]
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	connectCtx, connectCancel := context.WithTimeout(ctx, 10*time.Second)
	session, err := u.connect(connectCtx)
	connectCancel()
	if err != nil {
		g.log.Warn("tool call failed", "server", configured.Server, "tool", configured.Name, "run_id", info.ID, "category", "connect")
		return nil, errors.New(callFailure)
	}
	// R8b, R13a: costs extra round trips; a tool that needs a session across calls will not work.
	defer session.Close()
	// Prime this session's schema cache so protocol headers work without a retry.
	for _, err := range session.Tools(ctx, nil) {
		if err != nil {
			g.log.Warn("tool call failed", "server", configured.Server, "tool", configured.Name, "run_id", info.ID, "category", "catalog")
			return nil, errors.New(callFailure)
		}
	}
	if g.store.Err() != nil {
		return nil, errors.New(callFailure)
	}
	if _, err := g.store.Lookup(token); err != nil {
		return nil, errors.New(refusal)
	}
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: configured.Name, Arguments: json.RawMessage(encoded)})
	if err != nil {
		g.log.Warn("tool call failed", "server", configured.Server, "tool", configured.Name, "run_id", info.ID, "category", "transport")
		return nil, errors.New(callFailure)
	}
	if g.store.Err() != nil {
		return nil, errors.New(callFailure)
	}
	if _, err := g.store.Lookup(token); err != nil {
		return nil, errors.New(refusal)
	}
	stripContentMeta(result.Content)
	return &mcp.CallToolResult{Content: result.Content, StructuredContent: result.StructuredContent, IsError: result.IsError}, nil
}

// Protocol metadata is not part of the tool result being forwarded.
func stripContentMeta(content []mcp.Content) {
	for _, part := range content {
		switch c := part.(type) {
		case *mcp.TextContent:
			c.Meta = nil
		case *mcp.ImageContent:
			c.Meta = nil
		case *mcp.AudioContent:
			c.Meta = nil
		case *mcp.ResourceLink:
			c.Meta = nil
		case *mcp.EmbeddedResource:
			c.Meta = nil
			if c.Resource != nil {
				c.Resource.Meta = nil
			}
		}
	}
}

// remoteTransport bounds each response and adds credentials only to the configured origin.
type remoteTransport struct {
	base  http.RoundTripper
	token string
}

func (t remoteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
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
		return nil, errors.New("response too large")
	}
	response.Body = &boundedBody{ReadCloser: response.Body, remaining: 16 << 20}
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
			return 0, errors.New("response too large")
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
