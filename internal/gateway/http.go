package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"wholerun.dev/internal/settings"
	"wholerun.dev/internal/state"
	"wholerun.dev/internal/strictjson"
)

// addTool turns the SDK's schema panics into a startup error.
func addTool(s *mcp.Server, t *mcp.Tool, h mcp.ToolHandler) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("invalid input schema")
		}
	}()
	s.AddTool(t, h)
	return nil
}

// ServeHTTP confines run credentials and tool access to loopback clients.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else {
		host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	}
	if !settings.LoopbackHost(host) {
		http.Error(w, "loopback host required", http.StatusForbidden)
		return
	}
	// Check safe methods too: credentials and tool listings are local-only.
	probe := *r
	probe.Method = http.MethodPost
	if g.origin.Check(&probe) != nil {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	g.serve(w, r)
}

func bearer(r *http.Request) string {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return ""
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t\r\n") {
		return ""
	}
	return token
}

func (g *Gateway) isStart(token string) bool {
	hash := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(hash[:], g.startHash[:]) == 1
}

func (g *Gateway) serve(w http.ResponseWriter, r *http.Request) {
	token := bearer(r)
	if g.store.Err() != nil || (g.auditError() != nil && (r.URL.Path != "/mcp" || r.Method != http.MethodPost)) {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if r.URL.Path == "/runs" && r.Method == http.MethodPost {
		if token == "" || !g.isStart(token) {
			fail(w, http.StatusUnauthorized)
			return
		}
		var req struct {
			Principal string   `json:"principal"`
			Tools     []string `json:"tools"`
		}
		if !readInto(w, r, &req) {
			return
		}
		for _, server := range g.settings.Servers {
			if server.SendPrincipal && !validPrincipal(req.Principal) {
				fail(w, http.StatusBadRequest)
				return
			}
		}
		if !g.known(req.Tools) {
			fail(w, http.StatusBadRequest)
			return
		}
		next, info, err := g.store.Start(req.Principal, req.Tools)
		if err == nil {
			err = g.lifecycle("run_started", info)
		}
		g.created(w, next, info, err)
		return
	}
	if token == "" || g.isStart(token) {
		fail(w, http.StatusUnauthorized)
		return
	}
	info, err := g.store.Lookup(token)
	if err != nil {
		stateError(w, err)
		return
	}
	switch {
	case r.URL.Path == "/runs/children" && r.Method == http.MethodPost:
		var req struct {
			Tools []string `json:"tools"`
		}
		if !readInto(w, r, &req) {
			return
		}
		// Let Child distinguish wider requests from malformed root requests (R3).
		next, child, err := g.store.Child(token, req.Tools)
		if err == nil {
			err = g.lifecycle("child_created", child)
		} else if errors.Is(err, state.ErrDenied) || errors.Is(err, state.ErrFull) {
			first, countErr := g.store.CountCall(token, g.callCap)
			event := "child_refused"
			if first {
				event = "run_full"
			}
			if countErr == nil || first {
				if auditErr := g.lifecycle(event, info); auditErr != nil {
					err = auditErr
				}
			} else if !errors.Is(countErr, state.ErrFull) {
				err = countErr
			}
		}
		g.created(w, next, child, err)
	case r.URL.Path == "/runs" && r.Method == http.MethodDelete:
		if err := g.store.End(token); err != nil {
			stateError(w, err)
			return
		}
		if err := g.lifecycle("run_ended", info); err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/mcp":
		g.mcp(w, r, token, info)
	default:
		http.NotFound(w, r)
	}
}

func (g *Gateway) known(tools []string) bool {
	for _, tool := range tools {
		if _, ok := g.tools[tool]; !ok {
			return false
		}
	}
	return true
}

func (g *Gateway) created(w http.ResponseWriter, token string, info state.Info, err error) {
	if err != nil {
		stateError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, struct {
		RunID   string    `json:"run_id"`
		Token   string    `json:"token"`
		Expires time.Time `json:"expires_at"`
	}{info.ID, token, info.Expires})
}

func stateError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, state.ErrNoRun):
		fail(w, http.StatusUnauthorized)
	case errors.Is(err, state.ErrDenied):
		fail(w, http.StatusForbidden)
	case errors.Is(err, state.ErrInvalid):
		fail(w, http.StatusBadRequest)
	default:
		fail(w, http.StatusServiceUnavailable)
	}
}

func fail(w http.ResponseWriter, status int) {
	writeJSON(w, status, map[string]string{"error": http.StatusText(status)})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, settings.MaxBytes)
	b, err := io.ReadAll(r.Body)
	if err != nil {
		fail(w, http.StatusBadRequest)
		return nil, false
	}
	return b, true
}

func readInto(w http.ResponseWriter, r *http.Request, v any) bool {
	b, ok := readBody(w, r)
	if !ok {
		return false
	}
	parsed, err := strictjson.Decode(b)
	if _, object := parsed.(map[string]any); err != nil || !object {
		fail(w, http.StatusBadRequest)
		return false
	}
	if strictjson.Into(b, v) != nil {
		fail(w, http.StatusBadRequest)
		return false
	}
	return true
}

func (g *Gateway) mcp(w http.ResponseWriter, r *http.Request, token string, info state.Info) {
	if r.Method == http.MethodPost {
		b, ok := readBody(w, r)
		if !ok {
			return
		}
		value, err := strictjson.Decode(b)
		if _, object := value.(map[string]any); err != nil || !object {
			// An ambiguous body has no trusted tool name (R8b, R18).
			g.log.Warn("tool decision", "run_id", info.ID, "category", "arguments")
			var envelope struct {
				Method string `json:"method"`
			}
			if json.Unmarshal(b, &envelope) == nil && envelope.Method == "tools/call" {
				if g.auditError() != nil {
					fail(w, http.StatusServiceUnavailable)
					return
				}
				first, countErr := g.store.CountCall(token, g.callCap)
				if first {
					if g.lifecycle("run_full", info) != nil {
						fail(w, http.StatusServiceUnavailable)
						return
					}
				} else if countErr == nil {
					if g.decision("call", "refused", "unknown", "arguments", info, false) != nil {
						fail(w, http.StatusServiceUnavailable)
						return
					}
				}
			}
			fail(w, http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(b))
	}
	server := newServer()
	names := slices.Clone(info.Tools)
	slices.Sort(names)
	for _, full := range names {
		tool := g.tools[full]
		if tool == nil {
			continue
		}
		if err := addTool(server, tool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return g.call(ctx, token, full, info, req.Params.Arguments)
		}); err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
	}
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "tools/call" {
				call := req.(*mcp.CallToolRequest)
				full := "unknown"
				for name, tool := range g.tools {
					if call.Params != nil && tool.Name == call.Params.Name {
						full = name
						break
					}
				}
				if g.auditError() != nil {
					return g.auditRefusal(full, info, false)
				}
				first, err := g.store.CountCall(token, g.callCap)
				if err != nil {
					if first && g.lifecycle("run_full", info) != nil {
						return g.auditRefusal(full, info, false)
					}
					return toolError(stateRefusal(err))
				}
				if _, known := g.tools[full]; known {
					if slices.Contains(info.Tools, full) {
						return next(ctx, method, req)
					}
					g.diagnostic(g.settings.Tools[full], info.ID, "tool")
				} else {
					// The caller controls unknown names, so omit them from diagnostics (R18).
					g.log.Warn("tool decision", "run_id", info.ID, "category", "tool")
				}
				if g.decision("call", "refused", full, "tool", info, false) != nil {
					return g.auditRefusal(full, info, false)
				}
				return toolError(refusal)
			}
			if g.auditError() != nil {
				return nil, errors.New("storage unavailable")
			}
			return next(ctx, method, req)
		}
	})
	handler := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{
			Stateless:           true,
			JSONResponse:        true,
			Logger:              quiet,
			MaxRequestBodyBytes: settings.MaxBytes,
		},
	)
	handler.ServeHTTP(w, r)
}

func newServer() *mcp.Server {
	return mcp.NewServer(
		&mcp.Implementation{Name: "wholerun", Version: "1"},
		&mcp.ServerOptions{
			Logger:       quiet,
			Capabilities: &mcp.ServerCapabilities{},
			// Catalogs depend on the run token, so shared caches must not reuse them.
			SetCacheable: func(_ context.Context, _ mcp.Request, c *mcp.Cacheable) {
				c.CacheScope = "private"
			},
		},
	)
}
