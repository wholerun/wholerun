// Package gateway enforces local run credentials before forwarding tool calls.
package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"wholerun.dev/internal/settings"
	"wholerun.dev/internal/state"
)

const refusal = "Refused: this tool is not available to this run."
const argumentsRefusal = "Refused: the arguments could not be read."
const ownerRefusal = "No record available."
const callFailure = "tool call failed"

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// Gateway serves local run management and scoped tool access.
type Gateway struct {
	settings      *settings.Settings
	store         *state.Store
	startHash     [32]byte
	log           *slog.Logger
	servers       map[string]*upstream
	tools         map[string]*mcp.Tool
	argumentNames map[string]map[string]json.RawMessage
	audit         AuditWriter
	auditMu       sync.Mutex
	auditFailed   atomic.Bool
	callCap       uint64
	origin        *http.CrossOriginProtection
}

// New checks the remote catalog before any listener accepts runs.
func New(ctx context.Context, cfg *settings.Settings, store *state.Store, auditLog AuditWriter, startKey string, log *slog.Logger) (*Gateway, error) {
	invalidCharacter := strings.ContainsFunc(startKey, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	})
	if !utf8.ValidString(startKey) || utf8.RuneCountInString(startKey) < 20 || invalidCharacter {
		return nil, errors.New("WHOLERUN_START_KEY: requires at least 20 characters without whitespace or controls")
	}
	if log == nil {
		log = quiet
	}
	g := &Gateway{
		settings:      cfg,
		audit:         auditLog,
		callCap:       100000,
		store:         store,
		startHash:     sha256.Sum256([]byte(startKey)),
		log:           log,
		servers:       make(map[string]*upstream),
		tools:         make(map[string]*mcp.Tool),
		argumentNames: make(map[string]map[string]json.RawMessage),
	}
	success := false
	defer func() {
		if !success {
			g.Close()
		}
	}()
	for name, server := range cfg.Servers {
		u := newUpstream(server)
		g.servers[name] = u
		catalogCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		session, err := u.connect(catalogCtx, nil, "")
		if err != nil {
			cancel()
			return nil, fmt.Errorf("servers.%s: connection failed", name)
		}
		found := make(map[string]*mcp.Tool)
		for tool, err := range session.Tools(catalogCtx, nil) {
			if err != nil {
				session.Close()
				cancel()
				return nil, fmt.Errorf("servers.%s: tool listing failed", name)
			}
			if tool != nil {
				found[tool.Name] = tool
			}
		}
		session.Close()
		cancel()
		for full, configured := range cfg.Tools {
			if configured.Server != name {
				continue
			}
			tool := found[configured.Name]
			if tool == nil {
				return nil, fmt.Errorf("tools.%s: missing from server", full)
			}
			if len(configured.Rule.Seen) != 0 || configured.Rule.Limit != nil {
				names, err := publishedArgumentNames(full, configured.Rule, tool.InputSchema)
				if err != nil {
					return nil, err
				}
				g.argumentNames[full] = names
			}
			exposed := &mcp.Tool{
				Name:        configured.AgentName,
				Description: tool.Description,
				InputSchema: tool.InputSchema,
			}
			if err := addTool(newServer(), exposed,
				func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					return nil, nil
				}); err != nil {
				return nil, fmt.Errorf("tools.%s: invalid input schema", full)
			}
			g.tools[full] = exposed
		}
	}
	if auditLog == nil {
		return nil, errors.New("audit writer required")
	}
	g.origin = http.NewCrossOriginProtection()
	success = true
	return g, nil
}

// Close releases upstream idle connections after serving stops.
func (g *Gateway) Close() {
	for _, u := range g.servers {
		u.transport.CloseIdleConnections()
	}
}

// R8c: only top-level published names are checked, not the rest of the schema.
func publishedArgumentNames(full string, rule settings.Rule, schema any) (map[string]json.RawMessage, error) {
	raw, err := json.Marshal(schema)
	var input struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err == nil {
		err = json.Unmarshal(raw, &input)
	}
	check := func(path settings.Path, field string) error {
		if err == nil && len(path) > 0 {
			if _, ok := input.Properties[path[0]]; ok {
				return nil
			}
		}
		parts := make([]string, len(path))
		for i, part := range path {
			parts[i] = strings.ReplaceAll(strings.ReplaceAll(part, "~", "~0"), "/", "~1")
		}
		return fmt.Errorf("tools.%s.%s: argument path %q not published", full, field, "/"+strings.Join(parts, "/"))
	}
	for _, seen := range rule.Seen {
		if err := check(seen.Path, "seen"); err != nil {
			return nil, err
		}
	}
	if rule.Limit != nil {
		if err := check(rule.Limit.Sum, "limit.sum"); err != nil {
			return nil, err
		}
		if rule.Limit.Per != nil {
			if err := check(rule.Limit.Per, "limit.per"); err != nil {
				return nil, err
			}
		}
	}
	return input.Properties, nil
}
