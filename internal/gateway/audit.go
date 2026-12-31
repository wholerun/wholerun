package gateway

import (
	"errors"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"wholerun.dev/internal/audit"
	"wholerun.dev/internal/settings"
	"wholerun.dev/internal/state"
)

// AuditWriter permits failure injection at the durable decision boundary (R19a).
type AuditWriter interface {
	Append(audit.Record, bool) error
	Err() error
}

func (g *Gateway) auditError() error {
	if g.auditFailed.Load() {
		return errors.New("audit unavailable")
	}
	return g.audit.Err()
}

func (g *Gateway) record(r audit.Record, durable bool) error {
	g.auditMu.Lock()
	defer g.auditMu.Unlock()
	if err := g.auditError(); err != nil {
		return err
	}
	if err := g.audit.Append(r, durable); err != nil {
		g.auditFailed.Store(true)
		g.log.Error("audit write failed", "run_id", r.Run)
		return errors.New("audit unavailable")
	}
	return nil
}

func (g *Gateway) lifecycle(event string, info state.Info) error {
	return g.record(audit.Record{Event: event, Run: info.RootID, Agent: info.ID}, false)
}

func (g *Gateway) decision(event, decision, full, category string, info state.Info, durable bool) error {
	if _, ok := g.settings.Tools[full]; !ok {
		full = "unknown"
	}
	return g.record(audit.Record{Event: event, Run: info.RootID, Agent: info.ID, Tool: full, Decision: decision, Rule: category}, durable)
}

func checkedRules(r settings.Rule) string {
	var names []string
	if r.Owner != nil {
		names = append(names, "owner")
	}
	if len(r.Seen) > 0 {
		names = append(names, "seen")
	}
	if r.Limit != nil {
		names = append(names, "limit")
	}
	if r.Taints {
		names = append(names, "taints")
	}
	if r.UntaintedOnly {
		names = append(names, "tainted")
	}
	if len(r.Remember) > 0 {
		names = append(names, "remember")
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ",")
}

func (g *Gateway) decisionRefusal(full string, info state.Info, category string, err error, outcome bool) (*mcp.CallToolResult, error) {
	event, decision := "call", "refused"
	if outcome {
		event, decision = "outcome", "withheld"
	}
	if g.decision(event, decision, full, category, info, false) != nil {
		return g.auditRefusal(full, info, outcome)
	}
	return g.callRefusal(g.settings.Tools[full], info.ID, category, err)
}

func (g *Gateway) auditRefusal(full string, info state.Info, outcome bool) (*mcp.CallToolResult, error) {
	tool := g.settings.Tools[full]
	g.diagnostic(tool, info.ID, "storage")
	if outcome && tool.Rule.Owner != nil {
		return toolError(ownerRefusalText(tool.Rule))
	}
	return toolError(stateRefusal(errors.New("audit unavailable")))
}
