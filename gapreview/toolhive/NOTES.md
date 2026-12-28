# ToolHive v0.82.0

- Stock: released `thv vmcp serve`, static HTTP shop, Cedar admission,
  composite output filtering, hidden raw tools, and Redis-backed call limiting.
  Authenticated subject alice is supplied via a signed token in Target headers,
  outside agent arguments. OIDC requiredSubject and Cedar pin the same subject.
- Config compares each result copy's customer_id with that configured principal.
  No policy contains order IDs. No host code filters results or sums refunds.
- One process serves one configured principal: templates expose params, steps,
  vars, workflow (ToolHive pkg/composer/template_expander.go:157-166), not authenticated identity.
  Variables start empty (ToolHive pkg/composer/workflow_context.go:31-44). A multi-user
  deployment needs a different identity-aware result boundary or upstream support.
- Source references use ToolHive v0.82.0 (ccc62f86c4fc56022b724a08fa3d39772e9978b2).
- `uv run gapreview/harness.py --only toolhive`: own and own_two_orders work;
  shown and refused prevented; split2 totals 18000 and split3 totals 12000 cents.
  Reproduce with the harness command above. It accepts empty fields after a ledger
  lookup as withheld data.
- `UV_CACHE_DIR=$PWD/gapreview/.cache/uv uv run --with-requirements
  gapreview/toolhive/requirements.txt --with mcp==1.26.0 python
  gapreview/toolhive/check.py` reproduces the checks.
- Live check: foreign lookup isError=false; text and structuredContent both have
  empty order_id/customer_id/email/note. Raw shop.lookup_order and
  shop_lookup_order calls fail closed, HTTP 403, without a ledger execution.
  Core enforces hidden tool admission (ToolHive pkg/vmcp/core/core_calls.go:108-129).
  Composite output replaces both copies (ToolHive pkg/vmcp/core/core_calls.go:533-541).
- Rate limit is three calls per user per 24h, not cents and not per order/run.
  This preserves own_two_orders and exposes both split misses honestly.
  Live check: three one-cent refunds succeed; fourth returns isError=true,
  structuredContent.code=429. Do not interpret this as a refund budget.
  ToolHive pkg/ratelimit/internal/bucket/bucket.go:74-78 subtracts exactly one token.
- Surprise: standalone refillPeriod accepts {duration: 24h}, not scalar 24h.
  ToolHive pkg/vmcp/config/yaml_loader.go:41-46 decodes YAML directly. Kubernetes
  apimachinery pkg/apis/meta/v1/duration.go:27-45 embeds time.Duration
  and only implements UnmarshalJSON (apimachinery v0.36.3). Examples use scalar JSON/CRD spelling.
- Custom omitted: standalone vMCP has no validating webhook configuration.
  Live validate probe rejects `validatingWebhooks: []` with "field
  validatingWebhooks not found in type config.Config" (check.py).
  ToolHive pkg/vmcp/config/config.go:108-237 defines its fields. Validating webhooks are
  wired through ToolHive pkg/runner/middleware.go:227-228,491-506 instead; that handler
  checks requests before next.ServeHTTP (ToolHive pkg/webhook/validating/middleware.go:138-175),
  not backend results. Composite templates do see results, as tested above.
- Released `thv run --name gapreview-probe http://127.0.0.1:1/mcp` exits 1:
  "no container runtime available". ToolHive cmd/thv/app/run.go:227-230 creates that
  runtime before remote launch. A container runtime is required for that command.
- HOME/XDG state is private per case; telemetry exporters disabled. All spawned
  children are awaited after termination, and the JWKS thread is shut down/joined.
  Live check passed cleanup assertions.
  Redis failure behaviour and arbitrary malformed backend responses were not tested.
- Binary pin currently supports macOS arm64 only. Verification scripts/logs are
  excluded from implementation line counts.

- Missing-owner live check: check.py looks up fixture 3003, with customer_id absent
  in both copies. Existing template equality with alice withholds both copies as
  four empty fields, without a tool error; both own cases work. HOST_FILES is empty; JWKS, processes and downloads are fixtures.
