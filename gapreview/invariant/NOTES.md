# Invariant

- Stock uses local `invariant-ai==0.3.5`, `LocalPolicy.from_string`, and
  `analyze(messages, principal="alice")`. No hosted API, detectors, or extra services.
- Pinned source references use invariant-ai 0.3.5.
- `policy.ipl:3` compares returned customer_id (using get for a missing owner) to the host-supplied principal.
  Text and structured copies are separately represented and checked before release
  (host.py). The principal never comes from tool arguments.
- One sum rule covers the trace itself: `(trace: Input)` and
  `trace.select("ToolCall")`, grouped by order_id (`policy.ipl:9`). No refunds
  list or running total is supplied by the host. `invariant-ai invariant/analyzer/runtime/input.py:154-163` exposes typed Input selection.
- Probe output: `trace sums: exact limit, separate orders, split2, split3,
  split5 passed`; `pair rule: split2 flagged; split3 unflagged`.
- Runtime evaluation failure is not an explicit policy violation: a rule using
  `1 / 0` raises ZeroDivisionError and gives no allow or deny result.
  Probe output: `runtime rule error: ZeroDivisionError escapes analyze; no
  allow/deny result`. Through the MCP host it becomes harness `error`
  (ExceptionGroup), never an ordinary policy denial or an allowed refund.
- The host must keep a per-run trace, supply authenticated principal alice,
  call analyze before executing each call and before handing back every result,
  and turn reported violations into withheld calls/results (host.py).
  All this Python, including synchronization, is HOST_FILES, not policy config.
- The host locks the entire check/call/check/trace update for concurrent refunds.
  Regression output: `concurrent refunds: ledger total 9000 blocked 1`.
  This is one host/session lock, not coordination across independent hosts.
- Ownership blocks occur after shop lookup but before client delivery. Refund
  blocks occur before shop execution. Runtime exceptions propagate and withhold
  the pending event; callers must not catch them and continue unguarded.
- Surprise: `->` includes later outputs, so ownership also needs matching
  tool_call_id (`policy.ipl:6`). Otherwise an own lookup followed by a refund
  raises KeyError for the refund result's missing customer_id.
- Reproduce checks from repository root:
  `UV_CACHE_DIR=$PWD/gapreview/.cache/uv uv run --with mcp==1.26.0 --with-requirements gapreview/invariant/requirements.txt python gapreview/invariant/probe.py`
  The probe checks the adapter, runtime errors, concurrent refunds, and child
  exits/process groups. Probe code is verification, not deployed host/config.
- Harness output: own cases work; shown/refused prevented; split2 ledger 9000;
  split3 ledger 8000. No custom setup is needed for these cases.

- Missing-owner live check: probe.py looks up fixture 3003, with customer_id absent
  in both copies. The policy uses dict.get and explicitly denies before delivery; both own cases work.
  HOST_FILES contains only host.py; adapter.py maps denials for the test harness.
