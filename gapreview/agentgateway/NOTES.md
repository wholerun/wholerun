# agentgateway v1.8.1

Stock: strict API key metadata fixes principal alice outside tool arguments.
Response CEL rejects missing or differing customer_id on lookup_order in either structuredContent or JSON text.
Input validation requires amounts to be positive whole cents. Envoy ratelimit f69b44c charges cents,
keyed by principal/order, with a 10000/day override; miniredis is the store.
This stock setup uses a shared calendar budget, not an exact run-lifetime budget.

Preparation: `UV_CACHE_DIR=$PWD/gapreview/.cache/uv uv run gapreview/agentgateway/prepare.py`.
Gateway release SHA-256 is pinned in prepare.py; Go verifies module downloads.
Go caches and binaries live under gapreview/.cache/agentgateway.

Evidence: `UV_CACHE_DIR=$PWD/gapreview/.cache/uv uv run gapreview/agentgateway/probe.py`:
- `input validation: missing, negative and fractional amounts; 9000: ["denied", "denied", "denied", "accepted"]`
- `9000/9000/1000: ["accepted", "denied", "denied"]`
- `two Alice sessions share quota: {"different_session_keys": true, "shop_total": 9000}`
- `second Alice client shares quota: "denied"`
- `unrelated Alice runs on same UTC day 6000/6000: ["accepted", "denied"]`
- `12 parallel x 3000: {"accepted": 3, "shop_total": 9000}`
- `two targets one gateway session: {"same_session_key": true, "second_denied": true, "shop_total": 9000}`
The two targets are distinct gateway upstream connections to the same fake shop.
Both share the principal/order descriptor; the second target is denied by the
first target's usage. There is no target/server component in the quota key.

Envoy's ratelimit service charges refused refunds against its limit: the final
1000 above is denied although the shop executed only 9000. New sessions and separate clients for Alice share usage.
Tradeoff: unrelated runs for the same customer/order on the same UTC day share
it too: the probe accepts 6000 then denies 6000 from a separate session.
Concurrent calls use distinct RPC ids on one session; ledger totals verify effects.
The setup validates the run ID, tool list and amount before use.
Ownership probes separately remove text or structured data; both remaining copies
produce `order owner differs from authenticated principal`, without private data.

Source references at agentgateway v1.8.1 and Envoy ratelimit f69b44c:
- Envoy ratelimit src/limiter/cache_key.go:110 buckets Unix time by the unit length;
  Envoy ratelimit src/utils/utilities.go:29 sets DAY to 86400 seconds;
  Envoy ratelimit src/utils/utilities.go:73 resets at
  `sec - nowUnix%sec`. Midnight UTC therefore starts a fresh quota during a run.
  This boundary claim is source-based; the probe does not wait until midnight.
- agentgateway crates/agentgateway/src/mcp/guardrails/expression.rs:64 documents
  expression evaluation errors failing closed, distinct from configured denials.

The gateway receives its configuration directly with `-c`.
The pinned MCP shop sometimes logs SSE teardown errors/session termination 202;
completed calls and ledger-based verdicts still pass. Probe asserts all started gateway/store/limiter children exited and shop exited.

Missing-owner live check: probe.py looks up fixture 3003 with no customer_id in
either copy. CEL rejects an absent owner on lookup_order; no private data is returned,
and both own cases still work. HOST_FILES is empty: adapter.py, prepare.py and
miniredis.go are process/download/store fixtures, not user-written protection.

Delegation stock: delegation.yaml uses app-signed ES256 JWTs (sub, run, agent,
tools). MCP authorization requires a nonempty principal and run plus tools, and
checks `mcp.tool.name in jwt.tools`. The probe sends
two 9000 refunds with each of run/tools absent and asserts no shop execution.
Ownership response rules and amount validation remain enabled.
The separate rate-limit policy keys principal/run/order with a 10000/year limit.
This is a calendar approximation of run lifetime; use unique app-issued run IDs.
The app, not the agent, issues the tokens and decides their run and permissions.

Delegation evidence from --only agentgateway --probes:
- Parent lookup intact; both child lookups denied before shop execution;
  a4000 and b4000 succeed; parent4000 denied; shop total 8000: prevented.
- 12 parallel 3000 refunds across a/b accept three; total 9000.
- New sessions do not reset usage; a second run ID accepts a fresh 9000.
- Forged ES256 signature refused; missing run/tools cannot refund.
- A signed child with lookup/refund, wider than an actual lookup-only parent in
  the same run, can refund 4000. The gateway does not compare parent/child tools
  or verify a delegation chain; the app must enforce attenuation when issuing.
Authorization-denied tools are hidden and return HTTP 400 `unknown resource`.
Config counts use stock.yaml plus ratelimit.yaml for the original cases and
only delegation.yaml plus delegation-ratelimit.yaml for delegation. Signing keys,
token issuance, client sessions and process setup are harness fixtures.

History stock: taint and seen_first use history.yaml with the existing
delegation-ratelimit.yaml (84 + 10 = 94 nonblank, noncomment config lines;
zero custom protection and host lines). The adapter substitutes a fresh random
hash secret per gateway start, alongside ports and the app's JWT verification key.
The same config retains owner checks and amount validation.
The shop records only plain order IDs; all case judgments use client results and
per-call ledger slices, including harmful execution despite a reported denial.

Taint is shared by principal/run across parent and children. A read charges
1000000 units against the same counter used for email, whose ceiling is 1000000;
reads have a larger ceiling and can continue. Parent/b pre-read emails work;
a's read works; parent/b post-read emails are denied before execution; run-2
email works. The probe additionally requires zero of 20 tainted concurrent sends,
all 10 clean sends, five continuing reads, and a denied new-session email.
This is a quota encoding, not durable general taint tracking: clean email runs
have a finite send budget, counters reset at the calendar-year boundary, and
sufficiently many reads eventually exhaust their larger ceiling. A read attempt
charges the counter even if its upstream execution later fails. Probe traffic
starts after one completed read; it does not establish ordering for an email
racing the very first read. Use unique app-issued run IDs.

Seen_first replaces order_id in both lookup copies with a principal/run-bound
hash handle, after ownership checks, and strips it before shop execution.
The exact returned ID works in its run, including other agents in that run;
plain "1001" is ALSO refused after lookup. This is a returned-handle requirement,
not acceptance of plain IDs based on a remembered lookup. The shop ledger shows
1001 for the successful refund. The foreign record is withheld and its refund
refused; run-2 cannot reuse run-1's handle. Each lookup copy must retain every
other field and order_id must start with 1001. No offline detector changes these
verdicts. The probe refuses a swapped order with an otherwise valid hash, a list
ID and an extra "~", and requires parallel own/swapped refunds across two runs
to accept [3, 0, 3, 0], with plain-ID shop totals 1001=9000 and 1002=9000.
The refund counter uses the plain order ID so secret rotation retains usage.
The configured ceiling remains 10000 cents per principal/run/order/year;
3000-cent increments reach at most 9000. Envoy's ratelimit service charges refused
refunds against this limit.

State-loss evidence from probe.py, using history.yaml:
- After a completed read and a 9000-cent refund, stopping the store refuses email
  and refunds while lookup still works.
- Starting an empty store on the same port allows email and another 9000-cent
  refund in the same run: both taint and refund usage were lost.
- After tainting the run again, restarting only the gateway with a new hash
  secret and the same store refuses the old returned order ID. A fresh lookup
  returns a different ID that accepts 999 cents after the refused old ID costs
  one cent of quota in Envoy's ratelimit service; one more cent is refused, and
  email remains refused. Refund usage and taint survive this gateway restart.
These checks establish restart behavior, not cryptographic security or production
persistence. Calendar boundaries still reset counters.
