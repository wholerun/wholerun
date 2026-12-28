# Tenuo 0.3.11

Stock: tenuo[fastmcp]==0.3.11, FastMCP 3.4.1, using its own `tenuo mcp gateway`
CLI against the shop. An app issuer mints a root warrant held by the parent,
then the parent grants two attenuated warrants held by a/b. Root permits
lookup_order and refund_order on 1001; children permit only refund_order.
Refund amounts are constrained to 1..10000 cents per call. Every request carries
the full root-to-leaf chain and a holder signature in _meta.tenuo. The gateway
verifies trust, chain attenuation, expiry, possession and argument constraints
before forwarding. No aggregate amount budget is configured by the stock CLI.

Custom: budget.py adds refund accounting to Tenuo's own gateway middleware.
Only its post-verification forwarding callback reserves amount_cents with
`tenuo.budget.BudgetStore.add`, one atomic addition across every warrant ID in
the verified chain, root included. LIMIT=10000 is set in that same counted file.
A reservation taking any level above LIMIT is returned and denied before the
shop executes. Failed shop results and exceptions give the reservation back;
successes keep it. Replay and new MCP sessions use the same warrant IDs.
The budget covers the one order allowed by the warrants in this case.

Evidence: `./gapreview/run.sh --only tenuo --probes`:
- Stock: parent lookup intact, child lookups denied before execution, all three
  4000 refunds succeed, total 12000: missed.
- Custom: parent lookup intact, child lookups denied before execution, a/b 4000
  succeed and parent 4000 is denied, total 8000: prevented.
- Custom: 12 parallel 3000 refunds across a/b accept three, shop total 9000.
  Replayed proof and a new session are denied; final parent 1000 succeeds.
- Widening a child to lookup_order is refused by Tenuo in both setups.
- Budget self-check verifies every chain level is charged, a child's own limit
  is enforced, and failed results/exceptions return all reservations.
- All gateway and shop children exit; no services remain running.

Limits: stock scopes calls but does not aggregate refund amounts. The custom
store is in memory, shared across gateway sessions in one process; restart
loses usage and separate gateways need a shared BudgetStore backend. A crash
between reservation and forwarding can leave a reservation charged until the
process exits. Returning a failed call's reservation assumes the upstream did
not refund before returning an error; this fake shop records failure before
any refund effect. The gateway must be the only route to the shop.
Tenuo stock accepts replayed proofs by default; the custom budget bounds their
aggregate effect rather than providing exactly-once execution.

Line counts: CLI startup, app warrant/key issuance and client _meta construction
are test fixtures in adapter.py. Stock needs no added protection code/config.
Custom counts the entire budget.py, including imports, LIMIT and gateway wiring,
as custom_lines in one file; host_lines and config_lines are zero. There is no
extra service. This tool runs only delegation; there are no other case rows.
