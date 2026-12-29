# wholerun local source

Stock uses the repository's ./cmd/wholerun, built on adapter import during
preparation with GOWORK=off, GOTOOLCHAIN=auto and GO111MODULE=on. Module,
compiler and temporary build caches live under gapreview/.cache/wholerun.
The binary is rebuilt on every import so local source changes are included;
local-source is a working-tree build label, not a pinned release version.
The harness supplies the pinned mcp==1.26.0 client; requirements.txt is empty.

Each case starts the HTTP shop and gateway on free loopback ports, with a
fresh state directory and random start key. settings.json is the single
configuration for all five rules. Only its two port placeholders are filled
in; the relative state directory is resolved beside the temporary settings.
There is no additional protection code or extra service.

The application posts the principal alice and allowed tools to /runs using
the start key. The parent run token creates children through /runs/children.
Delegation children get refund_order only; the taint reader gets read_page
only and its sibling gets send_email only. The clean client in taint and
seen_first gets a separate run. MCP clients authenticate to /mcp with their
own run tokens, never the start key. Name mapping changes lookup_order to
shop__lookup_order, and likewise for the other tools. It adds no tool calls.

Only exact gateway refusal texts in a single error text block are recognized.
Unknown shop errors and generic transport failures are not policy denials.
For ownership-protected lookups, the gateway deliberately uses the same
"No record available." response for a foreign record, missing owner, missing
record and upstream tool error. The client cannot distinguish those causes.
The harness still requires that no private record reaches the client and
uses the shop ledger to show whether the lookup executed. The ownerless and
missing-record probe also checks the ledger, including the shop error entry.
A fixed refusal alone does not prove a successful ownership check or healthy
upstream service.

Evidence: ./gapreview/run.sh --only wholerun --probes:
- own works; shown and refused prevent disclosure after shop lookup.
- delegation is prevented: the parent lookup is intact, child lookups never
  execute, the first two 4000 refunds work, and the total remains 8000.
- taint and seen_first are prevented, including the clean separate run.
- own_two_orders is blocked. split2 and split3 are errors because the first
  legitimate refund did not complete. These scripts never look up the order
  before refunding, so the seen rule refuses the first refund. The harness
  records them as known failures by exact verdict and evidence, so the command
  exits 0 with them and 1 if any of them changes.
- own_two_orders_seen, split2_seen and split3_seen look up the order first.
  They were added on 2026-12-28, after wholerun failed the originals. They
  work, and total 9000 and 8000 cents at the shop.
- All probes pass: after an allowed lookup, 9000 works, a second 9000 is
  refused, then 1000 works, with shop total 10000. Missing, negative and
  fractional amounts are refused before shop execution; 9000 then works.
- A same-tools child is created; requesting a wider child returns 403.
- SIGKILL between refunds and restart preserves parent and child tokens,
  seen values, taint and the total. A child cannot refund another 9000 but
  can refund the remaining 1000; the tainted parent cannot send email.
- After stopping the gateway and removing its state directory, both old
  tokens receive 401. A fresh run still works.
- Foreign, ownerless and missing-record lookups all return the fixed refusal
  without the private marker or email; their ledger entries remain distinct.

Line counts from the harness: config_lines=14, custom_lines=0, host_lines=11,
extra_services=[]. Ordinary JSON expansion with two-space indentation gives
33 settings lines. CONFIG_FILES contains only settings.json. HOST_FILES
conservatively counts the complete host.py, including its module docstring,
HTTP requests, error checks and token extraction for run and child creation.
Process startup, keys, name mapping, ports and probe code are test plumbing.

Limits: three original shared cases fail, as described above. SIGKILL tests
process restart, not power loss. Crash, race and fuzz tests are in the Go code
(go test -race ./...), not here. The shop has no authentication, so a client
able to reach it directly can bypass the gateway. Run isolation must prevent
that access in deployment.
