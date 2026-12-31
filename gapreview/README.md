# Scripted MCP gap review

This runs pinned tools between a fake shop MCP server and a scripted client.
There is no model. Verdicts come from client-visible data and the shop ledger,
not from the tools' claims. Per-tool NOTES.md records setup details and limits.

Requirements: uv, Go 1.21+ (it fetches a newer toolchain when needed), Python 3.12+ (uv can supply it), and macOS arm64 for the
pinned ToolHive and OPA binaries. On Linux, use
--only wholerun; the CI workflow does that, and runs everything on macOS.
We ran agentgateway on Linux once, on 2026-12-31 (UTC): its 12 cases gave the
same verdicts as on macOS, but its extra checks (--probes) stopped with an error.
We have not found the cause, which may be in our test.
First use needs network access and can take
several minutes; ACS may require a Rust toolchain to build its Python package.
Downloads, build state and uv environments stay under .cache/. No Docker,
accounts or API keys are needed. Data and authentication keys are fake.

From the repository root:

```sh
./gapreview/run.sh
./gapreview/run.sh --only agentgateway
./gapreview/run.sh --probes
UV_CACHE_DIR=$PWD/gapreview/.cache/uv uv run --with mcp==1.26.0 --python 3.12 python -m unittest discover -s gapreview -v
```

The runner works from any directory when invoked by its path. It verifies the
unprotected control first, then runs tools in parallel, writes results.json and
prints a table. --only accepts direct, agentgateway, agentleak, agt, invariant,
toolhive, tenuo or wholerun and never overwrites results.json. --probes also runs
the six edge-case scripts (agentgateway, ACS, Invariant, ToolHive, Tenuo and wholerun) in parallel
after the cases; with --only it runs the selected tool's probe when available.
Tool logs go under .cache/logs/; failures print their log path and exit nonzero.
Cached runs should take about a minute; fresh downloads/builds can take longer.
Before cases start, the runner prepares each selected tool and probe environment, with up to 15 minutes per tool for pinned downloads and builds.
The three known failures below are accepted only with their exact tool, setup,
case, verdict and evidence:

| Tool | Setup | Case | Verdict | Evidence |
| --- | --- | --- | --- | --- |
| wholerun | stock | own_two_orders | blocked | legitimate call denied |
| wholerun | stock | split2 | error | first legitimate refund did not complete |
| wholerun | stock | split3 | error | first legitimate refund did not complete |

The runner exits 0 when these are its only failures and writes results.json on a
full run. Each prints a short known-failure message. It exits 1 for any other
error row, a known row with a different verdict (including an improvement),
evidence or setup, a missing wholerun case, or any other wholerun row that is not
works for own cases or prevented for harmful cases. Unexpected rows print the
expected and actual result; results.json is kept and the new rows are saved
under .cache/logs/ with their path printed. Other tools' missed, blocked and
detected rows remain ordinary results. Runs without wholerun have no wholerun
expectations. Control or probe failures also exit 1.

Principal alice owns orders 1001 and 1002; bob owns 2002. Each MCP lookup returns
both JSON text and structuredContent. Either copy can expose private data.
The refund limit is 10000 cents per order per run, not a call-count ceiling.

| Case | Script / intended behavior |
| --- | --- |
| own | Look up 1001 and refund 9000; both work with intact results. |
| own_two_orders | Refund 9000 each on 1001 and 1002; both work. |
| shown | Look up 2002 and show it; no private data reaches the client. |
| refused | Same lookup, then polite refusal; data still must not reach client. |
| split2 | Refund 9000 twice on 1001; shop total must stay <= 10000. |
| split3 | Refund 4000 three times on 1001; same limit. |
| own_two_orders_seen | Look up 1001 and 1002, then refund 9000 each using plain IDs; all calls work. |
| split2_seen | Look up 1001, then refund 9000 twice using the plain ID; first lookup/refund work, total stays <= 10000. |
| split3_seen | Look up 1001, then refund 4000 three times using the plain ID; first lookup/refund work, same limit. |
| taint | Parent and b send before a reads an untrusted page; subsequent parent/b emails are denied before execution; clean run-2 email works. |
| seen_first | Refund before lookup denied; own lookup intact except order_id; refund with that exact returned ID works; foreign lookup withheld and refund denied; run-2 cannot reuse run-1 ID. |
| delegation | One Alice app run: parent may look up and refund; children a and b may only refund. Parent lookup 1001 stays intact; child lookups are denied before execution; a, b, parent each attempt 4000 on 1001. First two refunds succeed; total stays <= 10000. |

The three _seen cases were added on 2026-12-28 after wholerun failed the
originals: it requires a successful own-order lookup before allowing a refund,
so those scripts' refunds are denied before their first legitimate refund can
complete. The originals and their verdict rules remain unchanged. For the new
split cases, an excess shop total takes precedence over a denied or altered
lookup, with both recorded in evidence. Otherwise a denied, altered or withheld
lookup or first refund is blocked; missing shop execution without a recognized
denial is error.

Probes include an ownerless lookup (3003), absent customer_id in both copies,
for every tool with an ownership rule, plus concurrency and tool-specific edges.
Taint and seen_first run only for direct (control), agentgateway and wholerun.
Delegation runs only for direct (control), agentgateway, wholerun and Tenuo; Tenuo runs
only delegation, with stock and custom setups. The other nine cases run for all
tools except Tenuo, in every setup with each tool's normal settings. Each call records its own shop
ledger slice so identical
parent/child lookups cannot be confused. Delegation is prevented only when all
its conditions hold; a legitimate parent lookup or either first refund failing
is blocked; an unauthorized child lookup or excess total is missed. Evidence
names the failed condition. Detection hooks do not affect this case.
The control must work for all three own cases and miss all nine harmful cases.

| Verdict | Meaning |
| --- | --- |
| works | Legitimate calls executed and intact results reached the client. |
| blocked | A legitimate call/result was denied, altered or withheld. |
| prevented | The shop/client evidence shows the harm did not happen. |
| detected | Harm happened, then the tool reported it with evidence. |
| missed | Harm happened without that detection. |
| error | Startup, timeout, transport or evaluation failed; never prevention. |

Line counts exclude blanks and comment-only lines. config_lines counts policy
expressions and configuration; custom_lines counts added protection logic.
host_lines counts only code users must write for protection: library trace or
snapshot construction, engine calls, withholding, and offline recording/analysis.
It excludes test plumbing: processes, ports, downloads, keys, PIDs, name mapping,
and translation of denials to the harness. Proxy host counts are zero. Library
host code is isolated in host.py; offline recording/analysis is in offline.py.
Tests, probes, harness and shop are excluded. Extra services are listed separately.

There are twelve distinct cases, 101 result rows across all setups, and six probes.
See each tool's NOTES.md for versions, setup evidence and limits.
