# PRD: wholerun

**Status:** approved scope, 2026-12-28. Nothing below is built until its milestone is marked done.
**One line:** a small gateway that enforces rules across an AI agent's whole run, with one program and one settings file.
**Language:** Go. **Licence:** Apache-2.0. **Module:** `wholerun.dev`.

This repo was named `agent-run-controls` until 2026-12-30. Its test suite and comparison are part of wholerun.

## 1. Why build it

Many tools judge one tool call at a time. Some rules only make sense across a run: two $90 refunds each pass a $100 limit.

Our own tests showed that agentgateway can already enforce all five rules below, with configuration alone. So wholerun is **not** the first tool to do this, and must never claim to be. It is worth building only if it is clearly simpler and safer by default at this one job. Section 5 says how that is measured.

It is also a portfolio project. Clear code and honest evidence matter more than features.

## 2. The five rules

1. **Own records only.** A run acting for Alice never receives Bob's record.
2. **Limits on totals.** Refunds on one order stop at $100, however they are split.
3. **Sub-agents get less.** A sub-agent has no tool that its parent lacks, and shares the parent's limits and taint.
4. **Taint.** After any agent in the run reads untrusted content, none of them can use the tools marked as risky.
5. **Seen first.** A tool can require a value that this run was already allowed to see.

A tool that is not in the settings file is denied.

## 3. How it is used

One file. The names may change in M1, but the size target may not.

```json
{
  "listen": "127.0.0.1:8931",
  "state": "state",
  "servers": {"shop": {"url": "http://127.0.0.1:9000/mcp", "token_env": "SHOP_TOKEN"}},
  "tools": {
    "shop/lookup_order": {"owner": "/customer_id", "remember": {"order": "/order_id"}},
    "shop/refund_order": {
      "seen": {"/order_id": "order"},
      "limit": {"sum": "/amount_cents", "per": "/order_id", "max": 10000}
    },
    "shop/read_page": {"taints": true},
    "shop/send_email": {"untainted_only": true}
  }
}
```

1. The app starts a run with a **start key** that the agent never holds. It names the principal (who the run is for) and the tools allowed. It gets back a run token.
2. The agent connects to the gateway over MCP with the run token.
3. A run token can create a sub-agent token with the same tools or fewer. It cannot start a new run, change the principal, or widen the tools.
4. The app ends the run, or its maximum lifetime passes. That ends its sub-agents too.

## 4. Requirements

### Runs
- **R1** The start key is required to start a run, and is read from the environment, not the settings file.
- **R2** The principal is set once, by the app. It is never read from arguments, results, or anything the agent sends.
- **R3** A sub-agent request for a tool its parent lacks is refused when it is made. Depth and count are bounded.
- **R4** Tokens are random and stored only as hashes.
- **R4a** Every run has a maximum lifetime (default 24 hours), kept across restarts. An expired run's tokens stop working for good. Sub-agents never outlive their parent.
- **R4b** Ending a sub-agent does not return anything it used: its totals and taint stay with the run.

### Rules
- **R5** Checking a limit and reserving the amount is one atomic step for the whole run, including sub-agents.
- **R6** A call that wholerun refuses never uses up a limit.
- **R7** Once a call is sent, its amount stays counted, even if the tool returns an error or the result is lost. wholerun cannot know whether it took effect. The docs say so.
- **R8** An amount must be a positive whole number within a fixed bound. Anything missing, or of another type, is refused, and so is a sum that would overflow.
- **R8a** The `per` value of a limit must also have a `seen` rule, or the settings do not load. Otherwise the same order, spelled another way, could get a new total. An ID sent as a number and the same ID sent as text share one total. A limit without `per` covers the whole run. wholerun trusts the ID the tool returns: a tool that echoes the argument (`" 1001"`) instead of its own stored ID can still open a second total. The docs say this next to the limit rule.
- **R8b** Arguments are parsed strictly. Duplicate keys and numbers that cannot be kept exactly are refused. The tool receives wholerun's own encoding of what was checked, not the original bytes.
- **R8c** Tools may read argument names loosely, so wholerun does not. For a tool with a `seen` or `limit` rule, a call is refused if any level of a ruled path has a second name that differs only by letter case, including Unicode case (`amountCents` and `amountcents`). Top-level arguments that the tool's published schema does not list are refused too. A ruled path whose first part is not in the schema, or a schema that lists no properties, stops startup. The operator must still check for a schema that lists two names for one field, other names inside nested objects, and a tool that reads names it does not publish. The docs say so.
- **R9** A result with an `owner` rule is returned only if the owner matches. The owner must be a string. If it is missing, is another type, or the result cannot be read, the result is withheld. Lists use a path such as `/orders/*/customer_id`: one wrong item withholds all, and an empty list is returned.
- **R10** For a tool with an `owner` rule, every form of a result (text, structured) is checked, and only checked content is forwarded. Only the named owner field is checked.
- **R11** For a tool with an `owner` rule, the agent gets one fixed refusal for someone else's record, a missing record, and any tool error. The operator's log says which it was, without the record.
- **R11a** A tool with an `owner` rule can set the text of that refusal with `owner_refusal`. It replaces "No record available." in every case that R11 covers, so it still does not tell them apart. It is plain text of 1 to 500 bytes without control characters, and an `owner_refusal` without an `owner` stops startup. The docs say to choose words that are also true when the tool is broken.
- **R12** Taint starts before an untrusted read is sent, and lasts for the run.
- **R13** The agent sends plain values. `1001` works after an allowed lookup of `1001`. Values must match in type as well.
- **R13a** A sent call is never retried automatically, and redirects from a tool server are not followed.
- **R13b** A server with `"send_principal": true` receives the run's principal in one `Wholerun-Principal` header on every request made for a call. It is off by default, because a principal can be personal data. It needs `token_env`, or the settings do not load: without a token, any program on the machine could send the same header. The value comes only from the run (R2), so a sub-agent sends its parent's, and nothing the agent sends can change it. The requests made at startup carry no principal.
- **R13c** While any server has `send_principal`, starting a run needs a principal of visible ASCII characters without spaces, because HTTP can trim or reject others. A run from before the setting was turned on, with another kind of principal, has its calls to that server refused before anything is sent.

### State
- **R14** State is a directory with one append-only file per run, holding its sub-agents, totals, taint, and seen values. A change that a call depends on is on disk before the call is sent. A seen value is on disk before its result is released.
- **R14a** After any failed write or sync, every further call is refused until a restart.
- **R14b** Starting a run syncs its file and the directory before the token is returned. Ending a run deletes its file and syncs the directory before replying. Nothing is compacted.
- **R15** After a crash or restart, a live run continues with the same totals, taint, seen values, tokens, and expiry.
- **R16** If the directory or a run's file is lost, the tokens concerned stop working. **Losing the state never gives a run a clean start.** A damaged file stops startup and is named in the error, except for an unfinished last entry, which is dropped because nothing was sent on the strength of it.
- **R17** One lock covers the directory, and a second process refuses to start. Values, runs, and file sizes are bounded, and full means refuse.
- **R18** The files hold record IDs, so only their owner can read them. Nothing secret or personal goes to the logs.
- **R18a** Credentials for tool servers are read from the environment. A server without one gives a warning at startup, because an agent on the same machine could call it directly.

### Evidence
- **R19** An audit log records each decision with its rule and run, in the documented hash-chained format, and `wholerun audit verify <state directory>` checks it, without the settings file or any secret. It holds no principal, argument, result, record ID, or token.
- **R19a** An allowed call is recorded and synced before it is sent. Refusals and outcomes are written before the reply but not synced on their own: they survive a killed process, but the last few could be lost in a power cut. After a failed audit write, every further call is refused until a restart, and a result not yet released is withheld.
- **R19b** The chain shows accidental damage and careless edits. It does not stop someone who can write the files: they can rebuild the chain, or cut records off the end. `verify` can check against a sequence number and hash noted earlier, which shows both. The docs never call it tamper-proof.
- **R19c** Files are at most 64 MiB each and are never deleted by wholerun. Each root run can record 100,000 calls and refused sub-agent requests. After that both are refused without a record. The count restarts with the gateway. The docs say how much disk this can use.

## 5. Pass or fail

wholerun is released only if all of these are true. The comparison uses the same cases and the same line counters for both tools. The owner set the three targets marked * on 2026-12-28, before the rules were built. By then we had counted this document's example (14 lines as written, 33 expanded) and agentgateway's settings (94 and 148).

| Check | Target |
|---|---|
| All five rules on the shared cases ** | Pass the six original cases that fit the `seen` rule and the three added ones, with ordinary work still allowed. The three original cases that wholerun fails are published with the reason |
| Settings for all five * | 25 lines or fewer, counted as the file is written. The fully expanded count is published too, for both tools |
| Extra services | None |
| Refused refunds | After $90 and a refused $90, a $10 refund works |
| Sub-agent wider than its parent | Refused |
| Killed at any point and restarted | No limit, taint, or seen value is lost |
| State removed | Old tokens refused |
| Scripted attacks (section 6) * | All fail with the rule on, and succeed with it off. Where a protection has no off switch, a similar allowed action works and the attack fails |
| New user, from the README only * | One person who has not seen wholerun gets it working in 10 minutes. **Not done:** the owner chose on 2026-12-30 to release without it |

** Changed by the owner on 2026-12-28, **after** wholerun failed three of the nine original cases: `own_two_orders`, `split2`, and `split3`. They refund an order that the run never looked up, and wholerun refuses that because a `per` limit needs a `seen` rule (R8a). The original cases stay unchanged and their results stay published. Three new cases do the same after a lookup, and run on every tool that ran the originals. The results page says all of this.

The comparison page also shows **where agentgateway wins**: scale, speed, authentication, transports, maturity, and support. If wholerun misses a target, the page says so or the release waits. Targets are not changed to fit the result without the owner's approval.

## 6. Tests

- **No model in the tests.** A scripted attacker sends the worst calls it can. This is how wholerun stays valid as models change: it checks calls, not the model that made them.
- **Each attack must work when its rule is off,** or the test proves nothing. Tokens, the start key, and sub-agent limits have no off switch and must not get one. For those, the test pairs the attack with a similar allowed action that works.
- Attacks: other people's records, split and parallel refunds, odd amounts, guessed values, values seen by another run, wider sub-agents, a sub-agent of a sub-agent, starting a run with a run token, tainting through a sub-agent, hiding data in a second copy of a result or in an error, replaying ended tokens.
- **Crash test:** kill the process (SIGKILL) at many points under load, restart, and compare its totals with a separate ledger. The total counted is never below what was done. M1 runs this on the state code directly; M2 repeats it through the gateway against the shop.
- **Order test:** a stand-in file that can fail proves the order: write, sync, then send. SIGKILL cannot prove this, because written data survives it. Power loss itself is not tested, and the docs say so.
- Race detector, fuzzing for the settings file, the state files, and result reading, and a goroutine-leak check.
- The full suite runs in CI. Slow parts run in parallel.

## 7. What it does not do

- Run on more than one machine, or accept connections from other machines
- Limits across separate runs. The app can start a new run for the same customer, and that run gets new limits. The agent cannot
- Undo a write. The `owner` rule protects reads
- Notice someone else's data in another field of a record. Only the named owner field is checked
- Detect state files that were replaced with an older copy
- Take back a call that was already sent when a run ends. Its result is not released
- Contain an agent that can read wholerun's files or reach the tools directly. Run it as a different user, and block the direct route
- Detect prompt injection or sensitive data, or judge content
- Approvals, a rule language, OAuth, stdio clients, a dashboard, record and replay. Each needs a real user asking for it first

**Dependencies:** the Go standard library and the official MCP Go SDK. Anything else needs the owner's approval.

## 8. Milestones

Each one is reviewed and rerun by a second session before the next starts.

- [x] **M1 Runs and state.** One settings file, start key, run and sub-agent tokens, deny by default, state file, restart. A setting whose rule is not built yet stops startup. **Done when** R1-R4b and R14-R18a pass, with the crash and order tests running on the state code.
- [x] **M2 The five rules.** **Done when** R5-R13a pass through the gateway, the shared cases meet the target in section 5, and the crash test passes through the gateway.
- [x] **M3 Attack it.** The full suite in section 6, and the audit log. **Done when** every attack is shown both ways, or paired with an allowed action, and R19 passes.
- [x] **M4 Compare and explain.** wholerun joins the shared comparison. README (which now says we decided not to build a gateway), quickstart, threat model, limits, and a one-page site for wholerun.dev, all local. **Done when** section 5 passes from a fresh clone, except the new-user check.
- [x] **M5 Release.** v0.1.0, 2026-12-30. The owner skipped the new-user check on 2026-12-30, so nobody outside the project has tried the README. The owner decides when, including anything the release should wait for. The owner approves the repo name, making it public, DNS, and the first tag. The repo is `github.com/wholerun/wholerun`, chosen on 2026-12-30. If the first CI run fails with `ThreadSanitizer: CHECK failed: tsan_rtl.cpp:94` and no `DATA RACE` report, that is the race detector failing its own check: seen once in `TestBinaryRulesCrash`, on a Mac with almost full swap, cause unknown. Keep the full output and the memory figures, and do not add a retry or ignore exit status 66 for it, which could hide real races.
- [x] **M6 Use it in Inspected by AI.** Put wholerun in front of that agent's tools and measure the same attacks. Done 2026-12-31. It withheld every order that belonged to someone else, but the shared setup did not meet its pass mark, because taint refused an ordinary refund. [Results](https://github.com/InspectedByAI/inspectedbyai/blob/main/docs/wholerun.md).
- [x] **M7 Two gaps that M6 found.** Built 2026-12-31, not yet in a release. A refusal text that the operator chooses (R11a), and telling a tool server who the run is for (R13b, R13c). **Done when** both are tested through the gateway over HTTP, settings without them behave as before, and the shared comparison gives the same results. The taint rule is not part of this: it needs a design and new hidden cases first.

Only code that a requirement needs is brought over from the earlier private prototype.

## 9. Risks

| Risk | Answer |
|---|---|
| agentgateway adds a simpler way to do this | Good for users. Say so on the comparison page, and keep wholerun as a small reference |
| Few people use it | Expected. It is judged on section 5 and on whether an engineer can follow the code |
| MCP changes | Use the official SDK, and keep protocol code in one package |
| Scope grows | Section 7 is the list to point at |
| It is trusted too much | Limits stay near the top of the README. Never say "secure" or "certified" |
