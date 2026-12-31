# Threat model and limits

wholerun assumes that the agent may be turned against you, for example by a page it reads. It limits what the agent can then do through your tools. It has been tested only by its authors.

## Who is trusted

| | Trusted? |
|---|---|
| **Your app** | Yes. It holds the start key, and says who each run is for and which tools it gets |
| **The settings file** | Yes. A wrong path or a missing rule means less protection |
| **Your tool servers** | Yes, for what they return: whose record it is, its ID, and the names of their arguments |
| **The computer, and the user wholerun runs as** | Yes |
| **The agent and its sub-agents** | No |
| **What the tools read:** pages, emails, records | No |

## What is protected

While a run is alive and the agent has no other route to the tools:

- The agent receives a result from a tool with an `owner` rule only if the owner is the run's principal.
- The total sent to a limited tool stays within the limit, across all sub-agents, parallel calls, and restarts.
- A sub-agent never has a tool that its parent lacks.
- Once a run is tainted, no agent in it can call an `untainted_only` tool.
- A `seen` argument is a value that this run was already given.

The [attacks we tried](attacks.md) are listed with the gaps we know of. That list is not a security evaluation.

## Setting it up so that this holds

- **Block the direct route.** Give each tool server a token that only wholerun holds. Without one, any program on the same computer can call it.
- **Run wholerun as a different user from the agent.** An agent that can read its files or its environment can take the start key and the tool tokens.
- **Keep the start key in your app.** Whoever holds it can start a run for anyone, with new limits.
- **Check your tool's published schema** before you write a rule: see "Argument names" below.

## Limits of each rule

### Own records
- Only the owner field you name is checked. Another person's data in a different field of the same record gets through.
- It protects reads. It does not undo a write.
- A result that cannot be read completely as JSON is withheld, and so is one with an image or an attached resource. With a list, one wrong item withholds all of it. Some servers send each list item as a separate block of text, which a path such as `/orders/*/customer_id` does not match, so the list is withheld.
- The agent gets the same reply for someone else's record, a missing one, and a tool error. The log on your side says which. We did not measure whether they take the same time.
- If you set `owner_refusal`, choose words true for a missing record and a broken tool too, for example "No order with that number is available on this account." The text needs `owner`, 1 to 500 bytes of valid UTF-8, no control characters, and something besides whitespace. It replaces the default "No record available."

### Sending the principal

`send_principal: true` on a server requires `token_env`. It sends the run's principal in one `Wholerun-Principal` header on every request for a call, including sub-agent calls. Startup requests carry none. It is off by default because principals can be personal data. The tool server must check the token first, refuse a call without the header, and enforce its own access rules with the value. The header is not signed, so anyone holding the token can send any principal.

With this setting on any server, new runs need principals made of visible ASCII without spaces. A restored run with another kind of principal cannot call that server; its other servers still work. The principal and refusal text are absent from logs and audit records. Both settings are on main and not yet in a release.

### Limits on totals
- **A limit with `per` needs a `seen` rule.** Otherwise the same order, spelled another way, could get a new total. So wholerun refuses refunds on orders that the run was never shown, including legitimate ones.
- **wholerun trusts the ID that the tool returns.** If a tool repeats what the agent typed (`" 1001"`) instead of its own stored ID, that counts as another order, with another limit. An ID sent as a number and as text shares one limit.
- **A call that was sent stays counted,** even if the tool failed or the reply was lost. wholerun cannot know whether it took effect. A refused call never counts.
- **Amounts must be positive whole numbers,** up to 9,007,199,254,740,991. Use cents. `"9000"`, `9000.5` and a missing amount are refused.
- **Limits belong to one run.** A new run for the same person gets new ones. Only your app can start a run.

### Argument names
Some tools read names loosely, so that `amountCents` and `amountcents` are the same to them. For a tool with a `seen` or `limit` rule, wholerun refuses a second name that differs only by letter case, and any top-level name that the tool does not publish. If the published schema does not list the argument that a rule names, wholerun does not start. **You still have to check for:**

- a schema that publishes two names for one field, such as `order_id` and `orderId`
- other names inside nested objects
- a tool that reads names it does not publish

### Sub-agents
- At most 100 per run, and 8 levels deep.
- Ending one does not give back what it used.
- A sub-agent can use up its run's limits, its sub-agents, or its calls. Other runs are not affected.

### Taint
- It is all or nothing, starts just before the untrusted read is sent, and lasts for the run. It cannot be cleared.
- wholerun does not judge content. Only the tools that you mark with `taints` count as untrusted.
- An email already on its way when the first page is read is not stopped.

### Seen first
- Values must match exactly, including their type: `1001` and `"1001"` are different.
- Only text and whole numbers can be remembered, up to 1 KB each. Others are skipped, so a later call that needs one is refused.
- `remember` on a tool without an `owner` rule counts every value that the tool returns, whoever it belongs to.

## Restarts, crashes and lost files

| What happens | Result |
|---|---|
| wholerun is killed or restarted | Live runs continue with the same tokens, totals, taint, and seen values |
| The state directory is deleted | Every token stops working. The audit log is in there too, so copy it first |
| A state file is damaged | wholerun does not start, and names the file. An unfinished last entry is dropped |
| A state file is replaced with an older copy | **Not noticed.** The run gets back what it had used since |
| The disk is full, or a write fails | Every call is refused until a restart |
| Power is lost | Each allowed call is synced to disk before it is sent. We have not tested real power loss |
| A run ends while a call is on its way | The call is not taken back. Its result is not released |

## Size and platform

- **One computer, one process.** It listens only on a loopback address, over plain HTTP. A second copy on the same state directory does not start.
- **macOS and Linux.** Windows is not supported: wholerun does not start there.
- **Bounds:** 1,000 live runs. In each run, 10,000 seen values, 10,000 separate totals, 16 MiB of state, and 100,000 recorded calls. A full run refuses the call. The number of recorded calls starts again after a restart; the rest do not.
- **MCP over streamable HTTP only,** and tools only: no resources, prompts, or tools that run as a local process (stdio).
- Requests are limited to 1 MiB, results to 16 MiB, and calls to 2 minutes.
- Tool lists are read when wholerun starts. Restart it after a tool changes.

## Speed

Each allowed call waits for the disk, so that a crash loses nothing. That is almost all of the cost. Measured on one laptop (Apple M1, macOS 26, internal disk, 2026-12-28), which was also doing other work. The ranges cover six runs of each:

| | |
|---|---|
| Calling the tool server directly | under 0.5 ms |
| Through wholerun, a tool with no rules | 8 to 10 ms |
| Through wholerun, a refund with `seen` and `limit` | 15 to 20 ms |
| Eight agents at once | 65 to 90 calls per second, in one run or in eight |

This is a rough guide for one machine, with a tool that does nothing. Measure your own:

```sh
go test ./internal/gateway -run '^$' -bench BenchmarkGateway -benchtime 5s -count 3
```

## The audit log

It records every decision, without personal data. It is **not tamper-proof**: someone who can write the files can rebuild it. [What it shows, and what it cannot](audit-format.md).

## What it does not do

Detect prompt injection or sensitive data, ask a person for approval, set limits across runs, or manage users. For more than one machine, or OAuth, look at [agentgateway](https://github.com/agentgateway/agentgateway).
