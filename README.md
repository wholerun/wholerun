# agent-run-controls

Some AI agent rules only make sense across a whole run, not one tool call at a time:

- An agent acting for Alice never receives Bob's record.
- Refunds on one order stop at $100 in total, however they are split.
- Sub-agents get fewer tools and share the parent's limit.
- After any agent in the run reads an untrusted page, none of them can send email. We call that run **tainted**: something it read may be trying to steer it, so it loses risky actions for the rest of the run.
- A refund needs an order this run has looked up and was allowed to see.

**[agentgateway](https://github.com/agentgateway/agentgateway) v1.8.1 did all five in our tests, using configuration only.** This repo has that configuration, the tests, and the results for five other tools.

- [RECIPE.md](RECIPE.md): how to set it up
- [RESULTS.md](RESULTS.md): what each tool caught, and at what cost
- [gapreview/](gapreview/README.md): the test suite

## Know these limits first

| | |
|---|---|
| **Size** | 94 lines of configuration, some of it dense. |
| **Extra services** | Envoy's `ratelimit` service, a Redis-compatible store, and an app of yours that signs a token for each agent. |
| **Counter store lost** | **Unsafe.** If the store comes back empty, the run counts as clean again and the full $100 can be refunded again. Keep it on durable storage. While the store or limit service is down, emails and refunds are refused. |
| **Secret key lost or changed** | Order IDs already handed out stop working, and agents must look orders up again. Refund totals and taint are kept. If the key **leaks**, anyone who has it can make valid IDs. |
| **Sub-agent tokens** | The gateway does **not** check that a sub-agent has fewer tools than its parent. It accepts whatever your app signs, so your app must check. |
| **Order IDs change** | A lookup returns `1001~<hash>`, and the refund must use exactly that. A plain `1001` is refused even after a valid lookup. |
| **Refused refunds** | They still use up the limit: after a $90 refund and a refused $90, a $10 refund is refused. Envoy's service counts this way. |

We tested with an in-memory store on one machine, not production Redis.

## Please correct us

**We configured every tool ourselves.** None of the authors took part, and they may know a better setup. The same goes for agentgateway: a simpler version of this configuration would be welcome. If we got something wrong, please open an issue with the setup we should have used, and we will rerun it.

We ran these tests to decide whether to build a gateway of our own. The answer was no.

AI tools wrote most of the code in this repo, under Michael Chau's direction.

## Run the tests

```sh
./gapreview/run.sh            # all tools
./gapreview/run.sh --probes   # also the parallel, restart, and forged-token checks
```

You need `uv` and Go 1.21 or newer, which downloads a newer Go by itself if a tool needs one. No accounts, API keys, models, or Docker. The first run downloads pinned releases and can take several minutes. Some pinned binaries are for macOS on Apple silicon only; see [gapreview/README.md](gapreview/README.md).

These are a few synthetic cases, not a security evaluation. This project is not affiliated with any of the tools it tests.

## License

Apache-2.0
