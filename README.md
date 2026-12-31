<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/banner-dark.svg">
  <img alt="wholerun: rules for an AI agent's whole run" src="docs/images/banner-light.svg">
</picture>

# wholerun

A small gateway that enforces rules across an AI agent's whole run, not one tool call at a time.

**Example.** Refunds are limited to $100 per order. An agent asks for $90, then $90 again. Each call is under the limit, so a check that looks at one call passes both, and $180 is gone. wholerun counts the run's total: the second $90 is refused, and a $10 refund still works.

It sits between your agent and its [MCP](https://modelcontextprotocol.io) tools and enforces five rules:

| Rule | Example |
|---|---|
| **Own records only** | An agent working for Alice never receives Bob's record |
| **Limits on totals** | Refunds on one order stop at $100, however they are split |
| **Sub-agents get less** | A sub-agent has no tool that its parent lacks, and shares the parent's limits |
| **Taint** | After any agent in the run reads an untrusted page, none of them can send email |
| **Seen first** | A refund needs an order that this run was already shown |

One program, one settings file, no other services. A tool that is not in the file is denied.

**You may not need it.** [agentgateway](https://github.com/agentgateway/agentgateway) can enforce all five with configuration alone, and it does far more. wholerun is for people who want less to set up. [How they compare](docs/comparison.md).

## Know these limits first

- **New and unreviewed.** Nobody but us has used it, and nobody outside the project has checked it.
- **One machine only.** It accepts connections from the same computer, over plain HTTP.
- **The agent must have no other way to the tools.** If it can reach the tool server or read wholerun's files, the rules do not hold.
- **It trusts what your tools return.** Whose record it is, and what its ID is, come from the tool.
- **A limit per order needs a lookup first.** wholerun refuses refunds on orders that the run was never shown.
- **Limits belong to one run.** If your app starts a new run for Alice, she gets a new $100. The agent cannot start one.
- **It does not detect prompt injection.** It limits what an agent can do after one works.

All of them, with the reasons: [Threat model and limits](docs/limits.md).

## Quickstart

You need Go 1.21 or newer (it fetches the version it needs) and `curl`, on macOS or Linux. Everything stays on your computer. No accounts or keys.

Get the code:

```sh
git clone https://github.com/wholerun/wholerun
cd wholerun
```

**1. Build and start.** This starts a small demo shop that enforces nothing, and wholerun in front of it. The first build downloads Go packages, and Go itself if yours is older, so it can take a couple of minutes.

<!-- quickstart -->
```sh
go build -o bin/ ./cmd/wholerun ./examples/shop
export WHOLERUN_START_KEY=$(openssl rand -hex 32)

./bin/shop &
SHOP=$!
curl -s --retry 30 --retry-delay 1 --retry-connrefused 127.0.0.1:9000 >/dev/null || echo "The shop did not start."

./bin/wholerun examples/settings.json &
WHOLERUN=$!
curl -s --retry 30 --retry-delay 1 --retry-connrefused 127.0.0.1:8931 >/dev/null || echo "wholerun did not start."
```

It warns that the shop has no token. That is expected here: the demo shop accepts anyone. If port 9000 or 8931 is already in use, stop the program that uses it first.

**2. Start a run for Alice.** Your app does this, with the start key. The agent only ever gets the run token.

```sh
RUN=$(curl -s 127.0.0.1:8931/runs \
  -H "Authorization: Bearer $WHOLERUN_START_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"principal":"alice","tools":["shop/lookup_order","shop/refund_order"]}' |
  sed 's/.*"token":"\([^"]*\)".*/\1/')
```

**3. Be the agent.** An agent would use an MCP client. This does the same with `curl`.

```sh
call() {
  curl -s 127.0.0.1:8931/mcp \
    -H "Authorization: Bearer $RUN" \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shop__'"$1"'","arguments":'"$2"'}}'
  echo
}

call lookup_order '{"order_id":"1002"}'
call lookup_order '{"order_id":"1001"}'
call refund_order '{"order_id":"1001","amount_cents":9000}'
call refund_order '{"order_id":"1001","amount_cents":9000}'
call refund_order '{"order_id":"1001","amount_cents":1000}'
```

The shop and wholerun print their own lines in the same terminal, between the replies.

| Call | What you see |
|---|---|
| Look up 1002, which is Bob's | `No record available.` |
| Look up 1001, which is Alice's | The record |
| Refund $90 | Works |
| Refund $90 again | `Refused: the limit for this run would be exceeded.` |
| Refund $10 | Works. The shop prints `total 10000`: exactly $100 |

**4. Check the audit log, then stop.**

```sh
./bin/wholerun audit verify examples/state
kill $WHOLERUN $SHOP
```
<!-- /quickstart -->

To start over, delete `examples/state`. That ends every run in it.

## Use it with your own tools

Install it with `go install wholerun.dev/cmd/wholerun@latest`, then run `wholerun settings.json` with `WHOLERUN_START_KEY` set.

The demo's settings are all five rules ([examples/settings.json](examples/settings.json)):

```json
{
  "listen": "127.0.0.1:8931",
  "state": "state",
  "servers": {"shop": {"url": "http://127.0.0.1:9000/mcp"}},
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

| Rule | Meaning |
|---|---|
| `owner` | Where the result says whose record it is. It must match the run's principal. For a list, use `/orders/*/customer_id` |
| `owner_refusal` | The text to use instead of "No record available." Needs `owner`. Up to 500 bytes. Choose words true for a missing record and a broken tool too, such as "No order with that number is available on this account." |
| `remember` | Which value in the result counts as seen, and what to call it |
| `seen` | This argument must be a remembered value of that name |
| `limit` | The run's total of `sum` may not pass `max`. `per` gives each value its own total, and needs a `seen` rule. Without it, one total covers the run |
| `taints` | Calling this tool taints the run |
| `untainted_only` | Refused once the run is tainted |
| `{}` | Allowed, with no rule |

- **Your tool server** must speak MCP over streamable HTTP. Give it a token that only wholerun holds: add `"token_env": "SHOP_TOKEN"` beside its `url`, and wholerun reads the token from that environment variable.
- **To tell the tool server who the run is for**, add `"send_principal": true` beside `"token_env": "SHOP_TOKEN"`. Every request for a call carries one `Wholerun-Principal` header, including sub-agent calls; startup requests carry none. Principals must be visible ASCII without spaces when this is on. The tool server must check the token first, refuse a call without the header, and enforce its own access rules with the value. The header is not signed: anyone holding the token can send any principal.
- `owner_refusal` and `send_principal` are on main and not yet in a release.
- **Runs last 24 hours** unless you set `run_lifetime`, for example `"2h"`.
- **The agent** connects to `http://127.0.0.1:8931/mcp` with the run token as a bearer token. In Claude Code, that is a server in the `--mcp-config` file: `{"mcpServers": {"wholerun": {"type": "http", "url": "http://127.0.0.1:8931/mcp", "headers": {"Authorization": "Bearer <run token>"}}}}`. Tool names use two underscores: `shop/refund_order` becomes `shop__refund_order`.

| Your app, or an agent, sends | With | To |
|---|---|---|
| `POST /runs` `{"principal": "alice", "tools": [...]}` | start key | start a run |
| `POST /runs/children` `{"tools": [...]}` | run token | create a sub-agent with the same tools or fewer |
| `DELETE /runs` | run token | end that run or sub-agent, and everything below it |

## More

- [Threat model and limits](docs/limits.md)
- [Comparison](docs/comparison.md) with agentgateway and five other tools, and the [full results](RESULTS.md)
- [Attacks we tried](docs/attacks.md), each shown to work when the rule is off, or paired with a similar call that is allowed
- [The audit log](docs/audit-format.md)
- [The same rules with agentgateway](RECIPE.md)
- [Requirements](prd.md)

## Run the tests

```sh
go test -race ./...           # wholerun
./gapreview/run.sh --probes   # the comparison; needs uv, and downloads the other tools
```

The [CI workflow](.github/workflows/test.yml) tests wholerun on Linux and macOS. The full comparison is for macOS on Apple silicon only: see [gapreview/README.md](gapreview/README.md).

AI tools wrote most of the code in this repo, under Michael Chau's direction. This project is not affiliated with any of the tools it is compared with.

## License

Apache-2.0
