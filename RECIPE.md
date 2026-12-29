# Recipe: run-wide rules with agentgateway

Tested with agentgateway v1.8.1 and Envoy `ratelimit` f69b44c. This is how to get the same five rules without wholerun.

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

## The files

The tests use these:

- [history.yaml](gapreview/agentgateway/history.yaml): the gateway (84 lines)
- [delegation-ratelimit.yaml](gapreview/agentgateway/delegation-ratelimit.yaml): the limit service (10 lines)

```text
agent -- signed token --> agentgateway --> your MCP server
                               |
                        Envoy ratelimit --> Redis-compatible store
```

## 1. Sign a token for each agent

Your app does this when a run starts. An agent must never be able to sign one.

```json
{
  "iss": "app",
  "aud": "shop",
  "sub": "alice",
  "run": "a-new-unique-id",
  "agent": "refund-helper",
  "tools": ["refund_order"],
  "exp": 1798761600
}
```

- `sub` is the customer the run acts for.
- `run` is the same for the parent and all its sub-agents, and is never reused. A new run ID gets fresh limits, so **the agent can't reset them, but your app can**.
- `tools` is the list this agent may use. Check in your app that it is no wider than the parent's.
- Keep `exp` short.

## 2. Fill in the gateway file

`history.yaml` has placeholders:

| Placeholder | Value |
|---|---|
| `JWKS` | The public key that matches your signing key |
| `HASH_SECRET` | A long random value, for example from `openssl rand -hex 32`. Keep it private and the same across restarts |
| `SHOP_URL` | Your MCP server |
| `RATELIMIT_PORT` | Port of the limit service |
| `PORT`, `ADMIN_PORT`, `READINESS_PORT`, `STATS_PORT` | Free local ports |

Then change the tool and field names (`lookup_order`, `refund_order`, `read_page`, `send_email`, `customer_id`, `amount_cents`) to yours.

## 3. Start the limit service

Give it `delegation-ratelimit.yaml` as its configuration and point it at a durable Redis. [adapter.py](gapreview/agentgateway/adapter.py) shows the environment variables the tests use.

## How each rule works

| Rule | Method |
|---|---|
| **Own records only** | A response rule compares `customer_id` with the token's `sub`, in both the text and structured copies. A missing owner counts as a mismatch. |
| **$100 per order** | A refund costs its amount in cents, counted by customer, run, and order. |
| **Fewer tools for sub-agents** | A tool must be in the token's `tools` list. |
| **Shared taint** | Reading a page adds 1,000,000 to a counter for the run. Sending email adds 1 and is refused above 1,000,000. |
| **Seen first** | A lookup result comes back with a hash of the customer, run, and order added to its ID. A refund must carry that ID. The gateway removes the hash before calling your server. |

## Input validation

The gateway file checks its inputs before using them: tokens need a customer, a run ID, and a tool list, and refund amounts must be positive whole numbers of cents. Do the same for any tool you add. Each new tool that spends, sends, or reads untrusted content also needs its own rule.

## Smaller things to know

- Limits use Envoy's yearly window, not the run's exact lifetime. A run that is open when the window ends gets a fresh count.
- Taint starts when the read is requested, even if the read then fails, and lasts for the life of the run ID.
- An email sent at the same moment as the first page read may go out. Once the read has returned, emails are refused.
- Agents must be unable to reach your MCP server except through the gateway.
