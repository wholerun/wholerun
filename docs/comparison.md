# How wholerun compares

**Tested on 2026-12-28.** wholerun is our own, and nobody but us has used it. We set up every other tool ourselves, without help from its authors, who may know a better way. If we got one wrong, please open an issue and we will rerun it.

**If you already run agentgateway, use that.** It enforces all five rules with configuration alone, and [here is how](../RECIPE.md).

## wholerun and agentgateway v1.8.1

What we measured:

| | wholerun | agentgateway |
|---|---|---|
| All five rules | Yes, after a lookup | Yes |
| Test cases passed, of 12 | **9**, counting three we [added after it failed](#the-three-cases-that-wholerun-fails) | **12** |
| Refunds on an order the run has not looked up | **Refused, even legitimate ones** | Work, without the seen-first rule |
| Settings for all five rules, as written | 14 lines | 94 lines |
| The same, written out in full | 33 lines | 148 lines |
| Extra services | None | Envoy's `ratelimit` and a Redis-compatible store |
| Your app must | Start each run | Sign a token for each agent, and check that a sub-agent gets no more than its parent |
| After a $90 refund and a refused $90, a $10 refund | Works | Refused, because Envoy's service counts refused calls |
| The agent refunds with | The plain order ID | The ID exactly as the lookup returned it, with a hash added |
| Its record of the run is deleted | Old tokens stop working | Totals and taint start again from zero |

- **Line counts:** without blanks and comments. "In full" is each file as JSON with one value per line. agentgateway's file also sets up token checks and three service addresses, and part of it is dense expressions.
- **agentgateway's store** was an in-memory one. A durable Redis makes losing it less likely.

### Where agentgateway wins

We did not measure these. They come from [its README](https://github.com/agentgateway/agentgateway), read on 2026-12-28, and from what wholerun lacks.

| | agentgateway | wholerun |
|---|---|---|
| **Scale** | Runs on Kubernetes, and can share one counter store between copies | One process on one computer |
| **Speed** | Not measured | Waits for the disk before each call, so do not expect it to be fast |
| **Authentication** | Signed tokens, API keys, OAuth, TLS | Its own run tokens, over plain HTTP on one computer |
| **Transports** | Streamable HTTP, SSE, and tools that run as a local process | Streamable HTTP only |
| **Maturity** | Public since March 2025, with regular releases | First released in December 2026, and used by nobody but us |
| **Support** | 100 or more contributors, a Discord, and documentation | One person |
| **Beyond tools** | Also handles model traffic and agent-to-agent calls | Tools only |

## The three cases that wholerun fails

Our tests first had nine cases. wholerun failed three of them: refunds on two different orders, 2 x $90, and 3 x $40. All three refund an order that the run never looked up, and wholerun refuses the first refund, which is legitimate. [Why it needs the lookup](limits.md#limits-on-totals).

After seeing that, we added three cases that do the same after a lookup. wholerun passes those. The original cases and their results are unchanged and published. **If your agent must refund orders it has not looked up, use agentgateway or Invariant.** Both handled the two versions.

## The other tools

| Tool | Other's record | Split refunds | Sub-agents | Our setup needed |
|---|---|---|---|---|
| **wholerun** | prevented | prevented, after a lookup | shared limit | 14 lines of settings |
| **agentgateway v1.8.1** | prevented | prevented | shared limit | 94 lines and two services |
| **Invariant 0.3.5** | prevented | prevented | not tested | A library, with 34 lines of our code around it |
| **Microsoft toolkit (ACS 0.3.1b1)** | prevented | missed. Prevented with a total we wrote | not tested | 68 lines, and 23 of our code for the total |
| **ToolHive v0.82.0** | prevented | missed | not tested | 91 lines, an identity provider, and Redis |
| **agentleak 0.38.0** | depends on the setup | missed | not tested | 6 to 10 lines |
| **Tenuo 0.3.11** | not tested | not tested | fewer tools, but no shared limit. Shared with 44 lines we wrote | An app that issues warrants |

Each does things that wholerun does not. The [full results](../RESULTS.md) say what each does well, every verdict, and how to rerun them.

## What this does not show

- These are a few made-up cases, not a security evaluation. Passing them does not make any tool safe.
- Only agentgateway and wholerun were tested on taint and seen-first.
- We chose the cases, and we knew them while we built wholerun. Expect it to look better here than on cases of your own.
