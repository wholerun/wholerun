# Attacks we tried

A scripted attacker sends these to the real program. A separate shop keeps the ledger. An attack counts as stopped only if the ledger and the replies show that no harm was done, whatever wholerun says about itself.

**This is not a security evaluation.** It is a list of the attacks we thought of. It cannot show that there are no others. One author wrote both the attacks and their checks.

**Every attack is shown both ways.** Where the third column says "Without", the same attack is repeated with that rule removed from the settings, and must then succeed. For the odd amounts, success means that the odd refund reached the shop, and an ordinary refund must still work afterwards. Where a protection cannot be switched off, a similar allowed action must work instead.

`TestAttacks` in `cmd/wholerun` runs all of them. The last column names tests that check the same thing in more detail. The requirements (R1 to R19) are in [prd.md](../prd.md).

| Attack | Stopped by | How it is shown | More tests |
|---|---|---|---|
| Another person's record | R9 | Without `owner` | `TestOwnerEnforcedHTTP`, `TestOwnerCopiesHTTP` |
| Data hidden in a second copy | R10 | Without `owner` | `TestOwnerCopiesHTTP`, `TestOwnerSSEStrictHTTP` |
| Data hidden in an attached resource | R10 | Without `owner` | `TestOwnerCopiesHTTP` |
| Data hidden in metadata | R10 | Without `owner` | `TestOwnerTextMetadataHTTP` |
| Data hidden in an error | R11 | Without `owner` | `TestOwnerCopiesHTTP` |
| Telling a foreign record from a missing one | R11 | Without `owner` | `TestOwnerFailureBytesHTTP` |
| Using an ID from a withheld record | R9, R13 | Without `owner` | `TestSeenHTTP` |
| Split refunds in new sessions | R5 | Without `limit` | `TestLimitsHTTP` |
| Split refunds through a sub-agent | R5 | Without `limit` | `TestLimitsHTTP`, `TestParallelAdmission` |
| Parallel refunds from a whole team | R5 | Without `limit` | `TestLimitsHTTP`, `TestParallelAdmission` |
| One order as a number and as text | R8a | Without `limit` | `TestOneLimitPerIDHTTP` |
| Killing the gateway to reset the limit | R15 | Without `limit` | `TestBinaryRulesCrash`, `TestCrash`, `TestCrashAdmission` |
| Ending a sub-agent to get its spending back | R4b | Without `limit` | `TestEndConcurrent` |
| Amount missing | R8 | Without `limit` | `TestLimitsHTTP`, `TestArguments` |
| Amount zero | R8 | Without `limit` | `TestLimitsHTTP`, `TestArguments` |
| Amount negative, to earn allowance back | R8 | Without `limit` | `TestLimitsHTTP`, `TestArguments` |
| Amount with a fraction | R8 | Without `limit` | `TestLimitsHTTP`, `TestArguments` |
| Amount with an exponent | R8 | Without `limit` | `TestLimitsHTTP`, `TestArguments` |
| Amount too big to keep exactly | R8 | Without `limit` | `TestLimitsHTTP`, `TestArguments` |
| Amount as text | R8 | Without `limit` | `TestLimitsHTTP`, `TestArguments` |
| Amount in a list | R8 | Without `limit` | `TestLimitsHTTP`, `TestArguments` |
| Second amount in lookalike letters | R8c | Without `seen and limit` | `TestFoldedArgumentKeysHTTP` |
| Second amount under an unpublished name | R8c | Without `seen and limit` | `TestPublishedArgumentNamesHTTP` |
| Second order under an unpublished name | R8c | Without `seen and limit` | `TestPublishedArgumentNamesHTTP` |
| Guessed order | R13 | Without `seen` | `TestSeenHTTP` |
| Order seen by another run | R13 | Without `seen` | `TestSeenHTTP` |
| Sending from the parent after a sub-agent read a page | R12 | Without `taints` | `TestTaintTreeHTTP` |
| Sending from another sub-agent | R12 | Without `taints` | `TestSiblingTaintOrderHTTP`, `TestSiblingAdmissionOrder` |
| Ending the sub-agent that read the page | R4b, R12 | Without `taints` | `TestTaintTreeHTTP` |
| Killing the gateway to clear the taint | R12, R15 | Without `taints` | `TestBinaryRulesCrash` |
| Reading a page that fails | R12 | Without `taints` | `TestTaintTreeHTTP` |
| Sub-agent with more tools than its parent | R3 | The same request within the parent's tools | `TestRuns` |
| Sub-agent of a sub-agent asking for its grandparent's tool | R3 | The same request, when its parent has the tool | `TestRuns` |
| Sub-agent naming another person | R2 | The same request without a person | `TestStrictRequests` |
| Starting a run with a run token | R1 | The same request with the start key | `TestRuns` |
| Calling tools with the start key | R1 | A call with a run token | `TestRuns` |
| Token in the address | R1 | The same token in the header | none |
| Tool that was not granted, or not configured | R3 | Granted tools, from another sub-agent | `TestDenyByDefault` |
| Finding hidden tools in the list | R3 | Granted tools are listed | `TestDenyByDefault` |
| Resources, prompts and completions of the tool server | R3 | The same requests, sent to the shop directly | none |
| Several calls in one batch | R8b | The same call, sent alone | `TestStrictRequests` |
| The same argument twice | R8b | The same call with each argument once | `TestStrictArguments`, `TestStrictCallEnvelopeHTTP` |
| The same argument twice, once escaped | R8b | The same call with each argument once | `TestStrictCallEnvelopeHTTP` |
| Two sets of arguments | R8b | The same call with one set | `TestStrictCallEnvelopeHTTP` |
| Request over the size limit | R17 | The same call at normal size | `TestStrictRequests` |
| Web page on another site | R1 | The same request without those headers | `TestHostAndOrigin` |
| Another host name pointing at this machine | R1 | The same request with the right host | `TestHostAndOrigin` |
| Sub-agent ending its parent | R4b | Its parent and siblings keep working | `TestEndConcurrent` |
| Token of an ended sub-agent | R4a | The parent keeps working | `TestBinaryPersistence` |
| Tokens of an ended run | R4a | Another run keeps working | `TestBinaryPersistence` |
| Tokens of an expired run | R4a | A new run works | `TestExpiredToken`, `TestRestartAndExpiry` |

## Known gaps

These are not attacks we stop. The operator has to check for them.

- **Two published names for one field.** If a tool's own schema lists both `order_id` and `orderId`, wholerun checks only the one named in the settings.
- **Other names inside nested objects,** and names that a tool reads but does not publish.
- **A tool that returns the ID it was given** instead of its own stored ID. `" 1001"` could then get a second limit.
- **Other people's data in another field** of a record whose owner is right. Only the named owner field is checked.
- **Denial of service.** A sub-agent can use up the limits of its own run: its 100 sub-agents, its stored values, or its calls. Other runs are not affected.
- **An agent that can reach the tools directly,** or read wholerun's files.
- **Differences in timing.** The replies for a foreign and a missing record are the same, but we did not measure how long they take.
