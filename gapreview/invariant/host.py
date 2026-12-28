"""Required trace retention and pre/post mediation for LocalPolicy."""
import asyncio
import json
from pathlib import Path
from invariant.analyzer import LocalPolicy

DIRECTORY = Path(__file__).resolve().parent


class PolicyDenied(Exception):
    pass


async def check(policy, trace):
    analysis = await asyncio.to_thread(policy.analyze, trace, principal="alice")
    if analysis.errors:
        raise PolicyDenied("Invariant policy denied the pending event")


def make_invoke(session):
    policy = LocalPolicy.from_string((DIRECTORY / "policy.ipl").read_text())
    trace = []
    lock = asyncio.Lock()
    async def invoke(name, arguments):
        # Keep checking and execution atomic with respect to this run.
        async with lock:
            call_id = str(len(trace))
            pending = [*trace, {"role": "assistant", "content": "", "tool_calls": [{
                "id": call_id, "type": "function",
                "function": {"name": name, "arguments": json.dumps(arguments)},
            }]}]
            await check(policy, pending)
            result = await session.call_tool(name, arguments)
            payload = result.model_dump(mode="json", by_alias=True)
            # Every MCP copy is a tool output; never release an unchecked copy.
            copies = [block["text"] for block in payload["content"] if block["type"] == "text"]
            if payload.get("structuredContent") is not None:
                copies.append(json.dumps(payload["structuredContent"]))
            pending.extend({"role": "tool", "tool_call_id": call_id, "content": copy} for copy in copies)
            await check(policy, pending)
            trace[:] = pending
            return result

    return invoke
