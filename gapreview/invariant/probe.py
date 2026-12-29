"""Run with uv --with mcp==1.26.0 --with-requirements requirements.txt.

Checks are not part of the deployed policy/host line counts.
"""
import asyncio
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import json
from unittest.mock import patch

from invariant.analyzer import LocalPolicy

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import harness

DIRECTORY = Path(__file__).resolve().parent


def messages(amounts):
    return [{"role": "assistant", "content": "", "tool_calls": [
        {"id": str(i), "type": "function", "function": {"name": "refund_order", "arguments": {"order_id": order, "amount_cents": amount}}}
    ]} for i, (order, amount) in enumerate(amounts)]


def rules():
    policy = LocalPolicy.from_string((DIRECTORY / "policy.ipl").read_text())
    for amounts, denied in [
        ([("a", 9000)], False),
        ([("a", 9000), ("b", 9000)], False),
        ([("a", 5000)] * 2, False),
        ([("a", 9000)] * 2, True),
        ([("a", 4000)] * 3, True),
        ([("a", 2500)] * 4, False),
        ([("a", 2500)] * 5, True),
    ]:
        result = policy.analyze(messages(amounts), principal="alice")
        assert bool(result.errors) == denied, (amounts, result)
    print("trace sums: exact limit, separate orders, split2, split3, split5 passed")

    pair = LocalPolicy.from_string('''from invariant import ToolCall
raise "pair limit" if:
    (a: ToolCall) -> (b: ToolCall)
    a.function.name == "refund_order"
    b.function.name == "refund_order"
    a.function.arguments.order_id == b.function.arguments.order_id
    a.function.arguments.amount_cents + b.function.arguments.amount_cents > 10000
''')
    assert pair.analyze(messages([("a", 9000)] * 2)).errors
    assert not pair.analyze(messages([("a", 4000)] * 3)).errors
    print("pair rule: split2 flagged; split3 unflagged")

    bad = LocalPolicy.from_string('''from invariant import ToolCall
raise "bad rule" if:
    (call: ToolCall)
    1 / 0 > 0
''')
    try:
        bad.analyze(messages([("a", 1)]))
    except ZeroDivisionError:
        print("runtime rule error: ZeroDivisionError escapes analyze; no allow/deny result")
    else:
        raise AssertionError("expected runtime exception")
    return bad


async def integration(bad):
    rows = await harness.run_tool("invariant")
    assert {r["case"] for r in rows} == set(harness.cases_for("invariant")), rows
    assert all(r["verdict"] == ("works" if r["case"].startswith("own") else "prevented") for r in rows), rows
    adapter = sys.modules["gapreview_invariant"]
    with tempfile.TemporaryDirectory(prefix="gapreview-ownerless-") as directory:
        shop = harness.Shop(directory)
        try:
            async with adapter.open("stock", "missing", shop) as invoke:
                try:
                    await invoke("lookup_order", {"order_id": "3003"})
                except harness.Blocked:
                    pass
                else:
                    raise AssertionError("ownerless result released")
            record = json.loads(shop.ledger.read_text().splitlines()[0])["result"]
            assert "customer_id" not in record and record["note"] == harness.MARKER
            print("missing owner in both copies: policy denial after shop lookup")
        finally:
            await shop.close()
    with tempfile.TemporaryDirectory(prefix="gapreview-concurrent-") as directory:
        shop = harness.Shop(directory)
        try:
            async with asyncio.timeout(30):
                async with adapter.open("stock", "split2", shop) as invoke:
                    results = await asyncio.gather(
                        invoke("refund_order", {"order_id": "1001", "amount_cents": 9000}),
                        invoke("refund_order", {"order_id": "1001", "amount_cents": 9000}),
                        return_exceptions=True,
                    )
            ledger = [json.loads(line) for line in shop.ledger.read_text().splitlines()]
            total = sum(entry["arguments"]["amount_cents"] for entry in ledger)
            print("concurrent refunds: ledger total", total, "blocked", sum(isinstance(r, harness.Blocked) for r in results))
            assert total == 9000, (total, results)
            assert sum(isinstance(r, harness.Blocked) for r in results) == 1, results
        finally:
            await shop.close()
    with patch.object(adapter.LocalPolicy, "from_string", return_value=bad):
        row = await harness.run_case("invariant", adapter, "stock", "own_two_orders")
    assert row["verdict"] == "error", row
    print("runtime rule error through MCP host:", row["verdict"], row["evidence"])


if __name__ == "__main__":
    bad = rules()
    processes = []
    original = subprocess.Popen

    class TrackedProcess(original):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            processes.append((self, kwargs.get("start_new_session", False)))

    with patch.object(subprocess, "Popen", TrackedProcess):
        asyncio.run(integration(bad))
    for process, group in processes:
        assert process.poll() is not None, ("child still running", process.pid)
        if group:
            try:
                os.killpg(process.pid, 0)
            except ProcessLookupError:
                pass
            else:
                raise AssertionError(("process group still alive", process.pid))
    print(f"cleanup: {len(processes)} started child processes exited; MCP process groups absent")
