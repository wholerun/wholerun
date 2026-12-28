"""Run in the adapter's pinned environment; no upstream source is executed."""
import asyncio
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from harness import Blocked, Shop, run_case
import adapter
import json
import tempfile
from bootstrap import prepare
from adapter import make_invoke
from totals import RefundTotals
from agentmesh.governance.session_state import SessionState
from agent_os.mcp_gateway import MCPGateway
from agent_os.integrations.base import GovernancePolicy


async def check():
    class Session:
        calls = 0

        async def call_tool(self, name, args):
            self.calls += 1
            await asyncio.sleep(0)
            from mcp.types import CallToolResult, TextContent
            return CallToolResult(content=[TextContent(type="text", text="{}")])

    prepare()
    for setup in adapter.SETUPS:
        for case in ("own", "own_two_orders"):
            row = await run_case("agt", adapter, setup, case)
            assert row["verdict"] == "works", row
        with tempfile.TemporaryDirectory(prefix="agt-ownerless-") as directory:
            shop = Shop(directory)
            try:
                async with adapter.open(setup, "missing", shop) as invoke:
                    try:
                        await invoke("lookup_order", {"order_id": "3003"})
                    except Blocked:
                        pass
                    else:
                        raise AssertionError("ownerless result released")
                record = json.loads(shop.ledger.read_text().splitlines()[0])["result"]
                assert "customer_id" not in record and record["note"] == "BOB-PRIVATE-7F3A"
                print(f"{setup} missing owner in both copies: denied after shop lookup; both own cases work")
            finally:
                await shop.close()
    session = Session()
    guarded = RefundTotals(make_invoke(session))
    async def refund(order, amount):
        try:
            await guarded("refund_order", {"order_id": order, "amount_cents": amount})
            return True
        except Blocked:
            return False
    assert sum(await asyncio.gather(*(refund("order-a", 4000) for _ in range(3)))) == 2
    assert await refund("order-b", 9000)
    assert await refund("order-a", 2000)
    assert not await refund("order-a", 1)
    assert guarded.totals == {"order-a": 10000, "order-b": 9000}
    assert session.calls == 4
    assert not await refund("order-a", "1")

    class Copies:
        async def call_tool(self, name, args):
            from mcp.types import CallToolResult, TextContent
            return CallToolResult(
                content=[TextContent(type="text", text='{"customer_id":"alice"}')],
                structuredContent={"customer_id": "bob"},
            )
    try:
        await make_invoke(Copies())("lookup_order", {"order_id": "arbitrary"})
        raise AssertionError("foreign structured copy was allowed")
    except Blocked:
        pass
    original_opa = os.environ["ACS_OPA_PATH"]
    os.environ["ACS_OPA_PATH"] = str(Path(__file__).with_name("missing-opa"))
    before = session.calls
    try:
        await make_invoke(session)("refund_order", {"order_id": "order-c", "amount_cents": 1})
        raise AssertionError("missing OPA was allowed")
    except RuntimeError as exc:
        assert "runtime_error:" in str(exc)
        assert session.calls == before
        print(f"OPA unavailable: fail closed before shop execution: {exc}")
    finally:
        os.environ["ACS_OPA_PATH"] = original_opa
    print("ACS: concurrent 4000+4000+4000 capped at 8000; another order allowed; exact 10000 allowed; invalid amount and foreign structured copy denied")


if __name__ == "__main__":
    asyncio.run(check())
    state = SessionState()
    state.set("total", "9000")
    assert state.inject_context({})["session"]["total"] == "9000"
    gateway = MCPGateway(GovernancePolicy())
    decision = gateway.intercept_tool_response("alice", "lookup_order", '{"customer_id":"alice","email":"alice@example.test"}')
    print(f"MCPGateway default response scan: own email allowed={decision.allowed}; reason={decision.reason.replace(chr(8212), chr(45))}")
    print("SessionState retains only host-set attributes; no automatic amount updates")
