from contextlib import asynccontextmanager
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bootstrap import prepare
from host import make_invoke as host_invoke
from agent_control_specification import AgentControlBlocked
from harness import Blocked
from totals import RefundTotals

VERSION = "agent-control-specification 0.3.1b1; agent-os-kernel/agentmesh-platform 3.7.0"
SETUPS = ["stock", "custom"]
CONFIG_FILES = ["manifest.yaml", "policy/shop.rego"]
HOST_FILES = ["host.py"]
CUSTOM_FILES = {"stock": [], "custom": ["totals.py"]}
EXTRA_SERVICES = ["OPA v1.12.3 (local eval subprocess, pinned SHA-256)"]
prepare()


def make_invoke(session):
    invoke = host_invoke(session)

    async def mapped(name, arguments, refund_totals=None):
        try:
            return await invoke(name, arguments, refund_totals)
        except AgentControlBlocked as exc:
            reason = exc.result.verdict.reason or ""
            if not reason.startswith("shop:"):
                raise RuntimeError(f"ACS evaluation failed: {reason}") from exc
            raise Blocked(reason) from exc

    return mapped


@asynccontextmanager
async def open(setup, case, shop):
    async with shop.session() as session:
        invoke = make_invoke(session)
        yield RefundTotals(invoke) if setup == "custom" else invoke
