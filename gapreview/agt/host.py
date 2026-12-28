"""Required host mediation for the stateless SDK."""
from pathlib import Path

from agent_control_specification import AgentControl


def make_invoke(session):
    control = AgentControl.from_path(str(Path(__file__).with_name("manifest.yaml")))

    async def invoke(name, arguments, refund_totals=None):
        async def execute(args):
            result = await session.call_tool(name, args)
            return result.model_dump(mode="json", by_alias=True)

        # The authenticated identity is host-owned, outside tool arguments.
        snapshot = {"actor": {"id": "alice"}}
        if refund_totals is not None:
            snapshot["refund_totals"] = dict(refund_totals)
        result = await control.run_tool(name, arguments, execute, snapshot=snapshot)
        return result.value

    return invoke
