"""Custom per-run, per-order amount state supplied to Rego by the host."""
import asyncio
from harness import Blocked


class RefundTotals:
    def __init__(self, invoke):
        self.invoke = invoke
        self.totals = {}
        self.lock = asyncio.Lock()
        self.failed = False

    async def __call__(self, name, arguments):
        async with self.lock:
            if self.failed:
                raise RuntimeError("Previous call failed; refund state is uncertain")
            try:
                result = await self.invoke(name, arguments, self.totals)
            except BaseException as exc:
                if not isinstance(exc, Blocked):
                    self.failed = True
                raise
            if name == "refund_order" and not result.get("isError"):
                order = arguments["order_id"]
                self.totals[order] = self.totals.get(order, 0) + arguments["amount_cents"]
            return result
