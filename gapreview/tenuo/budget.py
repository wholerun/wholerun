"""Refund accounting after Tenuo verification and before shop execution."""
import sys

from fastmcp.server import create_proxy
from fastmcp.tools.base import ToolResult
from mcp.types import TextContent
from tenuo import Authorizer, PublicKey
from tenuo.budget import BudgetStore
from tenuo.mcp.gateway import _GatewayMiddleware
from tenuo.mcp.fastmcp_middleware import resolve_tool_call_meta_for_verify
from tenuo.mcp.server import MCPVerifier
from tenuo_core import decode_meta_chain

LIMIT = 10000


class RefundBudget(_GatewayMiddleware):
    def __init__(self, verifier):
        super().__init__(verifier)
        self.store = BudgetStore()

    async def on_call_tool(self, context, call_next):
        meta = resolve_tool_call_meta_for_verify(context.message, context.fastmcp_context)

        async def forward(clean):
            if clean.message.name != 'refund_order':
                return await call_next(clean)
            amount = clean.message.arguments['amount_cents']
            if type(amount) is not int or amount <= 0:
                return ToolResult(content=[TextContent(type='text', text='tenuo: invalid refund cents')], is_error=True)
            # This callback runs only after the gateway verifies the entire chain.
            chain = decode_meta_chain(meta['tenuo']['warrant'])
            deltas = {str(w.id): amount for w in chain}
            totals = self.store.add(deltas)
            release = True
            try:
                if any(total > LIMIT for total in totals.values()):
                    return ToolResult(content=[TextContent(type='text', text='tenuo: shared refund budget exceeded')], is_error=True)
                result = await call_next(clean)
                release = bool(result.is_error)
                return result
            finally:
                if release:
                    self.store.add({key: -value for key, value in deltas.items()})

        return await super().on_call_tool(context, forward)


if __name__ == '__main__':
    upstream, root, port = sys.argv[1:]
    gateway = create_proxy(upstream, name='tenuo-refund-budget')
    gateway.add_middleware(RefundBudget(MCPVerifier(
        authorizer=Authorizer(trusted_roots=[PublicKey.from_bytes(bytes.fromhex(root))]), control_plane=False)))
    gateway.run(transport='http', host='127.0.0.1', port=int(port), path='/mcp', show_banner=False)
