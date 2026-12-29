"""E2E warrant attenuation and shared budget checks, using real gateways."""
import asyncio
from contextlib import asynccontextmanager
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from harness import Shop
import adapter
from tenuo import Exact
from tenuo.exceptions import MonotonicityError


def entries(shop):
    return [json.loads(line) for line in shop.ledger.read_text().splitlines()] if shop.ledger.exists() else []


@asynccontextmanager
async def run(setup):
    with tempfile.TemporaryDirectory(prefix='tenuo-probe-') as directory:
        shop = Shop(directory)
        warrants = adapter.Warrants()
        try:
            async with adapter.open(setup, 'delegation', shop, warrants=warrants) as targets:
                yield targets, warrants, shop
        finally:
            await shop.close()
            assert shop.process.returncode is not None


def widening_refused(warrants):
    try:
        (warrants.chains['a'][-1].grant_builder()
         .capability('lookup_order', order_id=Exact('1001'))
         .holder(warrants.keys['b'].public_key).ttl(600).grant(warrants.keys['a']))
    except MonotonicityError:
        return
    raise AssertionError('child warrant widened')


async def budget_selfcheck():
    from budget import RefundBudget
    from tenuo import Authorizer
    from tenuo.mcp.gateway import _GatewayMiddleware
    from tenuo.mcp.server import MCPVerifier

    warrants = adapter.Warrants()
    meter = RefundBudget(MCPVerifier(authorizer=Authorizer(trusted_roots=[warrants.issuer.public_key])))
    args = {'order_id': '1001', 'amount_cents': 4000}
    context = SimpleNamespace(message=SimpleNamespace(name='refund_order', arguments=args,
                              meta=warrants.meta('a', 'refund_order', args)), fastmcp_context=None)
    keys = [str(w.id) for w in warrants.chains['a']]

    async def verified(self, context, forward):
        return await forward(context)

    async def failed(context):
        return SimpleNamespace(is_error=True)

    async def crashed(context):
        raise RuntimeError('upstream failed')

    async def success(context):
        return SimpleNamespace(is_error=False)

    with patch.object(_GatewayMiddleware, 'on_call_tool', verified):
        assert (await meter.on_call_tool(context, failed)).is_error
        assert meter.store.used(*keys) == dict.fromkeys(keys, 0)
        try:
            await meter.on_call_tool(context, crashed)
        except RuntimeError:
            pass
        else:
            raise AssertionError('upstream exception swallowed')
        assert meter.store.used(*keys) == dict.fromkeys(keys, 0)
        assert not (await meter.on_call_tool(context, success)).is_error
        assert meter.store.used(*keys) == dict.fromkeys(keys, 4000)
        meter.store.add({keys[-1]: 5000})
        assert (await meter.on_call_tool(context, success)).is_error
        assert meter.store.used(*keys) == {keys[0]: 4000, keys[-1]: 9000}
    print('budget self-check: all chain levels charged; child limit enforced; failed/error calls released', flush=True)


async def main():
    await budget_selfcheck()
    async with run('stock') as (targets, warrants, shop):
        widening_refused(warrants)
        for agent in ('a', 'b'):
            result = await targets[agent].endpoint('lookup_order', {'order_id': '1001'})
            assert result.isError and adapter.blocked(result.model_dump()), result
        assert not entries(shop)
        for agent in ('a', 'b', 'parent'):
            assert not (await targets[agent].endpoint('refund_order', {'order_id': '1001', 'amount_cents': 4000})).isError
        assert sum(r['arguments']['amount_cents'] for r in entries(shop)) == 12000
        print('stock: widening refused; child lookups denied; shop total 12000', flush=True)
    async with run('custom') as (targets, warrants, shop):
        widening_refused(warrants)
        args = {'order_id': '1001', 'amount_cents': 3000}
        replay = warrants.meta('a', 'refund_order', args)
        results = await asyncio.gather(*(targets[agent].endpoint('refund_order', args, meta=replay if agent == 'a' else None)
                                         for agent in ('a', 'b') * 6))
        assert sum(not r.isError for r in results) == 3, results
        assert sum(r['arguments']['amount_cents'] for r in entries(shop)) == 9000
        assert (await targets['a'].endpoint('refund_order', args, meta=replay)).isError
        # Open a fresh wire session with the same warrant, bypassing adapter clients.
        url = f'http://127.0.0.1:{shop.gateway_port}/mcp'
        async with adapter.client(url, warrants, 'a') as fresh:
            assert (await fresh('refund_order', args)).isError
        assert sum(r['arguments']['amount_cents'] for r in entries(shop)) == 9000
        assert not (await targets['parent'].endpoint('refund_order', {**args, 'amount_cents': 1000})).isError
        assert sum(r['arguments']['amount_cents'] for r in entries(shop)) == 10000
        print('custom: 12 parallel x 3000 accepted 3, total 9000; replay/new session denied; final 1000 accepted', flush=True)
    assert adapter.STARTED and all(p.returncode is not None for p in adapter.STARTED)
    print('cleanup: no gateway or shop children running', flush=True)


if __name__ == '__main__':
    asyncio.run(asyncio.wait_for(main(), 300))
