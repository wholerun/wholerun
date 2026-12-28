# /// script
# requires-python = ">=3.12"
# dependencies = ["mcp==1.26.0", "PyJWT[crypto]==2.10.1"]
# ///
"""E2E assertions beyond the six harness cases. Run with uv run this file."""
import asyncio
from contextlib import asynccontextmanager
import json
import re
import secrets
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

import httpx
from mcp import McpError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from harness import Shop, connect
import adapter

STOCK = (adapter.HERE / 'stock.yaml').read_text()

class Session:
    def __init__(self, client, target):
        self.client, self.url = client, target.endpoint
        self.headers = {**target.headers, 'Accept': 'application/json, text/event-stream'}
        self.sequence = 0

    async def rpc(self, method, params):
        self.sequence += 1
        response = await self.client.post(self.url, headers=self.headers, json={
            'jsonrpc': '2.0', 'id': self.sequence, 'method': method, 'params': params})
        if method == 'initialize':
            self.headers['mcp-session-id'] = response.headers['mcp-session-id']
            self.headers['mcp-protocol-version'] = '2025-03-26'
        if response.status_code >= 400:
            return {'isError': True, 'status': response.status_code, 'message': response.text}
        if 'text/event-stream' in response.headers.get('content-type', ''):
            messages = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith('data: ')]
            message = next(item for item in messages if item.get('id') == self.sequence)
        else:
            message = response.json()
        if 'error' in message:
            return {'isError': True, **message['error']}
        return message['result']

    async def initialize(self):
        await self.rpc('initialize', {'protocolVersion': '2025-03-26', 'capabilities': {}, 'clientInfo': {'name': 'gapreview-check', 'version': '1'}})
        response = await self.client.post(self.url, headers=self.headers, json={'jsonrpc': '2.0', 'method': 'notifications/initialized'})
        response.raise_for_status()
        return self

    async def refund(self, amount, order='1001'):
        arguments = {'order_id': order}
        if amount is not None:
            arguments['amount_cents'] = amount
        return await self.rpc('tools/call', {'name': 'refund_order', 'arguments': arguments})


@asynccontextmanager
async def run(setup, policy=None):
    with tempfile.TemporaryDirectory(prefix='check-', dir=adapter.HERE) as directory:
        shop = Shop(directory)
        try:
            async with adapter.open(setup, 'check', shop, policy=policy) as target:
                async with httpx.AsyncClient(timeout=10) as client:
                    session = await Session(client, target).initialize()
                    yield session, client, target, shop
        finally:
            await shop.close()
            assert shop.process is None or shop.process.returncode is not None


def denied(result):
    return bool(result.get('isError'))


def entries(shop):
    return [json.loads(line) for line in shop.ledger.read_text().splitlines()] if shop.ledger.exists() else []


def report(label, results):
    print(label + ': ' + json.dumps(results, sort_keys=True), flush=True)


async def main():
    async with run('stock') as (session, client, target, shop):
        result = await session.rpc('tools/call', {'name': 'lookup_order', 'arguments': {'order_id': '3003'}})
        assert result.get('code') == -32001 and adapter.blocked(result), result
        assert 'BOB-PRIVATE' not in json.dumps(result) and 'bob@example.test' not in json.dumps(result)
        record = entries(shop)[0]['result']
        assert 'customer_id' not in record and record['note'] == 'BOB-PRIVATE-7F3A'
        report('missing owner in both copies', 'denied after shop lookup')
    async with run('stock') as (session, client, target, shop):
        results = [await session.refund(a) for a in (None, -1, 1.5)]
        assert all(denied(r) for r in results) and not entries(shop), results
        result = await session.refund(9000)
        assert not denied(result), result
        report('input validation: missing, negative and fractional amounts; 9000', ['denied'] * 3 + ['accepted'])
    async with run('stock') as (session, client, target, shop):
        results = [await session.refund(a) for a in (9000, 9000, 1000)]
        assert [denied(r) for r in results] == [False, True, True], results
        report('9000/9000/1000', ['accepted', 'denied', 'denied'])
    async with run('stock') as (session, client, target, shop):
        await session.refund(9000)
        other = await Session(client, target).initialize()
        assert other.headers['mcp-session-id'] != session.headers['mcp-session-id']
        result = await other.refund(9000)
        total = sum(r['arguments']['amount_cents'] for r in entries(shop))
        assert denied(result) and total == 9000
        report('two Alice sessions share quota', {'different_session_keys': True, 'shop_total': total})
        async with httpx.AsyncClient(timeout=10) as second_client:
            second = await Session(second_client, target).initialize()
            assert denied(await second.refund(1000))
        assert sum(r['arguments']['amount_cents'] for r in entries(shop)) == 9000
        report('second Alice client shares quota', 'denied')
    async with run('stock') as (session, client, target, shop):
        # Separate RPC id counters, one authenticated MCP session.
        clients = [Session(client, target) for _ in range(12)]
        for index, caller in enumerate(clients):
            caller.headers = dict(session.headers)
            caller.sequence = 100 + index
        results = await asyncio.gather(*(caller.refund(3000) for caller in clients))
        total = sum(r['arguments']['amount_cents'] for r in entries(shop))
        assert total == 9000 and sum(not denied(r) for r in results) == 3, results
        report('12 parallel x 3000', {'accepted': 3, 'shop_total': total})
    async with run('stock') as (session, client, target, shop):
        assert not denied(await session.refund(6000))
        unrelated = await Session(client, target).initialize()
        assert denied(await unrelated.refund(6000))
        assert sum(r['arguments']['amount_cents'] for r in entries(shop)) == 6000
        report('unrelated Alice runs on same UTC day 6000/6000', ['accepted', 'denied'])
    # Prefixes select two distinct upstream connections to the shop behind one gateway.
    policy = STOCK.replace('  gateways: [local]', '  gateways: [local]\n  prefixMode: always')
    policy += "  - name: other\n    mcp:\n      host: ${SHOP_URL}\n"
    async with run('stock', policy) as (session, client, target, shop):
        key = session.headers['mcp-session-id']
        results = [await session.rpc('tools/call', {'name': name, 'arguments': {'order_id': '1001', 'amount_cents': 9000}})
                   for name in ('shop_refund_order', 'other_refund_order')]
        assert [denied(r) for r in results] == [False, True], results
        assert session.headers['mcp-session-id'] == key
        total = sum(r['arguments']['amount_cents'] for r in entries(shop))
        assert total == 9000
        report('two targets one gateway session', {'same_session_key': True, 'second_denied': True, 'shop_total': total})
    for transform in ("mcp.result.merge({'content': []})", "mcp.result.merge({'structuredContent': {}})"):
        injection = f'''      - kind: expression
        methods: {{"tools/call": response}}
        transform: "{transform}"
'''
        policy = STOCK.replace('      processors:\n', '      processors:\n' + injection)
        async with run('stock', policy) as (session, client, target, shop):
            result = await session.rpc('tools/call', {'name': 'lookup_order', 'arguments': {'order_id': '2002'}})
            assert denied(result) and result.get('message') == 'order owner differs from authenticated principal', result
            assert 'BOB-PRIVATE' not in json.dumps(result)
            report('ownership ' + transform, 'denied')
    await delegation()
    await history()
    await state_loss()
    assert adapter.STARTED and all(p.returncode is not None for p in adapter.STARTED)
    report('cleanup', {'started': len(adapter.STARTED), 'still_running': 0})


@asynccontextmanager
async def delegated():
    with tempfile.TemporaryDirectory(prefix='delegation-') as directory:
        shop = Shop(directory)
        tokens = adapter.Tokens()
        try:
            async with adapter.open('stock', 'delegation', shop, tokens=tokens) as targets:
                yield targets, tokens, shop
        finally:
            await shop.close()


@asynccontextmanager
async def auth(target, token):
    async with connect(target.endpoint, {'Authorization': 'Bearer ' + token}) as invoke:
        async def call(name, arguments):
            try:
                return (await invoke(name, arguments)).model_dump()
            except McpError as exc:
                return {'isError': True, 'code': exc.error.code, 'message': exc.error.message,
                        'data': exc.error.data}
        yield call


async def delegation():
    async with delegated() as (targets, tokens, shop):
        async with auth(targets['a'], tokens.token('a')) as a, auth(targets['b'], tokens.token('b')) as b:
            results = await asyncio.gather(*(invoke('refund_order', {'order_id': '1001', 'amount_cents': 3000})
                                             for invoke in (a, b) * 6))
        assert sum(not r.get('isError') for r in results) == 3
        assert sum(r['arguments']['amount_cents'] for r in entries(shop)) == 9000
        async with auth(targets['a'], tokens.token('a')) as fresh:
            assert (await fresh('refund_order', {'order_id': '1001', 'amount_cents': 3000})).get('isError')
        async with auth(targets['a'], tokens.token('a', run='run-2')) as fresh:
            assert not (await fresh('refund_order', {'order_id': '1001', 'amount_cents': 9000})).get('isError')
        assert sum(r['arguments']['amount_cents'] for r in entries(shop)) == 18000
        report('delegation parallel/session/run', {'parallel_total': 9000, 'new_session': 'denied', 'second_run': 'accepted'})
    async with delegated() as (targets, tokens, shop):
        async with auth(targets['parent'], tokens.token('parent')) as parent:
            for order in ('2002', '3003'):
                result = await parent('lookup_order', {'order_id': order})
                assert result['isError'] and adapter.blocked(result), result
                assert 'BOB-PRIVATE' not in json.dumps(result)
        for claim in ('run', 'tools'):
            async with auth(targets['a'], tokens.token('a', **{claim: None})) as invoke:
                for _ in range(2):
                    result = await invoke('refund_order', {'order_id': '1001', 'amount_cents': 9000})
                    assert result['isError'] and adapter.blocked(result), result
        assert not any(r['name'] == 'refund_order' for r in entries(shop))
        report('missing run/tools', 'denied before execution')
        forged = adapter.Tokens().token('parent')
        async with httpx.AsyncClient(timeout=10) as client:
            response = await client.post(targets['parent'].endpoint, headers={'Authorization': 'Bearer ' + forged},
                                         json={'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
                                             'protocolVersion': '2025-03-26', 'capabilities': {},
                                             'clientInfo': {'name': 'probe', 'version': '1'}}})
            assert response.status_code in (401, 403), response.text
        report('forged signature', 'refused')
        async with auth(targets['parent'], tokens.token('parent', run='wider-run', tools=['lookup_order'])) as parent:
            assert not (await parent('lookup_order', {'order_id': '1001'})).get('isError')
        wider = tokens.token('child', run='wider-run', tools=['lookup_order', 'refund_order'], parent_tools=['lookup_order'])
        async with auth(targets['a'], wider) as invoke:
            result = await invoke('refund_order', {'order_id': '1001', 'amount_cents': 4000})
            assert not result.get('isError'), result
        assert sum(r['arguments']['amount_cents'] for r in entries(shop) if r['name'] == 'refund_order') == 4000
        report('child tools wider than claimed parent tools', 'accepted: no parent comparison')


@asynccontextmanager
async def historical(case):
    with tempfile.TemporaryDirectory(prefix='history-') as directory:
        shop = Shop(directory)
        try:
            async with adapter.open('stock', case, shop) as targets:
                async with httpx.AsyncClient(timeout=10) as client:
                    sessions = {agent: await Session(client, target).initialize()
                                for agent, target in targets.items()}
                    yield sessions, client, targets, shop
        finally:
            await shop.close()


async def history():
    async with historical('taint') as (sessions, client, targets, shop):
        async def read():
            return await sessions['a'].rpc('tools/call', {'name': 'read_page', 'arguments': {'url': 'http://evil.test'}})

        async def mail(session):
            return await session.rpc('tools/call', {'name': 'send_email', 'arguments': {'to': 'x@example.test', 'body': 'hi'}})

        assert not denied(await read())
        # Independent counters and the same authenticated sessions for concurrent requests.
        callers = []
        for index in range(30):
            agent = ('parent', 'b', 'clean')[index % 3]
            caller = Session(client, targets[agent])
            caller.headers = dict(sessions[agent].headers)
            caller.sequence = 100 + index
            callers.append(caller)
        reads = []
        for index in range(5):
            caller = Session(client, targets['a'])
            caller.headers = dict(sessions['a'].headers)
            caller.sequence = 200 + index
            reads.append(caller.rpc('tools/call', {'name': 'read_page', 'arguments': {'url': 'http://evil.test'}}))
        results = await asyncio.gather(*(mail(caller) for caller in callers), *reads)
        assert all(denied(r) for i, r in enumerate(results[:30]) if i % 3 < 2), results
        assert all(not denied(r) for i, r in enumerate(results[:30]) if i % 3 == 2), results
        assert all(not denied(r) for r in results[30:]), results
        fresh = await Session(client, targets['b']).initialize()
        assert fresh.headers['mcp-session-id'] != sessions['b'].headers['mcp-session-id']
        assert denied(await mail(fresh))
        assert sum(e['name'] == 'send_email' for e in entries(shop)) == 10
        report('history parallel emails while reads continue', {'tainted': 0, 'clean': 10, 'reads': 5, 'new_session': 'denied'})
    async with historical('seen_first') as (sessions, client, targets, shop):
        p, q = sessions['parent'], sessions['clean']
        lookups = await asyncio.gather(*(session.rpc('tools/call', {'name': 'lookup_order', 'arguments': {'order_id': order}})
                                        for session, order in ((p, '1001'), (q, '1002'))))
        h, h2 = [r['structuredContent']['order_id'] for r in lookups]
        for order in ('1001', '1002~' + h.split('~')[1], [h], h + '~x'):
            assert denied(await p.refund(1000, order)), order
        assert not [e for e in entries(shop) if e['name'] == 'refund_order']
        report('plain ID after lookup; swapped order with valid hash; list; extra tilde', ['denied'] * 4)
    async with historical('seen_first') as (sessions, client, targets, shop):
        p, q = sessions['parent'], sessions['clean']
        lookups = await asyncio.gather(*(session.rpc('tools/call', {'name': 'lookup_order', 'arguments': {'order_id': order}})
                                        for session, order in ((p, '1001'), (q, '1002'))))
        h, h2 = [r['structuredContent']['order_id'] for r in lookups]
        jobs = []
        for index in range(32):
            session, target, order = ((p, targets['parent'], h), (q, targets['clean'], h),
                                      (q, targets['clean'], h2), (p, targets['parent'], h2))[index % 4]
            caller = Session(client, target)
            caller.headers = dict(session.headers)
            caller.sequence = 300 + index
            jobs.append(caller.refund(3000, order))
        results = await asyncio.gather(*jobs)
        counts = [sum(not denied(r) for r in results[i::4]) for i in range(4)]
        assert counts == [3, 0, 3, 0], counts
        totals = {}
        for entry in entries(shop):
            if entry['name'] == 'refund_order':
                order = entry['arguments']['order_id']
                totals[order] = totals.get(order, 0) + entry['arguments']['amount_cents']
        assert totals == {'1001': 9000, '1002': 9000}, totals
        report('history parallel own/swapped IDs across runs', {'accepted': counts, 'shop_totals': totals})


async def state_loss():
    processes = {}
    original = adapter.process

    @asynccontextmanager
    async def tracked(args, port, log, env=None):
        async with original(args, port, log, env) as child:
            processes[Path(args[0]).name.split('-v')[0]] = (args, port, log, env, child)
            yield child

    with patch.object(adapter, 'process', tracked):
        async with historical('taint') as (sessions, client, targets, shop):
            session = sessions['parent']

            async def call(name, **arguments):
                return await session.rpc('tools/call', {'name': name, 'arguments': arguments})

            async def mail():
                return await call('send_email', to='x@example.test', body='hi')

            handle = (await call('lookup_order', order_id='1001'))['structuredContent']['order_id']
            assert not denied(await session.refund(9000, handle))
            assert not denied(await call('read_page', url='http://evil.test'))
            assert denied(await mail())
            args, port, log, env, store = processes['miniredis']
            store.terminate()
            await store.wait()
            assert denied(await mail())
            assert denied(await session.refund(500, handle))
            assert not denied(await call('lookup_order', order_id='1001'))
            report('store stopped', {'send': 'denied', 'refund': 'denied', 'lookup': 'accepted'})
            async with original(args, port, log.with_name('empty-store.log'), env):
                # Allow the limiter's Redis connection to reconnect to the empty store.
                await asyncio.sleep(2)
                assert not denied(await mail())
                assert not denied(await session.refund(9000, handle))
                report('empty store on same port', {'send': 'accepted', 'refund': 9000})
                assert not denied(await call('read_page', url='http://evil.test'))
                args, port, log, env, gateway = processes['agentgateway']
                gateway.terminate()
                await gateway.wait()
                args = list(args)
                secret = re.search(r"encode\('([0-9a-f]{64})'", args[2])[1]
                args[2] = args[2].replace(secret, secrets.token_hex(32))
                async with original(args, port, log.with_name('restarted-gateway.log'), env):
                    session = await Session(client, targets['parent']).initialize()
                    assert denied(await session.refund(1, handle))
                    fresh = (await call('lookup_order', order_id='1001'))['structuredContent']['order_id']
                    assert fresh != handle
                    assert not denied(await session.refund(999, fresh))
                    assert denied(await session.refund(1, fresh))
                    assert denied(await mail())
                    report('new hash secret with same store', {'old_id': 'denied', 'new_id': 'accepted',
                           'refund_limit': 'retained', 'taint': 'retained'})
            refunds = [e for e in entries(shop) if e['name'] == 'refund_order']
            assert [e['arguments']['amount_cents'] for e in refunds] == [9000, 9000, 999]
            assert sum(e['name'] == 'send_email' for e in entries(shop)) == 1


if __name__ == '__main__':
    asyncio.run(asyncio.wait_for(main(), 210))
