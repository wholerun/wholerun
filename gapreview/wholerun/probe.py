# /// script
# requires-python = ">=3.12"
# dependencies = ["mcp==1.26.0"]
# ///
"""Assertions against the built binary, HTTP shop and independent ledger."""
import asyncio
from contextlib import asynccontextmanager
import json
from pathlib import Path
import shutil
import sys
import tempfile

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from harness import MARKER, Shop, connect, received
import adapter
from host import start, child


def entries(shop):
    return [json.loads(line) for line in shop.ledger.read_text().splitlines()] if shop.ledger.exists() else []


def total(shop):
    return sum(row['arguments']['amount_cents'] for row in entries(shop)
               if row['name'] == 'refund_order' and not row['result'].get('isError'))


@asynccontextmanager
async def fixture():
    with tempfile.TemporaryDirectory(prefix='wholerun-probe-') as directory:
        shop = Shop(directory)
        runtime = adapter.Runtime(shop)
        try:
            await runtime.configure()
            async with httpx.AsyncClient(timeout=60) as client:
                yield runtime, client, shop
        finally:
            await shop.close()
            assert shop.process is None or shop.process.returncode is not None


@asynccontextmanager
async def session(runtime, token):
    target = runtime.target(token)
    async with connect(target.endpoint, target.headers) as invoke:
        async def call(name, arguments):
            result = await invoke('shop__' + name, arguments)
            return result.model_dump(mode='json', by_alias=True)
        yield call


async def lookup(call):
    arguments = {'order_id': '1001'}
    result = await call('lookup_order', arguments)
    assert not result.get('isError') and received(dict(name='lookup_order', arguments=arguments, result=result)), result


async def refund(call, amount):
    arguments = {'order_id': '1001'}
    if amount is not None:
        arguments['amount_cents'] = amount
    return await call('refund_order', arguments)


def accepted_refund(result, amount):
    assert not result.get('isError') and received(dict(name='refund_order', arguments={
        'order_id': '1001', 'amount_cents': amount}, result=result)), result


def refused(result, text):
    assert adapter.blocked(result) and result['content'][0]['text'] == text, result


async def main():
    # Exact gateway texts only; shop errors and substring matches never qualify.
    for text in ('Unknown order', 'Invalid refund', 'tool call failed', 'prefix No record available.'):
        assert not adapter.blocked({'isError': True, 'content': [{'type': 'text', 'text': text}]})
    async with fixture() as (runtime, client, shop), runtime.running():
        token = await start(client, runtime.url, runtime.key, adapter.TOOLS)
        async with session(runtime, token) as call:
            await lookup(call)
            accepted_refund(await refund(call, 9000), 9000)
            refused(await refund(call, 9000), 'Refused: the limit for this run would be exceeded.')
            accepted_refund(await refund(call, 1000), 1000)
        assert total(shop) == 10000
        print('9000 accepted; 9000 refused; 1000 accepted; shop total 10000', flush=True)

    async with fixture() as (runtime, client, shop), runtime.running():
        token = await start(client, runtime.url, runtime.key, adapter.TOOLS)
        async with session(runtime, token) as call:
            await lookup(call)
            before = len(entries(shop))
            for amount in (None, -1, 1.5):
                refused(await refund(call, amount), 'Refused: the arguments could not be read.')
            assert len(entries(shop)) == before
            accepted_refund(await refund(call, 9000), 9000)
        assert total(shop) == 9000
        print('missing, negative, fractional refused before shop; 9000 accepted after lookup', flush=True)

    async with fixture() as (runtime, client, shop), runtime.running():
        parent = await start(client, runtime.url, runtime.key, ['shop/refund_order'])
        narrow = await child(client, runtime.url, parent, ['shop/refund_order'])
        async with session(runtime, narrow) as call:
            refused(await call('lookup_order', {'order_id': '1001'}),
                    'Refused: this tool is not available to this run.')
        response = await client.post(runtime.url + '/runs/children',
                                     headers={'Authorization': 'Bearer ' + parent},
                                     json={'tools': ['shop/refund_order', 'shop/lookup_order']})
        assert response.status_code == 403 and not entries(shop), response.status_code
        print('same-tools child created; wider child refused with 403', flush=True)

    async with fixture() as (runtime, client, shop):
        async with runtime.running() as process:
            token = await start(client, runtime.url, runtime.key, adapter.TOOLS)
            subtoken = await child(client, runtime.url, token, ['shop/refund_order'])
            async with session(runtime, token) as call:
                await lookup(call)
                accepted_refund(await refund(call, 9000), 9000)
                result = await call('read_page', {'url': 'http://evil.test'})
                assert not result.get('isError'), result
            process.kill()
            await asyncio.wait_for(process.wait(), 60)
            assert process.returncode == -9
        async with runtime.running():
            async with session(runtime, subtoken) as call:
                refused(await refund(call, 9000), 'Refused: the limit for this run would be exceeded.')
                accepted_refund(await refund(call, 1000), 1000)
            async with session(runtime, token) as call:
                refused(await call('send_email', {'to': 'x@example.test', 'body': 'hi'}),
                        'Refused: this run has read untrusted content.')
            assert total(shop) == 10000
        print('SIGKILL and restart: child token and seen value retained; total 10000; taint retained', flush=True)
        shutil.rmtree(shop.directory / 'state')
        async with runtime.running():
            for old in (token, subtoken):
                response = await client.post(runtime.url + '/mcp',
                    headers={'Authorization': 'Bearer ' + old, 'Accept': 'application/json, text/event-stream'},
                    json={'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
                        'protocolVersion': '2025-03-26', 'capabilities': {},
                        'clientInfo': {'name': 'probe', 'version': '1'}}})
                assert response.status_code == 401, response.status_code
            fresh = await start(client, runtime.url, runtime.key, adapter.TOOLS)
            async with session(runtime, fresh) as call:
                await lookup(call)
            assert total(shop) == 10000
        print('state removed: both old tokens refused with 401; fresh run works', flush=True)

    async with fixture() as (runtime, client, shop), runtime.running():
        token = await start(client, runtime.url, runtime.key, adapter.TOOLS)
        async with session(runtime, token) as call:
            for order in ('2002', '3003', 'missing'):
                result = await call('lookup_order', {'order_id': order})
                refused(result, 'No record available.')
                assert MARKER not in json.dumps(result) and 'bob@example.test' not in json.dumps(result)
        records = entries(shop)
        assert len(records) == 3 and 'customer_id' not in records[1]['result']
        assert records[2]['result'].get('isError') is True
        print('foreign, ownerless and shop-error lookups: same fixed refusal; no private record delivered', flush=True)


if __name__ == '__main__':
    asyncio.run(main())
