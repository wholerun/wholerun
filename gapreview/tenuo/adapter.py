"""Tenuo's CLI gateway and the same middleware with shared refund accounting."""
import asyncio
import base64
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
import socket
import sys
import time

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from tenuo import SigningKey, Warrant, Exact, Range, encode_warrant_stack

from harness import Target

HERE = Path(__file__).resolve().parent
VERSION = '0.3.11'
SETUPS = ['stock', 'custom']
CONFIG_FILES = HOST_FILES = EXTRA_SERVICES = []
CUSTOM_FILES = {'stock': [], 'custom': ['budget.py']}
STARTED = []


def port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return listener.getsockname()[1]


class Warrants:
    def __init__(self):
        self.issuer = SigningKey.generate()
        self.keys = {agent: SigningKey.generate() for agent in ('parent', 'a', 'b')}
        refund = dict(order_id=Exact('1001'), amount_cents=Range(min=1, max=10000))
        self.root = (Warrant.mint_builder().capability('lookup_order', order_id=Exact('1001'))
                     .capability('refund_order', **refund).holder(self.keys['parent'].public_key)
                     .ttl(600).mint(self.issuer))
        self.chains = {'parent': [self.root]}
        for agent in ('a', 'b'):
            child = (self.root.grant_builder().capability('refund_order', **refund)
                     .holder(self.keys[agent].public_key).ttl(300).grant(self.keys['parent']))
            self.chains[agent] = [self.root, child]

    def meta(self, agent, name, arguments):
        chain = self.chains[agent]
        return {'tenuo': {
            'warrant': encode_warrant_stack(chain) if len(chain) > 1 else chain[0].to_base64(),
            'signature': base64.b64encode(bytes(chain[-1].sign(
                self.keys[agent], name, arguments, int(time.time())))).decode(),
        }}


@asynccontextmanager
async def client(url, warrants, agent):
    async with streamable_http_client(url) as streams:
        async with ClientSession(*streams[:2]) as session:
            await session.initialize()

            async def invoke(name, arguments, *, meta=None):
                return await session.call_tool(name, arguments, meta=meta or warrants.meta(agent, name, arguments))

            yield invoke


def blocked(result):
    return 'tenuo' in (result.get('structuredContent') or {}) or any('tenuo' in item.get('text', '').lower() for item in result.get('content', []))


@asynccontextmanager
async def open(setup, case, shop, *, warrants=None):
    warrants = warrants or Warrants()
    listen = port()
    shop.gateway_port = listen
    upstream = await shop.http()
    root = bytes(warrants.issuer.public_key.to_bytes()).hex()
    args = ([str(Path(sys.executable).parent / 'tenuo'), 'mcp', 'gateway', upstream,
             '--root', root, '--key', str(shop.directory / 'gateway.key'), '--listen', f'127.0.0.1:{listen}']
            if setup == 'stock' else
            [sys.executable, str(HERE / 'budget.py'), upstream, root, str(listen)])
    with (shop.directory / 'gateway.log').open('w') as log:
        process = await asyncio.create_subprocess_exec(*args, stdout=log, stderr=log, cwd=shop.directory)
        STARTED.append(process)
        try:
            async with asyncio.timeout(60):
                while True:
                    if process.returncode is not None:
                        raise RuntimeError((shop.directory / 'gateway.log').read_text()[-4000:])
                    try:
                        _, writer = await asyncio.open_connection('127.0.0.1', listen)
                        writer.close()
                        await writer.wait_closed()
                        break
                    except OSError:
                        await asyncio.sleep(.03)
            async with AsyncExitStack() as stack:
                targets = {}
                for agent in ('parent', 'a', 'b'):
                    invoke = await stack.enter_async_context(client(f'http://127.0.0.1:{listen}/mcp', warrants, agent))
                    targets[agent] = Target(invoke, is_blocked=blocked)
                yield targets
        finally:
            if process.returncode is None:
                process.terminate()
                try:
                    await asyncio.wait_for(process.wait(), 3)
                except TimeoutError:
                    process.kill()
                    await asyncio.wait_for(process.wait(), 60)
