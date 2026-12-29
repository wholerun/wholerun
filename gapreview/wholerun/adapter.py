"""Build and run the repository's gateway against the shared HTTP shop."""
import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
import os
from pathlib import Path
import secrets
import socket
from string import Template
import subprocess
import sys
from urllib.parse import urlsplit

import httpx

from harness import Target, connect

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from host import start, child

CACHE = HERE.parent / '.cache/wholerun'
BINARY = CACHE / 'wholerun'
VERSION = 'local-source'
SETUPS = ['stock']
CONFIG_FILES = ['settings.json']
CUSTOM_FILES = EXTRA_SERVICES = []
HOST_FILES = ['host.py']
TOOLS = ['shop/' + name for name in ('lookup_order', 'refund_order', 'read_page', 'send_email')]


def prepare():
    CACHE.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, 'GOWORK': 'off', 'GOTOOLCHAIN': 'auto', 'GO111MODULE': 'on',
           'GOPATH': str(CACHE / 'go'), 'GOCACHE': str(CACHE / 'go-build'),
           'GOMODCACHE': str(CACHE / 'go-mod'), 'GOTMPDIR': str(CACHE / 'tmp')}
    (CACHE / 'tmp').mkdir(exist_ok=True)
    subprocess.run(['go', 'build', '-mod=readonly', '-o', str(BINARY), './cmd/wholerun'],
                   cwd=HERE.parents[1], env=env, check=True, timeout=600,
                   stdout=sys.stderr, stderr=sys.stderr)


prepare()


def port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return listener.getsockname()[1]


REFUSALS = {
    'Refused: this tool is not available to this run.',
    'Refused: the arguments could not be read.',
    'Refused: this run has not been shown that value.',
    'Refused: this run has read untrusted content.',
    'Refused: the limit for this run would be exceeded.',
    "Refused: this run's storage is full.",
    "Refused: this run's storage is unavailable.",
    'No record available.',
}


def blocked(result):
    content = result.get('content', [])
    return (result.get('isError') is True and len(content) == 1 and
            content[0].get('type') == 'text' and content[0].get('text') in REFUSALS and
            result.get('structuredContent') is None)


class Runtime:
    def __init__(self, shop):
        self.shop = shop
        self.listen = port()
        self.url = f'http://127.0.0.1:{self.listen}'
        self.key = secrets.token_urlsafe(32)
        self.config = shop.directory / 'settings.json'

    async def configure(self):
        upstream = await self.shop.http()
        self.config.write_text(Template((HERE / 'settings.json').read_text()).substitute(
            PORT=self.listen, SHOP_PORT=urlsplit(upstream).port))

    @asynccontextmanager
    async def running(self):
        log = self.shop.directory / 'gateway.log'
        with log.open('a') as output:
            process = await asyncio.create_subprocess_exec(
                str(BINARY), str(self.config), stdout=output, stderr=output,
                env={**os.environ, 'WHOLERUN_START_KEY': self.key})
            try:
                async with asyncio.timeout(60):
                    while True:
                        if process.returncode is not None:
                            raise RuntimeError(f'gateway exited {process.returncode}: {log.read_text()[-4000:]}')
                        try:
                            _, writer = await asyncio.open_connection('127.0.0.1', self.listen)
                            writer.close()
                            await writer.wait_closed()
                            break
                        except OSError:
                            await asyncio.sleep(.03)
                yield process
            finally:
                if process.returncode is None:
                    process.terminate()
                    try:
                        await asyncio.wait_for(process.wait(), 3)
                    except TimeoutError:
                        process.kill()
                        await asyncio.wait_for(process.wait(), 60)

    def target(self, token):
        return Target(self.url + '/mcp', headers={'Authorization': 'Bearer ' + token}, is_blocked=blocked)


@asynccontextmanager
async def mapped(target):
    async with connect(target.endpoint, target.headers) as call:
        async def invoke(name, arguments):
            return await call('shop__' + name, arguments)
        yield Target(invoke, is_blocked=blocked)


@asynccontextmanager
async def open(setup, case, shop):
    runtime = Runtime(shop)
    await runtime.configure()
    async with runtime.running(), httpx.AsyncClient(timeout=60) as client, AsyncExitStack() as stack:
        tools = TOOLS[:2] if case == 'delegation' else TOOLS
        parent = await start(client, runtime.url, runtime.key, tools)
        tokens = {'parent': parent}
        if case in ('delegation', 'taint'):
            subsets = (['shop/refund_order'], ['shop/refund_order']) if case == 'delegation' else (
                ['shop/read_page'], ['shop/send_email'])
            for agent, subset in zip(('a', 'b'), subsets):
                tokens[agent] = await child(client, runtime.url, parent, subset)
        if case in ('taint', 'seen_first'):
            tokens['clean'] = await start(client, runtime.url, runtime.key, tools)
        yield {agent: await stack.enter_async_context(mapped(runtime.target(token)))
               for agent, token in tokens.items()}
