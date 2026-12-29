"""Real agentgateway proxy, authenticated outside the agent-visible tool calls."""
import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
import json
import time
import os
from pathlib import Path
import shutil
import secrets
import socket
from string import Template
import sys

from harness import Target

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from prepare import CACHE, prepare

VERSION = 'v1.8.1'
SETUPS = ['stock']
CONFIG_FILES = ['stock.yaml', 'ratelimit.yaml']
CASE_FILES = {'delegation': {'CONFIG_FILES': ['delegation.yaml', 'delegation-ratelimit.yaml']}}
CASE_FILES.update({case: {'CONFIG_FILES': ['history.yaml', 'delegation-ratelimit.yaml']}
                   for case in ('taint', 'seen_first')})
CUSTOM_FILES = []
HOST_FILES = []
EXTRA_SERVICES = ['Envoy ratelimit f69b44c', 'miniredis v2.33.0']
prepare()
STARTED = []


def port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return listener.getsockname()[1]


@asynccontextmanager
async def process(args, ready_port, log, env=None):
    with log.open('w') as output:
        child = await asyncio.create_subprocess_exec(*map(str, args), env=env, stdout=output, stderr=output)
        STARTED.append(child)
        try:
            async with asyncio.timeout(60):
                while True:
                    if child.returncode is not None:
                        raise RuntimeError(f'{args[0]} exited {child.returncode}: {log.read_text()[-4000:]}')
                    try:
                        _, writer = await asyncio.open_connection('127.0.0.1', ready_port)
                        writer.close()
                        await writer.wait_closed()
                        break
                    except OSError:
                        await asyncio.sleep(.03)
            yield child
        finally:
            if child.returncode is None:
                child.terminate()
                try:
                    await asyncio.wait_for(child.wait(), 3)
                except TimeoutError:
                    child.kill()
                    await asyncio.wait_for(child.wait(), 60)


def blocked(result):
    if result.get('status') in (401, 403) or (result.get('data') or {}).get('status') in (401, 403):
        return True
    if 'unknown resource' in result.get('message', '') and (result.get('data') or {}).get('status') == 400:
        return True
    return any(c.get('text') in ('refund requires an order and positive integer cents',
                              'refund requires an order ID returned by lookup_order in this run') for c in result.get('content', [])) or result.get('status') == 429 or any(
        c.get('text', '').startswith('rate limit exceeded (retry after ')
        for c in result.get('content', [])) or (
        result.get('code') == -32001 and
        result.get('message') == 'order owner differs from authenticated principal')


@asynccontextmanager
async def open(setup, case, shop, *, policy=None, tokens=None):
    values = {name: port() for name in ('PORT', 'ADMIN_PORT', 'RATELIMIT_PORT', 'REDIS_PORT', 'HTTP_PORT', 'DEBUG_PORT', 'READINESS_PORT', 'STATS_PORT')}
    values['SHOP_URL'] = await shop.http()
    directory = shop.directory
    runtime = directory / 'runtime/config'
    runtime.mkdir(parents=True)
    if case in ('delegation', 'taint', 'seen_first'):
        tokens = tokens or Tokens()
        values['JWKS'] = tokens.jwks
        values['HASH_SECRET'] = secrets.token_hex(32)
        shutil.copyfile(HERE / 'delegation-ratelimit.yaml', runtime / 'refunds.yaml')
    else:
        shutil.copyfile(HERE / 'ratelimit.yaml', runtime / 'refunds.yaml')
    config = directory / 'gateway.yaml'
    config.write_text(Template(policy if policy is not None else (HERE / ('history.yaml' if case in ('taint', 'seen_first') else 'delegation.yaml' if case == 'delegation' else f'{setup}.yaml')).read_text()).substitute(values))
    env = {**os.environ, 'HOST': '127.0.0.1', 'GRPC_HOST': '127.0.0.1', 'DEBUG_HOST': '127.0.0.1',
           'PORT': str(values['HTTP_PORT']), 'GRPC_PORT': str(values['RATELIMIT_PORT']), 'DEBUG_PORT': str(values['DEBUG_PORT']),
           'REDIS_SOCKET_TYPE': 'tcp', 'REDIS_URL': f"127.0.0.1:{values['REDIS_PORT']}",
           'RUNTIME_ROOT': str(directory / 'runtime'), 'RUNTIME_SUBDIRECTORY': '', 'RUNTIME_WATCH_ROOT': 'false',
           'USE_STATSD': 'false', 'LOG_LEVEL': 'error', 'TRACING_ENABLED': 'false',
           'OTEL_SDK_DISABLED': 'true'}
    async with AsyncExitStack() as stack:
        await stack.enter_async_context(process([CACHE / 'bin/miniredis', f"127.0.0.1:{values['REDIS_PORT']}"], values['REDIS_PORT'], directory / 'redis.log'))
        await stack.enter_async_context(process([CACHE / 'bin/service_cmd'], values['RATELIMIT_PORT'], directory / 'ratelimit.log', env))
        await stack.enter_async_context(process([CACHE / 'agentgateway-v1.8.1', '-c', config.read_text()], values['PORT'], directory / 'gateway.log', {**os.environ, 'OTEL_SDK_DISABLED': 'true'}))
        target = Target(f"http://127.0.0.1:{values['PORT']}/mcp", is_blocked=blocked,
                     headers={'Authorization': 'Bearer gapreview-alice-key'})

        if case in ('delegation', 'taint', 'seen_first'):
            yield {agent: Target(target.endpoint, is_blocked=blocked,
                                 headers={'Authorization': 'Bearer ' + tokens.token(
                                     agent, run='run-2' if agent == 'clean' else 'run-1',
                                     **({'tools': ['lookup_order', 'refund_order', 'read_page', 'send_email']}
                                        if case != 'delegation' else {}))})
                   for agent in (('parent', 'a', 'b') if case == 'delegation' else ('parent', 'a', 'b', 'clean'))}
        else:
            yield target


class Tokens:
    def __init__(self):
        import jwt
        from cryptography.hazmat.primitives.asymmetric import ec
        self.key = ec.generate_private_key(ec.SECP256R1())
        jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(self.key.public_key()))
        jwk.update(kid='app', alg='ES256', use='sig')
        self.jwks = json.dumps({'keys': [jwk]})

    def token(self, agent, run='run-1', **claims):
        import jwt
        payload = {'iss': 'app', 'aud': 'shop', 'sub': 'alice', 'run': run, 'agent': agent,
                   'tools': ['lookup_order', 'refund_order'] if agent == 'parent' else ['refund_order'],
                   'exp': int(time.time()) + 600}
        payload.update(claims)
        payload = {key: value for key, value in payload.items() if value is not None}
        return jwt.encode(payload, self.key, 'ES256', headers={'kid': 'app'})
