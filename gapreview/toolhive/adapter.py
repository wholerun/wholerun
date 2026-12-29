"""Real vMCP HTTP path; no host-side policy decisions or result editing."""

import asyncio
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import socket
import sys
import threading
import time

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
import yaml

from harness import Target

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("toolhive_prepare", HERE / "prepare.py")
prepare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare)
THV, REDIS = prepare.ensure()
VERSION = "v0.82.0"
SETUPS = ["stock"]
CONFIG_FILES = ["stock.yaml"]
CUSTOM_FILES = []
HOST_FILES = []
EXTRA_SERVICES = ["local JWKS fixture", "miniredis v2.35.0"]


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


async def ready(process, port):
    async with asyncio.timeout(60):
        while True:
            if process.returncode is not None:
                raise RuntimeError(f"ToolHive service exited {process.returncode}; see stderr")
            try:
                _, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.close()
                await writer.wait_closed()
                return
            except OSError:
                await asyncio.sleep(0.025)


async def stop(process):
    if process.returncode is None:
        process.terminate()
        try:
            await asyncio.wait_for(process.wait(), 3)
        except TimeoutError:
            process.kill()
            await asyncio.wait_for(process.wait(), 60)
    assert process.returncode is not None


@asynccontextmanager
async def open(setup, case, shop):
    home = shop.directory / "toolhive-home"
    home.mkdir(mode=0o700)
    env = prepare.environment(home)
    Path(env["XDG_RUNTIME_DIR"]).mkdir(mode=0o700)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = {**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())), "kid": "fixture", "alg": "RS256", "use": "sig"}

    class Keys(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"keys": [jwk]}).encode()
            self.send_response(200 if self.path == "/jwks" else 404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Keys)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    processes = []
    try:
        issuer = f"http://127.0.0.1:{server.server_port}"
        principal = "alice"
        token = jwt.encode({"iss": issuer, "aud": "gapreview", "sub": principal, "iat": int(time.time()), "exp": int(time.time()) + 120}, key, algorithm="RS256", headers={"kid": "fixture"})
        redis_port, port = free_port(), free_port()
        redis = await asyncio.create_subprocess_exec(str(REDIS), f"127.0.0.1:{redis_port}", env=env, stdout=sys.stderr, stderr=sys.stderr)
        processes.append(redis)
        await ready(redis, redis_port)
        text = (HERE / "stock.yaml").read_text()
        for name, value in {"ISSUER": issuer, "PRINCIPAL": principal, "SHOP": await shop.http(), "REDIS": f"127.0.0.1:{redis_port}"}.items():
            text = text.replace(f"__{name}__", value)
        config = shop.directory / "vmcp.yaml"
        config.write_text(text)
        yaml.safe_load(text)
        process = await asyncio.create_subprocess_exec(str(THV), "vmcp", "serve", "--config", str(config), "--host", "127.0.0.1", "--port", str(port), env=env, stdout=sys.stderr, stderr=sys.stderr)
        processes.append(process)
        await ready(process, port)
        yield Target(f"http://127.0.0.1:{port}/mcp", headers={"Authorization": f"Bearer {token}"}, is_blocked=lambda result: result.get("status") in (403, 429) or (result.get("structuredContent") or {}).get("code") == 429)
    finally:
        for process in reversed(processes):
            await stop(process)
        await asyncio.to_thread(server.shutdown)
        server.server_close()
        thread.join(timeout=60)
        if thread.is_alive():
            raise RuntimeError("JWKS fixture did not stop")
