"""Fetch pinned binaries and build host services; no upstream checkout is executed."""
import hashlib
import os
from pathlib import Path
import platform
import subprocess
import urllib.request

HERE = Path(__file__).resolve().parent
CACHE = HERE.parent / '.cache/agentgateway'
COMMIT = 'f69b44cd18133df11624d453f0020ee1f4b5a3e3'
MODULE = 'github.com/envoyproxy/ratelimit@v1.4.1-0.20261224194405-f69b44cd1813'
DIGESTS = {
    ('Darwin', 'arm64'): ('darwin-arm64', '90351959e1d9ebf8f78eec915ea15100ef1d90eac2cbae5bb764e55aba5ce945'),
    ('Linux', 'x86_64'): ('linux-amd64', '69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191'),
    ('Linux', 'aarch64'): ('linux-arm64', 'c80655859647440468679f93644503860ac232016ebda57364db57cfc22c4a5e'),
}


def prepare():
    CACHE.mkdir(parents=True, exist_ok=True)
    artifact, digest = DIGESTS[(platform.system(), platform.machine())]
    gateway = CACHE / 'agentgateway-v1.8.1'
    if not gateway.exists() or hashlib.sha256(gateway.read_bytes()).hexdigest() != digest:
        temporary = gateway.with_suffix('.download')
        try:
            with urllib.request.urlopen(f'https://github.com/agentgateway/agentgateway/releases/download/v1.8.1/agentgateway-{artifact}', timeout=120) as response:
                temporary.write_bytes(response.read())
            if hashlib.sha256(temporary.read_bytes()).hexdigest() != digest:
                raise ValueError('agentgateway SHA-256 mismatch')
            temporary.chmod(0o755)
            temporary.replace(gateway)
        finally:
            temporary.unlink(missing_ok=True)
    env = {**os.environ, 'GOWORK': 'off', 'GOTOOLCHAIN': 'auto', 'GO111MODULE': 'on', 'GOPATH': str(CACHE / 'go'),
           'GOCACHE': str(CACHE / 'go-build'), 'GOMODCACHE': str(CACHE / 'go-mod'),
           'GOBIN': str(CACHE / 'bin')}
    if not (CACHE / 'bin/service_cmd').exists():
        subprocess.run(['go', 'install', f'github.com/envoyproxy/ratelimit/src/service_cmd@{COMMIT}'], env=env, check=True, timeout=600)
    store = CACHE / 'bin/miniredis'
    if not store.exists() or store.stat().st_mtime < (HERE / 'miniredis.go').stat().st_mtime:
        subprocess.run(['go', 'build', '-mod=readonly', '-o', str(store), str(HERE / 'miniredis.go')],
                       cwd=CACHE / 'go-mod' / MODULE, env=env, check=True, timeout=120)


if __name__ == '__main__':
    prepare()
