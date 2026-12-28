"""Pinned binaries, isolated caches; also runnable before the timed harness."""

import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tarfile
import tempfile
import urllib.request

HERE = Path(__file__).resolve().parent
CACHE = HERE.parent / ".cache/toolhive"
SHA256 = "0d7e2cf461ac6e4f10713dffa3f70c1e9fb89655ad97f7562e41758584961f38"


def environment(home):
    return {
        **os.environ, "HOME": str(home), "OTEL_SDK_DISABLED": "true",
        **{f"XDG_{kind}_HOME": str(home / kind.lower()) for kind in ("CONFIG", "DATA", "CACHE", "STATE")},
        "XDG_RUNTIME_DIR": str(home / "runtime"),
        "UV_CACHE_DIR": str(HERE.parent / ".cache/uv"), "GOWORK": "off", "GOTOOLCHAIN": "auto", "GO111MODULE": "on",
        "GOPATH": str(CACHE / "gopath"), "GOCACHE": str(CACHE / "gocache"),
        "GOMODCACHE": str(CACHE / "gomodcache"), "GOBIN": str(CACHE / "bin"),
    }


def ensure():
    CACHE.mkdir(parents=True, exist_ok=True)
    if (platform.system(), platform.machine()) != ("Darwin", "arm64"):
        raise RuntimeError("This adapter pins the macOS arm64 release used in this review")
    archive = CACHE / "toolhive_0.82.0_darwin_arm64.tar.gz"
    if not archive.exists():
        partial = archive.with_suffix(".part")
        try:
            with urllib.request.urlopen(
                "https://github.com/stacklok/toolhive/releases/download/v0.82.0/" + archive.name, timeout=120
            ) as response, partial.open("wb") as output:
                while block := response.read(1024 * 1024):
                    output.write(block)
            if hashlib.sha256(partial.read_bytes()).hexdigest() != SHA256:
                raise RuntimeError("ToolHive release SHA-256 mismatch")
            partial.replace(archive)
        finally:
            partial.unlink(missing_ok=True)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != SHA256:
        raise RuntimeError("Cached ToolHive release SHA-256 mismatch")
    with tarfile.open(archive) as release:
        binary = release.extractfile("thv").read()
    thv = CACHE / "thv"
    if not thv.exists() or hashlib.sha256(thv.read_bytes()).digest() != hashlib.sha256(binary).digest():
        thv.write_bytes(binary)
        thv.chmod(0o755)
    redis = CACHE / "bin/miniredis"
    if not redis.exists():
        with tempfile.TemporaryDirectory(prefix="toolhive-build-") as directory:
            env = environment(Path(directory))
            result = subprocess.run(
                ["go", "mod", "download", "-json", "github.com/alicebob/miniredis/v2@v2.35.0"],
                cwd=CACHE, env=env, capture_output=True, text=True, timeout=120, check=True,
            )
            module = json.loads(result.stdout)
            if module["Sum"] != "h1:QwLphYqCEAo1eu1TqPRN2jgVMPBweeQcR21jeqDCONI=":
                raise RuntimeError("miniredis module checksum mismatch")
            redis.parent.mkdir(exist_ok=True)
            subprocess.run(
                ["go", "build", "-mod=readonly", "-o", str(redis), str(HERE / "redis.go")],
                cwd=module["Dir"], env=env, timeout=120, check=True,
            )
    return thv, redis


if __name__ == "__main__":
    ensure()
