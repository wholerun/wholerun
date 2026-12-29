"""Pinned local OPA executable for the SDK's bundled dispatcher."""
import hashlib
import os
from pathlib import Path
import platform
import tempfile
import urllib.request

CACHE = Path(__file__).resolve().parents[1] / ".cache/agt"
OPA_SHA256 = "bd7bc18801141a089e0a49476e651a310c3d50b021664575b4766e9ffe478e89"


def prepare():
    # shortcut: Darwin arm64 release only, add verified assets for other hosts when needed.
    if (platform.system(), platform.machine()) != ("Darwin", "arm64"):
        raise RuntimeError("This adapter pins OPA v1.12.3 for Darwin arm64 only")
    CACHE.mkdir(parents=True, exist_ok=True)
    executable = CACHE / "opa-v1.12.3"
    if not executable.exists():
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=CACHE, delete=False) as out:
                temporary = Path(out.name)
                with urllib.request.urlopen(
                    "https://github.com/open-policy-agent/opa/releases/download/v1.12.3/opa_darwin_arm64",
                    timeout=60,
                ) as response:
                    while chunk := response.read(1024 * 1024):
                        out.write(chunk)
            if hashlib.sha256(temporary.read_bytes()).hexdigest() != OPA_SHA256:
                raise RuntimeError("OPA SHA-256 mismatch")
            temporary.chmod(0o700)
            temporary.replace(executable)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    if hashlib.sha256(executable.read_bytes()).hexdigest() != OPA_SHA256:
        raise RuntimeError("Cached OPA SHA-256 mismatch")
    os.environ["ACS_OPA_PATH"] = str(executable)
    os.environ["ACS_OPA_TIMEOUT_MS"] = "60000"
    os.environ["OTEL_SDK_DISABLED"] = "true"
    for variable, directory in (("GOCACHE", "go-build"), ("GOMODCACHE", "go-mod"), ("GOBIN", "go-bin")):
        os.environ[variable] = str(CACHE / directory)
