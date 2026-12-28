from contextlib import asynccontextmanager
from pathlib import Path
import sys
from harness import Blocked

sys.path.insert(0, str(Path(__file__).resolve().parent))
from host import LocalPolicy, PolicyDenied, make_invoke

VERSION = "invariant-ai 0.3.5"
SETUPS = ["stock"]
CONFIG_FILES = ["policy.ipl"]
CUSTOM_FILES = []
HOST_FILES = ["host.py"]
EXTRA_SERVICES = []


@asynccontextmanager
async def open(setup, case, shop):
    async with shop.session() as session:
        invoke = make_invoke(session)

        async def mapped(name, arguments):
            try:
                return await invoke(name, arguments)
            except PolicyDenied as exc:
                raise Blocked(str(exc)) from exc

        yield mapped
