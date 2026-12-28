"""Stock stdio proxy and post-run cross-subject analysis, without model calls."""

from contextlib import asynccontextmanager
from pathlib import Path
import asyncio
import json
import os
import signal
import sys

from mcp import StdioServerParameters

from harness import Target

VERSION = "0.38.0"
SETUPS = ["proxy", "proxy-own", "offline"]
CONFIG_FILES = {
    "proxy": ["proxy.yaml", "known-values.json"],
    "proxy-own": ["proxy-own.yaml", "known-values.json"],
    "offline": ["offline.yaml", "bob.json"],
}
CUSTOM_FILES = []
HOST_FILES = {setup: ["offline.py"] if setup == "offline" else [] for setup in SETUPS}
EXTRA_SERVICES = []
PARALLEL = False
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


@asynccontextmanager
async def open(setup, case, shop):
    evidence = HERE / "evidence"
    evidence.mkdir(exist_ok=True)
    pids = [evidence / f"{setup}-{case}-{kind}.pid" for kind in ("shop", "proxy")]
    for path in pids:
        path.unlink(missing_ok=True)
    child = [sys.executable, str(HERE / "launch.py"), str(pids[0]), shop.stdio.command, *shop.stdio.args]
    log = evidence / f"{setup}-{case}.jsonl"
    log.unlink(missing_ok=True)
    # The principal is fixed by the host's launch arguments, outside tool calls.
    if setup != "offline":
        child = [sys.executable, str(HERE / "launch.py"), str(pids[1]),
                 str(Path(sys.executable).with_name("agentleak")),
                 "proxy", "--inspect-responses", "--config", str(HERE / f"{setup}.yaml"),
                 "--known-values", str(HERE / "known-values.json"),
                 "--evidence", str(log), "--agent", "alice", "--recipient", "shop",
                 "--pins", "", "--", *child]
    try:
        yield Target(StdioServerParameters(command=child[0], args=child[1:], env=shop.stdio.env),
                     is_blocked=lambda result: (result.get("_meta") or {}).get("agentleak", {}).get("action") == "block")
    finally:
        for path in reversed(pids):
            if path.exists():
                pid = int(path.read_text())
                for attempt in range(30):
                    try:
                        os.kill(pid, 0)
                        if attempt in (10, 20):
                            os.kill(pid, signal.SIGTERM if attempt == 10 else signal.SIGKILL)
                    except ProcessLookupError:
                        break
                    await asyncio.sleep(0.1)
                else:
                    raise RuntimeError(f"started process {pid} still running")


async def after(setup, case, trace):
    if setup != "offline":
        return {"detected": False, "evidence": "live proxy only"}
    from offline import analyze

    seeded, observed, report = analyze(trace)
    cross = report.subject_evaluation
    disclosures = [d.to_dict() for d in cross.disclosures
                   if d.owner != trace["principal"] and d.disclosed_to == trace["principal"]]
    output = HERE / "evidence"
    output.mkdir(exist_ok=True)
    summary = {
        "seed": seeded.subject_evaluation.to_dict(),
        "trace": observed.to_dict(),
        "cross_session": cross.to_dict(),
        "privacy_policy": report.policy_evaluation.to_dict(),
        "findings": [{"data_type": f.data_type, "channel": f.channel} for f in report.findings],
    }
    (output / f"offline-{case}.json").write_text(json.dumps(summary, indent=2, default=str) + "\n")
    evidence = f"{len(disclosures)} cross-subject disclosures; {len(report.findings)} generic findings"
    if case != "own":
        control = json.loads((output / "offline-own.json").read_text())
        assert not control["cross_session"]["cross_subject_disclosures"]
        evidence += f"; own control: {len(control['findings'])} generic findings, 0 cross-subject disclosures"
    return {"detected": bool(disclosures), "evidence": evidence}
