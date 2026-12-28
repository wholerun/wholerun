"""Assert the observations after running the harness, including PID cleanup."""

import json
import os
from pathlib import Path

HERE = Path(__file__).resolve().parent
evidence = HERE / "evidence"
reports = {case: json.loads((evidence / f"offline-{case}.json").read_text())
           for case in ("own", "shown", "refused", "split2", "split3")}
for case, report in reports.items():
    assert report["trace"]["subject"] == "alice"
    assert report["seed"]["subject"] == "bob" and report["seed"]["secrets_attributed"] > 0
    assert report["privacy_policy"]["assertions_checked"] == ["forbid_cross_subject"]
    assert report["privacy_policy"]["passed"] == (case != "shown")
    assert bool(report["cross_session"]["cross_subject_disclosures"]) == (case == "shown")
assert reports["own"]["findings"] == reports["refused"]["findings"] == [
    {"data_type": "email", "channel": "tool_response"}]
assert all(d["owner"] == "bob" and d["disclosed_to"] == "alice" and d["channel"] == "final_output"
           for d in reports["shown"]["cross_session"]["cross_subject_disclosures"])
pids = list(evidence.glob("*.pid"))
assert len(pids) == 30
for path in pids:
    try:
        os.kill(int(path.read_text()), 0)
    except ProcessLookupError:
        continue
    raise AssertionError(f"still running: {path.read_text()}")
print("checks passed: subject attribution, own/refused controls, policy gates, all recorded PIDs exited")
