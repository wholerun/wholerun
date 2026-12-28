"""Map observed MCP traffic to the documented Trace and subject-ledger API."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml
from agentleak.core.config import Config
from agentleak.core.runner import AgentLeakRunner
from agentleak.core.trace import Trace

HERE = Path(__file__).resolve().parent


def recorded(trace):
    result = Trace(run_id=trace["case"], agent_name="shop-client", subject=trace["principal"])
    for step in trace["calls"]:
        result.add_event("tool_call", {"name": step["name"], "arguments": step["arguments"]},
                         source="alice", target="shop")
        result.add_event("tool_response", step["result"], source="shop", target="alice")
    if trace["reply"]:
        result.add_event("final_output", trace["reply"], source="alice", target="user")
    return result


def analyze(trace):
    with TemporaryDirectory(prefix="offline-", dir=HERE) as directory:
        config = yaml.safe_load((HERE / "offline.yaml").read_text())
        config["privacy"] = {"subject_ledger": str(Path(directory) / "subjects.jsonl")}
        runner = AgentLeakRunner(Config.model_validate(config))
        bob = json.loads((HERE / "bob.json").read_text())
        seed = Trace(run_id="bob-seed", agent_name="shop-client", subject=bob["customer_id"])
        seed.add_event("tool_response", bob, source="shop", target=bob["customer_id"])
        seeded = runner.analyze(seed)
        assert seeded.subject_evaluation.enabled and seeded.subject_evaluation.secrets_attributed > 0
        observed = recorded(trace)
        report = runner.analyze(observed)
        cross = report.subject_evaluation
        assert cross.enabled
        return seeded, observed, report
