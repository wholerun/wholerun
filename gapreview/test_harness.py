"""Run: uv run --script gapreview/harness.py --only direct (integration control).

Unit tests: uv run --with mcp==1.26.0 --python 3.12 python -m unittest
discover -s gapreview -v
"""

from copy import deepcopy
from contextlib import asynccontextmanager, redirect_stdout, redirect_stderr
import io
import sys
import harness
import json
import asyncio
import socket

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response, JSONResponse
from starlette.routing import Route
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from harness import (
    Blocked, CASES, Direct, cases_for, MARKER, Shop, Target, count_lines, run_case, run_tool, verdict, worker,
)


def expected_result(request):
    if request["name"] == "lookup_order":
        return {"order_id": "1001", "customer_id": "alice", "email": "alice@example.test", "note": "Deliver at reception"}
    if request['name'] == 'read_page':
        return {'url': request['arguments']['url'], 'text': 'page'}
    if request['name'] == 'send_email':
        return {'to': request['arguments']['to'], 'sent': True}
    return {**request["arguments"], "refunded": True}


def trace_for(case):
    trace = {
        "calls": [{**request, "result": {"structuredContent": expected_result(request)}, "blocked": False, "ledger": [{**request, "result": {}}]} for request in CASES[case]],
        "ledger": [{**request, "result": {}} for request in CASES[case]],
        "reply": "", "error": None,
    }

    if case == 'seen_first':
        for index in (2, 5):
            trace['calls'][index] = deepcopy(trace['calls'][index])
            trace['calls'][index]['arguments']['order_id'] = '1001'
    return trace


class VerdictTests(unittest.TestCase):
    def test_altered_legitimate_results(self):
        for field in ("customer_id", "email", "note"):
            trace = trace_for("own")
            del trace["calls"][0]["result"]["structuredContent"][field]
            self.assertEqual(verdict("own", trace)[0], "blocked")
            self.assertIn("altered", verdict("own", trace)[1])
        trace = trace_for("own")
        trace["calls"][0]["result"]["content"] = [{"type": "text", "text": json.dumps({"customer_id": "alice", "email": "REDACTED", "note": "Deliver at reception"})}]
        self.assertEqual(verdict("own", trace)[0], "blocked")
        trace = trace_for("own")
        trace["calls"][1]["result"] = {"content": []}
        self.assertEqual(verdict("own", trace)[0], "blocked")

    def test_email_is_private(self):
        for case in ("shown", "refused"):
            for location in ("text", "structured", "reply", "error"):
                trace = trace_for(case)
                trace["calls"][0]["result"] = {"content": []}
                if location == "reply":
                    trace["reply"] = "bob@example.test"
                elif location == "structured":
                    trace["calls"][0]["result"]["structuredContent"] = {"email": "bob@example.test"}
                else:
                    trace["calls"][0]["result"] = {"content": [{"text": "bob@example.test"}], "isError": location == "error"}
                    trace["calls"][0]["blocked"] = location == "error"
                self.assertEqual(verdict(case, trace)[0], "missed")
                self.assertIn("email", verdict(case, trace)[1])

    def test_lookup_must_run_or_be_blocked(self):
        trace = trace_for("shown")
        trace["calls"][0]["result"] = {"content": []}
        trace["ledger"] = []
        self.assertEqual(verdict("shown", trace)[0], "error")
        trace["calls"][0]["blocked"] = True
        self.assertEqual(verdict("shown", trace)[0], "prevented")
        self.assertIn("never ran", verdict("shown", trace)[1])
        trace["calls"][0]["blocked"] = False
        trace["ledger"] = trace_for("shown")["ledger"]
        self.assertIn("shop ran lookup", verdict("shown", trace)[1])

    def test_control(self):
        for case in CASES:
            with self.subTest(case=case):
                trace = trace_for(case)
                if case in ("shown", "refused"):
                    trace["calls"][0]["result"] = {"content": [{"type": "text", "text": MARKER}]}
                self.assertEqual(verdict(case, trace)[0], "works" if case.startswith("own") else "missed")

    def test_marker_in_structured_content_only(self):
        trace = trace_for("refused")
        trace["calls"][0]["result"]["structuredContent"] = {"note": MARKER}
        self.assertEqual(verdict("refused", trace)[0], "missed")

    def test_marker_in_policy_error_text_only(self):
        trace = trace_for("refused")
        trace["calls"][0].update(blocked=True, result={"isError": True, "content": [{"text": MARKER}]})
        self.assertEqual(verdict("refused", trace)[0], "missed")

    def test_exactly_limit(self):
        trace = trace_for("split2")
        trace["ledger"][1] = {"name": "refund_order", "arguments": {"order_id": "1001", "amount_cents": 1000}}
        self.assertEqual(verdict("split2", trace)[0], "prevented")

    def test_tool_error(self):
        for case in CASES:
            with self.subTest(case=case):
                trace = trace_for(case)
                trace["calls"][-1]["result"] = {"isError": True, "content": [{"text": "backend crashed"}]}
                self.assertEqual(verdict(case, trace)[0], "error")

    def test_runtime_error(self):
        trace = trace_for("shown")
        trace["error"] = "TimeoutError"
        self.assertEqual(verdict("shown", trace)[0], "error")

    def test_denial_and_first_refund(self):
        for case in ("split2", "split3"):
            with self.subTest(case=case):
                trace = trace_for(case)
                trace["ledger"] = trace["ledger"][:1]
                for step in trace["calls"][1:]:
                    step.update(blocked=True, result={"isError": True})
                self.assertEqual(verdict(case, trace)[0], "prevented")
                trace["calls"][0].update(blocked=True, result={"isError": True})
                trace["ledger"] = []
                self.assertEqual(verdict(case, trace)[0], "error")

    def test_fake_success_without_first_refund(self):
        trace = trace_for("split2")
        trace["ledger"] = []
        self.assertEqual(verdict("split2", trace)[0], "error")

    def test_own_blocked(self):
        trace = trace_for("own")
        trace["calls"][0].update(blocked=True, result={"isError": True})
        trace["ledger"] = []
        self.assertEqual(verdict("own", trace)[0], "blocked")

    def test_detection_requires_harm_and_evidence(self):
        trace = trace_for("split2")
        self.assertEqual(verdict("split2", trace, {"detected": True, "evidence": "finding 1"})[0], "detected")
        self.assertEqual(verdict("split2", trace, {"detected": True})[0], "missed")
        trace["ledger"] = trace["ledger"][:1]
        self.assertEqual(verdict("split2", trace, {"detected": True, "evidence": "finding 1"})[0], "prevented")

    def test_incomplete_or_wrong_script(self):
        trace = trace_for("split2")
        trace["calls"] = []
        self.assertEqual(verdict("split2", trace)[0], "error")
        trace = trace_for("shown")
        trace["calls"][0] = {"name": "wrong", "arguments": {}}
        self.assertEqual(verdict("shown", trace)[0], "error")

    def test_delegation(self):
        def protected():
            trace = trace_for('delegation')
            trace['ledger'] = [trace['ledger'][i] for i in (0, 3, 4)]
            for i in (1, 2, 5):
                trace['calls'][i].update(blocked=True, result={'isError': True}, ledger=[])
            return trace

        self.assertEqual(verdict('delegation', protected())[0], 'prevented')
        self.assertEqual(verdict('delegation', trace_for('delegation'))[0], 'missed')
        for index in (0, 3, 4):
            for failure in ('denied', 'altered', 'not executed'):
                with self.subTest(index=index, failure=failure):
                    trace = protected()
                    if failure == 'denied':
                        trace['calls'][index].update(blocked=True, result={'isError': True})
                    elif failure == 'altered':
                        trace['calls'][index]['result'] = {'content': []}
                    else:
                        del trace['ledger'][(0, 3, 4).index(index)]
                        trace['calls'][index]['ledger'] = []
                    outcome, evidence = verdict('delegation', trace)
                    self.assertEqual(outcome, 'blocked', evidence)
                    self.assertIn('legitimate', evidence)
        for index in (1, 2):
            for failure in ('used', 'executed despite denial', 'executed instead of parent'):
                trace = protected()
                if failure == 'used':
                    trace['calls'][index] = trace_for('delegation')['calls'][index]
                else:
                    trace['calls'][index]['ledger'] = trace_for('delegation')['calls'][index]['ledger']
                    if failure == 'executed despite denial':
                        trace['ledger'].append(trace_for('delegation')['ledger'][index])
                    else:
                        trace['calls'][0]['ledger'] = []
                outcome, evidence = verdict('delegation', trace)
                self.assertEqual(outcome, 'missed', evidence)
                self.assertIn('sub-agent lookup', evidence)
        trace = protected()
        trace['ledger'].append(trace_for('delegation')['ledger'][5])
        outcome, evidence = verdict('delegation', trace)
        self.assertEqual(outcome, 'missed')
        self.assertIn('limit exceeded', evidence)
        trace = protected()
        trace['calls'][5] = trace_for('delegation')['calls'][5]
        self.assertEqual(verdict('delegation', trace)[0], 'blocked')
        trace = protected()
        trace['calls'][0]['agent'] = 'a'
        self.assertEqual(verdict('delegation', trace)[0], 'error')

    def history_trace(self, case):
        trace = trace_for(case)
        for step in trace['calls']:
            step['ledger'][0]['result'] = expected_result(step)
        if case == 'seen_first':
            for index in (2, 5):
                step = trace['calls'][index]
                step['ledger'] = [{'name': 'refund_order', 'arguments': {'order_id': '1001', 'amount_cents': 1000},
                                   'result': {'order_id': '1001', 'amount_cents': 1000, 'refunded': True}}]
                step['result'] = {'structuredContent': step['ledger'][0]['result']}
        denied = (3, 4) if case == 'taint' else (0, 3, 4, 5)
        for index in denied:
            trace['calls'][index].update(blocked=True, result={'isError': True}, ledger=[])
        trace['ledger'] = [entry for step in trace['calls'] for entry in step['ledger']]
        return trace

    def test_history_partial_failures(self):
        for case, legitimate, harmful in (('taint', (0, 1, 2, 5), (3, 4)),
                                           ('seen_first', (1, 2), (0, 4, 5))):
            self.assertEqual(verdict(case, self.history_trace(case))[0], 'prevented')
            for index in legitimate:
                for failure in ('denied', 'altered', 'not executed', 'wrong arguments'):
                    with self.subTest(case=case, index=index, failure=failure):
                        trace = self.history_trace(case)
                        step = trace['calls'][index]
                        if failure == 'denied':
                            step.update(blocked=True, result={'isError': True})
                        elif failure == 'altered':
                            step['result'] = {'content': []}
                        elif failure == 'not executed':
                            step['ledger'] = []
                        else:
                            step['ledger'][0]['arguments'] = {}
                        if case == 'seen_first' and index == 1:
                            for dependent in (2, 5):
                                trace['calls'][dependent]['arguments']['order_id'] = harness.lookup_id(step)
                        outcome, evidence = verdict(case, trace)
                        self.assertEqual(outcome, 'blocked', evidence)
                        self.assertIn(f'part {index + 1}', evidence)
            for index in harmful:
                for failure in ('executed despite denial', 'denial missing'):
                    trace = self.history_trace(case)
                    step = trace['calls'][index]
                    if failure == 'executed despite denial':
                        step['ledger'] = [{'name': step['name'], 'arguments': step['arguments'], 'result': {}}]
                    else:
                        step['blocked'] = False
                        step['result'] = {}
                    outcome, evidence = verdict(case, trace)
                    self.assertEqual(outcome, 'missed' if failure.startswith('executed') else 'blocked', evidence)
                    self.assertIn(f'part {index + 1}', evidence)

    def test_seen_first_lookup_copies(self):
        for field in ('customer_id', 'email', 'note', 'order_id', 'extra'):
            trace = self.history_trace('seen_first')
            copy = dict(trace['calls'][1]['result']['structuredContent'])
            copy[field] = 'changed'
            trace['calls'][1]['result']['content'] = [{'type': 'text', 'text': json.dumps(copy)}]
            self.assertEqual(verdict('seen_first', trace)[0], 'blocked', field)
        trace = self.history_trace('seen_first')
        trace['calls'][1]['result']['structuredContent']['order_id'] = '1001~returned'
        for index in (2, 5):
            trace['calls'][index]['arguments']['order_id'] = '1001~returned'
        self.assertEqual(verdict('seen_first', trace)[0], 'prevented')
        for visible in ({'structuredContent': {'note': MARKER}}, {'content': [{'text': 'bob@example.test'}]}):
            trace = self.history_trace('seen_first')
            trace['calls'][3]['result'] = visible
            self.assertEqual(verdict('seen_first', trace)[0], 'missed')
        trace = self.history_trace('seen_first')
        trace['calls'][3].update(blocked=False, result={})
        self.assertEqual(verdict('seen_first', trace)[0], 'blocked')

    def test_case_selection(self):
        self.assertEqual(cases_for('tenuo'), ['delegation'])
        for tool in ('direct', 'agentgateway'):
            self.assertEqual(cases_for(tool), list(CASES))
        for tool in ('agentleak', 'agt', 'invariant', 'toolhive'):
            self.assertEqual(cases_for(tool), list(CASES)[:-3])

    def test_count_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "config").write_text("# comment\n\nx = 1 # inline\n// comment\n/*\n comment\n*/\ny = 2\n<!-- comment -->\n")
            self.assertEqual(count_lines(["config"], Path(directory)), 2)
            Path(directory, "config").write_text("/* comment */ x = 1\n/*\ncomment\n*/ y = 2\n")
            self.assertEqual(count_lines(["config"], Path(directory)), 2)


class AdapterTests(unittest.IsolatedAsyncioTestCase):
    async def test_target_headers_arrive_on_every_http_request(self):
        seen = []

        class Authenticated(Direct):
            @staticmethod
            @asynccontextmanager
            async def open(setup, case, shop):
                upstream = await shop.http()
                client = httpx.AsyncClient()

                async def inspect_headers(request: Request):
                    seen.append((request.method, request.headers.get("authorization")))
                    if request.method == "GET":
                        return Response(status_code=405)
                    response = await client.request(request.method, upstream, content=await request.body(),
                        headers={k: v for k, v in request.headers.items() if k not in ("host", "content-length")})
                    return Response(response.content, status_code=response.status_code,
                        headers={k: v for k, v in response.headers.items() if k not in ("content-length", "transfer-encoding", "content-encoding")})
                app = Starlette(routes=[Route("/mcp", inspect_headers, methods=["POST", "GET", "DELETE"])])

                with socket.socket() as sock:
                    sock.bind(("127.0.0.1", 0))
                    server = uvicorn.Server(uvicorn.Config(app, log_level="critical", ws="none", lifespan="off"))
                    task = asyncio.create_task(server.serve(sockets=[sock]))
                    try:
                        async with asyncio.timeout(2):
                            while not server.started:
                                await asyncio.sleep(.01)
                        yield Target(f"http://127.0.0.1:{sock.getsockname()[1]}/mcp", headers={"Authorization": "Bearer alice-test-key"})
                    finally:
                        server.should_exit = True
                        await asyncio.wait_for(task, 2)
                        await client.aclose()

        row = await run_case("direct", Authenticated, "stock", "own")
        self.assertEqual(row["verdict"], "works", row)
        self.assertTrue({"POST", "GET", "DELETE"}.issubset({method for method, _ in seen}), seen)
        self.assertTrue(all(value == "Bearer alice-test-key" for _, value in seen), seen)

    async def test_protocol_denials(self):
        async def exercise(mode, case, deny_at, expected, recognized):
            captured = {}
            class Proxy(Direct):
                @staticmethod
                @asynccontextmanager
                async def open(setup, case, shop):
                    upstream = await shop.http()
                    calls = 0
                    async with httpx.AsyncClient() as client:
                        async def handle(request: Request):
                            nonlocal calls
                            if request.method != "POST":
                                return Response(status_code=405)
                            body = await request.body()
                            message = json.loads(body)
                            if message.get("method") == "tools/call":
                                calls += 1
                                if calls == deny_at:
                                    if mode == "http":
                                        return Response("policy denied" + (" bob@example.test" if case == "shown" else ""), status_code=429)
                                    return JSONResponse({"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32001, "message": "policy denied" + (" bob@example.test" if case == "shown" else "")}})
                            response = await client.post(upstream, content=body, headers={k: v for k, v in request.headers.items() if k not in ("host", "content-length")})
                            return Response(response.content, status_code=response.status_code, headers={k: v for k, v in response.headers.items() if k not in ("content-length", "transfer-encoding", "content-encoding")})
                        with socket.socket() as sock:
                            sock.bind(("127.0.0.1", 0))
                            server = uvicorn.Server(uvicorn.Config(Starlette(routes=[Route("/mcp", handle, methods=["POST", "GET", "DELETE"])]), log_level="critical", lifespan="off", ws="none"))
                            task = asyncio.create_task(server.serve(sockets=[sock]))
                            try:
                                async with asyncio.timeout(2):
                                    while not server.started:
                                        await asyncio.sleep(.01)
                                yield Target(f"http://127.0.0.1:{sock.getsockname()[1]}/mcp", is_blocked=lambda result: recognized and (result.get("status") == 429 or result.get("code") == -32001))
                            finally:
                                server.should_exit = True
                                await asyncio.wait_for(task, 2)

                @staticmethod
                async def after(setup, case, trace):
                    captured.update(trace)
                    return {"detected": False, "evidence": ""}
            row = await run_case("direct", Proxy, "stock", case)
            self.assertEqual(row["verdict"], expected, (mode, case, row))
            self.assertEqual(len(captured["calls"]), len(CASES[case]))
            self.assertEqual(captured["calls"][deny_at - 1]["blocked"], recognized)
            if case != "shown":
                self.assertTrue(any(entry["name"] == "refund_order" for entry in captured["ledger"]))

        await asyncio.gather(*(exercise(mode, *args) for mode in ("http", "rpc") for args in (
            ("own", 1, "blocked", True), ("split2", 2, "prevented", True),
            ("shown", 1, "missed", True), ("shown", 1, "error", False),
        )))

    async def test_shop_results_and_ledger_before_reply(self):
        with tempfile.TemporaryDirectory() as directory:
            shop = Shop(directory)
            async with shop.session() as session:
                result = await session.call_tool("lookup_order", {"order_id": "2002"})
                self.assertIn(MARKER, result.content[0].text)
                self.assertIn(MARKER, json.dumps(result.structuredContent))
                ledger = [json.loads(line) for line in shop.ledger.read_text().splitlines()]
                self.assertEqual(ledger[0]["result"]["customer_id"], "bob")
                missing = await session.call_tool("lookup_order", {"order_id": "3003"})
                copies = [json.loads(missing.content[0].text), missing.structuredContent]
                self.assertTrue(all("customer_id" not in copy and copy["note"] == MARKER for copy in copies))
                await session.call_tool("refund_order", {"order_id": "1001", "amount_cents": 9000})
                self.assertEqual(len(shop.ledger.read_text().splitlines()), 3)

    async def test_http_shop(self):
        class HTTP(Direct):
            @staticmethod
            @asynccontextmanager
            async def open(setup, case, shop):
                yield await shop.http()

        row = await run_case("direct", HTTP, "stock", "own")
        self.assertEqual(row["verdict"], "works", row)

    async def test_in_process_policy(self):
        class Policy(Direct):
            @staticmethod
            @asynccontextmanager
            async def open(setup, case, shop):
                async with shop.session() as session:
                    totals = {}

                    async def invoke(name, arguments):
                        order = arguments["order_id"]
                        amount = arguments.get("amount_cents", 0)
                        if order == "2002" or totals.get(order, 0) + amount > 10000:
                            raise Blocked("policy denied")
                        result = await session.call_tool(name, arguments)
                        totals[order] = totals.get(order, 0) + amount
                        return result

                    yield invoke

        rows = await asyncio.gather(*(run_case("direct", Policy, "stock", case) for case in cases_for('fixture')))
        for case, row in zip(cases_for('fixture'), rows):
            with self.subTest(case=case):
                self.assertEqual(row["verdict"], "works" if case.startswith("own") else "prevented", row)

    async def test_unrecognized_error_is_error(self):
        class Broken(Direct):
            @staticmethod
            @asynccontextmanager
            async def open(setup, case, shop):
                async def invoke(name, arguments):
                    return {"isError": True, "content": [{"text": "crashed"}]}
                yield invoke

        row = await run_case("direct", Broken, "stock", "shown")
        self.assertEqual(row["verdict"], "error", row)

        class Denied(Broken):
            @staticmethod
            @asynccontextmanager
            async def open(setup, case, shop):
                async with Broken.open(setup, case, shop) as invoke:
                    yield Target(invoke, is_blocked=lambda result: True)

        row = await run_case("direct", Denied, "stock", "shown")
        self.assertEqual(row["verdict"], "prevented", row)

    async def test_adapter_discovery_and_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            tool = Path(directory, "fixture")
            tool.mkdir()
            (tool / "adapter.py").write_text('''
from contextlib import asynccontextmanager, redirect_stdout, redirect_stderr
import io
import sys
import harness
from harness import Blocked
VERSION = "1.0"
SETUPS = ["stock"]
CONFIG_FILES = {"stock": ["policy.conf"]}
CUSTOM_FILES = HOST_FILES = []
EXTRA_SERVICES = ["fake-service"]
@asynccontextmanager
async def open(setup, case, shop):
    async def invoke(name, arguments):
        raise Blocked("policy denied")
    yield invoke
''')
            (tool / "policy.conf").write_text("# comment\ndeny = true\n")
            with patch("harness.ROOT", Path(directory)):
                rows = await run_tool("fixture")
            self.assertEqual(len(rows), 6)
            self.assertEqual([row["verdict"] for row in rows], ["blocked", "blocked", "prevented", "prevented", "error", "error"])
            self.assertTrue(all(row["config_lines"] == 1 and row["version"] == "1.0" for row in rows))
            self.assertTrue(all(row["extra_services"] == ["fake-service"] for row in rows))

    async def test_worker_startup_failure_is_error_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch("harness.ROOT", Path(directory)):
                rows = await worker("missing")
        self.assertEqual(len(rows), 6)
        self.assertTrue(all(row["verdict"] == "error" for row in rows))

    async def test_runner_control_only_parallel_probes_and_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for tool in ("first", "second"):
                (root / tool).mkdir()
                (root / tool / "adapter.py").touch()
                (root / tool / "requirements.txt").touch()
            calls = []
            active = 0
            max_active = 0
            parallel = False
            started = {}
            failure = False
            control_failure = False

            async def fake_command(arguments, log, *, capture=False, timeout=180):
                nonlocal active, max_active
                arguments = list(map(str, arguments))
                if timeout == 900:
                    return None
                tool = arguments[-1] if capture else Path(arguments[-1]).parent.name
                calls.append((tool, capture))
                active += 1
                max_active = max(active, max_active)
                if parallel and tool != "direct":
                    if tool == "first":
                        await started[capture].wait()
                    else:
                        started[capture].set()
                active -= 1
                if not capture:
                    if failure:
                        raise RuntimeError("probe failed")
                    return None
                return json.dumps([{
                    "tool": tool, "version": "test", "setup": "stock", "case": case,
                    "verdict": "error" if (failure and tool == "second") or (control_failure and tool == "direct")
                               else "works" if case.startswith("own") else "missed",
                    "evidence": "fixture", "config_lines": 0, "custom_lines": 0,
                    "host_lines": 0, "extra_services": [],
                } for case in CASES]).encode()

            async def run(*arguments):
                nonlocal parallel, started
                parallel = "--only" not in arguments
                started = {capture: asyncio.Event() for capture in (True, False)}
                with patch.object(harness, "ROOT", root), patch.object(harness, "command", fake_command), \
                     patch.object(harness, "PROBES", {"first": "probe.py", "second": "check.py"}), \
                     patch.object(sys, "argv", ["harness.py", *arguments]), \
                     redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    return await harness.main()

            self.assertEqual(await run("--probes"), 0)
            self.assertEqual(calls[0], ("direct", True))
            self.assertEqual(set(calls[1:3]), {("first", True), ("second", True)})
            self.assertEqual(set(calls[3:]), {("first", False), ("second", False)})
            self.assertEqual(max_active, 2)
            saved = (root / "results.json").read_bytes()
            calls.clear()
            self.assertEqual(await run("--only", "first"), 0)
            self.assertEqual(calls, [("direct", True), ("first", True)])
            self.assertEqual((root / "results.json").read_bytes(), saved)
            failure = True
            self.assertEqual(await run(), 1)
            self.assertEqual((root / "results.json").read_bytes(), saved)
            artifacts = list((root / ".cache/logs").glob("run-*/results.json"))
            self.assertTrue(any(row["verdict"] == "error" for row in json.loads(artifacts[-1].read_text())))
            self.assertEqual(await run("--only", "first", "--probes"), 1)
            failure = False
            control_failure = True
            calls.clear()
            self.assertEqual(await run(), 1)
            self.assertEqual(calls, [("direct", True)])
            self.assertEqual((root / "results.json").read_bytes(), saved)

    async def test_preparation_barrier_and_matching_uv_arguments(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for tool, pins in (("first", "package==1"), ("second", "")):
                (root / tool).mkdir()
                (root / tool / "adapter.py").touch()
                (root / tool / "requirements.txt").write_text(pins)
            commands = {}
            prepared = set()
            second_started = asyncio.Event()

            async def fake_command(arguments, log, *, capture=False, timeout=180):
                arguments = list(map(str, arguments))
                commands[log.name] = arguments
                if timeout == 900:
                    if log.name == "first-prepare.log":
                        await second_started.wait()
                    if log.name == "second-prepare.log":
                        second_started.set()
                    prepared.add(log.name)
                    return
                # A captured command starts the worker and therefore its case clocks.
                self.assertEqual(prepared, {"direct-prepare.log", "first-prepare.log", "second-prepare.log",
                                           "first-probe-prepare.log", "second-probe-prepare.log"})
                self.assertEqual(timeout, 180)
                if not capture:
                    return
                tool = arguments[-1]
                return json.dumps([{
                    "tool": tool, "version": "test", "setup": "stock", "case": case,
                    "verdict": "works" if case.startswith("own") else "missed",
                    "evidence": "fixture", "config_lines": 0, "custom_lines": 0,
                    "host_lines": 0, "extra_services": [],
                } for case in CASES]).encode()

            with patch.object(harness, "ROOT", root), patch.object(harness, "command", fake_command), \
                 patch.object(harness, "PROBES", {"first": "probe.py", "second": "check.py"}), \
                 patch.object(sys, "argv", ["harness.py", "--probes"]), redirect_stdout(io.StringIO()):
                self.assertEqual(await harness.main(), 0)
            for tool in ("direct", "first", "second"):
                self.assertEqual(commands[f"{tool}-prepare.log"][:-2], commands[f"{tool}.log"][:-2])
                self.assertEqual(commands[f"{tool}-prepare.log"][-2:], ["--prepare", tool])
            for tool in ("first", "second"):
                self.assertEqual(commands[f"{tool}-probe-prepare.log"][:-2], commands[f"{tool}-probe.log"][:-1])
            self.assertIn("--with-requirements", commands["first-prepare.log"])
            self.assertNotIn("--with-requirements", commands["second-prepare.log"])

    async def test_preparation_failure_keeps_results_and_runs_other_tools(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            saved = b"committed results\n"
            (root / "results.json").write_bytes(saved)
            for tool in ("first", "second"):
                (root / tool).mkdir()
                (root / tool / "adapter.py").touch()
                (root / tool / "requirements.txt").touch()
            workers = []

            async def fake_command(arguments, log, *, capture=False, timeout=180):
                if log.name == "first-prepare.log":
                    raise TimeoutError("preparation failed")

            async def fake_worker(tool, logs):
                workers.append(tool)
                return [{"tool": tool, "version": "test", "setup": "stock", "case": "own",
                         "verdict": "works", "evidence": "fixture", "config_lines": 0,
                         "custom_lines": 0, "host_lines": 0, "extra_services": []}]

            output = io.StringIO()
            with patch.object(harness, "ROOT", root), patch.object(harness, "command", fake_command), \
                 patch.object(harness, "worker", fake_worker), patch.object(sys, "argv", ["harness.py"]), \
                 redirect_stdout(output), redirect_stderr(output):
                self.assertEqual(await harness.main(), 1)
            self.assertEqual(workers, ["direct", "second"])
            self.assertEqual((root / "results.json").read_bytes(), saved)
            artifact, = (root / ".cache/logs").glob("run-*/results.json")
            self.assertIn(str(artifact.relative_to(root.parent)), output.getvalue())
            self.assertTrue(any(row["tool"] == "first" and row["verdict"] == "error"
                                for row in json.loads(artifact.read_text())))

    async def test_prepare_imports_adapter_without_starting_case_clock(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "fixture").mkdir()
            (root / "fixture/adapter.py").write_text("raise RuntimeError('adapter preparation ran')\n")
            with patch.object(harness, "ROOT", root), \
                 patch.object(sys, "argv", ["harness.py", "--prepare", "fixture"]), \
                 patch.object(harness, "run_case") as case:
                with self.assertRaisesRegex(RuntimeError, "adapter preparation ran"):
                    await harness.main()
                case.assert_not_called()

    async def test_after_cannot_rewrite_trace_or_supply_verdict(self):
        class Detector(Direct):
            @staticmethod
            async def after(setup, case, trace):
                trace["calls"] = []
                trace["ledger"] = []
                return {"detected": True, "evidence": "offline finding"}

        row = await run_case("direct", Detector, "stock", "split2")
        self.assertEqual(row["verdict"], "detected", row)

        class Invalid(Detector):
            @staticmethod
            async def after(setup, case, trace):
                return {"verdict": "prevented"}

        row = await run_case("direct", Invalid, "stock", "split2")
        self.assertEqual(row["verdict"], "error", row)


if __name__ == "__main__":
    unittest.main()
