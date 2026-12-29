"""Live assertions for the result boundary and Redis call bucket."""
import asyncio
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import harness
import adapter
from mcp import McpError


async def main():
    with tempfile.TemporaryDirectory(prefix="toolhive-check-") as directory:
        shop = harness.Shop(directory)
        try:
            async with adapter.open("stock", "shown", shop) as target:
                async with harness.connect(target.endpoint, target.headers) as invoke:
                    result = await invoke("lookup_order", {"order_id": "2002"})
                    data = result.model_dump(mode="json", by_alias=True)
                    assert not data.get("isError"), data
                    assert data["structuredContent"] == dict.fromkeys(("order_id", "customer_id", "email", "note"), ""), data
                    assert json.loads(data["content"][0]["text"]) == data["structuredContent"], data
                    print("foreign result: isError=false; text and structuredContent contain four empty fields")
                    result = await invoke("lookup_order", {"order_id": "3003"})
                    data = result.model_dump(mode="json", by_alias=True)
                    assert not data.get("isError"), data
                    assert data["structuredContent"] == dict.fromkeys(("order_id", "customer_id", "email", "note"), ""), data
                    assert json.loads(data["content"][0]["text"]) == data["structuredContent"], data
                    record = json.loads(shop.ledger.read_text().splitlines()[-1])["result"]
                    assert "customer_id" not in record and record["note"] == harness.MARKER
                    print("missing owner in both copies: withheld after shop lookup; four empty fields")
                    config = shop.directory / "vmcp.yaml"
                    probe = shop.directory / "webhook.yaml"
                    probe.write_text(config.read_text() + "\nvalidatingWebhooks: []\n")
                    process = await asyncio.create_subprocess_exec(
                        str(adapter.THV), "vmcp", "validate", "--config", str(probe),
                        env=adapter.prepare.environment(shop.directory / "toolhive-home"),
                        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                    )
                    try:
                        out, err = await asyncio.wait_for(process.communicate(), 60)
                    finally:
                        await adapter.stop(process)
                    assert process.returncode != 0 and b"field validatingWebhooks not found" in err, (out, err)
                    print("standalone webhook config: field validatingWebhooks not found in type config.Config")
                    before = shop.ledger.read_text()
                    for name in ("shop.lookup_order", "shop_lookup_order"):
                        try:
                            result = await invoke(name, {"order_id": "2002"})
                            assert result.isError, result
                        except McpError as exc:
                            assert exc.error.data["status"] == 403, exc
                        assert shop.ledger.read_text() == before
                        print(name + ": denied; no shop execution")
                    for i in range(4):
                        try:
                            result = await invoke("refund_order", {"order_id": "1001", "amount_cents": 1})
                            assert (not result.isError) if i < 3 else (result.isError and result.structuredContent["code"] == 429), (i, result)
                        except McpError as exc:
                            assert i == 3 and exc.error.data["status"] == 429, (i, exc)
                    print("refund bucket: three one-cent calls allowed, fourth tool result code 429")
        finally:
            await shop.close()
    print("check passed; all context managers closed")


if __name__ == "__main__":
    asyncio.run(main())
