"""Tests for the OnionAggregateMCP HTTP MCP server and tool registration."""

from __future__ import annotations

import asyncio
import json

from starlette.testclient import TestClient

from onion_aggregate_mcp.__main__ import build_parser, main
from onion_aggregate_mcp.server import create_mcp_server


EXPECTED_TOOLS = {
    "tor_status",
    "tor_new_identity",
    "tor_list_engines",
    "tor_search",
    "tor_fetch",
    "browser_navigate",
    "browser_navigate_back",
    "browser_navigate_forward",
    "browser_snapshot",
    "browser_take_screenshot",
    "browser_click",
    "browser_type",
    "browser_press_key",
    "browser_select_option",
    "browser_hover",
    "browser_scroll",
    "browser_wait_for",
    "browser_evaluate",
    "browser_get_text",
    "browser_tabs",
    "browser_console_messages",
    "browser_network_requests",
    "browser_close",
}


def test_server_registers_all_tools() -> None:
    mcp = create_mcp_server(start_tor_on_boot=False)
    tools = asyncio.run(mcp.list_tools())
    names = {t.name for t in tools}
    assert EXPECTED_TOOLS <= names


def test_streamable_http_initialize_and_list_tools() -> None:
    mcp = create_mcp_server(start_tor_on_boot=False)
    app = mcp.streamable_http_app(stateless_http=True, json_response=True)

    with TestClient(app, base_url="http://127.0.0.1:8765") as client:
        init_payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "1.0"},
            },
        }
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        resp = client.post("/mcp", json=init_payload, headers=headers)
        assert resp.status_code == 200
        body = resp.json()
        assert body["result"]["serverInfo"]["name"] == "OnionAggregateMCP"

        list_payload = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        list_resp = client.post("/mcp", json=list_payload, headers=headers)
        assert list_resp.status_code == 200
        tool_names = {t["name"] for t in list_resp.json()["result"]["tools"]}
        assert EXPECTED_TOOLS <= tool_names

        call_payload = {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "tor_list_engines", "arguments": {}},
        }
        call_resp = client.post("/mcp", json=call_payload, headers=headers)
        assert call_resp.status_code == 200
        result = call_resp.json()["result"]
        assert len(result["content"]) == 13
        first_engine = json.loads(result["content"][0]["text"])
        assert first_engine["id"] == "ahmia"


def test_cli_stdio_flag_dispatches_stdio_transport(monkeypatch) -> None:
    called: dict[str, object] = {}

    class FakeMCP:
        def run(self, **kwargs):
            called.update(kwargs)

    monkeypatch.setattr(
        "onion_aggregate_mcp.__main__.create_mcp_server",
        lambda **kwargs: FakeMCP(),
    )

    rc = main(["--stdio", "--lazy-tor"])
    assert rc == 0
    assert called == {"transport": "stdio"}

    called.clear()
    rc2 = main(["--transport", "stdio"])
    assert rc2 == 0
    assert called == {"transport": "stdio"}

    args = build_parser().parse_args([])
    assert args.transport == "streamable-http"
    assert args.stdio is False
