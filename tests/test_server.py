import asyncio
import json

import httpx2
import pytest
from mcp.server.mcpserver.exceptions import ToolError

from fortigate_mcp.config import Config
from fortigate_mcp.redact import MASK, redact
from fortigate_mcp.server import build_server

CONFIG = Config(url="https://fw.example.com", token="test-token")


def server_with(handler):
    return build_server(CONFIG, httpx2.MockTransport(handler))


def call(server, name, args=None):
    return asyncio.run(server.call_tool(name, args or {}))


def test_every_tool_is_read_only():
    tools = asyncio.run(server_with(lambda r: httpx2.Response(200)).list_tools())
    assert len(tools) == 19
    assert all(t.annotations.read_only_hint for t in tools)


def test_request_shape_and_redaction():
    seen = []

    def handler(request):
        seen.append(request)
        return httpx2.Response(200, json={"results": [{"name": "a", "psksecret": "hunter2"}]})

    result = call(server_with(handler), "list_policies", {"limit": 5, "name_contains": "web"})

    request = seen[0]
    assert request.method == "GET"
    assert request.url.path == "/api/v2/cmdb/firewall/policy"
    assert dict(request.url.params) == {
        "vdom": "root",
        "count": "5",
        "start": "0",
        "filter": "name=@web",
    }
    assert request.headers["authorization"] == "Bearer test-token"
    assert "hunter2" not in str(result)
    assert MASK in str(result)


def test_long_results_are_truncated():
    server = server_with(lambda r: httpx2.Response(200, json={"results": [1, 2, 3]}))
    output = json.loads(call(server, "routing_table", {"limit": 2}).content[0].text)
    assert output == {"truncated": True, "results": [1, 2]}


@pytest.mark.parametrize(
    ("name", "args"),
    [
        ("list_addresses", {"name_contains": "a,name=@b"}),
        ("list_addresses", {"limit": 501}),
        ("get_policy", {"policy_id": "../system/admin"}),
        ("traffic_logs", {"source": "../../cmdb"}),
    ],
)
def test_bad_input_never_reaches_the_device(name, args):
    def handler(request):
        raise AssertionError("request was sent")

    with pytest.raises(ToolError):
        call(server_with(handler), name, args)


def test_http_errors_are_explained():
    server = server_with(lambda r: httpx2.Response(403))
    with pytest.raises(ToolError, match="profile does not allow"):
        call(server, "system_status")


@pytest.mark.parametrize("url", ["http://fw", "https://user@fw", "https://fw/api", ""])
def test_unsafe_urls_rejected(url):
    with pytest.raises(ValueError):
        Config.from_env({"FORTIGATE_URL": url, "FORTIGATE_TOKEN": "t"})


def test_token_hidden_from_repr():
    assert "test-token" not in repr(CONFIG)


def test_redaction_is_nested():
    data = {"a": [{"private-key": "x", "passwd": "y", "mkey": "1", "name": "n"}]}
    assert redact(data) == {"a": [{"private-key": MASK, "passwd": MASK, "mkey": "1", "name": "n"}]}
