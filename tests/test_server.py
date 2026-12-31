import json
import os
from unittest.mock import MagicMock, patch
from paloalto_mcp.server import TOOLS, handle_rpc_request


def test_panos_mocked():
    assert len(TOOLS) == 4
    os.environ["PANOS_URL"] = "https://fw.example.com"
    os.environ["PANOS_API_KEY"] = "key"
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = b'<response status="success"><result><system><hostname>pa-vm</hostname></system></result></response>'
    with patch("paloalto_mcp.server.urllib.request.urlopen", return_value=mock_resp):
        res = handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "panos_status", "arguments": {}}})
        data = json.loads(res["result"]["content"][0]["text"])
        assert data["status"] == "success"
