import json
from pathlib import Path

import pytest

from presign.tx import Tx

EXAMPLES = Path(__file__).parent.parent / "examples"


@pytest.fixture
def load():
    def _load(name: str) -> Tx:
        return Tx.from_file(EXAMPLES / name)
    return _load


def rpc_transport(code_by_address: dict[str, str], calls: dict[tuple[str, str], str] | None = None):
    """httpx transport that fakes eth_getCode / eth_call."""
    import httpx

    calls = calls or {}

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        method, params = body["method"], body["params"]
        if method == "eth_getCode":
            result = code_by_address.get(params[0], "0x")
        elif method == "eth_call":
            result = calls.get((params[0]["to"], params[0]["data"]), "0x")
        else:
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "error": "unsupported"})
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": result})

    return httpx.MockTransport(handler)
