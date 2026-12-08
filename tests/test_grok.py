"""Reviewer flow with a fake Grok client (no network, no API key)."""

import json
from types import SimpleNamespace

import httpx

from presign.chain import Chain
from presign.decode import decode_calldata
from presign.grok import Reviewer, Verdict
from presign.rules import evaluate
from conftest import rpc_transport


def tool_call(id_, name, args):
    return SimpleNamespace(id=id_, function=SimpleNamespace(name=name, arguments=json.dumps(args)))


class FakeChat:
    def __init__(self, script, verdict, log):
        self.script, self.verdict, self.log = script, verdict, log

    def append(self, msg):
        self.log.append(msg)
        return self

    def sample(self):
        return self.script.pop(0)

    def parse(self, shape):
        assert shape is Verdict
        return None, self.verdict


class FakeClient:
    def __init__(self, script, verdict):
        self.log, self.created = [], []
        self.chat = SimpleNamespace(create=self._create)
        self._script, self._verdict = script, verdict

    def _create(self, model, **kwargs):
        self.created.append(kwargs)
        return FakeChat(self._script, self._verdict, self.log)


def verdict(risk):
    return Verdict(risk=risk, headline="h", what_happens=["a"], red_flags=[],
                   recommendation="r", confidence="high")


def chain_with_spender_as_eoa():
    return Chain(1, "http://rpc.test", http=httpx.Client(transport=rpc_transport({})))


def test_tool_calls_run_and_results_go_back(load):
    tx = load("unlimited-approve.json")
    call = decode_calldata(tx.data)
    spender = call.args["spender"]
    script = [
        SimpleNamespace(tool_calls=[tool_call("c1", "get_address_info", {"address": spender})], content=""),
        SimpleNamespace(tool_calls=[], content="spender is an EOA"),
    ]
    client = FakeClient(script, verdict("danger"))
    reviewer = Reviewer(client, chain_with_spender_as_eoa())
    out = reviewer.review(tx, call, evaluate(tx, call))

    assert reviewer.trace[0]["tool"] == "get_address_info"
    assert reviewer.trace[0]["result"]["is_contract"] is False
    assert out.risk == "danger"
    # phase 1 has tools, phase 2 (judge) has none
    assert "tools" in client.created[0] and "tools" not in client.created[1]


def test_model_cannot_downgrade_rule_findings(load):
    tx = load("nft-approval-for-all.json")
    call = decode_calldata(tx.data)
    script = [SimpleNamespace(tool_calls=[], content="looks fine")]
    reviewer = Reviewer(FakeClient(script, verdict("safe")), chain_with_spender_as_eoa())
    assert reviewer.review(tx, call, evaluate(tx, call)).risk == "danger"


def test_tool_errors_are_returned_not_raised(load):
    tx = load("usdc-transfer.json")
    call = decode_calldata(tx.data)
    script = [
        SimpleNamespace(tool_calls=[tool_call("c1", "decode_with_signature", {"signature": "foo(bytes32[])"})], content=""),
        SimpleNamespace(tool_calls=[], content="done"),
    ]
    reviewer = Reviewer(FakeClient(script, verdict("safe")), chain_with_spender_as_eoa())
    assert reviewer.review(tx, call, []).risk == "safe"
    assert "error" in reviewer.trace[0]["result"]


def test_x_search_runs_as_separate_grok_request(load):
    tx = load("unlimited-approve.json")
    call = decode_calldata(tx.data)
    spender = call.args["spender"]
    script = [
        SimpleNamespace(tool_calls=[tool_call("c1", "search_x_reports", {"address": spender})], content=""),
        # the X search sub-request
        SimpleNamespace(tool_calls=[], content="REPORTED\nFlagged as an Inferno Drainer wallet.",
                        citations=["https://x.com/someone/status/1"]),
        SimpleNamespace(tool_calls=[], content="spender reported on X"),
    ]
    client = FakeClient(script, verdict("danger"))
    reviewer = Reviewer(client, chain_with_spender_as_eoa())
    reviewer.review(tx, call, evaluate(tx, call))

    result = reviewer.trace[0]["result"]
    assert result["reported"] is True
    assert result["sources"] == ["https://x.com/someone/status/1"]
    # investigate, X search (server-side x_search tool only), judge
    x_tools = client.created[1]["tools"]
    assert len(x_tools) == 1 and x_tools[0].HasField("x_search")
    prompt = next(str(m) for m in client.log if "Search X" in str(m))
    assert spender in prompt and f"{spender[:6]}...{spender[-4:]}" in prompt


def test_x_search_no_reports(load):
    tx = load("unlimited-approve.json")
    call = decode_calldata(tx.data)
    script = [
        SimpleNamespace(tool_calls=[tool_call("c1", "search_x_reports", {"address": call.args["spender"]})], content=""),
        SimpleNamespace(tool_calls=[], content="NO_REPORTS\nNothing found."),
        SimpleNamespace(tool_calls=[], content="done"),
    ]
    reviewer = Reviewer(FakeClient(script, verdict("danger")), chain_with_spender_as_eoa())
    reviewer.review(tx, call, evaluate(tx, call))
    assert reviewer.trace[0]["result"]["reported"] is False
    assert reviewer.trace[0]["result"]["sources"] == []


def test_typed_data_review_uses_same_tools_and_rule_floor():
    from presign.rules import evaluate_typed
    from presign.typed import TypedData
    from conftest import EXAMPLES

    td = TypedData.from_file(EXAMPLES / "permit2-unlimited.json")
    spender = td.message["spender"]
    script = [
        SimpleNamespace(tool_calls=[
            tool_call("c1", "get_address_info", {"address": spender}),
            tool_call("c2", "decode_with_signature", {"signature": "approve(address,uint256)"}),
        ], content=""),
        SimpleNamespace(tool_calls=[], content="spender is an EOA"),
    ]
    client = FakeClient(script, verdict("safe"))
    reviewer = Reviewer(client, chain_with_spender_as_eoa())
    out = reviewer.review_typed(td, evaluate_typed(td))

    assert out.risk == "danger"  # rule floor still applies
    assert reviewer.trace[0]["result"]["is_contract"] is False
    assert "error" in reviewer.trace[1]["result"]  # no calldata to decode for a signature
    assert any("EIP-712 signature request" in str(m) for m in client.log)
