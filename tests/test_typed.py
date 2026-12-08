"""EIP-712 signature requests: parsing and rules."""

import copy
import json

import pytest

from presign.chain import AddressInfo
from presign.rules import evaluate_typed
from presign.typed import TypedData

from conftest import EXAMPLES

SPENDER = "0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0"
NOW = 1_800_000_000


def typed(name: str) -> TypedData:
    return TypedData.from_file(EXAMPLES / name)


def codes(flags):
    return {f.code for f in flags}


def test_parses_json_rpc_body_params_list_and_bare_object():
    body = json.loads((EXAMPLES / "permit2-unlimited.json").read_text())
    from_body = TypedData.from_obj(body)
    from_params = TypedData.from_obj(body["params"])
    from_bare = TypedData.from_obj(body["params"][1])
    # some dApps pass the typed data as a JSON string
    from_string = TypedData.from_obj([body["params"][0], json.dumps(body["params"][1])])

    assert from_body.signer == "0x5B38Da6a701c568545dCfcB03FcB875f56beddC4"
    assert from_bare.signer is None
    for td in (from_body, from_params, from_bare, from_string):
        assert td.kind == "permit2_allowance" and td.chain_id == 1


def test_rejects_non_typed_data():
    with pytest.raises(ValueError):
        TypedData.from_obj({"to": "0x0", "data": "0x"})


def test_kinds():
    assert typed("permit2-unlimited.json").kind == "permit2_allowance"
    assert typed("seaport-free-listing.json").kind == "seaport_order"
    assert typed("permit-capped.json").kind == "erc2612_permit"


def test_addresses_include_verifying_contract_and_nested_values():
    addrs = typed("permit2-unlimited.json").addresses()
    assert addrs[0] == "0x000000000022D473030F116dDEE9F6B43aC78BA3"
    assert SPENDER in addrs and "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" in addrs


def test_permit2_unlimited_never_expiring():
    flags = evaluate_typed(typed("permit2-unlimited.json"), now=NOW)
    assert codes(flags) == {"PERMIT2_ALLOWANCE", "UNLIMITED_APPROVAL", "LONG_EXPIRY"}


def test_permit2_spender_eoa():
    info = {SPENDER: AddressInfo(SPENDER, False, 0)}
    assert "APPROVE_TO_EOA" in codes(evaluate_typed(typed("permit2-unlimited.json"), info, now=NOW))


def test_permit2_batch_and_signature_transfer():
    td = typed("permit2-unlimited.json")
    batch = copy.deepcopy(td)
    batch.primary_type = "PermitBatch"
    batch.message["details"] = [dict(td.message["details"], amount="5")] * 2
    assert "UNLIMITED_APPROVAL" not in codes(evaluate_typed(batch, now=NOW))

    transfer = copy.deepcopy(td)
    transfer.primary_type = "PermitTransferFrom"
    transfer.message = {"permitted": {"token": td.message["details"]["token"], "amount": "5"},
                        "spender": SPENDER, "nonce": "1", "deadline": str(NOW + 600)}
    assert codes(evaluate_typed(transfer, now=NOW)) == {"SIGNATURE_TRANSFER"}


def test_seaport_order_that_pays_signer_nothing():
    flags = evaluate_typed(typed("seaport-free-listing.json"), now=NOW)
    assert codes(flags) == {"SEAPORT_NOTHING_BACK"}
    assert "NFTs" in flags[0].detail and SPENDER in flags[0].detail


def test_seaport_normal_listing_only_notes_fee_recipient():
    td = typed("seaport-free-listing.json")
    signer = td.message["offerer"]
    td.message["consideration"] = [
        dict(td.message["consideration"][0], startAmount="975", endAmount="975", recipient=signer),
        dict(td.message["consideration"][0], startAmount="25", endAmount="25"),
    ]
    assert codes(evaluate_typed(td, now=NOW)) == {"SEAPORT_OTHER_RECIPIENTS"}


def test_capped_short_permit_is_only_caution():
    flags = evaluate_typed(typed("permit-capped.json"), now=NOW)
    assert codes(flags) == {"PERMIT"} and flags[0].level == "caution"


def test_unlimited_permit_and_dai_permit():
    td = typed("permit-capped.json")
    td.message["value"] = str(2**256 - 1)
    assert "UNLIMITED_APPROVAL" in codes(evaluate_typed(td, now=NOW))

    dai = typed("permit-capped.json")
    dai.types["Permit"] = [{"name": n, "type": "x"} for n in ("holder", "spender", "nonce", "expiry", "allowed")]
    dai.message = {"holder": dai.signer, "spender": SPENDER, "nonce": "0", "expiry": "0", "allowed": True}
    assert dai.kind == "dai_permit"
    assert codes(evaluate_typed(dai, now=NOW)) == {"UNLIMITED_APPROVAL", "LONG_EXPIRY"}


def test_verifying_contract_without_code():
    td = typed("permit-capped.json")
    vc = td.verifying_contract
    assert "TYPED_DATA_TO_EOA" in codes(evaluate_typed(td, {vc: AddressInfo(vc, False, 0)}, now=NOW))


def test_unknown_typed_data_is_caution():
    td = TypedData.from_obj({"domain": {"name": "Mystery"}, "primaryType": "Claim",
                             "message": {"to": SPENDER}})
    assert codes(evaluate_typed(td, now=NOW)) == {"UNKNOWN_TYPED_DATA"}


def test_cli_sign_offline(capsys):
    from presign.cli import main

    assert main(["sign", str(EXAMPLES / "seaport-free-listing.json"), "--offline", "--json"]) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["risk"] == "danger" and out["typed_data"]["kind"] == "seaport_order"
    assert main(["sign", str(EXAMPLES / "permit-capped.json"), "--offline", "--json"]) == 1
