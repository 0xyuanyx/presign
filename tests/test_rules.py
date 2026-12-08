from presign.chain import AddressInfo
from presign.decode import decode_calldata
from presign.rules import evaluate
from presign.tx import Tx

SPENDER = "0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0"


def codes(flags):
    return {f.code for f in flags}


def test_unlimited_approval_is_danger(load):
    tx = load("unlimited-approve.json")
    flags = evaluate(tx, decode_calldata(tx.data))
    assert codes(flags) == {"UNLIMITED_APPROVAL"}
    assert flags[0].level == "danger"


def test_approval_to_plain_account_is_flagged(load):
    tx = load("unlimited-approve.json")
    info = {
        tx.to: AddressInfo(tx.to, True, 100, "USD Coin", "USDC", 6),
        SPENDER: AddressInfo(SPENDER, False, 0),
    }
    assert "APPROVE_TO_EOA" in codes(evaluate(tx, decode_calldata(tx.data), info))


def test_approval_for_all(load):
    tx = load("nft-approval-for-all.json")
    assert codes(evaluate(tx, decode_calldata(tx.data))) == {"APPROVAL_FOR_ALL"}


def test_normal_transfer_has_no_findings(load):
    tx = load("usdc-transfer.json")
    assert evaluate(tx, decode_calldata(tx.data)) == []


def test_calldata_to_eoa_is_danger(load):
    tx = load("usdc-transfer.json")
    info = {tx.to: AddressInfo(tx.to, False, 0)}
    assert "DATA_TO_EOA" in codes(evaluate(tx, decode_calldata(tx.data), info))


def test_unknown_function_with_value_is_danger():
    tx = Tx(to=SPENDER, data=bytes.fromhex("12345678"), value=10**18)
    flags = evaluate(tx, decode_calldata(tx.data))
    assert [(f.code, f.level) for f in flags] == [("UNKNOWN_FUNCTION", "danger")]


def test_batched_unknown_call_is_caution(load):
    tx = load("batched-calls.json")
    assert codes(evaluate(tx, decode_calldata(tx.data))) == {"UNLIMITED_APPROVAL", "UNKNOWN_INNER_CALL"}
