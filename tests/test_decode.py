from presign.decode import decode_calldata, selector_of, split_types


def test_selectors_match_known_values():
    assert selector_of("transfer(address,uint256)") == "0xa9059cbb"
    assert selector_of("approve(address,uint256)") == "0x095ea7b3"
    assert selector_of("setApprovalForAll(address,bool)") == "0xa22cb465"


def test_decodes_transfer(load):
    tx = load("usdc-transfer.json")
    call = decode_calldata(tx.data)
    assert call.name == "transfer"
    assert call.args["amount"] == 250 * 10**6
    assert call.args["to"] == "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"


def test_multicall_children_are_decoded(load):
    call = decode_calldata(load("batched-calls.json").data)
    assert call.name == "multicall"
    assert [c.name for c in call.inner] == ["approve", None]
    assert call.inner[1].selector == "0xdeadbeef"


def test_unknown_selector_is_not_guessed():
    call = decode_calldata(bytes.fromhex("12345678" + "00" * 32))
    assert call.signature is None and call.source == "unknown"


def test_split_types_handles_tuples():
    assert split_types("f(address,(uint256,bytes),bool)") == ["address", "(uint256,bytes)", "bool"]
    assert split_types("deposit()") == []
