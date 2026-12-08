import httpx
from eth_abi import encode

from presign.chain import Chain
from conftest import rpc_transport

USDC = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
EOA = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"


def enc(types, values):
    return "0x" + encode(types, values).hex()


def make_chain():
    transport = rpc_transport(
        {USDC: "0x6080604052"},
        {
            (USDC, "0x06fdde03"): enc(["string"], ["USD Coin"]),
            (USDC, "0x95d89b41"): enc(["string"], ["USDC"]),
            (USDC, "0x313ce567"): enc(["uint256"], [6]),
        },
    )
    return Chain(1, "http://rpc.test", http=httpx.Client(transport=transport))


def test_token_info():
    info = make_chain().address_info(USDC)
    assert info.is_contract
    assert (info.token_name, info.token_symbol, info.token_decimals) == ("USD Coin", "USDC", 6)


def test_plain_account():
    info = make_chain().address_info(EOA)
    assert not info.is_contract and info.token_symbol is None
