"""Read-only chain lookups. Nothing here can move funds."""

from __future__ import annotations

from dataclasses import asdict, dataclass

import httpx
from eth_abi import decode as abi_decode

from .tx import CHAINS

FOURBYTE_URL = "https://www.4byte.directory/api/v1/signatures/"
OPENCHAIN_URL = "https://api.openchain.xyz/signature-database/v1/lookup"


@dataclass
class AddressInfo:
    address: str
    is_contract: bool
    code_size: int
    token_name: str | None = None
    token_symbol: str | None = None
    token_decimals: int | None = None

    def to_dict(self) -> dict:
        return asdict(self)


class Chain:
    def __init__(self, chain_id: int, rpc_url: str | None = None, http: httpx.Client | None = None):
        if rpc_url is None:
            if chain_id not in CHAINS:
                raise ValueError(f"No default RPC for chain {chain_id}; pass --rpc")
            rpc_url = CHAINS[chain_id][2]
        self.chain_id = chain_id
        self.rpc_url = rpc_url
        self.http = http or httpx.Client(timeout=10)
        self._cache: dict[str, AddressInfo] = {}

    def rpc(self, method: str, params: list):
        res = self.http.post(
            self.rpc_url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        )
        res.raise_for_status()
        body = res.json()
        if "error" in body:
            raise RuntimeError(f"{method}: {body['error']}")
        return body["result"]

    def address_info(self, address: str) -> AddressInfo:
        if address in self._cache:
            return self._cache[address]
        code = self.rpc("eth_getCode", [address, "latest"])
        size = (len(code) - 2) // 2
        info = AddressInfo(address=address, is_contract=size > 0, code_size=size)
        if info.is_contract:
            info.token_name = self._call_string(address, "0x06fdde03")  # name()
            info.token_symbol = self._call_string(address, "0x95d89b41")  # symbol()
            dec = self._call_uint(address, "0x313ce567")  # decimals()
            info.token_decimals = dec if dec is not None and dec <= 36 else None
        self._cache[address] = info
        return info

    def get_transaction(self, tx_hash: str) -> dict:
        tx = self.rpc("eth_getTransactionByHash", [tx_hash])
        if tx is None:
            raise ValueError(f"Transaction {tx_hash} not found on chain {self.chain_id}")
        return tx

    def _eth_call(self, to: str, data: str) -> bytes | None:
        try:
            out = self.rpc("eth_call", [{"to": to, "data": data}, "latest"])
        except Exception:
            return None
        return bytes.fromhex(out[2:]) if out and out != "0x" else None

    def _call_string(self, to: str, data: str) -> str | None:
        raw = self._eth_call(to, data)
        if not raw:
            return None
        try:
            return abi_decode(["string"], raw)[0]
        except Exception:
            # Some old tokens (e.g. MKR) return bytes32 instead of string.
            return raw[:32].rstrip(b"\0").decode("utf-8", "ignore") or None

    def _call_uint(self, to: str, data: str) -> int | None:
        raw = self._eth_call(to, data)
        try:
            return abi_decode(["uint256"], raw)[0] if raw else None
        except Exception:
            return None


def lookup_signatures(selector: str, http: httpx.Client | None = None) -> list[str]:
    """Public signature databases. Several candidates can share one selector."""
    http = http or httpx.Client(timeout=10)
    found: list[str] = []
    try:
        res = http.get(FOURBYTE_URL, params={"hex_signature": selector, "ordering": "created_at"})
        res.raise_for_status()
        found = [r["text_signature"] for r in res.json().get("results", [])]
    except Exception:
        pass
    if not found:
        try:
            res = http.get(OPENCHAIN_URL, params={"function": selector, "filter": "true"})
            res.raise_for_status()
            hits = res.json().get("result", {}).get("function", {}).get(selector) or []
            found = [h["name"] for h in hits]
        except Exception:
            pass
    return found
