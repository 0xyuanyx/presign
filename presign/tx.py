"""The transaction a wallet is about to sign."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from eth_utils import to_checksum_address

CHAINS = {
    1: ("Ethereum", "ETH", "https://ethereum-rpc.publicnode.com"),
    10: ("Optimism", "ETH", "https://optimism-rpc.publicnode.com"),
    56: ("BNB Chain", "BNB", "https://bsc-rpc.publicnode.com"),
    137: ("Polygon", "POL", "https://polygon-bor-rpc.publicnode.com"),
    8453: ("Base", "ETH", "https://base-rpc.publicnode.com"),
    42161: ("Arbitrum One", "ETH", "https://arbitrum-one-rpc.publicnode.com"),
}


@dataclass
class Tx:
    to: str
    data: bytes = b""
    value: int = 0  # wei
    chain_id: int = 1
    sender: str | None = None

    @property
    def chain_name(self) -> str:
        return CHAINS.get(self.chain_id, (f"chain {self.chain_id}",))[0]

    @property
    def native_symbol(self) -> str:
        return CHAINS.get(self.chain_id, ("", "native"))[1]

    def to_dict(self) -> dict:
        return {
            "chain": f"{self.chain_name} ({self.chain_id})",
            "from": self.sender,
            "to": self.to,
            "value_wei": str(self.value),
            "value_native": f"{self.value / 10**18:g} {self.native_symbol}",
            "data": "0x" + self.data.hex(),
        }

    @classmethod
    def from_params(cls, params: dict, chain_id: int | None = None) -> "Tx":
        """Accepts eth_sendTransaction-style params (what dApps hand to wallets)."""
        data = params.get("data") or params.get("input") or "0x"
        value = params.get("value") or 0
        if isinstance(value, str):
            value = int(value, 16) if value.startswith("0x") else int(value)
        cid = chain_id or params.get("chainId") or 1
        if isinstance(cid, str):
            cid = int(cid, 16) if cid.startswith("0x") else int(cid)
        sender = params.get("from")
        return cls(
            to=to_checksum_address(params["to"]),
            data=bytes.fromhex(data[2:] if data.startswith("0x") else data),
            value=value,
            chain_id=cid,
            sender=to_checksum_address(sender) if sender else None,
        )

    @classmethod
    def from_file(cls, path: str | Path, chain_id: int | None = None) -> "Tx":
        params = json.loads(Path(path).read_text())
        if "params" in params:  # raw JSON-RPC request body
            params = params["params"][0]
        return cls.from_params(params, chain_id)
