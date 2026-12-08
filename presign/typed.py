"""EIP-712 typed-data signatures (eth_signTypedData_v4).

A signature costs no gas and never shows up as a transaction, yet a signed
Permit, Permit2 or Seaport order lets someone else move your assets later.
That makes these requests the other half of most drainer attacks.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from eth_utils import is_address, to_checksum_address

from .tx import CHAINS

PERMIT2_ADDRESS = "0x000000000022D473030F116dDEE9F6B43aC78BA3"

# primaryType (+ domain hints) -> kind
PERMIT2_TYPES = {
    "PermitSingle": "permit2_allowance",
    "PermitBatch": "permit2_allowance",
    "PermitTransferFrom": "permit2_transfer",
    "PermitBatchTransferFrom": "permit2_transfer",
    "PermitWitnessTransferFrom": "permit2_transfer",
    "PermitBatchWitnessTransferFrom": "permit2_transfer",
}


def to_int(v: Any) -> int:
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, int):
        return v
    s = str(v).strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s)


@dataclass
class TypedData:
    domain: dict
    primary_type: str
    message: dict
    types: dict
    signer: str | None = None

    @property
    def chain_id(self) -> int:
        cid = self.domain.get("chainId")
        return to_int(cid) if cid is not None else 1

    @property
    def chain_name(self) -> str:
        return CHAINS.get(self.chain_id, (f"chain {self.chain_id}",))[0]

    @property
    def verifying_contract(self) -> str | None:
        vc = self.domain.get("verifyingContract")
        return to_checksum_address(vc) if vc and is_address(vc) else None

    @property
    def kind(self) -> str:
        name = str(self.domain.get("name", ""))
        if self.primary_type in PERMIT2_TYPES and (
            name == "Permit2" or self.verifying_contract == PERMIT2_ADDRESS
        ):
            return PERMIT2_TYPES[self.primary_type]
        if self.primary_type == "Permit":
            fields = {f["name"] for f in self.types.get("Permit", [])}
            if {"holder", "allowed"} <= fields:
                return "dai_permit"
            if {"owner", "spender", "value"} <= fields:
                return "erc2612_permit"
        if self.primary_type == "OrderComponents" and name == "Seaport":
            return "seaport_order"
        return "unknown"

    def addresses(self) -> list[str]:
        """Every address in the domain and message, in order of appearance."""
        seen: list[str] = []
        if self.verifying_contract:
            seen.append(self.verifying_contract)
        for _, v in flatten(self.message):
            if isinstance(v, str) and is_address(v):
                a = to_checksum_address(v)
                if a not in seen:
                    seen.append(a)
        return seen

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "chain": f"{self.chain_name} ({self.chain_id})",
            "signer": self.signer,
            "domain": self.domain,
            "primaryType": self.primary_type,
            "message": self.message,
        }

    @classmethod
    def from_obj(cls, obj: Any, signer: str | None = None) -> "TypedData":
        """Accepts a JSON-RPC body, its params list, or the typed data itself."""
        if isinstance(obj, dict) and "params" in obj:
            obj = obj["params"]
        if isinstance(obj, list):  # eth_signTypedData_v4: [address, typedData]
            addr, data = obj[0], obj[1]
            signer = addr if is_address(addr) else signer
            obj = data
        if isinstance(obj, str):
            obj = json.loads(obj)
        for key in ("domain", "primaryType", "message"):
            if key not in obj:
                raise ValueError(f"not EIP-712 typed data: missing '{key}'")
        return cls(
            domain=obj["domain"],
            primary_type=obj["primaryType"],
            message=obj["message"],
            types=obj.get("types", {}),
            signer=to_checksum_address(signer) if signer else None,
        )

    @classmethod
    def from_file(cls, path: str | Path) -> "TypedData":
        return cls.from_obj(json.loads(Path(path).read_text()))


def flatten(value: Any, prefix: str = "") -> Iterator[tuple[str, Any]]:
    """Yield (dotted.path, leaf) pairs, e.g. ('details.amount', '1461...')."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from flatten(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from flatten(v, f"{prefix}[{i}]")
    else:
        yield prefix, value
