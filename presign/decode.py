"""Local calldata decoding for the calls that matter most when signing."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from eth_abi import decode as abi_decode
from eth_utils import keccak, to_checksum_address

# Signatures we decode without any network lookup.
KNOWN_SIGNATURES = [
    "transfer(address,uint256)",
    "approve(address,uint256)",
    "transferFrom(address,address,uint256)",
    "increaseAllowance(address,uint256)",
    "setApprovalForAll(address,bool)",
    "safeTransferFrom(address,address,uint256)",
    "safeTransferFrom(address,address,uint256,bytes)",
    "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
    "approve(address,address,uint160,uint48)",  # Uniswap Permit2
    "multicall(bytes[])",
    "multicall(uint256,bytes[])",
    "deposit()",
    "withdraw(uint256)",
]

# Human-readable argument names for the known signatures.
ARG_NAMES = {
    "transfer(address,uint256)": ["to", "amount"],
    "approve(address,uint256)": ["spender", "amount"],
    "transferFrom(address,address,uint256)": ["from", "to", "amount"],
    "increaseAllowance(address,uint256)": ["spender", "addedValue"],
    "setApprovalForAll(address,bool)": ["operator", "approved"],
    "safeTransferFrom(address,address,uint256)": ["from", "to", "tokenId"],
    "safeTransferFrom(address,address,uint256,bytes)": ["from", "to", "tokenId", "data"],
    "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)": [
        "owner", "spender", "value", "deadline", "v", "r", "s",
    ],
    "approve(address,address,uint160,uint48)": ["token", "spender", "amount", "expiration"],
    "multicall(bytes[])": ["calls"],
    "multicall(uint256,bytes[])": ["deadline", "calls"],
    "withdraw(uint256)": ["amount"],
}


def selector_of(signature: str) -> str:
    return "0x" + keccak(text=signature)[:4].hex()


SELECTORS = {selector_of(sig): sig for sig in KNOWN_SIGNATURES}


@dataclass
class DecodedCall:
    selector: str
    signature: str | None  # None when the selector is unknown
    args: dict[str, Any] = field(default_factory=dict)
    inner: list["DecodedCall"] = field(default_factory=list)  # multicall children
    source: str = "local"  # "local" | "lookup" | "unknown"

    @property
    def name(self) -> str | None:
        return self.signature.split("(")[0] if self.signature else None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "selector": self.selector,
            "signature": self.signature,
            "args": {k: _jsonable(v) for k, v in self.args.items()},
            "source": self.source,
        }
        if self.inner:
            out["inner"] = [c.to_dict() for c in self.inner]
        return out


def split_types(signature: str) -> list[str]:
    """'f(address,(uint256,bytes),bool)' -> ['address', '(uint256,bytes)', 'bool']."""
    inside = signature[signature.index("(") + 1 : signature.rindex(")")]
    types, depth, cur = [], 0, ""
    for ch in inside:
        if ch == "," and depth == 0:
            types.append(cur)
            cur = ""
            continue
        depth += ch == "("
        depth -= ch == ")"
        cur += ch
    if cur:
        types.append(cur)
    return types


def decode_with_signature(data: bytes, signature: str, source: str = "local") -> DecodedCall:
    selector = "0x" + data[:4].hex()
    types = split_types(signature)
    values = abi_decode(types, data[4:]) if types else ()
    names = ARG_NAMES.get(signature) or [f"arg{i}" for i in range(len(types))]
    args = {n: _normalize(t, v) for n, t, v in zip(names, types, values)}

    call = DecodedCall(selector=selector, signature=signature, args=args, source=source)
    if call.name == "multicall":
        for raw in args.get("calls", []):
            call.inner.append(decode_calldata(bytes.fromhex(raw[2:])))
    return call


def decode_calldata(data: bytes) -> DecodedCall:
    """Decode against the built-in table. Unknown selectors are returned undecoded."""
    if len(data) < 4:
        return DecodedCall(selector="0x", signature=None, source="unknown")
    selector = "0x" + data[:4].hex()
    signature = SELECTORS.get(selector)
    if signature is None:
        return DecodedCall(selector=selector, signature=None, source="unknown")
    try:
        return decode_with_signature(data, signature)
    except Exception:
        # Selector collision or malformed data: don't pretend we understood it.
        return DecodedCall(selector=selector, signature=None, source="unknown")


def walk(call: DecodedCall):
    """Yield a call and all nested multicall children."""
    yield call
    for child in call.inner:
        yield from walk(child)


def _normalize(abi_type: str, value: Any) -> Any:
    if abi_type == "address":
        return to_checksum_address(value)
    if abi_type in ("bytes", "bytes32") or abi_type.startswith("bytes") and isinstance(value, bytes):
        return "0x" + value.hex()
    if abi_type == "bytes[]":
        return ["0x" + v.hex() for v in value]
    if abi_type == "address[]":
        return [to_checksum_address(v) for v in value]
    return value


def _jsonable(value: Any) -> Any:
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value) if value > 2**53 else value
    if isinstance(value, bytes):
        return "0x" + value.hex()
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return value
