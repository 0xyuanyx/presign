"""Deterministic risk checks.

These run before the model and set a floor on the final risk level:
Grok can explain or raise a risk, but it can never talk a rule-based
"danger" down to "safe".
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

from .chain import AddressInfo
from .decode import DecodedCall, walk
from .tx import Tx

RISK_ORDER = {"safe": 0, "caution": 1, "danger": 2}
UNLIMITED_THRESHOLD = 2**255  # anything this large is effectively "forever"
PERMIT2_MAX = 2**160 - 1


@dataclass
class Flag:
    code: str
    level: str  # "caution" | "danger"
    detail: str

    def to_dict(self) -> dict:
        return asdict(self)


def max_risk(*levels: str) -> str:
    return max(levels, key=lambda lv: RISK_ORDER[lv]) if levels else "safe"


def evaluate(tx: Tx, call: DecodedCall, info: dict[str, AddressInfo] | None = None) -> list[Flag]:
    info = info or {}
    flags: list[Flag] = []

    target = info.get(tx.to)
    if tx.data and target is not None and not target.is_contract:
        flags.append(Flag(
            "DATA_TO_EOA", "danger",
            f"Calldata is sent to {tx.to}, which has no contract code. "
            "Legit dApps don't do this; it is a common phishing pattern.",
        ))

    if not tx.data and tx.value > 0:
        flags.append(Flag(
            "NATIVE_TRANSFER", "caution",
            f"Plain transfer of {tx.value / 10**18:g} {tx.native_symbol} to {tx.to}. "
            "Double-check the recipient address character by character.",
        ))

    for c in walk(call):
        flags.extend(_check_call(tx, c, info))
        if c is not call and c.signature is None:
            flags.append(Flag(
                "UNKNOWN_INNER_CALL", "caution",
                f"A batched call uses unknown function {c.selector}.",
            ))

    if call.signature is None and tx.data:
        level = "danger" if tx.value > 0 else "caution"
        flags.append(Flag(
            "UNKNOWN_FUNCTION", level,
            f"Function {call.selector} is not in the local table. "
            + ("It also sends native value, so be careful." if tx.value > 0 else ""),
        ))
    return flags


def _check_call(tx: Tx, c: DecodedCall, info: dict[str, AddressInfo]) -> list[Flag]:
    flags: list[Flag] = []
    sig, a = c.signature, c.args

    if sig in ("approve(address,uint256)", "increaseAllowance(address,uint256)"):
        amount = a.get("amount", a.get("addedValue", 0))
        spender = a["spender"]
        if amount >= UNLIMITED_THRESHOLD:
            flags.append(Flag(
                "UNLIMITED_APPROVAL", "danger",
                f"Grants {spender} permission to move ALL of this token, with no expiry.",
            ))
        spender_info = info.get(spender)
        if spender_info is not None and not spender_info.is_contract and amount > 0:
            flags.append(Flag(
                "APPROVE_TO_EOA", "danger",
                f"Spender {spender} is a regular account, not a protocol contract. "
                "Approvals to personal wallets are how most drainers work.",
            ))

    elif sig == "approve(address,address,uint160,uint48)":  # Permit2
        if a["amount"] >= PERMIT2_MAX:
            flags.append(Flag(
                "UNLIMITED_APPROVAL", "danger",
                f"Permit2 allowance for {a['token']} to {a['spender']} is the maximum amount.",
            ))

    elif sig == "setApprovalForAll(address,bool)" and a["approved"]:
        flags.append(Flag(
            "APPROVAL_FOR_ALL", "danger",
            f"Lets {a['operator']} transfer EVERY NFT you own in this collection.",
        ))

    elif sig and sig.startswith("permit("):
        flags.append(Flag(
            "PERMIT", "caution",
            f"Off-chain style approval for {a['spender']}; check the amount and deadline.",
        ))

    elif sig in ("transferFrom(address,address,uint256)",) and tx.sender and a["from"] != tx.sender:
        flags.append(Flag(
            "MOVES_OTHERS_FUNDS", "caution",
            f"Moves tokens out of {a['from']}, which is not the signer.",
        ))

    return flags
