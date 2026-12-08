"""Deterministic risk checks.

These run before the model and set a floor on the final risk level:
Grok can explain or raise a risk, but it can never talk a rule-based
"danger" down to "safe".
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass

from eth_utils import to_checksum_address

from .chain import AddressInfo
from .decode import DecodedCall, walk
from .tx import Tx
from .typed import TypedData, to_int

RISK_ORDER = {"safe": 0, "caution": 1, "danger": 2}
UNLIMITED_THRESHOLD = 2**255  # anything this large is effectively "forever"
PERMIT2_MAX = 2**160 - 1
LONG_EXPIRY = 365 * 24 * 3600  # approvals that outlive a year are effectively permanent
SEAPORT_NFT_TYPES = {2, 3, 4, 5}  # ERC721, ERC1155 and their criteria variants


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


def evaluate_typed(td: TypedData, info: dict[str, AddressInfo] | None = None,
                   now: int | None = None) -> list[Flag]:
    """Rules for EIP-712 signature requests."""
    info = info or {}
    now = int(time.time()) if now is None else now
    flags: list[Flag] = []
    m, kind = td.message, td.kind

    vc = td.verifying_contract
    if vc and vc in info and not info[vc].is_contract:
        flags.append(Flag(
            "TYPED_DATA_TO_EOA", "danger",
            f"The signature is bound to {vc}, which has no contract code. "
            "Real protocols verify signatures in a contract.",
        ))

    def spender_checks(spender: str, amount: int, cap: int, what: str) -> None:
        if amount >= cap:
            flags.append(Flag(
                "UNLIMITED_APPROVAL", "danger",
                f"Signing lets {spender} move an unlimited amount of {what}.",
            ))
        s_info = info.get(to_checksum_address(spender))
        if s_info is not None and not s_info.is_contract and amount > 0:
            flags.append(Flag(
                "APPROVE_TO_EOA", "danger",
                f"Spender {spender} is a regular account, not a protocol contract. "
                "Signed approvals to personal wallets are how most drainers work.",
            ))

    def expiry_check(ts: int, label: str) -> None:
        if ts == 0 or ts - now > LONG_EXPIRY:
            flags.append(Flag(
                "LONG_EXPIRY", "caution",
                f"The {label} is more than a year away (or never), so the approval stays usable.",
            ))

    if kind == "erc2612_permit":
        flags.append(Flag(
            "PERMIT", "caution",
            f"Gasless approval for {m['spender']}. It takes effect when anyone submits it on-chain.",
        ))
        spender_checks(m["spender"], to_int(m["value"]), UNLIMITED_THRESHOLD, "this token")
        expiry_check(to_int(m["deadline"]), "deadline")

    elif kind == "dai_permit":
        if m.get("allowed") in (True, "true", 1, "1"):
            flags.append(Flag(
                "UNLIMITED_APPROVAL", "danger",
                f"DAI-style permit: {m['spender']} gets an unlimited allowance.",
            ))
            s_info = info.get(to_checksum_address(m["spender"]))
            if s_info is not None and not s_info.is_contract:
                flags.append(Flag(
                    "APPROVE_TO_EOA", "danger",
                    f"Spender {m['spender']} is a regular account, not a protocol contract.",
                ))
        expiry_check(to_int(m.get("expiry", 0)), "expiry")

    elif kind == "permit2_allowance":
        details = m["details"] if isinstance(m["details"], list) else [m["details"]]
        flags.append(Flag(
            "PERMIT2_ALLOWANCE", "caution",
            f"Permit2 allowance for {m['spender']} on {len(details)} token(s), set by signature only.",
        ))
        for d in details:
            spender_checks(m["spender"], to_int(d["amount"]), PERMIT2_MAX, f"token {d['token']}")
            expiry_check(to_int(d["expiration"]), "allowance expiration")

    elif kind == "permit2_transfer":
        permitted = m["permitted"] if isinstance(m["permitted"], list) else [m["permitted"]]
        flags.append(Flag(
            "SIGNATURE_TRANSFER", "caution",
            f"This signature alone lets {m['spender']} transfer tokens out of your wallet once.",
        ))
        for t in permitted:
            spender_checks(m["spender"], to_int(t["amount"]), PERMIT2_MAX, f"token {t['token']}")

    elif kind == "seaport_order":
        offerer = to_checksum_address(m["offerer"])
        offer = m.get("offer", [])
        back = [c for c in m.get("consideration", []) if to_checksum_address(c["recipient"]) == offerer]
        others = {to_checksum_address(c["recipient"]) for c in m.get("consideration", [])} - {offerer}
        if offer and not any(to_int(c["startAmount"]) > 0 for c in back):
            nfts = any(to_int(o["itemType"]) in SEAPORT_NFT_TYPES for o in offer)
            paid_to = f" Whatever is paid goes to {', '.join(sorted(others))}." if others else ""
            flags.append(Flag(
                "SEAPORT_NOTHING_BACK", "danger",
                f"This order gives away {len(offer)} item(s){' including NFTs' if nfts else ''} "
                f"and pays the signer nothing.{paid_to} Fake listings like this are a common NFT drain.",
            ))
        elif others:
            flags.append(Flag(
                "SEAPORT_OTHER_RECIPIENTS", "caution",
                f"Part of the payment goes to {', '.join(sorted(others))}. "
                "Usually marketplace or creator fees; check none of it is unexpected.",
            ))

    else:
        flags.append(Flag(
            "UNKNOWN_TYPED_DATA", "caution",
            f"Unrecognized signature type '{td.primary_type}' for '{td.domain.get('name', '?')}'. "
            "Only sign it if you know exactly what the site will do with it.",
        ))
    return flags
