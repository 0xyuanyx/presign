"""Terminal output."""

from __future__ import annotations

import os
import sys

from .decode import DecodedCall
from .rules import Flag, max_risk
from .tx import Tx
from .typed import TypedData, flatten

_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
_CODES = {"safe": "32", "caution": "33", "danger": "31", "dim": "2", "bold": "1"}
LABEL = {"safe": "SAFE", "caution": "CAUTION", "danger": "DANGER"}


def c(text: str, style: str) -> str:
    return f"\033[{_CODES[style]}m{text}\033[0m" if _COLOR else text


def header(tx: Tx) -> str:
    lines = [
        c(f"presign · {tx.chain_name}", "bold"),
        f"  to     {tx.to}",
        f"  value  {tx.value / 10**18:g} {tx.native_symbol}",
    ]
    if tx.sender:
        lines.insert(1, f"  from   {tx.sender}")
    return "\n".join(lines)


def decoded(call: DecodedCall) -> str:
    if not call.selector or call.selector == "0x":
        return c("  (no calldata)", "dim")
    lines = []
    for depth, node in _with_depth(call):
        pad = "  " * (depth + 1)
        lines.append(f"{pad}{node.signature or c(node.selector + ' (unknown)', 'dim')}")
        for k, v in node.args.items():
            if k == "calls":
                continue
            lines.append(c(f"{pad}  {k} = {_short(v)}", "dim"))
    return "\n".join(lines)


def flags_block(flags: list[Flag]) -> str:
    if not flags:
        return c("  no rule findings", "dim")
    return "\n".join(f"  {c(LABEL[f.level], f.level)} {f.code}: {f.detail}" for f in flags)


def header_typed(td: TypedData) -> str:
    name = td.domain.get("name", "?")
    lines = [c(f"presign · {td.chain_name} · EIP-712 signature", "bold")]
    if td.signer:
        lines.append(f"  signer    {td.signer}")
    lines.append(f"  type      {td.primary_type} ({name}, {td.kind})")
    if td.verifying_contract:
        lines.append(f"  contract  {td.verifying_contract}")
    return "\n".join(lines)


def message(td: TypedData) -> str:
    return "\n".join(c(f"  {k} = {_short(_maybe_int(v))}", "dim") for k, v in flatten(td.message))


def transaction_parts(tx: Tx, call: DecodedCall) -> list[str]:
    return [header(tx), c("Decoded", "bold") + "\n" + decoded(call)]


def typed_parts(td: TypedData) -> list[str]:
    return [header_typed(td), c("Message", "bold") + "\n" + message(td)]


def rules_only(head: list[str], flags: list[Flag]) -> str:
    risk = max_risk(*(f.level for f in flags)) if flags else "safe"
    return "\n\n".join([
        *head,
        c("Rule engine", "bold") + "\n" + flags_block(flags),
        f"{c(LABEL[risk], risk)}  (rules only, no Grok review)",
    ])


def full(head: list[str], flags: list[Flag], verdict, model: str | None = None) -> str:
    if model and head:
        title, _, rest = head[0].partition("\n")
        head = [title + f" · {model}" + ("\n" + rest if rest else ""), *head[1:]]
    parts = [
        *head,
        c("Rule engine", "bold") + "\n" + flags_block(flags),
        f"{c(LABEL[verdict.risk], verdict.risk)}  {c(verdict.headline, 'bold')}",
        c("What happens", "bold") + "\n" + "\n".join(f"  {i}. {s}" for i, s in enumerate(verdict.what_happens, 1)),
    ]
    if verdict.red_flags:
        parts.append(c("Red flags", "bold") + "\n" + "\n".join(f"  - {s}" for s in verdict.red_flags))
    parts.append(c("Recommendation", "bold") + f"\n  {verdict.recommendation}")
    parts.append(c(f"confidence: {verdict.confidence}", "dim"))
    return "\n\n".join(parts)


def _with_depth(call: DecodedCall, depth: int = 0):
    yield depth, call
    for child in call.inner:
        yield from _with_depth(child, depth + 1)


def _maybe_int(v):
    """Typed data often carries big numbers as decimal strings."""
    if isinstance(v, str) and v.isdigit():
        return int(v)
    return v


def _short(v) -> str:
    s = str(v)
    if isinstance(v, int) and v >= 2**255:
        return f"{s[:6]}... (≈ unlimited)"
    return s if len(s) <= 80 else s[:38] + "..." + s[-38:]

