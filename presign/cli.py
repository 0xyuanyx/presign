"""presign - explain a transaction before you sign it."""

from __future__ import annotations

import argparse
import json
import os
import sys

from eth_utils import is_address, to_checksum_address

from . import render
from .chain import AddressInfo, Chain
from .decode import decode_calldata, walk
from .rules import evaluate, evaluate_typed, max_risk
from .tx import Tx
from .typed import TypedData

EXIT_CODE = {"safe": 0, "caution": 1, "danger": 2}


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--chain", type=int, default=None, help="chain id (default 1, or from the input)")
    common.add_argument("--rpc", help="custom RPC URL (default: public node for the chain)")
    common.add_argument("--model", default=None, help="Grok model (default: $PRESIGN_MODEL or grok-4.7)")
    common.add_argument("--lang", default="ko", choices=["ko", "en"], help="output language")
    common.add_argument("--offline", action="store_true", help="local decode + rules only, no network")
    common.add_argument("--json", action="store_true", help="machine-readable output")
    common.add_argument("-v", "--verbose", action="store_true", help="show Grok tool calls")

    p = argparse.ArgumentParser(prog="presign", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    raw = sub.add_parser("check", parents=[common], help="check a tx from its fields")
    raw.add_argument("--to", required=True)
    raw.add_argument("--data", default="0x")
    raw.add_argument("--value", default="0", help="wei (decimal or 0x hex)")
    raw.add_argument("--from", dest="sender")

    f = sub.add_parser("file", parents=[common], help="check eth_sendTransaction params from a JSON file")
    f.add_argument("path")

    h = sub.add_parser("hash", parents=[common], help="explain an already-sent tx by hash")
    h.add_argument("tx_hash")

    s = sub.add_parser("sign", parents=[common],
                       help="check an EIP-712 signature request (eth_signTypedData_v4) from a JSON file")
    s.add_argument("path")
    return p


def load_tx(args) -> Tx:
    if args.cmd == "check":
        params = {"to": args.to, "data": args.data, "value": args.value, "from": args.sender}
        return Tx.from_params(params, args.chain)
    if args.cmd == "file":
        return Tx.from_file(args.path, args.chain)
    chain = Chain(args.chain or 1, args.rpc)
    raw = chain.get_transaction(args.tx_hash)
    return Tx.from_params(raw, args.chain or int(raw.get("chainId", "0x1"), 16))


def related_addresses(tx: Tx, call) -> list[str]:
    seen = [tx.to]
    for node in walk(call):
        for v in node.args.values():
            if isinstance(v, str) and is_address(v):
                addr = to_checksum_address(v)
                if addr not in seen:
                    seen.append(addr)
    return seen


def lookup_addresses(chain: Chain, addresses: list[str]) -> dict[str, AddressInfo]:
    info: dict[str, AddressInfo] = {}
    for addr in addresses:
        try:
            info[addr] = chain.address_info(addr)
        except Exception as e:
            print(f"warning: could not read {addr}: {e}", file=sys.stderr)
    return info


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.cmd == "sign":
        td = TypedData.from_file(args.path)
        if args.chain:
            td.domain["chainId"] = args.chain
        chain = None if args.offline else Chain(td.chain_id, args.rpc)
        info = lookup_addresses(chain, td.addresses()) if chain else {}
        flags = evaluate_typed(td, info)
        head = render.typed_parts(td)
        decoded_json = {"typed_data": td.to_dict()}
        review = lambda reviewer: reviewer.review_typed(td, flags)  # noqa: E731
    else:
        tx = load_tx(args)
        call = decode_calldata(tx.data)
        chain = None if args.offline else Chain(tx.chain_id, args.rpc)
        info = lookup_addresses(chain, related_addresses(tx, call)) if chain else {}
        flags = evaluate(tx, call, info)
        head = render.transaction_parts(tx, call)
        decoded_json = {"decoded": call.to_dict()}
        review = lambda reviewer: reviewer.review(tx, call, flags)  # noqa: E731

    use_grok = not args.offline and os.environ.get("XAI_API_KEY")
    if not use_grok:
        if not args.offline:
            print("note: XAI_API_KEY not set, showing rule engine only", file=sys.stderr)
        risk = max_risk(*(f.level for f in flags)) if flags else "safe"
        if args.json:
            print(json.dumps({"risk": risk, **decoded_json,
                              "flags": [f.to_dict() for f in flags]}, indent=2, ensure_ascii=False))
        else:
            print(render.rules_only(head, flags))
        return EXIT_CODE[risk]

    from xai_sdk import Client

    from .grok import DEFAULT_MODEL, Reviewer

    model = args.model or DEFAULT_MODEL
    reviewer = Reviewer(
        Client(),
        chain,
        model=model,
        language="Korean" if args.lang == "ko" else "English",
    )
    verdict = review(reviewer)

    if args.verbose:
        for t in reviewer.trace:
            print(f"[tool] {t['tool']}({json.dumps(t['args'])}) -> {json.dumps(t['result'], default=str)[:200]}",
                  file=sys.stderr)
    if args.json:
        print(json.dumps({"model": model, "verdict": verdict.model_dump(), **decoded_json,
                          "flags": [f.to_dict() for f in flags]}, indent=2, ensure_ascii=False))
    else:
        print(render.full(head, flags, verdict, model=model))
    return EXIT_CODE[verdict.risk]


if __name__ == "__main__":
    sys.exit(main())
