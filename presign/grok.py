"""Grok reviewer: investigate with tools, then return a schema-checked verdict.

Two phases:
  1. Investigate - Grok gets the tx, the local decode and the rule flags, and
     may call read-only tools (signature lookup, address/token info).
  2. Judge - a fresh request with no tools returns a `Verdict` through
     structured output, so the CLI never has to parse free text.
"""

from __future__ import annotations

import json
import os
from typing import Any, Callable, Literal

from pydantic import BaseModel, Field
from xai_sdk.chat import system, tool, tool_result, user

from .chain import Chain, lookup_signatures
from .decode import DecodedCall, decode_with_signature
from .rules import Flag, max_risk
from .tx import Tx

DEFAULT_MODEL = os.environ.get("PRESIGN_MODEL", "grok-4.7")
MAX_TOOL_ROUNDS = 6


class Verdict(BaseModel):
    risk: Literal["safe", "caution", "danger"]
    headline: str = Field(description="One line a non-developer understands, e.g. 'Gives X unlimited access to your USDC'.")
    what_happens: list[str] = Field(description="Step by step, what this transaction does to the signer's assets.")
    red_flags: list[str] = Field(description="Concrete reasons for concern. Empty if none.")
    recommendation: str = Field(description="What the signer should do: sign, edit the amount, verify something, or reject.")
    confidence: Literal["low", "medium", "high"]


SYSTEM_PROMPT = """You review Ethereum-compatible transactions right before a user signs them.

You receive the raw transaction, a local ABI decode, and findings from a deterministic rule engine.
Rules:
- Only state facts you got from the input or from tool results. If something is unknown, say so.
- Use tools when they would change your answer: look up unknown function selectors, and check
  whether addresses are contracts or tokens (name, symbol, decimals) so amounts can be shown in
  human units.
- Never downgrade a rule-engine finding. You may add risks the rules missed.
- Write for someone who is not a developer. Short sentences. No hex unless it helps verification.
- Reply in {language}."""

TOOLS = [
    tool(
        name="lookup_function_signature",
        description="Find human-readable function signatures for a 4-byte selector in public databases. "
        "Several signatures may collide on one selector.",
        parameters={
            "type": "object",
            "properties": {"selector": {"type": "string", "description": "e.g. 0x095ea7b3"}},
            "required": ["selector"],
        },
    ),
    tool(
        name="decode_with_signature",
        description="Decode the transaction calldata with a given signature, e.g. one returned by "
        "lookup_function_signature. Fails if the data does not match.",
        parameters={
            "type": "object",
            "properties": {"signature": {"type": "string", "description": "e.g. swap(address,uint256)"}},
            "required": ["signature"],
        },
    ),
    tool(
        name="get_address_info",
        description="Check whether an address is a contract and, if it is a token, its name, symbol and decimals.",
        parameters={
            "type": "object",
            "properties": {"address": {"type": "string"}},
            "required": ["address"],
        },
    ),
]


class Reviewer:
    def __init__(self, client: Any, chain: Chain, model: str = DEFAULT_MODEL, language: str = "Korean"):
        self.client = client
        self.chain = chain
        self.model = model
        self.language = language
        self.trace: list[dict] = []  # tool calls made, for --verbose and tests

    def review(self, tx: Tx, call: DecodedCall, flags: list[Flag]) -> Verdict:
        context = json.dumps(
            {
                "transaction": tx.to_dict(),
                "local_decode": call.to_dict(),
                "rule_findings": [f.to_dict() for f in flags],
            },
            indent=2,
            ensure_ascii=False,
        )
        sys_msg = system(SYSTEM_PROMPT.format(language=self.language))

        # Phase 1: investigate
        chat = self.client.chat.create(model=self.model, tools=TOOLS, tool_choice="auto")
        chat.append(sys_msg)
        chat.append(user(f"Investigate this transaction before I sign it.\n\n{context}"))
        notes = ""
        for _ in range(MAX_TOOL_ROUNDS):
            response = chat.sample()
            if not response.tool_calls:
                notes = response.content
                break
            chat.append(response)
            for tc in response.tool_calls:
                args = json.loads(tc.function.arguments or "{}")
                result = self._run_tool(tc.function.name, args, tx)
                self.trace.append({"tool": tc.function.name, "args": args, "result": result})
                chat.append(tool_result(json.dumps(result, ensure_ascii=False, default=str), tc.id))

        # Phase 2: judge with a fixed schema
        judge = self.client.chat.create(model=self.model)
        judge.append(sys_msg)
        judge.append(user(
            f"{context}\n\nTool results:\n{json.dumps(self.trace, ensure_ascii=False, default=str)}"
            f"\n\nInvestigation notes:\n{notes}\n\nGive your final verdict."
        ))
        _, verdict = judge.parse(Verdict)

        # The rule engine sets a floor the model cannot lower.
        floor = max_risk(*(f.level for f in flags)) if flags else "safe"
        verdict.risk = max_risk(verdict.risk, floor)
        return verdict

    def _run_tool(self, name: str, args: dict, tx: Tx) -> Any:
        handlers: dict[str, Callable[[], Any]] = {
            "lookup_function_signature": lambda: {"candidates": lookup_signatures(args["selector"])},
            "decode_with_signature": lambda: decode_with_signature(
                tx.data, args["signature"], source="lookup"
            ).to_dict(),
            "get_address_info": lambda: self.chain.address_info(args["address"]).to_dict(),
        }
        if name not in handlers:
            return {"error": f"unknown tool {name}"}
        try:
            return handlers[name]()
        except Exception as e:  # report to the model instead of crashing the review
            return {"error": str(e)}
