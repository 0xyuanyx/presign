# presign

Explain an EVM transaction in plain language **before** you sign it.

Wallet popups show a hex blob and a gas fee. Most wallet drains don't exploit a bug. The user signs something they didn't understand: an unlimited `approve`, a `setApprovalForAll`, calldata sent to an address that isn't even a contract, or a gasless Permit2 / Seaport signature that never shows up as a transaction. `presign` decodes the transaction or signature request, runs deterministic safety rules, and then has **Grok** investigate it with read-only tools and return a structured verdict that a non-developer can act on.

```
$ presign file examples/unlimited-approve.json --lang en

presign · Ethereum · grok-4.7
  from   0x5B38Da6a701c568545dCfcB03FcB875f56beddC4
  to     0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48
  value  0 ETH

Decoded
  approve(address,uint256)
    spender = 0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0
    amount = 115792... (≈ unlimited)

Rule engine
  DANGER UNLIMITED_APPROVAL: Grants 0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0 permission to move ALL of this token, with no expiry.
  DANGER APPROVE_TO_EOA: Spender 0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0 is a regular account, not a protocol contract. Approvals to personal wallets are how most drainers work.

DANGER  Gives a personal wallet unlimited permission to take all your USDC

What happens
  1. This sends no ETH.
  2. It asks the real USD Coin (USDC) contract to approve another address to spend your USDC.
  3. The amount is unlimited and does not expire.
  4. That address can move all of your USDC, including tokens you receive later, until you revoke the approval.

Red flags
  - The approval is unlimited, not a one-time or capped payment.
  - The spender is a regular wallet with no contract code, not a known protocol. Approvals to personal wallets are a common way drainers empty tokens.
  - Who controls that wallet is unknown.

Recommendation
  Do not sign. Reject this transaction.

confidence: high
```

Real output from `grok-4.7`. With `-v`, the tool calls Grok made on its own for that run are printed:

```
[tool] lookup_function_signature({"selector": "0x095ea7b3"})
       -> approve(address,uint256), sign_szabo_bytecode(bytes16,uint128),
          watch_tg_invmru_2f69f1b(address,address), _SIMONdotBLACK_(int8[],int224[],int256,int64,uint248[])
[tool] get_address_info({"address": "0xA0b8...eB48"})
       -> contract, USD Coin / USDC / 6 decimals
[tool] get_address_info({"address": "0x9fE4...a6e0"})
       -> no code (EOA)
[tool] search_x_reports({"address": "0x9fE4...a6e0"})
       -> NO_REPORTS: no X posts clearly refer to this address as a scam or drainer
```

The selector lookup returns four colliding signatures, and Grok keeps the one that matches the calldata and the target contract. It then confirms the token, finds that the spender is a plain wallet, and searches X for scam reports about it. Finding none, the verdict adds: "That only means no reports, not that it is safe." The output defaults to Korean (`--lang ko`), the author's language.

## How it works

```
tx (fields, JSON file, or tx hash)      EIP-712 signature request
        │                                        │
        ▼                                        ▼
 local ABI decode ─────────► rule engine ◄──── typed-data parse
                                  │
                                  ▼
                              risk floor
        │                 │
        ▼                 ▼
 Grok, phase 1: investigate (tool calling)
   - lookup_function_signature   4byte / openchain
   - decode_with_signature       re-decode with a candidate ABI
   - get_address_info            contract or EOA? token name/symbol/decimals
   - search_x_reports            scam/drainer reports on X (Grok + x_search)
        │
        ▼
 Grok, phase 2: judge (structured output → Verdict)
        │
        ▼
 final risk = max(Grok, rule floor)
```

Three decisions shape the design:

- **Rules set a floor that the model can't lower.** Unlimited approvals, `setApprovalForAll`, and calldata sent to an EOA are caught deterministically. Grok can explain them or add risks the rules missed. It can never turn a rule-based `danger` into `safe`.
- **Investigation and judgment are separate requests.** Phase 1 lets Grok call tools freely. Phase 2 has no tools and must return the `Verdict` schema (risk, headline, step-by-step effect, red flags, recommendation, confidence). The CLI never parses free text.
- **Every tool is read-only.** `eth_getCode`, `eth_call` for token metadata, public signature databases, and X search. Nothing in this repo can sign or send.
- **X reports are evidence, not proof.** `search_x_reports` runs a separate Grok request with xAI's server-side `x_search` tool, matching both the full address and the shortened `0x1234...abcd` form people post. It returns `REPORTED` / `NO_REPORTS`, a summary, and source links. Post text is treated as untrusted data. A report can raise the risk, but finding no reports never lowers it.

## Install

```bash
pip install git+https://github.com/0xyuanyx/presign
export XAI_API_KEY=...        # without it, presign falls back to rules only
```

Python 3.10+. Uses the official [`xai-sdk`](https://github.com/xai-org/xai-sdk-python).

## Usage

```bash
# eth_sendTransaction params, as a dApp hands them to a wallet
presign file request.json

# individual fields
presign check --to 0xA0b8...eB48 --data 0x095ea7b3... --from 0x5B38...

# an already-sent transaction
presign hash 0x<tx-hash> --chain 8453

# an EIP-712 signature request (eth_signTypedData_v4 body, params, or bare typed data)
presign sign request.json

# options
--lang en           # verdict language (default: ko)
--json              # machine-readable output
--offline           # local decode + rules only, no network
--chain / --rpc     # 1, 10, 56, 137, 8453, 42161 have default public RPCs
--model             # default: $PRESIGN_MODEL or grok-4.7
-v                  # print Grok's tool calls
```

Exit codes are `0` safe, `1` caution, `2` danger, so a wallet or script can gate on them.

## Rule engine

| Code | Level | Trigger |
|---|---|---|
| `UNLIMITED_APPROVAL` | danger | `approve` / `increaseAllowance` ≥ 2²⁵⁵, Permit2 max allowance |
| `APPROVE_TO_EOA` | danger | spender has no contract code |
| `APPROVAL_FOR_ALL` | danger | `setApprovalForAll(_, true)` |
| `DATA_TO_EOA` | danger | calldata sent to an address with no code |
| `UNKNOWN_FUNCTION` | caution / danger | selector not in local table (danger if it also sends value) |
| `UNKNOWN_INNER_CALL` | caution | unknown call inside a `multicall` |
| `PERMIT` | caution | EIP-2612 `permit` |
| `MOVES_OTHERS_FUNDS` | caution | `transferFrom` where `from` ≠ signer |
| `NATIVE_TRANSFER` | caution | plain value transfer, so check the recipient |

Signature requests (`presign sign`) have their own rules. A signature costs no gas and never appears as a transaction, but it can let someone move your assets later.

| Code | Level | Trigger |
|---|---|---|
| `UNLIMITED_APPROVAL` | danger | ERC-2612 `Permit` ≥ 2²⁵⁵, Permit2 amount at max `uint160`, DAI-style `allowed: true` |
| `APPROVE_TO_EOA` | danger | the signed spender has no contract code |
| `SEAPORT_NOTHING_BACK` | danger | a Seaport order gives items away and pays the signer nothing |
| `TYPED_DATA_TO_EOA` | danger | `verifyingContract` has no code |
| `LONG_EXPIRY` | caution | deadline or expiration more than a year away, or never |
| `PERMIT` / `PERMIT2_ALLOWANCE` | caution | gasless approval by signature |
| `SIGNATURE_TRANSFER` | caution | Permit2 `PermitTransferFrom`: the signature alone moves tokens once |
| `SEAPORT_OTHER_RECIPIENTS` | caution | part of a listing's payment goes to someone other than the signer |
| `UNKNOWN_TYPED_DATA` | caution | a signature type presign doesn't recognize |

## Examples

`examples/` has transactions to try with `presign file`: an unlimited USDC approval, a normal USDC transfer, an NFT `setApprovalForAll`, and a `multicall` that hides an unlimited approval next to an unknown call. It also has signature requests for `presign sign`: an unlimited, never-expiring Permit2 allowance to a personal wallet, a Seaport "listing" that gives an NFT away for nothing, and a capped short-lived USDC permit.

```bash
presign sign examples/permit2-unlimited.json --lang en
```

```
DANGER  Gives a personal wallet unlimited, never-ending permission to take your USDC

What happens
  1. This is a signature, not a transaction. It costs no gas.
  2. Signing lets the wallet 0x9fE4...a6e0 pull your USD Coin (USDC) later, without asking you again.
  3. The amount is unlimited. It is the largest amount Permit2 allows, not a fixed dollar figure.
  4. The permission does not expire. Both the allowance and the signature deadline are set to the furthest date Permit2 accepts.
  ...
```

## Tests

```bash
pip install -e ".[dev]"
pytest
```

The tests cover decoding, typed-data parsing, every rule, RPC parsing, the Grok tool loop for transactions and signatures, and the X search sub-request. A fake client checks that tool results go back to the model, that the judge step runs without tools, and that the model can't downgrade a rule finding. No API key or network is needed.

## Roadmap

- Wallet integration: run `presign` as the pre-sign step in [Ouryn-Wallet](https://github.com/0xyuanyx/Ouryn-Wallet)
- Balance-diff simulation (`eth_simulateV1`) so Grok sees actual asset movements, not just intent
- More signature types: Blur orders, Permit2 witness payloads, `personal_sign` messages
- More address reputation sources (on-chain labels, phishing lists) next to X reports

## License

MIT
