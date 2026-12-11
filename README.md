# Stellar Agent Guard

Pre-sign security guardrails, minimum-reserve safety math, a **Soroban function gate**, an **MCP Server**, and **x402 (`HTTP 402 Payment Required`) USDC verification middleware** for autonomous AI agents operating on **Stellar & Soroban**.

**Live Interactive Playground:** https://seois011011-hue.github.io/stellar-agent-guard/

```mermaid
flowchart LR
  A[AI Agent / MCP Client] -->|Unsigned XDR| B[inspect_stellar_xdr]
  B --> C{9 Deterministic Rules}
  C -->|ALLOW| D[Safe Co-Sign / Submit]
  C -->|WARN / DENY| E[Block Takeover / Soroban upgrade / Drain]
  F[Paid API / MCP Server] -->|402 + x402 Memo| A
  A -->|txHash| G[verify_x402_payment]
  G -->|Horizon Proof + Replay Guard| F
```

## Why This Exists
Autonomous agents holding Stellar keys or invoking Soroban contracts face distinct failure modes beyond EVM:
1. **`AccountMerge` drains** and silent **`SetOptions` signer/threshold takeovers** hidden inside agent-proposed XDRs.
2. **Base-reserve bricking**: spending XLM past `(2 + subentries + sponsoring - sponsored) * 0.5 XLM` traps the wallet.
3. **Unbounded `changeTrust` limits**, missing `maxTime` timebounds (infinite replay window), and un-allowlisted **Soroban contract IDs (`C...`)**.
4. **x402 API monetization**: issuing replay-proof `x402:<nonce>` payment challenges and verifying on-chain Horizon settlements in exact `BigInt` stroops.

## 9 Deterministic XDR Guardrails & Role Presets
| Rule Code | Severity | Protection |
|---|---|---|
| `MISSING_TIMEBOUNDS` / `EXPIRED_TIMEBOUNDS` / `EXCESSIVE_TTL` | HIGH / MEDIUM | Rejects infinite or stale XDRs; bounds signing TTL |
| `FEE_CEILING_EXCEEDED` | HIGH | Enforces outer `FeeBumpTransaction` & inner fee ceiling in stroops |
| `SPEND_CAP_EXCEEDED` / `ROLLING_CAP_EXCEEDED` | HIGH | Exact `BigInt` stroops caps across `payment`, `createAccount`, path payments |
| `DESTINATION_BLOCKED` / `DESTINATION_NOT_ALLOWLISTED` | HIGH | Allowlist & blocklist filtering across outgoing operations |
| `ACCOUNT_TAKEOVER_OP` | HIGH | Blocks `accountMerge` and `setOptions` signer/threshold/domain mutations |
| `UNBOUNDED_TRUSTLINE` | MEDIUM | Flags `changeTrust` exceeding configured `maxTrustlineLimitStroops` |
| `SOROBAN_CONTRACT_NOT_ALLOWLISTED` / `SOROBAN_CONTRACT_BLOCKED` | HIGH | Extracts `C...` contract IDs from `invokeHostFunction` XDR |
| `SOROBAN_FUNCTION_BLOCKED` | HIGH | Blocks privileged Soroban methods (`upgrade`, `set_admin`, `clawback`, `set_authorized`) |
| `RESERVE_BREACH` / `MEMO_REQUIRED` | HIGH | Prevents XLM spend + fee from violating Stellar minimum reserve; enforces x402/routing memos |

**Built-in Policy Presets (`src/presets.ts`):** `strict-treasury`, `autonomous-micropay` (requires `x402:` memo prefix), and `defi-swap-guard`.

## Quickstart

```bash
npm install
npm run typecheck
npm test
npm run build
npm run smoke:testnet
```

### CLI Usage
```bash
# Inspect an unsigned Stellar transaction envelope XDR
npx stellar-agent-guard inspect "<base64-xdr>" --network testnet --max-xlm 25 --require-memo

# Query live Horizon account reserves and spendable XLM headroom
npx stellar-agent-guard reserves G... --network testnet

# Generate an HTTP 402 (x402) USDC payment challenge
npx stellar-agent-guard x402-challenge --dest G... --amount 0.25 --asset "USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5" --resource /api/quote

# Start stdio JSON-RPC MCP Server (5 tools)
npx stellar-agent-guard mcp
```

### MCP Tools Exposed (`stellar-agent-guard-mcp`)
- `inspect_stellar_xdr`
- `check_account_reserves`
- `build_safe_payment_xdr`
- `create_x402_challenge`
- `verify_x402_payment`

## Built For
- Stellar & Soroban AI agent developers (`Stellar Hacks: Full Orbit`)
- MIT Licensed
