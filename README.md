# Stellar Agent Guard

Pre-sign security guardrails, minimum-reserve safety math, **Soroban nested `op.auth` sub-invocation + RPC `simulateTransaction` pre-flight firewall**, an **MCP Server**, and **x402 (`HTTP 402 Payment Required`) USDC verification middleware** for autonomous AI agents operating on **Stellar & Soroban**.

**Live Interactive Playground:** https://seois011011-hue.github.io/stellar-agent-guard/

```mermaid
flowchart LR
  A[AI Agent / MCP Client] -->|Unsigned XDR| B[inspect_stellar_xdr]
  A -->|Soroban Pre-Flight| S[simulate_soroban_xdr]
  B --> C{10 Deterministic Rules}
  S --> C
  C -->|ALLOW| D[Safe Co-Sign / Submit]
  C -->|WARN / DENY| E[Block Takeover / Trojan Sub-Invocation / Drain]
  F[Paid API / MCP Server] -->|402 + x402 Memo| A
  A -->|txHash| G[verify_x402_payment]
  G -->|Horizon Proof + Replay Guard| F
```

## Why This Exists
Autonomous agents holding Stellar keys or invoking Soroban contracts face distinct failure modes beyond EVM:
1. **`AccountMerge` drains** and silent **`SetOptions` signer/threshold takeovers** hidden inside agent-proposed XDRs.
2. **Trojan Soroban `op.auth` sub-invocations**: a seemingly innocent `router.swap()` XDR hiding nested `SorobanAuthorizedInvocation` calls (`vault.set_admin()`, `upgrade()`, `clawback()`, `createContract`, or un-allowlisted `C...` contracts) inside the authorization tree or RPC simulation results.
3. **Base-reserve bricking**: spending XLM past `(2 + subentries + sponsoring - sponsored) * 0.5 XLM` traps the wallet, while missing `maxTime` leaves signed XDRs replayable forever.
4. **Soroban resource-fee & state-archive traps**: excessive `minResourceFee` or missing `restorePreamble` handling stalling autonomous execution.
5. **x402 API monetization**: issuing replay-proof `x402:<nonce>` payment challenges and verifying on-chain Horizon settlements in exact `BigInt` stroops.

## 10 Deterministic XDR & Soroban Guardrails (`v0.3.0`)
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
| `SOROBAN_SUBINVOCATION_BLOCKED` / `SOROBAN_SUBINVOCATION_NOT_ALLOWLISTED` | HIGH | Recursively walks `SorobanAuthorizationEntry` (`op.auth` + RPC `results[].auth`) for hidden nested contract calls or `createContract` |
| `RESERVE_BREACH` / `MEMO_REQUIRED` | HIGH | Prevents XLM spend + fee from violating Stellar minimum reserve; enforces x402/routing memos |

**Additional Live RPC Pre-Flight Rules (`simulate_soroban_xdr` / CLI `simulate`):** `SOROBAN_SIMULATION_ERROR` (HIGH), `SOROBAN_RESOURCE_FEE_EXCEEDED` (HIGH), and `SOROBAN_RESTORE_REQUIRED` (MEDIUM).

**Built-in Policy Presets (`src/presets.ts`):** `strict-treasury`, `autonomous-micropay` (requires `x402:` memo prefix), and `defi-swap-guard`.

## How to run

No API keys, database, or funded wallet secrets are required. Offline tests run purely deterministically, and the live Testnet E2E demo funds ephemeral in-memory keys via Stellar Testnet Friendbot.

```bash
npm install
npm run typecheck
npm test        # 37/37 unit & MCP server tests
npm run build
```

Run the **one-command live Stellar Testnet E2E demo** (real Friendbot funding, Horizon reserves, signed `x402` XDR broadcast, Horizon `txHash` verification + replay rejection, Soroban RPC health, and `DENY` gates):
```bash
npm run demo:testnet
```

Run the deterministic smoke suite or start the stdio MCP server:
```bash
npm run smoke:testnet
npx stellar-agent-guard mcp
```

## Live Stellar Testnet Verification

Executed end-to-end against public Stellar Testnet Horizon & Soroban RPC (`npm run demo:testnet`):
- **Soroban Testnet RPC:** `healthy`, ledger `6234762`, protocol `30`
- **Confirmed Live Testnet Payment TX (`1.5 XLM` with `x402:8c02de5bc1f70957`):**
  - **TX Hash:** `1eac98d80b6badf743fd6f522b75937f8f229a77a63f00822e75845626d2a311` (`ledger=6234764`)
  - **Explorer:** https://stellar.expert/explorer/testnet/tx/1eac98d80b6badf743fd6f522b75937f8f229a77a63f00822e75845626d2a311
  - **Pre-sign Guard Verdict:** `ALLOW` (`riskScore=0`, live Horizon reserves `10000 XLM` total / `1 XLM` minReserve / `9999 XLM` spendable)
  - **Live Horizon `x402` Settlement Check:** `ok: true`, immediate second-pass replay rejected with `REPLAY_DETECTED`
  - **Attack Gate Checks:** `AccountMerge` drain (`DENY`) and Trojan nested Soroban `swap() -> set_admin()` `op.auth` sub-invocation (`DENY`, `SOROBAN_SUBINVOCATION_BLOCKED`)

## Honest Scope & Limitations

- **What is live on-chain:** Testnet Friendbot funding, Horizon account reserve lookup, `demo:testnet` signed transaction broadcast, Horizon `x402` settlement + replay verification, and Soroban RPC `getHealth` / `simulateTransaction` pre-flight parsing (`src/soroban-rpc.ts`).
- **What is non-custodial / static:** `stellar-agent-guard` deliberately does NOT hold or manage production private keys in the MCP server or library API; callers inspect unsigned XDRs first and sign in their own signer/wallet boundary. The replay store (`Set<string>`) in `verifyX402Payment` is in-memory by default (inject persistent Redis/DB checks in production).

### CLI Usage
```bash
# Inspect an unsigned Stellar transaction envelope XDR
npx stellar-agent-guard inspect "<base64-xdr>" --network testnet --max-xlm 25 --require-memo

# Simulate against Soroban RPC + run 10 static & nested-auth rules
npx stellar-agent-guard simulate "<base64-xdr>" --network testnet --max-resource-fee 5000000

# Query live Horizon account reserves and spendable XLM headroom
npx stellar-agent-guard reserves G... --network testnet

# Generate an HTTP 402 (x402) USDC payment challenge
npx stellar-agent-guard x402-challenge --dest G... --amount 0.25 --asset "USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5" --resource /api/quote

# Start stdio JSON-RPC MCP Server (6 tools)
npx stellar-agent-guard mcp
```

### MCP Tools Exposed (`stellar-agent-guard-mcp`)
- `inspect_stellar_xdr`
- `check_account_reserves`
- `build_safe_payment_xdr`
- `create_x402_challenge`
- `verify_x402_payment`
- `simulate_soroban_xdr`

## Built For
- Stellar & Soroban AI agent developers (`Stellar Hacks: Full Orbit`)
- MIT Licensed
