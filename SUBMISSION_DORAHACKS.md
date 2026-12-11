# Stellar Hacks: Full Orbit — DoraHacks Submission Package

> Ready to copy-paste when submissions open **`2026-12-14`** on [DoraHacks Full Orbit](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/detail).

---

## Project Name
**Stellar Agent Guard**

## One-Liner (Tagline)
Deterministic 9-rule pre-sign XDR firewall, base-reserve protector, Soroban function gate, MCP Server, and replay-proof `x402` USDC verification middleware for autonomous AI agents on Stellar & Soroban.

## Links
- **GitHub Repository:** https://github.com/seois011011-hue/stellar-agent-guard
- **Live Interactive Playground (GitHub Pages):** https://seois011011-hue.github.io/stellar-agent-guard/
- **Payout Address (Stellar / XLM):** `GBYX44AW6QZWQQMH3WZEMSITOBCU7RP2ZE7RFOYZFQLJS2UT7VMDIJWT`

## Track / Categories
- AI Agent Payment Toolkits & Infrastructure
- Smart-Account / Policy Delegation & Security
- Stablecoins (`x402` USDC Pay-Per-Call Settlement on Horizon)

## Problem Statement
Autonomous AI agents holding Stellar operational keys or interacting with Soroban contracts cannot rely solely on EVM guardrails:
1. A malicious or prompt-injected tool call can embed `accountMerge` or `setOptions` (adding an attacker signer or raising thresholds) inside an otherwise harmless multi-operation XDR.
2. Soroban `invokeHostFunction` calls can invoke high-privilege contract functions (`upgrade`, `set_admin`, `clawback`, `set_authorized`) or unverified `C...` contract addresses.
3. Exact base-reserve math (`(2 + subentries + numSponsoring - numSponsored) * 0.5 XLM`) can brick an operational agent account if ignored, while missing `maxTime` leaves signed XDRs permanently replayable.
4. Agents monetizing or paying per-API call in Stellar USDC need deterministic `x402` (`HTTP 402 Payment Required`) nonce-memo verification in exact `BigInt` stroops against Horizon.

## What We Built
- **Zero-Dependency Deterministic 9-Rule XDR Inspector (`src/inspector.ts`):**
  1. `MISSING_TIMEBOUNDS` / `EXPIRED_TIMEBOUNDS` / `EXCESSIVE_TTL`
  2. `FEE_CEILING_EXCEEDED` (including outer `FeeBumpTransaction` caps)
  3. `SPEND_CAP_EXCEEDED` & `ROLLING_CAP_EXCEEDED` (exact `BigInt` stroops)
  4. `DESTINATION_BLOCKED` & `DESTINATION_NOT_ALLOWLISTED`
  5. `ACCOUNT_TAKEOVER_OP` (`accountMerge` + `setOptions` authority mutations)
  6. `UNBOUNDED_TRUSTLINE` (`changeTrust` safety ceiling)
  7. `SOROBAN_CONTRACT_NOT_ALLOWLISTED` & `SOROBAN_CONTRACT_BLOCKED` (`C...` address extraction)
  8. `SOROBAN_FUNCTION_BLOCKED` (blocks privileged Soroban methods like `upgrade`, `set_admin`, `clawback`, `set_authorized`)
  9. `RESERVE_BREACH` & `MEMO_REQUIRED`
- **Role-Based Policy Presets (`src/presets.ts`):** `strict-treasury`, `autonomous-micropay`, and `defi-swap-guard`.
- **Stdio JSON-RPC MCP Server (`src/mcp-server.ts`):** 5 tools (`inspect_stellar_xdr`, `check_account_reserves`, `build_safe_payment_xdr`, `create_x402_challenge`, `verify_x402_payment`) usable directly from Claude Desktop / Cursor / Antigravity / custom agents.
- **Zero-Install Browser Playground & Live Testnet Horizon Inspector (`docs/index.html`):** 6 instant XDR attack/safe presets (including live `Soroban upgrade()` & `Reserve Breach`), role policy presets, live Stellar Testnet Horizon `/fee_stats` + `/accounts/{id}` base-reserve checker, `x402` challenge builder, and one-click Markdown audit memo export.

## Live Verification Proof (`2026-12-11`)
- `npm run typecheck`: **0 errors**
- `npm test`: **31/31 tests passing** across 5 Vitest suites (`reserves`, `x402`, `presets`, `inspector`, `mcp-server`)
- `npm run build`: Compiled `dist/` and bundled browser `docs/guard-bundle.js` cleanly
- `npm run smoke:testnet`:
  ```text
  [Testnet Horizon OK] ledger=6189892 base_fee=100 stroops
  [Safe XDR] verdict=ALLOW riskScore=0
  [Malicious XDR] verdict=DENY riskScore=100 codes=MISSING_TIMEBOUNDS,FEE_CEILING_EXCEEDED,MEMO_REQUIRED,DESTINATION_NOT_ALLOWLISTED,ACCOUNT_TAKEOVER_OP
  [x402 Challenge] memo=x402:32fed905af419450 amountStroops=2500000
  ```
