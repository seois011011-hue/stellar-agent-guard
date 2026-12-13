# AGENTS.md — Stellar Agent Guard

Quick verification guide for judges, developers, and AI coding agents reviewing `stellar-agent-guard` (`Stellar Hacks: Full Orbit`).

## What This Repository Does
`stellar-agent-guard` is a TypeScript SDK, CLI, stdio MCP server (`6` tools), interactive playground, and HTTP `402` (`x402`) payment gate that inspects unsigned Stellar & Soroban transaction XDRs before signing and verifies on-chain Horizon settlements.

## Setup
- Runtime: Node.js `>= 20` (no API keys or funded wallet secrets required for tests or live Testnet demo; `npm run demo:testnet` funds ephemeral in-memory keys via Stellar Testnet Friendbot).
- Install dependencies:
  ```bash
  npm install
  ```

## Test & Build Commands
```bash
npm run typecheck
npm test
npm run build
```

## One-Command Live Stellar Testnet Demo
```bash
npm run demo:testnet
```
This runs `dist/testnet-live-e2e.js`, queries live Soroban Testnet RPC health, funds two ephemeral Testnet keypairs via Friendbot, computes live Horizon minimum reserves, issues an `x402` challenge, inspects and submits a signed XDR live to Horizon Testnet, verifies the `txHash` against Horizon with replay protection, and confirms `AccountMerge` + Trojan nested Soroban `op.auth` sub-invocation XDRs are rejected with `DENY`.

## Start the MCP Server (`stdio`)
```bash
npx stellar-agent-guard mcp
```
