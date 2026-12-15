#!/usr/bin/env node
import { fetchAccountReserveSnapshot } from './horizon.js';
import { verifyStablecoinAsset } from './assets-registry.js';
import { inspectTransactionXdr } from './inspector.js';
import { startStdioMcpServer } from './mcp-server.js';
import { decimalToStroops, stroopsToDecimal } from './reserves.js';
import { simulateAndInspectSorobanXdr } from './soroban-rpc.js';
import { GuardPolicy, NetworkName } from './types.js';
import { createX402Challenge } from './x402.js';

function readFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

async function main(): Promise<void> {
  const [, , cmd, ...rest] = process.argv;

  if (!cmd || cmd === '--help' || cmd === '-h') {
    console.log(
      [
        'stellar-agent-guard — Stellar & Soroban AI Agent Guardrails + x402 CLI',
        '',
        'Commands:',
        '  inspect <xdr-base64> [--network testnet|mainnet] [--max-xlm 100] [--max-fee 1000000] [--require-memo]',
        '  verify-asset <code> <issuer> [--network testnet|mainnet]',
        '  simulate <xdr-base64> [--network testnet|mainnet] [--rpc-url https://...] [--max-resource-fee 5000000]',
        '  reserves <G...> [--network testnet|mainnet]',
        '  x402-challenge --dest <G...> --amount <num> --resource </api/...> [--asset native|CODE:ISSUER] [--network testnet|mainnet]',
        '  mcp',
      ].join('\n'),
    );
    return;
  }

  if (cmd === 'mcp') {
    startStdioMcpServer();
    return;
  }

  if (cmd === 'inspect') {
    const xdr = rest[0];
    if (!xdr) {
      throw new Error('Missing <xdr-base64> argument');
    }
    const network = (readFlag(rest, '--network') as NetworkName) ?? 'testnet';
    const maxXlm = readFlag(rest, '--max-xlm');
    const maxFee = readFlag(rest, '--max-fee');
    const policy: GuardPolicy = {
      maxPerTxStroops: maxXlm ? decimalToStroops(maxXlm) : undefined,
      maxFeeStroops: maxFee ? BigInt(maxFee) : undefined,
      requireMemo: rest.includes('--require-memo'),
    };
    const report = inspectTransactionXdr(xdr, policy, { network });
    console.log(JSON.stringify(report, null, 2));
    if (report.verdict === 'DENY') {
      process.exitCode = 2;
    }
    return;
  }

  if (cmd === 'simulate') {
    const xdr = rest[0];
    if (!xdr) {
      throw new Error('Missing <xdr-base64> argument');
    }
    const network = (readFlag(rest, '--network') as NetworkName) ?? 'testnet';
    const rpcUrl = readFlag(rest, '--rpc-url');
    const maxResourceFee = readFlag(rest, '--max-resource-fee');
    const policy: GuardPolicy = {
      maxResourceFeeStroops: maxResourceFee ? BigInt(maxResourceFee) : undefined,
      requireMemo: rest.includes('--require-memo'),
    };
    const report = await simulateAndInspectSorobanXdr(xdr, policy, { network, rpcUrl });
    console.log(JSON.stringify(report, null, 2));
    if (report.verdict === 'DENY') {
      process.exitCode = 2;
    }
    return;
  }

  if (cmd === 'reserves') {
    const accountId = rest[0];
    if (!accountId) {
      throw new Error('Missing <G...> account ID argument');
    }
    const network = (readFlag(rest, '--network') as NetworkName) ?? 'testnet';
    const snap = await fetchAccountReserveSnapshot(accountId, network);
    console.log(
      JSON.stringify(
        {
          accountId: snap.accountId,
          xlmBalance: stroopsToDecimal(snap.xlmBalanceStroops),
          minReserveXlm: stroopsToDecimal(snap.minReserveStroops),
          spendableXlm: stroopsToDecimal(snap.spendableXlmStroops),
          subentryCount: snap.subentryCount,
        },
        null,
        2,
      ),
    );
    return;
  }

  if (cmd === 'x402-challenge') {
    const destination = readFlag(rest, '--dest');
    const amount = readFlag(rest, '--amount');
    const resource = readFlag(rest, '--resource') ?? '/api/resource';
    if (!destination || !amount) {
      throw new Error('x402-challenge requires --dest <G...> and --amount <decimal>');
    }
    const challenge = createX402Challenge({
      destination,
      amount,
      resource,
      asset: readFlag(rest, '--asset') ?? 'native',
      network: (readFlag(rest, '--network') as NetworkName) ?? 'testnet',
    });
    console.log(JSON.stringify(challenge, null, 2));
    return;
  }

  if (cmd === 'verify-asset') {
    const code = rest[0];
    const issuer = rest[1];
    if (!code || !issuer) {
      throw new Error('verify-asset requires <code> <issuer> arguments');
    }
    const network = (readFlag(rest, '--network') as NetworkName) ?? 'testnet';
    const result = verifyStablecoinAsset(code, issuer, network);
    console.log(JSON.stringify(result, null, 2));
    if (result.status !== 'VERIFIED' && result.status !== 'CUSTOM_ASSET') {
      process.exitCode = 2;
    }
    return;
  }

  throw new Error(`Unknown command: ${cmd}`);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
