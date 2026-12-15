#!/usr/bin/env node
import * as readline from 'node:readline';
import { pathToFileURL } from 'node:url';
import { FetchLike, buildSafePaymentXdr, fetchAccountReserveSnapshot } from './horizon.js';
import { verifyStablecoinAsset } from './assets-registry.js';
import { inspectTransactionXdr } from './inspector.js';
import { decimalToStroops, stroopsToDecimal } from './reserves.js';
import { simulateAndInspectSorobanXdr } from './soroban-rpc.js';
import { AccountReserveSnapshot, GuardPolicy, NetworkName, X402Challenge } from './types.js';
import { FetchTxFn, createX402Challenge, verifyX402Payment } from './x402.js';

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export const MCP_TOOLS: McpToolDefinition[] = [
  {
    name: 'inspect_stellar_xdr',
    description:
      'Decode a Stellar transaction envelope XDR and run 10 deterministic AI-agent guardrails (timebounds, fee ceiling, spend caps, destination allow/blocklists, takeover ops, trustline bounds, Soroban contract & nested auth sub-invocation inspection, reserve breach & memo policy).',
    inputSchema: {
      type: 'object',
      required: ['xdr'],
      properties: {
        xdr: { type: 'string', description: 'Base64 Stellar transaction envelope XDR' },
        network: { type: 'string', enum: ['testnet', 'mainnet'], default: 'testnet' },
        accountId: { type: 'string', description: 'Optional account ID to live-check minimum XLM reserve headroom' },
        maxPerTxXlm: { type: 'string', description: 'Optional max per-tx spend cap in XLM/asset units' },
        maxFeeStroops: { type: 'string', description: 'Optional max fee in stroops' },
        maxTtlSeconds: { type: 'number', description: 'Optional max timebounds TTL in seconds' },
        requireMemo: { type: 'boolean' },
        allowedDestinations: { type: 'array', items: { type: 'string' } },
        blockedDestinations: { type: 'array', items: { type: 'string' } },
        allowedContracts: { type: 'array', items: { type: 'string' } },
        blockedContracts: { type: 'array', items: { type: 'string' } },
        blockedSorobanFunctions: { type: 'array', items: { type: 'string' } },
        allowAccountControlOps: { type: 'boolean' },
        allowContractCreation: { type: 'boolean' },
        enforceCanonicalStablecoins: { type: 'boolean' },
        maxSorobanApprovalStroops: { type: 'string' },
        allowFeeBump: { type: 'boolean' },
        allowedFeeBumpSponsors: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    name: 'check_account_reserves',
    description:
      'Fetch live Stellar account balances, subentries, sponsoring counts, minimum XLM reserve, and spendable XLM headroom from Horizon.',
    inputSchema: {
      type: 'object',
      required: ['accountId'],
      properties: {
        accountId: { type: 'string', description: 'Stellar G... public key' },
        network: { type: 'string', enum: ['testnet', 'mainnet'], default: 'testnet' },
      },
    },
  },
  {
    name: 'build_safe_payment_xdr',
    description:
      'Construct an unsigned Stellar payment XDR with finite timeout bounds and inspect it immediately through the guardrail policy.',
    inputSchema: {
      type: 'object',
      required: ['sourceAccount', 'sequence', 'destination', 'amount'],
      properties: {
        sourceAccount: { type: 'string' },
        sequence: { type: 'string' },
        destination: { type: 'string' },
        amount: { type: 'string' },
        assetCode: { type: 'string' },
        assetIssuer: { type: 'string' },
        memoText: { type: 'string' },
        feeStroops: { type: 'number' },
        ttlSeconds: { type: 'number' },
        network: { type: 'string', enum: ['testnet', 'mainnet'], default: 'testnet' },
      },
    },
  },
  {
    name: 'create_x402_challenge',
    description:
      'Generate a Stellar HTTP 402 (x402) payment challenge with unique replay-proof memo and expiry window.',
    inputSchema: {
      type: 'object',
      required: ['destination', 'amount', 'resource'],
      properties: {
        destination: { type: 'string' },
        amount: { type: 'string' },
        asset: { type: 'string', default: 'native', description: 'native or CODE:ISSUER (e.g. USDC:GA5Z...)' },
        resource: { type: 'string' },
        ttlSeconds: { type: 'number', default: 300 },
        network: { type: 'string', enum: ['testnet', 'mainnet'], default: 'testnet' },
      },
    },
  },
  {
    name: 'verify_x402_payment',
    description:
      'Verify a submitted Stellar transaction hash against an issued x402 challenge on Horizon, preventing replay and underpayment.',
    inputSchema: {
      type: 'object',
      required: ['challenge', 'txHash'],
      properties: {
        challenge: { type: 'object' },
        txHash: { type: 'string' },
      },
    },
  },
  {
    name: 'simulate_soroban_xdr',
    description:
      'Run static 10-rule inspection plus Soroban RPC simulateTransaction pre-flight check to uncover hidden nested cross-contract sub-invocations, resource fees, restore requirements, and execution failures.',
    inputSchema: {
      type: 'object',
      required: ['xdr'],
      properties: {
        xdr: { type: 'string', description: 'Base64 Stellar/Soroban transaction envelope XDR' },
        network: { type: 'string', enum: ['testnet', 'mainnet'], default: 'testnet' },
        rpcUrl: { type: 'string', description: 'Optional custom Soroban JSON-RPC URL' },
        maxResourceFeeStroops: { type: 'string', description: 'Optional max Soroban minResourceFee in stroops' },
        maxFeeStroops: { type: 'string', description: 'Optional max outer fee in stroops' },
        maxPerTxXlm: { type: 'string', description: 'Optional max per-tx spend cap in XLM/asset units' },
        requireMemo: { type: 'boolean' },
        allowedContracts: { type: 'array', items: { type: 'string' } },
        blockedContracts: { type: 'array', items: { type: 'string' } },
        blockedSorobanFunctions: { type: 'array', items: { type: 'string' } },
        allowContractCreation: { type: 'boolean' },
        enforceCanonicalStablecoins: { type: 'boolean' },
        maxSorobanApprovalStroops: { type: 'string' },
        maxAuthLedgerHorizon: { type: 'number' },
      },
    },
  },
  {
    name: 'verify_stablecoin_asset',
    description:
      'Verify whether a Stellar asset code and issuer belong to canonical 2026 Stellar stablecoin issuers (USDC, EURC, PYUSD, USDT0, USDE, MGUSD, YLDS) or caller-supplied customTrustedIssuers.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        code: { type: 'string', description: 'Asset code (e.g. USDC, EURC, PYUSD)' },
        issuer: { type: 'string', description: '56-char Stellar G... issuer address' },
        network: { type: 'string', enum: ['testnet', 'mainnet'], default: 'testnet' },
        customTrustedIssuers: {
          type: 'object',
          additionalProperties: { type: 'array', items: { type: 'string' } },
        },
      },
      required: ['code', 'issuer'],
    },
  },
];

export interface McpDeps {
  fetchReserveSnapshot?: (accountId: string, network: NetworkName) => Promise<AccountReserveSnapshot>;
  fetchTx?: FetchTxFn;
  fetchImpl?: FetchLike;
  redeemedHashes?: Set<string>;
}

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

function serializeSnapshot(s: AccountReserveSnapshot) {
  return {
    accountId: s.accountId,
    xlmBalance: stroopsToDecimal(s.xlmBalanceStroops),
    xlmBalanceStroops: s.xlmBalanceStroops.toString(),
    sellingLiabilitiesStroops: s.sellingLiabilitiesStroops.toString(),
    subentryCount: s.subentryCount,
    numSponsoring: s.numSponsoring,
    numSponsored: s.numSponsored,
    minReserveXlm: stroopsToDecimal(s.minReserveStroops),
    minReserveStroops: s.minReserveStroops.toString(),
    spendableXlm: stroopsToDecimal(s.spendableXlmStroops),
    spendableXlmStroops: s.spendableXlmStroops.toString(),
  };
}

export async function handleMcpRequest(
  req: JsonRpcRequest,
  deps: McpDeps = {},
): Promise<Record<string, unknown> | null> {
  const id = req.id ?? null;

  if (req.method === 'notifications/initialized' || req.method === 'notifications/cancelled') {
    return null;
  }

  if (req.method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'stellar-agent-guard', version: '0.4.0' },
      },
    };
  }

  if (req.method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: MCP_TOOLS },
    };
  }

  if (req.method === 'tools/call') {
    const toolName = String(req.params?.name ?? '');
    const args = (req.params?.arguments ?? {}) as Record<string, unknown>;
    const fetchReserve =
      deps.fetchReserveSnapshot ?? ((acc, net) => fetchAccountReserveSnapshot(acc, net));

    try {
      if (toolName === 'inspect_stellar_xdr') {
        const network = (args.network as NetworkName) ?? 'testnet';
        const policy: GuardPolicy = {
          maxPerTxStroops: args.maxPerTxXlm
            ? decimalToStroops(String(args.maxPerTxXlm))
            : undefined,
          maxFeeStroops: args.maxFeeStroops ? BigInt(String(args.maxFeeStroops)) : undefined,
          maxTtlSeconds: typeof args.maxTtlSeconds === 'number' ? args.maxTtlSeconds : undefined,
          requireMemo: typeof args.requireMemo === 'boolean' ? args.requireMemo : undefined,
          allowedDestinations: Array.isArray(args.allowedDestinations)
            ? args.allowedDestinations.map(String)
            : undefined,
          blockedDestinations: Array.isArray(args.blockedDestinations)
            ? args.blockedDestinations.map(String)
            : undefined,
          allowedContracts: Array.isArray(args.allowedContracts)
            ? args.allowedContracts.map(String)
            : undefined,
          blockedContracts: Array.isArray(args.blockedContracts)
            ? args.blockedContracts.map(String)
            : undefined,
          blockedSorobanFunctions: Array.isArray(args.blockedSorobanFunctions)
            ? args.blockedSorobanFunctions.map(String)
            : undefined,
          allowAccountControlOps:
            typeof args.allowAccountControlOps === 'boolean'
              ? args.allowAccountControlOps
              : undefined,
          allowContractCreation:
            typeof args.allowContractCreation === 'boolean'
              ? args.allowContractCreation
              : undefined,
          enforceCanonicalStablecoins:
            typeof args.enforceCanonicalStablecoins === 'boolean'
              ? args.enforceCanonicalStablecoins
              : undefined,
          maxSorobanApprovalStroops: args.maxSorobanApprovalStroops
            ? BigInt(String(args.maxSorobanApprovalStroops))
            : undefined,
          allowFeeBump:
            typeof args.allowFeeBump === 'boolean' ? args.allowFeeBump : undefined,
          allowedFeeBumpSponsors: Array.isArray(args.allowedFeeBumpSponsors)
            ? args.allowedFeeBumpSponsors.map(String)
            : undefined,
        };
        const accountSnapshot = args.accountId
          ? await fetchReserve(String(args.accountId), network)
          : undefined;
        const report = inspectTransactionXdr(String(args.xdr ?? ''), policy, {
          network,
          accountSnapshot,
        });
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: JSON.stringify(report, null, 2) }] },
        };
      }

      if (toolName === 'check_account_reserves') {
        const network = (args.network as NetworkName) ?? 'testnet';
        const snap = await fetchReserve(String(args.accountId ?? ''), network);
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(serializeSnapshot(snap), null, 2) }],
          },
        };
      }

      if (toolName === 'build_safe_payment_xdr') {
        const network = (args.network as NetworkName) ?? 'testnet';
        const built = await buildSafePaymentXdr({
          sourceAccount: String(args.sourceAccount),
          sequence: String(args.sequence),
          destination: String(args.destination),
          amount: String(args.amount),
          assetCode: args.assetCode ? String(args.assetCode) : undefined,
          assetIssuer: args.assetIssuer ? String(args.assetIssuer) : undefined,
          memoText: args.memoText ? String(args.memoText) : undefined,
          feeStroops: typeof args.feeStroops === 'number' ? args.feeStroops : undefined,
          ttlSeconds: typeof args.ttlSeconds === 'number' ? args.ttlSeconds : undefined,
          network,
        });
        const report = inspectTransactionXdr(built.xdr, {}, { network });
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify({ ...built, report }, null, 2) }],
          },
        };
      }

      if (toolName === 'create_x402_challenge') {
        const challenge = createX402Challenge({
          destination: String(args.destination),
          amount: String(args.amount),
          asset: args.asset ? String(args.asset) : undefined,
          resource: String(args.resource),
          ttlSeconds: typeof args.ttlSeconds === 'number' ? args.ttlSeconds : undefined,
          network: (args.network as NetworkName) ?? 'testnet',
        });
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: JSON.stringify(challenge, null, 2) }] },
        };
      }

      if (toolName === 'verify_x402_payment') {
        const verification = await verifyX402Payment(
          args.challenge as X402Challenge,
          String(args.txHash ?? ''),
          {
            fetchTx: deps.fetchTx,
            redeemedHashes: deps.redeemedHashes,
          },
        );
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: JSON.stringify(verification, null, 2) }] },
        };
      }

      if (toolName === 'simulate_soroban_xdr') {
        const network = (args.network as NetworkName) ?? 'testnet';
        const policy: GuardPolicy = {
          maxPerTxStroops: args.maxPerTxXlm
            ? decimalToStroops(String(args.maxPerTxXlm))
            : undefined,
          maxFeeStroops: args.maxFeeStroops ? BigInt(String(args.maxFeeStroops)) : undefined,
          maxResourceFeeStroops: args.maxResourceFeeStroops
            ? BigInt(String(args.maxResourceFeeStroops))
            : undefined,
          requireMemo: typeof args.requireMemo === 'boolean' ? args.requireMemo : undefined,
          allowedContracts: Array.isArray(args.allowedContracts)
            ? args.allowedContracts.map(String)
            : undefined,
          blockedContracts: Array.isArray(args.blockedContracts)
            ? args.blockedContracts.map(String)
            : undefined,
          blockedSorobanFunctions: Array.isArray(args.blockedSorobanFunctions)
            ? args.blockedSorobanFunctions.map(String)
            : undefined,
          allowContractCreation:
            typeof args.allowContractCreation === 'boolean'
              ? args.allowContractCreation
              : undefined,
          enforceCanonicalStablecoins:
            typeof args.enforceCanonicalStablecoins === 'boolean'
              ? args.enforceCanonicalStablecoins
              : undefined,
          maxSorobanApprovalStroops: args.maxSorobanApprovalStroops
            ? BigInt(String(args.maxSorobanApprovalStroops))
            : undefined,
          maxAuthLedgerHorizon:
            typeof args.maxAuthLedgerHorizon === 'number'
              ? args.maxAuthLedgerHorizon
              : undefined,
        };
        const report = await simulateAndInspectSorobanXdr(String(args.xdr ?? ''), policy, {
          network,
          rpcUrl: args.rpcUrl ? String(args.rpcUrl) : undefined,
          fetchImpl: deps.fetchImpl,
        });
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: JSON.stringify(report, null, 2) }] },
        };
      }

      if (toolName === 'verify_stablecoin_asset') {
        const network = args.network === 'mainnet' ? 'mainnet' : 'testnet';
        const customRaw =
          args.customTrustedIssuers && typeof args.customTrustedIssuers === 'object'
            ? (args.customTrustedIssuers as Record<string, unknown>)
            : undefined;
        const customTrustedIssuers = customRaw
          ? Object.fromEntries(
              Object.entries(customRaw).map(([k, v]) => [k, Array.isArray(v) ? v.map(String) : []]),
            )
          : undefined;
        const verification = verifyStablecoinAsset(
          String(args.code ?? ''),
          String(args.issuer ?? ''),
          network,
          customTrustedIssuers,
        );
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: JSON.stringify(verification, null, 2) }] },
        };
      }

      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Unknown tool: ${toolName}` },
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Tool execution error';
      return {
        jsonrpc: '2.0',
        id,
        result: { isError: true, content: [{ type: 'text', text: msg }] },
      };
    }
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${req.method}` },
  };
}

export function startStdioMcpServer(): void {
  const redeemedHashes = new Set<string>();
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed) as JsonRpcRequest;
      const resp = await handleMcpRequest(req, { redeemedHashes });
      if (resp) {
        process.stdout.write(`${JSON.stringify(resp)}\n`);
      }
    } catch {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`,
      );
    }
  });
}

const isEntry =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isEntry) {
  startStdioMcpServer();
}
