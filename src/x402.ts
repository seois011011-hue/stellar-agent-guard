import type { IncomingMessage, ServerResponse } from 'node:http';
import { fetchHorizonTransaction } from './horizon.js';
import { decimalToStroops, stroopsToDecimal } from './reserves.js';
import {
  HorizonOperationRecord,
  HorizonTxRecord,
  NetworkName,
  X402Challenge,
  X402VerificationResult,
} from './types.js';

function randomHex(bytes = 8): string {
  const arr = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
}

function parseAssetSpec(asset: string): { isNative: boolean; code?: string; issuer?: string } {
  const trimmed = asset.trim();
  if (trimmed === 'native' || trimmed.toUpperCase() === 'XLM') {
    return { isNative: true };
  }
  const [code, issuer] = trimmed.split(':');
  if (!code || !issuer) {
    throw new Error(`Invalid asset spec "${asset}": expected "native" or "CODE:ISSUER"`);
  }
  return { isNative: false, code, issuer };
}

function matchesExpectedAsset(op: HorizonOperationRecord, assetSpec: string): boolean {
  const expected = parseAssetSpec(assetSpec);
  if (expected.isNative) {
    return op.asset_type === 'native' || op.type === 'create_account';
  }
  return op.asset_code === expected.code && op.asset_issuer === expected.issuer;
}

export function createX402Challenge(params: {
  destination: string;
  amount: string;
  asset?: string;
  resource: string;
  ttlSeconds?: number;
  network?: NetworkName;
  nowMs?: number;
  nonce?: string;
}): X402Challenge {
  const amountStroops = decimalToStroops(params.amount);
  if (amountStroops <= 0n) {
    throw new Error('x402 challenge amount must be strictly positive');
  }
  const nowMs = params.nowMs ?? Date.now();
  const ttlSeconds = params.ttlSeconds ?? 300;
  const nonce = params.nonce ?? randomHex(8);
  // Stellar MemoText max 28 bytes: "x402:" (5) + 16 hex = 21 bytes
  const memo = `x402:${nonce.slice(0, 16)}`;

  return {
    scheme: 'stellar-x402',
    network: params.network ?? 'testnet',
    resource: params.resource,
    destination: params.destination,
    asset: params.asset ?? 'native',
    amount: stroopsToDecimal(amountStroops),
    amountStroops: amountStroops.toString(),
    memo,
    issuedAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(nowMs + ttlSeconds * 1000).toISOString(),
  };
}

export type FetchTxFn = (
  txHash: string,
  network: NetworkName,
) => Promise<{ tx: HorizonTxRecord; operations: HorizonOperationRecord[] }>;

export async function verifyX402Payment(
  challenge: X402Challenge,
  txHash: string,
  options: {
    fetchTx?: FetchTxFn;
    redeemedHashes?: Set<string>;
    nowMs?: number;
  } = {},
): Promise<X402VerificationResult> {
  const cleanHash = txHash.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleanHash)) {
    return { ok: false, reason: 'INVALID_TX_HASH' };
  }
  if (options.redeemedHashes?.has(cleanHash)) {
    return { ok: false, reason: 'REPLAY_DETECTED' };
  }

  const nowMs = options.nowMs ?? Date.now();
  const expiresMs = Date.parse(challenge.expiresAt);
  if (Number.isFinite(expiresMs) && nowMs > expiresMs) {
    return { ok: false, reason: 'CHALLENGE_EXPIRED' };
  }

  const fetchTx = options.fetchTx ?? ((h, net) => fetchHorizonTransaction(h, net));
  let record: { tx: HorizonTxRecord; operations: HorizonOperationRecord[] };
  try {
    record = await fetchTx(cleanHash, challenge.network);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Horizon fetch error';
    return { ok: false, reason: `TX_LOOKUP_FAILED: ${msg}` };
  }

  if (!record.tx.successful) {
    return { ok: false, reason: 'TX_FAILED' };
  }
  if ((record.tx.memo ?? '') !== challenge.memo) {
    return { ok: false, reason: 'MEMO_MISMATCH' };
  }

  const requiredStroops = BigInt(challenge.amountStroops);
  let matchedPaidStroops = 0n;

  for (const op of record.operations) {
    if (op.type === 'payment' && op.to === challenge.destination && op.amount) {
      if (matchesExpectedAsset(op, challenge.asset)) {
        matchedPaidStroops += decimalToStroops(op.amount);
      }
    } else if (
      op.type === 'create_account' &&
      op.account === challenge.destination &&
      op.starting_balance &&
      parseAssetSpec(challenge.asset).isNative
    ) {
      matchedPaidStroops += decimalToStroops(op.starting_balance);
    }
  }

  if (matchedPaidStroops < requiredStroops) {
    return { ok: false, reason: 'INSUFFICIENT_PAYMENT' };
  }

  options.redeemedHashes?.add(cleanHash);
  return {
    ok: true,
    receipt: {
      verified: true,
      txHash: cleanHash,
      payer: record.tx.source_account,
      destination: challenge.destination,
      asset: challenge.asset,
      amountStroops: matchedPaidStroops.toString(),
      memo: challenge.memo,
      settledAt: record.tx.created_at,
    },
  };
}

export function createNodeX402Gate(config: {
  destination: string;
  amount: string;
  asset?: string;
  network?: NetworkName;
  fetchTx?: FetchTxFn;
  redeemedHashes?: Set<string>;
}) {
  const redeemedHashes = config.redeemedHashes ?? new Set<string>();
  const activeChallenges = new Map<string, X402Challenge>();

  return async function enforceX402(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<X402VerificationResult | null> {
    const txHashHeader = req.headers['x-payment-tx'];
    const memoHeader = req.headers['x-payment-memo'];
    const txHash = Array.isArray(txHashHeader) ? txHashHeader[0] : txHashHeader;
    const memo = Array.isArray(memoHeader) ? memoHeader[0] : memoHeader;

    if (txHash && memo) {
      const challenge = activeChallenges.get(memo);
      if (!challenge) {
        res.statusCode = 402;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'UNKNOWN_OR_EXPIRED_CHALLENGE' }));
        return null;
      }
      const verification = await verifyX402Payment(challenge, txHash, {
        fetchTx: config.fetchTx,
        redeemedHashes,
      });
      if (verification.ok) {
        activeChallenges.delete(memo);
        return verification;
      }
      res.statusCode = 402;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: verification.reason, challenge }));
      return null;
    }

    const challenge = createX402Challenge({
      destination: config.destination,
      amount: config.amount,
      asset: config.asset,
      resource: req.url ?? '/',
      network: config.network,
    });
    activeChallenges.set(challenge.memo, challenge);

    res.statusCode = 402;
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('X-Payment-Required', JSON.stringify(challenge));
    res.end(JSON.stringify({ error: 'PAYMENT_REQUIRED', challenge }));
    return null;
  };
}
