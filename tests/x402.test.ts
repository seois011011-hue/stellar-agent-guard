import type { IncomingMessage, ServerResponse } from 'node:http';
import { Keypair } from '@stellar/stellar-sdk';
import { describe, expect, it } from 'vitest';
import {
  createNodeX402Gate,
  createX402Challenge,
  verifyX402Payment,
} from '../src/x402.js';

const MERCHANT = Keypair.random().publicKey();
const PAYER = Keypair.random().publicKey();
const ISSUER = Keypair.random().publicKey();
const TX_HASH = 'a'.repeat(64);

describe('Stellar x402 payment challenge & verifier', () => {
  it('creates an x402 challenge with exact stroops and replay-proof memo', () => {
    const ch = createX402Challenge({
      destination: MERCHANT,
      amount: '0.25',
      asset: `USDC:${ISSUER}`,
      resource: '/api/quote',
      network: 'testnet',
      nowMs: 1_700_000_000_000,
      nonce: '0123456789abcdef',
    });

    expect(ch.scheme).toBe('stellar-x402');
    expect(ch.amount).toBe('0.25');
    expect(ch.amountStroops).toBe('2500000');
    expect(ch.memo).toBe('x402:0123456789abcdef');
    expect(ch.expiresAt).toBe('2023-11-14T22:18:20.000Z');
  });

  it('verifies a matching USDC settlement on Horizon and prevents txHash replay', async () => {
    const challenge = createX402Challenge({
      destination: MERCHANT,
      amount: '1.5',
      asset: `USDC:${ISSUER}`,
      resource: '/api/data',
      nowMs: 1_800_000_000_000,
      nonce: 'deadbeef12345678',
    });
    const redeemedHashes = new Set<string>();

    const fetchTx = async () => ({
      tx: {
        hash: TX_HASH,
        successful: true,
        created_at: '2026-12-11T05:00:00Z',
        memo_type: 'text',
        memo: challenge.memo,
        source_account: PAYER,
      },
      operations: [
        {
          type: 'payment',
          from: PAYER,
          to: MERCHANT,
          amount: '1.5000000',
          asset_type: 'credit_alphanum4',
          asset_code: 'USDC',
          asset_issuer: ISSUER,
        },
      ],
    });

    const first = await verifyX402Payment(challenge, TX_HASH, {
      fetchTx,
      redeemedHashes,
      nowMs: 1_800_000_010_000,
    });
    expect(first.ok).toBe(true);
    expect(first.receipt?.payer).toBe(PAYER);
    expect(first.receipt?.amountStroops).toBe('15000000');

    // Second attempt with same txHash must be blocked
    const replay = await verifyX402Payment(challenge, TX_HASH, {
      fetchTx,
      redeemedHashes,
      nowMs: 1_800_000_020_000,
    });
    expect(replay.ok).toBe(false);
    expect(replay.reason).toBe('REPLAY_DETECTED');
  });

  it('rejects failed transactions, memo mismatches, insufficient payments, and expired challenges', async () => {
    const ch = createX402Challenge({
      destination: MERCHANT,
      amount: '2',
      resource: '/api/run',
      nowMs: 1_800_000_000_000,
      ttlSeconds: 60,
      nonce: 'abcdef0123456789',
    });

    const expired = await verifyX402Payment(ch, TX_HASH, {
      nowMs: 1_800_000_100_000,
    });
    expect(expired).toEqual({ ok: false, reason: 'CHALLENGE_EXPIRED' });

    const failedTx = await verifyX402Payment(ch, TX_HASH, {
      nowMs: 1_800_000_010_000,
      fetchTx: async () => ({
        tx: { hash: TX_HASH, successful: false, created_at: '', source_account: PAYER, memo: ch.memo },
        operations: [],
      }),
    });
    expect(failedTx).toEqual({ ok: false, reason: 'TX_FAILED' });

    const badMemo = await verifyX402Payment(ch, TX_HASH, {
      nowMs: 1_800_000_010_000,
      fetchTx: async () => ({
        tx: { hash: TX_HASH, successful: true, created_at: '', source_account: PAYER, memo: 'wrong' },
        operations: [],
      }),
    });
    expect(badMemo).toEqual({ ok: false, reason: 'MEMO_MISMATCH' });

    const underpaid = await verifyX402Payment(ch, TX_HASH, {
      nowMs: 1_800_000_010_000,
      fetchTx: async () => ({
        tx: { hash: TX_HASH, successful: true, created_at: '', source_account: PAYER, memo: ch.memo },
        operations: [
          { type: 'payment', to: MERCHANT, asset_type: 'native', amount: '1.9000000' },
        ],
      }),
    });
    expect(underpaid).toEqual({ ok: false, reason: 'INSUFFICIENT_PAYMENT' });
  });

  it('enforces HTTP 402 challenge-then-verify middleware flow', async () => {
    const gate = createNodeX402Gate({
      destination: MERCHANT,
      amount: '0.5',
      fetchTx: async () => ({
        tx: {
          hash: TX_HASH,
          successful: true,
          created_at: '2026-12-11T05:10:00Z',
          source_account: PAYER,
          memo: issuedMemo,
        },
        operations: [
          { type: 'payment', to: MERCHANT, asset_type: 'native', amount: '0.5000000' },
        ],
      }),
    });

    const headers1: Record<string, string> = {};
    let body1 = '';
    const res1 = {
      statusCode: 200,
      setHeader: (k: string, v: string) => {
        headers1[k] = v;
      },
      end: (b: string) => {
        body1 = b;
      },
    } as unknown as ServerResponse;

    const r1 = await gate({ url: '/api/alpha', headers: {} } as IncomingMessage, res1);
    expect(r1).toBeNull();
    expect(res1.statusCode).toBe(402);
    const issuedChallenge = JSON.parse(body1).challenge;
    const issuedMemo = issuedChallenge.memo;

    const res2 = {
      statusCode: 200,
      setHeader: () => {},
      end: () => {},
    } as unknown as ServerResponse;
    const r2 = await gate(
      {
        url: '/api/alpha',
        headers: { 'x-payment-tx': TX_HASH, 'x-payment-memo': issuedMemo },
      } as unknown as IncomingMessage,
      res2,
    );
    expect(r2?.ok).toBe(true);
    expect(r2?.receipt?.txHash).toBe(TX_HASH);
  });

  it('rejects malformed txHash without querying Horizon', async () => {
    const ch = createX402Challenge({
      destination: MERCHANT,
      amount: '1',
      resource: '/api/data',
      nonce: '1122334455667788',
    });
    let called = false;
    const res = await verifyX402Payment(ch, 'not-a-64-hex-hash', {
      fetchTx: async () => {
        called = true;
        throw new Error('should not fetch');
      },
    });
    expect(res).toEqual({ ok: false, reason: 'INVALID_TX_HASH' });
    expect(called).toBe(false);
  });
});
