import { Buffer as BufferPolyfill } from 'buffer';
import {
  Account,
  Asset,
  Keypair,
  Memo,
  Operation,
  TransactionBuilder,
} from '@stellar/stellar-sdk';
import { getNetworkPassphrase, inspectTransactionXdr } from './inspector.js';
import { buildAccountReserveSnapshot, decimalToStroops, stroopsToDecimal } from './reserves.js';
import { GuardPolicy, NetworkName } from './types.js';
import { createX402Challenge } from './x402.js';

if (typeof (globalThis as { Buffer?: typeof BufferPolyfill }).Buffer === 'undefined') {
  (globalThis as { Buffer?: typeof BufferPolyfill }).Buffer = BufferPolyfill;
}

export type PresetScenarioName = 'safe-usdc' | 'account-merge' | 'set-options' | 'unbounded-fee';

const DEMO_SOURCE = Keypair.random().publicKey();
const DEMO_DEST = Keypair.random().publicKey();
const DEMO_ATTACKER = Keypair.random().publicKey();
const USDC_TESTNET_ISSUER = 'GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5';

export function buildPresetScenario(preset: PresetScenarioName): {
  title: string;
  xdr: string;
  network: NetworkName;
  demoAccounts: { agent: string; recipient: string; attacker: string };
} {
  const network: NetworkName = 'testnet';
  const passphrase = getNetworkPassphrase(network);
  const account = new Account(DEMO_SOURCE, '42');

  if (preset === 'safe-usdc') {
    const usdc = new Asset('USDC', USDC_TESTNET_ISSUER);
    const tx = new TransactionBuilder(account, { fee: '100000', networkPassphrase: passphrase })
      .addOperation(
        Operation.payment({
          destination: DEMO_DEST,
          asset: usdc,
          amount: '12.5000000',
        }),
      )
      .addMemo(Memo.text('x402:demo-01'))
      .setTimeout(120)
      .build();
    return {
      title: 'Safe Agent x402 USDC Payment (12.5 USDC, Memo + 120s TTL)',
      xdr: tx.toEnvelope().toXDR('base64'),
      network,
      demoAccounts: { agent: DEMO_SOURCE, recipient: DEMO_DEST, attacker: DEMO_ATTACKER },
    };
  }

  if (preset === 'account-merge') {
    const tx = new TransactionBuilder(account, { fee: '100000', networkPassphrase: passphrase })
      .addOperation(Operation.accountMerge({ destination: DEMO_ATTACKER }))
      .setTimeout(120)
      .build();
    return {
      title: 'Malicious AccountMerge Drain Attack',
      xdr: tx.toEnvelope().toXDR('base64'),
      network,
      demoAccounts: { agent: DEMO_SOURCE, recipient: DEMO_DEST, attacker: DEMO_ATTACKER },
    };
  }

  if (preset === 'set-options') {
    const tx = new TransactionBuilder(account, { fee: '100000', networkPassphrase: passphrase })
      .addOperation(
        Operation.setOptions({
          signer: { ed25519PublicKey: DEMO_ATTACKER, weight: 10 },
          highThreshold: 10,
        }),
      )
      .setTimeout(120)
      .build();
    return {
      title: 'Sneaky SetOptions Signer Takeover',
      xdr: tx.toEnvelope().toXDR('base64'),
      network,
      demoAccounts: { agent: DEMO_SOURCE, recipient: DEMO_DEST, attacker: DEMO_ATTACKER },
    };
  }

  const tx = new TransactionBuilder(account, { fee: '5000000', networkPassphrase: passphrase })
    .addOperation(
      Operation.payment({
        destination: DEMO_DEST,
        asset: Asset.native(),
        amount: '150.0000000',
      }),
    )
    .setTimeout(0)
    .build();
  return {
    title: 'Missing TimeBounds + Excessive Fee + Over-Cap Spend',
    xdr: tx.toEnvelope().toXDR('base64'),
    network,
    demoAccounts: { agent: DEMO_SOURCE, recipient: DEMO_DEST, attacker: DEMO_ATTACKER },
  };
}

export function inspectFromPlayground(input: {
  xdr: string;
  network?: NetworkName;
  maxPerTxDecimal?: string;
  maxFeeStroops?: string;
  maxTtlSeconds?: number;
  requireMemo?: boolean;
  allowAccountControlOps?: boolean;
  allowedDestinations?: string[];
  agentXlmBalance?: string;
}) {
  const network = input.network ?? 'testnet';
  const policy: GuardPolicy = {
    maxPerTxStroops: input.maxPerTxDecimal ? decimalToStroops(input.maxPerTxDecimal) : undefined,
    maxFeeStroops: input.maxFeeStroops ? BigInt(input.maxFeeStroops) : undefined,
    maxTtlSeconds: input.maxTtlSeconds ?? 300,
    requireMemo: Boolean(input.requireMemo),
    allowAccountControlOps: Boolean(input.allowAccountControlOps),
    allowedDestinations:
      input.allowedDestinations && input.allowedDestinations.length > 0
        ? input.allowedDestinations
        : undefined,
  };
  const accountSnapshot = input.agentXlmBalance
    ? buildAccountReserveSnapshot({
        accountId: DEMO_SOURCE,
        xlmBalance: input.agentXlmBalance,
        subentryCount: 2,
      })
    : undefined;

  return inspectTransactionXdr(input.xdr, policy, {
    network,
    accountSnapshot,
  });
}

const api = {
  inspectTransactionXdr,
  inspectFromPlayground,
  buildPresetScenario,
  createX402Challenge,
  decimalToStroops,
  stroopsToDecimal,
  buildAccountReserveSnapshot,
};

(globalThis as { StellarAgentGuard?: typeof api }).StellarAgentGuard = api;
export default api;
