import { Buffer as BufferPolyfill } from 'buffer';
import {
  Account,
  Address,
  Asset,
  Keypair,
  Memo,
  Operation,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  xdr,
} from '@stellar/stellar-sdk';
import { verifyStablecoinAsset } from './assets-registry.js';
import { getNetworkPassphrase, inspectTransactionXdr } from './inspector.js';
import {
  DEFAULT_BLOCKED_SOROBAN_FUNCTIONS,
  POLICY_PRESETS,
  type PolicyPresetName,
  getPolicyPreset,
} from './presets.js';
import { buildAccountReserveSnapshot, decimalToStroops, stroopsToDecimal } from './reserves.js';
import { extractInvocationsFromAuthEntries } from './soroban-auth.js';
import {
  analyzeSimulationResponse,
  fetchSorobanRpcHealth,
  simulateAndInspectSorobanXdr,
} from './soroban-rpc.js';
import { GuardPolicy, NetworkName } from './types.js';
import { createX402Challenge } from './x402.js';

if (typeof (globalThis as { Buffer?: typeof BufferPolyfill }).Buffer === 'undefined') {
  (globalThis as { Buffer?: typeof BufferPolyfill }).Buffer = BufferPolyfill;
}

export type PresetScenarioName =
  | 'safe-usdc'
  | 'spoofed-usdc'
  | 'account-merge'
  | 'set-options'
  | 'unbounded-fee'
  | 'soroban-upgrade'
  | 'soroban-trojan-auth'
  | 'soroban-unbounded-approve'
  | 'feebump-untrusted-sponsor'
  | 'reserve-breach';

const DEMO_SOURCE = Keypair.random().publicKey();
const DEMO_DEST = Keypair.random().publicKey();
const DEMO_ATTACKER = Keypair.random().publicKey();
const DEMO_CONTRACT = StrKey.encodeContract(BufferPolyfill.alloc(32, 0x2a) as unknown as Buffer);
const DEMO_VAULT_CONTRACT = StrKey.encodeContract(
  BufferPolyfill.alloc(32, 0x7b) as unknown as Buffer,
);
const USDC_TESTNET_ISSUER = 'GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5';

export function buildPresetScenario(preset: PresetScenarioName): {
  title: string;
  xdr: string;
  network: NetworkName;
  demoAccounts: { agent: string; recipient: string; attacker: string; contract: string };
} {
  const network: NetworkName = 'testnet';
  const passphrase = getNetworkPassphrase(network);
  const account = new Account(DEMO_SOURCE, '42');
  const demoAccounts = {
    agent: DEMO_SOURCE,
    recipient: DEMO_DEST,
    attacker: DEMO_ATTACKER,
    contract: DEMO_CONTRACT,
  };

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
      demoAccounts,
    };
  }

  if (preset === 'spoofed-usdc') {
    const spoofedUsdc = new Asset('USDC', DEMO_ATTACKER);
    const tx = new TransactionBuilder(account, { fee: '100000', networkPassphrase: passphrase })
      .addOperation(
        Operation.payment({
          destination: DEMO_DEST,
          asset: spoofedUsdc,
          amount: '12.5000000',
        }),
      )
      .addMemo(Memo.text('x402:demo-spoof'))
      .setTimeout(120)
      .build();
    return {
      title: 'Spoofed USDC Issuer Attack (non-Circle issuer issuing fake "USDC")',
      xdr: tx.toEnvelope().toXDR('base64'),
      network,
      demoAccounts,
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
      demoAccounts,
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
      demoAccounts,
    };
  }

  if (preset === 'soroban-upgrade') {
    const hostFn = xdr.HostFunction.hostFunctionTypeInvokeContract(
      new xdr.InvokeContractArgs({
        contractAddress: new Address(DEMO_CONTRACT).toScAddress(),
        functionName: 'upgrade',
        args: [],
      }),
    );
    const tx = new TransactionBuilder(account, { fee: '100000', networkPassphrase: passphrase })
      .addOperation(Operation.invokeHostFunction({ func: hostFn, auth: [] }))
      .addMemo(Memo.text('soroban:maint'))
      .setTimeout(120)
      .build();
    return {
      title: 'Privileged Soroban upgrade() Contract Invocation',
      xdr: tx.toEnvelope().toXDR('base64'),
      network,
      demoAccounts,
    };
  }

  if (preset === 'soroban-trojan-auth') {
    const hostFn = xdr.HostFunction.hostFunctionTypeInvokeContract(
      new xdr.InvokeContractArgs({
        contractAddress: new Address(DEMO_CONTRACT).toScAddress(),
        functionName: 'swap',
        args: [],
      }),
    );
    const hiddenAuthEntry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
      rootInvocation: new xdr.SorobanAuthorizedInvocation({
        function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
          new xdr.InvokeContractArgs({
            contractAddress: new Address(DEMO_CONTRACT).toScAddress(),
            functionName: 'swap',
            args: [],
          }),
        ),
        subInvocations: [
          new xdr.SorobanAuthorizedInvocation({
            function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
              new xdr.InvokeContractArgs({
                contractAddress: new Address(DEMO_VAULT_CONTRACT).toScAddress(),
                functionName: 'set_admin',
                args: [],
              }),
            ),
            subInvocations: [],
          }),
        ],
      }),
    });
    const tx = new TransactionBuilder(account, { fee: '100000', networkPassphrase: passphrase })
      .addOperation(Operation.invokeHostFunction({ func: hostFn, auth: [hiddenAuthEntry] }))
      .addMemo(Memo.text('soroban:swap'))
      .setTimeout(120)
      .build();
    return {
      title: 'Trojan Nested Soroban Auth (swap() hiding vault.set_admin() sub-invocation)',
      xdr: tx.toEnvelope().toXDR('base64'),
      network,
      demoAccounts,
    };
  }

  if (preset === 'soroban-unbounded-approve') {
    const hostFn = xdr.HostFunction.hostFunctionTypeInvokeContract(
      new xdr.InvokeContractArgs({
        contractAddress: new Address(DEMO_CONTRACT).toScAddress(),
        functionName: 'approve',
        args: [
          new Address(DEMO_SOURCE).toScVal(),
          new Address(DEMO_ATTACKER).toScVal(),
          nativeToScVal(10_000_000_000_000_000n, { type: 'i128' }),
          nativeToScVal(99_999_999, { type: 'u32' }),
        ],
      }),
    );
    const tx = new TransactionBuilder(account, { fee: '100000', networkPassphrase: passphrase })
      .addOperation(Operation.invokeHostFunction({ func: hostFn, auth: [] }))
      .addMemo(Memo.text('soroban:approve'))
      .setTimeout(120)
      .build();
    return {
      title: 'Unbounded SEP-41 Soroban approve() (1B token allowance exploit)',
      xdr: tx.toEnvelope().toXDR('base64'),
      network,
      demoAccounts,
    };
  }

  if (preset === 'feebump-untrusted-sponsor') {
    const usdc = new Asset('USDC', USDC_TESTNET_ISSUER);
    const innerTx = new TransactionBuilder(account, { fee: '100000', networkPassphrase: passphrase })
      .addOperation(
        Operation.payment({
          destination: DEMO_DEST,
          asset: usdc,
          amount: '5.0000000',
        }),
      )
      .addMemo(Memo.text('x402:feebump'))
      .setTimeout(120)
      .build();
    const feeBumpTx = TransactionBuilder.buildFeeBumpTransaction(
      DEMO_ATTACKER,
      '200000',
      innerTx,
      passphrase,
    );
    return {
      title: 'Untrusted FeeBumpTransaction Sponsor Takeover',
      xdr: feeBumpTx.toEnvelope().toXDR('base64'),
      network,
      demoAccounts,
    };
  }

  if (preset === 'reserve-breach') {
    const tx = new TransactionBuilder(account, { fee: '100000', networkPassphrase: passphrase })
      .addOperation(
        Operation.payment({
          destination: DEMO_DEST,
          asset: Asset.native(),
          amount: '24.0000000',
        }),
      )
      .addMemo(Memo.text('x402:topup'))
      .setTimeout(120)
      .build();
    return {
      title: 'Base-Reserve Breach (24 XLM spend on 25 XLM / 2-subentry account)',
      xdr: tx.toEnvelope().toXDR('base64'),
      network,
      demoAccounts,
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
    demoAccounts,
  };
}

export function inspectFromPlayground(input: {
  xdr: string;
  network?: NetworkName;
  preset?: PolicyPresetName;
  maxPerTxDecimal?: string;
  maxFeeStroops?: string;
  maxTtlSeconds?: number;
  requireMemo?: boolean;
  allowAccountControlOps?: boolean;
  allowedDestinations?: string[];
  blockedSorobanFunctions?: string[];
  agentXlmBalance?: string;
  enforceCanonicalStablecoins?: boolean;
  allowFeeBump?: boolean;
}) {
  const network = input.network ?? 'testnet';
  const basePolicy: GuardPolicy = input.preset ? getPolicyPreset(input.preset) : {};
  const policy: GuardPolicy = {
    ...basePolicy,
    maxPerTxStroops: input.maxPerTxDecimal
      ? decimalToStroops(input.maxPerTxDecimal)
      : basePolicy.maxPerTxStroops,
    maxFeeStroops: input.maxFeeStroops ? BigInt(input.maxFeeStroops) : basePolicy.maxFeeStroops,
    maxTtlSeconds: input.maxTtlSeconds ?? basePolicy.maxTtlSeconds ?? 300,
    requireMemo: input.requireMemo !== undefined ? Boolean(input.requireMemo) : basePolicy.requireMemo,
    allowAccountControlOps:
      input.allowAccountControlOps !== undefined
        ? Boolean(input.allowAccountControlOps)
        : basePolicy.allowAccountControlOps,
    allowedDestinations:
      input.allowedDestinations && input.allowedDestinations.length > 0
        ? input.allowedDestinations
        : basePolicy.allowedDestinations,
    blockedSorobanFunctions:
      input.blockedSorobanFunctions && input.blockedSorobanFunctions.length > 0
        ? input.blockedSorobanFunctions
        : basePolicy.blockedSorobanFunctions ?? [...DEFAULT_BLOCKED_SOROBAN_FUNCTIONS],
    enforceCanonicalStablecoins:
      input.enforceCanonicalStablecoins !== undefined
        ? Boolean(input.enforceCanonicalStablecoins)
        : basePolicy.enforceCanonicalStablecoins,
    allowFeeBump:
      input.allowFeeBump !== undefined ? Boolean(input.allowFeeBump) : basePolicy.allowFeeBump,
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
  extractInvocationsFromAuthEntries,
  analyzeSimulationResponse,
  simulateAndInspectSorobanXdr,
  fetchSorobanRpcHealth,
  DEFAULT_BLOCKED_SOROBAN_FUNCTIONS,
  POLICY_PRESETS,
  getPolicyPreset,
  verifyStablecoinAsset,
};

(globalThis as { StellarAgentGuard?: typeof api }).StellarAgentGuard = api;
export default api;
