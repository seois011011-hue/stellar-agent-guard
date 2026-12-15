import { Account, Address, Keypair, Operation, StrKey, TransactionBuilder, xdr } from '@stellar/stellar-sdk';
import { describe, expect, it } from 'vitest';
import { getNetworkPassphrase, inspectTransactionXdr } from '../src/inspector.js';
import {
  DEFAULT_BLOCKED_SOROBAN_FUNCTIONS,
  POLICY_PRESETS,
  getPolicyPreset,
} from '../src/presets.js';

const NOW = 1_800_000_000;
const AGENT = Keypair.random();
const CONTRACT_ID = StrKey.encodeContract(Buffer.alloc(32, 0x33));
const PASS = getNetworkPassphrase('testnet');

function makeContractCallXdr(functionName: string): string {
  const hostFn = xdr.HostFunction.hostFunctionTypeInvokeContract(
    new xdr.InvokeContractArgs({
      contractAddress: new Address(CONTRACT_ID).toScAddress(),
      functionName,
      args: [],
    }),
  );
  return new TransactionBuilder(new Account(AGENT.publicKey(), '100'), {
    fee: '100000',
    networkPassphrase: PASS,
    timebounds: { minTime: 0, maxTime: NOW + 60 },
  })
    .addOperation(Operation.invokeHostFunction({ func: hostFn, auth: [] }))
    .build()
    .toEnvelope()
    .toXDR('base64');
}

describe('Soroban function blocklist & named policy presets', () => {
  it('blocks privileged Soroban functions like upgrade when in blockedSorobanFunctions', () => {
    const upgradeXdr = makeContractCallXdr('upgrade');
    const report = inspectTransactionXdr(
      upgradeXdr,
      {
        allowedContracts: [CONTRACT_ID],
        blockedSorobanFunctions: [...DEFAULT_BLOCKED_SOROBAN_FUNCTIONS],
      },
      { nowSeconds: NOW },
    );
    expect(report.verdict).toBe('DENY');
    expect(report.operations[0]?.functionName).toBe('upgrade');
    expect(report.violations.map((v) => v.code)).toContain('SOROBAN_FUNCTION_BLOCKED');
  });

  it('allows non-privileged Soroban calls under defi-swap-guard preset', () => {
    const swapXdr = makeContractCallXdr('swap');
    const policy = getPolicyPreset('defi-swap-guard');
    const report = inspectTransactionXdr(swapXdr, policy, { nowSeconds: NOW });
    expect(report.verdict).toBe('ALLOW');
    expect(report.violations).toEqual([]);
  });

  it('provides strict-treasury, autonomous-micropay, defi-swap-guard, and x402-stablecoin-agent presets as isolated clones', () => {
    const strict = getPolicyPreset('strict-treasury');
    const micropay = getPolicyPreset('autonomous-micropay');
    const swap = getPolicyPreset('defi-swap-guard');
    const x402Stable = getPolicyPreset('x402-stablecoin-agent');

    expect(strict.requireMemo).toBe(true);
    expect(strict.enforceCanonicalStablecoins).toBe(true);
    expect(micropay.requiredMemoPrefix).toBe('x402:');
    expect(swap.maxTtlSeconds).toBe(90);
    expect(x402Stable.enforceCanonicalStablecoins).toBe(true);
    expect(x402Stable.allowFeeBump).toBe(true);
    expect(x402Stable.requiredMemoPrefix).toBe('x402:');
    expect(x402Stable.maxSorobanApprovalStroops).toBe(500_000_000n);

    strict.blockedSorobanFunctions?.push('custom_fn');
    expect(POLICY_PRESETS['strict-treasury'].blockedSorobanFunctions).not.toContain('custom_fn');
  });
});
