import {
  Account,
  Address,
  Keypair,
  Memo,
  Networks,
  Operation,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  xdr,
} from '@stellar/stellar-sdk';
import { describe, expect, it } from 'vitest';
import { inspectTransactionXdr } from '../src/inspector.js';
import { DEFAULT_BLOCKED_SOROBAN_FUNCTIONS } from '../src/presets.js';
import { analyzeSimulationResponse, simulateAndInspectSorobanXdr } from '../src/soroban-rpc.js';

const AGENT = Keypair.random().publicKey();
const ROUTER = StrKey.encodeContract(Buffer.alloc(32, 0x11));
const VAULT = StrKey.encodeContract(Buffer.alloc(32, 0x22));
const TOKEN = StrKey.encodeContract(Buffer.alloc(32, 0x33));

function makeNestedAuthEntry(subContractId: string, subFnName: string): xdr.SorobanAuthorizationEntry {
  return new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        new xdr.InvokeContractArgs({
          contractAddress: new Address(ROUTER).toScAddress(),
          functionName: 'swap',
          args: [nativeToScVal(100n, { type: 'i128' })],
        }),
      ),
      subInvocations: [
        new xdr.SorobanAuthorizedInvocation({
          function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
            new xdr.InvokeContractArgs({
              contractAddress: new Address(subContractId).toScAddress(),
              functionName: subFnName,
              args: [],
            }),
          ),
          subInvocations: [],
        }),
      ],
    }),
  });
}

function buildSorobanSwapXdr(authEntries: xdr.SorobanAuthorizationEntry[]): string {
  const hostFn = xdr.HostFunction.hostFunctionTypeInvokeContract(
    new xdr.InvokeContractArgs({
      contractAddress: new Address(ROUTER).toScAddress(),
      functionName: 'swap',
      args: [],
    }),
  );
  const tx = new TransactionBuilder(new Account(AGENT, '10'), {
    fee: '100000',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(Operation.invokeHostFunction({ func: hostFn, auth: authEntries }))
    .addMemo(Memo.text('soroban:swap'))
    .setTimeout(120)
    .build();
  return tx.toEnvelope().toXDR('base64');
}

describe('Soroban auth sub-invocation and RPC simulation guardrails', () => {
  it('blocks hidden nested blocked function inside op.auth', () => {
    const xdrB64 = buildSorobanSwapXdr([makeNestedAuthEntry(VAULT, 'set_admin')]);
    const report = inspectTransactionXdr(xdrB64, {
      blockedSorobanFunctions: [...DEFAULT_BLOCKED_SOROBAN_FUNCTIONS],
    });
    expect(report.verdict).toBe('DENY');
    expect(report.violations.some((v) => v.code === 'SOROBAN_SUBINVOCATION_BLOCKED')).toBe(true);
    const invs = report.operations[0]?.details?.authInvocations as Array<{
      depth: number;
      functionName?: string;
    }>;
    expect(invs.some((i) => i.depth === 1 && i.functionName === 'set_admin')).toBe(true);
  });

  it('rejects un-allowlisted nested contract inside op.auth', () => {
    const xdrB64 = buildSorobanSwapXdr([makeNestedAuthEntry(VAULT, 'deposit')]);
    const report = inspectTransactionXdr(xdrB64, {
      allowedContracts: [ROUTER],
    });
    expect(report.verdict).toBe('DENY');
    expect(report.violations.some((v) => v.code === 'SOROBAN_SUBINVOCATION_NOT_ALLOWLISTED')).toBe(
      true,
    );
  });

  it('allows clean nested sub-invocation when both contracts are allowlisted', () => {
    const xdrB64 = buildSorobanSwapXdr([makeNestedAuthEntry(TOKEN, 'transfer')]);
    const report = inspectTransactionXdr(xdrB64, {
      allowedContracts: [ROUTER, TOKEN],
      blockedSorobanFunctions: [...DEFAULT_BLOCKED_SOROBAN_FUNCTIONS],
    });
    expect(report.verdict).toBe('ALLOW');
    expect(report.violations).toHaveLength(0);
  });

  it('analyzes Soroban RPC simulation results for upgrade, errors, restore, and fee ceilings', () => {
    const hiddenUpgradeB64 = makeNestedAuthEntry(VAULT, 'upgrade').toXDR('base64');
    const simDeny = analyzeSimulationResponse(
      {
        latestLedger: 123456,
        minResourceFee: '9000000',
        restorePreamble: { minResourceFee: '250000' },
        results: [{ auth: [hiddenUpgradeB64] }],
      },
      {
        maxResourceFeeStroops: 1_000_000n,
        blockedSorobanFunctions: [...DEFAULT_BLOCKED_SOROBAN_FUNCTIONS],
      },
      { rpcUrl: 'https://soroban-testnet.stellar.org' },
    );

    expect(simDeny.verdict).toBe('DENY');
    expect(simDeny.restoreRequired).toBe(true);
    expect(simDeny.violations.some((v) => v.code === 'SOROBAN_SUBINVOCATION_BLOCKED')).toBe(true);
    expect(simDeny.violations.some((v) => v.code === 'SOROBAN_RESOURCE_FEE_EXCEEDED')).toBe(true);
    expect(simDeny.violations.some((v) => v.code === 'SOROBAN_RESTORE_REQUIRED')).toBe(true);

    const simErr = analyzeSimulationResponse({ error: 'HostError: unreachable' }, {});
    expect(simErr.verdict).toBe('DENY');
    expect(simErr.violations[0]?.code).toBe('SOROBAN_SIMULATION_ERROR');

    const simWarn = analyzeSimulationResponse(
      { minResourceFee: '100000', restorePreamble: { minResourceFee: '50000' }, results: [] },
      { maxResourceFeeStroops: 500_000n },
    );
    expect(simWarn.verdict).toBe('WARN');

    const cleanAuthB64 = makeNestedAuthEntry(TOKEN, 'transfer').toXDR('base64');
    const simAllow = analyzeSimulationResponse(
      { minResourceFee: '120000', results: [{ auth: [cleanAuthB64] }] },
      {
        allowedContracts: [ROUTER, TOKEN],
        maxResourceFeeStroops: 500_000n,
        blockedSorobanFunctions: [...DEFAULT_BLOCKED_SOROBAN_FUNCTIONS],
      },
    );
    expect(simAllow.verdict).toBe('ALLOW');
    expect(simAllow.invocations).toHaveLength(2);
  });

  it('combines static XDR inspection and RPC simulation pre-flight cleanly', async () => {
    const cleanTxXdr = buildSorobanSwapXdr([]);
    const hiddenClawbackB64 = makeNestedAuthEntry(VAULT, 'clawback').toXDR('base64');
    const combined = await simulateAndInspectSorobanXdr(
      cleanTxXdr,
      {
        allowedContracts: [ROUTER],
        blockedSorobanFunctions: [...DEFAULT_BLOCKED_SOROBAN_FUNCTIONS],
        maxResourceFeeStroops: 500_000n,
      },
      {
        network: 'testnet',
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: 1,
              result: {
                latestLedger: 6189999,
                minResourceFee: '210000',
                results: [{ auth: [hiddenClawbackB64] }],
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
      },
    );

    expect(combined.staticReport.verdict).toBe('ALLOW');
    expect(combined.simulation.verdict).toBe('DENY');
    expect(combined.verdict).toBe('DENY');
    expect(combined.violations.some((v) => v.code === 'SOROBAN_SUBINVOCATION_BLOCKED')).toBe(true);
    expect(combined.violations.some((v) => v.code === 'SOROBAN_SUBINVOCATION_NOT_ALLOWLISTED')).toBe(
      true,
    );
  });
});
