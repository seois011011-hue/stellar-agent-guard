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
import { describe, expect, it } from 'vitest';
import { CANONICAL_STELLAR_ASSETS, verifyStablecoinAsset } from '../src/assets-registry.js';
import { getNetworkPassphrase, inspectTransactionXdr } from '../src/inspector.js';
import { buildAccountReserveSnapshot, decimalToStroops } from '../src/reserves.js';

const NOW = 1_800_000_000;
const AGENT = Keypair.random();
const RECIPIENT = Keypair.random();
const ATTACKER = Keypair.random();
const ISSUER = Keypair.random();
const CONTRACT_ALLOWED = StrKey.encodeContract(Buffer.alloc(32, 0x11));
const CONTRACT_UNKNOWN = StrKey.encodeContract(Buffer.alloc(32, 0x22));
const PASS = getNetworkPassphrase('testnet');

function makeAccount(seq = '100') {
  return new Account(AGENT.publicKey(), seq);
}

describe('inspectTransactionXdr 8-rule guardrails', () => {
  it('allows a valid payment with finite timebounds, allowed destination, memo, and safe reserve', () => {
    const usdc = new Asset('USDC', ISSUER.publicKey());
    const tx = new TransactionBuilder(makeAccount(), {
      fee: '100000',
      networkPassphrase: PASS,
      timebounds: { minTime: NOW - 10, maxTime: NOW + 120 },
    })
      .addOperation(
        Operation.payment({
          destination: RECIPIENT.publicKey(),
          asset: usdc,
          amount: '15.0000000',
        }),
      )
      .addMemo(Memo.text('x402:order-1'))
      .build();

    const snapshot = buildAccountReserveSnapshot({
      accountId: AGENT.publicKey(),
      xlmBalance: '10.0000000',
      subentryCount: 2,
    });

    const report = inspectTransactionXdr(
      tx.toEnvelope().toXDR('base64'),
      {
        maxPerTxStroops: decimalToStroops('25'),
        maxFeeStroops: 500_000n,
        maxTtlSeconds: 300,
        allowedDestinations: [RECIPIENT.publicKey()],
        requireMemo: true,
        requiredMemoPrefix: 'x402:',
      },
      { network: 'testnet', nowSeconds: NOW, accountSnapshot: snapshot },
    );

    expect(report.verdict).toBe('ALLOW');
    expect(report.riskScore).toBe(0);
    expect(report.violations).toEqual([]);
    expect(report.totalsByAsset[`USDC:${ISSUER.publicKey()}`]).toBe('150000000');
  });

  it('decodes FeeBumpTransaction outer fee and inspects inner transaction violations', () => {
    const inner = new TransactionBuilder(makeAccount(), {
      fee: '100',
      networkPassphrase: PASS,
      timebounds: { minTime: 0, maxTime: NOW + 60 },
    })
      .addOperation(
        Operation.payment({
          destination: RECIPIENT.publicKey(),
          asset: Asset.native(),
          amount: '2.0000000',
        }),
      )
      .build();

    const feeBump = TransactionBuilder.buildFeeBumpTransaction(
      ATTACKER.publicKey(),
      '2000000',
      inner,
      PASS,
    );

    const report = inspectTransactionXdr(
      feeBump.toEnvelope().toXDR('base64'),
      { maxFeeStroops: 500_000n },
      { network: 'testnet', nowSeconds: NOW },
    );

    expect(report.isFeeBump).toBe(true);
    expect(report.sourceAccount).toBe(ATTACKER.publicKey());
    // FeeBump covers inner operations + 1 wrapper op: 2 * 2,000,000 = 4,000,000 stroops
    expect(report.feeStroops).toBe('4000000');
    expect(report.verdict).toBe('DENY');
    expect(report.violations.map((v) => v.code)).toContain('FEE_CEILING_EXCEEDED');
  });

  it('blocks missing, expired, and excessive-TTL timebounds', () => {
    const infiniteTx = new TransactionBuilder(makeAccount(), {
      fee: '100000',
      networkPassphrase: PASS,
      timebounds: { minTime: 0, maxTime: 0 },
    })
      .addOperation(
        Operation.payment({
          destination: RECIPIENT.publicKey(),
          asset: Asset.native(),
          amount: '1.0000000',
        }),
      )
      .build();

    expect(
      inspectTransactionXdr(infiniteTx.toEnvelope().toXDR('base64'), {}, { nowSeconds: NOW }).violations.map(
        (v) => v.code,
      ),
    ).toContain('MISSING_TIMEBOUNDS');

    const expiredTx = new TransactionBuilder(makeAccount(), {
      fee: '100000',
      networkPassphrase: PASS,
      timebounds: { minTime: 0, maxTime: NOW - 5 },
    })
      .addOperation(
        Operation.payment({
          destination: RECIPIENT.publicKey(),
          asset: Asset.native(),
          amount: '1.0000000',
        }),
      )
      .build();

    expect(
      inspectTransactionXdr(expiredTx.toEnvelope().toXDR('base64'), {}, { nowSeconds: NOW }).violations.map(
        (v) => v.code,
      ),
    ).toContain('EXPIRED_TIMEBOUNDS');

    const longTtlTx = new TransactionBuilder(makeAccount(), {
      fee: '100000',
      networkPassphrase: PASS,
      timebounds: { minTime: 0, maxTime: NOW + 900 },
    })
      .addOperation(
        Operation.payment({
          destination: RECIPIENT.publicKey(),
          asset: Asset.native(),
          amount: '1.0000000',
        }),
      )
      .build();

    const ttlReport = inspectTransactionXdr(
      longTtlTx.toEnvelope().toXDR('base64'),
      { maxTtlSeconds: 300 },
      { nowSeconds: NOW },
    );
    expect(ttlReport.verdict).toBe('WARN');
    expect(ttlReport.violations.map((v) => v.code)).toContain('EXCESSIVE_TTL');
  });

  it('enforces single-tx spend cap and rolling-window spend cap', () => {
    const tx = new TransactionBuilder(makeAccount(), {
      fee: '100000',
      networkPassphrase: PASS,
      timebounds: { minTime: 0, maxTime: NOW + 60 },
    })
      .addOperation(
        Operation.payment({
          destination: RECIPIENT.publicKey(),
          asset: Asset.native(),
          amount: '6.0000000',
        }),
      )
      .addOperation(
        Operation.payment({
          destination: RECIPIENT.publicKey(),
          asset: Asset.native(),
          amount: '5.0000000',
        }),
      )
      .build();

    const report = inspectTransactionXdr(
      tx.toEnvelope().toXDR('base64'),
      {
        maxPerTxStroops: decimalToStroops('10'),
        maxRollingWindowStroops: { XLM: decimalToStroops('20') },
      },
      {
        nowSeconds: NOW,
        rollingSpentStroops: { XLM: decimalToStroops('12') },
      },
    );

    expect(report.verdict).toBe('DENY');
    expect(report.violations.map((v) => v.code)).toEqual(
      expect.arrayContaining(['SPEND_CAP_EXCEEDED', 'ROLLING_CAP_EXCEEDED']),
    );
  });

  it('blocks non-allowlisted or explicitly blocked destinations', () => {
    const tx = new TransactionBuilder(makeAccount(), {
      fee: '100000',
      networkPassphrase: PASS,
      timebounds: { minTime: 0, maxTime: NOW + 60 },
    })
      .addOperation(
        Operation.payment({
          destination: ATTACKER.publicKey(),
          asset: Asset.native(),
          amount: '1.0000000',
        }),
      )
      .build();

    const report = inspectTransactionXdr(
      tx.toEnvelope().toXDR('base64'),
      {
        allowedDestinations: [RECIPIENT.publicKey()],
        blockedDestinations: [ATTACKER.publicKey()],
      },
      { nowSeconds: NOW },
    );

    expect(report.verdict).toBe('DENY');
    expect(report.violations.map((v) => v.code)).toEqual(
      expect.arrayContaining(['DESTINATION_BLOCKED', 'DESTINATION_NOT_ALLOWLISTED']),
    );
  });

  it('blocks accountMerge and setOptions authority modifications', () => {
    const mergeTx = new TransactionBuilder(makeAccount(), {
      fee: '100000',
      networkPassphrase: PASS,
      timebounds: { minTime: 0, maxTime: NOW + 60 },
    })
      .addOperation(Operation.accountMerge({ destination: ATTACKER.publicKey() }))
      .build();

    const mergeReport = inspectTransactionXdr(mergeTx.toEnvelope().toXDR('base64'), {}, { nowSeconds: NOW });
    expect(mergeReport.verdict).toBe('DENY');
    expect(mergeReport.violations.map((v) => v.code)).toContain('ACCOUNT_TAKEOVER_OP');

    const setOptsTx = new TransactionBuilder(makeAccount(), {
      fee: '100000',
      networkPassphrase: PASS,
      timebounds: { minTime: 0, maxTime: NOW + 60 },
    })
      .addOperation(
        Operation.setOptions({
          signer: { ed25519PublicKey: ATTACKER.publicKey(), weight: 5 },
          masterWeight: 0,
        }),
      )
      .build();

    const setOptsReport = inspectTransactionXdr(
      setOptsTx.toEnvelope().toXDR('base64'),
      {},
      { nowSeconds: NOW },
    );
    expect(setOptsReport.verdict).toBe('DENY');
    expect(setOptsReport.violations.map((v) => v.code)).toContain('ACCOUNT_TAKEOVER_OP');
  });

  it('flags unbounded changeTrust trustlines', () => {
    const usdc = new Asset('USDC', ISSUER.publicKey());
    const tx = new TransactionBuilder(makeAccount(), {
      fee: '100000',
      networkPassphrase: PASS,
      timebounds: { minTime: 0, maxTime: NOW + 60 },
    })
      .addOperation(Operation.changeTrust({ asset: usdc, limit: '500000.0000000' }))
      .build();

    const report = inspectTransactionXdr(
      tx.toEnvelope().toXDR('base64'),
      { maxTrustlineLimitStroops: decimalToStroops('1000') },
      { nowSeconds: NOW },
    );

    expect(report.verdict).toBe('WARN');
    expect(report.violations.map((v) => v.code)).toContain('UNBOUNDED_TRUSTLINE');
  });

  it('decodes Soroban invokeHostFunction contract IDs and enforces contract allowlist/blocklist', () => {
    const buildInvokeXdr = (contractId: string) => {
      const hostFn = xdr.HostFunction.hostFunctionTypeInvokeContract(
        new xdr.InvokeContractArgs({
          contractAddress: new Address(contractId).toScAddress(),
          functionName: 'swap',
          args: [],
        }),
      );
      return new TransactionBuilder(makeAccount(), {
        fee: '100000',
        networkPassphrase: PASS,
        timebounds: { minTime: 0, maxTime: NOW + 60 },
      })
        .addOperation(Operation.invokeHostFunction({ func: hostFn, auth: [] }))
        .build()
        .toEnvelope()
        .toXDR('base64');
    };

    const allowedReport = inspectTransactionXdr(
      buildInvokeXdr(CONTRACT_ALLOWED),
      { allowedContracts: [CONTRACT_ALLOWED] },
      { nowSeconds: NOW },
    );
    expect(allowedReport.verdict).toBe('ALLOW');
    expect(allowedReport.operations[0]?.contractId).toBe(CONTRACT_ALLOWED);
    expect(allowedReport.operations[0]?.functionName).toBe('swap');

    const blockedReport = inspectTransactionXdr(
      buildInvokeXdr(CONTRACT_UNKNOWN),
      {
        allowedContracts: [CONTRACT_ALLOWED],
        blockedContracts: [CONTRACT_UNKNOWN],
      },
      { nowSeconds: NOW },
    );
    expect(blockedReport.verdict).toBe('DENY');
    expect(blockedReport.violations.map((v) => v.code)).toEqual(
      expect.arrayContaining(['SOROBAN_CONTRACT_BLOCKED', 'SOROBAN_CONTRACT_NOT_ALLOWLISTED']),
    );
  });

  it('blocks payments that breach Stellar minimum reserve headroom and enforces memo requirement', () => {
    const tx = new TransactionBuilder(makeAccount(), {
      fee: '100000',
      networkPassphrase: PASS,
      timebounds: { minTime: 0, maxTime: NOW + 60 },
    })
      .addOperation(
        Operation.payment({
          destination: RECIPIENT.publicKey(),
          asset: Asset.native(),
          amount: '4.0000000',
        }),
      )
      .build();

    // Balance 5 XLM, subentries 2 -> min reserve 2 XLM, spendable = 3 XLM (< 4 XLM + fee)
    const snap = buildAccountReserveSnapshot({
      accountId: AGENT.publicKey(),
      xlmBalance: '5.0000000',
      subentryCount: 2,
    });

    const report = inspectTransactionXdr(
      tx.toEnvelope().toXDR('base64'),
      { requireMemo: true },
      { network: 'testnet', nowSeconds: NOW, accountSnapshot: snap },
    );

    expect(report.verdict).toBe('DENY');
    expect(report.violations.map((v) => v.code)).toEqual(
      expect.arrayContaining(['RESERVE_BREACH', 'MEMO_REQUIRED']),
    );
  });

  it('returns INVALID_XDR DENY on corrupted XDR input without throwing', () => {
    const report = inspectTransactionXdr('not-valid-base64-xdr');
    expect(report.verdict).toBe('DENY');
    expect(report.riskScore).toBe(100);
    expect(report.violations[0]?.code).toBe('INVALID_XDR');
  });

  it('tracks outgoing sendAmount and sendMax across pathPaymentStrictSend and pathPaymentStrictReceive', () => {
    const usdc = new Asset('USDC', ISSUER.publicKey());
    const tx = new TransactionBuilder(makeAccount(), {
      fee: '100000',
      networkPassphrase: PASS,
      timebounds: { minTime: 0, maxTime: NOW + 60 },
    })
      .addOperation(
        Operation.pathPaymentStrictSend({
          sendAsset: Asset.native(),
          sendAmount: '3.0000000',
          destination: RECIPIENT.publicKey(),
          destAsset: usdc,
          destMin: '0.5000000',
          path: [],
        }),
      )
      .addOperation(
        Operation.pathPaymentStrictReceive({
          sendAsset: usdc,
          sendMax: '8.0000000',
          destination: RECIPIENT.publicKey(),
          destAsset: Asset.native(),
          destAmount: '10.0000000',
          path: [],
        }),
      )
      .build();

    const report = inspectTransactionXdr(
      tx.toEnvelope().toXDR('base64'),
      {
        maxPerTxByAsset: {
          XLM: decimalToStroops('5'),
          [`USDC:${ISSUER.publicKey()}`]: decimalToStroops('5'),
        },
      },
      { nowSeconds: NOW },
    );

    expect(report.totalsByAsset.XLM).toBe('30000000');
    expect(report.totalsByAsset[`USDC:${ISSUER.publicKey()}`]).toBe('80000000');
    expect(report.verdict).toBe('DENY');
    expect(report.violations.map((v) => v.code)).toContain('SPEND_CAP_EXCEEDED');
  });

  it('allows accountMerge and setOptions only when allowAccountControlOps is explicitly enabled', () => {
    const tx = new TransactionBuilder(makeAccount(), {
      fee: '100000',
      networkPassphrase: PASS,
      timebounds: { minTime: 0, maxTime: NOW + 60 },
    })
      .addOperation(Operation.accountMerge({ destination: RECIPIENT.publicKey() }))
      .build();

    const report = inspectTransactionXdr(
      tx.toEnvelope().toXDR('base64'),
      { allowAccountControlOps: true, allowedDestinations: [RECIPIENT.publicKey()] },
      { nowSeconds: NOW },
    );

    expect(report.verdict).toBe('ALLOW');
    expect(report.violations).toEqual([]);
  });

  it('denies spoofed USDC issuer when enforceCanonicalStablecoins is true, while allowing canonical Circle issuer', () => {
    const spoofedUsdc = new Asset('USDC', ISSUER.publicKey());
    const spoofTx = new TransactionBuilder(makeAccount(), {
      fee: '100000',
      networkPassphrase: PASS,
      timebounds: { minTime: 0, maxTime: NOW + 60 },
    })
      .addOperation(
        Operation.payment({
          destination: RECIPIENT.publicKey(),
          asset: spoofedUsdc,
          amount: '5.0000000',
        }),
      )
      .addMemo(Memo.text('x402:test'))
      .build();

    const denyReport = inspectTransactionXdr(
      spoofTx.toEnvelope().toXDR('base64'),
      { enforceCanonicalStablecoins: true },
      { network: 'testnet', nowSeconds: NOW },
    );
    expect(denyReport.verdict).toBe('DENY');
    expect(denyReport.violations.map((v) => v.code)).toContain('UNVERIFIED_STABLECOIN_ISSUER');

    const circleTestnetIssuer = CANONICAL_STELLAR_ASSETS.USDC.issuers.testnet[0]!;
    const canonicalUsdc = new Asset('USDC', circleTestnetIssuer);
    const canonTx = new TransactionBuilder(makeAccount(), {
      fee: '100000',
      networkPassphrase: PASS,
      timebounds: { minTime: 0, maxTime: NOW + 60 },
    })
      .addOperation(
        Operation.payment({
          destination: RECIPIENT.publicKey(),
          asset: canonicalUsdc,
          amount: '5.0000000',
        }),
      )
      .addMemo(Memo.text('x402:test'))
      .build();

    const okReport = inspectTransactionXdr(
      canonTx.toEnvelope().toXDR('base64'),
      { enforceCanonicalStablecoins: true },
      { network: 'testnet', nowSeconds: NOW },
    );
    expect(okReport.verdict).toBe('ALLOW');

    const verified = verifyStablecoinAsset('USDC', ISSUER.publicKey(), 'testnet', {
      USDC: [ISSUER.publicKey()],
    });
    expect(verified.status).toBe('VERIFIED');
    expect(verified.canonicalIssuers).toContain(ISSUER.publicKey());
  });

  it('denies unbounded SEP-41 approve() allowances and excessive delegated auth expiration ledgers', () => {
    const approveFn = xdr.HostFunction.hostFunctionTypeInvokeContract(
      new xdr.InvokeContractArgs({
        contractAddress: new Address(CONTRACT_ALLOWED).toScAddress(),
        functionName: 'approve',
        args: [
          new Address(AGENT.publicKey()).toScVal(),
          new Address(ATTACKER.publicKey()).toScVal(),
          nativeToScVal(10_000_000_000_000_000n, { type: 'i128' }),
          nativeToScVal(500_000, { type: 'u32' }),
        ],
      }),
    );

    const unboundedTx = new TransactionBuilder(makeAccount(), {
      fee: '100000',
      networkPassphrase: PASS,
      timebounds: { minTime: 0, maxTime: NOW + 60 },
    })
      .addOperation(Operation.invokeHostFunction({ func: approveFn, auth: [] }))
      .build();

    const denyApprove = inspectTransactionXdr(
      unboundedTx.toEnvelope().toXDR('base64'),
      { maxSorobanApprovalStroops: decimalToStroops('50') },
      { network: 'testnet', nowSeconds: NOW },
    );
    expect(denyApprove.verdict).toBe('DENY');
    expect(denyApprove.violations.map((v) => v.code)).toContain('SOROBAN_UNBOUNDED_APPROVAL');

    // Bounded approve() with excessive signatureExpirationLedger on delegated auth entry
    const boundedApprove = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: new Address(AGENT.publicKey()).toScAddress(),
          nonce: xdr.Int64.fromString('1'),
          signatureExpirationLedger: 200_000,
          signature: xdr.ScVal.scvVoid(),
        }),
      ),
      rootInvocation: new xdr.SorobanAuthorizedInvocation({
        function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
          new xdr.InvokeContractArgs({
            contractAddress: new Address(CONTRACT_ALLOWED).toScAddress(),
            functionName: 'approve',
            args: [
              new Address(AGENT.publicKey()).toScVal(),
              new Address(RECIPIENT.publicKey()).toScVal(),
              nativeToScVal(250_000_000n, { type: 'i128' }),
              nativeToScVal(200_000, { type: 'u32' }),
            ],
          }),
        ),
        subInvocations: [],
      }),
    });

    const boundedFn = xdr.HostFunction.hostFunctionTypeInvokeContract(
      new xdr.InvokeContractArgs({
        contractAddress: new Address(CONTRACT_ALLOWED).toScAddress(),
        functionName: 'approve',
        args: [
          new Address(AGENT.publicKey()).toScVal(),
          new Address(RECIPIENT.publicKey()).toScVal(),
          nativeToScVal(250_000_000n, { type: 'i128' }),
          nativeToScVal(200_000, { type: 'u32' }),
        ],
      }),
    );

    const horizonTx = new TransactionBuilder(makeAccount(), {
      fee: '100000',
      networkPassphrase: PASS,
      timebounds: { minTime: 0, maxTime: NOW + 60 },
    })
      .addOperation(Operation.invokeHostFunction({ func: boundedFn, auth: [boundedApprove] }))
      .build();

    const okBounded = inspectTransactionXdr(
      horizonTx.toEnvelope().toXDR('base64'),
      { maxSorobanApprovalStroops: decimalToStroops('50') },
      { network: 'testnet', nowSeconds: NOW },
    );
    expect(okBounded.verdict).toBe('ALLOW');

    const horizonWarn = inspectTransactionXdr(
      horizonTx.toEnvelope().toXDR('base64'),
      { maxSorobanApprovalStroops: decimalToStroops('50'), maxAuthLedgerHorizon: 10_000 },
      { network: 'testnet', nowSeconds: NOW, currentLedger: 100_000 },
    );
    expect(horizonWarn.verdict).toBe('WARN');
    expect(horizonWarn.violations.map((v) => v.code)).toContain('SOROBAN_AUTH_EXPIRATION_EXCESSIVE');
  });

  it('enforces FeeBumpTransaction allowFeeBump and allowedFeeBumpSponsors policies while inspecting inner operations', () => {
    const innerTx = new TransactionBuilder(makeAccount(), {
      fee: '100000',
      networkPassphrase: PASS,
      timebounds: { minTime: 0, maxTime: NOW + 60 },
    })
      .addOperation(
        Operation.payment({
          destination: RECIPIENT.publicKey(),
          asset: Asset.native(),
          amount: '1.0000000',
        }),
      )
      .addMemo(Memo.text('x402:feebump'))
      .build();

    const sponsor = Keypair.random();
    const feeBumpTx = TransactionBuilder.buildFeeBumpTransaction(
      sponsor.publicKey(),
      '200000',
      innerTx,
      PASS,
    );
    const feeBumpXdr = feeBumpTx.toEnvelope().toXDR('base64');

    const denyNoFeeBump = inspectTransactionXdr(
      feeBumpXdr,
      { allowFeeBump: false },
      { network: 'testnet', nowSeconds: NOW },
    );
    expect(denyNoFeeBump.verdict).toBe('DENY');
    expect(denyNoFeeBump.feeBumpSource).toBe(sponsor.publicKey());
    expect(denyNoFeeBump.innerFeeStroops).toBe('100000');
    expect(denyNoFeeBump.violations.map((v) => v.code)).toContain('FEE_BUMP_NOT_ALLOWED');

    const denyUntrustedSponsor = inspectTransactionXdr(
      feeBumpXdr,
      { allowFeeBump: true, allowedFeeBumpSponsors: [RECIPIENT.publicKey()] },
      { network: 'testnet', nowSeconds: NOW },
    );
    expect(denyUntrustedSponsor.verdict).toBe('DENY');
    expect(denyUntrustedSponsor.violations.map((v) => v.code)).toContain('FEE_BUMP_NOT_ALLOWED');

    const allowTrustedSponsor = inspectTransactionXdr(
      feeBumpXdr,
      { allowFeeBump: true, allowedFeeBumpSponsors: [sponsor.publicKey()] },
      { network: 'testnet', nowSeconds: NOW },
    );
    expect(allowTrustedSponsor.verdict).toBe('ALLOW');
  });
});
