import {
  Address,
  Asset,
  FeeBumpTransaction,
  Networks,
  Operation,
  StrKey,
  Transaction,
  TransactionBuilder,
  xdr,
} from '@stellar/stellar-sdk';
import { verifyStablecoinAsset } from './assets-registry.js';
import { MAX_INT64_STROOPS, decimalToStroops } from './reserves.js';
import {
  evaluateSorobanAuthInvocations,
  extractInvocationsFromAuthEntries,
} from './soroban-auth.js';
import {
  AccountReserveSnapshot,
  GuardPolicy,
  GuardVerdict,
  InspectionReport,
  NetworkName,
  ParsedOperationSummary,
  PolicyViolation,
} from './types.js';

const DEFAULT_MAX_FEE_STROOPS = 1_000_000n; // 0.1 XLM
const DEFAULT_MAX_TTL_SECONDS = 300;
const ASSET_UNLIMITED_THRESHOLD = MAX_INT64_STROOPS;

export function getNetworkPassphrase(network: NetworkName): string {
  return network === 'mainnet' ? Networks.PUBLIC : Networks.TESTNET;
}

function formatAssetKey(asset: Asset): string {
  return asset.isNative() ? 'XLM' : `${asset.getCode()}:${asset.getIssuer()}`;
}

function formatMemoValue(type: string, value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  if (value instanceof Uint8Array) {
    return type === 'text'
      ? Buffer.from(value).toString('utf8')
      : Buffer.from(value).toString('hex');
  }
  return String(value);
}

function parseContractInvocation(op: Record<string, unknown>): {
  contractId?: string;
  functionName?: string;
} {
  const func = op.func as
    | {
        switch?: () => { name?: string };
        invokeContract?: () => {
          contractAddress: () => Parameters<typeof Address.fromScAddress>[0];
          functionName?: () => Buffer | Uint8Array | string;
        };
      }
    | undefined;

  if (!func || typeof func.switch !== 'function') {
    return {};
  }

  const kind = func.switch()?.name;
  if (kind !== 'hostFunctionTypeInvokeContract' || typeof func.invokeContract !== 'function') {
    return {};
  }

  const invokeArgs = func.invokeContract();
  let contractId: string | undefined;
  let functionName: string | undefined;
  try {
    contractId = Address.fromScAddress(invokeArgs.contractAddress()).toString();
  } catch {
    contractId = undefined;
  }
  try {
    const rawFn = invokeArgs.functionName?.();
    if (typeof rawFn === 'string') {
      functionName = rawFn;
    } else if (rawFn instanceof Uint8Array) {
      functionName = Buffer.from(rawFn).toString('utf8');
    }
  } catch {
    functionName = undefined;
  }
  return { contractId, functionName };
}

function checkDestinationPolicy(
  destination: string,
  opIndex: number,
  policy: GuardPolicy,
  violations: PolicyViolation[],
): void {
  if (policy.blockedDestinations?.includes(destination)) {
    violations.push({
      code: 'DESTINATION_BLOCKED',
      severity: 'HIGH',
      operationIndex: opIndex,
      message: `Destination ${destination} is explicitly blocked by policy`,
    });
  }
  if (
    policy.allowedDestinations &&
    policy.allowedDestinations.length > 0 &&
    !policy.allowedDestinations.includes(destination)
  ) {
    violations.push({
      code: 'DESTINATION_NOT_ALLOWLISTED',
      severity: 'HIGH',
      operationIndex: opIndex,
      message: `Destination ${destination} is not in allowedDestinations`,
    });
  }
}

function addAssetSpend(
  totals: Map<string, bigint>,
  assetKey: string,
  amountStroops: bigint,
): void {
  totals.set(assetKey, (totals.get(assetKey) ?? 0n) + amountStroops);
}

function checkStablecoinIssuerPolicy(
  asset: Asset,
  opIndex: number,
  network: NetworkName,
  policy: GuardPolicy,
  violations: PolicyViolation[],
): void {
  if (!policy.enforceCanonicalStablecoins || asset.isNative()) return;
  const check = verifyStablecoinAsset(
    asset.getCode(),
    asset.getIssuer(),
    network,
    policy.customTrustedIssuers,
  );
  if (check.status === 'SPOOFED_ISSUER' || check.status === 'UNREGISTERED_STABLECOIN_CODE') {
    violations.push({
      code: 'UNVERIFIED_STABLECOIN_ISSUER',
      severity: 'HIGH',
      operationIndex: opIndex,
      message: check.message,
    });
  }
}

export interface InspectOptions {
  network?: NetworkName;
  accountSnapshot?: AccountReserveSnapshot;
  nowSeconds?: number;
  rollingSpentStroops?: Record<string, bigint>;
  currentLedger?: number;
}

/**
 * Decodes a base64 Stellar transaction envelope XDR and runs all 10 deterministic
 * agent security guardrails against the supplied GuardPolicy.
 */
export function inspectTransactionXdr(
  envelopeXdr: string,
  policy: GuardPolicy = {},
  options: InspectOptions = {},
): InspectionReport {
  const network: NetworkName = options.network ?? 'testnet';
  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const passphrase = getNetworkPassphrase(network);

  let decoded: Transaction | FeeBumpTransaction;
  try {
    decoded = TransactionBuilder.fromXDR(envelopeXdr.trim(), passphrase);
  } catch (err) {
    const reason = err instanceof Error ? err.message : 'Unable to decode XDR';
    return {
      verdict: 'DENY',
      riskScore: 100,
      network,
      txHash: '',
      isFeeBump: false,
      sourceAccount: '',
      feeStroops: '0',
      timeBounds: null,
      memo: { type: 'none', value: '' },
      totalsByAsset: {},
      operations: [],
      violations: [
        {
          code: 'INVALID_XDR',
          severity: 'HIGH',
          message: `Failed to parse Stellar XDR envelope: ${reason}`,
        },
      ],
    };
  }

  const isFeeBump = decoded instanceof FeeBumpTransaction || 'innerTransaction' in decoded;
  const innerTx: Transaction = isFeeBump
    ? (decoded as FeeBumpTransaction).innerTransaction
    : (decoded as Transaction);
  const feeBumpSource = isFeeBump ? (decoded as FeeBumpTransaction).feeSource : undefined;
  const effectiveFeeStroops = BigInt(decoded.fee);
  const innerFeeStroops = isFeeBump ? String(innerTx.fee) : undefined;
  const txHash = decoded.hash().toString('hex');

  const violations: PolicyViolation[] = [];
  const totals = new Map<string, bigint>();
  const opSummaries: ParsedOperationSummary[] = [];

  // Rule 13: Fee-Bump Relayer / Sponsor Guard
  if (isFeeBump) {
    if (policy.allowFeeBump === false) {
      violations.push({
        code: 'FEE_BUMP_NOT_ALLOWED',
        severity: 'HIGH',
        message: `FeeBumpTransaction sponsor ${feeBumpSource ?? 'unknown'} blocked by allowFeeBump=false`,
      });
    } else if (
      policy.allowedFeeBumpSponsors &&
      policy.allowedFeeBumpSponsors.length > 0 &&
      (!feeBumpSource || !policy.allowedFeeBumpSponsors.includes(feeBumpSource))
    ) {
      violations.push({
        code: 'FEE_BUMP_NOT_ALLOWED',
        severity: 'HIGH',
        message: `FeeBumpTransaction sponsor ${feeBumpSource ?? 'unknown'} is not in allowedFeeBumpSponsors`,
      });
    }
  }

  // Rule 1: TimeBounds & TTL enforcement
  const requireTimeBounds = policy.requireTimeBounds ?? true;
  const maxTtlSeconds = policy.maxTtlSeconds ?? DEFAULT_MAX_TTL_SECONDS;
  const rawTb = innerTx.timeBounds;
  const timeBounds = rawTb
    ? {
        minTime: Number(rawTb.minTime),
        maxTime: Number(rawTb.maxTime),
      }
    : null;

  if (requireTimeBounds) {
    if (!timeBounds || timeBounds.maxTime === 0) {
      violations.push({
        code: 'MISSING_TIMEBOUNDS',
        severity: 'HIGH',
        message: 'Transaction must set finite maxTime (> 0) timeBounds',
      });
    } else if (timeBounds.maxTime <= nowSeconds) {
      violations.push({
        code: 'EXPIRED_TIMEBOUNDS',
        severity: 'HIGH',
        message: `Transaction timeBounds expired at ${timeBounds.maxTime} (now=${nowSeconds})`,
      });
    } else if (timeBounds.maxTime - nowSeconds > maxTtlSeconds) {
      violations.push({
        code: 'EXCESSIVE_TTL',
        severity: 'MEDIUM',
        message: `Transaction TTL (${timeBounds.maxTime - nowSeconds}s) exceeds policy limit (${maxTtlSeconds}s)`,
      });
    }
  }

  // Rule 2: Fee ceiling enforcement
  const maxFeeStroops = policy.maxFeeStroops ?? DEFAULT_MAX_FEE_STROOPS;
  if (effectiveFeeStroops > maxFeeStroops) {
    violations.push({
      code: 'FEE_CEILING_EXCEEDED',
      severity: 'HIGH',
      message: `Transaction fee ${effectiveFeeStroops} stroops exceeds maxFeeStroops ${maxFeeStroops}`,
    });
  }

  // Rule 8b: Optional memo requirement
  const memoType = String(innerTx.memo.type);
  const memoObj = {
    type: memoType,
    value: formatMemoValue(memoType, innerTx.memo.value),
  };
  if (policy.requireMemo && (!memoObj.value || memoObj.type === 'none')) {
    violations.push({
      code: 'MEMO_REQUIRED',
      severity: 'HIGH',
      message: 'Policy requires a non-empty transaction memo',
    });
  } else if (
    policy.requiredMemoPrefix &&
    !memoObj.value.startsWith(policy.requiredMemoPrefix)
  ) {
    violations.push({
      code: 'MEMO_REQUIRED',
      severity: 'HIGH',
      message: `Transaction memo must start with "${policy.requiredMemoPrefix}"`,
    });
  }

  // Inspect every operation
  innerTx.operations.forEach((rawOp, idx) => {
    const op = rawOp as Operation & Record<string, unknown>;
    const summary: ParsedOperationSummary = {
      index: idx,
      type: op.type,
      source: typeof op.source === 'string' ? op.source : undefined,
    };

    if (op.type === 'payment') {
      const paymentOp = rawOp as Operation.Payment;
      const assetKey = formatAssetKey(paymentOp.asset);
      const amountStroops = decimalToStroops(paymentOp.amount);
      summary.destination = paymentOp.destination;
      summary.asset = assetKey;
      summary.amountStroops = amountStroops.toString();
      addAssetSpend(totals, assetKey, amountStroops);
      checkDestinationPolicy(paymentOp.destination, idx, policy, violations);
      checkStablecoinIssuerPolicy(paymentOp.asset, idx, network, policy, violations);
    } else if (op.type === 'createAccount') {
      const createOp = rawOp as Operation.CreateAccount;
      const amountStroops = decimalToStroops(createOp.startingBalance);
      summary.destination = createOp.destination;
      summary.asset = 'XLM';
      summary.amountStroops = amountStroops.toString();
      addAssetSpend(totals, 'XLM', amountStroops);
      checkDestinationPolicy(createOp.destination, idx, policy, violations);
    } else if (op.type === 'pathPaymentStrictSend') {
      const pathOp = rawOp as Operation.PathPaymentStrictSend;
      const assetKey = formatAssetKey(pathOp.sendAsset);
      const amountStroops = decimalToStroops(pathOp.sendAmount);
      summary.destination = pathOp.destination;
      summary.asset = assetKey;
      summary.amountStroops = amountStroops.toString();
      addAssetSpend(totals, assetKey, amountStroops);
      checkDestinationPolicy(pathOp.destination, idx, policy, violations);
      checkStablecoinIssuerPolicy(pathOp.sendAsset, idx, network, policy, violations);
      checkStablecoinIssuerPolicy(pathOp.destAsset, idx, network, policy, violations);
    } else if (op.type === 'pathPaymentStrictReceive') {
      const pathOp = rawOp as Operation.PathPaymentStrictReceive;
      const assetKey = formatAssetKey(pathOp.sendAsset);
      const amountStroops = decimalToStroops(pathOp.sendMax);
      summary.destination = pathOp.destination;
      summary.asset = assetKey;
      summary.amountStroops = amountStroops.toString();
      addAssetSpend(totals, assetKey, amountStroops);
      checkDestinationPolicy(pathOp.destination, idx, policy, violations);
      checkStablecoinIssuerPolicy(pathOp.sendAsset, idx, network, policy, violations);
      checkStablecoinIssuerPolicy(pathOp.destAsset, idx, network, policy, violations);
    } else if (op.type === 'accountMerge') {
      const mergeOp = rawOp as Operation.AccountMerge;
      summary.destination = mergeOp.destination;
      checkDestinationPolicy(mergeOp.destination, idx, policy, violations);
      if (!policy.allowAccountControlOps) {
        violations.push({
          code: 'ACCOUNT_TAKEOVER_OP',
          severity: 'HIGH',
          operationIndex: idx,
          message: `accountMerge to ${mergeOp.destination} drains entire account balance and closes the account`,
        });
      }
    } else if (op.type === 'setOptions') {
      const setOp = rawOp as Operation.SetOptions;
      const dangerousKeys = (
        [
          'masterWeight',
          'lowThreshold',
          'medThreshold',
          'highThreshold',
          'signer',
          'homeDomain',
        ] as const
      ).filter((k) => setOp[k] !== undefined);
      if (dangerousKeys.length > 0 && !policy.allowAccountControlOps) {
        summary.details = { modifiedFields: dangerousKeys };
        violations.push({
          code: 'ACCOUNT_TAKEOVER_OP',
          severity: 'HIGH',
          operationIndex: idx,
          message: `setOptions modifies sensitive authority fields (${dangerousKeys.join(', ')})`,
        });
      }
    } else if (op.type === 'changeTrust') {
      const trustOp = rawOp as Operation.ChangeTrust;
      const trustLimit = decimalToStroops(trustOp.limit);
      summary.amountStroops = trustLimit.toString();
      if ('code' in trustOp.line && 'issuer' in trustOp.line) {
        summary.asset = `${trustOp.line.code}:${trustOp.line.issuer}`;
        checkStablecoinIssuerPolicy(
          new Asset(trustOp.line.code, trustOp.line.issuer),
          idx,
          network,
          policy,
          violations,
        );
      }
      const maxTrust = policy.maxTrustlineLimitStroops;
      if (
        (maxTrust !== undefined && trustLimit > maxTrust) ||
        (maxTrust === undefined && trustLimit >= ASSET_UNLIMITED_THRESHOLD)
      ) {
        violations.push({
          code: 'UNBOUNDED_TRUSTLINE',
          severity: 'MEDIUM',
          operationIndex: idx,
          message: `changeTrust limit ${trustLimit} exceeds safe trustline limit`,
        });
      }
    } else if (op.type === 'invokeHostFunction') {
      const { contractId, functionName } = parseContractInvocation(op);
      summary.contractId = contractId;
      summary.functionName = functionName;
      if (functionName && policy.blockedSorobanFunctions?.includes(functionName)) {
        violations.push({
          code: 'SOROBAN_FUNCTION_BLOCKED',
          severity: 'HIGH',
          operationIndex: idx,
          message: `Soroban function "${functionName}" is blocked by policy`,
        });
      }
      if (contractId) {
        if (policy.blockedContracts?.includes(contractId)) {
          violations.push({
            code: 'SOROBAN_CONTRACT_BLOCKED',
            severity: 'HIGH',
            operationIndex: idx,
            message: `Soroban contract ${contractId} is blocked by policy`,
          });
        }
        if (
          policy.allowedContracts &&
          policy.allowedContracts.length > 0 &&
          !policy.allowedContracts.includes(contractId)
        ) {
          violations.push({
            code: 'SOROBAN_CONTRACT_NOT_ALLOWLISTED',
            severity: 'HIGH',
            operationIndex: idx,
            message: `Soroban contract ${contractId} is not in allowedContracts`,
          });
        }
      } else if (policy.allowedContracts && policy.allowedContracts.length > 0) {
        violations.push({
          code: 'SOROBAN_CONTRACT_NOT_ALLOWLISTED',
          severity: 'HIGH',
          operationIndex: idx,
          message: 'Host function invocation is not a contract call present in allowedContracts',
        });
      }

      const rawAuth = Array.isArray(op.auth)
        ? (op.auth as Array<string | xdr.SorobanAuthorizationEntry>)
        : [];
      if (rawAuth.length > 0) {
        const authInvocations = extractInvocationsFromAuthEntries(rawAuth);
        summary.details = {
          ...(summary.details ?? {}),
          authInvocations,
        };
        violations.push(
          ...evaluateSorobanAuthInvocations(authInvocations, policy, {
            operationIndex: idx,
            includeRoot: false,
            currentLedger: options.currentLedger,
          }),
        );
      } else if (functionName === 'approve') {
        const func = op.func as
          | {
              invokeContract?: () => { args: () => xdr.ScVal[] };
            }
          | undefined;
        const args = func?.invokeContract?.()?.args?.() ?? [];
        const syntheticRoot = extractInvocationsFromAuthEntries([
          new xdr.SorobanAuthorizationEntry({
            credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
            rootInvocation: new xdr.SorobanAuthorizedInvocation({
              function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
                new xdr.InvokeContractArgs({
                  contractAddress: new Address(contractId ?? StrKey.encodeContract(Buffer.alloc(32))).toScAddress(),
                  functionName: 'approve',
                  args,
                }),
              ),
              subInvocations: [],
            }),
          }),
        ]);
        violations.push(
          ...evaluateSorobanAuthInvocations(syntheticRoot, policy, {
            operationIndex: idx,
            includeRoot: false,
            currentLedger: options.currentLedger,
          }),
        );
      }
    }

    opSummaries.push(summary);
  });

  // Rule 3: Single-transaction & rolling-window spend caps
  for (const [assetKey, spent] of totals.entries()) {
    const assetCap = policy.maxPerTxByAsset?.[assetKey] ?? policy.maxPerTxStroops;
    if (assetCap !== undefined && spent > assetCap) {
      violations.push({
        code: 'SPEND_CAP_EXCEEDED',
        severity: 'HIGH',
        message: `Total ${assetKey} spend (${spent} stroops) exceeds per-tx cap (${assetCap})`,
      });
    }
    const windowCap = policy.maxRollingWindowStroops?.[assetKey];
    if (windowCap !== undefined) {
      const prior = options.rollingSpentStroops?.[assetKey] ?? 0n;
      if (prior + spent > windowCap) {
        violations.push({
          code: 'ROLLING_CAP_EXCEEDED',
          severity: 'HIGH',
          message: `Rolling ${assetKey} spend (${prior + spent} stroops) exceeds window cap (${windowCap})`,
        });
      }
    }
  }

  // Rule 8a: Minimum reserve preservation
  if (options.accountSnapshot) {
    const xlmSpend = totals.get('XLM') ?? 0n;
    const totalXlmRequired = xlmSpend + effectiveFeeStroops;
    if (totalXlmRequired > options.accountSnapshot.spendableXlmStroops) {
      violations.push({
        code: 'RESERVE_BREACH',
        severity: 'HIGH',
        message: `XLM spend + fee (${totalXlmRequired} stroops) exceeds spendable balance above base reserve (${options.accountSnapshot.spendableXlmStroops} stroops)`,
      });
    }
  }

  const hasHigh = violations.some((v) => v.severity === 'HIGH');
  const hasMedium = violations.some((v) => v.severity === 'MEDIUM');
  const verdict: GuardVerdict = hasHigh ? 'DENY' : hasMedium ? 'WARN' : 'ALLOW';
  const rawScore = violations.reduce(
    (acc, v) => acc + (v.severity === 'HIGH' ? 50 : 20),
    0,
  );
  const riskScore = rawScore > 100 ? 100 : rawScore;

  const totalsByAsset: Record<string, string> = {};
  for (const [k, v] of totals.entries()) {
    totalsByAsset[k] = v.toString();
  }

  return {
    verdict,
    riskScore,
    network,
    txHash,
    isFeeBump,
    sourceAccount: isFeeBump ? (feeBumpSource ?? '') : innerTx.source,
    ...(feeBumpSource ? { feeBumpSource } : {}),
    feeStroops: effectiveFeeStroops.toString(),
    ...(innerFeeStroops ? { innerFeeStroops } : {}),
    timeBounds,
    memo: memoObj,
    totalsByAsset,
    operations: opSummaries,
    violations,
  };
}
