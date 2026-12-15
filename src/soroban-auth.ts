import { Address, xdr } from '@stellar/stellar-sdk';
import type { GuardPolicy, PolicyViolation, SorobanSubInvocation } from './types.js';

const textDecoder = new TextDecoder();
const DEFAULT_UNBOUNDED_APPROVAL_STROOPS = 100_000_000_000_000n; // 10,000,000 tokens at 7 decimals

function decodeSymbolBytes(raw: unknown): string | undefined {
  if (typeof raw === 'string') return raw;
  if (raw instanceof Uint8Array) {
    return textDecoder.decode(raw);
  }
  return undefined;
}

function decodeScValI128(val: xdr.ScVal | undefined): bigint | undefined {
  if (!val) return undefined;
  try {
    if (val.switch().name !== 'scvI128') return undefined;
    const parts = val.i128();
    const hi = BigInt(parts.hi().toString());
    const lo = BigInt.asUintN(64, BigInt(parts.lo().toString()));
    return (hi << 64n) | lo;
  } catch {
    return undefined;
  }
}

function decodeScValU32(val: xdr.ScVal | undefined): number | undefined {
  if (!val) return undefined;
  try {
    if (val.switch().name !== 'scvU32') return undefined;
    return Number(val.u32());
  } catch {
    return undefined;
  }
}

function walkAuthorizedInvocation(
  node: xdr.SorobanAuthorizedInvocation,
  depth: number,
  credentialsType: string | undefined,
  signatureExpirationLedger: number | undefined,
  out: SorobanSubInvocation[],
): void {
  const fn = node.function();
  const kindName = fn.switch().name;

  if (kindName === 'sorobanAuthorizedFunctionTypeContractFn') {
    const cf = fn.contractFn();
    let contractId: string | undefined;
    try {
      contractId = Address.fromScAddress(cf.contractAddress()).toString();
    } catch {
      contractId = undefined;
    }
    const functionName = decodeSymbolBytes(cf.functionName());
    const args = cf.args();
    const argCount = args.length;

    let approvalAmount: string | undefined;
    let approvalExpirationLedger: number | undefined;
    if (functionName === 'approve' && args.length >= 4) {
      const parsedAmt = decodeScValI128(args[2]);
      if (parsedAmt !== undefined) {
        approvalAmount = parsedAmt.toString();
      }
      approvalExpirationLedger = decodeScValU32(args[3]);
    }

    out.push({
      depth,
      kind: 'contractFn',
      contractId,
      functionName,
      argCount,
      credentialsType,
      ...(approvalAmount !== undefined ? { approvalAmount } : {}),
      ...(approvalExpirationLedger !== undefined ? { approvalExpirationLedger } : {}),
      ...(signatureExpirationLedger !== undefined ? { signatureExpirationLedger } : {}),
    });
  } else if (kindName.includes('CreateContract')) {
    out.push({
      depth,
      kind: 'createContract',
      credentialsType,
      ...(signatureExpirationLedger !== undefined ? { signatureExpirationLedger } : {}),
    });
  } else {
    out.push({
      depth,
      kind: 'unknown',
      credentialsType,
      ...(signatureExpirationLedger !== undefined ? { signatureExpirationLedger } : {}),
    });
  }

  const children = node.subInvocations();
  for (const child of children) {
    walkAuthorizedInvocation(child, depth + 1, credentialsType, signatureExpirationLedger, out);
  }
}

/**
 * Extracts a flat depth-annotated tree of Soroban contract invocations from
 * raw base64 or decoded SorobanAuthorizationEntry records, including SEP-41
 * approve() allowance bounds and Protocol 29 delegated signature expirations.
 */
export function extractInvocationsFromAuthEntries(
  entries: ReadonlyArray<string | xdr.SorobanAuthorizationEntry>,
): SorobanSubInvocation[] {
  const invocations: SorobanSubInvocation[] = [];

  for (const entryInput of entries) {
    let entry: xdr.SorobanAuthorizationEntry;
    try {
      entry =
        typeof entryInput === 'string'
          ? xdr.SorobanAuthorizationEntry.fromXDR(entryInput.trim(), 'base64')
          : entryInput;
    } catch {
      invocations.push({ depth: 0, kind: 'unknown' });
      continue;
    }

    let credentialsType: string | undefined;
    let signatureExpirationLedger: number | undefined;
    try {
      const creds = entry.credentials();
      credentialsType = creds.switch().name;
      if (credentialsType === 'sorobanCredentialsAddress') {
        signatureExpirationLedger = Number(creds.address().signatureExpirationLedger());
      }
    } catch {
      credentialsType = undefined;
    }

    try {
      const root = entry.rootInvocation();
      walkAuthorizedInvocation(root, 0, credentialsType, signatureExpirationLedger, invocations);
    } catch {
      invocations.push({
        depth: 0,
        kind: 'unknown',
        credentialsType,
        ...(signatureExpirationLedger !== undefined ? { signatureExpirationLedger } : {}),
      });
    }
  }

  return invocations;
}

/**
 * Evaluates extracted Soroban authorization invocations against GuardPolicy
 * contract allow/blocklists, blocked functions, SEP-41 approve() limits,
 * delegated signature expiration horizons, and contract-creation rules.
 */
export function evaluateSorobanAuthInvocations(
  invocations: ReadonlyArray<SorobanSubInvocation>,
  policy: GuardPolicy,
  options: { operationIndex?: number; includeRoot?: boolean; currentLedger?: number } = {},
): PolicyViolation[] {
  const violations: PolicyViolation[] = [];
  const includeRoot = options.includeRoot ?? false;

  for (const inv of invocations) {
    // Check SEP-41 approve() unbounded allowances at ALL depths (including root depth 0)
    if (inv.functionName === 'approve' && inv.approvalAmount !== undefined) {
      const amt = BigInt(inv.approvalAmount);
      const maxApproval = policy.maxSorobanApprovalStroops;
      if (
        (maxApproval !== undefined && amt > maxApproval) ||
        (maxApproval === undefined && amt >= DEFAULT_UNBOUNDED_APPROVAL_STROOPS)
      ) {
        violations.push({
          code: 'SOROBAN_UNBOUNDED_APPROVAL',
          severity: 'HIGH',
          operationIndex: options.operationIndex,
          message: `Soroban approve() at depth ${inv.depth}${inv.contractId ? ` on ${inv.contractId}` : ''} grants allowance ${amt} exceeding safe cap (${maxApproval ?? DEFAULT_UNBOUNDED_APPROVAL_STROOPS})`,
        });
      }
    }

    // Check Protocol 29 delegated signature / approval expiration ledger horizon if currentLedger is known
    if (policy.maxAuthLedgerHorizon !== undefined && options.currentLedger !== undefined) {
      if (
        inv.signatureExpirationLedger !== undefined &&
        inv.signatureExpirationLedger - options.currentLedger > policy.maxAuthLedgerHorizon
      ) {
        violations.push({
          code: 'SOROBAN_AUTH_EXPIRATION_EXCESSIVE',
          severity: 'MEDIUM',
          operationIndex: options.operationIndex,
          message: `Soroban delegated signatureExpirationLedger ${inv.signatureExpirationLedger} exceeds horizon (${policy.maxAuthLedgerHorizon} ledgers from ${options.currentLedger})`,
        });
      }
      if (
        inv.approvalExpirationLedger !== undefined &&
        inv.approvalExpirationLedger - options.currentLedger > policy.maxAuthLedgerHorizon
      ) {
        violations.push({
          code: 'SOROBAN_AUTH_EXPIRATION_EXCESSIVE',
          severity: 'MEDIUM',
          operationIndex: options.operationIndex,
          message: `Soroban approve() expiration ledger ${inv.approvalExpirationLedger} exceeds horizon (${policy.maxAuthLedgerHorizon} ledgers from ${options.currentLedger})`,
        });
      }
    }

    if (!includeRoot && inv.depth === 0 && inv.kind !== 'createContract') {
      continue;
    }

    if (inv.kind === 'createContract' && !policy.allowContractCreation) {
      violations.push({
        code: 'SOROBAN_SUBINVOCATION_BLOCKED',
        severity: 'HIGH',
        operationIndex: options.operationIndex,
        message: `Soroban authorization tree at depth ${inv.depth} attempts disallowed contract creation`,
      });
      continue;
    }

    if (inv.functionName && policy.blockedSorobanFunctions?.includes(inv.functionName)) {
      violations.push({
        code: 'SOROBAN_SUBINVOCATION_BLOCKED',
        severity: 'HIGH',
        operationIndex: options.operationIndex,
        message: `Nested Soroban sub-invocation at depth ${inv.depth} calls blocked function "${inv.functionName}"${inv.contractId ? ` on ${inv.contractId}` : ''}`,
      });
    }

    if (inv.contractId && policy.blockedContracts?.includes(inv.contractId)) {
      violations.push({
        code: 'SOROBAN_SUBINVOCATION_BLOCKED',
        severity: 'HIGH',
        operationIndex: options.operationIndex,
        message: `Nested Soroban sub-invocation at depth ${inv.depth} targets blocked contract ${inv.contractId}`,
      });
    }

    if (policy.allowedContracts && policy.allowedContracts.length > 0) {
      if (!inv.contractId || !policy.allowedContracts.includes(inv.contractId)) {
        violations.push({
          code: 'SOROBAN_SUBINVOCATION_NOT_ALLOWLISTED',
          severity: 'HIGH',
          operationIndex: options.operationIndex,
          message: `Nested Soroban sub-invocation at depth ${inv.depth} (${inv.contractId ?? 'unknown contract'}${inv.functionName ? `.${inv.functionName}` : ''}) is not in allowedContracts`,
        });
      }
    }
  }

  return violations;
}
