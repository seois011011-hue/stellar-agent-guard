import { Address, xdr } from '@stellar/stellar-sdk';
import type { GuardPolicy, PolicyViolation, SorobanSubInvocation } from './types.js';

const textDecoder = new TextDecoder();

function decodeSymbolBytes(raw: unknown): string | undefined {
  if (typeof raw === 'string') return raw;
  if (raw instanceof Uint8Array) {
    return textDecoder.decode(raw);
  }
  return undefined;
}

function walkAuthorizedInvocation(
  node: xdr.SorobanAuthorizedInvocation,
  depth: number,
  credentialsType: string | undefined,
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
    const argCount = cf.args().length;
    out.push({
      depth,
      kind: 'contractFn',
      contractId,
      functionName,
      argCount,
      credentialsType,
    });
  } else if (kindName.includes('CreateContract')) {
    out.push({
      depth,
      kind: 'createContract',
      credentialsType,
    });
  } else {
    out.push({
      depth,
      kind: 'unknown',
      credentialsType,
    });
  }

  const children = node.subInvocations();
  for (const child of children) {
    walkAuthorizedInvocation(child, depth + 1, credentialsType, out);
  }
}

/**
 * Extracts a flat depth-annotated tree of Soroban contract invocations from
 * raw base64 or decoded SorobanAuthorizationEntry records.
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
    try {
      credentialsType = entry.credentials().switch().name;
    } catch {
      credentialsType = undefined;
    }

    try {
      const root = entry.rootInvocation();
      walkAuthorizedInvocation(root, 0, credentialsType, invocations);
    } catch {
      invocations.push({ depth: 0, kind: 'unknown', credentialsType });
    }
  }

  return invocations;
}

/**
 * Evaluates extracted Soroban authorization invocations against GuardPolicy
 * contract allow/blocklists, blocked functions, and contract-creation rules.
 */
export function evaluateSorobanAuthInvocations(
  invocations: ReadonlyArray<SorobanSubInvocation>,
  policy: GuardPolicy,
  options: { operationIndex?: number; includeRoot?: boolean } = {},
): PolicyViolation[] {
  const violations: PolicyViolation[] = [];
  const includeRoot = options.includeRoot ?? false;

  for (const inv of invocations) {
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
