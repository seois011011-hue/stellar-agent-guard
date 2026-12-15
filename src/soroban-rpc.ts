import { FetchLike, SOROBAN_RPC_URLS } from './horizon.js';
import { inspectTransactionXdr } from './inspector.js';
import { evaluateSorobanAuthInvocations, extractInvocationsFromAuthEntries } from './soroban-auth.js';
import type {
  CombinedSorobanPreflightReport,
  GuardPolicy,
  GuardVerdict,
  NetworkName,
  PolicyViolation,
  SorobanSimulationReport,
} from './types.js';

export interface RawSimulateTransactionResult {
  error?: string;
  latestLedger?: number;
  minResourceFee?: string;
  restorePreamble?: {
    minResourceFee?: string;
    transactionData?: string;
  };
  results?: Array<{
    auth?: string[];
    xdr?: string;
  }>;
}

function computeVerdict(violations: ReadonlyArray<PolicyViolation>): {
  verdict: GuardVerdict;
  riskScore: number;
} {
  const hasHigh = violations.some((v) => v.severity === 'HIGH');
  const hasMedium = violations.some((v) => v.severity === 'MEDIUM');
  const verdict: GuardVerdict = hasHigh ? 'DENY' : hasMedium ? 'WARN' : 'ALLOW';
  const rawScore = violations.reduce((acc, v) => acc + (v.severity === 'HIGH' ? 50 : 20), 0);
  return {
    verdict,
    riskScore: rawScore > 100 ? 100 : rawScore,
  };
}

/**
 * Pure offline evaluator for Soroban RPC simulateTransaction responses.
 * Inspects simulation errors, restore preambles, resource fees, and all
 * nested SorobanAuthorizationEntry call trees in results[].auth.
 */
export function analyzeSimulationResponse(
  simResult: RawSimulateTransactionResult,
  policy: GuardPolicy = {},
  options: { rpcUrl?: string } = {},
): SorobanSimulationReport {
  const violations: PolicyViolation[] = [];
  const restoreRequired = Boolean(simResult.restorePreamble);

  if (simResult.error) {
    violations.push({
      code: 'SOROBAN_SIMULATION_ERROR',
      severity: 'HIGH',
      message: `Soroban RPC simulation failed: ${simResult.error}`,
    });
  }

  if (restoreRequired) {
    violations.push({
      code: 'SOROBAN_RESTORE_REQUIRED',
      severity: 'MEDIUM',
      message: `Soroban simulation requires archived state restoration first (restorePreamble minResourceFee=${simResult.restorePreamble?.minResourceFee ?? 'unknown'})`,
    });
  }

  if (simResult.minResourceFee !== undefined && policy.maxResourceFeeStroops !== undefined) {
    try {
      const feeStroops = BigInt(simResult.minResourceFee);
      if (feeStroops > policy.maxResourceFeeStroops) {
        violations.push({
          code: 'SOROBAN_RESOURCE_FEE_EXCEEDED',
          severity: 'HIGH',
          message: `Soroban minResourceFee ${feeStroops} stroops exceeds maxResourceFeeStroops ${policy.maxResourceFeeStroops}`,
        });
      }
    } catch {
      violations.push({
        code: 'SOROBAN_SIMULATION_ERROR',
        severity: 'HIGH',
        message: `Unparseable Soroban minResourceFee "${simResult.minResourceFee}"`,
      });
    }
  }

  const rawAuthEntries = (simResult.results ?? []).flatMap((r) =>
    Array.isArray(r.auth) ? r.auth : [],
  );
  const invocations = extractInvocationsFromAuthEntries(rawAuthEntries);
  violations.push(
    ...evaluateSorobanAuthInvocations(invocations, policy, {
      includeRoot: true,
      currentLedger: simResult.latestLedger,
    }),
  );

  const { verdict, riskScore } = computeVerdict(violations);
  return {
    verdict,
    riskScore,
    rpcUrl: options.rpcUrl,
    latestLedger: simResult.latestLedger,
    minResourceFeeStroops: simResult.minResourceFee,
    restoreRequired,
    simulationError: simResult.error,
    invocations,
    violations,
  };
}

/**
 * Runs both deterministic static XDR inspection and live Soroban RPC
 * simulateTransaction pre-flight inspection, returning a unified report.
 */
export async function simulateAndInspectSorobanXdr(
  envelopeXdr: string,
  policy: GuardPolicy = {},
  options: {
    network?: NetworkName;
    rpcUrl?: string;
    fetchImpl?: FetchLike;
    nowSeconds?: number;
  } = {},
): Promise<CombinedSorobanPreflightReport> {
  const network: NetworkName = options.network ?? 'testnet';
  const rpcUrl = options.rpcUrl ?? SOROBAN_RPC_URLS[network];
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;

  const staticReport = inspectTransactionXdr(envelopeXdr, policy, {
    network,
    nowSeconds: options.nowSeconds,
  });

  let simulation: SorobanSimulationReport;
  if (staticReport.violations.some((v) => v.code === 'INVALID_XDR')) {
    simulation = analyzeSimulationResponse(
      { error: 'Skipped RPC simulation because XDR envelope could not be decoded' },
      policy,
      { rpcUrl },
    );
  } else {
    try {
      const res = await fetchImpl(rpcUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'simulateTransaction',
          params: { transaction: envelopeXdr.trim() },
        }),
        signal: AbortSignal.timeout(12_000),
      });
      if (!res.ok) {
        simulation = analyzeSimulationResponse(
          { error: `Soroban RPC HTTP ${res.status}` },
          policy,
          { rpcUrl },
        );
      } else {
        const payload = (await res.json()) as {
          result?: RawSimulateTransactionResult;
          error?: { code?: number; message?: string };
        };
        if (payload.error) {
          simulation = analyzeSimulationResponse(
            {
              error: `RPC JSON-RPC error ${payload.error.code ?? ''}: ${payload.error.message ?? 'unknown error'}`.trim(),
            },
            policy,
            { rpcUrl },
          );
        } else {
          simulation = analyzeSimulationResponse(payload.result ?? {}, policy, { rpcUrl });
        }
      }
    } catch (err) {
      simulation = analyzeSimulationResponse(
        { error: err instanceof Error ? err.message : String(err) },
        policy,
        { rpcUrl },
      );
    }
  }

  const seen = new Set<string>();
  const combinedViolations: PolicyViolation[] = [];
  for (const v of [...staticReport.violations, ...simulation.violations]) {
    const key = `${v.code}|${v.operationIndex ?? ''}|${v.message}`;
    if (!seen.has(key)) {
      seen.add(key);
      combinedViolations.push(v);
    }
  }

  const { verdict, riskScore } = computeVerdict(combinedViolations);
  return {
    verdict,
    riskScore,
    staticReport,
    simulation,
    violations: combinedViolations,
  };
}

/**
 * Fetches health and latest ledger information from a Soroban JSON-RPC endpoint.
 */
export async function fetchSorobanRpcHealth(
  network: NetworkName = 'testnet',
  rpcUrlOverride?: string,
  fetchImpl: FetchLike = globalThis.fetch,
): Promise<{
  rpcUrl: string;
  status: string;
  latestLedger?: number;
  protocolVersion?: number;
}> {
  const rpcUrl = rpcUrlOverride ?? SOROBAN_RPC_URLS[network];
  const [healthRes, ledgerRes] = await Promise.all([
    fetchImpl(rpcUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getHealth' }),
      signal: AbortSignal.timeout(10_000),
    }),
    fetchImpl(rpcUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'getLatestLedger' }),
      signal: AbortSignal.timeout(10_000),
    }),
  ]);

  if (!healthRes.ok) {
    throw new Error(`Soroban RPC getHealth failed (${healthRes.status}) at ${rpcUrl}`);
  }
  const healthPayload = (await healthRes.json()) as {
    result?: { status?: string; latestLedger?: number };
    error?: { message?: string };
  };
  if (healthPayload.error) {
    throw new Error(`Soroban RPC getHealth error: ${healthPayload.error.message ?? 'unknown'}`);
  }

  let latestLedger = healthPayload.result?.latestLedger;
  let protocolVersion: number | undefined;
  if (ledgerRes.ok) {
    const ledgerPayload = (await ledgerRes.json()) as {
      result?: { sequence?: number; protocolVersion?: number };
    };
    latestLedger = ledgerPayload.result?.sequence ?? latestLedger;
    protocolVersion = ledgerPayload.result?.protocolVersion;
  }

  return {
    rpcUrl,
    status: healthPayload.result?.status ?? 'unknown',
    latestLedger,
    protocolVersion,
  };
}
