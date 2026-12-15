export type NetworkName = 'testnet' | 'mainnet';

export type GuardVerdict = 'ALLOW' | 'WARN' | 'DENY';

export type ViolationSeverity = 'MEDIUM' | 'HIGH';

export type GuardRuleCode =
  | 'INVALID_XDR'
  | 'MISSING_TIMEBOUNDS'
  | 'EXPIRED_TIMEBOUNDS'
  | 'EXCESSIVE_TTL'
  | 'FEE_CEILING_EXCEEDED'
  | 'SPEND_CAP_EXCEEDED'
  | 'ROLLING_CAP_EXCEEDED'
  | 'DESTINATION_BLOCKED'
  | 'DESTINATION_NOT_ALLOWLISTED'
  | 'ACCOUNT_TAKEOVER_OP'
  | 'UNBOUNDED_TRUSTLINE'
  | 'SOROBAN_CONTRACT_NOT_ALLOWLISTED'
  | 'SOROBAN_CONTRACT_BLOCKED'
  | 'SOROBAN_FUNCTION_BLOCKED'
  | 'SOROBAN_SUBINVOCATION_BLOCKED'
  | 'SOROBAN_SUBINVOCATION_NOT_ALLOWLISTED'
  | 'SOROBAN_SIMULATION_ERROR'
  | 'SOROBAN_RESTORE_REQUIRED'
  | 'SOROBAN_RESOURCE_FEE_EXCEEDED'
  | 'UNVERIFIED_STABLECOIN_ISSUER'
  | 'SOROBAN_UNBOUNDED_APPROVAL'
  | 'SOROBAN_AUTH_EXPIRATION_EXCESSIVE'
  | 'FEE_BUMP_NOT_ALLOWED'
  | 'RESERVE_BREACH'
  | 'MEMO_REQUIRED';

export interface PolicyViolation {
  code: GuardRuleCode;
  severity: ViolationSeverity;
  operationIndex?: number;
  message: string;
}

export interface GuardPolicy {
  /** Maximum fee in stroops (default: 1_000_000n = 0.1 XLM) */
  maxFeeStroops?: bigint;
  /** Maximum TTL in seconds allowed on maxTime - nowSeconds (default: 300) */
  maxTtlSeconds?: number;
  /** Require finite maxTime (> 0) timebounds (default: true) */
  requireTimeBounds?: boolean;
  /** Default max single-transaction spend per asset in stroops */
  maxPerTxStroops?: bigint;
  /** Per-asset single-transaction overrides (keys: 'XLM' or 'CODE:ISSUER') */
  maxPerTxByAsset?: Record<string, bigint>;
  /** Rolling window spend limit per asset in stroops (paired with rollingSpentStroops) */
  maxRollingWindowStroops?: Record<string, bigint>;
  /** Explicit destination allowlist (empty/undefined disables allowlist gate) */
  allowedDestinations?: string[];
  /** Explicit destination blocklist */
  blockedDestinations?: string[];
  /** Allow account-takeover/control operations like accountMerge / setOptions signers/thresholds */
  allowAccountControlOps?: boolean;
  /** Maximum changeTrust limit in stroops before flagging UNBOUNDED_TRUSTLINE */
  maxTrustlineLimitStroops?: bigint;
  /** Explicit Soroban contract allowlist (C... contract IDs) */
  allowedContracts?: string[];
  /** Explicit Soroban contract blocklist */
  blockedContracts?: string[];
  /** Soroban contract function names blocked by policy (e.g. 'upgrade', 'set_admin') */
  blockedSorobanFunctions?: string[];
  /** Require non-empty memo (or specific prefix) */
  requireMemo?: boolean;
  requiredMemoPrefix?: string;
  /** Maximum Soroban RPC minResourceFee in stroops allowed during simulation */
  maxResourceFeeStroops?: bigint;
  /** Allow contract creation inside Soroban authorization trees (default: false) */
  allowContractCreation?: boolean;
  /** Enforce pinned canonical issuers for protected stablecoin asset codes (USDC, EURC, PYUSD, USDT0, etc.) */
  enforceCanonicalStablecoins?: boolean;
  /** Optional custom trusted issuers per asset code (e.g. { USDC: ['G...'] }) */
  customTrustedIssuers?: Record<string, string[]>;
  /** Maximum SEP-41 Soroban approve() amount in 7-decimal stroops */
  maxSorobanApprovalStroops?: bigint;
  /** Maximum ledger horizon allowed on Soroban signature/approval expiration ledgers */
  maxAuthLedgerHorizon?: number;
  /** Allow FeeBumpTransaction wrappers (default: true unless explicitly false) */
  allowFeeBump?: boolean;
  /** Optional allowlist of FeeBumpTransaction fee-sponsor public keys */
  allowedFeeBumpSponsors?: string[];
}

export interface SorobanSubInvocation {
  depth: number;
  kind: 'contractFn' | 'createContract' | 'unknown';
  contractId?: string;
  functionName?: string;
  argCount?: number;
  credentialsType?: string;
  approvalAmount?: string;
  approvalExpirationLedger?: number;
  signatureExpirationLedger?: number;
}

export interface SorobanSimulationReport {
  verdict: GuardVerdict;
  riskScore: number;
  rpcUrl?: string;
  latestLedger?: number;
  minResourceFeeStroops?: string;
  restoreRequired: boolean;
  simulationError?: string;
  invocations: SorobanSubInvocation[];
  violations: PolicyViolation[];
}

export interface CombinedSorobanPreflightReport {
  verdict: GuardVerdict;
  riskScore: number;
  staticReport: InspectionReport;
  simulation: SorobanSimulationReport;
  violations: PolicyViolation[];
}

export interface AccountReserveSnapshot {
  accountId: string;
  xlmBalanceStroops: bigint;
  sellingLiabilitiesStroops: bigint;
  subentryCount: number;
  numSponsoring: number;
  numSponsored: number;
  minReserveStroops: bigint;
  spendableXlmStroops: bigint;
}

export interface ParsedOperationSummary {
  index: number;
  type: string;
  source?: string;
  destination?: string;
  asset?: string;
  amountStroops?: string;
  contractId?: string;
  functionName?: string;
  details?: Record<string, unknown>;
}

export interface InspectionReport {
  verdict: GuardVerdict;
  riskScore: number;
  network: NetworkName;
  txHash: string;
  isFeeBump: boolean;
  sourceAccount: string;
  feeBumpSource?: string;
  feeStroops: string;
  innerFeeStroops?: string;
  timeBounds: {
    minTime: number;
    maxTime: number;
  } | null;
  memo: {
    type: string;
    value: string;
  };
  totalsByAsset: Record<string, string>;
  operations: ParsedOperationSummary[];
  violations: PolicyViolation[];
}

export interface X402Challenge {
  scheme: 'stellar-x402';
  network: NetworkName;
  resource: string;
  destination: string;
  /** 'native' or 'CODE:ISSUER' */
  asset: string;
  amount: string;
  amountStroops: string;
  memo: string;
  issuedAt: string;
  expiresAt: string;
}

export interface HorizonTxRecord {
  hash: string;
  successful: boolean;
  created_at: string;
  memo_type?: string;
  memo?: string;
  source_account: string;
}

export interface HorizonOperationRecord {
  type: string;
  from?: string;
  to?: string;
  account?: string;
  starting_balance?: string;
  amount?: string;
  asset_type?: string;
  asset_code?: string;
  asset_issuer?: string;
}

export interface X402PaymentReceipt {
  verified: true;
  txHash: string;
  payer: string;
  destination: string;
  asset: string;
  amountStroops: string;
  memo: string;
  settledAt: string;
}

export interface X402VerificationResult {
  ok: boolean;
  reason?: string;
  receipt?: X402PaymentReceipt;
}
