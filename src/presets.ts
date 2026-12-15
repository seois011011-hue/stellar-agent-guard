import { decimalToStroops } from './reserves.js';
import type { GuardPolicy } from './types.js';

export const DEFAULT_BLOCKED_SOROBAN_FUNCTIONS: readonly string[] = [
  'upgrade',
  'set_admin',
  'clawback',
  'set_authorized',
];

export type PolicyPresetName =
  | 'strict-treasury'
  | 'autonomous-micropay'
  | 'defi-swap-guard'
  | 'x402-stablecoin-agent';

/** Curated baseline guard policies for common Stellar & Soroban AI agent roles. */
export const POLICY_PRESETS: Record<PolicyPresetName, GuardPolicy> = {
  'strict-treasury': {
    maxFeeStroops: 500_000n,
    maxTtlSeconds: 180,
    requireTimeBounds: true,
    maxPerTxStroops: decimalToStroops('25'),
    allowAccountControlOps: false,
    maxTrustlineLimitStroops: decimalToStroops('1000'),
    blockedSorobanFunctions: [...DEFAULT_BLOCKED_SOROBAN_FUNCTIONS],
    enforceCanonicalStablecoins: true,
    requireMemo: true,
  },
  'autonomous-micropay': {
    maxFeeStroops: 200_000n,
    maxTtlSeconds: 120,
    requireTimeBounds: true,
    maxPerTxStroops: decimalToStroops('5'),
    allowAccountControlOps: false,
    blockedSorobanFunctions: [...DEFAULT_BLOCKED_SOROBAN_FUNCTIONS],
    requireMemo: true,
    requiredMemoPrefix: 'x402:',
  },
  'defi-swap-guard': {
    maxFeeStroops: 1_000_000n,
    maxTtlSeconds: 90,
    requireTimeBounds: true,
    maxPerTxStroops: decimalToStroops('100'),
    allowAccountControlOps: false,
    maxTrustlineLimitStroops: decimalToStroops('10000'),
    blockedSorobanFunctions: [...DEFAULT_BLOCKED_SOROBAN_FUNCTIONS],
    requireMemo: false,
  },
  'x402-stablecoin-agent': {
    maxFeeStroops: 300_000n,
    maxTtlSeconds: 120,
    requireTimeBounds: true,
    maxPerTxStroops: decimalToStroops('50'),
    allowAccountControlOps: false,
    blockedSorobanFunctions: [...DEFAULT_BLOCKED_SOROBAN_FUNCTIONS],
    enforceCanonicalStablecoins: true,
    maxSorobanApprovalStroops: decimalToStroops('50'),
    allowFeeBump: true,
    requireMemo: true,
    requiredMemoPrefix: 'x402:',
  },
};

/** Returns a fresh clone of a named policy preset. */
export function getPolicyPreset(name: PolicyPresetName): GuardPolicy {
  const preset = POLICY_PRESETS[name];
  return {
    ...preset,
    maxPerTxByAsset: preset.maxPerTxByAsset ? { ...preset.maxPerTxByAsset } : undefined,
    maxRollingWindowStroops: preset.maxRollingWindowStroops
      ? { ...preset.maxRollingWindowStroops }
      : undefined,
    allowedDestinations: preset.allowedDestinations ? [...preset.allowedDestinations] : undefined,
    blockedDestinations: preset.blockedDestinations ? [...preset.blockedDestinations] : undefined,
    allowedContracts: preset.allowedContracts ? [...preset.allowedContracts] : undefined,
    blockedContracts: preset.blockedContracts ? [...preset.blockedContracts] : undefined,
    blockedSorobanFunctions: preset.blockedSorobanFunctions
      ? [...preset.blockedSorobanFunctions]
      : undefined,
  };
}
