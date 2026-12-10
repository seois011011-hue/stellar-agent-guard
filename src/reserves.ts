import { AccountReserveSnapshot } from './types.js';

export const STROOPS_PER_XLM = 10_000_000n;
export const BASE_RESERVE_STROOPS = 5_000_000n; // 0.5 XLM per Stellar protocol
export const MAX_INT64_STROOPS = 9_223_372_036_854_775_807n;

/**
 * Parses a non-negative decimal string or number into exact Stellar stroops (BigInt).
 * Enforces Stellar's 7-decimal precision rule without floating-point rounding drift.
 */
export function decimalToStroops(value: string | number): bigint {
  const raw = typeof value === 'number' ? value.toString() : value.trim();
  if (!raw) {
    throw new Error('Amount cannot be empty');
  }
  if (/e/i.test(raw)) {
    throw new Error(`Scientific notation is not supported for stroops conversion: "${raw}"`);
  }
  if (raw.startsWith('-')) {
    throw new Error(`Amount must be non-negative: "${raw}"`);
  }
  const match = /^([0-9]+)(?:\.([0-9]+))?$/.exec(raw);
  if (!match) {
    throw new Error(`Invalid Stellar decimal amount: "${raw}"`);
  }
  const whole = match[1];
  const frac = match[2] ?? '';
  if (frac.length > 7) {
    throw new Error(`Stellar amounts support at most 7 decimal places: "${raw}"`);
  }
  const paddedFrac = frac.padEnd(7, '0');
  return BigInt(whole) * STROOPS_PER_XLM + BigInt(paddedFrac);
}

/** Formats exact stroops (BigInt) into a canonical trimmed decimal string. */
export function stroopsToDecimal(stroops: bigint): string {
  const negative = stroops < 0n;
  const abs = negative ? -stroops : stroops;
  const whole = abs / STROOPS_PER_XLM;
  const frac = (abs % STROOPS_PER_XLM).toString().padStart(7, '0').replace(/0+$/, '');
  const formatted = frac ? `${whole}.${frac}` : whole.toString();
  return negative ? `-${formatted}` : formatted;
}

/**
 * Calculates Stellar minimum account reserve in stroops:
 * (2 + subentryCount + numSponsoring - numSponsored) * 0.5 XLM
 */
export function calculateMinReserveStroops(
  subentryCount: number,
  numSponsoring = 0,
  numSponsored = 0,
): bigint {
  for (const [label, n] of [
    ['subentryCount', subentryCount],
    ['numSponsoring', numSponsoring],
    ['numSponsored', numSponsored],
  ] as const) {
    if (!Number.isSafeInteger(n) || n < 0) {
      throw new Error(`${label} must be a non-negative integer`);
    }
  }
  const units = 2n + BigInt(subentryCount) + BigInt(numSponsoring) - BigInt(numSponsored);
  const clamped = units < 2n ? 2n : units;
  return clamped * BASE_RESERVE_STROOPS;
}

/**
 * Computes spendable XLM in stroops after subtracting minimum reserve and selling liabilities.
 */
export function calculateSpendableXlmStroops(
  xlmBalanceStroops: bigint,
  sellingLiabilitiesStroops: bigint,
  subentryCount: number,
  numSponsoring = 0,
  numSponsored = 0,
): bigint {
  const minReserve = calculateMinReserveStroops(subentryCount, numSponsoring, numSponsored);
  const available = xlmBalanceStroops - sellingLiabilitiesStroops - minReserve;
  return available > 0n ? available : 0n;
}

export function buildAccountReserveSnapshot(params: {
  accountId: string;
  xlmBalance: string;
  sellingLiabilities?: string;
  subentryCount: number;
  numSponsoring?: number;
  numSponsored?: number;
}): AccountReserveSnapshot {
  const xlmBalanceStroops = decimalToStroops(params.xlmBalance);
  const sellingLiabilitiesStroops = decimalToStroops(params.sellingLiabilities ?? '0');
  const numSponsoring = params.numSponsoring ?? 0;
  const numSponsored = params.numSponsored ?? 0;
  const minReserveStroops = calculateMinReserveStroops(
    params.subentryCount,
    numSponsoring,
    numSponsored,
  );
  const spendableXlmStroops = calculateSpendableXlmStroops(
    xlmBalanceStroops,
    sellingLiabilitiesStroops,
    params.subentryCount,
    numSponsoring,
    numSponsored,
  );

  return {
    accountId: params.accountId,
    xlmBalanceStroops,
    sellingLiabilitiesStroops,
    subentryCount: params.subentryCount,
    numSponsoring,
    numSponsored,
    minReserveStroops,
    spendableXlmStroops,
  };
}
