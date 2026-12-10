import { describe, expect, it } from 'vitest';
import {
  BASE_RESERVE_STROOPS,
  STROOPS_PER_XLM,
  buildAccountReserveSnapshot,
  calculateMinReserveStroops,
  calculateSpendableXlmStroops,
  decimalToStroops,
  stroopsToDecimal,
} from '../src/reserves.js';

describe('reserves & exact stroops math', () => {
  it('converts valid Stellar decimal amounts to BigInt stroops without float drift', () => {
    expect(decimalToStroops('1')).toBe(STROOPS_PER_XLM);
    expect(decimalToStroops('0.0000001')).toBe(1n);
    expect(decimalToStroops('123.4500000')).toBe(1_234_500_000n);
    expect(decimalToStroops(2.5)).toBe(25_000_000n);
  });

  it('rejects negative, empty, scientific notation, or >7 decimal places', () => {
    expect(() => decimalToStroops('')).toThrow();
    expect(() => decimalToStroops('-1')).toThrow(/non-negative/i);
    expect(() => decimalToStroops('1e-7')).toThrow(/Scientific/i);
    expect(() => decimalToStroops('0.12345678')).toThrow(/7 decimal/i);
    expect(() => decimalToStroops('abc')).toThrow(/Invalid/i);
  });

  it('formats stroops back to canonical decimal strings', () => {
    expect(stroopsToDecimal(0n)).toBe('0');
    expect(stroopsToDecimal(1n)).toBe('0.0000001');
    expect(stroopsToDecimal(1_250_000_000n)).toBe('125');
    expect(stroopsToDecimal(1_255_000_000n)).toBe('125.5');
    expect(stroopsToDecimal(-5_000_000n)).toBe('-0.5');
  });

  it('calculates minimum reserve accounting for subentries and sponsoring', () => {
    // Base account with 0 subentries: 2 * 0.5 = 1 XLM
    expect(calculateMinReserveStroops(0)).toBe(2n * BASE_RESERVE_STROOPS);
    // 4 subentries + 1 sponsoring - 2 sponsored => (2 + 4 + 1 - 2) = 5 * 0.5 = 2.5 XLM
    expect(calculateMinReserveStroops(4, 1, 2)).toBe(5n * BASE_RESERVE_STROOPS);
    // Clamps below 2 base units when numSponsored is large
    expect(calculateMinReserveStroops(0, 0, 5)).toBe(2n * BASE_RESERVE_STROOPS);
  });

  it('computes spendable XLM after reserve and selling liabilities', () => {
    // Balance 10 XLM, selling liabilities 2 XLM, subentries 2 -> reserve 2 XLM => spendable 6 XLM
    const spendable = calculateSpendableXlmStroops(
      decimalToStroops('10'),
      decimalToStroops('2'),
      2,
    );
    expect(spendable).toBe(decimalToStroops('6'));

    // Never goes negative when liabilities + reserve exceed balance
    const floored = calculateSpendableXlmStroops(
      decimalToStroops('1.5'),
      decimalToStroops('0'),
      2,
    );
    expect(floored).toBe(0n);
  });

  it('builds a full AccountReserveSnapshot from decimal strings', () => {
    const snap = buildAccountReserveSnapshot({
      accountId: 'GABC',
      xlmBalance: '25.0000000',
      sellingLiabilities: '1.5000000',
      subentryCount: 4,
    });
    expect(snap.minReserveStroops).toBe(30_000_000n); // (2+4)*0.5 = 3 XLM
    expect(snap.spendableXlmStroops).toBe(205_000_000n); // 25 - 1.5 - 3 = 20.5 XLM
  });
});
