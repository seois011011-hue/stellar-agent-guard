import { Account, Asset, Keypair, Memo, Operation, TransactionBuilder } from '@stellar/stellar-sdk';
import { HORIZON_URLS } from './horizon.js';
import { getNetworkPassphrase, inspectTransactionXdr } from './inspector.js';
import { buildAccountReserveSnapshot, decimalToStroops } from './reserves.js';
import { createX402Challenge } from './x402.js';

async function main(): Promise<void> {
  // 1. Live read-only check against public Stellar Testnet Horizon
  const res = await fetch(`${HORIZON_URLS.testnet}/fee_stats`, {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) {
    throw new Error(`Stellar Testnet Horizon unreachable (${res.status})`);
  }
  const feeStats = (await res.json()) as {
    last_ledger: string;
    last_ledger_base_fee: string;
  };
  console.log(
    `[Testnet Horizon OK] ledger=${feeStats.last_ledger} base_fee=${feeStats.last_ledger_base_fee} stroops`,
  );

  // 2. Ephemeral in-memory keypairs only (never written to disk, zero value)
  const agent = Keypair.random();
  const recipient = Keypair.random();
  const attacker = Keypair.random();
  const snapshot = buildAccountReserveSnapshot({
    accountId: agent.publicKey(),
    xlmBalance: '25.0000000',
    subentryCount: 2, // base reserve = 2.0 XLM, spendable = 23.0 XLM
  });
  const policy = {
    maxPerTxStroops: decimalToStroops('10'),
    maxFeeStroops: 500_000n,
    maxTtlSeconds: 300,
    requireMemo: true,
    allowedDestinations: [recipient.publicKey()],
  };

  // 3. Build a real safe payment XDR -> verify ALLOW
  const safeTx = new TransactionBuilder(new Account(agent.publicKey(), '100'), {
    fee: '100000',
    networkPassphrase: getNetworkPassphrase('testnet'),
  })
    .addOperation(
      Operation.payment({
        destination: recipient.publicKey(),
        asset: Asset.native(),
        amount: '5.0000000',
      }),
    )
    .addMemo(Memo.text('x402:smoke-check'))
    .setTimeout(120)
    .build();

  const safeReport = inspectTransactionXdr(safeTx.toEnvelope().toXDR('base64'), policy, {
    network: 'testnet',
    accountSnapshot: snapshot,
  });
  console.log(`[Safe XDR] verdict=${safeReport.verdict} riskScore=${safeReport.riskScore}`);
  if (safeReport.verdict !== 'ALLOW') {
    throw new Error(`Expected ALLOW on safe XDR, got ${safeReport.verdict}`);
  }

  // 4. Build a malicious AccountMerge XDR -> verify DENY
  const drainTx = new TransactionBuilder(new Account(agent.publicKey(), '101'), {
    fee: '5000000',
    networkPassphrase: getNetworkPassphrase('testnet'),
  })
    .addOperation(Operation.accountMerge({ destination: attacker.publicKey() }))
    .setTimeout(0)
    .build();

  const drainReport = inspectTransactionXdr(drainTx.toEnvelope().toXDR('base64'), policy, {
    network: 'testnet',
    accountSnapshot: snapshot,
  });
  console.log(
    `[Malicious XDR] verdict=${drainReport.verdict} riskScore=${drainReport.riskScore} codes=${drainReport.violations.map((v) => v.code).join(',')}`,
  );
  if (drainReport.verdict !== 'DENY') {
    throw new Error(`Expected DENY on malicious XDR, got ${drainReport.verdict}`);
  }

  // 5. Generate sample x402 challenge
  const challenge = createX402Challenge({
    destination: recipient.publicKey(),
    amount: '0.25',
    resource: '/api/quote',
    network: 'testnet',
  });
  console.log(`[x402 Challenge] memo=${challenge.memo} amountStroops=${challenge.amountStroops}`);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
