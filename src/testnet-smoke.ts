import {
  Account,
  Address,
  Asset,
  Keypair,
  Memo,
  Operation,
  StrKey,
  TransactionBuilder,
  xdr,
} from '@stellar/stellar-sdk';
import { HORIZON_URLS } from './horizon.js';
import { getNetworkPassphrase, inspectTransactionXdr } from './inspector.js';
import { DEFAULT_BLOCKED_SOROBAN_FUNCTIONS } from './presets.js';
import { buildAccountReserveSnapshot, decimalToStroops } from './reserves.js';
import { fetchSorobanRpcHealth } from './soroban-rpc.js';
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

  const rpcHealth = await fetchSorobanRpcHealth('testnet');
  console.log(
    `[Testnet Soroban RPC OK] status=${rpcHealth.status} ledger=${rpcHealth.latestLedger ?? 'n/a'} protocol=${rpcHealth.protocolVersion ?? 'n/a'}`,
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

  // 5. Build a Trojan Soroban swap() hiding nested set_admin() in auth -> verify DENY
  const routerContract = StrKey.encodeContract(Buffer.alloc(32, 0x31));
  const vaultContract = StrKey.encodeContract(Buffer.alloc(32, 0x42));
  const trojanAuth = new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        new xdr.InvokeContractArgs({
          contractAddress: new Address(routerContract).toScAddress(),
          functionName: 'swap',
          args: [],
        }),
      ),
      subInvocations: [
        new xdr.SorobanAuthorizedInvocation({
          function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
            new xdr.InvokeContractArgs({
              contractAddress: new Address(vaultContract).toScAddress(),
              functionName: 'set_admin',
              args: [],
            }),
          ),
          subInvocations: [],
        }),
      ],
    }),
  });
  const trojanTx = new TransactionBuilder(new Account(agent.publicKey(), '102'), {
    fee: '100000',
    networkPassphrase: getNetworkPassphrase('testnet'),
  })
    .addOperation(
      Operation.invokeHostFunction({
        func: xdr.HostFunction.hostFunctionTypeInvokeContract(
          new xdr.InvokeContractArgs({
            contractAddress: new Address(routerContract).toScAddress(),
            functionName: 'swap',
            args: [],
          }),
        ),
        auth: [trojanAuth],
      }),
    )
    .addMemo(Memo.text('soroban:swap'))
    .setTimeout(120)
    .build();

  const trojanReport = inspectTransactionXdr(
    trojanTx.toEnvelope().toXDR('base64'),
    {
      ...policy,
      blockedSorobanFunctions: [...DEFAULT_BLOCKED_SOROBAN_FUNCTIONS],
    },
    { network: 'testnet' },
  );
  console.log(
    `[Trojan Soroban Auth XDR] verdict=${trojanReport.verdict} riskScore=${trojanReport.riskScore} codes=${trojanReport.violations.map((v) => v.code).join(',')}`,
  );
  if (
    trojanReport.verdict !== 'DENY' ||
    !trojanReport.violations.some((v) => v.code === 'SOROBAN_SUBINVOCATION_BLOCKED')
  ) {
    throw new Error(`Expected DENY with SOROBAN_SUBINVOCATION_BLOCKED, got ${trojanReport.verdict}`);
  }

  // 6. Generate sample x402 challenge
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
