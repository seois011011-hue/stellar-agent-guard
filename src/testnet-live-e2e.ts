import {
  Account,
  Address,
  Asset,
  Keypair,
  Memo,
  Operation,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  xdr,
} from '@stellar/stellar-sdk';
import { fetchAccountReserveSnapshot, HORIZON_URLS } from './horizon.js';
import { getNetworkPassphrase, inspectTransactionXdr } from './inspector.js';
import { DEFAULT_BLOCKED_SOROBAN_FUNCTIONS } from './presets.js';
import { decimalToStroops, stroopsToDecimal } from './reserves.js';
import { fetchSorobanRpcHealth } from './soroban-rpc.js';
import { createX402Challenge, verifyX402Payment } from './x402.js';

async function fundViaFriendbot(publicKey: string): Promise<void> {
  const res = await fetch(`https://friendbot.stellar.org/?addr=${encodeURIComponent(publicKey)}`, {
    signal: AbortSignal.timeout(25_000),
  });
  if (!res.ok) {
    const body = await res.text();
    throw new Error(`Friendbot funding failed (${res.status}) for ${publicKey}: ${body.slice(0, 200)}`);
  }
}

async function fetchAccountSequence(publicKey: string): Promise<string> {
  const res = await fetch(`${HORIZON_URLS.testnet}/accounts/${encodeURIComponent(publicKey)}`, {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) {
    throw new Error(`Horizon account lookup failed (${res.status}) for ${publicKey}`);
  }
  const json = (await res.json()) as { sequence: string };
  return json.sequence;
}

async function submitXdrToTestnet(signedXdr: string): Promise<{ hash: string; ledger?: number }> {
  const body = new URLSearchParams({ tx: signedXdr });
  const res = await fetch(`${HORIZON_URLS.testnet}/transactions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: body.toString(),
    signal: AbortSignal.timeout(25_000),
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`Horizon submit failed (${res.status}): ${text.slice(0, 400)}`);
  }
  return JSON.parse(text) as { hash: string; ledger?: number };
}

async function main(): Promise<void> {
  console.log('=== Stellar Agent Guard — Live Testnet E2E Demo ===');

  const rpcHealth = await fetchSorobanRpcHealth('testnet');
  console.log(
    `[1/6] Soroban Testnet RPC: status=${rpcHealth.status} ledger=${rpcHealth.latestLedger ?? 'n/a'} protocol=${rpcHealth.protocolVersion ?? 'n/a'}`,
  );

  // Ephemeral in-memory accounts funded strictly on Stellar Testnet via Friendbot
  const agent = Keypair.random();
  const merchant = Keypair.random();
  console.log(`[2/6] Funding ephemeral Testnet accounts: agent=${agent.publicKey()} merchant=${merchant.publicKey()}`);
  await Promise.all([fundViaFriendbot(agent.publicKey()), fundViaFriendbot(merchant.publicKey())]);

  const reserves = await fetchAccountReserveSnapshot(agent.publicKey(), 'testnet');
  console.log(
    `[3/6] Live Horizon reserve snapshot: balance=${stroopsToDecimal(reserves.xlmBalanceStroops)} XLM minReserve=${stroopsToDecimal(reserves.minReserveStroops)} XLM spendable=${stroopsToDecimal(reserves.spendableXlmStroops)} XLM`,
  );

  const policy = {
    maxPerTxStroops: decimalToStroops('5'),
    maxFeeStroops: 500_000n,
    maxTtlSeconds: 300,
    requireMemo: true,
    allowedDestinations: [merchant.publicKey()],
    blockedSorobanFunctions: [...DEFAULT_BLOCKED_SOROBAN_FUNCTIONS],
  };

  // Issue x402 payment challenge for 1.5 XLM
  const challenge = createX402Challenge({
    destination: merchant.publicKey(),
    amount: '1.5',
    asset: 'native',
    resource: '/api/agent/quote',
    network: 'testnet',
  });
  console.log(`[4/6] Issued x402 challenge: amount=${challenge.amount} XLM memo=${challenge.memo}`);

  const seq = await fetchAccountSequence(agent.publicKey());
  const tx = new TransactionBuilder(new Account(agent.publicKey(), seq), {
    fee: '100000',
    networkPassphrase: getNetworkPassphrase('testnet'),
  })
    .addOperation(
      Operation.payment({
        destination: merchant.publicKey(),
        asset: Asset.native(),
        amount: '1.5000000',
      }),
    )
    .addMemo(Memo.text(challenge.memo))
    .setTimeout(180)
    .build();

  const unsignedXdr = tx.toEnvelope().toXDR('base64');
  const allowReport = inspectTransactionXdr(unsignedXdr, policy, {
    network: 'testnet',
    accountSnapshot: reserves,
  });
  if (allowReport.verdict !== 'ALLOW') {
    throw new Error(`Expected ALLOW for x402 payment XDR, got ${allowReport.verdict}`);
  }
  console.log(`[5/6] Pre-sign Guard verdict=${allowReport.verdict} riskScore=${allowReport.riskScore} -> signing & broadcasting`);

  tx.sign(agent);
  const submitted = await submitXdrToTestnet(tx.toEnvelope().toXDR('base64'));
  console.log(`[5/6] Live Testnet TX confirmed: hash=${submitted.hash} ledger=${submitted.ledger ?? 'n/a'}`);
  console.log(`      Explorer: https://stellar.expert/explorer/testnet/tx/${submitted.hash}`);

  const redeemed = new Set<string>();
  const firstVerify = await verifyX402Payment(challenge, submitted.hash, { redeemedHashes: redeemed });
  if (!firstVerify.ok) {
    throw new Error(`x402 live verification failed: ${firstVerify.reason ?? 'unknown'}`);
  }
  const replayVerify = await verifyX402Payment(challenge, submitted.hash, { redeemedHashes: redeemed });
  if (replayVerify.ok || replayVerify.reason !== 'REPLAY_DETECTED') {
    throw new Error(`Expected REPLAY_DETECTED on replay, got ok=${replayVerify.ok} reason=${replayVerify.reason}`);
  }
  console.log(`[6/6] Live Horizon x402 verify=OK | Replay attack check=${replayVerify.reason}`);

  // Confirm malicious XDRs remain hard-blocked by the same policy
  const drainTx = new TransactionBuilder(new Account(agent.publicKey(), '999'), {
    fee: '5000000',
    networkPassphrase: getNetworkPassphrase('testnet'),
  })
    .addOperation(Operation.accountMerge({ destination: Keypair.random().publicKey() }))
    .setTimeout(0)
    .build();
  const drainReport = inspectTransactionXdr(drainTx.toEnvelope().toXDR('base64'), policy, {
    network: 'testnet',
    accountSnapshot: reserves,
  });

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
  const trojanTx = new TransactionBuilder(new Account(agent.publicKey(), '1000'), {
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
  const trojanReport = inspectTransactionXdr(trojanTx.toEnvelope().toXDR('base64'), policy, {
    network: 'testnet',
  });
  if (drainReport.verdict !== 'DENY' || trojanReport.verdict !== 'DENY') {
    throw new Error('Expected malicious drain & trojan Soroban XDRs to DENY');
  }
  console.log(
    `[Security Gates] AccountMerge=${drainReport.verdict} (${drainReport.violations.map((v) => v.code).join(',')}) | TrojanSubinvocation=${trojanReport.verdict} (${trojanReport.violations.map((v) => v.code).join(',')})`,
  );

  // 7. v0.4.0 Rules 11-13 security gates: spoofed USDC issuer, unbounded approve(), untrusted FeeBump sponsor
  const attacker = Keypair.random();
  const spoofUsdcTx = new TransactionBuilder(new Account(agent.publicKey(), '1001'), {
    fee: '100000',
    networkPassphrase: getNetworkPassphrase('testnet'),
  })
    .addOperation(
      Operation.payment({
        destination: merchant.publicKey(),
        asset: new Asset('USDC', attacker.publicKey()),
        amount: '5.0000000',
      }),
    )
    .addMemo(Memo.text('x402:spoof'))
    .setTimeout(120)
    .build();
  const spoofReport = inspectTransactionXdr(
    spoofUsdcTx.toEnvelope().toXDR('base64'),
    { ...policy, enforceCanonicalStablecoins: true },
    { network: 'testnet' },
  );

  const unboundedApproveTx = new TransactionBuilder(new Account(agent.publicKey(), '1002'), {
    fee: '100000',
    networkPassphrase: getNetworkPassphrase('testnet'),
  })
    .addOperation(
      Operation.invokeHostFunction({
        func: xdr.HostFunction.hostFunctionTypeInvokeContract(
          new xdr.InvokeContractArgs({
            contractAddress: new Address(routerContract).toScAddress(),
            functionName: 'approve',
            args: [
              new Address(agent.publicKey()).toScVal(),
              new Address(attacker.publicKey()).toScVal(),
              nativeToScVal(10_000_000_000_000_000n, { type: 'i128' }),
              nativeToScVal(99_999_999, { type: 'u32' }),
            ],
          }),
        ),
        auth: [],
      }),
    )
    .addMemo(Memo.text('soroban:approve'))
    .setTimeout(120)
    .build();
  const approveReport = inspectTransactionXdr(
    unboundedApproveTx.toEnvelope().toXDR('base64'),
    { ...policy, maxSorobanApprovalStroops: decimalToStroops('50') },
    { network: 'testnet' },
  );

  const feeBumpTx = TransactionBuilder.buildFeeBumpTransaction(
    attacker.publicKey(),
    '200000',
    spoofUsdcTx,
    getNetworkPassphrase('testnet'),
  );
  const feeBumpReport = inspectTransactionXdr(
    feeBumpTx.toEnvelope().toXDR('base64'),
    { ...policy, allowedFeeBumpSponsors: [merchant.publicKey()] },
    { network: 'testnet' },
  );

  if (
    spoofReport.verdict !== 'DENY' ||
    approveReport.verdict !== 'DENY' ||
    feeBumpReport.verdict !== 'DENY'
  ) {
    throw new Error('Expected v0.4.0 SpoofedUSDC / UnboundedApprove / UntrustedFeeBump XDRs to DENY');
  }
  console.log(
    `[v0.4.0 Gates] SpoofedUSDC=${spoofReport.verdict} (${spoofReport.violations.map((v) => v.code).join(',')}) | UnboundedApprove=${approveReport.verdict} (${approveReport.violations.map((v) => v.code).join(',')}) | UntrustedFeeBump=${feeBumpReport.verdict} (${feeBumpReport.violations.map((v) => v.code).join(',')})`,
  );
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
