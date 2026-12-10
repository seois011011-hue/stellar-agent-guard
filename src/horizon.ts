import {
  Account,
  Asset,
  Memo,
  Operation,
  TransactionBuilder,
} from '@stellar/stellar-sdk';
import { getNetworkPassphrase } from './inspector.js';
import { buildAccountReserveSnapshot } from './reserves.js';
import {
  AccountReserveSnapshot,
  HorizonOperationRecord,
  HorizonTxRecord,
  NetworkName,
} from './types.js';

export const HORIZON_URLS: Record<NetworkName, string> = {
  testnet: 'https://horizon-testnet.stellar.org',
  mainnet: 'https://horizon.stellar.org',
};

export const SOROBAN_RPC_URLS: Record<NetworkName, string> = {
  testnet: 'https://soroban-testnet.stellar.org',
  mainnet: 'https://mainnet.sorobanrpc.com',
};

export type FetchLike = typeof globalThis.fetch;

export async function fetchAccountReserveSnapshot(
  accountId: string,
  network: NetworkName = 'testnet',
  fetchImpl: FetchLike = globalThis.fetch,
): Promise<AccountReserveSnapshot> {
  const baseUrl = HORIZON_URLS[network];
  const res = await fetchImpl(`${baseUrl}/accounts/${encodeURIComponent(accountId)}`, {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) {
    throw new Error(`Horizon account lookup failed (${res.status}) for ${accountId}`);
  }
  const data = (await res.json()) as {
    subentry_count: number;
    num_sponsoring?: number;
    num_sponsored?: number;
    balances: Array<{
      asset_type: string;
      balance: string;
      selling_liabilities?: string;
    }>;
  };
  const native = data.balances.find((b) => b.asset_type === 'native');
  if (!native) {
    throw new Error(`Native XLM balance entry missing on Horizon account ${accountId}`);
  }
  return buildAccountReserveSnapshot({
    accountId,
    xlmBalance: native.balance,
    sellingLiabilities: native.selling_liabilities ?? '0',
    subentryCount: data.subentry_count ?? 0,
    numSponsoring: data.num_sponsoring ?? 0,
    numSponsored: data.num_sponsored ?? 0,
  });
}

export async function fetchHorizonTransaction(
  txHash: string,
  network: NetworkName = 'testnet',
  fetchImpl: FetchLike = globalThis.fetch,
): Promise<{ tx: HorizonTxRecord; operations: HorizonOperationRecord[] }> {
  const baseUrl = HORIZON_URLS[network];
  const [txRes, opsRes] = await Promise.all([
    fetchImpl(`${baseUrl}/transactions/${encodeURIComponent(txHash)}`, {
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(10_000),
    }),
    fetchImpl(`${baseUrl}/transactions/${encodeURIComponent(txHash)}/operations?limit=200`, {
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(10_000),
    }),
  ]);

  if (!txRes.ok) {
    throw new Error(`Horizon tx lookup failed (${txRes.status}) for ${txHash}`);
  }
  if (!opsRes.ok) {
    throw new Error(`Horizon operations lookup failed (${opsRes.status}) for ${txHash}`);
  }

  const tx = (await txRes.json()) as HorizonTxRecord;
  const opsPayload = (await opsRes.json()) as {
    _embedded?: { records?: HorizonOperationRecord[] };
  };
  return {
    tx,
    operations: opsPayload._embedded?.records ?? [],
  };
}

export async function buildSafePaymentXdr(params: {
  sourceAccount: string;
  sequence: string;
  destination: string;
  amount: string;
  assetCode?: string;
  assetIssuer?: string;
  memoText?: string;
  feeStroops?: number;
  ttlSeconds?: number;
  network?: NetworkName;
}): Promise<{ xdr: string; txHash: string }> {
  const network: NetworkName = params.network ?? 'testnet';
  const passphrase = getNetworkPassphrase(network);
  const account = new Account(params.sourceAccount, params.sequence);
  const asset =
    params.assetCode && params.assetCode.toUpperCase() !== 'XLM'
      ? new Asset(params.assetCode, params.assetIssuer!)
      : Asset.native();

  const builder = new TransactionBuilder(account, {
    fee: String(params.feeStroops ?? 100_000),
    networkPassphrase: passphrase,
  })
    .addOperation(
      Operation.payment({
        destination: params.destination,
        asset,
        amount: params.amount,
      }),
    )
    .setTimeout(params.ttlSeconds ?? 120);

  if (params.memoText) {
    builder.addMemo(Memo.text(params.memoText));
  }

  const tx = builder.build();
  return {
    xdr: tx.toEnvelope().toXDR('base64'),
    txHash: tx.hash().toString('hex'),
  };
}
