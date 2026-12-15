import { Address, Keypair, StrKey, xdr } from '@stellar/stellar-sdk';
import { buildPresetScenario, inspectFromPlayground } from '../src/browser.js';
import { describe, expect, it } from 'vitest';
import { MCP_TOOLS, handleMcpRequest } from '../src/mcp-server.js';
import { buildAccountReserveSnapshot } from '../src/reserves.js';

const AGENT = Keypair.random().publicKey();
const DEST = Keypair.random().publicKey();

describe('MCP JSON-RPC server', () => {
  it('handles initialize and lists all 7 tools', async () => {
    const init = (await handleMcpRequest({ jsonrpc: '2.0', id: 1, method: 'initialize' })) as Record<
      string,
      any
    >;
    expect(init.result.serverInfo.name).toBe('stellar-agent-guard');
    expect(init.result.serverInfo.version).toBe('0.4.0');

    const listed = (await handleMcpRequest({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/list',
    })) as Record<string, any>;
    expect(listed.result.tools).toHaveLength(7);
    expect(MCP_TOOLS.map((t) => t.name)).toEqual([
      'inspect_stellar_xdr',
      'check_account_reserves',
      'build_safe_payment_xdr',
      'create_x402_challenge',
      'verify_x402_payment',
      'simulate_soroban_xdr',
      'verify_stablecoin_asset',
    ]);
  });

  it('builds a safe payment XDR and inspects it cleanly via tools/call', async () => {
    const builtResp = (await handleMcpRequest({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'build_safe_payment_xdr',
        arguments: {
          sourceAccount: AGENT,
          sequence: '50',
          destination: DEST,
          amount: '3.25',
          memoText: 'x402:mcp-test',
          network: 'testnet',
        },
      },
    })) as Record<string, any>;

    const builtPayload = JSON.parse(builtResp.result.content[0].text);
    expect(builtPayload.report.verdict).toBe('ALLOW');

    const inspectResp = (await handleMcpRequest(
      {
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'inspect_stellar_xdr',
          arguments: {
            xdr: builtPayload.xdr,
            network: 'testnet',
            accountId: AGENT,
            maxPerTxXlm: '10',
          },
        },
      },
      {
        fetchReserveSnapshot: async () =>
          buildAccountReserveSnapshot({
            accountId: AGENT,
            xlmBalance: '50.0000000',
            subentryCount: 1,
          }),
      },
    )) as Record<string, any>;

    const inspectReport = JSON.parse(inspectResp.result.content[0].text);
    expect(inspectReport.verdict).toBe('ALLOW');
    expect(inspectReport.totalsByAsset.XLM).toBe('32500000');
  });

  it('handles check_account_reserves, create_x402_challenge, and verify_x402_payment', async () => {
    const snapResp = (await handleMcpRequest(
      {
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: {
          name: 'check_account_reserves',
          arguments: { accountId: AGENT, network: 'testnet' },
        },
      },
      {
        fetchReserveSnapshot: async () =>
          buildAccountReserveSnapshot({
            accountId: AGENT,
            xlmBalance: '12.5000000',
            subentryCount: 2,
          }),
      },
    )) as Record<string, any>;

    const snap = JSON.parse(snapResp.result.content[0].text);
    expect(snap.minReserveXlm).toBe('2');
    expect(snap.spendableXlm).toBe('10.5');

    const chResp = (await handleMcpRequest({
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: {
        name: 'create_x402_challenge',
        arguments: {
          destination: DEST,
          amount: '1.0',
          resource: '/api/intel',
        },
      },
    })) as Record<string, any>;
    const challenge = JSON.parse(chResp.result.content[0].text);

    const txHash = 'b'.repeat(64);
    const verifyResp = (await handleMcpRequest(
      {
        jsonrpc: '2.0',
        id: 7,
        method: 'tools/call',
        params: {
          name: 'verify_x402_payment',
          arguments: { challenge, txHash },
        },
      },
      {
        redeemedHashes: new Set<string>(),
        fetchTx: async () => ({
          tx: {
            hash: txHash,
            successful: true,
            created_at: '2026-12-11T05:15:00Z',
            source_account: AGENT,
            memo: challenge.memo,
          },
          operations: [{ type: 'payment', to: DEST, asset_type: 'native', amount: '1.0000000' }],
        }),
      },
    )) as Record<string, any>;

    const verified = JSON.parse(verifyResp.result.content[0].text);
    expect(verified.ok).toBe(true);
    expect(verified.receipt.txHash).toBe(txHash);
  });

  it('returns -32601 error for unknown tool or method', async () => {
    const unknownTool = (await handleMcpRequest({
      jsonrpc: '2.0',
      id: 8,
      method: 'tools/call',
      params: { name: 'missing_tool', arguments: {} },
    })) as Record<string, any>;
    expect(unknownTool.error.code).toBe(-32601);
  });

  it('produces valid ALLOW and DENY playground scenarios from browser bundle helper', () => {
    const safe = buildPresetScenario('safe-usdc');
    const safeRes = inspectFromPlayground({
      xdr: safe.xdr,
      network: safe.network,
      maxPerTxDecimal: '50',
      maxFeeStroops: '1000000',
      requireMemo: true,
      agentXlmBalance: '25',
    });
    expect(safeRes.verdict).toBe('ALLOW');

    for (const badPreset of [
      'account-merge',
      'set-options',
      'unbounded-fee',
      'soroban-trojan-auth',
    ] as const) {
      const bad = buildPresetScenario(badPreset);
      const res = inspectFromPlayground({
        xdr: bad.xdr,
        network: bad.network,
        maxPerTxDecimal: '50',
        maxFeeStroops: '1000000',
        requireMemo: true,
        agentXlmBalance: '25',
      });
      expect(res.verdict).toBe('DENY');
    }
  });

  it('runs simulate_soroban_xdr MCP tool and blocks nested clawback in RPC auth', async () => {
    const safe = buildPresetScenario('safe-usdc');
    const c1 = StrKey.encodeContract(Buffer.alloc(32, 0x11));
    const c2 = StrKey.encodeContract(Buffer.alloc(32, 0x22));
    const authEntry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
      rootInvocation: new xdr.SorobanAuthorizedInvocation({
        function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
          new xdr.InvokeContractArgs({
            contractAddress: new Address(c1).toScAddress(),
            functionName: 'swap',
            args: [],
          }),
        ),
        subInvocations: [
          new xdr.SorobanAuthorizedInvocation({
            function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
              new xdr.InvokeContractArgs({
                contractAddress: new Address(c2).toScAddress(),
                functionName: 'clawback',
                args: [],
              }),
            ),
            subInvocations: [],
          }),
        ],
      }),
    });

    const simResp = (await handleMcpRequest(
      {
        jsonrpc: '2.0',
        id: 9,
        method: 'tools/call',
        params: {
          name: 'simulate_soroban_xdr',
          arguments: {
            xdr: safe.xdr,
            network: 'testnet',
            blockedSorobanFunctions: ['upgrade', 'set_admin', 'clawback'],
          },
        },
      },
      {
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: 1,
              result: {
                latestLedger: 123,
                minResourceFee: '100000',
                results: [{ auth: [authEntry.toXDR('base64')] }],
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
      },
    )) as Record<string, any>;

    const parsed = JSON.parse(simResp.result.content[0].text);
    expect(parsed.verdict).toBe('DENY');
    expect(
      parsed.violations.some((v: { code: string }) => v.code === 'SOROBAN_SUBINVOCATION_BLOCKED'),
    ).toBe(true);
  });

  it('verifies canonical and spoofed stablecoin issuers via verify_stablecoin_asset and playground v0.4.0 presets', async () => {
    const canonResp = (await handleMcpRequest({
      jsonrpc: '2.0',
      id: 10,
      method: 'tools/call',
      params: {
        name: 'verify_stablecoin_asset',
        arguments: {
          code: 'USDC',
          issuer: 'GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5',
          network: 'testnet',
        },
      },
    })) as Record<string, any>;
    expect(JSON.parse(canonResp.result.content[0].text).status).toBe('VERIFIED');

    const spoofScenario = buildPresetScenario('spoofed-usdc');
    const spoofReport = inspectFromPlayground({
      xdr: spoofScenario.xdr,
      network: 'testnet',
      enforceCanonicalStablecoins: true,
      allowFeeBump: false,
    });
    expect(spoofReport.verdict).toBe('DENY');
    expect(spoofReport.violations.map((v) => v.code)).toContain('UNVERIFIED_STABLECOIN_ISSUER');

    const approveScenario = buildPresetScenario('soroban-unbounded-approve');
    const approveReport = inspectFromPlayground({
      xdr: approveScenario.xdr,
      network: 'testnet',
      enforceCanonicalStablecoins: true,
      allowFeeBump: false,
    });
    expect(approveReport.verdict).toBe('DENY');
    expect(approveReport.violations.map((v) => v.code)).toContain('SOROBAN_UNBOUNDED_APPROVAL');

    const feeBumpScenario = buildPresetScenario('feebump-untrusted-sponsor');
    const feeBumpReport = inspectFromPlayground({
      xdr: feeBumpScenario.xdr,
      network: 'testnet',
      enforceCanonicalStablecoins: true,
      allowFeeBump: false,
    });
    expect(feeBumpReport.verdict).toBe('DENY');
    expect(feeBumpReport.violations.map((v) => v.code)).toContain('FEE_BUMP_NOT_ALLOWED');

    const safeScenario = buildPresetScenario('safe-usdc');
    const safeReport = inspectFromPlayground({
      xdr: safeScenario.xdr,
      network: 'testnet',
      requireMemo: true,
      enforceCanonicalStablecoins: true,
      allowFeeBump: false,
    });
    expect(safeReport.verdict).toBe('ALLOW');
    expect(safeReport.violations).toEqual([]);
  });
});
