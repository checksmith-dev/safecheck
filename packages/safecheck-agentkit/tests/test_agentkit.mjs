/**
 * High-rigor verification of @checksmith/safecheck-agentkit:
 *  - Exact supportsNetwork() matching (Base Mainnet/Sepolia PASS; eip155:84530 & eth-mainnet FAIL)
 *  - JSON-serializable EIP-3009 typedData (zero BigInt JSON crashes)
 *  - getActions(walletProvider) invoking SafeCheck with EIP-3009 signing
 *  - assertSafeToSign() blocking CRITICAL unlimited approve() & allowing safe calls
 *  - Concurrent Promise.all() burst race protection under hard session spend cap
 *  - Failed settlement rollback (never leaks spend cap on 502)
 */
import assert from 'node:assert/strict';
import {
  safecheckActionProvider,
  AgentKitSafeCheckClient,
  assertSafeToSign,
  SafeCheckBlockedTransactionError,
  SafeCheckSpendCapError
} from '../src/index.js';

const PAY_TO = '0x90e9A6546484E740D57febb7e3412283aFaCD46B';
const BASE_USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const AGENT_WALLET = '0x1111111111111111111111111111111111111111';
const SPENDER = '0x3333333333333333333333333333333333333333';

function makeMockFetch({ latencyMs = 0, failPaid502 = false } = {}) {
  return async (url, init = {}) => {
    if (latencyMs > 0) await new Promise((r) => setTimeout(r, latencyMs));
    const u = new URL(url);
    if (u.pathname === '/health') {
      return new Response(
        JSON.stringify({ status: 'ok', network: 'eip155:8453', asset: BASE_USDC, payTo: PAY_TO }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    const sigHdr = init.headers?.['PAYMENT-SIGNATURE'];
    if (!sigHdr) {
      const challenge = {
        x402Version: 2,
        resource: { url: String(url) },
        accepts: [
          {
            scheme: 'exact',
            network: 'eip155:8453',
            amount: '10000',
            asset: BASE_USDC,
            payTo: PAY_TO,
            maxTimeoutSeconds: 300,
            extra: { name: 'USD Coin', version: '2' }
          }
        ]
      };
      return new Response(JSON.stringify(challenge), {
        status: 402,
        headers: {
          'Content-Type': 'application/json',
          'PAYMENT-REQUIRED': Buffer.from(JSON.stringify(challenge), 'utf8').toString('base64')
        }
      });
    }
    if (failPaid502) {
      return new Response(JSON.stringify({ ok: false, error: 'Upstream RPC outage', settled: false }), { status: 502 });
    }
    const paymentPayload = JSON.parse(Buffer.from(sigHdr, 'base64').toString('utf8'));
    assert.equal(paymentPayload.x402Version, 2);
    assert.equal(paymentPayload.payload.authorization.to, PAY_TO);

    const reqBody = JSON.parse(init.body || '{}');
    const isUnlimitedApprove = String(reqBody.data || '').toLowerCase().startsWith('0x095ea7b3') &&
      String(reqBody.data || '').toLowerCase().endsWith('f'.repeat(64));

    return new Response(
      JSON.stringify({
        ok: true,
        x402Version: 2,
        settlement: { success: true, transaction: '0x' + 'de'.repeat(32), network: 'eip155:8453', payer: AGENT_WALLET },
        preflight: {
          riskScore: isUnlimitedApprove ? 95 : 0,
          riskLevel: isUnlimitedApprove ? 'CRITICAL' : 'SAFE',
          recommendedAction: isUnlimitedApprove ? 'BLOCK' : 'ALLOW'
        }
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };
}

async function main() {
  const results = [];
  const mockFetch = makeMockFetch();

  const mockWalletProvider = {
    signedCount: 0,
    async getAddress() {
      return AGENT_WALLET;
    },
    async signTypedData(typedData) {
      // Must be 100% JSON-serializable for CDP Server Wallet / JSON-RPC signers
      JSON.stringify(typedData);
      this.signedCount += 1;
      assert.equal(typedData.primaryType, 'TransferWithAuthorization');
      assert.equal(typedData.domain.chainId, 8453);
      assert.equal(typedData.message.value, '10000');
      return '0x' + 'ef'.repeat(65);
    }
  };

  // 1. Exact ActionProvider network support & action invocation
  const provider = safecheckActionProvider({ maxSpendUsdc: 0.05, fetchImpl: mockFetch });
  assert.equal(provider.supportsNetwork({ networkId: 'base-mainnet' }), true);
  assert.equal(provider.supportsNetwork({ chainId: '84532' }), true);
  assert.equal(provider.supportsNetwork({ caip2: 'eip155:8453' }), true);
  assert.equal(provider.supportsNetwork({ caip2: 'eip155:84530' }), false, 'Must not prefix-match non-Base chain 84530');
  assert.equal(provider.supportsNetwork({ networkId: 'ethereum-mainnet', chainId: '1' }), false);

  const actions = provider.getActions(mockWalletProvider);
  assert.equal(actions.length, 5);
  const healthAction = actions.find((a) => a.name === 'safecheck_service_health');
  const healthOut = JSON.parse(await healthAction.invoke({}));
  assert.equal(healthOut.status, 'ok');

  const preflightAction = actions.find((a) => a.name === 'safecheck_preflight_transaction');
  assert.equal(typeof preflightAction.schema.safeParse, 'function', 'Expected live Zod schema on ActionProvider');
  assert.equal(preflightAction.schema.safeParse({ to: BASE_USDC, data: '0x' }).success, true);
  assert.equal(preflightAction.schema.safeParse({ to: 'not-an-address' }).success, false);
  const parityAction = actions.find((a) => a.name === 'safecheck_verify_safe_parity');
  assert.equal(parityAction.schema.safeParse({ safeAddress: PAY_TO, safeSetup: { threshold: 2 } }).success, true);
  const tokenAction = actions.find((a) => a.name === 'safecheck_preflight_token');
  assert.equal(tokenAction.schema.safeParse({ token: BASE_USDC, simulate: true }).success, true);
  assert.equal(tokenAction.schema.safeParse({ token: 'bad-addr' }).success, false);
  const tokOut = JSON.parse(await tokenAction.invoke({ token: BASE_USDC }));
  assert.equal(tokOut.ok, true);
  assert.equal(tokOut.preflight.recommendedAction, 'ALLOW');
  const approveMax =
    '0x095ea7b3' +
    '000000000000000000000000' + SPENDER.slice(2) +
    'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff';
  const actionOut = JSON.parse(await preflightAction.invoke({ to: BASE_USDC, data: approveMax }));
  assert.equal(actionOut.ok, true);
  assert.equal(actionOut.preflight.recommendedAction, 'BLOCK');
  assert.equal(actionOut.spendStats.spentUsdc, '0.020000');
  results.push('1_agentkit_action_provider_and_exact_network_filter:PASS');

  // 2. assertSafeToSign guardrail blocks CRITICAL tx & allows safe tx
  const client = new AgentKitSafeCheckClient({
    walletProvider: mockWalletProvider,
    maxSpendUsdc: 0.02,
    fetchImpl: mockFetch
  });

  await assert.rejects(
    () => assertSafeToSign(client, { from: AGENT_WALLET, to: BASE_USDC, data: approveMax }),
    SafeCheckBlockedTransactionError
  );
  const safeAudit = await assertSafeToSign(client, { to: BASE_USDC, data: '0x' });
  assert.equal(safeAudit.preflight.recommendedAction, 'ALLOW');
  await assert.rejects(() => client.inspectEip7702({ accounts: [AGENT_WALLET] }), SafeCheckSpendCapError);
  results.push('2_assert_safe_to_sign_and_spend_cap:PASS');

  // 3. Concurrency burst race protection + 502 budget rollback
  let burstSigns = 0;
  const burstClient = new AgentKitSafeCheckClient({
    walletProvider: {
      getAddress: async () => AGENT_WALLET,
      signTypedData: async () => {
        burstSigns += 1;
        await new Promise((r) => setTimeout(r, 10));
        return '0x' + 'aa'.repeat(65);
      }
    },
    maxSpendUsdc: 0.02,
    fetchImpl: makeMockFetch({ latencyMs: 15 })
  });
  const burst = await Promise.allSettled([
    burstClient.preflightTransaction({ to: BASE_USDC, data: '0x' }),
    burstClient.preflightTransaction({ to: BASE_USDC, data: '0x' }),
    burstClient.preflightTransaction({ to: BASE_USDC, data: '0x' }),
    burstClient.preflightTransaction({ to: BASE_USDC, data: '0x' }),
    burstClient.preflightTransaction({ to: BASE_USDC, data: '0x' })
  ]);
  assert.equal(burst.filter((r) => r.status === 'fulfilled').length, 2);
  assert.equal(burst.filter((r) => r.status === 'rejected' && r.reason instanceof SafeCheckSpendCapError).length, 3);
  assert.equal(burstSigns, 2);
  assert.equal(burstClient.getSpendStats().reservedUsdc, '0.000000');

  const rollbackClient = new AgentKitSafeCheckClient({
    walletProvider: mockWalletProvider,
    maxSpendUsdc: 0.01,
    fetchImpl: makeMockFetch({ failPaid502: true })
  });
  await assert.rejects(() => rollbackClient.preflightTransaction({ to: BASE_USDC, data: '0x' }), /failed \(502\)/);
  assert.equal(rollbackClient.getSpendStats().spentUsdc, '0.000000');
  assert.equal(rollbackClient.getSpendStats().remainingUsdc, '0.010000');

  // 4. Defensive guards: invalid timeoutMs, malformed 402 amount, and PAYMENT-RESPONSE header attachment
  assert.throws(() => new AgentKitSafeCheckClient({ walletProvider: mockWalletProvider, timeoutMs: -1 }), /Invalid timeoutMs/);
  const badAmountClient = new AgentKitSafeCheckClient({
    walletProvider: mockWalletProvider,
    fetchImpl: async () =>
      new Response(
        JSON.stringify({ x402Version: 2, accepts: [{ scheme: 'exact', network: 'eip155:8453', amount: 'not-a-number', asset: BASE_USDC, payTo: PAY_TO }] }),
        { status: 402, headers: { 'Content-Type': 'application/json' } }
      )
  });
  await assert.rejects(() => badAmountClient.preflightTransaction({ to: BASE_USDC }), /Invalid payment amount/);

  const hdrReceipt = { success: true, transaction: '0x' + 'fa'.repeat(32), network: 'eip155:8453', payer: AGENT_WALLET };
  const hdrReceiptClient = new AgentKitSafeCheckClient({
    walletProvider: mockWalletProvider,
    fetchImpl: async (url, init = {}) => {
      if (!init.headers?.['PAYMENT-SIGNATURE']) return mockFetch(url, init);
      return new Response(
        JSON.stringify({ ok: true, x402Version: 2, preflight: { riskScore: 0, riskLevel: 'SAFE', recommendedAction: 'ALLOW' } }),
        {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            'PAYMENT-RESPONSE': Buffer.from(JSON.stringify(hdrReceipt), 'utf8').toString('base64')
          }
        }
      );
    }
  });
  const hdrAudit = await hdrReceiptClient.preflightTransaction({ to: BASE_USDC, data: '0x' });
  assert.equal(hdrAudit.settlement?.transaction, hdrReceipt.transaction);

  results.push('3_concurrent_spend_cap_and_502_rollback:PASS');

  console.log(JSON.stringify({ status: 'PASS', tests: results.length, results }));
}

main().catch((err) => {
  console.error('safecheck-agentkit tests FAILED:', err);
  process.exit(1);
});
