/**
 * High-rigor verification of @checksmith/safecheck-mcp:
 *  - Stdio MCP handshake, read-only quote mode, and JSON-RPC batch support
 *  - JSON-serializable EIP-3009 typedData (zero BigInt JSON crashes)
 *  - Auto-pay x402 v2 flow + CRITICAL BLOCK verdict + spend-cap enforcement
 *  - Concurrent Promise.all() burst race protection (reserve-commit-rollback)
 *  - Failed-settlement budget rollback (never leaks spend cap on 502)
 *  - Per-call price ceiling guard + symlink-safe CLI entrypoint check
 */
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { SafeCheckClient, SafeCheckSpendCapError } from '../src/client.js';
import { createStdioDispatcher, isCliEntrypoint } from '../src/cli.js';

const PAY_TO = '0x90e9A6546484E740D57febb7e3412283aFaCD46B';
const BASE_USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const CALLER = '0x1111111111111111111111111111111111111111';
const SPENDER = '0x3333333333333333333333333333333333333333';

function createMockSafeCheckFetch({ failPaidWith502 = false, latencyMs = 0 } = {}) {
  const seenNonces = new Set();
  return async (url, init = {}) => {
    if (latencyMs > 0) await new Promise((r) => setTimeout(r, latencyMs));
    const u = new URL(url);
    if (u.pathname === '/health') {
      return new Response(
        JSON.stringify({
          status: 'ok',
          service: 'safecheck-x402-preflight',
          network: 'eip155:8453',
          asset: BASE_USDC,
          payTo: PAY_TO,
          priceAtomicUsdc: '10000'
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    const sigHdr = init.headers?.['PAYMENT-SIGNATURE'] || init.headers?.['payment-signature'];
    if (!sigHdr) {
      const challenge = {
        x402Version: 2,
        error: 'Payment Required',
        resource: { url: String(url), description: 'SafeCheck preflight', mimeType: 'application/json' },
        accepts: [
          {
            scheme: 'exact',
            network: 'eip155:8453',
            amount: '10000',
            maxAmountRequired: '10000',
            asset: BASE_USDC,
            payTo: PAY_TO,
            maxTimeoutSeconds: 300,
            extra: { name: 'USD Coin', version: '2' }
          }
        ]
      };
      const b64 = Buffer.from(JSON.stringify(challenge), 'utf8').toString('base64');
      return new Response(JSON.stringify(challenge), {
        status: 402,
        headers: { 'Content-Type': 'application/json', 'PAYMENT-REQUIRED': b64 }
      });
    }

    if (failPaidWith502) {
      return new Response(JSON.stringify({ ok: false, error: 'Upstream RPC outage', settled: false }), {
        status: 502,
        headers: { 'Content-Type': 'application/json' }
      });
    }

    const paymentPayload = JSON.parse(Buffer.from(sigHdr, 'base64').toString('utf8'));
    assert.equal(paymentPayload.x402Version, 2);
    assert.equal(paymentPayload.payload.authorization.to, PAY_TO);
    assert.equal(paymentPayload.payload.authorization.value, '10000');
    const nonce = paymentPayload.payload.authorization.nonce;
    assert.ok(!seenNonces.has(nonce), 'Replay nonce detected');
    seenNonces.add(nonce);

    const reqBody = JSON.parse(init.body || '{}');
    const isUnlimitedApprove = String(reqBody.data || '').toLowerCase().startsWith('0x095ea7b3') &&
      String(reqBody.data || '').toLowerCase().endsWith('f'.repeat(64));

    const receipt = {
      success: true,
      transaction: '0x' + 'ab'.repeat(32),
      network: 'eip155:8453',
      payer: paymentPayload.payload.authorization.from
    };
    const receiptB64 = Buffer.from(JSON.stringify(receipt), 'utf8').toString('base64');
    return new Response(
      JSON.stringify({
        ok: true,
        x402Version: 2,
        settlement: receipt,
        preflight: {
          riskScore: isUnlimitedApprove ? 95 : 0,
          riskLevel: isUnlimitedApprove ? 'CRITICAL' : 'SAFE',
          recommendedAction: isUnlimitedApprove ? 'BLOCK' : 'ALLOW'
        }
      }),
      {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'PAYMENT-RESPONSE': receiptB64 }
      }
    );
  };
}

async function runTests() {
  const results = [];
  const mockFetch = createMockSafeCheckFetch();

  // 1. Read-only mode + JSON-RPC batch over stdio
  {
    const client = new SafeCheckClient({ apiUrl: 'https://safecheck.checksmith.dev', fetch: mockFetch });
    const dispatch = createStdioDispatcher(client);

    const batchOut = await dispatch([
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } },
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { jsonrpc: '2.0', id: 2, method: 'tools/list' }
    ]);
    assert.equal(batchOut.length, 2);
    assert.equal(batchOut[0].result.serverInfo.name, 'dev.checksmith/safecheck');
    assert.equal(batchOut[1].result.tools.length, 5);

    const health = await dispatch({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'safecheck_health', arguments: {} } });
    assert.equal(health.result.isError, false);
    assert.equal(health.result.structuredContent.status, 'ok');

    const quote = await dispatch({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'safecheck_preflight_tx', arguments: { to: BASE_USDC, data: '0x' } }
    });
    assert.equal(quote.result.isError, true);
    assert.equal(quote.result.structuredContent.code, 'PAYMENT_REQUIRED_NO_SIGNER');
    results.push('1_stdio_readonly_batch_and_quote_mode:PASS');
  }

  // 2. Auto-pay signer + JSON-serializable typedData (no BigInt crash) + CRITICAL BLOCK verdict
  {
    const signedTypedDataCalls = [];
    const mockSigner = {
      async getAddress() {
        return CALLER;
      },
      async signTypedData(typedData) {
        // Must survive JSON.stringify (required by CDP Server Wallet & JSON-RPC signers)
        const serialized = JSON.stringify(typedData);
        assert.ok(serialized.includes('"10000"'));
        signedTypedDataCalls.push(typedData);
        assert.equal(typedData.domain.name, 'USD Coin');
        assert.equal(typedData.domain.chainId, 8453);
        assert.equal(typedData.message.to, PAY_TO);
        assert.equal(typedData.message.value, '10000');
        return '0x' + 'cd'.repeat(65);
      }
    };

    const client = new SafeCheckClient({
      apiUrl: 'https://safecheck.checksmith.dev',
      signer: mockSigner,
      maxSpendUsdc: 0.02,
      fetch: mockFetch
    });
    const dispatch = createStdioDispatcher(client);

    const approveMax =
      '0x095ea7b3' +
      '000000000000000000000000' + SPENDER.slice(2) +
      'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff';

    const res1 = await dispatch({
      jsonrpc: '2.0',
      id: 10,
      method: 'tools/call',
      params: { name: 'safecheck_preflight_tx', arguments: { from: CALLER, to: BASE_USDC, data: approveMax } }
    });
    assert.equal(res1.result.isError, false);
    assert.equal(res1.result.structuredContent.preflight.recommendedAction, 'BLOCK');
    assert.equal(client.getSpendStats().spentUsdc, '0.010000');
    assert.equal(client.getSpendStats().reservedAtomic, '0');

    const resTok = await dispatch({
      jsonrpc: '2.0',
      id: 11,
      method: 'tools/call',
      params: { name: 'safecheck_preflight_token', arguments: { token: BASE_USDC } }
    });
    assert.equal(resTok.result.isError, false);
    assert.equal(resTok.result.structuredContent.preflight.recommendedAction, 'ALLOW');
    assert.equal(client.getSpendStats().spentUsdc, '0.020000');
    results.push('2_auto_pay_json_serializable_eip712_and_verdict:PASS');
  }

  // 3. Concurrency race test: 5 parallel Promise.all() calls against $0.02 cap MUST only sign 2!
  {
    let signCalls = 0;
    const slowFetch = createMockSafeCheckFetch({ latencyMs: 15 });
    const client = new SafeCheckClient({
      apiUrl: 'https://safecheck.checksmith.dev',
      signer: {
        getAddress: async () => CALLER,
        signTypedData: async () => {
          signCalls += 1;
          await new Promise((r) => setTimeout(r, 10));
          return '0x' + 'aa'.repeat(65);
        }
      },
      maxSpendUsdc: 0.02,
      fetch: slowFetch
    });

    const settled = await Promise.allSettled([
      client.preflightTransaction({ to: BASE_USDC, data: '0x' }),
      client.preflightTransaction({ to: BASE_USDC, data: '0x' }),
      client.preflightTransaction({ to: BASE_USDC, data: '0x' }),
      client.preflightTransaction({ to: BASE_USDC, data: '0x' }),
      client.preflightTransaction({ to: BASE_USDC, data: '0x' })
    ]);
    const okCount = settled.filter((s) => s.status === 'fulfilled').length;
    const capErrCount = settled.filter((s) => s.status === 'rejected' && s.reason instanceof SafeCheckSpendCapError).length;
    assert.equal(okCount, 2, `Expected exactly 2 fulfilled calls under $0.02 cap, got ${okCount}`);
    assert.equal(capErrCount, 3, `Expected 3 spend-cap rejections, got ${capErrCount}`);
    assert.equal(signCalls, 2, `Signer MUST only be invoked twice under $0.02 cap, got ${signCalls}`);
    assert.equal(client.getSpendStats().spentUsdc, '0.020000');
    assert.equal(client.getSpendStats().reservedAtomic, '0');
    results.push('3_concurrent_spend_cap_race_protection:PASS');
  }

  // 4. Failed upstream 502 rolls back reservedAtomic so budget is never leaked
  {
    const failFetch = createMockSafeCheckFetch({ failPaidWith502: true });
    const client = new SafeCheckClient({
      apiUrl: 'https://safecheck.checksmith.dev',
      signer: { getAddress: async () => CALLER, signTypedData: async () => '0x' + 'bb'.repeat(65) },
      maxSpendUsdc: 0.01,
      fetch: failFetch
    });
    await assert.rejects(() => client.preflightTransaction({ to: BASE_USDC, data: '0x' }), /failed \(502\)/);
    assert.equal(client.getSpendStats().spentUsdc, '0.000000');
    assert.equal(client.getSpendStats().reservedAtomic, '0');
    assert.equal(client.getSpendStats().remainingUsdc, '0.010000');
    results.push('4_failed_settlement_budget_rollback:PASS');
  }

  // 5. Per-call price ceiling + invalid API URL + symlink-safe entrypoint check
  {
    assert.throws(() => new SafeCheckClient({ apiUrl: 'ftp://bad.example' }), /https:\/\/ or http:\/\//);
    let signed = false;
    const inflatedFetch = async () =>
      new Response(
        JSON.stringify({
          x402Version: 2,
          accepts: [{ scheme: 'exact', network: 'eip155:8453', amount: '50000000', asset: BASE_USDC, payTo: PAY_TO }]
        }),
        { status: 402, headers: { 'Content-Type': 'application/json' } }
      );
    const client = new SafeCheckClient({
      apiUrl: 'https://safecheck.checksmith.dev',
      signer: {
        getAddress: async () => CALLER,
        signTypedData: async () => {
          signed = true;
          return '0x' + 'aa'.repeat(65);
        }
      },
      maxSpendUsdc: 100,
      maxPerCallUsdc: 0.05,
      fetch: inflatedFetch
    });
    await assert.rejects(() => client.preflightTransaction({ to: BASE_USDC }), SafeCheckSpendCapError);
    assert.equal(signed, false);

    const cliPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../src/cli.js');
    assert.equal(isCliEntrypoint(cliPath, new URL('../src/cli.js', import.meta.url).href), true);
    assert.equal(isCliEntrypoint(fileURLToPath(import.meta.url), new URL('../src/cli.js', import.meta.url).href), false);
    results.push('5_price_ceiling_url_guard_and_entrypoint:PASS');
  }

  console.log(JSON.stringify({ status: 'PASS', tests: results.length, results }));
}

runTests().catch((err) => {
  console.error('safecheck-mcp tests FAILED:', err);
  process.exit(1);
});
