#!/usr/bin/env node
/**
 * Checksmith SafeCheck Local Stdio MCP Server (@checksmith/safecheck-mcp)
 *
 * Bridges standard MCP clients (Claude Desktop, Cursor, Windsurf, Cline, ADK)
 * to Checksmith SafeCheck on Base Mainnet with automatic x402 v2 ($0.01 USDC)
 * EIP-3009 payment signing and configurable session spend caps.
 */

import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import readline from 'node:readline';
import {
  SafeCheckClient,
  SafeCheckPaymentRequiredError,
  SafeCheckSpendCapError
} from './client.js';

export const MCP_PROTOCOL_VERSION = '2025-03-26';
const SUPPORTED_VERSIONS = new Set(['2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25']);

export const SERVER_INFO = {
  name: 'dev.checksmith/safecheck',
  title: 'Checksmith SafeCheck Pre-Flight Verifier',
  version: '1.1.0'
};

export const SERVER_INSTRUCTIONS =
  'Call safecheck_preflight_tx before signing or broadcasting Base Mainnet transactions. Respect recommendedAction: BLOCK on HIGH or CRITICAL verdicts. Paid tools cost $0.01 USDC on Base via x402 v2 and enforce SAFECHECK_MAX_SPEND_USDC.';

export const TOOL_DEFINITIONS = [
  {
    name: 'safecheck_health',
    title: 'SafeCheck Service Health, Pricing & Session Spend Budget',
    description:
      'Free ($0) probe returning live SafeCheck API status, Base USDC pricing, settlement address, and current local session spend cap status.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: 'safecheck_preflight_tx',
    title: 'Pre-Flight Transaction Hazard Audit & Dry-Run ($0.01 USDC)',
    description:
      'Audits a Base Mainnet transaction ($0.01 USDC via x402 v2) before signing: detects unlimited ERC-20 approvals, setApprovalForAll, Permit2, nested Safe MultiSend DELEGATECALLs, EIP-7702 delegations, and runs a pinned-block eth_call dry-run. Returns riskScore (0-100), riskLevel, and recommendedAction (ALLOW/REVIEW_SIGNERS/BLOCK).',
    inputSchema: {
      type: 'object',
      required: ['to'],
      properties: {
        to: { type: 'string', description: 'Target 20-byte 0x EVM address on Base Mainnet.' },
        from: { type: 'string', description: 'Optional sender 20-byte 0x EVM address.' },
        data: { type: 'string', description: 'Optional 0x-prefixed hex calldata.', default: '0x' },
        value: { type: ['string', 'integer'], description: 'Optional wei value.' },
        simulate: { type: 'boolean', description: 'Run live Base eth_call dry-run (default true).', default: true },
        expectedPlainEoaFrom: { type: 'boolean', description: 'Escalate if sender EOA has EIP-7702 delegation.', default: false },
        stateOverrides: { type: 'object', description: 'Optional eth_call state overrides.' }
      },
      additionalProperties: false
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true }
  },
  {
    name: 'safecheck_verify_safe_parity',
    title: 'Safe Multisig & Counterfactual CREATE2 Parity Verifier ($0.01 USDC)',
    description:
      'Audits a Safe multisig on Base Mainnet ($0.01 USDC via x402 v2): owners, threshold, nonce, singleton slot0, ETH/USDC balances, and optional CREATE2 factory simulation parity verification.',
    inputSchema: {
      type: 'object',
      required: ['safeAddress'],
      properties: {
        safeAddress: { type: 'string', description: 'Safe 20-byte 0x address on Base Mainnet.' },
        factoryAddress: { type: 'string', description: 'Optional SafeProxyFactory address.' },
        creationCalldata: { type: 'string', description: 'Optional 0x CREATE2 creation calldata.' },
        safeSetup: { type: 'object', description: 'Optional Safe setup object ({ owners, threshold, singleton, saltNonce }).' }
      },
      additionalProperties: false
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true }
  },
  {
    name: 'safecheck_inspect_eip7702',
    title: 'Batch EIP-7702 (0xef0100) EOA Delegation Inspector ($0.01 USDC)',
    description:
      'Inspects 1..25 Base Mainnet EOAs in a single batched RPC call ($0.01 USDC via x402 v2) for active EIP-7702 0xef0100 delegation pointers and delegate contract bytecode.',
    inputSchema: {
      type: 'object',
      properties: {
        account: { type: 'string', description: 'Single 20-byte 0x EOA address.' },
        accounts: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 25, description: 'Batch of 1..25 EOA addresses.' },
        expectedPlainEoa: { type: 'boolean', description: 'Flag any active delegation as elevated risk.', default: false },
        allowlistedDelegates: { type: 'array', items: { type: 'string' }, description: 'Trusted delegate contract addresses.' },
        simulateCall: { type: 'object', description: 'Optional dry-run call (single account only).' },
        useSimulateV1: { type: 'boolean', description: 'Use eth_simulateV1 when supported.', default: false }
      },
      additionalProperties: false
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true }
  }
];

function ok(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function err(id, code, message) {
  return { jsonrpc: '2.0', id, error: { code, message } };
}

function toolResult(payload, isError = false, meta = null) {
  const out = {
    isError,
    structuredContent: payload,
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }]
  };
  if (meta) out._meta = meta;
  return out;
}

export function createStdioDispatcher(client) {
  async function dispatchSingle(msg) {
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
      return err(null, -32600, 'Invalid JSON-RPC Request');
    }
    const hasId = Object.prototype.hasOwnProperty.call(msg, 'id');
    const id = hasId ? msg.id : null;
    if (msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      return hasId ? err(id, -32600, 'Invalid JSON-RPC 2.0 request') : null;
    }
    if (!hasId) return null; // Notification

    const params = msg.params && typeof msg.params === 'object' ? msg.params : {};

    if (msg.method === 'initialize') {
      const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : MCP_PROTOCOL_VERSION;
      return ok(id, {
        protocolVersion: SUPPORTED_VERSIONS.has(requested) ? requested : MCP_PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: SERVER_INFO,
        instructions: SERVER_INSTRUCTIONS
      });
    }
    if (msg.method === 'ping') return ok(id, {});
    if (msg.method === 'tools/list') return ok(id, { tools: TOOL_DEFINITIONS });
    if (msg.method === 'resources/list') return ok(id, { resources: [] });
    if (msg.method === 'prompts/list') return ok(id, { prompts: [] });

    if (msg.method === 'tools/call') {
      const toolName = params.name;
      const args = params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments)
        ? params.arguments
        : {};

      try {
        if (toolName === 'safecheck_health') {
          const health = await client.health();
          return ok(id, toolResult({ ...health, localSession: client.getSpendStats() }, false));
        }
        if (toolName === 'safecheck_preflight_tx') {
          const res = await client.preflightTransaction(args);
          return ok(
            id,
            toolResult({ ...res, localSession: client.getSpendStats() }, false, res.settlement ? { 'x402/payment-response': res.settlement } : null)
          );
        }
        if (toolName === 'safecheck_verify_safe_parity') {
          const res = await client.verifySafeParity(args);
          return ok(
            id,
            toolResult({ ...res, localSession: client.getSpendStats() }, false, res.settlement ? { 'x402/payment-response': res.settlement } : null)
          );
        }
        if (toolName === 'safecheck_inspect_eip7702') {
          const res = await client.inspectEip7702(args);
          return ok(
            id,
            toolResult({ ...res, localSession: client.getSpendStats() }, false, res.settlement ? { 'x402/payment-response': res.settlement } : null)
          );
        }
        return err(id, -32602, `Unknown tool: ${String(toolName)}`);
      } catch (e) {
        if (e instanceof SafeCheckPaymentRequiredError) {
          return ok(
            id,
            toolResult(
              {
                ok: false,
                code: 'PAYMENT_REQUIRED_NO_SIGNER',
                message: e.message,
                hint: 'Set SAFECHECK_PRIVATE_KEY (Base USDC wallet) to enable automatic $0.01 x402 payments, or connect an @x402/mcp wallet directly to https://safecheck.checksmith.dev/mcp.',
                challenge: e.challenge
              },
              true
            )
          );
        }
        if (e instanceof SafeCheckSpendCapError) {
          return ok(
            id,
            toolResult(
              {
                ok: false,
                code: 'SPEND_CAP_EXCEEDED',
                message: e.message,
                details: e.details
              },
              true
            )
          );
        }
        return ok(id, toolResult({ ok: false, error: e?.message || String(e) }, true));
      }
    }

    return err(id, -32601, `Method not found: ${msg.method}`);
  }

  return async function dispatch(payload) {
    if (Array.isArray(payload)) {
      if (payload.length === 0) return err(null, -32600, 'Empty JSON-RPC batch');
      const results = (await Promise.all(payload.map(dispatchSingle))).filter((r) => r !== null);
      return results.length > 0 ? results : null;
    }
    return dispatchSingle(payload);
  };
}

export function runStdioServer(client = new SafeCheckClient()) {
  const dispatch = createStdioDispatcher(client);
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  const inFlight = new Set();

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      process.stdout.write(JSON.stringify(err(null, -32700, 'Parse error')) + '\n');
      return;
    }

    const task = (async () => {
      try {
        const response = await dispatch(parsed);
        if (response !== null) {
          process.stdout.write(JSON.stringify(response) + '\n');
        }
      } catch (e) {
        const fallbackId = parsed && typeof parsed === 'object' && !Array.isArray(parsed) && Object.prototype.hasOwnProperty.call(parsed, 'id')
          ? parsed.id
          : null;
        process.stdout.write(JSON.stringify(err(fallbackId, -32603, e?.message || 'Internal error')) + '\n');
      }
    })();

    inFlight.add(task);
    task.finally(() => inFlight.delete(task));
  });

  rl.on('close', async () => {
    await Promise.allSettled([...inFlight]);
  });
}

/**
 * Symlink-safe CLI entrypoint detector: works identically under `npx -y @checksmith/safecheck-mcp`,
 * `npm link`, Windows `.cmd` shims, and direct `node src/cli.js`.
 */
export function isCliEntrypoint(argv1 = process.argv[1], moduleUrl = import.meta.url) {
  if (!argv1) return false;
  try {
    const a = realpathSync(fileURLToPath(moduleUrl));
    const b = realpathSync(argv1);
    return process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
  } catch {
    return false;
  }
}

if (isCliEntrypoint()) {
  runStdioServer();
}
