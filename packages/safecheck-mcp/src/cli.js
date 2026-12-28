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

/**
 * @typedef {string | number | null} JsonRpcId
 */

/**
 * @typedef {object} JsonRpcRequest
 * @property {'2.0'} jsonrpc
 * @property {JsonRpcId} [id]
 * @property {string} method
 * @property {Record<string, unknown>} [params]
 */

/**
 * @typedef {object} JsonRpcSuccessResponse
 * @property {'2.0'} jsonrpc
 * @property {JsonRpcId} id
 * @property {Record<string, unknown>} result
 */

/**
 * @typedef {object} JsonRpcErrorResponse
 * @property {'2.0'} jsonrpc
 * @property {JsonRpcId} id
 * @property {{ code: number, message: string }} error
 */

/**
 * @typedef {JsonRpcSuccessResponse | JsonRpcErrorResponse} JsonRpcResponse
 */

/**
 * @typedef {object} McpToolCallResult
 * @property {boolean} isError
 * @property {Record<string, unknown>} structuredContent
 * @property {{ type: 'text', text: string }[]} content
 * @property {Record<string, unknown>} [_meta]
 */

/**
 * @typedef {object} McpToolDefinition
 * @property {string} name
 * @property {string} title
 * @property {string} description
 * @property {Record<string, unknown>} inputSchema
 * @property {{ readOnlyHint: boolean, destructiveHint: boolean, idempotentHint: boolean, openWorldHint: boolean }} annotations
 */

export const MCP_PROTOCOL_VERSION = '2025-03-26';
const SUPPORTED_VERSIONS = new Set(['2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25']);

export const SERVER_INFO = {
  name: 'dev.checksmith/safecheck',
  title: 'Checksmith SafeCheck Pre-Flight Verifier',
  version: '1.2.1'
};

export const SERVER_INSTRUCTIONS =
  'Call safecheck_preflight_token before buying Base ERC-20 tokens (atomic DEX buy/sell honeypot & tax simulator) and safecheck_preflight_tx before signing or broadcasting Base Mainnet transactions. Respect recommendedAction: BLOCK on HIGH or CRITICAL verdicts. Paid tools cost $0.01 USDC on Base via x402 v2 and enforce SAFECHECK_MAX_SPEND_USDC.';

/** @type {McpToolDefinition[]} */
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
    name: 'safecheck_preflight_token',
    title: 'Deterministic Token Honeypot, Buy/Sell Tax & Rug Simulator ($0.01 USDC)',
    description:
      'Audits a Base Mainnet ERC-20 token before swapping ($0.01 USDC via x402 v2): discovers the deepest Uniswap v2/v3 or Aerodrome liquidity pool, executes an atomic eth_call state-override Buy -> Approve -> Sell probe to detect honeypots and exact buy/sell transfer taxes, checks proxy/owner/pause authority, and scans bytecode for mint, blacklist, fee-setter, and selfdestruct risks.',
    inputSchema: {
      type: 'object',
      required: ['token'],
      properties: {
        token: { type: 'string', description: 'Target 20-byte 0x ERC-20 token contract address on Base Mainnet.' },
        simulate: { type: 'boolean', description: 'Run atomic Base DEX Buy -> Approve -> Sell honeypot and tax simulation (default true).', default: true },
        probeEthWei: { type: ['string', 'integer'], description: 'Optional test swap size in wei (default 5000000000000000 = 0.005 ETH; 0.0001..1.0 ETH).' }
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

/**
 * @param {JsonRpcId} id
 * @param {Record<string, unknown>} result
 * @returns {JsonRpcSuccessResponse}
 */
function ok(id, result) {
  return { jsonrpc: '2.0', id, result };
}

/**
 * @param {JsonRpcId} id
 * @param {number} code
 * @param {string} message
 * @returns {JsonRpcErrorResponse}
 */
function err(id, code, message) {
  return { jsonrpc: '2.0', id, error: { code, message } };
}

/**
 * @param {Record<string, unknown>} payload
 * @param {boolean} [isError]
 * @param {Record<string, unknown> | null} [meta]
 * @returns {McpToolCallResult}
 */
function toolResult(payload, isError = false, meta = null) {
  /** @type {McpToolCallResult} */
  const out = {
    isError,
    structuredContent: payload,
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }]
  };
  if (meta) out._meta = meta;
  return out;
}

/**
 * @param {SafeCheckClient} client
 * @returns {(payload: unknown) => Promise<JsonRpcResponse | JsonRpcResponse[] | null>}
 */
export function createStdioDispatcher(client) {
  /**
   * @param {unknown} msg
   * @returns {Promise<JsonRpcResponse | null>}
   */
  async function dispatchSingle(msg) {
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
      return err(null, -32600, 'Invalid JSON-RPC Request');
    }
    const reqObj = /** @type {Record<string, unknown>} */ (msg);
    const hasId = Object.prototype.hasOwnProperty.call(reqObj, 'id');
    const id = hasId ? /** @type {JsonRpcId} */ (reqObj.id) : null;
    if (reqObj.jsonrpc !== '2.0' || typeof reqObj.method !== 'string') {
      return hasId ? err(id, -32600, 'Invalid JSON-RPC 2.0 request') : null;
    }
    if (!hasId) return null; // Notification

    const params =
      reqObj.params && typeof reqObj.params === 'object' && !Array.isArray(reqObj.params)
        ? /** @type {Record<string, unknown>} */ (reqObj.params)
        : {};

    if (reqObj.method === 'initialize') {
      const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : MCP_PROTOCOL_VERSION;
      return ok(id, {
        protocolVersion: SUPPORTED_VERSIONS.has(requested) ? requested : MCP_PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: SERVER_INFO,
        instructions: SERVER_INSTRUCTIONS
      });
    }
    if (reqObj.method === 'ping') return ok(id, {});
    if (reqObj.method === 'tools/list') return ok(id, { tools: TOOL_DEFINITIONS });
    if (reqObj.method === 'resources/list') return ok(id, { resources: [] });
    if (reqObj.method === 'prompts/list') return ok(id, { prompts: [] });

    if (reqObj.method === 'tools/call') {
      const toolName = params.name;
      const args =
        params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments)
          ? /** @type {Record<string, unknown>} */ (params.arguments)
          : {};

      try {
        if (toolName === 'safecheck_health') {
          const health = await client.health();
          return ok(id, toolResult({ ...health, localSession: client.getSpendStats() }, false));
        }
        if (toolName === 'safecheck_preflight_tx') {
          const res = await client.preflightTransaction(/** @type {import('./client.js').PreflightTxParams} */ (args));
          return ok(
            id,
            toolResult(
              { ...res, localSession: client.getSpendStats() },
              false,
              res.settlement ? { 'x402/payment-response': res.settlement } : null
            )
          );
        }
        if (toolName === 'safecheck_preflight_token') {
          const res = await client.preflightToken(/** @type {import('./client.js').PreflightTokenParams} */ (args));
          return ok(
            id,
            toolResult(
              { ...res, localSession: client.getSpendStats() },
              false,
              res.settlement ? { 'x402/payment-response': res.settlement } : null
            )
          );
        }
        if (toolName === 'safecheck_verify_safe_parity') {
          const res = await client.verifySafeParity(/** @type {import('./client.js').SafeParityParams} */ (args));
          return ok(
            id,
            toolResult(
              { ...res, localSession: client.getSpendStats() },
              false,
              res.settlement ? { 'x402/payment-response': res.settlement } : null
            )
          );
        }
        if (toolName === 'safecheck_inspect_eip7702') {
          const res = await client.inspectEip7702(/** @type {import('./client.js').Eip7702InspectParams} */ (args));
          return ok(
            id,
            toolResult(
              { ...res, localSession: client.getSpendStats() },
              false,
              res.settlement ? { 'x402/payment-response': res.settlement } : null
            )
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
        return ok(id, toolResult({ ok: false, error: e instanceof Error ? e.message : String(e) }, true));
      }
    }

    return err(id, -32601, `Method not found: ${reqObj.method}`);
  }

  return async function dispatch(payload) {
    if (Array.isArray(payload)) {
      if (payload.length === 0) return err(null, -32600, 'Empty JSON-RPC batch');
      const results = (await Promise.all(payload.map(dispatchSingle))).filter(
        /** @returns {r is JsonRpcResponse} */ (r) => r !== null
      );
      return results.length > 0 ? results : null;
    }
    return dispatchSingle(payload);
  };
}

/**
 * @param {SafeCheckClient} [client]
 * @returns {void}
 */
export function runStdioServer(client = new SafeCheckClient()) {
  const dispatch = createStdioDispatcher(client);
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  /** @type {Set<Promise<void>>} */
  const inFlight = new Set();

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    /** @type {unknown} */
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
        const fallbackId =
          parsed && typeof parsed === 'object' && !Array.isArray(parsed) && Object.prototype.hasOwnProperty.call(parsed, 'id')
            ? /** @type {JsonRpcId} */ (/** @type {Record<string, unknown>} */ (parsed).id)
            : null;
        process.stdout.write(
          JSON.stringify(err(fallbackId, -32603, e instanceof Error ? e.message : 'Internal error')) + '\n'
        );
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
 *
 * @param {string | undefined} [argv1]
 * @param {string} [moduleUrl]
 * @returns {boolean}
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
