/**
 * @checksmith/safecheck-agentkit
 *
 * Drop-in Coinbase AgentKit ActionProvider and pre-sign guardrail for
 * Checksmith SafeCheck (https://safecheck.checksmith.dev).
 *
 * - Reuses the agent's existing AgentKit EvmWalletProvider.signTypedData() to settle
 *   $0.01 USDC EIP-3009 x402 v2 micropayments on Base — zero API keys, zero extra private keys.
 * - Uses atomic reserve-commit-rollback spend caps (concurrent Promise.all() safe).
 * - Produces 100% JSON-serializable EIP-712 typedData (compatible with CDP Server Wallet, viem, ethers).
 * - Exposes native Zod Action schemas for @coinbase/agentkit LangChain & Vercel AI SDK adapters.
 */

import { randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';

export const DEFAULT_SAFECHECK_API_URL = 'https://safecheck.checksmith.dev';
export const DEFAULT_STAGING_API_URL = 'https://safecheck-staging.checksmith.dev';
const USDC_DECIMALS = 1_000_000n;

const SUPPORTED_NETWORK_TOKENS = new Set([
  'base',
  'base-mainnet',
  'base-sepolia',
  'eip155:8453',
  'eip155:84532',
  '8453',
  '84532'
]);

export const EIP3009_TYPES = {
  TransferWithAuthorization: [
    { name: 'from', type: 'address' },
    { name: 'to', type: 'address' },
    { name: 'value', type: 'uint256' },
    { name: 'validAfter', type: 'uint256' },
    { name: 'validBefore', type: 'uint256' },
    { name: 'nonce', type: 'bytes32' }
  ]
};

export const SAFECHECK_JSON_SCHEMAS = {
  preflightTransaction: {
    type: 'object',
    required: ['to'],
    properties: {
      to: { type: 'string', description: 'Target 0x EVM address on Base.' },
      from: { type: 'string', description: 'Optional sender 0x EVM address (defaults to agent wallet).' },
      data: { type: 'string', description: '0x-prefixed hex calldata.' },
      value: { type: 'string', description: 'Optional wei value.' },
      simulate: { type: 'boolean', description: 'Run live eth_call dry-run (default true).' },
      expectedPlainEoaFrom: { type: 'boolean', description: 'Escalate risk if sender has EIP-7702 delegation.' }
    }
  },
  verifySafeParity: {
    type: 'object',
    required: ['safeAddress'],
    properties: {
      safeAddress: { type: 'string', description: 'Safe 0x address on Base.' },
      factoryAddress: { type: 'string', description: 'Optional SafeProxyFactory address.' },
      creationCalldata: { type: 'string', description: 'Optional 0x CREATE2 creation calldata.' },
      safeSetup: { type: 'object', description: 'Optional Safe setup config.' }
    }
  },
  inspectEip7702: {
    type: 'object',
    properties: {
      account: { type: 'string', description: 'Single 0x EOA address.' },
      accounts: { type: 'array', items: { type: 'string' }, description: '1..25 0x EOA addresses.' },
      expectedPlainEoa: { type: 'boolean', description: 'Flag any active delegation.' },
      allowlistedDelegates: { type: 'array', items: { type: 'string' }, description: 'Trusted delegate contracts.' }
    }
  },
  serviceHealth: {
    type: 'object',
    properties: {}
  }
};

function tryLoadZod(explicitZod = null) {
  if (explicitZod && typeof explicitZod.object === 'function') return explicitZod;
  try {
    const req = createRequire(import.meta.url);
    const mod = req('zod');
    return mod?.z || mod || null;
  } catch {
    return null;
  }
}

export function buildZodSchemas(z) {
  const evmAddress = z.string().regex(/^0x[0-9a-fA-F]{40}$/, 'Must be a 20-byte 0x EVM address');
  return {
    preflightTransaction: z.object({
      to: evmAddress.describe('Target 0x EVM address on Base.'),
      from: evmAddress.optional().describe('Optional sender 0x EVM address (defaults to agent wallet).'),
      data: z.string().optional().describe('0x-prefixed hex calldata.'),
      value: z.union([z.string(), z.number()]).optional().describe('Optional wei value.'),
      simulate: z.boolean().optional().describe('Run live eth_call dry-run (default true).'),
      expectedPlainEoaFrom: z.boolean().optional().describe('Escalate risk if sender has EIP-7702 delegation.')
    }),
    verifySafeParity: z.object({
      safeAddress: evmAddress.describe('Safe 0x address on Base.'),
      factoryAddress: evmAddress.optional().describe('Optional SafeProxyFactory address.'),
      creationCalldata: z.string().optional().describe('Optional 0x CREATE2 creation calldata.'),
      safeSetup: z.record(z.string(), z.unknown()).optional().describe('Optional Safe setup config.')
    }),
    inspectEip7702: z.object({
      account: evmAddress.optional().describe('Single 0x EOA address.'),
      accounts: z.array(evmAddress).min(1).max(25).optional().describe('1..25 0x EOA addresses.'),
      expectedPlainEoa: z.boolean().optional().describe('Flag any active delegation.'),
      allowlistedDelegates: z.array(evmAddress).optional().describe('Trusted delegate contracts.')
    }),
    serviceHealth: z.object({})
  };
}

export class SafeCheckBlockedTransactionError extends Error {
  constructor(message, audit) {
    super(message);
    this.name = 'SafeCheckBlockedTransactionError';
    this.audit = audit;
  }
}

export class SafeCheckSpendCapError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'SafeCheckSpendCapError';
    this.details = details;
  }
}

function usdcToAtomic(amountUsdc) {
  const num = Number(amountUsdc);
  if (!Number.isFinite(num) || num < 0) throw new Error(`Invalid USDC amount: ${amountUsdc}`);
  return BigInt(Math.round(num * 1_000_000));
}

function atomicToUsdc(atomic) {
  const v = BigInt(atomic);
  return `${v / USDC_DECIMALS}.${(v % USDC_DECIMALS).toString().padStart(6, '0')}`;
}

function parseChainId(network) {
  if (typeof network !== 'string' || !network.startsWith('eip155:')) {
    throw new Error(`Unsupported x402 network: ${network}`);
  }
  const id = Number(network.slice('eip155:'.length));
  if (!Number.isInteger(id) || id <= 0) throw new Error(`Invalid EVM chainId: ${network}`);
  return id;
}

function decodeB64Json(b64) {
  return JSON.parse(Buffer.from(String(b64).trim(), 'base64').toString('utf8'));
}

function encodeB64Json(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

function extractNetworkTokens(network) {
  if (!network) return [];
  if (typeof network === 'string') return [network.trim().toLowerCase()];
  return [network.networkId, network.chainId, network.caip2, network.id]
    .filter((v) => v !== undefined && v !== null)
    .map((v) => String(v).trim().toLowerCase());
}

/**
 * Lightweight x402 v2 client bound to any AgentKit EvmWalletProvider or custom EIP-712 signer.
 */
export class AgentKitSafeCheckClient {
  constructor({
    apiUrl = DEFAULT_SAFECHECK_API_URL,
    walletProvider,
    maxSpendUsdc = 1.0,
    maxPerCallUsdc = 0.05,
    fetchImpl = globalThis.fetch,
    timeoutMs = 20000
  } = {}) {
    if (!walletProvider || typeof walletProvider.getAddress !== 'function' || typeof walletProvider.signTypedData !== 'function') {
      throw new Error('walletProvider must expose getAddress() and signTypedData(typedData)');
    }
    const cleanUrl = String(apiUrl).replace(/\/+$/, '');
    let parsedUrl;
    try {
      parsedUrl = new URL(cleanUrl);
    } catch {
      throw new Error(`Invalid SafeCheck API URL: ${cleanUrl}`);
    }
    if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
      throw new Error(`SafeCheck API URL must use https:// or http:// (got ${parsedUrl.protocol})`);
    }
    this.apiUrl = cleanUrl;
    this.walletProvider = walletProvider;
    this.maxSpendAtomic = usdcToAtomic(maxSpendUsdc);
    this.maxPerCallAtomic = usdcToAtomic(maxPerCallUsdc);
    this.spentAtomic = 0n;
    this.reservedAtomic = 0n;
    this.fetchImpl = fetchImpl;
    this.timeoutMs = timeoutMs;
  }

  getSpendStats() {
    const committed = this.spentAtomic + this.reservedAtomic;
    return {
      spentUsdc: atomicToUsdc(this.spentAtomic),
      reservedUsdc: atomicToUsdc(this.reservedAtomic),
      maxSpendUsdc: atomicToUsdc(this.maxSpendAtomic),
      remainingUsdc: atomicToUsdc(this.maxSpendAtomic > committed ? this.maxSpendAtomic - committed : 0n)
    };
  }

  _reserveBudget(amountAtomic) {
    if (amountAtomic <= 0n) throw new Error('Invalid payment amount in x402 challenge');
    if (amountAtomic > this.maxPerCallAtomic) {
      throw new SafeCheckSpendCapError(
        `Price $${atomicToUsdc(amountAtomic)} USDC exceeds per-call limit $${atomicToUsdc(this.maxPerCallAtomic)} USDC`
      );
    }
    if (this.spentAtomic + this.reservedAtomic + amountAtomic > this.maxSpendAtomic) {
      throw new SafeCheckSpendCapError(
        `Session spend cap $${atomicToUsdc(this.maxSpendAtomic)} USDC reached (spent $${atomicToUsdc(this.spentAtomic)}, in-flight $${atomicToUsdc(this.reservedAtomic)} USDC)`
      );
    }
    this.reservedAtomic += amountAtomic;
  }

  async _fetchJson(path, init = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await this.fetchImpl(`${this.apiUrl}${path}`, { ...init, signal: controller.signal });
      const text = await res.text();
      let data = null;
      try {
        data = text ? JSON.parse(text) : null;
      } catch {
        data = { raw: text };
      }
      return { res, data };
    } finally {
      clearTimeout(timer);
    }
  }

  async health() {
    const { res, data } = await this._fetchJson('/health', { method: 'GET' });
    if (!res.ok) throw new Error(`SafeCheck /health failed: HTTP ${res.status}`);
    return data;
  }

  async _callPaid(path, body) {
    const payloadStr = JSON.stringify(body);
    const first = await this._fetchJson(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: payloadStr
    });

    if (first.res.status !== 402) {
      if (!first.res.ok) {
        throw new Error(`SafeCheck ${path} failed (${first.res.status}): ${first.data?.error || JSON.stringify(first.data)}`);
      }
      return first.data;
    }

    const challengeHdr = first.res.headers.get('PAYMENT-REQUIRED');
    const challenge = challengeHdr ? decodeB64Json(challengeHdr) : first.data;
    const req = (challenge?.accepts || []).find((a) => a.scheme === 'exact' && String(a.network || '').startsWith('eip155:'));
    if (!req) throw new Error('No supported exact EVM x402 payment requirement returned');

    const amountAtomic = BigInt(req.amount || req.maxAmountRequired || '0');
    this._reserveBudget(amountAtomic);

    let settled = false;
    try {
      const chainId = parseChainId(req.network);
      const from = await this.walletProvider.getAddress();
      const nowSec = Math.floor(Date.now() / 1000);
      const timeoutSec = Math.min(Math.max(Number(req.maxTimeoutSeconds || 300), 60), 300);
      const validAfter = nowSec - 60;
      const validBefore = nowSec + timeoutSec;
      const nonce = '0x' + randomBytes(32).toString('hex');

      // Decimal string uint256 values keep typedData 100% JSON-serializable for CDP Server Wallets & viem
      const authorization = {
        from,
        to: req.payTo,
        value: amountAtomic.toString(),
        validAfter: String(validAfter),
        validBefore: String(validBefore),
        nonce
      };

      const signature = await this.walletProvider.signTypedData({
        domain: {
          name: req.extra?.name || (chainId === 84532 ? 'USDC' : 'USD Coin'),
          version: String(req.extra?.version || '2'),
          chainId,
          verifyingContract: req.asset
        },
        types: EIP3009_TYPES,
        primaryType: 'TransferWithAuthorization',
        message: authorization
      });

      const paymentPayload = {
        x402Version: 2,
        resource: challenge.resource,
        accepted: req,
        ...(challenge.extensions ? { extensions: challenge.extensions } : {}),
        scheme: req.scheme,
        network: req.network,
        payload: {
          signature,
          authorization
        }
      };

      const paid = await this._fetchJson(path, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'PAYMENT-SIGNATURE': encodeB64Json(paymentPayload)
        },
        body: payloadStr
      });

      if (!paid.res.ok) {
        throw new Error(`SafeCheck ${path} failed (${paid.res.status}): ${paid.data?.error || JSON.stringify(paid.data)}`);
      }

      this.reservedAtomic -= amountAtomic;
      this.spentAtomic += amountAtomic;
      settled = true;
      return paid.data;
    } finally {
      if (!settled) {
        this.reservedAtomic -= amountAtomic;
      }
    }
  }

  preflightTransaction(params) {
    return this._callPaid('/v1/preflight', params);
  }

  verifySafeParity(params) {
    return this._callPaid('/v1/preflight/safe-parity', params);
  }

  inspectEip7702(params) {
    return this._callPaid('/v1/preflight/eip7702', params);
  }
}

/**
 * Deterministic pre-sign guardrail middleware.
 * Call right before walletProvider.sendTransaction(tx) to block HIGH/CRITICAL hazards automatically.
 */
export async function assertSafeToSign(client, txParams, { blockOnReview = false } = {}) {
  const audit = await client.preflightTransaction(txParams);
  const preflight = audit?.preflight || {};
  const action = preflight.recommendedAction;
  const shouldBlock = action === 'BLOCK' || (blockOnReview && action === 'REVIEW_SIGNERS');
  if (shouldBlock) {
    throw new SafeCheckBlockedTransactionError(
      `SafeCheck blocked transaction to ${txParams.to}: riskLevel=${preflight.riskLevel} (score=${preflight.riskScore}, action=${action})`,
      audit
    );
  }
  return audit;
}

/**
 * Coinbase AgentKit-compatible ActionProvider exposing SafeCheck pre-flight tools.
 * Uses native Zod schemas when `zod` is installed (standard npm install / AgentKit),
 * falling back to JSON Schema only in bare dependency-free environments.
 */
export class SafeCheckActionProvider {
  constructor(options = {}) {
    this.name = 'safecheck';
    this.actionProviders = [];
    this.options = {
      apiUrl: options.apiUrl || DEFAULT_SAFECHECK_API_URL,
      maxSpendUsdc: options.maxSpendUsdc ?? 1.0,
      maxPerCallUsdc: options.maxPerCallUsdc ?? 0.05,
      fetchImpl: options.fetchImpl || globalThis.fetch,
      timeoutMs: options.timeoutMs || 20000
    };
    const zMod = tryLoadZod(options.zod || null);
    this._schemas = zMod ? buildZodSchemas(zMod) : SAFECHECK_JSON_SCHEMAS;
    this._clients = new WeakMap();
  }

  supportsNetwork(network) {
    const tokens = extractNetworkTokens(network);
    return tokens.some((t) => SUPPORTED_NETWORK_TOKENS.has(t));
  }

  _clientFor(walletProvider) {
    let client = this._clients.get(walletProvider);
    if (!client) {
      client = new AgentKitSafeCheckClient({
        ...this.options,
        walletProvider
      });
      this._clients.set(walletProvider, client);
    }
    return client;
  }

  getActions(walletProvider) {
    const client = this._clientFor(walletProvider);

    return [
      {
        name: 'safecheck_preflight_transaction',
        description:
          'Pre-flight audit a Base transaction BEFORE signing ($0.01 USDC via x402). Detects unlimited ERC-20/Permit2 approvals, nested Safe MultiSend DELEGATECALL hazards, EIP-7702 delegations, and runs a Base eth_call dry-run. Never sign a transaction whose recommendedAction is BLOCK.',
        schema: this._schemas.preflightTransaction,
        invoke: async (args) => {
          const sender = args.from || (await walletProvider.getAddress());
          const audit = await client.preflightTransaction({ ...args, from: sender });
          return JSON.stringify({ ...audit, spendStats: client.getSpendStats() });
        }
      },
      {
        name: 'safecheck_verify_safe_parity',
        description:
          'Audit a Safe multisig on Base ($0.01 USDC via x402): owners, threshold, nonce, ETH/USDC balances, and counterfactual CREATE2 factory parity verification before funding.',
        schema: this._schemas.verifySafeParity,
        invoke: async (args) => {
          const audit = await client.verifySafeParity(args);
          return JSON.stringify({ ...audit, spendStats: client.getSpendStats() });
        }
      },
      {
        name: 'safecheck_inspect_eip7702',
        description:
          'Batch inspect 1..25 Base EOAs ($0.01 USDC via x402) for EIP-7702 (0xef0100) delegation bytecode and delegate contract risks.',
        schema: this._schemas.inspectEip7702,
        invoke: async (args) => {
          const audit = await client.inspectEip7702(args);
          return JSON.stringify({ ...audit, spendStats: client.getSpendStats() });
        }
      },
      {
        name: 'safecheck_service_health',
        description: 'Free ($0) probe returning SafeCheck service health, active Base network, pricing, and remaining session USDC budget.',
        schema: this._schemas.serviceHealth,
        invoke: async () => {
          const health = await client.health();
          return JSON.stringify({ ...health, spendStats: client.getSpendStats() });
        }
      }
    ];
  }
}

export function safecheckActionProvider(options = {}) {
  return new SafeCheckActionProvider(options);
}
