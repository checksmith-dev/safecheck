/**
 * Checksmith SafeCheck x402 v2 Client
 *
 * Handles automatic HTTP 402 -> atomic reserve-commit-rollback spend-cap guard ->
 * EIP-3009 TransferWithAuthorization signing -> PAYMENT-SIGNATURE retry ->
 * PAYMENT-RESPONSE receipt parsing.
 *
 * Zero required runtime dependencies when an external EIP-712 signer callback
 * ({ getAddress, signTypedData }) is provided. Automatically lazy-loads `viem/accounts`
 * when initialized with a raw `privateKey`.
 */

import { randomBytes } from 'node:crypto';

export const DEFAULT_API_URL = 'https://safecheck.checksmith.dev';
export const DEFAULT_MAX_SPEND_USDC = 1.0;
export const DEFAULT_MAX_PER_CALL_USDC = 0.05;
const USDC_DECIMALS = 1_000_000n;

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

export function usdcToAtomic(amountUsdc) {
  const num = Number(amountUsdc);
  if (!Number.isFinite(num) || num < 0) {
    throw new Error(`Invalid USDC amount: ${amountUsdc}`);
  }
  return BigInt(Math.round(num * 1_000_000));
}

export function atomicToUsdc(atomic) {
  const val = BigInt(atomic);
  const whole = val / USDC_DECIMALS;
  const frac = (val % USDC_DECIMALS).toString().padStart(6, '0');
  return `${whole}.${frac}`;
}

export function parseChainIdFromCaip2(network) {
  if (typeof network !== 'string' || !network.startsWith('eip155:')) {
    throw new Error(`Unsupported x402 network (expected eip155:<chainId>): ${network}`);
  }
  const chainId = Number(network.slice('eip155:'.length));
  if (!Number.isInteger(chainId) || chainId <= 0) {
    throw new Error(`Invalid CAIP-2 EVM chainId in network: ${network}`);
  }
  return chainId;
}

export function decodeBase64Json(b64) {
  return JSON.parse(Buffer.from(String(b64).trim(), 'base64').toString('utf8'));
}

export function encodeBase64Json(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

export function buildEip3009TypedData({ requirement, from, nowSec = Math.floor(Date.now() / 1000), nonce = null }) {
  const chainId = parseChainIdFromCaip2(requirement.network);
  const requiredAtomic = BigInt(requirement.amount || requirement.maxAmountRequired || '0');
  if (requiredAtomic <= 0n) {
    throw new Error('Invalid zero/negative payment amount in 402 challenge');
  }
  const timeoutSec = Math.min(Math.max(Number(requirement.maxTimeoutSeconds || 300), 60), 300);
  const validAfter = nowSec - 60;
  const validBefore = nowSec + timeoutSec;
  const authNonce = nonce || '0x' + randomBytes(32).toString('hex');

  // All uint256 message values are decimal strings so typedData is 100% JSON-serializable
  // across viem, ethers, and JSON-RPC / CDP Server Wallet signers (never throws BigInt JSON errors).
  const authorization = {
    from,
    to: requirement.payTo,
    value: requiredAtomic.toString(),
    validAfter: String(validAfter),
    validBefore: String(validBefore),
    nonce: authNonce
  };

  const typedData = {
    domain: {
      name: requirement.extra?.name || (chainId === 84532 ? 'USDC' : 'USD Coin'),
      version: String(requirement.extra?.version || '2'),
      chainId,
      verifyingContract: requirement.asset
    },
    types: EIP3009_TYPES,
    primaryType: 'TransferWithAuthorization',
    message: authorization
  };

  return { typedData, authorization, requiredAtomic };
}

export function createPrivateKeySigner(privateKey) {
  if (typeof privateKey !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(privateKey.trim())) {
    throw new Error('SAFECHECK_PRIVATE_KEY must be a 32-byte 0x-prefixed hex string');
  }
  let cachedAccount = null;
  async function getAccount() {
    if (!cachedAccount) {
      const { privateKeyToAccount } = await import('viem/accounts');
      cachedAccount = privateKeyToAccount(privateKey.trim());
    }
    return cachedAccount;
  }
  return {
    async getAddress() {
      const acc = await getAccount();
      return acc.address;
    },
    async signTypedData(typedData) {
      const acc = await getAccount();
      // Convert uint256 EIP-3009 fields to BigInt at the viem boundary (viem v2 strict typing)
      const msg = typedData.message || {};
      return acc.signTypedData({
        ...typedData,
        message: {
          ...msg,
          ...(msg.value !== undefined ? { value: BigInt(msg.value) } : {}),
          ...(msg.validAfter !== undefined ? { validAfter: BigInt(msg.validAfter) } : {}),
          ...(msg.validBefore !== undefined ? { validBefore: BigInt(msg.validBefore) } : {})
        }
      });
    }
  };
}

export class SafeCheckSpendCapError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'SafeCheckSpendCapError';
    this.details = details;
  }
}

export class SafeCheckPaymentRequiredError extends Error {
  constructor(message, challenge = null) {
    super(message);
    this.name = 'SafeCheckPaymentRequiredError';
    this.challenge = challenge;
  }
}

export class SafeCheckClient {
  /**
   * @param {object} [options]
   * @param {string} [options.apiUrl] Base URL of SafeCheck API (default https://safecheck.checksmith.dev)
   * @param {string} [options.privateKey] Optional 0x private key for viem EIP-3009 auto-signing
   * @param {{ getAddress: () => Promise<string>|string, signTypedData: (typedData: object) => Promise<string> }} [options.signer] Optional custom EIP-712 signer
   * @param {number} [options.maxSpendUsdc] Max cumulative USDC spend for this client instance (default 1.00)
   * @param {number} [options.maxPerCallUsdc] Max per-call USDC price safety ceiling (default 0.05)
   * @param {typeof fetch} [options.fetch] Custom fetch implementation
   * @param {number} [options.timeoutMs] HTTP request timeout in milliseconds (default 20000)
   */
  constructor(options = {}) {
    const rawUrl = String(options.apiUrl || process.env.SAFECHECK_API_URL || DEFAULT_API_URL).replace(/\/+$/, '');
    let parsedUrl;
    try {
      parsedUrl = new URL(rawUrl);
    } catch {
      throw new Error(`Invalid SafeCheck API URL: ${rawUrl}`);
    }
    if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
      throw new Error(`SafeCheck API URL must use https:// or http:// (got ${parsedUrl.protocol})`);
    }
    this.apiUrl = rawUrl;
    this.fetchImpl = options.fetch || globalThis.fetch;
    this.timeoutMs = Number(options.timeoutMs || 20000);
    this.maxSpendAtomic = usdcToAtomic(
      options.maxSpendUsdc ?? process.env.SAFECHECK_MAX_SPEND_USDC ?? DEFAULT_MAX_SPEND_USDC
    );
    this.maxPerCallAtomic = usdcToAtomic(
      options.maxPerCallUsdc ?? process.env.SAFECHECK_MAX_PER_CALL_USDC ?? DEFAULT_MAX_PER_CALL_USDC
    );
    this.spentAtomic = 0n;
    this.reservedAtomic = 0n;

    if (options.signer) {
      this.signer = options.signer;
    } else if (options.privateKey || process.env.SAFECHECK_PRIVATE_KEY) {
      this.signer = createPrivateKeySigner(options.privateKey || process.env.SAFECHECK_PRIVATE_KEY);
    } else {
      this.signer = null;
    }
  }

  getSpendStats() {
    const committed = this.spentAtomic + this.reservedAtomic;
    return {
      spentAtomic: this.spentAtomic.toString(),
      spentUsdc: atomicToUsdc(this.spentAtomic),
      reservedAtomic: this.reservedAtomic.toString(),
      reservedUsdc: atomicToUsdc(this.reservedAtomic),
      maxSpendAtomic: this.maxSpendAtomic.toString(),
      maxSpendUsdc: atomicToUsdc(this.maxSpendAtomic),
      remainingUsdc: atomicToUsdc(this.maxSpendAtomic > committed ? this.maxSpendAtomic - committed : 0n),
      signerConfigured: Boolean(this.signer)
    };
  }

  _reserveBudget(requiredAtomic) {
    if (requiredAtomic <= 0n) {
      throw new Error('Invalid zero/negative payment amount in 402 challenge');
    }
    if (requiredAtomic > this.maxPerCallAtomic) {
      throw new SafeCheckSpendCapError(
        `Quoted price $${atomicToUsdc(requiredAtomic)} USDC exceeds per-call safety ceiling $${atomicToUsdc(this.maxPerCallAtomic)} USDC`,
        { requiredAtomic: requiredAtomic.toString(), maxPerCallAtomic: this.maxPerCallAtomic.toString() }
      );
    }
    // Synchronous reserve prevents concurrent Promise.all() bursts from overshooting maxSpendAtomic
    if (this.spentAtomic + this.reservedAtomic + requiredAtomic > this.maxSpendAtomic) {
      throw new SafeCheckSpendCapError(
        `Payment of $${atomicToUsdc(requiredAtomic)} USDC would exceed session spend cap $${atomicToUsdc(this.maxSpendAtomic)} USDC (spent $${atomicToUsdc(this.spentAtomic)}, in-flight $${atomicToUsdc(this.reservedAtomic)} USDC)`,
        this.getSpendStats()
      );
    }
    this.reservedAtomic += requiredAtomic;
  }

  async _fetchJson(path, init = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await this.fetchImpl(`${this.apiUrl}${path}`, {
        ...init,
        signal: controller.signal
      });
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
    if (!res.ok) {
      throw new Error(`SafeCheck /health failed with HTTP ${res.status}: ${JSON.stringify(data)}`);
    }
    return data;
  }

  async _callPaidEndpoint(path, body) {
    const serializedBody = JSON.stringify(body);
    const first = await this._fetchJson(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: serializedBody
    });

    if (first.res.status !== 402) {
      if (!first.res.ok) {
        throw new Error(`SafeCheck ${path} returned HTTP ${first.res.status}: ${first.data?.error || JSON.stringify(first.data)}`);
      }
      return first.data;
    }

    const challengeHdr = first.res.headers.get('PAYMENT-REQUIRED');
    const challenge = challengeHdr ? decodeBase64Json(challengeHdr) : first.data;

    if (!this.signer) {
      throw new SafeCheckPaymentRequiredError(
        `SafeCheck ${path} requires $${atomicToUsdc(challenge?.accepts?.[0]?.amount || '10000')} USDC on ${challenge?.accepts?.[0]?.network || 'eip155:8453'}. Configure SAFECHECK_PRIVATE_KEY or pass an EIP-712 signer to auto-pay.`,
        challenge
      );
    }

    const accepts = Array.isArray(challenge?.accepts) ? challenge.accepts : [];
    const req = accepts.find((a) => a.scheme === 'exact' && typeof a.network === 'string' && a.network.startsWith('eip155:'));
    if (!req) {
      throw new Error('SafeCheck 402 challenge did not include a supported exact EVM payment requirement');
    }

    const requiredAtomic = BigInt(req.amount || req.maxAmountRequired || '0');
    this._reserveBudget(requiredAtomic);

    let settled = false;
    try {
      const from = await this.signer.getAddress();
      const { typedData, authorization } = buildEip3009TypedData({ requirement: req, from });
      const signature = await this.signer.signTypedData(typedData);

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

      const encodedSig = encodeBase64Json(paymentPayload);
      const paid = await this._fetchJson(path, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'PAYMENT-SIGNATURE': encodedSig
        },
        body: serializedBody
      });

      if (!paid.res.ok) {
        const msg = paid.data?.error || `HTTP ${paid.res.status}`;
        throw new Error(`SafeCheck paid request to ${path} failed (${paid.res.status}): ${msg}`);
      }

      // Commit reservation to spentAtomic only on confirmed HTTP 200 settlement
      this.reservedAtomic -= requiredAtomic;
      this.spentAtomic += requiredAtomic;
      settled = true;

      const receiptHdr = paid.res.headers.get('PAYMENT-RESPONSE') || paid.res.headers.get('X-PAYMENT-RESPONSE');
      if (receiptHdr && paid.data && !paid.data.settlement) {
        paid.data.settlement = decodeBase64Json(receiptHdr);
      }
      return paid.data;
    } finally {
      if (!settled) {
        this.reservedAtomic -= requiredAtomic;
      }
    }
  }

  async preflightTransaction(params) {
    return this._callPaidEndpoint('/v1/preflight', params);
  }

  async verifySafeParity(params) {
    return this._callPaidEndpoint('/v1/preflight/safe-parity', params);
  }

  async inspectEip7702(params) {
    return this._callPaidEndpoint('/v1/preflight/eip7702', params);
  }
}
