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

/**
 * @typedef {object} X402PaymentRequirement
 * @property {string} scheme
 * @property {string} network
 * @property {string} [amount]
 * @property {string} [maxAmountRequired]
 * @property {string} asset
 * @property {string} payTo
 * @property {number} [maxTimeoutSeconds]
 * @property {{ name?: string, version?: string }} [extra]
 */

/**
 * @typedef {object} X402PaymentChallenge
 * @property {number} [x402Version]
 * @property {string} [error]
 * @property {Record<string, unknown>} [resource]
 * @property {Record<string, unknown>} [extensions]
 * @property {X402PaymentRequirement[]} [accepts]
 */

/**
 * @typedef {object} Eip3009Authorization
 * @property {string} from
 * @property {string} to
 * @property {string} value
 * @property {string} validAfter
 * @property {string} validBefore
 * @property {string} nonce
 */

/**
 * @typedef {object} Eip3009TypedData
 * @property {{ name: string, version: string, chainId: number, verifyingContract: string }} domain
 * @property {typeof EIP3009_TYPES} types
 * @property {'TransferWithAuthorization'} primaryType
 * @property {Eip3009Authorization} message
 */

/**
 * @typedef {object} SafeCheckSigner
 * @property {() => Promise<string> | string} getAddress
 * @property {(typedData: Eip3009TypedData) => Promise<string>} signTypedData
 */

/**
 * @typedef {object} SafeCheckClientOptions
 * @property {string} [apiUrl] Base URL of SafeCheck API (default https://safecheck.checksmith.dev)
 * @property {string} [privateKey] Optional 0x private key for viem EIP-3009 auto-signing
 * @property {SafeCheckSigner} [signer] Optional custom EIP-712 signer
 * @property {number} [maxSpendUsdc] Max cumulative USDC spend for this client instance (default 1.00)
 * @property {number} [maxPerCallUsdc] Max per-call USDC price safety ceiling (default 0.05)
 * @property {typeof fetch} [fetch] Custom fetch implementation
 * @property {number} [timeoutMs] HTTP request timeout in milliseconds (default 20000)
 */

/**
 * @typedef {object} SafeCheckSpendStats
 * @property {string} spentAtomic
 * @property {string} spentUsdc
 * @property {string} reservedAtomic
 * @property {string} reservedUsdc
 * @property {string} maxSpendAtomic
 * @property {string} maxSpendUsdc
 * @property {string} remainingUsdc
 * @property {boolean} signerConfigured
 */

/**
 * @typedef {object} PreflightTxParams
 * @property {string} to
 * @property {string} [from]
 * @property {string} [data]
 * @property {string | number} [value]
 * @property {boolean} [simulate]
 * @property {boolean} [expectedPlainEoaFrom]
 * @property {Record<string, unknown>} [stateOverrides]
 */

/**
 * @typedef {object} PreflightTokenParams
 * @property {string} token
 * @property {boolean} [simulate]
 * @property {string | number} [probeEthWei]
 */

/**
 * @typedef {object} SafeParityParams
 * @property {string} safeAddress
 * @property {string} [factoryAddress]
 * @property {string} [creationCalldata]
 * @property {Record<string, unknown>} [safeSetup]
 */

/**
 * @typedef {object} Eip7702InspectParams
 * @property {string} [account]
 * @property {string[]} [accounts]
 * @property {boolean} [expectedPlainEoa]
 * @property {string[]} [allowlistedDelegates]
 * @property {Record<string, unknown>} [simulateCall]
 * @property {boolean} [useSimulateV1]
 */

/**
 * @typedef {object} SafeCheckSettlement
 * @property {boolean} success
 * @property {string | null} transaction
 * @property {string} network
 * @property {string} payer
 */

/**
 * @typedef {object} SafeCheckVerdict
 * @property {boolean} ok
 * @property {number} x402Version
 * @property {SafeCheckSettlement} [settlement]
 * @property {{ riskScore: number, riskLevel: 'SAFE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL', recommendedAction: 'ALLOW' | 'REVIEW_SIGNERS' | 'BLOCK', [key: string]: unknown }} preflight
 * @property {Record<string, unknown>} [localSession]
 */

export const DEFAULT_API_URL = 'https://safecheck.checksmith.dev';
export const DEFAULT_MAX_SPEND_USDC = 1.0;
export const DEFAULT_MAX_PER_CALL_USDC = 0.05;
const USDC_DECIMALS = 1_000_000n;

export const EIP3009_TYPES = /** @type {const} */ ({
  TransferWithAuthorization: [
    { name: 'from', type: 'address' },
    { name: 'to', type: 'address' },
    { name: 'value', type: 'uint256' },
    { name: 'validAfter', type: 'uint256' },
    { name: 'validBefore', type: 'uint256' },
    { name: 'nonce', type: 'bytes32' }
  ]
});

/**
 * @param {number | string} amountUsdc
 * @returns {bigint}
 */
export function usdcToAtomic(amountUsdc) {
  const num = Number(amountUsdc);
  if (!Number.isFinite(num) || num < 0) {
    throw new Error(`Invalid USDC amount: ${amountUsdc}`);
  }
  return BigInt(Math.round(num * 1_000_000));
}

/**
 * @param {bigint | number | string} atomic
 * @returns {string}
 */
export function atomicToUsdc(atomic) {
  const val = BigInt(atomic);
  const whole = val / USDC_DECIMALS;
  const frac = (val % USDC_DECIMALS).toString().padStart(6, '0');
  return `${whole}.${frac}`;
}

/**
 * @param {string} network
 * @returns {number}
 */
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

/**
 * @param {string} b64
 * @returns {any}
 */
export function decodeBase64Json(b64) {
  return JSON.parse(Buffer.from(String(b64).trim(), 'base64').toString('utf8'));
}

/**
 * @param {unknown} obj
 * @returns {string}
 */
export function encodeBase64Json(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

/**
 * @param {string | undefined} rawAmount
 * @returns {bigint}
 */
function parsePositiveAtomicAmount(rawAmount) {
  let amount;
  try {
    amount = BigInt(rawAmount || '0');
  } catch {
    throw new Error(`Invalid payment amount in 402 challenge: ${String(rawAmount)}`);
  }
  if (amount <= 0n) {
    throw new Error('Invalid zero/negative payment amount in 402 challenge');
  }
  return amount;
}

/**
 * @param {object} params
 * @param {X402PaymentRequirement} params.requirement
 * @param {string} params.from
 * @param {number} [params.nowSec]
 * @param {string | null} [params.nonce]
 * @returns {{ typedData: Eip3009TypedData, authorization: Eip3009Authorization, requiredAtomic: bigint }}
 */
export function buildEip3009TypedData({ requirement, from, nowSec = Math.floor(Date.now() / 1000), nonce = null }) {
  const chainId = parseChainIdFromCaip2(requirement.network);
  const requiredAtomic = parsePositiveAtomicAmount(requirement.amount || requirement.maxAmountRequired);
  const timeoutSec = Math.min(Math.max(Number(requirement.maxTimeoutSeconds || 300), 60), 300);
  const validAfter = nowSec - 60;
  const validBefore = nowSec + timeoutSec;
  const authNonce = nonce || '0x' + randomBytes(32).toString('hex');

  // All uint256 message values are decimal strings so typedData is 100% JSON-serializable
  // across viem, ethers, and JSON-RPC / CDP Server Wallet signers (never throws BigInt JSON errors).
  /** @type {Eip3009Authorization} */
  const authorization = {
    from,
    to: requirement.payTo,
    value: requiredAtomic.toString(),
    validAfter: String(validAfter),
    validBefore: String(validBefore),
    nonce: authNonce
  };

  /** @type {Eip3009TypedData} */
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

/**
 * @param {string} privateKey
 * @returns {SafeCheckSigner}
 */
export function createPrivateKeySigner(privateKey) {
  if (typeof privateKey !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(privateKey.trim())) {
    throw new Error('SAFECHECK_PRIVATE_KEY must be a 32-byte 0x-prefixed hex string');
  }
  const normalizedKey = /** @type {`0x${string}`} */ (privateKey.trim());
  /** @type {import('viem/accounts').PrivateKeyAccount | null} */
  let cachedAccount = null;
  async function getAccount() {
    if (!cachedAccount) {
      const { privateKeyToAccount } = await import('viem/accounts');
      cachedAccount = privateKeyToAccount(normalizedKey);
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
      const msg = typedData.message;
      return acc.signTypedData({
        domain: {
          ...typedData.domain,
          verifyingContract: /** @type {`0x${string}`} */ (typedData.domain.verifyingContract)
        },
        types: typedData.types,
        primaryType: typedData.primaryType,
        message: {
          from: /** @type {`0x${string}`} */ (msg.from),
          to: /** @type {`0x${string}`} */ (msg.to),
          value: BigInt(msg.value),
          validAfter: BigInt(msg.validAfter),
          validBefore: BigInt(msg.validBefore),
          nonce: /** @type {`0x${string}`} */ (msg.nonce)
        }
      });
    }
  };
}

export class SafeCheckSpendCapError extends Error {
  /**
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(message, details = {}) {
    super(message);
    this.name = 'SafeCheckSpendCapError';
    this.details = details;
  }
}

export class SafeCheckPaymentRequiredError extends Error {
  /**
   * @param {string} message
   * @param {X402PaymentChallenge | null} [challenge]
   */
  constructor(message, challenge = null) {
    super(message);
    this.name = 'SafeCheckPaymentRequiredError';
    this.challenge = challenge;
  }
}

export class SafeCheckClient {
  /**
   * @param {SafeCheckClientOptions} [options]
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
    const rawTimeout = Number(options.timeoutMs ?? 20000);
    if (!Number.isFinite(rawTimeout) || rawTimeout <= 0) {
      throw new Error(`Invalid timeoutMs: ${options.timeoutMs}`);
    }
    this.timeoutMs = rawTimeout;
    this.maxSpendAtomic = usdcToAtomic(
      options.maxSpendUsdc ?? process.env.SAFECHECK_MAX_SPEND_USDC ?? DEFAULT_MAX_SPEND_USDC
    );
    this.maxPerCallAtomic = usdcToAtomic(
      options.maxPerCallUsdc ?? process.env.SAFECHECK_MAX_PER_CALL_USDC ?? DEFAULT_MAX_PER_CALL_USDC
    );
    this.spentAtomic = 0n;
    this.reservedAtomic = 0n;

    const resolvedPrivateKey = options.privateKey || process.env.SAFECHECK_PRIVATE_KEY;
    /** @type {SafeCheckSigner | null} */
    this.signer = null;
    if (options.signer) {
      this.signer = options.signer;
    } else if (resolvedPrivateKey) {
      this.signer = createPrivateKeySigner(resolvedPrivateKey);
    }
  }

  /**
   * @returns {SafeCheckSpendStats}
   */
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

  /**
   * @internal
   * @param {bigint} requiredAtomic
   */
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
        { ...this.getSpendStats() }
      );
    }
    this.reservedAtomic += requiredAtomic;
  }

  /**
   * @internal
   * @param {string} path
   * @param {RequestInit} [init]
   * @returns {Promise<{ res: Response, data: any }>}
   */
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

  /**
   * @returns {Promise<Record<string, unknown>>}
   */
  async health() {
    const { res, data } = await this._fetchJson('/health', { method: 'GET' });
    if (!res.ok) {
      throw new Error(`SafeCheck /health failed with HTTP ${res.status}: ${JSON.stringify(data)}`);
    }
    return data;
  }

  /**
   * @internal
   * @param {string} path
   * @param {unknown} body
   * @returns {Promise<SafeCheckVerdict>}
   */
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
    /** @type {X402PaymentChallenge} */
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

    const requiredAtomic = parsePositiveAtomicAmount(req.amount || req.maxAmountRequired);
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
        try {
          paid.data.settlement = decodeBase64Json(receiptHdr);
        } catch {
          // Ignore malformed optional receipt header after confirmed 200 settlement
        }
      }
      return paid.data;
    } finally {
      if (!settled) {
        this.reservedAtomic -= requiredAtomic;
      }
    }
  }

  /**
   * @param {PreflightTxParams} params
   * @returns {Promise<SafeCheckVerdict>}
   */
  async preflightTransaction(params) {
    return this._callPaidEndpoint('/v1/preflight', params);
  }

  /**
   * @param {PreflightTokenParams} params
   * @returns {Promise<SafeCheckVerdict>}
   */
  async preflightToken(params) {
    return this._callPaidEndpoint('/v1/preflight/token', params);
  }

  /**
   * @param {SafeParityParams} params
   * @returns {Promise<SafeCheckVerdict>}
   */
  async verifySafeParity(params) {
    return this._callPaidEndpoint('/v1/preflight/safe-parity', params);
  }

  /**
   * @param {Eip7702InspectParams} params
   * @returns {Promise<SafeCheckVerdict>}
   */
  async inspectEip7702(params) {
    return this._callPaidEndpoint('/v1/preflight/eip7702', params);
  }
}
