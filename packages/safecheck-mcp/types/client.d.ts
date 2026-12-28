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
export type X402PaymentRequirement = {
    scheme: string;
    network: string;
    amount?: string;
    maxAmountRequired?: string;
    asset: string;
    payTo: string;
    maxTimeoutSeconds?: number;
    extra?: {
        name?: string;
        version?: string;
    };
};
export type X402PaymentChallenge = {
    x402Version?: number;
    error?: string;
    resource?: Record<string, unknown>;
    extensions?: Record<string, unknown>;
    accepts?: X402PaymentRequirement[];
};
export type Eip3009Authorization = {
    from: string;
    to: string;
    value: string;
    validAfter: string;
    validBefore: string;
    nonce: string;
};
export type Eip3009TypedData = {
    domain: {
        name: string;
        version: string;
        chainId: number;
        verifyingContract: string;
    };
    types: typeof EIP3009_TYPES;
    primaryType: 'TransferWithAuthorization';
    message: Eip3009Authorization;
};
export type SafeCheckSigner = {
    getAddress: () => Promise<string> | string;
    signTypedData: (typedData: Eip3009TypedData) => Promise<string>;
};
export type SafeCheckClientOptions = {
    /**
     * Base URL of SafeCheck API (default https://safecheck.checksmith.dev)
     */
    apiUrl?: string;
    /**
     * Optional 0x private key for viem EIP-3009 auto-signing
     */
    privateKey?: string;
    /**
     * Optional custom EIP-712 signer
     */
    signer?: SafeCheckSigner;
    /**
     * Max cumulative USDC spend for this client instance (default 1.00)
     */
    maxSpendUsdc?: number;
    /**
     * Max per-call USDC price safety ceiling (default 0.05)
     */
    maxPerCallUsdc?: number;
    /**
     * Custom fetch implementation
     */
    fetch?: typeof fetch;
    /**
     * HTTP request timeout in milliseconds (default 20000)
     */
    timeoutMs?: number;
};
export type SafeCheckSpendStats = {
    spentAtomic: string;
    spentUsdc: string;
    reservedAtomic: string;
    reservedUsdc: string;
    maxSpendAtomic: string;
    maxSpendUsdc: string;
    remainingUsdc: string;
    signerConfigured: boolean;
};
export type PreflightTxParams = {
    to: string;
    from?: string;
    data?: string;
    value?: string | number;
    simulate?: boolean;
    expectedPlainEoaFrom?: boolean;
    stateOverrides?: Record<string, unknown>;
};
export type PreflightTokenParams = {
    token: string;
    simulate?: boolean;
    probeEthWei?: string | number;
};
export type SafeParityParams = {
    safeAddress: string;
    factoryAddress?: string;
    creationCalldata?: string;
    safeSetup?: Record<string, unknown>;
};
export type Eip7702InspectParams = {
    account?: string;
    accounts?: string[];
    expectedPlainEoa?: boolean;
    allowlistedDelegates?: string[];
    simulateCall?: Record<string, unknown>;
    useSimulateV1?: boolean;
};
export type SafeCheckSettlement = {
    success: boolean;
    transaction: string | null;
    network: string;
    payer: string;
};
export type SafeCheckVerdict = {
    ok: boolean;
    x402Version: number;
    settlement?: SafeCheckSettlement;
    preflight: {
        riskScore: number;
        riskLevel: 'SAFE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
        recommendedAction: 'ALLOW' | 'REVIEW_SIGNERS' | 'BLOCK';
        [key: string]: unknown;
    };
    localSession?: Record<string, unknown>;
};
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
export declare const DEFAULT_API_URL = "https://safecheck.checksmith.dev";
export declare const DEFAULT_MAX_SPEND_USDC = 1;
export declare const DEFAULT_MAX_PER_CALL_USDC = 0.05;
export declare const EIP3009_TYPES: {
    readonly TransferWithAuthorization: readonly [{
        readonly name: 'from';
        readonly type: 'address';
    }, {
        readonly name: 'to';
        readonly type: 'address';
    }, {
        readonly name: 'value';
        readonly type: 'uint256';
    }, {
        readonly name: 'validAfter';
        readonly type: 'uint256';
    }, {
        readonly name: 'validBefore';
        readonly type: 'uint256';
    }, {
        readonly name: 'nonce';
        readonly type: 'bytes32';
    }];
};
/**
 * @param {number | string} amountUsdc
 * @returns {bigint}
 */
export declare function usdcToAtomic(amountUsdc: number | string): bigint;
/**
 * @param {bigint | number | string} atomic
 * @returns {string}
 */
export declare function atomicToUsdc(atomic: bigint | number | string): string;
/**
 * @param {string} network
 * @returns {number}
 */
export declare function parseChainIdFromCaip2(network: string): number;
/**
 * @param {string} b64
 * @returns {any}
 */
export declare function decodeBase64Json(b64: string): any;
/**
 * @param {unknown} obj
 * @returns {string}
 */
export declare function encodeBase64Json(obj: unknown): string;
/**
 * @param {object} params
 * @param {X402PaymentRequirement} params.requirement
 * @param {string} params.from
 * @param {number} [params.nowSec]
 * @param {string | null} [params.nonce]
 * @returns {{ typedData: Eip3009TypedData, authorization: Eip3009Authorization, requiredAtomic: bigint }}
 */
export declare function buildEip3009TypedData({ requirement, from, nowSec, nonce }: {
    requirement: X402PaymentRequirement;
    from: string;
    nowSec?: number;
    nonce?: string | null;
}): {
    typedData: Eip3009TypedData;
    authorization: Eip3009Authorization;
    requiredAtomic: bigint;
};
/**
 * @param {string} privateKey
 * @returns {SafeCheckSigner}
 */
export declare function createPrivateKeySigner(privateKey: string): SafeCheckSigner;
export declare class SafeCheckSpendCapError extends Error {
    details: Record<string, unknown>;
    /**
     * @param {string} message
     * @param {Record<string, unknown>} [details]
     */
    constructor(message: string, details?: Record<string, unknown>);
}
export declare class SafeCheckPaymentRequiredError extends Error {
    challenge: X402PaymentChallenge | null;
    /**
     * @param {string} message
     * @param {X402PaymentChallenge | null} [challenge]
     */
    constructor(message: string, challenge?: X402PaymentChallenge | null);
}
export declare class SafeCheckClient {
    apiUrl: string;
    fetchImpl: typeof fetch;
    timeoutMs: number;
    maxSpendAtomic: bigint;
    maxPerCallAtomic: bigint;
    spentAtomic: bigint;
    reservedAtomic: bigint;
    /** @type {SafeCheckSigner | null} */
    signer: SafeCheckSigner | null;
    /**
     * @param {SafeCheckClientOptions} [options]
     */
    constructor(options?: SafeCheckClientOptions);
    /**
     * @returns {SafeCheckSpendStats}
     */
    getSpendStats(): SafeCheckSpendStats;
    /**
     * @returns {Promise<Record<string, unknown>>}
     */
    health(): Promise<Record<string, unknown>>;
    /**
     * @param {PreflightTxParams} params
     * @returns {Promise<SafeCheckVerdict>}
     */
    preflightTransaction(params: PreflightTxParams): Promise<SafeCheckVerdict>;
    /**
     * @param {PreflightTokenParams} params
     * @returns {Promise<SafeCheckVerdict>}
     */
    preflightToken(params: PreflightTokenParams): Promise<SafeCheckVerdict>;
    /**
     * @param {SafeParityParams} params
     * @returns {Promise<SafeCheckVerdict>}
     */
    verifySafeParity(params: SafeParityParams): Promise<SafeCheckVerdict>;
    /**
     * @param {Eip7702InspectParams} params
     * @returns {Promise<SafeCheckVerdict>}
     */
    inspectEip7702(params: Eip7702InspectParams): Promise<SafeCheckVerdict>;
}
