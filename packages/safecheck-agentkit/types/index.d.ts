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
export type SafeCheckWalletProvider = {
    getAddress: () => Promise<string> | string;
    signTypedData: (typedData: Record<string, unknown>) => Promise<string>;
};
export type SafeCheckProviderOptions = {
    apiUrl?: string;
    maxSpendUsdc?: number;
    maxPerCallUsdc?: number;
    fetchImpl?: typeof fetch;
    timeoutMs?: number;
    zod?: unknown;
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
export type SafeCheckVerdict = {
    ok: boolean;
    x402Version: number;
    settlement?: {
        success: boolean;
        transaction: string | null;
        network: string;
        payer: string;
    };
    preflight: {
        riskScore: number;
        riskLevel: 'SAFE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
        recommendedAction: 'ALLOW' | 'REVIEW_SIGNERS' | 'BLOCK';
        [key: string]: unknown;
    };
};
export type AgentKitAction = {
    name: string;
    description: string;
    schema: Record<string, any>;
    invoke: (args: Record<string, any>) => Promise<string>;
};
export type SafeCheckActionSchemas = {
    preflightTransaction: Record<string, any>;
    preflightToken: Record<string, any>;
    verifySafeParity: Record<string, any>;
    inspectEip7702: Record<string, any>;
    serviceHealth: Record<string, any>;
};
/**
 * @typedef {object} SafeCheckWalletProvider
 * @property {() => Promise<string> | string} getAddress
 * @property {(typedData: Record<string, unknown>) => Promise<string>} signTypedData
 */
/**
 * @typedef {object} SafeCheckProviderOptions
 * @property {string} [apiUrl]
 * @property {number} [maxSpendUsdc]
 * @property {number} [maxPerCallUsdc]
 * @property {typeof fetch} [fetchImpl]
 * @property {number} [timeoutMs]
 * @property {unknown} [zod]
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
 * @typedef {object} SafeCheckVerdict
 * @property {boolean} ok
 * @property {number} x402Version
 * @property {{ success: boolean, transaction: string | null, network: string, payer: string }} [settlement]
 * @property {{ riskScore: number, riskLevel: 'SAFE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL', recommendedAction: 'ALLOW' | 'REVIEW_SIGNERS' | 'BLOCK', [key: string]: unknown }} preflight
 */
/**
 * @typedef {object} AgentKitAction
 * @property {string} name
 * @property {string} description
 * @property {Record<string, any>} schema
 * @property {(args: Record<string, any>) => Promise<string>} invoke
 */
/**
 * @typedef {{ preflightTransaction: Record<string, any>, preflightToken: Record<string, any>, verifySafeParity: Record<string, any>, inspectEip7702: Record<string, any>, serviceHealth: Record<string, any> }} SafeCheckActionSchemas
 */
export declare const DEFAULT_SAFECHECK_API_URL = "https://safecheck.checksmith.dev";
export declare const DEFAULT_STAGING_API_URL = "https://safecheck-staging.checksmith.dev";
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
/** @type {SafeCheckActionSchemas} */
export declare const SAFECHECK_JSON_SCHEMAS: SafeCheckActionSchemas;
/**
 * @param {any} z
 * @returns {SafeCheckActionSchemas}
 */
export declare function buildZodSchemas(z: any): SafeCheckActionSchemas;
export declare class SafeCheckBlockedTransactionError extends Error {
    audit: SafeCheckVerdict;
    /**
     * @param {string} message
     * @param {SafeCheckVerdict} audit
     */
    constructor(message: string, audit: SafeCheckVerdict);
}
export declare class SafeCheckSpendCapError extends Error {
    details: Record<string, unknown>;
    /**
     * @param {string} message
     * @param {Record<string, unknown>} [details]
     */
    constructor(message: string, details?: Record<string, unknown>);
}
/**
 * Lightweight x402 v2 client bound to any AgentKit EvmWalletProvider or custom EIP-712 signer.
 */
export declare class AgentKitSafeCheckClient {
    apiUrl: string;
    walletProvider: SafeCheckWalletProvider;
    maxSpendAtomic: bigint;
    maxPerCallAtomic: bigint;
    spentAtomic: bigint;
    reservedAtomic: bigint;
    fetchImpl: typeof fetch;
    timeoutMs: number;
    /**
     * @param {SafeCheckProviderOptions & { walletProvider: SafeCheckWalletProvider }} options
     */
    constructor(options: SafeCheckProviderOptions & {
        walletProvider: SafeCheckWalletProvider;
    });
    /**
     * @returns {{ spentUsdc: string, reservedUsdc: string, maxSpendUsdc: string, remainingUsdc: string }}
     */
    getSpendStats(): {
        spentUsdc: string;
        reservedUsdc: string;
        maxSpendUsdc: string;
        remainingUsdc: string;
    };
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
/**
 * Deterministic pre-sign guardrail middleware.
 * Call right before walletProvider.sendTransaction(tx) to block HIGH/CRITICAL hazards automatically.
 *
 * @param {AgentKitSafeCheckClient} client
 * @param {PreflightTxParams} txParams
 * @param {{ blockOnReview?: boolean }} [options]
 * @returns {Promise<SafeCheckVerdict>}
 */
export declare function assertSafeToSign(client: AgentKitSafeCheckClient, txParams: PreflightTxParams, { blockOnReview }?: {
    blockOnReview?: boolean;
}): Promise<SafeCheckVerdict>;
/**
 * Coinbase AgentKit-compatible ActionProvider exposing SafeCheck pre-flight tools.
 * Uses native Zod schemas when `zod` is installed (standard npm install / AgentKit),
 * falling back to JSON Schema only in bare dependency-free environments.
 */
export declare class SafeCheckActionProvider {
    name: string;
    /** @type {unknown[]} */
    actionProviders: unknown[];
    options: {
        apiUrl: string;
        maxSpendUsdc: number;
        maxPerCallUsdc: number;
        fetchImpl: typeof fetch;
        timeoutMs: number;
    };
    /** @internal @type {SafeCheckActionSchemas} */
    _schemas: SafeCheckActionSchemas;
    /** @internal @type {WeakMap<SafeCheckWalletProvider, AgentKitSafeCheckClient>} */
    _clients: WeakMap<SafeCheckWalletProvider, AgentKitSafeCheckClient>;
    /**
     * @param {SafeCheckProviderOptions} [options]
     */
    constructor(options?: SafeCheckProviderOptions);
    /**
     * @param {unknown} network
     * @returns {boolean}
     */
    supportsNetwork(network: unknown): boolean;
    /**
     * @param {SafeCheckWalletProvider} walletProvider
     * @returns {AgentKitAction[]}
     */
    getActions(walletProvider: SafeCheckWalletProvider): AgentKitAction[];
}
/**
 * @param {SafeCheckProviderOptions} [options]
 * @returns {SafeCheckActionProvider}
 */
export declare function safecheckActionProvider(options?: SafeCheckProviderOptions): SafeCheckActionProvider;
