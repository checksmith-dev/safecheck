export const DEFAULT_SAFECHECK_API_URL: string;
export const DEFAULT_STAGING_API_URL: string;
export const SAFECHECK_JSON_SCHEMAS: Record<string, Record<string, unknown>>;
export function buildZodSchemas(z: unknown): Record<string, unknown>;

export interface SafeCheckWalletProvider {
  getAddress(): Promise<string> | string;
  signTypedData(typedData: Record<string, unknown>): Promise<string>;
}

export interface SafeCheckProviderOptions {
  apiUrl?: string;
  maxSpendUsdc?: number;
  maxPerCallUsdc?: number;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  zod?: unknown;
}

export interface PreflightTxParams {
  to: string;
  from?: string;
  data?: string;
  value?: string | number;
  simulate?: boolean;
  expectedPlainEoaFrom?: boolean;
  stateOverrides?: Record<string, unknown>;
}

export interface SafeParityParams {
  safeAddress: string;
  factoryAddress?: string;
  creationCalldata?: string;
  safeSetup?: Record<string, unknown>;
}

export interface Eip7702InspectParams {
  account?: string;
  accounts?: string[];
  expectedPlainEoa?: boolean;
  allowlistedDelegates?: string[];
  simulateCall?: Record<string, unknown>;
  useSimulateV1?: boolean;
}

export interface SafeCheckVerdict {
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
}

export class SafeCheckBlockedTransactionError extends Error {
  audit: SafeCheckVerdict;
  constructor(message: string, audit: SafeCheckVerdict);
}

export class SafeCheckSpendCapError extends Error {
  details: Record<string, unknown>;
  constructor(message: string, details?: Record<string, unknown>);
}

export class AgentKitSafeCheckClient {
  constructor(options: SafeCheckProviderOptions & { walletProvider: SafeCheckWalletProvider });
  getSpendStats(): { spentUsdc: string; reservedUsdc: string; maxSpendUsdc: string; remainingUsdc: string };
  health(): Promise<Record<string, unknown>>;
  preflightTransaction(params: PreflightTxParams): Promise<SafeCheckVerdict>;
  verifySafeParity(params: SafeParityParams): Promise<SafeCheckVerdict>;
  inspectEip7702(params: Eip7702InspectParams): Promise<SafeCheckVerdict>;
}

export function assertSafeToSign(
  client: AgentKitSafeCheckClient,
  txParams: PreflightTxParams,
  options?: { blockOnReview?: boolean }
): Promise<SafeCheckVerdict>;

export interface AgentKitAction {
  name: string;
  description: string;
  schema: Record<string, unknown>;
  invoke: (args: Record<string, unknown>) => Promise<string>;
}

export class SafeCheckActionProvider {
  name: string;
  constructor(options?: SafeCheckProviderOptions);
  supportsNetwork(network: unknown): boolean;
  getActions(walletProvider: SafeCheckWalletProvider): AgentKitAction[];
}

export function safecheckActionProvider(options?: SafeCheckProviderOptions): SafeCheckActionProvider;
