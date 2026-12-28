#!/usr/bin/env node
/**
 * Checksmith SafeCheck Local Stdio MCP Server (@checksmith/safecheck-mcp)
 *
 * Bridges standard MCP clients (Claude Desktop, Cursor, Windsurf, Cline, ADK)
 * to Checksmith SafeCheck on Base Mainnet with automatic x402 v2 ($0.01 USDC)
 * EIP-3009 payment signing and configurable session spend caps.
 */
import { SafeCheckClient } from './client.js';
export type JsonRpcId = string | number | null;
export type JsonRpcRequest = {
    jsonrpc: '2.0';
    id?: JsonRpcId;
    method: string;
    params?: Record<string, unknown>;
};
export type JsonRpcSuccessResponse = {
    jsonrpc: '2.0';
    id: JsonRpcId;
    result: Record<string, unknown>;
};
export type JsonRpcErrorResponse = {
    jsonrpc: '2.0';
    id: JsonRpcId;
    error: {
        code: number;
        message: string;
    };
};
export type JsonRpcResponse = JsonRpcSuccessResponse | JsonRpcErrorResponse;
export type McpToolCallResult = {
    isError: boolean;
    structuredContent: Record<string, unknown>;
    content: {
        type: 'text';
        text: string;
    }[];
    _meta?: Record<string, unknown>;
};
export type McpToolDefinition = {
    name: string;
    title: string;
    description: string;
    inputSchema: Record<string, unknown>;
    annotations: {
        readOnlyHint: boolean;
        destructiveHint: boolean;
        idempotentHint: boolean;
        openWorldHint: boolean;
    };
};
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
export declare const MCP_PROTOCOL_VERSION = "2025-03-26";
export declare const SERVER_INFO: {
    name: string;
    title: string;
    version: string;
};
export declare const SERVER_INSTRUCTIONS = "Call safecheck_preflight_token before buying Base ERC-20 tokens (atomic DEX buy/sell honeypot & tax simulator) and safecheck_preflight_tx before signing or broadcasting Base Mainnet transactions. Respect recommendedAction: BLOCK on HIGH or CRITICAL verdicts. Paid tools cost $0.01 USDC on Base via x402 v2 and enforce SAFECHECK_MAX_SPEND_USDC.";
/** @type {McpToolDefinition[]} */
export declare const TOOL_DEFINITIONS: McpToolDefinition[];
/**
 * @param {SafeCheckClient} client
 * @returns {(payload: unknown) => Promise<JsonRpcResponse | JsonRpcResponse[] | null>}
 */
export declare function createStdioDispatcher(client: SafeCheckClient): (payload: unknown) => Promise<JsonRpcResponse | JsonRpcResponse[] | null>;
/**
 * @param {SafeCheckClient} [client]
 * @returns {void}
 */
export declare function runStdioServer(client?: SafeCheckClient): void;
/**
 * Symlink-safe CLI entrypoint detector: works identically under `npx -y @checksmith/safecheck-mcp`,
 * `npm link`, Windows `.cmd` shims, and direct `node src/cli.js`.
 *
 * @param {string | undefined} [argv1]
 * @param {string} [moduleUrl]
 * @returns {boolean}
 */
export declare function isCliEntrypoint(argv1?: string | undefined, moduleUrl?: string): boolean;
