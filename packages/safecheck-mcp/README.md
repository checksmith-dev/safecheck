# `@checksmith/safecheck-mcp`

Local stdio Model Context Protocol (MCP) server and x402 v2 auto-paying client for **Checksmith SafeCheck** (`https://safecheck.checksmith.dev`).

Verify Base Mainnet transactions, Safe multisig counterfactual CREATE2 parity, and EIP-7702 (`0xef0100`) EOA delegations **before signing** — `$0.01 USDC` per paid check, zero API keys, with built-in session spend caps.

## Zero-Install Remote MCP Option
If your MCP client already speaks x402 (`@x402/mcp`), connect directly without installing anything:

```json
{
  "mcpServers": {
    "safecheck": {
      "url": "https://safecheck.checksmith.dev/mcp"
    }
  }
}
```

## Local Auto-Paying Stdio MCP Setup (Claude Desktop / Cursor / Windsurf)

```json
{
  "mcpServers": {
    "safecheck": {
      "command": "npx",
      "args": ["-y", "@checksmith/safecheck-mcp"],
      "env": {
        "SAFECHECK_PRIVATE_KEY": "0xYOUR_BASE_USDC_SIGNER_KEY",
        "SAFECHECK_MAX_SPEND_USDC": "1.00"
      }
    }
  }
}
```

> **Tip:** Omit `SAFECHECK_PRIVATE_KEY` to run in read-only health/quote mode (`safecheck_health` is always free).

## Tools Exposed
| Tool | Price | What it does |
| :--- | :--- | :--- |
| `safecheck_health` | **Free** | Service health, pricing, active network, and local session spend budget |
| `safecheck_preflight_tx` | **$0.01 USDC** | Unlimited ERC-20/Permit2/Safe MultiSend DELEGATECALL decoding + EIP-7702 check + Base `eth_call` dry-run |
| `safecheck_verify_safe_parity` | **$0.01 USDC** | Safe owners/threshold/nonce/singleton audit + counterfactual CREATE2 factory simulation parity |
| `safecheck_inspect_eip7702` | **$0.01 USDC** | Batch EIP-7702 (`0xef0100`) delegation audit for 1–25 Base EOAs |

## Built-in Safety Guardrails
- **Session Spend Cap (`SAFECHECK_MAX_SPEND_USDC`):** Defaults to `$1.00 USDC`. Client refuses to sign once reached.
- **Per-Call Price Ceiling (`SAFECHECK_MAX_PER_CALL_USDC`):** Defaults to `$0.05 USDC` so a modified endpoint can never overcharge your wallet.
- **Zero Charge on Error:** SafeCheck enforces `Verify -> Execute -> Settle` server-side; invalid inputs (`400`) and RPC failures (`502`) never settle.

## Programmatic Usage (Node.js)

```js
import { SafeCheckClient } from '@checksmith/safecheck-mcp';

const client = new SafeCheckClient({
  privateKey: process.env.SAFECHECK_PRIVATE_KEY,
  maxSpendUsdc: 0.50
});

const audit = await client.preflightTransaction({
  from: '0x...',
  to: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
  data: '0x095ea7b3...'
});

if (audit.preflight.recommendedAction === 'BLOCK') {
  throw new Error(`Blocked risky transaction: ${audit.preflight.riskLevel}`);
}
```
