---
name: safecheck-base-preflight
description: Pre-sign security and Base ERC-20 honeypot/tax simulation guardrail for autonomous DeFi, trading, and wallet agents via Checksmith SafeCheck ($0.01 USDC/call over x402 v2, zero API keys). Use before swapping any Base token, approving ERC-20/Permit2 allowances, signing Safe multisig transactions, or interacting with unknown Base EOAs (EIP-7702 check).
---

# Checksmith SafeCheck — Base Pre-Flight Security Guardrail

Use **Checksmith SafeCheck** (`https://safecheck.checksmith.dev`) as a mandatory pre-execution gate before swapping tokens or signing transactions on **Base Mainnet (`eip155:8453`)**.

Every paid check costs **$0.01 USDC** on Base via **x402 v2** (no API keys, no accounts). Strict `Verify -> Execute -> Settle` ordering guarantees malformed inputs (`400`) and upstream RPC errors (`502`) are never charged.

## Mandatory Execution Rules

1. **Before buying or swapping ANY Base ERC-20 token:** Call `POST /v1/preflight/token` (or MCP tool `safecheck_preflight_token`).
   - Runs an atomic Base DEX `Buy -> Approve -> Sell` state-override probe across Uniswap v2/v3 and Aerodrome (v2 & Slipstream CL) to detect honeypots, exact buy/sell transfer taxes, pool liquidity depth, EIP-1967/EIP-1167 proxy/owner/pause authority, and dangerous bytecode (`mint`, `blacklist`, `selfdestruct`).
2. **Before signing ANY Base transaction, approval, or Safe MultiSend batch:** Call `POST /v1/preflight` (or MCP tool `safecheck_preflight_tx`).
   - Decodes unlimited ERC-20 approvals (`MAX_UINT256`), `setApprovalForAll`, Permit2 hazards, nested Safe MultiSend `DELEGATECALL`s, EIP-7702 delegations, and runs a pinned-block `eth_call` dry-run.
3. **Before funding a Safe multisig (especially counterfactual):** Call `POST /v1/preflight/safe-parity` (or MCP tool `safecheck_verify_safe_parity`).
4. **Before trusting or batch-screening Base EOAs for EIP-7702 sweepers (`0xef0100`):** Call `POST /v1/preflight/eip7702` (or MCP tool `safecheck_inspect_eip7702`, 1–25 accounts per call).

## Verdict Gate (Fail-Closed)

Inspect `preflight.recommendedAction`, `preflight.riskLevel`, and `preflight.riskScore` (`0..100`):

| `recommendedAction` | `riskLevel` | Required Agent Action |
| :--- | :--- | :--- |
| `ALLOW` | `SAFE` / `LOW` | Proceed with swap or signature. |
| `REVIEW_SIGNERS` | `MEDIUM` | Surface `preflight.warnings` to the user and require explicit human approval before proceeding. |
| `BLOCK` | `HIGH` / `CRITICAL` | **HALT immediately.** Never buy a honeypot token or sign a blocked transaction. Report exact `warnings` and `honeypotSimulation` / `simulation` findings. |

---

## Integration Modes

### Mode 1: AgentCash CLI (Fastest Zero-Setup x402 Execution)

If `agentcash` is installed, discover and call SafeCheck directly:

```bash
# 1. Free health & schema discovery
npx agentcash discover https://safecheck.checksmith.dev

# 2. Pre-swap Base ERC-20 honeypot & tax check ($0.01 USDC)
npx agentcash fetch https://safecheck.checksmith.dev/v1/preflight/token \
  -m POST \
  -b '{"token":"0xTARGET_BASE_TOKEN","simulate":true}'

# 3. Pre-sign Base transaction calldata & eth_call dry-run ($0.01 USDC)
npx agentcash fetch https://safecheck.checksmith.dev/v1/preflight \
  -m POST \
  -b '{"to":"0xTARGET_CONTRACT","from":"0xAGENT_WALLET","data":"0xCALLDATA","simulate":true}'
```

### Mode 2: Model Context Protocol (MCP)

**Remote Streamable HTTP MCP (zero install, x402 `_meta["x402/payment"]`):**
```json
{
  "mcpServers": {
    "safecheck": {
      "url": "https://safecheck.checksmith.dev/mcp"
    }
  }
}
```

**Local Auto-Paying Stdio MCP (with built-in USDC spend cap):**
```json
{
  "mcpServers": {
    "safecheck": {
      "command": "npx",
      "args": ["-y", "@checksmith/safecheck-mcp"],
      "env": {
        "SAFECHECK_PRIVATE_KEY": "0xYOUR_BASE_USDC_KEY",
        "SAFECHECK_MAX_SPEND_USDC": "1.00"
      }
    }
  }
}
```

Available MCP tools:
- `safecheck_health` (free)
- `safecheck_preflight_token` (`$0.01` USDC)
- `safecheck_preflight_tx` (`$0.01` USDC)
- `safecheck_verify_safe_parity` (`$0.01` USDC)
- `safecheck_inspect_eip7702` (`$0.01` USDC)

### Mode 3: Coinbase AgentKit (`@checksmith/safecheck-agentkit`)

Reuses the agent's existing `EvmWalletProvider.signTypedData()` with atomic spend-cap protection:

```ts
import { AgentKit } from "@coinbase/agentkit";
import { safecheckActionProvider } from "@checksmith/safecheck-agentkit";

const agentkit = await AgentKit.from({
  walletProvider,
  actionProviders: [safecheckActionProvider({ maxSpendUsdc: 1.0 })],
});
```

Or guard `sendTransaction` deterministically:

```ts
import { AgentKitSafeCheckClient, assertSafeToSign } from "@checksmith/safecheck-agentkit";

const safecheck = new AgentKitSafeCheckClient({ walletProvider, maxSpendUsdc: 1.0 });
await assertSafeToSign(safecheck, { from, to, data, value });
await walletProvider.sendTransaction({ to, data, value });
```

## Reference Links
- Production API & Interactive Probe: `https://safecheck.checksmith.dev`
- OpenAPI 3.1 (`x-payment-info` + `x-guidance`): `https://safecheck.checksmith.dev/openapi.json`
- LLM Quickstart: `https://safecheck.checksmith.dev/llms.txt`
- x402 Discovery: `https://safecheck.checksmith.dev/.well-known/x402.json`
- Source & SDKs: `https://github.com/checksmith-dev/safecheck`
