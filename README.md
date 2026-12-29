# Checksmith SafeCheck — Pre-Flight Security SDK & MCP Server for Base Agents

> Deterministic Base ERC-20 honeypot & buy/sell tax simulation (Uniswap v2/v3 & Aerodrome), transaction pre-flight auditing, Safe multisig counterfactual CREATE2 verification, and batch EIP-7702 (`0xef0100`) delegation inspection on **Base Mainnet**. Pay-per-call (**\$0.01 USDC** via x402 v2) — zero API keys, zero accounts, zero charge on invalid input or upstream RPC failure.

- **Production API:** `https://safecheck.checksmith.dev`
- **Remote Streamable HTTP MCP:** `https://safecheck.checksmith.dev/mcp`
- **LLM Guide:** `https://safecheck.checksmith.dev/llms.txt`
- **Discovery:** [`/.well-known/x402.json`](https://safecheck.checksmith.dev/.well-known/x402.json) · [`/.well-known/agent.json`](https://safecheck.checksmith.dev/.well-known/agent.json) · [`/.well-known/mcp.json`](https://safecheck.checksmith.dev/.well-known/mcp.json) · [`/openapi.json`](https://safecheck.checksmith.dev/openapi.json)

---

## Why SafeCheck?
Autonomous agents holding Base wallets sign transactions fast — and one bad `approve(MAX_UINT256)`, Permit2 drain, nested Safe MultiSend `DELEGATECALL`, or unexpected EIP-7702 EOA delegation empties the wallet.

SafeCheck runs a pinned-block deterministic audit before your agent signs and returns a single actionable contract:
- `riskScore`: `0..100`
- `riskLevel`: `SAFE` | `LOW` | `MEDIUM` | `HIGH` | `CRITICAL`
- `recommendedAction`: `ALLOW` | `REVIEW_SIGNERS` | `BLOCK`

---

## 5 Ways to Integrate (Pick One)

### 1. Remote Streamable HTTP MCP (Zero Install)
For `@x402/mcp`-capable clients and remote MCP hosts:
```json
{
  "mcpServers": {
    "safecheck": {
      "url": "https://safecheck.checksmith.dev/mcp"
    }
  }
}
```

### 2. Local Auto-Paying Stdio MCP Server (`@checksmith/safecheck-mcp`)
For Claude Desktop, Cursor, Windsurf, or Cline — includes built-in session spend cap (`SAFECHECK_MAX_SPEND_USDC`) and per-call price ceiling:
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

### 3. Coinbase AgentKit Action Provider (`@checksmith/safecheck-agentkit`)
Reuses the agent's existing `EvmWalletProvider.signTypedData()` — no extra private key or API key required:
```ts
import { AgentKit } from "@coinbase/agentkit";
import { safecheckActionProvider } from "@checksmith/safecheck-agentkit";

const agentkit = await AgentKit.from({
  walletProvider,
  actionProviders: [safecheckActionProvider({ maxSpendUsdc: 1.0 })],
});
```

Or wrap `sendTransaction` directly with `assertSafeToSign`:
```ts
import { AgentKitSafeCheckClient, assertSafeToSign } from "@checksmith/safecheck-agentkit";

const safecheck = new AgentKitSafeCheckClient({ walletProvider, maxSpendUsdc: 1.0 });
await assertSafeToSign(safecheck, { from, to, data, value });
await walletProvider.sendTransaction({ to, data, value });
```

### 4. Direct HTTP x402 v2 REST (`curl` / `@x402/fetch` / Python)
```bash
# Free health probe
curl https://safecheck.checksmith.dev/health

# Unpaid probe -> HTTP 402 with PAYMENT-REQUIRED challenge
curl -i -X POST https://safecheck.checksmith.dev/v1/preflight \
  -H "Content-Type: application/json" \
  -d '{"to":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","data":"0x"}'
```

Python clients can import [`packages/safecheck-agentkit/python/safecheck_preflight.py`](packages/safecheck-agentkit/python/safecheck_preflight.py).

### 5. Portable Agent Skill (`skills.sh` / OpenClaw / Claude Code / Cursor)
Install the fail-closed pre-swap & pre-sign guardrail skill directly into your coding or trading agent:
```bash
npx skills add checksmith-dev/safecheck
```
Or pair with **AgentCash** (`npx agentcash discover https://safecheck.checksmith.dev`) to auto-pay `$0.01` USDC calls directly from an agent wallet.

---

## Endpoints & Pricing
| Endpoint / MCP Tool | Price | Purpose |
| :--- | :--- | :--- |
| `GET /health` · `safecheck_health` | **Free** | Service status, active network (`eip155:8453`), USDC contract, and pricing |
| `POST /v1/preflight/token` · `safecheck_preflight_token` | **\$0.01 USDC** | Atomic Base DEX Buy → Approve → Sell honeypot & tax simulator (Uniswap v2/v3, Aerodrome v2/CL), liquidity depth, proxy/owner/pause & bytecode rug scan |
| `POST /v1/preflight` · `safecheck_preflight_tx` | **\$0.01 USDC** | Calldata hazard decoder, EIP-7702 check, and pinned-block Base `eth_call` dry-run |
| `POST /v1/preflight/safe-parity` · `safecheck_verify_safe_parity` | **\$0.01 USDC** | Safe owners/threshold/nonce/singleton audit + counterfactual CREATE2 parity verification |
| `POST /v1/preflight/eip7702` · `safecheck_inspect_eip7702` | **\$0.01 USDC** | Batch EIP-7702 (`0xef0100`) EOA delegation inspector (1–25 accounts/call) |

**Zero-Charge-on-Error Guarantee:** Strict `Verify -> Execute -> Settle` ordering ensures malformed requests (`400`) and upstream RPC errors (`502`) abort before settlement.

## Repository Layout
- `packages/safecheck-mcp/` — Stdio MCP CLI & x402 v2 auto-paying client (`@checksmith/safecheck-mcp`)
- `packages/safecheck-agentkit/` — Coinbase AgentKit ActionProvider (TypeScript/ESM) + Python client (`@checksmith/safecheck-agentkit`)
- `skills/safecheck-base-preflight/` — Portable Agent Skill (`npx skills add checksmith-dev/safecheck`) for Base trading & wallet agents
- `server.json` — Official MCP Registry manifest (`dev.checksmith/safecheck`)

## License
MIT © Checksmith
