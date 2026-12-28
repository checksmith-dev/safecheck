# `@checksmith/safecheck-agentkit`

Drop-in **Coinbase AgentKit ActionProvider** and pre-sign transaction guardrail for **Checksmith SafeCheck** (`https://safecheck.checksmith.dev`) on Base Mainnet.

- **Zero API keys, zero extra private keys:** Reuses your AgentKit `EvmWalletProvider.signTypedData()` to sign `$0.01 USDC` EIP-3009 x402 v2 authorizations natively.
- **Zero forced runtime bloat:** Pure ESM with optional `peerDependencies` on `@coinbase/agentkit` and `viem`.
- **Hard pre-sign guardrail:** `assertSafeToSign()` throws `SafeCheckBlockedTransactionError` on `HIGH`/`CRITICAL` verdicts (`recommendedAction === "BLOCK"`).

## Quick Start (Coinbase AgentKit)

```ts
import { AgentKit } from "@coinbase/agentkit";
import { safecheckActionProvider } from "@checksmith/safecheck-agentkit";

const agentkit = await AgentKit.from({
  walletProvider,
  actionProviders: [
    safecheckActionProvider({
      maxSpendUsdc: 1.0, // Hard session USDC spend cap
    }),
  ],
});
```

## Pre-Sign Guardrail Middleware (Before Any `sendTransaction`)

```ts
import {
  AgentKitSafeCheckClient,
  assertSafeToSign,
} from "@checksmith/safecheck-agentkit";

const safecheck = new AgentKitSafeCheckClient({
  walletProvider,
  maxSpendUsdc: 1.0,
});

// Throws SafeCheckBlockedTransactionError on unlimited approvals,
// nested Safe MultiSend DELEGATECALLs, or dry-run reverts
await assertSafeToSign(safecheck, {
  from: await walletProvider.getAddress(),
  to: targetContract,
  data: calldata,
  value: "0",
});

await walletProvider.sendTransaction({ to: targetContract, data: calldata });
```

## Python Wrapper (`python/safecheck_preflight.py`)

```python
from safecheck_preflight import SafeCheckClient

client = SafeCheckClient(private_key="0x...", max_spend_usdc=1.0)
verdict = client.assert_safe_to_sign(
    to="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    data="0x095ea7b3...",
)
```
