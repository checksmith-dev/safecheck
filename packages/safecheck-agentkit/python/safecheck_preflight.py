"""
Checksmith SafeCheck Python Client & Pre-Sign Agent Guardrail (x402 v2)

Lightweight Python wrapper for Base Mainnet transaction pre-flight auditing,
Safe counterfactual CREATE2 parity verification, and EIP-7702 inspection.

- Uses only Python stdlib for HTTP/JSON/Base64.
- Supports any EIP-712 signer callback `(address, sign_typed_data)` OR `eth_account`
  when initialized with `private_key`.
- Enforces session USDC spend cap + per-call price ceiling prior to signing.
"""

from __future__ import annotations

import base64
import json
import math
import os
import secrets
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

DEFAULT_API_URL = "https://safecheck.checksmith.dev"
USDC_DECIMALS = 1_000_000

EIP3009_TYPES = {
    "EIP712Domain": [
        {"name": "name", "type": "string"},
        {"name": "version", "type": "string"},
        {"name": "chainId", "type": "uint256"},
        {"name": "verifyingContract", "type": "address"},
    ],
    "TransferWithAuthorization": [
        {"name": "from", "type": "address"},
        {"name": "to", "type": "address"},
        {"name": "value", "type": "uint256"},
        {"name": "validAfter", "type": "uint256"},
        {"name": "validBefore", "type": "uint256"},
        {"name": "nonce", "type": "bytes32"},
    ],
}


class SafeCheckSpendCapError(RuntimeError):
    """Raised when a quoted x402 payment exceeds per-call or session USDC caps."""


class SafeCheckBlockedTransactionError(RuntimeError):
    """Raised by assert_safe_to_sign when SafeCheck returns recommendedAction == BLOCK."""

    def __init__(self, message: str, audit: dict[str, Any]) -> None:
        super().__init__(message)
        self.audit = audit


@dataclass
class HttpResult:
    status: int
    headers: dict[str, str]
    body: Any


def _default_transport(url: str, method: str, headers: dict[str, str], body: bytes | None, timeout: float) -> HttpResult:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return HttpResult(status=resp.status, headers=hdrs, body=json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        try:
            parsed = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            parsed = {"raw": raw}
        return HttpResult(status=exc.code, headers=hdrs, body=parsed)


def _make_eth_account_signer(private_key: str) -> tuple[str, Callable[[dict[str, Any]], str]]:
    from eth_account import Account  # type: ignore[import-untyped]

    acct = Account.from_key(private_key)

    def sign_typed_data(typed_data: dict[str, Any]) -> str:
        signed = Account.sign_typed_data(private_key, full_message=typed_data)
        sig_hex = signed.signature.hex()
        return sig_hex if sig_hex.startswith("0x") else f"0x{sig_hex}"

    return acct.address, sign_typed_data


class SafeCheckClient:
    """Auto-paying x402 v2 client for Checksmith SafeCheck on Base Mainnet."""

    def __init__(
        self,
        api_url: str | None = None,
        private_key: str | None = None,
        address: str | None = None,
        sign_typed_data: Callable[[dict[str, Any]], str] | None = None,
        max_spend_usdc: float = 1.0,
        max_per_call_usdc: float = 0.05,
        timeout_seconds: float = 20.0,
        transport: Callable[[str, str, dict[str, str], bytes | None, float], HttpResult] | None = None,
    ) -> None:
        raw_url = (api_url or os.getenv("SAFECHECK_API_URL") or DEFAULT_API_URL).rstrip("/")
        if not (raw_url.startswith("https://") or raw_url.startswith("http://")):
            raise ValueError(f"SafeCheck API URL must start with https:// or http:// (got {raw_url!r})")
        if not math.isfinite(max_spend_usdc) or max_spend_usdc < 0:
            raise ValueError(f"Invalid max_spend_usdc: {max_spend_usdc!r}")
        if not math.isfinite(max_per_call_usdc) or max_per_call_usdc < 0:
            raise ValueError(f"Invalid max_per_call_usdc: {max_per_call_usdc!r}")
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError(f"Invalid timeout_seconds: {timeout_seconds!r}")
        self.api_url = raw_url
        self.max_spend_atomic = int(round(max_spend_usdc * USDC_DECIMALS))
        self.max_per_call_atomic = int(round(max_per_call_usdc * USDC_DECIMALS))
        self.spent_atomic = 0
        self.reserved_atomic = 0
        self._budget_lock = threading.Lock()
        self.timeout_seconds = timeout_seconds
        self._transport = transport or _default_transport

        if address and sign_typed_data:
            self.address = address
            self._sign_typed_data = sign_typed_data
        else:
            pk = private_key or os.getenv("SAFECHECK_PRIVATE_KEY")
            if pk:
                self.address, self._sign_typed_data = _make_eth_account_signer(pk)
            else:
                self.address = None
                self._sign_typed_data = None

    def spend_stats(self) -> dict[str, Any]:
        with self._budget_lock:
            committed = self.spent_atomic + self.reserved_atomic
            remaining = max(0, self.max_spend_atomic - committed)
            return {
                "spent_usdc": f"{self.spent_atomic / USDC_DECIMALS:.6f}",
                "reserved_usdc": f"{self.reserved_atomic / USDC_DECIMALS:.6f}",
                "max_spend_usdc": f"{self.max_spend_atomic / USDC_DECIMALS:.6f}",
                "remaining_usdc": f"{remaining / USDC_DECIMALS:.6f}",
                "signer_configured": self._sign_typed_data is not None,
            }

    def _reserve_budget(self, amount_atomic: int) -> None:
        if amount_atomic <= 0:
            raise RuntimeError("Invalid payment amount in x402 challenge")
        if amount_atomic > self.max_per_call_atomic:
            raise SafeCheckSpendCapError(
                f"Quoted price ${amount_atomic / USDC_DECIMALS:.6f} exceeds per-call limit "
                f"${self.max_per_call_atomic / USDC_DECIMALS:.6f}"
            )
        with self._budget_lock:
            if self.spent_atomic + self.reserved_atomic + amount_atomic > self.max_spend_atomic:
                raise SafeCheckSpendCapError(
                    f"Session spend cap ${self.max_spend_atomic / USDC_DECIMALS:.6f} reached"
                )
            self.reserved_atomic += amount_atomic

    def health(self) -> dict[str, Any]:
        res = self._transport(f"{self.api_url}/health", "GET", {}, None, self.timeout_seconds)
        if res.status != 200:
            raise RuntimeError(f"SafeCheck /health failed with HTTP {res.status}: {res.body}")
        return res.body

    def _call_paid(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        body_bytes = json.dumps(payload).encode("utf-8")
        first = self._transport(
            f"{self.api_url}{path}",
            "POST",
            {"Content-Type": "application/json"},
            body_bytes,
            self.timeout_seconds,
        )
        if first.status != 402:
            if first.status >= 400:
                raise RuntimeError(f"SafeCheck {path} returned HTTP {first.status}: {first.body}")
            return first.body

        hdr = first.headers.get("payment-required")
        if hdr:
            try:
                challenge = json.loads(base64.b64decode(hdr).decode("utf-8"))
            except Exception as exc:
                raise RuntimeError(f"Malformed PAYMENT-REQUIRED header: {exc}") from exc
        else:
            challenge = first.body
        if not self._sign_typed_data or not self.address:
            raise RuntimeError(
                f"SafeCheck {path} requires x402 payment ($0.01 USDC on Base). "
                "Provide private_key or (address, sign_typed_data)."
            )

        accepts = challenge.get("accepts") or []
        req = next((a for a in accepts if a.get("scheme") == "exact" and str(a.get("network", "")).startswith("eip155:")), None)
        if not req:
            raise RuntimeError("No supported exact EVM payment requirement in 402 challenge")

        try:
            amount_atomic = int(req.get("amount") or req.get("maxAmountRequired") or 0)
        except (TypeError, ValueError) as exc:
            raise RuntimeError(f"Invalid payment amount in x402 challenge: {req.get('amount')!r}") from exc
        self._reserve_budget(amount_atomic)

        settled = False
        try:
            chain_id = int(str(req["network"]).split(":", 1)[1])
            now_sec = int(time.time())
            timeout_sec = min(max(int(req.get("maxTimeoutSeconds", 300)), 60), 300)
            valid_after = now_sec - 60
            valid_before = now_sec + timeout_sec
            nonce = "0x" + secrets.token_hex(32)
            extra = req.get("extra") or {}

            typed_data = {
                "types": EIP3009_TYPES,
                "primaryType": "TransferWithAuthorization",
                "domain": {
                    "name": extra.get("name") or ("USDC" if chain_id == 84532 else "USD Coin"),
                    "version": str(extra.get("version") or "2"),
                    "chainId": chain_id,
                    "verifyingContract": req["asset"],
                },
                "message": {
                    "from": self.address,
                    "to": req["payTo"],
                    "value": amount_atomic,
                    "validAfter": valid_after,
                    "validBefore": valid_before,
                    "nonce": nonce,
                },
            }
            signature = self._sign_typed_data(typed_data)

            payment_payload = {
                "x402Version": 2,
                "resource": challenge.get("resource"),
                "accepted": req,
                "scheme": req["scheme"],
                "network": req["network"],
                "payload": {
                    "signature": signature,
                    "authorization": {
                        "from": self.address,
                        "to": req["payTo"],
                        "value": str(amount_atomic),
                        "validAfter": str(valid_after),
                        "validBefore": str(valid_before),
                        "nonce": nonce,
                    },
                },
            }
            if challenge.get("extensions"):
                payment_payload["extensions"] = challenge["extensions"]
            sig_header = base64.b64encode(json.dumps(payment_payload).encode("utf-8")).decode("ascii")
            paid = self._transport(
                f"{self.api_url}{path}",
                "POST",
                {"Content-Type": "application/json", "PAYMENT-SIGNATURE": sig_header},
                body_bytes,
                self.timeout_seconds,
            )
            if paid.status != 200:
                raise RuntimeError(f"SafeCheck paid request to {path} failed ({paid.status}): {paid.body}")

            with self._budget_lock:
                self.reserved_atomic -= amount_atomic
                self.spent_atomic += amount_atomic
            settled = True
            receipt_hdr = paid.headers.get("payment-response") or paid.headers.get("x-payment-response")
            if receipt_hdr and isinstance(paid.body, dict) and not paid.body.get("settlement"):
                try:
                    paid.body["settlement"] = json.loads(base64.b64decode(receipt_hdr).decode("utf-8"))
                except Exception:
                    pass
            return paid.body
        finally:
            if not settled:
                with self._budget_lock:
                    self.reserved_atomic -= amount_atomic

    def preflight_transaction(
        self,
        to: str,
        data: str = "0x",
        from_address: str | None = None,
        value: str | int | None = None,
        simulate: bool = True,
        expected_plain_eoa_from: bool = False,
        state_overrides: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"to": to, "data": data, "simulate": simulate}
        if from_address:
            body["from"] = from_address
        if value is not None:
            body["value"] = str(value)
        if expected_plain_eoa_from:
            body["expectedPlainEoaFrom"] = True
        if state_overrides:
            body["stateOverrides"] = state_overrides
        return self._call_paid("/v1/preflight", body)

    def preflight_token(
        self,
        token: str,
        simulate: bool = True,
        probe_eth_wei: str | int | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"token": token, "simulate": simulate}
        if probe_eth_wei is not None:
            body["probeEthWei"] = str(probe_eth_wei)
        return self._call_paid("/v1/preflight/token", body)

    def verify_safe_parity(
        self,
        safe_address: str,
        factory_address: str | None = None,
        creation_calldata: str | None = None,
        safe_setup: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"safeAddress": safe_address}
        if factory_address:
            body["factoryAddress"] = factory_address
        if creation_calldata:
            body["creationCalldata"] = creation_calldata
        if safe_setup:
            body["safeSetup"] = safe_setup
        return self._call_paid("/v1/preflight/safe-parity", body)

    def inspect_eip7702(
        self,
        accounts: list[str] | None = None,
        expected_plain_eoa: bool = False,
        allowlisted_delegates: list[str] | None = None,
        account: str | None = None,
        simulate_call: dict[str, Any] | None = None,
        use_simulate_v1: bool = False,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"expectedPlainEoa": expected_plain_eoa}
        if accounts is not None:
            body["accounts"] = accounts
        elif account is not None:
            body["account"] = account
        else:
            raise ValueError("Provide accounts or account")
        if allowlisted_delegates:
            body["allowlistedDelegates"] = allowlisted_delegates
        if simulate_call is not None:
            body["simulateCall"] = simulate_call
        if use_simulate_v1:
            body["useSimulateV1"] = True
        return self._call_paid("/v1/preflight/eip7702", body)

    def assert_safe_to_sign(
        self,
        to: str,
        data: str = "0x",
        from_address: str | None = None,
        value: str | int | None = None,
        block_on_review: bool = False,
        expected_plain_eoa_from: bool = False,
        state_overrides: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        audit = self.preflight_transaction(
            to=to,
            data=data,
            from_address=from_address,
            value=value,
            expected_plain_eoa_from=expected_plain_eoa_from,
            state_overrides=state_overrides,
        )
        preflight = audit.get("preflight") or {}
        action = preflight.get("recommendedAction")
        if action == "BLOCK" or (block_on_review and action == "REVIEW_SIGNERS"):
            raise SafeCheckBlockedTransactionError(
                f"SafeCheck blocked tx to {to}: riskLevel={preflight.get('riskLevel')} "
                f"(score={preflight.get('riskScore')}, action={action})",
                audit,
            )
        return audit
