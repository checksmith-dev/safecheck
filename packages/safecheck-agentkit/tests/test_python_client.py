import base64
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))

from safecheck_preflight import (  # noqa: E402
    HttpResult,
    SafeCheckBlockedTransactionError,
    SafeCheckClient,
    SafeCheckSpendCapError,
)

PAY_TO = "0x90e9A6546484E740D57febb7e3412283aFaCD46B"
BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
CALLER = "0x1111111111111111111111111111111111111111"


class TestPythonSafeCheckClient(unittest.TestCase):
    def test_402_sign_retry_and_block_guardrail(self) -> None:
        signed_messages: list[dict] = []

        def mock_signer(typed_data: dict) -> str:
            signed_messages.append(typed_data)
            self.assertEqual(typed_data["domain"]["chainId"], 8453)
            self.assertEqual(typed_data["domain"]["name"], "USD Coin")
            self.assertEqual(typed_data["message"]["to"], PAY_TO)
            self.assertEqual(typed_data["message"]["value"], 10000)
            return "0x" + "ab" * 65

        def mock_transport(url: str, method: str, headers: dict, body: bytes | None, timeout: float) -> HttpResult:
            if url.endswith("/health"):
                return HttpResult(status=200, headers={}, body={"status": "ok"})
            if "PAYMENT-SIGNATURE" not in headers:
                chal = {
                    "x402Version": 2,
                    "resource": {"url": url},
                    "accepts": [
                        {
                            "scheme": "exact",
                            "network": "eip155:8453",
                            "amount": "10000",
                            "asset": BASE_USDC,
                            "payTo": PAY_TO,
                            "maxTimeoutSeconds": 300,
                            "extra": {"name": "USD Coin", "version": "2"},
                        }
                    ],
                }
                b64 = base64.b64encode(json.dumps(chal).encode("utf-8")).decode("ascii")
                return HttpResult(status=402, headers={"payment-required": b64}, body=chal)

            decoded = json.loads(base64.b64decode(headers["PAYMENT-SIGNATURE"]).decode("utf-8"))
            self.assertEqual(decoded["x402Version"], 2)
            self.assertEqual(decoded["payload"]["authorization"]["to"], PAY_TO)
            req_body = json.loads(body.decode("utf-8")) if body else {}
            is_bad = str(req_body.get("data", "")).startswith("0x095ea7b3")
            return HttpResult(
                status=200,
                headers={},
                body={
                    "ok": True,
                    "x402Version": 2,
                    "preflight": {
                        "riskScore": 95 if is_bad else 0,
                        "riskLevel": "CRITICAL" if is_bad else "SAFE",
                        "recommendedAction": "BLOCK" if is_bad else "ALLOW",
                    },
                },
            )

        client = SafeCheckClient(
            api_url="https://safecheck.checksmith.dev",
            address=CALLER,
            sign_typed_data=mock_signer,
            max_spend_usdc=0.02,
            transport=mock_transport,
        )

        self.assertEqual(client.health()["status"], "ok")

        # 1. Dangerous approval triggers SafeCheckBlockedTransactionError
        with self.assertRaises(SafeCheckBlockedTransactionError):
            client.assert_safe_to_sign(to=BASE_USDC, data="0x095ea7b3" + "ff" * 64)

        # 2. Safe call succeeds
        ok_res = client.assert_safe_to_sign(to=BASE_USDC, data="0x")
        self.assertEqual(ok_res["preflight"]["recommendedAction"], "ALLOW")
        self.assertEqual(client.spend_stats()["spent_usdc"], "0.020000")

        # 3. Third call exceeds $0.02 cap BEFORE signing
        with self.assertRaises(SafeCheckSpendCapError):
            client.inspect_eip7702([CALLER])
        self.assertEqual(len(signed_messages), 2)

    def test_multithreaded_spend_cap_and_rollback(self) -> None:
        from concurrent.futures import ThreadPoolExecutor
        import time

        sign_count = 0

        def slow_signer(typed_data: dict) -> str:
            nonlocal sign_count
            time.sleep(0.01)
            sign_count += 1
            return "0x" + "cd" * 65

        def transport(url: str, method: str, headers: dict, body: bytes | None, timeout: float) -> HttpResult:
            time.sleep(0.01)
            if "PAYMENT-SIGNATURE" not in headers:
                chal = {
                    "x402Version": 2,
                    "resource": {"url": url},
                    "accepts": [{
                        "scheme": "exact",
                        "network": "eip155:8453",
                        "amount": "10000",
                        "asset": BASE_USDC,
                        "payTo": PAY_TO,
                        "maxTimeoutSeconds": 300,
                        "extra": {"name": "USD Coin", "version": "2"},
                    }],
                }
                b64 = base64.b64encode(json.dumps(chal).encode("utf-8")).decode("ascii")
                return HttpResult(status=402, headers={"payment-required": b64}, body=chal)
            return HttpResult(status=200, headers={}, body={"ok": True, "preflight": {"recommendedAction": "ALLOW"}})

        client = SafeCheckClient(
            api_url="https://safecheck.checksmith.dev",
            address=CALLER,
            sign_typed_data=slow_signer,
            max_spend_usdc=0.02,
            transport=transport,
        )

        with ThreadPoolExecutor(max_workers=5) as ex:
            futs = [ex.submit(client.preflight_transaction, BASE_USDC, "0x") for _ in range(5)]
            ok, cap = 0, 0
            for f in futs:
                try:
                    f.result()
                    ok += 1
                except SafeCheckSpendCapError:
                    cap += 1

        self.assertEqual(ok, 2)
        self.assertEqual(cap, 3)
        self.assertEqual(sign_count, 2)
        self.assertEqual(client.spend_stats()["reserved_usdc"], "0.000000")
        self.assertEqual(client.spend_stats()["spent_usdc"], "0.020000")

    def test_input_validation_and_header_receipt_parity(self) -> None:
        with self.assertRaises(ValueError):
            SafeCheckClient(max_spend_usdc=-1.0)
        with self.assertRaises(ValueError):
            SafeCheckClient(max_per_call_usdc=float("nan"))
        with self.assertRaises(ValueError):
            SafeCheckClient(timeout_seconds=0.0)

        receipt = {"success": True, "transaction": "0x" + "ee" * 32, "network": "eip155:8453", "payer": CALLER}
        receipt_b64 = base64.b64encode(json.dumps(receipt).encode("utf-8")).decode("ascii")

        def transport(url: str, method: str, headers: dict, body: bytes | None, timeout: float) -> HttpResult:
            if "PAYMENT-SIGNATURE" not in headers:
                chal = {
                    "x402Version": 2,
                    "resource": {"url": url},
                    "accepts": [{
                        "scheme": "exact",
                        "network": "eip155:8453",
                        "amount": "10000",
                        "asset": BASE_USDC,
                        "payTo": PAY_TO,
                        "maxTimeoutSeconds": 300,
                        "extra": {"name": "USD Coin", "version": "2"},
                    }],
                }
                return HttpResult(status=402, headers={}, body=chal)
            return HttpResult(
                status=200,
                headers={"payment-response": receipt_b64},
                body={"ok": True, "preflight": {"recommendedAction": "ALLOW"}},
            )

        client = SafeCheckClient(
            address=CALLER,
            sign_typed_data=lambda _: "0x" + "ab" * 65,
            transport=transport,
        )
        res = client.inspect_eip7702(account=CALLER, use_simulate_v1=True)
        self.assertEqual(res["settlement"]["transaction"], receipt["transaction"])


if __name__ == "__main__":
    unittest.main()
