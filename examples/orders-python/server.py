#!/usr/bin/env python3
"""
Synthetic benchmark fixture ONLY — NOT for production use.

Lightweight stdlib-only HTTP baseline orders service for DriftGuard end-to-end
verification. Serves deterministic synthetic order data with zero PII and zero
persistent mutable state.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import signal
import sys
import threading
from urllib.parse import urlsplit

SERVICE_NAME = "orders-python"
MAX_CONCURRENT_REQUESTS = 64
MAX_BODY_BYTES = 65_536
SOCKET_TIMEOUT_SECONDS = 5
CREATED_AT_ISO = "2026-01-01T00:00:00Z"

ORDER_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,64}\Z")
SKU_RE = re.compile(r"\A[A-Za-z0-9._-]{1,64}\Z")
TRACE_KEY_RE = re.compile(r"\A[A-Za-z0-9._:-]{16,128}\Z")
CONTENT_LENGTH_RE = re.compile(r"\A(?:0|[1-9][0-9]*)\Z")

_CONCURRENCY_SEMAPHORE = threading.Semaphore(MAX_CONCURRENT_REQUESTS)


def _fnv1a_32(text: str) -> int:
    value = 0x811C9DC5
    for byte in text.encode("ascii"):
        value ^= byte
        value = (value * 0x01000193) & 0xFFFFFFFF
    return value


def _build_deterministic_order(order_id: str) -> dict:
    h = _fnv1a_32(order_id)
    sku = f"SKU-{(h % 900) + 100}"
    quantity = (h % 5) + 1
    # Produces non-integer totals with unambiguous fractional cents (.37, .74, .11, .48, .85)
    # so rounding drift diverges cleanly from exact two-decimal totals.
    unit_price_cents = ((h % 19) + 1) * 1000 + 37
    total_cents = quantity * unit_price_cents
    return {
        "orderId": order_id,
        "sku": sku,
        "quantity": quantity,
        "total": round(total_cents / 100.0, 2),
        "currency": "USD",
        "status": "confirmed",
        "createdAt": CREATED_AT_ISO,
    }


def _reject_json_constant(_value: str) -> None:
    raise ValueError("Non-finite JSON constant is not allowed")


def _extract_valid_trace_key(headers) -> str | None:
    values = headers.get_all("x-driftguard-trace-key")
    if not values or len(values) != 1:
        return None
    candidate = values[0]
    if TRACE_KEY_RE.fullmatch(candidate):
        return candidate
    return None


def _is_json_content_type(headers) -> bool:
    values = headers.get_all("content-type")
    if not values or len(values) != 1:
        return False
    media_type = values[0].split(";", 1)[0].strip().lower()
    return media_type == "application/json"


class OrdersHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "orders-python/1.0"
    sys_version = ""
    timeout = SOCKET_TIMEOUT_SECONDS

    def log_message(self, _format: str, *_args) -> None:
        # Suppress raw request paths, headers, and query strings from stdout/stderr.
        return

    def _send_json(self, status: int, payload: dict, trace_key: str | None = None) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        if trace_key is not None:
            self.send_header("x-driftguard-trace-key", trace_key)
        self.end_headers()
        self.wfile.write(body)

    def _clean_path(self) -> str | None:
        raw_path = self.path or ""
        if not raw_path.startswith("/") or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_path):
            return None
        return urlsplit(raw_path).path

    def _dispatch(self, method: str) -> None:
        acquired = _CONCURRENCY_SEMAPHORE.acquire(blocking=False)
        if not acquired:
            try:
                self._send_json(503, {"error": "service_busy", "code": "OVERLOADED"})
            except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
                pass
            return
        try:
            trace_key = _extract_valid_trace_key(self.headers)
            path = self._clean_path()
            if path is None:
                self._send_json(400, {"error": "invalid_path", "code": "BAD_REQUEST"}, trace_key)
                return

            if path == "/healthz":
                if method != "GET":
                    self._send_json(
                        405,
                        {"error": "method_not_allowed", "code": "METHOD_NOT_ALLOWED"},
                        trace_key,
                    )
                    return
                self._send_json(200, {"status": "ok", "service": SERVICE_NAME}, trace_key)
                return

            if path.startswith("/v1/orders/"):
                if method != "GET":
                    self._send_json(
                        405,
                        {"error": "method_not_allowed", "code": "METHOD_NOT_ALLOWED"},
                        trace_key,
                    )
                    return
                order_id = path[len("/v1/orders/"):]
                if not ORDER_ID_RE.fullmatch(order_id):
                    self._send_json(
                        400,
                        {"error": "invalid_order_id", "code": "BAD_REQUEST"},
                        trace_key,
                    )
                    return
                self._send_json(200, _build_deterministic_order(order_id), trace_key)
                return

            if path == "/v1/orders":
                if method != "POST":
                    self._send_json(
                        405,
                        {"error": "method_not_allowed", "code": "METHOD_NOT_ALLOWED"},
                        trace_key,
                    )
                    return
                self._handle_create_order(trace_key)
                return

            self._send_json(404, {"error": "not_found", "code": "NOT_FOUND"}, trace_key)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            return
        finally:
            _CONCURRENCY_SEMAPHORE.release()

    def _handle_create_order(self, trace_key: str | None) -> None:
        if self.headers.get_all("transfer-encoding"):
            self._send_json(
                400,
                {"error": "transfer_encoding_rejected", "code": "BAD_REQUEST"},
                trace_key,
            )
            return

        content_lengths = self.headers.get_all("content-length")
        if not content_lengths or len(content_lengths) != 1:
            self._send_json(
                400,
                {"error": "invalid_content_length", "code": "BAD_REQUEST"},
                trace_key,
            )
            return

        raw_len = content_lengths[0]
        if not CONTENT_LENGTH_RE.fullmatch(raw_len):
            self._send_json(
                400,
                {"error": "invalid_content_length", "code": "BAD_REQUEST"},
                trace_key,
            )
            return

        content_length = int(raw_len)
        if content_length == 0:
            self._send_json(
                400,
                {"error": "empty_body", "code": "BAD_REQUEST"},
                trace_key,
            )
            return
        if content_length > MAX_BODY_BYTES:
            self._send_json(
                413,
                {"error": "payload_too_large", "code": "PAYLOAD_TOO_LARGE"},
                trace_key,
            )
            return

        if not _is_json_content_type(self.headers):
            self._send_json(
                415,
                {"error": "unsupported_media_type", "code": "UNSUPPORTED_MEDIA_TYPE"},
                trace_key,
            )
            return

        raw_body = self.rfile.read(content_length)
        if len(raw_body) != content_length:
            self._send_json(
                400,
                {"error": "incomplete_body", "code": "BAD_REQUEST"},
                trace_key,
            )
            return

        try:
            text = raw_body.decode("utf-8", errors="strict")
            data = json.loads(text, parse_constant=_reject_json_constant)
        except (UnicodeDecodeError, ValueError, RecursionError):
            self._send_json(
                400,
                {"error": "invalid_json", "code": "BAD_REQUEST"},
                trace_key,
            )
            return

        if not isinstance(data, dict):
            self._send_json(
                400,
                {"error": "body_must_be_object", "code": "BAD_REQUEST"},
                trace_key,
            )
            return

        sku = data.get("sku")
        quantity = data.get("quantity")
        unit_price_cents = data.get("unitPriceCents")
        order_id = data.get("orderId")

        if not isinstance(sku, str) or not SKU_RE.fullmatch(sku):
            self._send_json(400, {"error": "invalid_sku", "code": "BAD_REQUEST"}, trace_key)
            return
        if isinstance(quantity, bool) or not isinstance(quantity, int) or not (1 <= quantity <= 1000):
            self._send_json(400, {"error": "invalid_quantity", "code": "BAD_REQUEST"}, trace_key)
            return
        if (
            isinstance(unit_price_cents, bool)
            or not isinstance(unit_price_cents, int)
            or not (1 <= unit_price_cents <= 10_000_000)
        ):
            self._send_json(
                400,
                {"error": "invalid_unit_price_cents", "code": "BAD_REQUEST"},
                trace_key,
            )
            return

        if order_id is None:
            digest = _fnv1a_32(f"{sku}:{quantity}:{unit_price_cents}")
            resolved_order_id = f"ord-{digest:08x}"
        elif isinstance(order_id, str) and ORDER_ID_RE.fullmatch(order_id):
            resolved_order_id = order_id
        else:
            self._send_json(400, {"error": "invalid_order_id", "code": "BAD_REQUEST"}, trace_key)
            return

        # Side-effect mode and idempotency headers are intentionally stateless in this fixture.
        total = round((quantity * unit_price_cents) / 100.0, 2)
        self._send_json(
            201,
            {
                "orderId": resolved_order_id,
                "sku": sku,
                "quantity": quantity,
                "total": total,
                "currency": "USD",
                "status": "confirmed",
                "createdAt": CREATED_AT_ISO,
            },
            trace_key,
        )

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def do_OPTIONS(self) -> None:
        self._dispatch("OPTIONS")


class OrdersServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = MAX_CONCURRENT_REQUESTS


def _parse_port(raw: str) -> int:
    if not raw.isdigit():
        raise ValueError("ORDERS_PORT must be an integer between 1 and 65535")
    port = int(raw)
    if port < 1 or port > 65_535:
        raise ValueError("ORDERS_PORT must be an integer between 1 and 65535")
    return port


def main() -> int:
    host = os.environ.get("ORDERS_HOST", "127.0.0.1").strip() or "127.0.0.1"
    try:
        port = _parse_port(os.environ.get("ORDERS_PORT", "8081").strip())
    except ValueError as exc:
        sys.stderr.write(f"{exc}\n")
        return 1

    try:
        server = OrdersServer((host, port), OrdersHandler)
    except OSError as exc:
        sys.stderr.write(f"failed to bind {host}:{port}: {exc}\n")
        return 1

    def _shutdown(_signum, _frame) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    sys.stdout.write(f"{SERVICE_NAME} listening on {host}:{port}\n")
    sys.stdout.flush()
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
