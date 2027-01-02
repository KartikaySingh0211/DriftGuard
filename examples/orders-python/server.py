#!/usr/bin/env python3
"""
Synthetic benchmark fixture ONLY — NOT for production use.

Lightweight stdlib-only HTTP baseline orders service for DriftGuard end-to-end
verification. Serves deterministic synthetic order data with zero PII and zero
persistent mutable state.
"""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import secrets
import signal
import socket
import struct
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
_DB_CONFIG: dict | None = None
_MAX_PG_MESSAGE_BYTES = 65_536
_MAX_SCRAM_ITERATIONS = 100_000


def _pg_recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("pg_eof")
        buf.extend(chunk)
    return bytes(buf)


def _pg_read_message(sock: socket.socket) -> tuple[bytes, bytes]:
    header = _pg_recv_exact(sock, 5)
    msg_type = header[:1]
    length = struct.unpack("!I", header[1:5])[0]
    if length < 4 or length > _MAX_PG_MESSAGE_BYTES:
        raise ValueError("pg_invalid_message_length")
    payload = _pg_recv_exact(sock, length - 4) if length > 4 else b""
    return msg_type, payload


def _pg_send_message(sock: socket.socket, msg_type: bytes, payload: bytes) -> None:
    sock.sendall(msg_type + struct.pack("!I", len(payload) + 4) + payload)


def _pg_parse_scram_attrs(text: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for part in text.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            attrs[k] = v
    return attrs


def _pg_authenticate(sock: socket.socket, cfg: dict) -> None:
    client_nonce = ""
    client_first_bare = ""
    expected_server_sig: bytes | None = None
    password_bytes = cfg["password"].encode("utf-8")

    while True:
        msg_type, payload = _pg_read_message(sock)
        if msg_type == b"R":
            code = struct.unpack("!I", payload[:4])[0]
            if code == 0:
                continue
            if code == 3:
                _pg_send_message(sock, b"p", password_bytes + b"\x00")
            elif code == 10:
                mechs = payload[4:].decode("utf-8").split("\x00")
                if "SCRAM-SHA-256" not in mechs:
                    raise ValueError("pg_scram_not_offered")
                client_nonce = base64.b64encode(secrets.token_bytes(18)).decode("ascii")
                client_first_bare = f"n=,r={client_nonce}"
                client_first = f"n,,{client_first_bare}".encode("utf-8")
                _pg_send_message(
                    sock,
                    b"p",
                    b"SCRAM-SHA-256\x00" + struct.pack("!I", len(client_first)) + client_first,
                )
            elif code == 11:
                server_first = payload[4:].decode("utf-8")
                attrs = _pg_parse_scram_attrs(server_first)
                server_nonce = attrs.get("r", "")
                if not server_nonce.startswith(client_nonce):
                    raise ValueError("pg_scram_nonce_mismatch")
                iterations = int(attrs["i"])
                if iterations < 1 or iterations > _MAX_SCRAM_ITERATIONS:
                    raise ValueError("pg_scram_iter_out_of_range")
                salt = base64.b64decode(attrs["s"])
                salted_pw = hashlib.pbkdf2_hmac("sha256", password_bytes, salt, iterations)
                client_key = hmac.new(salted_pw, b"Client Key", hashlib.sha256).digest()
                stored_key = hashlib.sha256(client_key).digest()
                client_final_no_proof = f"c=biws,r={server_nonce}"
                auth_msg = f"{client_first_bare},{server_first},{client_final_no_proof}".encode("utf-8")
                client_sig = hmac.new(stored_key, auth_msg, hashlib.sha256).digest()
                proof = bytes(a ^ b for a, b in zip(client_key, client_sig))
                server_key = hmac.new(salted_pw, b"Server Key", hashlib.sha256).digest()
                expected_server_sig = hmac.new(server_key, auth_msg, hashlib.sha256).digest()
                client_final = f"{client_final_no_proof},p={base64.b64encode(proof).decode('ascii')}"
                _pg_send_message(sock, b"p", client_final.encode("utf-8"))
            elif code == 12:
                server_final = payload[4:].decode("utf-8")
                attrs = _pg_parse_scram_attrs(server_final)
                actual_sig = base64.b64decode(attrs["v"])
                if expected_server_sig is None or not hmac.compare_digest(actual_sig, expected_server_sig):
                    raise ValueError("pg_scram_server_sig_mismatch")
            else:
                raise ValueError("pg_unsupported_auth_method")
        elif msg_type == b"Z":
            return
        elif msg_type == b"E":
            raise RuntimeError("pg_auth_error")


def _pg_exec_params(sock: socket.socket, sql: str, params: list[str]) -> None:
    parse = b"\x00" + sql.encode("utf-8") + b"\x00" + struct.pack("!H", 0)
    _pg_send_message(sock, b"P", parse)

    bind = bytearray(b"\x00\x00")
    bind.extend(struct.pack("!H", 0))
    bind.extend(struct.pack("!H", len(params)))
    for param in params:
        encoded = param.encode("utf-8")
        bind.extend(struct.pack("!I", len(encoded)))
        bind.extend(encoded)
    bind.extend(struct.pack("!H", 0))
    _pg_send_message(sock, b"B", bytes(bind))
    _pg_send_message(sock, b"E", b"\x00" + struct.pack("!I", 0))
    _pg_send_message(sock, b"S", b"")

    saw_error = False
    while True:
        msg_type, _payload = _pg_read_message(sock)
        if msg_type == b"E":
            saw_error = True
        elif msg_type == b"Z":
            if saw_error:
                raise RuntimeError("pg_query_failed")
            return


def _pg_insert_order(
    cfg: dict,
    order_id: str,
    sku: str,
    quantity: int,
    total_cents: int,
    status: str,
    trace_key: str | None,
) -> None:
    with socket.create_connection((cfg["host"], cfg["port"]), timeout=SOCKET_TIMEOUT_SECONDS) as sock:
        sock.settimeout(SOCKET_TIMEOUT_SECONDS)
        body = (
            struct.pack("!I", 196_608)
            + b"user\x00"
            + cfg["user"].encode("utf-8")
            + b"\x00database\x00"
            + cfg["database"].encode("utf-8")
            + b"\x00application_name\x00orders-python-demo\x00\x00"
        )
        sock.sendall(struct.pack("!I", len(body) + 4) + body)
        _pg_authenticate(sock, cfg)

        try:
            _pg_exec_params(sock, "BEGIN", [])
            if trace_key is not None:
                _pg_exec_params(
                    sock,
                    "SELECT pg_catalog.set_config('driftguard.trace_key', $1, true)",
                    [trace_key],
                )
            _pg_exec_params(
                sock,
                "SELECT pg_catalog.set_config('driftguard.runtime_side', $1, true)",
                [cfg["runtime_side"]],
            )
            _pg_exec_params(
                sock,
                "INSERT INTO public.orders (order_id, sku, quantity, total_cents, status) VALUES ($1, $2, $3::int, $4::int, $5)",
                [order_id, sku, str(quantity), str(total_cents), status],
            )
            _pg_exec_params(sock, "COMMIT", [])
        except Exception:
            try:
                _pg_exec_params(sock, "ROLLBACK", [])
            except Exception:
                pass
            raise
        finally:
            try:
                _pg_send_message(sock, b"X", b"")
            except Exception:
                pass


def _load_db_config() -> dict | None:
    host = os.environ.get("ORDERS_DB_HOST", "").strip()
    if not host:
        return None
    port = _parse_port(os.environ.get("ORDERS_DB_PORT", "5432").strip())
    database = os.environ.get("ORDERS_DB_NAME", "").strip()
    user = os.environ.get("ORDERS_DB_USER", "postgres").strip()
    password = os.environ.get("ORDERS_DB_PASSWORD", "")
    runtime_side = os.environ.get("ORDERS_DB_RUNTIME_SIDE", "baseline").strip()
    if not database or not user:
        raise ValueError("ORDERS_DB_NAME and ORDERS_DB_USER are required when ORDERS_DB_HOST is set")
    if runtime_side not in ("baseline", "candidate"):
        raise ValueError("ORDERS_DB_RUNTIME_SIDE must be 'baseline' or 'candidate'")
    return {
        "host": host,
        "port": port,
        "database": database,
        "user": user,
        "password": password,
        "runtime_side": runtime_side,
    }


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

        # Side-effect mode and idempotency headers are intentionally stateless unless ORDERS_DB_HOST is set.
        total_cents = quantity * unit_price_cents
        if _DB_CONFIG is not None:
            try:
                _pg_insert_order(
                    _DB_CONFIG,
                    resolved_order_id,
                    sku,
                    quantity,
                    total_cents,
                    "confirmed",
                    trace_key,
                )
            except (OSError, ValueError, RuntimeError):
                self._send_json(
                    500,
                    {"error": "db_write_failed", "code": "DB_WRITE_FAILED"},
                    trace_key,
                )
                return
        total = round(total_cents / 100.0, 2)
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
    global _DB_CONFIG
    host = os.environ.get("ORDERS_HOST", "127.0.0.1").strip() or "127.0.0.1"
    try:
        port = _parse_port(os.environ.get("ORDERS_PORT", "8081").strip())
        _DB_CONFIG = _load_db_config()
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
