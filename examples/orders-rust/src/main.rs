// Synthetic benchmark fixture ONLY — NOT for production use.
//
// Zero-dependency Rust HTTP candidate orders service for DriftGuard end-to-end
// verification. Serves deterministic synthetic order data with zero PII and
// startup-only fault injection controlled exclusively via ORDERS_FAULT_MODE.

mod pg;

use std::collections::HashSet;
use std::env;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const SERVICE_NAME: &str = "orders-rust";
const CREATED_AT_ISO: &str = "2026-01-01T00:00:00Z";
const MAX_CONCURRENT_REQUESTS: usize = 64;
const MAX_REQUEST_LINE_BYTES: usize = 2048;
const MAX_TOTAL_HEADER_BYTES: usize = 16_384;
const MAX_HEADER_COUNT: usize = 64;
const MAX_BODY_BYTES: usize = 65_536;
const DEFAULT_HANG_MS: u64 = 2_000;
const MAX_HANG_MS: u64 = 10_000;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const READ_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FaultMode {
    Healthy,
    RoundingDrift,
    Http500Spike,
    // HTTP behavior matches Healthy; candidate persists total_cents + 1 to its PostgreSQL DB.
    DbRowMismatch,
    CandidateHang,
}

impl FaultMode {
    fn from_env_value(raw: &str) -> Result<Self, String> {
        match raw {
            "healthy" => Ok(FaultMode::Healthy),
            "rounding_drift" => Ok(FaultMode::RoundingDrift),
            "http_500_spike" => Ok(FaultMode::Http500Spike),
            "db_row_mismatch" => Ok(FaultMode::DbRowMismatch),
            "candidate_hang" => Ok(FaultMode::CandidateHang),
            _ => Err(
                "invalid ORDERS_FAULT_MODE: must be one of healthy, rounding_drift, http_500_spike, db_row_mismatch, candidate_hang"
                    .to_string(),
            ),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            FaultMode::Healthy => "healthy",
            FaultMode::RoundingDrift => "rounding_drift",
            FaultMode::Http500Spike => "http_500_spike",
            FaultMode::DbRowMismatch => "db_row_mismatch",
            FaultMode::CandidateHang => "candidate_hang",
        }
    }
}

#[derive(Clone)]
struct AppConfig {
    fault_mode: FaultMode,
    hang_ms: u64,
    db: Option<pg::PgConfig>,
}

struct ConcurrencyGuard {
    counter: Arc<AtomicUsize>,
}

impl ConcurrencyGuard {
    fn try_acquire(counter: Arc<AtomicUsize>) -> Option<Self> {
        let mut current = counter.load(Ordering::Relaxed);
        loop {
            if current >= MAX_CONCURRENT_REQUESTS {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Self { counter }),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ConcurrencyGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct ParsedRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

enum ParseError {
    BadRequest(&'static str),
    PayloadTooLarge(&'static str),
    HeadersTooLarge(&'static str),
    RequestUriTooLong(&'static str),
    Io,
}

fn is_valid_id(value: &str) -> bool {
    let len = value.len();
    if len == 0 || len > 64 {
        return false;
    }
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn is_valid_trace_key(value: &str) -> bool {
    let len = value.len();
    if len < 16 || len > 128 {
        return false;
    }
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b':' || b == b'-')
}

fn is_valid_header_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    name.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    })
}

fn is_digits_canonical(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if s == "0" {
        return true;
    }
    let bytes = s.as_bytes();
    if bytes[0] == b'0' {
        return false;
    }
    bytes.iter().all(|b| b.is_ascii_digit())
}

fn fnv1a_32(text: &str) -> u32 {
    let mut value: u32 = 0x811C_9DC5;
    for byte in text.bytes() {
        value ^= u32::from(byte);
        value = value.wrapping_mul(0x0100_0193);
    }
    value
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7F => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn format_total(total_cents: u64, fault_mode: FaultMode) -> String {
    if fault_mode == FaultMode::RoundingDrift {
        let rounded = ((total_cents as f64) / 100.0).round() as i64;
        format!("{rounded}.0")
    } else {
        let dollars = total_cents / 100;
        let cents = total_cents % 100;
        if cents == 0 {
            format!("{dollars}.0")
        } else {
            format!("{dollars}.{cents:02}")
        }
    }
}

fn build_order_json(
    order_id: &str,
    sku: &str,
    quantity: u64,
    total_cents: u64,
    fault_mode: FaultMode,
) -> String {
    let escaped_order_id = json_escape(order_id);
    let escaped_sku = json_escape(sku);
    let total_str = format_total(total_cents, fault_mode);
    format!(
        "{{\"orderId\":\"{escaped_order_id}\",\"sku\":\"{escaped_sku}\",\"quantity\":{quantity},\"total\":{total_str},\"currency\":\"USD\",\"status\":\"confirmed\",\"createdAt\":\"{CREATED_AT_ISO}\"}}"
    )
}

fn build_deterministic_order(order_id: &str, fault_mode: FaultMode) -> String {
    let h = u64::from(fnv1a_32(order_id));
    let sku = format!("SKU-{}", (h % 900) + 100);
    let quantity = (h % 5) + 1;
    let unit_price_cents = ((h % 19) + 1) * 1000 + 37;
    let total_cents = quantity * unit_price_cents;
    build_order_json(order_id, &sku, quantity, total_cents, fault_mode)
}

fn read_crlf_line(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    max_len: usize,
    deadline: Instant,
) -> Result<Vec<u8>, ParseError> {
    let mut temp = [0u8; 1024];

    loop {
        if Instant::now() > deadline {
            return Err(ParseError::Io);
        }

        if let Some(lf_pos) = buf.iter().position(|&b| b == b'\n') {
            if lf_pos == 0 || buf[lf_pos - 1] != b'\r' {
                return Err(ParseError::BadRequest("bare_lf"));
            }
            if buf[..lf_pos - 1].contains(&b'\r') {
                return Err(ParseError::BadRequest("bare_cr"));
            }
            if lf_pos - 1 > max_len {
                return Err(ParseError::HeadersTooLarge("line_too_long"));
            }
            let line = buf[..lf_pos - 1].to_vec();
            buf.drain(..=lf_pos);
            return Ok(line);
        }

        if buf.contains(&b'\r') && buf.len() > 1 {
            // Check for bare CR followed by any byte other than LF.
            for idx in 0..buf.len().saturating_sub(1) {
                if buf[idx] == b'\r' && buf[idx + 1] != b'\n' {
                    return Err(ParseError::BadRequest("bare_cr"));
                }
            }
        }

        if buf.len() > max_len + 2 {
            return Err(ParseError::HeadersTooLarge("line_too_long"));
        }

        let n = match stream.read(&mut temp) {
            Ok(0) => return Err(ParseError::Io),
            Ok(count) => count,
            Err(_) => return Err(ParseError::Io),
        };
        buf.extend_from_slice(&temp[..n]);
    }
}

fn read_request(stream: &mut TcpStream) -> Result<ParsedRequest, ParseError> {
    let deadline = Instant::now() + READ_DEADLINE;
    let mut leftover: Vec<u8> = Vec::new();

    let raw_req_line = match read_crlf_line(stream, &mut leftover, MAX_REQUEST_LINE_BYTES, deadline)
    {
        Ok(line) => line,
        Err(ParseError::HeadersTooLarge(_)) => {
            return Err(ParseError::RequestUriTooLong("request_line_too_long"));
        }
        Err(other) => return Err(other),
    };

    let req_line = std::str::from_utf8(&raw_req_line)
        .map_err(|_| ParseError::BadRequest("invalid_request_line_utf8"))?;
    if req_line
        .bytes()
        .any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(ParseError::BadRequest("control_char_in_request_line"));
    }

    let parts: Vec<&str> = req_line.split(' ').collect();
    if parts.len() != 3 {
        return Err(ParseError::BadRequest("malformed_request_line"));
    }
    let method = parts[0];
    let target = parts[1];
    let version = parts[2];

    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(ParseError::BadRequest("invalid_method"));
    }
    if !target.starts_with('/') {
        return Err(ParseError::BadRequest("invalid_target"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(ParseError::BadRequest("unsupported_http_version"));
    }

    let path = target
        .split('?')
        .next()
        .unwrap_or("")
        .split('#')
        .next()
        .unwrap_or("")
        .to_string();

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut total_header_bytes: usize = 0;

    loop {
        let line_bytes = read_crlf_line(
            stream,
            &mut leftover,
            MAX_TOTAL_HEADER_BYTES.saturating_sub(total_header_bytes),
            deadline,
        )?;
        if line_bytes.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADER_COUNT {
            return Err(ParseError::HeadersTooLarge("too_many_headers"));
        }
        total_header_bytes = total_header_bytes.saturating_add(line_bytes.len() + 2);
        if total_header_bytes > MAX_TOTAL_HEADER_BYTES {
            return Err(ParseError::HeadersTooLarge("headers_too_large"));
        }

        let line = std::str::from_utf8(&line_bytes)
            .map_err(|_| ParseError::BadRequest("invalid_header_utf8"))?;
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(ParseError::BadRequest("obs_fold_rejected"));
        }
        let colon = line
            .find(':')
            .ok_or(ParseError::BadRequest("missing_header_colon"))?;
        let name = &line[..colon];
        if !is_valid_header_name(name) {
            return Err(ParseError::BadRequest("invalid_header_name"));
        }
        let raw_value = &line[colon + 1..];
        if raw_value
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7F)
        {
            return Err(ParseError::BadRequest("control_char_in_header_value"));
        }
        let value = raw_value.trim_matches(|c| c == ' ' || c == '\t');
        headers.push((name.to_ascii_lowercase(), value.to_string()));
    }

    let mut content_length: Option<usize> = None;
    for (name, value) in &headers {
        if name == "transfer-encoding" {
            return Err(ParseError::BadRequest("transfer_encoding_rejected"));
        }
        if name == "content-length" {
            if content_length.is_some() {
                return Err(ParseError::BadRequest("duplicate_content_length"));
            }
            if !is_digits_canonical(value) {
                return Err(ParseError::BadRequest("invalid_content_length"));
            }
            let parsed = value
                .parse::<usize>()
                .map_err(|_| ParseError::PayloadTooLarge("content_length_overflow"))?;
            if parsed > MAX_BODY_BYTES {
                return Err(ParseError::PayloadTooLarge("body_too_large"));
            }
            content_length = Some(parsed);
        }
    }

    let body_len = content_length.unwrap_or(0);
    let mut body = Vec::with_capacity(body_len);
    if body_len > 0 {
        let take_from_leftover = body_len.min(leftover.len());
        body.extend_from_slice(&leftover[..take_from_leftover]);
        leftover.drain(..take_from_leftover);

        let mut temp = [0u8; 4096];
        while body.len() < body_len {
            if Instant::now() > deadline {
                return Err(ParseError::Io);
            }
            let remaining = body_len - body.len();
            let to_read = remaining.min(temp.len());
            let n = match stream.read(&mut temp[..to_read]) {
                Ok(0) => return Err(ParseError::BadRequest("incomplete_body")),
                Ok(count) => count,
                Err(_) => return Err(ParseError::Io),
            };
            body.extend_from_slice(&temp[..n]);
        }
    }

    Ok(ParsedRequest {
        method: method.to_string(),
        path,
        headers,
        body,
    })
}

fn extract_trace_key(headers: &[(String, String)]) -> Option<&str> {
    let mut found: Option<&str> = None;
    for (name, value) in headers {
        if name == "x-driftguard-trace-key" {
            if found.is_some() {
                return None;
            }
            found = Some(value.as_str());
        }
    }
    found.filter(|k| is_valid_trace_key(k))
}

fn is_json_content_type(headers: &[(String, String)]) -> bool {
    let mut found: Option<&str> = None;
    for (name, value) in headers {
        if name == "content-type" {
            if found.is_some() {
                return false;
            }
            found = Some(value.as_str());
        }
    }
    match found {
        Some(raw) => {
            let media = raw.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
            media == "application/json"
        }
        None => false,
    }
}

fn write_json_response(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    body: &str,
    trace_key: Option<&str>,
) {
    let mut header = format!(
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(key) = trace_key {
        header.push_str("x-driftguard-trace-key: ");
        header.push_str(key);
        header.push_str("\r\n");
    }
    header.push_str("\r\n");
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

// Strict minimal JSON parser for POST /v1/orders payload.
struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        Some(b)
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.next().ok_or("truncated_unicode_escape")?;
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err("invalid_unicode_escape"),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        if self.next() != Some(b'"') {
            return Err("expected_string");
        }
        let mut out = String::new();
        while let Some(b) = self.next() {
            if out.len() > 256 {
                return Err("string_too_long");
            }
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next().ok_or("truncated_escape")?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDFFF).contains(&code) {
                                return Err("surrogate_rejected");
                            }
                            let ch = char::from_u32(u32::from(code))
                                .ok_or("invalid_unicode_scalar")?;
                            if (ch as u32) < 0x20 || (ch as u32) == 0x7F {
                                return Err("control_char_in_string");
                            }
                            out.push(ch);
                        }
                        _ => return Err("invalid_escape"),
                    }
                }
                c if c < 0x20 || c == 0x7F => return Err("control_char_in_string"),
                c if c < 0x80 => out.push(c as char),
                _ => {
                    // Reject non-ASCII control ambiguity; decode UTF-8 safely.
                    let start = self.pos - 1;
                    let remaining = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|_| "invalid_utf8")?;
                    let ch = remaining.chars().next().ok_or("invalid_utf8")?;
                    out.push(ch);
                    self.pos += ch.len_utf8() - 1;
                }
            }
        }
        Err("unterminated_string")
    }

    fn parse_uint(&mut self) -> Result<u64, &'static str> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            return Err("negative_integer_not_allowed");
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err("expected_integer");
        }
        if let Some(b) = self.peek() {
            if b == b'.' || b == b'e' || b == b'E' {
                return Err("expected_integer");
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid_number")?;
        if !is_digits_canonical(slice) {
            return Err("invalid_number_format");
        }
        slice.parse::<u64>().map_err(|_| "number_overflow")
    }
}

struct CreateOrderInput {
    sku: String,
    quantity: u64,
    unit_price_cents: u64,
    order_id: Option<String>,
}

fn parse_create_order_json(raw: &[u8]) -> Result<CreateOrderInput, &'static str> {
    let text = std::str::from_utf8(raw).map_err(|_| "invalid_utf8")?;
    let mut parser = JsonParser::new(text);
    parser.skip_ws();
    if parser.next() != Some(b'{') {
        return Err("body_must_be_object");
    }

    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut sku: Option<String> = None;
    let mut quantity: Option<u64> = None;
    let mut unit_price_cents: Option<u64> = None;
    let mut order_id: Option<String> = None;

    parser.skip_ws();
    if parser.peek() == Some(b'}') {
        parser.next();
    } else {
        loop {
            if seen_keys.len() >= 16 {
                return Err("too_many_fields");
            }
            parser.skip_ws();
            let key = parser.parse_string()?;
            if !seen_keys.insert(key.clone()) {
                return Err("duplicate_key");
            }
            parser.skip_ws();
            if parser.next() != Some(b':') {
                return Err("expected_colon");
            }
            parser.skip_ws();

            match key.as_str() {
                "sku" => {
                    sku = Some(parser.parse_string()?);
                }
                "quantity" => {
                    quantity = Some(parser.parse_uint()?);
                }
                "unitPriceCents" => {
                    unit_price_cents = Some(parser.parse_uint()?);
                }
                "orderId" => {
                    order_id = Some(parser.parse_string()?);
                }
                _ => return Err("unknown_field"),
            }

            parser.skip_ws();
            match parser.next() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err("expected_comma_or_brace"),
            }
        }
    }

    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing_data");
    }

    let resolved_sku = sku.ok_or("invalid_sku")?;
    if !is_valid_id(&resolved_sku) {
        return Err("invalid_sku");
    }
    let resolved_qty = quantity.ok_or("invalid_quantity")?;
    if !(1..=1000).contains(&resolved_qty) {
        return Err("invalid_quantity");
    }
    let resolved_price = unit_price_cents.ok_or("invalid_unit_price_cents")?;
    if !(1..=10_000_000).contains(&resolved_price) {
        return Err("invalid_unit_price_cents");
    }
    if let Some(ref id) = order_id {
        if !is_valid_id(id) {
            return Err("invalid_order_id");
        }
    }

    Ok(CreateOrderInput {
        sku: resolved_sku,
        quantity: resolved_qty,
        unit_price_cents: resolved_price,
        order_id,
    })
}

fn handle_connection(mut stream: TcpStream, config: &AppConfig) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let req = match read_request(&mut stream) {
        Ok(parsed) => parsed,
        Err(ParseError::PayloadTooLarge(code)) => {
            write_json_response(
                &mut stream,
                413,
                "Payload Too Large",
                &format!("{{\"error\":\"{code}\",\"code\":\"PAYLOAD_TOO_LARGE\"}}"),
                None,
            );
            return;
        }
        Err(ParseError::HeadersTooLarge(code)) => {
            write_json_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                &format!("{{\"error\":\"{code}\",\"code\":\"HEADERS_TOO_LARGE\"}}"),
                None,
            );
            return;
        }
        Err(ParseError::RequestUriTooLong(code)) => {
            write_json_response(
                &mut stream,
                414,
                "URI Too Long",
                &format!("{{\"error\":\"{code}\",\"code\":\"URI_TOO_LONG\"}}"),
                None,
            );
            return;
        }
        Err(ParseError::BadRequest(code)) => {
            write_json_response(
                &mut stream,
                400,
                "Bad Request",
                &format!("{{\"error\":\"{code}\",\"code\":\"BAD_REQUEST\"}}"),
                None,
            );
            return;
        }
        Err(ParseError::Io) => return,
    };

    let trace_key = extract_trace_key(&req.headers);

    if req.path == "/healthz" {
        if req.method != "GET" {
            write_json_response(
                &mut stream,
                405,
                "Method Not Allowed",
                "{\"error\":\"method_not_allowed\",\"code\":\"METHOD_NOT_ALLOWED\"}",
                trace_key,
            );
            return;
        }
        write_json_response(
            &mut stream,
            200,
            "OK",
            &format!("{{\"status\":\"ok\",\"service\":\"{SERVICE_NAME}\"}}"),
            trace_key,
        );
        return;
    }

    if let Some(order_id) = req.path.strip_prefix("/v1/orders/") {
        if req.method != "GET" {
            write_json_response(
                &mut stream,
                405,
                "Method Not Allowed",
                "{\"error\":\"method_not_allowed\",\"code\":\"METHOD_NOT_ALLOWED\"}",
                trace_key,
            );
            return;
        }
        if !is_valid_id(order_id) {
            write_json_response(
                &mut stream,
                400,
                "Bad Request",
                "{\"error\":\"invalid_order_id\",\"code\":\"BAD_REQUEST\"}",
                trace_key,
            );
            return;
        }
        if config.fault_mode == FaultMode::CandidateHang {
            thread::sleep(Duration::from_millis(config.hang_ms));
        }
        if config.fault_mode == FaultMode::Http500Spike {
            write_json_response(
                &mut stream,
                500,
                "Internal Server Error",
                "{\"error\":\"candidate_fault\",\"code\":\"INTERNAL_ERROR\"}",
                trace_key,
            );
            return;
        }
        let body = build_deterministic_order(order_id, config.fault_mode);
        write_json_response(&mut stream, 200, "OK", &body, trace_key);
        return;
    }

    if req.path == "/v1/orders" {
        if req.method != "POST" {
            write_json_response(
                &mut stream,
                405,
                "Method Not Allowed",
                "{\"error\":\"method_not_allowed\",\"code\":\"METHOD_NOT_ALLOWED\"}",
                trace_key,
            );
            return;
        }
        if req.body.is_empty() {
            write_json_response(
                &mut stream,
                400,
                "Bad Request",
                "{\"error\":\"empty_body\",\"code\":\"BAD_REQUEST\"}",
                trace_key,
            );
            return;
        }
        if !is_json_content_type(&req.headers) {
            write_json_response(
                &mut stream,
                415,
                "Unsupported Media Type",
                "{\"error\":\"unsupported_media_type\",\"code\":\"UNSUPPORTED_MEDIA_TYPE\"}",
                trace_key,
            );
            return;
        }
        let input = match parse_create_order_json(&req.body) {
            Ok(parsed) => parsed,
            Err(code) => {
                write_json_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    &format!("{{\"error\":\"{code}\",\"code\":\"BAD_REQUEST\"}}"),
                    trace_key,
                );
                return;
            }
        };
        if config.fault_mode == FaultMode::CandidateHang {
            thread::sleep(Duration::from_millis(config.hang_ms));
        }
        if config.fault_mode == FaultMode::Http500Spike {
            write_json_response(
                &mut stream,
                500,
                "Internal Server Error",
                "{\"error\":\"candidate_fault\",\"code\":\"INTERNAL_ERROR\"}",
                trace_key,
            );
            return;
        }
        let resolved_order_id = match input.order_id {
            Some(id) => id,
            None => {
                let seed = format!(
                    "{}:{}:{}",
                    input.sku, input.quantity, input.unit_price_cents
                );
                format!("ord-{:08x}", fnv1a_32(&seed))
            }
        };
        let total_cents = input.quantity * input.unit_price_cents;
        if let Some(ref db_cfg) = config.db {
            let persisted_total_cents = if config.fault_mode == FaultMode::DbRowMismatch {
                total_cents.saturating_add(1)
            } else {
                total_cents
            };
            let order_insert = pg::OrderInsert {
                order_id: &resolved_order_id,
                sku: &input.sku,
                quantity: input.quantity,
                total_cents: persisted_total_cents,
                status: "confirmed",
                trace_key,
            };
            if let Err(code) = pg::insert_order(db_cfg, &order_insert) {
                write_json_response(
                    &mut stream,
                    500,
                    "Internal Server Error",
                    &format!("{{\"error\":\"{code}\",\"code\":\"DB_WRITE_FAILED\"}}"),
                    trace_key,
                );
                return;
            }
        }
        let body = build_order_json(
            &resolved_order_id,
            &input.sku,
            input.quantity,
            total_cents,
            config.fault_mode,
        );
        write_json_response(&mut stream, 201, "Created", &body, trace_key);
        return;
    }

    write_json_response(
        &mut stream,
        404,
        "Not Found",
        "{\"error\":\"not_found\",\"code\":\"NOT_FOUND\"}",
        trace_key,
    );
}

fn load_config() -> Result<(String, u16, AppConfig), String> {
    let host = env::var("ORDERS_HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
    let host = host.trim().to_string();
    if host.is_empty() {
        return Err("ORDERS_HOST must not be empty".to_string());
    }

    let port_raw = env::var("ORDERS_PORT").unwrap_or_else(|_| "8082".to_string());
    let port_trimmed = port_raw.trim();
    if !is_digits_canonical(port_trimmed) {
        return Err("ORDERS_PORT must be an integer between 1 and 65535".to_string());
    }
    let port = port_trimmed
        .parse::<u16>()
        .map_err(|_| "ORDERS_PORT must be an integer between 1 and 65535".to_string())?;
    if port == 0 {
        return Err("ORDERS_PORT must be an integer between 1 and 65535".to_string());
    }

    let mode_raw = env::var("ORDERS_FAULT_MODE").unwrap_or_else(|_| "healthy".to_string());
    let fault_mode = FaultMode::from_env_value(mode_raw.trim())?;

    let hang_ms = match env::var("ORDERS_HANG_MS") {
        Ok(raw) => {
            let trimmed = raw.trim();
            if !is_digits_canonical(trimmed) {
                return Err("ORDERS_HANG_MS must be an integer between 0 and 10000".to_string());
            }
            let parsed = trimmed
                .parse::<u64>()
                .map_err(|_| "ORDERS_HANG_MS must be an integer between 0 and 10000".to_string())?;
            if parsed > MAX_HANG_MS {
                return Err(format!("ORDERS_HANG_MS must not exceed {MAX_HANG_MS}"));
            }
            parsed
        }
        Err(_) => DEFAULT_HANG_MS,
    };

    let db = match env::var("ORDERS_DB_HOST") {
        Ok(raw_host) => {
            let host = raw_host.trim().to_string();
            if host.is_empty() {
                None
            } else {
                let port_raw = env::var("ORDERS_DB_PORT").unwrap_or_else(|_| "5432".to_string());
                let port_trimmed = port_raw.trim();
                if !is_digits_canonical(port_trimmed) {
                    return Err("ORDERS_DB_PORT must be an integer between 1 and 65535".to_string());
                }
                let port = port_trimmed
                    .parse::<u16>()
                    .map_err(|_| "ORDERS_DB_PORT must be an integer between 1 and 65535".to_string())?;
                if port == 0 {
                    return Err("ORDERS_DB_PORT must be an integer between 1 and 65535".to_string());
                }
                let database = env::var("ORDERS_DB_NAME").unwrap_or_default().trim().to_string();
                let user = env::var("ORDERS_DB_USER").unwrap_or_else(|_| "postgres".to_string()).trim().to_string();
                let password = env::var("ORDERS_DB_PASSWORD").unwrap_or_default();
                let runtime_side = env::var("ORDERS_DB_RUNTIME_SIDE")
                    .unwrap_or_else(|_| "candidate".to_string())
                    .trim()
                    .to_string();
                if database.is_empty() || user.is_empty() {
                    return Err("ORDERS_DB_NAME and ORDERS_DB_USER are required when ORDERS_DB_HOST is set".to_string());
                }
                if runtime_side != "baseline" && runtime_side != "candidate" {
                    return Err("ORDERS_DB_RUNTIME_SIDE must be 'baseline' or 'candidate'".to_string());
                }
                Some(pg::PgConfig {
                    host,
                    port,
                    database,
                    user,
                    password,
                    runtime_side,
                })
            }
        }
        Err(_) => None,
    };

    Ok((
        host,
        port,
        AppConfig {
            fault_mode,
            hang_ms,
            db,
        },
    ))
}

fn main() {
    let (host, port, config) = match load_config() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };

    let bind_addr = format!("{host}:{port}");
    let listener = match TcpListener::bind(&bind_addr) {
        Ok(l) => l,
        Err(err) => {
            eprintln!("failed to bind {bind_addr}: {err}");
            std::process::exit(1);
        }
    };

    println!(
        "{SERVICE_NAME} listening on {bind_addr} fault_mode={}",
        config.fault_mode.as_str()
    );
    let _ = io::stdout().flush();

    let active_requests = Arc::new(AtomicUsize::new(0));
    let shared_config = Arc::new(config);

    for incoming in listener.incoming() {
        let mut stream = match incoming {
            Ok(s) => s,
            Err(_) => continue,
        };

        let guard = match ConcurrencyGuard::try_acquire(Arc::clone(&active_requests)) {
            Some(g) => g,
            None => {
                let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                write_json_response(
                    &mut stream,
                    503,
                    "Service Unavailable",
                    "{\"error\":\"service_busy\",\"code\":\"OVERLOADED\"}",
                    None,
                );
                continue;
            }
        };

        let cfg_clone = Arc::clone(&shared_config);
        thread::spawn(move || {
            let _hold = guard;
            handle_connection(stream, &cfg_clone);
        });
    }
}
