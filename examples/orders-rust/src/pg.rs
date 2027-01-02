// Minimal zero-dependency PostgreSQL v3 wire-protocol client (SCRAM-SHA-256 +
// parameterized Parse/Bind/Execute) strictly for synthetic demo fixture use.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PG_PROTOCOL_V3: u32 = 196_608;
const PG_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PG_MESSAGE_BYTES: usize = 65_536;
const MAX_SCRAM_ITERATIONS: u32 = 100_000;

#[derive(Clone)]
pub struct PgConfig {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub user: String,
    pub password: String,
    pub runtime_side: String,
}

pub struct OrderInsert<'a> {
    pub order_id: &'a str,
    pub sku: &'a str,
    pub quantity: u64,
    pub total_cents: u64,
    pub status: &'a str,
    pub trace_key: Option<&'a str>,
}

// ---------------------------------------------------------------------------
// Minimal SHA-256, HMAC-SHA-256, PBKDF2-HMAC-SHA-256, and Base64 (FIPS 180-4)
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let digest = sha256(key);
        k[..32].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }

    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

fn pbkdf2_hmac_sha256_32(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut block = Vec::with_capacity(salt.len() + 4);
    block.extend_from_slice(salt);
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &block);
    let mut result = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for j in 0..32 {
            result[j] ^= u[j];
        }
    }
    result
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = u32::from(input[i]);
        let b1 = if i + 1 < input.len() {
            u32::from(input[i + 1])
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            u32::from(input[i + 2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((n >> 18) & 63) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if i + 1 < input.len() {
            B64_TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if i + 2 < input.len() {
            B64_TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
        i += 3;
    }
    out
}

fn b64_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some(u32::from(b - b'A')),
        b'a'..=b'z' => Some(u32::from(b - b'a' + 26)),
        b'0'..=b'9' => Some(u32::from(b - b'0' + 52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err("invalid_base64_length");
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.chunks_exact(4) {
        let a = b64_val(chunk[0]).ok_or("invalid_base64_char")?;
        let b = b64_val(chunk[1]).ok_or("invalid_base64_char")?;
        let c = if chunk[2] == b'=' {
            None
        } else {
            Some(b64_val(chunk[2]).ok_or("invalid_base64_char")?)
        };
        let d = if chunk[3] == b'=' {
            None
        } else {
            Some(b64_val(chunk[3]).ok_or("invalid_base64_char")?)
        };
        out.push(((a << 2) | (b >> 4)) as u8);
        if let Some(cv) = c {
            out.push((((b & 0x0f) << 4) | (cv >> 2)) as u8);
            if let Some(dv) = d {
                out.push((((cv & 0x03) << 6) | dv) as u8);
            }
        }
    }
    Ok(out)
}

fn generate_client_nonce() -> String {
    let mut buf = [0u8; 18];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    } else {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = ((nanos >> ((i % 16) * 8)) ^ ((i as u128).wrapping_mul(37))) as u8;
        }
    }
    base64_encode(&buf)
}

// ---------------------------------------------------------------------------
// PostgreSQL v3 framing & SCRAM-SHA-256 authentication
// ---------------------------------------------------------------------------

fn read_message(stream: &mut TcpStream) -> Result<(u8, Vec<u8>), &'static str> {
    let mut header = [0u8; 5];
    stream
        .read_exact(&mut header)
        .map_err(|_| "pg_read_header_failed")?;
    let msg_type = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len < 4 || len > MAX_PG_MESSAGE_BYTES {
        return Err("pg_invalid_message_length");
    }
    let mut payload = vec![0u8; len - 4];
    if !payload.is_empty() {
        stream
            .read_exact(&mut payload)
            .map_err(|_| "pg_read_payload_failed")?;
    }
    Ok((msg_type, payload))
}

fn write_typed_message(stream: &mut TcpStream, msg_type: u8, payload: &[u8]) -> Result<(), &'static str> {
    let total_len = (payload.len() + 4) as u32;
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.push(msg_type);
    buf.extend_from_slice(&total_len.to_be_bytes());
    buf.extend_from_slice(payload);
    stream.write_all(&buf).map_err(|_| "pg_write_failed")
}

fn send_startup(stream: &mut TcpStream, user: &str, database: &str) -> Result<(), &'static str> {
    let mut body = Vec::new();
    body.extend_from_slice(&PG_PROTOCOL_V3.to_be_bytes());
    body.extend_from_slice(b"user\0");
    body.extend_from_slice(user.as_bytes());
    body.push(0);
    body.extend_from_slice(b"database\0");
    body.extend_from_slice(database.as_bytes());
    body.push(0);
    body.extend_from_slice(b"application_name\0orders-rust-demo\0");
    body.push(0);

    let total_len = (body.len() + 4) as u32;
    let mut frame = Vec::with_capacity(body.len() + 4);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&body);
    stream.write_all(&frame).map_err(|_| "pg_startup_write_failed")
}

fn parse_scram_attrs(input: &str) -> Vec<(&str, &str)> {
    input
        .split(',')
        .filter_map(|part| part.split_once('='))
        .collect()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn authenticate(stream: &mut TcpStream, cfg: &PgConfig) -> Result<(), &'static str> {
    let mut client_nonce = String::new();
    let mut client_first_bare = String::new();
    let mut expected_server_sig: Option<[u8; 32]> = None;

    loop {
        let (msg_type, payload) = read_message(stream)?;
        match msg_type {
            b'R' => {
                if payload.len() < 4 {
                    return Err("pg_auth_truncated");
                }
                let code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                match code {
                    0 => continue, // AuthenticationOk
                    3 => {
                        // Cleartext password fallback (if explicitly configured on local test DB).
                        let mut pw = Vec::with_capacity(cfg.password.len() + 1);
                        pw.extend_from_slice(cfg.password.as_bytes());
                        pw.push(0);
                        write_typed_message(stream, b'p', &pw)?;
                    }
                    10 => {
                        // AuthenticationSASL
                        let mechs = std::str::from_utf8(&payload[4..])
                            .map_err(|_| "pg_sasl_utf8_invalid")?;
                        if !mechs.split('\0').any(|m| m == "SCRAM-SHA-256") {
                            return Err("pg_scram_not_offered");
                        }
                        client_nonce = generate_client_nonce();
                        client_first_bare = format!("n=,r={client_nonce}");
                        let client_first = format!("n,,{client_first_bare}");
                        let mut sasl = Vec::new();
                        sasl.extend_from_slice(b"SCRAM-SHA-256\0");
                        sasl.extend_from_slice(&(client_first.len() as u32).to_be_bytes());
                        sasl.extend_from_slice(client_first.as_bytes());
                        write_typed_message(stream, b'p', &sasl)?;
                    }
                    11 => {
                        // AuthenticationSASLContinue
                        let server_first = std::str::from_utf8(&payload[4..])
                            .map_err(|_| "pg_scram_server_first_utf8")?;
                        let attrs = parse_scram_attrs(server_first);
                        let server_nonce = attrs
                            .iter()
                            .find(|(k, _)| *k == "r")
                            .map(|(_, v)| *v)
                            .ok_or("pg_scram_missing_nonce")?;
                        let salt_b64 = attrs
                            .iter()
                            .find(|(k, _)| *k == "s")
                            .map(|(_, v)| *v)
                            .ok_or("pg_scram_missing_salt")?;
                        let iter_str = attrs
                            .iter()
                            .find(|(k, _)| *k == "i")
                            .map(|(_, v)| *v)
                            .ok_or("pg_scram_missing_iter")?;
                        if !server_nonce.starts_with(&client_nonce) {
                            return Err("pg_scram_nonce_mismatch");
                        }
                        let iterations = iter_str
                            .parse::<u32>()
                            .map_err(|_| "pg_scram_invalid_iter")?;
                        if iterations == 0 || iterations > MAX_SCRAM_ITERATIONS {
                            return Err("pg_scram_iter_out_of_range");
                        }
                        let salt = base64_decode(salt_b64)?;
                        let salted_pw =
                            pbkdf2_hmac_sha256_32(cfg.password.as_bytes(), &salt, iterations);
                        let client_key = hmac_sha256(&salted_pw, b"Client Key");
                        let stored_key = sha256(&client_key);
                        let client_final_without_proof = format!("c=biws,r={server_nonce}");
                        let auth_msg = format!(
                            "{client_first_bare},{server_first},{client_final_without_proof}"
                        );
                        let client_sig = hmac_sha256(&stored_key, auth_msg.as_bytes());
                        let mut proof = [0u8; 32];
                        for i in 0..32 {
                            proof[i] = client_key[i] ^ client_sig[i];
                        }
                        let server_key = hmac_sha256(&salted_pw, b"Server Key");
                        expected_server_sig = Some(hmac_sha256(&server_key, auth_msg.as_bytes()));
                        let client_final =
                            format!("{client_final_without_proof},p={}", base64_encode(&proof));
                        write_typed_message(stream, b'p', client_final.as_bytes())?;
                    }
                    12 => {
                        // AuthenticationSASLFinal
                        let server_final = std::str::from_utf8(&payload[4..])
                            .map_err(|_| "pg_scram_server_final_utf8")?;
                        let attrs = parse_scram_attrs(server_final);
                        let sig_b64 = attrs
                            .iter()
                            .find(|(k, _)| *k == "v")
                            .map(|(_, v)| *v)
                            .ok_or("pg_scram_missing_server_sig")?;
                        let actual_sig = base64_decode(sig_b64)?;
                        let expected = expected_server_sig.ok_or("pg_scram_unexpected_final")?;
                        if !constant_time_eq(&actual_sig, &expected) {
                            return Err("pg_scram_server_sig_mismatch");
                        }
                    }
                    _ => return Err("pg_unsupported_auth_method"),
                }
            }
            b'S' | b'K' | b'N' => continue, // ParameterStatus, BackendKeyData, NoticeResponse
            b'Z' => return Ok(()),          // ReadyForQuery
            b'E' => return Err("pg_auth_error"),
            _ => continue,
        }
    }
}

fn execute_parameterized(
    stream: &mut TcpStream,
    sql: &str,
    params: &[&str],
) -> Result<(), &'static str> {
    // Parse
    let mut parse = Vec::with_capacity(sql.len() + 8);
    parse.push(0); // unnamed statement
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&0u16.to_be_bytes()); // let PG infer parameter types
    write_typed_message(stream, b'P', &parse)?;

    // Bind (text format for all parameters and results)
    let mut bind = Vec::new();
    bind.push(0); // unnamed portal
    bind.push(0); // unnamed statement
    bind.extend_from_slice(&0u16.to_be_bytes()); // parameter format count (0 = text)
    bind.extend_from_slice(&(params.len() as u16).to_be_bytes());
    for param in params {
        bind.extend_from_slice(&(param.len() as u32).to_be_bytes());
        bind.extend_from_slice(param.as_bytes());
    }
    bind.extend_from_slice(&0u16.to_be_bytes()); // result format count (0 = text)
    write_typed_message(stream, b'B', &bind)?;

    // Execute
    let mut exec = Vec::with_capacity(5);
    exec.push(0); // unnamed portal
    exec.extend_from_slice(&0u32.to_be_bytes()); // unlimited rows
    write_typed_message(stream, b'E', &exec)?;

    // Sync
    write_typed_message(stream, b'S', &[])?;
    stream.flush().map_err(|_| "pg_flush_failed")?;

    let mut saw_error = false;
    loop {
        let (msg_type, _payload) = read_message(stream)?;
        match msg_type {
            b'E' => saw_error = true,
            b'Z' => {
                return if saw_error {
                    Err("pg_query_failed")
                } else {
                    Ok(())
                };
            }
            _ => continue,
        }
    }
}

pub fn insert_order(cfg: &PgConfig, order: &OrderInsert<'_>) -> Result<(), &'static str> {
    let addr = format!("{}:{}", cfg.host, cfg.port);
    let sock_addr = addr
        .to_socket_addrs()
        .map_err(|_| "pg_resolve_failed")?
        .next()
        .ok_or("pg_no_address")?;
    let mut stream =
        TcpStream::connect_timeout(&sock_addr, PG_IO_TIMEOUT).map_err(|_| "pg_connect_failed")?;
    let _ = stream.set_read_timeout(Some(PG_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(PG_IO_TIMEOUT));

    send_startup(&mut stream, &cfg.user, &cfg.database)?;
    authenticate(&mut stream, cfg)?;

    let qty_str = order.quantity.to_string();
    let total_str = order.total_cents.to_string();

    let tx_result = (|| -> Result<(), &'static str> {
        execute_parameterized(&mut stream, "BEGIN", &[])?;
        if let Some(trace_key) = order.trace_key {
            execute_parameterized(
                &mut stream,
                "SELECT pg_catalog.set_config('driftguard.trace_key', $1, true)",
                &[trace_key],
            )?;
        }
        execute_parameterized(
            &mut stream,
            "SELECT pg_catalog.set_config('driftguard.runtime_side', $1, true)",
            &[&cfg.runtime_side],
        )?;
        execute_parameterized(
            &mut stream,
            "INSERT INTO public.orders (order_id, sku, quantity, total_cents, status) VALUES ($1, $2, $3::int, $4::int, $5)",
            &[order.order_id, order.sku, &qty_str, &total_str, order.status],
        )?;
        execute_parameterized(&mut stream, "COMMIT", &[])?;
        Ok(())
    })();

    if tx_result.is_err() {
        let _ = execute_parameterized(&mut stream, "ROLLBACK", &[]);
    }
    let _ = write_typed_message(&mut stream, b'X', &[]);
    let _ = stream.flush();
    tx_result
}
