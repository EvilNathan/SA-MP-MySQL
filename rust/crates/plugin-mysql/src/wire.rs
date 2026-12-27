//! Klien wire-protocol MySQL/MariaDB (teks) — clean-room dari dokumentasi
//! publik protokol MySQL (dev.mysql.com/doc/internals) dan MariaDB KB.
//! Source C++ plugin asli tidak dibaca; hanya `pawn/a_mysql.inc` untuk API.
//!
//! Cakupan: TCP, handshake v10, login `mysql_native_password` +
//! `caching_sha2_password` (fast path), auth-switch, COM_QUERY / COM_PING /
//! COM_QUIT / COM_INIT_DB, result set teks (definisi kolom, baris, EOF/OK,
//! affected rows, insert id, warning count, multi-result), paket ERR
//! (code/message/sqlstate), length-encoded int/string, capability flags,
//! charset, escape string. SHA-1 dan SHA-256 ditulis murni di file ini
//! (tanpa dependensi) dan diuji terhadap vektor FIPS 180-4.
//!
//! Batas yang disengaja (lihat QA-LEDGER.md): tanpa TLS/SSL, tanpa prepared
//! statement biner (COM_STMT_*), tanpa `caching_sha2_password` full-auth
//! (RSA/clear-password), tanpa `sha256_password`, tanpa LOAD DATA LOCAL
//! INFILE, tanpa kompresi protokol, tanpa koneksi socket Unix/named pipe.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Capability flags (dokumentasi protokol: CLIENT_*)
// ---------------------------------------------------------------------------
pub mod cap {
    pub const LONG_PASSWORD: u32 = 0x0000_0001;
    pub const FOUND_ROWS: u32 = 0x0000_0002;
    pub const LONG_FLAG: u32 = 0x0000_0004;
    pub const CONNECT_WITH_DB: u32 = 0x0000_0008;
    pub const PROTOCOL_41: u32 = 0x0000_0200;
    pub const TRANSACTIONS: u32 = 0x0000_2000;
    pub const SECURE_CONNECTION: u32 = 0x0000_8000;
    pub const MULTI_STATEMENTS: u32 = 0x0001_0000;
    pub const MULTI_RESULTS: u32 = 0x0002_0000;
    pub const PLUGIN_AUTH: u32 = 0x0008_0000;
    pub const CONNECT_ATTRS: u32 = 0x0010_0000;
    pub const PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 0x0020_0000;
    pub const DEPRECATE_EOF: u32 = 0x0100_0000;
    pub const SSL: u32 = 0x0000_0800;
}

/// Status flags server (SERVER_*).
pub mod status {
    pub const IN_TRANS: u16 = 0x0001;
    pub const AUTOCOMMIT: u16 = 0x0002;
    pub const MORE_RESULTS_EXISTS: u16 = 0x0008;
    pub const QUERY_NO_GOOD_INDEX_USED: u16 = 0x0010;
    pub const QUERY_NO_INDEX_USED: u16 = 0x0020;
    pub const CURSOR_EXISTS: u16 = 0x0040;
    pub const LAST_ROW_SENT: u16 = 0x0080;
    pub const DB_DROPPED: u16 = 0x0100;
    pub const NO_BACKSLASH_ESCAPES: u16 = 0x0200;
    pub const METADATA_CHANGED: u16 = 0x0400;
    pub const QUERY_WAS_SLOW: u16 = 0x0800;
    pub const PS_OUT_PARAMS: u16 = 0x1000;
    pub const IN_TRANS_READONLY: u16 = 0x2000;
    pub const SESSION_STATE_CHANGED: u16 = 0x4000;
}

const COM_QUIT: u8 = 0x01;
const COM_INIT_DB: u8 = 0x02;
const COM_QUERY: u8 = 0x03;
const COM_PING: u8 = 0x0e;

const MAX_PACKET_CHUNK: usize = 0x00ff_ffff; // 16 MiB - 1, batas satu paket fisik

// ---------------------------------------------------------------------------
// Error
// ---------------------------------------------------------------------------
#[derive(Debug)]
pub enum MysqlError {
    /// Kegagalan transport (connect/read/write/timeout).
    Io(io::Error),
    /// Paket ERR dari server.
    Server {
        code: u16,
        sqlstate: String,
        message: String,
    },
    /// Paket tidak sesuai protokol / urutan sequence salah / terpotong.
    Protocol(String),
    /// Fitur protokol di luar cakupan klien ini (TLS, full-auth, dll).
    Unsupported(String),
}

impl MysqlError {
    /// Kode error untuk `mysql_errno` / `OnQueryError` (0 bila bukan dari server;
    /// error transport dipetakan ke CR_SERVER_GONE_ERROR=2006 seperti klien C).
    pub fn errno(&self) -> u16 {
        match self {
            MysqlError::Server { code, .. } => *code,
            MysqlError::Io(_) => 2006,
            MysqlError::Protocol(_) => 2013,    // CR_SERVER_LOST
            MysqlError::Unsupported(_) => 2059, // CR_AUTH_PLUGIN_ERR-ish / client error
        }
    }
    pub fn sqlstate(&self) -> &str {
        match self {
            MysqlError::Server { sqlstate, .. } => sqlstate,
            _ => "HY000",
        }
    }
}

impl fmt::Display for MysqlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MysqlError::Io(e) => write!(f, "MySQL I/O error: {e}"),
            MysqlError::Server {
                code,
                sqlstate,
                message,
            } => write!(f, "MySQL error {code} ({sqlstate}): {message}"),
            MysqlError::Protocol(m) => write!(f, "MySQL protocol error: {m}"),
            MysqlError::Unsupported(m) => write!(f, "MySQL unsupported: {m}"),
        }
    }
}
impl std::error::Error for MysqlError {}
impl From<io::Error> for MysqlError {
    fn from(e: io::Error) -> Self {
        MysqlError::Io(e)
    }
}

fn proto<T>(msg: impl Into<String>) -> Result<T, MysqlError> {
    Err(MysqlError::Protocol(msg.into()))
}

// ---------------------------------------------------------------------------
// Tipe hasil
// ---------------------------------------------------------------------------
/// Definisi satu kolom (paket ColumnDefinition41).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub catalog: String,
    pub schema: String,
    pub table: String,
    pub org_table: String,
    pub name: String,
    pub org_name: String,
    pub charset: u16,
    pub column_length: u32,
    /// Nilai persis enum `E_MYSQL_FIELD_TYPE` di a_mysql.inc
    /// (0=DECIMAL, 3=LONG, 8=LONGLONG, 15=VARCHAR, 253=VAR_STRING, ...).
    pub type_id: u8,
    pub flags: u16,
    pub decimals: u8,
}

/// Satu result set: SELECT (columns+rows) atau OK (affected/insert/warning).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResultSet {
    pub columns: Vec<Column>,
    /// Baris teks; `None` = SQL NULL. Byte mentah (charset koneksi).
    pub rows: Vec<Vec<Option<Vec<u8>>>>,
    /// Dari paket OK; untuk result set SELECT = jumlah baris
    /// (semantik `mysql_affected_rows` klien C untuk SELECT).
    pub affected_rows: u64,
    pub insert_id: u64,
    pub warning_count: u16,
    pub status_flags: u16,
    /// Teks info paket OK (mis. "Rows matched: 1  Changed: 1  Warnings: 0").
    pub info: String,
    /// true bila berasal dari paket OK (bukan result set kolom/baris).
    pub is_ok: bool,
}

impl ResultSet {
    pub fn row_count(&self) -> usize {
        self.rows.len()
    }
    pub fn field_count(&self) -> usize {
        self.columns.len()
    }
    /// Nilai sel sebagai &str bila valid UTF-8 dan bukan NULL.
    pub fn value_str(&self, row: usize, col: usize) -> Option<&str> {
        self.rows
            .get(row)?
            .get(col)?
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
    }
    pub fn is_null(&self, row: usize, col: usize) -> bool {
        matches!(self.rows.get(row).and_then(|r| r.get(col)), Some(None))
    }
    /// Indeks kolom by nama (case-insensitive, seperti cache_get_value_name).
    pub fn column_index(&self, name: &str) -> Option<usize> {
        self.columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(name))
    }
}

#[derive(Debug, Clone)]
pub struct ConnectOptions {
    /// Nama charset/collation, mis. "utf8mb4", "utf8mb4_general_ci", "latin1".
    pub charset: String,
    /// CLIENT_MULTI_STATEMENTS (opsi MULTI_STATEMENTS di .inc).
    pub multi_statements: bool,
    pub connect_timeout: Duration,
    pub read_timeout: Option<Duration>,
    pub write_timeout: Option<Duration>,
    /// Batas ukuran satu paket logis yang diterima (anti alokasi liar).
    pub max_packet: usize,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        ConnectOptions {
            charset: "utf8mb4_general_ci".to_string(),
            multi_statements: false,
            connect_timeout: Duration::from_secs(10),
            read_timeout: Some(Duration::from_secs(30)),
            write_timeout: Some(Duration::from_secs(30)),
            max_packet: 64 * 1024 * 1024,
        }
    }
}

/// ID charset/collation umum (tabel collation MySQL/MariaDB).
/// Nama charset polos dipetakan ke collation default-nya.
pub fn charset_id(name: &str) -> Option<u8> {
    Some(match name.to_ascii_lowercase().as_str() {
        "big5_chinese_ci" => 1,
        "latin2_czech_cs" => 2,
        "dec8_swedish_ci" => 3,
        "cp850_general_ci" => 4,
        "latin1" | "latin1_swedish_ci" => 8,
        "ascii" | "ascii_general_ci" => 11,
        "ujis_japanese_ci" => 12,
        "sjis_japanese_ci" => 13,
        "hebrew_general_ci" => 16,
        "tis620_thai_ci" => 18,
        "euckr_korean_ci" => 19,
        "koi8r_general_ci" => 7,
        "gb2312_chinese_ci" => 24,
        "greek_general_ci" => 25,
        "cp1250_general_ci" => 26,
        "gbk_chinese_ci" => 28,
        "latin5_turkish_ci" => 30,
        "armscii8_general_ci" => 32,
        "utf8" | "utf8_general_ci" | "utf8mb3" | "utf8mb3_general_ci" => 33,
        "ucs2_general_ci" => 35,
        "cp866_general_ci" => 36,
        "keybcs2_general_ci" => 37,
        "macce_general_ci" => 38,
        "macroman_general_ci" => 39,
        "cp852_general_ci" => 40,
        "latin7_general_ci" => 41,
        "utf8mb4" | "utf8mb4_general_ci" => 45,
        "utf8mb4_bin" => 46,
        "cp1251_general_ci" => 51,
        "utf16_general_ci" => 54,
        "utf16le_general_ci" => 56,
        "cp1256_general_ci" => 57,
        "cp1257_general_ci" => 59,
        "binary" => 63,
        "armscii8_bin" => 64,
        "ascii_bin" => 65,
        "cp1250_bin" => 66,
        "cp1256_bin" => 67,
        "cp866_bin" => 68,
        "dec8_bin" => 69,
        "greek_bin" => 70,
        "hebrew_bin" => 71,
        "hp8_bin" => 72,
        "keybcs2_bin" => 73,
        "koi8r_bin" => 74,
        "koi8u_bin" => 75,
        "latin2_bin" => 77,
        "latin5_bin" => 78,
        "latin7_bin" => 79,
        "cp850_bin" => 80,
        "cp852_bin" => 81,
        "swe7_bin" => 82,
        "utf8_bin" | "utf8mb3_bin" => 83,
        "big5_bin" => 84,
        "euckr_bin" => 85,
        "gb2312_bin" => 86,
        "gbk_bin" => 87,
        "sjis_bin" => 88,
        "tis620_bin" => 89,
        "ucs2_bin" => 90,
        "ujis_bin" => 91,
        "utf32_general_ci" => 60,
        "utf32_bin" => 96,
        "utf16_bin" => 101,
        "utf16le_bin" => 102,
        "cp1257_bin" => 103,
        "utf8mb4_0900_ai_ci" => 255,
        _ => return None,
    })
}

/// Escape string aturan MySQL (`mysql_real_escape_string` tanpa
/// NO_BACKSLASH_ESCAPES): NUL, \n, \r, \\, \', \", Ctrl-Z.
pub fn escape_string(source: &str) -> String {
    let mut out = String::with_capacity(source.len() + 8);
    for c in source.chars() {
        match c {
            '\0' => out.push_str("\\0"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '"' => out.push_str("\\\""),
            '\u{1a}' => out.push_str("\\Z"),
            _ => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Length-encoded integer / string
// ---------------------------------------------------------------------------
pub fn write_lenenc_int(out: &mut Vec<u8>, v: u64) {
    if v < 251 {
        out.push(v as u8);
    } else if v <= 0xffff {
        out.push(0xfc);
        out.extend_from_slice(&(v as u16).to_le_bytes());
    } else if v <= 0xff_ffff {
        out.push(0xfd);
        out.extend_from_slice(&(v as u32).to_le_bytes()[..3]);
    } else {
        out.push(0xfe);
        out.extend_from_slice(&v.to_le_bytes());
    }
}

/// Baca lenenc int; `Ok(None)` untuk penanda NULL (0xfb).
pub fn read_lenenc_int(buf: &[u8], pos: &mut usize) -> Result<Option<u64>, MysqlError> {
    let first = *buf
        .get(*pos)
        .ok_or_else(|| MysqlError::Protocol("lenenc int terpotong".into()))?;
    *pos += 1;
    let take = |buf: &[u8], pos: &mut usize, n: usize| -> Result<u64, MysqlError> {
        let end = pos.checked_add(n).filter(|e| *e <= buf.len());
        match end {
            Some(end) => {
                let mut v = 0u64;
                for (i, b) in buf[*pos..end].iter().enumerate() {
                    v |= (*b as u64) << (8 * i);
                }
                *pos = end;
                Ok(v)
            }
            None => proto("lenenc int terpotong"),
        }
    };
    match first {
        0xfb => Ok(None),
        0xfc => Ok(Some(take(buf, pos, 2)?)),
        0xfd => Ok(Some(take(buf, pos, 3)?)),
        0xfe => Ok(Some(take(buf, pos, 8)?)),
        v => Ok(Some(v as u64)),
    }
}

pub fn read_lenenc_bytes<'a>(
    buf: &'a [u8],
    pos: &mut usize,
) -> Result<Option<&'a [u8]>, MysqlError> {
    match read_lenenc_int(buf, pos)? {
        None => Ok(None),
        Some(len) => {
            let len = usize::try_from(len)
                .map_err(|_| MysqlError::Protocol("lenenc string terlalu besar".into()))?;
            let end = pos
                .checked_add(len)
                .filter(|e| *e <= buf.len())
                .ok_or_else(|| MysqlError::Protocol("lenenc string terpotong".into()))?;
            let s = &buf[*pos..end];
            *pos = end;
            Ok(Some(s))
        }
    }
}

fn read_lenenc_string(buf: &[u8], pos: &mut usize) -> Result<String, MysqlError> {
    Ok(read_lenenc_bytes(buf, pos)?
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default())
}

// ---------------------------------------------------------------------------
// SHA-1 / SHA-256 murni (FIPS 180-4)
// ---------------------------------------------------------------------------
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let bitlen = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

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

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bitlen = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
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
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (hi, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *hi = hi.wrapping_add(v);
        }
    }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// Token `mysql_native_password`: SHA1(pw) XOR SHA1(salt + SHA1(SHA1(pw))).
/// Password kosong -> token kosong (aturan protokol).
pub fn native_password_token(password: &str, salt: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let stage1 = sha1(password.as_bytes());
    let stage2 = sha1(&stage1);
    let mut buf = Vec::with_capacity(salt.len() + 20);
    buf.extend_from_slice(salt);
    buf.extend_from_slice(&stage2);
    let stage3 = sha1(&buf);
    stage1.iter().zip(stage3).map(|(a, b)| a ^ b).collect()
}

/// Scramble `caching_sha2_password`:
/// SHA256(pw) XOR SHA256(SHA256(SHA256(pw)) + nonce).
pub fn caching_sha2_scramble(password: &str, nonce: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let h1 = sha256(password.as_bytes());
    let h2 = sha256(&h1);
    let mut buf = Vec::with_capacity(32 + nonce.len());
    buf.extend_from_slice(&h2);
    buf.extend_from_slice(nonce);
    let h3 = sha256(&buf);
    h1.iter().zip(h3).map(|(a, b)| a ^ b).collect()
}

fn auth_response(plugin: &str, password: &str, salt: &[u8]) -> Result<Vec<u8>, MysqlError> {
    // Salt protokol diakhiri NUL; yang dipakai 20 byte pertama tanpa NUL.
    let salt: &[u8] = match salt.iter().position(|b| *b == 0) {
        Some(p) => &salt[..p],
        None => salt,
    };
    match plugin {
        "mysql_native_password" => Ok(native_password_token(password, salt)),
        "caching_sha2_password" => Ok(caching_sha2_scramble(password, salt)),
        "" => Ok(native_password_token(password, salt)), // server lama tanpa plugin auth
        other => Err(MysqlError::Unsupported(format!(
            "auth plugin '{other}' tidak didukung (hanya mysql_native_password & caching_sha2_password fast path; tanpa TLS/RSA)"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Parsing paket
// ---------------------------------------------------------------------------
struct Handshake {
    server_version: String,
    connection_id: u32,
    salt: Vec<u8>,
    capability: u32,
    charset: u8,
    status_flags: u16,
    auth_plugin: String,
}

fn parse_handshake(pkt: &[u8]) -> Result<Handshake, MysqlError> {
    if pkt.first() == Some(&0xff) {
        return Err(parse_err_packet(pkt));
    }
    let mut pos = 0usize;
    let protocol = *pkt
        .get(pos)
        .ok_or_else(|| MysqlError::Protocol("handshake kosong".into()))?;
    pos += 1;
    if protocol != 10 {
        return proto(format!(
            "protocol version {protocol}, hanya handshake v10 didukung"
        ));
    }
    let nul = pkt[pos..]
        .iter()
        .position(|b| *b == 0)
        .ok_or_else(|| MysqlError::Protocol("server version tanpa NUL".into()))?;
    let server_version = String::from_utf8_lossy(&pkt[pos..pos + nul]).into_owned();
    pos += nul + 1;
    let need = |pos: usize, n: usize| -> Result<(), MysqlError> {
        if pos + n <= pkt.len() {
            Ok(())
        } else {
            proto("handshake terpotong")
        }
    };
    need(pos, 4 + 8 + 1 + 2)?;
    let connection_id = u32::from_le_bytes(pkt[pos..pos + 4].try_into().unwrap());
    pos += 4;
    let mut salt = pkt[pos..pos + 8].to_vec();
    pos += 8;
    pos += 1; // filler
    let cap_low = u16::from_le_bytes(pkt[pos..pos + 2].try_into().unwrap()) as u32;
    pos += 2;
    let mut charset = 0u8;
    let mut status_flags = 0u16;
    let mut capability = cap_low;
    let mut auth_plugin = String::new();
    if pos < pkt.len() {
        need(pos, 1 + 2 + 2 + 1 + 10)?;
        charset = pkt[pos];
        pos += 1;
        status_flags = u16::from_le_bytes(pkt[pos..pos + 2].try_into().unwrap());
        pos += 2;
        let cap_high = u16::from_le_bytes(pkt[pos..pos + 2].try_into().unwrap()) as u32;
        pos += 2;
        capability |= cap_high << 16;
        let auth_data_len = pkt[pos] as usize;
        pos += 1;
        pos += 10; // reserved
        if capability & cap::SECURE_CONNECTION != 0 {
            let part2_len = std::cmp::max(13, auth_data_len.saturating_sub(8));
            need(pos, part2_len)?;
            salt.extend_from_slice(&pkt[pos..pos + part2_len]);
            pos += part2_len;
        }
        if capability & cap::PLUGIN_AUTH != 0 && pos < pkt.len() {
            let end = pkt[pos..]
                .iter()
                .position(|b| *b == 0)
                .map(|p| pos + p)
                .unwrap_or(pkt.len());
            auth_plugin = String::from_utf8_lossy(&pkt[pos..end]).into_owned();
        }
    }
    // Buang NUL penutup salt.
    while salt.last() == Some(&0) {
        salt.pop();
    }
    Ok(Handshake {
        server_version,
        connection_id,
        salt,
        capability,
        charset,
        status_flags,
        auth_plugin,
    })
}

pub fn parse_err_packet(pkt: &[u8]) -> MysqlError {
    if pkt.len() < 3 || pkt[0] != 0xff {
        return MysqlError::Protocol("paket ERR tidak valid".into());
    }
    let code = u16::from_le_bytes([pkt[1], pkt[2]]);
    let (sqlstate, message) = if pkt.len() >= 9 && pkt[3] == b'#' {
        (
            String::from_utf8_lossy(&pkt[4..9]).into_owned(),
            String::from_utf8_lossy(&pkt[9..]).into_owned(),
        )
    } else {
        (
            "HY000".to_string(),
            String::from_utf8_lossy(&pkt[3..]).into_owned(),
        )
    };
    MysqlError::Server {
        code,
        sqlstate,
        message,
    }
}

/// Parse paket OK (header 0x00, atau 0xfe bila DEPRECATE_EOF).
fn parse_ok_packet(pkt: &[u8]) -> Result<ResultSet, MysqlError> {
    let mut pos = 1usize; // header
    let affected_rows = read_lenenc_int(pkt, &mut pos)?.unwrap_or(0);
    let insert_id = read_lenenc_int(pkt, &mut pos)?.unwrap_or(0);
    let (mut status_flags, mut warning_count) = (0u16, 0u16);
    if pos + 4 <= pkt.len() {
        status_flags = u16::from_le_bytes([pkt[pos], pkt[pos + 1]]);
        warning_count = u16::from_le_bytes([pkt[pos + 2], pkt[pos + 3]]);
        pos += 4;
    }
    Ok(ResultSet {
        affected_rows,
        insert_id,
        warning_count,
        status_flags,
        info: String::from_utf8_lossy(&pkt[pos..]).into_owned(),
        is_ok: true,
        ..Default::default()
    })
}

fn parse_column_definition(pkt: &[u8]) -> Result<Column, MysqlError> {
    let mut pos = 0usize;
    let catalog = read_lenenc_string(pkt, &mut pos)?;
    let schema = read_lenenc_string(pkt, &mut pos)?;
    let table = read_lenenc_string(pkt, &mut pos)?;
    let org_table = read_lenenc_string(pkt, &mut pos)?;
    let name = read_lenenc_string(pkt, &mut pos)?;
    let org_name = read_lenenc_string(pkt, &mut pos)?;
    let _fixed_len = read_lenenc_int(pkt, &mut pos)?.unwrap_or(0);
    if pos + 12 > pkt.len() {
        return proto("definisi kolom terpotong");
    }
    let charset = u16::from_le_bytes([pkt[pos], pkt[pos + 1]]);
    let column_length = u32::from_le_bytes(pkt[pos + 2..pos + 6].try_into().unwrap());
    let type_id = pkt[pos + 6];
    let flags = u16::from_le_bytes([pkt[pos + 7], pkt[pos + 8]]);
    let decimals = pkt[pos + 9];
    Ok(Column {
        catalog,
        schema,
        table,
        org_table,
        name,
        org_name,
        charset,
        column_length,
        type_id,
        flags,
        decimals,
    })
}

// ---------------------------------------------------------------------------
// Koneksi
// ---------------------------------------------------------------------------
pub struct Conn {
    stream: TcpStream,
    seq: u8,
    server_version: String,
    connection_id: u32,
    server_capability: u32,
    client_capability: u32,
    charset_name: String,
    charset_id: u8,
    status_flags: u16,
    max_packet: usize,
    closed: bool,
}

impl Conn {
    /// `connect(host, port, user, pass, db)` — db kosong = tanpa database awal.
    pub fn connect(
        host: &str,
        port: u16,
        user: &str,
        password: &str,
        database: &str,
    ) -> Result<Conn, MysqlError> {
        Self::connect_with_options(
            host,
            port,
            user,
            password,
            database,
            &ConnectOptions::default(),
        )
    }

    pub fn connect_with_options(
        host: &str,
        port: u16,
        user: &str,
        password: &str,
        database: &str,
        opts: &ConnectOptions,
    ) -> Result<Conn, MysqlError> {
        let charset_id = charset_id(&opts.charset).ok_or_else(|| {
            MysqlError::Unsupported(format!("charset '{}' tidak dikenal", opts.charset))
        })?;
        // Resolusi + connect dengan timeout.
        let mut last_err: Option<io::Error> = None;
        let mut stream = None;
        for addr in std::net::ToSocketAddrs::to_socket_addrs(&(host, port))? {
            match TcpStream::connect_timeout(&addr, opts.connect_timeout) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let stream = stream.ok_or_else(|| {
            MysqlError::Io(last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "host tidak ter-resolve")
            }))
        })?;
        stream.set_nodelay(true).ok();
        stream.set_read_timeout(opts.read_timeout).ok();
        stream.set_write_timeout(opts.write_timeout).ok();

        let mut conn = Conn {
            stream,
            seq: 0,
            server_version: String::new(),
            connection_id: 0,
            server_capability: 0,
            client_capability: 0,
            charset_name: opts.charset.clone(),
            charset_id,
            status_flags: 0,
            max_packet: opts.max_packet,
            closed: false,
        };

        // 1. Handshake server (seq 0).
        let pkt = conn.read_packet()?;
        let hs = parse_handshake(&pkt)?;
        conn.server_version = hs.server_version;
        conn.connection_id = hs.connection_id;
        conn.server_capability = hs.capability;
        conn.status_flags = hs.status_flags;
        let _ = hs.charset;

        // 2. Capability klien = yang kita dukung ∩ yang server tawarkan
        //    (PROTOCOL_41 + SECURE_CONNECTION wajib untuk jalur ini).
        let mut caps = cap::LONG_PASSWORD
            | cap::LONG_FLAG
            | cap::PROTOCOL_41
            | cap::TRANSACTIONS
            | cap::SECURE_CONNECTION
            | cap::MULTI_RESULTS
            | cap::PLUGIN_AUTH
            | cap::PLUGIN_AUTH_LENENC_CLIENT_DATA;
        if opts.multi_statements {
            caps |= cap::MULTI_STATEMENTS;
        }
        if !database.is_empty() {
            caps |= cap::CONNECT_WITH_DB;
        }
        caps &= hs.capability | cap::LONG_PASSWORD | cap::LONG_FLAG;
        if caps & cap::PROTOCOL_41 == 0 || caps & cap::SECURE_CONNECTION == 0 {
            return Err(MysqlError::Unsupported(
                "server tidak menawarkan CLIENT_PROTOCOL_41/CLIENT_SECURE_CONNECTION".into(),
            ));
        }
        conn.client_capability = caps;

        // 3. HandshakeResponse41.
        let plugin = if hs.auth_plugin.is_empty() {
            "mysql_native_password".to_string()
        } else {
            hs.auth_plugin.clone()
        };
        let token = auth_response(&plugin, password, &hs.salt)?;
        let mut resp = Vec::with_capacity(64 + user.len() + token.len());
        resp.extend_from_slice(&caps.to_le_bytes());
        resp.extend_from_slice(&(opts.max_packet as u32).to_le_bytes());
        resp.push(charset_id);
        resp.extend_from_slice(&[0u8; 23]);
        resp.extend_from_slice(user.as_bytes());
        resp.push(0);
        if caps & cap::PLUGIN_AUTH_LENENC_CLIENT_DATA != 0 {
            write_lenenc_int(&mut resp, token.len() as u64);
            resp.extend_from_slice(&token);
        } else {
            resp.push(token.len() as u8);
            resp.extend_from_slice(&token);
        }
        if caps & cap::CONNECT_WITH_DB != 0 {
            resp.extend_from_slice(database.as_bytes());
            resp.push(0);
        }
        if caps & cap::PLUGIN_AUTH != 0 {
            resp.extend_from_slice(plugin.as_bytes());
            resp.push(0);
        }
        conn.write_packet(&resp)?;

        // 4. Respons login: OK / ERR / AuthSwitch / AuthMoreData (caching_sha2).
        conn.finish_login(password, &plugin)?;
        Ok(conn)
    }

    fn finish_login(&mut self, password: &str, initial_plugin: &str) -> Result<(), MysqlError> {
        let mut plugin = initial_plugin.to_string();
        loop {
            let pkt = self.read_packet()?;
            match pkt.first() {
                Some(0x00) => {
                    let ok = parse_ok_packet(&pkt)?;
                    self.status_flags = ok.status_flags;
                    return Ok(());
                }
                Some(0xff) => return Err(parse_err_packet(&pkt)),
                Some(0xfe) => {
                    // AuthSwitchRequest: 0xfe + plugin NUL + data.
                    let body = &pkt[1..];
                    let nul = body.iter().position(|b| *b == 0).ok_or_else(|| {
                        MysqlError::Protocol("auth-switch tanpa nama plugin".into())
                    })?;
                    plugin = String::from_utf8_lossy(&body[..nul]).into_owned();
                    let salt = &body[nul + 1..];
                    let token = auth_response(&plugin, password, salt)?;
                    self.write_packet(&token)?;
                }
                Some(0x01) => {
                    // AuthMoreData (caching_sha2_password).
                    match pkt.get(1) {
                        Some(3) => {
                            // Fast auth sukses; paket OK menyusul.
                            continue;
                        }
                        Some(4) => {
                            return Err(MysqlError::Unsupported(
                                "caching_sha2_password full authentication (perlu TLS atau RSA public key) tidak didukung; pakai mysql_native_password atau koneksi aman".into(),
                            ));
                        }
                        _ => return proto("AuthMoreData tidak dikenal"),
                    }
                }
                _ => return proto(format!("respons login tidak dikenal (plugin {plugin})")),
            }
        }
    }

    // -- framing paket -------------------------------------------------------
    fn read_packet(&mut self) -> Result<Vec<u8>, MysqlError> {
        let mut payload = Vec::new();
        loop {
            let mut hdr = [0u8; 4];
            self.stream.read_exact(&mut hdr)?;
            let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
            let seq = hdr[3];
            if seq != self.seq {
                return proto(format!("sequence paket {seq}, diharapkan {}", self.seq));
            }
            self.seq = self.seq.wrapping_add(1);
            if payload.len() + len > self.max_packet {
                return proto(format!(
                    "paket melebihi max_packet ({} byte)",
                    self.max_packet
                ));
            }
            let start = payload.len();
            payload.resize(start + len, 0);
            self.stream.read_exact(&mut payload[start..])?;
            if len < MAX_PACKET_CHUNK {
                return Ok(payload);
            }
            // len == 0xffffff: paket logis berlanjut di paket fisik berikut.
        }
    }

    fn write_packet(&mut self, payload: &[u8]) -> Result<(), MysqlError> {
        let mut rest = payload;
        loop {
            let chunk_len = std::cmp::min(rest.len(), MAX_PACKET_CHUNK);
            let chunk = &rest[..chunk_len];
            let hdr = [
                (chunk_len & 0xff) as u8,
                ((chunk_len >> 8) & 0xff) as u8,
                ((chunk_len >> 16) & 0xff) as u8,
                self.seq,
            ];
            self.seq = self.seq.wrapping_add(1);
            self.stream.write_all(&hdr)?;
            self.stream.write_all(chunk)?;
            rest = &rest[chunk_len..];
            if chunk_len < MAX_PACKET_CHUNK {
                break;
            }
            if rest.is_empty() {
                // Payload tepat kelipatan 0xffffff: paket kosong penutup.
                let hdr = [0, 0, 0, self.seq];
                self.seq = self.seq.wrapping_add(1);
                self.stream.write_all(&hdr)?;
                break;
            }
        }
        self.stream.flush()?;
        Ok(())
    }

    fn send_command(&mut self, cmd: u8, arg: &[u8]) -> Result<(), MysqlError> {
        self.seq = 0;
        let mut pkt = Vec::with_capacity(1 + arg.len());
        pkt.push(cmd);
        pkt.extend_from_slice(arg);
        self.write_packet(&pkt)
    }

    // -- perintah ------------------------------------------------------------
    /// COM_QUERY. Mengembalikan semua result set (multi-result didukung;
    /// multi-statement hanya bila opsi diaktifkan saat connect).
    pub fn query(&mut self, sql: &str) -> Result<Vec<ResultSet>, MysqlError> {
        self.send_command(COM_QUERY, sql.as_bytes())?;
        let mut results = Vec::new();
        loop {
            let rs = self.read_result()?;
            let more = rs.status_flags & status::MORE_RESULTS_EXISTS != 0;
            results.push(rs);
            if !more {
                return Ok(results);
            }
        }
    }

    fn read_result(&mut self) -> Result<ResultSet, MysqlError> {
        let pkt = self.read_packet()?;
        match pkt.first() {
            Some(0xff) => Err(parse_err_packet(&pkt)),
            Some(0x00) => parse_ok_packet(&pkt),
            Some(0xfb) => Err(MysqlError::Unsupported(
                "LOAD DATA LOCAL INFILE tidak didukung".into(),
            )),
            Some(_) => {
                // Length-encoded column count.
                let mut pos = 0usize;
                let col_count = read_lenenc_int(&pkt, &mut pos)?
                    .ok_or_else(|| MysqlError::Protocol("column count NULL".into()))?
                    as usize;
                if col_count == 0 || col_count > 65_535 {
                    return proto(format!("column count tidak masuk akal: {col_count}"));
                }
                let mut columns = Vec::with_capacity(col_count);
                for _ in 0..col_count {
                    let def = self.read_packet()?;
                    if def.first() == Some(&0xff) {
                        return Err(parse_err_packet(&def));
                    }
                    columns.push(parse_column_definition(&def)?);
                }
                // EOF sesudah definisi kolom (kita tidak meminta DEPRECATE_EOF,
                // tapi terima juga OK-packet pengganti EOF dari server).
                let eof = self.read_packet()?;
                let (mut warning_count, mut status_flags) = (0u16, 0u16);
                match eof.first() {
                    Some(0xfe) if eof.len() < 9 => {
                        if eof.len() >= 5 {
                            warning_count = u16::from_le_bytes([eof[1], eof[2]]);
                            status_flags = u16::from_le_bytes([eof[3], eof[4]]);
                        }
                    }
                    Some(0x00) => {
                        let ok = parse_ok_packet(&eof)?;
                        warning_count = ok.warning_count;
                        status_flags = ok.status_flags;
                    }
                    Some(0xff) => return Err(parse_err_packet(&eof)),
                    _ => return proto("mengharapkan EOF sesudah definisi kolom"),
                }
                let mut rows = Vec::new();
                loop {
                    let row_pkt = self.read_packet()?;
                    match row_pkt.first() {
                        Some(0xff) => return Err(parse_err_packet(&row_pkt)),
                        // EOF penutup baris: 0xfe dan panjang < 9.
                        Some(0xfe) if row_pkt.len() < 9 => {
                            if row_pkt.len() >= 5 {
                                warning_count = u16::from_le_bytes([row_pkt[1], row_pkt[2]]);
                                status_flags = u16::from_le_bytes([row_pkt[3], row_pkt[4]]);
                            }
                            break;
                        }
                        // OK penutup baris (DEPRECATE_EOF): header 0xfe
                        // panjang >= 9, atau 0x00 hanya valid bila baris
                        // pertama diawali lenenc 0 — tidak terjadi di teks
                        // untuk kolom pertama non-kosong; bedakan via 0xfe.
                        Some(0xfe) => {
                            let ok = parse_ok_packet(&row_pkt)?;
                            warning_count = ok.warning_count;
                            status_flags = ok.status_flags;
                            break;
                        }
                        _ => {
                            let mut pos = 0usize;
                            let mut row = Vec::with_capacity(col_count);
                            for _ in 0..col_count {
                                row.push(
                                    read_lenenc_bytes(&row_pkt, &mut pos)?.map(|b| b.to_vec()),
                                );
                            }
                            rows.push(row);
                        }
                    }
                }
                self.status_flags = status_flags;
                Ok(ResultSet {
                    affected_rows: rows.len() as u64,
                    columns,
                    rows,
                    insert_id: 0,
                    warning_count,
                    status_flags,
                    info: String::new(),
                    is_ok: false,
                })
            }
            None => proto("respons query kosong"),
        }
    }

    /// COM_PING.
    pub fn ping(&mut self) -> Result<(), MysqlError> {
        self.send_command(COM_PING, &[])?;
        let pkt = self.read_packet()?;
        match pkt.first() {
            Some(0x00) => {
                let ok = parse_ok_packet(&pkt)?;
                self.status_flags = ok.status_flags;
                Ok(())
            }
            Some(0xff) => Err(parse_err_packet(&pkt)),
            _ => proto("respons COM_PING tidak dikenal"),
        }
    }

    /// COM_INIT_DB (`USE db`).
    pub fn select_db(&mut self, database: &str) -> Result<(), MysqlError> {
        self.send_command(COM_INIT_DB, database.as_bytes())?;
        let pkt = self.read_packet()?;
        match pkt.first() {
            Some(0x00) => Ok(()),
            Some(0xff) => Err(parse_err_packet(&pkt)),
            _ => proto("respons COM_INIT_DB tidak dikenal"),
        }
    }

    /// COM_QUIT lalu tutup. Idempoten; Drop juga mengirim COM_QUIT best-effort.
    pub fn quit(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.send_command(COM_QUIT, &[]);
            let _ = self.stream.shutdown(std::net::Shutdown::Both);
        }
    }

    pub fn escape_string(&self, source: &str) -> String {
        escape_string(source)
    }

    /// `SET NAMES <charset>` + catat charset aktif (mysql_set_charset).
    pub fn set_charset(&mut self, charset: &str) -> Result<(), MysqlError> {
        let id = charset_id(charset)
            .ok_or_else(|| MysqlError::Unsupported(format!("charset '{charset}' tidak dikenal")))?;
        // Nama sudah divalidasi terhadap tabel, aman disisipkan.
        self.query(&format!("SET NAMES {charset}"))?;
        self.charset_name = charset.to_string();
        self.charset_id = id;
        Ok(())
    }

    pub fn charset(&self) -> &str {
        &self.charset_name
    }
    pub fn charset_id(&self) -> u8 {
        self.charset_id
    }
    pub fn server_version(&self) -> &str {
        &self.server_version
    }
    pub fn connection_id(&self) -> u32 {
        self.connection_id
    }
    pub fn server_capability(&self) -> u32 {
        self.server_capability
    }
    pub fn client_capability(&self) -> u32 {
        self.client_capability
    }
    pub fn status_flags(&self) -> u16 {
        self.status_flags
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.quit();
    }
}

impl fmt::Debug for Conn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Conn")
            .field("server_version", &self.server_version)
            .field("connection_id", &self.connection_id)
            .field("charset", &self.charset_name)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Test: vektor hash + mock TCP server lokal
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha_vectors() {
        // Vektor FIPS 180-4.
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Multi-block panjang.
        let long = vec![b'a'; 1_000_000];
        assert_eq!(
            hex(&sha1(&long)),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
        assert_eq!(
            hex(&sha256(&long)),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn auth_token_vectors() {
        // Dihitung independen (python hashlib) untuk salt 01..=20, pw "s3cret!".
        let salt: Vec<u8> = (1u8..=20).collect();
        assert_eq!(
            hex(&native_password_token("s3cret!", &salt)),
            "45bb89c249ad6274b259e62ffa1217f1b20faf2d"
        );
        assert_eq!(
            hex(&caching_sha2_scramble("s3cret!", &salt)),
            "01926417e584e101ef5bd2e74120f60e60735166e2467d6391032cf007acd76d"
        );
        assert!(native_password_token("", &salt).is_empty());
        assert!(caching_sha2_scramble("", &salt).is_empty());
    }

    #[test]
    fn lenenc_and_escape() {
        for v in [
            0u64,
            1,
            250,
            251,
            65_535,
            65_536,
            16_777_215,
            16_777_216,
            u64::MAX,
        ] {
            let mut buf = Vec::new();
            write_lenenc_int(&mut buf, v);
            let mut pos = 0;
            assert_eq!(read_lenenc_int(&buf, &mut pos).unwrap(), Some(v), "v={v}");
            assert_eq!(pos, buf.len());
        }
        let mut pos = 0;
        assert_eq!(read_lenenc_int(&[0xfb], &mut pos).unwrap(), None);
        assert!(read_lenenc_int(&[0xfc, 0x01], &mut 0).is_err());
        assert_eq!(
            escape_string("a'b\"c\\d\ne\rf\0g\u{1a}h"),
            "a\\'b\\\"c\\\\d\\ne\\rf\\0g\\Zh"
        );
        assert_eq!(charset_id("utf8mb4"), Some(45));
        assert_eq!(charset_id("latin1"), Some(8));
        assert_eq!(charset_id("ngawur"), None);
    }

    // -- mock server ---------------------------------------------------------
    const SALT: [u8; 20] = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
    ];

    fn write_pkt(s: &mut TcpStream, seq: u8, payload: &[u8]) {
        let hdr = [
            (payload.len() & 0xff) as u8,
            ((payload.len() >> 8) & 0xff) as u8,
            ((payload.len() >> 16) & 0xff) as u8,
            seq,
        ];
        s.write_all(&hdr).unwrap();
        s.write_all(payload).unwrap();
        s.flush().unwrap();
    }

    fn read_pkt(s: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 4];
        s.read_exact(&mut hdr).unwrap();
        let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
        let mut buf = vec![0u8; len];
        s.read_exact(&mut buf).unwrap();
        (hdr[3], buf)
    }

    fn server_caps() -> u32 {
        cap::LONG_PASSWORD
            | cap::LONG_FLAG
            | cap::CONNECT_WITH_DB
            | cap::PROTOCOL_41
            | cap::TRANSACTIONS
            | cap::SECURE_CONNECTION
            | cap::MULTI_STATEMENTS
            | cap::MULTI_RESULTS
            | cap::PLUGIN_AUTH
            | cap::PLUGIN_AUTH_LENENC_CLIENT_DATA
    }

    fn handshake_pkt(plugin: &str) -> Vec<u8> {
        let caps = server_caps();
        let mut p = vec![10u8];
        p.extend_from_slice(b"8.0.36-mock\0");
        p.extend_from_slice(&4242u32.to_le_bytes());
        p.extend_from_slice(&SALT[..8]);
        p.push(0);
        p.extend_from_slice(&((caps & 0xffff) as u16).to_le_bytes());
        p.push(45); // charset utf8mb4_general_ci
        p.extend_from_slice(&status::AUTOCOMMIT.to_le_bytes());
        p.extend_from_slice(&((caps >> 16) as u16).to_le_bytes());
        p.push(21); // auth-plugin-data-len
        p.extend_from_slice(&[0u8; 10]);
        p.extend_from_slice(&SALT[8..]);
        p.push(0);
        p.extend_from_slice(plugin.as_bytes());
        p.push(0);
        p
    }

    /// Baca HandshakeResponse41, verifikasi user/db/plugin/token; kembalikan caps klien.
    fn expect_login(s: &mut TcpStream, plugin: &str, expected_token_hex: &str) -> u32 {
        let (seq, pkt) = read_pkt(s);
        assert_eq!(seq, 1);
        let caps = u32::from_le_bytes(pkt[0..4].try_into().unwrap());
        assert_ne!(caps & cap::PROTOCOL_41, 0);
        assert_ne!(caps & cap::MULTI_RESULTS, 0);
        assert_eq!(pkt[8], 45, "charset byte harus utf8mb4_general_ci");
        let mut pos = 32usize;
        let nul = pkt[pos..].iter().position(|b| *b == 0).unwrap();
        assert_eq!(&pkt[pos..pos + nul], b"farhan");
        pos += nul + 1;
        let token = read_lenenc_bytes(&pkt, &mut pos).unwrap().unwrap().to_vec();
        assert_eq!(hex(&token), expected_token_hex, "token auth salah");
        if caps & cap::CONNECT_WITH_DB != 0 {
            let nul = pkt[pos..].iter().position(|b| *b == 0).unwrap();
            assert_eq!(&pkt[pos..pos + nul], b"gamedb");
            pos += nul + 1;
        }
        let end = pkt[pos..].iter().position(|b| *b == 0).unwrap();
        assert_eq!(&pkt[pos..pos + end], plugin.as_bytes());
        caps
    }

    fn ok_pkt(
        affected: u64,
        insert_id: u64,
        status_flags: u16,
        warnings: u16,
        info: &str,
    ) -> Vec<u8> {
        let mut p = vec![0x00];
        write_lenenc_int(&mut p, affected);
        write_lenenc_int(&mut p, insert_id);
        p.extend_from_slice(&status_flags.to_le_bytes());
        p.extend_from_slice(&warnings.to_le_bytes());
        p.extend_from_slice(info.as_bytes());
        p
    }

    fn err_pkt(code: u16, sqlstate: &str, msg: &str) -> Vec<u8> {
        let mut p = vec![0xff];
        p.extend_from_slice(&code.to_le_bytes());
        p.push(b'#');
        p.extend_from_slice(sqlstate.as_bytes());
        p.extend_from_slice(msg.as_bytes());
        p
    }

    fn eof_pkt(warnings: u16, status_flags: u16) -> Vec<u8> {
        let mut p = vec![0xfe];
        p.extend_from_slice(&warnings.to_le_bytes());
        p.extend_from_slice(&status_flags.to_le_bytes());
        p
    }

    fn column_pkt(name: &str, type_id: u8) -> Vec<u8> {
        let mut p = Vec::new();
        for s in ["def", "gamedb", "players", "players", name, name] {
            write_lenenc_int(&mut p, s.len() as u64);
            p.extend_from_slice(s.as_bytes());
        }
        write_lenenc_int(&mut p, 0x0c);
        p.extend_from_slice(&45u16.to_le_bytes()); // charset
        p.extend_from_slice(&1024u32.to_le_bytes()); // column length
        p.push(type_id);
        p.extend_from_slice(&0u16.to_le_bytes()); // flags
        p.push(0); // decimals
        p.extend_from_slice(&[0, 0]);
        p
    }

    fn row_pkt(cells: &[Option<&str>]) -> Vec<u8> {
        let mut p = Vec::new();
        for c in cells {
            match c {
                None => p.push(0xfb),
                Some(v) => {
                    write_lenenc_int(&mut p, v.len() as u64);
                    p.extend_from_slice(v.as_bytes());
                }
            }
        }
        p
    }

    /// Kirim satu result set SELECT 2 kolom; seq dimulai dari `seq`, kembalikan seq berikut.
    fn send_select(
        s: &mut TcpStream,
        mut seq: u8,
        rows: &[Vec<Option<&str>>],
        status_flags: u16,
    ) -> u8 {
        write_pkt(s, seq, &[2]); // column count
        seq += 1;
        write_pkt(s, seq, &column_pkt("id", 3)); // MYSQL_TYPE_LONG
        seq += 1;
        write_pkt(s, seq, &column_pkt("name", 253)); // VAR_STRING
        seq += 1;
        write_pkt(s, seq, &eof_pkt(0, status::AUTOCOMMIT));
        seq += 1;
        for r in rows {
            write_pkt(s, seq, &row_pkt(r));
            seq += 1;
        }
        write_pkt(s, seq, &eof_pkt(1, status_flags));
        seq + 1
    }

    #[test]
    fn mock_native_login_query_insert_err_multi_ping_quit() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            write_pkt(&mut s, 0, &handshake_pkt("mysql_native_password"));
            expect_login(
                &mut s,
                "mysql_native_password",
                "45bb89c249ad6274b259e62ffa1217f1b20faf2d",
            );
            write_pkt(&mut s, 2, &ok_pkt(0, 0, status::AUTOCOMMIT, 0, ""));
            loop {
                let (seq, pkt) = read_pkt(&mut s);
                assert_eq!(seq, 0, "perintah baru harus seq 0");
                match pkt[0] {
                    COM_PING => write_pkt(&mut s, 1, &ok_pkt(0, 0, status::AUTOCOMMIT, 0, "")),
                    COM_QUIT => return,
                    COM_QUERY => {
                        let sql = String::from_utf8_lossy(&pkt[1..]).into_owned();
                        if sql.contains("ngawur") {
                            write_pkt(
                                &mut s,
                                1,
                                &err_pkt(1146, "42S02", "Table 'gamedb.ngawur' doesn't exist"),
                            );
                        } else if sql.starts_with("SELECT") {
                            send_select(
                                &mut s,
                                1,
                                &[vec![Some("1"), Some("Farhan")], vec![Some("2"), None]],
                                status::AUTOCOMMIT,
                            );
                        } else if sql.starts_with("INSERT") {
                            write_pkt(&mut s, 1, &ok_pkt(1, 99, status::AUTOCOMMIT, 0, ""));
                        } else if sql.starts_with("UPDATE") {
                            write_pkt(
                                &mut s,
                                1,
                                &ok_pkt(
                                    3,
                                    0,
                                    status::AUTOCOMMIT,
                                    2,
                                    "Rows matched: 3  Changed: 3  Warnings: 2",
                                ),
                            );
                        } else if sql.starts_with("CALL") {
                            // Multi-result: SELECT lalu OK, MORE_RESULTS di yang pertama.
                            let next = send_select(
                                &mut s,
                                1,
                                &[vec![Some("7"), Some("multi")]],
                                status::AUTOCOMMIT | status::MORE_RESULTS_EXISTS,
                            );
                            write_pkt(&mut s, next, &ok_pkt(0, 0, status::AUTOCOMMIT, 0, ""));
                        } else {
                            panic!("query mock tak dikenal: {sql}");
                        }
                    }
                    other => panic!("command tak dikenal {other}"),
                }
            }
        });

        let mut conn = Conn::connect("127.0.0.1", port, "farhan", "s3cret!", "gamedb").unwrap();
        assert_eq!(conn.server_version(), "8.0.36-mock");
        assert_eq!(conn.connection_id(), 4242);
        assert_eq!(conn.charset(), "utf8mb4_general_ci");

        let rs = conn.query("SELECT id, name FROM players").unwrap();
        assert_eq!(rs.len(), 1);
        assert_eq!(rs[0].field_count(), 2);
        assert_eq!(rs[0].columns[0].name, "id");
        assert_eq!(rs[0].columns[0].type_id, 3);
        assert_eq!(rs[0].columns[1].name, "name");
        assert_eq!(rs[0].columns[1].type_id, 253);
        assert_eq!(rs[0].row_count(), 2);
        assert_eq!(rs[0].value_str(0, 0), Some("1"));
        assert_eq!(rs[0].value_str(0, 1), Some("Farhan"));
        assert!(rs[0].is_null(1, 1));
        assert_eq!(rs[0].affected_rows, 2);
        assert_eq!(rs[0].warning_count, 1);
        assert_eq!(rs[0].column_index("NAME"), Some(1));

        let rs = conn
            .query("INSERT INTO players (name) VALUES ('x')")
            .unwrap();
        assert!(rs[0].is_ok);
        assert_eq!(rs[0].affected_rows, 1);
        assert_eq!(rs[0].insert_id, 99);

        let rs = conn.query("UPDATE players SET name='y'").unwrap();
        assert_eq!(rs[0].affected_rows, 3);
        assert_eq!(rs[0].warning_count, 2);
        assert!(rs[0].info.contains("Rows matched: 3"));

        match conn.query("SELECT * FROM ngawur") {
            Err(MysqlError::Server {
                code,
                sqlstate,
                message,
            }) => {
                assert_eq!(code, 1146);
                assert_eq!(sqlstate, "42S02");
                assert!(message.contains("doesn't exist"));
            }
            other => panic!("harus ERR packet, dapat {other:?}"),
        }

        let rs = conn.query("CALL proc()").unwrap();
        assert_eq!(rs.len(), 2, "multi-result harus 2 result set");
        assert_eq!(rs[0].value_str(0, 1), Some("multi"));
        assert!(rs[1].is_ok);

        conn.ping().unwrap();
        assert_eq!(conn.escape_string("o'clock"), "o\\'clock");
        conn.quit();
        server.join().unwrap();
    }

    #[test]
    fn mock_caching_sha2_fast_path_and_auth_switch() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            // Handshake menawarkan native, lalu auth-switch ke caching_sha2.
            write_pkt(&mut s, 0, &handshake_pkt("mysql_native_password"));
            expect_login(
                &mut s,
                "mysql_native_password",
                "45bb89c249ad6274b259e62ffa1217f1b20faf2d",
            );
            let mut switch = vec![0xfe];
            switch.extend_from_slice(b"caching_sha2_password\0");
            switch.extend_from_slice(&SALT);
            switch.push(0);
            write_pkt(&mut s, 2, &switch);
            let (seq, token) = read_pkt(&mut s);
            assert_eq!(seq, 3);
            assert_eq!(
                hex(&token),
                "01926417e584e101ef5bd2e74120f60e60735166e2467d6391032cf007acd76d"
            );
            // Fast auth sukses lalu OK.
            write_pkt(&mut s, 4, &[0x01, 0x03]);
            write_pkt(&mut s, 5, &ok_pkt(0, 0, status::AUTOCOMMIT, 0, ""));
            let (_, pkt) = read_pkt(&mut s);
            assert_eq!(pkt[0], COM_PING);
            write_pkt(&mut s, 1, &ok_pkt(0, 0, status::AUTOCOMMIT, 0, ""));
            let (_, pkt) = read_pkt(&mut s);
            assert_eq!(pkt[0], COM_QUIT);
        });
        let mut conn = Conn::connect("127.0.0.1", port, "farhan", "s3cret!", "gamedb").unwrap();
        conn.ping().unwrap();
        conn.quit();
        server.join().unwrap();
    }

    #[test]
    fn mock_access_denied_and_caching_full_auth_unsupported() {
        // ERR saat login.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            write_pkt(&mut s, 0, &handshake_pkt("mysql_native_password"));
            let _ = read_pkt(&mut s);
            write_pkt(
                &mut s,
                2,
                &err_pkt(1045, "28000", "Access denied for user 'farhan'@'%'"),
            );
        });
        match Conn::connect("127.0.0.1", port, "farhan", "salah", "gamedb") {
            Err(e @ MysqlError::Server { code: 1045, .. }) => {
                assert_eq!(e.errno(), 1045);
                assert_eq!(e.sqlstate(), "28000");
            }
            other => panic!("harus access denied, dapat {other:?}"),
        }
        server.join().unwrap();

        // caching_sha2 full-auth -> Unsupported yang jelas.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            write_pkt(&mut s, 0, &handshake_pkt("caching_sha2_password"));
            expect_login(
                &mut s,
                "caching_sha2_password",
                "01926417e584e101ef5bd2e74120f60e60735166e2467d6391032cf007acd76d",
            );
            write_pkt(&mut s, 2, &[0x01, 0x04]); // full auth
        });
        match Conn::connect("127.0.0.1", port, "farhan", "s3cret!", "gamedb") {
            Err(MysqlError::Unsupported(m)) => assert!(m.contains("full authentication")),
            other => panic!("harus Unsupported, dapat {other:?}"),
        }
        server.join().unwrap();
    }
}
