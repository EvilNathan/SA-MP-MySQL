//! MySQL ditulis ulang Rust (Fase 8 P5), API persis `pawn/a_mysql.inc`
//! R41: **62 native + 1 forward `OnQueryError`** di atas klien wire
//! [`wire`] (clean-room, lihat QA-LEDGER.md).
//!
//! # Model koneksi
//! - Tiap handle (`mysql_connect`) menyimpan parameter + satu koneksi
//!   sinkron untuk `mysql_query`/`mysql_query_file`/`mysql_stat`.
//!   `mysql_connect` mencoba connect sinkron sekali agar `mysql_errno`
//!   langsung bermakna sesudahnya; gagal pun handle tetap dikembalikan
//!   (errno/error tersimpan), dan query berikutnya mencoba lagi bila
//!   `AUTO_RECONNECT` aktif (default).
//! - `mysql_tquery`/`mysql_tquery_file`/query ORM masuk antrean FIFO
//!   per handle (satu berjalan pada satu waktu, urutan terjaga);
//!   `mysql_pquery` berjalan paralel sampai `POOL_SIZE` (default 2).
//!   Tiap query async memakai koneksi wire **terpisah** yang dibuat di
//!   `spawn_async` host, jadi tick server tidak terblokir; hasil
//!   kembali lewat `post_main_thread`, cache diaktifkan, lalu callback
//!   Pawn dipanggil. `mysql_unprocessed_queries` = antrean + berjalan.
//! - Error query (sinkron maupun async) menyalakan
//!   `OnQueryError(errorid, error, callback, query, handle)` dan
//!   callback query **tidak** dipanggil, seperti plugin asli.
//!
//! # Cache
//! Satu cache aktif global (ABI tidak memberi identitas script ke
//! plugin, jadi tidak per-script). `mysql_query(use_cache=true)`
//! menyimpan cache dan mengembalikan id-nya; `use_cache=false` dan
//! hasil async bersifat transient: aktif selama callback, lalu
//! dilepas kecuali `cache_save()` dipanggil di dalam callback.
//! `cache_save/delete/set_active/unset_active/is_any_active/is_valid`
//! mengelola cache tersimpan; multi-result lewat
//! `cache_get_result_count`/`cache_set_result`.
//!
//! # ORM — batas jujur variabel by-reference
//! ABI plugin v1 hanya memberi akses `write_ref`/`write_string`
//! **selama native dipanggil**; tidak ada akses persisten ke memori
//! AMX, jadi pointer variabel Pawn dari `orm_addvar_*` tidak bisa
//! disimpan dan ditulis belakangan seperti plugin C++ asli.
//! Konsekuensinya, dan ini disengaja didokumentasikan bukan
//! disembunyikan:
//! - `orm_addvar_int/float/string` menyimpan **snapshot nilai** saat
//!   dipanggil. Query ORM (`orm_select/update/insert/delete/save`)
//!   dibangun nyata dari snapshot itu dan benar-benar dieksekusi.
//! - `orm_apply_cache` memperbarui snapshot dari baris cache aktif
//!   (dan `orm_insert` memperbarui snapshot key dari insert id),
//!   tetapi **tidak menulis balik ke variabel Pawn** script.
//!   Script yang mengandalkan variabel terisi sesudah `orm_load`
//!   harus membaca lewat `cache_get_value_*` di callback (cache
//!   aktif selama callback) atau memanggil `orm_addvar_*` ulang
//!   sebelum `orm_update/save` agar snapshot segar.
//! - Peringatan sekali per ORM dicatat ke log saat `orm_addvar_*`
//!   pertama. Perbaikan tuntas butuh ekstensi ABI (handle referensi
//!   persisten ke variabel script), di luar crate ini.
//!
//! # Batas lain
//! - Tanpa TLS: opsi `SSL_*` disimpan, tetapi `mysql_connect` dengan
//!   `SSL_ENABLE=true` gagal jujur (errno 2026) daripada diam-diam
//!   plaintext. Lihat batas wire di QA-LEDGER.md (auth plugin,
//!   charset, socket Unix, dll).
//! - `mysql_stat` disusun dari `SHOW GLOBAL STATUS` (wire tidak
//!   punya COM_STATISTICS), format string gaya `mysql_stat()` C.
//! - Charset default koneksi `utf8mb4_general_ci` (wire), bukan
//!   latin1 plugin lama; `mysql_set_charset` mengubahnya per handle.

pub mod wire;

use samp_plugin_sdk::{export_plugin, ForwardTarget, Host, NativeCall, Plugin, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;
use wire::{Conn, MysqlError, ResultSet};

/// Semua native `a_mysql.inc` (nama, signature token ABI), termasuk
/// alias `orm_load` dan `cache_get_value_*_bool`. Token `S` mengonsumsi
/// pasangan Pawn (buffer, max_len); `v` variadic by-reference.
/// Urutan mengikuti .inc: ORM (16), MySQL (19), cache (27) = 62.
pub const NATIVES: &[(&str, &str)] = &[
    // ORM
    ("orm_create", "si"),
    ("orm_destroy", "i"),
    ("orm_errno", "i"),
    ("orm_apply_cache", "iii"),
    ("orm_select", "issv"),
    ("orm_update", "issv"),
    ("orm_insert", "issv"),
    ("orm_delete", "issv"),
    ("orm_load", "issv"),
    ("orm_save", "issv"),
    ("orm_addvar_int", "irs"),
    ("orm_addvar_float", "irs"),
    ("orm_addvar_string", "isis"),
    ("orm_clear_vars", "i"),
    ("orm_delvar", "is"),
    ("orm_setkey", "is"),
    // MySQL
    ("mysql_connect", "ssssi"),
    ("mysql_connect_file", "s"),
    ("mysql_close", "i"),
    ("mysql_unprocessed_queries", "i"),
    ("mysql_global_options", "ii"),
    ("mysql_init_options", ""),
    ("mysql_set_option", "iiv"),
    ("mysql_pquery", "isssv"),
    ("mysql_tquery", "isssv"),
    ("mysql_query", "isi"),
    ("mysql_tquery_file", "isssv"),
    ("mysql_query_file", "isi"),
    ("mysql_errno", "i"),
    ("mysql_error", "Si"),
    ("mysql_escape_string", "sSi"),
    ("mysql_format", "iSsv"),
    ("mysql_set_charset", "si"),
    ("mysql_get_charset", "Si"),
    ("mysql_stat", "Si"),
    // Cache: metadata
    ("cache_get_row_count", "r"),
    ("cache_get_field_count", "r"),
    ("cache_get_result_count", "r"),
    ("cache_get_field_name", "iS"),
    ("cache_get_field_type", "i"),
    ("cache_set_result", "i"),
    // Cache: nilai by index
    ("cache_get_value_index", "iiS"),
    ("cache_get_value_index_int", "iir"),
    ("cache_get_value_index_float", "iir"),
    ("cache_get_value_index_bool", "iir"),
    ("cache_is_value_index_null", "iir"),
    // Cache: nilai by name
    ("cache_get_value_name", "isS"),
    ("cache_get_value_name_int", "isr"),
    ("cache_get_value_name_float", "isr"),
    ("cache_get_value_name_bool", "isr"),
    ("cache_is_value_name_null", "isr"),
    // Cache: lifecycle
    ("cache_save", ""),
    ("cache_delete", "i"),
    ("cache_set_active", "i"),
    ("cache_unset_active", ""),
    ("cache_is_any_active", ""),
    ("cache_is_valid", "i"),
    // Cache: hasil OK
    ("cache_affected_rows", ""),
    ("cache_insert_id", ""),
    ("cache_warning_count", ""),
    ("cache_get_query_exec_time", "i"),
    ("cache_get_query_string", "S"),
];

/// `E_ORM_ERROR` di .inc.
pub mod orm_error {
    pub const INVALID: i32 = 0;
    pub const OK: i32 = 1;
    pub const NO_DATA: i32 = 2;
}

const DEFAULT_CHARSET: &str = "utf8mb4_general_ci";
/// CR_SSL_CONNECTION_ERROR: connect ditolak karena SSL diminta tapi
/// wire tidak punya TLS (jangan plaintext diam-diam).
const ERRNO_SSL_UNSUPPORTED: i32 = 2026;

// ---------------------------------------------------------------------------
// Opsi
// ---------------------------------------------------------------------------

/// `MySQLOpt` (`mysql_init_options`/`mysql_set_option`).
#[derive(Debug, Clone)]
pub struct Options {
    pub auto_reconnect: bool,
    pub multi_statements: bool,
    pub pool_size: i32,
    pub server_port: i32,
    pub ssl_enable: bool,
    pub ssl_key_file: String,
    pub ssl_cert_file: String,
    pub ssl_ca_file: String,
    pub ssl_ca_path: String,
    pub ssl_cipher: String,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            auto_reconnect: true,
            multi_statements: false,
            pool_size: 2,
            server_port: 3306,
            ssl_enable: false,
            ssl_key_file: String::new(),
            ssl_cert_file: String::new(),
            ssl_ca_file: String::new(),
            ssl_ca_path: String::new(),
            ssl_cipher: String::new(),
        }
    }
}

impl Options {
    /// `E_MYSQL_OPTION`: 0 AUTO_RECONNECT, 1 MULTI_STATEMENTS,
    /// 2 POOL_SIZE, 3 SERVER_PORT, 4 SSL_ENABLE, 5..9 SSL_* string.
    /// Mengembalikan false untuk type/nilai tidak valid.
    fn set(&mut self, ty: i32, cell: i32, string: &str) -> bool {
        match ty {
            0 => self.auto_reconnect = cell != 0,
            1 => self.multi_statements = cell != 0,
            2 => {
                if !(1..=64).contains(&cell) {
                    return false;
                }
                self.pool_size = cell;
            }
            3 => {
                if !(1..=65535).contains(&cell) {
                    return false;
                }
                self.server_port = cell;
            }
            4 => self.ssl_enable = cell != 0,
            5 => self.ssl_key_file = string.to_string(),
            6 => self.ssl_cert_file = string.to_string(),
            7 => self.ssl_ca_file = string.to_string(),
            8 => self.ssl_ca_path = string.to_string(),
            9 => self.ssl_cipher = string.to_string(),
            _ => return false,
        }
        true
    }
}

#[derive(Debug, Clone)]
struct ConnParams {
    host: String,
    user: String,
    password: String,
    database: String,
    options: Options,
    charset: String,
}

impl ConnParams {
    fn connect_options(&self) -> wire::ConnectOptions {
        wire::ConnectOptions {
            charset: self.charset.clone(),
            multi_statements: self.options.multi_statements,
            ..Default::default()
        }
    }
    fn connect(&self) -> Result<Conn, MysqlError> {
        Conn::connect_with_options(
            &self.host,
            self.options.server_port as u16,
            &self.user,
            &self.password,
            &self.database,
            &self.connect_options(),
        )
    }
    fn same_target(&self, other: &ConnParams) -> bool {
        self.host == other.host
            && self.user == other.user
            && self.password == other.password
            && self.database == other.database
            && self.options.server_port == other.options.server_port
    }
}

fn error_parts(e: &MysqlError) -> (i32, String) {
    let msg = match e {
        MysqlError::Server { message, .. } => message.clone(),
        other => other.to_string(),
    };
    (e.errno() as i32, msg)
}

// ---------------------------------------------------------------------------
// mysql.ini (mysql_connect_file)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct IniConfig {
    host: String,
    user: String,
    password: String,
    database: String,
    options: Options,
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Parse `mysql.ini`: baris `key = value`, komentar `;`/`#`, header
/// section diabaikan, key case-insensitive, nilai boleh berquote.
fn parse_mysql_ini(text: &str) -> IniConfig {
    let mut cfg = IniConfig {
        host: "localhost".to_string(),
        ..Default::default()
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let mut value = value.trim().to_string();
        if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            value = value[1..value.len() - 1].to_string();
        }
        match key.as_str() {
            "hostname" | "host" => cfg.host = value,
            "username" | "user" => cfg.user = value,
            "password" | "pass" => cfg.password = value,
            "database" | "db" => cfg.database = value,
            "port" | "server_port" => {
                if let Ok(p) = value.parse() {
                    cfg.options.set(3, p, "");
                }
            }
            "auto_reconnect" => {
                if let Some(b) = parse_bool(&value) {
                    cfg.options.set(0, b as i32, "");
                }
            }
            "multi_statements" => {
                if let Some(b) = parse_bool(&value) {
                    cfg.options.set(1, b as i32, "");
                }
            }
            "pool_size" => {
                if let Ok(p) = value.parse() {
                    cfg.options.set(2, p, "");
                }
            }
            "ssl_enable" => {
                if let Some(b) = parse_bool(&value) {
                    cfg.options.set(4, b as i32, "");
                }
            }
            "ssl_key_file" => {
                cfg.options.set(5, 0, &value);
            }
            "ssl_cert_file" => {
                cfg.options.set(6, 0, &value);
            }
            "ssl_ca_file" => {
                cfg.options.set(7, 0, &value);
            }
            "ssl_ca_path" => {
                cfg.options.set(8, 0, &value);
            }
            "ssl_cipher" => {
                cfg.options.set(9, 0, &value);
            }
            _ => {}
        }
    }
    cfg
}

// ---------------------------------------------------------------------------
// mysql_format + format callback
// ---------------------------------------------------------------------------

/// Satu argumen variadic untuk [`mysql_format_str`]: nilai cell dan
/// tafsiran string-nya (yang dipakai tergantung specifier).
#[derive(Debug, Clone, Default)]
pub struct FmtArg {
    pub cell: i32,
    pub string: String,
}

fn pad(body: String, width: usize, left: bool, zero: bool) -> String {
    let len = body.chars().count();
    if len >= width {
        return body;
    }
    let fill = width - len;
    if left {
        format!("{body}{}", " ".repeat(fill))
    } else if zero {
        // Nol sesudah tanda / prefix 0x.
        let (head, tail) = if let Some(rest) = body.strip_prefix('-') {
            ("-", rest)
        } else if let Some(rest) = body.strip_prefix('+') {
            ("+", rest)
        } else if let Some(rest) = body.strip_prefix("0x") {
            ("0x", rest)
        } else if let Some(rest) = body.strip_prefix("0X") {
            ("0X", rest)
        } else {
            ("", body.as_str())
        };
        format!("{head}{}{tail}", "0".repeat(fill))
    } else {
        format!("{}{body}", " ".repeat(fill))
    }
}

/// `mysql_format` R41: `%b` biner, `%c` karakter, `%d`/`%i` integer,
/// `%e` string ter-escape MySQL, `%f` float, `%s` string, `%x`/`%X`
/// heksadesimal, `%%` persen literal. Modifier gaya printf yang
/// didukung: flag `-`, `+`, spasi, `0`, `#` (prefix 0x), lebar,
/// dan `.presisi` (desimal %f, potong %s/%e, digit minimum
/// %d/%x/%b). Specifier tak dikenal dibiarkan literal dan tidak
/// mengonsumsi argumen; argumen kurang = 0/kosong.
pub fn mysql_format_str(format: &str, args: &[FmtArg]) -> String {
    let chars: Vec<char> = format.chars().collect();
    let mut out = String::with_capacity(format.len() + 16);
    let mut i = 0usize;
    let mut arg_idx = 0usize;
    while i < chars.len() {
        if chars[i] != '%' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        if i >= chars.len() {
            out.push('%');
            break;
        }
        let (mut left, mut plus, mut space, mut zero, mut alt) =
            (false, false, false, false, false);
        while i < chars.len() && matches!(chars[i], '-' | '+' | ' ' | '0' | '#') {
            match chars[i] {
                '-' => left = true,
                '+' => plus = true,
                ' ' => space = true,
                '0' => zero = true,
                '#' => alt = true,
                _ => unreachable!(),
            }
            i += 1;
        }
        let mut width = 0usize;
        while i < chars.len() && chars[i].is_ascii_digit() {
            width = width.saturating_mul(10) + (chars[i] as usize - '0' as usize);
            i += 1;
        }
        let mut precision: Option<usize> = None;
        if i < chars.len() && chars[i] == '.' {
            i += 1;
            let mut p = 0usize;
            while i < chars.len() && chars[i].is_ascii_digit() {
                p = p.saturating_mul(10) + (chars[i] as usize - '0' as usize);
                i += 1;
            }
            precision = Some(p);
        }
        if i >= chars.len() {
            out.extend(&chars[start..]);
            break;
        }
        let spec = chars[i];
        i += 1;
        if spec == '%' {
            out.push_str(&pad("%".to_string(), width, left, false));
            continue;
        }
        if !matches!(spec, 'b' | 'c' | 'd' | 'i' | 'e' | 'f' | 's' | 'x' | 'X') {
            out.extend(&chars[start..i]);
            continue;
        }
        let arg = args.get(arg_idx).cloned().unwrap_or_default();
        arg_idx += 1;
        let body = match spec {
            'd' | 'i' => {
                let v = arg.cell;
                let mut digits = v.unsigned_abs().to_string();
                if let Some(p) = precision {
                    if digits.len() < p {
                        digits = format!("{}{digits}", "0".repeat(p - digits.len()));
                    }
                }
                let sign = if v < 0 {
                    "-"
                } else if plus {
                    "+"
                } else if space {
                    " "
                } else {
                    ""
                };
                format!("{sign}{digits}")
            }
            'f' => {
                let v = f32::from_bits(arg.cell as u32) as f64;
                let p = precision.unwrap_or(6);
                let mut s = if v.is_nan() {
                    "nan".to_string()
                } else if v.is_infinite() {
                    if v < 0.0 { "-inf" } else { "inf" }.to_string()
                } else {
                    format!("{v:.p$}")
                };
                if !s.starts_with('-') && (plus || space) {
                    s = format!("{}{s}", if plus { "+" } else { " " });
                }
                s
            }
            's' | 'e' => {
                let mut s = arg.string.clone();
                if let Some(p) = precision {
                    s = s.chars().take(p).collect();
                }
                if spec == 'e' {
                    wire::escape_string(&s)
                } else {
                    s
                }
            }
            'x' | 'X' => {
                let v = arg.cell as u32;
                let mut digits = if spec == 'x' {
                    format!("{v:x}")
                } else {
                    format!("{v:X}")
                };
                if let Some(p) = precision {
                    if digits.len() < p {
                        digits = format!("{}{digits}", "0".repeat(p - digits.len()));
                    }
                }
                if alt && v != 0 {
                    format!("{}{digits}", if spec == 'x' { "0x" } else { "0X" })
                } else {
                    digits
                }
            }
            'b' => {
                let mut digits = format!("{:b}", arg.cell as u32);
                if let Some(p) = precision {
                    if digits.len() < p {
                        digits = format!("{}{digits}", "0".repeat(p - digits.len()));
                    }
                }
                digits
            }
            'c' => {
                let b = (arg.cell & 0xff) as u8;
                if b == 0 {
                    "\0".to_string()
                } else {
                    (b as char).to_string()
                }
            }
            _ => unreachable!(),
        };
        let zero_pad = zero && !left && matches!(spec, 'd' | 'i' | 'f' | 'x' | 'X' | 'b');
        out.push_str(&pad(body, width, left, zero_pad));
    }
    out
}

/// Argumen mentah variadic untuk format callback: cell, string, array.
#[derive(Debug, Clone, Default)]
pub struct RawArg {
    pub cell: i32,
    pub string: String,
    pub array: Vec<i32>,
}

/// Format callback tquery/pquery/ORM: `d`/`i`/`b` cell, `f` float,
/// `s` string, `a` array (argumen berikutnya = ukuran). Spasi/koma
/// diabaikan; karakter lain diperlakukan sebagai cell.
pub fn callback_values(format: &str, raw: &[RawArg]) -> Vec<Value> {
    let mut values = Vec::new();
    let mut idx = 0usize;
    for c in format.chars() {
        if c == ' ' || c == ',' {
            continue;
        }
        let arg = raw.get(idx).cloned().unwrap_or_default();
        idx += 1;
        match c {
            'f' => values.push(Value::Float(f32::from_bits(arg.cell as u32))),
            's' => values.push(Value::Str(arg.string)),
            'a' => {
                let size = raw.get(idx).map(|a| a.cell).unwrap_or(0);
                idx += 1;
                let mut arr = arg.array;
                if size >= 0 {
                    arr.truncate(size as usize);
                }
                values.push(Value::Array(arr));
            }
            _ => values.push(Value::Cell(arg.cell)),
        }
    }
    values
}

fn values_sig(values: &[Value]) -> String {
    values
        .iter()
        .map(|v| match v {
            Value::Cell(_) => 'i',
            Value::Float(_) => 'f',
            Value::Str(_) => 's',
            Value::Array(_) => 'a',
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Cache
// ---------------------------------------------------------------------------

/// Satu hasil query tersimpan: semua result set (multi-result),
/// indeks result aktif, teks query, dan waktu eksekusi.
#[derive(Debug, Clone)]
pub struct Cache {
    pub results: Vec<ResultSet>,
    pub current: usize,
    pub query: String,
    pub exec_time_us: u64,
    pub handle: i32,
}

impl Cache {
    fn result(&self) -> Option<&ResultSet> {
        self.results.get(self.current)
    }
}

enum ActiveCache {
    Saved(i32),
    /// Hasil `mysql_query(use_cache=false)` / async: `gen` menandai
    /// kepemilikan agar cleanup sesudah callback tidak melepas cache
    /// transient lain yang dipasang callback itu sendiri.
    Transient {
        cache: Box<Cache>,
        gen: u64,
    },
}

// ---------------------------------------------------------------------------
// ORM
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum OrmValue {
    Int(i32),
    Float(f32),
    Str(String),
}

impl OrmValue {
    fn literal(&self) -> String {
        match self {
            OrmValue::Int(v) => v.to_string(),
            OrmValue::Float(v) => {
                if v.is_finite() {
                    // Selalu ada titik desimal agar MySQL membacanya float.
                    let s = format!("{v}");
                    if s.contains('.') || s.contains('e') || s.contains('E') {
                        s
                    } else {
                        format!("{s}.0")
                    }
                } else {
                    "0.0".to_string()
                }
            }
            OrmValue::Str(s) => format!("'{}'", wire::escape_string(s)),
        }
    }
    fn is_zero(&self) -> bool {
        match self {
            OrmValue::Int(v) => *v == 0,
            OrmValue::Float(v) => *v == 0.0,
            OrmValue::Str(s) => s.is_empty(),
        }
    }
}

#[derive(Debug, Clone)]
struct OrmVar {
    column: String,
    value: OrmValue,
    /// Kapasitas buffer string Pawn (`orm_addvar_string`), 0 = bukan string.
    maxlen: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OrmOp {
    Select,
    Update,
    Insert,
    Delete,
}

#[derive(Debug)]
struct Orm {
    table: String,
    handle: i32,
    vars: Vec<OrmVar>,
    key: Option<String>,
    errno: i32,
    warned_snapshot: bool,
}

fn quote_ident(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

impl Orm {
    fn var(&self, column: &str) -> Option<&OrmVar> {
        self.vars
            .iter()
            .find(|v| v.column.eq_ignore_ascii_case(column))
    }
    fn key_var(&self) -> Option<&OrmVar> {
        self.key.as_deref().and_then(|k| self.var(k))
    }
    fn add_var(&mut self, var: OrmVar) {
        if let Some(existing) = self
            .vars
            .iter_mut()
            .find(|v| v.column.eq_ignore_ascii_case(&var.column))
        {
            *existing = var;
        } else {
            self.vars.push(var);
        }
    }
    /// Bangun SQL untuk operasi; `None` = konfigurasi tidak cukup
    /// (tanpa var/key), pemanggil mengembalikan 0 + ERROR_INVALID.
    fn build_query(&self, op: OrmOp) -> Option<String> {
        let table = quote_ident(&self.table);
        match op {
            OrmOp::Select | OrmOp::Delete => {
                let key = self.key_var()?;
                let verb = if op == OrmOp::Select {
                    "SELECT * FROM"
                } else {
                    "DELETE FROM"
                };
                Some(format!(
                    "{verb} {table} WHERE {} = {}",
                    quote_ident(&key.column),
                    key.value.literal()
                ))
            }
            OrmOp::Update => {
                let key = self.key_var()?;
                let sets: Vec<String> = self
                    .vars
                    .iter()
                    .filter(|v| !v.column.eq_ignore_ascii_case(&key.column))
                    .map(|v| format!("{} = {}", quote_ident(&v.column), v.value.literal()))
                    .collect();
                if sets.is_empty() {
                    return None;
                }
                Some(format!(
                    "UPDATE {table} SET {} WHERE {} = {}",
                    sets.join(", "),
                    quote_ident(&key.column),
                    key.value.literal()
                ))
            }
            OrmOp::Insert => {
                // Key nol/kosong = auto-increment: jangan disertakan.
                let cols: Vec<&OrmVar> = self
                    .vars
                    .iter()
                    .filter(|v| {
                        !(self
                            .key
                            .as_deref()
                            .is_some_and(|k| v.column.eq_ignore_ascii_case(k))
                            && v.value.is_zero())
                    })
                    .collect();
                if cols.is_empty() {
                    return None;
                }
                let names: Vec<String> = cols.iter().map(|v| quote_ident(&v.column)).collect();
                let values: Vec<String> = cols.iter().map(|v| v.value.literal()).collect();
                Some(format!(
                    "INSERT INTO {table} ({}) VALUES ({})",
                    names.join(", "),
                    values.join(", ")
                ))
            }
        }
    }
    /// `orm_save`: update bila key terisi, insert bila belum.
    fn save_op(&self) -> OrmOp {
        match self.key_var() {
            Some(k) if !k.value.is_zero() => OrmOp::Update,
            _ => OrmOp::Insert,
        }
    }
    /// Terapkan baris cache ke snapshot var. `false` = baris tidak ada.
    fn apply_row(&mut self, result: &ResultSet, row_idx: usize) -> bool {
        if row_idx >= result.rows.len() {
            return false;
        }
        for var in &mut self.vars {
            let Some(col) = result.column_index(&var.column) else {
                continue;
            };
            let cell = result.value_str(row_idx, col);
            var.value = match &var.value {
                OrmValue::Int(_) => OrmValue::Int(parse_cell_int(cell)),
                OrmValue::Float(_) => OrmValue::Float(parse_cell_float(cell)),
                OrmValue::Str(_) => {
                    let mut s = cell.unwrap_or("").to_string();
                    if var.maxlen > 0 {
                        s = s.chars().take(var.maxlen.saturating_sub(1)).collect();
                    }
                    OrmValue::Str(s)
                }
            };
        }
        true
    }
}

fn parse_cell_int(cell: Option<&str>) -> i32 {
    cell.and_then(|s| s.trim().parse::<i64>().ok())
        .map(|v| v.clamp(i32::MIN as i64, i32::MAX as i64) as i32)
        .unwrap_or(0)
}

fn parse_cell_float(cell: Option<&str>) -> f32 {
    cell.and_then(|s| s.trim().parse::<f32>().ok())
        .unwrap_or(0.0)
}

// ---------------------------------------------------------------------------
// State plugin
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueueKind {
    Threaded,
    Parallel,
}

struct Job {
    sql: String,
    callback: String,
    args: Vec<Value>,
    queue: QueueKind,
    orm: Option<(i32, OrmOp)>,
}

struct Handle {
    params: ConnParams,
    sync_conn: Option<Conn>,
    errno: i32,
    error: String,
    /// Koneksi gagal dan AUTO_RECONNECT mati: query berikutnya
    /// langsung gagal dengan error tersimpan.
    dead: bool,
    tqueue: VecDeque<Job>,
    t_running: bool,
    pqueue: VecDeque<Job>,
    p_running: usize,
}

impl Handle {
    fn unprocessed(&self) -> i32 {
        (self.tqueue.len() + self.pqueue.len() + usize::from(self.t_running) + self.p_running)
            as i32
    }
}

#[derive(Default)]
struct State {
    handles: BTreeMap<i32, Handle>,
    next_handle: i32,
    option_sets: BTreeMap<i32, Options>,
    next_option: i32,
    caches: BTreeMap<i32, Cache>,
    next_cache: i32,
    active: Option<ActiveCache>,
    next_gen: u64,
    orms: BTreeMap<i32, Orm>,
    next_orm: i32,
    duplicate_connections: bool,
    duplicate_warning: bool,
}

impl State {
    fn new() -> State {
        State {
            next_handle: 1,
            next_option: 1,
            next_cache: 1,
            next_orm: 1,
            duplicate_connections: true,
            duplicate_warning: true,
            ..Default::default()
        }
    }

    fn active_cache(&self) -> Option<&Cache> {
        match &self.active {
            Some(ActiveCache::Saved(id)) => self.caches.get(id),
            Some(ActiveCache::Transient { cache, .. }) => Some(cache),
            None => None,
        }
    }
    fn active_cache_mut(&mut self) -> Option<&mut Cache> {
        match &mut self.active {
            Some(ActiveCache::Saved(id)) => {
                let id = *id;
                self.caches.get_mut(&id)
            }
            Some(ActiveCache::Transient { cache, .. }) => Some(cache),
            None => None,
        }
    }
    fn active_result(&self) -> Option<&ResultSet> {
        self.active_cache().and_then(|c| c.result())
    }
    fn set_active_transient(&mut self, cache: Cache) -> u64 {
        self.next_gen += 1;
        let gen = self.next_gen;
        self.active = Some(ActiveCache::Transient {
            cache: Box::new(cache),
            gen,
        });
        gen
    }
    /// Lepas cache transient milik `gen` (sesudah callback), kecuali
    /// callback sudah menyimpan/menggantinya.
    fn end_transient(&mut self, gen: u64) {
        if matches!(&self.active, Some(ActiveCache::Transient { gen: g, .. }) if *g == gen) {
            self.active = None;
        }
    }
    fn cache_save(&mut self) -> i32 {
        let Some(cache) = self.active_cache().cloned() else {
            return 0;
        };
        let id = self.next_cache;
        self.next_cache += 1;
        self.caches.insert(id, cache);
        self.active = Some(ActiveCache::Saved(id));
        id
    }

    /// Ambil job berikutnya yang boleh jalan untuk handle ini,
    /// tandai berjalan. `Err((errno,msg))` = handle mati tanpa
    /// auto-reconnect, job langsung gagal tanpa connect.
    fn take_job(&mut self, handle_id: i32) -> Option<(Job, ConnParams, Option<(i32, String)>)> {
        let handle = self.handles.get_mut(&handle_id)?;
        let job = if !handle.t_running && !handle.tqueue.is_empty() {
            handle.t_running = true;
            handle.tqueue.pop_front().unwrap()
        } else if handle.p_running < handle.params.options.pool_size.max(1) as usize
            && !handle.pqueue.is_empty()
        {
            handle.p_running += 1;
            handle.pqueue.pop_front().unwrap()
        } else {
            return None;
        };
        let dead_error = if handle.dead && !handle.params.options.auto_reconnect {
            Some((handle.errno, handle.error.clone()))
        } else {
            None
        };
        Some((job, handle.params.clone(), dead_error))
    }

    fn enqueue(&mut self, handle_id: i32, job: Job) -> bool {
        match self.handles.get_mut(&handle_id) {
            Some(handle) => {
                match job.queue {
                    QueueKind::Threaded => handle.tqueue.push_back(job),
                    QueueKind::Parallel => handle.pqueue.push_back(job),
                }
                true
            }
            None => false,
        }
    }
}

type Shared = Arc<Mutex<State>>;

fn lock(state: &Shared) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------------------
// Eksekusi query
// ---------------------------------------------------------------------------

type QueryOutcome = Result<(Vec<ResultSet>, u64), (i32, String)>;

/// Query async: koneksi wire baru khusus query ini.
fn run_fresh_query(params: &ConnParams, sql: &str) -> QueryOutcome {
    if params.options.ssl_enable {
        return Err((
            ERRNO_SSL_UNSUPPORTED,
            "SSL_ENABLE aktif tetapi plugin Rust ini tidak punya TLS; koneksi ditolak agar tidak plaintext diam-diam".to_string(),
        ));
    }
    let mut conn = params.connect().map_err(|e| error_parts(&e))?;
    let start = Instant::now();
    let result = conn.query(sql);
    let micros = start.elapsed().as_micros() as u64;
    conn.quit();
    match result {
        Ok(results) => Ok((results, micros)),
        Err(e) => Err(error_parts(&e)),
    }
}

/// Query sinkron di koneksi handle. Lock state dipegang pemanggil:
/// native berjalan di main thread dan penyelesaian async antre di
/// main thread juga, jadi tidak ada deadlock; callback Pawn tidak
/// pernah dipanggil selama lock dipegang.
fn run_sync_query(handle: &mut Handle, sql: &str) -> QueryOutcome {
    if handle.params.options.ssl_enable {
        let err = (
            ERRNO_SSL_UNSUPPORTED,
            "SSL_ENABLE aktif tetapi plugin Rust ini tidak punya TLS; koneksi ditolak agar tidak plaintext diam-diam".to_string(),
        );
        handle.errno = err.0;
        handle.error = err.1.clone();
        return Err(err);
    }
    if handle.dead && !handle.params.options.auto_reconnect {
        return Err((handle.errno, handle.error.clone()));
    }
    let mut retried = false;
    loop {
        if handle.sync_conn.is_none() {
            match handle.params.connect() {
                Ok(conn) => {
                    handle.sync_conn = Some(conn);
                    handle.dead = false;
                }
                Err(e) => {
                    let (errno, msg) = error_parts(&e);
                    handle.errno = errno;
                    handle.error = msg.clone();
                    handle.dead = !handle.params.options.auto_reconnect;
                    return Err((errno, msg));
                }
            }
        }
        let conn = handle.sync_conn.as_mut().unwrap();
        let start = Instant::now();
        let result = conn.query(sql);
        let micros = start.elapsed().as_micros() as u64;
        match result {
            Ok(results) => {
                handle.errno = 0;
                handle.error.clear();
                return Ok((results, micros));
            }
            Err(e) => {
                let (errno, msg) = error_parts(&e);
                let transport = matches!(e, MysqlError::Io(_) | MysqlError::Protocol(_));
                if transport {
                    // Socket tidak bisa dipercaya lagi.
                    handle.sync_conn = None;
                    if handle.params.options.auto_reconnect && !retried {
                        retried = true;
                        continue;
                    }
                    handle.dead = !handle.params.options.auto_reconnect;
                }
                handle.errno = errno;
                handle.error = msg.clone();
                return Err((errno, msg));
            }
        }
    }
}

/// Apa yang harus dinyalakan ke Pawn sesudah job async selesai.
enum Completion {
    Callback {
        name: String,
        args: Vec<Value>,
    },
    QueryError {
        errno: i32,
        error: String,
        callback: String,
        query: String,
        handle: i32,
    },
    None,
}

/// Terapkan hasil job ke state (main thread, lock dipegang):
/// kurangi counter berjalan, update errno handle/ORM, aktifkan
/// cache transient. Mengembalikan aksi Pawn + gen transient.
fn apply_completion(
    state: &mut State,
    handle_id: i32,
    job: Job,
    outcome: QueryOutcome,
) -> (Completion, Option<u64>) {
    if let Some(handle) = state.handles.get_mut(&handle_id) {
        match job.queue {
            QueueKind::Threaded => handle.t_running = false,
            QueueKind::Parallel => handle.p_running = handle.p_running.saturating_sub(1),
        }
    }
    match outcome {
        Ok((results, micros)) => {
            if let Some(handle) = state.handles.get_mut(&handle_id) {
                handle.errno = 0;
                handle.error.clear();
                handle.dead = false;
            }
            if let Some((orm_id, op)) = job.orm {
                if let Some(orm) = state.orms.get_mut(&orm_id) {
                    orm.errno = match op {
                        OrmOp::Select if results.first().map_or(0, |r| r.rows.len()) == 0 => {
                            orm_error::NO_DATA
                        }
                        _ => orm_error::OK,
                    };
                    if op == OrmOp::Insert {
                        let insert_id = results.first().map_or(0, |r| r.insert_id);
                        if insert_id > 0 {
                            if let Some(key_name) = orm.key.clone() {
                                if let Some(var) = orm
                                    .vars
                                    .iter_mut()
                                    .find(|v| v.column.eq_ignore_ascii_case(&key_name))
                                {
                                    if matches!(var.value, OrmValue::Int(_)) {
                                        var.value = OrmValue::Int(insert_id as i32);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let gen = state.set_active_transient(Cache {
                results,
                current: 0,
                query: job.sql.clone(),
                exec_time_us: micros,
                handle: handle_id,
            });
            let completion = if job.callback.is_empty() {
                Completion::None
            } else {
                Completion::Callback {
                    name: job.callback.clone(),
                    args: job.args.clone(),
                }
            };
            (completion, Some(gen))
        }
        Err((errno, error)) => {
            if let Some(handle) = state.handles.get_mut(&handle_id) {
                handle.errno = errno;
                handle.error = error.clone();
            }
            if let Some((orm_id, _)) = job.orm {
                if let Some(orm) = state.orms.get_mut(&orm_id) {
                    orm.errno = orm_error::INVALID;
                }
            }
            (
                Completion::QueryError {
                    errno,
                    error,
                    callback: job.callback.clone(),
                    query: job.sql.clone(),
                    handle: handle_id,
                },
                None,
            )
        }
    }
}

fn fire_completion(host: &Host, completion: Completion) {
    match completion {
        Completion::Callback { name, args } => {
            let sig = values_sig(&args);
            let _ = host.call_forward(ForwardTarget::All, &name, &sig, &args);
        }
        Completion::QueryError {
            errno,
            error,
            callback,
            query,
            handle,
        } => {
            host.log_error(&format!(
                "[mysql] query error {errno} (handle {handle}): {error} | query: {query}"
            ));
            let _ = host.call_forward(
                ForwardTarget::All,
                "OnQueryError",
                "isssi",
                &[
                    Value::Cell(errno),
                    Value::Str(error),
                    Value::Str(callback),
                    Value::Str(query),
                    Value::Cell(handle),
                ],
            );
        }
        Completion::None => {}
    }
}

/// Selesaikan job di main thread: terapkan, nyalakan callback/
/// OnQueryError tanpa lock, bersihkan transient, dispatch antrean.
fn complete_job(host: &Host, state: &Shared, handle_id: i32, job: Job, outcome: QueryOutcome) {
    let (completion, gen) = {
        let mut st = lock(state);
        apply_completion(&mut st, handle_id, job, outcome)
    };
    fire_completion(host, completion);
    if let Some(gen) = gen {
        lock(state).end_transient(gen);
    }
    dispatch(host, state, handle_id);
}

/// Jalankan job antrean yang kapasitasnya tersedia (main thread).
fn dispatch(host: &Host, state: &Shared, handle_id: i32) {
    loop {
        let taken = lock(state).take_job(handle_id);
        let Some((job, params, dead_error)) = taken else {
            return;
        };
        let host2 = *host;
        let state2 = state.clone();
        if let Some(err) = dead_error {
            // Tetap async: callback tidak boleh menyala sebelum
            // native tquery/pquery kembali.
            host.post_main_thread(move || {
                complete_job(&host2, &state2, handle_id, job, Err(err));
            });
            continue;
        }
        host.spawn_async(move || {
            let outcome = run_fresh_query(&params, &job.sql);
            host2.post_main_thread(move || {
                complete_job(&host2, &state2, handle_id, job, outcome);
            });
        });
    }
}

/// `mysql_stat` dari baris `SHOW GLOBAL STATUS` (nama, nilai),
/// format gaya `mysql_stat()` klien C.
fn format_stat(rows: &[(String, String)]) -> String {
    let get = |key: &str| -> u64 {
        rows.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(0)
    };
    let uptime = get("Uptime");
    let questions = get("Questions");
    let qps = if uptime > 0 {
        questions as f64 / uptime as f64
    } else {
        0.0
    };
    format!(
        "Uptime: {uptime}  Threads: {}  Questions: {questions}  Slow queries: {}  Opens: {}  Flush tables: {}  Open tables: {}  Queries per second avg: {qps:.3}",
        get("Threads_connected"),
        get("Slow_queries"),
        get("Opened_tables"),
        get("Flush_commands"),
        get("Open_tables"),
    )
}

// ---------------------------------------------------------------------------
// Lapisan native
// ---------------------------------------------------------------------------

fn variadic_raw(call: &NativeCall, first: usize, format: &str) -> Vec<RawArg> {
    let count = call.arg_count().saturating_sub(first);
    (0..count)
        .map(|n| {
            let idx = first + n;
            RawArg {
                cell: call.cell(idx),
                string: if format.contains('s') || format.contains('e') {
                    call.string(idx)
                } else {
                    String::new()
                },
                array: if format.contains('a') {
                    call.array(idx)
                } else {
                    Vec::new()
                },
            }
        })
        .collect()
}

fn write_str_out(call: &mut NativeCall, idx: usize, s: &str) -> i32 {
    call.write_string(idx, s);
    s.len() as i32
}

/// Buat handle baru: cek duplikat, coba connect sinkron sekali
/// (kecuali SSL diminta), simpan. Selalu mengembalikan id handle
/// valid kecuali opsi tidak dikenal (ditangani pemanggil).
fn create_handle(host: &Host, state: &Shared, params: ConnParams) -> i32 {
    {
        let st = lock(state);
        if let Some((existing_id, _)) = st
            .handles
            .iter()
            .find(|(_, h)| h.params.same_target(&params))
        {
            let existing_id = *existing_id;
            if !st.duplicate_connections {
                if st.duplicate_warning {
                    host.log_warn(&format!(
                        "[mysql] koneksi duplikat ke {}@{} ditolak (DUPLICATE_CONNECTIONS mati), memakai handle {existing_id}",
                        params.user, params.host
                    ));
                }
                return existing_id;
            }
            if st.duplicate_warning {
                host.log_warn(&format!(
                    "[mysql] koneksi duplikat ke {}@{} (handle lama {existing_id})",
                    params.user, params.host
                ));
            }
        }
    }
    let (sync_conn, errno, error, dead) = if params.options.ssl_enable {
        let msg = "SSL_ENABLE aktif tetapi plugin Rust ini tidak punya TLS; koneksi ditolak agar tidak plaintext diam-diam".to_string();
        host.log_error(&format!("[mysql] {msg}"));
        (None, ERRNO_SSL_UNSUPPORTED, msg, true)
    } else {
        match params.connect() {
            Ok(conn) => (Some(conn), 0, String::new(), false),
            Err(e) => {
                let (errno, msg) = error_parts(&e);
                host.log_error(&format!(
                    "[mysql] connect {}@{}:{}/{} gagal ({errno}): {msg}",
                    params.user, params.host, params.options.server_port, params.database
                ));
                (None, errno, msg, !params.options.auto_reconnect)
            }
        }
    };
    let mut st = lock(state);
    let id = st.next_handle;
    st.next_handle += 1;
    st.handles.insert(
        id,
        Handle {
            params,
            sync_conn,
            errno,
            error,
            dead,
            tqueue: VecDeque::new(),
            t_running: false,
            pqueue: VecDeque::new(),
            p_running: 0,
        },
    );
    id
}

/// `mysql_query`/`mysql_query_file`: sinkron, cache aktif, kembalikan
/// id cache tersimpan (use_cache) atau 0. Error -> OnQueryError.
fn sync_query_native(
    host: &Host,
    state: &Shared,
    handle_id: i32,
    sql: &str,
    use_cache: bool,
) -> i32 {
    let outcome = {
        let mut st = lock(state);
        match st.handles.get_mut(&handle_id) {
            Some(handle) => run_sync_query(handle, sql),
            None => Err((2006, format!("handle MySQL {handle_id} tidak valid"))),
        }
    };
    match outcome {
        Ok((results, micros)) => {
            let cache = Cache {
                results,
                current: 0,
                query: sql.to_string(),
                exec_time_us: micros,
                handle: handle_id,
            };
            let mut st = lock(state);
            if use_cache {
                let id = st.next_cache;
                st.next_cache += 1;
                st.caches.insert(id, cache);
                st.active = Some(ActiveCache::Saved(id));
                id
            } else {
                st.set_active_transient(cache);
                0
            }
        }
        Err((errno, error)) => {
            fire_completion(
                host,
                Completion::QueryError {
                    errno,
                    error,
                    callback: String::new(),
                    query: sql.to_string(),
                    handle: handle_id,
                },
            );
            0
        }
    }
}

fn enqueue_query(host: &Host, state: &Shared, handle_id: i32, job: Job) -> i32 {
    let queued = lock(state).enqueue(handle_id, job);
    if !queued {
        host.log_error(&format!(
            "[mysql] query async ke handle tidak valid {handle_id} dibuang"
        ));
        return 0;
    }
    dispatch(host, state, handle_id);
    1
}

/// Nilai sel cache aktif: `None` luar = baris/kolom tidak valid,
/// `None` dalam = SQL NULL.
fn cache_cell(state: &State, row: i32, col: Option<usize>) -> Option<Option<String>> {
    let result = state.active_result()?;
    let col = col?;
    if row < 0 || row as usize >= result.rows.len() || col >= result.columns.len() {
        return None;
    }
    Some(result.value_str(row as usize, col).map(|s| s.to_string()))
}

fn handle_native(name: &str, host: &Host, state: &Shared, call: &mut NativeCall) -> i32 {
    match name {
        // ---- ORM ----
        "orm_create" => {
            let table = call.string(0);
            let handle_id = call.cell(1);
            if table.is_empty() {
                return 0;
            }
            let mut st = lock(state);
            if !st.handles.contains_key(&handle_id) {
                return 0;
            }
            let id = st.next_orm;
            st.next_orm += 1;
            st.orms.insert(
                id,
                Orm {
                    table,
                    handle: handle_id,
                    vars: Vec::new(),
                    key: None,
                    errno: orm_error::OK,
                    warned_snapshot: false,
                },
            );
            id
        }
        "orm_destroy" => i32::from(lock(state).orms.remove(&call.cell(0)).is_some()),
        "orm_errno" => lock(state)
            .orms
            .get(&call.cell(0))
            .map_or(orm_error::INVALID, |o| o.errno),
        "orm_apply_cache" => {
            let (orm_id, row_idx, result_idx) = (call.cell(0), call.cell(1), call.cell(2));
            let mut st = lock(state);
            // Salin mini result set (kolom + satu baris) agar tidak
            // meminjam cache aktif dan ORM bersamaan.
            let mini = st.active_cache().and_then(|cache| {
                let result = cache.results.get(result_idx.max(0) as usize)?;
                if row_idx < 0 || row_idx as usize >= result.rows.len() {
                    return Some(None);
                }
                Some(Some(ResultSet {
                    columns: result.columns.clone(),
                    rows: vec![result.rows[row_idx as usize].clone()],
                    ..Default::default()
                }))
            });
            let Some(orm) = st.orms.get_mut(&orm_id) else {
                return 0;
            };
            match mini {
                Some(Some(result)) => {
                    let ok = orm.apply_row(&result, 0);
                    orm.errno = if ok {
                        orm_error::OK
                    } else {
                        orm_error::NO_DATA
                    };
                    i32::from(ok)
                }
                Some(None) => {
                    orm.errno = orm_error::NO_DATA;
                    0
                }
                None => {
                    orm.errno = orm_error::INVALID;
                    0
                }
            }
        }
        "orm_select" | "orm_load" | "orm_update" | "orm_insert" | "orm_delete" | "orm_save" => {
            let orm_id = call.cell(0);
            let callback = call.string(1);
            let format = call.string(2);
            let args = callback_values(&format, &variadic_raw(call, 3, &format));
            let built = {
                let mut st = lock(state);
                match st.orms.get_mut(&orm_id) {
                    Some(orm) => {
                        let op = match name {
                            "orm_select" | "orm_load" => OrmOp::Select,
                            "orm_update" => OrmOp::Update,
                            "orm_insert" => OrmOp::Insert,
                            "orm_delete" => OrmOp::Delete,
                            _ => orm.save_op(),
                        };
                        match orm.build_query(op) {
                            Some(sql) => Some((orm.handle, op, sql)),
                            None => {
                                orm.errno = orm_error::INVALID;
                                None
                            }
                        }
                    }
                    None => None,
                }
            };
            match built {
                Some((handle_id, op, sql)) => enqueue_query(
                    host,
                    state,
                    handle_id,
                    Job {
                        sql,
                        callback,
                        args,
                        queue: QueueKind::Threaded,
                        orm: Some((orm_id, op)),
                    },
                ),
                None => 0,
            }
        }
        "orm_addvar_int" | "orm_addvar_float" | "orm_addvar_string" => {
            let orm_id = call.cell(0);
            let var = match name {
                "orm_addvar_int" => OrmVar {
                    column: call.string(2),
                    value: OrmValue::Int(call.ref_value(1)),
                    maxlen: 0,
                },
                "orm_addvar_float" => OrmVar {
                    column: call.string(2),
                    value: OrmValue::Float(f32::from_bits(call.ref_value(1) as u32)),
                    maxlen: 0,
                },
                _ => OrmVar {
                    column: call.string(3),
                    value: OrmValue::Str(call.string(1)),
                    maxlen: call.cell(2).max(0) as usize,
                },
            };
            if var.column.is_empty() {
                return 0;
            }
            let warn = {
                let mut st = lock(state);
                match st.orms.get_mut(&orm_id) {
                    Some(orm) => {
                        let warn = !orm.warned_snapshot;
                        orm.warned_snapshot = true;
                        orm.add_var(var);
                        Some(warn)
                    }
                    None => None,
                }
            };
            match warn {
                Some(true) => {
                    host.log_warn(
                        "[mysql] ORM memakai snapshot nilai orm_addvar_* (ABI tidak memberi akses persisten ke variabel Pawn): orm_apply_cache tidak menulis balik ke variabel script; baca cache_get_value_* di callback atau panggil orm_addvar_* ulang sebelum orm_update/save",
                    );
                    1
                }
                Some(false) => 1,
                None => 0,
            }
        }
        "orm_clear_vars" => {
            let mut st = lock(state);
            match st.orms.get_mut(&call.cell(0)) {
                Some(orm) => {
                    orm.vars.clear();
                    orm.key = None;
                    1
                }
                None => 0,
            }
        }
        "orm_delvar" => {
            let column = call.string(1);
            let mut st = lock(state);
            match st.orms.get_mut(&call.cell(0)) {
                Some(orm) => {
                    let before = orm.vars.len();
                    orm.vars.retain(|v| !v.column.eq_ignore_ascii_case(&column));
                    if orm
                        .key
                        .as_deref()
                        .is_some_and(|k| k.eq_ignore_ascii_case(&column))
                    {
                        orm.key = None;
                    }
                    i32::from(orm.vars.len() != before)
                }
                None => 0,
            }
        }
        "orm_setkey" => {
            let column = call.string(1);
            if column.is_empty() {
                return 0;
            }
            let mut st = lock(state);
            match st.orms.get_mut(&call.cell(0)) {
                Some(orm) => {
                    orm.key = Some(column);
                    1
                }
                None => 0,
            }
        }

        // ---- Koneksi & opsi ----
        "mysql_connect" => {
            let option_id = call.cell(4);
            let options = if option_id == 0 {
                Options::default()
            } else {
                match lock(state).option_sets.get(&option_id).cloned() {
                    Some(o) => o,
                    None => {
                        host.log_error(&format!(
                            "[mysql] mysql_connect dengan MySQLOpt tidak valid {option_id}"
                        ));
                        return 0;
                    }
                }
            };
            create_handle(
                host,
                state,
                ConnParams {
                    host: call.string(0),
                    user: call.string(1),
                    password: call.string(2),
                    database: call.string(3),
                    options,
                    charset: DEFAULT_CHARSET.to_string(),
                },
            )
        }
        "mysql_connect_file" => {
            let path = call.string(0);
            let path = if path.is_empty() {
                "mysql.ini".to_string()
            } else {
                path
            };
            match std::fs::read_to_string(&path) {
                Ok(text) => {
                    let ini = parse_mysql_ini(&text);
                    create_handle(
                        host,
                        state,
                        ConnParams {
                            host: ini.host,
                            user: ini.user,
                            password: ini.password,
                            database: ini.database,
                            options: ini.options,
                            charset: DEFAULT_CHARSET.to_string(),
                        },
                    )
                }
                Err(e) => {
                    host.log_error(&format!("[mysql] mysql_connect_file {path}: {e}"));
                    0
                }
            }
        }
        "mysql_close" => {
            // Drop Handle menutup koneksi sinkron (COM_QUIT).
            // Job antrean dibuang; job berjalan tetap menyampaikan
            // callback-nya saat selesai.
            i32::from(lock(state).handles.remove(&call.cell(0)).is_some())
        }
        "mysql_unprocessed_queries" => lock(state)
            .handles
            .get(&call.cell(0))
            .map_or(0, |h| h.unprocessed()),
        "mysql_global_options" => {
            let (ty, value) = (call.cell(0), call.cell(1) != 0);
            let mut st = lock(state);
            match ty {
                0 => st.duplicate_connections = value,
                1 => st.duplicate_warning = value,
                _ => return 0,
            }
            1
        }
        "mysql_init_options" => {
            let mut st = lock(state);
            let id = st.next_option;
            st.next_option += 1;
            st.option_sets.insert(id, Options::default());
            id
        }
        "mysql_set_option" => {
            let (option_id, ty) = (call.cell(0), call.cell(1));
            let cell = call.cell(2);
            let string = call.string(2);
            let mut st = lock(state);
            match st.option_sets.get_mut(&option_id) {
                Some(options) => i32::from(options.set(ty, cell, &string)),
                None => 0,
            }
        }

        // ---- Query ----
        "mysql_tquery" | "mysql_pquery" | "mysql_tquery_file" => {
            let handle_id = call.cell(0);
            let sql = if name == "mysql_tquery_file" {
                let path = call.string(1);
                match std::fs::read_to_string(&path) {
                    Ok(text) => text,
                    Err(e) => {
                        host.log_error(&format!("[mysql] mysql_tquery_file {path}: {e}"));
                        return 0;
                    }
                }
            } else {
                call.string(1)
            };
            let callback = call.string(2);
            let format = call.string(3);
            let args = callback_values(&format, &variadic_raw(call, 4, &format));
            enqueue_query(
                host,
                state,
                handle_id,
                Job {
                    sql,
                    callback,
                    args,
                    queue: if name == "mysql_pquery" {
                        QueueKind::Parallel
                    } else {
                        QueueKind::Threaded
                    },
                    orm: None,
                },
            )
        }
        "mysql_query" | "mysql_query_file" => {
            let handle_id = call.cell(0);
            let sql = if name == "mysql_query_file" {
                let path = call.string(1);
                match std::fs::read_to_string(&path) {
                    Ok(text) => text,
                    Err(e) => {
                        host.log_error(&format!("[mysql] mysql_query_file {path}: {e}"));
                        return 0;
                    }
                }
            } else {
                call.string(1)
            };
            sync_query_native(host, state, handle_id, &sql, call.cell(2) != 0)
        }

        // ---- Error & utilitas ----
        "mysql_errno" => lock(state)
            .handles
            .get(&call.cell(0))
            .map_or(0, |h| h.errno),
        "mysql_error" => {
            let error = lock(state)
                .handles
                .get(&call.cell(1))
                .map_or(String::new(), |h| h.error.clone());
            write_str_out(call, 0, &error)
        }
        "mysql_escape_string" => {
            let escaped = wire::escape_string(&call.string(0));
            write_str_out(call, 1, &escaped)
        }
        "mysql_format" => {
            let format = call.string(2);
            let raw = variadic_raw(call, 3, &format);
            let args: Vec<FmtArg> = raw
                .into_iter()
                .map(|r| FmtArg {
                    cell: r.cell,
                    string: r.string,
                })
                .collect();
            let formatted = mysql_format_str(&format, &args);
            write_str_out(call, 1, &formatted)
        }
        "mysql_set_charset" => {
            let charset = call.string(0);
            let handle_id = call.cell(1);
            if wire::charset_id(&charset).is_none() {
                host.log_error(&format!("[mysql] charset tidak dikenal: {charset}"));
                return 0;
            }
            let mut st = lock(state);
            let Some(handle) = st.handles.get_mut(&handle_id) else {
                return 0;
            };
            if let Some(conn) = handle.sync_conn.as_mut() {
                if let Err(e) = conn.set_charset(&charset) {
                    let (errno, msg) = error_parts(&e);
                    handle.errno = errno;
                    handle.error = msg;
                    return 0;
                }
            }
            handle.params.charset = charset;
            1
        }
        "mysql_get_charset" => {
            let charset = lock(state)
                .handles
                .get(&call.cell(1))
                .map_or(String::new(), |h| h.params.charset.clone());
            write_str_out(call, 0, &charset)
        }
        "mysql_stat" => {
            let handle_id = call.cell(1);
            let outcome = {
                let mut st = lock(state);
                match st.handles.get_mut(&handle_id) {
                    Some(handle) => run_sync_query(handle, "SHOW GLOBAL STATUS"),
                    None => Err((2006, format!("handle MySQL {handle_id} tidak valid"))),
                }
            };
            match outcome {
                Ok((results, _)) => {
                    let rows: Vec<(String, String)> = results
                        .first()
                        .map(|r| {
                            (0..r.rows.len())
                                .filter_map(|i| {
                                    Some((
                                        r.value_str(i, 0)?.to_string(),
                                        r.value_str(i, 1)?.to_string(),
                                    ))
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let stat = format_stat(&rows);
                    write_str_out(call, 0, &stat)
                }
                Err(_) => write_str_out(call, 0, ""),
            }
        }

        // ---- Cache: metadata ----
        "cache_get_row_count" | "cache_get_field_count" | "cache_get_result_count" => {
            let st = lock(state);
            let value = match name {
                "cache_get_row_count" => st.active_result().map(|r| r.rows.len() as i32),
                "cache_get_field_count" => st.active_result().map(|r| r.columns.len() as i32),
                _ => st.active_cache().map(|c| c.results.len() as i32),
            };
            call.write_ref(0, value.unwrap_or(0));
            i32::from(value.is_some())
        }
        "cache_get_field_name" => {
            let name_out = {
                let st = lock(state);
                st.active_result()
                    .and_then(|r| r.columns.get(call.cell(0).max(0) as usize))
                    .filter(|_| call.cell(0) >= 0)
                    .map(|c| c.name.clone())
            };
            match name_out {
                Some(n) => {
                    call.write_string(1, &n);
                    1
                }
                None => {
                    call.write_string(1, "");
                    0
                }
            }
        }
        "cache_get_field_type" => {
            let st = lock(state);
            if call.cell(0) < 0 {
                return -1;
            }
            st.active_result()
                .and_then(|r| r.columns.get(call.cell(0) as usize))
                .map_or(-1, |c| c.type_id as i32)
        }
        "cache_set_result" => {
            let idx = call.cell(0);
            let mut st = lock(state);
            match st.active_cache_mut() {
                Some(cache) if idx >= 0 && (idx as usize) < cache.results.len() => {
                    cache.current = idx as usize;
                    1
                }
                _ => 0,
            }
        }

        // ---- Cache: nilai ----
        "cache_get_value_index" | "cache_get_value_name" => {
            let cell = {
                let st = lock(state);
                let col = if name.ends_with("_index") {
                    usize::try_from(call.cell(1)).ok()
                } else {
                    st.active_result()
                        .and_then(|r| r.column_index(&call.string(1)))
                };
                cache_cell(&st, call.cell(0), col)
            };
            match cell {
                Some(value) => {
                    call.write_string(2, value.as_deref().unwrap_or(""));
                    1
                }
                None => {
                    call.write_string(2, "");
                    0
                }
            }
        }
        "cache_get_value_index_int"
        | "cache_get_value_index_bool"
        | "cache_get_value_name_int"
        | "cache_get_value_name_bool"
        | "cache_get_value_index_float"
        | "cache_get_value_name_float"
        | "cache_is_value_index_null"
        | "cache_is_value_name_null" => {
            let cell = {
                let st = lock(state);
                let col = if name.contains("_index") {
                    usize::try_from(call.cell(1)).ok()
                } else {
                    st.active_result()
                        .and_then(|r| r.column_index(&call.string(1)))
                };
                cache_cell(&st, call.cell(0), col)
            };
            match cell {
                Some(value) => {
                    let out = if name.contains("_float") {
                        parse_cell_float(value.as_deref()).to_bits() as i32
                    } else if name.contains("_null") {
                        i32::from(value.is_none())
                    } else {
                        parse_cell_int(value.as_deref())
                    };
                    call.write_ref(2, out);
                    1
                }
                None => {
                    call.write_ref(2, 0);
                    0
                }
            }
        }

        // ---- Cache: lifecycle ----
        "cache_save" => lock(state).cache_save(),
        "cache_delete" => {
            let id = call.cell(0);
            let mut st = lock(state);
            let removed = st.caches.remove(&id).is_some();
            if matches!(&st.active, Some(ActiveCache::Saved(a)) if *a == id) {
                st.active = None;
            }
            i32::from(removed)
        }
        "cache_set_active" => {
            let id = call.cell(0);
            let mut st = lock(state);
            if st.caches.contains_key(&id) {
                st.active = Some(ActiveCache::Saved(id));
                1
            } else {
                0
            }
        }
        "cache_unset_active" => {
            let mut st = lock(state);
            i32::from(st.active.take().is_some())
        }
        "cache_is_any_active" => i32::from(lock(state).active.is_some()),
        "cache_is_valid" => i32::from(lock(state).caches.contains_key(&call.cell(0))),

        // ---- Cache: hasil OK ----
        "cache_affected_rows" => lock(state)
            .active_result()
            .map_or(-1, |r| r.affected_rows.min(i32::MAX as u64) as i32),
        "cache_insert_id" => lock(state)
            .active_result()
            .map_or(0, |r| r.insert_id.min(i32::MAX as u64) as i32),
        "cache_warning_count" => lock(state)
            .active_result()
            .map_or(0, |r| r.warning_count as i32),
        "cache_get_query_exec_time" => {
            let st = lock(state);
            match st.active_cache() {
                Some(cache) => {
                    let v = if call.cell(0) == 0 {
                        cache.exec_time_us / 1000
                    } else {
                        cache.exec_time_us
                    };
                    v.min(i32::MAX as u64) as i32
                }
                None => 0,
            }
        }
        "cache_get_query_string" => {
            let query = lock(state)
                .active_cache()
                .map_or(String::new(), |c| c.query.clone());
            if query.is_empty() && lock(state).active_cache().is_none() {
                call.write_string(0, "");
                0
            } else {
                write_str_out(call, 0, &query)
            }
        }
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// Plugin
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct MysqlPlugin {
    state: Option<Shared>,
}

impl Plugin for MysqlPlugin {
    fn name(&self) -> &'static str {
        "mysql"
    }
    fn version(&self) -> &'static str {
        "R41.4-rust"
    }
    fn capabilities(&self) -> u64 {
        samp_plugin_sdk::abi::CAP_ASYNC | samp_plugin_sdk::abi::CAP_FORWARD
    }
    fn on_load(&mut self, host: &Host) -> Result<(), String> {
        let state: Shared = Arc::new(Mutex::new(State::new()));
        self.state = Some(state.clone());
        for (name, sig) in NATIVES {
            let st = state.clone();
            let host2 = *host;
            host.register_native(name, sig, move |call| {
                handle_native(name, &host2, &st, call)
            })
            .map_err(|e| format!("{name} gagal daftar: {e}"))?;
        }
        host.log_info(&format!(
            "[mysql] plugin MySQL Rust siap ({} native, forward OnQueryError)",
            NATIVES.len()
        ));
        Ok(())
    }
    fn on_unload(&mut self) {
        if let Some(state) = &self.state {
            let mut st = lock(state);
            st.handles.clear(); // Drop menutup koneksi sinkron
            st.caches.clear();
            st.active = None;
            st.orms.clear();
        }
    }
}

export_plugin!(MysqlPlugin);

// ---------------------------------------------------------------------------
// Test
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;
    use wire::Column;

    fn col(name: &str, type_id: u8) -> Column {
        Column {
            catalog: "def".into(),
            schema: "gamedb".into(),
            table: "players".into(),
            org_table: "players".into(),
            name: name.into(),
            org_name: name.into(),
            charset: 45,
            column_length: 255,
            type_id,
            flags: 0,
            decimals: 0,
        }
    }

    fn fixture_result() -> ResultSet {
        ResultSet {
            columns: vec![
                col("id", 3),
                col("name", 253),
                col("score", 4),
                col("note", 253),
            ],
            rows: vec![
                vec![
                    Some(b"7".to_vec()),
                    Some(b"Farhan".to_vec()),
                    Some(b"12.5".to_vec()),
                    None,
                ],
                vec![
                    Some(b"-3".to_vec()),
                    Some(b"".to_vec()),
                    Some(b"0".to_vec()),
                    Some(b"halo".to_vec()),
                ],
            ],
            affected_rows: 2,
            insert_id: 99,
            warning_count: 1,
            status_flags: 0,
            info: String::new(),
            is_ok: false,
        }
    }

    fn dummy_handle(pool_size: i32) -> Handle {
        let mut options = Options::default();
        options.pool_size = pool_size;
        Handle {
            params: ConnParams {
                host: "127.0.0.1".into(),
                user: "root".into(),
                password: String::new(),
                database: "gamedb".into(),
                options,
                charset: DEFAULT_CHARSET.into(),
            },
            sync_conn: None,
            errno: 0,
            error: String::new(),
            dead: false,
            tqueue: VecDeque::new(),
            t_running: false,
            pqueue: VecDeque::new(),
            p_running: 0,
        }
    }

    fn job(queue: QueueKind, callback: &str) -> Job {
        Job {
            sql: "SELECT 1".into(),
            callback: callback.into(),
            args: vec![Value::Cell(5)],
            queue,
            orm: None,
        }
    }

    #[test]
    fn native_table_62_persis_inc() {
        assert_eq!(NATIVES.len(), 62);
        let mut names: Vec<&str> = NATIVES.iter().map(|(n, _)| *n).collect();
        names.sort_unstable();
        let unique = {
            let mut v = names.clone();
            v.dedup();
            v.len()
        };
        assert_eq!(unique, 62, "nama native duplikat");
        for (name, sig) in NATIVES {
            assert!(
                sig.chars().all(|c| "ifsSrvaA".contains(c)),
                "{name}: signature tidak valid {sig}"
            );
            if let Some(pos) = sig.find('v') {
                assert_eq!(pos, sig.len() - 1, "{name}: v bukan token terakhir");
            }
        }
        // Bandingkan dengan deklarasi native di pawn/a_mysql.inc.
        let inc = include_str!("../pawn/a_mysql.inc");
        let mut inc_names: Vec<String> = Vec::new();
        for line in inc.lines() {
            let line = line.trim();
            let Some(rest) = line.strip_prefix("native ") else {
                continue;
            };
            let Some(paren) = rest.find('(') else {
                continue;
            };
            let decl = &rest[..paren];
            let name = decl.rsplit(':').next().unwrap().trim();
            inc_names.push(name.to_string());
        }
        inc_names.sort();
        assert_eq!(inc_names.len(), 62, "jumlah native di .inc berubah");
        assert_eq!(
            inc_names,
            names.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            "tabel native tidak sama dengan a_mysql.inc"
        );
        assert!(inc.contains("forward OnQueryError(errorid, const error[], const callback[], const query[], MySQL:handle);"));
    }

    #[test]
    fn mysql_format_vektor() {
        let a = |cell: i32, string: &str| FmtArg {
            cell,
            string: string.to_string(),
        };
        let f = |fmt: &str, args: &[FmtArg]| mysql_format_str(fmt, args);
        assert_eq!(f("id=%d", &[a(42, "")]), "id=42");
        assert_eq!(f("%i %d", &[a(-1, ""), a(0, "")]), "-1 0");
        assert_eq!(f("'%s'", &[a(0, "halo")]), "'halo'");
        assert_eq!(f("'%e'", &[a(0, "a'b\\c\nd")]), "'a\\'b\\\\c\\nd'");
        assert_eq!(f("%f", &[a(1.5f32.to_bits() as i32, "")]), "1.500000");
        assert_eq!(f("%.2f", &[a(3.14159f32.to_bits() as i32, "")]), "3.14");
        assert_eq!(f("%.0f", &[a(2.5f32.to_bits() as i32, "")]), "2");
        assert_eq!(f("%x %X", &[a(255, ""), a(255, "")]), "ff FF");
        assert_eq!(f("%x", &[a(-1, "")]), "ffffffff");
        assert_eq!(f("%#x", &[a(16, "")]), "0x10");
        assert_eq!(f("%b", &[a(5, "")]), "101");
        assert_eq!(f("%.4b", &[a(5, "")]), "0101");
        assert_eq!(f("%c%c", &[a(65, ""), a(98, "")]), "Ab");
        assert_eq!(f("100%%", &[]), "100%");
        assert_eq!(f("[%5d]", &[a(42, "")]), "[   42]");
        assert_eq!(f("[%-5d]", &[a(42, "")]), "[42   ]");
        assert_eq!(f("%05d", &[a(-42, "")]), "-0042");
        assert_eq!(f("%+d % d", &[a(3, ""), a(3, "")]), "+3  3");
        assert_eq!(f("[%-8s]", &[a(0, "hi")]), "[hi      ]");
        assert_eq!(f("%.3s", &[a(0, "abcdef")]), "abc");
        assert_eq!(f("%.3e", &[a(0, "a'bcdef")]), "a\\'b");
        assert_eq!(f("%q %d", &[a(9, "")]), "%q 9");
        assert_eq!(f("%d %s %f", &[]), "0  0.000000");
        assert_eq!(
            f(
                "SELECT * FROM `p` WHERE `id`=%d AND `n`='%e'",
                &[a(7, ""), a(0, "O'Brien")]
            ),
            "SELECT * FROM `p` WHERE `id`=7 AND `n`='O\\'Brien'"
        );
        assert_eq!(f("%f", &[a(f32::INFINITY.to_bits() as i32, "")]), "inf");
        assert_eq!(f("%f", &[a(f32::NAN.to_bits() as i32, "")]), "nan");
        assert_eq!(f("akhir %", &[]), "akhir %");
    }

    #[test]
    fn escape_vektor() {
        assert_eq!(wire::escape_string(""), "");
        assert_eq!(wire::escape_string("biasa"), "biasa");
        assert_eq!(
            wire::escape_string("a'b\"c\\d\ne\rf\0g\u{1a}h"),
            "a\\'b\\\"c\\\\d\\ne\\rf\\0g\\Zh"
        );
    }

    #[test]
    fn callback_format_vektor() {
        let raw = vec![
            RawArg {
                cell: 5,
                string: String::new(),
                array: vec![],
            },
            RawArg {
                cell: 2.5f32.to_bits() as i32,
                string: String::new(),
                array: vec![],
            },
            RawArg {
                cell: 0,
                string: "halo".into(),
                array: vec![],
            },
            RawArg {
                cell: 0,
                string: String::new(),
                array: vec![1, 2, 3, 4],
            },
            RawArg {
                cell: 3,
                string: String::new(),
                array: vec![],
            },
        ];
        assert_eq!(
            callback_values("ifsa", &raw),
            vec![
                Value::Cell(5),
                Value::Float(2.5),
                Value::Str("halo".into()),
                Value::Array(vec![1, 2, 3]),
            ]
        );
        assert_eq!(callback_values("", &raw), vec![]);
        assert_eq!(
            callback_values("d b", &raw[..2]),
            vec![Value::Cell(5), Value::Cell(2.5f32.to_bits() as i32)]
        );
        // Argumen kurang: default, tidak panic.
        assert_eq!(
            callback_values("is", &[]),
            vec![Value::Cell(0), Value::Str(String::new())]
        );
        assert_eq!(values_sig(&callback_values("ifsa", &raw)), "ifsa");
    }

    #[test]
    fn cache_getters_dan_lifecycle() {
        let mut st = State::new();
        assert!(st.active_result().is_none());
        let ok_result = ResultSet {
            affected_rows: 3,
            insert_id: 100,
            warning_count: 2,
            is_ok: true,
            ..Default::default()
        };
        let gen = st.set_active_transient(Cache {
            results: vec![fixture_result(), ok_result],
            current: 0,
            query: "SELECT ...".into(),
            exec_time_us: 12_345,
            handle: 1,
        });
        let result = st.active_result().unwrap();
        assert_eq!(result.rows.len(), 2);
        assert_eq!(result.columns.len(), 4);
        assert_eq!(result.columns[1].name, "name");
        assert_eq!(result.columns[0].type_id, 3);
        assert_eq!(st.active_cache().unwrap().results.len(), 2);
        // Getter by index & name (case-insensitive), NULL, invalid.
        assert_eq!(cache_cell(&st, 0, Some(1)), Some(Some("Farhan".into())));
        assert_eq!(cache_cell(&st, 0, Some(3)), Some(None));
        assert_eq!(cache_cell(&st, 5, Some(0)), None);
        assert_eq!(cache_cell(&st, -1, Some(0)), None);
        assert_eq!(cache_cell(&st, 0, None), None);
        let col = st.active_result().unwrap().column_index("NAME");
        assert_eq!(cache_cell(&st, 1, col), Some(Some(String::new())));
        assert_eq!(parse_cell_int(Some("7")), 7);
        assert_eq!(parse_cell_int(Some("-3")), -3);
        assert_eq!(parse_cell_int(None), 0);
        assert_eq!(parse_cell_int(Some("bukan angka")), 0);
        assert_eq!(parse_cell_float(Some("12.5")), 12.5);
        assert_eq!(parse_cell_float(None), 0.0);
        // Multi-result: pindah ke result OK.
        st.active_cache_mut().unwrap().current = 1;
        let result = st.active_result().unwrap();
        assert_eq!(result.affected_rows, 3);
        assert_eq!(result.insert_id, 100);
        assert_eq!(result.warning_count, 2);
        st.active_cache_mut().unwrap().current = 0;
        // cache_save: transient menjadi tersimpan; end_transient
        // sesudah callback tidak melepasnya.
        let saved = st.cache_save();
        assert!(saved > 0);
        assert!(st.caches.contains_key(&saved));
        st.end_transient(gen);
        assert!(
            st.active_cache().is_some(),
            "cache tersimpan harus tetap aktif"
        );
        // unset + set_active lagi, lalu delete saat aktif.
        assert!(st.active.take().is_some());
        assert!(st.active_cache().is_none());
        st.active = Some(ActiveCache::Saved(saved));
        assert!(st.caches.remove(&saved).is_some());
        // (cache_delete native juga meng-unset active; di sini state
        // mentah, jadi bersihkan manual untuk assert berikutnya.)
        st.active = None;
        assert_eq!(st.cache_save(), 0, "tanpa cache aktif cache_save = 0");
        // Transient yang tidak disimpan dilepas end_transient.
        let gen2 = st.set_active_transient(Cache {
            results: vec![fixture_result()],
            current: 0,
            query: "SELECT 1".into(),
            exec_time_us: 1,
            handle: 1,
        });
        st.end_transient(gen2);
        assert!(st.active_cache().is_none());
    }

    fn fixture_orm() -> Orm {
        let mut orm = Orm {
            table: "players".into(),
            handle: 1,
            vars: Vec::new(),
            key: None,
            errno: orm_error::OK,
            warned_snapshot: false,
        };
        orm.add_var(OrmVar {
            column: "id".into(),
            value: OrmValue::Int(7),
            maxlen: 0,
        });
        orm.add_var(OrmVar {
            column: "name".into(),
            value: OrmValue::Str("O'Brien".into()),
            maxlen: 24,
        });
        orm.add_var(OrmVar {
            column: "score".into(),
            value: OrmValue::Float(12.5),
            maxlen: 0,
        });
        orm.key = Some("id".into());
        orm
    }

    #[test]
    fn orm_query_builder() {
        let orm = fixture_orm();
        assert_eq!(
            orm.build_query(OrmOp::Select).unwrap(),
            "SELECT * FROM `players` WHERE `id` = 7"
        );
        assert_eq!(
            orm.build_query(OrmOp::Update).unwrap(),
            "UPDATE `players` SET `name` = 'O\\'Brien', `score` = 12.5 WHERE `id` = 7"
        );
        assert_eq!(
            orm.build_query(OrmOp::Insert).unwrap(),
            "INSERT INTO `players` (`id`, `name`, `score`) VALUES (7, 'O\\'Brien', 12.5)"
        );
        assert_eq!(
            orm.build_query(OrmOp::Delete).unwrap(),
            "DELETE FROM `players` WHERE `id` = 7"
        );
        assert_eq!(orm.save_op(), OrmOp::Update);
        // Key nol: insert tanpa key (auto-increment), save = insert.
        let mut orm = fixture_orm();
        orm.vars[0].value = OrmValue::Int(0);
        assert_eq!(orm.save_op(), OrmOp::Insert);
        assert_eq!(
            orm.build_query(OrmOp::Insert).unwrap(),
            "INSERT INTO `players` (`name`, `score`) VALUES ('O\\'Brien', 12.5)"
        );
        // Tanpa key: select/update/delete tidak bisa dibangun.
        let mut orm = fixture_orm();
        orm.key = None;
        assert!(orm.build_query(OrmOp::Select).is_none());
        assert!(orm.build_query(OrmOp::Update).is_none());
        assert!(orm.build_query(OrmOp::Delete).is_none());
        assert!(orm.build_query(OrmOp::Insert).is_some());
        // Identifier berbahaya di-quote.
        let mut orm = fixture_orm();
        orm.table = "x`; DROP TABLE y; --".into();
        assert!(orm
            .build_query(OrmOp::Select)
            .unwrap()
            .starts_with("SELECT * FROM `x``; DROP TABLE y; --`"));
        // add_var kolom sama mengganti snapshot.
        let mut orm = fixture_orm();
        orm.add_var(OrmVar {
            column: "ID".into(),
            value: OrmValue::Int(8),
            maxlen: 0,
        });
        assert_eq!(orm.vars.len(), 3);
        assert_eq!(orm.key_var().unwrap().value, OrmValue::Int(8));
    }

    #[test]
    fn orm_apply_cache_snapshot() {
        let mut orm = fixture_orm();
        orm.add_var(OrmVar {
            column: "note".into(),
            value: OrmValue::Str("lama".into()),
            maxlen: 4,
        });
        let result = fixture_result();
        assert!(orm.apply_row(&result, 0));
        assert_eq!(orm.var("id").unwrap().value, OrmValue::Int(7));
        assert_eq!(
            orm.var("name").unwrap().value,
            OrmValue::Str("Farhan".into())
        );
        assert_eq!(orm.var("score").unwrap().value, OrmValue::Float(12.5));
        // NULL -> string kosong.
        assert_eq!(orm.var("note").unwrap().value, OrmValue::Str(String::new()));
        assert!(orm.apply_row(&result, 1));
        assert_eq!(orm.var("id").unwrap().value, OrmValue::Int(-3));
        // Truncation maxlen-1.
        assert_eq!(orm.var("note").unwrap().value, OrmValue::Str("hal".into()));
        assert!(!orm.apply_row(&result, 2), "baris di luar jangkauan");
    }

    #[test]
    fn antrean_tquery_sekuensial_pquery_pool() {
        let mut st = State::new();
        st.handles.insert(1, dummy_handle(2));
        for _ in 0..3 {
            assert!(st.enqueue(1, job(QueueKind::Threaded, "Cb")));
        }
        for _ in 0..4 {
            assert!(st.enqueue(1, job(QueueKind::Parallel, "Cb")));
        }
        assert_eq!(st.handles[&1].unprocessed(), 7);
        assert!(!st.enqueue(99, job(QueueKind::Threaded, "Cb")));
        // tquery pertama jalan; berikutnya menunggu (sekuensial),
        // pquery jalan sampai pool_size=2.
        let (j1, _, dead) = st.take_job(1).unwrap();
        assert_eq!(j1.queue, QueueKind::Threaded);
        assert!(dead.is_none());
        let (j2, _, _) = st.take_job(1).unwrap();
        assert_eq!(j2.queue, QueueKind::Parallel);
        let (j3, _, _) = st.take_job(1).unwrap();
        assert_eq!(j3.queue, QueueKind::Parallel);
        assert!(st.take_job(1).is_none(), "t sibuk + pool penuh");
        assert_eq!(st.handles[&1].unprocessed(), 7);
    }

    #[test]
    fn completion_sukses_error_dan_orm() {
        let mut st = State::new();
        st.handles.insert(1, dummy_handle(2));
        st.orms.insert(1, fixture_orm());
        // Sukses tquery: callback + cache transient aktif.
        st.enqueue(1, job(QueueKind::Threaded, "OnLoad"));
        let (j, _, _) = st.take_job(1).unwrap();
        let (completion, gen) = apply_completion(&mut st, 1, j, Ok((vec![fixture_result()], 500)));
        match completion {
            Completion::Callback { name, args } => {
                assert_eq!(name, "OnLoad");
                assert_eq!(args, vec![Value::Cell(5)]);
            }
            _ => panic!("harus callback"),
        }
        assert!(st.active_cache().is_some());
        assert_eq!(st.handles[&1].errno, 0);
        assert_eq!(st.handles[&1].unprocessed(), 0);
        st.end_transient(gen.unwrap());
        assert!(st.active_cache().is_none());
        // Error: OnQueryError, errno handle tersimpan, tanpa cache.
        st.enqueue(1, job(QueueKind::Threaded, "OnLoad"));
        let (j, _, _) = st.take_job(1).unwrap();
        let (completion, gen) = apply_completion(
            &mut st,
            1,
            j,
            Err((1146, "Table 'gamedb.x' doesn't exist".into())),
        );
        match completion {
            Completion::QueryError {
                errno,
                callback,
                handle,
                ..
            } => {
                assert_eq!(errno, 1146);
                assert_eq!(callback, "OnLoad");
                assert_eq!(handle, 1);
            }
            _ => panic!("harus OnQueryError"),
        }
        assert!(gen.is_none());
        assert_eq!(st.handles[&1].errno, 1146);
        // ORM insert: key snapshot terisi insert id, errno OK.
        let mut j = job(QueueKind::Threaded, "OnInsert");
        j.orm = Some((1, OrmOp::Insert));
        st.orms.get_mut(&1).unwrap().vars[0].value = OrmValue::Int(0);
        st.enqueue(1, j);
        let (j, _, _) = st.take_job(1).unwrap();
        let ok = ResultSet {
            insert_id: 123,
            affected_rows: 1,
            is_ok: true,
            ..Default::default()
        };
        let (_, _) = apply_completion(&mut st, 1, j, Ok((vec![ok], 10)));
        assert_eq!(st.orms[&1].key_var().unwrap().value, OrmValue::Int(123));
        assert_eq!(st.orms[&1].errno, orm_error::OK);
        // ORM select tanpa baris: ERROR_NO_DATA.
        let mut j = job(QueueKind::Threaded, "OnLoad");
        j.orm = Some((1, OrmOp::Select));
        st.enqueue(1, j);
        let (j, _, _) = st.take_job(1).unwrap();
        let empty = ResultSet {
            columns: vec![col("id", 3)],
            ..Default::default()
        };
        let (_, _) = apply_completion(&mut st, 1, j, Ok((vec![empty], 10)));
        assert_eq!(st.orms[&1].errno, orm_error::NO_DATA);
        // ORM error: ERROR_INVALID.
        let mut j = job(QueueKind::Threaded, "OnLoad");
        j.orm = Some((1, OrmOp::Select));
        st.enqueue(1, j);
        let (j, _, _) = st.take_job(1).unwrap();
        let (_, _) = apply_completion(&mut st, 1, j, Err((2006, "gone".into())));
        assert_eq!(st.orms[&1].errno, orm_error::INVALID);
    }

    #[test]
    fn options_dan_ini_dan_stat() {
        let mut o = Options::default();
        assert!(o.auto_reconnect && !o.multi_statements);
        assert_eq!(o.pool_size, 2);
        assert_eq!(o.server_port, 3306);
        assert!(o.set(0, 0, ""));
        assert!(!o.auto_reconnect);
        assert!(o.set(2, 8, ""));
        assert!(!o.set(2, 0, ""), "pool_size 0 invalid");
        assert!(!o.set(3, 70000, ""), "port invalid");
        assert!(o.set(4, 1, ""));
        assert!(o.ssl_enable);
        assert!(o.set(7, 0, "/etc/ssl/ca.pem"));
        assert_eq!(o.ssl_ca_file, "/etc/ssl/ca.pem");
        assert!(!o.set(99, 1, ""), "type tidak dikenal");

        let ini = parse_mysql_ini(
            "; komentar\n[mysql]\nhostname = db.example.com\nusername = farhan\npassword = \"s3cret\"\ndatabase = gamedb\nport = 3307\nmulti_statements = true\npool_size = 4\n",
        );
        assert_eq!(ini.host, "db.example.com");
        assert_eq!(ini.user, "farhan");
        assert_eq!(ini.password, "s3cret");
        assert_eq!(ini.database, "gamedb");
        assert_eq!(ini.options.server_port, 3307);
        assert!(ini.options.multi_statements);
        assert_eq!(ini.options.pool_size, 4);
        assert_eq!(parse_mysql_ini("").host, "localhost");

        let stat = format_stat(&[
            ("Uptime".into(), "100".into()),
            ("Threads_connected".into(), "3".into()),
            ("Questions".into(), "250".into()),
            ("Slow_queries".into(), "1".into()),
            ("Opened_tables".into(), "40".into()),
            ("Flush_commands".into(), "2".into()),
            ("Open_tables".into(), "10".into()),
        ]);
        assert_eq!(
            stat,
            "Uptime: 100  Threads: 3  Questions: 250  Slow queries: 1  Opens: 40  Flush tables: 2  Open tables: 10  Queries per second avg: 2.500"
        );
    }
}
