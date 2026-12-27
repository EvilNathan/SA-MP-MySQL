# QA Ledger — wire MySQL/MariaDB (P5)

Clean-room: `src/wire.rs` ditulis dari dokumentasi publik protokol MySQL
(dev.mysql.com/doc/internals — handshake v10, capability flags, paket
OK/ERR/EOF, length-encoded int/string, auth `mysql_native_password` &
`caching_sha2_password`) dan MariaDB KB. Source C++ plugin asli **tidak**
dibaca; hanya `pawn/a_mysql.inc` (API native/forward) yang dibaca.

API wire (`crate::wire`):

```rust
Conn::connect(host, port, user, pass, db) -> Result<Conn, MysqlError>
Conn::connect_with_options(host, port, user, pass, db, &ConnectOptions)
conn.query(sql) -> Result<Vec<ResultSet>, MysqlError>   // COM_QUERY, multi-result
conn.ping()                                             // COM_PING
conn.select_db(db)                                      // COM_INIT_DB
conn.quit()                                             // COM_QUIT (Drop juga)
conn.escape_string(s) / wire::escape_string(s)
conn.set_charset(name) / conn.charset()                 // SET NAMES + tabel id
conn.server_version() / connection_id() / status_flags()
ResultSet { columns: Vec<Column{name,type_id,charset,flags,..}>,
            rows: Vec<Vec<Option<Vec<u8>>>>, affected_rows, insert_id,
            warning_count, status_flags, info, is_ok }
MysqlError::{Io, Server{code,sqlstate,message}, Protocol, Unsupported}
            + errno() / sqlstate() untuk mysql_errno / OnQueryError
```

Verifikasi: `cargo test -p plugin-mysql --lib` — **6 test, semua lulus**
(mock TCP server lokal di 127.0.0.1, tanpa server MySQL asli).
Belum teruji terhadap MySQL/MariaDB asli — itu gerbang QA berikutnya.

## Protokol

| Bagian | Status | Test |
|---|---|---|
| Framing paket 3-byte LE + sequence, paket >16MiB-1 berlanjut, cek seq | terbukti (mock) | semua mock |
| Handshake v10 parse (versi, conn id, salt 2 bagian, caps, charset, status, plugin) | terbukti | mock_native… |
| HandshakeResponse41 (caps ∩ server, max packet, charset byte, user, auth lenenc, db, plugin) | terbukti (mock verifikasi field) | expect_login |
| `mysql_native_password` token SHA1(pw) XOR SHA1(salt+SHA1(SHA1(pw))) | terbukti vs vektor independen (python hashlib) | auth_token_vectors + mock |
| `caching_sha2_password` scramble + fast path (AuthMoreData 0x01 0x03 → OK) | terbukti vs vektor independen | mock_caching_sha2… |
| Auth-switch request (0xfe plugin+salt baru) | terbukti | mock_caching_sha2… |
| `caching_sha2_password` full auth (0x01 0x04) | **tidak didukung** → `Unsupported` jelas | mock_access_denied… |
| SHA-1 murni | terbukti vektor FIPS (kosong/abc/56B/1.000.000×'a') | sha_vectors |
| SHA-256 murni | terbukti vektor FIPS (abc/56B/1.000.000×'a') | sha_vectors |
| COM_QUERY SELECT: column count, definisi kolom (nama+type_id+charset+flags), baris teks, NULL 0xfb, EOF+warning/status | terbukti (2 baris, 1 NULL) | mock_native… |
| COM_QUERY INSERT/UPDATE: OK packet affected rows, insert id, warning count, info | terbukti (insert_id 99, warnings 2) | mock_native… |
| ERR packet code/message/sqlstate (query + login 1045/28000) | terbukti | mock_native…, mock_access_denied… |
| Multi-result (SERVER_MORE_RESULTS_EXISTS, SELECT lalu OK) | terbukti | mock_native… (CALL) |
| COM_PING / COM_QUIT / COM_INIT_DB | terbukti ping+quit; select_db terimplementasi belum di-mock | mock_* |
| Length-encoded int (251/252/253/254, NULL 0xfb) + string | terbukti roundtrip s.d. u64::MAX | lenenc_and_escape |
| Capability flags (PROTOCOL_41, SECURE_CONNECTION, PLUGIN_AUTH, LENENC, MULTI_RESULTS, MULTI_STATEMENTS opsi, CONNECT_WITH_DB) | terbukti (mock cek caps klien) | expect_login |
| Charset: tabel nama→id (~50 collation), default utf8mb4_general_ci (45), SET NAMES | terbukti id+byte handshake; SET NAMES belum di-mock | lenenc_and_escape, expect_login |
| escape_string (\0 \n \r \\ \' \" \Z) | terbukti | lenenc_and_escape |
| Timeout connect/read/write, max_packet guard | terimplementasi, belum diuji khusus | — |

## Native/forward a_mysql.inc — dukungan wire

Hitungan dari .inc: **62 native + 1 forward** (3 native alias:
`orm_load`=orm_select, `cache_get_value_index_bool`=…_int,
`cache_get_value_name_bool`=…_int; 4 stock + makro overload di .inc,
bukan native). Status di bawah = kesiapan lapisan wire saja; registrasi
native, pool, cache aktif, dan ORM adalah lapisan integrator (belum ada).

Legenda: **wire-terbukti** = kebutuhan protokolnya teruji mock ·
**wire-siap** = API wire tersedia, belum teruji end-to-end ·
**integrator** = murni lapisan plugin, tanpa kebutuhan wire baru ·
**terbatas** = ada batas protokol (lihat Batas).

### ORM (16)

| Native | Status | Catatan wire |
|---|---|---|
| orm_create, orm_destroy, orm_errno | integrator | state ORM di plugin |
| orm_apply_cache | wire-siap | dari ResultSet.rows/columns |
| orm_select (=orm_load), orm_update, orm_insert, orm_delete, orm_save | wire-terbukti | query SELECT/INSERT/UPDATE/DELETE via COM_QUERY; callback = integrator |
| orm_addvar_int, orm_addvar_float, orm_addvar_string | integrator | binding variabel Pawn |
| orm_clear_vars, orm_delvar, orm_setkey | integrator | state ORM |

### Koneksi & opsi (7)

| Native | Status | Catatan wire |
|---|---|---|
| mysql_connect | wire-terbukti | Conn::connect (host/port/user/pass/db) |
| mysql_connect_file | integrator | parse mysql.ini lalu Conn::connect |
| mysql_close | wire-terbukti | COM_QUIT + tutup socket |
| mysql_unprocessed_queries | integrator | antrean pool plugin |
| mysql_global_options | integrator | DUPLICATE_CONNECTIONS dll |
| mysql_init_options, mysql_set_option | terbatas | AUTO_RECONNECT/MULTI_STATEMENTS/SERVER_PORT/POOL_SIZE = integrator+ConnectOptions; SSL_* tidak didukung (tanpa TLS) |

### Query (5)

| Native | Status | Catatan wire |
|---|---|---|
| mysql_query, mysql_query_file | wire-terbukti | COM_QUERY sinkron; file = baca integrator |
| mysql_tquery, mysql_tquery_file, mysql_pquery | wire-siap | COM_QUERY sama; thread/pool + callback = integrator |

### Error & utilitas (7)

| Native | Status | Catatan wire |
|---|---|---|
| mysql_errno, mysql_error | wire-terbukti | MysqlError::errno()/Display dari ERR packet |
| mysql_escape_string | wire-terbukti | escape_string aturan MySQL |
| mysql_format | integrator | %e memakai escape_string; %s/%d/%f format Pawn |
| mysql_set_charset, mysql_get_charset | wire-siap | SET NAMES + tabel charset_id |
| mysql_stat | terbatas | belum ada COM_STATISTICS; bisa via query SHOW STATUS oleh integrator |

### Cache — metadata (6)

| Native | Status | Catatan wire |
|---|---|---|
| cache_get_row_count, cache_get_field_count | wire-terbukti | ResultSet.rows/columns |
| cache_get_result_count, cache_set_result | wire-terbukti | Vec<ResultSet> multi-result |
| cache_get_field_name, cache_get_field_type | wire-terbukti | Column.name / type_id (= E_MYSQL_FIELD_TYPE) |

### Cache — nilai by index (5) & by name (5)

| Native | Status | Catatan wire |
|---|---|---|
| cache_get_value_index (+_int, +_float, +_bool alias) | wire-terbukti | rows[r][c] byte teks; konversi int/float integrator |
| cache_is_value_index_null | wire-terbukti | sel None (0xfb) |
| cache_get_value_name (+_int, +_float, +_bool alias) | wire-terbukti | column_index case-insensitive |
| cache_is_value_name_null | wire-terbukti | idem |

### Cache — lifecycle (6)

| Native | Status | Catatan wire |
|---|---|---|
| cache_save, cache_delete, cache_set_active, cache_unset_active, cache_is_any_active, cache_is_valid | integrator | kepemilikan ResultSet di plugin |

### Cache — hasil OK (5)

| Native | Status | Catatan wire |
|---|---|---|
| cache_affected_rows | wire-terbukti | OK packet; SELECT = jumlah baris |
| cache_insert_id | wire-terbukti | OK packet |
| cache_warning_count | wire-terbukti | OK/EOF packet |
| cache_get_query_exec_time, cache_get_query_string | integrator | timer + simpan SQL di plugin |

### Forward (1)

| Forward | Status | Catatan wire |
|---|---|---|
| OnQueryError(errorid, error, callback, query, handle) | wire-terbukti | errorid/error dari MysqlError (ERR packet); pemanggilan Pawn = integrator |

Total terpetakan: **62/62 native + 1/1 forward**.

## Batas (disengaja, perlu keputusan/kerja lanjutan)

- **TLS/SSL tidak ada**: opsi SSL_* di .inc tidak berfungsi; koneksi plaintext.
  Akibatnya `caching_sha2_password` full-auth dan `sha256_password`
  (butuh TLS atau RSA public-key exchange) ditolak `Unsupported`.
  Fast path caching_sha2 jalan (kasus umum MySQL 8 sesudah login pertama
  dari host yang sama); login pertama user caching_sha2 ke server dingin
  bisa kena full-auth → saran: user `mysql_native_password` (default
  MariaDB) atau tambahkan TLS/RSA nanti.
- **Prepared statement biner tidak ada** (COM_STMT_PREPARE/EXECUTE):
  plugin R41 sendiri memakai query teks, jadi bukan kebutuhan .inc.
- **LOAD DATA LOCAL INFILE** ditolak `Unsupported`.
- **Kompresi protokol** (CLIENT_COMPRESS) dan socket Unix/named pipe: tidak.
- **DEPRECATE_EOF** tidak diminta ke server (EOF klasik dipakai); paket OK
  pengganti EOF tetap diterima bila server mengirimnya.
- escape_string mengasumsikan backslash-escape aktif; mode
  NO_BACKSLASH_ESCAPES server tidak dilacak (status flag tersedia di
  `status_flags()` bila integrator mau memeriksa).
- Charset di luar tabel (~50 collation umum) ditolak `Unsupported`;
  tambah entri di `charset_id` bila perlu (mis. utf8mb4_0900_* selain ai_ci).
- Belum teruji ke MySQL/MariaDB asli (mock saja): handshake MariaDB
  (plugin `mysql_native_password`, kadang `ed25519` — yang terakhir akan
  ditolak Unsupported), MySQL 8 caching_sha2, result set besar >16 MiB,
  dan charset non-UTF8 perlu QA live sebelum klaim kompatibel penuh.
