# ADR-0126: Otentikasi Sesi Jalur B (Challenge, Dual-Ed25519 Login, Lockout, & Pencabutan Sesi, Fase 9A-2)

- **Status:** Diratifikasi (2026-11-30)
- **Menggantikan / Memperluas:** `ADR-0125`, `ADR-0117`, `ADR-0113`
- **Bagian SAD Terkait:** `docs/SAD-v0.4.7.md` §2.1, §4, §7.1, §7.5, §8.1, §12, §14

## Konteks

Pada `ROADMAP.md` Fase 9A, Irisan **9A-1 (`ADR-0125`)** menyediakan transport TLS 1.3 + HSTS dan 6 endpoint administratif `/v1/b/{devices,actors,certs}`, tetapi pada saat itu belum ada jalur otentikasi resmi untuk memperoleh maupun mencabut sesi `OWNER` Jalur B (uji DB masih menyuntikkan baris ke `atago.sessions`). Selain itu, diperlukan penguatan skema agar:
1. Penerbitan sesi `OWNER` mensyaratkan kepemilikan kunci perangkat **dan** kunci aktor `OWNER` secara bersamaan di atas tantangan (*challenge*) sekali pakai berentropi tinggi (`32` byte, TTL `60` detik), tanpa menciptakan *enumeration oracle*, celah *replay*, atau *Denial-of-Service lockout* memakai `challenge_id` palsu.
2. Hak tulis langsung `INSERT`/`UPDATE` atas `atago.sessions` dicabut dari role aplikasi `atago_auth_user` sehingga pembuatan dan pencabutan sesi Jalur B hanya berlangsung melalui RPC `SECURITY DEFINER`.
3. Peran aktor (`CASHIER` vs `OWNER`), masa berlaku *lease* perangkat (`tenant_devices.lease_expires_at`), serta pembekuan Jalur B tingkat tenant (`tenants.lane_b_frozen_at`) ditegakkan di DB maupun gerbang sesi `current_lane_b_session()` tanpa mengganggu kelangsungan Jalur A (`atago.current_tenant()`).

## Keputusan

1. **Migrasi Skema `0022_lane_b_sessions_and_challenges.sql`:**
   - Menambahkan `tenants.lane_b_frozen_at` (pembekuan Jalur B per-tenant tanpa memutus sesi `API` Jalur A) dan `actors.role_name` (`'CASHIER'` bawaan atau `'OWNER'` dengan kendala `chk_actors_role_name`).
   - Menambahkan tabel ber-`FORCE ROW LEVEL SECURITY` `atago.lane_b_challenges` (batas maksimum `16` tantangan aktif per `(tenant_id, device_id, actor_id)`) dan `atago.lane_b_actor_lockouts` (`failed_attempts`, `last_failed_at`, `locked_until`), keduanya tanpa hak langsung untuk `PUBLIC` maupun role aplikasi.
   - Mencabut `INSERT, UPDATE` langsung pada `atago.sessions` dari `atago_auth_user` serta memperketat `atago.current_lane_b_session()` (`OWNER TO atago_rls_resolver`, `SECURITY DEFINER`) agar mensyaratkan `t.lane_b_frozen_at IS NULL`, `td.lease_expires_at > now()`, dan `a.role_name = 'OWNER'` di samping syarat 0021.
   - Menambahkan 5 RPC `SECURITY DEFINER`:
     - `atago.lane_b_issue_challenge` (`atago_rls_resolver`): mengembalikan `(stored = false)` tanpa menulis ke DB jika tupel tidak memenuhi syarat, memiliki sesi `OWNER` beku, sedang *lockout*, atau telah mencapai `16` tantangan aktif (pembersihan & hitung memakai `pg_advisory_xact_lock` per `(tenant_id, actor_id)` tanpa memberi hak `UPDATE` atas `atago.actors` ke `atago_rls_resolver`).
     - `atago.lane_b_consume_login_challenge` (`atago_rls_resolver`): menandai `consumed_at = now()` secara atomik sebelum mengembalikan byte tantangan serta kunci publik `Ed25519` perangkat dan aktor (`'OK'`, `'NO_CHALLENGE'`, `'LOCKED'`, atau `'DENIED'`).
     - `atago.lane_b_record_login_failure` (`atago_rls_resolver`): menghitung kegagalan per `(tenant_id, actor_id)`, mereset ke `1` jika kegagalan terjadi setelah `locked_until` sebelumnya berlalu, dan mengunci `900` detik saat mencapai `5` kali gagal.
     - `atago.lane_b_create_owner_session` (`atago_rls_resolver`): memverifikasi ulang seluruh prasyarat tenant/perangkat/aktor/*lockout*, mereset `failed_attempts = 0, locked_until = NULL`, lalu menerbitkan sesi `OWNER` (`TTL 900` detik).
     - `atago.lane_b_revoke_current_session` (`atago_migrator`): mencabut sesi `OWNER` aktif milik pemanggil melalui `current_lane_b_session()`.
2. **Protokol Kriptografi, Pemisahan Transaksi, & Transport pada `atago-server`:**
   - Memakai OpenSSL CSPRNG (`RAND_bytes`) untuk `challenge` (`32` byte), `challenge_id` (UUID v4 RFC 4122), dan `session_id` (UUID v4 RFC 4122).
   - Menambahkan preimage terpisah-domain sepanjang `118` byte: `b"ATAGO_LANE_B_LOGIN_V1:" || tenant_id(16) || device_id(16) || actor_id(16) || challenge_id(16) || challenge(32)`, diverifikasi dengan `verify_ed25519` ketat terhadap `device_pub` dan `actor_pub`.
   - Memisahkan `login_lane_b_session` menjadi **Tx 1** (`consume_login_challenge_tx`, selalu menyimpan `consumed_at` walaupun tanda tangan gagal nanti) -> verifikasi ganda Ed25519 di Rust di luar transaksi -> **Tx 2a** (`record_login_failure_tx`, hanya dipanggil bila verifikasi tanda tangan gagal) atau **Tx 2b** (`create_owner_session_tx`). Tantangan palsu, kedaluwarsa, atau terpakai ulang tidak pernah memanggil `record_login_failure_tx`.
   - Menambahkan 3 endpoint pada `crates/atago-server/src/lane_b_http.rs` & `http_transport.rs` yang seluruhnya *fail-closed* terhadap mode non-TLS, payload `> 64 KiB`, dan `Content-Encoding` selain `identity`:
     - `POST /v1/b/session/challenge` (pra-auth, selalu `200 OK` anti-enumerasi).
     - `POST /v1/b/session/login` (pra-auth, seluruh penolakan otentikasi seragam `401 Unauthorized` / `LANE_B_AUTH_FAILED`).
     - `POST /v1/b/session/revoke` (terautentikasi via `VerifiedLaneBTx`).

## Alternatif yang Ditolak

- **Menggabungkan konsumsi tantangan, verifikasi tanda tangan, dan pencatatan *lockout* ke dalam satu transaksi tunggal:** Ditolak karena `ROLLBACK` akibat kegagalan otentikasi akan ikut membatalkan `consumed_at` dan penambahan `failed_attempts`, memungkinkan serangan *replay* atas tantangan yang sama.
- **Mencatat *lockout* saat `challenge_id` tidak ditemukan atau kedaluwarsa:** Ditolak karena pihak tak berhak cukup mengirim `challenge_id` acak untuk mengunci akun `OWNER` (DoS).
- **Mengunci baris `atago.actors` dengan `SELECT ... FOR UPDATE` di dalam fungsi milik `atago_rls_resolver`:** Ditolak karena PostgreSQL mewajibkan hak `UPDATE` pada tabel target; `pg_advisory_xact_lock` berdasar hash `(tenant_id, actor_id)` men-serialisasi batas `16` tantangan tanpa menambah privilege atas `atago.actors`.

## Konsekuensi

- Role `atago_auth_user` tidak dapat menulis langsung ke `atago.sessions`, `atago.lane_b_challenges`, maupun `atago.lane_b_actor_lockouts`, serta tidak dapat mengubah `tenants.lane_b_frozen_at` ataupun `actors.role_name`.
- Sesi Jalur B selalu berumur pendek (`<= 900` detik), hanya dapat diterbitkan untuk aktor `OWNER` aktif pada perangkat ber-*lease* aktif, dan otomatis tidak berlaku bila sesi dicabut atau tenant/sesi dibekukan, sementara lalu lintas Jalur A (`API`) tetap berjalan.

## Bukti

- `cargo fmt`, audit statis nol `#[allow]`/`unwrap`/`expect`/`panic!`/`println!` pada `crates/atago-server/src/`, dan `bash scripts/check_exec_modes.sh` (`71` skrip) -> lulus.
- `bash scripts/gates.sh` -> lulus seluruh `13/13` gerbang (`OK gates`, mencakup `atago-server` `http_transport` 8, `lane_b_enrollment` 3 + 1 ignored, `lane_b_sessions` 2 + 1 ignored, `protocol_pure` 2, `tls13` 2, `atago-sim`, dan seluruh workspace).
- `bash scripts/test_db_lane_b.sh` -> lulus penuh (RBAC 0021–0022, penolakan aktor `CASHIER` & *lease* kedaluwarsa, *flood cap* 16 tantangan, `create_owner_session` + `revoke_current_session`, pembekuan Jalur B tingkat tenant tanpa memutus `current_tenant()`, serta E2E `lane_b_enrollment` & `lane_b_sessions`).
- `bash scripts/test_db_roles.sh` -> lulus penuh.
- `bash scripts/test_db_worker.sh` -> lulus seluruh `15` berkas uji DB (termasuk `db_server` 5, `lane_b_enrollment` 1, dan `lane_b_sessions` 1).

## Batas Bukti

- Pembatasan laju permintaan pra-auth berbasis alamat jaringan/IP (di luar kapasitas `16` tantangan tersimpan per tupel dan *lockout* per-aktor di PostgreSQL) berada di luar lingkup crate aplikasi dan menjadi tanggung jawab L7/reverse-proxy operasional.
- Pembersihan baris `lane_b_challenges` yang kedaluwarsa berjalan oportunistik per `(tenant_id, device_id, actor_id)` ketika tupel yang sama meminta tantangan baru; *housekeeping* berkala global untuk tupel tak aktif tidak disertakan pada 0022.
- Irisan **9A-3** (`POST /v1/b/quarantine/release` + antrean rilis karantina worker `atago-admit`, `ADR-0127`) tetap dikerjakan pada sesi terpisah sebelum **Fase 9A** berstatus **Selesai**.
