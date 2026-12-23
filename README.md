# 🛡️ Guardian Suite + 🤖 Autobot AI Brain

**Guardian Suite** adalah library keamanan adaptif **4-in-1 (Shield + Sparring Partner + Police Advisor + Autobot Brain)** yang berjalan sebagai **reverse proxy + control plane (zero-dependency Python stdlib)** sehingga tidak terikat bahasa pemrograman backend (bisa dipasang di depan aplikasi **Node.js, Python, PHP/Laravel, Go, Java, .NET, maupun Mobile API**).

> **Catatan Kejujuran:** Dokumen ini menjelaskan kemampuan nyata yang sudah diimplementasikan dan hasil verifikasi pengujian lokal otomatis (`unittest` + test fixture di `tests/`), lengkap dengan keterbatasan yang ada saat ini—tanpa klaim berlebihan. Repository ini bersih tanpa aplikasi dummy; semua modul siap langsung dipasang di depan aplikasi nyatamu.

---

## Arsitektur & Alur Kerja (Flow)

Guardian Suite menggunakan arsitektur **Dual-Speed Defense (2 Otak)** agar jalur request user normal tetap cepat sementara analisis pola serangan baru berjalan di background:

```text
                       ┌─────────────────────────────────────────────┐
                       │  Client / User Normal / Attacker / AI Agent │
                       └──────────────────────┬──────────────────────┘
                                              │ HTTP (:8080)
                                              ▼
┌────────────────────────────────────────────────────────────────────────────────┐
│ OTAK 1: GUARDIAN SHIELD (Fast-Path Reverse Proxy — guardian_core/shield.py)    │
│ 1. Canary Route & Honeytoken Trap (Zero-FP trap + decoy)                       │
│ 2. Active Police Containments (Blocked IP, Frozen Actor, Read-Only, CircuitBrk)│
│ 3. Counter-AI Silent Tarpit & Decoy Labyrinth (umpan endpoint + honeytoken)    │
│ 4. Virtual Patch Rules (hot-reload dari policy.json + recursive URL-decode)    │
│ 5. Forward ke Upstream App (:3000) -> Post-Response Inspection:                │
│    • Belajar EndpointBaseline normal (ukuran response, panjang input, param)   │
│    • Deteksi signature klasik, IDOR enumeration, AI probing, & zero-day score  │
└───────────────┬──────────────────────────────────────────▲─────────────────────┘
                │ (Mode SPARRING)                          │ hot-reload policy.json
                │ Rekam traffic                            │ (Rule teruji 0% FP)
                ▼                                          │
┌──────────────────────────────────────┐    ┌──────────────┴─────────────────────┐
│ GUARDIAN SPARRING (sparring.py)      │    │ OTAK 2: AUTOBOT BRAIN (autobot.py) │
│ • Analisis celah + Negative Control  │◄──►│ • Jalan ASYNC di background queue  │
│ • Co-Evolution deteksi mutasi baru   │    │ • Offline Statistical Learner      │
│ • Compile aturan -> policy.json      │    │   (atau LLM: Ollama/Gemini/OpenAI) │
│ • Replay Proof-of-Fix (Before/After) │    │ • Anti-Prompt-Injection & ReDoS    │
└──────────────────────────────────────┘    │ • Self-Test Anti-False-Positive    │
                                            └──────────────┬─────────────────────┘
                                                           │ perkaya insiden
                                                           ▼
                                            ┌────────────────────────────────────┐
                                            │ POLICE ADVISOR + DASHBOARD (:9090) │
                                            │ • Korelasi event & MITRE ATT&CK    │
                                            │ • Dual-Language Decision Cards     │
                                            │ • 1-Klik Containment & Rollback    │
                                            │ • Ingest Thin SDK & Server Sensor  │
                                            └────────────────────────────────────┘
```

### Alur Pemakaian dari Staging sampai Production
1. **Tahap Staging (`--mode sparring`):** Jalankan Guardian di depan aplikasi staging, lalu jalankan traffic normal + pengujian pentest/scanner (mis. ARTEX/Decepticon atau skrip uji). Guardian merekam bukti request/response tanpa memblokir.
2. **Kompilasi Imunitas (`compile`):** Guardian menganalisis celah dengan *negative control* (membandingkan terhadap baseline normal) + modul Co-Evolution Autobot untuk mutasi payload, lalu menghasilkan aturan `VirtualPatchRule` di `policy.json` dan beralih ke mode `guard`.
3. **Verifikasi Ulang (`verify`):** Guardian otomatis me-replay ulang seluruh temuan terhadap Shield untuk membuktikan perubahan status **Before (HTTP 200 EXPLOITED) → After (HTTP 403 PROTECTED)**.
4. **Tahap Production (`--mode guard`):**
   - Request normal diteruskan ke aplikasi sambil memperbarui `EndpointBaseline`.
   - Jika ada **serangan bermutasi / zero-day** yang lolos regex statis, Otak 1 menghitung skor anomali dan mengirim salinan telemetry secara **asinkron** ke Otak 2 (`AutobotBrain`).
   - Otak 2 menyintesis kandidat rule, **mengujinya sendiri terhadap traffic normal (wajib 0% false positive)** dan payload serangan, lalu memasangnya (aktif / shadow / proposal sesuai level `autonomy`).
   - Jika attacker sudah terlanjur masuk (mis. IDOR atau pelanggaran ownership via Thin SDK), **Police Advisor** menampilkan **Decision Card** dengan 3 tier containment bedah (kunci 1 aktor saja, virtual brake, atau karantina 1 endpoint tanpa mematikan seluruh website).

---

## Apa yang Bisa Dilakukan Library Ini

| Modul | File | Kemampuan Nyata Saat Ini |
| :--- | :--- | :--- |
| **1. Guardian Shield** | [guardian_core/shield.py](guardian_core/shield.py) | Reverse proxy lintas bahasa (tanpa ubah kode app), Virtual Patching dengan *recursive URL unquote*, Canary Routes & Honeytokens, Counter-AI Decoy Labyrinth, Endpoint Baseline Learner, Fast-Path Zero-Day Anomaly Scorer, Session Freeze (SHA-256 token fingerprint), Soft Read-Only Quarantine, Endpoint Circuit Breaker (`503` terlokalisasi), **Browser-Native DOM & Fetch Metadata Enforcement** (`Trusted Types CSP`, `Reporting-Endpoints` + collector `/__guardian/csp-report`, `COOP/CORP/nosniff`, `Sec-Fetch-Site` CSRF/XS-Leaks guard), **Cross-IP Distributed Defense** (detektor enumerasi/kampanye lintas IP, `blocked_fingerprints` lintas IP, dan HMAC + SHA-256 Proof-of-Work `HTTP 429` challenge), Mobile App Attestation, serta Production Hardening (`trusted_proxies` anti-spoof XFF/actor & `max_body_bytes` anti-OOM `413`). |
| **1b. WebSocket Guard** | [guardian_core/websocket_guard.py](guardian_core/websocket_guard.py) | **RFC 6455 WebSocket Reverse Proxy** dengan validasi `Origin` anti-**CSWSH** (`HTTP 403` sebelum upgrade `101`) dan **real-time frame inspection** pada tunnel TCP dua arah (mem-parse & unmask frame teks client-to-server, memutus frame berbahaya dengan **RFC 6455 Close `1008` Policy Violation** sebelum menyentuh upstream, serta batas ukuran frame Close `1009`). |
| **2. Guardian Sparring** | [guardian_core/sparring.py](guardian_core/sparring.py) | Merekam traffic latihan, deteksi celah berbasis *negative control* (SQLi, Path Traversal, XSS, CMDi, Auth Bypass pada route sensitif, IDOR bulk enumeration), Co-Evolution dengan Autobot untuk payload bermutasi, kompilasi otomatis ke `policy.json`, serta **Replay Proof-of-Fix** otomatis. |
| **3. Police Advisor** | [guardian_core/police.py](guardian_core/police.py) | Korelasi event lintas Shield / Thin SDK / Server Sensor, pemetaan MITRE ATT&CK, estimasi *blast radius*, **Decision Card 2 bahasa** (*Bahasa Pemilik* & *Teknis/Bukti*), 3 tier aksi containment 1-klik, dan *auto-enrichment* dari hasil analisis Autobot. |
| **4. Autobot AI Brain** | [guardian_core/autobot.py](guardian_core/autobot.py) | Worker *async* background dengan **Offline Statistical Mutation Learner** bawaan (mendeteksi obfuscated SQLi `/*!50000UNION*/`, SSTI `{{...}}`, NoSQL `$ne/$gt`, XXE, Prototype Pollution, double-encoded LFI, GraphQL introspection, CRLF smuggling, serta *response-size spike*) dan klien opsional **Ollama / OpenAI-compatible / Gemini REST**. Dilengkapi guardrail: isolasi `<UNTRUSTED_TELEMETRY_DATA>`, validator anti-ReDoS & anti-overbroad regex, **self-test anti-false-positive (wajib 0 FP)**, Shadow Mode, serta 1-klik **Promote & Rollback**. |
| **5. Dashboard & Thin SDK** | [guardian_core/dashboard.py](guardian_core/dashboard.py), `sdks/` | Console web embedded di `:9090` (tanpa build frontend) + Thin SDK *strictly fail-open* untuk **Python, Node.js, PHP, dan Go** (verifikasi kepemilikan data `assert_owner` & ingest sensor server). |

---

## Hasil Pengujian Aktual & Screenshot Live

Pengujian dilakukan terhadap suite verifikasi lokal (`tests/_upstream_fixture.py` di `:3000` + `guardian_core` di `:8080` & `:9090`, mode awal `sparring`, autonomy `guarded`, engine Autobot default `statistical_learner` tanpa LLM eksternal).

### 1. Ringkasan Hasil 4 Fase Pengujian Live

| Fase Uji | Skenario yang Dijalankan | Hasil Nyata yang Didapat |
| :--- | :--- | :--- |
| **Fase 1: Sparring → Compile → Verify** | Kirim baseline normal + 4 serangan di mode `sparring`: SQLi klasik (`' OR 1=1--`), akses `/api/admin/export` tanpa auth, IDOR enumeration `/api/orders/1001..1005`, dan SQLi bermutasi (`/*!50000UnIoN*/`). Lalu jalankan `compile` & `verify`. | **4/4 celah terdeteksi** (`sqli`, `auth_bypass`, `idor`, `obfuscated_sqli`), **4 rule terkompilasi** ke `policy.json`, mode pindah ke `GUARD`. Saat `verify`, **4/4 berubah dari `EXPLOITED (HTTP 200)` → `PROTECTED (HTTP 403 virtual_patch_blocked)`**. |
| **Fase 2: Autobot Live Learning (Zero-Day SSTI)** | Kirim 3 request normal ke `/api/products` (belajar baseline), lalu kirim payload SSTI baru (`{{7*7}}`) dari IP `198.51.100.44` yang belum ada di regex statis. Setelah Otak 2 selesai *async*, ulangi dengan SSTI double-encoded (`%257B%257Bconfig.__class__%257D%257D`) dari IP baru `198.51.100.45`, lalu tes ulang user normal. | • Percobaan SSTI pertama **lolos `HTTP 200`** (sesuai sifat *async*), memicu `zero_day_anomaly` (skor 65/100).<br>• Autobot menyintesis rule `autobot-ssti-api-products`, **lolos uji mandiri: `0/9` false positive & `2/2` serangan tertangkap**, lalu aktif otomatis.<br>• Percobaan SSTI ke-2 (double-encoded, IP baru) **langsung diblokir `HTTP 403 virtual_patch_blocked`**.<br>• Request user normal (`?q=Pro`) **tetap `HTTP 200` (0% FP)**. |
| **Fase 3: Counter-AI Deception** | IP `198.51.100.10` menyentuh canary `/api/internal/debug-export`, lalu lanjut probing `/api/products?q=test`. Setelah itu IP berbeda (`198.51.100.99`) memakai ulang `internal_api_key` (honeytoken) dari decoy. | • Canary mengembalikan **`HTTP 200` (`X-Guardian-Status: decoy`)** dan otomatis men-tarpit IP.<br>• Request berikutnya masuk **Decoy Labyrinth (`X-Guardian-Deception: labyrinth`)** dengan umpan `next_endpoint: /api/internal/v2/export-shard-2`.<br>• Pemakaian ulang honeytoken dari IP baru **langsung diblokir `HTTP 403 honeytoken_block`**. |
| **Fase 4: Police Containment + Thin SDK** | `GuardianClient.assert_owner()` menguji akses sah (`user_alice` → `user_alice`) vs pelanggaran IDOR (`user_mallory` → `user_bob`), lalu eksekusi aksi Tier 1 `freeze_actor` pada `user_mallory`. | • Akses sah: `allowed=True`.<br>• Pelanggaran IDOR: `violation=True, allowed=False`, tercipta Decision Card `CONFIRMED_INTRUSION`.<br>• Setelah `freeze_actor`: `user_mallory` diblokir **`HTTP 403`**, sedangkan `user_alice` **tetap `HTTP 200`**. |
| **Fase 5: Browser DOM, RFC 6455 WebSocket, & Cross-IP** | (a) HTML page via Shield + laporan W3C Reporting API v1 `/__guardian/csp-report` + `Sec-Fetch-Site: cross-site` POST vs top-level `navigate`; (b) Live TCP WebSocket CSWSH (`Origin` jahat) & frame `{{7*7}}`; (c) 6 request IDOR dari **6 IP berbeda** (`198.51.100.11`..`203.0.113.16`), lalu tes dari IP baru lagi. | • HTML otomatis dapat `Content-Security-Policy` (`require-trusted-types-for 'script'`), `Reporting-Endpoints`, `COOP/CORP`, `nosniff`; laporan DOM diterima **`204`** & masuk Police Advisor; `cross-site` POST kena **`403 fetch_metadata_blocked`**.<br>• WebSocket `Origin` jahat ditolak **`403 cswsh_blocked`**; setelah `101`, frame normal ter-echo sedangkan `{{7*7}}` langsung diputus **Close `1008`** sebelum menyentuh upstream.<br>• Lintas IP: IP baru dengan fingerprint bot sama langsung kena **`403 fingerprint_blocked`**; IP baru dengan UA beda kena **`429 cross_ip_challenge_required`** dan lolos **`200`** setelah selesaikan SHA-256 PoW. |

### 2. Hasil Automated Test Suite (`unittest`)

Perintah: `python3.15 -m unittest discover -s tests -v`
- **Hasil:** **24/24 tests PASSED (`OK`)**, mencakup:
  - [tests/test_browser_socket_cross_ip.py](tests/test_browser_socket_cross_ip.py) (5 unit + live TCP E2E tests: Browser DOM Trusted Types + Reporting API v1, W3C Fetch Metadata CSRF/XS-Leaks guard, Cross-IP distributed IDOR + Fingerprint Block + SHA-256 PoW Challenge, live RFC 6455 WebSocket CSWSH `403`, dan live WebSocket bidirectional frame inspection Close `1008`)
  - [tests/test_guardian_unit.py](tests/test_guardian_unit.py) (3 unit tests: sparring, police containment, canary/honeytoken/SDK)
  - [tests/test_guardian_e2e.py](tests/test_guardian_e2e.py) (4 live HTTP E2E tests termasuk eksekusi live [tests/test_php_sdk.php](tests/test_php_sdk.php) via PHP CLI)
  - [tests/test_autobot.py](tests/test_autobot.py) (6 unit + E2E tests: validasi anti-ReDoS & anti-FP, auto-learning obfuscated SQLi/NoSQL/SSTI, isolasi prompt injection + penolakan regex `.*` dari mock LLM, Shadow → Promote → Rollback, Decoy Labyrinth, dan Sparring Co-Evolution)
  - [tests/test_hardening.py](tests/test_hardening.py) (6 unit + live HTTP E2E tests: `trusted_proxies` CIDR & right-most XFF anti-spoofing, stripping `X-Guardian-Actor`/`X-User-Id` + deterministic SHA-256 fingerprint, Control Plane `:9090` Bearer/Header/Basic Auth + SDK fail-open, dan `413 Payload Too Large` untuk `Content-Length` maupun `Transfer-Encoding: chunked`)

### 3. Screenshot Dashboard Live

#### Tampilan Ringkasan Dashboard (`http://127.0.0.1:9090`)
Memperlihatkan statistik live (`27` requests, `7` blocked, `1` zero-day anomaly, `1` tarpit/labyrinth, `1` canary hit, `5` learned rules), **Police Decision Cards** (termasuk status `CONTAINED` pada `user_mallory`), panel **🤖 Autobot AI Brain** (`0/9 false positive`), serta hasil **🥊 Sparring & Proof-of-Fix (`4/4 Tertahan`)**:

![Guardian Suite Dashboard Overview](docs/screenshots/01-dashboard-overview.png)

#### Tampilan Penuh Dashboard (Seluruh Insiden, Rule Terpelajari, & Active Containments)
Memperlihatkan seluruh daftar **Police Decision Cards** (IDOR, Honeytoken/Canary, Virtual Patch SSTI, dan Zero-Day Anomaly yang diperkaya Autobot) serta panel **🧱 Active Police Line & Learned Rules** (`5` Virtual Patches + `IP 198.51.100.99`, `Tarpit 198.51.100.10`, `Frozen user_mallory`):

![Guardian Suite Dashboard Full View](docs/screenshots/02-dashboard-full.png)

---

## Keterbatasan Saat Ini (Apa Adanya)

Supaya ekspektasi realistis sebelum dipakai di environment nyata, berikut batasan yang ada pada versi saat ini (`v0.2.0`):

1. **Request Zero-Day Pertama di Production Tetap Bisa Lolos:** Karena Otak 2 (`AutobotBrain`) sengaja berjalan *async* agar tidak menambah latency ke user normal, payload mutasi yang benar-benar baru di production baru diblokir mulai percobaan berikutnya setelah Otak 2 selesai menganalisis & menguji rule. Karena itu, **Sparring di staging tetap wajib** untuk menutup celah sebelum rilis.
2. **Belum Diuji Langsung Melawan ARTEX / Decepticon Asli maupun LLM Eksternal di Produksi:** Pengujian di atas dilakukan terhadap upstream test fixture otomatis (`tests/_upstream_fixture.py`) dengan skenario serangan terprogram menggunakan `statistical_learner` offline. Klien LLM (Ollama/OpenAI-compatible/Gemini) sudah terimplementasi dan diuji dengan mock LLM (termasuk uji penolakan regex `.*` & isolasi prompt injection), namun akurasi/latency model LLM sungguhan tetap bergantung pada model yang kamu hubungkan.
3. **Deteksi IDOR Per-Objek yang 100% Akurat Membutuhkan Thin SDK:** Tanpa memasang `assert_owner()` dari Thin SDK di backend, Guardian Shield sebagai reverse proxy hanya bisa melihat pola *bulk enumeration* (banyak ID berbeda dalam rentang waktu singkat) dan mengeremnya dengan *rate limit*, bukan mengetahui siapa pemilik sah setiap record database.
4. **Virtual Patch ≠ Perbaikan Kode Permanen:** Rule regex di `policy.json` adalah pertahanan lapisan luar untuk membeli waktu dan menahan mutasi. Celah akar (SQL concatenation, missing auth middleware, missing ownership check) tetap harus diperbaiki di source code aplikasi.
5. **Penyimpanan Single-Node:** State `policy.json`, baseline, dan sliding window saat ini berjalan in-memory + file lokal (`policy.json`) untuk single instance; belum menggunakan shared store (seperti Redis) untuk cluster multi-replica skala besar.
6. **Validasi Anti-False-Positive Bergantung pada Variasi Traffic Normal:** Semakin beragam sampel traffic normal yang melewati Shield/Sparring, semakin kuat self-test anti-FP; untuk produksi berisiko tinggi, disarankan menyalakan `--autobot-shadow` terlebih dahulu.

---

## Instalasi & Cara Pakai Langsung ke Aplikasi Nyata Kamu

Repository ini tidak memakai data/aplikasi dummy—kamu bisa langsung meng-install dan memasangnya di depan aplikasi nyatamu (**Laravel, Express, Next.js, Django, FastAPI, Go, Java, .NET, dll.**).

### Opsi 1 — Install via `pip` (Mendapat CLI Global `guardian`)
```bash
pip install git+https://github.com/budisusanto911/Autobot.git
```
Atau jalankan langsung dari source (tanpa `pip install`, 100% Python stdlib):
```bash
git clone https://github.com/budisusanto911/Autobot.git
cd Autobot
# Gunakan `python3 -m guardian_core ...` sebagai pengganti `guardian ...`
```

### Opsi 2 — Pasang di Depan Aplikasimu & Verifikasi dengan `guardian doctor`
Misalkan aplikasi nyatamu berjalan di `http://127.0.0.1:3000` (atau `:8000`, `:8081`, dll.):

```bash
# 1. Jalankan Guardian Shield (:8080) di depan aplikasi nyatamu
guardian serve \
  --upstream http://127.0.0.1:3000 \
  --shield-port 8080 \
  --control-port 9090 \
  --mode guard \
  --autonomy guarded \
  --trusted-proxies "127.0.0.1,::1" \
  --max-body-bytes 1048576 \
  --control-token "ganti-dengan-token-rahasia" \
  --autobot-shadow \
  --policy ./policy.json

# 2. Di terminal lain, verifikasi koneksi upstream + status hardening dengan `guardian doctor`
guardian doctor \
  --control http://127.0.0.1:9090 \
  --control-token "ganti-dengan-token-rahasia"
```

### Opsi 3 — Uji Langsung ke Aplikasi Kamu Pakai `curl` / Scanner
Setelah `guardian doctor` menunjukkan upstream & Control Plane sehat:
```bash
# 1. Request normal ke endpoint nyatamu lewat Guardian (:8080) -> tetap diteruskan normal
curl -i "http://127.0.0.1:8080/"

# 2. Uji Canary Trap bawaan -> harus mengembalikan HTTP 200 DECOY + auto-tarpit IP
curl -i "http://127.0.0.1:8080/.env"

# 3. Cek Dashboard live di browser (login Basic Auth: username bebas, password = control-token)
#    http://127.0.0.1:9090
```

### Opsi 4 — Latihan Sparring di Staging Aplikasi Kamu (Lawan ARTEX / Decepticon / Nuclei)
1. Nyalakan Guardian di depan aplikasi staging kamu (mis. `http://127.0.0.1:8000`) dalam mode sparring:
   ```bash
   guardian serve --upstream http://127.0.0.1:8000 --mode sparring --policy ./policy.json --control-token "rahasia-staging"
   ```
2. Akses fitur normal aplikasimu lewat `http://127.0.0.1:8080` (agar Guardian membentuk baseline), lalu arahkan **ARTEX / Decepticon / Nuclei / sqlmap** ke `http://127.0.0.1:8080`.
3. Compile temuan menjadi `policy.json` & verifikasi ulang otomatis:
   ```bash
   guardian compile --control http://127.0.0.1:9090 --control-token "rahasia-staging"
   guardian verify  --control http://127.0.0.1:9090 --control-token "rahasia-staging"
   ```

---

## Panduan Implementasi & Rollout Production

### Topologi Production yang Direkomendasikan
```text
Internet (HTTPS :443)
   ▼
[Cloudflare / Nginx / Load Balancer]
   ├── /static/*, /assets/*, /uploads/*  ──► Langsung ke CDN / S3 / App
   └── /api/*, /auth/*, /admin/*         ──► [Guardian Shield :8080] (trusted_proxies = IP Nginx)
                                                    ▼
                                             [Aplikasi Kamu :3000] ──(Thin SDK + Token)──► [Guardian Control :9090]
[Falco / auditd di host] ────────────(POST /api/v1/ingest/server)─────────────────────────►          ▲
[Tim Dev/Sec via VPN / Tailscale + Basic Auth Token] ────────────────────────────────────────────────┘
```

### Strategi Rollout Bertahap (Aman Tanpa Ganggu User Normal)
1. **Hari 1–3 (Observasi & Baseline):** Jalankan `--mode guard --autonomy advisory --autobot-shadow` + pasang `GUARDIAN_WEBHOOK_URL` (Slack/Discord). Belum memblokir user—Guardian belajar baseline endpoint & memverifikasi 0% false positive.
2. **Hari 4–7 (Guarded + Shadow):** Ubah ke `--autonomy guarded --autobot-shadow`. Rule hasil Sparring di staging + Canary/Honeytoken aktif; rule baru dari Autobot masuk mode Shadow dulu untuk di-**Promote** atau **Rollback** 1-klik di Dashboard.
3. **Operasional Stabil:** Aktifkan `--control-token`, `--trusted-proxies "<IP_NGINX>"`, dan `--max-body-bytes 1048576`. Jalankan Sparring di staging setiap sebelum rilis fitur besar.

Ada 2 tingkat integrasi yang bisa kamu pilih sesuai kebutuhan:
- **Level 1 — Zero-Code (tanpa ubah kode aplikasi):** Pasang Guardian Shield sebagai *reverse proxy* di depan aplikasimu (berlaku untuk bahasa apa saja).
- **Level 2 — Deep App & Server Context (opsional):** Tambahkan beberapa baris Thin SDK (`assert_owner`) untuk deteksi IDOR per-objek 100% akurat + sensor server runtime.

### 1. Implementasi Zero-Code (Reverse Proxy di Depan Aplikasi Apa Saja)

#### A. Jalankan via Docker Compose
Edit `GUARDIAN_UPSTREAM` pada [deploy/docker-compose.yml](deploy/docker-compose.yml), lalu jalankan:
```bash
cd deploy
GUARDIAN_CONTROL_TOKEN="ganti-dengan-token-rahasia" docker compose up -d
```

#### B. Contoh Routing di Belakang Nginx (Production)
```nginx
server {
    listen 443 ssl;
    server_name app.domainkamu.com;

    location / {
        proxy_pass http://127.0.0.1:8080; # Masuk ke Guardian Shield dulu
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

#### C. Daftar Environment Variables Utama
| Variable | Default | Fungsi |
| :--- | :--- | :--- |
| `GUARDIAN_UPSTREAM` | `http://127.0.0.1:3000` | URL backend aplikasi asli |
| `GUARDIAN_MODE` | `guard` | `sparring` (rekam staging) atau `guard` (proteksi aktif) |
| `GUARDIAN_AUTONOMY` | `guarded` | `advisory` (lapor saja), `guarded` (1-klik approve + rule teruji), `active_police` (auto containment & tarpit) |
| `GUARDIAN_POLICY_PATH` | `./policy.json` | File persistensi rule & baseline |
| `GUARDIAN_TRUSTED_PROXIES` | `127.0.0.1,::1` | Daftar IP/CIDR proxy tepercaya (mis. `127.0.0.1,10.0.0.0/8`) yang boleh meneruskan `X-Forwarded-For` & `X-Guardian-Actor` (isi `""` untuk tidak percaya header siapa pun) |
| `GUARDIAN_MAX_BODY_BYTES` | `1048576` (1 MiB) | Batas ukuran body HTTP maksimum (melebihi batas → `413 Payload Too Large` sebelum dibaca ke RAM) |
| `GUARDIAN_CONTROL_TOKEN` | `""` | Secret token untuk mengunci Dashboard & Control API `:9090` (mendukung `Authorization: Bearer`, `X-Guardian-Token`, dan browser Basic Auth) |
| `GUARDIAN_LLM_PROVIDER` | *(offline)* | `openai_compatible` (Ollama/vLLM/OpenAI) atau `gemini` |
| `GUARDIAN_LLM_URL` | `""` | Endpoint chat completions (mis. `http://127.0.0.1:11434/v1/chat/completions`) |
| `GUARDIAN_LLM_MODEL` | `""` | Nama model (mis. `llama3.1`, `gemini-2.5-flash`) |
| `GUARDIAN_LLM_API_KEY` / `GUARDIAN_GEMINI_API_KEY` | `""` | API key LLM (kosongkan untuk Ollama lokal) |
| `GUARDIAN_WEBHOOK_URL` | `""` | Webhook opsional untuk push alert Decision Card (Slack/Discord/custom) |

---

### 2. Implementasi Alur Sparring di Staging (Lawan ARTEX / Decepticon)

```bash
# 1. Nyalakan Guardian di staging dalam mode SPARRING
python3 -m guardian_core serve \
  --upstream http://127.0.0.1:3000 \
  --mode sparring \
  --policy ./policy.json

# 2. Jalankan traffic normal (untuk baseline) + arahkan ARTEX / Decepticon ke http://127.0.0.1:8080

# 3. Compile seluruh temuan (klasik + mutasi Autobot) ke policy.json & aktifkan Guard Mode
python3 -m guardian_core compile --control http://127.0.0.1:9090

# 4. Buktikan Before vs After secara otomatis (Closed-Loop Replay Proof-of-Fix)
python3 -m guardian_core verify --control http://127.0.0.1:9090
```
Setelah `verify` lulus, file `policy.json` yang sudah terkompilasi bisa langsung dipakai di production.

---

### 3. Implementasi Autobot AI Brain (Offline Default vs LLM Lokal/Cloud)

Tanpa konfigurasi LLM, **Offline Statistical Learner** sudah langsung aktif. Jika ingin menghubungkan ke LLM lokal (**Ollama**) atau cloud (**Gemini / OpenAI-compatible**):

```bash
# Contoh 1: Ollama Lokal + Shadow Mode (disarankan di awal agar rule baru dicek dulu)
python3 -m guardian_core serve \
  --upstream http://127.0.0.1:3000 \
  --llm-provider openai_compatible \
  --llm-url http://127.0.0.1:11434/v1/chat/completions \
  --llm-model llama3.1 \
  --autobot-shadow

# Contoh 2: Google Gemini REST API
GUARDIAN_GEMINI_API_KEY="your-key" python3 -m guardian_core serve \
  --upstream http://127.0.0.1:3000 \
  --llm-provider gemini \
  --llm-model gemini-2.5-flash

# Cek status belajar, baseline endpoint, & insight Autobot via CLI
python3 -m guardian_core autobot --control http://127.0.0.1:9090
```

---

### 4. Implementasi Thin SDK di Aplikasi (Deteksi IDOR 100% Akurat)

Semua Thin SDK dirancang **zero-dependency** dan **strictly fail-open** (timeout 250ms; jika Guardian sedang mati/unreachable, aplikasi kamu tetap berjalan normal tanpa error).

#### Python (FastAPI / Flask / Django) — [sdks/python/guardian_sdk.py](sdks/python/guardian_sdk.py)
```python
from sdks.python.guardian_sdk import GuardianClient

guardian = GuardianClient("http://127.0.0.1:9090")

# Di dalam endpoint detail order (mis. GET /api/orders/{order_id})
res = guardian.assert_owner(
    actor_id=current_user.id,
    owner_id=order.owner_id,
    resource="order",
    path=f"/api/orders/{order.id}",
    method="GET",
    client_ip=request.client.host,
)
if not res.allowed:
    raise HTTPException(status_code=403, detail="Forbidden")
```

#### Node.js (Express / Fastify / Next.js) — [sdks/node/index.mjs](sdks/node/index.mjs)
```js
import express from "express";
import { createGuardian } from "./sdks/node/index.mjs";

const app = express();
const guardian = createGuardian({ coreUrl: "http://127.0.0.1:9090" });
app.use(guardian.middleware());

app.get("/api/orders/:id", async (req, res) => {
  const order = await db.findOrder(req.params.id);
  const check = await req.guardian.assertOwner(req.user.id, order.ownerId, "order");
  if (!check.allowed) return res.status(403).json({ error: "Forbidden" });
  res.json(order);
});
```

#### PHP (Laravel / Symfony / Native PHP 8+) — [sdks/php/GuardianClient.php](sdks/php/GuardianClient.php)
```php
<?php
require_once __DIR__ . '/sdks/php/GuardianClient.php';

$guardian = new \GuardianSuite\GuardianClient('http://127.0.0.1:9090');
$check = $guardian->assertOwner(
    (string) $currentUser->id,
    (string) $order->owner_id,
    'order',
    '/api/orders/' . $order->id,
    'GET',
    $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1'
);

if (!$check['allowed']) {
    http_response_code(403);
    exit(json_encode(['error' => 'Forbidden']));
}
```

#### Go (`net/http` / Gin / Fiber) — [sdks/go/guardian.go](sdks/go/guardian.go)
```go
g := guardian.NewClient("http://127.0.0.1:9090")
res := g.AssertOwner(r.Context(), currentUserID, order.OwnerID, "order", r.URL.Path, r.Method, clientIP)
if !res.Allowed {
    http.Error(w, "Forbidden", http.StatusForbidden)
    return
}
```

> **Tip Control Auth & Actor Tracking:** Jika `--control-token` / `GUARDIAN_CONTROL_TOKEN` diaktifkan di `:9090`, kirimkan token tersebut via `api_token="..."` (Python), `apiToken: "..."` (Node), parameter ke-3 `GuardianClient($url, 0.25, $token)` (PHP), atau `NewClient(url).WithToken(token)` (Go). Header `X-Guardian-Actor` hanya dipercaya jika berasal dari IP di `GUARDIAN_TRUSTED_PROXIES`; dari client luar, header tersebut otomatis dihapus (*stripped*) dan identitas sesi diambil dari `Authorization: Bearer` (fingerprint `SHA-256`) atau IP peer asli.

---

### 5. Integrasi Sensor Server Runtime & Control REST API

Jika kamu memakai sensor host (mis. Falco, auditd, atau skrip monitoring proses), kirim alert ke Guardian Police Advisor agar langsung berkorelasi dengan traffic HTTP:

```bash
curl -X POST http://127.0.0.1:9090/api/v1/ingest/server \
  -H "Content-Type: application/json" \
  -d '{
    "rule": "unexpected_shell_spawn",
    "host": "prod-api-01",
    "process": "node",
    "command": "/bin/sh -c id",
    "client_ip": "10.0.1.25"
  }'
```

Endpoint Control API utama (`http://127.0.0.1:9090`):
- `GET /api/v1/status` — Status Shield, Policy, Police Cards, dan Autobot Brain.
- `GET /api/v1/autobot/status` — Detail baseline endpoint, insight AI, dan hasil uji anti-FP.
- `POST /api/v1/autobot/config` — Toggle `enabled`, `shadow_mode`, `decoy_labyrinth`, `anomaly_threshold`.
- `POST /api/v1/autobot/insights/promote` / `rollback` — Promosikan atau rollback rule hasil sintesis Autobot.
- `POST /api/v1/sparring/compile` & `/api/v1/sparring/verify` — Compile hasil sparring & replay proof-of-fix.
- `POST /api/v1/police/actions/execute` — Eksekusi aksi containment (`freeze_actor`, `readonly_actor`, `tarpit_ip`, `block_ip`, `virtual_patch`, `circuit_breaker`).

---

### 6. Menjalankan Automated Test Suite

```bash
python3 -m unittest discover -s tests -v
```
