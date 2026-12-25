# 🛡️ Guardian Suite + 🤖 Autobot AI Brain

**Guardian Suite** adalah library keamanan adaptif **4-in-1 (Shield + Sparring Partner + Police Advisor + Autobot Brain)** yang berjalan sebagai **reverse proxy + control plane (zero-dependency Python stdlib)** sehingga tidak terikat bahasa pemrograman backend (bisa dipasang di depan aplikasi **Node.js, Python, PHP/Laravel, Go, Java, .NET, maupun Mobile API**).

> **Sebelum memasang** gunakan Python 3.10+ dan uji di staging dengan traffic yang mewakili aplikasi kamu. Angka deteksi di bawah berasal dari fixture lokal. Aplikasi tetap perlu memeriksa izin akses setiap pengguna.

---

[Instalasi](#instalasi--cara-pakai-langsung-ke-aplikasi-nyata-kamu) · [Interpretasi hasil](#cara-membaca-hasil) · [Diagnosis](#membaca-hasil-pemeriksaan)

## Radar aktivitas

Buka [panduan radar dan sensor](docs/radar.md) untuk menyambungkan log jaringan, mengatur lokasi dan menguji Autobot. Di dashboard, pilih titik atau baris linimasa lalu tekan **Analisis Autobot**. Jalankan `guardian autobot --test` untuk memeriksa mesin aktif menggunakan data sintetis.

[Pratinjau radar](docs/screenshots/03-radar.png) · [Pratinjau peta](docs/screenshots/04-radar-map.png) · Kedua gambar memakai data uji lokal.

## Arsitektur dan alur request

```text
Klien → Shield :8080 → aplikasi backend
           │
           ├─ Sparring merekam sampel di staging
           ├─ Autobot menganalisis sebagian anomali lewat antrean
           └─ Police Advisor menyusun laporan → Dashboard dan Control API :9090
                                                     ↑
                                          Thin SDK dan sensor server
```

| Komponen | Yang diperiksa | Batas interpretasi |
| --- | --- | --- |
| [Shield](guardian_core/shield.py) | Rule HTTP, canary, honeytoken, pembatasan aktor, pola lintas IP, header browser, laporan CSP | Sidik klien dan IP dapat dipakai bersama. Pemeriksaan `X-Guardian-App-Attest` hanya menyaring nilai header tertentu, tanpa memvalidasi bukti dari penyedia perangkat. |
| [WebSocket](guardian_core/websocket_guard.py) | Origin dan frame teks dari klien | Uji lokal mencakup upgrade, echo dan penutupan frame tertentu. Belum ada uji kesesuaian seluruh RFC. |
| [Sparring](guardian_core/sparring.py) | Signature, perbedaan respons, rute sensitif dan pola akses ID | HTTP 200 dan akses beberapa ID hanya memberi indikasi. Tinjau isi respons, sesi, izin, dan log aplikasi. |
| [Autobot](guardian_core/autobot.py) | Pola bawaan, sampel normal, kandidat regex dan integrasi LLM opsional | Worker berjalan asinkron. Request awal maupun berikutnya dapat lolos jika tidak ada rule aktif yang cocok. |
| [Police Advisor](guardian_core/police.py) | Korelasi event, skor, opsi pembatasan dan riwayat tindakan | Skor 0–100 berasal dari heuristik atau model. Skor 90 tidak berarti peluang insiden 90%. |
| [Dashboard](guardian_core/dashboard.py) dan [SDK](sdks/) | Status runtime, hasil replay, perbandingan aktor dan pemilik | Aplikasi menentukan izin akses. SDK Python, PHP dan Node juga menyediakan pengiriman laporan sensor. |

**Perubahan kompatibilitas** — Akses Control dari luar loopback kini memerlukan token, kecuali endpoint kesehatan dan pengiriman jaringan dengan token sensor. Jika sebelumnya memakai nilai Bearer berawalan `user_` atau `tok_` sebagai ID aktor, tinjau kembali pemetaan aktor dan pembatasan tersimpan karena fingerprint sekarang berlaku untuk semua Bearer.

## Cara membaca hasil

- **`REVIEW_REQUIRED`** menandai aktivitas yang perlu diperiksa. Misalnya, seorang admin bisa membuka beberapa order secara sah. **`OWNER_MISMATCH`** menunjukkan dua ID berbeda. **`RULE_MATCH_BLOCKED`** menunjukkan tindakan pada request yang cocok. Ketiganya tidak membuktikan kebocoran data.
- **`compile`** mengolah rekaman sesi, menambahkan atau menggunakan kembali rule, dan beralih ke `guard` kecuali memakai `--stay-sparring`. `rules_added` menghitung rule baru dan `rules_reused` menghitung pemakaian ulang. Temuan otomatis memiliki `confirmed=false`.
- **`verify`** mengirim ulang request ke Shield. Gunakan data staging yang boleh diproses ulang karena request yang diteruskan bisa mengubah data. `protected=true` memerlukan HTTP 403, `X-Guardian-Action: virtual_patch_blocked` dan ID rule yang sesuai. Untuk pembatasan laju, pemblokiran dapat terjadi setelah beberapa request.
- **`all_protected`** hanya benar jika ada temuan dan semua replay memenuhi syarat. CLI mengembalikan `1` jika syarat itu gagal. Tinjau `results[].outcome` untuk membedakan `not_observed`, `inconclusive`, `replay_error` dan `not_compiled`. Gunakan `unverified_count`. Field lama `still_vulnerable_count` kini bernilai `null` karena replay tidak menentukan kondisi kode backend.
- **`fp_count`** menghitung kecocokan pada sampel normal yang diuji, termasuk contoh bawaan. Bandingkan dengan `normal_tested` serta `attack_caught` dan `attack_total`. Nilai nol pada sampel kecil tetap memerlukan pengujian dengan traffic aplikasi sendiri.
- **`worker_running`** menunjukkan thread Autobot hidup. Periksa `stats.jobs_dropped` dan `stats.jobs_failed`. `POST /api/v1/autobot/flush` memberi `ok=false` dan `timed_out=true` bila antrean belum selesai sebelum batas waktu. Antrean yang selesai masih bisa memuat pekerjaan gagal.

## Hasil uji lokal

Pada revisi ini, **56 tes unittest lulus** di Python 3.12 dan 3.15. Uji Node.js dan Go dijalankan terpisah. Lihat [perintah pengujian](#6-menjalankan-automated-test-suite).

| Pengujian | Hasil yang diperiksa |
| --- | --- |
| [Sparring dan replay HTTP](tests/test_guardian_e2e.py) | Tiga rekaman bukti berbeda menghasilkan tiga temuan. Ketiga replay diblokir oleh rule yang sesuai. |
| [Keakuratan laporan](tests/test_reporting.py) | Status HTTP tanpa ID rule yang cocok tidak dihitung sebagai proteksi. Timeout, respons SDK tidak lengkap dan ID berbeda ditangani terpisah. |
| [Radar](tests/test_radar.py) | Stream HTTP, token sensor, korelasi login, peta lokal, analisis agregat dan kegagalan model. |
| [Pemilihan model](tests/test_model_routing.py) | Ganti model saat worker berjalan, kegagalan model, pemulihan, verifikasi kedua, penyimpanan feedback dan pemanggilan API tiruan. |
| [Autobot](tests/test_autobot.py) | Skenario lokal untuk pola termutasi, shadow, promote, rollback dan respons LLM tiruan. |
| [HTTP dan startup](tests/test_runtime.py), [hardening](tests/test_hardening.py) | Body terpotong, port terpakai, diagnosis status, token Control, batas request dan proxy tepercaya. |
| [Browser, WebSocket dan lintas IP](tests/test_browser_socket_cross_ip.py), [unit](tests/test_guardian_unit.py) | Perilaku pada fixture, termasuk header, pembatasan dan canary. |

**Batas pengujian.** Belum ada benchmark beban produksi, pengukuran latensi tambahan, estimasi false positive pada traffic nyata, atau verifikasi langsung dengan ARTEX, Decepticon dan model LLM eksternal. Screenshot [ringkasan](docs/screenshots/01-dashboard-overview.png) dan [dashboard penuh](docs/screenshots/02-dashboard-full.png) berasal dari versi sebelumnya. Label dan angka di gambar dapat berbeda.

**Penyimpanan dan konfigurasi.** Runtime menggunakan memori proses dan file lokal untuk satu instance. Rekaman sesi dan laporan replay hilang saat restart. Jika file policy sudah ada, mode dan autonomy tersimpan dipakai saat startup. Periksa `guardian status` setelah restart. Perubahan lewat API berlaku pada proses berjalan. Perubahan manual file tidak dipantau otomatis. Respons backend dibaca penuh ke memori dan `GUARDIAN_MAX_BODY_BYTES` hanya membatasi body request.

## Instalasi & Cara Pakai Langsung ke Aplikasi Nyata Kamu

Untuk menguji perubahan di working tree ini, jalankan `python3 -m pip install .` dari root repository atau gunakan `python3 -m guardian_core`. Instalasi GitHub mengikuti revisi yang sudah dipublikasikan.

### Opsi 1 — Install via `pip` (Mendapat CLI `guardian`)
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

#### Membaca hasil pemeriksaan

`GET http://127.0.0.1:9090/health` terbuka tanpa token dan hanya menunjukkan bahwa Control merespons. Untuk memeriksa backend, jalankan `guardian doctor` dengan token yang sama seperti saat menjalankan `serve`. Jika aplikasi tidak memiliki halaman di `/`, arahkan pemeriksaan ke endpoint yang memang tersedia.

```bash
# Gunakan GUARDIAN_CONTROL_TOKEN yang sudah disetel di terminal ini
guardian doctor --upstream http://127.0.0.1:3000/health
curl -i http://127.0.0.1:8080/health
```

Perintah pertama menghubungi backend secara langsung. Perintah kedua melewati Shield. Sesuaikan `/health` dengan rute aplikasi. Opsi `--upstream` pada `doctor` hanya berlaku untuk pemeriksaan itu.

**Perubahan untuk pengguna CLI** — `doctor` kini mengembalikan kode keluar `1` jika Control gagal diakses, URL backend tidak valid, koneksi gagal, atau backend merespons di luar HTTP 200–399. Redirect dihitung berhasil tanpa diikuti. Peringatan seperti autentikasi Control yang belum aktif tetap bisa muncul dengan kode keluar `0`.

| Gejala | Langkah pemeriksaan |
| --- | --- |
| `Guardian failed to start` | Cek apakah port Shield dan Control berbeda dan keduanya tersedia. Jika Control gagal dibuka, Guardian melepas port Shield agar bisa langsung dicoba lagi. |
| `400 BAD_REQUEST` saat mengirim body | Pastikan body terkirim lengkap. Gunakan satu `Content-Length` atau `Transfer-Encoding: chunked`. Header ukuran ganda atau kedua metode sekaligus ditolak. |
| `401 CONTROL_AUTH_REQUIRED` | Cocokkan `GUARDIAN_CONTROL_TOKEN` milik server dengan token CLI atau SDK. |
| `413 PAYLOAD_TOO_LARGE` | Cek ukuran body dan `GUARDIAN_MAX_BODY_BYTES`. Batas Control API paling tinggi 1 MiB. |
| `502` dari Shield | Cek host, port, dan skema HTTP/HTTPS backend dari lingkungan tempat Guardian berjalan. |
| Koneksi HTTP terputus saat upload | Shield dan Control menutup koneksi setelah 30 detik tanpa aktivitas I/O. Batas ini berlaku per operasi, sehingga total durasi upload bisa lebih lama. |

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

### Strategi rollout bertahap

1. Mulai di staging dengan file policy terpisah dan Control yang dibatasi. Pastikan route canary tidak dipakai aplikasi. Mode `sparring` masih menerapkan validasi HTTP dan bisa mengembalikan decoy.
2. Dalam `guard`, `advisory` memantau kecocokan virtual patch. Pembatasan lain seperti batas body dan containment yang tersimpan masih bisa berlaku.
3. Gunakan `--autonomy guarded --autobot-shadow` untuk memantau kandidat baru dari Autobot. Rule aktif yang sudah ada dan hasil `compile` tetap perlu ditinjau. `active_police` dapat membatasi aktor otomatis dan tidak mengikuti flag shadow untuk kandidat baru.
4. Periksa permintaan sah yang ikut terblokir, kegagalan worker dan latensi sebelum memperluas rollout. Simpan policy sebelumnya untuk pemulihan.

Ada 2 tingkat integrasi yang bisa kamu pilih sesuai kebutuhan:
- **Level 1 — Zero-Code (tanpa ubah kode aplikasi):** Pasang Guardian Shield sebagai *reverse proxy* di depan aplikasimu (berlaku untuk bahasa apa saja).
- **Level 2 — Deep App & Server Context (opsional):** Tambahkan beberapa baris Thin SDK (`assert_owner`) untuk pelaporan perbedaan pemilik objek + sensor server runtime.

### 1. Implementasi Zero-Code (Reverse Proxy di Depan Aplikasi Apa Saja)

#### A. Jalankan via Docker Compose
Edit `GUARDIAN_UPSTREAM` pada [deploy/docker-compose.yml](deploy/docker-compose.yml), lalu jalankan:
```bash
cd deploy
GUARDIAN_CONTROL_TOKEN="ganti-dengan-token-rahasia" docker compose up -d
```

Compose memublikasikan Control di `127.0.0.1:9090` pada host dan Shield di `:8080`. Container lain di jaringan yang sama tetap dapat mengakses Control. Daftar proxy tepercaya Compose kosong secara default. Sesuaikan `GUARDIAN_TRUSTED_PROXIES` dengan IP proxy yang benar-benar dilihat Guardian. Pastikan alamat backend bisa dijangkau dari container.

#### B. Contoh Routing di Belakang Nginx (Production)
```nginx
server {
    listen 443 ssl;
    server_name app.domainkamu.com;

    location / {
        proxy_pass http://127.0.0.1:8080; # Masuk ke Guardian Shield dulu
        proxy_set_header Host $host;
        proxy_set_header X-Guardian-Actor "";
        proxy_set_header X-User-Id "";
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
| `GUARDIAN_AUTONOMY` | `guarded` | `advisory` (monitor virtual patch), `guarded` (1-klik approve + rule teruji), `active_police` (auto containment & tarpit) |
| `GUARDIAN_POLICY_PATH` | `./policy.json` | File persistensi rule & baseline |
| `GUARDIAN_TRUSTED_PROXIES` | `127.0.0.1,::1` | Daftar IP/CIDR proxy tepercaya (mis. `127.0.0.1,10.0.0.0/8`) yang boleh meneruskan `X-Forwarded-For` & `X-Guardian-Actor` (isi `""` untuk tidak percaya header siapa pun) |
| `GUARDIAN_MAX_BODY_BYTES` | `1048576` (1 MiB) | Batas body Shield dalam byte (minimum 1024). Control API menggunakan batas yang sama hingga maksimum 1 MiB. |
| `GUARDIAN_CONTROL_TOKEN` | `""` | Secret token untuk mengunci Dashboard & Control API `:9090` (mendukung `Authorization: Bearer`, `X-Guardian-Token`, dan browser Basic Auth) |
| `GUARDIAN_SENSOR_TOKEN` | kosong | Token khusus pengiriman metadata jaringan. Gunakan nilai yang berbeda dari token Control. |
| `GUARDIAN_GEO_CSV` | kosong | File lokal pemetaan CIDR ke koordinat untuk radar. |
| `GUARDIAN_LLM_PROVIDER` | *(offline)* | `openai_compatible` (Ollama/vLLM/OpenAI) atau `gemini` |
| `GUARDIAN_LLM_URL` | `""` | Endpoint chat completions (mis. `http://127.0.0.1:11434/v1/chat/completions`) |
| `GUARDIAN_LLM_MODEL` | `""` | Nama model (mis. `llama3.1`, `gemini-2.5-flash`) |
| `GUARDIAN_LLM_API_KEY` / `GUARDIAN_GEMINI_API_KEY` | `""` | API key LLM (kosongkan untuk Ollama lokal) |
| `GUARDIAN_WEBHOOK_URL` | `""` | Endpoint yang menerima POST JSON berisi `text` dan `card`. Periksa format dan data yang dikirim sebelum integrasi. |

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

# 4. Periksa apakah replay diblokir oleh rule yang sesuai
python3 -m guardian_core verify --control http://127.0.0.1:9090
```
Tinjau rule, canary, proxy dan containment yang tersimpan sebelum memakai file ini di lingkungan lain. Uji perbaikan aplikasi secara terpisah.

---

### 3. Implementasi Autobot AI Brain (Offline Default vs LLM Lokal/Cloud)

**Guardian berjalan lokal secara default.** Untuk mengaktifkan LLM, pilih satu provider saat startup. Model untuk setiap peran memakai endpoint dan kredensial yang sama. Pastikan provider menyediakan ID yang dipilih dan menerima format permintaan Guardian. Pendaftaran model tidak mengunduh model atau menguji ketersediaannya.

**Privasi.** Provider yang dipilih dapat menerima IP, identitas aktor, query, cuplikan body dan respons, riwayat rute serta contoh traffic normal. Model cadangan dan pemeriksa kedua juga dapat menerima informasi tersebut. Tinjau data dan akses ke Control sebelum mengaktifkan LLM. Pakai mode lokal jika data harus tetap berada di aplikasi.

#### Memilih model tanpa restart

Siapkan `GUARDIAN_CONTROL_TOKEN` di server dan terminal CLI. Ganti empat nama contoh berikut dengan ID model yang tersedia. Untuk satu model, cukup gunakan `--llm-model` tanpa daftar dan variabel peran tambahan.

```bash
export GUARDIAN_LLM_REASONING="model-analisis"
export GUARDIAN_LLM_FALLBACK="model-cadangan"
export GUARDIAN_LLM_REVIEWER="model-pemeriksa"

python3 -m guardian_core serve \
  --upstream http://127.0.0.1:3000 \
  --llm-provider openai_compatible \
  --llm-url http://127.0.0.1:11434/v1/chat/completions \
  --llm-model model-utama \
  --llm-models "model-analisis,model-cadangan,model-pemeriksa" \
  --ai-workers 2 --llm-timeout 8 --autobot-shadow
```

Buka `http://127.0.0.1:9090` → **Autobot AI Brain → Pengaturan model**. Pilih peran dan tekan **Terapkan**. Perubahan berlaku pada analisis berikutnya sampai restart. Analisis yang sudah memanggil model lama tidak dapat membatalkan pengiriman data yang telah terjadi. Kandidat dari konfigurasi lama tidak dipasang otomatis ketika analisis itu selesai. Rule yang sudah terpasang tetap ada.

| Pengaturan startup | Perilaku |
| --- | --- |
| `GUARDIAN_LLM_MODEL` dan `GUARDIAN_LLM_MODELS` | Model utama dan daftar ID tambahan dipisahkan koma. Maksimal 32 ID berbeda. |
| `GUARDIAN_LLM_REASONING` dan `GUARDIAN_LLM_THRESHOLD` | Model opsional untuk skor anomali ≥ ambang (default 80 dari 100) atau endpoint yang perlu pemeriksaan tambahan berdasarkan feedback. |
| `GUARDIAN_LLM_FALLBACK` | Jika analisis pertama gagal, coba model cadangan. Jika tetap gagal, gunakan analisis statistik lokal. Dua kegagalan berturut-turut membuat model dilewati selama 30 detik. |
| `GUARDIAN_LLM_REVIEWER` | ID berbeda untuk memeriksa kandidat yang lolos uji lokal. Penolakan, respons tidak valid, atau pemeriksa tidak tersedia menahan kandidat. Ini juga berlaku saat beralih ke offline dengan peran pemeriksa masih aktif. |
| `GUARDIAN_AI_WORKERS` | 1–8 worker per proses, default 1. Jumlah worker lebih tinggi bisa meningkatkan pemakaian kuota dan memori. Antrean menampung 200 pekerjaan. |
| `GUARDIAN_LLM_TIMEOUT` | Timeout jaringan per panggilan HTTP, default 12 detik, maksimum 60. Satu analisis bisa memakai beberapa panggilan berurutan. |

Untuk Gemini, gunakan `--llm-provider gemini` dengan `GUARDIAN_GEMINI_API_KEY` dan ID model Gemini. Untuk endpoint OpenAI-compatible yang memerlukan token, gunakan `GUARDIAN_LLM_API_KEY`. Perubahan provider, daftar model, timeout dan jumlah worker memerlukan restart. Callback Python `llm_fn` tetap memakai satu fungsi kustom.

#### Menilai hasil dan mengoreksi salah deteksi

- `guardian autobot` menampilkan `routing.metrics` per model dan `latency_ms.p95` dari maksimal 200 analisis terakhir, termasuk waktu panggilan model dan pemeriksaan. Waktu menunggu antrean tidak dihitung. `untested` berarti belum ada panggilan. `ok` berarti respons terakhir bisa diproses.
- Tombol **Salah deteksi** memindahkan rule Autobot terkait ke shadow jika masih terhubung dengan insight dan mencegah pemasangan ulang kandidat identik. Rule manual, pembatasan IP dan tindakan lain tetap perlu diperiksa terpisah. **Deteksi benar** memperbarui label tanpa langsung mengaktifkan rule.
- Saat memakai file policy, Guardian menyimpan label untuk maksimal 2.000 identitas rule dan memperbarui bobot lokal per metode dan pola endpoint. Bobot positif memprioritaskan model analisis jika dikonfigurasi. Bobot LLM eksternal tidak diubah. Proporsi laporan operator hanya mencakup rule yang diberi label.
- `POST /api/v1/autobot/models` menerima perubahan sebagian, misalnya `{"primary":"model-utama","threshold":75}`. `POST /api/v1/autobot/feedback` menerima `{"insight_id":"...","label":"false_positive"}` atau label `confirmed`. Gunakan token Control yang sama dengan dashboard.

Jalankan `python3 -m benchmarks.autobot_queue` untuk membandingkan 1 dan 4 worker dengan model tiruan dan jeda 25 ms per pekerjaan. Pengukuran ini hanya mencakup antrean analisis lokal.

---

### 4. Implementasi Thin SDK di Aplikasi (Pemeriksaan Pemilik Objek)

**SDK bersifat fail-open** dengan timeout bawaan 250 ms. Saat Guardian tidak terjangkau, SDK bisa mengembalikan `allowed=true`. Gunakan identitas dari sesi terautentikasi dan pemilik dari database. Contoh berikut mengasumsikan hanya pemilik yang boleh membaca order, dengan ID valid dan bertipe konsisten. Jika aplikasi mendukung akses bersama atau admin, gunakan kebijakan izin aplikasi untuk pemeriksaan lokal.

Gunakan `checked` (Go memakai `Checked`) untuk mengetahui apakah SDK menerima keputusan dengan dua nilai boolean yang valid. Jika `checked=false`, keputusan Guardian tidak tersedia. SDK tetap memberi `allowed=true` demi kompatibilitas. Catat kondisi ini di monitoring. Dalam `advisory`, hasil `checked=true` dan `violation=true` juga bisa disertai `allowed=true`.

Contoh mengasumsikan `GUARDIAN_CONTROL_TOKEN` sudah disetel di proses backend dan Guardian.

#### Python (FastAPI / Flask / Django) — [sdks/python/guardian_sdk.py](sdks/python/guardian_sdk.py)
```python
import os
from sdks.python.guardian_sdk import GuardianClient

guardian = GuardianClient("http://127.0.0.1:9090", api_token=os.environ["GUARDIAN_CONTROL_TOKEN"])

# Di dalam endpoint detail order (mis. GET /api/orders/{order_id})
res = guardian.assert_owner(
    actor_id=current_user.id,
    owner_id=order.owner_id,
    resource="order",
    path=f"/api/orders/{order.id}",
    method="GET",
    client_ip=request.client.host,
)
if current_user.id != order.owner_id or not res.allowed:
    raise HTTPException(status_code=403, detail="Forbidden")
```

#### Node.js (Express / Fastify / Next.js) — [sdks/node/index.mjs](sdks/node/index.mjs)
```js
import express from "express";
import { createGuardian } from "./sdks/node/index.mjs";

const app = express();
const guardian = createGuardian({ coreUrl: "http://127.0.0.1:9090", apiToken: process.env.GUARDIAN_CONTROL_TOKEN });
app.use(guardian.middleware());

app.get("/api/orders/:id", async (req, res) => {
  const order = await db.findOrder(req.params.id);
  const check = await req.guardian.assertOwner(req.user.id, order.ownerId, "order");
  if (req.user.id !== order.ownerId || !check.allowed) return res.status(403).json({ error: "Forbidden" });
  res.json(order);
});
```

#### PHP (Laravel / Symfony / Native PHP 8+) — [sdks/php/GuardianClient.php](sdks/php/GuardianClient.php)
```php
<?php
require_once __DIR__ . '/sdks/php/GuardianClient.php';

$guardian = new \GuardianSuite\GuardianClient('http://127.0.0.1:9090', 0.25, (string) getenv('GUARDIAN_CONTROL_TOKEN'));
$check = $guardian->assertOwner(
    (string) $currentUser->id,
    (string) $order->owner_id,
    'order',
    '/api/orders/' . $order->id,
    'GET',
    $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1'
);

if ($currentUser->id !== $order->owner_id || !$check['allowed']) {
    http_response_code(403);
    exit(json_encode(['error' => 'Forbidden']));
}
```

#### Go (`net/http` / Gin / Fiber) — [sdks/go/guardian.go](sdks/go/guardian.go)
```go
g := guardian.NewClient("http://127.0.0.1:9090").WithToken(os.Getenv("GUARDIAN_CONTROL_TOKEN"))
res := g.AssertOwner(r.Context(), currentUserID, order.OwnerID, "order", r.URL.Path, r.Method, clientIP)
if currentUserID != order.OwnerID || !res.Allowed {
    http.Error(w, "Forbidden", http.StatusForbidden)
    return
}
```

> **Tip Control Auth & Actor Tracking:** Jika `--control-token` / `GUARDIAN_CONTROL_TOKEN` diaktifkan di `:9090`, kirimkan token tersebut via `api_token="..."` (Python), `apiToken: "..."` (Node), parameter ke-3 `GuardianClient($url, 0.25, $token)` (PHP), atau `NewClient(url).WithToken(token)` (Go). Header `X-Guardian-Actor` hanya dipercaya jika berasal dari IP di `GUARDIAN_TRUSTED_PROXIES`; dari client luar, header tersebut otomatis dihapus (*stripped*) dan identitas sesi diambil dari `Authorization: Bearer` (fingerprint `SHA-256` untuk semua token, termasuk awalan `user_` dan `tok_`) atau IP peer asli.

---

### 5. Integrasi Sensor Server Runtime & Control REST API

Jika kamu memakai sensor host (mis. Falco, auditd, atau skrip monitoring proses), kirim alert ke Guardian Police Advisor agar langsung berkorelasi dengan traffic HTTP:

```bash
curl -X POST http://127.0.0.1:9090/api/v1/ingest/server \
  -H "Authorization: Bearer $GUARDIAN_CONTROL_TOKEN" \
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
- `POST /api/v1/sparring/compile` & `/api/v1/sparring/verify` — Compile hasil sparring & verifikasi replay.
- `POST /api/v1/police/actions/execute` — Eksekusi aksi containment (`freeze_actor`, `readonly_actor`, `tarpit_ip`, `block_ip`, `virtual_patch`, `circuit_breaker`).

---

### 6. Menjalankan Automated Test Suite

Jalankan dari root repository. Siapkan PHP CLI untuk integrasi PHP, Node.js 18+ dan Go untuk pengujian SDK terpisah.

```bash
python3 -m unittest discover -s tests -v
node tests/test_node_sdk.mjs
GO111MODULE=off go test ./sdks/go
```
