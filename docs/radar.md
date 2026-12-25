# Radar aktivitas dan Autobot

Radar menggabungkan request HTTP yang selesai diproses Shield, sinyal keamanan, temuan Autobot, serta laporan sensor. Satu request bisa menghasilkan beberapa catatan. Gunakan penghitung HTTP untuk volume request. Data jaringan hanya mencakup laporan yang diterima. Guardian tidak menyadap jaringan atau menemukan host secara otomatis.

![Radar dan linimasa di Chrome dengan data pengujian lokal](screenshots/03-radar.png)

## Menjalankan radar

Dari direktori proyek, gunakan Python 3.10+ dan sesuaikan URL dengan aplikasi staging. Siapkan token Control yang sama di server dan CLI. Bila memakai sensor, siapkan token kedua yang berbeda. Contoh ini membuat token sementara di shell saat ini.

```bash
export GUARDIAN_CONTROL_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export GUARDIAN_SENSOR_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"

python3 -m guardian_core serve --upstream http://127.0.0.1:3000 \
  --mode guard --autonomy guarded --autobot-shadow --policy ./radar-policy.json
```

Buka [dashboard lokal](http://127.0.0.1:9090) dengan Basic Auth. Gunakan nama pengguna bebas dan nilai token Control sebagai kata sandi. Kirim request aplikasi melalui Shield di port 8080. Saat dashboard dibuka tanpa traffic, radar akan kosong.

- **Radar** mengelompokkan arah berdasarkan IP. Titik di tepi lebih baru. Jarak tidak menunjukkan tingkat ancaman atau letak fisik.
- **Linimasa** menampilkan sampai 300 catatan. Pilih titik atau baris untuk melihat detail, telusuri IP atau buka laporan. Jeda hanya menghentikan pembaruan tampilan.
- **Kategori** membedakan respons HTTP, indikasi, penolakan oleh Shield dan aktivitas umpan. HTTP 403 dari backend masuk kategori perhatian. Warna hijau hanya berarti tidak ada tanda khusus di catatan tersebut.
- **Analisis Autobot** memeriksa catatan dari IP sumber yang sama hingga lima menit sebelum catatan terpilih. IP bersama dapat mewakili beberapa pengguna. Jika LLM terhubung, tombol ini mengirim jumlah dan indikator agregat tanpa alamat IP, URL atau isi request. Hasilnya hanya saran. Jalur analisis anomali otomatis memiliki [cakupan telemetri berbeda](../README.md#3-implementasi-autobot-ai-brain-offline-default-vs-llm-lokalcloud).
- **Uji Autobot** menguji deteksi dan validasi rule lokal dengan data sintetis, atau mengirim uji format respons ke model yang dipilih. Uji tidak memasang rule dan tidak menyimpulkan akurasi model.

Di terminal yang memiliki token Control yang sama, jalankan perintah berikut.

```bash
python3 -m guardian_core autobot --test
python3 -m guardian_core autobot
```

Tanpa LLM, mesin statistik tetap menangani anomali dan radar memakai panduan lokal berbasis aturan. Untuk menjalankan LLM, ikuti [pengaturan model](../README.md#memilih-model-tanpa-restart). Status uji gagal berarti periksa URL, nama model, token, timeout, dan format respons. Jika model utama gagal saat menganalisis radar, Guardian mencoba model cadangan yang dikonfigurasi lalu kembali ke panduan lokal.

## Sensor jaringan

Kirim metadata dari log autentikasi atau flow log yang diizinkan. Jalankan perintah berikut di sisi sensor dengan hanya `GUARDIAN_SENSOR_TOKEN` yang sama seperti di sisi server. Gunakan HTTPS untuk Control jarak jauh. Token sensor hanya diterima pada `POST /api/v1/ingest/network`. Token Control juga dapat mengirim event ini. Tanpa token Control, dashboard menerima koneksi dari loopback saja. Jika memakai reverse proxy lokal, selalu set token Control.

```bash
python3 -m guardian_core sensor --control http://127.0.0.1:9090 < network.jsonl
```

Contoh isi `network.jsonl` berikut memakai data simulasi. Jalankan di staging karena dua baris ini memicu laporan.

```jsonl
{"sensor":"auth-log","src":"10.0.0.2","dst":"10.0.0.3","kind":"login_success","account":"staff-demo","port":22}
{"sensor":"auth-log","src":"10.0.0.3","dst":"10.0.0.4","kind":"login_success","account":"staff-demo","port":22}
```

- `sensor` adalah nama sumber hingga 64 karakter berupa huruf ASCII, angka, titik, garis bawah atau tanda hubung. `src` dan `dst` adalah IP berbeda. `port` opsional.
- `kind` menerima `connection`, `denied`, `login_failed`, atau `login_success`. Sertakan referensi akun konsisten untuk login berhasil. Gunakan ID samaran dan hindari isi log mentah. Guardian membuat alias akun yang berubah setelah restart.
- Jika satu akun berhasil login dari A ke B lalu B ke C dalam lima menit penerimaan, Guardian membuat laporan `REVIEW_REQUIRED`. Ketiga host harus berbeda dan berada di rentang privat IPv4 atau IPv6 ULA. Rangkaian identik untuk akun yang sama diredam selama lima menit. Aktivitas admin sah juga dapat memicu laporan. Tidak ada blokir otomatis berdasarkan korelasi ini.
- Kirim log berurutan saat terjadi. Mengimpor log historis sekaligus dapat menghasilkan korelasi waktu keliru. Riwayat login dibatasi 2.000 catatan. CLI membaca satu objek JSON per baris hingga 4.096 karakter dan memberi kode keluar 1 jika ada baris gagal.

## Lokasi opsional

![Peta dengan koordinat simulasi dari CSV lokal](screenshots/04-radar-map.png)

Set `GUARDIAN_GEO_CSV` sebelum startup untuk menunjuk file CSV lokal. Contoh berikut memetakan jaringan dokumentasi ke koordinat simulasi.

```csv
cidr,lat,lon,label
192.0.2.0/24,-6.2,106.8,Contoh Jakarta
```

Prefix paling spesifik menang. IP tanpa kecocokan tetap muncul di linimasa. Lokasi mengikuti pemetaan operator dan tidak mengidentifikasi posisi orang. Peta dasar memakai [Natural Earth 1:110m Land](https://www.naturalearthdata.com/downloads/110m-physical-vectors/110m-land/), dengan koordinat dibulatkan dari [GeoJSON sumber](https://github.com/nvkelso/natural-earth-vector/blob/master/geojson/ne_110m_land.geojson). Dashboard tidak mengirim IP ke layanan geolokasi. Untuk Compose, simpan file di `deploy/data` dan set `GUARDIAN_GEO_CSV=/data/geo.csv` bila nama file adalah `geo.csv`.

## API dan retensi

| Endpoint | Data |
| --- | --- |
| `GET /api/v1/radar` | Snapshot terakhir dengan `session`, `cursor`, `totals` dan `events` |
| `GET /api/v1/radar/stream` | Server-Sent Events dengan ID `session:cursor` dan heartbeat sekitar 10 detik |
| `GET /api/v1/radar/land` | Poligon peta lokal |
| `POST /api/v1/radar/analyze` | JSON berisi `session` serta `seq` dari event yang masih tersimpan |
| `POST /api/v1/autobot/test` | JSON kosong atau objek dengan field `model` yang terdaftar |

Server menyimpan 1.000 catatan radar terakhir dalam memori per proses. Snapshot awal memuat maksimal 300. Saat sambungan terputus, browser mencoba melanjutkan menggunakan `Last-Event-ID`. Jika cursor sudah kedaluwarsa, dashboard mengambil snapshot baru. Maksimal delapan koneksi stream dan dua analisis manual bersamaan. Matikan buffering untuk endpoint stream pada reverse proxy. Data radar memuat IP dan path hingga 180 karakter. Query, body, header, dan isi pesan tidak ikut dalam baris radar. Batasi akses ke dashboard karena path sendiri bisa memuat data sensitif.
