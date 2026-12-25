# Update Guardian Suite — Dari pertahanan adaptif ke Live Threat Radar

*Bagaimana saya membuat aktivitas aplikasi lebih mudah ditelusuri, memberi Autobot pemeriksa kedua, dan memperbaiki laporan keamanan yang terlalu cepat menyimpulkan keberhasilan.*

Ada satu angka yang membuat saya memeriksa ulang cara Guardian mengukur keberhasilan. Dashboard melaporkan **4 dari 4 temuan berhasil diblokir**. Begitu saya meminta bukti aturan mana yang memblokir setiap permintaan, hasilnya turun menjadi **2 dari 4**.

Saya menemukan dua masalah. Satu rekaman terhitung dua kali. Pada kasus lain, pengujian ulang membuat ID objek baru yang tidak ada di data uji. Setelah saya menyaring duplikasi dan memakai ID yang benar-benar terekam, tiga temuan tersisa. Ketiga pengujian ulang bisa dikaitkan dengan aturan yang sesuai.

Pengalaman itu mengubah pertanyaan yang ingin saya jawab lewat dashboard. Ketika Guardian menampilkan peringatan, **apa yang sebenarnya terjadi, apa buktinya, dan bagian mana yang masih perlu saya periksa?**

## Melihat aktivitas lewat radar

![Radar Guardian dengan linimasa dan detail rangkaian login antarhost](../screenshots/03-radar.png)

*Dashboard di Chrome dengan data simulasi lokal. Panel kanan menunjukkan alasan sebuah rangkaian login perlu ditinjau.*

Guardian Shield memproses permintaan HTTP sebelum meneruskannya ke aplikasi. Sekarang saya bisa mengikuti aktivitas tersebut lewat **Live Threat Radar**. Dashboard menerima pembaruan melalui *Server-Sent Events* (SSE), sehingga saya bisa melihat catatan baru tanpa memuat ulang halaman.

Pada radar, arah titik ditentukan oleh IP sumber. Titik terbaru muncul di dekat tepi. Untuk menelusuri suatu kejadian, saya bisa memilih titik atau baris linimasa, menekan **Telusuri IP**, lalu membuka laporan terkait.

| Warna | Arti di radar |
| --- | --- |
| Hijau | Tidak ada tanda khusus pada catatan ini |
| Kuning | Respons atau aktivitas yang perlu diperhatikan |
| Oranye | Indikasi yang perlu ditinjau |
| Merah | Sinyal dengan tingkat risiko tinggi |
| Ungu | Aktivitas pada rute umpan atau indikasi otomasi |
| Biru | Permintaan yang ditolak Shield |

Satu permintaan bisa menghasilkan satu catatan HTTP, satu peringatan, dan satu hasil analisis Autobot. Saya memisahkan penghitungnya supaya ketiga catatan itu tidak terbaca sebagai tiga serangan.

## Menempatkan aktivitas di peta

![Peta Guardian dengan tiga lokasi yang dipetakan menggunakan CSV lokal](../screenshots/04-radar-map.png)

*Koordinat pada gambar berasal dari data simulasi. Peta dasar menggunakan [Natural Earth](https://www.naturalearthdata.com/downloads/110m-physical-vectors/110m-land/).*

Tampilan **Peta** menggunakan file CSV lokal yang menghubungkan rentang IP dengan koordinat dan label lokasi. Misalnya, tim infrastruktur bisa memberi label jaringan kantor Jakarta dan pusat data Singapura.

Guardian tidak perlu mengirim alamat IP ke layanan geolokasi untuk menggambar peta. Jika suatu IP belum punya koordinat, aktivitasnya tetap muncul di linimasa. Lokasi titik mengikuti pemetaan jaringan yang diberikan operator. Lokasi fisik pengguna bisa berbeda.

## Menelusuri kemungkinan pergerakan lateral

Bayangkan sensor autentikasi mengirim dua laporan berikut dalam waktu lima menit.

```text
10.0.0.2  ── login berhasil ──►  10.0.0.3
10.0.0.3  ── login berhasil ──►  10.0.0.4
```

Jika kedua login memakai referensi akun yang sama dan melibatkan tiga host internal berbeda, Guardian membuat laporan `REVIEW_REQUIRED`.

Pola ini bisa muncul ketika administrator menggunakan satu server sebagai perantara untuk mengelola server lain. Pola serupa juga bisa muncul saat akun disalahgunakan. Karena itu, Guardian meminta operator mencocokkan log sesi, izin akun, dan jadwal pekerjaan admin. Korelasi ini tidak memicu pemblokiran otomatis.

Ada batas penting di sini. Jendela lima menit dihitung dari waktu laporan diterima Guardian. Mengimpor log lama sekaligus bisa membuat dua kejadian yang sebenarnya berjauhan terlihat berdekatan. Sensor perlu mengirim laporan secara berurutan saat aktivitas terjadi.

## Apa yang bisa dilakukan Autobot dari radar?

Setelah memilih satu kejadian, saya bisa menekan **Analisis Autobot**. Guardian memeriksa catatan yang masih tersedia dari IP sumber yang sama hingga lima menit sebelum kejadian tersebut. Ringkasannya mencakup jumlah permintaan HTTP, rute berbeda, penolakan Shield, login gagal, dan sinyal terkait.

Tanpa LLM, radar memberi panduan berdasarkan aturan lokal. Jika LLM terhubung, tombol analisis mengirim hitungan dan indikator agregat untuk meminta saran tambahan. Hasil analisis ini tidak memasang aturan atau memblokir pengguna.

**Ada perbedaan penting soal privasi.** Tombol analisis radar tidak mengirim IP, URL, atau isi permintaan ke model. Jalur analisis anomali otomatis dapat menyertakan IP, identitas aktor, parameter, dan cuplikan permintaan serta respons. Tim yang menggunakan model eksternal perlu meninjau kedua alur tersebut sebelum mengaktifkannya.

Untuk mengecek mesin yang sedang digunakan, saya juga menambahkan tombol **Uji Autobot** dan perintah berikut.

```bash
guardian autobot --test
```

Uji ini memakai data sintetis. Dalam mode lokal, Guardian memeriksa deteksi pola dan validasi aturan. Untuk LLM, Guardian memeriksa apakah model memberikan respons yang diharapkan pada contoh uji. Hasil yang lulus belum mengukur akurasi pada traffic produksi.

## Membagi pekerjaan di antara beberapa model

Autobot sekarang mendukung empat peran model pada satu provider yang dikonfigurasi saat startup.

| Peran | Kapan digunakan |
| --- | --- |
| Utama | Analisis rutin |
| Analisis lanjutan | Skor anomali mencapai ambang atau riwayat koreksi menunjukkan perlunya pemeriksaan tambahan |
| Cadangan | Model yang dipilih gagal memberikan hasil yang dapat diproses |
| Pemeriksa kedua | Menilai kandidat aturan yang sudah lolos uji lokal |

Jika model analisis dan cadangan gagal, Autobot kembali ke mesin statistik lokal. Jika pemeriksa kedua dikonfigurasi tetapi menolak kandidat atau tidak tersedia, kandidat tersebut ditahan.

Operator bisa mengganti peran model yang sudah didaftarkan lewat dashboard tanpa restart. Pilihan ini berlaku sampai server dimulai ulang. Perubahan provider dan daftar model masih memerlukan restart.

## Ketika AI salah menilai pengguna

Misalnya, aturan baru cocok dengan istilah teknis yang sering dicari pelanggan. Operator bisa memilih **Salah deteksi**. Guardian memindahkan aturan Autobot terkait ke *shadow mode* jika masih terhubung dengan hasil analisis dan menahan kandidat identik agar tidak otomatis aktif kembali.

Pilihan **Deteksi benar** memperbarui label tanpa langsung mengaktifkan aturan. Guardian menggunakan koreksi tersebut untuk menyesuaikan bobot lokal per metode dan pola endpoint. Bobot ini membantu menentukan kapan analisis lanjutan diperlukan. Bobot LLM eksternal tetap sama.

Saya juga membedakan jumlah laporan salah deteksi dari *false positive rate*. Jika operator hanya meninjau sebagian kecil kasus, proporsi laporan itu belum mewakili seluruh traffic pengguna.

## Seberapa cepat antrean analisisnya?

Autobot kini mendukung satu hingga delapan *worker*. Saya membandingkan satu dan empat worker pada 40 pekerjaan menggunakan model tiruan dengan jeda 25 milidetik per pekerjaan.

| Worker | Waktu menyelesaikan 40 pekerjaan | Pekerjaan per detik |
| --- | ---: | ---: |
| 1 | 1,123 detik | 35,6 |
| 4 | 0,291 detik | 137,5 |

Dalam simulasi ini, empat worker memproses sekitar **3,86 kali lebih banyak pekerjaan per detik**. Waktu analisis per pekerjaan pada persentil ke-95 tetap sekitar 30 milidetik. Peningkatan terjadi karena beberapa pekerjaan bisa menunggu respons model secara bersamaan.

Pengujian ini mengukur antrean lokal. Kapasitas provider, kuota, jaringan, dan perangkat keras akan memengaruhi hasil saat menggunakan LLM sungguhan.

## Bagaimana Guardian membuktikan sebuah aturan bekerja?

Kembali ke angka di awal artikel. Implementasi lama bisa menghitung HTTP 503 sebagai keberhasilan proteksi, padahal backend yang sedang bermasalah juga bisa mengembalikan status itu.

Sekarang, saat menjalankan `guardian verify`, saya meminta tiga bukti untuk setiap replay yang dinyatakan berhasil.

1. Shield mengembalikan HTTP 403.
2. Tindakan yang tercatat adalah `virtual_patch_blocked`.
3. ID aturan yang memblokir cocok dengan ID aturan yang sedang diuji.

Ketiganya membuktikan bahwa aturan yang diharapkan memblokir contoh tersebut. Saya tetap perlu menguji perbaikan kode backend secara terpisah.

## Hasil pengujian dan batas saat ini

Pada revisi lokal ini, **56 dari 56 tes lulus di Python 3.12 dan 3.15**. Pengujian juga mencakup integrasi PHP, SDK Node.js dan Go, radar di Chrome desktop dan tampilan mobile, serta instalasi paket Wheel.

Saya belum mengukur tingkat salah deteksi pada traffic produksi, menguji model LLM eksternal secara langsung, atau membandingkan Guardian dengan agen pentesting AI seperti ARTEX dan Decepticon.

Radar hanya melihat traffic yang melewati Shield dan laporan dari sensor yang terhubung. Server menyimpan 1.000 catatan radar terakhir di memori, sementara dashboard menampilkan hingga 300 catatan. Tim yang membutuhkan riwayat audit jangka panjang masih perlu menyiapkan penyimpanan terpisah.

Bagi saya, perubahan paling berguna dari pembaruan ini adalah kemampuan menelusuri satu peringatan sampai ke bukti yang mendasarinya. Kalau Guardian salah, operator sekarang punya cara untuk mengoreksinya dan melihat bagaimana koreksi itu memengaruhi keputusan berikutnya.

[Repositori Guardian Suite di GitHub](https://github.com/budisusanto911/Autobot)
