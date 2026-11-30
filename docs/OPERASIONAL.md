# Panduan operasional

## Cara kerja

Browser meminta status node melalui HTTP loopback. Server Python membaca inventaris `nodes.json` saat mulai dan memeriksa node secara paralel saat dashboard meminta penyegaran. Jika ping gagal, respons TCP, nama NetBIOS, atau cache ARP dapat dipakai sebagai indikasi bahwa node masih dapat dijangkau. Status ini bukan bukti bahwa node sehat atau benar-benar mati; cache ARP, filter jaringan, dan timeout bisa memengaruhi hasil.

Tampilan latensi dapat berasal dari ping, koneksi TCP, atau nilai estimasi ketika respons lain terdeteksi. Pemeriksaan Firebird mencoba port 3051 lalu 3050; badge antarmuka tetap bertuliskan `FB 3051` untuk hasil pemeriksaan Firebird tersebut. Analisis Windows Event Log memerlukan adaptor WinRM. Saran diagnosis adalah petunjuk pemeriksaan, bukan tindakan otomatis atau pengganti validasi administrator.

## Telegram (opsional)

Dashboard membaca `TELEGRAM_BOT_TOKEN` dan `TELEGRAM_HOME_CHANNEL` dari environment proses. `TELEGRAM_HOME_CHANNEL` adalah ID obrolan/tujuan yang dapat menerima pesan dari bot. Setel kedua variabel di luar repo, lalu jalankan ulang aplikasi dari lingkungan yang sama. Paket ini tidak otomatis membaca `.env`.

- Gunakan tombol **Kirim Telegram** untuk laporan manual. Tombol kirim pada dialog **Analysis** mengirim laporan node terkait.
- Jadwal dan notifikasi offline/pulih nonaktif pada instalasi baru. Aktifkan secara terpisah dari dashboard jika diperlukan.
- Jadwal mengikuti jam lokal Windows (`HH:MM`), bukan zona waktu browser lain. Dashboard harus tetap berjalan saat waktu pengiriman. Jadwal tidak mengejar waktu yang terlewat saat aplikasi mati.
- Saat notifikasi offline aktif, interval default 60 detik (rentang 15–600) dan ambang default dua kegagalan berturut-turut (rentang 1–10). Status pemulihan dilaporkan setelah status offline berhasil dikirim.
- Laporan dapat berisi nama node, IP, serta status layanan. Gunakan tujuan Telegram yang diizinkan organisasi.

Pengaturan dan status runtime disimpan di `dashboard_config.json`. Anda bisa memulai dengan menyalin `dashboard_config.example.json` ke nama tersebut, atau membiarkan UI membuatnya ketika setelan disimpan. Jangan unggah berkas aktif itu.

## Adaptor WinRM (opsional)

Gunakan adaptor `.py` yang telah ditinjau dan hanya membaca data. Tempatkan di sebelah `server_dashboard.py`, dengan nama seperti `diag_example.py`, lalu isi `winrm_script` pada node berperan `winrm_server`. Python memuat dan menjalankan kode adaptor, jadi perlakukan adaptor seperti kode aplikasi dan jangan gunakan file dari sumber yang tidak tepercaya.

Kontrak fungsi adaptor:

| Fungsi | Dipakai untuk |
| --- | --- |
| `load_password()` | Mengambil kredensial lokal dari penyimpanan yang sesuai |
| `collect_identity(password)` | Membaca identitas host dan waktu boot (`LastBoot`) |
| `collect_accurate(password, start, end)` | Membaca status layanan, termasuk entri `Current` dengan `Name` dan `Status` |
| `collect_restart_events(password, start, end)` | Membaca event restart/shutdown (`Id`, `Time`, `Message`) |
| `parse_json(raw, default=...)` dan `as_list(value)` | Normalisasi respons adaptor |

Adaptor yang tidak tersedia atau gagal akan dilaporkan sebagai masalah WinRM; tidak perlu menambah hak administrator untuk mencoba dashboard dasar. Jika organisasi menggunakan WinRM, ikuti kebijakan konektivitas dan prinsip hak minimum yang berlaku.

## Pemecahan masalah

| Gejala | Periksa |
| --- | --- |
| Halaman tidak terbuka | Jalankan aplikasi dari terminal, lihat pesan startup, lalu akses `http://127.0.0.1:8765` pada PC yang sama. Jika port bentrok, identifikasi proses yang memakai port sebelum menghentikan apa pun. |
| Katalog gagal dimuat | Periksa sintaks `nodes.json`, nama kolom, peran, dan IPv4 duplikat. Mulai ulang setelah memperbarui inventaris. |
| Node terlihat offline | Konfirmasi IP, jalur jaringan, dan ketersediaan layanan dari host dashboard. Jangan simpulkan PC mati hanya dari status ini. |
| AnyDesk atau RDP tidak terbuka | Pastikan klien terkait terpasang di host dashboard dan sesi Windows interaktif tersedia. Koneksi dan autentikasi tetap ditangani aplikasi klien. |
| Laporan Telegram gagal | Periksa kedua environment variable pada proses dashboard, izin bot di tujuan, serta konektivitas keluar. Jangan sertakan nilai token saat membagikan log. |
| Rincian WinRM tidak muncul | Periksa `role`, nama adaptor, konektivitas WinRM, dan izin akun adaptor. |

Paket ini bukan salinan konfigurasi mesin asal: inventaris internal, adaptor internal, konfigurasi aktif, dan launcher yang mengubah firewall tidak dibawa ke paket GitHub.
