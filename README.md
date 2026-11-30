# Server Monitoring Dashboard

Dashboard web lokal untuk memantau gateway, server, dan workstation yang Anda kelola. Aplikasi berjalan di Windows dengan pustaka standar Python; tidak perlu `pip install`, Node.js, atau database terpisah.

## Tampilan aplikasi

![Tampilan Server Monitoring Dashboard dengan satu node Localhost](docs/images/dashboard-localhost.png)

Tangkapan layar dari dashboard yang memantau satu node lokal (`127.0.0.1`). Inventaris jaringan internal tidak ditampilkan.

## Fitur

- Status online/offline, estimasi latensi, pencarian/filter node, dan penyegaran otomatis di browser.
- Pemeriksaan ping, NetBIOS, ARP, dan konektivitas TCP untuk SMB, Firebird, AnyDesk, HTTP, dan WinRM. Port terbuka menunjukkan konektivitas TCP, bukan jaminan layanan sehat.
- Analisis per node, dengan ringkasan layanan dan riwayat restart Windows jika adaptor WinRM tersedia.
- Pintasan File Explorer (SMB), Remote Desktop (RDP), dan AnyDesk. Klien dibuka di PC Windows yang menjalankan dashboard.
- Telegram opsional: laporan manual, laporan terjadwal, serta notifikasi offline/pulih.

## Mulai cepat

1. Buka terminal Windows pada direktori repo dan pastikan `python --version` berfungsi. Paket ini diuji di Windows dengan Python 3.14.
2. Jalankan `python server_dashboard.py` atau klik dua kali `start-dashboard.bat`.
3. Buka http://127.0.0.1:8765 di browser pada PC yang sama. Tanpa `nodes.json`, dashboard hanya memantau `127.0.0.1` (Localhost).
4. Tekan `Ctrl+C` di terminal untuk menghentikan aplikasi.

## Tambah node

Salin `nodes.example.json` menjadi `nodes.json`, lalu ganti alamat dan nama contoh sesuai inventaris yang Anda berwenang pantau. `192.0.2.10` dalam contoh adalah alamat dokumentasi, bukan perangkat yang bisa dihubungi. Simpan lalu mulai ulang dashboard.

```json
[
  {"ip": "127.0.0.1", "default_name": "Localhost", "role": "workstation"},
  {"ip": "192.0.2.10", "default_name": "Server Contoh", "role": "server"}
]
```

`ip` harus IPv4 dan unik. `default_name` adalah label tampilan. `role` menerima `gateway`, `server`, `workstation`, atau `winrm_server`. Node `winrm_server` dapat menambahkan `winrm_script` untuk menunjuk adaptor lokal. Adaptor internal tidak disertakan; monitoring dasar tetap bisa dipakai tanpa adaptor.

## Pengujian

```text
python server_dashboard.py --test
```

Hasil yang diharapkan: `[OK] Self-test passed`. Self-test memakai localhost, data uji, HTTP loopback, dan konfigurasi sementara. Pengujian ini tidak membuka sesi remote maupun mengirim laporan Telegram sungguhan.

## Struktur repo

| File | Fungsi |
| --- | --- |
| `server_dashboard.py` | HTTP server, antarmuka HTML/CSS/JS, pemeriksaan node, dan notifikasi |
| `start-dashboard.bat` | Launcher Windows, memakai lokasi relatif dari repo |
| `nodes.example.json` | Format inventaris dengan alamat contoh |
| `dashboard_config.example.json` | Contoh setelan notifikasi, keduanya nonaktif |
| `docs/OPERASIONAL.md` | Konfigurasi Telegram/WinRM, batasan, dan pemecahan masalah |
| `.gitignore` | Mengecualikan inventaris, konfigurasi aktif, adaptor lokal, dan berkas rahasia |

## Batas penggunaan

Aplikasi ini untuk penggunaan lokal; tidak menyediakan login atau TLS. Jangan port-forward, membuka firewall untuk port 8765, atau mempublikasikannya melalui reverse proxy. Gunakan hanya untuk perangkat yang Anda berwenang pantau. Jangan unggah `nodes.json`, `dashboard_config.json`, adaptor internal, token, log, atau laporan yang berisi data jaringan.
