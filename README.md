# TunnelKu

Aplikasi desktop (macOS, juga Linux) untuk menerbitkan aplikasi di laptop ke internet lewat **domain HTTPS milikmu sendiri**, melalui **VPS milikmu sendiri**. Internet laptop tetap lewat WiFi (split tunnel).

```
Internet ──https://app.domainmu.com──▶ VPS (Nginx + SSL Let's Encrypt)
                                          │ WireGuard 10.8.0.1 (UDP 51820)
                                          ▼
          Laptop: tunnelku-core 10.8.0.2 ──▶ aplikasi di 127.0.0.1:3000
                  internet biasa tetap lewat WiFi (tidak disentuh)
```

## Versi 1.1: helper Go, tanpa wireguard-tools

WireGuard sekarang berjalan di dalam helper **`tunnelku-core`** (Go, memakai library resmi `wireguard-go` dalam mode *netstack*/userspace):

- **Tidak perlu** Homebrew, `wireguard-tools`, atau password admin.
- Tidak membuat interface jaringan, tidak mengubah route atau DNS laptop.
- VPS mengakses `10.8.0.2:port` lewat tunnel, lalu helper meneruskannya ke `127.0.0.1:port` (atau `[::1]:port`) di laptop.
- Kalau helper berhenti tiba-tiba, TunnelKu menyalakannya lagi dengan jeda bertahap. Kalau alamat VPS (nama domain) berganti IP, helper mencarinya ulang.

Panduan lengkap sisi VPS ada di dokumen **"Panduan Setup VPS untuk TunnelKu"**.

## Menjalankan

Binary helper tidak disimpan di repo. Build dulu sekali (butuh Go 1.23+):

```bash
cd tunnelku
npm install
npm run build:core                                   # hasil di bin/ (macOS arm64/amd64 + Linux)
npm run admin:password -- admin@kantor.co.id         # email + password admin ke config/admins.json (tidak ikut git)
npm start          # buka aplikasi
npm test           # uji cepat (termasuk komunikasi dengan helper)
npm run dist       # opsional: membuat TunnelKu.dmg (helper & config/admins.json ikut dibundel)
```

## Akses per email

Setiap orang memakai VPN atas nama emailnya sendiri, dengan **sertifikat SSH** yang ditandatangani admin. Tidak ada backend: VPS hanya mempercayai CA admin.

| | Admin | Pengguna |
|---|---|---|
| Ditentukan oleh | Email ada di `config/admins.json` **dan** memegang kunci CA + akses root VPS | Email yang didaftarkan admin |
| Halaman | Akun, **Pengguna**, Pengaturan (VPS) | Akun |
| Login ke VPS sebagai | `tunnelku` (sertifikat); cadangan: root | `tunnelku` (sertifikat) |

**Password:** admin masuk dengan password yang hash-nya ada di `config/admins.json` (dibuat dengan `npm run admin:password`; password aslinya tidak pernah disimpan). Fitur admin terkunci lagi setiap kali aplikasi dibuka ulang. Pengguna biasa menetapkan password sendiri saat pertama kali masuk di laptopnya; hash-nya disimpan di `~/.tunnelku/access/<email>/`. Lupa password pengguna: hapus folder itu, lalu minta persetujuan ulang ke admin.

**Admin, sekali saja:**
1. **Pengaturan → Izin sistem macOS**: klik **Pasang (sekali saja)**.
2. **Akun**: masuk dengan email admin.
3. **Pengaturan**: isi alamat VPS, user SSH (root), port, dan SSH key, lalu klik **Setup VPS otomatis**. Kunci CA dibuat di `~/.tunnelku/ca/` (**cadangkan berkas ini**), dan VPS disiapkan: sslh + microsocks, user `tunnelku`, dan blok `Match User tunnelku` di akhir `sshd_config` (dicek `sshd -t`, dikembalikan otomatis kalau gagal).
4. **Akun → Setujui laptop ini**, lalu nyalakan dari **Beranda**.

**Menambah pengguna:**
1. Admin: **Pengguna → Daftarkan email**.
2. Pengguna: pasang TunnelKu, **Akun → Masuk** dengan email itu, lalu kirim **kode permintaan** (`TKMINTA1:…`) ke admin.
3. Admin: tempel di **Pengguna → Setujui permintaan**, pilih masa berlaku, lalu kirim balik **kode akses** (`TKAKSES1:…`).
4. Pengguna: tempel kode akses di **Akun**, lalu nyalakan dari **Beranda**.

**Mengelola:** **Perpanjang** membuat kode akses baru tanpa minta kode permintaan lagi. **Cabut** memasukkan sertifikatnya ke daftar cabut (KRL) dan langsung memutus sesi VPN yang berjalan; pengguna lain tersambung ulang otomatis. Kolom **Terakhir tersambung** diambil dari log sshd (`ID <email>`).

Yang tersimpan di VPS: `/etc/tunnelku/ca.pub`, `users.json` (daftar pengguna), dan `revoked.krl`. User `tunnelku` hanya bisa login dengan sertifikat, tanpa shell, dan hanya boleh membuka jalur ke `127.0.0.1:1080`.

Cuma ada satu jalur: semua trafik lewat **TCP 443** (SSH → SOCKS di VPS, ditangkap interface `utun`). Penerbitan layanan laptop lewat domain HTTPS (`cfg.services`, WireGuard di helper) masih ada di kode, tapi tidak lagi dipasang oleh Setup VPS.

## Struktur

```
core/            helper Go: tunnel.go (WireGuard netstack + penerusan port), main.go (protokol stdin/stdout)
  tunnel_test.go uji ujung-ke-ujung: VPS tiruan → tunnel → aplikasi lokal, tanpa root
  build.sh       build macOS arm64/amd64 + Linux ke ../bin
bin/             hasil build helper (tidak ikut git)
config/          admins.json: email admin (tidak ikut git), admins.example.json: contohnya
main.js          proses utama Electron: IPC, connect/disconnect, status
lib/core.js      menjalankan & mengawasi helper (restart otomatis)
lib/store.js     konfigurasi ~/.tunnelku/config.json + validasi input
lib/wg.js        pembuatan kunci X25519
lib/vps.js       skrip setup VPS (sslh + microsocks + user tunnelku) & perintah admin lewat SSH
lib/access.js    akses per email: kunci laptop, CA admin, kode permintaan/akses, daftar pengguna
lib/users.js     baca/tulis daftar pengguna & daftar cabut (KRL) di VPS
lib/socks.js     konstanta jalur SOCKS, uji kesehatan, pembersih sisa proses ssh
lib/privileged.js  izin sistem macOS sekali pasang (helper root + aturan sudo) & mode --cleanup
lib/tunSocksVpn.js  browsing lewat VPS: ssh -L ke :443 + helper mode tunsocks
lib/system.js    cek port lokal, IP WiFi
renderer/        tampilan (HTML/CSS/JS)
test/selftest.js uji konfigurasi, skrip VPS, dan protokol helper
```

Protokol helper: baris pertama stdin = konfigurasi JSON (termasuk kunci privat, supaya tidak terlihat di `ps`); stdout = event JSON per baris (`log`, `ready`, `status`, `fatal`, `stopped`); stdin ditutup = tunnel berhenti.

## Catatan

- Kunci privat laptop disimpan di `~/.tunnelku/config.json` (izin 600) dan tidak pernah dikirim ke tampilan.
- Semua input divalidasi sebelum masuk ke skrip VPS, untuk mencegah injeksi perintah.
- Tunnel hidup selama TunnelKu berjalan. Menutup jendela (macOS) tidak memutus tunnel. **Quit** akan memutusnya.
- Rencana berikutnya: tahap 2 = proxy dengan daftar domain (misalnya YouTube lewat VPS); tahap 3 = mode cadangan TCP 443 untuk WiFi yang memblokir UDP.
