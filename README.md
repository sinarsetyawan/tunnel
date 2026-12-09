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

Binary helper untuk macOS (Apple Silicon & Intel) dan Linux sudah ada di folder `bin/`.

```bash
cd tunnelku
xattr -dr com.apple.quarantine .   # macOS: buang tanda "diunduh dari internet" supaya helper boleh jalan
npm install
npm start          # buka aplikasi
npm test           # uji cepat (termasuk komunikasi dengan helper)
npm run dist       # opsional: membuat TunnelKu.dmg (helper ikut dibundel)
```

Kalau ingin build ulang helper sendiri (butuh Go 1.23+):

```bash
npm run build:core     # sama dengan: cd core && ./build.sh
```

## Pemakaian pertama

1. **Pengaturan → Akses admin**: klik **Pasang (sekali saja)**. Helper disalin ke `/Library/PrivilegedHelperTools` (milik root) dan satu aturan `sudo` khusus untuk helper itu dipasang di `/etc/sudoers.d/tunnelku`. Ini satu-satunya kali TunnelKu meminta password admin; setelah itu nyala/mati berjalan diam-diam. Bisa dicopot lagi lewat tombol **Copot**.
2. **Pengaturan**: isi alamat VPS, user SSH, port SSH, dan path SSH key (key harus sudah terpasang di VPS, lihat `ssh-copy-id`). Klik **Simpan**.
3. Klik **Setup VPS otomatis**. TunnelKu akan SSH ke VPS lalu memasang **hanya** yang dipakai VPN: sslh (TCP 443 → sshd) dan microsocks (`127.0.0.1:1080`). Sisa versi lama (WireGuard `wgku`, situs Nginx `tunnelku-*`, NAT full-tunnel) ikut dibersihkan; paket Nginx/certbot/WireGuard dicopot kalau tidak dipakai hal lain. Prosesnya bisa diikuti di tab **Log**.
4. **Browsing**: isi domain yang justru TIDAK boleh lewat VPS (sistem internal kantor).
5. **Beranda**: nyalakan saklar, lalu pantau keadaan jalur di kartu **Jalur** dan **Kesehatan jalur**.

Cuma ada satu jalur: semua trafik lewat **TCP 443** (SSH → SOCKS di VPS, ditangkap interface `utun`). Mode "domain tertentu" lewat PAC dan mode WireGuard/UDP sudah dihapus.

Penerbitan layanan laptop lewat domain HTTPS (`cfg.services`, WireGuard di helper) masih ada di kode, tapi **tidak lagi dipasang oleh Setup VPS**: VPS sekarang khusus VPN.

## Struktur

```
core/            helper Go: tunnel.go (WireGuard netstack + penerusan port), main.go (protokol stdin/stdout)
  tunnel_test.go uji ujung-ke-ujung: VPS tiruan → tunnel → aplikasi lokal, tanpa root
  build.sh       build macOS arm64/amd64 + Linux ke ../bin
bin/             binary helper siap pakai
main.js          proses utama Electron: IPC, connect/disconnect, status
lib/core.js      menjalankan & mengawasi helper (restart otomatis)
lib/store.js     konfigurasi ~/.tunnelku/config.json + validasi input
lib/wg.js        pembuatan kunci X25519
lib/vps.js       skrip setup VPS (WireGuard + sslh/microsocks + Nginx + Certbot) lewat SSH
lib/socks.js     konstanta jalur SOCKS, uji kesehatan, pembersih sisa proses ssh
lib/privileged.js  akses admin sekali pasang (helper root + aturan sudo) & mode --cleanup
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
