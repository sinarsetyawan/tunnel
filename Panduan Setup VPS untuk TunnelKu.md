# Panduan Setup VPS untuk TunnelKu

Dec 9, 2026 · @Sinar Setyawan

## Gambaran

TunnelKu membuat seluruh trafik laptop keluar lewat VPS milikmu sendiri, di atas **TCP 443**. Port ini hampir tidak pernah diblokir, jadi VPN tetap jalan di jaringan yang memblokir UDP atau port lain.

```
Laptop                                         VPS
semua aplikasi ──▶ utun (helper TunnelKu)
                   └─▶ SOCKS 127.0.0.1:1080
                       └─▶ SSH ── TCP 443 ──▶ sslh ──▶ sshd
                                                        └─▶ microsocks 127.0.0.1:1080 ──▶ internet
```

Di VPS hanya ada dua komponen:

| Komponen | Tugas | Terbuka ke internet? |
| --- | --- | --- |
| **sslh** | Menerima koneksi di TCP 443 dan meneruskannya ke sshd | Ya, port 443 |
| **microsocks** | Proxy SOCKS5 yang membuka koneksi ke internet atas nama laptop | Tidak, hanya `127.0.0.1` |

microsocks hanya bisa dijangkau lewat SSH, jadi hanya pemegang SSH key yang bisa memakai VPN ini.

## Persiapan

| Kebutuhan | Rekomendasi | Catatan |
| --- | --- | --- |
| VPS | 1 vCPU, 512 MB–1 GB RAM, Ubuntu 22.04/24.04 atau Debian 12 | Lokasi Jakarta atau Singapura supaya ping rendah |
| IP publik | IPv4 | Boleh diganti nama domain (lihat DNS) |
| Akses SSH | Login pakai SSH key, user `root` (atau user dengan sudo tanpa password) | Wajib sebelum Setup VPS |

### SSH key dari laptop

TunnelKu menjalankan SSH tanpa interaksi (`BatchMode`), jadi tidak bisa menanyakan password. SSH key harus sudah terpasang di VPS.

```bash
ssh-keygen -t ed25519 -C "laptop-tunnelku"   # tekan Enter untuk semua pertanyaan
ssh-copy-id root@IP_VPS                      # sekali ini saja diminta password VPS
ssh root@IP_VPS                              # harus bisa masuk TANPA password
```

Kalau VPS sudah pernah disetup dan port 22 diblokir jaringan, pakai port 443: `ssh-copy-id -p 443 …` dan `ssh -p 443 …`.

Kalau saat `ssh-keygen` kamu mengisi passphrase, simpan sekali ke Keychain supaya TunnelKu bisa memakainya: `ssh-add --apple-use-keychain ~/.ssh/id_ed25519`.

### DNS (opsional)

Alamat VPS boleh berupa IP atau nama domain. Kalau pakai domain, buat A record ke IP VPS dengan Proxy status **DNS only (awan abu-abu)**.

Proxy Cloudflare (awan oranye) **tidak bisa** dipakai. Cloudflare hanya meneruskan HTTP/HTTPS, sedangkan TunnelKu mengirim SSH mentah di port 443.

## Cara cepat: Setup VPS otomatis dari TunnelKu

1. **Pengaturan**: isi alamat VPS, user SSH, port SSH, dan path SSH key. Klik **Simpan**.
2. **Pengaturan → Akses admin**: klik **Pasang (sekali saja)** kalau belum.
3. Klik **Setup VPS otomatis**, lalu ikuti prosesnya di tab **Log**.
4. Setelah muncul `Selesai. VPS hanya menjalankan sslh (443) dan microsocks (127.0.0.1:1080).`, kembali ke **Beranda** dan nyalakan saklar.

Setup otomatis aman dijalankan berulang kali. Yang diubah di VPS:

- `/etc/systemd/system/microsocks.service`
- `/etc/default/sslh`
- aturan ufw `443/tcp` (kalau ufw aktif)

### Akses per pengguna (sertifikat SSH)

Kalau Setup VPS dijalankan dari laptop admin, VPS juga disiapkan untuk akses per email:

- User Linux `tunnelku`: tanpa password dan tanpa shell. Semua pengguna VPN login sebagai user ini.
- `/etc/tunnelku/ca.pub`: public key CA admin. Kunci privatnya hanya ada di laptop admin (`~/.tunnelku/ca/`).
- `/etc/tunnelku/users.json`: daftar email, status, dan masa berlaku. Ditulis oleh aplikasi admin lewat SSH.
- `/etc/tunnelku/revoked.krl`: daftar sertifikat yang dicabut.
- Blok `Match User tunnelku` di **akhir** `/etc/ssh/sshd_config`, diapit `# BEGIN tunnelku` dan `# END tunnelku`. Blok ini membuat user `tunnelku` hanya bisa login dengan sertifikat dari CA admin dan hanya boleh membuka jalur ke `127.0.0.1:1080`. Login root dan user lain tidak berubah.

Sebelum diubah, `sshd_config` disalin ke `sshd_config.tunnelku-backup`. Kalau `sshd -t` menolak konfigurasi baru, berkas lama dikembalikan dan setup berhenti. sshd di-*reload* (bukan restart), jadi sesi SSH yang sedang berjalan tidak terputus.

Cek dari VPS:

```bash
sshd -T -C user=tunnelku,host=x,addr=127.0.0.1 | grep -iE "trustedusercakeys|permitopen|authorizedkeysfile"
journalctl -t sshd -t sshd-session --since today | grep "for tunnelku"   # login per email: "ID <email> (serial N)"
```

**Cadangkan `~/.tunnelku/ca/` di laptop admin.** Kalau kunci CA hilang, admin bisa membuat CA baru dengan menjalankan Setup VPS lagi, tapi semua pengguna perlu kode akses baru.

### Membersihkan sisa versi lama

TunnelKu versi lama juga memasang WireGuard, Nginx, certbot, dan NAT. Setup VPS otomatis membersihkan semuanya:

- WireGuard `wgku` dimatikan dan berkasnya dihapus. Paket WireGuard dicopot kalau tidak ada konfigurasi WireGuard lain.
- Situs Nginx `tunnelku-*` dihapus. Nginx dan certbot dicopot kalau tidak ada situs lain. Kalau masih ada situs lain, Nginx dibiarkan dan HTTPS-nya tetap dilayani lewat sslh.
- NAT full-tunnel lama (layanan systemd, sysctl, blok di `/etc/ufw/before.rules`, aturan iptables) dihapus.
- Aturan ufw `51820/udp` dan `80/tcp` yang dulu dibuka TunnelKu dihapus.

## Setup manual langkah demi langkah

Langkah ini sama dengan yang dikerjakan setup otomatis. Jalankan di VPS sebagai `root`.

### 1. Pasang paket

```bash
echo "sslh sslh/inetd_or_standalone select standalone" | debconf-set-selections
apt update
apt install -y sslh microsocks
```

### 2. microsocks (hanya localhost)

```bash
cat > /etc/systemd/system/microsocks.service <<'UNIT'
[Unit]
Description=microsocks SOCKS5 proxy (localhost only, dipakai TunnelKu VPN)
After=network.target

[Service]
ExecStart=/usr/bin/microsocks -i 127.0.0.1 -p 1080
Restart=always
RestartSec=2
DynamicUser=true

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now microsocks
```

### 3. sslh di port 443

Ganti `22` kalau sshd memakai port lain (cek dengan `sshd -T | grep ^port`).

```bash
cat > /etc/default/sslh <<'SSLH'
RUN=yes
DAEMON=/usr/sbin/sslh
DAEMON_OPTS="--listen 0.0.0.0:443 --listen [::]:443 --ssh 127.0.0.1:22"
SSLH
systemctl enable sslh
systemctl restart sslh
```

### 4. Firewall

```bash
ufw allow 443/tcp
ufw status        # pastikan port SSH (22) juga masih diizinkan
```

Buka juga TCP 443 di firewall panel penyedia VPS kalau ada.

## Verifikasi

Di VPS:

```bash
systemctl is-active sslh microsocks     # dua-duanya "active"
ss -ltnp | grep -E ':443|:1080'         # sslh di *:443, microsocks di 127.0.0.1:1080
```

Di laptop:

```bash
ssh -p 443 root@IP_VPS                  # masuk tanpa password, lewat sslh
```

Setelah saklar di TunnelKu menyala, log menampilkan `Full-tunnel aktif di utunX…`. Buka `https://ifconfig.me` di browser: yang tampil harus IP VPS.

## Performa

Jalur ini memakai SSH di atas TCP. Dibanding WireGuard (UDP), jalur TCP sedikit lebih lambat dan lebih sensitif terhadap packet loss, karena ada TCP di dalam TCP. Keunggulannya: tetap tembus di jaringan yang memblokir UDP.

Yang paling berpengaruh ke kecepatan:

- **Lokasi VPS.** Pilih yang ping-nya paling rendah dari lokasimu (Jakarta atau Singapura).
- **Kualitas jaringan laptop.** Packet loss di WiFi atau hotspot langsung terasa sebagai lambat.
- **Bandwidth VPS.** Paket VPS murah sering dibatasi 100 Mbps atau kurang.

Komponen yang terpasang di VPS hampir tidak memakai CPU atau RAM, jadi bukan penentu kecepatan.

## Pengamanan VPS

- [ ] **SSH hanya pakai key.** Di `/etc/ssh/sshd_config` set `PasswordAuthentication no` dan `PermitRootLogin prohibit-password`, lalu `systemctl restart ssh`. Tes login di jendela Terminal baru sebelum menutup sesi lama.
- [ ] **Firewall hanya 2 port**: SSH (22) dan TCP 443. Cek dengan `ufw status`.
- [ ] **Blokir tebakan password SSH**: `apt install -y fail2ban`.
- [ ] **Update keamanan otomatis**: `apt install -y unattended-upgrades && dpkg-reconfigure -f noninteractive unattended-upgrades`.
- [ ] **microsocks jangan dibuka ke publik.** `ss -ltnp | grep 1080` harus menunjukkan `127.0.0.1`, bukan `0.0.0.0`. Tanpa ini, siapa pun bisa memakai VPS-mu sebagai proxy.
- [ ] **Satu SSH key per perangkat**, supaya satu perangkat bisa dicabut dari `/root/.ssh/authorized_keys` tanpa mengganggu yang lain.

## Pemeliharaan

```bash
apt update && apt upgrade -y
systemctl restart sslh microsocks   # hanya jika paketnya ikut ter-update
```

## Troubleshooting

| Gejala (di tab Log) | Penyebab paling umum | Cara cek dan perbaiki |
| --- | --- | --- |
| `Identity file ~/.ssh/id_ed25519 not accessible` | SSH key belum dibuat di laptop | Jalankan `ssh-keygen -t ed25519` (lihat Persiapan) |
| `Permission denied (publickey,password)` | Key belum terpasang di VPS | `ssh-copy-id root@IP_VPS` (atau `-p 443`), lalu tes `ssh` tanpa password |
| `Koneksi SSH ke port … gagal` | Host, port, atau firewall salah | `ssh -p 443 root@IP_VPS` dari Terminal. Cek TCP 443 di ufw dan di panel penyedia VPS |
| `SOCKS lewat SSH tidak siap dalam 15 detik` | microsocks mati di VPS | `systemctl status microsocks`, lalu `journalctl -u microsocks -n 50` |
| `Tidak bisa menemukan alamat IP dari <domain>` | DNS laptop gagal menjawab | Cek `dig +short <domain>`. Sementara itu isi alamat VPS dengan IP-nya langsung |
| `Akses admin belum dipasang` | Helper belum dipasang | **Pengaturan → Akses admin → Pasang (sekali saja)** |
| SSH tersambung tapi langsung putus di jaringan tertentu | Domain di-proxy Cloudflare (awan oranye) | Ubah ke **DNS only** |
| Setup VPS: `sudo: a password is required` | User SSH bukan root dan sudo butuh password | Pakai user `root`, atau tambahkan `NOPASSWD` untuk user itu di `/etc/sudoers.d/` |

Log yang berguna di VPS: `journalctl -u sslh -n 50` dan `journalctl -u microsocks -n 50`. Di laptop, semua kejadian tercatat di tab **Log** TunnelKu.
