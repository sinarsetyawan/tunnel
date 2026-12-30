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
| Sistem | Memakai `apt` dan `systemd`, OpenSSH server 7.8 ke atas | Setup berhenti dengan `VPS harus Ubuntu/Debian.` kalau tidak ada `apt-get` |
| Port 443 | Belum dipakai program lain (Apache, Caddy, panel hosting) | sslh harus bisa memakai port 443. Nginx yang sudah ada dipindah otomatis ke `127.0.0.1:8443` |

Cek port 443 di VPS baru sebelum setup:

```bash
ss -ltnp | grep ':443 '     # kosong = aman. Kalau ada apache2/caddy, hentikan atau pindahkan dulu
```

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

Alamat VPS boleh berupa IP atau nama domain. Kalau pakai domain, buat A record ke IP VPS.

### Lewat Cloudflare (awan oranye, opsional)

Proxy Cloudflare hanya meneruskan HTTP/HTTPS, bukan SSH mentah. Kalau nama VPS di-proxy Cloudflare, TunnelKu otomatis membungkus SSH dalam WebSocket:

```
Laptop ── wss://NAMA_VPS/tunnelku-ws ──▶ Cloudflare ──▶ VPS:443 sslh ──▶ Nginx 127.0.0.1:8443 ──▶ websockify ──▶ sshd
```

Bagi firewall kantor, ini terlihat seperti browsing HTTPS biasa ke Cloudflare, jadi lebih jarang di-reset daripada SSH mentah. TunnelKu memilih jalurnya sendiri dari IP nama VPS: IP Cloudflare berarti WebSocket, IP lain berarti SSH langsung. Kode akses pengguna tidak perlu diganti.

Urutannya penting:

1. Selama nama VPS masih **DNS only (awan abu-abu)**, jalankan **Setup VPS otomatis**. Setup memasang websockify dan situs Nginx untuk nama VPS. Tunggu sampai log menampilkan `Jalur lewat Cloudflare siap: wss://NAMA_VPS/tunnelku-ws`.
2. Baru setelah itu nyalakan **Proxied (awan oranye)** di Cloudflare.
3. Di Cloudflare → **SSL/TLS**, pakai mode **Full (strict)** kalau VPS memegang Cloudflare Origin Certificate yang mencakup nama VPS (setup otomatis memakainya kalau ada di situs Nginx lain). Kalau log setup menulis `memakai self-signed`, pakai mode **Full**.
4. Di Cloudflare → **Network**, pastikan **WebSockets** menyala (bawaannya menyala).

Catatan:

- Setup VPS berikutnya juga lewat WebSocket. `tunnelku-ws` dan `sslh` hanya di-restart kalau konfigurasinya berubah atau layanannya mati. Kalau setup sendiri sedang lewat jalur itu, restart ditunda sampai setup selesai, lalu koneksi yang sedang berjalan terputus sebentar. Kalau jalur ini rusak, matikan dulu awan oranye, lalu jalankan Setup VPS lagi.
- Koneksi ke IP Cloudflare yang dipakai nama VPS tidak lewat tunnel (rute pengecualian), termasuk situs lain yang kebetulan memakai IP Cloudflare yang sama.
- Cek dari VPS: `systemctl is-active tunnelku-ws` dan `curl -sk -o /dev/null -w '%{http_code}\n' --resolve NAMA_VPS:8443:127.0.0.1 https://NAMA_VPS:8443/tunnelku-ws` (jawaban dari websockify, bukan `404` atau `502`. `404` berarti situs Nginx untuk nama itu belum ada, `502` berarti websockify mati).

## Cara cepat: Setup VPS otomatis dari TunnelKu

1. **Akun**: masuk dengan email admin.
2. **Pengaturan**: isi alamat VPS, user SSH, port SSH, dan path SSH key. Klik **Simpan**.
3. macOS: **Pengaturan → Izin sistem macOS**, klik **Pasang (sekali saja)** kalau belum. Windows: buka TunnelKu sebagai administrator (pilih **Yes** di dialog UAC).
4. Klik **Setup VPS otomatis**, lalu ikuti prosesnya di tab **Log**. Kalau port SSH di Pengaturan gagal, TunnelKu otomatis mencoba lewat port 443.
5. Setelah muncul `Selesai. VPS hanya menjalankan sslh (443) dan microsocks (127.0.0.1:1080).`, buka **Akun → Setujui laptop ini**, lalu kembali ke **Beranda** dan nyalakan saklar.

Setup otomatis aman dijalankan berulang kali. Yang diubah di VPS:

- `/etc/systemd/system/microsocks.service`
- `/etc/default/sslh`
- aturan ufw `443/tcp` (kalau ufw aktif)
- `/etc/sysctl.d/99-tunnelku-bbr.conf` dan `/etc/modules-load.d/tunnelku-bbr.conf` (TCP BBR, lihat Performa)

### Akses per pengguna (sertifikat SSH)

Kalau Setup VPS dijalankan dari laptop admin, VPS juga disiapkan untuk akses per email:

- User Linux `tunnelku`: tanpa password dan tanpa shell. Semua pengguna VPN login sebagai user ini.
- `/etc/tunnelku/ca.pub`: public key CA admin. Kunci privatnya hanya ada di laptop admin (`~/.tunnelku/ca/`).
- `/etc/tunnelku/users.json`: daftar email, status, dan masa berlaku. Ditulis oleh aplikasi admin lewat SSH.
- `/etc/tunnelku/revoked.krl`: daftar sertifikat yang dicabut.
- Blok `Match User tunnelku` di **akhir** `/etc/ssh/sshd_config`, diapit `# BEGIN tunnelku` dan `# END tunnelku`. Blok ini membuat user `tunnelku` hanya bisa login dengan sertifikat dari CA admin dan hanya boleh membuka jalur ke `127.0.0.1:1080`. Login root dan user lain tidak berubah.

- `/etc/tunnelku/host.banner`: domain VPS terbaru, dikirim sshd ke aplikasi pengguna (lihat Mengganti domain VPS).

Sebelum diubah, `sshd_config` disalin ke `sshd_config.tunnelku-backup`. Kalau `sshd -t` menolak konfigurasi baru, berkas lama dikembalikan dan setup berhenti. sshd di-*reload* (bukan restart), jadi sesi SSH yang sedang berjalan tidak terputus.

Cek dari VPS:

```bash
sshd -T -C user=tunnelku,host=x,addr=127.0.0.1 | grep -iE "trustedusercakeys|permitopen|authorizedkeysfile"
journalctl -t sshd -t sshd-session --since today | grep "for tunnelku"   # login per email: "ID <email> (serial N)"
```

**Cadangkan `~/.tunnelku/ca/` di laptop admin.** Kalau kunci CA hilang, admin bisa membuat CA baru dengan menjalankan Setup VPS lagi, tapi semua pengguna perlu kode akses baru.

### Mengganti domain VPS

Pengguna ikut pindah ke domain baru tanpa kode akses baru, asalkan domain lama masih hidup selama masa pindah:

1. Buat A record domain baru ke IP VPS dengan **DNS only (awan abu-abu)**. **Jangan hapus domain lama.**
2. Laptop admin: ganti alamat VPS di **Pengaturan**, **Simpan**, lalu jalankan **Setup VPS otomatis**. Mengganti alamat di Pengaturan saja tidak cukup. Setelah selesai, awan oranye boleh dinyalakan.
3. Pengguna menyalakan VPN seperti biasa lewat domain lama. Aplikasi menerima domain baru, menyimpannya, dan memakainya mulai sambungan berikutnya. Kalau domain baru gagal, aplikasi kembali mencoba domain lama.
4. Hapus domain lama setelah semua pengguna pindah.

Pengguna dengan aplikasi versi lama, atau yang belum sempat tersambung sebelum domain lama dihapus, perlu kode akses baru: **Pengguna → Perpanjang**. Kalau VPS diisi IP, tidak ada yang diumumkan.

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

### 5. Akses per pengguna (sertifikat SSH)

Langkah ini butuh public key CA dari laptop admin: isi berkas `~/.tunnelku/ca/tunnelku_ca.pub`, bagian `ssh-ed25519 AAAA…` tanpa komentar di belakangnya. Kalau berkas itu belum ada, jalankan Setup VPS otomatis sekali dari laptop admin.

```bash
CA_PUB='ssh-ed25519 AAAA...'        # ganti dengan isi tunnelku_ca.pub

id tunnelku >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin tunnelku
usermod -p '*' tunnelku             # tanpa password, tapi tidak terkunci
install -d -o root -g root -m 755 /etc/tunnelku
printf '%s tunnelku-ca\n' "$CA_PUB" > /etc/tunnelku/ca.pub && chmod 644 /etc/tunnelku/ca.pub
[ -f /etc/tunnelku/users.json ] || echo '{"v":1,"nextSerial":1,"revokedSerials":[],"users":{}}' > /etc/tunnelku/users.json
chmod 600 /etc/tunnelku/users.json
[ -f /etc/tunnelku/revoked.krl ] || : > /etc/tunnelku/revoked.krl   # wajib ada; kalau tidak, sshd menolak semua kunci
chmod 644 /etc/tunnelku/revoked.krl

cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.tunnelku-backup
sed -i '/^# BEGIN tunnelku$/,/^# END tunnelku$/d' /etc/ssh/sshd_config
cat >> /etc/ssh/sshd_config <<'SSHDCONF'
# BEGIN tunnelku
# Dikelola TunnelKu (Setup VPS). Pengguna VPN: hanya sertifikat, hanya jalur ke microsocks.
Match User tunnelku
    AuthenticationMethods publickey
    PubkeyAuthentication yes
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AuthorizedKeysFile none
    TrustedUserCAKeys /etc/tunnelku/ca.pub
    RevokedKeys /etc/tunnelku/revoked.krl
    AllowTcpForwarding local
    PermitOpen 127.0.0.1:1080
    PermitListen none
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTunnel no
    GatewayPorts no
    PermitTTY no
    MaxSessions 0
    ForceCommand /usr/sbin/nologin
# END tunnelku
SSHDCONF
sshd -t && systemctl reload ssh || cp -a /etc/ssh/sshd_config.tunnelku-backup /etc/ssh/sshd_config
```

Blok `Match` harus berada di **akhir** `sshd_config`, bukan di `sshd_config.d/`. Berkas di `sshd_config.d/` dibaca di awal, jadi blok `Match` di sana bisa ikut membatasi pengaturan sesudahnya.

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

Kalau akses per pengguna dipakai, cek juga di VPS:

```bash
ls -l /etc/tunnelku/                                    # ca.pub, users.json, revoked.krl
sed -n '/# BEGIN tunnelku/,/# END tunnelku/p' /etc/ssh/sshd_config
sshd -t && echo "sshd_config OK"
```

## Pindah ke VPS baru

Bagian ini untuk mengganti server (misalnya pindah ke lokasi yang lebih dekat, ganti penyedia, atau VPS lama rusak) tanpa membuat semua pengguna minta akses ulang.

### Yang menentukan apakah pengguna perlu kode akses baru

| Hal | Disimpan di | Akibat saat pindah server |
| --- | --- | --- |
| Kunci CA admin | Laptop admin, `~/.tunnelku/ca/` | Selama kunci CA sama, sertifikat pengguna tetap diterima VPS baru |
| Alamat VPS pengguna | Di dalam kode akses (`TKAKSES1:…`), lalu disimpan di `~/.tunnelku/access/<email>/akses.json` | Kalau kode akses berisi **domain**, cukup arahkan domain ke IP baru. Kalau berisi **IP**, semua pengguna butuh kode akses baru |
| Daftar pengguna dan sertifikat yang dicabut | VPS, `/etc/tunnelku/users.json` dan `revoked.krl` | Harus disalin dari VPS lama. Tanpa ini halaman **Pengguna** kosong dan sertifikat yang sudah dicabut bisa dipakai lagi |
| Host key SSH server | VPS, `/etc/ssh/ssh_host_*` | Setiap laptop mengingat host key di `~/.ssh/known_hosts`. Host key baru dengan alamat yang sama membuat koneksi ditolak (lihat langkah 3) |

Karena itu, **pakai nama domain sebagai alamat VPS sejak awal.** Pindah server cukup dengan mengubah A record.

### Langkah pindah

Jalankan dari laptop admin yang memegang `~/.tunnelku/ca/`. `LAMA` dan `BARU` adalah IP VPS lama dan baru.

**1. Siapkan VPS baru**

- Penuhi bagian **Persiapan** (SSH key terpasang untuk `root`, port 443 kosong, firewall panel membuka TCP 443).
- Turunkan TTL A record domain ke 300 detik sehari sebelumnya, supaya perubahan DNS cepat menyebar.

**2. Cadangkan data dari VPS lama** (kalau VPS lama masih bisa diakses)

```bash
mkdir -p ~/tunnelku-pindah && cd ~/tunnelku-pindah
scp -P 443 root@LAMA:/etc/tunnelku/users.json root@LAMA:/etc/tunnelku/revoked.krl .
scp -P 443 'root@LAMA:/etc/ssh/ssh_host_*' .                # host key, supaya known_hosts laptop tetap cocok
```

Simpan juga salinan `~/.tunnelku/ca/` dari laptop admin di tempat aman (misalnya brankas password kantor). Berkas ini tidak pernah ada di VPS.

**3. Pasang host key lama di VPS baru** (disarankan)

```bash
scp ssh_host_* root@BARU:/etc/ssh/
ssh root@BARU 'chmod 600 /etc/ssh/ssh_host_*_key && chmod 644 /etc/ssh/ssh_host_*_key.pub && sshd -t && systemctl restart ssh'
```

Dengan host key yang sama, laptop pengguna tidak melihat perbedaan apa pun. Kalau langkah ini dilewati, setiap laptop (termasuk laptop admin) harus menghapus host key lama sekali (lihat Troubleshooting: `Host key verification failed`).

**4. Jalankan Setup VPS di server baru**

Sementara DNS belum diubah, isi alamat VPS di **Pengaturan** dengan IP `BARU`, lalu klik **Setup VPS otomatis**. Kunci CA yang sudah ada dipakai lagi, tidak dibuat baru.

**5. Kembalikan daftar pengguna**

Setup membuat `users.json` kosong. Timpa dengan salinan dari VPS lama:

```bash
scp users.json revoked.krl root@BARU:/etc/tunnelku/
ssh root@BARU 'chown root:root /etc/tunnelku/* && chmod 600 /etc/tunnelku/users.json && chmod 644 /etc/tunnelku/revoked.krl'
```

Kalau VPS lama sudah tidak bisa diakses, lewati langkah ini. Daftar pengguna mulai dari kosong: daftarkan ulang email dan setujui permintaan seperti pengguna baru. Sertifikat lama tetap berlaku sampai masa berlakunya habis, karena daftar cabutnya hilang. Kalau itu tidak bisa diterima, buat CA baru (lihat di bawah).

**6. Arahkan alamat ke VPS baru**

- Pakai domain: ubah A record ke IP `BARU` (tetap **DNS only**), lalu kembalikan alamat VPS di **Pengaturan** ke nama domain dan klik **Simpan**.
- Pakai IP: biarkan IP `BARU` di Pengaturan. Untuk setiap pengguna, klik **Pengguna → Perpanjang** dan kirim kode akses baru. Kode akses lama masih berisi IP lama.

**7. Uji, lalu matikan VPS lama**

```bash
dig +short DOMAIN_VPS                   # harus IP BARU
ssh -p 443 root@DOMAIN_VPS 'systemctl is-active sslh microsocks'
```

Nyalakan VPN dari laptop admin dan satu laptop pengguna, cek `https://ifconfig.me` menampilkan IP `BARU`, dan cek halaman **Pengguna** menampilkan daftar lengkap. Setelah itu baru matikan VPS lama.

### Kalau kunci CA hilang atau harus diganti

1. Di laptop admin, pindahkan `~/.tunnelku/ca/` ke tempat lain (jangan langsung dihapus).
2. Jalankan **Setup VPS otomatis**. CA baru dibuat dan `/etc/tunnelku/ca.pub` di VPS diganti.
3. Semua sertifikat lama langsung ditolak. Setiap pengguna mengirim kode permintaan baru, lalu admin menyetujuinya lagi.

### Admin kedua atau laptop admin baru

Peran admin butuh dua hal: email ada di `config/admins.json` saat aplikasi di-build, dan laptop itu memegang kunci CA yang sama. Salin folder `~/.tunnelku/ca/` dari laptop admin utama (izin folder `700`, berkas `tunnelku_ca` `600`) dan pasang SSH key laptop itu ke `/root/.ssh/authorized_keys` VPS. Kalau kunci CA tidak sama, aplikasi menampilkan `Kunci CA di laptop ini berbeda dengan yang dipercaya VPS`.

## Performa

Jalur ini memakai SSH di atas TCP. Dibanding WireGuard (UDP), jalur TCP sedikit lebih lambat dan lebih sensitif terhadap packet loss, karena ada TCP di dalam TCP. Keunggulannya: tetap tembus di jaringan yang memblokir UDP.

Yang paling berpengaruh ke kecepatan:

- **Lokasi VPS.** Pilih yang ping-nya paling rendah dari lokasimu (Jakarta atau Singapura).
- **Kualitas jaringan laptop.** Packet loss di WiFi atau hotspot langsung terasa sebagai lambat.
- **Bandwidth VPS.** Paket VPS murah sering dibatasi 100 Mbps atau kurang.

- **Algoritma TCP di VPS.** Setup otomatis mengaktifkan **BBR**. Semua trafik pengguna lewat satu koneksi SSH, dan cubic (bawaan Linux) memangkas kecepatan setiap ada paket hilang. BBR tetap mengirim sesuai kapasitas jalur, jadi jauh lebih lancar di jaringan yang tidak stabil. Cek dengan `sysctl net.ipv4.tcp_congestion_control` (harus `bbr`). Untuk mengaktifkan manual:

  ```bash
  modprobe tcp_bbr && echo tcp_bbr > /etc/modules-load.d/tunnelku-bbr.conf
  printf 'net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n' > /etc/sysctl.d/99-tunnelku-bbr.conf
  sysctl -p /etc/sysctl.d/99-tunnelku-bbr.conf
  ```

Komponen yang terpasang di VPS hampir tidak memakai CPU atau RAM, jadi bukan penentu kecepatan.

Koneksi yang sedang berjalan tetap putus setiap kali SSH ke VPS di-reset jaringan (di log: `Koneksi SSH ke VPS terputus (kode 255)`). TunnelKu langsung menyambung ulang tanpa jeda, biasanya pulih dalam beberapa detik.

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
| `Izin sistem macOS belum dipasang` | Helper belum dipasang | **Pengaturan → Izin sistem macOS → Pasang (sekali saja)**. Di Windows: buka ulang TunnelKu sebagai administrator |
| `Host key verification failed` atau `REMOTE HOST IDENTIFICATION HAS CHANGED` | Pindah VPS tanpa menyalin host key lama, atau VPS di-install ulang | Di setiap laptop: `ssh-keygen -R DOMAIN_VPS` dan `ssh-keygen -R "[DOMAIN_VPS]:443"` (ulangi dengan IP kalau dipakai). Windows: jalankan di PowerShell, berkasnya `%USERPROFILE%\.ssh\known_hosts` |
| `Akses per pengguna belum disiapkan di VPS` | `/etc/tunnelku/ca.pub` belum ada di VPS ini | Jalankan **Setup VPS otomatis** dari laptop admin |
| `Kunci CA di laptop ini berbeda dengan yang dipercaya VPS` | Laptop admin memegang CA lain dari yang terpasang di VPS | Salin `~/.tunnelku/ca/` dari laptop admin utama, atau buat CA baru (semua pengguna butuh kode akses baru) |
| `Berkas /etc/tunnelku/users.json di VPS rusak` | Salinan `users.json` terpotong atau salah berkas | Salin ulang dari cadangan. Cek dengan `python3 -m json.tool /etc/tunnelku/users.json` |
| Setup VPS: `sslh gagal jalan` | Port 443 dipakai program lain | `ss -ltnp \| grep ':443 '`, hentikan program itu, lalu jalankan Setup VPS lagi |
| Pengguna tidak tersambung setelah pindah VPS, admin bisa | Kode akses pengguna berisi IP VPS lama | **Pengguna → Perpanjang**, kirim kode akses baru |
| `Tidak bisa menyambung ke … lewat Cloudflare (WebSocket /tunnelku-ws): server menjawab 404` | Awan oranye sudah menyala tapi VPS belum disetup untuk Cloudflare | Matikan awan oranye, jalankan **Setup VPS otomatis**, lalu nyalakan lagi |
| `… lewat Cloudflare …: server menjawab 52x` | Cloudflare tidak bisa jabat tangan dengan VPS | Cek mode SSL/TLS (lihat bagian Lewat Cloudflare), `systemctl status nginx tunnelku-ws`, dan `journalctl -u tunnelku-ws -n 50` |
| Setup VPS: `sudo: a password is required` | User SSH bukan root dan sudo butuh password | Pakai user `root`, atau tambahkan `NOPASSWD` untuk user itu di `/etc/sudoers.d/` |

Log yang berguna di VPS: `journalctl -u sslh -n 50` dan `journalctl -u microsocks -n 50`. Di laptop, semua kejadian tercatat di tab **Log** TunnelKu.
