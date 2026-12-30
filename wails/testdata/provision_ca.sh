#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
log(){ echo "[vps] $*"; }
installed(){ dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed"; }
purge_installed(){
  local p have=()
  for p in "$@"; do installed "$p" && have+=("$p"); done
  if [ ${#have[@]} -gt 0 ]; then apt-get purge -y -q "${have[@]}" >/dev/null; fi
}
# Tulis stdin ke berkas $1 hanya kalau isinya beda. Sukses (0) = berkas berubah.
put_file(){
  local t; t=$(mktemp) || exit 1
  cat > "$t" || exit 1
  if cmp -s "$t" "$1"; then rm -f "$t"; return 1; fi
  cat "$t" > "$1" || exit 1
  rm -f "$t"
}
# Sesi setup ini sendiri bisa lewat sslh/websockify (port 443 atau Cloudflare): sshd
# melihatnya datang dari localhost. Me-restart layanan itu di tengah jalan memutus
# setup, jadi restart ditunda sampai skrip selesai. sudo membuang SSH_CONNECTION:
# kosong = tidak diketahui, anggap lewat jalur itu.
case "${SSH_CONNECTION:-}" in ''|127.*|::1\ *|::ffff:127.*) VIA_LOCAL=1 ;; *) VIA_LOCAL=0 ;; esac
RESTART_LATER=""
# restart_tunnel <layanan> <1 kalau konfigurasinya berubah>
restart_tunnel(){
  if ! systemctl is-active --quiet "$1"; then
    systemctl restart "$1"
  elif [ "$2" = 1 ]; then
    if [ "$VIA_LOCAL" = 1 ]; then RESTART_LATER="$RESTART_LATER $1"; else systemctl restart "$1"; fi
  fi
}
ufw_active(){ command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; }

if ! command -v apt-get >/dev/null; then log "VPS harus Ubuntu/Debian."; exit 1; fi

# ---------- 1. Bersihkan sisa versi lama (selain VPN) ----------
WG_IF='wgku'
OLD_WG_PORT='51820'
OLD_FT_IP='10.8.0.3'

if [ -e "/etc/wireguard/$WG_IF.conf" ] || systemctl is-enabled --quiet "wg-quick@$WG_IF" 2>/dev/null; then
  log "Membersihkan WireGuard lama ($WG_IF)"
  systemctl disable --now "wg-quick@$WG_IF" >/dev/null 2>&1 || true
  rm -f "/etc/wireguard/$WG_IF.conf" "/etc/wireguard/$WG_IF.key" "/etc/wireguard/$WG_IF.pub"
  if ufw_active; then ufw delete allow "$OLD_WG_PORT/udp" >/dev/null 2>&1 || true; fi
fi
if installed wireguard-tools && ! ls /etc/wireguard/*.conf >/dev/null 2>&1; then
  log "Mencopot paket WireGuard (tidak dipakai lagi)"
  purge_installed wireguard wireguard-tools
fi

if [ -e /etc/systemd/system/tunnelku-fulltunnel-nat.service ] || [ -e /etc/sysctl.d/99-tunnelku-fulltunnel.conf ] \
   || grep -q "tunnelku-fulltunnel-nat" /etc/ufw/before.rules 2>/dev/null; then
  log "Membersihkan NAT full-tunnel lama ($OLD_FT_IP)"
  systemctl disable --now tunnelku-fulltunnel-nat >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/tunnelku-fulltunnel-nat.service /etc/sysctl.d/99-tunnelku-fulltunnel.conf
  systemctl daemon-reload
  if grep -q "tunnelku-fulltunnel-nat" /etc/ufw/before.rules 2>/dev/null; then
    # Blok lama selalu disisipkan TEPAT sebelum "*filter", tapi isinya beda antar
    # versi (ada yang cuma *nat, ada yang *nat + *mangle). Jadi buang dari penanda
    # sampai sebelum "*filter" - jangan menghitung COMMIT, karena bagian *filter
    # milik ufw (aturan loopback & ESTABLISHED) bisa ikut terhapus.
    # Tanpa "*filter" sesudah penanda, berkas dibiarkan apa adanya.
    cp -a /etc/ufw/before.rules "/etc/ufw/before.rules.tunnelku-backup"
    awk '
      /^# tunnelku-fulltunnel-nat/ { skip=1; next }
      skip && /^\*filter/ { skip=0 }
      !skip { print }
      END { if (skip) exit 3 }
    ' /etc/ufw/before.rules > /etc/ufw/before.rules.tunnelku \
      && grep -q "^\*filter" /etc/ufw/before.rules.tunnelku \
      && mv /etc/ufw/before.rules.tunnelku /etc/ufw/before.rules \
      || { rm -f /etc/ufw/before.rules.tunnelku; log "Peringatan: blok NAT lama di /etc/ufw/before.rules tidak dikenali, dibiarkan."; }
    sed -i 's/^DEFAULT_FORWARD_POLICY=.*/DEFAULT_FORWARD_POLICY="DROP"/' /etc/default/ufw
    if ufw_active; then ufw reload >/dev/null; fi
  fi
fi
# Aturan iptables NAT/MSS lama (ufw reload tidak menghapus tabel nat/mangle)
for t in nat mangle; do
  iptables -t "$t" -S 2>/dev/null | grep -- "-s $OLD_FT_IP/32" | sed 's/^-A /-D /' | while read -r rule; do
    iptables -t "$t" $rule 2>/dev/null || true
  done || true
done

# Percobaan SSH-di-dalam-TLS (stunnel + sslh ALPN): firewall kantor membuang ALPN,
# jadi tidak dipakai. sslh kembali ke opsi baris perintah di bagian 2.
if [ -e /etc/systemd/system/tunnelku-stunnel.service ]; then
  log "Membersihkan stunnel lama (SSH-di-dalam-TLS tidak dipakai)"
  systemctl disable --now tunnelku-stunnel >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/tunnelku-stunnel.service
  systemctl daemon-reload
fi
rm -f /etc/tunnelku/stunnel.conf /etc/tunnelku/stunnel.pem
if grep -q 'alpn_protocols: \[ "tunnelku" \]' /etc/sslh.cfg 2>/dev/null; then rm -f /etc/sslh.cfg; fi
if installed stunnel4 && ! ls /etc/stunnel/*.conf >/dev/null 2>&1; then purge_installed stunnel4; fi

# Nama VPS (domain) untuk jalur lewat Cloudflare; kosong = VPS diisi dengan IP.
TUNNEL_HOST='vpn.example.com'
WS_ON=0
if [ -n "$TUNNEL_HOST" ]; then WS_ON=1; fi
WS_SITE_NAME=00-tunnelku-ws.conf

if ls /etc/nginx/sites-available/tunnelku-* >/dev/null 2>&1 || ls /etc/nginx/sites-enabled/tunnelku-* >/dev/null 2>&1; then
  log "Menghapus situs Nginx lama milik TunnelKu"
  rm -f /etc/nginx/sites-enabled/tunnelku-* /etc/nginx/sites-available/tunnelku-*
fi
# Nginx dipertahankan kalau masih ada situs lain (selain "default"), atau dipakai
# jalur lewat Cloudflare (WebSocket, lihat bagian 2).
KEEP_NGINX=0
if installed nginx-common; then
  if ls /etc/nginx/sites-enabled/ 2>/dev/null | grep -qv '^default$' || ls /etc/nginx/conf.d/*.conf >/dev/null 2>&1; then
    KEEP_NGINX=1
  fi
fi
if installed nginx-common && [ "$KEEP_NGINX" = 0 ] && [ "$WS_ON" = 0 ]; then
  log "Mencopot Nginx dan certbot (tidak dipakai lagi)"
  systemctl disable --now nginx >/dev/null 2>&1 || true
  purge_installed python3-certbot-nginx certbot nginx nginx-core nginx-full nginx-light nginx-extras nginx-common
  if ufw_active; then ufw delete allow 80/tcp >/dev/null 2>&1 || true; fi
elif [ "$KEEP_NGINX" = 1 ]; then
  log "Nginx dipertahankan: masih ada situs lain di /etc/nginx"
  # HTTPS situs lain tetap jalan lewat sslh: nginx pindah ke 127.0.0.1:8443
  sed -i -E 's/^(\s*)listen 443(\s[^;]*)?;/\1listen 127.0.0.1:8443\2;/' /etc/nginx/sites-enabled/*
  sed -i -E 's/^(\s*)listen \[::\]:443(\s[^;]*)?;/\1listen [::1]:8443\2;/' /etc/nginx/sites-enabled/*
  nginx -t
  systemctl reload nginx
fi

# ---------- 2. Pasang yang dipakai VPN: sslh + microsocks (+ websockify, Nginx) ----------
PKGS="sslh microsocks"
NGINX_FRESH=0
if [ "$WS_ON" = 1 ]; then
  PKGS="$PKGS websockify"
  if ! installed nginx-common; then PKGS="$PKGS nginx"; NGINX_FRESH=1; fi
fi
MISSING=""
for p in $PKGS; do installed "$p" || MISSING="$MISSING $p"; done
if [ -n "$MISSING" ]; then
  log "Memasang$MISSING (sekali saja)..."
  echo "sslh sslh/inetd_or_standalone select standalone" | debconf-set-selections
  apt-get update -y -q
  apt-get install -y -q $MISSING
fi
if [ "$NGINX_FRESH" = 1 ]; then
  # Situs bawaan Nginx membuka port 80 ke internet: tidak dipakai TunnelKu.
  rm -f /etc/nginx/sites-enabled/default
fi

log "Mengatur microsocks (SOCKS5, hanya 127.0.0.1:1080)"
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
systemctl enable microsocks >/dev/null 2>&1 || true
systemctl restart microsocks

# BBR: semua trafik pengguna lewat SATU koneksi TCP (SSH). Di jaringan yang sering
# kehilangan paket, cubic memangkas kecepatan setiap ada paket hilang sehingga jalur
# terasa macet; BBR tetap mengirim sesuai kapasitas jalur. fq = pacing untuk BBR.
if modprobe tcp_bbr 2>/dev/null && grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control; then
  log "Mengaktifkan TCP BBR (lebih tahan jaringan yang sering kehilangan paket)"
  echo tcp_bbr > /etc/modules-load.d/tunnelku-bbr.conf
  cat > /etc/sysctl.d/99-tunnelku-bbr.conf <<'SYSCTL'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
SYSCTL
  sysctl -q -p /etc/sysctl.d/99-tunnelku-bbr.conf || log "Peringatan: BBR gagal diaktifkan, tetap memakai $(cat /proc/sys/net/ipv4/tcp_congestion_control)"
else
  log "Kernel tidak menyediakan TCP BBR, tetap memakai $(cat /proc/sys/net/ipv4/tcp_congestion_control)"
fi

# Port sshd yang sebenarnya (bukan selalu 22)
SSHD_PORT=$(sshd -T 2>/dev/null | awk '$1=="port"{print $2; exit}' || true)
case "$SSHD_PORT" in ''|443) SSHD_PORT=22 ;; esac

# Jalur lewat Cloudflare (awan oranye): Cloudflare hanya meneruskan HTTP/HTTPS, jadi
# SSH dibungkus WebSocket. Cloudflare -> sslh:443 -> Nginx 127.0.0.1:8443
# (server_name = nama VPS, path /tunnelku-ws) -> websockify -> sshd.
WS_PORT=18022
if [ "$WS_ON" = 1 ]; then
  log "Mengatur jalur lewat Cloudflare: wss://$TUNNEL_HOST/tunnelku-ws -> SSH (port $SSHD_PORT)"
  WS_CHANGED=0
  if put_file /etc/systemd/system/tunnelku-ws.service <<UNIT
[Unit]
Description=websockify: SSH di dalam WebSocket untuk TunnelKu (jalur lewat Cloudflare)
After=network.target

[Service]
ExecStart=$(command -v websockify) 127.0.0.1:$WS_PORT 127.0.0.1:$SSHD_PORT
Restart=always
RestartSec=2
DynamicUser=true

[Install]
WantedBy=multi-user.target
UNIT
  then WS_CHANGED=1; fi
  systemctl daemon-reload
  systemctl enable tunnelku-ws >/dev/null 2>&1 || true
  restart_tunnel tunnelku-ws "$WS_CHANGED"

  # Pakai sertifikat situs lain yang sudah mencakup nama ini (mis. Cloudflare Origin
  # Certificate *.domain), supaya mode SSL "Full (strict)" di Cloudflare tetap jalan.
  WS_CERT=""; WS_KEY=""
  while read -r crt key; do
    if [ -r "$crt" ] && [ -r "$key" ] && openssl x509 -in "$crt" -noout -checkhost "$TUNNEL_HOST" 2>/dev/null | grep -q "does match"; then
      WS_CERT=$crt; WS_KEY=$key; break
    fi
  done < <(for f in /etc/nginx/sites-enabled/*; do
             [ "$(basename "$f")" = "$WS_SITE_NAME" ] && continue
             awk '$1=="ssl_certificate"{gsub(";","",$2); c=$2}
                  $1=="ssl_certificate_key"{gsub(";","",$2); if (c!="") print c, $2; c=""}' "$f" 2>/dev/null
           done)
  if [ -n "$WS_CERT" ]; then
    log "Sertifikat untuk $TUNNEL_HOST: $WS_CERT"
  else
    install -d -o root -g root -m 755 /etc/tunnelku
    WS_CERT=/etc/tunnelku/ws.crt; WS_KEY=/etc/tunnelku/ws.key
    if ! openssl x509 -in "$WS_CERT" -noout -checkhost "$TUNNEL_HOST" 2>/dev/null | grep -q "does match"; then
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
        -subj "/CN=$TUNNEL_HOST" -addext "subjectAltName=DNS:$TUNNEL_HOST" \
        -keyout "$WS_KEY" -out "$WS_CERT" 2>/dev/null
      chmod 600 "$WS_KEY"
    fi
    log "Peringatan: belum ada sertifikat untuk $TUNNEL_HOST, memakai self-signed. Di Cloudflare set SSL/TLS ke Full (bukan Full strict), atau pasang Origin Certificate lalu jalankan Setup VPS lagi."
  fi

  cat > "/etc/nginx/sites-available/$WS_SITE_NAME" <<NGINX
# Dikelola TunnelKu (Setup VPS): SSH di dalam WebSocket untuk jalur lewat Cloudflare.
server {
    listen 127.0.0.1:8443 ssl;
    server_name $TUNNEL_HOST;
    ssl_certificate     $WS_CERT;
    ssl_certificate_key $WS_KEY;

    location = /tunnelku-ws {
        proxy_pass http://127.0.0.1:$WS_PORT;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 1d;
        proxy_send_timeout 1d;
        proxy_buffering off;
    }
    location / { return 404; }
}
NGINX
  ln -sf "/etc/nginx/sites-available/$WS_SITE_NAME" "/etc/nginx/sites-enabled/$WS_SITE_NAME"
  if nginx -t 2>/dev/null; then
    systemctl enable nginx >/dev/null 2>&1 || true
    systemctl reload-or-restart nginx
  else
    # Jangan sampai situs lain ikut mati: buang situs TunnelKu, Nginx tetap seperti semula.
    rm -f "/etc/nginx/sites-enabled/$WS_SITE_NAME" "/etc/nginx/sites-available/$WS_SITE_NAME"
    log "Peringatan: Nginx menolak situs $TUNNEL_HOST (cek: nginx -t). Jalur lewat Cloudflare belum aktif."
    WS_ON=0
  fi
fi

log "Mengatur sslh: TCP 443 -> SSH (port $SSHD_PORT)"
SSLH_OPTS="--listen 0.0.0.0:443 --listen [::]:443 --ssh 127.0.0.1:$SSHD_PORT"
if [ "$KEEP_NGINX" = 1 ] || [ -e "/etc/nginx/sites-enabled/$WS_SITE_NAME" ]; then SSLH_OPTS="$SSLH_OPTS --tls 127.0.0.1:8443"; fi
SSLH_CHANGED=0
if put_file /etc/default/sslh <<SSLH
RUN=yes
DAEMON=/usr/sbin/sslh
DAEMON_OPTS="$SSLH_OPTS"
SSLH
then SSLH_CHANGED=1; fi
systemctl enable sslh >/dev/null 2>&1 || true
restart_tunnel sslh "$SSLH_CHANGED"

if ufw_active; then
  log "Membuka firewall (ufw) untuk TCP 443"
  ufw allow 443/tcp >/dev/null
fi

apt-get autoremove -y -q >/dev/null 2>&1 || true

# ---------- 3. Akses per pengguna: user tunnelku + sertifikat SSH ----------
CA_PUB='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampleEx'
ACCESS_USER='tunnelku'
if [ -n "$CA_PUB" ]; then
  log "Mengatur akses per pengguna (user $ACCESS_USER, login hanya dengan sertifikat dari CA admin)"
  if ! id "$ACCESS_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$ACCESS_USER"
  fi
  # "!" (terkunci) bisa membuat sshd menolak login kunci; "*" = tanpa password, tidak terkunci
  usermod -p '*' "$ACCESS_USER"
  install -d -o root -g root -m 755 /etc/tunnelku
  printf '%s tunnelku-ca
' "$CA_PUB" > /etc/tunnelku/ca.pub
  chmod 644 /etc/tunnelku/ca.pub
  [ -f /etc/tunnelku/users.json ] || printf '%s
' '{"v":1,"nextSerial":1,"revokedSerials":[],"users":{}}' > /etc/tunnelku/users.json
  chmod 600 /etc/tunnelku/users.json
  # RevokedKeys yang tidak terbaca = sshd menolak SEMUA kunci, jadi pastikan berkasnya ada
  [ -f /etc/tunnelku/revoked.krl ] || : > /etc/tunnelku/revoked.krl
  chmod 644 /etc/tunnelku/revoked.krl

  # Domain VPS terbaru, dikirim sshd sebagai banner ke aplikasi pengguna supaya mereka
  # ikut pindah tanpa kode akses baru (wails/hostsync.go). VPS diisi IP (mis. sedang
  # perbaikan) = pengumuman terakhir dibiarkan.
  if [ -n "$TUNNEL_HOST" ]; then
    printf 'TUNNELKU-HOST: %s\n' "$TUNNEL_HOST" > /etc/tunnelku/host.banner
    chmod 644 /etc/tunnelku/host.banner
    log "Domain untuk aplikasi pengguna: $TUNNEL_HOST (dipakai otomatis setelah mereka tersambung sekali)"
  fi

  # Blok Match ditaruh di AKHIR sshd_config (bukan sshd_config.d, yang di-Include di
  # awal: blok Match di sana bisa ikut membatasi pengaturan sesudahnya). Selalu dicek
  # dengan "sshd -t" dulu; kalau gagal, berkas lama dikembalikan.
  SSHD_CONF=/etc/ssh/sshd_config
  cp -a "$SSHD_CONF" "$SSHD_CONF.tunnelku-backup"
  sed -i '/^# BEGIN tunnelku$/,/^# END tunnelku$/d' "$SSHD_CONF"
  cat >> "$SSHD_CONF" <<SSHDCONF
# BEGIN tunnelku
# Dikelola TunnelKu (Setup VPS). Pengguna VPN: hanya sertifikat, hanya jalur ke microsocks.
Match User $ACCESS_USER
    Banner /etc/tunnelku/host.banner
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
  if ! sshd -t; then
    cp -a "$SSHD_CONF.tunnelku-backup" "$SSHD_CONF"
    log "Konfigurasi sshd baru ditolak 'sshd -t'. Berkas lama dikembalikan, akses per pengguna belum aktif."
    exit 1
  fi
  # reload: sesi SSH yang sedang berjalan (termasuk sesi setup ini) tidak terputus
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
fi

# ---------- 4. Cek akhir ----------
sleep 1
systemctl is-active --quiet microsocks || { log "microsocks gagal jalan. Cek: journalctl -u microsocks"; exit 1; }
systemctl is-active --quiet sslh || { log "sslh gagal jalan. Cek: journalctl -u sslh"; exit 1; }
if [ "$WS_ON" = 1 ]; then
  systemctl is-active --quiet tunnelku-ws || { log "websockify gagal jalan. Cek: journalctl -u tunnelku-ws"; exit 1; }
  log "Jalur lewat Cloudflare siap: wss://$TUNNEL_HOST/tunnelku-ws. Boleh nyalakan proxy Cloudflare (awan oranye) untuk $TUNNEL_HOST."
fi
if [ -n "$RESTART_LATER" ]; then
  # Unit terpisah dari sesi SSH ini, jadi tetap jalan setelah sesinya tertutup.
  log "Konfigurasi$RESTART_LATER berubah: di-restart 3 detik lagi, koneksi yang sedang berjalan terputus sebentar."
  systemd-run --quiet --collect /bin/sh -c "sleep 3; systemctl restart$RESTART_LATER"
fi
log "Selesai. VPS hanya menjalankan sslh (443) dan microsocks (127.0.0.1:1080)."
echo "TUNNELKU_VPN_OK"
