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

if ls /etc/nginx/sites-available/tunnelku-* >/dev/null 2>&1 || ls /etc/nginx/sites-enabled/tunnelku-* >/dev/null 2>&1; then
  log "Menghapus situs Nginx lama milik TunnelKu"
  rm -f /etc/nginx/sites-enabled/tunnelku-* /etc/nginx/sites-available/tunnelku-*
fi
# Nginx dipertahankan hanya kalau masih ada situs lain (selain "default").
KEEP_NGINX=0
if installed nginx-common; then
  if ls /etc/nginx/sites-enabled/ 2>/dev/null | grep -qv '^default$' || ls /etc/nginx/conf.d/*.conf >/dev/null 2>&1; then
    KEEP_NGINX=1
  fi
fi
if installed nginx-common && [ "$KEEP_NGINX" = 0 ]; then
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

# ---------- 2. Pasang yang dipakai VPN: sslh + microsocks ----------
if ! command -v sslh >/dev/null || ! command -v microsocks >/dev/null; then
  log "Memasang sslh dan microsocks (sekali saja)..."
  echo "sslh sslh/inetd_or_standalone select standalone" | debconf-set-selections
  apt-get update -y -q
  apt-get install -y -q sslh microsocks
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

# Port sshd yang sebenarnya (bukan selalu 22)
SSHD_PORT=$(sshd -T 2>/dev/null | awk '$1=="port"{print $2; exit}' || true)
case "$SSHD_PORT" in ''|443) SSHD_PORT=22 ;; esac

log "Mengatur sslh: TCP 443 -> SSH (port $SSHD_PORT)"
SSLH_OPTS="--listen 0.0.0.0:443 --listen [::]:443 --ssh 127.0.0.1:$SSHD_PORT"
if [ "$KEEP_NGINX" = 1 ]; then SSLH_OPTS="$SSLH_OPTS --tls 127.0.0.1:8443"; fi
cat > /etc/default/sslh <<SSLH
RUN=yes
DAEMON=/usr/sbin/sslh
DAEMON_OPTS="$SSLH_OPTS"
SSLH
systemctl enable sslh >/dev/null 2>&1 || true
systemctl restart sslh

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
log "Selesai. VPS hanya menjalankan sslh (443) dan microsocks (127.0.0.1:1080)."
echo "TUNNELKU_VPN_OK"
