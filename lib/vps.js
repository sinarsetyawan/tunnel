// Setup VPS otomatis lewat SSH - khusus VPN.
//
// Yang dipasang hanya dua hal yang dipakai jalur VPN (lib/tunSocksVpn.js):
//   - sslh di TCP 443, meneruskan SSH ke sshd (jaringan yang cuma izinkan 443 tetap bisa);
//   - microsocks di 127.0.0.1:1080, SOCKS5 yang dibuka laptop lewat SSH -L.
//
// Versi lama juga memasang WireGuard, Nginx, certbot, dan NAT full-tunnel untuk
// fitur "terbitkan layanan laptop lewat domain". Sisa-sisanya dibersihkan di sini.
// Paket nginx/certbot/wireguard hanya dicopot kalau tidak ada yang lain memakainya.
const { spawn } = require('child_process');
const os = require('os');
const { IFACE, RE } = require('./store');
const { REMOTE_SOCKS_PORT, BYPASS_PORT } = require('./socks');

const expandHome = (p) => (p && p.startsWith('~') ? p.replace(/^~/, os.homedir()) : p);

// Semua nilai sudah divalidasi oleh store.validate() sebelum masuk ke sini.
// Catatan: ini template string JS, jadi setiap "${" milik bash harus ditulis "\${".
function buildProvisionScript(cfg) {
  const oldWgPort = Number(cfg.vps.wgPort) || 51820;
  const ft = (cfg.fullTunnel && cfg.fullTunnel.clientIp) || '';
  const oldFtIp = RE.ipv4.test(ft) ? ft : '10.8.0.3';

  return `#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
log(){ echo "[vps] $*"; }
installed(){ dpkg-query -W -f='\${Status}' "$1" 2>/dev/null | grep -q "install ok installed"; }
purge_installed(){
  local p have=()
  for p in "$@"; do installed "$p" && have+=("$p"); done
  if [ \${#have[@]} -gt 0 ]; then apt-get purge -y -q "\${have[@]}" >/dev/null; fi
}
ufw_active(){ command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; }

if ! command -v apt-get >/dev/null; then log "VPS harus Ubuntu/Debian."; exit 1; fi

# ---------- 1. Bersihkan sisa versi lama (selain VPN) ----------
WG_IF='${IFACE}'
OLD_WG_PORT='${oldWgPort}'
OLD_FT_IP='${oldFtIp}'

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

if [ -e /etc/systemd/system/tunnelku-fulltunnel-nat.service ] || [ -e /etc/sysctl.d/99-tunnelku-fulltunnel.conf ] \\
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
      skip && /^\\*filter/ { skip=0 }
      !skip { print }
      END { if (skip) exit 3 }
    ' /etc/ufw/before.rules > /etc/ufw/before.rules.tunnelku \\
      && grep -q "^\\*filter" /etc/ufw/before.rules.tunnelku \\
      && mv /etc/ufw/before.rules.tunnelku /etc/ufw/before.rules \\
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
  sed -i -E 's/^(\\s*)listen 443(\\s[^;]*)?;/\\1listen 127.0.0.1:8443\\2;/' /etc/nginx/sites-enabled/*
  sed -i -E 's/^(\\s*)listen \\[::\\]:443(\\s[^;]*)?;/\\1listen [::1]:8443\\2;/' /etc/nginx/sites-enabled/*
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

log "Mengatur microsocks (SOCKS5, hanya 127.0.0.1:${REMOTE_SOCKS_PORT})"
cat > /etc/systemd/system/microsocks.service <<'UNIT'
[Unit]
Description=microsocks SOCKS5 proxy (localhost only, dipakai TunnelKu VPN)
After=network.target

[Service]
ExecStart=/usr/bin/microsocks -i 127.0.0.1 -p ${REMOTE_SOCKS_PORT}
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
case "$SSHD_PORT" in ''|${BYPASS_PORT}) SSHD_PORT=22 ;; esac

log "Mengatur sslh: TCP ${BYPASS_PORT} -> SSH (port $SSHD_PORT)"
SSLH_OPTS="--listen 0.0.0.0:${BYPASS_PORT} --listen [::]:${BYPASS_PORT} --ssh 127.0.0.1:$SSHD_PORT"
if [ "$KEEP_NGINX" = 1 ]; then SSLH_OPTS="$SSLH_OPTS --tls 127.0.0.1:8443"; fi
cat > /etc/default/sslh <<SSLH
RUN=yes
DAEMON=/usr/sbin/sslh
DAEMON_OPTS="$SSLH_OPTS"
SSLH
systemctl enable sslh >/dev/null 2>&1 || true
systemctl restart sslh

if ufw_active; then
  log "Membuka firewall (ufw) untuk TCP ${BYPASS_PORT}"
  ufw allow ${BYPASS_PORT}/tcp >/dev/null
fi

apt-get autoremove -y -q >/dev/null 2>&1 || true

# ---------- 3. Cek akhir ----------
sleep 1
systemctl is-active --quiet microsocks || { log "microsocks gagal jalan. Cek: journalctl -u microsocks"; exit 1; }
systemctl is-active --quiet sslh || { log "sslh gagal jalan. Cek: journalctl -u sslh"; exit 1; }
log "Selesai. VPS hanya menjalankan sslh (${BYPASS_PORT}) dan microsocks (127.0.0.1:${REMOTE_SOCKS_PORT})."
echo "TUNNELKU_VPN_OK"
`;
}

function attemptProvision(cfg, log, port) {
  return new Promise((resolve, reject) => {
    const remote = cfg.vps.sshUser === 'root' ? 'bash -s' : 'sudo -n bash -s';
    const args = [
      '-p', String(port),
      '-o', 'BatchMode=yes',
      '-o', 'StrictHostKeyChecking=accept-new',
      '-o', 'ConnectTimeout=15',
      '-o', 'ServerAliveInterval=15'
    ];
    if (cfg.vps.sshKey) args.push('-i', expandHome(cfg.vps.sshKey));
    args.push(`${cfg.vps.sshUser}@${cfg.vps.host}`, remote);

    log(`SSH ke ${cfg.vps.sshUser}@${cfg.vps.host}:${port}…`);
    const p = spawn('ssh', args);
    let ok = false;

    const onData = (buf) => {
      for (const line of String(buf).split('\n')) {
        if (!line.trim()) continue;
        if (line.trim() === 'TUNNELKU_VPN_OK') ok = true;
        else log(line);
      }
    };
    p.stdout.on('data', onData);
    p.stderr.on('data', onData);
    p.on('error', (err) => reject(new Error(`Tidak bisa menjalankan ssh: ${err.message}`)));
    p.on('close', (code) => {
      if (code === 0 && ok) resolve();
      else if (code === 255) {
        const e = new Error(`Koneksi SSH ke port ${port} gagal. Cek host, user, port, dan SSH key.`);
        e.code = 255;
        reject(e);
      } else reject(new Error(`Setup VPS gagal (exit ${code}). Lihat tab Log.`));
    });
    p.stdin.end(buildProvisionScript(cfg));
  });
}

// Kalau port SSH biasa (mis. 22) diblokir jaringan, coba lagi lewat 443 - itu
// cuma jalan kalau VPS sudah pernah disetup sebelumnya (sslh sudah demux SSH
// di situ); untuk setup pertama kali di VPS baru, port biasa harus bisa diakses.
async function provision(cfg, log) {
  const primaryPort = Number(cfg.vps.sshPort);
  try {
    return await attemptProvision(cfg, log, primaryPort);
  } catch (e) {
    if (e.code === 255 && primaryPort !== BYPASS_PORT) {
      log(`Port ${primaryPort} gagal, coba lewat port ${BYPASS_PORT} (lewat sslh, kalau VPS sudah pernah disetup)…`);
      return attemptProvision(cfg, log, BYPASS_PORT);
    }
    throw e;
  }
}

module.exports = { buildProvisionScript, provision, expandHome };
