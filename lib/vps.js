// Setup VPS otomatis lewat SSH - khusus VPN.
//
// Yang dipasang hanya dua hal yang dipakai jalur VPN (lib/tunSocksVpn.js):
//   - sslh di TCP 443, meneruskan SSH ke sshd (jaringan yang cuma izinkan 443 tetap bisa);
//   - microsocks di 127.0.0.1:1080, SOCKS5 yang dibuka laptop lewat SSH -L.
//
// Versi lama juga memasang WireGuard, Nginx, certbot, dan NAT full-tunnel untuk
// fitur "terbitkan layanan laptop lewat domain". Sisa-sisanya dibersihkan di sini.
// Paket nginx/certbot/wireguard hanya dicopot kalau tidak ada yang lain memakainya.
//
// Akses per pengguna (lib/access.js): user Linux "tunnelku" yang hanya bisa login
// dengan sertifikat dari CA admin dan hanya boleh membuka jalur ke microsocks.
const { spawn } = require('child_process');
const os = require('os');
const { IFACE, ACCESS_USER, RE } = require('./store');
const { REMOTE_SOCKS_PORT, BYPASS_PORT } = require('./socks');

const expandHome = (p) => (p && p.startsWith('~') ? p.replace(/^~/, os.homedir()) : p);

// Semua nilai sudah divalidasi oleh store.validate() sebelum masuk ke sini.
// Catatan: ini template string JS, jadi setiap "${" milik bash harus ditulis "\${".
// caPub: public key CA admin ("ssh-ed25519 AAAA..."), atau kosong kalau belum ada.
function buildProvisionScript(cfg, { caPub = '' } = {}) {
  if (caPub && !/^ssh-ed25519 [A-Za-z0-9+/]+={0,2}$/.test(caPub)) throw new Error('Public key CA tidak valid.');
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

# ---------- 3. Akses per pengguna: user ${ACCESS_USER} + sertifikat SSH ----------
CA_PUB='${caPub}'
ACCESS_USER='${ACCESS_USER}'
if [ -n "$CA_PUB" ]; then
  log "Mengatur akses per pengguna (user $ACCESS_USER, login hanya dengan sertifikat dari CA admin)"
  if ! id "$ACCESS_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$ACCESS_USER"
  fi
  # "!" (terkunci) bisa membuat sshd menolak login kunci; "*" = tanpa password, tidak terkunci
  usermod -p '*' "$ACCESS_USER"
  install -d -o root -g root -m 755 /etc/tunnelku
  printf '%s tunnelku-ca\n' "$CA_PUB" > /etc/tunnelku/ca.pub
  chmod 644 /etc/tunnelku/ca.pub
  [ -f /etc/tunnelku/users.json ] || printf '%s\n' '{"v":1,"nextSerial":1,"revokedSerials":[],"users":{}}' > /etc/tunnelku/users.json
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
    PermitOpen 127.0.0.1:${REMOTE_SOCKS_PORT}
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
log "Selesai. VPS hanya menjalankan sslh (${BYPASS_PORT}) dan microsocks (127.0.0.1:${REMOTE_SOCKS_PORT})."
echo "TUNNELKU_VPN_OK"
`;
}

// Jalankan skrip bash di VPS sebagai user admin (Pengaturan → VPS) lewat SSH.
// onLine: dipanggil per baris stdout/stderr (untuk log). Hasil: { code, out }.
function sshRun(cfg, port, script, onLine) {
  return new Promise((resolve, reject) => {
    if (!cfg.vps.host) return reject(new Error('Isi dulu alamat VPS di Pengaturan.'));
    const remote = cfg.vps.sshUser === 'root' ? 'bash -s' : 'sudo -n bash -s';
    const args = [
      '-p', String(port),
      '-o', 'BatchMode=yes',
      '-o', 'StrictHostKeyChecking=accept-new',
      '-o', 'ConnectTimeout=15',
      '-o', 'ServerAliveInterval=15'
    ];
    if (cfg.vps.sshKey) args.push('-i', expandHome(cfg.vps.sshKey), '-o', 'IdentitiesOnly=yes');
    args.push(`${cfg.vps.sshUser}@${cfg.vps.host}`, remote);

    const p = spawn('ssh', args);
    let out = '';
    let err = '';
    const feed = (buf, isErr) => {
      const s = String(buf);
      if (isErr) err += s; else out += s;
      if (onLine) s.split('\n').filter((l) => l.trim()).forEach(onLine);
    };
    p.stdout.on('data', (b) => feed(b, false));
    p.stderr.on('data', (b) => feed(b, true));
    p.on('error', (e) => reject(new Error(`Tidak bisa menjalankan ssh: ${e.message}`)));
    p.on('close', (code) => resolve({ code, out, err }));
    p.stdin.end(script);
  });
}

// Port SSH biasa (mis. 22) sering diblokir jaringan kantor; coba lagi lewat 443
// (sslh). Itu cuma jalan kalau VPS sudah pernah disetup.
async function sshRunAnyPort(cfg, script, onLine, log) {
  const primary = Number(cfg.vps.sshPort);
  let r = await sshRun(cfg, primary, script, onLine);
  if (r.code === 255 && primary !== BYPASS_PORT) {
    if (log) log(`Port ${primary} gagal, coba lewat port ${BYPASS_PORT} (sslh)…`);
    r = await sshRun(cfg, BYPASS_PORT, script, onLine);
  }
  if (r.code === 255) {
    const e = new Error(`Koneksi SSH admin ke ${cfg.vps.host} gagal. Cek alamat, user, port, dan SSH key di Pengaturan.`);
    e.code = 255;
    throw e;
  }
  return r;
}

async function provision(cfg, log, opts = {}) {
  log(`SSH ke ${cfg.vps.sshUser}@${cfg.vps.host}:${cfg.vps.sshPort}…`);
  let ok = false;
  const onLine = (line) => { if (line.trim() === 'TUNNELKU_VPN_OK') ok = true; else log(line); };
  const r = await sshRunAnyPort(cfg, buildProvisionScript(cfg, opts), onLine, log);
  if (r.code !== 0 || !ok) throw new Error(`Setup VPS gagal (exit ${r.code}). Lihat tab Log.`);
}

// Untuk perintah pendek (daftar pengguna dll.): keluaran dikembalikan, bukan di-log.
async function runRemote(cfg, script) {
  const r = await sshRunAnyPort(cfg, script);
  if (r.code !== 0) {
    const msg = (r.err || r.out).trim().split('\n').slice(-3).join(' ');
    throw new Error(msg || `Perintah di VPS gagal (exit ${r.code}).`);
  }
  return r.out;
}

module.exports = { buildProvisionScript, provision, runRemote, expandHome };
