// Penyimpanan konfigurasi di ~/.tunnelku/config.json
const fs = require('fs');
const path = require('path');
const os = require('os');

// TUNNELKU_DIR hanya untuk tes, supaya tidak menyentuh pengaturan & kunci asli.
const DIR = process.env.TUNNELKU_DIR || path.join(os.homedir(), '.tunnelku');
const FILE = path.join(DIR, 'config.json');
const IFACE = 'wgku';                       // nama interface WireGuard di VPS
// User Linux di VPS yang dipakai semua pengguna VPN. Login hanya dengan sertifikat
// SSH dari CA admin (lib/access.js), dan cuma boleh membuka jalur ke microsocks.
const ACCESS_USER = 'tunnelku';

const DEFAULTS = {
  vps: { host: '', sshUser: 'root', sshPort: 22, sshKey: '~/.ssh/id_ed25519', wgPort: 51820 },
  tunnel: { serverIp: '10.8.0.1', clientIp: '10.8.0.2' },
  email: '',
  services: [{ domain: 'app.domainmu.com', port: 3000 }],
  keys: { privateKey: '', publicKey: '' },
  serverPublicKey: '',
  serverPublicIp: '',
  // Identitas pengguna laptop ini. Admin ditentukan oleh config/admins.json.
  account: { email: '' },
  browsingVpn: {
    // Domain yang justru TIDAK boleh lewat VPS, beserta subdomainnya: sistem
    // internal kantor harus tetap lewat jaringan kantor - lewat VPS biasanya
    // malah tidak terjangkau.
    bypassDomains: [],
    // Alamat yang juga TIDAK boleh lewat VPS tapi tidak bisa dikenali lewat nama:
    // aplikasi yang menyambung langsung ke IP tidak pernah menghasilkan query DNS,
    // jadi bypass berbasis domain (lihat splittunnel.go) tidak pernah terpicu.
    // Format: IPv4/panjang-prefix; IP telanjang dinormalkan jadi /32 di main.js.
    bypassCidrs: []
  },
  // Peer WireGuard kedua di VPS. Tidak dipakai aplikasi lagi (semua trafik lewat
  // TCP 443), tapi tetap ditulis ke konfigurasi VPS kalau kuncinya sudah pernah
  // dibuat, supaya setup VPS yang sudah jalan tidak berubah diam-diam.
  fullTunnel: {
    keys: { privateKey: '', publicKey: '' },
    clientIp: '10.8.0.3'
  }
};

const clone = (o) => JSON.parse(JSON.stringify(o));

function merge(base, extra) {
  const out = clone(base);
  for (const [k, v] of Object.entries(extra || {})) {
    if (v && typeof v === 'object' && !Array.isArray(v) && typeof out[k] === 'object' && !Array.isArray(out[k])) {
      out[k] = { ...out[k], ...v };
    } else if (v !== undefined) {
      out[k] = v;
    }
  }
  return out;
}

function load() {
  try { return merge(DEFAULTS, JSON.parse(fs.readFileSync(FILE, 'utf8'))); }
  catch { return clone(DEFAULTS); }
}

function save(cfg) {
  fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
  fs.writeFileSync(FILE, JSON.stringify(cfg, null, 2), { mode: 0o600 });
}

// ---------- Validasi (juga mencegah injeksi ke skrip VPS) ----------
const RE = {
  host: /^(?:(?:\d{1,3}\.){3}\d{1,3}|(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)$/i,
  domain: /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i,
  user: /^[a-z_][a-z0-9_.-]{0,31}$/i,
  ipv4: /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/,
  email: /^[^\s@'"`$\\]+@[^\s@'"`$\\]+\.[a-z]{2,}$/i,
  key: /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$/,
  path: /^[^'"`$\\\n]+$/,
  // IPv4 dengan panjang prefix, mis. "36.66.184.29/32" atau "36.66.184.0/24".
  cidr: /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\/(3[0-2]|[12]?\d)$/
};
const isPort = (p) => Number.isInteger(Number(p)) && Number(p) >= 1 && Number(p) <= 65535;
const subnet24 = (ip) => ip.split('.').slice(0, 3).join('.');

function validate(cfg) {
  const e = [];
  const { vps, tunnel } = cfg;
  if (!RE.user.test(vps.sshUser || '')) e.push('User SSH tidak valid.');
  if (vps.host && !RE.host.test(vps.host)) e.push('Alamat VPS (IP/domain) belum valid.');
  if (!isPort(vps.sshPort)) e.push('Port SSH harus 1–65535.');
  if (!isPort(vps.wgPort)) e.push('Port WireGuard harus 1–65535.');
  if (vps.sshKey && !RE.path.test(vps.sshKey)) e.push('Path SSH key mengandung karakter tidak diizinkan.');
  if (!RE.ipv4.test(tunnel.serverIp) || !RE.ipv4.test(tunnel.clientIp)) e.push('IP tunnel harus IPv4.');
  else if (subnet24(tunnel.serverIp) !== subnet24(tunnel.clientIp) || tunnel.serverIp === tunnel.clientIp)
    e.push('IP tunnel VPS dan laptop harus satu subnet /24 dan berbeda.');
  if (cfg.email && !RE.email.test(cfg.email)) e.push('Email tidak valid.');
  const seen = new Set();
  for (const s of cfg.services || []) {
    if (!RE.domain.test(s.domain || '')) e.push(`Domain "${s.domain}" tidak valid.`);
    if (!isPort(s.port)) e.push(`Port untuk ${s.domain} harus 1–65535.`);
    if (seen.has(s.domain)) e.push(`Domain ${s.domain} dobel.`);
    seen.add(s.domain);
  }
  const acc = cfg.account || {};
  if (acc.email && !RE.email.test(acc.email)) e.push('Email akun tidak valid.');
  for (const c of (cfg.browsingVpn || {}).bypassCidrs || []) {
    if (!RE.cidr.test(c)) e.push(`Alamat pengecualian "${c}" tidak valid (contoh: 36.66.184.29/32).`);
  }
  return e;
}

module.exports = { DIR, FILE, IFACE, ACCESS_USER, DEFAULTS, load, save, merge, validate, RE };
