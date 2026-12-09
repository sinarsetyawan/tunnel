// Akses VPN per email dengan sertifikat SSH (tanpa backend).
//
// Alur:
//   1. Pengguna masuk dengan email. Aplikasi membuat kunci khusus di laptopnya
//      (~/.tunnelku/access/<email>/id_tunnelku) dan menampilkan KODE PERMINTAAN
//      (email + public key) untuk dikirim ke admin.
//   2. Admin menempel kode itu di halaman Pengguna. Laptop admin memegang kunci CA
//      (~/.tunnelku/ca/tunnelku_ca) dan menandatangani sertifikat: Key ID = email,
//      principal = user Linux "tunnelku", masa berlaku N hari, serial unik.
//      Hasilnya KODE AKSES (sertifikat + alamat VPS) untuk dikirim balik.
//   3. Pengguna menempel kode akses; VPN tersambung sebagai user "tunnelku".
//
// VPS cukup mempercayai CA (TrustedUserCAKeys) dan membaca daftar cabut (KRL) -
// tidak perlu diubah setiap ada pengguna baru. Daftar pengguna disimpan di VPS
// (/etc/tunnelku/users.json) supaya tidak hilang kalau laptop admin rusak.
//
// Peran admin di aplikasi hanya tampilan. Kekuatan admin yang sebenarnya adalah
// memegang kunci CA dan akses root ke VPS, yang tidak dimiliki laptop pengguna.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');
const { DIR, ACCESS_USER, RE } = require('./store');

// Satu folder per email: beberapa akun bisa bergantian di laptop yang sama (mis. admin
// yang menguji akun pengguna) tanpa saling menghapus kunci & sertifikat.
const ACCESS_DIR = path.join(DIR, 'access');
const LEGACY_KEY = path.join(ACCESS_DIR, 'id_tunnelku');   // versi awal: satu kunci per laptop
const accountDir = (email) => path.join(ACCESS_DIR, normEmail(email).replace(/[^a-z0-9._@+-]/g, '_'));
const keyPath = (email) => path.join(accountDir(email), 'id_tunnelku');
const certPath = (email) => `${keyPath(email)}-cert.pub`;
const infoPath = (email) => path.join(accountDir(email), 'akses.json');   // tujuan VPN dari kode akses
const CA_DIR = path.join(DIR, 'ca');
const CA_KEY = path.join(CA_DIR, 'tunnelku_ca');
const REMOTE_DIR = '/etc/tunnelku';

const REQ_PREFIX = 'TKMINTA1:';
const CERT_PREFIX = 'TKAKSES1:';
const VALID_DAYS = [30, 90, 180, 365];
const RENEW_WARN_DAYS = 7;

const PUB_RE = /^ssh-ed25519 [A-Za-z0-9+/]+={0,2}$/;
const CERT_RE = /^ssh-ed25519-cert-v01@openssh\.com [A-Za-z0-9+/]+={0,2}$/;

// ---------- daftar admin (config/admins.json, tidak ikut git) ----------
// Format: { "admins": [ { "email": "...", "passwordHash": "scrypt$..." } ] }
// Hash dibuat dengan: npm run admin:password -- <email>
const ADMINS_FILE = path.join(__dirname, '..', 'config', 'admins.json');
function adminEntries() {
  try {
    const list = JSON.parse(fs.readFileSync(ADMINS_FILE, 'utf8')).admins;
    if (!Array.isArray(list)) return [];
    return list
      .map((e) => (typeof e === 'string' ? { email: e } : e || {}))
      .map((e) => ({ email: normEmail(e.email), passwordHash: String(e.passwordHash || '') }))
      .filter((e) => e.email);
  } catch { return []; }
}
const adminEmails = () => adminEntries().map((e) => e.email);
const normEmail = (e) => String(e || '').trim().toLowerCase();
const isAdmin = (email) => Boolean(email) && adminEmails().includes(normEmail(email));
const adminPasswordHash = (email) => (adminEntries().find((e) => e.email === normEmail(email)) || {}).passwordHash || '';

// Password pengguna biasa: ditetapkan sendiri saat pertama masuk di laptop ini,
// disimpan sebagai hash di folder akun email tersebut.
const passwordPath = (email) => path.join(accountDir(email), 'password.json');
function userPasswordHash(email) {
  try { return JSON.parse(fs.readFileSync(passwordPath(email), 'utf8')).hash || ''; } catch { return ''; }
}
function setUserPasswordHash(email, hash) {
  fs.mkdirSync(accountDir(email), { recursive: true, mode: 0o700 });
  fs.writeFileSync(passwordPath(email), JSON.stringify({ hash }), { mode: 0o600 });
}

// ---------- util ----------
function keygen(args, input) {
  return new Promise((resolve, reject) => {
    const p = execFile('ssh-keygen', args, (err, stdout, stderr) => {
      if (err) reject(new Error(`ssh-keygen gagal: ${(stderr || err.message).trim()}`));
      else resolve(stdout);
    });
    if (input !== undefined) p.stdin.end(input);
  });
}
async function withTmp(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tunnelku-akses-'));
  try { return await fn(dir); } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}
const b64url = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
function unb64url(code, prefix, what) {
  const s = String(code || '').replace(/\s+/g, '');
  if (!s.startsWith(prefix)) throw new Error(`Ini bukan ${what} TunnelKu (harus diawali ${prefix}).`);
  try { return JSON.parse(Buffer.from(s.slice(prefix.length), 'base64url').toString('utf8')); }
  catch { throw new Error(`${what[0].toUpperCase()}${what.slice(1)} rusak. Salin ulang selengkapnya.`); }
}
// Ambil "tipe base64" saja: komentar di public key bisa berisi apa pun.
const keyBody = (line) => String(line || '').trim().split(/\s+/).slice(0, 2).join(' ');

async function fingerprint(pubLine) {
  return withTmp(async (dir) => {
    const f = path.join(dir, 'k.pub');
    fs.writeFileSync(f, pubLine + '\n');
    const out = await keygen(['-l', '-f', f]);
    const m = out.match(/SHA256:[A-Za-z0-9+/]+/);
    if (!m) throw new Error('Tidak bisa membaca fingerprint kunci.');
    return m[0];
  });
}

// ssh-keygen -L: Key ID, serial, masa berlaku, fingerprint kunci di dalamnya.
async function certInfo(certLine) {
  return withTmp(async (dir) => {
    const f = path.join(dir, 'k-cert.pub');
    fs.writeFileSync(f, certLine + '\n');
    const out = await keygen(['-L', '-f', f]);
    const pick = (re) => (out.match(re) || [])[1];
    const valid = out.match(/Valid: from (\S+) to (\S+)/);
    const principals = (out.split(/Principals:/)[1] || '').split(/Critical Options:/)[0].trim().split(/\s+/).filter(Boolean);
    return {
      keyId: pick(/Key ID: "([^"]*)"/) || '',
      serial: Number(pick(/Serial: (\d+)/) || 0),
      keyFp: pick(/Public key: \S+ (SHA256:[A-Za-z0-9+/]+)/) || '',
      caFp: pick(/Signing CA: \S+ (SHA256:[A-Za-z0-9+/]+)/) || '',
      // ssh-keygen menulis waktu lokal tanpa zona; Date() membacanya sebagai lokal juga.
      validFrom: valid ? new Date(valid[1]).toISOString() : null,
      validTo: valid ? new Date(valid[2]).toISOString() : null,
      principals
    };
  });
}
const daysLeft = (iso) => (iso ? Math.floor((new Date(iso) - Date.now()) / 86400000) : null);

// ---------- sisi pengguna ----------
// Kunci versi awal (satu per laptop) dipindah ke folder email pemiliknya.
function migrateLegacy(email) {
  if (!fs.existsSync(LEGACY_KEY) || !fs.existsSync(`${LEGACY_KEY}.pub`)) return;
  const owner = fs.readFileSync(`${LEGACY_KEY}.pub`, 'utf8').trim().split(/\s+/)[2] || '';
  if (normEmail(owner) !== normEmail(email) || fs.existsSync(keyPath(email))) return;
  fs.mkdirSync(accountDir(email), { recursive: true, mode: 0o700 });
  for (const suf of ['', '.pub', '-cert.pub']) {
    if (fs.existsSync(LEGACY_KEY + suf)) fs.renameSync(LEGACY_KEY + suf, keyPath(email) + suf);
  }
}

async function ensureUserKey(email) {
  migrateLegacy(email);
  if (fs.existsSync(keyPath(email)) && fs.existsSync(`${keyPath(email)}.pub`)) return;
  fs.mkdirSync(accountDir(email), { recursive: true, mode: 0o700 });
  await keygen(['-q', '-t', 'ed25519', '-N', '', '-C', normEmail(email), '-f', keyPath(email)]);
  fs.chmodSync(keyPath(email), 0o600);
}
// Hapus kunci, sertifikat, dan tujuan VPN satu email dari laptop ini.
function removeUserKey(email) {
  if (email) fs.rmSync(accountDir(email), { recursive: true, force: true });
}
const userPub = (email) => {
  const f = `${keyPath(email)}.pub`;
  return email && fs.existsSync(f) ? keyBody(fs.readFileSync(f, 'utf8')) : '';
};
function readInfo(email) {
  try {
    const i = JSON.parse(fs.readFileSync(infoPath(email), 'utf8'));
    return RE.host.test(i.host || '') && RE.user.test(i.user || '') ? i : null;
  } catch { return null; }
}

function requestCode(email) {
  const pub = userPub(email);
  if (!pub) return '';
  return REQ_PREFIX + b64url({ email: normEmail(email), pub });
}

async function parseRequest(code) {
  const r = unb64url(code, REQ_PREFIX, 'kode permintaan');
  const email = normEmail(r.email);
  const pub = keyBody(r.pub);
  if (!RE.email.test(email)) throw new Error('Email di kode permintaan tidak valid.');
  if (!PUB_RE.test(pub)) throw new Error('Public key di kode permintaan tidak valid (harus ssh-ed25519).');
  return { email, pub, fp: await fingerprint(pub) };
}

// Pasang kode akses dari admin. Sertifikatnya harus untuk email & kunci laptop ini.
async function installAccess(code, accountEmail) {
  const b = unb64url(code, CERT_PREFIX, 'kode akses');
  const cert = keyBody(b.cert);
  if (!CERT_RE.test(cert)) throw new Error('Sertifikat di kode akses tidak valid.');
  if (normEmail(b.email) !== normEmail(accountEmail)) {
    throw new Error(`Kode akses ini untuk ${b.email}, bukan untuk ${accountEmail}.`);
  }
  if (!RE.host.test(b.host || '') || !Number.isInteger(b.port) || !RE.user.test(b.user || '')) {
    throw new Error('Alamat VPS di kode akses tidak valid.');
  }
  const pub = userPub(accountEmail);
  if (!pub) throw new Error('Kunci laptop ini belum ada. Masuk dulu dengan email.');
  const [info, myFp] = await Promise.all([certInfo(cert), fingerprint(pub)]);
  if (info.keyFp !== myFp) {
    throw new Error('Kode akses ini dibuat untuk kunci lain. Kirim ulang kode permintaan terbaru ke admin.');
  }
  if (info.validTo && new Date(info.validTo) <= new Date()) throw new Error('Kode akses ini sudah kedaluwarsa. Minta perpanjangan ke admin.');
  fs.writeFileSync(certPath(accountEmail), `${cert} ${normEmail(b.email)}\n`, { mode: 0o644 });
  fs.writeFileSync(infoPath(accountEmail), JSON.stringify({ host: b.host, port: b.port, user: b.user }), { mode: 0o600 });
  return { host: b.host, port: b.port, user: b.user, info };
}

// session.adminUnlocked: email admin yang sudah memasukkan password di sesi
// aplikasi ini. Fitur admin terkunci lagi setiap kali aplikasi dibuka ulang.
async function accountStatus(cfg, session = {}) {
  const email = normEmail(cfg.account && cfg.account.email);
  if (email) migrateLegacy(email);
  const out = {
    email,
    admin: isAdmin(email) && session.adminUnlocked === email,
    adminLocked: isAdmin(email) && session.adminUnlocked !== email,
    hasKey: Boolean(userPub(email)),
    requestCode: email ? requestCode(email) : '',
    cert: null,
    caFp: '',
    target: null
  };
  if (email && fs.existsSync(certPath(email))) {
    try {
      const info = await certInfo(keyBody(fs.readFileSync(certPath(email), 'utf8')));
      const left = daysLeft(info.validTo);
      out.cert = { ...info, daysLeft: left, expired: left !== null && left < 0, renewSoon: left !== null && left < RENEW_WARN_DAYS };
    } catch { /* sertifikat rusak: dianggap belum ada */ }
  }
  if (out.admin && fs.existsSync(`${CA_KEY}.pub`)) {
    try { out.caFp = await fingerprint(keyBody(fs.readFileSync(`${CA_KEY}.pub`, 'utf8'))); } catch { /* abaikan */ }
  }
  try { out.target = tunnelTarget(cfg, out); } catch { /* belum punya akses */ }
  return out;
}

// Ke mana & sebagai siapa SSH VPN tersambung.
//   - Punya sertifikat yang masih berlaku: user "tunnelku" + kunci akses email ini.
//   - Admin tanpa sertifikat: cadangan lama, akses root di Pengaturan.
function tunnelTarget(cfg, st) {
  const email = st && st.email;
  const cert = st ? st.cert : null;
  if (cert && !cert.expired && fs.existsSync(keyPath(email))) {
    const i = readInfo(email) || {};
    const host = i.host || cfg.vps.host;
    if (host) return { host, user: i.user || ACCESS_USER, key: keyPath(email), cert: certPath(email), via: 'sertifikat' };
  }
  if (st && st.admin && cfg.vps.host) {
    return { host: cfg.vps.host, user: cfg.vps.sshUser || 'root', key: cfg.vps.sshKey, cert: '', via: 'root' };
  }
  if (cert && cert.expired) throw new Error(`Akses ${email} sudah kedaluwarsa. Minta perpanjangan ke admin, lalu tempel kode akses baru di halaman Akun.`);
  if (!email) throw new Error('Masuk dulu dengan email di halaman Akun.');
  throw new Error('Belum punya akses VPN. Kirim kode permintaan di halaman Akun ke admin, lalu tempel kode akses balasannya.');
}

// ---------- sisi admin: CA ----------
async function ensureCa() {
  fs.mkdirSync(CA_DIR, { recursive: true, mode: 0o700 });
  if (!fs.existsSync(CA_KEY)) {
    await keygen(['-q', '-t', 'ed25519', '-N', '', '-C', 'tunnelku-ca', '-f', CA_KEY]);
    fs.chmodSync(CA_KEY, 0o600);
  }
  return keyBody(fs.readFileSync(`${CA_KEY}.pub`, 'utf8'));
}

async function signCert({ email, pub, serial, days }) {
  if (!fs.existsSync(CA_KEY)) throw new Error('Kunci CA belum ada. Jalankan "Setup VPS otomatis" dulu.');
  return withTmp(async (dir) => {
    const f = path.join(dir, 'user.pub');
    fs.writeFileSync(f, `${pub} ${email}\n`);
    await keygen([
      '-q', '-s', CA_KEY,
      '-I', email,                      // muncul di log sshd: "ID <email> (serial N)"
      '-n', ACCESS_USER,
      '-V', `-5m:+${days}d`,            // toleransi jam laptop yang sedikit maju
      '-z', String(serial),
      '-O', 'clear', '-O', 'permit-port-forwarding',
      f
    ]);
    return keyBody(fs.readFileSync(path.join(dir, 'user-cert.pub'), 'utf8'));
  });
}

const accessCode = ({ email, cert, host, port }) => CERT_PREFIX + b64url({ email, cert, host, port, user: ACCESS_USER });

// ---------- sisi admin: daftar pengguna (/etc/tunnelku/users.json) ----------
const emptyRegistry = () => ({ v: 1, nextSerial: 1, revokedSerials: [], users: {} });

function normalizeRegistry(r) {
  const out = { ...emptyRegistry(), ...(r && typeof r === 'object' ? r : {}) };
  out.users = out.users && typeof out.users === 'object' ? out.users : {};
  out.revokedSerials = Array.isArray(out.revokedSerials) ? out.revokedSerials.map(Number).filter(Number.isInteger) : [];
  out.nextSerial = Math.max(1, Number(out.nextSerial) || 1);
  return out;
}

function userView(u, lastSeen) {
  const latest = (u.certs || []).at(-1) || null;
  const left = latest ? daysLeft(latest.validTo) : null;
  let state = u.status;
  if (state === 'active' && left !== null && left < 0) state = 'expired';
  return {
    email: u.email,
    state,                          // invited | active | expired | revoked
    addedAt: u.addedAt || null,
    approvedAt: u.approvedAt || null,
    validTo: latest ? latest.validTo : null,
    daysLeft: left,
    serial: latest ? latest.serial : null,
    fp: u.fp || '',
    canRenew: Boolean(u.pub) && u.status !== 'revoked',
    lastSeen: lastSeen[u.email] || null
  };
}

// Daftar email yang sudah didaftarkan admin. Hanya email terdaftar yang boleh disetujui.
function addEmails(reg, emails) {
  const added = [];
  for (const raw of emails) {
    const email = normEmail(raw);
    if (!email) continue;
    if (!RE.email.test(email)) throw new Error(`Email "${raw}" tidak valid.`);
    const u = reg.users[email];
    if (u && u.status !== 'revoked') continue;
    reg.users[email] = { ...(u || {}), email, status: 'invited', addedAt: new Date().toISOString() };
    added.push(email);
  }
  return added;
}

async function approve(reg, { email, pub, fp }, days, vpsHost) {
  if (!VALID_DAYS.includes(Number(days))) throw new Error('Masa berlaku tidak valid.');
  const u = reg.users[email];
  if (!u) throw new Error(`${email} belum terdaftar. Tambahkan dulu emailnya di daftar pengguna.`);
  // Kunci baru untuk email yang sama (laptop baru / masuk ulang): sertifikat lama dicabut.
  if (u.pub && u.pub !== pub) revokeSerials(reg, u);
  const serial = reg.nextSerial++;
  const cert = await signCert({ email, pub, serial, days: Number(days) });
  const validTo = new Date(Date.now() + Number(days) * 86400000).toISOString();
  reg.users[email] = {
    ...u, email, pub, fp, status: 'active', approvedAt: new Date().toISOString(),
    certs: [...(u.certs || []), { serial, validTo, issuedAt: new Date().toISOString() }].slice(-20)
  };
  return accessCode({ email, cert, host: vpsHost, port: 443 });
}

function revokeSerials(reg, u) {
  for (const c of u.certs || []) if (!reg.revokedSerials.includes(c.serial)) reg.revokedSerials.push(c.serial);
}
function revoke(reg, email) {
  const u = reg.users[email];
  if (!u) throw new Error(`${email} tidak ada di daftar.`);
  revokeSerials(reg, u);
  u.status = 'revoked';
  u.revokedAt = new Date().toISOString();
}
function removeUser(reg, email) {
  const u = reg.users[email];
  if (!u) return;
  revokeSerials(reg, u);       // serialnya tetap di KRL walau emailnya dihapus
  delete reg.users[email];
}

// Isi berkas spesifikasi KRL (ssh-keygen -k): satu baris per serial yang dicabut.
const krlSpec = (reg) => reg.revokedSerials.map((s) => `serial: ${s}`).join('\n') + (reg.revokedSerials.length ? '\n' : '');

// "Accepted publickey for tunnelku ... ID <email> (serial N)" dari journalctl -o short-unix
function parseLastSeen(text) {
  const seen = {};
  for (const line of String(text || '').split('\n')) {
    const m = line.match(/^(\d+)(?:\.\d+)? .*Accepted publickey for \S+ .* ID (\S+) \(serial \d+\)/);
    if (!m) continue;
    const t = new Date(Number(m[1]) * 1000).toISOString();
    const email = normEmail(m[2]);
    if (!seen[email] || seen[email] < t) seen[email] = t;
  }
  return seen;
}

module.exports = {
  ACCESS_DIR, keyPath, certPath, CA_KEY, REMOTE_DIR, VALID_DAYS, REQ_PREFIX, CERT_PREFIX,
  adminEmails, isAdmin, adminPasswordHash, userPasswordHash, setUserPasswordHash, normEmail, keyBody, fingerprint, certInfo,
  ensureUserKey, removeUserKey, requestCode, parseRequest, installAccess, accountStatus, tunnelTarget,
  ensureCa, signCert, accessCode,
  emptyRegistry, normalizeRegistry, userView, addEmails, approve, revoke, removeUser, krlSpec, parseLastSeen
};
