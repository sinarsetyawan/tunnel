// TunnelKu: proses utama Electron
const { app, BrowserWindow, ipcMain, shell, clipboard } = require('electron');
const path = require('path');
const fs = require('fs');
const store = require('./lib/store');
const wg = require('./lib/wg');
const vps = require('./lib/vps');
const sys = require('./lib/system');
const { Core, binaryPath } = require('./lib/core');
const { killStray } = require('./lib/socks');
const priv = require('./lib/privileged');
const access = require('./lib/access');
const users = require('./lib/users');
const { hashPassword, verifyPassword } = require('./lib/password');
const { TunSocksVpn, recoverStaleState: recoverStaleTunSocks } = require('./lib/tunSocksVpn');

let win = null;
let cfg = store.load();
let busy = false;
let vpnBusy = false;
const logs = [];
const core = new Core();
const tunSocksVpn = new TunSocksVpn();

const LOG_FILE = path.join(store.DIR, 'history.log');
const LOG_FILE_MAX_BYTES = 2 * 1024 * 1024;

function appendLogFile(line) {
  try {
    fs.mkdirSync(store.DIR, { recursive: true, mode: 0o700 });
    fs.appendFileSync(LOG_FILE, line + '\n');
    const { size } = fs.statSync(LOG_FILE);
    if (size > LOG_FILE_MAX_BYTES) {
      const tail = fs.readFileSync(LOG_FILE, 'utf8').split('\n').slice(-2000).join('\n');
      fs.writeFileSync(LOG_FILE, tail);
    }
  } catch { /* history log tidak kritis, abaikan kalau gagal tulis */ }
}

function log(msg) {
  const line = `${new Date().toLocaleTimeString('id-ID')}  ${msg}`;
  logs.push(line);
  if (logs.length > 2000) logs.shift();
  if (win && !win.isDestroyed()) win.webContents.send('log', line);
  appendLogFile(`${new Date().toISOString()}  ${msg}`);
}
core.on('log', log);

// Kunci privat tidak pernah dikirim ke tampilan
const publicCfg = () => ({ ...cfg, keys: { publicKey: cfg.keys.publicKey } });

function ensureKeys() {
  if (!cfg.keys.privateKey) {
    cfg.keys = wg.generateKeyPair();
    store.save(cfg);
    log('Kunci WireGuard laptop dibuat.');
  }
}

// Email admin yang sudah memasukkan password di sesi ini (tidak disimpan ke disk).
let adminUnlocked = '';
const acct = () => access.accountStatus(cfg, { adminUnlocked });

function requireAdmin() {
  const e = access.normEmail(cfg.account.email);
  if (!access.isAdmin(e)) throw new Error('Hanya admin yang bisa melakukan ini.');
  if (adminUnlocked !== e) throw new Error('Masukkan password admin dulu di halaman Akun.');
}

// Salah password berkali-kali = jeda, supaya tidak bisa ditebak dengan mencoba terus.
const MAX_TRIES = 5;
const LOCK_MS = 30000;
const failures = new Map();   // email -> { count, until }
function failed(email) {
  const f = failures.get(email) || { count: 0, until: 0 };
  f.count += 1;
  if (f.count >= MAX_TRIES) { f.until = Date.now() + LOCK_MS; f.count = 0; }
  failures.set(email, f);
  const left = f.until > Date.now() ? '' : ` (sisa ${MAX_TRIES - f.count} percobaan sebelum jeda)`;
  throw new Error(`Password salah.${left}`);
}

// Admin: dicocokkan dengan hash di config/admins.json.
// Pengguna: password ditetapkan saat pertama masuk di laptop ini (wajib diulang
// sekali di kolom konfirmasi), lalu wajib setiap masuk.
function checkPassword(email, password, confirm) {
  const f = failures.get(email);
  if (f && f.until > Date.now()) {
    throw new Error(`Terlalu banyak salah password. Coba lagi dalam ${Math.ceil((f.until - Date.now()) / 1000)} detik.`);
  }
  if (access.isAdmin(email)) {
    const h = access.adminPasswordHash(email);
    if (!h) throw new Error(`Password admin untuk ${email} belum diatur. Jalankan: npm run admin:password -- ${email}`);
    if (!verifyPassword(password, h)) failed(email);
  } else {
    const h = access.userPasswordHash(email);
    if (!h) {
      if (password !== confirm) throw new Error('Kedua password tidak sama. Ketik ulang.');
      access.setUserPasswordHash(email, hashPassword(password));
    } else if (!verifyPassword(password, h)) failed(email);
  }
  failures.delete(email);
}

async function guard(fn) {
  if (busy) throw new Error('Masih ada proses berjalan, tunggu sebentar.');
  busy = true;
  try { return await fn(); } finally { busy = false; }
}

async function guardVpn(fn) {
  if (vpnBusy) throw new Error('Browsing lewat VPS sedang diproses, tunggu sebentar.');
  vpnBusy = true;
  try { return await fn(); } finally { vpnBusy = false; }
}

function coreConfig() {
  return {
    privateKey: cfg.keys.privateKey,
    serverPublicKey: cfg.serverPublicKey,
    endpoint: `${cfg.vps.host}:${cfg.vps.wgPort}`,
    clientIp: cfg.tunnel.clientIp,
    serverIp: cfg.tunnel.serverIp,
    services: cfg.services
  };
}

async function connect() {
  const errs = store.validate(cfg);
  if (errs.length) throw new Error(errs.join('\n'));
  ensureKeys();
  if (!cfg.serverPublicKey) throw new Error('Public key VPS belum ada. Jalankan "Setup VPS otomatis" atau tempel public key VPS di Pengaturan.');
  if (core.running) await core.stop();
  log(`Menyambungkan ke ${cfg.vps.host}:${cfg.vps.wgPort}…`);
  try {
    await core.start(coreConfig());
  } catch (e) {
    await core.stop();
    throw e;
  }
  log(`Tunnel jalan. Port diteruskan: ${core.listening.join(', ') || '-'}`);
}

async function disconnect() {
  log('Memutus tunnel…');
  await core.stop();
  log('Tunnel terputus.');
}

async function restartIfRunning(reason) {
  if (!core.running && !core.wanted) return;
  log(`${reason} Menyambungkan ulang…`);
  await connect();
}

async function status() {
  const s = core.status;
  const services = await Promise.all(cfg.services.map(async (svc) => ({ ...svc, localUp: await sys.checkPort(svc.port) })));
  return {
    running: core.running,
    wanted: core.wanted,
    online: Boolean(s && s.online),
    peer: s ? { handshake: s.handshake || 0, rx: s.rx || 0, tx: s.tx || 0, endpoint: s.endpoint || '', activeConns: s.activeConns || 0 } : null,
    rttMs: s && typeof s.rttMs === 'number' ? s.rttMs : null,
    services,
    lan: sys.lanIps(),
    coreFound: Boolean(binaryPath()),
    configured: Boolean(cfg.vps.host && cfg.serverPublicKey),
    busy
  };
}

function registerIpc() {
  ipcMain.handle('state:get', () => ({ config: publicCfg(), logs, platform: process.platform, configDir: store.DIR }));
  ipcMain.handle('status:get', () => status());

  ipcMain.handle('config:save', (_e, patch) => guard(async () => {
    const next = store.merge(cfg, patch);
    next.keys = cfg.keys;                         // tidak bisa diubah dari tampilan
    next.account = cfg.account;                   // lewat account:login / account:logout
    next.serverPublicKey = typeof patch.serverPublicKey === 'string' ? patch.serverPublicKey.trim() : cfg.serverPublicKey;
    next.services = (next.services || []).map((s) => ({ domain: String(s.domain).trim().toLowerCase(), port: Number(s.port) }));
    next.vps.sshPort = Number(next.vps.sshPort);
    next.vps.wgPort = Number(next.vps.wgPort);
    // "*.contoh.com" dan "contoh.com" sama saja: keduanya mencakup seluruh subdomain.
    next.browsingVpn.bypassDomains = (next.browsingVpn.bypassDomains || [])
      .map((d) => String(d).trim().toLowerCase().replace(/^\*\./, '').replace(/^\.|\.$/g, ''))
      .filter((d, i, a) => d && store.RE.domain.test(d) && a.indexOf(d) === i);
    // IP telanjang berarti satu alamat persis; dilengkapi /32 supaya bentuknya
    // seragam dengan yang dikirim ke helper sebagai rute pengecualian.
    next.browsingVpn.bypassCidrs = (next.browsingVpn.bypassCidrs || [])
      .map((c) => String(c).trim())
      .map((c) => (store.RE.ipv4.test(c) ? `${c}/32` : c))
      .filter((c, i, a) => c && a.indexOf(c) === i);
    const errs = store.validate(next);
    if (next.serverPublicKey && !store.RE.key.test(next.serverPublicKey)) errs.push('Public key VPS tidak valid (44 karakter base64, diakhiri "=").');
    if (errs.length) throw new Error(errs.join('\n'));
    const changed = JSON.stringify(coreConfigOf(cfg)) !== JSON.stringify(coreConfigOf(next));
    cfg = next;
    store.save(cfg);
    log('Pengaturan disimpan.');
    if (changed) await restartIfRunning('Pengaturan tunnel berubah.');
    return publicCfg();
  }));

  ipcMain.handle('tunnel:connect', () => guard(connect));
  ipcMain.handle('tunnel:disconnect', () => guard(disconnect));

  ipcMain.handle('vps:provision', () => guard(async () => {
    requireAdmin();
    const errs = store.validate(cfg);
    if (!cfg.vps.host) errs.push('Isi dulu alamat VPS.');
    if (errs.length) throw new Error(errs.join('\n'));
    // Kunci CA dibuat sekali di laptop admin; VPS hanya menerima public key-nya.
    const caPub = await access.ensureCa();
    await vps.provision(cfg, log, { caPub });
    log('VPS siap untuk VPN. Setujui akses laptop ini di halaman Akun, lalu nyalakan dari Beranda.');
    return publicCfg();
  }));

  // ---------- akun (semua pengguna) ----------
  ipcMain.handle('account:status', () => acct());
  // Untuk form Masuk: email ini sudah punya password di laptop ini? (kalau belum,
  // kolom "Ulangi password" ditampilkan)
  ipcMain.handle('account:check', (_e, email) => {
    const e = access.normEmail(email);
    return { admin: access.isAdmin(e), hasPassword: access.isAdmin(e) || Boolean(access.userPasswordHash(e)) };
  });
  ipcMain.handle('account:login', (_e, email, password, confirm) => guard(async () => {
    const e = access.normEmail(email);
    if (!store.RE.email.test(e)) throw new Error('Email tidak valid.');
    if (tunSocksVpn.running || tunSocksVpn.wanted) throw new Error('Matikan VPN dulu sebelum ganti akun.');
    checkPassword(e, password, confirm);
    await access.ensureUserKey(e);   // kunci lama email ini dipakai lagi kalau sudah ada
    cfg.account = { email: e };
    adminUnlocked = access.isAdmin(e) ? e : '';
    store.save(cfg);
    log(`Masuk sebagai ${e}${access.isAdmin(e) ? ' (admin)' : ''}.`);
    return acct();
  }));
  // Admin yang masih masuk dari sesi sebelumnya: buka fitur admin dengan password.
  ipcMain.handle('account:unlock', (_e, password) => guard(async () => {
    const e = access.normEmail(cfg.account.email);
    if (!access.isAdmin(e)) throw new Error('Akun ini bukan admin.');
    checkPassword(e, password, password);
    adminUnlocked = e;
    log(`Fitur admin dibuka untuk ${e}.`);
    return acct();
  }));
  // Lupa password (pengguna biasa): hapus password BESERTA kunci & sertifikat email
  // itu di laptop ini. Kalau cuma password yang dihapus, siapa pun di depan laptop
  // bisa meresetnya lalu memakai VPN atas nama orang lain - jadi wajib disetujui
  // admin lagi.
  ipcMain.handle('account:forgot', (_e, email) => guard(async () => {
    const e = access.normEmail(email);
    if (!store.RE.email.test(e)) throw new Error('Isi email dulu.');
    if (access.isAdmin(e)) throw new Error(`Password admin diatur ulang di Terminal: npm run admin:password -- ${e}`);
    if (access.normEmail(cfg.account.email) === e) {
      if (tunSocksVpn.running || tunSocksVpn.wanted) await tunSocksVpn.stop(log);
      cfg.account = { email: '' };
      store.save(cfg);
    }
    access.removeUserKey(e);
    failures.delete(e);
    log(`Lupa password: data ${e} di laptop ini dihapus. Masuk lagi dengan password baru, lalu minta persetujuan ulang ke admin.`);
    return acct();
  }));

  // forget=false: cuma ganti akun; kunci & kode akses email ini tetap di laptop, jadi
  // bisa masuk lagi tanpa persetujuan ulang. forget=true: hapus semuanya.
  ipcMain.handle('account:logout', (_e, forget) => guard(async () => {
    if (tunSocksVpn.running || tunSocksVpn.wanted) await tunSocksVpn.stop(log);
    const e = cfg.account.email;
    if (forget) access.removeUserKey(e);
    log(forget ? `Akun ${e} dihapus dari laptop ini (kunci & kode akses).` : `Keluar dari ${e || 'akun'}.`);
    cfg.account = { email: '' };
    adminUnlocked = '';
    store.save(cfg);
    return acct();
  }));
  ipcMain.handle('account:install', (_e, code) => guard(async () => {
    const r = await access.installAccess(code, cfg.account.email);
    log(`Kode akses terpasang untuk ${cfg.account.email}: berlaku sampai ${new Date(r.info.validTo).toLocaleDateString('id-ID')} (serial ${r.info.serial}).`);
    return acct();
  }));

  // ---------- pengguna (khusus admin) ----------
  // Peran admin dicek juga di sini, bukan cuma di tampilan.
  const adminOp = (fn) => guard(async () => { requireAdmin(); return fn(); });
  const listUsers = async () => {
    const [{ reg, remoteCa, lastSeen }, localCa] = await Promise.all([users.load(cfg), access.ensureCa()]);
    return {
      users: Object.values(reg.users).map((u) => access.userView(u, lastSeen)).sort((a, b) => a.email.localeCompare(b.email)),
      caMismatch: remoteCa !== localCa,
      validDays: access.VALID_DAYS
    };
  };
  // signs=true: operasi yang menandatangani sertifikat. CA di laptop ini harus sama
  // dengan yang dipercaya VPS; kalau tidak (mis. admin di laptop kedua yang belum
  // punya salinan CA), sertifikatnya pasti ditolak VPS - lebih baik gagal di sini.
  const mutate = async (fn, opts = {}) => {
    const { reg, remoteCa } = await users.load(cfg);
    if (opts.signs && remoteCa !== await access.ensureCa()) {
      throw new Error('Kunci CA di laptop ini berbeda dengan yang dipercaya VPS. Salin folder ~/.tunnelku/ca dari laptop admin utama, atau jalankan Setup VPS lagi (semua pengguna lalu perlu kode akses baru).');
    }
    const result = await fn(reg);
    await users.save(cfg, reg, opts);
    return result;
  };
  ipcMain.handle('users:list', () => adminOp(listUsers));
  ipcMain.handle('users:add', (_e, emails) => adminOp(async () => {
    const added = await mutate((reg) => access.addEmails(reg, String(emails || '').split(/[\s,;]+/)));
    if (added.length) log(`Email didaftarkan: ${added.join(', ')}.`);
    return { ...(await listUsers()), added };
  }));
  ipcMain.handle('users:approve', (_e, code, days) => adminOp(async () => {
    const req = await access.parseRequest(code);
    const accessCode = await mutate((reg) => access.approve(reg, req, days, cfg.vps.host), { signs: true });
    log(`Akses disetujui: ${req.email}, ${days} hari (kunci ${req.fp}).`);
    return { ...(await listUsers()), email: req.email, accessCode };
  }));
  ipcMain.handle('users:renew', (_e, email, days) => adminOp(async () => {
    const accessCode = await mutate((reg) => {
      const u = reg.users[access.normEmail(email)];
      if (!u || !u.pub) throw new Error('Pengguna ini belum pernah disetujui; minta kode permintaannya.');
      return access.approve(reg, { email: u.email, pub: u.pub, fp: u.fp }, days, cfg.vps.host);
    }, { signs: true });
    log(`Akses diperpanjang: ${email}, ${days} hari.`);
    return { ...(await listUsers()), email: access.normEmail(email), accessCode };
  }));
  ipcMain.handle('users:revoke', (_e, email) => adminOp(async () => {
    await mutate((reg) => access.revoke(reg, access.normEmail(email)), { kick: true });
    log(`Akses dicabut: ${email}. Sesi VPN yang sedang jalan diputus; pengguna lain tersambung ulang otomatis.`);
    return listUsers();
  }));
  ipcMain.handle('users:remove', (_e, email) => adminOp(async () => {
    await mutate((reg) => access.removeUser(reg, access.normEmail(email)), { kick: true });
    log(`Pengguna dihapus dari daftar: ${email}.`);
    return listUsers();
  }));
  // Admin menyetujui laptopnya sendiri dalam satu klik (tanpa salin-tempel kode).
  ipcMain.handle('users:approveSelf', (_e, days) => adminOp(async () => {
    const st = await acct();
    if (!st.requestCode) throw new Error('Masuk dulu dengan email di halaman Akun.');
    const req = await access.parseRequest(st.requestCode);
    const accessCode = await mutate((reg) => {
      access.addEmails(reg, [req.email]);
      return access.approve(reg, req, days, cfg.vps.host);
    }, { signs: true });
    await access.installAccess(accessCode, cfg.account.email);
    log(`Akses laptop ini disetujui & dipasang: ${req.email}, ${days} hari.`);
    return acct();
  }));

  ipcMain.handle('keys:regenerate', () => guard(async () => {
    cfg.keys = wg.generateKeyPair();
    store.save(cfg);
    log('Kunci laptop dibuat ulang. Jalankan "Setup VPS" (atau ganti PublicKey di VPS) agar VPS mengenali kunci baru.');
    if (core.running) await disconnect();
    return publicCfg();
  }));

  // Akses admin sekali pasang (lihat lib/privileged.js): tanpa ini tiap nyala/mati
  // memunculkan dialog password sistem.
  ipcMain.handle('privileged:status', () => priv.status());
  ipcMain.handle('privileged:install', () => guardVpn(() => priv.install(log)));
  ipcMain.handle('privileged:uninstall', () => guardVpn(async () => {
    if (tunSocksVpn.running) await tunSocksVpn.stop(log);
    return priv.uninstall(log);
  }));
  ipcMain.handle('privileged:command', () => priv.manualCommand());

  ipcMain.handle('tunsocks:start', () => guardVpn(async () => {
    try {
      const target = access.tunnelTarget(cfg, await acct());
      if (target.via === 'root') log('Belum ada sertifikat untuk laptop ini: memakai akses root admin dari Pengaturan.');
      await tunSocksVpn.start(cfg, log, target);
    } catch (e) {
      // Toast di UI cuma tampil beberapa detik; catat juga di log supaya penyebabnya
      // tetap bisa dibaca belakangan.
      log(`Gagal menyalakan full-tunnel: ${e.message}`);
      throw e;
    }
    return { running: true };
  }));
  ipcMain.handle('tunsocks:stop', () => guardVpn(async () => {
    await tunSocksVpn.stop(log);
    return { running: false };
  }));
  // Status mode TCP ikut membawa laporan terakhir dari helper, supaya Beranda bisa
  // menampilkan kondisi jalur yang sebenarnya (bukan cuma "proses masih hidup").
  ipcMain.handle('tunsocks:status', () => {
    const s = tunSocksVpn.status;
    return {
      running: tunSocksVpn.running,
      wanted: tunSocksVpn.wanted,
      busy: vpnBusy,
      iface: tunSocksVpn.iface || '',
      online: Boolean(s && s.online),
      socksDown: (s && s.socksDown) || 0,
      activeConns: (s && s.activeConns) || 0,
      // Helper memakai ulang kolom rx/tx event status untuk mode ini:
      // rx = koneksi yang berhasil dibuka, tx = yang gagal (lihat RunTunSocks).
      openedConns: (s && s.rx) || 0,
      failedConns: (s && s.tx) || 0
    };
  });

  ipcMain.handle('open:url', (_e, url) => {
    if (/^https?:\/\//.test(url)) shell.openExternal(url);
  });
  ipcMain.handle('clipboard:copy', (_e, text) => clipboard.writeText(String(text)));
}

// Bagian konfigurasi yang hanya dibaca helper saat start: kalau berubah, tunnel
// yang sedang jalan harus dinyalakan ulang supaya perubahannya benar-benar
// berlaku - termasuk daftar pengecualian, yang jadi rute saat helper start.
const coreConfigOf = (c) => [c.vps.host, c.vps.wgPort, c.tunnel.clientIp, c.tunnel.serverIp, c.services, c.serverPublicKey, c.browsingVpn];

function createWindow() {
  win = new BrowserWindow({
    width: 1000,
    height: 720,
    minWidth: 860,
    minHeight: 620,
    title: 'TunnelKu',
    titleBarStyle: process.platform === 'darwin' ? 'hiddenInset' : 'default',
    icon: path.join(__dirname, 'build', 'icon.png'),
    backgroundColor: '#f6f7f9',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true
    }
  });
  win.loadFile(path.join(__dirname, 'renderer', 'index.html'));
}

app.whenReady().then(() => {
  // Opsi `icon` di BrowserWindow tidak dipakai Dock macOS. Aplikasi terpaket memakai
  // build/icon.icns; saat `npm start` Dock menampilkan ikon Electron kalau tidak diset.
  if (process.platform === 'darwin' && app.dock && !app.isPackaged) app.dock.setIcon(path.join(__dirname, 'build', 'icon.png'));
  killStray().catch(() => {});
  recoverStaleTunSocks(log).catch(() => {});
  registerIpc();
  createWindow();
  app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
});

// Di macOS jendela boleh ditutup, tunnel tetap jalan selama aplikasi belum di-Quit
app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });

let quitting = false;
app.on('before-quit', (e) => {
  if (quitting || (!core.running && !tunSocksVpn.running)) return;
  e.preventDefault();
  quitting = true;
  Promise.all([core.stop(), tunSocksVpn.stop(log)]).finally(() => app.quit());
});
