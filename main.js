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
    const errs = store.validate(cfg);
    if (errs.length) throw new Error(errs.join('\n'));
    await vps.provision(cfg, log);
    log('VPS siap untuk VPN. Kembali ke Beranda lalu nyalakan.');
    return publicCfg();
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
      await tunSocksVpn.start(cfg, log);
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
