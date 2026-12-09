// Menjalankan & mengawasi helper Go `tunnelku-core` (WireGuard netstack)
const { spawn } = require('child_process');
const { EventEmitter } = require('events');
const fs = require('fs');
const path = require('path');

const GOARCH = { x64: 'amd64', arm64: 'arm64' };

function binaryPath() {
  const name = `tunnelku-core-${process.platform}-${GOARCH[process.arch] || process.arch}`;
  const candidates = [];
  if (process.resourcesPath) candidates.push(path.join(process.resourcesPath, 'tunnelku-core')); // aplikasi terpaket
  candidates.push(path.join(__dirname, '..', 'bin', name));                                         // mode pengembangan
  return candidates.find((p) => fs.existsSync(p)) || null;
}

class Core extends EventEmitter {
  constructor() {
    super();
    this.proc = null;
    this.wanted = false;     // pengguna ingin tunnel menyala
    this.cfg = null;
    this.status = null;
    this.listening = [];
    this.restarts = 0;
    this.restartTimer = null;
  }

  get running() { return Boolean(this.proc); }

  // Menyala sampai helper melapor "ready", atau gagal dengan pesannya
  start(cfg) {
    this.wanted = true;
    this.cfg = cfg;
    this.restarts = 0;
    this.hadReady = false;
    return this._spawn();
  }

  _spawn() {
    const bin = binaryPath();
    if (!bin) return Promise.reject(new Error('Helper tunnelku-core tidak ditemukan. Build dulu: cd core && ./build.sh'));

    return new Promise((resolve, reject) => {
      let settled = false;
      const settle = (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        err ? reject(err) : resolve();
      };
      const timer = setTimeout(() => settle(new Error('Helper tidak merespons dalam 15 detik.')), 15000);

      const p = spawn(bin, [], { stdio: ['pipe', 'pipe', 'pipe'] });
      this.proc = p;
      this.status = null;
      let buf = '';
      let lastFatal = '';

      p.stdout.on('data', (chunk) => {
        buf += chunk;
        let i;
        while ((i = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, i).trim();
          buf = buf.slice(i + 1);
          if (!line) continue;
          let ev;
          try { ev = JSON.parse(line); } catch { this.emit('log', line); continue; }
          if (ev.type === 'log') this.emit('log', ev.msg);
          else if (ev.type === 'ready') { this.listening = ev.listening || []; this.restarts = 0; this.hadReady = true; settle(); }
          else if (ev.type === 'status') { this.status = { ...ev, online: Boolean(ev.online), at: Date.now() }; this.emit('status', this.status); }
          else if (ev.type === 'fatal') { lastFatal = ev.msg; this.emit('log', `Gagal: ${ev.msg}`); } // dilaporkan saat proses keluar
        }
      });
      p.stderr.on('data', (d) => String(d).split('\n').filter(Boolean).forEach((l) => this.emit('log', l)));
      p.on('error', (err) => { this.proc = null; settle(new Error(`Helper tidak bisa dijalankan: ${err.message}`)); });
      p.on('exit', (code) => {
        this.proc = null;
        this.status = null;
        this.listening = [];
        settle(new Error(lastFatal || `Helper berhenti (kode ${code}).`));
        this.emit('exit', code);
        // Berhenti tanpa diminta (crash, WiFi putus saat mencari alamat VPS, dll.):
        // nyalakan ulang dengan jeda bertahap. Gagal di percobaan pertama = dilaporkan ke pengguna.
        if (this.wanted && (this.hadReady || !lastFatal)) {
          const delay = Math.min(30000, 2000 * 2 ** this.restarts++);
          this.emit('log', `Helper berhenti tiba-tiba, mencoba lagi dalam ${Math.round(delay / 1000)} detik…`);
          this.restartTimer = setTimeout(() => this.wanted && this._spawn().catch(() => {}), delay);
        }
      });

      // Konfigurasi (termasuk kunci privat) lewat stdin, bukan argumen
      p.stdin.write(JSON.stringify(this.cfg) + '\n');
    });
  }

  stop() {
    this.wanted = false;
    clearTimeout(this.restartTimer);
    const p = this.proc;
    if (!p) return Promise.resolve();
    return new Promise((resolve) => {
      const kill = setTimeout(() => p.kill('SIGKILL'), 4000);
      p.once('exit', () => { clearTimeout(kill); resolve(); });
      try { p.stdin.end(JSON.stringify({ cmd: 'stop' }) + '\n'); } catch { p.kill('SIGTERM'); }
    });
  }
}

module.exports = { Core, binaryPath };
