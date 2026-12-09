// Satu-satunya jalur TunnelKu: semua trafik laptop lewat VPS di atas TCP 443, jadi
// tetap jalan di jaringan yang memblokir UDP (WireGuard mustahil dipakai di sana).
//
// Dua lapis:
//   1. SSH ke VPS lewat TCP 443 (sslh) -> membuka SOCKS lokal. Tanpa hak admin.
//   2. Helper tunnelku-core mode "tunsocks" dengan hak admin: membuat interface
//      utun asli, mengarahkan seluruh trafik ke situ, lalu menyalurkan tiap
//      koneksi lewat SOCKS di langkah 1.
//
// Karena ditangkap di level interface, SEMUA aplikasi ikut - bukan cuma yang
// mengikuti pengaturan proxy sistem.
//
// Helper dijalankan lewat `sudo -n` memakai aturan sekali-pasang di lib/privileged.js,
// jadi tidak ada dialog password tiap nyala/mati. Komunikasinya pipa stdin/stdout
// biasa: menutup stdin = helper membongkar routing sendiri lalu keluar. Itu juga
// yang membuat routing tidak pernah tertinggal kalau aplikasi ditutup atau crash.
const fs = require('fs');
const os = require('os');
const path = require('path');
const dns = require('dns').promises;
const { spawn } = require('child_process');
const { EventEmitter } = require('events');
const { expandHome } = require('./vps');
const { activeServiceName } = require('./system');
const { SOCKS_PORT, REMOTE_SOCKS_PORT, BYPASS_PORT, socksHealthy } = require('./socks');
const priv = require('./privileged');

const STATE_FILE = path.join(os.homedir(), '.tunnelku', 'tunsocks.state.json');
const TUN_IP = '10.9.0.2';

// Jaringan yang TIDAK boleh lewat tunnel. Daftar ini selalu dikirim lengkap:
// helper memakai bawaannya sendiri HANYA kalau kolomnya kosong, dan begitu diisi,
// isinya MENGGANTI bawaan itu (lihat defaultBypassCIDRs di core/tun2socks.go).
// Tanpa rentang privat di bawah, jaringan kantor/printer/NAS ikut masuk tunnel.
// test/selftest.js menjaga daftar ini tetap sama dengan yang di helper.
const PRIVATE_CIDRS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10'];

// Jeda antar percobaan sambung ulang SSH. Jumlah percobaannya sengaja sedikit:
// selama tunnel belum pulih laptop tidak punya internet, dan helper akan menyerah
// sendiri (maxSocksDown di core/tun2socks.go) kalau kita terlalu lama mencoba.
const RECONNECT_DELAYS = [1000, 2000, 4000, 8000];
// Berapa kali berturut-turut uji kesehatan di helper boleh gagal sebelum proses ssh
// yang menggantung dibunuh paksa. Satu hitungan = satu uji kesehatan (lihat
// socksProbeEvery di core/tun2socks.go), jadi 2 berarti jalur sudah bermasalah
// sekitar 20-30 detik, bukan sekadar satu kali meleset saat jalur lagi sibuk.
const STALL_TICKS = 2;
// Angka socksDown di helper baru turun setelah uji kesehatan berikutnya berhasil,
// sementara status dikirim jauh lebih sering. Tanpa jeda ini, satu kali mampet akan
// membunuh ssh berkali-kali berturut-turut - termasuk ssh baru yang baru saja
// tersambung - sehingga aplikasi malah terjebak putus-sambung sendiri.
const STALL_KILL_COOLDOWN_MS = 30000;

const readState = () => { try { return JSON.parse(fs.readFileSync(STATE_FILE, 'utf8')); } catch { return null; } };
const clearState = () => fs.unlink(STATE_FILE, () => {});
function writeState(s) {
  fs.mkdirSync(path.dirname(STATE_FILE), { recursive: true, mode: 0o700 });
  fs.writeFileSync(STATE_FILE, JSON.stringify(s));
}

// Dipanggil saat aplikasi start: kalau ada state tertinggal, sesi sebelumnya mati
// tanpa sempat membongkar routing (force quit, listrik mati). Normalnya tidak
// pernah kejadian, karena helper membongkar sendiri begitu pipanya tertutup.
async function recoverStaleState(log) {
  const st = readState();
  if (!st) return;
  log('Sesi sebelumnya tidak berhenti dengan rapi, membersihkan sisa pengaturan jaringan…');
  try {
    await priv.cleanup(st, log);
  } catch (e) {
    log(`Gagal membersihkan sisa pengaturan jaringan: ${e.message}. Kalau internet tersendat, set DNS & jaringan macOS ke otomatis secara manual.`);
  } finally {
    clearState();
  }
}

class TunSocksVpn extends EventEmitter {
  constructor() {
    super();
    this.wanted = false;
    this.ssh = null;
    this.core = null;       // proses `sudo tunnelku-core`
    this.corePid = null;    // PID helper sesungguhnya (bukan PID sudo)
    this.iface = null;
    this.status = null;
    this.lastStallKill = 0;
    this.log = () => {};
  }

  get running() { return Boolean(this.core); }

  // target: { host, user, key, cert, via } dari access.tunnelTarget() - ke mana dan
  // sebagai siapa SSH tersambung (sertifikat per email, atau root milik admin).
  async start(cfg, log, target) {
    if (this.wanted) return;
    this.wanted = true;
    this.log = log;
    this.cfg = cfg; // disimpan supaya SSH bisa disambung ulang tanpa campur tangan UI
    this.target = target;
    try {
      const st = await priv.status();
      if (!st.ready) {
        throw new Error(st.installed && !st.upToDate
          ? 'Helper versi baru belum dipasang. Buka Pengaturan → Izin sistem macOS, lalu klik "Pasang ulang".'
          : 'Izin sistem macOS belum dipasang. Buka Pengaturan → Izin sistem macOS, lalu klik "Pasang (sekali saja)".');
      }
      await this._startSsh();
      await this._startCore(cfg);
      this.log(`Full-tunnel aktif di ${this.iface || 'utun'}: semua trafik laptop lewat ${target.host}.`);
    } catch (e) {
      this.wanted = false;
      await this._cleanup().catch(() => {});
      throw e;
    }
  }

  // Lapis 1: SSH -L yang membuka SOCKS lokal (tanpa hak admin)
  _startSsh() {
    const t = this.target;
    return new Promise((resolve, reject) => {
      if (!t || !t.host) return reject(new Error('Alamat VPS belum ada.'));
      const args = [
        '-p', String(BYPASS_PORT),
        '-L', `${SOCKS_PORT}:127.0.0.1:${REMOTE_SOCKS_PORT}`, '-N',
        '-o', 'BatchMode=yes',
        '-o', 'ExitOnForwardFailure=yes',
        '-o', 'StrictHostKeyChecking=accept-new',
        '-o', 'ConnectTimeout=10',
        '-o', 'ServerAliveInterval=5',
        '-o', 'ServerAliveCountMax=6',
        '-o', 'TCPKeepAlive=yes',
        // Bawaan ssh menandai paket sebagai "lowdelay". Sebagian jaringan kantor
        // memperlakukan tanda itu secara khusus (antrean kecil, lebih gampang
        // didrop), padahal jalur ini mengangkut seluruh trafik laptop.
        '-o', 'IPQoS=throughput'
      ];
      const key = expandHome(t.key);
      // IdentitiesOnly: jangan coba kunci lain dari ssh-agent dulu - sshd memutus
      // setelah beberapa kunci salah (MaxAuthTries) sebelum sertifikatnya dicoba.
      if (key) args.push('-i', key, '-o', 'IdentitiesOnly=yes');
      if (t.cert) args.push('-o', `CertificateFile=${t.cert}`);
      args.push(`${t.user}@${t.host}`);

      const p = spawn('ssh', args);
      this.ssh = p;
      let settled = false;
      p.stderr.on('data', (d) => this.log(String(d).trim()));
      p.on('error', (err) => { this.ssh = null; if (!settled) { settled = true; reject(err); } });
      p.on('exit', (code) => {
        this.ssh = null;
        if (!settled) { settled = true; reject(new Error(`ssh keluar (kode ${code}). Cek koneksi ke ${t.host}:${BYPASS_PORT}.`)); return; }
        if (!this.wanted) return;
        this._onSshLost(code);
      });

      // Tunggu SOCKS benar-benar melayani, bukan sekadar proses ssh hidup
      (async () => {
        for (let i = 0; i < 30 && !settled; i++) {
          await new Promise((r) => setTimeout(r, 500));
          if (await socksHealthy(5000)) {
            settled = true;
            this.log(`SOCKS lewat SSH siap di 127.0.0.1:${SOCKS_PORT} (via ${t.user}@${t.host}:${BYPASS_PORT}, ${t.via}).`);
            return resolve();
          }
        }
        // Proses ssh-nya sendiri masih hidup di sini (yang gagal cuma forwardingnya),
        // dan selama hidup dia memegang port SOCKS. Harus dibunuh, kalau tidak
        // percobaan sambung ulang berikutnya pasti gagal mengikat port yang sama.
        if (!settled) {
          settled = true;
          p.kill('SIGTERM');
          reject(new Error('SOCKS lewat SSH tidak siap dalam 15 detik.'));
        }
      })();
    });
  }

  // SSH mati = SOCKS hilang = tidak ada satu pun koneksi yang bisa jalan, sementara
  // default route masih mengarah ke tunnel. Dulu tunnel langsung dibongkar di sini,
  // tapi penyebab paling sering bukan VPS-nya melainkan laptop berpindah jaringan
  // (ganti WiFi, pindah ke hotspot, DHCP ganti gateway): koneksi TCP lama pasti
  // putus karena alamat sumbernya berubah, padahal VPS baik-baik saja.
  //
  // Jadi disambung ulang dulu. Helper (yang berjalan sebagai root) sudah memasang
  // ulang rute pengecualian ke gateway baru, jadi percobaan ini punya jalan keluar.
  // Tunnel baru dibongkar kalau semua percobaan gagal.
  async _onSshLost(code) {
    if (this.reconnecting) return;
    this.reconnecting = true;
    this.log(`Koneksi SSH ke VPS terputus (kode ${code}). Mencoba menyambung ulang…`);
    try {
      for (let i = 0; i < RECONNECT_DELAYS.length; i++) {
        await new Promise((r) => setTimeout(r, RECONNECT_DELAYS[i]));
        // Helper sudah mati duluan (menyerah / dibongkar): tidak ada gunanya
        // menyambung ulang SSH.
        if (!this.wanted || !this.core) return;
        try {
          await this._startSsh();
          this.log(`SSH ke VPS tersambung ulang (percobaan ${i + 1}). Full-tunnel lanjut jalan.`);
          return;
        } catch (e) {
          this.log(`Percobaan sambung ulang ${i + 1}/${RECONNECT_DELAYS.length} gagal: ${e.message}`);
        }
      }
      if (!this.wanted) return;
      this.log('Gagal menyambung ulang ke VPS. Mematikan full-tunnel supaya internet kembali normal…');
      this.wanted = false;
      await this._cleanup().catch((e) => this.log(`Gagal membersihkan setelah SSH putus: ${e.message}`));
      this.log('Full-tunnel TCP dimatikan. Nyalakan lagi dari aplikasi kalau mau mencoba ulang.');
      this.emit('exit');
    } finally {
      this.reconnecting = false;
    }
  }

  // Lapis 2: helper tunnelku-core mode tunsocks, dijalankan root lewat `sudo -n`
  async _startCore(cfg) {
    const networkService = await activeServiceName();
    const host = this.target.host;
    const excludeIps = await this._resolveVpsIps(host);
    if (!excludeIps.length) throw new Error(`Tidak bisa menemukan alamat IP dari ${host}.`);

    const coreCfg = {
      tunSocks: true,
      stdinControl: true,
      socksProxy: `127.0.0.1:${SOCKS_PORT}`,
      tunIp: TUN_IP,
      excludeIps,
      bypassDomains: (cfg.browsingVpn && cfg.browsingVpn.bypassDomains) || [],
      bypassCidrs: [...PRIVATE_CIDRS, ...((cfg.browsingVpn && cfg.browsingVpn.bypassCidrs) || [])],
      networkService,
      // Semua kolom di bawah wajib ada supaya lolos validasi Config di helper,
      // walau tidak dipakai mode tunsocks (tidak ada WireGuard di jalur ini).
      privateKey: '', serverPublicKey: '', endpoint: `${host}:${(cfg.vps && cfg.vps.wgPort) || 51820}`,
      clientIp: '10.8.0.2', serverIp: '10.8.0.1',
      mtu: 1500, statusInterval: 3
    };
    this.networkService = networkService;

    return new Promise((resolve, reject) => {
      let settled = false;
      let lastFatal = '';
      const settle = (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        err ? reject(err) : resolve();
      };
      const timer = setTimeout(() => settle(new Error('Helper tidak merespons dalam 20 detik.')), 20000);

      const p = priv.spawnHelper();
      this.core = p;
      let buf = '';

      p.stdout.on('data', (chunk) => {
        buf += chunk;
        let i;
        while ((i = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, i).trim();
          buf = buf.slice(i + 1);
          if (!line) continue;
          let ev;
          try { ev = JSON.parse(line); } catch { this.log(line); continue; }
          if (ev.type === 'log') this.log(ev.msg);
          else if (ev.type === 'ready') {
            this.iface = ev.iface;
            this.corePid = ev.pid || null;
            writeState({ pid: this.corePid, iface: this.iface, networkService });
            settle();
          } else if (ev.type === 'status') this._onStatus(ev);
          else if (ev.type === 'fatal') { lastFatal = ev.msg; this.log(`Full-tunnel TCP: ${ev.msg}`); }
        }
      });
      p.stderr.on('data', (d) => String(d).split('\n').filter(Boolean).forEach((l) => this.log(l)));
      p.on('error', (err) => {
        this.core = null;
        settle(new Error(`Tidak bisa menjalankan helper: ${err.message}`));
      });
      p.on('exit', (code) => {
        this.core = null;
        this.corePid = null;
        this.iface = null;
        this.status = null;
        clearState();
        settle(new Error(lastFatal || `Helper berhenti (kode ${code}).`));
        this.emit('exit');
        if (this.wanted) {
          this.wanted = false;
          this.log('Full-tunnel TCP berhenti tiba-tiba. Nyalakan lagi dari aplikasi.');
          if (this.ssh) { this.ssh.kill('SIGTERM'); this.ssh = null; }
        }
      });

      p.stdin.write(JSON.stringify(coreCfg) + '\n');
    });
  }

  _onStatus(ev) {
    this.status = ev;
    // Proses ssh bisa hidup tapi jalurnya mampet total (jaringan berpindah,
    // TCP-in-TCP tersendat). Helper menguji SOCKS dengan salam sungguhan, jadi
    // laporannya bisa dipercaya: ssh yang menggantung dibunuh supaya jalur
    // dibangun ulang dari awal. Menunggu ssh sadar sendiri bisa makan menit,
    // dan selama itu tidak ada satu pun koneksi yang jalan.
    const stalled = (ev.socksDown || 0) >= STALL_TICKS;
    const cooled = Date.now() - this.lastStallKill > STALL_KILL_COOLDOWN_MS;
    if (stalled && cooled && this.ssh && !this.reconnecting) {
      this.lastStallKill = Date.now();
      this.log('Jalur ke VPS mampet padahal proses SSH masih hidup. Memutus SSH supaya disambung ulang…');
      this.ssh.kill('SIGTERM');
    }
  }

  async _resolveVpsIps(host) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return [host];
    // Resolver sistem macOS dulu (sama dengan yang dipakai ssh). dns.resolve4 menanyai
    // server DNS langsung lewat c-ares dan sering gagal di jaringan yang DNS-nya
    // alamat IPv6 link-local (mis. hotspot iPhone: fe80::…%en0), padahal ssh ke host
    // yang sama baru saja berhasil.
    const out = new Set();
    try {
      for (const a of await dns.lookup(host, { family: 4, all: true })) out.add(a.address);
    } catch { /* coba cara kedua */ }
    if (!out.size) {
      try { (await dns.resolve4(host)).forEach((ip) => out.add(ip)); } catch { /* mungkin cuma IPv6 */ }
    }
    return [...out];
  }

  async _cleanup() {
    const p = this.core;
    if (p) {
      // Menutup stdin = helper membongkar routing sendiri lalu keluar. Prosesnya
      // milik root, jadi tidak bisa kita SIGTERM dari sini - pipa ini satu-satunya
      // kendali yang kita punya, dan memang cukup.
      await new Promise((resolve) => {
        const giveUp = setTimeout(resolve, 8000);
        p.once('exit', () => { clearTimeout(giveUp); resolve(); });
        try { p.stdin.end(); } catch { /* sudah tertutup */ }
      });
    }
    // Helper yang berhenti rapi sudah menghapus state lewat handler 'exit'. Kalau
    // masih ada, berarti dia tidak sempat membongkar - bongkar paksa dari luar.
    const st = readState();
    if (st) {
      await priv.cleanup(st, this.log).catch((e) => this.log(`Gagal membersihkan pengaturan jaringan: ${e.message}`));
      clearState();
    }
    if (this.ssh) { this.ssh.kill('SIGTERM'); this.ssh = null; }
    this.core = null;
    this.corePid = null;
    this.iface = null;
    this.status = null;
  }

  async stop(log) {
    this.wanted = false;
    this.log = log || this.log;
    await this._cleanup();
    if (log) log('Full-tunnel TCP dimatikan.');
  }
}

module.exports = { TunSocksVpn, recoverStaleState, TUN_IP, PRIVATE_CIDRS };
