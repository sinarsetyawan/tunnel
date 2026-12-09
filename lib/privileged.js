// Izin sistem macOS sekali pasang (dulu disebut "akses admin").
//
// Membuat interface utun dan mengubah default route/DNS macOS wajib dilakukan
// sebagai root. Sebelumnya tiap nyala/mati memanggil `do shell script with
// administrator privileges`, yang berarti dialog password setiap kali - plus
// peringatan "Apple could not verify this script" yang bikin was-was.
//
// Sekarang: SEKALI pasang (satu dialog password), lalu
//   1. helper disalin ke /Library/PrivilegedHelperTools (milik root, tidak bisa
//      ditulis pengguna - kalau bisa, aturan sudo di bawah jadi lubang);
//   2. satu aturan sudo tanpa-password dipasang khusus untuk helper itu saja.
// Setelah itu aplikasi menjalankannya lewat `sudo -n` tanpa dialog apa pun.
//
// Konsekuensinya jujur saja: proses apa pun yang berjalan sebagai pengguna ini
// bisa menyalakan helper sebagai root tanpa password. Karena itu aturannya
// dibatasi ke satu path milik root, bukan ke `route`/`networksetup` umum, dan
// bisa dicopot lagi lewat Pengaturan.
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');
const { binaryPath } = require('./core');
const { run, runElevated } = require('./system');

const HELPER_DIR = '/Library/PrivilegedHelperTools';
const HELPER = `${HELPER_DIR}/tunnelku-core`;
const SUDOERS = '/etc/sudoers.d/tunnelku';
const USER_RE = /^[A-Za-z_][A-Za-z0-9_.-]*$/;

function currentUser() {
  const u = os.userInfo().username;
  if (!USER_RE.test(u)) throw new Error(`Nama pengguna "${u}" tidak didukung untuk aturan sudo.`);
  return u;
}

const sha256 = (file) => {
  try { return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex'); }
  catch { return null; }
};

// `sudo -n` = jangan pernah tanya password; gagal kalau aturannya belum ada.
async function sudoWorks() {
  try { await run(`sudo -n '${HELPER}' --version`); return true; }
  catch { return false; }
}

async function status() {
  const src = binaryPath();
  const installed = fs.existsSync(HELPER);
  const srcHash = src && sha256(src);
  const upToDate = installed && srcHash && srcHash === sha256(HELPER);
  const passwordless = installed ? await sudoWorks() : false;
  return {
    helperFound: Boolean(src),
    installed,
    upToDate: Boolean(upToDate),
    passwordless,
    ready: Boolean(installed && upToDate && passwordless),
    helper: HELPER,
    sudoers: SUDOERS,
    user: os.userInfo().username
  };
}

// macOS melindungi ~/Documents, ~/Desktop, dan ~/Downloads lewat TCC: proses root
// yang dijalankan dari dialog sistem TIDAK boleh membaca isinya, jadi memasang
// langsung dari folder proyek gagal dengan "Operation not permitted (71)".
//
// Solusinya: binarinya disalin dulu ke /tmp oleh proses aplikasi (pengguna biasa,
// yang memang berhak membacanya), baru dari situ dipasang oleh root. Foldernya
// dibuat lewat mkdtemp (0700, milik kita) supaya pengguna lain di mesin yang sama
// tidak bisa menukar isinya sebelum root menyalinnya.
function stageHelper() {
  const src = binaryPath();
  if (!src) throw new Error('Helper tunnelku-core tidak ditemukan. Build dulu: cd core && ./build.sh');
  const dir = fs.mkdtempSync('/tmp/tunnelku-');
  const staged = path.join(dir, 'tunnelku-core');
  fs.copyFileSync(src, staged);
  fs.chmodSync(staged, 0o755);
  return { dir, staged };
}

// Semua langkah dijadikan satu skrip supaya pengguna cuma ditanya password sekali.
function installScript(src, { removeDir = '' } = {}) {
  if (src.includes("'")) throw new Error(`Path helper mengandung tanda kutip, tidak bisa dipasang: ${src}`);
  const user = currentUser();
  const rule = `${user} ALL=(root) NOPASSWD: ${HELPER}`;
  return [
    `[ -d '${HELPER_DIR}' ] || install -d -o root -g wheel -m 755 '${HELPER_DIR}'`,
    `install -o root -g wheel -m 755 '${src}' '${HELPER}'`,
    '# Binary yang pernah diunduh/di-zip bawa tanda karantina; tanpa ini Gatekeeper menolaknya.',
    `xattr -d com.apple.quarantine '${HELPER}' 2>/dev/null || true`,
    '',
    '# Aturan sudo ditulis ke berkas sementara dan diperiksa visudo DULU: berkas',
    '# sudoers yang rusak bikin sudo tidak bisa dipakai sama sekali.',
    'TMP="$(mktemp /tmp/tunnelku-sudoers.XXXXXX)"',
    // Tanpa trap, satu langkah yang gagal (set -e) meninggalkan berkas aturan sudo
    // tergeletak di /tmp.
    `trap 'rm -f "$TMP"' EXIT`,
    `printf '%s\\n' '${rule}' > "$TMP"`,
    'visudo -cf "$TMP" >/dev/null',
    `install -o root -g wheel -m 440 "$TMP" '${SUDOERS}'`,
    'rm -f "$TMP"',
    ...(removeDir ? [`rm -rf '${removeDir}'`] : []),
    'echo terpasang'
  ].join('\n');
}

async function install(log) {
  const { dir, staged } = stageHelper();
  try {
    await runElevated(installScript(staged), 'TunnelKu ingin memasang izin sistem sekali saja, supaya nyala/mati tidak minta password lagi.');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log(`Izin sistem terpasang: helper di ${HELPER}, aturan sudo di ${SUDOERS}.`);
  if (!(await sudoWorks())) throw new Error('Aturan sudo terpasang tapi belum berfungsi. Coba tutup lalu buka lagi TunnelKu.');
  log('Mulai sekarang nyala/mati tidak minta password lagi.');
  return status();
}

async function uninstall(log) {
  await runElevated(`rm -f '${SUDOERS}' '${HELPER}'`, 'TunnelKu ingin mencopot izin sistem.');
  log('Izin sistem dicopot. Nyala/mati akan minta password lagi.');
  return status();
}

// Perintah yang bisa disalin-tempel kalau pengguna lebih suka Terminal daripada
// dialog sistem (dialognya memang terlihat menakutkan di aplikasi tak bertanda tangan).
// Salinan singgahannya sengaja TIDAK dihapus di sini: perintahnya baru dijalankan
// nanti setelah ditempel. Skripnya sendiri yang membersihkan foldernya di akhir.
function manualCommand() {
  const { dir, staged } = stageHelper();
  return `sudo bash -c ${JSON.stringify(installScript(staged, { removeDir: dir }))}`;
}

const spawnHelper = (args = []) => spawn('sudo', ['-n', HELPER, ...args], { stdio: ['pipe', 'pipe', 'pipe'] });

// Membongkar sisa pengaturan jaringan sesi sebelumnya lewat helper (mode --cleanup).
// Kalau akses admin belum/tidak terpasang, jatuh ke dialog password seperti dulu.
async function cleanup(state, log) {
  if (await sudoWorks()) {
    await new Promise((resolve, reject) => {
      const p = spawnHelper(['--cleanup']);
      p.stdout.on('data', (d) => String(d).split('\n').filter(Boolean).forEach((line) => {
        try { const ev = JSON.parse(line); if (ev.type === 'log' && log) log(ev.msg); } catch { /* bukan JSON */ }
      }));
      p.on('error', reject);
      p.on('exit', (code) => (code === 0 ? resolve() : reject(new Error(`pembersihan gagal (kode ${code})`))));
      p.stdin.end(JSON.stringify(state) + '\n');
    });
    return;
  }
  const lines = [];
  if (state.iface) lines.push(
    `route delete -net 0.0.0.0/1 -interface ${state.iface} 2>/dev/null || true`,
    `route delete -net 128.0.0.0/1 -interface ${state.iface} 2>/dev/null || true`
  );
  if (state.networkService) lines.push(`networksetup -setdnsservers "${state.networkService}" Empty 2>/dev/null || true`);
  if (state.pid) lines.push(`kill -TERM ${state.pid} 2>/dev/null || true`);
  await runElevated(lines.join('\n') || 'true', 'TunnelKu ingin membersihkan sisa pengaturan jaringan.');
}

module.exports = { HELPER, SUDOERS, status, install, uninstall, manualCommand, spawnHelper, cleanup, sudoWorks };
