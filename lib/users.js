// Daftar pengguna VPN di VPS (/etc/tunnelku/users.json) - dibaca & ditulis oleh
// laptop admin lewat SSH (akses root di Pengaturan). Tidak ada layanan yang jalan
// terus di VPS: cukup berkas + sshd yang memang sudah ada.
const access = require('./access');
const { runRemote } = require('./vps');
const { ACCESS_USER } = require('./store');

const D = access.REMOTE_DIR;
const SEP = '===TUNNELKU===';

// Satu panggilan SSH: daftar pengguna, CA yang dipercaya VPS, dan riwayat login 30 hari.
async function load(cfg) {
  const out = await runRemote(cfg, `
set -u
if [ ! -f ${D}/ca.pub ]; then echo "NO_SETUP"; exit 0; fi
cat ${D}/users.json 2>/dev/null || echo '{}'
echo '${SEP}'
cat ${D}/ca.pub
echo '${SEP}'
journalctl -t sshd -t sshd-session --since "-30 days" --no-pager -o short-unix 2>/dev/null \\
  | grep -F "Accepted publickey for ${ACCESS_USER} " | tail -n 5000 || true
`);
  if (out.trim() === 'NO_SETUP') {
    throw new Error('Akses per pengguna belum disiapkan di VPS. Jalankan "Setup VPS otomatis" di Pengaturan dulu.');
  }
  const [usersJson, caPub, journal] = out.split(`${SEP}\n`);
  let reg;
  try { reg = access.normalizeRegistry(JSON.parse(usersJson)); }
  catch { throw new Error(`Berkas ${D}/users.json di VPS rusak.`); }
  return { reg, remoteCa: access.keyBody(caPub), lastSeen: access.parseLastSeen(journal) };
}

// Simpan daftar + buat ulang KRL. kick=true memutus semua sesi VPN yang sedang
// jalan: yang masih berhak tersambung lagi sendiri dalam beberapa detik (lihat
// RECONNECT_DELAYS di tunSocksVpn.js), yang dicabut tidak bisa masuk lagi.
async function save(cfg, reg, { kick = false } = {}) {
  const users = Buffer.from(JSON.stringify(reg, null, 2)).toString('base64');
  const spec = Buffer.from(access.krlSpec(reg)).toString('base64');
  await runRemote(cfg, `
set -euo pipefail
umask 077
[ -f ${D}/ca.pub ] || { echo "Akses per pengguna belum disiapkan di VPS." >&2; exit 3; }
echo '${users}' | base64 -d > ${D}/users.json.new
mv ${D}/users.json.new ${D}/users.json
echo '${spec}' | base64 -d > ${D}/revoked.spec
if [ -s ${D}/revoked.spec ]; then
  ssh-keygen -q -k -f ${D}/revoked.krl.new -s ${D}/ca.pub ${D}/revoked.spec
else
  : > ${D}/revoked.krl.new
fi
chmod 644 ${D}/revoked.krl.new
mv ${D}/revoked.krl.new ${D}/revoked.krl
${kick ? `pkill -KILL -u ${ACCESS_USER} 2>/dev/null || true` : ''}
echo OK
`);
}

module.exports = { load, save };
