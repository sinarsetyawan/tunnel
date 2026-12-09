#!/usr/bin/env node
// Atur password admin di config/admins.json (yang disimpan hanya hash scrypt).
// Pakai: npm run admin:password -- admin@kantor.co.id
const fs = require('fs');
const path = require('path');
const { hashPassword, MIN_LENGTH } = require('../lib/password');

const FILE = path.join(__dirname, '..', 'config', 'admins.json');
const email = String(process.argv[2] || '').trim().toLowerCase();
if (!/^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(email)) {
  console.error('Pakai: npm run admin:password -- <email admin>');
  process.exit(1);
}

// Baca satu baris dari terminal tanpa menampilkan ketikan.
function askHidden(prompt) {
  return new Promise((resolve) => {
    const stdin = process.stdin;
    process.stdout.write(prompt);
    let buf = '';
    const onData = (ch) => {
      ch = String(ch);
      if (ch === '\u0003') { process.stdout.write('\n'); process.exit(130); }       // Ctrl+C
      if (ch === '\r' || ch === '\n') {
        stdin.setRawMode(false); stdin.pause(); stdin.removeListener('data', onData);
        process.stdout.write('\n');
        return resolve(buf);
      }
      if (ch === '\u007f') { buf = buf.slice(0, -1); return; }                       // Backspace
      buf += ch;
    };
    if (!stdin.isTTY) { console.error('Jalankan dari Terminal (butuh input interaktif).'); process.exit(1); }
    stdin.setRawMode(true); stdin.resume(); stdin.on('data', onData);
  });
}

(async () => {
  const pw = await askHidden(`Password baru untuk ${email} (min. ${MIN_LENGTH} karakter): `);
  const again = await askHidden('Ulangi password: ');
  if (pw !== again) { console.error('Password tidak sama.'); process.exit(1); }
  const hash = hashPassword(pw);

  let data = { admins: [] };
  try { data = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch { /* berkas baru */ }
  const list = (Array.isArray(data.admins) ? data.admins : [])
    .map((e) => (typeof e === 'string' ? { email: e.trim().toLowerCase() } : e));
  const entry = list.find((e) => String(e.email).toLowerCase() === email);
  if (entry) entry.passwordHash = hash; else list.push({ email, passwordHash: hash });
  fs.mkdirSync(path.dirname(FILE), { recursive: true });
  fs.writeFileSync(FILE, JSON.stringify({ ...data, admins: list }, null, 2) + '\n');
  console.log(`Password admin ${email} disimpan (hash) di config/admins.json.`);
  console.log('Tutup lalu buka lagi TunnelKu. Untuk aplikasi terpaket, jalankan ulang npm run dist.');
})();
