// Hash password dengan scrypt (bawaan Node, tanpa dependensi).
// Format: scrypt$N$r$p$<salt base64>$<hash base64>
// Yang disimpan hanya hash: config/admins.json ikut dibundel ke aplikasi dan bisa
// dibongkar siapa saja yang memegang TunnelKu.app.
const crypto = require('crypto');

const PARAMS = { N: 16384, r: 8, p: 1 };
const KEYLEN = 32;
const MIN_LENGTH = 8;

function hashPassword(password) {
  const pw = String(password || '');
  if (pw.length < MIN_LENGTH) throw new Error(`Password minimal ${MIN_LENGTH} karakter.`);
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(pw, salt, KEYLEN, PARAMS);
  return ['scrypt', PARAMS.N, PARAMS.r, PARAMS.p, salt.toString('base64'), hash.toString('base64')].join('$');
}

function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const [, N, r, p, saltB64, hashB64] = parts;
  const expected = Buffer.from(hashB64, 'base64');
  let actual;
  try {
    actual = crypto.scryptSync(String(password || ''), Buffer.from(saltB64, 'base64'), expected.length,
      { N: Number(N), r: Number(r), p: Number(p), maxmem: 64 * 1024 * 1024 });
  } catch { return false; }
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

module.exports = { hashPassword, verifyPassword, MIN_LENGTH };
