// Uji cepat tanpa Electron: node test/selftest.js
const assert = require('assert');
const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
// Semua kunci/sertifikat uji dibuat di folder sementara, bukan di ~/.tunnelku.
process.env.TUNNELKU_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'tunnelku-test-'));
const store = require('../lib/store');
const access = require('../lib/access');
const wg = require('../lib/wg');
const vps = require('../lib/vps');
const { Core, binaryPath } = require('../lib/core');
const { PRIVATE_CIDRS } = require('../lib/tunSocksVpn');

(async () => {
  // Kunci & validasi
  const k = wg.generateKeyPair();
  assert(store.RE.key.test(k.privateKey) && store.RE.key.test(k.publicKey), 'format kunci');
  const cfg = store.merge(store.DEFAULTS, {
    vps: { host: '203.0.113.10' }, email: 'a@b.com', keys: k, serverPublicKey: wg.generateKeyPair().publicKey,
    services: [{ domain: 'app.domainmu.com', port: 3000 }, { domain: 'api.domainmu.com', port: 8000 }]
  });
  assert.deepStrictEqual(store.validate(cfg), []);
  const bad = store.merge(cfg, { services: [{ domain: "x.com'; rm -rf /", port: 80 }], vps: { host: 'a b' } });
  assert(store.validate(bad).length >= 2, 'validasi menolak input berbahaya');

  // Pengecualian per-IP: IP telanjang ditolak validasi (main.js yang melengkapinya
  // jadi /32), prefix di luar 0-32 ditolak, bentuk yang benar lolos.
  const withCidr = (list) => store.merge(cfg, { browsingVpn: { bypassCidrs: list } });
  assert.deepStrictEqual(store.validate(withCidr(['36.66.184.29/32', '36.66.184.0/24'])), []);
  assert.strictEqual(store.validate(withCidr(['36.66.184.29'])).length, 1, 'IP tanpa prefix ditolak');
  assert.strictEqual(store.validate(withCidr(['10.0.0.0/33'])).length, 1, 'prefix di luar jangkauan ditolak');

  // Daftar rentang privat di lib/tunSocksVpn.js dikirim apa adanya ke helper dan
  // MENGGANTI defaultBypassCIDRs di sana (lihat core/tun2socks.go). Kalau keduanya
  // berbeda, jaringan lokal diam-diam ikut masuk tunnel - jadi dijaga di sini.
  const goDefaults = fs.readFileSync(path.join(__dirname, '..', 'core', 'tun2socks.go'), 'utf8')
    .match(/var defaultBypassCIDRs = \[\]string\{([^}]*)\}/)[1]
    .match(/"[^"]+"/g).map((q) => q.slice(1, -1));
  assert.deepStrictEqual(PRIVATE_CIDRS, goDefaults, 'PRIVATE_CIDRS harus sama dengan defaultBypassCIDRs di helper');
  console.log('✔ pengecualian per-IP & daftar rentang privat sama dengan helper');

  // Skrip VPS: valid secara sintaks, dan khusus VPN (sslh + microsocks saja)
  const script = vps.buildProvisionScript(cfg);
  const f = path.join(os.tmpdir(), 'prov.sh');
  fs.writeFileSync(f, script);
  execFileSync('bash', ['-n', f]);
  assert(script.includes('apt-get install -y -q sslh microsocks'), 'hanya sslh + microsocks yang dipasang');
  assert(script.includes('microsocks -i 127.0.0.1 -p 1080'), 'microsocks hanya di localhost');
  assert(script.includes('--listen 0.0.0.0:443') && script.includes('--ssh 127.0.0.1:$SSHD_PORT'), 'sslh 443 -> sshd');
  assert(!/apt-get install[^\n]*(wireguard|nginx|certbot)/.test(script), 'tidak memasang WireGuard/Nginx/certbot');
  assert(!script.includes('proxy_pass') && !script.includes('certbot --nginx'), 'tidak menulis situs Nginx / sertifikat');
  assert(script.includes('disable --now "wg-quick@$WG_IF"') && script.includes("OLD_FT_IP='10.8.0.3'"), 'sisa versi lama dibersihkan');
  // Nilai bash "\${...}" tidak boleh ikut diinterpolasi JS (template string)
  assert(script.includes("-f='${Status}'") && script.includes('"${have[@]}"'), 'variabel bash utuh');
  // Pembersihan blok NAT lama di /etc/ufw/before.rules TIDAK boleh menyentuh *filter
  // milik ufw (aturan loopback & ESTABLISHED), apa pun isi blok lamanya. Pernah
  // terjadi: blok lama cuma *nat, versi awk yang menghitung COMMIT ikut menghapus
  // *filter sehingga sslh -> 127.0.0.1:22 dan HTTPS situs lain di VPS putus.
  const awkProg = script.match(/awk '\n([\s\S]*?)\n    ' \/etc\/ufw\/before\.rules/)[1];
  const awkFile = path.join(os.tmpdir(), 'strip.awk');
  fs.writeFileSync(awkFile, awkProg);
  const filter = '*filter\n:ufw-before-input - [0:0]\n-A ufw-before-input -i lo -j ACCEPT\nCOMMIT\n';
  for (const block of [
    '*nat\n-A POSTROUTING -s 10.8.0.3/32 -o eth0 -j MASQUERADE\nCOMMIT\n\n',
    '*nat\nCOMMIT\n\n*mangle\n-A FORWARD -s 10.8.0.3/32 -j TCPMSS --clamp-mss-to-pmtu\nCOMMIT\n\n'
  ]) {
    const out = execFileSync('awk', ['-f', awkFile], { input: `# header\n# tunnelku-fulltunnel-nat\n${block}${filter}` }).toString();
    assert.strictEqual(out, `# header\n${filter}`, 'hanya blok lama yang dibuang, *filter utuh');
  }
  console.log('✔ kunci, validasi, skrip VPS khusus VPN (pembersihan ufw aman)');

  // Akses per email (cara B): skrip VPS memasang user tunnelku + CA + blok Match yang
  // dicek sshd -t, dan alur minta -> setujui -> pasang -> cabut berjalan utuh.
  const caPub = await access.ensureCa();
  const scriptCa = vps.buildProvisionScript(cfg, { caPub });
  fs.writeFileSync(f, scriptCa);
  execFileSync('bash', ['-n', f]);
  assert(scriptCa.includes(`CA_PUB='${caPub}'`) && scriptCa.includes('Match User $ACCESS_USER'), 'blok akses ada');
  assert(scriptCa.includes('if ! sshd -t; then') && scriptCa.includes('cp -a "$SSHD_CONF.tunnelku-backup" "$SSHD_CONF"'), 'sshd -t + cadangan');
  assert(scriptCa.includes('PermitOpen 127.0.0.1:1080') && scriptCa.includes('AuthorizedKeysFile none'), 'hanya sertifikat, hanya microsocks');
  assert.throws(() => vps.buildProvisionScript(cfg, { caPub: "ssh-ed25519 AAAA'; rm -rf /" }), /CA tidak valid/);

  const budi = 'Budi@Kantor.Example.co.id';
  await access.ensureUserKey(budi);
  const req = access.requestCode(budi);
  assert(req.startsWith(access.REQ_PREFIX));
  const parsed = await access.parseRequest(req);
  assert.strictEqual(parsed.email, 'budi@kantor.example.co.id', 'email dinormalkan');
  await assert.rejects(access.parseRequest('TKMINTA1:' + Buffer.from(JSON.stringify({ email: 'x@y.co', pub: 'ssh-rsa AAAA' })).toString('base64url')), /ssh-ed25519/);

  const reg = access.emptyRegistry();
  await assert.rejects(access.approve(reg, parsed, 90, '203.0.113.10'), /belum terdaftar/, 'email harus didaftarkan dulu');
  assert.deepStrictEqual(access.addEmails(reg, [budi, 'sari@kantor.example.co.id']), ['budi@kantor.example.co.id', 'sari@kantor.example.co.id']);
  const code = await access.approve(reg, parsed, 90, '203.0.113.10');
  assert(code.startsWith(access.CERT_PREFIX) && reg.nextSerial === 2);

  await assert.rejects(access.installAccess(code, 'sari@kantor.example.co.id'), /bukan untuk/, 'kode milik email lain ditolak');
  const inst = await access.installAccess(code, budi);
  assert.strictEqual(inst.user, store.ACCESS_USER);
  assert.strictEqual(inst.info.keyId, 'budi@kantor.example.co.id', 'Key ID = email (tercatat di log sshd)');
  assert.deepStrictEqual(inst.info.principals, [store.ACCESS_USER], 'hanya boleh login sebagai user tunnelku');

  const acfg = store.merge(cfg, { account: { email: budi } });
  const st = await access.accountStatus(acfg);
  assert(st.cert && !st.cert.expired && st.cert.daysLeft >= 89, 'sertifikat berlaku ~90 hari');
  const target = access.tunnelTarget(acfg, st);
  assert.strictEqual(target.via, 'sertifikat');
  assert.strictEqual(`${target.user}@${target.host}`, 'tunnelku@203.0.113.10');

  // Beberapa akun di satu laptop: masuk sebagai email lain tidak menyentuh kunci budi.
  await access.ensureUserKey('sari@kantor.example.co.id');
  const stBudi = await access.accountStatus(acfg);
  assert(stBudi.cert && stBudi.target && stBudi.target.via === 'sertifikat', 'akses budi tetap ada setelah akun lain masuk');
  assert.notStrictEqual(access.requestCode('sari@kantor.example.co.id'), access.requestCode(budi), 'kunci per email');
  // Akun dihapus dari laptop lalu masuk ulang: kunci baru, kode akses lama tidak cocok lagi.
  access.removeUserKey(budi);
  await access.ensureUserKey(budi);
  await assert.rejects(access.installAccess(code, budi), /kunci lain/, 'kode untuk kunci lama ditolak');
  // Disetujui ulang dengan kunci baru: sertifikat lama ikut dicabut.
  const parsed2 = await access.parseRequest(access.requestCode(budi));
  await access.approve(reg, parsed2, 30, '203.0.113.10');
  assert.deepStrictEqual(reg.revokedSerials, [1], 'serial kunci lama masuk daftar cabut');
  access.revoke(reg, 'budi@kantor.example.co.id');
  assert.deepStrictEqual(reg.revokedSerials, [1, 2]);
  assert.strictEqual(access.krlSpec(reg), 'serial: 1\nserial: 2\n');
  const view = access.userView(reg.users['budi@kantor.example.co.id'], {});
  assert.strictEqual(view.state, 'revoked');
  // KRL dari spesifikasi itu valid menurut ssh-keygen (sama seperti di VPS).
  const krlDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tunnelku-krl-'));
  fs.writeFileSync(path.join(krlDir, 'spec'), access.krlSpec(reg));
  execFileSync('ssh-keygen', ['-q', '-k', '-f', path.join(krlDir, 'krl'), '-s', `${access.CA_KEY}.pub`, path.join(krlDir, 'spec')]);
  assert(fs.statSync(path.join(krlDir, 'krl')).size > 0, 'KRL terbentuk');

  const seen = access.parseLastSeen([
    '1796792949.110933 v1 sshd[1]: Accepted publickey for tunnelku from 127.0.0.1 port 5 ssh2: ED25519-CERT SHA256:x ID budi@kantor.example.co.id (serial 2) CA ED25519 SHA256:y',
    '1796792000.000000 v1 sshd[1]: Accepted publickey for tunnelku from 127.0.0.1 port 6 ssh2: ED25519-CERT SHA256:x ID budi@kantor.example.co.id (serial 1) CA ED25519 SHA256:y',
    '1796792949.110933 v1 sshd[1]: Accepted publickey for root from 127.0.0.1 port 7 ssh2: ED25519 SHA256:z'
  ].join('\n'));
  assert.deepStrictEqual(Object.keys(seen), ['budi@kantor.example.co.id']);
  assert.strictEqual(seen['budi@kantor.example.co.id'], new Date(1796792949 * 1000).toISOString(), 'login terakhir yang dipakai');
  console.log('✔ akses per email: minta, setujui, pasang, ganti kunci, cabut, KRL, log login');

  // Password: hanya hash yang disimpan; salah satu karakter saja sudah ditolak.
  const { hashPassword, verifyPassword } = require('../lib/password');
  const h = hashPassword('rahasia-123');
  assert(h.startsWith('scrypt$') && !h.includes('rahasia'), 'tidak menyimpan password asli');
  assert(verifyPassword('rahasia-123', h) && !verifyPassword('rahasia-124', h) && !verifyPassword('', h));
  assert(!verifyPassword('apa saja', 'bukan-hash'), 'hash rusak = ditolak');
  assert.throws(() => hashPassword('pendek'), /minimal 8/);
  assert.notStrictEqual(hashPassword('rahasia-123'), h, 'salt acak');
  access.setUserPasswordHash('sari@kantor.example.co.id', h);
  assert.strictEqual(access.userPasswordHash('sari@kantor.example.co.id'), h);
  assert.strictEqual(access.userPasswordHash('orang@lain.co.id'), '', 'email lain belum punya password');
  console.log('✔ password: hash scrypt, verifikasi, password per email');

  // Protokol Node <-> helper Go
  if (!binaryPath()) { console.log('… helper belum di-build, lewati uji helper'); return; }
  const core = new Core();
  const logs = [];
  core.on('log', (l) => logs.push(l));

  await assert.rejects(core.start({ ...coreCfg(k), privateKey: 'salah' }), /privateKey/);
  assert(!core.running);
  console.log('✔ helper menolak kunci salah');

  // Endpoint yang tidak menjawab: helper tetap jalan, status offline
  await core.start(coreCfg(k));
  assert(core.running && core.listening.includes(3000) && core.listening.includes(8000));
  await new Promise((r) => setTimeout(r, 1500));
  assert(core.status && core.status.online === false, 'status offline terkirim');
  await core.stop();
  assert(!core.running);
  console.log('✔ helper ready, status, dan berhenti dengan rapi');

  console.log('Semua tes lulus ✔');
})().catch((e) => { console.error(e); process.exit(1); });

function coreCfg(k) {
  return {
    privateKey: k.privateKey, serverPublicKey: wg.generateKeyPair().publicKey,
    endpoint: '127.0.0.1:9', clientIp: '10.8.0.2', serverIp: '10.8.0.1',
    services: [{ domain: 'a.com', port: 3000 }, { domain: 'b.com', port: 8000 }, { domain: 'c.com', port: 3000 }],
    statusInterval: 0.5
  };
}
