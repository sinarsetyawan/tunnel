// Uji cepat tanpa Electron: node test/selftest.js
const assert = require('assert');
const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const store = require('../lib/store');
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
