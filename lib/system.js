// Utilitas jaringan lokal
const os = require('os');
const net = require('net');
const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');

function run(cmd) {
  return new Promise((resolve, reject) => {
    execFile('/bin/bash', ['-c', cmd], (err, stdout, stderr) => {
      if (err) reject(new Error(stderr.trim() || err.message));
      else resolve(stdout.trim());
    });
  });
}

async function activeServiceName() {
  const iface = await run("route -n get default 2>/dev/null | awk '/interface:/{print $2}'");
  if (!iface) throw new Error('Tidak bisa mendeteksi koneksi jaringan aktif.');
  const ports = await run('networksetup -listallhardwareports');
  const lines = ports.split('\n');
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].startsWith('Hardware Port:') && lines[i + 1] && lines[i + 1].trim() === `Device: ${iface}`) {
      return lines[i].replace('Hardware Port:', '').trim();
    }
  }
  throw new Error(`Tidak menemukan network service untuk interface ${iface}.`);
}

// Jalankan skrip shell dengan hak admin (dialog password sistem macOS).
// capture=true mengembalikan stdout-nya (mis. buat menangkap PID proses background).
async function runElevated(shellCmd, prompt, { capture = false } = {}) {
  const tmp = path.join(os.tmpdir(), `tunnelku-admin-${Date.now()}.sh`);
  fs.writeFileSync(tmp, `#!/bin/bash\nset -e\n${shellCmd}\n`, { mode: 0o700 });
  try {
    const osa = `do shell script "/bin/bash '${tmp}'" with administrator privileges with prompt "${prompt}"`;
    const out = await run(`osascript -e '${osa.replace(/'/g, `'\\''`)}'`);
    return capture ? out : undefined;
  } finally {
    fs.unlink(tmp, () => {});
  }
}

function checkPort(port) {
  const tryHost = (host) => new Promise((resolve) => {
    const s = net.connect({ host, port });
    const done = (ok) => { s.destroy(); resolve(ok); };
    s.setTimeout(800, () => done(false));
    s.once('connect', () => done(true));
    s.once('error', () => done(false));
  });
  // Sama seperti helper: coba IPv4 lalu IPv6 (banyak dev server hanya listen di ::1)
  return tryHost('127.0.0.1').then((ok) => ok || tryHost('::1'));
}

function lanIps() {
  const out = [];
  for (const [name, addrs] of Object.entries(os.networkInterfaces())) {
    if (/^(utun|wg|lo|awdl|llw|bridge|docker|veth|vmnet)/.test(name)) continue;
    for (const a of addrs || []) {
      if (a.family === 'IPv4' && !a.internal) out.push({ iface: name, ip: a.address });
    }
  }
  return out;
}

module.exports = { checkPort, lanIps, run, activeServiceName, runElevated };
