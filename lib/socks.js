// Bagian bersama jalur SOCKS ke VPS.
//
// Satu-satunya jalur yang dipakai TunnelKu: SSH ke VPS lewat TCP 443 (sslh di VPS
// meneruskannya ke sshd), yang membuka SOCKS lokal ke microsocks di VPS. Port 443
// dipilih karena hampir semua jaringan mengizinkannya, dan trafiknya terlihat sama
// seperti HTTPS biasa.
const net = require('net');
const { run } = require('./system');

const SOCKS_PORT = 1080;        // SOCKS lokal di laptop
const REMOTE_SOCKS_PORT = 1080; // microsocks di VPS (127.0.0.1 only)
const BYPASS_PORT = 443;        // sslh di VPS

// Cek tunnel benar-benar hidup, bukan cuma proses ssh-nya ada: buka koneksi SOCKS5
// ke SOCKS_PORT lalu minta CONNECT ke sebuah alamat lewat VPS. ssh bisa saja masih
// berjalan padahal forwarding-nya sudah mati (jaringan berubah, sesi basi, dll).
function socksHealthy(timeoutMs = 6000) {
  return new Promise((resolve) => {
    const s = net.connect({ host: '127.0.0.1', port: SOCKS_PORT });
    let stage = 0;
    const done = (ok) => { s.destroy(); resolve(ok); };
    s.setTimeout(timeoutMs, () => done(false));
    s.once('error', () => done(false));
    s.once('connect', () => s.write(Buffer.from([0x05, 0x01, 0x00]))); // greeting, no-auth
    s.on('data', (d) => {
      if (stage === 0) {
        if (d[0] !== 0x05 || d[1] !== 0x00) return done(false);
        stage = 1;
        // CONNECT ke example.com:80 (lewat VPS, bukan diresolusi lokal)
        const host = Buffer.from('example.com', 'ascii');
        s.write(Buffer.concat([
          Buffer.from([0x05, 0x01, 0x00, 0x03, host.length]), host, Buffer.from([0x00, 0x50])
        ]));
      } else {
        done(d[0] === 0x05 && d[1] === 0x00); // REP=0x00 artinya berhasil tersambung
      }
    });
  });
}

// Sisa proses ssh dari sesi sebelumnya (mis. aplikasi di-force quit) memegang port
// SOCKS, sehingga sesi baru gagal mengikatnya. Dibereskan sekali saat aplikasi start.
async function killStray() {
  await run(`pkill -f "ssh -p ${BYPASS_PORT} -L ${SOCKS_PORT}:127.0.0.1:${REMOTE_SOCKS_PORT} -N"`).catch(() => {});
}

module.exports = { SOCKS_PORT, REMOTE_SOCKS_PORT, BYPASS_PORT, socksHealthy, killStray };
