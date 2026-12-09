// TunnelKu: tampilan
(() => {
  const api = window.api || createMockApi();   // mock = pratinjau di browser biasa
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => [...document.querySelectorAll(s)];

  let config = null;
  let status = null;            // status helper (dipakai cuma untuk cek helper ter-build)
  let privStatus = null;        // akses admin sekali pasang (lib/privileged.js)

  // ---------- util ----------
  const cleanErr = (e) => String(e && e.message || e).replace(/^Error invoking remote method '[^']+': (Error: )?/, '');
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  function toast(msg, bad = false) {
    const t = $('#toast');
    t.textContent = msg;
    t.className = 'toast' + (bad ? ' bad' : '');
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => t.classList.add('hidden'), bad ? 6000 : 2600);
  }
  async function withBusy(btn, fn) {
    const old = btn.textContent;
    btn.disabled = true;
    btn.textContent = 'Memproses…';
    try { return await fn(); }
    catch (e) { toast(cleanErr(e), true); }
    finally { btn.disabled = false; btn.textContent = old; }
  }
  const get = (obj, path) => path.split('.').reduce((o, k) => (o ? o[k] : undefined), obj);
  function set(obj, path, val) {
    const ks = path.split('.');
    let o = obj;
    ks.slice(0, -1).forEach((k) => { o[k] = o[k] || {}; o = o[k]; });
    o[ks.at(-1)] = val;
  }

  // ---------- navigasi ----------
  function go(page) {
    $$('.nav').forEach((b) => b.classList.toggle('active', b.dataset.page === page));
    $$('.page').forEach((p) => p.classList.toggle('active', p.id === `page-${page}`));
    if (page === 'logs') { const l = $('#logBox'); l.scrollTop = l.scrollHeight; }
  }
  $$('.nav').forEach((b) => b.addEventListener('click', () => go(b.dataset.page)));
  document.addEventListener('click', (e) => { const g = e.target.closest('[data-goto]'); if (g) go(g.dataset.goto); });

  // ---------- beranda: status browsing ----------
  // Beranda menampilkan keadaan jalur browsing lewat VPS; halaman "Browsing" cuma
  // berisi pengaturannya.
  function renderHome() {
    const st = vpnStatus || {};
    const on = Boolean(st.running);
    const wanted = Boolean(st.wanted);
    const busy = vpnPending || Boolean(st.busy);
    const down = st.socksDown || 0;

    const sw = $('#toggle');
    sw.setAttribute('aria-checked', String(on || wanted));
    sw.disabled = Boolean(busy);

    let title, sub, dot, side;
    if (busy) { title = 'Memproses…'; sub = 'Sebentar, sedang mengatur jalur browsing.'; dot = 'warn'; side = 'Memproses'; }
    else if (on && down > 0) { title = 'Tersendat'; sub = `Jalur ke VPS tidak merespons (${down}×). Sedang dipulihkan otomatis.`; dot = 'warn'; side = 'Tersendat'; }
    else if (on) { title = 'Lewat VPS'; sub = 'Semua trafik internet lewat VPS. Jaringan lokal tetap langsung.'; dot = 'ok'; side = 'Nyala'; }
    else if (wanted) { title = 'Menyambung ulang…'; sub = 'Jalur ke VPS terputus, sedang disambungkan lagi.'; dot = 'warn'; side = 'Menyambung'; }
    else { title = 'Mati'; sub = 'Internet laptop lewat WiFi langsung, tidak lewat VPS.'; dot = ''; side = 'Mati'; }
    $('#stateTitle').textContent = title;
    $('#stateSub').textContent = sub;
    $('#modeInfo').textContent = `Semua trafik lewat TCP 443${config.vps.host ? ` · VPS ${config.vps.host}` : ''}`;
    const sideEl = $('#sideStatus');
    sideEl.querySelector('.dot').className = 'dot ' + dot;
    sideEl.lastElementChild.textContent = side;

    const missing = [];
    if (!config.vps.host) missing.push('isi alamat VPS');
    if (status && !status.coreFound) missing.push('build helper: cd core && ./build.sh');
    if (privStatus && !privStatus.ready) missing.push('pasang akses admin (sekali saja) di Pengaturan');
    $('#setupBanner').classList.toggle('hidden', !missing.length);
    $('#setupText').textContent = missing.length ? `Langkah berikutnya: ${missing.join(', ')}.` : '';

    const pathRows = [
      ['Jalur', 'Interface utun + SOCKS lewat SSH'],
      ['VPS', config.vps.host ? `${config.vps.host}:443 (TCP)` : '—'],
      ['Interface', st.iface || '—'],
      ['Dikecualikan', `${(config.browsingVpn.bypassDomains || []).length} domain`]
    ];
    $('#pathInfo').innerHTML = pathRows.map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join('');

    const healthRows = [
      ['Jalur ke VPS', !on ? '—' : down > 0 ? `Tersendat (${down}×)` : 'Normal'],
      ['Koneksi aktif', on ? String(st.activeConns || 0) : '—'],
      ['Koneksi dibuka', on ? String(st.openedConns || 0) : '—'],
      ['Koneksi gagal', on ? String(st.failedConns || 0) : '—']
    ];
    $('#healthInfo').innerHTML = healthRows.map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join('');
    $('#healthNote').textContent = 'Tersendat sesekali itu wajar di jalur TCP; jalur dibangun ulang sendiri kalau tidak pulih.';
  }

  $('#toggle').addEventListener('click', async () => {
    const wasOn = Boolean(vpnStatus && (vpnStatus.running || vpnStatus.wanted));
    vpnPending = true;
    $('#errorBox').classList.add('hidden');
    renderHome();
    try {
      await (wasOn ? api.stopTunSocks() : api.startTunSocks());
    } catch (e) {
      $('#errorBox').textContent = cleanErr(e);
      $('#errorBox').classList.remove('hidden');
    } finally {
      vpnPending = false;
      await refreshVpn();
    }
  });

  document.addEventListener('click', (e) => {
    const a = e.target.closest('a[data-url]');
    if (a) { e.preventDefault(); api.openUrl(a.dataset.url); }
  });

  // ---------- browsing lewat VPS ----------
  let vpnStatus = null;
  let vpnPending = false;

  function fillVpnDomains() {
    $('#vpnBypassDomains').value = ((config.browsingVpn || {}).bypassDomains || []).join('\n');
  }
  $('#saveVpnBypass').addEventListener('click', (e) => withBusy(e.target, async () => {
    const bypassDomains = $('#vpnBypassDomains').value.split('\n').map((s) => s.trim()).filter(Boolean);
    config = await api.saveConfig({ browsingVpn: { bypassDomains } });
    fillVpnDomains();
    toast('Daftar pengecualian disimpan.');
  }));
  async function refreshVpn() {
    try { vpnStatus = await api.getTunSocksStatus(); } catch { /* abaikan */ }
    renderHome();
  }

  // ---------- pengaturan ----------
  const FIELDS = ['vps.host', 'vps.sshUser', 'vps.sshPort', 'vps.sshKey'];
  function fillSettings() {
    const f = $('#settingsForm');
    FIELDS.forEach((k) => { f.elements[k].value = get(config, k) ?? ''; });
  }
  function readSettings() {
    const f = $('#settingsForm');
    const patch = {};
    FIELDS.forEach((k) => set(patch, k, f.elements[k].value.trim()));
    return patch;
  }
  async function saveSettings() {
    config = await api.saveConfig(readSettings());
    fillSettings();
    toast('Pengaturan disimpan.');
  }
  $('#settingsForm').addEventListener('submit', (e) => { e.preventDefault(); withBusy(e.submitter, saveSettings); });
  $('#provisionBtn').addEventListener('click', (e) => withBusy(e.target, async () => {
    await saveSettings();
    go('logs');
    config = await api.provision();
    fillSettings();
    toast('VPS siap! Kembali ke Beranda lalu nyalakan.');
    await refresh();
  }));
  // ---------- akses admin ----------
  function renderPriv() {
    const p = privStatus;
    const label = !p ? 'memeriksa…'
      : p.ready ? 'Terpasang — nyala/mati tanpa password'
      : !p.helperFound ? 'Helper belum di-build'
      : p.installed && !p.upToDate ? 'Terpasang, tapi versinya lama'
      : p.installed ? 'Helper terpasang, aturan sudo belum aktif'
      : 'Belum dipasang — tiap nyala/mati minta password';
    $('#privInfo').innerHTML = [
      ['Status', label],
      ['Pengguna', (p && p.user) || '—'],
      ['Helper', (p && p.helper) || '—'],
      ['Aturan sudo', (p && p.sudoers) || '—']
    ].map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join('');
    $('#removePriv').classList.toggle('hidden', !(p && p.installed));
    $('#installPriv').textContent = p && p.installed && !p.upToDate ? 'Pasang ulang' : 'Pasang (sekali saja)';
    $('#installPriv').classList.toggle('hidden', Boolean(p && p.ready));
  }
  async function refreshPriv() {
    try { privStatus = await api.getPrivilegedStatus(); } catch { /* abaikan */ }
    renderPriv();
    renderHome();
  }
  $('#installPriv').addEventListener('click', (e) => withBusy(e.target, async () => {
    privStatus = await api.installPrivileged();
    renderPriv();
    renderHome();
    toast('Akses admin terpasang. Nyala/mati tidak minta password lagi.');
  }));
  $('#removePriv').addEventListener('click', (e) => withBusy(e.target, async () => {
    privStatus = await api.uninstallPrivileged();
    renderPriv();
    renderHome();
    toast('Akses admin dicopot.');
  }));
  $('#copyPrivCmd').addEventListener('click', async () => {
    api.copy(await api.getPrivilegedCommand());
    toast('Perintah disalin. Tempel di Terminal, statusnya menyusul diperbarui.');
    setTimeout(refreshPriv, 2000);
  });

  // ---------- log ----------
  function appendLog(line) {
    const box = $('#logBox');
    const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
    box.textContent += line + '\n';
    if (atBottom) box.scrollTop = box.scrollHeight;
  }
  api.onLog(appendLog);
  $('#copyLogs').addEventListener('click', () => { api.copy($('#logBox').textContent); toast('Log disalin.'); });

  // ---------- siklus ----------
  // Status helper jarang berubah (cuma dipakai untuk tahu binarinya ada atau tidak),
  // jadi tidak perlu ikut polling 3 detik seperti status jalur browsing.
  async function refresh() {
    try { status = await api.getStatus(); } catch { /* abaikan */ }
    renderHome();
  }

  (async function init() {
    const st = await api.getState();
    config = st.config;
    $('#logBox').textContent = st.logs.map((l) => l + '\n').join('');
    $('#confPath').textContent = `Pengaturan & kunci disimpan di: ${st.configDir}`;
    fillSettings();
    fillVpnDomains();
    await refreshPriv();
    await refresh();
    await refreshVpn();
    setInterval(refresh, 30000);
    setInterval(refreshPriv, 30000);
    setInterval(() => { if (!vpnPending) refreshVpn(); }, 3000);
  })();

  // ---------- mock untuk pratinjau tanpa Electron ----------
  function createMockApi() {
    const wait = (ms) => new Promise((r) => setTimeout(r, ms));
    const mockPriv = (on) => ({
      helperFound: true, installed: on, upToDate: on, passwordless: on, ready: on,
      helper: '/Library/PrivilegedHelperTools/tunnelku-core', sudoers: '/etc/sudoers.d/tunnelku', user: 'pengguna'
    });
    const listeners = [];
    const emit = (m) => listeners.forEach((f) => f(`${new Date().toLocaleTimeString('id-ID')}  ${m}`));
    let running = false, since = 0, rx = 0, tx = 0, vpnOn = false;
    const c = {
      vps: { host: '203.0.113.10', sshUser: 'root', sshPort: 22, sshKey: '~/.ssh/id_ed25519', wgPort: 51820 },
      tunnel: { serverIp: '10.8.0.1', clientIp: '10.8.0.2' },
      email: 'kamu@email.com',
      services: [{ domain: 'app.domainmu.com', port: 3000 }, { domain: 'api.domainmu.com', port: 8000 }],
      keys: { publicKey: 'Xq3m8V0sY1pV9k2nTq7Rb4hFz6LwE5cJd8uKo0aPi2s=' },
      serverPublicKey: 'Hn2Wc7tB5eQ1xR9yU4iO3pA6sD8fG0hJ2kL5zX7cV1o=',
      browsingVpn: { bypassDomains: ['kantor.example.co.id'] }
    };
    const clone = () => JSON.parse(JSON.stringify(c));
    return {
      getState: async () => ({ config: clone(), logs: ['(Mode pratinjau: semua data contoh)'], configDir: '~/.tunnelku' }),
      getStatus: async () => {
        const online = running && Date.now() - since > 1500;
        if (online) { rx += Math.random() * 90000; tx += Math.random() * 40000; }
        return {
          running, wanted: running, online, busy: false, coreFound: true, configured: true,
          rttMs: online ? 18 + Math.random() * 9 : null,
          peer: running ? { handshake: online ? Date.now() / 1000 - 4 : 0, rx, tx, activeConns: online ? 2 : 0 } : null,
          services: c.services.map((s, i) => ({ ...s, localUp: i === 0 })),
          lan: [{ iface: 'en0', ip: '192.168.1.20' }]
        };
      },
      saveConfig: async (p) => { Object.assign(c.vps, p.vps || {}); Object.assign(c.tunnel, p.tunnel || {}); if (p.services) c.services = p.services; if (p.email !== undefined) c.email = p.email; if (p.serverPublicKey !== undefined) c.serverPublicKey = p.serverPublicKey; if (p.browsingVpn) Object.assign(c.browsingVpn, p.browsingVpn); emit('Pengaturan disimpan.'); return clone(); },
      connect: async () => { emit(`Menyambungkan ke ${c.vps.host}:${c.vps.wgPort}…`); await wait(500); running = true; since = Date.now(); emit('WireGuard aktif, endpoint 203.0.113.10:51820'); emit('Tunnel jalan. Port diteruskan: 3000, 8000'); },
      disconnect: async () => { emit('Memutus tunnel…'); await wait(400); running = false; emit('Tunnel terputus.'); },
      provision: async () => {
        for (const m of ['SSH ke root@203.0.113.10:22…', '[vps] Memasang sslh dan microsocks (sekali saja)...', '[vps] Mengatur microsocks (SOCKS5, hanya 127.0.0.1:1080)', '[vps] Mengatur sslh: TCP 443 -> SSH (port 22)', '[vps] Selesai. VPS hanya menjalankan sslh (443) dan microsocks (127.0.0.1:1080).', 'VPS siap untuk VPN. Kembali ke Beranda lalu nyalakan.']) { emit(m); await wait(450); }
        return clone();
      },
      regenerateKeys: async () => { emit('Kunci laptop dibuat ulang.'); return clone(); },
      startTunSocks: async () => { vpnOn = true; emit('Full-tunnel TCP nyala (pratinjau).'); return { running: true }; },
      stopTunSocks: async () => { vpnOn = false; emit('Full-tunnel TCP dimatikan (pratinjau).'); return { running: false }; },
      getPrivilegedStatus: async () => mockPriv(true),
      installPrivileged: async () => { emit('Akses admin terpasang (pratinjau).'); return mockPriv(true); },
      uninstallPrivileged: async () => mockPriv(false),
      getPrivilegedCommand: async () => 'sudo bash -c "…"',
      getTunSocksStatus: async () => ({
        running: vpnOn, wanted: vpnOn, busy: false, online: vpnOn, iface: 'utun6',
        socksDown: 0, activeConns: vpnOn ? 7 : 0, openedConns: vpnOn ? 134 : 0, failedConns: vpnOn ? 2 : 0
      }),
      openUrl: async (u) => window.open(u, '_blank'),
      copy: async (t) => navigator.clipboard && navigator.clipboard.writeText(t).catch(() => {}),
      onLog: (cb) => listeners.push(cb)
    };
  }
})();
