// MBG: tampilan
(() => {
  const api = window.api || createMockApi();   // mock = pratinjau di browser biasa
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => [...document.querySelectorAll(s)];

  let config = null;
  let status = null;            // status helper (dipakai cuma untuk cek helper ter-build)
  let privStatus = null;        // izin sistem macOS sekali pasang (privileged_*.go)
  let account = null;           // akun & akses VPN laptop ini (access.go)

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
  // Pengganti window.confirm(): di WebView Wails macOS confirm() selalu false tanpa
  // dialog, jadi tombol yang butuh konfirmasi diam-diam tidak jalan.
  function ask(msg, yesLabel = 'Lanjutkan', danger = false) {
    return new Promise((resolve) => {
      const box = $('#askBox'), yes = $('#askYes'), no = $('#askNo');
      $('#askMsg').textContent = msg;
      yes.textContent = yesLabel;
      yes.className = 'btn ' + (danger ? 'danger' : 'primary');
      const done = (v) => {
        box.classList.add('hidden');
        yes.onclick = no.onclick = box.onclick = document.onkeydown = null;
        resolve(v);
      };
      yes.onclick = () => done(true);
      no.onclick = () => done(false);
      box.onclick = (e) => { if (e.target === box) done(false); };
      document.onkeydown = (e) => { if (e.key === 'Escape') done(false); };
      box.classList.remove('hidden');
      no.focus();
    });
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
    if (page === 'users') loadUsers();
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
    const target = account && account.target;
    const vpsHost = (target && target.host) || config.vps.host;
    $('#modeInfo').textContent = `Semua trafik lewat TCP 443${vpsHost ? ` · VPS ${vpsHost}` : ''}`;
    const sideEl = $('#sideStatus');
    sideEl.querySelector('.dot').className = 'dot ' + dot;
    sideEl.lastElementChild.textContent = side;

    const missing = [];
    let goto = 'settings';
    if (account && !account.email) { missing.push('masuk dengan email di halaman Akun'); goto = 'account'; }
    else if (account && !target) {
      missing.push(account.admin ? 'isi VPS di Pengaturan, lalu setujui laptop ini di halaman Akun'
        : account.adminLocked ? 'masukkan password admin di halaman Akun'
        : 'kirim kode permintaan ke admin & tempel kode akses di halaman Akun');
      goto = account.admin && !config.vps.host ? 'settings' : 'account';
    } else if (account && account.cert && account.cert.renewSoon) {
      missing.push(`akses berakhir ${account.cert.daysLeft} hari lagi, minta perpanjangan ke admin`); goto = 'account';
    }
    if (status && !status.coreFound) missing.push('build helper: core/build.sh lalu build ulang aplikasi');
    if (privStatus && !privStatus.ready) missing.push(/^UAC/.test(privStatus.sudoers || '') ? 'tutup lalu buka lagi MBG dan pilih Yes di dialog Windows (hak administrator)' : 'pasang izin sistem macOS (sekali saja) di Pengaturan');
    $('#setupBanner').classList.toggle('hidden', !missing.length);
    $('#setupText').textContent = missing.length ? `Langkah berikutnya: ${missing.join(', ')}.` : '';
    const gotoBtn = $('#setupBanner [data-goto]');
    gotoBtn.dataset.goto = goto;
    gotoBtn.textContent = goto === 'account' ? 'Buka Akun →' : 'Buka Pengaturan →';

    const pathRows = [
      ['Jalur', 'Interface utun + SOCKS lewat SSH'],
      ['Masuk sebagai', (account && account.email) || '—'],
      ['VPS', vpsHost ? `${vpsHost}:443 (TCP)` : '—'],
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
    await refreshAccount();
    toast(account && account.target && account.target.via === 'sertifikat'
      ? 'VPS siap! Kembali ke Beranda lalu nyalakan.'
      : 'VPS siap! Setujui laptop ini di halaman Akun.');
    await refresh();
  }));
  // ---------- izin sistem macOS ----------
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
    toast('Izin sistem terpasang. Nyala/mati tidak minta password lagi.');
  }));
  $('#removePriv').addEventListener('click', (e) => withBusy(e.target, async () => {
    privStatus = await api.uninstallPrivileged();
    renderPriv();
    renderHome();
    toast('Izin sistem dicopot.');
  }));
  $('#copyPrivCmd').addEventListener('click', async () => {
    api.copy(await api.getPrivilegedCommand());
    toast('Perintah disalin. Tempel di Terminal, statusnya menyusul diperbarui.');
    setTimeout(refreshPriv, 2000);
  });

  // ---------- akun ----------
  const fmtDate = (iso) => (iso ? new Date(iso).toLocaleDateString('id-ID', { day: 'numeric', month: 'short', year: 'numeric' }) : '—');
  const fmtDateTime = (iso) => (iso ? new Date(iso).toLocaleString('id-ID', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }) : '—');
  function fillDays(sel, days = [30, 90, 180, 365]) {
    if (sel.options.length) return;
    sel.innerHTML = days.map((d) => `<option value="${d}"${d === 90 ? ' selected' : ''}>${d} hari</option>`).join('');
  }
  function accessLabel(a) {
    if (!a.cert) return a.admin && a.target ? 'Akses root admin (belum ada sertifikat)' : 'Belum ada';
    if (a.cert.expired) return `Kedaluwarsa ${fmtDate(a.cert.validTo)}`;
    return `Aktif sampai ${fmtDate(a.cert.validTo)} (${a.cert.daysLeft} hari lagi)`;
  }
  function renderAccount() {
    const a = account || {};
    const loggedIn = Boolean(a.email);
    $('#loginCard').classList.toggle('hidden', loggedIn);
    $('#accountView').classList.toggle('hidden', !loggedIn);
    $('#navUsers').classList.toggle('hidden', !a.admin);
    $('#settingsForm').classList.toggle('hidden', !a.admin);
    $('#vpsUserCard').classList.toggle('hidden', Boolean(a.admin));
    const t = a.target;
    $('#vpsUserInfo').innerHTML = [
      ['Alamat', t ? `${t.host}:443` : '— (dari kode akses)'],
      ['User', t ? t.user : '—']
    ].map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join('');
    if (!loggedIn) { renderHome(); return; }

    const rows = [
      ['Email', a.email],
      ['Peran', a.admin ? 'Admin' : a.adminLocked ? 'Admin (terkunci)' : 'Pengguna'],
      ['Akses VPN', accessLabel(a)],
      ['VPS', t ? `${t.user}@${t.host}:443` : '—']
    ];
    if (a.cert) rows.push(['Serial sertifikat', String(a.cert.serial)]);
    if (a.admin && a.caFp) rows.push(['CA admin', a.caFp]);
    $('#accountInfo').innerHTML = rows.map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join('');

    const certOk = a.cert && !a.cert.expired;
    // Admin yang memegang CA menyetujui/memperpanjang laptopnya sendiri dengan satu
    // klik; kartu tempel kode cuma untuk pengguna biasa (atau admin di laptop tanpa CA).
    const adminWithCa = Boolean(a.admin && a.caFp);
    $('#unlockCard').classList.toggle('hidden', !a.adminLocked);
    $('#selfApproveCard').classList.toggle('hidden', !a.admin);
    $('#selfTitle').textContent = certOk ? 'Perpanjang laptop ini' : 'Setujui laptop ini';
    $('#selfText').textContent = certOk
      ? `Akses laptop ini berlaku sampai ${fmtDate(a.cert.validTo)}. Perpanjang kapan saja: masa berlaku baru dihitung dari hari ini.`
      : 'Anda admin: akses laptop ini bisa disetujui langsung tanpa salin-tempel kode.';
    $('#selfApproveBtn').textContent = certOk ? 'Perpanjang' : 'Setujui & pasang';
    $('#requestCard').classList.toggle('hidden', Boolean(certOk) || adminWithCa || a.adminLocked);
    $('#requestCode').value = a.requestCode || '';
    $('#installCard').classList.toggle('hidden', adminWithCa || a.adminLocked);
    $('#installTitle').textContent = certOk ? 'Tempel kode akses baru (perpanjangan)' : '2. Tempel kode akses dari admin';
    $('#installHint').textContent = certOk
      ? 'Saat akses hampir habis, minta admin memperpanjang lalu tempel kode akses barunya di sini.'
      : 'Kode akses (TKAKSES1:…) dikirim admin setelah menyetujui kode permintaan di atas.';
    renderHome();
  }
  async function refreshAccount() {
    try { account = await api.getAccount(); } catch { /* abaikan */ }
    renderAccount();
  }
  $('#loginForm').addEventListener('submit', (e) => {
    e.preventDefault();
    withBusy(e.submitter, async () => {
      const f = e.target.elements;
      account = await api.login(f.email.value.trim(), f.password.value, f.confirm.value);
      f.password.value = '';
      f.confirm.value = '';
      renderAccount();
      toast(account.admin ? `Masuk sebagai admin ${account.email}.` : `Masuk sebagai ${account.email}. Kirim kode permintaan ke admin.`);
    });
  });
  $('#logoutBtn').addEventListener('click', (e) => withBusy(e.target, async () => {
    account = await api.logout(false);
    renderAccount();
    toast('Sudah keluar. Masuk lagi dengan email yang sama kapan saja.');
  }));
  $('#forgetBtn').addEventListener('click', async (e) => {
    if (!(await ask(`Hapus akun ${account.email} dari laptop ini? Kunci dan kode aksesnya dihapus; untuk memakai VPN lagi perlu persetujuan admin.`, 'Hapus akun', true))) return;
    withBusy(e.target, async () => { account = await api.logout(true); renderAccount(); toast('Akun dihapus dari laptop ini.'); });
  });
  // Kolom "Ulangi password" hanya untuk email yang belum punya password di laptop ini.
  async function updateConfirmRow() {
    const email = $('#loginForm').elements.email.value.trim();
    let need = false;
    if (/^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(email)) {
      try { need = !(await api.checkEmail(email)).hasPassword; } catch { /* abaikan */ }
    }
    $('#confirmRow').classList.toggle('hidden', !need);
    $('#loginForm').elements.confirm.required = need;
  }
  $('#loginForm').elements.email.addEventListener('input', () => {
    clearTimeout(updateConfirmRow.t);
    updateConfirmRow.t = setTimeout(updateConfirmRow, 300);
  });
  $('#forgotBtn').addEventListener('click', async (e) => {
    const email = $('#loginForm').elements.email.value.trim();
    if (!email) { toast('Isi email dulu, lalu klik Lupa password.', true); return; }
    if (!(await ask(`Lupa password untuk ${email}?\n\nPassword, kunci, dan kode akses email ini di laptop ini akan dihapus. Setelah itu masuk lagi dengan password baru, lalu kirim kode permintaan baru ke admin untuk disetujui ulang.`, 'Hapus dan atur ulang', true))) return;
    withBusy(e.target, async () => {
      account = await api.forgotPassword(email);
      renderAccount();
      await updateConfirmRow();
      toast('Data akun dihapus. Masuk lagi dengan password baru.');
    });
  });
  $('#unlockForm').addEventListener('submit', (e) => {
    e.preventDefault();
    withBusy(e.submitter, async () => {
      account = await api.unlockAdmin(e.target.elements.password.value);
      e.target.elements.password.value = '';
      renderAccount();
      toast('Fitur admin terbuka.');
    });
  });
  $('#copyRequest').addEventListener('click', () => { api.copy($('#requestCode').value); toast('Kode permintaan disalin. Kirim ke admin.'); });
  $('#installAccessBtn').addEventListener('click', (e) => withBusy(e.target, async () => {
    account = await api.installAccess($('#accessCodeInput').value);
    $('#accessCodeInput').value = '';
    renderAccount();
    toast('Kode akses terpasang. Nyalakan VPN dari Beranda.');
  }));
  $('#selfApproveBtn').addEventListener('click', (e) => withBusy(e.target, async () => {
    const renewing = Boolean(account && account.cert && !account.cert.expired);
    account = await api.approveSelf(Number($('#selfDays').value));
    renderAccount();
    toast(renewing ? `Diperpanjang sampai ${fmtDate(account.cert.validTo)}.` : 'Laptop ini disetujui. Nyalakan VPN dari Beranda.');
  }));

  // ---------- pengguna (admin) ----------
  const STATE_LABEL = { invited: 'Terdaftar', active: 'Aktif', expired: 'Kedaluwarsa', revoked: 'Dicabut' };
  function renderUsers(data) {
    $('#usersError').classList.add('hidden');
    $('#caWarn').classList.toggle('hidden', !data.caMismatch);
    const rows = data.users.map((u) => {
      const soon = u.state === 'active' && u.daysLeft !== null && u.daysLeft < 7;
      const badge = `<span class="badge ${soon ? 'soon' : u.state}">${STATE_LABEL[u.state] || u.state}${soon ? ` · ${u.daysLeft} hr` : ''}</span>`;
      const acts = [
        u.canRenew ? `<button class="btn ghost" data-act="renew" data-email="${esc(u.email)}">Perpanjang</button>` : '',
        u.state !== 'revoked' && u.state !== 'invited' ? `<button class="btn ghost" data-act="revoke" data-email="${esc(u.email)}">Cabut</button>` : '',
        `<button class="btn ghost" data-act="remove" data-email="${esc(u.email)}">Hapus</button>`
      ].join(' ');
      return `<tr><td>${esc(u.email)}</td><td>${badge}</td><td>${esc(fmtDate(u.validTo))}</td><td>${esc(fmtDateTime(u.lastSeen))}</td><td class="acts">${acts}</td></tr>`;
    });
    $('#usersBody').innerHTML = rows.join('') || '<tr><td colspan="5" class="muted">Belum ada email terdaftar.</td></tr>';
  }
  function usersFailed(e) {
    $('#usersError').textContent = cleanErr(e);
    $('#usersError').classList.remove('hidden');
  }
  function showIssued(res) {
    $('#issuedEmail').textContent = res.email;
    $('#issuedCode').value = res.accessCode;
    $('#issuedCard').classList.remove('hidden');
    $('#issuedCard').scrollIntoView({ behavior: 'smooth', block: 'center' });
  }
  async function loadUsers() {
    if (!account || !account.admin) return;
    try { renderUsers(await api.listUsers()); } catch (e) { usersFailed(e); }
  }
  $('#refreshUsers').addEventListener('click', (e) => withBusy(e.target, loadUsers));
  $('#addEmailsBtn').addEventListener('click', (e) => withBusy(e.target, async () => {
    const res = await api.addUsers($('#newEmails').value);
    $('#newEmails').value = '';
    renderUsers(res);
    toast(res.added.length ? `Terdaftar: ${res.added.join(', ')}` : 'Tidak ada email baru.');
  }));
  $('#approveBtn').addEventListener('click', (e) => withBusy(e.target, async () => {
    const res = await api.approveUser($('#approveCode').value, Number($('#approveDays').value));
    $('#approveCode').value = '';
    renderUsers(res);
    showIssued(res);
    toast(`Akses ${res.email} disetujui. Salin kode aksesnya.`);
    await refreshAccount();
  }));
  $('#copyIssued').addEventListener('click', () => { api.copy($('#issuedCode').value); toast('Kode akses disalin. Kirim ke pengguna.'); });
  $('#usersBody').addEventListener('click', async (e) => {
    const b = e.target.closest('button[data-act]');
    if (!b) return;
    const { act, email } = b.dataset;
    const days = Number($('#approveDays').value);
    if (act === 'revoke' && !(await ask(`Cabut akses ${email}? Sesi VPN-nya langsung diputus.`, 'Cabut', true))) return;
    if (act === 'remove' && !(await ask(`Hapus ${email} dari daftar? Aksesnya ikut dicabut.`, 'Hapus', true))) return;
    if (act === 'renew' && !(await ask(`Perpanjang akses ${email} ${days} hari dari sekarang?`, 'Perpanjang'))) return;
    withBusy(b, async () => {
      if (act === 'renew') { const res = await api.renewUser(email, days); renderUsers(res); showIssued(res); }
      if (act === 'revoke') { renderUsers(await api.revokeUser(email)); toast(`Akses ${email} dicabut.`); }
      if (act === 'remove') { renderUsers(await api.removeUser(email)); toast(`${email} dihapus.`); }
      await refreshAccount();
    });
  });

  // ---------- log ----------
  // Baris log digabung lalu digambar paling sering sekali per frame, dan isi kotak
  // dibatasi LOG_KEEP baris. Dulu tiap baris menulis ulang seluruh textContent
  // yang terus membesar; saat banjir log (SSH putus) WebView2 di Windows sampai
  // hang.
  const LOG_KEEP = 2000;
  let logLines = [];
  let logPending = false;
  function flushLog() {
    logPending = false;
    if (logLines.length > LOG_KEEP) logLines = logLines.slice(-LOG_KEEP);
    const box = $('#logBox');
    const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
    box.textContent = logLines.join('\n') + (logLines.length ? '\n' : '');
    if (atBottom) box.scrollTop = box.scrollHeight;
  }
  function appendLog(line) {
    logLines.push(line);
    if (logLines.length > LOG_KEEP * 2) logLines = logLines.slice(-LOG_KEEP); // jendela tersembunyi: rAF tidak jalan
    if (!logPending) { logPending = true; requestAnimationFrame(flushLog); }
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
    logLines = st.logs.slice(-LOG_KEEP);
    flushLog();
    $('#confPath').textContent = `Pengaturan & kunci disimpan di: ${st.configDir}`;
    fillSettings();
    fillVpnDomains();
    fillDays($('#selfDays'));
    fillDays($('#approveDays'));
    await refreshAccount();
    if (account && !account.email) go('account');
    await refreshPriv();
    await refresh();
    await refreshVpn();
    setInterval(refresh, 30000);
    setInterval(refreshPriv, 30000);
    setInterval(refreshAccount, 60000);
    setInterval(() => { if (!vpnPending) refreshVpn(); }, 3000);
  })();

  // ---------- mock untuk pratinjau di browser biasa (tanpa Wails) ----------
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
    const soon = (d) => new Date(Date.now() + d * 86400000).toISOString();
    let mockAcc = {
      email: 'admin@kantor.example.co.id', admin: true, hasKey: true, requestCode: 'TKMINTA1:contoh', caFp: 'SHA256:contohCA',
      cert: { serial: 1, validTo: soon(88), daysLeft: 88, expired: false, renewSoon: false },
      target: { host: '203.0.113.10', user: 'tunnelku', via: 'sertifikat' }
    };
    const mockUsers = () => ({
      caMismatch: false, validDays: [30, 90, 180, 365],
      users: [
        { email: 'admin@kantor.example.co.id', state: 'active', validTo: soon(88), daysLeft: 88, lastSeen: new Date().toISOString(), canRenew: true },
        { email: 'budi@kantor.example.co.id', state: 'active', validTo: soon(5), daysLeft: 5, lastSeen: soon(-1), canRenew: true },
        { email: 'sari@kantor.example.co.id', state: 'invited', validTo: null, daysLeft: null, lastSeen: null, canRenew: false },
        { email: 'lama@kantor.example.co.id', state: 'revoked', validTo: soon(-3), daysLeft: -3, lastSeen: soon(-20), canRenew: false }
      ]
    });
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
      installPrivileged: async () => { emit('Izin sistem terpasang (pratinjau).'); return mockPriv(true); },
      uninstallPrivileged: async () => mockPriv(false),
      getPrivilegedCommand: async () => 'sudo bash -c "…"',
      getTunSocksStatus: async () => ({
        running: vpnOn, wanted: vpnOn, busy: false, online: vpnOn, iface: 'utun6',
        socksDown: 0, activeConns: vpnOn ? 7 : 0, openedConns: vpnOn ? 134 : 0, failedConns: vpnOn ? 2 : 0
      }),
      getAccount: async () => mockAcc,
      unlockAdmin: async () => mockAcc,
      checkEmail: async () => ({ admin: false, hasPassword: false }),
      forgotPassword: async () => mockAcc,
      login: async (email) => { mockAcc = { ...mockAcc, email, admin: true, requestCode: 'TKMINTA1:contoh' }; return mockAcc; },
      logout: async () => { mockAcc = { email: '', admin: false }; return mockAcc; },
      installAccess: async () => mockAcc,
      approveSelf: async () => mockAcc,
      listUsers: async () => mockUsers(),
      addUsers: async () => ({ ...mockUsers(), added: [] }),
      approveUser: async () => ({ ...mockUsers(), email: 'budi@kantor.example.co.id', accessCode: 'TKAKSES1:contoh' }),
      renewUser: async (email) => ({ ...mockUsers(), email, accessCode: 'TKAKSES1:contoh' }),
      revokeUser: async () => mockUsers(),
      removeUser: async () => mockUsers(),
      openUrl: async (u) => window.open(u, '_blank'),
      copy: async (t) => navigator.clipboard && navigator.clipboard.writeText(t).catch(() => {}),
      onLog: (cb) => listeners.push(cb)
    };
  }
})();
