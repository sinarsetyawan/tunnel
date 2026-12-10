// Jembatan window.api (dipakai renderer/app.js) ke metode Go di app.go.
// Wails menolak promise dengan teks biasa; dibungkus jadi Error supaya e.message ada.
(function () {
  const call = (name) => (...args) => {
    const fn = window.go && window.go.main && window.go.main.App && window.go.main.App[name];
    if (!fn) return Promise.reject(new Error('Aplikasi belum siap, coba lagi.'));
    return fn(...args).catch((e) => { throw e instanceof Error ? e : new Error(String(e)); });
  };
  const names = [
    'getState', 'getStatus', 'saveConfig', 'provision',
    'getPrivilegedStatus', 'installPrivileged', 'uninstallPrivileged', 'getPrivilegedCommand',
    'startTunSocks', 'stopTunSocks', 'getTunSocksStatus',
    'getAccount', 'checkEmail', 'login', 'forgotPassword', 'unlockAdmin', 'logout', 'installAccess',
    'listUsers', 'addUsers', 'approveUser', 'renewUser', 'revokeUser', 'removeUser', 'approveSelf',
    'openUrl', 'copy'
  ];
  const goName = { getAccount: 'GetAccount', openUrl: 'OpenUrl' };
  const api = {};
  for (const n of names) api[n] = call(goName[n] || n[0].toUpperCase() + n.slice(1));
  api.onLog = (cb) => {
    const sub = () => window.runtime.EventsOn('log', cb);
    if (window.runtime) sub(); else window.addEventListener('DOMContentLoaded', sub);
  };
  window.api = api;

  // Teks khusus OS (lihat .win-only / .mac-only di style.css).
  if (/Windows/.test(navigator.userAgent)) document.documentElement.classList.add('win');

  // Area judul jendela yang bisa diseret (Electron: -webkit-app-region).
  const st = document.createElement('style');
  st.textContent = '.drag{--wails-draggable:drag}';
  document.head.appendChild(st);
})();
