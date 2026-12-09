const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('api', {
  getState: () => ipcRenderer.invoke('state:get'),
  getStatus: () => ipcRenderer.invoke('status:get'),
  saveConfig: (patch) => ipcRenderer.invoke('config:save', patch),
  connect: () => ipcRenderer.invoke('tunnel:connect'),
  disconnect: () => ipcRenderer.invoke('tunnel:disconnect'),
  provision: () => ipcRenderer.invoke('vps:provision'),
  regenerateKeys: () => ipcRenderer.invoke('keys:regenerate'),
  getPrivilegedStatus: () => ipcRenderer.invoke('privileged:status'),
  installPrivileged: () => ipcRenderer.invoke('privileged:install'),
  uninstallPrivileged: () => ipcRenderer.invoke('privileged:uninstall'),
  getPrivilegedCommand: () => ipcRenderer.invoke('privileged:command'),
  startTunSocks: () => ipcRenderer.invoke('tunsocks:start'),
  stopTunSocks: () => ipcRenderer.invoke('tunsocks:stop'),
  getTunSocksStatus: () => ipcRenderer.invoke('tunsocks:status'),
  openUrl: (url) => ipcRenderer.invoke('open:url', url),
  copy: (text) => ipcRenderer.invoke('clipboard:copy', text),
  onLog: (cb) => ipcRenderer.on('log', (_e, line) => cb(line))
});
