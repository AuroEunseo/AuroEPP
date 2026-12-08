const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('agentApi', {
  getState: () => ipcRenderer.invoke('get-state'),
  saveConfig: (ip, port) => ipcRenderer.invoke('save-config', { ip, port }),
  restartService: () => ipcRenderer.invoke('restart-service'),
  getTasks: () => ipcRenderer.invoke('get-tasks'),
  openLog: () => ipcRenderer.invoke('open-log'),
  onNavigate: (cb) => ipcRenderer.on('navigate', (_e, view) => cb(view)),
  catalogList: () => ipcRenderer.invoke('catalog-list'),
  catalogIcon: (id, rev) => ipcRenderer.invoke('catalog-icon', { id, rev }),
  catalogRequest: (id) => ipcRenderer.invoke('catalog-request', { id }),
  catalogHistory: () => ipcRenderer.invoke('catalog-history'),
  copyFingerprint: () => ipcRenderer.invoke('copy-fingerprint'),
  repinServer: () => ipcRenderer.invoke('repin-server'),
  relaunchAdmin: () => ipcRenderer.invoke('relaunch-admin'),
  usbRequest: (mode, minutes, reason) => ipcRenderer.invoke('usb-request', { mode, minutes, reason }),
  usbCode: (code) => ipcRenderer.invoke('usb-code', { code }),
});