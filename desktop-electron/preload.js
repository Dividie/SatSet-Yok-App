'use strict';
/*
 * Jembatan IPC minimal & whitelist. Renderer tidak punya akses Node/fs;
 * hanya fungsi-fungsi ini yang terekspos sebagai window.satset.
 */
const { contextBridge, ipcRenderer, webUtils } = require('electron');

const EVENT_CHANNELS = ['state', 'status', 'progress', 'prompt', 'prompt-close', 'success', 'toast', 'history', 'theme'];

contextBridge.exposeInMainWorld('satset', {
  getState: () => ipcRenderer.invoke('get-state'),
  setProfile: (name, avatarColor) => ipcRenderer.invoke('set-profile', { name, avatarColor }),
  setTheme: (theme) => ipcRenderer.invoke('set-theme', { theme }),
  setPrivate: (on) => ipcRenderer.invoke('set-private', { on }),
  rotateCodes: () => ipcRenderer.invoke('rotate-codes'),
  discover: () => ipcRenderer.invoke('discover'),
  toggleFavorite: (name) => ipcRenderer.invoke('toggle-favorite', { name }),
  pickFiles: () => ipcRenderer.invoke('pick-files'),
  pickFolder: () => ipcRenderer.invoke('pick-folder'),
  addPaths: (paths) => ipcRenderer.invoke('add-paths', { paths }),
  pasteClipboard: () => ipcRenderer.invoke('paste-clipboard'),
  sendFiles: (deviceId, files, pin) => ipcRenderer.invoke('send-files', { deviceId, files, pin }),
  sendText: (deviceId, text, pin) => ipcRenderer.invoke('send-text', { deviceId, text, pin }),
  cancelSend: () => ipcRenderer.invoke('cancel-send'),
  promptRespond: (accept) => ipcRenderer.invoke('prompt-respond', { accept }),
  historyOpen: (index) => ipcRenderer.invoke('history-open', { index }),
  historyClear: () => ipcRenderer.invoke('history-clear'),
  pickDownloadDir: () => ipcRenderer.invoke('pick-download-dir'),
  resetDownloadDir: () => ipcRenderer.invoke('reset-download-dir'),
  openDownloadDir: () => ipcRenderer.invoke('open-download-dir'),
  copyText: (text) => ipcRenderer.invoke('copy-text', { text }),
  // Path file hasil drag-and-drop / paste dari Explorer (API Electron 33+).
  getPathForFile: (file) => {
    try { return webUtils.getPathForFile(file); } catch { return ''; }
  },
  on: (channel, callback) => {
    if (!EVENT_CHANNELS.includes(channel) || typeof callback !== 'function') return () => {};
    const listener = (_event, payload) => callback(payload);
    ipcRenderer.on(channel, listener);
    return () => ipcRenderer.removeListener(channel, listener);
  },
});
