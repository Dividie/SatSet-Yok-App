'use strict';
/*
 * SatSet Yok v4.0.2 — Electron main process.
 * Jendela aplikasi sendiri (bukan browser): renderer lokal file://,
 * contextIsolation + sandbox, tanpa nodeIntegration, IPC whitelist.
 * Protokol/jaringan semua di core.js (Node stdlib).
 */
const { app, BrowserWindow, Tray, Menu, Notification, dialog, ipcMain,
  clipboard, shell, nativeTheme, nativeImage } = require('electron');
const path = require('path');
const fs = require('fs');
const fsp = require('fs/promises');
const os = require('os');
const crypto = require('crypto');
const QRCode = require('qrcode');
const core = require('./core');

const VERSION = '4.0.2';
let win = null;
let tray = null;
let receiver = null;
let settings = null;
let pendingPrompt = null; // {resolve}
let currentSend = null; // AbortController
let discovering = false;
const deviceCache = new Map(); // id -> {ip, port, name, mode, private} (IP tidak pernah ke renderer)
const tempFiles = new Set();

/* ---------------- settings + migrasi v3 ---------------- */

function settingsFile() {
  return path.join(app.getPath('userData'), 'settings.json');
}
function defaultSettings() {
  return {
    name: core.defaultDeviceName(),
    avatarColor: 0,
    theme: 'light', // light | dark | system (default Terang)
    favorites: [],
    history: [],
    downloadDir: '',
  };
}
function normalizeSettings(raw) {
  const s = { ...defaultSettings(), ...(raw && typeof raw === 'object' ? raw : {}) };
  s.name = core.sanitizeDeviceName(s.name);
  s.avatarColor = Number.isInteger(s.avatarColor) ? Math.min(7, Math.max(0, s.avatarColor)) : 0;
  if (!['light', 'dark', 'system'].includes(s.theme)) s.theme = 'light';
  s.favorites = Array.isArray(s.favorites) ? s.favorites.filter((x) => typeof x === 'string').slice(0, 100) : [];
  s.history = Array.isArray(s.history) ? s.history.filter((x) => x && typeof x === 'object').slice(0, 50) : [];
  s.downloadDir = typeof s.downloadDir === 'string' ? s.downloadDir : '';
  return s;
}
function loadSettings() {
  try {
    const raw = fs.readFileSync(settingsFile(), 'utf8');
    return normalizeSettings(JSON.parse(raw));
  } catch { /* belum ada: coba migrasi dari desktop Go v3 */ }
  try {
    const appData = process.env.APPDATA;
    if (appData) {
      const legacy = path.join(appData, 'SatSet Yok', 'settings.json');
      const raw = fs.readFileSync(legacy, 'utf8');
      const migrated = normalizeSettings(JSON.parse(raw));
      // Simpan segera ke lokasi baru agar migrasi hanya sekali.
      setImmediate(() => saveSettings(migrated));
      return migrated;
    }
  } catch { /* tidak ada settings lama */ }
  return defaultSettings();
}
let saveTimer = null;
function saveSettings(s = settings) {
  try {
    const file = settingsFile();
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(s, null, 2), 'utf8');
    fs.renameSync(tmp, file);
  } catch { /* settings gagal disimpan tidak boleh menjatuhkan aplikasi */ }
}
function saveSettingsSoon() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => saveSettings(), 250);
}
function addHistory(entry) {
  settings.history.unshift({ time: Math.floor(Date.now() / 1000), ...entry });
  settings.history = settings.history.slice(0, 50);
  saveSettingsSoon();
  sendToRenderer('history', settings.history);
}

/* ---------------- util main ---------------- */

function sendToRenderer(channel, payload) {
  if (win && !win.isDestroyed()) win.webContents.send(channel, payload);
}
function toast(message, kind = 'info') {
  sendToRenderer('toast', { message, kind });
}
function notify(title, body) {
  try {
    if (Notification.isSupported()) {
      const n = new Notification({ title, body, icon: path.join(__dirname, 'assets', 'icon.png') });
      n.on('click', showWindow);
      n.show();
    }
  } catch { /* notifikasi gagal tidak fatal */ }
}
function showWindow() {
  if (!win) return;
  if (win.isMinimized()) win.restore();
  win.show();
  win.focus();
}
function effectiveDark() {
  if (settings.theme === 'dark') return true;
  if (settings.theme === 'light') return false;
  return nativeTheme.shouldUseDarkColors;
}
function applyTheme() {
  nativeTheme.themeSource = settings.theme === 'system' ? 'system' : settings.theme;
  if (win && !win.isDestroyed() && typeof win.setTitleBarOverlay === 'function') {
    const dark = effectiveDark();
    try {
      win.setTitleBarOverlay({
        color: dark ? '#0b1220' : '#eef3fd',
        symbolColor: dark ? '#edf2ff' : '#14213d',
        height: 40,
      });
    } catch { /* platform tanpa overlay */ }
  }
  sendToRenderer('theme', { theme: settings.theme, dark: effectiveDark() });
}
async function qrDataUrl() {
  if (!receiver || !receiver.privateMode) return '';
  try {
    return await QRCode.toDataURL(receiver.qrPayload(), {
      errorCorrectionLevel: 'M', margin: 1, width: 360,
      color: { dark: '#0b1e4b', light: '#ffffff' },
    });
  } catch {
    return '';
  }
}
async function publicState() {
  return {
    version: VERSION,
    settings: {
      name: settings.name,
      avatarColor: settings.avatarColor,
      theme: settings.theme,
      favorites: settings.favorites,
      history: settings.history,
      downloadDir: settings.downloadDir,
    },
    dark: effectiveDark(),
    privateMode: receiver ? receiver.privateMode : false,
    pin: receiver && receiver.privateMode ? receiver.pin : '',
    qrDataUrl: await qrDataUrl(),
    downloadDirEffective: receiver ? receiver.effectiveDownloadDir() : core.defaultDownloadDir(),
  };
}
async function pushState() {
  sendToRenderer('state', await publicState());
}
function trackTemp(filePath) {
  tempFiles.add(filePath);
  return filePath;
}
function cleanupTemp(filePath) {
  if (tempFiles.delete(filePath)) fsp.unlink(filePath).catch(() => {});
}
function cleanupAllTemp() {
  for (const f of tempFiles) { try { fs.unlinkSync(f); } catch { /* abaikan */ } }
  tempFiles.clear();
}
function tempPath(name) {
  const dir = path.join(os.tmpdir(), 'satset-yok');
  fs.mkdirSync(dir, { recursive: true });
  return path.join(dir, `${crypto.randomBytes(6).toString('hex')}-${name}`);
}
async function fileInfo(filePath, extra = {}) {
  const st = await fsp.stat(filePath);
  return { path: filePath, name: path.basename(filePath), size: st.size, ...extra };
}
async function zipFolderToTemp(folderPath) {
  const zipName = core.sanitizeFilename(path.basename(path.resolve(folderPath))) + '.zip';
  const out = trackTemp(tempPath(zipName));
  let lastSent = 0;
  const result = await core.zipFolder(folderPath, out, {
    onProgress: (done, total, name) => {
      const now = Date.now();
      if (now - lastSent < 120 && done < total) return;
      lastSent = now;
      sendToRenderer('progress', { direction: 'zip', done, total, name: path.basename(name || ''), label: 'Menyiapkan arsip folder…' });
    },
  });
  sendToRenderer('progress', { direction: 'zip', done: 0, total: 0, name: '', label: '' });
  return { path: out, name: result.name, size: result.size, temp: true, skipped: result.skipped };
}
async function pathsToFileInfos(paths) {
  const infos = [];
  const errors = [];
  for (const p of paths || []) {
    if (typeof p !== 'string' || !p) continue;
    try {
      const st = await fsp.stat(p);
      if (st.isDirectory()) infos.push(await zipFolderToTemp(p));
      else if (st.isFile()) infos.push(await fileInfo(p));
      else errors.push(`"${path.basename(p)}" tidak dapat dikirim.`);
    } catch (e) {
      errors.push(e.message || `Gagal menyiapkan "${path.basename(p)}".`);
    }
  }
  return { files: infos, errors };
}
function makeProgressSender(direction, label) {
  let lastSent = 0;
  let startTime = Date.now();
  let startBytes = 0;
  return (done, total, name) => {
    const now = Date.now();
    if (done === 0) { startTime = now; startBytes = 0; }
    if (now - lastSent < 100 && done < total) return;
    lastSent = now;
    const elapsed = (now - startTime) / 1000;
    const speed = elapsed > 0.3 ? (done - startBytes) / elapsed : 0;
    const eta = speed > 0 && total > done ? (total - done) / speed : 0;
    sendToRenderer('progress', { direction, done, total, name: name || '', label, speed, eta });
  };
}

/* ---------------- receiver wiring ---------------- */

function setupReceiver() {
  receiver = new core.Receiver({
    deviceName: settings.name,
    downloadDir: settings.downloadDir || undefined,
    onStatus: (text) => sendToRenderer('status', { text }),
    onProgress: makeProgressSender('receive', 'Menerima…'),
    onPrompt: (manifest) => new Promise((resolve) => {
      if (pendingPrompt) { resolve(false); return; }
      pendingPrompt = { resolve, manifest };
      const summary = manifest.kind === 'text'
        ? `Teks dari ${manifest.sender}`
        : `${manifest.files.length} file dari ${manifest.sender} (${core.formatBytes(manifest.total)})`;
      notify('SatSet Yok — Permintaan Masuk', summary + '. Buka aplikasi untuk meninjau kiriman ini.');
      if (win && !win.isDestroyed()) win.flashFrame(true);
      sendToRenderer('prompt', {
        sender: manifest.sender,
        kind: manifest.kind,
        total: manifest.total,
        files: (manifest.files || []).map((f) => ({ name: f.name, size: f.size })),
        text: manifest.kind === 'text' ? manifest.text : '',
      });
      // Pengirim menunggu maks 180 dtk; jangan gantung prompt selamanya.
      setTimeout(() => {
        if (pendingPrompt && pendingPrompt.resolve === resolve) {
          pendingPrompt = null;
          sendToRenderer('prompt-close', {});
          resolve(false);
        }
      }, 175000).unref?.();
    }),
    onTextReceived: (sender, text) => {
      clipboard.writeText(text);
      addHistory({
        direction: 'in', kind: 'text',
        title: text.length > 80 ? text.slice(0, 80) + '…' : text,
        device: sender, size: Buffer.byteLength(text, 'utf8'), ok: true, text,
      });
      notify('SatSet Yok', `Teks dari ${sender} telah diterima dan disalin ke clipboard.`);
      sendToRenderer('success', { title: 'Teks diterima', detail: `Dari ${sender} • telah disalin ke clipboard` });
    },
    onDone: ({ files, manifest }) => {
      if (manifest.kind !== 'files') return;
      addHistory({
        direction: 'in', kind: 'file',
        title: files.length === 1 ? path.basename(files[0]) : `${files.length} file`,
        device: manifest.sender, size: manifest.total, ok: true,
        path: files[0] || '',
      });
      notify('SatSet Yok', `Selesai menerima ${files.length} file dari ${manifest.sender}.`);
      sendToRenderer('success', {
        title: 'File diterima',
        detail: `${files.length} file dari ${manifest.sender} • tersimpan di folder tujuan`,
      });
      pushState();
    },
    onError: (err, { files, manifest }) => {
      addHistory({
        direction: 'in', kind: manifest && manifest.kind === 'text' ? 'text' : 'file',
        title: manifest && manifest.files && manifest.files.length
          ? (manifest.files.length === 1 ? manifest.files[0].name : `${manifest.files.length} file`)
          : 'Kiriman masuk',
        device: (manifest && manifest.sender) || 'Perangkat lain',
        size: (manifest && manifest.total) || 0, ok: false, note: err.message,
        path: (files && files[0]) || '',
      });
      toast('Kiriman tidak dapat diterima. ' + err.message, 'error');
    },
    onStateChange: () => { pushState(); },
  });
}

/* ---------------- window & tray ---------------- */

function createWindow() {
  const dark = effectiveDark();
  win = new BrowserWindow({
    width: 1120,
    height: 720,
    minWidth: 920,
    minHeight: 620,
    show: false,
    autoHideMenuBar: true,
    title: 'SatSet Yok',
    icon: path.join(__dirname, 'assets', 'icon.png'),
    backgroundColor: dark ? '#0b1220' : '#eef3fd',
    titleBarStyle: 'hidden',
    titleBarOverlay: {
      color: dark ? '#0b1220' : '#eef3fd',
      symbolColor: dark ? '#edf2ff' : '#14213d',
      height: 40,
    },
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  });
  win.removeMenu();
  win.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  win.once('ready-to-show', () => win.show());
  // Keamanan: renderer hanya boleh memuat file lokal aplikasi ini.
  win.webContents.on('will-navigate', (event, url) => {
    if (!url.startsWith('file://')) event.preventDefault();
  });
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.session.setPermissionRequestHandler((_wc, _perm, cb) => cb(false));
  win.on('closed', () => { win = null; });
}

function createTray() {
  try {
    let icon = nativeImage.createFromPath(path.join(__dirname, 'assets', 'icon.png'));
    if (!icon.isEmpty()) icon = icon.resize({ width: 16, height: 16 });
    tray = new Tray(icon);
    tray.setToolTip('SatSet Yok — Siap menerima');
    tray.setContextMenu(Menu.buildFromTemplate([
      { label: 'Buka SatSet Yok', click: showWindow },
      { type: 'separator' },
      { label: 'Keluar', click: () => app.quit() },
    ]));
    tray.on('click', showWindow);
  } catch { /* tray gagal tidak fatal */ }
}

/* ---------------- IPC (whitelist) ---------------- */

function registerIpc() {
  ipcMain.handle('get-state', () => publicState());

  ipcMain.handle('set-profile', async (_e, { name, avatarColor } = {}) => {
    settings.name = core.sanitizeDeviceName(name || settings.name);
    if (Number.isInteger(avatarColor)) settings.avatarColor = Math.min(7, Math.max(0, avatarColor));
    saveSettingsSoon();
    if (receiver) receiver.setDeviceName(settings.name);
    await pushState();
    return { ok: true, name: settings.name };
  });

  ipcMain.handle('set-theme', async (_e, { theme } = {}) => {
    if (['light', 'dark', 'system'].includes(theme)) {
      settings.theme = theme;
      saveSettingsSoon();
      applyTheme();
      await pushState();
    }
    return { ok: true, theme: settings.theme, dark: effectiveDark() };
  });

  ipcMain.handle('set-private', async (_e, { on } = {}) => {
    if (receiver) receiver.setPrivate(!!on);
    await pushState();
    return publicState();
  });

  ipcMain.handle('rotate-codes', async () => {
    if (receiver) receiver.rotateCodes();
    await pushState();
    return publicState();
  });

  ipcMain.handle('discover', async () => {
    if (discovering) return { devices: [...deviceCache.entries()].map(([id, d]) => publicDevice(id, d)) };
    discovering = true;
    try {
      const found = await core.discover({ timeoutMs: 1800 });
      deviceCache.clear();
      for (const d of found) {
        const id = crypto.createHash('sha256').update(d.ip + '|' + d.name).digest('hex').slice(0, 16);
        deviceCache.set(id, d);
      }
      const devices = [...deviceCache.entries()].map(([id, d]) => publicDevice(id, d));
      devices.sort((a, b) => {
        const fa = settings.favorites.includes(a.name) ? 0 : 1;
        const fb = settings.favorites.includes(b.name) ? 0 : 1;
        return fa - fb || a.name.localeCompare(b.name);
      });
      return { devices };
    } finally {
      discovering = false;
    }
  });

  ipcMain.handle('toggle-favorite', async (_e, { name } = {}) => {
    const clean = core.sanitizeDeviceName(name || '');
    const i = settings.favorites.indexOf(clean);
    if (i >= 0) settings.favorites.splice(i, 1);
    else settings.favorites.push(clean);
    saveSettingsSoon();
    await pushState();
    return { ok: true, favorites: settings.favorites };
  });

  ipcMain.handle('pick-files', async () => {
    const result = await dialog.showOpenDialog(win, {
      title: 'Pilih File untuk Dikirim',
      properties: ['openFile', 'multiSelections'],
    });
    if (result.canceled || !result.filePaths.length) return { files: [], errors: [] };
    return pathsToFileInfos(result.filePaths);
  });

  ipcMain.handle('pick-folder', async () => {
    const result = await dialog.showOpenDialog(win, {
      title: 'Pilih Folder untuk Dikirim',
      properties: ['openDirectory'],
    });
    if (result.canceled || !result.filePaths.length) return { files: [], errors: [] };
    try {
      const info = await zipFolderToTemp(result.filePaths[0]);
      return { files: [info], errors: [] };
    } catch (e) {
      return { files: [], errors: [e.message] };
    }
  });

  ipcMain.handle('add-paths', async (_e, { paths } = {}) => {
    return pathsToFileInfos(Array.isArray(paths) ? paths.slice(0, 1000) : []);
  });

  ipcMain.handle('paste-clipboard', async () => {
    try {
      const image = clipboard.readImage();
      if (image && !image.isEmpty()) {
        const stamp = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 19);
        const out = trackTemp(tempPath(`Screenshot-${stamp}.png`));
        await fsp.writeFile(out, image.toPNG());
        return { kind: 'file', file: await fileInfo(out, { temp: true }) };
      }
    } catch { /* lanjut ke teks */ }
    const text = clipboard.readText();
    if (text) return { kind: 'text', text };
    return { kind: 'empty' };
  });

  ipcMain.handle('send-files', async (_e, { deviceId, files, pin } = {}) => {
    const device = deviceCache.get(deviceId);
    if (!device) return { ok: false, code: 'NO_DEVICE', message: 'Perangkat tujuan tidak lagi ditemukan. Pilih Perbarui, lalu pilih perangkat kembali.' };
    if (!Array.isArray(files) || files.length === 0) return { ok: false, code: 'NO_FILES', message: 'Pilih file terlebih dahulu.' };
    if (currentSend) return { ok: false, code: 'BUSY_SELF', message: 'Pengiriman lain masih berlangsung. Tunggu hingga selesai.' };
    const isPrivate = !!(pin && String(pin).trim());
    const token = isPrivate ? String(pin).trim() : core.OPEN_TOKEN;
    currentSend = new AbortController();
    const total = files.reduce((a, f) => a + (Number(f.size) || 0), 0);
    try {
      await core.sendFiles({
        ip: device.ip, port: device.port, token, isPrivate,
        deviceName: settings.name,
        files: files.map((f) => ({ path: f.path, name: f.name })),
        signal: currentSend.signal,
        onStatus: (text) => sendToRenderer('status', { text }),
        onProgress: makeProgressSender('send', 'Mengirim…'),
      });
      for (const f of files) if (f.temp) cleanupTemp(f.path);
      addHistory({
        direction: 'out', kind: 'file',
        title: files.length === 1 ? files[0].name : `${files.length} file`,
        device: device.name, size: total, ok: true,
        path: files.length === 1 && !files[0].temp ? files[0].path : '',
      });
      sendToRenderer('progress', { direction: 'send', done: 0, total: 0, name: '', label: '' });
      return { ok: true };
    } catch (e) {
      sendToRenderer('progress', { direction: 'send', done: 0, total: 0, name: '', label: '' });
      if (e.code !== 'NEED_CODE' && e.code !== 'WRONG_PIN') {
        addHistory({
          direction: 'out', kind: 'file',
          title: files.length === 1 ? files[0].name : `${files.length} file`,
          device: device.name, size: total, ok: false, note: e.message,
          path: files.length === 1 && !files[0].temp ? files[0].path : '',
        });
      }
      return { ok: false, code: e.code || 'ERROR', message: e.message };
    } finally {
      currentSend = null;
    }
  });

  ipcMain.handle('send-text', async (_e, { deviceId, text, pin } = {}) => {
    const device = deviceCache.get(deviceId);
    if (!device) return { ok: false, code: 'NO_DEVICE', message: 'Perangkat tujuan tidak lagi ditemukan. Pilih Perbarui, lalu pilih perangkat kembali.' };
    if (currentSend) return { ok: false, code: 'BUSY_SELF', message: 'Pengiriman lain masih berlangsung. Tunggu hingga selesai.' };
    const isPrivate = !!(pin && String(pin).trim());
    const token = isPrivate ? String(pin).trim() : core.OPEN_TOKEN;
    currentSend = new AbortController();
    try {
      await core.sendText({
        ip: device.ip, port: device.port, token, isPrivate,
        deviceName: settings.name, text: String(text || ''),
        signal: currentSend.signal,
        onStatus: (t) => sendToRenderer('status', { text: t }),
      });
      addHistory({
        direction: 'out', kind: 'text',
        title: String(text).length > 80 ? String(text).slice(0, 80) + '…' : String(text),
        device: device.name, size: Buffer.byteLength(String(text), 'utf8'), ok: true, text: String(text),
      });
      return { ok: true };
    } catch (e) {
      if (e.code !== 'NEED_CODE' && e.code !== 'WRONG_PIN') {
        addHistory({
          direction: 'out', kind: 'text',
          title: String(text).length > 80 ? String(text).slice(0, 80) + '…' : String(text),
          device: device.name, size: Buffer.byteLength(String(text || ''), 'utf8'),
          ok: false, note: e.message, text: String(text || ''),
        });
      }
      return { ok: false, code: e.code || 'ERROR', message: e.message };
    } finally {
      currentSend = null;
    }
  });

  ipcMain.handle('cancel-send', async () => {
    if (currentSend) currentSend.abort();
    return { ok: true };
  });

  ipcMain.handle('prompt-respond', async (_e, { accept } = {}) => {
    if (pendingPrompt) {
      const { resolve } = pendingPrompt;
      pendingPrompt = null;
      if (win && !win.isDestroyed()) win.flashFrame(false);
      resolve(!!accept);
    }
    return { ok: true };
  });

  ipcMain.handle('history-open', async (_e, { index } = {}) => {
    const entry = settings.history[index];
    if (!entry) return { ok: false, message: 'Catatan riwayat tidak ditemukan.' };
    if (entry.kind === 'text' && entry.text) {
      clipboard.writeText(entry.text);
      return { ok: true, kind: 'text', message: 'Teks telah disalin ulang ke clipboard.' };
    }
    if (entry.path) {
      try {
        await fsp.access(entry.path);
      } catch {
        return { ok: false, message: 'File tidak lagi tersedia di folder tujuan.' };
      }
      const err = await shell.openPath(entry.path);
      if (err) return { ok: false, message: 'File tidak dapat dibuka. ' + err };
      return { ok: true, kind: 'file' };
    }
    return { ok: false, message: 'Catatan riwayat lama ini tidak menyimpan lokasi file atau teks.' };
  });

  ipcMain.handle('history-clear', async () => {
    settings.history = [];
    saveSettingsSoon();
    sendToRenderer('history', settings.history);
    return { ok: true };
  });

  ipcMain.handle('pick-download-dir', async () => {
    const result = await dialog.showOpenDialog(win, {
      title: 'Pilih Folder Tujuan',
      properties: ['openDirectory', 'createDirectory'],
    });
    if (result.canceled || !result.filePaths.length) return { ok: false };
    settings.downloadDir = result.filePaths[0];
    saveSettingsSoon();
    if (receiver) receiver.setDownloadDir(settings.downloadDir);
    await pushState();
    return { ok: true, downloadDir: settings.downloadDir };
  });

  ipcMain.handle('reset-download-dir', async () => {
    settings.downloadDir = '';
    saveSettingsSoon();
    if (receiver) receiver.setDownloadDir('');
    await pushState();
    return { ok: true };
  });

  ipcMain.handle('open-download-dir', async () => {
    const dir = receiver ? receiver.effectiveDownloadDir() : core.defaultDownloadDir();
    await fsp.mkdir(dir, { recursive: true }).catch(() => {});
    const err = await shell.openPath(dir);
    return err ? { ok: false, message: err } : { ok: true };
  });

  ipcMain.handle('copy-text', async (_e, { text } = {}) => {
    clipboard.writeText(String(text || ''));
    return { ok: true };
  });
}
function publicDevice(id, d) {
  return { id, name: d.name, mode: d.mode, private: d.private, favorite: settings.favorites.includes(d.name) };
}

/* ---------------- lifecycle ---------------- */

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', showWindow);

  process.on('uncaughtException', (err) => {
    try {
      dialog.showErrorBox('SatSet Yok',
        'Terjadi kesalahan yang tidak terduga, tetapi aplikasi tetap berjalan.\n\n' + (err && err.message ? err.message : String(err)));
    } catch { /* abaikan */ }
  });
  process.on('unhandledRejection', () => { /* dicatat diam-diam, UI dapat toast dari jalur error masing-masing */ });

  app.whenReady().then(async () => {
    settings = loadSettings();
    nativeTheme.themeSource = settings.theme === 'system' ? 'system' : settings.theme;
    nativeTheme.on('updated', () => { if (settings.theme === 'system') applyTheme(); });
    registerIpc();
    setupReceiver();
    createWindow();
    createTray();
    try {
      await receiver.start();
      sendToRenderer('status', { text: 'Siap menerima. Perangkat lain di jaringan Wi-Fi yang sama dapat menemukan perangkat ini.' });
    } catch (e) {
      dialog.showErrorBox('SatSet Yok',
        'Port penerimaan (47822) tidak dapat dibuka. Mungkin SatSet Yok lain masih berjalan, ' +
        'atau firewall maupun antivirus memblokirnya.\n\n' + e.message);
      sendToRenderer('status', { text: 'Penerimaan belum aktif karena port 47822 tidak dapat dibuka.' });
    }
    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
      else showWindow();
    });
  });

  app.on('window-all-closed', () => {
    app.quit();
  });
  app.on('before-quit', () => {
    if (receiver) receiver.stop();
    cleanupAllTemp();
    if (settings) saveSettings();
    if (tray) { try { tray.destroy(); } catch { /* abaikan */ } }
  });
}
