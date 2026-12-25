'use strict';
/* SatSet Yok v4 renderer — semua state dari main via window.satset (IPC). */
(function () {
  const $ = (id) => document.getElementById(id);
  const AVATAR_GRADIENTS = [
    ['#3d7bff', '#1d4ed8'], ['#14b8a6', '#0f766e'], ['#a855f7', '#7e22ce'], ['#ec4899', '#be185d'],
    ['#f59e0b', '#ea580c'], ['#22c55e', '#15803d'], ['#ef4444', '#b91c1c'], ['#6366f1', '#4338ca'],
  ];

  const state = {
    settings: { name: 'Perangkat ini', avatarColor: 0, theme: 'light', favorites: [], history: [], downloadDir: '' },
    dark: false,
    privateMode: false,
    pin: '',
    qrDataUrl: '',
    downloadDirEffective: '',
    page: 'kirim',
    mode: 'file',
    files: [],
    devices: [],
    selectedDeviceId: null,
    discovering: false,
    sending: false,
    pinForDevice: {}, // deviceId -> PIN yang sudah dimasukkan sesi ini
    pendingPinAction: null,
  };
  let discoverTimer = null;
  let successTimer = null;

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function formatBytes(n) {
    const v = Number(n) || 0;
    if (v < 1024) return v + ' B';
    const units = ['KB', 'MB', 'GB', 'TB'];
    let x = v / 1024, i = 0;
    while (x >= 1024 && i < units.length - 1) { x /= 1024; i++; }
    const str = x >= 100 ? x.toFixed(0) : x >= 10 ? x.toFixed(1) : x.toFixed(2);
    return str.replace('.', ',') + ' ' + units[i];
  }
  function initialOf(name) {
    const s = String(name || '?').trim();
    return (s[0] || '?').toUpperCase();
  }
  function gradientForName(name) {
    let h = 0;
    for (const ch of String(name || '')) h = (h * 31 + ch.codePointAt(0)) >>> 0;
    return AVATAR_GRADIENTS[h % AVATAR_GRADIENTS.length];
  }
  function paintAvatar(el, name, colorIndex) {
    const g = colorIndex == null ? gradientForName(name) : AVATAR_GRADIENTS[colorIndex % 8];
    el.style.background = `linear-gradient(135deg, ${g[0]}, ${g[1]})`;
    el.textContent = initialOf(name);
  }
  function toast(message, kind) {
    const stack = $('toast-stack');
    const el = document.createElement('div');
    el.className = 'toast' + (kind ? ' ' + kind : '');
    el.textContent = message;
    stack.appendChild(el);
    setTimeout(() => {
      el.classList.add('leaving');
      setTimeout(() => el.remove(), 280);
    }, kind === 'error' ? 5200 : 3600);
  }
  function setStatus(text) {
    if (text) $('status-text').textContent = text;
  }
  function selectedDevice() {
    return state.devices.find((d) => d.id === state.selectedDeviceId) || null;
  }

  /* ---------- render ---------- */
  function applyTheme() {
    document.documentElement.dataset.theme = state.dark ? 'dark' : 'light';
    document.querySelectorAll('#theme-segmented .seg').forEach((b) => {
      b.classList.toggle('active', b.dataset.theme === state.settings.theme);
    });
  }
  function renderProfile() {
    const { name, avatarColor } = state.settings;
    paintAvatar($('sidebar-avatar'), name, avatarColor);
    paintAvatar($('hero-avatar'), name, avatarColor);
    paintAvatar($('settings-avatar'), name, avatarColor);
    $('sidebar-name').textContent = name;
    $('hero-name').textContent = name;
    if (document.activeElement !== $('name-input')) $('name-input').value = name;
    $('sidebar-status').textContent = state.privateMode ? 'Siap • Mode Privat' : 'Siap menerima';
    document.querySelectorAll('#swatches .swatch').forEach((el, i) => {
      el.classList.toggle('active', i === avatarColor);
    });
  }
  function renderReceive() {
    const sw = $('private-switch');
    sw.setAttribute('aria-checked', state.privateMode ? 'true' : 'false');
    $('private-panel').classList.toggle('hidden', !state.privateMode);
    $('private-off-info').classList.toggle('hidden', state.privateMode);
    if (state.privateMode) {
      $('pin-digits').textContent = state.pin || '------';
      if (state.qrDataUrl) $('qr-img').src = state.qrDataUrl;
      $('hero-note').textContent = 'Mode Privat aktif. Pengirim harus memindai kode QR atau memasukkan PIN di samping. Kode diperbarui setelah setiap kiriman berhasil diterima.';
    } else {
      $('hero-note').textContent = 'Tanpa Mode Privat, pengirim tidak memerlukan PIN. Anda tetap menyetujui setiap kiriman yang masuk.';
    }
    $('receive-folder').textContent = state.downloadDirEffective || '—';
    $('settings-folder').textContent = state.downloadDirEffective || '—';
  }
  function extLabel(name) {
    const m = /\.([A-Za-z0-9]{1,5})$/.exec(name || '');
    return m ? m[1].toUpperCase() : 'FILE';
  }
  function renderFiles() {
    const list = $('file-list');
    list.innerHTML = state.files.map((f, i) => `
      <div class="file-chip">
        <div class="file-icon">${esc(extLabel(f.name))}</div>
        <div class="file-meta">
          <div class="file-name" title="${esc(f.name)}">${esc(f.name)}</div>
          <div class="file-size">${formatBytes(f.size)}${f.temp ? ' • disiapkan otomatis' : ''}</div>
        </div>
        <button class="chip-remove" data-remove="${i}" title="Hapus dari daftar">✕</button>
      </div>`).join('');
    list.querySelectorAll('[data-remove]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.files.splice(Number(btn.dataset.remove), 1);
        renderFiles();
        renderSendButton();
      });
    });
  }
  function renderDevices() {
    const grid = $('device-grid');
    if (state.discovering && state.devices.length === 0) {
      grid.innerHTML = [0, 1, 2].map(() => `
        <div class="device-card skeleton">
          <div class="sk sk-avatar"></div><div class="sk sk-line"></div><div class="sk sk-pill"></div>
        </div>`).join('');
      return;
    }
    if (state.devices.length === 0) {
      grid.innerHTML = `
        <div class="device-empty">
          <div class="empty-title">Perangkat belum ditemukan</div>
          <div>Pastikan SatSet Yok terbuka di perangkat lain dan keduanya berada di jaringan Wi-Fi yang sama.<br>
          Antarponsel juga dapat terhubung melalui hotspot salah satu ponsel.</div>
        </div>`;
      return;
    }
    grid.innerHTML = state.devices.map((d) => {
      const g = gradientForName(d.name);
      const selected = d.id === state.selectedDeviceId;
      return `
      <button class="device-card${selected ? ' selected' : ''}" data-device="${esc(d.id)}">
        <div class="device-top">
          <div class="avatar" style="background:linear-gradient(135deg,${g[0]},${g[1]})">${esc(initialOf(d.name))}</div>
          <span class="star-btn${d.favorite ? ' fav' : ''}" data-star="${esc(d.name)}" title="Tandai sebagai favorit">${d.favorite ? '★' : '☆'}</span>
        </div>
        ${selected ? '<span class="selected-check">✓</span>' : ''}
        <div class="device-name" title="${esc(d.name)}">${esc(d.name)}</div>
        <div class="device-sub">
          ${d.private
            ? '<span class="pill pill-amber">Privat</span>'
            : '<span class="pill pill-green"><span class="dot"></span>Siap</span>'}
        </div>
      </button>`;
    }).join('');
    grid.querySelectorAll('[data-device]').forEach((card) => {
      card.addEventListener('click', (e) => {
        if (e.target.closest('[data-star]')) return;
        state.selectedDeviceId = card.dataset.device;
        renderDevices();
        renderSendButton();
      });
      card.addEventListener('dragover', (e) => { e.preventDefault(); card.classList.add('drag-over'); });
      card.addEventListener('dragleave', () => card.classList.remove('drag-over'));
      card.addEventListener('drop', async (e) => {
        e.preventDefault();
        e.stopPropagation();
        card.classList.remove('drag-over');
        state.selectedDeviceId = card.dataset.device;
        renderDevices();
        await addDroppedFiles(e.dataTransfer);
        renderSendButton();
      });
    });
    grid.querySelectorAll('[data-star]').forEach((star) => {
      star.addEventListener('click', async (e) => {
        e.stopPropagation();
        try {
          await window.satset.toggleFavorite(star.dataset.star);
          await discover(false);
        } catch (err) { toast(err.message, 'error'); }
      });
    });
  }
  function renderSendButton() {
    const btn = $('btn-send');
    const device = selectedDevice();
    let label;
    let enabled = false;
    if (state.sending) {
      label = 'Mengirim…';
    } else if (state.mode === 'file' && state.files.length === 0) {
      label = 'Pilih file';
    } else if (state.mode === 'text' && !$('text-input').value.trim()) {
      label = 'Tulis teks';
    } else if (!device) {
      label = 'Pilih perangkat';
    } else {
      label = (state.mode === 'text' ? 'Kirim teks ke ' : 'Kirim ke ') + device.name;
      enabled = true;
    }
    btn.textContent = label;
    btn.disabled = !enabled;
    $('btn-cancel').classList.toggle('hidden', !state.sending);
  }
  function renderHistory() {
    const list = $('history-list');
    const history = state.settings.history || [];
    $('history-empty').classList.toggle('hidden', history.length > 0);
    list.innerHTML = history.map((h, i) => {
      const when = h.time ? new Date(h.time * 1000) : null;
      const whenStr = when
        ? when.toLocaleDateString('id-ID', { day: 'numeric', month: 'short' }) + ', ' +
          when.toLocaleTimeString('id-ID', { hour: '2-digit', minute: '2-digit' })
        : '—';
      const dirLabel = h.direction === 'in' ? '↓ Diterima' : '↑ Terkirim';
      const icon = h.kind === 'text' ? 'TEKS' : extLabel(h.title);
      return `
      <div class="history-row" data-history="${i}" title="Pilih untuk ${h.kind === 'text' ? 'menyalin ulang teks' : 'membuka file'}">
        <div class="history-name">
          <div class="file-icon">${esc(icon)}</div>
          <div class="history-title-wrap" style="min-width:0">
            <div class="history-title" title="${esc(h.title || '')}">${esc(h.title || '(tanpa nama)')}</div>
            <div class="history-dir">${dirLabel}</div>
          </div>
        </div>
        <span class="col-device" title="${esc(h.device || '')}">${esc(h.device || '—')}</span>
        <span class="col-size">${formatBytes(h.size)}</span>
        <span class="col-time">${esc(whenStr)}</span>
        <span>${h.ok
          ? '<span class="pill pill-green">Berhasil</span>'
          : '<span class="pill pill-red">Gagal</span>'}</span>
      </div>`;
    }).join('');
    list.querySelectorAll('[data-history]').forEach((row) => {
      row.addEventListener('click', async () => {
        try {
          const res = await window.satset.historyOpen(Number(row.dataset.history));
          if (res && res.message) toast(res.message, res.ok ? 'success' : 'error');
        } catch (err) { toast(err.message, 'error'); }
      });
    });
  }
  function renderAll() {
    applyTheme();
    renderProfile();
    renderReceive();
    renderFiles();
    renderDevices();
    renderSendButton();
    renderHistory();
  }
  function applyState(payload) {
    if (!payload) return;
    if (payload.settings) state.settings = { ...state.settings, ...payload.settings };
    if (typeof payload.dark === 'boolean') state.dark = payload.dark;
    if (typeof payload.privateMode === 'boolean') state.privateMode = payload.privateMode;
    if (typeof payload.pin === 'string') state.pin = payload.pin;
    if (typeof payload.qrDataUrl === 'string') state.qrDataUrl = payload.qrDataUrl;
    if (payload.downloadDirEffective) state.downloadDirEffective = payload.downloadDirEffective;
    renderAll();
  }

  /* ---------- discovery ---------- */
  async function discover(showSkeleton = true) {
    if (state.discovering) return;
    state.discovering = true;
    $('discover-status').textContent = 'Mencari perangkat…';
    if (showSkeleton) renderDevices();
    try {
      const { devices } = await window.satset.discover();
      state.devices = devices || [];
      if (state.selectedDeviceId && !state.devices.some((d) => d.id === state.selectedDeviceId)) {
        state.selectedDeviceId = null;
      }
      if (!state.selectedDeviceId && state.devices.length === 1) {
        state.selectedDeviceId = state.devices[0].id;
      }
      $('discover-status').textContent = state.devices.length
        ? `${state.devices.length} perangkat ditemukan`
        : '';
    } catch (err) {
      $('discover-status').textContent = '';
      toast('Tidak dapat mencari perangkat. ' + err.message, 'error');
    } finally {
      state.discovering = false;
      renderDevices();
      renderSendButton();
    }
  }
  function startDiscoveryLoop() {
    stopDiscoveryLoop();
    discover(state.devices.length === 0);
    discoverTimer = setInterval(() => {
      if (state.page === 'kirim' && !state.sending) discover(false);
    }, 6000);
  }
  function stopDiscoveryLoop() {
    if (discoverTimer) clearInterval(discoverTimer);
    discoverTimer = null;
  }

  /* ---------- file masuk ---------- */
  async function addPaths(paths) {
    const clean = (paths || []).filter(Boolean);
    if (!clean.length) return false;
    setStatus('Menyiapkan file…');
    try {
      const { files, errors } = await window.satset.addPaths(clean);
      for (const f of files || []) {
        if (!state.files.some((x) => x.path === f.path)) state.files.push(f);
        if (f.skipped) toast(`${f.skipped} file di dalam folder dilewati karena tidak dapat dibaca.`);
      }
      for (const e of errors || []) toast(e, 'error');
      if (files && files.length) {
        setMode('file');
        setStatus(`${state.files.length} file siap dikirim.`);
      }
      renderFiles();
      renderSendButton();
      return !!(files && files.length);
    } catch (err) {
      toast(err.message, 'error');
      return false;
    }
  }
  async function addDroppedFiles(dataTransfer) {
    const paths = [];
    for (const file of (dataTransfer && dataTransfer.files) || []) {
      const p = window.satset.getPathForFile(file);
      if (p) paths.push(p);
    }
    if (paths.length) return addPaths(paths);
    return false;
  }
  async function pasteFromClipboard() {
    try {
      const res = await window.satset.pasteClipboard();
      if (res.kind === 'file' && res.file) {
        if (!state.files.some((x) => x.path === res.file.path)) state.files.push(res.file);
        setMode('file');
        renderFiles();
        renderSendButton();
        setStatus('Gambar dari clipboard telah ditambahkan.');
        toast('Tangkapan layar ditambahkan ke daftar kiriman.', 'success');
      } else if (res.kind === 'text') {
        setMode('text');
        $('text-input').value = res.text;
        updateTextCount();
        renderSendButton();
        setStatus('Teks dari clipboard telah ditempel.');
      } else {
        toast('Clipboard kosong atau isinya tidak didukung.');
      }
    } catch (err) { toast(err.message, 'error'); }
  }

  /* ---------- kirim ---------- */
  function setMode(mode) {
    state.mode = mode;
    document.querySelectorAll('#mode-segmented .seg').forEach((b) => {
      b.classList.toggle('active', b.dataset.mode === mode);
    });
    $('file-mode').classList.toggle('hidden', mode !== 'file');
    $('text-mode').classList.toggle('hidden', mode !== 'text');
    renderSendButton();
  }
  function updateTextCount() {
    const n = [...$('text-input').value].length;
    $('text-count').textContent = `${n.toLocaleString('id-ID')} / 20.000 karakter`;
  }
  function openPinModal(device, action) {
    state.pendingPinAction = action;
    $('pin-sub').textContent = `Masukkan PIN enam digit yang ditampilkan pada ${device ? device.name : 'perangkat penerima'}.`;
    $('pin-input').value = '';
    $('pin-modal').classList.remove('hidden');
    setTimeout(() => $('pin-input').focus(), 60);
  }
  function closePinModal() {
    $('pin-modal').classList.add('hidden');
    state.pendingPinAction = null;
  }
  async function doSend(pin) {
    const device = selectedDevice();
    if (!device || state.sending) return;
    state.sending = true;
    renderSendButton();
    try {
      let res;
      if (state.mode === 'text') {
        res = await window.satset.sendText(device.id, $('text-input').value, pin || '');
      } else {
        res = await window.satset.sendFiles(device.id,
          state.files.map((f) => ({ path: f.path, name: f.name, size: f.size, temp: !!f.temp })), pin || '');
      }
      if (res.ok) {
        if (pin) state.pinForDevice[device.id] = pin;
        if (state.mode === 'file') { state.files = []; renderFiles(); }
        else { $('text-input').value = ''; updateTextCount(); }
        showSuccess('Kiriman terkirim', `Ke ${device.name}`);
        setStatus(`Selesai mengirim ke ${device.name}.`);
      } else if (res.code === 'NEED_CODE' || res.code === 'WRONG_PIN') {
        if (res.code === 'WRONG_PIN') {
          delete state.pinForDevice[device.id];
          toast(res.message, 'error');
        }
        state.sending = false;
        renderSendButton();
        openPinModal(device, (enteredPin) => doSend(enteredPin));
        return;
      } else {
        toast(res.message || 'Pengiriman gagal. Silakan coba lagi.', 'error');
        setStatus(res.message || 'Pengiriman gagal. Silakan coba lagi.');
      }
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      state.sending = false;
      renderSendButton();
      hideProgress();
    }
  }
  function onSendClicked() {
    const device = selectedDevice();
    if (!device) return;
    if (device.private && !state.pinForDevice[device.id]) {
      openPinModal(device, (pin) => doSend(pin));
    } else {
      doSend(state.pinForDevice[device.id] || '');
    }
  }

  /* ---------- progress / sukses ---------- */
  function showProgress(p) {
    const wrap = $('progress-wrap');
    if (!p.total) { hideProgress(); return; }
    wrap.classList.remove('hidden');
    const pct = Math.min(100, Math.round((p.done / p.total) * 100));
    $('progress-fill').style.width = pct + '%';
    let meta = `${p.label || ''} ${pct}% • ${formatBytes(p.done)} dari ${formatBytes(p.total)}`;
    if (p.name) meta += ` • ${p.name}`;
    if (p.speed > 0) meta += ` • ${formatBytes(p.speed)}/detik`;
    if (p.eta > 0 && pct < 100) meta += ` • sekitar ${Math.ceil(p.eta)} detik lagi`;
    $('progress-meta').textContent = meta;
    if (p.label) setStatus(p.label + (p.name ? ' ' + p.name : ''));
  }
  function hideProgress() {
    $('progress-wrap').classList.add('hidden');
    $('progress-fill').style.width = '0%';
  }
  function showSuccess(title, detail) {
    $('success-title').textContent = title || 'Berhasil';
    $('success-detail').textContent = detail || '';
    const overlay = $('success-overlay');
    overlay.classList.remove('hidden');
    // Restart animasi centang.
    const card = overlay.querySelector('.success-card');
    const clone = card.cloneNode(true);
    card.replaceWith(clone);
    $('success-title').textContent = title || 'Berhasil';
    $('success-detail').textContent = detail || '';
    clearTimeout(successTimer);
    successTimer = setTimeout(() => overlay.classList.add('hidden'), 1600);
  }

  /* ---------- navigasi ---------- */
  function setPage(page) {
    state.page = page;
    document.querySelectorAll('#nav .nav-item').forEach((b) => {
      b.classList.toggle('active', b.dataset.page === page);
    });
    document.querySelectorAll('.page').forEach((s) => {
      s.classList.toggle('active', s.id === 'page-' + page);
    });
    if (page === 'kirim') startDiscoveryLoop();
    else stopDiscoveryLoop();
  }

  /* ---------- init ---------- */
  async function init() {
    // Swatches warna avatar
    $('swatches').innerHTML = AVATAR_GRADIENTS.map((g, i) =>
      `<button class="swatch" data-color="${i}" title="Warna ${i + 1}" style="background:linear-gradient(135deg,${g[0]},${g[1]})"></button>`).join('');
    $('swatches').querySelectorAll('[data-color]').forEach((el) => {
      el.addEventListener('click', async () => {
        state.settings.avatarColor = Number(el.dataset.color);
        renderProfile();
        try { await window.satset.setProfile(state.settings.name, state.settings.avatarColor); }
        catch (err) { toast(err.message, 'error'); }
      });
    });

    document.querySelectorAll('#nav .nav-item').forEach((b) => {
      b.addEventListener('click', () => setPage(b.dataset.page));
    });
    $('profile-card').addEventListener('click', () => setPage('pengaturan'));
    document.querySelectorAll('#mode-segmented .seg').forEach((b) => {
      b.addEventListener('click', () => setMode(b.dataset.mode));
    });
    document.querySelectorAll('#theme-segmented .seg').forEach((b) => {
      b.addEventListener('click', async () => {
        try {
          const res = await window.satset.setTheme(b.dataset.theme);
          state.settings.theme = res.theme;
          state.dark = res.dark;
          applyTheme();
        } catch (err) { toast(err.message, 'error'); }
      });
    });

    $('btn-pick-files').addEventListener('click', async () => {
      try {
        const { files, errors } = await window.satset.pickFiles();
        for (const f of files || []) {
          if (!state.files.some((x) => x.path === f.path)) state.files.push(f);
        }
        for (const e of errors || []) toast(e, 'error');
        renderFiles(); renderSendButton();
      } catch (err) { toast(err.message, 'error'); }
    });
    $('btn-pick-folder').addEventListener('click', async () => {
      setStatus('Menyiapkan arsip folder…');
      try {
        const { files, errors } = await window.satset.pickFolder();
        for (const f of files || []) {
          state.files.push(f);
          if (f.skipped) toast(`${f.skipped} file di dalam folder dilewati karena tidak dapat dibaca.`);
          setStatus(`Folder siap dikirim sebagai ${f.name} (${formatBytes(f.size)}).`);
        }
        for (const e of errors || []) toast(e, 'error');
        renderFiles(); renderSendButton();
      } catch (err) { toast(err.message, 'error'); }
      hideProgress();
    });
    $('btn-paste').addEventListener('click', pasteFromClipboard);
    $('btn-paste-text').addEventListener('click', pasteFromClipboard);
    $('btn-clear-text').addEventListener('click', () => {
      $('text-input').value = ''; updateTextCount(); renderSendButton();
    });
    $('text-input').addEventListener('input', () => { updateTextCount(); renderSendButton(); });
    $('btn-refresh').addEventListener('click', () => discover(state.devices.length === 0));
    $('btn-send').addEventListener('click', onSendClicked);
    $('btn-cancel').addEventListener('click', async () => {
      try { await window.satset.cancelSend(); } catch { /* abaikan */ }
      setStatus('Membatalkan pengiriman…');
    });

    const dropzone = $('dropzone');
    dropzone.addEventListener('click', (e) => {
      if (e.target.closest('button')) return;
      $('btn-pick-files').click();
    });
    ['dragenter', 'dragover'].forEach((ev) => dropzone.addEventListener(ev, (e) => {
      e.preventDefault(); dropzone.classList.add('drag-over');
    }));
    ['dragleave', 'drop'].forEach((ev) => dropzone.addEventListener(ev, (e) => {
      e.preventDefault(); dropzone.classList.remove('drag-over');
    }));
    dropzone.addEventListener('drop', (e) => addDroppedFiles(e.dataTransfer));
    document.addEventListener('dragover', (e) => e.preventDefault());
    document.addEventListener('drop', (e) => e.preventDefault());

    document.addEventListener('paste', async (e) => {
      const tag = (e.target && e.target.tagName) || '';
      if (tag === 'TEXTAREA' || tag === 'INPUT') return; // tempel teks native
      e.preventDefault();
      const files = (e.clipboardData && e.clipboardData.files) || [];
      const paths = [];
      for (const file of files) {
        const p = window.satset.getPathForFile(file);
        if (p) paths.push(p);
      }
      if (paths.length) { await addPaths(paths); return; }
      await pasteFromClipboard(); // gambar screenshot / teks dari clipboard sistem
    });

    $('private-switch').addEventListener('click', async () => {
      try {
        const next = !state.privateMode;
        const payload = await window.satset.setPrivate(next);
        applyState(payload);
        toast(next
          ? 'Mode Privat aktif. Pengirim harus memindai kode QR atau memasukkan PIN.'
          : 'Mode Privat nonaktif. Pengirim tidak memerlukan PIN, dan Anda tetap menyetujui setiap kiriman.');
      } catch (err) { toast(err.message, 'error'); }
    });
    $('btn-rotate').addEventListener('click', async () => {
      try { applyState(await window.satset.rotateCodes()); toast('PIN dan kode QR telah diperbarui.'); }
      catch (err) { toast(err.message, 'error'); }
    });
    const openFolder = async () => {
      try {
        const res = await window.satset.openDownloadDir();
        if (res && !res.ok) toast('Folder tujuan tidak dapat dibuka. ' + res.message, 'error');
      } catch (err) { toast(err.message, 'error'); }
    };
    $('btn-open-folder').addEventListener('click', openFolder);
    $('btn-open-folder-2').addEventListener('click', openFolder);
    $('btn-change-folder').addEventListener('click', async () => {
      try { await window.satset.pickDownloadDir(); } catch (err) { toast(err.message, 'error'); }
    });
    $('btn-reset-folder').addEventListener('click', async () => {
      try { await window.satset.resetDownloadDir(); toast('Folder tujuan dikembalikan ke Downloads\\SatSet Yok.'); }
      catch (err) { toast(err.message, 'error'); }
    });
    $('btn-save-name').addEventListener('click', async () => {
      const name = $('name-input').value.trim();
      if (!name) { toast('Nama perangkat tidak boleh kosong.', 'error'); return; }
      try {
        const res = await window.satset.setProfile(name, state.settings.avatarColor);
        state.settings.name = res.name;
        renderProfile();
        toast('Nama perangkat disimpan sebagai ' + res.name + '.', 'success');
      } catch (err) { toast(err.message, 'error'); }
    });
    $('name-input').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') $('btn-save-name').click();
    });
    $('btn-clear-history').addEventListener('click', async () => {
      try {
        await window.satset.historyClear();
        state.settings.history = [];
        renderHistory();
        toast('Riwayat telah dihapus.');
      } catch (err) { toast(err.message, 'error'); }
    });

    // Modal prompt
    $('prompt-accept').addEventListener('click', async () => {
      $('prompt-modal').classList.add('hidden');
      await window.satset.promptRespond(true);
    });
    $('prompt-reject').addEventListener('click', async () => {
      $('prompt-modal').classList.add('hidden');
      await window.satset.promptRespond(false);
    });
    // Modal PIN
    const submitPin = () => {
      const pin = $('pin-input').value.trim();
      if (!/^\d{6}$/.test(pin)) { toast('PIN harus terdiri dari enam digit angka.', 'error'); return; }
      const action = state.pendingPinAction;
      closePinModal();
      if (action) action(pin);
    };
    $('pin-submit').addEventListener('click', submitPin);
    $('pin-cancel').addEventListener('click', closePinModal);
    $('pin-input').addEventListener('input', () => {
      $('pin-input').value = $('pin-input').value.replace(/\D/g, '').slice(0, 6);
    });
    $('pin-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') submitPin(); });
    $('success-overlay').addEventListener('click', () => $('success-overlay').classList.add('hidden'));

    // Event dari main
    window.satset.on('state', applyState);
    window.satset.on('status', (p) => setStatus(p && p.text));
    window.satset.on('progress', showProgress);
    window.satset.on('toast', (p) => toast(p.message, p.kind));
    window.satset.on('history', (history) => { state.settings.history = history || []; renderHistory(); });
    window.satset.on('theme', (p) => {
      if (p) { state.settings.theme = p.theme; state.dark = p.dark; applyTheme(); }
    });
    window.satset.on('success', (p) => showSuccess(p.title, p.detail));
    window.satset.on('prompt-close', () => $('prompt-modal').classList.add('hidden'));
    window.satset.on('prompt', (p) => {
      paintAvatar($('prompt-avatar'), p.sender, null);
      if (p.kind === 'text') {
        $('prompt-title').textContent = `Teks dari ${p.sender}`;
        $('prompt-sub').textContent = 'Terima teks ini? Setelah diterima, teks akan otomatis disalin ke clipboard.';
        $('prompt-files').innerHTML = '';
        const box = $('prompt-text');
        box.textContent = p.text || '';
        box.classList.remove('hidden');
      } else {
        const files = p.files || [];
        $('prompt-title').textContent = `Kiriman dari ${p.sender}`;
        $('prompt-sub').textContent = `${files.length} file • total ${formatBytes(p.total)} • akan disimpan di folder tujuan dan tidak dibuka secara otomatis.`;
        $('prompt-text').classList.add('hidden');
        const shown = files.slice(0, 8);
        $('prompt-files').innerHTML = shown.map((f) => `
          <div class="prompt-file"><span class="pf-name" title="${esc(f.name)}">${esc(f.name)}</span>
          <span class="pf-size">${formatBytes(f.size)}</span></div>`).join('') +
          (files.length > shown.length
            ? `<div class="prompt-file"><span class="pf-name">dan ${files.length - shown.length} file lainnya</span></div>`
            : '');
      }
      $('success-overlay').classList.add('hidden');
      $('prompt-modal').classList.remove('hidden');
    });

    applyState(await window.satset.getState());
    updateTextCount();
    setPage('kirim');
  }

  init().catch((err) => {
    const fatal = $('fatal');
    $('fatal-message').textContent =
      'Terjadi kesalahan saat memuat tampilan. ' + (err && err.message ? err.message : String(err)) +
      ' Pilih Muat Ulang. Apabila masalah berlanjut, tutup lalu buka kembali aplikasi.';
    fatal.classList.remove('hidden');
  });
})();
