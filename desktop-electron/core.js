'use strict';
/*
 * SatSet Yok — core protokol (Node stdlib murni, TANPA Electron).
 * Implementasi persis PROTOCOL.md v2/v3 agar kompatibel dengan
 * Android v3/v4 dan desktop Go lama:
 *  - Discovery UDP 47821, transfer TCP 47822.
 *  - Default tanpa PIN (persetujuan penerima = gerbang), Mode Privat
 *    opsional PIN 6 digit / token QR 128-bit. PIN/token tidak pernah
 *    dikirim lewat jaringan; ikut menurunkan kunci sesi.
 *  - ECDH P-256 + AES-256-GCM, frame 4-byte BE, nonce arah+counter,
 *    AAD "SatSetYok/2"+arah.
 *  - Penerima: sanitasi nama, anti-overwrite, .part + verifikasi
 *    ukuran & SHA-256 sebelum dipindah ke nama final, tidak pernah
 *    membuka/menjalankan file otomatis.
 */
const crypto = require('crypto');
const net = require('net');
const dgram = require('dgram');
const fs = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const os = require('os');
const zlib = require('zlib');

const DISCOVERY_PORT = 47821;
const TRANSFER_PORT = 47822;
const OPEN_TOKEN = 'SATSET-OPEN-v2';
const MAX_FRAME_CIPHERTEXT = 1 << 20; // 1 MiB
const CHUNK = 256 * 1024; // plaintext maks per frame 'D'
const MAX_FILES = 1000;
const MAX_FILE_SIZE = 16 * 1024 * 1024 * 1024;
const MAX_TOTAL_SIZE = 32 * 1024 * 1024 * 1024;
const MAX_TEXT_CHARS = 20000;
const HANDSHAKE_TIMEOUT = 30000;
const APPROVAL_TIMEOUT = 180000;
const FRAME_TIMEOUT = 120000;
const MAX_PIN_FAILURES = 3;
const LOCK_MS = 60000;

class SatsetError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}
const errWrongPin = () => new SatsetError('WRONG_PIN', 'PIN tidak sesuai. Periksa PIN pada perangkat penerima, lalu coba lagi.');
const errBusy = () => new SatsetError('BUSY', 'Perangkat tujuan sedang menerima kiriman lain. Silakan coba lagi beberapa saat lagi.');
const errNeedCode = () => new SatsetError('NEED_CODE', 'Perangkat tujuan menggunakan Mode Privat. Masukkan PIN yang ditampilkan pada perangkat tersebut.');
const errCancelled = () => new SatsetError('CANCELLED', 'Pengiriman dibatalkan.');

/* ---------------- helper nama / format ---------------- */

function sanitizeDeviceName(name) {
  let s = String(name == null ? '' : name)
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/[\t\r\n]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if ([...s].length > 40) s = [...s].slice(0, 40).join('').trim();
  return s || 'Perangkat';
}

function defaultDeviceName() {
  try { return sanitizeDeviceName(os.hostname()); } catch { return 'Desktop'; }
}

const WINDOWS_RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;
function sanitizeFilename(name) {
  let s = String(name == null ? '' : name);
  s = s.split(/[\\/]/).pop() || '';
  s = s.replace(/[\u0000-\u001f\u007f<>:"|?*]/g, '_');
  s = s.replace(/^[.\s]+/, '').replace(/[.\s]+$/, '');
  if (!s) s = 'file';
  if (WINDOWS_RESERVED.test(s)) s = '_' + s;
  if ([...s].length > 180) {
    const ext = path.posix.extname(s);
    const keepExt = ext && [...ext].length <= 20 ? ext : '';
    const base = keepExt ? s.slice(0, s.length - ext.length) : s;
    s = [...base].slice(0, 180 - [...keepExt].length).join('').replace(/[.\s]+$/, '') + keepExt;
    if (!s || s === keepExt) s = 'file' + keepExt;
  }
  return s;
}

function formatBytes(n) {
  const v = Number(n) || 0;
  if (v < 1024) return `${v} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let x = v / 1024, i = 0;
  while (x >= 1024 && i < units.length - 1) { x /= 1024; i++; }
  const str = x >= 100 ? x.toFixed(0) : x >= 10 ? x.toFixed(1) : x.toFixed(2);
  return `${str.replace('.', ',')} ${units[i]}`;
}

function localIPv4Addresses() {
  const out = [];
  const ifs = os.networkInterfaces();
  for (const list of Object.values(ifs)) {
    for (const a of list || []) {
      if (a.family === 'IPv4' && !a.internal) out.push(a);
    }
  }
  return out;
}
function primaryLocalIPv4() {
  const list = localIPv4Addresses();
  return list.length ? list[0].address : '127.0.0.1';
}
function broadcastAddresses() {
  const set = new Set(['255.255.255.255']);
  for (const a of localIPv4Addresses()) {
    if (!a.netmask) continue;
    const ip = a.address.split('.').map(Number);
    const mask = a.netmask.split('.').map(Number);
    if (ip.length === 4 && mask.length === 4) {
      set.add(ip.map((o, i) => (o | (~mask[i] & 0xff))).join('.'));
    }
  }
  return [...set];
}

function defaultDownloadDir() {
  return path.join(os.homedir(), 'Downloads', 'SatSet Yok');
}

/* ---------------- discovery ---------------- */

function discover({ timeoutMs = 1800 } = {}) {
  return new Promise((resolve) => {
    const found = new Map();
    const own = new Set(localIPv4Addresses().map((a) => a.address));
    own.add('127.0.0.1');
    const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      try { sock.close(); } catch { /* abaikan */ }
      resolve([...found.values()]);
    };
    sock.on('error', finish);
    sock.on('message', (msg, rinfo) => {
      const line = msg.toString('utf8').replace(/[\r\n]+$/, '');
      const parts = line.split('\t');
      if (parts.length < 4 || parts[0] !== 'SATSETYOK/2 HERE') return;
      const ip = rinfo.address;
      if (own.has(ip)) return;
      const port = parseInt(parts[2], 10);
      found.set(ip, {
        name: sanitizeDeviceName(parts[1]),
        ip,
        port: Number.isFinite(port) && port > 0 ? port : TRANSFER_PORT,
        mode: parts[3] === 'private' ? 'private' : 'open',
        private: parts[3] === 'private',
      });
    });
    sock.bind(0, () => {
      try { sock.setBroadcast(true); } catch { /* abaikan */ }
      const payload = Buffer.from('SATSETYOK/2 DISCOVER\n', 'utf8');
      const sendAll = () => {
        for (const addr of broadcastAddresses()) {
          sock.send(payload, DISCOVERY_PORT, addr, () => {});
        }
      };
      sendAll();
      setTimeout(sendAll, 450);
      setTimeout(sendAll, 950);
    });
    setTimeout(finish, timeoutMs);
  });
}

/* ---------------- pembaca socket berbuffer ---------------- */

class ConnReader {
  constructor(socket) {
    this.socket = socket;
    this.chunks = [];
    this.length = 0;
    this.waiters = [];
    this.ended = false;
    this.error = null;
    socket.on('data', (d) => {
      this.chunks.push(d);
      this.length += d.length;
      this._pump();
    });
    socket.on('end', () => { this.ended = true; this._pump(); });
    socket.on('close', () => { this.ended = true; this._pump(); });
    socket.on('error', (e) => { this.error = e; this.ended = true; this._pump(); });
  }
  _pump() {
    while (this.waiters.length) {
      const w = this.waiters[0];
      if (this.length >= w.n) {
        this.waiters.shift();
        clearTimeout(w.timer);
        w.resolve(this._take(w.n));
      } else if (this.ended) {
        this.waiters.shift();
        clearTimeout(w.timer);
        w.reject(this.error || new Error('Koneksi terputus.'));
      } else break;
    }
  }
  _take(n) {
    const parts = [];
    let need = n;
    while (need > 0) {
      const head = this.chunks[0];
      if (head.length <= need) {
        parts.push(head);
        this.chunks.shift();
        need -= head.length;
      } else {
        parts.push(head.subarray(0, need));
        this.chunks[0] = head.subarray(need);
        need = 0;
      }
    }
    this.length -= n;
    return parts.length === 1 ? parts[0] : Buffer.concat(parts, n);
  }
  readExact(n, timeoutMs) {
    if (this.length >= n) return Promise.resolve(this._take(n));
    if (this.ended) return Promise.reject(this.error || new Error('Koneksi terputus.'));
    return new Promise((resolve, reject) => {
      const w = { n, resolve, reject, timer: null };
      if (timeoutMs > 0) {
        w.timer = setTimeout(() => {
          const i = this.waiters.indexOf(w);
          if (i >= 0) this.waiters.splice(i, 1);
          try { this.socket.destroy(); } catch { /* abaikan */ }
          reject(new Error('Koneksi ke perangkat lain kehabisan waktu.'));
        }, timeoutMs);
        if (w.timer.unref) w.timer.unref();
      }
      this.waiters.push(w);
    });
  }
  async readByte(timeoutMs) {
    const b = await this.readExact(1, timeoutMs);
    return b[0];
  }
}

function writeAll(socket, buf) {
  return new Promise((resolve, reject) => {
    socket.write(buf, (err) => (err ? reject(err) : resolve()));
  });
}

/* ---------------- sesi terenkripsi ---------------- */

function deriveSessionKey(shared, token, nonceSender, nonceReceiver, pubSender, pubReceiver) {
  const h = crypto.createHash('sha256');
  h.update(shared);
  h.update(Buffer.from(String(token), 'utf8'));
  h.update(nonceSender);
  h.update(nonceReceiver);
  h.update(pubSender);
  h.update(pubReceiver);
  return h.digest();
}

function gcmNonce(dirByte, counter) {
  const nonce = Buffer.alloc(12);
  nonce[0] = dirByte;
  nonce.writeBigUInt64BE(BigInt(counter), 4);
  return nonce;
}

class Session {
  constructor(socket, reader, key, sendDir, recvDir) {
    this.socket = socket;
    this.reader = reader;
    this.key = key;
    this.sendDir = sendDir; // 'S' pengirim, 'R' penerima
    this.recvDir = recvDir;
    this.sendCtr = 0;
    this.recvCtr = 0;
    this.sendAAD = Buffer.concat([Buffer.from('SatSetYok/2', 'utf8'), Buffer.from([sendDir])]);
    this.recvAAD = Buffer.concat([Buffer.from('SatSetYok/2', 'utf8'), Buffer.from([recvDir])]);
  }
  encryptFrame(plaintext) {
    const cipher = crypto.createCipheriv('aes-256-gcm', this.key, gcmNonce(this.sendDir, this.sendCtr), { authTagLength: 16 });
    cipher.setAAD(this.sendAAD);
    const ct = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
    this.sendCtr++;
    const out = Buffer.alloc(4 + ct.length);
    out.writeUInt32BE(ct.length, 0);
    ct.copy(out, 4);
    return out;
  }
  async writeFrame(plaintext) {
    await writeAll(this.socket, this.encryptFrame(plaintext));
  }
  decryptCiphertext(ct) {
    if (ct.length < 17) throw new SatsetError('BAD_FRAME', 'Data dari perangkat lain tidak valid.');
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.key, gcmNonce(this.recvDir, this.recvCtr), { authTagLength: 16 });
    decipher.setAAD(this.recvAAD);
    decipher.setAuthTag(ct.subarray(ct.length - 16));
    const pt = Buffer.concat([decipher.update(ct.subarray(0, ct.length - 16)), decipher.final()]);
    this.recvCtr++;
    if (pt.length === 0) throw new SatsetError('BAD_FRAME', 'Data dari perangkat lain tidak valid.');
    return pt;
  }
  async readCiphertext(header, timeoutMs) {
    const length = header.readUInt32BE(0);
    if (length < 17 || length > MAX_FRAME_CIPHERTEXT) {
      throw new SatsetError('BAD_LENGTH', 'Data dari perangkat lain tidak valid.');
    }
    return this.reader.readExact(length, timeoutMs);
  }
  async readFrame(timeoutMs = FRAME_TIMEOUT) {
    const header = await this.reader.readExact(4, timeoutMs);
    const ct = await this.readCiphertext(header, timeoutMs);
    try {
      return this.decryptCiphertext(ct);
    } catch (e) {
      if (e instanceof SatsetError) throw e;
      throw new SatsetError('DECRYPT', 'Data dari perangkat lain tidak dapat diverifikasi.');
    }
  }
  // Balasan pertama untuk pengirim bisa berupa byte plaintext P/B/K.
  async readFirstFrame(timeoutMs = APPROVAL_TIMEOUT) {
    const first = await this.reader.readByte(timeoutMs);
    if (first === 0x50) throw errWrongPin(); // 'P'
    if (first === 0x42) throw errBusy(); // 'B'
    if (first === 0x4b) throw errNeedCode(); // 'K'
    const rest = await this.reader.readExact(3, timeoutMs);
    const header = Buffer.concat([Buffer.from([first]), rest]);
    const ct = await this.readCiphertext(header, timeoutMs);
    try {
      return this.decryptCiphertext(ct);
    } catch (e) {
      if (e instanceof SatsetError) throw e;
      throw new SatsetError('DECRYPT', 'Balasan perangkat penerima tidak dapat diverifikasi.');
    }
  }
}

function newEcdh() {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return ecdh; // getPublicKey() = 65B uncompressed, computeSecret() = 32B
}

/* ---------------- pengirim ---------------- */

function hashFile(filePath, onBytes) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    const rs = fs.createReadStream(filePath, { highWaterMark: 1024 * 1024 });
    rs.on('data', (d) => { h.update(d); if (onBytes) onBytes(d.length); });
    rs.on('error', reject);
    rs.on('end', () => resolve(h.digest('hex')));
  });
}

async function prepareFiles(files, { onStatus, signal } = {}) {
  if (!Array.isArray(files) || files.length === 0) throw new Error('Belum ada file yang dipilih.');
  if (files.length > MAX_FILES) throw new Error(`Terlalu banyak file. Maksimal ${MAX_FILES} file dalam satu kiriman.`);
  const prepared = [];
  let total = 0;
  for (const f of files) {
    if (signal && signal.aborted) throw errCancelled();
    const filePath = typeof f === 'string' ? f : f.path;
    const st = await fsp.stat(filePath);
    if (!st.isFile()) throw new Error(`"${path.basename(filePath)}" bukan file. Gunakan tombol Pilih Folder untuk mengirim folder.`);
    if (st.size > MAX_FILE_SIZE) throw new Error(`File "${path.basename(filePath)}" terlalu besar. Batasnya 16 GB per file.`);
    total += st.size;
    if (total > MAX_TOTAL_SIZE) throw new Error('Total ukuran file terlalu besar. Batasnya 32 GB dalam satu kiriman.');
    prepared.push({
      path: filePath,
      name: sanitizeFilename((typeof f === 'object' && f.name) || path.basename(filePath)),
      size: st.size,
      sha256: (typeof f === 'object' && f.sha256) || null,
    });
  }
  for (const p of prepared) {
    if (signal && signal.aborted) throw errCancelled();
    if (!p.sha256) {
      if (onStatus) onStatus(`Menyiapkan ${p.name}…`);
      p.sha256 = await hashFile(p.path);
    }
  }
  return { files: prepared, total };
}

function connectTcp(ip, port, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: ip, port });
    socket.setNoDelay(true);
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error('Tidak dapat terhubung ke perangkat tujuan. Pastikan SatSet Yok terbuka di perangkat tersebut dan keduanya berada di jaringan Wi-Fi atau hotspot yang sama.'));
    }, timeoutMs);
    socket.once('error', (e) => {
      clearTimeout(timer);
      reject(new Error('Tidak dapat terhubung ke perangkat tujuan. Pastikan SatSet Yok terbuka di perangkat tersebut dan keduanya berada di jaringan Wi-Fi atau hotspot yang sama.'));
      void e;
    });
    socket.once('connect', () => {
      clearTimeout(timer);
      socket.removeAllListeners('error');
      socket.on('error', () => {}); // error berikutnya ditangani ConnReader
      resolve(socket);
    });
  });
}

async function handshakeSender(socket, reader, token, isPrivate) {
  const ecdh = newEcdh();
  const pubSender = ecdh.getPublicKey();
  const nonceSender = crypto.randomBytes(16);
  const hello = Buffer.concat([
    Buffer.from('SSY2', 'ascii'),
    Buffer.from([isPrivate ? 1 : 0]),
    pubSender,
    nonceSender,
  ]);
  await writeAll(socket, hello);
  // Balasan bisa byte plaintext B/P/K sebelum handshake (sibuk/terkunci).
  const first = await reader.readByte(HANDSHAKE_TIMEOUT);
  if (first === 0x42) throw errBusy();
  if (first === 0x50) throw errWrongPin();
  if (first === 0x4b) throw errNeedCode();
  const rest = await reader.readExact(4 + 1 + 65 + 16 - 1, HANDSHAKE_TIMEOUT);
  const reply = Buffer.concat([Buffer.from([first]), rest]);
  if (reply.subarray(0, 4).toString('ascii') !== 'SSY2') {
    throw new Error('Perangkat tujuan tidak dikenali sebagai SatSet Yok. Perbarui aplikasi di perangkat tersebut, lalu coba lagi.');
  }
  const pubReceiver = reply.subarray(5, 70);
  const nonceReceiver = reply.subarray(70, 86);
  let shared;
  try {
    shared = ecdh.computeSecret(pubReceiver);
  } catch {
    throw new Error('Koneksi aman dengan perangkat tujuan tidak dapat dibuat. Silakan coba lagi.');
  }
  const key = deriveSessionKey(shared, token, nonceSender, nonceReceiver, pubSender, pubReceiver);
  return new Session(socket, reader, key, 0x53 /* S */, 0x52 /* R */);
}

function watchAbort(signal, socket) {
  if (!signal) return () => {};
  const onAbort = () => { try { socket.destroy(); } catch { /* abaikan */ } };
  if (signal.aborted) onAbort();
  else signal.addEventListener('abort', onAbort, { once: true });
  return () => signal.removeEventListener('abort', onAbort);
}

async function sendManifestAndWait(session, manifest, { onStatus, signal } = {}) {
  const payload = Buffer.concat([Buffer.from('M', 'ascii'), Buffer.from(JSON.stringify(manifest), 'utf8')]);
  await session.writeFrame(payload);
  if (onStatus) onStatus('Menunggu persetujuan penerima…');
  let reply;
  try {
    reply = await session.readFirstFrame(APPROVAL_TIMEOUT);
  } catch (e) {
    if (signal && signal.aborted) throw errCancelled();
    throw e;
  }
  const type = String.fromCharCode(reply[0]);
  if (type === 'A') return;
  if (type === 'R') {
    const msg = reply.subarray(1).toString('utf8').trim();
    throw new SatsetError('REJECTED', msg || 'Permintaan ditolak oleh penerima.');
  }
  throw new Error('Balasan perangkat penerima tidak dikenali. Silakan coba lagi.');
}

/*
 * Kirim file. files: [{path, name?, sha256?}] atau [path].
 * token: OPEN_TOKEN untuk mode open, PIN/token QR untuk private.
 */
async function sendFiles({ ip, port = TRANSFER_PORT, token = OPEN_TOKEN, isPrivate = false,
  deviceName, files, onStatus, onProgress, signal } = {}) {
  const { files: prepared, total } = await prepareFiles(files, { onStatus, signal });
  if (signal && signal.aborted) throw errCancelled();
  if (onStatus) onStatus('Menghubungkan ke perangkat tujuan…');
  const socket = await connectTcp(ip, port);
  const unwatch = watchAbort(signal, socket);
  try {
    const reader = new ConnReader(socket);
    const session = await handshakeSender(socket, reader, token, isPrivate);
    const manifest = {
      sender: sanitizeDeviceName(deviceName || defaultDeviceName()),
      kind: 'files',
      files: prepared.map((f) => ({ name: f.name, size: f.size, sha256: f.sha256 })),
      total,
    };
    await sendManifestAndWait(session, manifest, { onStatus, signal });
    let sent = 0;
    for (let i = 0; i < prepared.length; i++) {
      const f = prepared[i];
      if (onStatus) onStatus(`Mengirim ${f.name}…`);
      if (onProgress) onProgress(sent, total, f.name);
      const header = Buffer.concat([
        Buffer.from('H', 'ascii'),
        Buffer.from(JSON.stringify({ i, name: f.name, size: f.size, sha256: f.sha256 }), 'utf8'),
      ]);
      await session.writeFrame(header);
      const rs = fs.createReadStream(f.path, { highWaterMark: CHUNK });
      try {
        for await (const chunk of rs) {
          if (signal && signal.aborted) throw errCancelled();
          let off = 0;
          while (off < chunk.length) {
            const part = chunk.subarray(off, Math.min(off + CHUNK, chunk.length));
            await session.writeFrame(Buffer.concat([Buffer.from('D', 'ascii'), part]));
            off += part.length;
            sent += part.length;
            if (onProgress) onProgress(sent, total, f.name);
          }
        }
      } finally {
        rs.destroy();
      }
      await session.writeFrame(Buffer.from('F' + f.sha256, 'ascii'));
      const ack = await session.readFrame(FRAME_TIMEOUT);
      const t = String.fromCharCode(ack[0]);
      if (t === 'E') {
        throw new Error(ack.subarray(1).toString('utf8').trim() || `Penerima tidak dapat menyimpan ${f.name}.`);
      }
      if (t !== 'O') throw new Error('Balasan perangkat penerima tidak dikenali. Silakan coba lagi.');
    }
    await session.writeFrame(Buffer.from('Q', 'ascii'));
    if (onProgress) onProgress(total, total, '');
    if (onStatus) onStatus(`Selesai mengirim ${prepared.length} file (${formatBytes(total)}).`);
    return { files: prepared, total };
  } catch (e) {
    if (signal && signal.aborted && !(e instanceof SatsetError)) throw errCancelled();
    throw e;
  } finally {
    unwatch();
    try { socket.end(); } catch { /* abaikan */ }
    setTimeout(() => { try { socket.destroy(); } catch { /* abaikan */ } }, 250).unref?.();
  }
}

async function sendText({ ip, port = TRANSFER_PORT, token = OPEN_TOKEN, isPrivate = false,
  deviceName, text, onStatus, signal } = {}) {
  const clean = String(text == null ? '' : text);
  if (!clean || [...clean].length > MAX_TEXT_CHARS) {
    throw new Error(`Teks harus berisi 1–${MAX_TEXT_CHARS.toLocaleString('id-ID')} karakter.`);
  }
  if (onStatus) onStatus('Menghubungkan ke perangkat tujuan…');
  const socket = await connectTcp(ip, port);
  const unwatch = watchAbort(signal, socket);
  try {
    const reader = new ConnReader(socket);
    const session = await handshakeSender(socket, reader, token, isPrivate);
    const manifest = {
      sender: sanitizeDeviceName(deviceName || defaultDeviceName()),
      kind: 'text',
      text: clean,
      files: [],
      total: 0,
    };
    await sendManifestAndWait(session, manifest, { onStatus, signal });
    await session.writeFrame(Buffer.from('Q', 'ascii'));
    if (onStatus) onStatus('Teks terkirim.');
    return { text: clean };
  } catch (e) {
    if (signal && signal.aborted && !(e instanceof SatsetError)) throw errCancelled();
    throw e;
  } finally {
    unwatch();
    try { socket.end(); } catch { /* abaikan */ }
    setTimeout(() => { try { socket.destroy(); } catch { /* abaikan */ } }, 250).unref?.();
  }
}

/* ---------------- penerima ---------------- */

function generatePin() {
  return String(crypto.randomInt(0, 1000000)).padStart(6, '0');
}
function generateQrToken() {
  return crypto.randomBytes(16).toString('hex'); // 32 hex kecil
}

function validateManifest(m) {
  if (!m || typeof m !== 'object') throw new Error('Daftar kiriman tidak valid.');
  m.sender = sanitizeDeviceName(m.sender);
  const kind = m.kind === undefined || m.kind === '' ? 'files' : m.kind;
  if (kind === 'text') {
    m.kind = 'text';
    if (typeof m.text !== 'string' || [...m.text].length === 0 || [...m.text].length > MAX_TEXT_CHARS) {
      throw new Error('Teks tidak valid. Panjangnya harus 1–20.000 karakter.');
    }
    m.files = [];
    m.total = 0;
    return m;
  }
  if (kind !== 'files') throw new Error('Jenis kiriman tidak dikenal.');
  m.kind = 'files';
  if (!Array.isArray(m.files) || m.files.length === 0) throw new Error('Daftar file kosong.');
  if (m.files.length > MAX_FILES) throw new Error(`Terlalu banyak file. Maksimal ${MAX_FILES} file dalam satu kiriman.`);
  let sum = 0;
  for (const f of m.files) {
    if (!f || typeof f.name !== 'string' || !Number.isInteger(f.size) || f.size < 0 || f.size > MAX_FILE_SIZE) {
      throw new Error(`Ukuran file ${sanitizeFilename(f && f.name)} tidak valid.`);
    }
    f.sha256 = String(f.sha256 || '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(f.sha256)) {
      throw new Error(`Kode verifikasi file ${sanitizeFilename(f.name)} tidak valid.`);
    }
    sum += f.size;
    if (sum > MAX_TOTAL_SIZE) throw new Error('Total ukuran file terlalu besar. Batasnya 32 GB dalam satu kiriman.');
  }
  if (m.total !== sum) throw new Error('Total ukuran pada daftar file tidak sesuai.');
  return m;
}

async function moveToUniqueName(tmpPath, dir, name) {
  const ext = path.extname(name);
  const base = ext ? name.slice(0, name.length - ext.length) : name;
  for (let i = 0; i < 10000; i++) {
    const candidate = i === 0 ? name : `${base} (${i})${ext}`;
    const dest = path.join(dir, candidate);
    try {
      await fsp.link(tmpPath, dest); // atomik: gagal bila nama sudah ada
      await fsp.unlink(tmpPath).catch(() => {});
      return dest;
    } catch (e) {
      if (e.code === 'EEXIST') continue;
      // Filesystem tanpa hard-link: cek lalu rename.
      try {
        await fsp.access(dest);
        continue; // sudah ada, coba nama berikutnya
      } catch { /* belum ada */ }
      await fsp.rename(tmpPath, dest);
      return dest;
    }
  }
  throw new Error('Terlalu banyak file dengan nama yang sama di folder tujuan. Ganti nama salah satu file, lalu coba lagi.');
}

/*
 * Receiver — callbacks:
 *  onPrompt(manifest) -> Promise<boolean>   (wajib; tanpa ini semua ditolak)
 *  onStatus(text)
 *  onProgress(doneBytes, totalBytes, fileName)
 *  onTextReceived(sender, text)
 *  onDone({files:[path...], manifest}) / onError(error, {files, manifest})
 *  onStateChange()  (PIN/token/mode berubah -> UI refresh QR)
 */
class Receiver {
  constructor(opts = {}) {
    this.deviceName = sanitizeDeviceName(opts.deviceName || defaultDeviceName());
    this.downloadDir = opts.downloadDir || '';
    this.privateMode = !!opts.privateMode;
    this.onPrompt = opts.onPrompt || null;
    this.onStatus = opts.onStatus || null;
    this.onProgress = opts.onProgress || null;
    this.onTextReceived = opts.onTextReceived || null;
    this.onDone = opts.onDone || null;
    this.onError = opts.onError || null;
    this.onStateChange = opts.onStateChange || null;
    this.pin = generatePin();
    this.qrToken = generateQrToken();
    this.busy = false;
    this.failCount = 0;
    this.lockedUntil = 0;
    this.tcpServer = null;
    this.udpSocket = null;
    this.sockets = new Set();
  }
  status(text) { if (this.onStatus) this.onStatus(text); }
  notifyState() { if (this.onStateChange) this.onStateChange(); }
  effectiveDownloadDir() { return this.downloadDir || defaultDownloadDir(); }
  setDeviceName(name) { this.deviceName = sanitizeDeviceName(name); }
  setDownloadDir(dir) { this.downloadDir = dir || ''; }
  setPrivate(on) {
    const next = !!on;
    if (next === this.privateMode) return;
    this.privateMode = next;
    if (next) this.rotateCodes(false);
    this.notifyState();
  }
  rotateCodes(notify = true) {
    this.pin = generatePin();
    this.qrToken = generateQrToken();
    if (notify) this.notifyState();
  }
  qrPayload() {
    const q = new URLSearchParams({
      v: '2',
      name: this.deviceName,
      ip: primaryLocalIPv4(),
      port: String(TRANSFER_PORT),
      token: this.qrToken,
    });
    return `satsetyok://pair?${q.toString()}`;
  }
  isLocked() { return Date.now() < this.lockedUntil; }

  async start() {
    if (this.tcpServer) return;
    await new Promise((resolve, reject) => {
      const server = net.createServer((socket) => this._handleConn(socket));
      server.on('error', reject);
      server.listen(TRANSFER_PORT, '0.0.0.0', () => {
        server.removeListener('error', reject);
        server.on('error', () => {});
        this.tcpServer = server;
        resolve();
      });
    });
    const udp = dgram.createSocket({ type: 'udp4', reuseAddr: true });
    udp.on('error', () => {});
    udp.on('message', (msg, rinfo) => {
      if (msg.toString('utf8').replace(/[\r\n]+$/, '') !== 'SATSETYOK/2 DISCOVER') return;
      const mode = this.privateMode ? 'private' : 'open';
      const reply = Buffer.from(`SATSETYOK/2 HERE\t${this.deviceName}\t${TRANSFER_PORT}\t${mode}\n`, 'utf8');
      udp.send(reply, rinfo.port, rinfo.address, () => {});
    });
    await new Promise((resolve) => {
      udp.bind(DISCOVERY_PORT, '0.0.0.0', resolve);
      udp.once('error', resolve);
    });
    this.udpSocket = udp;
  }
  stop() {
    if (this.tcpServer) { try { this.tcpServer.close(); } catch { /* abaikan */ } this.tcpServer = null; }
    if (this.udpSocket) { try { this.udpSocket.close(); } catch { /* abaikan */ } this.udpSocket = null; }
    for (const s of this.sockets) { try { s.destroy(); } catch { /* abaikan */ } }
    this.sockets.clear();
  }

  _recordFailure() {
    this.failCount++;
    if (this.failCount >= MAX_PIN_FAILURES) {
      this.lockedUntil = Date.now() + LOCK_MS;
      this.failCount = 0;
      this.rotateCodes(false);
      this.notifyState();
      this.status('Terlalu banyak PIN yang salah. Penerimaan dikunci selama 60 detik dan kode telah diperbarui.');
    } else {
      this.status(`Percobaan masuk dengan PIN yang salah (${this.failCount} dari ${MAX_PIN_FAILURES}).`);
    }
  }

  async _handleConn(socket) {
    socket.setNoDelay(true);
    this.sockets.add(socket);
    const reader = new ConnReader(socket);
    const rejectByte = async (ch) => {
      try { await writeAll(socket, Buffer.from(ch, 'ascii')); } catch { /* abaikan */ }
    };
    // Snapshot mode+PIN+token saat koneksi masuk (rotasi di tengah jalan
    // tidak menggagalkan pengirim sah) — sama seperti core Go.
    const isPrivate = this.privateMode;
    const pin = this.pin;
    const token = this.qrToken;
    let claimed = false;
    try {
      const hello = await reader.readExact(4 + 1 + 65 + 16, HANDSHAKE_TIMEOUT);
      if (hello.subarray(0, 4).toString('ascii') !== 'SSY2') return;
      const senderMode = hello[4];
      const pubSender = hello.subarray(5, 70);
      const nonceSender = hello.subarray(70, 86);
      const ecdh = newEcdh();
      const pubReceiver = ecdh.getPublicKey();
      const nonceReceiver = crypto.randomBytes(16);
      await writeAll(socket, Buffer.concat([
        Buffer.from('SSY2', 'ascii'),
        Buffer.from([isPrivate ? 1 : 0]),
        pubReceiver,
        nonceReceiver,
      ]));
      let shared;
      try { shared = ecdh.computeSecret(pubSender); } catch { return; }

      if (isPrivate && senderMode === 0) { await rejectByte('K'); return; }
      if (this.busy || this.isLocked()) { await rejectByte('B'); return; }
      this.busy = true;
      claimed = true;

      const candidates = isPrivate ? [pin, token] : [OPEN_TOKEN, pin];
      const header = await reader.readExact(4, HANDSHAKE_TIMEOUT);
      const length = header.readUInt32BE(0);
      if (length < 17 || length > MAX_FRAME_CIPHERTEXT) {
        if (isPrivate) this._recordFailure();
        await rejectByte('P');
        return;
      }
      const ct = await reader.readExact(length, HANDSHAKE_TIMEOUT);
      let session = null;
      let frame = null;
      for (const candidate of candidates) {
        const key = deriveSessionKey(shared, candidate, nonceSender, nonceReceiver, pubSender, pubReceiver);
        const trial = new Session(socket, reader, key, 0x52 /* R */, 0x53 /* S */);
        try {
          frame = trial.decryptCiphertext(ct);
          session = trial;
          break;
        } catch { /* kandidat berikutnya */ }
      }
      if (!session) {
        if (isPrivate) this._recordFailure();
        await rejectByte('P');
        return;
      }
      this.failCount = 0;

      if (String.fromCharCode(frame[0]) !== 'M') {
        await session.writeFrame(Buffer.from('RProtokol tidak dikenali.', 'utf8')).catch(() => {});
        return;
      }
      let manifest;
      try {
        manifest = JSON.parse(frame.subarray(1).toString('utf8'));
      } catch {
        await session.writeFrame(Buffer.from('RDaftar kiriman tidak valid.', 'utf8')).catch(() => {});
        return;
      }
      if (manifest && manifest.kind === 'text' && frame.length - 1 > 64 * 1024) {
        await session.writeFrame(Buffer.from('RTeks terlalu besar.', 'utf8')).catch(() => {});
        return;
      }
      try {
        manifest = validateManifest(manifest);
      } catch (e) {
        await session.writeFrame(Buffer.from('R' + e.message, 'utf8')).catch(() => {});
        return;
      }

      if (manifest.kind === 'text') {
        this.status(`Ada teks masuk dari ${manifest.sender}.`);
        const approved = this.onPrompt ? await this.onPrompt(manifest) : false;
        if (!approved) {
          await session.writeFrame(Buffer.from('RPermintaan ditolak oleh penerima.', 'utf8')).catch(() => {});
          this.status('Kiriman teks ditolak.');
          return;
        }
        await session.writeFrame(Buffer.from('A', 'ascii'));
        await session.readFrame(FRAME_TIMEOUT).catch(() => {}); // 'Q' penutup
        this.rotateCodes();
        this.status(`Teks dari ${manifest.sender} diterima.`);
        if (this.onTextReceived) this.onTextReceived(manifest.sender, manifest.text);
        if (this.onDone) this.onDone({ files: [], manifest });
        return;
      }

      const promptManifest = {
        ...manifest,
        files: manifest.files.map((f) => ({ name: sanitizeFilename(f.name), size: f.size, sha256: f.sha256 })),
      };
      this.status(`Ada permintaan masuk dari ${manifest.sender}: ${manifest.files.length} file, total ${formatBytes(manifest.total)}.`);
      const approved = this.onPrompt ? await this.onPrompt(promptManifest) : false;
      if (!approved) {
        await session.writeFrame(Buffer.from('RPermintaan ditolak oleh penerima.', 'utf8')).catch(() => {});
        this.status('Permintaan kiriman masuk ditolak.');
        return;
      }
      await session.writeFrame(Buffer.from('A', 'ascii'));

      const dir = this.effectiveDownloadDir();
      try {
        await fsp.mkdir(dir, { recursive: true });
      } catch {
        const msg = `Folder tujuan ${dir} tidak dapat disiapkan. Periksa folder tujuan di Pengaturan.`;
        await session.writeFrame(Buffer.from('E' + msg, 'utf8')).catch(() => {});
        this.status('Kiriman tidak dapat diterima. ' + msg);
        if (this.onError) this.onError(new Error(msg), { files: [], manifest });
        return;
      }

      let received = 0;
      const saved = [];
      try {
        for (let i = 0; i < manifest.files.length; i++) {
          const want = manifest.files[i];
          const cleanName = sanitizeFilename(want.name);
          if (this.onProgress) this.onProgress(received, manifest.total, cleanName);
          const savedPath = await this._receiveFile(session, dir, i, want, cleanName, (n) => {
            received += n;
            if (this.onProgress) this.onProgress(received, manifest.total, cleanName);
          });
          saved.push(savedPath);
        }
      } catch (e) {
        if (!e.ackFailed) {
          await session.writeFrame(Buffer.from('E' + e.message, 'utf8')).catch(() => {});
        }
        this.status(`Kiriman tidak dapat diterima. ${e.message}`);
        if (this.onError) this.onError(e, { files: saved, manifest });
        return;
      }
      await session.readFrame(FRAME_TIMEOUT).catch(() => {}); // 'Q'
      this.rotateCodes();
      let doneMsg = `Selesai menerima ${saved.length} file (${formatBytes(manifest.total)}). File tersimpan di ${dir}.`;
      if (isPrivate) doneMsg += ' PIN dan kode QR telah diperbarui untuk kiriman berikutnya.';
      this.status(doneMsg);
      if (this.onProgress) this.onProgress(manifest.total, manifest.total, '');
      if (this.onDone) this.onDone({ files: saved, manifest });
    } catch {
      // Koneksi putus / timeout / sampah jaringan: diam saja, jangan crash.
    } finally {
      if (claimed) this.busy = false;
      this.sockets.delete(socket);
      try { socket.end(); } catch { /* abaikan */ }
      setTimeout(() => { try { socket.destroy(); } catch { /* abaikan */ } }, 250).unref?.();
    }
  }

  async _receiveFile(session, dir, index, want, cleanName, onBytes) {
    const frame = await session.readFrame(FRAME_TIMEOUT).catch(() => {
      throw new Error(`Koneksi terputus sebelum file ${cleanName} diterima.`);
    });
    if (String.fromCharCode(frame[0]) !== 'H') throw new Error('Urutan pengiriman file tidak sesuai.');
    let header;
    try { header = JSON.parse(frame.subarray(1).toString('utf8')); }
    catch { throw new Error('Keterangan file tidak valid.'); }
    if (!header || header.i !== index || header.name !== want.name ||
        header.size !== want.size || String(header.sha256 || '').toLowerCase() !== want.sha256) {
      throw new Error(`Keterangan file ${cleanName} tidak sesuai dengan daftar kiriman.`);
    }
    const tmpPath = path.join(dir, `.satset-yok-${crypto.randomBytes(8).toString('hex')}.part`);
    const fh = await fsp.open(tmpPath, 'wx').catch(() => {
      throw new Error('File tidak dapat dibuat di folder tujuan. Periksa ruang penyimpanan dan izin folder.');
    });
    let completed = false;
    try {
      const h = crypto.createHash('sha256');
      let got = 0;
      while (got < want.size) {
        const dframe = await session.readFrame(FRAME_TIMEOUT).catch(() => {
          throw new Error(`Koneksi terputus saat menerima file ${cleanName}.`);
        });
        if (String.fromCharCode(dframe[0]) !== 'D') {
          throw new Error(`Data yang diterima saat memproses file ${cleanName} tidak dikenali.`);
        }
        const data = dframe.subarray(1);
        if (data.length > want.size - got) {
          throw new Error(`Data file ${cleanName} melebihi ukuran yang dinyatakan.`);
        }
        await fh.write(data).catch(() => {
          throw new Error(`File ${cleanName} tidak dapat ditulis. Periksa ruang penyimpanan yang tersedia.`);
        });
        h.update(data);
        got += data.length;
        if (onBytes) onBytes(data.length);
      }
      const fframe = await session.readFrame(FRAME_TIMEOUT).catch(() => {
        throw new Error(`Koneksi terputus saat menyelesaikan file ${cleanName}.`);
      });
      if (String.fromCharCode(fframe[0]) !== 'F' ||
          fframe.subarray(1).toString('ascii').trim().toLowerCase() !== want.sha256) {
        throw new Error(`Penanda selesai file ${cleanName} tidak sesuai.`);
      }
      if (h.digest('hex') !== want.sha256) {
        throw new Error(`File ${cleanName} rusak selama pengiriman dan telah dibuang. Silakan kirim ulang.`);
      }
      await fh.sync().catch(() => { throw new Error(`File ${cleanName} tidak dapat disimpan ke penyimpanan.`); });
      await fh.close();
      const finalPath = await moveToUniqueName(tmpPath, dir, cleanName).catch(() => {
        throw new Error(`File ${cleanName} tidak dapat disimpan di folder tujuan.`);
      });
      completed = true;
      try {
        await session.writeFrame(Buffer.from('O', 'ascii'));
      } catch {
        const e = new Error(`Konfirmasi penerimaan file ${cleanName} tidak dapat dikirim.`);
        e.ackFailed = true;
        e.savedPath = finalPath;
        throw e;
      }
      return finalPath;
    } finally {
      await fh.close().catch(() => {});
      if (!completed) await fsp.unlink(tmpPath).catch(() => {});
    }
  }
}

/* ---------------- ZIP folder (streaming, tulis sendiri) ---------------- */

const CRC_TABLE = (() => {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c;
  }
  return table;
})();
function crc32Update(crc, buf) {
  let c = crc ^ -1;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return c ^ -1;
}

function dosDateTime(date) {
  const d = date instanceof Date ? date : new Date(date);
  const year = Math.min(2107, Math.max(1980, d.getFullYear()));
  const dosDate = ((year - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
  const dosTime = (d.getHours() << 11) | (d.getMinutes() << 5) | Math.floor(d.getSeconds() / 2);
  return { dosDate, dosTime };
}

async function collectFolderEntries(rootPath) {
  const rootName = sanitizeFilename(path.basename(path.resolve(rootPath))) || 'folder';
  const entries = [];
  let skipped = 0;
  let total = 0;
  const walk = async (absDir, relDir, depth) => {
    if (depth > 64) { skipped++; return; }
    let items;
    try {
      items = await fsp.readdir(absDir, { withFileTypes: true });
    } catch {
      skipped++;
      return;
    }
    items.sort((a, b) => a.name.localeCompare(b.name));
    for (const item of items) {
      const abs = path.join(absDir, item.name);
      const rel = `${relDir}/${item.name}`;
      if (item.isSymbolicLink()) { skipped++; continue; }
      if (item.isDirectory()) {
        entries.push({ abs, rel: rel + '/', isDir: true, size: 0, mtime: new Date() });
        await walk(abs, rel, depth + 1);
      } else if (item.isFile()) {
        try {
          const st = await fsp.stat(abs);
          total += st.size;
          if (total > MAX_TOTAL_SIZE) throw new Error('Folder terlalu besar. Total maksimal 32 GB.');
          if (st.size > MAX_FILE_SIZE) throw new Error(`File "${item.name}" di dalam folder terlalu besar. Batasnya 16 GB per file.`);
          entries.push({ abs, rel, isDir: false, size: st.size, mtime: st.mtime });
        } catch (e) {
          if (e.message && e.message.includes('terlalu besar')) throw e;
          skipped++;
        }
      } else {
        skipped++;
      }
      if (entries.length > 200000) throw new Error('Folder berisi terlalu banyak file untuk dikirim dalam satu kiriman.');
    }
  };
  const rootStat = await fsp.stat(rootPath);
  if (!rootStat.isDirectory()) throw new Error('Pilihan tersebut bukan folder.');
  entries.push({ abs: rootPath, rel: rootName + '/', isDir: true, size: 0, mtime: rootStat.mtime });
  await walk(rootPath, rootName, 0);
  return { rootName, entries, skipped, total };
}

/*
 * Kompres folder menjadi ZIP (streaming; file besar tidak dimuat ke memori).
 * Header lokal ditulis placeholder lalu di-patch CRC + ukuran kompres
 * setelah data mengalir, jadi tidak perlu data descriptor.
 * ZIP64 dipakai bila ukuran/offset melewati 4 GB.
 */
async function zipFolder(folderPath, outPath, { onProgress, signal } = {}) {
  const { rootName, entries, skipped: walkSkipped, total } = await collectFolderEntries(folderPath);
  const fileCount = entries.filter((e) => !e.isDir).length;
  if (fileCount === 0) throw new Error('Folder kosong. Tidak ada file untuk dikirim.');
  let skipped = walkSkipped;
  const fh = await fsp.open(outPath, 'w');
  let offset = 0;
  const central = [];
  let processed = 0;
  const write = async (buf) => {
    await fh.write(buf, 0, buf.length, offset);
    offset += buf.length;
    if (offset > MAX_FILE_SIZE) throw new Error('Arsip folder terlalu besar. Batasnya 16 GB.');
  };
  try {
    for (const entry of entries) {
      if (signal && signal.aborted) throw errCancelled();
      const nameBuf = Buffer.from(entry.rel, 'utf8');
      const { dosDate, dosTime } = dosDateTime(entry.mtime);
      const localOffset = offset;
      const needZip64 = entry.size >= 0xfffff000 || localOffset >= 0xffffffff;
      const extra = needZip64 ? Buffer.alloc(4 + 16) : Buffer.alloc(0);
      if (needZip64) {
        extra.writeUInt16LE(0x0001, 0);
        extra.writeUInt16LE(16, 2);
        extra.writeBigUInt64LE(BigInt(entry.size), 4); // uncompressed
        extra.writeBigUInt64LE(0n, 12); // compressed, di-patch nanti
      }
      const header = Buffer.alloc(30);
      header.writeUInt32LE(0x04034b50, 0);
      header.writeUInt16LE(needZip64 ? 45 : 20, 4); // version needed
      header.writeUInt16LE(0x0800, 6); // flag UTF-8
      header.writeUInt16LE(entry.isDir ? 0 : 8, 8); // method store/deflate
      header.writeUInt16LE(dosTime, 10);
      header.writeUInt16LE(dosDate, 12);
      header.writeUInt32LE(0, 14); // crc (patch)
      header.writeUInt32LE(needZip64 ? 0xffffffff : 0, 18); // compressed (patch)
      header.writeUInt32LE(needZip64 ? 0xffffffff : entry.size, 22); // uncompressed
      header.writeUInt16LE(nameBuf.length, 26);
      header.writeUInt16LE(extra.length, 28);
      await write(header);
      await write(nameBuf);
      if (extra.length) await write(extra);

      let crc = 0;
      let compressed = 0;
      let read = 0;
      if (!entry.isDir) {
        if (onProgress) onProgress(processed, total, entry.rel);
        const rs = fs.createReadStream(entry.abs, { highWaterMark: 1024 * 1024 });
        const deflate = zlib.createDeflateRaw({ level: 1 });
        try {
          const writeCompressed = (async () => {
            for await (const chunk of deflate) {
              compressed += chunk.length;
              await write(chunk);
            }
          })();
          for await (const chunk of rs) {
            if (signal && signal.aborted) throw errCancelled();
            crc = crc32Update(crc, chunk);
            read += chunk.length;
            processed += chunk.length;
            if (!deflate.write(chunk)) {
              await new Promise((r) => deflate.once('drain', r));
            }
            if (onProgress) onProgress(processed, total, entry.rel);
          }
          deflate.end();
          await writeCompressed;
        } catch (e) {
          rs.destroy();
          deflate.destroy();
          if (e instanceof SatsetError) throw e;
          // File berubah/tidak terbaca di tengah: ZIP tidak bisa diperbaiki
          // dengan aman, gagalkan dengan pesan jelas.
          throw new Error(`File "${path.basename(entry.abs)}" tidak dapat dibaca saat folder disiapkan. Pastikan file tidak sedang diubah aplikasi lain.`);
        }
        if (read !== entry.size) {
          throw new Error(`File "${path.basename(entry.abs)}" berubah saat folder disiapkan. Silakan coba lagi.`);
        }
      }
      // Patch CRC + ukuran kompres di header lokal.
      const patch = Buffer.alloc(8);
      patch.writeUInt32LE(crc >>> 0, 0);
      patch.writeUInt32LE(needZip64 ? 0xffffffff : compressed, 4);
      await fh.write(patch, 0, 8, localOffset + 14);
      if (needZip64) {
        const compPatch = Buffer.alloc(8);
        compPatch.writeBigUInt64LE(BigInt(compressed), 0);
        await fh.write(compPatch, 0, 8, localOffset + 30 + nameBuf.length + 12);
      }
      central.push({ entry, nameBuf, dosDate, dosTime, crc: crc >>> 0, compressed, localOffset, needZip64 });
    }

    const centralStart = offset;
    for (const c of central) {
      const need64 = c.needZip64 || c.localOffset >= 0xffffffff;
      const extraParts = [];
      if (need64) {
        const vals = [];
        if (c.entry.size >= 0xffffffff || c.needZip64) vals.push(BigInt(c.entry.size));
        if (c.compressed >= 0xffffffff || c.needZip64) vals.push(BigInt(c.compressed));
        if (c.localOffset >= 0xffffffff) vals.push(BigInt(c.localOffset));
        const extra = Buffer.alloc(4 + vals.length * 8);
        extra.writeUInt16LE(0x0001, 0);
        extra.writeUInt16LE(vals.length * 8, 2);
        vals.forEach((v, i) => extra.writeBigUInt64LE(v, 4 + i * 8));
        extraParts.push(extra);
      }
      const extra = Buffer.concat(extraParts);
      const rec = Buffer.alloc(46);
      rec.writeUInt32LE(0x02014b50, 0);
      rec.writeUInt16LE(need64 ? 45 : 20, 4); // version made by
      rec.writeUInt16LE(need64 ? 45 : 20, 6); // version needed
      rec.writeUInt16LE(0x0800, 8);
      rec.writeUInt16LE(c.entry.isDir ? 0 : 8, 10);
      rec.writeUInt16LE(c.dosTime, 12);
      rec.writeUInt16LE(c.dosDate, 14);
      rec.writeUInt32LE(c.crc, 16);
      rec.writeUInt32LE(c.compressed >= 0xffffffff || c.needZip64 ? 0xffffffff : c.compressed, 20);
      rec.writeUInt32LE(c.entry.size >= 0xffffffff || c.needZip64 ? 0xffffffff : c.entry.size, 24);
      rec.writeUInt16LE(c.nameBuf.length, 28);
      rec.writeUInt16LE(extra.length, 30);
      rec.writeUInt16LE(0, 32); // comment
      rec.writeUInt16LE(0, 34); // disk start
      rec.writeUInt16LE(0, 36); // internal attrs
      rec.writeUInt32LE(c.entry.isDir ? 0x10 : 0, 38); // external attrs (direktori MS-DOS)
      rec.writeUInt32LE(c.localOffset >= 0xffffffff ? 0xffffffff : c.localOffset, 42);
      await write(rec);
      await write(c.nameBuf);
      if (extra.length) await write(extra);
    }
    const centralSize = offset - centralStart;
    const count = central.length;
    if (count >= 0xffff || centralStart >= 0xffffffff || centralSize >= 0xffffffff) {
      // ZIP64 end of central directory + locator
      const z64 = Buffer.alloc(56);
      z64.writeUInt32LE(0x06064b50, 0);
      z64.writeBigUInt64LE(44n, 4);
      z64.writeUInt16LE(45, 12);
      z64.writeUInt16LE(45, 14);
      z64.writeUInt32LE(0, 16);
      z64.writeUInt32LE(0, 20);
      z64.writeBigUInt64LE(BigInt(count), 24);
      z64.writeBigUInt64LE(BigInt(count), 32);
      z64.writeBigUInt64LE(BigInt(centralSize), 40);
      z64.writeBigUInt64LE(BigInt(centralStart), 48);
      const z64Offset = offset;
      await write(z64);
      const loc = Buffer.alloc(20);
      loc.writeUInt32LE(0x07064b50, 0);
      loc.writeUInt32LE(0, 4);
      loc.writeBigUInt64LE(BigInt(z64Offset), 8);
      loc.writeUInt32LE(1, 16);
      await write(loc);
    }
    const end = Buffer.alloc(22);
    end.writeUInt32LE(0x06054b50, 0);
    end.writeUInt16LE(0, 4);
    end.writeUInt16LE(0, 6);
    end.writeUInt16LE(Math.min(count, 0xffff), 8);
    end.writeUInt16LE(Math.min(count, 0xffff), 10);
    end.writeUInt32LE(centralSize >= 0xffffffff ? 0xffffffff : centralSize, 12);
    end.writeUInt32LE(centralStart >= 0xffffffff ? 0xffffffff : centralStart, 16);
    end.writeUInt16LE(0, 20);
    await write(end);
    await fh.sync().catch(() => {});
    await fh.close();
    if (onProgress) onProgress(total, total, '');
    return { path: outPath, name: `${rootName}.zip`, size: offset, skipped, fileCount, totalUncompressed: total };
  } catch (e) {
    await fh.close().catch(() => {});
    await fsp.unlink(outPath).catch(() => {});
    throw e;
  }
}

module.exports = {
  DISCOVERY_PORT,
  TRANSFER_PORT,
  OPEN_TOKEN,
  MAX_TEXT_CHARS,
  SatsetError,
  sanitizeDeviceName,
  sanitizeFilename,
  defaultDeviceName,
  formatBytes,
  primaryLocalIPv4,
  defaultDownloadDir,
  discover,
  Receiver,
  sendFiles,
  sendText,
  zipFolder,
  hashFile,
};
