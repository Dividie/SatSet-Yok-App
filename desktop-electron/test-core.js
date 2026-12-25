'use strict';
/*
 * Harness CLI untuk uji interop core.js (tanpa Electron).
 *   node test-core.js receive [--private PIN] [--dir FOLDER] [--name NAMA]
 *   node test-core.js send <ip> <token|OPEN> <file...>
 *   node test-core.js sendtext <ip> <token|OPEN> <teks...>
 * receive mencetak MODE_PENERIMA, status, teks/path diterima,
 * lalu keluar setelah satu batch selesai/gagal/ditolak.
 */
const path = require('path');
const core = require('./core');

async function main() {
  const [cmd, ...args] = process.argv.slice(2);
  if (cmd === 'receive') {
    let privatePin = null;
    let dir = '';
    let name = 'Desktop Uji';
    for (let i = 0; i < args.length; i++) {
      if (args[i] === '--private') privatePin = args[++i];
      else if (args[i] === '--dir') dir = args[++i];
      else if (args[i] === '--name') name = args[++i];
    }
    let finish;
    const done = new Promise((r) => { finish = r; });
    const receiver = new core.Receiver({
      deviceName: name,
      downloadDir: dir || undefined,
      privateMode: !!privatePin,
      onStatus: (t) => console.log('[status]', t),
      onProgress: (doneBytes, total, file) => {
        if (total > 0) console.log(`[progress] ${doneBytes}/${total} ${file}`);
      },
      onPrompt: async (manifest) => {
        if (manifest.kind === 'text') {
          console.log(`PROMPT_TEKS dari=${manifest.sender} teks=${JSON.stringify(manifest.text)}`);
        } else {
          console.log(`PROMPT_FILE dari=${manifest.sender} jumlah=${manifest.files.length} total=${manifest.total} nama=${manifest.files.map((f) => f.name).join(',')}`);
        }
        return true;
      },
      onTextReceived: (sender, text) => {
        console.log(`TEXT_RECEIVED dari=${sender}`);
        console.log(text);
      },
      onDone: ({ files, manifest }) => {
        if (manifest.kind === 'text') console.log('SELESAI_TEKS');
        else {
          console.log('Selesai menerima:');
          for (const f of files) console.log(' ', f);
        }
        finish(0);
      },
      onError: (err) => {
        console.log('GAGAL_TERIMA:', err.message);
        finish(1);
      },
    });
    if (privatePin) {
      receiver.pin = String(privatePin).padStart(6, '0');
      // Cegah rotasi mengubah PIN uji sebelum batch pertama selesai:
      // rotasi hanya terjadi setelah batch sukses, jadi aman.
    }
    await receiver.start();
    console.log(`MODE_PENERIMA: ${privatePin ? 1 : 0}`);
    console.log(`PIN: ${receiver.pin} TOKEN: ${receiver.qrToken}`);
    console.log(`FOLDER: ${receiver.effectiveDownloadDir()}`);
    const code = await done;
    receiver.stop();
    process.exit(code);
  } else if (cmd === 'send' || cmd === 'sendtext') {
    const [ip, tokenArg, ...rest] = args;
    if (!ip || !tokenArg || rest.length === 0) {
      console.error(`Pakai: node test-core.js ${cmd} <ip> <token|OPEN> ${cmd === 'send' ? '<file...>' : '<teks>'}`);
      process.exit(2);
    }
    const isPrivate = tokenArg !== 'OPEN';
    const token = isPrivate ? tokenArg : core.OPEN_TOKEN;
    try {
      if (cmd === 'send') {
        const files = rest.map((p) => ({ path: path.resolve(p) }));
        const result = await core.sendFiles({
          ip, token, isPrivate, deviceName: 'Pengirim Uji', files,
          onStatus: (t) => console.log('[status]', t),
          onProgress: (d, t, f) => { if (t > 0) console.log(`[progress] ${d}/${t} ${f}`); },
        });
        for (const f of result.files) console.log(`JAVA_SEND_OK ${f.name} ${f.size} sha256=${f.sha256}`);
        console.log('SEND_OK');
      } else {
        await core.sendText({
          ip, token, isPrivate, deviceName: 'Pengirim Uji', text: rest.join(' '),
          onStatus: (t) => console.log('[status]', t),
        });
        console.log('JAVA_SENDTEXT_OK');
        console.log('SENDTEXT_OK');
      }
    } catch (e) {
      console.log(`SEND_GAGAL code=${e.code || '-'} pesan=${e.message}`);
      process.exit(1);
    }
  } else if (cmd === 'discover') {
    const devices = await core.discover({ timeoutMs: 2000 });
    for (const d of devices) console.log(`PERANGKAT ${d.name} mode=${d.mode}`);
    console.log(`TOTAL ${devices.length}`);
  } else {
    console.error('Perintah: receive [--private PIN] | send <ip> <token|OPEN> <file...> | sendtext <ip> <token|OPEN> <teks> | discover');
    process.exit(2);
  }
}

main().catch((e) => {
  console.error('ERROR:', e && e.message ? e.message : e);
  process.exit(1);
});
