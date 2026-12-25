# SatSet Yok Protocol v2 (shared spec — Android & Desktop MUST match exactly)

v2 changes vs v1: **no PIN by default** (like Quick Share). Receiver approval is the
gate in open mode. Optional **Private mode** on the receiver requires a 6-digit PIN
typed by the sender, or a QR code scanned by the phone camera (desktop only displays QR).
Both apps must be v2; v1 and v2 cannot talk to each other.

## Ports
- UDP discovery: 47821
- TCP transfer: 47822

## Discovery (UDP)
- Discoverer broadcasts (255.255.255.255 + each interface broadcast): `SATSETYOK/2 DISCOVER\n`
- Listener replies unicast: `SATSETYOK/2 HERE\t<deviceName>\t47822\t<mode>\n`
  mode = `open` or `private` (receiver's current setting). deviceName sanitized, max 40 chars.
- Collect ~1.8s, dedupe by IP, ignore own IPs. UI shows a lock badge for `private`.

## Modes & tokens
- Receiver setting: Private OFF (default, "open") or ON ("private").
- Receiver always holds: current PIN (6 digits) and current QR token (128-bit random, 32 lowercase hex).
  Both rotate: after a successful batch, on manual refresh, on lockout, and when Private is switched ON.
- Sender token choice:
  - target open → token = literal string `SATSET-OPEN-v2`, mode byte 0. No user input.
  - target private + typed PIN → token = PIN string, mode byte 1.
  - target private + scanned QR → token = QR token string, mode byte 1.
- Receiver candidate tokens for decrypting the manifest frame, tried in order:
  - open: [`SATSET-OPEN-v2`, currentPIN]  (2nd covers a sender with stale private state)
  - private: [currentPIN, qrToken]
  First candidate whose AES-GCM decrypt of frame 'M' succeeds becomes the session key.
  If none succeeds: reply plaintext 'P', close. In private mode this counts toward
  rate limit (3 failures → lock 60s + rotate PIN/token). In open mode it does not lock.
- If receiver is private but sender mode byte is 0: after handshake reply plaintext 'K'
  (kode diperlukan), close, do NOT count as PIN failure. Sender UI then asks for PIN/scan and retries.

## QR payload (displayed by receiver in Private mode)
`satsetyok://pair?v=2&name=<url-encoded name>&ip=<ipv4>&port=47822&token=<32 hex>`
Phone scans it (camera), selects that device (works even if discovery failed),
stores token, then user picks files and sends with mode byte 1 + token.
Desktop never scans; desktop sender types the PIN shown on the phone.

## Handshake (TCP)
1. Sender -> Receiver: `SSY2` + mode byte (0/1) + sender EC P-256 public key (65B uncompressed) + sender nonce (16B)
2. Receiver -> Sender: `SSY2` + receiver mode byte (0=open,1=private) + receiver EC public key (65B) + receiver nonce (16B)
3. ECDH shared secret (32B). Session key per candidate token:
   `SHA-256( shared || tokenUtf8 || nonceSender || nonceReceiver || pubSender || pubReceiver )`
   Token/PIN is never transmitted.
4. AES-256-GCM frames exactly as v1: 4-byte BE ciphertext length; nonce = direction byte
   ('S'/'R') + 3 zero bytes + uint64 BE counter from 0 per direction; AAD = `SatSetYok/2` + direction byte.
   Max ciphertext 1 MiB; data chunk up to 256 KiB plaintext per 'D' frame.

## Frames (same as v1)
- 'M' manifest JSON {"sender","files":[{"name","size","sha256"}...],"total"}; limits 1..1000 files,
  each ≤16GiB, total ≤32GiB. Decrypt failure → plaintext 'P' (see modes). Private+mode0 → plaintext 'K'.
- Receiver approval prompt ALWAYS (both modes): sender name, IP, count, total, first names.
  'A' accept / 'R'+msg reject (encrypted).
- Per file: 'H' header JSON must match manifest, 'D' data frames, 'F'+sha256hex,
  receiver verifies count+SHA-256, replies 'O' ok / 'E'+msg error (abort, delete partial).
- End: 'Q' from sender. Receiver rotates PIN+token after successful batch.
- Sender first-reply handling: peek 1 byte; plaintext 'P' = PIN/token salah,
  'B' = sibuk, 'K' = perlu kode/QR; otherwise it's the first frame-length byte.
  Plaintext single bytes may also arrive instead of the handshake reply (busy/locked
  before handshake): sender reads first byte of handshake reply the same way
  ('B'/'P'/'K' vs 'S' of SSY2).
- One incoming batch at a time; extra connections → 'B'. Timeouts: handshake/manifest 30s,
  approval wait sender-side 180s, per-frame 120s during transfer.

## Receiver safety (same as v1)
- Sanitize filename (basename, strip control + `<>:"|?*`, leading/trailing dots/spaces,
  max 180 chars keeping extension, Windows reserved → `_` prefix), never overwrite
  (` (1)`, ` (2)`...), never auto-open/execute.
- Android: MediaStore Downloads `Download/SatSet Yok`, IS_PENDING until hash verified.
  Desktop: `%USERPROFILE%\Downloads\SatSet Yok`, temp `.part` file, rename after verify.
- Listen only while app is open/foreground.

## Speed
- TCP_NODELAY, 1 MiB socket buffers, 256 KiB chunks, streaming hash, hardware AES-GCM.

## v3 additions (wire-compatible with v2 for file transfer)
- Custom device name: the `deviceName` in discovery and `sender` in manifest are the
  user-chosen display name (persisted locally). No wire change.
- IP addresses are never shown in UI (discovery/QR still carry them internally).
- Text sharing: manifest may be {"sender","kind":"text","text":"...","files":[],"total":0}
  with text 1..20000 chars and manifest frame <= 64 KiB. Receiver prompt shows a preview;
  on accept ('A') sender immediately sends 'Q' (no H/D/F frames). Receiver copies the
  text to clipboard (with user approval via the prompt) and records history.
  File manifests may include "kind":"files" or omit kind (v2 peers).
- History, favorites, theme, tray notifications, Android share-sheet intake are
  local-only features; no wire change.
