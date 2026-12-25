<p align="center">
  <img src="logo.png" alt="Logo SatSet Yok" width="128" />
</p>

<h1 align="center">SatSet Yok</h1>

<p align="center">
  Kirim file HP ⇄ desktop (dan HP ⇄ HP lewat hotspot) lewat jaringan lokal.<br />
  Cepat, simpel, mewah — seperti Quick Share.<br />
  Tanpa internet, tanpa akun, tanpa cloud. File tidak pernah keluar dari jaringan lokalmu.
</p>

<p align="center">
  <a href="https://github.com/Dividie/SatSet-Yok-App/releases/latest/download/SatSetYok.apk">
    <img src="https://img.shields.io/badge/Android-Unduh_APK-2E9E5B?style=for-the-badge" alt="Unduh untuk Android" />
  </a>
  <a href="https://github.com/Dividie/SatSet-Yok-App/releases/latest/download/SatSetYok-Setup.exe">
    <img src="https://img.shields.io/badge/Windows-Unduh_Setup-2E6BFF?style=for-the-badge" alt="Unduh untuk Windows" />
  </a>
  <a href="https://github.com/Dividie/SatSet-Yok-App/releases/latest/download/SatSetYok-Portable.zip">
    <img src="https://img.shields.io/badge/Windows-Versi_Portable-0B1E4B?style=for-the-badge" alt="Unduh versi portable Windows" />
  </a>
</p>

<p align="center">
  <sub>Android 10+ &nbsp;·&nbsp; Windows 10/11 64-bit &nbsp;·&nbsp; <a href="https://github.com/Dividie/SatSet-Yok-App/releases">Semua rilis</a></sub>
</p>

Baru di v4.0.2: seluruh teks di dalam aplikasi dipoles agar lebih estetik dan
konsisten (istilah "Mode Privat", "kode QR", "Wi-Fi", tanpa emoji pada label,
pesan kesalahan yang lebih tenang dan jelas) untuk rilis publik.
Dari v4.0.1: **logo baru** (dua panah melingkar biru-cyan + sinyal Wi-Fi)
di ikon HP, desktop, installer, tray, dan dalam aplikasi. Ikon HP kini memakai
zona aman ikon adaptif sehingga tidak terpotong bentuk lingkaran/squircle, dan
menyertakan lapisan monokrom **ikon bertema Android 13+** — aktifkan "Ikon bertema"
di pengaturan launcher/wallpaper agar warna ikon mengikuti tema sistem.
Dari v4.0.0:
- **Desktop ditulis ulang dengan Electron** — teknologi web modern yang berjalan di
  **jendelanya sendiri sebagai aplikasi desktop sungguhan** (bukan membuka browser),
  menggantikan renderer gambar manual v3 yang sempat layar putih. Tampilan kini
  semewah aplikasi HP: sidebar gradasi navy-biru, kartu membulat besar, animasi halus,
  tema Terang/Gelap/Ikuti sistem. Pengaturan, nama custom, favorit, dan riwayat
  dari v3 otomatis terbawa.
- **HP tetap native Android** dengan desain v4 yang selaras (navy-biru elegan,
  bottom nav pill melayang).
- **Dukungan hotspot HP-ke-HP eksplisit**: tanpa Wi-Fi pun bisa kirim antar-HP
  (lihat bagian Hotspot di bawah), lengkap dengan panduan di dalam aplikasi.
- Semua fitur v3 dipertahankan: tanpa PIN secara default, Mode Privat PIN/QR,
  kirim folder ZIP, kirim teks/clipboard, Ctrl+V tempel file/screenshot di desktop,
  riwayat bisa diklik, folder tujuan custom, favorit, tray + notifikasi,
  share dari galeri, shortcut aplikasi HP, nama perangkat custom, IP tidak ditampilkan.

| | Android | Windows |
|---|---|---|
| Teknologi | Java murni + Android Views (native) | Electron (jendela aplikasi sendiri) |
| Ukuran | APK ±497 KB | Installer ±102 MB, terinstall ±231 MB |
| Syarat | Android 10+ | Windows 10/11 64-bit |
| Library pihak ketiga | Hanya ZXing core (scan/buat QR) | Hanya qrcode (buat QR) + runtime Electron |

> Update **kedua** aplikasi ke v4. APK menimpa versi sebelumnya (tanda tangan sama).
> Installer desktop menimpa instalasi lama di folder yang sama dan menutup aplikasi
> lama yang masih berjalan. Protokol tidak berubah: v4 tetap bisa transfer dengan v3,
> tapi desktop v3.0.2 yang layar putih sebaiknya diganti v4 ini.

## Install / update

### HP (Android)
1. Salin `SatSetYok.apk` ke HP, ketuk untuk install/update.
2. Android mungkin menampilkan peringatan Play Protect / "install dari sumber tidak dikenal"
   karena APK ini tidak lewat Play Store. Itu normal untuk APK sideload.
   Pilih **Tetap install** hanya bila file berasal dari saya/kamu sendiri
   dan hash SHA-256-nya cocok dengan `SHA256SUMS.txt`.
3. Permission: `INTERNET` + `ACCESS_NETWORK_STATE` (Wi-Fi/hotspot lokal) dan `CAMERA`
   (hanya diminta saat kamu mengetuk **Pindai Kode QR**).
   **Tanpa** permission penyimpanan, lokasi, kontak, Bluetooth, dll.

### Desktop (Windows)
1. Jalankan `SatSetYok-Setup.exe`, klik **Install Sekarang**.
   Terinstall ke `%LOCALAPPDATA%\Programs\SatSet Yok` **tanpa hak Administrator**,
   shortcut di Desktop + Start Menu, uninstaller di Settings → Apps.
   Butuh ruang disk kosong ±250 MB.
2. Alternatif tanpa install: ekstrak `SatSetYok-Portable.zip`, jalankan
   `SatSet Yok\SatSetYok.exe` di dalamnya (jangan pisahkan exe dari foldernya).
3. Windows Firewall mungkin bertanya saat pertama dibuka — izinkan jaringan **Private** saja.
4. SmartScreen mungkin menampilkan "Windows protected your PC" karena .exe belum
   ditandatangani sertifikat code-signing berbayar. Klik **More info → Run anyway**
   hanya bila hash SHA-256 cocok dengan `SHA256SUMS.txt`.

## Cara pakai

Kedua perangkat di **Wi-Fi yang sama** (atau hotspot, lihat bawah), aplikasi
**terbuka di keduanya** — aplikasi hanya bisa ditemukan saat terbuka,
disengaja demi keamanan dan baterai.

### Mode biasa (default, tanpa PIN)
1. Di pengirim, pilih file dan perangkat tujuan (urutan bebas):
   - **HP:** tab **Kirim** → **Pilih file** → ketuk kartu perangkat tujuan → **Kirim**.
   - **Desktop:** seret file/folder ke jendela (atau klik area drop) →
     klik kartu perangkat tujuan → **Kirim**.
2. Di penerima muncul permintaan masuk (siapa, berapa file, total ukuran) → **Terima**.
3. Selesai. File masuk ke `Downloads\SatSet Yok` (desktop) / `Download/SatSet Yok` (HP),
   atau folder tujuan custom yang kamu atur di desktop.

### Tanpa Wi-Fi? Pakai Hotspot (HP ⇄ HP)
Hotspot HP penerima adalah jaringan lokal yang sama seperti satu Wi-Fi,
jadi SatSet Yok bekerja persis sama — **tidak memakai kuota internet**,
data seluler boleh dimatikan. Tidak perlu Bluetooth (yang jauh lebih lambat).
1. HP **penerima**: nyalakan **Hotspot** (Pengaturan → Hotspot). Aplikasi akan
   menampilkan pill **📡 Hotspot aktif**.
2. HP **pengirim**: sambungkan Wi-Fi ke hotspot tersebut.
3. Buka SatSet Yok di keduanya → pilih perangkat seperti biasa.
   Bila perangkat tidak muncul otomatis (sebagian hotspot memblokir pencarian),
   pengirim ketuk **Pindai Kode QR** dan pindai QR di layar penerima
   (nyalakan Mode Privat di penerima untuk menampilkan QR), atau masukkan PIN-nya.
Cara yang sama juga bisa untuk HP ⇄ desktop: laptop sambungkan ke hotspot HP.

### Mode Privat (opsional)
Nyalakan **Mode Privat** di perangkat **penerima** bila kamu ingin hanya orang yang
melihat layarmu yang bisa mengirim. Penerima menampilkan **PIN 6 digit + kode QR**.
- Pengirim dari HP: ketuk **Pindai Kode QR** dan arahkan kamera ke layar penerima
  (file yang sudah dipilih langsung terkirim), atau ketik PIN-nya.
- Pengirim dari desktop: ketik PIN yang tampil di HP.
- PIN + QR berganti otomatis setiap selesai menerima, saat tombol **Perbarui Kode**,
  dan setelah 3× kode salah (penerimaan dikunci 60 detik).

### Personalisasi & fitur lain
- **Nama perangkat custom:** ketuk nama/pensil di HP; di desktop lewat Pengaturan.
  Nama itulah yang muncul di perangkat lain. IP tidak pernah ditampilkan.
- **Tema:** Terang / Gelap / Ikuti sistem di Pengaturan kedua aplikasi (default Terang).
- **Kirim teks:** segmented **Teks** — ketik/tempel, kirim seperti file.
  Penerima menyetujui lalu teks otomatis tersalin ke clipboard-nya.
- **Kirim folder:** tombol Kirim Folder mengompres folder jadi ZIP lalu mengirimnya;
  di desktop folder juga bisa di-drag-and-drop, termasuk dijatuhkan di kartu perangkat.
- **Tempel cepat (desktop):** Ctrl+V setelah menyalin file di Explorer atau
  screenshot (Win+Shift+S) langsung masuk daftar kirim.
- **Riwayat:** klik/ketuk baris untuk membuka file hasil atau menyalin ulang teks.
  Catatan privasi: teks tersimpan di riwayat lokal — Hapus riwayat bila tidak ingin.
- **Folder tujuan (desktop):** Pengaturan → Folder hasil (Ubah/Reset/Buka).
- **Favorit:** bintang pada kartu perangkat agar selalu tampil paling atas.
- **Share dari aplikasi lain (HP):** bagikan file → **Kirim dengan SatSet Yok**.
- **Desktop:** ikon tray + notifikasi permintaan masuk/transfer selesai,
  jendela bebas di-resize, halaman Terima/Kirim/Riwayat/Pengaturan di sidebar.
- **HP:** thumbnail gambar, shortcut aplikasi (tahan ikon), animasi sukses,
  skeleton saat mencari perangkat, panduan hotspot di tab Terima.

## Keamanan

- **Terenkripsi ujung-ke-ujung** di semua mode: kunci sesi baru tiap kiriman hasil
  ECDH P-256, data AES-256-GCM. Orang lain di Wi-Fi/hotspot yang sama tidak bisa
  membaca isi maupun nama file.
- **Mode biasa:** gerbangnya persetujuan penerima — tidak ada file masuk tanpa kamu
  ketuk **Terima**, dan kamu melihat siapa pengirimnya + file apa saja.
  Nama perangkat bisa dipalsukan orang iseng di jaringan yang sama, jadi periksa
  nama pengirim di prompt; untuk kepastian penuh nyalakan Mode Privat.
- **Mode Privat:** PIN/token QR tidak pernah dikirim lewat jaringan; keduanya ikut
  menurunkan kunci sesi, jadi kode salah = data tidak bisa didekripsi sama sekali.
  Token QR 128-bit acak, jauh lebih kuat dari PIN 6 digit.
- **File tidak pernah dibuka/dijalankan otomatis**, tidak menimpa file lama
  (otomatis `nama (1).ext`), nama dibersihkan dari jalur berbahaya, integritas
  diverifikasi SHA-256 — file rusak/berubah di tengah jalan dibuang.
- **Desktop Electron dikunci rapat:** renderer tanpa akses Node/file system
  (context isolation + sandbox + CSP), nol resource eksternal, navigasi keluar
  diblokir, semua izin web ditolak. Aplikasi tidak pernah membuka browser.
- **Tidak ada koneksi internet sama sekali**: tanpa server, analitik, iklan, telemetri.
  Hanya port UDP 47821 (cari perangkat) + TCP 47822 (transfer) di jaringan lokal,
  hanya selama aplikasi terbuka.
- **Source code lengkap disertakan** (`SatSetYok-Source.zip`), bisa di-build ulang
  dengan `build.sh`. Library pihak ketiga hanya untuk QR: ZXing core 3.5.3
  (Android) dan qrcode (desktop), di luar runtime Electron/Chromium itu sendiri.

Catatan jujur: tidak ada software yang bisa dijamin 100% bebas masalah.
Yang bisa diverifikasi: source terbuka untukmu, permission minimal, tidak ada
lalu lintas internet, hash rilis ada di `SHA256SUMS.txt`. Tetap jangan jalankan
.exe/.apk dari orang yang tidak kamu percaya, dari aplikasi apa pun file itu datang.

## Kalau perangkat tidak ketemu

- Pastikan Wi-Fi-nya sama persis (bukan satu di jaringan tamu/guest),
  atau gunakan cara hotspot di atas.
- Sebagian router/hotspot mengaktifkan **AP/client isolation** yang memblokir
  pencarian antar-perangkat. Matikan fitur itu, atau pakai **Pindai Kode QR** /
  PIN Mode Privat yang tetap jalan tanpa pencarian otomatis.
- Di Windows, pastikan firewall mengizinkan jaringan **Private** untuk SatSet Yok.
- VPN aktif di HP/desktop bisa menghalangi jaringan lokal — matikan sementara.

## Uninstall

- Windows: Settings → Apps → SatSet Yok → Uninstall (folder aplikasi ikut terhapus).
- Android: tahan ikon aplikasi → Uninstall.
- File yang sudah diterima di folder Download **tidak** ikut terhapus.

## Build dari source

Butuh Node.js, Go 1.23+, JDK 17, Android SDK platform 34 + build-tools 34.0.0,
lalu `cd desktop-electron && npm install && cd .. && ./build.sh`
(Electron win32-x64 diunduh otomatis saat build pertama).
Detail protokol: `PROTOCOL.md`. Uji interoperabilitas: `desktop-electron/test-core.js`
+ folder `tests/` (Java). Folder `desktop/` adalah desktop Go lama (v3, legacy).

Versi 4.0.2 — dibuat untuk Anang.

## Lisensi

SatSet Yok dirilis dengan [lisensi MIT](LICENSE) — bebas digunakan, diubah, dan
didistribusikan, termasuk untuk keperluan komersial, selama pemberitahuan hak
cipta dan lisensinya disertakan. Komponen pihak ketiga (ZXing, qrcode, Electron,
Chromium) tunduk pada lisensinya masing-masing; lihat `THIRD_PARTY_NOTICES.md`.
