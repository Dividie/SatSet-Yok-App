package com.satsetyok.app;

import android.Manifest;
import android.animation.ValueAnimator;
import android.content.ClipboardManager;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ShortcutInfo;
import android.content.pm.ShortcutManager;
import android.content.res.ColorStateList;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.ImageFormat;
import android.graphics.LinearGradient;
import android.graphics.Path;
import android.graphics.PathMeasure;
import android.graphics.Shader;
import android.graphics.Matrix;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.SurfaceTexture;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.Icon;
import android.graphics.drawable.RippleDrawable;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.Image;
import android.media.ImageReader;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.StatFs;
import android.provider.DocumentsContract;
import android.provider.MediaStore;
import android.provider.OpenableColumns;
import android.text.Editable;
import android.text.InputFilter;
import android.text.TextWatcher;
import android.text.InputType;
import android.text.TextUtils;
import android.util.Size;
import android.view.ContextThemeWrapper;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.MotionEvent;
import android.view.Surface;
import android.view.TextureView;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.view.animation.DecelerateInterpolator;
import android.webkit.MimeTypeMap;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.EncodeHintType;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.Closeable;
import java.io.EOFException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UnsupportedEncodingException;
import java.text.SimpleDateFormat;
import java.math.BigInteger;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URLDecoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.EnumMap;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * SatSet Yok v4.0.2 — kirim file dan teks melalui jaringan Wi-Fi atau hotspot yang sama.
 *
 * Native murni (Java + Android Views), tanpa AndroidX/Kotlin/WebView.
 * Satu-satunya library pihak ketiga: ZXing core (Apache-2.0) untuk kode QR.
 *
 * Protokol persis PROTOCOL.md v2 + tambahan v3 (nama custom, kirim teks):
 *  - Default TANPA PIN seperti Quick Share; gerbangnya persetujuan penerima.
 *  - Mode Privat (opsional di penerima): pengirim harus tahu PIN 6 digit
 *    atau token QR 128-bit hasil scan kamera. Token/PIN tidak pernah dikirim,
 *    hanya masuk KDF kunci sesi ECDH P-256 + AES-256-GCM.
 *  - Discovery UDP 47821, transfer TCP 47822, AAD "SatSetYok/2"+arah.
 *  - File masuk ke Download/SatSet Yok via MediaStore IS_PENDING sampai
 *    SHA-256 cocok. Tidak pernah auto-open, tidak menimpa file lama.
 */
public class MainActivity extends Activity {

    private static final int UDP_PORT = 47821;
    private static final int TCP_PORT = 47822;
    private static final int CHUNK = 256 * 1024;
    private static final int MAX_FRAME = 1024 * 1024;
    private static final int MAX_FILES = 1000;
    private static final long MAX_FILE_SIZE = 16L * 1024 * 1024 * 1024;
    private static final long MAX_TOTAL_SIZE = 32L * 1024 * 1024 * 1024;
    private static final String OPEN_TOKEN = "SATSET-OPEN-v2";
    private static final String RELATIVE_PATH = "Download/SatSet Yok";
    private static final int REQ_PICK_FILES = 1001;
    private static final int REQ_CAMERA = 1002;
    private static final int REQ_PICK_FOLDER = 1003;
    private static final long MAX_FOLDER_ZIP_BYTES = 4L * 1024 * 1024 * 1024;
    private static final int MAX_FOLDER_ENTRIES = 20000;
    private static final String EXTRA_SHORTCUT_TAB = "shortcut_tab";

    // Palet tema; diisi initPalette() sesuai mode terang/gelap sistem.
    private int COLOR_BG;
    private int COLOR_BG_GRADIENT_END;
    private int COLOR_CARD;
    private int COLOR_CARD_SOLID;
    private int COLOR_SURFACE;
    private int COLOR_TEXT;
    private int COLOR_MUTED;
    private int COLOR_TEAL;
    private int COLOR_TEAL_DARK;
    private int COLOR_TEAL_LIGHT;
    private int COLOR_BLUE;
    private int COLOR_BLUE_LIGHT;
    private int COLOR_YELLOW;
    private int COLOR_BORDER;
    private int COLOR_DANGER;
    private int COLOR_DISABLED;
    private int COLOR_ACCENT;
    private int COLOR_NAVY;
    private int COLOR_VIOLET;
    private int COLOR_GLASS;
    private int COLOR_SUCCESS;
    private int COLOR_AMBER;
    private boolean darkMode = false;
    /** Pilihan tema pengguna: "light" (default), "dark", atau "system". */
    private String themeMode = "light";
    private boolean pendingThemeRecreate = false;

    // Urutan indeks dipertahankan dari v3 agar warna pilihan pengguna tidak
    // berubah (mis. oranye tetap indeks 3); hue diselaraskan ke palet brand.
    private static final int[][] AVATAR_GRADIENTS = {
            {0xFF0E9F8A, 0xFF14C4A5}, // teal
            {0xFF2E6BFF, 0xFF5B8CFF}, // biru brand
            {0xFF7C4DFF, 0xFFA07CFF}, // ungu
            {0xFFF97316, 0xFFF59E0B}, // oranye
            {0xFFEC4899, 0xFFF472B6}, // pink
            {0xFF0891B2, 0xFF22B8D8}, // cyan
            {0xFF16A34A, 0xFF4ADE80}, // hijau
            {0xFF4F46E5, 0xFF818CF8}, // indigo
    };

    private final SecureRandom secureRandom = new SecureRandom();
    private final AtomicBoolean transferBusy = new AtomicBoolean(false);
    private final AtomicInteger failedAttempts = new AtomicInteger(0);
    private final AtomicInteger connectionThreads = new AtomicInteger(0);

    private volatile boolean running = false;
    private volatile boolean privateMode = false;
    private volatile String currentPin = "000000";
    private volatile String qrToken = "";
    private volatile long lockUntilMillis = 0L;
    private volatile boolean cancelRequested = false;
    private volatile Socket activeSocket = null;
    private volatile ServerSocket serverSocket = null;
    private volatile DatagramSocket udpSocket = null;
    private Thread tcpThread = null;
    private Thread udpThread = null;
    private long lastProgressUiAt = 0L;

    private SharedPreferences prefs;
    private String customDeviceName = "";
    private int avatarColorIndex = 0;
    private final Set<String> favoriteNames = new HashSet<>();
    private JSONArray historyArray = new JSONArray();
    private boolean textMode = false;
    private boolean animatePeersNext = false;
    private int thumbnailToken = 0;
    private ValueAnimator tabAnimator = null;
    private boolean uiBuilt = false;

    private final List<Peer> peers = new ArrayList<>();
    private Peer selectedPeer = null;
    private List<SelectedItem> selectedItems = null;
    private String selectedSummary = null;
    private volatile boolean zippingFolder = false;
    private volatile boolean zipCancelRequested = false;
    private volatile boolean promptShowing = false;
    private final Handler uiHandler = new Handler(android.os.Looper.getMainLooper());
    private Runnable successHideRunnable = null;
    private int successOverlayToken = 0;
    private int transferOverlayToken = 0;
    private ValueAnimator shimmerAnimator = null;
    private boolean searching = false;
    private boolean receiveTabActive = true;

    private TextView headerNameView;
    private TextView headerSubView;
    private FrameLayout headerAvatarFrame;
    private TextView headerInitialView;
    private FrameLayout heroAvatarFrame;
    private TextView heroInitialView;
    private TextView heroNameView;
    private TextView heroSubView;
    private TextView heroStatusView;
    private PulseRingsView pulseView;
    private View tabIndicator;
    private Button fileModeButton;
    private Button textModeButton;
    private View fileModeBox;
    private View textModeBox;
    private EditText textEdit;
    private TextView textCountView;
    private ImageView fileThumbView;
    private FrameLayout fileIconBox;
    private TextView fileIconText;
    private FrameLayout transferAvatarBox;
    private View receivePage;
    private View sendPage;
    private Button tabReceiveButton;
    private Button tabSendButton;
    private Button sendButton;
    private TextView receiveStatusView;
    private TextView sendStatusView;
    private Switch privateSwitch;
    private View privatePanel;
    private View openInfoCard;
    private ImageView qrImageView;
    private TextView pinView;
    private TextView fileTitleView;
    private TextView fileSubView;
    private Button refreshButton;
    private LinearLayout peersGrid;
    private TextView peersEmptyView;
    private TextView peersEmptyTitleView;
    private LinearLayout peersSkeletonBox;
    private final List<View> skeletonBars = new ArrayList<>();

    private View transferOverlay;
    private View transferCardView;
    private View successOverlay;
    private View successCardView;
    private SuccessCheckView successCheckView;
    private TextView successTitleView;
    private TextView successSubView;
    private CircularProgressView progressCircle;
    private TextView transferTitleView;
    private TextView transferFileView;
    private TextView transferDetailView;

    private FrameLayout scanOverlay;
    private TextureView scanTexture;
    private TextView scanHintView;
    private volatile boolean scanning = false;
    private volatile boolean scannerFailed = false;
    private boolean scanAutoSend = false;
    private CameraDevice cameraDevice = null;
    private CameraCaptureSession captureSession = null;
    private ImageReader imageReader = null;
    private HandlerThread cameraThread = null;
    private Handler cameraHandler = null;
    private String cameraId = null;
    private int sensorOrientation = 90;
    private Size previewSize = new Size(1280, 720);
    private Size analysisSize = new Size(1280, 720);
    private long lastDecodeAt = 0L;
    private long lastBadQrToastAt = 0L;
    private final MultiFormatReader qrReader = new MultiFormatReader();

    private static final class Peer {
        String name;
        final String ip;
        int port;
        boolean isPrivate;
        boolean manual = false;
        /** Token hasil pindai kode QR; null bila belum ada. Penerima merotasi token
         *  setelah batch sukses, jadi token lama tidak bisa dipakai lagi. */
        String token;

        Peer(String name, String ip, int port, boolean isPrivate) {
            this.name = name;
            this.ip = ip;
            this.port = port;
            this.isPrivate = isPrivate;
        }
    }

    /** Item terpilih untuk dikirim: Uri SAF/share/clipboard atau File ZIP temp folder. */
    private static final class SelectedItem {
        Uri uri;
        File file;
        String displayName;
        long size = -1L;
        boolean tempZip = false;

        static SelectedItem fromUri(Uri uri) {
            SelectedItem item = new SelectedItem();
            item.uri = uri;
            return item;
        }

        static SelectedItem fromTempZip(File file, String displayName) {
            SelectedItem item = new SelectedItem();
            item.file = file;
            item.displayName = displayName;
            item.size = file.length();
            item.tempZip = true;
            return item;
        }
    }

    private static final class FileMeta {
        Uri uri;
        File file;
        String name;
        long size;
        String sha256;
    }

    private static final class ManifestEntry {
        String name;
        long size;
        String sha256;
    }

    /** Error transfer dengan pesan siap tampil + jenis untuk alur UI. */
    private static final class TransferException extends IOException {
        static final int KIND_NONE = 0;
        static final int KIND_WRONG_CODE = 1; // plaintext 'P'
        static final int KIND_BUSY = 2;       // plaintext 'B'
        static final int KIND_NEED_CODE = 3;  // plaintext 'K'
        final int kind;

        TransferException(String message) {
            this(message, KIND_NONE);
        }

        TransferException(String message, int kind) {
            super(message);
            this.kind = kind;
        }
    }

    // -------------------------------------------------------------- lifecycle

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        running = true;
        currentPin = generatePin();
        qrToken = generateToken();
        loadPrefs();
        initPalette();
        applySystemBars();
        buildUi();
        uiBuilt = true;
        boolean restoredTab = true;
        if (savedInstanceState != null) {
            restoredTab = savedInstanceState.getBoolean("tab_receive", true);
            setTextMode(savedInstanceState.getBoolean("text_mode", false));
            String draft = savedInstanceState.getString("text_draft", "");
            if (textEdit != null && draft != null && !draft.isEmpty()) {
                textEdit.setText(draft);
                textEdit.setSelection(draft.length());
            }
            ArrayList<String> savedItems =
                    savedInstanceState.getStringArrayList("selected_items");
            if (savedItems != null && !savedItems.isEmpty()) {
                selectedItems = new ArrayList<>();
                for (String value : savedItems) {
                    if (value.startsWith("u:")) {
                        selectedItems.add(SelectedItem.fromUri(
                                Uri.parse(value.substring(2))));
                    } else if (value.startsWith("f:")) {
                        String rest = value.substring(2);
                        int tab = rest.indexOf('\t');
                        if (tab > 0) {
                            File file = new File(rest.substring(0, tab));
                            if (file.isFile()) {
                                selectedItems.add(SelectedItem.fromTempZip(
                                        file, rest.substring(tab + 1)));
                            }
                        }
                    }
                }
                if (selectedItems.isEmpty()) {
                    selectedItems = null;
                } else {
                    selectedSummary = summarizeItems(selectedItems);
                }
            }
        }
        selectTab(restoredTab);
        refreshIdentityUi();
        updateHeaderInfo();
        updatePrivateUi();
        updateFileCard();
        renderPeers();
        setReceiveStatus(isHotspotActive()
                ? "Hotspot aktif. Perangkat yang tersambung ke hotspot ini "
                        + "dapat mengirim file atau teks."
                : "Perangkat pada jaringan Wi-Fi yang sama, atau yang tersambung "
                        + "ke hotspot perangkat ini, dapat mengirim file atau teks.");
        setSendStatus("Pilih file atau tulis teks, kemudian pilih perangkat tujuan.");
        startServersIfNeeded();
        setupDynamicShortcuts();
        searchDevices(false);
        if (!handleShortcutIntent(getIntent()) && savedInstanceState == null) {
            handleShareIntent(getIntent());
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putBoolean("tab_receive", receiveTabActive);
        outState.putBoolean("text_mode", textMode);
        if (textEdit != null) {
            outState.putString("text_draft", textEdit.getText().toString());
        }
        if (selectedItems != null && !selectedItems.isEmpty()) {
            ArrayList<String> values = new ArrayList<>();
            for (SelectedItem item : selectedItems) {
                if (item.uri != null) {
                    values.add("u:" + item.uri);
                } else if (item.file != null) {
                    values.add("f:" + item.file.getAbsolutePath()
                            + "\t" + item.displayName);
                }
            }
            outState.putStringArrayList("selected_items", values);
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (!handleShortcutIntent(intent)) {
            handleShareIntent(intent);
        }
    }

    /** Dynamic shortcuts (tekan lama ikon aplikasi): Kirim file / Terima. API 25+. */
    private void setupDynamicShortcuts() {
        if (Build.VERSION.SDK_INT < 25) {
            return;
        }
        try {
            ShortcutManager manager = getSystemService(ShortcutManager.class);
            if (manager == null) {
                return;
            }
            Intent sendIntent = new Intent(this, MainActivity.class)
                    .setAction("com.satsetyok.app.SHORTCUT_SEND")
                    .putExtra(EXTRA_SHORTCUT_TAB, "send")
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                            | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            Intent receiveIntent = new Intent(this, MainActivity.class)
                    .setAction("com.satsetyok.app.SHORTCUT_RECEIVE")
                    .putExtra(EXTRA_SHORTCUT_TAB, "receive")
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                            | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            ShortcutInfo send = new ShortcutInfo.Builder(this, "kirim_file")
                    .setShortLabel("Kirim File")
                    .setLongLabel("Kirim File dengan SatSet Yok")
                    .setIcon(Icon.createWithResource(this, R.mipmap.ic_launcher))
                    .setIntent(sendIntent)
                    .build();
            ShortcutInfo receive = new ShortcutInfo.Builder(this, "terima")
                    .setShortLabel("Terima File")
                    .setLongLabel("Terima File dengan SatSet Yok")
                    .setIcon(Icon.createWithResource(this, R.mipmap.ic_launcher))
                    .setIntent(receiveIntent)
                    .build();
            manager.setDynamicShortcuts(Arrays.asList(send, receive));
        } catch (Exception ignored) {
            // Shortcut hanya jalan pintas; MIUI/launcher boleh menolaknya.
        }
    }

    /** @return true bila intent berasal dari shortcut dan sudah ditangani. */
    private boolean handleShortcutIntent(Intent intent) {
        if (intent == null) {
            return false;
        }
        String tab = intent.getStringExtra(EXTRA_SHORTCUT_TAB);
        if ("send".equals(tab)) {
            selectTab(false);
            setTextMode(false);
            searchDevices(false);
            setSendStatus("Pilih file atau folder, kemudian pilih perangkat tujuan.");
            return true;
        }
        if ("receive".equals(tab)) {
            selectTab(true);
            return true;
        }
        return false;
    }

    @Override
    protected void onResume() {
        super.onResume();
        updateHeaderInfo();
        if (pulseView != null && receiveTabActive) {
            pulseView.startPulse();
        }
        if (privateMode) {
            updateQrImage(); // Alamat bisa berubah saat pindah Wi-Fi/hotspot.
        }
        if (running) {
            startServersIfNeeded();
        }
    }

    @Override
    protected void onPause() {
        if (pulseView != null) {
            pulseView.stopPulse();
        }
        if (tabAnimator != null) {
            tabAnimator.cancel();
        }
        stopShimmer();
        if (scanning) {
            closeScanner(); // Kamera tidak boleh jalan di latar.
        }
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        running = false;
        zipCancelRequested = true;
        hideSuccessOverlay(false);
        stopShimmer();
        // ZIP temp folder dibersihkan saat activity benar-benar selesai;
        // saat recreate tema/rotasi file dipertahankan untuk instance baru
        // (path-nya tersimpan di savedInstanceState).
        if (!isChangingConfigurations()) {
            deleteTempZips(selectedItems);
        }
        if (pulseView != null) {
            pulseView.stopPulse();
        }
        if (tabAnimator != null) {
            tabAnimator.cancel();
        }
        closeScanner();
        closeQuietly(serverSocket);
        if (udpSocket != null) {
            udpSocket.close();
        }
        closeQuietly(activeSocket);
        super.onDestroy();
    }


    /**
     * Palet v4 mewah-simpel: navy, biru, aksen violet halus. Dynamic color / Material You
     * SENGAJA tidak dipakai: di screenshot pengguna gradasi berubah oranye-peach
     * mengikuti wallpaper dan merusak identitas brand.
     * Tema dari pilihan pengguna: Terang (default) / Gelap / Ikuti sistem.
     */
    private void initPalette() {
        int night = getResources().getConfiguration().uiMode
                & Configuration.UI_MODE_NIGHT_MASK;
        boolean systemDark = night == Configuration.UI_MODE_NIGHT_YES;
        darkMode = "dark".equals(themeMode)
                || ("system".equals(themeMode) && systemDark);
        if (darkMode) {
            COLOR_BG = 0xFF070D1A;
            COLOR_BG_GRADIENT_END = 0xFF0D1830;
            COLOR_CARD = 0xFF101A2E;
            COLOR_CARD_SOLID = 0xFF101A2E;
            COLOR_SURFACE = 0xFF16233D;
            COLOR_TEXT = 0xFFEDF2FF;
            COLOR_MUTED = 0xFF93A4C4;
            COLOR_TEAL = 0xFF5B8CFF;       // primer biru (nama field lama)
            COLOR_TEAL_DARK = 0xFF9DBBFF;  // teks aksen di atas gelap
            COLOR_TEAL_LIGHT = 0xFF1B2C52;
            COLOR_BLUE = 0xFF5B8CFF;
            COLOR_BLUE_LIGHT = 0xFF1B2C52;
            COLOR_YELLOW = 0xFFFFC531;
            COLOR_BORDER = 0xFF1E2C4A;
            COLOR_DANGER = 0xFFFF8A80;
            COLOR_DISABLED = 0xFF24334F;
            COLOR_ACCENT = 0xFF2E6BFF;
            COLOR_NAVY = 0xFF0B1E4B;
            COLOR_VIOLET = 0xFF9A82FF;
            COLOR_GLASS = 0xE6101A2E;
            COLOR_SUCCESS = 0xFF32D583;
            COLOR_AMBER = 0xFFFDBA2D;
        } else {
            COLOR_BG = 0xFFEEF4FF;
            COLOR_BG_GRADIENT_END = 0xFFF8FAFF;
            COLOR_CARD = 0xFFFFFFFF;
            COLOR_CARD_SOLID = 0xFFFFFFFF;
            COLOR_SURFACE = 0xFFEAF1FF;
            COLOR_TEXT = 0xFF0B1E4B;
            COLOR_MUTED = 0xFF66779B;
            COLOR_TEAL = 0xFF2E6BFF;       // primer biru brand
            COLOR_TEAL_DARK = 0xFF1D4ED8;
            COLOR_TEAL_LIGHT = 0xFFE2ECFF;
            COLOR_BLUE = 0xFF2E6BFF;
            COLOR_BLUE_LIGHT = 0xFFE2ECFF;
            COLOR_YELLOW = 0xFFFFC531;
            COLOR_BORDER = 0xFFE3EBFA;
            COLOR_DANGER = 0xFFD92D20;
            COLOR_DISABLED = 0xFFC7D3E8;
            COLOR_ACCENT = 0xFF1D4ED8;
            COLOR_NAVY = 0xFF0B1E4B;
            COLOR_VIOLET = 0xFF7C5CFF;
            COLOR_GLASS = 0xF2FFFFFF;
            COLOR_SUCCESS = 0xFF12B76A;
            COLOR_AMBER = 0xFFF59E0B;
        }
    }

    /** Status/navigation bar mengikuti tema TERPILIH, bukan hanya sistem. */
    private void applySystemBars() {
        getWindow().setStatusBarColor(COLOR_BG);
        getWindow().setNavigationBarColor(COLOR_BG);
        int flags = getWindow().getDecorView().getSystemUiVisibility();
        if (darkMode) {
            flags &= ~(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
                    | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
        } else {
            flags |= View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
                    | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
        }
        getWindow().getDecorView().setSystemUiVisibility(flags);
    }

    private void loadPrefs() {
        prefs = getSharedPreferences("satset_yok", MODE_PRIVATE);
        themeMode = prefs.getString("theme_mode", "light");
        privateMode = prefs.getBoolean("private_mode", false);
        if (!"dark".equals(themeMode) && !"system".equals(themeMode)) {
            themeMode = "light";
        }
        customDeviceName = sanitizeDeviceName(prefs.getString("device_name", ""));
        avatarColorIndex = Math.floorMod(prefs.getInt("avatar_color", 0),
                AVATAR_GRADIENTS.length);
        Set<String> savedFavorites = prefs.getStringSet("favorites", null);
        if (savedFavorites != null) {
            favoriteNames.addAll(savedFavorites);
        }
        try {
            historyArray = new JSONArray(prefs.getString("history", "[]"));
        } catch (Exception e) {
            historyArray = new JSONArray();
        }
    }

    private int[] ownAvatarColors() {
        return AVATAR_GRADIENTS[Math.floorMod(avatarColorIndex, AVATAR_GRADIENTS.length)];
    }

    /** Builder dialog mengikuti tema terang/gelap sistem. */
    private AlertDialog.Builder themedDialog() {
        int theme = darkMode
                ? android.R.style.Theme_Material_Dialog_Alert
                : android.R.style.Theme_Material_Light_Dialog_Alert;
        return new AlertDialog.Builder(new ContextThemeWrapper(this, theme));
    }

    private void haptic(View view, int constant) {
        try {
            View target = view != null ? view : getWindow().getDecorView();
            target.performHapticFeedback(constant);
        } catch (Exception ignored) {
            // Haptic hanya pemanis.
        }
    }

    /** Ripple sentuhan membulat untuk kartu/tombol custom. */
    private void addRipple(View view, int radiusDp) {
        GradientDrawable mask = new GradientDrawable();
        mask.setShape(GradientDrawable.RECTANGLE);
        mask.setColor(Color.WHITE);
        mask.setCornerRadius(dp(radiusDp));
        int rippleColor = darkMode ? 0x33FFFFFF : 0x222E6BFF;
        view.setForeground(new RippleDrawable(
                ColorStateList.valueOf(rippleColor), null, mask));
    }

    /**
     * Animasi tekan skala 0,98 untuk tombol/kartu utama. Listener mengembalikan
     * false agar klik + ripple bawaan tetap berjalan normal.
     */
    @SuppressWarnings("ClickableViewAccessibility")
    private void addPressScale(final View view) {
        view.setOnTouchListener((v, event) -> {
            if (!v.isEnabled()) {
                return false;
            }
            int action = event.getActionMasked();
            if (action == MotionEvent.ACTION_DOWN) {
                v.animate().cancel();
                v.animate().scaleX(0.98f).scaleY(0.98f).setDuration(90L).start();
            } else if (action == MotionEvent.ACTION_UP
                    || action == MotionEvent.ACTION_CANCEL) {
                v.animate().cancel();
                v.animate().scaleX(1f).scaleY(1f).setDuration(140L)
                        .setInterpolator(new DecelerateInterpolator()).start();
            }
            return false;
        });
    }

    // ------------------------------------------------------------ UI helpers

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private GradientDrawable rounded(int fill, int strokeColor, int radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setShape(GradientDrawable.RECTANGLE);
        d.setColor(fill);
        d.setCornerRadius(dp(radiusDp));
        if (strokeColor != 0) {
            d.setStroke(Math.max(1, dp(1)), strokeColor);
        }
        return d;
    }

    private GradientDrawable circleBg(int fill, int strokeColor, int strokeDp) {
        GradientDrawable d = new GradientDrawable();
        d.setShape(GradientDrawable.OVAL);
        d.setColor(fill);
        if (strokeColor != 0) {
            d.setStroke(dp(strokeDp), strokeColor);
        }
        return d;
    }

    private GradientDrawable gradientCircle(int[] colors) {
        GradientDrawable d = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR, colors);
        d.setShape(GradientDrawable.OVAL);
        return d;
    }

    private GradientDrawable gradientRounded(int[] colors, int radiusDp) {
        GradientDrawable d = new GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT, colors);
        d.setShape(GradientDrawable.RECTANGLE);
        d.setCornerRadius(dp(radiusDp));
        return d;
    }

    private GradientDrawable gradientRoundedDiagonal(int[] colors, int radiusDp) {
        GradientDrawable d = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR, colors);
        d.setShape(GradientDrawable.RECTANGLE);
        d.setCornerRadius(dp(radiusDp));
        return d;
    }

    private TextView text(String value, float sizeSp, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(value);
        t.setTextSize(sizeSp);
        t.setTextColor(color);
        if (bold) {
            t.setTypeface(Typeface.DEFAULT_BOLD);
        }
        t.setLineSpacing(0f, 1.15f);
        return t;
    }

    private LinearLayout.LayoutParams lp(int width, int height, int topMarginDp) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(width, height);
        p.topMargin = dp(topMarginDp);
        return p;
    }

    private LinearLayout.LayoutParams matchWrap(int topMarginDp) {
        return lp(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, topMarginDp);
    }

    private LinearLayout card(int paddingDp) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackground(rounded(COLOR_CARD, COLOR_BORDER, 28));
        c.setElevation(dp(4));
        c.setPadding(dp(paddingDp), dp(paddingDp), dp(paddingDp), dp(paddingDp));
        return c;
    }

    private Button pillButton(String label, int bgColor, int textColor, boolean bold) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextSize(16f);
        b.setTextColor(textColor);
        b.setAllCaps(false);
        if (bold) {
            b.setTypeface(Typeface.DEFAULT_BOLD);
        }
        if (bgColor == COLOR_TEAL) {
            b.setBackground(gradientRoundedDiagonal(
                    new int[]{COLOR_BLUE, COLOR_VIOLET}, 30));
            b.setElevation(dp(5));
        } else {
            b.setBackground(rounded(bgColor, 0, 28));
        }
        b.setStateListAnimator(null);
        addPressScale(b);
        return b;
    }

    private Button outlineButton(String label, int color) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextSize(15f);
        b.setTextColor(color);
        b.setAllCaps(false);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setBackground(rounded(COLOR_CARD, color, 30));
        b.setStateListAnimator(null);
        addPressScale(b);
        return b;
    }

    private static String initialOf(String name) {
        if (name != null) {
            for (int i = 0; i < name.length(); i++) {
                char c = name.charAt(i);
                if (Character.isLetterOrDigit(c)) {
                    return String.valueOf(Character.toUpperCase(c));
                }
            }
        }
        return "S";
    }

    private static int[] avatarColors(String name) {
        int hash = name == null ? 0 : name.hashCode();
        return AVATAR_GRADIENTS[Math.floorMod(hash, AVATAR_GRADIENTS.length)];
    }

    /** Avatar lingkaran gradasi berisi inisial nama. */
    private FrameLayout avatarView(String name, int sizeDp, float textSp) {
        FrameLayout frame = new FrameLayout(this);
        frame.setBackground(gradientCircle(avatarColors(name)));
        TextView initial = text(initialOf(name), textSp, Color.WHITE, true);
        initial.setGravity(Gravity.CENTER);
        frame.addView(initial, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        frame.setLayoutParams(new LinearLayout.LayoutParams(dp(sizeDp), dp(sizeDp)));
        return frame;
    }

    // ------------------------------------------------------------------ UI

    private void buildUi() {
        FrameLayout root = new FrameLayout(this);
        GradientDrawable bg = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                new int[]{COLOR_BG, COLOR_BG_GRADIENT_END});
        root.setBackground(bg);

        // Dua lingkaran biru sangat subtle di pojok atas saja (di belakang
        // konten, alpha rendah) — blob raksasa v3 yang keruh di tema gelap
        // dan menutupi header sudah dihapus.
        addBlob(root, COLOR_BLUE, darkMode ? 24 : 18, 270, -120, -155);
        addBlob(root, COLOR_VIOLET, darkMode ? 16 : 12, 210, 0, -125);

        LinearLayout main = new LinearLayout(this);
        main.setOrientation(LinearLayout.VERTICAL);
        root.addView(main, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        main.addView(buildHeader(), matchWrap(0));

        FrameLayout content = new FrameLayout(this);
        receivePage = buildReceivePage();
        sendPage = buildSendPage();
        content.addView(receivePage, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        content.addView(sendPage, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        main.addView(content, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        sendButton = pillButton("Kirim", COLOR_TEAL, Color.WHITE, true);
        sendButton.setTextSize(17f);
        sendButton.setSingleLine(true);
        sendButton.setEllipsize(TextUtils.TruncateAt.END);
        sendButton.setOnClickListener(v -> onSendClicked());
        LinearLayout.LayoutParams sendLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(58));
        sendLp.setMargins(dp(20), dp(8), dp(20), dp(4));
        main.addView(sendButton, sendLp);

        main.addView(buildSegmented(), matchWrap(6));

        transferOverlay = buildTransferOverlay();
        transferOverlay.setVisibility(View.GONE);
        root.addView(transferOverlay, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        successOverlay = buildSuccessOverlay();
        successOverlay.setVisibility(View.GONE);
        root.addView(successOverlay, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        scanOverlay = buildScanOverlay();
        scanOverlay.setVisibility(View.GONE);
        root.addView(scanOverlay, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        setContentView(root);
    }

    private void addBlob(FrameLayout root, int color, int alpha,
                         int sizeDp, int marginRightDp, int marginTopDp) {
        View blob = new View(this);
        int translucent = Color.argb(alpha, Color.red(color),
                Color.green(color), Color.blue(color));
        blob.setBackground(circleBg(translucent, 0, 0));
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(dp(sizeDp), dp(sizeDp));
        if (marginRightDp != 0) {
            lp.gravity = Gravity.TOP | Gravity.END;
            lp.rightMargin = dp(marginRightDp);
        } else if (marginTopDp == 0) {
            lp.gravity = Gravity.BOTTOM | Gravity.START;
            lp.leftMargin = dp(-90);
            lp.bottomMargin = dp(-70);
        } else {
            lp.gravity = Gravity.TOP | Gravity.START;
            lp.leftMargin = dp(-130);
        }
        if (marginTopDp != 0) {
            lp.topMargin = dp(marginTopDp);
        }
        root.addView(blob, lp);
    }

    /**
     * Ikon jam digambar custom (lingkaran + jarum) karena glyph ◷ di font
     * MIUI tampil kecil dan tidak di tengah lingkaran (screenshot pengguna).
     */
    private static final class ClockIconView extends View {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);

        ClockIconView(Context context, int color) {
            super(context);
            paint.setColor(color);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeCap(Paint.Cap.ROUND);
        }

        @Override
        protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float cx = getWidth() / 2f;
            float cy = getHeight() / 2f;
            float r = Math.min(cx, cy) * 0.62f;
            paint.setStrokeWidth(Math.max(2f, r * 0.16f));
            canvas.drawCircle(cx, cy, r, paint);
            canvas.drawLine(cx, cy, cx, cy - r * 0.58f, paint);
            canvas.drawLine(cx, cy, cx + r * 0.42f, cy + r * 0.22f, paint);
            paint.setStyle(Paint.Style.FILL);
            canvas.drawCircle(cx, cy, Math.max(1.6f, r * 0.1f), paint);
            paint.setStyle(Paint.Style.STROKE);
        }
    }

    /** Tombol ikon header 44dp: lingkaran abu-biru muda + ikon di tengah persis. */
    private FrameLayout headerIconButton(View icon, String description,
                                         View.OnClickListener listener) {
        FrameLayout button = new FrameLayout(this);
        button.setBackground(circleBg(COLOR_GLASS, COLOR_BORDER, 1));
        button.setElevation(dp(3));
        button.setClickable(true);
        button.setFocusable(true);
        button.setContentDescription(description);
        addRipple(button, 22);
        FrameLayout.LayoutParams iconLp =
                new FrameLayout.LayoutParams(dp(24), dp(24));
        iconLp.gravity = Gravity.CENTER;
        button.addView(icon, iconLp);
        button.setOnClickListener(listener);
        addPressScale(button);
        return button;
    }

    private View buildHeader() {
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(dp(20), dp(18), dp(20), dp(6));

        headerAvatarFrame = new FrameLayout(this);
        headerAvatarFrame.setBackground(gradientRounded(ownAvatarColors(), 16));
        headerAvatarFrame.setElevation(dp(3));
        headerInitialView = text(initialOf(deviceName()), 21f, Color.WHITE, true);
        headerInitialView.setGravity(Gravity.CENTER);
        headerAvatarFrame.addView(headerInitialView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        headerAvatarFrame.setClickable(true);
        headerAvatarFrame.setOnClickListener(v -> showProfileDialog());
        header.addView(headerAvatarFrame, new LinearLayout.LayoutParams(dp(50), dp(50)));

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams textsLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        textsLp.leftMargin = dp(12);
        LinearLayout nameRow = new LinearLayout(this);
        nameRow.setOrientation(LinearLayout.HORIZONTAL);
        nameRow.setGravity(Gravity.CENTER_VERTICAL);
        headerNameView = text(deviceName(), 18f, COLOR_TEXT, true);
        headerNameView.setSingleLine(true);
        headerNameView.setEllipsize(TextUtils.TruncateAt.END);
        // Nama dibatasi lebarnya agar pensil SELALU inline tepat di samping
        // nama (bug v3: nama weight=1 mendorong pensil ke pojok kanan atas
        // menimpa tombol riwayat). Sisa ruang header tetap kosong.
        int screenDp = Math.round(getResources().getDisplayMetrics().widthPixels
                / getResources().getDisplayMetrics().density);
        int nameMaxDp = Math.max(72, Math.min(240, screenDp - 228));
        headerNameView.setMaxWidth(dp(nameMaxDp));
        nameRow.addView(headerNameView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        TextView pencil = text("✎", 14f, COLOR_BLUE, true);
        pencil.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams pencilLp =
                new LinearLayout.LayoutParams(dp(26), dp(26));
        pencilLp.leftMargin = dp(2);
        nameRow.addView(pencil, pencilLp);
        nameRow.setClickable(true);
        nameRow.setOnClickListener(v -> showProfileDialog());
        texts.addView(nameRow, matchWrap(0));
        headerSubView = text("● Siap  •  SatSet Yok", 12.5f, COLOR_SUCCESS, true);
        headerSubView.setSingleLine(true);
        headerSubView.setEllipsize(TextUtils.TruncateAt.END);
        headerSubView.setPadding(dp(9), dp(3), dp(9), dp(3));
        headerSubView.setBackground(rounded(
                darkMode ? 0xFF0C2E22 : 0xFFDCF5E8, 0, 14));
        LinearLayout.LayoutParams headerSubLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        headerSubLp.topMargin = dp(4);
        texts.addView(headerSubView, headerSubLp);
        header.addView(texts, textsLp);

        FrameLayout historyButton = headerIconButton(
                new ClockIconView(this, COLOR_TEXT), "Riwayat Transfer",
                v -> showHistoryDialog());
        header.addView(historyButton, new LinearLayout.LayoutParams(dp(44), dp(44)));
        TextView gear = text("⚙", 20f, COLOR_TEXT, false);
        gear.setGravity(Gravity.CENTER);
        FrameLayout settingsButton = headerIconButton(
                gear, "Pengaturan",
                v -> showProfileDialog());
        LinearLayout.LayoutParams settingsLp =
                new LinearLayout.LayoutParams(dp(44), dp(44));
        settingsLp.leftMargin = dp(10);
        header.addView(settingsButton, settingsLp);
        return header;
    }

    private ScrollView pageScroll(LinearLayout inner) {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setVerticalScrollBarEnabled(false);
        scroll.setOverScrollMode(View.OVER_SCROLL_NEVER);
        scroll.setClipToPadding(false);
        // Padding bawah lega: konten terakhir (kartu Pindai Kode QR + status) bisa
        // discroll sampai utuh, tidak tertutup tombol Kirim/pill di bawahnya.
        inner.setPadding(dp(20), dp(10), dp(20), dp(44));
        scroll.addView(inner, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return scroll;
    }

    private View buildReceivePage() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);

        // Hero: cincin denyut + avatar squircle besar + badge kilat.
        FrameLayout hero = new FrameLayout(this);
        pulseView = new PulseRingsView(this, COLOR_BLUE, COLOR_BLUE_LIGHT);
        hero.addView(pulseView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        heroAvatarFrame = new FrameLayout(this);
        heroAvatarFrame.setBackground(gradientRounded(ownAvatarColors(), 34));
        heroAvatarFrame.setElevation(dp(6));
        heroInitialView = text(initialOf(deviceName()), 48f, Color.WHITE, true);
        heroInitialView.setGravity(Gravity.CENTER);
        heroAvatarFrame.addView(heroInitialView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        // Avatar + badge dalam wrapper berukuran tetap: badge kilat menempel
        // menimpa sudut kanan-bawah avatar (overlap ~1/3 badge), posisinya
        // dihitung dari bounds avatar — bukan margin absolut layar seperti
        // v3 yang membuat badge terlepas jauh di kanan-bawah.
        FrameLayout avatarWrap = new FrameLayout(this);
        FrameLayout.LayoutParams heroAvatarLp =
                new FrameLayout.LayoutParams(dp(116), dp(116));
        heroAvatarLp.gravity = Gravity.TOP | Gravity.START;
        avatarWrap.addView(heroAvatarFrame, heroAvatarLp);
        ImageView bolt = new ImageView(this);
        bolt.setImageResource(R.drawable.logo);
        bolt.setScaleType(ImageView.ScaleType.FIT_CENTER);
        int boltPad = dp(5);
        bolt.setPadding(boltPad, boltPad, boltPad, boltPad);
        bolt.setBackground(circleBg(0xFFFFFFFF, COLOR_BG, 3));
        bolt.setElevation(dp(4));
        FrameLayout.LayoutParams boltLp = new FrameLayout.LayoutParams(dp(40), dp(40));
        boltLp.gravity = Gravity.BOTTOM | Gravity.END;
        avatarWrap.addView(bolt, boltLp);
        FrameLayout.LayoutParams wrapLp =
                new FrameLayout.LayoutParams(dp(132), dp(132));
        wrapLp.gravity = Gravity.CENTER;
        hero.addView(avatarWrap, wrapLp);
        page.addView(hero, lp(ViewGroup.LayoutParams.MATCH_PARENT, dp(224), 2));

        heroNameView = text(deviceName(), 17f, COLOR_MUTED, true);
        heroNameView.setGravity(Gravity.CENTER);
        heroNameView.setSingleLine(true);
        heroNameView.setEllipsize(TextUtils.TruncateAt.END);
        page.addView(heroNameView, matchWrap(0));

        TextView title = text("Siap Menerima", 32f, COLOR_TEXT, true);
        title.setGravity(Gravity.CENTER);
        page.addView(title, matchWrap(2));

        heroSubView = text("Perangkat pada jaringan Wi-Fi yang sama — atau yang tersambung "
                + "ke hotspot perangkat ini — dapat mengirim file atau teks. "
                + "Setiap kiriman memerlukan persetujuan sebelum diterima.",
                14.5f, COLOR_MUTED, false);
        heroSubView.setGravity(Gravity.CENTER);
        heroSubView.setPadding(dp(10), 0, dp(10), 0);
        page.addView(heroSubView, matchWrap(7));

        heroStatusView = text("● Siap Menerima", 13f,
                darkMode ? COLOR_SUCCESS : 0xFF067647, true);
        heroStatusView.setGravity(Gravity.CENTER);
        heroStatusView.setSingleLine(true);
        heroStatusView.setEllipsize(TextUtils.TruncateAt.END);
        heroStatusView.setPadding(dp(14), dp(6), dp(14), dp(6));
        heroStatusView.setBackground(rounded(
                darkMode ? 0xFF0C2E22 : 0xFFDCF5E8, 0, 18));
        LinearLayout.LayoutParams heroStatusLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        heroStatusLp.topMargin = dp(12);
        heroStatusLp.gravity = Gravity.CENTER_HORIZONTAL;
        page.addView(heroStatusView, heroStatusLp);

        // Kartu Mode Privat.
        LinearLayout privateCard = card(19);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        TextView lockIcon = text("🔒", 18f, COLOR_TEXT, false);
        lockIcon.setGravity(Gravity.CENTER);
        lockIcon.setBackground(rounded(COLOR_BLUE_LIGHT, 0, 16));
        row.addView(lockIcon, new LinearLayout.LayoutParams(dp(50), dp(50)));
        LinearLayout privateTexts = new LinearLayout(this);
        privateTexts.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams ptLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        ptLp.leftMargin = dp(14);
        ptLp.rightMargin = dp(10);
        privateTexts.addView(text("Mode Privat", 17.5f, COLOR_TEXT, true));
        privateTexts.addView(text("Pengirim perlu memasukkan PIN atau memindai kode QR "
                + "yang tampil di perangkat ini.", 13.5f, COLOR_MUTED, false));
        row.addView(privateTexts, ptLp);
        privateSwitch = new Switch(this);
        privateSwitch.setShowText(false);
        privateSwitch.setThumbTintList(new ColorStateList(
                new int[][]{{android.R.attr.state_checked}, {}},
                new int[]{Color.WHITE, darkMode ? 0xFF94A3B8 : 0xFFFFFFFF}));
        privateSwitch.setTrackTintList(new ColorStateList(
                new int[][]{{android.R.attr.state_checked}, {}},
                new int[]{COLOR_BLUE, darkMode ? 0xFF334155 : 0xFFCBD5E1}));
        privateSwitch.setChecked(privateMode);
        privateSwitch.setOnCheckedChangeListener((button, checked) -> {
            privateMode = checked;
            prefs.edit().putBoolean("private_mode", checked).apply();
            haptic(button, HapticFeedbackConstants.CLOCK_TICK);
            if (checked) {
                failedAttempts.set(0);
                lockUntilMillis = 0L;
                rotateCodes();
                toast("Mode Privat aktif. Pengirim perlu PIN atau memindai kode QR.");
            } else {
                toast("Mode Privat nonaktif. Setiap kiriman tetap memerlukan persetujuan.");
            }
            updatePrivateUi();
        });
        row.addView(privateSwitch);
        privateCard.addView(row);
        page.addView(privateCard, matchWrap(24));

        // Panel QR + PIN (hanya saat Private).
        LinearLayout panel = card(22);
        panel.setGravity(Gravity.CENTER_HORIZONTAL);
        TextView qrTitle = text("Pindai kode QR ini dari perangkat pengirim", 16.5f, COLOR_TEXT, true);
        qrTitle.setGravity(Gravity.CENTER);
        panel.addView(qrTitle, matchWrap(0));
        qrImageView = new ImageView(this);
        qrImageView.setScaleType(ImageView.ScaleType.FIT_CENTER);
        qrImageView.setBackground(rounded(Color.WHITE, COLOR_BORDER, 20));
        qrImageView.setPadding(dp(14), dp(14), dp(14), dp(14));
        qrImageView.setElevation(dp(2));
        LinearLayout.LayoutParams qrLp = new LinearLayout.LayoutParams(dp(242), dp(242));
        qrLp.topMargin = dp(15);
        qrLp.gravity = Gravity.CENTER_HORIZONTAL;
        panel.addView(qrImageView, qrLp);
        TextView pinLabel = text("atau masukkan PIN berikut di perangkat pengirim",
                13.5f, COLOR_MUTED, false);
        pinLabel.setGravity(Gravity.CENTER);
        panel.addView(pinLabel, matchWrap(17));
        pinView = text("000000", 37f, COLOR_BLUE, true);
        pinView.setGravity(Gravity.CENTER);
        pinView.setLetterSpacing(0.28f);
        panel.addView(pinView, matchWrap(2));
        Button rotateButton = outlineButton("↻  Ganti Kode", COLOR_BLUE);
        rotateButton.setOnClickListener(v -> {
            rotateCodes();
            toast("PIN dan kode QR baru telah dibuat. Kode sebelumnya tidak lagi berlaku.");
        });
        LinearLayout.LayoutParams rotateLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(47));
        rotateLp.topMargin = dp(14);
        rotateLp.gravity = Gravity.CENTER_HORIZONTAL;
        panel.addView(rotateButton, rotateLp);
        privatePanel = panel;
        page.addView(panel, matchWrap(14));

        // Info keamanan mode terbuka.
        LinearLayout info = card(19);
        LinearLayout infoRow = new LinearLayout(this);
        infoRow.setOrientation(LinearLayout.HORIZONTAL);
        infoRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView shield = text("🛡", 19f, COLOR_BLUE, true);
        shield.setGravity(Gravity.CENTER);
        shield.setBackground(rounded(COLOR_BLUE_LIGHT, 0, 16));
        infoRow.addView(shield, new LinearLayout.LayoutParams(dp(50), dp(50)));
        LinearLayout infoTexts = new LinearLayout(this);
        infoTexts.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams infoLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        infoLp.leftMargin = dp(14);
        infoTexts.addView(text("Tanpa PIN, Tetap Terenkripsi", 15.5f, COLOR_TEXT, true));
        infoTexts.addView(text("Setiap kiriman memerlukan persetujuan sebelum diterima. "
                + "Seluruh transfer terenkripsi ujung ke ujung di jaringan lokal.",
                13.5f, COLOR_MUTED, false));
        infoRow.addView(infoTexts, infoLp);
        info.addView(infoRow);
        openInfoCard = info;
        page.addView(info, matchWrap(14));

        page.addView(buildHotspotGuideCard(), matchWrap(14));

        receiveStatusView = text("", 13.5f, COLOR_MUTED, false);
        receiveStatusView.setGravity(Gravity.CENTER);
        receiveStatusView.setPadding(dp(8), 0, dp(8), 0);
        page.addView(receiveStatusView, matchWrap(17));

        return pageScroll(page);
    }


    /** Isi panduan hotspot (dipakai kartu Terima + dialog dari keadaan kosong Kirim). */
    private LinearLayout buildHotspotGuideContent() {
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        TextView icon = text("📡", 20f, Color.WHITE, false);
        icon.setGravity(Gravity.CENTER);
        icon.setBackground(gradientRoundedDiagonal(
                new int[]{COLOR_NAVY, COLOR_BLUE}, 17));
        header.addView(icon, new LinearLayout.LayoutParams(dp(50), dp(50)));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams titlesLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        titlesLp.leftMargin = dp(14);
        titles.addView(text("Tanpa Wi-Fi? Gunakan Hotspot", 17f, COLOR_TEXT, true));
        titles.addView(text("Kirim antarperangkat di mana saja, tanpa router.",
                13.5f, COLOR_MUTED, false));
        header.addView(titles, titlesLp);
        content.addView(header);

        String[] steps = {
                "Pada perangkat penerima, nyalakan hotspot melalui Pengaturan › Hotspot. "
                        + "Data seluler dapat tetap dimatikan.",
                "Pada perangkat pengirim, sambungkan Wi-Fi ke nama hotspot tersebut.",
                "Buka SatSet Yok di kedua perangkat, kemudian pilih perangkat "
                        + "tujuan atau pindai kode QR-nya.",
        };
        for (int i = 0; i < steps.length; i++) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.TOP);
            TextView number = text(String.valueOf(i + 1), 13.5f, Color.WHITE, true);
            number.setGravity(Gravity.CENTER);
            number.setBackground(gradientCircle(
                    new int[]{COLOR_BLUE, COLOR_VIOLET}));
            row.addView(number, new LinearLayout.LayoutParams(dp(28), dp(28)));
            TextView step = text(steps[i], 14f, COLOR_TEXT, false);
            LinearLayout.LayoutParams stepLp = new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            stepLp.leftMargin = dp(12);
            stepLp.topMargin = dp(2);
            row.addView(step, stepLp);
            content.addView(row, matchWrap(i == 0 ? 18 : 13));
        }

        TextView note = text("Transfer berlangsung di jaringan lokal hotspot dan tidak "
                + "menggunakan kuota internet. Seluruh kiriman tetap terenkripsi.",
                13f, darkMode ? 0xFFB9CCF5 : COLOR_TEAL_DARK, false);
        note.setBackground(rounded(COLOR_BLUE_LIGHT, 0, 18));
        note.setPadding(dp(14), dp(11), dp(14), dp(11));
        content.addView(note, matchWrap(18));
        return content;
    }

    private View buildHotspotGuideCard() {
        LinearLayout guideCard = card(20);
        guideCard.addView(buildHotspotGuideContent());
        return guideCard;
    }

    private void showHotspotGuideDialog() {
        LinearLayout content = buildHotspotGuideContent();
        content.setPadding(dp(24), dp(24), dp(24), dp(10));
        ScrollView scroll = new ScrollView(this);
        scroll.setVerticalScrollBarEnabled(false);
        scroll.addView(content, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        AlertDialog dialog = themedDialog()
                .setView(scroll)
                .setPositiveButton("Tutup", null)
                .create();
        dialog.setOnShowListener(d -> styleDialogWindow(dialog));
        dialog.show();
    }

    private View buildSendPage() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);

        page.addView(text("Kirim", 30f, COLOR_TEXT, true), matchWrap(4));
        page.addView(text("Pilih file atau tulis teks, kemudian pilih perangkat tujuan "
                + "pada jaringan Wi-Fi atau hotspot yang sama.", 14.5f, COLOR_MUTED, false),
                matchWrap(4));

        // Segmented kecil File | Teks.
        LinearLayout modePill = new LinearLayout(this);
        modePill.setOrientation(LinearLayout.HORIZONTAL);
        modePill.setBackground(rounded(COLOR_GLASS, COLOR_BORDER, 26));
        modePill.setElevation(dp(3));
        modePill.setPadding(dp(5), dp(5), dp(5), dp(5));
        fileModeButton = new Button(this);
        fileModeButton.setText("▦  File");
        fileModeButton.setAllCaps(false);
        fileModeButton.setTextSize(15.5f);
        fileModeButton.setStateListAnimator(null);
        fileModeButton.setOnClickListener(v -> setTextMode(false));
        textModeButton = new Button(this);
        textModeButton.setText("✎  Teks");
        textModeButton.setAllCaps(false);
        textModeButton.setTextSize(15.5f);
        textModeButton.setStateListAnimator(null);
        textModeButton.setOnClickListener(v -> setTextMode(true));
        modePill.addView(fileModeButton, new LinearLayout.LayoutParams(0, dp(46), 1f));
        LinearLayout.LayoutParams textModeLp =
                new LinearLayout.LayoutParams(0, dp(46), 1f);
        textModeLp.leftMargin = dp(5);
        modePill.addView(textModeButton, textModeLp);
        page.addView(modePill, matchWrap(18));

        // --- Mode File: kartu drop/pilih + thumbnail pratinjau.
        LinearLayout fileBox = new LinearLayout(this);
        fileBox.setOrientation(LinearLayout.VERTICAL);
        LinearLayout fileCard = new LinearLayout(this);
        fileCard.setOrientation(LinearLayout.HORIZONTAL);
        fileCard.setGravity(Gravity.CENTER_VERTICAL);
        GradientDrawable dashed = new GradientDrawable();
        dashed.setShape(GradientDrawable.RECTANGLE);
        dashed.setColor(COLOR_CARD);
        dashed.setCornerRadius(dp(28));
        dashed.setStroke(Math.max(1, dp(1)), COLOR_BLUE, dp(7), dp(5));
        fileCard.setBackground(dashed);
        fileCard.setElevation(dp(2));
        fileCard.setPadding(dp(17), dp(17), dp(17), dp(17));
        fileCard.setClickable(true);
        fileCard.setFocusable(true);
        addRipple(fileCard, 28);

        FrameLayout thumbFrame = new FrameLayout(this);
        fileIconBox = new FrameLayout(this);
        fileIconBox.setBackground(gradientRoundedDiagonal(
                new int[]{COLOR_BLUE, COLOR_VIOLET}, 20));
        fileIconText = text("＋", 25f, Color.WHITE, true);
        fileIconText.setGravity(Gravity.CENTER);
        fileIconBox.addView(fileIconText, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        thumbFrame.addView(fileIconBox, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        fileThumbView = new ImageView(this);
        fileThumbView.setScaleType(ImageView.ScaleType.CENTER_CROP);
        fileThumbView.setBackground(rounded(COLOR_SURFACE, 0, 19));
        fileThumbView.setClipToOutline(true);
        fileThumbView.setVisibility(View.GONE);
        thumbFrame.addView(fileThumbView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        fileCard.addView(thumbFrame, new LinearLayout.LayoutParams(dp(64), dp(64)));

        LinearLayout fileTexts = new LinearLayout(this);
        fileTexts.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams ftLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        ftLp.leftMargin = dp(15);
        fileTitleView = text("Pilih File", 17.5f, COLOR_TEXT, true);
        fileTitleView.setMaxLines(2);
        fileTitleView.setEllipsize(TextUtils.TruncateAt.END);
        fileSubView = text("Foto, video, atau dokumen — dapat dipilih sekaligus",
                13.5f, COLOR_MUTED, false);
        fileSubView.setMaxLines(2);
        fileSubView.setEllipsize(TextUtils.TruncateAt.END);
        fileTexts.addView(fileTitleView);
        fileTexts.addView(fileSubView);
        fileCard.addView(fileTexts, ftLp);
        TextView chevron = text("›", 28f, COLOR_MUTED, false);
        fileCard.addView(chevron);
        fileCard.setOnClickListener(v -> chooseFiles());
        addPressScale(fileCard);
        fileBox.addView(fileCard, matchWrap(0));
        LinearLayout fileActions = new LinearLayout(this);
        fileActions.setOrientation(LinearLayout.HORIZONTAL);
        Button folderButton = outlineButton("Kirim Folder", COLOR_BLUE);
        folderButton.setTextSize(14.5f);
        folderButton.setOnClickListener(v -> chooseFolder());
        fileActions.addView(folderButton,
                new LinearLayout.LayoutParams(0, dp(48), 1f));
        Button pasteFileButton = outlineButton("Tempel", COLOR_BLUE);
        pasteFileButton.setTextSize(14.5f);
        pasteFileButton.setOnClickListener(v -> pasteFromClipboard());
        LinearLayout.LayoutParams pasteFileLp =
                new LinearLayout.LayoutParams(0, dp(48), 1f);
        pasteFileLp.leftMargin = dp(10);
        fileActions.addView(pasteFileButton, pasteFileLp);
        fileBox.addView(fileActions, matchWrap(10));
        TextView folderHint = text("Folder akan dikompres menjadi satu file ZIP sebelum dikirim.",
                12.5f, COLOR_MUTED, false);
        folderHint.setGravity(Gravity.CENTER);
        fileBox.addView(folderHint, matchWrap(7));
        fileModeBox = fileBox;
        page.addView(fileBox, matchWrap(14));

        // --- Mode Teks: editor modern + tempel clipboard + hitungan.
        LinearLayout textBox = card(19);
        textEdit = new EditText(this);
        textEdit.setHint("Tulis atau tempel teks yang akan dikirim…");
        textEdit.setHintTextColor(COLOR_MUTED);
        textEdit.setTextColor(COLOR_TEXT);
        textEdit.setTextSize(16.5f);
        textEdit.setBackgroundColor(Color.TRANSPARENT);
        textEdit.setGravity(Gravity.TOP | Gravity.START);
        textEdit.setMinLines(4);
        textEdit.setMaxLines(7);
        textEdit.setFilters(new InputFilter[]{new InputFilter.LengthFilter(20000)});
        textEdit.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) { }
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) { }
            @Override public void afterTextChanged(Editable s) {
                updateTextCount();
                updateSendButton();
            }
        });
        textBox.addView(textEdit, matchWrap(0));
        LinearLayout textActions = new LinearLayout(this);
        textActions.setOrientation(LinearLayout.HORIZONTAL);
        textActions.setGravity(Gravity.CENTER_VERTICAL);
        Button pasteButton = outlineButton("Tempel", COLOR_BLUE);
        pasteButton.setTextSize(14f);
        pasteButton.setOnClickListener(v -> pasteFromClipboard());
        textActions.addView(pasteButton,
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(42)));
        Button clearButton = outlineButton("Bersihkan", COLOR_MUTED);
        clearButton.setTextSize(14f);
        clearButton.setOnClickListener(v -> textEdit.setText(""));
        LinearLayout.LayoutParams clearLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(42));
        clearLp.leftMargin = dp(9);
        textActions.addView(clearButton, clearLp);
        textCountView = text("0 / 20.000", 12.5f, COLOR_MUTED, false);
        textCountView.setGravity(Gravity.END);
        textActions.addView(textCountView, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        textBox.addView(textActions, matchWrap(10));
        textModeBox = textBox;
        textBox.setVisibility(View.GONE);
        page.addView(textBox, matchWrap(14));

        // Judul perangkat + refresh.
        LinearLayout peersHeader = new LinearLayout(this);
        peersHeader.setOrientation(LinearLayout.HORIZONTAL);
        peersHeader.setGravity(Gravity.CENTER_VERTICAL);
        TextView peersTitle = text("Perangkat Terdekat", 18f, COLOR_TEXT, true);
        peersHeader.addView(peersTitle, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        refreshButton = outlineButton("↻ Perbarui", COLOR_BLUE);
        refreshButton.setTextSize(14f);
        refreshButton.setPadding(dp(16), 0, dp(16), 0);
        refreshButton.setOnClickListener(v -> searchDevices(true));
        peersHeader.addView(refreshButton,
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(42)));
        page.addView(peersHeader, matchWrap(26));

        peersGrid = new LinearLayout(this);
        peersGrid.setOrientation(LinearLayout.VERTICAL);
        page.addView(peersGrid, matchWrap(10));

        peersSkeletonBox = buildPeersSkeleton();
        peersSkeletonBox.setVisibility(View.GONE);
        page.addView(peersSkeletonBox, matchWrap(2));

        LinearLayout emptyCard = card(20);
        emptyCard.setGravity(Gravity.CENTER_HORIZONTAL);
        EmptyPeersView emptyArt = new EmptyPeersView(this, COLOR_BLUE, COLOR_BLUE_LIGHT);
        LinearLayout.LayoutParams artLp = new LinearLayout.LayoutParams(dp(104), dp(84));
        artLp.gravity = Gravity.CENTER_HORIZONTAL;
        emptyCard.addView(emptyArt, artLp);
        peersEmptyTitleView = text("Mencari perangkat di sekitar…",
                16f, COLOR_TEXT, true);
        peersEmptyTitleView.setGravity(Gravity.CENTER);
        emptyCard.addView(peersEmptyTitleView, matchWrap(10));
        peersEmptyView = text("Pastikan SatSet Yok terbuka di perangkat tujuan dan keduanya "
                + "berada pada jaringan yang sama — Wi-Fi yang sama, atau "
                + "perangkat ini tersambung ke hotspot penerima. Kemudian ketuk Perbarui.",
                14f, COLOR_MUTED, false);
        peersEmptyView.setGravity(Gravity.CENTER);
        emptyCard.addView(peersEmptyView, matchWrap(6));
        Button hotspotHelpButton = outlineButton(
                "Cara Mengirim melalui Hotspot", COLOR_BLUE);
        hotspotHelpButton.setTextSize(14f);
        hotspotHelpButton.setPadding(dp(18), 0, dp(18), 0);
        hotspotHelpButton.setOnClickListener(v -> showHotspotGuideDialog());
        LinearLayout.LayoutParams hotspotHelpLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(46));
        hotspotHelpLp.topMargin = dp(14);
        hotspotHelpLp.gravity = Gravity.CENTER_HORIZONTAL;
        emptyCard.addView(hotspotHelpButton, hotspotHelpLp);
        page.addView(emptyCard, matchWrap(2));
        peersEmptyView.setTag(emptyCard);

        // Kartu Pindai Kode QR gradasi menonjol.
        LinearLayout scanCard = new LinearLayout(this);
        scanCard.setOrientation(LinearLayout.HORIZONTAL);
        scanCard.setGravity(Gravity.CENTER_VERTICAL);
        scanCard.setBackground(gradientRoundedDiagonal(
                new int[]{COLOR_NAVY, COLOR_BLUE}, 28));
        scanCard.setElevation(dp(6));
        scanCard.setMinimumHeight(dp(92));
        scanCard.setPadding(dp(18), dp(18), dp(18), dp(18));
        scanCard.setClickable(true);
        scanCard.setFocusable(true);
        addRipple(scanCard, 28);
        TextView scanIcon = text("▣", 27f, COLOR_BLUE, true);
        scanIcon.setGravity(Gravity.CENTER);
        scanIcon.setBackground(rounded(Color.WHITE, 0, 17));
        scanCard.addView(scanIcon, new LinearLayout.LayoutParams(dp(54), dp(54)));
        LinearLayout scanTexts = new LinearLayout(this);
        scanTexts.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams stLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        stLp.leftMargin = dp(15);
        scanTexts.addView(text("Pindai Kode QR", 17.5f, Color.WHITE, true));
        TextView scanSub = text("Untuk perangkat tujuan dalam Mode Privat, tanpa mengetik PIN",
                13.5f, 0xFFE6F4FF, false);
        scanSub.setMaxLines(3);
        scanTexts.addView(scanSub);
        scanCard.addView(scanTexts, stLp);
        TextView scanChevron = text("›", 28f, Color.WHITE, false);
        scanCard.addView(scanChevron);
        scanCard.setOnClickListener(v -> requestScan(false));
        addPressScale(scanCard);
        page.addView(scanCard, matchWrap(20));

        Button manualButton = new Button(this);
        manualButton.setText("Tambah Perangkat Manual");
        manualButton.setTextSize(14f);
        manualButton.setTextColor(COLOR_BLUE);
        manualButton.setAllCaps(false);
        manualButton.setBackgroundColor(Color.TRANSPARENT);
        manualButton.setStateListAnimator(null);
        manualButton.setOnClickListener(v -> showManualIpDialog());
        page.addView(manualButton, matchWrap(6));

        sendStatusView = text("", 13.5f, COLOR_MUTED, false);
        sendStatusView.setGravity(Gravity.CENTER);
        sendStatusView.setPadding(dp(8), 0, dp(8), 0);
        page.addView(sendStatusView, matchWrap(10));

        setTextMode(false);
        return pageScroll(page);
    }

    /** Beralih mode File/Teks di tab Kirim. */
    private void setTextMode(boolean text) {
        textMode = text;
        if (fileModeBox != null) {
            fileModeBox.setVisibility(text ? View.GONE : View.VISIBLE);
        }
        if (textModeBox != null) {
            textModeBox.setVisibility(text ? View.VISIBLE : View.GONE);
        }
        if (fileModeButton != null && textModeButton != null) {
            fileModeButton.setBackground(text
                    ? rounded(Color.TRANSPARENT, 0, 21)
                    : gradientRoundedDiagonal(
                            new int[]{COLOR_BLUE, COLOR_VIOLET}, 21));
            fileModeButton.setTextColor(text ? COLOR_MUTED : Color.WHITE);
            fileModeButton.setTypeface(text ? Typeface.DEFAULT : Typeface.DEFAULT_BOLD);
            fileModeButton.setElevation(text ? 0 : dp(2));
            textModeButton.setBackground(text
                    ? gradientRoundedDiagonal(
                            new int[]{COLOR_BLUE, COLOR_VIOLET}, 21)
                    : rounded(Color.TRANSPARENT, 0, 21));
            textModeButton.setTextColor(text ? Color.WHITE : COLOR_MUTED);
            textModeButton.setTypeface(text ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
            textModeButton.setElevation(text ? dp(2) : 0);
        }
        updateSendButton();
    }

    private void updateTextCount() {
        if (textCountView != null && textEdit != null) {
            int count = textEdit.getText().length();
            textCountView.setText(String.format(Locale.forLanguageTag("id-ID"),
                    "%,d / 20.000", count));
        }
    }

    /**
     * Tempel dari clipboard: bila berisi Uri gambar, gambar ditambahkan
     * sebagai file terpilih dan pindah ke mode File; bila teks, perilaku
     * lama (isi editor teks).
     */
    private void pasteFromClipboard() {
        if (zippingFolder || transferBusy.get()) {
            toast("Tunggu hingga proses yang sedang berjalan selesai.");
            return;
        }
        ClipboardManager clipboard =
                (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard == null || !clipboard.hasPrimaryClip()
                || clipboard.getPrimaryClip() == null
                || clipboard.getPrimaryClip().getItemCount() == 0) {
            toast("Clipboard kosong.");
            return;
        }
        ClipData clip = clipboard.getPrimaryClip();
        List<Uri> imageUris = new ArrayList<>();
        for (int i = 0; i < clip.getItemCount(); i++) {
            Uri uri = clip.getItemAt(i).getUri();
            if (uri == null) {
                continue;
            }
            String mime = null;
            try {
                mime = getContentResolver().getType(uri);
            } catch (Exception ignored) {
                // Cek ekstensi di bawah jadi fallback.
            }
            if (mime == null) {
                String ext = MimeTypeMap.getFileExtensionFromUrl(uri.toString());
                if (ext != null) {
                    mime = MimeTypeMap.getSingleton()
                            .getMimeTypeFromExtension(ext.toLowerCase(Locale.US));
                }
            }
            if (mime != null && mime.startsWith("image/")) {
                imageUris.add(uri);
            }
        }
        if (!imageUris.isEmpty()) {
            List<SelectedItem> merged = selectedItems != null
                    ? new ArrayList<>(selectedItems) : new ArrayList<>();
            Set<String> existing = new HashSet<>();
            for (SelectedItem item : merged) {
                if (item.uri != null) {
                    existing.add(item.uri.toString());
                }
            }
            int added = 0;
            for (Uri uri : imageUris) {
                if (merged.size() >= MAX_FILES) {
                    break;
                }
                if (existing.add(uri.toString())) {
                    merged.add(SelectedItem.fromUri(uri));
                    added++;
                }
            }
            if (added == 0) {
                toast("Gambar tersebut sudah ada dalam daftar kirim.");
                return;
            }
            selectedItems = merged;
            selectedSummary = summarizeItems(selectedItems);
            setTextMode(false);
            selectTab(false);
            updateFileCard();
            updateSendButton();
            setSendStatus(added == 1
                    ? "Gambar dari clipboard telah ditambahkan. Pilih perangkat tujuan."
                    : added + " gambar dari clipboard telah ditambahkan. "
                            + "Pilih perangkat tujuan.");
            toast("Gambar dari clipboard telah ditambahkan.");
            return;
        }
        CharSequence pasted = clip.getItemAt(0).coerceToText(this);
        if (pasted == null || pasted.length() == 0) {
            toast("Clipboard tidak berisi teks atau gambar.");
            return;
        }
        String value = pasted.toString();
        if (value.length() > 20000) {
            value = value.substring(0, 20000);
            toast("Teks dipersingkat hingga batas 20.000 karakter.");
        }
        setTextMode(true);
        selectTab(false);
        textEdit.setText(value);
        textEdit.setSelection(value.length());
    }

    private static List<SelectedItem> itemsFromUris(Iterable<Uri> uris) {
        List<SelectedItem> items = new ArrayList<>();
        for (Uri uri : uris) {
            items.add(SelectedItem.fromUri(uri));
        }
        return items;
    }

    /** Ganti pilihan kirim; ZIP temp lama yang tidak terpakai dibersihkan. */
    private void setSelectedItems(List<SelectedItem> items) {
        if (selectedItems != null) {
            for (SelectedItem old : selectedItems) {
                if (old.tempZip && old.file != null
                        && (items == null || !items.contains(old))) {
                    deleteFileQuietly(old.file);
                }
            }
        }
        selectedItems = items;
        selectedSummary = items != null && !items.isEmpty()
                ? summarizeItems(items) : null;
    }

    private static void deleteTempZips(List<SelectedItem> items) {
        if (items == null) {
            return;
        }
        for (SelectedItem item : items) {
            if (item.tempZip && item.file != null) {
                deleteFileQuietly(item.file);
            }
        }
    }

    private static void deleteFileQuietly(File file) {
        if (file == null) {
            return;
        }
        try {
            //noinspection ResultOfMethodCallIgnored
            file.delete();
        } catch (Exception ignored) {
            // Cache akan dibersihkan sistem bila gagal.
        }
    }

    private boolean hasSendContent() {
        if (textMode) {
            return textEdit != null
                    && textEdit.getText().toString().trim().length() >= 1;
        }
        return selectedItems != null && !selectedItems.isEmpty();
    }

    private View buildSegmented() {
        LinearLayout outer = new LinearLayout(this);
        outer.setOrientation(LinearLayout.HORIZONTAL);
        outer.setPadding(dp(20), dp(4), dp(20), dp(16));

        FrameLayout pill = new FrameLayout(this);
        pill.setBackground(rounded(COLOR_GLASS, COLOR_BORDER, 34));
        pill.setElevation(dp(10));

        // Indikator TIDAK boleh punya elevation: di v3 elevation membuatnya
        // digambar DI ATAS label sehingga teks tab aktif hilang tertutup
        // gradasi. Sekarang indikator datar di belakang, tombol label di
        // depannya (translationZ + bringToFront di bawah).
        tabIndicator = new View(this);
        tabIndicator.setBackground(gradientRoundedDiagonal(
                new int[]{COLOR_BLUE, COLOR_VIOLET}, 28));
        tabIndicator.setElevation(0);
        FrameLayout.LayoutParams indicatorLp =
                new FrameLayout.LayoutParams(dp(120), dp(52));
        indicatorLp.leftMargin = dp(6);
        indicatorLp.topMargin = dp(6);
        pill.addView(tabIndicator, indicatorLp);

        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        buttons.setPadding(dp(6), dp(6), dp(6), dp(6));
        tabReceiveButton = new Button(this);
        tabReceiveButton.setText("↓  Terima");
        tabReceiveButton.setAllCaps(false);
        tabReceiveButton.setTextSize(16f);
        tabReceiveButton.setBackgroundColor(Color.TRANSPARENT);
        tabReceiveButton.setStateListAnimator(null);
        tabReceiveButton.setOnClickListener(v -> selectTab(true));
        tabSendButton = new Button(this);
        tabSendButton.setText("↑  Kirim");
        tabSendButton.setAllCaps(false);
        tabSendButton.setTextSize(16f);
        tabSendButton.setBackgroundColor(Color.TRANSPARENT);
        tabSendButton.setStateListAnimator(null);
        tabSendButton.setOnClickListener(v -> selectTab(false));
        buttons.addView(tabReceiveButton, new LinearLayout.LayoutParams(0, dp(52), 1f));
        buttons.addView(tabSendButton, new LinearLayout.LayoutParams(0, dp(52), 1f));
        buttons.setElevation(dp(4));
        buttons.setTranslationZ(dp(4));
        pill.addView(buttons, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        buttons.bringToFront();
        tabReceiveButton.bringToFront();
        tabSendButton.bringToFront();

        pill.addOnLayoutChangeListener((v, left, top, right, bottom,
                                        oldLeft, oldTop, oldRight, oldBottom) -> {
            int width = right - left;
            if (width <= 0) {
                return;
            }
            int indicatorWidth = (width - dp(12)) / 2;
            ViewGroup.LayoutParams lp = tabIndicator.getLayoutParams();
            if (lp.width != indicatorWidth) {
                lp.width = indicatorWidth;
                tabIndicator.setLayoutParams(lp);
            }
            if (tabAnimator == null || !tabAnimator.isRunning()) {
                tabIndicator.setTranslationX(receiveTabActive ? 0f : indicatorWidth);
            }
        });

        outer.addView(pill, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return outer;
    }

    private void selectTab(boolean receive) {
        boolean changed = receiveTabActive != receive;
        receiveTabActive = receive;
        receivePage.setVisibility(receive ? View.VISIBLE : View.GONE);
        sendPage.setVisibility(receive ? View.GONE : View.VISIBLE);
        sendButton.setVisibility(receive ? View.GONE : View.VISIBLE);
        tabReceiveButton.setTextColor(receive ? Color.WHITE : COLOR_MUTED);
        tabReceiveButton.setTypeface(receive ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
        tabSendButton.setTextColor(receive ? COLOR_MUTED : Color.WHITE);
        tabSendButton.setTypeface(receive ? Typeface.DEFAULT : Typeface.DEFAULT_BOLD);

        // Indikator aktif bergeser beranimasi.
        if (tabIndicator != null && tabIndicator.getWidth() > 0) {
            float target = receive ? 0f : tabIndicator.getWidth();
            if (tabAnimator != null) {
                tabAnimator.cancel();
            }
            tabAnimator = ValueAnimator.ofFloat(tabIndicator.getTranslationX(), target);
            tabAnimator.setDuration(280L);
            tabAnimator.setInterpolator(new DecelerateInterpolator());
            tabAnimator.addUpdateListener(animation ->
                    tabIndicator.setTranslationX((Float) animation.getAnimatedValue()));
            tabAnimator.start();
        }
        // Transisi halaman fade + geser halus.
        if (changed && uiBuilt) {
            View incoming = receive ? receivePage : sendPage;
            incoming.setAlpha(0f);
            incoming.setTranslationX(dp(receive ? -22 : 22));
            incoming.animate().alpha(1f).translationX(0f).setDuration(240L).start();
        }
        if (receive) {
            updateHeaderInfo();
            if (privateMode) {
                updateQrImage();
            }
        }
        if (pulseView != null) {
            if (receive) {
                pulseView.startPulse();
            } else {
                pulseView.stopPulse();
            }
        }
        if (!receive && peers.isEmpty() && !searching) {
            searchDevices(false);
        }
        updateSendButton();
    }

    private View buildTransferOverlay() {
        FrameLayout overlay = new FrameLayout(this);
        overlay.setBackgroundColor(darkMode ? 0xCC050A14 : 0xB312212B);
        overlay.setClickable(true);

        LinearLayout cardView = card(30);
        cardView.setGravity(Gravity.CENTER_HORIZONTAL);
        transferAvatarBox = new FrameLayout(this);
        LinearLayout.LayoutParams avatarBoxLp =
                new LinearLayout.LayoutParams(dp(64), dp(64));
        avatarBoxLp.gravity = Gravity.CENTER_HORIZONTAL;
        cardView.addView(transferAvatarBox, avatarBoxLp);
        progressCircle = new CircularProgressView(this,
                darkMode ? 0xFF223146 : 0xFFE1EAF2, COLOR_BLUE, COLOR_ACCENT, COLOR_TEXT);
        LinearLayout.LayoutParams circleLp = new LinearLayout.LayoutParams(dp(164), dp(164));
        circleLp.gravity = Gravity.CENTER_HORIZONTAL;
        circleLp.topMargin = dp(16);
        cardView.addView(progressCircle, circleLp);
        transferTitleView = text("Mengirim…", 21f, COLOR_TEXT, true);
        transferTitleView.setGravity(Gravity.CENTER);
        cardView.addView(transferTitleView, matchWrap(18));
        transferFileView = text("", 15f, COLOR_TEXT, false);
        transferFileView.setGravity(Gravity.CENTER);
        transferFileView.setMaxLines(2);
        transferFileView.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        cardView.addView(transferFileView, matchWrap(6));
        transferDetailView = text("", 13.5f, COLOR_MUTED, false);
        transferDetailView.setGravity(Gravity.CENTER);
        cardView.addView(transferDetailView, matchWrap(4));
        Button cancelButton = outlineButton("Batalkan", COLOR_DANGER);
        cancelButton.setOnClickListener(v -> cancelTransfer());
        LinearLayout.LayoutParams cancelLp = new LinearLayout.LayoutParams(dp(190), dp(50));
        cancelLp.topMargin = dp(22);
        cancelLp.gravity = Gravity.CENTER_HORIZONTAL;
        cardView.addView(cancelButton, cancelLp);

        FrameLayout.LayoutParams cardLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cardLp.gravity = Gravity.CENTER;
        cardLp.setMargins(dp(26), dp(26), dp(26), dp(26));
        overlay.addView(cardView, cardLp);
        transferCardView = cardView;
        return overlay;
    }

    /** Overlay sukses singkat: lingkaran hijau + centang digambar progresif. */
    private View buildSuccessOverlay() {
        FrameLayout overlay = new FrameLayout(this);
        overlay.setBackgroundColor(darkMode ? 0xB3050A14 : 0x9912212B);
        overlay.setClickable(true);
        overlay.setOnClickListener(v -> hideSuccessOverlay(true));

        LinearLayout cardView = card(30);
        cardView.setGravity(Gravity.CENTER_HORIZONTAL);
        successCheckView = new SuccessCheckView(this, COLOR_SUCCESS);
        LinearLayout.LayoutParams checkLp = new LinearLayout.LayoutParams(dp(104), dp(104));
        checkLp.gravity = Gravity.CENTER_HORIZONTAL;
        cardView.addView(successCheckView, checkLp);
        successTitleView = text("Berhasil", 24f, COLOR_TEXT, true);
        successTitleView.setGravity(Gravity.CENTER);
        cardView.addView(successTitleView, matchWrap(16));
        successSubView = text("", 14.5f, COLOR_MUTED, false);
        successSubView.setGravity(Gravity.CENTER);
        successSubView.setMaxLines(3);
        successSubView.setEllipsize(TextUtils.TruncateAt.END);
        cardView.addView(successSubView, matchWrap(6));
        TextView hint = text("Ketuk untuk menutup", 12f, COLOR_MUTED, false);
        hint.setGravity(Gravity.CENTER);
        cardView.addView(hint, matchWrap(14));

        FrameLayout.LayoutParams cardLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cardLp.gravity = Gravity.CENTER;
        cardLp.setMargins(dp(34), dp(34), dp(34), dp(34));
        overlay.addView(cardView, cardLp);
        successCardView = cardView;
        return overlay;
    }

    /** Tampilkan animasi sukses ~1,4 dtk; tidak pernah menutupi prompt terima. */
    private void showSuccessOverlay(String title, String subtitle) {
        runOnUiThread(() -> {
            if (isFinishing() || isDestroyed() || successOverlay == null
                    || promptShowing || scanning) {
                return;
            }
            if (successHideRunnable != null) {
                uiHandler.removeCallbacks(successHideRunnable);
            }
            successOverlayToken++;
            successTitleView.setText(title);
            successSubView.setText(subtitle);
            successOverlay.animate().cancel();
            successOverlay.setAlpha(0f);
            successOverlay.setVisibility(View.VISIBLE);
            successOverlay.animate().alpha(1f).setDuration(180L).start();
            if (successCardView != null) {
                successCardView.setScaleX(0.92f);
                successCardView.setScaleY(0.92f);
                successCardView.animate().scaleX(1f).scaleY(1f)
                        .setDuration(320L)
                        .setInterpolator(new DecelerateInterpolator()).start();
            }
            successCheckView.play();
            haptic(getWindow().getDecorView(),
                    Build.VERSION.SDK_INT >= 30
                            ? HapticFeedbackConstants.CONFIRM
                            : HapticFeedbackConstants.CLOCK_TICK);
            successHideRunnable = () -> hideSuccessOverlay(true);
            uiHandler.postDelayed(successHideRunnable, 1450L);
        });
    }

    private void hideSuccessOverlay(boolean animate) {
        if (successHideRunnable != null) {
            uiHandler.removeCallbacks(successHideRunnable);
            successHideRunnable = null;
        }
        if (successOverlay == null || successOverlay.getVisibility() != View.VISIBLE) {
            return;
        }
        if (!animate) {
            successOverlay.setVisibility(View.GONE);
            return;
        }
        final int token = ++successOverlayToken;
        successOverlay.animate().cancel();
        successOverlay.animate().alpha(0f).setDuration(200L)
                .withEndAction(() -> {
                    if (token == successOverlayToken) {
                        successOverlay.setVisibility(View.GONE);
                    }
                }).start();
    }

    /** Skeleton kartu perangkat saat discovery berjalan dan daftar masih kosong. */
    private LinearLayout buildPeersSkeleton() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        TextView label = text("Mencari perangkat di sekitar…",
                14f, COLOR_MUTED, true);
        label.setGravity(Gravity.CENTER);
        box.addView(label, matchWrap(2));
        for (int rowIndex = 0; rowIndex < 2; rowIndex++) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            for (int col = 0; col < 2; col++) {
                LinearLayout skeletonCard = new LinearLayout(this);
                skeletonCard.setOrientation(LinearLayout.VERTICAL);
                skeletonCard.setGravity(Gravity.CENTER_HORIZONTAL);
                skeletonCard.setBackground(rounded(COLOR_CARD, COLOR_BORDER, 28));
                skeletonCard.setPadding(dp(14), dp(18), dp(14), dp(16));
                ShimmerBarView avatarBar = new ShimmerBarView(this, true, COLOR_SURFACE, darkMode ? 0xFF2C4066 : 0xFFFFFFFF);
                skeletonBars.add(avatarBar);
                skeletonCard.addView(avatarBar,
                        new LinearLayout.LayoutParams(dp(64), dp(64)));
                ShimmerBarView nameBar = new ShimmerBarView(this, false, COLOR_SURFACE, darkMode ? 0xFF2C4066 : 0xFFFFFFFF);
                skeletonBars.add(nameBar);
                LinearLayout.LayoutParams nameLp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, dp(14));
                nameLp.topMargin = dp(14);
                nameLp.leftMargin = dp(18);
                nameLp.rightMargin = dp(18);
                skeletonCard.addView(nameBar, nameLp);
                ShimmerBarView pillBar = new ShimmerBarView(this, false, COLOR_SURFACE, darkMode ? 0xFF2C4066 : 0xFFFFFFFF);
                skeletonBars.add(pillBar);
                LinearLayout.LayoutParams pillLp =
                        new LinearLayout.LayoutParams(dp(64), dp(16));
                pillLp.topMargin = dp(10);
                pillLp.gravity = Gravity.CENTER_HORIZONTAL;
                skeletonCard.addView(pillBar, pillLp);
                LinearLayout.LayoutParams cardLp = new LinearLayout.LayoutParams(
                        0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
                if (col == 0) {
                    cardLp.rightMargin = dp(6);
                } else {
                    cardLp.leftMargin = dp(6);
                }
                row.addView(skeletonCard, cardLp);
            }
            box.addView(row, matchWrap(rowIndex == 0 ? 12 : 12));
        }
        return box;
    }

    private void startShimmer() {
        if (shimmerAnimator != null && shimmerAnimator.isRunning()) {
            return;
        }
        shimmerAnimator = ValueAnimator.ofFloat(0f, 1f);
        shimmerAnimator.setDuration(1150L);
        shimmerAnimator.setRepeatCount(ValueAnimator.INFINITE);
        shimmerAnimator.setRepeatMode(ValueAnimator.RESTART);
        shimmerAnimator.addUpdateListener(animation -> {
            float phase = (Float) animation.getAnimatedValue();
            for (View bar : skeletonBars) {
                if (bar instanceof ShimmerBarView) {
                    ((ShimmerBarView) bar).setPhase(phase);
                }
            }
        });
        shimmerAnimator.start();
    }

    private void stopShimmer() {
        if (shimmerAnimator != null) {
            shimmerAnimator.cancel();
            shimmerAnimator = null;
        }
    }

    private FrameLayout buildScanOverlay() {
        FrameLayout overlay = new FrameLayout(this);
        overlay.setBackgroundColor(Color.BLACK);
        overlay.setClickable(true);

        scanTexture = new TextureView(this);
        overlay.addView(scanTexture, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        // Bingkai panduan membulat di tengah.
        View guide = new View(this);
        GradientDrawable guideBg = new GradientDrawable();
        guideBg.setShape(GradientDrawable.RECTANGLE);
        guideBg.setColor(Color.TRANSPARENT);
        guideBg.setCornerRadius(dp(28));
        guideBg.setStroke(dp(3), Color.WHITE);
        guide.setBackground(guideBg);
        FrameLayout.LayoutParams guideLp = new FrameLayout.LayoutParams(dp(264), dp(264));
        guideLp.gravity = Gravity.CENTER;
        overlay.addView(guide, guideLp);

        scanHintView = text("Arahkan kamera ke kode QR pada layar perangkat penerima",
                16f, Color.WHITE, true);
        scanHintView.setGravity(Gravity.CENTER);
        scanHintView.setPadding(dp(32), dp(14), dp(32), dp(14));
        scanHintView.setBackground(rounded(0x66000000, 0, 20));
        FrameLayout.LayoutParams hintLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        hintLp.gravity = Gravity.TOP | Gravity.CENTER_HORIZONTAL;
        hintLp.topMargin = dp(56);
        hintLp.leftMargin = dp(24);
        hintLp.rightMargin = dp(24);
        overlay.addView(scanHintView, hintLp);

        Button cancel = pillButton("Batal", Color.WHITE, 0xFF17212B, true);
        cancel.setOnClickListener(v -> closeScanner());
        FrameLayout.LayoutParams cancelLp = new FrameLayout.LayoutParams(dp(180), dp(52));
        cancelLp.gravity = Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL;
        cancelLp.bottomMargin = dp(44);
        overlay.addView(cancel, cancelLp);
        return overlay;
    }

    /** Lingkaran hijau membesar + centang digambar progresif (overlay sukses). */
    private static final class SuccessCheckView extends View {
        private final Paint circlePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint checkPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path checkPath = new Path();
        private final Path partialPath = new Path();
        private final PathMeasure measure = new PathMeasure();
        private ValueAnimator animator = null;
        private float progress = 0f;

        SuccessCheckView(Context context, int green) {
            super(context);
            circlePaint.setStyle(Paint.Style.FILL);
            circlePaint.setColor(green);
            checkPaint.setStyle(Paint.Style.STROKE);
            checkPaint.setColor(Color.WHITE);
            checkPaint.setStrokeCap(Paint.Cap.ROUND);
            checkPaint.setStrokeJoin(Paint.Join.ROUND);
        }

        void play() {
            if (animator != null) {
                animator.cancel();
            }
            progress = 0f;
            animator = ValueAnimator.ofFloat(0f, 1f);
            animator.setDuration(680L);
            animator.setInterpolator(new DecelerateInterpolator());
            animator.addUpdateListener(animation -> {
                progress = (Float) animation.getAnimatedValue();
                invalidate();
            });
            animator.start();
        }

        @Override
        protected void onDetachedFromWindow() {
            if (animator != null) {
                animator.cancel();
            }
            super.onDetachedFromWindow();
        }

        @Override
        protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float cx = getWidth() / 2f;
            float cy = getHeight() / 2f;
            float maxRadius = Math.min(cx, cy) * 0.92f;
            float circleProgress = Math.min(1f, progress / 0.45f);
            // Sedikit overshoot elastis saat lingkaran membesar.
            float scale = circleProgress < 1f
                    ? (float) (1f - Math.pow(1f - circleProgress, 3)
                            + 0.08f * Math.sin(circleProgress * Math.PI))
                    : 1f;
            canvas.drawCircle(cx, cy, maxRadius * Math.min(1.06f, scale), circlePaint);
            float checkProgress = Math.max(0f, Math.min(1f, (progress - 0.35f) / 0.6f));
            if (checkProgress <= 0f) {
                return;
            }
            float r = maxRadius;
            checkPath.reset();
            checkPath.moveTo(cx - r * 0.42f, cy + r * 0.02f);
            checkPath.lineTo(cx - r * 0.13f, cy + r * 0.34f);
            checkPath.lineTo(cx + r * 0.46f, cy - r * 0.34f);
            measure.setPath(checkPath, false);
            partialPath.reset();
            measure.getSegment(0f, measure.getLength() * checkProgress,
                    partialPath, true);
            checkPaint.setStrokeWidth(r * 0.16f);
            canvas.drawPath(partialPath, checkPaint);
        }
    }

    /** Bar skeleton dengan sorotan gradasi bergerak (shimmer discovery). */
    private static final class ShimmerBarView extends View {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final boolean circle;
        private final int baseColor;
        private final int highlightColor;
        private float phase = 0f;

        ShimmerBarView(Context context, boolean circle,
                       int baseColor, int highlightColor) {
            super(context);
            this.circle = circle;
            this.baseColor = baseColor;
            this.highlightColor = highlightColor;
        }

        void setPhase(float value) {
            phase = value;
            invalidate();
        }

        @Override
        protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float width = getWidth();
            float height = getHeight();
            float sweep = width * 0.9f;
            float startX = -sweep + (width + sweep * 2f) * phase;
            paint.setShader(new LinearGradient(startX, 0f, startX + sweep, 0f,
                    new int[]{baseColor, highlightColor, baseColor},
                    new float[]{0f, 0.5f, 1f}, Shader.TileMode.CLAMP));
            RectF rect = new RectF(0f, 0f, width, height);
            if (circle) {
                canvas.drawOval(rect, paint);
            } else {
                float radius = height / 2f;
                canvas.drawRoundRect(rect, radius, radius, paint);
            }
            paint.setShader(null);
        }
    }

    /** Ilustrasi empty-state: cincin konsentris + busur Wi-Fi + titik tengah. */
    private static final class EmptyPeersView extends View {
        private final Paint ringPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint arcPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final int accent;
        private final int soft;

        EmptyPeersView(Context context, int accent, int soft) {
            super(context);
            this.accent = accent;
            this.soft = soft;
            ringPaint.setStyle(Paint.Style.STROKE);
            arcPaint.setStyle(Paint.Style.STROKE);
            arcPaint.setStrokeCap(Paint.Cap.ROUND);
        }

        @Override
        protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float density = getResources().getDisplayMetrics().density;
            float cx = getWidth() / 2f;
            float cy = getHeight() * 0.58f;
            float maxRadius = Math.min(getWidth(), getHeight()) * 0.48f;
            ringPaint.setStrokeWidth(1.6f * density);
            for (int i = 1; i <= 3; i++) {
                int alpha = 88 - i * 22;
                ringPaint.setColor(Color.argb(alpha, Color.red(accent),
                        Color.green(accent), Color.blue(accent)));
                canvas.drawCircle(cx, cy, maxRadius * i / 3f, ringPaint);
            }
            // Lingkaran lembut di tengah.
            Paint fill = new Paint(Paint.ANTI_ALIAS_FLAG);
            fill.setStyle(Paint.Style.FILL);
            fill.setColor(soft);
            canvas.drawCircle(cx, cy, maxRadius * 0.34f, fill);
            // Busur Wi-Fi di atas titik.
            arcPaint.setColor(accent);
            arcPaint.setStrokeWidth(3.2f * density);
            for (int i = 0; i < 3; i++) {
                float r = maxRadius * (0.20f + i * 0.15f);
                RectF rect = new RectF(cx - r, cy - r, cx + r, cy + r);
                canvas.drawArc(rect, 225f, 90f, false, arcPaint);
            }
            fill.setColor(accent);
            canvas.drawCircle(cx, cy, 3.6f * density, fill);
        }
    }

    /** Lingkaran progress gradasi; persen berinterpolasi halus. */
    private static final class CircularProgressView extends View {
        private final Paint trackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint arcPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint textPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final int arcStartColor;
        private final int arcEndColor;
        private float fraction = 0f;
        private ValueAnimator animator = null;

        CircularProgressView(Context context, int trackColor,
                             int arcStartColor, int arcEndColor, int textColor) {
            super(context);
            this.arcStartColor = arcStartColor;
            this.arcEndColor = arcEndColor;
            float density = context.getResources().getDisplayMetrics().density;
            trackPaint.setStyle(Paint.Style.STROKE);
            trackPaint.setStrokeWidth(13f * density);
            trackPaint.setColor(trackColor);
            arcPaint.setStyle(Paint.Style.STROKE);
            arcPaint.setStrokeWidth(13f * density);
            arcPaint.setStrokeCap(Paint.Cap.ROUND);
            textPaint.setColor(textColor);
            textPaint.setTextAlign(Paint.Align.CENTER);
            textPaint.setTypeface(Typeface.DEFAULT_BOLD);
            textPaint.setTextSize(35f * density);
        }

        void setFraction(float value) {
            float target = Math.max(0f, Math.min(1f, value));
            if (animator != null) {
                animator.cancel();
            }
            animator = ValueAnimator.ofFloat(fraction, target);
            animator.setDuration(220L);
            animator.setInterpolator(new DecelerateInterpolator());
            animator.addUpdateListener(animation -> {
                fraction = (Float) animation.getAnimatedValue();
                invalidate();
            });
            animator.start();
        }

        void setFractionImmediate(float value) {
            if (animator != null) {
                animator.cancel();
            }
            fraction = Math.max(0f, Math.min(1f, value));
            invalidate();
        }

        @Override
        protected void onDetachedFromWindow() {
            if (animator != null) {
                animator.cancel();
            }
            super.onDetachedFromWindow();
        }

        @Override
        protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float stroke = arcPaint.getStrokeWidth();
            RectF rect = new RectF(stroke, stroke,
                    getWidth() - stroke, getHeight() - stroke);
            canvas.drawArc(rect, 0f, 360f, false, trackPaint);
            if (fraction > 0f) {
                arcPaint.setShader(new android.graphics.SweepGradient(
                        getWidth() / 2f, getHeight() / 2f,
                        new int[]{arcStartColor, arcEndColor, arcStartColor},
                        new float[]{0f, 0.75f, 1f}));
                canvas.save();
                canvas.rotate(-90f, getWidth() / 2f, getHeight() / 2f);
                canvas.drawArc(rect, 0f, 360f * fraction, false, arcPaint);
                canvas.restore();
                arcPaint.setShader(null);
            }
            String label = Math.round(fraction * 100f) + "%";
            float y = getHeight() / 2f
                    - (textPaint.descent() + textPaint.ascent()) / 2f;
            canvas.drawText(label, getWidth() / 2f, y, textPaint);
        }
    }

    /** Cincin denyut lembut di belakang avatar hero tab Terima. */
    private static final class PulseRingsView extends View {
        private final Paint ringPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final int[] colors;
        private ValueAnimator animator = null;
        private float phase = 0f;

        PulseRingsView(Context context, int colorA, int colorB) {
            super(context);
            colors = new int[]{colorA, colorB, colorA};
            ringPaint.setStyle(Paint.Style.STROKE);
            ringPaint.setStrokeWidth(2.2f
                    * context.getResources().getDisplayMetrics().density);
        }

        void startPulse() {
            if (animator != null && animator.isRunning()) {
                return;
            }
            animator = ValueAnimator.ofFloat(0f, 1f);
            animator.setDuration(2400L);
            animator.setRepeatCount(ValueAnimator.INFINITE);
            animator.setRepeatMode(ValueAnimator.RESTART);
            animator.addUpdateListener(animation -> {
                phase = (Float) animation.getAnimatedValue();
                invalidate();
            });
            animator.start();
        }

        void stopPulse() {
            if (animator != null) {
                animator.cancel();
                animator = null;
            }
        }

        @Override
        protected void onDetachedFromWindow() {
            stopPulse();
            super.onDetachedFromWindow();
        }

        @Override
        protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float cx = getWidth() / 2f;
            float cy = getHeight() / 2f;
            float maxRadius = Math.min(getWidth(), getHeight()) / 2f - 4f;
            float baseRadius = maxRadius * 0.52f;
            for (int i = 0; i < 3; i++) {
                float progress = (phase + i / 3f) % 1f;
                float radius = baseRadius + (maxRadius - baseRadius) * progress;
                int alpha = (int) (70f * (1f - progress));
                int color = colors[i];
                ringPaint.setColor(Color.argb(alpha, Color.red(color),
                        Color.green(color), Color.blue(color)));
                canvas.drawCircle(cx, cy, radius, ringPaint);
            }
            // Cincin statis terdekat avatar.
            int color = colors[0];
            ringPaint.setColor(Color.argb(46, Color.red(color),
                    Color.green(color), Color.blue(color)));
            canvas.drawCircle(cx, cy, baseRadius * 0.94f, ringPaint);
        }
    }

    // --------------------------------------------------------- state & status

    private void updateHeaderInfo() {
        if (headerNameView == null) {
            return;
        }
        headerNameView.setText(deviceName());
        boolean hotspot = isHotspotActive();
        boolean online = hotspot || getLocalIpv4() != null;
        if (headerSubView != null) {
            if (hotspot) {
                headerSubView.setText("Hotspot Aktif");
                headerSubView.setTextColor(COLOR_TEAL_DARK);
                headerSubView.setBackground(rounded(COLOR_BLUE_LIGHT, 0, 14));
            } else if (online) {
                headerSubView.setText("● Siap  •  SatSet Yok");
                headerSubView.setTextColor(
                        darkMode ? COLOR_SUCCESS : 0xFF067647);
                headerSubView.setBackground(rounded(
                        darkMode ? 0xFF0C2E22 : 0xFFDCF5E8, 0, 14));
            } else {
                headerSubView.setText("○ Belum Terhubung");
                headerSubView.setTextColor(COLOR_DANGER);
                headerSubView.setBackground(rounded(
                        darkMode ? 0xFF3B1D22 : 0xFFFCE8E6, 0, 14));
            }
        }
        if (heroNameView != null) {
            heroNameView.setText(deviceName());
        }
        if (heroStatusView != null) {
            if (hotspot) {
                heroStatusView.setText("Hotspot Aktif — Siap Menerima");
                heroStatusView.setTextColor(COLOR_TEAL_DARK);
                heroStatusView.setBackground(rounded(COLOR_BLUE_LIGHT, 0, 18));
            } else if (online) {
                heroStatusView.setText("● Siap Menerima");
                heroStatusView.setTextColor(
                        darkMode ? COLOR_SUCCESS : 0xFF067647);
                heroStatusView.setBackground(rounded(
                        darkMode ? 0xFF0C2E22 : 0xFFDCF5E8, 0, 18));
            } else {
                heroStatusView.setText("○ Belum Terhubung ke Wi-Fi/Hotspot");
                heroStatusView.setTextColor(COLOR_DANGER);
                heroStatusView.setBackground(rounded(
                        darkMode ? 0xFF3B1D22 : 0xFFFCE8E6, 0, 18));
            }
        }
        if (heroSubView != null) {
            heroSubView.setText(hotspot
                    ? "Hotspot perangkat ini aktif. Perangkat yang tersambung ke "
                            + "hotspot ini dapat mengirim file atau teks. Setiap "
                            + "kiriman memerlukan persetujuan sebelum diterima."
                    : online
                            ? "Perangkat pada jaringan Wi-Fi yang sama — atau yang "
                                    + "tersambung ke hotspot perangkat ini — dapat mengirim "
                                    + "file atau teks. Setiap kiriman memerlukan persetujuan "
                                    + "sebelum diterima."
                            : "Sambungkan perangkat ini ke jaringan Wi-Fi yang sama "
                                    + "dengan pengirim, atau nyalakan hotspot agar perangkat "
                                    + "lain dapat tersambung dan mengirim.");
        }
    }

    /** Segarkan avatar + nama di header dan hero setelah profil berubah. */
    private void refreshIdentityUi() {
        String name = deviceName();
        if (headerAvatarFrame != null) {
            headerAvatarFrame.setBackground(gradientRounded(ownAvatarColors(), 16));
        }
        if (headerInitialView != null) {
            headerInitialView.setText(initialOf(name));
        }
        if (heroAvatarFrame != null) {
            heroAvatarFrame.setBackground(gradientRounded(ownAvatarColors(), 34));
        }
        if (heroInitialView != null) {
            heroInitialView.setText(initialOf(name));
        }
        updateHeaderInfo();
    }

    /** Segmented 3 pilihan tema untuk dialog Pengaturan. */
    private View buildThemeSelector(final String[] chosenTheme) {
        String[][] options = {
                {"light", "Terang"}, {"dark", "Gelap"}, {"system", "Sistem"}};
        LinearLayout pill = new LinearLayout(this);
        pill.setOrientation(LinearLayout.HORIZONTAL);
        pill.setBackground(rounded(COLOR_SURFACE, COLOR_BORDER, 22));
        pill.setPadding(dp(4), dp(4), dp(4), dp(4));
        final Button[] buttons = new Button[options.length];
        Runnable refresh = () -> {
            for (int i = 0; i < options.length; i++) {
                boolean active = options[i][0].equals(chosenTheme[0]);
                buttons[i].setBackground(active
                        ? gradientRoundedDiagonal(
                                new int[]{COLOR_BLUE, COLOR_VIOLET}, 18)
                        : rounded(Color.TRANSPARENT, 0, 18));
                buttons[i].setTextColor(active ? Color.WHITE : COLOR_MUTED);
                buttons[i].setTypeface(active
                        ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
            }
        };
        for (int i = 0; i < options.length; i++) {
            final String value = options[i][0];
            Button button = new Button(this);
            button.setText(options[i][1]);
            button.setAllCaps(false);
            button.setTextSize(14.5f);
            button.setStateListAnimator(null);
            button.setOnClickListener(v -> {
                chosenTheme[0] = value;
                refresh.run();
                haptic(v, HapticFeedbackConstants.CLOCK_TICK);
            });
            buttons[i] = button;
            LinearLayout.LayoutParams lp =
                    new LinearLayout.LayoutParams(0, dp(44), 1f);
            if (i > 0) {
                lp.leftMargin = dp(4);
            }
            pill.addView(button, lp);
        }
        refresh.run();
        return pill;
    }

    /**
     * Terapkan pilihan tema yang sudah disimpan: recreate activity agar
     * seluruh palet dibangun ulang. Bila transfer sedang jalan, tunda
     * sampai transfer selesai (hideTransferUi yang memicu recreate).
     */
    private void handleThemeChange(boolean themeChanged) {
        if (!themeChanged) {
            return;
        }
        if (transferBusy.get()) {
            pendingThemeRecreate = true;
            toast("Tema tersimpan dan akan diterapkan setelah transfer selesai.");
        } else {
            recreate();
        }
    }

    /** Dialog pengaturan: nama perangkat + warna avatar + tema, tersimpan lokal. */
    private void showProfileDialog() {
        final int[] chosenColor = {avatarColorIndex};
        final String[] chosenTheme = {themeMode};
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setGravity(Gravity.CENTER_HORIZONTAL);
        content.setPadding(dp(24), dp(26), dp(24), dp(18));

        final FrameLayout preview = new FrameLayout(this);
        preview.setBackground(gradientRounded(
                AVATAR_GRADIENTS[chosenColor[0]], 24));
        preview.setElevation(dp(4));
        final TextView previewInitial = text(
                initialOf(deviceName()), 34f, Color.WHITE, true);
        previewInitial.setGravity(Gravity.CENTER);
        preview.addView(previewInitial, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        LinearLayout.LayoutParams previewLp =
                new LinearLayout.LayoutParams(dp(84), dp(84));
        previewLp.gravity = Gravity.CENTER_HORIZONTAL;
        content.addView(preview, previewLp);

        TextView title = text("Pengaturan", 20f, COLOR_TEXT, true);
        title.setGravity(Gravity.CENTER);
        content.addView(title, matchWrap(16));
        TextView hint = text("Nama ini ditampilkan kepada perangkat lain saat mencari "
                + "dan menerima kiriman.",
                13.5f, COLOR_MUTED, false);
        hint.setGravity(Gravity.CENTER);
        content.addView(hint, matchWrap(6));

        final EditText nameInput = styledEdit("Nama perangkat", false);
        nameInput.setText(deviceName());
        nameInput.setSelection(nameInput.getText().length());
        nameInput.setFilters(new InputFilter[]{new InputFilter.LengthFilter(40)});
        nameInput.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) { }
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) { }
            @Override public void afterTextChanged(Editable s) {
                previewInitial.setText(initialOf(s.toString()));
            }
        });
        content.addView(nameInput, matchWrap(18));

        TextView colorLabel = text("Warna Avatar", 14f, COLOR_TEXT, true);
        content.addView(colorLabel, matchWrap(18));
        final List<TextView> checkMarks = new ArrayList<>();
        for (int rowIndex = 0; rowIndex < 2; rowIndex++) {
            LinearLayout colorRow = new LinearLayout(this);
            colorRow.setOrientation(LinearLayout.HORIZONTAL);
            colorRow.setGravity(Gravity.CENTER);
            for (int col = 0; col < 4; col++) {
                final int index = rowIndex * 4 + col;
                FrameLayout swatch = new FrameLayout(this);
                swatch.setBackground(gradientCircle(AVATAR_GRADIENTS[index]));
                swatch.setElevation(dp(2));
                swatch.setClickable(true);
                swatch.setFocusable(true);
                addRipple(swatch, 24);
                TextView check = text("✓", 19f, Color.WHITE, true);
                check.setGravity(Gravity.CENTER);
                check.setVisibility(index == chosenColor[0]
                        ? View.VISIBLE : View.INVISIBLE);
                swatch.addView(check, new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT));
                checkMarks.add(check);
                swatch.setOnClickListener(v -> {
                    chosenColor[0] = index;
                    preview.setBackground(gradientRounded(
                            AVATAR_GRADIENTS[index], 24));
                    for (int i = 0; i < checkMarks.size(); i++) {
                        checkMarks.get(i).setVisibility(
                                i == index ? View.VISIBLE : View.INVISIBLE);
                    }
                    haptic(v, HapticFeedbackConstants.CLOCK_TICK);
                });
                LinearLayout.LayoutParams swatchLp =
                        new LinearLayout.LayoutParams(dp(48), dp(48));
                swatchLp.setMargins(dp(6), dp(6), dp(6), dp(6));
                colorRow.addView(swatch, swatchLp);
            }
            content.addView(colorRow, matchWrap(rowIndex == 0 ? 8 : 0));
        }

        TextView themeLabel = text("Tema", 14f, COLOR_TEXT, true);
        content.addView(themeLabel, matchWrap(20));
        content.addView(buildThemeSelector(chosenTheme), matchWrap(8));
        TextView themeHint = text("Terang adalah tema bawaan. Sistem mengikuti mode terang "
                + "atau gelap perangkat.",
                12.5f, COLOR_MUTED, false);
        themeHint.setGravity(Gravity.CENTER);
        content.addView(themeHint, matchWrap(8));

        ScrollView dialogScroll = new ScrollView(this);
        dialogScroll.setVerticalScrollBarEnabled(false);
        dialogScroll.addView(content, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        AlertDialog dialog = themedDialog()
                .setView(dialogScroll)
                .setPositiveButton("Simpan", null)
                .setNeutralButton("Nama Bawaan", null)
                .setNegativeButton("Batal", null)
                .create();
        dialog.setOnShowListener(d -> {
            styleDialogWindow(dialog);
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
                String name = sanitizeDeviceName(nameInput.getText().toString());
                if (name.isEmpty()) {
                    toast("Nama perangkat belum diisi.");
                    return;
                }
                customDeviceName = name;
                avatarColorIndex = chosenColor[0];
                boolean themeChanged = !chosenTheme[0].equals(themeMode);
                themeMode = chosenTheme[0];
                prefs.edit()
                        .putString("device_name", customDeviceName)
                        .putInt("avatar_color", avatarColorIndex)
                        .putString("theme_mode", themeMode)
                        .apply();
                refreshIdentityUi();
                if (privateMode) {
                    updateQrImage();
                }
                dialog.dismiss();
                toast("Pengaturan tersimpan. Nama perangkat kini \""
                        + customDeviceName + "\".");
                handleThemeChange(themeChanged);
            });
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v -> {
                customDeviceName = "";
                avatarColorIndex = chosenColor[0];
                boolean themeChanged = !chosenTheme[0].equals(themeMode);
                themeMode = chosenTheme[0];
                prefs.edit()
                        .remove("device_name")
                        .putInt("avatar_color", avatarColorIndex)
                        .putString("theme_mode", themeMode)
                        .apply();
                refreshIdentityUi();
                if (privateMode) {
                    updateQrImage();
                }
                dialog.dismiss();
                toast("Nama bawaan perangkat digunakan.");
                handleThemeChange(themeChanged);
            });
        });
        dialog.show();
    }

    // ------------------------------------------------------------- riwayat

    private void addHistory(String direction, String title, String peerName,
                            long size, String status) {
        addHistory(direction, title, peerName, size, status, null, null, null);
    }

    /**
     * Catat riwayat transfer lokal (maks 50, terbaru di atas). Field kind/uris/
     * text baru di v3.0.2 agar baris riwayat bisa diketuk (buka file / salin
     * teks); entri lama tanpa field ini tetap terbaca.
     */
    private void addHistory(String direction, String title, String peerName,
                            long size, String status, String kind,
                            List<String> uris, String textValue) {
        try {
            JSONObject entry = new JSONObject();
            entry.put("dir", direction);
            entry.put("title", title);
            entry.put("peer", peerName);
            entry.put("size", size);
            entry.put("status", status);
            entry.put("time", System.currentTimeMillis());
            if (kind != null) {
                entry.put("kind", kind);
            }
            if (uris != null && !uris.isEmpty()) {
                entry.put("uri", uris.get(0));
                JSONArray array = new JSONArray();
                for (String uri : uris) {
                    array.put(uri);
                }
                entry.put("uris", array);
            }
            if (textValue != null) {
                entry.put("text", textValue);
            }
            JSONArray updated = new JSONArray();
            updated.put(entry);
            for (int i = 0; i < historyArray.length() && updated.length() < 50; i++) {
                updated.put(historyArray.getJSONObject(i));
            }
            historyArray = updated;
            if (prefs != null) {
                prefs.edit().putString("history", historyArray.toString()).apply();
            }
        } catch (Exception ignored) {
            // Riwayat tidak boleh mengganggu transfer.
        }
    }

    private void showHistoryDialog() {
        final AlertDialog[] dialogHolder = new AlertDialog[1];
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(22), dp(24), dp(22), dp(8));
        TextView title = text("Riwayat Transfer", 20f, COLOR_TEXT, true);
        content.addView(title);
        TextView sub = text("Riwayat hanya tersimpan di perangkat ini. Ketuk entri untuk "
                + "membuka file atau menyalin ulang teks.",
                13f, COLOR_MUTED, false);
        content.addView(sub, matchWrap(4));

        LinearLayout list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        list.setBackground(rounded(COLOR_CARD, COLOR_BORDER, 24));
        list.setPadding(dp(6), dp(6), dp(6), dp(6));
        if (historyArray.length() == 0) {
            TextView empty = text("Belum ada riwayat transfer.\nFile dan teks yang dikirim "
                    + "atau diterima akan muncul di sini.", 14f, COLOR_MUTED, false);
            empty.setGravity(Gravity.CENTER);
            empty.setPadding(dp(12), dp(30), dp(12), dp(30));
            list.addView(empty, matchWrap(0));
        } else {
            SimpleDateFormat format = new SimpleDateFormat(
                    "d MMM, HH:mm", Locale.forLanguageTag("id-ID"));
            for (int i = 0; i < historyArray.length(); i++) {
                JSONObject entry = historyArray.optJSONObject(i);
                if (entry == null) {
                    continue;
                }
                boolean sent = "out".equals(entry.optString("dir"));
                if (i > 0) {
                    View divider = new View(this);
                    divider.setBackgroundColor(COLOR_BORDER);
                    LinearLayout.LayoutParams dividerLp =
                            new LinearLayout.LayoutParams(
                                    ViewGroup.LayoutParams.MATCH_PARENT, Math.max(1, dp(1)));
                    dividerLp.setMargins(dp(58), 0, dp(8), 0);
                    list.addView(divider, dividerLp);
                }
                LinearLayout row = new LinearLayout(this);
                row.setOrientation(LinearLayout.HORIZONTAL);
                row.setGravity(Gravity.CENTER_VERTICAL);
                row.setPadding(dp(10), dp(11), dp(8), dp(11));
                boolean isTextEntry = entry.optString("title", "")
                        .startsWith("Teks:");
                TextView arrow = text(isTextEntry ? "✎" : "▦", 16f,
                        COLOR_BLUE, true);
                arrow.setGravity(Gravity.CENTER);
                arrow.setBackground(rounded(COLOR_BLUE_LIGHT, 0, 12));
                row.addView(arrow, new LinearLayout.LayoutParams(dp(40), dp(40)));
                LinearLayout texts = new LinearLayout(this);
                texts.setOrientation(LinearLayout.VERTICAL);
                LinearLayout.LayoutParams textsLp = new LinearLayout.LayoutParams(
                        0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
                textsLp.leftMargin = dp(12);
                TextView entryTitle = text(entry.optString("title", "Transfer"),
                        14.5f, COLOR_TEXT, true);
                entryTitle.setMaxLines(1);
                entryTitle.setEllipsize(TextUtils.TruncateAt.MIDDLE);
                texts.addView(entryTitle);
                long size = entry.optLong("size", 0L);
                String meta = (sent ? "Ke " : "Dari ")
                        + entry.optString("peer", "Perangkat")
                        + (size > 0 ? "  •  " + formatSize(size) : "")
                        + "  •  " + format.format(new Date(entry.optLong("time", 0L)));
                TextView entryMeta = text(meta, 12.5f, COLOR_MUTED, false);
                entryMeta.setMaxLines(1);
                entryMeta.setEllipsize(TextUtils.TruncateAt.END);
                texts.addView(entryMeta);
                row.addView(texts, textsLp);
                String status = entry.optString("status", "");
                boolean ok = "Berhasil".equals(status);
                TextView pill = text(status, 11.5f,
                        ok ? (darkMode ? COLOR_SUCCESS : 0xFF067647)
                                : COLOR_DANGER, true);
                pill.setBackground(rounded(
                        ok ? (darkMode ? 0xFF0C2E22 : 0xFFDCF5E8)
                                : (darkMode ? 0xFF3B1D22 : 0xFFFCE8E6),
                        0, 12));
                pill.setPadding(dp(9), dp(4), dp(9), dp(4));
                row.addView(pill);
                row.setClickable(true);
                row.setFocusable(true);
                addRipple(row, 16);
                addPressScale(row);
                final JSONObject clickedEntry = entry;
                row.setOnClickListener(v -> onHistoryEntryClicked(
                        clickedEntry, dialogHolder[0]));
                list.addView(row, matchWrap(0));
            }
        }
        ScrollView scroll = new ScrollView(this);
        scroll.setVerticalScrollBarEnabled(false);
        scroll.addView(list, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        LinearLayout.LayoutParams scrollLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                historyArray.length() == 0
                        ? ViewGroup.LayoutParams.WRAP_CONTENT : dp(430));
        scrollLp.topMargin = dp(14);
        content.addView(scroll, scrollLp);

        AlertDialog dialog = themedDialog()
                .setView(content)
                .setPositiveButton("Tutup", null)
                .setNegativeButton(historyArray.length() > 0 ? "Hapus Riwayat" : null,
                        (d, which) -> {
                            historyArray = new JSONArray();
                            prefs.edit().remove("history").apply();
                            toast("Riwayat telah dihapus.");
                        })
                .create();
        dialogHolder[0] = dialog;
        dialog.setOnShowListener(d -> styleDialogWindow(dialog));
        dialog.show();
    }

    /** Ketuk riwayat: file dibuka, teks disalin ulang ke clipboard. */
    private void onHistoryEntryClicked(JSONObject entry, AlertDialog dialog) {
        String kind = entry.optString("kind", "");
        String title = entry.optString("title", "");
        if (kind.isEmpty()) {
            kind = title.startsWith("Teks:") ? "text" : "file";
        }
        if ("text".equals(kind)) {
            String value = entry.optString("text", "");
            if (value.isEmpty()) {
                toast("Teks pada riwayat lama tidak tersimpan secara utuh.");
                return;
            }
            ClipboardManager clipboard =
                    (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (clipboard != null) {
                clipboard.setPrimaryClip(ClipData.newPlainText("SatSet Yok", value));
            }
            haptic(getWindow().getDecorView(), HapticFeedbackConstants.CLOCK_TICK);
            toast("Teks telah disalin kembali ke clipboard.");
            return;
        }
        String uriValue = entry.optString("uri", "");
        if (uriValue.isEmpty()) {
            JSONArray array = entry.optJSONArray("uris");
            if (array != null && array.length() > 0) {
                uriValue = array.optString(0, "");
            }
        }
        if (uriValue.isEmpty()) {
            toast("File ini tidak dapat dibuka dari riwayat.");
            return;
        }
        Uri uri = Uri.parse(uriValue);
        String mime = null;
        try {
            mime = getContentResolver().getType(uri);
        } catch (Exception ignored) {
            // Tebak dari nama di bawah.
        }
        if (mime == null || mime.isEmpty()) {
            mime = guessMimeType(title);
        }
        Intent intent = new Intent(Intent.ACTION_VIEW);
        intent.setDataAndType(uri, mime);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try {
            startActivity(intent);
            if (dialog != null) {
                dialog.dismiss();
            }
        } catch (ActivityNotFoundException e) {
            toast("Tidak ditemukan aplikasi untuk membuka file ini.");
        } catch (SecurityException e) {
            toast("File tidak lagi dapat diakses dari riwayat. "
                    + "Periksa folder Download/SatSet Yok.");
        } catch (Exception e) {
            toast("File ini tidak dapat dibuka dari riwayat.");
        }
    }

    // -------------------------------------------------------------- favorit

    private boolean isFavorite(Peer peer) {
        return favoriteNames.contains(peer.name);
    }

    private void toggleFavorite(Peer peer) {
        if (favoriteNames.contains(peer.name)) {
            favoriteNames.remove(peer.name);
            toast(peer.name + " dihapus dari daftar favorit.");
        } else {
            favoriteNames.add(peer.name);
            toast(peer.name + " ditambahkan ke daftar favorit.");
        }
        prefs.edit().putStringSet("favorites", new HashSet<>(favoriteNames)).apply();
        renderPeers();
    }

    // ------------------------------------------------- share dari aplikasi lain

    /** Tangani ACTION_SEND / ACTION_SEND_MULTIPLE dari share sheet Android. */
    @SuppressWarnings({"unchecked", "deprecation"})
    private void handleShareIntent(Intent intent) {
        if (intent == null || intent.getAction() == null) {
            return;
        }
        String action = intent.getAction();
        if (!Intent.ACTION_SEND.equals(action)
                && !Intent.ACTION_SEND_MULTIPLE.equals(action)) {
            return;
        }
        LinkedHashSet<Uri> uris = new LinkedHashSet<>();
        try {
            if (Intent.ACTION_SEND_MULTIPLE.equals(action)) {
                ArrayList<Uri> shared;
                if (Build.VERSION.SDK_INT >= 33) {
                    shared = intent.getParcelableArrayListExtra(
                            Intent.EXTRA_STREAM, Uri.class);
                } else {
                    shared = intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM);
                }
                if (shared != null) {
                    for (Uri uri : shared) {
                        if (uri != null) {
                            uris.add(uri);
                        }
                    }
                }
            } else {
                Uri shared;
                if (Build.VERSION.SDK_INT >= 33) {
                    shared = intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri.class);
                } else {
                    shared = intent.getParcelableExtra(Intent.EXTRA_STREAM);
                }
                if (shared != null) {
                    uris.add(shared);
                }
            }
            ClipData clip = intent.getClipData();
            if (clip != null) {
                for (int i = 0; i < clip.getItemCount(); i++) {
                    Uri uri = clip.getItemAt(i).getUri();
                    if (uri != null) {
                        uris.add(uri);
                    }
                }
            }
        } catch (Exception ignored) {
            // Intent rusak dari aplikasi lain tidak boleh membuat crash.
        }

        if (!uris.isEmpty()) {
            if (uris.size() > MAX_FILES) {
                toast("Maksimum " + MAX_FILES + " file dapat dikirim dalam satu kali pengiriman.");
                return;
            }
            int flags = intent.getFlags();
            if ((flags & Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION) != 0) {
                for (Uri uri : uris) {
                    try {
                        getContentResolver().takePersistableUriPermission(uri,
                                Intent.FLAG_GRANT_READ_URI_PERMISSION);
                    } catch (SecurityException ignored) {
                        // Izin sementara dari share sheet biasanya cukup.
                    }
                }
            }
            setSelectedItems(itemsFromUris(uris));
            setTextMode(false);
            selectTab(false);
            updateFileCard();
            updateSendButton();
            setSendStatus("File dari aplikasi lain siap dikirim. Pilih perangkat tujuan.");
            searchDevices(false);
            return;
        }

        String sharedText = intent.getStringExtra(Intent.EXTRA_TEXT);
        if (sharedText != null && !sharedText.trim().isEmpty()) {
            setTextMode(true);
            selectTab(false);
            String value = sharedText.length() > 20000
                    ? sharedText.substring(0, 20000) : sharedText;
            textEdit.setText(value);
            updateTextCount();
            updateSendButton();
            setSendStatus("Teks dari aplikasi lain siap dikirim. Pilih perangkat tujuan.");
            searchDevices(false);
        }
    }

    private void updatePrivateUi() {
        if (privatePanel == null) {
            return;
        }
        View showing = privateMode ? privatePanel : openInfoCard;
        View hiding = privateMode ? openInfoCard : privatePanel;
        hiding.setVisibility(View.GONE);
        if (showing.getVisibility() != View.VISIBLE) {
            showing.setVisibility(View.VISIBLE);
            showing.setAlpha(0f);
            showing.setTranslationY(dp(14));
            showing.animate().alpha(1f).translationY(0f).setDuration(280L).start();
        }
        if (pinView != null) {
            pinView.setText(currentPin);
        }
        if (privateMode) {
            updateQrImage();
        }
    }

    private String generatePin() {
        return String.format(Locale.US, "%06d", secureRandom.nextInt(1000000));
    }

    private String generateToken() {
        byte[] bytes = new byte[16];
        secureRandom.nextBytes(bytes);
        return hex(bytes);
    }

    /** Rotasi PIN + token QR sekaligus, lalu segarkan UI (aman dari thread mana pun). */
    private void rotateCodes() {
        currentPin = generatePin();
        qrToken = generateToken();
        runOnUiThread(this::updatePrivateUi);
    }

    private String qrPayload() {
        String ip = getLocalIpv4();
        return "satsetyok://pair?v=2&name=" + Uri.encode(deviceName())
                + "&ip=" + (ip != null ? ip : "0.0.0.0")
                + "&port=" + TCP_PORT + "&token=" + qrToken;
    }

    private void updateQrImage() {
        if (qrImageView == null) {
            return;
        }
        try {
            Map<EncodeHintType, Object> hints = new EnumMap<>(EncodeHintType.class);
            hints.put(EncodeHintType.MARGIN, 1);
            hints.put(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.M);
            hints.put(EncodeHintType.CHARACTER_SET, "UTF-8");
            int size = 640;
            BitMatrix matrix = new QRCodeWriter().encode(
                    qrPayload(), BarcodeFormat.QR_CODE, size, size, hints);
            int[] pixels = new int[size * size];
            for (int y = 0; y < size; y++) {
                int offset = y * size;
                for (int x = 0; x < size; x++) {
                    pixels[offset + x] = matrix.get(x, y) ? 0xFF17212B : Color.WHITE;
                }
            }
            qrImageView.setImageBitmap(
                    Bitmap.createBitmap(pixels, size, size, Bitmap.Config.ARGB_8888));
        } catch (Exception e) {
            qrImageView.setImageBitmap(null);
        }
    }

    private void setReceiveStatus(String message) {
        runOnUiThread(() -> {
            if (receiveStatusView != null) {
                receiveStatusView.setText(message);
            }
        });
    }

    private void setSendStatus(String message) {
        runOnUiThread(() -> {
            if (sendStatusView != null) {
                sendStatusView.setText(message);
            }
        });
    }

    private void setStatus(String message) {
        setReceiveStatus(message);
        setSendStatus(message);
    }

    private void toast(String message) {
        runOnUiThread(() -> {
            if (!isFinishing() && !isDestroyed()) {
                Toast.makeText(this, message, Toast.LENGTH_LONG).show();
            }
        });
    }

    private void setKeepScreenOn(boolean on) {
        runOnUiThread(() -> {
            if (on) {
                getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
            } else {
                getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
            }
        });
    }

    private void showTransferUi(String title) {
        showTransferUi(title, null);
    }

    private void showTransferUi(String title, String peerName) {
        runOnUiThread(() -> {
            transferTitleView.setText(title);
            transferFileView.setText("");
            transferDetailView.setText("Menyiapkan…");
            progressCircle.setFractionImmediate(0f);
            if (transferAvatarBox != null) {
                transferAvatarBox.removeAllViews();
                if (peerName != null && !peerName.isEmpty()) {
                    FrameLayout avatar = avatarView(peerName, 64, 27f);
                    transferAvatarBox.addView(avatar, new FrameLayout.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.MATCH_PARENT));
                    transferAvatarBox.setVisibility(View.VISIBLE);
                } else {
                    transferAvatarBox.setVisibility(View.GONE);
                }
            }
            transferOverlayToken++;
            transferOverlay.animate().cancel();
            transferOverlay.setAlpha(0f);
            transferOverlay.setVisibility(View.VISIBLE);
            transferOverlay.animate().alpha(1f).setDuration(220L).start();
            if (transferCardView != null) {
                transferCardView.setScaleX(0.96f);
                transferCardView.setScaleY(0.96f);
                transferCardView.setTranslationY(dp(10));
                transferCardView.animate().scaleX(1f).scaleY(1f).translationY(0f)
                        .setDuration(280L)
                        .setInterpolator(new DecelerateInterpolator()).start();
            }
            setKeepScreenOn(true);
        });
    }

    private void setTransferLine(String fileLine, String detailLine) {
        runOnUiThread(() -> {
            if (transferFileView != null) {
                transferFileView.setText(fileLine);
            }
            if (transferDetailView != null) {
                transferDetailView.setText(detailLine);
            }
        });
    }

    private void updateProgress(String fileName, long done, long total, long startMillis) {
        long now = System.currentTimeMillis();
        if (done < total && now - lastProgressUiAt < 100L) {
            return;
        }
        lastProgressUiAt = now;
        final float fraction = total > 0 ? (float) done / (float) total : 1f;
        long elapsed = Math.max(1L, now - startMillis);
        long bytesPerSecond = done * 1000L / elapsed;
        String eta = "";
        if (bytesPerSecond > 0 && total > done) {
            long secondsLeft = (total - done + bytesPerSecond - 1) / bytesPerSecond;
            eta = secondsLeft < 60
                    ? "  •  sisa sekitar " + secondsLeft + " detik"
                    : "  •  sisa sekitar " + (secondsLeft / 60) + " menit "
                    + (secondsLeft % 60) + " detik";
        }
        final String detail = formatSize(done) + " / " + formatSize(total)
                + "  •  " + formatSize(bytesPerSecond) + "/s" + eta;
        final String name = fileName;
        runOnUiThread(() -> {
            progressCircle.setFraction(fraction);
            transferFileView.setText(name);
            transferDetailView.setText(detail);
        });
    }

    private void hideTransferUi() {
        runOnUiThread(() -> {
            if (transferOverlay != null
                    && transferOverlay.getVisibility() == View.VISIBLE) {
                final int token = ++transferOverlayToken;
                transferOverlay.animate().cancel();
                transferOverlay.animate().alpha(0f).setDuration(170L)
                        .withEndAction(() -> {
                            if (token == transferOverlayToken) {
                                transferOverlay.setVisibility(View.GONE);
                            }
                        }).start();
            }
            setKeepScreenOn(false);
            if (pendingThemeRecreate && !transferBusy.get()) {
                pendingThemeRecreate = false;
                recreate();
            }
        });
    }

    private void cancelTransfer() {
        if (zippingFolder) {
            zipCancelRequested = true;
            setTransferLine("Membatalkan kompresi folder…", "");
            return;
        }
        cancelRequested = true;
        closeQuietly(activeSocket);
        setTransferLine("Membatalkan…", "");
    }

    private void updateSendButton() {
        if (sendButton == null) {
            return;
        }
        boolean hasContent = hasSendContent();
        boolean ready = selectedPeer != null && hasContent
                && !transferBusy.get() && !zippingFolder;
        sendButton.setEnabled(ready);
        if (ready) {
            sendButton.setBackground(gradientRounded(
                    new int[]{COLOR_BLUE, COLOR_ACCENT}, 28));
            sendButton.setElevation(dp(4));
            sendButton.setTextColor(Color.WHITE);
        } else {
            sendButton.setBackground(rounded(COLOR_DISABLED, 0, 28));
            sendButton.setElevation(0);
            sendButton.setTextColor(darkMode ? 0xFFB9C8E4 : 0xFF5B6B8C);
        }
        // Label kontekstual: tombol nonaktif menjelaskan langkah berikutnya,
        // bukan "Kirim ke X" padahal file belum dipilih (screenshot v3).
        if (zippingFolder) {
            sendButton.setText("Mengompres folder…");
        } else if (transferBusy.get()) {
            sendButton.setText("Sedang mengirim…");
        } else if (!hasContent) {
            sendButton.setText(textMode ? "Tulis Teks" : "Pilih File");
        } else if (selectedPeer == null) {
            sendButton.setText("Pilih Perangkat");
        } else {
            sendButton.setText((textMode ? "Kirim teks ke " : "Kirim ke ")
                    + selectedPeer.name);
        }
    }

    // ------------------------------------------------------------ pilih file

    private void chooseFiles() {
        if (transferBusy.get() || zippingFolder) {
            toast("Transfer sedang berjalan.");
            return;
        }
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        try {
            startActivityForResult(intent, REQ_PICK_FILES);
        } catch (Exception e) {
            toast("Tidak ditemukan aplikasi pemilih file di perangkat ini.");
        }
    }

    /** Pilih folder (SAF tree); isinya dikompres jadi satu ZIP sebelum dikirim. */
    private void chooseFolder() {
        if (transferBusy.get() || zippingFolder) {
            toast("Tunggu hingga proses yang sedang berjalan selesai.");
            return;
        }
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
        try {
            startActivityForResult(intent, REQ_PICK_FOLDER);
        } catch (Exception e) {
            toast("Tidak ditemukan aplikasi pemilih folder di perangkat ini.");
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null) {
            return;
        }
        if (requestCode == REQ_PICK_FOLDER) {
            Uri treeUri = data.getData();
            if (treeUri == null) {
                return;
            }
            if ((data.getFlags() & Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION) != 0) {
                try {
                    getContentResolver().takePersistableUriPermission(treeUri,
                            Intent.FLAG_GRANT_READ_URI_PERMISSION);
                } catch (SecurityException ignored) {
                    // Izin sesi ini cukup untuk mengompres sekarang.
                }
            }
            zipFolderAsync(treeUri);
            return;
        }
        if (requestCode != REQ_PICK_FILES) {
            return;
        }
        LinkedHashSet<Uri> uris = new LinkedHashSet<>();
        ClipData clip = data.getClipData();
        if (clip != null) {
            for (int i = 0; i < clip.getItemCount(); i++) {
                Uri uri = clip.getItemAt(i).getUri();
                if (uri != null) {
                    uris.add(uri);
                }
            }
        }
        if (data.getData() != null) {
            uris.add(data.getData());
        }
        if (uris.isEmpty()) {
            return;
        }
        if (uris.size() > MAX_FILES) {
            toast("Maksimum " + MAX_FILES + " file dapat dikirim dalam satu kali pengiriman.");
            return;
        }
        setSelectedItems(itemsFromUris(uris));
        updateFileCard();
        updateSendButton();
        if (selectedPeer == null) {
            setSendStatus("File siap dikirim. Pilih perangkat tujuan.");
        } else {
            setSendStatus("Siap mengirim ke " + selectedPeer.name + ". Ketuk Kirim untuk memulai.");
        }
    }

    /** Ringkasan cepat nama + total ukuran dari metadata (tanpa baca isi). */
    private String summarizeItems(List<SelectedItem> items) {
        String firstName = null;
        long total = 0L;
        boolean totalKnown = true;
        for (SelectedItem item : items) {
            if (item.file != null) {
                if (firstName == null) {
                    firstName = item.displayName;
                }
                total += Math.max(0L, item.file.length());
                continue;
            }
            Cursor cursor = null;
            try {
                cursor = getContentResolver().query(item.uri,
                        new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE},
                        null, null, null);
                if (cursor != null && cursor.moveToFirst()) {
                    int nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                    if (firstName == null && nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                        firstName = cursor.getString(nameIdx);
                    }
                    int sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE);
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                        total += cursor.getLong(sizeIdx);
                    } else {
                        totalKnown = false;
                    }
                } else {
                    totalKnown = false;
                }
            } catch (Exception ignored) {
                totalKnown = false;
            } finally {
                if (cursor != null) {
                    cursor.close();
                }
            }
        }
        if (firstName == null || firstName.trim().isEmpty()) {
            firstName = items.size() + " file";
        }
        StringBuilder sb = new StringBuilder(firstName);
        if (items.size() > 1) {
            sb.append("  +").append(items.size() - 1).append(" lainnya");
        }
        if (totalKnown) {
            sb.append("  •  ").append(formatSize(total));
        }
        return sb.toString();
    }

    private void updateFileCard() {
        if (fileTitleView == null) {
            return;
        }
        thumbnailToken++;
        if (selectedItems == null || selectedItems.isEmpty()) {
            fileTitleView.setText("Pilih File");
            fileSubView.setText("Foto, video, atau dokumen — dapat dipilih sekaligus");
            fileIconText.setText("＋");
            fileIconText.setTextSize(25f);
            fileThumbView.setVisibility(View.GONE);
            fileIconBox.setVisibility(View.VISIBLE);
            return;
        }
        fileTitleView.setText(selectedItems.size() == 1
                ? "1 file dipilih" : selectedItems.size() + " file dipilih");
        fileSubView.setText(selectedSummary != null
                ? selectedSummary + "  •  ketuk untuk mengganti"
                : "Ketuk untuk mengganti pilihan");

        SelectedItem first = selectedItems.get(0);
        String mime = null;
        if (first.uri != null) {
            try {
                mime = getContentResolver().getType(first.uri);
            } catch (Exception ignored) {
                // Ikon ekstensi jadi fallback.
            }
        }
        if (first.uri != null && mime != null && mime.startsWith("image/")) {
            loadThumbnail(first.uri, thumbnailToken);
        } else {
            fileThumbView.setVisibility(View.GONE);
            fileIconBox.setVisibility(View.VISIBLE);
            String ext = extensionOf(selectedSummary);
            fileIconText.setText(ext.isEmpty() ? "▦" : ext);
            fileIconText.setTextSize(ext.length() > 3 ? 13f : 16f);
        }
    }

    private static String extensionOf(String summary) {
        if (summary == null) {
            return "";
        }
        String name = summary;
        int bullet = name.indexOf("  •");
        if (bullet > 0) {
            name = name.substring(0, bullet);
        }
        int plus = name.indexOf("  +");
        if (plus > 0) {
            name = name.substring(0, plus);
        }
        int dot = name.lastIndexOf('.');
        if (dot < 0 || dot == name.length() - 1) {
            return "";
        }
        String ext = name.substring(dot + 1).trim().toUpperCase(Locale.US);
        return ext.length() <= 5 ? ext : ext.substring(0, 5);
    }

    /** Thumbnail pratinjau gambar pertama, decode sampled agar aman memori. */
    private void loadThumbnail(final Uri uri, final int token) {
        new Thread(() -> {
            Bitmap bitmap = null;
            try {
                BitmapFactory.Options bounds = new BitmapFactory.Options();
                bounds.inJustDecodeBounds = true;
                InputStream first = getContentResolver().openInputStream(uri);
                if (first != null) {
                    BitmapFactory.decodeStream(first, null, bounds);
                    first.close();
                }
                int sample = 1;
                while (bounds.outWidth / (sample * 2) >= 192
                        && bounds.outHeight / (sample * 2) >= 192) {
                    sample *= 2;
                }
                BitmapFactory.Options options = new BitmapFactory.Options();
                options.inSampleSize = sample;
                InputStream second = getContentResolver().openInputStream(uri);
                if (second != null) {
                    bitmap = BitmapFactory.decodeStream(second, null, options);
                    second.close();
                }
            } catch (Exception ignored) {
                bitmap = null;
            }
            final Bitmap result = bitmap;
            runOnUiThread(() -> {
                if (token != thumbnailToken || fileThumbView == null) {
                    return;
                }
                if (result != null) {
                    fileThumbView.setImageBitmap(result);
                    fileThumbView.setVisibility(View.VISIBLE);
                    fileIconBox.setVisibility(View.GONE);
                } else {
                    fileThumbView.setVisibility(View.GONE);
                    fileIconBox.setVisibility(View.VISIBLE);
                    fileIconText.setText("▦");
                    fileIconText.setTextSize(22f);
                }
            });
        }, "satset-thumb").start();
    }

    // ---------------------------------------------------------- kirim folder

    private static final class FolderEntry {
        String documentId;
        String relativePath;
        boolean directory;
        long size = -1L;
    }

    /**
     * Kompres folder SAF (ACTION_OPEN_DOCUMENT_TREE) jadi satu ZIP di cache,
     * rekursif via DocumentsContract manual (tanpa DocumentFile/AndroidX).
     * Hasilnya masuk daftar file terpilih sebagai item File temp; dibersihkan
     * setelah kirim selesai/gagal final/batal dan saat activity selesai.
     */
    private void zipFolderAsync(final Uri treeUri) {
        if (zippingFolder || transferBusy.get()) {
            toast("Tunggu hingga proses yang sedang berjalan selesai.");
            return;
        }
        zippingFolder = true;
        zipCancelRequested = false;
        updateSendButton();
        showTransferUi("Mengompres folder…", null);
        setTransferLine("Membaca isi folder…",
                "Folder akan dikirim sebagai satu file ZIP.");
        new Thread(() -> {
            File zipFile = null;
            try {
                String rootDocumentId = DocumentsContract.getTreeDocumentId(treeUri);
                Uri rootUri = DocumentsContract.buildDocumentUriUsingTree(
                        treeUri, rootDocumentId);
                String folderName = queryDocumentName(rootUri);
                if (folderName == null || folderName.trim().isEmpty()) {
                    folderName = "Folder";
                }
                folderName = sanitizeFileName(folderName);
                final String displayFolder = folderName;
                runOnUiThread(() -> transferTitleView.setText(
                        "Mengompres " + displayFolder + "…"));

                List<FolderEntry> entries = new ArrayList<>();
                int[] skipped = {0};
                long knownTotal = collectFolderEntries(
                        treeUri, rootDocumentId, entries, skipped);
                if (zipCancelRequested) {
                    throw new TransferException("Dibatalkan.");
                }
                long fileCount = 0;
                for (FolderEntry entry : entries) {
                    if (!entry.directory) {
                        fileCount++;
                    }
                }
                if (fileCount == 0) {
                    throw new TransferException(
                            "Folder tersebut kosong. Tidak ada file yang dapat dikirim.");
                }
                if (knownTotal > MAX_FOLDER_ZIP_BYTES) {
                    throw new TransferException("Ukuran isi folder melebihi 4 GiB. "
                            + "Bagi menjadi beberapa kiriman agar penyimpanan sementara perangkat tetap aman.");
                }
                File cacheDir = new File(getCacheDir(), "satset-zip");
                if (!cacheDir.exists() && !cacheDir.mkdirs()) {
                    throw new TransferException("Folder penyimpanan sementara tidak dapat disiapkan.");
                }
                try {
                    long available = new StatFs(cacheDir.getAbsolutePath())
                            .getAvailableBytes();
                    if (available < 128L * 1024 * 1024) {
                        throw new TransferException(
                                "Ruang penyimpanan hampir penuh untuk membuat file ZIP.");
                    }
                } catch (TransferException e) {
                    throw e;
                } catch (Exception ignored) {
                    // Cek ruang hanya pengaman awal.
                }
                String zipName = sanitizeFileName(folderName + ".zip");
                zipFile = new File(cacheDir,
                        System.currentTimeMillis() + "-" + zipName);
                int writtenFiles = writeFolderZip(
                        treeUri, entries, zipFile, knownTotal, skipped);
                if (zipFile.length() > MAX_FOLDER_ZIP_BYTES) {
                    throw new TransferException("Ukuran file ZIP melebihi 4 GiB. "
                            + "Bagi folder menjadi beberapa kiriman.");
                }
                final File resultFile = zipFile;
                final int resultFiles = writtenFiles;
                final int resultSkipped = skipped[0];
                runOnUiThread(() -> {
                    SelectedItem item = SelectedItem.fromTempZip(resultFile, zipName);
                    setSelectedItems(Collections.singletonList(item));
                    selectedSummary = zipName + "  •  " + formatSize(resultFile.length())
                            + "  •  " + resultFiles + " file"
                            + (resultSkipped > 0
                                    ? "  •  " + resultSkipped + " tidak disertakan" : "");
                    setTextMode(false);
                    selectTab(false);
                    updateFileCard();
                    setSendStatus("Folder siap dikirim sebagai file ZIP. "
                            + "Pilih perangkat tujuan.");
                    toast(resultSkipped > 0
                            ? "Folder telah dikompres. " + resultSkipped
                                    + " file tidak dapat dibaca dan tidak disertakan."
                            : "Folder selesai dikompres menjadi file ZIP.");
                });
                zipFile = null; // Kepemilikan pindah ke daftar terpilih.
            } catch (Exception e) {
                deleteFileQuietly(zipFile);
                if (zipCancelRequested) {
                    setSendStatus("Kompresi folder dibatalkan.");
                    toast("Kompresi folder dibatalkan.");
                } else {
                    String message = friendlyMessage(e,
                            "Folder gagal dikompres. Coba folder lain.");
                    setSendStatus(message);
                    toast(message);
                }
            } finally {
                zippingFolder = false;
                zipCancelRequested = false;
                hideTransferUi();
                runOnUiThread(this::updateSendButton);
            }
        }, "satset-zip-folder").start();
    }

    private String queryDocumentName(Uri documentUri) {
        Cursor cursor = null;
        try {
            cursor = getContentResolver().query(documentUri,
                    new String[]{DocumentsContract.Document.COLUMN_DISPLAY_NAME},
                    null, null, null);
            if (cursor != null && cursor.moveToFirst()) {
                int idx = cursor.getColumnIndex(
                        DocumentsContract.Document.COLUMN_DISPLAY_NAME);
                if (idx >= 0 && !cursor.isNull(idx)) {
                    return cursor.getString(idx);
                }
            }
        } catch (Exception ignored) {
            // Nama fallback dipakai pemanggil.
        } finally {
            if (cursor != null) {
                cursor.close();
            }
        }
        return null;
    }

    /**
     * Telusuri tree folder secara rekursif (stack manual). Mengembalikan total
     * ukuran file yang diketahui; entri direktori (termasuk kosong) ikut dicatat.
     */
    private long collectFolderEntries(Uri treeUri, String rootDocumentId,
                                      List<FolderEntry> out, int[] skipped)
            throws Exception {
        long knownTotal = 0L;
        // Stack pasangan (documentId folder, path relatif folder itu).
        List<String[]> stack = new ArrayList<>();
        stack.add(new String[]{rootDocumentId, ""});
        Set<String> usedEntryNames = new HashSet<>();
        while (!stack.isEmpty()) {
            if (zipCancelRequested) {
                throw new TransferException("Dibatalkan.");
            }
            String[] current = stack.remove(stack.size() - 1);
            String parentId = current[0];
            String parentPath = current[1];
            int depth = parentPath.isEmpty()
                    ? 0 : parentPath.split("/").length;
            Uri childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(
                    treeUri, parentId);
            List<FolderEntry> children = new ArrayList<>();
            Cursor cursor = null;
            try {
                cursor = getContentResolver().query(childrenUri, new String[]{
                        DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                        DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                        DocumentsContract.Document.COLUMN_MIME_TYPE,
                        DocumentsContract.Document.COLUMN_SIZE}, null, null, null);
                if (cursor == null) {
                    if (parentPath.isEmpty()) {
                        throw new TransferException(
                                "Isi folder tidak dapat dibaca.");
                    }
                    skipped[0]++;
                    continue;
                }
                int idIdx = cursor.getColumnIndex(
                        DocumentsContract.Document.COLUMN_DOCUMENT_ID);
                int nameIdx = cursor.getColumnIndex(
                        DocumentsContract.Document.COLUMN_DISPLAY_NAME);
                int mimeIdx = cursor.getColumnIndex(
                        DocumentsContract.Document.COLUMN_MIME_TYPE);
                int sizeIdx = cursor.getColumnIndex(
                        DocumentsContract.Document.COLUMN_SIZE);
                while (cursor.moveToNext()) {
                    if (zipCancelRequested) {
                        throw new TransferException("Dibatalkan.");
                    }
                    if (idIdx < 0 || cursor.isNull(idIdx)) {
                        skipped[0]++;
                        continue;
                    }
                    FolderEntry entry = new FolderEntry();
                    entry.documentId = cursor.getString(idIdx);
                    String rawName = nameIdx >= 0 && !cursor.isNull(nameIdx)
                            ? cursor.getString(nameIdx) : "file";
                    String segment = sanitizeZipSegment(rawName);
                    entry.relativePath = parentPath.isEmpty()
                            ? segment : parentPath + "/" + segment;
                    String mime = mimeIdx >= 0 && !cursor.isNull(mimeIdx)
                            ? cursor.getString(mimeIdx) : null;
                    entry.directory = DocumentsContract.Document.MIME_TYPE_DIR
                            .equals(mime);
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                        entry.size = cursor.getLong(sizeIdx);
                    }
                    children.add(entry);
                }
            } catch (TransferException e) {
                throw e;
            } catch (Exception e) {
                if (parentPath.isEmpty()) {
                    throw new TransferException(
                            "Isi folder tidak dapat dibaca. "
                                    + "Coba pilih folder tersebut kembali.");
                }
                skipped[0]++;
                continue;
            } finally {
                if (cursor != null) {
                    cursor.close();
                }
            }
            Collections.sort(children, (a, b) ->
                    a.relativePath.compareToIgnoreCase(b.relativePath));
            // Dorong subfolder ke stack terbalik agar urutan tampil tetap rapi.
            for (int i = children.size() - 1; i >= 0; i--) {
                FolderEntry entry = children.get(i);
                if (out.size() >= MAX_FOLDER_ENTRIES) {
                    throw new TransferException("Folder berisi terlalu banyak item ("
                            + MAX_FOLDER_ENTRIES + "+). Bagi menjadi beberapa kiriman.");
                }
                entry.relativePath = uniqueZipEntryName(
                        entry.relativePath, entry.directory, usedEntryNames);
                out.add(entry);
                if (entry.directory) {
                    if (depth + 1 > 32) {
                        skipped[0]++;
                    } else {
                        stack.add(new String[]{entry.documentId, entry.relativePath});
                    }
                } else if (entry.size > 0) {
                    knownTotal += entry.size;
                    if (knownTotal > MAX_FOLDER_ZIP_BYTES) {
                        throw new TransferException("Ukuran isi folder melebihi 4 GiB. "
                                + "Bagi menjadi beberapa kiriman agar penyimpanan sementara perangkat tetap aman.");
                    }
                }
            }
        }
        // Rapikan sekali di akhir agar direktori selalu sebelum isinya di ZIP
        // (path "a" < "a/b" secara leksikografis).
        Collections.sort(out, (a, b) ->
                a.relativePath.compareToIgnoreCase(b.relativePath));
        return knownTotal;
    }

    private int writeFolderZip(Uri treeUri, List<FolderEntry> entries, File zipFile,
                               long knownTotal, int[] skipped) throws Exception {
        int writtenFiles = 0;
        long doneBytes = 0L;
        long lastUiAt = 0L;
        try (ZipOutputStream zip = new ZipOutputStream(
                new BufferedOutputStream(new FileOutputStream(zipFile), CHUNK))) {
            zip.setLevel(1); // Cepat; foto/video memang sulit dikompres lagi.
            byte[] buffer = new byte[128 * 1024];
            for (FolderEntry entry : entries) {
                if (zipCancelRequested) {
                    throw new TransferException("Dibatalkan.");
                }
                if (entry.directory) {
                    ZipEntry dirEntry = new ZipEntry(entry.relativePath + "/");
                    zip.putNextEntry(dirEntry);
                    zip.closeEntry();
                    continue;
                }
                Uri documentUri = DocumentsContract.buildDocumentUriUsingTree(
                        treeUri, entry.documentId);
                InputStream in = null;
                try {
                    in = getContentResolver().openInputStream(documentUri);
                } catch (Exception ignored) {
                    in = null;
                }
                if (in == null) {
                    skipped[0]++;
                    continue;
                }
                try (BufferedInputStream buffered =
                             new BufferedInputStream(in, CHUNK)) {
                    zip.putNextEntry(new ZipEntry(entry.relativePath));
                    int read;
                    while ((read = buffered.read(buffer)) != -1) {
                        if (zipCancelRequested) {
                            throw new TransferException("Dibatalkan.");
                        }
                        zip.write(buffer, 0, read);
                        doneBytes += read;
                        if (doneBytes > MAX_FOLDER_ZIP_BYTES) {
                            throw new TransferException(
                                    "Ukuran isi folder melebihi 4 GiB. Bagi menjadi "
                                            + "beberapa kiriman agar penyimpanan sementara perangkat tetap aman.");
                        }
                        long now = System.currentTimeMillis();
                        if (now - lastUiAt > 120L) {
                            lastUiAt = now;
                            final float fraction = knownTotal > 0
                                    ? Math.min(1f, (float) doneBytes / knownTotal)
                                    : 0f;
                            final String detail = formatSize(doneBytes)
                                    + (knownTotal > 0
                                            ? " / " + formatSize(knownTotal) : "")
                                    + "  •  " + writtenFiles + " file selesai dikompres";
                            final String currentName = entry.relativePath;
                            runOnUiThread(() -> {
                                progressCircle.setFraction(fraction);
                                transferFileView.setText(currentName);
                                transferDetailView.setText(detail);
                            });
                        }
                    }
                    zip.closeEntry();
                    writtenFiles++;
                }
            }
        } catch (TransferException e) {
            throw e;
        } catch (IOException e) {
            String message = e.getMessage() != null
                    && e.getMessage().toLowerCase(Locale.US).contains("space")
                    ? "Ruang penyimpanan tidak cukup untuk membuat file ZIP folder ini."
                    : "File ZIP gagal ditulis. Periksa ruang penyimpanan perangkat.";
            throw new TransferException(message);
        }
        if (writtenFiles == 0) {
            throw new TransferException(
                    "Tidak ada file dalam folder tersebut yang dapat dibaca.");
        }
        runOnUiThread(() -> progressCircle.setFraction(1f));
        return writtenFiles;
    }

    /** Satu segmen path ZIP yang aman: tanpa pemisah path / traversal. */
    private static String sanitizeZipSegment(String raw) {
        if (raw == null) {
            return "file";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c < 0x20 || c == '/' || c == '\\' || c == ':' || c == '*'
                    || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') {
                sb.append('_');
            } else {
                sb.append(c);
            }
        }
        String segment = sb.toString().trim();
        while (segment.startsWith(".")) {
            segment = segment.substring(1).trim();
        }
        while (segment.endsWith(".") || segment.endsWith(" ")) {
            segment = segment.substring(0, segment.length() - 1).trim();
        }
        if (segment.isEmpty() || ".".equals(segment) || "..".equals(segment)) {
            return "file";
        }
        return segment.length() > 120 ? segment.substring(0, 120) : segment;
    }

    private static String uniqueZipEntryName(String path, boolean directory,
                                             Set<String> usedLowercase) {
        String key = (directory ? path + "/" : path).toLowerCase(Locale.US);
        if (usedLowercase.add(key)) {
            return path;
        }
        int slash = path.lastIndexOf('/');
        String parent = slash >= 0 ? path.substring(0, slash + 1) : "";
        String name = slash >= 0 ? path.substring(slash + 1) : path;
        String base = name;
        String ext = "";
        int dot = directory ? -1 : name.lastIndexOf('.');
        if (dot > 0) {
            base = name.substring(0, dot);
            ext = name.substring(dot);
        }
        for (int n = 1; ; n++) {
            String candidate = parent + base + " (" + n + ")" + ext;
            String candidateKey = (directory ? candidate + "/" : candidate)
                    .toLowerCase(Locale.US);
            if (usedLowercase.add(candidateKey)) {
                return candidate;
            }
        }
    }

    // -------------------------------------------------------------- discovery

    private void searchDevices(boolean userInitiated) {
        if (searching) {
            return;
        }
        searching = true;
        renderPeers();
        if (refreshButton != null) {
            refreshButton.setEnabled(false);
            refreshButton.setText("Mencari…");
        }
        if (userInitiated) {
            setSendStatus("Mencari perangkat pada jaringan Wi-Fi atau hotspot yang sama…");
        }
        updateHeaderInfo();
        new Thread(() -> {
            List<Peer> found = discoverPeers();
            runOnUiThread(() -> {
                searching = false;
                if (refreshButton != null) {
                    refreshButton.setEnabled(true);
                    refreshButton.setText("↻ Perbarui");
                }
                mergePeers(found);
                animatePeersNext = true;
                renderPeers();
                updateSendButton();
                if (found.isEmpty()) {
                    if (peersEmptyTitleView != null && peers.isEmpty()) {
                        peersEmptyTitleView.setText("Perangkat Belum Ditemukan");
                    }
                    if (peersEmptyView != null && peers.isEmpty()) {
                        peersEmptyView.setText("Pastikan SatSet Yok terbuka di perangkat tujuan "
                                + "dan keduanya berada pada jaringan yang sama — Wi-Fi "
                                + "yang sama, atau perangkat ini tersambung ke hotspot "
                                + "penerima. Kemudian ketuk Perbarui atau pindai kode QR.");
                    }
                    setSendStatus("Perangkat belum ditemukan. Pastikan SatSet Yok "
                            + "terbuka di perangkat tujuan dan jaringan Wi-Fi atau "
                            + "hotspot-nya sama, atau pindai kode QR-nya.");
                } else if (selectedPeer == null) {
                    setSendStatus("Pilih perangkat tujuan, kemudian ketuk Kirim.");
                }
            });
        }, "satset-discover").start();
    }

    /** Gabung hasil discovery; pertahankan pilihan + token QR yang sudah ada. */
    private void mergePeers(List<Peer> found) {
        Map<String, Peer> byIp = new LinkedHashMap<>();
        for (Peer peer : peers) {
            byIp.put(peer.ip, peer);
        }
        List<Peer> merged = new ArrayList<>();
        for (Peer fresh : found) {
            Peer existing = byIp.remove(fresh.ip);
            if (existing != null) {
                existing.name = fresh.name;
                existing.port = fresh.port;
                existing.isPrivate = fresh.isPrivate;
                merged.add(existing);
            } else {
                merged.add(fresh);
            }
        }
        // Perangkat terpilih yang tidak terdeteksi lagi (mis. hasil pindai kode QR /
        // IP manual) tetap ditampilkan agar pilihan pengguna tidak hilang.
        if (selectedPeer != null) {
            boolean present = false;
            for (Peer peer : merged) {
                if (peer.ip.equals(selectedPeer.ip)) {
                    present = true;
                    break;
                }
            }
            if (!present) {
                merged.add(0, selectedPeer);
            }
        }
        peers.clear();
        peers.addAll(merged);
    }

    private void renderPeers() {
        if (peersGrid == null) {
            return;
        }
        peersGrid.removeAllViews();
        View emptyCard = peersEmptyView != null
                ? (View) peersEmptyView.getTag() : null;
        boolean showSkeleton = searching && peers.isEmpty();
        if (peersSkeletonBox != null) {
            peersSkeletonBox.setVisibility(showSkeleton ? View.VISIBLE : View.GONE);
        }
        if (showSkeleton) {
            startShimmer();
        } else {
            stopShimmer();
        }
        if (emptyCard != null) {
            emptyCard.setVisibility(
                    peers.isEmpty() && !searching ? View.VISIBLE : View.GONE);
        } else if (peersEmptyView != null) {
            peersEmptyView.setVisibility(
                    peers.isEmpty() && !searching ? View.VISIBLE : View.GONE);
        }
        // Favorit selalu di depan, lalu urut nama.
        List<Peer> sorted = new ArrayList<>(peers);
        Collections.sort(sorted, (a, b) -> {
            boolean favA = isFavorite(a);
            boolean favB = isFavorite(b);
            if (favA != favB) {
                return favA ? -1 : 1;
            }
            return a.name.compareToIgnoreCase(b.name);
        });
        boolean animate = animatePeersNext;
        animatePeersNext = false;
        for (int rowStart = 0; rowStart < sorted.size(); rowStart += 2) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            for (int col = 0; col < 2; col++) {
                int index = rowStart + col;
                View child = index < sorted.size()
                        ? peerCard(sorted.get(index), animate, index)
                        : new View(this);
                LinearLayout.LayoutParams childLp = new LinearLayout.LayoutParams(
                        0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
                if (col == 0) {
                    childLp.rightMargin = dp(6);
                } else {
                    childLp.leftMargin = dp(6);
                }
                row.addView(child, childLp);
            }
            peersGrid.addView(row, matchWrap(rowStart == 0 ? 0 : 12));
        }
    }

    /** Kartu perangkat: avatar gradasi, nama, pill status, bintang favorit. */
    private View peerCard(final Peer peer, boolean animate, int index) {
        boolean selected = selectedPeer != null && selectedPeer.ip.equals(peer.ip);
        FrameLayout cardFrame = new FrameLayout(this);
        if (selected) {
            // Terpilih: terisi biru penuh, teks putih (kartu folder biru di
            // referensi pengguna).
            GradientDrawable bg = gradientRoundedDiagonal(
                    new int[]{COLOR_BLUE, COLOR_VIOLET}, 28);
            bg.setStroke(dp(1), COLOR_VIOLET);
            cardFrame.setBackground(bg);
        } else {
            cardFrame.setBackground(rounded(COLOR_CARD, COLOR_BORDER, 28));
        }
        cardFrame.setElevation(dp(selected ? 7 : 3));
        cardFrame.setClickable(true);
        cardFrame.setFocusable(true);
        addRipple(cardFrame, 28);

        LinearLayout inner = new LinearLayout(this);
        inner.setOrientation(LinearLayout.VERTICAL);
        inner.setGravity(Gravity.CENTER_HORIZONTAL);
        inner.setPadding(dp(12), dp(18), dp(12), dp(16));
        FrameLayout avatar = avatarView(peer.name, 68, 29f);
        avatar.setElevation(dp(3));
        LinearLayout.LayoutParams avatarLp =
                new LinearLayout.LayoutParams(dp(68), dp(68));
        avatarLp.gravity = Gravity.CENTER_HORIZONTAL;
        avatar.setLayoutParams(avatarLp);
        inner.addView(avatar);

        TextView name = text(peer.name, 15f,
                selected ? Color.WHITE : COLOR_TEXT, true);
        name.setGravity(Gravity.CENTER);
        name.setMaxLines(2);
        name.setEllipsize(TextUtils.TruncateAt.END);
        inner.addView(name, matchWrap(10));

        String pillText = peer.isPrivate ? "Privat"
                : (peer.manual ? "Manual" : "● Siap");
        int pillTextColor = selected ? Color.WHITE
                : (peer.isPrivate ? (darkMode ? COLOR_AMBER : 0xFFB45309)
                        : (peer.manual ? COLOR_BLUE
                                : (darkMode ? COLOR_SUCCESS : 0xFF067647)));
        TextView pill = text(pillText, 12f, pillTextColor, true);
        pill.setGravity(Gravity.CENTER);
        int pillBg = selected ? 0x33FFFFFF
                : (peer.isPrivate ? (darkMode ? 0xFF3A2A10 : 0xFFFEF3C7)
                        : (peer.manual ? COLOR_BLUE_LIGHT
                                : (darkMode ? 0xFF0C2E22 : 0xFFDCF5E8)));
        pill.setBackground(rounded(pillBg, 0, 12));
        pill.setPadding(dp(10), dp(4), dp(10), dp(4));
        LinearLayout.LayoutParams pillLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        pillLp.topMargin = dp(7);
        pillLp.gravity = Gravity.CENTER_HORIZONTAL;
        inner.addView(pill, pillLp);
        cardFrame.addView(inner, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        // Bintang favorit di pojok kanan atas.
        boolean favorite = isFavorite(peer);
        TextView star = text(favorite ? "★" : "☆", 21f,
                favorite ? COLOR_AMBER
                        : (selected ? 0xCCFFFFFF : COLOR_MUTED), true);
        star.setGravity(Gravity.CENTER);
        star.setClickable(true);
        star.setFocusable(true);
        star.setContentDescription(favorite
                ? "Hapus " + peer.name + " dari favorit"
                : "Tandai " + peer.name + " sebagai favorit");
        addRipple(star, 20);
        star.setOnClickListener(v -> {
            haptic(v, HapticFeedbackConstants.CLOCK_TICK);
            toggleFavorite(peer);
        });
        FrameLayout.LayoutParams starLp = new FrameLayout.LayoutParams(dp(40), dp(40));
        starLp.gravity = Gravity.TOP | Gravity.END;
        starLp.topMargin = dp(4);
        starLp.rightMargin = dp(4);
        cardFrame.addView(star, starLp);

        if (selected) {
            TextView check = text("✓", 14f, COLOR_BLUE, true);
            check.setGravity(Gravity.CENTER);
            check.setBackground(circleBg(Color.WHITE, 0, 0));
            check.setElevation(dp(3));
            FrameLayout.LayoutParams checkLp =
                    new FrameLayout.LayoutParams(dp(27), dp(27));
            checkLp.gravity = Gravity.TOP | Gravity.START;
            checkLp.topMargin = dp(9);
            checkLp.leftMargin = dp(9);
            cardFrame.addView(check, checkLp);
        }

        cardFrame.setOnClickListener(v -> {
            selectedPeer = peer;
            haptic(v, HapticFeedbackConstants.CLOCK_TICK);
            renderPeers();
            updateSendButton();
            if (!hasSendContent()) {
                setSendStatus(peer.name + " dipilih. Selanjutnya, "
                        + (textMode ? "tulis teks yang akan dikirim." : "pilih file yang akan dikirim."));
            } else {
                setSendStatus("Siap mengirim ke " + peer.name
                        + ". Ketuk Kirim untuk memulai.");
            }
        });

        addPressScale(cardFrame);
        if (animate) {
            cardFrame.setAlpha(0f);
            cardFrame.setTranslationY(dp(18));
            cardFrame.animate().alpha(1f).translationY(0f)
                    .setStartDelay(Math.min(index, 8) * 45L)
                    .setDuration(320L)
                    .setInterpolator(new DecelerateInterpolator())
                    .start();
        }
        return cardFrame;
    }

    /**
     * Broadcast DISCOVER v2 dari SETIAP antarmuka lokal non-seluler
     * (Wi-Fi klien, hotspot ap0/swlan0/wlan1, tethering USB rndis0, ethernet):
     * satu socket terikat ke tiap IPv4 lokal, kirim ke broadcast subnet-nya
     * + 255.255.255.255. Ini penting di mode hotspot: socket tak terikat
     * bisa dirutekan Android ke data seluler sehingga broadcast tidak pernah
     * masuk ke jaringan hotspot. Antarmuka seluler/VPN tidak dipakai sama
     * sekali. Balasan HERE dikumpulkan ~1,8 detik, dedupe per IP.
     */
    private List<Peer> discoverPeers() {
        Map<String, Peer> found = new LinkedHashMap<>();
        Set<String> ownIps = ownIpAddresses();
        List<DatagramSocket> sockets = new ArrayList<>();
        List<List<InetAddress>> targetsPerSocket = new ArrayList<>();
        try {
            Map<String, LocalAddress> uniqueLocals = new LinkedHashMap<>();
            for (LocalAddress local : collectLocalAddresses()) {
                String ip = local.address.getHostAddress();
                if (ip != null && !uniqueLocals.containsKey(ip)) {
                    uniqueLocals.put(ip, local);
                }
            }
            InetAddress globalBroadcast = null;
            try {
                globalBroadcast = InetAddress.getByName("255.255.255.255");
            } catch (Exception ignored) {
                // Broadcast per-subnet di bawah tetap dicoba.
            }
            for (LocalAddress local : uniqueLocals.values()) {
                DatagramSocket socket = null;
                try {
                    socket = new DatagramSocket(null);
                    socket.setReuseAddress(true);
                    socket.setBroadcast(true);
                    socket.bind(new InetSocketAddress(local.address, 0));
                    socket.setSoTimeout(40);
                    LinkedHashSet<InetAddress> targets = new LinkedHashSet<>();
                    if (local.broadcast != null) {
                        targets.add(local.broadcast);
                    }
                    if (globalBroadcast != null) {
                        targets.add(globalBroadcast);
                    }
                    if (!targets.isEmpty()) {
                        sockets.add(socket);
                        targetsPerSocket.add(new ArrayList<>(targets));
                    } else {
                        socket.close();
                    }
                } catch (IOException e) {
                    if (socket != null) {
                        socket.close();
                    }
                    // Satu antarmuka gagal diikat bukan berarti semua gagal.
                }
            }
            if (sockets.isEmpty()) {
                return new ArrayList<>();
            }
            byte[] payload = "SATSETYOK/2 DISCOVER\n"
                    .getBytes(StandardCharsets.US_ASCII);
            sendDiscoveryPackets(sockets, targetsPerSocket, payload);
            long start = System.currentTimeMillis();
            long deadline = start + 1800L;
            boolean resent = false;
            byte[] buf = new byte[512];
            while (System.currentTimeMillis() < deadline) {
                if (!resent && System.currentTimeMillis() > start + 800L) {
                    resent = true; // Broadcast kedua untuk paket yang hilang.
                    sendDiscoveryPackets(sockets, targetsPerSocket, payload);
                }
                for (DatagramSocket socket : sockets) {
                    if (System.currentTimeMillis() >= deadline) {
                        break;
                    }
                    DatagramPacket packet = new DatagramPacket(buf, buf.length);
                    try {
                        socket.receive(packet);
                    } catch (IOException timeout) {
                        continue;
                    }
                    String ip = packet.getAddress() != null
                            ? packet.getAddress().getHostAddress() : null;
                    if (ip == null || ownIps.contains(ip) || found.containsKey(ip)) {
                        continue;
                    }
                    String reply = new String(packet.getData(), packet.getOffset(),
                            packet.getLength(), StandardCharsets.UTF_8);
                    String[] parts = reply.trim().split("\t", -1);
                    if (parts.length < 4 || !"SATSETYOK/2 HERE".equals(parts[0])) {
                        continue;
                    }
                    int port;
                    try {
                        port = Integer.parseInt(parts[2].trim());
                    } catch (NumberFormatException e) {
                        continue;
                    }
                    if (port < 1 || port > 65535) {
                        continue;
                    }
                    String name = sanitizeDeviceName(parts[1]);
                    if (name.isEmpty()) {
                        name = "Perangkat";
                    }
                    boolean isPrivate = "private".equals(parts[3].trim());
                    found.put(ip, new Peer(name, ip, port, isPrivate));
                }
            }
        } catch (Exception e) {
            // Hasil kosong ditangani UI dengan pesan + opsi scan/manual/hotspot.
        } finally {
            for (DatagramSocket socket : sockets) {
                socket.close();
            }
        }
        return new ArrayList<>(found.values());
    }

    private void sendDiscoveryPackets(List<DatagramSocket> sockets,
                                      List<List<InetAddress>> targetsPerSocket,
                                      byte[] payload) {
        for (int i = 0; i < sockets.size(); i++) {
            for (InetAddress addr : targetsPerSocket.get(i)) {
                try {
                    sockets.get(i).send(new DatagramPacket(
                            payload, payload.length, addr, UDP_PORT));
                } catch (IOException ignored) {
                    // Antarmuka lain mungkin tetap berhasil.
                }
            }
        }
    }

    private void showManualIpDialog() {
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(24), dp(24), dp(24), dp(8));
        content.addView(text("Tambah Perangkat Manual", 19f, COLOR_TEXT, true));
        TextView hint = text("Masukkan alamat IP perangkat tujuan apabila diketahui "
                + "dan perangkat tersebut tidak muncul secara otomatis. "
                + "Mode Privat tetap memerlukan PIN atau kode QR saat mengirim.",
                14f, COLOR_MUTED, false);
        content.addView(hint, matchWrap(6));
        final EditText input = styledEdit("Alamat IP perangkat tujuan", false);
        input.setInputType(InputType.TYPE_CLASS_TEXT);
        content.addView(input, matchWrap(16));

        AlertDialog dialog = themedDialog()
                .setView(content)
                .setPositiveButton("Pilih Perangkat Ini", null)
                .setNegativeButton("Batal", null)
                .create();
        dialog.setOnShowListener(d -> {
            styleDialogWindow(dialog);
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
                String ip = input.getText().toString().trim();
                if (!isValidIpv4(ip)) {
                    toast("Alamat IP tidak valid. Periksa kembali alamat yang dimasukkan.");
                    return;
                }
                Peer peer = new Peer("Perangkat manual", ip, TCP_PORT, false);
                peer.manual = true;
                // Mode asli belum diketahui; bila ternyata Private, penerima
                // membalas 'K' dan aplikasi meminta PIN/scan saat itu juga.
                selectedPeer = peer;
                mergePeers(new ArrayList<>());
                renderPeers();
                updateSendButton();
                dialog.dismiss();
                setSendStatus("Perangkat manual dipilih. "
                        + (hasSendContent()
                                ? "Ketuk Kirim untuk memulai."
                                : "Selanjutnya, siapkan file atau teks yang akan dikirim."));
            });
        });
        dialog.show();
    }

    private EditText styledEdit(String hint, boolean pinStyle) {
        EditText input = new EditText(this);
        input.setHint(hint);
        input.setHintTextColor(COLOR_MUTED);
        input.setTextColor(COLOR_TEXT);
        input.setSingleLine(true);
        input.setBackground(rounded(COLOR_SURFACE, COLOR_BORDER, 18));
        input.setPadding(dp(18), dp(14), dp(18), dp(14));
        if (pinStyle) {
            input.setInputType(InputType.TYPE_CLASS_NUMBER);
            input.setFilters(new InputFilter[]{new InputFilter.LengthFilter(6)});
            input.setGravity(Gravity.CENTER);
            input.setTextSize(30f);
            input.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            input.setLetterSpacing(0.35f);
        } else {
            input.setTextSize(17f);
        }
        return input;
    }

    private void styleDialogWindow(AlertDialog dialog) {
        Window window = dialog.getWindow();
        if (window != null) {
            window.setBackgroundDrawable(
                    rounded(COLOR_CARD_SOLID, COLOR_BORDER, 30));
            WindowManager.LayoutParams params = window.getAttributes();
            params.width = (int) (getResources()
                    .getDisplayMetrics().widthPixels * 0.92f);
            window.setAttributes(params);
        }
        Button positive = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
        if (positive != null) {
            positive.setTextColor(COLOR_BLUE);
            positive.setTypeface(Typeface.DEFAULT_BOLD);
        }
        Button negative = dialog.getButton(AlertDialog.BUTTON_NEGATIVE);
        if (negative != null) {
            negative.setTextColor(COLOR_MUTED);
        }
        Button neutral = dialog.getButton(AlertDialog.BUTTON_NEUTRAL);
        if (neutral != null) {
            neutral.setTextColor(COLOR_MUTED);
        }
    }

    private boolean isValidIpv4(String ip) {
        if (ip == null) {
            return false;
        }
        String[] parts = ip.split("\\.", -1);
        if (parts.length != 4) {
            return false;
        }
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) {
                return false;
            }
            for (int i = 0; i < part.length(); i++) {
                if (!Character.isDigit(part.charAt(i))) {
                    return false;
                }
            }
            if (Integer.parseInt(part) > 255) {
                return false;
            }
        }
        return true;
    }

    // ------------------------------------------------------------- alur kirim

    private void onSendClicked() {
        if (selectedPeer == null) {
            toast("Pilih perangkat tujuan terlebih dahulu.");
            return;
        }
        if (!hasSendContent()) {
            if (textMode) {
                toast("Tulis teks terlebih dahulu.");
                textEdit.requestFocus();
            } else {
                chooseFiles();
            }
            return;
        }
        Peer peer = selectedPeer;
        if (peer.token != null) {
            dispatchSend(peer, peer.token, 1);
        } else if (peer.isPrivate) {
            showPinDialog(null);
        } else {
            // Mode terbuka: tanpa PIN, langsung kirim.
            dispatchSend(peer, OPEN_TOKEN, 0);
        }
    }

    /** Kirim sesuai mode File/Teks yang sedang aktif. */
    private void dispatchSend(Peer peer, String token, int mode) {
        if (textMode) {
            String value = textEdit != null ? textEdit.getText().toString() : "";
            if (value.trim().isEmpty()) {
                toast("Tulis teks terlebih dahulu.");
                return;
            }
            if (value.length() > 20000) {
                toast("Teks melebihi batas 20.000 karakter.");
                return;
            }
            startSendText(peer, token, mode, value);
        } else {
            if (selectedItems == null || selectedItems.isEmpty()) {
                chooseFiles();
                return;
            }
            startSend(peer, new ArrayList<>(selectedItems), token, mode);
        }
    }

    /** Dialog PIN modern; juga menawarkan pindai kode QR sebagai jalan pintas. */
    private void showPinDialog(String errorMessage) {
        if (selectedPeer == null || !hasSendContent()) {
            return;
        }
        final Peer peer = selectedPeer;
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setGravity(Gravity.CENTER_HORIZONTAL);
        content.setPadding(dp(24), dp(24), dp(24), dp(10));
        FrameLayout avatar = avatarView(peer.name, 64, 27f);
        LinearLayout.LayoutParams avatarLp = new LinearLayout.LayoutParams(dp(64), dp(64));
        avatarLp.gravity = Gravity.CENTER_HORIZONTAL;
        avatar.setLayoutParams(avatarLp);
        content.addView(avatar);
        TextView title = text(peer.name + " menggunakan Mode Privat",
                19f, COLOR_TEXT, true);
        title.setGravity(Gravity.CENTER);
        content.addView(title, matchWrap(14));
        TextView message = text(errorMessage != null ? errorMessage
                        : "Masukkan PIN 6 digit yang tampil di perangkat tujuan, "
                        + "atau pindai kode QR-nya.",
                14f, errorMessage != null ? COLOR_DANGER : COLOR_MUTED, false);
        message.setGravity(Gravity.CENTER);
        content.addView(message, matchWrap(6));
        final EditText input = styledEdit("••••••", true);
        LinearLayout.LayoutParams inputLp = matchWrap(18);
        inputLp.leftMargin = dp(24);
        inputLp.rightMargin = dp(24);
        content.addView(input, inputLp);

        AlertDialog dialog = themedDialog()
                .setView(content)
                .setPositiveButton("Kirim", null)
                .setNeutralButton("▣ Pindai Kode QR", null)
                .setNegativeButton("Batal", null)
                .create();
        dialog.setOnShowListener(d -> {
            styleDialogWindow(dialog);
            if (dialog.getWindow() != null) {
                dialog.getWindow().setSoftInputMode(
                        WindowManager.LayoutParams.SOFT_INPUT_STATE_VISIBLE);
            }
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setTextColor(COLOR_BLUE);
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL)
                    .setTypeface(Typeface.DEFAULT_BOLD);
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
                String pin = input.getText().toString().trim();
                boolean allDigits = pin.length() == 6;
                for (int i = 0; allDigits && i < pin.length(); i++) {
                    allDigits = Character.isDigit(pin.charAt(i));
                }
                if (!allDigits) {
                    toast("PIN harus terdiri dari tepat 6 digit angka.");
                    return;
                }
                dialog.dismiss();
                dispatchSend(peer, pin, 1);
            });
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v -> {
                dialog.dismiss();
                requestScan(true);
            });
        });
        dialog.show();
        input.requestFocus();
    }

    private void startSend(final Peer peer, final List<SelectedItem> items,
                           final String token, final int mode) {
        if (!transferBusy.compareAndSet(false, true)) {
            toast("Transfer lain sedang berlangsung.");
            return;
        }
        cancelRequested = false;
        final String summary = selectedSummary != null
                ? selectedSummary : items.size() + " file";
        final List<String> historyUris = new ArrayList<>();
        for (SelectedItem item : items) {
            if (item.uri != null) {
                historyUris.add(item.uri.toString());
            }
        }
        updateSendButton();
        showTransferUi("Mengirim ke " + peer.name + "…", peer.name);
        new Thread(() -> {
            try {
                long total = sendFiles(peer, items, token, mode);
                // Token QR/PIN penerima berotasi setelah sukses.
                peer.token = null;
                // ZIP temp folder selesai dipakai: bersihkan + kosongkan pilihan.
                deleteTempZips(items);
                if (selectedItems != null && selectedItems.containsAll(items)) {
                    selectedItems = null;
                    selectedSummary = null;
                }
                runOnUiThread(() -> {
                    updateFileCard();
                    renderPeers();
                    haptic(getWindow().getDecorView(),
                            Build.VERSION.SDK_INT >= 30
                                    ? HapticFeedbackConstants.CONFIRM
                                    : HapticFeedbackConstants.CLOCK_TICK);
                });
                addHistory("out", summary, peer.name, total, "Berhasil",
                        "file", historyUris, null);
                setStatus("File berhasil terkirim ke " + peer.name + ".");
                showSuccessOverlay("Terkirim",
                        summary + "\nke " + peer.name);
            } catch (Exception e) {
                int kind = e instanceof TransferException
                        ? ((TransferException) e).kind
                        : TransferException.KIND_NONE;
                boolean retryableCode = kind == TransferException.KIND_WRONG_CODE
                        || kind == TransferException.KIND_NEED_CODE;
                if (cancelRequested) {
                    addHistory("out", summary, peer.name, 0L, "Dibatalkan",
                            "file", historyUris, null);
                    setStatus("Pengiriman telah dibatalkan.");
                } else {
                    if (kind == TransferException.KIND_NONE
                            || kind == TransferException.KIND_BUSY) {
                        addHistory("out", summary, peer.name, 0L, "Gagal",
                                "file", historyUris, null);
                    }
                    handleSendError(peer, e);
                }
                if (!retryableCode) {
                    // Selesai/gagal/batal final: ZIP temp dibersihkan. Untuk
                    // PIN salah / perlu kode, ZIP dipertahankan agar dialog
                    // PIN bisa langsung mencoba lagi tanpa kompres ulang;
                    // tetap dibersihkan saat pilihan diganti/activity selesai.
                    deleteTempZips(items);
                    if (selectedItems != null
                            && items.stream().anyMatch(item -> item.tempZip)) {
                        List<SelectedItem> remaining = new ArrayList<>();
                        for (SelectedItem item : selectedItems) {
                            if (!item.tempZip) {
                                remaining.add(item);
                            }
                        }
                        selectedItems = remaining.isEmpty() ? null : remaining;
                        selectedSummary = selectedItems != null
                                ? summarizeItems(selectedItems) : null;
                        runOnUiThread(() -> {
                            updateFileCard();
                            updateSendButton();
                        });
                    }
                }
            } finally {
                activeSocket = null;
                transferBusy.set(false);
                hideTransferUi();
                runOnUiThread(this::updateSendButton);
            }
        }, "satset-send").start();
    }

    private void startSendText(final Peer peer, final String token,
                               final int mode, final String value) {
        if (!transferBusy.compareAndSet(false, true)) {
            toast("Transfer lain sedang berlangsung.");
            return;
        }
        cancelRequested = false;
        String preview = value.trim().replaceAll("\\s+", " ");
        final String summary = "Teks: " + (preview.length() > 60
                ? preview.substring(0, 60) + "…" : preview);
        updateSendButton();
        showTransferUi("Mengirim teks ke " + peer.name + "…", peer.name);
        new Thread(() -> {
            try {
                sendText(peer, token, mode, value);
                peer.token = null;
                runOnUiThread(() -> {
                    if (textEdit != null) {
                        textEdit.setText("");
                    }
                    renderPeers();
                    haptic(getWindow().getDecorView(),
                            Build.VERSION.SDK_INT >= 30
                                    ? HapticFeedbackConstants.CONFIRM
                                    : HapticFeedbackConstants.CLOCK_TICK);
                });
                addHistory("out", summary, peer.name,
                        value.getBytes(StandardCharsets.UTF_8).length, "Berhasil",
                        "text", null, value);
                setStatus("Teks berhasil terkirim ke " + peer.name + ".");
                showSuccessOverlay("Teks Terkirim", "ke " + peer.name);
            } catch (Exception e) {
                if (cancelRequested) {
                    addHistory("out", summary, peer.name, 0L, "Dibatalkan",
                            "text", null, value);
                    setStatus("Pengiriman teks telah dibatalkan.");
                } else {
                    int kind = e instanceof TransferException
                            ? ((TransferException) e).kind
                            : TransferException.KIND_NONE;
                    if (kind == TransferException.KIND_NONE
                            || kind == TransferException.KIND_BUSY) {
                        addHistory("out", summary, peer.name, 0L, "Gagal",
                                "text", null, value);
                    }
                    handleSendError(peer, e);
                }
            } finally {
                activeSocket = null;
                transferBusy.set(false);
                hideTransferUi();
                runOnUiThread(this::updateSendButton);
            }
        }, "satset-send-text").start();
    }

    /** Kirim teks v3: manifest kind:"text", setelah 'A' langsung 'Q'. */
    private void sendText(Peer peer, String token, int mode, String value)
            throws Exception {
        setTransferLine("Menghubungi " + peer.name + "…",
                "Menyiapkan koneksi terenkripsi…");
        Socket socket = new Socket();
        activeSocket = socket;
        try {
            socket.setTcpNoDelay(true);
            try {
                socket.setSendBufferSize(1024 * 1024);
                socket.setReceiveBufferSize(1024 * 1024);
            } catch (Exception ignored) {
                // Buffer besar hanya optimasi.
            }
            bindSocketToPeerNetwork(socket, peer.ip);
            socket.connect(new InetSocketAddress(peer.ip, peer.port), 10000);
            socket.setSoTimeout(30000);
            SecureChannel channel = exchangeHandshakeSender(socket, mode, token);

            JSONObject manifest = new JSONObject();
            manifest.put("sender", deviceName());
            manifest.put("kind", "text");
            manifest.put("text", value);
            manifest.put("files", new JSONArray());
            manifest.put("total", 0);
            byte[] manifestBytes = manifest.toString().getBytes(StandardCharsets.UTF_8);
            if (manifestBytes.length + 1 > 64 * 1024) {
                throw new TransferException("Teks terlalu panjang untuk sekali kirim.");
            }
            channel.writeFrame(frameBytes('M', manifestBytes));

            setTransferLine("Menunggu persetujuan " + peer.name + "…",
                    "Permintaan perlu disetujui di perangkat tujuan.");
            runOnUiThread(() -> progressCircle.setFraction(0.35f));
            socket.setSoTimeout(180000);
            byte[] first = channel.readFirstFrame();
            if (first.length == 1 && first[0] == (byte) 'P') {
                throw new TransferException("PIN atau kode QR salah.",
                        TransferException.KIND_WRONG_CODE);
            }
            if (first.length == 1 && first[0] == (byte) 'B') {
                throw new TransferException(
                        "Perangkat tujuan sedang sibuk. Coba lagi beberapa saat lagi.",
                        TransferException.KIND_BUSY);
            }
            if (first.length == 1 && first[0] == (byte) 'K') {
                throw new TransferException("Perangkat tujuan menggunakan Mode Privat.",
                        TransferException.KIND_NEED_CODE);
            }
            if (first.length >= 1 && first[0] == (byte) 'R') {
                String reason = first.length > 1
                        ? new String(first, 1, first.length - 1, StandardCharsets.UTF_8) : "";
                throw new TransferException("Pengiriman teks ditolak oleh penerima."
                        + (reason.isEmpty() ? "" : " (" + reason + ")"));
            }
            if (first.length != 1 || first[0] != (byte) 'A') {
                throw new TransferException("Respons perangkat tujuan tidak dikenal.");
            }
            runOnUiThread(() -> progressCircle.setFraction(1f));
            channel.writeFrame(new byte[]{(byte) 'Q'});
        } finally {
            closeQuietly(socket);
        }
    }

    private void handleSendError(final Peer peer, Exception e) {
        int kind = e instanceof TransferException
                ? ((TransferException) e).kind : TransferException.KIND_NONE;
        String message = friendlyMessage(e, "Pengiriman gagal. Periksa jaringan Wi-Fi atau hotspot, lalu coba lagi.");
        setStatus(message);
        runOnUiThread(() -> {
            if (isFinishing() || isDestroyed()) {
                return;
            }
            if (kind == TransferException.KIND_NEED_CODE) {
                // Ternyata Private (discovery basi / IP manual): minta kode.
                peer.isPrivate = true;
                peer.token = null;
                renderPeers();
                showPinDialog("Perangkat tujuan menggunakan Mode Privat. "
                        + "Masukkan PIN atau pindai kode QR-nya.");
            } else if (kind == TransferException.KIND_WRONG_CODE) {
                boolean wasQr = peer.token != null;
                peer.token = null;
                peer.isPrivate = true;
                renderPeers();
                showPinDialog(wasQr
                        ? "Kode QR sudah tidak berlaku dan mungkin telah diganti. "
                        + "Pindai ulang atau masukkan PIN terbaru."
                        : "PIN salah. Periksa PIN terbaru yang tampil di perangkat tujuan.");
            } else {
                AlertDialog errorDialog = themedDialog()
                        .setTitle("Pengiriman Gagal")
                        .setMessage(message)
                        .setPositiveButton("Coba Lagi", (d, which) -> onSendClicked())
                        .setNegativeButton("Tutup", null)
                        .create();
                errorDialog.setOnShowListener(d -> styleDialogWindow(errorDialog));
                errorDialog.show();
            }
        });
    }

    private long sendFiles(Peer peer, List<SelectedItem> items, String token, int mode)
            throws Exception {
        // 1) Metadata + SHA-256 streaming sebelum konek.
        List<FileMeta> metas = new ArrayList<>();
        long total = 0L;
        for (SelectedItem item : items) {
            if (cancelRequested) {
                throw new TransferException("Dibatalkan.");
            }
            FileMeta meta = prepareMeta(item);
            total += meta.size;
            if (total > MAX_TOTAL_SIZE) {
                throw new TransferException("Total ukuran kiriman melebihi batas 32 GiB.");
            }
            metas.add(meta);
        }

        // 2) Konek + handshake ECDH v2; token hanya masuk KDF lokal.
        setTransferLine("Menghubungi " + peer.name + "…",
                "Menyiapkan koneksi terenkripsi…");
        Socket socket = new Socket();
        activeSocket = socket;
        try {
            socket.setTcpNoDelay(true);
            try {
                socket.setSendBufferSize(1024 * 1024);
                socket.setReceiveBufferSize(1024 * 1024);
            } catch (Exception ignored) {
                // Buffer besar hanya optimasi.
            }
            bindSocketToPeerNetwork(socket, peer.ip);
            socket.connect(new InetSocketAddress(peer.ip, peer.port), 10000);
            socket.setSoTimeout(30000);

            SecureChannel channel = exchangeHandshakeSender(socket, mode, token);

            // 3) Manifest terenkripsi.
            JSONObject manifest = new JSONObject();
            manifest.put("sender", deviceName());
            manifest.put("kind", "files");
            JSONArray files = new JSONArray();
            for (FileMeta meta : metas) {
                JSONObject entry = new JSONObject();
                entry.put("name", meta.name);
                entry.put("size", meta.size);
                entry.put("sha256", meta.sha256);
                files.put(entry);
            }
            manifest.put("files", files);
            manifest.put("total", total);
            channel.writeFrame(frameBytes('M',
                    manifest.toString().getBytes(StandardCharsets.UTF_8)));

            // 4) Balasan pertama: plaintext 'P'/'B'/'K' atau terenkripsi 'A'/'R'.
            setTransferLine("Menunggu persetujuan " + peer.name + "…",
                    "Permintaan perlu disetujui di perangkat tujuan.");
            socket.setSoTimeout(180000);
            byte[] first = channel.readFirstFrame();
            if (first.length == 1 && first[0] == (byte) 'P') {
                throw new TransferException("PIN atau kode QR salah.",
                        TransferException.KIND_WRONG_CODE);
            }
            if (first.length == 1 && first[0] == (byte) 'B') {
                throw new TransferException(
                        "Perangkat tujuan sedang menerima kiriman lain. "
                                + "Coba lagi beberapa saat lagi.",
                        TransferException.KIND_BUSY);
            }
            if (first.length == 1 && first[0] == (byte) 'K') {
                throw new TransferException("Perangkat tujuan menggunakan Mode Privat.",
                        TransferException.KIND_NEED_CODE);
            }
            if (first.length >= 1 && first[0] == (byte) 'R') {
                String reason = first.length > 1
                        ? new String(first, 1, first.length - 1, StandardCharsets.UTF_8) : "";
                throw new TransferException("Pengiriman ditolak oleh penerima."
                        + (reason.isEmpty() ? "" : " (" + reason + ")"));
            }
            if (first.length != 1 || first[0] != (byte) 'A') {
                throw new TransferException("Respons perangkat tujuan tidak dikenal.");
            }
            socket.setSoTimeout(120000);
            runOnUiThread(() -> transferTitleView.setText("Mengirim ke " + peer.name + "…"));

            // 5) Per file: H, D..., F, tunggu O.
            long doneTotal = 0L;
            long startMillis = System.currentTimeMillis();
            byte[] frame = new byte[1 + CHUNK];
            frame[0] = (byte) 'D';
            for (int i = 0; i < metas.size(); i++) {
                FileMeta meta = metas.get(i);
                JSONObject header = new JSONObject();
                header.put("i", i);
                header.put("name", meta.name);
                header.put("size", meta.size);
                header.put("sha256", meta.sha256);
                channel.writeFrame(frameBytes('H',
                        header.toString().getBytes(StandardCharsets.UTF_8)));

                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                long remaining = meta.size;
                InputStream in = openMetaStream(meta);
                if (in == null) {
                    throw new TransferException("File " + meta.name + " tidak dapat dibaca.");
                }
                try {
                    while (remaining > 0) {
                        if (cancelRequested) {
                            throw new TransferException("Dibatalkan.");
                        }
                        int want = (int) Math.min(CHUNK, remaining);
                        int got = readUpTo(in, frame, 1, want);
                        if (got <= 0) {
                            throw new TransferException("File " + meta.name
                                    + " berubah atau tidak terbaca utuh saat dikirim.");
                        }
                        digest.update(frame, 1, got);
                        channel.writeFrame(frame, 1 + got);
                        remaining -= got;
                        doneTotal += got;
                        updateProgress(meta.name, doneTotal, total, startMillis);
                    }
                    if (in.read() != -1) {
                        throw new TransferException("File " + meta.name
                                + " berubah ukuran saat dikirim. Coba kirim kembali.");
                    }
                } finally {
                    closeQuietly(in);
                }
                if (!meta.sha256.equals(hex(digest.digest()))) {
                    throw new TransferException("File " + meta.name
                            + " berubah saat dikirim. Coba kirim kembali.");
                }
                channel.writeFrame(("F" + meta.sha256).getBytes(StandardCharsets.US_ASCII));

                byte[] reply = channel.readFrame();
                if (reply.length >= 1 && reply[0] == (byte) 'E') {
                    String reason = reply.length > 1
                            ? new String(reply, 1, reply.length - 1, StandardCharsets.UTF_8)
                            : "kesalahan tidak dikenal";
                    throw new TransferException("Penerima melaporkan kendala: " + reason);
                }
                if (reply.length != 1 || reply[0] != (byte) 'O') {
                    throw new TransferException("Konfirmasi dari penerima tidak dikenal.");
                }
                updateProgress(meta.name, doneTotal, total, startMillis);
            }

            channel.writeFrame(new byte[]{(byte) 'Q'});
            return total;
        } finally {
            closeQuietly(socket);
        }
    }

    private InputStream openMetaStream(FileMeta meta) throws IOException {
        if (meta.file != null) {
            return new BufferedInputStream(new FileInputStream(meta.file), CHUNK);
        }
        InputStream in = getContentResolver().openInputStream(meta.uri);
        return in != null ? new BufferedInputStream(in, CHUNK) : null;
    }

    /** Nama + ukuran + SHA-256 satu item (Uri/File), streaming tanpa muat RAM. */
    private FileMeta prepareMeta(SelectedItem item) throws Exception {
        String displayName = item.displayName;
        if (item.uri != null && (displayName == null || displayName.trim().isEmpty())) {
            Cursor cursor = null;
            try {
                cursor = getContentResolver().query(item.uri,
                        new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE},
                        null, null, null);
                if (cursor != null && cursor.moveToFirst()) {
                    int nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                    if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                        displayName = cursor.getString(nameIdx);
                    }
                }
            } catch (Exception ignored) {
                // Fallback nama di bawah.
            } finally {
                if (cursor != null) {
                    cursor.close();
                }
            }
            if (displayName == null || displayName.trim().isEmpty()) {
                String segment = item.uri.getLastPathSegment();
                displayName = segment != null ? segment : "file";
            }
        }
        if (displayName == null || displayName.trim().isEmpty()) {
            displayName = item.file != null ? item.file.getName() : "file";
        }

        FileMeta meta = new FileMeta();
        meta.uri = item.uri;
        meta.file = item.file;
        meta.name = sanitizeFileName(displayName);
        setTransferLine("Menyiapkan " + meta.name + "…",
                "Memverifikasi keutuhan file dengan sidik jari SHA-256.");

        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        long count = 0L;
        InputStream in = openMetaStream(meta);
        if (in == null) {
            throw new TransferException("File " + meta.name + " tidak dapat dibaca.");
        }
        try {
            byte[] buf = new byte[CHUNK];
            int read;
            while ((read = in.read(buf)) != -1) {
                if (cancelRequested) {
                    throw new TransferException("Dibatalkan.");
                }
                digest.update(buf, 0, read);
                count += read;
                if (count > MAX_FILE_SIZE) {
                    throw new TransferException("File " + meta.name
                            + " melebihi batas ukuran 16 GiB.");
                }
            }
        } finally {
            closeQuietly(in);
        }
        meta.size = count;
        meta.sha256 = hex(digest.digest());
        return meta;
    }

    private static int readUpTo(InputStream in, byte[] buf, int offset, int length)
            throws IOException {
        int total = 0;
        while (total < length) {
            int read = in.read(buf, offset + total, length - total);
            if (read == -1) {
                break;
            }
            total += read;
        }
        return total;
    }

    // ------------------------------------------------- server penerima (UDP+TCP)

    private synchronized void startServersIfNeeded() {
        if (udpThread == null || !udpThread.isAlive()) {
            udpThread = new Thread(this::udpResponderLoop, "satset-udp");
            udpThread.setDaemon(true);
            udpThread.start();
        }
        if (tcpThread == null || !tcpThread.isAlive()) {
            tcpThread = new Thread(this::tcpServerLoop, "satset-tcp");
            tcpThread.setDaemon(true);
            tcpThread.start();
        }
    }

    private void udpResponderLoop() {
        DatagramSocket socket = null;
        try {
            socket = new DatagramSocket(null);
            socket.setReuseAddress(true);
            socket.bind(new InetSocketAddress(UDP_PORT));
            udpSocket = socket;
            byte[] buf = new byte[512];
            while (running) {
                DatagramPacket packet = new DatagramPacket(buf, buf.length);
                try {
                    socket.receive(packet);
                } catch (IOException e) {
                    if (!running || socket.isClosed()) {
                        break;
                    }
                    continue;
                }
                String text = new String(packet.getData(), packet.getOffset(),
                        packet.getLength(), StandardCharsets.US_ASCII).trim();
                if (!"SATSETYOK/2 DISCOVER".equals(text) || packet.getAddress() == null) {
                    continue;
                }
                String reply = "SATSETYOK/2 HERE\t" + deviceName() + "\t" + TCP_PORT
                        + "\t" + (privateMode ? "private" : "open") + "\n";
                byte[] payload = reply.getBytes(StandardCharsets.UTF_8);
                try {
                    socket.send(new DatagramPacket(payload, payload.length,
                            packet.getAddress(), packet.getPort()));
                } catch (IOException ignored) {
                    // Pengirim discovery akan timeout sendiri.
                }
            }
        } catch (IOException e) {
            if (running) {
                setReceiveStatus("Pencarian perangkat otomatis tidak dapat dibuka. "
                        + "Penambahan manual atau pemindaian kode QR tetap dapat dicoba.");
            }
        } finally {
            if (socket != null) {
                socket.close();
            }
            if (udpSocket == socket) {
                udpSocket = null;
            }
        }
    }

    private void tcpServerLoop() {
        ServerSocket server = null;
        try {
            server = new ServerSocket();
            server.setReuseAddress(true);
            server.bind(new InetSocketAddress(TCP_PORT));
            serverSocket = server;
            while (running) {
                Socket client;
                try {
                    client = server.accept();
                } catch (IOException e) {
                    if (!running || server.isClosed()) {
                        break;
                    }
                    continue;
                }
                // Kunci rate-limit hanya berlaku di Mode Privat.
                if (privateMode && System.currentTimeMillis() < lockUntilMillis) {
                    rejectPlainBeforeHandshake(client, (byte) 'B');
                    continue;
                }
                if (connectionThreads.incrementAndGet() > 8) {
                    connectionThreads.decrementAndGet();
                    rejectPlainBeforeHandshake(client, (byte) 'B');
                    continue;
                }
                Thread handler = new Thread(() -> {
                    try {
                        handleConnection(client);
                    } finally {
                        connectionThreads.decrementAndGet();
                    }
                }, "satset-conn");
                handler.setDaemon(true);
                handler.start();
            }
        } catch (IOException e) {
            if (running) {
                setReceiveStatus("Penerimaan tidak dapat dibuka karena sedang digunakan "
                        + "aplikasi lain. Tutup aplikasi tersebut, lalu buka kembali SatSet Yok.");
            }
        } finally {
            closeQuietly(server);
            if (serverSocket == server) {
                serverSocket = null;
            }
        }
    }

    /**
     * Tolak sebelum handshake dengan satu byte plaintext ('B'), lalu kuras
     * hello pengirim agar close() tidak memicu RST yang membuang byte itu.
     */
    private void rejectPlainBeforeHandshake(Socket socket, byte value) {
        try {
            socket.setTcpNoDelay(true);
            OutputStream out = socket.getOutputStream();
            out.write(value);
            out.flush();
            socket.shutdownOutput();
            socket.setSoTimeout(600);
            InputStream in = socket.getInputStream();
            byte[] drain = new byte[8192];
            int drained = 0;
            int read;
            while (drained <= MAX_FRAME && (read = in.read(drain)) != -1) {
                drained += read;
            }
        } catch (IOException ignored) {
            // Timeout/EOF saat menguras itu normal.
        } finally {
            closeQuietly(socket);
        }
    }

    /** Balas plaintext setelah handshake ('B'/'K') + kuras sisa kiriman pengirim. */
    private void rejectPlainAfterHandshake(Socket socket, SecureChannel channel, byte value) {
        try {
            channel.writePlainByte(value);
            socket.shutdownOutput();
            socket.setSoTimeout(2000);
            byte[] drain = new byte[8192];
            int drained = 0;
            int read;
            while (drained <= MAX_FRAME && (read = channel.in.read(drain)) != -1) {
                drained += read;
            }
        } catch (IOException ignored) {
            // Timeout/EOF saat menguras itu normal.
        }
    }

    private void handleConnection(Socket socket) {
        boolean acquired = transferBusy.compareAndSet(false, true);
        boolean acceptedSent = false;
        boolean batchIdentified = false;
        SecureChannel channel = null;
        // Snapshot mode/kode saat koneksi masuk: rotasi di tengah jalan tidak
        // menggagalkan pengirim sah yang baru saja membaca PIN/QR.
        final boolean privateSnapshot = privateMode;
        final String pinSnapshot = currentPin;
        final String tokenSnapshot = qrToken;
        try {
            socket.setTcpNoDelay(true);
            try {
                socket.setSendBufferSize(1024 * 1024);
                socket.setReceiveBufferSize(1024 * 1024);
            } catch (Exception ignored) {
                // Optimasi saja.
            }
            socket.setSoTimeout(30000);

            channel = exchangeHandshakeReceiver(socket, privateSnapshot);

            if (!acquired) {
                rejectPlainAfterHandshake(socket, channel, (byte) 'B');
                return;
            }
            cancelRequested = false;
            activeSocket = socket;

            if (privateSnapshot && channel.senderMode == 0) {
                // Private tapi pengirim tanpa kode: 'K', bukan kegagalan PIN.
                rejectPlainAfterHandshake(socket, channel, (byte) 'K');
                return;
            }

            // Manifest: coba kandidat token sesuai mode. Kandidat pertama yang
            // berhasil mendekripsi menjadi kunci sesi.
            List<String> candidates = privateSnapshot
                    ? Arrays.asList(pinSnapshot, tokenSnapshot)
                    : Arrays.asList(OPEN_TOKEN, pinSnapshot);
            byte[] manifestCipher = channel.readRawFrame();
            byte[] manifestPlain = channel.tryDecryptManifest(manifestCipher, candidates);
            if (manifestPlain == null) {
                try {
                    channel.writePlainByte((byte) 'P');
                } catch (IOException ignored) {
                    // Pengirim sudah pergi.
                }
                if (privateSnapshot) {
                    onFailedAttempt();
                }
                return;
            }
            failedAttempts.set(0);

            if (manifestPlain.length < 2 || manifestPlain[0] != (byte) 'M') {
                channel.writeFrame(frameBytes('R',
                        "Data kiriman tidak valid.".getBytes(StandardCharsets.UTF_8)));
                return;
            }

            String senderName;
            List<ManifestEntry> entries;
            long total;
            String textPayload = null;
            try {
                JSONObject manifest = new JSONObject(new String(
                        manifestPlain, 1, manifestPlain.length - 1, StandardCharsets.UTF_8));
                senderName = sanitizeDeviceName(manifest.optString("sender", "Perangkat"));
                if (senderName.isEmpty()) {
                    senderName = "Perangkat";
                }
                String kind = manifest.optString("kind", "files");
                if ("text".equals(kind)) {
                    if (manifestCipher.length > 64 * 1024) {
                        throw new TransferException("Teks melebihi batas ukuran yang diizinkan.");
                    }
                    textPayload = manifest.optString("text", "");
                    if (textPayload.length() < 1 || textPayload.length() > 20000) {
                        throw new TransferException("Panjang teks tidak valid.");
                    }
                    JSONArray textFiles = manifest.optJSONArray("files");
                    if (textFiles != null && textFiles.length() > 0) {
                        throw new TransferException("Data teks yang diterima tidak valid.");
                    }
                    entries = new ArrayList<>();
                    total = 0L;
                } else if ("files".equals(kind)) {
                JSONArray files = manifest.getJSONArray("files");
                if (files.length() < 1 || files.length() > MAX_FILES) {
                    throw new TransferException("Jumlah file yang diterima tidak valid.");
                }
                entries = new ArrayList<>();
                long sum = 0L;
                for (int i = 0; i < files.length(); i++) {
                    JSONObject item = files.getJSONObject(i);
                    ManifestEntry entry = new ManifestEntry();
                    entry.name = sanitizeFileName(item.getString("name"));
                    entry.size = item.getLong("size");
                    entry.sha256 = item.getString("sha256").toLowerCase(Locale.US);
                    if (entry.size < 0 || entry.size > MAX_FILE_SIZE
                            || !isHex64(entry.sha256)) {
                        throw new TransferException("Data file yang diterima tidak valid.");
                    }
                    sum += entry.size;
                    if (sum > MAX_TOTAL_SIZE) {
                        throw new TransferException("Total ukuran kiriman melebihi batas 32 GiB.");
                    }
                    entries.add(entry);
                }
                total = manifest.getLong("total");
                if (total != sum) {
                    throw new TransferException("Total ukuran kiriman tidak sesuai.");
                }
                } else {
                    throw new TransferException("Jenis kiriman tidak dikenal.");
                }
            } catch (JSONException | TransferException invalid) {
                String reason = invalid instanceof TransferException
                        ? invalid.getMessage() : "Data kiriman tidak valid.";
                channel.writeFrame(frameBytes('R', reason.getBytes(StandardCharsets.UTF_8)));
                return;
            }

            batchIdentified = true;

            if (textPayload != null) {
                setReceiveStatus(senderName + " ingin mengirim teks ("
                        + textPayload.length() + " karakter).");
                int textDecision = requestTextApproval(senderName, textPayload);
                if (textDecision != 1) {
                    String reason = textDecision == -1
                            ? "Waktu persetujuan telah berakhir." : "Ditolak oleh penerima.";
                    try {
                        channel.writeFrame(frameBytes('R',
                                reason.getBytes(StandardCharsets.UTF_8)));
                    } catch (IOException ignored) {
                        // Pengirim sudah pergi.
                    }
                    setReceiveStatus("Permintaan teks dari " + senderName + " "
                            + (textDecision == -1 ? "kedaluwarsa." : "ditolak."));
                    return;
                }
                channel.writeFrame(new byte[]{(byte) 'A'});
                acceptedSent = true;
                try {
                    socket.setSoTimeout(15000);
                    channel.readFrame(); // 'Q' penutup dari pengirim teks.
                } catch (Exception ignored) {
                    // Teks sudah diterima utuh di manifest terenkripsi.
                }
                final String receivedText = textPayload;
                runOnUiThread(() -> {
                    ClipboardManager clipboard = (ClipboardManager)
                            getSystemService(Context.CLIPBOARD_SERVICE);
                    if (clipboard != null) {
                        clipboard.setPrimaryClip(
                                ClipData.newPlainText("SatSet Yok", receivedText));
                    }
                    haptic(getWindow().getDecorView(),
                            Build.VERSION.SDK_INT >= 30
                                    ? HapticFeedbackConstants.CONFIRM
                                    : HapticFeedbackConstants.CLOCK_TICK);
                });
                String preview = receivedText.trim().replaceAll("\\s+", " ");
                addHistory("in", "Teks: " + (preview.length() > 60
                                ? preview.substring(0, 60) + "…" : preview),
                        senderName,
                        receivedText.getBytes(StandardCharsets.UTF_8).length,
                        "Berhasil", "text", null, receivedText);
                rotateCodes();
                setStatus("Teks dari " + senderName
                        + " telah diterima dan disalin ke clipboard.");
                showSuccessOverlay("Teks Diterima",
                        "dari " + senderName + " • telah disalin ke clipboard");
                return;
            }

            // Persetujuan eksplisit pengguna untuk setiap batch, kedua mode.
            setReceiveStatus(senderName + " ingin mengirim " + entries.size()
                    + " file (" + formatSize(total) + ").");
            int decision = requestApproval(senderName, entries, total);
            if (decision != 1) {
                String reason = decision == -1
                        ? "Waktu persetujuan telah berakhir." : "Ditolak oleh penerima.";
                try {
                    channel.writeFrame(frameBytes('R',
                            reason.getBytes(StandardCharsets.UTF_8)));
                } catch (IOException ignored) {
                    // Pengirim sudah pergi.
                }
                setReceiveStatus("Permintaan dari " + senderName + " "
                        + (decision == -1 ? "kedaluwarsa." : "ditolak."));
                return;
            }

            channel.writeFrame(new byte[]{(byte) 'A'});
            acceptedSent = true;
            socket.setSoTimeout(120000);
            showTransferUi("Menerima dari " + senderName + "…", senderName);
            setStatus("Menerima dari " + senderName + "…");

            long doneTotal = 0L;
            long startMillis = System.currentTimeMillis();
            List<String> receivedUris = new ArrayList<>();
            for (int i = 0; i < entries.size(); i++) {
                ManifestEntry entry = entries.get(i);

                byte[] headerPlain = channel.readFrame();
                if (headerPlain.length < 2 || headerPlain[0] != (byte) 'H') {
                    throw new TransferException("Data file yang diterima tidak valid.");
                }
                JSONObject header = new JSONObject(new String(
                        headerPlain, 1, headerPlain.length - 1, StandardCharsets.UTF_8));
                if (header.getInt("i") != i
                        || !entry.name.equals(sanitizeFileName(header.getString("name")))
                        || header.getLong("size") != entry.size
                        || !entry.sha256.equals(
                                header.getString("sha256").toLowerCase(Locale.US))) {
                    throw new TransferException("Data file tidak sesuai dengan daftar kiriman.");
                }

                String uniqueName = uniqueDisplayName(entry.name);
                Uri outUri = insertDownload(uniqueName);
                boolean verified = false;
                try {
                    MessageDigest digest = MessageDigest.getInstance("SHA-256");
                    long remaining = entry.size;
                    OutputStream out = getContentResolver().openOutputStream(outUri, "w");
                    if (out == null) {
                        throw new TransferException("File tidak dapat ditulis ke folder unduhan.");
                    }
                    try (BufferedOutputStream buffered =
                                 new BufferedOutputStream(out, CHUNK)) {
                        while (remaining > 0) {
                            byte[] dataFrame = channel.readFrame();
                            if (dataFrame.length < 1 || dataFrame[0] != (byte) 'D') {
                                throw new TransferException("Data yang diterima tidak valid.");
                            }
                            int payload = dataFrame.length - 1;
                            if (payload > CHUNK || payload > remaining) {
                                throw new TransferException("Ukuran data melebihi daftar kiriman.");
                            }
                            buffered.write(dataFrame, 1, payload);
                            digest.update(dataFrame, 1, payload);
                            remaining -= payload;
                            doneTotal += payload;
                            updateProgress(uniqueName, doneTotal, total, startMillis);
                        }
                        buffered.flush();
                    }

                    byte[] finish = channel.readFrame();
                    String finishText = new String(finish, StandardCharsets.US_ASCII);
                    String computed = hex(digest.digest());
                    if (!finishText.equals("F" + entry.sha256)
                            || !computed.equals(entry.sha256)) {
                        throw new TransferException(
                                "Keutuhan file " + uniqueName + " tidak terverifikasi. File dibuang demi keamanan.");
                    }

                    ContentValues done = new ContentValues();
                    done.put(MediaStore.MediaColumns.IS_PENDING, 0);
                    if (getContentResolver().update(outUri, done, null, null) < 1) {
                        throw new TransferException(
                                "File " + uniqueName + " gagal diselesaikan.");
                    }
                    verified = true;
                } finally {
                    if (!verified) {
                        deleteQuietly(outUri);
                    }
                }

                receivedUris.add(outUri.toString());
                channel.writeFrame(new byte[]{(byte) 'O'});
                updateProgress(uniqueName, doneTotal, total, startMillis);
            }

            try {
                socket.setSoTimeout(15000);
                channel.readFrame(); // 'Q' penutup; file sudah terverifikasi.
            } catch (Exception ignored) {
                // Pengirim mungkin langsung menutup koneksi.
            }

            String historyTitle = entries.size() == 1
                    ? entries.get(0).name
                    : entries.get(0).name + " +" + (entries.size() - 1) + " lainnya";
            addHistory("in", historyTitle, senderName, total, "Berhasil",
                    "file", receivedUris, null);
            runOnUiThread(() -> haptic(getWindow().getDecorView(),
                    Build.VERSION.SDK_INT >= 30
                            ? HapticFeedbackConstants.CONFIRM
                            : HapticFeedbackConstants.CLOCK_TICK));
            rotateCodes();
            setStatus(entries.size() + " file dari " + senderName
                    + " telah diterima dan tersimpan di Download/SatSet Yok.");
            showSuccessOverlay("Diterima",
                    entries.size() + " file dari " + senderName
                            + "\nTersimpan di Download/SatSet Yok");
        } catch (Exception e) {
            if (acquired) {
                if (cancelRequested) {
                    setStatus("Penerimaan telah dibatalkan. File yang belum selesai telah dihapus.");
                } else {
                    String message = friendlyMessage(e,
                            "Penerimaan gagal. File yang belum selesai telah dihapus.");
                    // Kegagalan pra-manifest (scan/garbage LAN) tidak mengotori status.
                    if (batchIdentified) {
                        setStatus(message);
                    }
                    if (channel != null && channel.hasKey() && !socket.isClosed()) {
                        try {
                            String prefix = acceptedSent ? "E" : "R";
                            channel.writeFrame((prefix + message)
                                    .getBytes(StandardCharsets.UTF_8));
                        } catch (Exception ignored) {
                            // Koneksi sudah putus.
                        }
                    }
                }
            }
        } finally {
            closeQuietly(socket);
            if (acquired) {
                if (activeSocket == socket) {
                    activeSocket = null;
                }
                transferBusy.set(false);
                hideTransferUi();
                runOnUiThread(this::updateSendButton);
            }
        }
    }

    /** Rate-limit khusus Mode Privat: 3x kode salah -> kunci 60 detik + rotasi. */
    private void onFailedAttempt() {
        int attempts = failedAttempts.incrementAndGet();
        if (attempts >= 3) {
            failedAttempts.set(0);
            lockUntilMillis = System.currentTimeMillis() + 60000L;
            rotateCodes();
            setReceiveStatus("PIN atau kode QR salah tiga kali. Penerimaan Mode Privat "
                    + "dikunci selama 60 detik dan kode telah diganti.");
        } else {
            setReceiveStatus("Terdapat percobaan masuk dengan PIN atau kode QR yang salah (" + attempts
                    + "/3). Apabila bukan dari perangkat yang dikenal, ketuk \"Ganti Kode\".");
        }
    }

    /** Dialog persetujuan custom. @return 1 terima, 0 tolak, -1 waktu habis. */
    private int requestApproval(final String senderName,
                                final List<ManifestEntry> entries, final long total) {
        final CountDownLatch latch = new CountDownLatch(1);
        final AtomicInteger decision = new AtomicInteger(0);
        final AlertDialog[] dialogHolder = new AlertDialog[1];

        runOnUiThread(() -> {
            if (isFinishing() || isDestroyed()) {
                latch.countDown();
                return;
            }
            if (scanning) {
                closeScanner();
            }
            hideSuccessOverlay(false);
            promptShowing = true;
            haptic(getWindow().getDecorView(), HapticFeedbackConstants.LONG_PRESS);
            selectTab(true);
            LinearLayout content = new LinearLayout(this);
            content.setOrientation(LinearLayout.VERTICAL);
            content.setGravity(Gravity.CENTER_HORIZONTAL);
            content.setPadding(dp(24), dp(26), dp(24), dp(10));
            FrameLayout avatar = avatarView(senderName, 72, 31f);
            LinearLayout.LayoutParams avatarLp =
                    new LinearLayout.LayoutParams(dp(72), dp(72));
            avatarLp.gravity = Gravity.CENTER_HORIZONTAL;
            avatar.setLayoutParams(avatarLp);
            content.addView(avatar);
            TextView title = text(senderName + " ingin mengirim "
                    + entries.size() + " file", 20f, COLOR_TEXT, true);
            title.setGravity(Gravity.CENTER);
            content.addView(title, matchWrap(16));
            TextView sub = text("Total " + formatSize(total)
                    + "\nAkan disimpan ke Download/SatSet Yok dan tidak dibuka secara otomatis.",
                    14f, COLOR_MUTED, false);
            sub.setGravity(Gravity.CENTER);
            content.addView(sub, matchWrap(6));

            LinearLayout fileList = new LinearLayout(this);
            fileList.setOrientation(LinearLayout.VERTICAL);
            fileList.setBackground(rounded(COLOR_SURFACE, 0, 18));
            fileList.setPadding(dp(16), dp(12), dp(16), dp(12));
            int shown = Math.min(5, entries.size());
            for (int i = 0; i < shown; i++) {
                TextView line = text("•  " + entries.get(i).name
                        + "  (" + formatSize(entries.get(i).size) + ")",
                        14f, COLOR_TEXT, false);
                line.setMaxLines(1);
                line.setEllipsize(TextUtils.TruncateAt.MIDDLE);
                fileList.addView(line, matchWrap(i == 0 ? 0 : 5));
            }
            if (entries.size() > shown) {
                fileList.addView(text("…dan " + (entries.size() - shown)
                        + " file lainnya", 14f, COLOR_MUTED, false), matchWrap(5));
            }
            content.addView(fileList, matchWrap(16));

            LinearLayout buttons = new LinearLayout(this);
            buttons.setOrientation(LinearLayout.HORIZONTAL);
            Button reject = pillButton("Tolak", COLOR_SURFACE, COLOR_TEXT, true);
            Button accept = pillButton("Terima", COLOR_TEAL, Color.WHITE, true);
            buttons.addView(reject, new LinearLayout.LayoutParams(0, dp(52), 1f));
            LinearLayout.LayoutParams acceptLp =
                    new LinearLayout.LayoutParams(0, dp(52), 1f);
            acceptLp.leftMargin = dp(12);
            buttons.addView(accept, acceptLp);
            content.addView(buttons, matchWrap(20));

            AlertDialog dialog = themedDialog()
                    .setView(content)
                    .setCancelable(false)
                    .create();
            dialog.setCanceledOnTouchOutside(false);
            reject.setOnClickListener(v -> {
                promptShowing = false;
                decision.set(0);
                dialog.dismiss();
                latch.countDown();
            });
            accept.setOnClickListener(v -> {
                promptShowing = false;
                decision.set(1);
                dialog.dismiss();
                latch.countDown();
            });
            dialogHolder[0] = dialog;
            dialog.show();
            Window window = dialog.getWindow();
            if (window != null) {
                window.setBackgroundDrawable(rounded(COLOR_CARD_SOLID, COLOR_BORDER, 30));
                WindowManager.LayoutParams params = window.getAttributes();
                params.width = (int) (getResources()
                        .getDisplayMetrics().widthPixels * 0.92f);
                window.setAttributes(params);
            }
        });

        try {
            if (!latch.await(180, TimeUnit.SECONDS)) {
                promptShowing = false;
                runOnUiThread(() -> {
                    if (dialogHolder[0] != null) {
                        dialogHolder[0].dismiss();
                    }
                });
                return -1;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return 0;
        }
        return decision.get();
    }


    /** Prompt terima teks dengan pratinjau. @return 1 terima, 0 tolak, -1 habis. */
    private int requestTextApproval(final String senderName, final String textValue) {
        final CountDownLatch latch = new CountDownLatch(1);
        final AtomicInteger decision = new AtomicInteger(0);
        final AlertDialog[] dialogHolder = new AlertDialog[1];

        runOnUiThread(() -> {
            if (isFinishing() || isDestroyed()) {
                latch.countDown();
                return;
            }
            if (scanning) {
                closeScanner();
            }
            hideSuccessOverlay(false);
            promptShowing = true;
            haptic(getWindow().getDecorView(), HapticFeedbackConstants.LONG_PRESS);
            selectTab(true);
            LinearLayout content = new LinearLayout(this);
            content.setOrientation(LinearLayout.VERTICAL);
            content.setGravity(Gravity.CENTER_HORIZONTAL);
            content.setPadding(dp(24), dp(26), dp(24), dp(10));
            FrameLayout avatar = avatarView(senderName, 72, 31f);
            LinearLayout.LayoutParams avatarLp =
                    new LinearLayout.LayoutParams(dp(72), dp(72));
            avatarLp.gravity = Gravity.CENTER_HORIZONTAL;
            avatar.setLayoutParams(avatarLp);
            content.addView(avatar);
            TextView title = text(senderName + " ingin mengirim teks",
                    20f, COLOR_TEXT, true);
            title.setGravity(Gravity.CENTER);
            content.addView(title, matchWrap(16));
            TextView sub = text(textValue.length() + " karakter  •  "
                    + "akan disalin ke clipboard setelah diterima",
                    13.5f, COLOR_MUTED, false);
            sub.setGravity(Gravity.CENTER);
            content.addView(sub, matchWrap(6));

            LinearLayout previewCard = new LinearLayout(this);
            previewCard.setOrientation(LinearLayout.VERTICAL);
            previewCard.setBackground(rounded(COLOR_SURFACE, COLOR_BORDER, 18));
            previewCard.setPadding(dp(16), dp(14), dp(16), dp(14));
            TextView preview = text(textValue, 15f, COLOR_TEXT, false);
            preview.setTextIsSelectable(true);
            ScrollView previewScroll = new ScrollView(this);
            previewScroll.setVerticalScrollBarEnabled(false);
            previewScroll.addView(preview, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT));
            previewCard.addView(previewScroll, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(190)));
            content.addView(previewCard, matchWrap(16));

            LinearLayout buttons = new LinearLayout(this);
            buttons.setOrientation(LinearLayout.HORIZONTAL);
            Button reject = pillButton("Tolak", COLOR_SURFACE, COLOR_TEXT, true);
            Button accept = pillButton("Terima & Salin", COLOR_TEAL, Color.WHITE, true);
            accept.setTextSize(15f);
            buttons.addView(reject, new LinearLayout.LayoutParams(0, dp(52), 1f));
            LinearLayout.LayoutParams acceptLp =
                    new LinearLayout.LayoutParams(0, dp(52), 1f);
            acceptLp.leftMargin = dp(12);
            buttons.addView(accept, acceptLp);
            content.addView(buttons, matchWrap(20));

            AlertDialog dialog = themedDialog()
                    .setView(content)
                    .setCancelable(false)
                    .create();
            dialog.setCanceledOnTouchOutside(false);
            reject.setOnClickListener(v -> {
                promptShowing = false;
                decision.set(0);
                dialog.dismiss();
                latch.countDown();
            });
            accept.setOnClickListener(v -> {
                promptShowing = false;
                decision.set(1);
                dialog.dismiss();
                latch.countDown();
            });
            dialogHolder[0] = dialog;
            dialog.show();
            Window window = dialog.getWindow();
            if (window != null) {
                window.setBackgroundDrawable(rounded(COLOR_CARD_SOLID, COLOR_BORDER, 30));
                WindowManager.LayoutParams params = window.getAttributes();
                params.width = (int) (getResources()
                        .getDisplayMetrics().widthPixels * 0.92f);
                window.setAttributes(params);
            }
        });

        try {
            if (!latch.await(180, TimeUnit.SECONDS)) {
                promptShowing = false;
                runOnUiThread(() -> {
                    if (dialogHolder[0] != null) {
                        dialogHolder[0].dismiss();
                    }
                });
                return -1;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return 0;
        }
        return decision.get();
    }

    // ------------------------------------------------------------- MediaStore

    private Uri insertDownload(String displayName) throws TransferException {
        ContentValues values = new ContentValues();
        values.put(MediaStore.MediaColumns.DISPLAY_NAME, displayName);
        values.put(MediaStore.MediaColumns.MIME_TYPE, guessMimeType(displayName));
        values.put(MediaStore.MediaColumns.RELATIVE_PATH, RELATIVE_PATH);
        values.put(MediaStore.MediaColumns.IS_PENDING, 1);
        Uri uri = getContentResolver().insert(
                MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
        if (uri == null) {
            throw new TransferException("File tidak dapat dibuat di Download/SatSet Yok.");
        }
        return uri;
    }

    private String guessMimeType(String name) {
        int dot = name.lastIndexOf('.');
        if (dot >= 0 && dot < name.length() - 1) {
            String ext = name.substring(dot + 1).toLowerCase(Locale.US);
            String mime = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext);
            if (mime != null) {
                return mime;
            }
        }
        return "application/octet-stream";
    }

    /** Anti-overwrite: cek nama yang sudah ada di Download/SatSet Yok. */
    private String uniqueDisplayName(String sanitizedName) {
        Set<String> existing = new HashSet<>();
        Cursor cursor = null;
        try {
            cursor = getContentResolver().query(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                    new String[]{MediaStore.MediaColumns.DISPLAY_NAME},
                    MediaStore.MediaColumns.RELATIVE_PATH + "=? OR "
                            + MediaStore.MediaColumns.RELATIVE_PATH + " LIKE ?",
                    new String[]{RELATIVE_PATH, RELATIVE_PATH + "/%"},
                    null);
            if (cursor != null) {
                int idx = cursor.getColumnIndex(MediaStore.MediaColumns.DISPLAY_NAME);
                while (idx >= 0 && cursor.moveToNext()) {
                    String name = cursor.getString(idx);
                    if (name != null) {
                        existing.add(name.toLowerCase(Locale.US));
                    }
                }
            }
        } catch (Exception ignored) {
            // MediaStore sendiri juga me-rename saat insert bila bentrok.
        } finally {
            if (cursor != null) {
                cursor.close();
            }
        }
        if (!existing.contains(sanitizedName.toLowerCase(Locale.US))) {
            return sanitizedName;
        }
        String base = sanitizedName;
        String ext = "";
        int dot = sanitizedName.lastIndexOf('.');
        if (dot > 0) {
            base = sanitizedName.substring(0, dot);
            ext = sanitizedName.substring(dot);
        }
        for (int n = 1; ; n++) {
            String suffix = " (" + n + ")";
            String trimmedBase = base;
            int maxBase = 180 - suffix.length() - ext.length();
            if (trimmedBase.length() > maxBase) {
                trimmedBase = trimmedBase.substring(0, Math.max(1, maxBase));
            }
            String candidate = trimmedBase + suffix + ext;
            if (!existing.contains(candidate.toLowerCase(Locale.US))) {
                return candidate;
            }
        }
    }

    private void deleteQuietly(Uri uri) {
        if (uri == null) {
            return;
        }
        try {
            getContentResolver().delete(uri, null, null);
        } catch (Exception ignored) {
            // Entry pending yang gagal hapus tidak tampil sebagai file jadi.
        }
    }

    // ---------------------------------------------------- handshake & kripto

    /**
     * Handshake pengirim v2: kirim SSY2 + mode + pubkey + nonce, baca balasan
     * (termasuk plaintext 'B'/'P'/'K' sebelum handshake), turunkan kunci dari
     * token. Bila penerima ternyata Private tapi kita mode 0, langsung
     * KIND_NEED_CODE tanpa menunggu manifest.
     */
    private SecureChannel exchangeHandshakeSender(Socket socket, int mode, String token)
            throws Exception {
        SecureChannel channel = new SecureChannel(socket, true);
        KeyPair keyPair = generateEcKeyPair();
        byte[] ownPub = publicKeyBytes(keyPair.getPublic());
        byte[] ownNonce = new byte[16];
        secureRandom.nextBytes(ownNonce);
        channel.writeRaw(handshakeBytes(mode, ownPub, ownNonce));

        byte[] peerPub = new byte[65];
        byte[] peerNonce = new byte[16];
        int receiverMode = readHandshakeReply(channel, peerPub, peerNonce);
        if (receiverMode == 1 && mode == 0) {
            throw new TransferException("Perangkat tujuan menggunakan Mode Privat.",
                    TransferException.KIND_NEED_CODE);
        }
        channel.deriveAndSetKey(keyPair, peerPub, token,
                ownNonce, peerNonce, ownPub, peerPub, true);
        return channel;
    }

    /**
     * Handshake penerima v2: baca SSY2 + mode pengirim + pubkey + nonce,
     * balas SSY2 + mode kita + pubkey + nonce. Kunci belum diturunkan;
     * kandidat token dicoba saat frame manifest tiba.
     */
    private SecureChannel exchangeHandshakeReceiver(Socket socket,
                                                    boolean privateSnapshot)
            throws Exception {
        SecureChannel channel = new SecureChannel(socket, false);
        byte[] peerPub = new byte[65];
        byte[] peerNonce = new byte[16];
        channel.senderMode = readHandshake(channel, peerPub, peerNonce);

        KeyPair keyPair = generateEcKeyPair();
        byte[] ownPub = publicKeyBytes(keyPair.getPublic());
        byte[] ownNonce = new byte[16];
        secureRandom.nextBytes(ownNonce);
        channel.writeRaw(handshakeBytes(privateSnapshot ? 1 : 0, ownPub, ownNonce));
        channel.prepareKeyMaterial(keyPair, peerPub,
                peerNonce, ownNonce, peerPub, ownPub);
        return channel;
    }

    private static byte[] handshakeBytes(int mode, byte[] pub, byte[] nonce) {
        byte[] out = new byte[4 + 1 + 65 + 16];
        out[0] = (byte) 'S';
        out[1] = (byte) 'S';
        out[2] = (byte) 'Y';
        out[3] = (byte) '2';
        out[4] = (byte) mode;
        System.arraycopy(pub, 0, out, 5, 65);
        System.arraycopy(nonce, 0, out, 70, 16);
        return out;
    }

    /** Baca handshake pengirim (peran penerima). @return mode byte pengirim. */
    private static int readHandshake(SecureChannel channel, byte[] pubOut, byte[] nonceOut)
            throws IOException {
        byte[] magic = new byte[4];
        readExactly(channel.in, magic, 0, 4);
        if (magic[0] != (byte) 'S' || magic[1] != (byte) 'S'
                || magic[2] != (byte) 'Y' || magic[3] != (byte) '2') {
            throw new TransferException(
                    "Perangkat tujuan bukan SatSet Yok yang kompatibel. Perbarui aplikasi di kedua perangkat.");
        }
        int mode = channel.in.read();
        if (mode != 0 && mode != 1) {
            throw new TransferException("Mode pengiriman tidak valid.");
        }
        readExactly(channel.in, pubOut, 0, 65);
        readExactly(channel.in, nonceOut, 0, 16);
        if (pubOut[0] != 0x04) {
            throw new TransferException("Kunci keamanan perangkat tujuan tidak valid.");
        }
        return mode;
    }

    /** Baca balasan handshake (peran pengirim). @return mode byte penerima. */
    private static int readHandshakeReply(SecureChannel channel, byte[] pubOut,
                                          byte[] nonceOut) throws IOException {
        int first = channel.in.read();
        if (first == -1) {
            throw new EOFException("Koneksi ditutup oleh perangkat tujuan. "
                    + "Aplikasi mungkin telah ditutup atau penerimaan sedang dikunci.");
        }
        if (first == 'B') {
            throw new TransferException(
                    "Perangkat tujuan sedang sibuk. Coba lagi beberapa saat lagi.",
                    TransferException.KIND_BUSY);
        }
        if (first == 'P') {
            throw new TransferException("PIN atau kode QR salah.",
                    TransferException.KIND_WRONG_CODE);
        }
        if (first == 'K') {
            throw new TransferException("Perangkat tujuan menggunakan Mode Privat.",
                    TransferException.KIND_NEED_CODE);
        }
        if (first != 'S') {
            throw new TransferException("Respons perangkat tujuan tidak dikenal.");
        }
        byte[] rest = new byte[3];
        readExactly(channel.in, rest, 0, 3);
        if (rest[0] != (byte) 'S' || rest[1] != (byte) 'Y' || rest[2] != (byte) '2') {
            throw new TransferException(
                    "Perangkat tujuan bukan SatSet Yok yang kompatibel. Perbarui aplikasi di kedua perangkat.");
        }
        int mode = channel.in.read();
        if (mode != 0 && mode != 1) {
            throw new TransferException("Mode penerimaan tidak valid.");
        }
        readExactly(channel.in, pubOut, 0, 65);
        readExactly(channel.in, nonceOut, 0, 16);
        if (pubOut[0] != 0x04) {
            throw new TransferException("Kunci keamanan perangkat tujuan tidak valid.");
        }
        return mode;
    }

    private static KeyPair generateEcKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        return generator.generateKeyPair();
    }

    /** Public key EC -> 65 byte uncompressed 0x04||X||Y (X,Y pad 32 byte). */
    private static byte[] publicKeyBytes(PublicKey key) {
        ECPoint w = ((ECPublicKey) key).getW();
        byte[] out = new byte[65];
        out[0] = 0x04;
        copyPadded32(w.getAffineX(), out, 1);
        copyPadded32(w.getAffineY(), out, 33);
        return out;
    }

    private static void copyPadded32(BigInteger value, byte[] out, int offset) {
        byte[] raw = value.toByteArray();
        int length = Math.min(32, raw.length);
        System.arraycopy(raw, raw.length - length, out, offset + (32 - length), length);
    }

    private static ECParameterSpec ecParameterSpec() throws GeneralSecurityException {
        AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
        params.init(new ECGenParameterSpec("secp256r1"));
        return params.getParameterSpec(ECParameterSpec.class);
    }

    /** Rekonstruksi + validasi titik public key lawan (di dalam field P-256). */
    private static PublicKey parsePublicKey(byte[] pub) throws GeneralSecurityException {
        if (pub.length != 65 || pub[0] != 0x04) {
            throw new GeneralSecurityException("Public key tidak valid");
        }
        byte[] xBytes = new byte[32];
        byte[] yBytes = new byte[32];
        System.arraycopy(pub, 1, xBytes, 0, 32);
        System.arraycopy(pub, 33, yBytes, 0, 32);
        BigInteger x = new BigInteger(1, xBytes);
        BigInteger y = new BigInteger(1, yBytes);
        ECParameterSpec spec = ecParameterSpec();
        BigInteger p = ((ECFieldFp) spec.getCurve().getField()).getP();
        if (x.compareTo(p) >= 0 || y.compareTo(p) >= 0) {
            throw new GeneralSecurityException("Titik EC di luar field");
        }
        BigInteger left = y.modPow(BigInteger.valueOf(2), p);
        BigInteger right = x.modPow(BigInteger.valueOf(3), p)
                .add(spec.getCurve().getA().multiply(x))
                .add(spec.getCurve().getB())
                .mod(p);
        if (!left.equals(right)) {
            throw new GeneralSecurityException("Titik EC tidak di kurva P-256");
        }
        return KeyFactory.getInstance("EC")
                .generatePublic(new ECPublicKeySpec(new ECPoint(x, y), spec));
    }

    /** Shared secret ECDH selalu 32 byte (pad kiri bila provider memangkas nol). */
    private static byte[] normalizeSharedSecret(byte[] secret) {
        if (secret.length == 32) {
            return secret;
        }
        byte[] out = new byte[32];
        int length = Math.min(32, secret.length);
        System.arraycopy(secret, secret.length - length, out, 32 - length, length);
        return out;
    }

    /**
     * Kanal frame AES-256-GCM v2: wire 4-byte BE panjang ciphertext,
     * nonce = arah || 0,0,0 || counter uint64 BE mulai 0 per arah,
     * AAD = "SatSetYok/2" + byte arah.
     */
    private static final class SecureChannel {
        final InputStream in;
        final OutputStream out;
        private final byte sendDir;
        private final byte recvDir;
        int senderMode = 0;
        private SecretKeySpec key = null;
        private long sendCounter = 0L;
        private long recvCounter = 0L;
        // Bahan KDF penerima, dipakai mencoba kandidat token pada manifest.
        private byte[] sharedSecret = null;
        private byte[] nonceSender = null;
        private byte[] nonceReceiver = null;
        private byte[] pubSender = null;
        private byte[] pubReceiver = null;

        SecureChannel(Socket socket, boolean senderRole) throws IOException {
            this.in = new BufferedInputStream(socket.getInputStream(), CHUNK);
            this.out = new BufferedOutputStream(socket.getOutputStream(), CHUNK);
            this.sendDir = (byte) (senderRole ? 'S' : 'R');
            this.recvDir = (byte) (senderRole ? 'R' : 'S');
        }

        boolean hasKey() {
            return key != null;
        }

        /** Pengirim: hitung ECDH lalu kunci sesi dari token pilihannya. */
        void deriveAndSetKey(KeyPair ownKeyPair, byte[] peerPub, String token,
                             byte[] ownNonce, byte[] peerNonce,
                             byte[] ownPub, byte[] peerPubBytes, boolean senderRole)
                throws GeneralSecurityException {
            prepareKeyMaterial(ownKeyPair, peerPub,
                    senderRole ? ownNonce : peerNonce,
                    senderRole ? peerNonce : ownNonce,
                    senderRole ? ownPub : peerPubBytes,
                    senderRole ? peerPubBytes : ownPub);
            this.key = new SecretKeySpec(deriveKeyBytes(token), "AES");
        }

        /** Simpan shared secret + transkrip handshake untuk KDF per kandidat. */
        void prepareKeyMaterial(KeyPair ownKeyPair, byte[] peerPub,
                                byte[] nonceSender, byte[] nonceReceiver,
                                byte[] pubSender, byte[] pubReceiver)
                throws GeneralSecurityException {
            PublicKey peerKey = parsePublicKey(peerPub);
            KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
            agreement.init(ownKeyPair.getPrivate());
            agreement.doPhase(peerKey, true);
            this.sharedSecret = normalizeSharedSecret(agreement.generateSecret());
            this.nonceSender = nonceSender;
            this.nonceReceiver = nonceReceiver;
            this.pubSender = pubSender;
            this.pubReceiver = pubReceiver;
        }

        private byte[] deriveKeyBytes(String token) throws GeneralSecurityException {
            MessageDigest kdf = MessageDigest.getInstance("SHA-256");
            kdf.update(sharedSecret);
            kdf.update(token.getBytes(StandardCharsets.UTF_8));
            kdf.update(nonceSender);
            kdf.update(nonceReceiver);
            kdf.update(pubSender);
            kdf.update(pubReceiver);
            return kdf.digest();
        }

        /**
         * Penerima: coba dekripsi manifest dengan tiap kandidat token.
         * Kandidat pertama yang lolos menjadi kunci sesi (counter terima
         * lanjut dari 1). @return plaintext manifest, atau null bila semua gagal.
         */
        byte[] tryDecryptManifest(byte[] ciphertext, List<String> candidateTokens)
                throws GeneralSecurityException {
            for (String candidate : candidateTokens) {
                SecretKeySpec candidateKey =
                        new SecretKeySpec(deriveKeyBytes(candidate), "AES");
                try {
                    byte[] plain = decrypt(candidateKey, ciphertext, recvCounter);
                    this.key = candidateKey;
                    recvCounter++;
                    return plain;
                } catch (GeneralSecurityException wrongToken) {
                    // Coba kandidat berikutnya.
                }
            }
            return null;
        }

        void writeRaw(byte[] bytes) throws IOException {
            out.write(bytes);
            out.flush();
        }

        void writePlainByte(byte value) throws IOException {
            out.write(value);
            out.flush();
        }

        void writeFrame(byte[] plain) throws IOException, GeneralSecurityException {
            writeFrame(plain, plain.length);
        }

        void writeFrame(byte[] plain, int length)
                throws IOException, GeneralSecurityException {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key,
                    new GCMParameterSpec(128, nonce(sendDir, sendCounter)));
            cipher.updateAAD(aad(sendDir));
            byte[] ciphertext = cipher.doFinal(plain, 0, length);
            sendCounter++;
            out.write((ciphertext.length >>> 24) & 0xFF);
            out.write((ciphertext.length >>> 16) & 0xFF);
            out.write((ciphertext.length >>> 8) & 0xFF);
            out.write(ciphertext.length & 0xFF);
            out.write(ciphertext);
            out.flush();
        }

        /** Baca satu frame mentah (ciphertext) tanpa dekripsi. */
        byte[] readRawFrame() throws IOException {
            byte[] lengthBytes = new byte[4];
            readExactly(in, lengthBytes, 0, 4);
            long length = ((lengthBytes[0] & 0xFFL) << 24)
                    | ((lengthBytes[1] & 0xFFL) << 16)
                    | ((lengthBytes[2] & 0xFFL) << 8)
                    | (lengthBytes[3] & 0xFFL);
            if (length < 17 || length > MAX_FRAME) {
                throw new TransferException("Data dari perangkat tujuan tidak valid.");
            }
            byte[] ciphertext = new byte[(int) length];
            readExactly(in, ciphertext, 0, ciphertext.length);
            return ciphertext;
        }

        byte[] readFrame() throws IOException, GeneralSecurityException {
            byte[] ciphertext = readRawFrame();
            byte[] plain = decrypt(key, ciphertext, recvCounter);
            recvCounter++;
            return plain;
        }

        /**
         * Frame balasan pertama untuk pengirim: byte pertama 'P'/'B'/'K'
         * berarti plaintext pra-autentikasi; selain itu byte itu adalah byte
         * pertama panjang frame (panjang sah <= 1 MiB, byte pertamanya 0x00).
         */
        byte[] readFirstFrame() throws IOException, GeneralSecurityException {
            int first = in.read();
            if (first == -1) {
                throw new EOFException("Koneksi ditutup oleh perangkat tujuan.");
            }
            if (first == 'P' || first == 'B' || first == 'K') {
                return new byte[]{(byte) first};
            }
            byte[] lengthBytes = new byte[4];
            lengthBytes[0] = (byte) first;
            readExactly(in, lengthBytes, 1, 3);
            long length = ((lengthBytes[0] & 0xFFL) << 24)
                    | ((lengthBytes[1] & 0xFFL) << 16)
                    | ((lengthBytes[2] & 0xFFL) << 8)
                    | (lengthBytes[3] & 0xFFL);
            if (length < 17 || length > MAX_FRAME) {
                throw new TransferException("Data dari perangkat tujuan tidak valid.");
            }
            byte[] ciphertext = new byte[(int) length];
            readExactly(in, ciphertext, 0, ciphertext.length);
            byte[] plain = decrypt(key, ciphertext, recvCounter);
            recvCounter++;
            return plain;
        }

        private byte[] decrypt(SecretKeySpec decryptKey, byte[] ciphertext, long counter)
                throws GeneralSecurityException {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, decryptKey,
                    new GCMParameterSpec(128, nonce(recvDir, counter)));
            cipher.updateAAD(aad(recvDir));
            return cipher.doFinal(ciphertext);
        }

        private static byte[] nonce(byte direction, long counter) {
            byte[] nonce = new byte[12];
            nonce[0] = direction;
            for (int i = 0; i < 8; i++) {
                nonce[11 - i] = (byte) (counter >>> (8 * i));
            }
            return nonce;
        }

        private static byte[] aad(byte direction) {
            byte[] base = "SatSetYok/2".getBytes(StandardCharsets.US_ASCII);
            byte[] aad = new byte[base.length + 1];
            System.arraycopy(base, 0, aad, 0, base.length);
            aad[base.length] = direction;
            return aad;
        }
    }

    private static void readExactly(InputStream in, byte[] buf, int offset, int length)
            throws IOException {
        int total = 0;
        while (total < length) {
            int read = in.read(buf, offset + total, length - total);
            if (read == -1) {
                throw new EOFException("Koneksi terputus di tengah transfer.");
            }
            total += read;
        }
    }

    private static byte[] frameBytes(char type, byte[] payload) {
        byte[] out = new byte[1 + payload.length];
        out[0] = (byte) type;
        System.arraycopy(payload, 0, out, 1, payload.length);
        return out;
    }

    // ------------------------------------------------------------ pindai kode QR

    /** Minta permission kamera bila perlu, lalu buka overlay scanner. */
    private void requestScan(boolean autoSend) {
        if (transferBusy.get()) {
            toast("Transfer sedang berjalan.");
            return;
        }
        scanAutoSend = autoSend;
        if (checkSelfPermission(Manifest.permission.CAMERA)
                == PackageManager.PERMISSION_GRANTED) {
            startScanner();
            return;
        }
        if (shouldShowRequestPermissionRationale(Manifest.permission.CAMERA)) {
            AlertDialog cameraDialog = themedDialog()
                    .setTitle("Izin Kamera untuk Memindai Kode QR")
                    .setMessage("Kamera hanya digunakan untuk membaca kode QR pada layar "
                            + "perangkat penerima. Gambar tidak disimpan dan tidak "
                            + "dikirim ke mana pun.")
                    .setPositiveButton("Izinkan", (d, which) -> requestPermissions(
                            new String[]{Manifest.permission.CAMERA}, REQ_CAMERA))
                    .setNegativeButton("Nanti Saja", null)
                    .create();
            cameraDialog.setOnShowListener(d -> styleDialogWindow(cameraDialog));
            cameraDialog.show();
        } else {
            requestPermissions(new String[]{Manifest.permission.CAMERA}, REQ_CAMERA);
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions,
                                           int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode != REQ_CAMERA) {
            return;
        }
        if (grantResults.length > 0
                && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
            startScanner();
        } else {
            toast("Izin kamera ditolak. PIN tetap dapat dimasukkan secara manual "
                    + "untuk perangkat tujuan dalam Mode Privat.");
            if (selectedPeer != null && selectedPeer.isPrivate
                    && hasSendContent()) {
                showPinDialog(null);
            }
        }
    }

    private void startScanner() {
        if (scanning) {
            return;
        }
        scanning = true;
        scannerFailed = false;
        scanHintView.setText("Arahkan kamera ke kode QR pada layar perangkat penerima");
        scanOverlay.setVisibility(View.VISIBLE);
        cameraThread = new HandlerThread("satset-camera");
        cameraThread.start();
        cameraHandler = new Handler(cameraThread.getLooper());
        if (scanTexture.isAvailable()) {
            openCamera();
        } else {
            scanTexture.setSurfaceTextureListener(new TextureView.SurfaceTextureListener() {
                @Override
                public void onSurfaceTextureAvailable(SurfaceTexture surface,
                                                      int width, int height) {
                    if (scanning) {
                        openCamera();
                    }
                }

                @Override
                public void onSurfaceTextureSizeChanged(SurfaceTexture surface,
                                                        int width, int height) {
                    configureTransform(width, height);
                }

                @Override
                public boolean onSurfaceTextureDestroyed(SurfaceTexture surface) {
                    return true;
                }

                @Override
                public void onSurfaceTextureUpdated(SurfaceTexture surface) {
                }
            });
        }
    }

    private void openCamera() {
        CameraManager manager = (CameraManager) getSystemService(Context.CAMERA_SERVICE);
        if (manager == null) {
            failScanner("Kamera tidak tersedia di perangkat ini. "
                    + "Masukkan PIN secara manual.");
            return;
        }
        try {
            String chosenId = null;
            CameraCharacteristics chosenChars = null;
            for (String id : manager.getCameraIdList()) {
                CameraCharacteristics chars = manager.getCameraCharacteristics(id);
                Integer facing = chars.get(CameraCharacteristics.LENS_FACING);
                if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) {
                    chosenId = id;
                    chosenChars = chars;
                    break;
                }
                if (chosenId == null) {
                    chosenId = id;
                    chosenChars = chars;
                }
            }
            if (chosenId == null || chosenChars == null) {
                failScanner("Kamera tidak ditemukan. Masukkan PIN secara manual.");
                return;
            }
            cameraId = chosenId;
            Integer orientation = chosenChars.get(
                    CameraCharacteristics.SENSOR_ORIENTATION);
            sensorOrientation = orientation != null ? orientation : 90;
            StreamConfigurationMap map = chosenChars.get(
                    CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
            if (map != null) {
                Size[] yuvSizes = map.getOutputSizes(ImageFormat.YUV_420_888);
                if (yuvSizes != null && yuvSizes.length > 0) {
                    analysisSize = chooseSize(yuvSizes, 1280, 720);
                }
                Size[] previewSizes = map.getOutputSizes(SurfaceTexture.class);
                if (previewSizes != null && previewSizes.length > 0) {
                    previewSize = chooseSize(previewSizes, 1280, 720);
                }
            }
            manager.openCamera(cameraId, new CameraDevice.StateCallback() {
                @Override
                public void onOpened(CameraDevice camera) {
                    cameraDevice = camera;
                    if (scanning) {
                        createCaptureSession();
                    } else {
                        closeCameraResources();
                    }
                }

                @Override
                public void onDisconnected(CameraDevice camera) {
                    camera.close();
                    if (cameraDevice == camera) {
                        cameraDevice = null;
                    }
                    failScanner("Kamera terputus. Coba lagi atau masukkan PIN secara manual.");
                }

                @Override
                public void onError(CameraDevice camera, int error) {
                    camera.close();
                    if (cameraDevice == camera) {
                        cameraDevice = null;
                    }
                    failScanner("Kamera gagal dibuka dan mungkin sedang digunakan aplikasi lain. "
                            + "Tutup aplikasi tersebut, atau masukkan PIN secara manual.");
                }
            }, cameraHandler);
        } catch (CameraAccessException | SecurityException e) {
            failScanner("Kamera tidak dapat diakses. Masukkan PIN secara manual.");
        }
    }

    /** Pilih ukuran terbesar yang tidak melebihi batas, utamakan rasio 16:9. */
    private static Size chooseSize(Size[] sizes, int maxWidth, int maxHeight) {
        Size best = null;
        long bestArea = -1L;
        for (Size size : sizes) {
            if (size.getWidth() > maxWidth || size.getHeight() > maxHeight) {
                continue;
            }
            long area = (long) size.getWidth() * size.getHeight();
            if (area > bestArea) {
                bestArea = area;
                best = size;
            }
        }
        if (best != null) {
            return best;
        }
        // Semua lebih besar dari batas: ambil yang paling kecil.
        best = sizes[0];
        for (Size size : sizes) {
            if ((long) size.getWidth() * size.getHeight()
                    < (long) best.getWidth() * best.getHeight()) {
                best = size;
            }
        }
        return best;
    }

    private void createCaptureSession() {
        if (!scanning || cameraDevice == null || !scanTexture.isAvailable()) {
            return;
        }
        try {
            SurfaceTexture texture = scanTexture.getSurfaceTexture();
            texture.setDefaultBufferSize(previewSize.getWidth(), previewSize.getHeight());
            Surface previewSurface = new Surface(texture);

            imageReader = ImageReader.newInstance(analysisSize.getWidth(),
                    analysisSize.getHeight(), ImageFormat.YUV_420_888, 2);
            imageReader.setOnImageAvailableListener(
                    reader -> analyzeImage(reader), cameraHandler);

            List<Surface> surfaces = Arrays.asList(
                    previewSurface, imageReader.getSurface());
            cameraDevice.createCaptureSession(surfaces,
                    new CameraCaptureSession.StateCallback() {
                        @Override
                        public void onConfigured(CameraCaptureSession session) {
                            captureSession = session;
                            if (!scanning || cameraDevice == null
                                    || imageReader == null) {
                                return;
                            }
                            try {
                                CaptureRequest.Builder builder = cameraDevice
                                        .createCaptureRequest(
                                                CameraDevice.TEMPLATE_PREVIEW);
                                builder.addTarget(previewSurface);
                                builder.addTarget(imageReader.getSurface());
                                builder.set(CaptureRequest.CONTROL_AF_MODE,
                                        CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE);
                                session.setRepeatingRequest(
                                        builder.build(), null, cameraHandler);
                                runOnUiThread(() -> configureTransform(
                                        scanTexture.getWidth(), scanTexture.getHeight()));
                            } catch (Exception e) {
                                failScanner("Pratinjau kamera gagal dimulai. "
                                        + "Masukkan PIN secara manual.");
                            }
                        }

                        @Override
                        public void onConfigureFailed(CameraCaptureSession session) {
                            failScanner("Kamera gagal dikonfigurasi. "
                                    + "Masukkan PIN secara manual.");
                        }
                    }, cameraHandler);
        } catch (CameraAccessException | IllegalStateException e) {
            failScanner("Kamera gagal dimulai. Masukkan PIN secara manual.");
        }
    }

    /** Sesuaikan preview TextureView agar mengisi layar tanpa distorsi (center-crop). */
    private void configureTransform(int viewWidth, int viewHeight) {
        if (viewWidth <= 0 || viewHeight <= 0 || scanTexture == null) {
            return;
        }
        int rotation = getWindowManager().getDefaultDisplay().getRotation();
        Matrix matrix = new Matrix();
        float centerX = viewWidth / 2f;
        float centerY = viewHeight / 2f;
        boolean sensorSideways = sensorOrientation == 90 || sensorOrientation == 270;
        boolean displaySideways = rotation == Surface.ROTATION_90
                || rotation == Surface.ROTATION_270;
        boolean swapped = sensorSideways != displaySideways;
        float previewW = swapped ? previewSize.getHeight() : previewSize.getWidth();
        float previewH = swapped ? previewSize.getWidth() : previewSize.getHeight();
        float scale = Math.max(viewWidth / previewW, viewHeight / previewH);
        matrix.setScale(scale * previewW / viewWidth, scale * previewH / viewHeight,
                centerX, centerY);
        scanTexture.setTransform(matrix);
    }

    /** Analisis frame YUV di thread kamera, maks ~5x per detik. */
    private void analyzeImage(ImageReader reader) {
        Image image = null;
        try {
            image = reader.acquireLatestImage();
            if (image == null || !scanning) {
                return;
            }
            long now = System.currentTimeMillis();
            if (now - lastDecodeAt < 200L) {
                return;
            }
            lastDecodeAt = now;

            int width = image.getWidth();
            int height = image.getHeight();
            Image.Plane yPlane = image.getPlanes()[0];
            ByteBuffer buffer = yPlane.getBuffer();
            int rowStride = yPlane.getRowStride();
            int pixelStride = yPlane.getPixelStride();
            byte[] data = new byte[width * height];
            if (pixelStride == 1 && rowStride == width) {
                buffer.rewind();
                buffer.get(data, 0, Math.min(data.length, buffer.remaining()));
            } else {
                byte[] row = new byte[rowStride];
                for (int y = 0; y < height; y++) {
                    buffer.position(y * rowStride);
                    int toRead = Math.min(rowStride, buffer.remaining());
                    buffer.get(row, 0, toRead);
                    if (pixelStride == 1) {
                        System.arraycopy(row, 0, data, y * width,
                                Math.min(width, toRead));
                    } else {
                        for (int x = 0; x < width; x++) {
                            int idx = x * pixelStride;
                            data[y * width + x] = idx < toRead ? row[idx] : 0;
                        }
                    }
                }
            }

            String decoded = decodeQr(data, width, height);
            if (decoded == null
                    && (sensorOrientation == 90 || sensorOrientation == 270)) {
                // QR sebenarnya tahan rotasi, tapi coba juga data terotasi
                // untuk sensor yang orientasinya tidak biasa.
                byte[] rotated = rotate90Clockwise(data, width, height);
                decoded = decodeQr(rotated, height, width);
            }
            if (decoded == null) {
                return;
            }
            Peer peer = parseQrPayload(decoded);
            if (peer == null) {
                long toastNow = System.currentTimeMillis();
                if (toastNow - lastBadQrToastAt > 3000L) {
                    lastBadQrToastAt = toastNow;
                    runOnUiThread(() -> scanHintView.setText(
                            "Kode tersebut bukan kode QR SatSet Yok. Arahkan kamera ke kode QR "
                                    + "pada layar perangkat penerima."));
                }
                return;
            }
            runOnUiThread(() -> {
                closeScanner();
                applyScannedPeer(peer);
            });
        } catch (Exception ignored) {
            // Frame rusak sesaat bukan masalah; frame berikutnya dicoba lagi.
        } finally {
            if (image != null) {
                image.close();
            }
        }
    }

    private String decodeQr(byte[] data, int width, int height) {
        try {
            Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);
            hints.put(DecodeHintType.POSSIBLE_FORMATS,
                    Collections.singletonList(BarcodeFormat.QR_CODE));
            hints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
            PlanarYUVLuminanceSource source = new PlanarYUVLuminanceSource(
                    data, width, height, 0, 0, width, height, false);
            Result result = qrReader.decode(
                    new BinaryBitmap(new HybridBinarizer(source)), hints);
            return result != null ? result.getText() : null;
        } catch (Exception notFound) {
            return null;
        } finally {
            qrReader.reset();
        }
    }

    private static byte[] rotate90Clockwise(byte[] data, int width, int height) {
        byte[] rotated = new byte[data.length];
        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                rotated[x * height + (height - 1 - y)] = data[y * width + x];
            }
        }
        return rotated;
    }

    /** Parse satsetyok://pair?v=2&name=..&ip=..&port=..&token=.. (null bila invalid). */
    private Peer parseQrPayload(String payload) {
        if (payload == null || !payload.startsWith("satsetyok://pair?")) {
            return null;
        }
        String query = payload.substring("satsetyok://pair?".length());
        Map<String, String> params = new LinkedHashMap<>();
        for (String pair : query.split("&", -1)) {
            int eq = pair.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            try {
                params.put(pair.substring(0, eq),
                        URLDecoder.decode(pair.substring(eq + 1), "UTF-8"));
            } catch (UnsupportedEncodingException e) {
                return null;
            }
        }
        if (!"2".equals(params.get("v"))) {
            return null;
        }
        String ip = params.get("ip");
        String token = params.get("token");
        if (!isValidIpv4(ip) || "0.0.0.0".equals(ip) || token == null
                || token.length() != 32 || !isHex(token)) {
            return null;
        }
        int port = TCP_PORT;
        String portText = params.get("port");
        if (portText != null) {
            try {
                port = Integer.parseInt(portText);
            } catch (NumberFormatException e) {
                return null;
            }
            if (port < 1 || port > 65535) {
                return null;
            }
        }
        String name = sanitizeDeviceName(params.get("name"));
        if (name.isEmpty()) {
            name = "Perangkat";
        }
        Peer peer = new Peer(name, ip, port, true);
        peer.token = token.toLowerCase(Locale.US);
        return peer;
    }

    private void applyScannedPeer(Peer scanned) {
        // Ganti entri lama dengan IP sama agar token terbaru yang dipakai.
        Peer existing = null;
        for (Peer peer : peers) {
            if (peer.ip.equals(scanned.ip)) {
                existing = peer;
                break;
            }
        }
        if (existing != null) {
            existing.name = scanned.name;
            existing.port = scanned.port;
            existing.isPrivate = true;
            existing.token = scanned.token;
            selectedPeer = existing;
        } else {
            peers.add(0, scanned);
            selectedPeer = scanned;
        }
        selectTab(false);
        renderPeers();
        updateSendButton();
        if (hasSendContent()) {
            toast("Kode QR terbaca: " + selectedPeer.name + ". Mengirim…");
            dispatchSend(selectedPeer, selectedPeer.token, 1);
        } else {
            setSendStatus("Kode QR terbaca: " + selectedPeer.name
                    + ". Selanjutnya, siapkan " + (textMode ? "teks yang akan dikirim." : "file yang akan dikirim."));
            toast("Perangkat " + selectedPeer.name + " dipilih melalui kode QR.");
        }
        scanAutoSend = false;
    }

    private void failScanner(String message) {
        if (scannerFailed) {
            return; // onDisconnected + onError bisa datang berurutan.
        }
        scannerFailed = true;
        runOnUiThread(() -> {
            closeScanner();
            toast(message);
            if (selectedPeer != null && selectedPeer.isPrivate
                    && hasSendContent()
                    && !isFinishing() && !isDestroyed()) {
                showPinDialog(null);
            }
        });
    }

    private void closeScanner() {
        scanning = false;
        if (scanOverlay != null) {
            scanOverlay.setVisibility(View.GONE);
        }
        closeCameraResources();
        if (cameraThread != null) {
            cameraThread.quitSafely();
            cameraThread = null;
            cameraHandler = null;
        }
    }

    private void closeCameraResources() {
        if (captureSession != null) {
            try {
                captureSession.close();
            } catch (Exception ignored) {
                // Sudah tertutup.
            }
            captureSession = null;
        }
        if (cameraDevice != null) {
            try {
                cameraDevice.close();
            } catch (Exception ignored) {
                // Sudah tertutup.
            }
            cameraDevice = null;
        }
        if (imageReader != null) {
            try {
                imageReader.close();
            } catch (Exception ignored) {
                // Sudah tertutup.
            }
            imageReader = null;
        }
    }

    // ------------------------------------------------------------------ util

    /** Nama tampil: custom pengguna bila ada, selain itu model perangkat. */
    private String deviceName() {
        if (customDeviceName != null && !customDeviceName.isEmpty()) {
            return customDeviceName;
        }
        String model = Build.MODEL;
        String name = sanitizeDeviceName(model != null ? model : "");
        return name.isEmpty() ? "Perangkat Android" : name;
    }

    /** Nama perangkat aman untuk discovery/manifest: tanpa tab/newline, maks 40. */
    private static String sanitizeDeviceName(String raw) {
        if (raw == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < raw.length() && sb.length() < 40; i++) {
            char c = raw.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                continue;
            }
            sb.append(c);
        }
        return sb.toString().trim();
    }

    /**
     * Sanitasi nama file persis spec: basename saja, buang karakter kontrol dan
     * &lt;&gt;:"|?*, buang titik/spasi di awal+akhir, maks 180 char menjaga
     * ekstensi, kosong -> "file", nama reserved Windows diberi awalan "_".
     */
    static String sanitizeFileName(String raw) {
        if (raw == null) {
            return "file";
        }
        String name = raw.replace('\\', '/');
        int slash = name.lastIndexOf('/');
        if (slash >= 0) {
            name = name.substring(slash + 1);
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < 0x20 || c == 0x7F || "<>:\"|?*".indexOf(c) >= 0) {
                continue;
            }
            sb.append(c);
        }
        name = sb.toString();
        int start = 0;
        while (start < name.length()
                && (name.charAt(start) == '.' || name.charAt(start) == ' ')) {
            start++;
        }
        int end = name.length();
        while (end > start
                && (name.charAt(end - 1) == '.' || name.charAt(end - 1) == ' ')) {
            end--;
        }
        name = name.substring(start, end);
        if (name.isEmpty()) {
            return "file";
        }
        if (name.length() > 180) {
            int dot = name.lastIndexOf('.');
            String ext = dot > 0 ? name.substring(dot) : "";
            if (ext.length() >= 2 && ext.length() <= 16) {
                name = name.substring(0, 180 - ext.length()) + ext;
            } else {
                name = name.substring(0, 180);
            }
            int e = name.length();
            while (e > 0 && (name.charAt(e - 1) == '.' || name.charAt(e - 1) == ' ')) {
                e--;
            }
            name = name.substring(0, e);
            if (name.isEmpty()) {
                return "file";
            }
        }
        String base = name;
        int dot = name.indexOf('.');
        if (dot >= 0) {
            base = name.substring(0, dot);
        }
        String upper = base.toUpperCase(Locale.US);
        if (upper.equals("CON") || upper.equals("PRN") || upper.equals("AUX")
                || upper.equals("NUL") || upper.matches("COM[1-9]|LPT[1-9]")) {
            name = "_" + name;
        }
        return name;
    }

    private static boolean isHex(String value) {
        if (value == null || value.isEmpty()) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean ok = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static boolean isHex64(String value) {
        return value != null && value.length() == 64 && isHex(value)
                && value.equals(value.toLowerCase(Locale.US));
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    private static String formatSize(long bytes) {
        Locale locale = Locale.forLanguageTag("id-ID");
        if (bytes < 1024L) {
            return bytes + " B";
        }
        String[] units = {"KB", "MB", "GB", "TB"};
        double value = bytes;
        int unit = -1;
        while (value >= 1024.0 && unit < units.length - 1) {
            value /= 1024.0;
            unit++;
        }
        return String.format(locale, "%.1f %s", value, units[unit]);
    }

    private static String friendlyMessage(Exception e, String fallback) {
        if (e instanceof TransferException && e.getMessage() != null
                && !e.getMessage().isEmpty()) {
            return e.getMessage();
        }
        if (e instanceof EOFException) {
            return "Koneksi terputus. Pastikan kedua perangkat tetap berada pada jaringan "
                    + "Wi-Fi atau hotspot yang sama dan aplikasi tetap terbuka, lalu coba lagi.";
        }
        // Pesan mentah exception tidak ditampilkan: bisa memuat alamat
        // jaringan internal yang memang tidak perlu dilihat pengguna.
        return fallback;
    }

    /** Satu alamat IPv4 lokal pada antarmuka non-seluler (Wi-Fi/hotspot/dll). */
    private static final class LocalAddress {
        String interfaceName;
        Inet4Address address;
        short prefixLength;
        InetAddress broadcast;
        int priority;
        boolean hotspot;
    }

    private static boolean isExcludedInterface(String name) {
        // Data seluler + VPN/tunnel: jangan broadcast ke operator dan jangan
        // pilih alamatnya untuk QR. Nama umum Qualcomm/MediaTek/Samsung.
        String[] prefixes = {"rmnet", "ccmni", "v4-rmnet", "v6-rmnet", "pdp",
                "ppp", "tun", "tap", "wg", "ipsec", "vpn", "dummy", "sit",
                "gre", "ip6tnl", "lo"};
        for (String prefix : prefixes) {
            if (name.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isHotspotAddress(String name, Inet4Address address) {
        // Nama antarmuka hotspot umum: ap0 (Pixel/Samsung), swlan0 (Samsung),
        // apclix/softap/hostap (MediaTek & lain-lain).
        if (name.startsWith("ap") || name.startsWith("swlan")
                || name.startsWith("softap") || name.startsWith("hostap")
                || name.contains("hotspot")) {
            return true;
        }
        // Sebagian HP memakai wlan1/wlan2 untuk hotspot bersamaan dengan Wi-Fi
        // klien di wlan0; alamat gateway .1 di jaringan privat adalah
        // penanda kuatnya (alamat klien DHCP hampir tidak pernah .1).
        if (name.matches("wlan[1-9][0-9]*") && address.isSiteLocalAddress()) {
            byte[] bytes = address.getAddress();
            return bytes.length == 4 && bytes[3] == 1;
        }
        return false;
    }

    /**
     * Semua IPv4 lokal yang layak untuk jaringan lokal: antarmuka aktif,
     * bukan loopback, bukan data seluler/VPN. Termasuk Wi-Fi klien (wlan0),
     * hotspot (ap0/swlan0/wlan1), tethering USB (rndis0), ethernet.
     * Terurut prioritas: hotspot > Wi-Fi > ethernet > USB > lainnya.
     */
    private List<LocalAddress> collectLocalAddresses() {
        List<LocalAddress> result = new ArrayList<>();
        try {
            Enumeration<NetworkInterface> interfaces =
                    NetworkInterface.getNetworkInterfaces();
            while (interfaces != null && interfaces.hasMoreElements()) {
                NetworkInterface ni = interfaces.nextElement();
                if (!ni.isUp() || ni.isLoopback()) {
                    continue;
                }
                String name = ni.getName() != null
                        ? ni.getName().toLowerCase(Locale.US) : "";
                if (isExcludedInterface(name)) {
                    continue;
                }
                for (InterfaceAddress ia : ni.getInterfaceAddresses()) {
                    InetAddress addr = ia.getAddress();
                    if (!(addr instanceof Inet4Address)
                            || addr.isLoopbackAddress()
                            || addr.isAnyLocalAddress()
                            || addr.isMulticastAddress()) {
                        continue;
                    }
                    Inet4Address ipv4 = (Inet4Address) addr;
                    LocalAddress local = new LocalAddress();
                    local.interfaceName = name;
                    local.address = ipv4;
                    local.prefixLength = ia.getNetworkPrefixLength();
                    InetAddress broadcast = ia.getBroadcast();
                    local.broadcast = broadcast instanceof Inet4Address
                            ? broadcast : null;
                    local.hotspot = isHotspotAddress(name, ipv4);
                    int priority;
                    if (local.hotspot) {
                        priority = 100;
                    } else if (name.startsWith("wlan")) {
                        priority = 85;
                    } else if (name.startsWith("eth") || name.startsWith("en")) {
                        priority = 80;
                    } else if (name.startsWith("rndis") || name.startsWith("usb")) {
                        priority = 75;
                    } else if (name.startsWith("bridge") || name.startsWith("bond")
                            || name.startsWith("br")) {
                        priority = 70;
                    } else if (name.startsWith("p2p")) {
                        priority = 65;
                    } else {
                        priority = 60;
                    }
                    if (ipv4.isSiteLocalAddress()) {
                        priority += 10;
                    } else if (ipv4.isLinkLocalAddress()) {
                        priority -= 35;
                    } else {
                        priority -= 15;
                    }
                    byte[] bytes = ipv4.getAddress();
                    if (local.hotspot && bytes.length == 4 && bytes[3] == 1) {
                        priority += 5;
                    }
                    local.priority = priority;
                    result.add(local);
                }
            }
        } catch (Exception ignored) {
            // Dianggap belum terhubung jaringan lokal.
        }
        Collections.sort(result, (a, b) -> {
            if (a.priority != b.priority) {
                return Integer.compare(b.priority, a.priority);
            }
            int byName = a.interfaceName.compareTo(b.interfaceName);
            if (byName != 0) {
                return byName;
            }
            String ipA = a.address.getHostAddress();
            String ipB = b.address.getHostAddress();
            return (ipA != null ? ipA : "").compareTo(ipB != null ? ipB : "");
        });
        return result;
    }

    /**
     * IPv4 lokal terbaik untuk QR: alamat hotspot diprioritaskan di atas
     * Wi-Fi klien, data seluler tidak pernah dipilih. Jadi saat hotspot HP
     * ini aktif, QR berisi alamat hotspot-nya (mis. jaringan 192.168.43.x)
     * dan HP pengirim yang tersambung ke hotspot itu bisa langsung kirim
     * lewat scan walau broadcast discovery terhalang. Alamat ini hanya
     * internal di QR, tidak pernah ditampilkan sebagai teks.
     */
    private String getLocalIpv4() {
        List<LocalAddress> locals = collectLocalAddresses();
        return locals.isEmpty() ? null : locals.get(0).address.getHostAddress();
    }

    /** True bila antarmuka hotspot (ap/swlan/wlan1 gateway) ber-IPv4 aktif. */
    private boolean isHotspotActive() {
        for (LocalAddress local : collectLocalAddresses()) {
            if (local.hotspot) {
                return true;
            }
        }
        return false;
    }

    /** Alamat lokal berprioritas tertinggi yang satu subnet dengan tujuan. */
    private LocalAddress localAddressForPeer(String peerIp) {
        try {
            InetAddress peer = InetAddress.getByName(peerIp);
            if (!(peer instanceof Inet4Address)) {
                return null;
            }
            int peerValue = ipv4ToInt((Inet4Address) peer);
            for (LocalAddress local : collectLocalAddresses()) {
                int prefix = Math.max(0, Math.min(32, local.prefixLength));
                int mask = prefix == 0 ? 0 : (int) (0xFFFFFFFFL << (32 - prefix));
                if ((ipv4ToInt(local.address) & mask) == (peerValue & mask)) {
                    return local;
                }
            }
        } catch (Exception ignored) {
            // Bind dilewati; routing bawaan Android yang bekerja.
        }
        return null;
    }

    private static int ipv4ToInt(Inet4Address address) {
        byte[] bytes = address.getAddress();
        if (bytes.length != 4) {
            return 0;
        }
        return ((bytes[0] & 0xFF) << 24) | ((bytes[1] & 0xFF) << 16)
                | ((bytes[2] & 0xFF) << 8) | (bytes[3] & 0xFF);
    }

    /**
     * Ikat socket pengirim ke antarmuka yang satu subnet dengan tujuan
     * (mis. wlan saat tersambung ke hotspot penerima, atau antarmuka
     * hotspot saat mengirim balik ke klien hotspot). Tanpa ini Android
     * kadang merutekan koneksi ke data seluler karena Wi-Fi/hotspot
     * dianggap "tanpa internet". Gagal bind tidak fatal.
     */
    private void bindSocketToPeerNetwork(Socket socket, String peerIp) {
        LocalAddress local = localAddressForPeer(peerIp);
        if (local == null) {
            return;
        }
        try {
            socket.bind(new InetSocketAddress(local.address, 0));
        } catch (Exception ignored) {
            // Routing bawaan tetap dicoba oleh connect().
        }
    }

    private Set<String> ownIpAddresses() {
        Set<String> own = new HashSet<>();
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            while (interfaces != null && interfaces.hasMoreElements()) {
                NetworkInterface ni = interfaces.nextElement();
                Enumeration<InetAddress> addresses = ni.getInetAddresses();
                while (addresses.hasMoreElements()) {
                    String ip = addresses.nextElement().getHostAddress();
                    if (ip != null) {
                        own.add(ip);
                    }
                }
            }
        } catch (Exception ignored) {
            // Discovery tetap jalan; balasan sendiri mungkin ikut tampil.
        }
        return own;
    }

    /**
     * Broadcast tiap subnet lokal non-seluler + broadcast global. Hanya
     * antarmuka dari collectLocalAddresses() yang dipakai, jadi tidak ada
     * broadcast ke jaringan operator seluler.
     */
    private List<InetAddress> broadcastAddresses() {
        LinkedHashSet<InetAddress> result = new LinkedHashSet<>();
        List<LocalAddress> locals = collectLocalAddresses();
        for (LocalAddress local : locals) {
            if (local.broadcast != null) {
                result.add(local.broadcast);
            }
        }
        if (!locals.isEmpty()) {
            try {
                result.add(InetAddress.getByName("255.255.255.255"));
            } catch (Exception ignored) {
                // Broadcast per-subnet di atas mungkin sudah cukup.
            }
        }
        return new ArrayList<>(result);
    }

    private static void closeQuietly(Closeable closeable) {
        if (closeable != null) {
            try {
                closeable.close();
            } catch (Exception ignored) {
                // Sudah tertutup.
            }
        }
    }

    private static void closeQuietly(Socket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (Exception ignored) {
                // Sudah tertutup.
            }
        }
    }
}
