// Uji: decode PNG QR code (dibuat desktop Go) memakai ZXing core (library yang
// sama dengan yang dipakai aplikasi Android untuk scan kamera).
// Pakai: java -cp .:../android/libs/zxing-core-3.5.3.jar QrDecodeTest <file.png>
import com.google.zxing.*;
import com.google.zxing.common.HybridBinarizer;
import java.awt.image.BufferedImage;
import java.io.File;
import java.util.*;
import javax.imageio.ImageIO;

public class QrDecodeTest {
    public static void main(String[] args) throws Exception {
        BufferedImage img = ImageIO.read(new File(args[0]));
        int w = img.getWidth(), h = img.getHeight();
        int[] pixels = img.getRGB(0, 0, w, h, null, 0, w);
        LuminanceSource src = new RGBLuminanceSource(w, h, pixels);
        BinaryBitmap bmp = new BinaryBitmap(new HybridBinarizer(src));
        Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);
        hints.put(DecodeHintType.POSSIBLE_FORMATS, Collections.singletonList(BarcodeFormat.QR_CODE));
        hints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
        Result r = new MultiFormatReader().decode(bmp, hints);
        System.out.println("QR_DECODED: " + r.getText());
    }
}
