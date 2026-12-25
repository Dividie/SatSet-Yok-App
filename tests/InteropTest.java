// Uji interoperabilitas protokol SatSet Yok: implementasi Java (seperti Android)
// melawan implementasi Go (desktop). Bukan bagian aplikasi.
// Pakai v2: java InteropTest send <ip> <OPEN|token> <file>
//           java InteropTest receive <mode0|1> <kandidatTokenCsv> <outdir>
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.security.spec.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class InteropTest {
    static final int PORT = 47822;

    static class Session {
        Cipher cipher; SecretKeySpec key; long sendCtr = 0, recvCtr = 0; byte sendDir, recvDir;
        InputStream in; OutputStream out;
        Session(Socket s, byte[] keyBytes, boolean sender) throws Exception {
            in = s.getInputStream(); out = s.getOutputStream();
            key = new SecretKeySpec(keyBytes, "AES");
            sendDir = (byte) (sender ? 'S' : 'R'); recvDir = (byte) (sender ? 'R' : 'S');
        }
        byte[] nonce(byte dir, long ctr) {
            byte[] n = new byte[12]; n[0] = dir;
            for (int i = 0; i < 8; i++) n[4 + i] = (byte) (ctr >>> (56 - 8 * i));
            return n;
        }
        void sendFrame(byte[] plain) throws Exception {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce(sendDir, sendCtr++)));
            c.updateAAD(aad(sendDir));
            byte[] ct = c.doFinal(plain);
            out.write(new byte[]{(byte)(ct.length>>>24),(byte)(ct.length>>>16),(byte)(ct.length>>>8),(byte)ct.length});
            out.write(ct); out.flush();
        }
        byte[] recvFrame() throws Exception {
            byte[] hdr = readN(4);
            int len = ((hdr[0]&0xff)<<24)|((hdr[1]&0xff)<<16)|((hdr[2]&0xff)<<8)|(hdr[3]&0xff);
            byte[] ct = readN(len);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, nonce(recvDir, recvCtr++)));
            c.updateAAD(aad(recvDir));
            return c.doFinal(ct);
        }
        // Frame balasan pertama: bisa plaintext 'P'/'B'
        byte[] recvFirst() throws Exception {
            int b = in.read();
            if (b == 'P' || b == 'B' || b == 'K') return new byte[]{(byte) b};
            byte[] rest = readN(3);
            int len = ((b&0xff)<<24)|((rest[0]&0xff)<<16)|((rest[1]&0xff)<<8)|(rest[2]&0xff);
            byte[] ct = readN(len);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, nonce(recvDir, recvCtr++)));
            c.updateAAD(aad(recvDir));
            return c.doFinal(ct);
        }
        byte[] readN(int n) throws Exception {
            byte[] buf = new byte[n]; int off = 0;
            while (off < n) { int r = in.read(buf, off, n - off); if (r < 0) throw new EOFException(); off += r; }
            return buf;
        }
        static byte[] aad(byte dir) {
            byte[] base = "SatSetYok/2".getBytes(StandardCharsets.US_ASCII);
            byte[] a = Arrays.copyOf(base, base.length + 1); a[base.length] = dir; return a;
        }
    }

    static byte[] pad32(byte[] v) {
        if (v.length == 32) return v;
        byte[] out = new byte[32];
        if (v.length > 32) System.arraycopy(v, v.length - 32, out, 0, 32);
        else System.arraycopy(v, 0, out, 32 - v.length, v.length);
        return out;
    }

    static byte[] kdfShared, kdfNonceS, kdfNonceR, kdfPubS, kdfPubR;
    static byte[] deriveKey(String token) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(kdfShared); md.update(token.getBytes(StandardCharsets.UTF_8));
        md.update(kdfNonceS); md.update(kdfNonceR); md.update(kdfPubS); md.update(kdfPubR);
        return md.digest();
    }
    // Terima frame M mencoba tiap kandidat token; kunci yang berhasil dipakai seterusnya.
    static byte[] recvManifest(Session ses, String[] candidates) throws Exception {
        byte[] hdr = ses.readN(4);
        int len = ((hdr[0]&0xff)<<24)|((hdr[1]&0xff)<<16)|((hdr[2]&0xff)<<8)|(hdr[3]&0xff);
        byte[] ct = ses.readN(len);
        for (String cand : candidates) {
            try {
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                SecretKeySpec k = new SecretKeySpec(deriveKey(cand), "AES");
                c.init(Cipher.DECRYPT_MODE, k, new GCMParameterSpec(128, ses.nonce(ses.recvDir, 0)));
                c.updateAAD(Session.aad(ses.recvDir));
                byte[] pt = c.doFinal(ct);
                ses.key = k; ses.recvCtr = 1;
                System.out.println("TOKEN_COCOK: " + cand);
                return pt;
            } catch (Exception ignored) { }
        }
        throw new IllegalStateException("tidak ada kandidat token yang cocok");
    }
    static Session handshake(Socket s, String token, boolean sender, int mode) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();
        ECPoint w = ((ECPublicKey) kp.getPublic()).getW();
        byte[] myPub = new byte[65]; myPub[0] = 4;
        System.arraycopy(pad32(w.getAffineX().toByteArray()), 0, myPub, 1, 32);
        System.arraycopy(pad32(w.getAffineY().toByteArray()), 0, myPub, 33, 32);
        byte[] myNonce = new byte[16]; new SecureRandom().nextBytes(myNonce);
        InputStream in = s.getInputStream(); OutputStream out = s.getOutputStream();
        byte[] peerPub = new byte[65]; byte[] peerNonce = new byte[16];
        if (sender) {
            out.write("SSY2".getBytes(StandardCharsets.US_ASCII)); out.write(mode); out.write(myPub); out.write(myNonce); out.flush();
            byte[] hello = new byte[5]; readFully(in, hello);
            if (hello[0] == 'P' || hello[0] == 'B' || hello[0] == 'K')
                throw new IllegalStateException("ditolak plaintext: " + (char) hello[0]);
            System.out.println("MODE_PENERIMA: " + hello[4]);
            readFully(in, peerPub); readFully(in, peerNonce);
        } else {
            byte[] hello = new byte[5]; readFully(in, hello);
            System.out.println("MODE_PENGIRIM: " + hello[4]);
            readFully(in, peerPub); readFully(in, peerNonce);
            out.write("SSY2".getBytes(StandardCharsets.US_ASCII)); out.write(mode); out.write(myPub); out.write(myNonce); out.flush();
        }
        AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
        ap.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec spec = ap.getParameterSpec(ECParameterSpec.class);
        ECPoint point = new ECPoint(new java.math.BigInteger(1, Arrays.copyOfRange(peerPub, 1, 33)),
                                    new java.math.BigInteger(1, Arrays.copyOfRange(peerPub, 33, 65)));
        PublicKey peerKey = KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(point, spec));
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(kp.getPrivate()); ka.doPhase(peerKey, true);
        kdfShared = pad32(ka.generateSecret());
        kdfNonceS = sender ? myNonce : peerNonce; kdfNonceR = sender ? peerNonce : myNonce;
        kdfPubS = sender ? myPub : peerPub; kdfPubR = sender ? peerPub : myPub;
        return new Session(s, deriveKey(token), sender);
    }
    static void readFully(InputStream in, byte[] buf) throws Exception {
        int off = 0; while (off < buf.length) { int r = in.read(buf, off, buf.length - off); if (r < 0) throw new EOFException(); off += r; }
    }
    static String hex(byte[] b) { StringBuilder sb = new StringBuilder(); for (byte x : b) sb.append(String.format("%02x", x)); return sb.toString(); }

    public static void main(String[] args) throws Exception {
        if (args[0].equals("sendtext")) {
            String ip = args[1], token = args[2], text = args[3];
            int mode = token.equals("OPEN") ? 0 : 1;
            if (mode == 0) token = "SATSET-OPEN-v2";
            try (Socket s = new Socket(ip, PORT)) {
                s.setTcpNoDelay(true); s.setSoTimeout(30000);
                Session ses = handshake(s, token, true, mode);
                String esc = text.replace("\\", "\\\\").replace("\"", "\\\"");
                String manifest = "{\"sender\":\"JavaUji\",\"kind\":\"text\",\"text\":\"" + esc
                        + "\",\"files\":[],\"total\":0}";
                ses.sendFrame(concat((byte) 'M', manifest.getBytes(StandardCharsets.UTF_8)));
                byte[] a = ses.recvFirst();
                if (a[0] != 'A') { System.out.println("DITOLAK: " + (char) a[0]); System.exit(2); }
                ses.sendFrame(new byte[]{'Q'});
                System.out.println("JAVA_SENDTEXT_OK");
            }
        } else if (args[0].equals("send")) {
            String ip = args[1], token = args[2]; Path file = Paths.get(args[3]);
            int mode = token.equals("OPEN") ? 0 : 1;
            if (mode == 0) token = "SATSET-OPEN-v2";
            byte[] data = Files.readAllBytes(file);
            String sha = hex(MessageDigest.getInstance("SHA-256").digest(data));
            String name = file.getFileName().toString();
            try (Socket s = new Socket(ip, PORT)) {
                s.setTcpNoDelay(true); s.setSoTimeout(30000);
                Session ses = handshake(s, token, true, mode);
                String manifest = "{\"sender\":\"JavaUji\",\"files\":[{\"name\":\"" + name + "\",\"size\":" + data.length
                        + ",\"sha256\":\"" + sha + "\"}],\"total\":" + data.length + "}";
                ses.sendFrame(concat((byte) 'M', manifest.getBytes(StandardCharsets.UTF_8)));
                byte[] a = ses.recvFirst();
                if (a[0] != 'A') { System.out.println("DITOLAK: " + (char) a[0]); System.exit(2); }
                String hdr = "{\"i\":0,\"name\":\"" + name + "\",\"size\":" + data.length + ",\"sha256\":\"" + sha + "\"}";
                ses.sendFrame(concat((byte) 'H', hdr.getBytes(StandardCharsets.UTF_8)));
                int off = 0;
                while (off < data.length) {
                    int n = Math.min(256 * 1024, data.length - off);
                    byte[] frame = new byte[n + 1]; frame[0] = 'D';
                    System.arraycopy(data, off, frame, 1, n);
                    ses.sendFrame(frame); off += n;
                }
                ses.sendFrame(("F" + sha).getBytes(StandardCharsets.US_ASCII));
                byte[] o = ses.recvFrame();
                if (o[0] != 'O') { System.out.println("ERROR dari penerima"); System.exit(3); }
                ses.sendFrame(new byte[]{'Q'});
                System.out.println("JAVA_SEND_OK " + name + " " + data.length + " sha256=" + sha);
            }
        } else if (args[0].equals("receive")) {
            int mode = Integer.parseInt(args[1]);
            String[] candidates = args[2].split(",");
            Path outDir = Paths.get(args[3]); Files.createDirectories(outDir);
            try (ServerSocket ss = new ServerSocket(PORT)) {
                ss.setSoTimeout(30000);
                try (Socket s = ss.accept()) {
                    s.setTcpNoDelay(true); s.setSoTimeout(30000);
                    Session ses = handshake(s, candidates[0], false, mode);
                    byte[] m = recvManifest(ses, candidates);
                    String manifestStr = new String(m, 1, m.length - 1, StandardCharsets.UTF_8);
                    System.out.println("MANIFEST: " + manifestStr);
                    ses.sendFrame(new byte[]{'A'});
                    if (manifestStr.contains("\"kind\":\"text\"")) {
                        byte[] q = ses.recvFrame();
                        System.out.println("TEXT_RECEIVED q=" + (char) q[0]);
                        return;
                    }
                    byte[] h = ses.recvFrame();
                    System.out.println("HEADER: " + new String(h, 1, h.length - 1, StandardCharsets.UTF_8));
                    // parse size & name kasar untuk uji
                    String hs = new String(h, StandardCharsets.UTF_8);
                    long size = Long.parseLong(hs.replaceAll(".*\"size\":([0-9]+).*", "$1"));
                    String name = hs.replaceAll(".*\"name\":\"([^\"]+)\".*", "$1");
                    ByteArrayOutputStream bos = new ByteArrayOutputStream();
                    while (bos.size() < size) {
                        byte[] d = ses.recvFrame();
                        if (d[0] != 'D') throw new IllegalStateException("frame bukan D: " + (char) d[0]);
                        bos.write(d, 1, d.length - 1);
                    }
                    byte[] f = ses.recvFrame();
                    String sha = hex(MessageDigest.getInstance("SHA-256").digest(bos.toByteArray()));
                    String fSha = new String(f, 1, f.length - 1, StandardCharsets.US_ASCII);
                    if (!sha.equals(fSha)) { System.out.println("HASH TIDAK COCOK"); System.exit(4); }
                    Files.write(outDir.resolve(name), bos.toByteArray());
                    ses.sendFrame(new byte[]{'O'});
                    byte[] q = ses.recvFrame();
                    System.out.println("JAVA_RECV_OK " + name + " " + size + " sha256=" + sha + " q=" + (char) q[0]);
                }
            }
        }
    }
    static byte[] concat(byte b, byte[] rest) {
        byte[] out = new byte[rest.length + 1]; out[0] = b;
        System.arraycopy(rest, 0, out, 1, rest.length); return out;
    }
}
