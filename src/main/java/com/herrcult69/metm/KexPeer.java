package com.herrcult69.metm;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Stage 3 (Kex): an honest RSA key exchange in front of Stage 2's AES+HMAC chat (see
 * {@link EncryptedPeer}), replacing the hardcoded shared passphrase with an actual
 * over-the-wire key agreement. See DESIGN.md, "Stage 3 - Kex".
 *
 * Wire protocol, run once before the chat phase begins:
 *   1. initiator -> responder : "PUBKEY:" + Base64(initiator's RSA public key, X.509)
 *   2. responder -> initiator : "PUBKEY:" + Base64(responder's RSA public key, X.509)
 *   3. initiator generates a random 32-byte session key K_S, then
 *      initiator -> responder : "SESSKEY:" + Base64(RSA-OAEP-SHA256(responder's public key, K_S))
 *   4. responder RSA-decrypts with its own private key to recover K_S.
 *
 * There is deliberately no identity check anywhere in this exchange - whichever public key
 * shows up on the wire is trusted on sight. That gap is exactly what {@link KexTrudy} exploits,
 * and exactly what Stage 4 (TotalFix) closes by requiring a CA-signed certificate instead of a
 * bare public key.
 *
 * Once K_S is agreed, both sides derive AES+HMAC keys from it and the rest of the chat is byte-
 * for-byte identical in wire format to {@link EncryptedPeer} (Base64(IV || AES-CBC ciphertext ||
 * HMAC-SHA256)), so {@link BareboneTrudy} (dumb relay) still can't read or tamper with it either.
 */
final class KexPeer {
    static final String END = "EOF END";

    private static final int RSA_KEY_BITS = 2048;
    private static final String RSA_TRANSFORM = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final int SESSION_KEY_LEN = 32; // AES-256 session key, fresh per connection

    private static final String AES_ALGO = "AES/CBC/PKCS5Padding";
    private static final int IV_LEN = 16;      // AES block size
    private static final int MAC_LEN = 32;     // HMAC-SHA256 output size

    private KexPeer() {
    }

    /**
     * @param peerName  the role this side is always talking to ("Bob" or "Alice")
     * @param initiator true for Alice (speaks first), false for Bob (listens first) - see the
     *                  wire protocol above
     */
    static void chat(String tag, Socket socket, String peerName, boolean initiator) throws IOException {
        try (Socket s = socket;
             BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()));
             PrintWriter out = new PrintWriter(socket.getOutputStream(), true);
             BufferedReader keyboard = new BufferedReader(new InputStreamReader(System.in))) {

            Log.info(tag, "starting RSA key exchange with " + peerName
                    + " (no certificate check yet - see KexTrudy / TotalFix)");
            byte[] sessionKey = initiator ? initiatorHandshake(tag, in, out) : responderHandshake(tag, in, out);
            SecretKeySpec encKey = deriveKey("ENC:", sessionKey);
            SecretKeySpec macKey = deriveKey("MAC:", sessionKey);
            Log.info(tag, "key exchange complete; chat is now AES+HMAC protected under the exchanged session key");

            String peerAddr = socket.getInetAddress().getHostAddress() + ":" + socket.getPort();
            String prompt = "To " + peerName + " (" + peerAddr + ") > ";
            Log.info(tag, "connected to " + peerName + " at " + peerAddr);

            Thread reader = new Thread(() -> {
                boolean clean = false;
                try {
                    String line;
                    while (true) {
                        line = in.readLine();
                        if (line == null) {
                            Log.error(tag, "connection dropped by peer");
                            break;
                        }
                        if (line.equals(END)) {
                            Log.info(tag, "peer ended the session (EOF END)");
                            clean = true;
                            break;
                        }
                        String plaintext = tryDecrypt(line, encKey, macKey);
                        if (plaintext == null) {
                            Log.error(tag, "*** TAMPER DETECTED *** rejected a line from "
                                    + peerName + " that failed authentication");
                            continue;
                        }
                        System.out.println();
                        Log.info(tag, "[" + peerName + " @ " + peerAddr + "] << " + plaintext);
                        System.out.print(prompt);
                    }
                } catch (IOException e) {
                    Log.error(tag, "read error: " + e);
                }
                System.exit(clean ? 0 : 2);
            }, tag + "-reader");
            reader.setDaemon(true);
            reader.start();

            Log.info(tag, "type messages, or EOF END to quit");
            while (true) {
                System.out.print(prompt);
                String msg = keyboard.readLine();
                if (msg == null) {
                    out.println(END);
                    System.exit(0);
                }
                msg = msg.trim();
                if (msg.equals(END)) {
                    out.println(END);
                    System.exit(0);
                }
                out.println(encrypt(msg, encKey, macKey));
            }
        }
    }

    // --- key exchange ---------------------------------------------------------------------

    /** Alice's side: send our public key first, then read the peer's, then send the session key. */
    static byte[] initiatorHandshake(String tag, BufferedReader in, PrintWriter out) throws IOException {
        KeyPair myKeys = generateRsaKeyPair();
        out.println("PUBKEY:" + Base64.getEncoder().encodeToString(myKeys.getPublic().getEncoded()));
        Log.info(tag, "sent our RSA public key");

        PublicKey peerPublicKey = readPubkeyLine(in);
        Log.info(tag, "received peer's RSA public key");

        byte[] sessionKey = new byte[SESSION_KEY_LEN];
        new SecureRandom().nextBytes(sessionKey);
        byte[] encryptedSessionKey = rsaEncrypt(peerPublicKey, sessionKey);
        out.println("SESSKEY:" + Base64.getEncoder().encodeToString(encryptedSessionKey));
        Log.info(tag, "generated a session key and sent it RSA-encrypted under the peer's public key");
        return sessionKey;
    }

    /** Bob's side: read the peer's public key first, then send ours, then read the session key.
     *  The responder never needs the peer's public key for anything (it only encrypts data
     *  for the responder, never the other way around) - parsing it here is purely validation,
     *  so a malformed key fails fast with a clear error instead of surfacing later. */
    static byte[] responderHandshake(String tag, BufferedReader in, PrintWriter out) throws IOException {
        parsePubkeyLine(readLineOrFail(in, "PUBKEY:"));
        Log.info(tag, "received peer's RSA public key");
        return responderHandshakeAfterPubkey(tag, in, out);
    }

    /**
     * Continues the responder handshake from the point where the peer's PUBKEY line has
     * already been consumed by the caller. Package-visible specifically so {@link KexTrudy}
     * can peek at the first handshake line herself (to tell a Stage 3 (Kex) peer apart from a
     * Stage 4 (TotalFix) peer sending a "CERT:" line instead) before delegating the rest of
     * the handshake here.
     */
    static byte[] responderHandshakeAfterPubkey(String tag, BufferedReader in, PrintWriter out) throws IOException {
        KeyPair myKeys = generateRsaKeyPair();
        out.println("PUBKEY:" + Base64.getEncoder().encodeToString(myKeys.getPublic().getEncoded()));
        Log.info(tag, "sent our RSA public key");

        String sessKeyLine = in.readLine();
        if (sessKeyLine == null || !sessKeyLine.startsWith("SESSKEY:")) {
            throw new IOException("expected SESSKEY line during key exchange, got: " + sessKeyLine);
        }
        byte[] encryptedSessionKey = Base64.getDecoder().decode(sessKeyLine.substring("SESSKEY:".length()));
        byte[] sessionKey = rsaDecrypt(myKeys.getPrivate(), encryptedSessionKey);
        Log.info(tag, "decrypted the session key using our private key");
        return sessionKey;
    }

    private static PublicKey readPubkeyLine(BufferedReader in) throws IOException {
        return parsePubkeyLine(readLineOrFail(in, "PUBKEY:"));
    }

    private static String readLineOrFail(BufferedReader in, String expectedPrefix) throws IOException {
        String line = in.readLine();
        if (line == null || !line.startsWith(expectedPrefix)) {
            throw new IOException("expected " + expectedPrefix + " line during key exchange, got: " + line);
        }
        return line;
    }

    /** Package-visible so {@link KexTrudy} can parse a PUBKEY line she peeked at herself,
     *  before deciding whether the peer is speaking Stage 3 (Kex) or Stage 4 (TotalFix). */
    static PublicKey parsePubkeyLine(String line) throws IOException {
        byte[] encoded = Base64.getDecoder().decode(line.substring("PUBKEY:".length()));
        try {
            KeyFactory kf = KeyFactory.getInstance("RSA");
            return kf.generatePublic(new X509EncodedKeySpec(encoded));
        } catch (GeneralSecurityException e) {
            throw new IOException("malformed RSA public key", e);
        }
    }

    private static KeyPair generateRsaKeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(RSA_KEY_BITS);
            return kpg.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("RSA not available", e);
        }
    }

    private static byte[] rsaEncrypt(PublicKey key, byte[] data) {
        try {
            Cipher cipher = Cipher.getInstance(RSA_TRANSFORM);
            cipher.init(Cipher.ENCRYPT_MODE, key);
            return cipher.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("RSA encryption failed", e);
        }
    }

    private static byte[] rsaDecrypt(PrivateKey key, byte[] data) {
        try {
            Cipher cipher = Cipher.getInstance(RSA_TRANSFORM);
            cipher.init(Cipher.DECRYPT_MODE, key);
            return cipher.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("RSA decryption failed", e);
        }
    }

    // --- AES+HMAC chat (same wire format as EncryptedPeer, keyed from the exchanged session key) ---

    /** SHA-256(label || sessionKey), used directly as an AES-256 / HMAC-SHA256 key. Package-
     *  visible (not private) so {@link KexTrudy} can derive both legs' keys from the two
     *  session keys it ends up holding after substituting its own public keys in transit. */
    static SecretKeySpec deriveKey(String label, byte[] sessionKey) {
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            sha256.update(label.getBytes(StandardCharsets.UTF_8));
            byte[] keyBytes = sha256.digest(sessionKey);
            return new SecretKeySpec(keyBytes, "AES");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    /** Encrypt-then-MAC: wire format is Base64(IV(16) || ciphertext || HMAC-SHA256(32)).
     *  Package-visible so {@link KexTrudy} can re-encrypt a decrypted line for the other leg. */
    static String encrypt(String plaintext, SecretKeySpec encKey, SecretKeySpec macKey) {
        try {
            byte[] iv = new byte[IV_LEN];
            new SecureRandom().nextBytes(iv);

            Cipher cipher = Cipher.getInstance(AES_ALGO);
            cipher.init(Cipher.ENCRYPT_MODE, encKey, new IvParameterSpec(iv));
            byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            byte[] ivAndCiphertext = concat(iv, ciphertext);
            byte[] mac = hmac(ivAndCiphertext, macKey);

            return Base64.getEncoder().encodeToString(concat(ivAndCiphertext, mac));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("encryption failed", e);
        }
    }

    /** Verifies the HMAC first, then decrypts. Returns null - never throws - on any failure.
     *  Package-visible so {@link KexTrudy} can decrypt a line it intercepted. */
    static String tryDecrypt(String base64Line, SecretKeySpec encKey, SecretKeySpec macKey) {
        try {
            byte[] blob = Base64.getDecoder().decode(base64Line);
            if (blob.length < IV_LEN + MAC_LEN) {
                return null; // too short to even contain an IV + MAC
            }
            int ctLen = blob.length - IV_LEN - MAC_LEN;
            byte[] iv = Arrays.copyOfRange(blob, 0, IV_LEN);
            byte[] ciphertext = Arrays.copyOfRange(blob, IV_LEN, IV_LEN + ctLen);
            byte[] receivedMac = Arrays.copyOfRange(blob, IV_LEN + ctLen, blob.length);

            byte[] ivAndCiphertext = Arrays.copyOfRange(blob, 0, IV_LEN + ctLen);
            byte[] expectedMac = hmac(ivAndCiphertext, macKey);
            if (!MessageDigest.isEqual(expectedMac, receivedMac)) {
                return null; // tampered, forged, or encrypted/MAC'd under a different key
            }

            Cipher cipher = Cipher.getInstance(AES_ALGO);
            cipher.init(Cipher.DECRYPT_MODE, encKey, new IvParameterSpec(iv));
            byte[] plaintext = cipher.doFinal(ciphertext);
            return new String(plaintext, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }

    private static byte[] hmac(byte[] data, SecretKeySpec macKey) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(macKey);
        return mac.doFinal(data);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] result = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }
}
