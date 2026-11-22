package com.herrcult69.metm;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Step 3's fix: the same full-duplex line chat as {@link BarebonePeer}, but every chat line is
 * now AES-256-CBC encrypted, then HMAC-SHA256 authenticated (encrypt-then-MAC), before it ever
 * touches the socket. See IMPLEMENTATION.md, "Step 3: the fix", for the full design and why
 * it is deliberately AES + HMAC as two separate primitives (matching lecture slide 8.3.2's
 * MAC = H(m + s)) rather than a single combined AEAD mode like AES-GCM.
 *
 * BareboneTrudy.java is completely unmodified and still sits in the path exactly as before.
 * That is the point of this step: she can still relay every line byte-for-byte, but she can no
 * longer read it (it is ciphertext, Base64-encoded) and she can no longer usefully tamper with
 * it or forge a line of her own (any change breaks the HMAC, and the receiving side rejects it
 * instead of displaying it).
 *
 * The AES/HMAC keys are both derived from one shared passphrase that Alice and Bob are
 * assumed to already possess identically, out of band (a stand-in for "the key exchange
 * already happened safely" - this step is about confidentiality and integrity of messages
 * AFTER that point, not about how the key got there safely in the first place).
 */
final class EncryptedPeer {
    static final String END = "EOF END";

    // DEMO ONLY: a real deployment would never ship a hardcoded shared secret. This stands
    // in for "Alice and Bob already exchanged a secret safely, out of band" - the thing
    // Step 3 deliberately does NOT solve. Override it via the passphrase argument on
    // EncryptedAlice / EncryptedBob for anything beyond the default demo run.
    static final String DEMO_DEFAULT_PASSPHRASE = "correct horse battery staple";

    private static final String AES_ALGO = "AES/CBC/PKCS5Padding";
    private static final int IV_LEN = 16;      // AES block size
    private static final int MAC_LEN = 32;     // HMAC-SHA256 output size

    private EncryptedPeer() {
    }

    /**
     * @param peerName   the role this side is always talking to ("Bob" or "Alice")
     * @param passphrase the shared secret both EncryptedAlice and EncryptedBob must be started with
     */
    static void chat(String tag, Socket socket, String peerName, String passphrase) throws IOException {
        SecretKeySpec encKey = deriveKey("ENC:" + passphrase);
        SecretKeySpec macKey = deriveKey("MAC:" + passphrase);

        try (Socket s = socket;
             BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()));
             PrintWriter out = new PrintWriter(socket.getOutputStream(), true);
             BufferedReader keyboard = new BufferedReader(new InputStreamReader(System.in))) {

            String peerAddr = socket.getInetAddress().getHostAddress() + ":" + socket.getPort();
            String prompt = "To " + peerName + " (" + peerAddr + ") > ";
            Log.info(tag, "connected to " + peerName + " at " + peerAddr + " (AES+HMAC enabled)");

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
                        // EOF END is still sent in the clear, same as BarebonePeer.java - it is
                        // a control signal, not application data, and keeping it plaintext
                        // means BareboneTrudy.java's existing "EOF END seen, closing" handling
                        // (unmodified) still works for a clean shutdown through the relay.
                        if (line.equals(END)) {
                            Log.info(tag, "peer ended the session (EOF END)");
                            clean = true;
                            break;
                        }
                        String plaintext = tryDecrypt(line, encKey, macKey);
                        if (plaintext == null) {
                            // Either the HMAC didn't match (tampered/forged) or the line
                            // wasn't valid ciphertext at all (truncated/corrupted/garbage).
                            // Either way: reject it, don't display it, keep the connection
                            // open so the conversation can continue.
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

    // --- crypto helpers -----------------------------------------------------------------

    /** SHA-256 of a labelled passphrase, used directly as an AES-256 / HMAC-SHA256 key. */
    private static SecretKeySpec deriveKey(String labelledPassphrase) {
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] keyBytes = sha256.digest(labelledPassphrase.getBytes(StandardCharsets.UTF_8));
            return new SecretKeySpec(keyBytes, "AES");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    /** Encrypt-then-MAC: wire format is Base64(IV(16) || ciphertext || HMAC-SHA256(32)). */
    private static String encrypt(String plaintext, SecretKeySpec encKey, SecretKeySpec macKey) {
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

    /** Verifies the HMAC first (encrypt-then-MAC means we never decrypt unauthenticated
     *  ciphertext), then decrypts. Returns null - never throws - on any failure, so a
     *  tampered or garbage line is simply rejected instead of crashing the reader thread. */
    private static String tryDecrypt(String base64Line, SecretKeySpec encKey, SecretKeySpec macKey) {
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
            // IllegalArgumentException (bad Base64), BadPaddingException (bad key/corrupt
            // ciphertext that happened to pass the MAC check structurally, etc.) all mean
            // the same thing here: not a message we can trust. Reject, don't crash.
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
