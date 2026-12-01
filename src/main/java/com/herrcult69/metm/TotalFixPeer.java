package com.herrcult69.metm;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Act 3 (TotalFix): Act 2's RSA key exchange (see {@link KexPeer}), but each side now
 * exchanges a CA-signed {@link Cert} instead of a bare public key, and verifies it against a
 * pre-trusted CA public key before using it for anything. See docs/ARCHITECTURE.md.
 *
 * Wire protocol:
 *   1. initiator -> responder : "CERT:" + initiator's serialized Cert
 *   2. responder -> initiator : "CERT:" + responder's serialized Cert
 *      (both sides verify the peer's Cert - CA signature and expected name - the instant they
 *      receive it; a failure aborts the connection immediately - see {@link
 *      CertVerificationException})
 *   3. responder -> initiator : "NONCE:" + Base64(32 fresh random bytes N)
 *   4. initiator generates a random 32-byte session key K_S, then
 *      initiator -> responder : "SESSKEY:" + Base64(E), E = RSA-OAEP-SHA256(responder's VERIFIED public key, K_S)
 *   5. initiator -> responder : "PROOF:" + Base64(SHA256withRSA(initiator's private key, N || E))
 *   6. responder checks PROOF against the public key in the initiator's verified Cert, then
 *      RSA-decrypts E with its own private key to recover K_S.
 *
 * Steps 3 and 5 make authentication mutual. A certificate is public, so presenting one proves
 * nothing by itself: the initiator must also sign the responder's fresh nonce with the private
 * key matching its cert. Without them, anyone could send Alice's real cert plus a session key
 * of their own and be accepted by Bob as "Alice", or replay a recorded handshake. The
 * initiator needs no such step from the responder: K_S is encrypted to the responder's
 * verified key, so only the real responder can ever use it.
 *
 * {@link KexTrudy}'s Act 2 attack - substitute her own public key on both legs - no longer
 * works here: whichever side she sends a certificate to will either reject a forged/self-signed
 * one outright, or (if she forwards a real cert unmodified) can no longer be impersonated,
 * because she has no private key matching a certificate the CA actually signed.
 */
final class TotalFixPeer {
    static final String END = "EOF END";

    private static final String RSA_TRANSFORM = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final int SESSION_KEY_LEN = 32; // AES-256 session key, fresh per connection
    private static final int NONCE_LEN = 32;       // responder's per-handshake challenge
    private static final String SIG_ALGO = "SHA256withRSA";

    private static final String AES_ALGO = "AES/CBC/PKCS5Padding";
    private static final int IV_LEN = 16;      // AES block size
    private static final int MAC_LEN = 32;     // HMAC-SHA256 output size

    private TotalFixPeer() {
    }

    /**
     * @param peerName  the role this side is always talking to ("Bob" or "Alice")
     * @param initiator true for Alice (speaks first), false for Bob (listens first)
     * @param ownCert   this side's own CA-signed certificate, sent to the peer as-is
     * @param ownPrivateKey this side's own RSA private key, matching ownCert's public key
     * @param caPublicKey the CA's public key, pre-trusted by both sides, used to verify the peer's cert
     */
    static void chat(String tag, Socket socket, String peerName, boolean initiator,
            Cert ownCert, PrivateKey ownPrivateKey, PublicKey caPublicKey) throws IOException {
        try (Socket s = socket;
             BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()));
             PrintWriter out = new PrintWriter(socket.getOutputStream(), true);
             BufferedReader keyboard = new BufferedReader(new InputStreamReader(System.in))) {

            Log.info(tag, "exchanging CA-signed certificates with " + peerName + "...");
            byte[] sessionKey;
            try {
                sessionKey = initiator
                        ? initiatorHandshake(tag, in, out, peerName, ownCert, ownPrivateKey, caPublicKey)
                        : responderHandshake(tag, in, out, peerName, ownCert, ownPrivateKey, caPublicKey);
            } catch (CertVerificationException e) {
                Log.error(tag, "*** CERT CHECK FAILED *** " + e.getMessage());
                Log.error(tag, "aborting - refusing to continue without a certificate we can verify");
                System.exit(2);
                return;
            } catch (IOException e) {
                // Most commonly: the peer (or whatever's relaying for them) dropped the
                // connection mid-handshake instead of sending a well-formed next message - e.g.
                // an attacker who gave up after realizing their forged cert would fail anyway.
                Log.error(tag, "key exchange did not complete: " + e.getMessage());
                System.exit(2);
                return;
            }
            SecretKeySpec encKey = deriveKey("ENC:", sessionKey);
            SecretKeySpec macKey = deriveKey("MAC:", sessionKey);
            Log.info(tag, "certificate verified and key exchange complete; chat is now AES+HMAC protected");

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

    // --- certificate-verified key exchange -------------------------------------------------

    /** Alice's side: send our cert, read+verify the peer's, read its nonce, then send the session
     *  key plus a signature over (nonce || encrypted session key) proving we hold our private key. */
    static byte[] initiatorHandshake(String tag, BufferedReader in, PrintWriter out,
            String expectedPeerName, Cert ownCert, PrivateKey ownPrivateKey, PublicKey caPublicKey)
            throws IOException {
        out.println("CERT:" + ownCert.serialize());
        Log.info(tag, "sent our CA-signed certificate for \"" + ownCert.name + "\"");

        Cert peerCert = readCertLine(in);
        String certError = Cert.validationError(peerCert, expectedPeerName, caPublicKey);
        if (certError != null) {
            throw new CertVerificationException("peer's " + certError);
        }
        Log.info(tag, "verified peer's CA-signed certificate for \"" + peerCert.name + "\"");
        PublicKey peerPublicKey = peerCert.publicKey();
        byte[] nonce = readBase64Line(in, "NONCE:");

        byte[] sessionKey = new byte[SESSION_KEY_LEN];
        new SecureRandom().nextBytes(sessionKey);
        byte[] encryptedSessionKey = rsaEncrypt(peerPublicKey, sessionKey);
        out.println("SESSKEY:" + Base64.getEncoder().encodeToString(encryptedSessionKey));
        Log.info(tag, "generated a session key and sent it RSA-encrypted under the peer's verified public key");
        out.println("PROOF:" + Base64.getEncoder().encodeToString(
                sign(ownPrivateKey, concat(nonce, encryptedSessionKey))));
        Log.info(tag, "signed the peer's nonce with our private key to prove we are \"" + ownCert.name + "\"");
        return sessionKey;
    }

    /** Bob's side: read+verify the peer's cert, send ours and a fresh nonce, then accept the
     *  session key only if the peer signed (nonce || encrypted session key) with the private key
     *  matching its certificate. */
    static byte[] responderHandshake(String tag, BufferedReader in, PrintWriter out,
            String expectedPeerName, Cert ownCert, PrivateKey ownPrivateKey, PublicKey caPublicKey)
            throws IOException {
        Cert peerCert = readCertLine(in);
        String certError = Cert.validationError(peerCert, expectedPeerName, caPublicKey);
        if (certError != null) {
            throw new CertVerificationException("peer's " + certError);
        }
        Log.info(tag, "verified peer's CA-signed certificate for \"" + peerCert.name + "\"");

        out.println("CERT:" + ownCert.serialize());
        Log.info(tag, "sent our CA-signed certificate for \"" + ownCert.name + "\"");

        byte[] nonce = new byte[NONCE_LEN];
        new SecureRandom().nextBytes(nonce);
        out.println("NONCE:" + Base64.getEncoder().encodeToString(nonce));

        byte[] encryptedSessionKey = readBase64Line(in, "SESSKEY:");
        byte[] proof = readBase64Line(in, "PROOF:");
        if (!verify(peerCert.publicKey(), concat(nonce, encryptedSessionKey), proof)) {
            throw new CertVerificationException("peer presented the certificate for \"" + peerCert.name
                    + "\" but could not prove it holds the matching private key");
        }
        Log.info(tag, "peer proved it holds the private key for \"" + peerCert.name + "\"");
        byte[] sessionKey = rsaDecrypt(ownPrivateKey, encryptedSessionKey);
        Log.info(tag, "decrypted the session key using our private key");
        return sessionKey;
    }

    private static Cert readCertLine(BufferedReader in) throws IOException {
        String line = in.readLine();
        if (line == null || !line.startsWith("CERT:")) {
            throw new IOException("expected CERT line during key exchange, got: " + line);
        }
        try {
            return Cert.parse(line.substring("CERT:".length()));
        } catch (IllegalArgumentException e) {
            throw new IOException("malformed certificate line", e);
        }
    }

    /** Reads one "PREFIX:base64" handshake line; a missing, mislabelled or undecodable line is an
     *  IOException, so a truncated or garbled handshake aborts cleanly. */
    private static byte[] readBase64Line(BufferedReader in, String prefix) throws IOException {
        String line = in.readLine();
        if (line == null || !line.startsWith(prefix)) {
            throw new IOException("expected " + prefix + " line during key exchange, got: " + line);
        }
        try {
            return Base64.getDecoder().decode(line.substring(prefix.length()));
        } catch (IllegalArgumentException e) {
            throw new IOException("malformed " + prefix + " line", e);
        }
    }

    // The proof signs nonce || encryptedSessionKey as one blob with no length delimiter. That is
    // unambiguous only because both parts are fixed-length (NONCE_LEN bytes and one RSA-2048 block
    // = 256 bytes); if the key size or NONCE_LEN ever changes, add a length prefix so the two
    // fields can't be re-split differently.
    private static byte[] sign(PrivateKey key, byte[] data) {
        try {
            Signature sig = Signature.getInstance(SIG_ALGO);
            sig.initSign(key);
            sig.update(data);
            return sig.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("signing failed", e);
        }
    }

    private static boolean verify(PublicKey key, byte[] data, byte[] signature) {
        try {
            Signature sig = Signature.getInstance(SIG_ALGO);
            sig.initVerify(key);
            sig.update(data);
            return sig.verify(signature);
        } catch (GeneralSecurityException e) {
            return false; // a malformed signature is simply not a valid proof
        }
    }

    /** Thrown when a peer's certificate fails to verify against the CA's public key - the
     *  fix working as intended, not a bug. */
    private static final class CertVerificationException extends IOException {
        CertVerificationException(String message) {
            super(message);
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

    // --- AES+HMAC chat (same wire format as EncryptedPeer / KexPeer) -----------------------

    private static SecretKeySpec deriveKey(String label, byte[] sessionKey) {
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            sha256.update(label.getBytes(StandardCharsets.UTF_8));
            byte[] keyBytes = sha256.digest(sessionKey);
            return new SecretKeySpec(keyBytes, "AES");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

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

    private static String tryDecrypt(String base64Line, SecretKeySpec encKey, SecretKeySpec macKey) {
        try {
            byte[] blob = Base64.getDecoder().decode(base64Line);
            if (blob.length < IV_LEN + MAC_LEN) {
                return null;
            }
            int ctLen = blob.length - IV_LEN - MAC_LEN;
            byte[] iv = Arrays.copyOfRange(blob, 0, IV_LEN);
            byte[] ciphertext = Arrays.copyOfRange(blob, IV_LEN, IV_LEN + ctLen);
            byte[] receivedMac = Arrays.copyOfRange(blob, IV_LEN + ctLen, blob.length);

            byte[] ivAndCiphertext = Arrays.copyOfRange(blob, 0, IV_LEN + ctLen);
            byte[] expectedMac = hmac(ivAndCiphertext, macKey);
            if (!MessageDigest.isEqual(expectedMac, receivedMac)) {
                return null;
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
