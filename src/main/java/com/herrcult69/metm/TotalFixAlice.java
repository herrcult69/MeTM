package com.herrcult69.metm;

import java.io.IOException;
import java.net.ConnectException;
import java.net.Socket;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * Stage 4 (TotalFix), Alice's side: dials Bob as before, but chats over {@link TotalFixPeer} as
 * the initiator, presenting a CA-signed certificate instead of a bare public key. Loads her own
 * certificate, private key, and the CA's public key from {@code certs/} (generate these first
 * with {@link CertAuthority}). See DESIGN.md, "Stage 4 - TotalFix".
 */
public class TotalFixAlice {
    private static final String TAG = "Alice";

    public static void main(String[] args) throws IOException {
        String host = args.length > 0 ? args[0] : "192.168.0.152";  // Bob's REAL ip - never Trudy's
        int port    = args.length > 1 ? Integer.parseInt(args[1]) : 9000;
        Path certDir = Path.of(args.length > 2 ? args[2] : "certs");

        Cert ownCert = Cert.loadFromFile(certDir.resolve("alice.cert"));
        PrivateKey ownPrivateKey = Cert.loadPrivateKey(certDir.resolve("alice_private.key"));
        PublicKey caPublicKey = Cert.loadCaPublicKey(certDir.resolve("ca_public.key"));
        Log.info(TAG, "loaded our certificate and the CA's public key from " + certDir);

        Log.info(TAG, "dialing Bob at " + host + ":" + port + " ...");
        try (Socket socket = new Socket(host, port)) {
            TotalFixPeer.chat(TAG, socket, "Bob", true, ownCert, ownPrivateKey, caPublicKey);
        } catch (ConnectException e) {
            Log.error(TAG, "cannot reach " + host + ":" + port + " (" + e.getMessage() + ")");
            System.exit(2);
        }
    }
}
