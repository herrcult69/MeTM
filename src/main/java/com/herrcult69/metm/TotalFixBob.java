package com.herrcult69.metm;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * Stage 4 (TotalFix), Bob's side: accepts as before, but chats over {@link TotalFixPeer} as the
 * responder, presenting a CA-signed certificate instead of a bare public key. Loads his own
 * certificate, private key, and the CA's public key from {@code certs/} (generate these first
 * with {@link CertAuthority}). See DESIGN.md, "Stage 4 - TotalFix".
 */
public class TotalFixBob {
    private static final String TAG = "Bob";

    public static void main(String[] args) throws IOException {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 9000;
        Path certDir = Path.of(args.length > 1 ? args[1] : "certs");

        Cert ownCert = Cert.loadFromFile(certDir.resolve("bob.cert"));
        PrivateKey ownPrivateKey = Cert.loadPrivateKey(certDir.resolve("bob_private.key"));
        PublicKey caPublicKey = Cert.loadCaPublicKey(certDir.resolve("ca_public.key"));
        Log.info(TAG, "loaded our certificate and the CA's public key from " + certDir);

        try (ServerSocket server = new ServerSocket(port)) {
            Log.info(TAG, "listening on " + port + " ...");
            Socket socket = server.accept();
            Log.info(TAG, "connection from " + socket.getRemoteSocketAddress());
            // See BareboneBob.java for why the listener is closed right after accept() - same
            // reasoning applies unchanged here.
            server.close();
            TotalFixPeer.chat(TAG, socket, "Alice", false, ownCert, ownPrivateKey, caPublicKey);
        }
    }
}
