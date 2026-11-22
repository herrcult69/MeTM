package com.herrcult69.metm;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;

/**
 * Step 3's fix, Bob's side: identical accept behaviour to {@link BareboneBob}, but chats over
 * {@link EncryptedPeer} instead of {@link BarebonePeer} - every line is now AES+HMAC protected.
 * See IMPLEMENTATION.md, "Step 3: the fix".
 *
 * Must be started with the same passphrase as EncryptedAlice (args[1]) or neither side can
 * decrypt/authenticate the other's messages.
 */
public class EncryptedBob {
    private static final String TAG = "Bob";

    public static void main(String[] args) throws IOException {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 9000;
        String passphrase = args.length > 1 ? args[1] : EncryptedPeer.DEMO_DEFAULT_PASSPHRASE;

        try (ServerSocket server = new ServerSocket(port)) {
            Log.info(TAG, "listening on " + port + " ...");
            Socket socket = server.accept();
            Log.info(TAG, "connection from " + socket.getRemoteSocketAddress());
            // See BareboneBob.java for why the listener is closed right after accept() - same
            // reasoning applies unchanged here.
            server.close();
            EncryptedPeer.chat(TAG, socket, "Alice", passphrase);
        }
    }
}
