package com.herrcult69.metm;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;

/**
 * Stage 3 (Kex), Bob's side: accepts as before, but chats over {@link KexPeer} as the
 * responder - Bob listens for the peer's public key before sending his own. See DESIGN.md,
 * "Stage 3 - Kex".
 */
public class KexBob {
    private static final String TAG = "Bob";

    public static void main(String[] args) throws IOException {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 9000;

        try (ServerSocket server = new ServerSocket(port)) {
            Log.info(TAG, "listening on " + port + " ...");
            Socket socket = server.accept();
            Log.info(TAG, "connection from " + socket.getRemoteSocketAddress());
            // See BareboneBob.java for why the listener is closed right after accept() - same
            // reasoning applies unchanged here.
            server.close();
            KexPeer.chat(TAG, socket, "Alice", false);
        }
    }
}
