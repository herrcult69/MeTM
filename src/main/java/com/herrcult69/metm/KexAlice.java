package com.herrcult69.metm;

import java.io.IOException;
import java.net.ConnectException;
import java.net.Socket;

/**
 * Act 2 (Kex), Alice's side: dials Bob as before, but chats over {@link KexPeer} as the
 * initiator - Alice speaks first in the RSA key exchange. No passphrase needed; the session
 * key is agreed over the wire. See docs/ARCHITECTURE.md.
 */
public class KexAlice {
    private static final String TAG = "Alice";

    public static void main(String[] args) throws IOException {
        String host = args.length > 0 ? args[0] : DemoConfig.bobHost();  // Bob's REAL ip - never Trudy's
        int port    = args.length > 1 ? Integer.parseInt(args[1]) : 9000;

        Log.info(TAG, "dialing Bob at " + host + ":" + port + " ...");
        try (Socket socket = new Socket(host, port)) {
            KexPeer.chat(TAG, socket, "Bob", true);
        } catch (ConnectException e) {
            Log.error(TAG, "cannot reach " + host + ":" + port + " (" + e.getMessage() + ")");
            System.exit(2);
        }
    }
}
