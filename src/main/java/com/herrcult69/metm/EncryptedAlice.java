package com.herrcult69.metm;

import java.io.IOException;
import java.net.ConnectException;
import java.net.Socket;

/**
 * Step 3's fix, Alice's side: identical dialing behaviour to {@link BareboneAlice}, but chats
 * over {@link EncryptedPeer} instead of {@link BarebonePeer} - every line is now AES+HMAC
 * protected. See IMPLEMENTATION.md, "Step 3: the fix".
 *
 * EncryptedAlice and EncryptedBob MUST be started with the same passphrase (args[2] / args[1]
 * respectively) or neither side will be able to decrypt/authenticate the other's messages -
 * this demo defaults both to the same hardcoded passphrase so it works out of the box, but
 * that passphrase is for the demo only, not a real secret.
 */
public class EncryptedAlice {
    private static final String TAG = "Alice";

    public static void main(String[] args) throws IOException {
        String host = args.length > 0 ? args[0] : "192.168.0.152";  // Bob's REAL ip - never Trudy's
        int port    = args.length > 1 ? Integer.parseInt(args[1]) : 9000;
        String passphrase = args.length > 2 ? args[2] : EncryptedPeer.DEMO_DEFAULT_PASSPHRASE;

        Log.info(TAG, "dialing Bob at " + host + ":" + port + " ...");
        try (Socket socket = new Socket(host, port)) {
            EncryptedPeer.chat(TAG, socket, "Bob", passphrase);
        } catch (ConnectException e) {
            Log.error(TAG, "cannot reach " + host + ":" + port + " (" + e.getMessage() + ")");
            System.exit(2);
        }
    }
}
