package com.herrcult69.metm;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.ConnectException;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.KeyPair;
import java.security.KeyPairGenerator;

import javax.crypto.spec.SecretKeySpec;

/**
 * Stage 3 (Kex)'s core demo: Trudy intercepts the RSA key exchange between {@link KexAlice}
 * and {@link KexBob} and substitutes her own public key on both legs, ending up with two
 * independent session keys - one shared with Alice, one shared with Bob. She decrypts every
 * line from one side, can read or rewrite the plaintext, then re-encrypts it under the other
 * leg's key before forwarding. Both Alice and Bob believe they have a secure, authenticated
 * channel; in fact Trudy reads and can rewrite everything. See DESIGN.md, "Stage 3 - Kex".
 *
 * This is exactly {@link BareboneTrudy}'s job (sit in the middle, read Alice's and Bob's
 * sockets, relay between them) but with a real key exchange to attack instead of a passphrase
 * to ignore - so unlike BareboneTrudy, this class cannot stay a dumb byte relay; it has to
 * complete two separate handshakes and decrypt/re-encrypt every line in both directions.
 *
 * Stage 4 (TotalFix) is the fix: once Alice and Bob verify each other's public key against a
 * CA signature before trusting it, this same substitution attack is rejected by whichever side
 * receives Trudy's unsigned/forged key, and the connection aborts instead of completing.
 *
 * This same class can be pointed at either stage. If the peer's first handshake line is
 * "PUBKEY:" (Stage 3), she runs the full substitution attack above. If it's "CERT:" instead
 * (Stage 4, {@link TotalFixPeer}), she has no CA private key to forge a certificate that
 * would actually verify - see {@link #attemptForgedCertAttack}, which demonstrates exactly
 * that failure instead of crashing on an unrecognized line.
 */
public class KexTrudy {
    private static final String TAG = "Trudy";
    private static final String END = "EOF END";

    // live attack state, toggled from Trudy's keyboard - same commands as BareboneTrudy, but
    // now operating on the decrypted PLAINTEXT instead of opaque ciphertext, because Trudy
    // actually holds both session keys.
    private static volatile String findText = null;      // /replace a=b
    private static volatile String replaceText = null;
    private static volatile String dropText = null;      // /drop xyz

    public static void main(String[] args) throws IOException {
        int listenPort = args.length > 0 ? Integer.parseInt(args[0]) : 6000;   // iptables REDIRECTs here
        String bobHost = args.length > 1 ? args[1] : "192.168.0.152";          // real Bob
        int bobPort    = args.length > 2 ? Integer.parseInt(args[2]) : 9000;

        try (ServerSocket server = new ServerSocket(listenPort)) {
            Log.info(TAG, "listening on " + listenPort + "; will relay to real Bob at "
                    + bobHost + ":" + bobPort);
            Socket alice = server.accept();
            Log.info(TAG, "Alice connected from " + alice.getRemoteSocketAddress());
            Socket bob = connectToBob(bobHost, bobPort);
            Log.info(TAG, "connected onward to Bob at " + bob.getRemoteSocketAddress());

            PrintWriter toAlice = new PrintWriter(alice.getOutputStream(), true);
            PrintWriter toBob   = new PrintWriter(bob.getOutputStream(), true);
            BufferedReader fromAlice = new BufferedReader(new InputStreamReader(alice.getInputStream()));
            BufferedReader fromBob   = new BufferedReader(new InputStreamReader(bob.getInputStream()));

            // Alice thinks she's completing a key exchange with Bob; really it's with us. Peek
            // her first handshake line ourselves to tell which stage she's running: Stage 3
            // (Kex) sends "PUBKEY:" and can be substitution-attacked; Stage 4 (TotalFix) sends
            // "CERT:" instead, which we have no CA private key to forge convincingly.
            String aliceFirstLine = fromAlice.readLine();
            if (aliceFirstLine == null) {
                Log.error(TAG, "Alice disconnected before sending anything");
                return;
            }
            if (aliceFirstLine.startsWith("CERT:")) {
                attemptForgedCertAttack(aliceFirstLine, fromAlice, toAlice);
                return; // demo over - TotalFix blocked us before we ever reached the real Bob
            }
            if (!aliceFirstLine.startsWith("PUBKEY:")) {
                Log.error(TAG, "unrecognized handshake line from Alice: " + aliceFirstLine);
                return;
            }

            // We play "responder" on Alice's leg (she speaks first, exactly as KexBob would).
            Log.info(TAG, "intercepting Alice's key exchange, impersonating Bob...");
            Log.info(TAG, "received Alice's RSA public key");
            byte[] sessionKeyWithAlice = KexPeer.responderHandshakeAfterPubkey(TAG, fromAlice, toAlice);
            Log.info(TAG, "got a session key with Alice - she believes she is now talking to Bob");

            // Now we open our own, separate key exchange with the real Bob, playing
            // "initiator" (we speak first, exactly as KexAlice would).
            Log.info(TAG, "starting our own key exchange with the real Bob, impersonating Alice...");
            byte[] sessionKeyWithBob = KexPeer.initiatorHandshake(TAG, fromBob, toBob);
            Log.info(TAG, "got a session key with Bob - he believes he is now talking to Alice");

            SecretKeySpec aliceEnc = KexPeer.deriveKey("ENC:", sessionKeyWithAlice);
            SecretKeySpec aliceMac = KexPeer.deriveKey("MAC:", sessionKeyWithAlice);
            SecretKeySpec bobEnc   = KexPeer.deriveKey("ENC:", sessionKeyWithBob);
            SecretKeySpec bobMac   = KexPeer.deriveKey("MAC:", sessionKeyWithBob);
            Log.info(TAG, "both legs keyed; chat is now fully visible to us in plaintext");

            // Two independent directions: decrypt under the sender's leg, re-encrypt under
            // the receiver's leg.
            Thread a2b = new Thread(() ->
                    pump("Alice->Bob", fromAlice, toBob, aliceEnc, aliceMac, bobEnc, bobMac), "a2b");
            Thread b2a = new Thread(() ->
                    pump("Bob->Alice", fromBob, toAlice, bobEnc, bobMac, aliceEnc, aliceMac), "b2a");
            a2b.setDaemon(true);
            b2a.setDaemon(true);
            a2b.start();
            b2a.start();

            operatorConsole(toAlice, toBob, aliceEnc, aliceMac, bobEnc, bobMac);
        }
    }

    /**
     * Stage 4 (TotalFix) target detected: Alice sent a "CERT:" line instead of "PUBKEY:". Try
     * the same substitution idea anyway - forge a certificate claiming to be "Bob" - and watch
     * it fail, because we have no CA private key to sign it with. The best we can do is sign
     * it with a key WE generated, which produces a syntactically valid but unverifiable
     * certificate: exactly option 2 from DESIGN.md's "Trudy's three options, all failing".
     */
    private static void attemptForgedCertAttack(String aliceCertLine, BufferedReader fromAlice, PrintWriter toAlice) {
        try {
            Cert realAliceCert = Cert.parse(aliceCertLine.substring("CERT:".length()));
            Log.info(TAG, "intercepted Alice's real CA-signed certificate for \"" + realAliceCert.name + "\"");

            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            KeyPair trudyKeys = kpg.generateKeyPair();
            Cert forged = Cert.forge("Bob", trudyKeys.getPublic(), trudyKeys.getPrivate());
            Log.info(TAG, "forging a certificate claiming to be \"Bob\" - no CA private key available, "
                    + "so it's self-signed and will not verify");

            toAlice.println("CERT:" + forged.serialize());
            Log.info(TAG, "sent the forged certificate to Alice; waiting to see if TotalFix catches it...");

            String reply = fromAlice.readLine();
            if (reply == null) {
                Log.info(TAG, "Alice closed the connection without completing the handshake - "
                        + "certificate check failed on her end, as expected. Stage 4 (TotalFix) "
                        + "blocks this attack.");
            } else {
                Log.error(TAG, "unexpected reply from Alice: " + reply + " (forged cert may have been accepted!)");
            }
        } catch (Exception e) {
            Log.info(TAG, "forged certificate attack attempt ended (connection closed): " + e);
        }
    }

    /** Same retry rationale as BareboneTrudy.connectToBob. */
    private static Socket connectToBob(String bobHost, int bobPort) throws IOException {
        while (true) {
            try {
                return new Socket(bobHost, bobPort);
            } catch (ConnectException e) {
                Log.info(TAG, "Bob not accepting yet at " + bobHost + ":" + bobPort
                        + " (" + e.getMessage() + "), retrying in 1s...");
                try {
                    Thread.sleep(1000);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw new IOException("interrupted while waiting for Bob", ie);
                }
            }
        }
    }

    /** Relay one direction: decrypt under (decEnc, decMac), optionally eavesdrop/tamper the
     *  plaintext, then re-encrypt under (encEnc, encMac) before forwarding to peerOut. */
    private static void pump(String dir, BufferedReader in, PrintWriter peerOut,
            SecretKeySpec decEnc, SecretKeySpec decMac, SecretKeySpec encEnc, SecretKeySpec encMac) {
        try {
            String line;
            while ((line = in.readLine()) != null) {
                if (line.equals(END)) {
                    Log.info(TAG, dir + ": EOF END seen, closing");
                    synchronized (peerOut) { peerOut.println(END); }
                    break;
                }

                String plaintext = KexPeer.tryDecrypt(line, decEnc, decMac);
                if (plaintext == null) {
                    // Shouldn't happen against our own two legs; forward raw rather than
                    // silently eat a line we can't make sense of.
                    Log.error(TAG, dir + ": could not decrypt a line under our own session key "
                            + "(unexpected) - forwarding raw");
                    synchronized (peerOut) { peerOut.println(line); }
                    continue;
                }

                if (dropText != null && plaintext.contains(dropText)) {
                    Log.info(TAG, dir + ": DROPPED \"" + plaintext + "\"");
                    continue;
                }

                String out = plaintext;
                if (findText != null && plaintext.contains(findText)) {
                    out = plaintext.replace(findText, replaceText);
                    Log.info(TAG, dir + ": EAVESDROPPED \"" + plaintext + "\", TAMPERED -> \"" + out + "\"");
                } else {
                    Log.info(TAG, dir + ": EAVESDROPPED \"" + plaintext + "\"");
                }

                synchronized (peerOut) { peerOut.println(KexPeer.encrypt(out, encEnc, encMac)); }
            }
        } catch (IOException e) {
            Log.error(TAG, dir + ": " + e);
        }
        System.exit(0);
    }

    /** Trudy's own keyboard: inject forged plaintext lines into either side, properly
     *  encrypted/authenticated under that side's session key so they pass as genuine. */
    private static void operatorConsole(PrintWriter toAlice, PrintWriter toBob,
            SecretKeySpec aliceEnc, SecretKeySpec aliceMac, SecretKeySpec bobEnc, SecretKeySpec bobMac)
            throws IOException {
        BufferedReader k = new BufferedReader(new InputStreamReader(System.in));
        help();
        String cmd;
        while ((cmd = k.readLine()) != null) {
            if (cmd.startsWith("/toalice ")) {
                String text = cmd.substring("/toalice ".length());
                String line = KexPeer.encrypt(text, aliceEnc, aliceMac);
                synchronized (toAlice) { toAlice.println(line); }
                Log.info(TAG, "INJECTED to Alice (as Bob): " + text);
            } else if (cmd.startsWith("/tobob ")) {
                String text = cmd.substring("/tobob ".length());
                String line = KexPeer.encrypt(text, bobEnc, bobMac);
                synchronized (toBob) { toBob.println(line); }
                Log.info(TAG, "INJECTED to Bob (as Alice): " + text);
            } else if (cmd.startsWith("/replace ")) {
                String body = cmd.substring("/replace ".length());
                int eq = body.indexOf('=');
                if (eq > 0) {
                    findText = body.substring(0, eq);
                    replaceText = body.substring(eq + 1);
                    Log.info(TAG, "tamper ON: \"" + findText + "\" -> \"" + replaceText + "\"");
                } else {
                    Log.info(TAG, "usage: /replace find=replacement");
                }
            } else if (cmd.equals("/noreplace")) {
                findText = null;
                replaceText = null;
                Log.info(TAG, "tamper OFF");
            } else if (cmd.startsWith("/drop ")) {
                dropText = cmd.substring("/drop ".length());
                Log.info(TAG, "drop ON for lines containing: " + dropText);
            } else if (cmd.equals("/nodrop")) {
                dropText = null;
                Log.info(TAG, "drop OFF");
            } else if (cmd.equals("/help")) {
                help();
            } else {
                Log.info(TAG, "unknown command; /help for the list");
            }
        }
    }

    private static void help() {
        Log.info(TAG, "commands: /toalice <msg>  /tobob <msg>  /replace a=b  "
                + "/noreplace  /drop x  /nodrop  /help");
    }
}
