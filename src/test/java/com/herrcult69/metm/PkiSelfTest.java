package com.herrcult69.metm;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PipedReader;
import java.io.PipedWriter;
import java.io.PrintWriter;
import java.io.Writer;
import java.net.Socket;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.RSAPublicKeySpec;
import java.util.Arrays;
import java.util.Base64;

/**
 * Zero-dependency self-test for the PKI enrollment flow. The project ships with no test
 * framework (and must stay dependency-free), so this is a plain {@code main} that runs a set of
 * named checks, prints PASS/FAIL for each, and exits non-zero if any failed.
 *
 * Run (from the project root, after a build):
 *   java -cp target/classes:target/test-classes com.herrcult69.metm.PkiSelfTest
 */
public final class PkiSelfTest {

    private static int failures = 0;

    private PkiSelfTest() {
    }

    public static void main(String[] args) throws Exception {
        task1_certCsrHelpers();
        task2_nameCheck();
        task3_caServer();
        task4_enroll();
        task5_endToEndHandshake();
        reviewFixes_regressions();
        initiatorMustProveKeyPossession();

        System.out.println();
        if (failures == 0) {
            System.out.println("ALL CHECKS PASSED");
        } else {
            System.out.println(failures + " CHECK(S) FAILED");
            System.exit(1);
        }
    }

    // --- Task 1: CSR helpers and signCsr ---------------------------------------------------

    private static void task1_certCsrHelpers() throws Exception {
        KeyPair alice = rsa();

        // csr_roundtrip: the pubkey recovered from the CSR body equals the original public key.
        String csr = Cert.csr("Alice", alice.getPublic());
        String body = csr.substring(csr.indexOf(':') + 1);
        PublicKey recovered = Cert.publicKeyFromBase64(body);
        check(samePublicKey(recovered, alice.getPublic()), "csr_roundtrip");

        // signCsr_produces_verifiable_cert
        KeyPair ca = rsa();
        Cert cert = Cert.signCsr(Cert.csr("Alice", alice.getPublic()), ca.getPrivate());
        check(cert.name.equals("Alice")
                        && cert.verify(ca.getPublic())
                        && samePublicKey(cert.publicKey(), alice.getPublic()),
                "signCsr_produces_verifiable_cert");

        // signCsr_rejects_malformed
        boolean threw = false;
        try {
            Cert.signCsr("no-colon-here", ca.getPrivate());
        } catch (IllegalArgumentException e) {
            threw = true;
        }
        check(threw, "signCsr_rejects_malformed");
    }

    // --- Task 2: peer-certificate name check -----------------------------------------------

    private static void task2_nameCheck() throws Exception {
        KeyPair ca = rsa();
        KeyPair bob = rsa();

        Cert bobCert = Cert.signCsr(Cert.csr("Bob", bob.getPublic()), ca.getPrivate());
        check(Cert.validationError(bobCert, "Bob", ca.getPublic()) == null,
                "namecheck_accepts_matching");

        Cert malloryCert = Cert.signCsr(Cert.csr("Mallory", bob.getPublic()), ca.getPrivate());
        check(Cert.validationError(malloryCert, "Bob", ca.getPublic()) != null,
                "namecheck_rejects_wrong_name");

        // A cert claiming "Bob" but signed by a non-CA key (Cert.forge).
        KeyPair trudy = rsa();
        Cert forged = Cert.forge("Bob", bob.getPublic(), trudy.getPrivate());
        check(Cert.validationError(forged, "Bob", ca.getPublic()) != null,
                "namecheck_rejects_bad_signature");
    }

    // --- Task 3: persistent-key CA server --------------------------------------------------

    private static void task3_caServer() throws Exception {
        // ca_persistent_key: a second load returns the same key, not a fresh one.
        Path caDir = Files.createTempDirectory("metm-ca");
        KeyPair first = CertAuthority.loadOrCreateCaKeyPair(caDir);
        KeyPair second = CertAuthority.loadOrCreateCaKeyPair(caDir);
        check(samePublicKey(first.getPublic(), second.getPublic()), "ca_persistent_key");

        // ca_handles_csr: a well-formed CSR yields a verifiable cert + the CA public key.
        KeyPair ca = CertAuthority.loadOrCreateCaKeyPair(Files.createTempDirectory("metm-ca"));
        KeyPair alice = rsa();
        String resp = CertAuthority.handleCsrLine("CSR:" + Cert.csr("Alice", alice.getPublic()), ca);
        String[] lines = resp.split("\n");
        boolean okCsr = lines.length == 2
                && lines[0].startsWith("CERT:")
                && lines[1].equals("CAPUB:" + b64(ca.getPublic()))
                && Cert.parse(lines[0].substring("CERT:".length())).verify(ca.getPublic())
                && Cert.parse(lines[0].substring("CERT:".length())).name.equals("Alice");
        check(okCsr, "ca_handles_csr");

        // ca_rejects_malformed_csr: no throw, an ERROR: response.
        check(CertAuthority.handleCsrLine("CSR:garbage", ca).startsWith("ERROR:"),
                "ca_rejects_malformed_csr");

        // ca_server_serves_two: the accept loop keeps serving after the first enrollment.
        int port = freePort();
        Path serverDir = Files.createTempDirectory("metm-ca");
        Thread server = new Thread(() -> {
            try {
                CertAuthority.main(new String[]{String.valueOf(port), serverDir.toString()});
            } catch (Exception ignored) {
            }
        }, "ca-server");
        server.setDaemon(true);
        server.start();
        boolean one = enrollOverSocket(port, "Alice");
        boolean two = enrollOverSocket(port, "Bob");
        check(one && two, "ca_server_serves_two");
    }

    /** Connects to a CA server, submits a CSR for name, and returns true if the returned cert
     *  verifies against the returned CA public key and carries the requested name. */
    private static boolean enrollOverSocket(int port, String name) throws Exception {
        KeyPair kp = rsa();
        try (Socket sock = connectWithRetry("127.0.0.1", port, 3000);
             Writer out = new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8);
             BufferedReader in = new BufferedReader(new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8))) {
            out.write("CSR:" + Cert.csr(name, kp.getPublic()) + "\n");
            out.flush();
            String certLine = in.readLine();
            String caPubLine = in.readLine();
            if (certLine == null || caPubLine == null
                    || !certLine.startsWith("CERT:") || !caPubLine.startsWith("CAPUB:")) {
                return false;
            }
            Cert cert = Cert.parse(certLine.substring("CERT:".length()));
            PublicKey caPub = Cert.publicKeyFromBase64(caPubLine.substring("CAPUB:".length()));
            return cert.verify(caPub) && cert.name.equals(name);
        }
    }

    private static int freePort() throws Exception {
        try (ServerSocket s = new ServerSocket(0)) {
            return s.getLocalPort();
        }
    }

    private static Socket connectWithRetry(String host, int port, long timeoutMs) throws Exception {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (true) {
            try {
                return new Socket(host, port);
            } catch (Exception e) {
                if (System.currentTimeMillis() > deadline) {
                    throw e;
                }
                Thread.sleep(50);
            }
        }
    }

    private static String b64(PublicKey key) {
        return Base64.getEncoder().encodeToString(key.getEncoded());
    }

    // --- Task 4: Enroll client (local keygen + CSR submission) -----------------------------

    private static void task4_enroll() throws Exception {
        int port = freePort();
        Path caDir = Files.createTempDirectory("metm-ca");
        Thread server = new Thread(() -> {
            try {
                CertAuthority.main(new String[]{String.valueOf(port), caDir.toString()});
            } catch (Exception ignored) {
            }
        }, "ca-server-enroll");
        server.setDaemon(true);
        server.start();
        connectWithRetry("127.0.0.1", port, 3000).close(); // wait until the CA is accepting

        // enroll_end_to_end: files written, cert verifies against the CA, and the cert's public
        // key matches the locally-kept private key (a self-consistent enrolled identity).
        Path aliceDir = Files.createTempDirectory("metm-alice");
        Enroll.enroll("Alice", "127.0.0.1", port, aliceDir);
        boolean filesExist = Files.exists(aliceDir.resolve("alice_private.key"))
                && Files.exists(aliceDir.resolve("alice.cert"))
                && Files.exists(aliceDir.resolve("ca_public.key"));
        Cert cert = Cert.loadFromFile(aliceDir.resolve("alice.cert"));
        PublicKey caPub = Cert.loadCaPublicKey(aliceDir.resolve("ca_public.key"));
        RSAPrivateCrtKey priv = (RSAPrivateCrtKey) Cert.loadPrivateKey(aliceDir.resolve("alice_private.key"));
        PublicKey derivedFromPriv = KeyFactory.getInstance("RSA")
                .generatePublic(new RSAPublicKeySpec(priv.getModulus(), priv.getPublicExponent()));
        boolean consistent = cert.name.equals("Alice")
                && cert.verify(caPub)
                && samePublicKey(derivedFromPriv, cert.publicKey());
        check(filesExist && consistent, "enroll_end_to_end");

        // enroll_twice_ok: re-running into the same dir still yields a cert that verifies.
        Enroll.enroll("Alice", "127.0.0.1", port, aliceDir);
        Cert cert2 = Cert.loadFromFile(aliceDir.resolve("alice.cert"));
        PublicKey caPub2 = Cert.loadCaPublicKey(aliceDir.resolve("ca_public.key"));
        check(cert2.verify(caPub2) && cert2.name.equals("Alice"), "enroll_twice_ok");
    }

    // --- Task 5: end-to-end enrolled handshake + wrong-name rejection ----------------------

    private static void task5_endToEndHandshake() throws Exception {
        int port = freePort();
        Path caDir = Files.createTempDirectory("metm-ca");
        Thread serverT = new Thread(() -> {
            try {
                CertAuthority.main(new String[]{String.valueOf(port), caDir.toString()});
            } catch (Exception ignored) {
            }
        }, "ca-server-e2e");
        serverT.setDaemon(true);
        serverT.start();
        connectWithRetry("127.0.0.1", port, 3000).close(); // wait until the CA is accepting

        Path aliceDir = Files.createTempDirectory("metm-alice");
        Path bobDir = Files.createTempDirectory("metm-bob");
        Path malloryDir = Files.createTempDirectory("metm-mallory");
        Enroll.enroll("Alice", "127.0.0.1", port, aliceDir);
        Enroll.enroll("Bob", "127.0.0.1", port, bobDir);
        Enroll.enroll("Mallory", "127.0.0.1", port, malloryDir);

        Cert aliceCert = Cert.loadFromFile(aliceDir.resolve("alice.cert"));
        PrivateKey alicePriv = Cert.loadPrivateKey(aliceDir.resolve("alice_private.key"));
        Cert bobCert = Cert.loadFromFile(bobDir.resolve("bob.cert"));
        PrivateKey bobPriv = Cert.loadPrivateKey(bobDir.resolve("bob_private.key"));
        Cert malloryCert = Cert.loadFromFile(malloryDir.resolve("mallory.cert"));
        PrivateKey malloryPriv = Cert.loadPrivateKey(malloryDir.resolve("mallory_private.key"));
        PublicKey caPub = Cert.loadCaPublicKey(aliceDir.resolve("ca_public.key"));

        // handshake_enrolled_peers_agree: two honestly-enrolled peers derive the same session key.
        byte[][] bobKey = new byte[1][];
        {
            PipedWriter a2bW = new PipedWriter();
            BufferedReader bobIn = new BufferedReader(new PipedReader(a2bW));
            PipedWriter b2aW = new PipedWriter();
            BufferedReader aliceIn = new BufferedReader(new PipedReader(b2aW));
            PrintWriter aliceOut = new PrintWriter(a2bW, true);
            PrintWriter bobOut = new PrintWriter(b2aW, true);
            Thread bobT = new Thread(() -> {
                try {
                    bobKey[0] = TotalFixPeer.responderHandshake("Bob", bobIn, bobOut, "Alice",
                            bobCert, bobPriv, caPub);
                } catch (Exception ignored) {
                }
            }, "bob-handshake");
            bobT.setDaemon(true);
            bobT.start();
            byte[] aliceKey = TotalFixPeer.initiatorHandshake("Alice", aliceIn, aliceOut, "Bob",
                    aliceCert, alicePriv, caPub);
            bobT.join(3000);
            check(aliceKey != null && aliceKey.length == 32
                            && bobKey[0] != null && Arrays.equals(aliceKey, bobKey[0]),
                    "handshake_enrolled_peers_agree");
        }

        // handshake_rejects_wrong_name: a CA-signed cert for "Mallory" is refused when Alice
        // expects "Bob".
        {
            PipedWriter a2bW = new PipedWriter();
            BufferedReader malIn = new BufferedReader(new PipedReader(a2bW));
            PipedWriter b2aW = new PipedWriter();
            BufferedReader aliceIn = new BufferedReader(new PipedReader(b2aW));
            PrintWriter aliceOut = new PrintWriter(a2bW, true);
            PrintWriter malOut = new PrintWriter(b2aW, true);
            Thread malT = new Thread(() -> {
                try {
                    TotalFixPeer.responderHandshake("Mallory", malIn, malOut, "Alice",
                            malloryCert, malloryPriv, caPub);
                } catch (Exception ignored) {
                }
            }, "mallory-handshake");
            malT.setDaemon(true);
            malT.start();
            boolean rejected = false;
            try {
                TotalFixPeer.initiatorHandshake("Alice", aliceIn, aliceOut, "Bob",
                        aliceCert, alicePriv, caPub);
            } catch (IOException e) {
                rejected = true;
            }
            malT.join(3000);
            check(rejected, "handshake_rejects_wrong_name");
        }
    }

    // --- Bob must not accept "Alice" on the strength of her (public) certificate alone ----------

    /**
     * Friend's-eval finding: Bob verified Alice's certificate but never made the initiator prove
     * it holds Alice's private key. Certificates are public, so anyone could present Alice's
     * cert, encrypt their own session key to Bob's public key, and be accepted as "Alice"; and
     * because Bob contributed nothing fresh, a recorded honest handshake could be replayed.
     */
    private static void initiatorMustProveKeyPossession() throws Exception {
        KeyPair ca = rsa();
        KeyPair aliceKp = rsa();
        KeyPair bobKp = rsa();
        Cert aliceCert = Cert.sign("Alice", aliceKp.getPublic(), ca.getPrivate());
        Cert bobCert = Cert.sign("Bob", bobKp.getPublic(), ca.getPrivate());
        PublicKey caPub = ca.getPublic();

        // impersonator_with_alices_cert_rejected: present Alice's real cert, then do everything
        // possible without her private key (encrypt a session key to Bob's real public key).
        {
            PipedWriter toBobW = new PipedWriter();
            BufferedReader bobIn = new BufferedReader(new PipedReader(toBobW, 65536));
            PipedWriter fromBobW = new PipedWriter();
            BufferedReader trudyIn = new BufferedReader(new PipedReader(fromBobW, 65536));
            byte[][] bobKey = startBobResponder(bobIn, new PrintWriter(fromBobW, true), bobCert,
                    bobKp.getPrivate(), caPub);
            PrintWriter trudyOut = new PrintWriter(toBobW, true);
            trudyOut.println("CERT:" + aliceCert.serialize());
            trudyIn.readLine(); // Bob's CERT line
            byte[] k = new byte[32];
            new java.security.SecureRandom().nextBytes(k);
            javax.crypto.Cipher rsaOaep = javax.crypto.Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            rsaOaep.init(javax.crypto.Cipher.ENCRYPT_MODE, bobCert.publicKey());
            trudyOut.println("SESSKEY:" + Base64.getEncoder().encodeToString(rsaOaep.doFinal(k)));
            trudyOut.close(); // nothing else she can produce
            Thread.sleep(1500);
            check(bobKey[0] == null, "impersonator_with_alices_cert_rejected");
        }

        // replayed_alice_handshake_rejected: record every line the real Alice sends in an honest
        // handshake, then replay them verbatim to a fresh Bob.
        java.util.List<String> recorded = new java.util.ArrayList<>();
        {
            PipedWriter aliceW = new PipedWriter();
            BufferedReader tapIn = new BufferedReader(new PipedReader(aliceW, 65536));
            PipedWriter toBobW = new PipedWriter();
            BufferedReader bobIn = new BufferedReader(new PipedReader(toBobW, 65536));
            PipedWriter fromBobW = new PipedWriter();
            BufferedReader aliceIn = new BufferedReader(new PipedReader(fromBobW, 65536));
            PrintWriter tapOut = new PrintWriter(toBobW, true);
            Thread tap = new Thread(() -> {
                try {
                    String line;
                    while ((line = tapIn.readLine()) != null) {
                        recorded.add(line);
                        tapOut.println(line);
                    }
                } catch (IOException ignored) {
                }
            }, "tap");
            tap.setDaemon(true);
            tap.start();
            byte[][] bobKey = startBobResponder(bobIn, new PrintWriter(fromBobW, true), bobCert,
                    bobKp.getPrivate(), caPub);
            byte[] aliceKey = honestAliceHandshake(aliceIn, new PrintWriter(aliceW, true), aliceCert,
                    aliceKp.getPrivate(), caPub);
            Thread.sleep(500);
            check(aliceKey != null && Arrays.equals(aliceKey, bobKey[0]), "honest_handshake_still_agrees");
        }
        {
            PipedWriter toBobW = new PipedWriter();
            BufferedReader bobIn = new BufferedReader(new PipedReader(toBobW, 65536));
            PipedWriter fromBobW = new PipedWriter();
            byte[][] bobKey = startBobResponder(bobIn, new PrintWriter(fromBobW, true), bobCert,
                    bobKp.getPrivate(), caPub);
            PrintWriter replayOut = new PrintWriter(toBobW, true);
            for (String line : new java.util.ArrayList<>(recorded)) {
                replayOut.println(line);
            }
            replayOut.close();
            Thread.sleep(1500);
            check(!recorded.isEmpty() && bobKey[0] == null, "replayed_alice_handshake_rejected");
        }
    }

    /** Runs Bob's responder handshake on its own thread; slot [0] holds the key iff he accepted. */
    private static byte[][] startBobResponder(BufferedReader in, PrintWriter out, Cert bobCert,
            PrivateKey bobPriv, PublicKey caPub) {
        byte[][] key = new byte[1][];
        Thread t = new Thread(() -> {
            try {
                key[0] = TotalFixPeer.responderHandshake("Bob", in, out, "Alice", bobCert, bobPriv, caPub);
            } catch (Exception ignored) {
            }
        }, "bob-responder");
        t.setDaemon(true);
        t.start();
        return key;
    }

    /** The real Alice's side of the handshake (she holds her private key). */
    private static byte[] honestAliceHandshake(BufferedReader in, PrintWriter out, Cert aliceCert,
            PrivateKey alicePriv, PublicKey caPub) throws IOException {
        return TotalFixPeer.initiatorHandshake("Alice", in, out, "Bob", aliceCert, alicePriv, caPub);
    }

    // --- Regression checks for code-review findings #1/#2/#3 -------------------------------

    private static void reviewFixes_regressions() throws Exception {
        // #1: a CSR whose base64 decodes but is not an X.509 key must get an ERROR, not crash.
        KeyPair ca = CertAuthority.loadOrCreateCaKeyPair(Files.createTempDirectory("metm-ca"));
        boolean noThrow = true;
        String r1 = "", r2 = "";
        try {
            r1 = CertAuthority.handleCsrLine("CSR:Bob:QUJD", ca); // "ABC" base64, not a key
            r2 = CertAuthority.handleCsrLine("CSR:Bob:", ca);     // empty pubkey
        } catch (Throwable t) {
            noThrow = false;
        }
        check(noThrow && r1.startsWith("ERROR:") && r2.startsWith("ERROR:"), "ca_rejects_nonkey_csr");

        // #1 (integration): the server survives such a request and still serves a later enrollment.
        int port = freePort();
        Path caDir = Files.createTempDirectory("metm-ca");
        Thread srv = new Thread(() -> {
            try {
                CertAuthority.main(new String[]{String.valueOf(port), caDir.toString()});
            } catch (Exception ignored) {
            }
        }, "ca-server-survive");
        srv.setDaemon(true);
        srv.start();
        connectWithRetry("127.0.0.1", port, 3000).close();
        try (Socket s = new Socket("127.0.0.1", port);
             Writer o = new OutputStreamWriter(s.getOutputStream(), StandardCharsets.UTF_8);
             BufferedReader i = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8))) {
            o.write("CSR:Bob:QUJD\n");
            o.flush();
            i.readLine();
        } catch (IOException ignored) {
        }
        Path survDir = Files.createTempDirectory("metm-alice");
        boolean survived;
        try {
            Enroll.enroll("Alice", "127.0.0.1", port, survDir);
            survived = Files.exists(survDir.resolve("alice.cert"));
        } catch (Exception e) {
            survived = false;
        }
        check(survived, "ca_survives_bad_request");

        // #2: a client that connects and sends nothing must not block all other enrollments.
        int port2 = freePort();
        Path caDir2 = Files.createTempDirectory("metm-ca");
        Thread srv2 = new Thread(() -> {
            try {
                CertAuthority.main(new String[]{String.valueOf(port2), caDir2.toString()});
            } catch (Exception ignored) {
            }
        }, "ca-server-timeout");
        srv2.setDaemon(true);
        srv2.start();
        Socket silent = connectWithRetry("127.0.0.1", port2, 3000); // connected, sends nothing
        Path recDir = Files.createTempDirectory("metm-alice");
        boolean[] done = {false};
        Thread et = new Thread(() -> {
            try {
                Enroll.enroll("Alice", "127.0.0.1", port2, recDir);
                done[0] = Files.exists(recDir.resolve("alice.cert"));
            } catch (Exception ignored) {
            }
        }, "enroll-after-silent");
        et.setDaemon(true);
        et.start();
        et.join(8000);
        silent.close();
        check(done[0], "ca_recovers_from_silent_client");

        // #3: a failed enrollment (CA unreachable) must not clobber an existing identity.
        int port3 = freePort();
        Path caDir3 = Files.createTempDirectory("metm-ca");
        Thread srv3 = new Thread(() -> {
            try {
                CertAuthority.main(new String[]{String.valueOf(port3), caDir3.toString()});
            } catch (Exception ignored) {
            }
        }, "ca-server-preserve");
        srv3.setDaemon(true);
        srv3.start();
        connectWithRetry("127.0.0.1", port3, 3000).close();
        Path idDir = Files.createTempDirectory("metm-alice");
        Enroll.enroll("Alice", "127.0.0.1", port3, idDir); // good identity
        int deadPort = freePort(); // nothing listening here
        boolean threw = false;
        try {
            Enroll.enroll("Alice", "127.0.0.1", deadPort, idDir); // must fail
        } catch (Exception e) {
            threw = true;
        }
        Cert cert = Cert.loadFromFile(idDir.resolve("alice.cert"));
        RSAPrivateCrtKey priv = (RSAPrivateCrtKey) Cert.loadPrivateKey(idDir.resolve("alice_private.key"));
        PublicKey derived = KeyFactory.getInstance("RSA")
                .generatePublic(new RSAPublicKeySpec(priv.getModulus(), priv.getPublicExponent()));
        check(threw && samePublicKey(derived, cert.publicKey()), "enroll_failure_preserves_identity");
    }

    // --- helpers ---------------------------------------------------------------------------

    static KeyPair rsa() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    static boolean samePublicKey(PublicKey a, PublicKey b) {
        return Arrays.equals(a.getEncoded(), b.getEncoded());
    }

    static void check(boolean ok, String label) {
        if (ok) {
            System.out.println("PASS  " + label);
        } else {
            failures++;
            System.out.println("FAIL  " + label);
        }
    }
}
