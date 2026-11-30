package com.herrcult69.metm;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.Locale;

/**
 * Stage 4 (TotalFix): the enrollment client each party runs on its own machine. It generates its
 * own RSA-2048 key pair locally — the private key is written to {@code certDir} and never leaves —
 * submits a CSR (public key + name) to the {@link CertAuthority} server, and stores the returned
 * certificate plus the CA public key. The filenames it writes ({@code <name>.cert},
 * {@code <name>_private.key}, {@code ca_public.key}) are exactly what {@link TotalFixAlice} /
 * {@link TotalFixBob} load, so enrollment is a drop-in replacement for the old offline CA that
 * used to mint everyone's keys itself.
 *
 * Run (on each party's machine), with the CA server already running:
 * {@code java -cp target/classes com.herrcult69.metm.Enroll <Name> [caHost] [caPort] [certDir]}
 * (defaults: caHost 127.0.0.1, caPort 7001, certDir {@code certs}). {@code Name} is the identity
 * the certificate binds, e.g. {@code Alice} or {@code Bob}.
 */
public final class Enroll {
    private static final String TAG = "Enroll";
    private static final String DEFAULT_CA_HOST = "127.0.0.1";
    private static final int DEFAULT_CA_PORT = 7001;

    private Enroll() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            Log.error(TAG, "usage: Enroll <Name> [caHost] [caPort] [certDir]");
            System.exit(2);
            return;
        }
        String name = args[0];
        String caHost = args.length > 1 ? args[1] : DEFAULT_CA_HOST;
        int caPort = args.length > 2 ? Integer.parseInt(args[2]) : DEFAULT_CA_PORT;
        Path certDir = Path.of(args.length > 3 ? args[3] : "certs");
        enroll(name, caHost, caPort, certDir);
    }

    /** Generates a local key pair, submits a CSR for {@code name} to the CA at
     *  {@code caHost:caPort}, and writes {@code <stem>_private.key}, {@code <stem>.cert} and
     *  {@code ca_public.key} into {@code certDir} (stem = name lower-cased). */
    static void enroll(String name, String caHost, int caPort, Path certDir) throws Exception {
        Files.createDirectories(certDir);
        String stem = name.toLowerCase(Locale.ROOT);

        KeyPair keys = generateRsaKeyPair();
        Path privFile = certDir.resolve(stem + "_private.key");
        Files.writeString(privFile, Base64.getEncoder().encodeToString(keys.getPrivate().getEncoded()));
        Log.info(TAG, "generated our key pair; private key stays local in " + privFile);

        try (Socket sock = new Socket(caHost, caPort);
             Writer out = new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8);
             BufferedReader in = new BufferedReader(
                     new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8))) {
            out.write("CSR:" + Cert.csr(name, keys.getPublic()) + "\n");
            out.flush();

            String certLine = in.readLine();
            String caPubLine = in.readLine();
            if (certLine == null || certLine.startsWith("ERROR:")) {
                throw new IOException("CA rejected enrollment: " + certLine);
            }
            if (!certLine.startsWith("CERT:") || caPubLine == null || !caPubLine.startsWith("CAPUB:")) {
                throw new IOException("unexpected CA response: " + certLine);
            }

            Cert cert = Cert.parse(certLine.substring("CERT:".length()));
            Files.writeString(certDir.resolve(stem + ".cert"), cert.serialize());
            Files.writeString(certDir.resolve("ca_public.key"), caPubLine.substring("CAPUB:".length()));
            Log.info(TAG, "enrolled \"" + name + "\"; wrote " + stem + ".cert and ca_public.key to " + certDir);
        }
    }

    private static KeyPair generateRsaKeyPair() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }
}
