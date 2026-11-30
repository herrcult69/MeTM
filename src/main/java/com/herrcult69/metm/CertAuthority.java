package com.herrcult69.metm;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;

/**
 * Stage 4 (TotalFix): an online Certificate Authority. Unlike a real CA it uses the project's
 * minimal {@code name:pubkey:sig} certificate format, but it behaves like one in the ways that
 * matter: its signing key is <em>persistent</em> (generated once, kept in its own
 * {@code certs/ca_private.key}, reused on every later run) and it <em>never sees a peer's private
 * key</em>. Each party generates its own key pair locally (see {@link Enroll}) and sends only a
 * CSR — {@code name + ":" + base64(public key)} — which the CA signs and returns.
 *
 * Run once, before the TotalFix demo, from the project root:
 * {@code java -cp target/classes com.herrcult69.metm.CertAuthority [port] [certDir]}
 * (defaults: port 7001, certDir {@code certs}). It writes {@code ca_public.key} and then serves
 * enrollment requests until stopped.
 *
 * Wire protocol (one request per connection):
 *   client -> CA : {@code CSR:<name>:<base64 X.509 public key>}
 *   CA -> client : {@code CERT:<serialized Cert>\nCAPUB:<base64 CA public key>}  (or {@code ERROR:<reason>})
 */
public final class CertAuthority {
    private static final String TAG = "CA";
    private static final int DEFAULT_PORT = 7001;
    private static final int SOCKET_TIMEOUT_MS = 3000; // a client that sends nothing is dropped

    private CertAuthority() {
    }

    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : DEFAULT_PORT;
        Path certDir = Path.of(args.length > 1 ? args[1] : "certs");

        KeyPair ca = loadOrCreateCaKeyPair(certDir);
        Log.info(TAG, "CA key ready; ca_public.key is in " + certDir);

        try (ServerSocket server = new ServerSocket(port)) {
            Log.info(TAG, "listening for enrollment (CSR) requests on port " + port + " ...");
            while (true) {
                try (Socket socket = server.accept();
                     BufferedReader in = new BufferedReader(
                             new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
                     Writer out = new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8)) {
                    socket.setSoTimeout(SOCKET_TIMEOUT_MS); // a silent client can't block the loop
                    String line = in.readLine();
                    String response = handleCsrLine(line, ca);
                    Log.info(TAG, "request from " + socket.getRemoteSocketAddress() + " -> "
                            + response.split("\n", 2)[0]);
                    out.write(response);
                    out.write("\n");
                    out.flush();
                } catch (RuntimeException | IOException e) {
                    // No single request — slow, silent, malformed, or hostile — may take down the
                    // CA for everyone else. A read timeout (IOException) or an unexpected runtime
                    // error is logged and the loop moves on to the next client.
                    Log.error(TAG, "enrollment request failed: " + e);
                }
            }
        }
    }

    /** Loads the persistent CA key pair from {@code certDir} if present, otherwise generates it
     *  and writes {@code ca_private.key} + {@code ca_public.key}. Reusing the key across runs is
     *  what lets certificates issued earlier keep verifying later. */
    static KeyPair loadOrCreateCaKeyPair(Path certDir) throws Exception {
        Files.createDirectories(certDir);
        Path privFile = certDir.resolve("ca_private.key");
        Path pubFile = certDir.resolve("ca_public.key");
        if (Files.exists(privFile) && Files.exists(pubFile)) {
            PrivateKey caPriv = Cert.loadPrivateKey(privFile);
            PublicKey caPub = Cert.loadCaPublicKey(pubFile);
            return new KeyPair(caPub, caPriv);
        }
        KeyPair ca = generateRsaKeyPair();
        Files.writeString(privFile, Base64.getEncoder().encodeToString(ca.getPrivate().getEncoded()));
        Files.writeString(pubFile, Base64.getEncoder().encodeToString(ca.getPublic().getEncoded()));
        return ca;
    }

    /** Signs one CSR line and returns the {@code CERT:...\nCAPUB:...} response, or an
     *  {@code ERROR:...} line for a missing/malformed request. Never throws to the caller, so the
     *  accept loop keeps serving. */
    static String handleCsrLine(String csrLine, KeyPair ca) {
        try {
            if (csrLine == null || !csrLine.startsWith("CSR:")) {
                return "ERROR:expected a CSR: line";
            }
            Cert cert = Cert.signCsr(csrLine.substring("CSR:".length()), ca.getPrivate());
            String caPub = Base64.getEncoder().encodeToString(ca.getPublic().getEncoded());
            return "CERT:" + cert.serialize() + "\nCAPUB:" + caPub;
        } catch (IllegalArgumentException e) {
            return "ERROR:malformed CSR (" + e.getMessage() + ")";
        } catch (GeneralSecurityException e) {
            return "ERROR:signing failed (" + e.getMessage() + ")";
        }
    }

    private static KeyPair generateRsaKeyPair() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }
}
