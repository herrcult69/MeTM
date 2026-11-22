package com.herrcult69.metm;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;

/**
 * Stage 4 (TotalFix): offline utility that stands in for a Certificate Authority. Generates its
 * own RSA key pair (used only for this run - never written to disk, exactly like a real CA's
 * signing key never leaves the CA), generates a separate RSA key pair for Alice and for Bob,
 * signs a {@link Cert} binding each name to its public key, and writes everything {@link
 * TotalFixAlice} / {@link TotalFixBob} need to a certs directory. See DESIGN.md, "Stage 4 -
 * TotalFix".
 *
 * Run once, before the TotalFix demo, from the project root:
 * {@code java -cp target/classes com.herrcult69.metm.CertAuthority [outDir]}
 * ({@code outDir} defaults to {@code certs}.)
 *
 * Writes:
 *   ca_public.key        - the CA's public key, base64, one line (both peers trust this on sight)
 *   alice.cert / bob.cert               - that peer's signed Cert (name:pubkeyB64:sigB64)
 *   alice_private.key / bob_private.key - that peer's own RSA private key, base64, one line
 *
 * Re-run any time to mint a fresh CA and fresh certs for both peers - there is nothing to
 * preserve between runs.
 */
public final class CertAuthority {
    private static final String TAG = "CA";

    private CertAuthority() {
    }

    public static void main(String[] args) throws Exception {
        Path outDir = Path.of(args.length > 0 ? args[0] : "certs");
        Files.createDirectories(outDir);

        KeyPair ca = generateRsaKeyPair();
        Log.info(TAG, "generated a CA key pair (private key exists only for this run, never written to disk)");

        signAndWrite(outDir, "alice", "Alice", ca);
        signAndWrite(outDir, "bob", "Bob", ca);

        Path caPublicFile = outDir.resolve("ca_public.key");
        Files.writeString(caPublicFile, Base64.getEncoder().encodeToString(ca.getPublic().getEncoded()));
        Log.info(TAG, "wrote " + caPublicFile);
        Log.info(TAG, "done - TotalFixAlice / TotalFixBob can now load their identities from " + outDir);
    }

    private static void signAndWrite(Path outDir, String fileStem, String name, KeyPair ca) throws Exception {
        KeyPair keys = generateRsaKeyPair();
        Cert cert = Cert.sign(name, keys.getPublic(), ca.getPrivate());

        Path certFile = outDir.resolve(fileStem + ".cert");
        Path keyFile = outDir.resolve(fileStem + "_private.key");
        Files.writeString(certFile, cert.serialize());
        Files.writeString(keyFile, Base64.getEncoder().encodeToString(keys.getPrivate().getEncoded()));
        Log.info(TAG, "signed a certificate for " + name + " -> " + certFile + " / " + keyFile);
    }

    private static KeyPair generateRsaKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }
}
