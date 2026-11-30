package com.herrcult69.metm;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.util.Arrays;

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
