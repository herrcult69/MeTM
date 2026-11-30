package com.herrcult69.metm;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Stage 4 (TotalFix): a name bound to an RSA public key, signed by {@link CertAuthority}.
 * Binds {@code name -> pubkey} the way a real X.509 certificate does, just with a minimal
 * custom wire format instead of ASN.1, since the point here is the signature-verification
 * concept (lecture slide 8.3.3 / 8.5.1), not interoperability with a real PKI stack. See
 * DESIGN.md, "Stage 4 - TotalFix".
 *
 * Wire form (one line, used after a "CERT:" prefix): {@code name:base64(pubkey):base64(signature)}.
 * The signature covers {@code name + ":" + base64(pubkey)} - see {@link #signedData()}.
 */
final class Cert {
    final String name;
    final byte[] pubkeyEncoded; // X.509
    final byte[] signature;

    Cert(String name, byte[] pubkeyEncoded, byte[] signature) {
        this.name = name;
        this.pubkeyEncoded = pubkeyEncoded;
        this.signature = signature;
    }

    /** The exact bytes the CA's signature covers. */
    byte[] signedData() {
        String data = name + ":" + Base64.getEncoder().encodeToString(pubkeyEncoded);
        return data.getBytes(StandardCharsets.UTF_8);
    }

    /** True only if `signature` was produced by caPublicKey's matching private key over
     *  exactly this cert's (name, pubkey) pair. */
    boolean verify(PublicKey caPublicKey) {
        try {
            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initVerify(caPublicKey);
            sig.update(signedData());
            return sig.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    PublicKey publicKey() {
        try {
            KeyFactory kf = KeyFactory.getInstance("RSA");
            return kf.generatePublic(new X509EncodedKeySpec(pubkeyEncoded));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("malformed public key in certificate for " + name, e);
        }
    }

    /** A certificate signing request body: {@code name + ":" + base64(X.509 pubkey)}. Only the
     *  public key crosses the wire to the CA; the private key never leaves the requester. */
    static String csr(String name, PublicKey pub) {
        return name + ":" + Base64.getEncoder().encodeToString(pub.getEncoded());
    }

    /** Rebuilds an RSA public key from a base64-encoded X.509 SubjectPublicKeyInfo.
     *  @throws IllegalArgumentException if the base64 is malformed */
    static PublicKey publicKeyFromBase64(String base64X509) {
        try {
            KeyFactory kf = KeyFactory.getInstance("RSA");
            return kf.generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(base64X509)));
        } catch (GeneralSecurityException e) {
            // Bad base64 or bytes that are not an X.509 RSA key: that is malformed *input*
            // (e.g. a hostile CSR), not an illegal program state, so callers can treat it like
            // any other malformed request instead of it escaping as an unchecked crash.
            throw new IllegalArgumentException("malformed public key", e);
        }
    }

    /** Signs a CSR body ({@code name:base64pubkey}) with the CA's private key, returning a
     *  CA-signed {@link Cert}. The CA sees only the requester's public key.
     *  @throws IllegalArgumentException if {@code csrBody} is not {@code name:base64pubkey} */
    static Cert signCsr(String csrBody, PrivateKey caPrivateKey) throws GeneralSecurityException {
        String[] parts = csrBody.split(":", 2);
        if (parts.length != 2) {
            throw new IllegalArgumentException("malformed CSR (expected name:pubkey): " + csrBody);
        }
        return sign(parts[0], publicKeyFromBase64(parts[1]), caPrivateKey);
    }

    /** Returns {@code null} if {@code peerCert} is signed by the CA <em>and</em> its name is
     *  exactly {@code expectedName}; otherwise a human-readable reason it must be rejected. A
     *  valid CA signature alone is not enough: a certificate the CA signed for some other name
     *  must not be accepted as the expected peer. */
    static String validationError(Cert peerCert, String expectedName, PublicKey caPublicKey) {
        if (!peerCert.verify(caPublicKey)) {
            return "certificate for \"" + peerCert.name + "\" does not verify against the CA";
        }
        if (!peerCert.name.equals(expectedName)) {
            return "certificate is for \"" + peerCert.name + "\", expected \"" + expectedName + "\"";
        }
        return null;
    }

    String serialize() {
        return name + ":"
                + Base64.getEncoder().encodeToString(pubkeyEncoded) + ":"
                + Base64.getEncoder().encodeToString(signature);
    }

    static Cert parse(String serialized) {
        String[] parts = serialized.split(":", 3);
        if (parts.length != 3) {
            throw new IllegalArgumentException("malformed certificate (expected name:pubkey:signature): "
                    + serialized);
        }
        return new Cert(parts[0], Base64.getDecoder().decode(parts[1]), Base64.getDecoder().decode(parts[2]));
    }

    /** Signs a fresh certificate binding `name` to `pubkey`, using `signingKey` as the CA's
     *  private key. Checked exception because this is only ever called by the offline
     *  {@link CertAuthority} tool, which is fine declaring `throws Exception`. */
    static Cert sign(String name, PublicKey pubkey, PrivateKey signingKey) throws GeneralSecurityException {
        Cert unsigned = new Cert(name, pubkey.getEncoded(), new byte[0]);
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(signingKey);
        sig.update(unsigned.signedData());
        return new Cert(name, pubkey.getEncoded(), sig.sign());
    }

    /** Same mechanics as {@link #sign}, but named for what it's actually used for: {@link
     *  KexTrudy} building a certificate she has no business issuing. Signing with any key that
     *  isn't the real CA's private key - here, Trudy's own, freshly generated one - produces a
     *  syntactically valid certificate that fails {@link #verify} against the real CA's public
     *  key, which is exactly the point: she has no way to produce one that would pass. Unchecked
     *  because RSA signing with a key we just generated ourselves cannot realistically fail. */
    static Cert forge(String impersonatedName, PublicKey pubkey, PrivateKey anyPrivateKey) {
        try {
            return sign(impersonatedName, pubkey, anyPrivateKey);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("forging a certificate failed unexpectedly", e);
        }
    }

    static Cert loadFromFile(Path certFile) throws IOException {
        return parse(Files.readString(certFile).trim());
    }

    static PrivateKey loadPrivateKey(Path keyFile) throws IOException {
        byte[] encoded = Base64.getDecoder().decode(Files.readString(keyFile).trim());
        try {
            KeyFactory kf = KeyFactory.getInstance("RSA");
            return kf.generatePrivate(new PKCS8EncodedKeySpec(encoded));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("malformed private key file: " + keyFile, e);
        }
    }

    static PublicKey loadCaPublicKey(Path keyFile) throws IOException {
        byte[] encoded = Base64.getDecoder().decode(Files.readString(keyFile).trim());
        try {
            KeyFactory kf = KeyFactory.getInstance("RSA");
            return kf.generatePublic(new X509EncodedKeySpec(encoded));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("malformed CA public key file: " + keyFile, e);
        }
    }
}
