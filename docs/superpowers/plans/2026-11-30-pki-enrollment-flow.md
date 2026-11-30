# PKI Enrollment Flow Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the fake CA (which generates both peers' private keys and discards its own key each run) with a real enrollment flow — each party generates its own keypair locally and obtains a CA-signed certificate via a persistent-key CA service — and make `TotalFixPeer` reject a cert whose name is not the expected peer.

**Architecture:** A persistent-key `CertAuthority` server signs CSRs over a socket; a new `Enroll` client runs on each party's machine to keygen locally, submit a CSR, and store its cert + the CA public key. `TotalFixPeer` gains a name check so its "Authentication: Yes" claim is genuine. The custom `name:base64(pubkey):base64(sig)` cert format and all launcher filenames are unchanged.

**Tech Stack:** Java 11, standard JDK only (`java.net`, `java.security`, `javax.crypto`). Maven build via WSL. No test framework — tests are a plain-Java self-test class run with `java`.

**Spec:** `docs/superpowers/specs/2026-11-30-pki-and-report-design.md` (section "Decided design — (A) PKI flow")

## Global Constraints

- Java 11, package `com.herrcult69.metm`. Zero runtime dependencies — add nothing to `pom.xml`'s compile scope. Tests are plain Java (no JUnit).
- `certs/` is gitignored; private keys and `ca_private.key` are never committed.
- Build: `MSYS_NO_PATHCONV=1 wsl -d Ubuntu-Restored -- bash -lc 'cd /mnt/p/AntiGravity/FinalYear/Project_CS2/MeTM && mvn -B -q clean package'`. Run self-test: `java -cp target/classes:target/test-classes com.herrcult69.metm.PkiSelfTest`.
- Cert format unchanged: `name:base64(X.509 pubkey):base64(SHA256withRSA sig)`; keys RSA-2048.
- The CA never receives any party's private key. Only public keys (in CSRs) cross the wire inbound; `CERT:` and `CAPUB:` cross outbound.
- Launcher-facing filenames unchanged: `alice.cert`, `alice_private.key`, `bob.cert`, `bob_private.key`, `ca_public.key`.

## Review Focus

- **CA-signed cert for the wrong name** (the core new defense): a cert the CA really signed but whose name is not the expected peer must be rejected by `TotalFixPeer`. → Task 2 + Task 5 negative test.
- **Malformed CSR** (missing colon, bad Base64): the CA must reject the one request cleanly and keep serving later clients, not crash. → Task 3 test.
- **CA restart reuses the same persistent key**: certs issued before a restart still verify after it. → Task 3 persistence test.
- **Second enrollment after the first**: the server keeps accepting connections in a loop rather than exiting after one CSR. → Task 3 test (two sequential enrollments).
- **Enroll over a populated `certs/`**: re-running `Enroll` overwrites its own files without corrupting an existing CA public key it still trusts. → Task 4 test (enroll twice).

---

### Task 1: CSR helpers and CSR signing in `Cert`

**Files:**
- Modify: `src/main/java/com/herrcult69/metm/Cert.java`
- Test: `src/test/java/com/herrcult69/metm/PkiSelfTest.java` (create)

**Interfaces:**
- Produces:
  - `static String Cert.csr(String name, PublicKey pub)` → `name + ":" + Base64(pub.getEncoded())`
  - `static PublicKey Cert.publicKeyFromBase64(String base64X509)`
  - `static Cert Cert.signCsr(String csrBody, PrivateKey caPrivateKey) throws GeneralSecurityException` — parses `csrBody` as `name:base64pubkey`, rebuilds the public key, returns `Cert.sign(name, pub, caPrivateKey)`. Throws `IllegalArgumentException` if `csrBody` is malformed.

- [ ] **Step 1: Create `PkiSelfTest` with a `main` and a `check(boolean ok, String label)` helper that prints `PASS`/`FAIL` per check and `System.exit(1)` if any failed.** Add the first checks:
  - `csr_roundtrip`: for a generated RSA-2048 keypair, `publicKeyFromBase64` applied to the body of `Cert.csr("Alice", pub)` (the part after the first colon) equals `pub`.
  - `signCsr_produces_verifiable_cert`: generate a CA keypair; `cert = signCsr(Cert.csr("Alice", alicePub), caPriv)`; assert `cert.name.equals("Alice")`, `cert.verify(caPub)` is true, and `cert.publicKey()` equals `alicePub`.
  - `signCsr_rejects_malformed`: `signCsr("no-colon-here", caPriv)` throws `IllegalArgumentException`.

- [ ] **Step 2: Build and run the self-test; verify it FAILS** (methods not defined / compile error).
Run: the Global Constraints build, then the self-test command.
Expected: compile failure or `FAIL` on the new checks.

- [ ] **Step 3: Implement `csr`, `publicKeyFromBase64`, and `signCsr` in `Cert.java`.** Reuse the existing `KeyFactory("RSA")` + `X509EncodedKeySpec` pattern already in `publicKey()`; `signCsr` splits on `":"` with limit 2 and delegates to the existing `sign`.

- [ ] **Step 4: Build and run the self-test; verify the Task 1 checks PASS.**

- [ ] **Step 5: Commit.**
```bash
git add src/main/java/com/herrcult69/metm/Cert.java src/test/java/com/herrcult69/metm/PkiSelfTest.java
git commit -m "feat(pki): add CSR helpers and signCsr to Cert"
```

---

### Task 2: Peer-certificate name check

**Files:**
- Modify: `src/main/java/com/herrcult69/metm/Cert.java` (add validation helper)
- Modify: `src/main/java/com/herrcult69/metm/TotalFixPeer.java` (use it)
- Test: `src/test/java/com/herrcult69/metm/PkiSelfTest.java`

**Interfaces:**
- Produces: `static String Cert.validationError(Cert peerCert, String expectedName, PublicKey caPublicKey)` — returns `null` if the cert verifies against the CA **and** `peerCert.name.equals(expectedName)`; otherwise a human-readable reason string.
- Consumes: `TotalFixPeer.initiatorHandshake` / `responderHandshake` gain a `String expectedPeerName` parameter and call `validationError` instead of a bare `verify`.

- [ ] **Step 1: Add checks to `PkiSelfTest`:**
  - `namecheck_accepts_matching`: a CA-signed cert for "Bob" → `validationError(cert, "Bob", caPub) == null`.
  - `namecheck_rejects_wrong_name`: a CA-signed cert for "Mallory" → `validationError(cert, "Bob", caPub) != null`.
  - `namecheck_rejects_bad_signature`: a cert for "Bob" signed by a NON-CA key (use `Cert.forge`) → `validationError(cert, "Bob", caPub) != null`.

- [ ] **Step 2: Build and run; verify the three new checks FAIL.**

- [ ] **Step 3: Implement `Cert.validationError`.** Then thread `expectedPeerName` through `TotalFixPeer.chat` → `initiatorHandshake` / `responderHandshake`; replace each `if (!peerCert.verify(caPublicKey)) throw ...` with `String err = Cert.validationError(peerCert, expectedPeerName, caPublicKey); if (err != null) throw new CertVerificationException(err);`. `chat` already receives `peerName`; pass it down.

- [ ] **Step 4: Build and run; verify all Task 1–2 checks PASS.**

- [ ] **Step 5: Commit.**
```bash
git add src/main/java/com/herrcult69/metm/Cert.java src/main/java/com/herrcult69/metm/TotalFixPeer.java src/test/java/com/herrcult69/metm/PkiSelfTest.java
git commit -m "feat(pki): reject peer certs whose name is not the expected peer"
```

---

### Task 3: `CertAuthority` becomes a persistent-key CA server

**Files:**
- Modify (rewrite `main` + helpers): `src/main/java/com/herrcult69/metm/CertAuthority.java`
- Test: `src/test/java/com/herrcult69/metm/PkiSelfTest.java`

**Interfaces:**
- Produces:
  - `static KeyPair CertAuthority.loadOrCreateCaKeyPair(Path certDir)` — loads `ca_private.key` + `ca_public.key` if both exist, else generates RSA-2048, writes both (Base64, one line each), and returns it.
  - `static String CertAuthority.handleCsrLine(String csrLine, KeyPair ca)` — given a line `CSR:<body>`, returns the two-line response `CERT:<serialized cert>\nCAPUB:<base64 ca pubkey>`; returns an `ERROR:<reason>` line for a malformed CSR (never throws to the caller).
  - `main(args)`: `args = [port] [certDir]` (defaults `7001`, `certs`). Loads/creates the CA key, writes `ca_public.key`, then `accept()`-loops: read one line, write `handleCsrLine(...)`, flush, close that socket, continue.

- [ ] **Step 1: Add checks to `PkiSelfTest`:**
  - `ca_persistent_key`: call `loadOrCreateCaKeyPair(tmp)` twice; the second call returns a public key equal to the first (key persisted, not regenerated).
  - `ca_handles_csr`: `handleCsrLine("CSR:" + Cert.csr("Alice", alicePub), ca)` yields a `CERT:` line whose parsed cert verifies against `ca.getPublic()` and a `CAPUB:` line equal to `ca.getPublic()`.
  - `ca_rejects_malformed_csr`: `handleCsrLine("CSR:garbage", ca)` returns a line starting with `ERROR:` and does not throw.
  - `ca_server_serves_two` (integration): start `CertAuthority.main` on a free port in a daemon thread against a temp certDir; open two sequential sockets, send a CSR on each, assert both get a valid `CERT:`/`CAPUB:` pair (server loops, doesn't exit after the first).

- [ ] **Step 2: Build and run; verify the new checks FAIL.**

- [ ] **Step 3: Implement `loadOrCreateCaKeyPair`, `handleCsrLine`, and the server `main`.** Reuse `Cert.signCsr`, `Cert.loadPrivateKey`, `Cert.loadCaPublicKey`. One connection at a time (no threads). Catch per-connection `IOException` so one bad client cannot kill the loop.

- [ ] **Step 4: Build and run; verify all checks through Task 3 PASS.**

- [ ] **Step 5: Commit.**
```bash
git add src/main/java/com/herrcult69/metm/CertAuthority.java src/test/java/com/herrcult69/metm/PkiSelfTest.java
git commit -m "feat(pki): CertAuthority is now a persistent-key CSR-signing server"
```

---

### Task 4: `Enroll` client (local keygen + CSR submission)

**Files:**
- Create: `src/main/java/com/herrcult69/metm/Enroll.java`
- Test: `src/test/java/com/herrcult69/metm/PkiSelfTest.java`

**Interfaces:**
- Produces:
  - `static void Enroll.enroll(String name, String caHost, int caPort, Path certDir)` — generates an RSA-2048 keypair; writes `<stem>_private.key` (stem = `name.toLowerCase()`); connects to the CA, sends `CSR:` + `Cert.csr(name, pub)`; reads the `CERT:` and `CAPUB:` lines; writes `<stem>.cert` and `ca_public.key`.
  - `main(args)`: `args = [Name] [caHost] [caPort] [certDir]` (defaults `caHost=127.0.0.1`, `caPort=7001`, `certDir=certs`).

- [ ] **Step 1: Add an integration check to `PkiSelfTest`:**
  - `enroll_end_to_end`: start `CertAuthority.main` on a free port (temp CA certDir); call `Enroll.enroll("Alice", host, port, aliceDir)`; assert `aliceDir` now has `alice_private.key`, `alice.cert`, `ca_public.key`; assert the loaded `alice.cert` has name "Alice", verifies against the loaded `ca_public.key`, and that `alice.cert`'s public key matches the public key derived from `alice_private.key`.
  - `enroll_twice_ok`: call `enroll("Alice", ...)` twice into the same dir; the second run's `alice.cert` still verifies against `ca_public.key` (no corruption).

- [ ] **Step 2: Build and run; verify the new checks FAIL.**

- [ ] **Step 3: Implement `Enroll.enroll` and `main`.** Use `Files.writeString`; the private-key/public-key match check in the test relies on standard RSA key encoding (derive the public key via `KeyFactory` from the stored private key's modulus is not needed — instead the test compares `alice.cert.publicKey()` against the keypair the enroll produced; to make that observable, `enroll` may return the generated `PublicKey`, or the test re-reads the cert and trusts the end-to-end chain). Prefer: `enroll` returns `void`; the test asserts cert-verifies-against-CA and name, which is the property that matters.

- [ ] **Step 4: Build and run; verify all checks through Task 4 PASS.**

- [ ] **Step 5: Commit.**
```bash
git add src/main/java/com/herrcult69/metm/Enroll.java src/test/java/com/herrcult69/metm/PkiSelfTest.java
git commit -m "feat(pki): add Enroll client for local keygen + CSR enrollment"
```

---

### Task 5: End-to-end handshake with enrolled certs + forged/wrong-name rejection

**Files:**
- Test only: `src/test/java/com/herrcult69/metm/PkiSelfTest.java`

**Interfaces:**
- Consumes: `TotalFixPeer.initiatorHandshake(tag, in, out, expectedPeerName, ownCert, ownPrivateKey, caPublicKey)` and `responderHandshake(...)` (both package-private static, callable from the test in the same package), driven over `PipedReader`/`PipedWriter` pairs rather than real sockets.

- [ ] **Step 1: Add integration checks to `PkiSelfTest`:**
  - `handshake_enrolled_peers_agree`: provision a CA + enroll "Alice" and "Bob" (reusing Task 3/4 code into temp dirs sharing one CA); wire two `PipedReader`/`PipedWriter` pairs crosswise; run `responderHandshake` (Bob) on a thread and `initiatorHandshake` (Alice) on the main thread, each with its own enrolled cert/key and the shared `ca_public.key`; assert both return the **same** 32-byte session key.
  - `handshake_rejects_wrong_name`: Alice runs the initiator expecting peer "Bob", but the responder presents a CA-signed cert for "Mallory"; assert Alice's handshake throws (cert check fails).

- [ ] **Step 2: Build and run; verify the new checks FAIL** (if the handshake signature hasn't been updated to take `expectedPeerName`, this is a compile failure — fix forward, it's part of Task 2's wiring).

- [ ] **Step 3: No new production code expected** beyond what Tasks 2–4 produced; if a check reveals a gap (e.g. the handshake methods need `expectedPeerName` plumbed), make the minimal change.

- [ ] **Step 4: Build and run the FULL self-test; verify every check PASS.**

- [ ] **Step 5: Commit.**
```bash
git add src/test/java/com/herrcult69/metm/PkiSelfTest.java
git commit -m "test(pki): end-to-end enrolled handshake and wrong-name rejection"
```

---

## Notes for the executor

- `CertAuthority`'s CLI changes from a one-shot provisioning tool to a server. The old `demo-act3` scripts that call `java ... CertAuthority certs` will be updated in the separate run-scripts workstream; do not try to preserve the old CLI.
- The interactive `TotalFixPeer.chat` loop (reading `System.in`) is not auto-tested here; it is exercised in demo rehearsal. The automated tests cover the enrollment and the handshake, which is where the security logic lives.
- Manual provisioning for a local demo after this lands: run `CertAuthority` (server), then `Enroll Alice 127.0.0.1 7001 certs` and `Enroll Bob 127.0.0.1 7001 certs`, then run `TotalFixBob` / `TotalFixAlice` as before.
