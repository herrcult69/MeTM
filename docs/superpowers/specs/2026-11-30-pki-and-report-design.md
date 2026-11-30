# Design — Real PKI Enrollment Flow + Report Revision

Date: 2026-11-30
Status: awaiting approval

## Intent and why

Two coupled pieces of work, both driven by one goal: the MeTM project must survive an
oral defense where the professor formulates questions **from the report**. Anything in
the code or report that is a demo shortcut ("cheese tactic") is a question waiting to be
asked. Two such shortcuts are the highest-value to close:

1. **Act 3's CA is not real PKI.** Today `CertAuthority` generates *both peers' private
   keys itself* and throws its own CA key away each run. A professor's obvious question —
   "so the CA can impersonate anyone?" — currently has no good answer, and the report
   states the weakness in plain sight (Listing 6.1, §6.1.1). We make the flow genuine so
   the report can describe real PKI instead of a simplification.

2. **The report is long and padded with Java listings that teach the reader nothing about
   the security**, and it contains several statements that hand the examiner ammunition.

This design covers: (A) the PKI code change, and (B) the report revision. (A) is built and
verified first, because (B) describes it.

## Goals

- Each party generates its **own** keypair locally; its private key never leaves its
  machine and the CA never sees it.
- The CA has a **persistent** key (generated once, kept offline); only `ca_public.key` is
  distributed. This also kills the "throwaway CA" critique.
- Enrollment happens over a **live CA service** (socket): a party submits a CSR
  (name + public key), the CA signs it and returns a cert.
- `TotalFixPeer` checks the peer cert's **name** matches the expected peer, so Act 3's
  "Authentication: Yes" claim is actually true.
- The whole flow is testable on **one machine** (localhost), independent of the VM demo.
- The report drops the three big Java listings, tells one consistent (honest) interception
  story, fixes its internal contradictions, and leaves slots for real demo screenshots.

## Non-goals / anti-goals

- **Not** reorganizing `src` into `alice/bob/trudy/` folders (churn before the demo works).
- **Not** building a general-purpose X.509/ASN.1 PKI — the custom `name:pubkey:sig` cert
  format stays; only *who generates what* changes.
- **Not** adding cert expiry, revocation (CRL/OCSP), forward secrecy, or replay/reflection
  defenses. These stay as honestly-stated residual limitations in §7.2. (Fixing them would
  contradict the "each stage exposes its own residual gap" teaching arc.)
- **Not** changing the live demo to *perform* enrollment on stage — enrollment is a setup
  step you explain; the demo runs with pre-issued keys.
- The report revision must **not** silently strengthen claims the code doesn't back. Every
  report claim must match the shipped code.

## Constraints

- Java 11, zero external dependencies, package `com.herrcult69.metm` (unchanged).
- `certs/` is gitignored — private keys and the CA private key live there, never committed.
- Build via WSL Maven (per CLAUDE.md). Verify = `mvn -B -q clean package` succeeds and the
  enrollment + TotalFix handshake works end-to-end on localhost.
- Report figure image files are not in the repo; recompiling the PDF needs them (Overleaf
  or dropped into `docs/`). The `.tex` edit itself does not need them.

## Approaches considered

**PKI enrollment transport:**
- (a) **Live CA socket service** — party connects, sends CSR, gets cert back. *Chosen.*
  Most convincing to explain, and because it runs only at setup a failure never touches the
  live attack demo.
- (b) File-based CSR — keygen writes `alice.csr`, CA tool reads it and emits `alice.cert`.
  Simpler, nothing to crash, but less illustrative. Rejected as the primary path; the CA
  signing logic will be factored so a file mode could be added later for ~free.

**What happens to `CertAuthority`:**
- (a) **Split into a persistent-key CA server + a client keygen/enroll tool.** *Chosen.*
- (b) Keep one offline tool, bolt on CSR file I/O. Rejected: keeps the CA generating peer
  keys unless heavily rewritten, which is the whole thing we're removing.

**Report edits — who applies them:**
- (a) **I edit the `.tex` directly; you review the diff and share with the team.** *Proposed
  default* now that the real source is in the repo. Fastest, and the diff is the hand-off.
- (b) I produce a section-by-section change-list the team applies. More collaborative,
  slower. — This one is genuinely yours to pick (see Open decisions).

## Decided design — (A) PKI flow

- **`CertAuthority` becomes the CA server.** On first run it generates an RSA-2048 CA
  keypair and persists it (`ca_private.key` in the CA's `certs/`, gitignored); on later runs
  it loads the existing key. It writes `ca_public.key` and listens on a TCP port for CSRs;
  for each CSR it validates the request, signs `name:pubkey` with `SHA256withRSA`
  (reusing `Cert.sign`), and returns the serialized cert.
- **New `Enroll` client tool** each party runs locally: generates its own RSA-2048 keypair,
  writes its private key (`alice_private.key`) to its own `certs/`, sends a CSR
  (`CSR:<name>:<base64 pubkey>`) to the CA server, receives the cert, writes `alice.cert`,
  and fetches `ca_public.key`. Output filenames match what `TotalFixAlice/Bob` already load,
  so launchers are unchanged.
- **`TotalFixPeer` name check:** after `peerCert.verify(caPublicKey)`, also require
  `peerCert.name.equals(expectedPeerName)`; on mismatch throw the existing
  `CertVerificationException` → `*** CERT CHECK FAILED ***` → `System.exit(2)`. The
  `peerName` is already passed into `chat()`.
- **`Cert`:** add a tiny CSR parse/serialize helper if needed; `sign`/`verify`/`forge`
  unchanged. `forge` still powers KexTrudy's failed-forgery demo.
- **Provisioning for the demo:** run the CA server once, run `Enroll` for Alice and for Bob
  (localhost in rehearsal, real IPs on the VMs), then run TotalFix as before.

## Decided design — (B) report revision (`docs/IT_SEC_Bonus.tex`)

Cuts / replacements:
- Remove the three Java `lstlisting` blocks: `lst:barebone_peer` (§3.1),
  `lst:barebone_trudy` (§3.2), `lst:encrypted_peer` (§4.1.3). Replace each with one or two
  sentences pointing at the relevant diagram, plus at most a 3–4 line pseudocode where it
  genuinely helps. Keep the `iptables` bash snippet and all **console-transcript** listings.
- Replace invented Base64 samples (§4.3, Listing `lst:act1_tamper_log`) and the two
  "Figure Placeholder" boxes (`fig:act0_wireshark`, `fig:act1_logs`) with **real captures**
  from the working demo (done after the demo is up).

Liability fixes:
- Delete "For single-machine local testing, Alice connects directly to loopback port 6000"
  (§3.2) and the "fixed/mandatory order Bob → Trudy → Alice" framing (§1.2.1, §5.3). Tell
  the ARP + `iptables REDIRECT` story consistently: Alice always dials Bob:9000; 6000 is an
  internal relay port on Trudy's machine.
- Rewrite §6.1.1 and Figure 6.1's provisioning note to the real enrollment flow (each party
  keygens, submits a CSR; CA persistent key signs). Remove "CA generates both private keys"
  and "ephemeral/discarded CA key."
- Make Table 6.1's authentication claim match the name-checked code.
- Fix Table 7.1: Act 2 C/I `Y*` → consistent with Table 5.1 (`Broken` vs active MITM); fix
  the `YY` typo in the Act 3 row.
- Optionally note reflection still applies to TotalFix's channel in §7.2 (one line).

Expected effect: ~32 pages → ~24–26, and the "here's our local implementation" surface that
invites questions is largely gone.

## Verification

- (A): WSL `mvn clean package` green; then a scripted localhost run — start CA server,
  enroll Alice and Bob, confirm `certs/` has the expected files, run TotalFix end-to-end and
  confirm a normal chat works and a forged-cert (KexTrudy) run still fails with
  `CERT CHECK FAILED`.
- (B): `.tex` reviewed as a diff; PDF recompiled (Overleaf or WSL TeX) once figure files are
  available; real screenshots inserted.

## Left to the builder / open decisions

1. **Who applies the report edits** — (a) I edit the `.tex` directly, or (b) I produce a
   change-list for the team. (Proposed: a.)
2. **CA server port** and whether `Enroll` takes CA host/port as args (default localhost for
   rehearsal). Builder's call unless you have a preference.
3. Whether to add the file-based CSR mode now or leave the hook for later. (Proposed: leave
   the hook, build only the socket path.)
