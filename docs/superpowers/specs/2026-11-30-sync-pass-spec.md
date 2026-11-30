# Spec — Sync Pass (code / docs / scripts consistency)

Date: 2026-11-30
Status: captured decisions, awaiting confirmation
Order: alongside / after the PKI code; some items (ports, numbering) are independent.

## Goal

Make code, docs, and scripts tell ONE consistent story, so nothing contradicts under
questioning. These are the concrete mismatches the two code/doc surveys found.

## Items

**CLAUDE.md**
- Fix ports: Trudy listens on 6000, Bob on 9000 (currently says Alice→Trudy 9000,
  Trudy→Bob 9002 — no code uses 9002).
- Update the class list to include `Kex*`, `TotalFix*`, `Cert`, `CertAuthority` (now a
  server), the new `Enroll`, and `Log`.
- Fix the `implementation-plan.md` pointer — that file is not on disk.

**Code comments**
- Unify stage numbering: some comments say "Step 3" where others say "Stage 2"
  (e.g. `EncryptedPeer` javadoc vs README). Pick one scheme.
- Remove or fix references to `DESIGN.md` / `IMPLEMENTATION.md` / `implementation-plan.md`
  that aren't on disk (they're only in the deleted `docs/archive-old-no-read/`).

**Code**
- Hardcoded `192.168.0.152` → arg/config (ties to Run Scripts spec).
- `KexTrudy` is missing `/bitflip` and `/replay` that `BareboneTrudy` has — add for parity
  so the Act 2/3 attacker has the same toolset (decide: do we need it for the demo?).
- Dead code: `TotalFixPeer.initiatorHandshake`'s unused `ownPrivateKey` param; the unused
  `Socket s` try-with-resources bindings in the Peer classes.

**Docs**
- `docs/acts/01-act1-crypto.html` describes Act 1 as the Kex (RSA) stage; every other doc
  says Act 1 = Encrypted (pre-shared AES+HMAC). Reconcile to Encrypted.
- `REQUIREMENTS_MAP.md` Act 1 row cites `KexPeer`; should be `EncryptedPeer`.
- Fix the `docs/archive/` pointers in `AGENTS.md` / `ARCHITECTURE.md` / `REQUIREMENTS_MAP.md`
  (folder isn't on disk) — restore the archive or update the pointers.
- Team size: `REQUIREMENTS_MAP.md` says four, `REPORT_STRUCTURE.md` says three — align.
- Deadline in `REQUIREMENTS_MAP.md` (27/11/2026) has passed — update or drop.

## Note

The report's own internal fixes (Table 5.1 vs 7.1, port-6000 wording, CA description) live in
the **report-revision** part of the main design doc, not here — this spec is the surrounding
code/docs/scripts.
