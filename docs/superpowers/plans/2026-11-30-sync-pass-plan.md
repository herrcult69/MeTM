# Sync Pass Implementation Plan

> **For agentic workers:** execute task-by-task. Steps use checkbox (`- [ ]`) syntax. This plan mixes doc edits (safe, do anytime) and code edits (coordinate with the PKI review).

**Goal:** Make code, docs, and scripts tell one consistent story so nothing contradicts under oral-defense questioning.

**Spec:** `docs/superpowers/specs/2026-11-30-sync-pass-spec.md`

**Tech Stack:** Markdown/HTML docs, Java 11 sources, CLAUDE.md/AGENTS.md. Build check via WSL Maven.

## Global Constraints

- Do not change behavior of the Java demo in this pass except the explicitly-listed dead-code removals; those must keep `mvn -B -q clean package` green and `PkiSelfTest` at 14/14.
- Ports of record: Bob listens 9000; Trudy listens 6000 (reached via `iptables REDIRECT`); CA server 7001. Alice always dials Bob:9000.
- Stage/act mapping of record: Act 0 = Barebone (plaintext); Act 1 = Encrypted (pre-shared AES+HMAC); Act 2 = Kex (RSA key exchange); Act 3 = TotalFix (CA certs). "Stage N" = "Act N" is 0-indexed the same way; pick ONE label scheme ("Act") and use it everywhere.

## Review Focus

- A doc edit that fixes one contradiction but misses a sibling doc still leaves a contradiction — grep every doc for the old value after each fix.
- Removing `initiatorHandshake`'s unused `ownPrivateKey` must not change the `responderHandshake` signature (which DOES use it) or the `PkiSelfTest` call sites — build + run the self-test after.

---

### Task 1: CLAUDE.md corrections (local file, gitignored)

**Files:** Modify `CLAUDE.md`

- [ ] Fix the ports line: Alice → Trudy on 6000, Trudy → Bob on 9000 (delete the 9000/9002 claim; 9002 appears nowhere in code).
- [ ] Expand the class list to include `KexAlice/Bob/Peer/Trudy`, `TotalFixAlice/Bob/Peer`, `Cert`, `CertAuthority` (now a CA **server**), `Enroll`, `Log`.
- [ ] Replace the `implementation-plan.md` pointer with `docs/superpowers/specs/` + `docs/ARCHITECTURE.md` (implementation-plan.md is not on disk).
- [ ] Add the PKI enrollment run order: start `CertAuthority` (server), run `Enroll Alice`/`Enroll Bob`, then `TotalFixBob`/`TotalFixAlice`.
- [ ] Verify: `grep -n 9002 CLAUDE.md` returns nothing.

---

### Task 2: Doc content contradictions

**Files:** Modify `docs/acts/01-act1-crypto.html`, `docs/REQUIREMENTS_MAP.md`, `docs/REPORT_STRUCTURE.md`, `docs/story/love-story.md`

- [ ] `01-act1-crypto.html`: it describes Act 1 as the Kex/RSA stage; every other doc says Act 1 = Encrypted (pre-shared AES+HMAC). Rewrite its eyebrow/body to the Encrypted stage (or clearly relabel if it was meant to be Act 2). Cross-check `love-story.md` Chapter 2 ("agree the key out loud over the wire") — reconcile to pre-shared.
- [ ] `REQUIREMENTS_MAP.md`: the Act 1 row says `KexPeer` — change to `EncryptedPeer`.
- [ ] Team size: `REQUIREMENTS_MAP.md` says four, `REPORT_STRUCTURE.md` says three. The report PDF lists four members → make both say four and update the work split.
- [ ] Deadline: `REQUIREMENTS_MAP.md` says due 27/11/2026 (past). Update to the real date or mark delivered.
- [ ] Verify: `grep -rn "KexPeer" docs/REQUIREMENTS_MAP.md` returns nothing in the Act 1 row.

---

### Task 3: Archive pointers

**Files:** Modify `AGENTS.md`, `docs/ARCHITECTURE.md`, `docs/REQUIREMENTS_MAP.md`

The working tree has `docs/archive-old-no-read/{DESIGN,IMPLEMENTATION,implementation-plan}.md` + a PDF staged for deletion, and several docs point at a `docs/archive/` folder that does not exist.

- [ ] Decide (ruling): either restore the archive under `docs/archive/` or update every pointer. Recommended: update pointers to `docs/superpowers/specs/` (the live design), and drop references to `docs/archive/`.
- [ ] Remove/!fix references to `DESIGN.md` / `IMPLEMENTATION.md` / `implementation-plan.md` in code comments (`BarebonePeer.java`, `Cert.java`, `TotalFixPeer.java`, `EncryptedPeer.java`, `CertAuthority.java`, etc.) — point to `docs/ARCHITECTURE.md` instead. (CODE EDIT — coordinate with PKI review; do after review is in.)
- [ ] Commit the archive deletions if the team agrees they're gone, else restore. (Needs a human decision — leave for the morning if unsure.)

---

### Task 4: Stage-numbering comments (CODE EDIT — after PKI review)

**Files:** `EncryptedPeer.java` (says "Step 3"), `KexPeer.java` (says "Stage 2"), `BareboneTrudy.java` (cites "implementation-plan.md Step 2"), and peers citing DESIGN.md/IMPLEMENTATION.md.

- [ ] Pick the "Act N" scheme and make every javadoc consistent.
- [ ] Verify: `mvn -B -q clean package` green; `PkiSelfTest` 14/14.

---

### Task 5: Dead-code cleanup (CODE EDIT — after PKI review)

**Files:** `TotalFixPeer.java`, the `*Peer.java` classes.

- [ ] Remove `initiatorHandshake`'s unused `ownPrivateKey` parameter (update the `chat()` call and the `PkiSelfTest` call site; do NOT touch `responderHandshake`, which uses it).
- [ ] Remove the unused `Socket s` try-with-resources bindings (or use them) across the Peer classes.
- [ ] Verify: build green + `PkiSelfTest` 14/14. Each change its own commit.

---

### Task 6: KexTrudy command parity (CODE EDIT — optional, decide first)

**Files:** `KexTrudy.java`

- [ ] `BareboneTrudy` has `/bitflip` and `/replay`; `KexTrudy` does not. Decide whether the Act 2/3 attacker needs them for the demo. If yes, port them; if no, document the asymmetry in `ARCHITECTURE.md`. (Lower priority; the demo narrative may not need replay in Act 2.)

## Notes

- Tasks 1–3 (docs) are safe to do while the PKI code review is open. Tasks 3 (code-comment bullet), 4, 5, 6 touch Java — do them AFTER the PKI final review is resolved, so they don't invalidate it.
- The hardcoded `192.168.0.152` → config change belongs to the run-scripts plan, not here.
