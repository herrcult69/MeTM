# Deck sync — `MeTM_MITM_Love_Story_v2.pptx` → v3

## Intent

The presentation still tells the old act ladder: Act 1 = RSA key exchange against a passive
Trudy, Act 3 = a one-shot CA that generates everyone's keys. The code (and the act pages, story,
ARCHITECTURE) now say: Act 1 = pre-shared passphrase AES+HMAC (`EncryptedPeer`), Act 2 = RSA key
exchange attacked by key substitution (`KexPeer`/`KexTrudy`), Act 3 = CSR enrollment against a
persistent CA server + name-checked certs + Alice's nonce PROOF (`TotalFixPeer`, `CertAuthority`,
`Enroll`). Bring the deck in line so nothing said on stage contradicts the code or the report.

## Goals / non-goals / anti-goals

- Goal: every technical claim on a slide or in its speaker notes matches the code at `a009c31`.
- Goal: keep the existing visual design (layout, colours, character art, card styles) untouched.
- Non-goal: restyling, new artwork, the report (`IT_SEC_Bonus.tex`), `docs/presentation-guide.html`.
- Anti-goal: overclaiming — Act 3 authentication is real in both directions now, but the CA vets
  no one at enrollment; the deck must say enrollment is a trusted setup step.

## Approaches (picked: 1)

1. **Edit the existing .pptx in place** (unpack → edit slide/notes XML → duplicate a slide for the
   one new slide → reorder → zip). Keeps the design exactly. QA renders via LibreOffice in WSL.
2. Change list only; the team edits by hand in PowerPoint. Safe but manual.
3. Rebuild from scratch with pptxgenjs. Loses the design — rejected.

## Decisions (my calls, flagged for review)

- **Output:** a new file `docs/MeTM_MITM_Love_Story_v3.pptx`; v2 stays untouched as the
  fallback (both are untracked in git; I won't commit either unless asked).
- **Demo commands** on slides 8, 13, 23, 28, 32, 34 use the planned run-script wrappers from
  `plans/2026-11-30-run-scripts-plan.md` (`./bob actN`, `./trudy actN`, `.\alice.ps1 actN`,
  `./ca`, `./enroll <Name>`), because the `demo-act*` / `run-*.ps1` launchers are slated for
  deletion and `demo-act3` is already broken. **Dependency:** the deck is only correct once that
  plan is built.
- **Act 0 demo flow** follows the VM-demo spec: chat first → `./trudy spoof` (ettercap) →
  Wireshark read → `./trudy relay-on` → chat drops, restart Bob, reconnect through Trudy →
  `/replace` lands. Drops "Bob, then Trudy, then Alice" and the README §2.1–2.2 pointer.
- **Speaker-note presenter labels** made consistent with the "who presents what" slide.
- Story IPs (192.168.0.x) on slides 3, 10, 11 stay — they're the café story, not the VM config.

## Structure: 37 → 38 slides

Old slides 20–21 (the RSA handshake) move from Act 1 into Act 2, right after the Act 2 divider.
One new Act 3 slide (duplicated from old slide 21's three-card layout) explains the NONCE/PROOF
step.

| New # | From | Section |
|---|---|---|
| 1–19 | 1–19 | intro, prologue, baseline, Act 1 concepts |
| 20–22 | 22–24 | Act 1 lesson, demo, resolution |
| 23 | 25 | Act 2 divider |
| 24–25 | 20–21 | Act 2 handshake + protocol (moved) |
| 26–29 | 26–29 | Act 2 mechanism, weapons, demo, resolution |
| 30–31 | 30–31 | Act 3 divider, mechanism |
| 32 | **new** (dup of 21) | Act 3 proof-of-possession |
| 33–38 | 32–37 | Act 3 demo, epilogue, team checklist, summary, presenters, thank you |

## Slide-by-slide changes (old numbering; "N" = notes)

**Intro / prologue / baseline**
- **1 N:** "broken it three ways … fixed it with AES + HMAC" → "attacked it at every stage on our
  own network, and fixed it one layer at a time: AES+HMAC, a key exchange, then a CA."
- **4 (arc):** Act 1 → "AES-256-CBC + HMAC under a passphrase agreed in person. Trudy sees only
  ciphertext." Act 2 → "They agree a key over the wire with RSA — she swaps the keys. Total
  compromise." Act 3 → "A CA signs every key, and each side proves it. Her forged certificate
  fails — cold." **N:** Act 1 = real crypto with a pre-shared passphrase; Act 2 = replace the
  passphrase with an RSA key exchange, attacked at the handshake.
- **6:** code labels `// Alice.java`/`Peer.chat` → `// BareboneAlice.java`/`BarebonePeer.chat`,
  `// Bob.java` → `// BareboneBob.java`.
- **7 N:** mapping → "Confidentiality + integrity → Act 1 (with a secret agreed in person);
  Act 2 shows a key agreed over the wire is worthless without identity; authenticity → Act 3,
  which restores all three."
- **8:** `.\run-bob.ps1` → `./bob act0` (Bob's machine); `.\run-alice.ps1` → `.\alice.ps1 act0`.
- **13:** rewrite run steps to the VM-demo flow above; keep the "what the audience should see"
  column. **N:** same flow; ip_forward OFF with ettercap; teardown `q` in ettercap, flush
  iptables, `arp -d *`.
- **14:** last line → "Act 1 restores confidentiality and integrity with AES and HMAC, under a
  passphrase they agree in person. Agreeing a key with someone over the wire is the harder
  problem — that's Trudy's next target." **N:** matching.

**Act 1 — pre-shared passphrase**
- **15 (divider):** "Same café, same relay. Alice and Bob agree a passphrase in person — never
  over the wire — and seal every message with it."
- **16–17:** content stays; **N** presenter label fixed (C).
- **18:** code comment → `// K_enc = SHA-256("ENC:" + passphrase)   K_mac = SHA-256("MAC:" +
  passphrase)   — two keys, one shared passphrase`.
- **19:** stays; **N** presenter label fixed.
- **22 (lesson):** "What she still sees: timing, sizes, raw Base64 — she's still the relay,
  BareboneTrudy unmodified." "What she lost: the plaintext; without K_enc/K_mac she can't read,
  edit convincingly, or forge a line." Question → "But wait — how did they agree on the
  passphrase?" Answer → "In person, across a table Trudy wasn't at. That works for two people who
  can meet — not for a stranger on a network. Act 2 agrees the key over the wire instead."
- **23 (demo):** commands `./bob act1`, `./trudy act1` (BareboneTrudy, passive),
  `.\alice.ps1 act1`. Steps: chat → Trudy sees Base64; `/bitflip` and `/toalice` →
  `*** TAMPER DETECTED ***`; `/replay` → the old line shows again with no warning (honest gap);
  `/drop` → goes unnoticed.
- **24 (resolution):** keep the three ticks; authenticity caption → "Only a passphrase holder can
  seal a line." Body → "Against an on-path Trudy all three hold — because the key never crossed
  the wire. But a passphrase only works between people who already met, and replays still get
  through." Bottom → "Act 2 agrees the key over the wire instead — and puts Trudy back in the
  conversation."

**Act 2 — RSA key exchange, attacked**
- **25 (divider):** "A passphrase only works for people who can meet. So they agree a key over
  the wire — and Trudy answers as both of them."
- **20 → new 24:** label "ACT 2 · THE HANDSHAKE"; intro → "A passphrase needs a meeting. So
  KexAlice and KexBob agree a fresh session key, K_S, over the wire with a 3-message RSA
  handshake — then every line uses Act 1's AES+HMAC under K_S." Code shows all three lines:
  `1) A→B "PUBKEY:"…  2) B→A "PUBKEY:"…  3) A→B "SESSKEY:" + RSA-OAEP-SHA256(K_S) under B's key`.
- **21 → new 25:** label "ACT 2 · THE PROTOCOL"; last line → "Nothing in it says whose public key
  just arrived. Trudy noticed."
- **28 (demo):** `./bob act2`, `./trudy act2` (KexTrudy), `.\alice.ps1 act2`.
- **26, 27, 29:** content stays; notes presenter labels fixed.

**Act 3 — CA, enrollment, proof**
- **31 (mechanism):** four steps → (1) **CA server** — RSA-2048 key generated once, kept in
  `certs/`, serves on port 7001. (2) **Enroll** — Alice and Bob each generate their own RSA-2048
  keypair and send a CSR (name + public key); the CA signs `name:Base64(pubkey)` with
  SHA256withRSA. The CA never sees a private key. (3) **CERT replaces PUBKEY** — unchanged.
  (4) **Verify before trust** — signature checks against the CA key *and* the name must be the
  expected peer: `Cert.validationError(cert, "Bob", caPub)`. Source tag "DESIGN.md" →
  "ARCHITECTURE.md". **N** rewritten to match.
- **New 32 — "ACT 3 · PROVING IT: A certificate is public — so Alice proves she holds the key":**
  three cards CHALLENGE (`NONCE ←` Bob sends 32 fresh random bytes) / PROVE (`PROOF →` Alice signs
  NONCE ‖ encrypted session key with her private key) / CHECK (Bob verifies PROOF against the key
  in Alice's cert, then decrypts K_S). Bottom: "Without it, anyone could show Bob Alice's real
  certificate. Bob needn't prove anything back: K_S is encrypted to his verified key, so only the
  real Bob can use it." **N:** this is Trudy's fourth option and why it fails.
- **32 (demo):** title → "Act 3 demo — KexTrudy, blocked". Setup line → "Once before the demo:
  `./ca`, then `./enroll Alice` and `./enroll Bob`." Error → `*** CERT CHECK FAILED *** peer's
  certificate for "Bob" does not verify against the CA`. Thesis → "Same KexTrudy as Act 2,
  unmodified — the attack didn't change, the handshake did." **N** rewritten.

**Epilogue / close**
- **33:** replay box → "The handshake is replay-proof now (Bob's fresh nonce), but chat lines
  aren't: a captured line re-sent later still verifies — you saw it in Act 1. A sequence number
  inside the MAC would stop it." CA box → append "And the CA vets no one when they enroll —
  anyone can ask for a 'Bob' certificate — so enrollment must be a trusted setup step." (trim the
  existing last sentence to fit).
- **34 (team):** rewrite lines for the new commands; Act 1 = EncryptedBob / BareboneTrudy /
  EncryptedAlice; Act 3 = `./ca` + `./enroll Alice|Bob` once, then TotalFix + KexTrudy. Drop
  "launch Bob, Trudy, Alice — avoids the connect hang".
- **35 (summary):** Act 1 "Crypto, with a shared secret" — "AES-256-CBC + HMAC-SHA256 under a
  passphrase agreed in person. Solid — between people who can meet." Act 2 "The key exchange,
  attacked" — "They swap keys over the wire; KexTrudy swaps them back. Two session keys, total
  compromise." Act 3 "A notary, and proof" — "CA-signed, name-checked certs, and Alice proves she
  holds her key. Her forged cert fails — no session key is ever agreed."
- **36 (presenters):** ranges → A 1–5, 36, 38 · B 6–14 · C Act 1, 15–22 · D Act 2 + 3 + epilogue,
  23–34. Labels: C "Act 1 (AES, HMAC, the passphrase, the lesson)"; D "Act 2 + Act 3 (the
  handshake, the MITM, the notary, the proof, epilogue)".
- **37 N:** add "How did they share the passphrase? (in person — that's why Act 2 exists)"; replace
  the authentication answer with "Yes, in Act 3, both directions: CA-signed and name-checked certs,
  and Alice signs Bob's fresh nonce. Caveat: the CA vets no one at enrollment, so enrollment is a
  trusted setup step, and the CA key is the single point of trust."

## Method and QA (left to the builder)

- Scripted XML edits (python + lxml via `uv run`), replacing text inside existing `<a:r>` runs so
  formatting survives; structural work (duplicate, reorder) before any text edit.
- `validate.py --original v2`, `slide_text.py` diff against this list, render every slide via
  LibreOffice in WSL and fix any overflow (shorten words before shrinking fonts).
