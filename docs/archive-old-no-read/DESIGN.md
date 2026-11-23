# MeTM — Staged Upgrade Design

`implementation-plan.md` tracks the work items. This file is the illustration: what the
Alice/Bob/Trudy classes look like at each stage of the security ladder, and what changes
between stages. Read top to bottom in presentation order.

```
Stage 1: Barebone        Stage 2: Encrypted        Stage 3: Kex              Stage 4: TotalFix
───────────────────      ───────────────────       ───────────────────      ───────────────────
BareboneAlice             EncryptedAlice             KexAlice                  TotalFixAlice
BareboneBob               EncryptedBob               KexBob                    TotalFixBob
BarebonePeer              EncryptedPeer              KexPeer                   TotalFixPeer
BareboneTrudy (relay)     BareboneTrudy (unmodified) KexTrudy (MitM)           KexTrudy (blocked)
```

## Stage 1 — Barebone (done)

`BareboneAlice` / `BareboneBob` chat in plaintext over `BarebonePeer`. `BareboneTrudy` sits
between them as a TCP relay and can read, tamper, drop, or forge anything — there's no
defense at all. This is the baseline the rest of the ladder improves on.

## Stage 2 — Encrypted (done)

`EncryptedAlice` / `EncryptedBob` chat over `EncryptedPeer`: every line is AES-256-CBC
encrypted then HMAC-SHA256 authenticated (encrypt-then-MAC) before it touches the socket.
`BareboneTrudy` runs completely unmodified in the middle — she can still relay bytes, but she
can no longer read them or usefully tamper with them (any change fails the HMAC check on the
receiving side).

**What's still broken, and why it's not fixed here:** both sides derive their AES/HMAC keys
from one hardcoded shared passphrase (`EncryptedPeer.DEMO_DEFAULT_PASSPHRASE`) — a stand-in
for "the key already got there safely, somehow." Stage 2 is only about confidentiality and
integrity of messages *after* that point. It also has no sequence number, so a captured line
can be replayed and will still pass the HMAC check (see `BareboneTrudy`'s `/bitflip` and
`/replay` commands, kept as commented-out-by-default bonus attacks for Q&A — `/bitflip` gets
caught, `/replay` doesn't).

## Stage 3 — Kex (done)

`KexAlice` / `KexBob` chat over `KexPeer`, which adds an honest key-exchange phase in front of
Stage 2's encrypted chat: Alice and Bob trade RSA public keys over the wire, Alice picks a
random session key and sends it to Bob RSA-encrypted under Bob's public key. No passphrase,
no out-of-band secret — the key exchange itself happens over the same socket Trudy sits on.

`KexTrudy` is a new, smarter relay: instead of just forwarding bytes, she intercepts both
public keys in transit and substitutes her own, ending up with two separate session keys —
one shared with Alice, one shared with Bob. She decrypts everything Alice sends, can read or
rewrite it, then re-encrypts for Bob (and vice versa). Both Alice and Bob believe they have a
secure channel; neither does.

```
Alice ──PUBKEY(K_A+)──► Trudy ──PUBKEY(K_T+)──► Bob
Alice ◄──PUBKEY(K_T+)── Trudy ◄──PUBKEY(K_B+)── Bob
Alice ──SESSKEY(K_S enc under K_T+)──► Trudy (decrypts K_S, picks K_S', re-encrypts under K_B+) ──► Bob
```

This is the core demo: "secure channel" indicators on both ends, total compromise in the
middle. Verified end-to-end (direct handshake + full three-party substitution scenario,
including a rewritten-in-flight message reaching Bob) — see `IMPLEMENTATION.md` section 12.

## Stage 4 — TotalFix (done)

`TotalFixAlice` / `TotalFixBob` chat over `TotalFixPeer`, which adds certificate verification
in front of Stage 3's key exchange. A `CertAuthority` utility signs Alice's and Bob's public
keys offline ahead of time; each side now sends a signed certificate instead of a bare public
key, and the receiver verifies the CA's signature before trusting it.

`KexTrudy` (same attacker class, extended rather than replaced) tries the identical
substitution idea against this stage and fails: when she peeks the peer's first handshake
line and sees `"CERT:"` instead of `"PUBKEY:"`, she knows she's facing a TotalFix peer, forges
a certificate claiming to be "Bob" signed with a key *she* generated (she has no CA private
key to sign it with for real), and sends it. Whichever side receives it verifies the
signature against the real CA's public key, finds it doesn't match, logs
`*** CERT CHECK FAILED ***`, and aborts the connection instead of completing the key exchange.
This is the fix that closes the story — the same MitM technique, now blocked by an
authenticated channel for exchanging keys in the first place.

Verified end-to-end: a genuine `TotalFixAlice`↔`TotalFixBob` handshake (real CA-signed certs)
produces matching session keys and a message round-trips correctly; routed through `KexTrudy`,
Alice's console logs `*** CERT CHECK FAILED ***` and aborts the instant Trudy's forged
certificate arrives, and Trudy's own console confirms "certificate check failed on her end, as
expected." See `IMPLEMENTATION.md` section 14.

## Why these names

Classes are named `<Stage><Role>` (`EncryptedAlice`, not `Alice_fix`) so that, sorted
alphabetically in the project tree, every class belonging to one stage sits together and the
stages themselves sort in ladder order (Barebone, Encrypted, Kex, TotalFix). `Trudy`'s two
variants follow the same idea: `BareboneTrudy` is the dumb relay used (unmodified) across
Stages 1–2, `KexTrudy` is the key-swapping attacker used across Stages 3–4 (extended, not
replaced, to also attempt - and fail - against Stage 4).

`Log.java`, `Cert.java`, and `CertAuthority.java` sit outside the ladder: `Log` is shared
infrastructure used by every stage, `Cert` is the signed name-to-key binding Stage 4 introduces
(used by `TotalFixPeer`, `CertAuthority`, and `KexTrudy`'s forged-cert attack alike), and
`CertAuthority` is the one-time offline tool that mints the CA key pair and signs Alice's and
Bob's identities before a TotalFix demo run.

## Running the ladder as a presentation

`demo-act0.ps1` / `demo-act1.ps1` / `demo-act2.ps1` / `demo-act3.ps1` (project root) map this
ladder onto presentation beats: Act 0 is Stage 1, Act 1 is Stage 3 against a passive relay
(`BareboneTrudy` sees only ciphertext), Act 2 is Stage 3 against `KexTrudy` (full compromise -
the core demo), Act 3 is Stage 4 against the same `KexTrudy` (blocked). See `README.md`
section 2.7.

Act 0's script is a loopback-only rehearsal fallback, not the real demo for that stage - the
actual Act 0 is the multi-machine ARP-spoof + `iptables` redirect walkthrough (README.md
sections 2.1-2.2), which is the one place in the whole presentation that demonstrates a real
Layer 2 attack across physical machines rather than a local relay. Acts 1-3 only ever run
locally; by Stage 3 the interesting thing to show is the protocol/crypto, not the network
attack mechanics.
