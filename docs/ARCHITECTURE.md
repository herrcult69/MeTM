# MeTM — Architecture

One file to understand the whole codebase: what it is, how the classes fit together, the wire
formats, and what's still unsolved. If you're opening this project for the first time (or
grading it), start here.

## 1. Project overview

MeTM is a man-in-the-middle teaching demo built from plain Java sockets. Three roles — Alice,
Bob, and the attacker Trudy — play out the same chat scenario across four stages, each stage
adding one more layer of defense and showing exactly what it does and doesn't fix:

1. **Barebone** — plaintext chat, zero defenses. Trudy reads, tampers, drops, and forges freely.
2. **Encrypted** — AES-256-CBC + HMAC-SHA256, keyed by a hardcoded shared passphrase. Trudy is
   now locked out, but the key had to get there "somehow."
3. **Kex** — the passphrase is replaced by an honest RSA key exchange over the same wire. A
   smarter Trudy (`KexTrudy`) substitutes her own public key on both legs and fully compromises
   the channel, because nothing authenticates *whose* key just arrived.
4. **TotalFix** — a certificate authority signs each side's public key ahead of time; both sides
   verify the signature before trusting a key. The identical substitution attack is rejected.

Each stage is a complete, runnable program, not a diff you have to imagine applied — see the
class layout below.

## 2. Package / class layout

Everything lives in `com.herrcult69.metm` (`src/main/java/com/herrcult69/metm/`).

| Class | Responsibility |
| --- | --- |
| `BarebonePeer` | Stage 1 chat loop: full-duplex, plaintext, no framing beyond newlines. |
| `BareboneAlice` / `BareboneBob` | Launchers for `BarebonePeer` (dial / listen). |
| `BareboneTrudy` | Dumb TCP relay: forwards bytes verbatim, with `/replace`, `/drop`, `/toalice`, `/tobob`, plus bonus `/bitflip`, `/replay` attack commands. Used unmodified as the "passive relay" in Stages 1–2 and Act 1. |
| `EncryptedPeer` | Stage 2 chat loop: AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC), keyed from a shared passphrase. |
| `EncryptedAlice` / `EncryptedBob` | Launchers for `EncryptedPeer`. |
| `KexPeer` | Stage 3 chat loop: RSA-2048 key exchange (no identity check) in front of the same AES+HMAC chat as `EncryptedPeer`. |
| `KexAlice` / `KexBob` | Launchers for `KexPeer` (initiator / responder). |
| `KexTrudy` | Active MitM: substitutes her own RSA key on both legs during the Stage 3 handshake, ending up with two independent session keys. Also the attacker used against Stage 4 — detects a `CERT:` line, forges a certificate, and demonstrates the forgery being rejected. |
| `Cert` | Signed name-to-public-key binding: sign, verify, forge, serialize/parse, load from file. |
| `CertAuthority` | Offline tool: mints a throwaway CA key pair, signs Alice's and Bob's certificates, writes everything to a certs directory. |
| `TotalFixPeer` | Stage 4 chat loop: `KexPeer`'s protocol, but a CA-signed `Cert` replaces the bare public key, verified before use. |
| `TotalFixAlice` / `TotalFixBob` | Launchers for `TotalFixPeer`, loading certs from `certs/`. |
| `Log` | Shared timestamped, tagged console logger used by every stage. |

## 3. The 4-stage ladder

| Stage | Classes | Crypto used | Attacker | What it demonstrates |
| --- | --- | --- | --- | --- |
| 1. Barebone | `BareboneAlice/Bob/Peer`, `BareboneTrudy` (relay) | none | `BareboneTrudy` relays, reads, tampers, drops, forges freely | No confidentiality, integrity, or authenticity at all |
| 2. Encrypted | `EncryptedAlice/Bob/Peer`, `BareboneTrudy` (unmodified) | AES-256-CBC + HMAC-SHA256, shared passphrase | Same `BareboneTrudy`, now relaying ciphertext it can't read or usefully tamper with | Encryption + a MAC stop a passive/dumb relay — but the key had to arrive safely some other way |
| 3. Kex | `KexAlice/Bob/Peer`, `KexTrudy` (key-swapping MitM) | AES-256-CBC + HMAC-SHA256, keyed by an honest RSA-2048 handshake | `KexTrudy` substitutes her own public key on both legs | The handshake itself has no identity check — an active attacker present *before* the handshake defeats it completely, "secure channel" indicators on both ends notwithstanding |
| 4. TotalFix | `TotalFixAlice/Bob/Peer`, `CertAuthority`, `Cert`, `KexTrudy` (same class, now blocked) | Stage 3's crypto, keys now carried in a CA-signed `Cert` | `KexTrudy` forges a cert — and fails, because she has no CA private key | A trusted third party vouching for keys closes the substitution gap; trust is now concentrated in the CA instead of distributed nowhere |

## 4. Wire protocols

**Barebone** — raw UTF-8 text lines over the socket, terminated by `EOF END`. No framing, no
encoding beyond `BufferedReader`/`PrintWriter` line semantics.

**Encrypted** — each chat line is:

```
Base64( IV(16 bytes) || AES-CBC(K_enc, plaintext) || HMAC-SHA256(K_mac, IV || ciphertext) )
```

`K_enc` and `K_mac` are both `SHA-256(label || sharedPassphraseDerivedKey)` with distinct labels
(`"ENC:"` / `"MAC:"`). Encrypt-then-MAC: the receiver verifies the HMAC before attempting to
decrypt, and returns `null` (never throws) on any failure, logged as `*** TAMPER DETECTED ***`.

**Kex** — a handshake precedes the chat phase, run once per connection:

```
1. initiator -> responder : "PUBKEY:" + Base64(initiator's RSA-2048 public key, X.509)
2. responder -> initiator : "PUBKEY:" + Base64(responder's RSA-2048 public key, X.509)
3. initiator generates a random 32-byte session key K_S, then
   initiator -> responder : "SESSKEY:" + Base64(RSA-OAEP-SHA256(responder's public key, K_S))
4. responder RSA-decrypts with its own private key to recover K_S.
```

`K_enc = SHA-256("ENC:" || K_S)`, `K_mac = SHA-256("MAC:" || K_S)`. From there the chat wire
format is byte-for-byte identical to Encrypted's. There is deliberately no identity check on
either `PUBKEY:` line — whichever key shows up is trusted on sight.

**TotalFix** — identical handshake shape, but `CERT:` replaces the bare `PUBKEY:` line, and
each side verifies the peer's certificate the instant it arrives, before using the key inside
it for anything:

```
1. initiator -> responder : "CERT:" + initiator's serialized Cert
2. responder -> initiator : "CERT:" + responder's serialized Cert
   (each side verifies the peer's Cert against the CA's public key immediately; an invalid
   signature logs *** CERT CHECK FAILED *** and aborts the connection)
3-4. same SESSKEY exchange as Kex, now using the CA-verified public key.
```

## 5. Certificate format & CA

A `Cert` binds a name to an RSA public key, signed by the CA:

```
serialize() -> name + ":" + Base64(X.509 pubkey) + ":" + Base64(signature)
```

The signature (`SHA256withRSA`) covers `name + ":" + Base64(pubkey)` (see `Cert.signedData()`).
`Cert.verify(caPublicKey)` re-checks that signature; `Cert.sign` / `Cert.forge` are the same
mechanics under different names — `forge` is what `KexTrudy` calls with a key she generated
herself, producing a syntactically valid certificate that fails `verify` against the real CA.

`CertAuthority` is a one-time offline tool (`java -cp target/classes com.herrcult69.metm.CertAuthority [outDir]`,
defaults to `certs/`). It generates a throwaway CA key pair (private key never written to disk),
signs a certificate for "Alice" and "Bob" against fresh RSA-2048 key pairs of their own, and
writes:

```
certs/ca_public.key          - CA's public key, Base64, one line (both peers trust this on sight)
certs/alice.cert / bob.cert  - that peer's signed Cert (name:pubkeyB64:sigB64)
certs/alice_private.key / bob_private.key - that peer's own RSA private key, Base64, one line
```

`certs/` is `.gitignore`d — never commit it, it holds private keys. Re-run `CertAuthority` any
time to mint a fresh CA and fresh identities; nothing needs to be preserved between runs.
`demo-act3.ps1` generates it automatically if missing.

## 6. Demo scripts reference

All four scripts live at the project root and open one PowerShell window per role, always in
launch order **Bob, then Trudy, then Alice** (wrong order hangs the connection).

| Script | Launches | Attacker | Expected outcome |
| --- | --- | --- | --- |
| `demo-act0.ps1` | `BareboneBob` + `BareboneTrudy` + `BareboneAlice` | `BareboneTrudy` (dumb relay) | Plaintext chat through a local relay — loopback rehearsal only, proves nothing about ARP spoofing. The real Act 0 is the multi-machine ARP-spoof + `iptables` walkthrough, now in `docs/acts/00-baseline.html` |
| `demo-act1.ps1` | `EncryptedBob` + `BareboneTrudy` + `EncryptedAlice` | `BareboneTrudy` (passive relay) | Trudy relays Encrypted-protected chat but sees only ciphertext |
| `demo-act2.ps1` | `KexBob` + `KexTrudy` + `KexAlice` | `KexTrudy` (key-swapping MitM) | Full compromise — both sides believe the channel is secure |
| `demo-act3.ps1` | `TotalFixBob` + `KexTrudy` + `TotalFixAlice` | `KexTrudy` (same attacker, now blocked) | `*** CERT CHECK FAILED ***` — Trudy's forged cert is rejected before a key is ever agreed |

## 7. Known limitations

- **Replay.** No sequence number is carried inside the HMAC'd data at any stage. A captured
  valid line can be resent verbatim and will still pass authentication — see `BareboneTrudy`'s
  `/replay` command.
- **CA as a single point of trust.** TotalFix closes the handshake-substitution gap by
  concentrating trust in the CA's private key instead of eliminating the trust problem. There is
  no revocation mechanism; compromising `CertAuthority`'s key breaks every certificate it ever
  signed.
- **No forward secrecy.** Session keys are transported RSA-encrypted (RSA key transport), not
  agreed via ephemeral Diffie-Hellman. A later compromise of a long-term RSA private key lets an
  attacker who recorded past traffic decrypt it retroactively — unlike TLS's ephemeral-DH
  ciphersuites.
- **ARP spoofing as denial-of-service, not compromise, against TotalFix.** If Trudy keeps
  ARP-spoofing the link after Stage 4 is in place, every handshake attempt fails cert
  verification — loud denial-of-service, not silent compromise. Getting her off the path
  entirely needs network-layer defenses (Dynamic ARP Inspection, port security, 802.1X), which
  are out of scope for this project.

## 8. Where things used to live

The early planning docs (`DESIGN.md`, `implementation-plan.md`, `IMPLEMENTATION.md`) have been
removed from the working tree; they survive in git history. This file supersedes them, and the
current design decisions live under `docs/superpowers/specs/`.
