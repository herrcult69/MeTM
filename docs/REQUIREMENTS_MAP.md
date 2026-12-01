# MeTM — Requirements Map

## The assignment

**Topic 14 — Man-in-the-Middle Attack Simulation.** Group of four, graded on a presentation plus
an oral defense, due **27/11/2026**. The brief (as cited in the team's original
implementation plan, since removed from the repo) asks for three things, each needing its own proof:

1. Build a real client/server chat protocol (brief p.5)
2. Demonstrate an actual MITM attack on it (brief pp.5–6)
3. Fix it with CA certificates (brief p.12, slide 10), with one launcher script per act (brief p.13)

## What you're actually presenting: a 4-act ladder

Each act is a complete, working stage — not a slide of theory, a running demo:

| Act | What it shows | Built as |
| --- | --- | --- |
| **0 — Baseline** | Plaintext chat; Trudy ARP-spoofs + relays and can read/tamper/drop/forge freely. No defense at all. | `BarebonePeer`, `BareboneTrudy`, real ARP-spoof walkthrough |
| **1 — Encrypted, passive Trudy** | AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC), keyed by a pre-shared passphrase (out of band). Trudy relays but only sees ciphertext. | `EncryptedPeer` vs. passive `BareboneTrudy` |
| **2 — The core demo** | Trudy substitutes her own RSA public key on both legs of the handshake. Both Alice and Bob show "secure channel ✓" — Trudy reads and rewrites everything in the middle. | `KexPeer` + `KexTrudy` |
| **3 — The fix** | A `CertAuthority` signs Alice's and Bob's keys ahead of time; both sides verify the signature before trusting a key. Trudy's forged cert fails verification → `*** CERT CHECK FAILED ***` → connection aborted. | `CertAuthority`, `Cert`, `TotalFixPeer` |

That progression — break it, show the break, fix it — is the whole narrative arc, and it's also
literally what the rubric is checking for (protocol → attack → CA fix).

## Content you need to be ready to explain in the oral defense

- **Why Act 1 isn't enough:** encryption alone protects messages after the key exchange, but if
  Trudy can tamper with the key exchange itself, there's nothing to protect — that's the gap
  Act 2 exploits.
- **Why Act 2 works:** no authentication binds "this public key" to "this is really Bob." Trudy
  just answers in Bob's place.
- **Why Act 3 blocks it:** Trudy can forward the real cert (then she can't decrypt), send a fake
  self-signed one (signature check fails), or try to forge the CA's signature (she doesn't have
  the CA's private key), or show Bob Alice's real cert and pose as Alice (Bob makes her sign a
  fresh nonce with Alice's private key, which she doesn't have — this also blocks replaying an
  old handshake). All four fail.
- **Known remaining limitations** — expect this question: no sequence numbers (replay is still
  possible), the CA is a single point of trust with no revocation, and there's no forward secrecy
  (RSA transports the session key directly rather than an ephemeral Diffie-Hellman exchange).

## Open items to divide up as goals

- Slide numbers aren't assigned yet in the requirements map — someone needs to map each row to
  an actual deck slide once the deck is finalized.
- Lab/VM setup — per your notes, VMware is installed and the next step is standing up the Trudy
  VM, then Alice and Bob.
- Stretch goal: the real-LAN ARP-spoof demo across physical machines (you've got a TotoLink N300
  router in mind) — decide as a team whether this is in scope given the timeline, since Acts 1–3
  all run locally regardless and only Act 0 needs the real network.
- Verify the paraphrased rows against the actual brief PDF once someone has it open — the
  wording in this file is reconstructed from citations in the original implementation plan, not
  quoted from the brief directly.
