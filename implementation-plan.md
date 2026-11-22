# MeTM — Full Implementation Plan

## Current State of the Codebase

| File | What it does | Status |
| :--- | :--- | :---: |
| `BarebonePeer.java` | Plain-text chat (no security) | ✅ Done |
| `BareboneAlice.java` / `BareboneBob.java` | Launchers for `BarebonePeer.java` | ✅ Done |
| `EncryptedPeer.java` | AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC) | ✅ Done |
| `EncryptedAlice.java` / `EncryptedBob.java` | Launchers for `EncryptedPeer.java` | ✅ Done |
| `BareboneTrudy.java` | TCP relay proxy with `/replace`, `/drop`, `/toalice`, `/tobob`, plus bonus `/bitflip`, `/replay` | ✅ Done |
| `KexPeer.java` | RSA key exchange + AES/HMAC chat, no passphrase | ✅ Done |
| `KexAlice.java` / `KexBob.java` | Launchers for `KexPeer.java` (initiator / responder) | ✅ Done |
| `KexTrudy.java` | Key-swapping MitM: substitutes her own RSA key on both legs, and attempts (and fails) a forged-cert attack against Stage 4 | ✅ Done |
| `Cert.java` | Signed name-to-key binding: sign/verify/forge, serialize/parse, load from file | ✅ Done |
| `CertAuthority.java` | Offline tool: mints a CA key pair, signs Alice's and Bob's certs | ✅ Done |
| `TotalFixPeer.java` | Stage 3's RSA exchange, but with CA-signed certs instead of bare public keys | ✅ Done |
| `TotalFixAlice.java` / `TotalFixBob.java` | Launchers for `TotalFixPeer.java`, loading certs from `certs/` | ✅ Done |
| `Log.java` | Timestamped console logger | ✅ Done |

See `DESIGN.md` for the full staged upgrade ladder (Barebone → Encrypted → Kex → TotalFix)
and the naming convention behind it.

> [!NOTE]
> Steps 1–6 below are written as they were originally planned, including file names like
> `Peer_fix.java` / `Trudy_kex.java` that were since renamed per `DESIGN.md`'s ladder
> (`EncryptedPeer.java`, `KexTrudy.java`, etc. — now built). Steps 4–5 (RSA key exchange,
> Trudy's MitM on it) are done; read them as history of what was built, not as pending work.

---

## The Implementation Roadmap (7 Steps)

The plan follows the logical security escalation ladder. Each step adds a new attack or defense, and each maps to a specific lecture slide for the exam/defense.

```text
Step 1 ─► Trudy TRIES to attack AES+HMAC (and FAILS)     ← proves the fix works      [done, bonus]
Step 2 ─► Trudy does Replay Attack (and SUCCEEDS)         ← proves the fix is incomplete [done, bonus]
Step 3 ─► Trudy does Selective Drop & EOF END DoS          ← already works, just demo it
Step 4 ─► Add RSA Key Exchange to the protocol             ← honest key agreement    [done]
Step 5 ─► Trudy does MitM on the Key Exchange (SUCCEEDS)  ← THE core project demo    [done]
Step 6 ─► Add CA Certificate verification (the fix)        ← Trudy is blocked        [done]
Step 7 ─► Launcher scripts for each demo act               ← presentation polish
```

Steps 1–2 are implemented directly in `BareboneTrudy.java` as `/bitflip` and `/replay`
(commented inline with expected outcome), kept for Q&A backup rather than the main demo
flow. Steps 4–5 are implemented as `KexPeer`/`KexAlice`/`KexBob`/`KexTrudy` and verified
end-to-end (see `IMPLEMENTATION.md` section 12). Step 6 is implemented as `Cert`/
`CertAuthority`/`TotalFixPeer`/`TotalFixAlice`/`TotalFixBob`, with `KexTrudy` extended to
attempt (and fail) the same substitution idea against it - verified end-to-end (see
`IMPLEMENTATION.md` section 14). Step 7 is implemented as `demo-act1.ps1` / `demo-act2.ps1` /
`demo-act3.ps1` (see `README.md` section 2.7). All 7 steps are done.

---

## Step 1: Trudy TRIES to Attack AES+HMAC (Proves the Fix Works)

**Goal**: Add Trudy console commands that explicitly try to break the encrypted channel, so the audience can SEE them fail in real time.

**Lecture Slide**: 8.3.2 (MAC integrity check), 8.7.4 (IPsec tamper detection)

### What to build

Add 3 new commands to `Trudy.java`'s `operatorConsole()`:

| New Command | What Trudy attempts | What the audience sees |
| :--- | :--- | :--- |
| `/bitflip` | Flip 1 bit in the Base64 ciphertext of the next relayed line (CBC bit-flip attack) | Bob's terminal: `*** TAMPER DETECTED *** rejected a line` |
| `/forge <msg>` | Trudy types a plaintext message; Trudy attempts to send it raw to Bob pretending to be Alice | Bob's terminal: `*** TAMPER DETECTED ***` (not valid Base64 / HMAC fails) |
| `/eavesdrop` | Toggle mode: print the raw Base64 blob AND attempt to Base64-decode it, showing the audience that the decoded bytes are random binary gibberish, not readable text | Trudy's terminal: `EAVESDROP: raw bytes = [0xA3 0x7F 0x91 ...]` (unreadable) |

### Files to modify
- **`Trudy.java`**: Add the 3 commands to `operatorConsole()` and modify `pump()` for `/bitflip`.

### Estimated effort: ~30 min

> [!NOTE]
> This step requires **zero changes** to `Peer_fix.java`, `Alice_fix.java`, or `Bob_fix.java`. Trudy attacks; they defend automatically with the existing HMAC check.

---

## Step 2: Trudy Does a Replay Attack (Proves the Fix is Incomplete)

**Goal**: Show that even with AES+HMAC, Trudy can replay captured messages.

**Lecture Slide**: 8.6.2 page 52 (SSL replay attack), 8.7.4 page 22 (IPsec sequence number)

### What to build

Add a `/replay` command to `Trudy.java`:

| New Command | What Trudy does | What the audience sees |
| :--- | :--- | :--- |
| `/replay` | Trudy stores the last N Base64 lines she relayed. On `/replay`, she re-sends the most recent captured line to Bob. | Bob decrypts it successfully and displays the message AGAIN! No `TAMPER DETECTED`. The replay succeeds because there's no sequence number. |

### Files to modify
- **`Trudy.java`**: Add a `List<String> capturedLines` buffer in `pump()`, and `/replay` command in `operatorConsole()`.

### Estimated effort: ~20 min

> [!TIP]
> **For the presentation defense**: When asked *"How would you fix this?"*, answer: *"Add a monotonic sequence number inside the HMAC payload, like IPsec does (Slide 8.7.4). The receiver rejects any sequence number ≤ the last seen."* You do NOT need to actually implement the fix — just demonstrate the vulnerability and explain the defense verbally.

---

## Step 3: Selective Drop & EOF END DoS (Already Works — Just Demo It)

**Goal**: Show that Trudy can still disrupt the channel without breaking crypto.

**Lecture Slide**: 8.1 (Trudy can delete/suppress), 8.7.4 page 22 (attacks Trudy can mount)

### What to build

**Nothing new!** These attacks already work with the existing `Trudy.java`:

| Attack | Existing Command | What happens against `Peer_fix` |
| :--- | :--- | :--- |
| **Selective Drop** | `/drop` + any substring | Trudy can't target by content (ciphertext is random), but she CAN blindly drop every Nth line or drop all lines. Neither Alice nor Bob gets an error — messages just vanish silently. |
| **EOF END DoS** | `/toalice EOF END` or `/tobob EOF END` | Instant session kill. `EOF END` is checked BEFORE decryption (line 85 of `Peer_fix.java`), so it bypasses the entire crypto stack. |

### Files to modify
- **None.** Just prepare the demo choreography.

### Demo script for the presentation
1. Run `Alice_fix` ↔ `Trudy` ↔ `Bob_fix` (encrypted channel).
2. Trudy types `/tobob EOF END`.
3. Bob's terminal: `"peer ended the session (EOF END)"` → exits.
4. Alice is left talking to nobody.

### Estimated effort: 0 min (code), ~10 min (practice the demo flow)

---

## Step 4: RSA Key Exchange Protocol (The Honest Version)

**Goal**: Replace the hardcoded passphrase with an actual over-the-network key exchange using RSA public keys.

**Lecture Slide**: 8.2.2 (public key crypto), 8.5.1 (RSA), Project Plan page 5 ("The protocol")

### What to build

A new file: **`Peer_kex.java`** (Key Exchange variant of `Peer_fix`).

**The protocol (before chat begins)**:
```
Phase 1 — Key Exchange (4 messages over the socket):
  1. Alice → Bob:   "PUBKEY:" + Base64(Alice's RSA public key)
  2. Bob   → Alice: "PUBKEY:" + Base64(Bob's RSA public key)
  3. Alice generates random 32-byte session key K_S
     Alice → Bob:   "SESSKEY:" + Base64(RSA_Encrypt(Bob's public key, K_S))
  4. Bob decrypts:  K_S = RSA_Decrypt(Bob's private key, ciphertext)

Phase 2 — Derive AES + HMAC keys from K_S (same as Peer_fix):
  K_enc = SHA-256("ENC:" + K_S)
  K_mac = SHA-256("MAC:" + K_S)

Phase 3 — Encrypted chat (identical to Peer_fix):
  Every line = Base64(IV || AES-CBC(K_enc, plaintext) || HMAC(K_mac, IV || ciphertext))
```

### New files to create
- **`Peer_kex.java`**: Key exchange + encrypted chat (extends `Peer_fix` logic).
- **`Alice_kex.java`**: Launcher (connects to Bob, runs `Peer_kex` as initiator).
- **`Bob_kex.java`**: Launcher (listens, runs `Peer_kex` as responder).

### Java crypto classes needed
```java
import java.security.KeyPairGenerator;   // RSA key generation
import java.security.KeyPair;
import javax.crypto.Cipher;              // RSA encryption ("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
```

### Estimated effort: ~1.5 hours

---

## Step 5: Trudy's MitM on the Key Exchange (THE Core Demo — Act 2)

**Goal**: Trudy intercepts the RSA key exchange, swaps public keys, and gains full access to the encrypted channel.

**Lecture Slide**: 8.5.1 (MitM on public key exchange), Project Plan pages 5–6

### What to build

A new file: **`Trudy_kex.java`** (or add a `/kex` mode to `Trudy.java`).

**Trudy's attack sequence** (intercepting the Phase 1 messages from Step 4):

```
Alice ──────────── Trudy ──────────── Bob

1. Alice sends:    PUBKEY:Base64(K_A+)
   Trudy catches K_A+
   Trudy sends to Bob:  PUBKEY:Base64(K_T+)     ← Trudy's OWN public key!

2. Bob sends:      PUBKEY:Base64(K_B+)
   Trudy catches K_B+
   Trudy sends to Alice: PUBKEY:Base64(K_T+)    ← Trudy's OWN public key!

3. Alice encrypts K_S with what she thinks is Bob's key (actually K_T+):
   Alice sends:    SESSKEY:Base64(RSA_Encrypt(K_T+, K_S))
   Trudy decrypts: K_S = RSA_Decrypt(K_T-, ciphertext)   ← Trudy has K_S!
   Trudy picks new K_S'
   Trudy sends to Bob: SESSKEY:Base64(RSA_Encrypt(K_B+, K_S'))

4. Result:
   Alice ↔ Trudy: share K_S   (Trudy decrypts Alice's messages)
   Trudy ↔ Bob:   share K_S'  (Trudy re-encrypts for Bob)
```

After the key exchange, Trudy has TWO sets of AES+HMAC keys:
- `K_enc_alice`, `K_mac_alice` (derived from `K_S`) — to decrypt/verify Alice's messages
- `K_enc_bob`, `K_mac_bob` (derived from `K_S'`) — to encrypt/authenticate messages for Bob

**Trudy's enhanced `pump()` for chat phase**:
```
Receive Base64 line from Alice
  → Verify HMAC with K_mac_alice
  → Decrypt with K_enc_alice
  → Log plaintext (EAVESDROPPING!)
  → Optionally modify the plaintext (TAMPERING!)
  → Re-encrypt with K_enc_bob
  → Re-compute HMAC with K_mac_bob
  → Forward to Bob
```

### New files to create
- **`Trudy_kex.java`**: Key-swapping proxy with full decrypt/re-encrypt relay.

### What the audience sees (Act 2 demo)
```
┌─── Alice ───────────┐  ┌──── Trudy ─────────────────┐  ┌─── Bob ───────────┐
│ Key exchange...      │  │ INTERCEPTED K_A+            │  │ Key exchange...    │
│ Secure channel ✓     │  │ INTERCEPTED K_B+            │  │ Secure channel ✓   │
│                      │  │ SWAPPED both with K_T+      │  │                    │
│ > Transfer $100      │  │ DECRYPTED: "Transfer $100"  │  │                    │
│                      │  │ REWRITING: "Transfer $9000" │  │ << Transfer $9000  │
│                      │  │ RE-ENCRYPTED for Bob ✓      │  │    to Trudy        │
└──────────────────────┘  └─────────────────────────────┘  └────────────────────┘
```

Both Alice and Bob say "Secure channel ✓" — but Trudy reads and rewrites everything!

### Estimated effort: ~2 hours

---

## Step 6: CA Certificate Verification (The Fix — Act 3)

**Goal**: Alice and Bob verify each other's public keys using a trusted Certificate Authority, blocking Trudy's key swap.

**Lecture Slide**: 8.3.3 (what a CA signs), 8.5.1 (CA certificates), Project Plan page 12 slide 10

### What to build

**New file: `CertAuthority.java`** — A simple offline utility that:
1. Generates the CA's own RSA key pair (`K_CA+`, `K_CA-`).
2. Signs certificates for Alice and Bob:
   ```
   Cert_Alice = { "Alice", K_A+, validity }
   Signature  = RSA_Sign(K_CA-, SHA256(Cert_Alice))
   ```
3. Writes `ca_public.key`, `alice.cert`, `bob.cert` to files.

**Modified protocol in `Peer_cert.java`** (extends `Peer_kex`):
```
Phase 1 — Authenticated Key Exchange:
  1. Alice → Bob:   "CERT:" + Base64(Alice's SIGNED certificate)
  2. Bob   → Alice: "CERT:" + Base64(Bob's SIGNED certificate)
  
  Both sides VERIFY the certificate:
    - Load K_CA+ (the CA's public key, pre-installed / hardcoded)
    - Verify: RSA_Verify(K_CA+, cert.signature, SHA256(cert.data))
    - If INVALID → print "*** Certificate check failed ***" → ABORT!
    - If VALID   → extract the peer's public key from the cert

  3-4. Session key exchange (same as Step 4, but now using VERIFIED public keys)

Phase 2-3 — Same as before (derive keys, encrypted chat)
```

### New files to create
- **`CertAuthority.java`**: Offline cert generator (run once before the demo).
- **`Peer_cert.java`**: Certificate-verified key exchange + encrypted chat.
- **`Alice_cert.java`** / **`Bob_cert.java`**: Launchers that load their cert files.

### What happens when Trudy attacks (Act 3 demo)
```
┌─── Alice ────────────────┐  ┌──── Trudy ──────────────┐  ┌─── Bob ──────────┐
│ Received cert from "Bob" │  │ Sent K_T+ in a fake cert │  │                  │
│ Verifying with K_CA+...  │  │                          │  │                  │
│ *** CERT CHECK FAILED ** │  │                          │  │                  │
│ *** CONNECTION ABORTED **│  │ Alice disconnected!      │  │                  │
└──────────────────────────┘  └──────────────────────────┘  └──────────────────┘
```

Trudy's three options, all failing:
1. **Forward the real cert** → Alice gets real `K_B+` → Trudy can't decrypt `K_S` → MitM fails.
2. **Send a fake cert with `K_T+`, self-signed** → CA signature check fails → `CERT CHECK FAILED`.
3. **Try to re-sign with `K_CA-`** → Trudy doesn't have `K_CA-` → impossible.

### Estimated effort: ~2 hours

---

## Step 7: Launcher Scripts for Each Demo Act

**Goal**: One-click launchers so the presenter never types commands on stage.

**Lecture reference**: Project Plan page 13 ("One launcher script per act")

### Scripts to create

| Script | What it launches | Demo Act |
| :--- | :--- | :---: |
| `demo-act1.ps1` | `Bob_kex` + `Trudy` (passive relay) + `Alice_kex` | Act 1: Trudy sees only ciphertext |
| `demo-act2.ps1` | `Bob_kex` + `Trudy_kex` (key-swapping) + `Alice_kex` | Act 2: Trudy reads & rewrites |
| `demo-act3.ps1` | `Bob_cert` + `Trudy_kex` (key-swapping) + `Alice_cert` | Act 3: Alice rejects fake cert |

Each script opens 3 terminal windows side-by-side with colored text, 1-second delays between steps, and large fonts.

### Estimated effort: ~30 min

---

## Summary: Total Implementation Roadmap

| Step | What | New Files | Effort | Priority | Status |
| :---: | :--- | :--- | :---: | :---: | :---: |
| **1** | Trudy tries & fails against AES+HMAC | `BareboneTrudy.java` (`/bitflip`) | 30 min | Medium | ✅ Done |
| **2** | Replay attack succeeds | `BareboneTrudy.java` (`/replay`) | 20 min | Medium | ✅ Done |
| **3** | Drop & EOF END DoS | None (already works) | 0 min | Low | Demo only |
| **4** | RSA key exchange (honest) | `KexPeer.java`, `KexAlice.java`, `KexBob.java` | 1.5 hrs | **Critical** | ✅ Done |
| **5** | Trudy's MitM on key exchange | `KexTrudy.java` | 2 hrs | **Critical** | ✅ Done |
| **6** | CA certificate fix | `Cert.java`, `CertAuthority.java`, `TotalFixPeer.java`, `TotalFixAlice.java`, `TotalFixBob.java` | 2 hrs | **Critical** | ✅ Done |
| **7** | Launcher scripts | `demo-act1.ps1`, `demo-act2.ps1`, `demo-act3.ps1` | 30 min | High | ✅ Done |

**Total estimated effort: ~7 hours of coding**

> [!WARNING]
> **Build order matters!** Steps 4 → 5 → 6 form the core presentation (Acts 1–3). Steps 1–3 are "bonus attacks" for the Q&A defense. If time is tight, **prioritize Steps 4–6–7** and skip Steps 1–2.

### Recommended build order (if time is limited)
1. ✅ Step 4 (RSA key exchange) — foundation for everything
2. ✅ Step 5 (Trudy's MitM) — the "wow" demo moment
3. ✅ Step 6 (CA certificates) — the "fix" that closes the story
4. ✅ Step 7 (Launcher scripts) — presentation polish
5. ⚡ Step 1 (Trudy fails against HMAC) — if time permits
6. ⚡ Step 2 (Replay attack) — if time permits
7. 💤 Step 3 (Drop & EOF END) — just rehearse, no code needed
