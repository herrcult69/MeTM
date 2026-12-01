# MeTM — Project Report Structure & 4-Person Work Split

A structured report outline and balanced division of work for **4 team members** covering all **4 Acts** of the **MeTM (Man-in-the-Middle Attack Simulation)** project.

---

## 1. Proposed Report Outline (7 Chapters)

### Chapter 1: Introduction & System Architecture
- **Problem Statement & Objectives:** Motivate why an ordinary TCP chat application is vulnerable on an untrusted local network, and state the goal of building a progressive 4-stage security ladder.
- **System Overview:** Describe the three roles (`Alice`, `Bob`, `Trudy`), plain Java socket implementation (no external dependencies), and the 4-stage progression (`Barebone` → `Encrypted` → `Kex` → `TotalFix`).
- **Diagram:** High-level 3-node architecture and 4-act security ladder.

### Chapter 2: Theoretical Foundations
- **2.1 Core Security Properties & Network-Layer MITM:**
  - Confidentiality, Integrity, and Authentication.
  - How ARP works, why ARP spoofing/poisoning succeeds, and Passive vs. Active attackers.
- **2.2 Symmetric, Integrity & Asymmetric Cryptography:**
  - AES-256-CBC and per-message random Initialization Vectors (IVs).
  - Encrypt-then-MAC with HMAC-SHA256 and key separation (`ENC:` / `MAC:`).
  - Hybrid encryption and RSA-2048 with OAEP (`RSA/ECB/OAEPWithSHA-256AndMGF1Padding`).
- **2.3 Public Key Infrastructure (PKI) & Certificate Authorities:**
  - Identity-to-key binding via digital signatures (`SHA256withRSA`).
  - Why a trusted third party (CA) is required to prevent public-key substitution.

### Chapter 3: Act 0 — Baseline (Plaintext Chat & Basic MITM)
- **Design (`BarebonePeer`):** Full-duplex raw UTF-8 line chat over TCP, terminated by `EOF END`.
- **Attack (`BareboneTrudy`):** Sitting in the forwarding path to eavesdrop, tamper (`/replace`), drop (`/drop`), and forge messages (`/toalice`, `/tobob`).
- **Evidence:** Wireshark *Follow TCP Stream* screenshot + 3-terminal console logs showing plaintext interception and silent modification.
- **Takeaway:** All three properties (Confidentiality, Integrity, Authentication) are missing.

### Chapter 4: Act 1 — Encryption & Integrity (`AES-256-CBC + HMAC-SHA256`)
- **Design (`EncryptedPeer` / `KexPeer` vs. passive `BareboneTrudy`):**
  - Wire format: `Base64(IV(16B) || AES-CBC(K_enc, plaintext) || HMAC-SHA256(K_mac, IV || ciphertext))`.
  - Key derivation: `K_enc = SHA-256("ENC:" || secret)` and `K_mac = SHA-256("MAC:" || secret)`.
  - Verify-before-decrypt behavior (`*** TAMPER DETECTED ***`).
- **Demonstration & Evidence:**
  - Sending the same message twice produces different Base64 ciphertexts (random IV).
  - `/bitflip` and `/tobob` forgery are immediately rejected by HMAC verification.
- **Remaining Gaps:**
  - **Replay attack:** `/replay` succeeds because no sequence number is included in the HMAC.
  - **Key distribution / authentication:** Pre-shared keys do not scale; over-the-wire key exchange without authentication opens the door to Act 2.

### Chapter 5: Act 2 — Handshake MITM (`Public-Key Substitution`) *(Core Demo)*
- **Handshake Protocol (`KexPeer`):**
  1. `Alice → Bob`: `PUBKEY:<Base64(K_A+)>`
  2. `Bob → Alice`: `PUBKEY:<Base64(K_B+)>`
  3. `Alice → Bob`: `SESSKEY:<Base64(RSA-OAEP(K_B+, K_S))>`
- **Active Attack (`KexTrudy`):**
  - Trudy substitutes her own RSA public key (`K_T+`) on both legs, establishing two independent session keys: `K_S` with Alice and `K_S'` with Bob.
  - Every message is decrypted under one leg, read/modified in plaintext, and re-encrypted + re-MAC'd under the other leg.
- **Key Insight:** *Not a single cryptographic primitive failed* (AES, HMAC, and RSA-OAEP all worked properly), yet the system is completely compromised—both peers log `"key exchange complete"` and every HMAC verifies cleanly.
- **Evidence:** Sequence diagram of key substitution + console logs (`EAVESDROPPED`, `TAMPERED`).
- **Takeaway:** Confidentiality + Integrity ≠ Authentication.

### Chapter 6: Act 3 — Complete Fix with CA Certificates (`TotalFix`)
- **CA & Certificate Format (`CertAuthority`, `Cert`):**
  - Offline CA generates `ca_public.key`, signs `alice.cert` and `bob.cert` using `SHA256withRSA`, and discards the CA private key.
  - Format: `name:Base64(X.509 pubkey):Base64(signature)`.
- **Authenticated Handshake (`TotalFixPeer`):**
  - Replaces bare `PUBKEY:` lines with `CERT:` lines; both peers verify the CA signature using `ca_public.key` before trusting the key.
- **Defense Against `KexTrudy`:**
  - Analyze Trudy's three options (forward real cert → cannot decrypt; send self-signed forged cert via `Cert.forge` → signature verification fails; forge CA signature → impossible without CA private key; present Alice's real cert to Bob → fails, she can't sign Bob's fresh nonce with Alice's private key).
- **Evidence:** Screenshot of `CertAuthority` output and `*** CERT CHECK FAILED ***` aborting the connection before any session key is sent.

### Chapter 7: Evaluation, Residual Limitations & Conclusion
- **Comparative Evaluation:** Summary table comparing Acts 0–3 across algorithms, attacker capabilities, security properties achieved, and outcomes.
- **Residual Limitations:**
  1. **Replay Attacks:** No sequence number or timestamp is authenticated inside the HMAC.
  2. **No Forward Secrecy:** RSA key transport means a later compromise of a long-term RSA private key can decrypt recorded past sessions (unlike Ephemeral Diffie-Hellman).
  3. **CA as a Single Point of Trust:** Trust is concentrated in the CA private key, with no revocation mechanism (CRL/OCSP).
  4. **Denial of Service at Layer 2:** Persistent ARP spoofing turns silent compromise into loud DoS; removing the attacker from the path requires network-layer defenses (DAI, Port Security, 802.1X).
- **Conclusion:** Final recap of the security ladder and lessons learned.

---

## 2. Balanced 4-Person Work Split

| Member | Chapters & Sections | Diagrams & Screenshots | Primary Repo References |
| :--- | :--- | :--- | :--- |
| **Member 1** | **Ch. 1** (Intro & Architecture)<br>**Ch. 2.1** (CIA, ARP, MITM)<br>**Ch. 3** (**Act 0** — Baseline) | 3-node architecture diagram; 4-stage ladder diagram; Wireshark TCP stream & Act 0 terminal screenshots (`/replace`, `/drop`, `/tobob`). | [`ARCHITECTURE.md`](ARCHITECTURE.md), [`acts/00-baseline.html`](acts/00-baseline.html) |
| **Member 2** | **Ch. 2.2** (AES, HMAC, RSA)<br>**Ch. 4** (**Act 1** — AES+HMAC)<br>**Ch. 5** (**Act 2** — Handshake MITM) | Handshake substitution sequence diagram (`K_S` vs. `K_S'`); Act 1 screenshots (`*** TAMPER DETECTED ***`, `/replay`); Act 2 screenshots (`EAVESDROPPED`, `TAMPERED`). | [`acts/01-act1-crypto.html`](acts/01-act1-crypto.html), [`acts/02-act2-mitm.html`](acts/02-act2-mitm.html) |
| **Member 3** | **Ch. 2.3** (PKI & CA)<br>**Ch. 6** (**Act 3** — TotalFix)<br>**Ch. 7** (Comparison, Limitations, Conclusion) | Certificate signing/verification diagram; `CertAuthority` & `*** CERT CHECK FAILED ***` screenshots; master comparison table. | [`acts/03-act3-ca.html`](acts/03-act3-ca.html), [`REQUIREMENTS_MAP.md`](REQUIREMENTS_MAP.md) |
| **Member 4** | Live demo lab (VMs, ARP spoof, `iptables` redirect, CA enrollment)<br>Capturing every screenshot/transcript the chapters cite<br>**Final Editing & Formatting** | Network topology / VM diagram; ARP-table before/after screenshots; Wireshark captures for each act. | [`superpowers/plans/2026-11-30-vm-demo-environment-plan.md`](superpowers/plans/2026-11-30-vm-demo-environment-plan.md), [`presentation-guide.html`](presentation-guide.html) |

---

## 3. Consistency Guidelines (When Merging All 4 Parts)

1. **Use one running example across all 4 Acts:**
   - Example: Alice sends `"Transfer $100 to Bob"` and Trudy attempts to alter it to `"Transfer $9000 to Bob"`. This makes the contrast between Act 0 (modified silently), Act 1 (blocked by HMAC), Act 2 (modified silently again despite HMAC), and Act 3 (blocked at handshake) immediately clear.
2. **Follow the same 4-part template inside Chapters 3–6:**
   - *Protocol & Implementation* → *Attack Scenario* → *Observed Results (Logs/Screenshots)* → *Security Analysis & Gap*.
3. **Keep class and command names exact:**
   - Match the actual source code names (`BarebonePeer`, `EncryptedPeer`, `KexPeer`, `TotalFixPeer`, `BareboneTrudy`, `KexTrudy`, `CertAuthority`, `Cert`).

---

## 4. Summary Table Template (Ready for Chapter 7)

| Act | Stage / Classes | Cryptographic Protection | Attacker | Confidentiality | Integrity | Authentication | Result |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| **Act 0** | `Barebone*` | None (plaintext TCP) | `BareboneTrudy` (relay) | No | No | No | Full eavesdrop, tamper, drop, forgery |
| **Act 1** | `Encrypted*` (or `Kex*` passive) | AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC) | `BareboneTrudy` (passive relay) | Yes | Yes | No | Ciphertext unreadable; tamper caught (`*** TAMPER DETECTED ***`); `/replay` still succeeds |
| **Act 2** | `Kex*` | RSA-2048 OAEP handshake + AES-256-CBC + HMAC-SHA256 | `KexTrudy` (active key-swap) | Broken | Broken | No | Two separate session keys (`K_S`, `K_S'`); silent read & tamper despite valid HMACs |
| **Act 3** | `TotalFix*` + `CertAuthority` | Stage 3 crypto + CA-signed RSA certificates (`SHA256withRSA`) | `KexTrudy` (forged cert) | Yes | Yes | Yes | Forged cert rejected (`*** CERT CHECK FAILED ***`); connection aborted safely |
