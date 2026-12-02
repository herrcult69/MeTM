# MeTM — What changed on 1 Dec 2026 (per-member detail)

> New here? Start with [`START_HERE.md`](START_HERE.md). This page is the detailed changelog, grouped by report chapter.

Read **"Everyone"** first, then your own section. Chapter ownership follows
`docs/REPORT_STRUCTURE.md`. The revised report is `docs/IT_SEC_Bonus.tex` (upload it to Overleaf).
The old PDF has **not** been rebuilt. It still shows the old content until someone recompiles.

---

## Everyone — the big picture

**1. The code changed in four ways.**
- **Act 3 now has mutual authentication.** This was a real bug found in a review. Before, Bob checked
  Alice's certificate but never made her prove she owns it. Certificates are public, so anyone
  could show Bob Alice's real certificate and be accepted as "Alice". They could also replay an old
  recorded handshake. Now Bob sends a fresh random **nonce**, and Alice must **sign** it, together
  with the encrypted session key, using her private key. Bob checks that signature before he
  accepts anything. If the signature is missing or wrong, Bob prints `*** CERT CHECK FAILED ***`
  and disconnects.
- **Certificates come from an enrollment server, not a one-shot tool.** `CertAuthority` is now a
  server on port 7001 with a saved, reusable key. Each person runs `Enroll <Name>`. That creates
  their own key pair **on their own machine**, and only the public key goes to the CA. The CA
  never sees anyone's private key.
- **Name check.** A certificate must be CA-signed **and** carry the expected name. Alice accepts
  only "Bob", and Bob accepts only "Alice". Names are case-sensitive.
- **Run commands.** The old `demo-act*` scripts are gone. Each machine now runs one short command
  per act: `./bob act2`, `./trudy act2`, `.\alice.ps1 act2`, plus `./ca` and `./enroll Alice`.
  Each machine has its own `demo.conf` file holding its addresses. Bob's IP is no longer
  hard-coded.

**2. These facts must be the same everywhere in the report and the slides.**
- The acts are numbered **Act 0–3**. Don't write "Stage 3" or "Stage 4" anywhere.
- **Alice always dials Bob's real address on port 9000.** Trudy's relay port 6000 is internal to
  Trudy's machine, and Alice never connects to 6000 herself. The CA uses port 7001.
- **Act 1** is the pre-shared passphrase stage (AES + HMAC). **Act 2** is the RSA key exchange that
  Trudy hijacks. The act web pages and the story were fixed to say this.

**3. Report status.**
- The text edits are done in every chapter.
- **Placeholders are kept on purpose.** Each spot marked `% TODO: replace with real capture from
  the demo`, and the two "Figure Placeholder" boxes, need real screenshots from the demo.
- The report went from 971 to 845 lines, mostly because three long Java listings were cut.

---

## Member 1 — Ch. 1 (Intro & Architecture), Ch. 2 (Theory: 2.1–2.3), Ch. 7 (Evaluation, Limitations, Conclusion)

**Report changes in your chapters**
- **Ch. 1:**
  - The Act 3 objective now describes CA **enrollment** plus mutual authentication. It no longer
    says "offline CA".
  - The roles text no longer says the launch order is mandatory. It now says Bob must be listening
    before Alice connects.
  - Alice dials Bob on 9000, and Trudy's 6000 is internal.
- **Ch. 2:**
  - **2.1 & 2.2:** unchanged.
  - **2.3:** "pre-signing certificates offline" is replaced by enrollment. Parties generate their
    own keys and send a signing request, the CA signs it, and only `ca_public.key` is the trust
    anchor.
- **Ch. 7:**
  - **Table 7.1:** Act 2 row C/I changed to N, with a new footnote; Act 3 row lists "Act 2 crypto"
    plus the nonce/proof mutual authentication.
  - **Limitations:** the replay item is now precise: **handshake** replay is blocked by the nonce,
    but replaying a **single chat line** inside a session still works, because there are no
    sequence numbers. New item, **"Enrollment trusts everyone"**: the CA vets nobody, and names are
    case-sensitive. The conclusion is unchanged.

**Still to do:** review the final figures and table consistency once Member 2 and Member 3 drop in
the real demo captures.

---

## Member 2 — Ch. 3 (Act 0) & Ch. 4 (Act 1)

**Report changes in your chapters**
- **Ch. 3 (Act 0):**
  - The two long code listings (`BarebonePeer` and `BareboneTrudy`) were **removed** and replaced
    with a short prose description of the threads and the relay logic.
  - The port wording was fixed. "Alice connects to loopback port 6000" is gone.
  - The console transcript now uses the demo-LAN addresses. Alice dials `192.168.136.20:9000`.
  - The transcript shows Bob logging the connection as coming from `192.168.136.30`, which is
    **Trudy's** address, because Trudy's relay opens the onward connection to Bob. This is good to
    point out in the defense.
- **Ch. 4 (Act 1):**
  - The long `EncryptedPeer` listing was **removed**. One sentence now names the three routines:
    key derivation, encrypt-then-MAC, and verify-before-decrypt.
  - TODO markers were added above the made-up Base64 example and the tamper log. The console-logs
    "Figure Placeholder" is kept.

**Defense points that changed**
- **Act 1's weakness is key distribution.** The passphrase had to be agreed off the wire, which
  doesn't scale to strangers. That is why Act 2 moves key agreement onto the wire.

**Still to do:** real captures for the Act 0 transcript and Wireshark "Figure Placeholder", plus the
Ch. 4 Base64 example, tamper log, and console figure.

---

## Member 3 — Ch. 5 (Act 2) & Ch. 6 (Act 3)

You have the most changes (especially in Ch. 6).

**Report changes in your chapters**
- **Ch. 5 (Act 2):**
  - "Stage 3" became "Act 2".
  - Leg 1 now says Alice dials Bob on 9000 and the intercepted connection ends at Trudy's internal
    port 6000.
  - "Mandatory order" was removed.
  - The transcript uses demo-LAN addresses and is marked TODO.
  - "Ephemeral key pairs" became "per-session key pairs". The meaning is the same.
- **Ch. 6 (Act 3):**
  - The CA section was rewritten and renamed **"CA Enrollment and Certificate Format"**. It
    describes the persistent CA server on port 7001 and the `Enroll` flow; every "ephemeral /
    discarded / never on disk / offline" claim was removed.
  - **New honesty caveat:** the CA checks nobody's identity when they enroll, so enrollment is a
    trusted setup step. The certificates stop on-the-wire substitution and impersonation, but they
    don't prove that whoever enrolled as "Bob" really is Bob.
  - **Five-message handshake:** CERT (Alice), CERT (Bob), **NONCE** (Bob), SESSKEY (Alice),
    **PROOF** (Alice signs the nonce and the encrypted key), including the name check and real log
    lines.
  - **Trudy now has four options**, all of which fail. The new **option 4** is "show Bob Alice's
    real cert and pose as Alice". It fails because she can't sign Bob's fresh nonce. Replaying an
    old handshake fails the same way.
  - **Figure 6.1:** the CA box text and caption now describe enrollment (layout unchanged).
  - **Table 6.1:** Authentication is **"Yes (given trusted enrollment)"** and described as mutual.

**Defense points & questions to prepare for**
- **In Act 2's comparison table, C = N and I = N** (no longer `Y*`). The crypto still works, but
  Trudy holds **both** session keys, so in practice confidentiality and integrity are broken. This
  matches Table 5.1 and Table 7.1.
- *"Why does Alice sign something but Bob doesn't?"* Alice encrypts the session key to Bob's
  verified public key, so only the real Bob can ever use it. Bob gets no such guarantee about Alice
  unless she proves she holds her private key.
- *"Can Trudy just forward Alice's real certificate?"* It passes the certificate checks, but Trudy
  can't produce the nonce signature, so Bob aborts.

**Still to do:** real captures for the Act 2 transcript (TODO) and the Act 3 transcript (TODO — its
CA and Enroll lines are real code output, but the timestamps and the rest are illustrative).

---

## Member 4 — Demo lab, screenshots, final editing & formatting

**The demo setup (full step-by-step in `docs/DEMO_MANUAL.md`)**
- VMware **host-only** network VMnet1, subnet `192.168.136.0/24`, isolated from the internet.
- **Alice** is the Windows host (`.1`), **Bob** is a Linux VM (`.20`), and **Trudy** is the Kali VM
  (`.30`). Trudy also runs the CA.
- On every machine: build with `mvn -B -q clean package`, then `cp demo.conf.example demo.conf` and
  set `BOB_IP` and `CA_HOST`.
- Before the demo: start `./ca` on Trudy, then run `./enroll Bob` on Bob and enroll Alice on the
  host. Snapshot the VMs afterwards.
- For each act: `./bob actN`, then `./trudy actN`, then `.\alice.ps1 actN`, in that order.

**Screenshot checklist (each one replaces a TODO in the report)**
1. Act 0: console transcript, plus the Wireshark plaintext capture ("Figure Placeholder").
2. Act 1: the Base64 ciphertext, the `*** TAMPER DETECTED ***` log, and the console figure
   ("Figure Placeholder").
3. Act 2: the console transcript showing `EAVESDROPPED` and `TAMPERED`.
4. Act 3: the CA and enrollment output, and Alice's `*** CERT CHECK FAILED ***`.

**Final editing**
- Compile on Overleaf. The figure image files are **not** in the repo and must be uploaded
  alongside the `.tex`: `three_entities.png`, `work_flow.png`, `arp_spoofing.png`,
  `overall_flow.png`, `pipeline_ch3_ch4.pdf`. LaTeX couldn't be test-compiled here. The structure
  check passed (every `\begin` has its `\end`, braces balance, no broken references), but Overleaf
  is the real test.
- The transcripts assume `192.168.136.x`. If the lab uses a different subnet, the real captures will
  overwrite them anyway.
- Don't upload `docs/IT_SEC_Bonus.before-revision.tex.bak`. It's only a local backup of the old
  report.

---

**Status:** build green, self-tests 21/21 and 4/4, and the code review found no critical or
important issues. The branch `pki-enrollment-flow` is not pushed yet. It needs a one-time GitHub
login (`gh auth login`).
