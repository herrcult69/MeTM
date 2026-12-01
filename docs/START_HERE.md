# MeTM — Start here

Welcome. This page gets a teammate productive in about ten minutes. Everything else is linked from here.

## What this project is

A man-in-the-middle teaching demo in plain Java sockets. Alice and Bob chat; Trudy sits between them.
It climbs a four-step ladder, each step fixing the last one's hole:

| Act | Class prefix | Defense | Trudy wins? |
| --- | --- | --- | --- |
| 0 | `Barebone*` | none (plaintext) | yes: reads, edits, drops, replays |
| 1 | `Encrypted*` | AES-256 + HMAC, pre-shared passphrase | reads nothing and edits nothing, but **replay still works** |
| 2 | `Kex*` | RSA key exchange over the wire | **yes**: she swaps the public keys (`KexTrudy`) |
| 3 | `TotalFix*` | CA-signed certs + name check + nonce/proof | **no**: `*** CERT CHECK FAILED ***` |

Use **"Act 0–3"** everywhere. Never "Stage".

## Ten-minute quick start

You need JDK 11+ and Maven. On Windows without Maven on PATH, build in WSL (see `CLAUDE.md` if you have it).

```sh
git clone git@github.com:herrcult69/MeTM.git && cd MeTM
git checkout pki-enrollment-flow        # until it is merged to main
mvn -B -q clean package                 # produces target/classes
java -cp target/classes:target/test-classes com.herrcult69.metm.PkiSelfTest   # expect ALL CHECKS PASSED
```

Windows classpath separator is `;` instead of `:`.

Try Act 2 on one machine. Use three terminals, in this order: Bob, Trudy, Alice.

```sh
./bob act2
./trudy act2
java -cp target/classes com.herrcult69.metm.KexAlice 127.0.0.1 6000   # on one machine Alice dials Trudy by hand
```

In Trudy's terminal type `/replace 100=9000`, then send `Transfer $100 to Bob` from Alice. Bob receives `$9000`.
On the real lab Alice dials **Bob** and Trudy is inserted by ARP spoofing, which is why `alice.ps1` never mentions Trudy.

## Repo map

| Path | What it is |
| --- | --- |
| `src/main/java/com/herrcult69/metm/` | all code, named `<Act><Role>` |
| `src/test/java/...` | `PkiSelfTest`, `DemoConfigSelfTest` (plain `main`, no framework) |
| `alice.ps1`, `bob`, `trudy`, `ca`, `enroll` | per-machine run commands: `./bob act2`, `.\alice.ps1 act2` |
| `demo.conf.example` | copy to `demo.conf` on each machine and fill in addresses (gitignored) |
| `docs/ARCHITECTURE.md` | **the code reference**: classes, wire protocols, limitations |
| `docs/DEMO_MANUAL.md` | VM/private-LAN setup and the copy-paste live-demo run sheet |
| `docs/IT_SEC_Bonus.tex` | the report (compile on Overleaf, needs the figure images) |
| `docs/REPORT_STRUCTURE.md` | who owns which chapter |
| `docs/REQUIREMENTS_MAP.md` | assignment requirement → code/demo/slide |
| `docs/presentation-guide.html` | running order and prepared Q&A for the defense |
| `docs/acts/`, `docs/story/` | one explainer page per act; the story version |
| `docs/WHATS_CHANGED_2026-12-01.md` | detailed changelog per report chapter |

## Facts that must match everywhere (report, slides, code)

- Alice **always dials Bob's real address on port 9000**. Trudy's relay port 6000 is internal to her machine. The CA is on 7001.
- Act 3 certs come from **enrollment**: `./ca` runs a server, each person runs `./enroll <Name>`, and the private key never leaves their machine. Names are case-sensitive: `Alice`, `Bob`.
- Act 3 handshake is five messages: `CERT`, `CERT`, `NONCE` (Bob), `SESSKEY`, `PROOF` (Alice signs nonce + encrypted key).
- The CA vets nobody at enrollment. Say so; do not claim unconditional "Authentication: Yes".
- In-session replay (`/replay`) works in every act. Only handshake replay is blocked in Act 3.

## Who owns what

Chapter ownership is in `docs/REPORT_STRUCTURE.md` (Members 1–4). The per-chapter change list is in `docs/WHATS_CHANGED_2026-12-01.md`.

## Open work (as of 1 Dec)

- [ ] Run the live VM demo (`docs/DEMO_MANUAL.md`) and capture the two missing figures: Act 0 Wireshark, Act 1 console logs.
- [ ] Compile the report on Overleaf with the five figure images, and commit the fresh PDF.
- [ ] Sync the slides with the current acts.
- [ ] Confirm the real deadline in `docs/REQUIREMENTS_MAP.md` (it still says 27/11/2026).
- [ ] Minor code follow-ups: cert names are case-sensitive (documented only); a half-present CA key pair silently regenerates both keys.

## Working rules

- Branch off `main`, open a PR, and run the build and `PkiSelfTest` before you push.
- Never commit `certs/`, `demo.conf`, `target/`, or the compiled report PDF; they are gitignored.
- The bash scripts (`bob`, `trudy`, `ca`, `enroll`) must stay LF line endings; `.gitattributes` enforces this. Don't "fix" them to CRLF.
- Changing the handshake means updating `docs/ARCHITECTURE.md`, `docs/acts/03-act3-ca.html`, and the report's Chapter 6 together.
