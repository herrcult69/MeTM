# MeTM — Man-in-the-Middle chat demo

A deliberately bare Java chat app (Alice, Bob — no identity claim, no IP check, no crypto to
start) and an active relay attacker (Trudy), staged across four security levels for an IT
Security course demo. This file is the setup/run manual. For depth:

- **[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)** — the whole codebase: class layout, wire
  protocols, the 4-stage ladder, known limitations.
- **[`docs/story/love-story.md`](docs/story/love-story.md)** — the same four stages, told as a
  short story instead of a protocol spec.
- **[`docs/acts/00-baseline.html`](docs/acts/00-baseline.html)** — one page per stage, each with
  a concrete attack walkthrough; start there and follow the `next` links.

Package: `com.herrcult69.metm`. Session terminator: the literal line `EOF END`.

## 1. Prerequisites

- **JDK 11** or newer (`pom.xml` sets `maven.compiler.source`/`target` to `11`; check that file
  if this project's requirement ever changes — don't assume).
- **Maven** (no other dependencies — this project is plain JDK sockets/crypto end to end).
- **Windows only:** PowerShell, since the one-click demo launchers (`demo-act*.ps1`) are
  PowerShell scripts.

## 2. Build

**Linux / macOS:**
```sh
mvn package
```

**Windows (PowerShell or cmd):**
```powershell
mvn.cmd package
```
(or `.\mvnw.cmd package` / `./mvnw package` to use the bundled Maven wrapper instead of a
system-wide Maven install.)

Either way, this produces `target/classes/com/herrcult69/metm/*.class` and
`target/metm-1.0-SNAPSHOT.jar`. If you ever invoke `javac`/`java` by hand instead of through
Maven, remember the classpath separator differs: `;` on Windows, `:` on Linux/macOS.

## 3. Run — the four demos

Each stage is a self-contained chat session between three processes: Bob (listens), Trudy (the
attacker, sits in the middle), and Alice (dials through Trudy). **Launch order always matters —
Bob, then Trudy, then Alice — starting Alice first will hang the connection.**

### Windows: one-click launchers

From the project root, one script per act, each opening three PowerShell windows in the right
order automatically:

```powershell
.\demo-act0.ps1   # Stage 1 (Barebone) - plaintext, local relay, no crypto (loopback rehearsal only)
.\demo-act1.ps1   # Stage 2 (Encrypted) vs a passive relay - Trudy sees only ciphertext
.\demo-act2.ps1   # Stage 3 (Kex) vs KexTrudy - full compromise, the core demo
.\demo-act3.ps1   # Stage 4 (TotalFix) - CA certificates block the same attack
```

`demo-act3.ps1` generates `certs/` via `CertAuthority` automatically if it doesn't already
exist. All four accept `-BobIp`, `-BobPort`, `-TrudyPort` (and `-CertDir` for Act 3) to override
the loopback defaults.

### macOS: one-click launchers

From the project root, one `.sh` script per act, each opening three Terminal windows in the
right order automatically (`osascript`):

```sh
./demo-act0.sh   # Stage 1 (Barebone) - plaintext, local relay, no crypto
./demo-act1.sh   # Stage 2 (Encrypted) vs a passive relay - Trudy sees only ciphertext
./demo-act2.sh   # Stage 3 (Kex) vs KexTrudy - full compromise, the core demo
./demo-act3.sh   # Stage 4 (TotalFix) - CA certificates block the same attack
```

`demo-act3.sh` generates `certs/` via `CertAuthority` automatically if it doesn't already exist.
All four default to loopback (`127.0.0.1`, Bob `9000`, Trudy `6000`), and accept optional
positional arguments to run over a local network (LAN):

```sh
./demo-act1.sh <BOB_IP> <BOB_PORT> <TRUDY_PORT>   # e.g. ./demo-act1.sh 192.168.1.50 9000 6000
```

### Linux (or manual fallback without launchers)

Open three terminals and start each process **in this exact order** — Bob, then Trudy, then
Alice (replace `127.0.0.1` with Bob's/Trudy's LAN IP when running across machines):

**Act 0 — Barebone, no crypto:**
```sh
java -cp target/classes com.herrcult69.metm.BareboneBob 9000
java -cp target/classes com.herrcult69.metm.BareboneTrudy 6000 127.0.0.1 9000
java -cp target/classes com.herrcult69.metm.BareboneAlice 127.0.0.1 6000
```

**Act 1 — Encrypted vs a passive relay (Trudy sees only ciphertext):**
```sh
java -cp target/classes com.herrcult69.metm.EncryptedBob 9000
java -cp target/classes com.herrcult69.metm.BareboneTrudy 6000 127.0.0.1 9000
java -cp target/classes com.herrcult69.metm.EncryptedAlice 127.0.0.1 6000
```

**Act 2 — Kex vs KexTrudy (full compromise):**
```sh
java -cp target/classes com.herrcult69.metm.KexBob 9000
java -cp target/classes com.herrcult69.metm.KexTrudy 6000 127.0.0.1 9000
java -cp target/classes com.herrcult69.metm.KexAlice 127.0.0.1 6000
```

**Act 3 — TotalFix (needs `certs/` first — see section 4):**
```sh
java -cp target/classes com.herrcult69.metm.TotalFixBob 9000 certs
java -cp target/classes com.herrcult69.metm.KexTrudy 6000 127.0.0.1 9000
java -cp target/classes com.herrcult69.metm.TotalFixAlice 127.0.0.1 6000 certs
```

## 4. Act 3 prerequisite: generating certificates

`TotalFixAlice`/`TotalFixBob` load identities from a certs directory (`certs/` by default) that
must exist before they start. Generate it once, from the project root:

```sh
java -cp target/classes com.herrcult69.metm.CertAuthority certs
```

`demo-act3.ps1` does this automatically on Windows if the directory is missing; a manual
Linux/macOS run needs this step done first. `certs/` is `.gitignore`d — never commit it, it
holds private keys.

## 5. Running the real Act 0: ARP spoofing across physical machines

`demo-act0.ps1` is a loopback-only rehearsal — it proves the chat/relay mechanics work, nothing
about ARP spoofing. The actual Act 0 demo is a multi-machine attack: ARP-poison the link between
Alice and Bob, redirect Alice's traffic into Trudy with `iptables`, and show the plaintext
chat flowing through Wireshark in the clear. See
**[`docs/acts/00-baseline.html`](docs/acts/00-baseline.html)** for the full walkthrough,
including the exact `arpspoof`/`iptables` commands and what to look for in the capture.

## 6. Troubleshooting

| Symptom | Likely cause / fix |
| --- | --- |
| Connection hangs on startup | Wrong launch order — always Bob, then Trudy, then Alice |
| Connection refused / times out across machines | Firewall blocking the port — open it, or run all three processes on one machine for a loopback rehearsal |
| `TotalFixAlice`/`TotalFixBob` fail to start | `certs/` missing or incomplete — run `CertAuthority` first (section 4) |
| ARP spoof demo leaves the network broken afterward | `ip_forward` left enabled, or `arpspoof` killed without letting it send corrective ARPs — see the teardown steps in `docs/acts/00-baseline.html` |
| `release version N not supported` during build | Check `pom.xml` — it uses `maven.compiler.source`/`target` (not `maven.compiler.release`), which doesn't require JDK-bundled historical API data your JDK might not ship |

## 7. Where to go next

- **[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)** — full codebase reference.
- **[`docs/acts/`](docs/acts/)** — one page per stage: what was built, the vulnerability, the
  attack, the fix, and the lesson. Start at `00-baseline.html`.
- **[`docs/presentation-guide.html`](docs/presentation-guide.html)** — team roles, running
  order, demo-day risk checklist, and a prepared Q&A bank.
- **[`docs/REQUIREMENTS_MAP.md`](docs/REQUIREMENTS_MAP.md)** — which requirement is satisfied
  where (code, demo, slides).
