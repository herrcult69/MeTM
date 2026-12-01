# MeTM — Man-in-the-Middle chat demo

A deliberately bare Java chat app (Alice, Bob — no identity claim, no IP check, no crypto to
start) and an active relay attacker (Trudy), staged across four security levels for an IT
Security course demo. This file is the setup/run manual. **New teammate? Read [`docs/START_HERE.md`](docs/START_HERE.md) first.** For depth:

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
- Each machine runs one role through a tiny wrapper: `alice.ps1` (PowerShell, on the Windows
  host) and `bob` / `trudy` / `ca` / `enroll` (bash, on the Linux VMs).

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

## 3. Configure — one `demo.conf` per machine

Each machine copies the template once and fills in its own addresses:

```sh
cp demo.conf.example demo.conf   # then edit
```

`demo.conf` is gitignored. The keys are `BOB_IP`, `BOB_PORT` (9000), `TRUDY_PORT` (6000),
`CA_HOST`, `CA_PORT` (7001), `CERT_DIR` (`certs`), and `PASSPHRASE` (Act 1). On a single machine
for rehearsal, leave `BOB_IP=127.0.0.1`. On the demo LAN, set `BOB_IP` to Bob's host-only IP and
`CA_HOST` to whichever machine runs `./ca`.

## 4. Run — one command per machine per act

Each stage is a chat between three roles: **Bob** (listens), **Trudy** (the attacker in the
middle), and **Alice** (the initiator). Start them **Bob, then Trudy, then Alice** — Alice has no
reconnect backoff, so starting her first just hangs.

| Role | Machine | Act 0 | Act 1 | Act 2 | Act 3 |
| --- | --- | --- | --- | --- | --- |
| Bob | Bob VM | `./bob act0` | `./bob act1` | `./bob act2` | `./bob act3` |
| Trudy | Trudy VM | `./trudy act0` | `./trudy act1` | `./trudy act2` | `./trudy act3` |
| Alice | Windows host | `./alice.ps1 act0` | `./alice.ps1 act1` | `./alice.ps1 act2` | `./alice.ps1 act3` |

- `alice.ps1` dials **Bob's real address** (`BOB_IP:BOB_PORT`) every time — never Trudy, never
  6000. On the LAN, Trudy inserts herself with ARP spoofing + an `iptables` REDIRECT (see
  **[`docs/DEMO_MANUAL.md`](docs/DEMO_MANUAL.md)**); nothing on Alice's side knows she is there.
- `./trudy actN` starts only the Java relay. The ARP spoof and the REDIRECT are separate manual
  steps — again, `docs/DEMO_MANUAL.md`.
- Act 0 / Act 1 share the passive relay (`BareboneTrudy`); Act 2 / Act 3 use the active attacker
  (`KexTrudy`).

**Single-machine rehearsal** (everything on loopback, `BOB_IP=127.0.0.1`): there is no ARP/REDIRECT,
so point Alice at Trudy's port by hand for an end-to-end relay test, e.g.
`java -cp target/classes com.herrcult69.metm.KexAlice 127.0.0.1 6000` while `./bob act2` and
`./trudy act2` run; or just run Alice and Bob directly for a quick connectivity check.

## 5. Act 3 prerequisite: enroll certificates

Act 3 needs each party to hold a CA-signed certificate first. On the CA machine start the server,
then each party enrolls itself (its private key is generated locally and never sent):

```sh
./ca                 # on CA_HOST — leave running
./enroll Alice       # on Alice's machine   (names are case-sensitive)
./enroll Bob         # on Bob's machine
```

This writes `<name>.cert`, `<name>_private.key` and `ca_public.key` into `CERT_DIR`. `certs/` is
`.gitignore`d — never commit it, it holds private keys.

## 6. The live multi-machine demo (ARP spoof + redirect)

The real demo poisons the link between Alice and Bob, redirects Alice's traffic into Trudy with
`iptables`, and shows the plaintext flowing through Wireshark. The full step-by-step — VM setup,
the private LAN, the exact `arpspoof`/`iptables` commands, and what to capture at each act — is in
**[`docs/DEMO_MANUAL.md`](docs/DEMO_MANUAL.md)**. The per-act attack walkthroughs with expected
output are in **[`docs/acts/00-baseline.html`](docs/acts/00-baseline.html)** onward.

## 6. Troubleshooting

| Symptom | Likely cause / fix |
| --- | --- |
| Connection hangs on startup | Wrong launch order — always Bob, then Trudy, then Alice |
| Connection refused / times out across machines | Firewall blocking the port — open it, or run all three processes on one machine for a loopback rehearsal |
| `target/classes not found` from a wrapper | Build first: `mvn -B -q clean package` |
| `TotalFixAlice`/`TotalFixBob` fail to start | Certs missing or incomplete — run `./ca` then `./enroll Alice`/`./enroll Bob` first (section 5) |
| Act 3 rejects a valid-looking cert | Name case — enroll exactly `Alice` and `Bob`, not `alice`/`bob` |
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
