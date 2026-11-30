# Spec — Run Scripts (per-machine act commands)

Date: 2026-11-30
Status: captured decisions, awaiting confirmation
Order: build AFTER the PKI code (needs the final class list incl. CA server + Enroll).

## Goal

Replace the old one-click launchers with short per-machine commands so nothing raw — `java`,
classpaths, ports, IPs — is typed live on stage. Each machine runs its own role with one
short command per act.

## Decisions

- **Drop** `demo-act0..3.ps1` / `.sh` and `run-alice.ps1` / `run-bob.ps1` as the demo path.
- Each machine gets a tiny wrapper that maps role + act → the right class and args:
  - Alice (Windows host): a PowerShell wrapper, e.g. `./alice act1`.
  - Bob, Trudy (Linux VMs): a bash wrapper, e.g. `./bob act1`, `./trudy act1`.
- **IP/port come from a per-machine config** (env var or a small local file), not hardcoded.
  Remove the hardcoded `192.168.0.152` from the Java sources — make it an arg/config value
  with a sane default (ties into the Sync spec).
- **Alice always dials Bob:9000.** Trudy's 6000 relay port is internal (reached via
  `iptables REDIRECT`); it never appears in Alice's command. No "mandatory launch order"
  baked into scripts beyond what the attack actually requires.
- Keep a **localhost/loopback mode** for single-machine rehearsal (works with backup setup A).

## Open items

- Wrapper form: shell functions vs small scripts vs a Makefile-style dispatcher.
- Config mechanism: env vars vs a `demo.conf` per machine.
- How the wrappers find `target/classes` (assume built; no build step inside the wrapper, or
  a `build` subcommand).
