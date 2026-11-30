# Run Scripts Implementation Plan

> **For agentic workers:** execute task-by-task. Depends on the PKI classes (CertAuthority server + Enroll) being merged. Do after the PKI review is resolved.

**Goal:** Replace the old one-click launchers with short per-machine commands so nothing raw (java, classpaths, ports, IPs) is typed live on stage.

**Spec:** `docs/superpowers/specs/2026-11-30-run-scripts-spec.md`

**Tech Stack:** PowerShell (Alice on the Windows host), bash (Bob + Trudy on Linux VMs), Java 11.

## Global Constraints

- Alice always dials Bob:9000. Trudy's 6000 relay port is internal (via `iptables REDIRECT`) and must never appear in Alice's command.
- Each machine runs ONE role; the wrapper maps `<act>` → the right class + args for that role.
- IP/port come from a per-machine config, never hardcoded in Java.
- Keep a localhost mode for single-machine rehearsal (backup setup A).

## Review Focus

- A wrapper that assumes `target/classes` exists silently fails if unbuilt — give a clear error or a `build` subcommand.
- The CA/enrollment step (Act 3) must run before `trudy`/`bob`/`alice act3`, or certs are missing — the Act 3 wrapper path must check for `certs/` and guide the user.

---

### Task 1: De-hardcode the Bob IP in Java

**Files:** `BareboneAlice.java`, `BareboneTrudy.java`, `EncryptedAlice.java`, `KexAlice.java`, `KexTrudy.java`, `TotalFixAlice.java`

- [ ] Replace the literal `"192.168.0.152"` default with a value read from an env var (e.g. `METM_BOB_IP`) falling back to `127.0.0.1` (loopback-friendly for rehearsal), still overridable by the existing positional arg.
- [ ] Verify: `mvn -B -q clean package` green; `PkiSelfTest` 14/14; a loopback run still connects.

---

### Task 2: Per-machine config

**Files:** Create `demo.conf.example` (documented keys: `BOB_IP`, `BOB_PORT=9000`, `TRUDY_PORT=6000`, `CA_HOST`, `CA_PORT=7001`, `CERT_DIR=certs`).

- [ ] Each machine copies this to `demo.conf` (gitignored) with its own values. Wrappers source it.

---

### Task 3: Alice wrapper (Windows host, PowerShell)

**Files:** Create `alice.ps1` with usage `./alice.ps1 <act>` where act ∈ {act0, act1, act2, act3}.

- [ ] Reads `demo.conf`; maps:
  - act0 → `BareboneAlice $BOB_IP 9000`
  - act1 → `EncryptedAlice $BOB_IP 9000 <passphrase>`
  - act2 → `KexAlice $BOB_IP 9000`
  - act3 → `TotalFixAlice $BOB_IP 9000 $CERT_DIR`
- [ ] Never references Trudy or 6000.

---

### Task 4: Bob + Trudy wrappers (Linux VMs, bash)

**Files:** Create `bob` and `trudy` (bash), usage `./bob <act>`, `./trudy <act>`.

- [ ] `bob`: act0→BareboneBob 9000; act1→EncryptedBob 9000 <pass>; act2→KexBob 9000; act3→TotalFixBob 9000 certs.
- [ ] `trudy`: act0→BareboneTrudy (listen 6000, forward $BOB_IP:9000); act1→same passive relay; act2/act3→KexTrudy (6000 → $BOB_IP:9000). Also provides the `iptables REDIRECT` on/off helpers and ettercap start/stop as `trudy spoof` / `trudy relay-on`.
- [ ] Provide a `ca` command on Trudy's or a dedicated machine: `./ca` → runs `CertAuthority 7001 certs`; and `enroll <Name>` → `Enroll <Name> $CA_HOST 7001 certs`.

---

### Task 5: Retire the old launchers

- [ ] Delete `demo-act0..3.ps1/.sh` and `run-alice.ps1`/`run-bob.ps1` (or move to `docs/archive/`), updating README references.
- [ ] README: document the new `./alice|bob|trudy <act>` flow and the one-machine rehearsal mode.

## Notes

- The honest Act 0 flow (chat first, then spoof, then redirect+relay, then the reconnect blip) is a sequence of `trudy` subcommands — spell them out in the README demo runbook, cross-referenced from the VM-demo plan.
