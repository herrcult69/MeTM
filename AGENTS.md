# AGENTS.md

Guidance for any AI coding agent (or new contributor) working in this repo. For the full
project write-up, start with [`README.md`](README.md) and [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## What this is

MeTM is a man-in-the-middle demo built from plain Java sockets (Alice, Bob, and an attacker
Trudy), staged across four security levels (Barebone → Encrypted → Kex → TotalFix). See
`docs/ARCHITECTURE.md` for the full class layout and wire protocols before making changes —
don't guess class names or wire formats from memory, read the source.

## Layout

```
pom.xml
src/main/java/com/herrcult69/metm/   - all Java sources, package com.herrcult69.metm
src/test/java/...                    - tests, if/when added
alice.ps1, bob, trudy, ca, enroll  - per-machine act wrappers (project root); config in demo.conf
docs/
  ARCHITECTURE.md                    - codebase reference: start here
  REQUIREMENTS_MAP.md                - assignment requirement -> code/demo/slide mapping
  story/love-story.md                - non-technical narrative walkthrough
  acts/00-baseline.html .. 03-act3-ca.html  - one page per stage: attack, fix, lesson
  presentation-guide.html            - team roles, running order, Q&A bank
  DEMO_MANUAL.md                     - VM/LAN setup + copy-paste run sheet for the live demo
  START_HERE.md                      - onboarding for teammates: repo map, status, how to contribute
```

Classes are named `<Stage><Role>` (`EncryptedAlice`, not `Alice_fix`) so that, sorted
alphabetically, every class belonging to one stage sits together and the stages themselves sort
in ladder order. See `docs/ARCHITECTURE.md` for the stage ladder before renaming anything.

## Building

- Java release: 11 (`pom.xml`'s `maven.compiler.source`/`target` — check that file before
  assuming a version, it's the source of truth).
- No external dependencies — plain JDK sockets and `javax.crypto`/`java.security`.

```sh
mvn package
```

Success = `target/metm-1.0-SNAPSHOT.jar` and `target/classes/com/herrcult69/metm/*.class` exist.
If `javac`/`java` are invoked directly instead of through Maven, remember the classpath
separator differs by OS (`;` on Windows, `:` on Linux/macOS).

## Running

Every demo is three roles started **in this exact order: Bob, then Trudy, then Alice.** Starting
Alice first will hang the connection — there's no retry/backoff on her side. Each machine runs one
role through a wrapper that reads `demo.conf` (copied from `demo.conf.example`): `alice.ps1` on
the Windows host, `bob` / `trudy` / `ca` / `enroll` (bash) on the Linux VMs — e.g. `./bob act2`,
`./trudy act2`, `./alice.ps1 act2`. Alice always dials Bob's real `BOB_IP:BOB_PORT`; Trudy's 6000
port is internal, reached via an `iptables` REDIRECT. The raw commands each wrapper runs:

```sh
java -cp target/classes com.herrcult69.metm.KexBob 9000
java -cp target/classes com.herrcult69.metm.KexTrudy 6000 <BOB_IP> 9000
java -cp target/classes com.herrcult69.metm.KexAlice <BOB_IP> 9000
```

Act 3 needs certs first: run `./ca` (server), then `./enroll Alice` / `./enroll Bob` (names are
case-sensitive). `certs/` is `.gitignore`d and must never be committed (it holds private keys).
Full demo-day runbook — VM/LAN setup, ARP spoof, REDIRECT, captures — is `docs/DEMO_MANUAL.md`.

## Conventions

- New classes go under `src/main/java/com/herrcult69/metm/`; tests under `src/test/java/...`.
- Never commit `target/` or `certs/` (already in `.gitignore`).
- Follow the existing `<Stage><Role>` naming convention for any new stage or role; don't
  introduce a different naming scheme without updating `docs/ARCHITECTURE.md` to match.
- `docs/ARCHITECTURE.md` is the current source of truth for anyone reading the project; the old
  planning docs (DESIGN.md, IMPLEMENTATION.md, implementation-plan.md) are gone from the tree and
  live only in git history.
- A repo-specific `CLAUDE.md` exists for Claude Code sessions (build environment notes specific
  to this project's Windows/WSL setup) but is `.gitignore`d and not checked in — this file
  (`AGENTS.md`) is the one every agent and contributor sees.
