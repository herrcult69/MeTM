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
demo-act0.ps1 .. demo-act3.ps1        - one-click Windows demo launchers (project root)
docs/
  ARCHITECTURE.md                    - codebase reference: start here
  REQUIREMENTS_MAP.md                - assignment requirement -> code/demo/slide mapping
  story/love-story.md                - non-technical narrative walkthrough
  acts/00-baseline.html .. 03-act3-ca.html  - one page per stage: attack, fix, lesson
  presentation-guide.html            - team roles, running order, Q&A bank
  archive/                           - superseded docs, kept for history (DESIGN.md,
                                        implementation-plan.md, IMPLEMENTATION.md, the
                                        original project-plan PDF)
```

Classes are named `<Stage><Role>` (`EncryptedAlice`, not `Alice_fix`) so that, sorted
alphabetically, every class belonging to one stage sits together and the stages themselves sort
in ladder order. See `docs/archive/DESIGN.md` ("Why these names") for the full rationale if
you're ever tempted to rename something.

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

Every demo is three processes started **in this exact order: Bob, then Trudy, then Alice.**
Starting Alice first will hang the connection — there's no retry/backoff on her side.

```sh
java -cp target/classes com.herrcult69.metm.KexBob 9000
java -cp target/classes com.herrcult69.metm.KexTrudy 6000 127.0.0.1 9000
java -cp target/classes com.herrcult69.metm.KexAlice 127.0.0.1 6000
```

On Windows, `demo-act0.ps1`..`demo-act3.ps1` automate this (see `README.md` section 3). Act 3
needs `certs/` generated first via `CertAuthority` — `certs/` is `.gitignore`d and must never be
committed (it holds private keys).

## Conventions

- New classes go under `src/main/java/com/herrcult69/metm/`; tests under `src/test/java/...`.
- Never commit `target/` or `certs/` (already in `.gitignore`).
- Follow the existing `<Stage><Role>` naming convention for any new stage or role; don't
  introduce a different naming scheme without updating `docs/ARCHITECTURE.md` and
  `docs/archive/DESIGN.md`'s rationale section to match.
- `docs/archive/` holds superseded planning docs kept for history — treat them as read-only
  background, not a thing to keep in sync. `docs/ARCHITECTURE.md` is the current source of truth
  for anyone reading the project.
- A repo-specific `CLAUDE.md` exists for Claude Code sessions (build environment notes specific
  to this project's Windows/WSL setup) but is `.gitignore`d and not checked in — this file
  (`AGENTS.md`) is the one every agent and contributor sees.
