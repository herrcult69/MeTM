# MeTM — Requirements Map

Traces the assignment brief to exactly where it's satisfied: in code, in a demo, and on the
slides. A grader should be able to cross-check every row against the repo directly.

> **Note on sourcing.** The source brief is
> `docs/archive/MITM Attack Simulation — Project Plan & Defense Prep.pdf`. This environment has
> no PDF text-extraction tool available (no `poppler-utils`, no Python PDF library, and
> installing one wasn't possible here), so the rows below are **not** copied verbatim from the
> PDF. They're built from the specific page/slide citations already recorded against each
> implemented feature in `docs/archive/implementation-plan.md` (e.g. "Project Plan page 5",
> "pages 5–6", "page 12 slide 10", "page 13") — those citations are real, not invented, but the
> row wording is a paraphrase. **If you have the brief open, check the "How we satisfy it"
> wording against the actual requirement text and correct this file** — don't treat it as a
> verbatim quote of the rubric.

| Requirement (from brief, by page citation) | How we satisfy it | Code | Demo | Slides |
| --- | --- | --- | --- | --- |
| The protocol (page 5) — define and build an actual client/server chat protocol | Plain TCP chat protocol, staged from no security to full key exchange | `BarebonePeer`, `KexPeer` | `demo-act0.ps1`, `demo-act1.ps1` | — |
| Demonstrate a MITM attack (pages 5–6) | ARP spoof + active relay attacker reading, tampering, dropping, and forging live chat | `BareboneTrudy` | `demo-act0.ps1` + real ARP-spoof walkthrough (`docs/acts/00-baseline.html`) | — |
| Public-key crypto / MitM on a key exchange (pages 5–6) | Honest RSA-2048 handshake, then `KexTrudy` substitutes her own key on both legs | `KexPeer`, `KexTrudy` | `demo-act2.ps1` | — |
| CA certificates (page 12, slide 10) | `CertAuthority` signs Alice's and Bob's keys; `TotalFixPeer` verifies before trusting | `CertAuthority`, `Cert`, `TotalFixPeer` | `demo-act3.ps1` | — |
| One launcher script per act (page 13) | `demo-act0.ps1`–`demo-act3.ps1`, each opening Bob/Trudy/Alice in order | — | `demo-act0.ps1`–`demo-act3.ps1` | — |
| Name remaining limitations | Replay (no sequence number), CA as a single point of trust / no revocation, no forward secrecy | — | — | — |

*(Slide numbers are left blank — fill them in once the deck is finalized. Replace any row above
with the brief's exact wording once you've checked it against the PDF; add rows for any
requirement this table is missing.)*
