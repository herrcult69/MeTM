# VM Demo Environment Plan (Runbook)

> This is a setup runbook, not a TDD code plan — the deliverable is a working, rehearsed live demo on the presenter's hardware. Depends on the run-scripts plan (the `./alice|bob|trudy|ca|enroll` commands).

**Goal:** Run the full Alice ↔ Trudy ↔ Bob MITM demo convincingly on one presenter laptop, no friends' machines, no SSH — with Alice dialing Bob's real address so "how did Alice know port 6000?" never arises.

**Spec:** `docs/superpowers/specs/2026-11-30-vm-demo-environment-spec.md`

## Primary setup — B (VMware), build order

### Task 1: Network
- [ ] Create/confirm a VMware **host-only** network (VMnet1). Note its subnet (e.g. 192.168.136.0/24).
- [ ] Windows host keeps its Wi-Fi adapter for internet; the host-only adapter is the demo LAN. Record the host's host-only IP (this is Alice's IP).
- [ ] Add a Windows Firewall inbound rule allowing Java on the host-only adapter (so Bob/Trudy VMs can reach Alice's responses). Scope the rule to the host-only subnet only.

### Task 2: VMs
- [ ] Bob VM: a linked clone of Kali or a minimal Debian (~2 GB RAM), attached to the host-only network. Static IP in the subnet → this is `BOB_IP`.
- [ ] Trudy VM: the existing Kali, attached to the host-only network. Confirm ettercap + Wireshark + iptables present.
- [ ] On each VM, clone the repo (or share the folder) and build once in WSL/host: `mvn -B -q clean package`.
- [ ] Write each machine's `demo.conf` (BOB_IP, CA_HOST, etc.).
- [ ] **Snapshot** each VM in this known-good state.

### Task 3: Provision Act 3 certs (enrollment, explained not demoed)
- [ ] Pick a CA host (Trudy VM or a 4th role). Run `./ca` (CertAuthority 7001).
- [ ] On Alice (host) and Bob (VM): `./enroll Alice` / `./enroll Bob` against the CA. Confirm each machine has its own `*_private.key`, `*.cert`, `ca_public.key` and that no private key ever left its machine (talking point).

### Task 4: Rehearse the acts
- [ ] **Act 0:** start `./bob act0`, `./alice act0`; chat normally. Then on Trudy: `./trudy spoof` (ettercap ARP) → show Wireshark plaintext (read). Then `./trudy relay-on` (iptables REDIRECT 9000→6000 + `./trudy act0`) → the chat drops; close Bob, restart `./bob act0`; it reconnects through Trudy; `/replace` a message → tamper lands. Rehearse the ~30s TCP-timeout talking point.
- [ ] **Acts 1–3:** leave poisoning on. Act 1 shows Base64 in Wireshark + TAMPER DETECTED on `/bitflip` + `/replay` succeeds. Act 2 shows Trudy reading despite the handshake. Act 3 shows `CERT CHECK FAILED`.
- [ ] Capture **real** Wireshark + console screenshots at each act → these replace the report's placeholder figures and fake Base64.

### Task 5: Safety net
- [ ] Record a screen capture of each act as a fallback video.
- [ ] Confirm snapshot-revert works.

## Backup setup — A (WSL network namespaces)
- [ ] Script three `ip netns` namespaces (alice/bob/trudy) on a virtual bridge inside WSL (Ubuntu-Restored), each with a static IP, running the same `./alice|bob|trudy` commands. Use for fast rehearsal or if VMware fails on the day. Build this only if time allows.

## Open decisions (carry to the day)
- Host-only subnet + the three IPs (fill into each `demo.conf`).
- Bob VM: Kali linked clone vs minimal Debian.
- Whether the CA runs on Trudy's VM or a dedicated 4th window.
