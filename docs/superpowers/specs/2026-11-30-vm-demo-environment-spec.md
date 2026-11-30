# Spec — VM Demo Environment (Act 0–3 live MITM)

Date: 2026-11-30
Status: captured decisions, awaiting confirmation
Order: build AFTER the PKI code and run scripts settle (the act commands run on top of this).

## Goal

Run the full Alice ↔ Trudy ↔ Bob MITM demo convincingly on hardware the team controls —
one presenter laptop, no friends' machines, no SSH into a poisoned box. The attack must
look real: Alice dials Bob's real address, and a professor should not be able to ask "how
did Alice know to use port 6000?"

## Primary setup — B (VMware)

- **Alice = Windows host** (the presenter laptop; her window is right on the projector).
- **Bob = a second VM** (linked clone of Kali, or a minimal Debian, ~2 GB RAM).
- **Trudy = the existing Kali VM** (ettercap + Wireshark already installed).
- **Host-only network (VMnet1):** a private LAN across host + VMs. The host keeps internet
  on its Wi-Fi adapter; the poisoning stays on the host-only net and cannot escape to
  campus/home Wi-Fi. No router needed. 32 GB RAM is ample.
- **Snapshots** of each VM in a known-good state, to revert in seconds if something breaks.
- **Windows preflight check:** firewall rule allowing Java on the host-only net, correct
  adapter, cleared ARP cache, Java present.

## Backup setup — A (WSL network namespaces)

Three Linux net namespaces inside WSL (Ubuntu-Restored) on a virtual switch, same act
commands, for fast rehearsal or if VMware misbehaves on the day. Looks like three terminals,
not three machines — fine for rehearsal, weaker for the show. Drop if no time.

## The story on stage

- **Act 0:** Alice and Bob are already chatting. Trudy starts ettercap ARP spoofing →
  Wireshark shows their plaintext (passive read). Then Trudy turns on `iptables REDIRECT`
  (9000 → her relay 6000) and starts the relay → tamper (`/replace`, `/drop`, `/tobob`).
- **The blip (honest):** an already-established TCP connection won't move onto the relay, so
  the chat must reconnect. Bob's socket hangs ~30 s, so **close Bob after Alice drops and
  restart him**; explain the TCP timeout on stage — it's itself a lesson.
- **Acts 1–3:** poisoning stays on from Act 0; Alice and Bob join an already-poisoned
  network. Each act only swaps which program runs.
- Each act also shows Wireshark: Act 1 = Base64 gibberish; Act 2 = Trudy reads anyway;
  Act 3 = handshake dies at `CERT CHECK FAILED`.

## Evidence capture

During rehearsal, capture **real** Wireshark + console screenshots → these replace the
report's placeholder figures and fake Base64.

## Open items

- Host-only subnet and the three IPs.
- Bob VM: Kali linked clone vs minimal Debian.
- Exact Windows firewall rule for the host-only adapter.
- Fallback: keep a pre-recorded video of each act as last resort.
