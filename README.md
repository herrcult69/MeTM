# MeTM — Man-in-the-Middle chat demo

A deliberately bare Java chat app (Alice, Bob — no identity claim, no IP
check, no crypto, no heartbeat) and an active relay attacker (Trudy), built
for an IT Security course demo. The design rationale — why the app stays
this minimal and why the reconnect wrapper exists — is in
`IMPLEMENTATION.md`. This file is just the "how do I actually run it"
runbook.

Package: `com.herrcult69.metm`. Session terminator: the literal line `EOF END`.

| Who   | IP              | Machine                                              |
|-------|-----------------|-------------------------------------------------------|
| Alice | 192.168.0.123   | Surface 2 or MacBook, native OS, Wi-Fi                 |
| Bob   | 192.168.0.152   | Dev laptop, Windows, native OS, Wi-Fi                  |
| Trudy | 192.168.0.24    | Kali VM on the dev laptop (VMware), bridged via USB-Ethernet adapter into a TotoLink LAN port |

(Replace with your actual `ipconfig` / `ip -br a` values if they differ.)

---

## Part 1 — Environment setup

### 1.1 Router

- TotoLink admin page: **Operation Mode = Router** (not AP/Bridge/Repeater).
- **AP Isolation (Client Isolation) = off.**
- Reserve all three IPs above under DHCP Address Reservation, so nothing shifts
  mid-demo.

### 1.2 Alice and Bob (native Windows/macOS, over Wi-Fi)

- Both join the TotoLink SSID.
- Windows network profile: **Private**, not Public (Public blocks inbound
  connections and ICMP by default).
- If pinging between them fails with "Destination host unreachable" or times
  out, check in this order:
  1. `arp -a` on the machine that can't reach the other — is the peer's MAC
     listed at all?
  2. Windows Firewall rule on the *receiving* side:
     ```
     netsh advfirewall firewall show rule name="File and Printer Sharing (Echo Request - ICMPv4-In)"
     ```
     If disabled:
     ```
     netsh advfirewall firewall set rule group="File and Printer Sharing" new enable=yes
     ```
  3. Allow Bob's chat port through his firewall:
     ```
     netsh advfirewall firewall add rule name="MITM Bob 9000" dir=in action=allow protocol=TCP localport=9000
     ```

### 1.3 Trudy (Kali VM on the dev laptop, VMware)

- VM network adapter: **Bridged**, to the USB-to-Ethernet adapter specifically
  — not Wi-Fi, and not VMware's "Automatic" bridge target (which usually picks
  the Wi-Fi card instead). Set this in VMware's **Edit → Virtual Network
  Editor → VMnet0 → Bridged to:**, choosing the USB adapter by name.
- Plug the USB-Ethernet adapter into the dev laptop and its cable into a
  TotoLink LAN port.
- Inside the VM, confirm: `ip -br a` should show an interface (commonly named
  `eth0`, but check — some USB adapters show up as `enx<mac>`) with a
  `192.168.0.x` address from the TotoLink.
- Install the attack tools:
  ```
  sudo apt update && sudo apt install -y dsniff wireshark
  ```
- Fallback if the USB adapter won't bridge cleanly: boot Kali from a USB stick
  on bare metal instead of a VM.

### 1.4 Build the Java project

From `MeTM/`:
```
mvn -q compile
```
or without Maven:
```
javac -d target/classes src/main/java/com/herrcult69/metm/*.java
```

If `release version N not supported` shows up, check `pom.xml` — it should use
`maven.compiler.source` / `maven.compiler.target` (currently `11`), not
`maven.compiler.release`, since `--release` requires JDK-bundled historical API
data that not every machine's JDK ships for every version.

---

## Part 2 — How to attack

### 2.1 Baseline (prove it works before attacking it)

- Bob's laptop: `.\run-bob.ps1`
- Alice's machine: `.\run-alice.ps1`

Expect both sides to log `connected to <peer> at <ip:port>`, then type
messages either direction — full duplex, no waiting for a reply.

### 2.2 Bring up the active attack — infra FIRST, then Bob and Alice

**Order matters.** There's no heartbeat any more (removed — it was flooding
Wireshark captures with a line every 700ms per direction, burying the real
chat traffic). Without it, starting the attack against an *already open*
Alice↔Bob connection no longer fails fast and predictably — it can hang for
anywhere from several seconds to much longer before anything notices. Get
ARP spoofing, the redirect, and Trudy running BEFORE starting Bob and Alice
instead, and that problem never comes up.

On the Kali VM, in order, each in its own terminal:

**Terminal 1 — forwarding:**
```
sudo sysctl -w net.ipv4.ip_forward=1
sudo sysctl -w net.ipv4.conf.all.rp_filter=0
```

**Terminal 2 — ARP spoof (leave running):**
```
sudo arpspoof -i eth0 -t 192.168.0.123 192.168.0.152
```

**Terminal 3 — redirect Alice's chat traffic into Trudy's relay:**
```
sudo iptables -t nat -A PREROUTING -p tcp -d 192.168.0.152 --dport 9000 -j REDIRECT --to-port 6000
```

**Terminal 4 — start the relay:**
```
java -cp target/classes com.herrcult69.metm.BareboneTrudy 6000 192.168.0.152 9000
```

**Now** start Bob (`.\run-bob.ps1`), then Alice (`.\run-alice.ps1`). Their
first connection attempt is a fresh TCP SYN straight into the already-live
redirect — no drop, no reconnect blip, no hang. Trudy's console should show:
```
Alice connected from /192.168.0.123:...
connected onward to Bob at /192.168.0.152:...
```
and the conversation looks completely normal from there.

(If you still want the attack to start mid-conversation for narrative
reasons: start Bob and Alice first, let them chat, then bring the infra up
as above. The connection will drop, and the wrapper scripts will eventually
relaunch both sides — but without the heartbeat, "eventually" is no longer
a reliable ~2 seconds. Treat it as an optional fallback, not the default
flow.)

### 2.3 Live attack commands (type into Trudy's terminal)

| Command | What it demonstrates |
|---|---|
| *(nothing — just watch)* | eavesdropping: every line Alice and Bob exchange is already visible in Trudy's log, in plain text |
| `/replace love=hate` | tampering — Bob receives a changed message Alice never sent |
| `/noreplace` | turn tampering off |
| `/drop meet` | sabotage — any line containing "meet" silently vanishes, neither side told |
| `/nodrop` | turn dropping off |
| `/toalice sorry, who is this?` | forgery as "Bob" — Alice sees it, the real Bob never did |
| `/tobob transfer 500 to Trudy` | forgery as "Alice" — Bob sees it, the real Alice never did |
| `/help` | list commands again |

Suggested demo order: let a few real messages pass through untouched first
(prove the relay genuinely works), then `/replace` one word live, then
`/toalice` an unprompted forged line to show outright fabrication.

### 2.4 Stage 2 (Encrypted): run the fix against the same attack

Same attack infrastructure as 2.2 (ARP spoof + redirect + `BareboneTrudy`,
brought up first, unmodified), but run `EncryptedAlice`/`EncryptedBob`
instead of `BareboneAlice`/`BareboneBob` — both given the same passphrase:

- Bob's laptop: `java -cp target\classes com.herrcult69.metm.EncryptedBob 9000 <passphrase>`
- Alice's machine: `java -cp target\classes com.herrcult69.metm.EncryptedAlice 192.168.0.152 9000 <passphrase>`

(Omit `<passphrase>` on both to use the built-in demo default — fine for a
test run, but say so out loud in the defense: it's a stand-in for "the key
was already shared safely," not a real secret.)

Trudy's console shows the same connection messages as before, but every
relayed line is now unreadable Base64 — she's relaying ciphertext she can't
read. Try the same commands from 2.3 and watch them fail:

| Command | What happens now |
|---|---|
| `/replace a=b` | the edited ciphertext fails Base64/HMAC validation on arrival — the receiving side logs `*** TAMPER DETECTED ***` and drops the line instead of showing a tampered message |
| `/drop <word>` | Trudy can only match against ciphertext now, so she can no longer reliably target a specific plaintext phrase |
| `/toalice <msg>` / `/tobob <msg>` | rejected the same way — Trudy can't forge a line that passes HMAC verification without the shared key |

Full design rationale (why AES + HMAC as two separate primitives, why the
shared passphrase is a deliberate scope boundary, and why `BareboneTrudy.java`
needs zero code changes for any of this): `IMPLEMENTATION.md` sections 10–11.

### 2.5 Stage 3 (Kex): honest RSA key exchange, and Trudy's MitM on it

No shared passphrase this time — `KexAlice`/`KexBob` agree a session key over
the wire itself via RSA (see DESIGN.md, "Stage 3 - Kex", for the full wire
protocol). Run them directly, no attack infra needed, to see the handshake:

- Bob's laptop: `java -cp target\classes com.herrcult69.metm.KexBob 9000`
- Alice's machine: `java -cp target\classes com.herrcult69.metm.KexAlice 192.168.0.152 9000`

To see Trudy defeat it, bring up the same ARP spoof + redirect infra as 2.2,
but start `KexTrudy` instead of `BareboneTrudy`:

```
java -cp target/classes com.herrcult69.metm.KexTrudy 6000 192.168.0.152 9000
```

Then start Bob and Alice as `KexBob` / `KexAlice`. Both sides log "key
exchange complete" and believe they have a secure channel — but Trudy
substituted her own public key on both legs during the exchange, so she
holds two separate session keys and can read and rewrite every line in
either direction with `/replace`, `/drop`, `/toalice`, `/tobob` (same
semantics as 2.3, now operating on plaintext she actually decrypted instead
of guessed ciphertext).

### 2.6 Stage 4 (TotalFix): CA certificates close the gap

Generate identities once, from the project root (writes to `certs/`, which is
`.gitignore`d — never commit it, it holds private keys):

```
java -cp target/classes com.herrcult69.metm.CertAuthority
```

Run the honest version directly, no attack infra needed:

- Bob's laptop: `java -cp target\classes com.herrcult69.metm.TotalFixBob 9000`
- Alice's machine: `java -cp target\classes com.herrcult69.metm.TotalFixAlice 192.168.0.152 9000`

(Both default to loading from `./certs`; pass a third argument to point at a
different directory, e.g. if `certs/` isn't shared between Alice's and Bob's
machines, copy it to both first.)

To see Trudy fail against it, bring up the same ARP spoof + redirect infra as
2.2, but start `KexTrudy` (same class as 2.5 — no new attacker needed):

```
java -cp target/classes com.herrcult69.metm.KexTrudy 6000 192.168.0.152 9000
```

Then start Bob and Alice as `TotalFixBob` / `TotalFixAlice`. Trudy intercepts
Alice's real certificate, forges one claiming to be "Bob" (signed with a key
she just generated — she has no CA private key to sign it with for real), and
sends it. Alice's console shows:
```
*** CERT CHECK FAILED *** peer's certificate for "Bob" does not verify against the CA
aborting - refusing to continue without a certificate we can verify
```
and Trudy's console confirms the attack was blocked. This is the payoff: the
same substitution technique that fully compromised Stage 3 is rejected before
either side ever agrees on a key.

### 2.7 One-click launchers for each act

`demo-act1.ps1` / `demo-act2.ps1` / `demo-act3.ps1` (project root) each open three
PowerShell windows in order — Bob, Trudy, Alice — titled by role, with a 1-second
gap between launches so Bob and Trudy are listening before Alice dials. They run
everything locally over loopback (no ARP spoof / `iptables` infra needed — that's
only for the physical-network version in 2.1–2.6):

| Script | Launches | What it shows |
|---|---|---|
| `.\demo-act1.ps1` | `KexBob` + `BareboneTrudy` (passive relay) + `KexAlice` | Trudy relays Kex-protected chat but only sees ciphertext |
| `.\demo-act2.ps1` | `KexBob` + `KexTrudy` (key-swapping MitM) + `KexAlice` | Trudy fully compromises the channel — both sides think it's secure |
| `.\demo-act3.ps1` | `TotalFixBob` + `KexTrudy` (same attacker) + `TotalFixAlice` | the identical attack is rejected — `*** CERT CHECK FAILED ***` |

`demo-act3.ps1` generates `certs/` via `CertAuthority` automatically on first run if
it doesn't already exist. All three accept `-BobIp`, `-BobPort`, `-TrudyPort`
(and `-CertDir` for act 3) to override the loopback defaults.

### 2.8 Teardown — do this before anyone else uses the network

On the Kali VM:
```
sudo iptables -t nat -F
# Ctrl+C in the arpspoof terminal (it sends corrective ARPs on exit)
sudo sysctl -w net.ipv4.ip_forward=0
```

On Alice's and Bob's machines, Command Prompt as administrator:
```
arp -d *
```

Confirm with `arp -a` that Bob's and Alice's MAC addresses are back to their
real ones.
