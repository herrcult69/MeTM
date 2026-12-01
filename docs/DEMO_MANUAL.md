# MeTM — Demo-Day Manual

Everything to stand up the three-machine MITM demo and run all four acts, with copy-paste
commands. Read **Part A** once to build the lab; **Part B** is the live run-sheet for the day.

Roles and addresses used throughout (change the IPs to match your lab, then they live in each
machine's `demo.conf`):

| Role | Machine | Host-only IP | Runs |
| --- | --- | --- | --- |
| **Alice** | Windows host | `192.168.136.1` | `alice.ps1` |
| **Bob** | Linux VM | `192.168.136.20` | `bob` |
| **Trudy** | Linux VM (Kali) | `192.168.136.30` | `trudy`, plus `arpspoof` + `iptables`; also runs `ca` |

> Alice is the Windows **host** itself, not a VM. That is deliberate: it keeps "Alice dials Bob's
> real IP" honest, and the host sits on the same host-only switch as the VMs, so Trudy can ARP-spoof
> it exactly like any other machine.

---

## Part A — Build the lab (once)

### A1. Create the private LAN (VMware host-only network)

A **host-only** network is a virtual switch that connects the VMs and the Windows host to each
other with **no route to the internet** — a clean, isolated LAN that is perfect (and safe) for
ARP spoofing.

1. In VMware Workstation: **Edit ▸ Virtual Network Editor** (run as Administrator → *Change
   Settings*).
2. Find a **Host-only** network, or **Add Network** → pick `VMnet1`, type **Host-only**.
3. Set its subnet to `192.168.136.0`, mask `255.255.255.0`. **Uncheck "Use local DHCP"** so IPs
   stay fixed (you will set them by hand). Apply.
4. The Windows host now has an adapter **"VMware Network Adapter VMnet1"** on that subnet. Give it
   a fixed IP:
   - PowerShell (as Admin):
     ```powershell
     New-NetIPAddress -InterfaceAlias "VMware Network Adapter VMnet1" -IPAddress 192.168.136.1 -PrefixLength 24
     ```
   - Confirm: `Get-NetIPAddress -InterfaceAlias "VMware Network Adapter VMnet1"`.
5. Keep the host's Wi-Fi/Ethernet adapter as-is — that stays your internet; VMnet1 is only the demo
   LAN.

> You currently have **VMnet8 (NAT)** up at `192.168.56.1`. NAT works too, but host-only is cleaner
> for ARP spoofing and can't leak onto the real network. If you must reuse VMnet8, substitute its
> subnet everywhere below.

### A2. Allow Java through the Windows firewall on that adapter

Bob/Trudy must be able to reach Alice's replies. Open the demo ports on the host-only profile only:

```powershell
# PowerShell as Administrator
New-NetFirewallRule -DisplayName "MeTM demo (host-only)" -Direction Inbound -Action Allow `
  -Protocol TCP -LocalPort 9000,6000,7001 -RemoteAddress 192.168.136.0/24
```

### A3. Attach and address the VMs

For **each** VM (Bob, Trudy):

1. VM **Settings ▸ Network Adapter ▸ Custom: VMnet1 (host-only)**. (Trudy may keep a second NAT
   adapter if she needs internet to install tools — remove or ignore it during the demo.)
2. Boot, then give a static IP on the demo LAN. On Debian/Kali with NetworkManager:
   ```sh
   # find the interface name first:  ip link   (often eth0 or ens33)
   sudo nmcli con add type ethernet ifname eth0 con-name demolan ip4 192.168.136.20/24   # Bob
   # Trudy:  ...ip4 192.168.136.30/24
   sudo nmcli con up demolan
   ```
   Or temporarily (lost on reboot):
   ```sh
   sudo ip addr add 192.168.136.20/24 dev eth0     # Bob    (Trudy: .30)
   ```
3. Check reachability both ways:
   ```sh
   ping -c2 192.168.136.1     # VM can reach Alice (the host)
   ```
   ```powershell
   ping 192.168.136.20        # host can reach Bob
   ```
   If the host doesn't answer pings, it's the firewall — A2 covers the Java ports, but you can add
   an ICMP allow rule for the host-only subnet while testing.

### A4. Get the code and build on every machine

On each VM (and the host, which likely already has it):

```sh
git clone git@github.com:herrcult69/MeTM.git     # or share the folder
cd MeTM
mvn -B -q clean package                          # needs JDK 11+ and Maven
```

On the Windows host you build via WSL (see `CLAUDE.md`), or with `mvn.cmd package` if Maven is on
PATH. Success = `target/classes/...` exists.

### A5. Write each machine's `demo.conf`

```sh
cp demo.conf.example demo.conf
```

- **Alice (host)** `demo.conf`: `BOB_IP=192.168.136.20`, `CA_HOST=192.168.136.30`.
- **Bob VM** `demo.conf`: `BOB_PORT=9000` (defaults fine); `CA_HOST=192.168.136.30`.
- **Trudy VM** `demo.conf`: `BOB_IP=192.168.136.20`, `CA_HOST=192.168.136.30` (she hosts the CA).

### A6. Provision Act 3 certificates (do before the day; explained, not performed, on stage)

On **Trudy's VM** (our CA host):
```sh
./ca            # leave running in its own terminal
```
On **Bob's VM**:
```sh
./enroll Bob
```
On **Alice (host)**, in PowerShell from the repo:
```powershell
java -cp target\classes com.herrcult69.metm.Enroll Alice 192.168.136.30 7001 certs
```
Each writes `*_private.key`, `*.cert`, `ca_public.key` into `certs/`. The private key never leaves
its machine — that is the talking point. Names are **case-sensitive**: enroll exactly `Alice` and
`Bob`. You can stop `./ca` after enrollment; it isn't needed during the acts.

### A7. Snapshot

Snapshot both VMs in this known-good state so you can revert instantly if the day goes wrong.

---

## Part B — Run sheet (demo day)

Three terminals you keep open: **Bob VM**, **Trudy VM**, **Alice (host PowerShell)**. Always start
**Bob → Trudy → Alice**.

### B0. Act 0 — plaintext, the full attack

This is the one act where you perform the network attack live; Acts 1–3 reuse the same poisoning.

1. **Bob VM:**
   ```sh
   ./bob act0
   ```
2. **Alice (host):**
   ```powershell
   .\alice.ps1 act0
   ```
   Type a line or two — they chat directly, in the clear. (At this point Trudy is not yet in the
   path; this shows the honest baseline.)
3. **Trudy VM — turn on packet forwarding, then poison both sides' ARP:**
   ```sh
   sudo sysctl -w net.ipv4.ip_forward=1
   # tell Alice "I am Bob", and Bob "I am Alice"  (interface = Trudy's demo-LAN NIC, e.g. eth0)
   sudo arpspoof -i eth0 -t 192.168.136.1  192.168.136.20 &   # to Alice: I'm Bob
   sudo arpspoof -i eth0 -t 192.168.136.20 192.168.136.1  &   # to Bob:   I'm Alice
   ```
   Open **Wireshark** on `eth0`, filter `tcp.port == 9000`. You already see Alice↔Bob plaintext
   crossing Trudy — read `/`Follow TCP Stream to show the literal message text. **This alone proves
   eavesdropping.**
4. **Redirect Alice's traffic into Trudy's own relay and tamper:**
   ```sh
   # catch packets destined to Bob:9000 that now arrive at Trudy, hand them to the local relay on 6000
   sudo iptables -t nat -A PREROUTING -p tcp -d 192.168.136.20 --dport 9000 -j REDIRECT --to-port 6000
   ./trudy act0        # the relay: listens on 6000, forwards to real Bob 192.168.136.20:9000
   ```
   The existing chat connection breaks (its TCP session was severed by the redirect). Restart Bob
   and Alice so the new connection flows **through** the relay:
   ```sh
   # Bob VM:   Ctrl-C then  ./bob act0
   ```
   ```powershell
   # Alice:    (it exits/hangs) then  .\alice.ps1 act0
   ```
   Now in **Trudy's terminal** use the relay's live commands to rewrite a message:
   ```
   /replace $100=$9000        # swap a substring in every line that passes
   /tobob here is my IOU: $100 to Bob
   ```
   Bob sees `$9000`. Alice never typed it. That is active tampering on a plaintext channel.

   > **Talking point (the ~30s pause):** right after the redirect, the old connection takes a TCP
   > timeout before Alice gives up and reconnects. That delay is expected — mention it so it reads
   > as "the attack landing", not a bug.

### B1–B3. Acts 1, 2, 3 — leave the poisoning + REDIRECT on

Keep `arpspoof`, `ip_forward`, and the `iptables` REDIRECT from B0 running. For each act, restart
the three roles with the new act name. Alice's command never changes shape — she always just dials
Bob.

| | Bob VM | Trudy VM | Alice (host) | What to show |
| --- | --- | --- | --- | --- |
| **Act 1** | `./bob act1` | `./trudy act1` | `.\alice.ps1 act1` | Wireshark now shows **Base64 ciphertext**, not words. In Trudy's relay try `/bitflip` → Bob logs `*** TAMPER DETECTED ***`. Then `/replay` → the repeated line **is** accepted (no sequence number). |
| **Act 2** | `./bob act2` | `./trudy act2` | `.\alice.ps1 act2` | Trudy's console logs `EAVESDROPPED "..."` and `TAMPERED -> "..."` — she reads and rewrites **despite** the encryption, because she key-swapped the handshake. Both Alice and Bob report a "secure channel". |
| **Act 3** | `./bob act3` | `./trudy act3` | `.\alice.ps1 act3` | Alice (or Bob) prints `*** CERT CHECK FAILED ***` and aborts — Trudy's forged "Bob" cert doesn't verify against the CA. **No session key is ever agreed.** |

Capture a **Wireshark screenshot + the console** at each act — these replace the report's
placeholder figures.

### B4. Teardown (important — restore the network)

On Trudy's VM:
```sh
sudo iptables -t nat -F                       # drop the REDIRECT
kill %1 %2 2>/dev/null                         # stop both arpspoof jobs (they send corrective ARPs)
sudo sysctl -w net.ipv4.ip_forward=0
```
Don't `kill -9` arpspoof — let it exit cleanly so it un-poisons the ARP caches. Then revert the VM
snapshots if anything is off.

---

## Quick reference — what each act proves

| Act | Crypto | Attacker | Outcome |
| --- | --- | --- | --- |
| 0 Barebone | none | passive read, then active tamper | reads and rewrites freely |
| 1 Encrypted | AES-256-CBC + HMAC, pre-shared passphrase | same passive relay | sees only ciphertext; tamper → `TAMPER DETECTED`; replay still works |
| 2 Kex | AES+HMAC keyed by RSA handshake | `KexTrudy` key substitution | reads/rewrites — crypto intact, system compromised |
| 3 TotalFix | Kex + CA-signed certs + nonce proof-of-possession | `KexTrudy` forges a cert | `*** CERT CHECK FAILED ***`, connection aborts |

## Fallback if the live network misbehaves

Record a screen capture of a clean run beforehand. Worst case, run all three roles on **one**
machine on loopback (`BOB_IP=127.0.0.1`): `./bob actN`, `./trudy actN`, and point Alice at Trudy's
port by hand with the Alice class for that act (Act 3 shown):

```sh
# act0 BareboneAlice · act1 EncryptedAlice <...> "<passphrase>" · act2 KexAlice · act3 TotalFixAlice <...> certs
java -cp target/classes com.herrcult69.metm.TotalFixAlice 127.0.0.1 6000 certs   # act3
```

It shows the protocol mechanics, just not the real ARP attack.
