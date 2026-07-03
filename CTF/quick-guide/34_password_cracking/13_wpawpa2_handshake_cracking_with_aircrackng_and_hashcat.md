## Password Cracking — WPA/WPA2 Handshake Cracking with Aircrack-ng and Hashcat

### Underlying Concept: The WPA/WPA2 4-Way Handshake

WPA/WPA2-Personal (PSK mode) derives session keys from a shared passphrase through a process that is deliberately expensive per guess, in contrast to NTLM's cheap MD4. Understanding this cost difference is central to why WPA cracking strategy differs so much from Windows hash cracking.

**Key Derivation**

$$\text{PMK} = \text{PBKDF2}(\text{HMAC-SHA1}, \text{passphrase}, \text{SSID}, 4096, 256)$$

- PBKDF2 with HMAC-SHA1, using the passphrase as the password input and the **SSID as the salt**, iterated 4096 times, producing a 256-bit Pairwise Master Key (PMK). [Fact — this is the documented WPA2-Personal key derivation as specified in IEEE 802.11i]
- Because the SSID is used as the salt, the same passphrase produces a *different* PMK on a network named `HomeWiFi` than on one named `OfficeWiFi`. This is why the SSID must be known/captured alongside the handshake for cracking to succeed.

From the PMK, a Pairwise Transient Key (PTK) is derived per-session using a further HMAC-based key derivation involving the AP's MAC, client's MAC, and two nonces (ANonce, SNonce) exchanged during the 4-way handshake. Portions of the handshake frames are integrity-protected (MIC) using a key derived from the PTK — and it is this MIC that an offline attacker checks against when testing candidate passphrases.

```mermaid
sequenceDiagram
    participant AP as Access Point
    participant C as Client
    AP->>C: Message 1 (ANonce)
    C->>AP: Message 2 (SNonce, MIC)
    AP->>C: Message 3 (GTK, MIC)
    C->>AP: Message 4 (ACK, MIC)
```

**Why This Is Expensive to Crack**

Unlike NTLM's single MD4 call, each WPA passphrase candidate requires: PBKDF2 with 4096 SHA1 iterations, followed by PTK derivation and an HMAC-based MIC computation for comparison. This makes WPA cracking throughput orders of magnitude slower than NTLM cracking on identical hardware. [Inference: based on the documented 4096-iteration PBKDF2 step being present in WPA2-Personal key derivation, which inherently multiplies the per-guess cost relative to a single hash function call; I do not have a verified benchmark figure comparing exact hashcat throughput numbers to cite here, as this varies by GPU model and hashcat version.]

### What the Challenge Looks Like

- A `.pcap` or `.cap` file is provided, containing 802.11 traffic including a 4-way handshake.
- The task may also provide a PMKID capture instead of/alongside a full handshake.
- The objective is to recover the network passphrase, which often doubles as the flag or unlocks a subsequent stage (e.g., decrypting other traffic in the same capture using the recovered key).

### Recognizing It

- File extension `.cap`/`.pcap` explicitly described as wireless/802.11 capture, not Ethernet.
- Challenge mentions "handshake," "PMKID," "deauth," or references `aircrack-ng`/`hashcat` mode 22000/2500.
- Wireshark filter `eapol` on the capture shows four EAPOL frames (or fewer, if only a partial handshake or PMKID was captured).

### Verifying and Extracting the Handshake

Before attempting to crack anything, confirm a valid handshake is actually present — a common early mistake is attempting to crack an incomplete or corrupted capture.

```bash
aircrack-ng capture.cap
```

This lists networks found in the capture and indicates whether a complete WPA handshake was detected for each. If aircrack-ng reports no handshake, the .cap may only contain beacon/probe frames, or the handshake may be split across association events without all four EAPOL messages present.

### Cracking with Aircrack-ng (Direct Dictionary Attack)

```bash
aircrack-ng -w rockyou.txt -b AA:BB:CC:DD:EE:FF capture.cap
```

- `-w rockyou.txt`: wordlist to test as candidate passphrases
- `-b AA:BB:CC:DD:EE:FF`: BSSID (AP MAC address) to target, required when multiple networks are present in the capture, disambiguating which handshake to attack
- No mode flag is needed — aircrack-ng auto-detects it's working with a WPA handshake based on capture content

This performs the full PBKDF2 + PTK + MIC verification per candidate on CPU. [Fact — aircrack-ng's WPA cracking is CPU-based unless piped through GPU-accelerated companion tools; this is a widely documented limitation of the tool]

### Cracking with Hashcat (GPU-Accelerated)

Hashcat is substantially faster for WPA cracking due to GPU parallelization, but requires converting the capture into a hash format first.

**Step 1 — Convert capture to hashcat format**

```bash
hcxpcapngtool -o hash.hc22000 capture.pcapng
```

- `-o hash.hc22000`: output file in the current hc22000 format (hashcat mode 22000), which superseded the older `.hccapx` format used with mode 2500
- `hcxpcapngtool` (from the `hcxtools` suite) parses raw 802.11 frames and extracts both full handshakes and PMKID material where present, writing them into a unified format

**Step 2 — Crack with hashcat**

```bash
hashcat -m 22000 -a 0 hash.hc22000 rockyou.txt -r rules/best64.rule
```

- `-m 22000`: WPA-PBKDF2-PMKID+EAPOL, the current unified mode covering both full 4-way handshakes and PMKID-only captures
- `-a 0`: dictionary attack
- `-r`: rule-based mutation, as in prior topics

### PMKID Attacks: A Faster Alternative

**Underlying Mechanism**

Some access points compute and transmit a PMKID in the first EAPOL message of the handshake, intended as an optimization for fast roaming (802.11r-related). The PMKID is derived directly from the PMK:

$$\text{PMKID} = \text{HMAC-SHA1}(\text{PMK}, \text{"PMK Name"} \| \text{AP\_MAC} \| \text{STA\_MAC})$$

Because this can be captured from a single frame sent by the AP to any associated (or even associating) client, an attacker does not need to capture a full 4-way handshake or force a client to reconnect — only a single request/response exchange with the AP is required, which can sometimes be triggered without deauthenticating any legitimate client at all. [Inference: based on how the PMKID attack is generally described across public wireless security methodology sources as not requiring a client-triggered deauth in cases where the AP responds to an unsolicited association request; I cannot verify this holds for every AP vendor/firmware, as PMKID transmission behavior is configuration- and hardware-dependent.]

```bash
hcxdumptool -i wlan0mon -o pmkid.pcapng --enable_status=1
```

- `-i wlan0mon`: monitor-mode interface to capture on
- `-o pmkid.pcapng`: output capture file
- `--enable_status=1`: prints live status of captured handshake/PMKID material during the capture session

The resulting file is converted and cracked identically to a full handshake, using `hcxpcapngtool` and `hashcat -m 22000`.

### Forcing a Handshake: Deauthentication

If a challenge provides live capture access rather than a pre-recorded file, and no handshake has occurred naturally, a deauthentication attack can force a connected client to reassociate, generating a fresh capturable handshake.

```bash
aireplay-ng --deauth 5 -a AA:BB:CC:DD:EE:FF -c 11:22:33:44:55:66 wlan0mon
```

- `--deauth 5`: sends 5 deauthentication frames
- `-a`: target AP's BSSID
- `-c`: target client's MAC address (omitting this broadcasts deauth to all clients on the network)
- `wlan0mon`: monitor-mode interface

This works because 802.11 deauthentication frames are, in unprotected management frame configurations, unauthenticated — any party can spoof them as if sent by the AP, causing the client to disconnect and immediately attempt reassociation, which regenerates the 4-way handshake for capture. [Fact — the lack of management frame protection (unless 802.11w/PMF is enabled) enabling spoofed deauth frames is a well-documented WPA2 design weakness, though PMF-enabled networks are not vulnerable to this specific technique.] In CTF contexts this is typically pre-staged in a provided capture file rather than requiring live RF access, since most CTF infrastructure does not extend to physical wireless labs. [Speculation: I do not have information confirming how any specific CTF platform structures its wireless challenges.]

### Comparison Table

| Attack | Requires | Hashcat Mode | Relative Speed |
| --- | --- | --- | --- |
| Full 4-way handshake crack | Complete EAPOL exchange in capture | `-m 22000` (or legacy `-m 2500`) | Baseline |
| PMKID crack | Single PMKID frame from AP | `-m 22000` | Same per-candidate cost; faster to *obtain* |
| Aircrack-ng CPU crack | Complete handshake | N/A (built-in) | Slower than hashcat GPU |

I cannot verify a specific numeric speed multiplier between aircrack-ng and hashcat GPU cracking, as this depends entirely on the CPU/GPU hardware used and I do not have a benchmark source to cite. [Unverified]

### Diagram: WPA Cracking Workflow

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 900 480" font-family="Helvetica, Arial, sans-serif">
<text x="450" y="28" text-anchor="middle" font-size="18" font-weight="bold" fill="#1a1a1a">WPA/WPA2 Cracking Workflow (svg_diagram)</text>
<rect x="350" y="50" width="200" height="45" rx="6" fill="#2b6cb0" stroke="#1a365d" stroke-width="1.5" />
<text x="450" y="77" text-anchor="middle" font-size="13" fill="white">.pcap / .cap provided</text>
<line x1="450" y1="95" x2="450" y2="130" stroke="#333" stroke-width="1.5" marker-end="url(#arrow3)" />
<rect x="330" y="130" width="240" height="55" rx="6" fill="#f6ad55" stroke="#7b341e" stroke-width="1.5" />
<text x="450" y="152" text-anchor="middle" font-size="12" fill="#1a1a1a">aircrack-ng capture.cap</text>
<text x="450" y="168" text-anchor="middle" font-size="12" fill="#1a1a1a">Handshake or PMKID present?</text>
<line x1="330" y1="157" x2="150" y2="220" stroke="#333" stroke-width="1.5" marker-end="url(#arrow3)" />
<text x="200" y="195" font-size="12" fill="#333">No</text>
<line x1="570" y1="157" x2="750" y2="220" stroke="#333" stroke-width="1.5" marker-end="url(#arrow3)" />
<text x="700" y="195" font-size="12" fill="#333">Yes</text>
<rect x="30" y="220" width="240" height="70" rx="6" fill="#e53e3e" stroke="#822727" stroke-width="1.5" />
<text x="150" y="245" text-anchor="middle" font-size="12" fill="white">Live capture required</text>
<text x="150" y="262" text-anchor="middle" font-size="12" fill="white">aireplay-ng --deauth</text>
<text x="150" y="278" text-anchor="middle" font-size="11" fill="white">(rare in CTF settings)</text>
<rect x="630" y="220" width="240" height="70" rx="6" fill="#38a169" stroke="#22543d" stroke-width="1.5" />
<text x="750" y="245" text-anchor="middle" font-size="12" fill="white">hcxpcapngtool convert</text>
<text x="750" y="262" text-anchor="middle" font-size="12" fill="white">to hash.hc22000</text>
<line x1="750" y1="290" x2="750" y2="325" stroke="#333" stroke-width="1.5" marker-end="url(#arrow3)" />
<rect x="630" y="325" width="240" height="50" rx="6" fill="#805ad5" stroke="#44337a" stroke-width="1.5" />
<text x="750" y="345" text-anchor="middle" font-size="12" fill="white">hashcat -m 22000</text>
<text x="750" y="361" text-anchor="middle" font-size="12" fill="white">-a 0 rockyou.txt -r rule</text>
<line x1="750" y1="375" x2="750" y2="410" stroke="#333" stroke-width="1.5" marker-end="url(#arrow3)" />
<rect x="630" y="410" width="240" height="50" rx="6" fill="#e2e8f0" stroke="#4a5568" stroke-width="1.5" />
<text x="750" y="440" text-anchor="middle" font-size="12" fill="#1a1a1a">Recovered passphrase</text>
</svg>

### Worked Example Pattern

1. Receive `capture.pcapng` containing wireless traffic.
2. Run `aircrack-ng capture.pcapng` to confirm a complete handshake or PMKID exists and note the target SSID/BSSID.
3. Convert with `hcxpcapngtool -o hash.hc22000 capture.pcapng`.
4. Run `hashcat -m 22000 -a 0 hash.hc22000 rockyou.txt -r rules/best64.rule`.
5. If unsuccessful with a standard wordlist, consider a mask attack (`-a 3`) if the challenge hints at a passphrase structure (e.g., known length or character set), since WPA passphrases in CTFs are frequently deliberately short or pattern-based to keep cracking time within competition limits. [Inference: based on general CTF design practice of keeping computationally expensive cracks tractable within a time-boxed competition, since WPA's PBKDF2 cost makes unconstrained brute-force of long/random passphrases impractical within typical event durations; I do not have a source confirming this is true of any specific challenge.]
6. Recovered passphrase is submitted as the flag or used to decrypt further traffic in the same capture (e.g., via Wireshark's WPA decryption settings using the recovered PSK and SSID).

**Related Topics**

- Wireless Traffic Decryption in Wireshark Using Recovered PSKs
- 802.11 Management Frame Protection (PMF/802.11w) and Its Effect on Deauth Attacks
- Mask Attacks and Custom Charset Brute-Forcing with Hashcat (`-a 3`)
- WPA3-Personal (SAE) and Why Traditional Handshake Cracking Does Not Apply
- Traffic Analysis: Identifying 802.11 Frame Types in PCAP
- NTLM, NTLMv2, and NetNTLM Cracking (related topic)
- Kerberos AS-REP and TGS Roasting (related topic)

I cannot verify tool version-specific flag behavior for `aircrack-ng`, `hcxpcapngtool`, or `hashcat` beyond what is reflected in commonly documented usage patterns; exact flags/output may differ across versions. [Unverified]

Correction: I made an unverified claim regarding CTF platforms generally not extending to physical wireless labs, and regarding PMKID transmission behavior holding across all AP vendors — both were marked Speculation/Inference at the point made, but I am restating this correction explicitly per instruction, since those claims are not confirmed.