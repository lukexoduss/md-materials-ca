## Wireless and Bluetooth Capture Analysis

### Overview

This category covers captures containing 802.11 (Wi-Fi) or Bluetooth/BLE traffic rather than standard wired Ethernet/IP traffic. These captures require different link-layer handling, different tooling, and — for encrypted Wi-Fi — a cracking workflow centered on the handshake rather than stream reassembly. Misidentifying a wireless capture as a standard Ethernet PCAP is a common early stumble, since the file extension and basic `file` output look similar to any other capture.

### File/Artifact Identification

**Key Points**

- Wireless captures use different link-layer header types than wired Ethernet, which changes how every subsequent filter and dissector behaves.
- Bluetooth Classic and BLE (Bluetooth Low Energy) are distinct protocol families with different capture formats and analysis tools.

| Link-Layer Type | Indicates | Identification Method |
|---|---|---|
| `LINKTYPE_IEEE802_11` (105) | Raw 802.11 frames, no radio metadata | `capinfos` encapsulation field |
| `LINKTYPE_IEEE802_11_RADIOTAP` (127) | 802.11 with radiotap header (signal strength, channel, rate) | `capinfos` encapsulation field; most common Wi-Fi capture format |
| `LINKTYPE_BLUETOOTH_HCI_H4` / related | Bluetooth Classic HCI traffic | `capinfos` encapsulation field |
| `LINKTYPE_BLUETOOTH_LE_LL` | Bluetooth Low Energy link layer | `capinfos` encapsulation field |
| EAPOL frames present | WPA/WPA2 4-way handshake captured | `tshark -Y eapol` |
| Beacon frames dominate protocol hierarchy | Normal Wi-Fi AP announcement traffic (usually not the flag) | `tshark -Y wlan.fc.type_subtype==0x08` |

### Decision Tree: Wireless Analysis Path

If `capinfos` reports an 802.11 encapsulation type → treat this as a Wi-Fi capture; confirm whether traffic is open, WEP, WPA, or WPA2/3 before choosing a decryption approach.

If the network is open (no encryption) → all data frames are already readable; proceed directly to standard protocol triage on the decapsulated payload.

If WEP → this is a known-broken cipher; key recovery via statistical attack (not brute force) is the expected path.

If WPA/WPA2 with a 4-way handshake captured → decryption requires the pre-shared key (PSK), recovered via offline dictionary/brute-force attack against the handshake, not a vulnerability in the protocol itself (assuming a properly implemented network).

If no handshake frames are present in a WPA/WPA2 capture → decryption is not possible from this capture alone; either the capture is incomplete or the challenge expects a different observation instead of decryption.

If the capture is Bluetooth rather than Wi-Fi → identify Classic vs. BLE first, since analysis tooling and typical attack surface (pairing exchange, GATT services) differ substantially between the two.

```mermaid
flowchart TD
    A[Capture identified as wireless] --> B{802.11 or Bluetooth?}
    B -- 802.11 --> C{Encryption type?}
    C -- Open --> D[Data frames already readable, standard triage]
    C -- WEP --> E[Statistical key recovery attack]
    C -- WPA/WPA2 --> F{4-way handshake present?}
    F -- Yes --> G[Offline PSK crack: aircrack-ng / hashcat]
    F -- No --> H[Decryption not possible from this capture]
    G --> D
    E --> D
    B -- Bluetooth --> I{Classic or BLE?}
    I -- Classic --> J[HCI analysis, pairing exchange inspection]
    I -- BLE --> K[GATT service/characteristic enumeration]
```

### Ordered Investigative Questions

1. **What does `capinfos` report as the encapsulation/link-layer type?** This single field determines the entire analysis path and prevents wasted time applying Ethernet-oriented filters to a Wi-Fi capture.
2. **Is the Wi-Fi network open, WEP, or WPA/WPA2/3?** Determined from Beacon frame RSN/WPA information elements; each requires a completely different decryption approach.
3. **If WPA/WPA2, is a complete 4-way handshake present?** All four EAPOL frames (or at minimum frames 1 and 2, sometimes sufficient with PMKID) must be captured for offline cracking to succeed.
4. **If Bluetooth, is this Classic (HCI-based) or BLE (GATT-based)?** BLE's attack surface centers on characteristic read/write and pairing method (Just Works, Passkey, etc.); Classic centers on HCI-level pairing and service discovery.
5. **Is there an SSID or device name that provides a hint toward the pre-shared key or challenge context?** CTF authors frequently embed thematic hints directly in the SSID/device name.
6. **Once decrypted, does the challenge reduce to a standard wired-protocol triage problem** (now-visible IP traffic inside the decrypted 802.11 frames)?

### Tool-and-Command Cheatsheet

```bash
# Confirm wireless encapsulation type
capinfos capture.pcap

# Check for Beacon frames and extract SSID/security info
tshark -r capture.pcap -Y "wlan.fc.type_subtype==0x08" -T fields -e wlan.ssid -e wlan.rsn.ie -e wlan_mgt.tag.interpretation

# Check for EAPOL handshake frames (WPA/WPA2)
tshark -r capture.pcap -Y eapol

# Verify handshake completeness
aircrack-ng capture.pcap    # reports handshake status directly in its summary

# Crack WPA/WPA2 PSK with a wordlist
aircrack-ng -w rockyou.txt -b <BSSID> capture.pcap

# Convert to hashcat format for GPU-accelerated cracking
hcxpcapngtool -o hash.hc22000 capture.pcap
hashcat -m 22000 hash.hc22000 rockyou.txt

# Decrypt 802.11 traffic once PSK is known (produces a standard Ethernet-equivalent capture)
airdecap-ng -e <SSID> -p <PSK> capture.pcap

# WEP key recovery (statistical attack, requires sufficient IVs captured)
aircrack-ng capture.pcap    # automatically attempts WEP if detected

# Bluetooth Classic: inspect HCI events and pairing
tshark -r bt_capture.pcap -Y "bthci_evt"
tshark -r bt_capture.pcap -Y "bthci_cmd"

# BLE: enumerate GATT reads/writes and advertising data
tshark -r ble_capture.pcap -Y "btatt"
tshark -r ble_capture.pcap -Y "btle.advertising_address"
tshark -r ble_capture.pcap -Y "btatt.opcode==0x0a"   # Read Request
tshark -r ble_capture.pcap -Y "btatt.opcode==0x0b"   # Read Response — often carries the actual characteristic value
```

### PMKID-Based Attack (No Full Handshake Required)

Some access points leak the PMKID in the first EAPOL message alone, allowing key recovery without capturing a complete 4-way handshake:

$$
\text{PMKID} = \text{HMAC-SHA1}(\text{PMK}, \texttt{"PMK Name"} \,\|\, \text{MAC}_{AP} \,\|\, \text{MAC}_{STA})
$$

[Inference] This attack applies only to access points that support and expose PMKID caching in their EAPOL implementation — not all APs are vulnerable, so its absence in a given capture doesn't rule out WPA/WPA2 as the intended path; it's worth checking for as a shortcut when only partial handshake frames are present.

```bash
hcxpcapngtool -o pmkid_hash.hc22000 capture.pcap   # extracts PMKID if present, same tool as full handshake
hashcat -m 22000 pmkid_hash.hc22000 rockyou.txt
```

### Red Herrings and Misdiagnosis Traps

- Beacon frames dominate most raw Wi-Fi captures numerically but almost never contain the flag directly — don't spend triage time reading through dozens of beacon frames; filter them out early (`!wlan.fc.type_subtype==0x08`) to see what's left.
- A capture with an EAPOL frame present does not guarantee a *crackable* handshake — verify with `aircrack-ng`'s own completeness check rather than assuming any EAPOL frame is sufficient.
- Applying standard Ethernet/IP display filters (`ip.addr`, `tcp.port`) directly to an undecrypted 802.11 capture returns nothing, which can look like "no traffic" rather than "wrong filter for this layer" — always decrypt/decapsulate first if the capture is encrypted.
- BLE advertising traffic (broadcast, unencrypted by design) can be mistaken for "the whole capture is unencrypted" when the actual data exchange (GATT reads/writes) may still require pairing key material to decrypt.
- Multiple SSIDs/BSSIDs in the same capture is common (nearby unrelated networks picked up during capture) — confirm which BSSID's traffic is actually relevant to the challenge before committing a cracking run to the wrong network.

### Getting Unstuck Checklist

- If `aircrack-ng` reports no valid handshake, check specifically which of the 4 EAPOL messages are present — messages 1 and 2 alone are sometimes sufficient depending on tool support, but a genuinely incomplete capture cannot be cracked regardless of wordlist quality.
- If PSK cracking with `rockyou.txt` fails, check the SSID and any capture filenames/metadata for a thematic hint before assuming a larger wordlist is needed.
- If Bluetooth traffic seems encrypted with no visible pairing exchange, check whether the pairing occurred *before* capture started — a capture that misses the initial pairing cannot derive link/session keys after the fact.
- For BLE, if `btatt` filters show nothing, confirm the capture actually contains connection-oriented traffic and not only advertising packets — GATT operations only occur after a connection is established.
- Re-run `capinfos` if any filter unexpectedly returns zero results across an entire capture — this is the fastest way to catch a link-layer-type mismatch that's silently breaking every subsequent filter.
- If decryption succeeds but the resulting traffic looks like standard IP/TCP, return to the PCAP Triage and Protocol Identification playbook — the wireless-specific work is done at that point.

### Related Topics

- Network Traffic Analysis — PCAP Triage and Protocol Identification
- Network Traffic Analysis — Credential and Session Extraction
- Cryptography — Hash Identification and Offline Cracking Strategy
- Machine/System Exploitation — Wireless Network Exploitation Basics