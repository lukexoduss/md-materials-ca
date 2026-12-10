## PCAP Triage and Protocol Identification

### Overview

PCAP triage is the process of taking an unlabeled packet capture and rapidly determining what protocols are present, which streams matter, and where the flag-relevant data is likely hiding. Speed comes from a fixed initial sweep (file identification → protocol inventory → stream extraction) rather than opening the file cold in Wireshark and scrolling.

### File/Artifact Identification

**Key Points**

- Confirm the capture format before trusting any tool's default parser.
- Magic bytes distinguish libpcap, pcapng, and less common formats (ERF, snoop, NetFlow exports).

| Format            | Magic Bytes (hex)                       | Extension | Notes                                                          |
| ----------------- | --------------------------------------- | --------- | -------------------------------------------------------------- |
| libpcap (classic) | `D4 C3 B2 A1` (LE) / `A1 B2 C3 D4` (BE) | `.pcap`   | Older format, single link-layer type per file                  |
| pcapng            | `0A 0D 0D 0A`                           | `.pcapng` | Block-based, supports multiple interfaces/link types, comments |
| Nanosecond pcap   | `4D 3C B2 A1`                           | `.pcap`   | Same as classic but ns timestamp resolution                    |
| Snoop (Solaris)   | `73 6E 6F 6F 70` (`snoop`)              | `.snoop`  | Rare in CTFs, `editcap` can convert                            |

**Tool-and-Command Cheatsheet**

```bash
file capture.pcap
xxd capture.pcap | head -n 3
capinfos capture.pcap          # summary: packet count, duration, encapsulation, avg size
```

If `file` reports "data" instead of a recognized capture type, the extension may be deliberately wrong — check magic bytes manually before assuming the file is corrupt.

### Decision Tree: Initial Triage Path

If `capinfos` fails or reports a truncated/corrupt file → attempt repair before anything else, since a broken capture will silently drop packets in every downstream tool.

If the file opens cleanly → run a protocol hierarchy pass to decide which branch (Web, Credential/Cleartext, C2/Beacon, File Carving) to commit to.

If protocol hierarchy shows one dominant protocol → jump directly to that protocol's specialized branch (see Protocol-Specific Branches below).

If protocol hierarchy is flat/mixed with no clear dominant protocol → suspect the flag is in a single anomalous stream (unusual port, non-standard protocol on a standard port, or a single large outlier packet) and pivot to conversation-size sorting instead of protocol filtering.

```mermaid
flowchart TD
    A[Open capture] --> B{capinfos clean?}
    B -- No / truncated --> C[Repair: pcapfix / editcap -F]
    C --> D[Retry capinfos]
    B -- Yes --> E[Protocol Hierarchy: Statistics > Protocol Hierarchy]
    E --> F{Dominant protocol?}
    F -- HTTP/HTTPS heavy --> G[Web branch: Follow HTTP streams]
    F -- FTP/Telnet/plaintext auth --> H[Credential branch: grep for creds]
    F -- Unusual ports / periodic beacons --> I[C2 branch: IO Graph + conversations]
    F -- Mixed / no clear dominant --> J[Sort by conversation size, look for outlier stream]
    G --> K[Export objects / extract payload]
    H --> K
    I --> K
    J --> K
    K --> L[Carve or decode extracted data]
```

### Ordered Investigative Questions

1. **Does the file parse cleanly?** If Wireshark/tshark throws errors or `capinfos` shows a packet count of 0, repair first — everything downstream depends on this.
2. **What link-layer type is it?** Ethernet is default; if it's Linux cooked capture (SLL), raw IP, or 802.11, filters and payload offsets shift.
3. **What does the protocol hierarchy show?** This single view usually tells you which category (Web / Network / OSINT-adjacent) the challenge belongs to.
4. **Is there a small number of large conversations, or many small ones?** A single oversized stream is a strong signal of a hidden file transfer or exfil channel.
5. **Are there non-standard ports carrying recognizable protocols?** (e.g., HTTP on 4444, DNS-looking traffic on a non-53 port) — this points toward tunneling or C2.
6. **Is there any encrypted traffic (TLS)?** If so, check for a key log file, weak/self-signed certs, or an accompanying `.pem`/`.key` — CTFs rarely include TLS you can't decrypt.

### Tool-and-Command Cheatsheet — General Triage

```bash
# Repair a malformed capture
pcapfix capture.pcap -o fixed.pcap
editcap -F pcap capture.pcapng fixed.pcap    # format conversion, can fix some corruption

# Quick summary
capinfos capture.pcap
tshark -r capture.pcap -q -z io,phs          # protocol hierarchy stats (CLI equivalent of Wireshark's Statistics menu)

# Conversation size sorting (find the outlier stream)
tshark -r capture.pcap -q -z conv,tcp
tshark -r capture.pcap -q -z conv,udp

# List all TCP streams with index numbers
tshark -r capture.pcap -T fields -e tcp.stream -e ip.src -e ip.dst -e tcp.port | sort -u

# Follow a specific TCP stream as ASCII
tshark -r capture.pcap -q -z follow,tcp,ascii,0

# Extract all files Wireshark can recognize (HTTP, SMB, TFTP, IMF)
tshark -r capture.pcap --export-objects http,./extracted_http
tshark -r capture.pcap --export-objects smb,./extracted_smb
tshark -r capture.pcap --export-objects tftp,./extracted_tftp

# Search raw payload bytes for strings/flag format across whole file
tshark -r capture.pcap -T fields -e data.data | xxd -r -p | strings | grep -i "flag{"
strings capture.pcap | grep -i "flag{"
```

### Protocol-Specific Branches

**HTTP/HTTPS-heavy**

- Use `File > Export Objects > HTTP` in Wireshark GUI, or the `tshark --export-objects http` CLI form above.
- Check for chunked transfer encoding, gzip content-encoding, or base64 in headers/cookies — these hide payloads from naive string searches.
- If HTTPS with no visible plaintext: search the capture's accompanying files for an `SSLKEYLOGFILE`; without it, TLS 1.3 sessions are not decryptable without the private key.

**DNS**

- Look for abnormally long subdomain labels, high query volume to one domain, or TXT record responses — classic DNS-tunneling/exfil indicators.
- `tshark -r capture.pcap -Y dns -T fields -e dns.qry.name` to dump all queried names quickly; pipe through `sort -u` and eyeball for base32/base64-looking labels.

**FTP/Telnet/plaintext protocols**

- Credentials are almost always visible directly; follow the TCP stream in ASCII mode.
- `tshark -r capture.pcap -Y "ftp.request.command==USER or ftp.request.command==PASS"`

**ICMP**

- Check payload length and repeated payload patterns — ICMP is a common covert channel for exfil in CTF challenges, since payload data is not "supposed" to carry meaning.
- `tshark -r capture.pcap -Y icmp -T fields -e icmp.type -e data.data`

### Red Herrings and Misdiagnosis Traps

- A large `capinfos` file size does not mean the flag-relevant stream is large — attackers/challenge authors often bury small payloads inside noisy, high-volume normal traffic (e.g., background NTP or ARP floods) as padding.
- Wireshark's protocol column can mislabel traffic when a non-standard port is used (e.g., a raw TCP stream on port 80 that isn't actually HTTP) — always verify with `Follow Stream` rather than trusting the auto-detected protocol name.
- `--export-objects` only extracts objects Wireshark's dissector explicitly recognizes as a file transfer; a file smuggled via raw TCP, ICMP payload, or DNS TXT records will not appear there and requires manual reassembly.
- Timestamps in `capinfos` reflect capture time, not necessarily anything meaningful to the challenge — don't waste time correlating them unless the prompt explicitly references timing.
- A protocol hierarchy showing "Data" or "Malformed Packet" for a large percentage of traffic often means the wrong link-layer type was assumed on import — re-check with `-y` (editcap) or manual link-type override before assuming corruption.

### Getting Unstuck Checklist

- Re-run `tshark -q -z io,phs` and actually read every line, including low-percentage entries — a single suspicious protocol with a tiny packet count is often exactly where CTF authors hide things.
- Switch from protocol filtering to conversation-size sorting (`conv,tcp` / `conv,udp`) if protocol-based triage stalls.
- Try `binwalk` or `foremost` directly against the raw `.pcap` file itself (not just extracted objects) — embedded files are occasionally concatenated into the capture file structure itself in poorly-formed challenges.
- Check capture comments and packet comments (pcapng supports both) — `tshark -r capture.pcap -T fields -e pcapng.comment` — authors sometimes leave literal hints there.
- If nothing textual surfaces, run entropy analysis on suspect payload bytes to rule in/out encryption or compression before assuming plaintext extraction failed.
- Re-verify the link-layer type assumption; a capture mistakenly read as Ethernet when it's actually Linux SLL or raw IP will corrupt every offset-dependent dissection downstream.

### Diagram: PCAP Triage Flow (svg_diagram)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 900 380" font-family="Arial, sans-serif">
  <text x="450" y="24" font-size="16" font-weight="bold" text-anchor="middle" fill="#222">PCAP Triage and Protocol Identification (svg_diagram)</text>

  <rect x="20" y="50" width="160" height="50" rx="6" fill="#e8eef7" stroke="#3b5b8a" />
  <text x="100" y="80" font-size="12" text-anchor="middle" fill="#222">file / xxd / capinfos</text>

  <rect x="220" y="50" width="160" height="50" rx="6" fill="#e8eef7" stroke="#3b5b8a" />
  <text x="300" y="75" font-size="12" text-anchor="middle" fill="#222">Protocol Hierarchy</text>
  <text x="300" y="90" font-size="12" text-anchor="middle" fill="#222">(tshark -z io,phs)</text>

  <rect x="420" y="50" width="180" height="50" rx="6" fill="#fdf1e0" stroke="#a86b1f" />
  <text x="510" y="75" font-size="12" text-anchor="middle" fill="#222">Dominant protocol?</text>
  <text x="510" y="90" font-size="12" text-anchor="middle" fill="#222">(decision point)</text>

  <rect x="650" y="10" width="220" height="45" rx="6" fill="#eafaf0" stroke="#1f7a4d" />
  <text x="760" y="37" font-size="12" text-anchor="middle" fill="#222">HTTP branch: Export Objects</text>

  <rect x="650" y="65" width="220" height="45" rx="6" fill="#eafaf0" stroke="#1f7a4d" />
  <text x="760" y="92" font-size="12" text-anchor="middle" fill="#222">Credential branch: Follow Stream</text>

  <rect x="650" y="120" width="220" height="45" rx="6" fill="#eafaf0" stroke="#1f7a4d" />
  <text x="760" y="147" font-size="12" text-anchor="middle" fill="#222">C2 branch: IO Graph + conv</text>

  <rect x="420" y="150" width="180" height="50" rx="6" fill="#fdeaea" stroke="#a83232" />
  <text x="510" y="172" font-size="12" text-anchor="middle" fill="#222">Mixed / flat hierarchy</text>
  <text x="510" y="187" font-size="12" text-anchor="middle" fill="#222">→ sort conv size</text>

  <rect x="420" y="230" width="180" height="50" rx="6" fill="#f0eefb" stroke="#5b3ba8" />
  <text x="510" y="255" font-size="12" text-anchor="middle" fill="#222">Extract / carve payload</text>
  <text x="510" y="270" font-size="12" text-anchor="middle" fill="#222">binwalk / strings / decode</text>

  <line x1="180" y1="75" x2="220" y2="75" stroke="#444" stroke-width="1.5" marker-end="url(#arrow)" />
  <line x1="380" y1="75" x2="420" y2="75" stroke="#444" stroke-width="1.5" marker-end="url(#arrow)" />
  <line x1="600" y1="65" x2="650" y2="35" stroke="#444" stroke-width="1.5" marker-end="url(#arrow)" />
  <line x1="600" y1="75" x2="650" y2="88" stroke="#444" stroke-width="1.5" marker-end="url(#arrow)" />
  <line x1="600" y1="90" x2="650" y2="140" stroke="#444" stroke-width="1.5" marker-end="url(#arrow)" />
  <line x1="510" y1="100" x2="510" y2="150" stroke="#444" stroke-width="1.5" marker-end="url(#arrow)" />
  <line x1="760" y1="55" x2="600" y2="235" stroke="#999" stroke-width="1" stroke-dasharray="3,3" marker-end="url(#arrow)" />
  <line x1="760" y1="110" x2="600" y2="245" stroke="#999" stroke-width="1" stroke-dasharray="3,3" marker-end="url(#arrow)" />
  <line x1="760" y1="165" x2="600" y2="255" stroke="#999" stroke-width="1" stroke-dasharray="3,3" marker-end="url(#arrow)" />
  <line x1="510" y1="200" x2="510" y2="230" stroke="#444" stroke-width="1.5" marker-end="url(#arrow)" />
</svg>

### Related Topics

- Network Traffic Analysis — Credential Extraction from Cleartext Protocols (FTP, Telnet, HTTP Basic Auth)
- Network Traffic Analysis — C2 Beacon Analysis and Periodicity Detection
- Network Traffic Analysis — DNS Tunneling and Exfiltration Detection
- Network Traffic Analysis — TLS Decryption with Key Log Files
- Forensics — File Carving from Extracted Network Objects