## Protocol Identification and Dissection

### Underlying Concept

Network traffic is a layered encoding of data: physical bits become frames (Layer 2), frames carry packets (Layer 3), packets carry segments (Layer 4), and segments carry application data (Layer 7). Each layer has a header with a fixed or semi-fixed structure — magic bytes, length fields, port numbers, flags — that identifies what protocol comes next. Protocol identification is the process of reading these headers to determine what's being transmitted, and dissection is the process of parsing the payload according to that protocol's specification to recover meaningful data.

This matters in CTF traffic analysis because a `.pcap` or `.pcapng` file is just a serialized capture of these layered frames. The challenge is almost always: find the interesting protocol buried among noise (ARP, DNS chatter, TCP handshakes), then extract the payload correctly.

### What the Challenge Looks Like

- A `.pcap` / `.pcapng` file provided as a download.
- Prompt text like "something suspicious happened on this network" or "find the flag hidden in the traffic."
- Sometimes a non-standard port is used deliberately to throw off naive filtering (e.g., HTTP running on port 4444).
- Sometimes multiple protocols are layered or tunneled (e.g., DNS tunneling, ICMP tunneling, protocol-inside-protocol).

### How to Recognize the Protocol

**By port number (Layer 4 heuristic):**
Well-known ports are a strong but not absolute signal — an attacker or challenge author can run any protocol on any port.

| Port | Common Protocol |
|---|---|
| 20/21 | FTP |
| 22 | SSH |
| 23 | Telnet |
| 25 | SMTP |
| 53 | DNS |
| 80 | HTTP |
| 110 | POP3 |
| 143 | IMAP |
| 443 | HTTPS/TLS |
| 3389 | RDP |

[Inference] If traffic on a non-standard port doesn't match the expected protocol for that port, this is often a deliberate obfuscation choice by the challenge author, though the specific intent cannot be confirmed without examining the payload.

**By magic bytes / signature (Layer 7 heuristic):**
Regardless of port, payload content often has a fixed signature at the start:

- `GET `, `POST `, `HTTP/1.1` → HTTP
- `\x16\x03` → TLS handshake record
- `SSH-2.0` → SSH banner
- `220 ` followed by service banner text → FTP/SMTP greeting
- File magic bytes appearing mid-stream (`\x89PNG`, `PK\x03\x04`, `%PDF`) → a file being transferred over an arbitrary protocol

### Tools and Technique

**Wireshark (GUI dissection):**
- Wireshark ships with dissectors for hundreds of protocols and applies them automatically based on port heuristics and payload heuristics combined.
- `Analyze → Decode As` lets you manually force a dissector onto traffic on a non-standard port — critical when the automatic heuristic guesses wrong.
- Display filter examples:
  - `http` — shows only frames Wireshark has dissected as HTTP.
  - `tcp.port == 4444` — shows all TCP traffic on a specific port regardless of protocol.
  - `frame contains "flag"` — raw byte-level search across the whole frame, useful when you don't know the protocol yet.

**tshark (CLI dissection, scriptable):**
```
tshark -r capture.pcapng -Y "http.request" -T fields -e http.host -e http.request.uri
```
- `-r` reads a capture file.
- `-Y` applies a display filter (same syntax as Wireshark).
- `-T fields` changes output format to extract specific fields instead of full packet summaries.
- `-e` specifies which field to extract; can be repeated for multiple columns.

**Protocol statistics for triage:**
```
tshark -r capture.pcapng -q -z io,phs
```
- `-q` suppresses per-packet output.
- `-z io,phs` prints a protocol hierarchy statistics tree, showing what fraction of the capture is each protocol. This is often the fastest way to spot an anomalous protocol (e.g., an unexpected amount of ICMP or DNS traffic suggesting tunneling).

**Stream reassembly:**
- `Follow → TCP Stream` (or `UDP Stream`) in Wireshark reconstructs the full bidirectional payload of a connection as a human-readable blob, undoing TCP segmentation. This is usually the fastest path to recovering an HTTP request/response pair, a file transfer, or a plaintext credential exchange.
- CLI equivalent: `tshark -r capture.pcapng -q -z follow,tcp,ascii,0` where `0` is the stream index.

### Why It Works at a Low Level

TCP is a byte stream, not a message-oriented protocol — it has no concept of "this is one HTTP request." Wireshark's dissectors work by applying protocol-specific state machines and grammars on top of the reassembled byte stream: they know that an HTTP request ends at `\r\n\r\n` (plus `Content-Length` bytes for the body), or that a TLS record has a 5-byte header specifying its own length. Correct dissection depends on correctly reassembling segments in sequence order first (using TCP sequence numbers), which is why "Follow Stream" — not looking at individual packets — is usually the right move for application-layer analysis.

### Worked Example

1. Open capture, run protocol hierarchy stats (`tshark -q -z io,phs`) to see the overall composition. Suppose it shows 40% of traffic is TCP on port 8080 with no default dissector.
2. Right-click a packet on port 8080 → `Decode As` → force HTTP dissector.
3. If it now parses as HTTP, filter `http.request` to list all requests.
4. `Follow → HTTP Stream` on the request that stands out (odd URI, POST with a large body).
5. Inspect the reconstructed stream for a flag, encoded blob, or file signature. If the body starts with `PK\x03\x04`, it's a ZIP — export it via `File → Export Objects → HTTP` and continue analysis with archive tools.

### Common Pitfall

[Inference] A frequent mistake is trusting the port number as ground truth and never attempting `Decode As`, which can cause an entire relevant stream to be miscategorized as "Data" or "Unknown" in Wireshark and skipped over. This is a reasoning-based caution, not a documented statistic.

**Related Topics**
- DNS and ICMP tunneling detection
- Extracting files from HTTP/FTP streams (`Export Objects`)
- TLS traffic analysis and decryption with known session keys
- Analyzing non-TCP/IP protocols (USB, Bluetooth, industrial control protocols in `.pcap`)
- Writing custom tshark/Scapy scripts for automated payload extraction
- Detecting protocol anomalies as an indicator of C2 traffic