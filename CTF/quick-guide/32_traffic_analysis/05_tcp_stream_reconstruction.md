## TCP Stream Reconstruction

### Underlying Concept

TCP delivers an ordered, reliable byte stream by splitting application data into segments, each tagged with a sequence number indicating its byte offset in the overall stream. Segments can arrive out of order, be retransmitted, or be fragmented at the IP layer before reaching TCP. The receiving TCP stack buffers incoming segments and reassembles them into their original order using these sequence numbers before handing the data up to the application layer. Stream reconstruction, in a forensic or CTF context, means performing this same reassembly process offline against a captured `.pcap` — taking a disordered collection of captured segments and rebuilding the exact byte stream that the two endpoints exchanged.

This is foundational to traffic analysis because almost no application-layer protocol (HTTP, FTP, IRC, custom protocols) is meaningful at the single-packet level. A single TCP segment might contain half of an HTTP header. The full request only exists once segments are reassembled in sequence order.

### What the Challenge Looks Like

- A `.pcap` file where the flag or credential is split across multiple TCP segments.
- A capture with retransmissions, out-of-order arrival, or overlapping segments (sometimes deliberately crafted to break naive tools).
- A custom or non-standard application protocol running over TCP, where Wireshark has no built-in dissector, forcing manual reassembly.
- A file transferred over a raw TCP connection rather than a recognized file-transfer protocol.

### How to Recognize the Challenge

- The task description mentions "conversation," "session," or "exchange" rather than a single packet.
- Wireshark shows many small TCP segments between the same source/destination port pair, none individually containing a full flag.
- The `[TCP segment of a reassembled PDU]` label appears in Wireshark's packet list, indicating Wireshark itself has identified that a higher-layer message spans multiple segments.
- Packet list shows `[TCP Retransmission]`, `[TCP Out-Of-Order]`, or `[TCP Dup ACK]` annotations, meaning the raw capture order does not match the true byte order and naive linear reading of the file will scramble the data.

### Tools and Technique

**Wireshark "Follow Stream":**
`Follow → TCP Stream` selects a packet, identifies its 4-tuple (source IP, source port, destination IP, destination port) plus the TCP stream index Wireshark assigns internally, and reconstructs the payload bytes in true sequence order — automatically discarding retransmitted duplicates and handling out-of-order arrival. It presents both directions of the conversation, color-coded, either combined or filterable to one direction at a time (`Entire conversation`, `client→server`, `server→client` dropdown in the dialog).

**tshark equivalent (scriptable):**
```
tshark -r capture.pcapng -q -z follow,tcp,ascii,3
```
- `-q` suppresses per-packet summary output.
- `-z follow,tcp,ascii,3` invokes the TCP follow statistic, rendering stream index `3` as ASCII text. Replace `ascii` with `hex` for a hex dump, or `raw` for unformatted hex suitable for piping into another tool.
- Stream indices are found via `tshark -r capture.pcapng -T fields -e tcp.stream` or by inspecting `tcp.stream` values in the Wireshark GUI.

**Extracting raw bytes for further processing:**
When the reconstructed stream contains binary data (a file, not text), exporting through the GUI's "Show and save data as: Raw" option, or via:
```
tshark -r capture.pcapng -q -z follow,tcp,raw,3 | xxd -r -p > output.bin
```
- `xxd -r -p` reverses a hex dump back into raw binary, since `follow,tcp,raw` output is hex-encoded text.

**Scapy for manual/custom reassembly:**
When Wireshark's reassembly does not apply cleanly (e.g., a non-standard framing scheme layered on top of TCP), Scapy allows programmatic access to each segment's sequence number and payload:
```python
from scapy.all import *
packets = rdpcap("capture.pcapng")
stream = [p for p in packets if p.haslayer(TCP) and p[TCP].sport == 1337]
stream.sort(key=lambda p: p[TCP].seq)
data = b"".join(bytes(p[TCP].payload) for p in stream)
```
- `rdpcap` loads all packets into memory as a list.
- Filtering by `sport` isolates one direction of one connection; a full bidirectional reconstruction requires tracking both directions' sequence numbers independently, since each direction has its own sequence number space.
- Sorting by `p[TCP].seq` restores true byte order, correcting for capture-order artifacts like retransmissions or out-of-order delivery. [Inference] This basic sort does not by itself deduplicate retransmitted segments with overlapping sequence ranges; a real-world script generally needs additional logic to detect and discard overlapping duplicate payload, though the exact approach depends on the specific capture.

### Why It Works at a Low Level

Each TCP segment header includes a 32-bit sequence number representing the position of the segment's first payload byte within the overall stream (accounting for the initial sequence number established during the three-way handshake). Because this number is absolute and monotonically increasing relative to the connection's start, any tool with access to all segments can restore true order regardless of the order they were captured or transmitted in. Retransmissions are recognized because they carry a sequence number identical to (or overlapping with) a previously seen segment; reassembly logic (in both real TCP stacks and forensic tools) resolves this by keeping only one copy of each byte offset, discarding the duplicate.

### Worked Example

1. Open the `.pcap` in Wireshark. Apply filter `tcp.port == 1337` to isolate a suspicious connection.
2. Right-click any packet in that conversation → `Follow → TCP Stream`.
3. Set the direction dropdown to `Entire conversation` to see both sides interleaved in true chronological/sequence order.
4. If the flag is plaintext, it appears directly in the reconstructed view; search with `Ctrl+F` inside the stream window.
5. If the payload is binary (e.g., a transferred file), switch the "Show data as" dropdown to `Raw`, save it to disk, then run `file output.bin` to identify the file type before further analysis.

### Common Pitfall

A single stream number in `Follow TCP Stream` corresponds to one TCP connection (one 4-tuple), not one port. If a service on the same port handles multiple connections (e.g., repeated client reconnects), each connection gets a separate stream index, and the flag may be in a different stream index than the one first inspected. [Inference] Checking `tcp.stream eq N` for each value of N present in the capture is a reasonable way to avoid missing this, though this is a general troubleshooting suggestion rather than a documented rule.

**Related Topics**
- IP fragmentation and reassembly (Layer 3, distinct from TCP segmentation)
- Extracting files from reconstructed streams (`Export Objects`)
- Handling encrypted streams (TLS) where reconstruction yields ciphertext
- Writing custom Scapy reassembly scripts for non-standard framing protocols
- Detecting and analyzing retransmission-based covert channels
- UDP-based protocols and the absence of built-in reassembly (application-layer responsibility)