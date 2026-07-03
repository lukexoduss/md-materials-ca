## Decoding Custom and Unknown Protocols

### Underlying Concept

Standard protocol dissectors (Wireshark's built-in parsers for HTTP, DNS, TCP, etc.) work because they know the exact byte layout a protocol follows — field offsets, lengths, and encodings are all predefined by a specification. A "custom" or "unknown" protocol in a CTF context is traffic that does not match any dissector Wireshark ships with by default: it might be a challenge author's invented protocol, an obscure or proprietary real-world protocol, or a standard protocol running on a non-standard port that Wireshark fails to auto-detect.

Reverse-engineering such traffic means manually inferring the byte-level structure — field boundaries, lengths, types, and semantics — purely from observed patterns across multiple packets, without a specification to reference. This is fundamentally a pattern-recognition and hypothesis-testing exercise: propose a structure, check it against multiple packets, and refine when it breaks.

### How to Recognize the Challenge

Indicators in a packet capture:

- Wireshark labels the traffic simply as `TCP` or `UDP` in the protocol column, with `Data` as the only parsed layer, despite the traffic clearly having internal structure (consistent packet sizes, repeating byte patterns, non-random-looking segments).
- Traffic on a non-standard or unusual port number that doesn't map to any well-known service.
- Challenge or file naming hints: "custom protocol," "reverse the protocol," "mystery traffic," "unknown binary protocol."
- Packets that are structurally consistent in length or have a fixed-size header segment followed by variable-length data — a classic protocol design pattern (fixed header + variable payload) even without knowing the specific field meanings.
- Provided alongside a binary (client or server implementing the protocol) in binary exploitation or reverse engineering categories — the pcap and binary together are meant to be cross-referenced, with the binary's parsing logic revealing the protocol structure.

### Tools and Techniques

**Initial triage in Wireshark**

Apply a basic filter to isolate the traffic and inspect raw bytes:

```
tcp.port == <observed_port>
```

Right-click a packet → **Follow → TCP Stream** (or UDP Stream) to see the full byte sequence of a conversation in one view, in both hex and ASCII. This is often the fastest way to spot repeating structural patterns, since Wireshark's stream view lays out client and server bytes distinctly (commonly color-coded, e.g., red for one direction, blue for the other).

**Hex-level pattern analysis**

Export the raw payload bytes and compare multiple packets side by side:

```
tshark -r capture.pcap -Y "tcp.port == <port>" -T fields -e data.data
```

- `-Y "tcp.port == <port>"` filters to the specific conversation.
- `-T fields -e data.data` extracts just the raw hex payload of each matching packet, one per line, which makes it easier to diff packets against each other in a text editor or script than scrolling through Wireshark's GUI packet-by-packet.

Comparing multiple packets side by side (e.g., in a spreadsheet or with a simple script) helps identify:

- Fixed-position bytes that don't change (likely a magic number, version field, or protocol identifier).
- Bytes that increment consistently (likely a sequence number or counter).
- Bytes whose value correlates with the total packet or payload length (likely a length field).
- Segments that vary freely with no obvious pattern (likely the actual data/content field).

**Scripted structural hypothesis testing**

```python
from scapy.all import rdpcap, TCP, Raw

packets = rdpcap("capture.pcap")
payloads = []

for pkt in packets:
    if pkt.haslayer(TCP) and pkt.haslayer(Raw):
        payloads.append(bytes(pkt[Raw]))

for p in payloads[:10]:
    print(p.hex())
```

Printing the first several payloads in hex side by side is the manual equivalent of what a protocol analyzer does automatically for known protocols — you are building your own dissector logic by eye.

A common next step, once a hypothesis about a length field is formed, is to test it programmatically:

```python
import struct

for p in payloads:
    if len(p) >= 4:
        declared_len = struct.unpack(">I", p[0:4])[0]  # big-endian 4-byte length, hypothesis
        actual_len = len(p) - 4
        print(f"declared={declared_len}, actual={actual_len}, match={declared_len == actual_len}")
```

- `struct.unpack(">I", p[0:4])` interprets the first 4 bytes of the payload as a big-endian unsigned 32-bit integer — a common encoding choice for length-prefixed protocols, though endianness must be tested (try `"<I"` for little-endian if big-endian doesn't match).
- Comparing `declared_len` against `actual_len` across many packets either confirms or refutes the length-field hypothesis; if it holds consistently across all sampled packets, this is reasonably strong (though not absolute) evidence for that field's role. [Inference] A single consistent match across a small sample does not rule out coincidence, especially with a small number of packets — testing against as many packets as available strengthens confidence but does not constitute proof of the protocol's actual specification.

**Cross-referencing an accompanying binary**

If a client or server binary is provided alongside the pcap, static or dynamic analysis of that binary (using tools such as `Ghidra`, `radare2`, or `gdb`, as covered under reverse engineering) can reveal the actual parsing logic — for example, a function that reads a 4-byte length field followed by a `memcpy` of that length. This is generally the most reliable way to confirm a protocol structure, since it reflects the actual implementation rather than an externally inferred pattern. [Inference] This assumes the binary provided is in fact the genuine implementation used to generate the traffic — a reasonable assumption in most CTF challenge designs, but not something the pcap alone can confirm.

**Building a Wireshark dissector (optional, for repeated analysis)**

For challenges requiring extensive interaction with the same custom protocol, writing a Lua dissector allows Wireshark to parse and display the custom fields natively:

```lua
local custom_proto = Proto("custom", "Custom CTF Protocol")
local f_magic = ProtoField.uint16("custom.magic", "Magic", base.HEX)
local f_length = ProtoField.uint32("custom.length", "Length", base.DEC)
custom_proto.fields = {f_magic, f_length}

function custom_proto.dissector(buffer, pinfo, tree)
    pinfo.cols.protocol = "CUSTOM"
    local subtree = tree:add(custom_proto, buffer(), "Custom Protocol Data")
    subtree:add(f_magic, buffer(0,2))
    subtree:add(f_length, buffer(2,4))
end

DissectorTable.get("tcp.port"):add(<port>, custom_proto)
```

This is typically only worth the time investment if the capture is large or the challenge involves multiple stages requiring repeated protocol inspection — for a single small pcap, manual hex analysis is usually faster. [Inference] This is a general workflow efficiency judgment, not a fixed rule; the actual time tradeoff depends on the specific challenge's packet count and complexity.

### Why It Works at a Low Level

All network protocols, standard or custom, are ultimately just agreed-upon interpretations of byte sequences — there is nothing structurally special about "official" protocols versus an invented one; the difference is purely whether a specification and dissector already exist. Reverse-engineering an unknown protocol is the same cognitive process as reverse-engineering any undocumented binary format: look for structural regularities (fixed headers, magic numbers, length-prefixing, delimiters) that a protocol designer would almost always include for practical reasons — a receiver needs some way to know where one message ends and the next begins, and magic numbers/version fields exist so a parser can quickly reject malformed or mismatched-version input.

This is why length-prefixed framing and magic-number headers are extremely common design patterns even in ad hoc or challenge-specific protocols — they solve the same fundamental problem (message framing over a byte stream) that any protocol designer faces, independent of whether the protocol is "real" or invented for a CTF.

### Worked Example Pattern

```mermaid
flowchart TD
    A[Capture .pcap with unknown protocol] --> B[Follow TCP/UDP Stream in Wireshark]
    B --> C[Export raw payload bytes per packet]
    C --> D[Compare multiple packets side by side]
    D --> E{Fixed bytes at same offset across packets?}
    E -- Yes --> F[Hypothesis: magic number / version field]
    D --> G{Bytes correlate with payload length?}
    G -- Yes --> H[Hypothesis: length-prefix field]
    D --> I{Accompanying binary provided?}
    I -- Yes --> J[Static/dynamic analysis of parsing logic]
    F --> K[Test hypothesis against all available packets]
    H --> K
    J --> K
    K --> L{Hypothesis holds consistently?}
    L -- Yes --> M[Structure confirmed for practical use]
    L -- No --> D
    M --> N[Extract data field per structure]
    N --> O[Decode/decrypt payload for flag]
```

1. Isolate the unknown traffic with a Wireshark filter and use **Follow Stream** to view the full byte sequence.
2. Export raw hex payloads for multiple packets and compare them for fixed-position bytes, incrementing counters, and length correlations.
3. Form a specific hypothesis about field boundaries (e.g., "first 2 bytes are a magic number, next 4 bytes are a big-endian length field").
4. Test the hypothesis programmatically against every available packet, not just one or two.
5. If a binary implementation is provided, cross-reference the hypothesis against the binary's actual parsing code for confirmation.
6. Once structure is confirmed to a workable degree, extract the payload/data field according to that structure and proceed to decode, decrypt, or otherwise interpret it for the flag.
7. Optionally, formalize the structure into a Lua dissector if repeated analysis across a large capture is needed.

### Key Points

- Custom protocol analysis is a hypothesis-driven, iterative process — form a structural guess, test it against multiple packets, refine on failure.
- Fixed-position, unchanging bytes across packets are strong candidates for magic numbers or version identifiers.
- Bytes whose value matches payload length are strong candidates for length-prefix fields — a nearly universal pattern in protocol design for message framing.
- An accompanying binary, when provided, is generally the most reliable source of ground truth for protocol structure, since it reflects actual implementation logic. [Inference] This assumes the provided binary is authentic to the traffic's generation — reasonable in typical CTF design but not verifiable from the pcap alone.
- A single small sample of matching packets is suggestive, not conclusive — testing hypotheses against as many packets as available reduces (but does not eliminate) the risk of a coincidental match. [Inference]
- Writing a full Lua dissector is a time-investment decision specific to challenge size and complexity, not a required step. [Inference]

I do not have access to information confirming which specific challenge design patterns any given CTF will use — the workflow above reflects general protocol-design and reverse-engineering principles, not a guarantee of any particular challenge's actual structure.

### Related Topics

- Writing and debugging custom Wireshark Lua dissectors in depth
- Binary reverse engineering with Ghidra/radare2 for protocol-parsing logic extraction
- Length-prefix and delimiter-based framing patterns across real-world protocols (e.g., comparing to Protobuf, Thrift, or custom game-network protocols)
- Statistical/entropy-based payload classification to distinguish encrypted vs. plaintext custom protocol fields
- Building protocol fuzzers once structure is partially known, to confirm edge-case field behavior