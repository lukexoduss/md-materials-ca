# Course Blueprint: CTF 05 — Network Traffic Analysis

- **Expertise Level:** `novice`
- **Learning Goal:** Given an unfamiliar capture, state within 5 minutes what the traffic is and where the interesting stream is, then extract the payload or hidden channel — and script the extraction so it is repeatable.
- **Assumed Prerequisites:** Layered network model (OSI/TCP-IP), Packets vs streams, DNS resolution, TLS as identity plus confidentiality, HTTP request/response, headers, cookies, status codes, Container basics: images, logs, stack-trace triage, CTF 01 completion
- **Detected Pre-Training Gaps:** Pinned, reproducible capture-analysis lab (Debian 12 or Kali container with tshark, tcpdump, scapy) — never operated before, Byte-level literacy: hex, ASCII, magic bytes, base64 — known by name, never read from raw bytes, Writing Python that slices and decodes bytes unaided (syntax-level production, not auditing), Competitive-CTF mechanics: flag format, triage, timeboxing, stop-and-re-triage discipline, Reading a packet as nested header bytes (field offsets inside a frame) — layering is known conceptually, never traced on real bytes

## Learner Baseline

Target Expertise Level: novice
General Background: Computer Science student and software engineer (2-5 years hands-on: async HTTP services, relational schema design and SQL, containerisation/deployment). Broad conceptual map — distributed systems, storage-engine internals, network layering — plus reading-level literacy in economics, accounting, political science, and history. Procedural layer is thin: I can follow and audit expert reasoning, but I cannot write code, derive formulas, or carry a formal proof unaided, because school mathematics and science were studied passively rather than from my own initiative. Treat me as a well-read novice rebuilding production ability from worked examples; do not mistake fluency for mastery. For adversarial security specifically: I have no competitive-CTF history, no debugger or disassembler fluency, and no operated memory model — I can name paging and stack frames but have never traced a return address, found an offset, or written shellcode.
Topic-Specific Background: Assumes the layered networking model (packets vs streams, DNS, TLS purpose) and CTF 01. Assumes no packet-capture, filtering, or protocol-dissection experience.
Preferred Notation: No single preference — choose what the content demands: Python for runnable systems examples, shell transcripts for tooling, pseudocode for algorithms, LaTeX ($...$ / $$...$$) for derivations, SQL for data models. For security units prefer exact commands with observed output over prose.
Known Foundations: Systems vocabulary: CAP, consistency models, quorums, leader election, replication, Storage engine internals: B-tree vs LSM, write-ahead logging, query planning, Async failure handling: backpressure, idempotency, retries, queues, Network layering: packets vs streams, DNS resolution, TLS as identity + confidentiality, Algorithmic complexity intuition; divide-and-conquer; recognising dynamic programming, Relational modelling and SQL semantics: joins, indexes, normalisation, migrations, Containerisation and deployment: images, logs, stack-trace triage, HTTP request/response, cookies, headers, status codes; CRUD app authoring, Reading-level literacy in economics, accounting, political science, and history
Do NOT Assume (teach from scratch if needed): Syntax-level code recall — I audit code but cannot write it unaided; make me produce it, never assume it, Manual derivation of formulas, Algebraic manipulation beyond rearranging a single equation, Calculus as an active tool (limits, derivatives, integrals), Probability and statistics formalism (distributions, estimators, hypothesis tests), Formal proof technique and abstraction hierarchies, Tutorial-style step-following that never requires unaided production, The OS process and memory model as an OPERATED model: stack frames, return addresses, calling conventions, syscalls as executable objects. I can name them; I have never traced or manipulated them. Re-derive from a concrete binary trace before relying on any of it., Assembly or instruction-set fluency of any kind, C-level pointer debugging (gdb, core dumps, `valgrind`), Filesystem, disk-image, or memory-image internals, Command-line forensics/RE tool fluency (Volatility, tshark, Ghidra, pwndbg), Offensive-web methodology (I have built apps, never exploited them), Firmware, MCU, UART/JTAG, or ARM/MIPS exposure, Any competitive-CTF mechanics: jeopardy scoring, flag format, triage, timeboxing, Review by re-reading. A prerequisite is 'refreshed' only when I have re-derived it from a concrete artifact and passed an unassisted production check. Passive re-reading of something I can already follow produces recall fluency, not storage strength.
Domain [Network Traffic Analysis | novice]: known=Layered models (OSI/TCP-IP); packet vs stream; DNS resolution; TLS purpose, No hands-on packet capture, filtering, or protocol dissection (The layering mental model is solid; every packet-level mechanism is new.)

## Prerequisite Flow

```mermaid
flowchart TD
    ch00_it01["ch00.it01: Pinned capture lab and tool roles"]
    ch00_it02["ch00.it02: Reading bytes: hex, ASCII, magic numbers, base64"]
    ch00_it01 --> ch00_it02
    ch00_it03["ch00.it03: Producing Python that handles bytes"]
    ch00_it02 --> ch00_it03
    ch00_it04["ch00.it04: CTF mechanics: flag format, triage, timeboxing"]
    ch00_it01 --> ch00_it04
    ch01_it01["ch01.it01: What a pcap/pcapng file records"]
    ch00_it01 --> ch01_it01
    ch01_it02["ch01.it02: One frame as nested header bytes"]
    ch01_it01 --> ch01_it02
    ch00_it02 --> ch01_it02
    ch01_it03["ch01.it03: Three-table triage: protocol hierarchy, conversations, endpoints"]
    ch01_it02 --> ch01_it03
    ch01_it04["ch01.it04: Timed drill: triage one-liner from memory"]
    ch01_it03 --> ch01_it04
    ch00_it04 --> ch01_it04
    ch02_it01["ch02.it01: Display filter grammar"]
    ch01_it02 --> ch02_it01
    ch02_it02["ch02.it02: BPF capture filters are a different language"]
    ch02_it01 --> ch02_it02
    ch02_it03["ch02.it03: Field extraction and stack-counting pipelines"]
    ch02_it01 --> ch02_it03
    ch00_it03 --> ch02_it03
    ch02_it04["ch02.it04: Timed drill: write the filter and extractor from memory"]
    ch02_it03 --> ch02_it04
    ch03_it01["ch03.it01: TCP stream identity and handshake flags"]
    ch02_it01 --> ch03_it01
    ch03_it02["ch03.it02: Reassembly and following a stream"]
    ch03_it01 --> ch03_it02
    ch02_it03 --> ch03_it02
    ch03_it03["ch03.it03: Ranking streams: UDP flows, asymmetry, first bytes"]
    ch03_it02 --> ch03_it03
    ch01_it03 --> ch03_it03
    ch03_it04["ch03.it04: Timed drill: find the stream, follow it, decode it"]
    ch03_it03 --> ch03_it04
    ch04_it01["ch04.it01: HTTP in captures and object export"]
    ch03_it02 --> ch04_it01
    ch04_it02["ch04.it02: Carving and verifying files from streams"]
    ch04_it01 --> ch04_it02
    ch00_it03 --> ch04_it02
    ch04_it03["ch04.it03: FTP, Telnet, and mail credentials"]
    ch03_it02 --> ch04_it03
    ch00_it02 --> ch04_it03
    ch04_it04["ch04.it04: Timed drill: export, carve, verify"]
    ch04_it02 --> ch04_it04
    ch04_it03 --> ch04_it04
    ch05_it01["ch05.it01: What a TLS handshake exposes on the wire"]
    ch03_it02 --> ch05_it01
    ch05_it02["ch05.it02: Decrypting with a key log or an RSA private key"]
    ch05_it01 --> ch05_it02
    ch02_it03 --> ch05_it02
    ch05_it03["ch05.it03: Metadata-only analysis when no key exists"]
    ch05_it01 --> ch05_it03
    ch01_it03 --> ch05_it03
    ch05_it04["ch05.it04: Timed drill: decrypt and extract"]
    ch05_it02 --> ch05_it04
    ch04_it01 --> ch05_it04
    ch06_it01["ch06.it01: Header-field covert channels (ports, TTL, IP ID)"]
    ch02_it03 --> ch06_it01
    ch03_it03 --> ch06_it01
    ch06_it02["ch06.it02: ICMP payload channels"]
    ch06_it01 --> ch06_it02
    ch02_it01 --> ch06_it02
    ch06_it03["ch06.it03: DNS tunnelling and exfiltration"]
    ch06_it01 --> ch06_it03
    ch02_it03 --> ch06_it03
    ch06_it04["ch06.it04: Peeling encodings by recognition"]
    ch00_it02 --> ch06_it04
    ch03_it02 --> ch06_it04
    ch06_it05["ch06.it05: Timed drill: spot the channel and decode it"]
    ch06_it02 --> ch06_it05
    ch06_it03 --> ch06_it05
    ch06_it04 --> ch06_it05
    ch07_it01["ch07.it01: tshark as a stable shell pipeline"]
    ch02_it03 --> ch07_it01
    ch00_it03 --> ch07_it01
    ch07_it02["ch07.it02: Scapy parsing with layer guards"]
    ch07_it01 --> ch07_it02
    ch01_it02 --> ch07_it02
    ch07_it03["ch07.it03: Reassembling a stream in code"]
    ch07_it02 --> ch07_it03
    ch03_it01 --> ch07_it03
    ch03_it02 --> ch07_it03
    ch07_it04["ch07.it04: Repeatable extractor structure: inputs, outputs, assertions"]
    ch07_it03 --> ch07_it04
    ch04_it02 --> ch07_it04
    ch07_it05["ch07.it05: Timed drill: rebuild an extractor from a blank file"]
    ch07_it04 --> ch07_it05
    ch08_it01["ch08.it01: Signature-to-technique decision table"]
    ch04_it04 --> ch08_it01
    ch05_it04 --> ch08_it01
    ch06_it05 --> ch08_it01
    ch08_it02["ch08.it02: Cold drill A: stream-based extraction"]
    ch08_it01 --> ch08_it02
    ch07_it04 --> ch08_it02
    ch08_it03["ch08.it03: Cold drill B: encrypted or covert channel"]
    ch08_it01 --> ch08_it03
    ch07_it04 --> ch08_it03
    ch08_it04["ch08.it04: Post-mortem: failed paths and the filter sheet rebuilt from memory"]
    ch08_it02 --> ch08_it04
    ch08_it03 --> ch08_it04
```

## Chapter 0: Pretraining: Lab, Bytes, Python, and Triage Rules *(Pre-Training)*

Build the pinned lab and the byte-level and scripting floor that every later chapter silently relies on.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch00.it01` | Pinned capture lab and tool roles | `procedural` | Pinned Debian/Kali capture lab, Roles of capinfos, tcpdump, and tshark, Hash-then-analyse (treat pcaps as read-only evidence) | Container basics: images, logs, stack-trace triage | Wrong hypothesis: 'tshark prints nothing, so the capture is empty'. Killed by capinfos showing a non-zero packet count, which means the filter or the file path is wrong.; A pcap can be edited in place while analysing it; the original must stay immutable and hashed. |
| `ch00.it02` | Reading bytes: hex, ASCII, magic numbers, base64 | `mixed` | Byte vs character vs hex digit, Printable ASCII and file magic bytes, Base64 and hex as transport encodings | ch00.it01 | Wrong hypothesis: 'base64 is encryption'. Killed by decoding it with no key.; One hex digit is one byte; it is half a byte. |
| `ch00.it03` | Producing Python that handles bytes | `procedural` | bytes indexing and slicing, bytes.fromhex, base64.b64decode, and struct.unpack, Binary file I/O | ch00.it02 | Wrong hypothesis: 'indexing a bytes object returns a one-byte string'. Killed by running type(b'A'[0]), which gives int.; Opening a file in text mode is harmless for binary data. |
| `ch00.it04` | CTF mechanics: flag format, triage, timeboxing | `mixed` | Flag format and validating a candidate before submitting, Triage then timebox, Written stop-and-re-triage trigger | ch00.it01, CTF 01 completion | Wrong hypothesis: 'more time on one challenge always converges'. Killed by a timebox log showing no new artifacts after 20 min.; A string that looks like a flag is a flag; the format and any checksum must be validated. |

## Chapter 1: Capture Anatomy and the Five-Minute Triage

Know what a capture file contains and which three statistics tell you where to look first.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch01.it01` | What a pcap/pcapng file records | `conceptual` | pcap vs pcapng container, Link-layer type and per-packet timestamp, Captured length vs original length (snaplen truncation) | ch00.it01, Packets vs streams | Wrong hypothesis: 'every packet in the file is a full on-the-wire packet'. Killed by capinfos showing a snaplen smaller than the packet sizes.; pcap and pcapng are interchangeable without loss; pcapng can carry comments and multiple interfaces. |
| `ch01.it02` | One frame as nested header bytes | `mixed` | Frame dissection tree (Ethernet > IP > TCP/UDP > app), Field name vs byte range, tshark -V and -x as the ground truth for a frame | ch01.it01, ch00.it02, Layered network model (OSI/TCP-IP) | Wrong hypothesis: 'the Protocol column states what the traffic really is'. Killed by one HTTP flow on a non-80 port shown as unknown TCP.; Headers have fixed sizes for every layer; IP and TCP headers carry length fields. |
| `ch01.it03` | Three-table triage: protocol hierarchy, conversations, endpoints | `procedural` | Protocol hierarchy (-z io,phs), Conversation table (-z conv,tcp / conv,udp), Outlier heuristics: rare protocol, bytes, duration | ch01.it02 | Wrong hypothesis: 'the largest conversation is the interesting one'. Killed by a small, long-lived or odd-port conversation holding the payload.; Statistics tables show content; they only show shape. |
| `ch01.it04` | Timed drill: triage one-liner from memory | `procedural` | Triage command sequence recalled unaided, Written one-sentence verdict: what it is, where to look | ch01.it03, ch00.it04 | Wrong hypothesis: 'I remember the commands, so I can skip the drill'. Killed by the first timed run, where a command flag is missing.; Triage must be exhaustive; it must be fast and falsifiable. |

## Chapter 2: Filters Are the Speed: Display Filters, BPF, and Field Extraction

Replace scrolling with precise filters and field-extraction pipelines.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch02.it01` | Display filter grammar | `procedural` | Field comparison and boolean operators, Field existence vs value test, String operators: contains, matches | ch01.it02 | Wrong hypothesis: 'ip.addr != X excludes X'. Killed by the output still showing X (since it matches if either address differs); !(ip.addr == X) is the fix.; 'contains' is case-insensitive; it is not. |
| `ch02.it02` | BPF capture filters are a different language | `conceptual` | BPF primitives (host, port, proto), Capture-time vs display-time filtering, Why BPF cannot see application fields | ch02.it01 | Wrong hypothesis: 'the same filter string works in tcpdump and Wireshark'. Killed by the syntax error on 'ip.src == 1.2.3.4' in tcpdump.; Filtering a file deletes the other packets; the original is untouched. |
| `ch02.it03` | Field extraction and stack-counting pipelines | `procedural` | tshark -T fields -e with -E separators, sort | uniq -c as stack counting, Rare value as signal | ch02.it01, ch00.it03 | Wrong hypothesis: 'the most frequent value is the interesting one'. Killed by the sorted tail revealing the odd value.; tshark -e prints the field for every packet; it prints blanks when the field is absent. |
| `ch02.it04` | Timed drill: write the filter and extractor from memory | `procedural` | Unaided filter composition under a clock, Verification of a filter by hit count | ch02.it03 | Wrong hypothesis: 'grepping the whole pcap for the flag prefix always works'. Killed by an encoded or split flag.; A filter that returns packets is a filter that is right; it must be verified against the question. |

## Chapter 3: Streams: Identity, Reassembly, and Finding the Interesting One

Turn a pile of packets into ordered per-conversation byte streams and rank them.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch03.it01` | TCP stream identity and handshake flags | `conceptual` | 4-tuple and tcp.stream index, SYN, SYN-ACK, ACK, FIN, RST, Sequence numbers as byte offsets, Relative vs raw sequence numbers | ch02.it01, Packets vs streams | Wrong hypothesis: 'one TCP connection equals one 4-tuple forever'. Killed by a reused 4-tuple with a new SYN.; Sequence numbers count packets; they count bytes. |
| `ch03.it02` | Reassembly and following a stream | `procedural` | Segment reassembly, tshark -z follow,tcp,ascii,N, Retransmission, duplicates, and out-of-order flags | ch03.it01, ch02.it03 | Wrong hypothesis: 'one packet is one message'. Killed by a string split across two segments, which a per-packet grep misses.; Follow Stream output is the original bytes; ASCII view can lose non-printable data, so use raw. |
| `ch03.it03` | Ranking streams: UDP flows, asymmetry, first bytes | `mixed` | Stream ranking by bytes, duration, and direction asymmetry, UDP pseudo-streams (udp.stream), First-bytes check | ch03.it02, ch01.it03 | Wrong hypothesis: 'UDP has no streams so there is nothing to follow'. Killed by udp.stream indexing and a Follow UDP Stream view.; The interesting stream is always TCP. |
| `ch03.it04` | Timed drill: find the stream, follow it, decode it | `procedural` | Triage-to-extraction handoff, Unaided follow-stream command | ch03.it03 | Wrong hypothesis: 'following the first stream is a fair sample'. Killed by the target living in a later stream index.; Ranking is only for large captures; it is also a way to justify a hypothesis. |

## Chapter 4: Cleartext Protocols: Objects, Files, and Credentials

Pull files and credentials out of HTTP, FTP, Telnet, and mail protocols and verify what was carved.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch04.it01` | HTTP in captures and object export | `procedural` | Request/response pairing, Content-Type, Content-Length, chunked, gzip, tshark --export-objects http | ch03.it02, HTTP request/response, headers, cookies, status codes | Wrong hypothesis: 'the response body is the file'. Killed by a gzip or chunked body whose magic bytes do not match.; HTTP is stateless so each request can be analysed alone; cookies and sessions link requests. |
| `ch04.it02` | Carving and verifying files from streams | `procedural` | Header/body boundary (CRLF CRLF), Magic-byte validation with file, Integrity check by hash or format parse | ch04.it01, ch00.it03 | Wrong hypothesis: 'the file starts at byte 0 of the stream'. Killed by the HTTP headers preceding the magic bytes.; A file that opens must be complete; truncated images may still render. |
| `ch04.it03` | FTP, Telnet, and mail credentials | `mixed` | FTP control vs data channel (PASV port), Telnet as per-keystroke packets, Base64-encoded SMTP/POP3 auth | ch03.it02, ch00.it02 | Wrong hypothesis: 'FTP sends the file over port 21'. Killed by the PASV reply naming a different port.; Telnet text appears as whole lines in the packet list; keystrokes are often one packet each. |
| `ch04.it04` | Timed drill: export, carve, verify | `procedural` | Unaided export command, Verification step written before submitting | ch04.it02, ch04.it03 | Wrong hypothesis: 'no HTTP objects means no files'. Killed by files transferred over another protocol or inside a tunnel.; Exporting is enough; the file must be validated. |

## Chapter 5: Encrypted Traffic: Decrypt with Keys, Reason from Metadata

Decide between decrypting with supplied key material and extracting what encrypted traffic still reveals.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch05.it01` | What a TLS handshake exposes on the wire | `conceptual` | ClientHello, ServerHello, Certificate records, SNI and certificate subject, Visible metadata: sizes and timing | ch03.it02, TLS as identity plus confidentiality | Wrong hypothesis: 'encrypted traffic reveals nothing'. Killed by SNI, certificate fields, and packet sizes read from the capture.; TLS 1.3 hides SNI by default; it is usually still visible in the ClientHello unless ECH is used. |
| `ch05.it02` | Decrypting with a key log or an RSA private key | `procedural` | SSLKEYLOGFILE and tls.keylog_file, RSA private key decryption and its non-PFS limit, Verifying that decryption worked | ch05.it01, ch02.it03 | Wrong hypothesis: 'the server's private key decrypts any TLS capture'. Killed by an ECDHE suite where the RSA key produces nothing.; A wrong key produces garbled output; usually it produces no application data at all. |
| `ch05.it03` | Metadata-only analysis when no key exists | `mixed` | Certificate fields as identity evidence, Per-flow size pattern, Inter-arrival regularity (beacon-like timing) | ch05.it01, ch01.it03 | Wrong hypothesis: 'a regular interval proves malware'. Killed by a legitimate periodic update check showing the same timing.; Certificate trust equals traffic safety; a valid certificate says nothing about the payload. |
| `ch05.it04` | Timed drill: decrypt and extract | `procedural` | Decryption options on the command line, Decrypted-object export | ch05.it02, ch04.it01 | Wrong hypothesis: 'GUI preferences persist into tshark'. Killed by the command-line run producing no decrypted data without -o.; Decryption either fully works or fails; partial decryption occurs when the capture misses the handshake. |

## Chapter 6: Hidden Channels and Layered Encodings

Recognise data hidden in header fields, ICMP, and DNS, and peel encodings by recognition.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch06.it01` | Header-field covert channels (ports, TTL, IP ID) | `mixed` | Header field as a data carrier, Anomaly signature: varying value where the protocol expects a constant, Reconstruction in packet order | ch02.it03, ch03.it03 | Wrong hypothesis: 'hidden data lives in the payload'. Killed by empty or meaningless payloads while a header field varies.; Packet order in a capture is the data order; verify with timestamps or seq values. |
| `ch06.it02` | ICMP payload channels | `mixed` | Echo request/reply data field, Normal ping payload pattern vs anomaly, Size and content as the signal | ch06.it01, ch02.it01 | Wrong hypothesis: 'ICMP carries no data so it is ignorable'. Killed by echo payloads containing varying bytes.; Each ICMP packet in a flow carries a unique message; replies often mirror the request. |
| `ch06.it03` | DNS tunnelling and exfiltration | `mixed` | Long or high-entropy query labels, Many unique subdomains under one parent domain, TXT/NULL record payloads and label decoding | ch06.it01, ch02.it03, DNS resolution | Wrong hypothesis: 'the domain with the most queries is the channel'. Killed by decoy domains being queried more often than the carrier.; DNS is only name resolution; any label or record can carry data. |
| `ch06.it04` | Peeling encodings by recognition | `mixed` | Alphabet and length fingerprints (hex, base32, base64), ROT13 and single-byte XOR as lightweight obfuscation, Layer-by-layer decode with a stop condition | ch00.it02, ch03.it02 | Wrong hypothesis: 'any blob of letters is base64'. Killed by a decode that yields non-printable bytes, while a ROT13 shift yields readable text.; Decoding once always finishes the job; nested layers are common. |
| `ch06.it05` | Timed drill: spot the channel and decode it | `procedural` | Channel-type identification from tables, Unaided filter and decode pipeline | ch06.it02, ch06.it03, ch06.it04 | Wrong hypothesis: 'it is always DNS or payload'. Killed by a header-field channel in the second drill capture.; Having seen each channel once means recognising it again; recognition is trained by cold captures. |

## Chapter 7: Scripting the Extraction So It Is Repeatable

Turn a manual extraction into a script that reproduces the result from the pcap alone.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch07.it01` | tshark as a stable shell pipeline | `procedural` | -Y with -T fields -e as a deterministic output, Separator and quoting options, Python subprocess wrapper around tshark | ch02.it03, ch00.it03 | Wrong hypothesis: 'a successful run means the pipeline is repeatable'. Killed by a second run on a different pcap breaking on a missing field.; Shell one-liners are scripts; they need inputs, outputs, and checks. |
| `ch07.it02` | Scapy parsing with layer guards | `procedural` | PcapReader streaming vs rdpcap loading, Layer access (pkt[UDP].sport) and presence tests, Handling malformed or missing layers | ch07.it01, ch01.it02 | Wrong hypothesis: 'every packet has a UDP layer'. Killed by an IndexError on the first non-UDP packet.; rdpcap is fine for any file size; large files exhaust memory. |
| `ch07.it03` | Reassembling a stream in code | `procedural` | Order by sequence number, not capture order, Drop retransmissions and duplicates, Separate directions | ch07.it02, ch03.it01, ch03.it02 | Wrong hypothesis: 'concatenating payloads in capture order reproduces the stream'. Killed by a hash mismatch caused by a retransmission.; Relative sequence numbers appear in the raw packet; the raw value is absolute. |
| `ch07.it04` | Repeatable extractor structure: inputs, outputs, assertions | `procedural` | CLI contract: pcap in, artifact and hash out, Assertions on expected formats, Test on two captures, not one | ch07.it03, ch04.it02 | Wrong hypothesis: 'it printed the right thing once, so it is done'. Killed by the same script failing on a second capture.; Hard-coded stream numbers are fine; derive them from the data. |
| `ch07.it05` | Timed drill: rebuild an extractor from a blank file | `procedural` | Unaided script production under a clock, Self-check against a known hash | ch07.it04 | Wrong hypothesis: 'I can reuse yesterday's script, so I can write it'. Killed by a blank-file run where syntax recall fails.; Understanding the algorithm equals being able to type it; production must be practised. |

## Chapter 8: Capstone: Cold Captures Under the Clock

Integrate triage, filtering, stream selection, extraction, and scripting on unseen retired captures with explicit stop conditions.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch08.it01` | Signature-to-technique decision table | `conceptual` | Artifact signature to technique mapping, Cheapest-test-first ordering, Branch exits to other chapters | ch04.it04, ch05.it04, ch06.it05 | Wrong hypothesis: 'the technique list is a checklist run top to bottom'. Killed by an early signature that skips most of it.; A table built by re-reading is storage; only a table rebuilt from production persists. |
| `ch08.it02` | Cold drill A: stream-based extraction | `procedural` | Five-minute verdict on an unseen pcap, Extraction then script | ch08.it01, ch07.it04 | Wrong hypothesis: 'the first plausible stream is the answer'. Killed by an extracted file that fails validation.; A manual extraction is the finish line; the script is part of the goal. |
| `ch08.it03` | Cold drill B: encrypted or covert channel | `procedural` | Channel-type decision on a cold pcap, Scripted recovery of a covert channel | ch08.it01, ch07.it04 | Wrong hypothesis: 'encrypted means no solution here'. Killed by a supplied key log or a covert channel in headers.; Covert channels are always in DNS; field and ICMP channels occur as well. |
| `ch08.it04` | Post-mortem: failed paths and the filter sheet rebuilt from memory | `mixed` | Failed-path log: hypothesis, killing evidence, correction, Spaced re-production of filters and scripts | ch08.it02, ch08.it03 | Wrong hypothesis: 'rereading my notes refreshes the skill'. Killed by entries failing on a fresh unaided run.; Failures are only a cost; logged failed paths shorten future triage. |
