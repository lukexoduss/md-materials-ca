## Table of Contents: CTF 05 — Network Traffic Analysis

### Pretraining: Lab, Bytes, Python, and Triage Rules

- Pinned capture lab and tool roles
- Reading bytes: hex, ASCII, magic numbers, base64
- Producing Python that handles bytes
- CTF mechanics: flag format, triage, timeboxing

### Capture Anatomy and the Five-Minute Triage

- What a pcap/pcapng file records
- One frame as nested header bytes
- Three-table triage: protocol hierarchy, conversations, endpoints
- Timed drill: triage one-liner from memory

### Filters Are the Speed: Display Filters, BPF, and Field Extraction

- Display filter grammar
- BPF capture filters are a different language
- Field extraction and stack-counting pipelines
- Timed drill: write the filter and extractor from memory

### Streams: Identity, Reassembly, and Finding the Interesting One

- TCP stream identity and handshake flags
- Reassembly and following a stream
- Ranking streams: UDP flows, asymmetry, first bytes
- Timed drill: find the stream, follow it, decode it

### Cleartext Protocols: Objects, Files, and Credentials

- HTTP in captures and object export
- Carving and verifying files from streams
- FTP, Telnet, and mail credentials
- Timed drill: export, carve, verify

### Encrypted Traffic: Decrypt with Keys, Reason from Metadata

- What a TLS handshake exposes on the wire
- Decrypting with a key log or an RSA private key
- Metadata-only analysis when no key exists
- Timed drill: decrypt and extract

### Hidden Channels and Layered Encodings

- Header-field covert channels (ports, TTL, IP ID)
- ICMP payload channels
- DNS tunnelling and exfiltration
- Peeling encodings by recognition
- Timed drill: spot the channel and decode it

### Scripting the Extraction So It Is Repeatable

- tshark as a stable shell pipeline
- Scapy parsing with layer guards
- Reassembling a stream in code
- Repeatable extractor structure: inputs, outputs, assertions
- Timed drill: rebuild an extractor from a blank file

### Capstone: Cold Captures Under the Clock

- Signature-to-technique decision table
- Cold drill A: stream-based extraction
- Cold drill B: encrypted or covert channel
- Post-mortem: failed paths and the filter sheet rebuilt from memory
