## Table of Contents: CTF 01 — Bytes, Encodings & File Formats

### Lab, Bytes & Tools (Pretraining)

- Lab and CTF Mechanics: Pinned Container, Flag Oracle, Timebox
- Hex, Binary, ASCII and the xxd Layout
- Bytes in Python: bytes vs str, Indexing, Shift and Mask
- Multi-Byte Integers: Endianness and struct
- Shell Inspection Toolkit: file, xxd, strings, head/tail, dd

### Triage: What Is This Blob?

- Magic Numbers and Signature Tables
- Byte Histograms and Entropy: Text, Compressed, Random
- The 3-Minute Triage, Version 1: Head, Strings, Entropy, Tail

### Printable Encodings: Bytes in Disguise

- Hex and Percent-Encoding as Transport
- Base64: Six-Bit Regrouping, Padding, Alphabet Variants
- Base32 and Fingerprinting Across Bases
- Keyless vs Keyed: ROT13 and Single-Byte XOR

### Compression and Archives: Peeling Containers

- Compression as Redundancy Removal: RLE and LZ77 by Hand
- gzip Anatomy: Header, DEFLATE Body, CRC32 and ISIZE Trailer
- zlib, bz2, xz, zstd and Raw DEFLATE: Telling Frames Apart
- Archives vs Compressors: tar, ar and Outermost-First Peeling

### Reading Structure: Chunks, Directories and Markers

- PNG Chunk Walking: Length, Type, Data, CRC
- ZIP: Reading From the End
- JPEG Markers and Trailing Data
- Embedded Data and Polyglots: Carving by Signature

### Repair: Mislabelled, Corrupt and Truncated Files

- Minimal-Edit Header Repair and Validation Loop
- Checksum as Oracle: Recovering a Tampered Field
- Truncation and Streaming Recovery
- Resync on Damaged Chunk Tables

### Chains and Timed Integration

- The Peel Loop: Identify, Decode, Re-Identify
- Ambiguity, Order and Backtracking
- Tools as Verifiers: CyberChef Magic Audit
- Timed Triage Drill, Version 2
- Unaided End-to-End Transfer
