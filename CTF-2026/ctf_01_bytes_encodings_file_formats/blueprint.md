# Course Blueprint: CTF 01 — Bytes, Encodings & File Formats

- **Expertise Level:** `novice`
- **Learning Goal:** Given an unknown blob, determine its true type and structure within 3 minutes using only byte-level inspection, unwind an arbitrary chain of encodings and compressions, and repair a truncated or mislabelled file well enough to extract its payload — unaided, no recipe lookup.
- **Assumed Prerequisites:** Bytes are 8-bit values; a file's type is independent of its extension, Layered encapsulation (header + payload) from network layering, used as the anchor for container formats, Containers: running a pinned image, mounting a volume, reading logs, Basic shell navigation: cd, ls, pipes, redirection, Reading and auditing short Python (writing it unaided is taught inside the units, never assumed), Brute-force cost estimation via algorithmic-complexity intuition (256 vs 65,536 candidates), HTTP header literacy (Base64 inside Authorization: Basic) as a familiar anchor for encodings
- **Detected Pre-Training Gaps:** Competitive-CTF mechanics: flag format as a termination oracle, jeopardy scoring, timeboxing, retired-challenge-only rule, Pinned reproducible lab container (Debian/Kali) with recorded package versions, Hexadecimal/binary notation, the ASCII table, and reading an xxd dump (offset / hex / ASCII columns), Byte-level Python: bytes vs str, indexing yields int, bytes.fromhex, slicing, bytearray, shift and mask, Multi-byte integers: endianness and struct.unpack with fixed-offset fields, Shell inspection toolkit: file, xxd, strings, head/tail, dd, cmp, wc

## Learner Baseline

Target Expertise Level: novice
General Background: Computer Science student and software engineer (2-5 years hands-on: async HTTP services, relational schema design and SQL, containerisation/deployment). Broad conceptual map — distributed systems, storage-engine internals, network layering — plus reading-level literacy in economics, accounting, political science, and history. Procedural layer is thin: I can follow and audit expert reasoning, but I cannot write code, derive formulas, or carry a formal proof unaided, because school mathematics and science were studied passively rather than from my own initiative. Treat me as a well-read novice rebuilding production ability from worked examples; do not mistake fluency for mastery. For adversarial security specifically: I have no competitive-CTF history, no debugger or disassembler fluency, and no operated memory model — I can name paging and stack frames but have never traced a return address, found an offset, or written shellcode.
Topic-Specific Background: Assumes nothing from other CTF topics; this is the arc's substrate. The learner knows bytes are 8-bit and that extensions lie, and nothing further.
Preferred Notation: No single preference — choose what the content demands: Python for runnable systems examples, shell transcripts for tooling, pseudocode for algorithms, LaTeX ($...$ / $$...$$) for derivations, SQL for data models. For security units prefer exact commands with observed output over prose.
Known Foundations: Systems vocabulary: CAP, consistency models, quorums, leader election, replication, Storage engine internals: B-tree vs LSM, write-ahead logging, query planning, Async failure handling: backpressure, idempotency, retries, queues, Network layering: packets vs streams, DNS resolution, TLS as identity + confidentiality, Algorithmic complexity intuition; divide-and-conquer; recognising dynamic programming, Relational modelling and SQL semantics: joins, indexes, normalisation, migrations, Containerisation and deployment: images, logs, stack-trace triage, HTTP request/response, cookies, headers, status codes; CRUD app authoring, Reading-level literacy in economics, accounting, political science, and history
Do NOT Assume (teach from scratch if needed): Syntax-level code recall — I audit code but cannot write it unaided; make me produce it, never assume it, Manual derivation of formulas, Algebraic manipulation beyond rearranging a single equation, Calculus as an active tool (limits, derivatives, integrals), Probability and statistics formalism (distributions, estimators, hypothesis tests), Formal proof technique and abstraction hierarchies, Tutorial-style step-following that never requires unaided production, The OS process and memory model as an OPERATED model: stack frames, return addresses, calling conventions, syscalls as executable objects. I can name them; I have never traced or manipulated them. Re-derive from a concrete binary trace before relying on any of it., Assembly or instruction-set fluency of any kind, C-level pointer debugging (gdb, core dumps, `valgrind`), Filesystem, disk-image, or memory-image internals, Command-line forensics/RE tool fluency (Volatility, tshark, Ghidra, pwndbg), Offensive-web methodology (I have built apps, never exploited them), Firmware, MCU, UART/JTAG, or ARM/MIPS exposure, Any competitive-CTF mechanics: jeopardy scoring, flag format, triage, timeboxing, Review by re-reading. A prerequisite is 'refreshed' only when I have re-derived it from a concrete artifact and passed an unassisted production check. Passive re-reading of something I can already follow produces recall fluency, not storage strength.
Domain [Byte Encodings | novice]: known=Bytes are 8-bit; files have a type independent of their extension (No hex/encoding intuition, no `struct`, no format-spec familiarity. Build from single bytes.)

## Prerequisite Flow

```mermaid
flowchart TD
    ch00_it01["ch00.it01: Lab and CTF Mechanics: Pinned Container, Flag Oracle, Timebox"]
    ch00_it02["ch00.it02: Hex, Binary, ASCII and the xxd Layout"]
    ch00_it01 --> ch00_it02
    ch00_it03["ch00.it03: Bytes in Python: bytes vs str, Indexing, Shift and Mask"]
    ch00_it02 --> ch00_it03
    ch00_it04["ch00.it04: Multi-Byte Integers: Endianness and struct"]
    ch00_it02 --> ch00_it04
    ch00_it03 --> ch00_it04
    ch00_it05["ch00.it05: Shell Inspection Toolkit: file, xxd, strings, head/tail, dd"]
    ch00_it01 --> ch00_it05
    ch00_it02 --> ch00_it05
    ch01_it01["ch01.it01: Magic Numbers and Signature Tables"]
    ch00_it02 --> ch01_it01
    ch00_it05 --> ch01_it01
    ch01_it02["ch01.it02: Byte Histograms and Entropy: Text, Compressed, Random"]
    ch00_it03 --> ch01_it02
    ch01_it03["ch01.it03: The 3-Minute Triage, Version 1: Head, Strings, Entropy, Tail"]
    ch01_it01 --> ch01_it03
    ch01_it02 --> ch01_it03
    ch02_it01["ch02.it01: Hex and Percent-Encoding as Transport"]
    ch00_it02 --> ch02_it01
    ch00_it03 --> ch02_it01
    ch02_it02["ch02.it02: Base64: Six-Bit Regrouping, Padding, Alphabet Variants"]
    ch02_it01 --> ch02_it02
    ch00_it02 --> ch02_it02
    ch02_it03["ch02.it03: Base32 and Fingerprinting Across Bases"]
    ch02_it02 --> ch02_it03
    ch02_it04["ch02.it04: Keyless vs Keyed: ROT13 and Single-Byte XOR"]
    ch02_it02 --> ch02_it04
    ch01_it02 --> ch02_it04
    ch03_it01["ch03.it01: Compression as Redundancy Removal: RLE and LZ77 by Hand"]
    ch01_it02 --> ch03_it01
    ch00_it03 --> ch03_it01
    ch03_it02["ch03.it02: gzip Anatomy: Header, DEFLATE Body, CRC32 and ISIZE Trailer"]
    ch00_it04 --> ch03_it02
    ch03_it01 --> ch03_it02
    ch01_it01 --> ch03_it02
    ch03_it03["ch03.it03: zlib, bz2, xz, zstd and Raw DEFLATE: Telling Frames Apart"]
    ch03_it02 --> ch03_it03
    ch03_it04["ch03.it04: Archives vs Compressors: tar, ar and Outermost-First Peeling"]
    ch03_it02 --> ch03_it04
    ch03_it03 --> ch03_it04
    ch04_it01["ch04.it01: PNG Chunk Walking: Length, Type, Data, CRC"]
    ch00_it04 --> ch04_it01
    ch01_it01 --> ch04_it01
    ch03_it02 --> ch04_it01
    ch03_it03 --> ch04_it01
    ch04_it02["ch04.it02: ZIP: Reading From the End"]
    ch04_it01 --> ch04_it02
    ch03_it03 --> ch04_it02
    ch04_it03["ch04.it03: JPEG Markers and Trailing Data"]
    ch04_it01 --> ch04_it03
    ch01_it03 --> ch04_it03
    ch04_it04["ch04.it04: Embedded Data and Polyglots: Carving by Signature"]
    ch04_it02 --> ch04_it04
    ch04_it03 --> ch04_it04
    ch01_it03 --> ch04_it04
    ch05_it01["ch05.it01: Minimal-Edit Header Repair and Validation Loop"]
    ch04_it01 --> ch05_it01
    ch01_it01 --> ch05_it01
    ch00_it05 --> ch05_it01
    ch05_it02["ch05.it02: Checksum as Oracle: Recovering a Tampered Field"]
    ch05_it01 --> ch05_it02
    ch05_it03["ch05.it03: Truncation and Streaming Recovery"]
    ch03_it03 --> ch05_it03
    ch04_it02 --> ch05_it03
    ch03_it02 --> ch05_it03
    ch05_it04["ch05.it04: Resync on Damaged Chunk Tables"]
    ch05_it01 --> ch05_it04
    ch04_it01 --> ch05_it04
    ch03_it03 --> ch05_it04
    ch06_it01["ch06.it01: The Peel Loop: Identify, Decode, Re-Identify"]
    ch01_it03 --> ch06_it01
    ch02_it01 --> ch06_it01
    ch02_it02 --> ch06_it01
    ch02_it03 --> ch06_it01
    ch03_it03 --> ch06_it01
    ch03_it04 --> ch06_it01
    ch06_it02["ch06.it02: Ambiguity, Order and Backtracking"]
    ch06_it01 --> ch06_it02
    ch02_it04 --> ch06_it02
    ch06_it03["ch06.it03: Tools as Verifiers: CyberChef Magic Audit"]
    ch06_it01 --> ch06_it03
    ch06_it02 --> ch06_it03
    ch06_it04["ch06.it04: Timed Triage Drill, Version 2"]
    ch01_it03 --> ch06_it04
    ch04_it04 --> ch06_it04
    ch05_it03 --> ch06_it04
    ch06_it02 --> ch06_it04
    ch06_it05["ch06.it05: Unaided End-to-End Transfer"]
    ch06_it04 --> ch06_it05
    ch05_it02 --> ch06_it05
    ch05_it04 --> ch06_it05
    ch06_it03 --> ch06_it05
```

## Chapter 0: Lab, Bytes & Tools (Pretraining) *(Pre-Training)*

Build the minimum operated vocabulary — pinned lab, hex reading, byte-level Python, struct, shell tools — that every later unit assumes you can produce, not just follow.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch00.it01` | Lab and CTF Mechanics: Pinned Container, Flag Oracle, Timebox | `mixed` | Pinned lab container (Debian stable or Kali-rolling, package versions recorded with dpkg -s), Flag-format regex as the stop condition for any decode chain, Jeopardy scoring and timeboxing with a solve log | - | Any readable string at the end of a chain is the flag; More time on a challenge means closer to solving it (sunk-cost) |
| `ch00.it02` | Hex, Binary, ASCII and the xxd Layout | `factual` | One byte = two hex digits (nibbles), ASCII printable range 0x20–0x7e and the common control bytes (0x00, 0x0a, 0x0d), xxd dump anatomy: offset column, hex columns, ASCII gutter | ch00.it01 | The ASCII gutter shows the real characters in the file; Hex is a different kind of data rather than a notation for the same bytes |
| `ch00.it03` | Bytes in Python: bytes vs str, Indexing, Shift and Mask | `procedural` | bytes vs str (b'A' vs 'A'; encode/decode is the boundary), Indexing bytes yields int; slicing yields bytes; bytes.fromhex and .hex(), Shift and mask (>> and &) to extract bit fields | ch00.it02 | A bytes object is just a string with a different prefix; Slicing and indexing on bytes return the same type |
| `ch00.it04` | Multi-Byte Integers: Endianness and struct | `mixed` | Endianness: byte order of a multi-byte integer (big vs little), struct format strings (>I, <H, >4s) and calcsize, Fixed-offset field extraction: offset plus width plus order | ch00.it02, ch00.it03 | Network or file order is always little-endian like the CPU you use; The first byte in the file is the most significant byte |
| `ch00.it05` | Shell Inspection Toolkit: file, xxd, strings, head/tail, dd | `procedural` | file(1) reports guesses from a signature database, not truth, strings and its minimum-length threshold, Slicing by byte offset with head -c, tail -c and dd skip/count | ch00.it01, ch00.it02 | file(1) output is authoritative; strings only works on text files |

## Chapter 1: Triage: What Is This Blob?

Classify an unknown blob in minutes from signatures, byte statistics and its tail before spending any effort decoding.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch01.it01` | Magic Numbers and Signature Tables | `factual` | Magic number: fixed leading bytes that identify a format (PNG 89 50 4E 47 0D 0A 1A 0A, gzip 1F 8B, ZIP 50 4B 03 04), Signature offset: not always 0 (tar's 'ustar' sits at offset 257), Extension vs content: mislabelled files and what file(1) keyed on | ch00.it02, ch00.it05 | Every format puts its magic number at offset 0; A matching magic number proves the whole file is valid |
| `ch01.it02` | Byte Histograms and Entropy: Text, Compressed, Random | `mixed` | Byte-frequency histogram (256 counts), Shannon entropy as bits per byte, 0 to 8, computed by a given formula (use, not derive), Entropy bands: English text roughly 4–5, structured binary lower and spiky, compressed or encrypted near 8 | ch00.it03 | High entropy means encrypted; Low entropy means the file is plaintext |
| `ch01.it03` | The 3-Minute Triage, Version 1: Head, Strings, Entropy, Tail | `procedural` | Fixed triage order: head xxd, strings, entropy, tail, Tail inspection for appended or trailing data, Stop-and-retriage trigger written down before starting | ch01.it01, ch01.it02 | All the interesting content is at the start of a file; Triage means trying the encodings in order until one works |

## Chapter 2: Printable Encodings: Bytes in Disguise

Each text encoding is a regrouping of bits into a printable alphabet; you fingerprint it by alphabet and length, decode once by hand, once by tool, and say which was faster and why.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch02.it01` | Hex and Percent-Encoding as Transport | `mixed` | Hex as a 2-characters-per-byte transport encoding, Alphabet and length fingerprint: [0-9a-fA-F] only, even length, Percent-encoding (%XX) as selective hex | ch00.it02, ch00.it03 | If a decoder runs without error, the input was that encoding; Percent-encoding is a separate scheme unrelated to hex |
| `ch02.it02` | Base64: Six-Bit Regrouping, Padding, Alphabet Variants | `mixed` | Regrouping 3 bytes (24 bits) into 4 six-bit indices, Padding '=' encodes the remainder of input length mod 3, Alphabet variants: standard (+ /) vs URL-safe (- _) | ch02.it01, ch00.it02 | Padding is optional decoration with no information; Base64 is encryption because the output looks scrambled |
| `ch02.it03` | Base32 and Fingerprinting Across Bases | `mixed` | Generalised group width: 5 bits per char, 5 bytes become 8 chars, Base32 alphabet A–Z and 2–7, padded to a multiple of 8 with '=', Fingerprint table: alphabet plus length-mod rule for hex, base32, base64 | ch02.it02 | All base-N encodings pack 6 bits per character; Upper-case-only means rot13 or a cipher |
| `ch02.it04` | Keyless vs Keyed: ROT13 and Single-Byte XOR | `mixed` | Keyless reversible transform (ROT13) vs keyed transform (XOR), Single-byte XOR: 256 candidate keys, exhaustively searchable, Plaintext scoring: printable ratio or a known-header crib (e.g. 89 50 4E 47 for PNG) | ch02.it02, ch01.it02 | Anything that decodes to garbage has the wrong decoding; XOR obfuscation needs the key to be recovered by guessing rather than searched |

## Chapter 3: Compression and Archives: Peeling Containers

Compressors remove redundancy and wrap the result in a recognisable frame; archives bundle files; you peel outermost first and verify with the format's own integrity fields.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch03.it01` | Compression as Redundancy Removal: RLE and LZ77 by Hand | `conceptual` | Redundancy: repeated symbols and repeated substrings, Run-length encoding decoded by hand, LZ77 back-reference as a (length, distance) pair | ch01.it02, ch00.it03 | Compression always makes data smaller; High-entropy compressed data is indistinguishable from random |
| `ch03.it02` | gzip Anatomy: Header, DEFLATE Body, CRC32 and ISIZE Trailer | `procedural` | 10-byte fixed header (1F 8B, CM=08, FLG, MTIME, XFL, OS) per RFC 1952, FLG bits gate optional fields such as the original filename (FNAME), 8-byte trailer: CRC32 of the uncompressed data and ISIZE (length mod 2^32) | ch00.it04, ch03.it01, ch01.it01 | gzip stores the filename in the DEFLATE data; A wrong CRC32 means the file is not gzip |
| `ch03.it03` | zlib, bz2, xz, zstd and Raw DEFLATE: Telling Frames Apart | `mixed` | zlib wrapper: CMF/FLG header (78 01 / 78 9C / 78 DA) and Adler-32 trailer (RFC 1950), Signatures for bz2 (BZh), xz (FD 37 7A 58 5A 00) and zstd (28 B5 2F FD) mapped to Python modules or CLI tools, Raw DEFLATE has no frame and needs wbits=-15 | ch03.it02 | No signature means no compression; zlib, gzip and raw DEFLATE are interchangeable byte-for-byte |
| `ch03.it04` | Archives vs Compressors: tar, ar and Outermost-First Peeling | `mixed` | Archive bundles files, compressor shrinks bytes — they are separate layers (tar.gz is both), tar: 512-byte header blocks with 'ustar' at offset 257, Peel order: identify the outermost layer, remove it, re-identify | ch03.it02, ch03.it03 | tar compresses data; One extraction step always reveals the final payload |

## Chapter 4: Reading Structure: Chunks, Directories and Markers

Binary formats are walkable records — chunk lists, end-anchored directories, marker streams — and your parser must disagree with the file's name, not with its bytes.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch04.it01` | PNG Chunk Walking: Length, Type, Data, CRC | `procedural` | Type-length-value chunk layout: 4-byte big-endian length, 4-byte type, data, 4-byte CRC32 (RFC 2083 / PNG spec), IHDR 13-byte fields: width, height, bit depth, colour type, compression, filter, interlace, CRC32 covers type plus data, not the length | ch00.it04, ch01.it01, ch03.it02, ch03.it03 | The CRC covers the whole chunk including the length; An image viewer failing means the file is not a PNG |
| `ch04.it02` | ZIP: Reading From the End | `mixed` | End-of-central-directory record (50 4B 05 06) anchored near the end of the file, Central directory (50 4B 01 02) vs local file header (50 4B 03 04) duplication, Absolute offsets: prepended or appended bytes shift them but readers locate the EOCD first (PKWARE APPNOTE) | ch04.it01, ch03.it03 | A ZIP is parsed from the front; Extra bytes before the archive make it invalid |
| `ch04.it03` | JPEG Markers and Trailing Data | `mixed` | Marker segments: FF xx plus 2-byte length; SOI (FF D8) and EOI (FF D9) bracket the image, Logical end vs physical end: bytes after EOI are not part of the image, Byte stuffing FF 00 inside entropy-coded scan data | ch04.it01, ch01.it03 | The first FF D9 always ends the image; Anything after the image end is invisible to every tool |
| `ch04.it04` | Embedded Data and Polyglots: Carving by Signature | `procedural` | Signature scan across the whole blob and carving with dd, Start-, end- and offset-anchored parsers: why one file can be two formats (polyglot), Carve boundaries from the format's own length fields, not guessed | ch04.it02, ch04.it03, ch01.it03 | Every signature hit is an embedded file; A file can only be one format |

## Chapter 5: Repair: Mislabelled, Corrupt and Truncated Files

Repair is minimal edits validated by a parser, with checksums as oracles and streaming decoders recovering what survived.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch05.it01` | Minimal-Edit Header Repair and Validation Loop | `procedural` | Minimal-edit principle: change the fewest bytes that make the parser accept the file, In-place patching (dd conv=notrunc or a Python bytearray), Validate-by-parser loop: patch, run file and your chunk walker, repeat | ch04.it01, ch01.it01, ch00.it05 | Fixing the extension fixes the file; Repair means rewriting the file, not editing a few bytes |
| `ch05.it02` | Checksum as Oracle: Recovering a Tampered Field | `procedural` | Checksum-gated field: a CRC that no longer matches pinpoints a changed field, Brute-force over a small domain (e.g. PNG IHDR height) until CRC32 matches, Recompute with zlib.crc32 over type plus data and compare | ch05.it01 | A CRC mismatch means the file is unrecoverable; CRC32 can only detect damage, never help repair it |
| `ch05.it03` | Truncation and Streaming Recovery | `mixed` | Streaming decompress (zlib.decompressobj) yields the prefix before the break, Missing gzip trailer does not mean missing data, ZIP with no EOCD: rebuild by scanning local file headers | ch03.it03, ch04.it02, ch03.it02 | A decompression error means no output is recoverable; ZIP needs the central directory to extract anything |
| `ch05.it04` | Resync on Damaged Chunk Tables | `procedural` | Tag resync: search forward for the next known chunk type (IDAT, IEND), Concatenated IDAT payloads form one zlib stream, Length-field sanity checks against remaining file size | ch05.it01, ch04.it01, ch03.it03 | A chunk-length field is always trustworthy; Each IDAT chunk is a separate compressed stream |

## Chapter 6: Chains and Timed Integration

Compose identification, decoding and repair into a timed, unaided loop, using tools only as verifiers of your own predictions.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch06.it01` | The Peel Loop: Identify, Decode, Re-Identify | `procedural` | Loop: identify, decode, re-identify until a stop condition, Fingerprint dispatch table: magic to decompressor, alphabet and length to base-N, Stop conditions: flag-format match, printable text, or unknown high-entropy residue | ch01.it03, ch02.it01, ch02.it02, ch02.it03, ch03.it03, ch03.it04 | Chains must be decoded in a fixed standard order; The loop ends when the output looks readable |
| `ch06.it02` | Ambiguity, Order and Backtracking | `mixed` | Ambiguous fingerprints: hex strings are also valid base32/base64 alphabets, Backtracking with a depth and time budget, A failed decode's output as evidence (partial printable runs, wrong-length remainders) | ch06.it01, ch02.it04 | The first plausible-looking decode is the right one; More layers always means a harder encoding, not just repetition |
| `ch06.it03` | Tools as Verifiers: CyberChef Magic Audit | `mixed` | Magic mode is heuristic search, not understanding, Predict-then-verify log: write your recipe, then run the tool and diff, Hand-vs-tool speed ledger across every encoding in the arc | ch06.it01, ch06.it02 | If Magic solves it, the decode is understood; Magic mode is more reliable than manual fingerprinting |
| `ch06.it04` | Timed Triage Drill, Version 2 | `procedural` | Integrated decision tree: signature, entropy, tail, carve, peel, repair, Per-step time budgets summing to 3 minutes, Re-triage trigger log: what you saw, which hypothesis died | ch01.it03, ch04.it04, ch05.it03, ch06.it02 | Speed comes from memorising recipes; Re-triage means failure rather than the planned response to a dead hypothesis |
| `ch06.it05` | Unaided End-to-End Transfer | `mixed` | Interleaved mixed blob set: encoded, compressed and damaged in varied combinations, Error taxonomy for diagnosing misses (wrong fingerprint, wrong layer order, wrong repair, budget), No-lookup production check: solve from a blank file and an empty terminal | ch06.it04, ch05.it02, ch05.it04, ch06.it03 | Passing a drill with notes open equals unaided ability; Fluency following a worked example is the same as production |
