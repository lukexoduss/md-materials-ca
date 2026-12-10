# Course Blueprint: CTF 03 — Steganography & Media Forensics

- **Expertise Level:** `novice`
- **Learning Goal:** Given any media file, run a bounded detection sweep in a fixed order and justify why each step is included, then extract hidden payloads from images, audio, or documents without trying tools at random.
- **Assumed Prerequisites:** CTF01: magic bytes and file signature identification, CTF01: compression layers (gzip, zip, tar) and unwrapping nested archives, Images are pixel grids, Audio is sampled amplitude over time, Python audit-level reading (can follow, not yet write), Shell and container basics (docker run, pipes, redirects, exit codes), Hexadecimal and byte-level reading of a hexdump
- **Detected Pre-Training Gaps:** Reproducible, evidence-safe forensic lab (pinned Debian/Kali container, hashed read-only evidence, command-and-output transcripts), Bitwise operations and bit planes as a produced skill, not a recognised one, Reading binary headers with explicit offsets, endianness, and length-prefixed records, Entropy and observed-vs-expected counting without formal statistics, Frequency-domain intuition: sampling rate, sine decomposition, spectrogram axes, Hypothesis ledger and timeboxing with a supporting and a falsifying artifact per claim

## Learner Baseline

Target Expertise Level: novice
General Background: Computer Science student and software engineer (2-5 years hands-on: async HTTP services, relational schema design and SQL, containerisation/deployment). Broad conceptual map — distributed systems, storage-engine internals, network layering — plus reading-level literacy in economics, accounting, political science, and history. Procedural layer is thin: I can follow and audit expert reasoning, but I cannot write code, derive formulas, or carry a formal proof unaided, because school mathematics and science were studied passively rather than from my own initiative. Treat me as a well-read novice rebuilding production ability from worked examples; do not mistake fluency for mastery. For adversarial security specifically: I have no competitive-CTF history, no debugger or disassembler fluency, and no operated memory model — I can name paging and stack frames but have never traced a return address, found an offset, or written shellcode.
Topic-Specific Background: Assumes CTF 01 (format archaeology, compression layers). Assumes no image or audio signal-processing background; knows only that images are pixel grids and audio is sampled amplitude.
Preferred Notation: No single preference — choose what the content demands: Python for runnable systems examples, shell transcripts for tooling, pseudocode for algorithms, LaTeX ($...$ / $$...$$) for derivations, SQL for data models. For security units prefer exact commands with observed output over prose.
Known Foundations: Systems vocabulary: CAP, consistency models, quorums, leader election, replication, Storage engine internals: B-tree vs LSM, write-ahead logging, query planning, Async failure handling: backpressure, idempotency, retries, queues, Network layering: packets vs streams, DNS resolution, TLS as identity + confidentiality, Algorithmic complexity intuition; divide-and-conquer; recognising dynamic programming, Relational modelling and SQL semantics: joins, indexes, normalisation, migrations, Containerisation and deployment: images, logs, stack-trace triage, HTTP request/response, cookies, headers, status codes; CRUD app authoring, Reading-level literacy in economics, accounting, political science, and history
Do NOT Assume (teach from scratch if needed): Syntax-level code recall — I audit code but cannot write it unaided; make me produce it, never assume it, Manual derivation of formulas, Algebraic manipulation beyond rearranging a single equation, Calculus as an active tool (limits, derivatives, integrals), Probability and statistics formalism (distributions, estimators, hypothesis tests), Formal proof technique and abstraction hierarchies, Tutorial-style step-following that never requires unaided production, The OS process and memory model as an OPERATED model: stack frames, return addresses, calling conventions, syscalls as executable objects. I can name them; I have never traced or manipulated them. Re-derive from a concrete binary trace before relying on any of it., Assembly or instruction-set fluency of any kind, C-level pointer debugging (gdb, core dumps, `valgrind`), Filesystem, disk-image, or memory-image internals, Command-line forensics/RE tool fluency (Volatility, tshark, Ghidra, pwndbg), Offensive-web methodology (I have built apps, never exploited them), Firmware, MCU, UART/JTAG, or ARM/MIPS exposure, Any competitive-CTF mechanics: jeopardy scoring, flag format, triage, timeboxing, Review by re-reading. A prerequisite is 'refreshed' only when I have re-derived it from a concrete artifact and passed an unassisted production check. Passive re-reading of something I can already follow produces recall fluency, not storage strength.
Domain [Steganography | novice]: known=Images are pixel grids; audio is sampled amplitude (No LSB, DCT, or container-format exposure. Detection order matters more than tool count.)
Domain [Digital Forensics | novice]: known=none specified (Zero exposure to filesystem internals, memory images, or artifact timelines. Every claim must be paired with the artifact that supports it and the artifact that would falsify it.)

## Prerequisite Flow

```mermaid
flowchart TD
    ch00_it01["ch00.it01: Evidence-Safe Forensic Lab"]
    ch00_it02["ch00.it02: Bit Masks, Shifts, and Bit Planes (Produced, Not Read)"]
    ch00_it03["ch00.it03: Reading a Binary Header by Offset"]
    ch00_it04["ch00.it04: Entropy and Observed-vs-Expected Counting"]
    ch00_it05["ch00.it05: Frequency Intuition: Sampling, Sines, Spectrograms"]
    ch00_it06["ch00.it06: Hypothesis Ledger and Timebox Discipline"]
    ch00_it01 --> ch00_it06
    ch01_it01["ch01.it01: Why Roulette Fails: Cost/Yield Ordering"]
    ch00_it06 --> ch01_it01
    ch01_it02["ch01.it02: Tier 0: Identity, Metadata, and Strings"]
    ch00_it01 --> ch01_it02
    ch01_it01 --> ch01_it02
    ch01_it03["ch01.it03: Tier 1: Structure and Size Consistency"]
    ch00_it03 --> ch01_it03
    ch00_it04 --> ch01_it03
    ch01_it02 --> ch01_it03
    ch01_it04["ch01.it04: Reading Null Results and Choosing the Next Branch"]
    ch01_it03 --> ch01_it04
    ch00_it06 --> ch01_it04
    ch02_it01["ch02.it01: PNG Chunks and the IEND Boundary"]
    ch00_it03 --> ch02_it01
    ch01_it03 --> ch02_it01
    ch02_it02["ch02.it02: JPEG Marker Segments and the EOI Trap"]
    ch00_it03 --> ch02_it02
    ch02_it01 --> ch02_it02
    ch02_it03["ch02.it03: Polyglots: ZIP Read From the End"]
    ch02_it01 --> ch02_it03
    ch02_it02 --> ch02_it03
    ch02_it04["ch02.it04: Carving by Offset and Validating by Re-parse"]
    ch02_it03 --> ch02_it04
    ch01_it03 --> ch02_it04
    ch02_it05["ch02.it05: Tampered Headers: IHDR Dimensions and CRC Repair"]
    ch00_it03 --> ch02_it05
    ch02_it01 --> ch02_it05
    ch03_it01["ch03.it01: LSB Embedding Mechanics and a Self-Written Extractor"]
    ch00_it02 --> ch03_it01
    ch02_it01 --> ch03_it01
    ch03_it02["ch03.it02: Bit-Plane Inspection"]
    ch03_it01 --> ch03_it02
    ch03_it03["ch03.it03: Statistical Detection of LSB Replacement"]
    ch00_it04 --> ch03_it03
    ch03_it01 --> ch03_it03
    ch03_it04["ch03.it04: Bounded Parameter Search with a Plausibility Oracle"]
    ch03_it01 --> ch03_it04
    ch03_it02 --> ch03_it04
    ch00_it06 --> ch03_it04
    ch03_it05["ch03.it05: Palette and Alpha Carriers"]
    ch03_it01 --> ch03_it05
    ch02_it01 --> ch03_it05
    ch04_it01["ch04.it01: Why Pixel LSB Does Not Survive JPEG"]
    ch00_it05 --> ch04_it01
    ch03_it01 --> ch04_it01
    ch04_it02["ch04.it02: Coefficient-Domain Embedding Families and Their Signals"]
    ch04_it01 --> ch04_it02
    ch03_it03 --> ch04_it02
    ch04_it03["ch04.it03: Passphrase-Gated Extraction Within a Timebox"]
    ch04_it02 --> ch04_it03
    ch01_it02 --> ch04_it03
    ch04_it04["ch04.it04: Error Level Analysis: What It Can and Cannot Tell You"]
    ch04_it01 --> ch04_it04
    ch01_it02 --> ch04_it04
    ch05_it01["ch05.it01: WAV/RIFF Structure and Sample Encoding"]
    ch00_it03 --> ch05_it01
    ch02_it01 --> ch05_it01
    ch05_it02["ch05.it02: Reading a Spectrogram"]
    ch00_it05 --> ch05_it02
    ch05_it01 --> ch05_it02
    ch05_it03["ch05.it03: Sample-LSB, Channel Difference, and Playback Transforms"]
    ch03_it01 --> ch05_it03
    ch05_it01 --> ch05_it03
    ch05_it04["ch05.it04: Encoded Signals: DTMF, Morse, and SSTV"]
    ch05_it02 --> ch05_it04
    ch06_it01["ch06.it01: PDF Object Model and Incremental Updates"]
    ch00_it03 --> ch06_it01
    ch06_it02["ch06.it02: Hidden Content in PDFs: Revisions, Invisible Text, Attachments"]
    ch06_it01 --> ch06_it02
    ch02_it04 --> ch06_it02
    ch06_it03["ch06.it03: OOXML Documents as ZIP of Parts"]
    ch02_it03 --> ch06_it03
    ch01_it02 --> ch06_it03
    ch06_it04["ch06.it04: Whitespace and Zero-Width Unicode Channels"]
    ch00_it02 --> ch06_it04
    ch01_it02 --> ch06_it04
    ch07_it01["ch07.it01: Writing the Fixed Sweep Table"]
    ch01_it01 --> ch07_it01
    ch01_it04 --> ch07_it01
    ch02_it04 --> ch07_it01
    ch03_it04 --> ch07_it01
    ch04_it03 --> ch07_it01
    ch05_it02 --> ch07_it01
    ch06_it02 --> ch07_it01
    ch07_it02["ch07.it02: Branch Dispatch and Nested Carriers"]
    ch07_it01 --> ch07_it02
    ch07_it03["ch07.it03: Timed Unassisted Sweep on Retired Material"]
    ch07_it02 --> ch07_it03
    ch07_it04["ch07.it04: Unaided Production Check: Rebuild the Extractors"]
    ch07_it03 --> ch07_it04
```

## Chapter 0: Pretraining: Lab, Bits, Headers, Entropy, Frequency, Ledger *(Pre-Training)*

Build the minimum procedural substrate (safe lab, bit manipulation, header parsing, entropy, frequency intuition, triage discipline) that every later sweep step relies on.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch00.it01` | Evidence-Safe Forensic Lab | `procedural` | Pinned Debian/Kali base image with versioned package installs, Read-only evidence mount with sha256 before and after, Command-and-output transcript as the unit of record | Shell and container basics (docker run, pipes, redirects, exit codes) | Wrong hypothesis: a read-only tool cannot change the evidence. Killed by: a tool that writes sidecar files or auto-repairs, shown by a hash mismatch.; Package names and versions behave identically across distros and releases. |
| `ch00.it02` | Bit Masks, Shifts, and Bit Planes (Produced, Not Read) | `procedural` | AND mask and right-shift to isolate bit k of a byte, Least- vs most-significant bit and their numeric weight, Packing bits into bytes: MSB-first vs LSB-first | Images are pixel grids, Python audit-level reading (can follow, not yet write) | Wrong hypothesis: flipping the LSB visibly changes a pixel. Killed by: computing the change as 1 out of 255 for an 8-bit channel.; Bit order is a universal convention rather than a parameter of the embedding tool. |
| `ch00.it03` | Reading a Binary Header by Offset | `procedural` | Fixed-offset fields and struct format strings, Endianness of multi-byte integers, Length-prefixed records and walking to the next record | Hexadecimal and byte-level reading of a hexdump | Wrong hypothesis: multi-byte numbers always read left to right as printed. Killed by: the same four bytes giving different values under > and < in struct.; A length field includes its own bytes and the type or CRC bytes (it counts the data only, in PNG). |
| `ch00.it04` | Entropy and Observed-vs-Expected Counting | `mixed` | Byte-frequency histogram, Shannon entropy in bits per byte, computed by provided code and interpreted by the learner, Baseline vs observed comparison with a stated threshold | Hexadecimal and byte-level reading of a hexdump, Python audit-level reading (can follow, not yet write) | Wrong hypothesis: high entropy means an encrypted payload. Killed by: PNG IDAT and ZIP data being high entropy by design.; Entropy is a property of the file as a whole rather than of a region at an offset. |
| `ch00.it05` | Frequency Intuition: Sampling, Sines, Spectrograms | `conceptual` | Sampling rate and the Nyquist ceiling (highest representable frequency is half the rate), A signal as a sum of sine waves, which is what an FFT reports, Spectrogram axes: time, frequency, brightness as energy | Audio is sampled amplitude over time | Wrong hypothesis: a spectrogram is an image stored in the file. Killed by: changing the window size and watching the picture change, since it is computed.; A higher sampling rate means louder or clearer audio rather than a higher frequency ceiling. |
| `ch00.it06` | Hypothesis Ledger and Timebox Discipline | `procedural` | Hypothesis ledger: claim, supporting artifact, falsifying artifact, Timebox and stop-and-re-triage trigger, Payload plausibility check (magic bytes, printable ratio, flag shape) | ch00.it01 | Wrong hypothesis: any tool output is evidence. Killed by: a tool that prints plausible-looking bytes from the wrong parse offset.; Running more tools is more thorough than running fewer, better-ordered ones. |

## Chapter 1: The Fixed Sweep: Ordering by Information Gain per Second

Replace tool roulette with a cost-and-yield ordering of first-pass probes, each with a stated reason and a null-result rule.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch01.it01` | Why Roulette Fails: Cost/Yield Ordering | `conceptual` | Information gain per second as the ordering criterion, Cost/yield table of first-pass probes, Roulette signature: a tool run with no stated reason | ch00.it06 | Wrong hypothesis: run the most powerful tool first. Killed by: a 2-second file call ruling out a type mismatch that a long wordlist attack would never reveal.; Order does not matter if every tool is eventually run. |
| `ch01.it02` | Tier 0: Identity, Metadata, and Strings | `procedural` | Type-vs-extension mismatch via file and magic bytes, Metadata carriers (EXIF, ID3, XMP, document properties) read with exiftool, strings with minimum length and encoding flags (including UTF-16LE) | CTF01: magic bytes and file signature identification, ch00.it01, ch01.it01 | Wrong hypothesis: empty exiftool output means no metadata. Killed by: strings finding text in a region exiftool does not parse.; The file extension reports the true type. |
| `ch01.it03` | Tier 1: Structure and Size Consistency | `mixed` | Declared length vs actual file size, Parsed region vs unparsed remainder, Entropy-by-offset map to locate foreign regions | ch00.it03, ch00.it04, ch01.it02 | Wrong hypothesis: a file that opens in a viewer has nothing appended. Killed by: file size exceeding the end-marker offset while the viewer renders normally.; An entropy spike is a payload. Killed by: compressed IDAT or deflate data being high entropy by design. |
| `ch01.it04` | Reading Null Results and Choosing the Next Branch | `conceptual` | A null result is bounded by the probes actually run, Branch table mapping each probe result to the next step, Re-triage trigger and coverage ledger | ch01.it03, ch00.it06 | Wrong hypothesis: a clean first pass means there is no steganography. Killed by: a known sample whose payload sits in pixel LSBs and passes Tier 0 and Tier 1 cleanly.; The most unusual-looking result must be on the flag path. |

## Chapter 2: Container Anatomy: Data Hidden in File Structure

Find and extract payloads that live in or after the container format (chunks, markers, trailing data, polyglots, tampered headers) rather than in pixel values.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch02.it01` | PNG Chunks and the IEND Boundary | `mixed` | Chunk = length, type, data, CRC32, IEND as the logical end of the image, Ancillary text chunks (tEXt, zTXt, iTXt) as carriers | ch00.it03, ch01.it03 | Wrong hypothesis: bytes after IEND are ignored and therefore garbage. Killed by: decoding the trailing bytes and finding a valid archive header.; strings finds all text chunks. Killed by: a zTXt payload that is deflate-compressed and invisible to strings. |
| `ch02.it02` | JPEG Marker Segments and the EOI Trap | `mixed` | Marker segments (FFxx plus length) and the entropy-coded scan, EOI (FFD9) as the logical end of the image, APPn and COM segments, including the EXIF thumbnail, as carriers | ch00.it03, ch02.it01 | Wrong hypothesis: the first FFD9 in the file is the end. Killed by: an embedded EXIF thumbnail having its own SOI and EOI before the main image ends.; Only the COM segment can hold comments or hidden data. |
| `ch02.it03` | Polyglots: ZIP Read From the End | `conceptual` | ZIP read from the end via the End-of-Central-Directory record, Offsets that remain usable when a prefix is prepended, Polyglot: one file valid in two formats | CTF01: compression layers (gzip, zip, tar) and unwrapping nested archives, ch02.it01, ch02.it02 | Wrong hypothesis: an image cannot also be an archive. Killed by: unzip -l succeeding on an image-plus-zip concatenation.; The image prefix must be stripped before the archive can be read. |
| `ch02.it04` | Carving by Offset and Validating by Re-parse | `procedural` | Carving by explicit byte offsets (dd skip/count), Validation by full re-parse, not by signature hit, Signature false positives inside compressed data | ch02.it03, ch01.it03 | Wrong hypothesis: a scanner hit means an embedded file exists. Killed by: carving the hit and failing to parse it.; If a carved file opens, its boundaries are correct (a truncated or over-long carve can still open). |
| `ch02.it05` | Tampered Headers: IHDR Dimensions and CRC Repair | `procedural` | IHDR dimensions vs decompressed IDAT byte count, CRC32 as a tamper-evidence check and how to recompute it, Repair-then-verify loop with a stated stopping rule | ch00.it03, ch02.it01 | Wrong hypothesis: a CRC error means the file is corrupt beyond use. Killed by: recomputing the CRC after fixing the field and seeing the image decode.; A blank region at the bottom of a rendered image means there is no more data. |

## Chapter 3: Image Pixel Domain: LSB in Lossless Carriers

Extract, detect, and bound the search for payloads hidden in pixel values of lossless images, with parameters made explicit instead of guessed.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch03.it01` | LSB Embedding Mechanics and a Self-Written Extractor | `procedural` | LSB plane per colour channel (R, G, B, A), Scan order and channel order as extractor parameters, Payload framing: length header, terminator, or fixed size | ch00.it02, ch02.it01, Images are pixel grids | Wrong hypothesis: LSB stego can be spotted by looking at the image. Killed by: a before/after diff showing at most a +-1 change per channel.; There is one canonical extraction order (channel order, scan order, and bit order are all parameters). |
| `ch03.it02` | Bit-Plane Inspection | `procedural` | Bit-plane image per channel, Structured vs noise-like plane, including a noisy prefix region as the signature of sequential embedding, Free equivalents: Stegsolve (free Java tool) or a Pillow script | ch03.it01 | Wrong hypothesis: a noisy LSB plane means a payload. Killed by: an untouched camera photo whose plane 0 is also noisy.; Only plane 0 can hold data; payloads in 2 LSBs show in planes 0 and 1. |
| `ch03.it03` | Statistical Detection of LSB Replacement | `mixed` | Pairs-of-values equalisation after LSB replacement, Expected-vs-observed counts scored with a chi-square statistic (provided code, learner interprets), False positives from compressed, noisy, or dithered sources | ch00.it04, ch03.it01 | Wrong hypothesis: a strong detector score proves a payload exists. Killed by: a high score on a dithered, untouched image.; A low score means the image is clean (short payloads evade detection). |
| `ch03.it04` | Bounded Parameter Search with a Plausibility Oracle | `procedural` | Bounded parameter grid (channels, 1-2 bits per channel, bit order, scan order), Plausibility oracle: magic bytes or printable-byte ratio, Own extractor vs zsteg as a free equivalent, and when each wins | ch03.it01, ch03.it02, ch00.it06 | Wrong hypothesis: try every tool until one prints text. Killed by: the grid size showing which combinations were never tried.; No output from the extractor means no payload (it may only mean a wrong parameter). |
| `ch03.it05` | Palette and Alpha Carriers | `mixed` | Palette index order vs displayed colour in indexed PNG and GIF, Alpha values in fully transparent pixels, Indexed vs truecolour as a carrier-class decision | ch03.it01, ch02.it01 | Wrong hypothesis: fully transparent pixels carry no information. Killed by: dumping alpha-zero pixels and finding non-constant colour or index values.; Two identical-looking palette colours are the same entry. |

## Chapter 4: JPEG and the Lossy Domain

Understand why pixel-LSB methods fail on JPEG, recognise coefficient-domain embedding, and run passphrase-gated extraction within a timebox.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch04.it01` | Why Pixel LSB Does Not Survive JPEG | `conceptual` | 8x8 block DCT as per-block frequency content, Quantisation as lossy rounding that destroys pixel LSBs, Quantised coefficient as the surviving carrier | ch00.it05, ch03.it01 | Wrong hypothesis: converting PNG to JPEG and back preserves an LSB payload. Killed by: the extractor returning garbage after the round trip.; JPEG is just PNG with a smaller file. |
| `ch04.it02` | Coefficient-Domain Embedding Families and Their Signals | `mixed` | Coefficient-domain families (JSteg, OutGuess, F5, steghide), Coefficient histogram anomalies around 0 and +-1, Detection limits for short payloads | ch04.it01, ch03.it03 | Wrong hypothesis: a pixel-domain chi-square test finds JPEG coefficient stego. Killed by: a pixel-domain score on a known stego JPEG matching its clean twin.; No histogram anomaly means no payload. |
| `ch04.it03` | Passphrase-Gated Extraction Within a Timebox | `procedural` | Empty and context-derived passphrases first (title, metadata, strings, filename), Bounded wordlist attack with a timebox (stegseek, free), Success check by the extracted file's header | ch04.it02, ch01.it02 | Wrong hypothesis: a failed steghide attempt means no payload. Killed by: a context-derived passphrase succeeding after the failure.; Run the largest wordlist first (cost grows long before gain does). |
| `ch04.it04` | Error Level Analysis: What It Can and Cannot Tell You | `conceptual` | Recompression error as the quantity ELA visualises, ELA detects edits, not hidden payloads, EXIF thumbnail vs main-image mismatch as separate evidence | ch04.it01, ch01.it02 | Wrong hypothesis: a bright ELA region marks hidden data. Killed by: an embedded-payload JPEG showing no ELA anomaly while a spliced one does.; A uniform ELA result proves the image is unedited. |

## Chapter 5: Audio Carriers: Structure, Spectrogram, Samples, Signals

Apply recognition-first probing to audio files, from container structure to spectrogram reading to sample-level and encoded-signal payloads.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch05.it01` | WAV/RIFF Structure and Sample Encoding | `mixed` | RIFF chunk list (fmt, data, LIST) and chunk-length walk, PCM sample width, channel count, and interleaving, data-chunk length vs file size (trailing or unlisted chunks) | ch00.it03, ch02.it01, Audio is sampled amplitude over time | Wrong hypothesis: a WAV is raw samples starting after a fixed 44-byte header. Killed by: a file with a LIST chunk before data shifting the sample start.; Chunk lengths never need padding (odd-length chunks are padded to even). |
| `ch05.it02` | Reading a Spectrogram | `procedural` | Window size trade-off between time and frequency resolution, Linear vs log frequency axis and near-Nyquist bands, Image-in-spectrogram recognition vs ordinary content | ch00.it05, ch05.it01 | Wrong hypothesis: default spectrogram settings show everything. Killed by: a structure that appears only at a narrower window or above 16 kHz.; A hidden picture is stored in the file as pixels (it is computed from samples). |
| `ch05.it03` | Sample-LSB, Channel Difference, and Playback Transforms | `procedural` | Sample-domain LSB extraction (16-bit little-endian, interleaved by channel), Stereo difference (L minus R) and phase-inversion cancellation, Playback transforms: reverse and speed or rate change | ch03.it01, ch05.it01 | Wrong hypothesis: the image extraction order carries over unchanged to audio. Killed by: garbage output until byte order and channel interleave are corrected.; A payload must be audible to be present. |
| `ch05.it04` | Encoded Signals: DTMF, Morse, and SSTV | `mixed` | DTMF dual-tone pairs, On-off keying and Morse timing, SSTV line-scan structure recognisable in a spectrogram | ch05.it02 | Wrong hypothesis: beeps and hum are noise. Killed by: a spectrogram showing paired tones at DTMF frequencies.; A decoder must be chosen first and the signal fitted to it. |

## Chapter 6: Documents: PDF, OOXML, and Text-Level Hiding

Inspect document formats statically for revisions, invisible content, and embedded parts, and decode whitespace and Unicode channels in plain text.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch06.it01` | PDF Object Model and Incremental Updates | `mixed` | Indirect objects and the cross-reference table, Incremental update: new objects appended after an earlier %%EOF, Streams and filters (FlateDecode) | ch00.it03, CTF01: compression layers (gzip, zip, tar) and unwrapping nested archives | Wrong hypothesis: a PDF has exactly one %%EOF. Killed by: grep -c on an incrementally updated file returning more than one.; Text that cannot be selected is not in the file. |
| `ch06.it02` | Hidden Content in PDFs: Revisions, Invisible Text, Attachments | `procedural` | Prior revisions recovered by truncating at an earlier %%EOF, Invisible text vs rendered text (extracted vs visible), Embedded files and JavaScript inspected statically, never executed | ch06.it01, ch02.it04 | Wrong hypothesis: pdftotext output equals what the reader sees. Killed by: white-on-white text appearing in extraction but not in the render.; Deleted objects are gone from the file (earlier revisions still hold them). |
| `ch06.it03` | OOXML Documents as ZIP of Parts | `procedural` | OOXML as a ZIP of XML parts, Hidden runs, comments, tracked changes, and document properties, Orphaned or embedded parts and unreferenced media | ch02.it03, ch01.it02 | Wrong hypothesis: a docx holds nothing beyond its visible text. Killed by: an unreferenced media file in the archive listing.; The archive listing shows only parts the document uses. |
| `ch06.it04` | Whitespace and Zero-Width Unicode Channels | `procedural` | Whitespace encodings (trailing space and tab as bits), Zero-width and homoglyph Unicode characters, Revealing invisible characters before decoding (cat -A, hexdump, Python ord) | ch00.it02, ch01.it02 | Wrong hypothesis: two visually identical strings are identical. Killed by: a code-point dump showing different zero-width characters.; Steganography requires a binary file. |

## Chapter 7: Integrated Sweep: Dispatch, Recursion, and Unaided Production

Compose the bounded sweep as a written decision table, run it on unseen retired material under a clock, and prove the extractors can be rebuilt without assistance.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch07.it01` | Writing the Fixed Sweep Table | `conceptual` | Sweep table columns: trigger, reason, rejected alternatives, timebox, stop condition, Ordering by gain per second across media types, Reason stated before each tool runs | ch01.it01, ch01.it04, ch02.it04, ch03.it04, ch04.it03, ch05.it02, ch06.it02 | Wrong hypothesis: one universal order works for every media type. Killed by: the cost and yield of a spectrogram probe being irrelevant for a PDF.; A longer sweep is a better sweep. |
| `ch07.it02` | Branch Dispatch and Nested Carriers | `procedural` | Branch selection by container type and lossy/lossless flag, Payload-as-carrier recursion with a depth cap, Loop detection by hashing each extracted artifact | ch07.it01, CTF01: compression layers (gzip, zip, tar) and unwrapping nested archives | Wrong hypothesis: the first payload found is the flag. Killed by: an extracted file that is itself a carrier with a second layer.; Recursion needs no limit if each step makes progress. |
| `ch07.it03` | Timed Unassisted Sweep on Retired Material | `procedural` | Timed unassisted full sweep on a retired archived challenge, Decision-record write-up with supporting and falsifying artifact per claim, Post-mortem comparing predicted and actual gain per second | ch07.it02 | Wrong hypothesis: a successful flag extraction means the process was sound. Killed by: the post-mortem showing steps run without a stated reason.; A write-up lists what worked and omits dead ends. |
| `ch07.it04` | Unaided Production Check: Rebuild the Extractors | `procedural` | Unaided extractors from a blank file (LSB, PNG chunk walker, WAV header parser), Known-answer self-test before use on real evidence, Re-derivation from an artifact rather than re-reading as the refresh criterion | ch07.it03 | Wrong hypothesis: being able to follow my earlier code means I can write it. Killed by: the blank-file attempt stalling at the first struct format string.; Re-reading the unit is the same as refreshing it. |
