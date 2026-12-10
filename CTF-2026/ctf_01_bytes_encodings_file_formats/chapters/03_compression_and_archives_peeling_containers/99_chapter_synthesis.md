## Chapter 3 Synthesis: Compression and Archives: Peeling Containers

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    R["Redundancy: runs plus repeated substrings"]
    RLE["RLE: (count, byte) per run, 2 bytes each"]
    LZ["LZ77: literal or (length, distance)"]
    GROW["Few runs: RLE output grows"]
    DEF["DEFLATE: LZ77 plus entropy coding"]
    GZ["gzip: 10-byte header, body, 8-byte trailer CRC32 + ISIZE, little-endian"]
    ZL["zlib: 2-byte header, body, 4-byte Adler-32, big-endian"]
    RAW["raw DEFLATE: no frame, no signature, wbits=-15"]
    FLAT["Redundancy removed: flat histogram, entropy near 8"]
    NOSIG["Entropy cannot separate compressed from random"]
    HIDE["Outer layer transforms bytes: inner signatures hidden"]
    GUESS["file guesses from one byte: evidence, not truth"]
    TAR["tar archive: 512-byte blocks, ustar at offset 257"]
    ISIZE["ISIZE predicts next layer size"]
    PEEL["Peel outermost first: identify, remove one layer, re-identify"]

    R --> RLE
    R --> LZ
    RLE -->|"few runs"| GROW
    LZ -->|"distance = 1 is RLE"| RLE
    LZ -->|"plus entropy coding"| DEF
    DEF --> GZ
    DEF --> ZL
    DEF --> RAW
    DEF -->|"redundancy removed"| FLAT
    FLAT --> NOSIG
    FLAT --> HIDE
    RAW --> GUESS
    GZ --> ISIZE
    TAR -->|"no signature at offset 0, try offset 257"| PEEL
    HIDE --> PEEL
    ISIZE --> PEEL
    GUESS -->|"validate the output"| PEEL
    NOSIG -->|"try decoders, validate output"| PEEL
```

**How to read it.** The left branch explains *why* compressed data looks the way it does: removed redundancy gives a flat histogram and entropy near 8. That leads to the right branch, which is about *how to work with it*. Hidden signatures and unreliable guesses force the peel loop: identify, remove one layer, re-identify.

### Side-by-Side Discrimination Table

| Pair | Choose / recognise **A** when… | Choose / recognise **B** when… | Failure mode if confused |
| --- | --- | --- | --- |
| **RLE** vs **LZ77** | **A (RLE):** data has long *runs* of one byte. | **B (LZ77):** data has *repeated substrings* without runs (`abcabc…`). RLE is the special case with distance 1. | RLE on run-free data costs 2 bytes per byte and *grows* it. On zlib output it grew 1.99×. |
| **gzip** vs **zlib** | **A:** `1f 8b 08` at offset 0. 10-byte header, 8-byte trailer (CRC32 then ISIZE, little-endian). | **B:** `78 01` / `78 5e` / `78 9c` / `78 da`. 2-byte header, 4-byte Adler-32 trailer, big-endian. | Reading the gzip trailer with `'>II'` gives plausible but wrong numbers. Expecting a filename in zlib finds none. |
| **Framed DEFLATE** vs **raw DEFLATE** | **A:** a signature is present and `wbits=47` auto-detects zlib and gzip. | **B:** no signature, so use `wbits=-15`. `file` may guess from one byte (`0xc5` → "OpenPGP Secret Key"). | `wbits=47` never decodes raw. Trusting `file` sends you down the wrong path. |
| **Archive (tar, ar)** vs **compressor (gzip, bz2, xz, zstd)** | **A:** bundles *files*. tar has `ustar` at offset 257. `ar` has `!<arch>\n` at offset 0. | **B:** shrinks *one stream* and has a signature at offset 0 (`BZh`, `FD 37 7A 58 5A 00`, `28 B5 2F FD`). | Concluding "no format" because offset 0 is empty. Nesting tar alone only grows the file. |
| **Compressed data** vs **random data** | **A:** round-trips through a decoder. | **B:** no decoder succeeds, and a large blob is flat at 7.99+. | Entropy near 8 appears for both. Short blobs can "decompress" by accident (103 of 20,000 random 64-byte blobs), so validate the output. |
| **Header** vs **trailer** (what each tells you) | **A (header):** decides the *type*. | **B (trailer):** checks the *contents* (CRC32 of uncompressed data, ISIZE). | "`gzip -t` failed, so it isn't gzip" is wrong. Check truncation, appended bytes and multiple members first. |

### Interleaved Practice Set

> [!question] **Problem 1: Peeling a mystery file**  
> `loot.bin` begins `1f 8b 08 08 …`. Its last four bytes are `00 28 00 00`. (a) What is the first thing you read, and what does it tell you about where the DEFLATE body starts? (b) What size should the decompressed layer be? (c) What do you check at offset 257 of that layer, and why there?

> [!check]- Answer & Why  
> **(a)** `1f 8b 08` means gzip, so read FLG (byte 3) first. `08` means bit 3 is set, which is the filename field. The body starts after the 10-byte header plus the zero-terminated name. The name sits in the header, never in the DEFLATE body.
>
> **(b)** ISIZE is little-endian: `00 28 00 00` → `0x00002800` = **10,240 bytes**. That is exactly 20 blocks of 512, which fits a tar, and it gives you a free check on the next layer. Reading it big-endian would give a huge, wrong number.
>
> **(c)** Look for `75 73 74 61 72` (`ustar`) at **offset 257**. A tar has no signature at offset 0, because that is where the filename lives. Without this check you would wrongly conclude "no format". This is the outermost-first loop: identify, remove one layer, re-identify.

> [!question] **Problem 2: Pick the compressor for the data**  
> You have two 30-byte inputs: `A` is `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA` and `B` is `abcabcabcabcabcabcabcabcabcabc`. (a) How many bytes does RLE use for each? (b) Write an LZ77 token sequence for `B`. Is `length > distance` in it? (c) A teammate sees a gzip of `B` with entropy near 8 and says "it's basically random". How do you refute that?

> [!check]- Answer & Why  
> **(a)** `A` is one run, so `(30, 'A')` is **2 bytes**. `B` has no runs, so every byte becomes `(1, byte)`, which is **60 bytes**, twice the original. Few runs means RLE grows the data.
>
> **(b)** Literals `a`, `b`, `c`, then one copy token `(length 27, distance 3)`. Yes, 27 > 3, so the copy proceeds byte by byte and reads its own output. LZ77 wins here because the data has repeats without runs. (`A` would be literal `A` plus `(29, 1)`, which is RLE as LZ77 with distance 1.)
>
> **(c)** A flat histogram is the *result* of removing redundancy, not a sign of randomness. Compressed data **round-trips** through a decoder and random data does not, so decompress it. Also, a ~30-byte gzip is too small for entropy to be meaningful anyway.

> [!question] **Problem 3: Which frame, and what is at the end?**  
> Two blobs arrive. Blob X starts `78 9c`. Blob Y starts `1f 8b 08 00`. (a) For each, how many trailer bytes are there, what do they hold, and in what byte order? (b) A third, 64-byte blob has no signature, and `zlib.decompress(blob, -15)` returns 11 bytes of junk. Is it raw DEFLATE? (c) A fourth, large blob has no signature, and every decoder fails at its own header check. Its histogram is flat at 7.99. What now?

> [!check]- Answer & Why  
> **(a)** X is zlib, level 6 by its observed header. Its trailer is **4 bytes of Adler-32, big-endian**. Y is gzip with no optional fields (FLG `00`). Its trailer is **8 bytes: CRC32 then ISIZE, both little-endian**, and CRC32 covers the *uncompressed* data.
>
> **(b)** Not necessarily. Short blobs can "decompress" by accident: 103 of 20,000 random 64-byte blobs did. Validate the output against something real (known signature, plausible text, a checksum) before believing it.
>
> **(c)** This is the **stop and re-triage** condition: every decoder fails and a large blob is flat at 7.99+. Entropy cannot discriminate here, so go back to the header bytes, try offset-based checks, and consider that the data may be encrypted or random, or that a layer you have not named is present. Wrong decoders fail at their own header check, so their *error text* tells you which layer is missing.

> [!question] **Problem 4: The trailer disagrees**  
> A file `report.gz` starts `1f 8b 08`. You read ISIZE as 5,000, but decompressing yields 12,000 bytes. A teammate says "`gzip -t` failed, so it's not gzip, drop it." (a) Is the teammate right? (b) List what you check before deciding the file is corrupt. (c) Which two things must you do in the tool-versus-hand decision?

> [!check]- Answer & Why  
> **(a)** No. The **header decides the type**, and the trailer only checks the contents. `1f 8b 08` at offset 0 says gzip regardless of what `gzip -t` says.
>
> **(b)** Check **truncation, appended bytes and multiple members** before any other conclusion. On a multi-member or junk-appended file, the last 8 bytes are *not* the trailer of the first member, so trusting them gives a wrong ISIZE. Then run `gzip -t`.
>
> **(c)** Do the **hand pass first** (read FLG, header length, trailer bytes little-endian) to learn the convention, and use the **tool second** for scale. Using a tool alone, such as Magic mode, skips the hand pass you are required to do.

### Novel Transfer Challenge

> [!question] **The three-layer capture**  
> You get `capture.dat` (a few KB). Its first three bytes are `42 5a 68`. After you remove that layer, the result starts `1f 8b 08 00`. After you remove *that*, bytes 0–3 are nonsense, but `75 73 74 61 72` appears at offset 257. The tar contains one file, and its header says the file is **8 bytes** long. Those 8 bytes in hex are:
>
> `41 03 42 00 43 02`
>
> wait, that is only 6 bytes, which is the point: the tar entry holds this 6-byte *encoded* payload, and the 8 bytes is the size of the decoded text. The author used an unknown pair format, a run-length scheme. Using the unit's decision rule (at most four hypotheses), (a) name the layers in peel order and what you verify after each, (b) list the four hypotheses, (c) decide which one decodes the payload to exactly 8 bytes, and give the decoded text.

> [!check]- Answer & Why  
> **(a)** Peel **outermost first**:
>
> 1. `42 5a 68` is `BZh`, so bz2. Remove it and re-identify.
> 2. `1f 8b 08` is gzip. Read FLG (`00`, no optional fields), and use ISIZE (little-endian) to predict the size of the next layer as a check.
> 3. No signature at offset 0, so try offset 257. `ustar` confirms tar, and the filename is at offset 0 of the header block.
> 4. Extract the file and treat its 6 bytes as the final, unknown layer.
>
> Never skip the re-identify step. Each outer layer hid the next signature.
>
> **(b)** Two orders × two off-by-one choices:
>
> - (byte, count), count as stored
> - (byte, count), stored as count−1
> - (count, byte), count as stored
> - (count, byte), stored as count−1
>
> **(c)** Test each against the evidence, an 8-byte decoded size.
>
> - **(count, byte)**: the pairs would be `41/03`, `42/00`, `43/02`. As stored, that is 65 + 66 + 67 = 198 bytes. As count−1, it is 66 + 67 + 68 = 201. Neither is 8, and the output would be NUL and control bytes, so both are rejected.
> - **(byte, count)**, as stored: `A×3`, `B×0`, `C×2` = 3 + 0 + 2 = 5 bytes, not 8. A zero-length run is also pointless, so it is rejected.
> - **(byte, count), count−1**: `A×4`, `B×1`, `C×3` = 4 + 1 + 3 = **8 bytes**. ✓
>
> The decoded text is **`AAAABCCC`**. Note that the printable byte came first in each pair and the second byte was never a printable character, which agrees with (byte, count). The size check is what actually decides it. Without it, a 0 count would only be suggestive.
>
> **Synthesis:** this uses three of the chapter's ideas together. Peeling order comes from hidden inner signatures. The tar offset-257 check comes from the unit on archives. The pair-format decision is the unit-1 rule of at most four hypotheses, settled by evidence.
