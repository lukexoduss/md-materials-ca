## Chapter 2 Synthesis: Container Anatomy: Data Hidden in File Structure

This chapter has one habit: **find where the format says the file ends, count the bytes, then check that the count balances.** PNG, JPEG, and ZIP differ in which end they trust and which length fields they use. Every probe still has to give a reason, a number, and a recorded result.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  F["Unknown image file"] --> W["Structure walk: hop by length fields"]
  W --> PNG["PNG: 12 + L bytes per chunk, stop at IEND"]
  W --> JPG["JPEG: marker + 2-byte L per segment, stop at EOI"]
  PNG --> LE["Logical end of the image"]
  JPG --> LE
  LE --> TC["Trailing count = file size - logical end"]

  W --> CAR["Carriers: tEXt, zTXt, iTXt, APP, COM. Decode them, do not just grep"]
  W --> HDR["Header claims vs ledger: IHDR dimensions vs inflated size D. CRC covers type + data"]
  HDR --> REP["Repair a COPY, hash evidence before and after"]

  SCAN["Flat scanner hit: magic bytes at some offset"] --> GATE{"Is the offset inside a parsed region?"}
  GATE -->|"yes"| DAT["Data inside a hop, not a boundary"]
  GATE -->|"no"| MAG

  TC -->|"trailing bytes present"| MAG["Magic probe at the logical end"]
  TC -->|"zero trailing and no text chunk"| STOP["Stop and re-triage"]
  MAG --> ZIP["ZIP is read from the END: find EOCD in last 64 KiB"]
  ZIP --> PRE["Prefix = eocd_pos - cd_size - cd_offset"]
  PRE -->|"must equal the logical end"| CARVE["Carve by offset and length"]
  CARVE --> VAL["Validate by re-parse: exit 0, zero warnings, signature at byte 0, hash"]
  VAL --> LED["Coverage ledger entry, bounded by the probes run"]
  CAR --> LED
  REP --> LED
  LED --> NEXT["Next chapter: pixel values, same audit habit"]
```

### Side-by-Side Discrimination Table

| Confusable pair | Reach for **A** when | Reach for **B** when | Failure mode if you swap them |
| --- | --- | --- | --- |
| **PNG chunk walk** vs **JPEG segment walk** | A: the file starts `89 50 4E 47`. Each chunk costs $12 + L$ bytes and the walk ends at the 12-byte IEND. | B: the file starts `FF D8`. The marker is `FF` plus a code, $L$ counts itself, the scan after SOS has no length, and EOI is `FF D9`. | Using $12+L$ on JPEG, or hunting for `FF D9` inside the scan, gives a wrong logical end and a wrong trailing count. |
| **`strings`** vs **walker's decoder** | A: a quick look at `tEXt` and COM data, which are stored as plain text. | B: `zTXt`, and `iTXt` when compressed. Deflate makes the text look like noise. | `strings` reports nothing and you log a false null for a carrier that holds data. |
| **Flat magic-byte search** vs **structure walk** | A: to nominate candidate offsets. | B: to decide whether a candidate is a boundary or data. | A hit inside a length hop (such as the EXIF thumbnail's SOI/EOI in APP1) gets treated as a second file. |
| **Front-anchored parsers** (PNG, JPEG, gzip) vs **end-anchored** (ZIP via EOCD) | A: the parser reads from byte 0, so only the first format is visible. | B: look in the last 64 KiB for `PK\x05\x06` when bytes remain after IEND or EOI. | `file` and viewers report one format, and you conclude "just an image". |
| **Locate** vs **carve** | A: find the offset, the length, and the magic. | B: cut the bytes out with the offset and length and re-parse them. | Carving from a guessed offset, or skipping the locate step, gives a derivation you cannot defend. |
| **"It opens"** vs **"it validates"** | A: a quick sanity check only. | B: acceptance means exit 0, zero warnings, signature at byte 0, and a recorded hash. | `zipfile` silently accepts a carve with stray leading bytes, and you ship wrong boundaries. |
| **`crc=BAD` on a chunk** vs **`crc=BAD` on IHDR** | A: a ledger note when you are only accounting for bytes. | B: an audit trigger. Compare inflated size $D$ with $H \times \text{row\_bytes}$. | Recomputing the CRC to match whatever the header says hides the tamper instead of undoing it. |
| **Null result** vs **"no hidden data"** | A: "ZIP/EOCD: absent within 64 KiB." | B: never claimed. A null covers only the probes you ran. | Closing a case on pixel contents or an unread `iTXt` you never examined. |

### Interleaved Practice Set

> [!question] Problem 1: Ledger, magic, and a second route to the same number  
> `evidence.png` is 1,420 bytes. Its chunk walk gives IHDR (L = 13), tEXt (L = 20), IDAT (L = 1,000), and IEND (L = 0). The bytes at the logical end begin `50 4B 03 04`. The last 22 bytes parse as an EOCD at offset 1,398 with `cd_size = 78` and `cd_offset = 231`.  
> (a) Compute the logical end and the trailing count.  
> (b) Cross-derive the same boundary from the ZIP side.  
> (c) What do you do next, and what do you *not* need to do first?

> [!check]- Answer & Why  
> **(a)** The signature is 8 bytes. The chunks cost 25 + 32 + 1,012 + 12 = 1,081 bytes. The logical end is 8 + 1,081 = **1,089**. Trailing = 1,420 − 1,089 = **331 bytes**.
>
> **(b)** Prefix = eocd_pos − cd_size − cd_offset = 1,398 − 78 − 231 = **1,089**. The two routes agree. As a size check, 231 + 78 + 22 = 331, so the ZIP accounts for every trailing byte.
>
> **(c)** Run `unzip -l` on the unmodified file and list the contents. ZIP offsets are archive-relative, so the prepended PNG shifts only the one subtraction, and you don't strip anything first. Carving (offset 1,089, length 331) is the validation step, and it comes after the listing.
>
> The point is that offsets come from the structure walk and are cross-checked by a second route. When two independent derivations match, you can trust the number.

> [!question] Problem 2: Two clean-looking files, two different traps  
> **(a)** `photo.jpg` is 48,000 bytes. A flat scan reports `FF D9` at offset 2,310. The walker shows SOI at 0, APP1 at offset 20 with L = 9,000, and EOI as the last two bytes of the file. Should you carve at 2,310?  
> **(b)** `logo.png`'s walker total equals its file size, and `strings` finds nothing. The chunk list includes a `zTXt` with L = 140. Do you stop and re-triage?

> [!check]- Answer & Why  
> **(a)** No. APP1 spans from 22 (just after the marker) to 20 + 2 + 9,000 = 9,022, so offset 2,310 is inside that hop. EXIF stores its thumbnail as a complete JPEG, so that `FF D9` is the thumbnail's EOI, not a boundary. The structural end is byte 48,000, equal to the file size, so nothing follows the image. You still read the readable APP/COM data before you stop, because carriers inside the structure can hold content even when nothing trails.
>
> **(b)** No. The stop rule needs *both* conditions: the total equals the file size *and* no ancillary chunk has non-trivial text. A 140-byte `zTXt` is non-trivial. Deflate makes it look like noise, which is why `strings` found nothing, so decode it with the walker's decoder. Log what you decoded, and keep the result bounded by the probes you ran.

> [!question] Problem 3: The picture looks cropped  
> A PNG's signature is fine, but the viewer rejects it and the walker shows `crc=BAD` on IHDR. The header says W = 640, H = 480, 8-bit RGB, interlace 0. You inflate the concatenation of all IDAT data with an output cap and get $D$ = 1,152,600 bytes. The picture, where it does render, ends in a blank strip.  
> (a) What value does the header imply for $D$, and what height does $D$ imply?  
> (b) How do you repair it, and what is the tempting wrong fix?  
> (c) Does the repair change the chunk ledger from Unit 1?

> [!check]- Answer & Why  
> **(a)** Row bytes = 1 + ⌈640 × 3 × 8 / 8⌉ = 1 + 1,920 = 1,921. The header implies 480 × 1,921 = **922,080**, but the actual $D$ is 1,152,600. 1,152,600 / 1,921 = **600**, an integer, so H = 600 is the candidate. The extra 120 rows (230,520 bytes) exist in the data but the header hides them. The blank strip does not mean there is nothing below, because the byte count disagrees with the picture.
>
> **(b)** Work on a **copy**, with hashes of the evidence before and after. Set H to 600 (`00 00 02 58`), then recompute CRC32 over **type + data** (`IHDR` plus the 13 data bytes), not over the length field. If you patch with `printf '\x..'` under `dash`, check the byte count that `dd` reports. The tempting wrong fix is to recompute the CRC so it matches H = 480. That makes the checksum pass and leaves the tamper in place. A passing CRC only proves the header matches its own checksum.
>
> **(c)** No. IHDR is still 13 data bytes, so it still costs 12 + 13 = 25 bytes. The chunk sum, logical end, and trailing count stay the same.

> [!question] Problem 4: A carve that opens but isn't right  
> Back on `evidence.png` from Problem 1, a teammate carved from **offset 1,083, length 337**. `unzip -t` exits 1 with a warning about extra bytes at the beginning, but Python's `zipfile` opens the file with no complaint. The first bytes of the carve are `4E 44 AE 42 60 82 50 4B`.  
> (a) Does the carve meet the acceptance rule?  
> (b) What went wrong, and what should the teammate do next?

> [!check]- Answer & Why  
> **(a)** No. It fails three of the four criteria: exit is 1 (not 0), there is a warning, and byte 0 is not `PK`. Only the hash can be recorded, and a hash of the wrong bytes is worthless. `zipfile` accepting it proves nothing, because it reads from the end and tolerates a prefix.
>
> **(b)** The start is 6 bytes early. The leading `4E 44 AE 42 60 82` is the last 6 bytes of IEND (the "ND" of the type, plus its CRC `AE 42 60 82`). The correct start is 1,089, which is where the ledger and the EOCD arithmetic both point. The length should be 331, and 1,089 + 331 = 1,420, the end of the file. The teammate should not retry the same offset with a different tool. After a failure, recheck the derivation (the ledger sum and the prefix formula), cut the corrected bytes, and re-parse until the criteria pass.

### Novel Transfer Challenge

> [!question] A container you haven't studied: WAV  
> You get `ambient.wav`, 88,264 bytes. `file` says "RIFF (little-endian) data, WAVE audio". Facts for this format:
>
> - The 12-byte header is `RIFF` + a 4-byte **little-endian size** (counting the bytes *after* those first 8) + `WAVE`.
> - Each chunk is a 4-letter id + a 4-byte little-endian length $L$ + $L$ data bytes, plus a pad byte if $L$ is odd.
>
> Your walker finds `fmt`  (L = 16), `LIST` (L = 30), and `data` (L = 87,962). The header's size field reads 88,036. The last 22 bytes are an EOCD at offset 88,242 with `cd_size = 60` and `cd_offset = 138`.
>
> Write your plan in order: what you compute, what each result means, and what you validate. State what you would log if the EOCD were absent.

> [!check]- Answer & Why  
> **1. Walk the ledger.** The 12-byte header + `fmt`  (8 + 16 = 24) + `LIST` (8 + 30 = 38) + `data` (8 + 87,962 = 87,970) = **88,044**, so the logical end is 88,044. The header's size field gives 88,036 + 8 = 88,044 too. Both routes agree, so the header is not lying about the structure (the same "header claim vs ledger" audit as the IHDR case). No pad bytes are needed because every $L$ is even.
>
> **2. Trailing count.** 88,264 − 88,044 = **220 bytes**. That is the "something feels off" turned into a number.
>
> **3. Probe the end.** `file` reads from the front and reports only WAVE, so it can't rule out a second format. Check the last 64 KiB for `PK\x05\x06`. It is there at 88,242. Cross-derive the boundary: 88,242 − 60 − 138 = **88,044**, which matches the logical end. The size check also works: 138 + 60 + 22 = 220.
>
> **4. Read the carrier.** The `LIST` chunk (30 bytes) is a likely metadata carrier. Read it before you stop, the same way you read APP/COM and the text chunks.
>
> **5. Validate.** Run `unzip -l` on the unmodified file. For a carve, use offset 88,044 and length 220, and accept it only on exit 0, zero warnings, `PK` at byte 0, and a recorded hash. Hash the evidence before and after, and treat it as read-only.
>
> **If the EOCD were absent:** log "ZIP/EOCD: absent within 64 KiB", not "no hidden data". That null covers only the probes you ran. It says nothing about the `LIST` contents, the audio samples, or other formats. Re-triage, and stop once you pass your timebox, which is about 20 to 30 minutes at the novice level.
>
> The transfer is that a new format changes the length fields but not the accounting. You find the end the format claims, check it against the file size, and read the trailing bytes from the end if that's where the reader trusts.
