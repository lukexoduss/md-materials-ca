## Chapter 4 Synthesis: Reading Structure: Chunks, Directories and Markers

Every format in this chapter says where it ends in its own bytes. PNG announces its end with a length-and-CRC chunk, JPEG with a marker you reach by walking, and ZIP with a footer you read from the back. Carving by signature handles whatever those readers leave unexplained.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Triage: file label says one thing, size or entropy says another"] --> B["Pick the format's own structural anchor"]
  B --> P["PNG: walk chunks from byte 8"]
  B --> J["JPEG: walk markers from SOI"]
  B --> Z["ZIP: find EOCD from the end"]
  P --> P0{"First chunk IHDR with length 13?"}
  P0 -->|no| X1["Stop: ch05.it01 header repair"]
  P0 -->|yes| P1["next = pos + 12 + length"]
  P1 --> P2["CRC over type + data checks each chunk"]
  P2 --> P3["IEND is the announced logical end"]
  J --> J1["next = pos + 2 + LEN"]
  J1 --> J2["Byte stuffing makes FF D9 after the scan the true EOI"]
  J2 --> J3["EOI + 2 is the logical end"]
  Z --> Z0{"EOCD in last 65,557 bytes?"}
  Z0 -->|no| X2["Stop: ch05.it03 truncated file"]
  Z0 -->|yes| Z1["EOCD gives cd_size and cd_off"]
  Z1 --> Z2["shift = actual CD start - cd_off"]
  Z2 --> Z3["data start = lho + shift + 30 + name + extra"]
  P3 --> L["Logical end differs from physical end"]
  J3 --> L
  Z3 --> L
  L --> C["Scan whole file by signature"]
  C --> V["Validate each hit: parse its next header field, use its own lengths"]
  V --> O["Count overlapping hits once; more than 5 objects means re-triage"]
  V --> R["Carved objects go on to ch05 repair and validation loop"]
  Z2 -->|"shift is where the ZIP really starts"| V
```

### Side-by-Side Discrimination Table

| Confusable pair | Option A | Option B | Use A when | Use B when | Failure mode |
| --- | --- | --- | --- | --- | --- |
| Where a PNG ends | `IEND` chunk (length 0, CRC checked) | Physical end of file | You walked the chunks and reached `IEND` | Only to measure how many bytes sit past the logical end | Calling the file "clean" because it opens, or "broken" because a viewer rejects it |
| Where a JPEG ends | Walker's `EOI` (`FF D9`) | `last FF D9` found by search | You followed `pos + 2 + LEN` jumps | Quick check only | Trailing bytes can hold another JPEG, so the last `FF D9` is not the real `EOI` |
| Reading a 4-byte integer | PNG: big-endian, length and CRC | ZIP: little-endian, `cd_size`, `cd_off`, `lho` | The format is PNG (JPEG lengths are also big-endian, 2 bytes) | The format is ZIP | Same bytes `00 00 01 00` give 256 or 65,536 |
| Next position | PNG: `pos + 12 + length` | JPEG: `pos + 2 + LEN` | Chunk with 4-byte length, 4-byte type, 4-byte CRC | Marker segment where `LEN` counts itself | Adding only `length`, or forgetting the 2 marker bytes |
| ZIP sizes and offsets | Central directory (via EOCD) | Local header | Always first choice: it is read from the end and is complete | Only for name and extra lengths when finding data start | Local headers may hold zeros (flag `0x0008`) |
| ZIP absolute offsets vs lengths | Offsets (`cd_off`, `lho`) | Lengths (`cd_size`, name, extra) | Only after adding the shift | Trust them as they are | Prepended bytes make offsets stale but leave lengths intact |
| Tool offsets | `pngcheck`: offset of the type field | Walker: offset of the length field | Quoting `pngcheck` output | Quoting your own walker | The two differ by 4, so chunk positions get off by one field |
| Structure walk vs carve | Walk with the format's own lengths | Signature scan across the whole file | The file is one known format and you want its layout | `file` gives one label but the file is oversized or high-entropy | Carving treats every hit as embedded (282 hits, one MP3) |
| Carve to the end vs carve by length | Use the format's own length fields | Carve to EOF | Always when the format provides an end | Last resort, flagged as unverified | A tolerant decoder succeeds on an over-long carve, so you trust it wrongly |

### Interleaved Practice Set

> [!question] Problem 1: Same bytes, three readers  
> The bytes `00 00 01 00` show up in three places. (a) They start a PNG chunk at offset 33. (b) They are the `cd_off` field of a ZIP EOCD. (c) A JPEG has `FF E1 01 00` at offset 0x14, and the `01 00` is the segment length. For each, what number do you read and where does the walk go next?

> [!check]- Answer & Why
>
> - **(a)** PNG length is big-endian, so it is 256. `next = 33 + 12 + 256 = 301`. The 12 covers length, type and CRC. Adding only 256 lands inside the CRC area.
> - **(b)** ZIP is little-endian, so the same bytes read `0x00010000` = 65,536.
> - **(c)** JPEG length is 2 bytes, big-endian, and counts itself: 0x0100 = 256. `next = 20 + 2 + 256 = 278`. The 2 is the `FF E1` marker bytes, which `LEN` does not count.
>
> The bytes are identical. Only the format decides the width, the byte order and what the length counts.

> [!question] Problem 2: A JPEG with something behind it  
> `file` says JPEG. Your marker walker reaches `FF D9` at offset 8190 (0x1FFE), and the file is 10,752 bytes. The trailing bytes begin `50 4B 03 04`. Working from the end, you find an EOCD at offset 10,730 with `cd_size` = 120 and `cd_off` = 2,418. What is the logical end of the JPEG, how many trailing bytes are there, what is the ZIP's shift, and what two checks confirm it?

> [!check]- Answer & Why
>
> - **JPEG logical end** = `EOI` position + 2 = 8,192. Trailing bytes = 10,752 − 8,192 = 2,560.
> - **ZIP shift:** the actual central directory start is `10,730 − 120 = 10,610`. So `shift = 10,610 − 2,418 = 8,192`.
> - **Check 1:** the shift equals the JPEG's logical end, so the ZIP begins exactly where the image stops.
> - **Check 2:** the central directory ends exactly where the EOCD begins (10,610 + 120 = 10,730). A first `lho` of 0 corrected by the shift points at 8,192, which holds `50 4B 03 04`.
>
> The walker told us the logical end of the JPEG. The EOCD gave us the ZIP's true start from the other side. The two agree, so there are two objects. If the numbers did not agree, you would suspect a different explanation.

> [!question] Problem 3: How many objects?  
> `file` says PNG. You walk the chunks and reach `IEND` at offset 1184 (length 0), every CRC passes, and the file is 1,662 bytes. A signature scan then reports: `FF D8 FF` at offset 600 (inside an `IDAT` chunk's data), `50 4B 03 04` at 1196, and `50 4B 05 06` at 1640 with `cd_size` = 100 and `cd_off` = 344. At offset 600 the bytes after the signature are `FF D8 FF 3A 91 …`. How many validated objects are there, and what do you do with each hit?

> [!check]- Answer & Why
>
> - **PNG:** `IEND` ends at 1184 + 12 = 1196, so the PNG is bytes 0–1195.
> - **ZIP hit at 1196:** the actual central directory starts at 1640 − 100 = 1540, so `shift = 1540 − 344 = 1196`. That equals the hit position, so the ZIP is validated: bytes 1196–1661. The `50 4B 05 06` at 1640 is that same ZIP's EOCD, so it is not a third object.
> - **JPEG hit at 600:** the byte after `FF D8 FF` is `3A`, which is not a marker code with a sensible length, so the next header field does not parse. It is a chance match inside compressed data, and the passing `IDAT` CRC supports that. Reject it.
>
> That makes two validated objects, well under the limit of 5 that would trigger re-triage. Carving the ZIP from 1196 to the end gives it a shift of 0. A short signature hitting inside compressed data is exactly why unvalidated hits cannot be counted.

> [!question] Problem 4: Four triage snapshots  
> What do you do in each case?  
> (a) A `.png` has `IHDR`/13 first, but every CRC, including `IEND`'s, fails.  
> (b) A `.zip` has no `50 4B 05 06` anywhere in its last 65,557 bytes.  
> (c) A `.jpg` walk reaches a segment where `pos + 2 + LEN` is past the end of the file.  
> (d) A `.png`'s first chunk after the 8-byte signature is `00 00 00 0A 74 45 58 74`.

> [!check]- Answer & Why
>
> - **(a)** Test your checker on a known-good PNG first. When every CRC fails, a checker bug is far more likely than damage everywhere. The usual causes are including the length field in the CRC input, or comparing in the wrong byte order (for example, reading it as a little-endian value like gzip's). A viewer opening or rejecting the file tells you nothing about the structure.
> - **(b)** The file is truncated. 65,557 is 22 bytes of EOCD plus the maximum 65,535-byte comment, so an EOCD must lie within that window. Stop and go to ch05.it03.
> - **(c)** The file is damaged, not appended to. A segment running past EOF is not trailing data, so stop and re-triage rather than reporting "trailing bytes".
> - **(d)** The first chunk is a `tEXt` chunk of length 10, not `IHDR`/13. Stop and go to ch05.it01 for minimal-edit header repair.

### Novel Transfer Challenge

> [!question] An unfamiliar format: `FRM1`  
> You have never seen this format. A spec sheet says:
>
> - An `FRM1` object starts with the magic `FRM1` (4 bytes), followed by records.
> - Each record is `type` (1 byte), `length` (2 bytes, big-endian, value bytes only), then the value.
> - A record of type `FF` with length 0 ends the records.
> - The last 8 bytes of the object are a trailer: `index_size` (4 bytes, little-endian) and `index_off` (4 bytes, little-endian). `index_off` is counted from the object's own first byte, and the index sits immediately before the trailer.
>
> You get a 5,000-byte file. `file` says PNG. Walking the PNG, the `IEND` chunk starts at offset 988. The final 8 bytes read `index_size` = 1,792 and `index_off` = 2,200.  
> (a) Where does the PNG end and where does the `FRM1` object start? (b) How do the trailer and the PNG walk confirm each other? (c) A record index entry says "record at offset 300". Where is it in the file? (d) A record starts at file offset 1,004 with bytes `01 00 10 …`. Where does the next record start?

> [!check]- Answer & Why
>
> - **(a)** `IEND` has length 0, so its chunk is 12 bytes: 988 + 12 = 1,000. The PNG is bytes 0–999. The `FRM1` object runs from 1,000 to the end of the file.
> - **(b)** The trailer is at 4,992–4,999 and the index sits immediately before it, so the actual index start is 4,992 − 1,792 = 3,200. Then `shift = 3,200 − 2,200 = 1,000`. That equals the PNG's logical end, and the magic `FRM1` should sit at 1,000. This is the same pattern as ZIP: read from the end, take lengths as given, and fix the stale absolute offsets with the shift. The PNG walk gives the same boundary from the front.
> - **(c)** The recorded offset is counted from the object's own byte 0, so the actual position is 300 + 1,000 = 1,300. Using 300 directly would land inside the PNG.
> - **(d)** The length is `00 10` big-endian = 16, counting value bytes only (not the 3 header bytes). `next = 1,004 + 3 + 16 = 1,023`. This is the PNG-style "position plus overhead plus length" rule, with an overhead of 3 instead of 12, and the length semantics must be read from the spec, not assumed (JPEG's length counts itself, `FRM1`'s does not).
>
> Walk where the format gives lengths, read from the end where it gives a footer, add the shift to every absolute offset, and cross-check the two ends against each other.
