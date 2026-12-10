## Resync on Damaged Chunk Tables

### Advance Organizer

**Goal:** Detect a PNG chunk whose length field cannot be true, resync by searching for the next known tag (`IDAT`, `IEND`), and feed the joined `IDAT` payloads into one zlib decompressor. Do this unaided.

**Refreshers (one sentence each):**

- *ch05.it01:* change the fewest bytes that make the parser accept the file, then re-run the parser.
- *ch04.it01:* a PNG chunk is 4-byte big-endian length, 4-byte type, data, then a 4-byte CRC32 over type plus data (not the length).
- *ch03.it03:* a zlib stream starts with a `78 xx` header and ends with an Adler-32 trailer; `zlib.decompressobj` gives you whatever prefix decodes.

**New terms, defined once:**

- **Chunk:** one labelled box inside a PNG. `IDAT` boxes hold the compressed pixels; `IEND` is the last box.
- **Length sanity check:** a chunk needs `8 + length + 4` bytes (header, data, CRC). If that exceeds the bytes left in the file, the length is false.
- **Tag resync:** stop trusting lengths, scan forward for the next known 4-letter type, and re-derive boundaries from there.

**Use this when:** your chunk walker prints a chunk that overruns the end of the file, or a decoder reports a data error although the signature and `IHDR` look fine.

**Timebox:** 50 minutes for a novice. **Stop and re-triage if** resync finds no `IDAT` at all. The pixel data is then missing, and a hidden payload is not in this chunk list.

> [!note] Artifact provenance (read before the commands)  
> I did not verify a retired CTF file with this exact fault, so this unit does not claim one. The base file is real and public: `matplotlib/mpl-data/sample_data/logo2.png` from matplotlib 3.11.2, SHA-256 `0d7371e055decaac47cb6e809af3442e9c1ecd02f1c1e2d063d1cfee4b4a21d7`. The damage is one 4-byte patch I made and show in full, so the fault is reproducible. All outputs below were observed in this lab.
>
> The lab pin calls for Debian stable or Kali-rolling, but I ran Ubuntu 24.04.5 LTS. Re-run `dpkg -s` on your pinned image and diff the versions. [Unverified] on that image.
>
> For retired real-world practice, the PngSuite corpus (libpng.org) has deliberately broken PNGs. I recall `xcsn0g01.png` (bad IDAT checksum) and `xdtn0g01.png` (missing IDAT). [Unverified: names recalled, not fetched.]

### Entry Prediction

> [!question] Entry Prediction  
> A PNG's first `IDAT` chunk has its 4-byte length overwritten with `B2 D0 5E 00` (3,000,000,000). The file is 22,279 bytes. Predict two things. (1) What does a reader that trusts the length do in Python? (2) Does a mature library such as Pillow report an error?
>
> > [!check]- Answer & Why  
> > (1) Python slicing never raises past the end of a `bytes` object, so the "3 GB" read silently returns the 22,180 bytes that exist. The zlib decoder then fails with `incorrect data check`, because the slice includes chunk headers and CRCs that are not compressed data. A C reader that preallocates `length` bytes would try the 3 GB allocation instead. [Inference]
> >
> > (2) I predicted an error and was wrong. Pillow opened and loaded the file without complaint, yet its pixels differed from the correct ones (shown below). A silent wrong answer is worse than a crash, which is why we validate against an independent check.

### Conceptual Why + Worked Example

**Why a length cannot be trusted but a tag can.** The length is one of four bytes that tell you where the next box starts. Corrupt it and every later boundary is wrong. The tag text (`IDAT`) is a fixed 4-byte string that you can search for anywhere. The CRC then acts as a witness: it covers type plus data but not the length, so a damaged length leaves the data's CRC valid. That gives you an independent way to confirm your re-derived boundaries.

**Layout, as a rule you can reuse:**

```mermaid
flowchart TD
  A[Read 4-byte length at chunk start] --> B{8 + len + 4 <= bytes left?}
  B -- yes --> C[Trust it; check CRC; move to next chunk]
  B -- no --> D[Resync: scan forward for IDAT / IEND tags]
  D --> E{Any IDAT found?}
  E -- no --> G[Stop and re-triage]
  E -- yes --> F[Slice data between tags; verify each CRC; join all IDAT data]
  F --> H[One zlib decompressobj over the joined bytes]
```

**Lab (all steps).** Image: Ubuntu 24.04.5 LTS container. Packages: `xxd` 2:9.1.0016-1ubuntu7.20, `file` 1:5.45-3build1, `python3` 3.12.3 (zlib runtime 1.3), matplotlib 3.11.2, Pillow 13.0.0 (pip). All are free; nothing is licensed.

**Step 1: baseline walk of the intact file.** The walker (`walk.py`) prints each chunk and flags any that overrun EOF:

```python
import struct, sys
d = open(sys.argv[1],'rb').read()
if d[:8] != b'\x89PNG\r\n\x1a\n': print('bad sig'); sys.exit(1)
p = 8
while p + 8 <= len(d):
    ln, = struct.unpack('>I', d[p:p+4]); t = d[p+4:p+8]
    end = p + 8 + ln + 4                      # header + data + CRC
    flag = '' if end <= len(d) else '  <-- OVERRUNS EOF (len %d > %d left)' % (ln, len(d)-p-8)
    print('%06x %-4s len=%d%s' % (p, t.decode('latin1'), ln, flag))
    if flag: break
    p = end
```

```text
$ python3 walk.py logo2.png
000008 IHDR len=13
000021 bKGD len=6
000033 pHYs len=9
000048 tIME len=7
00005b IDAT len=8192
002067 IDAT len=8192
004073 IDAT len=5756
0056fb IEND len=0
```

Three `IDAT` chunks. Remember them for the misconception check in Step 4.

**Step 2: damage, then detect.** The patch is one 4-byte write at offset `0x5b`:

```python
b = bytearray(open('broken.png','rb').read())
b[0x5b:0x5f] = bytes.fromhex('b2d05e00')   # 3,000,000,000 big-endian
open('broken.png','wb').write(b)
```

```text
$ file broken.png
broken.png: PNG image data, 542 x 130, 8-bit/color RGBA, non-interlaced
$ xxd -s 0x58 -l 16 broken.png
00000058: 8e68 1cb2 d05e 0049 4441 5478 daec 5d77  .h...^.IDATx..]w
$ python3 walk.py broken.png     # (last line)
00005b IDAT len=3000000000  <-- OVERRUNS EOF (len 3000000000 > 22180 left)
```

*Decision:* `file(1)` still says "PNG image data" because it only reads the header (see the signature-database rule from earlier units). The trigger is the walker's overrun flag, which is the length sanity check in code form: `22180 < 3,000,000,000`, so the length is false.

**Step 3: resync by tags.** The idea: every chunk's data runs from `tag+4` to `next_tag-8`, because the next tag is preceded by its own 4-byte length and the current chunk's 4-byte CRC.

```python
import re, struct, zlib, sys
d = open(sys.argv[1], 'rb').read()
tags = [m.start() for m in re.finditer(rb'IDAT|IEND', d)]
print('tag offsets:', [(hex(t), d[t:t+4].decode()) for t in tags])
payload = b''
for i, t in enumerate(tags):
    if d[t:t+4] != b'IDAT': continue
    nxt = tags[i+1]                      # next tag start
    data = d[t+4 : nxt-8]                # minus CRC(4) and next length field(4)
    crc, = struct.unpack('>I', d[nxt-8:nxt-4])
    ok = zlib.crc32(d[t:nxt-8]) == crc   # CRC covers type + data
    print('IDAT @%#x data=%d crc_ok=%s' % (t-4, len(data), ok))
    payload += data
o = zlib.decompressobj(); raw = o.decompress(payload)
print('concatenated IDAT bytes:', len(payload), '-> decompressed:', len(raw), 'eof:', o.eof)
print('expected 130 rows * (1 + 542*4) =', 130*(1+542*4))
```

```text
$ python3 resync.py broken.png
tag offsets: [('0x5f', 'IDAT'), ('0x206b', 'IDAT'), ('0x4077', 'IDAT'), ('0x56ff', 'IEND')]
IDAT @0x5b data=8192 crc_ok=True
IDAT @0x2067 data=8192 crc_ok=True
IDAT @0x4073 data=5756 crc_ok=True
concatenated IDAT bytes: 22140 -> decompressed: 281970 eof: True
expected 130 rows * (1 + 542*4) = 281970
```

Why each check matters: all three CRCs pass, so the boundaries are right. `eof: True` means the zlib stream ended cleanly. The decompressed size equals `130 × (1 + 542×4)`: 130 rows, each a filter byte plus 542 RGBA pixels of 4 bytes. I also compared the result against the intact file's scanlines and they were identical.

**Step 4: refute "each IDAT is its own stream."** Decompress only the first chunk's data from the intact file:

```text
first IDAT alone: got 119944 of 281970 bytes, eof = False
```

`eof = False` means the stream is unfinished; the compressed bytes continue in the next `IDAT`. The three chunks are one zlib stream cut into pieces, so you must join them before decompressing.

**Step 5: repair with the minimal edit.** Length = `(next_tag - 8) - (tag + 4)` = `(0x206b - 8) - (0x5f + 4)` = 8192. Patch it and compare:

```text
$ cmp fixed.png logo2.png && echo "fixed.png byte-identical to original"
fixed.png byte-identical to original
```

**The failed path inside the repair (observed).** My first attempt used `0x206b - 8 - 0x5f`, forgetting the `+4` for the tag itself, and got 8196. The validate loop caught it immediately: the walker's next chunk printed a garbage type and `len=1229209940 <-- OVERRUNS EOF`. The cost was one wrong byte and one re-run. That is the validate-by-parser loop doing its job.

**Alternatives rejected.** Recomputing every length from scratch is slower and risks new mistakes. Trusting the bad length is what Step 2 killed. Opening it in Pillow came next, and the next section shows why that fails too.

### Faded Example

Same lab, new file. `cut.png` is the intact file cut after the second `IDAT` with `head -c $((0x4073)) logo2.png`. It is 16,499 bytes, has two `IDAT` tags, and no `IEND`. When I ran `resync.py` on it, it crashed:

```text
    nxt = tags[i+1]                      # next tag start
          ~~~~^^^^^
IndexError: list index out of range
```

> [!question] Fill the missing steps  
> (a) Why did the script crash? (b) What should the end boundary of the *last* `IDAT` be when no tag follows? (c) What result do you expect from `decompressobj` on the joined payload, and what should you conclude about the missing data? (d) Pillow said `OSError: image file is truncated` on this file. Why is that less informative than your own result?
>
> > [!check]- Answer & Why  
> > (a) The loop looks one tag ahead, and the final `IDAT` has no next tag, so the index runs off the list. The script assumed an `IEND` always exists. (b) Use the end of the file as the boundary. If the file ends exactly at a chunk end, drop the last 4 bytes as the CRC; if it ends mid-chunk, there is no CRC, so keep everything after `tag+4`, then note that the CRC cannot be checked for that chunk. (c) Expect `eof` to be `False`, because the zlib trailer lives in the missing third chunk, but the streaming decompressor should still return the prefix that decodes. Run it and record the byte count; I did not run this variant, so I give no number. The conclusion is that a missing trailer does not mean missing data: the early rows are recoverable. (d) Pillow reports only "truncated". It does not tell you which layer broke, how much decoded, or where.

### Boundary Conditions & Failure Modes

| Situation | What you see | What to do |
| --- | --- | --- |
| A tag-like string occurs inside compressed data | A false extra `IDAT` hit | The CRC check fails for that candidate; discard it. Random 4-byte matches are rare (about 1 in 4.3 billion per position) but not impossible. |
| Length is wrong but small enough to fit in the file | Sanity check passes; next "chunk" has a garbage type | The sanity check only catches overruns. Always check CRC and the type of every chunk too. |
| The tag bytes themselves are damaged | No `IDAT` hits | Stop and re-triage: pixel data is missing. A hidden payload is not in this chunk list. |
| Trailing `IEND` missing | Script crashes (as in the faded example) | Use end-of-file as the boundary and expect `eof: False`. |
| A convenient library "just opens it" | No error, wrong pixels | Compare against an independent check. See below. |

**Hand versus tool, observed.** Pillow 13.0.0 loaded `broken.png` in three lines with no error. Its pixels differed from `fixed.png` in 63,737 of 281,840 bytes, and the first differing row was 55. That row matches the first `IDAT`'s 119,944 decompressed bytes, which is 55 whole rows plus a partial one (each row is 2,169 bytes). My reading, an [Inference]: Pillow followed the false 3 GB length and consumed the next chunk's header bytes as if they were compressed data.

The tool was faster to type and wrong. The by-hand path took longer but was the only one that named the broken field, validated every boundary, and proved the result with `cmp`. Record your own times in the Exit Check.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Starting from your own copy of `logo2.png`, patch the length field of the **second** `IDAT` (it starts at offset `0x2067`) to `00 00 00 10`. (1) Run your walker. Does the sanity check fire? (2) Using only tag positions, state the correct length and patch it back. (3) Prove success with `cmp`. (4) Also open the damaged file in Pillow and compare its pixels to the intact file. State which route was faster to run and which you would trust, and why. Do not look at the Worked Example.
>
> > [!check]- Answer & Why  
> > (1) Probably not on the first chunk: 16 bytes fits easily inside the file, so the length-sanity check does not fire there. The next "chunk" would start in the middle of compressed data, so expect a garbage type and likely an overrun a step later. [Inference] Run it and record what you see. (2) The tag for the second `IDAT` is at `0x206b` and the next `IDAT` tag is at `0x4077`. Length = `(0x4077 - 8) - (0x206b + 4)` = `0x2000` = 8192. (3) Write `00 00 20 00` at `0x2067`; `cmp` against the original should report no difference. (4) Pillow may or may not complain; the lesson is to verify pixels, not trust "OK". Trust the by-hand route, because its checks (CRC, expected size, `cmp`) are independent of the decoder you are testing.

> [!question] Transfer: a file whose resync finds zero `IDAT` hits  
> You run the resync script on an unknown PNG-signature file and the tag list is empty. Name the conclusion, the wrong hypothesis it kills, and your next action.
>
> > [!check]- Answer & Why  
> > Conclusion: the pixel data is gone or the tag bytes are damaged; there is nothing to decompress. It kills the hypothesis "the length is just wrong; resync will rescue the image". The stop condition you wrote down in advance fires: re-triage with the fixed order (head `xxd`, strings, entropy, tail). Do not keep tweaking the chunk walker; extraction of anything hidden is outside this chunk list.

### Retention Anchors

**Decision triggers:**

- A chunk's `8 + length + 4` exceeds the bytes left → the length is false; resync by tags.
- zlib says `incorrect data check` or a viewer shows wrong pixels → suspect a boundary, not the pixels.
- No `IDAT` hit after resync → stop and re-triage.

**Invariants:**

- The CRC covers type plus data, not the length, so a bad length leaves a valid CRC on the data.
- `IDAT` data runs from `tag+4` to `next_tag-8`.
- All `IDAT` payloads join into **one** zlib stream; the first alone gave 119,944 of 281,970 bytes with `eof = False`.
- Expected raw size = `height × (1 + width × bytes_per_pixel)`; here 281,970.

**Common error traps:**

- Off-by-four on the tag (8196 instead of 8192) → caught by the walker on re-run.
- Trusting `file(1)` or a library "OK" as proof → compare against an independent check.
- Assuming an `IEND` always exists → use end-of-file as the boundary.

**Spiral links:** ch05.it01 (minimal edit and validate loop) → Step 5; ch04.it01 (chunk walking) → Step 1; ch03.it03 (zlib frames, streaming decompress) → faded example.

**Related Topics:** PngSuite corrupt files (`xcsn0g01.png`, `xdtn0g01.png`; [Unverified] names), ch05.it01, ch04.it01, ch03.it03.

**Next Steps:** Time yourself on the exit problem, with and without a tool, and log both in your solve log. Then continue to ch06.it01 (The Peel Loop: Identify, Decode, Re-Identify in Chains and Timed Integration).
