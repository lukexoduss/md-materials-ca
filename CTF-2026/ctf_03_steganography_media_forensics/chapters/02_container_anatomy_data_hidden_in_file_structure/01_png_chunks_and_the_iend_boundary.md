## PNG Chunks and the IEND Boundary

### Advance Organizer

**Where you are:** Chapter 2 (Container Anatomy), unit 11 of 36. Chapter 1 taught you to check that a file's *declared* size matches its *actual* size. Chapter 0 taught you to read fixed-offset fields from a header, with endianness. This unit applies both to PNG.

**The problem:** A PNG can open as a normal image and still carry data in two places a viewer never shows: text stored inside the file, and extra bytes after the image's logical end. You will learn to account for every byte of the file, so you never have to guess.

**Three terms, defined now:**

- **Chunk:** a self-describing block inside a PNG. It holds a length, a 4-letter type, the data, and a 4-byte checksum (CRC32).
- **Ancillary chunk:** an optional chunk. Viewers can skip it and still draw the image. The type's first letter is lowercase. (This is bit 5 of that byte, which you can isolate with the mask `0x20`.)
- **Trailing bytes:** anything in the file after the last chunk.

> [!note] Provenance and environment (read before trusting any output below)
>
> - **Provenance:** My sandbox had no network access, so I could not fetch and hash a retired, publicly archived challenge PNG. I will not cite a challenge I could not verify. Every output below comes from a small **lab sample built by a script printed in this unit**. It contains no real flag. Its hashes are given so you can confirm you rebuilt the same bytes. The "Field Run" step sends you to a retired archived PNG of your choice.
> - **Environment actually used:** Ubuntu 24.04.5 · Python 3.12.3 · `binutils` 2.42-4ubuntu2.10 (`strings`) · `file` 1:5.45-3build1 · `xxd` 2:9.1.0016-1ubuntu7.20.
> - **Your pinned Debian/Kali image:** The walker uses only the Python standard library, so its output depends only on the file's bytes. [Inference] A Debian 12 run should print identical walker output. `file` and `strings` wording may differ slightly between versions.
> - **Licensing:** Every tool here is free. Nothing needs hardware or a paid licence.

> [!question] Entry Prediction  
> A 429-byte file is described by `file` as a valid 8×8 PNG. A tool says the image data "ends" at byte 283. You have not looked inside yet. (1) Are the remaining 146 bytes more likely ignored garbage or deliberately placed data? (2) What is the *cheapest* observation that separates the two?
>
> Commit to an answer before reading on.

> [!check]- Answer & Why  
> Neither "likely" is justified yet. **Ignored by the viewer** does not mean **meaningless**. A decoder stops reading at the end of the image, and that says nothing about what the bytes are. The cheapest separating observation is the first 4 to 16 bytes of the leftover region read as hex. This reuses your CTF01 magic-byte skill: if they match a known file signature, the bytes are structured and deliberate. This unit tests exactly that.

### Concrete-to-Abstract Model

**Concrete case (observed).** Here is the tail of the lab file, as a hexdump from offset 276:

```
# Env: Ubuntu 24.04.5, xxd 2:9.1.0016-1ubuntu7.20
$ xxd -s 276 -l 32 lab_trailer.png
00000114: 454e 44ae 4260 8250 4b03 0414 0000 0000  END.B`.PK.......
00000124: 0000 0021 5068 ec7c 3920 0000 0020 0000  ...!Ph.|9 ... ..
```

Read it left to right:

- `45 4e 44` is the last three letters of the chunk type `IEND`. The `I` sits at offset 275, just before this window.
- `ae 42 60 82` (offsets 279 to 282) is the 4-byte checksum.
- `50 4b 03 04` starts at offset **283**. That is the ZIP local-file-header signature from CTF01. It sits *after* the image's logical end.

**Representational view.** The file is a sequence of boxes. Each chunk has the same four-part anatomy.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 250" role="img" aria-label="(svg_diagram) PNG chunk anatomy and file layout with offsets" font-family="monospace" font-size="12">  
<title>(svg_diagram) PNG chunk anatomy and file layout, lab_trailer.png (not to scale)</title>  
<text x="10" y="18" fill="currentColor" font-weight="bold">One chunk = 12 bytes of overhead + L bytes of data</text>  
<rect x="10" y="28" width="120" height="44" fill="none" stroke="currentColor" />  
<text x="70" y="48" fill="currentColor" text-anchor="middle">length</text>  
<text x="70" y="64" fill="currentColor" text-anchor="middle">4 B, big-endian = L</text>  
<rect x="130" y="28" width="120" height="44" fill="none" stroke="currentColor" />  
<text x="190" y="48" fill="currentColor" text-anchor="middle">type</text>  
<text x="190" y="64" fill="currentColor" text-anchor="middle">4 ASCII letters</text>  
<rect x="250" y="28" width="260" height="44" fill="none" stroke="currentColor" />  
<text x="380" y="48" fill="currentColor" text-anchor="middle">data</text>  
<text x="380" y="64" fill="currentColor" text-anchor="middle">exactly L bytes</text>  
<rect x="510" y="28" width="120" height="44" fill="none" stroke="currentColor" />  
<text x="570" y="48" fill="currentColor" text-anchor="middle">CRC32</text>  
<text x="570" y="64" fill="currentColor" text-anchor="middle">4 B checksum</text>  
<text x="10" y="110" fill="currentColor" font-weight="bold">Whole file (offsets observed; boxes not to scale)</text>  
<rect x="10" y="120" width="60" height="50" fill="none" stroke="currentColor" />  
<text x="40" y="150" fill="currentColor" text-anchor="middle">sig</text>  
<rect x="70" y="120" width="70" height="50" fill="none" stroke="currentColor" />  
<text x="105" y="150" fill="currentColor" text-anchor="middle">IHDR</text>  
<rect x="140" y="120" width="70" height="50" fill="none" stroke="currentColor" />  
<text x="175" y="150" fill="currentColor" text-anchor="middle">tEXt</text>  
<rect x="210" y="120" width="70" height="50" fill="none" stroke="currentColor" />  
<text x="245" y="150" fill="currentColor" text-anchor="middle">zTXt</text>  
<rect x="280" y="120" width="70" height="50" fill="none" stroke="currentColor" />  
<text x="315" y="150" fill="currentColor" text-anchor="middle">IDAT</text>  
<rect x="350" y="120" width="70" height="50" fill="none" stroke="currentColor" />  
<text x="385" y="150" fill="currentColor" text-anchor="middle">IEND</text>  
<rect x="420" y="120" width="260" height="50" fill="none" stroke="currentColor" stroke-dasharray="6 4" />  
<text x="550" y="150" fill="currentColor" text-anchor="middle">trailing bytes (146 B)</text>  
<text x="10" y="190" fill="currentColor">0</text>  
<text x="62" y="190" fill="currentColor">8</text>  
<text x="124" y="190" fill="currentColor">33</text>  
<text x="194" y="190" fill="currentColor">84</text>  
<text x="258" y="190" fill="currentColor">176</text>  
<text x="332" y="190" fill="currentColor">271</text>  
<text x="404" y="190" fill="currentColor">283</text>  
<text x="640" y="190" fill="currentColor">429</text>  
<text x="10" y="225" fill="currentColor">Walker end offset = 283 (IEND logical end). Dashed region = parsed by nobody.</text>  
</svg>

**Abstract invariant.** Every byte of a well-formed PNG belongs to exactly one place: the 8-byte signature, or one chunk. If a chunk starts at offset $p$ and its length field says $L$, the next chunk starts at:

$$
\text{next} = p + 4 + 4 + L + 4 = p + 12 + L
$$

**IEND** is the chunk that marks the logical end of the image. Its $L$ is 0, so it is exactly 12 bytes. The leftover count is:

$$
\text{trailing} = \text{file size} - (\text{end of IEND})
$$

A trailing count above 0 means "something lives outside the format's accounting."

### Where text hides inside chunks

Ancillary text chunks come in three types. You will need all three:

| Chunk | Layout of its data | Does `strings` see the text? |
| --- | --- | --- |
| `tEXt` | keyword, one `00` byte, then plain text | Yes, it is stored readable |
| `zTXt` | keyword, `00`, one method byte, then **deflate-compressed** text | **No**, the bytes are compressed |
| `iTXt` | keyword plus flags and language fields, then text that may be compressed | Only if it is uncompressed |

Deflate is the same compression idea as your CTF01 gzip layer. Compressed bytes look like noise to `strings`. Here is the real `zTXt` data from the lab file:

```
# Env: Ubuntu 24.04.5, xxd 2:9.1.0016-1ubuntu7.20
$ xxd -s 83 -l 32 lab_trailer.png
00000053: 7500 0000 507a 5458 7444 6573 6372 6970  u...PzTXtDescrip
00000063: 7469 6f6e 0000 78da 0dca c10d 8030 0c03  tion..x......0..
```

After `Description`, the two `00` bytes are the keyword terminator and the method byte. Then comes `78 da`, a typical zlib header, followed by compressed bytes that no text tool can read.

### Worked → Faded Practice + Misconception Repair

#### Step 0: build the lab files and fix their identity

You need the evidence discipline from earlier chapters: a hash before, a hash after, and files opened read-only.

```python
# build_lab.py   (Python 3.12.3, standard library only)
import struct, zlib, zipfile, io
def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
sig = b"\x89PNG\r\n\x1a\n"
ihdr = struct.pack(">IIBBBBB", 8, 8, 8, 0, 0, 0, 0)
raw = b"".join(b"\x00" + bytes((x * 32 + y) % 256 for x in range(8)) for y in range(8))
idat = zlib.compress(raw, 9)
text = b"Comment\x00lab sample, nothing hidden here"
ztxt = b"Description\x00\x00" + zlib.compress(b"lab sample: this sentence is only visible after inflating the chunk", 9)
zbuf = io.BytesIO()
with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_STORED) as z:
    zi = zipfile.ZipInfo("note.txt", date_time=(2020, 1, 1, 0, 0, 0))
    z.writestr(zi, b"lab trailer payload, not a flag\n")
png = sig + chunk(b"IHDR", ihdr) + chunk(b"tEXt", text) + chunk(b"zTXt", ztxt) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")
open("lab_clean.png", "wb").write(png)
open("lab_trailer.png", "wb").write(png + zbuf.getvalue())
```

```
$ python3 build_lab.py && sha256sum lab_*.png
f86972be2730c5cfce9e199ff5caf0775dc387ea7f0934b1a9568fae14d0a64b  lab_clean.png
44c745b2aee5cc38525763be323d55e38c8c91b1d26840afafad42fffedd66b0  lab_trailer.png
```

If your hashes differ, stop and fix the build before continuing. Every later number depends on identical bytes.

#### Steps 1 to 3: a reason before every tool

The first rule of this unit is that no tool runs without a stated reason. Here is the order, with the alternatives rejected:

| # | Probe | Triggering artifact | Reason (why now) | Rejected alternative |
| --- | --- | --- | --- | --- |
| 1 | `file` | Unknown file | About 1 s, confirms the type from magic bytes | Opening in a viewer: tells you the picture, not the structure |
| 2 | `strings -n 8` | Type confirmed as PNG | About 1 s, a cheap check for plain-text chunks and readable trailers | Trusting it as complete: it is blind to compressed text |
| 3 | Chunk walker | Any PNG | Accounts for every byte, with offsets, lengths and CRC status | Running more steganography tools: no stated reason, which is the roulette signature |

```
# Env: Ubuntu 24.04.5 · file 1:5.45-3build1 · binutils 2.42-4ubuntu2.10
$ file lab_trailer.png
lab_trailer.png: PNG image data, 8 x 8, 8-bit grayscale, non-interlaced
$ strings -n 8 lab_trailer.png
'tEXtComment
lab sample, nothing hidden here
PzTXtDescription
note.txtlab trailer payload, not a flag
note.txtPK
```

Two observations from `strings`:

- `file` reports a normal PNG and says nothing about the 146 extra bytes.
- `strings` printed the `tEXt` sentence but **not** the `zTXt` sentence.

The trailer text appears only because I built the ZIP with `ZIP_STORED` (no compression). A deflated member would hide it the same way `zTXt` does.

#### The walker (provided code; you can read it, not yet write it)

```python
# pngwalk.py   (Python 3.12.3, standard library only)
import struct, sys, zlib
data = open(sys.argv[1], "rb").read()
size = len(data)
assert data[:8] == b"\x89PNG\r\n\x1a\n", "not a PNG signature"
pos, n = 8, 0
print(f"file size = {size}")
while pos + 12 <= size:
    length, ctype = struct.unpack(">I4s", data[pos:pos+8])
    body = data[pos+8:pos+8+length]
    stored = struct.unpack(">I", data[pos+8+length:pos+12+length])[0]
    ok = (zlib.crc32(ctype + body) & 0xffffffff) == stored
    note = ""
    if ctype == b"tEXt":
        k, _, v = body.partition(b"\x00"); note = f"{k.decode()}={v.decode('latin-1')!r}"
    elif ctype == b"zTXt":
        k, _, rest = body.partition(b"\x00")
        note = f"{k.decode()}={zlib.decompress(rest[1:]).decode('latin-1')!r}"
    print(f"#{n} off={pos:<5} len={length:<4} type={ctype.decode():<4} crc={'OK' if ok else 'BAD'} {note}")
    pos += 12 + length; n += 1
    if ctype == b"IEND": break
print(f"walker end offset = {pos}")
print(f"trailing bytes    = {size - pos}")
if size > pos:
    t = data[pos:pos+16]
    print("trailing head hex =", t.hex(" "))
    print("trailing head asc =", "".join(chr(b) if 32 <= b < 127 else "." for b in t))
```

How it works: `">I4s"` reads a big-endian 4-byte length plus a 4-letter type. The CRC line recomputes the checksum and compares it with the stored one. Treat that line as provided: in this unit `OK`/`BAD` is only recorded, and what a `BAD` means is a later unit's work. The walker decodes only `tEXt` and `zTXt`. If you meet an `iTXt` chunk it is listed but **not** decoded, so log it as *unread* in your coverage ledger.

```
$ python3 pngwalk.py lab_trailer.png
file size = 429
#0 off=8     len=13   type=IHDR crc=OK 
#1 off=33    len=39   type=tEXt crc=OK Comment='lab sample, nothing hidden here'
#2 off=84    len=80   type=zTXt crc=OK Description='lab sample: this sentence is only visible after inflating the chunk'
#3 off=176   len=83   type=IDAT crc=OK 
#4 off=271   len=0    type=IEND crc=OK 
walker end offset = 283
trailing bytes    = 146
trailing head hex = 50 4b 03 04 14 00 00 00 00 00 00 00 21 50 68 ec
trailing head asc = PK..........!Ph.
```

Check the arithmetic by hand: the signature is 8 bytes, and the five chunks add $5 \times 12 = 60$ bytes of overhead plus $13+39+80+83+0 = 215$ bytes of data. That gives $8 + 60 + 215 = 283$. The file is 429, so $429 - 283 = 146$ trailing bytes.

#### The failed path: two wrong hypotheses, killed by artifacts

| Wrong hypothesis (claim) | Supporting artifact | Falsifying artifact |
| --- | --- | --- |
| **H1:** "Bytes after IEND are ignored, therefore garbage." | `file` says it is a valid PNG and does not mention the extra bytes. | `trailing head hex = 50 4b 03 04`, a ZIP signature. Garbage does not start with a valid archive header. |
| **H2:** "`strings` finds all text chunks." | `strings` printed the `tEXt` sentence. | The walker shows a `zTXt` sentence that `strings` never printed. The data is deflate-compressed. |

The correction in plain words: "ignored by the decoder" describes what the *image decoder* does. It says nothing about whether the bytes carry data.

> [!warning] Timebox and stop rule (novice: 30 min total)  
> About 5 min for steps 1 and 2, about 15 min typing in and running the walker, and about 10 min filling in the ledger.
>
> **Stop and re-triage if:** the walker's end offset equals the file size **and** no ancillary chunk contains non-trivial text. That result is a **bounded null**. It means "no PNG-structure hiding found by these probes," not "nothing is hidden."

#### Faded practice

> [!question] Faded step 1: complete the walker  
> In the listing, the line `pos += 12 + length; n += 1` advances to the next chunk. Suppose someone wrote `pos += length` instead. For `lab_trailer.png`, what would `pos` equal after chunk #0 (IHDR at offset 8, `len=13`), and what would the next line read?

> [!check]- Answer & Why  
> `pos` would become $8 + 13 = 21$, not 33. The next read would start in the middle of IHDR's data and read garbage as a length and type. The missing term is the **12 bytes of overhead**: 4 length + 4 type + 4 CRC. Walking by length alone forgets that each chunk wraps its data.

> [!question] Faded step 2: offset arithmetic  
> A different PNG begins its chunk list as `IHDR off=8 len=13` and then `tEXt off=33 len=200`. At what offset does the next chunk start?

> [!check]- Answer & Why  
> $33 + 12 + 200 = 245$. Same invariant: $\text{next} = p + 12 + L$.

> [!question] Faded step 3: apply the stop rule to a real run  
> Here is the real walker output for the *clean* lab file:
>
> 
>
```
file size = 283
#0 off=8     len=13   type=IHDR crc=OK
#1 off=33    len=39   type=tEXt crc=OK Comment='lab sample, nothing hidden here'
#2 off=84    len=80   type=zTXt crc=OK Description='lab sample: this sentence is only visible after inflating the chunk'
#3 off=176   len=83   type=IDAT crc=OK
#4 off=271   len=0    type=IEND crc=OK
walker end offset = 283
trailing bytes    = 0
```
>
> Does the stop rule fire? What is the next move?

> [!check]- Answer & Why  
> It does **not** fire. The offsets match (283 = 283), but the rule needs *both* conditions, and here an ancillary chunk contains readable text. Apply the payload plausibility check from earlier: the `tEXt` string is plain, and the inflated `zTXt` string is ordinary text with no magic bytes and no flag shape. In this lab file that is the end of the trail. On a real challenge file you would log the text, check it for flag shape, and decide whether it is bait or a carrier.

#### Field Run on a retired archived PNG (you do this one)

1. **Choose a file.** Pick a PNG from a **retired**, publicly archived CTF with a published writeup. Do not use anything from a live competition. [Unverified] I cannot vouch for any specific archive's current availability, so check that the writeup is public first.
2. **Fix its identity.** Run `sha256sum` and record it. Mount or copy the file read-only (`chmod 444`), and re-run `sha256sum` at the end to confirm nothing changed. No output is claimed here because it is your file.
3. **Run the sweep in order.** Do `file`, then `strings -n 8`, then the walker, writing one reason per tool *before* you run it.
4. **Predict first.** Before the walker's last two lines print, add the chunk sizes by hand and write down where you expect trailing bytes to start.
5. **Follow the branch table below** and log each probe in a coverage ledger.

```mermaid
flowchart TD
  A["Walker output: offsets, lengths, CRC, trailing count, text"] --> B{"trailing bytes > 0?"}
  B -- yes --> C["Read first 16 bytes as hex: known magic?"]
  C -- "magic hit" --> D["Log in ledger: carving is the next unit"]
  C -- "no magic" --> E["Entropy-by-offset on the trailing region"]
  B -- no --> F{"Any text chunk with non-trivial text?"}
  F -- yes --> G["Decode it, then run the payload plausibility check"]
  F -- no --> H["STOP: log bounded null result, re-triage"]
```

The branch table's cases:

- A `crc=BAD` on any chunk: log the chunk number and continue. Interpreting it is a later unit.
- An `iTXt` chunk: log it as *unread* in the coverage ledger, because this walker does not decode it.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In two or three sentences, explain (a) why the chunk walker can find trailing bytes that `file` never mentions, and (b) why `strings` alone cannot rule out hidden text in a PNG.

> [!check]- Answer & Why  
> (a) `file` identifies the type from the header and reports image properties. It does not check that the file ends where the format says it should. The walker adds up $p + 12 + L$ chunk by chunk and compares the end of IEND to the real file size, so the leftover count is explicit. (b) `strings` only prints runs of printable characters, so deflate-compressed text in `zTXt` (or compressed `iTXt`) looks like noise and is skipped. A clean `strings` result bounds only the *uncompressed* text; it does not prove absence.

> [!question] Novel application: transfer to another container  
> A WAV audio file is also a sequence of chunks. Each one has a 4-letter ID, then a 4-byte **little-endian** size, then data, and no checksum. Chunk data is padded with one extra byte when its size is odd. Describe what you would change in the walker's `struct` format string and in its advance step to walk a WAV's chunks.

> [!check]- Answer & Why  
> The format string becomes `"<4sI"` (ID first, then a little-endian integer), instead of `">I4s"`. The header is 8 bytes, not 12, and there is no CRC to compare. The advance step becomes $\text{next} = p + 8 + L + (L \bmod 2)$, where the last term is the pad byte for odd sizes. The *invariant* is unchanged: every byte belongs to a chunk, so walking to the end and comparing against file size exposes leftover bytes. Only the field order, byte order, and overhead change.

### Retention Anchors

**Core primitives**

- **Chunk** = 4-byte length ($L$, big-endian) + 4-letter type + $L$ data bytes + 4-byte CRC32.
- **IEND** = the logical end of the image; a zero-length chunk of 12 bytes.
- **Ancillary text chunks** (`tEXt`, `zTXt`, `iTXt`) are optional carriers. `zTXt` is compressed, and `iTXt` may be.

**Causal edges**

- Each chunk costs $12 + L$ bytes, so adding them up predicts the logical end exactly.
- The logical end versus the actual file size gives the trailing count, which turns "something feels off" into a number.
- Deflate compression makes `zTXt` text look like noise, so `strings` misses it and the walker's decoder finds it.
- A decoder ignoring bytes after IEND does not make them garbage. A magic-byte hit shows structure.

**Boundary conditions**

- **Timebox:** 30 min for a novice. **Stop and re-triage** if the walker's total equals the file size and no ancillary chunk has non-trivial text.
- A null result is bounded by the probes run: it says nothing about pixel contents or the walker's blind spots (such as an unread `iTXt`).
- This unit only *locates* trailing bytes and identifies their magic. Extracting them is the next unit's work.
- A `crc=BAD` is a ledger note here, not a conclusion.

**Next:** ch02.it02 applies the same accounting idea to JPEG's marker-based layout.
