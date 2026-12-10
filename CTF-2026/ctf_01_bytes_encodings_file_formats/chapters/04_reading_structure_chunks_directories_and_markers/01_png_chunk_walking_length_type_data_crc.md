## PNG Chunk Walking: Length, Type, Data, CRC

### Advance Organizer

**Goal:** hand-walk the first three chunks of a real PNG in `xxd`, then write a walker that prints offset, type, length and "CRC ok?" for every chunk up to `IEND`.

**Terms**

- **Chunk:** one self-describing record inside a file.
- **CRC32:** a 4-byte checksum, a number computed from some bytes so that a change in them can be detected. You met it in the gzip trailer.
- **Big-endian:** the most significant byte comes first, so `00 00 00 0d` is 13.
- **Decoder:** any program that turns file bytes into pixels, such as an image viewer.

**Refresher**

- `struct.unpack('>I', b)` reads a 4-byte big-endian unsigned integer.
- The PNG magic number is `89 50 4E 47 0D 0A 1A 0A`.
- gzip ends with a CRC32 and a length, both little-endian.

**Trigger:** a file claims to be PNG, by magic number or extension.

**Decision:** validate it chunk by chunk.

| Rejected alternative | Why it is not enough |
| --- | --- |
| Open it in an image viewer | It may silently tolerate damage, or fail without saying where |
| `file` | Guesses from signatures and header fields; the broken sample below still passes |
| `strings` or entropy | Gives hints, but no chunk boundaries |

**Timebox (50 min):** prediction and layout 5, hand walk 15, walker 15, broken samples 5, exit check 10.

**Stop and re-triage if** the first chunk is not `IHDR` with length 13. The header is damaged: go to ch05.it01.

### Lab Setup

> **Provenance:** every output below was captured on **Ubuntu 24.04.5, not the pinned Debian/Kali lab**, because their mirrors were unreachable from the authoring machine. Behaviour on Debian/Kali is `[Unverified]`. Run it in your pinned image and record your own versions.

| Package | Version observed (Ubuntu) |
| --- | --- |
| `xxd` | 2:9.1.0016-1ubuntu7.20 |
| `python3` | 3.12.3-0ubuntu2.1 |
| `pngcheck` | 3.0.3-3 |
| `file` | 1:5.45-3build1 |
| `python3-pil` (Pillow, an image library) | 10.2.0-1ubuntu1.5 |
| `imagemagick` | 8:6.9.12.98+dfsg1-5.2build2 |
| `coreutils` / `gzip` / `curl` | 9.4-3ubuntu6.3 / 1.12-1ubuntu3.2 / 8.5.0-2ubuntu10.16 |

The samples come from **PngSuite**, Willem van Schaik's public set of PNG test images, which includes deliberately broken files. This uses a third-party GitHub mirror pinned to one commit, so check the hashes.

```bash
# Debian stable or Kali-rolling, inside your lab container, as root
apt-get update && apt-get install -y xxd file pngcheck python3 python3-pil imagemagick curl
dpkg -s xxd file pngcheck python3 python3-pil imagemagick | grep -E '^(Package|Version)'

mkdir -p ~/pnglab && cd ~/pnglab
B=https://raw.githubusercontent.com/lunapaint/pngsuite/8cd768dd0d0063195174d0d01cacbd5a7d1e5605/png
for f in basn0g01 basn2c08 ct1n0g04 xc1n0g08 xcsn0g01 xdtn0g01 xhdn0g08 xlfn0g04; do
  curl -sSfO "$B/$f.png"
done
sha256sum *.png
```

Expected hashes:

```text
c8b1364d7771dd2f5a1b2d7d633abcf3f48dafee608558ecd2e5fc98f61894cd  basn0g01.png
c90e86090a625661b19960cafdde6e347d6e32d73837aaae533f66dd3f099506  basn2c08.png
259116f8ecf849d83d824688eb02b4575aed11980f02ab6fb123281c25a6459d  ct1n0g04.png
4059f7e6a1c5bac1801f70e09f9ec1e1297dcdce34055c13ab2703d6d9613c7e  xc1n0g08.png
71e4b2826f61556eda39f3a93c8769b14d3ac90f135177b9373061199dbef39a  xcsn0g01.png
f9d1fb2a708703518368c392c74765a6e3e5b49dbb9717df3974452291032df9  xdtn0g01.png
318864720c8fc0dbe4884035f2183cc3bd3d92ec60d447879982942600e9fe2e  xhdn0g08.png
968fd21abb8acf40fbca90676de3abcb3a6e35b01ba7a3b9190184eafb99c83d  xlfn0g04.png
```

> [!question] Entry Prediction  
> Here are the first 48 bytes of a known-good PNG. After the 8-byte signature comes a record made of: a 4-byte length, a 4-byte type, the data, and a 4-byte CRC.
>
> 
>
```text
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
00000010: 0000 0020 0000 0020 0100 0000 005b 0147  ... ... .....[.G
00000020: 5900 0000 0467 414d 4100 0186 a031 e896  Y....gAMA....1..
```
>
> 1. At what offset does the **second** record start?
> 2. Which bytes do you think the first CRC is computed over?

> [!check]- Answer & Why
>
> 1. **0x21.** The first record starts at 0x08 and its length field says 13. The length counts **data only**, so the record occupies 4 + 4 + 13 + 4 = 25 bytes. 8 + 25 = 33 = 0x21. If you got 0x15, you forgot that the type and CRC are outside the length.
> 2. **Type plus data** (bytes 0x0c to 0x1c). The length field is excluded. "The CRC covers the whole chunk" is the natural guess, and it is wrong. You will watch it fail below.

### Conceptual Why + Worked Example

#### Concept 1: the chunk layout

A PNG is the 8-byte signature followed by a row of chunks. It is the header-plus-payload idea from network layering, repeated back to back.

```mermaid
flowchart LR
    L["Length<br/>4 bytes, big-endian<br/>counts Data only"] --> T["Type<br/>4 bytes, ASCII"]
    T --> D["Data<br/>Length bytes"]
    D --> C["CRC32<br/>4 bytes, big-endian"]
    T -. "input to CRC" .-> C
    D -. "input to CRC" .-> C
    L -. "tells the walker where Data ends" .-> D
```

- **Length first:** a reader can skip a chunk it does not understand.
- **Type:** says how to interpret the data.
- **CRC last:** lets the reader check each chunk on its own, so a failure has a location.

The one formula you need, where `pos` is where the length field starts:

$$
\text{next pos} = \text{pos} + 12 + \text{length}
$$

The specification caps length at $2^{31}-1$. Treat it as untrusted input and check that it fits inside the file.

#### Concept 2: IHDR, the 13-byte image header

`IHDR` must be the first chunk.

| Data offset | Size | Field | Meaning and legal values |
| --- | --- | --- | --- |
| 0 | 4 | width | pixels, big-endian |
| 4 | 4 | height | pixels, big-endian |
| 8 | 1 | bit depth | bits per sample (one number within a pixel): 1, 2, 4, 8, 16 |
| 9 | 1 | colour type | 0 grey, 2 RGB, 3 palette (colour lookup table), 4 grey+alpha, 6 RGB+alpha. Alpha means transparency |
| 10 | 1 | compression | 0 (DEFLATE in a zlib frame) |
| 11 | 1 | filter | 0 (the standard per-row pre-processing applied before compression) |
| 12 | 1 | interlace | 0 none, 1 progressive multi-pass order |

Not every bit depth works with every colour type. Grey allows all five, palette allows 1, 2, 4, 8, and the other three allow only 8 and 16.

#### Concept 3: what the CRC covers

CRC32 is computed over **type + data**, not the length and not itself. It is the same CRC32 that gzip uses, so Python's `zlib.crc32` computes it.

#### Worked step 1: hand-walk three chunks

Artifact: PngSuite `basn0g01.png`, 164 bytes.

```bash
xxd basn0g01.png
```

```text
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
00000010: 0000 0020 0000 0020 0100 0000 005b 0147  ... ... .....[.G
00000020: 5900 0000 0467 414d 4100 0186 a031 e896  Y....gAMA....1..
00000030: 5f00 0000 5b49 4441 5478 9c2d ccb1 0903  _...[IDATx.-....
00000040: 300c 05d1 ebd2 04b2 4a20 0b7a 346f 9015  0.......J .z4o..
00000050: 3c82 c18d 0a61 4507 51f1 e08a 2faa ead2  <....aE.Q.../...
00000060: a484 6cce a925 5306 e753 3457 12e2 11b2  ..l..%S..S4W....
00000070: 21bf 4b26 3d1b 4273 2525 5e8b dab2 9e6f  !.K&=.Bs%%^....o
00000080: 6aca 3069 2e9d 2961 6ee9 6f30 65f0 bf1f  j.0i..)an.o0e...
00000090: 1087 492f d02f 14c9 0000 0000 4945 4e44  ..I/./......IEND
000000a0: ae42 6082                                .B`.
```

| Chunk start | Length | Type | Data | CRC | Next start, and why |
| --- | --- | --- | --- | --- | --- |
| 0x08 | `0000000d` = 13 | `IHDR` | 0x10–0x1c | `5b014759` at 0x1d | 8 + 12 + 13 = 33 = **0x21** |
| 0x21 | `00000004` = 4 | `gAMA` (display brightness) | `000186a0` | `31e8965f` at 0x2d | 33 + 12 + 4 = 49 = **0x31** |
| 0x31 | `0000005b` = 91 | `IDAT` (compressed pixels) | 0x39–0x93 | `d02f14c9` at 0x94 | 49 + 12 + 91 = 152 = **0x98** |

**Self-check:** at 0x98 you find length 0, then `IEND`, the end marker. The CRC ends at byte 164, the file size. Landing on a readable type each time shows your arithmetic is right.

In this file's single `IDAT`, the data begins `78 9c`: the zlib header you already know.

**IHDR decoded by hand:** width `00000020` = 32, height 32, bit depth 1, colour type 0 (grey), then 0, 0, 0.

**By tool:**

```bash
python3 -c "import struct; d=open('basn0g01.png','rb').read(); print(struct.unpack('>IIBBBBB', d[16:29]))"
```

```text
(32, 32, 1, 0, 0, 0, 0)
```

`I` is a 4-byte integer and `B` a 1-byte integer, so the format totals 13 bytes.

#### Worked step 2: check one CRC without writing code

gzip already computes CRC32. Feed it exactly the type and data of `IHDR`: 17 bytes starting at offset 12. `tail -c +13` counts from 1.

```bash
tail -c +13 basn0g01.png | head -c 17 | gzip -c | tail -c 8 | xxd -p
```

```text
5947015b11000000
```

The first four bytes, `59 47 01 5b`, are the CRC in gzip's **little-endian** order. Reversed, that is `5b014759`, matching the PNG's **big-endian** field. The other four are ISIZE: 0x11 = 17 bytes, confirming you sliced the right amount.

#### Worked step 3: write the walker

Save this as `pngwalk.py`.

```python
#!/usr/bin/env python3
import struct, sys, zlib

SIG = b'\x89PNG\r\n\x1a\n'
data = open(sys.argv[1], 'rb').read()

if data[:8] != SIG:
    sys.exit(f'STOP: bad signature {data[:8].hex()}')
if data[8:16] != b'\x00\x00\x00\x0dIHDR':
    sys.exit(f'STOP: first chunk is not IHDR/13: {data[8:16].hex()}')

pos = 8
while pos < len(data):
    if pos + 12 > len(data):
        sys.exit(f'0x{pos:04x} TRUNCATED: {len(data) - pos} bytes left, a chunk needs 12')
    length, ctype = struct.unpack('>I4s', data[pos:pos+8])
    end = pos + 12 + length
    name = ctype.decode('latin-1')
    if end > len(data):
        sys.exit(f'0x{pos:04x} {name!r} len={length} TRUNCATED: ends at {end}, file is {len(data)}')
    stored = struct.unpack('>I', data[end-4:end])[0]
    calc = zlib.crc32(data[pos+4:end-4])
    verdict = 'ok' if calc == stored else f'BAD stored={stored:08x} calc={calc:08x}'
    print(f'0x{pos:04x} {name!r} len={length} crc {verdict}')
    pos = end
    if ctype == b'IEND':
        print(f'bytes after IEND: {len(data) - pos}')
        break
else:
    sys.exit('STOP: ran out of file before IEND')
```

#### Why each part is there

| Code | Reason |
| --- | --- |
| `sys.argv[1]` | the filename you type after the script name |
| two `if` gates | refuse to walk when the starting point cannot be trusted |
| `'>I4s'` | big-endian length, then 4 raw type bytes |
| `end = pos + 12 + length` | your hand formula |
| both `TRUNCATED` checks | slicing past the end does not raise an error in Python; it silently returns fewer bytes |
| `data[pos+4:end-4]` | skips the length at the front and the CRC at the back |
| `'latin-1'` | can decode any byte, so a garbage type cannot crash the script |
| `{stored:08x}` | 8 hex digits, padded with zeros |
| `while ... else` | `else` runs only if the loop ended without `break`, meaning no `IEND` was seen |

```bash
python3 pngwalk.py basn0g01.png
```

```text
0x0008 'IHDR' len=13 crc ok
0x0021 'gAMA' len=4 crc ok
0x0031 'IDAT' len=91 crc ok
0x0098 'IEND' len=0 crc ok
bytes after IEND: 0
```

It matches the hand walk. If bytes remain after `IEND`, treat that as a tail-inspection finding.

#### Worked step 4: cross-check with an existing tool

```bash
pngcheck -v basn0g01.png
```

```text
File: basn0g01.png (164 bytes)
  chunk IHDR at offset 0x0000c, length 13
    32 x 32 image, 1-bit grayscale, non-interlaced
  chunk gAMA at offset 0x00025, length 4: 1.0000
  chunk IDAT at offset 0x00035, length 91
    zlib: deflated, 32K window, default compression
  chunk IEND at offset 0x0009c, length 0
No errors detected in basn0g01.png (4 chunks, -28.1% compression).
```

(One machine-specific `zlib warning: different version` line is omitted from this and later `pngcheck` output.)

**Trap:** `pngcheck` reports the offset of the **type** field. Your walker reports the **length** field. They differ by 4.

**Hand or tool?** The tool is far faster. The hand walk earns its time when a tool stops with an error, and you need to read the bytes at that spot yourself. State your own timings in your solve log.

#### The failed path: "the CRC covers the whole chunk"

**Wrong hypothesis:** include the length field in the CRC. Make a copy of the walker with that one change:

```bash
sed 's/crc32(data\[pos+4:end-4\])/crc32(data[pos:end-4])/' pngwalk.py > pngwalk_wrong.py
python3 pngwalk_wrong.py basn0g01.png
```

```text
0x0008 'IHDR' len=13 crc BAD stored=5b014759 calc=2041bc84
0x0021 'gAMA' len=4 crc BAD stored=31e8965f calc=72f3de55
0x0031 'IDAT' len=91 crc BAD stored=d02f14c9 calc=058a4cad
0x0098 'IEND' len=0 crc BAD stored=ae426082 calc=ea2460f7
bytes after IEND: 0
```

**Evidence that kills it:** every chunk of a known-good file fails, while `gzip` and `pngcheck` accept it. When *every* check fails, suspect your checker before the file.

#### Second refutation: "the viewer failed, so it is not a PNG"

Artifact: PngSuite `xhdn0g08.png`.

```bash
file xhdn0g08.png
python3 -c "
from PIL import Image
try:
    im = Image.open('xhdn0g08.png'); im.load(); print('loaded', im.size, im.mode)
except Exception as e: print(type(e).__name__ + ':', e)
"
python3 pngwalk.py xhdn0g08.png
```

```text
xhdn0g08.png: PNG image data, 32 x 32, 8-bit grayscale, non-interlaced
UnidentifiedImageError: cannot identify image file 'xhdn0g08.png'
0x0008 'IHDR' len=13 crc BAD stored=4353554d calc=56112528
0x0021 'gAMA' len=4 crc ok
0x0031 'IDAT' len=65 crc ok
0x007e 'IEND' len=0 crc ok
bytes after IEND: 0
```

Pillow stands in for a viewer here. It says it "cannot identify" the file. The walker shows a complete PNG chunk structure with **one** bad CRC, in `IHDR`. It is a damaged PNG, and you know where.

### Faded Example

Artifact: PngSuite `ct1n0g04.png`. It contains `tEXt` chunks, which hold a keyword, a `00` byte, then text.

```bash
xxd -l 144 ct1n0g04.png
```

```text
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
00000010: 0000 0020 0000 0020 0400 0000 0093 e1c8  ... ... ........
00000020: 2900 0000 0467 414d 4100 0186 a031 e896  )....gAMA....1..
00000030: 5f00 0000 0e74 4558 7454 6974 6c65 0050  _....tEXtTitle.P
00000040: 6e67 5375 6974 654f 55cf 4c00 0000 3174  ngSuiteOU.L...1t
00000050: 4558 7441 7574 686f 7200 5769 6c6c 656d  EXtAuthor.Willem
00000060: 2041 2e4a 2e20 7661 6e20 5363 6861 696b   A.J. van Schaik
00000070: 0a28 7769 6c6c 656d 4073 6368 6169 6b2e  .(willem@schaik.
00000080: 636f 6d29 8ecc 471f 0000 0038 7445 5874  com)..G....8tEXt
```

> [!question] Fill the gaps  
> The third chunk starts at 0x31.
>
> 1. Its length, type, keyword, text and CRC are: ____
> 2. The fourth chunk starts at ____ and the fifth at ____.
> 3. The IHDR bit depth and colour type are: ____
> 4. Complete the core of the walker without looking back:
>
> 
>
```python
length, ctype = struct.unpack(____, data[pos:pos+____])
end = ____
calc = zlib.crc32(data[____:____])
pos = ____
```

> [!check]- Answer & Why
>
> 1. Length `0000000e` = 14, type `tEXt`, keyword `Title`, text `PngSuite`, CRC `4f55cf4c`. Check: 5 + 1 + 8 = 14, so the `00` separator counts as data.
> 2. 0x31 + 12 + 14 = **0x4b**. Its length is `0x31` = 49, so the fifth starts at 0x4b + 12 + 49 = **0x88**. The 12 is the length, type and CRC fields.
> 3. Bit depth **4**, colour type **0** (bytes 0x18 and 0x19).
> 4. The code:
>
> 
>
```python
length, ctype = struct.unpack('>I4s', data[pos:pos+8])
end = pos + 12 + length
calc = zlib.crc32(data[pos+4:end-4])
pos = end
```
>
> `pos+4` drops the length from the CRC input, and `end-4` drops the stored CRC.
>
> Verify with `python3 pngwalk.py ct1n0g04.png`. Observed lines 3 to 5:
>
> 
>
```text
0x0031 'tEXt' len=14 crc ok
0x004b 'tEXt' len=49 crc ok
0x0088 'tEXt' len=56 crc ok
```

### Boundary Conditions & Failure Modes

#### The header gate fires

Artifact: PngSuite `xlfn0g04.png`.

```bash
xxd -l 16 xlfn0g04.png
python3 pngwalk.py xlfn0g04.png
```

```text
00000000: 8950 4e47 0a0a 1a0a 0000 000a 4948 4452  .PNG........IHDR
STOP: bad signature 89504e470a0a1a0a
```

The signature's `0d` has become `0a`. The `IHDR` length also reads 10 instead of 13. This pattern is consistent with a text-mode conversion that rewrote carriage-return bytes. Both gates would fail, so **stop and go to ch05.it01**. Do not walk on with a length you cannot trust.

#### The file is cut short

This input is a deliberate 100-byte prefix of the real sample:

```bash
head -c 100 basn0g01.png > cut100.png
python3 pngwalk.py cut100.png
```

```text
0x0008 'IHDR' len=13 crc ok
0x0021 'gAMA' len=4 crc ok
0x0031 'IDAT' len=91 TRUNCATED: ends at 152, file is 100
```

The walker locates the break. Record it and route to ch05.it01.

#### Every CRC is ok, yet the file is invalid

Artifact: `xc1n0g08.png`. The walker prints `ok` for all four chunks, but:

```bash
pngcheck -v xc1n0g08.png
```

```text
File: xc1n0g08.png (138 bytes)
  chunk IHDR at offset 0x0000c, length 13:  invalid image type (1)
ERRORS DETECTED in xc1n0g08.png
```

Colour type 1 does not exist. A matching CRC says the stored checksum agrees with the bytes. It says nothing about whether the values are legal, or who wrote them. Anyone can compute a CRC32.

#### Summary

| Observation | Meaning | Action |
| --- | --- | --- |
| Signature or first-chunk gate fails | header damaged, or not a PNG | stop; ch05.it01 or re-triage |
| `TRUNCATED` | declared length does not fit | inspect that offset; the file may be cut, or the length wrong |
| One `BAD` | stored CRC and type+data disagree | note the chunk; the mismatch alone does not say which side changed |
| All `BAD` | likely a checker bug | test on a known-good file |
| All `ok`, decoder rejects | rule broken above the checksum level | check IHDR values and required chunks |

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Close this page's code. From a blank file, write a walker that prints (offset, type, length, CRC ok?) until `IEND`. Confirm it passes `basn2c08.png`, then run it on `xcsn0g01.png`.
>
> 1. Which chunk fails, at what offset, with what stored and calculated values?
> 2. Find the stored value in `xxd`. What does it look like in ASCII?
> 3. Run the Pillow snippet from above on this file. Predict the result first.
> 4. Which was faster, finding the fault by hand or by tool, and why?

> [!check]- Answer & Why  
> `basn2c08.png` should show `IHDR` 13, `gAMA` 4, `IDAT` 72, `IEND` 0 at 0x0008, 0x0021, 0x0031, 0x0085, all ok.
>
> 1. Observed for `xcsn0g01.png`:
>
> 
>
```text
0x0008 'IHDR' len=13 crc ok
0x0021 'gAMA' len=4 crc ok
0x0031 'IDAT' len=91 crc BAD stored=4353554d calc=d02f14c9
0x0098 'IEND' len=0 crc ok
bytes after IEND: 0
```
>
> 2. The bytes at 0x94 are `43 53 55 4d`, which is `CSUM`: a marker placed in this test file.
> 3. Pillow prints `loaded (32, 32) 1`. **It loads without complaint.** ImageMagick (`identify -regard-warnings xcsn0g01.png`) reports an `IDAT: CRC error`. Same bytes, different tolerance, so "it opens" does not prove "it is intact".
> 4. The tool should win: it checks every chunk at once, and you cannot realistically compute CRC32 over 95 bytes in your head. The hand work is what tells you which bytes the tool's offset and values refer to.
>
> If your walker flagged *every* chunk, your CRC slice includes the length.

> [!question] Transfer: a case you have not seen  
> For `xdtn0g01.png`, the walker prints:
>
> 
>
```text
0x0008 'IHDR' len=13 crc ok
0x0021 'gAMA' len=4 crc ok
0x0031 'IEND' len=0 crc ok
bytes after IEND: 0
```
>
> Pillow nevertheless fails with `OSError: cannot load this image`. Is this a PNG? What is wrong, and what check would you add to the walker?

> [!check]- Answer & Why  
> It has PNG structure, but it is **invalid: there is no `IDAT` chunk**, so there are no pixels. The specification requires `IHDR`, at least one `IDAT`, and `IEND`. `pngcheck` reports `no IDAT chunks`.
>
> Per-chunk checks can only judge chunks that exist. Add a whole-file check: set `seen = set()` before the loop, run `seen.add(ctype)` inside it, and warn at `IEND` if `b'IDAT' not in seen`.

**Pass criterion:** the three-chunk hand walk and an unaided walker both agree with `pngcheck` (after the 4-byte offset adjustment), within 50 minutes.

### Retention Anchors

**Decision triggers**

- Claims to be PNG → walk it, do not just view it.
- First chunk is not `IHDR`/13 → stop, ch05.it01.
- Every CRC fails → test your checker on a known-good file.

**Invariants**

- Layout: length (4, big-endian), type (4), data, CRC (4, big-endian).
- `next = pos + 12 + length`
- CRC input = type + data.
- `IHDR` data = width 4, height 4, then five 1-byte fields.

**Error traps**

- Adding only `length` to reach the next chunk.
- Including the length field in the CRC.
- Reading gzip's little-endian CRC as if it were PNG's big-endian field.
- Mixing up `pngcheck` offsets (type field) with walker offsets (length field).
- Treating "viewer opens it" or "viewer rejects it" as a verdict on structure.

**Sources:** [RFC 2083, PNG Specification 1.0](https://www.rfc-editor.org/rfc/rfc2083) · [PngSuite page](https://libpng.org/pub/png/pngsuite.html) · [PngSuite mirror used for the samples](https://github.com/lunapaint/pngsuite)
