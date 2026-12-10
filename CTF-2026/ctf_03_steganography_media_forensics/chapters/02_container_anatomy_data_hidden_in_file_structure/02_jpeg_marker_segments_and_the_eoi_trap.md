## JPEG Marker Segments and the EOI Trap

### Advance Organizer

**Where you are.** Chapter 2 is about data hidden in file *structure*, not in pixels or samples. In the last unit you walked a PNG chunk by chunk to its IEND chunk. This unit does the same job for JPEG, which has one extra trap.

**Prerequisites, one sentence each.**

- *Reading a binary header by offset (ch00.it03):* fields sit at fixed offsets, and a multi-byte number depends on byte order. `00 17` is 23 only if you read it big-endian (most significant byte first).
- *PNG chunks and the IEND boundary (ch02.it01):* a PNG is a list of length-type-data-CRC32 records, and the image logically ends at IEND, not at whatever bytes follow.

**Problem solved.** You get a JPEG and have 25 minutes. Where does the image *really* end, and which byte ranges before that end are not pixels? Those two answers tell you whether bytes exist after the image and which carriers to read.

**Why this probe now.** The earlier sweep steps were identity probes: type, magic bytes, metadata, strings. This is the first probe that answers a *structure* question, and one run of a short script answers it. Without it, every later "found something" claim has no boundary to stand on.

**Timebox: 25 minutes for a novice.** Stop and re-triage if the structure-derived end equals the file size and no APPn or COM segment holds readable data. Both terms are defined below.

> [!question] Entry Prediction  
> `Canon_40D.jpg` is a public sample (7,958 bytes). A flat byte search for `FF D9`, the two bytes the format reserves for "end of image", finds hits at offsets **2496** and **7956**. Commit to answers before reading on:
>
> 1. Which hit is the end of the image?
> 2. If you pick the first, how many bytes would you then call "appended data"?
> 3. What single observation would settle it?

> [!check]- Answer & Why  
> **The second hit is the end.** The first hit at 2496 ends at offset 2498, so picking it makes 7958 − 2498 = **5,460 bytes** of "appended data". Most of those bytes are real image data and decoder settings.  
> A flat search treats the file as an undifferentiated stream, so it can only list candidates. Only the file's own structure says which candidate is the end. The settling observation is a *walk*: start at the beginning and hop from record to record using each record's length field. If a hit lies inside a hop, it is data, not structure.

### Concrete-to-Abstract Model

#### Concrete: the bytes

Here are 16 bytes from `Canon_40D.jpg`, starting at offset `0x9b8`:

```text
000009b8: fd68 abe5 7dc9 e63f ffd9 ffe2 0c58 4943  .h..}..?.....XIC
```

`ff d9` sits at `0x9c0`, but the very next bytes are `ff e2 0c58`, which is another record, with length `0x0c58` = 3160 and `IC…` (the start of the text `ICC_PROFILE`). An image that has ended does not continue with a valid record, so this `ff d9` ended something smaller than the image.

#### Representational: the same file, to scale

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 260" role="img" font-family="sans-serif" font-size="11" fill="currentColor" stroke="none" style="max-width:100%;height:auto">  
<title>Byte map of Canon_40D.jpg drawn to scale, showing the thumbnail's EOI inside APP1 (svg_diagram)</title>  
<rect x="30" y="90" width="640" height="44" fill="none" stroke="currentColor" />  
<rect x="31.6" y="90" width="199.3" height="44" fill="`#4a90d9`" fill-opacity="0.30" stroke="currentColor" />  
<text x="131" y="116" text-anchor="middle">APP1 Exif 0x14–0x9c2</text>  
<line x1="120.1" y1="134" x2="120.1" y2="140" stroke="currentColor" />  
<line x1="230.9" y1="134" x2="230.9" y2="140" stroke="currentColor" />  
<rect x="120.1" y="140" width="110.8" height="34" fill="`#e8a33d`" fill-opacity="0.40" stroke="currentColor" />  
<text x="175.5" y="155" text-anchor="middle" font-size="10">thumbnail JPEG</text>  
<text x="175.5" y="168" text-anchor="middle" font-size="10">SOI 0x460 … EOI 0x9c0</text>  
<rect x="230.9" y="90" width="254.3" height="44" fill="`#7a7a7a`" fill-opacity="0.25" stroke="currentColor" />  
<text x="358" y="116" text-anchor="middle">APP2 ICC_PROFILE 0x9c2–0x161c</text>  
<rect x="485.2" y="90" width="25.4" height="44" fill="`#9b6bd1`" fill-opacity="0.35" stroke="currentColor" />  
<rect x="510.6" y="90" width="159.2" height="44" fill="`#3aa876`" fill-opacity="0.30" stroke="currentColor" />  
<text x="590" y="108" text-anchor="middle">entropy-coded scan</text>  
<text x="590" y="123" text-anchor="middle" font-size="10">0x1758–0x1f14 (pixels)</text>  
<line x1="31" y1="88" x2="31" y2="54" stroke="currentColor" />  
<text x="30" y="48">SOI + APP0 JFIF (20 bytes)</text>  
<line x1="498" y1="88" x2="498" y2="54" stroke="currentColor" />  
<text x="498" y="48" text-anchor="middle">decoder setup: DQT, SOF0, DHT, SOS header</text>  
<line x1="669.8" y1="88" x2="669.8" y2="72" stroke="`#2a9d4b`" stroke-width="2" />  
<text x="670" y="68" text-anchor="end" fill="`#2a9d4b`">real EOI 0x1f14</text>  
<line x1="230.7" y1="84" x2="230.7" y2="200" stroke="`#d0342c`" stroke-width="2" stroke-dasharray="4 3" />  
<text x="236" y="196" fill="`#d0342c`">first FF D9 at 0x9c0 = the thumbnail's EOI, inside APP1 (the trap)</text>  
<text x="30" y="232" font-size="10">Bar drawn to scale: 640 px = 7,958 bytes (1 px ≈ 12.4 bytes). Offsets in hex.</text>  
</svg>

#### Abstract: vocabulary and the invariant

A **marker** is the byte `FF` followed by a code byte that is not `00`. A **segment** is a marker, then a 2-byte big-endian length `L`, then data. `L` counts its own 2 bytes plus the data, but not the marker. So:

$$
\text{next marker offset} = \text{marker offset} + 2 + L
$$

Check it on the file above. APP1 starts at `0x14` with $L = 2476$, so $20 + 2 + 2476 = 2498 = \text{0x9c2}$, exactly where APP2 begins.

| Bytes | Name | Has length? | What it holds |
| --- | --- | --- | --- |
| `FF D8` | SOI (start of image) | no | begins the file |
| `FF E0`–`FF EF` | APP0–APP15 | yes | application blocks (JFIF, EXIF, XMP, ICC profile) that a decoder skips |
| `FF FE` | COM | yes | free-text comment |
| `FF DB`, `FF C0`, `FF C4` | DQT, SOF0, DHT | yes | decoder setup: how to rebuild pixels, plus the image dimensions |
| `FF DA` | SOS (start of scan) | header only | the **entropy-coded scan** (the compressed pixel data) follows |
| `FF D9` | EOI (end of image) | no | the logical end |

Inside the scan, a real `FF` data byte is always written `FF 00`, so a marker cannot appear there by accident. Restart markers `FF D0`–`FF D7` can appear in the scan and are skipped.

**Invariant (the Walk Rule).** The image ends at the `FF D9` reached by walking SOI → segments (each skipped by its own length) → SOS → scan. An `FF D9` inside a segment's length-delimited span is data, not structure.

**Contrast with the PNG you already know.**

|  | PNG chunk | JPEG segment |
| --- | --- | --- |
| Record | length, type, data, CRC32 | marker, length, data (no checksum) |
| Next record at | offset + 12 + length | marker offset + 2 + $L$ |
| Logical end | IEND | EOI (`FF D9`) |
| Text/metadata carriers | tEXt, zTXt, iTXt | COM and APPn |

### Worked → Faded Practice + Misconception Repair

#### The decision before the action

**Trigger.** `file` says JPEG, and the question is "what exists besides pixels, and is anything after the image?"

**Candidate probes, ordered by information gain per second:**

| Probe | Cost | What it can tell you | Verdict |
| --- | --- | --- | --- |
| Flat `FF D9` search | seconds | how many candidate ends exist | list candidates only, never decide |
| **Marker walk** | one run, a few minutes to read | the real end, every carrier, every byte range that is not pixels | **run now** |
| `strings -n 8` | seconds | readable text in carriers | after the walk, so you know which range explains each hit |
| Entropy-by-offset map | seconds | foreign regions in low-entropy data | defer. [Inference] Scan data and a compressed payload are both high-entropy, so level alone cannot tell them apart. |

**Timebox [Estimate, novice]:** setup and type check 3 min, flat search 2, run and read the walk 8, confirm the thumbnail boundary 5, decide and record 5, buffer 2 = 25 min.

**Stop and re-triage if** the structure-derived end equals the file size and no APPn or COM segment holds readable data.

**Provenance.** The evidence is public sample files from `github.com/ianare/exif-samples` (`jpg/Canon_40D.jpg`, `jpg/Nikon_D70.jpg`, `jpg/Pentax_K10D.jpg`). Pin them by sha256, not by branch URL. I walked 13 files from that archive. Every one ended exactly at its file size, so none contains bytes after the image. This unit therefore teaches the walk and the stop rule on clean files, and I did not invent a payload. Appended-data cases need a retired challenge file. Add one with a verified sha256 before you claim an extraction.

#### Worked example: Canon_40D.jpg

**Step 0 — Fixture.** Reason: pin the evidence, so every offset below is reproducible.

```text
# Course image: your pinned Debian/Kali Dockerfile. Evidence mounted read-only.
# Captured here on Ubuntu 24.04.5 (Debian family), not Kali. Same package names; run
#   `exiftool -ver` and record your own version, but the offsets do not depend on the distro.
# Packages: libimage-exiftool-perl 12.76+dfsg-1 (exiftool 12.76), xxd 2:9.1.0016-1ubuntu7.20,
#   Python 3.12.3 (stdlib only). Licensed tools needed: none. All three are free.
$ sha256sum Canon_40D.jpg        # run again after the sweep and compare
6bfdabd4fc33d112283c147acccc574e770bbe6fbdbc3d4da968ba7b606ecc2f  Canon_40D.jpg
```

**Step 1 — Type check.** Reason: one second, and it confirms the container and gives dimensions to cross-check later.

```text
$ file Canon_40D.jpg
Canon_40D.jpg: JPEG image data, JFIF standard 1.01, resolution (DPI), density 72x72, segment length 16, Exif Standard: [TIFF image data, little-endian, direntries=11, manufacturer=Canon, model=Canon EOS 40D, orientation=upper-left, xresolution=166, yresolution=174, resolutionunit=2, software=GIMP 2.4.5, datetime=2008:07:31 10:38:11, GPS-Data], baseline, precision 8, 100x68, components 3
```

**Step 2 — Flat search, to list candidates.** Reason: this is the shortcut a roulette player takes. Run it deliberately so the failure is on the record.

```text
$ python3 - <<'EOF'
import re
d=open('Canon_40D.jpg','rb').read()
print('size',len(d))
print('FFD8 at',[m.start() for m in re.finditer(b'\xff\xd8',d)])
print('FFD9 at',[m.start() for m in re.finditer(b'\xff\xd9',d)])
EOF
size 7958
FFD8 at [0, 1120]
FFD9 at [2496, 7956]
```

Two starts and two ends is the signature of a second, nested image. Write the hypothesis ledger now:

| ID | Claim | Supporting artifact | Falsifying artifact |
| --- | --- | --- | --- |
| H1 | The first `FF D9` (2496) is the end, so 5,460 bytes are appended | a hit exists at 2496 | any proof that 2496 lies inside a segment's span |
| H2 | 1120 to 2498 is a complete embedded JPEG, and the real end is 7956 | a walk that shows a segment spanning 1120 to 2498 | a walk with no segment spanning that range |

**Step 3 — Walk the markers.** Reason: it is the only probe that can falsify H1, because it asks "inside a segment?" instead of "is the byte there?". This is provided code, so audit-level reading is enough.

```python
# jpegwalk.py — Python 3.12.3, stdlib only
import struct, sys
d = open(sys.argv[1], 'rb').read()
i = 0
print(f"file size = {len(d)}")
assert d[0:2] == b'\xff\xd8'
print(f"{i:#08x}  FFD8  SOI")
i = 2
while i < len(d):
    assert d[i] == 0xFF, f"expected FF at {i:#x}"
    m = d[i+1]
    if m == 0xD9:
        print(f"{i:#08x}  FFD9  EOI   <- structural end; bytes after = {len(d)-(i+2)}")
        break
    (L,) = struct.unpack(">H", d[i+2:i+4])
    tag = f"FF{m:02X}"
    print(f"{i:#08x}  {tag}  len={L:<5} next={i+2+L:#08x}  head={d[i+4:i+4+12]!r}")
    if m == 0xDA:  # SOS: entropy-coded scan follows
        j = i + 2 + L
        while True:
            j = d.index(b'\xff', j)
            nxt = d[j+1]
            if nxt == 0x00 or 0xD0 <= nxt <= 0xD7:
                j += 2; continue
            break
        print(f"          scan data {i+2+L:#08x}..{j:#08x} ({j-(i+2+L)} bytes)")
        i = j
        continue
    i += 2 + L
```

Observed output:

```text
$ python3 jpegwalk.py Canon_40D.jpg
file size = 7958
0x000000  FFD8  SOI
0x000002  FFE0  len=16    next=0x000014  head=b'JFIF\x00\x01\x01\x01\x00H\x00H'
0x000014  FFE1  len=2476  next=0x0009c2  head=b'Exif\x00\x00II*\x00\x08\x00'
0x0009c2  FFE2  len=3160  next=0x00161c  head=b'ICC_PROFILE\x00'
0x00161c  FFDB  len=67    next=0x001661  head=b'\x00\x0b\x08\x08\n\x08\x07\x0b\n\t\n\r'
0x001661  FFDB  len=67    next=0x0016a6  head=b'\x01\x0c\r\r\x11\x0f\x11!\x12\x12!E'
0x0016a6  FFC0  len=17    next=0x0016b9  head=b'\x08\x00D\x00d\x03\x01\x11\x00\x02\x11\x01'
0x0016b9  FFC4  len=26    next=0x0016d5  head=b'\x00\x00\x03\x01\x01\x01\x01\x00\x00\x00\x00\x00'
0x0016d5  FFC4  len=54    next=0x00170d  head=b'\x10\x00\x02\x01\x03\x02\x04\x04\x04\x04\x04\x07'
0x00170d  FFC4  len=24    next=0x001727  head=b'\x01\x00\x03\x01\x01\x00\x00\x00\x00\x00\x00\x00'
0x001727  FFC4  len=33    next=0x00174a  head=b'\x11\x00\x02\x02\x02\x02\x03\x01\x01\x01\x00\x00'
0x00174a  FFDA  len=12    next=0x001758  head=b'\x03\x01\x00\x02\x11\x03\x11\x00?\x00\xe38'
          scan data 0x001758..0x001f14 (1980 bytes)
0x001f14  FFD9  EOI   <- structural end; bytes after = 0
```

**How to read it.**

- The APP1 hop runs from `0x14` to `0x9c2`. Both 1120 (`0x460`) and 2496 (`0x9c0`) fall inside it, which falsifies H1 and fits H2.
- The SOF0 head `08 | 00 44 | 00 64` is 8-bit precision, height 68, width 100, matching `file`'s `100x68`. Your walker is reading the structure correctly.
- The walk never needed to look at offset 1120 or 2496. It hopped over them by length.

**Step 4 — Confirm with two independent artifacts.** Reason: one probe can mislead you, but two separate probes agreeing is strong evidence.

```text
$ xxd -s 0x45c -l 32 Canon_40D.jpg
0000045c: 0100 0000 ffd8 ffe0 0010 4a46 4946 0001  ..........JFIF..
0000046c: 0100 0001 0001 0000 ffdb 0043 000b 0808  ...........C....
$ exiftool -ThumbnailOffset -ThumbnailLength -Comment Canon_40D.jpg
Thumbnail Offset                : 1120
Thumbnail Length                : 1378
$ exiftool -b -ThumbnailImage Canon_40D.jpg | exiftool -ImageSize -FileType -
Image Size                      : 68x46
File Type                       : JPEG
$ exiftool -ImageSize -FileType Canon_40D.jpg
Image Size                      : 100x68
File Type                       : JPEG
```

At `0x460` there is a second SOI followed by its own `ffe0 0010 JFIF`, so the thumbnail is a whole small JPEG. EXIF stores it that way. $1120 + 1378 = 2498 = \text{0x9c2}$, the end of APP1. The thumbnail is 68×46 and the main image is 100×68. No `Comment` line printed, so this file has no COM segment.

**Step 5 — Decide and record.** H1 is falsified by the APP1 span and by `ffd9` being followed by a valid APP2 marker (`0c58` = 3160, matching the walker's APP2 length). H2 is supported. The structure-derived end is $\text{0x1f14} + 2 = \text{0x1f16} = 7958$, equal to the file size, so no bytes follow the image.

The stop condition's second half asks whether any APPn or COM holds readable data. The APP1 does, so a quick `strings` reads it:

```text
$ strings -n 8 Canon_40D.jpg | head -8
Canon EOS 40D
GIMP 2.4.5
2008:07:31 10:38:11
2008:05:30 15:56:01
2008:05:30 15:56:01
)$+*($''-2@7-0=0''8L9=CEHIH+6OUNFT@GHE
!E.'.EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE
%&'()*456789:CDEFGHIJSTUVWXYZcdefghijstuvwxyz
```

The first five lines are ordinary camera and editing metadata, with no flag-shaped text. [Inference] The last three lines are bytes from the decoder-setup tables (quantization and Huffman) that happen to be printable. **Record the result as a null, bounded by the probes you ran:** type check, flat search, marker walk, and thumbnail check. Not yet run: entropy-by-offset and anything later in the sweep.

#### Faded step: finish the walk yourself

Evidence is `Nikon_D70.jpg` (14,034 bytes = `0x36d2`, sha256 `8e2a627b96ca71c20129161f46bda3d338407da99bd11b1055adb27af27d7ef5`). The same flat search, printing hex offsets, gave SOI hits at `0x0` and `0x254` and EOI hits at `0x8f6` and `0x36d0`. Your walk so far: APP0 at `0x2`, then APP1 (Exif) at `0x14` with $L = 2274$.

```text
$ xxd -s 0x8f8 -l 32 Nikon_D70.jpg
000008f8: fffe 0017 636f 6d6d 656e 7420 696e 2047  ....comment in G
00000908: 494d 5020 322e 342e 35ff e114 7768 7474  IMP 2.4.5...whtt
```

> [!question] Your turn
>
> 1. Where does the APP1 end, and which EOI hit lies inside it?
> 2. What marker is at `0x8f8`? How many data bytes does it carry, where is the next marker, and what is the data?
> 3. Which EOI hit is the image's end? Name evidence beyond "it is the last one".

> [!check]- Answer & Why
>
> 1. $0x14 + 2 + 2274 = 2296 = \text{0x8f8}$. The hit at `0x8f6` is the final two bytes of this APP1, so it is the thumbnail's EOI. `exiftool` agrees: `Thumbnail Offset: 596` (= `0x254`) plus `Thumbnail Length: 1700` equals 2296.
> 2. `ff fe` is COM. $L$ = `0x0017` = 23, so there are 23 − 2 = **21 data bytes**: the ASCII text `comment in GIMP 2.4.5`. The next marker is at $\text{0x8f8} + 2 + 23 = \text{0x911}$, which is `ff e1 14 77`, an APP1 with $L = 5239$. Its data starts `http://ns.adobe.com/xap/1.0/`, the label for an XMP packet (XML metadata). If you run `strings`, you will see `whttp://…`. That `w` is `0x77`, the low byte of the length `0x1477`, which happens to be printable.
> 3. `0x36d0`. The walk reaches the SOS header at `0x2b27`, then scan data from `0x2b35` to `0x36d0`, then `FF D9`. Because $\text{0x36d0} + 2 = \text{0x36d2} = 14{,}034$, the structural end equals the file size. "It is the last hit" only nominates a candidate. The walk is what proves it.  
>    **Why it matters:** the first EOI hit sits two bytes *before* a valid COM, so a reader that stops there never sees the COM, the XMP, or the ICC profile.

#### Misconception repair

**Wrong hypothesis (H1): the first `FF D9` is the end.** It is killed by one artifact: the embedded thumbnail has its own SOI and EOI inside APP1, so the first EOI belongs to the thumbnail. Two independent checks confirm it. The walk shows `ffd9` followed by a valid `ffe2` record, and `exiftool` shows 1120 + 1378 = 2498. Cutting at the first hit gives you the thumbnail's EOI and mislabels 5,460 bytes of real image as "appended".

**Wrong hypothesis (H3): only the COM segment can hold comments or hidden data.** The evidence is in the walk above. `Canon_40D.jpg` has **no COM**, yet its APP0, APP1 and APP2 segments occupy 18 + 2,478 + 3,162 = 5,658 of 7,958 bytes (71%). Every APPn segment is skipped by a decoder, so each one is a carrier. Capacity is not content, though. A big APP segment is a reason to read it, not proof of a payload. In `Nikon_D70.jpg` the COM is real and benign (21 bytes of text), and the bulk sits in APP1 and APP2.

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> `Pentax_K10D.jpg` is 12,077 bytes (`0x2f2d`, sha256 `146601c9d406410abdaa832508ee4ccddbc7ad54530e81d57962c1b7728e2e6d`). Observed with the scripts above: SOI hits at `0x0` and `0x322`, EOI hits at `0x865` and `0x2f2b`. From the walk, lines trimmed to those you need: APP1 Exif at `0x14` with $L = 2129$; APP1 XMP (`http://ns.ad…`) at `0x867` with $L = 4884$; APP2 ICC_PROFILE at `0x1b7d` with $L = 3160$; SOF0 at `0x2861`.
>
> 1. Using only these numbers, prove `0x865` is not the image end.
> 2. A teammate's script cuts at the first `FF D9` and reports "image ends at 2,151 bytes; 9,926 bytes appended". Explain the error causally and say what the 9,926 bytes actually contain.
> 3. Compute the structural end and compare it to the file size. Then decide: do you stop, or run another probe? Give the stated reason before any tool runs.

> [!check]- Answer & Why
>
> 1. $\text{0x14} + 2 + 2129 = 20 + 2131 = 2151 = \text{0x867}$, which is where the second APP1 begins. So `0x865` is the last two bytes of the first APP1. It lies inside a segment's length span, and a valid marker (`ff e1`, the XMP packet) follows immediately. It is the thumbnail's EOI: the thumbnail runs from `0x322` (802) for 1,349 bytes, to 2,151.
> 2. The script treated "an `FF D9` byte pair exists" as "the image ends here". 2,151 is $\text{0x865} + 2$. The 9,926 bytes ($12{,}077 - 2{,}151$) are the XMP segment (4,886 bytes with marker), the ICC profile (3,162), the decoder setup, the **entire scan**, and the real EOI. That is the image, not appended data.
> 3. $\text{0x2f2b} + 2 = \text{0x2f2d} = 12{,}077$, so the structural end equals the file size and no bytes follow the image. **Do not stop yet.** The stop condition needs *no readable data* in any APPn or COM, and XMP is XML text, which is readable. Stated reason for the next probe: "the only readable-text carrier I haven't read is the XMP APP1 at `0x867`–`0x1b7d`, so I read that range." Cost is seconds, and the result decides whether the null is bounded or a lead appears. The ICC profile is a binary colour table. Read it only if the XMP and metadata checks leave an unexplained anomaly.

### Retention Anchors

- **Core primitives.** The marker is `FF` plus a non-zero code. The segment is marker + 2-byte big-endian $L$ + data, with $L$ counting itself. The scan follows SOS and has no length. EOI (`FF D9`) is the logical end. APP0–APP15 and COM are carriers a decoder skips.
- **Causal edges.** Length fields let you hop without inspecting data, so a hit *inside* a hop is data. EXIF stores its thumbnail as a complete JPEG, so the SOI and EOI inside APP1 are a second image's boundaries. A flat search ignores hops, so it nominates candidates and cannot decide.
- **Boundary conditions.** Structural end equal to file size means nothing follows the image, but readable APP/COM data still needs a read before you stop. The walker's `assert` firing means a byte where a marker should be isn't `FF`. Record the offset, because it marks damaged or non-JPEG structure. Capacity is not content. A null result covers only the probes you ran.
- **Spiral link.** PNG found its end with IEND by walking chunk lengths, and JPEG finds it with EOI by walking segment lengths. The next unit (ch02.it03) reads a different container from its *end* instead, so keep "which end does the reader trust?" in mind.
