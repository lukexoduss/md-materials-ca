## gzip Anatomy: Header, DEFLATE Body, CRC32 and ISIZE Trailer

### Advance Organizer

**Goal.** Take a blob that starts `1F 8B`. Parse it with `struct`, print every header field, find the 8-byte trailer, and decide from evidence whether a mismatch means "damaged" or "wrong format".

**Use this procedure when** triage (`head | xxd` → `strings` → entropy → `tail`) shows `1f 8b` at offset 0, or `file` says "gzip compressed data".

**Refreshers (one sentence each).**

- *ch01.it01:* a magic number is fixed leading bytes that name a format. For gzip they are `1F 8B`.
- *ch00.it04:* a multi-byte integer can be stored least-significant byte first (little-endian). The `struct` format `<I` reads 4 bytes that way.
- *ch03.it01:* LZ77 replaces repeats with (length, distance) back-references. DEFLATE, gzip's compression method, builds on that idea. You don't need its inner workings today.

**New words, in plain terms.**

| Word | Meaning here |
| --- | --- |
| header | fixed-layout bytes at the front that describe the rest |
| body | the compressed bytes (the payload in the header + payload layering you know) |
| trailer | fixed-layout bytes at the end that let a reader check the result |
| checksum | a small number computed from data. Recompute it and compare to detect damage |
| CRC32 | one specific 32-bit checksum function. Treat it as a black box: `zlib.crc32(data)` returns it, and you never derive it |
| ISIZE | "input size": the original length modulo 2³² (it wraps for inputs of 4 GiB or more) |
| rc | return code of a command. `0` means success |

**Lab record.**

- **Observed on:** Ubuntu 24.04.5 LTS container (Debian-family). Packages: `gzip 1.12-1ubuntu3.2` (from `dpkg -s gzip`), `Python 3.12.3`, `xxd 2023-10-25`.
- **Your course image** is Debian stable or Kali. [Unverified] that output is identical there. Run `dpkg -s gzip` and record your version.
- **Real sample:** `/usr/share/doc/gzip/changelog.Debian.gz`, a file shipped in the public `gzip` package (2,486 bytes). Its sha256 here is `2e6463db…c35b4c`. If your package version differs, your bytes and hash differ. The structure rules do not.
- **Nothing here needs hardware or a licensed tool.**

**Timebox (novice): 40 minutes.** Spend 10 on triage and the decision, 15 on the parser, 10 on the failure lab, and 5 on the hand-vs-tool log.

**Stop and re-triage if** FLG has any of bits 5–7 set. Re-read the RFC 1952 field list before parsing past the 10-byte header. Also stop if your trailer numbers disagree with `gzip -t`. In that case check the tail for appended bytes and for more than one member before you conclude anything.

### Entry Prediction

> [!question] Entry Prediction  
> `sample.gz` is a healthy gzip file. You change exactly one byte: the first byte of its last 8 bytes (the trailer). Nothing else changes. Predict three things:  
> (a) Does `file` still call it gzip?  
> (b) Does `gzip -t` (test integrity; silent on success) pass?  
> (c) Which belief about "what makes a file gzip" is this test probing?

> [!check]- Answer & Why  
> (a) **Yes.** `file(1)` judged from the header bytes (`1f 8b …`), which you did not touch. Observed output: "gzip compressed data, max compression, from Unix, original si…".  
> (b) **No.** Observed: `gzip: badcrc.gz: invalid compressed data--crc error`, rc=1. `gzip -t` decompresses, computes CRC32 of what came out, and compares it with the stored value. They differ.  
> (c) The belief "wrong checksum ⇒ not gzip". The header decides the *type*. The trailer only checks the *contents*. You will reproduce this in the failure lab below.

### Conceptual Why + Worked Example

#### Why the format is shaped this way

A gzip *member* is three things in a row: a header that says how to read the body, the body itself, and a trailer that lets the reader verify the result. The checksum and length sit at the *end* because a compressor working through a stream can't know the total length or checksum until it has seen all the input [Inference].

#### Concrete: the actual bytes

```bash
# image: Ubuntu 24.04.5 LTS | gzip 1.12-1ubuntu3.2 | xxd 2023-10-25 | outputs below were observed
$ cp /usr/share/doc/gzip/changelog.Debian.gz sample.gz
$ file sample.gz
sample.gz: gzip compressed data, max compression, from Unix, original size modulo 2^32 7538
$ head -c 16 sample.gz | xxd
00000000: 1f8b 0800 0000 0000 0203 ed59 db72 dbc8  ...........Y.r..
$ tail -c 8 sample.gz | xxd
00000000: 5a18 a6ca 721d 0000                      Z...r...
$ gzip -t sample.gz; echo ''rc=$?"
rc=0
```

Read the first 10 bytes as `1f 8b | 08 | 00 | 00 00 00 00 | 02 | 03`. The bytes `ed 59 db 72 …` that follow are the start of the body.

Now read the last 8 bytes as two little-endian integers:

- `5a 18 a6 ca` is `0xcaa6185a`, the CRC32.
- `72 1d 00 00` is `0x00001d72`, which is 7538 in decimal. That is ISIZE, and it matches the "original size modulo 2^32 7538" that `file` printed.

#### Representational: the map

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 300" role="img" aria-labelledby="t d">  
<title id="t">gzip member layout (svg_diagram)</title>  
<desc id="d">A gzip member is a 10-byte header, optional fields switched on by FLG, a DEFLATE body, and an 8-byte trailer.</desc>  
<rect width="720" height="300" fill="`#ffffff`" />  
<g font-family="monospace" font-size="12" fill="`#111111`" text-anchor="middle">  
<text x="360" y="22" font-size="14" font-weight="bold">One gzip member (not to scale)</text>  
<rect x="20" y="40" width="150" height="50" fill="`#cfe8ff`" stroke="`#1f4e79`" />  
<text x="95" y="62">Fixed header</text><text x="95" y="78">10 bytes</text>  
<rect x="170" y="40" width="170" height="50" fill="`#fff2c2`" stroke="`#7a5c00`" stroke-dasharray="5 3" />  
<text x="255" y="62">Optional fields</text><text x="255" y="78">only if FLG says so</text>  
<rect x="340" y="40" width="220" height="50" fill="`#d9f2d9`" stroke="`#1e6b1e`" />  
<text x="450" y="62">DEFLATE body</text><text x="450" y="78">compressed bytes</text>  
<rect x="560" y="40" width="140" height="50" fill="`#ffd9d9`" stroke="`#8a1f1f`" />  
<text x="630" y="62">Trailer</text><text x="630" y="78">last 8 bytes</text>  
<text x="95" y="108">offset 0..9</text>  
<text x="255" y="108">offset 10..</text>  
<text x="630" y="108">CRC32 + ISIZE</text>  
<line x1="20" y1="92" x2="20" y2="140" stroke="`#1f4e79`" stroke-dasharray="2 3" />  
<line x1="170" y1="92" x2="420" y2="140" stroke="`#1f4e79`" stroke-dasharray="2 3" />  
<text x="20" y="132" text-anchor="start" font-size="11">zoom into the header:</text>  
<g stroke="`#1f4e79`" fill="`#eaf4ff`">  
<rect x="20" y="144" width="40" height="34" /><rect x="60" y="144" width="40" height="34" />  
<rect x="100" y="144" width="40" height="34" /><rect x="140" y="144" width="40" height="34" fill="`#ffe08a`" />  
<rect x="180" y="144" width="160" height="34" />  
<rect x="340" y="144" width="40" height="34" /><rect x="380" y="144" width="40" height="34" />  
</g>  
<text x="40" y="166">1F</text><text x="80" y="166">8B</text><text x="120" y="166">08</text>  
<text x="160" y="166" font-weight="bold">FLG</text><text x="260" y="166">MTIME (4 bytes)</text>  
<text x="360" y="166">XFL</text><text x="400" y="166">OS</text>  
<text x="40" y="196" font-size="11">ID1</text><text x="80" y="196" font-size="11">ID2</text>  
<text x="120" y="196" font-size="11">CM</text><text x="160" y="196" font-size="11">bit flags</text>  
<path d="M160 200 C160 230 255 215 255 232" fill="none" stroke="`#7a5c00`" marker-end="url(#a)" />  
<text x="255" y="250">bit1 FHCRC, bit2 FEXTRA, bit3 FNAME, bit4 FCOMMENT</text>  
<text x="255" y="268">decide which optional fields exist, and so where the body starts</text>  
<text x="630" y="140" font-size="11">trailer integers are</text>  
<text x="630" y="156" font-size="11">little-endian</text>  
</g>  
</svg>

The yellow FLG byte is the switchboard. It decides whether the dashed block exists, and therefore where the body begins.

#### Abstract: the field tables (RFC 1952)

| Offset | Size | Field | Meaning | In `sample.gz` |
| --- | --- | --- | --- | --- |
| 0 | 1 | ID1 | always `0x1f` | `1f` |
| 1 | 1 | ID2 | always `0x8b` | `8b` |
| 2 | 1 | CM | compression method, `8` = DEFLATE | `08` |
| 3 | 1 | FLG | flag bits (next table) | `00` |
| 4–7 | 4 | MTIME | modification time, Unix seconds, little-endian. `0` means none recorded | `0` |
| 8 | 1 | XFL | `2` = max compression, `4` = fastest | `02` |
| 9 | 1 | OS | `3` = Unix, `255` = unknown (full list in the RFC) | `03` |

| FLG bit | Name | If set |
| --- | --- | --- |
| 0 | FTEXT | hint only: data is probably text. Adds no field |
| 1 | FHCRC | 2 extra bytes: a checksum of the header itself |
| 2 | FEXTRA | a 2-byte little-endian length, then that many extra bytes |
| 3 | FNAME | the original filename, zero-terminated (Latin-1) |
| 4 | FCOMMENT | a comment, zero-terminated |
| 5–7 | reserved | must be 0. If not, **stop** |

When several optional fields are present they appear in this order: EXTRA, NAME, COMMENT, HCRC. Everything after the last one is the DEFLATE body.

#### The parser, as code you can audit

```python
# image: Ubuntu 24.04.5 | python3 3.12.3 | file: gzparse.py | run output shown below
import struct, sys, zlib, gzip

data = open(sys.argv[1], 'rb').read()

# --- 10-byte fixed header: 2 magic bytes, CM, FLG, MTIME (4), XFL, OS
id1, id2, cm, flg, mtime, xfl, os_ = struct.unpack('<BBBBIBB', data[:10])
print(f"magic   = {id1:02x} {id2:02x}")
print(f"CM      = {cm}  (8 = DEFLATE)")
print(f"FLG     = {flg:#010b}")
print(f"MTIME   = {mtime}")
print(f"XFL     = {xfl}")
print(f"OS      = {os_}")

# --- FLG bits gate optional fields
FHCRC, FEXTRA, FNAME, FCOMMENT = (flg >> 1) & 1, (flg >> 2) & 1, (flg >> 3) & 1, (flg >> 4) & 1
if flg & 0b11100000:
    print("STOP: reserved FLG bits set -> re-read RFC 1952"); sys.exit(1)
pos = 10
if FEXTRA:
    (xlen,) = struct.unpack('<H', data[pos:pos+2]); pos += 2 + xlen
if FNAME:
    end = data.index(b'\x00', pos); print("FNAME   =", data[pos:end]); pos = end + 1
if FCOMMENT:
    end = data.index(b'\x00', pos); print("FCOMMENT=", data[pos:end]); pos = end + 1
if FHCRC:
    pos += 2
print(f"DEFLATE body starts at offset {pos}")

# --- 8-byte trailer: last 8 bytes, little-endian CRC32 then ISIZE
crc_stored, isize = struct.unpack('<II', data[-8:])
print(f"trailer CRC32 = {crc_stored:#010x}   ISIZE = {isize}")

out = gzip.decompress(data)
print(f"zlib.crc32(out) = {zlib.crc32(out):#010x}   len(out) mod 2^32 = {len(out) % 2**32}")
print("CRC match:", zlib.crc32(out) == crc_stored, "| ISIZE match:", len(out) % 2**32 == isize)
```

The format string `'<BBBBIBB'` is 4 single bytes, one 4-byte integer, then 2 single bytes. With `<` there is no padding, so it spans exactly 4 + 4 + 2 = 10 bytes.

```bash
$ python3 gzparse.py sample.gz
magic   = 1f 8b
CM      = 8  (8 = DEFLATE)
FLG     = 0b00000000
MTIME   = 0
XFL     = 2
OS      = 3
DEFLATE body starts at offset 10
trailer CRC32 = 0xcaa6185a   ISIZE = 7538
zlib.crc32(out) = 0xcaa6185a   len(out) mod 2^32 = 7538
CRC match: True | ISIZE match: True
```

#### The decisions, not just the actions

| Artifact you see | Conclusion | Alternatives rejected, and why |
| --- | --- | --- |
| `1f 8b 08` at offset 0 | gzip, DEFLATE method | ZIP needs `50 4B 03 04`. PNG needs `89 50 4E 47 0D 0A 1A 0A`. Neither matches. The extension is irrelevant |
| FLG = `00` | no optional fields, so the body starts at offset 10 | "There is a filename here": bit 3 is 0, so no |
| last 8 bytes decode to a plausible size | trailer found | "Look for the CRC elsewhere": the trailer is defined as the *last* 8 bytes |
| CRC and ISIZE both match | the contents are intact | "Probably fine, skip the check": the check costs one line |

**A real retired challenge: ABCTF 2016, "GZ" (Forensics).** The public writeup runs `file` on the unknown file, learns it is gzip, renames it to end in `.gz`, and runs `gunzip` to read the contents. I did not re-fetch the original blob, so its header bytes, flags, and any stored name are [Unverified]. The decision pattern is the same as the table above: signature, then identification, then extraction. The rename is not needed with `gzip -dc` (observed below). This also reinforces the lesson that type is independent of extension. [ctftime](https://ctftime.org/writeup/3573)

```bash
# image: Ubuntu 24.04.5 | gzip 1.12-1ubuntu3.2 | outputs observed
$ cp sample.gz blob
$ gunzip blob; echo ''rc=$?"
gzip: blob: unknown suffix -- ignored
rc=2
$ gzip -dc blob | wc -c
7538
$ gzip -dc < blob | wc -c
7538
```

#### Misconception 1: "gzip stores the filename in the DEFLATE data"

Refuted by looking at bytes. This file is generated by me (not from a challenge) so that FLG has bit 3 set. `-N` tells `gzip` to store the name and timestamp.

```bash
# image: Ubuntu 24.04.5 | gzip 1.12-1ubuntu3.2 | python3 3.12.3 | observed; MTIME bytes will differ in your run
$ printf 'hello gzip\n' > notes.txt
$ gzip -N -9 -c notes.txt > named.gz
$ xxd named.gz
00000000: 1f8b 0808 6f55 126b 0203 6e6f 7465 732e  ....oU.k..notes.
00000010: 7478 7400 cb48 cdc9 c957 48af ca2c e002  txt..H...WH..,..
00000020: 0039 7c63 560b 0000 00                   .9|cV....
$ python3 gzparse.py named.gz
magic   = 1f 8b
CM      = 8  (8 = DEFLATE)
FLG     = 0b00001000
MTIME   = 1796363631
XFL     = 2
OS      = 3
FNAME   = b'notes.txt'
DEFLATE body starts at offset 20
trailer CRC32 = 0x56637c39   ISIZE = 11
zlib.crc32(out) = 0x56637c39   len(out) mod 2^32 = 11
CRC match: True | ISIZE match: True
```

The name `notes.txt` sits at offsets 10–18, followed by a `00` terminator at offset 19. The body starts at offset 20. You can read the name with `xxd` or `strings` without decompressing anything. Treat a stored name as a hint only, because whoever made the file chose it.

#### Hand-vs-tool log (required)

Decode `sample.gz` twice. By hand: run `gzparse.py` and read each field. By tool: run `gzip -dc sample.gz | wc -c`. Free equivalent if you want a browser tool: CyberChef's explicit *Gunzip* operation (free, open source; [Unverified], not run here). Do **not** use its Magic mode as your tool pass, because that only shows a recognizer firing and tells you nothing about the structure.

> [!question] Log your result  
> Complete this sentence: "The hand pass took __ min, the tool pass took __ min. The faster one was __ because __. The tool pass could **not** tell me __."

> [!check]- Answer & Why  
> The tool pass wins on raw speed: one command does the header walk, decompression, and checksum internally. The hand pass is the only one that shows *where the body starts*, *which FLG bits are set*, and *why a check failed*. The tool cannot tell you the cause of "unexpected end of file" versus a shifted trailer versus a multi-member file (all three appear below). If you wrote "Magic mode is faster, so I'll skip the hand pass", that is the fluency illusion. You would have a recognizer but no diagnosis when the file is damaged.

### Faded Example

You are handed `trunc8.gz`: `sample.gz` with its last 8 bytes cut off. The data you saw earlier in `sample.gz` is unknown to you. Observed:

```bash
# image: Ubuntu 24.04.5 | gzip 1.12-1ubuntu3.2 | observed
$ head -c -8 sample.gz > trunc8.gz
$ gzip -t trunc8.gz; echo ''rc=$?"
gzip: trunc8.gz: unexpected end of file
rc=1
$ head -c 10 trunc8.gz | xxd
00000000: 1f8b 0800 0000 0000 0203                 ..........
```

Fill in the three blanks, then check.

```python
# image: Ubuntu 24.04.5 | python3 3.12.3
import struct, zlib, subprocess
d = open('trunc8.gz', 'rb').read()
out = subprocess.run(['gzip', '-dc', 'trunc8.gz'], capture_output=True).stdout  # bytes the command printed
trailer = struct.pack('<II', ____1____, ____2____)   # pack two little-endian unsigned 32-bit ints
open('fixed.gz', 'wb').write(d + trailer)
# 3: which command proves the result is accepted?
```

> [!question] Faded steps  
> (1) What goes in blank 1? (2) What goes in blank 2? (3) Which command answers blank 3, and what output do you expect? Also: what does your first line of reasoning say about "not gzip"?

> [!check]- Answer & Why  
> (1) `zlib.crc32(out)`. (2) `len(out) % 2**32`. (3) `gzip -t fixed.gz; echo "rc=$?"`, expecting `rc=0`. Observed: the packed trailer was `5a 18 a6 ca 72 1d 00 00`, `gzip -t fixed.gz` gave rc=0, and `cmp fixed.gz sample.gz && echo identical` printed `identical`.  
> *Why it works:* the header (`1f 8b 08`) is intact, so this is still gzip. The body was complete, so `gzip -dc` salvaged all 7538 bytes, and the trailer is just two numbers you can recompute. The `<` in `'<II'` matters: `'>II'` would write the bytes reversed, which is the wrong-endian trap below.  
> *Caution:* a trailer you computed from the salvaged bytes can't vouch for them. You replaced the integrity check with a tautology. Here the result is identical to the original because we have the original. In a real challenge you would have no such reference.

### Boundary Conditions & Failure Modes

**Failed path: the wrong-endian misread.** *Wrong hypothesis:* "my parsed trailer disagrees with the data, so the file is damaged (or not gzip)." *Evidence that kills it:* `gzip -t` returns rc=0 on the same bytes, so the bytes are fine and your reading is wrong.

```bash
# image: Ubuntu 24.04.5 | python3 3.12.3 | observed
$ python3 - <<'EOF'
import struct, zlib, gzip
d = open('sample.gz','rb').read()
be_crc, be_isize = struct.unpack('>II', d[-8:])
print(f"big-endian misread: CRC={be_crc:#010x} ISIZE={be_isize}")
print(f"real crc32 of data: {zlib.crc32(gzip.decompress(d)):#010x}")
EOF
big-endian misread: CRC=0x5a18a6ca ISIZE=1914503168
real crc32 of data: 0xcaa6185a
```

The misread CRC is the real one with its bytes reversed. The misread ISIZE claims about 1.9 billion bytes from a 2,486-byte file, which is roughly a 770,000-to-1 ratio. DEFLATE's best case is around a thousand to one [Inference], so the number is a red flag in itself. **Corrected misconception 2:** a failing check is not evidence of "not gzip". Check your own reading first.

**Failure lab.** Each case uses only `head`, `tail`, `printf`, and `cat`. In Debian's `dash`, `printf '\x20'` writes the four characters `\x20` literally (observed in my first attempt). Use octal escapes such as `'\040'` and `'\000'`.

| Case | Command | What you observe | What it means |
| --- | --- | --- | --- |
| Trailer missing | `head -c -8 sample.gz > trunc8.gz` | `gzip -t`: `unexpected end of file`, rc=1. `gzip -dc … | wc -c` gives `7538` | truncated, not "not gzip". All data was recoverable |
| Body cut short | `head -c -108 sample.gz > trunc108.gz` | same error, rc=1. `gzip -dc … | wc -c` gives `7262` | partial payload (7262 of 7538 bytes). In a real challenge you would not know the full size |
| Bad CRC byte | `{ head -c -8 sample.gz; printf '\000'; tail -c 7 sample.gz; } > badcrc.gz` | trailer now `00 18 a6 ca 72 1d 00 00`. `gzip -t`: `invalid compressed data--crc error`, rc=1. `file` still says gzip. `gzparse.py` ends with `gzip.BadGzipFile: CRC check failed` | still gzip, damaged contents or damaged trailer |
| Reserved FLG bit | `{ head -c 3 sample.gz; printf '\040'; tail -c +5 sample.gz; } > resflg.gz` | header `1f8b 0820 …`. `gzparse.py`: `STOP: reserved FLG bits set -> re-read RFC 1952`. `gzip -t`: `resflg.gz is encrypted -- not supported`, rc=1 | **stop and re-triage**. The RFC calls bits 5–7 reserved. `gzip`'s own wording reflects what that program means by the bit [Inference], so don't trust it |

Two more cases need a new word. A *member* is one header + body + trailer unit. gzip allows several members back to back.

```bash
# image: Ubuntu 24.04.5 | gzip 1.12-1ubuntu3.2 | python3 3.12.3 | observed
$ printf 'first\n' | gzip -n > m1.gz; printf 'second\n' | gzip -n > m2.gz
$ cat m1.gz m2.gz > multi.gz
$ file multi.gz
multi.gz: gzip compressed data, from Unix, original size modulo 2^32 7
$ gzip -t multi.gz; echo ''rc=$?"
rc=0
$ gzip -dc multi.gz
first
second
$ python3 gzparse.py multi.gz | tail -3
trailer CRC32 = 0x060fc07e   ISIZE = 7
zlib.crc32(out) = 0x08455120   len(out) mod 2^32 = 13
CRC match: False | ISIZE match: False

$ cp sample.gz junk.gz; printf 'JUNK' >> junk.gz
$ tail -c 8 junk.gz | xxd
00000000: 721d 0000 4a55 4e4b                      r...JUNK
$ gzip -t junk.gz; echo ''rc=$?"
gzip: junk.gz: decompression OK, trailing garbage ignored
rc=2
$ gzip -dc junk.gz | wc -c
7538
$ python3 gzparse.py junk.gz 2>&1 | tail -1
gzip.BadGzipFile: Not a gzipped file (b'JU')
```

- **Multi-member:** your parser reported a mismatch on a perfectly healthy file. The last 8 bytes describe only the *last* member (`ISIZE = 7`), while the output covers both (13 bytes). `file` also reports only the last member's size (`7`).
- **Appended junk:** the last 8 bytes are now shifted (`72 1d 00 00` followed by `JUNK`). `gzip` still extracted everything and warned (rc=2, a warning rather than an error). Python's `gzip.decompress` treated the junk as the start of another member and raised.

Both cases are why the triage order ends with **tail inspection**. Look at the tail before you trust "the last 8 bytes".

### Exit Check (Unassisted Problem & Transfer)

> [!question] Part A: unassisted  
> Here is `named.gz` again, with no parser output.
>
> 
>
```
00000000: 1f8b 0808 6f55 126b 0203 6e6f 7465 732e  ....oU.k..notes.
00000010: 7478 7400 cb48 cdc9 c957 48af ca2c e002  txt..H...WH..,..
00000020: 0039 7c63 560b 0000 00                   .9|cV....
```
>
> By hand, with no recipe lookup: (1) which FLG bits are set, and which optional field does that switch on? (2) What is the stored name, and at which offsets does it sit? (3) At which offset does the DEFLATE body start and end? (4) What are the CRC32 and ISIZE? (5) What do you predict for `gzip -t named.gz`?

> [!check]- Answer & Why  
> (1) FLG is the byte at offset 3, `08` = `0b00001000`: only bit 3 (FNAME). (2) `6e 6f 74 65 73 2e 74 78 74` = `notes.txt` at offsets 10–18, with the `00` terminator at offset 19. (3) The body starts at offset 20 (`0x14`), because the header is 10 bytes and the name plus terminator takes 10 more. It runs through offset 32 (13 bytes, `cb … 02 00`), since the file is 41 bytes and the trailer takes the last 8. (4) The trailer is `39 7c 63 56 | 0b 00 00 00`. Little-endian gives CRC32 `0x56637c39` and ISIZE `0x0000000b` = 11 (the length of `hello gzip\n`). (5) rc=0, since nothing is damaged. This matches the parser output you saw above.  
> *Why:* every step is "offset + width + byte order", the fixed-offset rule you already know, plus the one new rule that FLG bit 3 inserts a zero-terminated field before the body.

> [!question] Part B: transfer (two novel cases)  
> **Case 1.** An extension-less file called `blob` starts with `1f 8b 08`. `gunzip blob` prints `gzip: blob: unknown suffix -- ignored`. Is the file broken? What do you run instead, and why does it work?  
> **Case 2.** A different blob's header is `1f8b 0820 0000 0000 0203`. What does your procedure say to do next? Name two hypotheses you would hold, and what you will *not* do.

> [!check]- Answer & Why  
> **Case 1.** Not broken. `gunzip FILE` insists on a recognizable suffix, but the format doesn't care what the file is called. Run `gzip -dc blob` or `gzip -dc < blob` (observed: both print 7538 bytes for this sample). It works because the type is in the bytes (`1f 8b`), not the extension. This is also why the ABCTF rename step was not strictly required.  
> **Case 2.** FLG is `0x20`, so bit 5 is set. That is a reserved bit, so **stop** and re-read the RFC 1952 field list before parsing past the 10-byte header. Two hypotheses: a damaged header byte in an otherwise ordinary gzip, or something that is not plain RFC 1952 gzip. Do **not** keep walking optional fields as if FLG were valid, and do **not** conclude "corrupt" from the trailer. Deciding between the hypotheses is repair work covered later in this chapter.

### Retention Anchors

**Decision triggers**

- `1f 8b 08` at offset 0 → gzip. Read FLG (byte 3) **first**.
- FLG bits 1–4 set → walk the optional fields in order EXTRA, NAME, COMMENT, HCRC to find the body start.
- FLG bits 5–7 set → **stop and re-triage**.
- Trailer mismatch → check for truncation, appended bytes, and multiple members *before* any other conclusion. Then run `gzip -t`.

**Invariants**

- The header is 10 bytes. The trailer is 8 bytes (CRC32, then ISIZE), both little-endian.
- The filename lives in the header, never in the DEFLATE body.
- CRC32 covers the *uncompressed* data.

**Error traps**

- Reading the trailer big-endian (`'>II'`) gives plausible-looking but wrong numbers.
- "`gzip -t` failed, so it isn't gzip": the header decides the type, and the trailer checks the contents.
- Trusting the last 8 bytes on a multi-member or junk-appended file.
- `printf '\x20'` in `dash`: use octal escapes instead.
- Using Magic mode as your "tool pass": you must do the hand pass too.

**Spiral links.** *ch01.it01:* add the row `1F 8B 08` to your signature table. *ch00.it04:* `<` in a `struct` format is the same little-endian rule, now applied at both ends of a real file.

**Next unit (ch03.it03):** telling other compression frames apart from gzip.
