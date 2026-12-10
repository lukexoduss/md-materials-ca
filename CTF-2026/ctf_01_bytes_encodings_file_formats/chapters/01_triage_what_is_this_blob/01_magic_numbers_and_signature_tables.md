## Magic Numbers and Signature Tables

### Advance Organizer

You already know three things this unit joins together. A byte is two hex digits, and `xxd` shows the offset, the hex columns, and the ASCII gutter (ch00.it02). `file`, `xxd`, `strings`, `head`/`tail` and `dd` are your inspection tools (ch00.it05). And a header sits in front of a payload, as in network layering.

A **magic number** is the file-format version of that header idea. It is a fixed run of bytes at a known position that names the format. You will meet three ideas:

1. **Magic number:** fixed leading bytes that identify a format.
2. **Signature offset:** the position of that run is not always 0.
3. **Extension vs content:** the filename is a label someone typed. The bytes are the evidence.

**Timebox (novice):** 30 minutes for this unit. When you triage a real blob, the signature check gets about 60 seconds of your 3-minute budget.

> [!question] Entry Prediction  
> A file is named `report.txt`. The first line of `xxd report.txt` is `8950 4e47 0d0a 1a0a 0000 000d 4948 4452`. Using only the ASCII range you learned (0x20–0x7e), predict two things. (a) Does the file begin with plain text? (b) Which bytes look like letters?
>
> > [!check]- Answer & Why  
> > (a) No. The very first byte, 0x89, is above 0x7e, so it is not printable ASCII. A text file would not start with it. (b) `50 4e 47` is "PNG" and `49 48 44 52` is "IHDR". Letters are tucked inside binary bytes. The extension said text, but the bytes say otherwise, and the bytes are what the file actually contains.

### Chunked Structure & Dual Coding

**Environment, stated honestly.** Every output below was observed in an **Ubuntu 24.04.5** sandbox, not Debian stable or Kali. The versions were `file 1:5.45-3build1`, `xxd 2:9.1.0016-1ubuntu7.20`, `binutils 2.42-4ubuntu2.10` (provides `strings`), `python3 3.12.3`, `gzip 1.12`, `zip 3.0`, and `tar 1.35`. The bzip2 version was not recorded. In your Debian/Kali lab container, re-run each block, record versions with `dpkg -s file xxd`, and log any differences. All tools are free, and nothing here needs a licensed product.

**Ten signatures, in three groups of four or fewer.** "Observed" means I produced that sample and dumped it myself.

| Group A: pictures and documents | Signature bytes | Offset | Observed? |
| --- | --- | --- | --- |
| PNG | `89 50 4E 47 0D 0A 1A 0A` | 0 | yes |
| GIF | `47 49 46 38 39 61` ("GIF89a"; older: "GIF87a") | 0 | yes |
| JPEG | `FF D8 FF` | 0 | no, from format specs |
| PDF | `25 50 44 46 2D` ("%PDF-") | 0 | yes |

| Group B: archives and compression | Signature bytes | Offset | Observed? |
| --- | --- | --- | --- |
| ZIP | `50 4B 03 04` ("PK") | 0 | yes |
| gzip | `1F 8B` | 0 | yes |
| bzip2 | `42 5A 68` ("BZh") | 0 | yes |
| tar | `75 73 74 61 72` ("ustar") | **257** | yes |

| Group C: programs and other archives | Signature bytes | Offset | Observed? |
| --- | --- | --- | --- |
| ELF (Linux executable) | `7F 45 4C 46` (0x7F then "ELF") | 0 | yes |
| 7-Zip | `37 7A BC AF 27 1C` | 0 | no, from format specs |

The two "no" rows come from published format descriptions and I did not run them. Treat them as `[Unverified]` until you build a sample in your lab.

**What `file(1)` is.** It is a lookup table of rules, each with three columns: *offset*, *pattern*, *label*. I wrote a three-rule table and pointed `file` at it with `-m`:

```text
# my.magic  (offset  type  pattern  label)
0    string   \x89PNG\x0d\x0a\x1a\x0a   my-rule: PNG signature at offset 0
257  string   ustar                     my-rule: tar signature at offset 257
0    beshort  0x1f8b                    my-rule: gzip signature at offset 0
```

```bash
file -m my.magic pic.png notes.txt a.gz h.txt
# observed:
# pic.png:   my-rule: PNG signature at offset 0
# notes.txt: my-rule: PNG signature at offset 0
# a.gz:      my-rule: gzip signature at offset 0
# h.txt:     ASCII text
```

`notes.txt` is `pic.png` copied under a new name, so it got the same verdict. The rule never looked at the name. One quirk: `t.tar` printed `POSIX tar archive` and my "ustar at 257" label never appeared. `[Inference]` `file` runs a built-in tar check before it consults rule files.

```mermaid
flowchart TD
  A[Unknown blob] --> B[xxd first line: look at offset 0]
  B --> C{Bytes match a signature at 0?}
  C -- yes --> D[Hypothesis: format X]
  C -- no --> E{Check offset 257 for ustar}
  E -- match --> D
  E -- no --> F[STOP: re-triage with next unit's byte statistics]
  D --> G[Parse the NEXT field of format X]
  G --> H{Next field plausible?}
  H -- yes --> I[Working belief: format X, keep going]
  H -- no --> J[Hypothesis dead: back to B]
```

#### Worked Example: the PNG signature, decoded by hand, then by tool

The PNG specification defines the 8-byte signature, and each byte has a job. Here is the standard reading of it, from the spec's design rationale:

| Byte | Meaning | Why it is there |
| --- | --- | --- |
| `89` | non-ASCII high byte | breaks any transfer that strips the top bit; stops text tools treating it as text |
| `50 4E 47` | "PNG" | human-readable label |
| `0D 0A` | CR LF | a line-ending conversion would damage it visibly |
| `1A` | DOS end-of-file (Ctrl-Z) | stops a DOS `type` listing |
| `0A` | LF | catches the opposite line-ending conversion |

**Step 1: build the fixture.** The script below creates a 1×1 PNG. *Read it; you do not need to write it.* It follows the PNG layout of length, type, data, then checksum for each chunk.

```bash
python3 - <<'EOF'
import struct, zlib
def chunk(t,d):
    c=struct.pack('>I',len(d))+t+d
    return c+struct.pack('>I',zlib.crc32(t+d)&0xffffffff)
sig=bytes.fromhex('89504e470d0a1a0a')
ihdr=struct.pack('>IIBBBBB',1,1,8,0,0,0,0)
idat=zlib.compress(b'\x00\x00')
open('pic.png','wb').write(sig+chunk(b'IHDR',ihdr)+chunk(b'IDAT',idat)+chunk(b'IEND',b''))
EOF
cp pic.png notes.txt
xxd pic.png | head -3
```

```text
# observed
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
00000010: 0000 0001 0000 0001 0800 0000 003a 7e9b  .............:~.
00000020: 5500 0000 0a49 4441 5478 9c63 6000 0000  U....IDATx.c`...
```

**Step 2: by hand.** The first 8 bytes equal the PNG row of Group A, so the hypothesis is PNG. This took one glance.

**Step 3: confirm by parsing the next field.** After the signature comes a 4-byte big-endian length and a 4-byte type. Using `>I4s` from your `struct` unit:

```bash
python3 -c "
import struct
b=open('notes.txt','rb').read()
print(struct.unpack('>I4s', b[8:16]))"
# observed: (13, b'IHDR')
```

A PNG's first chunk must be IHDR with a 13-byte body, and this one is. The hypothesis survives.

**Step 4: by tool.**

```bash
file notes.txt     # observed: notes.txt: PNG image data, 1 x 1, 8-bit grayscale, non-interlaced
file -i notes.txt  # observed: notes.txt: image/png; charset=binary
```

**Decision record.** The trigger was byte `89` (not printable) plus "PNG" in the first line. I rejected three alternatives:

- Trusting `.txt`, because an extension is just a typed label.
- Trusting `file` alone, because it is a rule table that can guess wrong.
- Opening it in an image viewer, because that is slow and runs a parser on untrusted data.

> [!question] Hand vs tool  
> State which was faster for you, the by-hand reading in Step 2 or the tool run in Step 4, and say why.
>
> > [!check]- Answer & Why  
> > For a signature you have memorized, reading the first line by hand is usually faster than typing a command, because it is one glance with no tool to run. The tool's real advantage is that it also reads the next field for you (here, the 1 x 1 dimensions). If the signature is not one you know, the tool wins on speed too. Either way, note which you used, because the tool hides which bytes it keyed on.

#### Real artifact: picoCTF 2019 "extensions" (retired; picoGym archive)

This is a 150-point Forensics challenge whose description calls the supplied file a weird text file. Public write-ups show that the file starts with the PNG signature bytes and that `file` reports it as a 1697 x 608 PNG. That is the same mislabelling as `notes.txt` above, in the wild. [brootware.github.io +2](https://brootware.github.io/posts/extensions)

**Not verified here:** my sandbox has no network, so I did not download the file or compute its sha256. In your lab, fetch it from picoGym, run `sha256sum flag.txt`, and write the hash in your solve log before you start.

#### Faded Example 1: find the 257

You dump a suspect archive with `xxd -s 256 -l 16 t.tar` and get `00000100: 0075 7374 6172 0030 3072 6f6f 7400 0000`.

> [!question] Step A  
> The line starts at offset `0x100`. At what decimal offset does the letter `u` of "ustar" begin?
>
> > [!check]- Answer & Why  
> > 257. `0x100` is 256 and holds byte `00`. The next byte, `75` ("u"), is at `0x101` = 257. The dump hides this because the "offset" label names the start of the row, not each byte.

> [!question] Step B  
> Write the `dd` command that extracts just those 5 bytes, then say what you expect to see.
>
> > [!check]- Answer & Why  
> > `dd if=t.tar bs=1 skip=257 count=5 2>/dev/null | xxd`. Observed output: `7573 7461 72`. `skip` counts blocks of `bs` bytes to jump over, so with `bs=1` it equals the offset. That matches the "ustar" row of Group B.

#### Faded Example 2: read dimensions yourself

The public write-up's `xxd` shows IHDR's first bytes as `0000 06a1 0000 0260`. Width and height come first, 4 bytes each, big-endian.

> [!question] Step A  
> Convert `00 00 06 a1` and `00 00 02 60` to decimal.
>
> > [!check]- Answer & Why  
> > `0x06a1` = 6×256 + 161 = **1697**. `0x0260` = 2×256 + 96 = **608**. That equals the `file` report in the write-up. Your own arithmetic confirmed the tool's claim, which is the point of reading the next field.

### Discriminative Contrast

| Twin A | Twin B | The deciding evidence |
| --- | --- | --- |
| Signature at offset 0 | Signature at offset 257 (tar) | Most formats start at 0, but tar's `ustar` is 257 bytes in. Check both before you give up. |
| ZIP | `.docx` / `.jar` | `d.docx` printed `PK 03 04` and `file` said "Zip archive data". The signature names the container family, not the document type. Look inside for names like `word/document.xml`. |
| gzip `1F 8B` | ZIP `50 4B 03 04` | Different first two bytes, different tools (`gunzip` vs `unzip`). |
| Signature match | Valid file | Next section. |

**Name collision.** `file(1)` and CyberChef's *Magic* operation both guess from patterns. Neither replaces checking the first line yourself and then the next field.

#### Failed path: "a match proves the file is valid"

I built four files and recorded what `file` said about each.

| Sample | What it is | `file` verdict (observed) |
| --- | --- | --- |
| `fake.dat` | 8 PNG-signature bytes + ASCII text | `data` |
| `half.dat` | signature + `00 00 00 0d` + `IHDR` + zeros + "junk" | `PNG image data, 0 x 0, 0-bit grayscale, non-interlaced` |
| `trunc.png` | first 40 of 67 bytes of `pic.png` | `PNG image data, 1 x 1, 8-bit grayscale, non-interlaced` |
| `broken.png` | `pic.png` with its first byte removed | `data` |

> [!question] Retrieval check  
> Which sample proves that `file` can report a clean image description for something that is not a usable image, and what does that tell you about trusting a match?
>
> > [!check]- Answer & Why  
> > `half.dat` is the sharpest case: `file` reports a 0 × 0 image, which cannot exist, so it believed the header without validating it. `trunc.png` shows the same weakness from the other side, since it is truncated yet reported as a clean 1 x 1 image. A match only means the leading fields look right. It does not mean the whole file is intact, so you still need to parse the next field or run a real decoder before trusting it.

Three lessons come out of this:

- `fake.dat` shows that `file` wants more than the 8-byte signature. `half.dat` shows that it accepts the length and IHDR as well. The compiled database also contains the strings `IHDR` and `png-ihdr` `[Inference: the PNG rule chains onto IHDR]`.
- `half.dat` is not a real image: a 0 × 0 picture cannot exist. `file` believed the header and never checked it.
- `trunc.png` is damaged, yet `file` reports a clean 1×1 image.

A signature match raises a hypothesis. Only the next field, or a failed parse, tells you whether to keep it.

### Exit Check (Retrieval & Discrimination)

> [!question] 1. Recognition  
> Name the format for each first line of bytes: (a) `1f8b 0800 0000 0000 0003 cb48`, (b) `504b 0304 0a00 0000 0000`, (c) `425a 6839 3141 5926`.
>
> > [!check]- Answer & Why  
> > (a) gzip (`1F 8B`, followed by `08`). (b) ZIP (`50 4B 03 04`). (c) bzip2 ("BZh" = `42 5A 68`). All three are from the observed samples. If you hesitated, redo the Group B table from memory before moving on.

> [!question] 2. Misconception check  
> `xxd` shows no recognizable bytes in the first 16 bytes of a blob. A teammate says "so it's unknown, give up." What is the next move, and what is the stop rule?
>
> > [!check]- Answer & Why  
> > Look at offset 257 for `ustar` (tar), since not every format starts at 0. If neither offset matches, stop guessing signatures. Move to the next unit's byte-statistics approach, as the diagram's STOP node says. A third and fourth guess burns timebox without new evidence.

> [!question] 3. Discrimination  
> `file x.bin` says `data`, but the first 8 bytes of `x.bin` are `89 50 4e 47 0d 0a 1a 0a`. Give two competing explanations and the check that separates them.
>
> > [!check]- Answer & Why  
> > Either the file is a corrupted PNG, or it is something that merely begins with those bytes (like `fake.dat`). Parse the next field: bytes 8–15 should be length 13 and type `IHDR`. If they are, the header may be intact and damage is further in. If not, the signature was misleading, like `fake.dat`. The tool's verdict is `data` in both cases, so the next field is the evidence.

> [!question] 4. Hand vs tool  
> You decode one signature by hand and one with `file`. Which is faster for a signature you have memorized, and when does the tool win?
>
> > [!check]- Answer & Why  
> > By hand wins for a memorized signature, because it is one look at the first line. The tool wins when you need the next fields too (like dimensions) or the signature is not one you know. The tool also hides what it keyed on, which is why you must know the offsets yourself.

### Retention Anchors

- **Magic number** = fixed bytes naming the format; **extension** = typed label.
- Recite: PNG `89 50 4E 47`, GIF "GIF89a", JPEG `FF D8 FF`, PDF "%PDF-", ZIP `50 4B 03 04`, gzip `1F 8B`, bzip2 "BZh", ELF `7F 45 4C 46`, 7z `37 7A BC AF`, tar "ustar" at **257**.
- `file(1)` = a table of (offset, pattern, label).
- Match → hypothesis. Next field → evidence.
- Contrasts: offset 0 ≠ always 0 · ZIP ≠ DOCX · match ≠ valid.
- No match at 0 or 257 → stop and re-triage.
