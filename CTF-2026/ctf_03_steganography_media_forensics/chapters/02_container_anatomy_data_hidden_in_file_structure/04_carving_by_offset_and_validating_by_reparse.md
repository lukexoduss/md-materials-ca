## Carving by Offset and Validating by Re-parse

### Advance Organizer

**Goal.** Cut a hidden region out of a file using byte numbers you worked out from the file's structure, then prove the cut is right by letting a real parser read it. A scanner hit alone proves nothing.

**New terms, defined once:**

- **Carve:** copy bytes `[offset, offset+length)` from a file into a new file. `dd` is the tool.
- **Re-parse:** open the carved file with the real parser for its format (`unzip`, a PNG reader) and read the verdict. A clean parse is evidence. A signature match is not.
- **Deflate stream:** the compressed byte stream used inside PNG pixel data, ZIP members, gzip and PDF streams. Inside it, byte patterns are just data and can look like anything.

**Prerequisites, one line each:**

- *ZIP read from the end (ch02.it03):* the End-of-Central-Directory record (EOCD) sits at the end of a ZIP and holds offsets, which stay usable when a prefix such as a PNG is prepended.
- *Structure and size consistency (ch01.it03):* compare what a format says it contains with the file's actual size. The parsed region ends where the format ends, and the unparsed remainder is where foreign data hides.

**When to use this:** the type, structure or entropy sweep says foreign bytes exist at a known place, or a signature scanner reports a hit and you must decide whether it is real.

**Timebox: 20 min for a novice.** Stop and re-triage if two carve attempts both fail to parse. Recheck the offset derivation, not the tool.

**Environment (observed, not assumed):**

- Authoring sandbox: Ubuntu 24.04.5. Packages: `coreutils 9.4-3ubuntu6.3` (`dd`), `unzip 6.0-28ubuntu4.1` (`UnZip 6.00`), `python3 3.12.3`, `xxd 2:9.1.0016-1ubuntu7.20`, `file 1:5.45-3build1`.
- Your pinned Debian/Kali image should run the same commands. Warning wording may differ slightly there. [Unverified: not run on Debian.]
- `binwalk` is the usual scanner. It could not be installed in the authoring sandbox (`apt` had no candidate), so it was not run. The free equivalent used below is `grep -obUaP`, labelled as such.
- Evidence rule from the lab: mount read-only and record sha256 before and after.

**About the artifact.** Every output below is real, captured from the script below. It is a generated sample, not a retired public challenge, because no archived challenge file could be fetched here. For practice on a real one, the retired picoCTF forensics challenge "Matryoshka doll" is commonly described as an image with a ZIP appended. [Unverified: recalled, not fetched or re-run.]

```bash
# base: Ubuntu 24.04.5 · python3 3.12.3 · writes evidence.bin (PNG + appended ZIP)
mkdir -p /tmp/lab && cd /tmp/lab && cat > build.py <<'EOF'
import struct, zlib, zipfile, io
def chunk(t, d):                      # chunk = length, type, data, CRC32 trailer
    c = struct.pack(">I", len(d)) + t + d
    return c + struct.pack(">I", zlib.crc32(t + d))
W = H = 16
rows = []
for y in range(H):
    row = bytearray()
    for x in range(W):
        row += bytes([(x*16) & 255, (y*16) & 255, 128])
    rows.append(row)
rows[6][9:13] = b"PK\x03\x04"                          # plant 4 bytes inside pixel data
raw = b"".join(b"\x00" + bytes(r) for r in rows)
idat = zlib.compress(raw, 0)                           # level 0 = "stored" deflate blocks
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", W, H, 8, 2, 0, 0, 0)) \
      + chunk(b"IDAT", idat) + chunk(b"IEND", b"")
bio = io.BytesIO()
with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
    zi = zipfile.ZipInfo("payload.txt", date_time=(2026, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    z.writestr(zi, "ch02.it04 demo payload: carved by offset, validated by re-parse\n" * 3)
open("evidence.bin", "wb").write(png + bio.getvalue())
print(len(png), len(bio.getvalue()), len(png + bio.getvalue()))
EOF
python3 build.py; sha256sum evidence.bin; file evidence.bin
```

Observed:

```
852 185 1037
fe66514174d3f2ecebf8a8f6a243ddb0b4c57ddea9803f88d8769bedacdbaf1d  evidence.bin
evidence.bin: PNG image data, 16 x 16, 8-bit/color RGB, non-interlaced
```

If your sha256 or sizes differ, your zlib build differs. Re-derive every offset below from your own walk. That re-derivation is the skill.

> [!question] Entry Prediction  
> A scanner reports `PK\x03\x04` (the ZIP local-header signature) at two offsets in `evidence.bin`. You carve each one from its offset to end-of-file and open both with Python's `zipfile`. Predict: how many open without error, and can that result tell you which hit is real?
>
> > [!check]- Answer & Why  
> > Both open, and `testzip()` returns `None` for both, so the result cannot separate them. `zipfile` finds the EOCD at the end of the file and treats everything before the real ZIP as ignorable junk. The wrong-boundary carve therefore "works". Only `unzip`'s exit code and warning line, plus offset arithmetic from the structure, expose it. Both are shown below. The naive plan "carve it and see if it opens" fails here.

### Conceptual Why + Worked Example

**Why carving by offset works.** A file is a numbered row of bytes. If a structure walk tells you where a region starts and how long it is, `dd` can copy exactly those bytes. No signature is needed for the cut. The signature is only a cross-check.

**Why re-parse is the validator.** A 4-byte signature occurs at any given offset of random-looking data with probability $2^{-32}$. A deflate stream is nearly random-looking, so a long stream can contain it by chance. Shorter signatures collide far more often. [Inference] A real parser checks many fields at once (lengths, directory, record walk), so a coincidence can't fake all of them.

```mermaid
flowchart TD
  A["Scanner hit at offset X"] --> B{"X inside a parsed region?<br/>from structure walk"}
  B -- yes --> R["Reject candidate:<br/>bytes belong to the carrier"]
  B -- no --> C["Derive offset and length<br/>from structure, not from the tool"]
  C --> D["dd carve"]
  D --> E{"Real parser:<br/>exit 0 and zero warnings?"}
  E -- yes --> OK["Accept. Hash the carve, record in ledger"]
  E -- no --> F{"Second failure?"}
  F -- no --> C
  F -- yes --> G["Re-triage: recheck offset derivation, not the tool"]
```

#### Worked example: `evidence.bin`, step by step

**Step 1: `file`.**

- *Trigger:* any unknown file starts with type identification. It costs about one second and rules out whole classes of work.
- *Observed:* PNG only (output above).
- *Decision:* `file` reports the first format it recognises. It says nothing about the remainder, so one tool is not enough.
- *Rejected:* `binwalk -e` or `unzip evidence.bin` straight away. They produce output without stating where the boundaries are, which is what you need to justify a carve.

**Step 2: walk the PNG chunks.**

- *Reason:* learn where the PNG ends (the parsed region) and compare with the file size (ch01.it03).

```python
# walk.py — audit-level: reads chunks, prints where each lives
import struct, sys
d = open(sys.argv[1], "rb").read()
pos = 8
while pos < len(d):
    n, t = struct.unpack(">I4s", d[pos:pos+8])
    print(f"chunk {t.decode():4s} header@{pos:4d} data@{pos+8:4d}..{pos+8+n:4d} end@{pos+12+n:4d}")
    pos += 12 + n
    if t == b"IEND":
        break
print("png_end", pos, "file_size", len(d), "remainder", len(d) - pos)
```

```
$ python3 walk.py evidence.bin
chunk IHDR header@   8 data@  16..  29 end@  33
chunk IDAT header@  33 data@  41.. 836 end@ 840
chunk IEND header@ 840 data@ 848.. 848 end@ 852
png_end 852 file_size 1037 remainder 185
```

IEND ends at byte 852, and 185 bytes follow. That is the unparsed remainder.

**Step 3: cross-derive the start from the other end.**

- *Reason:* two independent derivations of the same number are stronger than one.
- Reading the EOCD at 1015 gave `entries 1`, `cd_size 57`, `cd_offset_in_zip 106`, `comment_len 0`, `eocd_end 1037`.
- The central directory starts at $1015 - 57 = 958$. Its offset inside the ZIP is 106, so the ZIP starts at $958 - 106 = 852$. It matches the PNG walk.
- The length is $106 + 57 + 22 = 185$, and $852 + 185 = 1037$ is exactly end-of-file.

**Step 4: run the scanner, now that you know what to expect.**

- *Reason:* the scanner is a cross-check on the structure walk. It is no longer the source of truth.

```
$ grep -obUaP 'PK\x03\x04' evidence.bin | cut -d: -f1     # free equivalent of a scanner
352
852
$ grep -obUaP 'PK\x05\x06' evidence.bin | cut -d: -f1
1015
```

852 agrees with the walk. 352 is unexplained. It lies in $[41, 836)$, the IDAT data range from Step 2.

**Step 5: look at what sits at 41 and at 352.**

```
$ xxd -s 41 -l 8 evidence.bin
00000029: 7801 0110 03ef fc00                      x.......
$ xxd -s 344 -l 24 evidence.bin
00000158: 6080 1060 8020 6080 504b 0304 6080 5060  `..`. `.PK..`.P`
00000168: 8060 6080 7060 8080                      .``.p`..
```

- At 41, `78 01` is a zlib header, so IDAT is a deflate stream. The next byte `01` marks a "stored" block. This sample uses level 0 so the collision is deterministic. In the wild the collision is by chance.
- At 352, `PK\x03\x04` is surrounded by pixel bytes (`60 80 ...`). It is data inside the stream.

**Step 6: parse the record at each hit.** If a hit is a ZIP local-file header, its fixed-offset fields (little-endian) must make sense.

```python
# lfh.py — <I sig, H ver, H flags, H method, H time, H date, I crc32, I csize, I usize, H nlen, H elen
import struct, sys
d = open(sys.argv[1], "rb").read(); off = int(sys.argv[2])
f = struct.unpack("<IHHHHHIIIHH", d[off:off+30])
names = "sig ver flags method time date crc32 csize usize nlen elen".split()
for n, v in zip(names, f):
    print(f"{n:7s} {v:#x}" if n in ("sig","crc32") else f"{n:7s} {v}")
print("name bytes:", d[off+30:off+30+min(f[9],24)])
print("claimed record length:", 30 + f[9] + f[10] + f[7], "bytes ; bytes left in file after hit:", len(d) - off)
```

| Field | Hit @852 | Hit @352 |
| --- | --- | --- |
| method | 8 (deflate) | 24704 |
| nlen | 11 | 49280 |
| name bytes | `b'payload.txt'` | `b'\xd0`\x80\xe0`\x80...'` |
| claimed record length | 106 | 2692850062 |
| bytes left in file | 185 | 685 |

The 852 header describes a real 106-byte record. The 352 "header" claims a record of about 2.7 GB in a 1037-byte file, and its "filename" is binary garbage.

**Step 7: carve and re-parse four candidates.** `bs=4096 iflag=skip_bytes,count_bytes` makes `skip` and `count` mean bytes. Without those flags `skip` counts blocks. `bs=1` would also work but is slow on large files.

```
$ dd if=evidence.bin of=out/A.zip bs=4096 iflag=skip_bytes,count_bytes skip=852 count=185
$ unzip -t out/A.zip
    testing: payload.txt              OK
No errors detected in compressed data of out/A.zip.
exit=0
```

**A:** clean, exit 0, no warning. Extracting prints `ch02.it04 demo payload: carved by offset, validated by re-parse`.

```
$ dd ... skip=352 count=500        # false hit, carved up to the next hit (852)
$ unzip -t out/B2.zip
  End-of-central-directory signature not found.  Either this file is not
  a zipfile, or it constitutes one disk of a multi-part archive. ...
exit=9
zipfile: BadZipFile File is not a zip file
```

**B2:** this kills the hypothesis "the hit at 352 is a second ZIP hidden in the picture". The carve fails with exit 9, and Python's `zipfile` fails too.

```
$ dd ... skip=352 count=685        # false hit carved to end-of-file
warning [out/B.zip]:  500 extra bytes at beginning or within zipfile
    testing: payload.txt              OK
exit=1          # zipfile.ZipFile opens it silently; testzip() = None
$ dd ... skip=848 count=189        # over-long carve: starts 4 bytes early
warning [out/C.zip]:  4 extra bytes at beginning or within zipfile
    testing: payload.txt              OK
exit=1          # first bytes: ae42 6082 504b 0304
$ dd ... skip=852 count=184        # truncated carve: one byte short
  End-of-central-directory signature not found. ...
exit=9
```

**B and C** open, extract the same payload, and still have wrong boundaries. The warning text counts the extra bytes (500 and 4). This kills the second misconception, "if it opens, the boundaries are right". **D** fails because the cut removed the last byte of the EOCD.

**Acceptance rule used here:** exit 0, zero warnings, and the first four carved bytes are the signature. It is stronger than "it opens", and stronger than Python's `zipfile` alone. Hash the carve and enter it in the ledger.

> [!question] Faded Example  
> You have the same file and want to re-derive the carve without the PNG walk. Fill the blanks.
>
> - EOCD at 1015, `cd_size` 57, `cd_offset_in_zip` 106, `comment_len` 0.
> - Absolute start of the central directory = 1015 − ___ = ___.
> - ZIP start = ___ − ___ = ___.
> - `dd ... skip=___ count=___` where count = (EOCD offset + 22 + comment_len) − start.
>
> > [!check]- Answer & Why  
> > Central directory start = 1015 − 57 = 958. ZIP start = 958 − 106 = 852. Count = (1015 + 22 + 0) − 852 = 185, so `skip=852 count=185`. Both numbers match the PNG walk, so two independent routes agree. The offsets inside a ZIP are relative to the ZIP's own start, which is why the prepended PNG shifts nothing if you subtract correctly. If the two routes disagreed, you would recheck the arithmetic before touching `dd` again.

### Boundary Conditions & Failure Modes

| Situation | What breaks | Response |
| --- | --- | --- |
| Extra data after the EOCD, or a ZIP comment | "to end-of-file" over-carves | End at EOCD offset + 22 + `comment_len`, not at EOF |
| Hit lies inside a parsed region (like 352 in IDAT) | Carving from it gives garbage that may still "open" | Check hit offsets against the structure walk first |
| Signature stripped or altered | Scanner finds nothing | A null result is bounded by the probes actually run. Fall back to structure and entropy-by-offset |
| Carve opens with a warning, exit 1 | Boundary is off by a few bytes | Read the warning count, then recheck start and count |
| Two carves both fail to parse | Tool is rarely the problem | Stop and re-triage. Recheck the offset derivation |
| ZIP64, encrypted or multi-part archives | The 22-byte EOCD arithmetic changes | [Inference] Different fields apply. Read the format spec before trusting the arithmetic |

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> The numbers below are a drill, not captured output. A file is 5,000 bytes. A PNG walk ends at 3,200. A scanner reports `PK\x03\x04` at 1,100 and 3,200 and `PK\x05\x06` at 4,978. The EOCD reads `cd_size` 300, `cd_offset_in_zip` 1,478, `comment_len` 0.
>
> 1. Give `skip` and `count` for the carve.
> 2. Say what you do with the hit at 1,100, and what a clean accept looks like.
>
> > [!check]- Answer & Why
> >
> > 1. EOCD ends at $4978 + 22 = 5000$, which equals the file size. Central directory starts at $4978 - 300 = 4678$. ZIP start = $4678 - 1478 = 3200$, which matches the PNG walk. Count = $5000 - 3200 = 1800$, so `skip=3200 count=1800`.
> > 2. 1,100 is inside the parsed PNG region (before 3,200). Reject it as a candidate. If you want proof, carve it up to the next hit (1,100 for 2,100 bytes) and expect a non-zero `unzip` exit. A clean accept is exit 0, zero warnings, and the first four carved bytes `50 4b 03 04`.

> [!question] Transfer  
> A JPEG shows a `PK\x03\x04` hit at an offset your marker walk places between the SOS marker and EOI (`FFD9`), i.e. inside the entropy-coded scan. A second hit sits after `FFD9`. Which do you carve first, and what do you expect from each carve?
>
> > [!check]- Answer & Why  
> > Carve the one after `FFD9` first, since it is outside the image's logical end and is the foreign-region candidate. Expect exit 0 with no warnings if the boundaries are right. The hit inside the scan is the same situation as offset 352 above: it lies in compressed data, so reject it by the structure walk. A carve from it would fail or open with an extra-bytes warning. The same logic applies to PDF `FlateDecode` streams, where compressed data can also contain signature bytes. [Inference]

### Retention Anchors

**Decision triggers**

- Scanner hit: first ask "is this offset inside a parsed region?" and only then carve.
- Before each tool: state the reason in one line (information gain per second). A tool with no stated reason is roulette.
- Carved file: run the real parser and read the exit code and warnings, not just "did it open".

**Invariants**

- Offset and length come from the structure walk. Cross-derive them from a second route when one exists (EOCD arithmetic).
- Accept = exit 0 + zero warnings + signature at byte 0 + hash recorded.
- Evidence stays read-only. Hash before and after.

**Error traps**

- Hit = embedded file. Killed by the 352 carve (exit 9).
- Opens = boundaries correct. Killed by carves B and C (exit 1, extra bytes) and by `zipfile` accepting both silently.
- Retrying the same offset with a different tool after two failures. Recheck the derivation instead.

**Next:** ch02.it05, Tampered Headers: IHDR Dimensions and CRC Repair.
