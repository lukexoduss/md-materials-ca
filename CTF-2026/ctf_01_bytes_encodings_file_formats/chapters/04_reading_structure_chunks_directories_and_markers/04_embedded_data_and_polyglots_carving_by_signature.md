## Embedded Data and Polyglots: Carving by Signature

### Advance Organizer

**Goal.** Given a blob, report every offset where a known format signature appears, decide which hits are real objects, and carve each real object out with exact boundaries. You write the scanner yourself, in about 15 lines.

**Terms used here:**

- **Signature scan**: search the whole file, not just the start, for known magic bytes.
- **Carve**: copy a byte range out into its own file.
- **Polyglot**: one file that two different formats both accept as valid.

**Refreshers from earlier units:**

- **ZIP (ch04.it02):** a ZIP reader finds the end-of-central-directory record (`50 4B 05 06`) near the end of the file and follows its offsets.
- **JPEG (ch04.it03):** a JPEG is a chain of `FF xx` marker segments from `FF D8` to `FF D9`, and bytes after `FF D9` are not part of the image.
- **Triage (ch01.it03):** head `xxd`, `strings`, entropy, then tail, with a written stop trigger.

**When this applies.** Use it when `file` or triage gives one label, but the size, entropy, or `strings` output suggests more is inside.

**Timebox:** 50 minutes for a novice.

**Stop and re-triage if** more than 5 *distinct* hits survive validation. You are then looking at a container, not a blob. "Distinct" means a hit that is not part of an object you have already validated.

**Provenance.** Every command output below was observed in a sandbox running Ubuntu 24.04.5, because that was the only image I could execute in. I did not run Debian stable or Kali-rolling. Output wording may differ there. Record your own versions with `dpkg -s <pkg>`.

| Artifact | Source (public archive) | Size | SHA-256 |
| --- | --- | --- | --- |
| `pVG.jpg` | `corkami/pocs`, `poly/mp3jpg/pVG.jpg`, commit `6d277c83ef…193f` | 98,304 B | `bf7ae3238b7e…36de60` (matches the repo README) |
| `hello.zip.gz` | `corkami/pocs`, `poly/zgip/pocs/hello.zip.gz`, same commit | 201 B | `036808dc19b3…e5eed7` |

The README for `pVG.jpg` traces it to an mpv bug report (issue 3973) where a JPEG played as audio. `hello.zip.gz` is a deliberate ZIP/gzip chimera.

> [!question] Entry Prediction  
> `file` labels `pVG.jpg` as JPEG. A scan of its last 28 KB for the MP3 frame-sync pattern (`FF` followed by a byte whose top 3 bits are set) finds 282 hits. How many separate embedded MP3 files do you expect? Commit to a number first.
>
> > [!check]- Answer & Why  
> > **One** MP3 stream, made of 33 consecutive frames. The sync pattern is only 11 bits, so random compressed bytes hit it constantly. Only 36 of the 282 hits had a plausible header, and only one run of them chained frame to frame. A signature hit is a candidate, and parsing the next field decides it. Both numbers are measured in the worked example below.

### Conceptual Why + Worked Example

A signature scan is a loop over the whole file asking "do these bytes equal a known magic?" Offsets matter because formats anchor differently:

| Anchor | Reader starts at | Example |
| --- | --- | --- |
| Start-anchored | byte 0 | gzip, JPEG |
| End-anchored | the last bytes, then follows offsets | ZIP |
| Offset-anchored | a fixed position or a chained length | MP3 frames, each header giving the next frame's length |

Two readers that start from different places can both accept one file, because each ignores the bytes it was not told to read. That is a polyglot. It also explains why `file` gives one label: it reports the first guess from its signature database.

```mermaid
flowchart TD
  A[Whole-file signature scan] --> B{Header fields parse?}
  B -- no --> C[Reject: false positive]
  B -- yes --> D{Inside a validated object's header or data?}
  D -- yes --> E[Same bytes, second reading: possible polyglot]
  D -- no --> F[Carve with the format's own length]
  F --> G[Parse the carve with a real reader]
  G --> H{More than 5 distinct survivors?}
  H -- yes --> I[Stop: container, re-triage]
  H -- no --> J[Next hit]
```

#### Step 0: the 13-line scanner

*Image: Ubuntu 24.04.5 · Python 3.12.3 · `python3 scan.py <file>`*

```python
import sys
SIGS = {'JPEG SOI': b'\xff\xd8\xff', 'JPEG EOI': b'\xff\xd9', 'ZIP local': b'PK\x03\x04',
        'ZIP central': b'PK\x01\x02', 'ZIP EOCD': b'PK\x05\x06', 'gzip': b'\x1f\x8b\x08',
        'PNG': b'\x89PNG\r\n\x1a\n', 'ID3': b'ID3'}
d = open(sys.argv[1], 'rb').read()
hits = []
for name, sig in SIGS.items():
    i = d.find(sig)
    while i != -1:
        hits.append((i, name))
        i = d.find(sig, i + 1)      # +1: overlapping hits count
for off, name in sorted(hits):
    print(f'{off:>8}  0x{off:06x}  {name}')
```

Observed output:

```
== pVG.jpg
       0  0x000000  JPEG SOI
   69810  0x0110b2  JPEG EOI
== hello.zip.gz
       0  0x000000  gzip
      16  0x000010  ZIP local
      96  0x000060  gzip
     112  0x000070  ZIP central
     168  0x0000a8  ZIP EOCD
```

**Why `+1` and not `+len(sig)`:** a hit can start inside another hit, and `hello.zip.gz` is exactly that case.

#### Case A: `pVG.jpg` (the MP3 hides after the image)

**Trigger:** 98,304 bytes, but the scan shows the JPEG ending at 69,810. The JPEG ends at 69,812, the offset after the 2-byte `FF D9`. That leaves 28,492 trailing bytes.

**Decision:**

- *Trust `file` (rejected).* It says JPEG, and the first 28 KB really is one.
- *Trust the end of the file.* The trailing bytes are high-entropy, which fits compressed audio.
- *Scan the tail for audio frames.* Chosen, because the scanner has no MP3 signature.

An MP3 frame header carries its own length: bitrate and sample rate select the number, plus a padding bit. That is a length field, and it lets a chain of frames validate itself. The validator walks that chain (read it, don't write it from memory yet):

*Image: Ubuntu 24.04.5 · Python 3.12.3 · `python3 mp3walk.py pVG.jpg 69812`*

```python
import sys
d = open(sys.argv[1], 'rb').read(); start = int(sys.argv[2])
BR = [0,32,40,48,56,64,80,96,112,128,160,192,224,256,320,0]   # MPEG-1 Layer III kbps
SR = [44100,48000,32000,0]
def frame_len(i):                      # None unless a plausible MPEG-1 Layer III header
    if i + 4 > len(d) or d[i] != 0xff or (d[i+1] & 0xfe) != 0xfa: return None
    br, sr = BR[d[i+2] >> 4], SR[(d[i+2] >> 2) & 3]
    if br == 0 or sr == 0: return None
    return 144 * br * 1000 // sr + ((d[i+2] >> 1) & 1)
hits = [i for i in range(start, len(d) - 1) if d[i] == 0xff and (d[i+1] & 0xe0) == 0xe0]
ok = [i for i in hits if frame_len(i)]
print('raw sync hits:', len(hits), '| plausible headers:', len(ok))
seen = set()
for i in ok:
    if i in seen: continue
    j, n = i, 0
    while frame_len(j): seen.add(j); j += frame_len(j); n += 1
    if n >= 3: print(f'chain of {n} frames: starts {i}, next frame would start {j}, file ends {len(d)}')
```

Observed output:

```
raw sync hits: 282 | plausible headers: 36
chain of 33 frames: starts 70921, next frame would start 98506, file ends 98304
```

282 hits became 36, and 36 became one chain. By my arithmetic the frames are 836 bytes each, since `144 × 256000 // 44100 = 836`. `file` on the carve below calls it "MPEG ADTS, layer III, v1, 256 kbps, 44.1 kHz".

The 33rd frame would end 202 bytes past the end of the file, so the MP3 is cut off. Carving still gives 32 whole frames. Why files get cut, and how to repair them, is next chapter's job.

#### Carve and validate by parsing

*Image: Ubuntu 24.04.5 · coreutils/dd from the image · ffmpeg 6.1.1 · Pillow 13.0.0*

```
head -c 69812 pVG.jpg > a.jpg                       # 0 .. logical end (EOI + 2)
tail -c +70922 pVG.jpg > a.mp3                      # tail is 1-based: +70922 = offset 70921
dd if=pVG.jpg of=b.mp3 iflag=skip_bytes skip=70921  # same bytes, dd spelling
```

I compared `a.mp3` to `b.mp3` (and `a.jpg` to a `dd … count=69812` carve) with `cmp`: identical. Sizes: `a.jpg` 69,812 bytes, `a.mp3` 27,383 bytes.

Parsing the results:

- Pillow opened `a.jpg` as a 480×549 JPEG.
- `ffprobe` reported `format_name=mp3, duration=0.855719` for `a.mp3`, with no warning. Its duration is estimated from bitrate, and ffmpeg said so.

#### Case B: `hello.zip.gz` (one file, two formats)

**Trigger:** the scan shows both gzip and ZIP signatures, at offsets inside each other's territory.

**Alternatives and why one was rejected:** it might be a gzip file with a ZIP accidentally inside, or a ZIP with a gzip inside. Neither survives parsing.

*Image: Ubuntu 24.04.5 · gzip (gunzip) from the image · unzip 6.0-28ubuntu4.1 · Python 3.12.3*

```
$ gunzip -c hello.zip.gz | xxd
00000000: 4865 6c6c 6f20 576f 726c 6421 0d0a       Hello World!..
$ unzip -l hello.zip.gz
  Length      Date    Time    Name
---------  ---------- -----   ----
       14  1980-00-00 00:00   zipped.txt
```

Both readers extract the same 14 bytes, and Python's `gzip.decompress` and `zipfile` agreed. This is the structure, from the header fields I read with `xxd` and `struct`:

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 660 230" role="img" aria-label="(svg_diagram) hello.zip.gz byte ranges as read by gzip and by ZIP" font-family="sans-serif" font-size="11">   
<title>(svg_diagram) hello.zip.gz: two readers, one byte range</title>   
<text x="10" y="18" fill="currentColor">gzip reads from byte 0 (start-anchored)</text>   
<rect x="20" y="26" width="288" height="34" fill="``#4a90d9``" fill-opacity="0.35" stroke="``#4a90d9``" />   
<text x="26" y="48" fill="currentColor">member 1: 0–95</text>   
<rect x="308" y="26" width="315" height="34" fill="``#4a90d9``" fill-opacity="0.2" stroke="``#4a90d9``" />   
<text x="314" y="48" fill="currentColor">member 2: 96–200</text>   
<text x="10" y="92" fill="currentColor">ZIP reads from the end (end-anchored)</text>   
<rect x="68" y="100" width="168" height="34" fill="``#d98a4a``" fill-opacity="0.35" stroke="``#d98a4a``" />   
<text x="72" y="122" fill="currentColor">local hdr 16–71</text>   
<rect x="236" y="100" width="48" height="34" fill="``#d98a4a``" fill-opacity="0.6" stroke="``#d98a4a``" />   
<text x="238" y="122" fill="currentColor">data</text>   
<rect x="356" y="100" width="168" height="34" fill="``#d98a4a``" fill-opacity="0.35" stroke="``#d98a4a``" />   
<text x="360" y="122" fill="currentColor">central dir 112–167</text>   
<rect x="524" y="100" width="99" height="34" fill="``#d98a4a``" fill-opacity="0.2" stroke="``#d98a4a``" />   
<text x="528" y="122" fill="currentColor">EOCD 168–200</text>   
<text x="10" y="168" fill="currentColor">Bytes 72–87 (16 B, the deflate data) are shared by both readings.</text>   
<text x="10" y="190" fill="currentColor">ZIP local header (16) and central dir (112) sit inside gzip extra fields (48 B and 83 B).</text>   
<text x="10" y="212" fill="currentColor">Scale: 3 px per byte, x = 20 + 3 × offset.</text>   
</svg>

The binwalk comparison comes after the manual scan works. This is binwalk 2.3.4+dfsg1-5 from `apt install binwalk` on Ubuntu 24.04. I did not verify what Debian stable or Kali ships.

```
== binwalk pVG.jpg
0     0x0     JPEG image data, JFIF standard 1.01
== binwalk hello.zip.gz
0     0x0     gzip compressed data, … has 48 bytes of extra data …
16    0x10    Zip archive data, … compressed size: 16, uncompressed size: 14, name: zipped.txt
96    0x60    gzip compressed data, … has 83 bytes of extra data …
```

Compared with yours:

- **On `pVG.jpg` binwalk reported only the JPEG.** It missed the MP3, which your manual scan found. A tool can only report formats on its list, and it printed no warning.
- **On `hello.zip.gz` it matched your hits at 0, 16, and 96.** It does not list the central directory or the EOCD.

> [!question] Retrieval Prompt  
> Which was faster on these two files, binwalk or your scanner, and why? Which one found the MP3? Answer in your own words before opening the key.
>
> > [!check]- Answer & Why  
> > binwalk was faster for known formats, because one command replaces writing a scanner. Your scanner took longer to write but found the MP3, because you chose the signature and the validation rule. The reason this matters: a tool's silence only means "not on my list". You must know why a hit is real, or you cannot defend the answer when the tool says nothing.

**Misconceptions corrected:**

- *Every signature hit is an embedded file* is wrong: 282 candidates became one stream. In `hello.zip.gz`, binwalk also reports `gzip` at 96, which is a valid header but carries ZIP bytes. Validated hits that overlap each other are one polyglot, not two independent files.
- *A file can only be one format* is wrong: both gzip and ZIP readers accept the same 201 bytes.

#### The failed path and the evidence that kills it

**Wrong hypothesis:** "I know where the ZIP starts (offset 16), so I carve from there to EOF and the ZIP will open."

```
$ dd if=hello.zip.gz of=zip16.bin bs=1 skip=16
$ unzip -p zip16.bin
error [zip16.bin]:  missing 16 bytes in zipfile
  (attempting to process anyway)
error: invalid zip file with overlapped components (possible zip bomb)
```

The "16 bytes" matches the carve offset, because a ZIP stores absolute offsets and carving changed where byte 0 is. I did not dig into why `unzip` then reports overlapping components. Python's `zipfile` still read the file (`['zipped.txt'] b'Hello World!\r\n'`), so tools differ in tolerance.

**What a tolerant decoder hides.** I also carved the deflate data from the ZIP header's own fields. The header gave name length 10, extra length 16, and compressed size 16, so the data starts at 16 + 30 + 10 + 16 = 72 and ends at 88:

```
$ dd if=hello.zip.gz of=deflate.bin bs=1 skip=72 count=16
$ xxd deflate.bin
00000000: f348 cdc9 c957 08cf 2fca 4951 e4e5 0200  .H...W../.IQ....
>>> zlib.decompress(open('deflate.bin','rb').read(), -15)
b'Hello World!\r\n'
```

Carving to EOF instead (129 bytes, 113 beyond the 16) also returned the right text. A success from a tolerant decoder does not prove your boundary is right. The length field does.

### Faded Example

You scan a 5,000-byte unknown blob and get these hits: `PNG` at 0, `PK\x03\x04` at 1,200, `PK\x05\x06` at 4,978, and `1f 8b 08` at 2,400. Fill in the blanks.

1. What goes into the validation step for the `1f 8b 08` hit at 2,400? ____
2. The ZIP hits are 1,200 (local header) and 4,978 (EOCD). Does that tell you the ZIP starts at 1,200? ____
3. What would make you stop and re-triage? ____

> [!question] Fill in your three answers, then open the key
>
> > [!check]- Answer & Why
> >
> > 1. Parse the next header fields: the flags byte, then the extra-field and filename lengths. If they run off the file or into the ZIP, reject it. Three magic bytes (`1f 8b 08`) occur by chance in 5,000 random bytes a few times, so a magic match alone is not evidence.
> > 2. No, not yet. An EOCD near the end is the thing a ZIP reader trusts, and its offsets tell you where the central directory is. Read those, then check the local header offset it gives. Do not assume the first `PK\x03\x04` is the file's real start.
> > 3. More than 5 distinct validated objects, because you are looking at a container. Overlapping hits count as one polyglot rather than several objects.

### Boundary Conditions & Failure Modes

- **The signature database is incomplete.** My scanner had no MP3 entry, and binwalk had no match either. Silence means "not on the list", not "absent".
- **Short signatures give many false positives.** `FF D9` is two bytes; 3-byte JPEG SOI is better, and parsing the following marker is better still.
- **JPEG data bytes are stuffed.** Inside scan data every `FF` is followed by `00`, so a real `FF D9` is rare there. That is why `pVG.jpg` has exactly one `FF D9` at 69,810.
- **Encrypted or compressed data will contain accidental matches.** A hit in a high-entropy region is probably noise until it parses.
- **Overlap is a clue, not an error.** If a validated header sits inside another object's length-delimited field (like the ZIP at offset 16 inside gzip's 48-byte extra field), suspect a polyglot.
- **Cut-off files carve short.** The MP3 in `pVG.jpg` ends mid-frame, so a decoder reports an estimate rather than a clean duration.
- **Carving at offset zero is not always carving at the format's start.** ZIP carved at its first `PK` failed in `unzip` because the offsets were absolute.

**Stop and re-triage if:** more than 5 distinct hits survive validation, or your three-minute triage times out (timebox: 50 minutes for the whole unit).

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> You scan an unknown 40,000-byte file and see a `JPEG SOI` at 0, an `FF D9` at 12,344, and a `PK\x03\x04` at 12,346. What is your carve command for each object, how do you validate each carve, and what do you check before concluding the ZIP is a separate embedded file?
>
> > [!check]- Answer & Why  
> > JPEG: `head -c 12346 file > a.jpg`, since the logical end is the `FF D9` offset plus 2. Validate by opening it with an image reader. ZIP: it starts right after the image, so `tail -c +12347 file > b.zip`, validated with `unzip -l`. Before calling it separate, check that the `PK` hit does not lie inside the JPEG's own data (here it follows the `FF D9`, so it does not), and that the ZIP's EOCD offsets agree with the carve. If `unzip` complains about missing bytes, the absolute offsets assumed the original start.

> [!question] Transfer  
> A blob has a valid gzip header at offset 0 and `PK\x05\x06` 30 bytes before EOF. Both `gunzip -c` and `unzip -l` succeed. Name the two anchors involved and say what you do next.
>
> > [!check]- Answer & Why  
> > gzip is start-anchored and ZIP is end-anchored, so this is a polyglot candidate. Next, run the whole-file scan to list all signature hits, check whether the ZIP's central directory and local header fall inside a gzip extra field (as in `hello.zip.gz`), and compare both extractions. The time you save is not extracting twice by hand when the outputs are identical.

### Retention Anchors

**Decision triggers:**

- One label from `file` and an oversized or high-entropy remainder: scan the whole file.
- A hit that does not parse its next header field: reject it.
- Hits that overlap validated objects: suspect a polyglot, and count them once.
- More than 5 distinct validated objects: stop and re-triage.

**Invariants:**

- A format's own length fields decide where it ends, not the end of the file.
- `FF D9` plus 2 is the JPEG's logical end.
- The absolute offsets in a ZIP refer to the original file's byte 0.

**Error traps:**

- Treating every signature hit as embedded (282 hits, one MP3).
- Believing a file is one format because `file` said so.
- Carving to EOF and trusting a tolerant decoder's success.
- Taking silence from binwalk as proof of absence.

Next unit: ch05.it01, minimal-edit header repair and the validation loop.
