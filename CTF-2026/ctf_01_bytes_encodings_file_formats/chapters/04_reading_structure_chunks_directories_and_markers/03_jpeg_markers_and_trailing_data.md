## JPEG Markers and Trailing Data

### Advance Organizer

**Where you are.** Chapter 4 teaches you to read a file's own internal structure instead of trusting a tool's summary. In unit ch04.it01 you walked PNG chunks: 4-byte length, 4-byte type, data, 4-byte CRC. JPEG has no CRCs and a different grammar, but the habit is the same: read a length, jump exactly that far, read the next label.

**Prerequisites (one sentence each).**

- *PNG chunk walking (ch04.it01):* you read a big-endian length, then a type, and used the length to find the next chunk.
- *3-minute triage (ch01.it03):* you inspect a blob in a fixed order (head `xxd`, `strings`, entropy, `tail`) and write down in advance when to stop and re-triage.

**Problem this unit solves.** `file` says "JPEG image data" and the picture opens, but the file is bigger than the image should be. You need to answer two questions from bytes alone:

1. Where does the image logically end?
2. How many bytes come after that?

**Three new ideas** (everything else is review):

1. **Marker segments:** `FF xx` plus a 2-byte length. `SOI` (`FF D8`) and `EOI` (`FF D9`) bracket the image.
2. **Logical end vs physical end:** bytes after `EOI` are not part of the image.
3. **Byte stuffing:** inside compressed pixel data, a real `FF` byte is always written `FF 00`.

**Timebox for a novice:** 45 minutes for this whole unit; 10 minutes for the real-challenge triage in the worked example.

> [!question] Entry Prediction  
> A JPEG contains a small embedded thumbnail preview, which is itself a complete JPEG. So the file holds two `FF D9` byte pairs. You search the whole file for the **first** `FF D9` and cut everything after it, calling that "trailing data". Predict: will you cut off real image data, or only appended junk? Why?

> [!check]- Answer & Why  
> You will cut real image data. The first `FF D9` belongs to the *thumbnail*, which sits inside a length-delimited segment near the start of the file. The main picture's own `EOI` comes much later. A search that ignores segment lengths cannot tell "an `FF D9` inside a segment" from "the real end". The lab below shows this: the first `FF D9` is at offset `0x2c1` while the real `EOI` is at `0xec8`.

### Concrete-to-Abstract Model

**Concrete: the first bytes of a real JPEG.** Every JPEG is a stack of labelled boxes. Each box starts with `FF` plus a one-byte *marker code* naming it. Most boxes then carry a 2-byte big-endian *length*, which **includes those 2 length bytes but not the `FF xx` marker**. Take lab file `plain.jpg` (a lab-generated file; see the worked example for provenance):

| Offset | Bytes | Meaning |
| --- | --- | --- |
| `0x00` | `FF D8` | SOI: Start Of Image. No length field. |
| `0x02` | `FF E0 00 10 ...` | APP0 segment, length `0x10` = 16, so the next marker is at $2 + 2 + 16 = $ `0x14` |
| `0x14` | `FF DB 00 43 ...` | DQT (quantisation table), length 67 |
| ... | ... | SOF0 (image size), DHT (Huffman tables) |
| `0x261` | `FF DA 00 0C ...` | **SOS: Start Of Scan.** After this short header, the compressed pixels begin |
| `0xc07` | `FF D9` | EOI: End Of Image. No length field. |

**Structural diagram.**

```mermaid
flowchart TD
  A["FF D8  SOI (no length)"] --> B["marker segment: FF xx, LEN(2 bytes), LEN-2 data bytes"]
  B -->|"jump by LEN: next marker at pos+2+LEN"| B
  B -->|"marker = DA (SOS)"| C["entropy-coded scan data: FF always written FF 00"]
  C -->|"FF 00 = stuffed data byte, skip"| C
  C -->|"FF D0..D7 = restart marker, skip"| C
  C -->|"FF D9"| D["EOI: logical end of image"]
  C -->|"other FF xx, e.g. progressive JPEG's next DHT/SOS"| B
  D --> E["bytes after EOI = trailing data, not part of image"]
```

**The invariant.** Outside the pixel scan, you never *search* for markers; you *arrive* at them by jumping exactly `2 + LEN` bytes. Inside the scan, `FF` is always followed by `00` (data), `D0`-`D7` (restart), or a real marker. So an `FF D9` found while walking this way cannot be fake. The one in the thumbnail is skipped because the whole thumbnail sits inside an APP1 segment's length.

> [!note] Two vocabulary pre-trainers  
> **Entropy-coded** = the pixel data after compression: dense, near-random-looking bytes (you met this as "entropy near 8"). **Byte stuffing** = a rule that protects the markers: because `FF` means "marker coming", an actual data byte `0xFF` is written as the two bytes `FF 00` so a reader never mistakes it for a marker.

### Worked → Faded Practice + Misconception Repair

#### The real artifact

**Challenge:** picoCTF 2019, *Glory of the Garden* (Forensics, 50 points, file `garden.jpg`). The challenge is retired and publicly archived on PicoGym, and many writeups document it.

> [!warning] What I could and could not verify
>
> - **Confirmed from public writeups:** the flag is plain text *appended after the image data*, and `strings` shows it as the last line.
> - **Not available to me (no network in the sandbox, no copy of the file):** the sha256 of `garden.jpg`, the size, the trailing-byte count, and the walker output on that exact file. `sha256 of garden.jpg:` **[Unverified, record yours]**.
> - **Flag suffixes differ between published writeups.** Two writeups I checked end the flag differently after `picoCTF{more_than_m33ts_the_3y`. **[Inference]** picoCTF 2019 generated per-instance flags. So never copy a flag from a writeup; match with `picoCTF\{[^}]*\}`. This is the flag-format stop condition from earlier units.
>
> Everything *observed* below comes from lab files I generated and ran; they are labelled "lab-generated", not CTF artifacts. Your job is to repeat the same steps on the real `garden.jpg` and fill in your own numbers.

**Environment (observed).** Ubuntu 24.04.5 sandbox, Python 3.12.3, `xxd` 2:9.1.0016-1ubuntu7.20, `binutils` (`strings`) 2.42-4ubuntu2.10, `file` 1:5.45-3build1, `imagemagick-6.q16` 8:6.9.12.98+dfsg1-5.2build2, Pillow 13.0.0. **Your lab base image is Debian stable or Kali-rolling**; the commands are identical, but record your own versions with `dpkg -s <pkg>`. The walker script uses nothing newer than Python 3.8 syntax.

#### Step 1 — Triage first, with the recorded trigger

Write this *before* starting: **"Stop and re-triage if any segment length runs past end-of-file: the file is damaged, not merely appended."**

```bash
# Debian/Kali, packages: xxd, binutils, file
xxd garden.jpg | head -2          # expect FF D8 FF at offset 0
file garden.jpg                   # a guess from a signature database
strings -n 8 garden.jpg | tail -3 # -n 8 raises the minimum string length
tail -c 64 garden.jpg | xxd       # does the file end with FF D9?
```

Observed on lab file `thumb_trail.jpg` (the same four moves):

```text
$ file thumb_trail.jpg
thumb_trail.jpg: JPEG image data, baseline, precision 8, 64x64, components 3
$ strings -n 8 thumb_trail.jpg | tail -2
&'()*56789:CDEFGHIJSTUVWXYZcdefghijstuvwxyz
TRAILING-DATA-DEMO
$ tail -c 32 thumb_trail.jpg | xxd
00000000: a7ae daad 53d9 f9ee f4b6 a7ff d954 5241  ....S........TRA
00000010: 494c 494e 472d 4441 5441 2d44 454d 4f0a  ILING-DATA-DEMO.
```

**Decision point.** The file does not *end* in `FF D9`; there is text after it. `file` said nothing about that: it keys on the head only. **Alternative rejected:** "just open it in an image viewer and look." The lab file opens fine in Pillow (`PIL opened: JPEG (64, 64)`) and `identify` reports a normal 64x64 image, so viewers show no sign of the extra bytes. That kills misconception 2 (below) in advance.

#### Step 2 — The failed path: stop at the first `FF D9`

```python
d = open("thumb_trail.jpg", "rb").read()
print(hex(d.find(b"\xff\xd9")))     # naive: first FF D9
```

Observed:

```text
first FF D9 at 0x2c1 | APP1 spans 0x2 to 0x2c3 | walker EOI at 0xec8
```

The naive search lands at `0x2c1`, **inside** the APP1 segment (`xxd -s 0x2c0` shows `8f ff d9 ff e0 00 10 4a`: the thumbnail's `EOI` followed immediately by the next real marker `FF E0`). Cutting there throws away 3,000+ bytes of real picture. **Hypothesis killed by:** a parse that respects segment lengths. (The lab's APP1 is a synthetic stand-in holding a complete mini-JPEG; real EXIF thumbnails also live inside APP1.)

#### Step 3 — The marker walker (read this, then write it unaided)

This is the entire tool. Read each line's *why*:

```python
import struct, sys
data = open(sys.argv[1], "rb").read()
NAMES = {0xD8: "SOI", 0xD9: "EOI", 0xDA: "SOS", 0xDB: "DQT", 0xC4: "DHT",
         0xC0: "SOF0", 0xC2: "SOF2", 0xE0: "APP0", 0xE1: "APP1", 0xFE: "COM"}
if data[:2] != b"\xff\xd8":
    sys.exit("no SOI at offset 0")          # magic number check
print(f"{0:#08x} SOI")
pos, eoi_end = 2, None
while pos + 2 <= len(data):
    if data[pos] != 0xFF:
        sys.exit(f"lost sync at {pos:#x}")  # we arrived somewhere that is not a marker
    m = data[pos + 1]
    if m == 0xFF:                           # fill byte: skip one
        pos += 1; continue
    if m == 0xD9:                           # EOI: logical end of image
        print(f"{pos:#08x} EOI"); eoi_end = pos + 2; break
    if pos + 4 > len(data):
        break
    length = struct.unpack(">H", data[pos + 2:pos + 4])[0]   # big-endian, counts itself
    seg_end = pos + 2 + length              # +2 for the FF xx marker
    if seg_end > len(data):                 # STOP-AND-RETRIAGE trigger
        sys.exit(f"DAMAGED: {NAMES.get(m, hex(m))} at {pos:#x} runs to {seg_end:#x}, file is {len(data):#x}")
    print(f"{pos:#08x} {NAMES.get(m, f'FF{m:02X}'):<5} length={length}")
    pos = seg_end
    if m == 0xDA:                           # scan data follows: skip stuffed FF 00 and restarts
        while True:
            i = data.find(b"\xff", pos)
            if i == -1 or i + 1 >= len(data):
                pos = len(data); break
            n = data[i + 1]
            if n == 0x00 or 0xD0 <= n <= 0xD7:
                pos = i + 2
            elif n == 0xFF:
                pos = i + 1
            else:
                pos = i; break              # a real marker: hand back to the main loop
if eoi_end is None:
    sys.exit("no EOI reached: truncated")
print(f"image ends at {eoi_end:#x}; file is {len(data):#x}; trailing = {len(data) - eoi_end} bytes")
last = data.rfind(b"\xff\xd9")
print(f"last FF D9 anywhere: {last:#x}")
```

Observed on `thumb_trail.jpg` (abridged to the decisive lines):

```text
0x000000 SOI
0x000002 APP1  length=703
0x0002c3 APP0  length=16
...
0x000522 SOS   length=12
0x000ec8 EOI
image ends at 0xeca; file is 0xedd; trailing = 19 bytes
last FF D9 anywhere: 0xec8
```

**Reading the result.** APP1 has length 703, so the next marker is at $2 + 2 + 703 = $ `0x2c3`. The walker jumped *over* the thumbnail's `FF D9` at `0x2c1`. The real `EOI` is at `0xec8`, the image ends at `0xeca`, and $0xedd - 0xeca = 19$ trailing bytes: exactly `TRAILING-DATA-DEMO\n`.

> [!note] Why FF D9 cannot hide in the scan  
> After `SOS`, 5 stuffed `FF 00` pairs appeared and zero `FF D9` pairs (observed over the 2,456 scan bytes). That is the rule in action: real data `FF` bytes are always escaped, so an unescaped `FF D9` in a scan is genuinely `EOI`.

**Timebox & trigger.** Novice budget: 10 minutes for triage plus walker on the real file. **Stop and re-triage if** the walker prints `DAMAGED` or `lost sync`. Check with the lab file `cut.jpg` (the first 60 bytes only), where the walker reported `DAMAGED: DQT at 0x14 runs to 0x59, file is 0x3c`. Repairing that file is a later unit; here you only *report* it.

#### Step 4 — Hand vs tool (required for every encoding)

You have just decoded JPEG's framing **by hand** (xxd plus the walker). Now do it **by tool** and time both.

| Method | Command | What it told us on the lab file |
| --- | --- | --- |
| Hand | `python3 walk.py thumb_trail.jpg` | Every segment, the `EOI` offset, and `trailing = 19 bytes` |
| Tool | `identify thumb_trail.jpg` | `JPEG 64x64 ... 3805B`: a normal image, **no hint of trailing data** (observed) |
| Tool | `file thumb_trail.jpg` | `JPEG image data ... 64x64`, again silent on the trailer (observed) |

(The `3805B` that `identify` printed is the file size on disk; it equals the walker's total, but `identify` does not separate image from trailer.)

**Also try CyberChef** by pasting the file in and running its Magic operation. **[Not run here: CyberChef is a web app and I could not observe its output.]** Whatever it prints, ask yourself: could it have told you *where the image logically ends* and *why*?

> [!question] Hand vs Tool Reflection  
> Write one sentence stating which method was faster and what the faster one cost you in understanding.

> [!check]- Answer & Why  
> The tools (`identify`, `file`, CyberChef's Magic) were faster: one command, one line of output. The cost was understanding. On the lab file they reported a normal 64x64 JPEG and said nothing about the 19 trailing bytes, because they summarise the image rather than locate its logical end. The walker took longer to write and read, but it gave you the `EOI` offset, the trailing count, and the *reason* for both. That is what lets you defend a conclusion, and what you would still have when a tool gives up.

#### Faded step: the decoy trailer

> [!question] Faded Practice  
> Lab file `two.jpg` is a complete JPEG with a **second, complete JPEG appended** (4,419 bytes total). The walker prints `0x000ec8 EOI` and the line `last FF D9 anywhere: 0x1141`. Using $\text{file size} = $ `0x1143` and the walker's EOI offset, (a) how many trailing bytes are there? (b) Which of `0xec8` and `0x1141` is the true end of the *first* image, and why does the "last `FF D9`" shortcut mislead you here?

> [!check]- Answer & Why  
> (a) The image ends at $0xec8 + 2 = 0xeca$, so trailing $= 0x1143 - 0xeca = 633$ bytes, matching the observed output `trailing = 633 bytes`.  
> (b) `0xec8` is the first image's `EOI`. `0x1141` is the `EOI` of the *appended* JPEG, which lives entirely inside the trailing bytes. A shortcut that takes the last `FF D9` as "the" end would claim the file has 0 trailing bytes ($0x1143 - 0x1143$) and miss the second image. The walker's `EOI` is authoritative; the `rfind` value is only a cross-check, and when the two disagree, the trailing region deserves its own triage pass (it is a blob in its own right: run `head -c`/`xxd` on it).

#### Misconception repair

| Misconception | Evidence that kills it |
| --- | --- |
| **"The first `FF D9` always ends the image."** | First `FF D9` at `0x2c1` was inside APP1; real `EOI` at `0xec8` (observed). |
| **"Anything after the image end is invisible to every tool."** | Pillow and `identify` ignored it, but `strings`, `tail -c` and `xxd` printed `TRAILING-DATA-DEMO` immediately (observed). Invisible to *viewers*, not to byte-level inspection. |

**Decision rule.** Trailing data is **reported, not assumed hidden**. Report offset and length, then triage the trailer as its own blob. It may be a flag, another file, or just padding.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Why can the walker treat an `FF D9` it *arrives at* as a genuine `EOI`, while a raw byte search cannot, even though both read the same bytes?

> [!check]- Answer & Why  
> The walker only reads a marker at a position it reached by jumping `2 + LEN` from a previous marker, or by skipping stuffed `FF 00` pairs in scan data. Embedded thumbnails sit inside a length-delimited segment, so they are jumped over whole. A raw search has no notion of "inside a segment", so it matches the thumbnail's `EOI` too. Position derived from *lengths* beats a pattern found by *searching*.

> [!question] Novel application  
> You get a JPEG whose walker output ends with `0x00a4f0 SOF0 length=17` then `0x00a503 DHT length=40000`, and the file is `0xb000` bytes long. What do you conclude, what do you do first, and why is "report trailing bytes" the wrong output?

> [!check]- Answer & Why  
> The `DHT` at `0xa503` claims to end at $0xa503 + 2 + 40000 = 0xa503 + 0x9c42 = 0x14145$, far past EOF `0xb000`. That trips the recorded trigger: **the file is damaged** (a corrupted length field or a truncated/garbled header), not merely appended. Stop and re-triage: inspect those bytes with `xxd`, check whether the length bytes look sane next to neighbouring segments, and note the offset. Reporting "trailing bytes" would be wrong because there is no reachable `EOI`, so "after the image" has no meaning yet. Repairing it is for later units; today you record the evidence.

### Retention Anchors

**Core primitives**

- `FF D8` = SOI, `FF D9` = EOI: neither has a length field.
- Every other marker segment: `FF xx`, 2-byte big-endian length that counts itself, so next marker $= \text{pos} + 2 + \text{LEN}$.
- After `SOS` (`FF DA`), pixels are entropy-coded; a real `FF` data byte is stored `FF 00`.

**Causal edges**

- Length-driven jumps skip nested thumbnails, so the `EOI` you arrive at is the true one.
- Byte stuffing guarantees no unescaped `FF D9` inside scan data, so `FF D9` after the scan is genuinely the end.
- Viewers decode only up to `EOI`, so trailing bytes never reach the screen but remain visible to `strings`, `tail`, `xxd`.

**Boundary conditions**

- Progressive JPEGs have multiple `SOS` scans with markers between them (observed in lab file `prog_trail.jpg`: 9 `SOS` segments, `EOI` at `0xb2d`, trailing = 19); the walker handles this because "other `FF xx`" returns control to the main loop.
- If a segment length runs past EOF, the file is damaged, not appended; stop and re-triage.
- `last FF D9` can differ from the walker's `EOI` when trailing bytes contain another JPEG.

**Spiral link.** This is ch01.it03's "tail" step made precise: tail shows the *physical* end, and the walker tells you the *logical* end. PNG's `IEND` plays the same role as JPEG's `EOI`, but PNG announces it with a length-and-CRC chunk, while JPEG relies on the walk.

**Next:** ch04.it04, where trailing and embedded data get located by signature scan rather than by this walker.
