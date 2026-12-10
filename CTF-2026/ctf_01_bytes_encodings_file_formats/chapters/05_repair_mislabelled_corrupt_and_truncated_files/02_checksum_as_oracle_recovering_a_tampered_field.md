## Checksum as Oracle: Recovering a Tampered Field

### Advance Organizer

**Goal.** When a PNG's header chunk fails its checksum, recover the one field that was changed by letting the checksum tell you when a guess is right. You write the loop unaided and predict its cost before running it.

**Refresher (ch05.it01).** The minimal-edit loop means changing the fewest bytes that make a parser accept the file, then re-running `file` and your chunk walker to validate.

**Vocabulary, pre-trained:**

| Term | Plain meaning |
| --- | --- |
| Checksum | A short number computed from bytes. Change a byte and the number almost always changes. |
| CRC-32 | The specific 32-bit checksum PNG stores after every chunk. In Python: `zlib.crc32(data)`. |
| Candidate | One trial value for a damaged field. |
| Oracle | Anything you can ask "is this candidate right?" and get a trustworthy yes/no. |
| Domain | The range of candidates, for example heights 1 to 4,096. |
| Brute force | Trying every candidate in a small domain. |

**Use this when** all three hold:

1. Your walker or `pngcheck` reports a bad CRC on the IHDR chunk (the header chunk holding width, height and colour format).
2. The stored CRC bytes look untouched. You test this assumption below.
3. Only one or two small numeric fields are in doubt.

**Spiral links:**

| From | What returns here |
| --- | --- |
| ch04.it01 | The chunk walker. The CRC covers type plus data, never the length field. |
| ch05.it01 | Minimal edit: you will change 4 bytes, not the 4 CRC bytes. |
| ch03.it02 | The same `zlib.crc32` guards a gzip trailer. There it covers the whole uncompressed payload, so no small domain exists and no oracle either. |

**Timebox (novice): 40 minutes.** **Stop and re-triage if** no candidate from 1 to 65,535 matches. Then the CRC field or another field is damaged, and you widen the suspicion to the CRC field itself.

**Lab header (applies to every command below):**

| Item | Value |
| --- | --- |
| Target image | Debian stable or Kali-rolling (your pinned container) |
| Packages | `python3` (standard library only: `struct`, `zlib`), `xxd`, `file`. Optional free tool: `pngcheck`. |
| Observed on | Ubuntu 24.04.5 LTS sandbox, `python3` 3.12.3-0ubuntu2.1, zlib 1.3. No Debian or Kali image was available to me. |
| Why that still counts | CRC-32 is fixed arithmetic. [Inference] Output is identical on Debian. Run `dpkg -s python3 | grep Version` and record it in your solve log. |
| Not run by me | `pngcheck` (no network to install it) and the writeup's bruteforcer. Their numbers are quoted from the writeup and labelled. |

---

> [!question] Entry Prediction  
> A retired challenge file, **TCP1P CTF 2023 "brokenimg"**, has an IHDR chunk. The writeup's `pngcheck` reports the dimensions as 500 × 502, 24-bit RGB, with `computed 097ce9d6, expected 8fe89b78`.
>
> You suspect only the height was changed, and you cap the search at 4,096. Predict:
>
> 1. How many candidates will you test?
> 2. Roughly how long will they take?
> 3. Two "obvious" first moves that would fail to restore the truth.

> [!check]- Answer & Why
>
> 1. At most **4,096 candidates**: one per height from 1 to 4,096.
> 2. **Milliseconds.** Each candidate is one CRC over 17 bytes. Measured below: 0.8 ms.
> 3. **Failing move A: guess the height from the picture's aspect ratio.** The true height differs from the stored one by a single row, which no eye can see. **Failing move B: overwrite the CRC with the "computed" value.** That turns the error off but keeps the wrong height. Both skip the checksum's only real use, which is that it remembers something about the original header.

---

### Conceptual Why + Worked Example

#### Why the steps work

**Concrete.** The challenge author wrote a header with height 501 and computed a CRC from it. Someone then changed the height bytes to 502 and left the CRC bytes alone. The file now holds two witnesses that disagree. The height field says 502. The CRC field "remembers" 501, but only as a fingerprint.

**Representational.** The diagram shows which bytes the CRC covers.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 215" role="img" font-family="monospace" font-size="12" fill="currentColor">  
<title>PNG IHDR chunk byte map: which bytes the CRC covers (svg_diagram)</title>  
<g stroke="currentColor" fill="currentColor" fill-opacity="0.08">  
<rect x="30" y="90" width="160" height="40" /><rect x="190" y="90" width="80" height="40" />  
<rect x="270" y="90" width="80" height="40" /><rect x="350" y="90" width="80" height="40" />  
<rect x="430" y="90" width="80" height="40" fill-opacity="0.3" stroke-width="3" /><rect x="510" y="90" width="100" height="40" />  
<rect x="610" y="90" width="80" height="40" /></g>  
<g text-anchor="middle"><text x="110" y="115">signature</text><text x="230" y="115">length 13</text><text x="310" y="115">IHDR</text>  
<text x="390" y="115">width</text><text x="470" y="115">height</text><text x="560" y="115">5 fields</text><text x="650" y="115">CRC32</text>  
<text x="110" y="150">0-7</text><text x="230" y="150">8-11</text><text x="310" y="150">12-15</text><text x="390" y="150">16-19</text>  
<text x="470" y="150">20-23</text><text x="560" y="150">24-28</text><text x="650" y="150">29-32</text>  
<text x="470" y="185">stored 01 f6 = 502, original 01 f5 = 501</text>  
<text x="230" y="80" font-size="11">not covered</text><text x="440" y="48">CRC input = type + data = 17 bytes (offsets 12-28)</text></g>  
<path d="M270 78V66H610V78M610 66H650V86" fill="none" stroke="currentColor" marker-end="url(#arr)" />  
<text x="655" y="58" font-size="11">must equal</text>  
</svg>

*Bytes 12 to 28 feed the CRC. Bytes 29 to 32 store the answer. The height field sits inside the covered span, so changing it breaks the match.*

**Abstract.** CRC-32 is a function from bytes to 32 bits. You know its output (the stored CRC) and you know all of its input except one field. When the unknown field has few possible values, you run the function forward on every candidate and keep the one that reproduces the stored output.

Is a false match possible? If CRC outputs behave roughly uniformly [Inference], $N$ candidates give about $N/2^{32}$ expected false matches. That is about $10^{-6}$ for 4,096 candidates, and about $1/256$ for 16.7 million.

---

#### Worked example: TCP1P CTF 2023 "brokenimg" (retired; writeup at ctftime.org/writeup/37997)

**Step 1. Read the evidence.** The writeup's `pngcheck` reports the following. My walker below uses the same naming: "stored" is the field in the file, "computed" is the CRC of the bytes now present.

| Quantity | Value |
| --- | --- |
| Stored dimensions | 500 × 502, 24-bit RGB, non-interlaced |
| Computed CRC (over stored bytes) | `097ce9d6` |
| Expected CRC (the stored field) | `8fe89b78` |

*Decision:* the target is `8fe89b78`. Rejected: the aspect-ratio guess (invisible 1-row error) and patching the CRC to `097ce9d6` (hides the lie).

**Step 2. Calibrate the oracle before trusting it.** I could not download the original file. I rebuilt its 13 header data bytes from the table:

- 500 is `00 00 01 f4`.
- 502 is `00 00 01 f6`.
- 24-bit RGB means bit depth `08` and colour type `02`.
- Compression, filter and interlace are `00`.

If this reconstruction is right, `zlib.crc32(b"IHDR" + data)` must reproduce `097ce9d6`.

```python
# image: Debian stable | python3 stdlib only | observed: Ubuntu 24.04.5, Python 3.12.3
import struct, zlib
stored = bytes.fromhex("000001f4" "000001f6" "0802000000")
orig   = bytes.fromhex("000001f4" "000001f5" "0802000000")
print(format(zlib.crc32(b"IHDR" + stored), "08x"))
print(format(zlib.crc32(b"IHDR" + orig),   "08x"))
```

Observed output:

```
097ce9d6
8fe89b78
```

The first line equals the writeup's computed value, so my reading of the other nine bytes is right. The second line shows the CRC over 500 × 501 equals the writeup's expected value. That is already the answer, found by trying one neighbour. The general loop finds it without a hunch.

---

**Step 3. Search.** Run the loop over the whole small domain.

```python
# image: Debian stable | python3 stdlib only | file: oracle.py
import struct, zlib, time
TAIL = bytes.fromhex("0802000000")   # depth 8, colour type 2 (RGB), compression 0, filter 0, interlace 0
TARGET = 0x8fe89b78                  # pngcheck "expected": the CRC field exactly as stored
def crc(w, h): return zlib.crc32(b"IHDR" + struct.pack(">II", w, h) + TAIL)
def search(label, cands):
    t = time.perf_counter(); hits = [c for c in cands if crc(*c) == TARGET]
    print(f"{label}: {hits} in {(time.perf_counter() - t) * 1000:.1f} ms")
search("height 1..4096  (width 500)", [(500, h) for h in range(1, 4097)])
search("width  1..4096  (height 502)", [(w, 502) for w in range(1, 4097)])
search("height 1..65535 (width 500)", [(500, h) for h in range(1, 65536)])
```

Observed output:

```
height 1..4096  (width 500): [(500, 501)] in 0.8 ms
width  1..4096  (height 502): [] in 0.7 ms
height 1..65535 (width 500): [(500, 501)] in 11.1 ms
```

**Step 4. The failed path.** The first instinct, shared by the writeup's author who suspected the width because the picture looked skewed, is to blame the width. The second line of output kills that hypothesis. With the height left at 502, no width from 1 to 4,096 reproduces the stored CRC. The writeup's own bruteforcer, run over both fields, also reported width 500 and height 501. [Unverified: I did not run that tool.] So the width was never touched. Skew in a picture is not evidence about which header field was edited.

**Misconception corrected:** "A CRC mismatch means the file is unrecoverable; CRC can only detect damage." On its own a CRC only detects. Paired with a small domain, it verifies guesses.

**Step 5. Cost model.** Measured at 0.8 ms for 4,096 candidates and 11.1 ms for 65,535, the rate is about 0.17 µs per candidate. Searching both fields up to 4,096 means 16,777,216 candidates, and I measured 3.7 s for that.

**Hand vs tool ledger** (you state which was faster, and why, in the Exit Check):

| Method | What it gives you | Observed |
| --- | --- | --- |
| `pngcheck` (writeup output, not mine) | Diagnosis only: names the chunk and both CRCs | One command, no search |
| Writeup's bruteforcer (not run by me) | Searches width and height | I did not time it |
| Your 10-line loop | Search, and you know exactly what it assumed | 0.8 ms of compute |

---

**Step 6. Patch and validate on a rehearsal file.** The challenge PNG is not retrievable here, so I generated a local PNG whose IHDR matches the original to the CRC. This is a **rehearsal fixture, not a challenge artifact.**

```python
# image: Debian stable | python3 stdlib only | file: fixture.py
import struct, zlib
def chunk(t, d): return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
W, H = 500, 501
row = b"\x00" + bytes((x * 7) % 256 for x in range(W * 3))
raw = row * H
png = (b"\x89PNG\r\n\x1a\n"
       + chunk(b"IHDR", struct.pack(">IIBBBBB", W, H, 8, 2, 0, 0, 0))
       + chunk(b"IDAT", zlib.compress(raw))
       + chunk(b"IEND", b""))
open("clean.png", "wb").write(png)
bad = bytearray(png)
bad[20:24] = struct.pack(">I", 502)          # tamper height only (offset 20..23)
open("tampered.png", "wb").write(bad)
bad2 = bytearray(bad); bad2[29] ^= 0xFF      # ALSO damage the CRC field (offset 29)
open("double.png", "wb").write(bad2)
```

```python
# image: Debian stable | python3 stdlib only | file: walk.py  (chunk walker, ch04.it01)
import struct, sys, zlib
d = open(sys.argv[1], "rb").read()
assert d[:8] == b"\x89PNG\r\n\x1a\n", "bad signature"
pos = 8
while pos + 12 <= len(d):
    n, = struct.unpack(">I", d[pos:pos+4]); t = d[pos+4:pos+8]
    body = d[pos+8:pos+8+n]; crc, = struct.unpack(">I", d[pos+8+n:pos+12+n])
    ok = zlib.crc32(t + body) == crc
    print(f"off {pos:#06x} {t.decode():4} len {n:6} crc {'OK ' if ok else 'BAD'} stored {crc:08x} computed {zlib.crc32(t+body):08x}")
    pos += 12 + n
```

```
python3 fixture.py; python3 walk.py tampered.png; file tampered.png; xxd -s 16 -l 17 tampered.png
```

Observed output:

```
off 0x0008 IHDR len     13 crc BAD stored 8fe89b78 computed 097ce9d6
off 0x0021 IDAT len   4004 crc OK  stored 681785a4 computed 681785a4
off 0x0fd1 IEND len      0 crc OK  stored ae426082 computed ae426082
tampered.png: PNG image data, 500 x 502, 8-bit/color RGB, non-interlaced
00000010: 0000 01f4 0000 01f6 0802 0000 008f e89b  ................
00000020: 78                                       x
```

Three things to notice:

- `file` raised no alarm, because it never checks CRCs. It reports a guess, not truth.
- The walker's offset 8 is the chunk's length field. `pngcheck` quotes offset 0x0c, the type field.
- The only BAD line is IHDR.

The repair is the loop from Step 3, reading its inputs from the file itself:

```python
# image: Debian stable | python3 stdlib only | file: repair.py
import struct, sys, zlib
src, dst = sys.argv[1], sys.argv[2]
b = bytearray(open(src, "rb").read())
w, = struct.unpack(">I", b[16:20]); tail = bytes(b[24:29]); stored_crc, = struct.unpack(">I", b[29:33])
for h in range(1, 4097):                                   # 4,096 candidates
    if zlib.crc32(b"IHDR" + struct.pack(">II", w, h) + tail) == stored_crc:
        print("match: height =", h, "-> patching offsets 20..23"); b[20:24] = struct.pack(">I", h); break
else:
    print("no height 1..4096 matches -> STOP, re-triage"); sys.exit(1)
open(dst, "wb").write(b)
```

```
python3 repair.py tampered.png fixed.png; python3 walk.py fixed.png; cmp fixed.png clean.png && echo identical
```

Observed output:

```
match: height = 501 -> patching offsets 20..23
off 0x0008 IHDR len     13 crc OK  stored 8fe89b78 computed 8fe89b78
off 0x0021 IDAT len   4004 crc OK  stored 681785a4 computed 681785a4
off 0x0fd1 IEND len      0 crc OK  stored ae426082 computed ae426082
identical
```

You changed 4 bytes, and the result is byte-identical to the original. That is the minimal-edit principle with an oracle choosing the value.

> **Shell trap (observed).** With `printf '\x00\x00\x01\xf5' | wc -c`, `sh` (dash on Debian) printed **16**, while `bash` printed **4**. A `dd` patch driven by dash's `printf` writes 16 bytes of literal text over your CRC and next chunk. Use `echo 000001f5 | xxd -r -p | dd of=FILE bs=1 seek=20 conv=notrunc`. Check that `dd` reports `4+0 records in`.

---

### Faded Example

Same artifact, remaining steps. Steps 1 to 3 are done: the walker flagged IHDR, the stored CRC is `8fe89b78`, and the search returned height 501.

> [!question] Fill in the blanks
>
> 1. The 4 bytes to write for height 501, as hex: `__ __ __ __`
> 2. The offset (decimal) where they go: `____`
> 3. After patching, which lines should the walker show as OK, and did you touch the CRC bytes? `____`
> 4. A teammate instead writes `097ce9d6` into the CRC field "to make pngcheck green." What will `file` report for the dimensions, and how many bytes differ from the original?

> [!check]- Answer & Why
>
> 1. `00 00 01 f5`. Heights are 4-byte big-endian, and 501 = 0x1f5.
> 2. **20.** The signature takes 0–7, length 8–11, type 12–15, width 16–19, height 20–23 (matches the diagram).
> 3. All three lines (IHDR, IDAT, IEND) show OK, and you did not touch the CRC bytes. They were already correct. The damage was in the field, so you repair the field.
> 4. `file` still reports **500 x 502**, since it never reads the CRC. Observed on the fixture: the walker shows IHDR OK, and `cmp -l` counts **5 differing bytes** from the original (1 height byte and 4 CRC bytes). Both repairs make the parser happy. Only one restores the truth.

---

### Boundary Conditions & Failure Modes

| Failure | Evidence | Move |
| --- | --- | --- |
| **CRC field also damaged (the re-triage trigger)** | On `double.png` the walker shows `stored 70e89b78`. `unaided.py` prints `no match: stop, re-triage`. A 1..65,535 height sweep returns `[]`. | Stop searching. The stored CRC is no longer a trustworthy target. Recompute the CRC from the fields you now believe, patch it, and treat the dimensions as unverified. Validate by parser as in ch05.it01. |
| **Reconstructed other fields wrong** | Your Step-2 check does not reproduce `computed`. | Fix the 5 trailing bytes first. Their legal values are few, so enumerate them, not the heights. |
| **Several candidates match** | Odds are about $N/2^{32}$. Rare, but possible with a 2-D sweep. | Prefer the candidate closest to the stored value or a sane aspect ratio. Use aspect ratio to confirm a match, never to search. |
| **A match is not a solved puzzle** | The writeup reports the CRC-matching 500 × 501 file was still garbled. The author then re-wrapped the pixels at width 497. I did not reproduce that part. | The CRC proves header bytes only. Keep validating the content. |
| **Domain too large** | [Inference] At the measured 0.17 µs per candidate, 2³¹ heights would take about 6 minutes in pure Python. | Do not start that sweep. Hitting the trigger means question the CRC field first. |
| **Wrong fix that goes green** | See Faded Example, item 4. | Patch the field the CRC disagrees with, not the CRC. |
| **Same function, no oracle (ch03.it02)** | A gzip CRC covers the whole uncompressed payload. | No small domain, so no brute force. |

The later layer of this same challenge (two strings, per the writeup base32 over base64) was solved there with CyberChef's Magic mode. Treat Magic as an answer-checker, not understanding. You should be able to name the alphabet and length fingerprint that justifies each decode.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Part A: unassisted (rehearsal fixture)  
> Run `fixture.py`. Without looking at `repair.py`, write a script that:
>
> - reads width, trailing 5 bytes and the stored CRC from the file,
> - tries heights 1 to 4,096 and patches the match,
> - states the candidate count and your predicted runtime **before** running.
>
> Run it on `tampered.png`, then on `double.png`. Say what each result tells you and what you do next. Then log which was faster for you, your loop or reading a tool's documentation, and why.

> [!check]- Answer & Why
>
> 
>
```python
import struct, sys, zlib
b = bytearray(open(sys.argv[1], "rb").read())
w, = struct.unpack(">I", b[16:20]); tail = bytes(b[24:29]); stored, = struct.unpack(">I", b[29:33])
for h in range(1, 4097):
    if zlib.crc32(b"IHDR" + struct.pack(">II", w, h) + tail) == stored:
        b[20:24] = struct.pack(">I", h); open("out.png", "wb").write(b); print("height", h); break
else:
    print("no match: stop, re-triage")
```
>
> Prediction: 4,096 candidates, about a millisecond. Observed on `tampered.png`: `height 501`, all walker lines OK, and `cmp` reports identical to `clean.png`. Observed on `double.png`: `no match: stop, re-triage`.
>
> The same symptom (CRC BAD) has two different causes, and only the oracle tells them apart. A miss means the target itself is damaged, so stop and question the CRC field.
>
> **Hand vs tool.** Your own log is the truth. Expect the loop to win for one field, because it is ten lines and runs in milliseconds, while installing and learning a tool costs more minutes. `pngcheck` is fastest for diagnosis alone. A two-field bruteforcer saves typing, not CPU. The bottleneck is your typing and reading time, not computing time.

> [!question] Part B: transfer to a new case  
> **Killer Queen CTF 2021, "Shes a Killed queen"** (retired; writeup at ctftime.org/writeup/31187). The writeup's `pngcheck` reports invalid image dimensions (0 × 0). The stored CRC is `0x0DB3F6C0` and the trailing five IHDR bytes are `08 06 00 00 00` (8-bit RGBA).
>
> 1. Cap both width and height at 4,000. How many candidates, and what is the false-match risk?
> 2. Write the loop. Predict the full-sweep time from the rate measured above.
> 3. Why can the stored CRC be trusted here although the dimensions were zeroed? What would make you distrust it?

> [!check]- Answer & Why
>
> 1. $4000 \times 4000 =$ **16,000,000 candidates**. The false-match risk is about $1.6\times10^{7}/2^{32} \approx 0.37\%$, so confirm any hit.
> 2. 
>
   ```python
   import struct, zlib, time
   TAIL = bytes.fromhex("0806000000"); TARGET = 0x0DB3F6C0
   t = time.perf_counter()
   for w in range(1, 4001):
       for h in range(1, 4001):
           if zlib.crc32(b"IHDR" + struct.pack(">II", w, h) + TAIL) == TARGET:
               print("match", w, h, f"after {time.perf_counter() - t:.1f} s"); raise SystemExit
   ```
>
>    Observed: `match 1200 675 after 0.9 s`. A full 16,000,000 sweep took 3.4 s in a separate run. Both match the prediction of a few seconds at about 0.2 µs per candidate.
> 3. Only the width and height bytes were zeroed. The CRC bytes were not, and the CRC over 1200 × 675 reproduces `0db3f6c0` exactly. If the stored CRC were also `00000000`, a miss across the whole domain would trigger the re-triage rule. Afterwards, 1200/675 equals 16/9 exactly, a sane video-style ratio. That is a confirmation after the match, never the search method.

---

### Retention Anchors

**Decision triggers**

- IHDR is the only BAD chunk and the CRC bytes look intact: use the stored CRC as target and search the changed field.
- `computed` ≠ `expected` tells you something changed. `expected` (the stored value) is the target you search for.
- No hit up to 65,535: stop and re-triage the CRC field.

**Invariants**

- The CRC covers chunk type plus data (17 bytes for IHDR), not the length.
- Cost is the candidate count times about 0.17 µs. 4,096 candidates take milliseconds, and 16.7 million take seconds.
- A match proves header bytes only. Validate the content separately.

**Error traps**

- Believing a CRC mismatch means unrecoverable.
- Blaming the width because the picture looks skewed.
- Patching the CRC to turn the tool green.
- `printf '\x..'` under dash. Use `xxd -r -p` and check `dd`'s byte count.
- Treating `file` output as proof that the header is sound.
