## Entropy and Observed-vs-Expected Counting

### Advance Organizer

**Where you are.** You can already read a hexdump, identify a file by its magic bytes (CTF01), and unwrap nested gzip/zip layers. What you cannot yet do is look at a 35 KB or 3 MB file and say anything about its *contents* without reading it byte by byte. A hexdump of the 35,149-byte sample below is about 2,197 rows of 16 bytes. Nobody reads that in a competition.

**The problem this unit solves.** You need one cheap measurement, taking seconds, that needs no knowledge of the file format and tells you which family of explanations to chase first. That measurement is **byte-frequency counting**, summarized as **Shannon entropy**.

**Jargon, pre-trained:**

- **Byte value**: a number 0–255, so there are 256 possible values.
- **Histogram**: for each of the 256 values, a tally of how many times it appears in the file.
- **Entropy (bits per byte)**: one number, 0 to 8, saying how evenly spread the tallies are. 0 means one value repeated forever. 8 means all 256 values are equally common.

**Rule for this whole course.** No tool runs without a written reason line:

```text
REASON:    what I do not know yet
PREDICT:   what I expect to see, as a number or ordering
FALSIFIER: the observation that would prove my call wrong
```

**Timebox: 20 minutes** for a novice, including the prediction. **Stop and re-triage if** your predicted ordering below is wrong. A wrong ordering means your model of compression is the problem, not the tool, so go back to "Concrete-to-Abstract Model" before running anything else.

> [!question] Entry Prediction  
> Take one plain English text file (about 35 KB), a zip archive of that same file, a PNG image, and 32 KB straight from `/dev/urandom`. **Before reading further**, write down two things:
>
> 1. Rank the four from lowest to highest entropy, with a guess of the bits-per-byte for each (the scale is 0 to 8).
> 2. Which pair do you think entropy will have the *hardest* time telling apart?
>
> > [!check]- Answer & Why  
> > Expected ordering: text far below the other three, then zip and PNG near the top, with random at or just above them. Plain text uses few byte values (letters, space, newline), and a handful dominate, so the histogram is lopsided and entropy is low (about 4.6 observed below). A compressor's job is to squeeze out exactly that lopsidedness, so its output has a flat histogram, which is the same flat histogram random bytes have. The hardest pair is therefore **compressed vs random**, not text vs anything. If you ranked the zip *below* the text, you were likely thinking "zip is a container, so it keeps the text's patterns". That is the model of compression to repair.

### Concrete-to-Abstract Model

**Concrete: counting by hand.** Take four-byte inputs.

| Input | Counts | Most common share | Entropy |
| --- | --- | --- | --- |
| `aaaa` | a:4 | 100% | 0 bits |
| `abab` | a:2, b:2 | 50% each | 1 bit |
| 256 distinct bytes once each | every value: 1 | 1/256 each | 8 bits |

**Representational: the formula.** Let $n$ be the file length and $c_v$ the count of byte value $v$. Then

$$
p_v = \frac{c_v}{n}, \qquad H = -\sum_{v=0}^{255} p_v \log_2 p_v
$$

Values with $c_v = 0$ contribute nothing. Check the table: for `abab`, $H = -(0.5\cdot(-1) + 0.5\cdot(-1)) = 1$. For the flat case, $p_v = 1/256$ gives $H = 8$, the maximum for bytes.

**Observed-vs-expected counting.** If a file were perfectly flat, every value would appear $n/256$ times. That is the **expected count**. The **observed count** is what you tally. Entropy is a compact way of saying how far observed strays from expected. Large gaps (some values hundreds of times over expectation, others at zero) mean low entropy. Small gaps mean near 8.

**Abstract invariant.** Compression removes the gaps between observed and expected counts, because those gaps are the redundancy a compressor exploits. Therefore:

> *Output that has been compressed well looks flat, whatever it was before.*

This is why entropy can say "something compressed or random-like is here" but not "what kind".

### The Instrument

Everything below was run in the authoring sandbox. Treat the numbers as observations from this environment, with the caveats stated in the next block.

```text
Environment (observed, not Debian/Kali):
  Ubuntu 24.04.5 LTS container
  python3 3.12.3-0ubuntu2.1   zip 3.0-13ubuntu0.2   base-files 13ubuntu10.5
```

**Honest status.** The brief's pinned Debian/Kali image was not available where this unit was authored. The script uses only the Python standard library. [Unverified] on Kali, expect identical numbers for `text.txt`, and possibly third-decimal differences for `text.zip`/`text.txt.gz` if the zip or zlib build differs. `rand.bin` differs on every run by design.

```python
# entropy.py  -- stdlib only
import sys, math
from collections import Counter

def entropy(data):
    n = len(data)
    counts = Counter(data)                      # byte value -> how many times it appears
    return -sum((c/n) * math.log2(c/n) for c in counts.values())

path = sys.argv[1]
start = int(sys.argv[2]) if len(sys.argv) > 2 else 0
end   = int(sys.argv[3]) if len(sys.argv) > 3 else None
data = open(path, "rb").read()[start:end]
n = len(data)
counts = Counter(data)
print(f"{path} bytes={n} distinct_values={len(counts)} "
      f"expected_per_value_if_uniform={n/256:.1f} "
      f"min_seen={min(counts.values())} max_seen={max(counts.values())} "
      f"entropy={entropy(data):.4f} bits/byte")
```

**Reading it (audit level).** `Counter(data)` builds the histogram. The `entropy` function applies the formula above. The `start`/`end` arguments slice the file by **byte offset**, the same offsets you used reading headers in ch00.it03. The printed `expected_per_value_if_uniform` is $n/256$. Note that `min_seen` is the minimum over values that *appear*, so absent values are not counted in it.

### Worked Example: Four Artifacts, Six Numbers

**Samples.** Public, reproducible files only:

- `text.txt`: `/usr/share/common-licenses/GPL-3`, shipped by the `base-files` package (the GNU General Public License v3 text). `sha256 = 3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986`.
- `text.zip` and `text.txt.gz`: `zip -q -9 text.zip text.txt` and `gzip -k -9 text.txt`.
- `rand.bin`: `head -c 32768 /dev/urandom > rand.bin`.
- `grad.png`: a PNG built with the standard library only (script below).
- `icon.png`: a 512×512 icon that happened to exist in this sandbox (`libreoffice-base.png`). It is **container-specific and optional**; skip it if you lack it.

```python
# make_grad.py -- exact code that produced grad.png (stdlib only)
import zlib, struct, random
random.seed(7)
W=H=256
raw=b''.join(b'\x00'+bytes(((x+random.randint(0,15))&255, (y+random.randint(0,15))&255, ((x+y)//2+random.randint(0,15))&255)[i] for x in range(W) for i in range(3)) for y in range(H))
def ch(t,d): 
    c=struct.pack('>I',len(d))+t+d
    return c+struct.pack('>I',zlib.crc32(t+d)&0xffffffff)
png=b'\x89PNG\r\n\x1a\n'+ch(b'IHDR',struct.pack('>IIBBBBB',W,H,8,2,0,0,0))+ch(b'IDAT',zlib.compress(raw,9))+ch(b'IEND',b'')
open('grad.png','wb').write(png)
```

`grad.png` observed `sha256 = 7a1a4f61bb90ed0a0c215bc64d87d03e9615d8125224a54c98cb1f4cbbe37ca2`. The PNG's pixel data is stored compressed by the same deflate method as gzip and zip, which matters in a moment. This script is only a way to get a PNG without downloading one; you do not need to understand its internals yet.

**Reason line for the run.**

```text
REASON:    I have four files and no idea what is inside the compressed ones; I need a format-independent split.
PREDICT:   text ~4-5; zip and PNG ~7.9+; random ~8.0
FALSIFIER: zip or PNG landing near text's number means my compression model is wrong.
```

**Observed (Ubuntu 24.04.5 / Python 3.12.3):**

```text
text.txt     bytes=35149   distinct=76   expected=137.3  min_seen=1    max_seen=5835  entropy=4.5733
text.txt.gz  bytes=12133   distinct=256  expected=47.4   min_seen=30   max_seen=68    entropy=7.9811
text.zip     bytes=12272   distinct=256  expected=47.9   min_seen=31   max_seen=97    entropy=7.9791
icon.png     bytes=22285   distinct=256  expected=87.1   min_seen=25   max_seen=1621  entropy=7.3285
grad.png     bytes=182541  distinct=256  expected=713.1  min_seen=581  max_seen=856   entropy=7.9971
rand.bin     bytes=32768   distinct=256  expected=128.0  min_seen=104  max_seen=154   entropy=7.9957
```

**Reading the evidence, step by step.**

1. `text.txt`: only 76 of 256 values appear, so 180 values have observed count 0 against an expected 137.3. The top value (byte 32, the space character) appears 5835 times, about 42.5× its expected count. Both gaps lower entropy to 4.5733.
2. `text.zip` and `text.txt.gz`: all 256 values appear and the biggest count is about 1.4–2× expected. Same 35,149 bytes of text underneath, yet entropy rose from 4.57 to about 7.98. The compressor consumed the lopsidedness.
3. `grad.png` and `rand.bin`: 7.9971 vs 7.9957. By this measurement alone they are indistinguishable.
4. `icon.png` at 7.3285 breaks the "compressed means about 8" shortcut. Byte `0x00` accounts for 1621 of 22285 bytes (about 7.3%), far above its expected 87.1. The cause is not established here. [Inference] the encoder left redundancy in the pixel data, or other content sits in the file. The lesson stands without the cause: **a PNG's number is a range, not a constant**.

**Decision and rejected alternatives.**

| Option | Why rejected here |
| --- | --- |
| Read the hexdump | About 2,197 rows for the 35 KB text file, and the information is in the *distribution*, which eyes cannot tally. |
| Pick a tool by file name or hunch | No stated reason, so no way to know what the result excludes. |
| Entropy first | Seconds to run, no format knowledge needed, splits the world into structured vs flat. |

**Stop and re-triage if:** the zip or gz lands below about 6, or text above about 6. Either means the file is not what you assumed, so re-identify it by magic bytes (CTF01) before continuing.

### Worked -> Faded Practice + Misconception Repair

**Wrong hypothesis (named and killed).**

> *"This file has entropy 7.98, so it is an encrypted payload."*

**Evidence that kills it.** `text.zip` scored 7.9791 and is plainly not encrypted. `file text.zip` reports `Zip archive data, at least v2.0 to extract, compression method=deflate`, and `unzip -p text.zip` prints the license text starting with `GNU GENERAL PUBLIC LICENSE`; piping it through the script gives 35149 bytes at 4.5733, identical to the original. High entropy is what the PNG pixel data and ZIP data are *supposed* to look like. The hypothesis fails because entropy cannot distinguish "compressed" from "encrypted".

**What entropy *can* license.** High entropy rules out plain readable content at that location. It does not name the cause. The residual question ("compressed, random, or encrypted?") is answered by format identification and unwrapping from CTF01, not by a second entropy run.

**Setting a threshold, with its limit.** From the six observations, a working convention: on a sample of at least 4 KiB, **≥ 7.9 means "compressed or random-like"**, and **≤ 6 means "structured or plain"**. The gap between 6 and 7.9 means "mixed or lightly compressed; make no call yet". This is [Inference] drawn from six observations, not a universal law.

**Sample size is a boundary.** Entropy of the first $m$ bytes of the *same* random file (`rand.bin`):

| Slice length | Entropy | Largest possible |
| --- | --- | --- |
| 64 | 5.6639 | 6.0 ($\log_2 64$) |
| 256 | 7.1480 | 8.0 |
| 1024 | 7.8306 | 8.0 |
| 4096 | 7.9600 | 8.0 |

A slice of $m$ bytes cannot exceed $\log_2 m$, and small samples sag below 8 even when the data is random.

```mermaid
flowchart TD
  A["Run entropy on a slice of 4 KiB or more"] --> B{"Bits per byte?"}
  B -->|"6 or below"| C["Structured or plain content: read it, count repeated values"]
  B -->|"between 6 and 7.9"| D["Mixed or lightly compressed: no call yet"]
  B -->|"7.9 or above"| E["Compressed or random-like"]
  E --> F["Cannot separate compressed from encrypted by entropy"]
  F --> G["Next: magic bytes and unwrapping from CTF01"]
```

**Second misconception: entropy belongs to the whole file.** It belongs to *the bytes you hand the script*. `mix.bin` is `text.txt` followed by 8192 bytes of `rand.bin` (43,341 bytes):

```text
mix.bin  0 .. 43341   entropy=5.7249     <- whole file
mix.bin  0 .. 35149   entropy=4.5733     <- text region
mix.bin  35149 ..     entropy=7.9799     <- random tail
```

The whole-file 5.7249 sits in the gray zone and describes *neither* region. The same effect appears in `icon.png`: its first 64 bytes (PNG magic and header, the offset-0 structure from ch00.it03) score 4.8116 while the whole file scores 7.3285. That 64-byte figure is also capped at 6.0, so it is only a hint here.

**Faded step 1.**

> [!question]  
> You run the script on the first 256 bytes of an unknown file and get 7.15. Using the threshold above, what do you write in your notes, and what do you run next?
>
> > [!check]- Answer & Why  
> > Write "no call": a 256-byte slice has too little data, and the same random file scored 7.1480 at this size. Next, re-run on a slice of at least 4096 bytes (`python3 entropy.py FILE 0 4096`) before applying the 7.9 / 6 threshold. The failure mode is declaring "mostly random" because 7.15 sits "under 7.9" when the cause is sample size.

**Faded step 2.**

> [!question]  
> A file's whole-file entropy is 5.72. Give two different internal layouts that could produce that number, and the single next measurement that tells them apart.
>
> > [!check]- Answer & Why  
> > Layout 1: part plain, part compressed (like `mix.bin`: text then random bytes). Layout 2: everything uniformly "middling", such as lightly compressed data or text with a very uneven alphabet. The next measurement is entropy on separate slices by byte offset (for instance the first and second halves). A split into very different values supports layout 1, and two equal halves supports layout 2. One number cannot distinguish them.

### Exit Check (Production & Transfer)

> [!question]  
> **Part A (causal).** Explain in two or three sentences why a zip of a 4.57-bits-per-byte text file has entropy near 7.98, using the words *observed count* and *expected count*.
>
> **Part B (transfer).** A teammate hands you `notes.dat` (6 KB, unknown type) and says: "Whole-file entropy is 7.99, so it's encrypted; we need a key." Write the reason line you would use for your next step and name one observation that would falsify "this is a compressed container".
>
> > [!check]- Answer & Why  
> > **Part A.** Text has observed counts far from expected (180 values at zero, the space character at about 42.5× expected). Deflate compression exploits exactly those gaps, so its output has observed counts close to the expected $n/256$ for every value. Flat counts mean entropy near 8, no matter how lopsided the input was.
> >
> > **Part B.** One acceptable reason line: `REASON: entropy cannot tell compressed from encrypted; I need the format. PREDICT: magic bytes or a successful unwrap identifies a container. FALSIFIER: no recognizable magic bytes and every CTF01 unwrap attempt fails.` What kills "compressed container" is that falsifier. Even then the data is only *unexplained high-entropy data*, not proven encrypted. At 6 KB the sample is above 4 KiB, so the 7.99 itself is trustworthy. Skipping straight to "find the key" replaces an inference with a hope.
> >
> > **Timebox check.** If this took you more than 20 minutes in total, or your Entry Prediction ordering was wrong, re-read "Concrete-to-Abstract Model" before moving on.

### Retention Anchors

**Core primitives**

- Byte-frequency histogram: 256 tallies, one per byte value.
- Expected count under a flat file: $n/256$. Observed count: your tally.
- $H = -\sum p_v\log_2 p_v$ with $p_v = c_v/n$, range 0–8 bits per byte.
- Working threshold (a convention): on at least 4 KiB, ≥ 7.9 = compressed or random-like, ≤ 6 = structured, between = no call.

**Causal edges**

- Redundancy (lopsided counts) → low entropy.
- Compression removes redundancy → flat counts → entropy near 8, so compressed data looks like random data.
- Sample size caps the number: at most $\log_2 m$ for $m$ bytes, and small samples sag.

**Boundary conditions**

- High entropy cannot separate compressed from encrypted. Do not call "encrypted" from this number alone.
- Entropy belongs to the slice you measured, not the file as a whole.
- A PNG may sit anywhere from about 7.3 to about 8 (observed 7.3285 and 7.9971).
- Observations here come from one Ubuntu 24.04.5 sandbox, not Debian/Kali. Re-run and record your own numbers in your transcript.

**Next:** ch00.it05, Frequency Intuition.
