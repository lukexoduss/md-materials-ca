## The 3-Minute Triage, Version 1: Head, Strings, Entropy, Tail

### Advance Organizer

**Goal.** Given an unknown blob (a file with no trusted label), run four byte-level steps in a fixed order. After each step, write a one-line hypothesis and name the observation that would kill it. You also write the stop-and-retriage trigger *before* you start.

**Prerequisites (one-line refreshers).**

- *Magic numbers (ch01.it01):* fixed leading bytes such as `FF D8 FF` or `89 50 4E 47` name a format, and `file(1)` only guesses from a table of them.
- *Entropy (ch01.it02):* Shannon entropy $H = -\sum_{i=0}^{255} p_i \log_2 p_i$ is bits per byte, 0 to 8. English text is about 4–5 and compressed or encrypted data is near 8.
- *Toolkit (ch00.it05):* `xxd`, `strings -n`, `head -c`, `tail -c` and `dd` are the only tools used here.

**New vocabulary.**

- **Triage:** a quick sort into "what is this, and what do I do next". It is not a full analysis.
- **Hypothesis:** one sentence you could be wrong about.
- **Trailer:** bytes after the point where the format says the file is over.
- **Carve:** copy a byte range into its own file.
- **EOI (End Of Image):** the JPEG marker `FF D9`. Its counterpart `FF D8` is SOI (Start Of Image).

**Applies when** you have a blob and no trustworthy description of it. This unit decodes nothing. Decoding chains start in Chapter 2, and triage tells you whether you need one.

```mermaid
flowchart TD
  A["Write stop trigger, start timer"] --> B["1 head -c 48 | xxd"]
  B --> H1["Hypothesis 1: which format?"]
  H1 --> C["2 strings -n 8"]
  C --> H2["Hypothesis 2: where is readable text?"]
  H2 --> D["3 entropy: whole, head, tail windows"]
  D --> H3["Hypothesis 3: plain, structured or compressed?"]
  H3 --> E["4 tail -c 96 | xxd"]
  E --> H4["Hypothesis 4: does the file end where the format ends?"]
  H4 --> F{"Do two consecutive hypotheses contradict?"}
  F -- yes --> B
  F -- no --> G["Act: carve, decode or repair"]
```

*The contradiction check runs after every hypothesis. It is drawn once to keep the figure readable.*

> [!question] Entry Prediction  
> You run `head -c 48 blob.bin | xxd` and see `ff d8 ff e0 … JFIF`. You then compute whole-file entropy and get **7.946**. Your friend says, "High entropy plus a JPEG header: it's a clean image, we're done."  
> (a) Can those two observations see anything stored *after* the image ends? (b) Which single byte-level step would you add, and where does it look?

> [!check]- Answer & Why  
> (a) No. `head` sees only the first 48 bytes. Entropy is one average over every byte, so a small block of extra bytes barely moves it. (b) Add `tail`. A JPEG parser stops at `FF D9`, so anything after it is ignored by viewers and invisible to "does it open?" tests. That makes the end of the file a natural hiding place. The wrong prediction is "all the interesting content is at the start", and the unit builds the habit that corrects it.

### Conceptual Why + Worked Example

#### Why this order

Each step's output changes how you read the next one.

- **Head before entropy.** The format you named at the head tells you which entropy to *expect*. A JPEG is already compressed, so ≈ 7.9 is normal for it. The same number on a file claiming to be text would be a red flag.
- **Strings before entropy.** Readable passages from `strings` and the entropy value give two independent views of "is this plain or packed".
- **Tail is inside the 3 minutes, not saved for when stuck.** Formats end logically before the file ends. A viewer or parser reads up to the end marker and stops.

This is the layered-encapsulation idea from networking. A header says how long the payload is. If more bytes arrive than that length covers, the receiver ignores the surplus, so anything left there is invisible to the intended reader.

#### The real case: `garden.jpg`

This is **picoCTF 2019, "Glory of the Garden"** (Forensics). It is retired and still listed on picoGym.

- The listing gives a 50-point challenge whose attachment is garden.jpg, solved by running strings and grepping for "pico". [github](https://djm89uk.github.io/picogym_f.html)
- One writeup explains that the flag is not in the visible image. It is raw text appended after the image data, and it was the last line strings printed. [github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/Glory-of-the-Garden)
- The writeups I checked print different flag suffixes, which suggests flags are per-instance. I do not quote one, because you should capture your own. [gitbook](https://ymiir.gitbook.io/nota/2025-stuff/ctf-writeup/picoctf-2019)[github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/Glory-of-the-Garden)
- **[Unverified]:** I could not download `garden.jpg` here (the sandbox has no network), so I have not hashed or run it. Download it from picoGym, run `sha256sum garden.jpg`, and put the hash in your solve log.

**Practice fixture (labelled as such).** The outputs below are real, but they come from a file I built, not from the challenge.

- `base.jpg` is a stock JPEG that ships inside a TeX Live package. Its sha256 is `fb078fc9…7224df`.
- `blob.bin` is `base.jpg` plus one line of text I appended. Its sha256 is `10241f5a…d04bd` and it is 18,088 bytes.
- The appended line is a canary, not a flag.
- Any JPEG you have works; your offsets will differ.

```bash
# Observed on: Ubuntu 24.04.5 (my sandbox; not the pinned Debian/Kali lab image)
# Packages: xxd 2:9.1.0016-1ubuntu7.20, file 1:5.45-3build1, binutils 2.42-4ubuntu2.10 (provides strings), Python 3.12.3
# In your pinned Debian/Kali container run: dpkg -s xxd file binutils   and record YOUR versions.
cat base.jpg trailer.txt > blob.bin
```

### Step-by-step on `blob.bin`

**Step 1: head.** *Trigger:* any unknown blob. *Rejected:* opening it in an image viewer, because a viewer renders what it can parse and hides the rest. Running `file` first is also rejected as the ground truth. It is a signature-table guess, so use it as a cross-check *after* you have read the bytes.

```bash
# Observed on Ubuntu 24.04.5, xxd 2:9.1.0016-1ubuntu7.20
head -c 48 blob.bin | xxd
```

```
00000000: ffd8 ffe0 0010 4a46 4946 0001 0101 0048  ......JFIF.....H
00000010: 0048 0000 fffe 0013 4372 6561 7465 6420  .H......Created 
00000020: 7769 7468 2047 494d 50ff db00 4300 0101  with GIMP...C...
```

`FF D8 FF E0` is the JPEG start. `4a 46 49 46` at offset 6 spells `JFIF`. The cross-check `file blob.bin` printed `JPEG image data, JFIF standard 1.01 … comment: "Created with GIMP" … 280x140`.  
**H1:** "JPEG/JFIF, 280×140." *Abandon if* the bytes after the magic don't fit that format or `file` disagrees on size.

**Step 2: strings.** *Trigger:* you want to know where readable text sits. *Rejected:* jumping straight to `grep` for a flag pattern. That finds only what you already expect. In triage you want the *shape* of the printable text first.

```bash
# Observed on Ubuntu 24.04.5, binutils 2.42-4ubuntu2.10
strings -n 8 blob.bin | head -5; echo ...; strings -n 8 blob.bin | tail -3
```

```
Created with GIMP
"A$%234a
0PHYwb5kP
 uz2<c>P
24L	s]j$i
...
<[M*YHqF
tsMl-sI=
PRACTICE-FIXTURE: appended after EOI, not a challenge flag
```

Compressed data produces accidental printable runs, so lines like `0PHYwb5kP` are noise. Raising the threshold is what keeps the noise manageable. `-n 8` gave **9** lines and `-n 4` gave **245**. `strings` prints in file order, so the last line is the last readable run in the file. That line is a full English sentence, and it is the only readable thing after the header.  
**H2:** "One readable line at the very end, after compressed data." *Abandon if* it is just more noise on closer reading.

### Step 3 and Step 4

**Step 3: entropy.** *Trigger:* you need to know plain, structured or compressed. Audit this script (reading, not writing, is the skill here). `Counter(b).values()` is the 256-slot byte-frequency count from ch01.it02.

```python
# Observed on Python 3.12.3 (stdlib only)
import sys, math
from collections import Counter
def H(b):
    n = len(b); return -sum(c/n*math.log2(c/n) for c in Counter(b).values())
d = open(sys.argv[1], 'rb').read()
print("whole-file  bytes=%d  H=%.3f" % (len(d), H(d)))
for name, s in (("first 4096", d[:4096]), ("last 4096", d[-4096:])):
    print("%-11s bytes=%d  H=%.3f" % (name, len(s), H(s)))
```

```
whole-file  bytes=18088  H=7.946
first 4096  bytes=4096  H=7.829
last 4096   bytes=4096  H=7.870
```

Near 8 everywhere fits compressed data, and H1 said JPEG, so this *agrees* with H1. Note what it cannot do. The last 4,096 bytes contain the 59-byte text, yet H is still 7.870, so entropy is blind to a trailer this small. Also, a window of $n$ bytes can never exceed $\log_2 n$ bits (64 bytes caps at 6.0), so never compare tiny windows to the 0–8 bands.  
**H3:** "Compressed image data throughout; entropy can't see the end." *Abandon if* the first or last window sits far from the rest (for example about 4.5 against 7.9), which would mean a different kind of data.

**Step 4: tail.** *Trigger:* always. *Rejected:* trusting "it opens fine" as proof that the file ends where it should.

```bash
# Observed on Ubuntu 24.04.5, xxd 2:9.1.0016-1ubuntu7.20
tail -c 96 blob.bin | xxd
```

```
00000000: c71c 71c7 1c71 c71c 71c7 1c71 c71c 71c7  ..q..q..q..q..q.
00000010: 1c71 c71c 71c7 1c71 c71c 71c7 1c71 c71c  .q..q..q..q..q..
00000020: 71c7 1cff d950 5241 4354 4943 452d 4649  q....PRACTICE-FI
00000030: 5854 5552 453a 2061 7070 656e 6465 6420  XTURE: appended 
00000040: 6166 7465 7220 454f 492c 206e 6f74 2061  after EOI, not a
00000050: 2063 6861 6c6c 656e 6765 2066 6c61 670a   challenge flag.
```

`ff d9` (EOI) is followed by printable ASCII. **H4:** "The image ends at `FF D9`, and 59 bytes of readable text sit beyond it."

**Hand versus tool.** Locating the boundary by eye took one command. The tool version is below.

```bash
# Observed on Ubuntu 24.04.5, Python 3.12.3
python3 -c "d=open('blob.bin','rb').read(); i=d.rfind(b'\xff\xd9'); print(i, len(d), len(d)-(i+2))"
# my run printed the equivalent: last FF D9 at offset 18027, file length 18088, bytes after EOI: 59
```

**Carve.** Offset 18027 is the `FF`, so the trailer starts at 18029 (zero-indexed).

```bash
# Observed on Ubuntu 24.04.5 (coreutils tail, dd)
tail -c +18030 blob.bin | xxd | head -3     # +N counts from 1, so 18029 + 1
dd if=blob.bin of=carved.out bs=1 skip=18029 status=none; ls -l carved.out; cmp carved.out trailer.txt && echo IDENTICAL
```

```
00000000: 5052 4143 5449 4345 2d46 4958 5455 5245  PRACTICE-FIXTURE
00000010: 3a20 6170 7065 6e64 6564 2061 6674 6572  : appended after
00000020: 2045 4f49 2c20 6e6f 7420 6120 6368 616c   EOI, not a chal
-rw-r--r-- 1 root root 59 Dec  4 06:30 carved.out
IDENTICAL
```

Triage is recursive. Run the head step on the carved piece, and here it shows plain ASCII.

```svg
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 170" role="img" aria-label="Layout of blob.bin and what each triage step can see">
  <title>(svg_diagram) Layout of blob.bin: JPEG data, EOI marker, trailer, and which triage step sees which part (not to scale)</title>
  <rect x="20" y="50" width="440" height="40" fill="none" stroke="currentColor" />
  <text x="240" y="75" text-anchor="middle" font-size="13" fill="currentColor">JPEG data, offsets 0 to 18026</text>
  <rect x="460" y="50" width="50" height="40" fill="none" stroke="currentColor" stroke-width="3" />
  <text x="485" y="75" text-anchor="middle" font-size="12" fill="currentColor">FF D9</text>
  <rect x="510" y="50" width="170" height="40" fill="none" stroke="currentColor" stroke-dasharray="5 3" />
  <text x="595" y="75" text-anchor="middle" font-size="12" fill="currentColor">trailer, 59 bytes</text>
  <text x="20" y="30" font-size="12" fill="currentColor">1 head: first 48 bytes</text>
  <line x1="20" y1="38" x2="70" y2="38" stroke="currentColor" stroke-width="3" />
  <text x="440" y="30" font-size="12" fill="currentColor">4 tail: last 96 bytes</text>
  <line x1="420" y1="38" x2="680" y2="38" stroke="currentColor" stroke-width="3" />
  <text x="20" y="118" font-size="12" fill="currentColor">3 entropy: one average over all 18,088 bytes (the trailer is under 0.4% of it)</text>
  <text x="20" y="138" font-size="12" fill="currentColor">2 strings: scans everything, but lists only printable runs of 8 or more bytes</text>
  <text x="485" y="108" text-anchor="middle" font-size="11" fill="currentColor">offset 18027</text>
</svg>
```

### Faded Example

Same `blob.bin`. You are given two facts: the file is **18,088 bytes** and the last `FF D9` is at **offset 18027** (zero-indexed). Fill in the blanks *without* looking back.

1. The trailer's first byte is at offset ____.
2. The trailer length is ____ bytes.
3. `tail -c +____ blob.bin` prints just the trailer.
4. `dd if=blob.bin of=out bs=1 skip=____` carves it.
5. Write H4 and one observation that would kill it.

> [!question] Fill the blanks, then open the key  
> Commit to your five answers first.

> [!check]- Answer & Why
>
> 1. **18029.** The marker is two bytes (`FF` at 18027, `D9` at 18028), so the next byte is 18029.
> 2. **59.** 18088 − 18029 = 59.
> 3. **18030.** `tail -c +N` counts from **1**, so it needs one more than the zero-indexed offset.
> 4. **18029.** `dd skip` counts from 0 blocks, and with `bs=1` each block is one byte.
> 5. Example: "JPEG ends at `FF D9`; 59 bytes of readable text follow." Abandon if the carved bytes re-triage to something with a magic number (then it is a second container), or if a later `FF D9` turns up beyond offset 18029.
>
> Blanks 3 and 4 are the off-by-one trap: both tools address the same byte with numbers that differ by 1. My run confirmed both carve routes give the same bytes (`cmp` printed `IDENTICAL`).

### Boundary Conditions & Failure Modes

**The failed path, named.** *Wrong hypothesis:* "Entropy 7.946 means this is encrypted. Hunt for a key." The head magic and `file` kill it. A JPEG is already compressed, so ~7.9 is its normal value. *Second wrong hypothesis:* "The image is the whole file, so the payload must be in the pixels." The 59 bytes after `FF D9` kill that. *Time-sink version:* 10 minutes on the head and never looking at the last 64 bytes.

**Two misconceptions refuted.**

- *"The interesting content is at the start."* Here the only readable payload is at the very end.
- *"Triage means trying encodings until one works."* None of the four steps attempts a decode. Each one yields a hypothesis, and the decoding that follows comes afterwards. CyberChef's Magic mode skips the hypotheses and so skips the skill you are building. Whenever you use it, decode the same thing once by hand and once by tool, then state which was faster and why.

| Situation | What breaks | Do this |
| --- | --- | --- |
| Trailer longer than the tail window | `FF D9` is not in the last 96 bytes, so your eyes miss the boundary | Use the `rfind` script instead of the eye |
| Trailer itself contains `FF D9` bytes | `rfind` returns a position inside the trailer | Treat it as a hypothesis and run `xxd` on what follows |
| Magic is not at offset 0 | Head shows no known signature | Check known non-zero offsets (tar's `ustar` is at 257) before declaring "unknown" |
| Text stored with a `00` between letters | Default `strings` shows nothing | Look for the `00` pattern in the `xxd` gutter |
| Tiny entropy windows | Capped at $\log_2 n$ | Use only the whole file or windows of ≥ 4,096 bytes |

**Stop-and-retriage trigger (write it down first).** Restart from `xxd` if the readable `strings` lines account for much of the file but entropy is ≥ 7.5. That contradiction means your format hypothesis is wrong. In this fixture the strings were noise, not readable text, so there is **no** contradiction.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (≤ 10 minutes, week-1 budget)  
> Take any JPEG. Append **300 random bytes** with `head -c 300 /dev/urandom >> test.jpg` (rename the copy first). Run all four steps and write one hypothesis per step. Then locate the trailer start twice, once by eye from `tail -c 96 | xxd` and once with the `rfind` one-liner, and write which was faster and why.

> [!check]- Answer & Why  
> Expect these results from the reasoning, not from a recorded run.
>
> - Head and `file` still say JPEG.
> - `strings -n 8` will most likely show nothing new at the end, since random bytes rarely form 8-character printable runs.
> - Entropy stays near 7.9 and cannot see 300 bytes.
> - **Tail is where it breaks.** 300 random bytes means `FF D9` is *not* in the last 96, so the eye route fails and `rfind` wins. With a trailer under about 90 bytes (the fixture's 59) the eye route is faster, since it is one command and no script.
> - `rfind` should give a trailer of exactly 300 bytes, apart from a small chance (about 0.5%) that the random bytes contain `FF D9` themselves.
>
> The lesson is that the tool wins when the window assumption fails, and by-eye wins when it holds.

> [!question] Transfer (real artifact)  
> **picoCTF 2019 "extensions"** is a retired 2019 Forensics challenge worth 150 points. As I recall it, the attachment is named `flag.txt`, which I have **not** verified. If it is not text, which of the four steps kills "it's a text file" first, and what exact bytes would you expect to see? [github](https://github.com/jon-brandy/CTF-WRITE-UP)

> [!check]- Answer & Why  
> **Step 1** kills it first. A file named `.txt` can hold any bytes, and the extension is only a label. If it is a PNG, `head -c 48 | xxd` shows `89 50 4E 47 0D 0A 1A 0A`. Your written hypothesis would be "PNG, mislabelled", and you would abandon it if the first 8 bytes were anything else. `file` is only the cross-check. This mirrors the "extension vs content" idea from ch01.it01: trust the bytes you read, not the name.

### Retention Anchors

**Decision triggers**

| Trigger | Action |
| --- | --- |
| Unknown blob | `head -c 48 | xxd`, then write H1 |
| Any "it opens fine" claim | Still run `tail -c 96 | xxd` |
| Entropy near 8 | Interpret it using the format from step 1 |
| Printable run at the end | Treat it as a trailer candidate and locate the end marker |
| Two hypotheses contradict | Restart from `xxd` |

**Timebox (novice).** Week 1: head 2 + strings 3 + entropy 3 + tail 2 = 10 minutes. Target: 0:30 + 0:45 + 1:00 + 0:45 = 3 minutes. If any step runs over twice its budget, record what you have and move on.

**Solve-log line:** `blob | sha256 | step | observation | hypothesis | kills-it-if`.

**Invariants**

- File type is a property of the bytes, not the name.
- A format ends where its end marker says. A file can end later.
- `strings` order equals file order.

**Error traps**

- `tail -c +N` is 1-indexed and `dd skip` is 0-indexed.
- Don't trust entropy on tiny windows.
- Don't read a noise line as text.
- Don't use Magic mode in place of a hypothesis.

*Next:* ch02.it01, where hex and percent-encoding appear as printable stand-ins for bytes.
