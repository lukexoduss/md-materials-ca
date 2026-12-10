## Hypothesis Ledger and Timebox Discipline

### Advance Organizer

**Goal.** Before any tool touches a media file, write a row that says what you think is hidden, why you think so, which output would confirm it, and which would refute it. Then fix a time limit and run exactly one probe.

**Prerequisite refresher (ch00.it01).** The Evidence-Safe Forensic Lab keeps the original file read-only and records its sha256 before and after, so any probe can be rerun and the evidence is provably unchanged.

**When it applies.** Every time you hold an unknown image, audio file, or document. It is a habit rather than a tool.

**Four terms to pre-train:**

- **Hypothesis ledger:** a table with one row per guess about where a payload (the hidden data) lives.
- **Falsifier:** a concrete output that would prove the row wrong. "Nothing found" does not count, because it is not a specific output.
- **Timebox:** a time limit you write before running the step. Novice default is 5 minutes per row.
- **Payload plausibility check:** a small test on extracted bytes. Do they start with a known magic signature, are most of them printable text, or do they look like a flag?

> [!question] Entry Prediction  
> Random bytes contain every value 0–255 equally often. Count "printable" as ASCII 32–126 plus tab, line feed, and carriage return. What fraction of random bytes is printable? A teammate extracts bytes from an image and reports "45% printable, so there's text in there." Do you agree?

> [!check]- Answer & Why  
> Printable values number 95 + 3 = 98 out of 256, so $98/256 \approx 0.383$. I measured 0.383 on a 100,000-byte `os.urandom` sample. At 45%, the teammate's bytes are only slightly above what random noise gives, so they are not evidence of text. The fix is not a better feeling about 45%. It is a threshold written before the run, e.g. "confirmed at 0.90 or above, refuted below 0.60." Output means something only when compared with an expectation you set in advance.

### Conceptual Why

A tool prints bytes for whatever parse you give it. A **parse** is a choice of where to start reading and how to group bits. A wrong parse still prints something, and some of it may look like letters by chance. So "the tool printed something" carries no information until you compare it with a prediction you made first.

The ledger forces that prediction. Each row names its confirming artifact and its refuting artifact before you run anything. A step with no stated reason is rejected.

```mermaid
flowchart TD
    A["Write the row: claim, reason, confirm artifact, falsify artifact, timebox"] --> B["Run exactly one probe"]
    B --> C{"Compare output to the thresholds written in A"}
    C -->|"meets confirm"| D["CONFIRMED: record the artifact"]
    C -->|"meets falsify"| E["FALSIFIED: record the artifact"]
    C -->|"between the two"| F["UNRESOLVED: write a sharper row"]
    D --> G["Next row"]
    E --> G
    F --> G
    G --> H{"Two rows in a row without a falsifier, or timebox spent?"}
    H -->|"yes"| I["STOP and re-triage"]
    H -->|"no"| A
```

**Stop and re-triage if** two consecutive ledger rows have no falsifier, or a row's timebox runs out. Re-triage means closing the ledger, rereading the file's basics, and writing new rows. It does not mean running more tools.

**Setup timebox for a novice:** 20 minutes to build the template once. The ledger is a plain table:

| # | Claim | Reason | Confirm if | Falsify if | Box |
| --- | --- | --- | --- | --- | --- |

Two more columns, *Observed* and *Verdict*, get filled after the run.

### Worked Example: Securinets Prequals CTF 2019, "EZ"

**Artifact.** The challenge is retired and publicly archived. It is a Misc/steganography challenge worth 331 points, and its public writeup by m3ssap0 on CTFtime gives the flag format as the SHA-1 hash of a word that was removed from a hidden text. [ctftime](https://ctftime.org/writeup/14078)

**Lab record.** I ran this on Ubuntu 24.04.5 LTS with Python 3.12.3, Pillow 13.0.0, `file` 5.45, and `xxd` 2023-10-25. I did **not** have your pinned Debian/Kali image, so the output is [Unverified] on that image. The logic is pure Python, but pin and record the Pillow version there.

```bash
curl -sSL -o pic.png "https://github.com/m3ssap0/CTF-Writeups/raw/master/Securinets%20Prequals%20CTF%202019/EZ/pic.png"
chmod 444 pic.png && sha256sum pic.png | tee before.sha
file pic.png
xxd pic.png | head -1
```

Observed (curl reported HTTP 200, 1,128,599 bytes):

```
7a39f1ec382d33ea92d8ef5561f7a136a344e802062c5a7b0737a683be6baf71  pic.png
pic.png: PNG image data, 1920 x 1080, 8-bit/color RGB, non-interlaced
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
```

**The ledger, written before any probe ran.** The baseline of 0.383 comes from the entry prediction. The confirm threshold is 0.90 and the falsify threshold is below 0.60. Anything in between is "unresolved".

| # | Claim | Reason (stated first) | Confirm if | Falsify if | Box |
| --- | --- | --- | --- | --- | --- |
| H1 | It is a real 1920×1080 RGB image | Images are pixel grids; need the grid size before any pixel work | Magic bytes `89 50 4E 47` | Any other signature | 2 min |
| H2 | Red channel's lowest bit alone carries text | One channel is the smallest thing to try | printable ≥ 0.90 over first 200 bytes | printable < 0.60 | 5 min |
| H3 | Lowest bit of R,G,B (interleaved per pixel) carries text, packed **LSB-first** | Changing bit 0 moves a value by at most 1 of 255 ($\approx 0.4\%$), so it is invisible; packing order is unknown | printable ≥ 0.90 | printable < 0.60 | 5 min |
| H4 | Same bits, packed **MSB-first** | Companion row to H3, since the two differ only in packing | printable ≥ 0.90 | printable < 0.60 | 5 min |

**The probe.** This is Python to audit, not to write. `k` is the bit number counted from the least significant bit, so `k=0` is the lowest bit. The `>> k` and `& 1` are the shift-and-mask from earlier units.

```python
# probe.py  PATH  CHANNELS  K  ORDER      e.g.  python3 probe.py pic.png RGB 0 msb
import sys, re, warnings
warnings.filterwarnings("ignore")          # Pillow 13 warns that getdata() is deprecated
from PIL import Image

path, chans, k, order = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
idx = ["RGB".index(c) for c in chans]      # which channels, in which order, per pixel
img = Image.open(path).convert("RGB")
bits = []
for px in list(img.getdata())[:20000]:     # row-major: left->right, top->bottom
    for i in idx:
        bits.append((px[i] >> k) & 1)      # shift right by k, mask with 1: bit k of this byte

data = bytearray()
for j in range(0, len(bits) - 7, 8):
    group = bits[j:j+8] if order == "msb" else bits[j:j+8][::-1]
    v = 0
    for b in group: v = (v << 1) | b
    data.append(v)

head = bytes(data[:200])
printable = sum(1 for c in head if 32 <= c < 127 or c in (9, 10, 13)) / len(head)
magics = {b"\x89PNG": "png", b"PK\x03\x04": "zip", b"\x1f\x8b": "gzip", b"%PDF": "pdf", b"RIFF": "wav/riff"}
magic = next((n for m, n in magics.items() if head.startswith(m)), "none")
flag = bool(re.search(rb"[A-Za-z0-9_]{2,}\{[^}]{3,}\}", bytes(data[:2000])))
print(f"{chans} k={k} {order}: printable={printable:.3f} magic={magic} flag_shape={flag} first8={head[:8]!r}")
```

The three checks at the end are the plausibility check: magic bytes, printable ratio, flag shape. Each probe ran in about 0.3–0.4 seconds, so the timebox covers your thinking and writing, not the computer.

```bash
python3 probe.py pic.png R   0 msb    # H2
python3 probe.py pic.png RGB 0 lsb    # H3
python3 probe.py pic.png RGB 0 msb    # H4
sha256sum -c before.sha
```

Observed:

```
R k=0 msb: printable=0.475 magic=none flag_shape=False first8=b'\x0cTO!\x166Bc'
RGB k=0 lsb: printable=0.315 magic=none flag_shape=False first8=b'\xb4\xb4\xca*\x82J*\xb4'
RGB k=0 msb: printable=1.000 magic=none flag_shape=False first8=b'--START-'
pic.png: OK
```

| # | What the output says | Verdict |
| --- | --- | --- |
| H1 | PNG signature and `file` line match | **Confirmed** |
| H2 | 0.475 is below the 0.60 falsify line. Bytes 0 and 5 are control characters (`\x0c`, `\x16`) | **Falsified** |
| H3 | 0.315 is below 0.60, and the bytes look like noise | **Falsified** |
| H4 | 1.000 over 200 bytes, and the first bytes spell `--START-` | **Confirmed** |

**The wrong hypothesis and what kills it.** H2 is the failed path. The probe printed `T`, `O`, and `!`, and 0.475 is above the 0.383 random baseline, which is exactly the "something is there" feeling. It is killed by the threshold written beforehand, plus two control bytes in the first eight. This corrects the misconception that any tool output is evidence.

**Finishing.** The full payload runs from `--START--` to `--END--`, 1,559 bytes in my extraction. That needs about 4,158 pixels, roughly the top 2.2 rows of the image (arithmetic from the bit count). The writeup says a word in the extracted text was deleted, and that the missing word is "memorandum-book", whose SHA-1 hash forms the flag. I computed `sha1("memorandum-book")` and got `b47f0d2a8866a75696f94a515d0cdf54c7ea3174`, which matches the hash the writeup publishes. I did not independently check the source passage or the CTF's acceptance of the flag. [ctftime](https://ctftime.org/writeup/14078)

**Numbering caution [Unverified].** The writeup used the third-party tool SHIT with "bit 7". My plane is `k=0`, the lowest bit. I could not retrieve that tool's source to check whether it numbers from the other end, so do not assume the two numbers agree. [ctftime](https://ctftime.org/writeup/14078)

### Faded Example

Rows H5 and H6 were also run on the same file. Fill in the missing cells before opening the answer.

| # | Claim | Reason | Confirm if | Falsify if | Box |
| --- | --- | --- | --- | --- | --- |
| H5 | Bit `k=1` of R,G,B interleaved, MSB-first, carries text | the next-lowest bit is almost as invisible | ? | ? | 5 min |

Observed: `RGB k=1 msb: printable=0.100 ... first8=b'\xed\xfe\xff\xff\xff\xff\xff\xfe'`

Write the two thresholds and the verdict. One observation in the output says something different from "random noise". What is it?

> [!question] Faded step  
> Fill in *Confirm if*, *Falsify if*, and the verdict for H5. Then say what 0.100 tells you that 0.383 would not.

> [!check]- Answer & Why  
> Reuse the same thresholds as H2–H4: confirm at 0.90 or above, falsify below 0.60. The result of 0.100 is **falsified**. The ledger rule is that thresholds come from the prediction, not from the result you hope for. Note that 0.100 is well below the random baseline of 0.383, and the bytes are mostly `0xff` and `0xfe`. That means the bits are far from random: neighbouring pixels agree, as in a smooth image. It is not text, but it is a real observation about the image. The falsifier killed the row without hiding that.

### Boundary Conditions & Failure Modes

- **A row with no falsifier.** "Something is hidden. Confirm if a tool finds something." Nothing can refute it, so it can never be closed. Two of these in a row means stop and re-triage.
- **The threshold set after seeing the output.** If you pick 0.45 after seeing 0.475, the ledger records your guess, not a test.
- **The unresolved band.** A score between your two lines is neither a win nor a loss. Write a sharper row (a different channel or packing) rather than rounding up.
- **Wrong test for the payload type.** Printable ratio suits text. A compressed or encrypted payload is not printable, so its confirming artifact must be a magic signature instead. Note that here `flag_shape=False` and `magic=none` on a confirmed payload, so one passing check plus reading the bytes is enough.
- **Compute is not the bottleneck.** If you are fast at running probes, the discipline is in the writing, not the typing.

### Exit Check (Unassisted Problem & Transfer)

**A. Unassisted.** A teammate's ledger says:

| # | Claim | Confirm if | Falsify if |
| --- | --- | --- | --- |
| 1 | The file has hidden data | a tool reports something | (blank) |
| 2 | It is in the colours | extracted bytes look interesting | (blank) |

What do you do? Rewrite row 2 so it can be falsified, using the thresholds from this unit.

> [!question] Unassisted problem  
> Decide what to do, then rewrite row 2 with a confirm artifact, a falsify artifact, and a timebox.

> [!check]- Answer & Why  
> Two consecutive rows lack a falsifier, so stop and re-triage before running anything. A rewrite: "Claim: bit `k=0` of R,G,B interleaved, MSB-first, carries text. Confirm if printable ≥ 0.90 over the first 200 bytes. Falsify if printable < 0.60. Box: 5 min." The rewrite works because both outcomes are numbers fixed before the run, and the claim names the exact parse (channels, bit, packing, order).

**B. Transfer (design only, no output claimed).** You receive a 44.1 kHz WAV with no other information. Write the pre-run columns of one ledger row for "text is drawn in the spectrogram."

> [!question] Novel case  
> Fill in claim, reason, confirm artifact, falsify artifact, and timebox for that row.

> [!check]- Answer & Why  
> Reason: a spectrogram shows frequency against time with brightness as energy, so drawn text would appear as bright shapes. At 44,100 samples per second the highest representable frequency is half the rate, 22,050 Hz, so the shapes must sit below that ceiling. Confirm if letter-like bright shapes are readable in the 0–22,050 Hz band. Falsify if energy is spread uniformly across time and frequency with no coherent shapes. Box: 5 min. The row carries the same structure as the image case: a named claim, a reason from established concepts, and two artifacts fixed before running.

### Retention Anchors

**Decision triggers**

- About to run a tool? Write the row first.
- Output in the unresolved band? Write a sharper row, not a rounder number.
- Two rows without a falsifier, or a timebox spent? Stop and re-triage.

**Invariants**

- Every row has a claim, a reason, a confirm artifact, a falsify artifact, and a timebox, all written before the run.
- Thresholds come from a baseline (here 0.383 for random bytes), never from the result.
- Evidence stays read-only, and the sha256 is rechecked afterward.

**Error traps**

- "The tool printed letters, so we have text." Compare it against the threshold.
- "More tools is more thorough." Eight rows with no falsifiers teach you less than three with them.
- Treating one failed parse as proof the payload is absent. H2 and H3 failed and H4 succeeded on the same bit plane.

**Next unit (ch01.it01):** once you have many valid rows, which one should you run first?
