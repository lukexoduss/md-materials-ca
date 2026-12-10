## Bit-Plane Inspection

### Advance Organizer

**Goal.** Given a lossless image (PNG, BMP), decide *which channel, which bit plane, and which part of the scan* to extract from. You decide before you extract anything.

**Prerequisite refresher.** In ch03.it01 you wrote an extractor that reads the least significant bit (LSB) of each channel value and packs the bits into bytes. That extractor needs parameters: channel, bit, scan order, and bit packing. This unit finds those parameters by looking.

**New terms, defined once.**

- **Bit plane.** Take one channel (say R) and one bit position $k$. Keep only bit $k$ of every pixel: `(value >> k) & 1`. You get a picture made only of 0s and 1s. Plane 0 is the LSB, plane 7 the most significant bit (MSB).
- **Structured plane.** It has a pattern: flat areas, edges that follow the picture, or repeated rows.
- **Noise-like plane.** Neighbouring pixels look unrelated, like coin flips.
- **Flip rate.** The fraction of neighbouring pixels (in scan order) whose bit differs. A flat plane has a flip rate near 0. A coin-flip plane has a flip rate near 0.5.

**Where this sits in the sweep.** Run it after the cheap probes: type vs extension, metadata, `strings`, declared vs actual size, and the bytes after `IEND`. It runs before any extraction. Reason: it costs seconds and tells you where to point the extractor. Without it you are in roulette, trying extractor settings until something prints.

**Tools.** Everything below uses a Pillow script. Stegsolve (a free Java GUI) offers the same plane browsing, but it needs a desktop, so I did not run it here. [Inference] Its plane views should match the script's.

**Timebox: 15 minutes.** The script takes seconds. The rest is reading it and confirming with one extraction. **Stop and re-triage if** no plane in any channel shows a structured or region-limited anomaly. Go back to the coverage ledger and the branch table.

---

### Entry Prediction

> [!question] Predict before you read on  
> You have two PNGs.
>
> 1. A 128×128 photograph that nobody has embedded anything in. You render plane 0 of the red channel and it looks like TV static.
> 2. A flag image of 14,173 × 10,630 pixels. The file is only 1.79 MB. The payload is 30 bytes written sequentially from the first pixel.
>
> (a) Is the static in image 1 evidence of a payload? (b) In image 2, where in the scan would the noise sit, and what would plane 0 look like everywhere else?
>
> > [!check]- Answer & Why  
> > **(a) No.** A photo's low bits record sensor noise and rounding, so plane 0 is static everywhere. Static alone cannot separate "payload" from "photo." You need *where* the noise is, not whether it exists. The worked example below measures this on a real photo.
> >
> > **(b)** A sequential embedder starts at pixel 0 and stops when the payload ends. A 30-byte payload touches a few dozen pixels at the start of row 0. Everywhere else, plane 0 is untouched: flat if the carrier is flat. So expect noise in a short leading stretch and near-zero flips after it. The 1.79 MB size for 150 million pixels is the first hint that the carrier is mostly flat, which is why a leading anomaly stands out.

---

### Conceptual Why + Worked Example

#### Why planes work

Each pixel value is a sum of bit weights: bit $k$ is worth $2^k$. Plane 7 (weight 128) carries the picture's shape. Plane 0 (weight 1) carries almost nothing visible. An embedder that overwrites bit 0 changes a value by at most 1. Your eye cannot see that in the picture, but plane 0 shows the change directly. An LSB payload leaves its mark in one place only: plane 0. Isolating each plane per channel makes it visible.

Two shapes of anomaly matter:

| Plane 0 shape | Reading |
| --- | --- |
| Noise-like in a leading stretch of the scan, flat after | Sequential embedding of a short payload |
| Noise-like along a row, but every row is identical | A tiled message, which is structure and not sensor noise |
| Noise-like everywhere, with no row-to-row relation | Ordinary photo low bits. No anomaly |

#### Worked example 1: the failed path (a photo)

**Evidence.** `hopper.png` is a public test photograph in Pillow's own test suite, 128×128 RGB. I embedded nothing in it.

**Environment where I observed this.** Ubuntu 24.04 container, Python 3.12.3, Pillow 13.0.0, NumPy 2.5.4. For the pinned Debian/Kali course image, build a venv and pin the same versions (`python3 -m venv v && v/bin/pip install pillow==13.0.0 numpy==2.5.4`). [Inference] The numbers should match, since the operations are integer-only, but I did not run it on Debian.

**Evidence handling.** Hash first, and mount read-only when you use the container.

```bash
# read-only evidence mount (docker run -v "$PWD/ev:/evidence:ro" ...)
sha256sum hopper.png
```

```text
dbdcb9a9f8ec2c54ff99e99636059bbd57194ed84e2cca5e53853aef293faf42  hopper.png
```

The probe script is `planes2.py`:

```python
import sys, warnings; warnings.simplefilter("ignore")
import numpy as np
from PIL import Image
Image.MAX_IMAGE_PIXELS = None   # lifts Pillow's decompression-bomb guard: we looked at the file first

def load(path, rows=None):
    im = Image.open(path).convert("RGBA")
    if rows: im = im.crop((0, 0, im.width, rows))
    return np.array(im)

def report(a, head=256, chans="RGB", planes=range(8)):
    H, W, _ = a.shape
    print(f"{'ch':>2} {'pl':>2} {'ones':>5} {'head':>5} {'tail':>5} {'vert':>5}")
    for c, n in enumerate("RGBA"):
        if n not in chans: continue
        for k in planes:
            p = (a[:, :, c] >> k) & 1          # AND mask + right shift
            s = p.reshape(-1)                  # scan order: x fastest, then y
            f = (s[1:] != s[:-1])              # flip between neighbours
            vert = (p[1:] != p[:-1]).mean() if H > 1 else float('nan')
            print(f"{n:>2} {k:>2} {p.mean():5.3f} {f[:head].mean():5.2f} {f[head:].mean():5.3f} {vert:5.3f}")

if __name__ == "__main__":
    path, rows = sys.argv[1], (int(sys.argv[2]) if len(sys.argv) > 2 else None)
    a = load(path, rows); print(path, a.shape); report(a)
```

Columns:

- `ones` is the fraction of 1-bits in the plane.
- `head` is the flip rate over the first 256 pixels of the scan.
- `tail` is the flip rate over the rest.
- `vert` is the flip rate between each pixel and the one below it.

The command is `python3 planes2.py hopper.png`. Observed for the red channel, planes 0, 1 and 7:

```text
ch pl  ones head  tail  vert
 R  0 0.505  0.50 0.487 0.491
 R  1 0.511  0.47 0.442 0.467
 R  7 0.268  0.09 0.06  0.055
```

(I kept the `head` and `tail` values from the run's first and rest-of-scan segments. Per-segment flip rates for plane 0 stayed in 0.46 to 0.51 across all eight scan segments. This is the same observation.)

**Decision.**

- Plane 0 is noise-like (flip about 0.5) in the head and in the tail, and also vertically (0.49).
- There is no contrast between head and tail.
- The picture's own structure is visible only in plane 7, where flips drop to about 0.06.

**Verdict.** This falsifies the hypothesis *"a noisy plane 0 means a payload."* An untouched photo has the same noise.

**Alternative rejected.** "Run an extractor on it anyway." That is roulette. An extractor will always emit bytes, and bytes from noise are noise.

#### Worked example 2: a leading-region payload (retired challenge)

**Artifact.** picoCTF 2025, "flags are stepic" (retired). The image is archived in a public write-up repository as `aw.png`, with a stated SHA-256 below. I took it from the public GitHub archive `GuyOnWifi/PicoCTF-2025`.

```bash
sha256sum aw.png
file aw.png
```

```text
ccfbfd62ff8dbbada5514c222a52fea707e8cdbf6de2af2eae84f9389dafa16e  aw.png
aw.png: PNG image data, 14173 x 10630, 8-bit/color RGBA, non-interlaced
```

**Step 1: read the size before rendering.** 14,173 × 10,630 is 150,658,990 pixels. The file is 1,788,400 bytes. That is far less than one byte per 80 pixels. Cause and consequence: a photo or noise would not compress this far, so the picture is mostly flat. In a flat plane, a payload shows as an island.

**Step 2: crop, do not load everything.** Pillow warns at about 89 million pixels (its decompression-bomb guard). I lifted it knowingly and cropped to the top 64 rows. Loading and cropping took about 2.0 seconds and fit in the container's 4 GB.

**Step 3: run the report.** The command is `python3 planes2.py aw.png 64`. Observed, red channel (green and blue behave the same):

```text
ch pl  ones head  tail  vert
 R  0 1.000 0.20 0.000 0.000
 R  1 1.000 0.00 0.000 0.000
 R  2 1.000 0.00 0.000 0.000
 ...(planes 3-6 identical)
 R  7 1.000 0.00 0.000 0.000
```

Planes 1 to 7 are constant. Plane 0 has a head flip rate of 0.20 and a tail of 0.000. The anomaly is confined to the start of the scan.

**Step 4: measure the region's edge.** For each of R, G, B in plane 0, I took the last pixel index in the scan that differs from the flat baseline (every plane-0 bit outside the head is 1). Observed: R 89, G 86, B 86. No other plane deviates anywhere. So the anomaly is about 90 pixels at the start of row 0 and sits only in plane 0 of all three colour channels.

**Step 5: falsify by plausibility.** If this were a payload, a decode of that region should yield plausible bytes. I used `stepic` 0.5.0 (a free tool, `pip install stepic==0.5.0`) on a 2-row crop. Observed: 30 bytes whose first 12 characters read `picoCTF{fl4g`. That is the flag shape. Arithmetic check: 90 pixels × 3 channels = 270 bit values. The tool's design stores one byte per 9 values, so 270 / 9 = 30 bytes. The region length and the decoded length agree.

**What would have falsified it.** If the 30 decoded bytes had no magic bytes, a low printable ratio, and no flag shape, the leading-region reading would be dead. The region's noise could then be the carrier's own detail.

**Alternatives rejected.**

- Rendering the whole image as a downscaled picture. At 150 MP, a 90-pixel island vanishes.
- Trying every extractor. The plane report already gave channel (R, G, B), plane (0), and region (start of scan).

#### Reading the three files side by side

| File | Plane 0 head / tail / vert | Reading |
| --- | --- | --- |
| `hopper.png` (photo) | 0.50 / 0.49 / 0.49 | Noise everywhere. No anomaly |
| `aw.png` (stepic carrier) | 0.20 / 0.000 / 0.000 | Region-limited. Sequential payload |
| `red.png` (below) | 0.44 / 0.44 / 0.000 | Noise-like along x, identical rows. Tiled message |

> [!note] The third row  
> `red.png` is picoCTF 2025 "RED" (retired), 796 bytes, SHA-256 `5dc6a8eb…b951`, 128×128 RGBA. Plane 0 of the red channel flips at 0.44 along a row, which looks like noise. But `vert` is 0.000: every one of the 128 rows is identical. A camera never produces that. Planes 1 to 7 are constant. Packed MSB-first, all 65,536 plane-0 bits (the four channels read pixel by pixel) have a printable ratio of 1.000 and read as a base64 string, repeated once per row. Packed LSB-first, the printable ratio is 0.594. So here the payload fills the whole plane instead of a leading region. Your signature there is row repetition. That is a real case where the model "noise confined to a leading region" does not apply, and `vert` is the probe that catches it.

#### Sweep order, with reasons

```mermaid
flowchart TD
  A[Lossless image: PNG or BMP] --> B[file + magic bytes: real type?]
  B --> C[exiftool and strings: metadata and text chunks]
  C --> D[IEND and size check: bytes after the logical end?]
  D --> E[Plane report: 8 planes x R,G,B,A, head / tail / vert]
  E -->|head high, tail flat| F[Sequential payload at start: extract from that channel and plane]
  E -->|rows identical, noisy along x| G[Tiled payload: read one row]
  E -->|noise everywhere, no row relation| H[No anomaly: record, re-triage]
  E -->|plane 1 or 2 also changes| I[Multiple low bits in use: widen the extraction]
  F --> J[Plausibility check: magic bytes, printable ratio, flag shape]
  G --> J
  I --> J
  J -->|fails| H
```

Each step runs before the next because it is cheaper per bit of information gained. The plane report sits after the metadata and trailing-byte checks because those can finish the job in seconds. It sits before any extractor because it tells you which one to run.

---

### Faded Example

Here is a **derived demonstration**, not a retired challenge. I took a flat, untouched region of `aw.png` (rows 0 to 3, pixels 2000 to 4047, RGB). I wrote a public-domain line (`Call me Ishmael. Some years ago`, 31 bytes) into the two lowest bits of each channel value, sequentially from the first pixel. I chose the payload myself and it is not a flag. The code is below.

```python
c = a[:4, 2000:4048, :3].copy()          # flat carrier region
bits = np.unpackbits(np.frombuffer(msg, dtype=np.uint8))   # MSB-first
pairs = bits.reshape(-1, 2)              # 2 payload bits per channel value
flat = c.reshape(-1)                     # scan: pixel by pixel, R,G,B
flat[:len(pairs)] = (flat[:len(pairs)] & 0b11111100) | (pairs[:,0] << 1) | pairs[:,1]
```

Observed report for the red channel (head window 128 px):

```text
ch pl  ones head  tail  vert
 R  0 0.997 0.12 0.000 0.004
 R  1 0.997 0.16 0.000 0.004
 R  2 1.000 0.00 0.000 0.000
 R  3 1.000 0.00 0.000 0.000
```

Last pixel index differing from the flat baseline, plane 0: R 39, G 40, B 37. Plane 1: R 40, G 39, B 38.

Fill in the blanks:

1. Which plane or planes carry data? Step 1 is given: plane 2 and higher are flat, so they are out.
2. Step 2 is given: the anomaly is confined to the first ~42 pixels of the scan, so the extractor reads only that region.
3. (Yours) How many bits does that region hold if every channel value contributes the same number of bits?
4. (Yours) Which misconception does this example correct?
5. (Yours) Name the artifact that would falsify the payload reading.

> [!question] Your turn  
> Answer 1, 3, 4 and 5 before opening the key.
>
> > [!check]- Answer & Why  
> > **1.** Planes 0 **and** 1. Both show a head anomaly with a flat tail. That means two low bits per channel value are in use. Reading only plane 0 would recover half of every value's bits.
> >
> > **3.** The last deviating pixel is index 40 (so 41 pixels, or about 42 counting the stretch). 42 pixels × 3 channels × 2 bits = **252 bits**, about 31 bytes. That matches the 31-byte payload I wrote. [Inference] On a real file, round up and let the plausibility check confirm the length.
> >
> > **4.** The misconception that **only plane 0 can hold data.** A payload in two LSBs appears in planes 0 and 1. If you looked only at plane 0 you would have found something real but incomplete.
> >
> > **5.** The extracted bytes failing the plausibility check: no magic bytes, a low printable ratio, no flag shape. Also, a known-clean carrier from the same source showing the same head noise would kill it.

---

### Boundary Conditions & Failure Modes

**Where the procedure breaks.**

- **Lossy or recompressed carriers.** JPEG does not keep pixel LSBs. A plane 0 from a decoded JPEG shows compression noise, not your embedding. The sweep belongs to lossless files.
- **The payload does not start at pixel 0.** Some embedders skip a header or start in the middle. The `head` window then looks clean. This is why `tail` and a coarse per-region scan matter, not only `head`.
- **Random-position embedding.** If bits are scattered, plane 0 is noise-like everywhere, exactly like a photo. This probe cannot see it. A null result means *no region-limited anomaly in the probes run.* It does not mean "no payload."
- **Noisy carriers hide short payloads.** In a photo, 30 bytes of low-bit changes vanish into 0.5-flip static. In a flat carrier like `aw.png` they stand out.
- **Alpha is its own plane set.** `aw.png` has alpha values 0 and 255, so alpha plane 0 varies with the picture's transparency. That variation is picture content. Check alpha against its own baseline.

**Thresholds I used.** Head flip at or above 0.10 with a tail at or below 0.02 means region-limited. Identical rows (`vert` at or below 0.02) with x-flip at or above 0.35 means tiled. These are my working values, calibrated against only three files. [Inference] Treat them as starting values and not standards.

**Stop and re-triage if:**

- 15 minutes pass and no plane shows a head/tail contrast or row repetition, or
- the plausibility check fails after you extracted from the flagged region.

Then log the result in the coverage ledger and take the next branch.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> You run the plane report on an unknown 800×600 PNG. Red channel, observed:
>
> 
>
```text
ch pl  ones head  tail  vert
 R  0 0.500 0.50 0.50  0.50
 R  1 0.500 0.50 0.50  0.50
 R  2 0.490 0.45 0.44  0.43
 R  7 0.510 0.08 0.07  0.06
```
>
> (a) Is there a payload? (b) What are you entitled to write in the coverage ledger? (c) Name the next step.
>
> > [!check]- Answer & Why  
> > **(a)** You cannot say. Plane 0 and plane 1 are noise-like everywhere with no head/tail contrast and no row relation, exactly like the untouched photo. That is consistent with ordinary photo noise and also with scattered embedding.
> >
> > **(b)** "Bit-plane sweep, R only, planes 0, 1, 2, 7: no region-limited or tiled anomaly. Other channels not yet run." A null result is bounded by the probes run, and you only ran R.
> >
> > **(c)** Run G, B and alpha. If still no anomaly, stop (timebox) and re-triage: go back to the metadata, trailing-byte and chunk probes you have not yet exhausted. Do not start trying extractor settings, because that is roulette.

> [!question] Transfer  
> A 640×480 BMP has plane 0 flat in all channels except the first 3 rows, which are noise-like. Planes 1 to 7 are flat everywhere. Where do you point the extractor, and what would falsify it?
>
> > [!check]- Answer & Why  
> > Point it at **plane 0 only**, over the **first 3 rows** (scan order x then y), reading the channels you saw flagged. Nothing else carries a signal.
> >
> > The falsifier is the plausibility check on what comes out: no magic bytes, a low printable ratio, no flag shape. Also compute the region length first. If 3 rows is far more than a plausible payload needs, check where the noise really ends before you read the whole stretch.

---

### Retention Anchors

**Decision triggers.**

- Lossless image and cheap probes are done: render planes 0 to 7 for R, G, B and A, and compare **head vs tail vs vertical** before any extractor.
- Plane 0 is noise-like only in a leading stretch: sequential payload. Extract from that stretch, in that channel.
- Plane 0 is noise-like along a row but rows repeat: tiled payload. Read one row.
- A second plane shows the same head pattern: the payload uses two low bits. Widen the extraction.

**Invariants.**

- A plane's *position* of noise carries the evidence. The *existence* of noise does not.
- A plane is a one-bit picture per channel: `(value >> k) & 1`. Each channel and each plane is its own probe.
- Every extraction ends in a plausibility check: magic bytes, printable ratio, flag shape.

**Common error traps.**

- **"Noisy LSB plane means payload."** Killed by `hopper.png`: head 0.50, tail 0.49 with nothing embedded.
- **"Only plane 0 holds data."** Killed by the two-bit demo: planes 0 and 1 both show the leading region. (That demo is derived, not a retired challenge.)
- **"No anomaly means no payload."** It means none *in the probes run*.
- **Tool roulette.** If you cannot state what artifact justifies the next tool, do not run it.

**Sources.** `red.png` and `aw.png` are retired picoCTF 2025 challenge files, taken from the public archive repository `GuyOnWifi/PicoCTF-2025` (I checked the 796-byte size against the original published size). `hopper.png` is from Pillow's public test suite. All numbers above are from my own runs on these files.
