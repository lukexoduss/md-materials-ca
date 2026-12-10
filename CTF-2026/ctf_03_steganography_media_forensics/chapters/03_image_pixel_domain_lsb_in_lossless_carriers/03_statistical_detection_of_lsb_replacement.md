## Statistical Detection of LSB Replacement

### Advance Organizer

**Where you are.** Chapter 3 covers images stored losslessly (PNG, BMP), where every pixel value survives exactly as written. In `ch03.it01` you built an LSB (least-significant-bit) extractor. It reads the lowest bit of each colour value, packs the bits into bytes, and checks whether anything sensible comes out. That extractor answers "what is hidden?", but only after you already suspect something is hidden.

**The problem this unit solves.** The sweep has a gap between "the file parses cleanly" and "run the extractor". You need a cheap, reasoned probe that says whether the LSB plane has been overwritten with random-looking bits. It also has to say which part of the image was overwritten, so you don't burn your timebox on extraction attempts against a clean file.

**Refresher (one line each).**

- `ch00.it04`: you compare observed counts to expected counts and judge the gap against a stated threshold.
- `ch03.it01`: LSB replacement overwrites bit 0 of each colour value in scan order, so a value `2k` can become `2k+1` and the reverse.

**Three new ideas (budget: 3 of 4).**

1. Pairs-of-values equalisation.
2. A chi-square score built from expected-vs-observed counts. The code is provided and you only interpret it.
3. False positives from noisy, compressed, or dithered sources.

**Environment, stated honestly.** I ran every command below on **Ubuntu 24.04.5** with Python 3.12.3, numpy 2.5.4, Pillow 13.0.0 and scikit-image 0.26.0 (the shell here has no Kali image). On Debian or Kali the equivalent packages are `python3-numpy` and `python3-pil`. scikit-image is used only as a source of public carrier images, so install it with `pip` inside your container, version-pinned as you did in CTF00. [Unverified] I did not run this on a Kali image, so confirm versions in yours.

**Artifact policy for this unit.** I could not re-run a retired challenge file here, so no challenge output is quoted. The carriers are public sample images that ship with scikit-image:

- the NASA astronaut photo (public domain, from the NASA Great Images database)
- Chelsea the cat (CC0)
- a CC0 gravel texture

The three variants (clean, embedded, noisy) are produced by the scripts below, and every number is real output. For transfer practice, apply the same sweep to any retired CTF PNG you have archived.

---

> [!question] Entry Prediction  
> Take an untouched photo and overwrite the lowest bit of its first 10% of pixel values with random bits. Look only at the counts of "how many values equal 100" and "how many equal 101".  
> **Predict:** before embedding, would those two counts usually be close or far apart? After embedding, would they be closer or farther apart? Commit to an answer and a one-sentence reason.
>
> > [!check]- Answer & Why  
> > Before embedding they are usually far apart, because the pixel values of a natural photo are not smooth at single-value resolution. After embedding they are close, because the new LSBs are random. Each pixel whose value was 100 or 101 now has a 50/50 chance of landing on either one, so the two counts are pulled toward their shared average. That pull toward equality is the signal this unit measures.

---

### Concrete-to-Abstract Model

**Concrete case.** Say your image has 4,000 pixels with red value 100 and 3,000 with red value 101. That is 7,000 pixels in the pair (100, 101). LSB replacement rewrites the last bit of every pixel it touches. A touched pixel in that pair becomes 100 or 101 with equal probability, whatever it was before. If every pixel were touched, the counts would drift to about 3,500 and 3,500. Untouched images have no such pull, so 4,000 vs 3,000 can persist.

The same holds for every pair `(0,1), (2,3), (4,5) … (254,255)`. Values differing only in the lowest bit are the same *pair of values*, and replacement can only move a pixel within its own pair.

**Structural picture.**

```mermaid
flowchart LR
  A["Pixel value v in pair (2k, 2k+1)"] --> B{"LSB replaced<br/>with a random bit?"}
  B -- "no, untouched" --> C["Counts of 2k and 2k+1<br/>keep their natural gap"]
  B -- "yes" --> D["Each pixel lands on 2k or 2k+1<br/>with probability 1/2"]
  D --> E["Counts of 2k and 2k+1<br/>pulled toward the pair average"]
  C --> F["Score ratio is large<br/>(pairs unequal)"]
  E --> G["Score ratio is near 1<br/>(pairs equal)"]
```

**From picture to number.** For each pair, the *expected* count under "fully randomised" is the pair's average, `(a + b) / 2`, where `a` is the count of `2k` and `b` is the count of `2k+1`. The **chi-square** (written χ², pronounced "kai-square") contribution of one pair is

$$
\frac{(a-e)^2}{e} + \frac{(b-e)^2}{e} \;=\; \frac{(a-b)^2}{a+b}, \qquad e=\frac{a+b}{2}.
$$

Read that formula in words: the gap between the two counts, squared, divided by their sum. If the two counts differ only by random 50/50 splitting, this term averages about 1. We divide the total by the number of pairs to get the **ratio**:

$$
\text{ratio} = \frac{\chi^2}{\text{number of pairs scored}}.
$$

**The invariant.**

- Pairs equalised by random LSBs give a ratio near **1**.
- Naturally unequal pairs give a ratio **much greater than 1**.

You don't need hypothesis-test machinery. You need a baseline, an observed value, and a stated threshold.

**Thresholds for this unit** (my working rule from the runs below, not a standard): ratio ≤ 1.5 means *equalised, flag it*. Ratio ≥ 5 means *unequal, no evidence of randomised LSBs here*. In between means *inconclusive*.

---

### Worked → Faded Practice + Misconception Repair

#### Step 0: where this probe sits and why it runs now

Your sweep order from CTF00 and CTF01 comes first: file type and magic bytes, `exiftool` and `strings`, declared length vs actual size, and an entropy-by-offset map. Run this probe *after* those, and only on a lossless carrier.

**Stated reason before running (Roulette check).** Visually inspecting the LSB bit-plane is ambiguous on a noisy photo, because the plane looks like static whether or not anything was embedded. A pair-equalisation score gives a number you can compare against a baseline, and it takes seconds. **Alternatives rejected:** blindly running an extractor (needs unknown settings and gives no signal on failure), and staring at a Stegsolve plane (cheap but not quantitative).

**Timebox:** 15 minutes for a novice. **Stop and re-triage if:** the score is inconclusive on the first 10% of pixels *and* on the full image. Then go back to your hypothesis ledger rather than loop here.

#### Step 1: the provided detector

Save as `chi_lsb.py`. You read it; you don't write it. It splits each colour channel into value pairs, scores them, and prints a ratio for three regions: the first 10% of pixels (sequential embedding starts at pixel 0), the last 10% (a within-image baseline), and the full image.

```python
#!/usr/bin/env python3
import sys
import numpy as np
from PIL import Image

def pair_score(values):
    counts = np.bincount(values, minlength=256).astype(np.float64)
    even, odd = counts[0::2], counts[1::2]          # pair k = (2k, 2k+1)
    total = even + odd
    keep = total >= 10                              # skip pairs with too few pixels
    e, o, t = even[keep], odd[keep], total[keep]
    chi2 = float(((e - o) ** 2 / t).sum())          # (a-b)^2 / (a+b), summed over pairs
    pairs = int(keep.sum())
    return chi2, pairs, (chi2 / pairs if pairs else float("nan"))

def regions(n):
    return (("first 10%", slice(0, n // 10)),
            ("last 10%", slice(n - n // 10, n)),
            ("full", slice(0, n)))

def sweep(path):
    img = np.array(Image.open(path).convert("RGB"))
    h, w, _ = img.shape
    flat = [img[:, :, c].reshape(-1) for c in range(3)]   # row-major scan order
    print(f"{path}: {w}x{h} RGB")
    print(f"{'region':<11}{'ratio R':>9}{'ratio G':>9}{'ratio B':>9}{'pairs R':>9}")
    for label, sl in regions(w * h):
        rs = [pair_score(p[sl]) for p in flat]
        print(f"{label:<11}{rs[0][2]:>9.2f}{rs[1][2]:>9.2f}{rs[2][2]:>9.2f}{rs[0][1]:>9d}")

if __name__ == "__main__":
    sweep(sys.argv[1])
```

#### Step 2: build your own embedded image (the "known-guilty" control)

You need an image where you know the answer. This script writes a clean carrier, then three embedded copies. Payload bits are written MSB-first into the LSBs in row-major, R,G,B order, exactly the convention you extracted with in `ch03.it01`. The payloads are random bytes from a seeded generator, standing in for an encrypted payload; plain ASCII text has less random LSBs and would be a weaker test.

```python
# make_variants.py
import numpy as np, random
from PIL import Image
from skimage import data

def save(a, name): Image.fromarray(a.astype(np.uint8), "RGB").save(name)

def embed(img, payload):
    flat = img.reshape(-1).copy()
    bits = np.unpackbits(np.frombuffer(payload, dtype=np.uint8))   # MSB-first
    flat[:len(bits)] = (flat[:len(bits)] & 0xFE) | bits
    return flat.reshape(img.shape)

base = data.astronaut()                       # 512x512x3, NASA photo
save(base, "A_clean.png")
cap = base.size // 8                          # 98304 bytes of capacity
rng = random.Random(1234)
save(embed(base, rng.randbytes(cap)),      "B_full.png")    # all LSBs replaced
save(embed(base, rng.randbytes(cap // 10)), "B_tenth.png")  # first 10% of pixels
save(embed(base, rng.randbytes(256)),      "B_short.png")   # 256 bytes only
```

I checked the embedder by reading the first 2,048 LSBs back out of `B_short.png`, packing them MSB-first, and comparing with the payload. Result: `roundtrip match: True 256`. SHA-256 prefixes of the files I generated, so you can confirm your build matches:

| file | sha256 (first 16 hex) |
| --- | --- |
| `A_clean.png` | `2418889d0d83962d` |
| `B_full.png` | `218c944b7c97538e` |
| `B_tenth.png` | `5d2dbbcec26b73aa` |
| `B_short.png` | `3c042499fec48aa9` |

If your hashes differ, a library version differs. Use the pinned versions above.

#### Step 3: run the sweep, read the table

Observed output on `A_clean.png`:

```
A_clean.png: 512x512 RGB
region       ratio R  ratio G  ratio B  pairs R
first 10%       2.32     3.40     4.87      118
last 10%       58.80    49.52    49.50      128
full          184.07   149.91   119.15      128
```

Observed output on `B_full.png` (every LSB replaced):

```
region       ratio R  ratio G  ratio B  pairs R
first 10%       0.93     1.10     0.96      118
last 10%        1.12     1.17     0.89      128
full            1.08     1.12     0.94      128
```

**Reading the decision.** The clean photo scores 119 to 184 on the full image, far above the threshold of 5, so the pairs are unequal. The fully embedded copy scores about 1 in every region, so the pairs are equalised. The same photo, with only its LSBs overwritten, moved from over 100 to about 1. That large gap is the detector's whole power.

Now the partial embed, `B_tenth.png`, where only the first 10% of pixels was overwritten:

```
region       ratio R  ratio G  ratio B  pairs R
first 10%       0.93     1.11     1.01      118
last 10%       58.80    49.52    49.50      128
full          184.31   151.88   121.47      128
```

**The full-image row looks clean (184, 152, 121).** Only the first-10% row gives it away (about 1). If you ran only the full-image probe, you would miss a payload that fills the first tenth of the image. This is why the sweep reports the prefix region separately and keeps a "last 10%" baseline. A noisy prefix beside a structured tail is the signature of sequential embedding you saw in bit-plane images.

#### Step 4: hypothesis ledger entry

| Claim | Supporting artifact | Falsifying artifact |
| --- | --- | --- |
| LSBs in the first 10% of pixels were overwritten with random-looking bits | prefix ratio ≈ 1.0 on all channels while tail ratio ≈ 50 | a prefix ratio ≥ 5, or a clean-control image with a prefix ratio ≈ 1 |

The ledger entry already hints at the trap, since the falsifier names a clean control. That leads to the failed path.

#### The failed path: the strongest-looking score can be wrong

Wrong hypothesis: **"A ratio near 1 proves a payload."**

Run the same sweep on `D_chelsea.png` (Chelsea the cat, a CC0 photo that was never embedded):

```python
# make_d.py
from PIL import Image
import numpy as np
from skimage import data
Image.fromarray(data.chelsea(), "RGB").save("D_chelsea.png")
g = data.gravel()
Image.fromarray(np.stack([g]*3, -1), "RGB").save("D_gravel.png")
```

Observed:

```
D_chelsea.png: 451x300 RGB
region       ratio R  ratio G  ratio B  pairs R
first 10%       1.48     1.26     1.58       75
last 10%        1.95     2.08     1.56       61
full            1.83     3.07     2.61      105

D_gravel.png: 512x512 RGB
region       ratio R  ratio G  ratio B  pairs R
first 10%       0.88     0.88     0.88      102
last 10%        1.09     1.09     1.09      107
full            1.46     1.46     1.46      114
```

(The gravel texture is grayscale, so I replicated it into R, G and B. That is why its three columns match.)

Both images are untouched. Yet `D_gravel` scores **0.88 in its first 10%**, which sits inside the "equalised" band, and its full-image 1.46 also falls under the 1.5 flag line. A "flag" here would be a false alarm. SHA-256 prefixes: `D_chelsea.png` `9540e8d656047041`, `D_gravel.png` `86707575b7515ff7`.

**Why it happens.** Fine grain, smoothing from resizing or compression, and added noise make the histogram smooth at single-value resolution. The gravel source was rescaled before saving, which smooths its histogram. Smooth histograms look like randomised pairs. A "dithered" image (noise deliberately added before rounding to hide banding) behaves the same way. The detector only measures the shape of the histogram. It never tests whether anyone embedded anything.

> [!question] Faded Step  
> `A_clean.png` scores 2.32, 3.40 and 4.87 on its first 10%, which are all under 5 and partly under 1.5, yet that image is untouched. Meanwhile `B_full.png` scores 0.93 to 1.10 on the same region. Using only the numbers above, state (a) why the clean prefix is low-ish, and (b) the one extra comparison that tells the two apart.
>
> > [!check]- Answer & Why  
> > (a) The first 10% of the astronaut image is mostly dark space, so it contains only 26,214 pixels per channel concentrated in a few dark values, and the pair gaps there are small relative to counting noise. Small samples hide natural unevenness. (b) Compare the prefix with the same image's last 10% and with the full image. The clean image climbs from ~2–5 in the prefix to ~50 in the tail and 119–184 overall. `B_full` stays at about 1 in every region. A prefix that is low *and* a tail that is high suggests sequential embedding, but it can also be a dark, smooth prefix as here. Only the control and the later steps (extractor, plausibility check) settle it.

#### The second misconception: low score means clean

Wrong hypothesis: **"If the detector says ratio ≫ 1, the image is clean."**

Run the sweep on `B_short.png`, where only 256 bytes (2,048 bits, about 683 pixels per channel) were embedded:

```
region       ratio R  ratio G  ratio B  pairs R
first 10%       2.28     3.40     4.80      118
last 10%       58.80    49.52    49.50      128
full          184.07   149.98   119.16      128
```

Those numbers are almost identical to the clean image (2.32, 3.40, 4.87 on the prefix). A 256-byte payload leaves no visible trace at this granularity. Even a prefix sized to match, the first 683 pixels, only gives noisy numbers:

| prefix length | `A_clean` ratio R,G,B | `B_short` ratio R,G,B | pairs scored (R) |
| --- | --- | --- | --- |
| 683 px | 1.36, 0.84, 0.82 | 0.85, 1.11, 0.89 | 24 |
| 2,000 px | 1.10, 1.65, 1.34 | 1.09, 1.13, 0.98 | 41 |

With only 24 to 41 pairs of data, clean and embedded land in the same range and neither is conclusive. This follows from what a null result is: **a null result is bounded by the probes you actually ran.** It means "no evidence at these regions with this probe", never "clean".

#### Decision table for this probe (branch table)

| Observation | Next step |
| --- | --- |
| Prefix ratio ≤ 1.5, tail ratio ≥ 5, a control image scores differently | Treat "LSB replacement in the prefix" as live. Record it in the ledger and move on to extraction (next unit). |
| Full-image ratio ≤ 1.5 | Run a texture/dither check first. Is the image visibly grainy, resized or smoothed? If yes, do not flag; if no, treat as live. |
| Both prefix and full ratio ≥ 5 | No evidence for LSB replacement here. Record the bounded null; go to the next probe (chunk walk, trailing data) rather than concluding "clean". |
| Prefix and full both between 1.5 and 5 | Inconclusive. **Stop and re-triage.** Do not run the same probe again. |

---

### Exit Check (Production & Transfer)

> [!question] Explain  
> In your own words, explain why a score near 1 appears when LSBs are replaced with random bits, and why the same score can also appear on an untouched photo. Name the single quantity the detector actually measures.
>
> > [!check]- Answer & Why  
> > Random LSBs split every pixel in a value pair 50/50, so the two counts in each pair move toward their average and each pair contributes about 1 to the score. An untouched photo can have the same near-equal counts if noise, resizing or dithering smooths its histogram, so the pairs are equal for natural reasons. The detector measures only how equal the counts in each value pair are. It cannot tell *why* they are equal.

> [!question] Transfer  
> You receive an unknown RGB PNG. The sweep gives: first 10% ratios 1.0, 1.1, 0.9; last 10% ratios 1.2, 1.3, 1.1; full ratios 1.1, 1.2, 1.0. The image visibly looks like a grainy photo, and `exiftool` shows it was exported from an editor. (a) Do you flag a payload? (b) Which probe or comparison do you run next, and what is the stated reason? (c) After that, the timebox hits 15 minutes with no extractable payload. What do you write in the coverage ledger?
>
> > [!check]- Answer & Why  
> > (a) Not yet. The ratio is about 1 everywhere, including the tail, which is where a sequential embed would be absent. Uniform equalisation across the whole image matches either full-capacity embedding or a grainy, smoothed or dithered source, and the grain plus editor export favours the false-positive reading. It is exactly the `D_gravel` pattern. (b) Compare against a control: take a similar untouched image, or run a quick LSB bit-plane view, and also run your `ch03.it01` extractor on the default R,G,B order and check the plausibility of what comes out (magic bytes, printable ratio, flag shape). The reason is that the detector has hit its limit (it measures equality, not intent), so only an extraction result can raise or lower confidence. (c) Write something like: "pair-equalisation ratio ≈ 1 on all regions; image is grainy; default-order extraction not plausible; payload not found, not excluded; coverage = LSB, 1 bit, R,G,B, row-major only." Then re-triage to other carriers (trailing data, chunk walk, metadata), because the null is bounded by the probes run.

---

### Retention Anchors

**Core primitives**

- Value pair `(2k, 2k+1)`: LSB replacement can only move a pixel within its pair.
- Expected count under full replacement is `(a+b)/2`. The per-pair contribution is `(a−b)²/(a+b)`.
- Ratio = χ² ÷ number of pairs scored, with a baseline of about 1 for random LSBs. Working thresholds: ≤ 1.5 flag, ≥ 5 unequal, between = inconclusive.
- Regions to report: first 10% (sequential starts here), last 10% (baseline), full.

**Causal edges**

- Random LSBs → counts in each pair pulled to equality → ratio near 1.
- Natural photo → unequal pairs → ratio ≫ 1 (clean astronaut: 119 to 184 full image).
- Smoothing, resizing, grain or dither → smooth histogram → ratio near 1 without any payload (gravel prefix 0.88, full 1.46).
- Prefix-only embed → full-image score still large (184 / 152 / 121) → prefix region must be scored separately.

**Boundary conditions**

- A high-looking score never proves a payload. Always compare with a control or baseline.
- A low-looking score never proves a clean file. Short payloads (here 256 bytes) are indistinguishable from the clean image, and a short prefix leaves too few pairs to decide.
- Applies to lossless carriers only. Do not run it on JPEG; that is a later chapter.
- Sample size matters: with 24 to 41 pairs the score is noise.

**Time rule.** Timebox 15 minutes. Stop and re-triage if both the first-10% region and the full image come back inconclusive. Update the hypothesis ledger and coverage ledger instead of re-running.

**Next unit (`ch03.it04`).** When this probe says "live", you still have to choose extraction settings, so the next unit is a bounded search over them, judged by whether the output looks like a real payload.
