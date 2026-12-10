## Why Pixel LSB Does Not Survive JPEG

**Label: mixed.** I ran every number and output below in this session. Items I could not run are marked [Unverified] or [Inference] at the start of the sentence. The status box in the Advance Organizer lists the gaps.

### Advance Organizer

**Where this fits.** In chapter 3 you wrote an extractor that reads bit 0 of each pixel channel value and packs the bits MSB-first. It works on lossless carriers. Chapter 4 asks what happens when the carrier is a JPEG. This unit gives the first stated reason in the sweep for *not* running a pixel-LSB extractor on a received JPEG.

**Refreshers (one sentence each).**

- *ch00.it05:* a signal is a sum of sine waves, and an FFT reports how much of each is present.
- *ch03.it01:* LSB replacement overwrites bit 0 of channel values, and the extractor reads those bits back in the same scan order and channel order.

**The decision this unit teaches:**

| Item | Content |
| --- | --- |
| Triggering artifact | `file` and the first bytes say JPEG (`ff d8 ff`), and the question is "should I run a pixel-LSB extractor on this?" |
| Alternatives rejected | (1) Decode to pixels and run your extractor. (2) Convert to PNG and run `zsteg`. Both only read the decoder's *output*, which is built from rounded numbers. |
| Why | Rounding happens before the file is stored. Pixel LSBs written before that point are not stored. |
| Timebox (novice) | 25 min. |
| Stop and re-triage if | The round-trip experiment does **not** corrupt the payload. Recheck that the encoder actually recompressed (see Exit Check, Q3). |

> [!warning] Status box: what is and is not verified
>
> - **Observed (ran it):** Ubuntu 24.04.5 sandbox, Python 3.12.3, Pillow 13.0.0, numpy 2.5.4, scipy 1.18.1. Pillow reports its JPEG library as "6.2".
> - **Deviation from "real artifacts only":** I did not find and verify a retired, archived challenge file. The sample is a lab image generated from seed `1234`, so every byte is regenerable. The payload `LAB-PAYLOAD: LSB demo` is my own string, not a flag. If you supply a retired challenge archive, the same sweep applies to it.
> - [Unverified] A Debian or Kali run. I did not run one, and I do not know the package versions you would get. JPEG byte counts and hashes may differ across libjpeg builds.
> - Every tool used is free (Pillow, numpy, scipy). Nothing here needs licensed software.

**Run record (reproducible, read-only mount):**

```bash
# Base image: debian:bookworm-slim, pinned by digest after your first pull
#   docker pull debian:bookworm-slim
#   docker image inspect debian:bookworm-slim --format '{{index .RepoDigests 0}}'
# Packages: python3-pil python3-numpy python3-scipy  -> record YOUR versions:
#   dpkg -l python3-pil python3-numpy python3-scipy
sha256sum lab/*.py                    # before
docker run --rm -v "$PWD/lab:/lab:ro" debian:bookworm-slim bash -c \
 'apt-get update -qq && apt-get install -y -qq python3-pil python3-numpy python3-scipy \
  && python3 /lab/lsb_roundtrip.py && python3 /lab/dct_demo.py'
sha256sum lab/*.py                    # after: must match
```

The scripts write nothing to disk. The first 16 hex characters of my script hashes were `ce78132fbbaac6c2` (`lsb_roundtrip.py`) and `b08aa84c2eeec883` (`dct_demo.py`). These only match if you copy the scripts byte for byte.

---

> [!question] Entry Prediction  
> You embed a short text in the red-channel LSBs of a PNG, and your extractor recovers it. You then save that image as a JPEG at quality 95, decode it back to pixels, and run the *same* extractor.  
> Predict: (a) payload intact, (b) a few bits wrong, or (c) unrecognisable. Roughly what fraction of the payload bits do you expect to be wrong?
>
> > [!check]- Answer & Why  
> > Observed: (c). About 47.7% of the 176 payload bits flipped. That is close to the 50% you would get from a coin flip. The reasons are in the next section. Even a correct (b) guess would have been informative: a *few* flipped bits would have meant a partly working channel, and none was observed.

### Intuition to Formalism (Concreteness Fading)

**Concrete: the rounding analogy.** Suppose you hide a message in the last decimal digit of a column of lengths (12.3 vs 12.4). Someone then saves the sheet after rounding every value to the nearest 0.5. The last digits are gone, and what remains is determined by the rounding, not by your digits. JPEG does something like this, but it rounds a *re-expressed* version of the pixels, not the pixels themselves.

**Three new terms, defined before use:**

1. **8x8 block DCT.** The image is cut into 8×8 tiles of 64 pixels. For each tile, a *discrete cosine transform* (DCT) re-expresses the 64 pixel values as 64 weights. Each weight says how much of one fixed wave pattern the tile contains. This is your ch00 idea (a sum of sine waves) applied across space. The top-left weight is the tile's average brightness (the *DC* value). Weights further right or down measure finer and finer detail.
2. **Quantisation.** Each of the 64 weights $c$ is divided by its own table entry $Q$ and rounded to an integer: $q = \operatorname{round}(c/Q)$. The decoder multiplies back, $\hat c = q \cdot Q$. The rounding error in $\hat c$ is up to $Q/2$ per weight. This is the lossy step.
3. **Quantised coefficient.** The integer $q$. These integers are what the file stores, losslessly packed into the entropy-coded scan after the marker segments you met in CTF01.

```mermaid
flowchart LR
  A["Pixels: 8x8 tile<br/>(your LSB edits live here)"] --> B["DCT: 64 frequency weights c"]
  B --> C["Divide by table Q, round<br/>q = round(c / Q)"]
  C --> D["Entropy-coded scan in the .jpg<br/>(stores the integers q)"]
  D --> E["Decoder: c-hat = q x Q"]
  E --> F["Inverse DCT: pixels again"]
  C -. "information destroyed here" .-> X["rounding error up to Q/2"]
```

**Representational: the real quality-75 table** (as stored by Pillow, observed). Read the numbers, not the diagram:

```
[[ 8  6  5  8 12 20 26 31]
 [ 6  6  7 10 13 29 30 28]
 [ 7  7  8 12 20 29 35 28]
 [ 7  9 11 15 26 44 40 31]
 [ 9 11 19 28 34 55 52 39]
 [12 18 28 32 41 52 57 46]
 [25 32 39 44 52 61 60 51]
 [36 46 48 49 56 50 52 50]]
```

The small steps are top-left (coarse structure, kept finely). The big steps are bottom-right (fine detail, kept coarsely). The smallest half-step in the table is $5/2 = 2.5$.

**Abstract invariant.** After quantisation, a tile is described only by the integers $q$. Decoded pixels are a function of those integers, and any pixel change too small to move a coefficient across a rounding boundary leaves $q$ unchanged. The coefficient $q$ is therefore the stable layer.

### Worked Example (Complete): One Tile, Step by Step

Script `dct_demo.py` builds a 64×64 **grayscale** version of the lab cover. Grayscale isolates quantisation from colour handling. It takes tile (0,0), toggles the LSB of some pixels like an LSB payload would, and compares quantised coefficients. The full scripts are at the end of this section.

**Step 1: perturb.** The script toggles bit 0 on 34 of the 64 pixels. Each changed pixel moves by exactly 1. *Why 34 and not 64:* roughly half the pixels already had the right bit, as in the RGB run, where only 93 of 4,096 pixels changed to carry 176 bits.

**Step 2: transform both versions.** The largest change in any one DCT weight was **2.13**. *Why this is small:* the DCT used is orthonormal, so it conserves total squared change. The pixel change has total squared size 34, spread over 64 weights, so each weight moves about $\sqrt{34/64} \approx 0.73$ on average [Inference: derived from energy conservation; I checked only the maximum, 2.13].

**Step 3: quantise both.** Observed: quantised coefficients that differ between cover tile and perturbed tile: **0 of 64**. Nonzero quantised coefficients in the cover tile: **9 of 64**. The other 55 weights round to 0 whatever you do to them within about ±2.

**Step 4: read the block.** The DC integer is -41 and its step is 8, so $c \approx -328$. For this transform, $c = 8 \times (\text{mean} - 128)$, which puts the tile mean near 87. That agrees with the cover formula $80 + 1.2x + 0.8y$ averaged over the tile (about 87).

**Causal rationale.** A ±1 pixel perturbation is noise spread across all frequencies. Each frequency's share is smaller than the rounding granularity, so it vanishes at the `round()` step.

> [!warning] Boundary condition (do not over-read this)  
> "Smaller than half a step" is a *typical-case* argument, not a guarantee. A weight sitting close to a rounding boundary can flip. I tested one tile here. The whole-image result in the next section is the stronger evidence.

> [!example]- `lsb_roundtrip.py` (61 lines; full script, run once, output below)
>
> 
>
```python
import numpy as np
from PIL import Image
import io, hashlib, PIL
print("Pillow", PIL.__version__, "| numpy", np.__version__)

rng = np.random.default_rng(1234)           # deterministic cover
H, W = 64, 64
yy, xx = np.mgrid[0:H, 0:W]
base = (80 + 1.2*xx + 0.8*yy)[..., None] + np.array([0, 20, 40])
cover = np.clip(base + rng.normal(0, 6, (H, W, 3)), 0, 255).astype(np.uint8)

PAYLOAD = b"LAB-PAYLOAD: LSB demo"            # our own lab string, not a challenge flag

def bits_msb_first(data):
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))   # MSB-first

def embed(img, payload):
    framed = bytes([len(payload)]) + payload                    # 1-byte length header
    bits = bits_msb_first(framed)
    out = img.copy()
    flat = out[:, :, 0].reshape(-1)                             # R channel, row-major
    flat[:len(bits)] = (flat[:len(bits)] & 0xFE) | bits         # replace bit 0
    out[:, :, 0] = flat.reshape(H, W)
    return out

def extract(img):
    flat = img[:, :, 0].reshape(-1)
    lsb = (flat & 1).astype(np.uint8)
    n = int(np.packbits(lsb[:8])[0])                            # length header
    n = min(n, (len(lsb) - 8) // 8)
    return n, np.packbits(lsb[8:8 + 8*n]).tobytes()

def roundtrip_jpeg(img, q):
    buf = io.BytesIO()
    Image.fromarray(img).save(buf, format="JPEG", quality=q)
    jpg = buf.getvalue()
    return np.array(Image.open(io.BytesIO(jpg)).convert("RGB")), jpg

stego = embed(cover, PAYLOAD)
nbits = 8 * (1 + len(PAYLOAD))

print("payload bytes:", len(PAYLOAD), "| bits embedded:", nbits)
print("pixels changed by embedding:", int((stego != cover).any(axis=2).sum()), "of", H*W)

# 1. PNG round trip (lossless control)
buf = io.BytesIO(); Image.fromarray(stego).save(buf, format="PNG")
png_back = np.array(Image.open(io.BytesIO(buf.getvalue())).convert("RGB"))
print("\n[PNG round trip] identical pixels:", np.array_equal(png_back, stego))
n, got = extract(png_back); print("  header n =", n, "| extracted =", got)

# 2. JPEG round trips
for q in (100, 95, 75):
    back, jpg = roundtrip_jpeg(stego, q)
    n, got = extract(back)
    lsb_orig = (stego[:, :, 0].reshape(-1) & 1)[:nbits]
    lsb_back = (back[:, :, 0].reshape(-1) & 1)[:nbits]
    ber = float((lsb_orig != lsb_back).mean())
    print(f"\n[JPEG q={q}] jpeg bytes: {len(jpg)} | magic: {jpg[:3].hex()} | sha256[:12]: {hashlib.sha256(jpg).hexdigest()[:12]}")
    print(f"  header n = {n} | first 16 extracted bytes = {got[:16]!r}")
    print(f"  fraction of the {nbits} payload bits that flipped: {ber:.3f}")
    print(f"  mean |pixel change| (R channel): {np.abs(back.astype(int)-stego.astype(int))[:,:,0].mean():.2f}")
```

> [!example]- `dct_demo.py` (51 lines; full script)
>
> 
>
```python
import numpy as np, io
from PIL import Image
from scipy.fft import dctn

rng = np.random.default_rng(1234)
H, W = 64, 64
yy, xx = np.mgrid[0:H, 0:W]
gray = np.clip(80 + 1.2*xx + 0.8*yy + rng.normal(0, 6, (H, W)), 0, 255).astype(np.uint8)

def jpeg(arr, q):
    b = io.BytesIO(); Image.fromarray(arr, "L").save(b, format="JPEG", quality=q); return b.getvalue()

im = Image.open(io.BytesIO(jpeg(gray, 75)))
Q = np.array(im.quantization[0]).reshape(8, 8)
print("Quantisation table as stored (quality 75):"); print(Q)

# one block: cover vs LSB-flipped copy (a +-1 pixel change pattern like LSB replacement)
blk = gray[0:8, 0:8].astype(float)
rs = np.random.default_rng(7)
flip = rs.integers(0, 2, (8, 8))                       # which pixels get their LSB toggled
stego_blk = np.where(flip == 1, (gray[0:8, 0:8] ^ 1), gray[0:8, 0:8]).astype(float)

def coeffs(b): return dctn(b - 128, type=2, norm="ortho")   # 2-D DCT-II, JPEG level shift
c_cov, c_ste = coeffs(blk), coeffs(stego_blk)
q_cov, q_ste = np.rint(c_cov / Q).astype(int), np.rint(c_ste / Q).astype(int)

print("\nBlock (0,0): pixels changed by LSB toggling:", int((blk != stego_blk).sum()), "of 64, each by exactly 1")
print("Largest |coefficient change| caused by that toggling:", round(float(np.abs(c_ste - c_cov).max()), 2))
print("Smallest half-step (Q/2) in the table:", Q.min() / 2)
print("\nQuantised coefficients, cover block:"); print(q_cov)
print("Quantised coefficients, LSB-toggled block:"); print(q_ste)
print("Quantised coefficients that differ:", int((q_cov != q_ste).sum()), "of 64")
print("Nonzero quantised coefficients in cover block:", int((q_cov != 0).sum()), "of 64")

# what survives: re-derive quantised coefficients from the DECODED jpeg, then recompress at same quality
def all_q(arr, Q):
    out = []
    for r in range(0, H, 8):
        for c in range(0, W, 8):
            out.append(np.rint(coeffs(arr[r:r+8, c:c+8].astype(float)) / Q).astype(int))
    return np.array(out)

g1 = np.array(Image.open(io.BytesIO(jpeg(gray, 75))))           # generation 1 decoded
g2 = np.array(Image.open(io.BytesIO(jpeg(g1, 75))))             # generation 2 decoded
q_orig = all_q(gray, Q)       # coefficients the encoder would quantise from the original
q_g1, q_g2 = all_q(g1, Q), all_q(g2, Q)
print("\nAll 64 blocks x 64 coefficients = 4096 values")
print("Original-pixels vs decoded gen-1: identical quantised coeffs:", int((q_orig == q_g1).sum()), "of", q_orig.size)
print("Decoded gen-1 vs decoded gen-2 (same quality again): identical:", int((q_g1 == q_g2).sum()), "of", q_g1.size)
print("Distance of gen-1 coefficients from an exact integer multiple of Q (max, in step units):",
      round(float(np.abs(np.vstack([coeffs(g1[r:r+8,c:c+8].astype(float))/Q for r in range(0,H,8) for c in range(0,W,8)]).reshape(-1,8,8) - q_g1).max()), 3))
```

### Observed Output: The Round Trip

Observed output of `lsb_roundtrip.py` (Ubuntu 24.04.5 sandbox):

```
Pillow 13.0.0 | numpy 2.5.4
payload bytes: 21 | bits embedded: 176
pixels changed by embedding: 93 of 4096

[PNG round trip] identical pixels: True
  header n = 21 | extracted = b'LAB-PAYLOAD: LSB demo'

[JPEG q=100] jpeg bytes: 4146 | magic: ffd8ff | sha256[:12]: 68c56179f8d2
  header n = 50 | first 16 extracted bytes = b'g+4\xd4\x15\xc1Ow\xb2\xd9\x99\xc8\x1c\xcb\xef$'
  fraction of the 176 payload bits that flipped: 0.528
  mean |pixel change| (R channel): 4.11

[JPEG q=95] jpeg bytes: 2223 | magic: ffd8ff | sha256[:12]: c084f3a8b3b0
  header n = 195 | first 16 extracted bytes = b'\xe7\x83Hl\x8b\x9c\xbc`\x8b\xb0a8\xfe7s:'
  fraction of the 176 payload bits that flipped: 0.477
  mean |pixel change| (R channel): 4.62

[JPEG q=75] jpeg bytes: 1024 | magic: ffd8ff | sha256[:12]: 872ac13b065f
  header n = 80 | first 16 extracted bytes = b'\x8e\x98L\x1cm0A^\xd1\x06\xeeX\ro\xbfI'
  fraction of the 176 payload bits that flipped: 0.472
  mean |pixel change| (R channel): 4.87
```

The `header n` values (50, 195, 80) are the extractor reading garbage as a length. The PNG control shows the extractor is correct. Only the lossy step changed.

### First-Principles Mechanism & Misconceptions

**Two effects, same conclusion.** Decoded pixels are *not* the pixels you wrote:

1. **The payload's signature is erased.** The ±1 edits are tiny noise spread across all 64 weights, and rounding removes most of it (0 of 64 changed in the tile above).
2. **The pixels are rebuilt from rounded numbers.** The decoder's output differs from the original by about 4–5 grey levels on average (observed 4.11 to 4.87 across q=100 to 75), roughly five times bigger than the ±1 LSB signal. A pixel's bit 0 is therefore effectively unrelated to what you embedded, and about half the bits flip.

> [!question] Misconception 1: Predict → Refute → Repair  
> **Predict:** "Converting PNG → JPEG → PNG preserves an LSB payload, because I'm only changing the file format."  
> What single observation would refute this?
>
> > [!check]- Answer & Why  
> > **Refute:** the extractor returning garbage after the round trip. Observed: 47.2% to 52.8% bits flipped, which is chance level.  
> > **Repair:** "File format" is not the variable. The variable is *whether a rounding step sits between the write and the read*. PNG has none (observed `identical pixels: True`). JPEG does.

> [!question] Misconception 2: Predict → Refute → Repair  
> **Predict:** "JPEG is just PNG with a smaller file." What does the mean pixel change in the output say about that?
>
> > [!check]- Answer & Why  
> > **Refute:** PNG decoded back to identical pixels. JPEG changed R-channel pixels by about 4.1 to 4.9 on average. A format that returns different pixels is not the same data in a smaller box.  
> > **Repair:** PNG stores pixels exactly. JPEG stores quantised block coefficients and rebuilds approximate pixels from them.

**What *does* survive.** Grayscale run, 64 blocks × 64 coefficients = 4,096 values (observed, `dct_demo.py`):

| Comparison | Identical quantised coefficients |
| --- | --- |
| Re-quantised from original pixels vs from decoded generation 1 | 4,089 of 4,096 |
| Decoded generation 1 vs decoded generation 2 (same quality again) | 4,096 of 4,096 |

Coefficients recomputed from decoded pixels landed within 0.16 of an exact integer (in step units). [Inference] The 7 mismatches in the first row likely come from my floating-point DCT differing from libjpeg's integer DCT at rounding ties. I did not verify this.

**Boundary conditions I tested or could not:**

- Higher quality does not rescue the pixel payload. At q=100 with 4:2:0 colour sampling, 52.8% of bits flipped. With `subsampling=0` (4:4:4, no colour downsampling), 38.1% flipped and the extracted bytes were still garbage (`b'=\xb5A\xbbPA\x83\xd1...'`). [Inference] The remaining damage comes from colour conversion and rounding. I did not isolate that. This was a single 176-bit sample.
- [Unverified] Flat or low-detail images. I only tested one noisy-gradient cover.

---

### Contrasting Cases

| Case | What was written, and where | Result (observed unless marked) | Why |
| --- | --- | --- | --- |
| A. PNG control | Payload in pixel LSBs, lossless save | Intact, `identical pixels: True` | No rounding between write and read |
| B. JPEG q=95 or q=75 | Same payload, JPEG round trip | 47.7% / 47.2% of bits flipped | Rounding step plus rebuilt pixels |
| C. JPEG q=100, 4:4:4 | Same payload | 38.1% of bits flipped, garbage | Still not clean; best case tested |
| D. **Non-example:** grayscale gen-1 → gen-2 | No pixel payload at all | 4,096/4,096 coefficients identical | The coefficient layer is stable under repeat compression |
| E. **Non-example** (logical, not run) | [Inference] A JPEG decoded to PNG, *then* LSB-embedded, and no lossy step after | Pixel LSB is legitimate here | The payload was written after the last rounding |

Case E is why the decision is "where was the payload written relative to the lossy step?" and not "is it JPEG?". Case D is why the next unit looks inside the file at the integers, not at the decoded pixels.

### Sweep Position and Cost/Yield

For a file that `file` and magic bytes confirm is JPEG (stated reason before each probe):

| Order | Probe | Reason to run it | Cost |
| --- | --- | --- | --- |
| 1 | `file`, first bytes | Type vs extension: the extension can lie | seconds |
| 2 | `exiftool`, `strings` (incl. UTF-16LE) | Metadata and APPn/COM carriers survive any recompression | seconds |
| 3 | Bytes after `ff d9` (EOI) | Appended data sits outside the scan | seconds |
| 4 | **Pixel-LSB extractor on decoded pixels** | **Only if step 1 shows the real type is lossless (PNG or BMP misnamed) or case E applies** | minutes, low yield on a true JPEG |

A null result from step 4 on a true JPEG only means "not in decoded pixel LSBs," bounded by the probes actually run. It does not mean "nothing hidden."

### Exit Check (Unassisted Production)

> [!question] Q1: Mechanism recall  
> In three sentences, explain why an LSB payload written in pixels does not survive a JPEG round trip. Use the words *block*, *quantisation*, and *coefficient*.
>
> > [!check]- Answer & Why  
> > Pixels are grouped into 8×8 blocks and re-expressed as 64 frequency weights. Each weight is divided by a table entry and rounded (quantisation), so the ±1 LSB edits, which are spread thin across all weights, mostly vanish and the decoder rebuilds pixels about 4–5 levels away from the originals. The stored integers (quantised coefficients) are the layer that persists. This answer needs the *why*: rounding destroys the signal first, then the rebuild buries what is left.

> [!question] Q2: Discrimination  
> Three files arrive: (a) a PNG renamed `photo.jpg`, (b) a true JPEG (`ff d8 ff`), (c) a PNG made by decoding a JPEG and then embedding LSBs. For each, say whether a pixel-LSB extractor is a justified early probe, with one reason.
>
> > [!check]- Answer & Why  
> > (a) Yes. Magic bytes decide, and it is a lossless PNG, so pixel LSB is on the table. (b) No, not as an early probe. Run the cheap container probes first. (c) Yes. The payload was written after the last lossy step, so LSBs are intact. The test is the position of the write relative to the rounding.

> [!question] Q3: Novel transfer  
> You run the round trip on a new image and your extractor returns the payload intact. What do you check before concluding "LSB survives JPEG"? When do you stop?
>
> > [!check]- Answer & Why  
> > Check that recompression really happened: the output starts with `ff d8 ff`, its size differs from the PNG's, and mean pixel change is above zero (we saw about 4–5). Also check for a lossless-mode flag or a copy instead of a re-encode. Stop and re-triage if after these checks the output pixels are identical to the input. That is the timebox's trigger: the encoder did not recompress.

> [!question] Q4: Spiral link (ch00.it05 and ch03.it01)  
> Using the "sum of sine waves" idea, why did random ±1 pixel toggling change all 64 weights a little, not a few weights a lot? And what in your ch03 extractor would you have to change to read the payload back after JPEG? (Hint: the answer is not a parameter.)
>
> > [!check]- Answer & Why  
> > Random pixel noise has no preferred pattern, so it contains every frequency in roughly equal measure. With an orthonormal transform the total squared change is conserved, 34 across the block, which averages about 0.53 per weight. Nothing in the extractor's *parameters* (channel, scan order, bit order) can fix this. The signal is gone, not scrambled. You would need to read the stored coefficient integers instead, which is the next unit's job.

### Retention Anchors

- **Primitives:** 8×8 block → DCT (64 frequency weights) → divide by $Q$ and round → quantised coefficient integers stored in the scan.
- **Causal edges:** rounding erases ±1 pixel edits → decoder rebuilds pixels about 4–5 levels away → extracted bits ≈ coin flip. Repeat compression leaves the integers unchanged (4,096/4,096).
- **Refuted:** "PNG→JPEG→PNG preserves LSB" (killed by garbage output, ≈47% flipped). "JPEG is smaller PNG" (killed by PNG identical vs JPEG about 4.1–4.9 mean change).
- **Decision rule:** ask where the payload was written relative to the last lossy step, then run cheap container probes before any pixel extractor on a true JPEG.
- **Open item:** supply a retired, archived challenge file to replace the lab sample.
- **Next:** ch04.it02 reads the stored coefficients directly, where hiding actually works in the lossy domain.
