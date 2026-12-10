## Error Level Analysis: What It Can and Cannot Tell You

> **Provenance label [Unverified]:** Every transcript below was produced in my sandbox (Ubuntu 24.04.5 LTS, Python 3.12.3, Pillow 13.0.0, numpy 2.5.4), not on the pinned Debian/Kali image. Networking was off, so I could not fetch a retired public challenge, and I will not invent one. The lab builds its own deterministic samples instead, so these are real outputs on synthetic files. I have not verified that the same numbers appear on Kali's `python3-pil`, because a different libjpeg build can shift them. Re-run the lab on your pinned image, then repeat the decision steps on a retired challenge image you have checked yourself.

### Advance Organizer

**Refreshers.** *ch04.it01:* a JPEG rounds each 8×8 block's frequency numbers to coarse steps (quantisation), which is why pixel LSB payloads die. *ch01.it02:* Tier 0 (`file`, metadata, `strings`) tells you what a file claims about itself.

**The problem this unit solves.** There are two different questions, and each needs different tools:

| Question | Example artifact | Right probe |
| --- | --- | --- |
| "Is something hidden in this file?" | text after EOI, a COM segment | Tier 0, EOI/trailer check, `strings` |
| "Was this image edited after its last save?" | a pasted region | EXIF-thumbnail comparison, then ELA |

ELA belongs only to the second question. Running it because "it's an image challenge" is the roulette signature.

**Cost/yield for this chapter's first probes** ([Inference]: my novice time estimates, not measured):

| Probe | Time | Yields payload evidence? | Yields edit evidence? |
| --- | --- | --- | --- |
| `file`, metadata, `strings` | ~1 min | yes | weak |
| EOI vs file size | ~1 min | yes | no |
| EXIF thumbnail vs main image | ~2 min | no | yes |
| ELA | ~5–10 min | **no** | yes |

> [!question] Entry Prediction  
> You have two JPEGs. One has a region pasted in from another photo. The other has a secret message appended after its EOI marker. You run ELA on both. Which one lights up, and could the other produce a bright patch anyway?
>
> > [!check]- Answer & Why  
> > Only the spliced one should show an anomaly. ELA measures how pixels change when you recompress them, and appended bytes never touch the pixels. Section 3 shows this with numbers (the payload file's ELA is identical to the clean file's). A bright patch *can* still appear in an unedited image wherever the content is naturally sharp or noisy, which is why every ELA claim needs a baseline.

### Intuition to Formalism (Concreteness Fading)

**Concrete.** Photocopy a photo. Photocopy the copy, and the second copy barely differs from the first, because the first pass already did most of the damage. Now tape a never-copied patch onto the copy and photocopy again. The fresh patch changes more than the rest, because it has not been through the same process.

**Representational.** Here are the observed numbers from the lab, defined below.

| File | What it really is | `mean_in` | `mean_out` | ratio |
| --- | --- | --- | --- | --- |
| `orig.jpg` | untouched | 0.35 | 0.92 | 0.38 |
| `splice_hist.jpg` | spliced | 4.15 | 0.95 | **4.36** |
| `splice_quiet.jpg` | spliced | 1.40 | 1.49 | 0.94 |
| `payload.jpg` | untouched pixels + hidden bytes | 0.35 | 0.92 | 0.38 |

**Abstract invariant.** Resave the JPEG once at quality $q$. The per-pixel error is

$$
e(x,y)=\max_{c\in\{R,G,B\}}\bigl|P_c(x,y)-P'_c(x,y)\bigr|
$$

where $P$ is the decoded original and $P'$ is the decoded resave. That error is the **recompression error**, and an ELA image is just $e$ multiplied by 20 so you can see it. ELA therefore shows **where recompression history differs between regions**. It does not show "where the edit is", and it knows nothing about bytes the decoder ignores.

### Worked Example: A Spliced Photo, Step by Step

**Base image:** sandbox Ubuntu 24.04.5, Pillow 13.0.0. For Kali, use `apt-get install -y python3-pil python3-numpy` and record the versions from `apt-cache policy` ([Unverified]: not run here). Pillow is the free equivalent; nothing licensed is needed.

```python
# make_samples.py -- builds 4 teaching JPEGs. Deterministic (fixed seeds).
import io, numpy as np
from PIL import Image, ImageDraw

def scene(seed, n=512):
    r = np.random.default_rng(seed); y, x = np.mgrid[0:n, 0:n]
    base = np.stack([x/n*200+20, y/n*180+30, (x+y)/(2*n)*150+50], -1)
    img = Image.fromarray(np.clip(base + r.normal(0, 6, base.shape), 0, 255).astype('uint8'))
    d = ImageDraw.Draw(img)
    for _ in range(25):
        x0, y0 = r.integers(0, 440, 2); w, h = r.integers(20, 70, 2)
        d.rectangle([x0, y0, x0+w, y0+h], fill=tuple(int(v) for v in r.integers(0, 255, 3)))
    return img

def jpg(img, q):
    b = io.BytesIO(); img.save(b, 'JPEG', quality=q); return b.getvalue()
def dec(b): return Image.open(io.BytesIO(b)).convert('RGB')

hist = jpg(scene(1), 60)                                   # a q60 "camera" history
orig = jpg(dec(hist), 95)                                  # untouched control
a = dec(hist); a.paste(scene(2).crop((48, 48, 168, 168)), (296, 296))
splice_hist = jpg(a, 95)                                   # splice into q60-history image
q85 = jpg(scene(1), 85)
b = dec(q85); b.paste(scene(2).crop((50, 50, 170, 170)), (300, 300))
splice_quiet = jpg(b, 85)                                  # splice, saved at one uniform quality
payload = b"TEACHING-PAYLOAD-NOT-A-REAL-FLAG"
com = b"\xff\xfe" + (len(payload)+2).to_bytes(2, 'big') + payload
i = orig.index(b"\xff\xda")                                # start-of-scan marker
payload_jpg = orig[:i] + com + orig[i:] + b"TRAILING:" + payload   # pixels untouched
for n, v in [("orig", orig), ("splice_hist", splice_hist), ("splice_quiet", splice_quiet), ("payload", payload_jpg)]:
    open(n + ".jpg", "wb").write(v)
```

```python
# ela.py FILE.jpg RESAVE_Q X0 Y0 X1 Y1  -- read-only; prints ELA stats inside/outside a box
import io, sys, numpy as np
from PIL import Image, ImageChops
f, q, x0, y0, x1, y1 = sys.argv[1], *map(int, sys.argv[2:7])
im = Image.open(f).convert('RGB')
b = io.BytesIO(); im.save(b, 'JPEG', quality=q); b.seek(0)          # recompress once at quality q
err = np.asarray(ImageChops.difference(im, Image.open(b).convert('RGB'))).max(axis=2)
m = np.zeros(err.shape, bool); m[y0:y1, x0:x1] = True
print(f"{f:17s} resave q{q}: mean_in={err[m].mean():5.2f} mean_out={err[~m].mean():5.2f} ratio={err[m].mean()/err[~m].mean():4.2f}")
Image.fromarray(np.clip(err*20, 0, 255).astype('uint8')).save(f"ela_{f[:-4]}_q{q}.png")   # x20 for viewing
```

**Step 1: hash the evidence first** (read-only discipline from CTF01). The reason is that ELA must never modify the file, and a later hash check proves it.

```
$ python3 make_samples.py; sha256sum *.jpg | tee before.txt | cut -c1-16,65-
882be8e90535df35  orig.jpg
2bb07f871e7808b5  payload.jpg
8b12035e7bbe5651  splice_hist.jpg
addf260fa6c63f89  splice_quiet.jpg
```

**Step 2: state the reason, then run.** The stated reason is: *"I'm asking whether a region has a different recompression history. I chose resave q90 first because a quality below the file's own save quality can expose a mismatch; I reject q95 as the first try because it equals the final save quality, so almost nothing changes."* (My rejection is checked in Step 3.)

```
$ python3 ela.py splice_hist.jpg 90 296 296 416 416
splice_hist.jpg   resave q90: mean_in= 4.15 mean_out= 0.95 ratio=4.36
$ python3 ela.py orig.jpg 90 296 296 416 416
orig.jpg          resave q90: mean_in= 0.35 mean_out= 0.92 ratio=0.38
```

**Step 3: check the rejected alternative and the next parameter.**

```
$ python3 ela.py splice_hist.jpg 95 296 296 416 416
splice_hist.jpg   resave q95: mean_in= 0.93 mean_out= 0.68 ratio=1.37
$ python3 ela.py splice_hist.jpg 75 296 296 416 416
splice_hist.jpg   resave q75: mean_in= 5.08 mean_out= 1.80 ratio=2.81
```

q95 gave a ratio of 1.37 (weak) and q90 gave 4.36 (strong), so the resave quality is a parameter, not a constant. The bounded grid is therefore **q ∈ {90, 75}**, and you stop there.

**Step 4: the stopping rule I set.** Call a region "anomalous" only if the ratio is ≥ 2.0 *and* the bright area is compact in the PNG. [Inference]: 2.0 is my choice for this lab, not a calibrated standard. The only untouched baseline I measured (`orig.jpg`) gave 0.38.

**Step 5: verify the evidence did not change.**

```
$ sha256sum *.jpg | diff - before.txt && echo "identical (ELA only reads)"
identical (ELA only reads)
```

**Mechanism.** [Inference]: this account fits the numbers but I did not test it separately. The base image went through a coarse q60 rounding, and the final q95 save mostly preserves it. Resaving at q90 then barely moves those settled blocks. The raw donor region never went through q60, so it moves more.

**Ledger entry:** *Claim:* region (296,296)–(416,416) has a different compression history from the rest. *Supporting artifact:* `ela_splice_hist_q90.png`, ratio 4.36. *Falsifying artifact:* an equal-sized box elsewhere in the same image with a similar ratio, or the original file.

**Timebox:** 10 min for a novice. **Stop and re-triage if:** ELA is uniform at q90 and q75. Record "ELA found nothing at q90 and q75" and move on. Do **not** write "unedited".

```mermaid
flowchart TD
  Q{"What question am I asking?"}
  Q -->|"Is something hidden?"| T0["Tier 0 + EOI/trailer + strings"]
  Q -->|"Was it edited?"| TH["EXIF thumbnail vs main image"]
  TH --> E["ELA at q90, then q75 (timebox 10 min)"]
  E -->|"ratio >= 2 and compact"| L1["Ledger: edit evidence; find a falsifier"]
  E -->|"uniform"| L2["Ledger: ELA found nothing; re-triage"]
  T0 -.->|"ELA is not a payload probe"| E
```

### First-Principles Mechanism & Misconceptions

**Why ELA is blind to appended bytes.** ELA decodes the image, resaves it, and subtracts. The decoder stops at EOI (FFD9) and skips COM segments, so neither carrier can influence $e(x,y)$.

**Misconception 1: "A bright ELA region marks hidden data."**

> [!question] Predict  
> `payload.jpg` carries 32 bytes in a COM segment plus a 41-byte trailer after EOI. Predict its ELA numbers compared with `orig.jpg`.
>
> > [!check]- Refute & Repair  
> > **Observed (kills the hypothesis):**
> >
> > 
> >
> > ```
> > $ python3 ela.py payload.jpg 90 296 296 416 416
> > payload.jpg       resave q90: mean_in= 0.35 mean_out= 0.92 ratio=0.38
> > orig vs payload ELA arrays identical: True
> > ```
> >
> > The numbers match `orig.jpg` exactly, and the error arrays are bit-for-bit equal. Tier 0 finds the payload in seconds:
> >
> > 
> >
> > ```
> > payload.jpg: JPEG image data, ... comment: "TEACHING-PAYLOAD-NOT-A-REAL-FLAG", baseline, ...
> > last FFD9 at 34314  file size 34357  bytes after EOI: 41
> > ```
> >
> > **Repair:** ELA answers "did compression history differ?", and the hidden-data question goes to Tier 0 and the EOI check. **Scope limit:** I did not test coefficient-domain embedding (steghide or F5 from earlier units). [Unverified] whether ELA reacts to it, so treat ELA as uninformative for payloads either way.

**Misconception 2: "A uniform ELA result proves the image is unedited."** `splice_quiet.jpg` really is spliced (we built it), yet its ELA is flat:

```
$ python3 ela.py splice_quiet.jpg 90 296 296 416 416
splice_quiet.jpg  resave q90: mean_in= 1.40 mean_out= 1.49 ratio=0.94
$ python3 ela.py splice_quiet.jpg 75 296 296 416 416
splice_quiet.jpg  resave q75: mean_in= 3.13 mean_out= 3.41 ratio=0.92
$ python3 ela.py splice_quiet.jpg 95 296 296 416 416
splice_quiet.jpg  resave q95: mean_in= 0.80 mean_out= 0.99 ratio=0.81
```

A uniform result is bounded by the probes run (q90, q75, q95 here). The one thing it supports is that *ELA found nothing*.

### Third Evidence Source: EXIF Thumbnail vs Main Image

The EXIF thumbnail (an APP1 segment, from Chapter 4's carrier list) is a tiny JPEG stored inside the file. It is a **separate artifact** with its own failure modes. [Unverified]: I believe some editors leave an old thumbnail in place, but I have not confirmed this for any specific program. This lab builds the thumbnail itself, so it shows the mechanism, not how common it is.

`thumb.py` (audit-level: you can follow it, not yet write it) walks markers, finds `Exif`, follows IFD1 to the thumbnail offset and length, and compares at 128×128:

```python
import io, struct, numpy as np
from PIL import Image
E = open('splice_hist.jpg','rb').read(); U = open('orig.jpg','rb').read()

def build_app1(thumb_jpeg):
    hdr = b"II*\x00" + struct.pack("<I", 8)
    ifd0 = struct.pack("<H", 0) + struct.pack("<I", 14)
    thumb_off = 14 + 2 + 3*12 + 4
    ifd1 = struct.pack("<H", 3)
    ifd1 += struct.pack("<HHII", 0x0103, 3, 1, 6)
    ifd1 += struct.pack("<HHII", 0x0201, 4, 1, thumb_off)
    ifd1 += struct.pack("<HHII", 0x0202, 4, 1, len(thumb_jpeg))
    ifd1 += struct.pack("<I", 0)
    body = b"Exif\x00\x00" + hdr + ifd0 + ifd1 + thumb_jpeg
    return b"\xff\xe1" + struct.pack(">H", len(body)+2) + body

def with_thumb(main, src_for_thumb):
    t = io.BytesIO(); Image.open(io.BytesIO(src_for_thumb)).convert('RGB').resize((128,128)).save(t,'JPEG',quality=85)
    return main[:20] + build_app1(t.getvalue()) + main[20:]

def read_exif_thumb(jpg):
    p = 2
    while jpg[p] == 0xFF:
        m = jpg[p+1]; L = struct.unpack(">H", jpg[p+2:p+4])[0]
        seg = jpg[p+4:p+2+L]
        if m == 0xE1 and seg[:6] == b"Exif\x00\x00":
            t = seg[6:]; assert t[:2] == b"II"
            ifd0 = struct.unpack("<I", t[4:8])[0]; n0 = struct.unpack("<H", t[ifd0:ifd0+2])[0]
            ifd1 = struct.unpack("<I", t[ifd0+2+12*n0: ifd0+6+12*n0])[0]
            n1 = struct.unpack("<H", t[ifd1:ifd1+2])[0]; tags = {}
            for k in range(n1):
                tag, typ, cnt, val = struct.unpack("<HHII", t[ifd1+2+12*k: ifd1+14+12*k]); tags[tag] = val
            return t[tags[0x201]: tags[0x201]+tags[0x202]], p, L
        p += 2 + L
    return None

def compare(name, jpg):
    th, off, L = read_exif_thumb(jpg)
    T = np.asarray(Image.open(io.BytesIO(th)).convert('RGB')).astype(int)
    M = np.asarray(Image.open(io.BytesIO(jpg)).convert('RGB').resize((128,128))).astype(int)
    d = np.abs(T-M).mean(axis=2)
    print(f"{name:34s} APP1 at offset {off}, len {L}, thumb {len(th)} B | mean|thumb-main| in box={d[74:104,74:104].mean():5.2f} outside={np.delete(d.ravel(), [r*128+c for r in range(74,104) for c in range(74,104)]).mean():5.2f}")

compare("honest: thumb made from spliced E", with_thumb(E, E))
compare("stale: thumb made from untouched U", with_thumb(E, U))
```

```
honest: thumb made from spliced E  APP1 at offset 20, len 3731, thumb 3667 B | mean|thumb-main| in box= 2.97 outside= 4.13
stale: thumb made from untouched U APP1 at offset 20, len 3532, thumb 3468 B | mean|thumb-main| in box=84.28 outside= 4.10
```

(The box in 128×128 coordinates is 74..104, which is 296..416 divided by 4.) A mismatch localised to one region (84.28 against a background of 4.10) is evidence the main image changed after the thumbnail was written, or that the thumbnail was swapped. An attacker can rewrite the thumbnail too, so a *match* proves nothing, just as uniform ELA proves nothing.

**Ordering reason:** run the thumbnail check *before* ELA. It costs about 2 minutes, and if it localises a region, ELA becomes a targeted second opinion instead of a fishing trip.

### Contrasting Cases

| Case | ELA ratio (q90) | Thumbnail evidence | What it supports | What it does **not** support | Falsifier |
| --- | --- | --- | --- | --- | --- |
| `splice_hist.jpg` (spliced) | **4.36** | — | a region with different compression history | that the region holds data; a *malicious* edit | equal-sized box elsewhere with a similar ratio; the original file |
| `splice_quiet.jpg` (spliced) | 0.94 (also 0.92 at q75, 0.81 at q95) | — | "ELA found nothing at q90/q75/q95" | "unedited" | any probe that finds a mismatch (e.g., a stale thumbnail) |
| `orig.jpg` (untouched, **baseline**) | 0.38 | — | nothing; it is the baseline | "edited" | — |
| `payload.jpg` (**non-example**: payload, no edit) | 0.38, identical to `orig` | — | nothing about the payload | any claim about hidden data | Tier 0 `comment:` and 41 bytes after EOI |

Reading across rows: `orig.jpg` and `payload.jpg` are indistinguishable to ELA, and so are `orig.jpg` and `splice_quiet.jpg` (both below 2.0). Only one of the four files, `splice_hist.jpg`, separates itself, and it does so on edit evidence only.

**Selection-bias warning.** In real use you do not know the box in advance. If you draw it around whatever looks bright, the ratio is inflated by construction, so the falsifier is to measure equal-sized boxes elsewhere first.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> In one or two sentences, say what quantity an ELA image displays, and why appended bytes cannot change it.
>
> > [!check]- Answer & Why  
> > It displays the per-pixel difference between the decoded image and the same image after one resave at quality $q$ (recompression error), scaled for visibility. The decoder ignores bytes after EOI and COM segments, so the pixels, and therefore $e(x,y)$, are unchanged. This was the identical-arrays result for `payload.jpg` and `orig.jpg`.

> [!question] 2. Discrimination  
> You get a flat ELA at q90 and q75 (ratios 0.9 and 1.0). Which ledger line is correct? (a) "Image is unedited." (b) "ELA found nothing at q90 and q75; re-triage." (c) "No hidden data."
>
> > [!check]- Answer & Why  
> > (b). `splice_quiet.jpg` was a real splice with a ratio of 0.94, so (a) is falsified by an observed case. (c) is wrong because ELA does not probe payload carriers at all.

> [!question] 3. Novel transfer  
> A challenge says "a stamp was added to this photo; where?" and the file's Tier 0 output shows an editing program in its Software tag. Write your stated reason, your first two probes in order, and a timebox with a stop condition.
>
> > [!check]- Answer & Why  
> > Reason: the question is about edits (not payloads) and the metadata names an editor. Probe 1: EXIF thumbnail vs main, about 2 minutes, because it is cheap and may localise a region. Probe 2: ELA at q90 then q75, timebox 10 minutes. Stop condition: uniform at both qualities, so record "ELA found nothing at q90/q75" and re-triage. You add a control box to avoid selection bias, as above.

> [!question] 4. Spiral link (ch04.it01 and ch01.it02)  
> Name the one JPEG mechanism that both destroys pixel-LSB payloads (ch04.it01) and produces the signal ELA visualises. Then say which ch01.it02 tool would have found `payload.jpg`'s message without ELA.
>
> > [!check]- Answer & Why  
> > Quantisation, the lossy rounding of per-block frequency values: an LSB flip is erased by it, and ELA's resave error is the movement caused by re-rounding. Tier 0 would find the message: `file` printed the comment (observed above), and `strings` would show the plain text. (`exiftool` is the Tier 0 tool; it was not installed in my sandbox, so I used `file` and could not run `exiftool` here.)

### Retention Anchors

- **Primitive:** recompression error $e(x,y)$ = decoded pixels minus pixels after one resave at quality $q$ (shown ×20).
- **Primitive:** ELA is **edit** evidence about *differing compression history*, never payload evidence.
- **Causal edge:** differing history between regions → differing movement on resave → ratio ≥ 2.0 and compact (lab threshold, [Inference]).
- **Causal edge:** appended and COM bytes are skipped by the decoder → ELA identical → use Tier 0 and the EOI check.
- **Refuted:** "bright ELA = hidden data" (`payload.jpg` identical to `orig.jpg`).
- **Refuted:** "uniform ELA = unedited" (`splice_quiet.jpg`, 0.94 / 0.92 / 0.81).
- **Habit:** state the reason before every tool; resave quality is a bounded parameter (q90, q75); the timebox is 10 minutes; a null result is bounded by the probes you ran.

**Next:** ch05.it01 starts the audio side of the sweep.
