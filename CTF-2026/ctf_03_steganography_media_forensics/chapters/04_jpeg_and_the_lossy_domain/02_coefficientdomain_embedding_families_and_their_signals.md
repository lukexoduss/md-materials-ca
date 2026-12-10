## Coefficient-Domain Embedding Families and Their Signals

### Advance Organizer

**Where you are.** Chapter 4 (JPEG and the Lossy Domain), unit 22 of 36. In the bounded sweep you already have the structure probes behind you: signature and type, metadata, strings, and nothing hiding after the end-of-image marker `FFD9`. This unit adds the first *statistical* probe that works inside a JPEG.

**Two refreshers.**

- ch04.it01: JPEG rounds frequency numbers (quantisation), which erases pixel LSBs, so JPEG-aware tools write into the numbers that survive the rounding.
- ch03.it03: LSB replacement equalises the counts of paired values $(2k, 2k+1)$, and a chi-square statistic scores how equal they are.

**Terms you need, defined once.**

- A JPEG stores each 8×8 pixel block as 64 integers called **coefficients**. Each one says how much of one wave pattern is in the block.
- Slot 0 is the **DC** coefficient (the block's average brightness). The other 63 are **AC** coefficients.
- Most AC coefficients are 0 or ±1.
- A **coefficient histogram** is a count of how many AC slots in the whole image hold each value. We read the bins $-4 \dots +4$.

**Problem solved.** A JPEG arrives with nothing in its structure. You need a one-minute probe that tells you whether to look harder inside the coefficients, and you must know what that probe cannot tell you. Every probe starts with a stated reason: *"Because ⟨artifact⟩, I run ⟨probe⟩, expecting outcome A, B or C."* A probe run without that line is the roulette signature.

> [!question] Entry Prediction  
> A tool overwrites the LSB of AC coefficients with payload bits, skipping the values 0 and 1. It embeds 2,400 bytes. You compare the stego JPEG with its clean twin (the same photo, no payload).  
> (a) Does the ch03.it03 pair test on **decoded pixels** score the two files differently?  
> (b) In the coefficient histogram, which bins trade counts with each other, and does the bin for $+1$ move?
>
> Commit to an answer before opening the check.
>
> > [!check]- Answer & Why  
> > (a) No. Both files score the same, within about 1%. A coefficient edit is spread across all 64 pixels of the block as small fractional shifts, then rounded. It never produces the "pair of pixel values becomes equal" pattern the pixel test looks for.  
> > (b) The pairs $(2k, 2k+1)$ trade counts, such as $(-2,-1)$ and $(2,3)$. The tool skips 0 and 1, so the 0 bin and the $+1$ bin never move. The $-1$ bin does move, because $-1$ is not skipped, so the histogram loses its left-right mirror symmetry around 0. Both are measured below.

---

### Concrete-to-Abstract Model

#### Concrete: what a clean histogram looks like

The cover is a 512×512 public-domain NASA photo saved as JPEG at quality 75, which gives 4,096 blocks and $4096 \times 63 = 258{,}048$ AC slots. Observed counts, all AC-luma:

| bin | −4 | −3 | −2 | −1 | 0 | +1 | +2 | +3 | +4 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cover.jpg | 1084 | 1726 | 3231 | 9994 | 216148 | 9834 | 3267 | 1720 | 1095 |

Three properties of the clean file matter later:

1. The 0 bin dominates (83.8% of slots).
2. Counts fall steadily away from 0.
3. The left and right sides mirror each other: $-1$ is 9994 and $+1$ is 9834.

#### Representational: four rules, four footprints

| Family | Rule (what the tool does) | What it conserves | Footprint in the histogram |
| --- | --- | --- | --- |
| **JSteg** | Overwrites the LSB of every AC coefficient except 0 and 1, in order | The sum of each pair $(2k,2k+1)$ | Pair equalisation; mirror symmetry broken at $\pm1$, $\pm2$ |
| **F5** | Lowers a coefficient's *magnitude* by 1 to flip its parity. A coefficient that reaches 0 ("shrinkage") is skipped and the bit is re-embedded | Nothing | 0 bin grows, $\pm1$ bins shrink |
| **steghide** | Swaps coefficient *values* between positions, chosen by a matching algorithm | Bin counts (a swap only permutes values) | Almost none |
| **OutGuess** | Embeds at key-chosen random positions, then uses the leftover coefficients to repair the histogram | Bin counts, approximately | Almost none |

```mermaid
flowchart TD
  A["AC-luma histogram, bins -4..+4"] --> B{"Mirror-symmetric about 0?<br/>z = (L-R)/sqrt(L+R) for v=1,2"}
  B -- "|z| > 4 at v=1 or v=2" --> C["Pair equalisation or magnitude shrinkage<br/>JSteg-style or F5-style: coefficient-domain payload likely"]
  B -- "|z| <= 4" --> D{"Clean twin available?"}
  D -- "yes: compare bins" --> E["0 bin up and +-1 down: F5-style<br/>Bins identical: steghide/OutGuess-class OR clean"]
  D -- "no" --> F["First-order null. NOT clean.<br/>Log the bounds, fall through to the passphrase-gated probe"]
  E --> F
```

**Invariant.** Every coefficient-domain rule is bookkeeping on histogram bins. The signal sits in whichever bin counts the rule does *not* conserve. A rule that conserves all of them (swap, repair) leaves nothing for a first-order histogram to see.

---

### Worked → Faded Practice + Misconception Repair

#### Provenance and environment (read before trusting any number)

> **Provenance.** I did not fetch a retired CTF challenge for this unit. The artifact is a lab pair built from `skimage.data.astronaut()`, a NASA photo in the public domain, so the ground truth is known. Before this becomes a graded task, swap in a retired challenge JPEG and re-record the transcript `[Unverified: no specific retired JPEG using these tools was located]`.  
> **Environment.** Everything below was observed on Ubuntu 24.04.5 LTS, not on your pinned Debian/Kali image. Package names are the same. Re-run in your pinned image and treat *your* transcript as the unit of record. Your cover hash may differ if your libjpeg build differs.  
> **Free equivalents.** Everything here is free (`steghide`, `outguess`, Python packages). No licensed tool is needed.

**Build the lab** (observed versions: steghide 0.5.1-15, outguess 1:0.4-2, Python 3.12.3, jpeglib 1.0.2, numpy 2.5.4, Pillow 13.0.0.post1, scikit-image 0.26.0, scipy 1.18.1):

```bash
apt-get install -y steghide outguess
pip install --break-system-packages jpeglib scikit-image numpy pillow scipy

python3 - <<'EOF'
from skimage import data; from PIL import Image
Image.fromarray(data.astronaut()).save("cover.jpg", quality=75, subsampling=0)
import random; random.seed(1)
w="the quick brown fox jumps over lazy dog field notes lab payload sample text".split()
open("short.txt","w").write(" ".join(random.choice(w) for _ in range(30))[:200])
open("long.txt","w").write(" ".join(random.choice(w) for _ in range(1500))[:6000])
EOF
head -c 2400 long.txt > mid.txt
sha256sum cover.jpg                  # before: record it
```

```text
5a03c6cfec5ef0e42bb6a734ab6c8015b728ccd412d07ebffbcb0738fe748574  cover.jpg
```

```bash
steghide embed -cf cover.jpg -ef mid.txt -sf st_mid.jpg -p lab -f     # also short.txt -> st_short.jpg, long.txt -> st_long.jpg
outguess -k lab -d mid.txt cover.jpg og_mid.jpg
```

```text
Correctable message size: 19920 bits, 48.38%
Total bits changed: 18524 (change 9487 + bias 9037)
Writing og_mid.jpg....
```

OutGuess refused the 6,000-byte payload. It printed `Extracting usable bits: 41177 bits`, then `steg_embed: message larger than correctable size 48000 > 19920`, exited with code 1, and left a 0-byte file. It reserves about half its capacity to repair the histogram.

JSteg and F5 are not in the Debian/Ubuntu archive, so `sims.py` is my own minimal re-implementation. It is not the original tools: AC-luma only, sequential order, raw (unencrypted) ASCII payload, no matrix encoding for F5. Read it, do not write it:

```python
# sims.py — lab re-implementations (NOT the original tools). AC-luma only, sequential order.
import numpy as np, jpeglib
def bits_of(path):
    b = open(path,'rb').read()
    return [(byte >> (7-i)) & 1 for byte in b for i in range(8)]   # MSB-first
def jsteg(cover, payload, out):
    j = jpeglib.read_dct(cover); c = j.Y.copy()
    flat = c.reshape(-1, 64)                      # one row per block; index 0 = DC
    bits = bits_of(payload); k = 0
    for blk in range(flat.shape[0]):
        for z in range(1, 64):
            v = int(flat[blk, z])
            if v in (0, 1): continue              # JSteg skips 0 and 1
            if k >= len(bits): break
            flat[blk, z] = (v & ~1) | bits[k]; k += 1
        if k >= len(bits): break
    j.Y = flat.reshape(c.shape); j.write_dct(out); return k, len(bits)
def f5ish(cover, payload, out):
    j = jpeglib.read_dct(cover); c = j.Y.copy()
    flat = c.reshape(-1, 64)
    bits = bits_of(payload); k = 0; shrunk = 0
    for blk in range(flat.shape[0]):
        for z in range(1, 64):
            v = int(flat[blk, z])
            if v == 0: continue
            if k >= len(bits): break
            lsb = (v & 1) if v > 0 else 1 - (abs(v) & 1)
            if lsb != bits[k]:
                v = v - 1 if v > 0 else v + 1     # decrement magnitude
                flat[blk, z] = v
                if v == 0: shrunk += 1; continue  # shrinkage: re-embed same bit next
            k += 1
        if k >= len(bits): break
    j.Y = flat.reshape(c.shape); j.write_dct(out); return k, len(bits), shrunk
if __name__ == "__main__":
    print("jsteg short", jsteg("cover.jpg","short.txt","js_short.jpg"))
    print("jsteg mid  ", jsteg("cover.jpg","mid.txt","js_mid.jpg"))
    print("f5ish short", f5ish("cover.jpg","short.txt","f5_short.jpg"))
    print("f5ish mid  ", f5ish("cover.jpg","mid.txt","f5_mid.jpg"))
```

```text
jsteg short (1328, 1328)
jsteg mid   (19200, 19200)
f5ish short (1328, 1328, 466)
f5ish mid   (19200, 19200, 6125)
```

The probe tool, also audit-level. `ac()` flattens the AC slots, `cmd_hist` prints bin counts, `cmd_sym` is the mirror test, `cmd_pixel` is the ch03.it03 test on decoded pixels, and `cmd_pairs` is the pair test restricted to the touched blocks (a lab-only luxury):

```python
# cf.py
import sys, numpy as np, jpeglib
from PIL import Image
from scipy.stats import chi2

def ac(path, nblocks=None):
    """All luma AC coefficients (the 63 non-[0][0] slots of every 8x8 block), as one flat array."""
    y = jpeglib.read_dct(path).Y.astype(np.int64).reshape(-1, 64)   # one row per block; column 0 = DC
    return y[:nblocks, 1:].ravel()

def pairs_stat(ev, od):
    """Sum of (a-b)^2/(a+b) over value pairs (2k,2k+1). Small = equalised, large = natural."""
    a, b = np.asarray(ev, float), np.asarray(od, float)
    k = (a + b) >= 10
    return float((((a - b) ** 2) / (a + b))[k].sum()), int(k.sum())

def cmd_hist(files):
    print("file".ljust(14), *[f"{v:>7}" for v in range(-4, 5)], "  nonzero")
    for f in files:
        c = ac(f)
        print(f.ljust(14), *[f"{int((c == v).sum()):>7}" for v in range(-4, 5)], f"{int((c != 0).sum()):>9}")

def cmd_pixel(files):                      # ch03.it03 test, applied to decoded pixels (R channel)
    for f in files:
        r = np.asarray(Image.open(f).convert("RGB"))[:, :, 0].ravel()
        h = np.bincount(r, minlength=256)
        s, df = pairs_stat(h[0::2], h[1::2])
        print(f.ljust(14), f"pixel-R stat={s:9.1f}  pairs(df)={df}")

def cmd_pairs(cover, files):               # same test on coefficient pairs, only inside the touched prefix
    for f in files:
        a = jpeglib.read_dct(cover).Y.reshape(-1, 64); b = jpeglib.read_dct(f).Y.reshape(-1, 64)
        nb = int(np.where((a != b).any(axis=1))[0].max()) + 1
        out = []
        for p in (cover, f):
            c = ac(p, nb)
            ev = [int((c == 2*k).sum())   for k in range(-4, 4) if k != 0]
            od = [int((c == 2*k+1).sum()) for k in range(-4, 4) if k != 0]
            out.append(pairs_stat(ev, od))
        print(f.ljust(14), f"blocks touched={nb:5d}/4096  cover stat={out[0][0]:8.1f}  this file stat={out[1][0]:8.1f}")

def cmd_sym(files):                        # sign-symmetry check: z_v = (L-R)/sqrt(L+R), L=count(-v), R=count(+v)
    print("file".ljust(14), *[f"z(v={v})".rjust(8) for v in (1, 2, 3, 4)], "  verdict (flag if |z1| or |z2| > 4)")
    for f in files:
        c = ac(f); z = []
        for v in (1, 2, 3, 4):
            L, R = int((c == -v).sum()), int((c == v).sum()); z.append((L - R) / np.sqrt(L + R))
        flag = "FLAG" if max(abs(z[0]), abs(z[1])) > 4 else "no flag"
        print(f.ljust(14), *[f"{x:8.2f}" for x in z], " ", flag)

{"hist": lambda a: cmd_hist(a), "pixel": lambda a: cmd_pixel(a), "pairs": lambda a: cmd_pairs(a[0], a[1:]), "sym": lambda a: cmd_sym(a)}[sys.argv[1]](sys.argv[2:])
```

*Why the flag rule is* $|z| > 4$. For bin counts $L$ and $R$ on the two sides of 0, $z = (L-R)/\sqrt{L+R}$ is how many "noise units" apart they are. The clean cover scores $|z| \le 1.14$. Four is a deliberately wide margin. It was set by reading one clean image, so treat it as a starting threshold, not a law `[Unverified generality]`.

---

#### Worked example: the null result that is not "clean"

**Reason line.** *Because `st_mid.jpg` is a valid JPEG with a clean structure sweep, I run the histogram probe, expecting (A) a mirror-broken histogram, (B) a zero-bin spike, or (C) nothing. Timebox: 20 minutes in total; this probe takes about 1 minute to run and about 4 to read.*

**Step 1: run it.**

```bash
python3 cf.py hist cover.jpg st_mid.jpg og_mid.jpg js_mid.jpg f5_mid.jpg
```

```text
file                -4      -3      -2      -1       0       1       2       3       4   nonzero
cover.jpg         1084    1726    3231    9994  216148    9834    3267    1720    1095     41900
st_mid.jpg        1090    1718    3227   10000  216148    9834    3267    1713    1104     41900
og_mid.jpg        1098    1712    3187   10034  216155    9827    3270    1722    1119     41893
js_mid.jpg        1353    1457    5610    7615  216148    9834    2945    2042    1044     41900
f5_mid.jpg         972    1606    2623    8188  222273    7495    2921    1455    1039     35775
```

**Step 2: read the steghide row.** The 0 bin and the nonzero total are identical to the cover. No bin differs by more than 9 counts. That is outcome C, which is exactly what a rule that swaps values predicts.

**Step 3: run the mirror test.**

```bash
python3 cf.py sym cover.jpg st_mid.jpg og_mid.jpg js_mid.jpg f5_mid.jpg
```

```text
file             z(v=1)   z(v=2)   z(v=3)   z(v=4)   verdict (flag if |z1| or |z2| > 4)
cover.jpg          1.14    -0.45     0.10    -0.24   no flag
st_mid.jpg         1.18    -0.50     0.09    -0.30   no flag
og_mid.jpg         1.47    -1.03    -0.17    -0.45   no flag
js_mid.jpg       -16.80    28.81    -9.89     6.31   FLAG
f5_mid.jpg         5.53    -4.00     2.73    -1.49   FLAG
```

**Step 4: decide, and write the bound.** `st_mid.jpg` gets "no flag". That does **not** mean clean, because steghide's rule conserves exactly what this probe measures. The ledger line reads: *"Coefficient first-order: null. Bounded by: AC-luma only, whole image, bins −4…+4, z-threshold 4. Not run: chroma, second-order statistics, any reference comparison."* Then you fall through to the passphrase-gated probe (ch04.it03). You do not stop at "clean".

**Step 5: ground truth, for the lab only.** Extract with the known lab passphrase and compare hashes:

```bash
steghide extract -sf st_mid.jpg -p lab -xf back_st.txt -f
outguess -k lab -r og_mid.jpg back_og.txt
sha256sum mid.txt back_st.txt back_og.txt | cut -c1-16,65-
```

```text
wrote extracted data to "back_st.txt".
Steg retrieve: seed: 144, len: 2400
d418e3900a0280f9  mid.txt
d418e3900a0280f9  back_st.txt
d418e3900a0280f9  back_og.txt
```

Both payloads are byte-identical to the original. A file with a "no flag" histogram carried 2,400 bytes. That is the falsifying artifact for "no anomaly means no payload".

**Alternatives rejected at Step 4:** concluding "clean" (killed by Step 5); running `steghide extract` with random guesses right now (roulette, since no passphrase plan exists yet; ch04.it03 builds a bounded one).

---

#### Faded practice

> [!question] Faded step A: name the family from counts alone  
> You are handed one unlabeled file with no twin. Its AC-luma counts are: $-2$: 5610, $-1$: 7615, $+1$: 9834, $+2$: 2945.
>
> 1. Compute $z_1 = (L-R)/\sqrt{L+R}$ for $v=1$ and the same for $v=2$.
> 2. Does the flag rule fire?
> 3. Which rule from the family table fits, and which bin pair do you tell the team is the evidence?
>
> > [!check]- Answer & Why
> >
> > 1. $z_1 = (7615-9834)/\sqrt{17449} = -2219/132.1 \approx -16.8$ and $z_2 = (5610-2945)/\sqrt{8555} = 2665/92.5 \approx +28.8$. These match the `js_mid.jpg` row in the transcript.
> > 2. Yes, both are far above 4.
> > 3. JSteg-style pair equalisation. The $(-2,-1)$ pair is traded: $-2$ gained 2,379 and $-1$ lost 2,379. The $+1$ bin is untouched at 9834, so the right side stays put while the left side changes. That one-sided movement is what breaks the mirror. A file with no twin still gives itself away because a clean photo mirrors itself, and the twin is only needed when the signal is subtle.

> [!question] Faded step B: the short payload  
> `js_short.jpg` carries 166 bytes using the same JSteg-style rule. Its $z$ values are $v=1$: $-0.18$, $v=2$: $+2.27$, $v=3$: $-1.04$, $v=4$: $+0.77$.
>
> 1. Does the flag rule fire?
> 2. Cover-versus-stego bin differences are only a few hundred counts. What does the unit's stated threshold force you to write in the ledger?
> 3. What is the next move?
>
> > [!check]- Answer & Why
> >
> > 1. No. Both $|z_1|$ and $|z_2|$ are below 4 (the largest is 2.27 at $v=2$, about two noise units, which is within the range a clean file can produce).
> > 2. "No anomaly at threshold 4" and a bound: the whole-image test has a **detection limit**. 166 bytes is 1,328 bits, about 4.1% of the 32,066 usable slots (all AC values except 0 and $+1$). It touched 291 of 4,096 blocks. Averaging over all 4,096 blocks dilutes a signal that lives in the first 7% of them.
> > 3. Fall through to ch04.it03. In the lab, the pair statistic restricted to the touched blocks drops from 240.5 (cover) to 9.3, a clear signal. In a real challenge you do not know which blocks were touched, so that restricted test cannot be run as written. Sliding a window of blocks across the file to find such a region is an extension I did not run `[Unverified]`.

---

#### Misconception repair

**Wrong hypothesis: "A pixel-domain chi-square test will find coefficient-domain stego."** Kill it with data. Same files, same ch03.it03 test, decoded R channel:

```bash
python3 cf.py pixel cover.jpg st_short.jpg st_mid.jpg js_short.jpg js_mid.jpg f5_mid.jpg
```

```text
cover.jpg      pixel-R stat=  22235.3  pairs(df)=128
st_short.jpg   pixel-R stat=  22236.8  pairs(df)=128
st_mid.jpg     pixel-R stat=  21269.5  pairs(df)=128
js_short.jpg   pixel-R stat=  22198.5  pairs(df)=128
js_mid.jpg     pixel-R stat=  22068.7  pairs(df)=128
f5_mid.jpg     pixel-R stat=  21973.9  pairs(df)=128
```

The clean cover scores 22235.3, and `st_short.jpg` (stego) scores 22236.8. Every file, with or without payload, sits near 22,000 against 128 pairs. No file looks equalised and none stands out. The test has no information about these payloads. `js_mid.jpg`, which has 60% of its usable slots overwritten, scores 22068.7, within 1% of the clean file. This is why the pixel test is the rejected alternative in the sweep.

**Wrong belief: "No histogram anomaly means no payload."** Killed by Step 5 above: the steghide file with a clean-looking histogram returned 2,400 identical bytes. A null result is bounded by the probes you ran, and this probe cannot see swap-based or repair-based rules.

**A side note on OutGuess.** The `og_mid.jpg` bins differ from the cover by up to 44 counts, but OutGuess also re-encodes the JPEG (its output has 4:2:0 chroma subsampling, while the cover is 4:4:4). Some of that difference comes from the re-encode, not the payload. I did not separate the two.

**Honest limits of the simulations.** My payloads are raw ASCII, so bit values are biased (every byte's top bit is 0). Real steghide and OutGuess encrypt, which makes bits uniform. The $\pm1$ asymmetry in `f5_mid.jpg` ($z=5.53$) may be partly that bias `[Inference]`. Real F5 also uses matrix encoding, which changes fewer coefficients per bit, so real F5 footprints should be smaller than my numbers `[Inference]`.

**Timebox table for a novice (20 minutes total).**

| Step | Minutes | Stop and re-triage if |
| --- | --- | --- |
| Install tools or confirm the pinned image works | 5 | Install fails twice: stop, report the error |
| `hist` + `sym`, read both | 5 | Both show "no flag": fall through now, do not stare longer |
| If FLAG: identify the pair or bin that moved | 5 | You cannot name a bin pair: log "anomaly, unattributed" and move on |
| Write the ledger line with its bounds | 3 |  |
| Reserve | 2 | The 20-minute total is reached: fall through to ch04.it03 regardless |

---

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> A teammate says: "I ran the pixel chi-square on this stego JPEG and the score matched a clean photo, so it's clean."  
> (a) In two sentences, explain *causally* why that test is blind here, and why the histogram probe is also blind to a steghide payload.  
> (b) A new JPEG's mirror test gives $z_1 = -0.3$, $z_2 = +0.8$ and an unremarkable 0 bin. Write the ledger entry and the next action.  
> (c) Name one bin signal that would distinguish a JSteg-style file from an F5-style file *if you have a clean twin*.
>
> > [!check]- Answer & Why  
> > (a) A coefficient edit is spread over all 64 pixels of a block as fractional shifts and then rounded, so the pairs-of-pixel-values pattern never forms; the pixel test cannot see it (clean file 22235.3, `js_mid` 22068.7). The histogram probe checks bin counts, and steghide's value swaps conserve those counts by construction (0 bin and nonzero total identical to the cover), so no bin moves enough to flag.  
> > (b) "Coefficient first-order, AC-luma, whole image, $|z|$ threshold 4: no flag. Not run: chroma, second-order, any reference comparison. Payload not excluded." Next action: the passphrase-gated probe, ch04.it03. Do not conclude clean.  
> > (c) With a twin: JSteg-style conserves the 0 bin and the $+1$ bin and moves counts between the two members of a pair, so $\Delta(-2) = -\Delta(-1)$ (here $+2379$ and $-2379$). F5-style grows the 0 bin by the shrinkage count (here $+6125$, matching the 6,125 shrunk coefficients exactly) and lowers the nonzero total by the same amount ($41900 \to 35775$). A conserved pair versus a growing zero bin separates them.

---

### Retention Anchors

**Core primitives**

- AC-luma coefficient histogram over bins $-4 \dots +4$ (0 bin, nonzero total, $\pm1$, $\pm2$).
- Mirror test $z_v = (L-R)/\sqrt{L+R}$, flag rule $|z_1|$ or $|z_2| > 4$.
- Pair statistic $\sum (a-b)^2/(a+b)$ over $(2k,2k+1)$; small means equalised.
- Ledger line with its bounds, and a reason line before every probe.

**Causal edges**

- JSteg-style rule (skips 0 and 1, overwrites LSBs) → pair equalisation → one-sided bin movement → broken mirror.
- F5-style rule (magnitude −1, shrinkage re-embeds) → zero bin gains exactly the shrinkage count → nonzero total falls by the same number.
- steghide's value swaps and OutGuess's repair step → first-order counts conserved → no flag.
- Decoded pixels are rounded blends of 64 coefficients → no pixel-pair pattern → pixel chi-square scores stego like clean.

**Boundary conditions**

- A short payload is diluted across the whole image (166 bytes: $|z| \le 2.27$, no flag). Position matters, and the lab trick of testing only the touched prefix is not available in a real challenge.
- "No flag" bounds the probe, not the file: a steghide payload sat under a clean histogram.
- Results here are AC-luma only, one cover image, one threshold, simulated JSteg and F5, observed on Ubuntu 24.04.5 rather than your pinned Debian/Kali image.
- Stop and re-triage at 20 minutes or at a double "no flag": fall through to the passphrase-gated probe rather than conclude clean.

**Next:** ch04.it03, Passphrase-Gated Extraction Within a Timebox in JPEG and the Lossy Domain.
