## Byte Histograms and Entropy: Text, Compressed, Random

### Advance Organizer

**Where you are.** Chapter 1 (Triage: What Is This Blob?), unit 7 of 29. You can already read a file's first bytes with `xxd` and match a magic number (`1f 8b` means gzip). That tells you what a blob *claims* to be. This unit adds a second, independent measurement of what the bytes *contain*: how evenly their values are spread out.

**Refresher (ch00.it03).** Iterating over a Python `bytes` object yields integers 0–255 (`b"AB"[0]` is `65`), so a `Counter` over a blob counts byte values directly.

**Problem solved.** The signature is missing, wrong, or unconvincing, and you want a one-number answer to "is there structure to find?" in seconds.

**Timebox (novice).** 40 minutes for the unit, including about 10 minutes to write the function from a blank file. Applying it to a blob afterwards takes about 2 minutes.

**Artifacts.** All archived files come from the public `sajjadium/ctf-archives` repository, commit `5bc289a4df1304c05effa7dfe63635511b2f5afb`. Every challenge is from a finished event.

| Short name | Size (bytes) | Path in the repository |
| --- | --- | --- |
| `auth.c` | 2,579 | `ctfs/picoCTF/2019/pwn/messy-malloc/auth.c` |
| `flag.png` | 43,257 | `ctfs/picoCTF/2019/crypto/Flags/flag.png` |
| `initramfs.cpio.gz` | 811,204 | `ctfs/Aero/2022/pwn/kernel-gym-public/initramfs.cpio.gz` |
| `win-exec-1.exe.xz` | 156,916 | `ctfs/picoCTF/2019/rev/B1ll_Gat35/win-exec-1.exe.xz` |
| `body.enc.ppm` | 4,661,744 | `ctfs/picoCTF/2019/crypto/AES-ABC/body.enc.ppm` |
| random bytes | any | `os.urandom(n)`: generated here, not archived, so values vary slightly per run |

```bash
# Base image observed: Ubuntu 24.04.5 LTS (NOT the pinned Debian/Kali image; see Provenance below)
# Packages: git (network needed), python3 3.12.3, file 5.45, xxd 2:9.1.0016-1ubuntu7.20,
#           gzip 1.12, xz-utils 5.4.5, ent 1.2debian-3 (optional cross-check)
git clone --filter=blob:none --no-checkout --depth 1 https://github.com/sajjadium/ctf-archives.git
cd ctf-archives && git sparse-checkout init --no-cone
git sparse-checkout set 'ctfs/picoCTF/2019/pwn/messy-malloc/auth.c' \
  'ctfs/picoCTF/2019/crypto/Flags/flag.png' 'ctfs/picoCTF/2019/crypto/AES-ABC/body.enc.ppm' \
  'ctfs/picoCTF/2019/rev/B1ll_Gat35/win-exec-1.exe.xz' \
  'ctfs/Aero/2022/pwn/kernel-gym-public/initramfs.cpio.gz'
git checkout
# Observed: the five files exist with the sizes in the table above.
```

### Entry Prediction

Two terms first.

- **Histogram**: 256 counters, one per possible byte value (0x00 to 0xff), each holding how many times that value occurs in the file.
- **Entropy**: one number computed from that histogram, measured in bits per byte. 0 means every byte is identical. 8 means all 256 values are equally common.

> [!question] Entry Prediction  
> Give a number between 0 and 8 for each of these four, then say whether any would surprise you.
>
> 1. `auth.c`, a C source file (2,579 bytes)
> 2. `flag.png`, a PNG image (43,257 bytes)
> 3. `initramfs.cpio.gz`, a gzip file (811,204 bytes)
> 4. `os.urandom(65536)`, 65,536 random bytes
>
> Then commit to a yes or no: "A number near 8 means the file is encrypted."

> [!check]- Answer & Why  
> Measured on the pinned artifacts ([Confirmed], one run each):
>
| File | Entropy |
| --- | --- |
| `auth.c` | 5.006 |
| `flag.png` | **7.484** |
| `initramfs.cpio.gz` | 7.998 |
| `os.urandom(65536)` | 7.9972 |
>
> The surprise is `flag.png`. A PNG's pixel data is already compressed, so many people predict about 7.98, and that is what a second PNG from the same archive gives (`the_numbers.png`, 100,721 bytes, 7.980). This one sits lower for a reason we will measure in the worked example.
>
> The answer to the yes/no is **no**. Two of the four files near 8 are not encrypted: one is a gzip file, and one is random bytes with no meaning. Why this holds is the point of the unit.

### Concrete-to-Abstract Model

**Concrete: eight bytes, counted by hand.** Take `AAAAAAAB`. The histogram has two non-empty counters: `A` (0x41) = 7 and `B` (0x42) = 1. The other 254 counters are 0. Now take `ABCDEFGH`: eight counters of 1.

**Representational: from counts to one number.** Each non-empty counter becomes a probability $p_i = c_i / n$, where $c_i$ is the count and $n$ the file length. You then apply this formula. Use it as given; deriving it is not needed here.

$$
H = -\sum_{i=0}^{255} p_i \log_2 p_i
$$

In words: for every byte value that occurs, take its share of the file, multiply by the base-2 logarithm of that share, add them up, and flip the sign. Skip counters that are 0. Pre-training for the logarithm: $\log_2 8 = 3$ because 8 halves three times to reach 1, and $\log_2 256 = 8$.

| Input | Histogram shape | $H$ (by hand) |
| --- | --- | --- |
| `AAAAAAAA` | one counter holds everything | 0 |
| `AAAAAAAB` | $p_A = 7/8$, $p_B = 1/8$ | 0.544 |
| `AAAABBBB` | two counters, 4 each | 1 |
| `ABABABAB` | the same two counters | 1 |
| `ABCDEFGH` | eight counters, 1 each | 3 |

**Abstract: four rules that follow from the formula.**

1. $0 \le H \le 8$. The maximum is reached only when all 256 counters are equal.
2. For a short blob, $H \le \log_2 n$. Eight bytes can never exceed 3. A 100-byte random sample printed 6.289 ([Confirmed]; the ceiling is $\log_2 100 \approx 6.64$). **Do not read entropy off blobs under about 256 bytes.**
3. `AAAABBBB` and `ABABABAB` score the same. The histogram ignores byte *order*.
4. The histogram ignores byte *meaning*. It sees counts, not text or images.

**Invariant:** entropy measures how evenly the 256 counters are filled. Nothing else.

### Concrete-to-Abstract Model, Part 2: The Bands

Entropy bands (rough, for whole files over a few kilobytes):

| Band | What lives there | Measured example |
| --- | --- | --- |
| near 0 to about 3 | one value dominates | 4,096 zero bytes: `-0.000` (negative zero, equal to 0) |
| about 4–5 | English text, source code | `auth.c`: 5.006 |
| 5.5–7.5 | **mixed**, structured binary | `initramfs.cpio` (the gzip contents, inflated): 6.088 |
| near 8 | compressed, encrypted, random | `.gz` 7.998, `.xz` 7.999, urandom 7.997 |

> [!warning] The decision this number does and does not make  
> Entropy answers "is there structure to find?" It does **not** answer "what is it?" The signature check stays first. When it matches, you still use entropy to learn what state the *payload* is in.

```mermaid
flowchart TD
  A["Unknown blob"] --> B{"Signature at offset 0? (xxd -l 16)"}
  B -->|"match"| C["Type is claimed. Verify it with a format check"]
  B -->|"no match"| D["Compute H over the whole blob"]
  C --> D
  D --> E{"H"}
  E -->|"below 5.5"| F["Lopsided histogram. Read the bytes: text or sparse binary"]
  E -->|"5.5 to 7.5"| G["Mixed. STOP and re-triage: 256-byte windows, plot H per window"]
  E -->|"above 7.5"| H["No byte-level pattern. H cannot separate the causes"]
  H --> I["Look for a decoder that validates: gzip -t, xz -t, raw inflate"]
```

**Timebox and stop condition.** From blank: about 10 minutes to write and test the function. On a blob: about 2 minutes. **Stop and re-triage if** $H$ lands in 5.5–7.5 or the blob is under 256 bytes. In the first case the blob is probably mixed, so split it into 256-byte windows and plot $H$ per window.

### Worked → Faded Practice + Misconception Repair

#### Worked example A: the function, then four files

The function is 6 lines (`ent.py:3-8`). Its histogram is the list `hist`, the entropy is `h`.

```python
import math, sys                                  # ent.py:1
from collections import Counter                   # ent.py:2
def hist_entropy(data: bytes):                    # ent.py:3
    counts = Counter(data)    # byte value (int 0-255) -> occurrences          ent.py:4
    hist = [counts.get(i, 0) for i in range(256)] # the 256 counters           ent.py:5
    n = len(data)                                 # ent.py:6
    h = -sum(c / n * math.log2(c / n) for c in hist if c)   # skip zero counters   ent.py:7
    return hist, h                                # ent.py:8
```

```bash
# Base image observed: Ubuntu 24.04.5 (Debian/Kali: [Unverified]). Python 3.12.3, ent.py as above,
# plus a 4-line __main__ that prints H, length and path (ent.py:9-12).
$ python3 ent.py ctf-archives/ctfs/picoCTF/2019/pwn/messy-malloc/auth.c \
    ctf-archives/ctfs/picoCTF/2019/crypto/Flags/flag.png \
    ctf-archives/ctfs/picoCTF/2019/rev/B1ll_Gat35/win-exec-1.exe.xz \
    ctf-archives/ctfs/Aero/2022/pwn/kernel-gym-public/initramfs.cpio.gz
5.006       2579  .../auth.c
7.484      43257  .../flag.png
7.999     156916  .../win-exec-1.exe.xz
7.998     811204  .../initramfs.cpio.gz
$ ent ctf-archives/ctfs/picoCTF/2019/pwn/messy-malloc/auth.c | head -1    # ent 1.2debian-3
Entropy = 5.006107 bits per byte.
```

`ent` is the free cross-check. It agrees with the function to three decimals on `auth.c`, and also on `flag.png` (7.484146).

**Step-by-step rationale.**

1. **Signature first.** `xxd -l 16` shows `1f 8b 08 00` for the gzip file, `89 50 4e 47 0d 0a 1a 0a` for the PNG, `fd 37 7a 58 5a 00` for the xz file, and `23 69 6e 63` (`#inc`) for `auth.c`. Those are claims about format.
2. **Then entropy.** It says how the *payload* is behaving: 5.0 is lumpy and text-like, 7.998 is flat.
3. **Alternatives rejected.** `strings` on `auth.c` would work, but it fails on a blob that is not text and tells you nothing about compressed data. `ent` is equivalent, so we write our own function to see the histogram too, not only the number.

#### Failed path: "high entropy means encrypted"

**Hypothesis:** `initramfs.cpio.gz` (7.998) is encrypted. **Evidence that kills it:**

```bash
# Base image observed: Ubuntu 24.04.5. gzip 1.12, python3 3.12.3
$ gzip -t ctf-archives/ctfs/Aero/2022/pwn/kernel-gym-public/initramfs.cpio.gz; echo ''exit=$?"
exit=0
$ gzip -l ctf-archives/ctfs/Aero/2022/pwn/kernel-gym-public/initramfs.cpio.gz
         compressed        uncompressed  ratio uncompressed_name
             811204             1589248  49.0% ctf-archives/ctfs/Aero/2022/pwn/kernel-gym-public/initramfs.cpio
$ python3 -c "import gzip; d=gzip.decompress(open('ctf-archives/ctfs/Aero/2022/pwn/kernel-gym-public/initramfs.cpio.gz','rb').read()); print(len(d))"
1589248
```

A valid gzip signature at offset 0 plus a passing integrity test means a compressor made these bytes, not a cipher. After inflating, the content has $H = 6.088$, and 27.1% of bytes are `0x00` ([Confirmed]). That is the lopsided shape of structured binary data.

**Which was faster, tool or hand? (Course rule: decode every encoding once each way.)**

> [!question] Faded step 1  
> You decoded the gzip file once with `gzip -t` / `gzip -l` and once with `gzip.decompress` in Python. State which was faster and why.

> [!check]- Answer & Why  
> `gzip -t` is faster to type, and it is the right first check because it needs no code. The Python route is slower to start, but it yields the actual bytes, so you can then measure the inflated entropy (6.088) and its top byte. Neither route is "the understanding". The by-hand route is what generalises when a tool refuses the input, as the next case shows.

#### Failed path, second kill: raw DEFLATE with no signature

DEFLATE is the squeezing algorithm inside gzip. "Raw DEFLATE" is its output with no gzip wrapper, so no `1f 8b` at all. I made one from `auth.c` (derived by me, not an archived artifact):

```bash
# Base image observed: Ubuntu 24.04.5. python3 3.12.3, file 5.45, gzip 1.12
$ python3 -c "import zlib; s=open('auth.c','rb').read(); c=zlib.compressobj(9,zlib.DEFLATED,-15); open('auth.raw','wb').write(c.compress(s)+c.flush())"
$ xxd -l 8 auth.raw
00000000: 8d56 6d4f eb36 14fe                      .VmO.6..
$ file -b auth.raw
data
$ gzip -dc < auth.raw > /dev/null; echo ''exit=$?"
gzip: stdin: not in gzip format
exit=1
$ python3 -c "import zlib; print(zlib.decompress(open('auth.raw','rb').read(), -15)[:19])"
b'#include <stdio.h>\n'
```

Entropy of `auth.raw` is 7.820 over 1,018 bytes ([Confirmed]), which is already "high". Here the tool arm failed and the by-hand arm worked, so the hand method is the one that matters when there is no signature.

> [!question] Faded step 2  
> `file` says `data`, and `gzip -dc` rejects the stream. Name the one measurement that still told you something was worth decoding, and the one that proved it.

> [!check]- Answer & Why  
> Entropy (7.820) said "no byte-level pattern, compressed or encrypted or random are all possible", which justified spending time on decoders. The proof was that `zlib.decompress(..., -15)` returned readable C. Entropy suggested; the validating decoder confirmed.

#### Misconception repair

| Misconception | Evidence | What is actually true |
| --- | --- | --- |
| "High entropy means encrypted" | `.gz` 7.998 (`gzip -t` exit 0), `.xz` 7.999 (`xz -t` exit 0, signature `fd 37 7a 58 5a 00`), raw DEFLATE 7.820, urandom 7.997 | High $H$ means a flat histogram, which compressed, encrypted and random data all produce. Only a validating decoder or a format check separates them. |
| "Low entropy means plaintext" | 4,096 zero bytes: 0. `flag.png` pixel data after inflating: 0.434, with 95.1% of its 5,395,065 bytes equal to `0xff`. `auth.c` as UTF-16LE (every second byte `0x00`): 3.503 | Low $H$ means a lopsided histogram. That is a picture, padding, or wide-character text, not necessarily English. |

> [!danger] Fluency-illusion guard  
> Do not paste a blob into CyberChef's Magic mode and treat its guess as the answer. A guess is not a measurement. In this unit the verifier was `gzip -t`, `xz -t`, or an inflate that returns readable bytes. CyberChef Magic was **not run** here, so nothing in this unit depends on its output.

#### Worked example C: the PNG that lands in the middle

`flag.png` scores 7.484, which is inside the 5.5–7.5 re-triage band. Stop and window it rather than trusting one number:

```bash
# Base image observed: Ubuntu 24.04.5. python3 3.12.3, ent.py as above (hist_entropy)
$ python3 - <<'EOF'
from ent import hist_entropy
d = open("ctf-archives/ctfs/picoCTF/2019/crypto/Flags/flag.png","rb").read()
print([round(hist_entropy(d[i:i+4096])[1],2) for i in range(0,len(d),4096)])
EOF
[7.81, 7.81, 7.78, 7.78, 7.79, 7.78, 7.81, 7.8, 7.01, 2.31, 2.84]
```

The first eight windows sit near 7.8. The last windows crash to 2.3 and 2.8. The last window is partial (2,297 bytes). Inside the PNG, the compressed pixel data is a single 43,150-byte chunk labelled `IDAT` (file offsets 91–43,240). Its first 6,000 bytes score 7.819 and its last 6,000 bytes score 2.660, with 53.8% `0x00` ([Confirmed]).

**Why?** [Inference] The top of the image has varied content, so the compressed bytes look random. The bottom is a solid white area, and the compressor emits near-identical output for it, which gives a lopsided histogram even though the stream is still compressed. Inflating the chunk supports this: 95.1% of the decompressed bytes are `0xff` ([Confirmed]).

**Failure-mode lesson:** one whole-file number averaged two very different regions. That is exactly the situation the re-triage rule is for.

**Calibrating the windows.** For random data the 256-byte windows do **not** read 8:

```bash
# Base image observed: Ubuntu 24.04.5. python3 3.12.3. 500 draws each of os.urandom(W)
W=256 : mean 7.177  min 7.022  max 7.360
W=4096: mean 7.955  min 7.943  max 7.967
```

Because of rule 2 (small samples cap $H$ below 8), "random-looking" at 256 bytes means about 7.2, and at 4,096 bytes about 7.95. Read the profile against the window size you chose.

> [!question] Faded step 3: windows on a mixed blob  
> I built a teaching blob from two archived files: `blob = auth.c + first 2560 bytes of initramfs.cpio.gz + auth.c` (7,718 bytes, whole-file $H = 6.566$). Its 256-byte windows, in order, are:
>
> `[5.0, 4.9, 4.8, 4.7, 4.5, 4.4, 4.6, 4.7, 4.8, 4.3, 7.1, 7.1, 7.1, 7.2, 7.1, 7.1, 7.1, 7.0, 7.1, 7.2, 5.4, 4.9, 4.9, 4.8, 4.5, 4.5, 4.6, 4.7, 4.9, 4.3]`
>
> (a) Between which windows does the compressed region start and end? (b) What byte-offset range does that give you, and which two bytes would `xxd` show at its true start? (c) Why does the compressed part read 7.1 and not 8?

> [!check]- Answer & Why  
> (a) Windows 10 through 19 are the flat ones (about 7.0 to 7.2); window 20 (5.4) is a boundary window. (b) The compressed region covers roughly offsets 2,560–5,375. True boundaries ([Confirmed] by construction): it starts at 2,579 and ends at 5,139. At offset 2,579 `xxd` shows `1f 8b`, the gzip signature, because the blob was built from the file's first bytes. (c) 256-byte windows cannot reach 8 even for random data; the baseline is 7.18. So 7.1 is "random-looking", not "slightly structured". Window 10 and window 20 straddle a boundary, so they mix text and compressed bytes and read between the two bands.

**Timebox and stop condition.** Windowing a blob: about 3 minutes. **Stop and re-triage if** the window profile is non-flat anywhere you did not expect, or if no window matches a known band after you apply the window-size calibration.

### Exit Check (Production & Transfer)

> [!question] Production, then transfer  
> **Part 1 (blank page, no lookup, 10 minutes).** Write a function of at most 10 lines that returns the 256-count histogram and the entropy of a file's bytes. Run it on `os.urandom(65536)`. Then predict the band (not the exact value) for a text file, a PNG, a gzip file, and `os.urandom` output.
>
> **Part 2 (transfer).** `body.enc.ppm` (4,661,744 bytes, from picoCTF 2019 `AES-ABC`) has these facts. `file(1)` says `Netpbm image data, size = 1895 x 820, rawbits, pixmap`. Its first 15 bytes are the plain ASCII text `P6\n1895 820\n255`. Whole-file $H = 7.9992$. The first eight 256-byte windows are `[7.14, 7.15, 7.26, 7.28, 7.19, 7.21, 7.19, 7.18]`. Answer: (a) Does entropy prove this body is encrypted? (b) What do the window values tell you? (c) What is your next check?

> [!check]- Answer & Why  
> **Part 1.** Reference version:
>
> 
>
```python
import math
from collections import Counter
def hist_entropy(data):
    counts = Counter(data)
    hist = [counts.get(i, 0) for i in range(256)]
    n = len(data)
    return hist, -sum(c / n * math.log2(c / n) for c in hist if c)
```
>
> Expected: `os.urandom(65536)` prints about 7.997. If you see about 5.54, you used the natural logarithm (`math.log`) instead of `math.log2`; $7.997 \times \ln 2 \approx 5.54$. Bands: text 4–5.5, gzip about 7.98–8.0, random about 7.997 at 64 KiB. A PNG is usually 7.5–8, but `flag.png` showed it depends on the image content, so window it if it lands under 7.5.
>
> **Part 2.** (a) **No.** Entropy near 8 is also what a compressor produces. (b) All eight windows fall inside the 256-byte random baseline (7.02–7.36), so the first window, which includes 15 bytes of ASCII header, is indistinguishable from the rest. The *body* is flat. (c) Next check is for a validating decoder. [Inference] A raw, uncompressed P6 pixmap of a picture would normally show lopsided pixel histograms, not a flat one, so a flat body under a plain `P6` header suggests the pixel bytes were transformed. But entropy cannot tell compression from encryption, and the header is plain ASCII, so the decisive evidence is whether any decoder validates, as with `gzip -t` earlier.

### Retention Anchors

**Core primitives.**

- A histogram is 256 counters, one per byte value. $H = -\sum p_i \log_2 p_i$, in bits per byte from 0 to 8 (`ent.py:3-8`).
- Bands: about 4–5 text; 5.5–7.5 mixed or structured binary; near 8 compressed, encrypted or random.

**Causal edges.**

- A compressor or cipher flattens the histogram, so $H$ rises toward 8. That makes high $H$ **consistent with** encryption, never evidence of it.
- A lopsided histogram (zeros, `0xff`, padding) pushes $H$ down regardless of meaning, so low $H$ never proves text.
- A whole-file $H$ is an average, so a mixed blob lands in the middle and hides its regions.

**Boundary conditions.**

- Under about 256 bytes, $H \le \log_2 n$ makes the number unreadable.
- Window size changes the baseline: random reads about 7.18 at 256 bytes and about 7.96 at 4,096.
- Entropy is blind to order and meaning; the signature check stays first.
- The 5.5–7.5 band is a re-triage trigger, not a verdict (`flag.png` at 7.484 is a valid PNG).

> [!note] Provenance and open decisions  
> **Measured on Ubuntu 24.04.5, not the pinned Debian/Kali lab image.** The entropy values come from Python's `math.log2` and `Counter`, so they should not depend on the image, but `file`'s wording and package versions can. [Unverified] on Debian stable and Kali.
>
> **Open question 1:** should the unit be re-run on the pinned Debian-stable image before release? **Recommendation:** yes, and record `dpkg -s` for `file`, `xxd`, `gzip`, `xz-utils` and `ent`.
>
> **Open question 2:** the chapter's 5.5–7.5 rule is for whole files, yet the 256-byte window baseline for random data is about 7.18. Should the rule be restated per window size? **Recommendation:** keep the whole-file rule as written and teach the window calibration as this unit does.
>
> **Open question 3:** the "decode once by hand, once by tool" rule used `gzip(1)` and `xz(1)` as the tool arm. CyberChef was not run. Should a CyberChef comparison appear in this unit? **Recommendation:** no; introduce it in the first encoding unit, where learners record Magic's suggestion as [Unverified] and confirm it by hand.
