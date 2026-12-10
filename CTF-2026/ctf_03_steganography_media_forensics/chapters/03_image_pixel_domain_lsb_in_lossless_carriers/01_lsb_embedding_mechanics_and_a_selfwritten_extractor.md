## LSB Embedding Mechanics and a Self-Written Extractor

### Advance Organizer

**Goal:** write an extractor that reads the lowest bit of one or more colour channels in a fixed pixel order and rebuilds bytes. You pass a known-answer test on your own image, then point the extractor at an archived challenge image.

**Prerequisites, one line each:**

- *ch00.it02:* `(v >> k) & 1` isolates bit *k* of a byte, so bit 0 is `v & 1`. `v & 0xFE` clears bit 0 (`0xFE` = `11111110`).
- *ch02.it01:* a PNG is chunks ending at IEND, and its pixels are stored losslessly. Pixel-domain hiding adds no bytes after IEND, so a trailing-data check comes back empty. That null result only covers the probes you ran.

**Three new ideas:**

- **LSB plane:** the stream of bit-0 values of one channel (R, G, B, or A), one bit per pixel.
- **Scan order and channel order:** the order you visit pixels and the order you read channels within a pixel. Both are extractor *parameters*.
- **Payload framing:** how the extractor knows where the message stops. The options are a length header, a terminator, or a fixed size.

**When this applies:** the file is a truecolour PNG (mode RGB or RGBA), nothing trails IEND, and the metadata is clean or hints at LSB.

**Timebox for a novice: 40 min.**

| Phase | Time |
| --- | --- |
| Write embedder and extractor | 15 |
| Known-answer test | 5 |
| Diff check | 5 |
| Archived image | 15 |

**Stop and re-triage if** the known-answer test fails 3 times. Then debug on a 2×2 image (shown below).

**Environment:** run the commands below in your course's pinned Debian/Kali image. I did **not** run them there. Observed outputs come from Ubuntu 24.04.5 LTS, Python 3.12.3, Pillow 13.0.0 (pip), numpy 2.5.4 (pip). The operations are pure integer arithmetic, so your output should match [Inference]. Record your own versions with `apt-cache policy python3-pil` and `python3 -c "import PIL; print(PIL.__version__)"`. PNG file bytes and sha256 can differ across zlib and Pillow versions, so compare *extracted output*, not image hashes.

> [!question] Entry Prediction  
> You hide a 23-byte message in the **red** channel's LSBs of a 64×64 RGB image, row by row, behind a 4-byte length header. Predict three things:
>
> 1. The largest change to any channel value between original and stego image.
> 2. Roughly how many pixels change.
> 3. What happens if you read the **green** LSBs instead.
>
> > [!check]- Answer & Why
> >
> > 1. **At most 1.** Writing a bit replaces bit 0, which has weight $2^0 = 1$. A value either stays put or moves ±1.
> > 2. **About half the carrying pixels.** (4+23) bytes = 216 bits. A payload bit equals the pixel's existing LSB about half the time, so about 108 pixels change. Observed below: **103**.
> > 3. **Noise.** Green was never written, so its LSBs are just the carrier's own low bits. Observed below: `printable_ratio=0.35`.
> >
> > The wrong hypothesis this unit kills: *"if I can't see it, the image is clean, and a failed extraction means nothing is there."* A ±1 change is invisible, and a failed extraction usually means a wrong parameter.

### Conceptual Why + Worked Example

**Why it works.** A channel value like 200 is `11001000`. Flipping bit 0 gives 201, a shift of 1 out of 255. Eyes cannot see that. A 64×64 image has 4,096 pixels, so one channel offers 4,096 hidden bits (512 bytes).

**Why the extractor needs parameters.** The file does not record how the author ordered things. Each choice below must be matched or you get noise:

| Parameter | Choices seen in this unit | Wrong choice looks like |
| --- | --- | --- |
| Channel(s) | R, G, B, or several interleaved | noise |
| Scan order | row-major (left→right, top→bottom) or column-major | noise |
| Bit packing | MSB-first or LSB-first | noise, sometimes with a *plausible-looking* length |
| Framing | length header, terminator, fixed size | text, then garbage |

> **Misconception refuted:** there is no canonical extraction order. Channel order, scan order and bit order are all choices the embedder made.

**Decision before running anything (triage).**

| Candidate action | Cost | Verdict | Reason |
| --- | --- | --- | --- |
| Look at the image | 5 s | Rejected | The change is ≤ ±1, so nothing visible. |
| Check bytes after IEND | 5 s | Run first, cheap | Costs seconds. An empty result only rules out *appended* data. |
| Write/run the extractor | minutes | Run | Only this tests pixel-domain hiding. |

**Step 1: the carrier and embedder.** Base image: your pinned Debian/Kali. Packages: `python3-pil` (observed: Pillow 13.0.0 via pip). I generated a deterministic synthetic carrier, so no stolen photo is involved. Pillow 13.0.0 printed a `getdata` DeprecationWarning on stderr, which is harmless.

```python
# make_carrier.py
import random
from PIL import Image
random.seed(1337)
W,H=64,64
img=Image.new("RGB",(W,H))
img.putdata([((x*4+random.randint(0,3))%256,(y*4+random.randint(0,3))%256,((x+y)*2+random.randint(0,3))%256) for y in range(H) for x in range(W)])
img.save("carrier.png")
```

```python
# embed.py -- ONE channel, row-major, MSB-first bits, 4-byte big-endian length header
import sys, struct
from PIL import Image

def bits_msb_first(data):
    for byte in data:
        for k in range(7, -1, -1):
            yield (byte >> k) & 1

def embed(src, dst, payload, channel=0):
    img = Image.open(src).convert("RGB")
    px = list(img.getdata())                       # row-major
    framed = struct.pack(">I", len(payload)) + payload
    need = len(framed) * 8
    assert need <= len(px), f"capacity {len(px)} bits < need {need}"
    bits = bits_msb_first(framed)
    out = []
    for i, p in enumerate(px):
        p = list(p)
        if i < need:
            p[channel] = (p[channel] & 0xFE) | next(bits)
        out.append(tuple(p))
    img2 = Image.new("RGB", img.size); img2.putdata(out); img2.save(dst, "PNG")

if __name__ == "__main__":
    embed(sys.argv[1], sys.argv[2], sys.argv[3].encode(), int(sys.argv[4]))
```

`(p & 0xFE) | bit` clears bit 0, then sets it to the payload bit. `">I"` means big-endian unsigned 32-bit, the same struct format string you read in earlier chapters.

**Step 2: the extractor (what you write unaided next time).** Every parameter is a command-line argument and nothing is assumed.

```python
# extract.py
import sys, struct
from PIL import Image

def lsb_bits(img, channel, scan="row"):
    w, h = img.size
    px = img.load()
    coords = ((x, y) for y in range(h) for x in range(w)) if scan == "row" \
        else ((x, y) for x in range(w) for y in range(h))
    for x, y in coords:
        yield px[x, y][channel] & 1

def pack(bits, order="msb"):
    out, acc, n = bytearray(), 0, 0
    for b in bits:
        if order == "msb":
            acc = (acc << 1) | b
        else:
            acc |= b << n
        n += 1
        if n == 8:
            out.append(acc); acc = 0; n = 0
    return bytes(out)

def extract(path, channel=0, scan="row", order="msb"):
    img = Image.open(path).convert("RGB")
    raw = pack(lsb_bits(img, channel, scan), order)
    (length,) = struct.unpack(">I", raw[:4])
    return length, raw[4:4+length]

if __name__ == "__main__":
    path, ch, scan, order = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
    n, data = extract(path, ch, scan, order)
    print(f"declared_length={n} available={len(data)} printable_ratio="
          f"{sum(32<=c<127 for c in data)/max(1,len(data)):.2f}")
    print(data[:60])
```

**Step 3: run it, then run it wrong on purpose.** Observed output:

```
$ python3 embed.py carrier.png stego.png "known-answer: hello LSB" 0
$ ls -l carrier.png stego.png        # 4905 and 4904 bytes
$ python3 extract.py stego.png 0 row msb      # correct
declared_length=23 available=23 printable_ratio=1.00
b'known-answer: hello LSB'
$ python3 extract.py stego.png 1 row msb      # wrong channel (G)
declared_length=2971342521 available=508 printable_ratio=0.35
$ python3 extract.py stego.png 0 row lsb      # wrong bit order
declared_length=232 available=232 printable_ratio=0.44
$ python3 extract.py stego.png 0 col msb      # wrong scan order
declared_length=168982487 available=508 printable_ratio=0.35
```

**Read the decision out of the numbers:**

- **Wrong channel and wrong scan** both declare a length vastly larger than the 508 bytes available. That is an instant reject, which is the declared-vs-actual check.
- **Wrong bit order** declares 232, which fits inside the file, so a length check alone would *accept* it. Only the printable ratio (0.44) exposes it. I use **≥ 0.90** for text payloads. That is my working threshold, not a standard.

**Step 4: the diff.** This is the evidence that kills "I'd see it." Observed output of a numpy diff between `carrier.png` and `stego.png`:

```
R {-1: 57, 0: 3993, 1: 46}
G {0: 4096}
B {0: 4096}
max |diff| any channel: 1
changed R pixels: 103   first index 1   last index 215   bits written: 216
```

Only R changed, only by ±1, and only in the first 216 pixels (3 rows of 64 plus 24), exactly the pixels that carried bits.

```mermaid
flowchart TD
  A["Run extractor with chosen channel, scan order, bit order"] --> B{"Declared length fits inside the file?"}
  B -- no --> R["Reject: change ONE parameter and write why"]
  B -- yes --> C{"Printable ratio at least 0.90, or magic bytes match?"}
  C -- no --> R
  C -- yes --> OK["Accept: record parameters and sha256 of output"]
  R --> D{"3 failed attempts on the known-answer test?"}
  D -- yes --> S["Stop. Re-triage: debug on a 2x2 image"]
  D -- no --> A
```

**The 2×2 debug image (your stop-condition step).** If the known-answer test fails three times, shrink the problem until you can check it by hand. Observed:

```
R values: [10, 11, 12, 13]
LSB stream row-major: [0, 1, 0, 1]
LSB stream col-major: [0, 0, 1, 1]
```

Row-major visits pixels (0,0), (1,0), (0,1), (1,1), giving 10, 11, 12, 13. Column-major visits 10, 12, 11, 13. If your own stream differs from your hand calculation, the bug is in `lsb_bits`, not in your parameters.

### Faded Example

Real images are often RGBA. The fourth channel, **A** (alpha), stores transparency. A multi-channel extractor reads every chosen channel at each pixel before moving to the next pixel. Below is `extract_n.py` with the nesting left for you.

```python
def lsb_bits(img, channels, scan="row"):
    w, h = img.size
    px = img.load()
    coords = [(x, y) for y in range(h) for x in range(w)] if scan == "row" \
        else [(x, y) for x in range(w) for y in range(h)]
    # YOUR STEP: fill in the loops so that, at each pixel, ALL channels in
    # `channels` are read in the order given, then we move to the next pixel.
    ...
```

Test image `rgba_test.png`: 8×8, RGBA, `b"ABC"` written with channels 0,1,2,3 interleaved, row-major, MSB-first, no header.

> [!question]
>
> 1. Write the two nested loops.
> 2. The first line of `extract` was `Image.open(path).convert("RGB")`. Why does that break this test?
> 3. You run it with channels `0,1,2` (alpha skipped). Observed result: `b'A\x14e'`. The first byte is correct. Why is that *not* reassuring?
>
> > [!check]- Answer & Why
> >
> > 1. 
> >
> >    ```python
> >    for x, y in coords:
> >        for c in channels:
> >            yield px[x, y][c] & 1
> >    ```
> >
> >    Pixel loop outside, channel loop inside. The embedder wrote R, G, B, A of pixel 0, then pixel 1. Swapping the nesting reads the stream in a different order from how it was written.
> > 2. `convert("RGB")` keeps only bands `('R','G','B')`, so the alpha LSBs are discarded before your code runs. Observed: `RGBA -> RGB`. Check `img.mode` first and keep the original mode.
> > 3. With alpha skipped, the stream positions drift by one bit per pixel. The first byte survives only because the specific bits of `A` and `B` happen to line up. Everything after it is wrong. Never accept a payload on one correct byte. Run the plausibility check on the *whole* output.
> >
> > Observed outputs for this test: channels `0,1,2,3` → `b'ABC'`; channels `0,1,2` → `b'A\x14e'`; channels `3,2,1,0` → `b'($,'`.

### Boundary Conditions & Failure Modes

| Symptom | Likely cause | Next move (one change, with a reason) |
| --- | --- | --- |
| Garbage, length huge | wrong channel list or wrong scan | change one; the 2×2 check confirms your scan |
| Plausible length, garbage body | wrong bit packing | flip `msb`/`lsb` |
| Text, then garbage | payload ended; no terminator used | cap output at the first non-printable run |
| Short text followed by *repeated* text | no length prefix stopped the reader [Inference] | take the first copy |
| `mode` is neither RGB nor RGBA | different carrier class | stop; out of scope for this unit |
| All parameters tried, nothing | embedder used another scheme, or nothing is there | record the null result as *bounded by the probes run* |

**Time rule:** if 20 minutes pass on the archived image with no output passing the plausibility check, stop. Re-read the metadata hint, re-confirm `mode`, then decide whether to continue.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Unassisted problem (about 10 min).** From a blank file, write an extractor that takes `path channel scan order` and prints `declared_length`, `available` and `printable_ratio`. Embed a payload of your own choosing into the **blue** channel (index 2) with the embedder above. Then:
>
> 1. Recover it with the correct parameters.
> 2. Show one wrong-parameter run with its numbers.
> 3. Run the diff check.
>
> > [!check]- Answer & Why  
> > **Pass criteria:**
> >
> > - Correct run: `declared_length == available`, `printable_ratio=1.00`, text matches.
> > - Wrong-parameter run shows either an oversized declared length or a low printable ratio.
> > - Diff shows only channel B changed, with max |diff| = 1.
> >
> > *Why:* you tested the extractor against ground truth *you* created. If it fails 3 times, use the 2×2 debug.

> [!question]  
> **Paper transfer.** A 3×1 RGB image has pixels P1=(200, 55, 118), P2=(88, 255, 10), P3=(32, 160, 99). The embedder wrote one byte using channels R,G,B interleaved, row-major, no header.
>
> 1. What byte do you get under MSB-first packing?
> 2. Under LSB-first packing?
> 3. Which one passes the plausibility check?
>
> > [!check]- Answer & Why  
> > LSB stream in order: P1 → 0,1,0; P2 → 0,1,0; P3 → 0,0,1. First 8 bits: `0,1,0,0,1,0,0,0`; the ninth bit is unused.
> >
> > 1. MSB-first: `01001000` = `0x48` = `'H'`.
> > 2. LSB-first: bit *i* has weight $2^i$, so $2^1 + 2^4 = 18$ = `0x12`.
> > 3. `'H'` is printable and `0x12` is a control character, so MSB-first passes.
> >
> > *Why:* the same stream gives two different bytes depending on packing, so bit order is a genuine parameter.

### Applying it to a retired challenge: picoCTF "RED"

**The artifact.** `red.png` from picoCTF's "RED", with the write-up by rudy_candy on dev.to ([source](https://dev.to/rudycandy/red-picoctf-writeup-2f27)). **I did not download this file or run anything on it.** The facts below are *the write-up's reported values*, so record your own `sha256sum` and observed outputs. I also did not verify which picoCTF event it belongs to, so confirm it is in the practice archive before you start. I am deliberately not printing the flag.

**Reported by the write-up:**

- `file` says 128×128, 8-bit/color RGBA, non-interlaced.
- ExifTool 13.25 shows a non-standard `Poem` metadata field.
- The first letters of the poem's lines spell **CHECKLSB**.
- The hidden text was recovered from the LSBs of **all four channels (R,G,B,A) interleaved, row-major**. It appeared as Base64 text, repeated twice.

Four channels at 128×128 give $128 \times 128 \times 4 = 65{,}536$ bits, or 8,192 bytes of capacity.

**Plan with a stated reason before each tool:**

| Step | Tool | Reason (written *before* running) | If result is… |
| --- | --- | --- | --- |
| 0 | `sha256sum` on a read-only copy | evidence integrity, 1 s | record it |
| 1 | `file` | type-vs-extension check; also gives mode and size, so capacity | RGBA → plan 4 channels |
| 2 | `exiftool` | metadata is cheap and can hold hints | hint found → extractor |
| 3 | your `extract_n.py`, channels `0,1,2,3`, row, msb | the hint names LSB and the mode has 4 channels | check printable ratio |

Because there is no length header evident [Inference], skip the length parse and cap output at about 100 bytes, then look for where it stops being printable. The text is Base64-shaped, so the plausibility check is "printable and Base64 alphabet." Decode it with `base64.b64decode` and check the decoded flag shape.

If channels `0,1,2,3` fail, change **one** thing at a time (bit order first, then channel order) and write the reason for each.

### Retention Anchors

**Decision triggers**

- Truecolour PNG + clean metadata or an LSB hint → write the extractor before reaching for anything else.
- Declared length bigger than the file → wrong parameter. Declared length plausible but printable ratio low → bit packing.
- Known-answer test fails 3 times → 2×2 image.

**Invariants**

- LSB embedding changes each value by at most 1.
- Embedder and extractor must agree on channel, scan, bit order and framing.
- Pixel outer loop, channel inner loop.

**Error traps**

- `convert("RGB")` silently drops alpha.
- One correct byte is not a pass; check the whole output.
- "I can't see it" is not evidence of absence, and a failed extraction is not proof of nothing hidden.
- Don't compare PNG hashes across machines; compare extracted bytes.
