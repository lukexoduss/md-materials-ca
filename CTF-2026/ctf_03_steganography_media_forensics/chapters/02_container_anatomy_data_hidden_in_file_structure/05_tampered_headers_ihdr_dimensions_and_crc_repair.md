## Tampered Headers: IHDR Dimensions and CRC Repair

### Advance Organizer

**Goal.** Given a PNG that will not open, or opens cropped or skewed, find which IHDR field was changed and prove it with two independent checks. Then repair a copy and confirm the repair, all inside a stated timebox.

**Prerequisites (one-line refreshers).**

- *ch00.it03:* a binary header is a set of fixed-offset fields, so you read each field by its byte position and size, in the right byte order.
- *ch02.it01:* a PNG is a signature followed by chunks, each laid out as length, type, data, CRC32. `IEND` marks the logical end of the image.

**When this applies.** Use it when `file` says `PNG image data`, so the signature is intact, but a viewer fails, shows a cropped image, or shows a skewed one. It also applies when your chunk walk reports a bad CRC on `IHDR`.

**Where it sits in the sweep.** This is a branch off the container-anatomy step. The reason to run it is concrete: your chunk walk showed an `IHDR` CRC mismatch, or a decoder complained about dimensions. If neither is true, don't run it.

**New ideas in this unit (three):**

1. **IHDR dimensions vs decompressed IDAT bytes.** The header makes a promise about how many bytes the image data should contain. You can check it.
2. **CRC32 as tamper evidence.** The CRC detects a change but does not say what changed. Because you can recompute it, you can also use it to test guesses.
3. **Repair-then-verify loop with a stopping rule.** Change one thing on a copy, re-audit, and stop on a defined condition.

**Timebox (novice): 25 minutes.** **Stop and re-triage if** no dimension combination matches the decompressed size (see Boundary Conditions).

---

> [!question] Entry Prediction  
> A PNG's `IHDR` says `width=500, height=400`. Its stored CRC does not match the header. A teammate says "the CRC is wrong, so the file is corrupt. Drop it." Before reading on, predict two things:
>
> 1. If you only fix the CRC to match the header as written, what will the image look like?
> 2. What single number from the file would tell you the header lies, without trusting the CRC at all?
>
> > [!check]- Answer & Why
> >
> > 1. **It will open but still be wrong.** Recomputing the CRC over the lying header makes the checksum agree with the lie. A CRC only says "these bytes match this checksum." It never says "these bytes are the original ones." You get a clean-looking PNG that is cropped to 400 rows, and the missing rows are still sitting in the file.
> > 2. **The decompressed byte count of the image data (IDAT).** Width, height, bit depth and colour type together determine exactly how many bytes the image data must contain. If the real count disagrees, the header is wrong, and the arithmetic tells you by how much.
> >
> > Why this matters: the teammate is wrong in two ways. A CRC error is damage to one small field, not to the whole file. And "make the CRC pass" is not the same as "repair the file." The loop in this unit separates those two jobs.

---

### Conceptual Why + Worked Example

#### Concrete: what the header promises

A PNG stores pixels as **scanlines**, one per row. Before compression, each row is one **filter byte** followed by the row's pixel bytes. The filter byte records a prediction trick that helps compression, and you only need it as "one extra byte per row." All rows are concatenated and compressed into a single zlib stream, which is the concatenation of every `IDAT` chunk's data.

So the uncompressed size is fixed by the header:

$$
D_{\text{expected}} = H \times \Big(1 + \Big\lceil \tfrac{W \times S \times B}{8} \Big\rceil\Big)
$$

where $W$ is width, $H$ is height, $B$ is bit depth, and $S$ is the number of values stored per pixel for the colour type. This holds for interlace method 0, the last `IHDR` byte.

| IHDR colour type | Meaning | $S$ (values per pixel) |
| --- | --- | --- |
| 0 | greyscale | 1 |
| 2 | RGB (red, green, blue) | 3 |
| 3 | one lookup number per pixel (palette details come later) | 1 |
| 4 | greyscale + transparency | 2 |
| 6 | RGB + transparency | 4 |

For 8-bit RGB the row is $1 + 3W$ bytes. For $W=500$ that is $1501$ bytes per row.

#### Representational: the two witnesses

You now have two independent pieces of evidence about the true dimensions.

```mermaid
flowchart TD
    A["Chunk walk: IHDR CRC BAD"] --> B["Read W, H, depth, colour type, interlace from IHDR"]
    B --> C["Inflate all IDAT data, bounded, to get D (real bytes)"]
    C --> D{"D equals H x row_bytes?"}
    D -- "yes" --> E["Dimensions agree with data. Suspect another IHDR field or the stored CRC only"]
    D -- "no" --> F["Witness 1: size says the dimensions are wrong. List (w,h) pairs where h x row_bytes = D"]
    F --> G["Witness 2: for each pair, recompute CRC32 of IHDR and compare with the STORED CRC"]
    G --> H{"Exactly one pair matches both?"}
    H -- "yes" --> I["Patch a COPY, recompute CRC, re-audit"]
    H -- "no pair" --> J["STOP and re-triage"]
    H -- "several pairs" --> K["Keep all as hypotheses, render each, ledger it"]
```

The logic behind the diagram is this:

- **Witness 1 (size)** is about the *pixel data*. It does not care what the header says.
- **Witness 2 (CRC)** is about the *header's history*. If the tamperer changed fields but left the stored CRC alone, that CRC still describes the original header.

When the two agree on one pair, you have strong evidence. Two unrelated facts picked the same answer.

#### Worked example, Part A: the archived artifacts

These are retired competition challenges with public writeups. Every number below was reported in those writeups or is arithmetic on them. I did not have the original challenge files in my environment, so I cannot quote an audit run on them.

| Artifact | What the writeup reports | What this unit takes from it |
| --- | --- | --- |
| **BroncoCTF "Magic Ways"** (writeup: dev.to/exploitnotes/broncoctf-magic-ways-writeup-4ck6) | Width `0x1F4` (500), height zeroed, bit depth 8, colour type 2. The author patched height to 500 and the IHDR CRC to `44b448dd`. | $D_{\text{expected}} = 500 \times 1501 = 750{,}500$. The writeup guessed "square"; the size and CRC checks would have confirmed it. |
| **RACTF 2020 "Dimensionless Loading"** (CTFtime writeup 21232) | Width and height both zero, original CRC intact. | The intact CRC is the witness that recovers both numbers. |
| **TCP1P CTF 2023 "brokenimg"** (CTFtime writeup 37997) | `pngcheck` showed `500 x 502`, `CRC error in chunk IHDR (computed 097ce9d6, expected 8fe89b78)`. A brute-forcer found `500 x 501` matches the stored CRC, but the result still rendered corrupted. The author then reached a 497-wide layout by hand. | Our **failed path** is below. |

Note: the writeup for Magic Ways does not say what CRC was originally stored in the file, so I make no claim about it.

#### Worked example, Part B: a full run you can reproduce

Part A has no observed output from me, so Part B uses a **training sample built by script**. It is not a challenge file. It copies the *shape* of the cases above: a 500-wide, 8-bit RGB image whose height field was shrunk with the original CRC left stale. Every byte is reproducible.

**Environment.** I ran this on Ubuntu 24.04.5, Python 3.12.3, standard library only, plus Pillow 13.0.0 for the decode check. Your course image is the pinned Debian 12 base, where `python3` is Python 3.11 [Unverified: I did not run on Debian 12 itself]. The scripts below use only `struct` and `zlib`, so their output should not depend on that difference. Record `python3 --version` and `dpkg -s python3-pil | grep Version` in your transcript. `sha256sum` of generated PNGs can vary if your zlib build compresses differently.

**Step 0. Make the sample** (`make_crop_demo.py`, shown in full in the transcript source; it writes `orig.png` and `crop_demo.png`).

```bash
# base image: debian:12 ; package: python3 (stdlib only) ; run in /work (writable), never in /evidence
python3 make_crop_demo.py
```

```text
wrote orig.png and crop_demo.png; raw scanline bytes = 750500
```

*Rationale:* the generator tells us the true uncompressed size ($750{,}500$), so we have ground truth to check the method against. In a real challenge you will not have this, and that is exactly what the audit has to reconstruct.

**Step 1. Reason, then look at the bytes.**  
*Reason to run:* a viewer fails and we need the header fields at known offsets, per ch00.it03.

```bash
xxd -g1 -l 48 crop_demo.png
```

```text
00000000: 89 50 4e 47 0d 0a 1a 0a 00 00 00 0d 49 48 44 52  .PNG........IHDR
00000010: 00 00 01 f4 00 00 01 90 08 02 00 00 00 44 b4 48  .............D.H
00000020: dd 00 00 08 2e 49 44 41 54 78 da ed da c1 0d 83  .....IDATx......
```

Reading it by offset, all multi-byte numbers big-endian:

- Width at `0x10`: `00 00 01 f4` = 500.
- Height at `0x14`: `00 00 01 90` = 400.
- `08` is bit depth 8. `02` is colour type 2 (RGB). The last three zeros include interlace 0.
- The stored CRC at `0x1d` is `44 b4 48 dd`.

*Alternative rejected:* running `binwalk` or `strings` here. The signature is intact and the problem is a header field, so those would add no information about the question.

**Step 2. Run the audit** (`png_audit.py`, read-only).  
*Reason to run:* it computes both witnesses at once, which is the highest information gain per second at this point.

```bash
python3 png_audit.py crop_demo.png
```

```text
signature: OK
  @0x0008 IHDR len=13     crc BAD stored=44b448dd computed=d7d10591
  @0x0021 IDAT len=2094   crc ok  stored=eadb1dd0 computed=eadb1dd0
  @0x085b IEND len=0      crc ok  stored=ae426082 computed=ae426082
IHDR: width=500 height=400 depth=8 colour_type=2 interlace=0
IDAT decompressed bytes D = 750500  (stream ended cleanly: True)
expected from IHDR = 400 * 1501 = 600400   difference D - expected = 150100
D / row_bytes = 500 rows  (IHDR says 400)
size-consistent (w,h) pairs with w<=4096: 18
  ...
  500 x 500   CRC matches stored IHDR CRC: True
  ...
```

(I trimmed 17 non-matching rows; the full run printed 18 pairs, all but one `False`.)

Reading the result:

1. **Only `IHDR` has a bad CRC.** `IDAT` and `IEND` are fine, so the image data was not touched. The damage is local to one small field.
2. **$D = 750{,}500$ but the header predicts $600{,}400$.** The difference, $150{,}100$, is exactly $100 \times 1501$, which is 100 missing rows. With width and depth trusted, only height can explain it.
3. **There are 18 size-consistent pairs, and only $500 \times 500$ matches the stored CRC.** Size alone is ambiguous. CRC alone would need a search. Together they give one answer.

**Step 3. Repair a copy** (`png_repair.py`).  
*Reason:* the audit named one field and one value, so we change exactly that and nothing else.

```bash
python3 png_repair.py crop_demo.png fixed.png 500 500
```

```text
patched 500x500; new IHDR CRC = 44b448dd
```

The recomputed CRC is `44b448dd`, the same value that was stored all along. That is the CRC's "tamper evidence" at work. It was recording the original header the whole time.

**Step 4. Verify with an independent decoder, not just with our own script.**

```bash
python3 try_open.py crop_demo.png ; python3 try_open.py fixed.png
cmp orig.png fixed.png && echo identical
```

```text
crop_demo.png -> FAILED: UnidentifiedImageError cannot identify image file 'crop_demo.png'
fixed.png -> opened, size (500, 500) pixel(0,450) = (0, 0, 0)
```

The tampered file is rejected, and the repaired copy opens at full size. Row 450 is black, and that row lies in the part the tampered header would have hidden. I also ran `cmp` and the repaired file was byte-identical to `orig.png`. You cannot do that comparison on a real challenge, but you can run the audit again and see the difference line read $0$.

---

### Failed Path: two wrong hypotheses, and what kills them

**Wrong hypothesis 1: "A CRC error means the file is corrupt beyond use."**  
*Killed by:* the Step 3 and Step 4 results above. One `IHDR` field was wrong, the rest of the file was intact, and a recomputed CRC plus a restored height produced a file that decodes.

**Wrong hypothesis 2: "The blank white strip at the bottom of the render means there is no more data."**  
I tested this directly. With the stale CRC replaced so a decoder will accept the 400-row header, Pillow rendered `(500, 400)` and the last row (399) was `(255, 255, 255)`, white. The picture ended in a clean blank margin. But the audit says $150{,}100$ more bytes exist. A viewer draws only as many rows as the header says and silently ignores the rest. The picture cannot tell you how much data is left. The byte count can.

**A real-world failed path: matching the CRC is not the same as matching the pixels.**  
In the TCP1P writeup, brute-forcing against the stored CRC produced `500 x 501`, and the author reports the output was still corrupted. The sizes involved are:

| Candidate | $H \times (1+3W)$ |
| --- | --- |
| Tampered header, 500 × 502 | 753,502 |
| CRC-matching, 500 × 501 | 752,001 |
| Writeup's final layout, 497 × 501 | 747,492 |

[Inference] A CRC-consistent header can still disagree with how the pixel rows were actually laid out, and comparing each candidate's expected size with $D$ would have shown that. I could not fetch the original file, so I have not verified this against $D$. The lesson holds either way: **the CRC tells you what the header once said, and the decompressed size tells you what the pixel data needs.** Use both.

---

### Faded Example

Same procedure, new numbers. Fill in the blanks, then open the answer.

An 8-bit RGB PNG (colour type 2, interlace 0) has this audit output:

```text
IHDR: width=320 height=0 depth=8 colour_type=2 interlace=0
  IHDR crc BAD
IDAT decompressed bytes D = 153920
```

> [!question] Faded Step 1 of 3: which field is tampered, and how do you know?  
> Compute `row_bytes` and the implied number of rows. Then say what the header's height of $0$ predicts for $D_{\text{expected}}$.
>
> > [!check]- Answer & Why  
> > $\text{row\_bytes} = 1 + 3 \times 320 = 961$. Implied rows $= 153920 / 961 = 160$ exactly, since $961 \times 160 = 153{,}760$ … check again: $961 \times 160 = 153{,}760$, which is **not** $153{,}920$, so 160 is wrong.
> >
> > Redo it properly. $153920 / 961 \approx 160.17$, which is not an integer. So **no integer height fits width 320**, and that tells you something useful: width 320 is not consistent with $D$.
> >
> > This is the point of the exercise. The header's height of $0$ predicts $D_{\text{expected}} = 0$, which disagrees with $153{,}920$, so the header is wrong. But the width cannot be trusted either, because the division is not clean. When the implied row count is not an integer, **suspect width too**, and search over width as the audit script does.

> [!question] Faded Step 2 of 3: search for the true dimensions  
> Using $D = 153920$, find a width $w$ with $(1 + 3w) \mid 153920$ and a plausible aspect ratio. Hint: factor $153920 = 2^6 \times 5 \times 13 \times 37$.
>
> > [!check]- Answer & Why  
> > We need $1 + 3w$ to be a divisor of $153{,}920$ with $1+3w \equiv 1 \pmod 3$. Try divisors near a plausible width: $1 + 3 \times 160 = 481 = 13 \times 37$, which divides $153{,}920$ ($153920 / 481 = 320$). So $w = 160$, $h = 320$ is size-consistent.
> >
> > Other divisors also work, for example $1+3\times 64 = 193$ does not divide it, but $1 + 3 \times 37 = 112$ does ($153920/112 = 1374.28$, no). The point is that there can be several candidates, which is why the stored CRC is the tiebreaker. In the unit's own run, 18 size-consistent pairs collapsed to 1 under the CRC test.
> >
> > **Process lesson:** you factor $D$, list candidates, and then let the CRC pick one. You do not guess from a "nice-looking" ratio.

> [!question] Faded Step 3 of 3: what do you do next, and what is your stopping rule?  
> Name the repair action, the verification, and one condition that would make you stop and re-triage.
>
> > [!check]- Answer & Why  
> > **Repair:** patch width and height on a *copy* with `png_repair.py`, recomputing the IHDR CRC.  
> > **Verify:** re-run the audit and require every chunk CRC `ok`, the `difference` line to read $0$, and an independent decoder to open the file.  
> > **Stop and re-triage if:** no size-consistent pair also matches the stored CRC, or you have used the 25-minute timebox. Either means another IHDR field (bit depth, colour type, interlace) or the data stream is the problem, not the dimensions.
> >
> > Why a stopping rule: without one, "try a few more sizes" turns into the roulette this course is built to prevent.

---

### Boundary Conditions & Failure Modes

| Situation | What you will see | What it means | What to do |
| --- | --- | --- | --- |
| **Tamperer also recomputed the CRC** | `IHDR` CRC is `ok` but $D \ne H \times \text{row\_bytes}$ | CRC passes for the lie, so witness 2 is gone | Size is your only witness. List the pairs, render each, and record each in the hypothesis ledger |
| **Bit depth, colour type, or interlace tampered** | No pair matches $D$ with the stated $S$ and $B$ | The row-size formula inputs are wrong | **Stop and re-triage.** Repeat the search over $(B, S)$ combinations, within the timebox |
| **Interlace byte is 1** | The simple formula does not apply | Rows are stored in 7 passes | Do not use the one-line formula. Flag it and use a decoder that reports pass sizes |
| **IDAT stream truncated or damaged** | `stream ended cleanly: False` | $D$ is not the full image size | Fix or recover the stream first; dimension arithmetic is meaningless until then |
| **Several IDAT chunks** | Per-chunk sizes look odd | The zlib stream spans all of them | Concatenate all IDAT data before inflating, as the script does |
| **Prefix prepended or signature damaged** | Offsets 16, 20, 29 land on the wrong bytes | The fixed offsets assume a clean start | Find `IHDR` first and use offsets relative to it |

**A shell pitfall I hit while writing this unit.** The Magic Ways writeup patches bytes with `printf '\x00\x00\x01\xf4' | dd of=... seek=20 conv=notrunc`. In my sandbox the default shell was `dash`, and `dd` reported `16 bytes copied`, not 4. That is the literal text `\x00\x00\x01\xf4`, which corrupted the file, and the decoder failed. Under `bash -c "printf '\x00\x00\x01\xf4' | dd ..."` it copied 4 bytes and the result was byte-identical to the original. Prefer the Python repair script, or check the byte count `dd` reports every time.

**Timebox and stop rule for the whole procedure (25 minutes):**

- Minutes 0–5: chunk walk and audit.
- Minutes 5–15: candidate list, CRC filter, one repair on a copy.
- Minutes 15–25: verify, ledger, and decide.
- **Re-triage immediately if:** no pair matches $D$; the audit does not improve after 3 repairs; or the 25 minutes run out.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> You receive `chall.png` on a read-only evidence mount. The audit prints:
>
> 
>
```text
signature: OK
  IHDR crc BAD stored=0d b3 f6 c0
IHDR: width=0 height=0 depth=8 colour_type=6 interlace=0
IDAT decompressed bytes D = 1536000
```
>
> (a) Compute `row_bytes` for width $w$ in terms of $w$. (b) State what you would run next and the reason for it. (c) Name the check that tells you the repair worked, and the condition that makes you stop.
>
> > [!check]- Answer & Why  
> > (a) Colour type 6 has $S = 4$ and depth 8, so $\text{row\_bytes} = 1 + 4w$, and $h = D / (1 + 4w)$ must be an integer.
> >
> > (b) Width and height are both zero, so size gives a list of candidates but not the answer. **Next, search over $w$ for size-consistent pairs and test each against the stored CRC `0db3f6c0`**, because the stored CRC is intact evidence of the original header. The reason is that the CRC is the only witness that separates the candidates. Work on a copy in `/work`, and record the sha256 of the evidence before and after.
> >
> > (c) The repair worked if every chunk CRC is `ok`, the `difference` line is $0$, and an independent decoder opens the file. **Stop and re-triage** if no pair matches both $D$ and the stored CRC, or at 25 minutes.
> >
> > Why: the failure mode to avoid is trying random sizes in a viewer. Each tool run needs a stated reason, and here the reason is "the CRC is the one witness that is still intact."

> [!question] Transfer problem  
> A different file has a **valid** `IHDR` CRC and `IHDR` reads `500 x 500`, 8-bit RGB. But the audit shows $D = 746{,}000$ and an independent decoder renders a skewed image. A teammate says "the CRC is fine, so the header is right." What is your hypothesis and your next step?
>
> > [!check]- Answer & Why  
> > $500 \times 1501 = 750{,}500 \ne 746{,}000$, so the header disagrees with the pixel data even though the CRC passes. Note that $746{,}000 = 500 \times 1492 = 500 \times (1 + 3 \times 497)$, which fits a 497-wide, 500-row layout.
> >
> > **Hypothesis:** the pixel rows were written with a different width than the header says, or the tamperer recomputed the CRC over a changed header. **Next step:** run the candidate search with $D$, then render the 497-wide candidate and compare it with the 500-wide render, logging both in the hypothesis ledger.
> >
> > Why the CRC does not settle this: it proves the header is internally consistent and unmodified since the CRC was written, not that the header matches the pixels. This is the same trap as the TCP1P writeup, where a CRC-matching size still rendered wrong [Inference, see the Failed Path section].

---

### Retention Anchors

**Decision triggers**

- `IHDR` CRC mismatch, or a viewer rejecting a PNG whose signature is fine → run the audit before anything else.
- Image looks cropped, or ends in a blank strip → compare $D$ with $H \times \text{row\_bytes}$. Do not trust the picture.
- Implied row count is not an integer → suspect width as well as height.

**Invariants**

- CRC32 covers **type + data**, never the 4-byte length.
- $D_{\text{expected}} = H \times (1 + \lceil W S B / 8 \rceil)$ for interlace 0.
- Always inflate the **concatenation of all IDAT data**, with an output cap.
- Repair a **copy**. Hash the evidence before and after.

**Common error traps**

- "Fix the CRC to match whatever the header says." That hides the tamper instead of undoing it.
- "No visible content below, so no data below." The byte count disagrees with the picture.
- "The CRC passes, so the header is right." It only proves the header matches its own checksum.
- Patching bytes with `printf '\x..'` under `dash`. Check the byte count `dd` reports.

**Stop and re-triage if:** no size-consistent dimension pair matches $D$, the audit does not improve after 3 repairs, or 25 minutes have passed.

**Spiral link forward.** Next unit, ch03.it01, moves from container fields to pixel values. The audit habit stays the same: state the reason, run the probe, record the output.
