## Bounded Parameter Search with a Plausibility Oracle

### Advance Organizer

**Goal.** When a lossless image (PNG or BMP) might hide a payload in its least-significant bits, you will list every extractor setting that could plausibly apply, count them before running anything, and judge every output with a fixed pass/fail check. This replaces trying tools until one prints text.

**Refreshers.**

- ch03.it01: an LSB extractor reads the lowest bit of each carrier byte and packs eight of them into one output byte.
- ch03.it02: a bit-plane image shows whether a plane is structured (probably untouched) or noise-like (possibly carrying data).
- ch00.it06: a hypothesis ledger records the claim, the artifact that supports it, and the artifact that would falsify it, under a timebox.

**New terms.**

- **Parameter**: any choice your extractor must make that the embedder also made (which channels, how many bits, in what order).
- **Grid**: the list of all parameter combinations. Each combination is a *cell*.
- **Oracle**: a short function that looks at an output and answers "plausible payload, yes or no" using the same thresholds every time.

**Applies when:** the file is a lossless pixel carrier, earlier triage found no metadata or trailing-data payload, and a bit-plane view looked structured or suspicious.

**Timebox (novice): 20 minutes.** **Stop and re-triage if:** every cell in the grid has run and none passes the oracle. Do not widen the grid at random; go back to the coverage ledger.

> [!note] Reproducibility status  
> **[Confirmed]** Every output below was observed in a container running Ubuntu 24.04.5 (python3 3.12.3, numpy 2.5.4, coreutils 9.4-3ubuntu6.3, file 1:5.45-3build1, xxd 2:9.1.0016-1ubuntu7.20). **[Unverified]** I did not re-run them in a Kali image. The scripts use only Python and numpy, so identical output is expected. Check the sha256 below before comparing anything.

---

> [!question] Entry Prediction  
> A 1200×630 24-bit BMP is suspected of hiding text in its LSBs. You run **one** extractor with **one** setting. It prints nothing readable. Before reading on, estimate how many distinct settings an embedder could plausibly have used, and what that single run tells you about the file.

> [!check]- Answer & Why  
> By the end of this unit the count will be 160 cells (80 at each of two candidate start offsets). One run covers 1/160 of them, under 1%. It tells you only that *that cell* is not the payload. "Nothing readable" bounds the search by the probes actually run. It does not show the file is clean. The rest of the unit makes you count the cells first, so you know what a null result covers.

---

### Conceptual Why + Worked Example

**Why a grid works.** Embedding is a deterministic recipe: pick carrier bytes in some order, overwrite their low bits, pack the payload bits in some order. Extraction is the same recipe run backwards. Every knob in that recipe is a parameter. A wrong value for any *one* knob scrambles the output into noise. So "no output" means "not this cell". The number of knobs is small, which makes exhaustive search affordable. Trying tools until one prints something has no way to say which cells were never tried.

**The artifact.** picoCTF 2018, *Load Some Bits* (Forensics, 500 points), a retired challenge. File: `pico2018-special-logo.bmp`, archived at `Dvd848/CTFs`, path `2018_picoCTF/images/pico2018-special-logo.bmp`. The public writeup is `2018_picoCTF/LoadSomeBits.md` in the same repo. The writeup's author reports that zsteg and Stegsolve found nothing **[Unverified]**: I did not run either. The sweep below shows how a bounded grid handles that situation.

#### Step 1: Identity and structure (reason: you must know what the file is, and what it claims about itself, before choosing parameters)

```bash
# Base: Ubuntu 24.04.5 container (re-run in your pinned Debian/Kali image)
# Packages: coreutils 9.4 (sha256sum), file 5.45, xxd 9.1.0016
sha256sum pico2018-special-logo.bmp
file pico2018-special-logo.bmp
```

Observed:

```text
833d3183757f7577b8ef625bad801cd98cd94db9b0b71b8a7db492d4476517c0  pico2018-special-logo.bmp
pico2018-special-logo.bmp: PC bitmap, Windows 98/2000 and newer format, 1200 x 630 x 24, cbSize 2268138, bits offset 138
```

The file declares a total size of 2,268,138 bytes and says pixel data starts at byte 138. Rejected alternative: opening it in an image viewer. A viewer would render it and hide the declared-versus-actual comparison this step exists to make.

#### Step 2: Declared length vs actual length (reason: a mismatch means the declared pixel offset cannot be trusted)

```bash
# Base: same container; python3 3.12.3
wc -c pico2018-special-logo.bmp        # actual size
python3 -c "print(54+1200*630*3, 138+1200*630*3)"
```

Observed: `2268054` for the file, and `2268054 2268138` for the two sums. The file is **84 bytes shorter than it claims**. 54 + 1200×630×3 matches the real length exactly. The declared 138 does not. **[Confirmed]** The pixel data really occupies bytes 54 to the end. Pillow 13.0.0 agrees that something is wrong: `Image.open(...).convert("RGB")` raised `OSError: image file is truncated (3516 bytes not processed)`. A library-based extractor would have died here. A hand-rolled one that reads raw bytes does not.

This gives the first grid dimension: **start offset ∈ {54, 138}**, the real one and the declared one.

---

### Worked Example, continued: build the grid and the oracle

#### Step 3: One real byte-to-character conversion (concrete)

Bytes 54–61 of the file are `00 01 01 01 00 00 00 00`, taken from `xxd -s 54 -l 16`. Their low bits are `0 1 1 1 0 0 0 0`.

| Packing order | Reading | Byte | Looks like |
| --- | --- | --- | --- |
| MSB-first | `01110000` | `0x70` | the letter `p` |
| LSB-first | `00001110` | `0x0e` | control character, not text |

The next eight bytes give `0x69` (`i`), then `0x63` (`c`), then `0x6f` (`o`). Same bytes, two packing orders, and only one produces text. That is a parameter.

#### Step 4: List the parameters and count the cells *before* running (representational)

| Parameter | Values | Count | Why it is a real choice |
| --- | --- | --- | --- |
| Channel set | R, G, B, RGB, BGR | 5 | Embedders differ on which channels carry bits and in what order they are read |
| LSBs per byte | 1, 2 | 2 | Ch03.it01 showed 1 and 2 are the common depths |
| Bit packing | MSB-first, LSB-first | 2 | Step 3 |
| Scan order | `xy` (top-down), `yx` (column-first), `xY` (bottom-up, i.e. BMP file order), `bY` (bottom-up, column-first) | 4 | A BMP stores its rows bottom to top |
| Start offset | 54, 138 | 2 | Step 2 |

$$
N = 5 \times 2 \times 2 \times 4 \times 2 = 160
$$

#### Step 5: Define the oracle (stated thresholds, applied identically to every cell)

An output passes if **any** of these holds on its first 32 bytes: printable-byte ratio ≥ 0.90; it starts with a known magic (`\x89PNG`, `PK\x03\x04`, `%PDF`, `\xff\xd8\xff`, `GIF8`, `\x1f\x8b`); or it contains a flag shape (`word{...}`). Alternatives rejected: eyeballing outputs (it does not scale and drifts), and "contains any printable text" (random bytes are about 37% printable, so that test fires constantly).

```
```

```mermaid
flowchart TD
  A["Triage: sha256, file, header vs actual length"] --> B["List parameters and values"]
  B --> C["Count N = product of value counts"]
  C --> D["Run one cell: extract first 64 bytes"]
  D --> E{"Oracle: printable >= 0.90, or magic, or flag shape"}
  E -->|pass| F["Extract in full, validate, log in ledger"]
  E -->|fail| G{"Cells left?"}
  G -->|yes| D
  G -->|no| H["STOP: grid exhausted. Re-triage from the coverage ledger"]
```

#### Step 6: Run it (two passes, cheap first)

**Pass A, 4 cells (start offset × bit order), file `grid.py`.** Reason: this separates the Step 2 question before spending effort on channels and scans.

```bash
# Base: Ubuntu 24.04.5 container; python3 3.12.3; numpy 2.5.4 not needed for this pass
python3 grid.py
```

Observed:

```text
cell                               printable%  magic flag-shape  first 24 bytes
start=54 msb                              100  False       True  b'picoCTF{st0r3d_iN_tH3_l3'
start=54 lsb                               34  False      False  b'\x0e\x96\xc6\xf6\xc2*b\xde\xce.\x0cN\xcc&\xfa\x96r\xfa.\x12\xcc\xfa6\xcc'
start=138 (bfOffBits) msb                  50  False      False  b'\x07#6E\xf6\x94\xe5\xf7D\x835\xf6\xc33CWE\xf73\x16v\xe3\x16c'
start=138 (bfOffBits) lsb                  34  False      False  b'\x e0\xc4l\xa2o)\xa7\xef"\xc1\xaco\xc3\xcc\xc2\xea\xa2\xef\xcchn\xc7h\xc6'
```

The hit is at start offset 54, MSB-first. The declared offset 138 fails. Its 50% printable score is a **near miss**, not a hit, and it falls under the 0.90 threshold. **[Inference]** It is 84 bytes off, and 84 mod 8 = 4, so every output byte straddles two real characters by half a byte.

**Pass B, 80 cells (channels × depth × packing × scan) at start 54, file `pixgrid.py` lines 8–11 define the grid, lines 29–34 the oracle, lines 36–44 the loop.** Reason: Pass A found the start offset but ran only one channel and scan setting. Confirm the hit is not a coincidence and see which neighbours fail.

```bash
# Base: Ubuntu 24.04.5 container; python3 3.12.3, numpy 2.5.4
python3 pixgrid.py
```

Observed:

```text
grid = 5 channel sets x 2 bit-depths x 2 bit orders x 4 scan orders = 80 cells
elapsed = 0.20 s; cells passing oracle (printable>=0.90 or magic or flag-shape) = 1
('BGR', 1, 'msb', 'xY', 1.0, False, True, b'picoCTF{st0r3d_iN_tH3_l345t_s1')
```

**One of 80 cells passes**, in 0.20 seconds. The winning cell is BGR, 1 bit, MSB-first, bottom-up (BMP file order). Neighbours, with the other three parameters fixed at the winner's values:

| Changed parameter | Printable ratio | First bytes |
| --- | --- | --- |
| none (winner) | 1.00 | `picoCTF{st0r3d_i` |
| scan `xy` (top-down) | 0.00 | sixteen `\x00` bytes |
| channels `RGB` | 0.41 | `\xc43N\xd9\x99QP...` |
| packing `lsb` | 0.34 | `\x0e\x96\xc6\xf6...` |
| depth 2 | 0.16 | `\x15\x00\x14A...` |

Each neighbour changes *one* parameter, and each fails. The top-down cell yields all zero bytes, so an extractor that stops at a zero byte prints an **empty string**. That is "no output" from a file that does carry a payload.

#### Step 7: Full extraction and validation (reason: oracle passes the first 32 bytes; the whole payload needs checking)

The writeup's own script (`LoadSomeBits.md`, skip 54, MSB-first, stop at a zero byte) run unmodified on the same file printed `picoCTF{st0r3d_iN_tH3_l345t_s1gn1f1c4nT_b1t5_882756901}`. **[Confirmed]** It ended cleanly at a zero byte, which is the payload's framing (terminator).

#### Coverage ledger

| Cells | Status | Reason |
| --- | --- | --- |
| 80 (start 54) | run, 1 hit | Pass B |
| 2 (start 138, BGR, 1 bit, `xY`, both packings) | run, no hit | Pass A |
| 78 (start 138, remaining combinations) | **not run** | Hit already found at 54; length arithmetic shows data starts at 54 |

Writing the 78 unrun cells down is the habit. If the hit had not come, those 78 are the first place to look.

---

### Own Extractor vs zsteg

|  | Own extractor | zsteg (free Ruby gem, MIT) |
| --- | --- | --- |
| Wins when | Header is inconsistent (this file), framing is custom, you need a parameter the tool lacks | Standard PNG/BMP and a standard recipe; it sweeps many cells in one command |
| Cost | You write about 30 lines | One install and one command |
| Failure signal | You see exactly which cells ran | Silent on cells it never tried |

zsteg's README documents `-a` to try all known methods and `-E "b1,rgb,lsb"` to extract one named cell. **[Confirmed]** from the README. Whether zsteg would find this file's payload I did not test **[Unverified]**. **[Speculation]** An inconsistent header might be what defeats a tool that trusts it. Run zsteg first when the file is standard. Fall back to your own extractor the moment a tool or library rejects the file, or a null result needs a coverage ledger behind it.

---

### Faded Example

Another learner ran **only** the cell `BGR, 1 bit, MSB-first, top-down (xy)` at start 54, with an extractor that stops at the first zero byte. It printed nothing, and they wrote "no payload".

Fill in the blanks.

1. Cells run so far: ____ of 160.
2. The first 16 bytes that cell produced: ____.
3. Why the extractor printed nothing: ____.
4. A statement the evidence **does** support: ____.
5. Next action, with its stated reason: ____.

> [!question]  
> Complete all five blanks, then open the answer.

> [!check]- Answer & Why
>
> 1. **1** of 160.
> 2. Sixteen `\x00` bytes (observed in the neighbour table above).
> 3. The extractor stops at the first zero byte, and the first byte is zero, so it prints an empty string. The input is zero-filled in that scan order, not absent.
> 4. "The cell BGR/1/MSB/xy at start 54 does not yield a plausible payload." Nothing wider follows.
> 5. Run the remaining 79 cells at start 54 (the 0.20 s grid), because the top-down scan merely read from the other end of the file, and a different scan order could be the right one.
>
> The *why*: a null result is bounded by the probes you ran. Your coverage ledger converts "nothing printed" into "1 of 160 tried".

---

### Boundary Conditions & Failure Modes

- **Wrong hypothesis killed:** "Try every tool until one prints text." Killed by the grid size: with 160 cells, a random tool covers a fraction of a percent, and a hit anywhere would look like success without a record of what was skipped.
- **Misconception corrected:** no output does not mean no payload. A wrong packing order, channel order, scan order, or start offset all produce garbage or zeros.
- **Oracle false positives:** short strings can pass a loose printable test. Keep the flag-shape and magic checks, and require length (see Exit Check).
- **Oracle false negatives:** a compressed or encrypted payload is not printable and has no magic you listed. The oracle would miss it. **[Inference]** When every cell fails, widen the oracle (for example, entropy per offset) before widening the grid.
- **Header lies:** declared and actual length disagree (here by 84 bytes). Never let a library's parse be the only thing standing between you and the bytes.
- **Beyond the grid:** payloads that use more than 2 bits per byte, or only part of the image, are outside this grid. Add dimensions only with a stated reason.

**Stop and re-triage if:** every cell has run, none passes the oracle, and the 20-minute timebox is spent. Go back to the earlier sweep (metadata, trailing data, structure) and update the hypothesis ledger.

---

### Exit Check (Unassisted Problem & Transfer)

**Unassisted problem.** A public zsteg run on a retired picoCTF image (`husky.png`, from aldeid's zsteg page) printed these lines:

```text
b1,r,lsb,xy         .. text: "^5>c[rvyzrf@"
b1,rgb,lsb,xy       .. text: "picoCTF{r34d1ng_b37w33n_7h3_by73s}"
b1,abgr,msb,xy      .. file: PGP Secret Sub-key -
b2,g,msb,xy         .. text: "ADTU@PEPA"
```

Apply the oracle from Step 5. Which lines pass, which cell do you extract, and what does the second-from-top result teach about the oracle?

> [!question]  
> Work it out, then open the answer.

> [!check]- Answer & Why  
> Only `b1,rgb,lsb,xy` passes, through its flag shape. Extract it with zsteg's documented form `zsteg -E "b1,rgb,lsb,xy" husky.png`. The other lines are short printable text (`"^5>c[rvyzrf@"`, `"ADTU@PEPA"`) and a "file" label that is a guess at a signature in random bytes. Zsteg itself labels short noise as "text". Without the flag shape and a length requirement, a ≥0.90 printable ratio on a dozen characters would give false hits. The flag text in that output suggests the challenge was picoCTF 2019 *Reading Between the Bits* **[Inference]** from the flag's wording; I did not confirm that.

**Transfer problem.** You have a 24-bit PNG, and a bit-plane view shows noise in the lowest planes of all three channels. You decide to try channel sets (R, G, B, RGB, BGR), depths (1, 2, 3), bit packings (MSB, LSB), scan orders (`xy`, `yx`). (a) How many cells? (b) The first run finishes after 3 cells with no pass: what may you say? (c) All cells finish with no pass: what now?

> [!question]  
> Answer (a), (b) and (c).

> [!check]- Answer & Why  
> (a) $5 \times 3 \times 2 \times 2 = 60$ cells.  
> (b) Only that those 3 cells do not yield a plausible payload; 57 are unrun, so no conclusion about the file.  
> (c) Stop and re-triage, per the stated trigger. Re-read the coverage ledger, check whether the container's declared structure matches the actual file (header offset, length), and widen the oracle before widening the grid.

---

### Retention Anchors

**Decision triggers**

- Before running any extractor, write the parameter list and $N$.
- A tool or library rejects the file, or header and file length disagree: switch to your own byte-level extractor.
- Every cell has run with no pass: re-triage, do not widen the grid at random.

**Invariants**

- Every output is judged by the same oracle with stated thresholds.
- Every null result is reported as "k of N cells tried".
- Verify the evidence hash before comparing outputs.

**Error traps**

- Treating zero-length output as "no payload". A zero byte can be the *first* byte of a zero-filled stream.
- Treating a 50% printable ratio as a hit. Near misses usually mean one parameter is slightly off, here by half a byte.
- Running a tool with no stated reason. That is the roulette signature.

> [!question] Open design questions for the curriculum owner
>
> 1. **Base image.** Command blocks were observed on Ubuntu 24.04.5, not Debian/Kali. *Recommendation:* re-run the two scripts in the pinned Kali image once and replace the observed header lines, since the logic is unchanged.
> 2. **Artifact copy.** The BMP comes from a third-party writeup repo, not from picoCTF's own archive. *Recommendation:* keep the sha256 in the unit and tell learners to stop if their hash differs.
