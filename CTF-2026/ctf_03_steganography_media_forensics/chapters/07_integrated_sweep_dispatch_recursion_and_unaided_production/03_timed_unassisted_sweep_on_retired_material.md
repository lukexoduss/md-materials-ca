## Timed Unassisted Sweep on Retired Material

### Advance Organizer

**Goal.** You are given a media file you have never seen, a 45-minute run cap and a 20-minute write-up cap. You run a fixed-order detection sweep and state a reason before every tool. Then you write a decision record in which every claim has a supporting artifact and a falsifying artifact. Finally you mark which steps wasted time.

**Refresher (ch07.it02).** The container type and the lossy/lossless flag choose the branch of the sweep, and an extracted payload that is itself a carrier re-enters the sweep at Tier 0, capped by a depth limit and loop-detected by hashing each artifact.

**New terms.**

- **Carrier:** the part of a file that hides data.
- **Payload:** the hidden data.
- **Decision record:** your hypothesis ledger from ch00.it06 with two extra columns, *predicted gain* and *actual gain*.
- **Gain per second:** a rough 1-to-3 score (H/M/L) of how much a result narrows what the file can be, divided by how long it takes. It is a judgement aid, not a measured quantity.

**When this applies.** Any retired CTF image, audio or document file where the first question is "where do I even start?"

**Provenance of every artifact below.** I fetched them from a public archive of past CTF challenges, `github.com/ctf-wiki/ctf-challenges`, at commit `18d67d158d0729fca20597723c763f475f7968cd`:

```bash
# base: Ubuntu 24.04.5 LTS (author sandbox, observed) | pkg: git 1:2.43.0-1ubuntu7.4
git clone --depth 1 --filter=blob:none --sparse https://github.com/ctf-wiki/ctf-challenges.git
cd ctf-challenges && git sparse-checkout set misc
```

**Environment honesty.**

- **[Verified]** Every output in this unit was observed in an Ubuntu 24.04.5 sandbox, not in Kali. Versions are given in each block.
- **[Unverified]** The same commands on your pinned Debian/Kali image. Tool versions will differ. Record yours (`dpkg -l <pkg>`) at the top of your transcript. Mount the evidence read-only and take sha256 before and after, as in earlier units.

> [!question] Entry Prediction  
> A friend gets a PNG with no instructions. They run six tools in a row and the flag appears at tool five. Before reading on, write two things:
>
> 1. What would you run first, and what single reason would you write down before running it?
> 2. Does "the flag appeared" tell you the process was good? Name what you would need to see instead.

> [!check]- Answer & Why
>
> 1. A good first tool is the cheapest one that picks the branch. `file` takes a fraction of a second and returns the container and whether it is lossy. A good reason sounds like: "It tells me which carrier classes are even possible."
> 2. No. The flag proves the outcome only. Process quality shows up in how many steps had no stated reason, how many repeated something an earlier step already settled, and how many dead ends were recorded honestly. The worked example below finds the flag and still marks 3 of 10 rows as wasted.

---

### Conceptual Why + Worked Example

**Why a fixed order.** Some probes are cheap and rule out whole branches. Others are slow and only help after the branch is chosen. Running the cheap ones first is information gain per second. A tool run with no stated reason is the roulette signature. The reason column is the guard against it.

Here is the sweep as tiers with timeboxes for a novice. The hard cap is 45 minutes.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 250" role="img" aria-labelledby="t1 d1" font-family="sans-serif" font-size="13" fill="none" stroke="currentColor">  
<title id="t1">Four sweep tiers with timeboxes and a recursion loop (svg_diagram)</title>  
<desc id="d1">Tier 0 identify, Tier 1 structure, Tier 2 carrier branch, Tier 3 recurse on payload, with a loop back to Tier 0 capped at depth 3.</desc>  
<rect x="10" y="40" width="150" height="90" rx="6" /><rect x="190" y="40" width="150" height="90" rx="6" /><rect x="370" y="40" width="150" height="90" rx="6" /><rect x="550" y="40" width="140" height="90" rx="6" />  
<path d="M160 85H188M340 85H368M520 85H548" marker-end="url(#a)" />  
<g fill="currentColor" stroke="none">  
<text x="20" y="62" font-weight="bold">Tier 0 Identify</text><text x="20" y="84">file, exiftool</text><text x="20" y="104">reason: pick branch</text><text x="20" y="122">box: 5 min</text>  
<text x="200" y="62" font-weight="bold">Tier 1 Structure</text><text x="200" y="84">walk chunks/segments</text><text x="200" y="104">declared vs real size</text><text x="200" y="122">box: 10 min</text>  
<text x="380" y="62" font-weight="bold">Tier 2 Carrier</text><text x="380" y="84">pixels / spectrogram /</text><text x="380" y="104">objects, per branch</text><text x="380" y="122">box: 20 min</text>  
<text x="560" y="62" font-weight="bold">Tier 3 Recurse</text><text x="560" y="84">hash payload</text><text x="560" y="104">depth cap 3</text><text x="560" y="122">box: 10 min</text>  
<text x="210" y="222">new artifact: hash it, go back to Tier 0 (stop at depth 3 or a repeated hash)</text>  
</g>  
<path d="M620 130V200H85V132" marker-end="url(#a)" />  
</svg>

Each tier has its own stop condition. When a tier's timebox runs out, you stop, re-triage with the branch table, and write down what that tier did not cover.

| Tier | Trigger | Reason (stated before running) | Rejected alternative | Timebox | Stop condition |
| --- | --- | --- | --- | --- | --- |
| 0 | Any unknown file | Container and lossy/lossless pick the branch | `strings` first: output on compressed data is noise | 5 min | Type known and metadata read |
| 1 | Container known | Declared length vs real size finds appended or unlisted regions | `binwalk` first: it only finds known signatures | 10 min | Parsed region covers the file, or a remainder is located |
| 2 | Structure leaves a carrier | The branch decides which carrier is plausible | Clicking through every tool: roulette | 20 min | One payload passes a plausibility check, or the grid is exhausted |
| 3 | A payload is itself a carrier | Recursion with a cap | Running the payload | 10 min | Depth 3, a repeated hash, or a flag-shaped string |

#### Worked example: `hctf2016-pic-again.png` (HCTF 2016, retired)

Path: `misc/picture/png/hctf2016-pic-again.png`. Its sha256 is `152c7e33c13f1970c794da8bb52c0245e52919a0378090bb4114d950b2997911`.

**Tier 0. Step 1: `file`.**

- *Trigger:* unknown file.
- *Reason:* it picks the branch.
- *Rejected:* `strings` (compressed data gives noise).

```bash
# base: Ubuntu 24.04.5 (observed) | pkg: file 1:5.45-3build1
file hctf2016-pic-again.png
```

```text
hctf2016-pic-again.png: PNG image data, 664 x 586, 8-bit/color RGB, non-interlaced
```

PNG is lossless and truecolour, so pixel least-significant-bit (LSB) carriers are plausible.

**Tier 0. Step 2: `exiftool`.**

- *Reason:* metadata carriers (comments, descriptions) cost almost nothing to check.

```bash
# base: Ubuntu 24.04.5 (observed) | pkg: libimage-exiftool-perl 12.76+dfsg-1
exiftool hctf2016-pic-again.png
```

The output showed only structural fields: size, bit depth, colour type, compression, filter and interlace. It had no comment, description or author field. This negative result covers metadata only.

**Tier 1. Step 3: `pngcheck -v`.**

- *Trigger:* PNG.
- *Reason:* it walks the chunk list. That lets me test two hypotheses at once: H1 "data is appended after IEND" and H2 "an ancillary text chunk (tEXt, zTXt or iTXt) carries it".
- *Rejected:* `binwalk`, which cannot tell me whether the whole file is accounted for.

```bash
# base: Ubuntu 24.04.5 (observed) | pkg: pngcheck 3.0.3-3
pngcheck -v hctf2016-pic-again.png
```

```text
File: hctf2016-pic-again.png (383781 bytes)
  chunk IHDR at offset 0x0000c, length 13
    664 x 586 image, 24-bit RGB, non-interlaced
  chunk IDAT at offset 0x00025, length 65536
    zlib: deflated, 32K window, default compression
  chunk IDAT at offset 0x10031, length 65536
  chunk IDAT at offset 0x2003d, length 65536
  chunk IDAT at offset 0x30049, length 65536
  chunk IDAT at offset 0x40055, length 65536
  chunk IDAT at offset 0x50061, length 55984
  chunk IEND at offset 0x5db1d, length 0
No errors detected in hctf2016-pic-again.png (8 chunks, 67.1% compression).
```

**The wrong hypothesis, and the evidence that kills it.**

- H1 is "the payload sits after IEND".
- pngcheck's offsets point at each chunk's 4-byte type field. IEND's type is at `0x5db1d`, its data length is 0, and its CRC is 4 bytes. So the logical end is $0x5db1d + 4 + 0 + 4 = 383781$, which is exactly the file size.
- The parsed region covers 100% of the file, so there is no remainder.
- H2 is also dead, because the list has no tEXt, zTXt or iTXt chunk.

> [!question] Check your reading  
> `binwalk` is the next tool a roulette player would run. Given the pngcheck output above, what should you predict it will add, and why?

> [!check]- Answer & Why  
> It adds nothing. Once the parsed region covers the whole file, a signature scanner can only re-report what the parse already showed. I ran it anyway and recorded the result: it listed the PNG at offset 0 and a zlib stream at `0x29` (decimal 41), which is the start of the first IDAT data. Nothing new, so it is marked wasted in the post-mortem below.

**Tier 2. Step 4: the pixel LSB probe.**

- *Trigger:* lossless truecolour, no metadata text, and the parsed region leaves no remainder. The pixels are the only unexamined carrier.
- *Reason:* a bounded grid with a plausibility oracle. I try 5 channel selections (R, G, B, RGB, BGR) × 2 bit orders (MSB-first and LSB-first packing), reading in row-major order, and check each result for known magic bytes.
- *Rejected:*
  - Clicking through bit planes by hand. It is slow and has no stopping rule.
  - `zsteg` (a free Ruby tool). It is a fine equivalent and wins when its parameter set already covers the case. It was not installed in the sandbox, so I did not run it. **[Unverified]** that it would find this payload here.

The script is provided code, so you only need to follow it:

```python
# base: Ubuntu 24.04.5 (observed) | python3 3.12.3-0ubuntu2.1, Pillow 13.0.0, NumPy 2.5.4
import sys
from PIL import Image
import numpy as np
im = np.array(Image.open(sys.argv[1]).convert("RGB"))
for ci, c in enumerate("RGB"):                      # ones-ratio of bit 0, top 8 rows vs bottom 8 rows
    p = im[:, :, ci] & 1
    print(c, "ones-ratio top8rows=%.3f bottom8rows=%.3f" % (p[:8].mean(), p[-8:].mean()))
orders = {"RGB":[0,1,2], "BGR":[2,1,0], "R":[0], "G":[1], "B":[2]}
magics = {b"PK\x03\x04":"zip", b"\x89PNG":"png", b"\xff\xd8\xff":"jpeg", b"7z\xbc\xaf":"7z",
          b"Rar!":"rar", b"\x1f\x8b":"gzip", b"%PDF":"pdf"}
for name, idx in orders.items():
    bits = im[:, :, idx].reshape(-1) & 1             # row-major scan, channels interleaved
    for border in ("msb", "lsb"):
        arr = bits[:(len(bits)//8)*8].reshape(-1, 8)
        if border == "lsb": arr = arr[:, ::-1]
        data = np.packbits(arr, axis=1).reshape(-1).tobytes()
        hit = [v for k, v in magics.items() if data.startswith(k)]
        print(name, border, "first8=" + data[:8].hex(), "magic=%s" % (hit or "-"))
```

```text
R ones-ratio top8rows=0.535 bottom8rows=0.469
G ones-ratio top8rows=0.525 bottom8rows=0.521
B ones-ratio top8rows=0.537 bottom8rows=0.456
RGB  msb first8=504b030414000000 ... magic=['zip']
RGB  lsb first8=0ad2c02028000000 ... magic=-
BGR  msb first8=441a461044000000 ... magic=-
BGR  lsb first8=2258620822000000 ... magic=-
R    msb first8=5c00001d5fd1c80e ... magic=-
R    lsb first8=3a0000b8fa8b1370 ... magic=-
G    msb first8=8108000ce630e018 ... magic=-
G    lsb first8=81100030670c0718 ... magic=-
B    msb first8=09500231472e0011 ... magic=-
B    lsb first8=900a408ce2740088 ... magic=-
```

One of 10 combinations hit: RGB channel order, MSB-first packing, with first bytes `50 4b 03 04`, the ZIP local-header signature.

**Reading the ones-ratios.** **[Inference]** R and B differ between the top and bottom rows by about 0.07 to 0.08, while G does not. That is consistent with a noisy prefix region at the top, the signature of sequential embedding. It is not proof; the grid hit is what carries the claim.

**Tier 2. Step 5: validate by full re-parse, not by signature hit.**

```bash
# base: Ubuntu 24.04.5 (observed) | pkg: unzip 6.0-28ubuntu4.1
unzip -l payload_RGB_msb.bin
```

```text
  End-of-central-directory signature not found.  Either this file is not
  a zipfile, or it constitutes one disk of a multi-part archive. ...
```

The signature hit was **not** validation. The extracted stream is $664 \times 586 \times 3 \div 8 = 145914$ bytes, and a signature search inside it found:

```text
local header [0]   central dir entry [2296]   EOCD [2379]
EOCD fields: entries=1, central-dir size=83, central-dir offset=2296, comment length=0
```

- **[Inference]** `unzip` failed because ZIP readers look for the End-of-Central-Directory record (EOCD) within roughly the last 64 KB. The ZIP comment can be at most 65,535 bytes, so readers look back only that far. Here the EOCD sits $145914 - 2379 = 143535$ bytes from the end, which is further than that. The observed failure matches this explanation.
- Because the EOCD says comment length is 0, the archive ends at $2379 + 22 = 2401$. The payload is 2401 bytes, which fills about 9.6 rows of 664 pixels. That explains why the top rows looked noisy.

**Tier 2. Step 6: carve by explicit byte count, then re-parse.**

```bash
# base: Ubuntu 24.04.5 (observed) | pkg: coreutils 9.4-3ubuntu6.3 (dd), unzip 6.0-28ubuntu4.1, file 1:5.45-3build1
dd if=payload_RGB_msb.bin of=carved.zip bs=1 count=2401
unzip -l carved.zip && unzip -o carved.zip && file 1
```

```text
2401 bytes (2.4 kB, 2.3 KiB) copied
  Length      Date    Time    Name
     8509  2016-10-29 16:46   1
1: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, ... not stripped
```

`carved.zip` has sha256 `337b9a63...4b0f` and the member `1` has sha256 `ee54a827...2d66`. These go in the loop-detection ledger. The carrier chain is PNG → ZIP → ELF, depth 2.

**Tier 3. Step 7: inspect the ELF statically. Never run it.**

- *Reason:* it is an unknown binary from a challenge file. Reading its printable strings answers the question with no execution risk.

```bash
# base: Ubuntu 24.04.5 (observed) | pkg: binutils 2.42-4ubuntu2.10 (strings)
strings -n 6 1 | grep -viE "^(\.|_|GLIBC|GCC|/lib)" | head -25
```

```text
libc.so.6
printf
[]A\A]A^A_
hctf{dd0gf4c3tok3yb0ard4g41n~~~}
crtstuff.c
...
```

- **[Verified]** the string `hctf{dd0gf4c3tok3yb0ard4g41n~~~}` is in the binary and has flag shape (the `hctf{...}` prefix).
- **[Unverified]** that it is the accepted answer, since the competition is retired and I cannot submit it. A flag shape is a plausibility check, not acceptance.

#### The decision record

| # | Step | Reason stated first? | Claim and supporting artifact | Falsifying artifact (what would refute it) | Predicted gain | Actual | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `file` | Yes | PNG, lossless; pixel carriers plausible (`file` output) | `file` reporting JPEG would move the branch to coefficients | H | Branch chosen | Keep |
| 2 | `exiftool` | Yes | No text metadata (observed field list) | A Comment or Description field | M | Negative | Keep |
| 3 | `pngcheck -v` | Yes | H1 and H2 dead (IEND ends at 383781; no text chunks) | A byte after IEND, or a tEXt chunk | H | Killed two hypotheses | Keep |
| 4 | `xxd` tail | No | Repeats the end-of-file arithmetic from row 3 | n/a | L | Zero new | **Wasted** |
| 5 | `strings -n 8` | Weak | Compressed data gives noise | n/a | L | Zero new | **Wasted** |
| 6 | `binwalk` | Weak | Parse already covers 100% of the file | n/a | M | Zero new | **Wasted** |
| 7 | LSB grid | Yes | RGB MSB-first begins `PK\x03\x04` (grid output) | No magic in any of the 10 combinations | H | Found a candidate | Keep |
| 8 | `unzip -l` on stream, then signature search | Yes | The hit was not valid until carved (`EOCD [2379]`) | A clean `unzip -l` on the raw stream | H | Informative failure | Keep |
| 9 | `dd` count=2401, `unzip` | Yes | One 8509-byte ELF member | A CRC or parse error | H | Payload | Keep |
| 10 | `strings` on ELF | Yes | Flag-shaped string (static) | No flag-shaped string | H | Candidate flag | Keep |

#### The post-mortem

Three of ten rows were wasted (rows 4, 5, 6). The flag was found anyway. **This kills the misconception that a successful extraction means the process was sound.** Success and process quality are separate columns. The write-up also lists the dead ends H1 and H2, because **a write-up that omits dead ends hides the fact that rows 4 to 6 were mistakes.**

---

### Faded Example

Now you do the reasoning on the second retired file: `misc/audio/SharifCTF2014-Hear with your Eyes/sound.wav`, with sha256 `afb9228250ab79c79cfa12cc0a7fb23ec592b2641688cb42831b026502b50226`.

**Tier 0 (given).**

```bash
# base: Ubuntu 24.04.5 (observed) | pkg: file 1:5.45-3build1, libimage-exiftool-perl 12.76+dfsg-1
file sound.wav
```

```text
sound.wav: RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, stereo 44100 Hz
```

`exiftool` showed only technical fields (2 channels, 44100 Hz, 16 bits, 10.00 s). It had no comment or tag fields.

**Tier 1 (given). A Python chunk-length walk, as in earlier units.**

```text
file size 1764044 RIFF declared total 1764044
chunk b'fmt ' len 16 at 12
chunk b'data' len 1764000 at 36
walk ended at 1764044 (file size 1764044 )
```

**Tier 2 (given observations, from one provided script).**

```text
frames 441000 L==R everywhere: True max|L-R| 0
 0- 2000 Hz mean mag 40673.8
 2000- 5000 Hz mean mag 206279.4
 5000-10000 Hz mean mag 22827.3
10000-15000 Hz mean mag 38.3
15000-20000 Hz mean mag 36.8
20000-22050 Hz mean mag 31.5
```

> [!question] Fill in the missing steps  
> **(a)** Which hypothesis does the chunk walk kill, and what number proves it?  
> **(b)** What do `L==R` and the band table jointly rule out, and where is the energy?  
> **(c)** Name the next probe, give your stated reason, and give one rejected alternative.  
> **(d)** Predict whether the result will be H, M or L gain per second, *before* you read the answer.

> [!check]- Answer & Why  
> **(a)** "Extra chunks or trailing bytes hide data." The walk ends at 1764044, which equals the file size, and the only chunks are `fmt`  and `data`. There is no `LIST` chunk and no unlisted region.
>
> **(b)** $L - R = 0$ everywhere, so a stereo-difference or phase-inversion carrier has nothing to cancel into. The band table shows almost no energy above 10 kHz (values near 30 to 38) and a strong band at 2 to 5 kHz. So a near-Nyquist hidden band is ruled out, and the content sits roughly in the 1.5 to 6.5 kHz range.
>
> **(c)** Render a spectrogram.
>
> - *Reason:* it shows the whole file's energy over time and frequency in one picture. That is the cheapest probe that can reveal an image-in-spectrogram carrier, and the band table already pointed to where to look.
> - *Rejected:* sample-domain LSB extraction. It gives one stream with no preview, and I saw no evidence favouring it. I did run the sample LSB ratio: it was 0.416 across the file, and exactly 0.000 over the first 1000 samples. **[Inference]** this means silence at the start and an ordinary signal after it. I did not follow it up, because the spectrogram resolved the question.
>
> 
>
```bash
# base: Ubuntu 24.04.5 (observed) | pkg: sox 14.4.2+git20190427-4build4
sox sound.wav -n remix 1 spectrogram -x 1400 -y 513 -z 90 -o spec_sound.png
```
>
> The image shows text spanning about 0.2 to 9.6 s and about 1.5 to 6.5 kHz. I read it by eye as `flag: e5353bb7b57578bd4da1c898a8e2d767`, which is 32 hex characters. **[Unverified]** it was a visual read with no automatic transcription, so check it yourself.
>
> **(d)** High. One command and a few seconds of looking settled the carrier class. The decision record row would be: reason stated, predicted H, actual H, keep.

---

### Boundary Conditions & Failure Modes

**1. A tool silent is not a file clean.** `tail.jpg` from the same archive is a JPEG. Its last `FFD9` (end-of-image) is at `0x729d`, the file is 29356 bytes, and 13 bytes follow the end marker: `flag{AppLeU0}`. `binwalk` reported only the JPEG at offset 0. The cheap check, last EOI offset against file size, caught what the signature scanner did not.

**2. Signature hits are not validation.** The PNG's `PK\x03\x04` looked like a ZIP but `unzip -l` failed until I carved by the EOCD arithmetic.

**3. Wrong carrier class.** For a JPEG, a pixel-LSB grid is the wrong branch. Quantisation destroys pixel LSBs, so the carriers are appended data, segments, or quantised coefficients. The branch table sends you there from `file`'s "JPEG" claim.

**4. Over-reading a statistic.** A ones-ratio of 0.535 against 0.469 is a hint, not a result. Only the magic bytes and the full re-parse count as evidence.

**5. Never run an extracted binary.** Inspect statically.

**6. Environment drift.** Tool versions on your Kali image will differ from mine. Record them. If outputs differ in wording but agree in meaning, that is fine. If they disagree in substance, log both and trust the file.

**The honest null result.** If your cap runs out, write it like this:

```text
No payload recovered. Bounded by: probes run [list], parameter grid [list],
parsed region [X% of file], not covered: [list]. Re-triage trigger fired at [tier].
```

"Not found" means only "not found by these probes".

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Fetch `misc/picture/tail/zip.jpg` from the same archive and commit (sha256 `c7bba9648b6f02500d85a7a7bb7ec8c37d23045535a58f4834c7d298148355e9`). You have not seen it. Run the sweep within a 15-minute cap, then write the decision record: reason before each tool, supporting and falsifying artifact per claim, and a post-mortem marking wasted steps. For your own full 45-minute run on a different file, pick any other retired item in `misc/picture` (for example `lsb/pig-red0`). **[Unverified]** I did not run those, so your results are yours to log.

> [!check]- Answer & Why  
> A good record has these decisive rows. The author observed each of these commands and outputs. The author did **not** record exiftool output for this file, so treat your Tier 0 metadata row as your own.
>
| Step | Reason | Observed | Falsifier |
| --- | --- | --- | --- |
| `file` | Picks the branch | JPEG, 630×354, baseline | A non-JPEG claim would change the branch |
| Branch decision | JPEG is lossy, so a pixel-LSB grid is the wrong class | Skip the grid | A lossless claim would reopen it |
| Last `FFD9` vs file size | Finds appended data cheaply | `FFD9` at `0x729d`, size 29506, 163 bytes after | Zero bytes after the marker |
| `binwalk` | Signature scan *after* the structure shows a remainder | Zip at `29343` (`0x729F`), footer at `29484` | No signature (then fall back to the raw bytes) |
| `dd skip=29343` then `unzip -l` | Carve by offset and validate by re-parse | `flag.txt`, 13 bytes, dated 2014-11-11 | A parse error on the carved file |
| `cat flag.txt` | Plausibility check | `flag{AppLeU0}` | No flag shape |
>
> Arithmetic: $29343 + 163 = 29506$, and the footer ends at $0x732C + 22 = 29506$. Running `unzip -l zip.jpg` directly also works but warns `29343 extra bytes at beginning or within zipfile`, because ZIP is read from the end and offsets stay usable after a prepended prefix.
>
> The expected post-mortem: only the first rows were needed, so any scanning beyond the structure check was mostly wasted. The wrong hypothesis to record is "the JPEG hides pixel LSBs", killed by the lossy flag on the first row.

> [!question] Novel case  
> A learner ran `file`, `exiftool` and `binwalk` on `tail.jpg` and wrote "clean". `binwalk` listed only the JPEG at offset 0. Rewrite this as a bounded null result, and name the single cheapest probe that would have changed it.

> [!check]- Answer & Why  
> **Bounded null:** "No embedded file signature found by `binwalk`; metadata unread beyond `file`'s header report. Not covered: the region after the final `FFD9`, segment contents, coefficient data."
>
> **Cheapest probe:** compare the last `FFD9` offset with the file size. It shows 13 trailing bytes, and printing them gives `flag{AppLeU0}`. The lesson is that `binwalk` only finds known signatures. Plain text appended after the end marker has no signature, so the structure check, not the scanner, finds it. "Clean" was a claim that went further than the probes run.

---

### Retention Anchors

**Decision triggers**

- Unknown file → `file`, then `exiftool`, with a stated reason each.
- Container known → compare declared end with real size before any scanner.
- Lossless pixels with a covered parse → the bounded LSB grid with a magic-byte oracle.
- Lossy JPEG → skip the pixel grid.
- Payload extracted → hash it, check whether it is a carrier, and stop at depth 3 or a repeated hash.

**Invariants**

- A reason is written before each tool runs.
- A signature hit is validated by a full re-parse.
- A null result is bounded by the probes actually run.
- Nothing extracted is executed.

**Common error traps**

- "The flag appeared, so the process was fine." Mark wasted rows.
- "`binwalk` found nothing, so the file is clean." It only knows signatures.
- Omitting dead ends in the write-up. List H1 and H2 even when they failed.
- Trusting tool versions to match your image. Record yours.

**Next unit.** ch07.it04, *Unaided Production Check: Rebuild the Extractors*.
