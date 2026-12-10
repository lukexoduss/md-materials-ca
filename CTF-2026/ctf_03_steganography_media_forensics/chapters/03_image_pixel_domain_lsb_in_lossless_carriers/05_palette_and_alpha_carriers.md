## Palette and Alpha Carriers

### Advance Organizer

**Where you are.** Chapter 3 is about hiding data in the pixels of lossless images (formats that keep every pixel value exactly). In `ch03.it01` you wrote an extractor that reads the least significant bit (LSB) of the red, green and blue values of each pixel. That works when each pixel *stores* its three colour numbers. In `ch02.it01` you learned that a PNG is a list of chunks, each with length, type, data and CRC32, ending at IEND.

**The problem this unit solves.** Some PNG and GIF files do not store colour per pixel, and some store a fourth number (alpha) that no screen shows. If you run an RGB-LSB extractor on those files, you get noise or nothing, and you may wrongly decide the file is clean. This unit teaches you to read the file's colour type first, and from it decide which carrier classes exist.

**Four terms, defined now:**

- **Truecolour pixel:** the file stores R, G, B numbers for every pixel. PNG colour type 2.
- **Alpha:** a fourth number per pixel, 0 to 255, for opacity. 0 is fully transparent (invisible on any background), 255 is fully opaque. PNG colour type 6 is RGB plus alpha ("RGBA").
- **Indexed (palette) pixel:** the pixel stores a small *index number*, not a colour. A separate table (the **palette**) maps index → colour. PNG colour type 3, and GIF.
- **Index stream:** the sequence of index numbers, one per pixel, in scan order.

**Timebox: 20 minutes** for a novice. **Stop and re-triage if** alpha is constant *and* the palette has no duplicate-looking entries (details in the procedure below).

> [!question] Entry Prediction  
> A PNG is 100% transparent: every pixel has alpha 0. You open it in an image viewer and see nothing. Does that tell you the file's RGB values are all zero?  
> Commit to yes or no and give one reason before opening the answer.
>
> > [!check]- Answer & Why  
> > **No.** Alpha controls how much of a pixel's colour is *shown*. It does not erase the stored colour numbers. A viewer multiplies the colour by the opacity at display time; at alpha 0 the result is invisible whatever R, G, B hold. The numbers are still sitting in the decompressed data. The "Concrete" section below shows a real challenge that was solved this way.

---

### Concrete-to-Abstract Model

**Concrete case: ångstromCTF 2021, "Fish" (retired).** The challenge text says the fish dinner "has turned transparent." The public writeup (CTFtime writeup 27431) states the image appears completely transparent, that `pngcheck` and `strings` showed nothing useful, and that loading it in StegOnline and switching to the "Full Red" view (the writeup says Green or Blue also work) displayed the flag as readable text. The writeup gives no tool output beyond that, so this unit does not reproduce any.

Read that carefully for the lesson: the writeup shows RGB planes of a transparent image carried visible content. This is the opposite of the belief that transparent pixels carry nothing.

**A second real artifact, for contrast: San Diego CTF 2022, "Free Flag" (retired).** Per CTFtime writeup 34120, the first-row pixels have tiny values (for example `(3, 2, 1, 2)`, each channel 0 to 3), and the solver recovered text by building a lookup table from pixel value to character, not by taking LSBs. This shows the same idea from another side: the carrier is *the pixel value as a whole*, and your extractor parameters (here, "value → character map") come from observing the file, not from a default.

**Representational model: where each carrier lives, by PNG colour type.** Colour type is one byte in the IHDR chunk, at file offset 25 (8-byte signature, then 4 length + 4 type + 4 width + 4 height + 1 bit depth, then colour type).

| Colour type (IHDR byte) | Stored per pixel | Carriers that **exist** | Carriers **excluded** |
| --- | --- | --- | --- |
| 2 (RGB) | R, G, B | RGB LSB planes | alpha plane; palette; index stream |
| 6 (RGBA) | R, G, B, A | RGB LSB planes; **alpha LSB plane**; **RGB bytes under alpha 0** | palette; index stream |
| 3 (indexed) | one index | **index stream**; **palette entry values and order**; palette's per-entry transparency (the `tRNS` chunk) | per-pixel RGB LSB planes; per-pixel alpha plane |

**Invariant.** *The file's colour type decides which carrier classes can exist. Run only the extractors the colour type allows, and run all of them.*

(svg_diagram)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 250" role="img" aria-label="(svg_diagram) Colour type decides which carrier classes exist">  
<title>(svg_diagram) Colour type decides which carrier classes exist</title>  
<rect x="10" y="10" width="190" height="46" fill="none" stroke="currentColor" />  
<text x="105" y="38" text-anchor="middle" font-size="14" fill="currentColor">IHDR byte 25: colour type</text>  
<line x1="105" y1="56" x2="105" y2="80" stroke="currentColor" />  
<line x1="45" y1="80" x2="565" y2="80" stroke="currentColor" />  
<line x1="45" y1="80" x2="45" y2="100" stroke="currentColor" />  
<line x1="305" y1="80" x2="305" y2="100" stroke="currentColor" />  
<line x1="565" y1="80" x2="565" y2="100" stroke="currentColor" />  
<rect x="5" y="100" width="170" height="130" fill="none" stroke="currentColor" />  
<text x="90" y="122" text-anchor="middle" font-size="13" fill="currentColor">2 = RGB</text>  
<text x="90" y="150" text-anchor="middle" font-size="12" fill="currentColor">RGB LSB planes</text>  
<text x="90" y="190" text-anchor="middle" font-size="12" fill="currentColor">no alpha, no index</text>  
<rect x="215" y="100" width="180" height="130" fill="none" stroke="currentColor" />  
<text x="305" y="122" text-anchor="middle" font-size="13" fill="currentColor">6 = RGBA</text>  
<text x="305" y="150" text-anchor="middle" font-size="12" fill="currentColor">RGB LSB + alpha LSB</text>  
<text x="305" y="170" text-anchor="middle" font-size="12" fill="currentColor">+ RGB under alpha 0</text>  
<text x="305" y="205" text-anchor="middle" font-size="12" fill="currentColor">no palette, no index</text>  
<rect x="445" y="100" width="190" height="130" fill="none" stroke="currentColor" />  
<text x="540" y="122" text-anchor="middle" font-size="13" fill="currentColor">3 = indexed</text>  
<text x="540" y="150" text-anchor="middle" font-size="12" fill="currentColor">index stream + palette order</text>  
<text x="540" y="170" text-anchor="middle" font-size="12" fill="currentColor">+ tRNS per-entry alpha</text>  
<text x="540" y="205" text-anchor="middle" font-size="12" fill="currentColor">no per-pixel RGB or alpha</text>  
</svg>

---

### Worked → Faded Practice + Misconception Repair

**Environment (state this in your transcript first).** Base image: a pinned Debian or Kali image, as in earlier units. Packages: `python3` plus Pillow (`python3-pil` from Debian, or `pip install pillow` pinned to the version you record). Evidence mounted read-only, `sha256sum` before and after.

**Honesty note on the outputs below.** I could not download the retired challenge files in this session. The outputs below were *really run* on two small teaching samples I generated with a script (shown in full). They are **not** CTF artifacts and contain plain words, not flags. They ran on Ubuntu 24.04, Python 3.12.3, Pillow 13.0.0, not on a pinned Debian image, so record your own versions and expect the same logic, not necessarily identical warning text. Pillow printed deprecation warnings for `getdata()`; I suppressed them in the extractor.

**Free equivalents (labelled).** StegOnline (free web tool, used in the Fish writeup) and Stegsolve (free Java tool) view planes by eye. A Pillow script does the same reproducibly. All are free; none is licensed.

#### Worked example 1: transparent pixels hide data (RGBA, colour type 6)

**Step 1: read colour type, and why.** It costs one command and rules whole carrier classes in or out. Alternatives rejected: running a LSB extractor first (it ignores colour type and can mislead).

```
$ od -An -tu1 -j24 -N2 rgba_demo.png
    8   6
```

Bit depth 8, colour type 6 → RGBA. Carriers that exist: RGB LSB, alpha LSB, RGB under alpha 0. Palette and index stream are excluded.

**Step 2: look at alpha, and why.** If alpha is constant 255 there is no transparent region to hide data in. If it has 0 values, those pixels are suspect.

```
$ python3 probe_color.py rgba_demo.png
mode: RGBA size: (16, 2)
alpha extrema: (0, 255)
alpha==0 pixels: 16 of 32
distinct RGB among alpha==0: [(0, 0, 0), (45, 45, 45), (65, 65, 65), (69, 69, 69), (72, 72, 72), (76, 76, 76), (79, 79, 79), (80, 80, 80)]
```

**Decision.** An invisible region should be uniform: all `(0,0,0)` or all one colour. Here the alpha-0 pixels have **seven non-black distinct values**. That falsifies "transparent pixels carry nothing," and it is the artifact that triggers extraction.

**Step 3: extract in scan order, and why.** Scan order (row by row, left to right) is an extractor parameter, as you learned in `ch03.it01`. Start with the most common choice.

```
$ python3 extract.py rgba_demo.png
alpha0 red bytes: b'HELLO-ALPHA\x00\x00\x00\x00\x00'
printable prefix: b'HELLO-ALPHA'
```

**Plausibility check.** Printable ratio 100% on the prefix, followed by `\x00` padding that acts as a terminator. That is a pass.

#### Worked example 2: identical-looking palette entries (indexed, colour type 3)

**Step 1: colour type.**

```
$ od -An -tu1 -j24 -N2 pal_demo.png
    8   3
```

Colour type 3. Per-pixel RGB LSB is excluded: the pixel stores an *index*, and the colour comes from the table.

**Step 2: palette and index stream.**

```
$ python3 probe_color.py pal_demo.png
mode: P size: (16, 1)
first 4 palette entries: [(255, 0, 0), (255, 0, 0), (0, 0, 255), (0, 0, 255)]
index stream: [0, 1, 0, 0, 1, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 1]
RGB-rendered distinct colours: [(255, 0, 0)]
```

**Decision.** Entries 0 and 1 are the same red; 2 and 3 are the same blue. A viewer shows one red region. But the **index stream mixes 0 and 1**, a difference the screen never shows. Duplicate palette entries that are used in a pattern are the trigger.

**Step 3: extract the index stream (not the rendered colour).**

```
$ python3 extract.py pal_demo.png
index&1 bits: 0100100001101001
packed MSB-first: b'Hi'
```

**Why the wrong carrier fails.** Running the old RGB-LSB habit on the *rendered* image:

```
R LSBs: 1111111111111111
```

Every red value is 255, so every LSB is 1. The data is gone from view because rendering collapsed index 0 and index 1 into the same colour.

**Evidence preserved.**

```
e278ab07…e86b  rgba_demo.png   (same before and after)
96476758…b07d  pal_demo.png    (same before and after)
```

#### Faded step (your turn)

> [!question] Faded Step  
> A GIF's palette has these first entries: `0:(10,10,10)`, `1:(10,10,10)`, `2:(200,50,50)`, `3:(200,50,50)`. The index stream uses 0, 1, 2, 3 in an irregular pattern, and the image displays only two colours. Name (a) the carrier class you would extract, (b) one probe you would run first and why, and (c) the stop-and-re-triage condition.
>
> > [!check]- Answer & Why  
> > **(a)** The index stream (and, secondarily, the palette order). Rendered colours collapse to two, but the stream distinguishes four indices; that gap is where data can sit. **(b)** Count how often each index occurs and look at whether the 0/1 and 2/3 choices look patterned rather than structured like image content. This is a cheap, bounded read that decides whether extraction is worth running. **(c)** If every duplicate-looking pair is used in only one of its two indices (so the stream has no choice to encode), or there are no duplicates at all, the palette carries nothing and you move to the next carrier class in the sweep rather than keep trying parameters.

#### Misconception repair

**Wrong hypothesis 1:** "Fully transparent pixels carry no information."  
**Killed by:** dumping the RGB values of alpha-0 pixels (Worked example 1, Step 2) and finding **non-constant** values: seven distinct non-black values in the teaching sample, and, in the retired Fish challenge, a flag visible in the colour planes of an image that looks empty.  
**Why it feels true:** the screen shows nothing, so people equate "not displayed" with "not stored."

**Wrong hypothesis 2:** "Two identical-looking palette colours are the same entry."  
**Killed by:** printing palette entries and the index stream together (Worked example 2, Step 2). Entries 0 and 1 hold the same RGB but are different *indices*; the stream distinguishes them.  
**Why it feels true:** the viewer shows one colour, and people treat the displayed colour as the identity.

**Stop and re-triage if** alpha is constant *and* the palette has no duplicate-looking entries. At that point neither carrier exists in this file, so return to the sweep's earlier branch table (for example, trailing data after IEND, or text chunks) rather than guessing more parameters. A null result here is bounded by the probes you ran: write them in your coverage ledger.

---

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Causal explanation  
> Explain, in two or three sentences, why an RGB-LSB extractor finds nothing in an indexed PNG even when the file does hide data. Name the numbers that are actually stored.
>
> > [!check]- Answer & Why  
> > In an indexed PNG each pixel stores an *index*, and colours come from a palette lookup. An RGB-LSB extractor on the rendered image reads the palette's colour values, and two different indices with identical colours produce identical LSBs, so the difference is erased (in the sample, every red LSB was 1). The hidden data sits in the index values or palette order, which only the index stream shows.

> [!question] Exit Check 2: Transfer  
> You receive `x.png`. Byte 25 of the file is `6`. `alpha extrema` prints `(255, 255)`. Which carrier classes from this unit are still possible, which are excluded, and what do you do next?
>
> > [!check]- Answer & Why  
> > Colour type 6 excludes palette and index stream. Constant alpha 255 means there are no transparent pixels, so "RGB under alpha 0" has no region to hide in; the alpha LSB plane carries nothing either, because a constant plane has no variation. What remains from this chapter is the RGB LSB planes from `ch03.it01`, so you run that extractor next, with the bounded parameter grid you already know. Record the alpha and palette probes in the coverage ledger as completed nulls.

---

### Retention Anchors

**Core primitives**

- Colour type is IHDR byte 25: `2` RGB, `3` indexed, `6` RGBA.
- Alpha 0 hides the pixel from view but does **not** zero its RGB bytes.
- In indexed files the stored pixel is an index; the palette maps it to a colour.

**Causal edges**

- Colour type → which carrier classes exist → which extractors are worth running.
- Rendering collapses duplicate palette colours → LSBs of rendered colour look identical → the difference lives only in the index stream.
- Non-constant RGB under alpha 0 → a region the viewer never shows but the file stores → extract in scan order and check printable ratio.

**Boundary conditions**

- Constant alpha plus no duplicate-looking palette entries means stop and re-triage (20-minute timebox).
- A null result covers only the probes you ran; log them.
- Retired artifacts cited: ångstromCTF 2021 Fish (CTFtime writeup 27431) and SDCTF 2022 Free Flag (CTFtime writeup 34120). The sample files and outputs above are my own teaching builds, labelled as such.

**Next:** `ch04.it01`, why pixel LSB does not survive JPEG.
