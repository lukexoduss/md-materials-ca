## Chapter 3 Synthesis: Image Pixel Domain: LSB in Lossless Carriers

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["IHDR colour type, byte 25"] -->|"2 RGB, 6 RGBA"| B["Channel planes: R, G, B, A"]
  A -->|"3 indexed"| C["Index stream, not rendered colour"]
  A -->|"6 with alpha 0"| D["Hidden RGB under alpha 0"]
  B --> E["Bit planes 0 to 7: head vs tail vs vertical"]
  E --> F["Position of noise gives region and channel"]
  B --> G["Chi-square ratio: first 10%, last 10%, full"]
  G --> H["1.5 or less flag, 5 or more unequal, between inconclusive"]
  F --> I["Hypothesis: channel, scan, bit order, framing"]
  H --> I
  C --> I
  D --> I
  I --> J["Write parameter list and N"]
  J --> K["Own extractor: pixel outer loop, channel inner loop"]
  K --> L["Plausibility oracle: magic bytes, printable ratio, flag shape"]
  L -->|"pass"| M["Check whole output, compare extracted bytes"]
  L -->|"near miss"| N["One parameter slightly off: bit packing, half a byte"]
  N --> J
  L -->|"all N cells fail"| O["Report k of N, update ledgers, re-triage"]
  O --> A
  K -.->|"known-answer test fails 3 times"| P["2x2 image: embedder and extractor must agree"]
  P --> K
  H -.->|"smoothing, resize, grain give ratio near 1 with no payload"| Q["False flag: compare with a control"]
  E -.->|"hopper.png head 0.50, tail 0.49, nothing embedded"| R["Noise existing is not a payload"]
```

### Side-by-Side Discrimination Table

| Contrast | Choose A when | Choose B when | Failure mode to avoid |
| --- | --- | --- | --- |
| **Noise *existence* vs noise *position*** (bit planes) | A: never. Existence alone is not evidence. | B: plane 0 is noise-like only in a leading stretch (sequential), or along a row with rows repeating (tiled). | Reading a noisy plane as a payload. `hopper.png` scored head 0.50, tail 0.49 with nothing embedded. |
| **Bit-plane inspection vs χ² ratio** | Planes: first and cheap. They show *where* and *which channel* (R, G, B, A, planes 0 to 7). | χ²: you need a number per region (first 10%, last 10%, full). | Scoring only the full image. A prefix-only embed still gives large full-image values (184 / 152 / 121). |
| **Low ratio (≤ 1.5) vs high ratio (≥ 5)** | Low: a flag worth extracting from. | High: pairs are unequal, so the region looks natural. | Treating either as proof. Smoothing, resizing, grain or dither give a low ratio with no payload (gravel: 0.88 prefix, 1.46 full). A 256-byte payload is indistinguishable from the clean image. |
| **Declared length too big vs plausible length, low printable ratio** | Too big for the file: a wrong parameter (channel, scan, bit order or framing). | Plausible length but low printable ratio: bit packing. | Widening the grid at random instead of fixing the named parameter. |
| **Colour type 2 / 6 vs 3** (IHDR byte 25) | 2 or 6: carrier is the channel bytes. In 6, alpha 0 hides a pixel but does not zero its RGB. | 3: the stored pixel is an index. Rendering collapses duplicate palette colours, so the difference lives only in the index stream. | Extracting from rendered colours of an indexed file. `convert("RGB")` also silently drops alpha. |
| **Library or tool vs own extractor** | Tool: only when you can state which artifact justifies it. | Own byte-level extractor: the tool rejects the file, or header and file length disagree. | Tool roulette, running a tool with no stated reason. |
| **Zero-length / 50% printable output vs real null** | Real null: every one of the N cells ran and failed the same stated oracle. Report "k of N cells tried". | Not a null: an empty output (a zero byte can start a zero-filled stream) or a 50% printable near miss (often half a byte off). | Declaring "no payload" from one cell. A failed extraction never proves nothing is hidden. |

### Interleaved Practice Set

*Scenario files and numbers below are constructed for practice. They are not retired challenge artifacts.*

> [!question] **Problem 1: The noisy plane**  
> A truecolour PNG with an alpha channel (IHDR byte 25 = `6`) has an obviously noise-like plane 0 in R, G and B across the whole image. The alpha plane is constant. A teammate says: "Noisy LSB plane, so there's a payload. Run `zsteg`." What do you do instead, and in what order?
>
> > [!check]- Answer & Why
> >
> > 1. **Do not run the tool yet.** Noise existing is not the evidence. `hopper.png` had head 0.50 and tail 0.49 with nothing embedded. A tool run you cannot justify with an artifact is roulette.
> > 2. **Compare head vs tail vs vertical** in each of R, G and B plane 0, and check plane 1 too. Position carries the evidence. Uniform noise everywhere supports "natural or grain" more than "payload".
> > 3. **Score χ² on the first 10%, last 10% and full image,** with the last 10% as baseline. If first and full are both inconclusive, stop within the timebox and re-triage.
> > 4. **Alpha is constant**, so the alpha-carrier class is unpromising for now. Log that as a probe run, not as proof of absence.
> >
> > Common wrong answer: "the plane is noisy, so extract from it."

> [!question] **Problem 2: Reading the scores, then the header**  
> On another RGB PNG, χ² ratios are: first 10% = 1.1, last 10% = 6.3, full = 5.6. You extract sequentially from the first 10% region in R and read a 32-bit length header of about 3,000,000 bytes, but the whole file is ~40 KB. (a) What do the scores suggest? (b) What does the header tell you, and what is your next step?
>
> > [!check]- Answer & Why  
> > **(a)** The first 10% is at the flag level (≤ 1.5), the last 10% baseline is unequal (≥ 5), and the full image is dominated by the clean remainder. This pattern fits a prefix-only embed, which is why the prefix must be scored separately. It is still only a flag, not proof, so you need a control or baseline (the last 10% serves).
> >
> > **(b)** A declared length bigger than the file means a **wrong parameter**, not "no payload". Write the parameter list (channel, scan, bit order, framing) and its size N *before* running anything, then run each cell through one oracle with stated thresholds (magic bytes, printable ratio, flag shape). Pixel outer loop, channel inner loop. Report any miss as "k of N cells tried".

> [!question] **Problem 3: A grid with two odd cells**  
> You define a grid of 12 cells: channel {R, G, B} × bit order {MSB-first, LSB-first} × scan {row-major, column-major}. After running them: ten cells fail clearly; one produces a stream that starts with zero bytes, so its declared length is 0; one produces a plausible declared length with a 52% printable ratio. Your teammate says "zero length means the cell found nothing, and 52% is basically a hit, so submit." Respond.
>
> > [!check]- Answer & Why
> >
> > - **Zero length is not "nothing."** A zero byte can be the first byte of a zero-filled stream, so that cell stays unresolved rather than counting as a null.
> > - **52% is a near miss, not a hit.** Plausible length with a low printable ratio is the bit-packing signature, and near misses usually mean one parameter is slightly off (here by half a byte). Adjust the bit-packing or offset of that cell and re-run the oracle.
> > - Do **not** submit. One correct-looking stretch is not a pass: check the whole output against the oracle.
> > - If, after fixing, every cell has run with no pass, re-triage and update the ledgers. Report the result as "k of 12 cells tried", never "no payload".

> [!question] **Problem 4: Your own extractor keeps failing**  
> You wrote both an embedder and an extractor. The known-answer test fails 3 times. A colleague also reports that the re-encoded PNG hash on their machine differs from yours and wants to conclude the extraction is broken. What do you do?
>
> > [!check]- Answer & Why
> >
> > - After 3 failed known-answer tests, **shrink to a 2×2 image** where you can inspect every bit by hand.
> > - Check that embedder and extractor **agree on channel, scan, bit order and framing**, and that both use pixel outer loop, channel inner loop.
> > - Check for the `convert("RGB")` trap: it silently drops alpha, so an embedder that used RGBA and an extractor that converted to RGB disagree.
> > - **Do not compare PNG hashes across machines.** Compare the *extracted bytes*. A different PNG hash does not show a different payload.
> > - "One correct byte" is not a pass. Check the whole output.

### Novel Transfer Challenge

> [!question] **A tail-heavy transparent PNG**  
> You get a PNG (IHDR colour type `6`) of a logo on a transparent background. Rows in the bottom band of the image have alpha 0 but non-constant RGB values. Bit-plane 0 of R, G and B looks smooth in the top part of the image and noise-like only in that bottom band, and the rows in the band do not repeat. χ² ratios are: first 10% = 6.8 (unequal), last 10% = 1.2 (flag level), full = 5.2. Nobody tells you the embedding scheme.
>
> (a) A colleague concludes "the first 10% is unequal and the full image is ≥ 5, so it's clean." What is wrong with that reading? (b) Which of this chapter's assumptions about the baseline fails here? (c) Write your next steps, including what you will and will not claim at the end.
>
> > [!check]- Answer & Why  
> > **(a)** A high-looking score never proves a clean file, and a payload can sit somewhere other than the start. The last 10% is the one at the flag level, and the bit-plane picture independently puts the noise in the bottom band. Position carries the evidence, and here position points to the tail.
> >
> > **(b)** [Inference] The unit treats the last 10% as the *baseline*. That works when the payload is sequential from the start. If the payload sits at the tail, the baseline region is the one that is contaminated, so the usual reading of "last 10% ≈ 1 means clean" is reversed. This tail-payload case is a transfer of the method, not something the unit states directly.
> >
> > **(c)**
> >
> > 1. **Do not call it a payload yet.** Non-constant RGB under alpha 0 is a stored but invisible region, and noise there could also be leftover data from how the logo was made. It could be natural, as with `hopper.png`'s noise with nothing embedded. Compare against a control or a region you have reason to think is clean.
> > 2. **Write the parameter list and N before extracting:** channel {R, G, B} × bit order × scan, plus framing. Also check plane 1 for the same pattern, since a second plane with the same pattern means two low bits are used.
> > 3. **Extract with your own byte-level extractor** over the band in scan order, pixel outer loop, channel inner loop. Verify the extractor on a 2×2 known-answer image first.
> > 4. **Judge every cell with one oracle** (magic bytes, printable ratio, flag shape).
> > 5. **Report honestly.** A pass means the whole output checks out. If all N cells fail, report "k of N cells tried", log the probes you ran in the coverage ledger, and re-triage. Do not write "nothing hidden".
