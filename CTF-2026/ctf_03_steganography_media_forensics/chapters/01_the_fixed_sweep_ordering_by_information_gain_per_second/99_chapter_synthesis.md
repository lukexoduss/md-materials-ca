## Chapter 1 Synthesis: The Fixed Sweep: Ordering by Information Gain per Second

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Time is limited: one box, many probes"] --> B["Gain per second = ledger rows closed / wall-clock seconds"]
    B --> C["Cost/yield table: measured cost beside what each probe can rule out"]
    C --> D["Order: cheap, broad probes first"]
    C -. "violated" .-> R["Roulette: a tool run with no stated reason"]
    D --> H["Hash the evidence first: it names the copy you hold"]
    H --> T0["Tier 0: file, exiftool, strings"]
    T0 -->|"zip / tar / gzip verdict"| U["Unwrap, then restart Tier 0 on the inner file"]
    U --> T0
    T0 -->|"flag-shaped hit"| P["Plausibility check, then log the supporting artifact"]
    T0 -->|"10 min spent, or all empty or consistent"| T1["Tier 1: declared end vs actual size, entropy map"]
    T1 -->|"remainder is not zero"| HYP["Anomaly: needs a hypothesis"]
    T1 -->|"remainder is zero"| N["Consistent, but not proof of clean"]
    HYP --> L["Coverage ledger: carrier | probe | observed | status"]
    N --> L
    P --> L
    L -->|"every row covered"| RT["Re-triage"]
    L -->|"at least one row uncovered"| BR["Branch table: result decides next step"]
    BR --> NP["Narrow probe runs only when an artifact triggers it"]
    BR --> CH2["Ch02: container anatomy, starting with PNG"]
    R -. "fixed by a stated reason before each tool" .-> L
```

### Side-by-Side Discrimination Table

| Contrast | Use A when... | Use B when... | Failure mode if confused |
| --- | --- | --- | --- |
| **Cheap, broad probe** vs **narrow probe** | A: you have just received a file. A closes many rows quickly and shows whether a narrow probe applies at all. | B: an artifact has triggered it. | Running B first costs time on a probe that may not apply (88.26 s and no hit, against 0.037 s and the flag). |
| **Cost/yield ordering** vs **roulette** | A: you wrote the reason, the cost, and the ledger row the tool can fill *before* running it. | B is the pattern to avoid: a tool runs with no stated reason. | Running tools by habit or "power" gives no gain per second, and the full list needs about 153 minutes against a 25-minute box. |
| **Tier 0** (identity, metadata, strings) vs **Tier 1** (structure and size) | A: always first. It is cheap and names the file's type, fields, and text. | B: after 10 minutes, or when `file`, `exiftool`, and `strings` are all empty or consistent. | Lingering in Tier 0 wastes the box. Skipping to Tier 1 on a mislabelled file means you measure the wrong format. |
| **Declared end** vs **remainder** | A: the value a length field says, plus the bytes it excludes (such as `+8` for the RIFF size). | B: actual size − declared end. Zero is consistent, and non-zero needs a hypothesis. | Reading the declared end alone tells you nothing. A reader stops at the declared length, so a successful open says nothing about the remainder. |
| **Size fields** vs **entropy map** | A: locates the edge exactly. | B: confirms it coarsely and describes the *kind* of data (text ≈ 4.4, noisy samples ≈ 7.3, compressed ≈ 7.6). | Judging blocks against a generic number instead of the file's own baseline and the random baseline (7.18 / 7.59 / 7.81 at 256 / 512 / 1024). A payload can even score *lower* than its surroundings. |
| **Missing field** vs **missing payload** | A: `exiftool` shows nothing useful. | B: no probe has read the place where the payload sits. | Concluding "clean" because metadata was boring (`garden.jpg`). |
| **Null result** vs **"clean"** | A: "no probe fired", bounded by which probes ran and their sensitivity floors. | B is a claim that needs evidence beyond a null. | `sample.bmp` vs `cover.bmp` differ in 338 bytes, all in pixel data (XOR 1), though the first pass looked clean. |
| **Weirdest output** vs **actual lead** | A: a hit that survives the plausibility check and has a supporting artifact. | B: a noisy output, such as 298 junk `strings` lines that appear with and without a payload. | Chasing noise, such as the punctuation-soup UTF-16 hit in `garden.jpg`. |

### Interleaved Practice Set

> [!question] Problem 1: Ordering under a budget  
> You have a 25-minute box and four candidate probes. Each closes some ledger rows:
>
| Probe | Cost | Rows closed |
| --- | --- | --- |
| `file` | 0.02 s | 3 |
| `exiftool` | 0.1 s | 4 |
| `strings` | 0.5 s | 5 |
| brute-force cracker | 88.26 s | 1 |
>
> (a) Compute gain per second for each and rank them. (b) Where does hashing the file go, and why? (c) A teammate says "run the cracker first, it's the most powerful." What is wrong with that?
>
> > [!check]- Answer & Why  
> > (a) Gain per second is rows closed ÷ seconds: `file` = 3 ÷ 0.02 = **150/s**, `exiftool` = 4 ÷ 0.1 = **40/s**, `strings` = 5 ÷ 0.5 = **10/s**, cracker = 1 ÷ 88.26 ≈ **0.011/s**. The ranking is `file`, `exiftool`, `strings`, cracker.  
> > (b) Hash first. It is not about rows closed: the hash names the copy you hold, so every later observation refers to a known file.  
> > (c) This is the "most powerful first" misconception. The cracker is a narrow probe, and it runs only once an artifact triggers it. Here it costs 88.26 s for one row, and it has no stated reason, which is the roulette signature. Cheap, broad probes also tell you whether a narrow one applies at all.

> [!question] Problem 2: Mislabelled and wrapped  
> A file called `photo.jpg` arrives. `file` reports "gzip compressed data." You unwrap it and get `inner.bin`, and `file` on that says "RIFF (little-endian) data, WAVE audio." (a) What does the type-versus-extension mismatch tell you to do? (b) What do you do with the gzip verdict? (c) What do you do with the inner file before probing it?
>
> > [!check]- Answer & Why  
> > (a) If the type does not match the extension, follow the type. Treat it as gzip, not as a JPEG.  
> > (b) A zip/tar/gzip verdict means unwrap first, then **restart Tier 0** on the inner file. The outer metadata describes the wrapper, not the content.  
> > (c) Hash it before probing it ("hash the evidence before probing it"), and write a reason for each tool before it runs. After that, run `file`, `exiftool`, and `strings` (with `-e l` too, so UTF-16 text is not missed) on `inner.bin`.

> [!question] Problem 3: The "clean" verdict  
> On a different file, `exiftool` is boring and `strings` prints 298 lines of junk. Your teammate says, "Nothing weird, it's clean, and that junk looks suspicious anyway, let's dig into it." Respond to both claims, then say what you would add to the ledger.
>
> > [!check]- Answer & Why  
> > *"It's clean"* is wrong. A null result only means no probe that ran fired, and each probe has a sensitivity floor. A missing field is not a missing payload (`garden.jpg`), and `sample.bmp` vs `cover.bmp` hid a payload in 338 pixel-data bytes after a clean first pass.  
> > *"The junk is the lead"* is wrong too. The same 298 junk lines appear in the file with **and** without a payload, so they do not discriminate. The weirdest output is not automatically the lead.  
> > In the coverage ledger, write rows like `carrier | probe | observed | status`: Tier 0 rows marked covered, and at least one row marked **uncovered**. If none are uncovered, re-triage. Next, do the cheap Tier 1 declared-end check, which needs no hypothesis.

> [!question] Problem 4: Measuring the edge  
> A WAV file is 1,000,408 bytes long. Its RIFF size field says 1,000,000. Before you trust a data-length read at offset 40, what do you check at offset 36? Then compute the declared end and the remainder, and say what to do next.
>
> > [!check]- Answer & Why  
> > First check that the `data` tag really sits at offset 36, because extra header records shift fixed offsets. Only then trust offset 40.  
> > The RIFF size excludes the first 8 bytes, so declared end = 1,000,000 + 8 = **1,000,008**. Remainder = 1,000,408 − 1,000,008 = **400 bytes**, which is non-zero, so it is an anomaly that needs a hypothesis (for example, appended data after the declared end).  
> > Next, confirm with the entropy map, judged against the file's own baseline and the 512-block random baseline of 7.59. If a tail block looks like text (≈ 4.4), you have a hypothesis to test and a ledger row to fill. Remember the boundary condition: a streamed or placeholder length field (zero or all-ones) makes the declared length untrustworthy, so a remainder there may be benign.

### Novel Transfer Challenge

> [!question] The 25-minute mystery  
> You receive `memo.dat` with a 25-minute box. `file` says gzip. After unwrapping, the inner file is a WAV. All of Tier 0 (`file`, `exiftool`, `strings`, including `-e l`) is empty or consistent, and 10 minutes are spent. At Tier 1, the RIFF size + 8 equals the actual file size exactly, so the remainder is 0. Per-block entropy (512-byte blocks) sits around 7.3 almost everywhere, but one run of blocks in the middle of the data chunk reads around 4.4.
>
> Walk through your next steps in order. Say what the remainder of 0 does and does not tell you, how you read the 4.4 blocks, what goes in the ledger, and why you do not just start brute-forcing.
>
> > [!check]- Answer & Why
> >
> > 1. **Order so far was correct.** You hashed the evidence, unwrapped, and restarted Tier 0 on the inner WAV. Ten minutes with everything empty or consistent is the trigger to move on to Tier 1, not to linger.
> > 2. **Remainder 0** means the declared end matches the actual size, so there is no trailing data to find. Readers stop at the declared length, but here there is nothing after it. It does **not** mean the file is clean. It only rules out one place the payload could hide, and that row can be marked covered.
> > 3. **The 4.4 blocks.** Judge against the file's own baseline (about 7.3 for noisy samples) and the 512-block random baseline (7.59). A run near 4.4 is far below both, and in these specimens ≈ 4.4 is what text looks like. Payloads can score lower than their surroundings, so a low run is a real anomaly, not a sign of nothing. This is a hypothesis ("text-like data inside the data chunk"), and it is coarse: the entropy map describes the kind of data and locates the edge only approximately.
> > 4. **Ledger.** Add rows in the form `carrier | probe | observed | status`: size consistency → covered, remainder 0; entropy map → anomaly at the low-entropy run; and a row for the next probe aimed at that region, marked **uncovered**. At least one row must stay uncovered, otherwise you re-triage.
> > 5. **Next probe and reason.** Write the reason first ("inspect the region the entropy map flagged"), and pick a cheap, targeted look at those bytes, for example raising `strings`' `-n` rather than reading everything, and also trying UTF-16 with `-e l`. If a flag-shaped hit appears, run the plausibility check and then log the supporting artifact.
> > 6. **Why not brute-force.** A narrow, expensive probe runs only once an artifact triggers it, and here you have only a coarse entropy anomaly, not a trigger for it. Running it now has no stated reason, so it would be roulette, and it would burn the box on a probe that may not apply.
> >
> > The point of the whole chapter: order probes by cost and yield, write the reason before each run, treat each null as bounded by what ran, and let the results choose the next branch.
