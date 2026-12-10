## Chapter 1 Synthesis: Triage: What Is This Blob?

> [!note] Provenance and labels  
> **Source scope:** This sheet uses only the three unit anchors you supplied. The provenance note in the entropy unit was cut off mid-sentence ("`xz-util`…"), so I did not complete it.  
> **[Unverified]** All `file`, `xxd` and `xz` wording and package versions on the pinned Debian/Kali lab image. The anchors say the entropy values were measured on Ubuntu 24.04.5 only.  
> **Scenario numbers:** Offsets, file sizes and entropy readings in the practice problems are invented for practice. They are not measurements. The only measured values used are 7.18, 7.96 and 7.484, which come from your anchors.

### Cross-Unit Mental Model Map

Read the diagram top to bottom. The left spine is the procedure (Unit 3), the signature branch is Unit 1, and the entropy branch is Unit 2.

```mermaid
flowchart TD
    A["Unknown blob"] --> B["head -c 48 | xxd"]
    B --> C["Signature table: offset, pattern, label (file 1)"]
    C -->|"match at 0 or 257"| D["H1: hypothesis only (match is not valid)"]
    C -->|"no match at 0 or 257"| R["Stop and re-triage"]
    D --> E["strings (order = file order)"]
    E --> F["Whole-file entropy H"]
    F --> G["Interpret H using the format from H1"]
    G --> T["tail -c 96 | xxd"]
    D --> T
    T -->|"printable run at end"| U["Trailer candidate: find the end marker"]
    U --> V["Format ends at the marker; file may end later"]
    V --> W["Carve: tail -c +N (1-indexed) or dd skip (0-indexed)"]
    X["Compressor or cipher"] -->|"flattens histogram"| Y["H rises toward 8"]
    Y -->|"consistent with, never evidence of"| Z["Encryption"]
    Q["Lopsided histogram (zeros, 0xff, padding)"] -->|"pushes H down"| L["Low H does not prove text"]
    M["Mixed blob"] -->|"whole-file average"| N["Lands mid-band, hides regions"]
    N -->|"band 5.5-7.5 = trigger"| R
    G -.->|"two hypotheses contradict"| B
    R -.-> B
    W --> S["Solve-log: blob | sha256 | step | observation | hypothesis | kills-it-if"]
```

**Why the map has this shape.** The order matters because each step is only interpretable using the one before it. Entropy ("near 8") has no meaning until step 1 gives you a format, and the tail check matters only once you know what a clean ending looks like.

### Side-by-Side Discrimination Table

| Pair | Reach for **A** when… | Reach for **B** when… | Failure mode of mixing them up |
| --- | --- | --- | --- |
| **Magic number** vs **extension** | A: deciding what the bytes are. | B: reading what someone typed on the name. | Trusting `report.pdf` that starts `50 4B 03 04`. File type belongs to the bytes, not the name. |
| **Signature match** vs **validity** | A: forming H1 ("this looks like format X"). | B: confirming the structure holds, by checking the next field and the tail. | Treating a match as proof. A matching header says nothing about the rest of the file. |
| **Offset 0** vs **offset 257** | A: nearly every signature in your table. | B: tar, where "ustar" sits at 257. | Checking only the start and missing tar. "Offset 0" does not mean "always 0". |
| **ZIP** vs **DOCX** | A: naming the container the signature proves. | B: naming the specific document type, which needs more evidence than the first four bytes. | Calling it DOCX from `50 4B 03 04` alone. |
| **Head** vs **tail** | A: identifying the format (`head -c 48`). | B: checking the ending and anything appended (`tail -c 96`). | Believing "it opens fine" and skipping the tail. |
| **Format end** vs **file end** | A: where the end marker says the format stops. | B: where the file actually stops. | Assuming the file stops where the format does, and missing a trailer. |
| **High H** vs **"encrypted"** | A: "consistent with compressed, encrypted or random". | B: only after step 1 gives a format that explains the number. | Writing "encrypted" in the log. High H is consistent with encryption, never evidence of it. |
| **Low H** vs **"text"** | A: "histogram is lopsided". | B: only if `strings` and `xxd` confirm readable bytes. | Zeros, `0xff` or padding drag H down regardless of meaning. |
| **Whole-file H** vs **windowed H** | A: a quick first read of a roughly uniform blob. | B: a blob with a mid-band (5.5–7.5) reading, where you need to see regions. | Reading an average as a description of any one region. |
| **Window 256 B** vs **4,096 B** | A: only as a rough baseline, since random reads about 7.18. | B: a steadier baseline, since random reads about 7.96. | Comparing numbers from different window sizes. Under about 256 bytes, $H \le \log_2 n$ makes the number unreadable. |
| **`tail -c +N`** vs **`dd skip`** | A: N counts from 1. | B: skip counts from 0. | An off-by-one when carving. |
| **`strings` run** vs **text** | A: a long printable run, which is a candidate. | B: a short noise line, which is not text. | Reading a noise line as text. |

### Interleaved Practice Set

> **Prerequisite checkpoint before you start.** Without looking back, can you (1) recite the signature for PNG, ZIP, gzip and ELF, (2) say what $H$ measures and its range, and (3) name the four steps in order? If any answer is shaky, go back to that unit first. A shaky foundation is usually why the problems below feel confusing.

> [!question] **Problem 1: The mislabeled report**  
> A teammate hands you `report.pdf`. `head -c 48 | xxd` begins `50 4B 03 04`. Whole-file entropy reads near 8. They say: "It's a PDF, and the high entropy means it's encrypted." Write your H1, say what the entropy does and doesn't tell you, and name your next step.

> [!check]- Answer & Why
>
> - **H1:** a ZIP container. The first bytes match ZIP's `50 4B 03 04`, while a PDF would start with "%PDF-". The extension is a typed label and the magic number names the format, so the bytes win.
> - **Entropy:** near 8 is consistent with compressed content, and a ZIP is a compressed container. That explains the number without invoking encryption. High H is consistent with encryption but is never evidence of it.
> - **Next step:** the next field is the evidence, so read further into the structure. Still run `tail -c 96 | xxd`, then log it: `report.pdf | <sha256> | head | 50 4B 03 04 | H1 = ZIP | kills-it-if next field is not a valid ZIP structure`.
> - **Why this combines units:** Unit 1 (extension vs magic, match → hypothesis) decides how Unit 2's number is read, under Unit 3's ordering.

> [!question] **Problem 2: The valid PNG with a strange number**  
> `flag.png` starts `89 50 4E 47`. Whole-file entropy is 7.484. A teammate says: "That's in the 5.5–7.5 mixed band, so it can't be a plain PNG, or it's corrupt." Meanwhile `strings` shows a long printable run in the last 100 bytes of the file. What do you conclude, and what do you do about the printable run?

> [!check]- Answer & Why
>
> - **The band is a trigger, not a verdict.** The anchor's own example is that `flag.png` at 7.484 is a valid PNG. Re-triage means look closer, not declare corruption.
> - **A match is a hypothesis, and so is "valid".** Neither the header nor the number settles whether the structure is intact.
> - **The printable run at the end is a trailer candidate.** Find the PNG's end marker. The format ends where its marker says, and the file may end later.
> - **Order of work:** keep the signature check first, since entropy is blind to order and meaning. Then run `tail -c 96 | xxd` even though "it opens fine" (that claim always triggers a tail check).
> - **Why this combines units:** the band logic (Unit 2), the trailer rule (Unit 3) and match ≠ valid (Unit 1) all apply at once.

> [!question] **Problem 3: The tiny sample**  
> You get a 200-byte blob. It has no signature match at offset 0, and you can't find "ustar" at offset 257. Entropy over the whole blob reads 6.9. A teammate says it is "high, probably encrypted." What is wrong with this reasoning, and what do you do?

> [!check]- Answer & Why
>
> - **The 257 check is vacuous.** A 200-byte file has no byte at offset 257, so the absence of "ustar" there tells you nothing. Don't count it as a negative result.
> - **The entropy number is unreadable.** Under about 256 bytes, $H \le \log_2 n$. Here $\log_2 200 \approx 7.64$, so 6.9 is bounded by sample size, not by the data's nature. Also, 6.9 sits in the 5.5–7.5 band, which is a trigger, not a verdict.
> - **No match at 0 or 257 means stop and re-triage.** Use `strings` (order equals file order, and a noise line is not text) and `xxd` on the whole blob, since it is small enough to read directly. Record each observation with a "kills-it-if" condition.
> - **Why this combines units:** the boundary condition (Unit 2), the offset rule (Unit 1) and the stop-and-restart rule (Unit 3).

> [!question] **Problem 4: The overrunning timebox**  
> You're on step 3 (entropy). Your novice budget for that step is 1:00 and you're at 3:00 with an unclear reading. A teammate says to skip `head` next time because `file` already told them the type. What do you do now, and how do you answer the teammate?

> [!check]- Answer & Why
>
> - **Now:** the budget is 1:00, and the rule is that a step running over twice its budget gets recorded and left. At 3:00 you are past 2:00, so write down what you have (value, window size, caveats) and move on to `tail`.
> - **To the teammate:** `file(1)` is a table of (offset, pattern, label). A match gives a hypothesis, and the evidence is the next field. Using `file`'s output in place of your own H1 from `xxd` is the "Magic mode in place of a hypothesis" trap. Also, `file`'s wording can differ across images, which is [Unverified] on the pinned Debian and Kali image per the provenance note.
> - **Why this combines units:** the timebox (Unit 3) interacts with the entropy limits (Unit 2) and with `file` as a signature table (Unit 1).

### Novel Transfer Challenge

> [!question] **The two-part blob**  
> You receive `capture.bin`, 40,000 bytes. Scenario facts:
>
> - `head -c 48 | xxd` begins `89 50 4E 47`.
> - Whole-file entropy is 6.9. The teammate who ran it says it is "between text and random, so probably half-encrypted."
> - You locate the PNG's end marker. Its **last byte is at 0-indexed offset 11,999**.
> - The bytes immediately after begin `50 4B 03 04`.
>
> (a) What is your H1, and what are your next two hypotheses? (b) Why does 6.9 not describe either part? (c) Write two commands that carve out everything after the PNG, one with `tail` and one with `dd`. (d) Write the solve-log line for the second part.

> [!check]- Answer & Why  
> **(a)** H1 is a PNG (signature `89 50 4E 47`, a hypothesis only until the next field and tail agree). The format ends where its end marker says, and the file continues. So H2 is that the remaining 28,000 bytes (40,000 − 12,000) start a ZIP (`50 4B 03 04`). Treat that, too, as a hypothesis that the next field must confirm. H3 is a trailer: ZIP ≠ DOCX, so the container type is the most you can claim yet.
>
> **(b)** A whole-file $H$ is an average, so a mixed blob lands in the middle and hides its regions. 6.9 is in the 5.5–7.5 band, which triggers re-triage and does not give a verdict. "Half-encrypted" is unsupported: high H is consistent with encryption but not evidence of it, and the signatures already offer a simpler explanation (two formats concatenated). To see regions, compute entropy over windows rather than the whole file, keeping window size fixed for comparison, since window size changes the baseline.
>
> **(c)** The PNG occupies bytes 0 through 11,999, which is 12,000 bytes. The remainder starts at 0-indexed offset 12,000.
>
> - `tail -c +12001 capture.bin > rest.bin` (`tail -c +N` is **1-indexed**, so offset 12,000 becomes N = 12,001).
> - `dd if=capture.bin of=rest.bin bs=1 skip=12000` (`dd skip` is **0-indexed**).
> - Check both agree and that `head -c 4 rest.bin | xxd` shows `50 4B 03 04`. The two index conventions are the classic off-by-one trap.
>
> **(d)** `capture.bin (tail part) | <sha256 of rest.bin> | head of carved part | 50 4B 03 04 at offset 12000 | H2 = ZIP container | kills-it-if next field is not a valid ZIP structure`.
>
> **Which units combined:** signatures at a non-zero offset and match ≠ valid (Unit 1), an averaged mid-band entropy that hides regions (Unit 2), and end-marker versus file-end plus 1- versus 0-indexed carving, recorded in the solve-log (Unit 3).
