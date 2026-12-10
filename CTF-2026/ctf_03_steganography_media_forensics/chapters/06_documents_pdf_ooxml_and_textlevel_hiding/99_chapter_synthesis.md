## Chapter 6 Synthesis: Documents: PDF, OOXML, and Text-Level Hiding

This chapter has one theme: **what a viewer shows you is a subset of what the file contains.** Each unit gave you a different way to see the rest. In PDFs you walk the append-only structure. In OOXML you compare the ZIP directory to the relationships. In text you look at the actual characters.

---

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Document artifact arrives"] --> B{"Identify type first: file, magic bytes"}
  B -->|"PDF"| P1["Indirect objects, xref entries, startxref"]
  B -->|"OOXML or ZIP with Content_Types"| O1["ZIP directory lists every stored part"]
  B -->|"Text that looks wrong or is the wrong size"| T1["cat -A then symbol census"]

  P1 --> P2["Incremental save appends only"]
  P2 --> P3["One EOF marker per revision"]
  P2 --> P5["Changed object is copied, referrer rewritten"]
  P3 --> P4["Prev chain links new index to old index"]
  P4 --> P6["Count revisions, check with qpdf"]
  P5 --> P7["Old copies stay in file: unreferenced, not erased"]
  P7 --> P8["Truncate at offset plus 6, diff revisions"]
  P1 --> P9["Compression hides page text from strings"]
  P9 --> P10["Decode FlateDecode streams"]
  P10 --> P11["Extracted text differs from render?"]
  P11 --> P12["Read content stream: 1 g or 3 Tr, render-hash test"]
  P1 --> P13["EmbeddedFile, JS, OpenAction in stats"]
  P13 --> P14["Use qpdf and pdf-parser, not a GUI reader"]

  O1 --> O2["Relationships decide what a viewer reaches"]
  O1 --> O3["Audit: present minus referenced minus infrastructure"]
  O2 --> O3
  O3 -->|"greater than 0"| O4["Orphan list is the work queue"]
  O3 -->|"equals 0"| O5["Hidden-content search: vanish, ins/del, comments, show 0, hidden sheets, properties"]

  P10 --> T0["Extracted or stored text content"]
  O4 --> T0
  O5 -->|"XML search cannot see text-level channels"| T0
  T0 --> T1
  T1 --> T2["Census: how many distinct symbols"]
  T2 --> T3["2 symbols: bits, try both polarities. 4 symbols: base-4"]
  T3 --> T4["Alphabet, group size, polarity, bit order come from the dump"]
  T4 --> T5["Decode from the original bytes, never a pasted copy"]

  P6 --> Z["Log probes run: a null result is bounded by coverage"]
  P14 --> Z
  O5 --> Z
  T5 --> Z
```

**How to read the map**

- **Three entry points, one habit.** Identify the type, then use a tool that shows structure (`qpdf`, `unzip -Z1`, `cat -A`) before any viewer.
- **The cross-links matter most.** Decoded PDF streams and OOXML parts both produce text. That text can carry a channel the structural checks cannot detect, which is why the text census comes last.
- **Every branch ends at the same ledger.** Record the probes you ran, so a "nothing found" result states its own limits.

---

### Side-by-Side Discrimination Table

| Confusable pair | Use **A** when… | Use **B** when… | Failure mode if you mix them up |
| --- | --- | --- | --- |
| **`%%EOF` count** vs **revision count** | A file is a normal incremental PDF: each save appended one marker plus a `startxref`. | `qpdf` reports the file as **linearized**: two markers but only one revision. | Reporting "2 revisions" for a linearized file, or counting a chance `%%EOF` byte sequence that has no `startxref` before it. |
| **"Deleted" object** vs **erased object** | You see an object no longer referenced by the newest index. It is *unreferenced*, and the old bytes remain. | The bytes are actually gone. In an append-only file this does not happen. | Assuming a removed annotation or page is unrecoverable and skipping the older revision. |
| **Extracted text** (`pdftotext`) vs **rendered text** (what the reader sees) | You need what the content stream *contains*, including text drawn white (`1 g`) or invisible (`3 Tr`). | You need what a human sees, such as OCR of a render. Use the render-hash test as the arbiter. | Treating `pdftotext` output as "what the reader sees" and missing, or misreporting, invisible text. |
| **Signature hit** vs **valid revision** | A byte scan finds a marker. This is only a lead. | `qpdf --check` accepts the truncated prefix. This is a validated revision. | Diffing a bogus "revision" and drawing conclusions from garbage. |
| **Present** vs **referenced** vs **visible** (OOXML) | `unzip -Z1` shows a part is *present* in the ZIP. | A relationship *references* it; a hidden flag (`vanish`, `show="0"`, `state="hidden"` or `"veryHidden"`) decides if it is *visible*. | "Referenced, so it's visible" and "unreferenced, so it's junk" are both wrong. Both hide payloads. |
| **Orphan part** vs **hidden-flagged content** | Audit count (`present − referenced − infrastructure`) is **greater than 0**: read the orphan list. | Audit is **0**: run the hidden-content search inside referenced parts. | Searching XML flags when an orphan is sitting unread, or the reverse, and burning the 20-minute clock. |
| **Visible characters** vs **actual characters** | `cat -A` shows what is really in the bytes (including `M-` sequences and `$` line ends). | A viewer, terminal paste, or chat render shows a cleaned-up view. | Decoding from a pasted or rendered copy that dropped the invisible characters. |
| **Lone BOM / ZWNJ** vs **payload** | A single BOM at file start, or one stray ZWNJ, is ordinary text plumbing. | A census shows exactly **2** symbols (bits) or **4** (base-4) repeating across the text. | Reporting a lone BOM as a payload, or ignoring a real two-symbol pattern. |
| **Writeup's code point** vs **your census** | Use it as a hint about where to look. | Trust your own census of the evidence for the actual alphabet. | Decoding with U+200D because a writeup said so when the file contains U+200C. |

---

### Interleaved Practice Set

> [!question]  
> **Problem 1 — Counting honestly.** You run a byte scan on `report.pdf` and find three `%%EOF` markers. `strings` shows no readable page text. Your teammate says "three revisions, and the content must be encrypted since strings finds nothing." What do you check, in what order, and what is wrong with each of their claims?

> [!check]- Answer & Why  
> **Order:**
>
> 1. Hash the file first and keep the evidence read-only.
> 2. Run `qpdf` and check whether it reports the file as linearized. A linearized file has two markers but one revision.
> 3. Pair each `%%EOF` with a `startxref` that precedes it, and follow the `/Prev` chain. Each hop is one index, so walking it counts revisions.
> 4. Validate any truncated prefix (cut at `offset + 6`) with `qpdf --check`.
>
> **Why the claims are wrong:**
>
> - **"Three revisions."** Three byte hits are only leads. Marker bytes can occur by chance, and linearized files carry extra markers. The `startxref` pairing and `/Prev` walk give the real count.
> - **"Strings finds nothing, so it's encrypted."** Compression is the ordinary cause. A `FlateDecode` stream is zlib data (starting `78 9c` in this unit), so plain `strings` cannot read it. Decode the streams with `qpdf` before drawing conclusions.

> [!question]  
> **Problem 2 — Clean audit, odd size.** A `.docx` has 14 parts present in the ZIP, 12 referenced by relationships, and 2 infrastructure parts. Your hidden-content search (`vanish`, `ins`/`del`, comments, properties) finds nothing. But `document.xml` is far larger than the visible text would explain. What is the audit result, what does the search not prove, and what is your next move?

> [!check]- Answer & Why  
> **Audit:** 14 − 12 − 2 = **0**, so there are no orphan parts. The first branch (read the orphan list) does not apply, and you correctly moved to the hidden-content search.
>
> **What the search does not prove:** It looks for XML-level flags. It does not detect **text-level channels**, such as whitespace or zero-width characters inside the visible text of `document.xml`. A clean flag search also does not show that nothing is hidden; it only shows that those probes found nothing.
>
> **Next move:** Take the text from the original `document.xml` (read-only, hashed), run `cat -A` on it, then a **symbol census**. A size that disagrees with the appearance is the trigger. Log which probes you ran, and re-triage at the 20-minute clock check if nothing turns up.

> [!question]  
> **Problem 3 — Two readers disagree.** `pdftotext` on a one-page PDF yields a sentence that OCR of the rendered page does not show. The stats also list one `/EmbeddedFile`. A teammate suggests opening the file in a desktop reader "to see what's really there." What do you do instead, and in what order?

> [!check]- Answer & Why
>
> 1. **Hash the file** and work on a copy.
> 2. **Read the content stream** of the page for `1 g` (white fill) or `3 Tr` (invisible render mode). The extracted text came from there, which explains the mismatch.
> 3. **Use the render-hash test as arbiter** to confirm the invisible text does not change what is drawn.
> 4. **Handle the attachment with `qpdf` and `pdf-parser`**, not a GUI reader. `/EmbeddedFile`, `/JS` and `/OpenAction` are all triggers for that rule.
>
> **Why not the desktop reader:** It shows only the rendered view, which is exactly the view that hides the text, and a GUI may act on scripts or open actions. `pdftotext` output is not what the reader sees, and the render is not everything the file contains. You need both views, so you cannot rely on either alone.

> [!question]  
> **Problem 4 — Decoding the dump.** The text extracted from a document contains exactly two distinct invisible symbols after `cat -A` and a census. Call them **A** (U+200B) and **B** (U+200C). The first eight in dump order are `A B A A A B B A`. A writeup you found says the channel uses U+200D and "A = 1." Which do you trust, and what does the first byte decode to under each polarity?

> [!check]- Answer & Why  
> **Trust your census.** The dump shows U+200B and U+200C, so the writeup's typed U+200D does not match the evidence. Use the writeup only as a hint. Parameters (alphabet, group size, polarity, bit order) come from the dump or the plausibility check, never from memory.
>
> **Exactly 2 symbols means bits, and you try both polarities:**
>
> - **A = 0, B = 1:** `0 1 0 0 0 1 1 0` = `0x46` = **"F"**, printable ASCII, plausible.
> - **A = 1, B = 0:** `1 0 1 1 1 0 0 1` = `0xB9`, not printable ASCII, implausible.
>
> The plausibility check picks A = 0, B = 1. Decode only from the original bytes. A pasted or rendered copy may have lost these characters. Also note that a lone BOM or ZWNJ would not have been a payload; it is the repeating two-symbol pattern that matters.

---

### Novel Transfer Challenge

> [!question]  
> You receive `lecture_notes.epub`. `file` calls it an EPUB document, but you know EPUB files are ZIP containers. You have **20 minutes**. Inside, you have never seen the layout before: there is a `mimetype` file, a `META-INF/container.xml`, a package file listing a **manifest** of content, and several `.xhtml` chapters. One chapter is only 40 lines of visible text but 12 KB on disk. Another part is a PDF named `appendix.pdf`.
>
> Write your plan as a short ordered list. For each step, name the chapter idea you are reusing and give one stop or re-triage condition.

> [!check]- Answer & Why  
> **Plan:**
>
> 1. **Hash the file and work read-only.** (Invariant: evidence stays untouched, compared before and after.)
> 2. **List the parts with `unzip -Z1` before opening any reader.** (OOXML unit: the ZIP directory lists everything stored; a viewer renders only what is reached.) Watch for names outside the expected folders, parts with no extension, odd timestamps, or DOS hidden attributes, and read those first. Escape any bracket characters in names, since `unzip` treats `[` and `]` as a pattern.
> 3. **Run the audit, using the manifest as the "relationships."** Count `present − referenced − infrastructure`. Here the package manifest plays the role OOXML relationships play. The idea transfers even though the file format is new. If the count is **greater than 0**, the orphan list is your queue. Do not trust a decoy name ("not the flag") — ledger it.
> 4. **Treat `appendix.pdf` as a PDF.** Run `qpdf`, check whether it is linearized, count `%%EOF`/`startxref` pairs and the `/Prev` chain, and check the stats for `/EmbeddedFile`, `/JS` or `/OpenAction` with `qpdf` and `pdf-parser`. Decode compressed streams rather than relying on `strings`. If it has more than one revision, truncate at `offset + 6`, validate with `qpdf --check`, and diff.
> 5. **If the audit is clean, run a hidden-content search** (hidden or `display:none`-style flags, comments, metadata). This is the same "referenced is not visible" idea.
> 6. **For the chapter whose size disagrees with its appearance, run `cat -A` and then a symbol census** on the original bytes. Two symbols means bits (try both polarities); four means base-4. Take the parameters from the dump, not from memory, and ignore a lone BOM.
> 7. **Keep a coverage log** of every probe you ran.
>
> **Stop / re-triage condition:** At the 20-minute clock check, if every part is referenced, nothing is hidden-flagged, the PDF has one revision and ordinary streams, and the census shows no repeating symbol set, stop and re-triage. Report the result as "nothing found by these probes," not "nothing exists."
>
> **Why this works:** No step needed EPUB-specific knowledge. Each one comes from a chapter principle: the container lists more than a viewer shows (OOXML), a nested PDF is append-only with "deleted" meaning unreferenced (PDF), and text can carry channels that structural checks do not see (text-level). A null result is bounded by the probes you actually ran.
