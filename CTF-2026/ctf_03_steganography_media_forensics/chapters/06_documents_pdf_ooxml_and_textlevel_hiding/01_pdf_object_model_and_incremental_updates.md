## PDF Object Model and Incremental Updates

### Advance Organizer

**Where you are.** Chapter 6 covers documents. This is the first unit on PDFs, and its job is narrow: given a PDF, say from the bytes how many saved states it holds and what a stream really contains. You need that map before the next unit (ch06.it02) asks what the extra saved states and streams contain.

**Two refreshers.**

- ch00.it03: a binary header is a table of fixed-position fields, and you read a field by jumping to its byte offset (its distance in bytes from the start of the file).
- CTF01: a compression layer wraps bytes that look like noise until you unwrap them. PDFs use the same zlib/deflate family as gzip and zip.

**Three new ideas, pre-trained.**

- **Indirect object**: a numbered box. `2 0 obj … endobj` is box number 2 (the `0` is its generation, a revision counter that is almost always 0). Other boxes refer to it as `2 0 R`, "see box 2".
- **Cross-reference table (xref)**: the file's index. It lists each box number and the byte offset where that box starts.
- **Incremental update**: saving a change by appending new boxes and a new index after the old bytes, instead of rewriting the file. Each appended save ends with its own `%%EOF` marker.

**A third idea, the stream.** A stream is a box holding bulk data. It is usually compressed with a **filter**, here `FlateDecode`, which is deflate.

**Specimen.** A public sample, not an active competition file. It is a regression-test PDF in the Mozilla pdf.js repository (Apache-2.0 licence).

| Item | Value |
| --- | --- |
| Worked example | `annotation-line-without-appearance.pdf`, SHA-256 `9408cc19a56ef122ea956799a2e5a63b2b3cc70bbd307ed76d2ba89fd9c54fc3` |
| Faded practice | `annotation-highlight-without-appearance.pdf`, SHA-256 `ea323f17899de03e7499d0e8531c49e873512a26b40058f357ca399312bf65d6` |
| Exit check | `issue6081.pdf`, SHA-256 `b30ad6dce47693b1880f9119bddd6e57ba4880143199dc5ce3f19f0eb30d128b` |
| Source path | `https://raw.githubusercontent.com/mozilla/pdf.js/master/test/pdfs/<name>` |

The `master` branch can change, so verify the SHA-256 before trusting any offset in this unit.

**Environment, stated honestly.** Every output below was observed in an Ubuntu 24.04.5 LTS sandbox, which is Debian-family but not the pinned `debian:12` or Kali image your lab uses. No Docker daemon was available there, so the pinned-image run is `[Unverified]`. All tools are free.

| Tool | Version observed |
| --- | --- |
| `grep` | 3.11 |
| `strings` (binutils) | 2.42 |
| `file` | 5.45 |
| `dd`, `sha256sum` (coreutils) | 9.4 |
| `qpdf` | 11.9.0 |
| `pdftotext` (poppler-utils) | 24.02.0 |
| Python | 3.13.18 |

To rerun on your own image, mount the evidence read-only, hash it before and after, and paste `dpkg -l` into your transcript instead of trusting my versions:

```bash
# env: [Unverified] debian:12 — not run here (no Docker daemon in the sandbox)
docker run --rm --mount type=bind,source=/abs/path/ev,target=/ev,readonly debian:12 sh -c \
 'apt-get update -qq && apt-get install -y -qq grep binutils file qpdf poppler-utils python3 && sha256sum /ev/*.pdf'
```

**Timebox: 25 minutes for a novice.** Stop and re-triage if there is exactly one `%%EOF` and every stream decodes to ordinary page content. Re-triage means going back to the type, metadata and entropy probes from earlier chapters.

> [!question] Entry Prediction  
> A viewer saves a one-page PDF. Someone then opens it, adds a comment annotation to the page, and saves again. Commit to three answers before reading on.
>
> 1. Does the second save rewrite the file from scratch, or add bytes at the end?
> 2. What will `grep -a -c '%%EOF'` print?
> 3. Is the old definition of the page still physically in the file?

> [!check]- Answer & Why
>
> 1. Many programs append. This file shows it: the first half is unchanged and a second block follows it.
> 2. `2`, one end marker per saved state. You only know this by running the command, which is why you run it.
> 3. Yes. Appending leaves the old bytes alone. The new index decides which copy a reader uses. If you predicted that the second save overwrites in place, you were reasoning about word-processor saves, not this file's structure.

### Concrete-to-Abstract Model

**Concrete: the real markers.** `-a` makes grep treat binary as text, `-b` prints the byte offset, and `-o` prints only the match.

```bash
# env: sandbox (Ubuntu 24.04.5) · grep 3.11-4 · tr from coreutils 9.4
f=annotation-line-without-appearance.pdf
grep -a -b -o -E '%%EOF|startxref|^xref|trailer|/Prev [0-9]+|/Size [0-9]+' $f | tr -d '\r'
# observed:
# 12839:xref
# 13129:trailer
# 13139:/Size 14
# 13301:startxref
# 13317:%%EOF
# 13939:xref
# 14036:trailer
# 14047:/Size 16
# 14115:/Prev 12839
# 14145:startxref
# 14163:%%EOF
```

Each line is `byte-offset:text`. The two `xref` lines are two indexes, and the second trailer carries a `/Prev` that the first lacks.

**Reading one index entry.** In the first index, object 1's entry is `0000012325 00000 n`. Read it as offset 12325, generation 0, `n` for in use. Entries are fixed-width records, 20 bytes each per the PDF specification. This is the same offset-then-check habit as ch00.it03: jump to the offset and confirm the expected shape.

```bash
# env: sandbox · coreutils 9.4 (dd)
dd if=annotation-line-without-appearance.pdf bs=1 skip=12325 count=140 2>/dev/null | tr -d '\r'
# observed (first line):
# 1 0 obj
# <</Type/Page/Parent 4 0 R/Resources 11 0 R/MediaBox[0 0 612 792]/Group<</S/Transparency/CS/DeviceRGB/I true>>/Contents 2 0 R>>
```

The offset landed exactly on `1 0 obj`, so the entry is trustworthy.

**Representational: the file as a layout.**

```mermaid
flowchart LR
  H["header: PDF-1.5<br/>byte 0"] --> B1["revision 1 objects<br/>obj 1 @12325, obj 2 @19, obj 3 @259"]
  B1 --> X1["xref @12839<br/>Size 14, no Prev"]
  X1 --> E1["startxref 12839<br/>EOF marker @13317"]
  E1 --> B2["revision 2 appended<br/>obj 1 again @13323<br/>new obj 14 @13499, obj 15 @13909"]
  B2 --> X2["xref @13939<br/>Size 16, Prev 12839"]
  X2 --> E2["startxref 13939<br/>EOF marker @14163"]
  X2 -. "Prev points back" .-> X1
```

**Abstract invariant.** A reader starts at the end of the file, reads the last `startxref`, and jumps to that index. For any object number it asks the newest index first and falls back through `/Prev` to older ones. The bytes only grow. The newest index decides which copy of an object is live, and it never deletes the old copy.

### Worked → Faded Practice + Misconception Repair

#### Worked example: how many revisions does this file hold?

**Hypothesis ledger** (claim, supporting artifact, falsifying artifact):

| Claim | Supporting artifact | Falsifying artifact |
| --- | --- | --- |
| H1: one revision | none | `grep -c` returning more than 1 (**falsified**, step 1) |
| H2: the two `%%EOF` are a linearized pair (one revision laid out for fast web viewing) | `/Linearized` near the start | `qpdf --check` saying "not linearized" (**falsified**, step 3) |
| H3: two revisions linked by `/Prev` | `/Prev` equals the older index's offset | an offset that does not land on an index (**survives**, steps 4–5) |

**Step 1: count the end markers (3 min).**

- **Trigger:** a PDF of unknown history, and a cheap probe that is a single number.
- **Rejected:** opening it in a viewer, which shows only the newest state. `file` says "1 page(s)" and says nothing about revisions.
- **Why:** an append-only update leaves one `%%EOF` per save.

```bash
# env: sandbox · grep 3.11-4
grep -a -c '%%EOF' annotation-line-without-appearance.pdf
# observed: 2
```

**Step 2: pair each marker with a `startxref` (3 min).**

- **Trigger:** the bytes `%%EOF` can also appear by chance inside compressed data, so a count alone proves nothing.
- **Why:** a genuine end marker follows a `startxref`.
- **Observed:** the step 1 listing shows `startxref` at 13301 and 14145, each directly before an `%%EOF`. That gives two of each, and the second index is at 13939, exactly what the second `startxref` says.

**Step 3: rule out the linearized look-alike (4 min).**

- **Trigger:** two markers in a file with no other evidence of an update.
- **Rejected:** assuming "two markers means an update."
- **Why:** a linearized file also has two markers but is one revision.

```bash
# env: sandbox · qpdf 11.9.0-1.1ubuntu0.1
qpdf --check annotation-line-without-appearance.pdf | sed -n 1,4p
# observed:
# checking annotation-line-without-appearance.pdf
# PDF Version: 1.5
# File is not encrypted
# File is not linearized
```

**Step 4: walk the chain by reading the code (5 min).** You are reading this script, not writing it.

```python
# env: sandbox · Python 3.13.18 — run as: python3 -I walk_xref.py FILE
import re, sys
data = open(sys.argv[1], 'rb').read()
pos = int(re.findall(rb'startxref\s+(\d+)', data)[-1])      # last startxref = newest index
seen, rev = set(), 0
while pos is not None and pos not in seen:                  # stop if /Prev loops back
    seen.add(pos); rev += 1
    chunk = data[pos:pos + 2000]
    t0 = chunk.index(b'trailer')
    t1 = chunk.index(b'startxref', t0)                      # this index's trailer ends at ITS startxref
    trailer = chunk[t0:t1]
    size = int(re.search(rb'/Size\s+(\d+)', trailer).group(1))
    prev = re.search(rb'/Prev\s+(\d+)', trailer)
    print(f"section {rev}: xref at byte {pos}, /Size {size}, /Prev {prev.group(1).decode() if prev else 'none'}")
    pos = int(prev.group(1)) if prev else None
print("xref sections reached by walking /Prev:", rev)
# observed:
# section 1: xref at byte 13939, /Size 16, /Prev 12839
# section 2: xref at byte 12839, /Size 14, /Prev none
# xref sections reached by walking /Prev: 2
```

My first version of this script looped forever. It sliced the trailer past its own `startxref` and picked up the next revision's `/Prev`. Cutting at `startxref` and keeping a visited set fixed it, and the visited set is the same loop guard you will want later.

Cross-check with a second parser, shown trimmed to 4 of 15 lines:

```bash
# env: sandbox · qpdf 11.9.0-1.1ubuntu0.1
qpdf --show-xref annotation-line-without-appearance.pdf | grep -E '^(1|2|14|15)/0'
# observed:
# 1/0: uncompressed; offset = 13323
# 2/0: uncompressed; offset = 19
# 14/0: uncompressed; offset = 13499
# 15/0: uncompressed; offset = 13909
```

Object 1 resolves to 13323 (the new copy), not 12325 (the old one). That is "newest wins."

**Step 5: see what revision 2 changed (5 min).** The old page box at 12325 is the `dd` output shown earlier. The new copy at 13323 is the same page box redefined, and the readable part of that copy contains `/Annots 15 0 R`. Objects 14 (a `/Subtype /Line` annotation) and 15 (the list `[14 0 R]`) are new, which is why `/Size` grew from 14 to 16. The page box had to be rewritten because it is the only place that can point at the new annotation list.

**Step 6: decompress a stream by hand (6 min).**

- **Trigger:** `/Filter/FlateDecode` in object 2's dictionary.
- **Rejected:** `strings` and `grep` on the page text. They read only plain bytes, so the compressed text is invisible to them.
- **Detail:** object 2 declares `/Length 3 0 R`, an indirect length. Index entry 3 gives offset 259, and `dd` there shows `3 0 obj`, `169`, `endobj`.

```bash
# env: sandbox · Python 3.13.18 (zlib 1.3)
python3 -I - annotation-line-without-appearance.pdf <<'EOF'
import sys, zlib
d = open(sys.argv[1], 'rb').read()
print(repr(d[19:19+45]))                                   # obj 2 sits at byte 19 (from the xref)
s = d.index(b'stream\n', 19) + len(b'stream\n')
e = d.index(b'endstream', s)
raw = d[s:e]
print("stream starts at", s, "endstream at", e, "raw bytes between:", len(raw))
print("raw[:2] =", raw[:2].hex(), "(78 9c = zlib header)")
out = zlib.decompress(raw[:169])                           # declared /Length from object 3
print("decompressed length:", len(out))
print(out.decode('latin-1'))
EOF
# observed:
# b'2 0 obj\n<</Length 3 0 R/Filter/FlateDecode>>\n'
# stream starts at 71 endstream at 241 raw bytes between: 170
# raw[:2] = 789c (78 9c = zlib header)
# decompressed length: 251
# 0.1 w
# q 0 0.028 611.971 791.971 re
# W* n
# q 0 0 0 rg
# BT
# 56.8 723.6 Td /F1 12 Tf[<01>3<02>-3<03>8<04>-2<05>-6<06>3<07>6<02>-3<08>1<090A>2<0B>-7<08>1<05>1<0C>4<0D0D04>-10<0C>4<0E>23<0C>-3<030F>5<04>-2<05>-6<10>16<08>1<0E>15<04>-2<0C>4<11>-9<12>]TJ
# ET
# Q
# Q
```

The 170 raw bytes versus the declared 169 are explained by the end-of-line byte before `endstream`. `BT … ET` brackets a text block. `<01>`, `<02>` and so on are **glyph codes** (font-specific numbers, not ASCII letters), and the plain numbers between them are tiny spacing nudges. A reader maps those codes to the characters you see:

```bash
# env: sandbox · poppler-utils 24.02.0 (pdftotext) · binutils 2.42 (strings)
pdftotext annotation-line-without-appearance.pdf - | head -1
strings -n 6 annotation-line-without-appearance.pdf | grep -c -i 'appearance'
# observed:
# Line (without appearance stream)
# 0
```

**Step 7: state the answer (2 min).** Two `%%EOF` markers, two `startxref` values, two index sections linked by `/Prev`, and a file that is not linearized. **The file holds 2 revisions.**

**Branch table: probe result → next step.**

| Probe result | Next step |
| --- | --- |
| exactly 1 `%%EOF` | decode every stream; if all are ordinary page content, stop and re-triage |
| 2 or more `%%EOF`, equal `startxref` count | classify with `qpdf --check`, then walk `/Prev` |
| `%%EOF` count above the `startxref` count | the extra hits are suspect; `dd` the bytes around each before counting |
| qpdf says "linearized" | the first two markers are one revision; count only the markers beyond them |
| qpdf refuses to parse | fall back to the manual walk from the last `startxref` |

#### Misconception repair

**Wrong hypothesis: "a PDF has exactly one `%%EOF`."** Step 1 killed it: `grep -a -c` printed `2`. The faded file below prints `4`. The corollary is that "more than one" does not automatically mean "updated", which is why steps 2 and 3 exist.

**Wrong hypothesis: "text I can't select or search is not in the file."** Step 6 killed the byte-level version. `strings … | grep -c appearance` printed `0`, yet the page text is in object 2, deflated, and even after inflating it appears as glyph codes. Absence from a plain byte search says nothing about presence in the file. A separate general PDF behaviour, `[Established, not demonstrated by a file in this unit]`, is that a viewer can draw glyphs for which there is no mapping back to characters, so nothing is selectable.

> [!question] Faded Step  
> Same procedure, new file (SHA-256 `ea323f17…`), step 4 partly done for you. Observed markers:
>
> 
>
```
13751:xref   14051:/Size 14   14213:startxref   14229:%%EOF
14833:xref   14941:/Size 16   15008:/Prev 13751 15038:startxref  15056:%%EOF
15489:xref   15557:/Size 16   15624:/Prev 14833 15654:startxref  15672:%%EOF
16111:xref   16179:/Size 16   16247:/Prev 15489 16277:startxref  16295:%%EOF
```
>
> The four `startxref` values, in file order, are 13751, 14833, 15489 and 16111. (a) Which xref does a reader open first, and what is its `/Prev`? (b) How many revisions does the file hold, and what would make you doubt that number? (c) Which index has no `/Prev`, and what does that tell you?

> [!check]- Answer & Why  
> (a) The reader starts from the last `startxref`, 16111, whose `/Prev` is 15489. (b) Four. There are four `%%EOF` markers, each preceded by a `startxref`, and the chain 16111 → 15489 → 14833 → 13751 → none visits four indexes. You would doubt it if the file were linearized (`qpdf --check` says it is not, and `file` shows no such flag), or if a `%%EOF` had no matching `startxref`. (c) The one at 13751 has no `/Prev`, so it is the original save. Each later `/Prev` equals the previous index's offset, and `/Size` is 14 for the first save and 16 for the rest.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In your own words: why does an incremental update need a new xref section and a new `/Prev` entry, rather than just editing the old index?

> [!check]- Answer & Why  
> The update only appends. The old index sits at fixed offsets earlier in the file, and rewriting it would shift every byte after it and invalidate every offset. A new index that lists only the changed and added objects, plus `/Prev` pointing back, lets readers find the newest copy of each object without touching old bytes. A strong answer also says that old copies stay in the file, which is why `1 0 obj` appears twice in the specimen.

> [!question] Novel application  
> You are handed `issue6081.pdf` (SHA-256 `b30ad6dc…`). Observed: `grep -a -b -o -E '%%EOF|startxref|^xref|trailer'` gives `xref` at 178, `%%EOF` at 504, `xref` at 2070 and `%%EOF` at 2259. The first object (`3 0 obj`, near the start) contains `/Linearized 1`, and `qpdf --check` prints "File is linearized". (a) How many revisions does it hold? (b) Your timebox expires with a different file that has one `%%EOF` whose streams all decode to ordinary page content. What do you do, and what have you not shown?

> [!check]- Answer & Why  
> (a) One. Two markers plus the `/Linearized` flag and qpdf's verdict mean this is a single laid-out-for-web-viewing save with a first-page index at the front and a main index at the end, not an appended update. Counting markers alone would have given the wrong answer. (b) Stop, record the null result, and re-triage with the earlier probes (type and magic bytes, metadata, entropy by offset). A null result is bounded by the probes you ran. You have shown there is no appended revision and no non-page stream among those you decoded. You have not shown the file is clean.

### Retention Anchors

**Core primitives**

- **Indirect object:** `N G obj … endobj`, referenced as `N G R`.
- **Xref entry:** `offset(10) generation(5) n|f`, a fixed-width record.
- **`startxref` + `%%EOF`:** the newest index's offset, then the end marker.
- **Stream:** a dictionary, `stream … endstream`, and an optional filter. `FlateDecode` is zlib, starting `78 9c` here.

**Causal edges**

- Append-only saves cause one `%%EOF` per revision.
- A changed object forces a new copy, so its referrer must be rewritten too (page 1 → `/Annots`).
- `/Prev` chains new index to old index, so walking it counts revisions.
- Compression causes plain `strings` to miss page text.

**Boundary conditions**

- A linearized file has two markers and one revision; check qpdf's verdict before counting.
- `%%EOF` bytes can occur by chance, so pair every marker with a `startxref`.
- This unit stopped at counting and decoding; what the older copies and extra objects contain is ch06.it02's job.
- Timebox 25 minutes; one marker and all-ordinary streams means stop and re-triage.
