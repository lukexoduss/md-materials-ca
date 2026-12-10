## Hidden Content in PDFs: Revisions, Invisible Text, Attachments

### Advance Organizer

**Goal.** Given a PDF, run three bounded probes in a fixed order and stop when they come back empty:

1. Recover earlier revisions.
2. Compare the text the file *stores* with the text a reader *draws*.
3. List embedded files and scripts without running anything.

**Refreshers (one sentence each).**

- **ch06.it01:** A PDF is numbered *indirect objects* (`4 0 obj`) found through a cross-reference table (*xref*, a table of byte offsets). An *incremental update* appends new objects, a new xref and a new `%%EOF` after the old ones, and never rewrites the old bytes.
- **ch02.it04:** Carve by explicit byte offsets, then validate by a full re-parse, not by a signature hit.

**New this unit.**

1. Truncating at an earlier `%%EOF` to read an older revision.
2. *Invisible text*: text that **extraction** returns (a program reads the strings stored in the file) but **rendering** never draws (a reader paints the page to pixels).
3. *Static inspection* of embedded files and JavaScript: read the bytes with tools that never run the file's code.

**Use this when** `file` says PDF and any of these holds:

- more than one `%%EOF` marker;
- page text looks thin or suspicious;
- keyword stats show `/EmbeddedFile`, `/JS` or `/OpenAction`.

**Timebox (novice estimate): 25 min.**

| Stage | Minutes |
| --- | --- |
| Orientation | 3 |
| Revisions | 7 |
| Text vs render | 8 |
| Attachments and JS | 5 |
| Ledger | 2 |

**Stop and re-triage if** the revisions are identical, extracted text equals rendered text, and no embedded-file or script keywords appear. Write down what you ruled out and go back to triage.

> [!question] Entry Prediction  
> A teammate runs `pdftotext practice.pdf -`, sees two lines of text, and concludes: (a) both lines are visible on the page, and (b) the file holds nothing else. Which conclusion do you expect to fail, and what would you check first?

> [!check]- Answer & Why  
> Both can fail. Extraction reads strings from the stored drawing instructions, and it does not check whether those instructions paint anything you can see. So (a) fails if a line is drawn in the page's own background colour. For (b), a PDF edited by an incremental update keeps its old bytes, so older text can still sit in the file even though the newest revision no longer references it. The cheapest first check is counting `%%EOF` markers, because the count decides whether older revisions can exist at all.

---

### Conceptual Why + Worked Example

> [!warning] Evidence status: read before trusting the example  
> This manual requires real artifacts, ideally a retired public challenge. I did not run these probes on a retired challenge file, and I will not quote one from memory with outputs I could not verify. The worked example uses a **fixture built by the generator below**. Every output shown was observed in this session, but the flags are fixture strings, not a competition's. To transfer the skill, run the same probes on a PDF from your own CTF's retired archive.
>
> **Observed on:** Ubuntu 24.04.5 LTS container, not Debian/Kali.  
> **Versions:** qpdf 11.9.0, poppler-utils 24.02.0 (`pdftotext`, `pdftoppm`), tesseract-ocr 5.3.4, pdf-parser 0.7.14.  
> The package names are the same on Debian/Kali, but record your image's versions.  
> [Inference] Outputs should match apart from version banners.

```bash
apt-get install -y qpdf poppler-utils tesseract-ocr          # all free
curl -sS -o pdf-parser.py \
  https://raw.githubusercontent.com/DidierStevens/DidierStevensSuite/master/pdf-parser.py   # free
sha256sum pdf-parser.py
# observed: a9fa2faa25e88ab0293543d14aa168ff21fc9fd25a0a8ad657b0dad3171214ac  pdf-parser.py
# (upstream "master" moves; if yours differs, record yours)
```

**Why the three probes work.**

- An incremental update only *appends*. Revision 1's bytes are untouched, and its own xref and `startxref` still point correctly inside the prefix. Cutting the file right after an earlier `%%EOF` therefore yields a valid older PDF.
- A reader decides what to draw by executing the page's *content stream* (drawing operators). Extraction tools read the same stream's strings without caring about colour.
- Attachments and scripts are ordinary objects that readers act on. A tool can read them as bytes without acting on them.

```mermaid
flowchart LR
  subgraph R1["Revision 1 (bytes 0-685)"]
    direction LR
    B1["objects 1-5<br/>page text incl. DRAFT line"] --> X1["xref table @503"] --> E1["EOF marker @680"]
  end
  subgraph R2["Revision 2 (bytes 686-1482, appended)"]
    direction LR
    B2["objects 1, 4, 6, 7, 8<br/>new page text, attachment, JS"] --> X2["xref table @1301"] --> E2["EOF marker @1477"]
  end
  E1 -->|"file continues"| B2
  S["reader starts at last startxref = 1301"] --> X2
  X2 -. "/Prev 503" .-> X1
  CUT["truncate after byte 686"] -.-> E1
```

**Build the fixture.** The script hand-writes every byte with no PDF library, so each offset is auditable.

```python
#!/usr/bin/env python3
# make_sample.py -> practice.pdf
import zlib
out = bytearray(); offs = {}
def obj(n, body):
    offs[n] = len(out); out.extend(f"{n} 0 obj\n".encode() + body + b"\nendobj\n")
def stream(d, raw):
    return b"<< " + d + b" /Length " + str(len(raw)).encode() + b" >>\nstream\n" + raw + b"\nendstream"
out.extend(b"%PDF-1.4\n")
obj(1, b"<< /Type /Catalog /Pages 2 0 R >>")
obj(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
obj(3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>")
c1 = b"BT /F1 18 Tf 72 700 Td (Public notice: office closed Friday.) Tj ET\nBT /F1 12 Tf 72 650 Td (DRAFT - admin pw: flag{rev1_deleted_text}) Tj ET"
obj(4, stream(b"", c1))
obj(5, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
xref1 = len(out)
rows = [b"0000000000 65535 f \n"] + [f"{offs[i]:010d} 00000 n \n".encode() for i in range(1, 6)]
out.extend(b"xref\n0 6\n" + b"".join(rows))
out.extend(b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n" + str(xref1).encode() + b"\n%%EOF\n")
# ---- Revision 2: incremental update ----
o2 = {}
def obj2(n, body):
    o2[n] = len(out); out.extend(f"{n} 0 obj\n".encode() + body + b"\nendobj\n")
obj2(1, b"<< /Type /Catalog /Pages 2 0 R /OpenAction 8 0 R /Names << /EmbeddedFiles << /Names [(note.txt) 6 0 R] >> >> >>")
c2 = (b"0 g BT /F1 18 Tf 72 700 Td (Public notice: office closed Friday.) Tj ET\n"
      b"1 g BT /F1 12 Tf 72 650 Td (flag{white_on_white_text}) Tj ET")
obj2(4, stream(b"", c2))
obj2(6, b"<< /Type /Filespec /F (note.txt) /UF (note.txt) /EF << /F 7 0 R >> >>")
emb = zlib.compress(b"attachment says: flag{embedded_stream}\n")
obj2(7, stream(b"/Type /EmbeddedFile /Filter /FlateDecode", emb))
obj2(8, b"<< /S /JavaScript /JS (app.alert\\(\"static inspection only\"\\);) >>")
xref2 = len(out)
out.extend(b"xref\n1 1\n" + f"{o2[1]:010d} 00000 n \n".encode()
           + b"4 1\n" + f"{o2[4]:010d} 00000 n \n".encode()
           + b"6 3\n" + b"".join(f"{o2[i]:010d} 00000 n \n".encode() for i in (6, 7, 8)))
out.extend(b"trailer\n<< /Size 9 /Root 1 0 R /Prev " + str(xref1).encode() + b" >>\nstartxref\n" + str(xref2).encode() + b"\n%%EOF\n")
open("practice.pdf", "wb").write(out)
```

#### Step 0: Fingerprint the evidence (seconds)

**Trigger:** you were handed a file. **Why:** the hash is the before/after baseline, and `file` confirms the type.

```bash
$ sha256sum practice.pdf
fe3029dda8f176b67f1fa793bccab1bb4fcb1e0aeba9e6feb4c17b32e6b6d64a  practice.pdf
$ file practice.pdf
practice.pdf: PDF document, version 1.4, 1 page(s)
```

Only the attachment stream is compressed. [Inference] A different zlib build could produce different bytes there and so a different hash. If yours differs, compare the later outputs instead.

#### Step 1: Count `%%EOF` markers (seconds)

**Trigger:** the file is a PDF.  
**Why first:** it costs one second, and the answer decides whether an older revision can exist.  
**Rejected:** running `pdftotext` first. It shows only the newest revision and cannot tell you whether any history exists.

```bash
$ grep -a -b -o '%%EOF' practice.pdf       # -a binary as text, -b byte offset, -o matched part only
680:%%EOF
1477:%%EOF
$ grep -a -n -A1 startxref practice.pdf
31:startxref
32-503
--
67:startxref
68-1301
```

Two markers, so there are two revisions. The `startxref` values (503 and 1301) are the byte offsets of each xref table. [Inference] Linearized ("fast web view") PDFs also contain two markers, so a count of 2 is a lead, not proof. `qpdf --check` reports linearization. Here it printed `File is not linearized`.

#### Step 2: Keyword triage with pdf-parser (seconds)

**Trigger:** you need to know whether any active or attached content exists before spending minutes on rendering.  
**Why:** `-a` prints counts and object numbers for object types and for risky keywords.  
**Rejected:** opening the file in a desktop reader. A reader acts on `/OpenAction`, which means executing code.

```bash
$ python3 pdf-parser.py -a practice.pdf
Comment: 3
XREF: 2
Trailer: 2
StartXref: 2
Indirect object: 10
Indirect objects with a stream: 4, 4, 7
  3: 4, 4, 8
 /Catalog 2: 1, 1
 /EmbeddedFile 1: 7
 /Filespec 1: 6
 /Font 1: 5
 /Page 1: 3
 /Pages 1: 2
Search keywords:
 /JS 1: 8
 /JavaScript 1: 8
 /OpenAction 1: 1
 /EmbeddedFile 1: 7
```

Three things stand out: an embedded file (object 7), JavaScript (object 8), and an `/OpenAction` (object 1). Objects 1 and 4 each appear **twice**. [Inference] The unlabeled `3: 4, 4, 8` row counts objects that have no `/Type` key.

#### Step 3: Truncate at each `%%EOF` and validate by re-parse

**Trigger:** two markers, so there are two revisions.  
**Why:** this is a carve by offset, as in ch02.it04. Cut at `marker offset + 6` (five marker characters plus one newline).  
**Rejected:** judging a revision by its signature. The marker bytes can occur inside compressed data, so you validate with a parser.

```bash
$ for end in $(grep -a -b -o '%%EOF' practice.pdf | cut -d: -f1); do
    n=$((end+6)); head -c $n practice.pdf > rev_$n.pdf; echo "rev_$n.pdf bytes=$n"; done
rev_686.pdf bytes=686
rev_1483.pdf bytes=1483
$ qpdf --check rev_686.pdf     # verdict line shown; qpdf prints a few more lines
No syntax or stream encoding errors found; the file may still contain
```

`rev_1483.pdf` gave the same verdict. Check the bytes after each marker in a hexdump first: a CRLF file needs a different `+N`. Revision 2 is the whole file, so `rev_1483.pdf` is `practice.pdf` itself.

#### Step 4: Extract text from each revision, then diff

**Why diff the bytes:** with an incremental update, the diff *is* the appended bytes. `cmp` proves the prefix is unchanged.

```bash
$ pdftotext -layout rev_686.pdf -
Public notice: office closed Friday.

DRAFT - admin pw: flag{rev1_deleted_text}
$ pdftotext -layout rev_1483.pdf -
Public notice: office closed Friday.

flag{white_on_white_text}
$ cmp -n 686 rev_686.pdf practice.pdf; echo "cmp exit=$?"
cmp exit=0
$ tail -c +687 practice.pdf | grep -a -v -P '^\x78'   # drops the compressed stream line; trimmed below
1 0 obj
<< /Type /Catalog /Pages 2 0 R /OpenAction 8 0 R /Names << /EmbeddedFiles << /Names [(note.txt) 6 0 R] >> >> >>
endobj
4 0 obj
<<  /Length 132 >>
stream
0 g BT /F1 18 Tf 72 700 Td (Public notice: office closed Friday.) Tj ET
1 g BT /F1 12 Tf 72 650 Td (flag{white_on_white_text}) Tj ET
endstream
endobj
6 0 obj
<< /Type /Filespec /F (note.txt) /UF (note.txt) /EF << /F 7 0 R >> >>
endobj
7 0 obj
<< /Type /EmbeddedFile /Filter /FlateDecode /Length 47 >>
stream
endstream
endobj
8 0 obj
<< /S /JavaScript /JS (app.alert\("static inspection only"\);) >>
endobj
[xref subsections omitted]
trailer
<< /Size 9 /Root 1 0 R /Prev 503 >>
startxref
1301
%%EOF
```

**Wrong hypothesis killed:** "deleted objects are gone from the file."

- Revision 2 replaced object 4 and dropped the DRAFT line.
- Revision 1 still holds that line, and `rev_686.pdf` recovers `flag{rev1_deleted_text}`.
- `pdf-parser.py -o 4 practice.pdf` lists object 4 twice, with `/Length 140` and `/Length 132`.

#### Step 5: Extracted text vs rendered text

**Trigger:** the decoded content stream of revision 2 contains `1 g`. `g` sets the fill colour to a grey level, `1` is white, and the page has no coloured background. `BT`/`ET` open and close a text block, and `Tj` shows a string.  
**Why:** extraction does not look at colour, so the stored line exists but may paint nothing visible.  
**Rejected:** trusting OCR alone. OCR is a proxy for a human eye, and a miss is not proof of invisibility.

```bash
$ qpdf --show-object=4 --filtered-stream-data rev_1483.pdf
0 g BT /F1 18 Tf 72 700 Td (Public notice: office closed Friday.) Tj ET
1 g BT /F1 12 Tf 72 650 Td (flag{white_on_white_text}) Tj ET
$ pdftoppm -r 150 -png -singlefile rev_1483.pdf render_rev2
$ tesseract render_rev2.png - 2>/dev/null
Public notice: office closed Friday.
```

**Wrong hypothesis killed:** "`pdftotext` output equals what the reader sees." Extraction returned two lines and the render holds one.

**Arbiter:** blank the suspect string with a same-length edit, so the xref offsets stay valid, then render again and compare hashes.

```python
d = open("rev_1483.pdf","rb").read()
needle = b"(flag{white_on_white_text})"
assert d.count(needle) == 1
open("no_hidden.pdf","wb").write(d.replace(needle, b"(" + b" "*(len(needle)-2) + b")"))
```

```bash
$ pdftoppm -r 150 -png -singlefile no_hidden.pdf render_nohidden
$ sha256sum render_rev2.png render_nohidden.png
b48a8d5267a6bbda2f0cca19cad91d5d0d36343e8388b5102e059811151cb253  render_rev2.png
b48a8d5267a6bbda2f0cca19cad91d5d0d36343e8388b5102e059811151cb253  render_nohidden.png
```

The renders are identical, so the hidden string contributes zero pixels.

#### Step 6: Attachments and JavaScript, read statically

**Trigger:** Step 2 listed `/EmbeddedFile`, `/JS` and `/OpenAction`.  
**Why two tools:** `qpdf` follows the catalog's attachment list. `pdf-parser` matches keywords in object bodies wherever they sit.  
**Rejected:** a GUI reader. It would fire the `/OpenAction` script.

```bash
$ qpdf --list-attachments practice.pdf
note.txt -> 7,0
$ qpdf --show-attachment=note.txt practice.pdf     # writes bytes to stdout; runs nothing
attachment says: flag{embedded_stream}
$ python3 pdf-parser.py --search javascript practice.pdf
obj 8 0
 Type: 
 Referencing: 

  <<
    /S /JavaScript
    /JS '(app.alert\\("static inspection only"\\);)'
  >>
$ python3 pdf-parser.py -o 7 -f -d /tmp/emb.bin practice.pdf >/dev/null; sha256sum /tmp/emb.bin
a91aec560d4c53e0304d9fbcadf15ed079bae39c0ff06d6cb264b403d8e2ad9c  /tmp/emb.bin
```

Dumping object 7 gave the same text as `qpdf --show-attachment`. `pdf-parser.py -a` was the only tool run on the evidence apart from `qpdf`, `pdftotext`, `pdftoppm` and `cmp`, and `sha256sum practice.pdf` after the whole sweep matched the Step 0 value.

#### Step 7: Ledger and stop check

| Claim | Supporting artifact | Falsifying artifact |
| --- | --- | --- |
| Revision 1 holds text absent from the final file | `rev_686.pdf` extraction contains the DRAFT line, and `-o 4` lists two object-4 versions | The two revisions' decoded object 4 would be identical |
| Revision 2 holds text that is drawn invisibly | Content stream shows `1 g`, and render hashes are identical with and without the string | The hashes would differ |
| An attachment carries a payload | `qpdf --show-attachment=note.txt` prints `flag{embedded_stream}` | Empty attachment list and no `/EmbeddedFile` keyword |

The stop rule did not fire, because all three probes found something. Had they not, your coverage ledger would read "revisions, text-vs-render, attachments/JS: probed, empty", and that is a null result bounded by those three probes.

---

### Faded Example

Look back at the Step 2 output (`pdf-parser.py -a practice.pdf`).

**Step A (given).** `Indirect object: 10` counts each object every time it appears in the file.

> [!question] Step B (you fill it in)  
> The highest object number anywhere in the file is 8, yet the count is 10. Explain the gap, and name the object numbers that appear twice.

> [!check]- Answer & Why  
> Revision 1 holds objects 1 to 5 and revision 2 holds objects 1, 4, 6, 7 and 8, which makes 10 appearances of 8 distinct numbers. Objects 1 and 4 are the repeats, matching `/Catalog 2: 1, 1` and the stream list `4, 4, 7`. Two copies of the same object number means an older generation was superseded, not erased. That is the evidence against "deleted objects are gone". The first listed copy of object 4 is the older one, with `/Length 140` against 132 in the appended revision.

> [!question] Step C (you fill it in)  
> Which keyword lines in the stats mean "do not open this in a GUI reader", and which command reads each item statically?

> [!check]- Answer & Why  
> `/OpenAction` (object 1) and `/JS` or `/JavaScript` (object 8) mean a reader could execute code on open. Read them with `python3 pdf-parser.py --search javascript practice.pdf`, or with `qpdf --show-object=8` (an alternative; not run in this unit). `/EmbeddedFile` (object 7) is data, not code: use `qpdf --list-attachments` and `qpdf --show-attachment=NAME`, or `pdf-parser.py -o 7 -f -d FILE`. Static tools read bytes and never run an action.

> [!question] Step D (you fill it in)  
> Suppose a different PDF has only one `%%EOF`, none of these keyword lines, and extracted text that matches OCR of its render. State your stop decision and the ledger entry you write.

> [!check]- Answer & Why  
> Stop and re-triage: no revisions, no active or attached content, and no extract-versus-render gap means the three probes are exhausted. Ledger: "revisions, text-vs-render, attachments/JS: probed, empty." That bounds the null result to those probes. It does not say the file is clean, and the next move is a different class of probe from your earlier triage.

---

### Boundary Conditions & Failure Modes

- **One `%%EOF` does not mean no history.** A tool that rewrites the whole file ("Save as", optimisers) typically writes one fresh body and drops unreferenced objects. Check `qpdf --check` and the object counts too. [Inference] I did not run a rewrite in this unit.
- **False `%%EOF` hits.** The marker bytes can occur inside compressed data or inside an attached PDF. If `qpdf --check` rejects a truncated file, treat the hit as a false positive.
- **Compressed xref streams.** Modern PDFs may store the xref as a stream. The truncation idea is the same, but this fixture uses classic xref tables. [Unverified] for xref-stream files.
- **Other ways to hide text.** Not exercised here: text render mode 3 (`3 Tr`), off-page text, text covered by a shape, and optional-content layers. The hash test arbitrates all of them.
- **Invisible does not mean planted.** Searchable scans commonly store OCR text invisibly. Judge by context.
- **Attachment reachability.** [Inference] `qpdf --list-attachments` follows the catalog's list, so an unreferenced `/EmbeddedFile` object might not appear. `pdf-parser -a` counts it anyway, so run both.
- **Time.** Past 25 minutes, stop, log coverage, and re-triage.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> From a blank terminal, generate `practice.pdf`, record its hash, and run the sweep in the fixed order. Write your three-row ledger with the artifact behind each row, and state whether the stop rule fires.

> [!check]- Answer & Why  
> Expected results:
>
> - `%%EOF` at 680 and 1477.
> - `rev_686.pdf` text contains `flag{rev1_deleted_text}`.
> - Revision 2's content stream shows `1 g`; the render hash is identical with the string blanked; `pdftotext` returns `flag{white_on_white_text}`.
> - `qpdf --show-attachment=note.txt` prints `flag{embedded_stream}`, and object 8 is a JavaScript action you read but did not run.
> - The final `sha256sum` equals the first.
>
> The stop rule does not fire, because each probe produced a hit. If your order differed, justify it by cost and yield: the cheap counts come before the render comparison because they change what you do next.

> [!question] Novel case  
> Suppose the generator stored the hidden line with `3 Tr` (text render mode 3, invisible) instead of `1 g`. Predict:
>
> - what `pdftotext` returns;
> - what the render-hash test shows;
> - which artifact becomes your trigger;
> - what benign explanation you must rule out.

> [!check]- Answer & Why  
> I did not run this variant. These predictions rest on how the format works. `pdftotext` should still return the string, because mode 3 only suppresses painting. The render-hash test should still show identical renders with and without the string. Your trigger is `3 Tr` in the decoded content stream instead of `1 g`. The benign explanation to rule out is an OCR text layer from a scanned document. If the page is otherwise an image of text, the invisible layer is expected, not planted.

---

### Retention Anchors

**Decision triggers**

- Two or more `%%EOF` markers: truncate at `offset + 6` and diff the revisions.
- Extracted text differs from OCR of the render: read the content stream for `1 g` or `3 Tr`, and use the render-hash test as arbiter.
- `/EmbeddedFile`, `/JS` or `/OpenAction` in the stats: use `qpdf` and `pdf-parser`, never a GUI reader.

**Invariants**

- An incremental update appends only, so the revision-1 prefix is byte-identical (`cmp -n 686` returned exit 0).
- "Deleted" in a PDF means unreferenced, not erased.
- Hash the evidence before and after, and compare.

**Error traps**

- `pdftotext` output is not what the reader sees.
- A signature hit is not a valid revision; validate with `qpdf --check`.
- A null result is bounded by the probes you actually ran, so log the coverage.
