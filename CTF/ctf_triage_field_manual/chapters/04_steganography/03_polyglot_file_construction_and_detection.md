## Polyglot File Construction and Detection

### Overview

A polyglot file is a single file that is simultaneously valid under two or more different format specifications — for example, a file that renders as a valid JPEG when opened by an image viewer but also parses as a valid ZIP archive when opened by an archive tool, or a PDF that is also a valid PHP script. Polyglots exploit the fact that most file formats only validate specific regions (a header signature, particular offsets, a trailer marker) and are often tolerant of extra bytes elsewhere, so two formats' required structures can coexist in one file if their "load-bearing" regions don't collide. In CTF, polyglots appear both as forensics/stego puzzles (find the second format hidden inside the first) and occasionally as web/exploitation vectors (upload filters that check magic bytes but not full content).

**Key Points**
- Polyglots exploit format tolerance for trailing/leading/interstitial bytes that a given parser ignores but another parser treats as meaningful
- Common pairings appear repeatedly in CTFs because they're structurally easy to combine: JPEG/ZIP, PNG/ZIP, GIF/JS, PDF/ZIP, PDF/PHP, ZIP/JAR (JAR already is ZIP)
- Detecting a polyglot is fundamentally different from detecting simple appended data — a polyglot's second format is often interleaved or structured to satisfy both parsers, not just concatenated at the end
- A single `file` command result is not proof of a file's only identity — `file` reports the first/primary match by signature priority, not an exhaustive list of every format the bytes could also satisfy

### File Identification and the Core Diagnostic Signal

**Key Points**
- The starting signal is almost always: `file` reports one type, but something about size, structure, or challenge framing suggests more is going on
- ZIP-based polyglots are especially common because ZIP's central directory is read from the *end* of the file backward, meaning ZIP data can be appended after another format's complete, valid content without breaking either parser
- Running multiple independent format-checking tools against the same file (not just `file`) surfaces disagreements that indicate a polyglot

**Tool-and-Command Cheatsheet**
```bash
file suspicious.jpg
binwalk suspicious.jpg               # scans for embedded signatures throughout the file, not just at offset 0
unzip -l suspicious.jpg              # test ZIP-ness regardless of extension/reported type
7z l suspicious.jpg                  # alternate archive tool, sometimes more permissive
python3 -c "
with open('suspicious.jpg','rb') as f:
    data = f.read()
print('ZIP EOCD marker present:', b'PK\x05\x06' in data)
print('ZIP local file header present:', b'PK\x03\x04' in data)
"
pdfid.py suspicious.pdf              # checks for embedded JS, ZIP markers, etc within a PDF
```

### Decision Tree

```mermaid
flowchart TD
    A[File identified by extension/context] --> B[Run 'file' command for primary type]
    B --> C[Run binwalk for embedded signatures anywhere in the file]
    C --> D{Second format's magic bytes found mid-file or at trailer?}
    D -->|No| E{File size unusually large for its apparent content?}
    E -->|Yes| F[Deep-scan with entropy analysis, unusual bloat may still be non-polyglot appended data]
    E -->|No| G[Likely not a polyglot - pivot to metadata/LSB/other stego]
    D -->|Yes, ZIP markers found| H[Test as archive directly - unzip/7z regardless of extension]
    D -->|Yes, other format markers found e.g. PDF/PHP/HTML| I[Extract candidate region and test independently]
    H --> J{Archive opens and contains files?}
    J -->|Yes| K[Extract contents, re-run file identification on each]
    J -->|No, corrupted| L[Check offset alignment - ZIP EOCD record may need byte-exact location]
    I --> M{Extracted region parses as valid second format?}
    M -->|Yes| K
    M -->|No| N[Try alternate split points - formats may overlap/interleave rather than concatenate cleanly]
    F --> O{Entropy spike or structured region found?}
    O -->|Yes| P[Treat as embedded file - go to File Carving]
    O -->|No| G
```

### Ordered Investigative Questions

1. **What does `file` report, and is the file size consistent with that report?** — a JPEG reported at a suspiciously large size relative to its visible resolution/quality is the classic first tell.
2. **Does `binwalk` find any other format's magic bytes anywhere in the file, not just at offset 0?** — polyglots by definition have a second valid header/structure somewhere in the byte stream.
3. **If a ZIP signature is found, does it appear at a valid position for ZIP parsing (i.e., can the End of Central Directory record be located correctly)?** — ZIP parsers read backward from the end, so the EOCD record's position relative to true EOF matters more than where the ZIP data starts.
4. **Does treating the file directly as the second format (ignoring the original extension entirely) succeed?** — `unzip file.jpg` often just works if it's a JPEG/ZIP polyglot, no extraction step needed first.
5. **Is the "second format" content actually the flag, or a pointer/tool that produces the flag when run/opened?** — extracted polyglot content can itself be another puzzle stage (a script, another image, an encoded blob) rather than the final answer.
6. **Was this file possibly constructed for a web upload-filter bypass context rather than pure forensics?** — if the challenge involves a file upload feature, the polyglot may be the *vector*, not just a stego puzzle; the goal shifts to getting the server to execute/interpret the hidden format.
7. **Do the two formats' structural requirements actually conflict, or does one comfortably nest in the other's tolerated space?** — understanding *why* the polyglot works (JPEG ignores data after its EOI marker; ZIP reads from the end; PDF allows content before `%PDF-` header in most parsers) tells you exactly where to look for the second payload.

### Common Polyglot Pairings and Why They Work

**JPEG + ZIP**
JPEG files end with an End-Of-Image marker (`FF D9`). Most JPEG decoders stop reading at this marker and ignore anything after it. ZIP archives, meanwhile, are located by scanning backward from the true end of the file for the End of Central Directory (EOCD) signature (`50 4B 05 06`). This means a complete, valid ZIP archive can be appended immediately after a JPEG's `FF D9` marker: image viewers see a normal photo, archive tools see a normal ZIP, and neither parser needs to know about the other's data.

**PNG + ZIP**
Similar principle: PNG files terminate with an `IEND` chunk. Data appended after `IEND` is ignored by conformant PNG decoders but doesn't prevent a ZIP parser from finding a valid EOCD record further along in the file.

**PDF + ZIP / PDF + PHP**
PDF parsers are notably tolerant of content before the `%PDF-` header and after the final `%%EOF` — some parsers even scan forward to find `%PDF-` anywhere in the first ~1024 bytes rather than requiring it at byte 0. This tolerance allows PHP code, ZIP data, or other content to sit alongside a valid PDF structure, which has historically been used to bypass upload filters that check for `%PDF-` presence without validating that it is the *entire* file.

**GIF + JS ("GIFAR"-style / script-polyglot)**
GIF's header and structure can be crafted so that specific byte sequences are simultaneously valid GIF comment/extension blocks and valid JavaScript syntax, producing a file that displays as an image and executes as a script depending on how it's loaded — a technique with real-world relevance to content-type confusion vulnerabilities, not just a forensics curiosity.

### Tool-and-Command Cheatsheet

**Broad-spectrum scanning**
```bash
binwalk -e suspicious_file           # scan AND auto-extract recognized embedded formats
binwalk --signature suspicious_file  # signature scan only, no extraction
foremost -i suspicious_file -o carved_output/   # carve based on headers/footers found anywhere
```

**Manual offset investigation**
```bash
xxd suspicious_file | grep -n "504b0304\|504b0506"   # locate ZIP local header / EOCD hex in xxd output
python3 -c "
with open('suspicious_file','rb') as f:
    data = f.read()
idx = data.find(b'PK\x03\x04')
print('ZIP local header found at offset:', idx)
print('File length:', len(data))
"
```

**Splitting and testing candidate regions**
```bash
dd if=suspicious_file of=part1.jpg bs=1 count=OFFSET
dd if=suspicious_file of=part2.zip bs=1 skip=OFFSET
file part1.jpg part2.zip
unzip -l part2.zip
```

**Building a polyglot (for understanding construction, which aids detection)**
```bash
cat image.jpg archive.zip > polyglot.jpg
file polyglot.jpg          # reports JPEG
unzip -l polyglot.jpg      # also works as ZIP
```

**PDF-specific**
```bash
pdfid.py suspicious.pdf
qpdf --check suspicious.pdf
strings suspicious.pdf | grep -i "PK\|<?php"
```

### Example

**Example**
A file `picture.png` is provided; `file` reports standard PNG, and it opens normally as an image with no visible anomaly.

```bash
binwalk picture.png
```

**Output**
```
DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------
0             0x0             PNG image, 800 x 600, 8-bit/color RGBA
41            0x29            Zlib compressed data
128754        0x1F672         End of PNG image data, IEND chunk
128762        0x1F67A         Zip archive data, at least v2.0 to extract, name: flag.txt
```

`binwalk` identifies a ZIP local file header immediately after the `IEND` chunk, at an offset the PNG decoder never reaches.

```bash
unzip picture.png
```

**Output**
```
Archive:  picture.png
warning [picture.png]:  128762 extra bytes at beginning or within zipfile
  (attempting to process anyway)
extracting: flag.txt
```

```bash
cat flag.txt
```

```
flag{tw0_f0rm4ts_0n3_f1l3}
```

### Detection Signal Flow Reference

The diagram below (svg_diagram) shows how the same byte stream is interpreted differently depending on which parser reads it and where each parser stops looking.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 260">
  <text x="10" y="20" font-family="monospace" font-size="14" fill="#222">Polyglot Byte Stream Interpretation (svg_diagram)</text>

  <g transform="translate(10,40)">
    <rect x="0" y="0" width="700" height="40" fill="#2b3a55" />
    <text x="10" y="25" font-family="monospace" font-size="11" fill="#fff">89 50 4E 47 ... [PNG IDAT chunks] ... 49 45 4E 44 (IEND)</text>
    <rect x="470" y="0" width="230" height="40" fill="#d94f4f" />
    <text x="480" y="25" font-family="monospace" font-size="11" fill="#fff">50 4B 03 04 ... [ZIP data] ... 50 4B 05 06</text>
  </g>

  <g transform="translate(10,100)">
    <line x1="0" y1="0" x2="470" y2="0" stroke="#2b3a55" stroke-width="3" />
    <text x="0" y="-8" font-family="monospace" font-size="11" fill="#2b3a55">PNG decoder reads →</text>
    <text x="0" y="18" font-family="monospace" font-size="10" fill="#333">Stops at IEND. Never sees ZIP bytes. Renders image normally.</text>
  </g>

  <g transform="translate(10,160)">
    <line x1="470" y1="0" x2="700" y2="0" stroke="#d94f4f" stroke-width="3" />
    <line x1="0" y1="0" x2="470" y2="0" stroke="#ccc" stroke-width="1" stroke-dasharray="4,4" />
    <text x="0" y="-8" font-family="monospace" font-size="11" fill="#d94f4f">ZIP parser reads from END of file backward →</text>
    <text x="0" y="18" font-family="monospace" font-size="10" fill="#333">Locates EOCD near true EOF, walks back to find local headers. Ignores leading PNG bytes as "extra data before zipfile."</text>
  </g>

  <g transform="translate(10,220)">
    <text x="0" y="0" font-family="monospace" font-size="10" fill="#333">Same file. Two parsers. Two different "start reading here" and "stop reading here" rules. Zero conflict.</text>
  </g>
</svg>

### Red Herrings and Misdiagnosis Traps

- **Trusting a single `file` output as the file's complete identity** — `file` reports based on signature priority at the start of the file; it will confidently and correctly report "PNG image data" even when a fully valid ZIP archive is appended, because it isn't designed to check exhaustively for every possible format.
- **Assuming unusually large file size always means simple appended junk/carving target rather than a structured second format** — the distinction matters because a polyglot's second format needs to be extracted *as that format* (unzipped, parsed as PDF, etc.), not just cut out as a raw blob.
- **Giving up when a naive `unzip` throws a warning about extra bytes** — `unzip`'s "extra bytes at beginning" warning is expected and harmless for this exact construction; it will still successfully extract in most cases, so don't treat the warning itself as failure.
- **Assuming polyglots only involve images** — text-based formats (HTML/JS, PDF/PHP) are equally common, especially in web-exploitation-flavored challenges, and won't show up under image-focused tools; run format-appropriate scanners based on what `file` initially reports, not just image-carving tools by default.
- **Overlooking that the extracted second-format content might itself require further processing** — a polyglot's hidden ZIP might contain a password-protected file, another polyglot, or an encoded blob rather than a plaintext flag.

### Getting Unstuck Checklist

- `file` reports a single clean type and nothing looks obviously oversized → still run `binwalk` as a matter of routine; visual/size inspection alone under-detects well-constructed polyglots.
- `binwalk` finds a second signature but extraction fails or produces corrupted output → manually locate the exact offset with `xxd`/Python and use `dd` to split the file precisely, since automated extraction can miscalculate boundaries on nonstandard constructions.
- ZIP-in-image is found but `unzip` reports the archive as corrupt beyond the "extra bytes" warning → check whether the EOCD record's internal offset fields were written assuming no leading data, which can require patching the EOCD's relative offset field to extract correctly with tools like `zip -FF` (fix ZIP) as a repair pass.
- Second format signature found but doesn't correspond to any tool you'd expect (unusual/custom format) → treat it as a File Carving problem instead — extract the raw byte range and identify it fresh rather than assuming a known container format.
- Everything about the file looks single-format and clean even after binwalk → reconsider whether this is actually a stego (LSB/spectrogram) problem rather than a polyglot one; the categories are frequently conflated by solvers early in triage.
- Confirmed polyglot, extracted successfully, but the extracted content isn't the flag → treat the extracted file as a brand-new artifact and restart file identification from the top; polyglots are sometimes one stage in a multi-step chain.

### Related Topics

- **Forensics — File Carving and Signature Recovery** (the broader technique polyglots are a structured special case of)
- **Forensics — Archive Recovery** (handling the extracted ZIP once located, including password-protected variants)
- **Steganography — Image LSB and Bit Plane Analysis** (the alternate hiding technique to rule out when a polyglot check comes up empty)
- **Web Exploitation — Auth Bypass** (when a polyglot is used as an upload-filter bypass vector rather than a pure forensics artifact)
- **Forensics — Metadata Extraction and Analysis** (early-stage check that should precede polyglot-specific tooling)