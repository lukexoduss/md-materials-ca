## Metadata-Based Steganography

### Overview

Metadata-based steganography hides payload data directly within a file's metadata fields — EXIF tags, XMP blocks, PDF document properties, ID3 frames, Office document properties, or custom/nonstandard metadata containers — rather than within the file's primary content (pixels, samples, text body). This differs from simple metadata *extraction* (covered separately): here, the metadata itself is the deliberate carrier of an encoded or hidden payload, not just a field that happens to contain a plaintext flag. The payload may be stored as a directly readable string, an encoded/compressed blob inside a field, split across multiple fields, or hidden in nonstandard/custom metadata tags that standard viewers don't surface.

**Key Points**
- Distinguishes from basic metadata extraction by *intent and structure*: the payload here is deliberately encoded, split, or hidden in non-obvious tags rather than sitting as plaintext in an obvious field like Comment or Author
- Metadata containers vary enormously by format: EXIF (TIFF-based tag directory), XMP (embedded XML/RDF), IPTC (older photo metadata standard), ID3v1/ID3v2 (audio), custom PNG chunks, PDF Info dictionary and XMP streams, OLE/ZIP-based Office document properties
- A payload can be hidden in a field's raw bytes even when that field is not meant to hold arbitrary binary data — some tags accept binary blobs that standard viewers won't render meaningfully
- Nonstandard or vendor-specific/private tag namespaces are prime hiding spots because generic viewers skip or ignore unrecognized tags entirely

### File and Artifact Identification

**Key Points**
- Confirm format first — the metadata container structure available depends entirely on the underlying file format
- A default `exiftool` pass showing "nothing interesting" is not conclusive; the payload may be in a tag group excluded from default display, or encoded such that it doesn't look like readable text
- Comparing tag structure against a "clean" reference file of the same type/software can reveal added, duplicated, or oversized fields

**Tool-and-Command Cheatsheet**
```bash
exiftool -a -u -g1 -v3 file.ext        # maximum verbosity, all groups, unknown tags, binary info
exiftool -X file.ext                    # XML output — sometimes surfaces structure default view hides
exiftool -j file.ext                    # JSON, useful for programmatic diffing
identify -verbose file.png | grep -A5 "Raw profile\|Comment\|Text"
```

### Decision Tree

```mermaid
flowchart TD
    A[File type confirmed] --> B[Run exiftool full verbose dump -a -u -g1 -v3]
    B --> C{Any field contains obviously encoded-looking data - long base64-like string, hex blob, unusual length?}
    C -->|Yes| D[Attempt standard decodes: base64, hex, zlib/gzip]
    C -->|No obvious candidate| E{Any nonstandard/private/vendor tag groups present?}
    E -->|Yes| F[Inspect those tags specifically - often skipped by default view]
    E -->|No unusual tags| G{Compare tag count/structure vs a fresh reference file of same type}
    D --> H{Decode successful - readable output?}
    H -->|Yes| I[Extract and validate]
    H -->|No| J[Try alternate encodings or check if field data is itself another embedded file]
    F --> K{Nonstandard tag contains payload-like content?}
    K -->|Yes| D
    K -->|No| G
    G --> L{Structure differs meaningfully from reference?}
    L -->|Yes, extra/oversized fields present| M[Investigate the specific differing field in raw hex]
    L -->|No meaningful difference| N[Reconsider - may not be metadata-based, check other stego categories]
    M --> D
    J --> O{Field data matches another format's magic bytes?}
    O -->|Yes| P[Extract as embedded file, re-run file identification]
    O -->|No| N
    I --> Q[Submit]
```

### Ordered Investigative Questions

1. **Does a maximum-verbosity metadata dump reveal more than the default view?** — `exiftool -a -u -g1 -v3` surfaces duplicate tags, unknown/unrecognized tag IDs, and binary-flagged fields that default output silently omits.
2. **Is any field's content longer or structurally different than what that tag normally holds?** — a `UserComment` field holding 4KB of base64-looking text, or a `Copyright` field with hex-like content, is a strong signal regardless of whether it "looks like" a flag directly.
3. **Are there vendor-specific, private, or maker-note tag groups present that a generic viewer wouldn't render?** — many formats reserve namespace for proprietary extensions (EXIF MakerNotes, custom XMP namespaces) that standard tools display minimally or as raw hex by default.
4. **Does the encoded-looking content decode cleanly under common schemes** (Base64, hex, zlib/gzip, URL-encoding)? — try these before assuming a custom cipher is involved; simple encoding is far more common than custom cryptography in this category.
5. **Is the payload split across multiple fields** (e.g., part of the message in Author, part in Comment, part in a custom XMP field)? — CTF authors sometimes deliberately fragment payloads to require checking *every* field rather than just the obvious ones.
6. **Does the metadata structure itself (not just content) differ from a normal file of the same type/origin?** — an unusual number of tags, duplicate tag entries, or a tag appearing in an unexpected group can indicate deliberate construction/injection rather than organic camera/software output.
7. **If the format supports both a legacy and modern metadata system (e.g., PDF's Info dictionary vs XMP, or IPTC vs EXIF vs XMP for images), do they agree?** — a mismatch between two metadata systems describing the "same" file is rarely accidental in a CTF context.

### Tool-and-Command Cheatsheet

**Deep EXIF/XMP inspection**
```bash
exiftool -a -u -g1 -v3 file.jpg | less        # scroll through full verbose output
exiftool -MakerNotes:all file.jpg              # vendor-specific maker note tags specifically
exiftool -XMP-all:all file.jpg                 # all XMP namespace fields explicitly
exiftool -"*" file.jpg                         # wildcard, forces display of every tag exiftool recognizes
```

**Extracting and decoding suspicious field content**
```bash
exiftool -UserComment -b file.jpg > extracted_field.bin   # -b for raw binary output, no formatting
file extracted_field.bin
base64 -d extracted_field.bin > decoded.bin 2>/dev/null && file decoded.bin
xxd extracted_field.bin | head -5
python3 -c "
import zlib
data = open('extracted_field.bin','rb').read()
try:
    print(zlib.decompress(data))
except Exception as e:
    print('not zlib:', e)
"
```

**Comparing against a reference/baseline**
```bash
exiftool -a -u -g1 reference_clean.jpg > baseline.txt
exiftool -a -u -g1 suspicious.jpg > candidate.txt
diff baseline.txt candidate.txt
```

**PDF-specific deep metadata inspection**
```bash
exiftool -XMP:all -PDF:all document.pdf
pdf-parser.py --search Metadata document.pdf
python3 -c "
# pikepdf or PyPDF2 for programmatic Info dict + XMP inspection
import pikepdf
pdf = pikepdf.open('document.pdf')
print(pdf.docinfo)
print(pdf.open_metadata())
"
```

**Office document custom properties**
```bash
unzip -p document.docx docProps/custom.xml
unzip -p document.docx docProps/core.xml
unzip -p document.docx docProps/app.xml
```

### Example

**Example**
A JPEG's default `exiftool` output shows nothing unusual — standard camera fields, no obvious Comment content. A verbose pass is run:

```bash
exiftool -a -u -g1 -v3 photo.jpg | grep -A2 "MakerNotes\|Unknown"
```

**Output**
```
---- MakerNotes ----
[Unknown tag 0x9999, size 312 bytes]
    0000: 66 6c 61 67 7b 62 61 73 65 36 34 5f 68 69 64 64  flag{base64_hidd
    0010: 65 6e 5f 69 6e 5f 6d 34 6b 65 72 6e 30 74 33 7d  en_in_m4kern0t3}
```

The default `exiftool` view skips unrecognized MakerNotes tag IDs unless verbosity is explicitly raised, since maker notes are vendor-proprietary and `exiftool` doesn't have a definition for tag `0x9999` under the detected camera vendor's known tag table — but the raw bytes are still present and readable once the verbose hex dump is requested.

### Metadata Container Comparison Reference

The diagram below (svg_diagram) shows where standard vs hidden/nonstandard metadata typically sits across common containers, and why default-view tools miss the latter.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 300">
  <text x="10" y="20" font-family="monospace" font-size="14" fill="#222">Standard vs Nonstandard Metadata Visibility (svg_diagram)</text>

  <g transform="translate(10,40)">
    <rect x="0" y="0" width="700" height="60" fill="#3a5a80" rx="4" />
    <text x="10" y="20" font-family="monospace" font-size="12" fill="#fff">Standard Tag Groups (visible in default exiftool view)</text>
    <text x="10" y="40" font-family="monospace" font-size="10" fill="#dce6f0">EXIF:Make, EXIF:Model, EXIF:DateTime, IPTC:Caption, XMP:Creator, Comment, Author, Title</text>
  </g>

  <g transform="translate(10,115)">
    <rect x="0" y="0" width="700" height="80" fill="#8a3a3a" rx="4" />
    <text x="10" y="20" font-family="monospace" font-size="12" fill="#fff">Nonstandard / Vendor-Private / Unknown Tags (require -a -u -v3 or similar)</text>
    <text x="10" y="40" font-family="monospace" font-size="10" fill="#f0dcdc">MakerNotes:UnknownTag_0x9999, custom XMP namespace fields, private PNG chunks</text>
    <text x="10" y="58" font-family="monospace" font-size="10" fill="#f0dcdc">(binary/hex blobs, vendor-proprietary structure — silently skipped by default parsers)</text>
  </g>

  <g transform="translate(10,215)">
    <rect x="0" y="0" width="700" height="60" fill="#3a7050" rx="4" />
    <text x="10" y="20" font-family="monospace" font-size="12" fill="#fff">Legacy vs Modern System Disagreement</text>
    <text x="10" y="40" font-family="monospace" font-size="10" fill="#dcf0e6">PDF Info dict Author ≠ XMP dc:creator  |  IPTC caption ≠ EXIF UserComment — mismatch is a deliberate signal</text>
  </g>
</svg>

### Red Herrings and Misdiagnosis Traps

- **Trusting a default-verbosity `exiftool` scan as exhaustive** — as demonstrated above, unrecognized/vendor-specific tags are silently dropped from default output specifically because the tool has no definition for them, not because they're empty or unimportant.
- **Dismissing binary-looking field content as corruption or normal binary metadata (like an embedded ICC color profile or thumbnail)** — genuine binary metadata (color profiles, embedded previews) does exist normally in many files, so the skill is distinguishing expected binary fields (predictable size/structure, matches known profile formats) from unexpected ones (unusual size for the tag, doesn't match any known binary metadata standard).
- **Assuming encoded-looking content must be a custom cipher** — the overwhelming majority of metadata-hidden payloads use simple, standard encodings (Base64, hex, zlib) rather than novel cryptography; exhaust simple decodes before assuming otherwise.
- **Checking only the most "famous" tags (Comment, Author, Title, GPS) and stopping** — CTF authors are aware these are the first things checked and frequently deliberately avoid them in favor of less-obvious fields specifically to filter out solvers who only run a basic exiftool pass.
- **Overlooking that legacy and modern metadata systems can coexist and disagree** — a PDF's old-style Info dictionary and its XMP metadata stream are meant to describe the same document but are stored completely independently; tools/viewers that only check one system will miss content in the other.

### Getting Unstuck Checklist

- Default `exiftool` output looks clean → immediately escalate to `-a -u -g1 -v3` before concluding metadata isn't the vector; this single step catches the majority of "hidden in plain sight" metadata challenges.
- Verbose output is enormous and hard to scan manually → pipe through `grep -iE "unknown|private|maker"` first, or diff against a known-clean reference file of the same origin/software to isolate what's actually different.
- A field contains a long string that doesn't decode as Base64/hex directly → check for URL-safe Base64 variant (`-`/`_` instead of `+`/`/`), missing padding (`=` characters), or a compression layer (zlib/gzip) applied before encoding.
- Found unusual binary content but unsure if it's a deliberate payload or normal embedded data (ICC profile, thumbnail) → extract it with `-b` and check its own magic bytes/`file` output; genuine embedded standard content will identify as exactly that (valid ICC profile, valid JPEG thumbnail), while a payload typically won't match any expected binary metadata format.
- Suspect payload is fragmented across multiple fields → extract every non-empty field to separate files and try concatenating candidates in different orders/combinations before assuming a single field must hold the complete answer.
- Nothing found even after exhaustive verbose inspection → step back and reconfirm file type/format assumptions; some containers (video, less common archive formats) have metadata systems `exiftool` covers only partially, and a format-specific tool may be required instead.

### Related Topics

- **Forensics — Metadata Extraction and Analysis** (the foundational skill this technique builds on and complicates)
- **Cryptography — Encoding Chains** (decoding the payload once extracted from its metadata container)
- **Steganography — Polyglot Files** (an alternative hiding location — file structure rather than metadata fields — worth checking if metadata proves clean)
- **Forensics — Archive Recovery** (Office document metadata specifically lives inside a ZIP container, bridging both topics)
- **OSINT — Metadata Forensics** (cross-file/cross-author correlation once individual-file metadata payloads are understood)