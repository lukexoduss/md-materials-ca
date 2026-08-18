## Metadata Forensics for Provenance

### Overview and Triage Priority

Metadata forensics for provenance covers extracting and interpreting embedded data — EXIF, document properties, PDF metadata, file system timestamps — to establish where a file came from, when it was created or modified, what device/software produced it, and whether it has been altered since. In CTF OSINT and Forensics categories, this is often the fastest path to a flag when the file's visible content alone doesn't answer the challenge, and it frequently corroborates or contradicts other investigative leads.

**Key Points**
- Always extract full metadata before any other analysis — it's fast, non-destructive, and sometimes contains the flag directly.
- Different file types carry metadata in different structures (EXIF for images, XMP for Adobe products, document properties for Office/PDF) — use the format-appropriate tool rather than a generic hex viewer first.
- Metadata can be deliberately falsified as a misdirection in CTF design — corroborate with a second independent signal before treating any single metadata field as ground truth.

---

### Artifact Identification — What to Extract and From What

**Ordered Investigative Questions**
1. What file type is this, and which metadata standard applies (EXIF/XMP for images, OLE/OOXML properties for Office docs, PDF Info dictionary/XMP for PDFs)?
2. Does the file contain GPS coordinates, device/software identifiers, or author/creator fields?
3. Do creation and modification timestamps align logically, or does a mismatch suggest editing/tampering?
4. Is there a thumbnail or embedded preview image that differs from the current visible content (common re-save artifact)?
5. Are there hidden custom metadata fields (XMP custom properties, Office custom document properties) beyond the standard set?

**Tool-and-Command Cheatsheet**

```bash
# Universal first pass - exiftool handles the widest range of formats
exiftool file.jpg
exiftool -a -u -g1 file.jpg    # all tags, grouped, including duplicates

# Extract GPS specifically
exiftool -gpslatitude -gpslongitude -gpsdatetime file.jpg

# Strip vs compare - check if thumbnail differs from main image (re-save detection)
exiftool -b -ThumbnailImage file.jpg > thumb.jpg
compare file.jpg thumb.jpg diff.png 2>/dev/null

# PDF metadata
exiftool file.pdf
pdfinfo file.pdf
python3 -c "from pypdf import PdfReader; print(PdfReader('file.pdf').metadata)"

# Office document metadata (docx/xlsx/pptx are zip containers)
unzip -p file.docx docProps/core.xml
unzip -p file.docx docProps/app.xml
exiftool file.docx
```

**Common Red Herrings**
- A "Software" or "Creator" tag showing a common, mainstream application name doesn't rule out manual tampering — that field is trivially rewritable and should be weighted lower than harder-to-fake structural evidence (thumbnail mismatches, embedded XML timestamps buried in a zip container).
- GPS coordinates that resolve to `0,0` or an obviously implausible location (middle of an ocean) usually indicate a stripped/corrupted field defaulting to zero, not an intentional clue — verify the coordinate is non-trivial before treating it as a lead.

---

### Decision Tree — Provenance Investigation Path

```mermaid
flowchart TD
    A[File acquired] --> B{File type identified?}
    B -- Image --> C[EXIF/XMP branch]
    B -- Document/PDF --> D[Document properties branch]
    B -- Unknown/generic --> E[Container/hex inspection branch]
    C --> F{GPS or device data present?}
    F -- Yes --> G[Cross-reference against other case artifacts]
    F -- No --> H{Thumbnail differs from main image?}
    H -- Yes --> I[Re-save/tamper detected - investigate original]
    H -- No --> J[Check XMP for editing history]
    D --> K{Author/creator fields populated?}
    K -- Yes --> L[Correlate with known suspects/entities]
    K -- No --> M[Check revision history and embedded comments]
    E --> N[Extract embedded strings, check file signature vs extension]
```

---

### EXIF/XMP Image Metadata Branch

#### Identification Signals
- JPEG, TIFF, or RAW image files with device, timestamp, and potentially GPS data embedded.

#### Ordered Investigative Questions
1. Does the `Make`/`Model` field identify a specific camera or phone model that narrows the source device?
2. Does `DateTimeOriginal` differ from `ModifyDate`, suggesting post-capture editing?
3. Does the XMP block contain editing software history (`XMP-xmp:CreatorTool`, `History` entries from Photoshop/Lightroom)?
4. Is there a `MakerNote` section with proprietary manufacturer data that standard tools might not fully parse?

**Tool-and-Command Cheatsheet**

```bash
# Full tag dump including XMP editing history
exiftool -xmp:all file.jpg

# Compare timestamps for tamper signal
exiftool -DateTimeOriginal -CreateDate -ModifyDate -FileModifyDate file.jpg

# MakerNote deep extraction (camera-specific proprietary data)
exiftool -MakerNotes:all file.jpg

# Serial number / unique device identifiers (useful for correlating multiple images to one device)
exiftool -SerialNumber -LensSerialNumber -InternalSerialNumber file.jpg
```

**Common Red Herrings**
- `FileModifyDate` reflects filesystem-level modification (often just when the file was downloaded/copied), not the actual photo edit history — always prioritize `DateTimeOriginal`/`CreateDate` (from the camera) and XMP history over filesystem timestamps for provenance questions.

---

### Document/PDF Properties Branch

#### Identification Signals
- Office documents (docx/xlsx/pptx as zip containers) or PDFs with Info dictionary and/or XMP metadata streams.

#### Ordered Investigative Questions
1. Does `docProps/core.xml` (Office) or the PDF Info dictionary reveal an author name, organization, or template source?
2. Does `docProps/app.xml` reveal the application/version used, and does that align with the claimed document origin?
3. For PDFs, does the XMP metadata stream contain a different creation tool than the Info dictionary (sign of conversion/re-export)?
4. Are there tracked changes, comments, or revision markers still embedded even if not visibly displayed?

**Tool-and-Command Cheatsheet**

```bash
# Office document - unzip and inspect core properties
unzip -p file.docx docProps/core.xml | xmllint --format -
unzip -p file.docx docProps/app.xml | xmllint --format -

# Check for retained tracked-changes/comments in the raw XML
unzip -p file.docx word/document.xml | grep -o 'w:ins\|w:del\|w:comment'

# PDF - compare Info dictionary vs XMP stream for inconsistency
exiftool -PDF:all file.pdf
pdfinfo -meta file.pdf

# Extract embedded PDF attachments/objects
pdfdetach -list file.pdf
pdfdetach -saveall file.pdf
```

**Common Red Herrings**
- A document showing "no tracked changes" in the visible UI can still contain revision data in the raw XML if changes were only "accepted" rather than the document being fully sanitized — always check raw XML, not just what a viewer application displays by default.

---

### Container/Hex Inspection Branch (Unknown or Ambiguous File Type)

#### Identification Signals
- File extension doesn't clearly match expected content, or the file resists standard metadata tools.

#### Ordered Investigative Questions
1. Does the file's magic byte signature match its extension, or has it been renamed/disguised?
2. Are there embedded strings revealing tool fingerprints, paths, or usernames from the creating system?
3. Is the file actually a container format (zip-based) that standard EXIF-style tools won't fully parse?

**Tool-and-Command Cheatsheet**

```bash
# Magic byte / true file type check
file file.unknown
xxd file.unknown | head -5

# String extraction for embedded paths, usernames, tool fingerprints
strings -n 8 file.unknown | grep -i "C:\\\\Users\|/home/\|/Users/"

# Zip-based container check regardless of extension
unzip -l file.unknown 2>/dev/null
7z l file.unknown
```

**Common Red Herrings**
- A file extension mismatch (e.g., a PNG signature inside a `.docx`-named file) is sometimes just careless renaming during challenge packaging, not a deliberate steganographic hint — confirm the file behaves meaningfully as its true type before assuming intentional obfuscation.

---

### Getting Unstuck — Pivot Checklist

- [ ] Re-run `exiftool` with `-a -u -g1` to surface duplicate and unknown tags that default output may suppress.
- [ ] Check for a second, embedded file (thumbnail, attachment, or appended data) using binwalk in addition to metadata tools — provenance clues sometimes live in an embedded object rather than the top-level metadata block.
- [ ] Cross-correlate device serial numbers or unique identifiers across multiple challenge files if more than one is provided — they may originate from the same device.
- [ ] If metadata appears fully stripped, check filesystem-level timestamps and file ordering within an archive/disk image for indirect provenance signals.
- [ ] Verify any suspicious metadata field against a second independent source (a different file from the same claimed origin, or public information about the claimed device/software) before treating it as confirmed.
- [ ] If document metadata seems deliberately sanitized, check for leftover data in `.tmp`/autosave/backup files if a broader filesystem or archive is available.

---

### Related Topics
- OSINT — Image Geolocation from Visual Clues
- OSINT — Reverse Image Search Strategy
- Forensics — Metadata Extraction and Analysis
- Forensics — File Carving and Recovery
- Steganography — Polyglot Files and Embedded Data Detection