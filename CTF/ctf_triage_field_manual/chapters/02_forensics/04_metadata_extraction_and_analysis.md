## Metadata Extraction and Analysis

### Overview

Metadata is data about data — information embedded in a file's structure that describes its origin, authorship, editing history, geolocation, and internal properties, separate from the primary visible content. In CTF forensics, metadata is often the first and cheapest thing to check on any file, because it frequently contains the flag directly, a pointer to the next step, or a fact that redirects the entire triage path (wrong file type, hidden author name, embedded coordinates, a tool signature, a timestamp anomaly).

**Key Points**
- Metadata checks are near-zero-cost — always run them before deeper analysis (stego, carving, RE)
- Different file formats store metadata in structurally different ways (EXIF for images, XMP/Info dictionaries for PDFs, ID3 for audio, OLE/ZIP properties for Office docs)
- Metadata can be stripped, forged, or partially wiped — absence of expected fields is itself a signal
- Metadata often survives operations that don't touch the metadata block (recompression that preserves EXIF, format conversion tools that copy tags)

### File Identification Before Metadata Extraction

Before extracting metadata, confirm the actual file type — CTF challenge files frequently have misleading or missing extensions.

**Key Points**
- Magic bytes (file signature) are the first few bytes that identify true format regardless of extension
- `file` command reads magic bytes and reports a best-guess type
- A mismatch between extension and magic bytes is itself a strong signal — investigate why

**Tool-and-Command Cheatsheet**
```bash
file suspicious_file
file --mime-type suspicious_file
xxd suspicious_file | head -5
hexdump -C suspicious_file | head -5
```

Common magic byte signatures worth memorizing:

| Format | Hex Signature | ASCII |
|---|---|---|
| PNG | `89 50 4E 47` | `.PNG` |
| JPEG | `FF D8 FF` | — |
| GIF | `47 49 46 38` | `GIF8` |
| PDF | `25 50 44 46` | `%PDF` |
| ZIP/DOCX/XLSX/JAR | `50 4B 03 04` | `PK..` |
| ELF | `7F 45 4C 46` | `.ELF` |
| Windows PE | `4D 5A` | `MZ` |
| WAV | `52 49 46 46` | `RIFF` |
| MP3 (ID3) | `49 44 33` | `ID3` |
| GZIP | `1F 8B` | — |
| 7-Zip | `37 7A BC AF` | — |

### Decision Tree

```mermaid
flowchart TD
    A[File received] --> B{Run 'file' command}
    B --> C{Magic bytes match extension?}
    C -->|No| D[Note true type — treat extension as red herring]
    C -->|Yes| E[Proceed with expected type]
    D --> F{What is true type?}
    E --> F
    F -->|Image JPEG/PNG/TIFF| G[exiftool full dump]
    F -->|PDF| H[exiftool / pdfinfo / pdf-parser]
    F -->|Office ZIP-based| I[Unzip and inspect docProps XML]
    F -->|Audio MP3/WAV/FLAC| J[exiftool / ffprobe ID3 tags]
    F -->|Video MP4/MKV/AVI| K[exiftool / ffprobe / mediainfo]
    G --> L{Interesting fields found?}
    H --> L
    I --> L
    J --> L
    K --> L
    L -->|Comment/Author/GPS/Software field has flag-like string| M[Extract and submit]
    L -->|Fields look stripped or minimal| N[Suspect wiping — check raw hex around header/trailer]
    L -->|Fields look normal but nothing obvious| O[Check for appended data after EOF marker]
    N --> P[Compare against a freshly-created file of same type for baseline]
    O --> Q{Extra bytes found after EOF?}
    Q -->|Yes| R[Extract trailing data — treat as separate embedded file, go to carving]
    Q -->|No| S[Pivot to steganography or binwalk deep scan]
```

### Ordered Investigative Questions

1. **What does `file` actually report, and does it match the extension?** — mismatches are deliberate in most challenges.
2. **Does the format support a metadata block at all?** — raw binary formats (raw shellcode, custom formats) won't have EXIF/XMP; don't waste time.
3. **Does `exiftool -a -u -g1` reveal more than the default view?** — default `exiftool` output sometimes hides duplicate or unknown tags.
4. **Are there fields that look human-authored rather than tool-generated?** — Comment, Artist, Author, Title, Copyright, Software fields are common flag-drop locations.
5. **Are GPS/location tags present?** — if so, this may be an OSINT-style sub-puzzle (see OSINT — Image Geolocation).
6. **Is the metadata suspiciously empty or uniform?** — a file with zero EXIF tags when the format normally has dozens (e.g., a phone photo with no camera model) suggests intentional stripping, which is itself the clue to look elsewhere (appended data, steganography).
7. **Does the file's internal timestamp differ from filesystem timestamps?** — internal "created" vs external "modified" mismatches can hint at tampering or multi-stage puzzles.
8. **Is there a thumbnail or preview embedded that differs from the main image?** — JPEGs can carry an EXIF thumbnail that's a different image than the visible one.

### Tool-and-Command Cheatsheet

**General-purpose (works across many formats)**
```bash
exiftool file.ext                    # standard readable dump
exiftool -a -u -g1 file.ext          # all tags, unknown tags, grouped
exiftool -json file.ext              # machine-parseable output
exiftool -Comment file.ext           # extract a specific tag
exiftool -GPSLatitude -GPSLongitude file.ext
exiftool -ThumbnailImage -b file.ext > thumb.jpg   # extract embedded thumbnail
exiftool -all= output.ext            # strip all metadata (for comparison/testing)
```

**Images**
```bash
identify -verbose file.png           # ImageMagick, includes chunk-level PNG data
strings file.jpg | grep -i "flag\|CTF\|http"
pngcheck -v file.png                 # validates PNG chunk structure
```

**PDF**
```bash
exiftool document.pdf
pdfinfo document.pdf
pdf-parser.py document.pdf           # inspect objects/streams
qpdf --show-object=trailer document.pdf
strings document.pdf | grep -i "flag\|author"
```

**Office documents (docx/xlsx/pptx — ZIP-based)**
```bash
unzip -l document.docx
unzip document.docx -d extracted/
cat extracted/docProps/core.xml      # author, title, timestamps
cat extracted/docProps/app.xml       # application, company
grep -r "flag" extracted/
```

**Audio**
```bash
exiftool audio.mp3
ffprobe -show_format -show_streams audio.mp3
id3v2 -l audio.mp3
```

**Video**
```bash
exiftool video.mp4
ffprobe -v quiet -print_format json -show_format -show_streams video.mp4
mediainfo video.mp4
```

**Generic string/binary sweep (format-agnostic fallback)**
```bash
strings -n 8 file.ext | grep -iE "flag|ctf|key|pass"
binwalk file.ext
xxd file.ext | tail -20              # inspect trailer for appended data
```

### Example

**Example**
A JPEG named `photo.jpg` is provided.

```bash
file photo.jpg
# Output: photo.jpg: JPEG image data, JFIF standard 1.01

exiftool photo.jpg
```

**Output**
```
File Name           : photo.jpg
File Type           : JPEG
Image Width         : 1920
Image Height         : 1080
Make                : Canon
Model               : Canon EOS 80D
Software            : GIMP 2.10
Comment             : flag{m3t4d4t4_1s_n3v3r_r34lly_g0n3}
GPS Position        : 14 deg 35' 30.60" N, 121 deg 0' 13.20" E
```

The `Comment` field directly contains the flag. Note also that the presence of a `GPS Position` combined with a `Software: GIMP` tag is a secondary signal: the image was edited after capture, meaning other metadata could have been altered or partially scrubbed — worth a second pass with `-a -u -g1` to check for orphaned or duplicate tags GIMP's export process may have left behind.

### PNG-Specific Metadata (Chunk Structure)

PNG stores metadata differently from EXIF-based formats — via named chunks (`tEXt`, `zTXt`, `iTXt`) rather than a TIFF-style tag directory, so it deserves separate handling.

**Key Points**
- PNG chunk format: 4-byte length + 4-byte chunk type + data + 4-byte CRC
- `tEXt` = uncompressed text, `zTXt` = zlib-compressed text, `iTXt` = international (UTF-8) text
- Custom/private chunks (lowercase first letter of type) are ignored by renderers but not stripped — a classic CTF hiding spot
- `pngcheck -v` and `exiftool` will surface standard text chunks; custom chunk types may need manual byte-level parsing

**Tool-and-Command Cheatsheet**
```bash
pngcheck -v file.png                 # lists all chunks including nonstandard ones
exiftool -PNG:all file.png
python3 -c "
import struct
with open('file.png','rb') as f:
    data = f.read()
i = 8  # skip PNG signature
while i < len(data):
    length = struct.unpack('>I', data[i:i+4])[0]
    ctype = data[i+4:i+8].decode('ascii', errors='replace')
    print(ctype, length)
    i += 8 + length + 4
"
```

### PDF-Specific Considerations

**Key Points**
- PDFs carry both a legacy Info dictionary (Author, Title, Producer) and modern XMP metadata (XML-based) — check both, they can disagree
- Object streams can contain compressed content invisible to a plain `strings` pass — decompress with `pdf-parser.py` or `qpdf`
- Incremental updates (multiple `%%EOF` markers in one file) mean older, "deleted" revisions of the document may still be recoverable

**Getting Unstuck / Pivot Checklist**
- Multiple `%%EOF` in `strings` output → previous revisions exist, extract with `qpdf --qdf` or manual splitting at each EOF marker
- XMP and Info dictionary disagree on Author/date → treat as intentional clue, not error
- `pdf-parser.py --search /JavaScript` to check for embedded scripts that may construct or reveal a flag at render time

### Red Herrings and Misdiagnosis Traps

- **Camera/software default values** (e.g., `Software: Adobe Photoshop CC 2019`) are often just artifacts of how the challenge file was prepared, not clues — don't over-interpret every populated field as meaningful.
- **GPS coordinates pointing to null island (0,0) or the challenge author's default test location** — a common false lead; verify the coordinates resolve to something plausible before spending time on OSINT.
- **Assuming stripped metadata means "nothing here"** — stripped EXIF is frequently the setup for a steganography or file-carving challenge layered on top, not evidence the file is clean.
- **Chasing filesystem timestamps** (`ls -la`, `stat`) as if they were forensic gold — these are usually destroyed by the file transfer/archive process (zip, scp, upload) and rarely reflect original creation time. Internal (embedded) timestamps are far more reliable.
- **Ignoring thumbnail mismatches** — a JPEG's embedded EXIF thumbnail showing different content than the full-size image is a classic "the real image was swapped, the metadata wasn't" trap.

### Getting Unstuck Checklist

- Ran `exiftool` with default flags and found nothing → rerun with `-a -u -g1` to reveal duplicate/unknown/hidden tag groups.
- Metadata fields look empty/default → don't stop here; check for appended data past EOF (`binwalk`, `xxd | tail`) and pivot to Steganography — Image LSB or File Carving.
- Metadata present but nothing flag-shaped → try each field through `base64 -d`, `xxd -r -p`, or a Caesar/ROT13 sweep; embedded strings are sometimes encoded, not plaintext.
- File type from `exiftool`/`file` disagrees with what the challenge name implies → re-run full magic byte identification; the entire triage category may be wrong.
- PDF specifically stalls → check for incremental update revisions and embedded JavaScript objects before giving up.
- Office doc stalls → don't just check `docProps`; grep the entire unzipped tree, including `word/document.xml`, `customXml/`, and any embedded OLE objects — flags are sometimes buried in tracked-changes or comment XML rather than the properties files.

### Related Topics

- **Forensics — File Carving and Signature Recovery** (appended/embedded data past EOF)
- **Forensics — Archive Recovery** (ZIP-based Office formats, nested archives)
- **Steganography — Image LSB** (when metadata is stripped but the image is still the vector)
- **OSINT — Image Geolocation** (when GPS/EXIF leads to a real-world location puzzle)
- **OSINT — Metadata Forensics** (cross-file author/device correlation across a challenge set)