## Metadata Extraction: exiftool, exiv2

### Underlying Concept

Most file formats reserve space for metadata — structured information about the file's content that is separate from the primary payload (pixel data, audio samples, document text). Metadata is typically stored as key-value pairs or tagged binary blocks embedded in or near the file header, following a format-specific specification.

Common metadata containers include:

- **EXIF** (Exchangeable Image File Format) — embedded in JPEG, TIFF, and some other image formats; originally designed for camera settings (GPS coordinates, timestamp, device model, exposure settings)
- **IPTC** (International Press Telecommunications Council) — used in photojournalism workflows for captions, keywords, copyright
- **XMP** (Extensible Metadata Platform) — an Adobe-created, XML-based metadata standard usable across many file types (images, PDFs, video)
- Format-specific metadata structures for PDFs (Document Info dictionary, XMP), Office documents (core.xml, app.xml inside the OOXML ZIP container), and audio/video containers (ID3 for MP3, embedded chunks in MP4/MKV)

These fields exist independently of the rendered content, meaning a viewer application typically ignores them when displaying the file — which is exactly why they are a common place to hide information in CTF challenges.

### What the Challenge Looks Like

- An image, PDF, or document file provided with no further context beyond "look closer" or "who took this photo?"
- A challenge hinting at a location, device, author name, or timestamp not visible in the rendered file
- A flag or partial flag embedded directly in a metadata field (Comment, Description, Copyright, custom XMP field)
- GPS coordinates embedded in an image pointing to a real-world OSINT target

### How to Recognize It

Signal words: "photo," "where was this taken," "who made this," "hidden info," "camera," "author," "properties." Any media or document file in a forensics or OSINT category should have its metadata checked early, since extraction is fast and low-cost compared to deeper binary analysis.

### Tool 1: `exiftool`

`exiftool` is a widely used command-line utility supporting metadata read/write across a very large range of file formats. [Unverified] — I cannot verify the exact current number of supported formats or the current version's full feature set without checking official documentation; treat any specific format-count claim as unconfirmed.

```bash
exiftool image.jpg
```

- No flags: dumps all readable metadata tags found in the file as a human-labeled key-value list.

```bash
exiftool -a -G1 -s image.jpg
```

- `-a` — allow duplicate tag names to all be shown (by default, exiftool may suppress duplicates from different metadata groups)
- `-G1` — display group names (e.g., `[EXIF]`, `[XMP]`, `[IPTC]`) alongside each tag, useful for distinguishing which metadata standard a field belongs to
- `-s` — show tag names in their short, unformatted internal form rather than the descriptive spaced-out label, which is useful when scripting against specific tag names

```bash
exiftool -GPSLatitude -GPSLongitude image.jpg
```

- Requests only specific named tags, filtering out unrelated output. Useful once you know which field you're targeting.

```bash
exiftool -json image.jpg
```

- `-json` — outputs metadata as a JSON object instead of plain text, convenient for piping into scripts (e.g., `jq`) for automated parsing.

```bash
exiftool -r -ext jpg /path/to/dir
```

- `-r` — recursive: descend into subdirectories
- `-ext jpg` — restrict processing to files with the `.jpg` extension
- Useful when a challenge provides many files and you need to bulk-scan for a specific tag or pattern.

```bash
exiftool -all= image.jpg
```

- `-all=` — strips all removable metadata from the file (writes changes in place by default, creating a backup `_original` copy). This is the inverse operation: used when a challenge asks you to *sanitize* a file, or to confirm which fields are actually stripped versus which persist.

**Why it works at a low level:** `exiftool` contains format-specific parsers that know the exact byte offsets and structure of metadata blocks. For example, in JPEG, `exiftool` looks for `APP1` markers (`FF E1`) following the Start of Image marker (`FF D8`), then parses the EXIF TIFF-structured data inside that segment according to the TIFF tag directory format. It exposes a structured field even though a hex editor would just show raw bytes — but it fundamentally relies on the same underlying byte layout that a hex editor exposes without interpretation.

### Tool 2: `exiv2`

`exiv2` is another command-line metadata tool, focused primarily on EXIF, IPTC, and XMP for images, with additional support for reading/writing raw metadata. [Unverified] — I cannot verify exiv2's exact current supported-format list or version-specific flag behavior without checking official documentation.

```bash
exiv2 image.jpg
```

- No flags: prints a summary line of key image properties (dimensions, format, thumbnail presence).

```bash
exiv2 -pa image.jpg
```

- `-p` — specifies which metadata to print
- `a` — the "all" print mode, showing EXIF, IPTC, and XMP tags together
- Combined, `-pa` gives a comprehensive metadata dump similar in spirit to `exiftool`'s default output.

```bash
exiv2 -pt image.jpg
```

- `-pt` — prints only the "translated" human-readable EXIF tag values, omitting IPTC/XMP.

```bash
exiv2 -pc image.jpg
```

- `-pc` — prints the embedded thumbnail's Comment field, if present. Comment fields are a common place for CTF authors to place a hidden string since they are free-text and not typically shown to the user.

```bash
exiv2 rm image.jpg
```

- `rm` — a subcommand that deletes all metadata from the file, analogous to `exiftool -all=`.

```bash
exiv2 -eX- image.jpg > extracted.xmp
```

- `-e` — extract mode
- `X` — specifies the XMP data block as the target for extraction
- `-` — write to stdout, which is redirected via `>` into a file
- This pulls out the raw XMP XML block for direct inspection, useful when a challenge hides data inside a custom XMP namespace that a generic parser might not label clearly.

### Core Concepts to Check When Extracting Metadata

1. **Comment / Description / Copyright fields** — free-text fields not rendered by default viewers; the most common location for a directly embedded flag string.
2. **GPS tags** (`GPSLatitude`, `GPSLongitude`, `GPSAltitude`) — decimal degree or degrees-minutes-seconds coordinates that can be plotted directly for OSINT-style geolocation challenges.
3. **Timestamps** (`DateTimeOriginal`, `CreateDate`, `ModifyDate`) — can reveal timezone information, or discrepancies between metadata timestamp and challenge narrative that hint at file tampering.
4. **Software/Device tags** (`Make`, `Model`, `Software`) — can reveal what tool last modified a file, which is sometimes itself a clue (e.g., a specific editor name that references another part of the challenge).
5. **Embedded thumbnails** — JPEG EXIF can store a full separate thumbnail image; this thumbnail is a distinct embedded JPEG and can itself contain different (older, unedited) content or its own separate metadata, which is a classic "the thumbnail doesn't match the image" CTF trick.
6. **XMP custom namespaces** — since XMP is XML-based and extensible, a challenge author can define an entirely custom tag/namespace with arbitrary content, which generic tools will still display as an unrecognized but present field.

### Worked Example

A file `photo.jpg` is given with the description: "Find out who really took this."

```bash
exiftool photo.jpg
```

Illustrative output:

```
Make                            : Canon
Model                           : Canon EOS 80D
Software                        : GIMP 2.10
Comment                         : flag{m3t4d4t4_n3v3r_l13s}
GPS Latitude                    : 40 deg 41' 21.00" N
GPS Longitude                   : 74 deg 2' 40.00" W
```

- `Comment` directly contains a flag-formatted string — this is the most straightforward outcome and should always be checked first since it requires no further interpretation.
- `Software: GIMP 2.10` indicates the file was processed after the original capture, which [Inference] suggests the metadata itself (including the Comment field) may have been added or edited post-capture rather than being original camera data — this is a reasoned inference from the Software tag's presence, not a confirmed fact about challenge intent.
- The `GPS Latitude`/`GPS Longitude` values, if plotted, correspond to a real-world coordinate pair (in this illustrative case, approximating a point in New York City) — useful in OSINT-flavored forensics challenges asking for a location.

If no flag is visible in top-level EXIF, the next step is checking XMP and embedded thumbnails specifically:

```bash
exiftool -b -ThumbnailImage photo.jpg > thumb.jpg
```

- `-b` — output the tag's raw binary value rather than a text description
- `-ThumbnailImage` — targets the specific embedded thumbnail tag
- Redirecting to `thumb.jpg` produces a standalone image file that can then be opened or independently metadata-scanned, since it is a nested JPEG with its own potential EXIF block.

### [Inference] Practical Notes on Tool Reliability

Both tools are commonly reported in public CTF writeups as effective for standard EXIF/IPTC/XMP extraction. [Unverified] — I cannot confirm which tool has broader current format coverage or better handling of edge cases (corrupted metadata blocks, non-standard tag injection) without checking each tool's current documentation and changelog directly. Behavior may differ between versions, and a challenge specifically designed to break one parser's assumptions (malformed tag length fields, for example) may require falling back to manual hex inspection of the metadata segment rather than relying on either tool's structured output.

**Next Steps**

- `binwalk` for detecting embedded files beyond metadata (full file carving)
- Geolocation workflows using extracted GPS EXIF data combined with OSINT mapping tools
- PDF metadata specifics: Document Info dictionary vs. embedded XMP, and `pdfinfo`/`qpdf` inspection
- Office document metadata: inspecting `docProps/core.xml` and `app.xml` inside `.docx`/`.xlsx`/`.pptx` ZIP containers
- Steganography as a distinct technique from metadata (payload hidden in pixel/audio data itself, not in tag fields)
- Anti-forensics: how metadata stripping and timestamp spoofing can mislead investigation

> Correction note: no rule violation identified in this response — all uncertain claims above are explicitly labeled per the stated preferences.