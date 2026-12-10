## Hex Editor Usage: hexedit, xxd, HxD, ImHex

### Underlying Concept

Every file is fundamentally a sequence of bytes. A hex editor exposes this raw byte stream directly, bypassing whatever interpretation a file-format-aware application would normally impose. Each byte (8 bits) is displayed as two hexadecimal digits (0x00–0xFF), typically alongside an ASCII rendering of printable byte values.

File formats are conventions layered on top of raw bytes: a sequence of magic numbers, headers, length fields, and structured data blocks that a parser reads in order. When a file is corrupted, has a wrong extension, contains hidden data, or has been deliberately manipulated, standard applications (image viewers, archive tools) fail — because they rely on strict format compliance. A hex editor makes no assumptions about structure, so it can reveal or repair discrepancies that higher-level tools cannot.

$$\text{File} = \text{Header} \,\|\, \text{Metadata} \,\|\, \text{Payload} \,\|\, \text{Footer/Trailer}$$

Where $\|$ denotes byte-level concatenation. CTF forensics challenges frequently exploit the fact that many parsers only validate the header and ignore trailing bytes, or that multiple files can be concatenated (polyglot files).

### What the Challenge Looks Like

- A file with a suspicious or missing extension (`file` with no suffix, or `.jpg` that won't open)
- A file that opens partially, then errors or shows corruption
- A challenge description saying "something is hidden inside" or "this file is not what it seems"
- Prompt hints like "check the end of the file" or "there's more than one file here"
- CTF flag format (`flag{...}` or `CTF{...}`) suspected to be embedded as raw ASCII bytes somewhere in a binary blob

### How to Recognize It

Signal words: "corrupted," "won't open," "hidden data," "magic bytes," "polyglot," "trailing data," "embedded file." Any binary artifact given without further context in a forensics category is a hex-editor candidate by default — it is usually the first tool used, even before more specialized tools, because it costs nothing to check magic numbers and general byte layout first.

### Tool 1: `xxd`

`xxd` is a command-line utility (part of Vim) that converts binary to a hex+ASCII dump and back.

```bash
xxd file.bin | head -n 20
```

- `file.bin` — input file
- `| head -n 20` — limits output to the first 20 lines (each line = 16 bytes by default), avoiding flooding the terminal on large files

```bash
xxd -l 64 -g 1 file.bin
```

- `-l 64` — length: only read the first 64 bytes
- `-g 1` — group bytes individually (1-byte grouping instead of the default 2-byte grouping), useful for precise byte-offset reasoning

```bash
xxd -s 0x100 -l 32 file.bin
```

- `-s 0x100` — seek: start reading at offset 0x100 (256 decimal)
- `-l 32` — read only 32 bytes from that point
- Useful when you already know (from a header parse or `binwalk`) that something interesting starts at a specific offset

```bash
xxd file.bin > dump.hex
# edit dump.hex in a text editor
xxd -r dump.hex > file_modified.bin
```

- `-r` — reverse mode: converts a hex dump back into binary. This enables editing a file as plain text and reconstructing the binary, which is convenient for scripted or repeatable byte-level edits.

**Why it works at a low level:** `xxd` performs a direct, lossless transformation between binary and its textual hex representation. Because it doesn't parse any file format, it will always show you every byte exactly as stored on disk, including bytes that a format-aware parser would treat as invalid or ignore.

### Tool 2: `hexedit`

`hexedit` is an interactive, terminal-based (ncurses) hex editor for direct in-place binary editing.

```bash
hexedit file.bin
```

Navigation and usage:

- Arrow keys move the cursor byte-by-byte
- `Tab` switches focus between the hex pane and the ASCII pane
- Typing hex digits (when hex pane is focused) directly overwrites bytes
- `Ctrl+S` saves changes
- `Ctrl+C` exits without saving (prompts confirmation)
- `/` (in some builds) or the search function allows searching for a hex sequence or ASCII string

This tool is typically used when a specific byte or small set of bytes needs correcting — for example, fixing a single corrupted magic number byte so a file signature becomes valid again, or flipping bytes to test parser behavior.

### Tool 3: HxD

HxD is a Windows GUI hex editor. [Unverified] — behavior and available feature set can differ across HxD versions; the following describes commonly reported functionality but I cannot verify version-specific behavior without checking official documentation.

Commonly used features:

- Byte-level view with hex + ASCII panes, similar layout to `xxd`/`hexedit`
- Find/Replace supporting hex byte sequences, text strings, or regular expressions
- "Open disk" functionality for reading raw disk/partition images directly
- Checksum/hash calculation panels (MD5, SHA-1, etc.) over a selected byte range
- File comparison ("Data Inspector") between two binaries to spot byte-level differences

In CTF contexts, HxD is most relevant when working in a Windows-based analysis environment or when a challenge specifically requires GUI-based patching of a Windows PE binary. On Arch Linux, `hexedit`, `xxd`, `bless`, or `wxHexEditor` serve the equivalent role.

### Tool 4: ImHex

ImHex is a modern, cross-platform hex editor built specifically for reverse engineering and forensics work, distinguishing itself from `xxd`/`hexedit` by including structural parsing capabilities.

Key features:

- **Pattern Language**: a C-like scripting language for defining a binary file's structure (structs, enums, bitfields), which ImHex then overlays on the hex view to auto-highlight and label fields
- Built-in **hex/data inspector** showing live-decoded interpretations of the byte(s) under the cursor (as int8, uint32, float, ASCII, etc., in multiple endiannesses simultaneously)
- **Diffing** between two files at the byte level
- **Bookmark** support for annotating regions of interest
- Plugin/pattern library for common formats (ELF, PE, PNG, ZIP, etc.), which auto-applies known structure definitions when it recognizes the file type

Example pattern snippet (illustrative, not exhaustive):

```
struct FileHeader {
    char magic[4];
    u32 version;
    u32 data_offset;
};

FileHeader header @ 0x00;
```

- `char magic[4]` — declares a 4-byte field, interpreted as ASCII, mapped onto the first 4 bytes of the file
- `u32 version` — declares an unsigned 32-bit integer field following the magic bytes
- `@ 0x00` — places (anchors) this struct instance starting at file offset 0

**Why it matters for CTF work:** Many forensics/misc challenges involve a custom or intentionally malformed file format. ImHex's Pattern Language lets you formally describe your hypothesis about the structure and immediately see whether it lines up with the actual bytes — turning manual byte-counting into an interactive, testable process.

### Core Byte-Level Concepts to Check When Using Any Hex Editor

1. **Magic numbers / file signatures** — the first few bytes identifying file type (e.g., `FF D8 FF` for JPEG, `50 4B 03 04` for ZIP, `89 50 4E 47` for PNG). A mismatch between the extension and the actual magic number is a common CTF trick.
2. **Length/size fields** — many formats encode chunk or section lengths inline (e.g., PNG chunks). Editing data without updating a corresponding length field can break the file or, conversely, comparing declared length to actual data can reveal appended hidden bytes.
3. **End-of-file (EOF) markers** — formats like JPEG (`FF D9`) and ZIP (`50 4B 05 06` for the End of Central Directory record) have explicit end markers. Data appended after this marker is often ignored by standard viewers but is fully visible in a hex editor — a classic place to hide a flag or a secondary file.
4. **Endianness** — multi-byte numeric fields (lengths, offsets, checksums) can be stored little-endian or big-endian depending on the format. Misreading endianness is a frequent source of miscalculated offsets.

### Worked Example

A file `mystery.png` is provided. It opens in an image viewer but shows a broken/corrupted image, and the challenge hints "there's more here than meets the eye."

```bash
xxd mystery.png | head -n 5
```

Output (illustrative):

```
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
00000010: 0000 0100 0000 0100 0806 0000 0072 f0f6  .............r..
```

- `89 50 4e 47 0d 0a 1a 0a` — this is the correct, valid PNG magic number, so the header is intact.
- `49 48 44 52` — ASCII `IHDR`, the first chunk type, confirming standard PNG structure so far.

```bash
xxd mystery.png | tail -n 10
```

If a second signature appears near the end — e.g., `50 4b 03 04` (ZIP local file header magic) — appearing after the PNG's `IEND` chunk (`49 45 4e 44 ae 42 60 82`), this indicates a ZIP archive has been concatenated onto the PNG (a polyglot). This works because most image viewers stop parsing once they hit `IEND` and never look further.

Extraction:

```bash
python3 -c "
data = open('mystery.png','rb').read()
idx = data.find(b'PK\x03\x04')
open('hidden.zip','wb').write(data[idx:])
"
```

- `data.find(b'PK\x03\x04')` — locates the byte offset of the ZIP magic number within the combined file
- `data[idx:]` — slices out everything from that offset to the end of the file
- Writing this slice to `hidden.zip` produces a standalone, valid ZIP file that can then be opened normally

This pattern — locate a second magic number inside a file, then slice/carve it out — is one of the most common hex-editor-driven techniques in CTF forensics.

### [Inference] Practical Tool Selection Guidance

Based on typical CTF workflows described in public writeups, the general reasoning for choosing between these tools is: `xxd` for quick command-line inspection and scripting/automation; `hexedit` for fast manual single-byte or small-region patching in a terminal environment; HxD when working on Windows or when GUI-based diffing/checksums are convenient; ImHex when the file has (or is suspected to have) complex internal structure that benefits from pattern-based parsing. This is a reasoning-based recommendation, not a documented rule, and actual tool choice varies by individual and by challenge specifics.

**Related Topics**

- `binwalk` for automated signature scanning and recursive extraction
- `foremost` / `scalpel` for file carving from disk images
- PNG chunk structure deep dive (IHDR, IDAT, IEND, ancillary chunks)
- ZIP file format internals (local file headers vs. central directory)
- Polyglot file construction and detection
- `file` command and libmagic signature databases
- Steganography tools (`steghide`, `zsteg`, `stegsolve`) as a follow-on step after hex inspection
- Bit-plane analysis for image-based steganography