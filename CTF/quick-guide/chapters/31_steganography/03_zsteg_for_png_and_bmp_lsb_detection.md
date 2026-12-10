## Steganography — zsteg for PNG and BMP LSB Detection

### Underlying Concept: Least Significant Bit Encoding

Digital images store pixel color values as fixed-width integers — typically 8 bits per channel (Red, Green, Blue, sometimes Alpha) in uncompressed or losslessly compressed formats like PNG and BMP. The least significant bit (LSB) of each byte contributes the smallest possible value (1 out of 255) to the overall color.

Because a change of ±1 in an 8-bit color channel is visually imperceptible to the human eye under normal viewing conditions, the LSB of each byte can be overwritten with hidden data without producing an obvious visual artifact. This is the basis of LSB steganography: a message is converted to bits, and each bit replaces the LSB of successive bytes in the image data.

$$\text{pixel}_{\text{modified}} = (\text{pixel}_{\text{original}} \; \& \; 0xFE) \; | \; \text{secret\_bit}$$

This works at a low level because:
- PNG uses DEFLATE compression on raw pixel data (lossless), so LSB modifications survive the compression/decompression round trip.
- BMP is typically stored uncompressed, so LSB values map directly and predictably to file offsets.
- JPEG, by contrast, uses lossy DCT-based compression, which usually destroys naive LSB-encoded data — this is why zsteg targets PNG/BMP specifically and not JPEG.

### Why PNG and BMP Specifically

| Format | Compression | LSB Stego Viability |
|---|---|---|
| PNG | Lossless (DEFLATE) | High — bit-exact pixel data preserved |
| BMP | Usually none | High — raw pixel array, trivial offset math |
| JPEG | Lossy (DCT quantization) | Low — LSB data typically destroyed |
| GIF | Lossless, palette-indexed | Possible but more constrained (256-color palette) |

[Inference] Because PNG and BMP preserve pixel data exactly, tools like zsteg can assume a direct, deterministic relationship between file bytes and color values, which is why zsteg was written to target these formats rather than attempting general-purpose lossy-format analysis.

### What the Challenge Looks Like

Common presentation patterns in CTFs:
- A PNG or BMP file provided as the sole challenge artifact, often with a suspiciously plain filename (`image.png`, `flag.bmp`).
- A file that displays a normal-looking image with no visible tampering.
- Challenge descriptions using phrasing like "look closer," "there's more than meets the eye," or "hidden in plain sight."
- File size that seems large relative to visual complexity (can indicate appended or embedded data, though this is a weaker signal for LSB specifically since LSB doesn't change file size).

### Recognition Checklist

1. File extension is `.png` or `.bmp` (or `file` command confirms this despite a misleading extension).
2. `strings` and `binwalk` show no obvious embedded files or plaintext flags.
3. Visual inspection shows nothing suspicious to the naked eye.
4. Metadata (`exiftool`) is clean or unremarkable.
5. The challenge category is explicitly "Steganography" or "Forensics."

At this point, LSB-based tools including zsteg should be tried before more exotic approaches.

### Tool: zsteg

zsteg is a Ruby-based tool purpose-built for detecting LSB steganography and other common hiding techniques in PNG and BMP files. It automates checking multiple bit-planes, channel orders, and encoding directions rather than requiring the analyst to script this manually.

**Basic usage:**

```bash
zsteg image.png
```

This runs zsteg's default battery of checks against the file, trying many combinations of:
- Bit depth (1-bit through 8-bit LSB)
- Channel order (RGB, BGR, RGBA, etc.)
- Bit order (LSB-first vs MSB-first)
- Read direction (row-major and column-major scanning)

**Common flags:**

| Flag | Purpose |
|---|---|
| `-a` | Run **all** checks, including slower/less common ones — increases coverage at the cost of speed |
| `-v` | Verbose output — shows more detail on each check performed |
| `-E <payload>` | Extract a specific payload identified by a prior scan, by name |
| `-o <filename>` | Save extracted output to a file rather than printing to stdout |
| `-l <limit>` | Limit the number of bytes displayed per result, useful for cleaning up terminal output on large hits |
| `-c <channels>` | Restrict scan to specific channels (e.g., `-c rgb` or `-c r,g`) |
| `-b <bits>` | Restrict scan to specific bit positions (e.g., `-b 1,2` for LSB and second-LSB) |
| `--no-cache` | Disable zsteg's caching of previous results — useful when re-running after payload extraction |

**Why the flags matter at a low level:**
- Bit depth flags (`-b`) matter because embedders don't always use only the lowest bit; some use the two or three least significant bits to increase payload capacity at the cost of higher visual distortion.
- Channel order flags (`-c`) matter because an embedder may only use one channel (e.g., only Blue) to minimize visual impact, since human vision is less sensitive to blue changes than red or green.
- Read direction matters because some embedding tools write data column-by-column rather than row-by-row, which changes the bit sequence entirely even if the same pixels are used.

### Worked Example Pattern

```bash
$ file image.png
image.png: PNG image data, 800 x 600, 8-bit/color RGBA, non-interlaced

$ zsteg image.png
imagedata           .. text: "\n"
b1,r,lsb,xy         .. text: "SGVsbG8gV29ybGQ="
b1,rgba,lsb,xy      .. file: PNG image data
b2,b,lsb,xy         .. text: "\x04\x02\x01\x03..."
```

Interpreting this output:
- `b1,r,lsb,xy` means "bit 1 (LSB), Red channel only, LSB-first bit order, scanned in x-then-y (row-major) order."
- The result `SGVsbG8gV29ybGQ=` has the visual signature of Base64 encoding (alphanumeric, padded with `=`), a strong indicator that decoding it further will reveal the payload.
- `b1,rgba,lsb,xy .. file: PNG image data` is a notable finding — it suggests a second PNG file may be embedded within the LSBs of the original, a common CTF pattern called steganographic nesting.

**Extracting a specific finding:**

```bash
zsteg -E "b1,r,lsb,xy" image.png > extracted.txt
```

This isolates the exact channel/bit-order combination that produced a promising result and writes the raw extracted bytes to a file for further processing (decoding, running `file` on it, etc.).

**Chaining with decoding:**

```bash
zsteg -E "b1,r,lsb,xy" image.png | base64 -d > flag.txt
```

This pipes the extracted LSB data directly into a Base64 decoder, a common next step since LSB payloads are frequently Base64-encoded before embedding (Base64 avoids null bytes and control characters that could otherwise break simplistic extraction assumptions).

### Diagram: zsteg Bit-Plane Extraction Flow

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 420">
  <text x="400" y="30" text-anchor="middle" font-size="18" font-weight="bold" fill="#1a1a2e">zsteg Bit-Plane Extraction Flow (svg_diagram)</text>

  <rect x="40" y="60" width="160" height="60" rx="6" fill="#e8f0fe" stroke="#4285f4" stroke-width="2" />
  <text x="120" y="85" text-anchor="middle" font-size="13" fill="#1a1a2e">PNG/BMP</text>
  <text x="120" y="102" text-anchor="middle" font-size="13" fill="#1a1a2e">Input File</text>

  <line x1="200" y1="90" x2="260" y2="90" stroke="#5f6368" stroke-width="2" marker-end="url(#arrow)" />

  <rect x="260" y="60" width="180" height="60" rx="6" fill="#fef7e0" stroke="#f9ab00" stroke-width="2" />
  <text x="350" y="85" text-anchor="middle" font-size="13" fill="#1a1a2e">Parse Pixel Array</text>
  <text x="350" y="102" text-anchor="middle" font-size="12" fill="#1a1a2e">(RGBA byte grid)</text>

  <line x1="440" y1="90" x2="500" y2="90" stroke="#5f6368" stroke-width="2" marker-end="url(#arrow)" />

  <rect x="500" y="60" width="240" height="60" rx="6" fill="#fce8e6" stroke="#ea4335" stroke-width="2" />
  <text x="620" y="85" text-anchor="middle" font-size="13" fill="#1a1a2e">Enumerate Combinations</text>
  <text x="620" y="102" text-anchor="middle" font-size="11" fill="#1a1a2e">bit depth × channel × order</text>

  <line x1="620" y1="120" x2="620" y2="150" stroke="#5f6368" stroke-width="2" marker-end="url(#arrow)" />

  <rect x="470" y="150" width="300" height="90" rx="6" fill="#f1f3f4" stroke="#5f6368" stroke-width="2" />
  <text x="620" y="172" text-anchor="middle" font-size="12" font-weight="bold" fill="#1a1a2e">Per-Combination Extraction</text>
  <text x="620" y="192" text-anchor="middle" font-size="11" fill="#1a1a2e">b1,r,lsb,xy</text>
  <text x="620" y="208" text-anchor="middle" font-size="11" fill="#1a1a2e">b1,rgba,lsb,xy</text>
  <text x="620" y="224" text-anchor="middle" font-size="11" fill="#1a1a2e">b2,b,lsb,xy ...</text>

  <line x1="470" y1="195" x2="240" y2="195" stroke="#5f6368" stroke-width="2" marker-end="url(#arrow)" />

  <rect x="60" y="150" width="180" height="90" rx="6" fill="#e6f4ea" stroke="#34a853" stroke-width="2" />
  <text x="150" y="175" text-anchor="middle" font-size="12" font-weight="bold" fill="#1a1a2e">Heuristic Filters</text>
  <text x="150" y="195" text-anchor="middle" font-size="11" fill="#1a1a2e">Detects: text,</text>
  <text x="150" y="211" text-anchor="middle" font-size="11" fill="#1a1a2e">file magic bytes,</text>
  <text x="150" y="227" text-anchor="middle" font-size="11" fill="#1a1a2e">Base64 pattern</text>

  <line x1="150" y1="240" x2="150" y2="280" stroke="#5f6368" stroke-width="2" marker-end="url(#arrow)" />

  <rect x="60" y="280" width="180" height="60" rx="6" fill="#e8f0fe" stroke="#4285f4" stroke-width="2" />
  <text x="150" y="305" text-anchor="middle" font-size="12" fill="#1a1a2e">Flagged Results</text>
  <text x="150" y="322" text-anchor="middle" font-size="11" fill="#1a1a2e">printed to terminal</text>

  <line x1="150" y1="340" x2="150" y2="370" stroke="#5f6368" stroke-width="2" marker-end="url(#arrow)" />

  <rect x="20" y="370" width="260" height="40" rx="6" fill="#fef7e0" stroke="#f9ab00" stroke-width="2" />
  <text x="150" y="394" text-anchor="middle" font-size="12" fill="#1a1a2e">zsteg -E "combo" -&gt; extracted.bin</text>

  </svg>

### Common Pitfalls

- **Assuming default scan is exhaustive**: The default zsteg run does not check every possible combination. Running `-a` for "all checks" is often necessary when default output shows nothing conclusive.
- **Ignoring `imagedata` results**: Sometimes the most useful hit is not a bit-plane combination at all but the raw `imagedata` stream itself, which zsteg also inspects for embedded strings.
- **Not chaining decoders**: A raw zsteg hit that looks like noise may actually be Base64, hex, or a compressed stream (gzip, zlib) requiring an additional decode step — [Inference] this is a frequent reason for a technically correct zsteg detection being dismissed as a false positive by inexperienced analysts.
- **BMP header miscounts**: BMP files have a pixel data offset defined in their header that is not always immediately after a fixed number of bytes (it depends on the DIB header variant used). [Unverified] Whether zsteg accounts for all BMP header variants correctly in every version has not been confirmed here and should be checked against the tool's current source or changelog if a BMP scan behaves unexpectedly.

### Complementary Tools and Cross-Checks

| Tool | Role Relative to zsteg |
|---|---|
| `stegsolve` | Manual visual bit-plane inspection (GUI); useful when zsteg's automated heuristics miss a pattern a human eye can catch |
| `binwalk` | Detects appended/embedded files at the file-structure level, not LSB-level; complementary, not overlapping |
| `exiftool` | Checks metadata fields, unrelated to pixel-level LSB but should be checked in parallel |
| `pngcheck` | Validates PNG chunk structure; useful if a challenge hides data in non-pixel chunks (e.g., custom ancillary chunks) rather than LSB |
| Custom Python (`PIL`/`Pillow` + `numpy`) | Used when zsteg's supported combinations don't match the embedding scheme, requiring manual bit extraction logic |

[Inference] Because zsteg only implements a finite, predefined set of channel/bit/order combinations, a custom or unconventional LSB embedding scheme (e.g., non-standard bit ordering across multiple non-adjacent channels) may not be detected by zsteg at all, making manual scripting a necessary fallback in some challenges.

**Related Topics**
- Steganography — stegsolve for manual bit-plane visualization
- Steganography — audio steganography (LSB in WAV, spectrogram analysis with Sonic Visualiser)
- Forensics — binwalk for embedded file and firmware extraction
- Forensics — PNG chunk structure and custom ancillary chunk abuse
- Cryptography — Base64/Base32/Hex encoding recognition and decoding chains
- Miscellaneous — scripting custom extraction logic with Python (Pillow, numpy)