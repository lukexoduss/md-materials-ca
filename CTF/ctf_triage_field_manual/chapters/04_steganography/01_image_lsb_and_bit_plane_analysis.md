## Image LSB and Bit Plane Analysis

### Overview

Least Significant Bit (LSB) steganography hides data by replacing the lowest-order bit(s) of pixel values (or, less commonly, audio samples) with payload bits. Because changing a pixel's LSB alters its color value by at most 1 out of 256 levels, the modification is invisible to the naked eye but is fully recoverable by anyone who knows (or discovers) the extraction scheme. Bit plane analysis is the broader technique of isolating and visualizing individual bit layers of an image — not just the LSB — to spot patterns, hidden shapes, or anomalies that indicate steganographic content.

**Key Points**
- LSB stego relies on lossless formats — PNG, BMP; lossy formats like JPEG destroy simple LSB payloads during compression, so LSB checks matter most on PNG/BMP
- Payload can be hidden in 1 or more low-order bits, in one or all color channels (R, G, B, sometimes Alpha), and in varying pixel orders (sequential, randomized via a seed, or following a pattern)
- Visual bit-plane inspection (extracting and displaying each bit plane as its own image) is often faster than blind extraction scripting, because a hidden message or image frequently becomes visible to the eye in the LSB plane alone
- Statistical/entropy analysis of the LSB plane can distinguish genuine hidden data (structured/low-entropy-relative-to-noise) from natural sensor noise (which also lives in the LSB but has different statistical character)

### File Identification Before LSB Analysis

**Key Points**
- Confirm actual format via magic bytes — LSB stego tools expect specific formats and will fail silently or corrupt on the wrong one
- Check if the image has been resaved/recompressed — LSB survives lossless resave but not JPEG re-encoding
- Note image dimensions and channel depth (8-bit vs 16-bit, RGB vs RGBA vs palette-indexed) before choosing extraction bit-depth assumptions

**Tool-and-Command Cheatsheet**
```bash
file image.png
identify -verbose image.png | grep -iE "depth|type|colorspace"
exiftool image.png
python3 -c "from PIL import Image; im = Image.open('image.png'); print(im.mode, im.size)"
```

### Decision Tree

```mermaid
flowchart TD
    A[Image file, metadata checked and clean] --> B{Format is lossless PNG/BMP?}
    B -->|No, JPEG| C[Simple LSB unlikely to survive - check DCT-domain stego instead]
    B -->|Yes| D[Extract and view individual bit planes]
    D --> E{Visible pattern/shape/text in low bit planes?}
    E -->|Yes, clearly visible| F[Extract that bit plane as image, inspect directly]
    E -->|No obvious visual pattern| G[Run automated LSB extraction tools]
    G --> H{zsteg / stegsolve finds embedded data or strings?}
    H -->|Yes| I[Extract with reported bit order/channel, decode payload]
    H -->|No| J[Try alternate bit-plane orders: channel order, MSB-first vs LSB-first, per-channel vs interleaved]
    J --> K{Any combination yields readable output?}
    K -->|Yes| I
    K -->|No| L[Check LSB plane entropy/histogram - random noise vs structured signal]
    L --> M{LSB statistics show anomaly vs expected sensor noise?}
    M -->|Yes| N[Data likely present but with unknown key/pattern - try known-tool signature brute-force]
    M -->|No| O[LSB likely clean - pivot to other stego techniques: palette, appended data, whitespace]
    F --> P{Payload is text/flag directly?}
    P -->|Yes| Q[Submit]
    P -->|No, looks like another file| R[Treat extracted bytes as new file - re-run file identification]
```

### Ordered Investigative Questions

1. **Is the format lossless?** — PNG/BMP preserve exact pixel values; JPEG's DCT quantization destroys naive LSB payloads, so a JPEG immediately shifts suspicion toward JPEG-domain stego or non-LSB techniques.
2. **What do the individual bit planes look like visually?** — always look before computing; the eye is a fast pattern detector for hidden shapes, QR codes, or text silhouettes.
3. **Is the payload likely in one channel or spread across all three?** — try each channel (R, G, B) independently before assuming interleaved encoding.
4. **Is there a length/terminator convention?** — many LSB tools/scripts prepend a length field or use a null terminator or specific end marker; extracted noise-like output may just mean you haven't found the right stopping point.
5. **Does a known tool's signature appear?** — Steghide, zsteg-detectable patterns, OpenStego, and StegoSuite all leave characteristic markers or expected extraction behaviors; identifying the tool used narrows the extraction method immediately.
6. **Is a passphrase required?** — some LSB tools (Steghide, StegoSuite) encrypt the payload with a passphrase; check the challenge text/filename for hints, and try empty-password and common defaults before brute-forcing.
7. **Does the image have an unusual palette or indexed color mode?** — palette-indexed PNGs (8-bit mode) don't have traditional RGB LSBs per pixel; the "LSB" may instead be encoded in palette index order or the palette table itself.
8. **Is the hidden content itself another encoded/compressed blob?** — extracted LSB output that looks like noise may actually be valid but compressed/encrypted data; check its own magic bytes before assuming extraction failed.

### Tool-and-Command Cheatsheet

**Bit plane extraction and visualization**
```bash
# Stegsolve (Java) — GUI tool, cycles through bit planes/channels interactively
java -jar stegsolve.jar

# Python manual bit-plane extraction
python3 -c "
from PIL import Image
import numpy as np
im = np.array(Image.open('image.png').convert('RGB'))
for bit in range(8):
    plane = ((im >> bit) & 1) * 255
    Image.fromarray(plane.astype('uint8')).save(f'bitplane_{bit}.png')
"
```

**Automated LSB / stego detection**
```bash
zsteg image.png                      # PNG/BMP-focused, tries many bit orders automatically
zsteg -a image.png                   # all methods, verbose
stegseek image.jpg wordlist.txt      # fast Steghide passphrase cracker
steghide extract -sf image.jpg       # Steghide extraction (prompts for passphrase)
steghide extract -sf image.jpg -p "" # try empty passphrase first
```

**Statistical / entropy checks**
```bash
python3 -c "
from PIL import Image
import numpy as np
im = np.array(Image.open('image.png').convert('RGB'))
lsb = im & 1
print('LSB plane mean (expect ~0.5 if random-looking):', lsb.mean())
"
binwalk -E image.png                 # entropy graph across the file
```

**Manual per-channel LSB extraction (custom encoding)**
```python
from PIL import Image

im = Image.open("image.png").convert("RGB")
pixels = list(im.getdata())

bits = ""
for r, g, b in pixels:
    bits += str(r & 1)   # try single-channel first; expand to g, b as needed

# Group into bytes and decode
chars = [bits[i:i+8] for i in range(0, len(bits), 8)]
message = "".join(chr(int(b, 2)) for b in chars if len(b) == 8)
print(message)
```

### Example

**Example**
A PNG is provided with clean EXIF metadata (nothing useful found in prior metadata pass).

```bash
zsteg image.png
```

**Output**
```
[?] 1x1 lsb, rgb, msb           .. text: "not this one"
[?] b1,r,lsb,xy                 .. text: "flag{pl4n3s_h1dd3n_1n_pl41n_s1ght}"
[?] b1,g,msb,xy                 .. <corrupted binary data>
```

`zsteg` reports multiple candidate extractions because with an 8-bit-deep, 3-channel image there are many possible bit-order/channel/scan-direction combinations, most of which decode to noise by chance. The correct one (`b1,r,lsb,xy` — bit plane 1, red channel, LSB-first, row-major scan) is identified because its output is coherent ASCII text rather than garbage, confirming both the encoding scheme and the flag simultaneously.

### Bit Plane Visualization Reference

The diagram below (svg_diagram) illustrates how a single 8-bit channel decomposes into 8 separate bit planes, and why bit 0 (LSB) carries the steganographic payload while bit 7 (MSB) dominates visible appearance.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 260">
  <text x="10" y="20" font-family="monospace" font-size="14" fill="#222">Bit Plane Decomposition of an 8-bit Channel (svg_diagram)</text>
  <g font-family="monospace" font-size="11" fill="#333">
    <text x="10" y="45">Pixel value: 214 = 11010110</text>
  </g>
  <g>
    
    <g transform="translate(10,60)">
      <rect x="0" y="0" width="80" height="60" fill="#2b3a55" />
      <text x="40" y="25" text-anchor="middle" fill="#fff" font-family="monospace" font-size="12">bit 7</text>
      <text x="40" y="42" text-anchor="middle" fill="#fff" font-family="monospace" font-size="12">1</text>
      <text x="40" y="75" text-anchor="middle" fill="#333" font-family="monospace" font-size="10">MSB</text>
    </g>
    <g transform="translate(100,60)">
      <rect x="0" y="0" width="80" height="60" fill="#39507a" />
      <text x="40" y="25" text-anchor="middle" fill="#fff" font-family="monospace" font-size="12">bit 6</text>
      <text x="40" y="42" text-anchor="middle" fill="#fff" font-family="monospace" font-size="12">1</text>
    </g>
    <g transform="translate(190,60)">
      <rect x="0" y="0" width="80" height="60" fill="#4a6494" />
      <text x="40" y="25" text-anchor="middle" fill="#fff" font-family="monospace" font-size="12">bit 5</text>
      <text x="40" y="42" text-anchor="middle" fill="#fff" font-family="monospace" font-size="12">0</text>
    </g>
    <g transform="translate(280,60)">
      <rect x="0" y="0" width="80" height="60" fill="#5c78ac" />
      <text x="40" y="25" text-anchor="middle" fill="#fff" font-family="monospace" font-size="12">bit 4</text>
      <text x="40" y="42" text-anchor="middle" fill="#fff" font-family="monospace" font-size="12">1</text>
    </g>
    <g transform="translate(370,60)">
      <rect x="0" y="0" width="80" height="60" fill="#728cc0" />
      <text x="40" y="25" text-anchor="middle" fill="#fff" font-family="monospace" font-size="12">bit 3</text>
      <text x="40" y="42" text-anchor="middle" fill="#fff" font-family="monospace" font-size="12">0</text>
    </g>
    <g transform="translate(460,60)">
      <rect x="0" y="0" width="80" height="60" fill="#89a0d0" />
      <text x="40" y="25" text-anchor="middle" fill="#333" font-family="monospace" font-size="12">bit 2</text>
      <text x="40" y="42" text-anchor="middle" fill="#333" font-family="monospace" font-size="12">1</text>
    </g>
    <g transform="translate(550,60)">
      <rect x="0" y="0" width="80" height="60" fill="#a8bde0" />
      <text x="40" y="25" text-anchor="middle" fill="#333" font-family="monospace" font-size="12">bit 1</text>
      <text x="40" y="42" text-anchor="middle" fill="#333" font-family="monospace" font-size="12">1</text>
    </g>
    <g transform="translate(640,60)">
      <rect x="0" y="0" width="70" height="60" fill="#d94f4f" />
      <text x="35" y="25" text-anchor="middle" fill="#fff" font-family="monospace" font-size="12">bit 0</text>
      <text x="35" y="42" text-anchor="middle" fill="#fff" font-family="monospace" font-size="12">0</text>
      <text x="35" y="75" text-anchor="middle" fill="#d94f4f" font-family="monospace" font-size="10">LSB</text>
    </g>
  </g>
  <g font-family="monospace" font-size="11" fill="#333">
    <text x="10" y="165">Bit 7 change = ±128 (visually obvious)</text>
    <text x="10" y="185">Bit 0 change = ±1   (visually imperceptible — payload hides here)</text>
    <text x="10" y="215">Visual weight decreases left→right; steganographic capacity increases left→right.</text>
  </g>
</svg>

### Red Herrings and Misdiagnosis Traps

- **Assuming every low-entropy or "weird-looking" bit plane pattern is the payload** — natural images often show faint structural echoes (edges, gradients) even in bit plane 1 or 2 due to correlation between color channels; genuine payload usually looks either like clean text/binary structure or like uniform random noise, not a faint ghost of the visible image.
- **Only checking the LSB (bit 0) and stopping** — some challenges deliberately use bit 1 or bit 2, or a non-standard combination, specifically because solvers default to checking bit 0 first.
- **Assuming RGB order without checking BGR or channel-swapped extraction** — some custom encoders write in non-standard channel order; if straightforward RGB LSB yields garbage, try channel permutations before concluding LSB isn't used.
- **Giving up after one failed Steghide attempt without trying an empty passphrase or `stegseek`** — Steghide with no explicit passphrase during embedding defaults differently across versions; always try `-p ""` and a wordlist attack before ruling it out.
- **Treating JPEG images as automatically LSB-stego-proof** — while naive spatial-domain LSB doesn't survive JPEG compression, some tools (e.g., certain F5/JSteg-style tools) hide data in the DCT coefficients specifically because they survive compression; a JPEG isn't automatically "clean" of all LSB-adjacent techniques.

### Getting Unstuck Checklist

- Bit planes look like pure noise everywhere → check image dimensions for suspicious factors (payload length often divides evenly into width×height) and try extracting with different bit-ordering conventions (row-major vs column-major).
- `zsteg` and `steghide` both report nothing → check for palette-based indexed PNGs, where the hidden data may be in palette index bit-order rather than RGB channel bits; also try `stegsolve`'s "File Format" analysis tab.
- Extraction yields a length-prefixed or null-terminated blob that decodes to garbage after a certain point → you likely have the right method but wrong length calculation — try truncating at the first null byte or reading an explicit length header.
- Suspect a passphrase-protected payload → check challenge metadata, filename, and any accompanying text for a password hint before brute-forcing; run `stegseek` with `rockyou.txt` as a fast first pass.
- All standard tools fail and bit planes show nothing → step back and re-verify the file wasn't recompressed/resaved (which destroys LSB payloads) — compare file size/dimensions against what a "typical" unmodified image of that content would be.
- Confirmed LSB is not the vector at all → pivot to Steganography — Whitespace, Polyglot Files, or Forensics — File Carving, since a "clean-looking" LSB result doesn't rule out other steganographic channels in the same file.

### Related Topics

- **Steganography — Audio Spectrogram Analysis** (the audio-domain analog of bit-plane visual inspection)
- **Steganography — Polyglot Files** (when payload isn't in pixel bits at all but appended/dual-parsed file structure)
- **Steganography — Whitespace** (non-image LSB-adjacent hiding techniques)
- **Forensics — File Carving and Signature Recovery** (when extracted LSB payload is itself a full embedded file)
- **Cryptography — Encoding Chains** (when extracted payload is structured but requires further decoding, e.g., Base64 or hex before it's readable)