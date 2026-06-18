## QR Codes, Barcodes, and 2D Symbol Decoding

### The Concept: Machine-Readable Optical Encodings

QR codes, barcodes, and 2D symbols are **optical encodings** — they store data as spatial patterns of light and dark regions that a machine reads visually. From an information-theoretic standpoint, each format is a **self-describing binary channel**: the symbol carries not just payload data but also structural metadata (finder patterns, alignment marks, format information, error correction) that allows a reader to locate, orient, and decode the payload even under adverse conditions.

The fundamental model is:

$$\text{physical pattern} \rightarrow \text{module/bar extraction} \rightarrow \text{error correction} \rightarrow \text{decoded payload}$$

CTF challenges use these formats in several ways: as the primary encoding layer, damaged or partially obscured (requiring error correction knowledge), embedded inside images requiring extraction before decoding, or as components of multi-step chains where the payload is itself encoded.

---

### Barcode Fundamentals (1D)

#### Structure and Encoding Model

A 1D barcode encodes data as a sequence of bars (dark) and spaces (light) of varying widths. The fundamental unit is a **module** — the narrowest bar or space. Wider bars are multiples of the module width.

Information is carried by:
- **Bar/space width ratios** (most symbologies)
- **Presence/absence of specific patterns** (some symbologies)

Reading produces a sequence of width values, which are normalized to module multiples and decoded against the symbology's code table.

#### Major 1D Barcode Symbologies

**EAN/UPC (Universal Product Code)**

Used on retail products. Fixed length, numeric only.

- UPC-A: 12 digits, 95 modules total
- EAN-13: 13 digits (UPC-A with leading country digit)
- Structure: Left guard `101` | Left digits (7-module each) | Center guard `01010` | Right digits | Right guard `101`

Each digit is encoded differently on left and right sides to allow the scanner to detect orientation. Left digits use odd parity; right digits use even parity (complement).

```
Digit encodings (7 modules, L-code / R-code):
0: 0001101 / 1110010    5: 0110001 / 1001110
1: 0011001 / 1100110    6: 0101111 / 1010000
2: 0010011 / 1101100    7: 0111011 / 1000100
3: 0111101 / 1000010    8: 0110111 / 1001000
4: 0100011 / 1011100    9: 0001011 / 1110100
```

**Code 128**

Variable length, encodes full ASCII (0–127). Three code sets:

- Code A: uppercase, control chars
- Code B: uppercase, lowercase, special chars
- Code C: digit pairs only (2 digits per symbol, compact)

Switching between code sets mid-symbol is allowed. Includes a Modulo-103 checksum.

**Code 39**

Alphanumeric (A–Z, 0–9, some special chars). Each character is 5 bars + 4 spaces = 9 elements, 3 of which are wide. Self-checking (no separate checksum required by the spec). Start/stop character is `*`.

**Code 93, Interleaved 2 of 5, Codabar** — less common, appear occasionally in CTF forensics challenges with historical/document themes.

#### CTF Barcode Recognition

- Horizontal stripes of varying widths — clearly a barcode image
- Text files with Unicode block characters simulating a barcode (`█`, `▓`, spaces)
- Barcode embedded in a larger image requiring crop before decode
- Intentionally damaged barcode — only partially visible, requiring reconstruction

---

### QR Code Architecture

#### Module Grid

A QR code is a square grid of **modules** (black/white pixels), each carrying one bit. The grid size depends on the **version**:

$$\text{modules per side} = 4V + 17$$

where $V$ is the version number (1–40). Version 1 = 21×21 modules; Version 40 = 177×177 modules.

The module grid contains several distinct regions:

<svg viewBox="0 0 400 400" xmlns="http://www.w3.org/2000/svg" style="max-width:420px;display:block;margin:1em 0">
  <!-- Background -->
  <rect width="400" height="400" fill="#f8f8f8" rx="8"/>
  <!-- QR outer border (quiet zone) -->
  <rect x="20" y="20" width="360" height="360" fill="white" stroke="#ccc" stroke-width="1"/>

  <!-- Finder pattern top-left -->
  <rect x="30" y="30" width="70" height="70" fill="#222"/>
  <rect x="40" y="40" width="50" height="50" fill="white"/>
  <rect x="50" y="50" width="30" height="30" fill="#222"/>
  <text x="65" y="120" font-size="10" text-anchor="middle" fill="#555">Finder TL</text>

  <!-- Finder pattern top-right -->
  <rect x="300" y="30" width="70" height="70" fill="#222"/>
  <rect x="310" y="40" width="50" height="50" fill="white"/>
  <rect x="320" y="50" width="30" height="30" fill="#222"/>
  <text x="335" y="120" font-size="10" text-anchor="middle" fill="#555">Finder TR</text>

  <!-- Finder pattern bottom-left -->
  <rect x="30" y="300" width="70" height="70" fill="#222"/>
  <rect x="40" y="310" width="50" height="50" fill="white"/>
  <rect x="50" y="320" width="30" height="30" fill="#222"/>
  <text x="65" y="295" font-size="10" text-anchor="middle" fill="#555">Finder BL</text>

  <!-- Timing strips -->
  <rect x="100" y="56" width="200" height="8" fill="none" stroke="#888" stroke-width="1" stroke-dasharray="8,8"/>
  <text x="200" y="53" font-size="9" text-anchor="middle" fill="#777">Timing (H)</text>
  <rect x="56" y="100" width="8" height="200" fill="none" stroke="#888" stroke-width="1" stroke-dasharray="8,8"/>
  <text x="38" y="200" font-size="9" text-anchor="middle" fill="#777" transform="rotate(-90,38,200)">Timing (V)</text>

  <!-- Format information strips -->
  <rect x="30" y="108" width="70" height="10" fill="#b8d4f8" opacity="0.8"/>
  <rect x="108" y="30" width="10" height="70" fill="#b8d4f8" opacity="0.8"/>
  <rect x="300" y="108" width="70" height="10" fill="#b8d4f8" opacity="0.8"/>
  <rect x="108" y="300" width="10" height="70" fill="#b8d4f8" opacity="0.8"/>
  <text x="200" y="145" font-size="10" text-anchor="middle" fill="#4477aa">Format Info</text>

  <!-- Alignment pattern (version 2+) -->
  <rect x="290" y="290" width="30" height="30" fill="#222"/>
  <rect x="295" y="295" width="20" height="20" fill="white"/>
  <rect x="302" y="302" width="6" height="6" fill="#222"/>
  <text x="305" y="340" font-size="9" text-anchor="middle" fill="#555">Align</text>

  <!-- Data region -->
  <rect x="130" y="130" width="140" height="140" fill="#e8e8e8" stroke="#aaa" stroke-width="1" stroke-dasharray="4,4"/>
  <text x="200" y="205" font-size="13" text-anchor="middle" fill="#555">Data +</text>
  <text x="200" y="222" font-size="13" text-anchor="middle" fill="#555">Error Correction</text>

  <!-- Dark module -->
  <rect x="108" y="288" width="10" height="10" fill="#222"/>
  <text x="108" y="283" font-size="8" text-anchor="middle" fill="#666">Dark</text>

  <!-- Labels -->
  <text x="200" y="390" font-size="11" text-anchor="middle" fill="#444">QR Code Structure (Version 2, annotated)</text>
</svg>

#### Functional Regions

**Finder patterns** — three 7×7 concentric squares in the top-left, top-right, and bottom-left corners. Their unique spatial signature allows the decoder to locate the QR code at any orientation and compute the perspective transform needed to flatten a photographed code.

**Separator** — 1-module white border around each finder pattern. Prevents finder patterns from blending into data.

**Timing patterns** — alternating black/white module strips connecting the finder patterns horizontally (row 6) and vertically (column 6). They establish the module grid coordinate system and compensate for minor distortions.

**Alignment patterns** — smaller concentric squares (5×5) placed throughout larger QR codes (Version 2+). Their positions are defined by a formula based on the version number. They correct perspective distortion across the full symbol area.

**Format information** — 15-bit strips adjacent to the finder patterns (stored twice for redundancy). Contains: 2-bit error correction level + 3-bit mask pattern indicator, protected by a 10-bit BCH error correction code.

**Version information** — present in Version 7+ QR codes. 18-bit strips near the top-right and bottom-left finder patterns encode the version number.

**Dark module** — a single permanently black module at position (row 8, column after top-right finder). Always black regardless of mask.

**Data and error correction region** — everything else. Modules are read in a specific zigzag pattern (right-to-left, bottom-to-top columns of width 2, snaking up and down).

---

### QR Code Encoding Pipeline

Understanding the full pipeline matters when a CTF challenge provides a damaged QR code, raw bit strings, or asks you to manually construct or repair a QR code.

#### Step 1 — Data Encoding Modes

QR selects a compact encoding mode based on content:

| Mode | Indicator | Characters | Bit density |
|---|---|---|---|
| Numeric | 0001 | `0–9` | 3.33 bits/char |
| Alphanumeric | 0010 | `0–9 A–Z $%*+-./:` (45 chars) | 5.5 bits/char |
| Byte | 0100 | Any byte (ISO-8859-1 / UTF-8) | 8 bits/char |
| Kanji | 1000 | Shift-JIS double-byte | 13 bits/char |

Alphanumeric encodes pairs of characters as a single value:

$$\text{value} = c_1 \times 45 + c_2, \quad \text{encoded in 11 bits}$$

#### Step 2 — Error Correction

QR uses **Reed-Solomon error correction** over GF(256). Each data codeword block is paired with error correction codewords. The error correction level determines redundancy:

| Level | Indicator | Recovery Capacity |
|---|---|---|
| L (Low) | 01 | ~7% of codewords |
| M (Medium) | 00 | ~15% |
| Q (Quartile) | 11 | ~25% |
| H (High) | 10 | ~30% |

**CTF implication:** A QR code with up to 30% of its modules obscured or damaged can still be decoded if error correction level H was used. This is why CTF challenges can overlay a logo or damage a section of a QR code without breaking it — and why hand-repairing a QR code is sometimes feasible.

#### Step 3 — Masking

A mask pattern is XORed onto the data modules to balance the black/white ratio and prevent large uniform regions that confuse scanners. Eight mask patterns are defined by formulae on module coordinates $(r, c)$:

| Mask | Condition (module is inverted when true) |
|---|---|
| 000 | $(r + c) \mod 2 = 0$ |
| 001 | $r \mod 2 = 0$ |
| 010 | $c \mod 3 = 0$ |
| 011 | $(r + c) \mod 3 = 0$ |
| 100 | $(\lfloor r/2 \rfloor + \lfloor c/3 \rfloor) \mod 2 = 0$ |
| 101 | $(r \cdot c) \mod 2 + (r \cdot c) \mod 3 = 0$ |
| 110 | $((r \cdot c) \mod 2 + (r \cdot c) \mod 3) \mod 2 = 0$ |
| 111 | $((r + c) \mod 2 + (r \cdot c) \mod 3) \mod 2 = 0$ |

The mask identifier is stored in the format information strip. Decoders read format info first, then un-apply the mask before reading data bits.

**CTF implication:** If you are constructing a QR code bit-by-bit or repairing format information, you need to know the mask pattern to correctly interpret data modules.

---

### Other 2D Symbologies

#### Data Matrix

A square or rectangular 2D barcode widely used in manufacturing and electronics. Structure:

- **Finder pattern:** solid L-shaped border (bottom and left) + alternating clock pattern (top and right)
- **Data region:** interior modules encoding data with Reed-Solomon ECC
- Version sizes: 10×10 to 144×144 (square) and rectangular variants

Data Matrix uses a different ECC scheme than QR — **Reed-Solomon over GF(256) with Galois Field polynomial** optimized for small symbols.

**CTF Recognition:** Square grid with a solid L-border and dotted opposite border. More compact than QR for short alphanumeric strings.

#### PDF417

A stacked linear barcode — multiple rows of a linear code stacked vertically. Carries significantly more data than a 1D barcode but less than QR.

Structure:
- Each row has start/stop patterns and row indicator codewords
- Payload uses base-900 codeword encoding
- Error correction uses Reed-Solomon

**CTF Recognition:** Tall rectangular barcode with rows of fine vertical bars. Often appears on identification documents and boarding passes in forensics challenges.

#### Aztec Code

A concentric square finder pattern (bulls-eye) at the center with data spiraling outward. Unlike QR, **no quiet zone** is required. Used in transport ticketing systems (boarding passes, rail tickets).

**CTF Recognition:** Bulls-eye center with surrounding data rings. Appears in transport/travel themed challenges.

#### MaxiCode

Fixed-size hexagonal module grid (888 hexagons total) used by UPS. Always encodes a postal routing message in the center with data in surrounding rings.

**CTF Recognition:** Circular barcode with hexagonal cells, bulls-eye at center. Rare in CTF but appears in logistics/shipping themed challenges.

---

### Tool Application

#### zbar (Primary Tool)

`zbar` is the standard command-line toolkit for 1D and 2D barcode/QR decoding on Linux.

```bash
# Decode QR code from image file
zbarimg --quiet --raw image.png
# --quiet: suppress non-data output (stats, version)
# --raw: output decoded data without symbology prefix
# Without --raw: output is like "QR-Code:data_here"

# Decode all detected symbols in an image
zbarimg image.png
# May detect multiple barcodes in one image

# Decode from webcam/video
zbarcam /dev/video0

# Specify symbology to avoid false positives
zbarimg --quiet --raw -S *.disable -S qrcode.enable image.png
# -S *.disable: disable all symbologies
# -S qrcode.enable: enable only QR code detection

# Decode EAN/UPC specifically
zbarimg -S *.disable -S ean13.enable barcode.png

# Process multiple files
for f in *.png; do echo "$f:"; zbarimg --quiet --raw "$f"; done
```

#### qrencode (Generate QR for Testing)

```bash
# Generate QR code image
qrencode -o output.png "flag{test_value}"
# -o: output file

# Specify error correction level
qrencode -l H -o high_ecc.png "flag{test}"
# -l H: Level H (30% recovery)

# Generate ASCII QR for terminal
qrencode -t ANSI "flag{test}"
# -t ANSI: render in terminal using ANSI color codes

# UTF8 terminal output
qrencode -t UTF8 "flag{test}"

# Specific version (size)
qrencode -v 5 -o v5.png "data"
# -v 5: force Version 5 (37×37 modules)
```

#### Python: pyzbar and qrcode

```python
# Decode QR/barcode from image
from pyzbar.pyzbar import decode
from PIL import Image

img = Image.open('qr.png')
results = decode(img)
for r in results:
    print(f"Type: {r.type}")
    print(f"Data: {r.data.decode('utf-8', errors='replace')}")
    print(f"Rect: {r.rect}")    # bounding box
    print(f"Polygon: {r.polygon}")  # corner points

# Generate QR code
import qrcode
qr = qrcode.QRCode(
    version=1,
    error_correction=qrcode.constants.ERROR_CORRECT_H,
    box_size=10,
    border=4,
)
qr.add_data('flag{generated}')
qr.make(fit=True)
img = qr.make_image(fill_color="black", back_color="white")
img.save('output.png')

# Decode directly from URL or file path
import qrcode.image.svg
# For SVG QR generation
```

#### OpenCV for Damaged or Embedded QR Codes

```python
import cv2
import numpy as np

# Basic QR decode
img = cv2.imread('qr.png')
detector = cv2.QRCodeDetector()
data, vertices, straight = detector.detectAndDecode(img)
print(f"Decoded: {data}")
print(f"Corners: {vertices}")

# Preprocessing for low-quality/distorted QR
def preprocess_qr(img_path):
    img = cv2.imread(img_path)
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    # Adaptive threshold for uneven lighting
    thresh = cv2.adaptiveThreshold(
        gray, 255,
        cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
        cv2.THRESH_BINARY, 11, 2
    )
    # Morphological operations to clean noise
    kernel = np.ones((3,3), np.uint8)
    cleaned = cv2.morphologyEx(thresh, cv2.MORPH_CLOSE, kernel)
    return cleaned

# Detect and extract QR from larger image
def extract_qr(img_path):
    img = cv2.imread(img_path)
    detector = cv2.QRCodeDetector()
    # detectAndDecode returns straightened QR as third arg
    data, pts, straight_qr = detector.detectAndDecode(img)
    if straight_qr is not None:
        cv2.imwrite('extracted_qr.png', straight_qr)
    return data
```

---

### CTF-Specific Techniques

#### Repairing Damaged QR Codes

A common CTF pattern: a QR code with obscured finder patterns, corrupted format information, or data modules covered by a watermark/logo.

**Step 1 — Identify what is missing:**

```python
from PIL import Image
import numpy as np

img = np.array(Image.open('damaged.png').convert('L'))
# Threshold to binary
binary = (img < 128).astype(np.uint8)

# Check finder patterns (top-left: rows 0-6, cols 0-6 in module coords)
# Compute module size first
def estimate_module_size(binary_img):
    # Scan first row, find first dark run
    row = binary_img[0]
    runs = []
    current = row[0]
    count = 0
    for pixel in row:
        if pixel == current:
            count += 1
        else:
            runs.append((current, count))
            current = pixel
            count = 1
    # First dark run in finder = 1 module wide (the outer border start)
    # First 1-7-1 pattern = quiet zone + finder start
    return runs
```

**Step 2 — Reconstruct finder patterns:**

Finder patterns are fixed: 7×7 outer black, 5×5 inner white, 3×3 inner black. If the top-left finder is missing, you can paint it in at the correct location.

```python
def restore_finder(img_array, module_size, corner='TL'):
    ms = module_size
    pattern = np.array([
        [1,1,1,1,1,1,1],
        [1,0,0,0,0,0,1],
        [1,0,1,1,1,0,1],
        [1,0,1,1,1,0,1],
        [1,0,1,1,1,0,1],
        [1,0,0,0,0,0,1],
        [1,1,1,1,1,1,1],
    ])
    if corner == 'TL':
        r_off, c_off = 0, 0
    elif corner == 'TR':
        r_off, c_off = 0, img_array.shape[1] - 7*ms
    elif corner == 'BL':
        r_off, c_off = img_array.shape[0] - 7*ms, 0

    for r in range(7):
        for c in range(7):
            val = 0 if pattern[r][c] == 1 else 255
            img_array[r_off+r*ms:r_off+(r+1)*ms,
                      c_off+c*ms:c_off+(c+1)*ms] = val
    return img_array
```

**Step 3 — Try all 8 mask patterns if format info is corrupted:**

If the format information strip is unreadable, brute-force all 8 mask patterns × 4 ECC levels = 32 combinations:

```python
from pyzbar.pyzbar import decode
from PIL import Image
import qrcode

# For each mask pattern, un-apply it and try to decode
# This requires low-level QR manipulation — use a library like
# python-qrtools or implement manually
# Practical approach: use qr-research or quirc

# Install quirc (fast QR decoder with format info override)
# Or use zxing which is more tolerant of format info errors
```

#### Extracting QR Codes from Images

```bash
# If QR is embedded in a larger image, crop it first
convert input.png -crop WxH+X+Y cropped.png
# W, H: width and height of QR region
# X, Y: top-left corner offset

# Increase contrast to help decoder
convert input.png -threshold 50% bw.png
zbarimg --quiet --raw bw.png

# Try different thresholds
for t in 30 40 50 60 70; do
    convert input.png -threshold ${t}% /tmp/thresh.png
    result=$(zbarimg --quiet --raw /tmp/thresh.png 2>/dev/null)
    [ -n "$result" ] && echo "Threshold ${t}%: $result"
done

# Invert colors (white-on-black QR)
convert input.png -negate inverted.png
zbarimg --quiet --raw inverted.png

# Rescale tiny QR codes
convert small_qr.png -scale 400% enlarged.png
zbarimg --quiet --raw enlarged.png
```

#### Stacked/Hidden QR Codes

Some CTF challenges hide a QR code inside another image using steganography or color channels:

```bash
# Check individual color channels
convert input.png -channel R -separate red.png
convert input.png -channel G -separate green.png
convert input.png -channel B -separate blue.png
zbarimg --quiet --raw red.png
zbarimg --quiet --raw green.png
zbarimg --quiet --raw blue.png

# Check LSB plane (if QR hidden in LSBs)
python3 -c "
from PIL import Image
import numpy as np
img = np.array(Image.open('input.png'))
# Extract LSB of red channel
lsb = (img[:,:,0] & 1) * 255
Image.fromarray(lsb.astype(np.uint8)).save('lsb.png')
"
zbarimg --quiet --raw lsb.png
```

---

### Worked CTF Example: Reconstructing a QR Code

**Challenge:** An image contains a QR code with its top-right finder pattern replaced by a white square.

```python
from PIL import Image
import numpy as np
from pyzbar.pyzbar import decode

img = Image.open('damaged_qr.png').convert('RGB')
arr = np.array(img)

# Step 1: Estimate module size
# Count pixel width of QR code, determine version
height, width = arr.shape[:2]
# For a clean scan-ready image, module size ≈ image_width / (4V+17)
# Try to detect by finding the first transition in top-left row
gray = arr[:,:,0]
row = gray[4]  # scan a row inside top finder
transitions = np.where(np.diff(row > 128))[0]
# Module size ≈ first dark run width
module_size = transitions[0] + 1  # approximate

# Step 2: Determine QR version from total module count
version = (width // module_size - 17) // 4
print(f"Estimated version: {version}, module size: {module_size}px")

# Step 3: Reconstruct top-right finder pattern
ms = module_size
finder = np.array([
    [0,0,0,0,0,0,0],
    [0,255,255,255,255,255,0],
    [0,255,0,0,0,255,0],
    [0,255,0,0,0,255,0],
    [0,255,0,0,0,255,0],
    [0,255,255,255,255,255,0],
    [0,0,0,0,0,0,0],
])  # 0=black, 255=white in image

total_modules = 4 * version + 17
tr_col = (total_modules - 7) * ms  # top-right column offset

for r in range(7):
    for c in range(7):
        arr[r*ms:(r+1)*ms, (tr_col+c*ms):(tr_col+(c+1)*ms)] = finder[r][c]

# Step 4: Try to decode
repaired = Image.fromarray(arr)
repaired.save('repaired_qr.png')
results = decode(repaired)
for r in results:
    print(r.data.decode())
```

---

### Quick Recognition Reference

```
Symbol shape        → likely format
─────────────────────────────────────
Square, 3 finder    → QR Code
Square, L-border    → Data Matrix
Concentric squares  → Aztec Code
Circular, hexagonal → MaxiCode
Stacked rows        → PDF417
Vertical bars only  → 1D barcode (EAN, Code128, etc.)

Module count clues for QR:
21×21 = Version 1 (~25 chars alphanumeric)
25×25 = Version 2 (~47 chars)
29×29 = Version 3 (~77 chars)
...
177×177 = Version 40 (~4296 chars numeric)
```

---

**Related Topics**

- Reed-Solomon error correction — mathematical basis for QR/Data Matrix ECC; appears in storage and transmission CTF challenges
- Steganography in images — QR codes hidden in color channels, LSB planes, or overlaid transparently
- Image forensics and steganalysis — extracting embedded data from PNG/JPEG before barcode decode
- Galois Field arithmetic — GF(256) operations underlying QR Reed-Solomon; relevant to crypto challenges
- PDF forensics — PDF417 barcodes in document analysis challenges
- OCR and image preprocessing — `tesseract`, `OpenCV` thresholding for extracting text and symbols from images
- OSINT via QR codes — QR codes in real-world photos pointing to infrastructure or challenge URLs
- Format string analysis — QR format information bits, BCH codes protecting version/mask metadata