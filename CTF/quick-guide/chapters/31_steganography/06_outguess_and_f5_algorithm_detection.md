## Steganography — Outguess and F5 Algorithm Detection

### Conceptual Foundation

JPEG steganography tools embed data by manipulating quantized DCT (Discrete Cosine Transform) coefficients rather than raw pixel values, because JPEG compression discards spatial-domain data during quantization. Any embedding done in pixel space would be destroyed by re-compression, so tools like Outguess and F5 operate on the coefficients that survive the JPEG pipeline.

$$
F(u,v) = \frac{1}{4}C(u)C(v)\sum_{x=0}^{7}\sum_{y=0}^{7} f(x,y)\cos\left[\frac{(2x+1)u\pi}{16}\right]\cos\left[\frac{(2y+1)v\pi}{16}\right]
$$

Each 8×8 block produces 64 DCT coefficients, quantized against a table, then entropy-coded. Steganographic embedding modifies the least-significant bits (LSBs) of selected non-zero, non-DC coefficients after quantization.

### Outguess

**How it works:**
Outguess embeds data in the LSBs of DCT coefficients, skipping coefficients with value 0 or 1 (since flipping these would change statistical distributions in easily detectable ways). It selects embedding positions using a pseudorandom number generator (PRNG) seeded by a password, then in later versions applies a correction step: after embedding, it adjusts *unused* coefficients to preserve the global histogram of DCT coefficient values, specifically to counter first-order statistical attacks (like the chi-square test).

**Why detection works at a low level:**
Outguess's correction step preserves the *global* histogram but cannot preserve *higher-order statistics* — relationships between coefficients (spatial correlation, blockiness patterns) are disturbed even though the marginal distribution looks untouched. This is the exploitable weakness.

- **Chi-square attack [Unverified — effectiveness depends on tool version and embedding rate]:** Compares expected vs. observed frequency of coefficient value pairs (values that differ only in LSB, e.g., 2k and 2k+1). Naive LSB embedding equalizes pairs of values (PoVs — Pairs of Values), producing a signature detectable via:

$$
\chi^2 = \sum_{i} \frac{(O_i - E_i)^2}{E_i}
$$

  Outguess's histogram correction was specifically designed to defeat this test on the *first-order* level, so plain chi-square attacks often fail against Outguess. [Inference] This means chi-square-based tools may report low or no detection even when data is present, because Outguess was built to defeat that specific test.

- **Extended/blockiness-based detection:** Tools that measure block artifact discontinuities across 8×8 boundaries can detect Outguess because histogram correction doesn't preserve inter-block smoothness statistics. This is the basis of several academic detection methods referenced in steganalysis literature. [Unverified — I cannot verify specific detection tool implementations without checking current source]

**What the challenge looks like:**
A JPEG file, often with an unusually clean or synthetic-looking chi-square profile, sometimes a password hint, sometimes brute-forceable via a wordlist.

**Recognition cues:**
- File is JPEG (Outguess targets JPEG and PPM/PNM specifically)
- Challenge mentions "hidden message," "password," or gives a suspicious image with normal visual appearance
- `file`, `exiftool`, `binwalk` show no obvious appended data (ruling out simple file-concatenation stego)

**Tooling:**

```bash
outguess -r suspect.jpg output.txt
```
- `-r` = retrieve mode, extracts embedded data assuming no password (or with `-k password` if known)

```bash
stegdetect suspect.jpg
```
- `stegdetect` runs statistical tests (including chi-square variants) tuned to detect Outguess, F5, JSteg, and Invisible Secrets signatures. [Unverified — exact algorithm coverage depends on stegdetect version; I do not have access to confirm current detection accuracy]

```bash
stegbreak -t p -f wordlist.txt suspect.jpg
```
- `-t p` = specify JPHide/Outguess test
- `-f` = wordlist file for password brute-forcing against the extraction key

### F5 Algorithm

**How it works:**
F5 improves on Outguess and earlier LSB tools by using **matrix encoding**, which reduces the number of coefficient changes needed per bit of embedded data. Instead of flipping one coefficient per bit, matrix encoding embeds $k$ bits into $2^k - 1$ coefficients by changing at most one coefficient — improving embedding efficiency and reducing the statistical footprint per bit.

F5 also uses **permutative straddling**: it spreads the embedded bits pseudorandomly across the entire image (via a password-seeded PRNG) rather than sequentially, so the modification isn't concentrated in one region.

Critically, instead of flipping LSBs directly (which can produce detectable "value pair" artifacts), F5 **decrements the absolute value of the coefficient** when a bit needs to change (moving from value $|v|$ to $|v|-1$). If this causes a coefficient to become 0, F5 treats this as "shrinkage" and re-embeds that bit elsewhere, skipping the emptied coefficient in future embedding.

**Why detection works at a low level:**
The decrement-based embedding of F5 systematically shifts the *histogram of non-zero coefficients* — it decreases the count of coefficients with larger absolute values and increases the count near zero, because embedding always moves values toward zero (never away). This directional bias is the fingerprint.

- **Histogram-based / calibration attack (Fridrich et al.) [Unverified — I cannot confirm the exact statistical model without directly citing the original paper, which I do not have access to verify here]:** Estimates the *original* (pre-embedding) coefficient histogram by re-compressing a cropped/shifted version of the image (a "calibration" image assumed close to stego-free), then compares it against the actual histogram of the suspect image. A systematic decrease in coefficient magnitudes relative to the calibrated estimate indicates F5 embedding.
- The shrinkage phenomenon (coefficients hitting zero and being skipped) also creates a statistically unusual concentration of zero-valued AC coefficients compared to typical JPEG compression at a given quality level.

**What the challenge looks like:**
JPEG image, often larger embedded payload relative to Outguess challenges since F5 has higher embedding capacity due to matrix encoding efficiency.

**Recognition cues:**
- JPEG file, message capacity seems high relative to file size (F5's efficiency allows denser embedding)
- Chi-square attacks alone tend to fail against F5 (matrix encoding avoids the classic PoV signature), so a negative chi-square result does not rule out F5. [Inference] If a JPEG is suspected of steganography but chi-square analysis is clean, F5 is a reasonable next hypothesis given its resistance to that specific test.

**Tooling:**

```bash
stegdetect -tf suspect.jpg
```
- `-t f` = restrict detection to F5-signature tests specifically (reduces false positives from unrelated tests)

There is no universally reliable open-source one-command F5 *extractor* without the embedding password; F5's own reference implementation (Java, by Andreas Westfeld) is typically used for extraction when a password is known or guessed:

```bash
java Extract -p password suspect.jpg
```
- `-p` = password used during embedding (required for PRNG seed reproduction)

### Worked Example Pattern

1. Run `file`, `exiftool -a suspect.jpg`, and `binwalk suspect.jpg` first — rule out trivial appended-data steganography before assuming DCT-domain embedding.
2. Run `stegdetect suspect.jpg` to get an initial signature hint (Outguess vs. F5 vs. JSteg).
3. If Outguess is suspected, attempt `outguess -r` with no password; if it fails, use `stegbreak` with rockyou.txt or a challenge-specific wordlist.
4. If F5 is suspected and no password is given in the challenge, check for it hidden elsewhere (metadata, another stego layer, challenge description) — F5 challenges in CTFs often supply the password out-of-band since brute-forcing F5's matrix-encoded payload without it is computationally impractical for a timed competition. [Inference] This is a reasonable assumption for CTF design, not a property of the algorithm itself.
5. Once extracted, the output is often a raw file requiring a secondary decoding step (base64, another stego layer, or a flag string directly).

Steganography detection pipeline (svg_diagram):

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 320">
\<style\>
.box { fill: #1e293b; stroke: #64748b; stroke-width: 1.5; }
.txt { fill: #f1f5f9; font-family: monospace; font-size: 12px; }
.title { fill: #38bdf8; font-family: monospace; font-size: 13px; font-weight: bold; }
.arrow { stroke: #94a3b8; stroke-width: 1.5; marker-end: url(#arrowhead); fill: none; }
\</style\>
<text x="20" y="24" class="title">Stego Detection Pipeline (svg_diagram)</text>

<rect x="20" y="45" width="160" height="45" class="box" rx="4" />
<text x="30" y="63" class="txt">file / exiftool /</text>
<text x="30" y="78" class="txt">binwalk suspect.jpg</text>

<rect x="220" y="45" width="160" height="45" class="box" rx="4" />
<text x="230" y="63" class="txt">stegdetect suspect.jpg</text>
<text x="230" y="78" class="txt">(signature hints)</text>

<line x1="180" y1="67" x2="220" y2="67" class="arrow" />

<rect x="420" y="0" width="180" height="45" class="box" rx="4" />
<text x="430" y="18" class="txt">Chi-square clean +</text>
<text x="430" y="33" class="txt">high capacity → F5?</text>

<rect x="420" y="90" width="180" height="45" class="box" rx="4" />
<text x="430" y="108" class="txt">PoV signature +</text>
<text x="430" y="123" class="txt">flagged → Outguess?</text>

<line x1="380" y1="55" x2="420" y2="25" class="arrow" />
<line x1="380" y1="80" x2="420" y2="112" class="arrow" />

<rect x="640" y="0" width="110" height="45" class="box" rx="4" />
<text x="650" y="18" class="txt">F5 Extract</text>
<text x="650" y="33" class="txt">(need password)</text>

<rect x="640" y="90" width="110" height="45" class="box" rx="4" />
<text x="650" y="108" class="txt">outguess -r</text>
<text x="650" y="123" class="txt">or stegbreak</text>

<line x1="600" y1="22" x2="640" y2="22" class="arrow" />
<line x1="600" y1="112" x2="640" y2="112" class="arrow" />

<rect x="220" y="220" width="300" height="60" class="box" rx="4" />
<text x="230" y="240" class="txt">Extracted payload requires secondary</text>
<text x="230" y="255" class="txt">decoding: base64 / nested stego /</text>
<text x="230" y="270" class="txt">raw flag string</text>

<line x1="695" y1="45" x2="450" y2="220" class="arrow" />
<line x1="695" y1="135" x2="450" y2="220" class="arrow" />
</svg>

### Statistical Detection Logic Flow

```mermaid
flowchart TD
    A[Suspect JPEG] --> B{Run stegdetect}
    B -->|PoV histogram anomaly| C[Outguess suspected]
    B -->|Clean chi-square, high density| D[F5 suspected]
    B -->|No signature| E[Consider JSteg, LSB-in-pixel, or non-stego]
    C --> F{Password known?}
    F -->|Yes| G[outguess -r -k password]
    F -->|No| H[stegbreak -t p -f wordlist]
    D --> I{Password known?}
    I -->|Yes| J[F5 Extract -p password]
    I -->|No| K[Check challenge metadata / description for key]
    G --> L[Decode extracted payload]
    H --> L
    J --> L
    K --> L
```

### Key Points

- Outguess defeats first-order chi-square attacks via histogram correction but remains vulnerable to higher-order/blockiness-based statistical tests. [Unverified — specific tool accuracy depends on implementation and image characteristics]
- F5 uses matrix encoding and permutative straddling to minimize the number of coefficient changes, evading naive PoV-based detection, but its consistent decrement-toward-zero embedding creates a detectable histogram shift.
- `stegdetect` is the standard first-pass triage tool for both, but a negative result does not rule out either algorithm with certainty. [Inference] This follows from the fact that statistical steganalysis tools are tuned to specific signatures and may miss variants or low embedding rates.
- CTF challenges typically supply passwords out-of-band rather than expecting brute-force of the full keyspace, since matrix-encoded/PRNG-seeded extraction without the key is not practical within a competition timeframe. [Inference]

### Next Steps

- **Related Topics:** JSteg and sequential LSB detection; LSB steganography in PNG/BMP (spatial domain) vs. DCT-domain steganography; StegoHunt and StegExpose automated detection suites; zsteg for PNG/BMP CTF challenges; chi-square attack mathematical derivation in depth; calibration-based steganalysis (Fridrich's methodology) for JPEG; steganography in audio (LSB in WAV, echo hiding); polyglot files combining steganography with file-format exploitation.