## ECB Penguin Attack and Block Pattern Analysis

### Underlying Concept: Determinism as a Leak Channel

ECB's defining (and only) operation is independent per-block encryption: $C_i = E_K(P_i)$, with no chaining, no IV, no positional mixing between blocks. The cryptographic consequence is narrow but severe — **identical plaintext blocks under the same key always produce identical ciphertext blocks**, and the position of those blocks in the output preserves the position of the repeated pattern in the input.

This means ECB does not actually hide structure; it only hides content. Confidentiality of individual block values is preserved (you can't invert $E_K$ without the key), but **structural/statistical relationships between blocks survive encryption unchanged**. The "ECB penguin" is the canonical demonstration of this: when you encrypt a bitmap image in ECB mode, large uniform-color regions (sky, background, a penguin's white belly) consist of many repeated identical 16-byte plaintext blocks, which become many repeated identical ciphertext blocks, so the outline of the original image remains visually recognizable in the ciphertext.

### What the Challenge Looks Like / How to Recognize It

- A challenge directly provides an **encrypted BMP/PPM/raw-pixel image** and asks you to "decrypt" it or simply asks what's depicted — the giveaway is usually that they specifically chose an uncompressed bitmap format, because compression (PNG, JPEG) removes the redundancy ECB needs to leak.
- A binary/hex/base64 blob (not necessarily an image) where you can visually or programmatically spot **repeated 16-byte chunks** at regular or semi-regular offsets.
- A web service or "encryption oracle" that lets you submit arbitrary plaintext and returns ciphertext, where submitting long runs of a repeated character (e.g., `"A"*64`) produces an obviously repeating ciphertext pattern.
- Challenge naming/flavor text mentioning "penguin," "ECB," "block cipher," or showing a deliberately blocky/pixelated-looking corrupted image as a hint image.

### Why It Works at a Low Level

Block independence means ECB has **zero diffusion across blocks** — diffusion (the property that a small input change should affect the entire output unpredictably) is something AES itself provides within a single 16-byte block, but the *mode* is responsible for diffusion *across* blocks, and ECB deliberately provides none. Each block's ciphertext is purely a function of that block's plaintext and the key:

$$P_i = P_j \implies C_i = C_j \quad \text{(for fixed } K\text{)}$$

For images, pixel data is highly spatially redundant — neighboring pixels, and especially large flat-color regions, repeat the same byte sequences many times over. Once you tile that data into 16-byte blocks, a large monochrome region becomes dozens or hundreds of identical plaintext blocks, all mapping to the same ciphertext block. The result is that **block-level equality is preserved as a queryable, visible property of the ciphertext**, even though block-level *content* is hidden. This is fundamentally a frequency/pattern-analysis weakness, conceptually related to classical cryptanalysis against substitution ciphers — ECB is essentially a 128-bit-alphabet substitution cipher, and substitution ciphers leak via repeated symbol patterns exactly the same way.

### Block Pattern Analysis — General Technique

Beyond images, the same principle applies to any ECB ciphertext: scan for repeated fixed-size chunks.

#### Step 1: Determine block size

If unknown (rare in practice — it's 16 bytes for AES), submit increasing-length inputs of a repeated byte to an encryption oracle and watch for the ciphertext length to jump in fixed increments; the increment size is the block size.

#### Step 2: Confirm ECB

Submit a plaintext containing **two identical blocks back-to-back** (e.g., 32 bytes of `A`) and check whether the corresponding 16-byte ciphertext chunks are identical. If yes, ECB is confirmed (CBC/CTR/CFB/OFB would not produce this, since each depends on prior state).

```python
from Crypto.Cipher import AES

def is_ecb(ciphertext: bytes, block_size: int = 16) -> bool:
    blocks = [ciphertext[i:i+block_size] for i in range(0, len(ciphertext), block_size)]
    return len(blocks) != len(set(blocks))  # duplicate block => ECB
```

`block_size` defaults to 16 because that's AES's fixed block size regardless of key length (128/192/256-bit keys all use 16-byte blocks — only the key schedule/round count changes). `set(blocks)` collapses duplicates; if the count shrinks, a repeat exists.

#### Step 3: For images — visual reconstruction without decryption

You don't need the key to "break" the penguin attack in the sense of recovering the image's visual structure — you only need to **re-render the ciphertext bytes as pixel data using the original image's header/dimensions**. The encryption preserves block-equality, and block-equality at the same spatial position as the original flat-color regions is enough for the human eye to reconstruct the outline.

```mermaid
flowchart TD
    A["Original Bitmap (svg_diagram)"] --> B["Split into 16-byte pixel blocks"]
    B --> C["Many blocks identical (flat color regions)"]
    C --> D["AES-ECB encrypts each block independently"]
    D --> E["Identical plaintext blocks -> identical ciphertext blocks"]
    E --> F["Re-render ciphertext bytes as pixels using original header"]
    F --> G["Outline/shape of original image still visible"]
```

Practical steps:
1. Identify the file format header (BMP has a well-documented fixed-size header; the pixel data follows at a known offset).
2. Strip/preserve the header, treat the remaining bytes as the ciphertext you were given.
3. Reassemble header + ciphertext bytes into a valid image file (matching original dimensions/bit-depth) so an image viewer renders the ciphertext bytes directly as pixels.
4. View the result — the silhouette of the original image is visible because regions of repeated ciphertext blocks render as regions of repeated (but wrong) pixel colors, preserving spatial structure.

```python
# Conceptual pattern, not a complete working script — verify against the actual
# file format and header offsets of the specific challenge file before running.
with open("header_source.bmp", "rb") as f:
    header = f.read(54)  # standard BMP header size; verify per-file
with open("ciphertext.bin", "rb") as f:
    pixel_ciphertext = f.read()
with open("reconstructed.bmp", "wb") as f:
    f.write(header + pixel_ciphertext)
```

[Inference] The exact header length and field offsets depend on the specific bitmap variant (e.g., BMP `BITMAPINFOHEADER` vs `BITMAPV5HEADER`); always inspect the actual file's header bytes (e.g., with `xxd` or `file`) rather than assuming a fixed 54-byte offset applies universally.

#### Step 4: For non-image ciphertext — repeated-block detection at scale

For generic ciphertext (cookies, tokens, encrypted blobs), the workflow is the same `set()`-based duplicate check, often combined with positional analysis: if duplicate blocks appear at regular intervals matching a known plaintext structure (e.g., a repeated field name in a serialized format), that confirms both ECB mode and gives hints about plaintext layout, even without decrypting anything.

### Worked Example Pattern: Detecting + Visually Exploiting ECB on an Image

1. Receive `flag.enc` (raw encrypted bytes, no header) plus a hint that it's a BMP image of fixed known dimensions.
2. Compute expected pixel-data size from the known dimensions (width × height × bytes-per-pixel, accounting for BMP row padding to 4-byte boundaries).
3. Confirm the encrypted blob length is a multiple of 16 (AES block size) and roughly matches expected pixel-data size — supports the "this is ECB-encrypted raw pixel data" theory.
4. Construct a minimal valid BMP header for those dimensions/bit-depth (using a reference image of the same size, or hand-built per the BMP spec).
5. Concatenate header + encrypted blob, save as `.bmp`, open in an image viewer.
6. Visible shapes/silhouette in the "decrypted-looking" image confirm ECB and may directly reveal the flag (e.g., flag text rendered as an image) or a recognizable shape/QR-like pattern worth further OSINT/stego follow-up.

### CyberChef Workflow (fast manual analysis)

For quick interactive triage without writing a script: load ciphertext as input, use the "**Detect File Type**" or manual hex view to check block alignment, then "**AES Decrypt**" recipe with mode set to ECB (even without the correct key, observing whether output still shows printable/structured patches can sometimes hint at success) — primarily useful once you already suspect ECB and want to test candidate keys quickly, rather than for the initial pattern-detection step itself, which is better done with `set()`-based duplicate scanning or `xxd`/hex-diffing.

### Common Tools

- `xxd file.bin | sort | uniq -c | sort -rn` — quick command-line repeated-line detection on hex-dumped output (each line typically represents 16 bytes by default `xxd` formatting, which conveniently aligns with the AES block size).
- Python + `pycryptodome` for scripted block-equality checks and oracle-based ECB confirmation.
- CyberChef for visual/interactive hex inspection and quick AES operations.
- Any standard image viewer, once header reconstruction is done, for the penguin-style visual reveal.
- `binwalk` / `file` for confirming/identifying the underlying file format before header reconstruction.

### Conclusion

The ECB penguin attack is not really a "decryption" in the cryptanalytic sense — no key is recovered, no plaintext byte values are computed from ciphertext byte values. It is a **side-channel via block-equality leakage**: ECB hides content but not structure, and image data (or any sufficiently redundant data) has enough structure that the leak alone is informationally devastating. The core CTF instinct to build: whenever ciphertext length is a clean multiple of 16 and especially when the data is known/suspected to represent something visually or structurally redundant (images, repeated JSON/XML fields, repeated protocol headers), check for duplicate 16-byte blocks before attempting any key-based attack — it's a near-zero-cost check that often resolves the challenge immediately or strongly directs the next step.

**Related Topics**
- ECB Byte-at-a-Time Decryption (oracle-based full plaintext recovery, building on the same block-independence property)
- Block Cipher Mode Identification Heuristics (general triage workflow across ECB/CBC/CTR/GCM)
- BMP/PPM File Format Internals (header parsing, relevant to reconstructing images from raw pixel ciphertext)
- Steganography vs Encryption-Leakage Visual Artifacts (distinguishing genuine stego payloads from ECB-pattern leakage)
- Frequency Analysis in Classical Ciphers (conceptual ancestor of block-pattern analysis)
- Chosen-Plaintext Attacks Against Encryption Oracles (general CPA framing, of which ECB byte-at-a-time is a specific instance)