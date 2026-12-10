## Custom Alphabets and Non-Standard Base Encodings

### Underlying Concept: What Base Encoding Is

Base encoding maps binary data to a printable character set. The process is mechanical:

1. Take the input as a stream of bits
2. Divide the bit stream into groups of $\log_2(n)$ bits, where $n$ is the alphabet size
3. Map each group to a character in the alphabet

For standard Base64: groups of 6 bits → index into a 64-character alphabet. The alphabet itself is the only thing that varies between "standard" and "custom" encodings. Everything else — the bit-grouping, the padding logic, the output length formula — stays the same.

$$\text{output length} = \left\lceil \frac{\text{input bytes} \times 8}{\log_2(n)} \right\rceil$$

This is the key insight CTF authors exploit: if you swap the alphabet, the structure of the encoding is identical, but automated tools fail because they expect the standard character set.

---

### Standard Alphabets as Baseline

Before recognizing non-standard encodings, internalize the standard ones:

|Encoding|Alphabet|Bits/char|Padding|
|---|---|---|---|
|Base64|`A-Z a-z 0-9 + /`|6|`=`|
|Base64url|`A-Z a-z 0-9 - _`|6|sometimes omitted|
|Base32|`A-Z 2-7`|5|`=`|
|Base32hex|`0-9 A-V`|5|`=`|
|Base16 (Hex)|`0-9 A-F`|4|none|
|Base85 (ASCII85)|`!` to `u` (printable)|~6.4|`z` for null word|
|Base58|`1-9 A-H J-N P-Z a-k m-z`|~5.86|none|

**Key Point:** Base58 deliberately removes visually ambiguous characters: `0` (zero), `O` (capital o), `I` (capital i), `l` (lowercase L). This is why it is used in Bitcoin addresses — human transcription error prevention, not security.

---

### Recognizing Non-Standard Encodings

The challenge author has swapped the alphabet. Your task is to detect that something is base-encoded, then figure out the custom alphabet.

**Recognition signals:**

|Signal|Interpretation|
|---|---|
|Output length is ~1.33× input length|Likely base64-family (6 bits/char)|
|Output length is ~1.6× input length|Likely base32-family (5 bits/char)|
|Character set size exactly 64, 32, 16, 58, 85|Matches a known base|
|Uniform character distribution|Consistent with base encoding|
|Trailing `=` or `==`|Padding → base32 or base64 family|
|No `+`, `/`, but has `-`, `_`|Base64url variant|
|Printable ASCII only, no spaces|Base85 or custom base64|
|Only uppercase + digits|Possibly base32 variant or custom|

**How to count the character set:**

```bash
echo "encoded_string" | fold -w1 | sort -u | tr -d '\n' | wc -c
```

- `fold -w1` — splits each character onto its own line
- `sort -u` — deduplicates
- `tr -d '\n'` — removes newlines so `wc -c` counts characters, not lines

If the result is 64, 32, 58, or 85, you have your candidate encoding.

---

### Custom Base64 Alphabets

The most common CTF variant. The author defines a 64-character alphabet, encodes data with it, and expects you to figure out the substitution.

**Two sub-cases:**

**Case 1 — Alphabet is given in the challenge.** The challenge says something like: "Encoded with alphabet `zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA0123456789+/`". Decode by replacing each character with its standard Base64 equivalent.

**Case 2 — Alphabet must be inferred.** No alphabet given. You must derive it from context, known plaintext, or structural analysis.

---

### Decoding with a Known Custom Alphabet: Method

Given:

- Custom alphabet: `custom_alpha` (64 chars)
- Standard alphabet: `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/`

The mapping is: `custom_alpha[i]` encodes what `standard_alpha[i]` encodes. To decode:

1. For each character in the ciphertext, find its index in `custom_alpha`
2. Substitute the character at that index in `standard_alpha`
3. Feed the result to a standard Base64 decoder

**Python implementation:**

```python
import base64

custom_alpha = "zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA0123456789+/"
std_alpha    = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

ciphertext = "SOME_ENCODED_STRING=="

# Build translation table: custom char → standard char
table = str.maketrans(custom_alpha, std_alpha)

# Translate to standard Base64
std_b64 = ciphertext.translate(table)

# Decode normally
decoded = base64.b64decode(std_b64)
print(decoded)
```

- `str.maketrans(a, b)` — builds a character-level substitution map from `a` to `b`, one-to-one by index position
- `.translate(table)` — applies the map to every character in the string in O(n)
- After translation the string is valid standard Base64, so `b64decode` works normally

---

### CyberChef: Alphabet Field

CyberChef's `From Base64` operation exposes an **Alphabet** parameter. Replace the default alphabet string with your custom one. The rest of the decode logic is unchanged.

**Steps:**

1. Add `From Base64` operation
2. Click the alphabet field (default: `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/`)
3. Paste your custom alphabet
4. Enable or disable "Remove non-alphabet chars" as needed

This works identically for `From Base32` — the alphabet field is present there too.

---

### Inferring an Unknown Custom Alphabet

When the alphabet is not given, use structural and frequency analysis.

#### Known Plaintext Attack

If you know or can guess any part of the plaintext (e.g., the flag format is `CTF{`), you can map backwards.

Base64 encodes 3 bytes → 4 characters. If the flag starts with `CTF{`:

```
C = 0x43, T = 0x54, F = 0x46, { = 0x7B
```

In binary:

```
01000011 01010100 01000110 → 010000 110101 010001 000110
= indices 16, 53, 17, 6
```

In standard Base64 those indices map to: `Q`, `1`, `R`, `G` → standard encoding of `CTF` is `Q1RG`.

If the ciphertext starts with something other than `Q1RG`, the difference tells you which custom characters map to `Q`, `1`, `R`, `G` at those positions.

[Inference] This approach works cleanly only when you can align plaintext to ciphertext boundaries (3-byte blocks). Partial alignment requires careful bit arithmetic. Behavior depends on knowing the exact plaintext start.

#### Frequency Analysis on the Alphabet

For large ciphertexts, count character frequencies. Base64-encoded English text has a non-uniform character distribution that mirrors the frequency of 6-bit index values in the source data. This is a weak signal but can help narrow down alphabet assignments.

#### Positional Constraints

Base64 padding `=` always appears at the end and always represents index 0 padding, not a data character. If the custom encoding uses `=` for padding, the padding character is not part of the 64-char data alphabet — this eliminates it from consideration.

---

### Base85 / ASCII85

Base85 encodes 4 bytes as 5 characters, using 85 printable ASCII characters.

$$ \text{efficiency} = \frac{4 \text{ bytes}}{5 \text{ chars}} = 80% $$

Compare to Base64's $\frac{3}{4} = 75%$. Base85 is denser.

**Standard ASCII85 alphabet:** characters `!` (0x21) through `u` (0x75) — 85 consecutive ASCII values.

**Special case:** four zero bytes `\x00\x00\x00\x00` are encoded as `z` instead of `!!!!!` — a single-character shorthand.

**Adobe variant** wraps output in `<~` ... `~>` delimiters. Seeing these in a challenge is an unambiguous signature.

**Python decode:**

```python
import base64

encoded = b"<~87cURD]j7BEbo80~>"
decoded = base64.a85decode(encoded, adobe=True)
# adobe=True strips the <~ ~> wrappers and handles the z shorthand
print(decoded)
```

**CyberChef:** `From Base85` operation. Select the alphabet variant from the dropdown (ASCII85, Base85, or RFC 1924).

**RFC 1924 / Base85 for IPv6:** uses a different alphabet — `0-9 A-Z a-z ! # $ % & ( ) * + - ; < = > ? @ ^ _ { | } ~`. Seen occasionally in CTFs themed around network data.

---

### Base58

Base58 has no padding and uses an alphabet designed to avoid ambiguous characters.

**Standard Base58 (Bitcoin) alphabet:**

```
123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz
```

Note the absence of: `0`, `O`, `I`, `l`.

**Ripple Base58 alphabet** (different ordering):

```
rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz
```

Same characters, different index mapping. A string encoded with Bitcoin Base58 decoded against Ripple Base58 produces garbage — the alphabet ordering matters, not just the character set.

**Identifying Base58:**

- ~1.37× input length expansion
- No `0`, `O`, `I`, `l` characters present
- No padding characters

**Python decode:**

```python
# pip install base58
import base58

decoded = base58.b58decode("3yZe7d")
print(decoded)

# For Bitcoin addresses with checksum verification:
decoded_checked = base58.b58decode_check("1A1zP1eP5QGefi2DMPTfTL5SLmv7Divf")
```

**Manual Base58 decode (no library):**

```python
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def b58decode(s):
    num = 0
    for char in s:
        num = num * 58 + ALPHABET.index(char)
    # Convert integer to bytes
    result = num.to_bytes((num.bit_length() + 7) // 8, 'big')
    # Handle leading 1s (represent leading zero bytes)
    pad = len(s) - len(s.lstrip('1'))
    return b'\x00' * pad + result
```

- Each character contributes its index value in a base-58 positional number system
- Leading `1` characters in Base58 represent leading zero bytes (they encode index 0)
- `num.to_bytes(...)` converts the accumulated integer back to a byte array

---

### Base32 Variants

Standard Base32 uses `A-Z2-7`. Variants seen in CTFs:

|Variant|Alphabet|
|---|---|
|Standard|`ABCDEFGHIJKLMNOPQRSTUVWXYZ234567`|
|Base32hex|`0123456789ABCDEFGHIJKLMNOPQRSTUV`|
|z-base-32|`ybndrfg8ejkmcpqxot1uwisza345h769`|
|Crockford Base32|`0123456789ABCDEFGHJKMNPQRSTVWXYZ`|
|Custom|Any 32-char set defined by challenge|

**Recognizing Base32:**

- Output is all uppercase (usually) with possible digits
- Length divisible by 8 (with padding) or fitting $\lceil n \times 8/5 \rceil$
- Trailing `======` (up to 6 `=` for Base32 vs. max 2 for Base64)

**Python decode with custom alphabet:**

```python
import base64

# Crockford Base32 → standard Base32 mapping
crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
standard  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

ciphertext = "91JPRV3F41BPYWKCCGGG"

table = str.maketrans(crockford, standard)
std_b32 = ciphertext.translate(table)

# base64.b32decode requires uppercase and correct padding
pad = (8 - len(std_b32) % 8) % 8
decoded = base64.b32decode(std_b32 + "=" * pad)
print(decoded)
```

- Padding is computed as the number of `=` characters needed to make the string length a multiple of 8
- `(8 - len % 8) % 8` handles the case where the string is already correctly padded (mod 8 = 0 → 0 padding needed)

---

### Base62 and Base91

**Base62:** uses `0-9 A-Z a-z` (62 chars). No padding. Common in URL shorteners and occasionally in CTFs as an obfuscation layer.

No standard library support — implement manually:

```python
ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

def b62decode(s):
    num = 0
    for char in s:
        num = num * 62 + ALPHABET.index(char)
    return num.to_bytes((num.bit_length() + 7) // 8, 'big')
```

**Base91:** uses 91 printable ASCII characters, encodes 13 bits per 2-character pair. More efficient than Base64 but irregular. Identified by the presence of unusual punctuation in ciphertext (`~`, `|`, `<`, `>`, `!`).

```bash
# Command-line Base91 decode (BlackArch / AUR: base91)
echo "encoded" | base91 -d
```

---

### CTF Workflow for Unknown Base Encoding

```mermaid
flowchart TD
    A[Receive encoded string] --> B[Count unique characters]
    B --> C{Char count}
    C -->|16| D[Hex / Base16]
    C -->|32| E[Base32 variant]
    C -->|58| F[Base58]
    C -->|64| G[Base64 variant]
    C -->|85| H[Base85 / ASCII85]
    C -->|62| I[Base62]
    C -->|other| J[Custom base-N or not base encoding]
    E --> K[Check alphabet vs known Base32 variants]
    G --> L[Check alphabet vs known Base64 variants]
    K --> M[Translate to standard → decode]
    L --> M
    F --> N[Try Bitcoin then Ripple alphabet]
    H --> O[Check for adobe delimiters]
```

---

### Worked Example: Full Unknown Alphabet Recovery

**Challenge input:**

```
Zc3JZb4NZb3JXn3MZb4NZc3JZb4N
```

**Step 1 — Count unique characters:**

```bash
echo "Zc3JZb4NZb3JXn3MZb4NZc3JZb4N" | fold -w1 | sort -u | tr -d '\n'
# → 3 4 J M N X Z b c n  → 10 unique chars
```

10 unique characters is too few for Base64 (needs 64). But this is a short string — it may only use a subset of the full alphabet. The string is also 30 characters long, not a clean multiple of 4 (Base64) or 8 (Base32). Try other interpretations.

**Step 2 — Check if it is Base32:** 30 characters × 5 bits = 150 bits. 150 / 8 = 18.75 → not clean. With 2 chars of padding → 32 chars × 5 = 160 bits / 8 = 20 bytes. Plausible.

**Step 3 — Identify alphabet by character inspection:** Characters seen: `Z c 3 J b 4 N X n M`. These are all valid Base32hex characters (`0-9 A-V`... no, they include lowercase). Try z-base-32: `ybndrfg8ejkmcpqxot1uwisza345h769`. Check if all characters appear in z-base-32.

`Z` — not in z-base-32 (uppercase). Possibly the challenge uses a custom variant with case variation.

**Step 4 — Try CyberChef `From Base32` with modified alphabet.** Paste the suspected 32-char alphabet in the alphabet field, toggle case sensitivity, observe output. Iterate.

**Conclusion:** The recovery process is iterative — form a hypothesis about the base and alphabet, attempt decode, evaluate whether the output looks like structured data (flag format, English text, known magic bytes). Repeat until resolved.

---

### Quick Reference: Python One-Liners

```python
# Standard Base64
import base64; base64.b64decode("SGVsbG8=")

# Custom Base64 alphabet
import base64; base64.b64decode("SGVsbG8=", altchars=b"-_")  # only swaps + and /

# Base32
base64.b32decode("JBSWY3DPEB3W64TMMQ======")

# Hex
bytes.fromhex("48656c6c6f")

# Base85 (Adobe)
base64.a85decode(b"<~87cURD]j7BEbo80~>", adobe=True)

# Base58 (requires base58 package)
import base58; base58.b58decode("Cn8eVZg")

# Custom alphabet translate + decode
import base64; base64.b64decode("ciphertext".translate(str.maketrans(custom, standard)))
```

---

**Related Topics:**

- Entropy analysis to distinguish encrypted from encoded data
- Base64 padding mechanics and length inference
- Classical substitution ciphers (Caesar, Atbash, ROT13) as alphabet permutations
- XOR with base-encoded keys
- Scripting multi-layer decode loops in Python
- Identifying encodings from magic bytes and file signatures
- Base conversion arithmetic and positional number systems
- Steganography using custom encoding to hide data in character choice

