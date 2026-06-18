## Base16, Base32, Base64, Base85, Base58 Encoding and Decoding

### The Concept: Encoding as Alphabet Mapping

Encoding schemes are not encryption. They are **reversible transformations** that map arbitrary binary data to a restricted set of printable characters. The core problem they solve: binary data contains bytes with values 0–255, but many transmission protocols (email, URLs, JSON, terminal output) only handle a subset of ASCII safely.

Every base-N encoding answers the same question: *how many bits can one character of my alphabet represent?*

$$\text{bits per character} = \log_2(N)$$

So Base64 uses $\log_2(64) = 6$ bits per character. Base16 uses 4. This determines how much the encoded output expands relative to the input.

The expansion ratio for encoding $b$ bytes is:

$$\text{encoded length} = \left\lceil \frac{b \times 8}{\log_2(N)} \right\rceil$$

with padding added to align to block boundaries.

---

### Base16 (Hexadecimal)

#### Alphabet and Structure

Alphabet: `0123456789ABCDEF` (16 characters, 4 bits each)

Each byte (8 bits) maps to exactly 2 hex characters. No padding is needed. Output length is always exactly $2b$ for $b$ input bytes.

```
Input byte: 0xCA = 11001010
Upper nibble: 1100 = C
Lower nibble: 1010 = A
→ "CA"
```

#### CTF Recognition

- Strings of `[0-9a-fA-F]` with even length
- Common lengths: 32 chars = MD5, 40 = SHA1, 64 = SHA256
- Often labeled as "hex-encoded" or embedded raw in source code
- File headers in hex: `89504E47` = PNG, `FFD8FF` = JPEG, `504B0304` = ZIP

#### Tool Application

```bash
# Decode hex string to binary
echo "43544646" | xxd -r -p
# xxd: hex dumper/reverser
# -r: reverse (decode)
# -p: plain hex (no address/ascii columns)

# Encode file to hex
xxd -p input.bin

# Python one-liner
python3 -c "import bytes; print(bytes.fromhex('43544646'))"

# Using printf for known short strings
printf '%b' '\x43\x54\x46\x46'
```

#### Why It Works

The nibble (4-bit unit) maps cleanly onto a single hex digit. No grouping, no padding, no ambiguity. This is why hex is the universal debug/display format for raw bytes — it's a lossless, human-readable representation of memory.

**Example — CTF scenario:**

Challenge gives: `666c61677b6865785f69735f656173797d`

```bash
echo "666c61677b6865785f69735f656173797d" | xxd -r -p
# Output: flag{hex_is_easy}
```

---

### Base32

#### Alphabet and Structure

Alphabet: `A-Z` + `2-7` (32 characters, 5 bits each)

Input bytes are consumed in groups of 5 bytes (40 bits), which map to 8 Base32 characters (8 × 5 = 40). If input is not a multiple of 5 bytes, `=` padding is appended to complete the block.

```
Padding rules:
1 remaining byte  → 2 Base32 chars + 6 '=' pads
2 remaining bytes → 4 Base32 chars + 4 '=' pads
3 remaining bytes → 5 Base32 chars + 3 '=' pads
4 remaining bytes → 7 Base32 chars + 1 '=' pad
```

Output is always a multiple of 8 characters.

#### CTF Recognition

- Uppercase letters and digits `2-7` only
- Length is always a multiple of 8 (with padding) or 5 (without)
- Trailing `=` signs (1–6 possible)
- Smaller alphabet than Base64 — no lowercase, no `+`, `/`
- Often used in TOTP secrets, DNS-encoded data, and some CTF obfuscation layers

#### Tool Application

```bash
# Decode Base32
echo "MFRA====" | base32 -d
# base32: GNU coreutils implementation
# -d: decode mode

# Python
python3 -c "import base64; print(base64.b32decode('MFRA===='))"

# Without padding (some CTF encoders omit it)
python3 -c "
import base64
s = 'MFRA'
pad = (8 - len(s) % 8) % 8
print(base64.b32decode(s + '=' * pad))
"
```

#### Why It Works

Base32 was designed for case-insensitive environments and systems that mangle lowercase (older email, DNS). The alphabet `A-Z2-7` avoids visually ambiguous characters (no `0`, `1`, `8`, `9`). It's less space-efficient than Base64 (20% more overhead) but more portable across legacy systems.

**Example:**

Challenge: `MFZWIZLOOQFA====`

```bash
echo "MFZWIZLOOQFA====" | base32 -d
# Output: flag{b32}
```

---

### Base64

#### Alphabet and Structure

Standard alphabet: `A-Za-z0-9+/` (64 characters, 6 bits each)
URL-safe variant: `A-Za-z0-9-_` (replaces `+` with `-`, `/` with `_`)

Input is consumed in 3-byte groups (24 bits → 4 Base64 characters). Padding with `=` aligns to 4-character blocks.

```
3 bytes → 4 chars   (no padding)
2 bytes → 3 chars + 1 '='
1 byte  → 2 chars + 2 '='
```

Bit layout for `Man` (0x4D 0x61 0x6E):

```
M        a        n
01001101 01100001 01101110
│││││││││││││││││││││││││
010011  010110  000101  101110
  T       W       F       u   → "TWFu"
```

#### CTF Recognition

- Characters from `[A-Za-z0-9+/=]`
- Length is a multiple of 4 (with padding)
- Trailing `=` or `==`
- Very common — appears in JWT headers, cookies, HTTP Basic Auth, embedded file data
- URL-safe variant uses `-` and `_` instead of `+` and `/`
- [Inference] Double-encoded Base64 is common in CTFs; if decoded output still looks non-printable or oddly structured, try decoding again

#### Tool Application

```bash
# Decode standard Base64
echo "ZmxhZ3tiYXNlNjR9" | base64 -d
# base64: coreutils tool
# -d: decode

# Ignore whitespace/newlines (common in CTF pastes)
echo "ZmxhZ3ti YXNlNjR9" | base64 -d -i
# -i: ignore non-alphabet characters

# URL-safe Base64 (replace - with + and _ with /)
echo "ZmxhZ3tiYXNlNjR9" | tr -- '-_' '+/' | base64 -d

# Python — handles all variants
python3 -c "
import base64
data = 'ZmxhZ3tiYXNlNjR9'
print(base64.b64decode(data).decode())          # standard
print(base64.urlsafe_b64decode(data).decode())  # URL-safe
"

# Decode with missing padding
python3 -c "
import base64
s = 'ZmxhZ3tiYXNlNjR9'
s += '=' * (4 - len(s) % 4) % 4
print(base64.b64decode(s))
"
```

#### JWT Structure (CTF Relevance)

JWTs are three Base64URL-encoded segments joined by `.`:

```
eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.SIG
```

Each segment decodes independently:

```bash
echo "eyJhbGciOiJIUzI1NiJ9" | base64 -d
# {"alg":"HS256"}

echo "eyJ1c2VyIjoiYWRtaW4ifQ" | base64 -d
# {"user":"admin"}
```

The signature is verified separately — altering the payload and setting `alg: none` is a classic CTF attack.

---

### Base85 (ASCII85)

#### Alphabet and Structure

Two common variants:

| Variant | Alphabet | Used In |
|---|---|---|
| ASCII85 | `!` to `u` (chars 33–117) + `z` shortcut | PDF, PostScript |
| RFC 1924 / Base85 | `0-9A-Za-z!#$%&()*+-;<=>?@^_`{|}~` | Some CTF tools, Git binary patches |

Base85 encodes **4 bytes → 5 characters** (5 bits more efficient than Base64).

$$\text{4 bytes} = 2^{32} = 4294967296 \text{ values} \quad 85^5 = 4437053125 \geq 2^{32}$$

This is the key insight: $85^5$ is just large enough to represent every 4-byte value, so 5 Base85 chars encode 4 bytes exactly. The special `z` token in ASCII85 encodes 4 zero bytes as a single character.

#### CTF Recognition

- Uncommon; appears in challenges referencing PDF internals, PostScript, or "advanced encoding"
- Output contains punctuation characters like `!`, `"`, `#`, `$`, `%`
- Wrapped in `<~` and `~>` delimiters in ASCII85 (Adobe format)
- [Inference] Less frequently seen than Base64 in CTFs, but appears in forensics and obfuscation chains

#### Tool Application

```bash
# Python — ascii85
python3 -c "
import base64
# Encode
enc = base64.a85encode(b'flag{b85}')
print(enc)
# Decode
print(base64.a85decode(enc))
"

# Python — base85 (RFC 1924 variant)
python3 -c "
import base64
enc = base64.b85encode(b'flag{b85}')
print(enc)
print(base64.b85decode(enc))
"
```

**Note:** `a85encode` / `a85decode` is ASCII85; `b85encode` / `b85decode` is RFC 1924. They use different alphabets and are **not** interchangeable.

---

### Base58

#### Alphabet and Structure

Alphabet: `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`

This is Base64 minus: `0`, `O`, `I`, `l`, `+`, `/` — characters that look similar or cause URL issues.

Base58 is **not** a fixed-width encoding. It treats the input bytes as a large integer and converts that integer to base 58, similar to how decimal integers are converted to another base. Leading zero bytes are preserved as leading `1` characters (by convention).

$$\text{integer} = \sum_{i=0}^{n-1} b_i \cdot 256^{n-1-i}$$

Then repeatedly divide by 58, collecting remainders as digits.

#### CTF Recognition

- Output contains no `0`, `O`, `I`, `l`, `+`, `/`
- Variable-length output
- Strongly associated with **Bitcoin addresses** and **cryptocurrency contexts**
- Often appears in OSINT/blockchain challenges
- [Inference] If a challenge involves wallet addresses, transaction IDs, or WIF private keys, Base58Check (Base58 + checksum) is likely involved

#### Tool Application

```bash
# Python — no stdlib support; use the base58 package or implement manually
pip install base58  # if not present on BlackArch

python3 -c "
import base58
print(base58.b58decode('2NEpo7TZRRrLZSi2U').decode())
print(base58.b58encode(b'flag{b58}'))
"

# Manual decode in Python (no library)
python3 -c "
ALPHA = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
def b58decode(s):
    n = 0
    for c in s:
        n = n * 58 + ALPHA.index(c)
    result = []
    while n > 0:
        result.append(n % 256)
        n //= 256
    result.reverse()
    prefix = len(s) - len(s.lstrip('1'))
    return bytes(prefix) + bytes(result)

print(b58decode('2NEpo7TZRRrLZSi2U'))
"
```

---

### Comparing All Five

| Encoding | Alphabet Size | Bits/Char | Expansion | Padding | Typical Context |
|---|---|---|---|---|---|
| Base16 | 16 | 4 | 2× | None | Hashes, file magic bytes, hex dumps |
| Base32 | 32 | 5 | 1.6× | `=` (up to 6) | TOTP, DNS, legacy systems |
| Base64 | 64 | 6 | 1.33× | `=` or `==` | Web tokens, email, most CTF encoding |
| Base85 | 85 | ~6.5 | 1.25× | Varies | PDFs, git patches, obfuscation |
| Base58 | 58 | ~5.9 | ~1.37× | None | Cryptocurrency, WIF keys |

---

### Recognizing Multi-Layer Encoding

CTFs often chain multiple encodings. A practical detection loop:

```python
import base64, binascii

def auto_decode(data: str, depth=5):
    for _ in range(depth):
        print(f"[>] {data[:60]}")
        # Try hex
        try:
            r = bytes.fromhex(data)
            data = r.decode(errors='replace'); continue
        except: pass
        # Try Base64
        try:
            r = base64.b64decode(data + '==')
            if all(32 <= b < 127 or b in (9,10,13) for b in r):
                data = r.decode(); continue
        except: pass
        # Try Base32
        try:
            pad = (8 - len(data) % 8) % 8
            r = base64.b32decode(data.upper() + '=' * pad)
            data = r.decode(errors='replace'); continue
        except: pass
        break
    return data
```

[Inference] Heuristics like checking for printable output after each decode step can indicate a successful layer peel, but behavior is not guaranteed for all inputs.

---

### Worked CTF Pattern: Encoding Chain

**Challenge input:**
```
NVhGS1dTWkhHVlFXSVpMT09RWEEyM0pO
```

**Step 1 — Identify:** All Base64 characters, length is multiple of 4.

```bash
echo "NVhGS1dTWkhHVlFXSVpMT09RWEEyM0pO" | base64 -d
# Output: 5XFKWSZHGVQWIZLOOXE23JN  ← looks like Base32
```

**Step 2 — Identify:** Uppercase + digits 2–7, length 24 = multiple of 8.

```bash
echo "5XFKWSZHGVQWIZLOOXE23JN=" | base32 -d
# (add padding as needed)
# Output: flag{multi_encoded}
```

---

### Key CTF Intuitions

**Padding count reveals input size:**
- `==` at end of Base64 → last group had 1 byte
- `=` at end of Base64 → last group had 2 bytes
- No `=` → last group was exactly 3 bytes

**Base64 output length reveals input length:**
$$b = \left\lfloor \frac{4L}{3} \right\rfloor - \text{padding count}$$

**Recognizing encoded flags quickly:**
The string `flag{` in Base64 always starts with `Zmxh` (because `f=0x66, l=0x6C, a=0x61` → 24 bits → `Zmxh`). This is a reliable fingerprint even mid-challenge.

```bash
echo -n "flag{" | base64
# Zmxh
```

Similarly, hex-encoded `flag{` is always `666c61677b`.

---

**Related Topics**

- ASCII, Unicode, and UTF-8 encoding — why text encoding differs from binary encoding
- XOR cipher and bitwise operations — first step beyond pure encoding into actual transformation
- Caesar cipher and ROT13/ROT47 — trivial ciphers often combined with encoding layers
- Encoding detection tools — `file`, `binwalk`, `CyberChef`, `dcode.fr` for automated recognition
- Base64 in JWT exploitation — `alg: none` attacks, header/payload tampering
- Base58Check and Bitcoin address validation — checksum stripping in crypto challenges
- Steganography encoding layers — LSB data often Base64-wrapped before hiding
- Custom alphabets — CTFs that define non-standard base-N mappings requiring manual decode logic