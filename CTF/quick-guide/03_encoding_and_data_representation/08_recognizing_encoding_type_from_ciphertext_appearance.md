## Recognizing Encoding Type from Ciphertext Appearance

### The Concept: Ciphertext as a Fingerprint

Every encoding scheme, cipher, and data format leaves **structural traces** in its output. Character set, length, padding, entropy distribution, delimiter patterns, and byte value histograms are all observable without knowing the key or algorithm. The skill of recognizing encoding type from appearance is essentially **pattern matching against a known signature database** — the faster this lookup becomes, the faster the rest of the challenge proceeds.

This is not guesswork. Each encoding produces outputs with provably constrained properties. Base64 output is always length-divisible-by-4 with trailing `=`. MD5 output is always exactly 32 hex characters. A bcrypt hash always starts with `$2`. These are not heuristics — they are structural invariants of the encoding scheme itself.

The mental model: treat an unknown ciphertext as a specimen. Measure its observable properties against known signatures. Eliminate candidates systematically. The process is closer to forensic classification than to cryptanalysis.

---

### Observable Properties Taxonomy

Before examining specific formats, establish the measurement framework. Every unknown string should be characterized across these dimensions:

#### Character Set

What characters appear? This is the single most discriminating property.

```python
def char_profile(s):
    has_upper   = any(c.isupper() for c in s)
    has_lower   = any(c.islower() for c in s)
    has_digit   = any(c.isdigit() for c in s)
    has_space   = ' ' in s
    has_plus    = '+' in s
    has_slash   = '/' in s
    has_equals  = '=' in s
    has_dash    = '-' in s
    has_under   = '_' in s
    has_dot     = '.' in s
    charset     = set(s)
    charset_sz  = len(charset)
    only_hex    = all(c in '0123456789abcdefABCDEF' for c in s)
    only_b32    = all(c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=' for c in s)
    only_bin    = all(c in '01 ' for c in s)
    only_oct    = all(c in '01234567' for c in s)
    return locals()
```

#### Length and Length Modulus

```python
def length_profile(s, strip_whitespace=True):
    s = s.strip()
    n = len(s)
    return {
        'length': n,
        'mod2':   n % 2,
        'mod3':   n % 3,
        'mod4':   n % 4,
        'mod8':   n % 8,
        'mod16':  n % 16,
        'is_pow2': n > 0 and (n & (n-1)) == 0,
    }
```

#### Entropy

Shannon entropy measures randomness. High entropy means each character is roughly equiprobable — typical of encryption output, compressed data, or high-density encodings. Low entropy means predictable structure — typical of natural language, simple substitution ciphers, or sparse encodings.

$$H = -\sum_{i} p_i \log_2 p_i \quad \text{(bits per character)}$$

```python
from collections import Counter
import math

def entropy(s):
    n = len(s)
    if n == 0: return 0
    counts = Counter(s)
    return -sum((c/n) * math.log2(c/n) for c in counts.values())
```

Approximate entropy reference values:

|Data type|Entropy (bits/char)|
|---|---|
|English text|~3.5–4.5|
|Base64 of random data|~5.8–6.0|
|Hex of random data|~3.9–4.0|
|AES ciphertext (binary)|~7.9–8.0|
|Caesar ciphertext|~3.5–4.5 (same as plaintext)|
|Repeating pattern|<2.0|
|Compressed/encrypted|>7.5|

[Inference] Entropy values are approximate and depend on sample size and actual content. Short strings produce unreliable entropy measurements. These ranges are heuristics based on typical outputs, not guaranteed bounds.

#### Padding Patterns

Trailing `=` or `==` is a strong indicator of Base64 or Base32. The number of padding characters encodes the input length modulo the block size.

#### Prefix/Suffix Signatures

Many formats include a fixed prefix:

```
$2a$ or $2b$     → bcrypt
$1$              → MD5-crypt
$5$              → SHA-256-crypt
$6$              → SHA-512-crypt
$argon2          → Argon2
$P$              → phpass (WordPress)
eyJ               → JWT header (Base64URL of {"...)
-----BEGIN        → PEM-encoded key or certificate
AAAA              → SSH public key (Base64 body)
U2Fsd             → CryptoJS AES (Base64 of "Salted__" prefix)
```

---

### The Master Identification Table

The following table maps observable properties to candidate encodings. Work through it top-down, eliminating by falsification.

|Characters|Length / Pattern|Trailing|Likely Encoding|
|---|---|---|---|
|`[0-9a-f]` only|32|none|MD5|
|`[0-9a-f]` only|40|none|SHA-1|
|`[0-9a-f]` only|56|none|SHA-224|
|`[0-9a-f]` only|64|none|SHA-256|
|`[0-9a-f]` only|96|none|SHA-384|
|`[0-9a-f]` only|128|none|SHA-512|
|`[0-9a-f]` only|even, any|none|Hex encoding|
|`[0-9a-fA-F]` only|even|none|Hex encoding|
|`[A-Z2-7=]` only|mult of 8|`=` (0–6)|Base32|
|`[A-Za-z0-9+/=]`|mult of 4|`=` or `==`|Base64 standard|
|`[A-Za-z0-9\-_=]`|mult of 4|`=` or none|Base64 URL-safe|
|`[A-Za-z0-9]` only|22|none|Base64 URL no-pad (UUID-like)|
|`[1-9A-HJ-NP-Za-km-z]`|variable|none|Base58|
|`[!-u]` range|variable|`~>` suffix|ASCII85|
|`[0-9A-Za-z!#-&(*-+\-;<=>?@^_]`|variable|none|Base85 RFC1924|
|`[01 ]` only|groups of 8|none|Binary (ASCII)|
|`[01]` only|mult of 8, no space|none|Binary stream|
|`[0-7]` only|variable|none|Octal encoding|
|`[.-/ ]` only or `[.-]` + `/`|variable|none|Morse code|
|`%XX` sequences|variable|none|URL encoding|
|`&#NN;` or `&name;`|variable|`;` terminators|HTML entities|
|`\xNN` sequences|variable|none|Python/C hex escape|
|`\uNNNN` sequences|variable|none|Unicode escape|
|Mixed case, shift readable|any|none|ROT13 / Caesar|
|Printable ASCII shifted|any|none|ROT47|
|Unicode U+2800–U+28FF|variable|none|Braille|
|Dot-dash patterns|variable|none|Morse|
|Three segments, `.` separator|header.payload.sig|none|JWT|
|`$2[ab]$NN$` prefix|60 total|none|bcrypt|
|`-----BEGIN` prefix|multi-line|`-----END`|PEM|

---

### Decision Tree for Unknown Input

```
START: Unknown string
│
├─ Contains only [0-9a-fA-F]?
│   ├─ YES: Even length?
│   │   ├─ YES: Length = 32? → MD5
│   │   │        Length = 40? → SHA-1
│   │   │        Length = 64? → SHA-256
│   │   │        Length = 128? → SHA-512
│   │   │        Other even length → raw hex encoding
│   │   └─ NO:  Odd-length hex is unusual → check for typo/truncation
│   └─ NO: Continue
│
├─ Contains only [A-Z2-7] (and maybe =)?
│   ├─ YES: Length multiple of 8 (with padding)? → Base32
│   └─ NO: Continue
│
├─ Contains [A-Za-z0-9+/] and optional trailing =?
│   ├─ YES: Length multiple of 4? → Base64 standard
│   └─ NO: Contains - and _ instead of + and /? → Base64 URL-safe
│
├─ Contains only [1-9A-HJ-NP-Za-km-z] (no 0, O, I, l)?
│   └─ YES → Base58 (Bitcoin/crypto context)
│
├─ Contains only [0-1] and spaces?
│   └─ YES → Binary-encoded ASCII (groups of 7 or 8)
│
├─ Contains only [.] and [-] with spaces or /?
│   └─ YES → Morse code
│
├─ Contains %XX sequences?
│   └─ YES → URL encoding (percent encoding)
│
├─ Contains &#NN; or &name; patterns?
│   └─ YES → HTML entity encoding
│
├─ Contains \xNN or \uNNNN sequences?
│   └─ YES → Escape sequence encoding
│
├─ Three base64url segments separated by .?
│   └─ YES → JWT
│
├─ Starts with $2[ab]$?
│   └─ YES → bcrypt hash
│
├─ Starts with -----BEGIN?
│   └─ YES → PEM-encoded cryptographic material
│
├─ Readable text but "wrong" (letters shifted)?
│   ├─ Only letters shifted → ROT13 or Caesar
│   ├─ Letters AND digits AND punctuation shifted → ROT47
│   └─ Letters reversed (A↔Z) → Atbash
│
├─ High entropy, no obvious structure, non-printable bytes?
│   └─ Binary ciphertext or compressed data → use file/binwalk
│
└─ None of the above → Try CyberChef Magic, entropy analysis,
                        dcode.fr, or character frequency analysis
```

---

### Detailed Signature Profiles

#### Hash Output Profiles

Hash outputs are fixed-length hex strings. Length alone is nearly definitive.

```
Length 8:   CRC32
Length 32:  MD5, NTLM, LM (uppercase)
Length 40:  SHA-1, RIPEMD-160
Length 48:  Tiger-192
Length 56:  SHA-224, SHA3-224
Length 64:  SHA-256, SHA3-256, BLAKE2s
Length 96:  SHA-384, SHA3-384
Length 128: SHA-512, SHA3-512, BLAKE2b, Whirlpool
```

**Distinguishing MD5 from NTLM:** Both are 32-character hex. NTLM is always uppercase in Windows contexts; MD5 is usually lowercase. Context (Windows authentication challenge → NTLM; web application → MD5) is the primary discriminator.

**Distinguishing SHA-256 from BLAKE2s:** Both produce 64 hex chars. Context and the application generating them is the primary discriminator — no structural difference is observable in the raw hex.

#### Base64 Variant Profiles

The `+` and `/` vs `-` and `_` distinction between standard and URL-safe Base64 is the primary discriminating feature:

```
Standard Base64:    A-Z a-z 0-9 + /  (padding: =)
URL-safe Base64:    A-Z a-z 0-9 - _  (padding: = or omitted)
Base64 no-pad:      A-Z a-z 0-9 - _  (no padding — common in JWTs)
IMAP mUTF-7:        A-Z a-z 0-9 + ,  (+ instead of =, , instead of /)
```

The `eyJ` prefix is a reliable fingerprint for JWT headers and many JSON-as-Base64 payloads:

```python
import base64
base64.b64encode(b'{"').decode()   # 'eyJ'
base64.b64encode(b'{"a').decode()  # 'eyJh'
```

Any Base64 string starting with `eyJ` almost certainly decodes to a JSON object starting with `{"`.

#### Hash Context Indicators

Beyond raw length, formatted hashes include context markers:

```
$1$salt$hash        → MD5-crypt (Linux /etc/shadow)
$5$salt$hash        → SHA-256-crypt
$6$salt$hash        → SHA-512-crypt (most common modern Linux)
$2a$10$salt+hash    → bcrypt, cost factor 10
$2b$12$salt+hash    → bcrypt, cost factor 12
$argon2id$v=19$...  → Argon2id
$P$Bhash            → phpass (WordPress, phpBB)
$apr1$salt$hash     → Apache MD5
sha1$salt$hash      → Django SHA-1 (legacy)
pbkdf2_sha256$N$salt$hash → Django PBKDF2
```

#### Encoded Binary / File Signatures

When a Base64 string decodes to binary, the first decoded bytes often reveal the file type:

```
Base64 prefix → decoded magic bytes → format
─────────────────────────────────────────────
/9j/          → FF D8 FF           → JPEG
iVBORw        → 89 50 4E 47        → PNG
TVqQ          → 4D 5A              → MZ (Windows PE)
f0VM          → 7F 45 4C 46        → ELF (Linux binary)
UEsD          → 50 4B 03 04        → ZIP
H4sI          → 1F 8B 08           → Gzip
AAAB          → 00 00 00 01        → (various; SSH key body common)
LS0t          → 2D 2D 2D           → --- (PEM/text header)
U2Fsd         → 53 61 6C 74        → "Salt" → CryptoJS AES output
```

These prefixes are invariant because Base64 is a deterministic function of the first bytes.

```python
import base64

def identify_b64_payload(s):
    try:
        s_padded = s + '=' * (4 - len(s) % 4) % 4
        decoded = base64.b64decode(s_padded)
        magic = decoded[:8].hex()
        signatures = {
            'ffd8ff':   'JPEG image',
            '89504e47': 'PNG image',
            '4d5a':     'Windows PE/MZ executable',
            '7f454c46': 'ELF binary',
            '504b0304': 'ZIP archive',
            '1f8b08':   'Gzip compressed',
            '425a68':   'Bzip2 compressed',
            '7573746172': 'TAR archive',
            '53616c7465645f5f': 'CryptoJS AES (Salted__)',
        }
        for sig, name in signatures.items():
            if magic.startswith(sig):
                return name
        # Check for text
        try:
            text = decoded.decode('utf-8')
            return f'UTF-8 text: {text[:40]}'
        except:
            pass
        return f'Unknown binary: {magic}'
    except Exception as e:
        return f'Not valid Base64: {e}'
```

---

### Entropy Analysis in Practice

Entropy distribution across a file reveals its structure. A uniform high-entropy region is encrypted or compressed; low-entropy regions are plaintext or structured data.

```python
import math
from collections import Counter

def sliding_entropy(data: bytes, window=256) -> list:
    """Compute entropy over sliding windows of bytes."""
    results = []
    for i in range(0, len(data) - window, window // 2):
        chunk = data[i:i+window]
        counts = Counter(chunk)
        n = len(chunk)
        h = -sum((c/n)*math.log2(c/n) for c in counts.values())
        results.append((i, h))
    return results

def classify_entropy(h: float) -> str:
    if h > 7.5:   return 'encrypted/compressed'
    if h > 6.0:   return 'encoded (Base64-like)'
    if h > 4.5:   return 'structured/programmatic'
    if h > 3.0:   return 'natural language'
    return 'highly structured / repeated pattern'
```

```bash
# ent: entropy analysis tool
ent unknown_file.bin
# Reports: entropy bits/char, chi-square, mean, monte carlo pi estimate

# binwalk: signature scan + entropy visualization
binwalk -E unknown_file.bin
# -E: compute and plot entropy
# High plateau → encryption/compression
# Sudden entropy drop → embedded plaintext or struct header

# xxd + visual inspection
xxd unknown_file.bin | head -32
# Looking for: repeating patterns, ASCII ranges, null bytes, magic numbers
```

---

### Automated Recognition Tools

#### CyberChef Magic Operation

The Magic operation in CyberChef applies a recursive detection algorithm: it tries decodings, checks if output entropy decreases or if output matches known patterns, and reports candidates.

```
Input → Magic (depth 3) → ranked list of decode chains
```

[Inference] CyberChef Magic's heuristic quality varies with input length and encoding type. It works well for common encodings (Base64, hex, ROT13) but may miss uncommon ones. Its output is a ranked guess list, not a definitive identification.

#### hashid / hashcat --identify

```bash
# hashid: identify hash type from format
hashid '$6$rounds=5000$salt$hash'
# Checks against a database of ~220 hash signatures
# Outputs: most likely hash type(s)

hashid '5f4dcc3b5aa765d61d8327deb882cf99'
# [+] MD5
# [+] MD4
# [+] Double MD5
# (multiple candidates when length alone is ambiguous)

# hashcat hash type identification (newer versions)
hashcat --identify hash.txt

# haiti (more complete than hashid)
haiti '5f4dcc3b5aa765d61d8327deb882cf99'
```

#### file and binwalk

```bash
# file: magic byte identification
file unknown_data.bin
# Uses /usr/share/misc/magic database
# Identifies: ELF, PE, image formats, compressed archives, text encoding

# file on base64-decoded data
echo "iVBORw0KGgo=" | base64 -d > /tmp/test && file /tmp/test

# binwalk: recursive signature scan
binwalk -B unknown_file.bin
# -B: signature scan
# Reports offsets of embedded files, headers, compression markers

# strings: extract printable sequences from binary
strings unknown_file.bin | head -20
# Reveals: embedded URLs, flag fragments, encoding hints in binary data
```

#### Python: Automated First-Pass Identification

```python
import re, math, base64
from collections import Counter

def identify(s: str) -> list:
    s = s.strip()
    n = len(s)
    candidates = []

    # Entropy
    counts = Counter(s)
    h = -sum((c/n)*math.log2(c/n) for c in counts.values()) if n > 0 else 0

    # Character set tests
    only_hex    = bool(re.fullmatch(r'[0-9a-fA-F]+', s))
    only_HEX    = bool(re.fullmatch(r'[0-9A-F]+', s))
    only_b32    = bool(re.fullmatch(r'[A-Z2-7]+=*', s))
    only_b64    = bool(re.fullmatch(r'[A-Za-z0-9+/]+=*', s))
    only_b64url = bool(re.fullmatch(r'[A-Za-z0-9\-_]+=*', s))
    only_b58    = bool(re.fullmatch(r'[1-9A-HJ-NP-Za-km-z]+', s))
    only_bin    = bool(re.fullmatch(r'[01 ]+', s))
    only_morse  = bool(re.fullmatch(r'[.\- /]+', s))
    has_pct     = bool(re.search(r'%[0-9a-fA-F]{2}', s))
    has_entity  = bool(re.search(r'&(#\d+|#x[0-9a-f]+|[a-z]+);', s, re.I))
    has_jwt_sep = s.count('.') == 2 and all(
                    re.fullmatch(r'[A-Za-z0-9\-_]+', part)
                    for part in s.split('.'))

    # Hash signatures (length + hex)
    if only_hex:
        hash_map = {32:'MD5/NTLM',40:'SHA-1',56:'SHA-224',
                    64:'SHA-256',96:'SHA-384',128:'SHA-512',8:'CRC32'}
        if n in hash_map:
            candidates.append(f'Hash: {hash_map[n]}')
        else:
            candidates.append(f'Hex encoding ({n} chars = {n//2} bytes)')

    if only_b32 and n % 8 == 0:
        candidates.append('Base32')

    if only_b64 and n % 4 == 0:
        # Check known prefixes
        if s.startswith('eyJ'):
            candidates.append('Base64 → JWT / JSON payload')
        elif s.startswith('/9j/'):
            candidates.append('Base64 → JPEG')
        elif s.startswith('iVBOR'):
            candidates.append('Base64 → PNG')
        elif s.startswith('U2Fsd'):
            candidates.append('Base64 → CryptoJS AES')
        else:
            candidates.append('Base64 standard')

    if only_b64url and not only_b64:
        candidates.append('Base64 URL-safe')

    if has_jwt_sep:
        candidates.append('JWT (3-part dot-separated Base64URL)')

    if only_b58:
        candidates.append('Base58 (Bitcoin/crypto context)')

    if only_bin:
        candidates.append('Binary-encoded data')

    if only_morse:
        candidates.append('Morse code')

    if has_pct:
        candidates.append('URL percent-encoding')

    if has_entity:
        candidates.append('HTML entity encoding')

    # Prefix-based hash formats
    prefix_map = {
        '$2a$': 'bcrypt', '$2b$': 'bcrypt', '$1$': 'MD5-crypt',
        '$5$': 'SHA-256-crypt', '$6$': 'SHA-512-crypt',
        '$argon2': 'Argon2', '$P$': 'phpass',
        '-----BEGIN': 'PEM-encoded key/cert',
    }
    for prefix, name in prefix_map.items():
        if s.startswith(prefix):
            candidates.append(name)

    candidates.append(f'[entropy: {h:.2f} bits/char → {classify_entropy(h)}]')
    return candidates

def classify_entropy(h):
    if h > 7.5: return 'encrypted/compressed'
    if h > 6.0: return 'Base64-range density'
    if h > 4.5: return 'structured'
    if h > 3.0: return 'natural language range'
    return 'low / repetitive'

# Usage
test_cases = [
    '5f4dcc3b5aa765d61d8327deb882cf99',
    'ZmxhZ3tiYXNlNjR9',
    'eyJhbGciOiJIUzI1NiJ9',
    '$6$rounds=5000$salt$longhash',
    '... --- ...',
    '%66%6C%61%67',
]
for t in test_cases:
    print(f"\nInput: {t[:50]}")
    for c in identify(t):
        print(f"  → {c}")
```

---

### Common CTF False Positives and Disambiguation

#### Hex vs Base58

Both consist of alphanumeric characters. Discriminator: Base58 excludes `0`, `O`, `I`, `l`. If those characters are absent, Base58 is a candidate.

```python
b58_only = set('123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz')
hex_only = set('0123456789abcdefABCDEF')

def hex_or_b58(s):
    chars = set(s)
    if chars <= hex_only:
        return 'hex (subset of hex alphabet)'
    if chars <= b58_only:
        return 'Base58 (no 0/O/I/l present)'
    return 'ambiguous — check context'
```

#### Base32 vs Uppercase Caesar

Both consist of uppercase letters only. Discriminator: Base32 includes digits `2–7`; a pure letter Caesar output does not. If digits 2–7 appear alongside uppercase letters, Base32 is more likely.

#### Base64 vs Random Uppercase+Lowercase+Digits

Base64 always has length divisible by 4 (with padding) or exhibits `=` padding. A random-looking string without these length constraints is less likely to be Base64.

#### MD5 vs UUIDv4

Both are 32-character hex. UUIDs are typically displayed with dashes: `xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx`. A 32-char hex without dashes is more likely MD5; 36 chars with dashes at positions 8, 13, 18, 23 is UUID.

#### Short Base64 vs Coincidental Alphanumeric

A 4-character string that happens to consist of `[A-Za-z0-9+/]` characters is ambiguous. Length and context are the discriminators — Base64 encodes at minimum 3 bytes into 4 characters, so very short strings may just be alphanumeric data.

---

### Worked CTF Example: Unknown Input Chain

**Challenge provides:**

```
4e54526c59513d3d
```

**Step 1 — Character set:** Only `[0-9a-f]`, length 16 (even) → hex encoding.

```bash
echo "4e54526c59513d3d" | xxd -r -p
# NTRlYQ==
```

**Step 2 — Output:** `NTRlYQ==` — uppercase + lowercase + `=` padding, length 8 (mult of 4) → Base64.

```bash
echo "NTRlYQ==" | base64 -d
# 54ea    ← hmm, still hex-looking
```

**Step 3 — Output:** `54ea` — `[0-9a-f]`, length 4 (even) → hex again.

```bash
echo "54ea" | xxd -r -p | od -An -tx1
# or:
printf '\x54\xea'   # not printable — binary?
# 0x54 = 'T', 0xea = non-ASCII
# Reconsider: maybe it's decimal or a short value
python3 -c "print(bytes.fromhex('54ea'))"
# b'T\xea'  — not a flag
```

**Step 4 — Reconsider Step 3:** Maybe `54ea` is not hex — maybe the Base64 decoded to ASCII text `54ea` which is itself meaningful.

```python
print("54ea")  # literally the string
# 54 in decimal = ASCII '6'? No.
# But wait: this is a short string. Check if it needs another step.
# entropy of "54ea": only 4 chars — too short for entropy analysis
# Context: CTF — try treating "54ea" as the flag fragment
```

[Inference] Multi-layer encoding chains require re-evaluating at each stage whether the output is itself encoded or is the final plaintext. Short decoded strings are often intermediate values requiring one more pass. Behavior of specific chains depends entirely on what the challenge author constructed.

---

### Quick Shell Identification Workflow

```bash
#!/bin/bash
# quick_identify.sh — paste unknown string as argument

INPUT="$1"
echo "[*] Length: ${#INPUT}"
echo "[*] Char sample: ${INPUT:0:20}"

# Hex test
if [[ "$INPUT" =~ ^[0-9a-fA-F]+$ ]] && (( ${#INPUT} % 2 == 0 )); then
    echo "[+] Possible hex (length ${#INPUT})"
    echo "    Decoded: $(echo "$INPUT" | xxd -r -p 2>/dev/null | strings | head -1)"
fi

# Base64 test
if [[ "$INPUT" =~ ^[A-Za-z0-9+/]+=*$ ]] && (( ${#INPUT} % 4 == 0 )); then
    echo "[+] Possible Base64"
    echo "    Decoded: $(echo "$INPUT" | base64 -d 2>/dev/null | strings | head -1)"
fi

# Base32 test
if [[ "$INPUT" =~ ^[A-Z2-7]+=*$ ]] && (( ${#INPUT} % 8 == 0 )); then
    echo "[+] Possible Base32"
    echo "    Decoded: $(echo "$INPUT" | base32 -d 2>/dev/null)"
fi

# Hash length
case ${#INPUT} in
    32) echo "[+] Length 32 → likely MD5 or NTLM hash" ;;
    33) echo "[+] Length 40 → likely SHA-1 hash" ;;
    34) echo "[+] Length 64 → likely SHA-256 hash" ;;
    35) echo "[+] Length 128 → likely SHA-512 hash" ;;
esac

# Morse
if [[ "$INPUT" =~ ^[.\ -]+$ ]]; then
    echo "[+] Possible Morse code"
fi

# URL encoding
if [[ "$INPUT" =~ %[0-9a-fA-F]{2} ]]; then
    echo "[+] Contains URL encoding"
    echo "    Decoded: $(python3 -c "from urllib.parse import unquote; print(unquote('$INPUT'))")"
fi

# JWT
if [[ $(echo "$INPUT" | tr -cd '.' | wc -c) -eq 2 ]]; then
    echo "[+] Possible JWT (3 dot-separated segments)"
fi

# Known prefixes
case "$INPUT" in
    \$2*) echo "[+] bcrypt hash" ;;
    \$6*) echo "[+] SHA-512-crypt hash" ;;
    \$1*) echo "[+] MD5-crypt hash" ;;
    eyJ*) echo "[+] JWT or JSON-in-Base64" ;;
    -----BEGIN*) echo "[+] PEM-encoded key or certificate" ;;
esac
```

---

**Related Topics**

- Hash identification and cracking — hashid, hashcat modes, rainbow tables, rule-based attacks
- Entropy analysis in steganography — distinguishing stego from clean images by byte distribution
- Magic bytes and file format forensics — identifying file types from binary headers
- CyberChef Magic and automated decoding — recursive identification for multi-layer encodings
- Frequency analysis for classical ciphers — character distribution as a cipher discriminator
- Binary format analysis with binwalk — identifying compressed/encrypted regions in firmware
- Python `chardet` and encoding detection — identifying text encoding (UTF-8, Latin-1, etc.) from byte streams
- Protocol fingerprinting in traffic analysis — recognizing encoding layers in captured network data
