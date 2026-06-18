## ASCII, Unicode, UTF-8, UTF-16 Encoding for CTF

### Why This Matters in CTF

Character encoding is one of the most frequently misunderstood layers in CTF challenges. Encoding mismatches, non-standard byte sequences, hidden characters, and BOM markers appear across web exploitation (charset confusion attacks), forensics (hidden data in text files), cryptography (plaintext recovery depends on correct decoding), steganography (zero-width characters), and miscellaneous encoding puzzles. Understanding encoding at the byte level lets you recognize when something is wrong — and exploit it.

---

### ASCII

#### The Underlying Model

ASCII (American Standard Code for Information Interchange, 1963) maps 128 characters to 7-bit integers: $0$–$127$ ($0x00$–$0x7F$).

|Range|Content|
|---|---|
|0x00–0x1F|Control characters (NUL, TAB, LF, CR, ESC…)|
|0x20–0x2F|Space and punctuation|
|0x30–0x39|Digits `0`–`9`|
|0x41–0x5A|Uppercase `A`–`Z`|
|0x61–0x7A|Lowercase `a`–`z`|
|0x7F|DEL|

**Key Point:** The bit difference between uppercase and lowercase is exactly bit 5 ($0x20$). `'A'` = $0x41$, `'a'` = $0x61$. XORing any ASCII letter with $0x20$ toggles case. XORing with $0x40$ maps letters to control characters — relevant in some cipher analyses.

Extended ASCII (8-bit, 0x80–0xFF) is not standardized — it varies by code page (CP1252, ISO-8859-1, etc.). This is a common source of encoding confusion in challenges.

#### CTF Application

- Recognizing byte ranges tells you whether a blob is printable ASCII, binary data, or encoded.
- Many simple CTF ciphers (Caesar, XOR, ROT13) operate directly on ASCII values.
- ROT13: adds 13 to each letter modulo 26. ROT13 of ROT13 = original.

```python
# Manual ASCII inspection
data = b'\x48\x65\x6c\x6c\x6f'
print([chr(b) for b in data])   # ['H', 'e', 'l', 'l', 'o']
print(data.decode('ascii'))     # Hello
```

---

### Unicode

#### The Underlying Model

Unicode is a universal character repertoire — a mapping from abstract code points to characters. It does not specify bytes. The current standard (Unicode 15+) defines over 149,000 characters across 154 scripts.

A **code point** is written $U+XXXX$ (hex). Examples:

|Code Point|Character|Name|
|---|---|---|
|U+0041|A|LATIN CAPITAL LETTER A|
|U+00E9|é|LATIN SMALL LETTER E WITH ACUTE|
|U+4E2D|中|CJK UNIFIED IDEOGRAPH|
|U+1F600|😀|GRINNING FACE|
|U+200B|​|ZERO WIDTH SPACE|
|U+202E|‮|RIGHT-TO-LEFT OVERRIDE|

**Unicode planes:**

|Plane|Range|Content|
|---|---|---|
|BMP (Basic Multilingual Plane)|U+0000–U+FFFF|Most common scripts|
|SMP (Supplementary Multilingual)|U+10000–U+1FFFF|Historic scripts, emoji|
|SIP|U+20000–U+2FFFF|CJK extensions|
|…up to plane 16|U+10FFFF|Maximum code point|

Code points above U+FFFF are called **supplementary characters** and require special handling in UTF-16.

#### CTF Application

- **Homoglyph attacks:** Unicode contains characters visually identical to ASCII. `а` (U+0430, Cyrillic small a) vs `a` (U+0061, Latin). Used in phishing domains and web challenges where server-side normalization differs from client-side rendering.
- **Zero-width characters** (U+200B, U+FEFF, U+200C, U+200D): invisible in rendered text but present in bytes — classic steganography carrier.
- **Right-to-left override** (U+202E): reverses displayed text direction. A filename `malicious‮gpj.exe` displays as `maliciousexe.jpg` in some contexts.
- **Unicode normalization (NFC/NFD/NFKC/NFKD):** Two different byte sequences can normalize to the same character. Web apps that normalize after validation are vulnerable to bypass.

```python
import unicodedata

# Normalization example
s1 = '\u00e9'          # é as single code point (NFC)
s2 = 'e\u0301'        # é as e + combining acute accent (NFD)
print(s1 == s2)        # False — different bytes
print(unicodedata.normalize('NFC', s2) == s1)  # True after normalization
```

---

### UTF-8

#### The Underlying Model

UTF-8 is a variable-length encoding of Unicode code points into 1–4 bytes. It is the dominant encoding on the web and in modern filesystems.

**Encoding scheme:**

|Code Point Range|Byte Length|Byte Format|
|---|---|---|
|U+0000–U+007F|1 byte|`0xxxxxxx`|
|U+0080–U+07FF|2 bytes|`110xxxxx 10xxxxxx`|
|U+0800–U+FFFF|3 bytes|`1110xxxx 10xxxxxx 10xxxxxx`|
|U+10000–U+10FFFF|4 bytes|`11110xxx 10xxxxxx 10xxxxxx 10xxxxxx`|

The `x` bits carry the code point value in binary, split across bytes.

**Example — encoding U+00E9 (é):**

$$U+00E9 = 1110\ 1001_2$$

Fits in range U+0080–U+07FF → 2-byte form: `110xxxxx 10xxxxxx`

Split 11 bits of $0xE9 = 000\ 1110\ 1001$:

$$\underbrace{000\ 11}_{upper\ 5} \quad \underbrace{10\ 1001}_{lower\ 6}$$

Result: `11000011 10101001` = `0xC3 0xA9`

```python
>>> 'é'.encode('utf-8')
b'\xc3\xa9'
>>> b'\xc3\xa9'.decode('utf-8')
'é'
```

**Key properties:**

- ASCII-compatible: all U+0000–U+007F encode identically to ASCII (single byte, high bit 0)
- Self-synchronizing: continuation bytes always start with `10`, so you can find character boundaries from any position
- No BOM required (though U+FEFF BOM is sometimes prepended — `0xEF 0xBB 0xBF`)

#### CTF Application

**Overlong encodings (invalid UTF-8):** A code point can technically be encoded using more bytes than necessary. Strictly invalid per spec, but some parsers accept them. Classic security bypass:

`/` = U+002F → valid UTF-8: `0x2F` → overlong 2-byte: `0xC0 0xAF`

If a WAF blocks `0x2F` but a backend decodes the overlong form, you bypass path traversal filters. [Inference] Behavior depends entirely on the specific parser — not guaranteed to work in modern, standards-compliant systems.

**BOM detection in forensics:**

```bash
xxd file.txt | head -1
# ef bb bf  → UTF-8 BOM present
```

**Detecting encoding with Python:**

```python
import chardet
with open('mystery.txt', 'rb') as f:
    raw = f.read()
result = chardet.detect(raw)
print(result)  # {'encoding': 'UTF-8', 'confidence': 0.99, ...}
```

**Finding hidden zero-width characters:**

```python
data = open('suspicious.txt', 'r', encoding='utf-8').read()
hidden = [(i, hex(ord(c)), unicodedata.name(c)) 
          for i, c in enumerate(data) 
          if unicodedata.category(c) in ('Cf', 'Mn')]
print(hidden)
```

- `unicodedata.category` `Cf` = format characters (zero-width, BOM, etc.)
- `Mn` = non-spacing marks (combining characters)

---

### UTF-16

#### The Underlying Model

UTF-16 encodes Unicode using 2-byte (16-bit) units. For BMP characters (U+0000–U+FFFF), each code point maps to exactly one 16-bit unit. For supplementary characters (U+10000–U+10FFFF), it uses **surrogate pairs** — two 16-bit units.

**Surrogate pair encoding for code point $U$, where $U \geq U+10000$:**

$$U' = U - 0x10000$$

$$U' \text{ expressed as 20 bits: } \underbrace{yyyyy\ yyyyy}_{high\ 10} \underbrace{xx\ xxxx\ xxxx}_{low\ 10}$$

$$\text{High surrogate: } 0xD800 + \text{high 10 bits}$$ $$\text{Low surrogate: } 0xDC00 + \text{low 10 bits}$$

High surrogates: U+D800–U+DBFF. Low surrogates: U+DC00–U+DFFF. These ranges are permanently reserved and never assigned as real code points.

**Example — encoding U+1F600 (😀):**

$$U' = 0x1F600 - 0x10000 = 0xF600 = 1111\ 0110\ 0000\ 0000_2$$

High 10 bits: $0011\ 1101\ 10_2 = 0x3D8$... wait, let me redo with correct split:

$$0xF600 = 0000\ 1111\ 0110\ 0000\ 0000_2$$

As 20 bits: $0000\ 1111\ 01\ |\ 10\ 0000\ 0000$

High 10: $0000111101_2 = 0x03D$ → High surrogate: $0xD800 + 0x03D = 0xD83D$

Low 10: $1000000000_2 = 0x200$ → Low surrogate: $0xDC00 + 0x200 = 0xDE00$

```python
>>> '😀'.encode('utf-16-le')
b'=\xd8\x00\xde'   # 0xD83D 0xDE00 in little-endian
```

**Byte Order Mark (BOM):**

UTF-16 requires indicating byte order:

- **UTF-16 BE (big-endian):** BOM = `0xFE 0xFF`
- **UTF-16 LE (little-endian):** BOM = `0xFF 0xFE`

Without a BOM, UTF-16 endianness is ambiguous — a common source of corruption and a CTF puzzle element.

**UTF-16 vs UTF-8 size:**

|String|UTF-8 bytes|UTF-16 bytes|
|---|---|---|
|`Hello`|5|10 (+ 2 BOM)|
|`中文`|6|4 (+ 2 BOM)|
|`😀`|4|4 (surrogate pair)|

#### CTF Application

**Recognizing UTF-16 in hex dumps:**

```
ff fe 48 00 65 00 6c 00 6c 00 6f 00
```

`0xFF 0xFE` = UTF-16 LE BOM. Every ASCII character is followed by a null byte. This pattern is diagnostic.

```bash
xxd mystery.bin | head -3
# ff fe 48 00 65 00 ...  → UTF-16 LE
# fe ff 00 48 00 65 ...  → UTF-16 BE
```

**Converting in place:**

```bash
iconv -f UTF-16LE -t UTF-8 input.txt -o output.txt
# -f  source encoding
# -t  target encoding
```

```bash
strings -e l file.bin   # -e l = little-endian 16-bit strings
strings -e b file.bin   # -e b = big-endian 16-bit strings
```

`strings` by default only finds ASCII (8-bit) strings. The `-e` flag is essential when a binary stores wide-character (UTF-16) strings — common in Windows PE binaries examined in reverse engineering.

**Null byte injection via UTF-16:** If an application reads a UTF-16 string but processes it as C-string (null-terminated), the embedded null bytes in UTF-16 LE encoding (`H\x00e\x00l\x00l\x00o\x00`) can cause premature string termination — a classic source of logic bugs and bypasses. [Inference] Exploitability depends heavily on the specific application and its string handling — not universally applicable.

---

### Encoding Comparison at a Glance

```mermaid
graph LR
    CP["Unicode Code Point\n(abstract number)"]
    CP -->|UTF-8| U8["1–4 bytes\nASCII-compatible\nWeb standard"]
    CP -->|UTF-16| U16["2 or 4 bytes\nSurrogate pairs\nWindows/Java native"]
    CP -->|UTF-32| U32["Always 4 bytes\nSimple but wasteful"]
    CP -->|ASCII| AS["1 byte\n0–127 only\nSubset of UTF-8"]
```

---

### Practical CTF Workflow: Unknown Encoding

```bash
# Step 1: Raw bytes
xxd unknown.txt | head -5

# Step 2: Check for BOM
# EF BB BF → UTF-8 BOM
# FF FE    → UTF-16 LE
# FE FF    → UTF-16 BE
# 00 00 FE FF → UTF-32 BE

# Step 3: Attempt decode with Python
python3 -c "
data = open('unknown.txt','rb').read()
for enc in ['utf-8','utf-16','utf-16-le','utf-16-be','latin-1','cp1252']:
    try:
        print(enc, repr(data.decode(enc)[:80]))
    except Exception as e:
        print(enc, 'FAIL:', e)
"

# Step 4: chardet heuristic
python3 -c "import chardet; print(chardet.detect(open('unknown.txt','rb').read()))"

# Step 5: Wide strings from binary
strings -e l unknown.bin
strings -e b unknown.bin
```

---

### Steganography: Zero-Width Character Encoding

A common CTF pattern uses Unicode zero-width characters to encode binary data invisibly in text:

|Character|Code Point|Binary value assigned|
|---|---|---|
|Zero Width Space|U+200B|0|
|Zero Width Non-Joiner|U+200C|1|

A hidden binary message is interleaved into visible text. Extraction:

```python
text = open('stego.txt', 'r', encoding='utf-8').read()
bits = ''
for ch in text:
    if ch == '\u200b':
        bits += '0'
    elif ch == '\u200c':
        bits += '1'

# Decode bits to ASCII
chars = [chr(int(bits[i:i+8], 2)) for i in range(0, len(bits), 8)]
print(''.join(chars))
```

---

### Web: Charset Confusion Attacks

**Content-Type charset mismatch:** A server sends `Content-Type: text/html; charset=utf-8` but the page contains a `<meta charset="iso-8859-1">` tag. If the browser honors the meta tag, characters like `0xC0 0xBC` (invalid in UTF-8, valid in ISO-8859-1 as `À<`) may be interpreted as `<` after re-encoding — enabling XSS injection that bypasses UTF-8-aware filters. [Inference] Browser behavior varies and this is a historical class of vulnerability; modern browsers are largely hardened against it.

**SQL injection via encoding:** Some multi-byte encodings (GBK, BIG5) use byte sequences where the second byte can be `0x27` (`'`). A backslash escape meant to sanitize quotes can be consumed as the second byte of a multi-byte character, leaving the quote unescaped. [Inference] Depends on database charset configuration and connection encoding settings.

```
Input:  %bf%27  (GBK: first byte of multi-byte char + quote)
After addslashes: %bf%5c%27  (backslash is absorbed as second byte of %bf%5c)
Result at DB: valid GBK char followed by unescaped '
```

---

**Related Topics**

- Base64, Base32, Base85, Base58 encoding schemes
- URL encoding (percent-encoding) and double URL encoding in web exploitation
- HTML entity encoding and XSS filter bypass
- Unicode normalization attacks (NFC/NFD/NFKC/NFKD) in web auth bypass
- Homoglyph/IDN homograph attack construction
- Zero-width steganography tooling (`stegsnow`, custom scripts)
- Python `codecs` module — custom encoding/decoding pipelines
- `iconv` and encoding conversion in forensics pipelines
- Charset detection with `chardet` and `uchardet`
- Windows PE wide-string analysis with `strings -e` in reverse engineering
- UTF-7 XSS (historical) — charset-based filter bypass in legacy apps
- Byte Order Mark (BOM) as a forensic artifact in document analysis

===END_SYLLABOT_RESPONSE_fc13c08eb9c3422f===