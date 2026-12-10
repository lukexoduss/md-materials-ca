## ROT13, ROT47, and Caesar Cipher Variants

### The Concept: Substitution by Rotation

Caesar ciphers are the simplest class of **monoalphabetic substitution ciphers**. Every plaintext character is replaced by a fixed character a constant number of positions away in some defined alphabet. The transformation is:

$$E(x) = (x + k) \mod N$$

$$D(x) = (x - k) \mod N$$

where $x$ is the position of the input character in the alphabet, $k$ is the shift key, and $N$ is the alphabet size. Because decryption is just encryption with key $-k$, and because $-k \equiv N - k \pmod{N}$, the cipher is self-inverse when $k = N/2$ — meaning encryption and decryption are the same operation.

ROT13 and ROT47 are specific, fixed instances of this with $k = N/2$, making them trivially reversible by applying the same function twice.

These ciphers provide **no cryptographic security**. In CTF contexts they appear as obfuscation layers, encoding stages, or components in multi-step challenges — not as standalone cryptographic puzzles.

---

### The 26-Letter Alphabet and Modular Arithmetic

For standard Caesar ciphers over the Latin alphabet:

$$N = 26, \quad k \in \{1, 2, \ldots, 25\}$$

The alphabet is indexed:

$$A = 0,\ B = 1,\ C = 2,\ \ldots,\ Z = 25$$

Encryption of character $c$ with shift $k$:

$$E(c) = ((\text{ord}(c) - \text{ord}(\text{'A'})) + k) \mod 26 + \text{ord}(\text{'A'})$$

For lowercase, replace `'A'` with `'a'`. Non-alphabetic characters are typically passed through unchanged.

---

### ROT13

#### Definition

ROT13 is a Caesar cipher with $k = 13$ over the 26-letter alphabet, applied to letters only. Because $13 = 26/2$:

$$E(x) = D(x) = (x + 13) \mod 26$$

One application encrypts; a second application restores the original. This self-inverse property is the only reason ROT13 has practical use — you do not need separate encrypt/decrypt functions.

**Substitution table:**

```
Plain:  A B C D E F G H I J K L M N O P Q R S T U V W X Y Z
Cipher: N O P Q R S T U V W X Y Z A B C D E F G H I J K L M
```

#### CTF Recognition

- Readable English-like text with letters shifted — words like `gur` (the), `naq` (and), `bs` (of) are ROT13 fingerprints
- Output of `strings` on a binary where embedded messages are ROT13-obfuscated
- Challenge descriptions that include seemingly garbled English
- File contents where flag format `synt{` = `flag{` under ROT13

**Fingerprint:** `flag{` → `synt{` under ROT13. If you see `synt{` in any context, ROT13 is the first decode attempt.

#### Tool Application

```bash
# tr: the canonical shell ROT13 tool
echo "synt{ebg13}" | tr 'A-Za-z' 'N-ZA-Mn-za-m'
# tr: transliterate characters
# 'A-Za-z': source character set (all letters)
# 'N-ZA-Mn-za-m': destination — A maps to N, wraps at Z back to A
# Output: flag{rot13}

# rot13 utility (util-linux or coreutils on some systems)
echo "synt{ebg13}" | rot13

# Python
python3 -c "
import codecs
print(codecs.decode('synt{ebg13}', 'rot_13'))
"
# codecs.decode with 'rot_13': built-in codec, letters only

# Python using str.translate
python3 -c "
import str as s  # not needed, just demonstrate
table = str.maketrans(
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz',
    'NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm'
)
print('synt{ebg13}'.translate(table))
"
```

---

### ROT47

#### Definition

ROT47 extends the rotation concept to the printable ASCII range: characters `!` (0x21) through `~` (0x7E). This range contains 94 characters. With $k = 47 = 94/2$:

$$E(x) = D(x) = ((x - 33 + 47) \mod 94) + 33$$

where 33 is `ord('!')` — the offset of the start of the printable range.

ROT47 rotates over **all printable ASCII**, including digits, punctuation, and symbols — unlike ROT13 which only affects letters.

**Substitution sample:**

```
Plain:  ! " # $ % & ' ( ) * + , - . /
Cipher: P Q R S T U V W X Y Z [ \ ] ^

Plain:  0 1 2 3 4 5 6 7 8 9
Cipher: _ ` a b c d e f g h

Plain:  A B C D ... Z
Cipher: p q r s ... y

Plain:  a b c d ... z
Cipher: 0 1 2 3 ... 9 (wraps into digits)
```

#### CTF Recognition

- Output contains a mix of letters, digits, and symbols in a pattern suggesting rotation
- Unlike ROT13, digits and punctuation are also shifted — `flag{` encodes to `7=28\`
- Commonly used to obfuscate flag strings where special characters must also be hidden
- If ROT13 produces readable text but not the flag, try ROT47

**Fingerprint:** `flag{` under ROT47:

```python
''.join(chr(((ord(c) - 33 + 47) % 94) + 33) for c in 'flag{')
# '7=28{'  — wait, { is outside 0x21–0x7E? No: ord('{') = 123, within range
# correct: 'flag{' → '7=28{'  [Unverified — verify empirically]
```

```python
python3 -c "
s = 'flag{'
print(''.join(chr(((ord(c)-33+47)%94)+33) for c in s))
"
# Run to confirm; do not rely on manual calculation for exact output
```

#### Tool Application

```bash
# Python — ROT47
python3 -c "
def rot47(s):
    return ''.join(
        chr(((ord(c) - 33 + 47) % 94) + 33)
        if 33 <= ord(c) <= 126 else c
        for c in s
    )
print(rot47('input_string_here'))
"

# tr for ROT47 (requires explicit character mapping)
# The tr approach is impractical for ROT47 due to the range; Python is preferred

# One-liner decode
python3 -c "print(''.join(chr(((ord(c)-33+47)%94)+33) if 33<=ord(c)<=126 else c for c in open('/dev/stdin').read().strip()))" <<< "encoded_string"
```

---

### General Caesar Cipher: All 25 Shifts

When the shift is unknown, the keyspace is only 25 (since $k=0$ is identity and $k=26$ cycles back). Brute-force all shifts and identify the plaintext by English readability.

#### Brute Force

```python
def caesar_bruteforce(ciphertext):
    for k in range(1, 26):
        decrypted = []
        for c in ciphertext:
            if c.isalpha():
                base = ord('A') if c.isupper() else ord('a')
                decrypted.append(chr((ord(c) - base - k) % 26 + base))
            else:
                decrypted.append(c)
        print(f"k={k:2d}: {''.join(decrypted)}")

caesar_bruteforce("Znoy yi esp nlzcp zy espylo")
```

**Output** — one line per shift. Scan for readable English or a flag format.

#### Frequency Analysis (When Brute Force Is Impractical)

For longer ciphertexts, letter frequency analysis identifies the shift without brute force. English letter frequency order: `ETAOINSHRDLCUMWFGYPBVKJXQZ`

The most common letter in the ciphertext likely maps to `E` (or `T`).

$$k = (\text{ord}(\text{most\_frequent}) - \text{ord}(\text{'E'})) \mod 26$$

```python
from collections import Counter

def caesar_freq_analysis(ciphertext):
    letters = [c.upper() for c in ciphertext if c.isalpha()]
    freq = Counter(letters)
    most_common = freq.most_common(1)[0][0]
    k = (ord(most_common) - ord('E')) % 26
    print(f"Likely shift: {k}")
    return k
```

[Inference] Frequency analysis is reliable only for sufficiently long ciphertexts (typically 100+ characters). Short texts may not reflect standard English letter distribution. This is a heuristic, not a guaranteed decode.

---

### Caesar Variants

#### ROT5 (Digits Only)

Rotates digits `0–9` by 5. Self-inverse like ROT13.

```
0 1 2 3 4 5 6 7 8 9
5 6 7 8 9 0 1 2 3 4
```

```python
def rot5(s):
    return ''.join(
        chr((ord(c) - ord('0') + 5) % 10 + ord('0'))
        if c.isdigit() else c
        for c in s
    )
```

#### ROT18 (ROT13 + ROT5 Combined)

Applies ROT13 to letters and ROT5 to digits simultaneously. All other characters pass through.

```python
def rot18(s):
    result = []
    for c in s:
        if c.isalpha():
            base = ord('A') if c.isupper() else ord('a')
            result.append(chr((ord(c) - base + 13) % 26 + base))
        elif c.isdigit():
            result.append(chr((ord(c) - ord('0') + 5) % 10 + ord('0')))
        else:
            result.append(c)
    return ''.join(result)
```

#### Atbash Cipher

A Caesar variant where $k$ is not fixed — instead the alphabet is simply reversed. $A \leftrightarrow Z$, $B \leftrightarrow Y$, etc.

$$E(x) = (N - 1 - x) \mod N$$

For $N = 26$: $E(x) = 25 - x$. Atbash is self-inverse.

```
Plain:  A B C D E F G H I J K L M N O P Q R S T U V W X Y Z
Cipher: Z Y X W V U T S R Q P O N M L K J I H G F E D C B A
```

```python
def atbash(s):
    return ''.join(
        chr(ord('Z') - (ord(c) - ord('A'))) if c.isupper() else
        chr(ord('z') - (ord(c) - ord('a'))) if c.islower() else c
        for c in s
    )
```

**CTF Recognition:** No shift, just reversal. `flag{` → `uozt{`. The letter frequency distribution is identical to the plaintext — frequency analysis will not detect it. Instead, look for symmetric substitution: `A` always maps to `Z`, `B` to `Y`, etc.

#### Vigenère Cipher (Polyalphabetic Extension)

The Vigenère cipher applies a different Caesar shift to each character, with the shift determined by a repeating key string.

For key $K = k_0 k_1 \ldots k_{m-1}$:

$$E(x_i) = (x_i + k_{i \mod m}) \mod 26$$

This is not monoalphabetic — the same plaintext letter encrypts differently depending on its position. Frequency analysis on individual letters fails, but the **Kasiski examination** and **Index of Coincidence** reveal the key length.

```python
def vigenere_encrypt(plaintext, key):
    result = []
    key = key.upper()
    ki = 0
    for c in plaintext:
        if c.isalpha():
            base = ord('A') if c.isupper() else ord('a')
            shift = ord(key[ki % len(key)]) - ord('A')
            result.append(chr((ord(c) - base + shift) % 26 + base))
            ki += 1
        else:
            result.append(c)
    return ''.join(result)

def vigenere_decrypt(ciphertext, key):
    return vigenere_encrypt(ciphertext, 
        ''.join(chr((26 - (ord(k) - ord('A'))) % 26 + ord('A')) for k in key.upper()))
```

**Kasiski examination in brief:** Find repeated trigrams in the ciphertext. The distances between repetitions are likely multiples of the key length. GCD of those distances gives a candidate key length. Once length $m$ is known, split the ciphertext into $m$ streams (positions $0, m, 2m, \ldots$ form stream 0, etc.) and frequency-analyze each stream independently as a Caesar cipher.

---

### Index of Coincidence

The Index of Coincidence (IC) measures how likely two randomly chosen characters from a text are the same:

$$IC = \frac{\sum_{i=A}^{Z} f_i(f_i - 1)}{N(N-1)}$$

where $f_i$ is the frequency of letter $i$ and $N$ is the total letter count.

| Text Type | Expected IC |
|---|---|
| Random (uniform) | ~0.038 |
| English | ~0.065 |
| Simple Caesar (any shift) | ~0.065 (same distribution, shifted) |
| Vigenère (key length $m$) | between 0.038 and 0.065 |

A Caesar cipher (including ROT13) does not change the IC — the distribution is just shifted. A Vigenère cipher flattens the distribution toward uniform. IC near 0.065 on what looks like gibberish strongly suggests a Caesar/ROT variant.

```python
from collections import Counter

def index_of_coincidence(text):
    text = [c for c in text.upper() if c.isalpha()]
    N = len(text)
    if N < 2:
        return 0
    freq = Counter(text)
    return sum(f * (f - 1) for f in freq.values()) / (N * (N - 1))
```

---

### Worked CTF Example: Multi-Layer ROT

**Challenge:** A file contains:

```
Synt{Ebg13_Cynf_Ebg47_vf_sha}
```

**Step 1 — Apply ROT13** (letter shift):

```bash
echo "Synt{Ebg13_Cynf_Ebg47_vf_sha}" | tr 'A-Za-z' 'N-ZA-Mn-za-m'
# Flag{Rot13_Plus_Rot47_is_fun}
```

But this looks like it might have an inner layer. Check `{Rot13_Plus_Rot47_is_fun}` — it's readable English, so ROT13 was the only layer here.

**Alternate challenge:** `7=28lTD`

```python
python3 -c "
def rot47(s):
    return ''.join(chr(((ord(c)-33+47)%94)+33) if 33<=ord(c)<=126 else c for c in s)
print(rot47('7=28lTD'))
"
# flag{...}  ← verify output
```

---

### Automation: Detect and Decode

```python
import codecs
from collections import Counter

def ic(text):
    text = [c for c in text.upper() if c.isalpha()]
    N = len(text)
    if N < 2: return 0
    freq = Counter(text)
    return sum(f*(f-1) for f in freq.values()) / (N*(N-1))

def try_all_caesar(ct):
    results = []
    for k in range(26):
        pt = ''.join(
            chr((ord(c) - (ord('A') if c.isupper() else ord('a')) - k) % 26
                + (ord('A') if c.isupper() else ord('a')))
            if c.isalpha() else c for c in ct
        )
        results.append((k, ic(pt), pt))
    # Sort by IC descending — highest IC most likely English
    results.sort(key=lambda x: -x[1])
    for k, score, pt in results[:5]:
        print(f"k={k:2d} IC={score:.4f}: {pt[:60]}")

def try_rot47(ct):
    return ''.join(
        chr(((ord(c)-33+47)%94)+33) if 33<=ord(c)<=126 else c
        for c in ct
    )

ciphertext = input("Enter ciphertext: ")
print("\n[*] ROT13:")
print(codecs.decode(ciphertext, 'rot_13'))
print("\n[*] ROT47:")
print(try_rot47(ciphertext))
print("\n[*] All Caesar shifts (sorted by IC):")
try_all_caesar(ciphertext)
```

---

### Shell One-Liner Reference

```bash
# ROT13
echo "synt{grfg}" | tr 'A-Za-z' 'N-ZA-Mn-za-m'

# ROT13 of file contents
cat encoded.txt | tr 'A-Za-z' 'N-ZA-Mn-za-m'

# All 25 Caesar shifts
python3 -c "
import sys
ct = sys.argv[1]
for k in range(1,26):
    print(k, ''.join(chr((ord(c)-ord('A')-k)%26+ord('A')) if c.isupper()
          else chr((ord(c)-ord('a')-k)%26+ord('a')) if c.islower()
          else c for c in ct))
" "Znoy"

# Atbash
echo "uozt{" | tr 'A-Za-z' 'Z-Az-a'

# ROT47 (Python one-liner from shell)
python3 -c "print(''.join(chr(((ord(c)-33+47)%94)+33) if 33<=ord(c)<=126 else c for c in input()))" <<< "encoded"
```

---

### CTF Decision Tree

```
Ciphertext looks like shifted English text?
├── Only letters shifted → try ROT13 first
│   ├── "synt{" present → definitely ROT13
│   └── Still garbled → brute-force all 25 Caesar shifts
├── Digits and symbols also shifted → try ROT47
├── Alphabet reversed (A↔Z) → Atbash
├── Different shift per position → Vigenère
│   ├── Short text with guessable key → try common words as key
│   └── Longer text → Kasiski + IC analysis
└── None of the above → probably not a rotation cipher
```

---

**Related Topics**

- Vigenère cipher breaking — Kasiski examination, Index of Coincidence, key length recovery
- Frequency analysis fundamentals — letter frequencies in English and other languages
- Substitution cipher cryptanalysis — monoalphabetic ciphers beyond rotation
- XOR cipher — single-byte and multi-byte XOR, the bitwise equivalent of Caesar
- Affine cipher — generalized Caesar: $E(x) = (ax + b) \mod 26$, requires modular inverse
- CyberChef Magic operation — automated encoding/cipher detection
- Python `codecs` module — built-in ROT13 and other text encodings
- Polyalphabetic cipher history — Vigenère, Beaufort, Autokey variants in historical CTF problems