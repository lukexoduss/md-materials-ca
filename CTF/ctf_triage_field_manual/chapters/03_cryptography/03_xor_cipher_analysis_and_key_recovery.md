## XOR Cipher Analysis and Key Recovery

### Overview

XOR challenges exploit the operation's reversibility and its ubiquity as a "cheap encryption" building block — single-byte XOR, repeating-key (Vigenère-style) XOR, and XOR against a known or partially-known plaintext. The entire attack surface rests on XOR's core algebraic property: `C = P XOR K` means `P = C XOR K` and, critically, `K = C XOR P` — so recovering any two of ciphertext, plaintext, or key immediately yields the third.

### File/Artifact Identification

**Key Points**
- XOR ciphertext has no inherent magic bytes or structural signature — identification relies on statistical tests (entropy, key-length periodicity) rather than format markers.
- The single strongest early signal is **suspiciously uniform high entropy** combined with a length that doesn't match any recognizable compressed/encrypted container format.

**Diagnostic signal table**

| Observation                                                            | Implication                                                             |
| ---------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| Entropy ~7.9-8.0 bits/byte, no file magic match                        | Likely XOR (or other stream cipher) over structured data                |
| Repeating byte patterns at regular intervals                           | Repeating-key XOR: interval hints at key length                         |
| Known file type expected (e.g., PNG, ZIP) but wrong magic bytes        | XOR against known-plaintext header is directly recoverable              |
| Ciphertext length matches a known plaintext's expected length          | Strong candidate for full known-plaintext key recovery                  |
| High byte-value frequency at 0x20 (space) equivalent shifted uniformly | Single-byte XOR against English text (space is most frequent character) |

**Command cheatsheet**
```bash
python3 -c "
import math, collections
data = open('cipher.bin','rb').read()
freq = collections.Counter(data)
entropy = -sum((c/len(data))*math.log2(c/len(data)) for c in freq.values())
print('Entropy:', entropy, 'bits/byte')
"
file cipher.bin
xxd cipher.bin | head -5
binwalk -E cipher.bin              # binwalk entropy graph
```

### Decision Tree

```mermaid
flowchart TD
    A[Suspected XOR ciphertext] --> B{Is any plaintext or expected file type known/guessable?}
    B -- Yes, known plaintext fragment or expected header --> C[Known-plaintext attack: XOR ciphertext against known plaintext to recover key directly]
    B -- No known plaintext --> D{Entropy suggests single-byte or multi-byte key?}

    D -- Single-byte XOR suspected --> E[Brute force all 256 keys, score by English-likeness]
    D -- Repeating-key XOR suspected --> F[Determine key length first]

    F --> G{Hamming distance / IC analysis across candidate key lengths}
    G --> H[Best candidate key length identified]
    H --> I[Split ciphertext into N interleaved streams by key length]
    I --> J[Solve each stream as independent single-byte XOR]
    J --> K[Recombine per-position key bytes into full key]

    C --> L{Recovered key is short/repeating pattern?}
    L -- Yes --> M[Confirmed repeating-key XOR: apply full key across entire ciphertext]
    L -- No, key same length as plaintext --> N[One-time pad: key only valid for this exact ciphertext, cannot extend]

    E --> O{Output is readable English/flag format?}
    K --> O
    M --> O
    O -- Yes --> P[Solved]
    O -- No --> Q[Reconsider: may not be XOR, or key length detection was wrong]
```

### Investigative Question Sequence

1. **Is any plaintext fragment, expected file header, or format known in advance?** — If yes, this collapses the entire problem to a direct XOR computation (`key = ciphertext XOR known_plaintext`) rather than any brute force or statistical analysis.
2. **What does the entropy of the ciphertext suggest?** — High, flat entropy (~7.9+ bits/byte) is consistent with XOR over reasonably-sized structured data; entropy alone doesn't distinguish XOR from other stream ciphers, but rules out plaintext or weakly-encoded data.
3. **Is the key likely single-byte or multi-byte (repeating)?** — Single-byte XOR is fully brute-forceable in 256 attempts trivially; repeating-key requires key-length detection first via Hamming distance or Kasiski-style analysis.
4. **What key length minimizes average normalized Hamming distance between adjacent blocks?** — This is the standard technique (as used in breaking classic repeating-key XOR, e.g., Cryptopals-style challenges) for determining key length without any known plaintext.
5. **Once key length is known, does splitting into N streams and solving each as single-byte XOR produce a coherent combined key?** — A key that's readable text itself (a word/phrase) is a strong confirmation signal versus a key that's random-looking bytes.
6. **Is the ciphertext length short relative to typical file/text sizes, suggesting a one-time-pad-style key (same length as plaintext)?** — Changes the attack from "find a short repeating key" to "this specific key only works for this specific ciphertext," which requires either full known-plaintext or a crib-dragging approach.
7. **Does the recovered plaintext make sense in context, or is it a near-miss (mostly readable with a few wrong bytes)?** — Near-misses often indicate the key length is a multiple/divisor of the true key length rather than fully wrong.

### Tool-and-Command Cheatsheet

**Key Points**

*Known-plaintext key recovery*
```python
def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

ciphertext = open('cipher.bin', 'rb').read()
known_plaintext = b'FLAG{'  # or known file header, e.g. b'\x89PNG\r\n\x1a\n'
key_fragment = xor_bytes(ciphertext[:len(known_plaintext)], known_plaintext)
print(key_fragment)
```

*Single-byte XOR brute force with English scoring*
```python
import string

def score_english(b):
    text = b.decode('latin-1', errors='ignore')
    common = sum(text.lower().count(c) for c in 'etaoin shrdlu')
    printable = sum(1 for c in text if c in string.printable)
    return common + printable

ciphertext = open('cipher.bin', 'rb').read()
results = []
for key in range(256):
    plain = bytes(b ^ key for b in ciphertext)
    results.append((score_english(plain), key, plain))
results.sort(reverse=True)
for score, key, plain in results[:5]:
    print(key, plain[:80])
```

```bash
# xortool - automated repeating-key XOR analysis, CLI
xortool cipher.bin                      # attempts key length detection + brute force automatically
xortool -l <keylength> cipher.bin       # force specific key length
xortool-xor -f cipher.bin -k "recovered_key"  # apply known key
```

*Repeating-key XOR — key length via Hamming distance*
```python
def hamming_distance(a, b):
    return sum(bin(x ^ y).count('1') for x, y in zip(a, b))

ciphertext = open('cipher.bin', 'rb').read()
best = []
for keysize in range(2, 41):
    chunks = [ciphertext[i:i+keysize] for i in range(0, keysize*4, keysize)]
    dist = sum(hamming_distance(chunks[i], chunks[i+1]) for i in range(len(chunks)-1))
    normalized = dist / keysize / (len(chunks)-1)
    best.append((normalized, keysize))
best.sort()
print(best[:5])  # lowest normalized distance = most likely key length(s)
```

*Repeating-key XOR — solve per-column once key length known*
```python
keysize = 5  # from Hamming distance analysis
ciphertext = open('cipher.bin', 'rb').read()
blocks = [ciphertext[i::keysize] for i in range(keysize)]
key = b''
for block in blocks:
    results = []
    for k in range(256):
        plain = bytes(b ^ k for b in block)
        results.append((score_english(plain), k))
    results.sort(reverse=True)
    key += bytes([results[0][1]])
print('Recovered key:', key)
```

*CyberChef equivalent operations*
```
XOR Brute Force (single-byte)
XOR (with known key, Hex/UTF8/Base64 key format)
```

### One-Time Pad / Full-Length Key Branch

**Key Points**
- If the key is genuinely as long as the plaintext and never reused, XOR is information-theoretically unbreakable without additional plaintext knowledge — the CTF angle is almost always **key reuse** across multiple messages, not attacking a truly random one-time pad directly.

```mermaid
flowchart TD
    A[Key length appears equal to ciphertext length] --> B{Multiple ciphertexts available, same suspected key?}
    B -- Yes --> C[Key reuse attack: XOR ciphertexts together to cancel key, recover P1 XOR P2]
    B -- No, single ciphertext only --> D{Any crib/known-word likely present in plaintext?}
    D -- Yes --> E[Crib dragging: slide known word across ciphertext, XOR to test for plausible surrounding text]
    D -- No --> F[Likely unsolvable without additional information: genuine OTP]
    C --> G[Crib-drag the P1 XOR P2 result to peel apart both plaintexts simultaneously]
```

```python
# Key reuse: XOR two ciphertexts encrypted under the same key cancels the key
c1 = open('cipher1.bin', 'rb').read()
c2 = open('cipher2.bin', 'rb').read()
xored = bytes(a ^ b for a, b in zip(c1, c2))
# xored now equals P1 XOR P2 - crib-drag known words against this combined stream
```

```python
# Crib dragging against combined P1 XOR P2 stream
crib = b'the '
for i in range(len(xored) - len(crib)):
    fragment = xor_bytes(xored[i:i+len(crib)], crib)
    if all(32 <= b < 127 for b in fragment):  # printable check
        print(i, fragment)
```

### Common Red Herrings, Dead Ends, Misdiagnosis Traps

- **Assuming single-byte XOR when output is only partially readable**: a partially-correct decode (some readable words, some garbage) at a guessed key length that's a divisor of the true key length is a classic trap — if the true key is length 6 and you test length 2 or 3, you get a partially-coherent but ultimately wrong result. Always test multiples/divisors of your top candidate key lengths.
- **Scoring English-likeness too naively**: simple letter-frequency scoring can be fooled by short ciphertexts or non-English plaintext — cross-check top-scoring candidates by eye rather than trusting the highest score blindly, especially for texts under ~50 bytes.
- **Forgetting that XOR key length detection via Hamming distance needs sufficient ciphertext length**: very short ciphertexts (under ~40-60 bytes) don't provide enough repeated block comparisons for reliable key-length statistics — expect noisy/unreliable results and consider brute-forcing small key lengths directly instead.
- **Missing that the "key" might itself be meaningful text (a password/phrase) rather than random bytes**: once a repeating key is recovered, if it looks like random bytes rather than a word/phrase, double check — many CTF XOR keys are intentionally memorable strings, and gibberish output suggests a key-length or per-column error.
- **Applying known-plaintext attack against the wrong offset**: if the known plaintext (e.g., a file magic header) doesn't start at ciphertext offset 0 due to a prepended wrapper/padding, the direct XOR recovery will produce a nonsensical key — try small offset shifts if the first attempt fails.
- **Not checking for nested encoding around the XOR layer**: ciphertext is frequently Base64 or hex-encoded before/after XOR is applied — decode any obvious encoding layer first (see Encoding Chain Recognition) before running XOR-specific statistical analysis, or the entropy/Hamming calculations will be meaningless.
- **Assuming XOR when it's actually a different stream cipher (RC4, ChaCha, etc.)**: repeating-key XOR and RC4-style stream ciphers can produce similarly high-entropy output; if key-length detection and single/repeating-byte XOR attacks all fail cleanly, reconsider whether this is genuinely XOR at all versus a different keystream-based cipher requiring different tooling. [Inference — differentiating a failed XOR attack from "this isn't XOR at all" requires judgment based on how cleanly other classical statistical tests behave.]

### Getting Unstuck Checklist

- Re-run Hamming distance key-length detection with a wider range (up to 40+ bytes) if the initial narrow scan produces no clear low-distance candidate.
- Try every divisor and small multiple of your top 2-3 candidate key lengths, not just the single lowest-distance result — true key length can be masked by harmonics in the statistic.
- If single-byte brute force across all 256 keys produces no clearly-winning candidate, verify you're not looking at repeating-key XOR misdiagnosed as single-byte.
- Check for a known file header/magic bytes as an implicit "known plaintext" even if no explicit plaintext was given — many challenges hide an image/archive behind XOR, and the expected magic bytes make key recovery immediate.
- If multiple ciphertext files are provided together, always test for key reuse across them via the XOR-combination/crib-dragging technique before assuming each must be solved independently.
- Strip any surrounding encoding (Base64/hex) and confirm you're operating on true raw bytes before running entropy or Hamming distance calculations — encoded XOR ciphertext produces misleading statistics.
- If scoring-based brute force yields a "confident" but wrong-looking result, manually inspect the next 5-10 ranked candidates — English-scoring heuristics can occasionally rank a wrong key above the correct one for short or unusual text.

**Related Topics**
- Cryptography — Classical and Substitution Cipher Identification
- Cryptography — Encoding Chain Recognition and Decoding
- Cryptography — Hash Length Extension Attacks
- Cryptography — RSA Common Attacks
- Binary Exploitation — Format String Vulnerabilities (XOR-based obfuscation in binaries)