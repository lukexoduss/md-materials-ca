## Classical and Substitution Cipher Identification

### Overview

Classical cipher challenges test pattern recognition against a small, well-defined set of pre-computer cryptographic schemes — Caesar/ROT, Vigenère, monoalphabetic substitution, transposition, and their variants. The core skill is rapid statistical and structural fingerprinting of ciphertext to identify *which* classical scheme is in play before attempting any solve, since each requires a completely different attack.

### File/Artifact Identification

**Key Points**
- Classical ciphers operate on text, so "identification" means statistical and structural analysis of the ciphertext itself, not file magic bytes.
- Character set composition is the first and fastest signal: letters-only, letters+digits, unusual symbol sets, or fixed-length groups all narrow the field immediately.

**Structural signal table**

| Observation | Likely Cipher Family |
|---|---|
| Only A-Z, preserves word lengths/spaces | Simple substitution (Caesar, Atbash, monoalphabetic) |
| Only A-Z, letter frequency flat (not English-like) | Polyalphabetic (Vigenère, Beaufort) or transposition |
| Same length as plaintext, letters only, IC near English | Transposition (letters unchanged, just reordered) |
| Digits only, grouped in pairs | Might be hex-encoded, or Playfair/Bifid coordinate output |
| Symbols/pigpen-style glyphs | Pigpen, dancing men, or custom symbol substitution |
| 5-letter groups regardless of word boundaries | Classic telegraphic formatting — common wrapper for many ciphers, not diagnostic alone |
| Only 24-26 unique symbols, repeating patterns | Monoalphabetic substitution — frequency analysis viable |

**Command cheatsheet**
```bash
python3 -c "
import collections, re
text = open('cipher.txt').read()
letters = re.findall(r'[A-Za-z]', text)
print('Length:', len(letters))
print('Unique chars:', len(set(letters)))
freq = collections.Counter(c.upper() for c in letters)
print(sorted(freq.items(), key=lambda x: -x[1]))
"
cat cipher.txt | tr -d ' \n' | wc -c        # raw length, check for divisibility (transposition key length hints)
```

### Decision Tree

```mermaid
flowchart TD
    A[Ciphertext provided] --> B{Character set: letters only?}
    B -- Yes --> C{Word lengths/spacing preserved?}
    B -- No, digits/symbols --> D[Likely encoding chain or symbol cipher: go to encoding-chain triage]

    C -- Yes --> E{Letter frequency distribution roughly matches English shape, just shifted?}
    C -- No, no spaces or uniform grouping --> F{Index of Coincidence IC calculated}

    E -- Yes, single peak shifted --> G[Caesar/ROT: try all 25 shifts]
    E -- Flat/non-English shape --> H[Monoalphabetic substitution: frequency analysis + pattern words]

    F -- IC near 0.066 English --> I[Transposition: letters unchanged, try columnar/rail fence]
    F -- IC near 0.038-0.045 --> J[Polyalphabetic: Vigenere/Beaufort, find key length first]
    F -- IC very low/flat --> K[Possibly modern crypto or random data: reconsider classical assumption]

    J --> L[Kasiski examination or IC-per-key-length scan to find key length]
    L --> M[Frequency analysis per column, solve as N interleaved Caesars]

    G --> N{Output contains readable English?}
    H --> N
    I --> N
    M --> N
    N -- Yes --> O[Solved]
    N -- No --> P[Reconsider cipher family, check for combined/double encryption]
```

### Investigative Question Sequence

1. **What's the character set — pure letters, letters+digits, or symbols?** — Immediately splits the problem into substitution-family vs. encoding-chain vs. symbol-cipher branches.
2. **Are word boundaries (spaces) preserved in the ciphertext?** — Preserved spacing strongly suggests substitution (word length pattern still visible); absence suggests transposition or deliberate obfuscation of word boundaries.
3. **What is the Index of Coincidence (IC)?** — The single most decisive statistic: ~0.066 (English-like) suggests transposition or monoalphabetic substitution (letter identities changed 1:1, distribution shape preserved); ~0.038–0.045 suggests polyalphabetic; flat/random suggests modern crypto or you're on the wrong track entirely.
4. **If polyalphabetic, what does Kasiski examination or an IC-per-trial-key-length scan suggest for key length?** — Determines how many independent Caesar-shift columns to solve.
5. **Do common short words (`the`, `and`, `to`) appear as repeated letter patterns even though the specific letters are unknown?** — Pattern-word matching (e.g., a 3-letter repeated group is very likely "THE") is often faster than full frequency analysis for short ciphertexts.
6. **Does a partial decrypt produce recognizable English fragments, or complete gibberish?** — Partial success confirms the right cipher family with a solvable-but-imperfect key/shift; total gibberish after a full valid attempt suggests wrong family or combined encryption layers.
7. **Is there a second layer underneath?** — Classical ciphers are frequently chained (e.g., Vigenère output then Base64-encoded, or substitution applied after transposition) — always re-run identification on the output.

### Tool-and-Command Cheatsheet

**Key Points**

*Frequency and IC analysis*
```bash
python3 -c "
import collections
text = ''.join(c.upper() for c in open('cipher.txt').read() if c.isalpha())
n = len(text)
freq = collections.Counter(text)
ic = sum(f*(f-1) for f in freq.values()) / (n*(n-1))
print('IC:', ic)   # ~0.066 English-like, ~0.038 random/polyalphabetic
"
```

*Caesar/ROT brute force*
```bash
python3 -c "
import string
text = open('cipher.txt').read()
for shift in range(26):
    table = str.maketrans(string.ascii_uppercase, string.ascii_uppercase[shift:]+string.ascii_uppercase[:shift])
    print(shift, text.upper().translate(table))
"
echo "CIPHERTEXT" | tr 'A-Za-z' 'N-ZA-Mn-za-m'    # quick ROT13 specifically via tr
```

*Monoalphabetic substitution*
```bash
quipqiup.com                          # web-based automated solver, extremely effective for short texts
python3 -m pip install --break-system-packages ngram-score
# Hill-climbing / simulated annealing substitution solvers use quadgram statistics to search key space
```

*Vigenère / polyalphabetic*
```bash
# Kasiski examination: find repeated substrings and their distances, GCD suggests key length
python3 -c "
import re
from math import gcd
from functools import reduce
text = ''.join(c.upper() for c in open('cipher.txt').read() if c.isalpha())
seqs = {}
for i in range(len(text)-3):
    trigram = text[i:i+3]
    seqs.setdefault(trigram, []).append(i)
distances = [b-a for v in seqs.values() if len(v)>1 for a,b in zip(v,v[1:])]
print('Likely key length factor:', reduce(gcd, distances))
"

# CyberChef Vigenere Brute Force operation, or:
python3 -m pip install --break-system-packages vigenere-cipher
echo "CIPHERTEXT" | python3 -c "
import sys
# once key length N known, split into N interleaved streams and solve each as Caesar
"
```

*Transposition*
```bash
# Columnar transposition - brute force small key lengths
python3 -c "
text = 'CIPHERTEXTHERE'
for cols in range(2, 12):
    rows = [text[i:i+cols] for i in range(0, len(text), cols)]
    transposed = ''.join(''.join(r[c] for r in rows if c < len(r)) for c in range(cols))
    print(cols, transposed)
"
# Rail fence - try small rail counts
python3 -c "
def rail_decode(text, rails):
    fence = [[] for _ in range(rails)]
    pattern = list(range(rails)) + list(range(rails-2, 0, -1))
    idx = 0
    # simplified: mark positions, refill in order, then read in zigzag
"
```

*Symbol ciphers*
```bash
# Pigpen/dancing-men: no CLI tool, requires visual symbol-to-letter mapping table lookup
# dcode.fr and similar reference sites document standard symbol sets for these
```

### Encoding-Chain Triage Branch

When digits/symbols dominate rather than pure letters, check whether it's actually a **modern encoding chain** (Base64/hex/binary layered) rather than a true classical cipher — very common as a wrapper around classical cipher output.

```mermaid
flowchart TD
    A[Non-pure-letter ciphertext] --> B{Charset is 0-9a-fA-F only?}
    B -- Yes --> C[Likely hex: decode and re-identify result]
    B -- No --> D{Charset is A-Za-z0-9+/= only?}
    D -- Yes --> E[Likely Base64: decode and re-identify result]
    D -- No --> F{Only 0/1 characters?}
    F -- Yes --> G[Binary: decode 8-bit groups to ASCII]
    F -- No --> H{Coordinate-pair pattern e.g. digits in twos?}
    H -- Yes --> I[Possibly Polybius/Bifid/Playfair coordinate output]
    H -- No --> J[Symbol cipher: compare against known symbol-set references]
```

```bash
echo "$CIPHERTEXT" | xxd -r -p                  # hex decode attempt
echo "$CIPHERTEXT" | base64 -d                  # base64 decode attempt
python3 -c "print(''.join(chr(int(b,2)) for b in '$CIPHERTEXT'.split()))"   # binary groups to ASCII
```

### Common Red Herrings, Dead Ends, Misdiagnosis Traps

- **Assuming preserved spacing rules out transposition**: some transposition variants (word-level or block-level) preserve overall spacing while still scrambling content — don't rule out a cipher family purely on one structural cue; combine IC with spacing observations.
- **Computing IC on too little ciphertext**: Index of Coincidence is a statistical measure that needs reasonable sample size (roughly 100+ letters) to be reliable — a short ciphertext's IC can misleadingly point toward the wrong family purely due to sample noise.
- **Trying frequency analysis before checking for Vigenère**: running single-alphabet frequency analysis against polyalphabetic ciphertext produces a flat, uninformative distribution that looks like "this doesn't work" — always confirm IC first to avoid wasting time on the wrong attack.
- **Forgetting Atbash and other fixed, keyless substitutions**: before brute-forcing 25 Caesar shifts or running full substitution solvers, quickly test well-known zero-parameter ciphers (Atbash: A↔Z, B↔Y...) — near-instant to rule in or out.
- **Over-trusting automated substitution solvers on short ciphertext**: quipqiup-style hill-climbing solvers need sufficient text length to converge reliably; very short substitution ciphertexts may need manual pattern-word deduction instead.
- **Missing a non-English plaintext assumption**: frequency analysis and quadgram scoring tools typically assume English by default — a challenge with a foreign-language flag/plaintext will silently fail standard solvers without an obvious error.
- **Treating 5-letter grouping as cryptographically meaningful**: this is historical telegraphic formatting convention, not a cipher-family signal by itself — don't over-index on group size alone.

### Getting Unstuck Checklist

- Recompute IC on the raw letter stream with all spaces/punctuation stripped — formatting artifacts can skew the statistic if not cleaned first.
- If Caesar/ROT13 brute force yields no plaintext, immediately check Atbash and simple keyword-based Caesar variants before escalating to full substitution solving.
- For suspected Vigenère with no clear Kasiski repeats, fall back to a brute-force IC scan across candidate key lengths 1–20 rather than relying solely on repeated-substring distance.
- If a partial decrypt looks "almost right" (a few readable words among garbage), suspect a slightly wrong key/shift or a hybrid cipher rather than a completely wrong family — try adjacent shifts/keys.
- Paste ciphertext into a general-purpose solver (CyberChef's "Magic" wand, dcode.fr identifier) as a sanity check against manual analysis — useful for catching less-common variants (Playfair, Bifid, Autokey) that don't fit the standard IC bands cleanly.
- If nothing classical fits, step back and reconsider whether this is actually an **encoding** (not encryption) problem — Base32/Base58/URL-encoding chains are frequently mistaken for classical ciphers at first glance.
- Check challenge metadata/title for cipher-family hints — "Caesar salad," "shifting sands," "square dance" (Playfair), etc. are common intentional naming hints in jeopardy-style challenges.

**Related Topics**
- Cryptography — RSA Common Attacks
- Cryptography — XOR Cipher Analysis
- Cryptography — Encoding Chain Identification (Base64/Hex/Binary layering)
- Cryptography — Hash Length Extension Attacks
- Steganography — Whitespace and Text-Layer Steganography