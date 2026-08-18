## RSA Weak Parameter and Key Attacks

### Overview

RSA challenges in CTFs almost never attack the underlying math of well-implemented RSA — they exploit **parameter mistakes**: primes too small or too close together, exponents too small, moduli shared across keys, or nonce/randomness reuse. The core skill is rapidly triaging which public-key values (`n`, `e`, and any auxiliary data) are present, computing a handful of cheap diagnostic checks against them, and routing to the matching factorization or recovery technique rather than attempting brute-force factorization of a properly-generated modulus.

### File/Artifact Identification

**Key Points**
- RSA challenge data is almost always given as explicit numeric parameters (`n`, `e`, `c`, sometimes `p`/`q`/`d` fragments) in a text file, PEM key, or embedded in a script — identification means locating and extracting these values correctly, not decoding a binary format.
- PEM/DER key files can be parsed directly to extract `n` and `e` without manual hex parsing.

**Parameter identification table**

| Given | Format/Location | Extraction Method |
|---|---|---|
| Public key | `.pem`/`.pub`, `-----BEGIN PUBLIC KEY-----` | `openssl rsa -pubin -text -noout` |
| Private key (possibly partial) | `.pem`, `-----BEGIN RSA PRIVATE KEY-----` | `openssl rsa -text -noout` |
| Raw `n`, `e`, `c` | Text/JSON/Python script | Direct copy, verify as integers |
| Multiple public keys | Several `.pem`/`.pub` files | Check for shared `n` or shared `p`/`q` across keys |
| Ciphertext only, key embedded elsewhere | Challenge script/service | Extract via connecting to service or reading provided source |

**Command cheatsheet**
```bash
openssl rsa -pubin -in key.pem -text -noout      # dump n, e in readable form
openssl rsa -in privkey.pem -text -noout          # dump full private key components if available
openssl asn1parse -in key.pem                     # raw ASN.1 structure if openssl rsa fails
python3 -c "
from Crypto.PublicKey import RSA
key = RSA.import_key(open('key.pem').read())
print('n =', key.n)
print('e =', key.e)
"
```

### Decision Tree

```mermaid
flowchart TD
    A[RSA parameters extracted: n, e, possibly c] --> B{n is small enough to factor directly?}
    B -- Yes, under ~256 bits or known-weak size --> C[Direct factorization: factordb, yafu, msieve]
    B -- No --> D{Multiple public keys available with potential shared modulus?}

    D -- Yes --> E{Same n across two keys, different e?}
    E -- Yes --> F[Common modulus attack]
    E -- No --> G{Same n, is this actually same p or q reused across different n values?}
    G -- Yes --> H[GCD batch attack: gcd n1,n2 reveals shared prime]
    G -- No --> I{e is very small - 3, 5, 7?}

    D -- No, single key --> I
    I -- Yes, small e --> J{Message likely shorter than n, no padding?}
    J -- Yes --> K[Low public exponent attack: integer cube/nth root]
    J -- No, padded --> L{Multiple ciphertexts, same message, different n, same small e?}
    L -- Yes --> M[Hastad broadcast attack: CRT reconstruction]
    L -- No --> N{p and q suspiciously close in bit length?}

    I -- No, e is standard 65537 --> N
    N -- Yes, close primes suspected --> O[Fermat factorization]
    N -- No --> P{n bit length small enough for GNFS/ECM in reasonable time?}

    P -- Yes --> Q[yafu/msieve full factorization attempt]
    P -- No --> R{Partial private key bits leaked? d, p, or q fragment given}
    R -- Yes --> S[Partial key recovery: Coppersmith-based reconstruction]
    R -- No --> T[Re-examine challenge for additional leaked info: timing, padding oracle, side channel]
```

### Investigative Question Sequence

1. **What exactly is given — full public key, partial private key, multiple keys, or multiple ciphertexts?** — This single question determines which entire branch of attacks is even applicable before any computation begins.
2. **How large is `n` in bits?** — Sub-512-bit or similarly small moduli are directly factorable by general-purpose tools in seconds to minutes; anything at genuine 2048-bit strength with no other weakness present is not a factorization target at all.
3. **Is the same `n` reused across multiple provided keys/ciphertexts?** — Immediately suggests either a common-modulus attack (same `n`, different `e`) or shared-prime batch-GCD attack (different `n`, shared `p` or `q`).
4. **What is `e`?** — Very small `e` (3, 5, 7) opens low-exponent attacks, especially against unpadded or short messages; standard `e=65537` rules these out and shifts focus to modulus-based weaknesses.
5. **Are `p` and `q` likely close in magnitude?** — A modulus generated from two primes near each other (a known key-generation flaw) is efficiently factorable via Fermat's method regardless of overall bit length.
6. **Is any fragment of the private key (`d`, `p`, `q`, or specific bits of any of these) leaked or partially given?** — Opens Coppersmith-style partial key recovery, a fundamentally different technique from any factorization approach.
7. **Are multiple ciphertexts of the *same* plaintext available under different keys with the same small `e`?** — Enables Håstad's broadcast attack via CRT, independent of any individual modulus's factorability.

### Tool-and-Command Cheatsheet

**Key Points**

*Direct factorization for small/weak moduli*
```bash
# FactorDB - check if n has already been factored publicly (extremely common for CTF-weak n)
python3 -c "
from factordb.factordb import FactorDB
f = FactorDB(n)
f.connect()
print(f.get_factor_list())
"
curl "http://factordb.com/api?query=$n"

# yafu - general-purpose fast factorization (ECM, QS, GNFS)
yafu "factor($n)"

# msieve - GNFS for larger semiprimes
msieve -f n.txt

# sympy for smaller n
python3 -c "
from sympy import factorint
print(factorint(n))
"
```

*Fermat factorization (close primes)*
```python
import math

def fermat_factor(n):
    a = math.isqrt(n) + 1
    b2 = a*a - n
    while not math.isqrt(b2)**2 == b2:
        a += 1
        b2 = a*a - n
    b = math.isqrt(b2)
    return a - b, a + b

p, q = fermat_factor(n)
```

*Common modulus attack (same n, different e)*
```python
from Crypto.Util.number import inverse

def common_modulus_attack(c1, c2, e1, e2, n):
    g, a, b = extended_gcd(e1, e2)
    if a < 0:
        c1 = inverse(c1, n)
        a = -a
    if b < 0:
        c2 = inverse(c2, n)
        b = -b
    return (pow(c1, a, n) * pow(c2, b, n)) % n

def extended_gcd(a, b):
    if a == 0:
        return b, 0, 1
    g, x1, y1 = extended_gcd(b % a, a)
    return g, y1 - (b // a) * x1, x1
```

*Batch GCD (shared prime across different n values)*
```python
from math import gcd

moduli = [n1, n2, n3, n4]   # multiple public keys collected
for i in range(len(moduli)):
    for j in range(i+1, len(moduli)):
        g = gcd(moduli[i], moduli[j])
        if g != 1:
            print(f'Shared factor between key {i} and {j}: {g}')
```

*Low public exponent attack (small e, short/unpadded message)*
```python
from Crypto.Util.number import long_to_bytes
import gmpy2

def low_exponent_attack(c, e):
    m, exact = gmpy2.iroot(c, e)   # integer e-th root
    if exact:
        return long_to_bytes(int(m))
    return None
```

*Hastad broadcast attack (same message, multiple n, small e, e ciphertexts)*
```python
from sympy.ntheory.modular import crt
import gmpy2
from Crypto.Util.number import long_to_bytes

def hastad_attack(ciphertexts, moduli, e):
    combined, mod_product = crt(moduli, ciphertexts)
    m, exact = gmpy2.iroot(combined, e)
    return long_to_bytes(int(m)) if exact else None
```

*Wiener's attack (small private exponent d)*
```bash
python3 -c "
from owiener import attack
d = attack(e, n)
print('Recovered d:', d)
"
```

*Coppersmith / partial key recovery*
```bash
# Requires sagemath for lattice-based Coppersmith implementation
sage -c "
load('coppersmith.sage')
# recovers d or p given sufficient known bits, problem-specific parameterization
"
```

### RSA Parameter Diagnostic Script

**Example**

```python
from math import gcd, isqrt

def diagnose(n, e, other_ns=None):
    findings = []
    if n.bit_length() < 512:
        findings.append(f'n is small ({n.bit_length()} bits): try direct factorization')
    if e in (3, 5, 7):
        findings.append(f'e is small ({e}): check low-exponent attack viability')
    a = isqrt(n) + 1
    if (a*a - n) < (1 << 64):
        findings.append('p and q appear very close: Fermat factorization likely fast')
    if other_ns:
        for i, other in enumerate(other_ns):
            g = gcd(n, other)
            if 1 < g < n:
                findings.append(f'Shared factor with modulus {i}: batch GCD attack confirmed')
    return findings or ['No obvious weakness detected from basic checks']
```

### Common Red Herrings, Dead Ends, Misdiagnosis Traps

- **Attempting general-purpose factorization on a genuinely strong 2048+ bit modulus**: no CTF is designed to require breaking real RSA at standard key sizes — if `n` is large and none of the structural checks (close primes, shared factors, small `e`, leaked bits) trigger, the intended vulnerability is elsewhere (implementation flaw, side channel, or the "RSA" framing is a distraction from a different bug).
- **Ignoring FactorDB as beneath serious analysis**: many CTF-generated small/moderate moduli have already been factored by someone previously and are cached publicly — always check FactorDB before spending compute time on ECM/GNFS locally.
- **Assuming small `e` alone is sufficient for the low-exponent attack**: the low-public-exponent attack only works cleanly against unpadded or insufficiently padded messages; a properly OAEP-padded message with `e=3` is not vulnerable via simple integer root extraction.
- **Confusing "small `d`" with "small `e`"**: Wiener's attack targets a small *private* exponent `d`, a completely different vulnerability from small public exponent `e` — applying the wrong attack wastes significant time; the diagnostic must clearly distinguish which value is actually small.
- **Missing that Fermat factorization degrades badly when primes aren't close**: Fermat's method is extremely fast for close primes but becomes worse than trial division for primes of typical random separation — don't let it run indefinitely; if it hasn't converged quickly, the primes likely aren't close and a different attack applies.
- **Overlooking that multiple provided ciphertexts might use different `e` values internally despite a shared modulus**: common modulus attack strictly requires `gcd(e1, e2) = 1` (typically true, but verify) — a failure of the extended GCD step usually means this precondition wasn't actually met, not that the code is broken.
- **Treating a PEM "private key" file with an error on parse as unusable**: some challenges deliberately corrupt or redact parts of a PEM-encoded key, expecting the solver to manually parse the ASN.1 DER structure with `openssl asn1parse` to recover whatever partial components remain, rather than requiring a fully clean key file.

### Getting Unstuck Checklist

- Run the full basic diagnostic (bit length, `e` value, Fermat-proximity check, FactorDB lookup) as a matter of course on every RSA challenge before selecting a specific attack — most CTF RSA problems reveal their intended vulnerability from this checklist alone.
- If multiple files/keys are provided in the same challenge bundle, always test pairwise GCD across every modulus — shared-prime challenges are common and easy to miss if only single-key analysis is performed.
- If factorization tools stall, bound the attempt with a timeout and reconsider — a modulus that resists ECM/Fermat/FactorDB within a few minutes at CTF-relevant sizes is signaling "wrong approach," not "needs more compute."
- Double check which exponent (`d` vs `e`) is actually small before applying Wiener's attack versus a low-public-exponent attack — misapplying one for the other is a common, easily-avoided error.
- If a Coppersmith-style "partial bits known" scenario is suspected, verify exactly how many bits are known and in which position (high or low) — the required bit-fraction thresholds for a successful lattice attack are specific and worth confirming, e.g. via SageMath's documented Coppersmith implementations, before assuming the approach won't work.
- Re-read the challenge source/service code (if provided) for how ciphertext/keys are generated — CTF authors often leave the vulnerability visible directly in generation code (e.g., primes drawn from a narrow range, `e` hardcoded small) rather than requiring blind cryptanalysis.
- If truly stuck with a large modulus and no structural weakness found, reconsider whether "RSA" is the actual vulnerability at all — the flag may come from a padding oracle, a signature verification bypass, or another logic flaw adjacent to the RSA usage rather than the mathematics itself.

**Related Topics**
- Cryptography — Hash Length Extension Attacks
- Cryptography — XOR Cipher Analysis
- Cryptography — Classical and Substitution Cipher Identification
- Web Exploitation — Authentication Bypass (padding oracle / signature verification flaws)
- Binary Exploitation — Return-Oriented Programming (unrelated math tooling overlap: SageMath/Python scripting fluency)