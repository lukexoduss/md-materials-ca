## Elliptic Curve Cryptography Pitfalls

### Overview

ECC challenges target implementation and parameter mistakes around elliptic curve discrete logarithm-based schemes (ECDSA, ECDH) rather than the underlying curve math itself — nonce reuse in ECDSA signatures, invalid-curve/small-subgroup attacks, weak or non-standard curve parameters, and small-order point injection. As with RSA, the goal is almost always spotting a specific parameter or protocol misuse rather than solving the general elliptic curve discrete logarithm problem (ECDLP) against a properly chosen curve.

### File/Artifact Identification

**Key Points**
- ECC challenge data typically includes curve parameters (`p`, `a`, `b`, generator `G`, order `n`), a public key point, and either signatures or ciphertext depending on scheme (ECDSA vs ECDH/ECIES).
- Identification means confirming whether standard, well-vetted curve parameters are in use (secp256k1, P-256/secp256r1, Curve25519) or custom/non-standard parameters — non-standard parameters are a strong signal of an intentional weakness.

**Parameter identification table**

| Given | Format/Location | Extraction Method |
|---|---|---|
| Standard curve name | `secp256k1`, `P-256`, `Curve25519` in code/comments | Use library's built-in curve definition directly |
| Explicit curve parameters | `p`, `a`, `b`, `G=(Gx,Gy)`, `n` given numerically | Verify against known standard curves; check for tampering |
| ECDSA signatures | `(r, s)` pairs, possibly multiple messages | Check for repeated `r` values across signatures |
| Public key point | `(x, y)` coordinates or compressed form | Verify point actually lies on the stated curve |
| PEM EC key | `-----BEGIN EC PRIVATE/PUBLIC KEY-----` | `openssl ec -text -noout` |

**Command cheatsheet**
```bash
openssl ec -in key.pem -text -noout -pubin      # dump curve name, public point
openssl ecparam -in key.pem -text -noout         # dump explicit curve parameters if non-standard
python3 -c "
from cryptography.hazmat.primitives.asymmetric import ec
# load and inspect curve name/parameters via library
"
sage: E = EllipticCurve(GF(p), [a, b])           # SageMath: construct curve, inspect properties
sage: E.order()                                   # check curve order for smoothness/weakness
```

### Decision Tree

```mermaid
flowchart TD
    A[ECC parameters/signatures provided] --> B{Curve is standard named curve secp256k1/P-256/etc?}
    B -- No, custom/explicit parameters --> C{Curve order n is smooth - many small prime factors?}
    C -- Yes --> D[Pohlig-Hellman attack: ECDLP solvable via small subgroups]
    C -- No, n has large prime factor --> E{Public key point actually validated as on-curve?}
    E -- Point NOT on stated curve --> F[Invalid curve attack: use point on weaker twist/related curve]
    E -- Point valid, curve genuinely strong --> G[Reconsider: custom curve may just be flavor, not weakness]

    B -- Yes, standard curve --> H{Multiple ECDSA signatures available?}
    H -- Yes --> I{Same r value appears across two+ signatures?}
    I -- Yes --> J[Nonce reuse attack: direct private key recovery]
    I -- No, r values all distinct --> K{Nonce generation is suspicious - sequential, low entropy, biased?}
    K -- Yes --> L[Lattice attack: HNP-based key recovery from biased/partial nonce leakage]
    K -- No --> M{Any single signature's nonce k leaked or guessable?}
    M -- Yes --> N[Direct private key recovery from single k]
    M -- No --> O[No obvious ECDSA weakness: reconsider other vectors]

    H -- No, single signature or ECDH only --> P{ECDH: is a small-order point being used maliciously?}
    P -- Yes --> Q[Small subgroup confinement attack]
    P -- No --> R{Weak/predictable private key range suspected?}
    R -- Yes --> S[Direct brute force over small key space]
    R -- No --> G
```

### Investigative Question Sequence

1. **Is a standard, well-known curve in use, or custom/explicit parameters?** — Custom parameters in a CTF are a strong signal that the curve itself was deliberately weakened; standard curves shift focus entirely to protocol-usage mistakes.
2. **If custom, is the curve order smooth (many small prime factors) rather than having one large prime factor?** — Smooth order enables Pohlig-Hellman to solve the discrete log by combining solutions in each small subgroup via CRT, turning an otherwise-hard ECDLP into a tractable one.
3. **Does the provided public key point actually satisfy the stated curve equation?** — A point not genuinely on the intended curve enables invalid-curve attacks, where computations silently occur on a different, weaker curve without either party's software necessarily checking.
4. **Are multiple ECDSA signatures available, and do any share the same `r` value?** — Identical `r` across two signatures directly and immediately leaks the private key via simple algebra — the single most common ECDSA CTF vulnerability.
5. **If no exact nonce reuse, is there partial nonce bias or leakage (e.g., known high/low bits, LSB always zero)?** — Opens lattice-based (Hidden Number Problem) attacks that recover the private key from many signatures with correlated nonce weaknesses.
6. **For ECDH: is a small-order or otherwise anomalous point being sent as a "public key"?** — Small-subgroup confinement can restrict the shared secret to a tiny, brute-forceable set of possible values.
7. **Is the private key itself constrained to an unusually small range or generated with insufficient entropy?** — Occasionally the "ECC" framing is a distraction from a direct brute-forceable key space.

### Tool-and-Command Cheatsheet

**Key Points**

*Curve parameter and point validation*
```python
def is_point_on_curve(x, y, a, b, p):
    return (y*y - (x**3 + a*x + b)) % p == 0

# Verify given public key point against stated curve
print(is_point_on_curve(Gx, Gy, a, b, p))
```

```bash
# SageMath - inspect curve order and factor it for smoothness
sage -c "
p = <prime>
a, b = <curve_coeffs>
E = EllipticCurve(GF(p), [a, b])
n = E.order()
print('Order:', n)
print('Factors:', factor(n))
"
```

*Pohlig-Hellman for smooth-order curves*
```python
sage: p, a, b = <params>
sage: E = EllipticCurve(GF(p), [a, b])
sage: G = E(Gx, Gy)
sage: P = E(Px, Py)   # public key point
sage: n = G.order()
sage: print(factor(n))   # confirm smoothness
sage: d = P.log(G)       # Sage's built-in discrete log, uses Pohlig-Hellman automatically for smooth order
```

*ECDSA nonce reuse (same r across signatures)*
```python
from Crypto.Util.number import inverse

def ecdsa_nonce_reuse(r, s1, s2, h1, h2, n):
    # k = (h1 - h2) / (s1 - s2) mod n
    k = ((h1 - h2) * inverse((s1 - s2) % n, n)) % n
    # d = (s1*k - h1) / r mod n
    d = ((s1 * k - h1) * inverse(r, n)) % n
    return d, k
```

*ECDSA biased nonce - lattice attack (HNP)*
```bash
# Requires sagemath's lattice reduction (LLL) capabilities
sage -c "
# Construct lattice from multiple (r, s, h) signature tuples with known nonce bias
# Standard HNP-to-lattice reduction, solve via LLL to recover private key
# Implementation is problem-specific; reference: 'minerva attack', 'biased nonce ECDSA lattice attack'
"
```

*Invalid curve attack (ECDH)*
```python
# Send a point on a different, weaker curve; if server doesn't validate, 
# computed shared secret leaks information constrained to that weak curve's small subgroup
def invalid_curve_point(weak_a, weak_b, p, small_order):
    # construct point of small order on an alternate curve sharing the same p
    pass  # problem-specific construction, typically via Sage curve enumeration
```

*Small subgroup / brute force for constrained key space*
```python
# If private key known to be small range, direct brute force via point multiplication
def brute_force_small_key(G, P, max_key, p, a, b):
    from sage.all import EllipticCurve, GF
    E = EllipticCurve(GF(p), [a, b])
    G_pt = E(G)
    for k in range(max_key):
        if k * G_pt == E(P):
            return k
    return None
```

### Curve Smoothness / Pohlig-Hellman Deep-Dive Branch

```mermaid
flowchart TD
    A[Custom curve order n obtained] --> B[Factor n completely]
    B --> C{All factors small - each under ~2^40-2^50?}
    C -- Yes, fully smooth --> D[Direct Pohlig-Hellman: solve discrete log in each subgroup, CRT combine]
    C -- Partially smooth, one large factor remains --> E[Pohlig-Hellman handles small factors, Pollard rho needed for remaining large factor]
    C -- No, single large prime factor dominates --> F[Curve genuinely strong: Pohlig-Hellman not viable, reconsider other vulnerability]
    D --> G[Sage .log method typically automates this end-to-end]
    E --> G
```

### Common Red Herrings, Dead Ends, Misdiagnosis Traps

- **Assuming standard curves (P-256, secp256k1, Curve25519) are ever directly attackable via ECDLP**: these are well-vetted, cryptographically strong curves — a CTF is never asking you to solve genuine ECDLP against them; if a standard curve is confirmed and no protocol-level mistake (nonce reuse, invalid point, etc.) is found, the vulnerability is elsewhere entirely, not in the curve math.
- **Missing repeated `r` values due to encoding differences**: signature components displayed in different formats (DER-encoded vs raw integers vs different byte orders) across multiple provided signatures can obscure that `r` values are actually identical — always parse to raw integers before comparing.
- **Confusing nonce reuse (same `k`) with key reuse (same private key, different `k`, different `r`)**: the same private key producing multiple signatures with distinct `r` values (proper nonce generation) is completely normal ECDSA usage and not attackable via the direct algebra approach — only literal `r`-value collision indicates nonce reuse.
- **Applying Pohlig-Hellman blindly without checking smoothness first**: attempting this attack against a curve with a genuinely large-prime-factor order wastes significant compute for no result — always factor the order first and confirm smoothness before committing to this approach.
- **Assuming invalid-curve attacks work against libraries with proper point validation**: many modern ECC libraries explicitly check that a received point lies on the expected curve before use — if such validation is confirmed present (from source code or documented behavior), invalid-curve attacks aren't viable and the vulnerability must be elsewhere.
- **Treating small-order point injection as automatically catastrophic**: the practical impact depends on how the derived shared secret is subsequently used — a small-subgroup-confined shared secret is dangerous when used directly as a key, but less so if passed through a KDF that happens to still provide adequate security margin against the constrained value; verify actual exploitability, don't just assume it.
- **Underestimating the lattice/HNP attack's data requirements**: biased-nonce lattice attacks typically require a substantial number of signatures (often dozens or more, depending on bias severity) to succeed reliably — a challenge providing only 2-3 signatures with subtle bias is unlikely to be solvable this way; reconsider whether outright nonce reuse (much simpler) is actually the intended path instead.

### Getting Unstuck Checklist

- Always factor the curve order first when custom parameters are given — this single step immediately tells you whether Pohlig-Hellman is viable and should happen before attempting any other ECC-specific attack.
- Explicitly parse and compare all signature `r` values as raw integers (not string/hex representations) across every provided signature — encoding artifacts are a common reason obvious nonce reuse gets missed.
- Verify the provided public key point actually satisfies the curve equation as a first, cheap sanity check — a failing check immediately points toward invalid-curve attack territory.
- If SageMath's built-in `.log()` discrete log method is slow or fails on a custom curve, manually verify the order's factorization first — an unexpectedly large prime factor explains why automated discrete log is struggling.
- If lattice/HNP-based nonce-bias attacks seem necessary but data is limited, double-check for simpler exact-repeat nonce reuse first — it's dramatically easier to exploit and easy to overlook once attention shifts to more sophisticated attacks.
- For ECDH-based challenges, confirm exactly how the shared secret is used downstream (direct key vs KDF-derived) before concluding a small-subgroup attack is fully exploitable end-to-end.
- If genuinely stuck with a standard curve and no protocol mistake found, revisit the broader challenge context — the ECC may be correctly implemented and the actual flag path lies in unrelated application logic surrounding it (e.g., how the derived key is subsequently used elsewhere in the system).

**Related Topics**
- Cryptography — RSA Common Attacks
- Cryptography — Hash Length Extension Attacks
- Cryptography — Block Cipher Mode Weaknesses
- Cryptography — Stream Cipher and Nonce Reuse Attacks
- Web Exploitation — Authentication Bypass (adjacent to signature-verification logic flaws)