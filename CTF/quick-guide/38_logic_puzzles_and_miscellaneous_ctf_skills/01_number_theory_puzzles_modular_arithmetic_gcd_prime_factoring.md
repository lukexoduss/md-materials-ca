## Modular Arithmetic, GCD, and Prime Factoring

### Underlying Concept

Modular arithmetic defines a system where numbers "wrap around" upon reaching a modulus $n$. For integers $a, b$, we say $a \equiv b \pmod{n}$ if $n$ divides $(a - b)$. This forms the mathematical backbone of nearly all classical and modern cryptography, since operations like RSA, Diffie-Hellman, and elliptic curve cryptography are built entirely on modular exponentiation and the structure of the group $\mathbb{Z}/n\mathbb{Z}$.

The **Greatest Common Divisor (GCD)** of two integers is the largest integer dividing both without remainder. The **Euclidean Algorithm** computes this efficiently:

$$\gcd(a, b) = \gcd(b, a \bmod b), \quad \gcd(a, 0) = a$$

This runs in $O(\log(\min(a,b)))$ time, which is why it remains practical even for the enormous integers used in RSA (typically 1024–4096 bits).

**Prime factoring** is the decomposition of an integer into its prime components. Unlike GCD computation, no known classical polynomial-time algorithm exists for factoring large integers — this asymmetry (easy to multiply primes together, hard to factor the product back apart) is precisely what makes RSA secure. CTF challenges in this category typically exploit implementations where the "hard" factoring problem has been made *accidentally easy* through poor parameter choice.

### What the Challenge Looks Like

- A Python/Sage script or challenge description handing you an RSA public key $(n, e)$ and asking you to recover the private key or decrypt a ciphertext.
- Multiple public keys that appear related — e.g., sharing a modulus, sharing a prime factor, or using unusually small/close primes.
- A modulus $n$ that is small enough to factor directly, or has special mathematical structure (Fermat near-primes, smooth numbers).
- Puzzle-style number theory problems disguised as "logic puzzles" involving remainders, clock arithmetic, or Chinese Remainder Theorem (CRT) style clue combination ("the number leaves remainder 2 mod 3, remainder 3 mod 5...").
- Diffie-Hellman challenges where the prime modulus is small or the discrete log is otherwise feasible.

### How to Recognize It

| Signal | Likely Attack |
| --- | --- |
| $n$ is small (< 1024 bits) or challenge gives you time/compute hints | Direct factoring (Pollard's rho, trial division, Fermat) |
| Two ciphertexts, same $n$, different small $e$ | Common modulus attack |
| Multiple $n$ values across users/keys | Batch GCD to find shared factors |
| $p$ and $q$ described as "close together" | Fermat factorization |
| $e$ is very small (e.g., 3) and no padding | Low public exponent / Håstad's broadcast attack |
| Remainder-based clues ("mod 7 gives 3, mod 11 gives 5...") | Chinese Remainder Theorem reconstruction |
| $n$ has many small factors ("smooth") | Pollard's p-1 algorithm |

### Why It Works at a Low Level

**Euclidean GCD** works because any common divisor of $a$ and $b$ also divides $a \bmod b$; repeatedly reducing the pair preserves the GCD while shrinking the numbers geometrically fast (related to Fibonacci-ratio worst-case behavior), giving logarithmic convergence.

**Common modulus attacks** exploit that if two ciphertexts $c_1 = m^{e_1} \bmod n$ and $c_2 = m^{e_2} \bmod n$ encrypt the same message under the same $n$ with coprime exponents $e_1, e_2$, then by the Extended Euclidean Algorithm you can find integers $x, y$ such that $x e_1 + y e_2 = 1$, and recover:

$$m \equiv c_1^{x} \cdot c_2^{y} \pmod n$$

This works purely from GCD arithmetic — no factoring of $n$ is required at all.

**Fermat factorization** exploits $n = p \cdot q$ where $p$ and $q$ are close in value. Writing $n = a^2 - b^2 = (a-b)(a+b)$, if $p, q$ are close, $a = \frac{p+q}{2}$ is only slightly larger than $\sqrt{n}$, so incrementing $a$ from $\lceil\sqrt{n}\rceil$ upward and checking whether $a^2 - n$ is a perfect square converges very fast.

**Batch GCD** across many public moduli exploits implementation flaws (often bad RNG seeding) where two "independent" RSA keys accidentally share one prime factor. Computing $\gcd(n_1, n_2)$ directly and efficiently recovers that shared prime without factoring either number individually — this was the basis of real-world vulnerabilities [Unverified — I do not have a specific citation ready for this claim; treat the historical framing as commonly cited but not independently verified by me here] in embedded device key generation.

**CRT-style puzzles** rely on the Chinese Remainder Theorem: given pairwise coprime moduli $n_1, \dots, n_k$ and remainders $a_1, \dots, a_k$, there exists a unique solution modulo $N = \prod n_i$, reconstructable via:

$$x \equiv \sum_{i=1}^{k} a_i \cdot M_i \cdot y_i \pmod N, \quad \text{where } M_i = \frac{N}{n_i}, \; y_i = M_i^{-1} \bmod n_i$$

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 300" font-family="monospace" font-size="13">
<text x="400" y="24" text-anchor="middle" font-size="15" font-weight="bold">RSA Attack Decision Path (svg_diagram)</text>
<rect x="320" y="50" width="160" height="45" rx="6" fill="#fde68a" stroke="#92400e" />
<text x="400" y="77" text-anchor="middle">Given n, e, c</text>
<line x1="400" y1="95" x2="400" y2="120" stroke="#333" stroke-width="2" marker-end="url(#a2)" />
<rect x="180" y="120" width="180" height="50" rx="6" fill="#bfdbfe" stroke="#1e3a8a" />
<text x="270" y="140" text-anchor="middle">n small enough</text>
<text x="270" y="156" text-anchor="middle">to factor directly?</text>
<rect x="440" y="120" width="180" height="50" rx="6" fill="#bbf7d0" stroke="#065f46" />
<text x="530" y="140" text-anchor="middle">Multiple n or c</text>
<text x="530" y="156" text-anchor="middle">values given?</text>
<line x1="400" y1="95" x2="530" y2="120" stroke="#333" stroke-width="2" marker-end="url(#a2)" />
<line x1="400" y1="95" x2="270" y2="120" stroke="#333" stroke-width="2" marker-end="url(#a2)" />
<rect x="60" y="210" width="200" height="60" rx="6" fill="#fecaca" stroke="#7f1d1d" />
<text x="160" y="232" text-anchor="middle">Pollard's rho /</text>
<text x="160" y="248" text-anchor="middle">Fermat / trial division</text>
<rect x="420" y="210" width="180" height="60" rx="6" fill="#ddd6fe" stroke="#4c1d95" />
<text x="510" y="232" text-anchor="middle">Common modulus /</text>
<text x="510" y="248" text-anchor="middle">Batch GCD attack</text>
<line x1="270" y1="170" x2="160" y2="210" stroke="#333" stroke-width="2" marker-end="url(#a2)" />
<line x1="530" y1="170" x2="510" y2="210" stroke="#333" stroke-width="2" marker-end="url(#a2)" />
</svg>

### Tools and Techniques

- **`sympy`** (Python) — `sympy.factorint(n)` attempts factorization using multiple algorithms internally; suitable for small-to-medium $n$.
- **`RsaCtfTool`** — a purpose-built CTF utility that automatically tries dozens of known RSA attack vectors (common modulus, Wiener's attack, Fermat, small $e$, Bleichenbacher, etc.) against a given public key.
- **SageMath** — provides `factor(n)`, `gcd()`, `crt()`, and full modular arithmetic support with arbitrary precision; the standard tool for non-trivial number theory CTF work.
- **`yafu`** — a dedicated integer factorization tool implementing Pollard's rho, Pollard's p-1, and the quadratic/general number field sieve for larger composites.
- **`msieve`** — implements the general number field sieve (GNFS), used when $n$ is too large for simpler methods but factoring is still the intended path (uncommon in CTF due to compute time, but occasionally the intended "hard but doable" solution for mid-size moduli).
- **FactorDB (factordb.com)** — a searchable database of previously factored integers; always worth checking $n$ against before attempting to factor it yourself, since CTF-generated composites are sometimes reused or previously submitted.

### Worked Example: Common Modulus Attack

Given: same $n$, same message $m$, two ciphertexts encrypted with coprime exponents $e_1 = 3$, $e_2 = 5$.

```python
from sympy import mod_inverse, gcdex

n = 0x...  # given modulus
c1 = 0x... # ciphertext under e1
c2 = 0x... # ciphertext under e2
e1, e2 = 3, 5

# Extended Euclidean: find x, y such that x*e1 + y*e2 = gcd(e1, e2) = 1
g, x, y = gcdex(e1, e2)  # sympy returns (gcd, x, y)
assert g == 1  # required precondition — e1, e2 must be coprime

# Handle negative exponent by inverting the corresponding ciphertext mod n
if x < 0:
    c1 = mod_inverse(c1, n)
    x = -x
if y < 0:
    c2 = mod_inverse(c2, n)
    y = -y

m = pow(c1, x, n) * pow(c2, y, n) % n
print(m.to_bytes((m.bit_length() + 7) // 8, 'big'))
```

**Flag explanation:**

- `gcdex(e1, e2)` runs the Extended Euclidean Algorithm, returning the GCD along with Bézout coefficients $x, y$.
- The `assert g == 1` line enforces the precondition of this attack — it does not hold, and this attack does not apply, if the exponents share a common factor.
- Negative Bézout coefficients require inverting the corresponding ciphertext modulo $n$ first, since $c^{-x} = (c^{-1})^{x}$ for positive $x$.
- `pow(base, exp, mod)` performs fast modular exponentiation using Python's built-in three-argument form, which uses square-and-multiply internally — never manually compute `base**exp % mod`, as this fails for cryptographically large exponents due to intermediate value size.

### Worked Example: Fermat Factorization (close primes)

```python
import math

def fermat_factor(n):
    a = math.isqrt(n) + 1
    b2 = a * a - n
    while math.isqrt(b2) ** 2 != b2:
        a += 1
        b2 = a * a - n
    b = math.isqrt(b2)
    return a - b, a + b  # p, q

p, q = fermat_factor(n)
```

- `math.isqrt` computes an exact integer square root without floating-point rounding errors, critical for correctness at cryptographic bit-lengths.
- The loop terminates quickly only when $p, q$ are close together (a poor key generation practice); for well-separated random primes this loop would run for an impractically long time, which is precisely the property that makes correctly generated RSA keys resistant to this attack. [Inference] based on the mathematical structure of the algorithm — actual runtime in a specific CTF environment is not something I can verify without testing the specific $n$.

**Key Points**

- GCD-based attacks (common modulus, batch GCD) never require factoring $n$ — they exploit relationships *between* values, which is computationally far cheaper than factoring any single large composite.
- Fermat factorization only becomes practical when $p$ and $q$ are abnormally close; this is a key generation flaw, not a general weakness of RSA.
- I cannot verify the runtime of any specific factoring attempt against a specific challenge's modulus without seeing the actual numbers — treat stated "should factor quickly" claims in writeups as [Unverified] until tested.
- Always check FactorDB before running local factorization — it is common in practice for CTF-set composites to already be indexed.

**Related Topics**

- Cryptography — RSA padding oracle attacks (Bleichenbacher, PKCS#1 v1.5)
- Cryptography — Wiener's attack for small private exponent $d$
- Cryptography — Diffie-Hellman discrete log challenges (Pohlig-Hellman for smooth-order groups)
- Cryptography — Elliptic curve point arithmetic and small-order curve attacks
- Miscellaneous/General — Chinese Remainder Theorem puzzle reconstruction from multiple modular clues
- Reverse Engineering — Recovering embedded RSA parameters from compiled binaries