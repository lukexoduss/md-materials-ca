## RSA Factoring with Known MSBs or LSBs of p

### Underlying Mathematics: Partial Information and Root Finding

RSA security assumes $n = p \cdot q$ is hard to factor given only $n$. But if an attacker knows a portion of one prime — even approximately — the problem collapses. The mathematical engine behind this class of attacks is **Coppersmith's theorem** (1996), which finds small roots of univariate (and multivariate) polynomials modulo $n$ using lattice reduction.

**Coppersmith's Theorem (informal):** Let $f(x)$ be a monic polynomial of degree $\delta$ over $\mathbb{Z}$. Given $n$, one can find all integer roots $x_0$ of $f(x) \equiv 0 \pmod{p}$ (for an unknown divisor $p$ of $n$) satisfying:

$$|x_0| < n^{1/\delta}$$

in polynomial time, without knowing $p$.

The degree $\delta$ of the polynomial and the size of the unknown determine feasibility. For partial prime knowledge, $\delta = 1$ (linear polynomial), so the unknown portion $x_0$ can be as large as $n^{1/1} = n$ — but the constraint comes from the size of $p$ relative to $n$, meaning roughly half the bits of $p$ is the practical threshold.

---

### Setting Up the Problem: Known MSBs

Suppose you know the high-order bits of $p$. Write:

$$p = \tilde{p} + x$$

where $\tilde{p}$ is the known approximation (with unknown low bits zeroed out) and $x$ is the unknown small correction. Since $p \cdot q = n$:

$$(\tilde{p} + x) \cdot q = n$$



$$q = \frac{n}{\tilde{p} + x}$$

Define the polynomial:

$$f(x) = \tilde{p} + x$$

We want to find $x$ such that $f(x) \equiv 0 \pmod{p}$, i.e., $p \mid (\tilde{p} + x)$. Since $f(x) = p$ when $x$ is correct, this is asking for the root of $f$ modulo $p$ — an unknown divisor of $n$.

Coppersmith's method finds $x$ if $|x| < n^{1/2}$, which means you need to know at least half the bits of $p$ (the most significant half) for the attack to apply.

**Why half?** $p \approx n^{1/2}$ (both primes are roughly equal size). The unknown portion $x < n^{1/2}$ is the entire lower half of $p$'s bits, so knowing the top $\sim \frac{1}{2}\log_2 n$ bits of $p$ — roughly half of $p$'s bit-length — is sufficient. [Inference — practical thresholds may vary by implementation and lattice parameters]

---

### Setting Up the Problem: Known LSBs

Suppose instead you know the low-order bits of $p$. Write:

$$p = x \cdot 2^k + r$$

where $r$ is the known $k$-bit suffix and $x$ is the unknown upper part. Since $p \mid n$:

$$n \equiv 0 \pmod{p} \implies n \equiv 0 \pmod{x \cdot 2^k + r}$$

Alternatively, from $n = p \cdot q$:

$$n \equiv r \cdot q \pmod{2^k}$$



$$q \equiv n \cdot r^{-1} \pmod{2^k}$$

This gives the LSBs of $q$ as well. Now both $p$ and $q$ are partially known. A **Hensel lifting** (iterative lifting modulo $2^1, 2^2, \ldots, 2^k$) can recover both primes fully when enough LSBs are known.

The threshold is again approximately half the bits: knowing $k \geq \frac{1}{2}\log_2 n$ low bits of $p$ allows full recovery. [Inference — exact threshold depends on implementation]

---

### The Lattice Reduction Engine: LLL

Coppersmith's method internally constructs a lattice from polynomials derived from $f(x)$ and finds a short vector using the **LLL algorithm** (Lenstra–Lenstra–Lovász, 1982). The short vector corresponds to a polynomial with the same root $x_0$ but now over $\mathbb{Z}$ — not just modulo $p$ — making it solvable by standard root-finding.

The key steps [Inference — simplified]:

1. Construct a family of polynomials $g_{i,j}(x) = x^j \cdot n^{m-i} \cdot f(x)^i$ for parameters $m$ (number of shifts) and $t$ (extra shifts)
2. Build a lattice basis matrix from coefficients of these polynomials evaluated at $x \cdot X$ (where $X$ is the bound on $|x_0|$)
3. Apply LLL to find a short basis vector
4. The short vector encodes a polynomial $h(x)$ with integer coefficients having $x_0$ as a root over $\mathbb{Z}$
5. Factor $h(x)$ over $\mathbb{Z}$ (e.g., using `roots()` in Sage) to recover $x_0$

```mermaid
flowchart TD
    A["Known: n, ẽp (approximation of p)"] --> B["Set up f(x) = ẽp + x
seek f(x) ≡ 0 mod p"]
    B --> C["Choose shift polynomials
gᵢⱼ(x) = xʲ · nᵐ⁻ⁱ · f(x)ⁱ"]
    C --> D["Build lattice basis matrix L
from polynomial coefficients"]
    D --> E["Apply LLL algorithm
to L — find short vector"]
    E --> F["Short vector → polynomial h(x)
with integer root x₀"]
    F --> G["Solve h(x) = 0 over ℤ
recover x₀"]
    G --> H["p = ẽp + x₀
q = n // p
Verify p · q = n"]
    H --> I["Compute φ(n), d
Decrypt ciphertext"]
```

---

### Hensel Lifting for Known LSBs

Hensel's lemma states: if $f(r) \equiv 0 \pmod{p}$ and $f'(r) \not\equiv 0 \pmod{p}$, then $r$ lifts uniquely to a root modulo $p^k$ for all $k \geq 1$.

For the LSB case, this translates to an iterative bit-by-bit recovery:

$$p \equiv r_1 \pmod{2}, \quad p \equiv r_2 \pmod{4}, \quad \ldots, \quad p \equiv r_k \pmod{2^k}$$

At each step, the next bit of $p$ (and $q$) is determined by:

$$n \equiv p \cdot q \pmod{2^{k+1}}$$

Since $n$, $p \bmod 2^k$, and $q \bmod 2^k$ are all known at step $k$, the $(k+1)$-th bit of $p$ is forced (there are two candidate bits; only one satisfies the congruence — or both, requiring a branch). This is essentially a **meet-in-the-middle** bit recovery.

---

### Recognizing This in a CTF

**What the challenge looks like:**

- RSA challenge where part of a prime is leaked or hinted
- A "hint" oracle that reveals some bits of $p$ after a query
- Key generation code that constructs $p$ from a partial known value:

```python
# Suspicious pattern 1: MSBs fixed, LSBs random
hint = getrandbits(512)              # Upper half of p
p = (hint << 512) | getPrime(512)    # Lower half random — MSBs known

# Suspicious pattern 2: LSBs fixed (e.g., from a modular constraint)
p = some_prime_with_known_low_64_bits

# Suspicious pattern 3: approximate p leaked
# "Here is a value close to p: ..."
approx_p = <some large number near p>

# Suspicious pattern 4: p constructed from shared component
seed = os.urandom(32)
p = int.from_bytes(seed, 'big') * 2**256 + random_low_bits  # seed = upper bits of p
```

**Red flags:**

- Challenge gives a "hint" that is a large integer close to but not equal to $p$
- Source shows `p >> k` or `p & mask` is revealed
- A server leaks `p % (2**k)` for some $k$
- The phrase "partial key exposure" in the challenge title

---

### Practical CTF Walkthrough — Known MSBs

**Scenario:** You know the top 512 bits of a 1024-bit prime $p$. You have $n$, $e$, $c$, and `high_bits_p`.

**Step 1 — Set up Coppersmith in SageMath:**

```python
# sage script: coppersmith_msb.sage

n = Integer(<n>)
e = Integer(<e>)
c = Integer(<c>)

# Known: upper 512 bits of p (1024-bit n => p is ~512 bits)
# high_bits_p has lower 512 bits zeroed
high_bits_p = Integer(<high_bits_p>)

# Unknown: lower bits of p, bounded by 2^(512) = sqrt(n) approximately
# Coppersmith root-finding: find x such that (high_bits_p + x) | n
# with |x| < X

X = Integer(2**512)           # Bound on the unknown x

# Define polynomial ring over ZZ
P.<x> = PolynomialRing(ZZ)
f = high_bits_p + x           # f(x) = p when x is the missing lower bits

# small_roots: Coppersmith's method for roots of f mod p (unknown divisor of n)
# beta: p >= n^beta (here p ~ n^0.5, so beta = 0.5)
# epsilon: controls lattice size / accuracy tradeoff (smaller = more accurate, slower)
roots = f.monic().small_roots(X=X, beta=0.5, epsilon=0.05)

print("Candidate roots:", roots)

for r in roots:
    p_candidate = high_bits_p + r
    if n % p_candidate == 0:
        p = p_candidate
        q = n // p
        print(f"p = {p}")
        print(f"q = {q}")
        phi_n = (p - 1) * (q - 1)
        d = inverse_mod(e, phi_n)
        m = power_mod(c, d, n)
        print(bytes.fromhex(hex(m)[2:]))
        break
```

**Explanation of key parameters:**

- `PolynomialRing(ZZ)`: Sage's polynomial ring over the integers — required for `small_roots`
- `f.monic()`: normalizes the polynomial to have leading coefficient 1; `small_roots` requires monic input
- `X=X`: the bound $X$ on the magnitude of the root; must satisfy $|x_0| < X$; set conservatively to the size of the unknown portion
- `beta=0.5`: asserts $p \geq n^{0.5}$; since $p \approx \sqrt{n}$ for balanced RSA primes, this is correct; adjusting higher if $p > q$ significantly
- `epsilon=0.05`: controls the LLL lattice dimension — smaller values use larger lattices, find roots in a wider range but take longer; 0.05 is a standard CTF starting point [Inference — may need tuning]
- `n % p_candidate == 0`: sanity check to confirm the root is the actual factor

---

### Practical CTF Walkthrough — Known LSBs

**Scenario:** You know the bottom $k = 512$ bits of $p$ (a 1024-bit prime). You have `low_bits_p = p % (2**512)`.

**Method 1 — Coppersmith with transformed polynomial:**

```python
# sage script: coppersmith_lsb.sage

n = Integer(<n>)
e = Integer(<e>)
c = Integer(<c>)

k = 512
low_bits_p = Integer(<low_bits_p>)   # p mod 2^k

# Write p = x * 2^k + low_bits_p
# We need x such that (x * 2^k + low_bits_p) | n
# Polynomial: f(x) = x * 2^k + low_bits_p

P.<x> = PolynomialRing(ZZ)
f = x * Integer(2**k) + low_bits_p

# p ~ 2^512, unknown x ~ 2^(512-k) = 2^0 = 1 when k=512 (trivial edge)
# For partial knowledge, say k=256: unknown x ~ 2^256
X = Integer(2**(512 - k))     # Adjust: size of unknown upper part

roots = f.monic().small_roots(X=X, beta=0.5, epsilon=0.05)

for r in roots:
    p_candidate = r * (2**k) + low_bits_p
    if n % p_candidate == 0:
        p = p_candidate
        q = n // p
        phi_n = (p - 1) * (q - 1)
        d = inverse_mod(e, phi_n)
        m = power_mod(c, d, n)
        print(bytes.fromhex(hex(m)[2:]))
        break
```

**Method 2 — Hensel Lifting (pure Python, no Sage needed):**

```python
def hensel_lift_factor(n, low_bits_p, k):
    """
    Recover p given n and the lowest k bits of p.
    Uses bit-by-bit Hensel lifting.
    Returns p if found, else None.

    n          : RSA modulus
    low_bits_p : p mod 2^k (the known LSBs)
    k          : number of known low bits
    """
    # At step i, we know p mod 2^i
    # Maintain a list of candidates (branching when both bits work)
    candidates = [low_bits_p]
    num_bits_p = n.bit_length() // 2    # Approximate bit-length of p

    for i in range(k, num_bits_p):
        new_candidates = []
        for p_partial in candidates:
            for bit in [0, 1]:
                # Candidate: set bit i of p
                p_try = p_partial | (bit << i)
                # Check: p_try * q_try ≡ n mod 2^(i+1)
                # q_try ≡ n / p_try mod 2^(i+1) — only valid if p_try is odd
                if p_try % 2 == 0:
                    continue
                # Use modular inverse of p_try mod 2^(i+1)
                mod = 1 << (i + 1)
                try:
                    p_inv = pow(p_try, -1, mod)
                except ValueError:
                    continue
                q_try = (n * p_inv) % mod
                # Check consistency: p_try * q_try ≡ n mod 2^(i+1)
                if (p_try * q_try) % mod == n % mod:
                    new_candidates.append(p_try)
        candidates = new_candidates
        if not candidates:
            return None   # No valid lift — low_bits_p may be wrong

    # Final candidates: check full factorization
    for p_candidate in candidates:
        if p_candidate > 1 and n % p_candidate == 0:
            return p_candidate
    return None

# Usage
from math import gcd
n = <n>
e = 65537
c = <c>
low_bits_p = <low_bits_p>
k = 256   # number of known LSBs

p = hensel_lift_factor(n, low_bits_p, k)
if p:
    q = n // p
    phi_n = (p - 1) * (q - 1)
    d = pow(e, -1, phi_n)
    m = pow(c, d, n)
    print(m.to_bytes((m.bit_length() + 7) // 8, 'big'))
else:
    print("Hensel lifting failed")
```

**Explanation of key lines:**

- `candidates`: list of partial $p$ values consistent with all bits lifted so far; branches when both 0 and 1 work (rare in practice, but possible)
- `bit << i`: tests setting the $i$-th bit of $p$; iterates from the first unknown bit up to the full bit-length
- `pow(p_try, -1, mod)`: modular inverse of $p$ modulo $2^{i+1}$; exists only when $p$ is odd (guaranteed for primes $> 2$)
- `(p_try * q_try) % mod == n % mod`: consistency check — valid partial lifts must satisfy $p \cdot q \equiv n \pmod{2^{i+1}}$
- Final loop: among surviving candidates, test which divides $n$ exactly

---

### Approximate MSBs: When the Hint Is Noisy

Sometimes the challenge leaks an approximation $\tilde{p}$ where:

$$|\tilde{p} - p| < 2^k$$

for some known bound $k$ (the error is bounded but $p \neq \tilde{p}$ exactly). This is still Coppersmith territory: define $f(x) = \tilde{p} + x$ with $|x| < 2^k$, and run `small_roots` with `X = 2**k`.

The requirement remains $2^k < n^{1/2}$, i.e., the error is smaller than $\sqrt{n}$. [Inference — in practice, `small_roots` may need `epsilon` tuning for large errors near the boundary]

```python
# Approximate hint case
approx_p = Integer(<approx_p>)
error_bound = Integer(2**200)    # known: |approx_p - p| < 2^200

P.<x> = PolynomialRing(ZZ)
f = approx_p + x

roots = f.monic().small_roots(X=error_bound, beta=0.5, epsilon=0.02)
# epsilon lowered for tighter bound — increases lattice size and runtime
```

---

### Bit-Length Thresholds Summary

Let $p$ be a 512-bit prime (so $n$ is 1024 bits). The table below summarizes approximate thresholds. [Inference — these are theoretical/empirical estimates; actual CTF behavior may vary by implementation and Sage version]

| Known portion | Bits known | Attack | Feasibility |
| --- | --- | --- | --- |
| Top 256+ bits of $p$ | ≥ 50% of $p$ | Coppersmith MSB | Practical in Sage |
| Bottom 256+ bits of $p$ | ≥ 50% of $p$ | Coppersmith LSB or Hensel | Practical |
| Top 100–256 bits of $p$ | 20–50% | Coppersmith (large lattice) | [Inference] Slow; may time out |
| < 100 bits of $p$ | < 20% | Neither method reliably | [Inference] Infeasible |
| Approximate $\tilde{p}$ within $2^{200}$ | ~39% error range | Coppersmith approximate | Practical |

---

### Tuning `small_roots` in Sage

```python
# Default call — try first
roots = f.monic().small_roots(X=X, beta=0.5)

# If no roots found, try tuning epsilon
roots = f.monic().small_roots(X=X, beta=0.5, epsilon=0.02)
# Smaller epsilon -> larger lattice -> slower but finds roots nearer the bound

# If p >> q (unbalanced primes), adjust beta
# beta: we assert p >= n^beta; if p ~ n^0.6, use beta=0.6
roots = f.monic().small_roots(X=X, beta=0.6, epsilon=0.05)
```

**Parameter meaning:**

- `X`: strict upper bound on $|x_0|$; if unsure, set to $2^{\text{unknown\_bits}}$
- `beta`: lower bound on $\log_n(p)$; for balanced primes always 0.5; increase if one prime is known to be larger
- `epsilon`: accuracy parameter controlling lattice dimension $m$; $m \approx \frac{1}{\epsilon}$; smaller $\epsilon$ means larger lattice and more compute

**Disclaimer:** `small_roots` behavior and convergence depend on Sage version and underlying FLINT/NTL backends. Results are not guaranteed for all inputs, especially near theoretical bounds.

---

### Visual: Information Flow in Partial Key Exposure

```mermaid
flowchart LR
    subgraph Known["Known Information"]
        N["n = p · q"]
        E["e (public exponent)"]
        C["c (ciphertext)"]
        HP["High bits of p
OR
Low bits of p
OR
Approximation p̃"]
    end
    subgraph Attack["Attack Path"]
        POLY["Construct polynomial f(x)
over ZZ"]
        LLL["LLL lattice reduction
(Coppersmith / Hensel)"]
        ROOT["Recover x₀
(missing bits of p)"]
        FACTOR["p = known_part + x₀
q = n // p"]
        DECRYPT["φ(n) = (p-1)(q-1)
d = e⁻¹ mod φ(n)
m = cᵈ mod n"]
    end
    N --> POLY
    HP --> POLY
    POLY --> LLL
    LLL --> ROOT
    ROOT --> FACTOR
    N --> FACTOR
    FACTOR --> DECRYPT
    E --> DECRYPT
    C --> DECRYPT
```

---

### CTF Toolkit Summary

```bash
# Sage (primary tool for Coppersmith)
sage coppersmith_msb.sage

# RsaCtfTool — tries partial key exposure automatically
python3 RsaCtfTool.py --publickey pub.pem --attack partial_d --decrypt cipher.txt
# Note: partial_d is related; for MSB/LSB of p, manual Sage scripts are more reliable [Inference]

# factor() in Sage — sometimes detects weak primes automatically
sage -c "print(factor(<n>))"

# Check factordb first — always
python3 -c "
from factordb.factordb import FactorDB
f = FactorDB(<n>); f.connect()
print(f.get_factor_list())
"
```

---

### Common Mistakes in CTF Solves

| Mistake | Consequence | Fix |
| --- | --- | --- |
| Using `float(sqrt(n))` instead of `isqrt` | Wrong $\tilde{p}$ due to precision loss | Always use `Integer(n).isqrt()` in Sage |
| Setting `X` too small | `small_roots` returns nothing | Increase `X` to $2^{\text{unknown\_bits}}$ |
| Setting `beta` too low | No constraint; method finds spurious roots | Set `beta` accurately to $\log_n(p)$ |
| Not calling `.monic()` | `small_roots` may raise an error | Always normalize |
| Using Python `int` instead of Sage `Integer` | Arithmetic silently overflows or loses precision | Cast all values with `Integer(...)` |
| Forgetting `n % p_candidate == 0` check | Accepting a spurious root as correct | Always verify the candidate divides $n$ |

---

**Related Topics**

- Coppersmith's Method — Full Theory and Multivariate Extensions
- Boneh-Durfee Attack (Coppersmith applied to small $d$)
- LLL Algorithm and Lattice Basis Reduction (mathematical foundation)
- RSA Partial Private Key Exposure (known bits of $d$)
- Håstad's Broadcast Attack (Coppersmith for small $e$ across recipients)
- Franklin-Reiter Related Message Attack
- RSA Stereotyped Messages (Coppersmith for known plaintext structure)
- Hensel's Lemma and $p$-adic Lifting in Cryptanalysis
- Lattice-Based CTF Challenges and `flatter` (faster LLL)
- SageMath `small_roots` Internals and Tuning