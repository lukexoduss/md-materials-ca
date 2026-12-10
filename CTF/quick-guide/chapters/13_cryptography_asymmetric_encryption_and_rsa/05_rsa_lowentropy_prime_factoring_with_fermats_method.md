## RSA Low-Entropy Prime Factoring with Fermat's Method

### Underlying Mathematics: Factoring as a Difference of Squares

Fermat's factorization method (Pierre de Fermat, ~1643) rests on a simple algebraic identity. Any odd composite number $n$ can be written as a difference of two squares:

$$n = a^2 - b^2 = (a+b)(a-b)$$

where $a > b \geq 0$. Setting $p = a + b$ and $q = a - b$ yields a non-trivial factorization of $n$, as long as $a \neq b$ (which would give $q = 0$) and $a + b \neq n$ (which would give $p = n, q = 1$, the trivial case).

This is always possible for odd $n$ because any factorization $n = p \cdot q$ with $p \geq q \geq 1$ gives:

$$a = \frac{p + q}{2}, \quad b = \frac{p - q}{2}$$

Both $a$ and $b$ are integers when $p$ and $q$ have the same parity — which is guaranteed when $n$ is odd and $p, q > 1$ (both must then be odd).

The **key insight for RSA:** if $p$ and $q$ are close together, then $a = \frac{p+q}{2}$ is only slightly larger than $\sqrt{n}$, and $b = \frac{p-q}{2}$ is small. The algorithm finds $a$ very quickly by scanning integers near $\sqrt{n}$.

---

### Why "Low-Entropy Primes" Are Vulnerable

In standard RSA, $p$ and $q$ are chosen independently and uniformly at random from the space of primes of a given bit-length. When properly generated, $|p - q|$ is expected to be on the order of $n^{1/2}$, making Fermat's method require approximately $O(n^{1/2})$ steps — no better than trial division.

**Low-entropy prime generation** introduces one or more of these weaknesses:

| Weakness | Description |
| --- | --- |
| Close primes | $p \approx q$, so $b = \frac{p-q}{2}$ is small; Fermat converges in few steps |
| Shared seed | $p$ and $q$ derived from the same PRNG seed or bit pattern |
| Biased generation | Primes picked from a narrow range (e.g., $p, q \in [2^{511}, 2^{511} + 2^{20}]$) |
| Incremental primes | $q = \text{nextprime}(p)$ or similar sequential generation |

In all these cases, $p - q$ is small relative to $n^{1/2}$, and Fermat's method exploits exactly this.

---

### The Algorithm

**Input:** Odd composite $n$

**Output:** Non-trivial factor $p$ (or failure if $n$ is prime or the method is too slow)

$$a \leftarrow \lceil \sqrt{n} \rceil$$

Then iterate:

$$b^2 = a^2 - n$$

Check if $b^2$ is a perfect square. If yes, $b = \sqrt{b^2}$, and:

$$p = a + b, \quad q = a - b$$

Otherwise increment $a \leftarrow a + 1$ and repeat.

**Convergence:** The number of iterations is $O\!\left(\frac{(p-q)^2}{8n^{1/2}}\right)$ [Inference — derived from approximation of gap between $a$ and $\sqrt{n}$]. When $p - q$ is small (low-entropy case), this is very fast.

```mermaid
flowchart TD
    A["Input: n (RSA modulus)"] --> B["a = ceil(sqrt(n))"]
    B --> C["Compute b² = a² - n"]
    C --> D{"Is b² a
perfect square?"}
    D -- "No" --> E["a = a + 1"]
    E --> C
    D -- "Yes" --> F["b = isqrt(b²)"]
    F --> G["p = a + b
q = a - b"]
    G --> H{"p · q = n and
p,q > 1?"}
    H -- "No" --> I["Trivial factor;
continue or fail"]
    H -- "Yes" --> J["Return p, q
Factorization complete"]
```

---

### Mathematical Depth: Convergence Rate

Let $p > q$ be the two primes, with $p - q = \delta$. Then:

$$a = \frac{p + q}{2}, \quad \sqrt{n} = \sqrt{pq}$$

The gap between $a$ and $\sqrt{n}$ is:

$$a - \sqrt{n} = \frac{p+q}{2} - \sqrt{pq} = \frac{(\sqrt{p} - \sqrt{q})^2}{2}$$

Using $p = q + \delta$:

$$a - \sqrt{n} \approx \frac{\delta^2}{8q} \approx \frac{\delta^2}{8\sqrt{n}}$$

So the number of iterations of Fermat's algorithm before reaching $a$ from $\lceil\sqrt{n}\rceil$ is approximately:

$$\text{iterations} \approx \frac{\delta^2}{8\sqrt{n}}$$

**Example:** For a 1024-bit $n$ with $\delta = p - q \approx 2^{20}$ (a 20-bit gap — extremely small):

$$\text{iterations} \approx \frac{(2^{20})^2}{8 \cdot 2^{512}} = \frac{2^{40}}{2^{515}} = 2^{-475}$$

This rounds to fewer than 1 iteration — the algorithm finds the factorization on the very first or second step. In practice, [Inference] any $\delta \lesssim n^{1/4}$ leads to very fast convergence.

---

### Recognizing This in a CTF

**What the challenge looks like:**

- RSA challenge with a suspiciously factorable $n$
- Source code for key generation is provided and shows primes generated close together
- $n$ is 512, 1024, or 2048 bits but the generator uses a restricted range or sequential search
- Flavor text mentioning "optimized key generation," "fast key pair," or "seeded randomness"
- `factordb.com` lookup fails (the primes aren't known), but `n` doesn't factor by trial division either
- The challenge title contains words like "close," "neighbors," "twins," "adjacent," "near"

**Red flags in provided key-gen code:**

```python
# Suspicious pattern 1: sequential nextprime
p = getPrime(512)
q = nextprime(p)           # q is the very next prime after p — extremely close
n = p * q

# Suspicious pattern 2: same base
base = getrandbits(511)
p = nextprime(base)
q = nextprime(base + 2)    # Both derived from nearly identical seeds

# Suspicious pattern 3: bounded range
import random
p = getPrime_in_range(2**511, 2**511 + 2**20)  # Only 2^20 candidates
q = getPrime_in_range(2**511, 2**511 + 2**20)  # Same narrow range
```

In all three patterns, $|p - q|$ is far smaller than expected for proper RSA. [Inference — actual exploitability depends on the specific gap; not all narrow ranges guarantee success in a fixed iteration budget]

---

### Practical CTF Walkthrough

**Example**

Given:

```
n = 1889679...  (a large number where p and q were generated as nextprime(r), nextprime(r+2))
e = 65537
c = 7348291...
```

**Step 1 — Always check `factordb` first:**

```bash
python3 -c "
from factordb.factordb import FactorDB
n = <n>
f = FactorDB(n)
f.connect()
print(f.get_status(), f.get_factor_list())
"
```

**Step 2 — Apply Fermat's method directly:**

```python
from math import isqrt

def fermat_factor(n, max_iter=1_000_000):
    """
    Attempt Fermat's factorization on n.
    max_iter caps the search to avoid hanging on hard instances.
    Returns (p, q) if found within max_iter steps, else None.
    """
    if n % 2 == 0:
        return 2, n // 2          # Trivial: n is even

    a = isqrt(n)
    if a * a == n:
        return a, a               # n is a perfect square (p == q edge case)

    a += 1                        # Start just above sqrt(n)

    for _ in range(max_iter):
        b2 = a * a - n
        b = isqrt(b2)
        if b * b == b2:           # b² is a perfect square
            p, q = a + b, a - b
            assert p * q == n     # Sanity check
            return p, q
        a += 1

    return None                   # Failed within iteration budget

# Usage
n = <paste n>
e = 65537
c = <paste c>

result = fermat_factor(n)
if result:
    p, q = result
    print(f"p = {p}")
    print(f"q = {q}")
    from math import gcd
    phi_n = (p - 1) * (q - 1)
    d = pow(e, -1, phi_n)         # Python 3.8+: modular inverse
    m = pow(c, d, n)
    print(m.to_bytes((m.bit_length() + 7) // 8, 'big'))
else:
    print("Fermat failed — primes may not be close")
```

**Explanation of each key line:**

- `isqrt(n)`: integer square root — avoids floating-point precision loss on large integers; critical for 1024+ bit $n$
- `a += 1`: starts the search one step above $\sqrt{n}$ since $\lceil\sqrt{n}\rceil$ must be the starting $a$
- `b2 = a * a - n`: computes $b^2 = a^2 - n$ using integer arithmetic — no floats
- `b * b == b2`: perfect-square test using integer arithmetic only — `isqrt` then squaring is the correct pattern
- `pow(e, -1, phi_n)`: Python 3.8+ modular inverse; equivalent to `modinv(e, phi_n)` in older code
- `max_iter=1_000_000`: a practical cap; for CTF challenges where the attack applies, [Inference] success typically occurs within the first few hundred iterations

**Output**

```
p = 1374...
q = 1374...   (very close to p)
b'CTF{f3rm4t_cl0s3_pr1m3s}'
```

---

### Using `RsaCtfTool` and `msieve`

```bash
# RsaCtfTool with Fermat attack
python3 RsaCtfTool.py --publickey pub.pem --attack fermat --decrypt cipher.txt
```

- `--attack fermat`: selects Fermat's method specifically
- If the primes are close, this completes in seconds

```bash
# msieve for general factorization (falls back to Fermat internally for close primes)
msieve -v n_value
```

- `-v`: verbose output showing which factorization method succeeded
- `msieve` [Inference] uses Fermat early in its pipeline when $n$ is detected to have small factors or close prime structure

```bash
# yafu — another factoring tool that attempts Fermat automatically
yafu "factor(<n>)"
```

---

### SageMath Approach (Fast for CTF Scripting)

```python
# In a SageMath session or sage script
n = Integer(<n>)
e = 65537
c = Integer(<c>)

# Sage has built-in factor() but for RSA-sized n, use explicit Fermat:
from sage.all import isqrt, Integer

def fermat_sage(n):
    a = isqrt(n) + 1
    while True:
        b2 = a**2 - n
        b = isqrt(b2)
        if b**2 == b2:
            return a + b, a - b
        a += 1

p, q = fermat_sage(n)
phi = (p-1)*(q-1)
d = inverse_mod(e, phi)
m = power_mod(c, d, n)
print(bytes.fromhex(hex(m)[2:]))
```

- `Integer(...)`: Sage's arbitrary-precision integer type; arithmetic is exact
- `inverse_mod(e, phi)`: Sage's modular inverse function
- `power_mod(c, d, n)`: Sage's modular exponentiation

---

### Generalizations and Variants

#### Factorization via GCD After Shared Entropy

A related low-entropy attack: if two different RSA moduli $n_1 = p \cdot q_1$ and $n_2 = p \cdot q_2$ share a prime factor $p$ (due to the same PRNG seed at generation time), then:

$$\gcd(n_1, n_2) = p$$

This is not Fermat's method but exploits the same root cause — low-entropy prime generation. Always run pairwise GCDs on any set of RSA keys from the same source.

```python
from math import gcd

moduli = [n1, n2, n3, ...]   # collected from challenge
for i in range(len(moduli)):
    for j in range(i+1, len(moduli)):
        g = gcd(moduli[i], moduli[j])
        if g != 1:
            print(f"n[{i}] and n[{j}] share factor: {g}")
```

#### Pollard's p-1 Method (Complementary Attack)

If $p - 1$ is **smooth** (all prime factors are small), Pollard's $p-1$ method factors $n$ efficiently. This is a different low-entropy scenario: not close primes, but primes with weak internal structure. [Inference — exploitability depends on smoothness bound and available compute]

```mermaid
flowchart TD
    A["RSA n to factor"] --> B{"Check factordb"}
    B -- "Known" --> Z["Done"]
    B -- "Unknown" --> C{"Source code given?
Primes close?"}
    C -- "Yes / Likely" --> D["Fermat's Method
(close primes)"]
    C -- "p-1 smooth hint" --> E["Pollard p-1
(smooth prime structure)"]
    C -- "Multiple keys
from same source" --> F["Pairwise GCD
(shared prime)"]
    C -- "No hints" --> G["General tools:
msieve, yafu, GNFS"]
    D --> H["Recover p, q
Decrypt with d"]
    E --> H
    F --> H
    G --> H
```

---

### Edge Cases and Failure Modes

| Scenario | Behavior |
| --- | --- |
| $p = q$ (perfect square $n$) | `isqrt(n)` directly gives $p$; handle before Fermat loop |
| $n$ is even | Trial divide by 2 first; Fermat assumes odd $n$ |
| $p - q$ is large (random primes) | Fermat takes $O(n^{1/2})$ steps — impractical; abort early |
| $n$ is prime (CTF trick) | Fermat loops forever; always check primality first with `gmpy2.is_prime(n)` |
| Integer overflow | Use `isqrt` not `int(math.sqrt(...))` — floating point fails above ~$2^{53}$ |

**Always check primality before factoring:**

```python
import gmpy2
if gmpy2.is_prime(n):
    print("n is prime — RSA key is invalid or challenge is a trick")
```

- `gmpy2.is_prime`: uses Miller-Rabin with sufficient rounds for cryptographic integers; much faster than Sage's `is_prime` for standalone scripts

---

### Why Proper RSA Generation Avoids This

Secure RSA key generation mandates:

$$|p - q| > 2^{n/2 - 100}$$

for an $n$-bit modulus (NIST SP 800-56B guideline). This ensures $b = \frac{p-q}{2}$ is large enough that Fermat's method cannot converge within any feasible iteration budget. Additionally, $p$ and $q$ should each be independently seeded from a cryptographically secure random number generator (CSPRNG) with sufficient entropy.

**Disclaimer:** Claims about what "proper" key generation prevents are based on current best practices and mathematical analysis. Actual security depends on correct implementation of these guidelines — not the guidelines alone.

---

### Quick CTF Decision Tree for Fermat

```mermaid
flowchart TD
    A["Given RSA n, e, c"] --> B["Run factordb lookup"]
    B -- "Factors found" --> Z["Compute d, decrypt"]
    B -- "Not found" --> C["Check: is n prime?"]
    C -- "Yes" --> D["Invalid key or trick
challenge — reread problem"]
    C -- "No" --> E["Given keygen source?"]
    E -- "Yes" --> F{"Pattern:
nextprime(p+k)
or narrow range?"}
    F -- "Yes" --> G["Apply Fermat
max_iter=10^6"]
    F -- "No: p-1 smooth" --> H["Pollard p-1"]
    F -- "No: multiple n" --> I["Pairwise GCD"]
    E -- "No source" --> J["Try RsaCtfTool
--attack fermat,wiener,
factordb,pastctf,..."]
    G --> K{"p·q = n?"}
    K -- "Yes" --> Z
    K -- "No (timeout)" --> J
```

---

**Related Topics**

- Pollard's $p-1$ Factorization (smooth prime structure exploitation)
- Pollard's Rho Algorithm (general-purpose probabilistic factoring)
- Shared Prime Factor Attack via Pairwise GCD (low-entropy PRNG)
- Coppersmith's Method for Partial Prime Exposure (known high bits of $p$)
- GNFS and SNFS (general/special number field sieve for large $n$)
- `factordb` and `msieve` in CTF Workflows
- NIST SP 800-56B Prime Generation Requirements (what secure implementations do)
- Smooth Numbers and Their Role in Cryptanalysis
- RSA Key Validation and Sanity Checks in CTF Recon
- Batch GCD Attacks on Large Key Datasets (real-world weak key discovery)