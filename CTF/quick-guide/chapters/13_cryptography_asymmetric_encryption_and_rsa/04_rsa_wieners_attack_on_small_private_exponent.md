## RSA Wiener's Attack on Small Private Exponent

### Underlying Mathematics: Why RSA Works and Where It Breaks

RSA security rests on the difficulty of factoring $n = p \cdot q$ given only $n$. The key relationship is:

$$e \cdot d \equiv 1 \pmod{\phi(n)}$$

where $\phi(n) = (p-1)(q-1)$. This means there exists an integer $k$ such that:

$$e \cdot d = k \cdot \phi(n) + 1$$

Rearranging:

$$\frac{e}{\phi(n)} \approx \frac{k}{d}$$

This approximation is the crack in the foundation. If $d$ is small, then $\frac{k}{d}$ is a fraction with a small denominator — and fractions with small denominators appear as **convergents** in the continued fraction expansion of $\frac{e}{n}$.

Wiener (1990) proved: if $d < \frac{1}{3} n^{1/4}$, then $d$ can be recovered efficiently from the public key $(e, n)$ using continued fractions.

---

### The Continued Fraction Connection

**Key Points**

- A continued fraction represents a real number as a sequence of integer approximations
- Every rational number has a finite continued fraction expansion
- The convergents of a continued fraction are the best rational approximations to a value with denominators up to a given size
- Because $\phi(n) \approx n$ (when $p, q$ are of similar size), the fraction $\frac{e}{n}$ approximates $\frac{e}{\phi(n)} \approx \frac{k}{d}$

The continued fraction of $\frac{e}{n}$ is:

$$\frac{e}{n} = a_0 + \cfrac{1}{a_1 + \cfrac{1}{a_2 + \cfrac{1}{a_3 + \cdots}}}$$

Each convergent $\frac{k_i}{d_i}$ is a candidate for the pair $(k, d)$.

---

### Wiener's Theorem — Formal Statement

**Theorem (Wiener, 1990):** Let $n = pq$ with $q < p < 2q$. Let $e \cdot d \equiv 1 \pmod{\phi(n)}$. If $d < \frac{1}{3} n^{1/4}$, then $\frac{k}{d}$ is a convergent of the continued fraction expansion of $\frac{e}{n}$, and $d$ can be found in polynomial time.

**Condition:** $q < p < 2q$ ensures $p$ and $q$ are "balanced" enough that $\phi(n) \approx n$ holds tightly. The attack [Unverified as universally applicable] may still work slightly outside this bound in practice, but the theorem does not guarantee it.

---

### Why $d < \frac{1}{3} n^{1/4}$?

The bound comes from the theory of Diophantine approximations. Specifically, if:

$$\left| \frac{e}{n} - \frac{k}{d} \right| < \frac{1}{2d^2}$$

then $\frac{k}{d}$ must appear as a convergent of $\frac{e}{n}$ (by Legendre's theorem).

Starting from $ed = k\phi(n) + 1$, dividing both sides by $d\phi(n)$:

$$\left| \frac{e}{\phi(n)} - \frac{k}{d} \right| = \frac{1}{d \cdot \phi(n)}$$

Since $\phi(n) \approx n$, the error approximates $\frac{1}{dn}$. For Legendre's condition to hold:

$$\frac{1}{dn} < \frac{1}{2d^2} \implies d < \frac{n}{2}$$

But a tighter analysis accounting for the difference between $n$ and $\phi(n)$ yields the $\frac{1}{3}n^{1/4}$ bound.

---

### Attack Algorithm — Step by Step

```mermaid
flowchart TD
    A["Public key: e, n"] --> B["Compute continued fraction
expansion of e/n"]
    B --> C["Enumerate convergents
k₀/d₀, k₁/d₁, k₂/d₂, ..."]
    C --> D["For each convergent k/d:
Check if d is valid"]
    D --> E{"k = 0 or
d is even?"}
    E -- "Skip" --> C
    E -- "Candidate" --> F["Compute φ(n) = (ed - 1) / k"]
    F --> G{"φ(n) is integer?"}
    G -- "No" --> C
    G -- "Yes" --> H["Solve: x² - (n - φ(n) + 1)x + n = 0"]
    H --> I{"Roots p, q are
integer and p·q = n?"}
    I -- "No" --> C
    I -- "Yes" --> J["d found! Decrypt: m = c^d mod n"]
```

**Step 1 — Compute continued fraction of $e/n$:**

The algorithm repeatedly applies: $a_i = \lfloor r_i \rfloor$, $r_{i+1} = \frac{1}{r_i - a_i}$, starting with $r_0 = e/n$.

**Step 2 — Generate convergents:**

$$\frac{h_{-1}}{k_{-1}} = \frac{1}{0}, \quad \frac{h_0}{k_0} = \frac{a_0}{1}$$



$$h_i = a_i \cdot h_{i-1} + h_{i-2}, \quad k_i = a_i \cdot k_{i-1} + k_{i-2}$$

Each $\frac{h_i}{k_i}$ is a convergent. Here $h_i$ is a candidate for $k$ and $k_i$ for $d$.

**Step 3 — Validate each candidate $(k, d)$:**

- Skip if $k = 0$ (trivial)
- Check $(e \cdot d - 1) \mod k = 0$ to test if $\phi(n) = \frac{ed-1}{k}$ is an integer
- Use the recovered $\phi(n)$ to find $p$ and $q$ by solving:

$$x^2 - (n - \phi(n) + 1)x + n = 0$$

since $p + q = n - \phi(n) + 1$ and $p \cdot q = n$.

- Verify $p \cdot q = n$: if so, $d$ is the real private exponent.

---

### Recognizing This in a CTF

**What the challenge looks like:**

- You are given $n$ and $e$ (and often a ciphertext $c$)
- $e$ is very large (close to $n$ in magnitude) — counterintuitively, a large $e$ implies a small $d$ because $ed \equiv 1 \pmod{\phi(n)}$
- Sometimes the challenge description hints at "efficiency" or "fast decryption"
- The value `d` may be hinted as small in flavor text, or the key generation script is provided showing `d` was chosen to be small first, then $e$ computed from it

**Red flags for Wiener's attack:**

- $e > n^{0.75}$ (rough heuristic that $d$ may be small) [Inference — not a guaranteed indicator]
- $e$ is of similar bit-length to $n$
- A custom key generation script that picks a small random $d$

---

### Practical CTF Walkthrough

**Example**

Given:

```
n = 460657813884289609896372056585544172485318117026246263899744329237492701820628359883219...
e = 354611102441307572056572181827925899198345350228753730931089393275463916544456626894...
c = 29692...
```

**Step 1 — Run `RsaCtfTool` or implement Wiener manually:**

```bash
python3 RsaCtfTool.py --publickey pub.pem --attack wiener --decrypt cipher.txt
```

- `--publickey pub.pem`: loads $n$ and $e$ from PEM format
- `--attack wiener`: selects Wiener's continued fraction attack specifically
- `--decrypt cipher.txt`: applies recovered $d$ to decrypt the ciphertext immediately

**Step 2 — Manual implementation in Python (when you need control):**

```python
from math import isqrt

def continued_fraction(e, n):
    """Generate continued fraction coefficients for e/n."""
    while n:
        yield e // n
        e, n = n, e % n

def convergents(cf):
    """Yield convergents (h, k) from continued fraction coefficients."""
    h_prev, h_curr = 1, 0
    k_prev, k_curr = 0, 1
    for a in cf:
        h_prev, h_curr = h_curr, a * h_curr + h_prev
        k_prev, k_curr = k_curr, a * k_curr + k_prev
        yield h_curr, k_curr

def is_perfect_square(n):
    """Check if n is a perfect square; return sqrt if so."""
    s = isqrt(n)
    return s if s * s == n else None

def wiener_attack(e, n):
    """
    Attempt Wiener's attack on RSA public key (e, n).
    Returns d if successful, None otherwise.
    """
    cf = continued_fraction(e, n)
    for k, d in convergents(cf):
        if k == 0:
            continue
        # phi(n) must be a positive integer
        if (e * d - 1) % k != 0:
            continue
        phi_n = (e * d - 1) // k
        # Solve x^2 - (n - phi_n + 1)x + n = 0
        # p + q = n - phi_n + 1,  p * q = n
        b = n - phi_n + 1
        discriminant = b * b - 4 * n
        if discriminant < 0:
            continue
        sqrt_disc = is_perfect_square(discriminant)
        if sqrt_disc is None:
            continue
        p = (b + sqrt_disc) // 2
        q = (b - sqrt_disc) // 2
        if p * q == n:
            return d  # Found it
    return None

# Usage
n = <paste n here>
e = <paste e here>
c = <paste ciphertext integer here>

d = wiener_attack(e, n)
if d:
    m = pow(c, d, n)
    print(m.to_bytes((m.bit_length() + 7) // 8, 'big'))
else:
    print("Attack failed — d may not be small enough")
```

**Explanation of each function:**

- `continued_fraction(e, n)`: yields coefficients $a_0, a_1, \ldots$ via the Euclidean algorithm — each step divides and takes the remainder
- `convergents(cf)`: builds $h_i$ and $k_i$ using the recurrence; $h_i$ is the candidate $k$, $k_i$ is the candidate $d$
- `is_perfect_square(n)`: uses integer square root to avoid floating-point errors — critical for large CTF integers
- The discriminant check $b^2 - 4n \geq 0$ and perfect-square test together verify $p$ and $q$ are real integers
- `pow(c, d, n)`: Python's built-in modular exponentiation — fast and exact for arbitrarily large integers

**Output**

```
b'CTF{sm4ll_d_1s_d4ng3r0us}'
```

---

### Using `owiener` Library (Common in CTF Solves)

```bash
python3 -c "
import owiener
n = <n>
e = <e>
d = owiener.attack(n, e)
print('d =', d)
"
```

- `owiener` is a pip-installable library implementing Wiener's attack directly
- [Inference] It may be available on BlackArch or installable via `pip install owiener` in a virtualenv
- Behavior may vary depending on input size and edge cases — test manually if `owiener` returns `None`

---

### Why the Attack Works at the Bit Level

RSA key generation typically picks $d$ first when optimizing for decryption speed (embedded systems, smart cards). The signer wants fast $c^d \mod n$, so chooses $d$ small, then derives $e = d^{-1} \mod \phi(n)$.

Because $\phi(n)$ is large (~2048 bits for a 2048-bit $n$), the inverse $e$ is also large. But the rational approximation $\frac{k}{d}$ has a tiny denominator $d$, and continued fractions are provably optimal at finding such fractions. The algorithm runs in $O(\log n)$ steps — polynomial time — making it devastating.

---

### Boundary Conditions and Limitations

| Condition | Effect |
| --- | --- |
| $d < \frac{1}{3}n^{1/4}$ | Attack guaranteed to succeed (Wiener's theorem) |
| $d \approx n^{1/4}$ to $n^{0.292}$ | [Speculation] Boneh-Durfee attack may apply; Wiener's may fail |
| $d > n^{0.292}$ | Neither Wiener nor Boneh-Durfee is known to work; RSA appears secure |
| $p \approx q$ (balanced primes) | Attack condition satisfied |
| $p \gg q$ | The approximation $\phi(n) \approx n$ weakens; attack [Inference] less reliable |

**Disclaimer:** The effectiveness of Wiener's attack on a specific instance depends on the exact values of $d$, $p$, and $q$. The theorem provides a sufficient condition, not a necessary one. Behavior outside the stated bound is not guaranteed.

---

### Distinguishing Wiener's from Related Attacks

```mermaid
flowchart TD
    A["RSA Challenge
(e, n, c given)"] --> B{"Is e very large
≈ size of n?"}
    B -- "Yes" --> C{"d < 1/3 · n^(1/4)
hinted or confirmed?"}
    C -- "Yes" --> D["Wiener's Attack
(Continued Fractions)"]
    C -- "Uncertain" --> E["Try Wiener first,
then Boneh-Durfee"]
    B -- "No" --> F{"Is e small?
e.g., e=3"}
    F -- "Yes" --> G["Small e attacks:
Håstad's broadcast,
Cube root attack"]
    F -- "No" --> H{"Multiple ciphertexts
same message?"}
    H -- "Yes" --> I["Common Modulus
or Håstad Attack"]
    H -- "No" --> J["Other RSA attacks:
Factordb, Fermat,
Coppersmith, etc."]
```

---

### Boneh-Durfee: The Stronger Successor

[Inference] When $d < n^{0.292}$, Boneh and Durfee (1999) extended Wiener's idea using lattice reduction (LLL algorithm) to recover $d$. This is outside Wiener's guarantee zone but within practical CTF scope for harder challenges.

CTF tools like `sage`'s `small_roots()` or dedicated Boneh-Durfee scripts implement this. If Wiener fails but $e$ is still suspiciously large, Boneh-Durfee is the next escalation.

---

### CTF-Specific Tips

- Always try `RsaCtfTool.py --attack wiener` first on any RSA challenge where $e$ appears large relative to $n$
- If the key generation script is provided, look for `d = random.randint(2, n**0.25)` or similar — this is a direct hint
- Some CTFs provide the PEM public key; extract $n$ and $e$ with:

```bash
openssl rsa -pubin -in pub.pem -text -noout
```

- `-pubin`: tells OpenSSL to treat the input as a public key (not private)
- `-text`: prints human-readable key components including $n$ (as "Modulus") and $e$ (as "Exponent")
- `-noout`: suppresses the base64 PEM output, showing only the parsed text
- Convert hex modulus output (with colons) to a Python integer:

```python
hex_str = "00:ab:cd:ef:...".replace(":", "").replace(" ", "").replace("\n", "")
n = int(hex_str, 16)
```

- If the challenge provides $d$ and asks you to find the flag — verify Wiener didn't apply and look for a different vulnerability

---

**Related Topics**

- Boneh-Durfee Attack (lattice-based extension of Wiener's for $d < n^{0.292}$)
- Coppersmith's Method and Small Roots (Sage `small_roots()` for partial key exposure)
- RSA Common Modulus Attack
- RSA Håstad's Broadcast Attack (small $e$ across multiple recipients)
- Lattice Reduction and LLL Algorithm (mathematical foundation for post-Wiener attacks)
- RSA Partial Key Exposure Attacks (known bits of $d$ or $p$)
- Fermat Factorization (when $p$ and $q$ are close in size)
- RSA Fault Attacks and Side-Channel Variants (hardware-level $d$ exposure)
- `RsaCtfTool` full attack chain and automation
- SageMath for cryptographic computations in CTF