## Pohlig-Hellman on Weak Diffie-Hellman Groups

### Underlying Concept

Diffie-Hellman key exchange relies on the discrete logarithm problem (DLP) being hard in a chosen group: given a generator $g$, a prime modulus $p$, and a public value $h = g^x \mod p$, recovering the secret exponent $x$ should be computationally infeasible. The security of this assumption depends entirely on the structure of the multiplicative group $\mathbb{Z}_p^*$, specifically the factorization of its order, $p - 1$.

The Pohlig-Hellman algorithm exploits the case where $p - 1$ is **smooth** — meaning it factors into small prime powers rather than having at least one large prime factor. [Inference] This is a structural property of the group order, not of the prime $p$ itself, so a prime can be cryptographically "large" in bit-length while still producing an insecure group if $p-1$ factors poorly.

#### Why Group Order Factorization Matters

By the Chinese Remainder Theorem, if the order of the group $n = p - 1$ factors as

$$n = q_1^{e_1} \cdot q_2^{e_2} \cdots q_k^{e_k}$$

then solving the discrete log problem modulo $n$ can be decomposed into solving it independently modulo each prime power $q_i^{e_i}$, then recombining the partial results with CRT. The cost of solving DLP in a subgroup of order $q_i^{e_i}$ is roughly $O(\sqrt{q_i})$ using Pollard's rho or baby-step giant-step within that subgroup. [Inference] This means the overall difficulty of the attack is governed by the **largest prime factor** of $n$, not by $n$ itself or by $p$.

If every $q_i$ is small (commonly cited as the "smooth" threshold being on the order of $2^{20}$ to $2^{40}$, depending on available compute), the discrete log can be fully recovered in practical time even for a 2048-bit modulus. [Unverified] Exact feasible bit-sizes depend heavily on available CPU/GPU resources and time budget for the specific CTF, so I cannot state a universal cutoff.

### Algorithm Walkthrough

Given $h = g^x \mod p$ and the factorization $p - 1 = \prod q_i^{e_i}$:

1. **Factor the group order.** Compute $n = p - 1$ and factor it. This step itself can be the bottleneck if $n$ has a large factor — if factoring fails or takes too long, the group likely is not smooth and Pohlig-Hellman is not viable alone.
2. **For each prime power factor $q_i^{e_i}$:**
   - Compute the projection of $g$ and $h$ into the subgroup of order $q_i^{e_i}$ by raising both to the power $n / q_i^{e_i}$.
   - Solve the discrete log in this smaller subgroup using Pollard's rho, baby-step giant-step (BSGS), or — if $e_i > 1$ — a lifting procedure that solves digit-by-digit in base $q_i$ (this is the part that gives the algorithm its name, distinguishing it from a simple CRT-based DLP split).
   - This yields $x \mod q_i^{e_i}$.
3. **Recombine with CRT.** Once $x \mod q_i^{e_i}$ is known for every factor, CRT reconstructs $x \mod n$, which (assuming $n \approx p-1$ covers the full range) gives the complete secret exponent.

### Recognizing the Challenge

**What it looks like in a CTF:**

- A DH key exchange or DH-based encryption scheme (sometimes ElGamal, sometimes a custom "textbook DH" implementation) where the challenge provides $p$, $g$, and $h$ (or a public key).
- The prime $p$ may look superficially large and "secure" (e.g., 1024 or 2048 bits), but is either randomly generated without safe-prime checks, or deliberately constructed by the challenge author.
- Sometimes the challenge script itself is given, and a quick read shows $p$ was generated via `random_prime()` or similar without verifying that $(p-1)/2$ is also prime (the "safe prime" property that prevents this exact attack).
- Encrypted flag or session key derived directly from the shared DH secret.

**Recognition checklist:**

- DH/ElGamal scheme present → immediately factor $p - 1$.
- If factoring $p - 1$ completes quickly and yields only small-to-moderate primes → Pohlig-Hellman applies directly.
- If factoring yields one large prime factor with everything else small → Pohlig-Hellman recovers $x$ only modulo the product of the small factors; this partial result can sometimes be combined with **Pollard's rho** on the remaining large factor, or used to brute-force the remainder of the exponent space if it's now small enough.

### Why It Works at a Low Level

The shared structure of $\mathbb{Z}_p^*$ as a cyclic group of order $p-1$ means it decomposes (via the fundamental theorem of finite abelian groups / CRT) into a direct product of cyclic groups of prime-power order. Discrete log in a cyclic group of order $N$ is exactly as hard as the hardest discrete log in its prime-power components — there is no extra protection from working "inside" the bigger group once it splits this way. [Inference] This is precisely analogous to why RSA moduli are not factored digit-by-digit but DH group orders, being exponent spaces rather than products of two large primes, decompose multiplicatively in a way that's directly exploitable.

This is also why **safe primes** ($p = 2q + 1$ where $q$ is itself prime) are the standard defense: the only factors of $p-1 = 2q$ are $2$ and $q$, and $q$ is chosen large, so the subgroup decomposition gives the attacker nothing better than attacking the full group directly.

### Worked Example Pattern

```python
from sympy import factorint, discrete_log
from functools import reduce
from sympy.ntheory.modular import crt

p = 0xDEADBEEF...  # given prime
g = 2               # given generator
h = 0xCAFEBABE...   # given public value (attacker's target)

n = p - 1
factors = factorint(n)   # {2: 1, 3: 1, 1009: 1, 99989: 1, ...}

remainders = []
moduli = []

for q, e in factors.items():
    qe = q**e
    gi = pow(g, n // qe, p)
    hi = pow(h, n // qe, p)
    xi = discrete_log(p, hi, gi)   # solves DLP within this small subgroup
    remainders.append(xi)
    moduli.append(qe)

x, modulus = crt(moduli, remainders)
print(f"x = {x} (mod {modulus})")
```

**Flag notes:**

- `factorint(n)` is the critical step; for CTF-sized smooth primes this typically completes in seconds using trial division plus Pollard's rho/ECM internally.
- `discrete_log()` from `sympy` automatically dispatches to Pollard's rho or BSGS depending on subgroup size — for genuinely small subgroups (under ~$2^{20}$), this is near-instant.
- If `crt(moduli, remainders)` recovers $x$ modulo a value smaller than $p-1$, the exponent space remaining is $(p-1)/\text{modulus}$. If this residual range is small (say under $2^{40}$), brute-force search over that range — checking $g^{x + k \cdot \text{modulus}} \equiv h$ — completes the recovery. [Inference] Feasibility of this final brute-force step depends on the residual range size and available compute time within the competition window.

For production-grade tooling beyond `sympy`, `pohlig_hellman` implementations exist in **SageMath** (`discrete_log` with automatic algorithm selection) and are generally faster for larger smooth-factor subgroups due to optimized BSGS/Pollard rho implementations.

### Diagram: Group Order Decomposition

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 420">
<text x="380" y="28" text-anchor="middle" font-size="17" font-weight="bold" fill="#1a1a2e">Pohlig-Hellman: Group Order Decomposition (svg_diagram)</text>
<rect x="40" y="60" width="680" height="60" rx="6" fill="#dbe9ff" stroke="#3b5bdb" stroke-width="1.5" />
<text x="380" y="85" text-anchor="middle" font-size="13" font-weight="bold" fill="#1a1a2e">DLP in Z_p* : solve h = g^x mod p</text>
<text x="380" y="105" text-anchor="middle" font-size="12" fill="#333">order n = p - 1 = 2 × 3 × 1009 × 99989 × ...</text>
<line x1="120" y1="120" x2="120" y2="160" stroke="#555" stroke-width="1.5" />
<line x1="280" y1="120" x2="280" y2="160" stroke="#555" stroke-width="1.5" />
<line x1="460" y1="120" x2="460" y2="160" stroke="#555" stroke-width="1.5" />
<line x1="620" y1="120" x2="620" y2="160" stroke="#555" stroke-width="1.5" />
<rect x="50" y="160" width="140" height="70" rx="6" fill="#d3f9d8" stroke="#2f9e44" stroke-width="1.5" />
<text x="120" y="188" text-anchor="middle" font-size="12" font-weight="bold">subgroup ord 2</text>
<text x="120" y="206" text-anchor="middle" font-size="11">trivial DLP</text>
<rect x="210" y="160" width="140" height="70" rx="6" fill="#d3f9d8" stroke="#2f9e44" stroke-width="1.5" />
<text x="280" y="188" text-anchor="middle" font-size="12" font-weight="bold">subgroup ord 3</text>
<text x="280" y="206" text-anchor="middle" font-size="11">trivial DLP</text>
<rect x="390" y="160" width="140" height="70" rx="6" fill="#fff3bf" stroke="#f08c00" stroke-width="1.5" />
<text x="460" y="188" text-anchor="middle" font-size="12" font-weight="bold">subgroup ord 1009</text>
<text x="460" y="206" text-anchor="middle" font-size="11">BSGS / Pollard rho</text>
<rect x="550" y="160" width="140" height="70" rx="6" fill="#fff3bf" stroke="#f08c00" stroke-width="1.5" />
<text x="620" y="188" text-anchor="middle" font-size="12" font-weight="bold">subgroup ord 99989</text>
<text x="620" y="206" text-anchor="middle" font-size="11">BSGS / Pollard rho</text>
<line x1="120" y1="230" x2="380" y2="280" stroke="#555" stroke-width="1.2" />
<line x1="280" y1="230" x2="380" y2="280" stroke="#555" stroke-width="1.2" />
<line x1="460" y1="230" x2="380" y2="280" stroke="#555" stroke-width="1.2" />
<line x1="620" y1="230" x2="380" y2="280" stroke="#555" stroke-width="1.2" />
<rect x="220" y="280" width="320" height="55" rx="6" fill="#ffe3e3" stroke="#e03131" stroke-width="1.5" />
<text x="380" y="304" text-anchor="middle" font-size="12" font-weight="bold">CRT recombination</text>
<text x="380" y="320" text-anchor="middle" font-size="11">x mod q_i^e_i → x mod n</text>
<line x1="380" y1="335" x2="380" y2="365" stroke="#555" stroke-width="1.5" />
<rect x="240" y="365" width="280" height="40" rx="6" fill="#e7d6ff" stroke="#7048e8" stroke-width="1.5" />
<text x="380" y="390" text-anchor="middle" font-size="13" font-weight="bold">recovered secret x</text>
</svg>

### Defense vs Attack Decision Flow

```mermaid
flowchart TD
    A[Given p, g, h from DH/ElGamal challenge] --> B[Compute n = p - 1]
    B --> C[Factor n]
    C --> D{All factors small/smooth?}
    D -->|Yes| E[Apply Pohlig-Hellman per factor]
    E --> F[CRT recombine to recover x]
    D -->|One large factor remains| G[PH recovers x mod small-factor product]
    G --> H{Residual exponent range small enough to brute force?}
    H -->|Yes| I[Brute force remaining range]
    H -->|No| J[Try Pollard rho / index calculus on large factor]
    D -->|No, p is safe prime| K[Pohlig-Hellman not viable - look for other weaknesses]
```

### Common Pitfalls in CTF Application

- **Confusing $p$ being large with the group being secure.** A 4096-bit prime with a smooth $p-1$ is still fully breakable. Bit-length of $p$ alone is not a security indicator. [Inference]
- **Forgetting the digit-lifting step for $e_i > 1$.** If a prime factor appears with multiplicity (e.g., $2^{10}$ divides $n$), naive BSGS in that subgroup recovers $x \mod 2$ only unless the proper Pohlig-Hellman lifting (solving successive digits in base $q$ using Hensel-lifting-like steps) is applied. Library implementations (`sympy`, SageMath) handle this internally; hand-rolled solutions often miss it.
- **Custom/non-standard groups.** Some challenges define DH over an elliptic curve or a composite-modulus group instead of $\mathbb{Z}_p^*$; the same group-decomposition logic applies but the underlying arithmetic and discrete log subroutines differ (this overlaps with elliptic curve invalid-curve attacks, a related but distinct topic).
- **Assuming factoring $n$ is always fast.** If $n$ has a near-prime large factor, generic factoring (Pollard's rho, ECM) may take excessive time; recognizing when to pivot away from Pohlig-Hellman toward another attack (small subgroup confinement, parameter reuse, etc.) is part of the CTF skill itself.

**Related Topics / Next Steps:**

- Small subgroup confinement attacks (forcing a victim to operate in a chosen weak subgroup)
- Pollard's rho and kangaroo methods for large prime-order discrete logs
- Index calculus methods for discrete log over $\mathbb{Z}_p^*$ when $p-1$ has one moderately large factor
- Elliptic curve discrete log weaknesses: invalid curve attacks, small order points, MOV/Frey-Rück attacks
- ElGamal-specific pitfalls: nonce reuse, malleability, and weak parameter generation
- General DLP-based cryptosystem auditing: checking generator order, subgroup membership, and safe-prime verification in challenge source code