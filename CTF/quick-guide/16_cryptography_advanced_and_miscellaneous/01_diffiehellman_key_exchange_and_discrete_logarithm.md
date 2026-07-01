## Diffie-Hellman Key Exchange and Discrete Logarithm

### Underlying Concept

Diffie-Hellman (DH) key exchange solves a foundational problem in cryptography: how can two parties who have never communicated before agree on a shared secret key over a channel that an eavesdropper can fully observe, without ever transmitting the secret itself? Published by Whitfield Diffie and Martin Hellman in 1976 (building on earlier work by Ralph Merkle), it was the first widely known **public-key** construction. [Unverified] I am citing the standard attribution as commonly documented in cryptographic history, but have not independently re-verified the exact publication year or full attribution chain (including Merkle's contribution and the GCHQ prior-discovery history) against primary sources in this session.

The security of DH rests on the **discrete logarithm problem (DLP)**: given a finite cyclic group, a generator $g$ of that group, and an element $h = g^x$, it is computationally hard to recover $x$, even though computing $g^x$ given $x$ is easy (efficient via fast exponentiation). This is an example of a **one-way function** believed to have no efficient classical inverse — easy to compute forward, hard to invert.

### The Protocol

Both parties first agree on public parameters: a large prime $p$ and a generator $g$ of the multiplicative group $\mathbb{Z}_p^*$ (or a generator of a subgroup of appropriate order).

```
Public parameters: p (large prime), g (generator)

Alice:                                Bob:
  picks secret a (random)               picks secret b (random)
  computes A = g^a mod p                computes B = g^b mod p
  sends A  ----------------------->
         <-----------------------  sends B

  computes shared secret:               computes shared secret:
  s = B^a mod p                         s = A^b mod p

  s = (g^b)^a mod p = g^(ab) mod p = (g^a)^b mod p   — both sides arrive at the same value
```

An eavesdropper observing $p$, $g$, $A$, and $B$ cannot efficiently compute $s = g^{ab} \bmod p$ without solving what is called the **Computational Diffie-Hellman problem (CDH)** — recovering $g^{ab}$ from $g^a$ and $g^b$ without knowing $a$ or $b$. CDH is believed (though not proven) to be at least as hard as the discrete logarithm problem itself; if an attacker could solve DLP efficiently (recover $a$ from $A = g^a$), they could trivially solve CDH and break the exchange, but the converse relationship is an open question in some settings. [Inference] The exact formal relationship between CDH and DLP hardness varies by specific group and is an active area of research in some constructions; I have not verified the current state of this reduction for every group type and recommend treating "CDH is as hard as DLP" as a working assumption rather than a proven equivalence in general.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 900 280">
<text x="450" y="28" text-anchor="middle" font-size="20" font-weight="bold" fill="#222">Diffie-Hellman Exchange (svg_diagram)</text>
<rect x="40" y="60" width="160" height="40" rx="4" fill="#dbe9ff" stroke="#3366cc" />
<text x="120" y="85" text-anchor="middle" font-size="13">Alice: secret a</text>
<rect x="700" y="60" width="160" height="40" rx="4" fill="#dbe9ff" stroke="#3366cc" />
<text x="780" y="85" text-anchor="middle" font-size="13">Bob: secret b</text>
<rect x="40" y="130" width="160" height="40" rx="4" fill="#ffe9cc" stroke="#cc7a00" />
<text x="120" y="155" text-anchor="middle" font-size="13">A = g^a mod p</text>
<line x1="120" y1="100" x2="120" y2="130" stroke="#333" marker-end="url(#a4)" />
<rect x="700" y="130" width="160" height="40" rx="4" fill="#ffe9cc" stroke="#cc7a00" />
<text x="780" y="155" text-anchor="middle" font-size="13">B = g^b mod p</text>
<line x1="780" y1="100" x2="780" y2="130" stroke="#333" marker-end="url(#a4)" />
<line x1="200" y1="150" x2="700" y2="150" stroke="#aa2222" stroke-width="2" marker-end="url(#a4)" />
<line x1="700" y1="170" x2="200" y2="170" stroke="#aa2222" stroke-width="2" marker-end="url(#a4)" />
<text x="450" y="140" text-anchor="middle" font-size="11" fill="#aa2222">A sent over public channel</text>
<text x="450" y="190" text-anchor="middle" font-size="11" fill="#aa2222">B sent over public channel</text>
<rect x="40" y="210" width="160" height="40" rx="4" fill="#d9f2d9" stroke="#2a8a2a" />
<text x="120" y="235" text-anchor="middle" font-size="12">s = B^a = g^ab mod p</text>
<rect x="700" y="210" width="160" height="40" rx="4" fill="#d9f2d9" stroke="#2a8a2a" />
<text x="780" y="235" text-anchor="middle" font-size="12">s = A^b = g^ab mod p</text>

<text x="450" y="235" text-anchor="middle" font-size="14" font-weight="bold">same shared secret</text>

</svg>

### Algorithms for Solving Discrete Logarithm

Several classes of algorithms attack DLP with varying efficiency, and recognizing which one is relevant to a CTF challenge depends heavily on the structure of the group and parameters given:

- **Brute force / baby-step giant-step**: works in $O(\sqrt{p})$ time and space by meeting in the middle between two search sequences — directly analogous to the birthday-bound square-root scaling discussed previously. Feasible only when $p$ (or more precisely, the order of the subgroup generated by $g$) is small.
- **Pollard's rho for discrete logarithms**: also $O(\sqrt{p})$ time but with much lower memory usage than baby-step giant-step, using cycle-detection over a pseudo-random walk — the standard practical choice for moderate-size DLP instances in CTF settings.
- **Pohlig-Hellman algorithm**: critically important for CTF recognition — if the order of the group (or subgroup) $p-1$ factors into **small primes**, Pohlig-Hellman reduces the DLP to several smaller DLP instances in each small prime-order subgroup, solves each cheaply, then recombines the results via the **Chinese Remainder Theorem**. This is devastating against poorly chosen parameters and is one of the most common CTF DH/DLP vulnerability patterns.
- **Index calculus methods (e.g., the General Number Field Sieve adapted for DLP)**: sub-exponential time, the relevant attack against DLP in $\mathbb{Z}_p^*$ for cryptographically-sized primes — this is why real-world DH requires very large primes (2048+ bits) rather than relying on the much stronger $O(\sqrt{p})$ resistance that elliptic curve groups enjoy against generic attacks (index calculus does not apply efficiently to generic elliptic curve groups, which is why EC-based DH, ECDH, can use much smaller key sizes for equivalent security).

### Recognizing the Challenge Type in CTFs

**Pattern 1 — Small or "smooth" prime modulus.** If a challenge provides $p$, $g$, and a public value $A = g^a \bmod p$, the very first step is checking the bit length of $p$ and the **factorization of $p-1$**. Tools like `sympy` (Python) or `factordb.com` lookups quickly reveal whether $p-1$ is "smooth" (factors into many small primes), which signals a **Pohlig-Hellman attack** is the intended solution path.

```python
from sympy import factorint
print(factorint(p - 1))
```

- If the factorization returns small prime factors with no large remaining factor, Pohlig-Hellman is directly applicable and tools like Sage's built-in `discrete_log()` function (which automatically selects Pohlig-Hellman when advantageous) can solve it quickly.
- If $p-1$ has at least one very large prime factor, the problem likely remains hard, and the challenge's vulnerability lies elsewhere (weak randomness in choosing $a$/$b$, parameter reuse, or a protocol-level flaw rather than the raw DLP itself).

**Pattern 2 — Small subgroup confinement attacks.** If an attacker can manipulate or choose the public value sent to a victim (e.g., a man-in-the-middle scenario or a malformed-input challenge), sending a value of small multiplicative order forces the resulting shared secret $s$ into a small set of possible values, regardless of the victim's secret exponent — this lets an attacker brute-force a small number of candidate shared secrets afterward. This is a protocol implementation flaw (missing parameter validation) rather than a weakness in DH itself.

**Pattern 3 — Reused or predictable secret exponents.** If a challenge shows multiple DH exchanges reusing the same secret $a$, or if the secret is generated with a weak/seeded random number generator (a recurring CTF crypto theme also seen in other contexts — predictable PRNG seeding), recovering one exchange's secret can compromise all of them, or the secret can be guessed directly via PRNG state reconstruction rather than attacking DLP mathematically at all.

**Pattern 4 — Toy/small-parameter challenges as a teaching device.** Many introductory CTF crypto challenges deliberately use small primes (e.g., under 64 bits) specifically to make brute-force/baby-step-giant-step/Pollard's rho tractable within minutes, as a way of teaching the discrete log concept directly. Sage (`sage` CLI, included in many security distros, or available via BlackArch) provides `discrete_log(A, g)` as a ready-made solver once the group is identified, making manual implementation of these algorithms usually unnecessary in time-boxed competition unless the challenge explicitly asks for algorithm implementation as the point of the task.

### Why This Works at a Low Level

The asymmetry that makes DH secure is the same asymmetry underlying all discrete-log-based cryptography: **modular exponentiation is efficiently computable via repeated squaring** ($O(\log x)$ multiplications to compute $g^x \bmod p$), but **no known classical polynomial-time algorithm exists to invert it** for well-chosen groups — recovering $x$ from $g^x \bmod p$ appears to require work that scales sub-exponentially at best (index calculus) or exponentially in the worst case (generic group attacks), depending on the group structure. This gap between "easy forward, hard backward" is the entire foundation of DH's security guarantee, and every named attack above (Pohlig-Hellman, baby-step giant-step, index calculus) represents an attempt to either reduce the effective problem size (Pohlig-Hellman, by exploiting smooth group order) or exploit mathematical structure specific to $\mathbb{Z}_p^*$ that does not generalize to all groups (index calculus, which is why elliptic curve groups — lacking this exploitable structure — remain hard even at much smaller bit sizes).

[Unverified] I have not verified whether efficient quantum algorithms (Shor's algorithm) for DLP are explicitly in scope for this CTF-focused discussion; Shor's algorithm does break both RSA and discrete-log-based schemes including DH on a sufficiently large fault-tolerant quantum computer, but this is a separate topic from classical CTF cryptanalysis and I have not been asked to cover post-quantum considerations here.

**Related Topics**

- Pohlig-Hellman algorithm walkthrough with worked smooth-modulus example
- Baby-step giant-step manual implementation and complexity analysis
- ECDH (Elliptic Curve Diffie-Hellman) and why curve choice matters
- RSA vs. discrete-log cryptosystems — comparing underlying hard problems
- Man-in-the-middle attacks against unauthenticated DH (need for signed/authenticated exchange)
- Weak PRNG seeding patterns in CTF crypto challenges (recurring theme across topics)