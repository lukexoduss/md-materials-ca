## LCG (Linear Congruential Generator) Cracking

### Underlying Concept

A Linear Congruential Generator produces a sequence of pseudorandom numbers via the recurrence:

$$x_{n+1} = (a \cdot x_n + c) \mod m$$

where $a$ is the multiplier, $c$ is the increment, $m$ is the modulus, and $x_0$ is the seed. LCGs are deterministic and fully defined by these four parameters. Given enough consecutive outputs, the entire future and past sequence can be reconstructed — this is the core fact that makes LCGs cryptographically broken despite being statistically "random enough" for simulations or non-adversarial applications.

The fundamental weakness is linearity. Each output is an affine function of the previous one, which means the relationship between consecutive outputs can be expressed and solved using basic linear algebra and number theory, rather than requiring any brute-force search over the full state space. [Inference] This is in contrast to cryptographically secure PRNGs (CSPRNGs), which are explicitly designed so that no efficient algorithm can predict future or past outputs from observed ones, even with full knowledge of the generator's general design.

#### Why Outputs Leak the Internal State

If $m$ is known and outputs $x_n$ are given directly (not truncated or filtered), then $a$ and $c$ can be recovered from as few as three or four consecutive outputs by solving linear equations modulo $m$. If $m$ is unknown, it can often be recovered by computing differences between consecutive outputs and finding a common factor via GCD — a technique that exploits the fact that the LCG recurrence implies $\gcd$ of certain output differences will reveal $m$ or a multiple of it. [Inference] The precision of this recovery degrades if outputs are truncated (only some bits of $x_n$ revealed), in which case lattice-based methods become necessary instead of plain modular arithmetic.

### Recognizing the Challenge

**What it looks like in a CTF:**

- A challenge that generates "random" tokens, session IDs, OTPs, password reset codes, or encryption keys using a custom PRNG instead of a CSPRNG.
- Source code (Python, C, Java) using `rand()`, a hand-rolled `next()` function with multiplication/addition/modulo, or explicitly implementing `x = (a*x + c) % m`.
- Python's built-in `random` module is itself a **Mersenne Twister**, not an LCG — but it's a related and extremely common CTF target (see Related Topics). Many "predict the next random number" challenges are MT19937, not LCG; read the source carefully to distinguish them.
- glibc's `rand()`, old Java `java.util.Random`, and many embedded/game RNGs **are** LCGs (or LCG variants) — recognizable by small, fixed multiplier/increment/modulus constants, often powers of two for $m$ (e.g., $m = 2^{31}$ or $2^{48}$).
- The challenge leaks a handful of consecutive outputs (directly, or via a side channel like timing, partial bits, or "here are 5 tokens we generated") and asks you to predict the next one or recover the seed.

**Recognition checklist:**

- Multiplier/modulus/increment visible in source, or output pattern suggests modular arithmetic (values bounded by a power of two, predictable bit-length).
- Multiple outputs available from the same generator instance, in sequence.
- Outputs are full-width (not heavily truncated) → direct modular recovery is feasible.
- Outputs are truncated/partial (only high or low bits shown) → signals a lattice attack (see below) rather than simple algebra.

### Case 1: Known Parameters — Direct State Prediction

If $a$, $c$, $m$ are all known (read from source or a public library, e.g., glibc's published constants) and at least one output $x_n$ is captured, the next output is computed directly:

```python
def lcg_next(x, a, c, m):
    return (a * x + c) % m

# Example: glibc-style constants
a, c, m = 1103515245, 12345, 2**31
x = 123456789  # observed output

next_x = lcg_next(x, a, c, m)
print(next_x)
```

This is the trivial case — recognizing it is mostly about identifying which well-known LCG variant is in use (glibc `rand()`, ANSI C, Numerical Recipes, Java's `java.util.Random` — which is technically a 48-bit LCG with known constants $a = 0x5DEECE66D$, $c = 0xB$, $m = 2^{48}$).

### Case 2: Unknown Modulus and Multiplier — Recovery from Outputs

Given a sequence of consecutive raw outputs $x_0, x_1, x_2, x_3, \dots$ with no known parameters:

**Step 1 — Recover $m$.** Compute the differences:

$$t_i = x_{i+1} - a \cdot x_i - c$$

Since this is unknown, instead use the standard trick: form

$$y_i = x_{i+1} - x_i, \quad z_i = x_{i+2} - x_{i+1}$$

and observe that $m$ divides $z_i \cdot y_{i-1} - z_{i-1} \cdot y_i$ for consecutive triples (derived from eliminating $a$ between equations). Taking the GCD of several such constructed values across multiple triples of outputs converges on $m$ (or a small multiple of it, since GCDs only guarantee a common divisor). [Inference] In practice, this works reliably with 5–8 known outputs and rarely fails for textbook LCG implementations, though pathological parameter choices could in principle require more samples.

**Step 2 — Recover $a$.** Once $m$ is known:

$$a \equiv (x_2 - x_1) \cdot (x_1 - x_0)^{-1} \pmod{m}$$

using the modular inverse of $(x_1 - x_0)$ mod $m$ — this requires $\gcd(x_1 - x_0, m) = 1$, which holds for most practical parameter choices.

**Step 3 — Recover $c$.**

$$c \equiv x_1 - a \cdot x_0 \pmod{m}$$

**Step 4 — Predict forward or backward.** With $a, c, m$ known, the recurrence runs forward trivially. Running it backward requires the modular inverse of $a$:

$$x_{n} \equiv a^{-1} \cdot (x_{n+1} - c) \pmod{m}$$

```python
from math import gcd

def recover_lcg_params(states):
    diffs = [s1 - s0 for s0, s1 in zip(states, states[1:])]
    zeroes = [t2*t0 - t1*t1 for t0, t1, t2 in zip(diffs, diffs[1:], diffs[2:])]
    m = abs(reduce(gcd, zeroes))  # candidate modulus

    a = (diffs[1] * pow(diffs[0], -1, m)) % m
    c = (states[1] - a * states[0]) % m
    return a, c, m
```

This pattern — using `pow(x, -1, m)` for modular inverse (Python 3.8+ built-in syntax) — is the standard tool for this step; no external library is needed.

### Case 3: Truncated Outputs — Lattice Attacks

When only partial bits of each $x_n$ are leaked (a very common hardening attempt, e.g., "we only show you the top 16 bits of a 32-bit LCG output"), the direct algebraic recovery above breaks down because the unknown low/high bits introduce unknowns that can't be solved by simple modular inverses.

This is where **lattice reduction (LLL)** becomes the tool of choice. The unknown bits can be modeled as small error terms in a system of linear equations, and the LLL algorithm (implemented in `fpylll` or via SageMath's `Matrix.LLL()`) finds short vectors in the lattice defined by these equations — short vectors correspond to small unknown values, which is exactly the structure of the missing bits. [Inference] This connects directly to the broader CTF category of lattice attacks (also used against truncated RSA nonces and biased ECDSA signatures), so recognizing "linear recurrence + partial information" as a lattice problem is a transferable skill across multiple crypto challenge types.

A full LLL construction is implementation-specific to the exact truncation pattern (how many bits, which end) and is typically built per-challenge rather than from a single template — covered in more depth under the dedicated lattice attacks topic.

### Why It Works at a Low Level

The LCG recurrence is an affine map over $\mathbb{Z}_m$. Affine maps preserve enough algebraic structure that consecutive outputs satisfy a fixed linear relationship — this is fundamentally different from a hash-based or block-cipher-based PRNG, where each output is the result of a non-linear, diffusion-heavy transformation specifically designed to destroy any algebraic relationship between successive states. The entire attack surface of an LCG reduces to "solve a small system of linear equations mod $m$," which is polynomial-time and essentially instantaneous compared to brute-forcing the seed space (which could be infeasible for a 48-bit or 64-bit seed).

### Worked Example Pattern

```python
from math import gcd
from functools import reduce

# Captured consecutive outputs from a challenge service
states = [27182818, 845904523, 536028747, 135266249]

diffs = [s1 - s0 for s0, s1 in zip(states, states[1:])]
zeroes = [t2*t0 - t1*t1 for t0, t1, t2 in zip(diffs, diffs[1:], diffs[2:])]
m = abs(reduce(gcd, zeroes))

a = (diffs[1] * pow(diffs[0], -1, m)) % m
c = (states[1] - a * states[0]) % m

print(f"Recovered: a={a}, c={c}, m={m}")

# Predict the next output the server will produce
predicted_next = (a * states[-1] + c) % m
print(f"Predicted next: {predicted_next}")
```

**Flag notes:**

- This recovers parameters using only 4 observed outputs (minimum for the difference-based modulus recovery using one triple of differences); 5–6 outputs gives more triples and a more robust GCD convergence on $m$ if the first attempt yields a multiple of the true modulus rather than $m$ itself.
- If `pow(diffs[0], -1, m)` raises a `ValueError` (no inverse exists), $\gcd(\text{diffs}[0], m) \neq 1$ — this can happen if $m$ has small factors and the particular difference happens to share one; trying a different consecutive triple from the captured sequence usually resolves it.
- Once parameters are recovered, the same logic extends to predicting **prior** outputs (useful if the challenge asks you to guess a token that was generated *before* the leaked ones — e.g., a password reset token issued earlier in the same PRNG sequence).

### Diagram: LCG Attack Decision Tree

```mermaid
flowchart TD
    A[Challenge uses custom/known PRNG for tokens] --> B{Is it MT19937 / Python random?}
    B -->|Yes| C[Use MT19937 state-recovery, not LCG attack]
    B -->|No, fits x_n+1 = a*x_n + c mod m| D{Are a, c, m known/published?}
    D -->|Yes| E[Direct forward/backward prediction]
    D -->|No| F{Are full-width outputs leaked?}
    F -->|Yes| G[Recover m via GCD of differences, then a, c via modular inverse]
    F -->|No, truncated bits only| H[Model as lattice problem, apply LLL]
    G --> I[Predict target output / seed]
    H --> I
    E --> I
```

### Diagram: LCG State Transition

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 260">
<text x="350" y="26" text-anchor="middle" font-size="17" font-weight="bold" fill="#1a1a2e">LCG State Transition and Leak Points (svg_diagram)</text>
<rect x="30" y="80" width="110" height="55" rx="6" fill="#dbe9ff" stroke="#3b5bdb" stroke-width="1.5" />
<text x="85" y="112" text-anchor="middle" font-size="13" font-weight="bold">x0 (seed)</text>
<path d="M140 107 L210 107" stroke="#555" stroke-width="1.5" marker-end="url(#arrow)" />
<text x="175" y="98" text-anchor="middle" font-size="10">a·x+c mod m</text>
<rect x="210" y="80" width="110" height="55" rx="6" fill="#d3f9d8" stroke="#2f9e44" stroke-width="1.5" />
<text x="265" y="112" text-anchor="middle" font-size="13" font-weight="bold">x1</text>
<path d="M320 107 L390 107" stroke="#555" stroke-width="1.5" marker-end="url(#arrow)" />
<rect x="390" y="80" width="110" height="55" rx="6" fill="#d3f9d8" stroke="#2f9e44" stroke-width="1.5" />
<text x="445" y="112" text-anchor="middle" font-size="13" font-weight="bold">x2</text>
<path d="M500 107 L570 107" stroke="#555" stroke-width="1.5" marker-end="url(#arrow)" />
<rect x="570" y="80" width="110" height="55" rx="6" fill="#fff3bf" stroke="#f08c00" stroke-width="1.5" />
<text x="625" y="112" text-anchor="middle" font-size="13" font-weight="bold">x3 (target)</text>
<line x1="265" y1="135" x2="265" y2="175" stroke="#e03131" stroke-width="1.2" stroke-dasharray="4,3" />
<line x1="445" y1="135" x2="445" y2="175" stroke="#e03131" stroke-width="1.2" stroke-dasharray="4,3" />
<rect x="160" y="175" width="380" height="55" rx="6" fill="#ffe3e3" stroke="#e03131" stroke-width="1.5" />
<text x="350" y="198" text-anchor="middle" font-size="12" font-weight="bold">Leaked outputs (x1, x2, ...) observed by attacker</text>
<text x="350" y="215" text-anchor="middle" font-size="11">used to recover a, c, m and predict x3</text>
</svg>

### Common Pitfalls in CTF Application

- **Mistaking a Mersenne Twister challenge for an LCG challenge.** Python's `random`, and many "predict random.randint() output" challenges, use MT19937, which has a 624-word internal state and requires a completely different recovery technique (collecting 624 consecutive 32-bit outputs to reconstruct internal state, then untempering). Misidentifying the generator wastes significant solve time.
- **Off-by-one errors in which output index corresponds to which captured value**, especially when the challenge shows the *seed* as one of the "outputs" or skips an initial value before printing.
- **Assuming $m$ is recovered exactly on the first GCD pass.** The constructed GCD can return a multiple of the true $m$ if insufficiently many triples are used; cross-checking recovered parameters by predicting a *known* output (one not used in recovery, if more are available) is a useful sanity check before submitting a flag based on a predicted value.
- **Negative number handling in differences.** In some languages/implementations, modular differences can come out negative; ensure consistent use of Python's `%` (which returns non-negative results for positive moduli) versus C-style modulo (which can return negative values) when porting logic between source language and solver script.

**Related Topics / Next Steps:**

- Mersenne Twister (MT19937) state recovery and untempering — the other dominant "predict the PRNG" CTF category
- Lattice attacks via LLL/BKZ for truncated or biased linear leaks (shared technique with hidden number problem attacks on ECDSA nonces)
- glibc `rand()` internals and historical PRNG constants used across common languages/runtimes
- Seed brute-forcing when seed space is small (e.g., seeded with `time()`) — a complementary attack when full state recovery isn't needed
- Xorshift and other non-LCG weak PRNGs occasionally seen in CTFs, and their distinct cryptanalysis techniques