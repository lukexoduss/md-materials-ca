## Birthday Attacks and Collision Probability

### Underlying Concept

A birthday attack is a cryptanalytic technique that exploits the mathematics of the **birthday problem** (or birthday paradox) — the counterintuitive fact that, in a group of randomly sampled values, two values matching (a "collision") becomes likely far sooner than naive intuition suggests. The classic statement: in a room of just 23 people, there is better than even odds that two share a birthday, despite there being 365 possible birthdays — far fewer people than the 365-or-366 one might intuitively expect to need.

This matters cryptographically because it defines the **practical security bound for collision resistance** of any hash function, independent of whether the hash function has any specific structural flaw. It tells an attacker the *generic* (works against any hash function) cost of finding two inputs $M_1 \neq M_2$ such that $H(M_1) = H(M_2)$, as opposed to finding a specific preimage for a *given* output.

### The Mathematics

For a hash function with an $n$-bit output, there are $N = 2^n$ possible output values. The birthday problem shows that the number of randomly sampled items needed before a collision becomes likely (roughly 50% probability) scales with $\sqrt{N}$, not $N$.

The approximate formula for the probability of at least one collision after sampling $k$ items from $N$ possible values:

$$P(\text{collision}) \approx 1 - e^{-k^2 / 2N}$$

Solving for the $k$ at which this probability crosses 50% gives the well-known approximation:

$$k \approx 1.1774 \sqrt{N} = 1.1774 \cdot 2^{n/2}$$

This means the **effective security level of an $n$-bit hash function against collision attacks is approximately $n/2$ bits**, not $n$ bits. This is the single most important practical number to internalize: an attacker does not need to search the full $2^n$ output space to find a collision — only approximately $2^{n/2}$ random attempts.

| Hash Function | Output Size | Collision Resistance (≈ bits) | Preimage Resistance (≈ bits) |
| --- | --- | --- | --- |
| MD5 | 128 bits | ~64 (but practically broken, far less) | ~128 (not broken to date) |
| SHA-1 | 160 bits | ~80 (practically broken via optimized attacks) | ~160 |
| SHA-256 | 256 bits | ~128 | ~256 |

[Unverified] The "practically broken" claims for MD5 and SHA-1 collision resistance refer to publicly demonstrated attacks (e.g., chosen-prefix collision research), but I cannot verify the exact current computational cost figures for these attacks without checking current research directly, since attack efficiency has been refined over multiple published papers since the original breaks. I recommend treating any specific cost number (e.g., "$2^{63}$ operations") as needing verification against the specific paper being referenced rather than assuming a fixed figure.

### Visualizing the Asymmetry

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 900 320">
<text x="450" y="28" text-anchor="middle" font-size="20" font-weight="bold" fill="#222">Preimage vs Collision Search Space (svg_diagram)</text>

<text x="220" y="60" text-anchor="middle" font-size="14" font-weight="bold">Preimage Attack</text>

<text x="220" y="80" text-anchor="middle" font-size="12">(fixed target, find ANY input matching it)</text>

<circle cx="220" cy="190" r="100" fill="none" stroke="`#3366cc`" stroke-width="2" />

<text x="220" y="195" text-anchor="middle" font-size="12">2^n possible outputs</text>

<circle cx="220" cy="120" r="6" fill="`#aa2222`" />

<text x="240" y="124" font-size="11">target H(M)</text>

<text x="220" y="300" text-anchor="middle" font-size="13" fill="`#aa2222`">Expected attempts: ~2^n</text>

<text x="680" y="60" text-anchor="middle" font-size="14" font-weight="bold">Birthday (Collision) Attack</text>

<text x="680" y="80" text-anchor="middle" font-size="12">(ANY two inputs match each other)</text>

<circle cx="680" cy="190" r="100" fill="none" stroke="`#3366cc`" stroke-width="2" />

<text x="680" y="195" text-anchor="middle" font-size="12">2^n possible outputs</text>

<circle cx="650" cy="150" r="5" fill="`#2a8a2a`" />

<circle cx="700" cy="160" r="5" fill="`#2a8a2a`" />

<circle cx="660" cy="220" r="5" fill="`#2a8a2a`" />

<circle cx="710" cy="210" r="5" fill="`#2a8a2a`" />

<circle cx="680" cy="180" r="5" fill="`#2a8a2a`" />

<text x="680" y="300" text-anchor="middle" font-size="13" fill="`#2a8a2a`">Expected attempts: ~2^(n/2)</text>

<line x1="440" y1="190" x2="440" y2="190" stroke="none" />
</svg>

This distinction is the key conceptual takeaway: a **preimage attack** (find an input matching a *specific* target output) costs roughly $2^n$ work in the generic case, while a **collision attack** (find *any* two inputs that match each other) costs only roughly $2^{n/2}$ work, because the attacker is free to choose both inputs and is not anchored to one fixed target.

### Why Square-Root Scaling Happens, Intuitively

The reason collisions appear so much faster than preimages is combinatorial: when sampling $k$ items, the number of **pairs** being compared grows as $\binom{k}{2} \approx k^2/2$, not as $k$. Each pair is an independent (roughly) chance at a collision, so the *effective* number of "comparisons" against the $N$-sized output space grows quadratically with the number of samples, even though only $k$ actual hash computations were performed. This is why doubling your sample size roughly quadruples your collision chances, rather than just doubling them — and it is this quadratic relationship that produces the $\sqrt{N}$ threshold.

### Distinguishing Birthday Attacks from Specific Cryptanalytic Attacks

It is important in CTF and general cryptographic reasoning to separate two distinct ideas:

- **Generic birthday bound**: applies to *any* hash function purely from output size, assuming the function behaves like a random oracle (ideal hash). This is a property of probability theory, not of any particular algorithm's internal weaknesses.
- **Algorithm-specific collision attacks**: exploit actual structural weaknesses in a hash function's internals (e.g., differential cryptanalysis paths found in MD5's compression function, or SHA-1's weakened message schedule) to find collisions *faster than* the generic $2^{n/2}$ birthday bound would predict. These are why MD5 and SHA-1 are considered "broken" for collision resistance specifically — practical attacks exist that beat the generic bound by a wide margin, not merely match it.

A hash function can be "fine" with respect to the generic birthday bound (i.e., no attack beats $2^{n/2}$) while still being considered weak if its output size $n$ is simply too small for the application (e.g., a 64-bit hash has a birthday bound around $2^{32}$, which is entirely within reach of commodity hardware today). Conversely, a hash function can have a large enough output size to resist generic birthday attacks for the foreseeable future, yet still be deprecated because a structural cryptanalytic shortcut was found that beats the generic bound.

### Recognizing the Challenge Type in CTFs

**Pattern 1 — Short/truncated hash outputs as the core vulnerability.** If a challenge uses a custom or truncated hash (e.g., taking only the first 32 bits of SHA-256 as a "checksum" or "token"), the birthday bound for that *effective* output size may be small enough to brute-force collisions directly. A 32-bit output has a birthday bound around $2^{16}$ ($\approx 65{,}536$) attempts — trivially fast on commodity hardware, even though SHA-256 itself is not broken.

**Pattern 2 — Forging two documents/inputs with identical hashes to bypass an integrity check.** Classic framing: a service hashes a submitted file or message to detect tampering, and the challenge goal is to produce two *different* payloads (e.g., one benign-looking and one malicious) sharing the same hash, exploiting a known practical collision attack against the specific hash algorithm in use (most commonly MD5, occasionally SHA-1). Tools: precomputed MD5 collision-block generators exist publicly for constructing two files with arbitrary differing prefixes that still collide; for SHA-1, "SHAttered"-style chosen-prefix collision tooling exists. [Unverified] I am not naming or asserting specifics of current publicly available collision-generation tools without verifying their current availability and exact usage in this session — if this pattern is the actual challenge, research the current state of MD5/SHA-1 chosen-prefix collision tooling directly rather than relying on this summary.

**Pattern 3 — A "find me two things that hash the same" challenge framed around small custom hash functions.** Common in beginner-to-intermediate crypto CTF tracks: the challenge defines its own toy hash function (e.g., a simple polynomial rolling hash, or a small custom bit-mixing function) with a small effective output space, and the task is to find a colliding pair via brute force or meet-in-the-middle search, directly applying the $2^{n/2}$ intuition to estimate feasibility before attempting.

**Pattern 4 — Distinguishing a birthday-bound feasibility judgment call.** Before attempting any collision search in a time-boxed competition, estimate $2^{n/2}$ for the relevant output size to judge feasibility: if $n/2$ is comfortably brute-forceable (roughly up to the low-to-mid 40s in bits, depending on available compute and time budget) it is likely the intended path; if $n/2$ is in the 64+ bit range, a generic birthday search is not the intended solution and the challenge likely hinges on a different bug (algorithm-specific weakness, implementation flaw, or an entirely different vulnerability class).

### Why This Matters at a Low Level

The birthday bound is a consequence of pure combinatorics applied to a function modeled as a **random oracle** — it assumes no exploitable structure in $H$, only that outputs are uniformly distributed over the $2^n$ space and that querying $H$ on different inputs yields independent, uniformly random outputs (the standard idealized assumption used to reason about hash function security in the absence of known structural attacks). Because this bound is generic, **no hash function can be more collision-resistant than its birthday bound permits**, regardless of internal design quality — output size alone sets a hard ceiling on achievable collision resistance, which is why modern hash function design (SHA-256, SHA-3) standardizes on output sizes large enough ($\geq 256$ bits) that the generic $2^{n/2}$ bound itself is considered computationally infeasible with current and foreseeable hardware, independent of any structural cryptanalysis.

**Related Topics**

- MD5 and SHA-1 chosen-prefix collision construction (practical exploitation walkthrough)
- Meet-in-the-middle attacks (related square-root-style tradeoff, different attack structure)
- Random oracle model — assumptions and limitations in real-world hash function analysis
- Pollard's rho algorithm for collision search (memory-efficient cycle-detection approach)
- Hash-based digital signature schemes and why collision resistance matters for non-repudiation
- Toy/custom hash function CTF challenges — common weak constructions to recognize