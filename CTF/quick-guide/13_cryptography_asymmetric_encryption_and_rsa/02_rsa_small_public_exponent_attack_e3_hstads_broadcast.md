## RSA Small Public Exponent Attack (e=3, Håstad's Broadcast)

### Underlying Concept

This attack class exploits a structural weakness that emerges when a small public exponent (most commonly $e=3$) is combined with a plaintext small enough, or repeated across enough independent encryptions, that the modular exponentiation never actually "wraps around" the modulus — or wraps around in a way that can be algebraically undone using the Chinese Remainder Theorem (CRT). The underlying flaw is not in RSA's hardness assumption (factoring), but in the fact that $c = m^e \bmod n$ behaves like ordinary integer exponentiation $m^e$ whenever $m^e < n$, making it directly invertible by taking an integer $e$-th root.

[Inference] This is fundamentally a "the math didn't actually need the modulus" bug class — when $e$ is small, there are conditions under which the mod-$n$ reduction does nothing or can be reconstructed without it, collapsing RSA's security back to plain root extraction.

### Two Distinct Variants

**Variant 1: Direct cube-root attack (single ciphertext, no padding, small message)**

If $e=3$ and the plaintext $m$ satisfies $m^3 < n$ (i.e., $m < n^{1/3}$), then:

$$c = m^3 \bmod n = m^3$$

No modular reduction actually occurred — the ciphertext *is* the plaintext cubed, as a plain integer. Recovery is simply the integer cube root:

$$m = \sqrt[3]{c}$$

This requires no factoring, no private key, and no knowledge of $\varphi(n)$ at all — it is a pure arithmetic inversion.

**Variant 2: Håstad's broadcast attack (same message, multiple recipients, CRT reconstruction)**

If the *same* plaintext $m$ is encrypted under $e=3$ for three (or more, for larger $e$) different recipients with distinct, coprime moduli $n_1, n_2, n_3$:

$$c_1 = m^3 \bmod n_1,\quad c_2 = m^3 \bmod n_2,\quad c_3 = m^3 \bmod n_3$$

The Chinese Remainder Theorem guarantees a unique solution $x \pmod{n_1 n_2 n_3}$ satisfying all three congruences simultaneously. Since $m^3 < n_1 n_2 n_3$ (because $m < n_i$ for each modulus individually, so $m^3$ is smaller than the product of all three moduli), the CRT-reconstructed value equals $m^3$ exactly as an integer, not just modulo the product — meaning, again, a plain integer cube root recovers $m$.

[Inference] This is "Håstad's broadcast attack" specifically because the original scenario is broadcasting the same encrypted message to multiple parties under their individual public keys, a realistic mistake when a sender naively encrypts one message for many recipients without per-recipient randomization.

### Why CRT Reconstruction Works

Given congruences $x \equiv c_i \pmod{n_i}$ for pairwise coprime $n_i$, CRT constructs:

$$x = \sum_{i=1}^{k} c_i \cdot M_i \cdot y_i \pmod{N}$$

where $N = \prod n_i$, $M_i = N / n_i$, and $y_i = M_i^{-1} \bmod n_i$. This produces the unique $x$ in $[0, N)$ satisfying all congruences. Since the true value $m^3$ is provably smaller than $N$ under the stated conditions, $x = m^3$ exactly, with no ambiguity left by the modular system.

### Diagram: Håstad's Broadcast Attack Flow

```mermaid
flowchart TD
    A["Same plaintext m encrypted<br>under e=3 for 3 recipients"] --> B["c1 = m^3 mod n1"]
    A --> C["c2 = m^3 mod n2"]
    A --> D["c3 = m^3 mod n3"]
    B --> E["CRT reconstruction<br>using n1, n2, n3"]
    C --> E
    D --> E
    E --> F["x = m^3 mod (n1*n2*n3)"]
    F --> G{"Is m^3 < n1*n2*n3?"}
    G -- Yes --> H["x = m^3 exactly (no wraparound)"]
    H --> I["Integer cube root: m = cube_root(x)"]
    G -- No --> J["Attack fails as stated<br>needs partial-info variant"]
```

### How to Recognize This in a CTF

Strong signals pointing to this attack family:

- The public exponent $e$ is explicitly small — **3 is the canonical case**, but the same logic generalizes to any small $e$ (5, 7) with correspondingly more required ciphertexts/moduli.
- The challenge hands you **multiple $(n, c)$ pairs** described as encrypting "the same message" or "the same flag," especially with a framing like "Bob sent this to three friends" — a direct narrative cue for Håstad's broadcast.
- A **single** $(n, e, c)$ with conspicuously **small $n$** relative to typical key sizes, or explicit mention that no padding scheme is used ("textbook RSA," raw `pow(m, e, n)` in provided source with no OAEP/PKCS#1 padding call).
- Source code visibly using `e = 3` (or another small literal) when generating keys, often alongside a comment or naive encryption function that just does `pow(flag_int, e, n)` directly.
- A flag short enough that, when converted to an integer, $m^3$ plausibly stays under $n$ for a 1024+ bit modulus — small plaintext integers raised to a small power often don't approach typical RSA modulus sizes.

### Tooling and Practical Approach

For the **direct cube-root case** (single ciphertext, no padding):

```python
from sympy import integer_nthroot

c = 123456789  # given ciphertext
n = ...        # given modulus, included for completeness/sanity check only — not used here
m, exact = integer_nthroot(c, 3)
print(m, exact)
```

`integer_nthroot` computes the integer $k$-th root and reports whether it is exact; an exact match confirms the no-wraparound condition held and `m` is the genuine recovered plaintext integer. If not exact, the modulus likely did wrap, and this simple variant does not directly apply (a partial-information variant, e.g., Coppersmith's short-pad attack, may still be relevant but is a separate, more advanced technique).

For **Håstad's broadcast** with three $(n_i, c_i)$ pairs:

```python
from sympy.ntheory.modular import crt
from sympy import integer_nthroot

n_list = [n1, n2, n3]
c_list = [c1, c2, c3]

x, N = crt(n_list, c_list)
m, exact = integer_nthroot(int(x), 3)
print(m, exact)
```

`crt` (Chinese Remainder Theorem solver) takes the list of moduli and corresponding residues and returns the unique combined solution modulo their product; `integer_nthroot` then extracts the cube root from that combined value, recovering $m$ if the size condition held.

`RsaCtfTool` also automates this specific attack when given multiple key/ciphertext pairs, and is a reasonable first attempt before hand-rolling the CRT step:

```bash
RsaCtfTool.py --publickey key1.pub key2.pub key3.pub --uncipherfile c1.bin c2.bin c3.bin
```

[Unverified] Exact flag/argument syntax for multi-key broadcast mode may vary by tool version; consult the tool's own `--help` output or current documentation before relying on this invocation verbatim.

### Worked Example Walkthrough Pattern

Given three small demonstration moduli with the same encrypted message:

```python
from sympy.ntheory.modular import crt
from sympy import integer_nthroot

# example small values for illustration only — real CTF moduli are far larger
n1, c1 = 2627, 2306
n2, c2 = 3127, 2154
n3, c3 = 3953, 1849

x, N = crt([n1, n2, n3], [c1, c2, c3])
m, exact = integer_nthroot(int(x), 3)

if exact:
    flag_bytes = m.to_bytes((m.bit_length() + 7) // 8, 'big')
    print(flag_bytes)
else:
    print("condition m^3 < n1*n2*n3 not satisfied; attack as stated does not directly apply")
```

[Inference] The numeric values above are illustrative placeholders to show script structure, not a verified worked numerical example with a confirmed correct output — for an actual CTF, substitute the challenge's real $n_i, c_i$ values and verify the `exact` flag before trusting the recovered plaintext.

### Mitigations (Why Real Systems Don't Have This Problem)

Properly implemented RSA never encrypts raw, unpadded plaintext directly — padding schemes such as OAEP randomize each encryption with fresh entropy, ensuring that even the same plaintext produces a different padded message (and thus different $m^{e}$ value) for every recipient, which breaks both the no-wraparound condition and the "same $m$ across recipients" assumption that CRT reconstruction depends on. [Unverified] I am not citing a specific standards document here for the precise OAEP construction; if exact specification details are needed, RFC 8017 (PKCS#1) is the relevant primary source to consult directly.

### Key Points

- Small $e$ (especially $e=3$) is exploitable when either a single message is small enough that $m^e < n$, or the same message is broadcast to multiple recipients with $e$ or more independent moduli.
- The direct cube-root case requires zero cryptanalysis — it's literal integer root extraction once you suspect no modular wraparound occurred.
- Håstad's broadcast attack uses CRT to reconstruct $m^e$ as a plain integer across multiple ciphertext/modulus pairs, then extracts the integer root.
- Both variants are defeated by proper randomized padding (OAEP); their presence in a challenge signals deliberately naive ("textbook") RSA implementation.
- Always check `integer_nthroot`'s exactness flag — a non-exact root means the no-wraparound assumption failed and a different attack path is needed.

**Related Topics**

- RSA padding schemes (PKCS#1 v1.5, OAEP) and why padding defeats small-exponent attacks
- Coppersmith's method and short-pad/related-message attacks for partially-padded small-exponent cases
- Common modulus attacks (same $n$, different $e$ across ciphertexts)
- Wiener's attack and Boneh-Durfee for small *private* exponent $d$
- Chinese Remainder Theorem applications in RSA key generation (CRT-optimized decryption) and cryptanalysis