## Affine Cipher

### Underlying Concept: Linear Substitution via Modular Arithmetic

The affine cipher is a special case of monoalphabetic substitution where the letter mapping is defined by a linear function rather than an arbitrary permutation. Treating letters as integers $0$–$25$ (A=0, ..., Z=25), encryption is:

$$C = (aP + b) \bmod 26$$

where $a$ and $b$ are key parameters, $P$ is the plaintext letter value, and $C$ is the resulting ciphertext value. Decryption requires the modular multiplicative inverse of $a$ modulo 26, denoted $a^{-1}$:

$$P = a^{-1}(C - b) \bmod 26$$

**Why $a$ must be coprime with 26.** For $a^{-1} \bmod 26$ to exist, $\gcd(a, 26) = 1$ is required — this is a standard result from modular arithmetic (an element has a multiplicative inverse mod $n$ if and only if it is coprime with $n$). Since $26 = 2 \times 13$, valid values of $a$ are those sharing no factor with 2 or 13: $a \in \{1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25\}$ — exactly $\phi(26) = 12$ valid choices, where $\phi$ is Euler's totient function. If $a$ is not coprime with 26, the encryption function is not a bijection — multiple plaintext letters would collide to the same ciphertext letter, making decryption ambiguous or impossible, which is why such values are excluded from the valid keyspace entirely.

**Keyspace size.** With 12 valid values for $a$ and 26 possible values for $b$ (any value, since $b$ just shifts the result), the total keyspace is $12 \times 26 = 312$ possible keys. This is small enough to brute-force exhaustively, which fundamentally shapes how CTF challenges approach this cipher compared to general substitution.

**Relationship to other ciphers.** The Caesar cipher is the special case where $a = 1$, making the affine cipher its generalization. The affine cipher is still a monoalphabetic substitution (each plaintext letter maps to exactly one ciphertext letter consistently), so it inherits the same frequency-analysis vulnerability as general substitution ciphers — it's just additionally vulnerable to its tiny keyspace.

### What the Challenge Looks Like

A CTF challenge signals an affine cipher when:

- Ciphertext is letters-only, IC close to ~0.067 (monoalphabetic signature, same as general substitution).
- The challenge explicitly mentions "affine cipher," or gives a hint structured as $(a, b)$ pair or a linear formula.
- Source code or challenge description shows an encryption function of the form `(a*p + b) % 26` — this is sometimes directly leaked in a provided script, turning the problem from cryptanalysis into straightforward key recovery or even direct inversion.
- Occasionally appears as a stepping-stone challenge — a single affine-encrypted layer inside a multi-layer encoding chain (e.g., affine → base64 → hex).

### Recognizing It vs. General Substitution

The IC signature alone cannot distinguish affine from arbitrary monoalphabetic substitution — both produce IC ≈ 0.067, since both are bijective letter-to-letter mappings preserving frequency structure. The distinguishing signal comes from:

- Explicit naming/hinting in the challenge.
- Provided source code revealing the linear formula.
- [Inference] A "coincidentally" small or highly structured-looking keyspace hint (e.g., challenge says "only 2 numbers needed") suggesting a constrained mapping rather than a full 26-letter permutation.

If no such signal is present, it's reasonable to first attempt general substitution-solving tools (quipqiup, hill-climbing) since those also work on affine ciphertext — affine is just a subset of substitution. Recognizing it as specifically affine matters mainly because it unlocks a much faster brute-force path.

### Technique 1: Exhaustive Key Search (312 Keys)

Because the keyspace is only 312, brute-forcing every $(a, b)$ pair and scoring the resulting decryption against an English fitness function (frequency match, dictionary word count, or quadgram score) is both feasible and fast — this is the standard CTF approach rather than reasoning about specific letter frequencies by hand.

**Algorithm:**
1. For each valid $a$ in the 12-element coprime set, and each $b$ from 0 to 25:
2. Compute $a^{-1} \bmod 26$ using the extended Euclidean algorithm.
3. Decrypt the full ciphertext using $P = a^{-1}(C-b) \bmod 26$.
4. Score the result (count recognizable English words, or compute chi-squared against expected letter frequencies, or simply eyeball for readability given only 312 candidates).
5. The highest-scoring decryption is virtually certain to be correct, since 312 is small enough that false positives are rare for any ciphertext of reasonable length.

This is fast enough to run in well under a second in any scripting language, making it one of the few classical ciphers where brute force is simply the correct first move rather than a fallback.

### Technique 2: Known-Plaintext / Crib Attack

If even a small crib is known or guessable (e.g., the flag format starts with `CTF{` or a common word like "THE" is suspected at a known position), the affine cipher can be solved analytically rather than by search, since it's a linear system with only two unknowns.

**Method:** Given two known plaintext-ciphertext letter pairs $(P_1, C_1)$ and $(P_2, C_2)$:

$$C_1 = aP_1 + b \pmod{26}$$
$$C_2 = aP_2 + b \pmod{26}$$

Subtracting eliminates $b$:

$$C_1 - C_2 = a(P_1 - P_2) \pmod{26}$$

Solve for $a$ by multiplying both sides by the modular inverse of $(P_1 - P_2) \bmod 26$ (which exists if $P_1 - P_2$ is coprime with 26 — if not, try a different pair of known letters). Once $a$ is recovered, substitute back into either original equation to solve for $b$.

This is the standard "two-equations, two-unknowns" linear algebra approach applied over $\mathbb{Z}_{26}$, and is typically faster to do by hand than setting up a brute-force script when a crib is available — common in CTF writeups where the flag prefix is known in advance.

### Tool Application

- **Python (manual script)**: The standard approach — implement the extended Euclidean algorithm (or use `pow(a, -1, 26)` in Python 3.8+, which directly computes modular inverse) and loop over all 312 keys, scoring each decryption with a simple English-word-count heuristic (checking decrypted output against a dictionary wordlist, or using a quadgram scorer reused from substitution-cipher tooling).
- **CyberChef**: Has a built-in "Affine Cipher Decode/Brute Force" operation — given ciphertext, it tries relevant key combinations and displays scored candidates directly, often the fastest path in a live competition.
- **dCode Affine Cipher solver**: Convenient web-based brute-force/solve tool, useful as a cross-check.

### Common CTF Traps and Variants

- **Non-standard alphabet size**: Some challenges generalize the modulus beyond 26 (e.g., applying affine transformation mod 256 to bytes, or mod some other alphabet size for a custom character set). Recognize this by checking whether ciphertext characters fall outside A–Z — the same linear math applies, just with $\gcd(a, n) = 1$ checked against the new modulus $n$ instead of 26.
- **$a$ value not actually coprime**: If a challenge (perhaps deliberately, or due to a bug) uses an $a$ that shares a factor with 26, the encryption isn't a true bijection and decryption becomes ambiguous — multiple plaintext letters collide to one ciphertext letter. [Inference] This is sometimes used intentionally as a "broken crypto" challenge designed to test whether solvers verify the coprimality condition before assuming standard affine decryption applies.
- **Layered encoding**: Affine cipher applied after or before another encoding step (base64, hex, ROT13) as part of a multi-stage challenge — always check IC and character set first to confirm you're looking at the affine layer specifically, rather than misapplying the brute-force search to the wrong stage of a decoding chain.
- **Confusing affine with Caesar**: A Caesar cipher is a degenerate affine cipher with $a=1$, so a naive brute-force-all-26-shifts approach (standard Caesar-breaking technique) will fail silently on a true affine cipher unless $a \neq 1$ is also searched — recognize the failure mode if "trying all Caesar shifts" doesn't produce English output, since that's a strong hint $a \neq 1$.

### Diagram: Affine Cipher Brute-Force Decision Flow

```mermaid
flowchart TD
    A[Ciphertext - letters only] --> B[Compute IC ~0.067]
    B --> C{Affine hinted? Source code or explicit mention}
    C -->|Yes| D[Brute force 312 a,b key pairs]
    C -->|No, unknown substitution| E[Try general substitution solver first]
    D --> F[Decrypt with each key]
    F --> G[Score via word count / quadgram fitness]
    G --> H[Select highest-scoring plaintext]
    E -->|Looks linear/structured| C
```

### Worked Example Pattern (Conceptual)

1. Ciphertext given, all uppercase letters, ~150 characters. Challenge title: "linear love."
2. IC computed ≈ 0.065 → monoalphabetic substitution confirmed; title hints at a linear (affine) relationship.
3. Brute force all 312 $(a, b)$ pairs: for each, compute $a^{-1} \bmod 26$ via extended Euclidean algorithm, decrypt, score against English word list.
4. One candidate, e.g., $a = 7$, $b = 3$ [Unverified — illustrative values only, not derived from a real challenge], produces fully readable plaintext while all others produce gibberish.
5. Confirm decrypted text contains expected flag format; submit.

### Related Topics

- **Substitution ciphers and frequency analysis** — the general case affine specializes from
- **Caesar cipher and brute-force shift attacks** — the degenerate $a=1$ special case
- **Extended Euclidean algorithm and modular inverses** — the number-theoretic foundation enabling affine decryption
- **Hill cipher** — generalizing affine's linear transform from single letters to vectors/matrices over multiple letters
- **Known-plaintext attacks on linear ciphers** — extending the two-equation technique to other linear cryptosystems
- **RSA and modular arithmetic in modern cryptography** — same coprimality/inverse concepts at much larger scale