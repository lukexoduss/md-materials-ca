## Textbook RSA Malleability

### Underlying Mathematical Concept

"Textbook RSA" refers to RSA used in its raw mathematical form — encryption as $c = m^e \bmod N$ and decryption as $m = c^d \bmod N$ — with **no padding scheme**, no randomization, and no integrity mechanism layered on top. Malleability is a formal cryptographic property: an encryption scheme is malleable if an attacker can transform a ciphertext $c$ (encrypting unknown plaintext $m$) into a *different* valid ciphertext $c'$ that decrypts to a **predictably related** plaintext $m'$, without ever learning $m$ itself or possessing the private key.

Textbook RSA is malleable because of a single algebraic fact: modular exponentiation is a **homomorphism** with respect to multiplication. Formally:

$$(a \cdot b)^e \bmod N = (a^e \bmod N) \cdot (b^e \bmod N) \bmod N$$

This means if you have a valid ciphertext $c = m^e \bmod N$ and you multiply it by $s^e \bmod N$ for any chosen integer $s$, you get:

$$c' = c \cdot s^e \bmod N = (m \cdot s)^e \bmod N$$

which is a **valid encryption of $m \cdot s \bmod N$** — a plaintext related to the original by a known multiplicative factor $s$, achieved entirely without decryption, without the private key, and without ever learning $m$.

This is precisely the **multiplicative homomorphic property** that makes RSA useful for certain legitimate cryptographic constructions (e.g., blind signatures) but catastrophic when textbook RSA is used directly for confidentiality or, especially, for authentication/integrity purposes without padding.

### Why This Differs From the Small-Message / Coppersmith Attacks Covered Previously

It's worth being precise about scope: the earlier topics (cube root attacks, Håstad broadcast, Coppersmith) exploit **size constraints** on the plaintext or relationships between *known* plaintexts to recover an *unknown* plaintext. Malleability attacks are different in kind — the attacker doesn't necessarily recover $m$ at all. Instead, the attacker **forges, modifies, or manipulates** ciphertexts to produce attacker-chosen, predictable effects on the underlying plaintext, or uses the homomorphic structure to extract $m$ via an **oracle** (a service that will decrypt or partially leak information about attacker-submitted ciphertexts). These are properties of the *encryption scheme's structure*, independent of how small or large $m$ happens to be.

### Attack Pattern 1: Ciphertext Multiplication to Forge a Related Plaintext

**What the challenge looks like:** You're given a ciphertext $c$ for an unknown message (e.g., an account balance, a privilege level, a numeric token), and a service that will accept *and act on* ciphertexts you submit — for instance, "submit an encrypted bid," "submit an encrypted vote," or "submit your encrypted balance to a debit endpoint" — without any padding or signature verification on the submitted ciphertext.

**How to recognize it:** No padding scheme is mentioned (raw `pow(m, e, N)` style encryption visible in provided source, or a service that clearly doesn't use OAEP/PSS). The plaintext is numeric and has semantic meaning that benefits the attacker if scaled (e.g., doubling a balance, halving a price).

**Why it works:** as derived above, $c \cdot s^e \bmod N$ decrypts to $m \cdot s \bmod N$. If you want to *double* an unknown encrypted value, compute $s = 2$, then submit $c' = c \cdot 2^e \bmod N$. The server decrypts $c'$ normally (it has no way to detect the manipulation, since there is no integrity check on the plaintext) and obtains $2m \bmod N$.

```python
N, e = 0xDEAD..., 65537
c = 0xBEEF...          # intercepted/given ciphertext
s = 2                  # desired multiplier
c_prime = (c * pow(s, e, N)) % N
# submit c_prime to the service; it will decrypt to (m * s) mod N
```

`pow(s, e, N)` computes $s^e \bmod N$ efficiently via modular exponentiation (Python's three-argument `pow` uses square-and-multiply internally, avoiding ever materializing the full unreduced $s^e$); multiplying this into $c$ and reducing mod $N$ produces a syntactically valid ciphertext the server cannot distinguish from a genuinely-encrypted $m \cdot s$.

### Attack Pattern 2: Chosen-Ciphertext Plaintext Recovery via Decryption Oracle

**What the challenge looks like:** A service will decrypt *any* ciphertext you submit (a "decryption oracle") but specifically refuses to decrypt the **one target ciphertext** you actually want (a common, deliberately frustrating CTF constraint — e.g., "you can decrypt anything except the flag's ciphertext").

**How to recognize it:** Explicit oracle behavior described — "decrypt this for me" functionality exposed, paired with a blocklist check against the exact target ciphertext.

**Why it works:** Malleability lets you sidestep the blocklist entirely. Choose any $s$ (commonly $s=2$), compute $c' = c \cdot s^e \bmod N$ — a ciphertext that is **not** equal to the blocklisted $c$ (so the oracle will happily decrypt it) — submit it for decryption to get $m' = m \cdot s \bmod N$, then recover the original message via modular arithmetic:

$$m = m' \cdot s^{-1} \bmod N$$

```python
from Crypto.Util.number import inverse  # or pow(s, -1, N) in Python 3.8+

s = 2
c_blocked = c                     # the one ciphertext the oracle refuses
c_query = (c_blocked * pow(s, e, N)) % N
m_prime = oracle_decrypt(c_query) # oracle happily decrypts since c_query != c_blocked

m = (m_prime * inverse(s, N)) % N
```

`inverse(s, N)` (or the built-in `pow(s, -1, N)` since Python 3.8) computes the modular multiplicative inverse of $s$, which exists because $s=2$ is coprime to $N$ for any RSA modulus (a product of two odd primes) — this inverse is what "undoes" the multiplicative scaling applied to the oracle's output, recovering $m$ exactly.

This is the canonical demonstration that **textbook RSA is not IND-CCA secure** (not secure against chosen-ciphertext attacks) — a decryption oracle that decrypts anything except one blocklisted ciphertext provides no real protection at all, because the blocklist check operates on ciphertext *identity*, while malleability lets the attacker generate infinitely many distinct ciphertexts that all leak information about the same underlying plaintext.

### Attack Pattern 3: Signature Forgery (Malleability Applied to RSA Signatures)

Textbook RSA signing computes $\sigma = m^d \bmod N$ (using the *private* exponent), and verification checks $\sigma^e \stackrel{?}{=} m \pmod N$. This is structurally the *same* homomorphism problem in the other direction:

$$\sigma_1^d \cdot \sigma_2^d = (\sigma_1 \cdot \sigma_2)^d \pmod N$$

If an attacker has obtained (legitimately, e.g. by asking a signing oracle, or by collecting prior valid signatures) signatures for two messages $m_1$ and $m_2$ such that $m_1 \cdot m_2 \equiv m_{target} \pmod N$, they can forge a valid signature on $m_{target}$ by computing $\sigma_{target} = \sigma_1 \cdot \sigma_2 \bmod N$ — **without ever knowing the private key $d$**.

**How to recognize it:** A signing oracle that will sign attacker-chosen messages (but supposedly refuses to sign the "privileged" target message directly), combined with no padding/hashing before signing (raw textbook RSA signatures, not RSA-PSS or PKCS#1 v1.5 signing).

**Why it works:** identical algebraic reasoning to ciphertext malleability, just applied to the signing exponent $d$ instead of the encryption exponent $e$. A common concrete instance: if you need a signature on $m_{target}$ and the oracle refuses to sign it directly, but will sign $m_1 = m_{target} \cdot s \bmod N$ for an $s$ you choose, and will also sign $s^{-1} \bmod N$ (or any factorization you can construct), you can multiply the resulting signatures to forge $\sigma_{target}$.

```python
# Oracle signs arbitrary messages except m_target
s = 12345
m1 = (m_target * s) % N
sig1 = oracle_sign(m1)
sig_s_inv = oracle_sign(pow(s, -1, N))   # sign the modular inverse of s

sig_target = (sig1 * sig_s_inv) % N
# verify: sig_target^e mod N should equal m_target
assert pow(sig_target, e, N) == m_target
```

The multiplicative relationship is preserved through signing exactly as it is through encryption — `oracle_sign` is treated as a black box performing $x^d \bmod N$, and the homomorphism guarantees $sig1 \cdot sig\_s\_inv \equiv (m_1 \cdot s^{-1})^d \equiv m_{target}^d \pmod N$.

### Why Padding (OAEP / PSS) Defeats All of This

$[Inference]$ OAEP (for encryption) and PSS (for signatures) defeat malleability primarily because they inject randomness and structured redundancy *before* the modular exponentiation step, so the relationship between two ciphertexts/signatures is no longer a clean algebraic function of the relationship between their plaintexts — multiplying two OAEP-encoded ciphertexts together does not correspond to any predictable, decodable transformation on the original messages, since OAEP's encoding function is not multiplicatively homomorphic. This is a reasonable inference from the documented design goals and construction of OAEP/PSS (specifically their use of mask generation functions and random seeds to destroy algebraic structure prior to the RSA permutation), though I have not independently re-derived a formal proof of IND-CCA2 security here — that proof exists in the original Bellare–Rogaway OAEP papers and subsequent literature, which should be consulted directly for rigorous claims.

### Worked Example Pattern (Decryption Oracle Bypass)

1. Identify the oracle constraint: confirm the service blocks decryption *only* by exact ciphertext match against the target, not by any deeper validation.
2. Confirm no padding: check whether the service's source (if provided) does raw `pow(c, d, N)` or whether a library call explicitly mentions OAEP/PKCS1 — if padding is present, this entire attack family is generally not directly applicable without an additional padding oracle (a separate, related but distinct technique).
3. Choose a small, simple multiplier $s$ (2 is conventional, since it's easy to invert and easy to verify the doubling effect if the plaintext is numeric/visible in some way).
4. Compute $c' = c \cdot s^e \bmod N$ and submit to the oracle.
5. Recover $m = m' \cdot s^{-1} \bmod N$ from the oracle's response.
6. Decode the integer $m$ back into bytes/flag format.

### SVG: Malleability Mechanism

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 880 420" font-family="Helvetica, Arial, sans-serif">
<text x="440" y="28" font-size="18" font-weight="bold" text-anchor="middle" fill="#1a1a2e">Textbook RSA Malleability Mechanism (svg_diagram)</text>
<rect x="40" y="70" width="180" height="50" rx="8" fill="#16213e" />
<text x="130" y="100" font-size="13" fill="#fff" text-anchor="middle">c = m^e mod N</text>

<text x="250" y="100" font-size="20" fill="#444" text-anchor="middle">×</text>

<rect x="280" y="70" width="180" height="50" rx="8" fill="#0f3460" />
<text x="370" y="100" font-size="13" fill="#fff" text-anchor="middle">s^e mod N</text>

<text x="480" y="100" font-size="20" fill="#444" text-anchor="middle">=</text>

<rect x="510" y="70" width="220" height="50" rx="8" fill="#0a8754" />
<text x="620" y="100" font-size="13" fill="#fff" text-anchor="middle">c' = (m·s)^e mod N</text>
<line x1="130" y1="120" x2="130" y2="170" stroke="#444" stroke-width="2" marker-end="url(#a4)" />
<line x1="620" y1="120" x2="620" y2="170" stroke="#444" stroke-width="2" marker-end="url(#a4)" />
<rect x="40" y="170" width="180" height="40" rx="6" fill="#eeeeee" stroke="#888" />
<text x="130" y="195" font-size="12" fill="#222" text-anchor="middle">decrypts to: m</text>
<rect x="510" y="170" width="220" height="40" rx="6" fill="#eeeeee" stroke="#888" />
<text x="620" y="195" font-size="12" fill="#222" text-anchor="middle">decrypts to: m·s mod N</text>

<text x="440" y="250" font-size="13" fill="`#1a1a2e`" text-anchor="middle" font-weight="bold">No private key needed at any step</text>

<rect x="120" y="280" width="640" height="100" rx="8" fill="#0f3460" stroke="#16213e" stroke-width="2" />
<text x="440" y="305" font-size="13" fill="#fff" text-anchor="middle">Applications:</text>
<text x="440" y="325" font-size="12" fill="#dce6f5" text-anchor="middle">1) Forge scaled plaintexts (balance/bid manipulation)</text>
<text x="440" y="343" font-size="12" fill="#dce6f5" text-anchor="middle">2) Bypass single-ciphertext decryption blocklist (oracle)</text>
<text x="440" y="361" font-size="12" fill="#dce6f5" text-anchor="middle">3) Forge signatures via sigma1 · sigma2 (same homomorphism on d)</text>
</svg>

### Key Points

- Malleability is a structural property of unpadded RSA's multiplicative homomorphism — $(m_1 \cdot m_2)^e \equiv m_1^e \cdot m_2^e \pmod N$ — and applies symmetrically to both encryption (public exponent $e$) and signing (private exponent $d$).
- The core attacker capability is forging *new, valid* ciphertexts/signatures related by a *known* multiplicative factor, without ever needing the private key or necessarily learning the original plaintext directly.
- The classic decryption-oracle-with-blocklist challenge is solvable precisely because the blocklist checks ciphertext **identity**, not the **information content** the ciphertext encodes — malleability generates unlimited identity-distinct ciphertexts carrying related information.
- $[Inference]$ This is the textbook demonstration of why textbook RSA fails IND-CCA2 security, and why real-world systems require OAEP for encryption and PSS (or at minimum PKCS#1 v1.5 with proper hashing) for signing; the precise security proofs for why these constructions resist malleability are established in the cryptographic literature (Bellare–Rogaway and related work) rather than re-derived here.
- This attack family is purely algebraic and requires no factorization, no lattice reduction, and no brute force — it is typically among the fastest RSA attacks to execute once correctly diagnosed, often just a few lines of modular arithmetic.

**Correction:** none required — claims about OAEP/PSS security guarantees are explicitly hedged as [Inference] referencing external literature rather than asserted as independently verified proofs; no absolute-guarantee terms used.

### Related Topics

- RSA-OAEP construction details and the mask generation function (MGF1)
- RSA-PSS signature scheme and randomized padding
- Bleichenbacher's PKCS#1 v1.5 padding oracle attack (a different oracle-exploitation pattern)
- Blind signature schemes (legitimate, intentional use of RSA malleability)
- Chosen-ciphertext attack (CCA) security definitions and IND-CCA1 vs IND-CCA2
- Homomorphic encryption schemes more broadly (Paillier, ElGamal) and their CTF-relevant malleability properties