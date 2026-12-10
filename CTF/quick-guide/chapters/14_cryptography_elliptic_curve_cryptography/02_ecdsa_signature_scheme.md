## ECDSA Signature Scheme

### Underlying Concept: Elliptic Curve Discrete Logarithm Problem

ECDSA (Elliptic Curve Digital Signature Algorithm) builds on the same hardness assumption as all elliptic curve cryptography: given a curve point $G$ (the generator/base point) and another point $Q = dG$ (scalar multiplication of $G$ by integer $d$), it is computationally infeasible to recover $d$. This is the Elliptic Curve Discrete Logarithm Problem (ECDLP).

A curve is defined over a finite field, typically in short Weierstrass form:

$$y^2 \equiv x^3 + ax + b \pmod{p}$$

The curve, together with a chosen generator point $G$ of prime order $n$, forms the domain parameters. Common CTF-relevant curves include secp256k1 (Bitcoin), secp256r1/P-256 (NIST), and occasionally smaller toy curves designed for educational exploitation.

A private key is a scalar $d$ chosen randomly in $[1, n-1]$. The public key is the point $Q = dG$. Recovering $d$ from $Q$ is the ECDLP, believed hard for well-chosen curves at sufficient bit length. [Inference] This hardness assumption underlies essentially all real-world EC cryptosystems, though no mathematical proof of hardness exists — security is empirical, based on the absence of efficient known attacks.

### The ECDSA Algorithm

**Key generation:**

- Private key: random integer $d \in [1, n-1]$
- Public key: $Q = dG$

**Signing a message $m$:**

1. Compute $h = \text{HASH}(m)$, truncated to the bit length of $n$ if needed.
2. Choose a random nonce $k \in [1, n-1]$ — this value is critical and is the source of nearly every practical ECDSA vulnerability seen in CTFs.
3. Compute the curve point $R = kG$, and let $r = R_x \bmod n$ (the x-coordinate of $R$, reduced mod $n$). If $r = 0$, restart with a new $k$.
4. Compute $s = k^{-1}(h + rd) \bmod n$. If $s = 0$, restart.
5. The signature is the pair $(r, s)$.

**Verifying a signature $(r, s)$ on message $m$ with public key $Q$:**

1. Compute $h = \text{HASH}(m)$.
2. Compute $w = s^{-1} \bmod n$.
3. Compute $u_1 = hw \bmod n$ and $u_2 = rw \bmod n$.
4. Compute the point $P = u_1 G + u_2 Q$.
5. The signature is valid if $P_x \bmod n = r$.

Verification works because, substituting $Q = dG$ and the definition of $s$:

$$P = u_1 G + u_2 Q = (hw)G + (rw)(dG) = w(h + rd)G = k(h+rd)^{-1}(h+rd)G = kG = R$$

so $P_x \bmod n$ recovers $r$ exactly when the signature was produced with the matching private key (modulo the negligible probability of a hash/curve collision).

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 320">
<text x="380" y="28" font-size="16" font-weight="bold" text-anchor="middle" fill="#1a1a2e">ECDSA Sign and Verify Flow (svg_diagram)</text>
<rect x="20" y="60" width="330" height="220" rx="8" fill="#eef3ff" stroke="#3a5fcd" stroke-width="1.5" />
<text x="185" y="85" font-size="14" font-weight="bold" text-anchor="middle" fill="#1a1a2e">Signing (needs d, k)</text>
<text x="40" y="115" font-size="12" fill="#1a1a2e">1. h = HASH(m)</text>
<text x="40" y="140" font-size="12" fill="#1a1a2e">2. pick random k</text>
<text x="40" y="165" font-size="12" fill="#1a1a2e">3. R = kG, r = R.x mod n</text>
<text x="40" y="190" font-size="12" fill="#1a1a2e">4. s = k⁻¹(h + r·d) mod n</text>
<text x="40" y="220" font-size="12" font-weight="bold" fill="#a4161a">Reused/weak/leaked k →</text>
<text x="40" y="240" font-size="12" font-weight="bold" fill="#a4161a">private key recovery</text>
<text x="40" y="265" font-size="12" fill="#1a1a2e">Output: signature (r, s)</text>
<rect x="410" y="60" width="330" height="220" rx="8" fill="#eafbea" stroke="#2e8b57" stroke-width="1.5" />
<text x="575" y="85" font-size="14" font-weight="bold" text-anchor="middle" fill="#1a1a2e">Verifying (needs Q only)</text>
<text x="430" y="115" font-size="12" fill="#1a1a2e">1. h = HASH(m)</text>
<text x="430" y="140" font-size="12" fill="#1a1a2e">2. w = s⁻¹ mod n</text>
<text x="430" y="165" font-size="12" fill="#1a1a2e">3. u1 = h·w, u2 = r·w (mod n)</text>
<text x="430" y="190" font-size="12" fill="#1a1a2e">4. P = u1·G + u2·Q</text>
<text x="430" y="220" font-size="12" fill="#1a1a2e">5. Valid if P.x mod n == r</text>
<text x="430" y="250" font-size="12" fill="#1a1a2e">Anyone with the public key Q</text>
<text x="430" y="270" font-size="12" fill="#1a1a2e">can perform this check</text>
<path d="M350 170 L405 170" stroke="#444" stroke-width="2" marker-end="url(#arrow)" />
<text x="378" y="160" font-size="11" text-anchor="middle" fill="#444">(r,s)</text>
</svg>

### Why CTF Challenges Target the Nonce $k$

The entire security of ECDSA collapses if $k$ is anything other than a fresh, uniformly random, secret value per signature. This is because $k$ appears linearly in the signing equation $s = k^{-1}(h+rd) \bmod n$, which can be algebraically rearranged to isolate $d$ whenever an attacker has any extra relationship involving $k$. CTF cryptography challenges almost always hinge on one of the following nonce failure classes.

#### 1. Known or Leaked Nonce

If $k$ is somehow known (leaked via a side channel, printed in debug output, or derivable from a weak PRNG seed), the private key is recovered directly:

$$d = r^{-1}(sk - h) \bmod n$$

**Recognize this when:** the challenge provides $k$ directly, provides a "random" value with suspiciously low entropy, or uses a seeded PRNG (e.g., Python's `random` seeded with `time.time()`) to generate $k$.

#### 2. Repeated Nonce Across Two Signatures

If the same $k$ is reused to sign two different messages $m_1, m_2$ under the same private key, the attacker obtains:

$$s_1 = k^{-1}(h_1 + rd), \quad s_2 = k^{-1}(h_2 + rd) \pmod n$$

Since both signatures share the same $r$ (because $r$ depends only on $R = kG$), subtracting:

$$s_1 - s_2 \equiv k^{-1}(h_1 - h_2) \pmod n \implies k \equiv \frac{h_1 - h_2}{s_1 - s_2} \pmod n$$

Once $k$ is recovered, the private key follows from the formula in case 1, applied to either signature.

**Recognize this when:** two or more signatures share an identical $r$ value. This is the single most common ECDSA CTF pattern, often called the "repeated nonce attack" or referenced via the real-world precedent of the 2010 Sony PS3 ECDSA failure, where Sony used a static $k$ for all signatures. [Unverified] I cannot verify the specific technical details of that incident beyond what is widely cited in public security literature; treat it as historical context rather than a confirmed primary-source fact in this response.

#### 3. Related/Biased Nonces (Lattice Attacks)

Even without exact nonce reuse, if nonces share partial structure — such as a known number of leading or trailing zero bits, a linear relationship between nonces across signatures (e.g., $k_2 = k_1 + c$), or nonces generated by a biased/flawed PRNG — the recovery problem can often be reformulated as a Hidden Number Problem (HNP) and solved using lattice reduction (commonly the LLL algorithm, or BKZ for higher precision).

**Recognize this when:** a challenge provides many signatures (dozens to hundreds) from the same key, hints at "partial nonce leakage," or mentions biased random number generation. [Inference] These challenges typically require constructing a lattice basis encoding the linear relationships between unknown nonces and solving via LLL/BKZ in Sage or `fpylll`; exact construction varies by challenge and is not something a generic formula covers.

#### 4. Nonce Reuse Across Different Private Keys (Multi-Party)

If two different signers reuse the same $k$ (rare but appears in some "shared randomness" challenge designs), each can derive the other's private key, since both signatures again share $r$, and the same subtraction trick applies but solves for one $d$ in terms of the other.

#### 5. Small or Predictable $n$-bit Curves (Toy Curves)

Some CTF challenges use deliberately undersized curve parameters (small prime field, small curve order $n$) where the ECDLP itself is tractable via Pollard's rho, baby-step giant-step (BSGS), or Pohlig-Hellman (especially if $n$ is smooth — has only small prime factors). In that case, the private key $d$ can be solved directly from $Q = dG$ without touching the nonce at all.

**Recognize this when:** the curve order is given and factors into small primes, or the field size is small enough (e.g., under ~60-80 bits) for brute-force discrete log tools like Sage's `discrete_log()` or `ecdlp` solvers.

### Worked Example: Repeated Nonce Recovery

**Challenge setup (illustrative, not from a real source):** Two messages are signed with the same private key over secp256k1, and inspection of the signatures reveals identical $r$ values, signaling nonce reuse.

```python
from sage.all import *

# secp256k1 parameters
p  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
n  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# given: two signatures (r same), hashes, sigs
r  = ...      # shared r value (int)
s1 = ...      # signature 1's s
s2 = ...      # signature 2's s
h1 = ...      # SHA256(m1) as int, truncated/reduced mod n if needed
h2 = ...      # SHA256(m2) as int

Zn = Zmod(n)
s1, s2, h1, h2, r = map(Zn, (s1, s2, h1, h2, r))

k = (h1 - h2) / (s1 - s2)      # recovered nonce
d = (s1 * k - h1) / r          # recovered private key

print("Recovered private key:", int(d))
```

Each arithmetic operation here is performed in $\mathbb{Z}_n$ (integers mod the curve order $n$), using `Zmod(n)` so that `/` correctly computes modular inverse rather than ordinary division. This script directly implements the algebraic derivation from case 2 above. [Unverified] The exact field names (`r`, `s1`, `s2`, `h1`, `h2`) and how they're extracted depend entirely on the specific challenge's signature encoding (DER, raw concatenation, JSON, etc.), which must be parsed first — this is not shown here since it varies per challenge.

### Hash Truncation and Encoding Pitfalls

The hash $h$ used in signing must be truncated to the bit length of $n$ (not the curve's field $p$) per the ECDSA specification — taking the leftmost $\lceil \log_2 n \rceil$ bits of the hash digest. A common CTF or implementation bug is forgetting this truncation, or accidentally hashing the wrong message encoding (e.g., hex string vs raw bytes vs different line endings), which produces an $h$ that silently fails verification or, more interestingly, can be exploited if a custom verifier compares hashes inconsistently between signing and checking paths.

Signatures themselves are commonly DER-encoded (ASN.1 SEQUENCE of two INTEGERs) in real-world tooling such as OpenSSL or `cryptography`/`ecdsa` Python libraries, but raw concatenated `r || s` (each zero-padded to the field byte length) is also common, especially in blockchain contexts. Recognizing which encoding a challenge uses is necessary before any extraction script will work — DER signatures typically start with byte `0x30`.

### Malleability and Low-S Attacks

ECDSA signatures are malleable: given a valid $(r, s)$, the pair $(r, n - s)$ is also a valid signature for the same message and key, because $s$ and $-s \bmod n$ both satisfy the verification equation up to sign symmetry in the elliptic curve group. [Inference] This property is the basis of "signature malleability" issues seen in some blockchain CTF challenges, where systems that index transactions by signature hash can be tricked by an attacker resubmitting a malleated but still-valid signature; many modern systems mitigate this by enforcing "low-S" normalization (requiring $s \le n/2$), but whether a specific challenge implements this mitigation must be checked, not assumed.

### Fault Injection and Side-Channel Variants

Some advanced or hardware-flavored CTF challenges simulate fault injection: if a bit-flip fault occurs during the scalar multiplication $kG$ or during the modular reduction step, the resulting faulty signature can sometimes leak information about $d$ through differential analysis of correct vs. faulty signature pairs. [Speculation] This category is less common in standard jeopardy-style CTFs and more typical of hardware/embedded security tracks; treat any specific fault-attack technique as challenge-specific rather than a general technique to memorize.

### Tooling Summary for CTF Work

- **SageMath** — primary tool for ECDLP solving on small curves (`E.discrete_log()`), lattice construction for HNP/biased-nonce attacks, and general modular arithmetic with native finite-field support.
- **`fpylll` / `flatter`** — standalone lattice reduction libraries used when a full Sage environment is unavailable or when more control over LLL/BKZ parameters is needed.
- **Python `ecdsa` library** — useful for parsing/generating standard secp256k1 or NIST curve signatures and verifying recovered keys against given signatures.
- **`pycryptodome`** — alternative for ECC primitives and hash functions matching common signing schemes (SHA-256, SHA-3 variants).
- **OpenSSL CLI** (`openssl ecparam`, `openssl dgst -sign`) — useful for decoding DER signature structure (`openssl asn1parse`) and inspecting curve parameters embedded in a given public key file.

### Conclusion

ECDSA's verification equation is sound under standard ECDLP hardness assumptions, but its signing process depends critically on a secret, uniformly random, never-reused nonce $k$. Nearly all CTF ECDSA challenges are not attacks on the curve mathematics itself but on a broken nonce generation process — repeated, leaked, biased, or predictable $k$ values — that algebraically exposes the private key. The core CTF skill is pattern recognition: inspect signature pairs for repeated $r$ values first, check for any leaked or low-entropy $k$ second, and only reach for lattice-based HNP techniques or raw ECDLP solving on small curves when the simpler nonce-reuse checks come up empty.

**Related Topics**

- Lattice-based attacks: Hidden Number Problem (HNP) and LLL/BKZ in practice
- RSA cryptanalysis: common modulus, low exponent, Wiener's attack, and Coppersmith's method
- Elliptic curve fundamentals: point addition/doubling, group order, curve parameter selection pitfalls
- Hash function misuse in cryptographic protocols (length extension attacks, hash truncation bugs)
- Side-channel and fault-injection attacks against cryptographic implementations
- Schnorr signatures and EdDSA as deterministic-nonce alternatives to ECDSA