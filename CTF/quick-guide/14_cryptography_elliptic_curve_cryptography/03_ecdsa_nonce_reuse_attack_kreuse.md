## ECDSA Nonce Reuse Attack (k-Reuse)

### Underlying Concept: Why the Nonce Is a Single Point of Failure

ECDSA's signing equation embeds the private key $d$ and the per-signature nonce $k$ together: $s = k^{-1}(h + rd) \bmod n$. This is a single linear equation with two unknowns ($k$ and $d$) for any individual signature — unsolvable on its own. The nonce reuse attack exploits the fact that reusing $k$ across two signatures turns this into a solvable system: two equations, and (after isolating $k$ from the first) effectively one remaining unknown, $d$.

This is fundamentally a linear algebra problem performed in the finite field $\mathbb{Z}_n$, where $n$ is the order of the curve's generator point. Every operation — subtraction, division — happens modulo $n$, using modular inverses rather than ordinary division. The attack requires no knowledge of the ECDLP-hard part of the system; it sidesteps the hard problem entirely by exploiting a process failure rather than the underlying math.

### Detecting Nonce Reuse: The $r$-Collision Signature

Recall that $r = (kG)_x \bmod n$ — the x-coordinate of the curve point $kG$, reduced mod $n$. Since $r$ is a deterministic function of $k$ alone (not of the message or the private key), **two signatures that share the same $k$ will always share the same $r$ value**, regardless of what messages were signed.

This gives a purely observational detection method requiring zero cryptanalysis: collect every available signature from a target's public key, extract the $r$ component from each, and look for duplicates.

```python
from collections import defaultdict

signatures = [
    # (r, s, h) tuples extracted from collected signatures
    (r1, s1, h1),
    (r2, s2, h2),
    (r3, s3, h3),
    # ...
]

by_r = defaultdict(list)
for sig in signatures:
    by_r[sig[0]].append(sig)

vulnerable_pairs = [group for group in by_r.values() if len(group) > 1]
print(f"Found {len(vulnerable_pairs)} groups of reused-nonce signatures")
```

**Recognize this CTF pattern when:** the challenge dumps a large batch of signatures (a log file, a list of transactions, a series of authentication tokens) signed under one public key, especially if the signing service is described as stateless, fast, or using a flawed random source. The presence of many signatures is itself a hint — a single signature cannot be attacked this way; the challenge author is signaling "go look for repeats."

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 740 300">
<text x="370" y="26" font-size="16" font-weight="bold" text-anchor="middle" fill="#1a1a2e">Detecting and Exploiting k-Reuse (svg_diagram)</text>
<rect x="20" y="50" width="220" height="220" rx="8" fill="#fff4e6" stroke="#cc8400" stroke-width="1.5" />
<text x="130" y="72" font-size="13" font-weight="bold" text-anchor="middle" fill="#1a1a2e">Collect</text>
<text x="35" y="100" font-size="11" fill="#1a1a2e">Gather N signatures</text>
<text x="35" y="118" font-size="11" fill="#1a1a2e">(r_i, s_i) under same</text>
<text x="35" y="136" font-size="11" fill="#1a1a2e">public key Q</text>
<text x="35" y="164" font-size="11" fill="#1a1a2e">Hash each matching</text>
<text x="35" y="182" font-size="11" fill="#1a1a2e">message m_i → h_i</text>
<rect x="265" y="50" width="220" height="220" rx="8" fill="#fdecea" stroke="#c0392b" stroke-width="1.5" />
<text x="375" y="72" font-size="13" font-weight="bold" text-anchor="middle" fill="#1a1a2e">Detect</text>
<text x="280" y="100" font-size="11" fill="#1a1a2e">Group signatures by</text>
<text x="280" y="118" font-size="11" fill="#1a1a2e">r value</text>
<text x="280" y="146" font-size="11" fill="#1a1a2e">Any group with ≥2</text>
<text x="280" y="164" font-size="11" fill="#1a1a2e">members ⇒ same k</text>
<text x="280" y="182" font-size="11" fill="#1a1a2e">was used twice</text>
<text x="280" y="210" font-size="11" font-weight="bold" fill="#c0392b">No collision found?</text>
<text x="280" y="228" font-size="11" fill="#1a1a2e">→ try biased-nonce /</text>
<text x="280" y="246" font-size="11" fill="#1a1a2e">lattice (HNP) attack</text>
<rect x="510" y="50" width="220" height="220" rx="8" fill="#eafbea" stroke="#2e8b57" stroke-width="1.5" />
<text x="620" y="72" font-size="13" font-weight="bold" text-anchor="middle" fill="#1a1a2e">Recover</text>
<text x="525" y="100" font-size="11" fill="#1a1a2e">k = (h1−h2)/(s1−s2)</text>
<text x="525" y="118" font-size="11" fill="#1a1a2e">mod n</text>
<text x="525" y="146" font-size="11" fill="#1a1a2e">d = (s1·k − h1)/r</text>
<text x="525" y="164" font-size="11" fill="#1a1a2e">mod n</text>
<text x="525" y="192" font-size="11" fill="#1a1a2e">Verify: Q == d·G</text>
<text x="525" y="210" font-size="11" fill="#1a1a2e">to confirm correct d</text>
<path d="M240 160 L260 160" stroke="#444" stroke-width="2" marker-end="url(#arrow2)" />
<path d="M485 160 L505 160" stroke="#444" stroke-width="2" marker-end="url(#arrow2)" />
</svg>

### Mathematical Derivation in Full

Given two signatures $(r, s_1)$ and $(r, s_2)$ on messages $m_1, m_2$ (note: identical $r$), both produced with the same private key $d$ and the same reused nonce $k$:

$$s_1 \equiv k^{-1}(h_1 + rd) \pmod n$$



$$s_2 \equiv k^{-1}(h_2 + rd) \pmod n$$

Multiply both sides by $k$:

$$s_1 k \equiv h_1 + rd \pmod n$$



$$s_2 k \equiv h_2 + rd \pmod n$$

Subtract the second from the first — the $rd$ term cancels:

$$(s_1 - s_2)k \equiv h_1 - h_2 \pmod n$$

Solve for $k$ by multiplying both sides by the modular inverse of $(s_1 - s_2)$:

$$k \equiv (h_1 - h_2)(s_1 - s_2)^{-1} \pmod n$$

This step requires $s_1 \neq s_2 \pmod n$. If $s_1 = s_2$, the two signatures are identical (same message hashed to the same value, or a degenerate edge case), and no new information is gained from that pair — look for a different pair in the dataset.

With $k$ now known, substitute back into either original signing equation and solve for $d$:

$$s_1 \equiv k^{-1}(h_1 + rd) \implies s_1 k \equiv h_1 + rd \implies d \equiv (s_1 k - h_1) r^{-1} \pmod n$$

This requires $r \neq 0 \pmod n$, which is already guaranteed by the signing algorithm's restart condition (a valid signature never has $r = 0$).

### Worked Example: Full Recovery Script

**Illustrative scenario:** a CTF service signs arbitrary user-supplied messages with ECDSA over secp256k1 using a vulnerable nonce generator (e.g., seeded with a low-entropy or non-reseeded PRNG), and an attacker has collected two signatures sharing an $r$ value after querying the service repeatedly.

```python
from sage.all import *
import hashlib

# secp256k1 domain parameters
p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
a = 0
b = 7
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B

E = EllipticCurve(GF(p), [a, b])
G = E(Gx, Gy)
assert G.order() == n

Zn = Zmod(n)

def h_of(msg: bytes) -> int:
    # SHA-256, reduced into Z_n as ECDSA requires (truncate to n's bit length)
    digest = hashlib.sha256(msg).digest()
    return Zn(int.from_bytes(digest, "big"))

# --- collected data: two signatures sharing the same r ---
m1, m2 = b"login_request_1", b"login_request_2"
r      = Zn(0x...)   # shared r extracted from both signatures
s1     = Zn(0x...)
s2     = Zn(0x...)

h1 = h_of(m1)
h2 = h_of(m2)

# guard against the degenerate s1 == s2 case before dividing
assert s1 != s2, "s values identical — pick a different signature pair"

k = (h1 - h2) / (s1 - s2)
d = (s1 * k - h1) / r

print("Recovered nonce k:", int(k))
print("Recovered private key d:", int(d))

# sanity check: does d*G match the known public key Q?
Q_known = E(Qx, Qy)  # public key from the challenge
assert int(d) * G == Q_known, "Recovery failed — check r/s/h extraction or curve params"
print("Recovery verified against public key.")
```

The verification step (`d * G == Q_known`) is essential in CTF work: without it, a successful-looking computation could still be wrong due to a hash truncation mismatch, an off-by-one in byte ordering, or a misidentified $r$/$s$ pair, and the script would silently produce a meaningless integer. [Inference] Always validate a recovered private key against the known public key before using it to forge further signatures — this is a general good practice for this attack class, not a guarantee that the script above will work unmodified against any specific challenge's exact data format.

### Practical Extraction Considerations

Real signature data in a CTF rarely arrives as clean integers — it must be parsed first, and parsing mistakes are a common source of "the math is right but the script fails" frustration.

**DER-encoded signatures** (common from OpenSSL, Python's `cryptography` library, or `ecdsa` library's `sign_deterministic`) are ASN.1 SEQUENCE structures. They can be decoded with:

```python
from ecdsa.util import sigdecode_der
r, s = sigdecode_der(der_bytes, order=n)
```

**Raw concatenated signatures** (`r || s`, each zero-padded to the curve's byte length — 32 bytes each for secp256k1) are common in blockchain-flavored challenges and can be split directly:

```python
r = int.from_bytes(raw_sig[:32], "big")
s = int.from_bytes(raw_sig[32:], "big")
```

**Hash truncation** must match what the signer actually used. ECDSA specifies truncating the hash digest to the bit length of $n$ (256 bits for secp256k1, conveniently matching SHA-256's output exactly, so no truncation is needed in that specific case — but other curve/hash combinations, such as a 256-bit curve paired with SHA-384 or SHA-512, do require explicit truncation of the leftmost bits). Getting this wrong produces an $h$ value that doesn't match what the server actually signed, which silently breaks the subtraction step above. [Unverified] The exact truncation behavior of any given challenge's signing code must be confirmed by reading the provided source, if available, rather than assumed from the curve name alone.

### Variant: Recovering $d$ From Three or More Signatures Without Shared $r$ (HNP Extension)

If no two signatures share an exact $r$ value but the nonces are otherwise weak (e.g., generated with insufficient bit length, or derived from a counter, or generated by a flawed RNG with detectable bias), the direct subtraction trick above does not apply, and the challenge instead requires formulating the problem as a Hidden Number Problem and solving with lattice reduction (LLL/BKZ). [Inference] This is a meaningfully harder and more involved technique than direct nonce-reuse recovery and is generally treated as a separate topic; it should not be reached for until the simpler $r$-collision check has been exhausted across the full dataset. See **Related Topics** below.

### Why This Keeps Appearing in CTFs (and in the Real World)

Nonce reuse is attractive as a CTF vulnerability because it is conceptually simple to set up (a deliberately bad `random.seed()` call, a hardware RNG that's broken or absent, or a deterministic-but-not-RFC6979-compliant "deterministic nonce" implementation), simple to detect (an $r$-collision is unambiguous), and yields a clean, fully-deterministic recovery with no probabilistic guessing or brute force involved. [Unverified] I cannot verify specific real-world incident details beyond what is broadly documented in public security writing, but nonce reuse failures (including in early Bitcoin wallet software and at least one major gaming console's signing system) are commonly cited as the canonical real-world precedent for this exact attack class; treat any specific incident claim as needing independent verification rather than confirmed fact within this response.

### Conclusion

The k-reuse attack against ECDSA is a direct algebraic consequence of nonce reuse: two signatures sharing an identical $r$ value expose a solvable linear system in $\mathbb{Z}_n$ that yields both the nonce $k$ and the private key $d$, with no need to attack the underlying elliptic curve discrete logarithm problem at all. The CTF workflow is mechanical once recognized: collect all available signatures under a target key, group by $r$, solve the closed-form equations for any collision found, and verify the recovered key against the known public key before using it. When no exact collision exists, the attack generalizes into lattice-based HNP techniques against biased or partially-related nonces, which is a substantially more involved technique covered separately.

**Related Topics**

- Lattice-based attacks: Hidden Number Problem (HNP) and LLL/BKZ for biased or partially-leaked nonces
- RFC 6979 deterministic ECDSA nonce generation and why it mitigates (but does not eliminate every class of) nonce-related failure
- ECDSA signature malleability and low-S normalization
- DER and ASN.1 parsing for cryptographic challenge data extraction
- RSA nonce/randomness failures: shared-prime and Bleichenbacher-style attacks as a conceptual parallel
- Forging signatures after private key recovery: constructing valid (r, s) pairs for arbitrary attacker-chosen messages