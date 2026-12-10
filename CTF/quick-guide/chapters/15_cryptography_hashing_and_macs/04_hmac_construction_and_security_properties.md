## HMAC Construction and Security Properties

### Underlying Concept

A Message Authentication Code (MAC) is a function that takes a secret key and a message and produces a fixed-size tag, used to verify both the integrity of the message and the authenticity of the sender (i.e., that the sender possesses the shared secret key). This is distinct from a plain hash function, which provides only integrity, not authenticity, since anyone can compute a hash with no key involved.

A naive approach to building a MAC from a hash function is to concatenate the key and message, such as $H(K \| M)$ or $H(M \| K)$. Both constructions have known weaknesses. The $H(K \| M)$ construction is vulnerable to a **length extension attack** against Merkle-Damgård hash functions (MD5, SHA-1, SHA-256), where an attacker who knows $H(K \| M)$ and the length of $K$ can compute $H(K \| M \| \text{padding} \| M')$ for an attacker-chosen $M'$, without knowing $K$. This works because Merkle-Damgård hashes process input in blocks and expose their full internal state as the output digest, so that digest can be used directly as the starting state for continuing the compression function.

HMAC (Hash-based MAC), formally specified in RFC 2104 and FIPS 198-1, was designed specifically to avoid this class of attack while remaining generic over the choice of underlying hash function.

### HMAC Construction

The HMAC formula is:

$$\text{HMAC}(K, M) = H\big((K' \oplus \text{opad}) \,\|\, H((K' \oplus \text{ipad}) \,\|\, M)\big)$$

Where:

- $H$ is the underlying hash function (e.g., SHA-256)
- $K'$ is the key, padded with zero bytes to match the hash function's block size (not digest size); if the key is longer than the block size, it is first hashed down with $H$
- $\text{ipad}$ is the byte `0x36` repeated to fill the block size
- $\text{opad}$ is the byte `0x5c` repeated to fill the block size
- $\|$ denotes concatenation

In plain terms: the key is XORed with two different fixed padding constants to derive two distinct "inner" and "outer" keys, the message is hashed together with the inner-keyed pad, and that result is hashed again together with the outer-keyed pad. This is sometimes called a **nested MAC** structure.

The diagram below illustrates the data flow.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 900 480">
<text x="450" y="30" text-anchor="middle" font-size="20" font-weight="bold" fill="#222">HMAC Construction Flow (svg_diagram)</text>

<rect x="40" y="70" width="140" height="40" rx="4" fill="#dbe9ff" stroke="#3366cc" />
<text x="110" y="95" text-anchor="middle" font-size="14">Key K</text>

<rect x="40" y="140" width="140" height="40" rx="4" fill="#eef" stroke="#3366cc" />
<text x="110" y="165" text-anchor="middle" font-size="13">Pad/Hash to K'</text>
<line x1="110" y1="110" x2="110" y2="140" stroke="#333" marker-end="url(#arrow)" />

<rect x="20" y="210" width="160" height="40" rx="4" fill="#ffe9cc" stroke="#cc7a00" />
<text x="100" y="235" text-anchor="middle" font-size="13">K' XOR ipad (0x36)</text>

<rect x="220" y="210" width="160" height="40" rx="4" fill="#ffe9cc" stroke="#cc7a00" />
<text x="300" y="235" text-anchor="middle" font-size="13">K' XOR opad (0x5c)</text>
<line x1="110" y1="180" x2="100" y2="210" stroke="#333" marker-end="url(#arrow)" />
<line x1="110" y1="180" x2="300" y2="210" stroke="#333" marker-end="url(#arrow)" />

<rect x="40" y="280" width="140" height="40" rx="4" fill="#dbe9ff" stroke="#3366cc" />
<text x="110" y="305" text-anchor="middle" font-size="14">Message M</text>

<rect x="20" y="350" width="200" height="40" rx="4" fill="#d9f2d9" stroke="#2a8a2a" />
<text x="120" y="375" text-anchor="middle" font-size="13">(K' xor ipad) || M</text>
<line x1="100" y1="250" x2="100" y2="350" stroke="#333" marker-end="url(#arrow)" />
<line x1="110" y1="320" x2="140" y2="350" stroke="#333" marker-end="url(#arrow)" />

<rect x="20" y="420" width="200" height="40" rx="4" fill="#f7d9d9" stroke="#aa2222" />
<text x="120" y="445" text-anchor="middle" font-size="13">H( inner concat ) = "inner hash"</text>
<line x1="120" y1="390" x2="120" y2="420" stroke="#333" marker-end="url(#arrow)" />

<rect x="280" y="350" width="260" height="40" rx="4" fill="#d9f2d9" stroke="#2a8a2a" />
<text x="410" y="375" text-anchor="middle" font-size="13">(K' xor opad) || inner hash</text>
<line x1="300" y1="250" x2="350" y2="350" stroke="#333" marker-end="url(#arrow)" />
<line x1="120" y1="460" x2="450" y2="390" stroke="#333" marker-end="url(#arrow)" />

<rect x="290" y="420" width="260" height="40" rx="4" fill="#f7d9d9" stroke="#aa2222" />
<text x="420" y="445" text-anchor="middle" font-size="13">H( outer concat ) = HMAC tag</text>
<line x1="410" y1="390" x2="410" y2="420" stroke="#333" marker-end="url(#arrow)" />
</svg>

### Why This Resists Length Extension

Length extension works on naive constructions because the digest output *is* the full internal state, allowing an attacker to resume the compression function. In HMAC, the final output is the result of an **outer hash applied to an inner hash's output plus the outer key material**. An attacker who only sees the final tag does not have access to the internal state that produced the inner hash, and cannot resume computation from the outer hash's output without knowing $K' \oplus \text{opad}$. The two independent key-derived pads (inner and outer) mean the attacker would need to know the secret key material to forge any extension. This is a structural property of the nested design rather than a property of any particular hash function. [Inference] This reasoning follows from the published design rationale in RFC 2104, but I cannot verify the precise formal proof details without re-deriving or citing the original cryptographic security proof literature directly.

### Security Properties

HMAC's security has a formal reduction proof (Bellare, Canetti, Krawczyk, 1996) showing that HMAC is a secure MAC (specifically, existentially unforgeable under chosen-message attack) provided the underlying compression function has certain properties, under assumptions weaker than full collision-resistance of $H$. [Unverified] I cannot verify the exact current state of this proof for every specific hash function variant without checking the literature directly; I'm noting the general claim as established cryptographic consensus from the original construction paper, but specifics should be checked against a primary source if needed for rigor.

Practically relevant properties for CTF purposes:

- **Key length matters less than people assume.** Keys longer than the hash's block size are hashed down first, so a very long key does not necessarily add proportional security; keys shorter than the block size are just zero-padded.
- **HMAC does not provide confidentiality.** It only verifies the message was sent by someone with the key and wasn't tampered with. A common CTF trap is a server that appends an HMAC tag to a plaintext message and trusts client-supplied messages because the tag "checks out," with the actual vulnerability lying elsewhere (e.g., key reuse, weak key, or a side-channel comparison).
- **Constant-time comparison is required when verifying.** If the server compares the computed HMAC to the supplied HMAC byte-by-byte and returns early on mismatch (e.g., using `==` in many languages instead of `hmac.compare_digest`), this opens a **timing side-channel** that lets an attacker recover the correct tag byte-by-byte by measuring response time differences. This is a classic CTF web-exploitation pattern.

### Recognizing HMAC-Related Challenges in CTFs

**Pattern 1: Length-extension misuse.** If a challenge uses `hash(secret + data)` or similar plain concatenation (not true HMAC) for an authentication token, and you can append data and observe a new valid hash, this is a length-extension target, not an HMAC weakness per se — tools like `hashpump` or `hash_extender` exploit this. Recognizing the distinction between "naive keyed hash" and "real HMAC" is the key skill: if you see `hmac.new(key, msg, hashlib.sha256)` in Python or similar standard library calls, length extension does **not** apply.

**Pattern 2: Timing attacks on signature verification.** Look for custom comparison logic (`for i in range(len(sig)): if sig[i] != computed[i]: return False`) instead of constant-time library functions. This is detectable via response-time measurement scripts that test tag bytes incrementally.

**Pattern 3: Weak or guessable HMAC keys.** If a JWT or custom token uses HMAC (e.g., JWT's `HS256` algorithm) with a short, dictionary-guessable, or hardcoded secret, offline brute-forcing with tools like `hashcat` (mode `-m 16500` for JWT HS256 in recent versions) or a Python script iterating a wordlist against `hmac.new` can recover the key.

**Pattern 4: Algorithm confusion in JWT.** A JWT signed with `HS256` (HMAC) can sometimes be forged if a server's verification code also accepts `RS256` (asymmetric) and uses the *public* RSA key as the HMAC secret. The attacker signs a forged token with HMAC using the known public key as the key. [Unverified] I cannot verify the current prevalence of this specific vulnerability class in production systems without checking current literature, but it is a well-documented historical CTF and real-world JWT pattern.

### Worked Example Pattern: Key Recovery via Hashcat

A common machine/crypto CTF combo: extract an HMAC-protected cookie or token, identify the hash algorithm and format, then brute-force the key offline.

```
hashcat -m 16500 -a 0 jwt_token.txt rockyou.txt
```

- `-m 16500`: selects the hash mode for JWT (HS256), telling hashcat how to parse and verify candidate keys against the token structure
- `-a 0`: straight/dictionary attack mode, trying each wordlist entry as-is rather than applying mask or combinator rules
- `jwt_token.txt`: file containing the captured token in hashcat's expected input format
- `rockyou.txt`: the wordlist of candidate keys/passwords to try

[Inference] The mode number `16500` is based on hashcat's documented mode list as of recent versions; mode numbers can change between hashcat releases, so I recommend confirming with `hashcat --help | grep -i jwt` on the local installation rather than trusting this number unconditionally.

### Why This Works at a Low Level

HMAC's strength rests on the **pseudorandomness** of the underlying compression function when keyed — essentially, that $H(K' \oplus \text{ipad} \| \cdot)$ behaves like a pseudorandom function family indexed by the key. Brute-forcing the key works only when the keyspace is small or low-entropy (dictionary words, short strings), because each guess requires recomputing the full HMAC and comparing tags — there is no shortcut that bypasses needing the correct key (no length extension applies to true HMAC, as established above). This is why **key strength**, not the hash algorithm choice, is usually the actual point of failure in CTF challenges built around HMAC.

**Related Topics**

- Length extension attacks in depth (Merkle-Damgård internals, `hash_extender` / `hashpump` walkthrough)
- JWT algorithm confusion (RS256/HS256 key confusion) deep dive
- Timing side-channel exploitation methodology and statistical measurement techniques
- Authenticated encryption (AEAD) vs MAC-then-encrypt vs encrypt-then-MAC composition pitfalls
- Hashcat mode reference and custom rule-based wordlist attacks
- CBC-MAC and its insecurity for variable-length messages (contrast with HMAC)