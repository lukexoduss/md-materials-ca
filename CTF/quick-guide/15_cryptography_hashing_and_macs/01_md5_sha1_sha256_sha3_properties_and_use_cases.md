## Cryptographic Hash Functions — MD5, SHA-1, SHA-256, SHA-3 Properties and Use Cases

---

### The Underlying Computer Science Concept

A cryptographic hash function is a deterministic algorithm that maps an arbitrary-length input (a message $M$) to a fixed-length output (a digest $H(M)$), with the following formal security properties:

**Pre-image resistance:** Given $h$, it is computationally infeasible to find any $M$ such that $H(M) = h$. (One-wayness.)

**Second pre-image resistance:** Given $M_1$, it is computationally infeasible to find $M_2 \neq M_1$ such that $H(M_1) = H(M_2)$.

**Collision resistance:** It is computationally infeasible to find any pair $(M_1, M_2)$ where $M_1 \neq M_2$ and $H(M_1) = H(M_2)$.

The distinction between second pre-image and collision matters: collision resistance is strictly harder to achieve — and easier to break — because the attacker controls both inputs. A hash broken for collisions is not automatically broken for pre-images.

**Avalanche effect:** A single bit flip in $M$ [Inference: in a well-designed hash] propagates changes across approximately half of the output bits, making the digest appear uncorrelated with the input.

---

### Internal Architecture Patterns

Most classical hash functions (MD5, SHA-1, SHA-256) follow the **Merkle–Damgård construction**:

```mermaid
flowchart LR
    M["Message M"] --> PAD["Padding + Length
(to block boundary)"]
    PAD --> B1["Block 1"]
    PAD --> B2["Block 2"]
    PAD --> BN["Block N"]
    IV["IV (fixed)"] --> C1["Compression
Function f"]
    B1 --> C1
    C1 --> S1["State 1"]
    S1 --> C2["Compression
Function f"]
    B2 --> C2
    C2 --> S2["State 2"]
    S2 --> CN["Compression
Function f"]
    BN --> CN
    CN --> H["H(M)
(Final Digest)"]
```

**Key structural properties of Merkle–Damgård:**

- The IV (initialization vector) is a fixed, standardized constant per algorithm
- Each compression function takes the previous state and the current message block
- The final chained state is the digest
- Padding appends a `1` bit, then zeros, then a 64-bit (or 128-bit) encoding of the original message length

This length encoding in padding is the source of **length extension attacks** (covered below).

**SHA-3 (Keccak)** breaks from Merkle–Damgård entirely, using a **sponge construction**:

```mermaid
flowchart LR
    M["Padded
Message Blocks"] --> A1["XOR into
rate portion r"]
    A1 --> P1["Permutation
f (Keccak-f)"]
    P1 --> A2["XOR next block
into rate r"]
    A2 --> P2["Permutation f"]
    P2 --> SQ["Squeezing Phase"]
    SQ --> OUT["Output
(truncated to d bits)"]
```

The sponge has a **rate** $r$ (absorbs input) and **capacity** $c$ (secret internal state). Security is approximately $2^{c/2}$, and the construction is inherently immune to length extension.

---

### MD5

**Published:** 1992 (RFC 1321) by Ron Rivest

**Digest size:** 128 bits (32 hex characters)

**Block size:** 512 bits

**Rounds:** 4 × 16 = 64 operations on 32-bit words

**Internal state:** Four 32-bit registers (A, B, C, D), initialized to fixed constants.

Each round applies a non-linear function $F$, $G$, $H$, or $I$ to the registers, combined with a message word and a precomputed constant derived from $\sin$:

$$T[i] = \lfloor 2^{32} \cdot |\sin(i+1)| \rfloor$$

**Security status:**

| Property | Status |
| --- | --- |
| Collision resistance | **Broken** (Wang et al. 2004; collisions in seconds on commodity hardware) |
| Second pre-image resistance | Weakened [Unverified: practical full second pre-image attacks at scale are not confirmed broken for arbitrary inputs] |
| Pre-image resistance | Not practically broken for random inputs |

**Known attack classes:**

- **Wang-Yu collision attack (2004):** Differential cryptanalysis exploiting differential paths through the compression function. Produces two different 1024-bit inputs sharing the same MD5 digest in under one second on modern hardware.
- **Chosen-prefix collision (Stevens et al.):** Given two arbitrary prefixes $P_1$ and $P_2$, constructs suffixes $S_1, S_2$ such that $\text{MD5}(P_1 \| S_1) = \text{MD5}(P_2 \| S_2)$. This is more powerful than identical-prefix collisions.
- **HashClash / fastcoll:** Tools implementing these differential paths.

**CTF appearance:** Certificate forgery simulations, file integrity bypass, hash collision puzzles. MD5 is still used in the real world for checksums (not security), so it appears in forensics and traffic analysis challenges.

---

### SHA-1

**Published:** 1995 (FIPS PUB 180-1) by NIST

**Digest size:** 160 bits (40 hex characters)

**Block size:** 512 bits

**Rounds:** 80 operations on 32-bit words

SHA-1 expanded the MD5 register set to five 32-bit words (A–E) and introduced a message schedule that expands 16 message words to 80 via XOR and rotation:

$$W_t = \text{ROTL}^1(W_{t-3} \oplus W_{t-8} \oplus W_{t-14} \oplus W_{t-16}), \quad 16 \leq t \leq 79$$

The four round functions map to four non-linear Boolean expressions over the chaining variables, similar to MD5 but with a 160-bit state.

**Security status:**

| Property | Status |
| --- | --- |
| Collision resistance | **Broken** (SHAttered, 2017; chosen-prefix collisions, 2020) |
| Pre-image resistance | Not practically broken |
| Second pre-image resistance | Not practically broken for arbitrary inputs [Inference] |

**SHAttered (2017):** Marc Stevens, Elie Bursztein, et al. produced the first public SHA-1 collision: two valid PDF files with identical SHA-1 digests but different visual content. Required approximately $2^{63.1}$ SHA-1 compressions.

**Chosen-prefix collision (2020):** Stevens et al. extended SHAttered to chosen-prefix. This directly enables certificate forgery scenarios: two different X.509 certificate TBSCertificate fields can be made to collide, allowing a rogue CA to be signed under a victim CA's SHA-1 signature.

**CTF appearance:** Signature bypass, certificate chain puzzles, git object hash collisions (git historically used SHA-1 for object addressing).

---

### SHA-256

**Published:** 2001 (FIPS PUB 180-2), part of the SHA-2 family

**Digest size:** 256 bits (64 hex characters)

**Block size:** 512 bits

**Rounds:** 64 operations on 32-bit words

SHA-2 retains Merkle–Damgård but uses a significantly more complex round function. The compression function operates on eight 32-bit registers (a–h) and applies:

$$\Sigma_0, \Sigma_1, \sigma_0, \sigma_1$$

(large and small sigma) — rotations and shifts mixed with $\text{Ch}$ (choose) and $\text{Maj}$ (majority) Boolean functions:

$$\text{Ch}(e,f,g) = (e \land f) \oplus (\neg e \land g)$$



$$\text{Maj}(a,b,c) = (a \land b) \oplus (a \land c) \oplus (b \land c)$$

Round constants $K_t$ are derived from the cube roots of the first 64 prime numbers.

**Security status:**

| Property | Status |
| --- | --- |
| Collision resistance | No known practical attacks |
| Pre-image resistance | No known practical attacks |
| Second pre-image resistance | No known practical attacks |
| Length extension | **Vulnerable** (inherits from Merkle–Damgård) |

No meaningful cryptanalytic breaks are publicly known as of the knowledge cutoff. Generic birthday attack complexity is $2^{128}$; generic pre-image is $2^{256}$.

**SHA-2 family members (digest sizes):**

| Variant | Output | Internal State |
| --- | --- | --- |
| SHA-224 | 224 bits | 256-bit (truncated) |
| SHA-256 | 256 bits | 256-bit |
| SHA-384 | 384 bits | 512-bit (truncated) |
| SHA-512 | 512 bits | 512-bit |
| SHA-512/256 | 256 bits | 512-bit (truncated, different IV) |

SHA-512/256 is resistant to length extension unlike SHA-256, due to its different IV and truncation.

---

### SHA-3 (Keccak)

**Published:** 2015 (FIPS PUB 202), winner of the NIST hash competition (2007–2012)

**Digest sizes:** 224, 256, 384, 512 bits

**State size:** 1600 bits (a $5 \times 5$ matrix of 64-bit lanes)

**Rate / Capacity splits (SHA3-256):** $r = 1088$ bits, $c = 512$ bits

The Keccak-f[1600] permutation applies five sub-steps per round ($\theta, \rho, \pi, \chi, \iota$), for 24 rounds total. The $\chi$ step is the only non-linear component:

$$a[x] = a[x] \oplus (\neg a[x+1] \land a[x+2])$$

applied across each row of the $5 \times 5$ state.

**Padding rule:** SHA-3 uses multi-rate padding (pad10*1): appends `0x06`, then zero bytes, then `0x80` at the block boundary. This differs from SHA-2's padding and domain-separates SHA-3 from raw Keccak (important: online SHA-3 implementations that use `0x01` padding instead of `0x06` are computing raw Keccak, not FIPS SHA-3).

**Security status:**

| Property | Status |
| --- | --- |
| Collision resistance | No known practical attacks |
| Pre-image resistance | No known practical attacks |
| Length extension | **Immune** by construction (sponge) |

The capacity $c$ determines security: SHA3-256 has $c = 512$, giving $2^{256}$ pre-image and $2^{128}$ collision security.

**SHAKE variants (XOFs):** SHA-3 also standardizes SHAKE128 and SHAKE256 — extendable output functions that produce arbitrary-length digests. Used in post-quantum cryptography (e.g., CRYSTALS-Kyber, Dilithium).

---

### Length Extension Attacks

This is a critical CTF attack class. It applies to **MD5, SHA-1, SHA-256, SHA-512** — any Merkle–Damgård construction where the full chaining state is output directly.

**The vulnerability:**

If a server computes $H(\text{secret} \| \text{message})$ and sends you the digest, you can compute $H(\text{secret} \| \text{message} \| \text{padding} \| \text{extension})$ without knowing the secret, as long as you know $|\text{secret}|$.

**Why it works:** The digest *is* the internal chaining state after processing $\text{secret} \| \text{message} \| \text{padding}$. You can resume hashing from that state and feed in additional blocks.

```mermaid
flowchart LR
    S["secret"] --> B1["Block 1
secret+msg+pad"]
    M["message"] --> B1
    B1 --> F1["f"]
    IV["IV"] --> F1
    F1 --> D["digest
(= chaining state)"]
    D --> F2["f (resumed)"]
    EXT["extension"] --> B2["Block 2
extension+pad"]
    B2 --> F2
    F2 --> D2["H(secret||msg||pad||ext)
(attacker knows this)"]
```

**Worked example pattern:**

1. Server uses: `token = SHA256(secret + "user=guest")`
2. You receive the token and want to forge: `SHA256(secret + "user=guest" + <padding> + "&admin=true")`
3. You know `len(secret)` [Inference: either leaked or brute-forced from 1–64 range]
4. Use `hash_extender` or `hlextend` (Python) to compute the forged hash and the new message

**Tool:** `hash_extender` (available on BlackArch)

```bash
hash_extender \
  --data "user=guest" \
  --secret 16 \
  --append "&admin=true" \
  --signature <known_hash> \
  --format sha256
```

- `--data`: the known message (after the secret)
- `--secret 16`: assumed length of the secret in bytes
- `--append`: the data you want to append
- `--signature`: the hash you received from the server
- `--format`: hash algorithm

**Output:** A new signature and a new message (including the padding bytes, URL-encoded). Submit both to the server.

**Not vulnerable:** SHA-3, HMAC (any algorithm), SHA-512/256, BLAKE2/BLAKE3.

---

### Hash Collisions in CTF

**Identical-prefix collision (fastcoll / hashclash):**

Two files $F_1, F_2$ with the same prefix $P$, different collision blocks $C_1, C_2$, and arbitrary same suffix $S$:

$$\text{MD5}(P \| C_1 \| S) = \text{MD5}(P \| C_2 \| S)$$

CTF scenario: A challenge compares `md5(file1) == md5(file2)` after you upload two files. You supply two files with the same MD5.

```bash
# Generate MD5 collision pair
fastcoll -o file1.bin file2.bin

# Verify
md5sum file1.bin file2.bin
```

**Chosen-prefix collision (more powerful):**

Used when both files must have meaningful, controlled prefixes (e.g., two different PDF headers, two different executable headers).

**CTF scenario — git object collision:**

Git addresses objects by SHA-1. Two different blob objects with the same SHA-1 hash would alias each other in the object store. This is largely theoretical for CTF use but appears in forensics challenges where a repository has been tampered with.

---

### Hash-Based MAC and CTF Misuse

A naive MAC construction is:

$$\text{MAC} = H(\text{key} \| \text{message})$$

This is vulnerable to length extension (above). The correct construction is **HMAC**:

$$\text{HMAC}(K, M) = H\bigl((K \oplus \text{opad}) \| H((K \oplus \text{ipad}) \| M)\bigr)$$

The nested hash prevents an attacker from extending the outer hash state, because the inner hash digest is an opaque input to the outer hash — the attacker cannot resume from a mid-state they don't control.

**CTF recognition pattern:** If a challenge gives you `H(secret + data)` and asks you to forge a request, that is a length extension challenge. If it gives you `HMAC(secret, data)`, it is not.

---

### Password Hashing in CTF

Unsalted MD5 and SHA-1 password hashes are common in web and forensics challenges.

**Hashcat mode reference:**

| Hash type | Hashcat `-m` value |
| --- | --- |
| MD5 | `0` |
| SHA-1 | `100` |
| SHA-256 | `1400` |
| SHA-512 | `1700` |
| bcrypt | `3200` |
| NTLM | `1000` |

```bash
# Crack a SHA-256 hash with rockyou
hashcat -m 1400 -a 0 hash.txt /usr/share/wordlists/rockyou.txt

# -m 1400: SHA-256 mode
# -a 0: dictionary attack
# hash.txt: file containing the target hash(es)
```

**Online lookup (CTF shortcut):** CrackStation, hashes.com, and similar rainbow table services cover most unsalted MD5/SHA-1 hashes seen in CTFs. Try these before investing GPU time.

---

### Recognizing Hash Algorithm from Digest

| Digest length (hex chars) | Candidate algorithms |
| --- | --- |
| 32 | MD5, MD4 |
| 40 | SHA-1, RIPEMD-160 |
| 56 | SHA-224, SHA3-224 |
| 64 | SHA-256, SHA3-256, BLAKE2s |
| 96 | SHA-384, SHA3-384 |
| 128 | SHA-512, SHA3-512, BLAKE2b |

Use `hash-identifier` or `hashid` (BlackArch) to automate this when the length is ambiguous:

```bash
hashid '<hash_string>'
# Outputs a ranked list of probable algorithms
```

---

### Python Reference — Computing and Comparing Hashes

```python
import hashlib

data = b"CTF challenge data"

# MD5
md5 = hashlib.md5(data).hexdigest()

# SHA-1
sha1 = hashlib.sha1(data).hexdigest()

# SHA-256
sha256 = hashlib.sha256(data).hexdigest()

# SHA-3-256
sha3_256 = hashlib.sha3_256(data).hexdigest()

# SHA-3-256 using shake (XOF, variable output length)
shake = hashlib.shake_256(data).hexdigest(32)  # 32 bytes = 64 hex chars

print(md5, sha1, sha256, sha3_256)
```

**Warning on Keccak vs SHA-3:** If a challenge says "Keccak-256" (common in Ethereum/blockchain CTFs), it uses padding byte `0x01`, not `0x06`. Standard `hashlib.sha3_256` in Python implements FIPS SHA-3 (`0x06`). They produce different outputs. Use `pysha3` or `pycryptodome`'s `Crypto.Hash.keccak` for raw Keccak:

```python
from Crypto.Hash import keccak

k = keccak.new(digest_bits=256)
k.update(b"CTF challenge data")
print(k.hexdigest())
```

---

### CTF Challenge Pattern Recognition

| What you see | What to try |
| --- | --- |
| Server returns `H(secret + input)` and you control `input` | Length extension attack with `hash_extender` |
| Two files must have same hash | MD5 collision with `fastcoll`; check if MD5 is actually used |
| 32-char hex string, cracking context | MD5 dictionary attack with hashcat `-m 0` |
| "Verify integrity" with SHA-256 | Check if they expose `H(secret + data)` — length extension |
| Blockchain / Ethereum CTF | Keccak-256 (not FIPS SHA-3) |
| PHP `md5($_GET['param']) == "0e..."` | Magic hash / type juggling (PHP loose comparison) |
| Python `if md5(a) == md5(b) and a != b` | MD5 collision |

**PHP Magic Hashes (type juggling):** In PHP with `==`, a hash starting with `0e` followed by digits is interpreted as scientific notation $0 \times 10^n = 0$. Two different inputs whose MD5 hashes both start with `0e[digits]` will compare equal. Known example: `md5("240610708")` = `0e462097431906509019562988736854`.

---

### Summary Table

| Algorithm | Output | Construction | Collision | Pre-image | Length Ext. | CTF Status |
| --- | --- | --- | --- | --- | --- | --- |
| MD5 | 128 bit | Merkle–Damgård | **Broken** | Intact | Vulnerable | Crack, collide, extend |
| SHA-1 | 160 bit | Merkle–Damgård | **Broken** | Intact | Vulnerable | Collide (SHAttered), crack |
| SHA-256 | 256 bit | Merkle–Damgård | Intact | Intact | **Vulnerable** | Length extension primary attack |
| SHA-3-256 | 256 bit | Sponge | Intact | Intact | **Immune** | Keccak vs SHA-3 confusion |

---

**Related Topics**

- HMAC construction and HMAC forgery techniques
- Length extension attack — full hands-on walkthrough (hash_extender, hlextend)
- Password hash cracking — hashcat modes, rules, and hybrid attacks
- MD5 collision tools — fastcoll, hashclash, chosen-prefix workflow
- Keccak / SHA-3 internals — sponge construction deep dive
- Hash-based signatures — Merkle trees, XMSS, Lamport signatures
- PHP type juggling — loose comparison vulnerabilities and magic hash lists
- Rainbow tables — construction, time-memory tradeoff, salt countermeasures
- Blockchain CTF — Ethereum Keccak-256, Solidity hash misuse patterns
- BLAKE2 / BLAKE3 — modern hash alternatives appearing in recent CTFs