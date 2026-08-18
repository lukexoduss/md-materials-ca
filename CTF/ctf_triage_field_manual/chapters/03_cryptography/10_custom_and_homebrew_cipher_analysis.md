## Custom and Homebrew Cipher Analysis

### Overview

Custom or homebrew ciphers are challenge-specific encryption schemes invented by the challenge author rather than drawn from a standard, named algorithm. They appear almost exclusively as source code (Python, C, Java) or pseudocode rather than as opaque ciphertext alone, because the entire point of the challenge is to make the solver read and reverse-engineer the logic. Unlike classical or textbook-crypto challenges where the goal is recognizing a known algorithm, homebrew cipher challenges test the ability to read arbitrary transformation logic, model it mathematically, and either invert it directly or find a structural weakness the author didn't intend.

**Key Points**
- The provided source code *is* the specification — there is no external reference to look up
- The goal is almost never "guess the algorithm name," it's "read the code and either invert it or break it"
- Homebrew ciphers are frequently built from standard primitives (XOR, modular arithmetic, S-boxes, bit rotation) combined in a custom, often flawed way
- Weaknesses usually come from a single bad design decision: small state space, reused keystream, invertible-but-not-actually-random permutation, weak PRNG seeding, off-by-one that leaks a bit, etc.

### File and Artifact Identification

**Key Points**
- Deliverable is typically: source file (`.py`, `.c`, `.java`, `.go`) + ciphertext (file, hex string, or stdout capture) + sometimes a compiled binary
- If only a binary is given with no source, this is really a Reverse Engineering problem wearing a crypto label — pivot triage accordingly
- Look for a `requirements.txt`, `Makefile`, or `Dockerfile` alongside the source — these hint at exact library versions and runtime, which matters for reproducing PRNG behavior

**Tool-and-Command Cheatsheet**
```bash
file challenge.py chal_output.txt
head -50 challenge.py
wc -l challenge.py                 # gauge complexity — 20 lines vs 500 lines changes strategy
grep -niE "xor|rotate|shift|sbox|permut|feistel|random|seed" challenge.py
```

### Decision Tree

```mermaid
flowchart TD
    A[Custom cipher challenge received] --> B{Source code provided?}
    B -->|No, binary only| C[Pivot to Reverse Engineering triage]
    B -->|Yes| D[Read encrypt function top to bottom]
    D --> E{Is the transformation reversible by construction?}
    E -->|Yes - simple math/XOR/permutation| F[Write inverse function directly]
    E -->|Unclear / uses hashing or lossy step| G[Look for a side channel or leaked oracle]
    E -->|Uses PRNG for key/keystream| H{Is PRNG seed derivable or small?}
    H -->|Seed is time-based, small range, or leaked| I[Brute-force or reconstruct PRNG state]
    H -->|Seed is cryptographically random and secret| J[Look for keystream reuse across messages]
    F --> K[Test inverse on given ciphertext]
    I --> K
    J --> L{Multiple ciphertexts with same key/state?}
    L -->|Yes| M[Exploit reuse - e.g. XOR ciphertexts together]
    L -->|No| N[Re-examine for mathematical weakness: fixed points, small domain, linearity]
    G --> N
    K --> O{Plaintext looks correct / flag-shaped?}
    O -->|Yes| P[Submit]
    O -->|No| Q[Recheck byte order, encoding, off-by-one in loop bounds]
    N --> R{Weakness found?}
    R -->|Yes| S[Build targeted exploit script]
    R -->|No| T[Escalate: is this actually a known cipher in disguise? Search literature]
```

### Ordered Investigative Questions

1. **What are the exact inputs and outputs of the encryption function?** — nail down types (bytes vs int vs string), lengths, and any padding before touching the math.
2. **Is the operation per-byte, per-block, or on the message as a whole?** — this determines whether you can attack byte-by-byte or must treat it monolithically.
3. **Is every operation in the transform invertible in isolation?** — XOR, addition mod n, bit rotation, and permutation are trivially invertible; hashing, modular exponentiation without the private exponent, and truncation are not.
4. **Where does randomness enter, and how is it seeded?** — `random.seed(time.time())`, a hardcoded seed, a seed derived from a leaked value, or a low-entropy source (short integer, PID) are all exploitable; a properly seeded CSPRNG with a secret key is not directly attackable and demands a structural weakness instead.
5. **Is the key reused across multiple encryptions or messages?** — reused keystream is the single most common intentional (or unintentional) vulnerability in homebrew stream-style ciphers.
6. **Does the algorithm leak information before completing?** — error messages, partial output, timing differences, or a decrypt oracle (even a limited one) can turn a "secure" cipher into a solvable one.
7. **Are there fixed points, small state spaces, or short cycles?** — a custom PRNG or S-box built on a small modulus may have a short period that can be brute-forced entirely.
8. **Does the "custom" cipher actually just badly reimplement a known cipher?** — sometimes the flaw is a textbook mistake (ECB-mode-like block reuse, RSA without padding, Vigenère with a numeric key) hiding under unfamiliar variable names.

### Common Homebrew Patterns and How to Break Them

**Pattern: Byte-wise XOR with a derived keystream**

If ciphertext $C_i = P_i \oplus K_i$ where $K_i$ is generated by some function of position or a short repeating key, recovering $K$ (even partially) directly recovers $P$. If the same $K$ stream is reused across two messages:

$$C_1 \oplus C_2 = (P_1 \oplus K) \oplus (P_2 \oplus K) = P_1 \oplus P_2$$

This eliminates the key entirely and enables crib-dragging if either plaintext is partially guessable (common headers, flag format `flag{`).

**Pattern: Custom PRNG-based keystream (LCG, weak Mersenne Twister seeding, etc.)**

Linear Congruential Generators are fully invertible once enough consecutive outputs are known, because the recurrence $x_{n+1} = (a \cdot x_n + c) \mod m$ is linear and solvable for $a$, $c$, $m$ given sufficient output pairs (extended Euclidean algorithm / lattice methods for partial leaks).

**Pattern: Custom S-box / substitution table**

Even a "random-looking" fixed substitution table is just a lookup — if the table (or the code generating it) is visible in source, build the inverse table directly:

```python
sbox = [ ... ]  # from source
inv_sbox = [0] * 256
for i, v in enumerate(sbox):
    inv_sbox[v] = i
```

**Pattern: Custom "encryption" that's actually a bijective math transform (modular multiplication, affine, custom Feistel round)**

Model it algebraically. An affine transform $C = (aP + b) \mod n$ inverts via the modular inverse of $a$:

$$P = a^{-1}(C - b) \mod n$$

A custom Feistel network is invertible round-by-round regardless of how strange the round function looks, as long as you have the round function's exact code — Feistel structures are invertible by construction even when the round function itself is not.

**Pattern: Weak or predictable key derivation**

`key = hashlib.md5(str(some_predictable_value).encode()).digest()` where `some_predictable_value` is a timestamp, PID, or small integer range — brute-force the candidate space and re-derive.

### Tool-and-Command Cheatsheet

**Reading and reasoning about source**
```bash
python3 -c "import ast; print(ast.dump(ast.parse(open('challenge.py').read())))"  # structural view
python3 challenge.py                 # run it locally if self-contained, observe behavior
diff <(python3 challenge.py) <(python3 challenge.py)   # check for nondeterminism / PRNG use
```

**Reimplementing the inverse (general workflow)**
```python
# Load ciphertext
ct = bytes.fromhex(open("output.txt").read().strip())

# Write decrypt() as the literal mathematical inverse of encrypt()
def decrypt(ct, key):
    pt = bytearray()
    for i, c in enumerate(ct):
        pt.append(c ^ key[i % len(key)])   # example: repeating-key XOR inverse
    return bytes(pt)

print(decrypt(ct, key))
```

**LCG/PRNG recovery**
```bash
pip install z3-solver          # for constraint-based PRNG/seed recovery
# Use z3 to encode the LCG recurrence and solve for a, c, m, or seed given known outputs
```

**Brute-forcing small seed/key spaces**
```python
import itertools
for seed in range(0, 100000):
    random.seed(seed)
    candidate_key = random.randbytes(16)
    if decrypt(ct, candidate_key).startswith(b"flag{"):
        print(seed, candidate_key)
        break
```

**Sanity-checking output**
```bash
python3 -c "print(bytes.fromhex('...').decode(errors='replace'))"
```

### Example

**Example**
Source provided:

```python
import random

def encrypt(pt, seed):
    random.seed(seed)
    key = [random.randint(0, 255) for _ in range(len(pt))]
    return bytes([p ^ k for p, k in zip(pt, key)])

flag = open("flag.txt", "rb").read()
ct = encrypt(flag, seed=1337)
print(ct.hex())
```

The `seed=1337` is hardcoded directly in the visible source. This is the entire vulnerability — no cryptanalysis needed, only reading.

```python
import random

ct = bytes.fromhex("PASTE_CIPHERTEXT_HEX_HERE")
random.seed(1337)
key = [random.randint(0, 255) for _ in range(len(ct))]
pt = bytes([c ^ k for c, k in zip(ct, key)])
print(pt)
```

**Output**
```
b'flag{h4rdc0d3d_s33ds_ar3_n0t_s3cr3t}'
```

**[Inference]** In practice, seeds are less commonly hardcoded so blatantly and more often derived from something semi-hidden (a timestamp printed elsewhere in challenge output, a comment left in a Docker build step, or a value reused from a different service) — the core lesson generalizes even when the seed isn't sitting in plaintext.

### Red Herrings and Misdiagnosis Traps

- **Assuming complexity implies security** — a 300-line custom cipher with many operations chained together is often *more* breakable than a short one, because each additional step is another potential point of invertibility or leakage; don't be intimidated into skipping the line-by-line read.
- **Treating "uses AES/SHA internally" as automatically secure** — a homebrew scheme can misuse a strong primitive (ECB mode, key reuse, hash used as a stream cipher without proper construction) and inherit none of its security guarantees.
- **Ignoring the surrounding harness code** — the vulnerability is sometimes not in the cipher function itself but in how the challenge script calls it (same key reused per connection, debug print statements left in, seed logged to a file).
- **Over-focusing on breaking the "hard math"** — many homebrew challenges are solved by finding an *implementation* bug (an index off by one, a mod applied in the wrong place) rather than a genuine cryptographic weakness; check for simple bugs before assuming deep math is required.
- **Assuming a provided binary with no source is unsolvable without RE skills** — many "custom cipher" binaries are thin wrappers around simple logic; a quick disassembly or dynamic trace often reveals the same simplicity a source read would.

### Getting Unstuck Checklist

- Stuck reading the algorithm cold → run it locally with a known plaintext ("AAAAAAAA...") and diff outputs across small input changes to reverse-engineer behavior empirically instead of purely by reading.
- Suspect PRNG involvement but unsure which generator → check language/library defaults (Python `random` is Mersenne Twister, not cryptographically secure; `secrets` module is) and check import statements.
- Multiple ciphertexts available → always test key/keystream reuse first before assuming independent encryption; it's the most common single flaw.
- Math looks opaque → write it out symbolically by hand or in `sympy`/`z3` rather than trying to invert it purely by eye.
- Confirmed the logic is genuinely sound cryptography (no reuse, strong PRNG, correct construction) → re-read the challenge description and connection handler; the flaw is likely elsewhere (protocol level, side channel, or a secondary oracle you haven't found yet).
- Have an inverse function but output is garbage → check byte order (endianness), string vs bytes type mismatches, and off-by-one loop bounds before concluding the logic itself is wrong.

### Related Topics

- **Cryptography — XOR-Based Ciphers** (repeating-key XOR, key reuse, crib-dragging)
- **Cryptography — Hash-Length-Extension** (when custom schemes misuse hash functions as MACs)
- **Cryptography — Encoding Chains** (distinguishing "custom cipher" from simple stacked encodings)
- **Reverse Engineering — Static Disassembly** (when no source is given and the binary must be read instead)
- **Reverse Engineering — Dynamic Debugging** (empirically observing a compiled homebrew cipher's behavior)