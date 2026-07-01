## RSA Fundamentals: Key Generation, Encryption, Decryption

### Underlying Concept

RSA is an asymmetric (public-key) cryptosystem whose security rests on the practical difficulty of factoring the product of two large primes, combined with the algebraic structure of modular exponentiation. Unlike symmetric ciphers, RSA uses a mathematically related key pair: a public key for encryption (or signature verification) and a private key for decryption (or signing), where deriving one from the other is computationally infeasible for sufficiently large, well-chosen parameters — but, critically for CTF purposes, "sufficiently large and well-chosen" is exactly where most RSA challenges introduce a flaw.

[Inference] CTF RSA challenges are overwhelmingly about exploiting deviations from textbook-correct parameter generation or usage, rather than attacking the mathematical hardness of factoring itself directly.

### Key Generation

1. Choose two large, distinct prime numbers $p$ and $q$, typically of similar bit length.
2. Compute the modulus:



   $$n = p \times q$$
3. Compute Euler's totient (or, in many modern implementations, the Carmichael function $\lambda(n)$, a tighter equivalent):



   $$\varphi(n) = (p-1)(q-1)$$
4. Choose a public exponent $e$ such that $1 < e < \varphi(n)$ and $\gcd(e, \varphi(n)) = 1$. In practice, $e = 65537$ ($2^{16}+1$) is the near-universal standard choice, valued for being prime and computationally efficient to exponentiate with.
5. Compute the private exponent $d$ as the modular multiplicative inverse of $e$ modulo $\varphi(n)$:



   $$d \equiv e^{-1} \pmod{\varphi(n)}$$

The **public key** is $(n, e)$. The **private key** is $(n, d)$, often stored alongside $p$, $q$, and precomputed CRT parameters for efficiency.

### Encryption and Decryption

Encryption of plaintext $m$ (represented as an integer, $0 \le m < n$):

$$c \equiv m^e \pmod{n}$$

Decryption of ciphertext $c$:

$$m \equiv c^d \pmod{n}$$

This works because of Euler's theorem: since $d$ is the modular inverse of $e$ mod $\varphi(n)$, we have $ed \equiv 1 \pmod{\varphi(n)}$, which guarantees $m^{ed} \equiv m \pmod{n}$ for $m$ coprime to $n$ (and by extension for all $m$ in the valid range, via the Chinese Remainder Theorem argument over $p$ and $q$ separately).

### Why Security Depends on Factoring

Computing $d$ from $(n, e)$ requires knowing $\varphi(n) = (p-1)(q-1)$, which requires knowing $p$ and $q$ individually — and recovering $p, q$ from $n$ alone is the integer factorization problem. For large enough $n$ (modern minimum recommendation is 2048 bits, with 3072+ for longer-term security) [Unverified — specific bit-length recommendations are set by standards bodies and evolve over time; consult current NIST guidance for authoritative figures], no efficient classical algorithm is known to factor $n$ in feasible time. This is the entire basis of RSA's security: encryption and decryption are fast (modular exponentiation), but inverting the public key without the private key is believed to require solving a hard problem.

### Diagram: RSA Key Generation and Use Flow

```mermaid
flowchart TD
    A[Choose primes p, q] --> B["Compute n = p * q"]
    B --> C["Compute phi(n) = (p-1)(q-1)"]
    C --> D["Choose e coprime to phi(n)<br>commonly e = 65537"]
    D --> E["Compute d = e^-1 mod phi(n)"]
    E --> F["Public key: (n, e)"]
    E --> G["Private key: (n, d)"]
    F --> H["Encrypt: c = m^e mod n"]
    G --> I["Decrypt: m = c^d mod n"]
    H --> I
```

### How RSA Challenges Are Structured in CTFs

Almost every CTF RSA challenge gives you some subset of: $n$, $e$, $c$ (ciphertext), and sometimes partial leaks of $p$, $q$, $d$, or multiple $(n, c)$ pairs across related challenges. The task is to recover $m$ (the plaintext/flag) without ever being handed $d$ directly. Recognizing *which* property is exploitable is the core skill — common categories include:

- **Small/weak primes**: $n$ is factorable directly because $p$ or $q$ is too small or has known structure.
- **Small $e$ with no padding**: $e=3$ (or another small value) combined with small or related plaintexts enables direct root-extraction attacks.
- **Shared/related moduli across multiple keys**: common factor attacks via GCD across several $n$ values, or related-modulus attacks (Wiener-style or common-modulus attacks).
- **Small/leaked private exponent or partial key bits**: Wiener's attack, Coppersmith-style partial key recovery.
- **Implementation bugs**: textbook RSA without padding (no OAEP), reused randomness, faulty CRT implementations.

[Inference] Each of these is a distinct, deeper topic; this entry covers only the baseline mechanics needed to recognize and reason about all of them.

### Practical Tooling for Baseline RSA Tasks

For straightforward encryption/decryption once you have all parameters (a common first step even before attacking anything), Python with a big-integer-capable library is standard:

```python
from sympy import mod_inverse

p = 61
q = 53
n = p * q
phi = (p - 1) * (q - 1)
e = 17
d = mod_inverse(e, phi)

m = 65
c = pow(m, e, n)
recovered = pow(c, d, n)
print(c, recovered)
```

`pow(base, exp, mod)` performs efficient modular exponentiation using fast exponentiation by squaring rather than computing the full (potentially enormous) intermediate power before reducing — essential for working with realistic key sizes where direct exponentiation would be computationally intractable. `mod_inverse` computes the modular multiplicative inverse via the extended Euclidean algorithm.

For inspecting or manipulating real key files (PEM-encoded), `openssl` is the standard tool:

```bash
openssl rsa -in key.pem -text -noout
```

`-in key.pem` specifies the input key file; `-text` outputs the human-readable decoded key components (modulus, exponent, primes if private key); `-noout` suppresses re-printing the encoded key itself, showing only the decoded text.

For a CTF specifically, the Python library `pycryptodome` (`Crypto.PublicKey.RSA`) and the higher-level `rsactftool` (a BlackArch-available utility) are the practical entry points: `rsactftool` automates checking a target $n$/$e$/$c$ against a battery of common known attacks (factordb lookup, Fermat factorization, Wiener's attack, common factors, etc.) before manual analysis is needed.

```bash
RsaCtfTool.py --publickey key.pub --uncipher ciphertext.txt
```

`--publickey` supplies the PEM-format public key; `--uncipher` supplies the ciphertext file and instructs the tool to attempt full decryption by first trying to break the key via its built-in attack suite, falling back through each method until one succeeds or all are exhausted.

### Worked Example Walkthrough Pattern

A typical introductory RSA challenge provides $n$, $e$, and $c$ as large integers (often in a Python script or a text file), with the task to recover the flag:

1. **Inspect parameters first** — check the bit length of $n$. If suspiciously small (under ~512 bits, sometimes even given outright as a small decimal in the challenge), attempt direct factorization before anything else.
2. **Attempt factorization**:

```bash
   python3 -c "from sympy import factorint; print(factorint(N))"
```

or query `factordb.com` for the modulus, since many CTF-generated or accidentally-weak real-world moduli are already indexed there. [Unverified] I cannot confirm current availability or behavior of any specific third-party lookup service without checking it directly.

3. **Once $p, q$ are known**, compute $\varphi(n)$, then $d$, then decrypt:

```python
   phi = (p - 1) * (q - 1)
   d = mod_inverse(e, phi)
   m = pow(c, d, n)
   flag = bytes.fromhex(hex(m)[2:]) if m % 2 == 0 else m.to_bytes((m.bit_length()+7)//8, 'big')
   print(flag)
```

4. **Convert the recovered integer to bytes/text** — this step trips people up procedurally more than mathematically: the plaintext integer must be converted back to its byte representation (matching however it was originally encoded, commonly big-endian) to read the flag string.

### Key Points

- RSA security rests on the hardness of factoring $n = pq$; CTF challenges almost always attack the *generation or usage* of parameters, not factoring a genuinely well-formed large modulus directly.
- Public key $(n, e)$, private key $(n, d)$; encryption is $c \equiv m^e \pmod n$, decryption is $m \equiv c^d \pmod n$.
- $e = 65537$ is the standard convention; deviations (very small $e$, or unusual $e$) are often a deliberate hint toward a specific attack class.
- Always check parameter size and structure before assuming an attack requires advanced number theory — many challenges are solvable via direct factorization or known-weak-modulus lookups.
- `RsaCtfTool` automates the first pass across common attack types and should typically be tried early, with manual analysis reserved for cases it doesn't solve.

**Related Topics**

- Small public exponent attacks (low-exponent / Håstad's broadcast attack)
- Common modulus and shared-prime attacks across multiple RSA keys
- Wiener's attack and Coppersmith's method for small/partial private key recovery
- RSA padding schemes (PKCS#1 v1.5, OAEP) and padding oracle attacks
- Integer factorization algorithms: Fermat's method, Pollard's rho, Pollard's p-1