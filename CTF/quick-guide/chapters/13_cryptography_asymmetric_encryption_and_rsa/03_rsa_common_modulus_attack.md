## RSA Common Modulus Attack

### Underlying Concept

This attack exploits a scenario where the **same modulus** $n$ is reused across two different key pairs with **different public exponents** $e_1$ and $e_2$, while the **same plaintext** $m$ is encrypted under both. If $e_1$ and $e_2$ are coprime, the Extended Euclidean Algorithm can combine the two resulting ciphertexts to recover $m$ directly — without ever factoring $n$ or knowing either private key.

[Inference] This is a parameter-reuse vulnerability distinct from both small-exponent attacks and factoring attacks: the modulus can be arbitrarily large and properly generated, yet the system is still broken purely because of how it was *reused* across keys, illustrating that RSA security depends on correct usage discipline, not just on individually strong-looking numbers.

### Why It Works

Suppose the same message $m$ is encrypted twice under the same $n$:

$$c_1 = m^{e_1} \bmod n, \qquad c_2 = m^{e_2} \bmod n$$

If $\gcd(e_1, e_2) = 1$, the Extended Euclidean Algorithm finds integers $a$ and $b$ (one of which will typically be negative) such that:

$$a \cdot e_1 + b \cdot e_2 = 1$$

Then:

$$c_1^{a} \cdot c_2^{b} \equiv m^{a e_1} \cdot m^{b e_2} \equiv m^{a e_1 + b e_2} \equiv m^{1} \equiv m \pmod{n}$$

Because one of $a$ or $b$ is negative, this requires computing a **modular inverse** for the ciphertext raised to the negative coefficient, since negative exponentiation modulo $n$ means inverting that ciphertext first (i.e., $c^{-1} \bmod n$ where $c$ corresponds to the negative coefficient) before raising it to the corresponding positive power.

[Inference] The requirement $\gcd(e_1, e_2) = 1$ is essential — if the exponents share a common factor, the Extended Euclidean combination cannot reach exactly 1, and this exact attack form does not directly apply (a related but more involved approach may still exist depending on the shared factor's structure, which is outside this attack's basic scope).

### Diagram: Common Modulus Attack Flow

```mermaid
flowchart TD
    A["Same plaintext m, same modulus n<br>encrypted under e1 and e2"] --> B["c1 = m^e1 mod n"]
    A --> C["c2 = m^e2 mod n"]
    B --> D{"gcd(e1, e2) = 1 ?"}
    C --> D
    D -- No --> E["Direct attack does not apply as-is"]
    D -- Yes --> F["Extended Euclidean Algorithm:<br>a*e1 + b*e2 = 1"]
    F --> G["One of a, b is negative"]
    G --> H["Compute modular inverse<br>for negative-coefficient term"]
    H --> I["m = c1^a * c2^b mod n"]
```

### How to Recognize This in a CTF

Look for these structural signals:

- Two or more ciphertexts provided **alongside the same numeric modulus** $n$, but with **different exponents** $e_1, e_2$ explicitly given or derivable from accompanying public key files.
- A narrative framing like "the same flag/message was encrypted twice by mistake," "sent to two different services sharing infrastructure," or source code that visibly reuses a single `n` while generating two separate `(e, d)` pairs.
- Multiple `.pem` / public key files that, when inspected, reveal **identical modulus values** but differing exponents — this is the most direct artifact-level signal and should be checked early whenever multiple RSA keys are provided in one challenge.
- Absence of any padding scheme in the encryption routine (textbook RSA), since the attack's algebra assumes $c = m^e \bmod n$ exactly, without randomized padding altering each encryption independently.

A quick triage step when given multiple keys: extract and compare moduli directly before attempting anything more complex.

```bash
openssl rsa -pubin -in key1.pub -text -noout | grep -A2 Modulus
openssl rsa -pubin -in key2.pub -text -noout | grep -A2 Modulus
```

`-pubin` indicates the input file is a public key rather than the default private key format; `-text -noout` decodes and prints the key fields without re-emitting the encoded key; comparing the `Modulus` sections by eye (or by hashing the output) quickly confirms whether two provided keys share $n$.

### Tooling and Practical Approach

```python
from sympy import gcdex
from sympy import mod_inverse

n = ...
e1, c1 = ..., ...
e2, c2 = ..., ...

assert __import__('math').gcd(e1, e2) == 1, "exponents not coprime; attack does not directly apply"

a, b, g = gcdex(e1, e2)  # g should be 1; a*e1 + b*e2 = g
a, b = int(a), int(b)

if a < 0:
    c1 = mod_inverse(c1, n)
    a = -a
if b < 0:
    c2 = mod_inverse(c2, n)
    b = -b

m = pow(c1, a, n) * pow(c2, b, n) % n
print(m)
```

`gcdex` (extended Euclidean algorithm) returns coefficients $a, b$ and the gcd $g$ satisfying $a e_1 + b e_2 = g$; the explicit `assert` checks the coprimality precondition before proceeding, since violating it invalidates the entire approach. The sign-handling block converts a negative coefficient into a positive-exponent computation by inverting the corresponding ciphertext first via `mod_inverse`, since Python's built-in `pow` with a modulus does not directly accept negative exponents.

`RsaCtfTool` includes this as one of its automated checks when supplied with multiple public keys sharing a modulus, and is a reasonable first attempt:

```bash
RsaCtfTool.py --publickey key1.pub key2.pub --uncipherfile c1.bin c2.bin --attack common_modulus
```

[Unverified] Exact flag/attack-name syntax may differ across tool versions; verify against the installed version's `--help` output rather than assuming this invocation is current.

### Worked Example Walkthrough Pattern

Illustrative small-number walkthrough (not cryptographically realistic sizes, for clarity only):

```python
from sympy import gcdex
from sympy import mod_inverse

n = 3127        # shared modulus (illustrative, small)
e1, c1 = 7, 1234
e2, c2 = 11, 2876

a, b, g = gcdex(e1, e2)
a, b = int(a), int(b)
assert g == 1

if a < 0:
    c1 = mod_inverse(c1, n)
    a = -a
if b < 0:
    c2 = mod_inverse(c2, n)
    b = -b

m = pow(c1, a, n) * pow(c2, b, n) % n
print(m)
```

[Inference] As with prior illustrative examples, these specific numeric values are placeholders to demonstrate script mechanics, not a verified end-to-end numerical example with a confirmed correct decrypted output — substitute and verify against actual challenge data.

### Relationship to Other Small-Exponent Attacks

This attack is mechanistically distinct from Håstad's broadcast attack: Håstad's attack uses **different moduli** with the **same small exponent** across multiple recipients, combined via CRT; the common modulus attack uses the **same modulus** with **different exponents**, combined via the Extended Euclidean Algorithm. [Inference] Both share the root cause of reusing a plaintext or a modulus across independent encryptions, but the specific algebraic tool (CRT vs. Extended Euclidean combination) and the parameter that's held constant versus varied are reversed between the two, which is a common point of confusion worth keeping distinct when triaging a multi-ciphertext RSA challenge.

### Mitigations (Why Real Systems Avoid This)

Standard key-generation practice ensures every RSA key pair uses an independently generated modulus $n = pq$, so two legitimately separate keys essentially never share a modulus by chance given the size of the prime search space; this attack arises almost exclusively from deliberate or mistaken modulus reuse, such as a service reusing one key-generation call's modulus while varying only the exponent, or a challenge author manufacturing the scenario intentionally. [Unverified] I am not citing a specific standards document mandating independent modulus generation here; this reflects general RSA implementation practice rather than a quoted requirement from a particular source.

### Key Points

- Common modulus attack requires the same $n$, same plaintext $m$, and two coprime exponents $e_1, e_2$ — recovers $m$ via Extended Euclidean Algorithm combination of $c_1$ and $c_2$, with no factoring needed.
- Negative coefficients from the Extended Euclidean step require a modular inverse of the corresponding ciphertext before exponentiation.
- Triage multi-key RSA challenges by comparing moduli directly (via `openssl` or by inspecting raw key fields) before reaching for heavier cryptanalysis.
- Distinct from Håstad's broadcast attack: common modulus varies $e$ and fixes $n$; Håstad varies $n$ and fixes $e$ (small).
- `RsaCtfTool` automates detection and exploitation of shared moduli across supplied keys and is a reasonable first-pass tool.

**Related Topics**

- Håstad's broadcast attack (same exponent, different moduli, CRT-based)
- Extended Euclidean Algorithm and modular inverse computation as a recurring CTF crypto primitive
- Fermat's factorization method for moduli with close prime factors
- Wiener's attack for small private exponent $d$
- RSA padding schemes (OAEP, PKCS#1 v1.5) and how they prevent algebraic ciphertext-combination attacks generally