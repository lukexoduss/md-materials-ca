## Stream Cipher Vulnerabilities: XOR Keystream Reuse

### Underlying Concept: The XOR Cipher and Its Algebraic Properties

At the heart of all stream cipher vulnerabilities involving keystream reuse is a single algebraic identity:

$$A \oplus B \oplus B = A$$

XOR ($\oplus$) is its own inverse. If you XOR a value with a key, XORing again with the same key recovers the original. This property makes XOR attractive for encryption — but it also makes it catastrophically fragile when the key (or keystream) is reused.

A stream cipher generates a **pseudorandom keystream** from a seed (the key and often a nonce), then encrypts plaintext by XORing:

$$C = P \oplus K$$

where $C$ is ciphertext, $P$ is plaintext, and $K$ is the keystream.

**Key Points:**
- The keystream $K$ must be unique per message. If it is not, an attacker who obtains two ciphertexts encrypted with the same $K$ can XOR them together and eliminate $K$ entirely.
- This is not a flaw in XOR itself — it is a flaw in **nonce/key reuse**, which violates the fundamental security contract of stream ciphers.
- Even one-time pad (OTP), which is information-theoretically secure, collapses completely under keystream reuse.

---

### The Two-Time Pad Attack

**What it is:**
If two plaintexts $P_1$ and $P_2$ are encrypted with the same keystream $K$:

$$C_1 = P_1 \oplus K$$
$$C_2 = P_2 \oplus K$$

Then:

$$C_1 \oplus C_2 = P_1 \oplus K \oplus P_2 \oplus K = P_1 \oplus P_2$$

The keystream cancels. The attacker now has the XOR of two plaintexts — no key material needed.

**Why this is exploitable:**
Natural language (and most structured data) has statistical regularities. Given $P_1 \oplus P_2$, an attacker can:

1. XOR a candidate word or phrase against specific offsets in $P_1 \oplus P_2$.
2. If a recognizable string appears at the corresponding offset in the other plaintext, the guess is likely correct (since the XOR of two English strings produces visible ASCII).
3. Progressively recover both plaintexts using **crib dragging**.

---

### Attack Technique: Crib Dragging

**Concept:**
A "crib" is a known or guessed fragment of plaintext — common English words like `" the "`, `"and "`, `"http"`, `"flag{"`, or `"CTF{"`. You slide this crib across $C_1 \oplus C_2$ and inspect what appears at the corresponding offset in the other plaintext.

**Formal mechanism:**
Given $X = C_1 \oplus C_2 = P_1 \oplus P_2$, and a crib guess $G$ at position $i$:

$$X[i : i+|G|] \oplus G = P_2[i : i+|G|]$$

If $G$ is correct, the result is a readable fragment of $P_2$. This confirms $G$ and reveals part of both plaintexts simultaneously.

**Worked Example Walkthrough:**

Suppose you have two ciphertexts (hex-decoded to bytes):

```
C1 = b'\x3a\x1f\x6c\x0b\x55\x78\x2e\x4d...'
C2 = b'\x2b\x0e\x7d\x1a\x44\x69\x3f\x5c...'
```

Step 1 — XOR the ciphertexts:

```python
xor_result = bytes(a ^ b for a, b in zip(C1, C2))
```

Step 2 — Try cribs at each offset:

```python
def crib_drag(xor_bytes, crib):
    crib_bytes = crib.encode()
    results = []
    for i in range(len(xor_bytes) - len(crib_bytes) + 1):
        slice_ = xor_bytes[i:i+len(crib_bytes)]
        candidate = bytes(a ^ b for a, b in zip(slice_, crib_bytes))
        results.append((i, candidate))
    return results

hits = crib_drag(xor_result, " the ")
for offset, candidate in hits:
    print(f"Offset {offset}: {candidate}")
```

Step 3 — Inspect output. If at offset 12 you see `b'flag{'` or coherent English, you've confirmed the crib location and learned 5 bytes of $P_2$ (or $P_1$, depending on which ciphertext you treat as carrying the crib).

Step 4 — Extend confirmed cribs. Once you know bytes at a position in one plaintext, XOR back against $X$ to recover the corresponding bytes of the other. Repeat until both are fully recovered.

Step 5 — Recover the keystream fragment. For any confirmed plaintext byte $P_1[i]$:

$$K[i] = C_1[i] \oplus P_1[i]$$

Once you recover enough of $K$, you can decrypt additional ciphertexts encrypted with the same keystream.

---

### Diagram: Keystream Reuse Attack Flow

```mermaid
flowchart TD
    A["Same keystream K used twice (svg_diagram)"] --> B["C1 = P1 ⊕ K"]
    A --> C["C2 = P2 ⊕ K"]
    B --> D["C1 ⊕ C2 = P1 ⊕ P2
Keystream eliminated"]
    C --> D
    D --> E["Crib Dragging
Slide guessed plaintext fragments
across XOR result"]
    E --> F{Readable output
at offset?}
    F -- Yes --> G["Confirmed crib position
Recover P1[i] and P2[i]"]
    F -- No --> E
    G --> H["XOR back: K[i] = C1[i] ⊕ P1[i]"]
    H --> I["Recover full keystream
Decrypt all messages"]
```

---

### CTF Recognition Patterns

**What the challenge looks like:**
- Multiple ciphertexts provided (often 10–20), all the same length or close to it.
- A note saying "encrypted with the same key" or a nonce that is static/zeroed.
- A single ciphertext where part of the plaintext is known (e.g., the flag format `CTF{...}` or an HTTP header).
- RC4, ChaCha20, or a "custom stream cipher" where nonce reuse is implied by challenge structure.

**Red flags that indicate keystream reuse:**
- All ciphertexts are the same byte length (suggests fixed keystream length reused verbatim).
- A counter or nonce visible in the challenge that resets or stays constant.
- The challenge says "OTP" — in CTF, "OTP" almost always means the key is reused or too short.
- Python `random` used as a keystream source (seeded with a recoverable value, which is a separate but related class of vulnerability).

**Common cipher constructions vulnerable to this:**
- RC4 with the same key (no nonce): the keystream is deterministic from the key alone.
- AES-CTR with nonce = 0 reused across sessions.
- ChaCha20/Salsa20 with a fixed nonce.
- Custom XOR "encryption" where the key is shorter than the plaintext and repeats (Vigenère-like — a degenerate keystream reuse).

---

### Special Case: Repeating-Key XOR (Vigenère-Style)

This is a very common CTF challenge type. The keystream is a short key repeated to match the plaintext length.

$$K = k_0 k_1 k_2 \ldots k_{n-1} k_0 k_1 k_2 \ldots$$

**Attack — Index of Coincidence and Kasiski:**

Step 1 — Find the key length. Compute the **Index of Coincidence (IC)** for subsets of the ciphertext sampled at stride $L$ (testing each candidate key length $L$). English text has IC $\approx 0.065$; random bytes IC $\approx 0.038$.

$$\text{IC} = \frac{\sum_{i=A}^{Z} f_i(f_i - 1)}{N(N-1)}$$

where $f_i$ is the frequency of byte $i$ and $N$ is total bytes sampled.

When $L$ equals the true key length, bytes sampled at stride $L$ are all encrypted with the same single key byte, so IC rises toward English levels.

Step 2 — For each key byte position, collect all ciphertext bytes at that position modulo the key length. This is now a simple Caesar cipher (single-byte XOR).

Step 3 — Frequency analysis. XOR each candidate key byte value (0–255) and score the result for English letter frequency. The highest-scoring byte is the key byte.

**Python sketch:**

```python
from collections import Counter
import string

def score_english(text):
    # Score bytes[] for English-like character distribution
    freq = Counter(text)
    score = 0
    for ch in string.ascii_letters + b' ':
        score += freq.get(ch if isinstance(ch, int) else ord(ch), 0)
    return score

def break_single_xor(block):
    best_key, best_score = 0, -1
    for k in range(256):
        decrypted = bytes(b ^ k for b in block)
        s = score_english(decrypted)
        if s > best_score:
            best_score = s
            best_key = k
    return best_key

ciphertext = bytes.fromhex("...")  # challenge ciphertext
KEYLEN = 6  # determined via IC analysis

key = bytes(
    break_single_xor(ciphertext[i::KEYLEN])
    for i in range(KEYLEN)
)

plaintext = bytes(c ^ key[i % KEYLEN] for i, c in enumerate(ciphertext))
print(plaintext)
```

> Behavior of frequency analysis may vary with short ciphertexts or non-English plaintexts. [Inference: this approach works well for ASCII English; binary or compressed data requires a different scoring function.]

---

### Special Case: AES-CTR Nonce Reuse

AES in Counter (CTR) mode converts a block cipher into a stream cipher. The keystream block for position $i$ is:

$$K_i = \text{AES}_{\text{key}}(\text{nonce} \| i)$$

If the nonce is fixed (e.g., nonce = 0 every time), every session uses the same keystream. This is identical to two-time pad.

**CTF scenario:** A web service encrypts user data and returns ciphertext. You can submit your own plaintext and receive ciphertext. This is a **chosen-plaintext attack**:

1. Submit a known plaintext $P$ of $n$ bytes (e.g., all null bytes `\x00 * n`).
2. Receive $C = P \oplus K = \x00^n \oplus K = K$.
3. You now have the full keystream $K$ directly.
4. Decrypt any other ciphertext: $P' = C' \oplus K$.

If you cannot choose plaintext but have multiple ciphertexts, fall back to crib dragging.

**Tools commonly used in CTF for AES-CTR nonce reuse:**
- `pwntools` for interacting with the service.
- `pycryptodome` (`from Crypto.Cipher import AES`) to verify locally.
- Manual Python byte manipulation for the XOR steps.

---

### Special Case: RC4 Keystream Reuse

RC4 derives its keystream entirely from the key. No nonce. Two messages encrypted with the same RC4 key produce the same keystream — classic two-time pad.

Additionally, RC4 has a known **key scheduling bias**: the second output byte is biased toward zero, and the first 256 bytes are statistically non-uniform. In CTF challenges, if you see RC4 and have multiple ciphertexts or a known-plaintext fragment, XOR-based keystream recovery is the immediate approach.

---

### Many-Time Pad: Recovering Keystream from Multiple Ciphertexts

When you have many ciphertexts ($\geq 10$) all using the same keystream, statistical recovery becomes possible even without cribs.

**Majority vote / ASCII-range attack:**

For each byte position $i$, XOR all pairs $C_j[i] \oplus C_k[i]$. If the plaintext bytes are ASCII (bit 7 = 0), then:

$$C_j[i] \oplus C_k[i] = P_j[i] \oplus P_k[i]$$

If bit 7 of the XOR result is 0, both plaintext bytes are likely ASCII (their high bits match). If bit 7 is 1, one of the two is likely a space (0x20).

This lets you build a probabilistic model of which positions contain spaces vs. other ASCII characters, allowing progressive plaintext recovery.

**Tool:** `mtp` (Many-Time Pad solver) is available in BlackArch and automates this process.

```bash
# mtp reads hex-encoded ciphertexts from a file, one per line
mtp ciphertexts.txt
# Interactive: as you type guessed plaintext into one message slot,
# other message slots update in real time
```

Each argument to `mtp`:
- `ciphertexts.txt`: file of hex-encoded ciphertexts, newline-separated. The tool XORs all pairs and applies the space-detection heuristic automatically.

---

### Keystream Recovery and Partial Known Plaintext

In many CTF challenges, you know part of the plaintext — the flag format prefix `CTF{`, `flag{`, or a fixed HTTP header like `HTTP/1.1 200`. This directly recovers the corresponding keystream bytes:

$$K[i : i+n] = C[i : i+n] \oplus P_{\text{known}}[i : i+n]$$

Once any keystream bytes are known, apply them to all other ciphertexts at those same positions. Even recovering 10–20 bytes of keystream can reveal enough of another ciphertext to identify additional cribs, bootstrapping full recovery.

---

### Structured Walkthrough: CTF Challenge Pattern

**Challenge type:** "We encrypted several secret messages with our secure OTP implementation. Here are the ciphertexts. One of them contains the flag."

**Step 1 — Recognize the vulnerability.**
Multiple ciphertexts, same key/keystream implied. Two-time pad.

**Step 2 — Load and XOR all pairs.**

```python
import itertools

ciphertexts = [bytes.fromhex(line.strip()) for line in open("ciphertexts.txt")]
xor_pairs = {}
for i, j in itertools.combinations(range(len(ciphertexts)), 2):
    xored = bytes(a ^ b for a, b in zip(ciphertexts[i], ciphertexts[j]))
    xor_pairs[(i, j)] = xored
```

**Step 3 — Crib drag with `flag{`.**

```python
crib = b"flag{"
for (i, j), xored in xor_pairs.items():
    for offset in range(len(xored) - len(crib) + 1):
        result = bytes(a ^ b for a, b in zip(xored[offset:], crib))
        # Check if result looks like printable ASCII
        if all(32 <= c < 127 for c in result[:len(crib)]):
            print(f"C{i} XOR C{j} @ offset {offset}: {result[:20]}")
```

**Step 4 — Confirm and extend.** Once a hit appears, extend the crib in both directions. Recover keystream bytes. Decrypt the ciphertext that contains the flag.

**Step 5 — If stuck, use `mtp`.** Feed all ciphertexts to the many-time-pad tool and interactively recover plaintexts.

---

### Visualization: XOR Keystream Reuse Structure

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 340" font-family="monospace" font-size="13">
  <rect width="720" height="340" fill="#1e1e2e" rx="12" />
  <text x="360" y="30" text-anchor="middle" fill="#cdd6f4" font-size="15" font-weight="bold">XOR Keystream Reuse (svg_diagram)</text>

  
  <text x="30" y="72" fill="#a6e3a1" font-size="12">Keystream K:</text>
  <rect x="160" y="56" width="50" height="26" fill="#313244" rx="4" />
  <text x="185" y="74" text-anchor="middle" fill="#a6e3a1">K₀</text>
  <rect x="215" y="56" width="50" height="26" fill="#313244" rx="4" />
  <text x="240" y="74" text-anchor="middle" fill="#a6e3a1">K₁</text>
  <rect x="270" y="56" width="50" height="26" fill="#313244" rx="4" />
  <text x="295" y="74" text-anchor="middle" fill="#a6e3a1">K₂</text>
  <rect x="325" y="56" width="50" height="26" fill="#313244" rx="4" />
  <text x="350" y="74" text-anchor="middle" fill="#a6e3a1">K₃</text>
  <rect x="380" y="56" width="50" height="26" fill="#313244" rx="4" />
  <text x="405" y="74" text-anchor="middle" fill="#a6e3a1">K₄</text>
  <text x="440" y="74" fill="#6c7086">...</text>

  
  <text x="30" y="122" fill="#89b4fa" font-size="12">Plaintext P1:</text>
  <rect x="160" y="106" width="50" height="26" fill="#313244" rx="4" />
  <text x="185" y="124" text-anchor="middle" fill="#89b4fa">P1₀</text>
  <rect x="215" y="106" width="50" height="26" fill="#313244" rx="4" />
  <text x="240" y="124" text-anchor="middle" fill="#89b4fa">P1₁</text>
  <rect x="270" y="106" width="50" height="26" fill="#313244" rx="4" />
  <text x="295" y="124" text-anchor="middle" fill="#89b4fa">P1₂</text>
  <rect x="325" y="106" width="50" height="26" fill="#313244" rx="4" />
  <text x="350" y="124" text-anchor="middle" fill="#89b4fa">P1₃</text>
  <rect x="380" y="106" width="50" height="26" fill="#313244" rx="4" />
  <text x="405" y="124" text-anchor="middle" fill="#89b4fa">P1₄</text>

  
  <text x="30" y="172" fill="#f38ba8" font-size="12">Ciphertext C1:</text>
  <rect x="160" y="156" width="50" height="26" fill="#45475a" rx="4" />
  <text x="185" y="174" text-anchor="middle" fill="#f38ba8">C1₀</text>
  <rect x="215" y="156" width="50" height="26" fill="#45475a" rx="4" />
  <text x="240" y="174" text-anchor="middle" fill="#f38ba8">C1₁</text>
  <rect x="270" y="156" width="50" height="26" fill="#45475a" rx="4" />
  <text x="295" y="174" text-anchor="middle" fill="#f38ba8">C1₂</text>
  <rect x="325" y="156" width="50" height="26" fill="#45475a" rx="4" />
  <text x="350" y="174" text-anchor="middle" fill="#f38ba8">C1₃</text>
  <rect x="380" y="156" width="50" height="26" fill="#45475a" rx="4" />
  <text x="405" y="174" text-anchor="middle" fill="#f38ba8">C1₄</text>
  
  <text x="185" y="148" text-anchor="middle" fill="#cba6f7" font-size="11">⊕K</text>
  <text x="240" y="148" text-anchor="middle" fill="#cba6f7" font-size="11">⊕K</text>
  <text x="295" y="148" text-anchor="middle" fill="#cba6f7" font-size="11">⊕K</text>
  <text x="350" y="148" text-anchor="middle" fill="#cba6f7" font-size="11">⊕K</text>
  <text x="405" y="148" text-anchor="middle" fill="#cba6f7" font-size="11">⊕K</text>

  
  <text x="30" y="222" fill="#fab387" font-size="12">Ciphertext C2:</text>
  <rect x="160" y="206" width="50" height="26" fill="#45475a" rx="4" />
  <text x="185" y="224" text-anchor="middle" fill="#fab387">C2₀</text>
  <rect x="215" y="206" width="50" height="26" fill="#45475a" rx="4" />
  <text x="240" y="224" text-anchor="middle" fill="#fab387">C2₁</text>
  <rect x="270" y="206" width="50" height="26" fill="#45475a" rx="4" />
  <text x="295" y="224" text-anchor="middle" fill="#fab387">C2₂</text>
  <rect x="325" y="206" width="50" height="26" fill="#45475a" rx="4" />
  <text x="350" y="224" text-anchor="middle" fill="#fab387">C2₃</text>
  <rect x="380" y="206" width="50" height="26" fill="#45475a" rx="4" />
  <text x="405" y="224" text-anchor="middle" fill="#fab387">C2₄</text>

  
  <text x="30" y="274" fill="#f9e2af" font-size="12">C1 ⊕ C2:</text>
  <rect x="160" y="258" width="50" height="26" fill="#1e1e2e" stroke="#f9e2af" stroke-width="1.5" rx="4" />
  <text x="185" y="276" text-anchor="middle" fill="#f9e2af">P1⊕P2</text>
  <rect x="215" y="258" width="50" height="26" fill="#1e1e2e" stroke="#f9e2af" stroke-width="1.5" rx="4" />
  <text x="240" y="276" text-anchor="middle" fill="#f9e2af">P1⊕P2</text>
  <rect x="270" y="258" width="50" height="26" fill="#1e1e2e" stroke="#f9e2af" stroke-width="1.5" rx="4" />
  <text x="295" y="276" text-anchor="middle" fill="#f9e2af">P1⊕P2</text>
  <rect x="325" y="258" width="50" height="26" fill="#1e1e2e" stroke="#f9e2af" stroke-width="1.5" rx="4" />
  <text x="350" y="276" text-anchor="middle" fill="#f9e2af">P1⊕P2</text>
  <rect x="380" y="258" width="50" height="26" fill="#1e1e2e" stroke="#f9e2af" stroke-width="1.5" rx="4" />
  <text x="405" y="276" text-anchor="middle" fill="#f9e2af">P1⊕P2</text>
  
  <text x="185" y="250" text-anchor="middle" fill="#cba6f7" font-size="11">⊕</text>
  <text x="240" y="250" text-anchor="middle" fill="#cba6f7" font-size="11">⊕</text>
  <text x="295" y="250" text-anchor="middle" fill="#cba6f7" font-size="11">⊕</text>
  <text x="350" y="250" text-anchor="middle" fill="#cba6f7" font-size="11">⊕</text>
  <text x="405" y="250" text-anchor="middle" fill="#cba6f7" font-size="11">⊕</text>

  <text x="490" y="276" fill="#a6e3a1" font-size="12">← K cancels out!</text>
  <text x="490" y="296" fill="#6c7086" font-size="11">Crib drag to recover P1, P2</text>
</svg>

---

### Useful Tools Summary

| Tool | Purpose | Key flags/notes |
|---|---|---|
| `mtp` | Many-time pad interactive solver | Feed hex ciphertexts one per line |
| `xortool` | Key length detection, keystream recovery | `-x` for hex input, `-l` for key length hint |
| `python3` | Manual XOR, crib dragging, frequency analysis | Core scripting for all steps |
| `CyberChef` | Quick XOR in browser | "XOR" operation, key as hex |
| `pwntools` | Service interaction for CTR/RC4 oracle challenges | `xor()` utility function built-in |

**`xortool` flags explained:**
```bash
xortool -x -l 6 ciphertext.bin
# -x : input is hex-encoded
# -l 6 : assume key length of 6 (or omit to auto-detect)
# Output: key candidates and decrypted plaintext attempts
```

```bash
xortool -x -c 20 ciphertext.bin
# -c 20 : most common byte in plaintext is 0x20 (space)
# Useful for ASCII English text
```

---

### Common Mistakes and Pitfalls

- **Assuming the key length from the ciphertext length.** The key might be shorter than the ciphertext and repeat — always test multiple key lengths.
- **Off-by-one errors in crib dragging.** Python slicing is exclusive on the right end; double-check `xored[offset:offset+len(crib)]`.
- **Not accounting for padding.** Some challenges pad plaintexts to equal length; padding bytes (e.g., `\x00` or PKCS7) will corrupt frequency analysis near the end.
- **Misidentifying the cipher.** RC4, ChaCha20, and custom XOR all present similarly in CTF — read the challenge source if provided to confirm the keystream construction.
- **Forgetting that `mtp` works interactively.** The tool updates other plaintext slots as you type — filling in one message progressively reveals all others.

---

**Conclusion:**
XOR keystream reuse is one of the highest-yield CTF cryptography attacks because it reduces strong stream cipher security to the XOR of two plaintexts — which statistical and linguistic analysis can break entirely. The attack requires no knowledge of the key, only two ciphertexts encrypted under the same keystream. Mastery of crib dragging and frequency analysis covers the vast majority of CTF challenges in this category, with `mtp` and `xortool` automating the heavy lifting for multi-ciphertext scenarios.

---

**Related Topics:**
- AES-CTR nonce reuse in depth (chosen-plaintext oracle attacks)
- RC4 statistical biases (Fluhrer-Mantin-Shamir attack, WEP exploitation)
- Vigenère cipher: full Kasiski examination and Friedman test
- Index of Coincidence and entropy-based key length detection
- One-Time Pad: information-theoretic security proof and why reuse destroys it
- Known-plaintext attacks on block ciphers in ECB/CBC modes
- Bit-flipping attacks on stream ciphers (integrity without authentication)
- Padding oracle attacks (PKCS7 on CBC — adjacent topic in symmetric crypto)
- ChaCha20-Poly1305 and why the Poly1305 MAC prevents keystream reuse exploitation
- `pwntools` scripting for cryptographic service interaction