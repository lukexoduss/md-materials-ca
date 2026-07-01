## AES Modes — ECB, CBC, CTR, GCM, CFB, OFB

### Underlying Concept: Why Block Cipher Modes Exist

AES itself is a block cipher: a deterministic, keyed permutation that operates on fixed-size 128-bit (16-byte) blocks. Given the same key and the same 16-byte input block, AES always produces the same 16-byte output block. This determinism is a property of the cipher primitive, not a flaw — but it becomes a problem the moment you need to encrypt data longer than 16 bytes, or data that doesn't divide evenly into 16-byte chunks.

A "mode of operation" is the algorithm that decides how to chain multiple block encryptions together to handle arbitrary-length plaintext, and how to inject randomness so that encrypting the same plaintext twice doesn't produce the same ciphertext twice. Modes are where most real-world AES vulnerabilities live — the AES algorithm itself is essentially unbroken, but mode misuse is rampant in CTF challenges (and in real software).

This is the most commonly exploited category in CTF "Crypto" categories because mode flaws are conceptually simple to exploit once recognized, but easy for challenge authors to introduce accidentally or deliberately.

### Key Points

- AES is a 128-bit block cipher (key sizes 128/192/256 bits); modes determine how blocks relate to each other across a longer message.
- Modes fall into two families: block-chaining modes (ECB, CBC) that feed ciphertext/plaintext back into the next block, and stream-cipher-style modes (CTR, CFB, OFB) that turn AES into a keystream generator XORed with plaintext.
- GCM is an authenticated mode built on CTR, adding integrity/authenticity via a MAC (GMAC) — its weaknesses are mostly about nonce reuse, not the underlying cipher.
- The single most important CTF instinct: **if you see a long ciphertext that's a multiple of 16 bytes, immediately suspect a block cipher and start asking "which mode, and how is it misused?"**

---

### ECB — Electronic Codebook

#### Underlying Concept

ECB is the "naive" mode: split plaintext into 16-byte blocks, encrypt each block independently with the same key, concatenate the results.

$$C_i = E_K(P_i)$$

There is no chaining, no IV, no randomness between blocks. Identical plaintext blocks always produce identical ciphertext blocks under the same key.

#### What the Challenge Looks Like / How to Recognize It

- Ciphertext (often base64 or hex) where you notice **repeated 16-byte (or repeated base64/hex-encoded) chunks**.
- A classic visual giveaway: encrypting an image in ECB mode preserves large patterns of uniform color (the "ECB penguin" effect) — if a challenge gives you an encrypted image and the output still shows shapes, it's ECB.
- An oracle that lets you submit your own plaintext (often a "profile" or "name" field) and returns ciphertext — this is a byte-at-a-time ECB decryption setup.

#### Why It's Exploitable

Because each block is encrypted independently of the others, an attacker who controls part of the plaintext can align a target byte at the end of a known block, observe the resulting ciphertext block, then brute-force that one byte by trying all 256 possibilities and comparing ciphertext blocks. This is the **ECB byte-at-a-time decryption attack** (this is the core idea behind the cryptopals "Byte-at-a-time ECB decryption" challenges).

#### Worked Example Pattern

1. Confirm ECB by submitting two identical 16-byte blocks of input and checking for two identical 16-byte ciphertext blocks.
2. Determine block size by submitting increasing amounts of padding until ciphertext length jumps (jump size = block size, almost always 16).
3. Craft input so the unknown secret byte sits as the last byte of a block: `AAAAAAAAAAAAAAA` + (15 - known_bytes) padding.
4. Brute-force that position: try `AAAA...` + guess_byte for all 256 values, find which matches the oracle's real ciphertext block for that position.
5. Slide the window forward one byte at a time, recovering the secret one byte per block-alignment.

```mermaid
flowchart LR
    P1["Plaintext Block 1"] --> E1["AES_Encrypt(K)"] --> C1["Ciphertext Block 1"]
    P2["Plaintext Block 2 (identical to P1)"] --> E2["AES_Encrypt(K)"] --> C2["Ciphertext Block 2 (identical to C1)"]
```

#### Common Tools

`openssl enc -aes-128-ecb`, Python `pycryptodome` (`Crypto.Cipher.AES`, `MODE_ECB`), CyberChef ("AES Decrypt" recipe) for quick visual inspection, custom Python scripts for the byte-at-a-time attack.

---

### CBC — Cipher Block Chaining

#### Underlying Concept

CBC XORs each plaintext block with the previous ciphertext block before encrypting, using a random Initialization Vector (IV) for the first block:

$$C_i = E_K(P_i \oplus C_{i-1}), \quad C_0 = IV$$

Decryption reverses this:

$$P_i = D_K(C_i) \oplus C_{i-1}$$

This chaining means identical plaintext blocks produce different ciphertext (assuming different prior blocks/IV), fixing ECB's pattern leakage. But it introduces new failure modes.

#### What the Challenge Looks Like / How to Recognize It

- An IV is transmitted alongside the ciphertext (often prepended as the first 16 bytes).
- A web app or service that decrypts a cookie/token and reveals whether **padding was valid or invalid** (distinct error messages, different response times, or different HTTP status codes) — this is the signature of a **padding oracle** setup.
- A challenge where you can flip bits in the IV or ciphertext and observe predictable changes in the decrypted plaintext — **bit-flipping attack** setup, common when CBC is used without authentication (no MAC/HMAC).

#### Why It's Exploitable

**Bit-flipping**: Because decryption XORs the previous ciphertext block into the current plaintext block, flipping a bit in ciphertext block $C_{i-1}$ flips the corresponding bit in decrypted plaintext block $P_i$ (while corrupting $P_{i-1}$ into garbage). If you know the plaintext structure (e.g., `role=user`), you can XOR in the difference to turn it into `role=admin` without knowing the key.

**Padding oracle**: PKCS#7 padding means the last bytes of plaintext indicate how many padding bytes were added (e.g., `...05 05 05 05 05` = 5 bytes padding). If a server tells you (directly or via timing/error differences) whether decrypted padding is valid, you can decrypt the entire ciphertext byte-by-byte without the key, one block at a time, by manipulating the previous ciphertext block and observing padding validity (this is the **Padding Oracle Attack**, e.g. as automated by `padbuster` or `PadBuster`-style tools).

#### Worked Example Pattern (Padding Oracle, conceptual)

1. Attacker has ciphertext $C_{i-1}, C_i$ and an oracle that says "padding valid/invalid" for any ciphertext they submit.
2. Attacker modifies the last byte of $C_{i-1}$, trying all 256 values, looking for the one that produces valid padding (`...01`) when $C_i$ is decrypted.
3. Once found, the attacker can compute the actual intermediate decryption value for that byte, then derive the real plaintext byte via XOR with the original ciphertext byte.
4. Repeat moving backward through the block, then through all blocks, to recover full plaintext — no key required.

```mermaid
flowchart TD
    IV["IV"] -->|XOR| P1block["Plaintext Block 1"]
    C1["Ciphertext Block 1"] -->|XOR| P2block["Plaintext Block 2"]
    C2["Ciphertext Block 2"] -->|XOR| P3block["Plaintext Block 3"]
    P1block --> E1["AES_Encrypt"] --> C1
    P2block --> E2["AES_Encrypt"] --> C2
    P3block --> E3["AES_Encrypt"] --> C3["Ciphertext Block 3"]
```

#### Common Tools

`padbuster`, custom Python scripts (`pycryptodome`), Burp Suite (for web-based padding oracles via the "Padding Oracle" or custom extensions), CyberChef.

[Inference] Whether a given CTF padding oracle is exploitable via timing alone (no explicit error message) depends on implementation details of the target service and cannot be assumed without testing.

---

### CTR — Counter Mode

#### Underlying Concept

CTR turns AES into a stream cipher. Instead of encrypting plaintext directly, AES encrypts a counter value (nonce concatenated with an incrementing counter), and the result is XORed with plaintext:

$$C_i = P_i \oplus E_K(\text{nonce} \,\|\, i)$$

There's no chaining dependency between blocks — each keystream block is computed independently from the nonce+counter, enabling parallelization and random access.

#### What the Challenge Looks Like / How to Recognize It

- Ciphertext length exactly matches plaintext length (no padding artifacts, unlike CBC/ECB which pad to block boundaries).
- Two ciphertexts of different messages encrypted under what looks like the **same key and same nonce/IV** — this is the single biggest CTR red flag.
- A challenge providing two or more ciphertexts and hinting "encrypted with the same key" — classic **nonce reuse / keystream reuse** setup.

#### Why It's Exploitable

If the same key and nonce (hence the same counter sequence) are reused for two different plaintexts $P_1, P_2$:

$$C_1 \oplus C_2 = (P_1 \oplus KS) \oplus (P_2 \oplus KS) = P_1 \oplus P_2$$

The keystream $KS$ cancels out entirely. The attacker recovers $P_1 \oplus P_2$ directly without ever knowing the key. From there, if either plaintext is partially known or guessable (common English text, known headers/magic bytes, structured data), **crib-dragging** can recover both plaintexts — sliding a guessed word across the XOR result and checking if it produces plausible text in the other stream.

This is structurally identical to the classic "two-time pad" attack against stream ciphers (same root cause as reused OTP keys).

#### Worked Example Pattern

1. Confirm two ciphertexts share length characteristics consistent with same key/nonce reuse.
2. XOR the two ciphertexts together to get $P_1 \oplus P_2$.
3. Guess a likely substring in one plaintext (e.g., `"flag{"`, `"THE "`, `" the "`), XOR it against the combined result at each position to test for plausible output in the other stream.
4. Iteratively extend recovered fragments using context (grammar, expected format) until both plaintexts are reconstructed.

```mermaid
flowchart LR
    Nonce["Nonce + Counter (svg_diagram)"] --> E["AES_Encrypt(K)"] --> KS["Keystream Block"]
    KS -->|XOR| P["Plaintext Block"] --> C["Ciphertext Block"]
```

#### Common Tools

Python (`pycryptodome` `MODE_CTR`), custom XOR/crib-dragging scripts, CyberChef ("XOR" + "XOR Brute Force" recipes).

---

### CFB — Cipher Feedback

#### Underlying Concept

CFB also turns AES into a self-synchronizing stream cipher, but instead of an independent counter, it feeds the **previous ciphertext block** through AES encryption to generate the keystream:

$$C_i = P_i \oplus E_K(C_{i-1}), \quad C_0 = IV$$

Note: even during "decryption," AES is run in **encrypt** mode internally — there's no AES decryption operation in CFB/OFB/CTR, only encryption, since these are stream-cipher constructions.

#### What the Challenge Looks Like / How to Recognize It

- Similar surface appearance to CBC (IV present, chained dependency on previous ciphertext) but ciphertext length matches plaintext length exactly (no padding), distinguishing it from CBC.
- Bit-flipping in ciphertext affects the corresponding plaintext bits directly in the next block's recovery (similar exploitability pattern to CTR/OFB malleability) while also corrupting one subsequent block (self-synchronizing property).

#### Why It's Exploitable

Like CTR, CFB is a stream-XOR construction, so it inherits XOR malleability: flipping a bit in $C_{i-1}$ flips the same bit position in $P_i$ predictably. It's also vulnerable to keystream reuse if the same key/IV pair is reused, by the same XOR-cancellation logic as CTR.

#### Common Tools

Same toolchain as CBC/CTR analysis — `pycryptodome` `MODE_CFB`, CyberChef.

---

### OFB — Output Feedback

#### Underlying Concept

OFB generates the keystream by repeatedly encrypting the **previous keystream output** (not the ciphertext), starting from the IV:

$$O_i = E_K(O_{i-1}), \quad O_0 = IV, \quad C_i = P_i \oplus O_i$$

This decouples the keystream entirely from the ciphertext, making it a pure stream cipher generator independent of plaintext/ciphertext content.

#### What the Challenge Looks Like / How to Recognize It

- Functionally similar surface profile to CTR (length-preserving, XOR-based) but the keystream generation chain depends on IV only, not a counter — distinguishing this typically requires source code access or explicit labeling in the challenge.
- Reused IV across multiple messages under the same key is the primary exploitable condition, identical in consequence to CTR/CFB nonce reuse.

#### Why It's Exploitable

Same two-time-pad logic as CTR: IV/key reuse produces an identical keystream across messages, allowing $C_1 \oplus C_2 = P_1 \oplus P_2$ and subsequent crib-dragging.

#### Common Tools

`pycryptodome` `MODE_OFB`, custom XOR scripts.

---

### GCM — Galois/Counter Mode

#### Underlying Concept

GCM combines CTR-mode encryption with a Galois-field-based MAC (GMAC) to provide **authenticated encryption with associated data (AEAD)**: confidentiality plus integrity/authenticity in one construction.

Encryption is standard CTR-mode XOR. Authentication is computed via polynomial evaluation over $GF(2^{128})$ using a hash subkey $H = E_K(0^{128})$, combining ciphertext blocks and associated data into an authentication tag.

#### What the Challenge Looks Like / How to Recognize It

- Output includes a ciphertext **plus a separate authentication tag** (commonly 16 bytes, often appended or transmitted alongside).
- A nonce (commonly 12 bytes / 96 bits) is provided or transmitted with the ciphertext.
- A service that encrypts multiple messages and you notice (or can prove via source/leak) **the same nonce reused under the same key** — this is the canonical GCM-breaking scenario.
- Library misuse patterns: a static/hardcoded nonce, a nonce counter that resets, or a nonce derived from a low-entropy source (timestamp, sequential ID).

#### Why It's Exploitable

GCM nonce reuse is catastrophic, more so than CTR's plaintext-recovery-only weakness, because the GHASH authentication relies on the same keystream block to mask the authentication tag. Reusing a nonce leaks the XOR of plaintexts (as in CTR) **and** can allow recovery of the authentication subkey $H$, from which an attacker can forge valid authentication tags for arbitrary ciphertext — a complete authentication bypass. This is sometimes called the "**forbidden attack**" against GCM. [Inference] The full algebraic recovery of $H$ from two nonce-reused captures is a well-documented technique in cryptographic literature; whether a specific CTF challenge's implementation is vulnerable in exactly this way depends on its exact parameters and should be confirmed against the challenge's actual code/behavior rather than assumed.

#### Worked Example Pattern (conceptual, nonce reuse)

1. Identify two ciphertext+tag pairs encrypted under the same key and same nonce.
2. XOR ciphertexts to recover $P_1 \oplus P_2$ (identical mechanism to CTR reuse), apply crib-dragging if plaintext is partially guessable.
3. For full GHASH key recovery (more advanced), set up the polynomial equations relating the two authentication tags, ciphertexts, and associated data over $GF(2^{128})$, and solve for $H$ — typically done with existing public tooling rather than from scratch in a live CTF.

```mermaid
flowchart TD
    Nonce["Nonce (svg_diagram)"] --> CTRcore["CTR-mode Encryption"]
    Plaintext --> CTRcore --> Ciphertext
    Ciphertext --> GHASH["GHASH (GF(2^128) polynomial)"]
    AAD["Associated Data"] --> GHASH
    GHASH --> Tag["Authentication Tag"]
```

#### Common Tools

`pycryptodome` (`MODE_GCM`), public "GCM nonce reuse" exploitation scripts (commonly found referenced in CTF writeups; [Unverified] specific script repositories vary by year and should be located fresh per-competition rather than assumed to still exist/work), Sage or Python for the $GF(2^{128})$ polynomial algebra if full key recovery is required.

---

### Mode Comparison Summary

| Mode | Parallelizable | Needs Padding | Error Propagation | Primary CTF Weakness |
|---|---|---|---|---|
| ECB | Yes | Yes | Single block | Pattern leakage, byte-at-a-time decryption |
| CBC | Decrypt only | Yes | 2 blocks | Padding oracle, bit-flipping |
| CTR | Yes | No | None (bit-level) | Nonce/keystream reuse |
| CFB | Decrypt only | No | 2 blocks | Bit-flipping, keystream reuse |
| OFB | No | No | None (bit-level) | IV/keystream reuse |
| GCM | Yes | No | None (auth fails) | Nonce reuse → tag forgery ("forbidden attack") |

[Inference] This table reflects standard cryptographic theory as documented in NIST SP 800-38A/D; specific challenge implementations may deviate from textbook behavior, so always verify against the actual ciphertext/code provided rather than assuming textbook properties apply unmodified.

### General CTF Recognition Workflow for "Unknown AES Mode"

```mermaid
flowchart TD
    A["Ciphertext given (svg_diagram)"] --> B{"Length is multiple of 16?"}
    B -->|Yes| C{"Repeated 16-byte blocks?"}
    B -->|No| D["Likely CTR / CFB / OFB / GCM (stream-style)"]
    C -->|Yes| E["Suspect ECB"]
    C -->|No| F{"IV present + padding errors observable?"}
    F -->|Yes| G["Suspect CBC + Padding Oracle"]
    F -->|No| H["Suspect CBC, check for bit-flipping or static IV"]
    D --> I{"Auth tag present?"}
    I -->|Yes| J["GCM — check nonce reuse"]
    I -->|No| K["CTR/CFB/OFB — check nonce/IV reuse across messages"]
```

**Example**: Given a base64 ciphertext `U2FsdGVkX1+...` with no obvious tag, length not a multiple of 16, and a hint mentioning "we reused our IV for efficiency" — this strongly signals CTR (or CFB/OFB) with nonce reuse, pointing directly at the crib-dragging / XOR-cancellation attack rather than any key-recovery approach.

### Conclusion

AES mode vulnerabilities are almost never about breaking AES itself — they're about the surrounding construction failing to provide the properties (randomization, chaining, authentication) the mode is supposed to guarantee. The CTF skill being tested is pattern recognition: ciphertext shape, presence/absence of padding, presence/absence of an auth tag, and reuse of IV/nonce/key material across multiple ciphertexts. Build the habit of asking "what does this mode promise, and what evidence suggests that promise was broken here?" before reaching for tools.

**Related Topics**
- Padding Oracle Attacks (deep dive, automation with PadBuster, manual scripting)
- Stream Cipher Two-Time Pad / XOR Crib-Dragging (generalizes beyond AES-CTR to RC4, OTP, raw XOR ciphers)
- GCM Forbidden Attack / Nonce Reuse Key Recovery (algebraic detail)
- ECB Byte-at-a-Time Decryption (full cryptopals-style walkthrough)
- Hash-based MACs vs AEAD (HMAC-then-encrypt vs GCM's integrated authentication)
- Block Cipher Key Schedule and AES Internals (SubBytes, ShiftRows, MixColumns, AddRoundKey)
- Initialization Vector / Nonce Management Best Practices and Common Misuse Patterns