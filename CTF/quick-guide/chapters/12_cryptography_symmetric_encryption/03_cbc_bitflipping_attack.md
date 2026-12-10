## CBC Bit-Flipping Attack

### Underlying Concept: Malleability Without Authentication

CBC decryption is defined as:

$$P_i = D_K(C_i) \oplus C_{i-1}$$

The critical structural fact this exposes: the previous **ciphertext** block is XORed into the current **plaintext** block during decryption — not encrypted, not hashed, just XORed in directly. XOR is a linear, bit-preserving operation: flipping bit $n$ in $C_{i-1}$ flips bit $n$ in the recovered $P_i$, deterministically and exactly, with no avalanche effect protecting against it.

This is the general cryptographic property called **malleability**: a scheme is malleable if an attacker can transform a ciphertext into a different ciphertext that decrypts to a *related, predictable* plaintext, without knowing the key or the original plaintext. CBC-without-authentication is malleable specifically because decryption mixes ciphertext directly into plaintext via XOR, and CBC alone provides **confidentiality only** — it makes no integrity or authenticity guarantee, so nothing detects or prevents this tampering unless the application layer adds its own MAC/signature.

This is distinct from the CBC padding oracle (a separate, also-XOR-rooted attack) — bit-flipping doesn't need any padding-validity feedback at all; it only needs the attacker to know (or guess) something about the plaintext's structure and to be able to submit a modified ciphertext for decryption/use.

### What the Challenge Looks Like / How to Recognize It

- A web app or service that issues an **encrypted cookie, token, or session blob** which, once decrypted server-side, is parsed as structured data — commonly `role=user;` or `isAdmin=false` or a serialized object/JSON-like string.
- No HMAC, signature, or other integrity check is applied to the ciphertext (or one exists but is checked *after* the vulnerable parsing logic, or is checkable/bypassable separately) — encrypt-then-no-MAC is the defining precondition.
- The challenge gives you a legitimate ciphertext (e.g., your own logged-in session cookie) and the goal is privilege escalation, content forgery, or smuggling a specific string into the decrypted plaintext, without ever needing the key.
- IV is visible/known (often prepended to ciphertext, or in a separate cookie/header) — needed if you're targeting the **first** plaintext block, since flipping that block requires modifying the IV rather than a ciphertext block.

### Why It Works at a Low Level

Decryption of block $i$ in CBC is $P_i = D_K(C_i) \oplus C_{i-1}$. The attacker doesn't touch $C_i$ at all — they modify $C_{i-1}$ (the *preceding* ciphertext block, or the IV if targeting block 1). Whatever XOR delta $\Delta$ the attacker adds to $C_{i-1}$ propagates straight through into $P_i$:

$$P_i' = D_K(C_i) \oplus (C_{i-1} \oplus \Delta) = P_i \oplus \Delta$$

So if the attacker knows the original plaintext $P_i$ (or a known/guessable substring at a known byte offset within it) and wants it to decrypt to a chosen value $P_i^{target}$, they compute:

$$\Delta = P_i \oplus P_i^{target}$$

and apply $C_{i-1}' = C_{i-1} \oplus \Delta$.

The unavoidable side effect: $D_K(C_{i-1})$ (block $i-1$'s own decryption) is now XORed with a *modified* $C_{i-2}$ relationship is unaffected, but block $i-1$ itself decrypts to **garbage**, because $P_{i-1} = D_K(C_{i-1}') \oplus C_{i-2}$ — and $D_K(C_{i-1}')$ is a completely different AES decryption output than $D_K(C_{i-1})$ (changing even one input bit to a block cipher's decryption function produces an essentially unpredictable, unrelated output block — this is exactly the avalanche effect AES provides *within* a block). So bit-flipping always sacrifices the integrity of one entire block (the one immediately preceding your target) in exchange for fully controlling the next block.

```mermaid
flowchart TD
    Cprev["Ciphertext Block i-1 (svg_diagram)"] -->|XOR delta injected here| Cmod["Modified C(i-1)"]
    Cmod -->|XOR with D_K(C_i)| Ptarget["Plaintext Block i becomes attacker-chosen"]
    Cmod -->|also used to decrypt itself| Pgarbage["Plaintext Block i-1 becomes garbage"]
    Ci["Ciphertext Block i (unmodified)"] --> DK["D_K(C_i)"] --> Ptarget
```

### Worked Example Pattern

**Scenario**: An application encrypts the cookie `userid=1234;role=user;` with AES-CBC and sends it base64-encoded. The attacker has their own valid ciphertext for this string and wants `role=user;` to become `role=admin`.

1. **Recover/confirm block layout.** With a 16-byte block size, lay out the known plaintext into blocks:
   ```
   Block 1: "userid=1234;role"
   Block 2: "=user;          "  (padded)
   ```
   (Exact alignment depends on the real string and padding scheme — the attacker typically needs to control or predict the plaintext layout, e.g., by registering a username of a controlled, known length to push the target field to a convenient block boundary, an idea structurally similar to the "prefix-controlled" assumption used in ECB/CBC oracle attacks generally.)

2. **Identify target bytes.** Suppose `role=user;` falls entirely within Block 2 at known offsets.

3. **Compute the XOR delta** between the current plaintext bytes and the desired plaintext bytes at those offsets:
   ```python
   original = b"=user;          "
   target   = b"=admin;         "
   delta = bytes(a ^ b for a, b in zip(original, target))
   ```
   `zip` pairs corresponding bytes positionally; XOR-ing each pair gives the per-byte delta needed. Lengths must match exactly — CBC bit-flipping cannot change plaintext *length*, only content, since block boundaries are fixed.

4. **Apply delta to the preceding ciphertext block** (Block 1, or the IV if Block 2 were actually Block 1):
   ```python
   modified_block1 = bytes(c ^ d for c, d in zip(ciphertext_block1, delta))
   tampered_ciphertext = modified_block1 + ciphertext_block2 + ciphertext_block3  # etc.
   ```

5. **Submit the tampered ciphertext** back to the server (e.g., as the new cookie value). The server decrypts it; Block 2 now reads `role=admin...`; Block 1 decrypts to garbage (corrupting `userid=1234;` into nonsense) — which is why this attack works best when the corrupted block contains data the application doesn't validate strictly, or when the attacker can choose plaintext to push the corruption into an ignorable field (e.g., a comment field, or padding).

6. If the **target field is in the very first block**, the attacker instead flips bits in the **IV** itself (since $P_1 = D_K(C_1) \oplus IV$), which has the advantage of not corrupting any other plaintext block at all — IV corruption has no "collateral damage" block, making first-block targets the easiest case.

### Practical Considerations for CTF Solving

- **Block alignment control**: many real challenges let you influence plaintext layout (e.g., a "username" or "comment" field that gets concatenated into the larger structure before encryption) specifically so you can push the field you want to forge onto a clean block boundary, and push collateral damage into a block you don't care about.
- **Padding interaction**: if your bit-flip lands in or near the final block, you risk also corrupting the PKCS#7 padding bytes, which can cause decryption to fail outright (padding error) rather than silently succeed with garbage — plan target placement to avoid the last block unless that's specifically what's being tested.
- **No length changes**: bit-flipping only swaps byte *values* within existing blocks; it cannot insert or remove bytes. If the target string is longer than the original (`user` → `administrator`), bit-flipping alone is insufficient — you'd need the original field to already be padded/long enough, or combine with other techniques.
- **Detecting the vulnerability remotely**: submit ciphertext with a single bit/byte flipped in an early block and observe whether the *only* visible failure is in the immediately-following block's content (consistent with no-MAC CBC) versus the request being rejected outright (suggesting integrity protection is present and must be bypassed by other means first).

### Common Tools

Python (`pycryptodome` for `AES.new(key, AES.MODE_CBC, iv)`-style local testing if you have an oracle to validate against, but typically no key needed for the attack itself — only byte-level XOR scripting), Burp Suite (Repeater for resubmitting tampered cookies/tokens, Decoder for base64/hex round-tripping), CyberChef (XOR recipes, base64 encode/decode chaining for quick manual iteration).

### Conclusion

CBC bit-flipping is the cleanest demonstration that **encryption is not authentication**: confidentiality (you can't read the plaintext without the key) and integrity (you can't undetectably modify the plaintext without the key) are separate cryptographic properties, and CBC alone only provides the former. The attack requires no key recovery and no oracle feedback — only knowledge of plaintext structure and the ability to resubmit modified ciphertext. The CTF-relevant takeaway pattern: **any encrypt-only (no-MAC) CBC usage where you can both observe a ciphertext for known/guessable plaintext and resubmit modified ciphertext for decryption is a bit-flipping candidate**, and the practical exploit is almost always "XOR the desired change into the previous block (or IV, for block 1), accept collateral corruption one block earlier."

**Related Topics**
- CBC Padding Oracle Attack (related XOR-malleability exploit, but driven by padding-validity feedback rather than known-plaintext bit-flipping)
- Encrypt-then-MAC vs MAC-then-Encrypt vs Encrypt-and-MAC (the architectural fix for CBC malleability, and why ordering matters)
- AES-GCM / Authenticated Encryption (AEAD modes that prevent bit-flipping entirely via built-in integrity tags)
- JWT `alg=none` and Signature-Stripping Attacks (a different token-forgery class, useful for contrast against ciphertext-malleability attacks)
- Known-Plaintext and Chosen-Plaintext Attack Models (formal framing for what knowledge level enables CBC bit-flipping)
- Web Session/Cookie Forgery Techniques, General (broader category bit-flipping fits within for web exploitation challenges)