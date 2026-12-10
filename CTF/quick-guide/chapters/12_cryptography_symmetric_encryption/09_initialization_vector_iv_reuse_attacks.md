## Initialization Vector (IV) Reuse Attacks

### Underlying Concept

An initialization vector is a value combined with a key to randomize the output of a cipher so that encrypting the same plaintext twice produces different ciphertexts. Its security role differs by cipher mode, but the universal requirement is uniqueness (and in some modes, unpredictability) per encryption under a given key. When an IV is reused, the randomization guarantee collapses, and the cipher's output becomes analyzable through relationships between ciphertexts rather than through any flaw in the underlying key or algorithm itself.

[Inference] This is a deployment/implementation vulnerability class rather than a cryptographic primitive weakness — the underlying cipher (AES, RC4, ChaCha20, etc.) can be cryptographically sound while the IV-handling logic around it is broken.

### Why IVs Exist

Without an IV, encrypting identical plaintext blocks under the same key always yields identical ciphertext blocks (deterministic encryption), leaking structural information. The IV's job is to make ciphertexts depend on something other than just (key, plaintext), so two encryptions of the same plaintext look unrelated. Different modes use the IV differently, and the failure mode of reuse differs accordingly.

### Mode-by-Mode Breakdown

**Stream ciphers (RC4, ChaCha20, AES-CTR) — keystream reuse**

In stream cipher constructions, $\text{keystream} = f(\text{key}, \text{IV})$, and ciphertext is $C = P \oplus \text{keystream}$. If the same (key, IV) pair is reused for two different plaintexts:

$$C_1 \oplus C_2 = (P_1 \oplus K_s) \oplus (P_2 \oplus K_s) = P_1 \oplus P_2$$

The keystream cancels out entirely. This is the classic "two-time pad" problem. If either plaintext is known, partially known, or has exploitable structure (e.g., English text, file headers, predictable formatting), the other can be recovered through crib-dragging or frequency analysis.

**CBC mode — predictable IV / IV reuse**

In CBC, $C_1 = E_K(P_1 \oplus \text{IV})$. If the IV is reused or predictable, an attacker who can choose or predict plaintext (chosen-plaintext scenario) can test whether a guessed plaintext block matches a previously observed ciphertext block by computing $P_{\text{guess}} \oplus \text{IV}_{\text{known}} \oplus \text{IV}_{\text{new}}$, a technique historically relevant to attacks like BEAST against TLS 1.0, which exploited predictable (not strictly reused, but attacker-predictable) CBC IVs.

**CTR mode — catastrophic counter/nonce reuse**

AES-CTR XORs plaintext with $E_K(\text{nonce} \| \text{counter})$. If the nonce is reused across messages, the keystream block at each counter position is identical across those messages, again collapsing to $C_1 \oplus C_2 = P_1 \oplus P_2$ — functionally identical to the stream cipher case above.

**GCM mode — nonce reuse is catastrophic for authentication, not just confidentiality**

AES-GCM is especially severe under nonce reuse: beyond the keystream-collision plaintext leakage common to CTR, reusing a nonce allows an attacker to recover the authentication subkey $H$ used in GHASH, after which they can forge valid authentication tags for arbitrary ciphertexts. [Inference] This means GCM nonce reuse doesn't just leak plaintext relationships, it can break the integrity guarantee of the entire scheme, allowing forged messages to be accepted as authentic.

### Diagram: IV Reuse Collapse

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 360">
<text x="380" y="30" font-size="18" font-weight="bold" text-anchor="middle" fill="#1a1a1a">IV/Nonce Reuse — Keystream Collapse (svg_diagram)</text>
<rect x="40" y="70" width="140" height="40" fill="#dbeafe" stroke="#1e40af" stroke-width="1.5" rx="4" />
<text x="110" y="95" font-size="13" text-anchor="middle">Key K</text>
<rect x="40" y="130" width="140" height="40" fill="#fef3c7" stroke="#92400e" stroke-width="1.5" rx="4" />
<text x="110" y="155" font-size="13" text-anchor="middle">IV (reused)</text>
<path d="M180 90 L260 90 L260 130" stroke="#374151" stroke-width="1.5" fill="none" marker-end="url(#arrow)" />
<path d="M180 150 L260 150 L260 130" stroke="#374151" stroke-width="1.5" fill="none" marker-end="url(#arrow)" />
<rect x="260" y="100" width="160" height="60" fill="#e5e7eb" stroke="#111827" stroke-width="1.5" rx="4" />
<text x="340" y="135" font-size="13" text-anchor="middle">Keystream Ks</text>
<path d="M420 110 L520 60" stroke="#374151" stroke-width="1.5" fill="none" marker-end="url(#arrow)" />
<path d="M420 150 L520 200" stroke="#374151" stroke-width="1.5" fill="none" marker-end="url(#arrow)" />
<rect x="520" y="30" width="200" height="40" fill="#dcfce7" stroke="#166534" stroke-width="1.5" rx="4" />
<text x="620" y="55" font-size="12" text-anchor="middle">C1 = P1 XOR Ks</text>
<rect x="520" y="180" width="200" height="40" fill="#dcfce7" stroke="#166534" stroke-width="1.5" rx="4" />
<text x="620" y="205" font-size="12" text-anchor="middle">C2 = P2 XOR Ks</text>
<path d="M620 70 L620 180" stroke="#dc2626" stroke-width="2" fill="none" stroke-dasharray="6,4" marker-end="url(#arrowred)" />
<text x="650" y="125" font-size="12" fill="#dc2626" font-weight="bold">XOR</text>
<rect x="280" y="260" width="280" height="50" fill="#fee2e2" stroke="#991b1b" stroke-width="2" rx="6" />
<text x="420" y="290" font-size="14" text-anchor="middle" fill="#991b1b" font-weight="bold">C1 XOR C2 = P1 XOR P2</text>
<path d="M620 220 L420 260" stroke="#dc2626" stroke-width="1.5" fill="none" marker-end="url(#arrowred)" />

<text x="420" y="335" font-size="12" text-anchor="middle" fill="`#374151`">Ks cancels — plaintext relationship exposed</text>

</svg>

### How to Recognize This in a CTF

Look for these signals:

- A challenge providing **two or more ciphertexts** with a note (explicit or implicit) that they share a key, or a service that encrypts multiple messages without visibly changing the IV/nonce parameter.
- Source code where an IV or nonce is **hardcoded**, **initialized to all zeros**, **derived deterministically from non-unique input** (e.g., timestamp truncated to the second, sequential counter reset on each connection), or **never passed at all** to the cipher call.
- AES-CTR or AES-GCM usage where the nonce is short (commonly 8 or 12 bytes) and the challenge provides many ciphertexts — a strong hint toward a birthday-bound nonce collision if nonces are randomly generated rather than reused outright.
- A "encrypt the flag, here's also an oracle to encrypt your own chosen plaintext" setup — this is explicitly built for crib-dragging once you confirm shared keystream.
- File formats where IV is supposed to be prepended to ciphertext (common convention) but is missing, suspiciously short, or identical across multiple provided files.

### Tooling and Practical Approach

For the stream-cipher/CTR collapse case, once you have $C_1 \oplus C_2 = P_1 \oplus P_2$:

1. If one plaintext is fully or partially known (e.g., a standard file header, a known greeting string, predictable JSON keys like `{"flag":`), XOR it against the combined value to recover the corresponding stretch of the other plaintext.
2. Use crib-dragging: slide a guessed substring across the XORed result, check whether the recovered bytes at that offset are printable/sensible, and extend outward from confirmed matches.
3. With three or more ciphertexts under the same keystream ("many-time pad"), apply frequency-analysis-based automated tools rather than manual crib-dragging.

```bash
python3 -c "
ct1 = bytes.fromhex('...')
ct2 = bytes.fromhex('...')
xor = bytes(a ^ b for a, b in zip(ct1, ct2))
print(xor)
"
```

This computes the byte-wise XOR of the two ciphertexts; the result is the XOR of the two plaintexts, which is then attacked via known-plaintext or crib-dragging methods.

For many-time-pad scenarios with several ciphertexts, the tool `xortool` automates key-length detection and frequency-based plaintext recovery:

```bash
xortool -l <keylen> -c ' ' ciphertext_files/
```

`-l` specifies a known or guessed keystream-repeat length (relevant for classical repeating-XOR setups, less directly for true stream-cipher keystream which doesn't repeat, but useful when several captures share the same generated keystream segment); `-c` specifies the most-common expected plaintext character (commonly space, for English text) to assist frequency-based key-byte recovery.

For GCM nonce-reuse forgery, the attack requires recovering the GHASH subkey $H$ from two ciphertext/tag pairs encrypted under the same (key, nonce), then using polynomial algebra over $GF(2^{128})$ to forge new tags. [Unverified] This is implementation-heavy and not something to derive from scratch under time pressure — published proof-of-concept scripts (e.g., from research by Joux on GCM forbidden attacks) are the practical reference, and CTF-specific reimplementations such as `forbidden-attack` exist on GitHub, though I cannot verify the current state or correctness of any specific public repository without checking it directly.

### Worked Example Pattern (Conceptual)

```python
# Two ciphertexts believed to share key+IV under AES-CTR or RC4-like stream cipher
ct1 = bytes.fromhex("...")
ct2 = bytes.fromhex("...")

xor_result = bytes(a ^ b for a, b in zip(ct1, ct2))

# crib-drag: guess a likely substring in plaintext1, e.g. b'flag{'
crib = b'flag{'
for offset in range(len(xor_result) - len(crib)):
    guess = bytes(a ^ b for a, b in zip(xor_result[offset:offset+len(crib)], crib))
    if all(32 <= c < 127 for c in guess):  # printable check
        print(offset, guess)
```

[Inference] This searches every offset for a position where XORing the crib against the combined XOR value produces printable bytes, a strong (though not certain) signal of correct alignment — false positives are possible and should be confirmed by extending the recovered plaintext outward for coherence.

### Key Points

- IV/nonce reuse breaks the independence guarantee that makes a cipher mode secure, regardless of how strong the underlying block/stream cipher is.
- Stream ciphers and CTR mode reduce to a "two-time pad" under reuse: $C_1 \oplus C_2 = P_1 \oplus P_2$.
- GCM nonce reuse additionally compromises authentication integrity, not just confidentiality.
- CBC's vulnerability under predictable (not just reused) IVs is a related but mechanistically distinct issue from straightforward reuse.
- Recognize the bug in source code (hardcoded/zero/deterministic IV) before reaching for cryptanalysis — many CTF instances are solvable by spotting the implementation flaw directly.

**Related Topics**

- RC4 biases and vulnerabilities (related stream-cipher keystream analysis)
- Block cipher mode pitfalls: ECB pattern leakage, CBC padding oracle attacks
- AES-GCM nonce-reuse forbidden attack and GHASH subkey recovery
- Many-time pad and classical repeating-key XOR cryptanalysis
- Known-plaintext and chosen-plaintext attack methodology in symmetric crypto challenges