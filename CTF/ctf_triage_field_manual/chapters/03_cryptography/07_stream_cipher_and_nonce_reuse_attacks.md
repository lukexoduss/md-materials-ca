## Stream Cipher and Nonce Reuse Attacks

### Overview

Stream cipher challenges target keystream-based encryption (RC4, ChaCha20, Salsa20, or block ciphers used in stream modes like CTR/OFB) where the fundamental vulnerability is **keystream reuse** — encrypting two different plaintexts under the same key/nonce pair produces two ciphertexts whose XOR cancels the keystream entirely, reducing the problem to a two-time-pad crib-drag rather than any attack on the cipher itself. Secondary attack surfaces include RC4's specific internal biases and weak/predictable nonce generation.

### File/Artifact Identification

**Key Points**
- Stream cipher ciphertext has no block alignment requirement — length is arbitrary, not a multiple of any block size, which is itself a structural identifier distinguishing it from ECB/CBC.
- The critical identification question isn't "which stream cipher" so much as "is the nonce/IV/keystream position reused across multiple ciphertexts" — this is almost always the actual vulnerability.

**Diagnostic signal table**

| Observation | Implication |
|---|---|
| Ciphertext length arbitrary, no padding artifacts | Stream cipher (RC4, ChaCha/Salsa, or block cipher in CTR/OFB/CFB) |
| Same nonce/IV value visible across multiple captured ciphertexts | Critical: keystream reuse likely, two-time-pad attack applicable |
| Nonce is sequential/predictable (e.g., counter starting at 0 each session) | Predictable nonce: reuse likely across sessions even without explicit confirmation |
| RC4 explicitly identified, especially with short/related keys | RC4-specific biases and related-key attacks may apply |
| Multiple ciphertexts of different lengths encrypted "together" in one blob | May indicate concatenated stream under single keystream: still XOR-cancels |

**Command cheatsheet**
```bash
python3 -c "
data = open('cipher.bin','rb').read()
print('Length:', len(data), '(mod 16 =', len(data)%16, ')')
"
# A non-zero, non-suspicious mod-16 remainder is itself weak evidence against block-mode ECB/CBC
```

### Decision Tree

```mermaid
flowchart TD
    A[Stream cipher ciphertext identified] --> B{Multiple ciphertexts available?}
    B -- No, single ciphertext only --> C{Known plaintext or crib available?}
    C -- Yes --> D[Direct keystream recovery: XOR ciphertext with known plaintext]
    C -- No --> E{Cipher is RC4 specifically?}
    E -- Yes --> F[Check RC4-specific biases: go to RC4 branch]
    E -- No, ChaCha/Salsa/CTR --> G[No known plaintext, no reuse, strong cipher: likely not directly attackable]

    B -- Yes, multiple ciphertexts --> H{Same nonce/IV/key used across them?}
    H -- Yes, confirmed reuse --> I[Two-time-pad attack: go to Nonce Reuse branch]
    H -- Unclear/not stated --> J{Nonces look sequential or short/predictable?}
    J -- Yes --> K[Test reuse hypothesis: XOR ciphertext pairs, check for non-random result]
    J -- No, nonces appear random/unique --> L{Enough ciphertexts under DIFFERENT nonces for statistical attack? RC4 only}
    L -- Yes, RC4 with many samples --> F
    L -- No --> M[Reconsider: nonce reuse not evident, check for other vulnerability]

    K --> N{XOR result is non-random / crib-draggable?}
    N -- Yes --> I
    N -- No --> M
```

### Investigative Question Sequence

1. **Is more than one ciphertext available, potentially under the same key/nonce?** — The single most important branching question; nonce reuse across multiple messages is the dominant CTF stream cipher vulnerability by a wide margin.
2. **Is the nonce/IV explicitly visible and identical across captured ciphertexts?** — Direct confirmation immediately validates the two-time-pad attack path without further guessing.
3. **If nonce isn't explicitly confirmed reused, does it look predictable (sequential counter, timestamp-based, short length)?** — Predictable nonces strongly suggest reuse is likely even without direct proof, especially across separate sessions/connections to the same service.
4. **Is any plaintext (or plaintext fragment/crib) known for at least one ciphertext?** — Enables direct keystream recovery for that position, which can then be reused against any other ciphertext sharing that same nonce/key/position.
5. **Is the specific cipher RC4?** — RC4 carries well-documented internal statistical biases (particularly in early keystream bytes) exploitable given enough samples, distinct from the general nonce-reuse attack applicable to any stream cipher.
6. **Are multiple ciphertexts the same length, suggesting they may be concatenated under one continuous keystream rather than independently generated?** — Common construction where the "reuse" isn't across separate messages but within one long output stream — same underlying attack, different framing.
7. **Does XORing candidate ciphertext pairs produce non-random-looking output?** — Empirical confirmation: XOR of two independently-keystreamed ciphertexts is uniformly random-looking; XOR of two same-keystream ciphertexts reveals `P1 XOR P2`, which has exploitable English-text structure.

### Tool-and-Command Cheatsheet

**Key Points**

*Basic keystream recovery (known plaintext)*
```python
def recover_keystream(ciphertext, known_plaintext):
    return bytes(c ^ p for c, p in zip(ciphertext, known_plaintext))

# Apply recovered keystream to a different ciphertext under the SAME nonce/key
def decrypt_with_keystream(ciphertext, keystream):
    return bytes(c ^ k for c, k in zip(ciphertext, keystream))
```

*Two-time-pad detection and crib dragging*
```python
def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

c1 = open('cipher1.bin', 'rb').read()
c2 = open('cipher2.bin', 'rb').read()
combined = xor_bytes(c1, c2)   # = P1 XOR P2 if same keystream used

# Crib drag common words/phrases across the combined stream
cribs = [b'the ', b' the', b'and ', b' and', b'FLAG{', b' is ']
for crib in cribs:
    for i in range(len(combined) - len(crib)):
        fragment = xor_bytes(combined[i:i+len(crib)], crib)
        if all(32 <= b < 127 for b in fragment):
            print(f'Position {i}, crib {crib}: candidate = {fragment}')
```

*Multi-ciphertext simultaneous solving (more than 2 messages, same keystream)*
```python
# With 3+ ciphertexts under same keystream, statistical approaches improve accuracy:
# for each byte position, guess keystream byte, XOR all ciphertexts at that position,
# score combined result by "looks like plausible text across all messages simultaneously"
def score_position(candidates):
    printable_count = sum(1 for c in candidates if 32 <= c < 127)
    return printable_count

ciphertexts = [c1, c2, c3]  # all same length, same keystream assumed
min_len = min(len(c) for c in ciphertexts)
keystream_guess = bytearray(min_len)
for pos in range(min_len):
    best_score = -1
    best_k = 0
    for k in range(256):
        decoded = [c[pos] ^ k for c in ciphertexts]
        s = score_position(decoded)
        if s > best_score:
            best_score = s
            best_k = k
    keystream_guess[pos] = best_k
```

*RC4-specific biases*
```python
# RC4 keystream generation for comparison/verification
def rc4_ksa(key):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    return S

def rc4_prga(S, length):
    i = j = 0
    keystream = []
    for _ in range(length):
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        keystream.append(S[(S[i] + S[j]) % 256])
    return keystream

# Known bias: second keystream byte is 0x00 with probability ~1/128 (2x expected)
# Exploitable primarily in WEP-style repeated-key-with-varying-IV scenarios with many samples
```

*Automated tooling*
```bash
# CyberChef "XOR Brute Force" and manual crib-drag operations for smaller cases
# cryptopals-style solutions (Set 3, Challenge 19/20) are directly reusable reference implementations
```

### Nonce Reuse (Two-Time-Pad) Deep Dive Branch

```mermaid
flowchart TD
    A[Nonce reuse confirmed or strongly suspected] --> B{How many ciphertexts share the nonce?}
    B -- Exactly 2 --> C[Standard two-time-pad: XOR pair, crib-drag]
    B -- 3 or more --> D[Multi-time-pad: statistical byte-position scoring across all ciphertexts]
    D --> E{Enough samples for reliable per-position scoring? Rule of thumb: 5+ ciphertexts}
    E -- Yes --> F[High-confidence automated recovery viable]
    E -- No, only 3-4 --> G[Partial automated recovery + manual crib-drag to fill gaps]
    C --> H[Manually extend confirmed crib positions outward, letter by letter]
    F --> H
    G --> H
```

### Common Red Herrings, Dead Ends, Misdiagnosis Traps

- **Assuming a strong cipher name (ChaCha20) means the challenge is unsolvable**: the cipher algorithm itself is almost never the target — nonce reuse defeats ChaCha20/Salsa20/AES-CTR identically to any stream construction; don't be deterred by a modern-sounding cipher name if reuse is present.
- **Missing reuse because nonces "look" different but are actually the same after encoding**: nonces displayed in different formats (hex vs base64 vs raw bytes) across different parts of a challenge can obscure that they're identical underlying values — always decode to raw bytes before comparing.
- **Crib-dragging with cribs too specific to only one message**: when solving a two-time-pad, a crib like a specific name only present in one of the two plaintexts will only produce readable output in the region where that plaintext contains it — absence of a match at some position doesn't invalidate the reuse hypothesis, it just means that crib doesn't apply there.
- **Treating RC4 bias attacks as always practical**: classical RC4 statistical biases typically require a very large number of samples (thousands to millions of encryptions under related keys) to be practically exploitable — a CTF challenge providing only a handful of RC4 ciphertexts is far more likely testing straightforward nonce/key reuse than genuine RC4 cryptanalysis.
- **Confusing "same key, different nonce" with "same key AND nonce"**: for nonce-based stream ciphers (ChaCha20, CTR mode), reusing only the key with a properly varying nonce is completely safe — the vulnerability requires both key and nonce to match; verify both, not just the key.
- **Assuming multi-time-pad scoring will fully resolve short messages automatically**: statistical byte-position scoring degrades with few samples and short messages — expect to manually patch gaps via crib-dragging rather than treating automated multi-ciphertext solving as guaranteed complete.
- **Overlooking that partial keystream recovery from one crib can be reused against every other ciphertext under the same nonce**: once even a fragment of keystream is recovered via a known crib in one message, immediately apply it to all other same-nonce ciphertexts at that byte position — this is often the fastest path to extending a partial solve.

### Getting Unstuck Checklist

- Explicitly decode and byte-for-byte compare every nonce/IV value across all provided ciphertexts before concluding reuse is absent — encoding differences can hide an obvious match.
- If two-time-pad XOR output looks non-random but no crib matches, widen the crib list significantly (common short words, likely challenge-specific terms, punctuation patterns like `{`/`}` for flag format) rather than concluding the hypothesis is wrong.
- With 3+ ciphertexts under suspected shared keystream, run the automated per-position scoring approach even if you also plan manual crib-dragging — it often resolves the bulk of the message and leaves only a few ambiguous positions.
- If RC4 is in play and simple nonce-reuse checks come up empty, verify the actual number of samples available — if it's small, the intended attack is very unlikely to be classical RC4 bias exploitation, and reuse or a known-plaintext angle should be reconsidered instead.
- Double check whether "reuse" in this challenge means literal identical nonce values, or a *predictable* nonce (e.g., always starting from zero per new connection) that produces effective reuse across separate service interactions — the exploitation approach is the same, but discovery requires connecting multiple times rather than just inspecting given files.
- If a recovered keystream produces correct plaintext for part of a message but garbage afterward, check for the keystream generator's block/counter boundary (e.g., ChaCha20's internal 64-byte block counter increment) — a keystream recovered from one block position doesn't automatically extend correctly across a block boundary without accounting for counter increments.
- Reuse any successfully recovered keystream bytes as a static crib against every other same-nonce ciphertext immediately, rather than re-deriving from scratch per message — this compounds progress quickly once any single position is solved.

**Related Topics**
- Cryptography — XOR Cipher Analysis
- Cryptography — Block Cipher Mode Weaknesses
- Cryptography — RSA Common Attacks
- Network — PCAP Protocol Reconstruction (capturing multiple ciphertexts from live traffic)
- Web Exploitation — Session/Cookie Manipulation