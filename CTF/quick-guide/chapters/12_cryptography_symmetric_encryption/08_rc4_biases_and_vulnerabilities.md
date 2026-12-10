## RC4 Biases and Vulnerabilities

### Underlying Concept

RC4 is a stream cipher: a Key Scheduling Algorithm (KSA) initializes a 256-byte permutation state $S$ from the key, and a Pseudo-Random Generation Algorithm (PRGA) then emits a keystream byte by byte, which is XORed with plaintext. The cipher's security depends entirely on the keystream being indistinguishable from true randomness. RC4's weakness is that it is not: the internal state-update logic introduces statistically detectable patterns into the keystream, especially in the first few output bytes and under key-reuse conditions.

[Inference] These biases exist because RC4's swap-based permutation update does not fully decorrelate the initial state from the key in the earliest rounds, leaving structural artifacts that a sufficiently large sample of ciphertext can reveal.

### KSA and PRGA Mechanics

The KSA initializes $S[0..255] = 0,1,...,255$, then loops 256 times, mixing in the key bytes:

$$j = (j + S[i] + K[i \bmod \text{keylen}]) \bmod 256$$



$$\text{swap}(S[i], S[j])$$

The PRGA then generates output:

$$i = (i+1) \bmod 256,\quad j = (j+S[i]) \bmod 256$$



$$\text{swap}(S[i], S[j])$$



$$K_{\text{stream}} = S[(S[i]+S[j]) \bmod 256]$$

Each keystream byte is XORed with the plaintext byte at that position to produce ciphertext.

### Known Biases

**Fluhrer-Mantin-Shamir (FMS) bias**: When RC4 is used with a key formed by concatenating a public IV with a secret key (as in WEP), certain "weak IVs" cause the first keystream byte to leak information about the secret key with probability significantly above random chance. Collecting many packets with weak IVs allows statistical recovery of the key.

**Single-byte bias (Mantin-Shamir / digraph bias)**: The second byte of the RC4 keystream is biased toward zero with probability roughly $2/256$ instead of the expected $1/256$. Researchers showed that the keystream output by RC4 is biased in various ways, distinguishing it from a random stream and signaling weaknesses in the cipher. This is a structural property of the KSA/PRGA interaction, not a key-dependent flaw, meaning it applies to RC4 universally, not just to a misused mode.

**Broadcast / multi-session bias attacks**: If the same plaintext (e.g., a cookie or password) is encrypted under many different RC4 keys (as happens naturally in TLS, where a fresh key is negotiated per session but the same secret, like an HTTP cookie, is sent repeatedly), the statistical biases across the keystream accumulate across sessions. Given enough captured ciphertexts of the same plaintext, an attacker can recover the plaintext byte-by-byte using the most-likely keystream value at each position. This class of attacks against RC4 as used in TLS, requiring large numbers of sessions encrypting the same data and weeks of computation to exploit fully, was demonstrated by researchers including AlFardan, Bernstein, Paterson, Poettering, and Schuldt.

**Fluhrer-McGrew biases**: Additional biases in the keystream affecting bytes beyond the second, used to extend statistical plaintext-recovery attacks across more of the stream, not just the start.

### Why RC4 Is Considered Broken

[Unverified] Beyond the mathematically demonstrated biases above, the cumulative practical impact is that RC4 has been formally deprecated in major protocols. RFC 7465 prohibits the use of RC4 cipher suites in TLS, requiring TLS clients and servers to never negotiate RC4 cipher suites when they establish connections, citing that attacks against RC4 in TLS and SSL meet practical feasibility requirements as articulated in the Security Considerations of RFC 7465's source material.

### How to Recognize This in a CTF

A challenge is signaling an RC4 attack path if you see:

- A key-stream-reuse scenario: multiple ciphertexts described as encrypted with "the same key" using RC4, especially if plaintexts are similar or known in part (classic two-time-pad-style setup, but specific to RC4's biases rather than generic XOR keystream reuse).
- A WEP capture file (`.cap`/`.pcap`) handed to you with many packets — this is almost always an IV-collection FMS-style attack, solvable with `aircrack-ng`.
- A service or oracle that repeatedly encrypts the same secret (e.g., a flag or cookie) under fresh RC4 keys each time you connect — this is the TLS-style broadcast attack pattern, requiring you to script many requests and apply the known single-byte/Fluhrer-McGrew bias tables.
- Source code using `ARC4`, `RC4`, or a hand-rolled KSA/PRGA implementation, often as a "custom crypto" challenge where the bug is reusing the key or IV rather than the algorithm itself.

### Tooling and Practical Approach

For WEP-style weak-IV attacks:

```bash
aircrack-ng -b <BSSID> capture.cap
```

`-b` specifies the target access point's MAC address to filter relevant packets; `aircrack-ng` automatically applies FMS and related statistical attacks (notably the Korek attacks, an extension of FMS) across collected IVs once enough weak-IV packets are present.

For a broadcast/keystream-reuse challenge where you control or observe many ciphertexts of the same plaintext under different RC4 keys, the general worked-example pattern is:

1. Collect $N$ ciphertexts $C_1, ..., C_N$, each encrypting the same unknown plaintext byte at a given position, with $N$ in the thousands to tens of thousands for reliable single-byte bias exploitation [Inference] — fewer samples were sufficient in some published demonstrations, but exact thresholds depend on which bias is being exploited and acceptable error rate.
2. For each byte position, compute the most frequent ciphertext byte value across all samples.
3. XOR that most-frequent value against the known bias constant for that keystream position (e.g., the second-byte bias predicts a keystream value of 0 more often than chance) to recover the most likely plaintext byte.
4. Repeat per position to reconstruct the full secret.

[Inference] In a scripted CTF service, this typically means writing a Python loop that reconnects to the oracle thousands of times, collects ciphertext, and performs frequency analysis with `collections.Counter` per byte index — exact script structure depends on the specific challenge's API.

### Diagram: RC4 Bias Exploitation Workflow

```mermaid
flowchart TD
    A["Same plaintext encrypted<br>under many RC4 keys (svg_diagram)"] --> B[Collect N ciphertexts]
    B --> C[Group by byte position]
    C --> D["Frequency analysis per position<br>(most common ciphertext byte)"]
    D --> E["XOR against known<br>keystream bias value"]
    E --> F[Recovered plaintext byte]
    F --> G{All positions done?}
    G -- No --> C
    G -- Yes --> H[Full plaintext recovered]
```

### Worked Example Pattern (Conceptual)

Suppose a CTF service encrypts a fixed flag with RC4 under a freshly random key on every connection, and outputs the ciphertext. [Inference] This setup specifically targets the single-byte bias, since the bias is strongest near the start of the keystream:

```python
from collections import Counter

samples_per_position = [Counter() for _ in range(FLAG_LEN)]

for _ in range(50000):
    ct = get_ciphertext_from_oracle()  # fresh RC4 key each call
    for i, byte in enumerate(ct):
        samples_per_position[i][byte] += 1

# second byte bias: keystream byte 1 is more often 0x00 than random
# so most frequent ciphertext byte at position 1 approximates plaintext[1]
recovered = [c.most_common(1)[0][0] for c in samples_per_position]
```

[Unverified] This is a conceptual skeleton; real challenge oracles vary in connection overhead, rate limiting, and which specific bias dominates at which byte offset, so the working exploit must consult published bias tables (e.g., from the AlFardan et al. work) rather than assuming position 1 is always the most exploitable.

### Key Points

- RC4's vulnerability stems from statistical, not purely key-dependent, weaknesses in its keystream generation.
- FMS attacks exploit weak IVs in IV‖key constructions (classic WEP).
- Single-byte and Fluhrer-McGrew biases exploit keystream non-uniformity directly, relevant when the same plaintext is encrypted under many keys.
- RC4 is formally banned in TLS via RFC 7465; CTF challenges using it are almost always intentionally vulnerable, not realistic deployments.
- The standard CTF exploitation pattern is volume-based: collect many samples, apply frequency analysis, recover plaintext statistically rather than via direct key recovery.

**Related Topics**

- Stream cipher keystream reuse and the two-time pad (XOR cipher) attack pattern
- WEP/WPA traffic analysis and `aircrack-ng` workflow in Traffic Analysis challenges
- Block cipher modes (CBC padding oracle, ECB pattern leakage) as a contrasting symmetric-crypto attack class
- Frequency analysis techniques shared with classical cryptography (substitution ciphers)
- TLS protocol downgrade attacks as a broader category of "deprecated cipher suite" CTF challenges