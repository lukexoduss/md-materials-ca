## Block Cipher Mode Weaknesses

### Overview

Block cipher mode challenges target the *mode of operation* (ECB, CBC, CTR, GCM) rather than the underlying cipher (AES itself is treated as unbreakable) — exploiting how a mode combines blocks to leak structure, permit bit-flipping, enable padding oracles, or catastrophically fail under nonce/IV reuse. The core skill is recognizing which mode is in play from ciphertext structure and behavior, then applying the mode-specific attack rather than attempting any direct cryptanalysis of AES.

### File/Artifact Identification

**Key Points**
- Mode identification is almost entirely behavioral/structural — inspect ciphertext for repeated blocks, check for an IV/nonce alongside the ciphertext, and observe server error behavior when malformed ciphertext is submitted.
- Block size is nearly always 16 bytes (AES) in CTF contexts; ciphertext length should be a multiple of 16 for block modes (ECB/CBC), but not necessarily for stream-like modes (CTR/GCM/CFB/OFB).

**Structural signal table**

| Observation | Likely Mode |
|---|---|
| Ciphertext has repeated identical 16-byte blocks for repeated plaintext | ECB |
| Ciphertext length = multiple of 16, no repeated blocks, IV present | CBC |
| Server reveals distinct "padding error" vs "other error" on malformed ciphertext | CBC with padding oracle |
| Ciphertext length arbitrary (not multiple of 16), nonce/counter visible | CTR or CFB/OFB (stream-like) |
| Ciphertext includes extra 16-byte tag appended, nonce present | GCM (authenticated) |
| Same nonce/IV reused across multiple messages | Catastrophic for CTR/GCM/stream modes: two-time-pad style attack |

**Command cheatsheet**
```bash
python3 -c "
data = open('cipher.bin','rb').read()
blocks = [data[i:i+16] for i in range(0, len(data), 16)]
print('Total blocks:', len(blocks))
print('Unique blocks:', len(set(blocks)))
print('Repeats present:', len(blocks) != len(set(blocks)))
"
xxd cipher.bin | head -20
```

### Decision Tree

```mermaid
flowchart TD
    A[Block cipher ciphertext + context provided] --> B{Repeated identical ciphertext blocks present?}
    B -- Yes --> C[ECB confirmed: go to ECB branch]
    B -- No --> D{IV provided/visible, length is multiple of 16?}

    D -- Yes --> E{Server distinguishes padding errors from other errors on decrypt?}
    E -- Yes --> F[CBC padding oracle: go to Padding Oracle branch]
    E -- No/unknown --> G{Can you modify ciphertext and observe decrypted plaintext changes?}
    G -- Yes --> H[CBC bit-flipping attack]
    G -- No, no oracle at all --> I[CBC without oracle: likely not the intended attack, re-examine]

    D -- No, arbitrary length --> J{Nonce/counter value visible or reused across messages?}
    J -- Yes, reused nonce --> K[CTR/stream nonce reuse: two-ciphertext XOR attack]
    J -- No reuse detected --> L{GCM tag present - extra 16 bytes appended?}

    L -- Yes --> M{Nonce reused across multiple GCM messages?}
    M -- Yes --> N[GCM forbidden attack: full authentication key recovery]
    M -- No --> O[GCM with unique nonces: not attackable via mode weakness, reconsider]
    L -- No --> P[Plain CTR/OFB, no reuse detected: check for other weaknesses - predictable counter, weak key]
```

### Investigative Question Sequence

1. **Are there repeated identical ciphertext blocks?** — The single fastest, most decisive ECB fingerprint; if present, this is almost certainly the intended vulnerability.
2. **Is an IV explicitly provided or transmitted alongside the ciphertext?** — CBC, CFB, and OFB all require an IV; its presence (and whether it's attacker-controllable) shapes which attacks are viable.
3. **Does the decryption oracle (server/service) behave differently for valid-padding vs invalid-padding ciphertext?** — This distinction (even via subtly different error messages or timing) is the entire basis of the CBC padding oracle attack.
4. **Can you submit modified ciphertext and observe the resulting plaintext or its effects?** — Determines whether a bit-flipping attack is viable, independent of any padding oracle.
5. **Is the same nonce/IV/counter value reused across multiple encrypted messages?** — Catastrophic for CTR, OFB, CFB, and GCM alike; this single question often immediately identifies the intended vulnerability when present.
6. **For GCM specifically: is authentication verified separately from decryption, and can tag/ciphertext be manipulated independently?** — GCM's security depends entirely on nonce uniqueness; reuse enables full forgery capability, not just plaintext recovery.
7. **Is the block cipher mode even explicitly stated, or must it be inferred purely from ciphertext structure and service behavior?** — Many challenges deliberately omit mode information, making structural/behavioral fingerprinting the actual first task.

### Tool-and-Command Cheatsheet

**Key Points**

*ECB detection and exploitation*
```bash
python3 -c "
data = open('cipher.bin','rb').read()
blocks = [data[i:i+16] for i in range(0, len(data), 16)]
print('ECB likely' if len(blocks) != len(set(blocks)) else 'No repeats, ECB unlikely')
"
```

```python
# ECB byte-at-a-time decryption (oracle: encrypt(attacker_prefix + secret))
def ecb_byte_at_a_time(encrypt_oracle, block_size=16):
    known = b''
    secret_len = len(encrypt_oracle(b''))
    for i in range(secret_len):
        pad_len = block_size - 1 - (i % block_size)
        padding = b'A' * pad_len
        target_block_index = i // block_size
        target = encrypt_oracle(padding)[target_block_index*block_size:(target_block_index+1)*block_size]
        for byte_guess in range(256):
            trial = padding + known + bytes([byte_guess])
            trial_block = encrypt_oracle(trial)[target_block_index*block_size:(target_block_index+1)*block_size]
            if trial_block == target:
                known += bytes([byte_guess])
                break
    return known
```

*CBC bit-flipping*
```python
# Flip bits in ciphertext block N-1 to control plaintext block N after decryption
def cbc_bitflip(ciphertext, block_index, known_plaintext_at_pos, desired_plaintext):
    ciphertext = bytearray(ciphertext)
    target_block_start = (block_index - 1) * 16
    for i in range(len(desired_plaintext)):
        ciphertext[target_block_start + i] ^= known_plaintext_at_pos[i] ^ desired_plaintext[i]
    return bytes(ciphertext)
```

*CBC padding oracle attack*
```bash
# padbuster - automated CBC padding oracle exploitation
padbuster http://target/decrypt "$CIPHERTEXT_B64" 16 -encoding 0 -cookies "session=$CIPHERTEXT_B64"

# python padding oracle implementation (PadBuster-style, custom oracle)
```
```python
def padding_oracle_attack(oracle_func, ciphertext, block_size=16):
    blocks = [ciphertext[i:i+block_size] for i in range(0, len(ciphertext), block_size)]
    plaintext = b''
    for block_idx in range(1, len(blocks)):
        prev_block = bytearray(blocks[block_idx-1])
        target_block = blocks[block_idx]
        intermediate = bytearray(block_size)
        recovered = bytearray(block_size)
        for pad_val in range(1, block_size+1):
            for byte_pos in range(block_size - pad_val, -1, -1) if pad_val == 1 else [block_size - pad_val]:
                for guess in range(256):
                    test_block = bytearray(prev_block)
                    test_block[byte_pos] = guess
                    for k in range(byte_pos+1, block_size):
                        test_block[k] = intermediate[k] ^ pad_val
                    if oracle_func(bytes(test_block) + target_block):
                        intermediate[byte_pos] = guess ^ pad_val
                        recovered[byte_pos] = intermediate[byte_pos] ^ prev_block[byte_pos]
                        break
        plaintext += bytes(recovered)
    return plaintext
```

*CTR/stream nonce reuse*
```python
# Two ciphertexts under same nonce: C1 XOR C2 = P1 XOR P2 (keystream cancels)
c1 = bytes.fromhex("...")
c2 = bytes.fromhex("...")
xored = bytes(a ^ b for a, b in zip(c1, c2))
# crib-drag xored stream as in XOR key-reuse attack
```

*GCM nonce reuse (forbidden attack)*
```bash
# gcm-forbidden-attack or similar polynomial-based tools required for full auth key recovery
# conceptually: two ciphertexts + tags under same nonce leak enough to recover the GHASH authentication key
pip install --break-system-packages pycryptodome
python3 -c "
# GCM forbidden attack requires polynomial arithmetic over GF(2^128)
# specialized libraries (e.g. gcmattack scripts from academic/CTF writeups) typically required
"
```

### Padding Oracle Deep-Dive Branch

```mermaid
flowchart TD
    A[CBC decryption endpoint available] --> B[Submit ciphertext with corrupted last block]
    B --> C{Server response differs for pad-error vs other errors?}
    C -- Yes, distinguishable --> D[Padding oracle confirmed]
    C -- No, identical responses --> E{Timing differs measurably between error types?}
    E -- Yes --> F[Timing-based padding oracle: same attack, noisier signal]
    E -- No --> G[No usable oracle: padding oracle attack not viable here]
    D --> H[Run block-by-block byte recovery via padbuster or custom script]
    F --> H
```

### Common Red Herrings, Dead Ends, Misdiagnosis Traps

- **Missing ECB due to small sample size**: repeated-block detection needs the plaintext to actually contain repeated 16-byte-aligned content — a short or highly varied plaintext may show no repeats even under ECB; if ECB is suspected but not confirmed by simple inspection, try submitting deliberately repetitive input to an encryption oracle if one is available, rather than concluding ECB is ruled out.
- **Attempting bit-flipping against CBC's first block**: flipping bits in the IV affects the *first* plaintext block, not ciphertext block 1 — flipping bits in ciphertext block N affects plaintext block N+1, not block N itself; consistently off-by-one indexing here is the most common implementation bug in bit-flipping attacks.
- **Padding oracle "success" without accounting for byte value 0x01 ambiguity**: when attacking the last byte of a block, both a genuine `0x01` pad-byte match and certain unlucky plaintext bytes can produce a false-positive valid-padding signal — a careful implementation must verify with a second check (modifying the second-to-last byte) when working on the final byte position.
- **Assuming any nonce reuse in CTR/GCM is immediately exploitable without effort**: nonce reuse is catastrophic in principle, but full exploitation (especially GCM's forbidden attack for authentication key recovery) requires nontrivial polynomial algebra over GF(2^128) — don't underestimate the implementation complexity even once the vulnerability is correctly identified.
- **Confusing CFB/OFB with CTR structurally**: all three are stream-like (arbitrary ciphertext length, no padding), but their internal feedback mechanisms differ — an attack correct for CTR's independent counter blocks won't directly transfer to CFB's ciphertext-feedback or OFB's keystream-feedback without adjustment.
- **Treating GCM as automatically unbreakable due to authentication**: GCM's authentication only holds under the nonce-uniqueness assumption — this is a mode-usage requirement, not an inherent property, and CTF challenges frequently violate it deliberately as the entire point of the exercise.
- **Not checking IV/nonce placement conventions**: some implementations prepend the IV to the ciphertext, others send it as a separate field/cookie/header — misidentifying where the IV actually is (or assuming a fixed/zero IV when none is transmitted) breaks every downstream calculation.

### Getting Unstuck Checklist

- Recompute the repeated-block check explicitly rather than eyeballing hex dumps — short ciphertexts or shifted alignment can hide genuine ECB repeats from casual visual inspection.
- If a padding oracle is suspected but the server gives identical error messages, check response timing carefully (even small millisecond differences) before concluding no oracle exists.
- For bit-flipping attacks, work out the exact block-offset relationship on paper (ciphertext block N controls plaintext block N+1 in CBC) before writing exploit code — off-by-one indexing is the most common blocker.
- If nonce reuse is suspected but not confirmed, actively look for it: request multiple encryptions/messages from any available oracle and diff their IV/nonce fields directly rather than assuming.
- When a padding oracle script stalls or produces wrong bytes partway through a block, double-check the second-to-last-byte disambiguation step for the final-byte edge case before assuming the whole approach is broken.
- If GCM forbidden-attack math seems too complex to implement from scratch under time pressure, search for existing CTF-oriented GCM nonce-reuse scripts rather than deriving the GF(2^128) polynomial algebra independently — this is a well-documented, reusable technique.
- Re-verify block size assumptions — while AES (16-byte blocks) dominates CTF crypto challenges, confirm this isn't a different cipher (3DES at 8-byte blocks, for instance) before applying AES-specific block-size math throughout an attack.

**Related Topics**
- Cryptography — RSA Common Attacks
- Cryptography — XOR Cipher Analysis
- Cryptography — Hash Length Extension Attacks
- Web Exploitation — Authentication Bypass
- Web Exploitation — Session/Cookie Manipulation