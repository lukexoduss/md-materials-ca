## Hash Length Extension Attacks

### Overview

Hash length extension challenges exploit the internal Merkle-Damgård construction shared by MD5, SHA-1, and SHA-2 family hashes: knowing `H(secret || message)` and `len(secret)` is enough to compute `H(secret || message || padding || attacker_data)` **without ever knowing `secret`**. This appears in CTFs almost exclusively where a server validates a MAC as `hash(secret + message)` rather than a proper HMAC, and the goal is forging a valid hash for a modified message with attacker-appended data.

### File/Artifact Identification

**Key Points**
- There's no file signature here — identification means recognizing the *authentication scheme design*, not a byte format.
- The tell is almost always a server/API that checks integrity via `hash(secret + data)` or `hash(secret + data + secret)` rather than a documented MAC construction like HMAC.

**Diagnostic signal table**

| Observation | Implication |
|---|---|
| Hash algorithm is MD5, SHA-1, SHA-256, SHA-512 (Merkle-Damgård family) | Vulnerable construction family; attack is applicable |
| Hash algorithm is SHA-3, BLAKE2/3 | NOT vulnerable — different internal construction (sponge/tree), length extension does not apply |
| Server computes `sig = hash(secret + message)` and checks it | Classic vulnerable pattern |
| Server computes `sig = HMAC(secret, message)` | NOT vulnerable — HMAC's nested construction specifically defeats this attack |
| Challenge provides one valid `(message, signature)` pair and lets you submit new `(message, signature)` | Strong signal this is the intended attack |
| Secret length is unknown but bounded/guessable | Attack still works — brute force secret length as an added loop |

**Command cheatsheet**
```bash
echo -n "message" | md5sum                 # confirm which hash family is in use if unclear
echo -n "message" | sha1sum
echo -n "message" | sha256sum
python3 -c "import hashlib; print(hashlib.new('md5').block_size)"   # confirm block size: 64 bytes MD5/SHA1/SHA256, 128 bytes SHA512
```

### Decision Tree

```mermaid
flowchart TD
    A[Server validates integrity via a hash] --> B{Construction is hash secret + message, not HMAC?}
    B -- No, uses HMAC or hash secret + message + secret --> C[Length extension likely NOT applicable: reconsider vulnerability class]
    B -- Yes, or unclear --> D{Hash algorithm identified}

    D -- MD5/SHA-1/SHA-256/SHA-512 --> E[Merkle-Damgard family: attack applicable]
    D -- SHA-3/BLAKE2/BLAKE3 --> F[Sponge/tree construction: NOT vulnerable, reconsider]

    E --> G{Secret length known exactly?}
    G -- Yes --> H[Direct hashpumpy/hlextend computation with exact length]
    G -- No, but bounded e.g. under 64 bytes --> I[Brute force secret length: try each candidate length, test forged sig against server]
    G -- No bound given --> J[Try common lengths first: 8, 16, 32 bytes, then widen search]

    H --> K{Server accepts forged signature for appended malicious data?}
    I --> K
    J --> K
    K -- Yes --> L[Attack confirmed: craft final payload with desired appended command/parameter]
    K -- No --> M{Padding format assumption correct for this hash variant?}
    M -- Recheck --> D
```

### Investigative Question Sequence

1. **What hash algorithm is being used?** — Immediately filters applicability: MD5/SHA-1/SHA-256/SHA-512 are vulnerable (Merkle-Damgård); SHA-3/BLAKE2/BLAKE3 are not, by design.
2. **Is the MAC constructed as `hash(secret + message)`, or a proper HMAC?** — HMAC's double-hashing construction (`H(key XOR opad || H(key XOR ipad || message))`) specifically neutralizes length extension; if the challenge uses real HMAC, this attack is a dead end regardless of hash algorithm.
3. **Is the secret's exact length known, or must it be brute-forced?** — Determines whether a single direct computation suffices or a length-guessing loop wrapping the attack is needed.
4. **Do you have at least one valid `(message, signature)` pair to extend from?** — The attack requires a legitimate starting point; without any known valid signature, there's nothing to extend.
5. **Can forged requests be tested against a live server/oracle to confirm the guess?** — If the target is live, secret-length brute forcing is validated empirically per attempt rather than needing to be known in advance.
6. **What padding scheme does the specific hash variant use, and does your tooling match it exactly?** — MD5/SHA-1 use one padding convention; SHA-256 uses the same general scheme but different block/length-field sizes; SHA-512 uses 128-byte blocks with a 128-bit length field — using the wrong variant's padding produces a subtly wrong forged message.

### Tool-and-Command Cheatsheet

**Key Points**

*hashpump / hashpumpy (C tool + Python bindings)*
```bash
# hashpump CLI - computes new hash + new message given original hash, original message, appended data, and secret length
hashpump -s <original_signature_hex> -d "<original_message>" -a "<data_to_append>" -k <secret_length_guess>
# outputs: new signature (hex) and new message (with padding + appended data, often base64/hex encoded)
```

```python
# hashpumpy - Python bindings, avoids manual CLI escaping
import hashpumpy

new_sig, new_message = hashpumpy.hashpump(
    original_signature,      # hex string of original valid hash
    original_message,        # bytes of original known message
    appended_data,           # bytes you want to append
    secret_length             # integer, guessed or known key length
)
```

*hlextend (pure Python, supports MD5/SHA1/SHA256/SHA512)*
```python
import hlextend

sha = hlextend.new('sha256')
new_message = sha.extend(
    appended_data,           # bytes to append
    original_message,        # bytes of original known message
    secret_length,            # guessed/known key length
    original_signature        # hex string of original hash
)
new_signature = sha.hexdigest()
```

*Manual padding construction (when no library available)*
```python
import struct

def md_padding(message_len, block_size=64, length_field_size=8, big_endian=True):
    # Standard Merkle-Damgard padding: 0x80, then zeros, then length in bits
    padding = b'\x80'
    pad_len = (block_size - length_field_size - (message_len + 1) % block_size) % block_size
    padding += b'\x00' * pad_len
    bit_length = message_len * 8
    if big_endian:
        padding += struct.pack('>Q', bit_length)  # SHA family: big-endian length
    else:
        padding += struct.pack('<Q', bit_length)  # MD5: little-endian length
    return padding
```

*Secret-length brute force wrapper*
```python
import requests, hashpumpy

original_sig = "known_valid_hex_signature"
original_msg = b"known_valid_message"
append_data = b"&admin=true"

for secret_len in range(0, 65):
    new_sig, new_msg = hashpumpy.hashpump(original_sig, original_msg, append_data, secret_len)
    resp = requests.post("http://target/verify", data={
        "message": new_msg.hex(),
        "signature": new_sig
    })
    if "success" in resp.text.lower() or resp.status_code == 200:
        print(f"Secret length {secret_len} worked!")
        break
```

### Algorithm-Specific Padding Variance Branch

**Key Points**
- Getting the padding scheme details wrong for the specific hash variant is the single most common implementation error when doing this by hand rather than via a library.

```mermaid
flowchart TD
    A[Hash algorithm confirmed] --> B{MD5?}
    B -- Yes --> C[64-byte blocks, little-endian 64-bit length field]
    A --> D{SHA-1 or SHA-256?}
    D -- Yes --> E[64-byte blocks, big-endian 64-bit length field]
    A --> F{SHA-512 or SHA-384?}
    F -- Yes --> G[128-byte blocks, big-endian 128-bit length field]
    C --> H[Use matching library mode or hand-construct with correct endianness/block size]
    E --> H
    G --> H
```

```bash
python3 -c "
import hlextend
# specify exact variant - library handles the block size/endianness differences internally
sha = hlextend.new('sha512')   # vs 'md5', 'sha1', 'sha256'
"
```

### Common Red Herrings, Dead Ends, Misdiagnosis Traps

- **Attacking a properly-constructed HMAC**: this is the single most important trap — `HMAC(key, message)` is specifically designed to resist length extension via its nested double-hash structure; if the challenge genuinely uses HMAC (not just `hash(key + message)`), no amount of correct tooling will produce a valid forgery, and the vulnerability must be elsewhere.
- **Assuming SHA-3/BLAKE2/BLAKE3 are equally vulnerable**: these use fundamentally different internal constructions (sponge construction for SHA-3, tree/tuned constructions for BLAKE) that don't expose the same padding-and-continue property as Merkle-Damgård hashes — misidentifying the algorithm family wastes significant effort on a structurally impossible attack.
- **Getting secret length off by even one byte**: the entire forged padding calculation depends on knowing exactly where the "virtual" original message ends — an incorrect secret length produces a signature that fails verification even though every other step was correct, easily misread as "the attack doesn't work here" rather than "the length guess is wrong."
- **Mixing up big-endian vs little-endian length encoding**: MD5 uses little-endian for its length field while SHA-1/SHA-256/SHA-512 use big-endian — manually implementing padding without accounting for this per-algorithm difference silently produces incorrect hashes.
- **Forgetting the appended data needs the padding bytes included, not just concatenated**: the forged message the server must receive is `original_message + generated_padding + appended_data` — sending just `original_message + appended_data` without the correct padding bytes in between will never validate, since the server's hash function computation depends on that exact byte sequence.
- **Testing against a local/offline hash function that doesn't match the server's actual input encoding**: if the server hashes the secret and message with different encoding, concatenation order (`secret+message` vs `message+secret`), or additional trailing secret (`secret+message+secret`), a length-extension attack targeting a different construction will silently fail — verify the exact scheme from any available source code first.
- **Not testing incrementally against a live oracle when secret length is unknown**: attempting to derive the exact secret length purely through offline reasoning when a live verification endpoint is available wastes time — brute forcing 0-64 with immediate server feedback is typically faster than trying to infer length from other clues.

### Getting Unstuck Checklist

- Confirm via any available source code, error messages, or documentation exactly how the signature is constructed (`hash(secret+msg)` vs `hash(msg+secret)` vs proper HMAC) before assuming length extension applies at all.
- If a fixed secret length isn't given, brute force across a reasonable range (0–64 bytes covers the overwhelming majority of CTF secrets) against a live oracle rather than guessing a single value.
- Double-check which library/tool variant matches the exact hash algorithm in play — using an MD5-configured tool against SHA-256 data (or vice versa) produces silently wrong padding.
- If `hashpumpy`/`hlextend` aren't available or fail to install, fall back to manual padding construction, but verify byte-for-byte against a known-good test vector before trusting it against the real target.
- If the forged signature is rejected despite everything appearing correct, test with secret lengths both slightly above and below your primary guess — off-by-one errors in length estimation are common and easy to overshoot in either direction.
- Verify the exact bytes of the appended data match what the server expects for the intended effect (e.g., correct parameter name/format for a privilege-escalation parameter like `&admin=true`) — a technically-valid forged hash with malformed appended content still fails to achieve the challenge's actual goal.
- If nothing about length extension works despite a hash-based MAC being present, revisit whether the scheme might already be safely implemented as HMAC — recognizing "this isn't vulnerable" is itself a valid and sometimes necessary diagnostic conclusion.

**Related Topics**
- Cryptography — RSA Common Attacks
- Cryptography — XOR Cipher Analysis
- Cryptography — Encoding Chain Recognition and Decoding
- Web Exploitation — Authentication Bypass
- Web Exploitation — SQL Injection (adjacent server-side logic flaw class)