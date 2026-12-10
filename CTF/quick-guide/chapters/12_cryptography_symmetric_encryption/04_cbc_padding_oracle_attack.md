## CBC Padding Oracle Attack

### Underlying Concept: PKCS#7 Padding and Validity as a Side Channel

Block ciphers require plaintext to be an exact multiple of the block size. **PKCS#7 padding** is the standard scheme for handling plaintexts that aren't: pad the final block with $n$ bytes, each of value $n$, where $n$ is the number of padding bytes needed (1 through block_size). If the plaintext already happens to be a multiple of the block size, a full extra block of padding (all bytes = block_size value) is still appended, so padding is unambiguous on removal — `...05 05 05 05 05` means "strip the last 5 bytes," `...01` means "strip the last 1 byte."

The padding oracle attack exists because of a specific, common implementation mistake: after decrypting CBC ciphertext, the application checks whether the resulting padding is **well-formed**, and this check's outcome — valid or invalid — is observable by the attacker, whether through an explicit error message, a different HTTP status code, a different response body, or even a timing difference between "padding check failed immediately" versus "padding check passed, now doing more processing." This single bit of information (valid/invalid), repeated across many queries, is sufficient to decrypt an entire ciphertext byte-by-byte **without ever knowing the key**.

This is the canonical example of a **side-channel / oracle attack**: the cryptography is not mathematically broken, but the implementation leaks one bit of information about decrypted plaintext per query, and that's enough.

### What the Challenge Looks Like / How to Recognize It

- A web endpoint or service decrypts a cookie, token, or uploaded ciphertext and returns **different responses depending on whether padding is valid** — commonly a `500 Internal Server Error` / `"Invalid padding"` message versus a normal `200 OK`, or a noticeably different response time.
- The challenge explicitly gives you a ciphertext (and often the IV, or it's prepended) and an oracle endpoint, with no apparent way to recover the key directly — strongly hints at "you don't need the key."
- Flavor text or hints mentioning "padding," "PKCS7," "oracle," or referencing tools like `padbuster`.
- Distinguish from bit-flipping: padding oracle challenges give you a **black-box decryption oracle you can query repeatedly**; bit-flipping challenges instead require you to know plaintext structure but need no oracle feedback at all. If the challenge explicitly tells you whether your tampered ciphertext "worked" (decrypted with valid padding) on every attempt, it's a padding oracle, even if your ultimate goal looks like a bit-flip (forging admin role, etc.) — padding oracles are strictly more powerful, since they let you decrypt the *entire* plaintext, not just flip known bytes.

### Why It Works at a Low Level

Recall CBC decryption: $P_i = D_K(C_i) \oplus C_{i-1}$. Define the **intermediate state** $I_i = D_K(C_i)$ — this is the raw AES decryption of ciphertext block $i$, *before* the XOR with the previous block. Then $P_i = I_i \oplus C_{i-1}$.

The attacker doesn't know $I_i$, but they can manipulate $C_{i-1}$ directly (it's just bytes they control, exactly as in bit-flipping) and observe, via the oracle, whether the resulting $P_i$ has valid padding.

**Recovering the last byte of $I_i$:**

The attacker sets the last byte of a modified $C_{i-1}$, call it $C_{i-1}'[15]$ (zero-indexed, last byte of a 16-byte block), to every value 0–255, leaving the rest of $C_{i-1}'$ unchanged, and queries the oracle each time. They're looking for the value that makes the last decrypted byte equal `0x01` — the simplest valid padding (a single padding byte). Since:

$$P_i[15] = I_i[15] \oplus C_{i-1}'[15]$$

when the oracle reports valid padding (and assuming it's genuinely `0x01` and not an accidental longer pad — handled via a disambiguation step below):

$$I_i[15] = 0x01 \oplus C_{i-1}'[15]$$

Once $I_i[15]$ is known, the **real** plaintext byte is recovered trivially using the **original, unmodified** $C_{i-1}$:

$$P_i[15] = I_i[15] \oplus C_{i-1}[15]_{\text{original}}$$

**Recovering subsequent bytes:**

To find $I_i[14]$, the attacker first fixes $C_{i-1}'[15]$ so that $P_i[15] = 0x02$ (using the now-known $I_i[15]$: $C_{i-1}'[15] = I_i[15] \oplus 0x02$), then brute-forces $C_{i-1}'[14]$ over all 256 values, looking for valid padding — which now unambiguously means `0x02 0x02` (the `0x01`-only false positive is eliminated because byte 15 is pinned to produce `0x02`, not `0x01`). This continues right-to-left, pinning each previously-solved byte to `0x03 0x03 0x03`, then `0x04 0x04 0x04 0x04`, etc., recovering one new intermediate-state byte per ~256 oracle queries (worst case), for all 16 bytes of the block.

```mermaid
flowchart TD
    A["Attacker modifies last byte of C(i-1)"] --> B["Query oracle: valid padding?"]
    B -->|No, try next byte value| A
    B -->|Yes| C["Derive I_i[15] = guess XOR 0x01"]
    C --> D["Compute real P_i[15] = I_i[15] XOR original C(i-1)[15]"]
    D --> E["Pin byte 15 to produce 0x02, brute-force byte 14"]
    E --> F["Repeat right-to-left for all 16 bytes of block"]
    F --> G["Move to next block, repeat using it as 'C(i-1)' against same C_i... actually against next real block"]
```

**Extending to the whole ciphertext**: this process recovers $P_i$ for any block $i \geq 2$ using only the *preceding* ciphertext block (real or attacker-modified) and the oracle — no key ever required. The very first block ($P_1$) is recovered the same way but using the IV in place of $C_0$. The attack is run independently per block, so it parallelizes across blocks if the oracle allows concurrent queries — though many CTF/real-world oracles rate-limit, which affects practical query budget, not the underlying math.

### Worked Example Pattern

**Setup**: Challenge provides `iv || ciphertext` (base64) and a `/check` endpoint that decrypts a submitted `iv || ciphertext`, attempts PKCS#7 unpadding, and returns `200` if padding is valid, `400` if not.

1. Split ciphertext into 16-byte blocks: $C_1, C_2, \ldots, C_n$ (with $C_0$ = IV).
2. For each block $C_i$ (working backward from the last, or any order — blocks are independent given their immediate predecessor), run the byte-recovery loop above against the oracle, using $C_{i-1}$ as the manipulable block and $C_i$ as the fixed target block.
3. Concatenate recovered plaintext blocks; strip the final real PKCS#7 padding (now visible in plaintext) to get the clean message.

```python
# Conceptual single-block recovery loop — illustrative structure, not a complete
# working exploit; real implementations must handle the 0x01 false-positive edge
# case at the last byte position explicitly (commonly by also perturbing byte 14
# when byte 15 succeeds at the very first guess, to rule out accidental 0x01).
def recover_block(oracle_check, prev_block, target_block, block_size=16):
    intermediate = bytearray(block_size)
    recovered = bytearray(block_size)
    for pad_val in range(1, block_size + 1):
        pos = block_size - pad_val
        for guess in range(256):
            crafted = bytearray(prev_block)
            crafted[pos] = guess
            for k in range(pos + 1, block_size):
                crafted[k] = intermediate[k] ^ pad_val
            if oracle_check(bytes(crafted), target_block):
                intermediate[pos] = guess ^ pad_val
                recovered[pos] = intermediate[pos] ^ prev_block[pos]
                break
    return bytes(recovered)
```

`pos` walks right-to-left as `pad_val` increases. The inner loop re-derives already-known intermediate bytes so they produce the *current* target padding value (`pad_val`) on every guess of the new byte, which is what disambiguates a genuine padding match from a coincidental one.

[Inference] The `0x01` edge case (where the original last byte already happens to decrypt validly at the very first guess, which could mean either a true `0x01` pad or an accidental different valid padding) is a well-documented practical wrinkle in padding oracle implementations; the exact disambiguation logic needed depends on implementation choices and should be verified against working reference implementations (e.g. `padbuster`'s source or published cryptopals solutions) rather than assumed from this conceptual sketch alone.

### Encryption, Not Just Decryption: Padding Oracles Enable Forgery Too

Once $I_i$ is fully recovered for a block, the attacker can also **encrypt arbitrary chosen plaintext** without the key, by working the math in reverse: choose any desired $P_i^{target}$, then set $C_{i-1}^{forged} = I_i \oplus P_i^{target}$. Chaining this across blocks (using a freely-chosen "fake $C_0$"/IV as the start) lets an attacker construct a complete, validly-decrypting ciphertext for any plaintext of their choosing — effectively full encryption capability, derived purely from oracle queries. This is the step that turns a padding oracle from "just decryption" into "full compromise of the CBC scheme's confidentiality and, in effect, ability to forge valid ciphertexts," which is why padding oracles are treated as critical-severity in real-world CBC deployments (this was the structural basis of real attacks such as POODLE and Padding Oracle attacks against ASP.NET, .NET ViewState, and various JavaEE/JSF implementations historically).

### Practical CTF Workflow

1. **Confirm oracle behavior**: send a few deliberately mangled ciphertexts and distinct valid ones, observe response differences (status code, body content, timing) to confirm a genuine, queryable padding-validity signal exists.
2. **Automate with `padbuster`** where the oracle is a straightforward HTTP endpoint:
   ```
   padbuster http://target/check ENCRYPTEDCOOKIEVALUE 16 -cookies "session=ENCRYPTEDCOOKIEVALUE" -error "Invalid padding"
   ```
   - `16` is the block size in bytes.
   - `-cookies` supplies the parameter context the oracle expects.
   - `-error` specifies the string indicating invalid padding, so `padbuster` can distinguish oracle responses automatically.
   [Unverified] Exact flag names/syntax can vary across `padbuster` versions and forks; consult `padbuster --help` or current documentation before relying on a specific invocation in competition.
3. **If no off-the-shelf tool fits** the oracle's exact response format (custom binary protocol, unusual timing-only signal, etc.), implement the byte-recovery loop manually in Python, tailoring the `oracle_check` function to the actual transport.
4. **Mind query budgets**: worst-case 256 queries per byte × 16 bytes per block × number of blocks; rate-limiting or slow oracles may require optimizing (e.g., stopping early once padding is found, parallelizing independent blocks, caching/skipping known bytes).

### Common Tools

`padbuster` (Perl, the long-standing reference implementation for HTTP-based padding oracle automation), custom Python scripts (`requests` for the oracle, raw byte manipulation — no crypto library needed since no AES operations are performed by the attacker), Burp Suite (Intruder for byte brute-forcing if scripting access isn't convenient, Repeater for manual verification), CyberChef (useful for manual base64/hex transforms when assembling crafted ciphertexts by hand).

### Conclusion

The padding oracle attack is the strongest illustration in symmetric cryptography of why **leaking even a single bit of information about decryption success is equivalent to a full decryption (and often encryption) break**, despite the cipher and key remaining entirely secure. The CTF-relevant pattern to internalize: any CBC-decrypting service that distinguishes "padding valid" from "padding invalid" in any observable way — explicit message, status code, or timing — should be treated as fully broken, and the byte-by-byte recovery algorithm (manipulate the preceding block, brute-force one byte at a time, pin known padding to climb to the next) applies essentially unchanged regardless of what data is actually being protected.

**Related Topics**
- CBC Bit-Flipping Attack (related but oracle-free; relies on known plaintext rather than queryable validity feedback)
- PKCS#7 Padding Validation and Common Implementation Mistakes (the root cause class this attack exploits)
- Timing Attacks and Side-Channel Oracles, General (padding oracles as one instance of a broader attack family)
- POODLE and Historical Real-World Padding Oracle Vulnerabilities (SSLv3, ASP.NET ViewState, JavaServer Faces)
- Authenticated Encryption (AEAD) as the Structural Fix (GCM, ChaCha20-Poly1305 — why integrity-checked-before-decryption designs prevent this entire attack class)
- `padbuster` Tool Internals and Manual Reimplementation (deeper walkthrough of automation edge cases)