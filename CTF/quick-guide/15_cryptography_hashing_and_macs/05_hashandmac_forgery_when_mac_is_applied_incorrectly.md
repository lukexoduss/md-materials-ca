## Hash-and-MAC Forgery When MAC Is Applied Incorrectly

### Underlying Concept

A "hash-and-MAC forgery" refers to a class of attacks that succeed not because the underlying hash function is broken, but because the MAC was constructed by combining a hash function and a secret key in an unsafe way. The two canonical unsafe constructions are:

- **Secret prefix**: $T = H(K \,\|\, M)$
- **Secret suffix**: $T = H(M \,\|\, K)$

Both look intuitively reasonable — "only someone with the key could have produced this hash" — but both fail to account for the internal structure of Merkle-Damgård hash functions (MD5, SHA-1, SHA-256, SHA-512). HMAC exists specifically to replace these naive constructions, as covered in the prior topic; this topic covers *why* they fail and how to exploit that failure in a CTF setting.

### Merkle-Damgård Construction Recap

A Merkle-Damgård hash function processes a message in fixed-size blocks through a compression function $f$, carrying an internal state (chaining value) from one block to the next:

$$h_0 = \text{IV}, \quad h_i = f(h_{i-1}, M_i), \quad H(M) = h_n$$

Before hashing, the message is padded according to a fixed scheme (for MD5/SHA-1/SHA-256: a `0x80` byte, then zero bytes, then a 64-bit big-endian length field, padded to fill the final block).

The critical structural property: **the output digest $h_n$ is exactly the internal chaining state after processing the last block.** Nothing is "thrown away" — the digest *is* the state. This is what makes length extension possible.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 900 260">
<text x="450" y="28" text-anchor="middle" font-size="20" font-weight="bold" fill="#222">Merkle-Damgård Chaining (svg_diagram)</text>
<rect x="30" y="90" width="60" height="40" rx="4" fill="#dbe9ff" stroke="#3366cc" />
<text x="60" y="115" text-anchor="middle" font-size="12">IV</text>
<rect x="140" y="60" width="80" height="40" rx="4" fill="#f7d9d9" stroke="#aa2222" />
<text x="180" y="85" text-anchor="middle" font-size="12">f</text>
<line x1="90" y1="110" x2="140" y2="80" stroke="#333" marker-end="url(#a2)" />
<rect x="140" y="140" width="80" height="30" rx="4" fill="#ffe9cc" stroke="#cc7a00" />
<text x="180" y="160" text-anchor="middle" font-size="11">M_1</text>
<line x1="180" y1="140" x2="180" y2="100" stroke="#333" marker-end="url(#a2)" />
<rect x="270" y="90" width="60" height="40" rx="4" fill="#dbe9ff" stroke="#3366cc" />
<text x="300" y="115" text-anchor="middle" font-size="12">h_1</text>
<line x1="220" y1="80" x2="270" y2="110" stroke="#333" marker-end="url(#a2)" />
<rect x="380" y="60" width="80" height="40" rx="4" fill="#f7d9d9" stroke="#aa2222" />
<text x="420" y="85" text-anchor="middle" font-size="12">f</text>
<line x1="330" y1="110" x2="380" y2="80" stroke="#333" marker-end="url(#a2)" />
<rect x="380" y="140" width="80" height="30" rx="4" fill="#ffe9cc" stroke="#cc7a00" />
<text x="420" y="160" text-anchor="middle" font-size="11">M_2</text>
<line x1="420" y1="140" x2="420" y2="100" stroke="#333" marker-end="url(#a2)" />
<rect x="510" y="90" width="60" height="40" rx="4" fill="#dbe9ff" stroke="#3366cc" />
<text x="540" y="115" text-anchor="middle" font-size="12">h_2</text>
<line x1="460" y1="80" x2="510" y2="110" stroke="#333" marker-end="url(#a2)" />

<text x="610" y="115" text-anchor="middle" font-size="20">...</text>

<rect x="660" y="90" width="100" height="50" rx="4" fill="#d9f2d9" stroke="#2a8a2a" />
<text x="710" y="118" text-anchor="middle" font-size="12">h_n = digest</text>
<line x1="630" y1="110" x2="660" y2="110" stroke="#333" marker-end="url(#a2)" />

<text x="710" y="180" text-anchor="middle" font-size="13" fill="`#aa2222`">Output = exact internal state</text>

</svg>

### The Length Extension Attack (Secret-Prefix Case)

Given $T = H(K \,\|\, M)$ where $K$ is unknown but its **length** is known or guessable, and given $M$ and $T$, an attacker can compute:

$$T' = H(K \,\|\, M \,\|\, \text{pad} \,\|\, M')$$

for an attacker-chosen suffix $M'$, **without knowing $K$**, and without recomputing the hash from scratch.

The mechanism: the attacker loads $T$ as the internal chaining state of the hash function (since $T$ *is* that state), then continues the compression function with $M'$ as the next block(s). The "glue" padding (the original Merkle-Damgård padding for $K \| M$, which the attacker can reconstruct since they know $|K|$ and $M$) must be inserted between $M$ and $M'$ so that the resulting bytestream is a structurally valid padded message from the verifier's perspective.

```
Original authenticated message:  K || M
Forged message:                  K || M || glue_padding || M'
Attacker computes:                H(K || M || glue_padding || M') = T'
                                   using T as starting state, no knowledge of K required
```

Note that the **secret-suffix** construction $H(M \| K)$ is not vulnerable to this exact attack (the attacker cannot extend past a key that comes after unknown content), but it has its own weaknesses, primarily around hash **collisions**: if an attacker can find $M_1 \neq M_2$ with $H(M_1 \| K) $ colliding behavior or exploit related-message structure, or if partial preimage/length information leaks, suffix constructions are also discouraged in favor of HMAC. [Inference] The suffix construction is generally considered the "less broken" of the two naive options but is still not recommended over HMAC by cryptographic consensus; I have not re-derived every known attack against the suffix variant and recommend treating it as insecure-by-default rather than relying on a specific named attack.

### Recognizing This Challenge Type in CTFs

Look for these signals:

- A web application or service computes an "integrity token," "signature," or "auth tag" as `md5(secret + data)`, `sha1(secret + data)`, or similar **string concatenation followed by a single hash call** — not a call to a dedicated HMAC function.
- The challenge gives you a valid `(message, tag)` pair and lets you submit an **arbitrary modified message** with a server-computed-or-attacker-supplied tag (e.g., editing a cookie, a URL parameter, or a signed request body).
- The hash algorithm is identifiable from tag length (MD5 = 32 hex chars / 128 bits, SHA-1 = 40 hex chars / 160 bits, SHA-256 = 64 hex chars / 256 bits) — necessary because the attack tooling needs to know the exact padding scheme and compression function in use.
- Common challenge framing: "admin=false" in a parameter, and the goal is to forge a token for "admin=true" appended to the original message without knowing the server's secret key.

### Practical Exploitation Workflow

**Step 1 — Determine or guess the key length.** The glue padding depends on knowing $|K|$ exactly. If unknown, the attacker brute-forces over a plausible range (e.g., 0–64 bytes), since trying each length produces a different forged tag and only the correct one will be accepted by the server.

**Step 2 — Use existing tooling rather than manual computation.** `hashpump` (C tool, BlackArch package) and `hash_extender` (also BlackArch) are the standard tools.

```
hashpump -s <original_signature_hex> -d <original_data> -a <appended_data> -k <guessed_key_length>
```

- `-s`: the known/original tag (signature) in hex
- `-d`: the original message/data that was signed
- `-a`: the new data the attacker wants to append
- `-k`: the guessed length of the secret key in bytes

The tool outputs both the **new forged signature** and the **new message** (original message + correct glue padding + appended data) — both must be submitted together, since the verifier needs the exact byte sequence including padding to recompute the same digest.

**Step 3 — Iterate key length if the first guess fails.** Since the glue padding bytes differ depending on assumed key length, wrap the above in a loop over a key-length range and test each forged request against the live service, checking for the success condition (e.g., "admin" panel access, different HTTP status, or task completion message).

### Why This Does Not Apply to True HMAC

As covered in the previous topic, HMAC's nested structure means the final tag is the output of an *outer* hash call whose input includes the (unknown) outer-keyed pad. An attacker cannot resume computation from the published tag because that tag is not the internal state of a single hash invocation over attacker-controllable input — it is itself a complete, finalized hash output that gets re-fed into another keyed hash call. This is the structural reason HMAC was standardized rather than continuing to patch secret-prefix/suffix constructions.

### Distinguishing the Vulnerability from Implementation Choice in Code Review

In a source-available or reverse-engineering CTF challenge, the distinguishing code pattern is:

```python
# VULNERABLE — secret prefix, susceptible to length extension
import hashlib
token = hashlib.sha256((SECRET_KEY + message).encode()).hexdigest()

# NOT vulnerable to length extension — true HMAC
import hmac, hashlib
token = hmac.new(SECRET_KEY.encode(), message.encode(), hashlib.sha256).hexdigest()
```

[Inference] This is a direct consequence of the construction difference already established (nested nature of HMAC vs. single-pass concatenation), and is a standard code-review checkpoint in CTF source review challenges, though specific challenge authors may introduce other unrelated bugs alongside or instead of this one — code review should not stop at this single pattern-match.

### Why This Works at a Low Level — Summary

The vulnerability is not in the hash function's collision resistance or preimage resistance properties at all — MD5 and SHA-1's known collision weaknesses are **unrelated** to length extension, which exists even in hash functions with no known collision attacks (e.g., SHA-256 is also vulnerable to length extension despite having no practical collision attacks). Length extension is a property of the **Merkle-Damgård mode of operation**, not of the compression function's cryptographic strength. This is why SHA-3 (which uses the sponge construction instead of Merkle-Damgård) is **not** vulnerable to this specific attack, and why SHA-256 used naively for "keyed hashing" is just as exploitable as MD5 in this respect, despite SHA-256 being considered the cryptographically stronger function overall.

**Related Topics**

- HMAC construction and security properties (prior topic — contrast point)
- Sponge construction (SHA-3/Keccak) and why it resists length extension by design
- `hashpump` / `hash_extender` deep-dive: glue padding byte-level construction by hand
- Hash collision attacks (MD5/SHA-1) vs. length extension — distinguishing attack classes
- JWT `none` algorithm and signature-stripping attacks (related token-forgery family)
- Web challenge pattern: cookie/session token tampering detection methodology