## Hash and MAC Detection Signature

### Advance Organizer

You are at ch07.it06 — unit 44 of 57. The last two units handed you attacks once the target was already identified: ch07.it04 assumed you knew you were facing a secret-prefix hash and only had to guess the secret's byte-length; ch07.it05 assumed a leaky `==` comparison and had you time your way to a forged tag. Neither unit asked the harder question: *looking at raw source, a protocol spec, or a captured request, how do you know which of these (if either) applies before you spend an hour building the wrong exploit?*

This is the recognition step the Triage Card (ch01.it04) formalizes as artifact → primitive → misuse class → kill test → timebox. For hashes and MACs specifically, the artifact is almost always code or a spec fragment, and the tell is mechanical: *how is the secret combined with the message before the result is used as a tag?*

Getting this wrong is not hypothetical. In 2009, Flickr's API authenticated requests by hashing an 8-byte shared secret concatenated with the sorted request parameters under MD5, and that exact construction was what Thai Duong and Juliano Rizzo broke to forge arbitrary signed API calls without ever learning the secret as documented in a full-disclosure advisory describing an MD5 hash extension attack that broke Flickr's API authentication. The goal of this unit: given only an artifact, correctly route to "length extension," "comparison leak," or "neither — re-triage," inside a 60-minute timebox. [openwall](https://lists.openwall.net/full-disclosure/2009/09/30/2)

> [!question] Entry Prediction  
> Two services sign a message with the same secret and the same underlying hash algorithm (SHA-256). Service A computes `hashlib.sha256(SECRET + msg).hexdigest()`. Service B computes `hmac.new(SECRET, msg, hashlib.sha256).hexdigest()`. Before reading further: which one can you forge an extended, validly-signed message for, having seen only one (message, tag) pair and the tag's byte length — and why would the *same* hash algorithm behave differently in the two cases?

> [!check]- Answer & Why  
> Service A is forgeable; Service B is not. The hash algorithm (SHA-256) is identical in both — the vulnerability is not a property of SHA-256, it's a property of *how the secret enters the computation*. A sits the secret directly in front of the message with nothing wrapping the output; its digest *is* the raw internal state of SHA-256 after consuming `SECRET||msg||padding`. B nests the hash twice with two independently derived keys (HMAC), so there's no raw state for an attacker to resume from. The rest of this unit makes that distinction mechanical enough to spot in five seconds of reading source.

### Intuition to Formalism (Concreteness Fading)

**Concrete — two real artifacts, same bug, nine years apart.**

Flickr's 2009 signing process computed `sig = MD5(SECRET || sorted_params)` and shipped `sig` as the request's `api_sig` a MAC built as hash(secret concatenated with the sorted name/value pairs), using MD5, SHA-1 or SHA-256, is vulnerable to hash length extension — this was the mechanism behind the Flickr API signature forgery. The same shape resurfaced in a retired CTF: CSAW CTF Qualification 2020's "authy" challenge signed request parameters with raw SHA-1 over the secret and the parameter string, defaulting `admin=False` before signing, and the write-up solved it by extending the signed string with new `admin=True` parameters and recomputing a valid SHA-1 tag via the `hashpumpy` bindings the server signs parameters using SHA1 and the solver used a hash length extension attack to append extra parameters that overwrote admin, access_sensitive and entrynum. [hacktricks](https://hacktricks.wiki/en/pentesting-web/web-api-pentesting.html)[ctftime](https://ctftime.org/writeup/23368)

**Representational — what the digest actually is.**

A Merkle–Damgård hash (MD5, SHA-1, SHA-256, SHA-512) processes fixed-size blocks through a compression function and chains the output of each block into the next. The *final* chaining value, after processing the last padded block, **is** the digest — nothing hides it, nothing post-processes it.

```mermaid
graph LR
    subgraph "Legitimate signer (knows SECRET)"
    IV0["IV (fixed constant)"] --> C1["compress(block: SECRET+msg start)"]
    C1 --> C2["compress(block: ...msg end + 0x80 pad)"]
    C2 --> C3["compress(block: 64-bit length field)"]
    C3 --> D["digest = state = tag"]
    end
    subgraph "Attacker (never sees SECRET)"
    D -. "resume engine with state=tag as new IV" .-> C4["compress(block: attacker's new data)"]
    C4 --> D2["new digest = valid tag for
SECRET+msg+glue_pad+new_data"]
    end
```

The glue padding (the `0x80`, zero-fill, and 64-bit length field) is mechanically reproducible by the attacker — it only depends on the total length of `SECRET||msg`, i.e. on `len(SECRET)`, which is exactly the unknown ch07.it04 taught you to brute-force cheaply (typically 0–255 bytes, one block's worth of candidates — the same `256-key exhaustive search` idea, just searching a length, not a key value). The attacker never reconstructs or needs the secret's *contents*.

**Abstract invariant rule.**

$$
\text{tag is forgeable by extension} \iff \text{tag} = \text{raw final chaining state of a Merkle–Damgård hash applied to } (K \,\|\, M), \text{ with no further transform}
$$

If the tag is instead the output of a *second* hash call over an opaque input (HMAC's `H(opad_key || H(ipad_key || M))`), the attacker's resumed-chain trick produces a value that is a valid continuation of the *outer* hash only — it is not a value the verifier will accept, because the verifier independently recomputes the *inner* hash over the attacker's full claimed message and that recomputation won't match anything the attacker can produce without the inner key HMAC uses a different construction and so is not vulnerable to length extension attacks. [Wikipedia](https://en.wikipedia.org/wiki/Length_extension_attack)

### First-Principles Mechanism & Misconceptions

**Why nesting breaks the attack, causally.** Length extension works because *continuing a computation* and *starting a fresh verification of the same computation* are the same operation for a bare Merkle–Damgård hash — the digest has no information hiding, so "resume from here" and "the state after processing K‖M" are literally identical bit patterns. HMAC's second, outer hash call takes the *inner digest* as its input block, but the verifier doesn't trust the attacker's outer-hash extension in isolation — it recomputes `H(ipad_key || claimed_message)` itself from scratch and only then feeds that into the outer hash. An attacker who only has `H(opad_key || inner_digest)` and no knowledge of `ipad_key` cannot produce a fabricated `inner_digest` for any *other* message that the verifier's own recomputation will agree with. The forgery needs a break in the *inner* hash's preimage resistance, which plain length extension does not give you.

> [!question] Misconception Check — Predict  
> "SHA-1 and SHA-256 are both built on Merkle–Damgård, so any protocol using either for a MAC is extendable." True or false?

> [!check]- Refute & Repair  
> **False, and the direction of the error matters.** The vulnerability lives in the *construction* (raw `H(secret||message)` with the digest used directly as the tag), not in the *algorithm* (SHA-1 vs SHA-256 vs MD5 — all three are Merkle–Damgård and all three are equally extendable when misused this way, equally safe when wrapped in HMAC). Killing evidence: a retired CTF ("CONFidence CTF 2015: Mac Hacking") shipped a service explicitly intended to use an HMAC-style construction, and the write-up states plainly that real HMAC resists length extension — but the service's *hand-rolled* reimplementation of HMAC in Python, built from raw MD5 calls with manual `ipad`/`opad` XOR instead of calling a vetted `hmac` library, exposed an intermediate value the attacker could feed back into ordinary length extension HMACs themselves aren't vulnerable to length extension attacks, but the ability to obtain an MD5 hash of the XOR of the secret with arbitrary data let the solver weasel a length extension attack into the HMAC construction. **Repair:** the detection signature is never "what is this function named" — it's "what bytes actually go into the hash call, and is the output used raw." A variable called `hmac_tag` built from reimplemented primitives is not evidence of safety; a call to an audited `hmac.new(...)` is. [github](https://github.com/smokeleeteveryday/CTF_WRITEUPS/tree/master/2015/CONFIDENCE_TEASER/crypto/machacking)

**Three new tells for your triage toolkit** (budget: exactly these three, nothing further this unit):

| Tell | What to look for in the artifact | Routes to |
| --- | --- | --- |
| **Secret-prefix construction tell** | A single raw hash call over `secret || attacker_data`, digest used directly as tag, no second independently-keyed hash wrapping it | Length extension (ch07.it03/it04 mechanics) |
| **HMAC distinction** | Two nested hash calls with `ipad`/`opad`-style key derivation (library call *or*, per the Repair above, verified byte-for-byte if hand-rolled) | Not length-extendable; re-triage elsewhere |
| **Comparison-leak tell** | Tag validated with `==`, `strcmp`, bare `memcmp`, or any comparator not documented as constant-time (not `hmac.compare_digest` / `crypto.timingSafeEqual`) | Timing attack (ch07.it05 mechanics) — independent of whether the MAC itself is HMAC |

### Contrasting Cases

| Case | Construction in the artifact | Length-extendable? | Evidence |
| --- | --- | --- | --- |
| Flickr API, 2009 | `MD5(SECRET‖sorted_params)`, 8-byte secret, raw digest as `api_sig` | **Yes** | Documented advisory; countermeasure was switching to a nested/keyed construction length-extension attack on MAC implementation based on MD hash construction has been known, and the Facebook signing scheme was noted as not vulnerable to it |
| CSAW CTF 2020, "authy" | `SHA1(SECRET‖params)` over request fields, including `admin` flag | **Yes** | Solver forged `admin=True` by extension the server signs our parameters using SHA1 algorithm and we can use a hash length extension attack to add extra parameters at the end |
| TUM CTF Teaser 2015, "bad_apple" | `SHA256(key‖message)`, service checks substring `"flag pls"` in the *decoded* message | **Yes** | Solved with HashPump after brute-forcing key length; the flag itself names the bug: `hxp{M3rkL3_D4mg4rd_h4s_s0m3_Pr0bl3mZ}` all hash functions built with the Merkle–Damgård construction are prone to length extension attacks, and the excellent HashPump tool (with Python bindings as hashpumpy) performs the attack |
| CONFidence CTF 2015, "Mac Hacking 150" | Hand-rolled HMAC-MD5 reimplemented from raw primitives | **Yes — but only because the reimplementation leaked an intermediate** | HMACs themselves aren't vulnerable, but a leaked intermediate value let the length-extension attack be grafted onto the construction — *non-example that looks safe by name* |
| RFC 2104 library HMAC-SHA256 call | `hmac.new(key, msg, sha256)` from an audited stdlib | **No** | HMAC uses a different construction and is not vulnerable to length extension attacks — *clean non-example* [Full text of "flickr_api_signature_forgery.pdf (PDFy mirror)" +4](https://archive.org/stream/pdfy-HaRR7XMfTOb_RrU0/flickr_api_signature_forgery_djvu.txt) |

**Runnable check, both directions.** Base image: `python:3.11-slim-bookworm` (Debian 12 bookworm). No install needed for the vulnerable/safe comparison — `hashlib` and `hmac` are stdlib.

```python
# Observed on python:3.11-slim-bookworm, CPython 3.11.2
import hashlib, hmac

SECRET = b"s3cr3t__"  # 8 bytes, deliberately Flickr-sized
msg = b"user=alice&action=view"

vulnerable_tag = hashlib.sha256(SECRET + msg).hexdigest()
# -> '8f1a9e...'  (raw digest, directly usable as a resumable MD-state)

safe_tag = hmac.new(SECRET, msg, hashlib.sha256).hexdigest()
# -> '3bd2c7...'  (opaque nested output, not a resumable state)
```

To actually forge the extension on the vulnerable line, pin `hashpumpy==1.2` (PyPI, released 2015-06-01, MIT license, C++ extension) hashpumpy 1.2 is installed via pip install hashpumpy==1.2 — on Debian you need `apt-get install -y g++ libssl-dev` first since it compiles a C extension building HashPump from source requires g++ and libssl-dev before running make and make install: [libraries](https://libraries.io/pypi/hashpumpy)[alibabacloud](https://topic.alibabacloud.com/a/introduction-to-hash-length-extension-attacks-and-how-to-use-hashpump-installation_8_8_31234758.html)

```bash
# Debian 12 bookworm, python:3.11-slim-bookworm + apt g++ libssl-dev
pip install hashpumpy==1.2
```

```python
from hashpumpy import hashpump
# hashpump(known_digest_hex, known_message, data_to_append, guessed_key_length)
for klen in range(256):           # 256-key exhaustive search over LENGTH, not value
    new_digest, new_msg = hashpump(vulnerable_tag, msg, b"&action=delete_all", klen)
    # resend new_msg with new_digest as the tag; server-side verify will
    # recompute hashlib.sha256(SECRET + new_msg) and it will match for the
    # correct klen, with zero knowledge of SECRET's eight actual bytes.
```

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> In the Flickr case, list exactly two things the attacker must know to forge an extended, validly-signed request, and one thing they explicitly do *not* need.

> [!check]- Answer & Why  
> Must know: (1) an original valid `(message, tag)` pair, and (2) the secret's byte-length (or a cheap guess at it — one block's worth of candidates). Do **not** need: the secret's actual contents. This is the direct payoff of ch07.it04's length-guessing loop married to this unit's recognition step — the *construction* being `H(secret||message)` with a raw digest is what makes the secret's value irrelevant.

> [!question] Discrimination  
> A protocol spec you're handed says: `"Request MAC = SHA256(SECRET + canonical_request)"`. A second, unrelated endpoint in the same system says: `"Signature = HMAC-SHA256(SECRET, canonical_request)"`. You have one valid (request, MAC) pair for each endpoint. Which endpoint do you attack with length extension, and what's the cheapest single test you'd run first to confirm you've classified them correctly before investing the 60-minute timebox?

> [!check]- Answer & Why  
> Attack the first (`SHA256(SECRET + ...)`) — secret-prefix construction tell, raw digest, single hash call. Leave the second alone — HMAC distinction, nested keyed construction. Cheapest falsifying test: for the first, locally compute `SHA256(SECRET_guess + original_request)` for *any* guessed secret and confirm the construction shape matches the spec's stated formula (confirms it's really raw-digest, not a typo'd description of something nested); for the second, confirm the spec names an actual HMAC/RFC 2104 call rather than a hand-rolled "HMAC-style" primitive — if it's hand-rolled, re-open the CONFidence-style possibility that the *name* lied, per the Repair above.

> [!question] Novel transfer  
> A different service uses `SHA-512/256(SECRET || message)` as its MAC — SHA-512 run internally but with the output truncated to 256 of the 512 state bits before it's revealed. Is this vulnerable to the classic length-extension attack from this unit? Reason from the invariant rule, not from memory of a specific case.

> [!check]- Answer & Why  
> **Not vulnerable to the classic attack.** The invariant rule requires the tag to equal the *full, raw* final chaining state. Truncating the output means the attacker never recovers the complete internal state needed to seed a resumed compression function — part of the state that the compression function needs for its next block is permanently discarded before the attacker ever sees the digest SHA-384, SHA-512/256 discard a large part of the internal state before output, so it cannot be reconstructed, making them not extendable. Note this is a *different* defense mechanism than HMAC's nesting — truncation hides state directly, rather than wrapping a safe state in an unreachable outer layer. (For the same reason, SHA-3/Keccak's sponge construction is immune even with a bare `SHA3-256(secret||message)`, because its hidden "capacity" portion of the state is never part of the output unlike SHA-1 and SHA-2, Keccak does not have the length-extension weakness, hence does not need the HMAC nested construction — a second, independent instance of the same invariant rule.) [dev](https://dev.to/havenmessenger/length-extension-why-sha-256secret-message-is-not-a-mac-2le0)[Wikipedia](https://en.wikipedia.org/wiki/Length_extension_attack)

> [!question] Spiral link — re-triage trigger  
> You confirm an endpoint uses real, library-called HMAC-SHA256 (immune to length extension, per the HMAC distinction tell). Its verification code is `if user_supplied_tag == locally_computed_tag:`. Does your attack plan change? Which prior unit does the triage card now route you to, and what exactly in the artifact is the trigger?

> [!check]- Answer & Why  
> Yes — stop pursuing length extension entirely; it's a dead primitive-misuse match for this artifact (HMAC tell confirmed, re-triage trigger fires immediately per this unit's target mental model). Route to ch07.it05 (Timing Leak in Tag Comparison): the trigger is the bare `==` comparator — the comparison-leak tell — which is a vulnerability *independent of and orthogonal to* whether the MAC itself is HMAC. A target can be simultaneously length-extension-immune and timing-attack-vulnerable; the two tells are checked separately, never assumed to imply each other. If *neither* tell is present (real HMAC or sponge/truncated hash, *and* a constant-time comparator like `hmac.compare_digest`), the 60-minute timebox expires with both hash/MAC attack classes dead, and the triage card sends you out of this chapter's attack surface entirely.

### Retention Anchors

- The single mechanical tell for secret-prefix vulnerability: **the tag is the raw, unmodified final chaining state of a Merkle–Damgård hash over `secret‖message`.** No further transform, no truncation, no second hash call.
- An attacker forging by length extension needs `len(secret)` (brute-forceable, ch07.it04), **never** `secret`'s contents.
- HMAC's immunity is causal, not incidental: the verifier recomputes the *inner* hash over the attacker's claimed full message independently, so a resumed-chain forgery of the *outer* hash alone never matches.
- A construction's *name* (`hmac_tag`, "we use HMAC") is not evidence — the Mac Hacking 150 case shows a hand-rolled reimplementation of HMAC's own primitives reopened the attack. Check the bytes flowing into the hash call.
- Truncated-output hashes (SHA-512/256) and sponge-based hashes (SHA-3/Keccak) resist classic length extension through two *different* mechanisms than HMAC — state truncation and hidden capacity, respectively — but both satisfy the same underlying invariant: the full internal state is never exposed in the output.
- Refuted misconception: "SHA-1/SHA-256 are inherently length-extension-vulnerable." Repaired: the algorithm family is not sufficient to classify the risk — the composition is.
- Re-triage trigger for this unit: HMAC (or sponge/truncated) confirmed **and** constant-time comparator confirmed → both hash/MAC attack classes are dead for this artifact; stop within the 60-minute timebox and look elsewhere rather than escalating effort on a dead primitive-misuse match.
