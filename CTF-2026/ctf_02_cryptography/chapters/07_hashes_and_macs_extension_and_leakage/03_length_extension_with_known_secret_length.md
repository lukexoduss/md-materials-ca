## Length Extension With Known Secret Length

### Advance Organizer

**Goal:** You are handed a MAC construction of the form `tag = H(secret || message)`, where `H` is a Merkle–Damgård hash (SHA‑1 here), the attacker knows `message`, `tag`, and the **exact byte length** of `secret` (not the bytes themselves). Forge a valid `tag'` for `message || glue || extension` — an attacker-chosen suffix — without ever learning `secret`.

**Direct prerequisite (refresher):** ch07.it02 built the SHA‑1 compression loop — a function `sha1_compress(block, h0..h4) -> h0..h4` that takes a 64‑byte block plus five 32‑bit state words and returns updated state words; `sha1()` itself is just that loop called once per block, seeded with the fixed IV `(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)`. We reuse that function unchanged.

**Detection artifact — when this applies:** you have a *secret-prefix MAC* (established, ch07.it01/ch07.it02 spiral) where the published tag is the **raw final chaining state** of a Merkle–Damgård hash, nothing more — no truncation, no second hash wrapping it, no per-message salt mixed in after the fact. If the tag is exactly `H(secret||message)` and nothing else touches it, the misuse class is length extension. Confirm with the **length and common-divisor test** (established): tag length matches the hash's native output size (20 bytes/40 hex for SHA‑1), and the server's documented construction is literally prefix concatenation.

**Alternatives rejected:** (1) brute-force the secret and hash from scratch — rejected, infeasible for any real secret length/entropy; (2) try to invert the hash to recover intermediate state — rejected, that's not needed, the *tag itself already is* the state; (3) treat this as a confidentiality break and try to read `secret` — rejected, this attack only forges *authenticity*, it never recovers secret bytes.

**Timebox:** 25–35 minutes for a novice to implement, including the self-test against `hashlib`. **Stop and re-triage if** past ~45 minutes you're still getting a tag mismatch — re-verify your `sha1_compress` against ch07.it02's test vectors *first* before touching any new code here; a silent compression-loop bug will masquerade as a length-extension bug.

---

> [!question] Entry Prediction  
> Suppose you take the known `message`, glue on your `extension` bytes, and just compute `SHA1(message || extension)` locally — forgetting about the secret and padding entirely — then send `message || extension` with that as the tag. Will the server accept it? Why or why not?

> [!check]- Answer & Why  
> It fails. The server computes `SHA1(secret || message || extension)`, which starts from the real IV and folds in `secret` as the very first bytes. Your local computation `SHA1(message || extension)` started from the IV too, but *never saw `secret` at all* — it's a completely different byte stream from a completely different starting point. The two hashes have no reason to agree, and they won't. **This kills the hypothesis "appending data requires knowing the secret only in the sense of typing it in somewhere"** — appending data *that the server will hash correctly* requires either the secret, or a way to reproduce the server's internal state without it. That's exactly what's next.

---

### Conceptual Why + Worked Example

**Why it works.** A Merkle–Damgård hash processes fixed-size blocks through a compression function `(state, block) -> state'`, seeded with a fixed public IV, and the final digest *is* the last state — for SHA‑1, the digest's 20 bytes are literally `h0‖h1‖h2‖h3‖h4` with no final transform. The compression function has no memory of *how* it arrived at a given state — it cannot tell the difference between "this state came from genuinely processing `secret||message`" and "this state was just loaded in from a published digest." That blindness is the entire vulnerability.

This gives us three new pieces, which we budget carefully (only these three are new in this unit):

| New term | Meaning |
| --- | --- |
| **Digest-to-state reload** | Splitting a published digest back into its five 32-bit words and feeding them into `sha1_compress` as the *starting* state, instead of the fixed IV. |
| **Glue padding** | The exact SHA‑1 padding (`0x80`, zero bytes, 8-byte bit-length) that the server's hash call would have inserted right after `secret||message` — the attacker must reconstruct these bytes byte-for-byte *without* knowing `secret`, which is possible because padding depends only on **total length**, a public, knowable quantity once the secret's length is known. |
| **Adjusted total length** | When computing the *second* padding (the one that finalizes the forged tag, after the extension), the bit-length field must reflect `secret_len + len(message) + len(glue) + len(extension)` — the *whole* byte stream the server will eventually hash — not just the extension's own length. |

**Worked example — Cryptopals Set 4, Challenge 29** (retired, publicly archived: "Break a SHA-1 keyed MAC using length extension"). Toy secret `key = b"YELLOW SUBMARINE"` (16 bytes — length *known* to the attacker in this unit; *guessing* an unknown length is ch07.it04's problem, out of scope here). Known message is the challenge's own cookie string; goal extension is the challenge's own target, `;admin=true`.

Lab image: Debian 12 (bookworm) slim · python3 3.11 · stdlib only (`hashlib` is used solely as an independent cross-check standing in for "the server," never inside the attack code itself).

```python
# New code for this unit — sha1_compress(chunk, h0..h4) and sha1_pad(n)
# (padding-length formula) already exist from ch07.it01/ch07.it02.

def state_from_digest(digest):
    return struct.unpack('>5I', digest)          # digest-to-state reload

def glue_padding(total_len_bytes):
    return sha1_pad(total_len_bytes)              # same formula, reused

def length_extend(original_digest, secret_len, known_message, extension):
    forged_prefix_len = secret_len + len(known_message)
    glue = glue_padding(forged_prefix_len)
    h = state_from_digest(original_digest)        # reload, not the IV
    new_total_len = forged_prefix_len + len(glue) + len(extension)  # adjusted total length
    tail = extension + sha1_pad(new_total_len)
    for i in range(0, len(tail), 64):
        h = sha1_compress(tail[i:i+64], *h)
    return glue + extension, struct.pack('>5I', *h)
```

Run against the real artifact:

```
key = b"YELLOW SUBMARINE"           len(key) = 16
msg = b"comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon"
                                     len(msg) = 77
extension = b";admin=true"

server_mac (hex) = 08cb9f974e3141954f5b09a648fac55f20427d57
glue+extension length = 46 bytes
forged_mac (hex)      = a031e37757a34f714a82b2ee3dcf93ba1dfebea5

server recheck: hashlib.sha1(key + forged_message).hexdigest()
             = a031e37757a34f714a82b2ee3dcf93ba1dfebea5
MATCH: True
```

**Inline rationale on the numbers:** `secret_len + len(msg) = 93`. Glue padding = `0x80` + 26 zero bytes + an 8-byte length field holding `93*8 = 744 = 0x02e8` — that length field encodes *only* the original 93 bytes, because that's the length the server's own padding step would have recorded at that point; the attacker never pads for the extension bytes themselves, the server's hash call does that automatically when it processes `secret||forged_message`.

```mermaid
flowchart TB
  subgraph Attacker["Attacker (no secret)"]
    A1["digest = SHA1(secret‖msg)
(published tag)"] --> A2["reload state
h0..h4 = split(digest)"]
    A2 --> A3["glue = pad(secret_len+len(msg))"]
    A3 --> A4["continue compress(extension + pad(adjusted_total_len))"]
    A4 --> A5["forged_tag"]
  end
  subgraph Server["Server (has secret)"]
    S1["receives msg‖glue‖extension + forged_tag"] --> S2["recompute SHA1(secret‖msg‖glue‖extension)"]
    S2 --> S3["blocks: [secret‖msg] [glue] [extension‖pad]"]
    S3 --> S4["same final state
(because glue made step1 block-aligned)"]
  end
  A5 -. "must equal" .-> S4
```

The diagram's point: the attacker's compression chain and the server's compression chain process **the same sequence of 64-byte blocks** from the point the glue padding lands, just from two different starting places (reload vs. true IV) that happen to coincide — because that's what a digest *is*.

---

### Faded Example

Same real challenge, same message and extension, but now `secret_len = 9` instead of 16. Fill in the blanks.

```
prefix_len = secret_len + len(msg) = 9 + 77 = ____(a)____
pad_len formula: (56 - (prefix_len + 1) % 64) % 64 = ____(b)____
glue length = 1 + pad_len + 8 = ____(c)____
length field inside glue (hex) = struct.pack('>Q', prefix_len*8) = ____(d)____

server_mac (given) = 97d686f97ccfca60754e75c7491700b9be33ce03
forged_mac (your computed value)  = ____(e)____
```

> [!check]- Answer & Why  
> (a) `86`. (b) `(m+1)=87, 87%64=23, 56-23=33` → pad_len `= 33`. (c) `1+33+8 = 42`. (d) `86*8 = 688 = 0x02b0`, packed big-endian 8 bytes `= 00000000000002b0`. (e) `d3e8ca223aaedee0b3d05eb3b505f52ac039c254` — confirmed against `hashlib.sha1(secret+forged_message)` with the real (attacker-unknown) secret bytes: **MATCH**.  
> **Why:** every quantity here is a pure function of *lengths*, never of secret *content* — that's the whole trick. Get the arithmetic on `prefix_len` right and the rest follows mechanically.

---

### Boundary Conditions & Failure Modes

- **Secret length must be exact, not approximate.** Off by even one byte and `glue_padding` is wrong, so the server's real block boundaries diverge from the attacker's assumed ones from that point on — every subsequent compressed word differs, and the forged tag fails outright (no partial credit). If the secret length is *unknown*, you must search over candidate lengths — that mechanism is intentionally **out of scope here** (ch07.it04, next unit).
- **The attacker must know the full prior message exactly**, including any bytes the server quietly wraps around user input (fixed prefixes/suffixes it adds before hashing). Unknown wrapper bytes you can't account for break the length and content assumptions this attack depends on.
- **Only works when the published tag is the bare chaining state** with nothing else done to it. If the construction nests or further transforms the hash output before exposing it as the tag, the reload step has nothing valid to reload — that family of fixes is a forward topic, not covered here.
- **This forges authenticity only** — it never discloses a single byte of `secret`. Don't confuse "I can make the server accept more data" with "I broke confidentiality."
- **Padding-boundary spill:** when `(secret_len + len(message)) % 64 == 56`, the glue padding balloons to consume a nearly-full extra 64-byte block (63 zero bytes) before the length field can land — the minimum content length that no longer fits padding in the *current* block. Miscounting around this boundary is the single most common off-by-one in this attack; verify against ch07.it01's padding formula before trusting any constant result.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Same real message and extension as above. `secret_len = 20`. Compute `prefix_len`, glue length, and the forged tag. The real (attacker-unknown) secret bytes, for your own verification only, happen to make `server_mac = a8b606f8499a04b4595e8393fdabe7688b7f7b2e`.

> [!check]- Answer & Why  
> `prefix_len = 97` (`97 % 64 = 33`). `(m+1)=98, 98%64=34, pad_len=(56-34)%64=22`. Glue length `= 1+22+8 = 31`. Length field `= 97*8 = 776 = 0x0308`. Forged tag `= 52c0959148c7280692e6dd7cfd992010bd4e80d9`, verified by `hashlib.sha1(secret+forged_message)` against the real secret: **MATCH**.

> [!question] Novel transfer case  
> `secret_len = 43` this time — chosen so `prefix_len % 64 == 56` exactly, the padding-boundary edge noted above. Predict whether the glue padding will fit in the remainder of the current block or spill into a whole new one, then compute the glue length.

> [!check]- Answer & Why  
> `prefix_len = 120`, `120 % 64 = 56`. `(m+1)=121, 121%64=57, pad_len=(56-57)%64 = -1%64 = 63`. Glue length `= 1+63+8 = 72` — **it spills**: 56 real data bytes were already sitting in the second block, so `0x80` alone pushes past the 56-byte cutoff, forcing padding to fill out that block (8 more bytes) *and* consume an entire third block (64 bytes) just to carry the 8-byte length field. Forged tag `= ec9839183a27560bde456cb2d57b49cc40870059`, verified **MATCH** against the real secret. This is exactly the boundary condition flagged above, confirmed numerically rather than just asserted.

---

### Retention Anchors

- **Decision trigger:** tag `== H(secret||message)` raw, with no further transform → length extension applies; reach for digest-to-state reload, not key recovery.
- **Invariant:** a digest *is* a chaining state; the compression function cannot distinguish "genuinely derived" state from "reloaded" state — this is the entire exploit surface.
- **Invariant:** every padding/length calculation here is a pure function of *public lengths* (secret length + message length), never of secret content.
- **Common error trap:** using the *extension's own* length instead of the *adjusted total length* (secret+msg+glue+extension) in the final padding — produces a plausible-looking but wrong tag.
- **Common error trap:** forgetting that the glue padding is part of the bytes you *send*, while the final padding computed during forging is internal-only and never transmitted.
- **Re-triage anchor:** tag mismatch with correct-looking logic → suspect `sha1_compress` itself before suspecting the length-extension logic; re-run ch07.it02's test vectors first.
