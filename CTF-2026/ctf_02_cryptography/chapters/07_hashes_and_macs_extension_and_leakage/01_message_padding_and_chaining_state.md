## Message Padding and Chaining State

### Advance Organizer

**Where you are.** Chapters 1–6 attacked *confidentiality*: ciphers that hid data badly (reused keystreams, ECB, CBC padding oracles, guessable generators). Chapter 7 shifts to *authenticity*: a short tag that is supposed to prove a message was not altered and came from someone who holds a key.

**What you already own.**

- ch00.it06: a byte string is one large number, so a length like 24 is just a number that can be written in 8 bytes.
- ch04.it01: PKCS#7 fills the last 16-byte block with copies of a byte that states how many were added.
- ch01.it01: a hash is a fixed-size fingerprint with no key and no decryption.

**The problem this unit solves.** Cryptopals challenge 28 (Set 4, "Implement a SHA-1 keyed MAC") asks you to write SHA-1 yourself and build a MAC (message authentication code, a keyed tag over a message) from it. A hash implementation fed wrongly-padded bytes does not crash. It silently prints a wrong digest. So before any mixing code exists, you must be able to produce, by hand, the exact bytes SHA-1 consumes.

**Three new ideas (and only three):**

1. **Length-encoded padding**: SHA-1 pads with a marker, zeros, and the message's own length in bits.
2. **Chaining state as digest**: the 20-byte output *is* the hash's internal state after the last block.
3. **Secret-prefix MAC**: the tag is `SHA1(key || message)`, with `||` meaning "followed by".

Vocabulary: a **block** is the 64-byte (512-bit) chunk SHA-1 consumes at a time. The **state** is five 32-bit numbers (20 bytes) that the hash updates after each block.

> [!question] Entry Prediction  
> SHA-1 pads the 3-byte message `abc` (`61 62 63`) up to one 64-byte block. Commit to a guess for the **last 8 bytes** of that block:  
> (A) `3d 3d 3d 3d 3d 3d 3d 3d`, (B) eight `00` bytes, or (C) a number computed from the message.  
> If (C), what number?

> [!check]- Answer & Why  
> (C). The last 8 bytes are `00 00 00 00 00 00 00 18`: the message length in **bits** ($3 \times 8 = 24 = \texttt{0x18}$), written as a big-endian 8-byte number. (A) is what your PKCS#7 instinct predicts: a count of padding bytes, here 61 = `0x3d`. SHA-1 records the *message's* length, not the padding's. Hold both numbers in mind; the misconception repair below runs the experiment that separates them.

---

### Concrete-to-Abstract Model

**Concrete case: `abc`.** The padded block, byte by byte:

| Offset | 0–2 | 3 | 4–55 | 56–63 |
| --- | --- | --- | --- | --- |
| Bytes | `61 62 63` | `80` | 52 × `00` | `00 00 00 00 00 00 00 18` |
| Role | message | end marker | filler | bit length, big-endian |

Why each part exists:

- **`80`** is the bits `1000 0000`: a single 1-bit marking "message ended here," padded out to a whole byte. It makes `abc` and `abc` + `00` produce different blocks.
- **Zeros** fill the block until exactly 8 bytes remain.
- **The length** fills those last 8 bytes. FIPS 180-4, the NIST standard that defines SHA-1, requires it. The visible effect: messages of different lengths always end in different final bytes.

**The rule as arithmetic.** With message length $L$ bytes, the zero count is the remainder

$$
z = (55 - L) \bmod 64
$$

and the padded length is $L + 1 + z + 8$, always a multiple of 64. Check: $L=3$ gives $z=52$ (matches the table).

**Representational view: chaining.** Long messages become several blocks. The state is carried from block to block:

```mermaid
flowchart LR
  IV["fixed start state: 5 words"] --> M1["mix block 1"]
  B1["block 1: 64 bytes"] --> M1
  M1 --> S1["state after block 1"]
  S1 --> M2["mix block 2"]
  B2["block 2: 64 bytes"] --> M2
  M2 --> S2["state after last block = the digest"]
```

**Invariant.** Every block is 64 bytes. The padded stream ends with the 8-byte big-endian bit length. The digest is the state after the last block, written as five 32-bit words. This unit treats the "mix" step as a sealed box; ch07.it02 writes it.

---

### Worked → Faded Practice + Misconception Repair

#### Worked example A: pad `abc` by hand, then check against the real hash

**Lab card.** Observed on Ubuntu 24.04.5 LTS (the authoring sandbox), `python3` 3.12.3, `libssl3t64` 3.0.13-0ubuntu3.16. [Unverified] on the pinned Debian lab image: I did not run it there. Digests are fixed by the algorithm, so they must match; only version strings will differ. Record yours.  
**Timebox for a novice:** 25 minutes. **Stop and re-triage if:** after 15 minutes your padded length is not a multiple of 64, or your last 8 bytes do not equal $8L$ in big-endian. Check byte order first; it is the commonest bug. Then print the length in hex and compare by hand.

`pad.py` (the function that builds the padding, plus the PKCS#7 version from ch04.it01 widened to 64-byte blocks):

```python
import hashlib

def sha1_pad(msg: bytes) -> bytes:
    bit_len = 8 * len(msg)
    out = msg + b"\x80"
    while len(out) % 64 != 56:
        out += b"\x00"
    out += bit_len.to_bytes(8, "big")
    assert len(out) % 64 == 0
    return out

def pkcs7_pad(msg: bytes, block=64) -> bytes:
    n = block - (len(msg) % block)
    return msg + bytes([n]) * n

if __name__ == "__main__":
    m = b"abc"
    print("hashlib  :", hashlib.sha1(m).hexdigest())
    p = sha1_pad(m)
    print("sha1 pad :", len(p), p.hex())
    q = pkcs7_pad(m)
    print("pkcs7 pad:", len(q), q.hex())
```

**Predict, then run** (`python3 pad.py`). Observed:

```
hashlib  : a9993e364706816aba3e25717850c26c9cd0d89d
sha1 pad : 64 61626380000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000018
pkcs7 pad: 64 6162633d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d
```

Both candidates are 64 bytes and both start with `616263`. So far nothing separates them.

#### Misconception repair: "hash padding is PKCS#7"

**Wrong hypothesis (H):** SHA-1 pads with PKCS#7 at a 64-byte block size.

**Cheapest falsifying test:** feed each padded block into the *same* mixing step, starting from SHA-1's fixed start state. H predicts the PKCS#7 block reproduces the real digest. `hashlib` cannot do this, because it pads again internally. So use `block.py`, a **sealed black box** around OpenSSL's `SHA1_Transform`, the free equivalent for a mixing step you have not written yet. Do not read its internals now.

```python
# block.py -- sealed: mix(state, block) -> new state. ch07.it02 replaces it.
import ctypes, ctypes.util, struct
_lib = ctypes.CDLL(ctypes.util.find_library("crypto") or "libcrypto.so.3")

class _Ctx(ctypes.Structure):
    _fields_ = [("h", ctypes.c_uint32 * 5), ("Nl", ctypes.c_uint32), ("Nh", ctypes.c_uint32),
                ("data", ctypes.c_uint32 * 16), ("num", ctypes.c_uint32)]

IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)

def mix(state, block):
    assert len(state) == 5 and len(block) == 64
    c = _Ctx()
    for i, w in enumerate(state):
        c.h[i] = w
    _lib.SHA1_Transform(ctypes.byref(c), block)
    return tuple(c.h)

def state_hex(state):
    return struct.pack(">5I", *state).hex()
```

`compare.py` (same lab card as above):

```python
import hashlib
from pad import sha1_pad, pkcs7_pad
from block import mix, IV, state_hex
m = b"abc"
print("hashlib      :", hashlib.sha1(m).hexdigest())
print("state (sha1 pad) :", state_hex(mix(IV, sha1_pad(m))))
print("state (pkcs7 pad):", state_hex(mix(IV, pkcs7_pad(m))))
s = mix(IV, sha1_pad(m))
print("five words   :", [hex(w) for w in s])
```

Observed:

```
hashlib      : a9993e364706816aba3e25717850c26c9cd0d89d
state (sha1 pad) : a9993e364706816aba3e25717850c26c9cd0d89d
state (pkcs7 pad): b0246264e7be7024f6cf3c81e9362f900314d1ec
five words   : ['0xa9993e36', '0x4706816a', '0xba3e2571', '0x7850c26c', '0x9cd0d89d']
```

**Verdict.** H is dead: the PKCS#7 block gives `b0246264…`, a digest mismatch, while the length-encoded block reproduces `a9993e36…` exactly. The last bytes differ in kind as well as value:

|  | PKCS#7 (ch04.it01) | SHA-1 padding |
| --- | --- | --- |
| Final bytes encode | how many bytes were added (`3d` = 61) | the message's length in bits (`0x18` = 24) |
| Can be stripped to recover the message | yes, that is its job | not needed; nothing is decrypted |
| Spare room | none; the pad is the filler | exactly 8 bytes reserved |

**If `SHA1_Transform` is not exported on your image:** stop. Do not substitute an unrecorded pip package. Keep the `hashlib` comparison and finish this unit's other checks. ch07.it02 supplies the mixing step by hand.

**Chaining state as digest, observed.** The last line shows the digest's 40 hex characters are five 32-bit words, the state after the only block. The digest and the state are the same twenty bytes. Later units in this chapter rely on that fact; for now, just see it.

> [!question] Faded step: a message that does not fit  
> Message: 56 bytes of `A`. Before running anything, predict (1) the padded length in bytes, (2) the last 8 bytes, (3) how many `00` filler bytes there are in total.

> [!check]- Answer & Why  
> (1) 128. $56 + 1 = 57$ bytes leaves only 7 bytes in block 1, short of the 8 the length needs, so the length spills into a second block. (2) $8 \times 56 = 448 = \texttt{0x1c0}$, so `00000000000001c0`. (3) $z = (55 - 56) \bmod 64 = 63$: 7 in block 1, 56 in block 2. Observed (same lab card):
>
> 
>
```
56-byte msg padded length: 128
block 1 tail: 8000000000000000 | block 2 head: 0000000000000000 | block 2 tail: 00000000000001c0
after block 1 : 373c901538f92aca832641c4ccf2e24ab0a17a34
after block 2 : 6b45e3cf1eb3324b9fd4df3b83d89c4c2c4ca896
hashlib      : 6b45e3cf1eb3324b9fd4df3b83d89c4c2c4ca896
```
>
> The boundary table (also observed) shows where SHA-1 and PKCS#7-at-64 disagree on length: at 56–63 bytes SHA-1 needs 128 but PKCS#7 needs 64, and at 120 bytes SHA-1 needs 192 but PKCS#7 needs 128.
>
> 
>
```
len  sha1_pad_len  pkcs7_64_len
0    64            64
55   64            64
56   128           64
63   128           64
64   128           128
119  128           128
120  192           128
```
>
> After block 1 the state is a leftover, not a digest. Only the state after the *last* block is.

#### Worked example B: the secret-prefix MAC

**Definition.** A **secret-prefix MAC** puts the key in front: $\text{tag} = \text{SHA1}(\text{key} \,\|\, \text{message})$. Cryptopals 28 asks you to build this and verify by experiment that editing the message changes the tag, and that guessing a tag without the key fails. This chapter keeps asking whether that second belief is as safe as it looks.

**Recognition: the artifact that triggers this reading.**

| Artifact | Reading | Alternative rejected, and why |
| --- | --- | --- |
| Tag is 40 hex characters (20 bytes) for any message length | SHA-1-sized digest | MD5 gives 32 hex, SHA-256 gives 64 hex |
| Tag size does not grow with the message | digest or tag | encryption: ciphertext length tracks plaintext length |
| Code or spec shaped like `sha1(key + data)` | secret-prefix MAC | a plain hash: no secret appears in the input |

**Run** (demo key `YELLOW SUBMARINE`, chosen by me; it is *not* from the challenge). Same lab card; code used `hashlib.sha1(key + msg)` and `sha1_pad(key + msg)`. Observed:

```
tag SHA1(key||msg): e1bc019fc3c66d0b0b187323d77ebf09449765ae
padded (key||msg) length: 64 last 8: 0000000000000098 bits = 152
state check: e1bc019fc3c66d0b0b187323d77ebf09449765ae
tag of abd: a9a7b87ba546a2f7c1cc21c4a161ae8b9ebfe333
```

Reading it: the key and message total 19 bytes, which is 152 bits, `0x98`, fitting one block. Changing one message byte (`abc` to `abd`) changes the whole tag, as challenge 28 expects. The "state check" line repeats the chaining point: the tag equals the state after the final block.

---

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: cause  
> A teammate pads with PKCS#7 at 64 bytes, feeds the block to the mixing step, and gets `b0246264…` for `abc`. Without running anything, state two separate reasons the result differs from `a9993e36…`.

> [!check]- Answer & Why  
> (1) The padding *bytes* differ: PKCS#7 fills with `3d` ×61, while SHA-1 uses `80`, zeros, then a length. Different input block, different state. (2) The final 8 bytes differ in meaning, a count of padding bytes (61) versus the message length in bits (24). Either difference alone is enough to change the output, because the mixing step reacts to every input byte.

> [!question] Exit Check 2: transfer  
> A challenge computes a tag over `key || message` where the key is 16 bytes and the message is 48 bytes. (a) How many blocks does SHA-1 process? (b) What does the final block look like? (c) How many blocks would PKCS#7-at-64 use?

> [!check]- Answer & Why  
> Total $L = 64$ bytes, exactly one full block of data. (a) 2: the data block, then a padding-only block, because the `80` marker and the length cannot fit in a block already full. (b) `80`, then $z = (55 - 64) \bmod 64 = 55$ zeros, then `0000000000000200` ($8 \times 64 = 512$). Observed (same lab card, using `K`×16 and `M`×48 as stand-ins):
>
> 
>
```
64-byte case padded len: 128 | block 2: 80000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000200
mix result: 3bc4516d5681d766e31c06bdcdd181a305a3eb99
hashlib   : 3bc4516d5681d766e31c06bdcdd181a305a3eb99
```
>
> (c) PKCS#7 also uses 2 blocks here (a full block gets a whole extra block of `40`). The counts agree at this length, but the bytes still differ. The 56–63 range in the earlier table is where even the counts diverge.

---

### Retention Anchors

**Core primitives**

- SHA-1 block = 64 bytes; padded stream = message, `80`, $z = (55 - L) \bmod 64$ zeros, 8-byte big-endian bit length.
- Digest = five 32-bit words = the state after the last block.
- Secret-prefix MAC = $\text{SHA1}(\text{key} \,\|\, \text{message})$; the 40-hex-character tag is the trigger.

**Causal edges**

- The length field is why different message lengths never share a final block.
- Wrong padding changes the input bytes, so the digest changes without any error message.
- A PKCS#7 count (what was added) and a SHA-1 length (what the message was) are different quantities that merely occupy the same last bytes.

**Boundary conditions**

- $L \bmod 64 \in [56, 63]$: padding spills into an extra block.
- $L \bmod 64 = 0$: a whole padding-only block follows.
- Bits, not bytes, in the length field, and big-endian.
- Re-triage when your padded length is not a multiple of 64 or your last 8 bytes do not equal $8L$.

**Spiral link:** ch04.it01 (block boundaries, PKCS#7). Next: ch07.it02 replaces the sealed mixing box with code you write.
