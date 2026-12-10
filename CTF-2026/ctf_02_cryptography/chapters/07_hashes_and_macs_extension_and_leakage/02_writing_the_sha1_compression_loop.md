## Writing the SHA-1 Compression Loop

### Advance Organizer

**Goal.** Write SHA-1's compression loop yourself, from the RFC 3174 description, so that you control where it starts (the *starting state*, five 32-bit numbers). Then prove it correct against the published test vectors.

**Refresher on prerequisites.**

- *ch07.it01:* a message is padded to a multiple of 64 bytes, and the five 32-bit words that carry from one 64-byte block to the next are the **chaining state** (the digest is that state written out).
- *ch06.it02:* in MT19937 you kept a list of 32-bit words, masked every result to 32 bits, and mixed bits with shifts and XOR.

**New terms (budget: 3).**

- **Message schedule:** one 64-byte block stretched into 80 words, one per round.
- **Round state update:** the rule that rewrites the five state words once per round.
- **Test-vector verification:** checking your code against inputs whose correct outputs are published.

**Use this procedure when** the challenge artifacts show a 160-bit digest (40 hex characters, 20 bytes) and the attack needs SHA-1 to start from a state that is not the standard one. Python's `hashlib` cannot do this. I listed the methods of a `hashlib.sha1()` object: `block_size, copy, digest, digest_size, hexdigest, name, update`. None of them sets the state.

**Environment (observed).** Ubuntu 24.04.5 LTS, Python 3.12.3, standard library only (`struct`, `hashlib`), no pip packages. Your pinned Debian lab image will report a different Python version. SHA-1 is deterministic, so every digest below must match exactly. Record your own `python3 --version` in your predict-then-run transcript.

**Timebox for a novice:** 60–90 minutes. **Stop and re-triage if:** the `abc` vector still fails after 25 minutes of debugging, or you are editing the round formulas without first printing `w[16]`.

> [!question] Entry Prediction  
> You write the loop, but you leave out a single operation: a 1-bit left-rotate inside the schedule. Everything else is correct. For the input `abc`, roughly how many of the 160 output bits will differ from the correct digest?  
> (a) 0–5 bits, because one tiny omission gives a nearly right hash  
> (b) about 80 bits
>
> Commit to an answer before opening the check.

> [!check]- Answer & Why  
> **(b).** I ran exactly this variant: 90 of 160 bits differed. The correct digest is `a9993e364706816aba3e25717850c26c9cd0d89d`. The broken one is `0164b8a914cd2a5e74c4f7ff082c4d97f1edf880`.  
> The loop mixes bits across all 80 rounds, so an early difference spreads into every output word. Random garbage would differ in about 80 of 160 bits, and a "nearly correct" hash lands near that figure.  
> Consequence: there is no "close enough" in hash code. You are right or you are wrong, and the only way to find out is a test vector.

### Conceptual Why + Worked Example

SHA-1 turns one 64-byte block and a starting state into a new state. Three pieces make this work:

1. **Message schedule.** The block gives you only 16 words, but there are 80 rounds. Words 16–79 are built from earlier ones with XOR and a 1-bit rotate. This is the same idea as MT19937's twist: new words come from XORing older ones.
2. **Round state update.** Each round reads the five state words `a b c d e` and one schedule word, then rewrites all five. A round function `f` and a constant `k` change every 20 rounds.
3. **Feed-forward.** After 80 rounds, add the original starting state back in. This addition is what stops anyone from simply running the rounds backwards.

```mermaid
flowchart LR
  B["64-byte block"] --> W["Schedule: 16 words to 80 words"]
  S["Starting state (a,b,c,d,e)"] --> R["80 rounds: update a,b,c,d,e"]
  W --> R
  R --> F["Add starting state back (mod 2^32)"]
  S --> F
  F --> N["New state = next block's starting state, or the digest"]
```

**Worked example: code.** The whole file below passed all four vectors (shown after it). Each decision is explained in the comments.

```python
# sha1_scratch.py  — RFC 3174 §6.1 method 1, injectable starting state
import struct
M  = 0xFFFFFFFF                      # 32-bit mask: same job as MT19937's masking
IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)  # RFC default

def rotl(x, n):                      # rotate, NOT shift: bits wrapping off the top re-enter the bottom
    return ((x << n) | (x >> (32 - n))) & M

def schedule(block):
    w = list(struct.unpack(">16I", block))      # big-endian words (CTF01 struct/endianness)
    for t in range(16, 80):
        w.append(rotl(w[t-3] ^ w[t-8] ^ w[t-14] ^ w[t-16], 1))
    return w

def compress(state, block):
    assert len(block) == 64
    w = schedule(block)
    a, b, c, d, e = state
    for t in range(80):
        if   t < 20: f, k = (b & c) | (~b & M & d),        0x5A827999
        elif t < 40: f, k = b ^ c ^ d,                     0x6ED9EBA1
        elif t < 60: f, k = (b & c) | (b & d) | (c & d),   0x8F1BBCDC
        else:        f, k = b ^ c ^ d,                     0xCA62C1D6
        temp = (rotl(a, 5) + f + e + k + w[t]) & M          # one new word per round
        a, b, c, d, e = temp, a, rotl(b, 30), c, d          # shift the others down
    return tuple((s + x) & M for s, x in zip(state, (a, b, c, d, e)))  # feed-forward

def pad(msg):                        # from ch07.it01
    bitlen = len(msg) * 8
    msg += b"\x80"
    msg += b"\x00" * ((56 - len(msg)) % 64)
    return msg + struct.pack(">Q", bitlen)

def sha1(msg, state=IV):             # state is injectable; default is the standard IV
    data, h = pad(msg), state
    for i in range(0, len(data), 64):
        h = compress(h, data[i:i+64])
    return "".join(f"{x:08x}" for x in h)
```

**Decisions and rejected alternatives**

| Decision | Rejected alternative | Why |
| --- | --- | --- |
| Write `compress` ourselves | `hashlib` | No state setter exists (observed above) |
| Write `compress` ourselves | A pip wrapper such as hashpump | It hides the loop, and when it fails you cannot see why. The goal is to implement the attack from primitives. |
| `& M` after every add | Rely on Python big integers | Python integers never wrap. Without the mask the sums exceed 32 bits. I tried it: the output is still 40 hex digits, so the bug does not announce itself, but it differs from the correct digest in 95 bits. |
| Check against RFC vectors | Eyeball a digest | See the entry prediction: a wrong digest looks exactly as plausible as a right one. |

**Worked example: causal trace for `abc`.** After `pad`, the block is `61626380 00000000 00000000 …` ending in `00000018` (24 bits of message). Printing the schedule gave:

- `w[0] = 0x61626380`, `w[1..3] = 0`, `w[15] = 0x18`
- `w[16] = 0xc2c4c700`, because `w[13] ^ w[8] ^ w[2] ^ w[0]` equals `0x61626380`, and rotating that left by 1 gives `0xc2c4c700`.
- `w[17] = 0`, because all four of its inputs are zero.

Print `w[16]` yourself before debugging anything else. If it differs, the bug is in the schedule. If it matches, look at the rounds.

**Worked example: verification (observed).** The vectors are the RFC 3174 test cases, which RFC 6234 reproduces.

| Message | Length (bytes) | Matches RFC | Matches `hashlib` |
| --- | --- | --- | --- |
| `abc` | 3 | True | True |
| `abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq` | 56 | True | True |
| `a` × 1,000,000 | 1,000,000 | True | True |
| `01234567` × 80 (the 64-character string repeated 10 times) | 640 | True | True |

The digests were `a9993e36…d0d89d`, `84983e44…4670f1`, `34aa973c…34016f` and `dea356a2…4f460452`. The million-`a` run took 0.8 s in pure Python.

### Faded Example

Here is the driver that chains blocks. Fill in the three blanks, then compare with the answer.

```python
def sha1(msg, state=______1______):
    data, h = pad(msg), state
    for i in range(0, len(data), ______2______):
        h = compress(______3______, data[i:i+64])
    return "".join(f"{x:08x}" for x in h)
```

> [!question]  
> Fill in blanks 1, 2 and 3. Then predict: if blank 3 were `state` instead of its correct value, would `sha1(b"abc")` still be right?

> [!check]- Answer & Why
>
> 1. `IV`: the standard start, so ordinary callers get ordinary SHA-1.
> 2. `64`: one block per step.
> 3. `h`: each block starts from the state the previous block produced. This is the chaining state from ch07.it01.
>
> **Prediction:** yes, `abc` would still be right. The padded message is a single 64-byte block, so `h` and `state` are the same value. I ran this bug (the "no chain" variant): `abc` gave `a9993e36…d0d89d`, the correct digest. The 56-byte vector gave `357f42d1f113f5ec8f31484ebfca00d851309acd`, not the correct `84983e44…`. The 56-byte message pads to 128 bytes, which is two blocks. So a chaining bug hides from one-block tests and only shows on a multi-block vector.

### Boundary Conditions & Failure Modes

**Wrong hypothesis to kill: "a nearly correct hash gives a nearly correct digest."** Each row below is one real change that I ran on the input `abc`.

| What I broke | Bits different from correct (of 160) |
| --- | --- |
| One bit of the last round constant (`0xCA62C1D6` → `0xCA62C1D7`) | 79 |
| Dropped the 1-bit rotate in the schedule | 90 |
| Skipped the feed-forward addition | 73 |
| Forgot `& M` on the round sum | 95 |
| *For scale:* the correct hash of `abb` instead of `abc` | 84 |

A one-bit constant error is indistinguishable from changing the input. Do not look for "close" digests. Compare the whole string against a known vector.

**The `abc` vector is necessary but not sufficient.** It exercises all 80 rounds, so schedule, round and feed-forward bugs all show up there. It cannot catch chaining bugs. Always run the 56-byte vector too.

**Dropping the 1-bit rotate gives a different, real algorithm.** That variant is the original 1993 SHA, now called SHA-0. Its digest for `abc` is, as I recall it, the one I saw, `0164b8a9…`. [Unverified: I did not check this against a published SHA-0 vector.] A "wrong" digest can therefore be a correct digest of a different algorithm.

**Stop and re-triage if:**

- you pass vector 1 but fail vector 2 (a chaining bug; see the faded example),
- `w[16]` is not `0xc2c4c700` for `abc` (a schedule bug),
- you have spent over 25 minutes with no vector passing. Re-read RFC 3174 §6.1 and compare it against your file line by line instead of patching.

**Limits of this implementation.** It is for CTF work on short inputs. It is slow in pure Python. The padding function takes only the real message length, and the next unit handles what changes when you need more. The RFC itself is the canonical description of SHA-1. Pure-Python speed and constant-time behaviour were not measured beyond the 0.8 s run above.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Problem (unassisted).** A teammate's implementation prints the correct digest for `abc` but `357f42d1f113f5ec8f31484ebfca00d851309acd` for the 56-byte vector, whose correct digest is `84983e441c3bd26ebaae4aa1f95129e5e54670f1`. (a) Which part of the code is broken? (b) Why did the `abc` test not catch it?
>
> **Transfer.** `hashlib` cannot start from a non-standard state, so you cannot compare your *injected-state* feature to it directly. Design a test, using only things you can run, that proves your function works when started from a state that is not the IV.

> [!check]- Answer & Why  
> **(a)** The block-to-block chaining: each block is being compressed from the starting state instead of from the previous block's output (blank 3 in the faded example). The feed-forward and schedule are fine, since single-block messages come out right.  
> **(b)** `abc` pads to exactly one block, so "previous block's output" and "starting state" are the same thing. The 56-byte message pads to two blocks, so the bug only shows there.
>
> **Transfer.** Use the two-block vector as the test. Compute `h1 = compress(IV, data[:64])`, then `h2 = compress(h1, data[64:])`, where `data = pad(msg)`. Here `h1` is a non-IV state injected into the second call. If `h2` written as hex equals the `hashlib` digest of the same message, then `compress` is correct from at least one non-standard start. It exercises the exact capability the next unit needs.  
> The same habit applied in ch06.it02: you validated MT19937 by comparing its early outputs with a known reference before trusting it. Verify against a known answer before building an attack on top of it.

### Retention Anchors

**Decision triggers**

- A 40-hex-digit (20-byte) digest plus a need to start from a state you choose: write your own `compress`. `hashlib` will not do it.
- Any hash code you write: test vectors first, attack second.

**Invariants**

- Every addition is followed by `& M`. Rotate, never shift.
- Schedule length is 80. Round-function groups are 0–19, 20–39, 40–59 and 60–79.
- Feed-forward adds the *starting* state back in. For single-block messages the starting state is the IV; for later blocks it is the previous block's output.
- Debug order: `w[16]` (`0xc2c4c700` for `abc`), then vector 1, then vector 2.

**Error traps**

- "Close to right" does not exist (79–95 differing bits for each one-change bug above).
- A passing `abc` vector proves nothing about chaining.
- A wrong digest may belong to a real sibling algorithm (SHA-0), not to garbage. Read the round and schedule code before blaming the input.

**Next unit.** ch07.it03 uses this file with a known secret length.
