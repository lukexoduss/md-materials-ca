## Block Boundaries and PKCS#7 Padding

### Advance Organizer

**Goal.** Write `pkcs7_pad` and a strict `pkcs7_unpad` from bytes and remainders only (Cryptopals Set 2, challenges 9 and 15), and predict the padded length of any input, including inputs that are already block-aligned.

**What you already have.**

- *ch03.it01:* a block cipher is a keyed permutation of exactly 16 bytes. CTR mode got around this by XOR-ing a keystream and cutting it to the message length, so ciphertext length equals plaintext length.
- *ch00.it04:* byte arithmetic wraps around, which is a remainder. The additive inverse of $a$ is the value that brings $a$ back to $0$ after wrapping.

**Why this unit exists.** Starting in this chapter, plaintext goes straight into the cipher call in 16-byte pieces. A message of 17 or 30 bytes does not fit that shape, so we need a reversible, keyless rule that extends it to a whole number of blocks.

**New terms (three).**

| Term | Plain meaning |
| --- | --- |
| **Block partitioning** | Cutting a byte string into consecutive pieces of exactly 16 bytes. `data[0:16]`, `data[16:32]`, and so on. |
| **PKCS#7 pad value** | $n = 16 - (\text{len} \bmod 16)$, so $n \in \{1,\dots,16\}$. Append $n$ copies of the byte whose value is $n$. |
| **Strict padding validation** | On removal, check the length, the range of $n$, and that all $n$ trailing bytes equal $n$. If any check fails, reject the input. |

**Where you see it.**

- Source code that calls a block cipher on arbitrary-length input.
- A decrypted blob whose tail is a run of identical low bytes such as `\x04\x04\x04\x04`.

**Timebox (novice).** 30–40 minutes for the whole unit. Stop and re-triage if you spend more than 20 minutes on `pkcs7_unpad` or if test vector 2 or 3 below is *accepted*. See Boundary Conditions.

---

> [!question] Entry Prediction  
> The first design most people try is: "Only pad when needed. If the data is already a multiple of 16 bytes, leave it alone."  
> You pad `b"YELLOW SUBMARINE"` (exactly 16 bytes) with that rule. Then a friend pads the 15-byte string `b"A"*15` with the same rule. Predict:
>
> 1. What does your friend's result look like?
> 2. Suppose the 16-byte input had been `b"A"*15 + b"\x01"` (an unpadded, real message). Can the receiver tell it apart from your friend's padded result?
>
> > [!check]- Answer & Why
> >
> > 1. 15 bytes is one short of a block, so one byte is added, with value 1. Result: `AAAAAAAAAAAAAAA\x01`.
> > 2. No. The 16-byte real message `A`×15 + `\x01` is *byte-for-byte identical* to your friend's padded 15-byte message. The receiver sees the same 16 bytes and has to guess whether the last byte is data or padding. The scheme is not reversible, so "aligned input needs no padding" is false. The worked example below confirms it with real output.

---

### Conceptual Why + Worked Example

**Why a fixed rule.** The receiver has no key-free way to know the original length, so the length has to be recoverable from the padded bytes themselves. PKCS#7 does this by making the *last byte* say how many bytes to remove. For that to always work, every message must be padded, with no exceptions, so the last byte is always a pad count.

**Why $n$ runs from 1 to 16 and never 0.** The gap to the next block boundary is the additive inverse of the length mod 16, which is `(-len) % 16`. That gap is $0$ exactly when the input is aligned. PKCS#7 deliberately replaces that $0$ with $16$, a full extra block, so the last byte is always a valid count. This is the wraparound from ch00.it04, with one value remapped.

```mermaid
flowchart TD
  A["Input bytes"] --> B{"len > 0 and len % 16 == 0 ?"}
  B -- no --> R1["REJECT: length"]
  B -- yes --> C["n = last byte"]
  C --> D{"1 <= n <= 16 ?"}
  D -- no --> R2["REJECT: range"]
  D -- yes --> E{"last n bytes all equal n ?"}
  E -- no --> R3["REJECT: pad bytes"]
  E -- yes --> F["return data without last n bytes"]
```

#### Worked example 1: Cryptopals challenge 9 and the aligned case

*Artifact:* Cryptopals Set 2, challenge 9 ("Implement PKCS#7 padding"). It is a published exercise set, not a live competition. The target: pad `"YELLOW SUBMARINE"` to 20 bytes.

*Environment (observed):* Ubuntu 24.04.5 LTS, Python 3.12.3, standard library only, no packages installed. The code uses nothing version-sensitive, so on a Debian image `apt install python3` should behave identically (bookworm ships Python 3.11). I did not run it on Debian.

```python
# pkcs7.py
def pkcs7_pad(data: bytes, block: int = 16) -> bytes:
    assert 1 <= block <= 255
    n = block - (len(data) % block)      # always 1..block, never 0
    return data + bytes([n]) * n
```

```python
# t1.py  -- predict first, then run: python3 t1.py
from pkcs7 import *
print(pkcs7_pad(b"YELLOW SUBMARINE", 20))
x = pkcs7_pad(b"YELLOW SUBMARINE")
print(len(x), x)
for d in (b"A"*15, b"A"*16, b"A"*17, b"A"*31, b"A"*32):
    p = pkcs7_pad(d)
    print(len(d), len(d)%16, p[-1], len(p), len(p)//16)
```

Observed output:

```
b'YELLOW SUBMARINE\x04\x04\x04\x04'
32 b'YELLOW SUBMARINE\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10'
15 15 1 16 1
16 0 16 32 2
17 1 15 32 2
31 15 1 32 2
32 0 16 48 3
```

**Reading it, with the reasoning.**

- Block size 20, input length 16. $16 \bmod 20 = 16$, so $n = 20 - 16 = 4$, and four `\x04` bytes are added. This matches the challenge's expected answer.
- Block size 16, input length 16. $16 \bmod 16 = 0$, so $n = 16 - 0 = 16$. The input is *aligned* and still gains a whole extra block of `\x10`, so the length goes 16 → 32.
- Columns in the table: input length, remainder, pad value, padded length, block count. Rows 2 and 5 are the aligned cases. Both jump up by a full block, while rows 1 and 4 (remainder 15) gain just one byte.

| Input length | `len % 16` | Pad value $n$ | Padded length | Blocks |
| --- | --- | --- | --- | --- |
| 15 | 15 | 1 | 16 | 1 |
| 16 | 0 | 16 | 32 | 2 |
| 17 | 1 | 15 | 32 | 2 |
| 31 | 15 | 1 | 32 | 2 |
| 32 | 0 | 16 | 48 | 3 |

**Rule to memorise:** padded length $= 16 \cdot (\lfloor \text{len}/16 \rfloor + 1)$. Padding *always* adds between 1 and 16 bytes.

#### Worked example 2: the failed path (killing the hypothesis)

*Wrong hypothesis:* "Aligned plaintext needs no padding." I implement the tempting version, which is the plain wraparound `(-len) % 16`, and test it against the collision from the Entry Prediction.

```python
# pkcs7.py (continued) -- the tempting, wrong version
def wrap_pad(data: bytes, block: int = 16) -> bytes:
    n = (-len(data)) % block             # 0 when aligned -> nothing appended
    return data + bytes([n]) * n

def naive_unpad(data: bytes) -> bytes:
    return data[:-data[-1]]
```

```python
# t2.py (excerpt)
from pkcs7 import *
a  = b"A"*15 + b"\x01"       # 16 bytes, aligned, a genuine message
b_ = b"A"*15                 # 15 bytes
print("wrap_pad aligned:", len(wrap_pad(b"A"*16)), " wrap_pad 15:", wrap_pad(b_))
print(a == wrap_pad(b_), a == pkcs7_pad(b_))
print("pkcs7_pad(a) len:", len(pkcs7_pad(a)), "roundtrip:", pkcs7_unpad(pkcs7_pad(a)) == a)
print("unpad(wrap_pad(a)) :", naive_unpad(wrap_pad(a)), " (a was 16 bytes)")
```

Observed output:

```
wrap_pad aligned: 16  wrap_pad 15: b'AAAAAAAAAAAAAAA\x01'
True True
unpad(wrap_pad(a)) : b'AAAAAAAAAAAAAAA'  (a was 16 bytes)
pkcs7_pad(a) len: 32 roundtrip: True
```

**Evidence that kills the hypothesis.** Two different plaintexts (15 bytes, and 16 bytes ending in `\x01`) produce identical padded bytes under `wrap_pad`. Unpadding then silently deletes the real last byte of `a` and returns 15 bytes. True PKCS#7 gives `a` a full extra block, and the round trip is exact.

**Alternatives rejected.**

- *Pad with zero bytes:* breaks for any message that legitimately ends in `\x00`.
- *Pad only when unaligned:* the collision above.
- *Append only a length byte:* fails for lengths over 255 and still needs an alignment rule.

---

> [!question] Check before moving on (Worked-Example Prediction)  
> Using only the rule $n = 16 - (\text{len} \bmod 16)$, predict the padded length and the last byte for a 47-byte input and for a 48-byte input.
>
> > [!check]- Answer & Why
> >
> > - 47: $47 \bmod 16 = 15$, so $n = 1$, padded length 48 (3 blocks), last byte `\x01`.
> > - 48: $48 \bmod 16 = 0$, so $n = 16$, padded length 64 (4 blocks), last byte `\x10`.
> >
> > An increase of one byte of input moved us from 3 blocks to 4. Aligned input always adds a *full* block.

---

### Faded Example

Now the removal side. The target is challenge 15's three published test vectors. In each, the first 12 bytes are `ICE ICE BABY`, followed by 4 pad-position bytes.

```python
def pkcs7_unpad(data: bytes, block: int = 16) -> bytes:
    if len(data) == 0 or len(data) % block != 0:
        raise ValueError("length is not a positive multiple of block")
    n = data[-1]
    if n < 1 or n > block:
        raise ValueError("pad value out of range 1..block")
    if _____________________________:            # fill in: the equality check
        raise ValueError("pad bytes are not all equal to pad value")
    return data[:-n]
```

| Vector | Bytes in positions 12–15 | Expected |
| --- | --- | --- |
| 1 | `\x04\x04\x04\x04` | ? |
| 2 | `\x05\x05\x05\x05` | ? |
| 3 | `\x01\x02\x03\x04` | ? |

> [!question] Fill in the blank, then predict the three results
>
> 1. Write the condition that detects "the last $n$ bytes are not all $n$".
> 2. For each vector, predict ACCEPT or REJECT, and say which check fires.
>
> > [!check]- Answer & Why
> >
> > 1. `data[-n:] != bytes([n]) * n`. It builds the exact tail a valid pad would have and compares it.
> > 2. Vector 1: `n = 4`, the last 4 bytes are `\x04\x04\x04\x04`, so ACCEPT → `b'ICE ICE BABY'`. Vector 2: `n = 5`, but the last 5 bytes are `Y\x05\x05\x05\x05`, so the equality check REJECTs. Vector 3: `n = 4`, the last 4 bytes are `\x01\x02\x03\x04`, not all 4, so REJECT.
> >
> > Observed:
> >
> > 
> >
> > ```
> > 16 b'ICE ICE BABY\x04\x04\x04\x04' strict: ('OK', b'ICE ICE BABY') | naive: b'ICE ICE BABY'
> > 16 b'ICE ICE BABY\x05\x05\x05\x05' strict: ('REJECT', 'pad bytes are not all equal to pad value') | naive: b'ICE ICE BAB'
> > 16 b'ICE ICE BABY\x01\x02\x03\x04' strict: ('REJECT', 'pad bytes are not all equal to pad value') | naive: b'ICE ICE BABY'
> > ```
> >
> > The one-liner `naive_unpad` *accepts* vectors 2 and 3. For vector 2 it strips 5 bytes and eats the real `Y`; for vector 3 it strips 4 and happens to look fine. Checking only the last byte is not validation.

---

### Boundary Conditions & Failure Modes

| Failure | Artifact / symptom | Cause | Fix |
| --- | --- | --- | --- |
| Aligned input gets no pad | Padded length equals input length; round trip loses a byte | Used `(-len) % 16` | Use `16 - (len % 16)`, which is never 0 |
| Pad byte `\x00` accepted | `naive_unpad(A*15 + b"\x00")` returns `b''` | `data[:-0]` is `data[:0]`, the empty string | Reject $n < 1$ |
| Pad value larger than a block | `A*15 + b"\x20"` also gives `b''` | Slice reaches past the start and clamps silently | Reject $n > 16$ |
| Length not a block multiple | 17-byte input reaches the pad check | Missing length gate | Reject first |
| Block size over 255 | `bytes([n])` raises | $n$ must fit in one byte | `assert block <= 255` |

Observed for the second and third rows:

```
naive on \x00: b'' | strict: REJECT pad value out of range 1..block
naive on \x20: b''
```

**Stop and re-triage if:**

- You pass 20 minutes on `pkcs7_unpad`.
- Any of the three challenge 15 vectors gives the wrong verdict twice in a row. Re-read the Mermaid diagram and walk the failing vector through each box by hand.
- Your padded length for an aligned input does not exceed the input length.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Implement `pkcs7_pad` and `pkcs7_unpad` from memory. Without running anything, predict the result of `pkcs7_unpad` on each of these 16-byte blobs. Then run your code and compare.
>
> - (a) `b"A"*12 + b"\x04"*4`
> - (b) `b"A"*16`
> - (c) `b"A"*15 + b"\x00"`
> - (d) `b"\x10"*16`
>
> > [!check]- Answer & Why
> >
> > - (a) ACCEPT → `b"A"*12`. $n=4$, and the last 4 bytes are all 4.
> > - (b) REJECT. Last byte is `A` = 65, which is greater than 16 (range check).
> > - (c) REJECT. $n = 0$ is below 1 (range check). A naive version returns `b''` here.
> > - (d) ACCEPT → `b""`. $n=16$, all 16 bytes equal 16. This is the padding of an *empty* message, and it is valid.

> [!question] Transfer  
> A 40-byte message is padded. What is the padded length, and what is the pad value, for each block size: 8, 16, and 32? Why does block size 8 behave differently from the other two?
>
> > [!check]- Answer & Why
> >
> > - Block 8: $40 \bmod 8 = 0$, so $n = 8$ and the length is 48. This is the aligned case again, and it gains a full block of eight `\x08`.
> > - Block 16: $40 \bmod 16 = 8$, so $n = 8$ and the length is 48.
> > - Block 32: $40 \bmod 32 = 8$, so $n = 24$ and the length is 64.
> >
> > Block 8 is different because 40 is a multiple of 8. The rule is the same in all three; only the remainder changes, and the remainder is what decides between "small pad" and "full extra block". Also note that CTR from ch03.it01 needs none of this. It cuts the keystream to the message length, which is why its ciphertexts are length-preserving.

---

### Retention Anchors

**Decision triggers**

- A block cipher is called on arbitrary-length data → pad first, with no exceptions for aligned input.
- A decrypted blob ends in a run of identical low bytes such as `\x04\x04\x04\x04` → that is a PKCS#7 tail. Strip it with the strict procedure, not a one-liner.

**Invariants**

- $n \in \{1,\dots,16\}$ and the padded length is a multiple of 16, strictly greater than the input length.
- Valid tail = last $n$ bytes all equal $n$. Check length, then range, then the tail.
- `unpad(pad(x)) == x` for every $x$, including the empty string and every aligned length.

**Error traps**

- Using `(-len) % 16`, which gives 0 when aligned.
- Trusting only the last byte (`data[:-data[-1]]`).
- Forgetting that $n = 0$ turns a slice into an empty string.
- Reaching for a padding scheme to "fix" CTR. CTR needs none.

**Next:** ch04.it02 takes padded data into AES-ECB and asks how to detect that mode from the artifacts alone.
