## Detecting ECB

### Advance Organizer

**Where you are:** Chapter 4 covers AES in ECB mode. ECB ("electronic codebook") is the simplest way to encrypt a long message with a block cipher. This unit is the *detection* step: before you attack anything, the artifact has to tell you ECB is in play.

**Refreshers (one line each):**

- **ch04.it01:** a message is cut into 16-byte blocks, and PKCS#7 padding (fill with $n$ bytes of value $n$) makes the last block full.
- **ch01.it02:** you can measure a ciphertext by its length and byte distribution before touching it.
- **ch00.it08:** an oracle is a function you can call with chosen input, and you count your calls.

**Problem solved:** given only a ciphertext, or only an oracle, decide whether it is ECB. You do this with a test that needs no key and costs one pass or one query.

**Introduced here (3 concepts):**

1. **Block-wise determinism:** the same 16-byte plaintext block always gives the same 16-byte ciphertext block under one key.
2. **Repeated-block test:** count duplicate ciphertext blocks.
3. **Chosen-input mode probe:** send a message built so that ECB *must* produce a duplicate.

**Lab setup (free tools only):** Debian 12 "bookworm" image with `apt-get install -y python3 python3-pycryptodome curl`. Record your versions with `dpkg -s python3 python3-pycryptodome | grep -E 'Package|Version'`. From memory, bookworm ships Python 3.11.2 and pycryptodome 3.11.0 `[Unverified, your dpkg output is the authority]`.

**Honesty note on outputs:** this text was written without running the lab. Every "Expected" value below is derived from how the primitives behave, or is recalled from the public challenges and tagged `[Unverified recall]`. Paste your own run into the "Observed" column.

---

> [!question] Entry Prediction  
> One key, ECB mode. You encrypt 48 bytes: sixteen `A`, then sixteen `B`, then sixteen `A` again. You get three ciphertext blocks, $C_0, C_1, C_2$. **Which of them are equal? Predict before opening the answer.**

> [!check]- Answer & Why  
> $C_0 = C_2$, and $C_1$ differs from both. ECB feeds each block through the keyed permutation (the 16-byte shuffle from earlier units) with nothing else mixed in. The same input block therefore gives the same output block. The position in the message never enters the computation, so the ciphertext repeats exactly where the plaintext repeats.

---

### Concrete-to-Abstract Model

**Concrete case (real artifact).** Cryptopals Set 1, Challenge 8 (retired, public) gives 204 hex-encoded lines. Every line is 160 bytes, which is 10 blocks `[Unverified recall]`. One line is ECB. I recall its blocks, shown by their first 8 hex characters, as:

| Block | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Starts with | d8806197 | **08649af7** | e2dd052f | **08649af7** | 9475c9df | **08649af7** | 97a93eab | **08649af7** | d403180c | ab51b299 |

`[Unverified recall]`: the same 16-byte block appears four times, at positions 1, 3, 5 and 7. You never need the key or the plaintext to see this.

**Structure (representational):**

```mermaid
flowchart LR
  P0["P0 = AAAA... (16 bytes)"] --> E0["E_K (same key, same permutation)"] --> C0["C0 = x"]
  P1["P1 = BBBB... (16 bytes)"] --> E1["E_K (same key, same permutation)"] --> C1["C1 = y"]
  P2["P2 = AAAA... (16 bytes)"] --> E2["E_K (same key, same permutation)"] --> C2["C2 = x again"]
```

**Invariant (abstract).** The permutation is one-to-one, so two ciphertext blocks are equal *if and only if* the two plaintext blocks were equal. Therefore, for ECB:

$$
\text{repeats in ciphertext} = \text{repeats in plaintext (on 16-byte boundaries)}
$$

**Why the test is trustworthy.** A mode that does not behave this way produces equal blocks only by chance. Two random 16-byte blocks match with probability $2^{-128}$. Across the $\binom{10}{2}=45$ block pairs of one 160-byte line, that is about $45\cdot 2^{-128}\approx 1.3\times10^{-37}$. A duplicate is effectively proof.

**Which test, and what was rejected:**

| Test | Cost | Use? | Why |
| --- | --- | --- | --- |
| Length divisible by 16 | seconds | Yes, as a necessary check | A padded block cipher can only produce multiples of 16. It does not prove ECB. |
| Byte distribution profile | seconds | **Rejected** | A keyed permutation's output looks uniform whether or not blocks repeat. The histogram cannot see 16-byte structure. |
| Repeated-block count | one pass | **Yes** | It reads the invariant directly. |
| Chosen-input probe | one query | Yes, when you hold an oracle | It creates the repeat instead of hoping for one. |

---

### Worked -> Faded Practice + Misconception Repair

#### Worked example 1: the repeated-block test as code

This is Cryptopals Set 1, Challenge 8. Timebox: 15 minutes. **Stop and re-triage if** you have spent 15 minutes and `len(lines)` or the line lengths look wrong. Check `bytes.fromhex` and stray newlines first.

```bash
# Debian 12 bookworm, python3 + python3-pycryptodome (versions: record yours)
curl -O https://cryptopals.com/static/challenge-data/8.txt
```

```python
from collections import Counter

def repeat_count(ct, bs=16):
    """Number of blocks that duplicate an earlier block."""
    blocks = [ct[i:i+bs] for i in range(0, len(ct), bs)]
    counts = Counter(blocks)
    return sum(v - 1 for v in counts.values())

assert repeat_count(b"A"*16 + b"B"*16 + b"A"*16) == 1
assert repeat_count(b"A"*16 + b"B"*16) == 0

lines = [bytes.fromhex(l.strip()) for l in open("8.txt")]
ranked = sorted(((repeat_count(c), i) for i, c in enumerate(lines)), reverse=True)
print(len(lines), {len(c) for c in lines}, ranked[:3])
```

|  | Expected | Observed |
| --- | --- | --- |
| Line count and lengths | 204 lines, all length 160 `[Unverified recall]` | *(yours)* |
| Top score | one line scores 3 (four copies means three duplicates). Every other line scores 0 `[Unverified recall]` | *(yours)* |
| Index of that line | around line 133 counting from 1 `[Unverified recall]` | *(yours)* |

**Decision trail.** The artifacts were 204 equal-length hex lines, and one of them is encrypted ECB. The byte distribution was rejected because all 204 lines are uniform-looking. Ranking by `repeat_count` is the cheapest test that separates one line from the rest.

#### Worked example 2: decrypting Challenge 7 from the block primitive

This is Cryptopals Set 1, Challenge 7. The key `YELLOW SUBMARINE` is given in the challenge text. Timebox: 20 minutes. **Stop and re-triage if** `len(ct) % 16 != 0` (the base64 decode is wrong), or if the output is not readable English (the key or mode assumption is wrong).

```bash
curl -O https://cryptopals.com/static/challenge-data/7.txt
```

```python
import base64
from Crypto.Cipher import AES

ct = base64.b64decode(open("7.txt").read())
assert len(ct) % 16 == 0                      # necessary check

E = AES.new(b"YELLOW SUBMARINE", AES.MODE_ECB)
blocks = [ct[i:i+16] for i in range(0, len(ct), 16)]
pt = b"".join(E.decrypt(b) for b in blocks)   # one 16-byte permutation call per block

n = pt[-1]                                    # strict PKCS#7 validation
assert 1 <= n <= 16 and pt[-n:] == bytes([n]) * n
print(pt[:40], pt[-6:], repeat_count(ct))
```

`E.decrypt` is called on exactly 16 bytes at a time, so it is the bare keyed permutation. Splitting into blocks, joining them, and checking the padding are all yours.

|  | Expected | Observed |
| --- | --- | --- |
| Padding assert | passes. I recall a tail of `\x04\x04\x04\x04` `[Unverified recall]` | *(yours)* |
| Plaintext | readable English song lyrics (the flag-format check here is "English plus valid padding"). I am not reproducing them. | *(yours)* |
| `repeat_count(ct)` | I expect 0 `[Inference]`, because lyrics repeating on exact 16-byte boundaries is luck | *(yours)* |

#### Misconception repair

> **Wrong hypothesis:** "No repeated blocks, so it is not ECB."  
> **Evidence that kills it:** Challenge 7 itself, if you observed 0 above. It is ECB, since the key opens it, yet it has no duplicate block. If it did score above 0, this constructed sample settles it:

```python
R = b"ABCDEFGHIJKLMNOP"
pt = b"12345678" + R + R + b"12345678"          # R appears twice, 16 bytes apart... but shifted by 8
E = AES.new(b"YELLOW SUBMARINE", AES.MODE_ECB)
ct = b"".join(E.encrypt(pt[i:i+16]) for i in range(0, 48, 16))
print(repeat_count(pt), repeat_count(ct))
```

Expected: `0 0`. The 16 bytes of `R` repeat, but they straddle block edges, so no *block* repeats.

**The repair.** The invariant says ciphertext repeats equal plaintext repeats on block boundaries. A zero count is therefore a statement about your plaintext, not about the mode. The test has no false positives, but it does have false negatives. Passive evidence can only confirm ECB.

#### Faded step: the chosen-input probe (Challenge 11)

When you can choose the input, you stop hoping for repeats and force one. Take a run of identical bytes of length $L$. Any aligned block fully inside the run is 16 copies of that byte, so two such blocks are equal. In the worst case the first boundary sits 15 bytes into the run, so you need $15 + 32 = 47$ bytes. Sending 48 is therefore safe at any starting offset.

The oracle below is mine. Challenge 11 is a specification to implement, and it uses CBC as its alternative mode. I substitute CTR (from CTF02, nonce and counter block), whose blocks do not repeat. The probe's logic is identical.

```python
import os, random
from Crypto.Cipher import AES

def pad16(m):
    n = 16 - len(m) % 16
    return m + bytes([n]) * n

def oracle(user):
    """Returns (ciphertext, truth). The probe must never read `truth`."""
    key = os.urandom(16)
    data = os.urandom(random.randint(5, 10)) + user + os.urandom(random.randint(5, 10))
    if random.random() < 0.5:
        E = AES.new(key, AES.MODE_ECB)
        data = pad16(data)
        return b"".join(E.encrypt(data[i:i+16]) for i in range(0, len(data), 16)), "ECB"
    return AES.new(key, AES.MODE_CTR).encrypt(data), "CTR"
```

Timebox: 30 minutes. **Stop and re-triage if** accuracy is below 100% after you confirm the 48 bytes reach the oracle. A wrong count or a function that reads `truth` are the usual causes.

> [!question] Faded Step  
> Fill the three blanks, then predict `hits` over 1000 calls. Also predict the *exact* `repeat_count` an ECB ciphertext shows here, given the 5–10 byte prefix.
>
> 
>
```python
def verdict(ct):
    return "ECB" if ____ else "CTR"

hits = 0
for _ in range(1000):
    ct, truth = oracle(____)
    hits += (verdict(ct) == truth)
print(hits)
```

> [!check]- Answer & Why  
> Blank 1 is `repeat_count(ct) > 0`. Blank 2 is `b"A" * 48`. Expected `hits` is **1000**. For ECB the duplicate is forced, so it never fails. The user bytes occupy offsets $p$ to $p+47$ with $5\le p\le10$. Blocks 1 (bytes 16–31) and 2 (bytes 32–47) lie fully inside, so they are equal. Block 0 holds prefix bytes and block 3 holds suffix bytes, so neither matches. The exact count is therefore **1**. For CTR, each block's keystream differs, so a chance duplicate has probability about $2^{-128}$ per pair. Against a real oracle this costs one query per verdict, versus 1000 here only for grading.

---

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> **(a) Causal:** Why does the permutation being one-to-one mean "equal ciphertext blocks" implies "equal plaintext blocks", and why is that the whole basis of the test?
>
> **(b) Transfer (constructed exercise):** A different oracle prepends 3 secret bytes to your input, encrypts in ECB, and returns the result. You send 32 bytes of `A` and the verdict says "not ECB". Is that verdict reliable? What do you send instead, and why does it work?

> [!check]- Answer & Why  
> **(a)** A one-to-one mapping never sends two different inputs to the same output. Equal outputs can therefore only come from equal inputs, so a duplicate ciphertext block exposes a duplicate plaintext block without the key. The test reads structure the mode failed to hide.
>
> **(b)** It is unreliable. Your 32 bytes sit at offsets 3 to 34, and only block 1 (bytes 16–31) lies fully inside the run. One block cannot duplicate itself, so the count is 0 even in ECB. The reasoning is the same as the misaligned-`R` sample: a zero is a statement about your plaintext. Send 48 bytes. With the run starting at offset 3, the aligned blocks at 16–31 and 32–47 both fall inside it, so ECB must show a duplicate.

---

### Retention Anchors

- **Core primitives:** `repeat_count` (split into 16-byte blocks, count duplicates), the necessary check `len % 16 == 0`, strict PKCS#7 unpadding, and the 48-byte probe.
- **Causal edges:** one key and one permutation, with nothing else mixed in, gives block-wise determinism. A one-to-one permutation means ciphertext repeats equal plaintext repeats. A $2^{-128}$ chance rate means a positive is proof.
- **Boundary conditions:** a zero count never rules out ECB, because it only reflects your plaintext. A positive count is conclusive. The 48-byte probe works at any starting offset, and shorter runs can fail.
- **Decision rule:** passive artifact leads to `repeat_count`. Oracle available leads to the probe. The byte distribution is rejected because it cannot see block structure.
- **Spiral link:** ch01.it02's length and distribution measurements still triage the artifact. Length is a necessary check, and the distribution is blind here.
- **Next:** ch04.it03 uses this same oracle to recover a hidden suffix, which needs detection to succeed first.
