## Measuring Ciphertext

### Advance Organizer

**Goal.** Before you try to break anything, turn a blob of bytes into three measurements: its length, its byte distribution profile, and its repeated-chunk count. Then state which families of cipher each measurement supports, rules out, or leaves undecided.

**Refreshers.**

- *Encoding, encryption, hash, signature (ch01.it01):* encoding reshapes data with no secret, encryption hides it behind a key, a hash is a fixed-size fingerprint, and a signature proves who made something.
- *Count, Score, Rank (ch00.it03):* count things, turn the counts into a number, and sort candidates by that number. Here the "candidates" are cipher families.
- *Counting Before Computing (ch00.it07):* work out how big or likely something should be on paper before you run code, so the output can surprise you.

**New terms.**

- A **block cipher** encrypts fixed-size chunks. AES uses 16 bytes per chunk and DES uses 8. Its output length is always a multiple of the chunk size, because short input is padded with filler.
- A **stream cipher** produces a stream of scrambling bytes as long as your message and combines it with the message byte by byte. Its output length equals the message length.
- A **divisor** of 34 is a number that divides it with remainder 0: 1, 2, 17, 34. The **greatest common divisor (gcd)** of two numbers is the largest number that divides both.

**When to use this.** Use it as the first pass on any crypto challenge file. Budget about 15 minutes for the first sample, and about 2 minutes once the script exists.

```mermaid
flowchart TD
  A["Artifact: text or file"] --> B["Decode to raw bytes"]
  B --> C["Length reading: divisors and gcd"]
  B --> D["Profile reading: counts and equal pairs"]
  B --> E["Chunk reading: repeated aligned chunks"]
  C --> F["Table: supports / rules out / undecided"]
  D --> F
  E --> F
  F --> G{"Sample long enough to decide?"}
  G -- "no" --> H["Say so, then get more samples or read the source"]
  G -- "yes" --> I["Shortlist of families"]
```

---

> [!question] Entry Prediction  
> A challenge file contains this hex text, and you only have a text editor: `3c1f90aa7be2045d8841c3d02f6e19ab77540de3a6c8921f`.
>
> Your teammate counts 48 characters and says: "48 is divisible by 16, so the ciphertext is a multiple of 16 bytes, so it's AES." Predict how many **bytes** this is, whether it is a multiple of 16, and what the teammate's mistake was.

> [!check]- Answer & Why  
> Two hex characters make one byte, so 48 characters is 24 bytes. $24 \bmod 16 = 8$, so it is **not** a multiple of 16. It is a multiple of 8, which a DES-style 8-byte block would satisfy.
>
> The teammate measured the wrong object. Characters are a view of the data, and bytes are the data. Every measurement in this unit is made after decoding. (This is an arithmetic exercise on a made-up string. It is not a challenge artifact.)

---

### Conceptual Why + Worked Example

**Why measurements work.** Each cipher family leaves a different physical trace on the bytes it outputs, and those traces can be counted without knowing any key.

- **Length** is constrained by structure. A block cipher in plain form can only emit multiples of its block size, so the length must be divisible by the block size.
- **Byte distribution** is constrained by what the output must look like. A good cipher or a hash should produce bytes that look uniformly random. If you take $n$ bytes and count equal *pairs* (two positions holding the same value), chance alone predicts about $\binom{n}{2}/256$ equal pairs, where $\binom{n}{2} = n(n-1)/2$ is the number of pairs. A wildly higher count means the output is not random-looking.
- **Repeated chunks** are constrained by mode. A block cipher that encrypts every chunk separately with the same key (called ECB) turns equal plaintext chunks into equal ciphertext chunks. For random 16-byte chunks, two given chunks match by accident with probability $2^{-128}$, so one repeat is essentially never chance.

> **Lab note.** Observed on **Ubuntu 24.04.5** (the authoring sandbox) with **Python 3.12.3** and **OpenSSL 3.0.13**. This is not a pinned Debian or Kali image. The scripts use only the Python standard library, so the output should match elsewhere. [Inference] I did not run them on Debian. Re-run on your pinned Debian lab image and compare. Nothing here needs a licensed tool or hardware.

**The measuring script, `measure.py`:**

```python
import sys
from collections import Counter

def read_hex(s):
    return bytes.fromhex(s.strip())

def gcd(a, b):
    while b != 0:
        a, b = b, a % b
    return a

def profile(data):
    counts = Counter(data)
    return len(counts), counts.most_common(3)

def repeated_chunks(data, size):
    seen = {}
    for i in range(0, len(data) - size + 1, size):
        chunk = data[i:i+size]
        seen[chunk] = seen.get(chunk, 0) + 1
    total = len(data) // size
    return total, total - len(seen)

def report(name, data):
    print(f"[{name}]")
    print(f"  length            : {len(data)}")
    print(f"  len % 16, len % 8 : {len(data) % 16}, {len(data) % 8}")
    print(f"  gcd(len,16)       : {gcd(len(data), 16)}")
    distinct, top = profile(data)
    print(f"  distinct values   : {distinct} of {len(data)} bytes")
    print("  top 3 (byte:count): " + ", ".join(f"0x{b:02x}:{c}" for b, c in top))
    for size in (16, 8):
        total, rep = repeated_chunks(data, size)
        print(f"  {size:2d}-byte chunks    : {total} whole, {rep} repeated")

if __name__ == "__main__":
    report(sys.argv[1], read_hex(sys.argv[2]))
```

**The equal-pair script, `pairs.py`:**

```python
import sys
from collections import Counter
data = bytes.fromhex(sys.argv[1])
n = len(data)
total_pairs = n * (n - 1) // 2
equal = sum(c * (c - 1) // 2 for c in Counter(data).values())
print(f"n={n} pairs={total_pairs} observed_equal_pairs={equal} expected_if_random={total_pairs/256:.2f}")
```

**Real artifact.** Cryptopals Set 1, Challenge 3 is a public exercise set, not an active competition. I copied the string from the challenge text, so compare it against the live page.

**Count before computing.** The string has 68 characters, so I expect 34 bytes. I expect about $\binom{34}{2}/256 = 561/256 \approx 2.19$ equal pairs if the bytes were random.

```text
$ python3 measure.py cryptopals-s1c3 1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736
[cryptopals-s1c3]
  length            : 34
  len % 16, len % 8 : 2, 2
  gcd(len,16)       : 2
  distinct values   : 19 of 34 bytes
  top 3 (byte:count): 0x78:6, 0x37:5, 0x36:3
  16-byte chunks    : 2 whole, 0 repeated
   8-byte chunks    : 4 whole, 0 repeated

$ python3 pairs.py 1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736
n=34 pairs=561 observed_equal_pairs=32 expected_if_random=2.19
```

**Reading each measurement, with the alternatives rejected.**

1. **Length, 34 bytes.** Divisors of 34 are 1, 2, 17, 34, and $\gcd(34,16)=2$. A raw 16-byte or 8-byte block cipher output needs 16 or 8 to divide the length, and neither does. That rules out raw AES or DES output. It does **not** rule out stream ciphers, or anything that is not block-structured. *Rejected shortcut:* the 68 characters, because the measurement belongs to bytes.
2. **Profile, 32 equal pairs against 2.19 expected.** That is about 15 times the random expectation, so it is decisive even at 34 bytes. This output is not random-looking, which rules out digests and good ciphers. It supports a family where each input byte always maps to the same output byte, because the most common input bytes then produce the most common output bytes. This unit stops at that family name. Naming and breaking its members comes later.
3. **Repeated chunks, 0 of 2 at 16 bytes.** Two chunks form a single pair, so zero repeats is **undecided**. It is not a "no".

---

### The failed path

**Wrong hypothesis: "length divisible by 16 proves AES."** Here are four samples whose lengths are all divisible by 16. Two of them are published or reproducible controls, and two are lab-made. The commands and keys are shown, so you can regenerate them.

```text
$ python3 -c "import hashlib;print(hashlib.sha256(b'abc').hexdigest())"
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
$ printf 'ATTACK AT DAWN!!RETREAT AT NOON!' > pt32.bin
$ openssl enc -chacha20 -K 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
    -iv 00000000000000000000000000000000 -in pt32.bin | xxd -p -c 64
78a97f3c9a8e392bd99d4736ef926b68d8708c3df99f3eecf3985d0297a56ab3
```

| Sample | Source | Length | Mod 16 | Distinct | Equal pairs (expected) | 16-byte repeats |
| --- | --- | --- | --- | --- | --- | --- |
| SHA-256 of `abc` (the standard published test vector) | hash, not a cipher | 32 | 0 | 30 | 2 (1.94) | 0 |
| ChaCha20, my key | stream cipher | 32 | 0 | 32 | 0 (1.94) | 0 |
| AES-128-CBC, my key, zero IV | block cipher | 64 | 0 | 57 | 8 (7.88) | 0 |
| AES-128-ECB, my key | block cipher | 64 | 0 | 31 | 49 (7.88) | 2 |

**What kills it.** Two of the four rows are not AES, and one is not even a cipher. A hash digest has a fixed length set by its algorithm, so a 32-byte sample fits SHA-256, two AES blocks, and a 32-byte ChaCha20 message equally well. Divisibility by 16 is a **necessary** condition for raw block-cipher output and not a **sufficient** one.

The converse still works: a length that is not divisible (34, or the 21-byte case in the exit check) does rule out raw block output.

---

### Faded Example

**Sample.** The AES-128-ECB control above, 64 bytes. I built it by encrypting `ATTACK AT DAWN!!` three times with a different block in the middle, using key `000102030405060708090a0b0c0d0e0f`.

```text
8a21cef935d8587bea999da471a91c418a21cef935d8587bea999da471a91c414994048d673df46836a053f75360e62e8a21cef935d8587bea999da471a91c41
```

| Step | Done for you |
| --- | --- |
| 0. Decode | The hex string is 128 characters, so 64 bytes. |
| 1. Length | $64 \bmod 16 = 0$ and $\gcd(64,16)=16$. A 16-byte block structure is **possible**, but a hash digest could not be 64 bytes here by this reading alone, and a stream cipher is not ruled out. |
| 2. Profile | Observed: 31 distinct values of 64, and 49 equal pairs against $\binom{64}{2}/256 = 7.88$ expected. |
| 3. Chunks | **You fill in:** run `measure.py` and report the 16-byte repeated count and the 8-byte repeated count. |
| 4. Reading | **You fill in:** what do you now suspect, and which of steps 2 and 3 carries the real evidence? |

> [!question] Faded Example: fill steps 3 and 4  
> What counts do you expect, and why is step 3 stronger evidence than step 2?

> [!check]- Answer & Why  
> **Step 3.** There are 4 whole 16-byte chunks, with **2 repeated**: three chunks are identical, so only 2 of the 4 are distinct. At 8 bytes there are 8 chunks and 4 repeated, because each repeated 16-byte chunk is two repeated 8-byte halves.
>
> **Step 4.** The suspicion is a block cipher whose chunks are encrypted independently with one key (ECB-style). Step 3 carries the evidence: chance repeats a 16-byte chunk with probability $2^{-128}$, so a repeat is essentially impossible by accident.
>
> Step 2 is weaker because its high equal-pair count is a **side effect** of the repeats. Three copies of one chunk put 16 bytes into the counts three times. A skewed profile alone cannot separate "substitution family" from "repeated chunks", so read the chunk count before you interpret the profile.

---

### Boundary Conditions & Failure Modes

| Condition | What breaks | Response |
| --- | --- | --- |
| **Sample is short** (34 bytes gives 2 whole 16-byte chunks) | Zero repeats is **undecided**, not "no ECB". Two chunks form a single pair. | State "too short to decide". Look for more samples, or compare what the challenge generates. |
| **Absence of repeats** in a long sample | Plaintext with no repeated 16-byte chunks gives zero ECB repeats too. | Absence never rules ECB out. A repeat positively supports it. |
| **Flat profile at small $n$** | At $n=21$ the random expectation is 0.82 equal pairs, so 0 observed looks identical to random. | Do not claim "random-looking" without a margin over expectation. |
| **Header or prefix of unknown length** | If an IV or a 7-byte header precedes the data, chunks measured from byte 0 are misaligned. | Try starting the chunking at offsets 0 to 15. |
| **Input is not hex** (odd length, stray characters) | `fromhex` fails, or you measured a text encoding. | Go back to the encoding triage from CTF01 before measuring. |
| **Counting at the wrong chunk size** | A 16-byte repeat implies 8-byte repeats too. | Report the largest chunk size that repeats. Repeats at 8 only suggest an 8-byte block. |

**Timebox.** Writing the script the first time: about 10 minutes for a novice. One pass over one sample afterwards: 2 minutes.

**Stop and re-triage if:**

- 15 minutes have gone by with no hypothesis, or
- the sample is under 32 bytes and every reading is "flat" or "undecided". More measuring cannot help, so collect more samples, or read the challenge source (the next unit's subject), or
- the hex does not decode.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Measure this 21-byte sample (42 hex characters) and write a one-line reading for each of length, profile, and chunks. Say what you can and cannot conclude.
>
> `78a97f3c9a8e392bd99d4736ef926b68d8708c3df9`
>
> Before you run anything, work out the number of pairs and the expected equal pairs for 21 bytes.

> [!check]- Answer & Why  
> **Paper first:** $\binom{21}{2} = 210$ pairs, and $210/256 \approx 0.82$ equal pairs expected.
>
> **Observed:** length 21, $21 \bmod 16 = 5$, $\gcd(21,16)=1$, and the divisors of 21 are 1, 3, 7 and 21. All 21 bytes are distinct, so there are 0 equal pairs. At 16 bytes there is 1 whole chunk and 0 repeated, and at 8 bytes there are 2 chunks and 0 repeated.
>
> **Reading:**
>
> - *Length* rules out raw 8- or 16-byte block output, and rules out common digest sizes. It leaves stream-like or truncated data.
> - *Profile* is flat, but the expectation is only 0.82, so 0 equal pairs is not distinguishable from random. It says nothing about the family.
> - *Chunks* has no pair to compare at 16 bytes, so it is undecided.
>
> **Conclusion:** the one firm statement is "not raw block output". Everything else is "sample too short". This is a ChaCha20 sample on the same key as the 32-byte one. Notice that its first 21 bytes equal the front of the 32-byte output, which only the key and stream would explain.

> [!question] Transfer: another chunk size  
> The ECB control above shows 4 repeated chunks at 8 bytes and 2 at 16 bytes. A teammate says: "4 repeats at 8 bytes, so the block size is 8, like DES." What is wrong, and what pattern would actually support an 8-byte block?

> [!check]- Answer & Why  
> Every repeated 16-byte chunk is two repeated 8-byte halves, so repeats at 8 are *implied* by repeats at 16 and carry no extra information about the block size.
>
> The test is to find the **largest** chunk size at which repeats appear. An 8-byte block cipher would show repeated 8-byte chunks with **no** repeated 16-byte chunks, because the second half of an equal 16-byte pair would also have to match. Here 16 repeats, so the evidence points to 16.

---

### Retention Anchors

**Decision triggers.**

- Decode to bytes **before** any measurement.
- Read all three measurements, then fill in a supports / rules out / undecided row for each.
- Compute $\binom{n}{2}/256$ **before** you run `pairs.py`.

**Invariants.**

- Length divisible by the block size is **necessary** for raw block output, not sufficient.
- A repeated aligned chunk is strong evidence (chance probability $2^{-128}$). Zero repeats says nothing in a short sample.
- A profile only counts as skewed relative to its random expectation, and the expectation shrinks with $n$.

**Error traps.**

- Measuring hex characters instead of bytes.
- Reading a skewed profile before checking whether repeated chunks caused it.
- Saying "no repeats, so not ECB".
- Treating a 32-byte or 64-byte sample as AES because the number is round.
- Counting repeats at 8 bytes and calling the block size 8 when 16 also repeats.

*Next:* ch01.it03 reads the challenge source the way an attacker would, to get evidence these measurements cannot.
