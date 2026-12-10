## Known Plaintext and the XOR Detection Signature

### Advance Organizer

**Where you are.** Chapter 2 of 10 (XOR With Short or Predictable Keys), unit 17 of 57. Two refreshers:

- **ch02.it04:** you assembled a full break of repeating-key XOR: estimate the key length, split the ciphertext into columns, score 256 guesses per column, then repair the key.
- **ch01.it04:** the triage card. Name the primitive, name the misuse, run the cheapest test that could prove you wrong, set a timebox.

**The problem.** That pipeline is statistical, so it wants plenty of ciphertext. When you have only a few dozen bytes, the statistics get thin. You will see this on the artifact below. But when you can predict part of the plaintext, such as a flag prefix or a file's opening bytes, you can skip the statistics.

**Two terms introduced here.**

- A **crib** is a stretch of plaintext you know or confidently guess, at a position you know.
- An **XOR detection signature** is the short list of cheap measurements on an artifact whose joint outcome tells you "short repeating-key XOR over text" before you commit to an attack. Each measurement comes with a condition that kills the hypothesis.

**Vocabulary you need.**

- A *byte* is a number from 0 to 255, written as two hex characters (`0b` = 11, `ff` = 255).
- $\oplus$ means XOR.
- A *period* is the number of bytes after which a pattern repeats.

**Triage card for this unit (ch01.it04 format).**

| Field | Entry |
| --- | --- |
| Primitive | XOR of the message with a key repeated end to end |
| Misuse class | Short repeating key, plus plaintext you can partly predict |
| Cheapest kill test | Do the bytes implied by your crib repeat with a small period? |
| Timebox (novice) | 10 min for crib attempts, 45 min for the whole short-key triage |
| Stop and re-triage if | No crib yields a period **and** no key size yields language-like columns by minute 45 |

**Runbook header (applies to every command block).**

- Pinned lab image: `debian:12`. Package: `python3` from Debian, standard library only. No pip, no network, no hardware, no licensed tools.
- Outputs below were observed in Ubuntu 24.04.5 LTS with Python 3.12.3, the authoring sandbox. The code is only integer XOR, indexing and printing, so I expect identical output on Debian 12 `[Inference]`. Run `python3 --version` and diff your output against mine.

**Artifact.** Cryptopals Set 1, Challenge 5, "Implement repeating-key XOR" (cryptopals.com/sets/1/challenges/5). It is a publicly archived exercise whose statement prints the plaintext, the key `ICE` and the expected hex.

Two honesty notes:

- That exercise asks you to *encrypt*, so its answer is public. We reuse its published hex as a retired artifact and practise recognition by treating the key as unknown.
- I transcribed the hex offline. Step 0 below checks it for internal consistency, but compare it against the live page yourself `[Unverified against the live page]`.

> [!question] Entry Prediction  
> You hold a 74-byte ciphertext that begins `0b 36 37 27 2a 2b 2e 63`. You are told it is English text XOR-ed with a short repeating key of unknown length, and that the text begins with the eight characters `Burning`  (trailing space included). Before reading on: (1) what can you compute from those eight characters alone, and (2) how would that computation reveal the key length?

> [!check]- Answer & Why  
> (1) You can compute eight key bytes, because encryption did $c = p \oplus k$ and XOR undoes itself, so $k = c \oplus p$ (ch00.it05). The ciphertext supplies $c$ and your crib supplies $p$.
>
> (2) If the key repeats every $K$ bytes, those eight computed bytes must repeat with period $K$. The key length therefore appears as the repeat distance in the computed bytes, with no Hamming-distance estimate. Here they come out as `I C E I C E I C`, so $K = 3$.
>
> This works because XOR leaves no hidden state. Each ciphertext byte depends on exactly one plaintext byte and one key byte, so knowing one of those (the plaintext) exposes the other.

### Concrete-to-Abstract Model

#### 1. Concrete: one byte by hand

The first ciphertext byte is `0b`. Your crib says the first character is `B`, which is `0x42` in ASCII (the standard numbering of characters).

```
c = 0x0b = 0000 1011
p = 0x42 = 0100 0010   ('B')
k = c XOR p = 0100 1001 = 0x49 = 'I'
```

XOR gives 1 where the bits differ and 0 where they match. You just recovered a key byte without having the key.

#### 2. Representational: eight bytes aligned

| i | c (hex) | crib char | p (hex) | k = c ⊕ p (hex) | k as char |
| --- | --- | --- | --- | --- | --- |
| 0 | 0b | B | 42 | 49 | I |
| 1 | 36 | u | 75 | 43 | C |
| 2 | 37 | r | 72 | 45 | E |
| 3 | 27 | n | 6e | 49 | I |
| 4 | 2a | i | 69 | 43 | C |
| 5 | 2b | n | 6e | 45 | E |
| 6 | 2e | g | 67 | 49 | I |
| 7 | 63 | (space) | 20 | 43 | C |

The last column repeats after 3 rows. Rows 3 to 7 are not new information. Each repeats a byte you already had, which makes them **consistency checks**.

#### 3. Abstract: the crib equation and its invariant

For every position $i$ your crib covers:

$$
k_{\,i \bmod K} = c_i \oplus p_i
$$

The index $i \bmod K$ is the wraparound-as-remainder idea from earlier chapters. It maps position $i$ to the key byte used there.

**Invariant:** the implied bytes $c_i \oplus p_i$ repeat with period $K$ if and only if the crib is right and the key really has length $K$.

The evidence is asymmetric:

- **A mismatch kills.** If $c_i \oplus p_i \neq c_{i+K} \oplus p_{i+K}$, then either $K$ or the crib is wrong, for certain.
- **Agreement only supports.** One matching pair happens by luck about 1 time in 256 for random bytes. Trust a period $K$ only when at least $K$ extra bytes agree, which means a crib of length $L \ge 2K$.

A crib of length $L \ge K$ recovers the whole key. A crib with $L < K$ recovers only part of it, which is the partial-key repair case in the faded step below.

### Worked → Faded Practice + Misconception Repair

#### Step 0: guard against a mistyped artifact

```python
# verify.py   image: debian:12 | package: python3 (stdlib) | observed on Ubuntu 24.04.5, Python 3.12.3
pt  = b"Burning 'em, if you ain't quick and nimble\nI go crazy when I hear a cymbal"
key = b"ICE"
published = ("0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f")
ct = bytes(p ^ key[i % len(key)] for i, p in enumerate(pt))
print("plaintext length:", len(pt))
print("published hex length:", len(published))
print("re-encryption matches published hex:", ct.hex() == published)
```

```
plaintext length: 74
published hex length: 148
re-encryption matches published hex: True
```

This script uses the published plaintext, but only to prove the hex is intact. **From here on, no script touches the key or the full plaintext.**

#### Step 1: measure the artifact (the detection signature)

This reuses the byte-distribution and length measurements from ch01.it02.

```python
# detect.py   image: debian:12 | package: python3 (stdlib) | observed on Ubuntu 24.04.5, Python 3.12.3
from collections import Counter
H = ("0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f")
ct = bytes.fromhex(H)
print("length:", len(ct), "| len % 8 =", len(ct) % 8, "| len % 16 =", len(ct) % 16)
print("bytes with top bit set (>= 0x80):", sum(b >= 0x80 for b in ct), "of", len(ct))
print("distinct byte values:", len(set(ct)))
print("most common:", [(hex(b), n) for b, n in Counter(ct).most_common(6)])
for s in range(1, 9):   # how often does ct[i] == ct[i+s]?
    m = sum(ct[i] == ct[i + s] for i in range(len(ct) - s))
    print("shift", s, "matches", m, "of", len(ct) - s)
```

```
length: 74 | len % 8 = 2 | len % 16 = 10
bytes with top bit set (>= 0x80): 0 of 74
distinct byte values: 31
most common: [('0x27', 6), ('0x2a', 6), ('0x63', 6), ('0x65', 5), ('0x2b', 4), ('0x2e', 4)]
shift 1 matches 2 of 73
shift 2 matches 1 of 72
shift 3 matches 4 of 71
shift 4 matches 3 of 70
shift 5 matches 0 of 69
shift 6 matches 6 of 68
shift 7 matches 0 of 67
shift 8 matches 0 of 66
```

Add the Hamming estimate from ch02.it04:

```python
# hamming.py   (same image/package/environment as above)
H = ("0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f")
ct = bytes.fromhex(H)
def ham(a, b): return sum(bin(x ^ y).count("1") for x, y in zip(a, b))
for K in range(2, 9):
    chunks = [ct[i:i+K] for i in range(0, len(ct) - K + 1, K)]
    d = [ham(chunks[i], chunks[i+1]) / K for i in range(len(chunks) - 1)]
    print(K, round(sum(d) / len(d), 3))
```

```
2 2.75
3 2.58
4 2.897
5 2.985
6 2.606
7 2.81
8 3.109
```

#### Step 2: read the signature and decide

The detection signature in one table, ordered by cost:

| Measurement | Short-key XOR on ASCII text predicts | Observed here | Kills the hypothesis if |
| --- | --- | --- | --- |
| Top bit of each byte | ASCII text always has top bit 0. XOR copies the key byte's top bit, so the top bit is constant within each column (all 0 for an ASCII key) | 0 of 74 set | Top bit set in roughly half the bytes, in every column |
| Spread of byte counts | The most common plaintext byte (space) is smeared across up to $K$ ciphertext values | Highest count is 6 of 74 | One value takes about 15% or more (that is single-byte XOR) |
| Shift matches | Peaks at multiples of $K$ | 3 → 4, 6 → 6, but 4 → 3: noisy | Flat across shifts |
| Normalised Hamming | Lowest at $K$ and its multiples | 3 → 2.58, 6 → 2.606, 2 → 2.75 | No clear minimum |
| Predictable header | A crib exists | Yes, in this exercise | None available, so fall back to ch02.it04 |

The alternatives we rejected, and why:

| Alternative | Evidence | Verdict |
| --- | --- | --- |
| Single-byte key | English has a space about every 5 to 6 characters, so about a dozen of 74 bytes would share one ciphertext value. Observed maximum is 6 | Rejected |
| Random key as long as the message | Uniform random bytes have top bit set half the time. All 74 clear has probability $2^{-74} \approx 5.3 \times 10^{-23}$ | Rejected |
| Something keyed on fixed-size chunks | 74 is not a multiple of 8 or 16, but that is weak evidence | Not weighed |
| **Short repeating key, ASCII text** | Constant top bits, spread counts, hint toward 3 | **Working hypothesis** |

**Decision:** do not trust the statistics here. With 74 bytes the Hamming minimum at 3 beats 6 by only 0.026 and 2 by only 0.17, which is thin. Use the crib instead.

```
```

```mermaid
flowchart TD
  A["Hex ciphertext in hand"] --> B["Measure: length, top bit per column, byte counts"]
  B --> C{"Top bits constant per column and no single byte dominating?"}
  C -->|no| X["Re-triage: not short-key XOR over text"]
  C -->|yes| D{"Crib with known offset available? Flag prefix or file magic"}
  D -->|no| S["Statistical pipeline from ch02.it04: Hamming, columns, 256-key search"]
  D -->|yes| E["Implied bytes = ciphertext XOR crib"]
  E --> F{"Implied bytes repeat with a small period K?"}
  F -->|yes| G["Key = first K implied bytes placed by i mod K, decrypt, flag-format check"]
  F -->|no| H["Drop this crib and try another, at most 3 cribs or 10 minutes"]
  H --> D
  S -->|"no language-like columns by minute 45"| X
```

#### Step 3: the crib attack from primitives

```python
# crib.py   image: debian:12 | package: python3 (stdlib) | observed on Ubuntu 24.04.5, Python 3.12.3
H = ("0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f")
ct = bytes.fromhex(H)

def implied_key_bytes(ct, crib, start=0):
    # c = p XOR k  =>  k = c XOR p, at every position the crib covers
    return [ct[start + i] ^ crib[i] for i in range(len(crib))]

def smallest_period(seq):
    # accept a period K only if at least K extra bytes agree (K <= len//2)
    for K in range(1, len(seq) // 2 + 1):
        if all(seq[i] == seq[i + K] for i in range(len(seq) - K)):
            return K
    return None

def decrypt(ct, key):
    return bytes(c ^ key[i % len(key)] for i, c in enumerate(ct))

for crib in (b"Burning ", b"flag{"):
    seq = implied_key_bytes(ct, crib)
    K = smallest_period(seq)
    print("crib", crib, "-> implied", bytes(seq), [hex(x) for x in seq], "| period:", K)
    if K:
        key = bytes(seq[:K])
        print("  key:", key)
        print("  decrypted:", decrypt(ct, key))
```

```
crib b'Burning ' -> implied b'ICEICEIC' ['0x49', '0x43', '0x45', '0x49', '0x43', '0x45', '0x49', '0x43'] | period: 3
  key: b'ICE'
  decrypted: b"Burning 'em, if you ain't quick and nimble\nI go crazy when I hear a cymbal"
crib b'flag{' -> implied b'mZV@Q' ['0x6d', '0x5a', '0x56', '0x40', '0x51'] | period: None
```

**Why each line works:**

- `implied_key_bytes` is $k = c \oplus p$ applied once per crib byte, which is 8 XORs.
- `smallest_period` is the invariant from the Abstract section. Eight bytes and $K = 3$ give 5 extra agreeing bytes, so the period is trusted.
- `decrypt` indexes the key by `i % len(key)`. Three key bytes unlock all 74 ciphertext bytes, because the same three bytes were reused for the entire message.

**Cost comparison.** The crib route made 1 guess (the crib) and 8 XORs. The ch02.it04 route is 3 columns × 256 guesses = 768 scorings, plus a key-size estimate that was marginal here.

#### The failed path: "it starts with `flag{`"

Output line two above is the second crib, `flag{`, which is the most common CTF prefix, so it is a reasonable first guess. The implied bytes were `6d 5a 56 40 51`. Every key length from 1 to 4 has a mismatch:

| $K$ | Pair compared | Values | Verdict |
| --- | --- | --- | --- |
| 1 | $k_0$ vs $k_1$ | `6d` vs `5a` | dead |
| 2 | $k_0$ vs $k_2$ | `6d` vs `56` | dead |
| 3 | $k_0$ vs $k_3$ | `6d` vs `40` | dead |
| 4 | $k_0$ vs $k_4$ | `6d` vs `51` | dead |

So "`flag{` at offset 0 and key length of at most 4" is dead. For $K \ge 5$ a 5-byte crib has no pair to compare, so it is silent, not refuted. Record it as "dead for $K \le 4$, silent above" and move to the next crib.

This corrects a second misconception: a failed crib does not mean the primitive is not XOR. It kills one guess, not the cipher.

A near miss is also informative. Run with lowercase `burning` , the implied bytes are `iCEICEIC`. Positions 0 and 3 disagree (`0x69` vs `0x49`), and the two values differ by `0x20`, the case-flip bit. A mismatch tells you a pair disagrees, and a pattern like this one points at the byte to fix.

#### Faded step: a crib shorter than the key

Suppose you trust only `Bu` (2 bytes) and you take $K = 3$ from the weak Step 1 hint. That is one key byte short, which is partial-key repair.

> [!question] Faded Step: fill the two blanks, then predict
>
> 
>
```python
K = 3
crib = b"Bu"
k01 = [ct[i] ^ crib[i] for i in range(___)]   # blank 1
col2 = ct[___::K]                              # blank 2: the bytes that used key byte 2
```
>
> (a) What goes in each blank? (b) After the crib, how many key values remain to be searched, and how many candidate keys does the search score in total? (c) Will the correct byte `E` (0x45) win the ranking?

> [!check]- Answer & Why  
> (a) Blank 1 is `2` (or `len(crib)`), blank 2 is `2`. Position 2 is the first byte that used key byte $2 \bmod 3 = 2$, and slicing by `K` then takes positions 2, 5, 8, and so on.
>
> (b) One key byte remains, so the search space is 256 candidates, scored over a 24-byte column. The crib removed 2/3 of the work.
>
> (c) Yes, observed output with the ranked-candidate search from earlier chapters (scorer: +2 per space, +1 per letter, −3 per non-printable):
>
> 
>
```
recovered key bytes 0,1: b'IC'
column 2 length: 24
guess 0x45 'E' score 26 -> b"rn',foa'qca "
guess 0x42 'B' score 20 -> b"ui +ahf vdf'"
guess 0x4e 'N' score 16 -> b"ye,'mdj,zhj+"
guess 0x4d 'M' score 16 -> b'zf/$ngi/yki('
assembled key: b'ICE'
```
>
> The full decryption then matches the Step 3 plaintext. The margin is 26 vs 20, which is real but modest on 24 bytes. Always confirm by decrypting the whole message and checking it reads as language (the flag-format check from earlier units).

#### Misconception repair

|  |  |
| --- | --- |
| **Hypothesis** | "Without the key, a known header is useless." |
| **Why it feels true** | The key is the secret, so it looks like the thing you need before touching the ciphertext. |
| **Evidence that kills it** | Step 3: `0b ⊕ 0x42 = 0x49`, and eight such XORs produce `ICEICEIC`. No key was supplied; the header supplied it. |
| **Correction** | XOR is a solvable equation (ch00.it05). If you know any two of ciphertext, plaintext and key at a position, you can compute the third. A known header gives you plaintext at those positions, and the ciphertext gives you the rest. |

**Timebox.** Verify the artifact and run the measurements: 10 minutes. Up to 3 cribs: 10 minutes. Statistical fallback: 25 minutes. Total 45 minutes.

**Stop and re-triage if** no crib gives a period and no key size gives language-like columns by minute 45. Then return to the triage card and consider a longer key, a key with high-bit bytes over non-text plaintext, or a different primitive.

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> **(A) Causal explanation.** Why does one mismatched pair kill a candidate key length $K$, while a matching pair does not confirm it? What does the confirmation rule in this unit use instead?
>
> **(B) Novel application.** Same artifact, a crib that is *not* at the start. You know the second line begins at offset 43 and starts `I g`. The ciphertext bytes at offsets 43, 44, 45 are `0a 65 2e`, and you have the weak hint $K = 3$. Which key position does each byte reveal, and what are the three key bytes?

> [!check]- Answer & Why  
> **(A)** If the key truly repeats every $K$ bytes, then $c_i \oplus p_i$ and $c_{i+K} \oplus p_{i+K}$ are the *same* key byte, so any difference is a contradiction: $K$ or the crib is wrong. A single match can still happen by luck, about 1 time in 256 for random bytes. So the rule asks for at least $K$ extra agreeing bytes ($L \ge 2K$), which makes a coincidental pass negligible.
>
> **(B)** Each byte reveals the key position given by its offset's remainder:
>
> - Offset 43: $43 \bmod 3 = 1$, so $k_1 = \texttt{0a} \oplus \texttt{49}$ ('I') $= \texttt{43}$ = `C`
> - Offset 44: $44 \bmod 3 = 2$, so $k_2 = \texttt{65} \oplus \texttt{20}$ (space) $= \texttt{45}$ = `E`
> - Offset 45: $45 \bmod 3 = 0$, so $k_0 = \texttt{2e} \oplus \texttt{67}$ ('g') $= \texttt{49}$ = `I`
>
> Placed in position order the key is `ICE`. A run of the same method on the 10-byte crib `I go crazy` at offset 43 (`crib.py` functions, observed) gave implied bytes `CEICEICEIC`, period 3, rebuilt key `ICE`, and decryption beginning `Burning 'em, if you` . The lesson: a crib away from the start works equally well, but you must place each implied byte at `(offset + j) % K`, not at `j`.

### Retention Anchors

**Core primitives**

- Crib equation: $k_{\,i \bmod K} = c_i \oplus p_i$ at every position the crib covers.
- Implied bytes repeat with period $K$ when the crib and $K$ are right.
- Detection signature: constant top bit per column (all 0 for ASCII key and text), counts spread over up to $K$ values, weak shift and Hamming hints, and a header you can predict.

**Causal edges**

- XOR is self-inverse, so a known plaintext byte exposes the key byte at that position.
- The key repeats, so the implied bytes repeat, so the repeat distance is the key length.
- A mismatch is a contradiction (kills); agreement is evidence (supports), and only grows convincing with $L \ge 2K$.

**Boundary conditions**

- You must know the crib's offset; if the crib sits at offset $s$, place implied byte $j$ at key position $(s + j) \bmod K$.
- $L \ge K$ recovers the whole key; $L < K$ leaves a column to search (256 candidates each).
- The top-bit signature assumes ASCII text; a key byte with its top bit set makes the top bit constant at 1 in that column, not 0.
- On short ciphertexts (74 bytes here) statistics are marginal, which is exactly when a crib earns its keep.
- A failed crib kills only that guess. Stop at the timebox: 10 minutes for cribs, 45 for the whole triage.
