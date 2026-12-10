## A Weak Generator as a Stream Cipher

### Advance Organizer

**Goal.** Given a cipher you have never seen, decide from the artifacts alone that it is a *stream cipher built on a generator*, then recover the plaintext. You do this by turning the problem into a search over a small number of seeds.

**Plain-language terms used below**

- **Generator** (PRNG): a function that turns a small secret number, the **seed**, into a long, repeatable sequence of numbers.
- **Keystream**: the byte sequence XORed with the plaintext, here taken from the generator.
- **Known plaintext**: bytes you are sure appear in the message.

**Prerequisites (one line each)**

- *ch06.it02:* you wrote MT19937, a generator whose 32-bit outputs come from 624 internal words.
- *ch03.it01:* CTR mode turns one block-cipher call into a keystream, and the ciphertext is plaintext XOR keystream.
- *ch02.it05:* if you know the plaintext, XORing it against the ciphertext exposes the keystream.

**Applies when:** the ciphertext is exactly as long as the plaintext, the generator is named or visible, the seed range is small, and you hold some known plaintext.

**Timebox for a novice:** 30–45 minutes, assuming your MT19937 already passes its assertion. The search itself ran in 15.4 s here.

**Stop and re-triage if:** after 2 minutes of runtime the search has no survivors, or the seed is larger than 32 bits. See Boundary Conditions.

**Artifact.** Cryptopals Set 3, Challenge 24 (cryptopals.com/sets/3/challenges/24). It ships no fixed ciphertext, so the instance below follows its specification and is pinned in `oracle.py`.

> [!question] Entry Prediction  
> A designer says: "I invented my own stream cipher. The key is a 16-bit seed fed to a Mersenne Twister, and each message byte is XORed with the low byte of one generator output." You hold one ciphertext and know its last 14 bytes are `A`. (1) How many candidate keys must you try? (2) Roughly how many wrong seeds will match the *first* known byte by pure chance?

> [!check]- Answer & Why  
> (1) $2^{16} = 65{,}536$ seeds. The "custom" wrapper changes nothing about the key space, which is the seed. (2) About $65{,}536 / 256 = 256$. A wrong seed produces a random byte, which equals the target byte with probability $1/256$. In the real run 250 seeds passed this first test, close to the prediction. Matching one byte is therefore not proof. You need several bytes.

### Conceptual Why + Worked Example

**Why the attack works.** The cipher is $c_i = p_i \oplus k_i$, with $k_i$ the low byte of the $i$-th generator output. XOR undoes itself, so for known plaintext $k_i = c_i \oplus p_i$. For every candidate seed, you generate its keystream and compare it with the keystream you extracted. Only the true seed reproduces all of it. A 14-byte match has a chance coincidence rate of $2^{-112}$ per wrong seed.

This has the same shape as CTR. In CTR the keystream is $E_k(\text{nonce}\Vert i)$ and the unknown is a 128-bit key. Here the keystream is $G(\text{seed})_i$ and the unknown is a 16-bit seed.

**Step 0: environment.** I ran everything below on **Ubuntu 24.04.5 LTS** with **Python 3.12.3**, standard library only. That is Debian-derived but is *not* the pinned Debian lab image. The code uses no third-party packages, so I expect the same behaviour on Debian or Kali. [Inference] Re-run it on your pinned image and record `cat /etc/os-release; python3 --version`.

**Step 1: MT19937 from primitives (`mt.py`).**

```python
N, M = 624, 397
def mt_seed(seed):
    mt = [seed & 0xFFFFFFFF]
    for i in range(1, N):
        prev = mt[-1]
        mt.append((1812433253 * (prev ^ (prev >> 30)) + i) & 0xFFFFFFFF)
    return mt
def mt_twist(mt):
    for i in range(N):
        y = (mt[i] & 0x80000000) | (mt[(i + 1) % N] & 0x7FFFFFFF)
        mt[i] = mt[(i + M) % N] ^ (y >> 1) ^ (0x9908B0DF if y & 1 else 0)
def mt_temper(y):
    y ^= y >> 11
    y ^= (y << 7) & 0x9D2C5680
    y ^= (y << 15) & 0xEFC60000
    y ^= y >> 18
    return y & 0xFFFFFFFF
def mt_stream(seed):
    mt = mt_seed(seed)
    while True:
        mt_twist(mt)
        for w in mt:
            yield mt_temper(w)
def mt_cipher(seed, data):          # low byte of each output = keystream byte
    return bytes(b ^ (w & 0xFF) for b, w in zip(data, mt_stream(seed)))
```

**Check before trusting it.** The C++ standard fixes the 10,000th output of a default-seeded `mt19937` (seed 5489).

```python
outs = list(islice(mt_stream(5489), 10000))
assert outs[0] == 3499211612 and outs[9999] == 4123659995
```

Observed output: `3499211612 4123659995`, then `ok` after the encrypt-twice-equals-plaintext assertion.

**Step 2: the artifact.** `oracle.py` pins seed 27182 and a 7-byte prefix, so the attacker sees only this:

`21 b7f9b883bb101f1a1092bce371fcf5d9d6cac5e4c3`

The ciphertext is 21 bytes long. The known `A`s are the *tail*, so their offset is $21-14=7$, and we do not need the prefix length separately.

### Worked Example, Continued: Decision, Failed Path, Search

**Step 3: decision table.** Recognise the artifact first, then pick the attack.

| Artifact observed | Inference | Alternative rejected, and why |
| --- | --- | --- |
| Ciphertext length = plaintext length (21 bytes) | Stream-like, no padding | Block-cipher modes ECB/CBC: those round to 16-byte multiples |
| Spec names MT19937 and a 16-bit seed | Key space $2^{16}$ | CTR with a block cipher: key space $2^{128}$, no search possible |
| One ciphertext only | No second message | Keystream reuse across messages: needs two ciphertexts |
| 14 known bytes, not 624 outputs | Too little output | State reconstruction (ch06.it03): needs 624 consecutive outputs |

**Step 4: the failed path.** *Hypothesis H0: "short repeating-key XOR."* Test it against the keystream the known tail exposes (`wrong.py`).

```
tail      1a1092bce371fcf5d9d6cac5e4c3
keystream 5b51d3fda230bdb498978b84a582
distinct keystream bytes: 14 of 14
period 1 -> False   ... period 7 -> False
```

Fourteen distinct bytes, and no period from 1 to 7 fits. H0 is dead, and the cheap test cost one loop. The deeper belief to discard is "custom construction means no known attack applies." A custom generator is still a keystream source, so the keystream is the unknown. Equivalently, the 16-bit seed is the key.

**Step 5: seed search with an intermediate check (`attack.py`).**

```python
off = len(ct) - len(KNOWN)
ks  = bytes(c ^ p for c, p in zip(ct[off:], KNOWN))
def leading_matches(seed):
    low = [w & 0xFF for w in islice(mt_stream(seed), off + len(KNOWN))]
    n = 0
    while n < len(ks) and low[off:][n] == ks[n]: n += 1
    return n
# loop seed in range(65536); tally leading_matches into a histogram
```

Observed:

```
seconds: 15.4
[(0, 65286), (1, 249), (14, 1)]
winners: [27182]
b'\x9f\x03\xc4Z\xe1w\x0bAAAAAAAAAAAAAA'
```

Exactly one seed matches all 14 bytes. About 250 pass the first byte, as predicted. The per-seed cost was $15.4\,\text{s}/65{,}536 \approx 0.235$ ms. Decrypting with the same function exposes the 7-byte prefix and the 14 `A`s.

```mermaid
flowchart LR
  CT["ciphertext tail"] --> X["XOR with known A bytes"]
  X --> KS["extracted keystream bytes"]
  S["candidate seed 0..65535"] --> G["MT19937 outputs, low byte"]
  G --> CMP{"bytes match?"}
  KS --> CMP
  CMP -->|"no: ~99.6% die at byte 1"| S
  CMP -->|"all 14 match"| WIN["seed found, decrypt whole ciphertext"]
```

### Faded Example

Same cipher, a new instance (generated by me from the same `mt_cipher`, seed hidden). The known `A`s are again the tail. Fill the four blanks and find the seed.

`25 b6f02a6113356401f20b59f4ff2d7cebabef523b1b99067a3c`

```python
ct    = bytes.fromhex("b6f02a6113356401f20b59f4ff2d7cebabef523b1b99067a3c")
KNOWN = b"A" * 14
off   = len(ct) - ____              # (a)
ks    = bytes(c ^ p for c, p in zip(ct[____:], KNOWN))   # (b)
for seed in range(____):            # (c)
    low = bytes(w & 0xFF for w in islice(mt_stream(seed), ____))[off:]   # (d)
    if low == ks: print(seed)
```

> [!question] Fill (a)–(d), then predict the number of seeds that pass byte 1 and the prefix length.

> [!check]- Answer & Why  
> (a) `len(KNOWN)` = 14. (b) `off` = 11. (c) 65536. (d) `off + len(KNOWN)` = 25, because you must generate outputs up to the last known byte. The extracted keystream is `b5be6c3daaeaae137a5ad8473b7d`. The search returns seed **51203**, and decrypting gives the 11-byte prefix `3ac1087d2e95f46b01d8c7` followed by the `A`s. I confirmed this with an equivalent run of the same search. Expect about 256 seeds to pass byte 1 and one to survive all 14. The prefix length is simply `off`.

### Boundary Conditions & Failure Modes

**Failure: zero survivors at byte 1.** Expected is about 256, so zero means the pipeline disagrees with the oracle. Check, in order:

1. The extraction rule, for example low byte versus all four bytes of each output.
2. The offset, for example a wrong tail position.
3. Whether the seed range really is 16 bits.

**Failure: seed is 32 bits.** Using my measured rate, $2^{32} \times 0.235\text{ ms} \approx 1.0\times10^{6}$ s, about 11.7 days in pure Python on one core. Re-triage: a C implementation is much faster [Inference], and more output may open the state-reconstruction route from ch06.it03.

**Failure: known text is in the middle and its offset is unknown.** Wrap the search in a loop over possible offsets. The work multiplies by the number of offsets, and the false-positive rate rises accordingly.

| Known bytes matched | Expected false seeds out of 65,536 |
| --- | --- |
| 1 | $65{,}536/2^{8} = 256$ |
| 2 | $65{,}536/2^{16} = 1$ |
| 4 | $65{,}536/2^{32} \approx 0.000015$ |

With fewer than about 4 known bytes, verify any survivor by decrypting the whole message and checking that it looks like text.

**Time limit.** If you are past 45 minutes, stop. Run `check_mt.py` first, since a wrong generator makes every other step fail silently.

### Exit Check (Unassisted Problem & Transfer)

> [!question] **Part A (unassisted).** Ciphertext, 19 bytes: `12e06e5eb4a4b14a03a30c2197a98b92f448bf`. The cipher is the one above, with a 16-bit seed and a known tail of 14 `A`s. Recover the seed and the unknown prefix.
>
> **Part B (transfer).** A password-reset token is `f"{w0:08x}{w1:08x}"`, where `w0` and `w1` are the first two tempered outputs of MT19937 seeded with a Unix timestamp. The token is `50959ef5849cbd9b`. You know it was issued between 1700000000 and 1700003599. Find the seed. There is no ciphertext and no XOR here, so say why the same attack applies.

> [!check]- Answer & Why  
> **A.** Offset $19-14=5$. The extracted keystream is `e5f00b42e24d60d6e8cad3b509fe`. The seed is **4093**, and the prefix is `d1e07b92c6`. I confirmed it with the same search.
>
> **B.** The seed is **1700003217**. The search over 3,600 seeds took 0.77 s on my machine. The token is exactly the keystream, because it is the generator output with nothing XORed on. That is the same as XORing against all-zero known plaintext. The chance of a wrong seed matching 64 bits is about $3600/2^{64}$, which is negligible.

### Retention Anchors

**Decision triggers**

- Ciphertext length equals plaintext length, a named generator is visible, and the seed range is small: build the seed search.
- Known plaintext available: XOR it away to get keystream bytes.

**Invariants**

- The key of a generator-based stream cipher is the seed. Count the seed space.
- Survivor counts after 1 and 2 bytes act as a built-in correctness check: about 256, then about 1.

**Common error traps**

- Matching one byte and stopping.
- Extracting keystream bytes differently from the oracle.
- Using the wrong offset when the known text sits at the tail.
- Trusting an MT19937 that has no assertion against the 5489 / 10,000th-output values.
