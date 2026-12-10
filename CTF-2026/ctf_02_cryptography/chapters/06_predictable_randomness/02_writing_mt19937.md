## Writing MT19937

### Advance Organizer

**Goal:** Build the MT19937 generator (the Mersenne Twister) from published arithmetic, using only shifts, XOR, AND and a 32-bit mask. Then prove it correct by matching a reference implementation output for output.

**Prerequisites (one line each):**

- *ch06.it01:* you recovered a seed by trying every candidate in a small window and keeping the one whose output matched.
- *ch00.it04:* byte arithmetic wraps around, which is a remainder (mod 256).
- *ch00.it05:* XOR is its own undo ($a \oplus b \oplus b = a$).

**When this procedure applies:** the task says "implement MT19937", or the artifacts contain these constants: `624`, `397`, `0x9908b0df`, `1812433253`, `0x9d2c5680`, `0xefc60000`. Cryptopals Set 3, Challenge 21 is the retired public exercise for this unit.

**Four new ideas (defined where first used):**

1. **624-word internal state:** the generator's memory is a list of 624 numbers, each 32 bits.
2. **State twist:** a bulk step that rewrites all 624 numbers.
3. **Output tempering:** four shift-and-XOR steps applied to each number before it is handed out.
4. **32-bit masking:** `x & 0xFFFFFFFF`, which keeps only the low 32 bits. It is the same as the remainder mod $2^{32}$, the wraparound idea from ch00.it04 scaled up from 8 bits to 32.

**Timebox for a novice:** 90 minutes in total. Per-stage limits are in the failure-modes section.

**Environment for every command below:** Ubuntu 24.04.5 sandbox, Python 3.12.3, standard library only. All outputs are as observed there. Debian 12 ships Python 3.11. [Inference] The output should be identical, because only integer arithmetic is used. Re-run and record it in your pinned lab image.

---

> [!question] Entry Prediction  
> You port the C reference line by line into Python. Seeding uses `F * (prev ^ (prev >> 30)) + i` with `F = 1812433253`, and you forget the 32-bit mask there. The seed is `5489`, so `mt[0] = 5489`. Roughly how many bits will `mt[1]` have? Will the generator "wrap like C" on its own?
>
> > [!check]- Answer & Why  
> > About 44 bits, and no, Python will not wrap. `F` is a 31-bit number and `5489` is a 13-bit number, and a product has about as many bits as its two factors combined. C's `uint32_t` throws the high bits away silently, but Python integers grow without limit. Observed: `mt[1]` has `bit_length` 44. The mask is therefore real arithmetic you must write yourself.

---

### Conceptual Why + Worked Example

**Why the steps work.** The generator is three pieces in a pipeline. First, a seed fills 624 numbers. Second, every 624 outputs, a twist rewrites all of them from each other. Third, each output is one stored number put through the tempering shuffle. Every step is only shifts, ANDs and XORs, plus one multiply-and-add in seeding.

```mermaid
flowchart TD
    S["seed, a 32-bit integer"] --> I["seeding: mt[0] = seed, then mt[i] from mt[i-1], masked to 32 bits"]
    I --> ST["state: mt[0..623], index = 624"]
    ST --> Q{"index >= 624?"}
    Q -- yes --> TW["twist: rewrite all 624 words, index = 0"]
    TW --> P["take mt[index], index += 1"]
    Q -- no --> P
    P --> T["tempering: 4 shift-XOR steps"]
    T --> O["32-bit output"]
```

**Stage 1, seeding (observed values for seed 5489).** Hand-check `mt[1]`:

- `5489 >> 30` is `0`, so `5489 ^ 0 = 5489`.
- $1812433253 \times 5489 + 1 = 9948446125718$, which is the 44-bit number you predicted.
- Mask it: $9948446125718 \bmod 2^{32} = 1301868182$ (the same as `& 0xFFFFFFFF`).

So the state starts `[5489, 1301868182, 2938499221, 2950281878, ...]`.

**Stage 2, twist for index 0.** The rule is `x = (mt[i] & UPPER) | (mt[(i+1) % 624] & LOWER)`. `UPPER = 0x80000000` keeps only the top bit, and `LOWER = 0x7FFFFFFF` keeps the other 31 bits. The top bit comes from word `i` and the rest from word `i+1`.

- `mt[0] = 5489` has top bit 0, and `mt[1] = 1301868182` is below $2^{31}$, so `x = 1301868182`.
- `x` is even, so `xA = x >> 1 = 650934091`. An odd `x` would additionally XOR with `0x9908B0DF`.
- New `mt[0] = mt[397] ^ xA = 3183906156 ^ 650934091 = 2601187879` (the 397 comes from the published constant $M$).

**Stage 3, tempering of `2601187879`** (observed trace):

| Step | Operation | Result |
| --- | --- | --- |
| start |  | 2601187879 |
| 1 | `y ^= y >> 11` | 2602146680 |
| 2 | `y ^= (y << 7) & 0x9D2C5680` | 387288952 |
| 3 | `y ^= (y << 15) & 0xEFC60000` | 3499200376 |
| 4 | `y ^= y >> 18` | **3499211612** |

The final value `3499211612` is the first output for seed 5489.

> Base image: Ubuntu 24.04.5 sandbox, Python 3.12.3 stdlib. File `mt19937.py`:

```python
N, M = 624, 397
MASK32 = 0xFFFFFFFF
UPPER, LOWER = 0x80000000, 0x7FFFFFFF
A = 0x9908B0DF
F = 1812433253

class MT19937:
    def __init__(self, seed):
        self.mt = [0] * N
        self.mt[0] = seed & MASK32
        for i in range(1, N):
            prev = self.mt[i - 1]
            self.mt[i] = (F * (prev ^ (prev >> 30)) + i) & MASK32
        self.index = N

    def twist(self):
        for i in range(N):
            x = (self.mt[i] & UPPER) | (self.mt[(i + 1) % N] & LOWER)
            xA = x >> 1
            if x & 1:
                xA ^= A
            self.mt[i] = self.mt[(i + M) % N] ^ xA
        self.index = 0

    def next_u32(self):
        if self.index >= N:
            self.twist()
        y = self.mt[self.index]
        self.index += 1
        y ^= y >> 11
        y ^= (y << 7) & 0x9D2C5680
        y ^= (y << 15) & 0xEFC60000
        y ^= y >> 18
        return y & MASK32

if __name__ == "__main__":
    g = MT19937(5489)
    print([g.next_u32() for _ in range(5)])
```

Observed output of `python3 mt19937.py`:

```
[3499211612, 581869302, 3890346734, 3586334585, 545404204]
```

**The reference check.** CPython's `random` module contains a C implementation of MT19937. You can load your state into it and compare. `random.Random(5489)` is *not* the same generator state. Python seeds through a different routine (`init_by_array`), and its first output for seed 5489 is `3382763572`, not `3499211612`. Loading the state directly avoids that trap.

> Same environment. File `check.py`:

```python
import random
from mt19937 import MT19937, N

def reference_outputs(seed, n):
    mine = MT19937(seed)
    ref = random.Random()
    ref.setstate((3, tuple(mine.mt) + (N,), None))   # index N -> twist on first call
    return [ref.getrandbits(32) for _ in range(n)]

for seed in (5489, 1, 0xDEADBEEF):
    a = MT19937(seed)
    mine = [a.next_u32() for _ in range(2000)]
    print(hex(seed), mine == reference_outputs(seed, 2000), mine[:2])

g = MT19937(5489)
for _ in range(9999):
    g.next_u32()
print("10000th:", g.next_u32())
```

Observed output:

```
0x1571 True [3499211612, 581869302]
0x1 True [1791095845, 4282876139]
0xdeadbeef True [956529277, 3842322136]
10000th: 4123659995
```

`4123659995` matches the value the C++ standard requires for the 10000th output of a default-constructed `std::mt19937`. That is a second, independent check, so you are not trusting CPython alone. 2000 outputs cover three twists (outputs 0, 624 and 1248).

**Decision record.**

- **Trigger artifact:** the task text "implement MT19937", or the constants listed in the Advance Organizer.
- **Rejected alternatives:**
  - Calling `random.getrandbits` directly is a wrapper. It teaches nothing about the state and fails this unit's goal.
  - Pasting `mt19937ar.c` into a C compiler works but skips the integer-width lesson.
- **Chosen:** a Python port checked against a reference, with intermediate numbers (`mt[1]`, post-twist `mt[0]`, the tempering trace) so a failure is localised.

**The failed path (misconception: Python integers wrap at 32 bits like the reference).** Run seeding without the mask and compare:

```python
s = [0]*624; s[0] = 5489
for i in range(1, 624):
    s[i] = 1812433253 * (s[i-1] ^ (s[i-1] >> 30)) + i   # no mask
print(s[1], s[1].bit_length(), s[5].bit_length())
```

Observed: `9948446125718 44 167`. The reference value `1301868182` is under $2^{32}$, so the "wrapping" hypothesis is dead at the first number. Feeding that state through the rest of the pipeline gives **0 matches in 2000 outputs**. The very first output is a huge integer, and the largest output seen had 19173 bits. Once the mask is applied, the hypothesis is replaced by the rule: *every place C relied on overflow needs an explicit `& 0xFFFFFFFF`.*

---

### Faded Example

Continue the twist at index 1. Known values from the observed state: `mt[1] = 1301868182`, `mt[2] = 2938499221`, `mt[398] = 1728556020`, `A = 0x9908B0DF`.

Fill in the blanks:

1. What is `x = (mt[1] & UPPER) | (mt[2] & LOWER)`? (Hint: is each word's top bit set?)
2. Is `x` odd or even, and so which branch applies to `xA`?
3. Write the formula for the new `mt[1]`.

> [!question] Your turn  
> Work all three blanks by hand or in a Python prompt before opening the key.
>
> > [!check]- Answer & Why
> >
> > 1. `mt[1]` is below $2^{31}$, so its top bit is 0 and contributes nothing. `mt[2] = 2938499221` is at least $2^{31}$, so `LOWER` drops its top bit: $2938499221 - 2147483648 = 791015573$. So `x = 791015573`.
> > 2. `x` is odd, so `xA = (x >> 1) ^ A = 395507786 ^ 0x9908B0DF = 2392475797` (observed).
> > 3. New `mt[1] = mt[398] ^ xA = 1728556020 ^ 2392475797 = 3919438689` (observed). The index 398 is $1 + 397$.
> >
> > Why: the odd branch exists because the lowest bit of `x` decides whether the extra constant is mixed in. The same pattern repeats for every index.

---

### Boundary Conditions & Failure Modes

**Timebox and re-triage.** Stage limits for a novice are 20 minutes for seeding, 25 for the twist, 15 for tempering and 15 for the reference check. **Stop and re-triage if** a stage's intermediate numbers still mismatch after its limit. Do *not* edit later stages. Compare against the observed numbers above instead.

**Debug ladder (cheapest falsifying test first):**

1. `mt[1..3]` after seeding should be `1301868182, 2938499221, 2950281878`.
2. After one twist, `mt[0..2]` should be `2601187879, 3919438689, 2270374771`.
3. The tempering trace for `2601187879` should end at `3499211612`.

**Where it breaks:**

- **Wrong seeding routine.** `random.Random(seed)` is not `init_genrand(seed)`. It gives `3382763572` for 5489. The C reference file `mt19937ar.c` seeds its demo with an *array*, so its first output `1067595299` also differs from the single-seed `3499211612`. I observed that CPython seeded with the array `[0x123, 0x234, 0x345, 0x456]` gives `1067595299, 955945823, 477289528, 4107218783, 4228976476`. Know which seeding routine your target uses.
- **Missing masks.** Seeding needs `& MASK32`. In tempering, the `& constant` in the `<<` steps both selects bits and truncates. The final `& MASK32` is belt-and-braces here, but cheap.
- **Twist order.** The twist is *in place*. For `i >= 227`, `(i + 397) % 624` points at a word already rewritten in this same pass. Taking a snapshot copy of the old state and reading from it is wrong.
- **First call.** The twist must run *before* the first output (`index = 624` at seeding).

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Close this page. From the description only (state of 624 words, seeding recurrence, twist, tempering), write `MT19937` from scratch. Verify it with the seed-1 first two outputs `1791095845, 4282876139` and the seed-`0xDEADBEEF` first two `956529277, 3842322136` from `check.py`. Timebox: 45 minutes. If seeding or twist numbers mismatch, use the debug ladder.
>
> > [!check]- Answer & Why  
> > A correct implementation reproduces `check.py`'s observed output exactly, including `4123659995` for the 10000th output of seed 5489. Why these checks: the first two outputs test seeding, twist and tempering together. The 10000th output crosses 16 twists, so it also tests that the state evolves correctly across them.

> [!question] Transfer  
> A colleague's port copies `old = self.mt[:]` at the start of `twist` and reads every right-hand value from `old`. Their first output for seed 5489 is correct. Predict the output index where they first diverge, and why.
>
> > [!check]- Answer & Why  
> > Output index **227** (observed: first mismatch at 227; outputs 0–226 match). Output `k` of the first block reads `mt[k]` after the twist. For `i < 227`, `(i + 397) % 624` points above `i`, to a word not yet rewritten, so snapshot and in-place agree. At `i = 227`, `(227 + 397) % 624 = 0`, and in the real algorithm that word was already rewritten at `i = 0`. The snapshot version reads the stale value. Observed at index 227: reference `2397746050`, snapshot `1555238303`.

---

### Retention Anchors

**Decision triggers:**

- The constants `624`, `397`, `0x9908b0df`, `0x9d2c5680`, `0xefc60000` in an artifact mean MT19937.
- "Port from C" means check every spot where C overflow was relied on.
- A mismatch means run the debug ladder before changing code.

**Invariants:**

- Every state word and every output is below $2^{32}$.
- `index` equals 624 right after seeding, and the first call twists.
- The twist is in place and updates indices in order.

**Error traps:**

- Mixing up `random.Random(seed)` with `init_genrand(seed)`.
- Forgetting the mask in seeding.
- Using a snapshot copy in the twist.

**Next Steps / Related Topics**

- ch06.it03 (Untempering and Cloning in Predictable Randomness) builds on the generator you just wrote.
- ch06.it01 (Brute Forcing a Time Seed) is the natural place to plug this generator into a seed search.
- ch00.it04 (Wraparound Arithmetic on Bytes) is the 8-bit version of this unit's masking idea.
