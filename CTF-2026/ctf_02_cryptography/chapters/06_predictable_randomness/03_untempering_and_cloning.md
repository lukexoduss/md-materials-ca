## Untempering and Cloning

### Advance Organizer

**Goal.** Given 624 consecutive raw 32-bit outputs of an MT19937 generator, rebuild its internal state and predict every later output. You do this by undoing the four tempering steps one at a time, with no seed search.

**Prerequisites.**

- *Refresher (ch06.it02):* you wrote MT19937 as 624 stored 32-bit words. A twist step rebuilds all 624 words, and each output is one stored word passed through four tempering steps (shift-and-XOR with masks).
- *Spiral link (ch00.it05):* `y = x ^ k` is an equation you can solve for `x`. Here `k` depends on `x`, so you solve it a few bits at a time.

**This procedure applies when all three are true.**

1. The target prints or leaks full 32-bit integers from a Mersenne Twister. For example, the source uses MT19937, or Python's `random.getrandbits(32)`.
2. You can collect at least 624 consecutive outputs.
3. The integers are not truncated or reduced, for example by `% 100` or `>> 24`.

**Real artifact.** Cryptopals Set 3, Challenge 23, "Clone an MT19937 RNG from its output". It is publicly archived and has no fixed flag or data file. It asks you to build the victim and the attacker yourself, so the lab below plays both sides. The victim is seeded with 5489, and its first three outputs `3499211612, 581869302, 3890346734` are the standard published reference vector for the algorithm. You will see them reproduced.

**Environment (applies to every command block).**

- Base image: your pinned Debian lab image.
- Package: `python3`, standard library only, no `pip`.
- Observed outputs below were captured on Ubuntu 24.04.5 with Python 3.12.3. I did not run them on Debian. The code is pure integer arithmetic, so the output should be identical. If yours differs, stop and diff before continuing.

**Timebox for a novice: 60–90 minutes.** About 20 minutes for the 8-bit toy by hand, 30 for the code, 20 for the clone.

> [!question] Entry Prediction  
> Tempering ends with `y ^= y >> 18`. A friend says: "Mixing bits like that is one-way, like a hash, so seeing outputs can't reveal the stored word." You have 100,000 random 32-bit values. You try the obvious inverse of `y ^= y >> 11`, which is applying `y ^= y >> 11` again. About how many of the 100,000 does it restore correctly?
>
> > [!check]- Answer & Why  
> > Almost none. Applying it once restores only about 100 of the 100,000. The observed result is 99,898 failures. Applying `y ^= y >> 11` twice does not cancel, because the value being shifted changed after the first application. The step is not self-inverse. It is still reversible, and the lab shows the working inverse below. The "one-way like a hash" claim is the hypothesis this unit kills.

### Conceptual Why + Worked Example

**Why it works.** Each tempering step has the form $y = x \oplus (\text{shifted } x)$. A right shift by $s$ drags the top $s$ bits down and leaves the top $s$ bits of $y$ untouched. So the top $s$ bits of $x$ are already known. Those known bits tell you what was XORed into the *next* $s$ bits, so you can undo them. Repeat until all 32 bits are recovered. Each step is a one-to-one function, so no information is lost. A hash is different because it discards information. XOR is self-inverse, so solving for any operand works once you know the other operand.

**Concrete (8 bits, shift 3).** Take `x = 10110100`. Then `x >> 3 = 00010110`, so `y = x ^ (x >> 3) = 10100010`. The relation per bit is $y_i = x_i \oplus x_{i+3}$, so $x_i = y_i \oplus x_{i+3}$.

| Round | Bits of $x$ recovered | Calculation | Result |
| --- | --- | --- | --- |
| A | $x_7x_6x_5$ | $x_{i+3}$ does not exist, so $x_i = y_i$ | `101` |
| B | $x_4x_3x_2$ | `000` ⊕ (`101` from round A) | `101` |
| C | $x_1x_0$ | `10` ⊕ ($x_4x_3$ = `10`) | `00` |

Joined, this gives `10110100`, which matches `x`. Each round fixes $s$ more bits, so you need $\lceil 8/3 \rceil = 3$ rounds.

```bash
# Base image: pinned Debian lab; package: python3 (stdlib). Observed on Ubuntu 24.04.5 / Python 3.12.3
cat > toy.py <<'EOF'
x = 0b10110100
y = x ^ (x >> 3)
print("toy y =", format(y, '08b'))
r = y
for p in range(1, 4):
    r = y ^ (r >> 3)          # each pass trusts the bits fixed by the last one
    print("pass", p, format(r, '08b'), "== x" if r == x else "")
EOF
python3 toy.py
# Observed:
# toy y = 10100010
# pass 1 10110110
# pass 2 10110100 == x
# pass 3 10110100 == x
```

Pass 1 gets the top 6 bits right (`101101`). Pass 2 gets all 8.

#### Representational view: the four steps and their inverses

```mermaid
flowchart LR
  W["stored word x"] --> T1["y ^= y >> 11"]
  T1 --> T2["y ^= (y << 7) & 0x9D2C5680"]
  T2 --> T3["y ^= (y << 15) & 0xEFC60000"]
  T3 --> T4["y ^= y >> 18"]
  T4 --> O["observed output"]
  O -. "undo first" .-> U4["undo >> 18"]
  U4 -.-> U3["undo << 15"]
  U3 -.-> U2["undo << 7"]
  U2 -.-> U1["undo >> 11"]
  U1 -.-> W
```

Solid arrows are what the generator does. Dotted arrows are what you do, in reverse order. Undoing in the wrong order fails, because each step's inverse assumes the bits it sees came out of exactly that step.

### Abstract form and the 32-bit worked example

The general inverse has two cases. For a right shift by $s$:

$$
x \leftarrow y \oplus (x \gg s), \quad \text{repeated } \lceil 32/s \rceil \text{ times, starting from } x = y.
$$

For a left shift by $s$ with mask $m$, the low $s$ bits are already correct and the fix spreads *upward*:

$$
x \leftarrow y \oplus \big((x \ll s) \,\&\, m\big) \,\&\, \texttt{0xFFFFFFFF}.
$$

Where a mask bit is 0, nothing was XORed in, so those bits of $y$ and $x$ already agree. The `& 0xFFFFFFFF` is the 32-bit masking you already use, and it discards bits shifted past bit 31.

Pass counts are $\lceil 32/11 \rceil = 3$, $\lceil 32/7 \rceil = 5$, $\lceil 32/15 \rceil = 3$ and $\lceil 32/18 \rceil = 2$. The last is a harmless extra pass, because 18 is more than half of 32.

```bash
# Base image: pinned Debian lab; package: python3 (stdlib). Observed on Ubuntu 24.04.5 / Python 3.12.3
cat > mt_clone.py <<'EOF'
N, M = 624, 397
MASK32 = 0xFFFFFFFF

def temper(y):
    y ^= y >> 11
    y ^= (y << 7) & 0x9D2C5680
    y ^= (y << 15) & 0xEFC60000
    y ^= y >> 18
    return y & MASK32

def undo_right(y, s):
    x = y
    for _ in range(-(-32 // s)):          # ceil(32 / s) passes
        x = y ^ (x >> s)
    return x & MASK32

def undo_left(y, s, mask):
    x = y
    for _ in range(-(-32 // s)):
        x = y ^ ((x << s) & mask)
    return x & MASK32

def untemper(y):                          # reverse order of temper()
    y = undo_right(y, 18)
    y = undo_left(y, 15, 0xEFC60000)
    y = undo_left(y, 7, 0x9D2C5680)
    y = undo_right(y, 11)
    return y

class MT:                                 # your ch06.it02 generator, condensed
    def __init__(self, seed=None, state=None):
        if state is not None:             # clone path: adopt a recovered state
            self.mt, self.i = list(state), N
            return
        self.mt = [seed & MASK32]
        for k in range(1, N):
            self.mt.append((1812433253 * (self.mt[-1] ^ (self.mt[-1] >> 30)) + k) & MASK32)
        self.i = N
    def twist(self):
        for k in range(N):
            y = (self.mt[k] & 0x80000000) | (self.mt[(k + 1) % N] & 0x7FFFFFFF)
            self.mt[k] = self.mt[(k + M) % N] ^ (y >> 1) ^ (0x9908B0DF if y & 1 else 0)
        self.i = 0
    def next32(self):
        if self.i >= N:
            self.twist()
        y = temper(self.mt[self.i]); self.i += 1
        return y
EOF
python3 - <<'EOF'
from mt_clone import *
g = MT(5489); print([g.next32() for _ in range(3)])
y = 0x12345678
a = y ^ (y >> 11);                     print("after >>11 :", hex(a))
b = a ^ ((a << 7) & 0x9D2C5680) & MASK32;   print("after <<7  :", hex(b))
c = b ^ ((b << 15) & 0xEFC60000) & MASK32;  print("after <<15 :", hex(c))
d = c ^ (c >> 18);                     print("after >>18 :", hex(d))
print("undo >>18  :", hex(undo_right(d, 18)))
print("undo <<15  :", hex(undo_left(undo_right(d, 18), 15, 0xEFC60000)))
EOF
# Observed:
# [3499211612, 581869302, 3890346734]        <- matches the published reference vector
# after >>11 : 0x123610f2
# after <<7  : 0xb3e40f2
# after <<15 : 0x2b7e40f2
# after >>18 : 0x2b7e4a2d
# undo >>18  : 0x2b7e40f2    (== value after <<15)
# undo <<15  : 0xb3e40f2     (== value after <<7)
```

The stage values after each undo equal the stage values after each temper step, in reverse. Compare them to confirm the inverse is exact.

### Cloning: from outputs to state

**Why 624 outputs are enough.** Each output is $\text{temper}(w)$ for one stored word $w$. Untempering gives $w$ back. Collect 624 consecutive untempered words and you hold the full state. Set the position counter to 624, so the next call twists, and your copy produces the same stream as the victim.

```bash
# Base image: pinned Debian lab; package: python3 (stdlib). Observed on Ubuntu 24.04.5 / Python 3.12.3
cat > clone.py <<'EOF'
from mt_clone import MT, untemper

victim = MT(5489)                                # lab stand-in for the challenge's generator
seen = [victim.next32() for _ in range(624)]     # the only thing the attacker gets to see

clone = MT(state=[untemper(o) for o in seen])    # rebuild the 624-word state, index = 624
pred = [clone.next32() for _ in range(5)]
real = [victim.next32() for _ in range(5)]
print("predicted:", pred)
print("real     :", real)
print("match    :", pred == real)
EOF
python3 clone.py
# Observed:
# predicted: [4178893912, 610818241, 2787397224, 2762441380, 3437393657]
# real     : [4178893912, 610818241, 2787397224, 2762441380, 3437393657]
# match    : True
```

**Decision log.** The cheapest falsifying test is the first predicted output. If it matches, the state is right. If it fails, the untemper step is wrong.

| Alternative | Why rejected here |
| --- | --- |
| Seed search (it02 bounded seed window) | Needs a bounded seed window. You have no such bound, and cloning needs no seed. |
| Treating tempering as a hash and giving up | Killed by the round-trip test below. |
| Statistical guessing of the next output | Cannot be exact. The clone is exact. |

### Faded Example

Undo the third tempering step on the 32-bit value `0x0b3e40f2`. The forward step was `y ^= (y << 7) & 0x9D2C5680`. Fill in the blanks.

```python
def undo_left(y, s, mask):
    x = y
    for _ in range(____):            # (1) how many passes for s = 7?
        x = y ^ (____ & mask)        # (2) what gets masked?
    return x & 0xFFFFFFFF
```

> [!question]  
> Fill in blanks (1) and (2). Then say which 7 bits of the answer are correct after pass 1, and which after pass 2.
>
> > [!check]- Answer & Why  
> > (1) `-(-32 // 7)`, which is $\lceil 32/7 \rceil = 5$. Each pass fixes 7 more bits, and 5 passes cover 35 ≥ 32 bits.  
> > (2) `(x << 7)`. The mask applies to the *shifted current guess*, as in the generic left-shift formula above.
> >
> > Pass 1 fixes bits 0–6, the low 7. Pass 2 fixes bits 7–13, and so on upward. A left shift pushes information up, so the known bits grow from the bottom. For `0x0b3e40f2` the result is `0x123610f2`, the value after `>> 11`, as in the observed stage table.

### Boundary Conditions & Failure Modes

**Wrong hypothesis and the evidence that kills it.** *Hypothesis:* tempering is one-way like a hash, so state cannot be recovered. *Evidence:* the round-trip test below shows 0 failures in 100,000 random values. A function that loses information cannot be undone exactly even once.

```bash
# Base image: pinned Debian lab; package: python3 (stdlib). Observed on Ubuntu 24.04.5 / Python 3.12.3
cat > fail.py <<'EOF'
import random
from mt_clone import temper, untemper

random.seed(1)                                   # arbitrary 32-bit test inputs, not MT19937 state
vals = [random.getrandbits(32) for _ in range(100000)]

def naive_untemper_step(t):                      # the tempting one-line inverse of  y ^= y >> 11
    return t ^ (t >> 11)

bad = sum(1 for v in vals if naive_untemper_step(v ^ (v >> 11)) != v)
print("naive one-pass failures:", bad, "of", len(vals))
print("full round-trip failures:", sum(1 for v in vals if untemper(temper(v)) != v), "of", len(vals))
EOF
python3 fail.py
# Observed:
# naive one-pass failures: 99898 of 100000
# full round-trip failures: 0 of 100000
```

The naive failure count is exactly why the pass loop exists. One pass fixes only the top 11 bits.

**When the procedure breaks.**

| Situation | Why it breaks | What to do |
| --- | --- | --- |
| Output is truncated or reduced, such as `>> 24` or `% 100` | Untempering needs all 32 bits. Lost bits cannot be recovered. | Not solvable by this procedure alone. Re-triage. |
| Python `random.random()` instead of `getrandbits(32)` | It combines two 32-bit outputs into one 53-bit float, discarding bits. You do not see full outputs. | Look for an integer-returning interface. |
| Fewer than 624 consecutive outputs | The remaining words are unknown. | Re-triage to the it02 seed-window search. |
| Gaps in the sample, such as every other output | The words must be consecutive. | Re-collect or re-triage. |
| Wrong undo order | Each inverse assumes its own step produced the bits. | Reverse the order exactly. |

**Stop and re-triage if:**

- the round-trip test fails on any random value after 25 minutes of debugging. Go back to the 8-bit toy.
- the clone's first predicted output mismatches and 15 minutes of checking the undo order, the pass counts and the mask constants does not fix it.
- you cannot obtain at least 624 consecutive full 32-bit outputs.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Unassisted problem.** An 8-bit tempering step is `y = x ^ ((x << 2) & 0b10110110)`, truncated to 8 bits. You observe `y = 0b11001010`. Recover `x` and verify it.
>
> > [!check]- Answer & Why  
> > Use the left-shift inverse with $s = 2$, starting from $x = y$, for $\lceil 8/2 \rceil = 4$ passes. Observed passes: `11101010`, then `01101010`, then `01101010`, then `01101010`.
> >
> > Answer: `x = 01101010`.
> >
> > Verify by running the forward step: `x << 2` truncated to 8 bits is `10101000`. ANDed with `10110110` that is `10100000`. XORing with `01101010` gives `11001010`, which equals `y`.
> >
> > The value stabilises early because the mask has zero bits. It would be wrong to stop after one pass in general, because the number of passes needed depends on how far the bit-by-bit dependency reaches.

> [!question]  
> **Transfer.** You connect to a generator that has already produced an unknown number of outputs, and you start recording partway through its 624-output cycle, so your 624 values do not line up with a twist boundary. Can you still clone it? What would stop you?
>
> > [!check]- Answer & Why  
> > Yes. In the lab I discarded 100 outputs, recorded the next 624, and the clone matched the next three outputs (`mid-block match: True`). The generator's recurrence runs along the continuous stream of words, so any 624 consecutive words determine all later words. Block alignment does not matter.
> >
> > What would stop you: truncated outputs (such as only the top bits), missing outputs inside your window, or fewer than 624 values. Each means you do not hold 624 consecutive full 32-bit words. The first of those is the `random.random()` case in the table above.

### Retention Anchors

**Decision triggers.**

- Raw 32-bit integers from a Mersenne Twister and at least 624 consecutive → untemper and clone.
- Truncated, reduced or float outputs → this does not apply. Re-triage.
- Fewer than 624 outputs → fall back to the bounded seed window from it02.

**Invariants.**

- Undo in reverse order: `>>18`, then `<<15`, then `<<7`, then `>>11`.
- Passes per step are $\lceil 32/s \rceil$. A right-shift fix spreads downward and a left-shift fix spreads upward.
- The first predicted output is the cheapest test. A match proves the state is right.

**Error traps.**

- Applying the forward step twice as an inverse. It fails on 99.9% of inputs.
- Forgetting `& 0xFFFFFFFF` after a left shift.
- Setting the clone's position to 0 instead of 624, which skips the twist and predicts the wrong stream.

**Spiral.** The "one-way" intuition fails here for the same reason it fails for XOR in ch00.it05: with enough known context, every operand can be solved for.

**Next:** ch06.it04 uses a weak generator as a stream cipher.
