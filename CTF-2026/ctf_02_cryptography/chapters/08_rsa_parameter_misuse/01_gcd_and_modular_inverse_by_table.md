## gcd and Modular Inverse by Table

### Advance Organizer

**Where you are.** Chapter 8 is about RSA parameter misuse. Almost every attack in it ends with one chore: *undo a multiplication that wrapped around*. This unit builds that chore by hand and then in code, before any RSA appears.

**What you already have.**

- *Wraparound Arithmetic on Bytes (ch00.it04):* adding $k$ to a byte wraps at 256, and you undo it by adding $256-k$.
- *Rearranging a single equation:* you can move a term to the other side to solve for one unknown.

**New here (three ideas).**

1. **Euclidean algorithm:** repeated divide-and-keep-the-remainder. It finds the **gcd** (greatest common divisor, the biggest number that divides both inputs evenly).
2. **Back-substitution:** rewriting that chain of divisions backwards, so the gcd is expressed using the two original numbers.
3. **Modular inverse existence:** when the multiplicative undo exists and when it doesn't. Its name is **modular inverse**, and it is multiplication's counterpart of the additive undo you already know.

**Timebox for a novice.** About 10 minutes for the hand trace and about 15 for the code and checks. **Stop and re-triage if:** after 10 minutes on numbers below 100 your hand-computed inverse still fails the check $a\cdot x \bmod m = 1$. Switch to the table method (the cheapest falsifying test) and find which division line was wrong.

> [!question] Entry Prediction  
> A byte is multiplied by a fixed number and wrapped at 256, using $(x\cdot k) \bmod 256$ for every $x$ from 0 to 255. How many *different* output bytes appear for $k=3$? For $k=2$? Commit to two numbers before opening the answer.
>
> > [!check]- Answer & Why  
> > Observed: **256** outputs for $k=3$ and **128** for $k=2$.
> >
> > With $k=2$, $x$ and $x+128$ collide, because $2(x+128) = 2x + 256 \equiv 2x$. Every output is even, and the top bit of $x$ is lost. Two inputs that produce the same output cannot be told apart afterwards, so no undo can exist.
> >
> > With $k=3$ every input has its own output, so an undo exists. It is the byte $171$, since $3\cdot171 = 513 = 2\cdot256+1$. The rest of this unit explains *which* multipliers are safe and how to *find* the undo.

### Concrete-to-Abstract Model

#### Concrete: a table you can read

**Base image:** Debian lab image (pinned). **Observed on:** Ubuntu 24.04.5 LTS, `python3` 3.12.3, standard library only. I could not run this on Debian itself; integer arithmetic is deterministic, so I expect identical output **[Inference]**. Record your image's `python3 --version` in your transcript.

The first real artifact is the CryptoHack problem *Modular Inverting* (General → Mathematics, in the public *Modular Arithmetic* course). CryptoHack is a permanent practice platform, not a live competition. The statement asks for $d$ with $3\cdot d \equiv 1 \pmod{13}$. The symbol $\equiv$ ("congruent") means both sides leave the same remainder after dividing by 13. Observed table of $3x \bmod 13$:

| $x$ | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | **9** | 10 | 11 | 12 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| $3x \bmod 13$ | 0 | 3 | 6 | 9 | 12 | 2 | 5 | 8 | 11 | **1** | 4 | 7 | 10 |

Each value in the bottom row appears exactly once. That is the table's signature of "an undo exists". The row with remainder 1 gives $d=9$, since $27 = 2\cdot13+1$.

#### Concrete, second case: a table with no 1

The same shape for $6x \bmod 9$, observed: `[0, 6, 3, 0, 6, 3, 0, 6, 3]`. The values repeat, and they are only ever $0, 3, 6$. Remainder 1 never appears, so there is no inverse. Both tables are the same experiment with different numbers.

#### Representational: the Euclid chain, forward then backward

For small moduli the table is enough. For big ones the number of rows is the **search space size**, and it grows with the modulus. The Euclidean algorithm avoids the table. This is the trace for $7$ modulo $40$, observed from code:

```mermaid
flowchart TD
  subgraph F["Forward: divide, keep the remainder, repeat"]
    A["40 = 5·7 + 5"] --> B["7 = 1·5 + 2"] --> C["5 = 2·2 + 1"] --> D["2 = 2·1 + 0 → stop"]
  end
  C -->|"last nonzero remainder 1 is the gcd"| G["1 = 5 − 2·2"]
  subgraph R["Backward: replace each remainder using the line above it"]
    G --> H["1 = 5 − 2·(7 − 5) = 3·5 − 2·7"] --> I["1 = 3·(40 − 5·7) − 2·7 = 3·40 − 17·7"]
  end
  I --> J["mod 40 the 3·40 vanishes: 7·(−17) ≡ 1, so inverse = 40 − 17 = 23"]
```

#### Abstract: the invariant

> **Invariant.** Each line of the forward chain preserves the gcd, because anything dividing both $b$ and $a$ also divides $b - q\cdot a$. So the last nonzero remainder is $\gcd(m,a)$. Back-substitution writes that gcd as $m\cdot s + a\cdot t$ with whole numbers $s,t$.
>
> If the gcd is 1, then $a\cdot t = 1 - m\cdot s \equiv 1 \pmod m$, so $t$ is the inverse.
>
> If the gcd is $g>1$, every number of the form $m\cdot s+a\cdot t$ is a multiple of $g$. The value 1 is out of reach, so **no inverse exists**.

### Worked -> Faded Practice + Misconception Repair

#### Worked example: inverse of 7 modulo 40, with the reason for each step

| Step | Action | Why |
| --- | --- | --- |
| 1 | $40 = 5\cdot7+5$ | Divide the bigger number by the smaller and keep the remainder, which is 5. |
| 2 | $7 = 1\cdot5+2$ | Slide the window: the old divisor 7 is divided by the old remainder 5. |
| 3 | $5 = 2\cdot2+1$ | Remainder 1 appears, so nothing larger can divide both numbers. |
| 4 | $2 = 2\cdot1+0$ | Remainder 0 means stop. The last nonzero remainder, **1**, is the gcd. |
| 5 | $1 = 5 - 2\cdot2$ | Rearrange step 3 to isolate the gcd. |
| 6 | $1 = 5 - 2(7-5) = 3\cdot5 - 2\cdot7$ | Step 2 rearranged says $2 = 7-5$. Substitute it and collect terms. |
| 7 | $1 = 3(40-5\cdot7) - 2\cdot7 = 3\cdot40 - 17\cdot7$ | Step 1 rearranged says $5 = 40-5\cdot7$. Substitute it again. |
| 8 | $7\cdot(-17) \equiv 1 \pmod{40}$, so $-17 \equiv 23$ | The $3\cdot40$ term leaves remainder 0, so only $-17\cdot7$ is left. Wrap $-17$ into $0..39$ by adding 40. |
| 9 | Check: $7\cdot23 = 161 = 4\cdot40+1$ | An answer you didn't check is a guess. |

#### Decision record: what the artifact told us

| Artifact in the challenge | What it triggers | Alternative rejected | Why rejected |
| --- | --- | --- | --- |
| "find $d$ such that $a\cdot d \equiv 1 \pmod m$", or a byte stage computing $(k\cdot x) \bmod 256$ | Modular inverse by extended Euclid | Table of all $m$ products | Works at $m=13$. The row count is the modulus, which is hopeless for large moduli. |
| Same | Same | Wrapper call `pow(a,-1,m)` | Gets the answer without the mechanism, and fails the unaided goal. We keep it only as a cross-check. |

#### Code it from primitives

```bash
# Base image: Debian lab image (pinned). Observed on Ubuntu 24.04.5 LTS, python3 3.12.3, stdlib only.
# Predict first: what will egcd(7, 40) return? (g, x, y) with 7*x + 40*y == g.
python3 inv.py
```

```python
# inv.py
def egcd(a, b):
    """return (g, x, y) with a*x + b*y == g == gcd(a, b)"""
    if b == 0:
        return a, 1, 0                  # base case: gcd(a, 0) = a = a*1 + 0*0
    g, x, y = egcd(b, a % b)            # forward chain: the next division line
    return g, y, x - (a // b) * y       # backward: back-substitution as the calls return

def modinv(a, m):
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("no inverse: gcd(%d,%d)=%d" % (a, m, g))
    return x % m                        # wrap a negative coefficient into 0..m-1

assert modinv(7, 40) == 23 and (7 * 23) % 40 == 1
assert modinv(3, 13) == 9
for a in range(256):
    try:
        inv = modinv(a, 256)
        assert (a * inv) % 256 == 1 and inv == pow(a, -1, 256)   # pow = cross-check only
    except ValueError:
        assert a % 2 == 0               # every failure is an even multiplier
print("invertible mod 256:", sum(1 for a in range(256) if egcd(a, 256)[0] == 1))
print("egcd(7,40) ->", egcd(7, 40))
print("egcd(26513,32321) ->", egcd(26513, 32321))
try: modinv(6, 9)
except ValueError as e: print("modinv(6,9):", e)
```

Observed values (the asserts are silent when they pass):

```
invertible mod 256: 128
egcd(7,40) -> (1, -17, 3)
egcd(26513,32321) -> (1, 10245, -8404)
modinv(6,9): no inverse: gcd(6,9)=3
```

`(1, -17, 3)` matches step 7: $7\cdot(-17) + 40\cdot3 = 1$. The `26513, 32321` line is the public statement of CryptoHack's *Extended GCD*. The two primes share no factor, so the gcd is 1. For a cross-check, Python 3.8+ raises `ValueError: base is not invertible for the given modulus` on `pow(6, -1, 9)`.

#### Faded step: finish the trace yourself

> [!question]  
> Find the inverse of $11$ modulo $26$. The forward chain is given:  
> $26 = 2\cdot11+4$, $11 = 2\cdot4+3$, $4 = 1\cdot3+1$, $3 = 3\cdot1+0$.  
> Write the backward substitutions from $1 = 4 - 3$ down to "$1 = \_\cdot26 - \_\cdot11$", wrap into $0..25$, and check.
>
> > [!check]- Answer & Why  
> > $1 = 4 - 3$. Using $3 = 11 - 2\cdot4$ gives $1 = 4 - (11 - 2\cdot4) = 3\cdot4 - 11$. Using $4 = 26 - 2\cdot11$ gives $1 = 3(26 - 2\cdot11) - 11 = 3\cdot26 - 7\cdot11$.
> >
> > So $11\cdot(-7)\equiv1$, and $-7 \equiv 19 \pmod{26}$. Check: $11\cdot19 = 209 = 8\cdot26+1$ ✓.
> >
> > The pattern is the same as in the worked example. Isolate the 1 from the *last useful* line, then substitute upward one line at a time, always replacing the remainder you just introduced.

#### The failed path: the wrong hypothesis

> **Hypothesis (wrong):** "The inverse of 3 is just $1\div3$, then take the remainder."

> [!question]  
> Python gives `1/3 = 0.3333333333333333` and `1//3 = 0`. If you take $d$ = `1//3`, what does `(3*d) % 13` print, and what does that say about the hypothesis?
>
> > [!check]- Answer & Why  
> > It prints **0**, not 1 (observed), so the check fails. The true inverse is 9, which is nowhere near $\tfrac13$.
> >
> > Two things kill the hypothesis. First, $\tfrac13$ is not a whole number, so it is not a byte, a table row, or a remainder. Second, "ordinary division" has no wraparound, and the inverse only means something in the wrapped world. Even $13/3 = 4.333\ldots$ in the observed output is no use. Modular inverse is *found by the Euclidean chain*, and the product check is what confirms it.

#### Existence: predict, then test

> [!question]  
> Without running code, which of these has an inverse: $14 \bmod 256$, or $15 \bmod 26$? Compute each gcd first.
>
> > [!check]- Answer & Why  
> > $\gcd(14,256)=2$, so **no inverse**: 14 is even, like the $k=2$ case in the Entry Prediction. $\gcd(15,26)=1$, so an inverse **exists**.
> >
> > Recognition rule: for modulus 256, every even multiplier fails and every odd one works. That matches the observed count of 128 invertible values.

### Exit Check (Production & Transfer)

Not an archived challenge: a constructed drill. The numbers were checked by running them.

> [!question]  
> **Part 1 (cause).** In your own words, why can a multiplier with $\gcd(k,256)>1$ never be undone? Use the idea that $m\cdot s + k\cdot t$ can only produce multiples of the gcd.
>
> **Part 2 (transfer).** A scrambler computes $c = (9\cdot p) \bmod 256$ on each byte $p$. You capture the ciphertext bytes `[136, 141, 204]`. Find the multiplier that undoes it by hand with the Euclidean chain, then recover the three plaintext bytes. (Timebox: 8 minutes. Re-triage if your inverse fails $9\cdot x \bmod 256 = 1$.)
>
> > [!check]- Answer & Why  
> > **Part 1.** Every combination $256s + kt$ is divisible by $g=\gcd(k,256)$. If $g>1$, the value 1 can never be produced, so no $t$ satisfies $kt\equiv1$. Equivalently, two plaintexts collide on one ciphertext, as with $x$ and $x+128$ for $k=2$.
> >
> > **Part 2.** $256 = 28\cdot9+4$, $9 = 2\cdot4+1$, $4 = 4\cdot1+0$, so the gcd is 1 and an inverse exists. Backward: $1 = 9 - 2\cdot4 = 9 - 2(256 - 28\cdot9) = 57\cdot9 - 2\cdot256$. So the inverse is **57** (observed: `9*57 % 256 == 1`).
> >
> > Undo each byte with $57\cdot c \bmod 256$, which gives `[72, 101, 108]` (observed), the ASCII letters "Hel". Multiplying by 57 is the same kind of move as your additive undo from ch00.it04, in multiplication form.

### Retention Anchors

**Core primitives**

- $\gcd(m,a)=\gcd(a,\ m \bmod a)$: the Euclidean step.
- Back-substitution: unwinding the chain to write $g = m\cdot s + a\cdot t$.
- Inverse of $a$ modulo $m$: $t \bmod m$, confirmed by $(a\cdot t) \bmod m = 1$.

**Causal edges**

- Remainder chain → gcd, because each step preserves the common divisors.
- gcd $=1$ → $m\cdot s$ drops out under the wrap → $t$ is the inverse.
- gcd $>1$ → collisions (two inputs, one output) → no undo, as the $k=2$ byte case and the $6x \bmod 9$ table both showed.

**Boundary conditions and re-triage**

- The table method is a *test*, not a *tool*: it works for small moduli, and its cost grows with the modulus.
- For modulus 256, only odd multipliers are invertible.
- Always run the product check. If it fails twice, stop and recompute each $q\cdot b + r$ line.
- Wrong turn to remember: "$1\div a$ then remainder" gives 0 for $a=3$, and 0 fails the check.

**Next:** ch08.it02, *A Toy RSA Instance End to End*.
