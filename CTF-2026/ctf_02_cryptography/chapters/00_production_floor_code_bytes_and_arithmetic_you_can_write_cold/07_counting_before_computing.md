## Counting Before Computing

### Advance Organizer

**Where this fits:** Every crypto challenge in this course ends the same way: you either find the secret or you don't. Before you write any attack loop, you need two numbers. The first is how many candidates the secret could be. The second is how fast you can test one. This unit builds the arithmetic that turns those two numbers into a decision: run it, or look elsewhere.

**What problem it solves:** Novices lose hours to two opposite mistakes. They launch a search that cannot finish, or they dismiss a search that would have finished in seconds. A third mistake is treating a repeated value as proof of a flaw when random data produces repeats all the time.

**Refresher (ch00.it03):** There you counted items, scored candidates, and ranked them. Here you count the candidates *first*, because scoring every candidate costs time per candidate multiplied by the number of candidates.

**Timebox for this unit (novice):** 25 minutes to read and run the script. In a real challenge, the count-measure-decide routine should take you 10 minutes or less.

> [!question] Entry Prediction  
> A loop tests about 15 million candidate keys per second. It must try every possible 128-bit key. Commit to a guess: seconds, hours, years, or longer than the age of the universe (about $1.4\times10^{10}$ years)?
>
> > [!check]- Answer & Why  
> > Longer than the age of the universe, by a factor of about $10^{13}$. The measured worst case below is $2.2\times10^{31}$ seconds, about $7\times10^{23}$ years. People guess badly because $2^{128}$ is written as a short expression, but each added bit doubles the work. Counting beats intuition here.

### Intuition to Formalism (Concreteness Fading)

**Concrete: a padlock.** A 4-digit padlock has digits 0000 to 9999, so there are $10^4 = 10{,}000$ settings. You can't know which setting is correct, but you can count the settings.

**Representational: from locks to bits.** A secret made of $b$ bits has $2^b$ possible values, because each bit has two options and the choices multiply.

| Bits $b$ | Space $N = 2^b$ | Real-world feel |
| --- | --- | --- |
| 8 | 256 | one byte |
| 16 | 65,536 | two bytes |
| 24 | 16,777,216 | three bytes |
| 128 | $3.403\times10^{38}$ | 16 bytes |

You already know bit length from the earlier byte-to-big-integer work. $N$ is that same quantity, counted as possibilities instead of digits.

**Abstract: three rules.**

1. **Search space size** $N$ is the number of values the secret could take. Count it from *how the secret was chosen*, not from how long it looks.
2. **Expected trials:** if exactly one value is correct and you try values in random order, you need $(N+1)/2$ trials on average, which is about $N/2$. The worst case is $N$.
3. **Chance coincidence rate:** the probability, or expected count, that a pattern appears *by accident* in random data. For one specific value among $N$ possibilities, each random draw matches with probability $1/N$.

**Worked instance of rule 2.** Take $N=4$ keys with the target in a random position. The target is found at trial 1, 2, 3 or 4 with equal chance. The average is $(1+2+3+4)/4 = 2.5 = (4+1)/2$. ✓

### First-Principles Mechanism & Misconceptions

**Why the formula works.** Each trial removes one candidate from the pool. Trials never repeat, so the target is equally likely to sit at any position in your order. That gives the average of the positions, $(N+1)/2$.

**Measure the rate; never assume it.** The time to finish is the count divided by the speed. So you need a measured rate $r$ in trials per second:

$$
t_{\text{avg}} \approx \frac{N}{2r}
$$

Here is the measurement, run for real.

**Environment:** Ubuntu 24.04.5 LTS container, `python3` 3.12.3 from the distro, standard library only (no pip). This is *not* the pinned Debian lab image. Rerun it there and expect a different rate. That difference is the lesson: measure on the machine you will use.

```bash
cat > /tmp/rate.py << 'EOF'
import time, random

c = int.from_bytes(bytes(range(16)), "big")
p = int.from_bytes(b"known plaintext!", "big")

def trial(k):
    return (k ^ c) == p

N = 2_000_000
t0 = time.perf_counter()
hits = 0
for k in range(N):
    if trial(k):
        hits += 1
dt = time.perf_counter() - t0
rate = N / dt
print(f"trials={N} seconds={dt:.3f} rate={rate:,.0f} trials/s hits={hits}")

for bits in (24, 32, 40, 56, 64, 128):
    space = 2 ** bits
    worst = space / rate
    avg = worst / 2
    print(f"bits={bits:3d} space={space:.3e} worst={worst:.3e}s avg={avg:.3e}s avg_years={avg/31_557_600:.3e}")

random.seed(1234)
n, runs = 20, 100_000
rep = sum(1 for _ in range(runs) if len(set(random.randrange(256) for _ in range(n))) < n)
exp_pairs = n*(n-1)/2/256
print(f"n={n} runs={runs} P(any repeat) simulated={rep/runs:.4f} expected_pairs={exp_pairs:.4f}")
prod = 1.0
for i in range(n):
    prod *= (256 - i) / 256
print(f"exact P(any repeat)={1-prod:.4f}")

random.seed(99)
data = random.randbytes(1_000_000)
print("pattern 0x4141 count=", data.count(b"AA"), "expected=", round((len(data)-1)/65536, 2))
EOF
python3 /tmp/rate.py
```

**[Verified] Observed output:**

```text
trials=2000000 seconds=0.131 rate=15,315,088 trials/s hits=0
bits= 24 space=1.678e+07 worst=1.095e+00s avg=5.477e-01s avg_years=1.736e-08
bits= 32 space=4.295e+09 worst=2.804e+02s avg=1.402e+02s avg_years=4.443e-06
bits= 40 space=1.100e+12 worst=7.179e+04s avg=3.590e+04s avg_years=1.137e-03
bits= 56 space=7.206e+16 worst=4.705e+09s avg=2.353e+09s avg_years=7.455e+01
bits= 64 space=1.845e+19 worst=1.204e+12s avg=6.022e+11s avg_years=1.908e+04
bits=128 space=3.403e+38 worst=2.222e+31s avg=1.111e+31s avg_years=3.520e+23
n=20 runs=100000 P(any repeat) simulated=0.5321 expected_pairs=0.7422
exact P(any repeat)=0.5332
pattern 0x4141 count= 13 expected= 15.26
```

(`hits=0` is expected: no candidate in this range satisfies the equation. This run measures speed only.)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 660 110" width="100%" role="img" aria-label="Search budget decision (svg_diagram)">  
<title>Search budget decision (svg_diagram)</title>  
<g fill="none" stroke="currentColor" stroke-width="1.5">  
<rect x="5" y="25" width="130" height="60" rx="6" />  
<rect x="175" y="25" width="130" height="60" rx="6" />  
<rect x="345" y="25" width="130" height="60" rx="6" />  
<rect x="515" y="25" width="130" height="60" rx="6" />  
<line x1="135" y1="55" x2="173" y2="55" marker-end="url(#arr)" />  
<line x1="305" y1="55" x2="343" y2="55" marker-end="url(#arr)" />  
<line x1="475" y1="55" x2="513" y2="55" marker-end="url(#arr)" />  
</g>  
<g fill="currentColor" font-family="sans-serif" font-size="13" text-anchor="middle">  
<text x="70" y="50">1. Count N</text><text x="70" y="68">possible secrets</text>  
<text x="240" y="50">2. Measure r</text><text x="240" y="68">trials per second</text>  
<text x="410" y="50">3. Divide</text><text x="410" y="68">avg = N / (2r)</text>  
<text x="580" y="50">4. Compare</text><text x="580" y="68">to your timebox</text>  
</g>  
</svg>

**Worked example (2^24).** $N = 2^{24} = 16{,}777{,}216$. With $r = 15{,}315{,}088$, the worst case is $16{,}777{,}216 / 15{,}315{,}088 \approx 1.095$ s and the average is about $0.548$ s. This matches the output. ✓

> [!question] Faded Example  
> Using the same $r$, compute the worst-case and average time for $N = 2^{32} = 4{,}294{,}967{,}296$. (Hint: $2^{32}$ is $2^8 = 256$ times bigger than $2^{24}$.)
>
> > [!check]- Answer & Why  
> > Worst $\approx 1.095 \times 256 \approx 280$ s (observed: $2.804\times10^{2}$ s), average about 140 s. Eight extra bits multiply the work by 256, so you can scale from a time you already trust without recomputing from scratch.

#### Misconception: "A 128-bit key can be brute forced if the loop is optimised."

> [!question] Predict → Refute → Repair  
> **Predict:** Suppose you make your loop 1,000× faster, then spread it over a billion machines. What is the average time for 128 bits?
>
> > [!check]- Answer & Why  
> > **Refute:** The measured average is $3.52\times10^{23}$ years. Dividing by $10^3 \times 10^9 = 10^{12}$ leaves $3.52\times10^{11}$ years, still about 25 times the age of the universe ($1.4\times10^{10}$ years). [Inference: the toy trial is cheaper than a real cipher trial, so the true figure is worse.]
> >
> > **Repair:** Optimisation changes $r$ by constant factors. The space grows by a factor of $2^{72}$ between 56 bits and 128 bits, and no constant factor closes that gap. Replace "can I make it faster?" with "is $N/(2r)$ inside my timebox?"

**Alternatives rejected:** "Optimise the loop" fails the arithmetic above. "Wait and let it run" has no stopping condition. Counting $N$ and measuring $r$ costs minutes and decides the question.

**Stop and re-triage if:**

- your average-time estimate exceeds your timebox;
- your measured rate changes by more than 10× from your first measurement;
- you cannot state $N$ in one line after 10 minutes.

### Chance Coincidence: When a Repeat Means Nothing

A repeat is evidence only if random data would rarely produce it. Compute the expected number of matching pairs among $n$ values drawn from $N$ possibilities:

$$
\text{expected pairs} \approx \frac{n(n-1)}{2N}
$$

**Worked instance:** $n=20$ values from $N=256$ gives $20 \cdot 19 / 2 / 256 = 0.742$ expected pairs. The exact chance of at least one repeat is **0.5332**, matching the simulated 0.5321. ✓ A repeat among 20 random bytes is a coin flip, not a finding.

| Pattern | Pool | Expected by chance | Verdict |
| --- | --- | --- | --- |
| any repeat in 20 bytes | 256 | 0.742 pairs ($P \approx 0.53$) | **[Verified]** unremarkable |
| one 2-byte pattern in 1,000,000 random bytes | 65,536 | 15.26 (observed 13) | **[Verified]** unremarkable |
| two equal 16-byte values among 1,000 | $2^{128}$ | $\approx 1.5\times10^{-33}$ | essentially impossible by luck |

The last row is arithmetic: $499{,}500 / (3.403\times10^{38}) \approx 1.47\times10^{-33}$.

### Contrasting Cases

#### Real case: CVE-2008-0166 (Debian OpenSSL weak keys)

**Artifact:** Debian advisory DSA-1571-1, published 2008-05-13. [Verified] OpenSSL 0.9.8c-1 up to before 0.9.8g-9 on Debian-based systems seeded its random number generator only from the process ID.

**Detection step:** The artifact that says "count it" is the source of the secret's randomness. Here the seed was the process ID alone. [Verified] The Debian wiki states there were 32,767 possible random number streams per architecture, which it puts at $(2^{15}-1)\times3 = 98{,}301$ across three architectures.

**Decision:** A 2048-bit RSA key has an enormous *length*, but its *pool* is $N = 32{,}767$ per architecture and key type. The label "2048-bit" tells you nothing about $N$.

**Timebox arithmetic [Inference]:** if one trial (generate a key from a PID, compare) cost a hypothetical 1 s, the worst case is 32,767 s, about 9.1 hours. That is too slow for one person, so the practical route was to generate the whole set once. [Verified] Public pregenerated key sets and blacklists exist for exactly this reason.

**Repeats here [Inference]:** among 250 keys drawn evenly from 32,767 streams, expected pairs are $250 \cdot 249 / 2 / 32{,}767 \approx 0.95$. Real PIDs were not even; the sources say most keys fall in the first few thousand PIDs, which makes repeats far more likely. At $N=3{,}000$ the same 250 keys give about 10.4 expected pairs.

#### Side-by-side

| Case | Looks like | Actual $N$ | $t_{\text{avg}}$ at $r = 1.5\times10^{7}$/s | Decision |
| --- | --- | --- | --- | --- |
| Toy 24-bit key | small | $2^{24}$ | 0.55 s | run it |
| Debian 2048-bit key | enormous | 32,767 | seconds per 1 s trials ÷ 2 → hours at 1 s/trial | precompute, then run |
| 128-bit key, generated properly | medium | $2^{128}$ | $3.5\times10^{23}$ years | stop, re-triage |
| **Non-example:** "2048 bits, so no attack" | enormous | wrong question | not computed | skipped counting, so wrong |

The non-example fails by reading $N$ off the *length* instead of off the *generation process*.

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> Write the formula for average time to find one key, and say what each symbol is.
>
> > [!check]- Answer & Why  
> > $t_{\text{avg}} \approx N/(2r)$, where $N$ is the count of possible secrets and $r$ is your *measured* trials per second. The factor of 2 comes from $(N+1)/2$ expected trials. Without a measured $r$, you have a guess, not an estimate.

> [!question] Discrimination  
> You see (a) two equal bytes among 20 random bytes, and (b) two equal 16-byte values among 1,000 random values. Which one suggests something is wrong?
>
> > [!check]- Answer & Why  
> > (b). In (a) the chance of at least one repeat is 0.5332, so it happens about half the time. In (b) the expected count by luck is about $1.5\times10^{-33}$. Compare the chance coincidence rate before treating a repeat as a clue.

> [!question] Novel transfer  
> A challenge states the secret is a 6-letter lowercase password ($26^6$ possibilities). Your timebox is 10 minutes (600 s) and you measured $r = 15{,}315{,}088$/s. Then you realise each real trial costs 1,000× more than your toy trial. Does the search fit?
>
> > [!check]- Answer & Why  
> > $N = 26^6 = 308{,}915{,}776$. At the toy rate the worst case is about 20 s, so it fits easily. At 1,000× the cost, the rate is about $15{,}315$/s, so the average is about $10{,}085$ s (2.8 hours) and the worst case is about $20{,}170$ s (5.6 hours). Both exceed 600 s, so **stop and re-triage**. Re-measure $r$ with the real trial before deciding, because the toy rate misled you.

> [!question] Spiral link (ch00.it03: Count, Score, Rank)  
> In ch00.it03 you scored and ranked candidates. Why must you count the candidates before scoring any?
>
> > [!check]- Answer & Why  
> > Scoring all candidates costs $N$ times the cost per score. If $N$ is $2^{128}$, no scoring function is cheap enough to finish. Counting first tells you whether the "score everything, then rank" plan is affordable at all.

### Retention Anchors

- **Primitives:** $N = 2^b$ for $b$ bits; expected trials $(N+1)/2$; $t_{\text{avg}} \approx N/(2r)$; expected matching pairs $\approx n(n-1)/(2N)$.
- **Causal edges:** how the secret was *chosen* sets $N$; $N$ and measured $r$ set the time; the time against the timebox sets the decision; $N$ also sets how often repeats occur by luck.
- **Refuted misconception:** "A 128-bit key can be brute forced if the loop is optimised." Killed by measuring $r = 15{,}315{,}088$/s and computing $3.52\times10^{23}$ years.
- **Trap to remember:** key length is a label. CVE-2008-0166 had long keys and a pool of 32,767.
- **Stop and re-triage if:** $t_{\text{avg}}$ exceeds the timebox, the rate shifts more than 10×, or you can't state $N$ in 10 minutes.
