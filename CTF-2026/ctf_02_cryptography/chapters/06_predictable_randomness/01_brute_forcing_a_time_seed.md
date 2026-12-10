## Brute Forcing a Time Seed

### Advance Organizer

**Goal:** Given a challenge whose "random" number came from a generator seeded with a clock reading, recover that seed by testing every plausible clock value, then prove the recovery.

**Prerequisites, one line each:**

- *ch00.it07 Counting Before Computing:* count a range by subtracting its ends and adding one, so you know the cost before you start.
- *ch01.it03 Reading Challenge Source as an Attacker:* list what is secret, what is public, and what the attacker can observe before choosing a technique.

**Artifact used:** Cryptopals Set 3, Challenge 22, "Crack an MT19937 seed" (`https://cryptopals.com/sets/3/challenges/22`). The challenge has you simulate a routine that waits a random time, seeds the generator with the current Unix timestamp, waits again, and returns the first 32-bit output. You then recover the seed from that output. A public solution's comments echo the challenge's example sleep range of 40 to 1000 seconds. The challenge has no fixed ciphertext and no flag. Every number below comes from my local reproduction of its setup, with a timestamp I chose. [github](https://github.com/anneouyang/MT19937)[github](https://github.com/cgolian/cryptopals-node-ts/blob/main/src/set3/challenge22.ts)

**Three new ideas:**

- **Deterministic seeded output:** the same seed always produces the same output.
- **Bounded seed window:** the true seed lies in a small, known range of values.
- **Output match test:** rerun the generator for a candidate seed and compare its output to the one you observed.

**Terms:** A *seed* is the starting number handed to a generator. A *Unix timestamp* is the count of seconds since 1970-01-01 00:00:00 UTC, so it grows by 1 each second.

**Lab environment for every command block:**

- Observed on Ubuntu 24.04.5 LTS (Debian family), Python 3.12.3, standard library only, no packages installed.
- `[Inference]` Your pinned Debian image should print identical values, since integer seeding has been stable across recent CPython versions. Check by comparing your first output to `1376785931`. If it differs, keep going with your own values.
- Python's `random` module stands in for the generator here. You build the textbook one in ch06.it02.

**Timebox for a novice:** 45 minutes (10 reading, 20 writing the loop, 15 verifying).

**Stop and re-triage if:** the loop finds no match after 15 minutes of work. First check units, the exact output call, and the call count (see Boundary Conditions). Do not widen the window past one day of seconds (86,400 values) without a reason.

---

> [!question] Entry Prediction  
> Run this and predict the output before you read on. Will the three lines match each other? Will the last line look close to them, since its seed is only 1 larger?
>
> 
>
```python
import random
for s in (1700000000, 1700000000, 1700000000, 1700000001):
    random.seed(s)
    print(random.getrandbits(32))
```

> [!check]- Answer & Why  
> Observed on Ubuntu 24.04.5, Python 3.12.3:
>
> 
>
```
1376785931
1376785931
1376785931
2217222355
```
>
> The first three lines are identical because the output is a fixed function of the seed, not of the time you ran it. The fourth looks unrelated even though the seed moved by 1. That unrelated look is why people believe the output is unpredictable. But neighbouring seeds are only *unrelated-looking*, not hidden. An attacker who can list the seeds can list the outputs.

---

### Conceptual Why + Worked Example

#### Why it works

The generator is a machine with a seed as input and numbers as output. It has no other source of surprise. If the seed is a clock reading, the only unknown is *when*, and "when" is narrowed by two public facts: the time you saw the output, and the victim's minimum and maximum waits.

```mermaid
flowchart LR
  A["victim starts"] -->|"wait1: 40..1000 s (irrelevant to you)"| B["seed(t_seed)"]
  B -->|"wait2: 40..1000 s"| C["first output returned at t_now"]
  C --> D["you hold: OUT and t_now"]
  D --> E["t_seed is in: t_now-1000 .. t_now-40"]
```

The seed is taken *before* the second wait. So $t_{seed} = t_{now} - wait_2$, and $wait_2$ is bounded. The standard approach is to try every seed from the current time minus the maximum wait up to the current time minus the minimum wait. [github](https://github.com/anneouyang/MT19937)

#### Worked example (Challenge 22 setup, fixed clock)

**Step 1: Detect.** The triggering artifacts are three things in the challenge text: the generator is seeded with the current Unix timestamp, there is exactly one 32-bit output, and no key or other secret is involved.

- **Primitive:** a seeded pseudorandom generator.
- **Misuse class:** a guessable seed.

**Step 2: Reject the alternatives.**

- *Try all $2^{32} = 4{,}294{,}967{,}296$ seeds.* I measured 0.582 s for 86,400 seeds, about 6.7 µs each. Extrapolating linearly gives about 8.0 hours `[Inference]`. That is far too slow when a shortcut exists.
- *Work backward from the output alone.* This needs many outputs, and you have one. It belongs to a later chapter.

**Step 3: Inventory.** The victim's seed is unknown but clock-derived. Public values are the output and your own clock reading at capture, `t_now`. The wait bounds come from the source.

**Step 4: Count the window.** Both ends are included, so $1000 - 40 + 1 = 961$ candidate seeds. This is the bounded seed window. Compare it to $2^{32}$.

**Step 5: Build the victim (lab stand-in, no real sleeping).**

```python
# victim.py  -- Ubuntu 24.04.5, Python 3.12.3, stdlib only
import random
SEED_TIME, WAIT2 = 1_700_000_000, 517      # chosen by me; hidden from the attack
random.seed(SEED_TIME)
OUT = random.getrandbits(32)
NOW = SEED_TIME + WAIT2
print(OUT, NOW)
```

Observed: `1376785931 1700000517`

**Step 6: Attack from primitives, with the output match test.**

```python
# attack.py  -- Ubuntu 24.04.5, Python 3.12.3, stdlib only
import random, time
OUT, NOW = 1376785931, 1700000517           # the only things the attacker knows
lo, hi = NOW - 1000, NOW - 40
print("window size", hi - lo + 1)
t0, hits = time.time(), []
for s in range(lo, hi + 1):
    random.seed(s)
    if random.getrandbits(32) == OUT:       # output match test
        hits.append(s)
print("hits", hits, "elapsed %.4fs" % (time.time() - t0))
print("wait2 =", NOW - hits[0])
```

Observed (elapsed time varies per machine):

```
window size 961
hits [1700000000] elapsed 0.0056s
wait2 = 517
```

**Step 7: Verify, since one hit is not proof.** A wrong seed matches a 32-bit output with chance about $2^{-32}$. Over 961 candidates that is $961/2^{32} \approx 2.2\times10^{-7}$, so a single hit is overwhelming evidence. Success means `hits` has exactly one entry and `NOW - hits[0]` lies inside 40..1000. Here it is 517, which agrees with the lab harness.

**Failed path (the wrong hypothesis):** "The output looks random, so nobody can predict it." The evidence that kills it is the entry prediction. The same seed gave the same output three times, and the attack reproduced that output exactly from a timestamp in 0.0056 s.

---

### Faded Example

A service seeds with the clock, waits a random 5 to 120 seconds, then returns `random.getrandbits(32)`. You captured `OUT = 3097612978` at `NOW = 1700001077`. Fill each `____`.

> [!question] Faded Example
>
> 
>
```python
import random
OUT, NOW = 3097612978, 1700001077
lo, hi = NOW - ____, NOW - ____
print("window size", ____)
hits = []
for s in range(lo, hi + 1):
    random.seed(____)
    if random.getrandbits(32) == ____:
        hits.append(s)
print(hits, "wait2 =", ____)
```

> [!check]- Answer & Why  
> The blanks are `120`, `5`, then `hi - lo + 1`, `s`, `OUT`, and `NOW - hits[0]`.
>
> - The window runs from $1700001077-120 = 1700000957$ to $1700001077-5 = 1700001072$.
> - The count is $1700001072 - 1700000957 + 1 = 116$, not 115, because both ends are included.
> - Observed: `window size 116`, then `hits [1700001000]`, `wait2 = 77`.
> - The subtraction order matters. The *maximum* wait gives the *earliest* seed, so it belongs in `lo`.

---

### Boundary Conditions & Failure Modes

| Situation | What happens | Response |
| --- | --- | --- |
| Wrong output call (the victim used `random.random()`, you tested `getrandbits(32)`) | No match. Observed `hits []` over the full 961-seed window. | Re-read the source and match the exact call, including its argument. |
| Output is not the first draw after seeding | No match | Make the same number of calls before your comparison as the victim made. |
| Seed in milliseconds | Window grows to $960{,}001$. Observed 6.52 s for the full window. | Still feasible. One public Challenge 22 solution seeds with a millisecond clock reading. Add margin for capture delay. |
| Clock offset or timezone confusion | Window sits in the wrong place | Unix timestamps are UTC. Widen to ±1 day (86,400 values, 0.58 s observed). |
| Small output range (for example 6 digits) | False positives become likely: $301/10^6 \approx 3\times10^{-4}$ for a 301-seed window | Match a second output too. |
| Seed from an unbounded or unknown source | No window to search | The attack does not apply. Stop. |
| Real Challenge 22 submission | Python's seeding differs from the textbook generator. Observed `random.seed(5489)` gives `3382763572`. A reference-seeded generator (numpy 2.5.4 `RandomState(5489)`) gives `3499211612`. | Re-run this same attack with your own generator in ch06.it02. [github](https://github.com/cgolian/cryptopals-node-ts/blob/main/src/set3/challenge22.ts) |

---

### Exit Check (Unassisted Problem & Transfer)

**Unassisted problem.** A password-reset service runs `random.seed(int(time.time()))`, waits 0 to 300 seconds, then issues `token = random.randrange(10**6)` twice. You captured `680250` and `885051` at `NOW = 1700002143`. Recover the seed and confirm it with the second token.

> [!question] Unassisted Problem  
> State the window size, find the seed, and say how the second token helps.

> [!check]- Answer & Why
>
> - The window is $[NOW-300,\ NOW]$, which is 301 seeds.
> - Test each seed by reseeding and comparing `random.randrange(10**6)` to `680250`. Observed: `hits [1700002000]`, so the seed is 1700002000 and the wait was 143 s.
> - The 6-digit range gives a false-positive rate near $301/10^6 \approx 3\times10^{-4}$. That is small but not negligible, so confirm with the second token. Reseed with `1700002000`, then draw twice. The draws are deterministic and give `680250` then `885051`, so the second token matches.
> - Triage: the artifacts were a clock seed, a bounded wait, and a small output range. The small range is why the confirmation step matters.

**Transfer.** A victim seeds with `int(time.time() * 1000)` (milliseconds) and waits 40 to 1000 seconds. You know `NOW` in milliseconds. Does the attack still apply, how many candidates are there, and what do you do if your capture time is uncertain?

> [!question] Transfer Case  
> Give the window size, the expected run time, and your response to timing uncertainty.

> [!check]- Answer & Why
>
> - Each second holds 1000 millisecond values. The window is $(1000-40)\times1000 + 1 = 960{,}001$ candidates.
> - I measured 6.52 s for 960,001 seeds, so the attack applies. The window is 1000 times bigger but still tiny next to $2^{32}$.
> - If your `NOW` could be off by a second or so from network delay, widen both ends by that margin. At about 6.7 µs per seed this adds only a few thousand candidates.
> - The idea is unchanged: bound the seed, replay the generator, and compare. A finer clock multiplies the window but does not hide the seed.

---

### Retention Anchors

**Decision triggers**

- Source says `seed(time)`, `time(NULL)`, or "current Unix timestamp", and you have one or few outputs: bound the window and brute force it.
- The seed comes from a clock and the output call is known: use the output match test.
- No clock seed, or an unbounded one: stop and re-triage.

**Invariants**

- Same seed, same call sequence, same output.
- The seed is the clock at seeding time: $t_{seed} = t_{now} - wait_2$.
- Window size is $max - min + 1$.
- Chance of a false match is about (candidates) / (output range size).

**Error traps**

- Dropping the `+ 1` (the off-by-one).
- Putting the max wait at the high end of the range (it belongs at the low end).
- Testing a different output call than the victim used.
- Trusting a single hit when the output range is small.

**Cost to remember:** 961 candidates, about 6 ms. The full $2^{32}$ is about 8 hours `[Inference]`.
