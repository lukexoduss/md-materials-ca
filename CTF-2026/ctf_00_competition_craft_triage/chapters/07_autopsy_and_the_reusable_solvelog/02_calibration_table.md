## Calibration Table

| Item | Status | One-line meaning for this unit |
| --- | --- | --- |
| Expected value (EV) $= p \times \text{points}$, and rate $= \text{EV} \div \text{minutes}$ | Refresher | Used once at the end to turn an updated estimate into a start order. |
| Coarse probability grid (0.05, 0.1, 0.25, 0.5, 0.75) | Refresher | Every $p$ is one of these values, so "one step" always has a clear meaning. |
| Buckets A quick win, B core, C long shot, D skip | Refresher | Each attempt in the log already carries one of these labels. |
| $T_{est}$ in coarse steps and timebox $= k \times T_{est}$ | Refresher | This unit uses 15, 30, 60, 120 minutes as the example steps and $k$ of 1.5 or 2. Use your own sheet's steps. |
| Fit multiplier per category | Refresher | A number that scales $p$ up or down for a category. The example notches are 0.5, 0.75, 1.0, 1.25, 1.5. |
| Error classes: category, difficulty, fit, discipline miss | Refresher | A gate: only fit and difficulty misses are allowed to move a dial. |
| ch00.it02 Estimating $p$ from Base Rates | Prerequisite | Solve fraction (solves ÷ teams) gave you a starting $p$. This unit checks that $p$ against your own results. |
| ch07.it01 Autopsy of a Solve or an Abandon | Prerequisite | After each attempt you wrote down why it ended and which error class, if any, applied. |
| **Bucket hit-rate table** (attempts, solves, median minutes) | **New** | One row per bucket, built from counts only. |
| **Detecting systematic over- or under-optimism** | **New** | The same-direction gap between expected and actual solves, as opposed to scattered noise. |
| **Update rule for fit multiplier and $T_{est}$** | **New** | Move one dial by one step, only where the table disagrees, and write the reason. |

---

### Advance Organizer

**Goal.** From 10 logged attempts, build a hit-rate table by bucket. Where it disagrees with your estimates, move one dial (a fit multiplier or a $T_{est}$) by one step and state why. Finish with a re-scored start order.

**When to use it.** Use it after a practice session or an event, once you have at least 10 attempts with a bucket label, a stated $p$ and $T_{est}$, an outcome and minutes spent. It does not run during an event. It tunes the 20-minute triage you will do during one.

**Novice timebox.** 20 minutes total: about 10 to type the rows, 5 to read the table, 5 to decide and write the reason.

**Stop and re-triage if:**

- a bucket has fewer than 3 attempts, in which case do not update that bucket;
- any row has no bucket label, in which case fix the log first;
- the review passes 20 minutes, in which case freeze the dials where they are and run the review again after the next event.

> [!question] Entry Prediction  
> Your team logged 10 practice attempts on retired challenges. Bucket A: 4 tried, 4 solved. Bucket B: 4 tried, 0 solved. Bucket C: 2 tried, 0 solved. A teammate says, "Six of ten failed, our estimating is junk, scrap the buckets." Before reading on, what check against the counts would show whether the teammate is right?

> [!check]- Answer & Why  
> Compare each bucket's solves to what its own $p$ predicted. Bucket A predicted about 3 solves and got 4. Bucket C predicted about 0.2 and got 0. Only bucket B disagrees (predicted 2, got 0). Raw failure counts mislead because bucket C is built to fail most of the time. Two naive moves fail here: scrapping everything throws away two buckets that match reality, and lowering every $p$ punishes categories that did nothing wrong.

---

### Conceptual Why + Worked Example

**Why counts work.** Each $p$ you wrote was a prediction: "of attempts like this, about this fraction will be solved." A bucket's expected solves are $\sum p$, which equals $n \times p$ when every row has the same $p$. The gap is $\text{solves} - \text{expected}$. A small gap means the prediction held. A big gap in one direction means you were over-optimistic (too many misses) or under-optimistic (too many hits).

**Why only coarse steps.** In a 4-attempt bucket, one attempt changes the observed rate by 0.25, which is about one whole grid step. A correction finer than one step is smaller than what a single attempt can do, so it would chase noise.

**The data.** The challenge names below are real, retired picoCTF 2019 challenges. picoCTF 2019 ran from 27 September to 11 October 2019 and is preserved in an archive. The categories are as the archives list them: Glory of the Garden and unzip are Forensics, Insp3ct0r is Web Exploitation, The Numbers is Cryptography, OverFlow 0 and GoT are binary exploitation, vault-door-3 is Reverse Engineering, and b00tl3gRSA2 is an RSA crypto challenge. vault-door-1 and asm1 appear in the picoGym Reverse Engineering list. picoGym's Reverse Engineering list includes both. [picoCTF 2019 +3](https://pwn.college/ctf-archive/picoctf2019/)

> **Provenance warning.** The *minutes, outcomes and stated $p$ values* are a constructed dataset for this unit. They are not measurements of any real team, and they are not solve statistics for these challenges. Your own log replaces them.

**Environment.** Ubuntu 24.04.5 LTS container, Python 3.12.3, standard library only (`statistics.median`; the median is the middle value once the minutes are sorted). Debian and Kali ship `python3` in their base distribution, and nothing here needs a newer version than Python 3.6. [Inference] it runs unchanged there, but it was not run there. Read it top to bottom: the data, one function that returns a row, one loop that prints.

```python
# hit_rate.py  (run: python3 hit_rate.py)
from statistics import median

attempts = [
    {"challenge": "Glory of the Garden", "category": "Forensics",   "bucket": "A", "p": 0.75, "t_est": 15,  "solved": True,  "minutes": 9},
    {"challenge": "Insp3ct0r",           "category": "Web",         "bucket": "A", "p": 0.75, "t_est": 15,  "solved": True,  "minutes": 12},
    {"challenge": "unzip",               "category": "Forensics",   "bucket": "A", "p": 0.75, "t_est": 15,  "solved": True,  "minutes": 14},
    {"challenge": "The Numbers",         "category": "Crypto",      "bucket": "A", "p": 0.75, "t_est": 15,  "solved": True,  "minutes": 22},
    {"challenge": "vault-door-1",        "category": "Reversing",   "bucket": "B", "p": 0.5,  "t_est": 60,  "solved": False, "minutes": 90},
    {"challenge": "asm1",                "category": "Reversing",   "bucket": "B", "p": 0.5,  "t_est": 60,  "solved": False, "minutes": 90},
    {"challenge": "vault-door-3",        "category": "Reversing",   "bucket": "B", "p": 0.5,  "t_est": 60,  "solved": False, "minutes": 90},
    {"challenge": "OverFlow 0",          "category": "Pwn",         "bucket": "B", "p": 0.5,  "t_est": 60,  "solved": False, "minutes": 90},
    {"challenge": "GoT",                 "category": "Pwn",         "bucket": "C", "p": 0.1,  "t_est": 120, "solved": False, "minutes": 240},
    {"challenge": "b00tl3gRSA2",         "category": "Crypto",      "bucket": "C", "p": 0.1,  "t_est": 120, "solved": False, "minutes": 240},
]

def bucket_row(bucket, rows):
    mine = [r for r in rows if r["bucket"] == bucket]
    n = len(mine)
    solves = sum(1 for r in mine if r["solved"])
    expected = sum(r["p"] for r in mine)          # same as attempts x p when p is equal
    gap = solves - expected
    if n < 3:
        verdict = "HOLD (fewer than 3 attempts)"
    elif abs(gap) >= 2:
        verdict = "FLAG (gap of 2+ solves)"
    else:
        verdict = "ok (gap under 2)"
    return bucket, n, solves, expected, gap, median(r["minutes"] for r in mine), median(r["t_est"] for r in mine), verdict

print("bucket attempts solves expected  gap  median_min  T_est  verdict")
for b in sorted({r["bucket"] for r in attempts}):   # the set {...} keeps each bucket letter once
    bk, n, s, e, g, m, t, v = bucket_row(b, attempts)
    print(f"{bk:>6} {n:>8} {s:>6} {e:>8.2f} {g:>+5.2f} {m:>10.0f} {t:>6.0f}  {v}")
```

**Observed output:**

```text
bucket attempts solves expected  gap  median_min  T_est  verdict
     A        4      4     3.00 +1.00         13     15  ok (gap under 2)
     B        4      0     2.00 -2.00         90     60  FLAG (gap of 2+ solves)
     C        2      0     0.20 -0.20        240    120  HOLD (fewer than 3 attempts)
```

---

#### Reading the table: the decision, step by step

**Step 0, gate.** Assume the autopsies from ch07.it01 labelled the four bucket B misses as *fit misses* or *difficulty misses*. None were category misses (wrong label) and none were discipline misses (every attempt stopped at its written timebox, $1.5 \times 60 = 90$ minutes). If any had been a discipline miss, that row would not be allowed to move a dial.

**Step 1, A row.** There were 4 solves against 3.00 expected, a gap of $+1.00$. That is under 2, so it is noise. Median minutes of 13 against a $T_{est}$ of 15 is also close. Decision: no change. Getting 4 of 4 when $p = 0.75$ is ordinary, since $0.75^4 \approx 0.32$, about 1 time in 3.

**Step 2, C row.** There are only 2 attempts, so the rule says HOLD. Do not update. The result (0 solves against 0.20 expected) is consistent with the estimate, but 2 attempts cannot test it.

**Step 3, B row.** There were 0 solves against 2.00 expected, a gap of $-2.00$. That is flagged. If $p = 0.5$ were right, 0 of 4 would happen about 1 time in 16 ($0.5^4 = 1/16$). It is not impossible, but it is a pattern worth acting on.

**Step 4, which dial?** First check time. All four B attempts ran to the 90-minute stop, so the median of 90 only repeats the timebox. It does not tell you the true solving time, which is "at least this long." Alternative rejected: raising $T_{est}$ from 60 to 120. The data cannot support it. Next, look at *where* the misses sit by category:

| B attempts by category | Attempts | Solves |
| --- | --- | --- |
| Reversing (vault-door-1, asm1, vault-door-3) | 3 | 0 |
| Pwn (OverFlow 0) | 1 | 0 |

Reversing has 3 attempts, which meets the minimum. Pwn has 1, so its multiplier is not touched. Also rejected: lowering bucket B's $p$ for everyone, because that would punish categories with no evidence against them.

**Step 5, update and reason.** Move the **reversing fit multiplier** from 1.0 to 0.75, one notch. Written reason: "0 of 3 reversing attempts solved in bucket B against about 1.5 expected; all three ran to the timebox; no category or discipline misses."

**Step 6, scored decision.** A reversing challenge that scored $p = 0.5$ now scores $0.5 \times 0.75 = 0.375$, which sits between two grid values. Convention for this unit: round toward the evidence, so $p = 0.25$. Re-score two real retired challenges from the same event. The $T_{est} = 60$ is an assumption. The points are the listing's value, not a difficulty measure: vault-door-4 is a 250-point reversing challenge and Open-to-admins is a 200-point web challenge. [ctftime](https://ctftime.org/event/914/tasks/)

| Challenge | Category | $p$ before → after | Rate before → after (pts/min) |
| --- | --- | --- | --- |
| vault-door-4 | Reversing | 0.5 → 0.25 | $0.5 \times 250/60 = 2.08$ → $0.25 \times 250/60 = 1.04$ |
| Open-to-admins | Web | 0.5 → 0.5 | $0.5 \times 200/60 = 1.67$ → 1.67 |

The order flips. Before the update, vault-door-4 ranked first; after it, Open-to-admins ranks first. The order line is: **Person 1 · Open-to-admins · B · 90-minute timebox ($1.5 \times 60$)**. Kill criterion, written before starting: "stop at 90 minutes, or at 45 minutes if no observation has removed a hypothesis."

**The failed path.** The wrong hypothesis was "six of ten attempts failed, so the whole estimating method is broken." The killing evidence is the A row, where the estimate matched (13 median minutes against 15, and 4 solves against 3 expected). The C row is consistent with it too. The disagreement was confined to bucket B, and to reversing within it. The misconception it corrects is that one bad stretch condemns the method.

```mermaid
flowchart TD
    S["Bucket row from the log"] --> N{"3 or more attempts?"}
    N -- "no" --> H["HOLD: do not update this bucket"]
    N -- "yes" --> G{"Solves minus expected: 2 or more?"}
    G -- "no" --> OK["Noise: no change"]
    G -- "yes" --> W{"Were all misses stopped by the clock?"}
    W -- "yes, time unknown" --> P["Time is not readable: use category, not T_est"]
    W -- "no, times are real" --> T{"Median minutes at least 2x or at most half of T_est?"}
    T -- "yes" --> TS["Move T_est one step"]
    T -- "no" --> P
    P --> C{"One category with 3 or more attempts holds the misses?"}
    C -- "yes" --> F["Move that fit multiplier one notch"]
    C -- "no" --> OK
    F --> R["Write the reason, re-score, re-order"]
    TS --> R
```

---

### Faded Example

A different practice session, again on real retired challenges and again with a constructed log. logon, where are the robots and Open-to-admins are all listed as web challenges. The team scored all three as bucket B with $p = 0.5$, $T_{est} = 30$ and $k = 2$ (timebox 60 minutes). [ctftime](https://ctftime.org/event/914/tasks/)

| Challenge | Solved? | Minutes spent |
| --- | --- | --- |
| logon | yes | 55 |
| where are the robots | yes | 60 |
| Open-to-admins | no | 60 (stopped by the clock) |

Fill in the missing steps, then compare with the key.

1. Expected solves $= 3 \times 0.5 =$ ____. Actual solves $=$ ____. Gap $=$ ____. Does it reach the 2-solve flag?
2. Median minutes $=$ ____. Is it at least $2 \times T_{est}$?
3. Which dial moves, by how much, and why is that dial the right one?
4. Re-score a 150-point placeholder challenge in this bucket before and after, as rate in points per minute.

> [!question] Fill in steps 1 to 4  
> Answer all four parts, then open the key. Pay attention to which dial you chose, since only one of the two is justified.

> [!check]- Answer & Why
>
> 1. Expected $= 1.5$, actual $= 2$, gap $= +0.5$. It does not reach 2, so the web fit multiplier does **not** move. Two solves out of three is a normal result at $p = 0.5$.
> 2. The sorted minutes are 55, 60, 60, so the median is 60, which equals $2 \times 30$. Yes, it reaches the threshold.
> 3. Move **$T_{est}$ from 30 to 60**, one step. The two solves both took 55 or more minutes, so the direction does not depend on the attempt the clock stopped. Reason to write: "median 60 against $T_{est}$ 30; both solved attempts took at least 55 minutes." New timebox: $2 \times 60 = 120$ minutes.
> 4. Before: $0.5 \times 150/30 = 2.5$ points per minute. After: $0.5 \times 150/60 = 1.25$. The rate halves because $T_{est}$ doubled. A challenge that looked like a clear first pick may now rank below others, so the whole list is re-sorted.
>
> The trap is lowering $p$ because one of three attempts was a miss. A gap of 0.5 solves is under the rule's threshold, so the time dial is the only one with evidence.

---

### Boundary Conditions & Failure Modes

| Situation | What goes wrong | What to do |
| --- | --- | --- |
| Fewer than 3 attempts in a bucket | One attempt moves the observed rate by 0.33 or more, which is bigger than a grid step. | Hold. Get a third attempt in practice with a timebox of $k \times T_{est}$ before touching the dial. |
| Every miss was stopped by the clock | The median only repeats the timebox and says nothing about true solving time. | Do not move $T_{est}$. Look at category clusters for the fit multiplier instead. |
| Misses were discipline or category misses | The estimate was fine and the execution was not, so the dial would be corrected for the wrong reason. | Fix the habit (written stop condition, relabelled category). Leave the dial alone. |
| Misses scatter across categories | No single multiplier owns the gap, so there is nothing to move. | No change. Write "watch" and look again after the next event. |
| Moving two dials in one review | You cannot tell afterwards which change helped. | At most one dial, one step, per bucket per review. |
| Reading the 1-in-16 as exact | Attempts are not independent coin flips: the same people, the same fatigue, challenges of varying difficulty. [Inference] | Treat it as a feel for size, not as a probability to quote. |

**Misconception, calibration needs hundreds of samples.** It does if you want a precise probability, but this method does not claim one. It asks a cruder question: is the gap big enough that one lucky or unlucky attempt could not explain it? With 4 attempts, a 2-solve gap clears that bar and a 1-solve gap does not. That is why the update is one coarse step and not a fitted number.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Ten constructed attempts on real retired picoCTF 2019 challenges. Build the hit-rate table by hand or with the script, apply the rules, and end with one decision (updated dial and reason, or an explicit hold) plus a time estimate. Time yourself: aim for 15 minutes.
>
> **Bucket A** ($p = 0.75$, $T_{est} = 15$, $k = 2$, timebox 30). All solved: Insp3ct0r (Web) 25 min, where are the robots (Web) 30 min, The Numbers (Crypto) 30 min.
>
> **Bucket B** ($p = 0.5$, $T_{est} = 60$, $k = 1.5$, timebox 90). What Lies Within (Forensics), solved, 40 min. Flags (Crypto), solved, 70 min. pastaAAA (Forensics), solved, 55 min. waves over lambda (Crypto), not solved, 90 min. rsa-pop-quiz (Crypto), not solved, 90 min.
>
> **Bucket C** ($p = 0.1$, $T_{est} = 120$, $k = 2$, timebox 240). slippery-shellcode (Pwn), not solved, 240 min. vault-door-8 (Reversing), not solved, 240 min.
>
> The two crypto misses in bucket B look like a pattern. Decide whether they are one.

> [!check]- Answer & Why  
> **A row.** 3 attempts, 3 solves, expected $3 \times 0.75 = 2.25$, gap $+0.75$. Noise for the fit dial. But the sorted minutes are 25, 30, 30, so the median is 30, which equals $2 \times 15$. Every attempt was solved, so these times are real and not clock-stopped. **Move $T_{est}$ for bucket A from 15 to 30, one step**, and write the reason "median 30 against 15; all three solved at or near the timebox." Re-run the bucket thresholds on the new $T_{est}$, since some A challenges may now rate as B.
>
> **B row.** 5 attempts, 3 solves, expected 2.5, gap $+0.5$. Under 2, so no flag. The median minutes are 70 (sorted: 40, 55, 70, 90, 90), only 1.17 times $T_{est}$, so no time change. Crypto went 1 of 3 inside this bucket, which feels like a pattern, but the bucket-level gap is nowhere near 2. Decision: no change. Write "crypto watch" and revisit after the next event. Cutting the crypto multiplier on this evidence would be the trap of reacting to two vivid misses.
>
> **C row.** 2 attempts, so HOLD.
>
> **Scored decision.** Re-score a real retired web challenge that falls in bucket A, say 100 points at $p = 0.75$ (the points are a placeholder). Before: $0.75 \times 100/15 = 5.0$ points per minute. After: $0.75 \times 100/30 = 2.5$. New timebox: $2 \times 30 = 60$ minutes. Kill criterion: stop at 60 minutes. Only one dial moved, by one step, with a written reason, and two other rows were correctly left alone.

> [!question] Transfer  
> Before next weekend's event, your logs hold exactly 2 web attempts in bucket B across everything you have ever done, and both were missed. A teammate wants the web fit multiplier cut now, because "web is clearly our weak spot." You have 90 minutes of practice time to spare. What do you do, and what is your timebox?

> [!check]- Answer & Why  
> **Hold the web multiplier.** There are only 2 attempts, below the minimum of 3, and one more attempt could move the observed rate by a third. Write it down as "web: 0 of 2, hold, need a third attempt." Use the spare time to get that third data point: attempt one more retired web challenge at bucket B settings. Timebox $= 1.5 \times 60 = 90$ minutes, written kill criterion first. Then re-run the table. If the third attempt is also a miss, 0 of 3 against 1.5 expected meets the minimum and flags the category, and you move the multiplier one notch. If it is a solve, the gap stays under the rule and nothing moves. Either outcome gives you a decision based on three attempts instead of an argument between teammates.

---

### Retention Anchors

**Decision triggers**

- Fewer than 3 attempts in a bucket → hold, do not update.
- Solves differ from expected by 2 or more → flag the bucket and look for a cause.
- Median minutes at least 2× or at most half of $T_{est}$, and the times are real → move $T_{est}$ one step.
- Misses all hit the clock, or the gap is scattered across categories → do not move $T_{est}$. Look for one category with 3 or more attempts.
- A review ends in a dial moved with a reason, or in "hold" with a reason. Both are valid. "Everything is fine" with no reason is not.

**Invariants**

- One dial, one step, per bucket per review.
- The dial moves only after the autopsy rules out category and discipline misses.
- The updated estimate is re-scored into rates and the order is re-sorted. An update that never reaches the start order is wasted.
- A median built from clock-stopped attempts is a lower bound on true time. It is not the true time.

**Error traps**

- Reading six failures out of ten as proof the method is broken, when most of them were in the bucket built to fail.
- Reacting to two vivid misses inside a bucket whose overall gap is under 2.
- Cutting a category's multiplier on 1 or 2 attempts.
- Moving $T_{est}$ and a multiplier in the same review, so you cannot tell which one helped.
- Quoting the 1-in-16 style counts as exact probabilities.

**Next.** ch07.it03 turns what you just did by hand into a reusable template, so each future attempt is recorded in a form that makes this review quick.