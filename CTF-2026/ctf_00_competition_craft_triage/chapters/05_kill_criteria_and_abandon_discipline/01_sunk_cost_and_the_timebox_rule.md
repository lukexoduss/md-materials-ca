## Sunk Cost and the Timebox Rule

### Advance Organizer

**Goal:** Before you open an A, B or C challenge, write down a timebox and a stop condition with a clock time. When the clock fires, decide using only the points you can still expect to earn, not the minutes already spent.

**You already have:**

- **Expected value (ch00.it01):** EV $= p \times points$, and rate $=$ EV $\div$ minutes.
- **Order lines (ch04.it03):** an order line is *person, challenge, bucket, timebox*. This unit adds a *stop condition* to that line.

**When to use it:** every time you take a challenge from the starting order. D-bucket challenges are skipped, so they never get a box.

**New terms, in plain words:**

- **Sunk cost:** time or money already spent and not recoverable. Spending 90 minutes does not change what the next 90 minutes can buy.
- **Timebox:** a hard clock limit, set in advance, for working on one challenge.
- **Stop condition:** a sentence written before you start that says exactly what makes you stop.

> [!question] Entry Prediction  
> Your teammate estimated a challenge at 20 minutes. They have now spent 90 minutes and say, "I've put in so much, I must be close." Is the evidence "90 minutes spent" good news, bad news, or neither for how much time is left? Commit to an answer before opening the check.
>
> > [!check]- Answer & Why  
> > **Bad news, for the estimate.** The 90 minutes shows only that the 20-minute estimate was wrong. It does not measure how far away the flag is. A challenge needing 100 more minutes and one needing 2 more look identical from the inside. Time spent tells you nothing about distance remaining, so "I must be close" is a feeling, not a measurement. The only useful question is what the next minutes are worth.

### Conceptual Why + Worked Example

**Why the rule works.** Your team has a fixed number of team-hours, and each hour on one challenge is an hour not spent on another. The next hour's value is the remaining expected points divided by the minutes still needed. The past hour is gone either way, so it cannot appear in that fraction.

The timebox puts a price on your estimate being wrong:

$$
\text{timebox} = k \times T_{est}
$$

- $k = 1.5$ for A and C buckets. [Inference] These buckets rest on a tight estimate (A) or a low-value bet (C), so an overrun is a signal, not noise.
- $k = 2$ for B. Core challenges have wider genuine spread in solve time.
- The box is a **ceiling, not a target**. Solving in 12 minutes means you submit and leave.

**Concrete case.** The archive lists *Matryoshka doll* (picoCTF 2021) as a Forensics challenge worth 30 points. The prompt is about nested wooden dolls and asks "What's the final one?" with a single image provided. That fits the container/stego cue: a file hidden inside another file. Writeups describe repeating the same extraction step several times until a flag.txt appears, which makes it a chain: every layer feels like "almost there." [CTF WRITE UP +2](https://github.com/jon-brandy/CTF-WRITE-UP)

**Inputs.** The points and category come from the archive. The $p$, $T_{est}$ and the alternative rate below are **scenario estimates**, not archive data. Event starts 10:00. You finish reading the board at 10:15.

| Step | Value | Why |
| --- | --- | --- |
| $p$ | 0.75 | Clear cue, cheap probes exist |
| $T_{est}$ | 20 min | Coarse step, single attachment |
| EV | $0.75 \times 30 = 22.5$ | $p \times points$ |
| Rate | $22.5 \div 20 = 1.125$ pts/min | At or above the A threshold used here (1.0) |
| Bucket / $k$ | A / 1.5 | Quick win |
| Timebox | $1.5 \times 20 = 30$ min | $k \times T_{est}$ |

**Written line, before opening:**  
`Dana — Matryoshka doll — A — open 10:15, stop 10:45. Stop if no flag by 10:45 OR my remaining rate is under 1.0 pts/min. I do not edit this line.`

> **Tool note (runnable).** Environment: Ubuntu 24.04.5, Python 3.12.3 (stdlib only). [Inference] The same code runs on Debian/Kali. Save as `timebox.py`, then run `python3 timebox.py`.

```python
K_BY_BUCKET = {"A": 1.5, "B": 2.0, "C": 1.5}
def ev_rate(p, points, minutes): return p * points / minutes
def timebox(t_est, bucket): return K_BY_BUCKET[bucket] * t_est
def keep_going(p_now, points, t_remaining, floor):
    r = ev_rate(p_now, points, t_remaining)
    return r, r >= floor
print("start rate :", ev_rate(0.75, 30, 20))
print("timebox min:", timebox(20, "A"))
r, go = keep_going(p_now=0.25, points=30, t_remaining=80, floor=1.0)
print("rate at min 90:", round(r, 3), "continue?", go)
```

> [!question] Predict the output  
> Before running the script, work out the three printed values: the starting rate, the timebox in minutes, and the rate at minute 90 with its continue/stop verdict. Commit to numbers before opening the check.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```
> > start rate : 1.125
> > timebox min: 30.0
> > rate at min 90: 0.094 continue? False
> > ```
> >
> > The start rate is $0.75 \times 30 \div 20 = 1.125$, and the timebox is $1.5 \times 20 = 30$ minutes. At minute 90 the fresh numbers are $p_{now} = 0.25$ and $T_{remaining} = 80$, so the rate is $0.25 \times 30 \div 80 = 0.09375 \approx 0.094$ pts/min. That is far below the floor of 1.0, so `keep_going` returns `False`. Notice that the 90 minutes already spent is not an argument to the function at all. Only forward-looking numbers can change the verdict.

```mermaid
flowchart TD
  A["Write box + stop condition<br/>before opening (10:15 → 10:45)"] --> B["Work the challenge"]
  B --> C{"Flag submitted<br/>before the stop time?"}
  C -- "Yes" --> D["Leave immediately<br/>(box is a ceiling)"]
  C -- "No: clock fires" --> E["Fresh estimate:<br/>p_now and T_remaining<br/>(ignore minutes spent)"]
  E --> F{"p_now × points ÷ T_remaining<br/>≥ bucket floor AND ≥ best alternative?"}
  F -- "No" --> G["Stop and re-triage"]
  F -- "Yes" --> H["New box, new written line<br/>(never edit the old one)"]
```

**The failed path (the wrong belief this unit corrects).** The belief is "I've spent 90 minutes, so I must be close." Suppose a player with no written box is still working at 11:45. Asked fresh, they honestly say $p_{now} = 0.25$ and $T_{remaining} = 80$ min. The script gives $0.094$ pts/min, about 12 times worse than the starting 1.125. If the next challenge on the order rates 0.8 pts/min (scenario), each extra minute here costs about $0.8 - 0.094 \approx 0.7$ points. The 60 minutes past the box cost about 42 points of upside.

**The decision, scored.** At 10:45 the written line fires. Rate $0.094 <$ floor $1.0$, so **stop and re-triage**. It takes about 3 minutes and moves the team to the next order line.

### Faded Example

*Trivial Flag Transfer Protocol* is listed as Forensics, picoCTF 2021, 90 points. Treat the packet-capture attachment as a scenario assumption. Estimates: $p = 0.25$, $T_{est} = 40$ min. Start 11:00. Thresholds used in this unit: A $\geq 1.0$, B $\geq 0.5$, C $\geq 0.2$, D below 0.2 pts/min. [github](https://github.com/jon-brandy/CTF-WRITE-UP)

1. EV $= 0.25 \times 90 =$ ____
2. Rate $=$ EV $\div 40 =$ ____, so bucket ____
3. $k =$ ____, timebox $=$ ____ min, stop clock time ____
4. At the stop time you have spent that full box. Your honest fresh numbers are $p_{now} = 0.1$, $T_{remaining} = 40$. Rate $=$ ____. Continue or stop?

> [!question] Fill in steps 1 to 4, then check.
>
> > [!check]- Answer & Why
> >
> > 1. EV $= 22.5$.
> > 2. Rate $= 22.5 \div 40 = 0.5625$ pts/min, so bucket **B**.
> > 3. B gets $k = 2$, so timebox $= 80$ min and the stop time is **12:20**.
> > 4. Rate $= (0.1 \times 90) \div 40 = 9 \div 40 = 0.225$ pts/min. That is below the B floor of 0.5 and in C territory. **Stop and re-triage.** The 80 minutes spent do not appear anywhere in the calculation. They only explain why the numbers dropped: your original picture of the challenge was wrong.

### Boundary Conditions & Failure Modes

| Situation | What breaks | Fix |
| --- | --- | --- |
| Confidence tag is *guess* on $T_{est}$ | The box inherits a bad estimate | Take the next coarse step up for $T_{est}$, and mark the line `guess` |
| Chain challenge (several stages) | One box feels too short | Write one box for the whole chain, using the inflated $T_{est}$. Do not renew it stage by stage |
| Nothing better on the board | "Stop" leads nowhere | Compare against the best *actual* alternative. If none beats the floor, you may start a new box, with new written numbers |
| You edit the line mid-challenge | The criterion now bends to your mood | Treat the edit itself as the stop signal and re-triage |
| Solved in 12 of 30 minutes | Urge to use the leftover box | Submit and leave |

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> *crackme-py* is listed as Reverse Engineering, picoCTF 2021, 30 points. Assume a Python script with no remote service. Scenario estimates: $p = 0.75$, $T_{est} = 10$ min. You open it at 13:05. The 13:05 line also needs the full clock time. Write the complete order line: EV, rate, bucket, timebox, stop clock time and stop condition. Then answer: at 13:20, honest $p_{now} = 0.25$ and $T_{remaining} = 20$, and the next challenge in your order rates 0.8. What do you do?  
> [github](https://github.com/jon-brandy/CTF-WRITE-UP)
>
> > [!check]- Answer & Why  
> > EV $= 22.5$; rate $= 22.5 \div 10 = 2.25$ pts/min, so **A**. $k = 1.5$, timebox $= 15$ min, stop **13:20**. Written line: `Priya — crackme-py — A — open 13:05, stop 13:20. Stop if no flag by 13:20 OR remaining rate under 1.0 pts/min. I do not edit this line.` At 13:20: rate $= (0.25 \times 30) \div 20 = 0.375$, below the 1.0 floor and below the 0.8 alternative. **Stop and re-triage** (about 3 minutes). Reasoning from the 15 minutes spent ("I'm already in") would have ignored the fact that the remaining rate lost to the next challenge.

> [!question] Transfer  
> The 12:20 box on the B challenge above has expired. Your teammate says, "Just 15 more minutes, I'll change the stop time to 12:35." Respond, and state what must be true for this challenge to stay open.
>
> > [!check]- Answer & Why  
> > Do not edit the line. Editing after starting is the stop signal. Run the fresh-estimate test: if $p_{now} \times points \div T_{remaining}$ clears the bucket floor **and** beats the best alternative, open a new box with a new written line and a new stop time. In the faded example the answer was 0.225, so the challenge closes. "15 more minutes" is a hope; a rate against a floor is a decision. Decision time: about 3 minutes.

### Retention Anchors

**Decision triggers**

- The clock hits the stop time, so compute the fresh rate. Never negotiate with the clock.
- A solve arrives early, so submit and leave. The box is a ceiling.

**Invariants**

- Box $= k \times T_{est}$ ($k$ = 1.5 for A and C, 2 for B).
- Write the line *before* opening: person, challenge, bucket, timebox, stop clock time, stop condition.
- Only forward numbers count: $p_{now}$, points, $T_{remaining}$, best alternative.

**Error traps**

- "I'm close" (no evidence of distance).
- "I'll use the whole box" (it is a ceiling).
- "Just a bit longer" (an edit in disguise).
- Not recording the line. Keep every written line, because Chapter 7's autopsy template reads these back.

**Re-triage now if:** you catch yourself editing the criterion after starting. Next: ch05.it02, where "progress" itself gets a definition.