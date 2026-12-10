## Estimating p from Base Rates

### Advance Organizer

**Goal.** Look at a scoreboard and, in about 30 seconds per challenge, write down your team's chance $p$ of solving it. You choose from five values only: **0.05, 0.1, 0.25, 0.5, 0.75**.

**Refresher (ch00.it01).** Expected value is $p \times \text{points}$, and the rate is that expected value divided by the minutes you expect to spend. This unit supplies the missing input, $p$.

**Three new ideas, defined once:**

- **Solve fraction** $f$: the number of teams that solved a challenge divided by the number of teams on the board. $f = \text{solves} \div \text{teams}$.
- **Coarse grid**: the five allowed values of $p$. Each step roughly doubles the odds of the one below, so moving one step is the smallest change that could flip a decision.
- **Cue**: a feature of this challenge's statement that tells you your team sits above or below the field's average. A cue moves $p$ by exactly one grid step.

**Applies when** a board shows solve counts and a team count, and you need an ordering before anyone opens a challenge. **Does not apply** when you have already spent 2 minutes on one estimate. See the stop rule below.

**Tools and timebox.** This unit has no shell commands. Every number comes from a public page listed under *Sources for every number*, and the only arithmetic is division and multiplication you can do by hand. Planning figures for a novice [Inference, not measured]: about 90 seconds per challenge in your first practice passes, a target of 30 seconds, and a **hard stop at 2 minutes**.

> [!question] Entry Prediction  
> A retired scoreboard shows that 43 of 381 teams solved a challenge worth 218 points. A friend says: "So $p = 43 \div 381 = 0.1129$ and EV $= 0.1129 \times 218 = 24.6$. Done." Before opening the answer, write one sentence on what is right about this and one on the biggest thing wrong with it.

> [!check]- Answer & Why  
> **Right:** the solve fraction is a legitimate starting anchor. It is real data about real attempts, and it takes five seconds.
>
> **Wrong:** it is the *field's* average, not your team's chance. The fraction mixes teams that solve dozens of challenges with teams that solve one, and no actual team is "average". The four decimal places also claim precision the data cannot support. The next two sections show why a coarse grid loses nothing.

### Conceptual Why + Worked Example

**Concrete picture.** Imagine 381 teams standing at the same locked door, and 43 get it open. The number 43 ÷ 381 tells you how crowded the far side is. It does not tell you whether *you* have the key.

**Representational picture.**

```mermaid
flowchart TD
    A["Read two numbers: solves, teams"] --> B["f = solves ÷ teams"]
    B --> C["Snap f to grid: 0.05 / 0.1 / 0.25 / 0.5 / 0.75"]
    C --> D{"Is there a cue on THIS challenge that f cannot already know?"}
    D -- "up cue" --> E["+1 grid step"]
    D -- "down cue" --> F["-1 grid step"]
    D -- "none, or they cancel" --> G["no shift"]
    E --> H["Commit p, clamped to 0.05 .. 0.75"]
    F --> H
    G --> H
    H --> I["EV = p × points; rate = EV ÷ assumed minutes"]
    I --> J{"Has this estimate taken more than 2 minutes?"}
    J -- "yes" --> K["Write 0.05, mark look later, move on"]
    J -- "no" --> L["Next challenge"]
```

**Abstract rule, with the reason for each step:**

1. **Divide.** It is the only outcome data you have in 30 seconds.
2. **Snap to the grid.** The grid is roughly doubling, so "nearest" means nearest in ratio. Between 0.1 and 0.25 the halfway point is $\sqrt{0.1 \times 0.25} \approx 0.158$, not 0.175.
3. **Shift one step for a cue.** The fraction is an average over teams, and a cue tells you which side of the average you are on.
4. **Cap the shift at one step.** Cue evidence is weak. If you feel you need two steps, you need a better reason than a cue.

| If $f$ is... | Snap to $p$ |
| --- | --- |
| below about 0.07 | 0.05 |
| about 0.07 to 0.16 | 0.1 |
| about 0.16 to 0.35 | 0.25 |
| about 0.35 to 0.60 | 0.5 |
| above about 0.60 | 0.75 |

The grid has no 0 and no 1. A $p$ of 0 can never be updated by a hint or by a teammate's expertise, and a $p$ of 1 does not exist in this work. The bottom cell, 0.05, means "long shot", not "5% exactly".

| Cue you read | Shift | Why $f$ cannot already know it |
| --- | --- | --- |
| **Source provided**: you receive the service's code | +1, but only if other challenges on the board lack code | A team that reads code better than it guesses gains more than the field average. If every challenge has code, nothing separates this one, so no shift. |
| **Custom protocol**: the service speaks its own message format, not web pages | −1 | You must learn what it expects before any idea can be tested, and $f$ does not say how many solvers had met that format. (No real example in this unit; later units supply them.) |
| **Chain wording**: "part 2", "v2", "revenge", a trailing 2, "continues from" | −1 if you have not solved the earlier part; +1 if you have | The field's $f$ blends teams that did the earlier part with teams that did not. |

#### Worked Example A: LOG4J2 (Google CTF 2022 Quals, retired)

The board is the final standings of Google CTF 2022 Quals, **381 teams**. The challenge is **LOG4J2**, worth **218 points**, solved by **43 teams**.

**Step 1: divide.** $381 \times 0.1 = 38.1$, leaving $43 - 38.1 = 4.9$. Since $4.9 \div 381 \approx 0.013$, we get $f \approx 0.113$. A difference of one team in the denominator moves this by about 0.0003, so a 381-vs-382 argument is irrelevant on a coarse grid.

**Step 2: snap.** 0.113 falls in the 0.07–0.16 band, so $p = 0.1$.

**Step 3: read the cues.**

- *Source provided.* The write-ups for LOG4J, LOG4J2 and HORKOS all quote the application's code, so players could read it. Every challenge I am comparing has it, so **no shift**.
- *Chain wording.* The name ends in 2, and Huli's write-up calls it similar to the first LOG4J but with the error message hidden. This cue applies, and the shift depends on your team:
  - **Team X has solved LOG4J** (105 solves): shift **+1**, so $p = 0.25$.
  - **Team Y has not**: shift **−1**, so $p = 0.05$.

Why +1 and not more for Team X? If nearly all 43 LOG4J2 solvers also solved LOG4J (an assumption I did not check) [Inference], then about $43 \div 105 \approx 0.41$ of LOG4J solvers went on to solve LOG4J2. That would land on 0.5, two steps up. The cap holds anyway, because that figure comes from a strong field and an unchecked assumption.

**Step 4: EV and rate.** Minutes are my planning assumption for a novice [Inference]: 120 for LOG4J2.

- Team X: $0.25 \times 218 = 54.5$, and $54.5 \div 120 \approx 0.45$ points per minute.
- Team Y: $0.05 \times 218 = 10.9$, and $10.9 \div 120 \approx 0.09$ points per minute.

#### Worked Example B: HORKOS (same board)

HORKOS is worth **363 points** with **10 solves**. First, $f = 10 \div 381 \approx 0.026$, which is below 0.07, so $p = 0.05$. No cue applies. Then $0.05 \times 363 = 18.15$. Assuming 240 minutes [Inference], the rate is $18.15 \div 240 \approx 0.076$ points per minute.

| Option | $p$ | Points | EV | Assumed min | Rate (pts/min) |
| --- | --- | --- | --- | --- | --- |
| LOG4J2, Team X | 0.25 | 218 | 54.5 | 120 | 0.45 |
| LOG4J2, Team Y | 0.05 | 218 | 10.9 | 120 | 0.09 |
| HORKOS | 0.05 | 363 | 18.15 | 240 | 0.076 |

**Decision, with a timebox and a kill criterion:**

- **Team X** starts LOG4J2, about 6× HORKOS's rate. Timebox is 120 minutes. If at 60 minutes you have no evidence the idea works, drop $p$ one step and recompute.
- **Team Y** should look at LOG4J first ($p = 0.25$). Its point value was not in the sources I could check, so read it off the live board before ranking it.
- Between LOG4J2 for Team Y and HORKOS, the rates (0.09 vs 0.076) are within a factor of 2, which is a tie. Break it by which one gets you a first useful observation faster, not by arithmetic.

**Alternatives rejected.** Using 0.113 as $p$ was rejected because it is false precision that changes no decision. Skipping HORKOS because "10 of 381 means p is about 0" was rejected because it assumes your team is average. Fitting a distribution first was rejected because one count gives you a single data point per challenge, and the cap on time makes it unaffordable.

#### The wrong hypothesis, and the evidence that kills it

**Wrong hypothesis:** "The field's fraction is my team's probability, so my $p$ for LOG4J2 is 0.113."

**Evidence against it, all from this board:**

1. The first-place team scored **7,580** points. Since $7580 \div 218 \approx 35$, that is the equivalent of about 35 LOG4J2-sized scores, while hundreds of teams scored far less. The 0.113 averages teams whose personal $p$ is near 1 with teams whose $p$ is near 0.
2. The same challenge shows two very different rates: 43 of 381 (about 11%) across the field, versus roughly 43 of 105 (about 41%, under the assumption above) among teams that had already solved LOG4J. Who you are changes $p$.

This corrects the second misconception: the field's solve fraction is a starting anchor, never your team's $p$.

The first misconception, that a probability needs a distribution or a statistical test, fails for a cost reason. Ranking by rate flips only when an estimate is off by a factor near 2, which is exactly the size of one grid step. A grid commit you can make in 30 seconds already carries all the resolution the decision uses.

**Sources for every number**

| Fact | Source |
| --- | --- |
| 381 teams; top score 7,580 | <https://ctftime.org/event/1641> |
| Solves: LOG4J 105, LOG4J2 43, HORKOS 10, POSTVIEWER 10, GPUSHOP2 7; code visible; GPUSHOP2 modified from last year's | <https://blog.huli.tw/2022/07/09/en/google-ctf-2022-writeup/> |
| HORKOS 363 pts, LOG4J2 218 pts | <https://gist.github.com/arkark/1300d002007b3c9fd5a3e75dd52430ac> |
| LOG4J2: 218 points, 43 solves, Log4j 2.17.2 | <https://intrigus.org/research/2022/07/18/google-ctf-2022-log4j2-writeup/> |

CTFtime lists only teams that scored, as far as I can tell [Inference]. That makes 381 a "teams with at least one point" count.

### Faded Example

**Challenge: GPUSHOP2, same board (381 teams, 7 solves).** Huli's write-up says it was modified from last year's version. Its point value is not in the sources I could check, so this exercise stops at $p$.

| Step | Work |
| --- | --- |
| 1. Divide | $7 \div 381 \approx$ ___ |
| 2. Snap using the table | $p =$ ___ |
| 3. Cue present? | Name it and its direction for a team that has *not* met last year's version: ___ |
| 4. Apply shift, then clamp to the grid ends | $p =$ ___ |
| 5. One piece of evidence that would move $p$ one step *up* | ___ |
| 6. What do you do if this estimate has already taken 3 minutes? | ___ |

> [!question] Fill in steps 1–6 before opening the answer.

> [!check]- Answer & Why
>
> 1. $7 \div 381 \approx 0.018$.
> 2. Below 0.07, so $p = 0.05$.
> 3. **Chain wording**: the trailing 2 plus "modified from last year's version". For a team that has not met the earlier version, the direction is **down one step**.
> 4. Down one from 0.05 would fall off the grid, so **clamp at 0.05**. The grid's floor is a marker for "long shot", not a measurement.
> 5. A teammate has already solved, or read the write-up for, last year's version. That moves $p$ to 0.1 at most. Huli notes the fix made last year's solution stop working, so the earlier experience is only partial help, which is why it is worth one step and not two.
> 6. You have broken the 2-minute stop rule. Write 0.05, mark it "look later", and move on. A fast wrong guess costs one step of error. A slow careful one costs a whole team-hour of attention you needed elsewhere.

### Boundary Conditions & Failure Modes

| Situation | What breaks | What to do |
| --- | --- | --- |
| **Small board (under about 30 teams)** | One solve moves $f$ by 3 points or more, so $f$ is mostly noise. | Treat solves as "some" or "none", default to 0.25, and let cues carry more weight. |
| **Early in an event, or a challenge just released** | Zero solves means "not yet", not "impossible". | Write 0.05, mark "look later", and re-check at the next board refresh. |
| **Zero solves late in an event** | The field's $f$ is below about 0.003 for 381 teams. | Still use the 0.05 floor, but expect the rate to lose to almost everything. Only a very large payoff per minute justifies it. |
| **A cue present on every challenge** | It carries no information between challenges. | Skip it, as with source code in the worked example. |
| **Different fields** | Beginner-friendly events inflate $f$ for the same difficulty, so the same $f$ means different things. | Compare fractions only within one board. |
| **Unintended solves** | The intrigus write-up notes LOG4J2 also fell to an unintended route, so the solve count measures "found some route", not "found the planned one". | Treat $f$ as an upper-leaning anchor. |
| **Estimate drifting past 2 minutes** | You are doing research, not triage. | Stop, write 0.05, and mark it. |

### Exit Check (Unassisted Problem & Transfer)

Use only the table below. No tools are needed, and the check is hand arithmetic. The board is **HSCTF 9 (2022), 804 teams** (<https://ctftime.org/event/1627>). Solve counts and points come from <https://angmar2722.github.io/CTFwriteups/2022/hsctf2022/>. That page does not say when the counts were captured, so they may sit slightly below the final board [Unverified].

| Challenge | Points | Solves |
| --- | --- | --- |
| Otp | 431 | 88 |
| Baby-Baby-RSA | 307 | 199 |
| Baby-RSA | 482 | 28 |
| The-Great-Directory-Egg-Hunt | 100 | 579 |

> [!question] **Problem 1 (unassisted).** Assume no cue applies to either challenge. For **Otp** and **Baby-Baby-RSA**, compute $f$, snap to the grid, compute EV, then the rate using assumed minutes of **90** for Otp and **45** for Baby-Baby-RSA. Which do you start first, and what is your kill criterion?
>
> **Problem 2 (transfer).** Compare **The-Great-Directory-Egg-Hunt** (assume 30 minutes) against **Baby-RSA** (assume 180 minutes), again with no cues. Baby-RSA pays 4.8 times as many points. Which goes first, and does that point advantage change your answer?

> [!check]- Answer & Why  
> **Problem 1.**
>
> - Otp: $88 \div 804 \approx 0.109$, so $p = 0.1$. EV $= 0.1 \times 431 = 43.1$, and the rate is $43.1 \div 90 \approx 0.48$ points per minute.
> - Baby-Baby-RSA: $199 \div 804 \approx 0.2475$, so $p = 0.25$. EV $= 0.25 \times 307 = 76.75$, and the rate is $76.75 \div 45 \approx 1.7$ points per minute.
> - Start with **Baby-Baby-RSA**: it has about 3.6× the rate, well outside the factor-of-2 tie zone.
> - Kill criterion: stop at the assumed minutes (45 for Baby-Baby-RSA, 90 for Otp), or sooner if you learn it needs something no one on the team knows, in which case drop $p$ a step and recompute.
>
> **Problem 2.**
>
> - Egg-Hunt: $579 \div 804 \approx 0.72$, so $p = 0.75$. EV $= 75$, and the rate is $75 \div 30 = 2.5$ points per minute.
> - Baby-RSA: $28 \div 804 \approx 0.035$, so $p = 0.05$. EV $= 0.05 \times 482 = 24.1$, and the rate is $24.1 \div 180 \approx 0.13$ points per minute.
> - Egg-Hunt goes first, by roughly 19×. The point advantage does not rescue Baby-RSA: $p$ differs by 15× in the other direction, and the 0.05 is a floor, so the true gap is likely larger. The lesson is to compare rates, not points.

### Retention Anchors

**Decision triggers**

- See "solves" and "teams" on a board → divide, then snap using the table.
- A cue on *this* challenge that is absent from others → shift exactly one step, no more.
- An estimate past 2 minutes → write 0.05, mark "look later", move on.
- Two rates within a factor of 2 → call it a tie and break it by something other than arithmetic.

**Invariants**

- $f$ is the field's number and $p$ is yours.
- $p$ lives on {0.05, 0.1, 0.25, 0.5, 0.75}, with a floor and a ceiling.
- Rate $= p \times \text{points} \div \text{assumed minutes}$, and the minutes are your assumption, stated out loud.

**Error traps**

- Using registered teams instead of scoring teams changes $f$ without telling you.
- Counting a cue that every challenge shares double-counts it.
- Reading zero solves early in an event as $p = 0$.
- Comparing points instead of rates (Problem 2).
- Writing three decimals when one grid step is the only resolution that matters.

**Next:** ch00.it03 turns this procedure into a small triage calculator in Python.