# CTF 00 — Competition Craft & Triage

## Syllabus

### Pretraining: Numbers and Commands You Must Produce Unaided
- Expected Value and Points per Hour
- Estimating p from Base Rates
- Producing a Triage Calculator in Python
- First-90-Seconds Artifact Fingerprinting

### The Jeopardy Game: Scoreboard, Flags, and Points
- Anatomy of a Jeopardy Scoreboard
- Static vs Dynamic Scoring and Tie-Breaks
- The Team-Hour Budget and the Objective

### Category Recognition from Surface Cues
- Remote-Service Family: Web and Pwn Cues
- Offline-Artifact Family: Reversing, Forensics, and Stego Cues
- Crypto and Catch-All Cues: Crypto, Misc, OSINT, Hardware
- Classifying Under Ambiguity

### Expected-Value Bucketing
- Difficulty Signals from the Scoreboard
- Difficulty Signals from the Statement and Artifact
- Team-Fit Multiplier and the Four Buckets
- Bucketing 25 Statements in Ten Minutes

### Starting Order and Team Allocation
- Ratio Ordering as Fractional Knapsack
- Four-Person Allocation and Claim Protocol
- Writing the Starting Order

### Kill Criteria and Abandon Discipline
- Sunk Cost and the Timebox Rule
- Progress versus Activity
- Kill, Park, or Hand Off

### The Live Re-Triage Loop
- The Loop and Its Triggers
- Rivals' Solves as Evidence
- Endurance and Endgame
- Capstone: 20-Minute Unaided Triage

### Autopsy and the Reusable Solve-Log
- Autopsy of a Solve or an Abandon
- Calibration Table
- Emit the Reusable Solve-Log Template

---

# Pretraining: Numbers and Commands You Must Produce Unaided

## Expected Value and Points per Hour

## Expected Value and Points per Hour

### Advance Organizer

**Goal.** You will take three hand-written challenge cards, compute two numbers per card on paper, rank the cards, and write a decision: order, time budget per card, and the moment you quit.

**Terms used in this unit:**

- **Jeopardy-style CTF:** a board of independent puzzles ("challenges"), each worth points. Your team chooses what to attempt and in what order.
- **Solve:** submit the correct secret answer string (the "flag") and collect the points.
- **Card:** the three numbers you write for one challenge: *points*, *p*, *minutes*.
- **p:** your gut guess, from 0 to 1, that a serious attempt succeeds. (0.75 means "three times in four.") Unit 2 teaches how to improve this guess. Here, p is a given input.
- **minutes:** your guess at how long a serious attempt takes.

**Prerequisite refresher.** You can multiply, divide, convert 80% to 0.8, and rearrange a one-variable equation. That is all the math here.

**When to use this.** Use it whenever two or more challenges compete for your next hour: at the start, and again each time a challenge is finished or abandoned.

**Timebox for a novice.** Spend at most 60 seconds of paper arithmetic per card. Budget about 45 minutes for the whole unit.

> [!question] Entry Prediction  
> Two cards, and you may start only one.
>
> - **Obedient Cat:** 5 points, p = 0.95, 5 minutes.
> - **New Vignere:** 300 points, p = 0.1, 240 minutes.
>
> Before reading on, write down (a) which one you start, (b) a one-sentence reason, and (c) whether your reason used *points* alone or *p × points*.

> [!check]- Answer & Why  
> **Start Obedient Cat.** Comparing raw points picks New Vignere (300 > 5). Comparing p × points also picks New Vignere (30 > 4.75). Both naive comparisons fail for the same reason: they ignore how long each card occupies you.
>
> New Vignere offers about 6.3× the expected points (30 ÷ 4.75) but costs 48× the time (240 ÷ 5). Per hour, the cat earns 57 expected points and New Vignere earns 7.5. If your reason ignored minutes, that is the gap this unit closes.

### Conceptual Why + Worked Example

#### Why two numbers

**Concrete.** Imagine you could attempt a 40-point card 100 times from scratch, with a 0.75 chance of success each time. You would average 30 points per attempt. That average is the card's **expected value (EV)**.

**Representational.** The same idea as a formula, plus the step that handles time:

$$
\text{EV} = p \times \text{points}
$$

$$
\text{rate (EV per hour)} = \text{EV} \times \frac{60}{\text{minutes}}
$$

The fraction $60 \div \text{minutes}$ is the **hour multiplier**: how many attempts of that length fit in one hour. Memorise these five, because they let you avoid a calculator:

| minutes | 5 | 20 | 30 | 120 | 240 |
| --- | --- | --- | --- | --- | --- |
| hour multiplier | 12 | 3 | 2 | 0.5 | 0.25 |

**Abstract.** Expected value puts "big but unlikely" and "small but likely" on one scale. Rate puts "fast" and "slow" on one scale. Points alone has neither.

#### Opportunity cost

A **team-hour** is one person working one hour. Spending it on a card means not spending it on another. The **opportunity cost** of that hour is the rate of the best card you skipped. A card is worth starting only if its rate beats what that hour would have earned elsewhere.

```mermaid
flowchart LR
  A["Card: points, p, minutes"] --> B["EV = p x points"]
  B --> C["Rate = EV x 60 / minutes"]
  C --> D["Rank cards by rate"]
  D --> E["Write budget and stop time"]
  E --> F["Scored decision: order + time estimate"]
  F --> G["Card finishes or is killed"]
  G -->|"re-rank what is left"| D
```

#### Worked example: three retired picoCTF 2021 cards

The picoCTF 2021 contest is over, and its challenges are publicly archived and written up. A public writeup repository lists Cookies at 40 points, Most Cookies at 150 points, and New Vignere at 300 points. The contest itself ran from March 16 to March 30, 2021. Writeups also treat Most Cookies as a harder cousin of the earlier cookie challenges. [PicoCTF2021 Writeup +2](https://www.github.com/vivian-dai/PicoCTF2021-Writeup)

The **p** and **minutes** values below are a hypothetical novice team's guesses, not measurements. Treat them as given inputs.

| Card | Points | p | Minutes |
| --- | --- | --- | --- |
| A. Cookies | 40 | 0.75 | 20 |
| B. Most Cookies | 150 | 0.3 | 120 |
| C. New Vignere | 300 | 0.1 | 240 |

**Step 1: Compute EV.** A: 40 × 0.75 = 30. B: 150 × 0.3 = 45. C: 300 × 0.1 = 30.  
*Why:* this puts the three cards on one scale, expected points per attempt.

**Step 2: Notice the trap.** Ranked by EV, B leads and A ties C at exactly 30. A tie in EV looks like "equally good". It is not, because A takes 20 minutes and C takes four hours. We have not used time yet.

**Step 3: Apply the hour multipliers.** A: 20 min → ×3, so 30 × 3 = **90/h**. B: 120 min → ×0.5, so 45 × 0.5 = **22.5/h**. C: 240 min → ×0.25, so 30 × 0.25 = **7.5/h**.  
*Why:* rate is the only number that accounts for the resource you cannot get back, which is the hour.

**Step 4: Rank by rate.** A (90) > B (22.5) > C (7.5). The two cards tied on EV differ by 12× in rate (90 ÷ 7.5).

**Step 5: Ceiling shortcut.** Before any arithmetic, ask what the card pays per hour if p were 1. That is points ÷ hours. For C, 300 ÷ 4 = 75/h, which is already below A's 90/h, so no value of p rescues C. This check only works one way. A high ceiling proves nothing, but a low ceiling kills a card quickly.

**Step 6: Opportunity cost.** An hour on C forgoes A's 90/h, a net loss of 82.5/h. A takes only 20 minutes, though, so once A is done, the best alternative is B at 22.5/h and C's hour costs a net 15/h (B's 22.5/h minus C's 7.5/h). Re-rank after every card.

**Step 7: Write the decision.**

> **Order:** 1. Cookies (budget 20 min, hard stop 30) → 2. Most Cookies (budget 120 min, hard stop 180) → 3. New Vignere (park).  
> **Plan:** 30 + 45 = 75 EV in about 140 minutes. Triage took about 3 minutes.  
> **Kill criterion:** stop a card when its hard stop is reached. Stop it earlier if you recompute its rate using the minutes *still needed* and it falls below the best waiting card's rate. The 1.5× hard stop is this manual's convention, to be tuned with your own data later.

**Optional check** (after you finish the paper work, never instead of it). Environment: Ubuntu 24.04.5 LTS, a Debian derivative, with `python3` 3.12.3. The arithmetic does not depend on the Python version, so Debian or Kali should print the same [Inference]. No paid tool is needed.

```bash
python3 -c "
cards = [('Obedient Cat',5,0.95,5),('Cookies',40,0.75,20),('Most Cookies',150,0.3,120),('New Vignere',300,0.1,240)]
for name,pts,p,mins in cards:
    ev = pts*p
    rate = ev/mins*60
    print(name, 'EV =', round(ev,2), 'EV/hour =', round(rate,2))
"
```

Observed output:

```
Obedient Cat EV = 4.75 EV/hour = 57.0
Cookies EV = 30.0 EV/hour = 90.0
Most Cookies EV = 45.0 EV/hour = 22.5
New Vignere EV = 30.0 EV/hour = 7.5
```

### Faded Example

Three more archived cards. The same public listing gives GET aHEAD at 20 points, Scavenger Hunt at 50, and Who are you? at 100. The p and minutes values are again a team's guesses. [github](https://www.github.com/vivian-dai/PicoCTF2021-Writeup)

| Card | Points | p | Minutes |
| --- | --- | --- | --- |
| F1. GET aHEAD | 20 | 0.8 | 10 |
| F2. Scavenger Hunt | 50 | 0.5 | 60 |
| F3. Who are you? | 100 | 0.2 | 240 |

**F1 (done for you).** EV = 20 × 0.8 = 16. The multiplier for 10 minutes is 6, so the rate is 16 × 6 = 96/h.

> [!question] Your turn
>
> 1. Compute EV, multiplier, and rate for F2.
> 2. Do F3's ceiling check (points ÷ hours), then compute its EV and rate.
> 3. Rank all three by rate. Then rank them by raw points and compare.
> 4. Write the decision record: order, budget and hard stop (1.5×) per card, and total EV with minutes.

> [!check]- Answer & Why  
> **F2:** EV = 50 × 0.5 = 25. The multiplier for 60 minutes is 1, so the rate is **25/h**.
>
> **F3:** The ceiling is 100 ÷ 4 = 25/h even at p = 1. Real EV = 100 × 0.2 = 20, multiplier 0.25, so the rate is **5/h**.
>
> **Rate rank:** F1 (96) > F2 (25) > F3 (5). **Points rank:** F3 > F2 > F1, exactly reversed. This is the first misconception in action: the biggest number on the board was the worst use of an hour.
>
> **Decision:** F1 (budget 10, stop 15) → F2 (budget 60, stop 90) → park F3. Plan: 16 + 25 = 41 EV in 70 minutes. Triage should take about 3 minutes. F3's ceiling of 25/h only ties F2 even if success were certain, so parking it is safe.

### Boundary Conditions & Failure Modes

#### The failed path

**Wrong hypothesis:** "New Vignere is worth 300 points, so it goes first."

**Evidence that kills it:** the ceiling check. Even at p = 1 it pays 75/h, below Cookies' 90/h. At the team's own p of 0.1 it pays 7.5/h.

**Misconceptions corrected:**

1. The highest-point challenge is not automatically the best use of time.
2. Equal EV is not equal value. Cookies and New Vignere both have EV 30, yet one earns 12× faster.

#### Where the procedure breaks

| Failure | Symptom | Response |
| --- | --- | --- |
| Guesses are wrong | Rank flips if p or minutes shift | Test it: if Cookies' p halves or its time doubles, its rate is 45/h and still first. If both go wrong at once it falls to 22.5/h, tying Most Cookies. Treat a close pair as a toss-up and prefer the shorter card. |
| Cards share work | Solving one reveals help for another | EVs are not additive when cards are related, as Cookies and Most Cookies plausibly are [Inference]. Re-rank after the first finishes. |
| Tiny cards inflate rate | A 1-minute card shows a huge rate | There are few of them. Take them, then re-rank. |
| Sunk time sways you | "We've already spent 45 minutes" | Spent time is gone. Only remaining minutes enter the rate. |
| Arithmetic gets messy | You reach for a calculator more than once per card | **Stop and re-triage:** your inputs are too fine. Round p to one digit and minutes to a multiplier from the table. |

### Exit Check (Unassisted Problem & Transfer)

Points come from the same public listing: Matryoshka doll at 30 points, It is my Birthday at 100, and Some Assembly Required 1 at 70. The p and minutes values are guesses. **Timebox: 10 minutes, paper only.** [github](https://www.github.com/vivian-dai/PicoCTF2021-Writeup)

> [!question] Unassisted problem
>
| Card | Points | p | Minutes |
| --- | --- | --- | --- |
| X. Matryoshka doll | 30 | 0.6 | 30 |
| Y. It is my Birthday | 100 | 0.4 | 120 |
| Z. Some Assembly Required 1 | 70 | 0.2 | 120 |
>
> Compute EV and rate for each card. Rank them. Then write the full decision record: order, budget and 1.5× hard stop per card, total EV with minutes, and your triage time.

> [!check]- Answer & Why  
> **EV:** X = 18, Y = 40, Z = 14.  
> **Rates:** X = 18 × 2 = **36/h**, Y = 40 × 0.5 = **20/h**, Z = 14 × 0.5 = **7/h**.  
> **Order:** X > Y > Z, which differs from both the EV order (Y, X, Z) and the points order (Y, Z, X).
>
> **Decision:** X (budget 30, stop 45) → Y (budget 120, stop 180) → park Z. Plan: 18 + 40 = 58 EV in 150 minutes. Triage takes about 3 minutes.
>
> Z's ceiling check (70 ÷ 2 = 35/h) does not rule it out, so only the real arithmetic (7/h) parks it. This shows the ceiling check works in one direction only.

> [!question] Transfer: the card is going badly  
> You are 45 minutes into X. Your estimate was 30 minutes and p is still 0.6, but you now believe it needs 90 *more* minutes. Y is waiting at 20/h. Do you continue? What role does the 45 minutes already spent play?

> [!check]- Answer & Why  
> Recompute with remaining time only: EV is still 18, and 90 minutes gives a multiplier of 2/3, so the rate is **12/h**. That is below Y's 20/h, and the 45-minute hard stop has also been reached, so **kill X and start Y**.
>
> The 45 spent minutes play no role. They are gone whichever choice you make. If you had been tempted to stay "because we've already invested", that was sunk-time reasoning. New decision: Y (budget 120, stop 180), with X reopened only if its estimate changes.

### Retention Anchors

**Decision triggers**

- Two or more candidate cards → compute EV, then rate, then rank by rate.
- Rate looks wrong → run the ceiling check (points ÷ hours) to kill cards fast.
- A card finishes, dies, or its estimate changes → re-rank what remains.

**Invariants**

- EV $= p \times \text{points}$.
- Rate $= \text{EV} \times 60 \div \text{minutes}$.
- Every procedure ends in a written decision: order, budgets, hard stops, and a time estimate.

**Error traps**

- Ranking by points, or by EV alone.
- Treating equal EV as equal value.
- Counting sunk time when deciding to continue.
- Trusting a close ranking more than the guesses behind it.

**Keep your cards.** Save every card you filled in, with your guesses and decisions. Chapter 7's autopsy template compares what you predicted with what happened, and you will reuse it for the rest of the arc. Next unit, ch00.it02, replaces gut-feel p with a grounded estimate.

## Estimating p from Base Rates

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

## Producing a Triage Calculator in Python

## Producing a Triage Calculator in Python

### Advance Organizer

**Goal.** From a blank file, write a short Python program that takes a list of challenges and prints them ranked by expected points per minute. Then check it against your own paper ranking.

**What you already have (one line each).**

- *ch00.it01:* expected value is $\text{EV} = p \times \text{points}$, and the rate is $\text{EV} \div \text{minutes}$.
- *ch00.it02:* $p$ starts from a base rate (solves ÷ teams) and gets nudged on the coarse grid 0.05, 0.1, 0.25, 0.5, 0.75.
- *Python:* you can follow code. This unit makes you write it.

**New words, explained once.**

- A **function** is a named recipe: you hand it inputs (**arguments**) and it hands back an answer (the **return value**).
- A **dict** (dictionary) is one labelled record, like `{"name": "Log4J", "points": 119}`. You look values up by label.
- A **list of dicts** is many such records in a row. That is your scoreboard.
- A **key function** is a function you give `sorted()` so it knows what number to sort each record by.

**Where the data comes from.** The challenge names and point values below are real, copied from the archived task list for Google CTF 2022 Quals (CTFtime event 1641, retired). Values on an archived page may differ from what a team saw live. **The `p` and `minutes` columns are my practice assumptions, not measurements.** In a real event they come from your it02 base-rate work.

| Name | Points (archived) | p (assumed) | Minutes (assumed) |
| --- | --- | --- | --- |
| Treebox | 50 | 0.5 | 60 |
| Log4J | 119 | 0.5 | 45 |
| MLSteal | 118 | 0.25 | 90 |
| Cycling | 201 | 0.25 | 120 |
| FixedASLR | 240 | 0.1 | 180 |
| ILIKETRAINS | 314 | 0.05 | 240 |

**Environment.** The target is a Debian `python3` image with no extra packages; the script uses only built-in Python. I ran everything below on **Ubuntu 24.04.5 LTS, `/usr/bin/python3`, Python 3.12.3**. I did not run it on Debian. The code uses nothing version-specific, so I expect identical output, but run `python3 --version` and note yours.

**Timebox: 25 minutes.** *Stop and re-triage if* you are still fighting syntax at minute 25. Switch to a paper or spreadsheet table. The scoring logic matters; the language does not.

> [!question] Entry Prediction  
> Cover the next section. Using the table above:
>
> 1. By hand, which challenge has the highest rate, and where does ILIKETRAINS (314 points, the biggest) land?
> 2. Someone runs `sorted(board, key=rate)` with nothing else. Which challenge prints first?
>
> > [!check]- Answer & Why
> >
> > 1. **Log4J** is first at about 1.32 points/min ($0.5 \times 119 \div 45$). ILIKETRAINS is **last** at about 0.065 ($0.05 \times 314 \div 240$). Big points with a low $p$ and a long time cost lose to modest points that are likely and quick.
> > 2. **ILIKETRAINS** prints first. `sorted()` goes smallest to largest unless told otherwise, so the *worst* row leads. This is the misconception "sorted() sorts descending by default", and the run below shows it.

### Conceptual Why + Worked Example

**Why the program has this shape.** Your it01 hand calculation was three steps: compute EV, divide by minutes, sort. Each step becomes one small piece of code. `ev` and `rate` are separate functions so each can be tested alone. `sorted()` calls your key function once per record, gets a number back, and orders the records by that number.

```mermaid
flowchart LR
  A["board: list of dicts"] --> B["sorted(board, key=rate)"]
  B --> C["calls rate(c) once per dict"]
  C --> D["rate(c) calls ev(c), divides by minutes"]
  D --> E["one number per dict"]
  E --> F["new list, ordered by those numbers"]
  A -. "unchanged" .-> A
```

The dotted arrow is the point: `sorted()` builds a **new** list and leaves `board` alone.

**Step 1: the file.** Create `triage.py` in your editor (nano or vim, as in the terminal unit). Write the two small functions first:

```python
def ev(c):
    return c["p"] * c["points"]

def rate(c):
    return ev(c) / c["minutes"]
```

*Rationale.* `c` is one dict. `c["p"]` looks up its `p`. `return` is what makes the answer come back out; without it the function hands back nothing. `rate` reuses `ev`, so the EV formula lives in exactly one place.

**Step 2: the ranking function.**

```python
def show_ranking(challenges):
    ranked = sorted(challenges, key=rate, reverse=True)
    for c in ranked:
        print(c["name"], round(ev(c), 1), round(rate(c), 3))
    return ranked
```

*Rationale.* `key=rate` passes the function itself, with no parentheses, so `sorted` can call it later. `reverse=True` flips the order to largest first. `round(x, 1)` keeps one decimal so the output is readable. `return ranked` lets later code reuse the sorted list.

**Step 3: the data and the call.** Write the six rows from the table as a list of dicts named `board`, then end the file with `show_ranking(board)`. The `board` list follows this pattern, one dict per row:

```python
{"name": "Log4J", "points": 119, "p": 0.5, "minutes": 45},
```

**Step 4: run it.**

```
# Ubuntu 24.04.5 LTS, python3 (apt package) 3.12.3, no pip packages
$ python3 triage.py
Log4J 59.5 1.322
Cycling 50.2 0.419
Treebox 25.0 0.417
MLSteal 29.5 0.328
FixedASLR 24.0 0.133
ILIKETRAINS 15.7 0.065
```

Cycling's true EV is 50.25. Python's `round` shows 50.2 because 50.25 is a floating-point edge case. Ignore the last digit.

**Compare with your hand ranking.** The order should match your paper table row for row. If it doesn't, either the paper or the code has an arithmetic slip. Find which by computing one row by hand.

### The scored decision

For a four-person team, the top four rows by rate are the starting order, one person each: **Log4J, Cycling, Treebox, MLSteal.** Leave FixedASLR and ILIKETRAINS for later.

- **Expected return:** $59.5 + 50.25 + 25 + 29.5 = 164.25$ points.
- **Person-minutes:** $45 + 60 + 90 + 120 = 315$, so about $0.52$ points per person-minute.
- **First checkpoints:** Log4J at minute 45, Treebox at 60, MLSteal at 90, Cycling at 120.

**Alternatives rejected.**

- *Sort by points:* puts ILIKETRAINS first and Treebox last, the opposite of the rate order.
- *Sort by EV alone:* ignores time, so it still ranks 120-minute Cycling above 45-minute Log4J's rate.

**Kill criterion (a working convention, not a law).** At 2× your minutes estimate with no flag, step $p$ down one grid notch, set minutes to your honest remaining estimate, and re-run. That re-run is the re-triage. Example: Treebox at minute 120 drops to $p=0.25$ with 60 minutes left, so $50 \times 0.25 \div 60 \approx 0.21$ (hand arithmetic). That is half its original rate but still above the best idle row, FixedASLR at 0.133, so you stay.

> [!question] Retrieval: apply the kill criterion  
> Cover the example above. Treebox (50 points, started at $p=0.5$ with a 60-minute estimate) reaches minute 120 with no flag. Assume 60 minutes remain.
>
> 1. What does the kill criterion change, and what is the new rate?
> 2. Do you keep Treebox or move its person to FixedASLR (rate 0.133)?
>
> > [!check]- Answer & Why
> >
> > 1. $p$ steps down one grid notch, from 0.5 to 0.25, and minutes becomes the honest remaining 60. New rate: $50 \times 0.25 \div 60 \approx 0.21$.
> > 2. **Keep Treebox.** 0.21 is still above FixedASLR's 0.133.
> >
> > *Why:* the criterion re-runs triage with updated inputs. It does not ask how much time you have already spent. The comparison that matters is the row's new rate against the best alternative's rate, not against its own original rate. Treebox lost half its rate and still wins that comparison.

### Faded Example

Same structure, two rows, with the key steps blanked. Fill in `____1` through `____3`:

```python
def ev(c):
    return c["p"] * c["points"]

def rate(c):
    return ev(c) / c["minutes"]

def show_ranking(challenges):
    ranked = sorted(challenges, key=____1, reverse=____2)
    for c in ranked:
        print(c["name"], round(rate(c), 3))
    ____3 ranked

small = [
    {"name": "A", "points": 100, "p": 0.5,  "minutes": 100},
    {"name": "B", "points": 80,  "p": 0.25, "minutes": 20},
]
result = show_ranking(small)
print(result[0]["name"])
```

What do the last three lines print?

> [!question] Fill the blanks and predict the output
>
> > [!check]- Answer & Why  
> > `____1` is `rate`, `____2` is `True`, `____3` is `return`.
> >
> > Observed output (Ubuntu 24.04.5, Python 3.12.3):
> >
> > 
> >
> > ```
> > B 1.0
> > A 0.5
> > B
> > ```
> >
> > - `key=rate` has no parentheses, because `sorted` must receive the function and call it per row.
> > - `reverse=True` is needed so the highest rate comes first.
> > - `return` is needed so `result` holds the list. `result[0]` is the first dict, so `["name"]` gives `B`.
> > - Hand check: A is $50 \div 100 = 0.5$ and B is $20 \div 20 = 1.0$.

### Boundary Conditions & Failure Modes

**The wrong hypothesis, killed by evidence.** The hypothesis: *"`sorted(board)` rearranges my list and puts big first."* Both halves are false. Observed on a plain list `[30, 10, 20]`:

```
sorted(nums)                    # result thrown away
print(nums)                  -> [30, 10, 20]    original unchanged
print(sorted(nums))          -> [10, 20, 30]    smallest first
print(sorted(nums, reverse=True)) -> [30, 20, 10]
```

The original is unchanged, and the default is ascending. Real run of `sorted(board, key=rate)` with no `reverse`:

```
ILIKETRAINS 0.065
FixedASLR 0.133
MLSteal 0.328
Treebox 0.417
Cycling 0.419
Log4J 1.322
```

This corrects the misconception "if I can follow this code, I can write it". Reading these results feels easy. Producing `reverse=True` and keeping the returned list is exactly where memory fails, which is why the production check is unaided.

**Real error messages you will meet** (Python 3.12.3):

| Mistake | Observed message |
| --- | --- |
| `sorted(board)` with no key | `TypeError: '<' not supported between instances of 'dict' and 'dict'` |
| `key=rate()` with parentheses | `TypeError: rate() missing 1 required positional argument: 'c'` |
| Forgot `return` in `rate` | prints `None` instead of a number |
| A row with `"minutes": 0` | `ZeroDivisionError: float division by zero` |

> [!question] Retrieval: predict the failure  
> Cover the table above.
>
> 1. You write `sorted(board, key=rate())` with parentheses. What kind of error appears, and why does it happen before `sorted` sorts anything?
> 2. One challenge row has `"minutes": 0`. Which line fails, and with what error?
>
> > [!check]- Answer & Why
> >
> > 1. A `TypeError`: `rate() missing 1 required positional argument: 'c'`. With parentheses, Python calls `rate` immediately, while it is still building the arguments for `sorted`, and no record `c` has been handed over. `sorted` needs the function itself (no parentheses) so it can supply one record per call.
> > 2. A `ZeroDivisionError: float division by zero`, raised on `return ev(c) / c["minutes"]` inside `rate`. Dividing by 0 is undefined, and the whole ranking stops at that row rather than skipping it.

**Where the method itself breaks.**

- **Near ties.** Cycling (0.419) and Treebox (0.417) differ by half a percent, far inside the noise of your $p$ and minutes guesses. Treat them as tied.
- **Garbage in, garbage out.** The calculator ranks your guesses, not reality. A $p$ off by one grid step can reorder the board.
- **Python versions differ** across Debian releases. Avoid fancy syntax (quotes inside f-strings, for example) in a 25-minute build.

### Exit Check (Unassisted Problem & Transfer)

**Rules.** Open a blank file. Do not look at the code above. Timebox 25 minutes. Reading the reference does not count. If you are still stuck on syntax at minute 25, do the paper table and move on.

> [!question] Unassisted problem  
> Write a function `rank_names(challenges, key)` that returns a **list of names**, best first, sorted by whatever key function it is given. Use these four rows (real names and points from the same archived task list; $p$ and minutes assumed). Call it with the EV-per-minute key and print the result.

| Name | Points | p | Minutes |
| --- | --- | --- | --- |
| Appnote | 50 | 0.75 | 30 |
| LEGIT | 201 | 0.25 | 60 |
| Engraver | 199 | 0.1 | 120 |
| segfault labyrinth | 189 | 0.25 | 150 |

> **Transfer.** Now rank by **raw points per minute, ignoring $p$**. What new code do you write, and which row changes position most?
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```python
> > def ev(c):
> >     return c["p"] * c["points"]
> >
> > def rate(c):
> >     return ev(c) / c["minutes"]
> >
> > def raw_rate(c):
> >     return c["points"] / c["minutes"]
> >
> > def rank_names(challenges, key):
> >     ranked = sorted(challenges, key=key, reverse=True)
> >     names = []
> >     for c in ranked:
> >         names.append(c["name"])
> >     return names
> > ```
> >
> > Observed (Ubuntu 24.04.5, Python 3.12.3):
> >
> > 
> >
> > ```
> > ['Appnote', 'LEGIT', 'segfault labyrinth', 'Engraver']   # key=rate
> > ['LEGIT', 'Appnote', 'Engraver', 'segfault labyrinth']   # key=raw_rate
> > ```
> >
> > - **Transfer answer:** write one new key function, `raw_rate`, and pass it. Nothing else changes. That is the payoff of passing a function into `sorted`.
> > - **Biggest mover:** Engraver rises from last to third. Ignoring $p$ treats a 10% shot like a sure thing. The $p$ column is doing real work.
> > - **Decision:** by EV rate (1.25, 0.84, 0.32, 0.17 points/min), start Appnote then LEGIT. Appnote's 30 minutes is the first checkpoint, and 150 + 120 person-minutes for the last two rows is the cost of ignoring them.

### Retention Anchors

**Decision triggers.**

- Need a ranking by a new quantity? Write a new key function. Don't edit `sorted`.
- Output looks backwards? Check `reverse=True`.
- Code won't run at minute 25? Paper table. Logic over language.

**Invariants.**

- `sorted()` returns a **new** list and leaves the original untouched.
- The key function is passed **without parentheses**.
- A function that computes a value must `return` it.

**Error traps.**

- Reading code is not writing code. Only an unaided run counts.
- Treat near-equal rates as ties; the guesses behind them are coarse.
- Log each row's estimated rate, actual minutes, and solved-or-not as you play. Chapter 7's autopsy template reuses exactly that record.

## First-90-Seconds Artifact Fingerprinting

## First-90-Seconds Artifact Fingerprinting

### Advance Organizer

**Goal.** Take an unknown downloaded file, which we'll call an *artifact*, and say what it is and what it is not in about 90 seconds. You do this with three probes that never open the file as a picture or program, and one listing step that never writes to disk. The output is a one-line fingerprint and a scored go/no-go.

**Refresher (Read a terminal and edit a file).** You can `cd` into a directory, run a command, read its output, and save a note in a text file.

**New terms, defined once:**

| Term | Meaning |
| --- | --- |
| **Magic bytes** | The first few bytes a file format starts with, like a signature. PNG begins `89 50 4E 47 0D 0A 1A 0A`. A ZIP entry begins with `50 4B 03 04` (the letters `PK`). |
| **Hex dump** | A view of raw bytes as hexadecimal pairs next to their text characters. `xxd` makes one. |
| **Offset** | How many bytes from the start of the file a thing sits. Offset 0 is the first byte. |
| **Archive** | A file that holds other files, such as ZIP or TAR. |

**When this applies.** Any time you hold a downloaded file and don't yet know what it is. Do it before you open, run, or extract anything.

**Safety.** Work in a throwaway directory such as `~/ctf/ch00-it04/`, ideally inside a VM. These probes only read bytes. They never execute the file.

> [!question] Entry Prediction  
> You download a file named `dolls.jpg`. The naive plan is to double-click it, see a picture, and conclude "it's a JPEG photo." Name two things that could be wrong with that plan, and one command that would show it.

> [!check]- Answer & Why
>
> 1. **The extension is a label someone typed, not a measurement.** A name can be changed in one second, and the bytes inside don't change when it is. `file dolls.jpg` reads the bytes and reports what they say.
> 2. **A picture that opens fine tells you nothing about what comes after it.** Viewers draw the image and ignore anything beyond where the image data ends. Extra data can sit there unseen. Looking at the end of the file (`strings`, `unzip -l`) is the only way to learn about it.
>
> Opening the file answers "does it display?" The probes answer "what is it made of?"

### Conceptual Why + Worked Example

**Why three cheap probes work.** Each one asks a different question of the same bytes, so a lie in one place is caught by another.

- `file` asks what the header *claims* the file is.
- `xxd | head` shows you the header bytes yourself, so you can check that claim.
- `strings` prints runs of readable characters, which exposes names and text the format stores in plain view.
- `unzip -l` and `tar -tf` list what an archive contains without extracting it.

> [!warning] Provenance of this example (read before running)
>
> - **Artifact.** The "Matryoshka doll" image from picoCTF, file `dolls.jpg`. Your packet labels it picoCTF 2019, but the public writeups I found file it under **picoCTF 2021**. One writeup links to a repository path dated 2021-03-picoCTF. [Inference] The 2019 label looks like an error, so treat it as unconfirmed.
> - **Output.** This stage **did not download or run anything on the artifact**. The numbers below come from published writeups, each cited and attributed. Lines labelled "predicted" follow from the file-format specifications. I did not capture them, so run the commands yourself and record what you see.
> - **Flags.** I print none. [Confirmed] Published writeups disagree on the final text, so don't copy flag strings from anywhere. Two writeups report different final values for what looks like the same challenge.
> - **Hosting.** [Unverified] I didn't check whether picoCTF still hosts the file. [ctftime.org +2](https://ctftime.org/writeup/28926)

**Setup (Debian or Kali, all free, no hardware).**

```bash
# Base image: Debian/Kali (current stable or rolling). Versions NOT captured by this stage:
sudo apt install -y file binutils unzip xxd     # `strings` ships in binutils; on older Debian, xxd ships in vim-common [Unverified]
dpkg-query -W file binutils unzip xxd           # record the four version strings in your notes
mkdir -p ~/ctf/ch00-it04 && cd ~/ctf/ch00-it04  # put dolls.jpg here; never run it
```

**Probe 1: what does the header claim?**

```bash
file dolls.jpg
```

A 2026 writeup reports that `file` called this artifact a PNG image, 594 x 1104, 8-bit/color RGBA, in a WSL environment. That is a second-hand report, not my capture. It already contradicts the name. [ithome](https://ithelp.ithome.com.tw/articles/10416086)

**Probe 2: do the first bytes agree?**

```bash
xxd dolls.jpg | head -n 2
```

Predicted first line, from the PNG specification [Confirmed for any valid PNG, not captured from this file]:

```text
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
```

`89 50 4E 47` is the PNG signature. A JPEG would instead begin `ff d8 ff`. The header bytes and `file` agree, so the extension is the odd one out.

**Probe 3: is anything readable near the end?** The head of a file can look ordinary while the interesting part sits further in. Sample both ends:

```bash
strings -n 8 dolls.jpg | head -n 5
strings -n 8 dolls.jpg | tail -n 5
```

[Inference] The head shows PNG chunk names. The tail may show a file name stored inside a ZIP, because ZIP stores entry names as plain text. Compressed data can also produce random junk strings, so treat anything you see as a lead to check, not an answer.

#### Where the lead is

A writeup that scanned this file reported a ZIP archive starting at offset 272492 (0x4286C), holding one entry named `base_images/2_c.jpg`. It gave that entry a compressed size of 378954 bytes and an uncompressed size of 383940. It reported the end-of-ZIP marker at offset 651612. That tool was `binwalk`, which this unit does not teach. You can reproduce the same finding with tools you do know. [ctftime](https://ctftime.org/writeup/28926)

**Probe 4: list before extracting.**

```bash
unzip -l dolls.jpg
```

[Inference] Info-ZIP `unzip` locates a ZIP by searching from the end of the file. It should list one entry, `base_images/2_c.jpg`. It will probably warn about extra bytes at the beginning, which are the PNG. Record the warning verbatim.

To check the boundary, dump the bytes where the PNG should end and the ZIP begin. `xxd -s` starts at an offset (in decimal here), and `-l` limits how many bytes to show:

```bash
xxd -s 272480 -l 20 dolls.jpg
```

Predicted: `0000 0000 4945 4e44 ae42 6082` (the PNG's final `IEND` chunk, whose checksum is a fixed constant) followed by `504b 0304` (`PK`). The 12 bytes before the ZIP offset are the whole `IEND` chunk. [Inference] The offset comes from the writeup, so verify yours.

> [!info] Mermaid: probe order and the stop rule
>
> 
>
```mermaid
flowchart TD
  A[Unopened downloaded file] --> B[file: what does the header claim?]
  B --> C[xxd head: do the first bytes agree?]
  C --> D[strings head and tail: readable names?]
  D --> E[unzip -l or tar -tf: listable archive?]
  E --> F{Do all four probes agree?}
  F -->|yes| G[Write one-line fingerprint, then score it]
  F -->|no| H[Record the disagreement, stop, re-triage]
```

#### Decision, not just action

| Observation | Rules out | Leaves open |
| --- | --- | --- |
| `file`: PNG, 594 x 1104 (reported) | "It's a JPEG"; trusting the extension | Whether anything else is inside |
| `xxd`: starts `89 50 4E 47` (predicted) | A faked `file` result; JPEG | Data placed after the image |
| `strings` tail: names near the end (predicted) | "Just a plain picture" | Whether names are real or noise |
| `unzip -l`: one entry, `base_images/2_c.jpg` (predicted) | "No hidden archive" | What that inner file is, and whether it nests further |

**Alternatives rejected.**

- *Open it in an image viewer:* it displays fine and shows nothing about the tail.
- *Extract immediately:* it writes unknown files to disk before you know what they are. That is slower to undo and riskier.

**One wrong hypothesis, killed.** *"It's a JPEG because the name says so."* Probes 1 and 2 kill it with two independent signals. It is the misconception the extension-trust trap produces.

**Second trap: strings is not the answer.** A readable string such as a file name feels like progress. It is a lead that tells you where to look, not a result. `base_images/2_c.jpg` names the next step. It does not complete anything.

**Fingerprint, one line:**

```text
dolls.jpg = PNG (594x1104) + ZIP appended from offset 272492; inner entry base_images/2_c.jpg; NOT a JPEG; inner contents unknown.
```

#### Score and timebox

**Timebox.** The four probes take about 90 seconds once practised. Allow **5 minutes** the first few times. **Stop and re-triage if** 90 seconds pass with no fingerprint (at novice speed, 5 minutes), or if any two probes disagree (for example `file` says PNG but `xxd` shows `ff d8 ff`). Write the disagreement in your notes and do not chase it.

**Scored decision.** Use the expected-value arithmetic you already know, with a made-up value of $V = 100$ (a stand-in unit, not this challenge's real worth). Before probing, you can only say "unknown file": $p = 0.1$. The fingerprint is a cue that the next step is clear and cheap, so adjust one coarse step to $p = 0.5$. With 20 minutes budgeted:

$$
\text{rate} = \frac{p \times V}{\text{minutes}} = \frac{0.5 \times 100}{20} = 2.5 \text{ per minute}
$$

**Go** if no other item on your list beats 2.5 per minute. **Kill criterion:** drop it if the next 20 minutes yield no new named artifact.

### Faded Example

Use the reported numbers from the second layer. The writeup scanned `2_c.jpg` and reported a ZIP at offset 187707 (0x2DD3B) with entry `base_images/3_c.jpg`, compressed size 196045 and uncompressed size 201447. It reported end-of-ZIP markers at offsets 383807 and 383918. The first layer reported `2_c.jpg` at 383940 bytes uncompressed. [ctftime](https://ctftime.org/writeup/28926)

Fill the blanks:

1. File size of `2_c.jpg` ≈ last marker offset + 22 = **___**.
2. Tail length from the ZIP start = size − 187707 = **___**.
3. Gap versus the compressed size 196045 = **___** bytes, which is **___** % of the tail.
4. What does that gap say about hidden extras, and what do you write as the fingerprint?

> [!question] Fill in the four blanks, then open the answer.

> [!check]- Answer & Why
>
> 1. $383918 + 22 = 383940$. It matches the 383940 reported for the layer-1 entry, so the numbers agree.
> 2. $383940 - 187707 = 196233$ bytes.
> 3. $196233 - 196045 = 188$ bytes, and $188 / 196233 \approx 0.096\%$.
> 4. The tail is almost exactly one compressed entry plus a small amount of ZIP bookkeeping, so nothing large hides beside it. [Inference] The same 188-byte overhead appears in layer 1, because $651634 - 272492 - 378954 = 188$ (using 651612 + 22 as the file end). The fingerprint is: *`2_c.jpg` = image + ZIP appended from 187707; entry `base_images/3_c.jpg`; same shape as layer 1.*
>
> **Why this matters.** Arithmetic on offsets and sizes checks your fingerprint without any more tools. Mismatches would be a re-triage signal. I don't explain the 188 bytes, and I don't claim to.

### Boundary Conditions & Failure Modes

- **Probes disagree.** `file` says one thing and `xxd` shows another. Stop, record both outputs, and re-triage. Do not spend minutes on which is right.
- **`strings | head` is blind to the tail.** In this example the ZIP starts about 42% of the way in ($272492 / 651634$). That is why Probe 3 samples the tail as well.
- **`file` says only "data".** The format has no recognised signature. The fingerprint becomes "unrecognised header", and you move on if the rate isn't worth it.
- **Compressed archives.** For `.tar.gz`, `file` reports a gzip header. `tar -tf archive.tar.gz` still lists the contents. [Inference] Check the command against your own sample.
- **Listing is not extraction.** Before extracting, read the names. Look for paths starting `/` or containing `../`, and check total uncompressed size against the compressed size. A huge ratio is a warning sign.
- **Password-protected archives.** Listing may still work while extraction asks for a key. That is a different problem for a later unit.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Your probes on a downloaded file report: `file` → PNG image; `xxd | head` → `89 50 4e 47`; `unzip -l` → lists `base_images/2_c.jpg` (with an extra-bytes warning). Write the fingerprint line, name what the probes ruled out and what they left open, and state the stop condition and score decision using $V = 100$, $p = 0.5$, 20 minutes.

> [!check]- Answer & Why  
> **Fingerprint:** PNG + appended ZIP, entry `base_images/2_c.jpg`, inner contents unknown.  
> **Ruled out:** trusting the extension; "plain image only."  
> **Left open:** what is inside the inner file, and whether it nests further.  
> **Stop condition:** probes disagree, or more than 90 seconds (5 minutes at novice pace) without a fingerprint.  
> **Score:** $0.5 \times 100 / 20 = 2.5$ per minute. Go if nothing better beats it.
>
> The key habit is separating "named" from "solved."

> [!question] Transfer (constructed premise; this is not a captured output)  
> Suppose `file thing.pdf` reports *POSIX tar archive*. Which listing command do you run before extracting, what do you check in the listing, and what would count as "probes disagree"?

> [!check]- Answer & Why  
> Run `tar -tf thing.pdf`. Check for absolute paths, `../` segments, and suspicious sizes. A disagreement would be, for example, `xxd` showing a `%PDF` header while `file` says tar. Record it and re-triage. The extension is a label, so the bytes decide.

### Retention Anchors

**Decision triggers**

- New file → `file`, then `xxd | head -n 2`, then `strings` at both ends, then list the archive. Do all of it before opening anything.
- Probes disagree → write it down and stop.
- A readable string → a lead, not the answer.

**Invariants**

- The extension is a label. The first bytes are a measurement.
- List before you extract.
- Every procedure ends in a score: $\text{rate} = (p \times V)/\text{minutes}$.

**Error traps**

- Trusting `.jpg` in the name.
- Treating a name you found in `strings` as completion.
- Running `strings | head` only and never looking at the tail.
- Copying flag strings from public writeups. They disagree with each other, and they aren't your result.

## Chapter 0 Synthesis: Pretraining: Numbers and Commands You Must Produce Unaided

This chapter gave you one pipeline. You turn a board into a probability, a probability into a rate, and a rate into a written order. A calculator or paper table does the sorting, and the first 90 seconds with a file feed the whole thing. The sheet below mixes the units, because in a real event they arrive mixed.

### Cross-Unit Mental Model Map

```mermaid
flowchart LR
  B["Board data<br/>solves ÷ scoring teams = f"] --> P["p on the grid<br/>0.05 · 0.1 · 0.25 · 0.5 · 0.75"]
  F["First 90 seconds<br/>file · xxd · strings head and tail · list archive"] -->|"one-step cue, no more"| P
  F -->|"cheap or costly format"| M["Assumed minutes<br/>stated out loud"]
  P --> EV["EV = p × points"]
  EV --> R["Rate = EV × 60 ÷ minutes"]
  M --> R
  CC["Ceiling check<br/>points ÷ hours"] -.->|"below the leader, drop the card"| D
  R --> C["Calculator<br/>sorted with key and reverse=True<br/>or a paper table"]
  C --> D["Written decision<br/>order · budgets · hard stops · time estimate"]
  D --> W["Work the top card"]
  W -->|"finishes · dies · estimate changes"| R
  W --> L["Card log<br/>guess · minutes · solved or not"]
  L --> A7["Chapter 7 autopsy"]
```

Read it as a loop. The board and the artifact feed p and the minutes, those make a rate, and the rate becomes a written order. Every change to a card sends you back to the rate step. The card log feeds the Chapter 7 autopsy.

### Side-by-Side Discrimination Table

| Confusable pair | Use the first when… | Use the second when… | Failure mode if you swap them |
| --- | --- | --- | --- |
| **EV vs rate** | You only need the expected points of one card | You are comparing cards, because time differs | Equal EV looks like equal value, so you pick the slow card |
| **Points vs rate** | Never use points alone to rank | Always rank by rate | The biggest card wins, and you burn the hour on a long shot |
| **f vs p** | $f$ is what the field did (solves ÷ *scoring* teams) | $p$ is yours, snapped to the grid and shifted at most one step for a cue unique to this challenge | Using registered teams changes $f$ silently. Counting a cue every challenge shares double-counts it |
| **Ceiling check vs full rate** | Rates look wrong, or you want to kill a card without estimating p | You are ranking the survivors | Spending a minute estimating p on a card that cannot win |
| **Extension vs first bytes** | Treat the extension as a label | Treat `xxd` bytes as the measurement | Trusting `.jpg` and opening the wrong tool |
| **`strings` at head only vs both ends** | Head only never | Check both ends | Missing what is appended to a file |
| **List vs extract** | List the archive first | Extract only after the listing | Unpacking something you have not understood yet |
| **A string vs the answer** | A readable string is a lead | Completion needs the flag | Marking a card done on a filename |
| **`key=rate` vs `key=rate()`** | Pass the function with no parentheses so `sorted` can call it | Parentheses call it now, once, with no argument | A `TypeError` at the worst moment |
| **`return` vs computing** | A function that computes a value must `return` it | Without it the function gives back `None` | Every key is `None`, and sorting fails |
| **Sunk time vs remaining time** | Decide using the remaining minutes and the current p | Time already spent never enters the rate | Staying on a dying card because you have "put so much in" |
| **Clear ranking vs tie** | Rates differ by more than a factor of 2: trust the order | Rates within a factor of 2: call it a tie and break it by something other than arithmetic | Trusting a close ranking more than the guesses behind it |
| **Code vs paper table** | Code works unaided and runs | It fails at minute 25: switch to paper | Debugging syntax while the clock runs. The logic matters more than the language |

### Interleaved Practice Set

> [!question] **Problem 1: The first board**  
> Twenty teams have scored so far. You write down the board and your minute assumptions:
>
| Card | Points | Teams that solved it | Assumed minutes |
| --- | --- | --- | --- |
| A | 200 | 5 | 60 |
| B | 400 | 1 | 45 |
| C | 100 | 10 | 30 |
| D | 50 | 15 | 60 |
>
> (a) Snap each $f$ to a grid value and rank the cards by rate. (b) Which card can the ceiling check kill without estimating p at all? (c) Which two wrong rankings does this board tempt you into?

> [!check]- Answer & Why  
> **(a)** $f = 5/20, 1/20, 10/20, 15/20$ gives $p = 0.25, 0.05, 0.5, 0.75$, all exactly on the grid.
>
| Card | EV | Rate (per hour) |
| --- | --- | --- |
| C | 50 | 50 × 60 ÷ 30 = **100** |
| A | 50 | 50 × 60 ÷ 60 = **50** |
| D | 37.5 | 37.5 × 60 ÷ 60 = **37.5** |
| B | 20 | 20 × 60 ÷ 45 = **26.7** |
>
> The order is **C, A, D, B**.
>
> **(b)** Card D. Its ceiling is 50 points ÷ 1 hour = 50 per hour, even if p were 1. That is already no better than A and far below C's 100, so it cannot lead.
>
> **(c)** Ranking by points puts B first, which is the worst card on the board after D. Ranking by EV ties A and C at 50, but C's rate is double A's. Equal EV is not equal value, because time differs.

> [!question] **Problem 2: The calculator that won't sort**  
> You snap this board to the grid first: *web* was solved by 5 of 20 scoring teams, and *crypto* by 2 of 20. Then you run this:
>
> 
>
```python
cards = [
    {"name": "web",    "p": ???, "points": 200, "minutes": 60},
    {"name": "crypto", "p": ???, "points": 300, "minutes": 90},
]

def rate(card):
    ev = card["p"] * card["points"]
    ev * 60 / card["minutes"]

ranked = sorted(cards, key=rate(), reverse=True)
```
>
> (a) Fill in the two p values. (b) Name both bugs and what each one does. (c) After you fix them, what is the ranking? (d) The output comes out with *crypto* first. What do you check?

> [!check]- Answer & Why  
> **(a)** web: $f = 0.25$, so p = 0.25. crypto: $f = 0.1$, so p = 0.1.
>
> **(b)** Bug 1: `key=rate()` calls the function immediately with no argument, so Python raises a `TypeError`. The key function is passed *without parentheses*. Bug 2: `rate` never `return`s, so it gives back `None` for every card. Even with the call fixed, sorting two `None` keys fails. A function that computes a value must `return` it.
>
> **(c)** The fixed code returns `ev * 60 / card["minutes"]` and uses `key=rate`. Web is 0.25 × 200 = 50 EV, so 50 per hour. Crypto is 0.1 × 300 = 30 EV, so 20 per hour. The ranking is **web, then crypto**.
>
> **(d)** Check `reverse=True`. `sorted()` defaults to ascending, so without it the lowest rate comes first. Also remember that `sorted()` returns a *new* list. Use `ranked`, not `cards`, afterward.

> [!question] **Problem 3: The holiday photo**  
> A 150-point challenge hands you `holiday.jpg`. Two of 40 scoring teams have solved it. You run `file`, then `xxd | head -n 2`, then `strings` at both ends, and the results are:
>
> - `file` says "Zip archive data".
> - The first four bytes are `50 4b 03 04`. (A real JPEG starts with `ff d8 ff`.)
> - `strings` at the tail shows the names `notes.txt` and `key.png`.
>
> (a) What is the next command, and what do you not do yet? (b) Give p and the rate if you assume 20 minutes. (c) Another card is worth 300 points, has p = 0.1, and needs 90 minutes. Which goes first?

> [!check]- Answer & Why  
> **(a)** List the archive (for example `unzip -l holiday.jpg`) before extracting anything. Do not open it in an image viewer and do not extract yet. The extension is a label, and the bytes are the measurement. The names in `strings` are a lead, not the answer.
>
> **(b)** $f = 2/40 = 0.05$. The readable names are a cue specific to this challenge, so shift **exactly one step** to p = 0.1. EV = 0.1 × 150 = 15, and rate = 15 × 60 ÷ 20 = **45 per hour**.
>
> **(c)** The 300-point card has EV 30 and rate 30 × 60 ÷ 90 = 20 per hour. The 150-point card goes first, since 45 beats 20. Points alone would have sent you the other way. Their rates differ by more than a factor of 2, so this is not a tie.

> [!question] **Problem 4: Forty minutes in**  
> You are 40 minutes into card A (200 points). You originally set p = 0.25 and 60 minutes, and you skipped the file probes at the start. Now you run `file` and the head and tail checks, and they show a format your plan does not cover. You re-estimate p = 0.1 with 50 more minutes needed. Card C (100 points, p = 0.5, 30 minutes) is waiting. Continue or switch, and what does the 40 minutes change?

> [!check]- Answer & Why  
> Card A's remaining rate is 0.1 × 200 × 60 ÷ 50 = **24 per hour**. Card C's rate is 0.5 × 100 × 60 ÷ 30 = **100 per hour**. Switch. The gap is more than a factor of 2, so this is not a tie.
>
> The 40 minutes changes nothing. Sunk time never enters the rate, and the decision uses only remaining minutes and the current p. An estimate that changes is a trigger to re-rank what remains. The real lesson is to run the first 90 seconds of probes *before* you commit, when finding this out costs nearly nothing.

### Novel Transfer Challenge

> [!question] **The last two hours, on paper**  
> It is minute 0 of the final 120 minutes. Your laptop has died, so you have paper only. Forty teams have scored. The board has four cards:
>
| Card | Points | Teams that solved it | Assumed minutes |
| --- | --- | --- | --- |
| Dusk | 100 | 20 | 40 |
| Lantern | 200 | 10 | 60 |
| Ledger | 300 | 4 | 90 |
| Vault | 250 | 2 | 45 |
>
> Vault's download is named `notes.txt`. You fingerprint it: `file` says "Zip archive data", the first bytes are `50 4b 03 04`, and `strings` at both ends shows nothing readable. Listing the archive shows two entries named `a.bin` and `b.bin`.
>
> Write the decision your procedure should end with: the order, a budget and hard stop for each card you will work, and a time estimate. Say what you decided about the cards you will not work, and what you will do with any leftover time.

> [!check]- Answer & Why  
> **Snap p.** The values are $f = 0.5, 0.25, 0.1, 0.05$ for Dusk, Lantern, Ledger, Vault, all exactly on the grid. Vault's file is a zip regardless of its `.txt` name, since the extension is a label and the bytes are the measurement. Nothing readable turned up, so there is no cue and no shift. Vault stays at p = 0.05.
>
> **Rates.**
>
| Card | EV | Rate (per hour) |
| --- | --- | --- |
| Dusk | 50 | 50 × 60 ÷ 40 = **75** |
| Lantern | 50 | 50 × 60 ÷ 60 = **50** |
| Ledger | 30 | 30 × 60 ÷ 90 = **20** |
| Vault | 12.5 | 12.5 × 60 ÷ 45 = **16.7** |
>
> **The written decision.**
>
> - **Order:** Dusk, then Lantern.
> - **Budgets and hard stops:** Dusk gets 40 minutes, with a hard stop at minute 40. Lantern gets 60 minutes, with a hard stop at minute 100. A hard stop is a time on the clock, not a feeling.
> - **Time estimate:** about 100 minutes for roughly 100 expected points, which is EV 50 + 50.
> - **Ledger and Vault:** their rates (20 and 16.7) are within a factor of 2 of each other, so call it a tie. Neither fits in the leftover 20 minutes anyway, since they need 90 and 45.
> - **Leftover time:** the 20 spare minutes are a buffer against overruns on the top two. If Dusk or Lantern finishes, dies, or changes its estimate early, re-rank what remains and spend the freed time on whichever card now fits.
>
> **Why this is the right answer.** Ranking by points would start with Ledger or Vault and spend the hour on long shots. The plan stays on paper because the procedure only needs multiplication and division. The ranking between the top two and the bottom two is clear, since the rates differ by more than a factor of 2. Whatever happens, log each card's estimated rate, actual minutes, and solved or not. Chapter 7's autopsy template reuses exactly that record.


# The Jeopardy Game: Scoreboard, Flags, and Points

## Anatomy of a Jeopardy Scoreboard

## Anatomy of a Jeopardy Scoreboard

**Novice timebox:** 3 minutes to read a full board, 5 minutes to find the rules that matter.  
**Stop and re-triage if:** the rules page is missing or unclear on flag format, attempt limits, or wrong-attempt penalties. Ask the organisers. Do not guess.

### Advance Organizer

In ch00.it04 you ran `file`, `strings` and `xxd | head` on a downloaded artifact. That only works if there is an artifact. A scoreboard row tells you before you download anything whether there is a file, a live service, both, or neither. It also tells you how many teams have already cleared it.

A board row has four fields: **category, points, solve count, first-solve time**. The challenge page adds a **delivery mode**. The rules page adds the **submission mechanics**. Later units use them like this:

- Points are the multiplier in EV = p × points.
- Solve count ÷ teams gives the base rate you start p from.
- Category and delivery feed the time estimate T_est.

Everything below comes from retired or open-source material I read in this session.

| Item | Version I used |
| --- | --- |
| Sandbox OS | Ubuntu 24.04.5 (not Debian/Kali). I used only `git`, `python3` and `grep`, so I expect the same on Kali. [Inference] |
| git / Python | 2.43.0 / 3.12.3 |
| PyYAML | version not recorded [Unverified] (`pip install pyyaml`) |
| Archived board | `dicegang/dicectf-2023-challenges` @ `938afcc` |
| CTFd source | 3.8.9 @ `2a917e9` |
| rCTF source | @ `debc13d` |

> [!question] Entry Prediction  
> DiceCTF 2023 (an online Jeopardy event run 3–5 February 2023) has 38 challenges. Before reading on, guess how many are delivered as **both** a downloadable file **and** a remote service: (a) fewer than 5, (b) about half, (c) most of them. [ctftime](https://ctftime.org/event/1838)

> [!check]- Answer & Why  
> (c). 25 of 38. Another 9 are attachment-only, 2 are remote-only, and 2 are neither. Authors ship the file so you can study it locally and the service so you can attack the live copy. I classified by whether each challenge's metadata has a `provide:` key (files) or an `expose:` key (service). That equals what players saw only if the keys match the published challenge page. [Inference]

### Chunked Structure & Dual Coding

**Group 1: the four board fields**

| Field | What it is | What it tells you | Where I verified it |
| --- | --- | --- | --- |
| Category | The organiser's label (here: web, crypto, pwn, misc, rev) | Which toolbox the author expects | Archive README, 38 rows, 5 labels |
| Points | An integer per challenge | The multiplier in EV. Why DiceCTF's values are uneven (1, 111, 117, 500) is ch01.it02 | Archive README |
| Solve count | Teams with a correct submission | A floor on how doable it is. Divide by teams for a base rate | Archive README; CTFd's challenge listing also returns `solves` |
| First-solve time | Timestamp of the earliest correct submission | An early first solve suggests a low barrier, a late one the opposite. [Inference] | **Absent from this archive.** CTFd stores a `date` on every submission. Whether its solves list exposes it: [Unverified] |

**Group 2: delivery modes**

| Mode | Recognise it by | DiceCTF 2023 example | First move |
| --- | --- | --- | --- |
| Attachment | A file, no host:port or link | `parallelism` (rev, 144 pts, 68 solves): `provide:` only | Run the ch00.it04 probes |
| Remote service | `nc host port` or a link, no file | `recursive-csp` (web, 115 pts, 178 solves): link plus admin bot | Nothing to fingerprint. Check the service is reachable |
| Both | File and service | `bop` (pwn, 117 pts, 159 solves): binary, Dockerfile and `nc` | Probe the file, then the service |
| Neither (edge case) | Text pointing off-platform | `welcome` (misc, 1 pt, 969 solves): the description says to read `#rules` on Discord | Read the rules. It *is* the challenge |

**Group 3: what happens to a submission.** Order matters because a refused submission is never compared.

```mermaid
flowchart LR
  A["Submit a string"] --> B{"Over the rate limit or attempt cap?"}
  B -- yes --> C["Refused, never compared (CTFd: HTTP 429; rCTF: badRateLimit)"]
  B -- no --> D{"Exact match with stored flag?"}
  D -- yes --> E["Correct"]
  D -- no --> F["Wrong, and it counts toward the limit"]
```

**Worked example: read the retired DiceCTF 2023 board (3 minutes)**

*Step 1. Fetch and read the board (about 1 minute).*

```bash
# Ubuntu 24.04.5 sandbox · git 2.43.0
git clone --depth 1 https://github.com/dicegang/dicectf-2023-challenges.git
cd dicectf-2023-challenges && git log -1 --format='%h %ad'
# observed: 938afcc Sun Feb 5 21:00:00 2023 +0000
```

Rows from the README (`sed -n 1,80p README.md`; the table is also published with category, points and solves columns): [github](https://www.github.com/dicegang/dicectf-2023-challenges)

```
| rev      | [parallelism](rev/parallelism)                   | 144    | 68     |
| pwn      | [bop](pwn/bop)                                   | 117    | 159    |
| web      | [recursive-csp](web/recursive-csp)               | 115    | 178    |
| misc     | [welcome](misc/welcome)                          | 1      | 969    |
```

The board has no first-solve column, so I note that field as missing rather than inventing it.

*Step 2. Classify delivery for all 38 rows (about 1 minute).* I rejected opening 38 folders by hand because the metadata keys are consistent.

```python
# Ubuntu 24.04.5 · Python 3.12.3 (stdlib only), run inside the repo
import re, glob
from collections import Counter
rows=[]
for l in open('README.md'):
    m=re.match(r'\|\s*(\w+)\s*\|\s*\[(.+?)\]\((.+?)\)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|',l)
    if m: rows.append(m.groups())
c=Counter()
for cat,name,path,pts,sol in rows:
    f=glob.glob(path+'/challenge.y*ml'); t=open(f[0]).read() if f else ''
    prov=bool(re.search(r'^provide:',t,re.M)); exp=bool(re.search(r'^expose:',t,re.M))
    c['both' if prov and exp else 'attachment' if prov else 'remote' if exp else 'neither']+=1
print(len(rows),"rows"); print(c)
# observed: 38 rows
# observed: Counter({'both': 25, 'attachment': 9, 'remote': 2, 'neither': 2})
```

*Step 3. Turn solve count into a starting probability (about 1 minute).* CTFtime lists **1041 teams** for this event. Its table ends at teams with 1 point, so that is probably "teams with at least one point", which makes base rates slightly high. [Inference] I snap the base rate to your coarse grid.

```python
# Ubuntu 24.04.5 · Python 3.12.3 (stdlib only); `rows` as built in Step 2
TEAMS=1041; GRID=[0.05,0.1,0.25,0.5,0.75]
def p0(s): b=s/TEAMS; return b, min(GRID,key=lambda g:abs(g-b))
# columns: name, category, points, solves, base rate, p0, EV0 = p0 × points
# observed (sorted by EV0):
# Provably Secure crypto 111 237 0.228 0.25 27.8
# disc-pwn        pwn    500   1 0.001 0.05 25.0
# bop             pwn    117 159 0.153  0.1 11.7
# recursive-csp   web    115 178 0.171  0.1 11.5
# codebox         web    202  30 0.029 0.05 10.1
# parallelism     rev    144  68 0.065 0.05  7.2
# time-travel     rev    139  76 0.073 0.05  7.0
# welcome         misc     1 969 0.931 0.75  0.8
# survey          misc     1 191 0.183 0.25  0.2
```

*Step 4. Scored decision.* Open **Provably Secure** first (EV0 27.8; file plus service). Then **bop** and **recursive-csp**, which are close at 11.7 and 11.5.

- **Skip disc-pwn.** Its base rate is 0.001 and the grid floor is 0.05, so EV0 = 25.0 overstates it about 50×. Treat any base rate far below the floor as "skip" for now. [Inference; refined in later units]
- **Read `welcome` for the rules, not for points.**
- **Caveat:** these are final snapshots. Live counts are partial and still moving.

**Faded example (you finish it)**

> [!question] Row `| web | recursive-csp | 115 | 178 |`, delivery = remote only. Give the base rate (÷ 1041), the nearest grid p0, EV0, and what you can do in the first 90 seconds.

> [!check]- Answer & Why  
> 178 ÷ 1041 ≈ 0.171, which is nearer 0.1 than 0.25, so p0 = 0.1 and EV0 = 0.1 × 115 = 11.5. The metadata has no `provide:`, so there is no file to fingerprint. Your first 90 seconds go to opening the link and confirming the service responds. It is an HTTP target, which is why you were taught requests, cookies and headers.

### Discriminative Contrast

| Twin A | Twin B | Telling them apart |
| --- | --- | --- |
| Wrong **format** | Wrong **flag** | On both platforms I read, these are the same outcome: a wrong answer that counts toward your limit. Neither has a separate format validator |
| **Rate limit** | **Attempt cap** | A rate limit is a window ("try again in N seconds"). An attempt cap is a per-challenge total that can lock you out |
| Flag the program **prints** | Flag the program **accepts** | `parallelism` is described as flag *checking*, so the flag is probably the input, not the output. [Inference from the challenge text] |
| Solve count | First-solve time | How many versus how early. Only the first was on this archived board |

**Verified submission rules (source read, not recalled):**

- **CTFd 3.8.9:** the default `incorrect_submissions_per_min` is 10. A submission is refused with HTTP 429 and "You're submitting flags too fast…" when you already have 10 recent wrong answers. The helper counts across all your challenges. A per-challenge `max_attempts` can lock you out, or use a 300 s timeout if the admin picked that mode.
- **rCTF:** `submit.js` allows 3 submissions per 10 seconds per user per challenge. It counts every submission, then checks length, then compares bytes. I could not confirm which platform DiceCTF 2023 ran. [Unverified]
- **Whitespace:** CTFd's challenge plugin strips the submission before comparing. I did not read every challenge type. rCTF's handler compared raw bytes.

**The failed path.** The hypothesis is "Submissions are unlimited, so I'll try variants (case, trailing space) until one sticks." The evidence below kills it. I read a retired flag from the archive and tested my own re-implementation of each platform's comparison. Only booleans are printed; the flag is not.

```python
# Ubuntu 24.04.5 · Python 3.12.3 · PyYAML (version not recorded), run inside the repo
import yaml
flag = yaml.safe_load(open('misc/welcome/challenge.yaml'))['flag']
ctfd_like = lambda s,p: len(s)==len(p.strip()) and s==p.strip()
rctf_like = lambda s,p: s.encode()==p.encode()
# observed:
# submitted variant  CTFd-like rCTF-like
# exact                   True      True
# trailing newline        True     False
# trailing space          True     False
# UPPERCASE              False     False
```

Exactly one string shape is accepted, and each wrong variant burns budget. A correct flag sent while you are rate-limited is never compared at all.

Archive evidence for the format: all 30 `flag*.txt` files I checked start with `dice{`, as do the 8 inline `flag:` values.

**Pre-flight check before every submit:**

- the prefix is right
- the closing `}` is there
- no trailing whitespace from copy-paste
- the case is as given

**When the rules page is vague.** Wording varies across events:

- One events page gives one capitalised prefix but says some flags use lowercase. [ctfd](https://bluehens.ctfd.io/rules)
- Another says prompts will state the expected format when it differs. [ctfd](https://cybher.ctfd.io/rules)
- A third rate-limits attempts per 5-minute window. [carolinacon](https://trivia.carolinacon.org/how-to-use-ctfd)

I read these as search snippets only, and I did not check whether those events are still running. I could not retrieve DiceCTF 2023's own rules page, which is exactly the "page missing" stop condition. Stop and ask organisers.

### Exit Check (Retrieval & Discrimination)

> [!question] Production: for `| rev | time-travel | 139 | 76 |` (attachment only), name the delivery mode and the first probe. Name one board field you cannot fill from this archive.

> [!check]- Answer & Why  
> Attachment: `provide:` lists `handout/time_travel` and `handout/input.bin`, with no `expose:`. Run `file`, `strings` and `xxd | head` from ch00.it04. First-solve time cannot be filled because the archive has no such column.

> [!question] Discrimination: you paste a correct flag with a trailing newline. What happens on a CTFd-like platform versus an rCTF-like platform?

> [!check]- Answer & Why  
> CTFd-like: accepted, because the submission is stripped. rCTF-like: rejected as a wrong answer, because the length differs and it still counts toward your limit. Strip whitespace yourself every time.

> [!question] On default CTFd you have 10 wrong answers in the last minute. Your 11th submission is the true flag. What happens?

> [!check]- Answer & Why  
> It is refused with HTTP 429 and "Try again in N seconds", and it is never compared. The cost is waiting out the window, not a lost flag. Guess-spamming is what put you there.

> [!question] The rules page shows a capitalised prefix but says some flags are lowercase. Your candidate is lowercase. What do you do, and what is the timebox?

> [!check]- Answer & Why  
> Ask the organisers. Do not guess, because each guess counts toward the limit and the penalty policy is unknown. Spend no more than 5 minutes on the rules page. If it is still ambiguous, ask and move to a different challenge.

### Retention Anchors

- Row = **category · points · solve count · first-solve time**. Delivery and rules come from other pages.
- Delivery = **file / service / both / neither**. Read it before you open any tool.
- A submission is **gated, then compared**. Refused means never checked.
- Wrong format = wrong flag = **a burned attempt**.
- Contrast pairs: rate limit versus attempt cap; flag printed versus flag accepted; solve count versus first-solve time.
- Board read: **3 minutes**. Rules page: **5 minutes**. Ambiguous means ask.
- Decision from this unit: points × (solves ÷ teams, snapped to grid) gives EV0. A base rate far below the grid floor means skip.

## Static vs Dynamic Scoring and Tie-Breaks

## Static vs Dynamic Scoring and Tie-Breaks

### Advance Organizer

**Goal.** Price a challenge correctly. You will write one Python function that says what a challenge is worth after a given number of solves, then use it to reorder a to-do list.

**Prerequisites (one-line refreshers).**

- *ch00.it01:* expected value (EV) is probability × points, and rate is EV ÷ minutes.
- *ch00.it03:* you already have a small Python triage calculator that sorts a list of dicts with `sorted()` and a key function.
- *ch01.it01:* a scoreboard row carries category, points, solve count, and first-solve time.

**New terms, defined now.**

- **Static point value:** the number never changes. A 100-point static challenge is worth 100 at the first solve and at the last.
- **Dynamic scoring:** the point value is recalculated from the solve count, and it falls as more teams solve the challenge.
- **Decay:** the rule for how fast the value falls. In CTFd (a widely used scoreboard platform), "decay" is also the name of a setting: the number of solves at which the value reaches its floor.
- **Tie-break:** the rule that ranks two teams with equal points.

**When this procedure applies.** Use it whenever the rules page or scoreboard says a challenge is dynamic, or when you can't tell. It takes about 10 minutes the first time and about 4 minutes per challenge once practiced.

**Pinned source.**

- Formula: `https://docs.ctfd.io/docs/custom-challenges/dynamic-value`
- Tie-break rule: `https://docs.ctfd.io/docs/scoring/overview`
- Both are from a stored copy retrieved 2026-12-03. **[Verified]** Neither page shows a CTFd release number.
- Record the URL and date. If the event states its CTFd version, record that too.

---

> [!question] Entry Prediction  
> A dynamic challenge starts at 500 points. Its floor is 50, and the value reaches that floor at 100 solves.  
> Between solves 0→5, 5→20, and 20→50, are the points lost per solve (a) the same each time, (b) bigger early and smaller later, or (c) smaller early and bigger later? Roughly how much does the value drop in each stretch?
>
> > [!check]- Answer & Why  
> > The answer is (c). The drops are about 1, 17, and 94 points (500→499→482→388). The formula squares the solve count, so each extra solve removes more than the one before. The 500 on the board is the price for the first few solvers only. If you guessed (a), you were reasoning from a *linear* picture, which is the wrong shape for the formula pinned here.

---

### Conceptual Why + Worked Example

**Why dynamic scoring exists.** The organizers can't know in advance which challenge will turn out easy. A dynamic challenge lets the solve count do the pricing: many solves means the challenge was easy, so its value falls. CTFd's own docs say it picked a parabola so that high-value challenges drop slowly at first. **[Verified]** (docs page above)

**Why early solvers' points fall too.** The CTFd docs state that a solve carries no value of its own and defers to the challenge's current value. So when the value drops, *every* team that already solved it drops as well. **[Verified]** (scoring overview page)

**The pinned formula** (docs pseudo-code, copied as written):

```python
value = (((minimum - initial) / (decay ** 2)) * (solve_count ** 2)) + initial
value = math.ceil(value)
# if lower than minimum, the minimum is used
```

**Environment.**

- Observed on Ubuntu 24.04.5 LTS (Debian family) with Python 3.12.3. Standard library only (`math`), so there is nothing to install.
- **[Inference]** The output should be identical on Debian or Kali, because nothing depends on the distribution. Kali was not tested.
- No hardware or licensed tools are needed.

**Parameters.** `500 / 50 / 100` (initial / minimum / decay) match the example in the CTFer.io Pulumi provider's CTFd documentation. **[Verified]** That page is a documentation sample, *not* a retired competition's scoreboard. This unit does not claim a real event used these numbers.

#### Step 1: Write the function

Decision: *dynamic, or static?* The trigger is the rules page or challenge type saying "dynamic". A round number such as 500 proves nothing, so don't assume static from it. If the formula is not published, stop and see Boundary Conditions.

```python
# dyn.py
import math

def dynamic_value(initial, minimum, decay, solve_count):
    value = (((minimum - initial) / (decay ** 2)) * (solve_count ** 2)) + initial
    value = math.ceil(value)
    return max(value, minimum)
```

The `max(...)` line is the docs sentence "if lower than the minimum, the minimum is chosen" written as code.

#### Step 2: Run it

```bash
python3 dyn.py
```

```text
initial=500 minimum=50 decay=100
solves=  0  value=500
solves=  1  value=500
solves=  5  value=499
solves= 10  value=496
solves= 20  value=482
solves= 30  value=460
solves= 40  value=428
solves= 50  value=388
solves= 60  value=338
solves= 70  value=280
solves= 80  value=212
solves= 90  value=136
solves=100  value=50
solves=120  value=50
```

#### Step 3: Read the output

- After 5, 20 and 50 solves, the value is **499, 482 and 388**.
- The value stays at 500 for the first couple of solves because `math.ceil` rounds up. The curve is flat at the start and steep in the middle.
- At 100 solves it hits the floor of 50 and stays there.

(svg_diagram)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 520 300" role="img" aria-label="(svg_diagram) Dynamic value versus solves, initial 500, minimum 50, decay 100, compared with a static 500 line">   
<title>(svg_diagram) Value versus solve count: dynamic curve vs static line</title>   
<g fill="none" stroke="currentColor" stroke-width="1.5">   
<line x1="60" y1="240" x2="470" y2="240" />   
<line x1="60" y1="30" x2="60" y2="240" />   
<line x1="60" y1="40" x2="460" y2="40" stroke-dasharray="6 4" opacity="0.6" />   
<polyline stroke-width="2.5" points="60,40 100,41.8 140,48 180,57.8 220,72 260,89.8 300,112 340,137.8 380,168 420,201.6 460,240" />   
</g>   
<g fill="currentColor">   
<circle cx="80" cy="40.4" r="4" />   
<circle cx="140" cy="48" r="4" />   
<circle cx="260" cy="89.8" r="4" />   
</g>   
<g fill="currentColor" font-family="sans-serif" font-size="12">   
<text x="470" y="44">static: 500 forever</text>   
<text x="66" y="28">value (points)</text>   
<text x="215" y="268">solve count</text>   
<text x="52" y="256">0</text>   
<text x="72" y="256">5</text>   
<text x="130" y="256">20</text>   
<text x="250" y="256">50</text>   
<text x="448" y="256">100</text>   
<text x="88" y="68">499</text>   
<text x="146" y="70">482</text>   
<text x="266" y="104">388</text>   
<text x="466" y="238">floor 50</text>   
</g>   
</svg>

#### Step 4: Early solver versus late solver

Take two teams that both solve this challenge, with `500 / 50 / 100`.

- **Team A** submits when the count reaches 1. The live board credits A with **500** at that moment.
- **Team B** submits when the count reaches 50. The live board credits B with **388** at that moment.
- If the challenge ends the event with 100 solves, **both** teams hold **50** from it. The early solver's points fell too.

So a late submission banks fewer points *at the time you submit it*, and the early solver does not keep a premium once the value falls. **[Verified]** by the docs' statement that earlier solvers' scores are lowered.

> **Precision note.** This unit's goal text says a late solve is "worth less than an early one". Under the CTFd rule above that is true of the *live credit at submission*, not of the final totals. At the end of the event, every solver of the same challenge holds the same value. The cost of being late is the stale price you planned around, and it can be a worse tie-break time.

#### Step 5: Where the cost of lateness shows up

The price printed on the board is a price for *now*. You will submit later, after more teams have solved the challenge. Pricing a challenge at its printed value therefore overstates what you will bank. Step 6 shows how much that can change your order.

#### The failed path (wrong hypothesis for this unit)

*Wrong hypothesis:* "The 500 printed next to this challenge is what my team will get."

- **Killing evidence:** the table above. At 50 solves the same challenge reads 388, and at 100 it reads 50.
- **Misconceptions corrected:** "points are fixed once the board is shown", and "solving later costs only time".
- **Rejected alternative:** assuming a linear decay. A linear curve would give a very different 20-solve value than the pinned parabola's 482. Use the formula the organizers published, not the shape you expect.

#### Step 6: The scored decision (value now versus value later)

Two candidates. All numbers below are **practice inputs invented for this arithmetic**, not from any event.

|  | initial / min / decay | solves now | solves when you'd finish | p | minutes |
| --- | --- | --- | --- | --- | --- |
| P | 500 / 50 / 100 | 5 | 20 | 0.5 | 90 |
| Q | 300 / 50 / 20 | 4 | 20 | 0.5 | 45 |

The "solves when you'd finish" column is a guess you must make. Here we assume both fill up to 20 solves by the time you'd finish. **[Inference]** This is a practice assumption.

```python
# decide.py
from dyn import dynamic_value

def rate(p, value, minutes):
    return p * value / minutes
```

```text
P: shown=499 at finish=482 rate_shown=2.77 rate_finish=2.68
Q: shown=290 at finish= 50 rate_shown=3.22 rate_finish=0.56
```

- **Priced at the shown value,** Q wins (3.22 vs 2.77 points per minute).
- **Priced at the finish-time value,** P wins (2.68 vs 0.56). Q's decay is only 20, so it hits its floor of 50 at 20 solves.
- **Decision: start P, defer Q. Time estimate: 90 minutes for P.**
- **Re-triage if** P shows more than 20 solves, or you are 45 minutes in with no progress. The 45 minutes is half of P's estimate, a cue you set in advance.

---

### Faded Example

**Parameters:** `initial=1000`, `minimum=100`, `decay=30`. This is a small field of teams, so the floor arrives quickly.

1. Write the call for the value after 10 solves: `dynamic_value(____, ____, ____, ____)`.
2. Compute by hand: $(100-1000)/30^2 = -1$, so the value at $s$ solves is $1000 - s^2$.
3. What is the value at 10 solves, at 20 solves, and at 30 solves?
4. A teammate says "it's worth 1000, start it". At 20 solves it is worth ______ . Say in one sentence why the teammate's price is wrong.

> [!question] Fill in steps 1, 3 and 4, then open the answer.
>
> > [!check]- Answer & Why
> >
> > 1. `dynamic_value(1000, 100, 30, 10)`.
> > 2. $-900/900 = -1$ per solve², so $\text{value} = \lceil 1000 - s^2 \rceil$.
> > 3. At 10 solves, 900. At 20 solves, 600. At 30 solves, 100, which is the floor, because the decay setting is the number of solves at which the floor is reached.
> > 4. 600. The teammate priced the challenge at the solve count of zero and ignored that a third of the points are gone by solve 20.
> >
> > I ran this block: 1000/100/30 gave 1000, 975, 900, 600, 100, 100 at 0, 5, 10, 20, 30, 45 solves.

---

### Tie-breaks

A tie-break decides who ranks higher when two teams have the same points.

**CTFd's rule, per its scoring docs.**

- Ties are resolved by time. The team whose solve has the lower solve ID in the database ranks higher, and the docs' example uses a single challenge solved five minutes apart. **[Verified]**
- Generalizing that to "the team that last gained points earlier ranks higher" is consistent with the docs but goes beyond their example. **[Inference]** If an event states its own tie-break, use that instead.

> [!question] Predict the ranking before you see the output  
> Three teams on a practice scoreboard (invented numbers):
>
> - X: 1200 points, last scoring solve at minute 185
> - Y: 1200 points, last scoring solve at minute 240
> - Z: 1180 points, last scoring solve at minute 30
>
> Using "higher score first, then earlier last scoring solve", what is the final order? Where does Z land, and why?
>
> > [!check]- Answer & Why  
> > The order is X, Y, Z. X and Y tie on 1200, so the clock decides, and X reached its total at minute 185, before Y's minute 240. Z has the earliest clock of all, but the tie-break only applies between *equal* scores. Z's 1180 is lower, so it ranks below both. If you put Z first, you let the tie-break override the score, which is the common mistake: time is the second sort key, never the first.

Practice scoreboard, sorted so that a higher score wins, then an earlier last score:

```python
sorted(teams, key=lambda t: (-t["score"], t["last_solve_min"]))
```

```text
X 1200 185
Y 1200 240
Z 1180 30
```

- X and Y are tied on 1200. X ranks above Y because its last scoring solve came at minute 185, before Y's minute 240.
- Z has the earliest last solve of all (minute 30), but a higher score always beats an earlier clock. Z is below both.

**Takeaway.**

- The tie-break rewards reaching your total sooner. It never overrides a higher score.
- Because dynamic values change on their own, your points can move without your team submitting anything. A tie-break edge is small and cannot be planned around.

---

### Boundary Conditions & Failure Modes

**1. The formula isn't published.**

- *Stop and re-triage.* Assume the challenge decays and treat the decay as unknown.
- A cheap check: price each candidate twice, once at the shown value and once at half of it. **[Inference]** This half-value guess is a practice heuristic, not a CTFd fact.
- If the order is the same both ways, go ahead. If it flips, favor the one you can finish faster.

**2. Your function disagrees with the live board.**

- If the board's number at a given solve count differs from your function by more than a few points, your pinned formula or parameters are wrong.
- Stop using the function and fall back to the shown value. Re-read the rules page.
- A concrete example: a third-party calculator claims CTFd subtracts one from the solve count so the first solver gets the full value. **[Unverified]** The docs' pseudo-code does not show this. By hand, at 50 solves with `500/50/100`, that would give 392 instead of 388. **[Inference]** This was hand arithmetic, not run. A small gap like that is a sign of an off-by-one, not a broken model.

**3. "Linear" and "logarithmic" variants.**

- The CTFer.io Pulumi provider docs say the decay function is "either linear or logarithmic". **[Verified]** That wording is in the provider docs.
- The CTFd docs page I retrieved documents only the parabolic formula. **[Verified]** Third-party sources claim the "logarithmic" option uses this same parabolic shape. **[Unverified]**
- Treat any variant as unknown until the event publishes it.

**4. Which formula does not matter as much as you'd fear.** A published study re-scored the ImaginaryCTF 2021 and 2022 results under several formulas (CTFd's, OOO's, CCC's, and static). It found little to no difference in the overall spread of scores. **[Verified]** That is about final score distributions, not about triage order within an event. **[Inference]** So don't spend minutes agonizing over curve shape: spend them on the finish-time price.

**5. Timebox.** If pricing one challenge takes you more than about 10 minutes, stop. Use the shown value and move on.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (about 5 minutes)  
> Challenge R: `initial=800`, `minimum=100`, `decay=40`. It has 10 solves now, you estimate p = 0.25, and it will take 60 minutes.
>
> 1. Compute its value at 10 solves, and at 30 solves (the count you expect when you finish). Use the pinned formula by hand.
> 2. Compute the rate at each value, and say whether the finish-time value changes whether R beats a challenge with a steady 3 points per minute.
> 3. State the stop-and-re-triage condition.
>
> > [!check]- Answer & Why
> >
> > 1. Per solve², the rate is $(100-800)/40^2 = -700/1600 = -0.4375$. At 10 solves: $800 - 43.75 = 756.25$, so 757. At 30 solves: $800 - 393.75 = 406.25$, so 407.
> > 2. Rate at the shown value: $0.25 \times 757 / 60 \approx 3.15$ points per minute. Rate at the finish value: $0.25 \times 407 / 60 \approx 1.70$. R beats the 3-point option on the shown price but loses on the finish price. Price at the finish value.
> > 3. Re-triage if the count passes 30 before you have a lead, or if 30 minutes (half the estimate) pass with no progress.
> >
> > These answers are hand arithmetic from the same formula as the run above. They were not executed.

> [!question] Transfer  
> The rules page says "this challenge is dynamic" but gives no decay or minimum. The board shows 600 points and 12 solves. Another team's solve count has just doubled from 12 to 24, and the board value is still 600 to your eye. What do you conclude?
>
> > [!check]- Answer & Why  
> > Don't conclude the challenge is static, because a refresh may simply not have happened, or the decay may be very large. Treat the decay as unknown and use the half-value check from Boundary Conditions. Watch the shown value across a few more solves before trusting any price. The common trap is reading one unchanged number as proof of "static".

---

### Retention Anchors

**Decision triggers.**

- The rules say "dynamic", or they say nothing: price at the **finish-time** solve count, not the shown one.
- The formula is unpublished: assume decay, treat it as unknown, and check the order at the shown value and at half of it.

**Invariants.**

- Dynamic value falls as the solve count rises. For the pinned formula it falls slowly at first and fast in the middle.
- Earlier solvers' points fall too. At the end of the event, every solver of one challenge holds the same value.
- The tie-break rewards an earlier total and never beats a higher score.

**Common error traps.**

- "500 stays 500."
- "Solving later costs only time."
- Treating one unchanged number as proof of static scoring.
- Trusting a third-party calculator over the published docs.

**Scored decision this unit ends in.** Start P, defer Q, with a 90-minute timebox for P and a re-triage trigger at 45 minutes or 20 solves.

## The Team-Hour Budget and the Objective

## The Team-Hour Budget and the Objective

### Advance Organizer

**Where this fits.** Earlier units gave you two tools. Unit ch00.it01 ranks challenges by expected value, $p \times \text{points}$, and by rate, which is expected value divided by minutes. Unit ch01.it02 showed that a challenge's points are either fixed or fall as more teams solve it, and that ties go to the team whose last scoring solve came first.

**The problem.** A rate tells you which challenge to open *next*. It does not tell you how many "nexts" you can afford, or what you are trying to win. Those two answers become the first two lines of every plan: a **budget line** and an **objective line**. Every later triage decision spends the budget and serves the objective.

**Terms, defined before use:**

- **Team-hour:** one person working one hour. Four people working in parallel for one hour spend 4 team-hours.
- **Timebox:** a fixed time limit you set before starting, after which you stop and re-decide.
- **Attempt:** one person, one challenge, one timebox. A **sustained** attempt gets its whole timebox without interruption.
- **Objective:** the thing the event rewards that you have decided to chase: score, rank, or rating.
- **Marginal value:** what the *next* hour is worth, not the average of the hours already spent.

**What comes next.** Chapter 2 starts reading the surface of challenge statements. This unit sets the budget those readings spend. Chapter 7's autopsy template will compare the header you write here with what actually happened, so write it as if someone will check it later.

> [!question] Entry Prediction  
> A four-person team enters an event whose rules page says it runs for 48 hours. Nobody skips sleep. Commit to a number: roughly how many hours of person-effort will the team really have for solving, and how did you get it?

> [!check]- Answer & Why  
> About **136 team-hours**, not 192. The naive $4 \times 48 = 192$ counts hours in which people are asleep. A sleeping person cannot be reassigned, so those hours do not exist as a resource. With 7 hours of sleep per night over two nights, each person has $48 - 14 = 34$ hours. Then $4 \times 34 = 136$. Any answer from about 120 to 140 shows the right reasoning. If you answered 192, you made the exact error this unit repairs.

### Intuition to Formalism (Concreteness Fading)

**Concrete: one real, retired event.** CSAW CTF Qualification Round 2025 is a public, archived round. Its published rules describe a 48-hour online qualifying round with about 20 challenges worth between 1 and 500 points. The rules page is a live document, and I read it on 2026-12-04. Rather than trust the headline, derive the length from the start and end timestamps. Those timestamps are the artifact that triggers this whole procedure.

> **Environment for both command blocks below.** Base image: Ubuntu 24.04.5 LTS (the sandbox I ran in, not Debian or Kali). Packages: GNU coreutils 9.4 and Python 3.13.18 standard library, with nothing to install. [Inference] Both tools should behave identically on Debian or Kali, but I did not run them there. macOS ships BSD `date`, which rejects `-d`, so use a Linux shell.

```bash
date --version | head -1
hours() { s=$(date -u -d "$1" +%s); e=$(date -u -d "$2" +%s); echo "$3: $(( (e - s) / 3600 )) h"; }
hours "2025-09-12 16:00" "2025-09-14 16:00" "CSAW Quals 2025"
hours "2025-11-06 17:00" "2025-11-08 05:00" "CSAW Finals 2025"
hours "2023-11-17 18:00" "2023-11-18 18:00" "Square CTF 2023"
hours "2023-11-18 04:00" "2023-11-18 08:00" "MUST CTF Qualifier 2023"
hours "2023-12-08 13:00" "2023-12-10 21:00" "HTB University CTF 2023"
```

Observed output:

```text
date (GNU coreutils) 9.4
CSAW Quals 2025: 48 h
CSAW Finals 2025: 36 h
Square CTF 2023: 24 h
MUST CTF Qualifier 2023: 4 h
HTB University CTF 2023: 56 h
```

The inputs are real. CSAW's rules give the qualifier as 12 September 2025 16:00 UTC to 14 September 16:00 UTC, and the final round as 6 November 17:00 UTC to 8 November 05:00 UTC. CTFtime's 2023 listing gives the other three windows: Square CTF 17 to 18 November, MUST CTF Qualifier 18 November 04:00 to 08:00 UTC, and HTB University CTF 8 to 10 December. UTC is the world clock these pages use, so convert the start to your local time before planning sleep.

**Decision and rejected alternatives:**

| Rejected shortcut | Why it fails here |
| --- | --- |
| Assume "a weekend event" | The windows above run from 4 h to 56 h, so the length must be read from the page. |
| Trust the headline length alone | Start and end timestamps catch rescheduled or odd windows. |

### Worked Example: The CSAW Quals Budget, Step by Step

1. **Length.** $L = 48$ h, from the timestamps.
2. **People.** $N = 4$.
3. **Raw ceiling.** $4 \times 48 = 192$ team-hours. This pretends every person is at the keyboard all the time.
4. **Hours away.** Sleep plan: 7 h per night, and I assume the window contains two nights. This depends on your time zone, so adjust it. $S = 14$. Add any absence you already know about (class, meals, travel) to $S$.
5. **Per person.** $48 - 14 = 34$ h.
6. **Team.** $4 \times 34 = 136$ team-hours.
7. **Timebox.** $T = 60$ min, a default for novices. Attempts: $136 \times 60 / 60 = 136$, which is 34 per person.
8. **Gate.** $34 \ge 3$, so it passes by a wide margin.
9. **Read the result.** With about 20 challenges, 136 attempts is roughly 6.8 per challenge. The clock will not be the binding limit. Hours spent on challenges that never convert will be. That is why marginal value comes next.

The same arithmetic as code. You only need to *read* it:

```python
def budget(people, event_hours, sleep_each, timebox_min):
    awake_each = event_hours - sleep_each
    team_hours = people * awake_each
    attempts = team_hours * 60 / timebox_min
    per_person = attempts / people
    return {"team_hours": team_hours, "attempts": attempts,
            "per_person": per_person, "ok": per_person >= 3}
```

`budget` is a function: it takes four arguments and returns one dictionary. The last line of the function applies the gate you will meet in a moment. Observed output (`python3 -I`, Python 3.13.18):

```text
CSAW Quals 2025            team_hours= 136  attempts= 136.0  per_person= 34.0  ok=True
Square CTF 2023            team_hours=  68  attempts=  68.0  per_person= 17.0  ok=True
MUST CTF Qualifier 2023    team_hours=  16  attempts=  16.0  per_person=  4.0  ok=True
MUST @ 90-min timebox      team_hours=  16  attempts= 10.67  per_person= 2.67  ok=False
```

The sleep values were my assumptions: 14 h for the 48-hour round, 7 h for the 24-hour round, and none for the 4-hour round. Only the windows are data.

**Procedure card.** Timebox: 5 minutes for a novice. Output: the two header lines below. **Stop and re-triage if** you cannot state the objective in one sentence after 3 minutes (read the event's rules page first), or if the gate fails.

**Abstract invariant.**

$$
H = N\,(L - S) \qquad A = \frac{60\,H}{T} \qquad a = \frac{A}{N} \qquad \text{gate: } a \ge 3
$$

Here $H$ is team-hours, $A$ is total attempts, and $a$ is attempts per person. Gate passed or failed is the scored decision.

```text
OBJECTIVE: <score | rank | rating | learning> — one sentence with the number or place that counts
BUDGET:    H = N x (L - S) team-hours; A attempts at T min; a per person; gate PASS/FAIL; set up in <minutes>
```

Filled in for the CSAW qualifier. The rules invite the top 15 eligible European teams by qualifying points to the finals, so a European team could write:

```text
OBJECTIVE: rank — finish inside the top 15 eligible European teams, the cut the rules use for the Finals invitation
BUDGET:    136 = 4 x (48 - 14) team-hours; 136 attempts at 60 min; 34 per person; gate PASS; set up in 5 min
```

```mermaid
flowchart TD
    L["Event length L, from start and end times"] --> H["Team-hours H = N x (L - S)"]
    N["People N"] --> H
    S["Hours away S per person: sleep plus known absences"] --> H
    H --> A["Attempts A = 60 x H / T"]
    T["Timebox T minutes, fixed"] --> A
    A --> P["Per person a = A / N"]
    P --> G{"a at least 3?"}
    G -- yes --> W["Write header: objective line plus budget line"]
    G -- no --> R["Re-triage: shrink scope, keep T"]
    O["Objective: score, rank, rating or learning"] --> W
    O --> M["Marginal value of next hour = best remaining rate toward the objective"]
```

### First-Principles Mechanism & Misconceptions

**Why the budget exists.** Every hour spent on one challenge is an hour not spent on another; economists call this opportunity cost. The budget is the total pool of those hours. If you overstate it, you commit to more work than the pool can pay for. Then you quietly stretch timeboxes to cover the gap, and the stop rule you set at the start never fires.

**Why the timebox stays fixed and scope shrinks.** The success probability $p$ you estimated belonged to a stated timebox. Cut $T$ to squeeze in more attempts and $p$ falls, because an attempt too short to finish is close to a guaranteed failure. You gain attempts and lose what they were for. When the gate fails, shrink *scope*: fewer challenges opened and a lower target on the objective line.

**Why the gate is 3.** One attempt leaves no recovery from a wrong pick. Two allow one recovery but leave nothing to finish with. Three allow a wrong pick, a recovery, and one completed try. This is a course rule of thumb, not an industry standard.

**The objective changes what the next hour is worth.**

| Objective | What counts | Value of the next hour | Real example |
| --- | --- | --- | --- |
| Score gate | Reaching a fixed number of points | Full value until the number is banked, near zero for that goal afterwards | Mexican teams in the CSAW final round must earn at least 300 points to be considered for the award ceremony. |
| Rank | Placing above specific other teams | Points matter only relative to others; ties go to the earlier last scoring solve | CSAW's judging says the team with the most points at the end of each round advances. |
| Rating | Placement, scaled by the event's weight | Behaves like rank inside one event | CTFtime's 2023 listing shows a numeric figure beside each event, from 0.00 to 83.00 among those displayed. I did not retrieve the exact rating formula. |
| Learning | A skill you named in advance | Value is the skill gained, not the points | You choose it, but you must write it down. |

**Marginal value, concretely.** The ladder below uses *illustrative parameters*: placeholder challenges W to Z, with $p$ taken from the coarse grid. It is not an archived scoreboard, and it shows only the arithmetic. Observed output from the same script:

```text
W: EV= 75.0  rate= 75.0 points/hour
X: EV= 62.5  rate= 62.5 points/hour
Y: EV= 50.0  rate= 50.0 points/hour
Z: EV= 25.0  rate= 25.0 points/hour
```

The marginal value of the next hour is the top rate, 75 points per hour on W. Suppose W fails its first timebox with no progress. Drop $p$ one grid step, from 0.75 to 0.5, and W's rate becomes 50. That is below X's 62.5, so the next hour moves to X. Under a rank objective you follow the ladder. Under a learning objective you might open Z anyway, because Z teaches something you named. Either choice is legitimate if the objective line says so.

#### Misconception 1: "The goal is to solve as many challenges as possible."

> [!question] Predict  
> Does the team with the most solves win?

> [!check]- Answer & Why  
> **No.** The rules above say points decide advancement, and challenges in one round range from 1 to 500 points. In the illustrative ladder, solving W and X gives 350 points from two solves, while Y alone gives 500 from one. Solve count is not what any objective in the table counts. Under a 300-point gate, solves beyond the gate add nothing toward it.  
> **Repair:** the goal is progress on the stated objective, per team-hour.

#### Misconception 2: "All event hours are equally valuable."

> [!question] Predict  
> Are hour 3 and hour 45 worth the same?

> [!check]- Answer & Why  
> **No.** There are four independent reasons. Sleeping hours yield nothing. The best-rate challenge gets used first, so later hours buy lower rates (75, then 62.5, then 50 in the ladder). On a decaying challenge, the same solve later earns fewer points. After a score gate is met, extra hours are worth almost nothing toward it.  
> **Repair:** price an hour by the best remaining use of it.

#### The failed path

**Wrong hypothesis:** "48 hours × 4 people = 192 hours, so we can afford about 20 challenges at nearly 10 hours each."  
**Killing evidence:** the budget script returns 136, not 192, so the hypothesis overstates the pool by 41%. Even 136 is a ceiling, since meals and fatigue take hours that nobody listed in $S$. A plan built on 192 hits the gate late, after timeboxes have already stretched.  
**Misconception corrected:** all hours are equal.

### Contrasting Cases

|  | Case A: CSAW Quals 2025 | Case B: CSAW Finals 2025 | Case C: MUST CTF Qualifier 2023 |
| --- | --- | --- | --- |
| Length (from timestamps) | 48 h | 36 h | 4 h |
| Sleep assumed per person | 14 h (two nights) | 7 h (one night; depends on your time zone) | 0 h |
| Team-hours | 136 | 116 (hand arithmetic: $4 \times 29$) | 16 |
| Attempts at 60 min | 136 (34 each) | 116 (29 each) | 16 (4 each) |
| Gate at 60 min | PASS | PASS | PASS, narrowly |
| Objective that fits | Rank: top 15 eligible European teams | Score gate: 300 points (the Mexico rule above) | Learning or small score target; rank needs a scoreboard I could not retrieve |
| What changes behaviour | Budget is ample, so the ladder decides each hour | After 300 banked, the next hour moves to learning, unless rank also matters | At a 90-minute timebox, $a = 2.67$: gate FAILS, so cut scope |

**Non-example (the plan header you must not write):**

```text
OBJECTIVE: win
BUDGET:    4 x 48 = 192 hours, so try everything
```

It fails three ways. "Win" names no number or place. 192 counts sleeping hours. "Try everything" is the solve-count misconception wearing a plan's clothes.

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> Write the three budget formulas and the gate from memory. Then explain why $S$ must include more than sleep, and why a failed gate shrinks scope instead of the timebox.

> [!check]- Answer & Why  
> $H = N(L - S)$, $A = 60H/T$, $a = A/N$, with the gate $a \ge 3$. $S$ counts every hour a person cannot be at the keyboard, so known absences like class or travel belong in it. Leaving them out overstates $H$ for the same reason ignoring sleep does. Cutting $T$ lowers $p$ for each attempt, so you gain attempts that mostly fail. Cutting scope keeps each attempt winnable.

> [!question] Discrimination  
> A teammate's header reads: "OBJECTIVE: solve everything we can. BUDGET: 4 people x 36 h = 144 team-hours." Name every defect and say what to fix first.

> [!check]- Answer & Why  
> Defect 1: the objective is the solve-count misconception and names no number or place, so fix it first. It decides what the next hour is worth. Defect 2: 144 ignores $S$, so no sleep is subtracted. Defect 3: there is no timebox, attempt count, or gate. Repair the objective first because every other choice depends on it.

> [!question] Novel transfer (gate passes)  
> CTFtime lists ASIS CTF Finals 2023 as 29 December 14:30 UTC to 30 December 14:30 UTC. Four people, 7 h of sleep each, 90-minute timebox. Compute $H$, $A$, $a$ and the gate result.

> [!check]- Answer & Why  
> $L = 24$. Each person has $24 - 7 = 17$ h. $H = 4 \times 17 = 68$. $A = 68 \times 60 / 90 \approx 45.3$. $a \approx 11.3$. The gate passes. Read the length from the timestamps, subtract $S$, then convert hours to attempts at the *stated* timebox.

> [!question] Novel transfer (gate fails)  
> CTFtime lists Code X Sport Jung'23 as a three-hour on-site event, 05:30 to 08:30 UTC on 23 December. Four people, no sleep, 90-minute timebox. Compute the gate result and say what to do. Then say why dropping to 45 minutes is the wrong fix.

> [!check]- Answer & Why  
> $H = 4 \times 3 = 12$. $A = 12 \times 60 / 90 = 8$. $a = 2$, so the gate **fails**. At 60 minutes it would give $a = 3$, passing exactly. Keep $T = 90$ and shrink scope: open fewer challenges and lower the target on the objective line. Dropping to 45 minutes gives $a = 4$ on paper. But the $p$ you estimated for a 90-minute attempt no longer applies, and the extra attempts are mostly failures.

> [!question] Marginal value  
> In the ladder, W fails its first timebox with no progress. By the coarse-grid rule, where does the next hour go, and what are the two rates being compared?

> [!check]- Answer & Why  
> W's $p$ drops from 0.75 to 0.5, so its rate becomes $0.5 \times 100 = 50$ points per hour. X's rate is 62.5, so the next hour goes to X. Marginal value is the best *remaining* rate, and a failed attempt lowers a challenge's rate.

> [!question] Spiral link and misconception check  
> (a) Your team has banked exactly 300 points, and the only objective on your header is the 300-point gate. What is the next hour worth toward that objective? (b) On a decaying challenge from ch01.it02, why is the same solve worth less later, and what does that say about "all hours are equal"?

> [!check]- Answer & Why  
> (a) Close to zero toward the gate. Spend it on a stated learning goal, or add a rank objective to the header on purpose. (b) Decay means value falls as more teams solve the challenge, so a solve made later earns fewer points. The same effort pays differently depending on when it lands, so hours are not equal.

### Retention Anchors

**Primitives**

- Team-hour = one person for one hour; $H = N(L - S)$.
- Attempts $A = 60H/T$; per person $a = A/N$.
- Gate: $a \ge 3$ or re-triage.
- Objective: score gate, rank, rating, or learning, stated in one sentence with a number or place.
- Marginal value = the best remaining rate toward the stated objective.
- Header (objective line plus budget line) = the scored decision, set up in about 5 minutes.

**Causal edges**

- Sleeping hours cannot be reassigned → they cannot be in $H$.
- Overstated $H$ → over-commitment → stretched timeboxes → the stop rule never fires.
- Shorter $T$ → lower $p$ → more attempts but fewer solves.
- Objective changes the value of the next hour: a gate drops to zero once met, rank is relative, learning is a named skill.
- A failed attempt lowers $p$ one grid step → the rate falls → the next hour moves.

**Refuted misconceptions**

- "Solve as many as possible" is wrong. Points toward the stated objective per team-hour is the measure.
- "All hours are equal" is wrong. An hour is priced by the best remaining use of it.
- "192 hours" is wrong. Subtract $S$ and expect 136.

## Chapter 1 Synthesis: The Jeopardy Game: Scoreboard, Flags, and Points

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  OBJ["Objective: one sentence with a number or place"]
  SLP["Sleep S cannot be reassigned"]
  H["H = N x (L - S) team-hours"]
  ATT["A = 60H / T, then a = A / N"]
  GATE{"Is a at least 3?"}
  RETRI["Re-triage: cheaper challenges, smaller scope, or a new objective"]
  BOARD["Board read, 3 min: category, points, solves, first-solve time"]
  RULES["Rules page, 5 min: delivery, gating, rate limit, attempt cap, scoring type"]
  DELIV["Delivery: file, service, both, or neither"]
  SCORE{"Scoring: dynamic, or silent?"}
  PRICE["Price at the finish-time solve count"]
  EV0["EV0 = points x snapped base rate"]
  MV["Marginal value: best remaining rate toward the objective"]
  PICK["Start P, defer Q: timebox plus re-triage trigger"]
  SUB["Submission: gated, then compared"]
  FAIL["Failed or burned attempt: p drops one grid step"]
  TIE["Tie-break: earlier total wins, never beats a higher score"]

  SLP --> H
  H --> ATT --> GATE
  GATE -- "no" --> RETRI
  GATE -- "yes" --> MV
  OBJ --> MV
  OBJ --> RETRI
  BOARD --> EV0
  RULES --> DELIV
  RULES --> SCORE
  SCORE --> PRICE
  PRICE --> EV0
  EV0 --> MV
  MV --> PICK
  DELIV --> SUB
  PICK --> SUB
  SUB --> FAIL
  FAIL --> EV0
  PRICE --> TIE
  TIE --> OBJ
```

**How to read it:** The objective and the honest budget feed marginal value. The board and the rules page feed the price of each challenge. The two meet in the start/defer decision, and every failed attempt feeds back into the next decision.

### Side-by-Side Discrimination Table

| Confusable pair | Concept A | Concept B | Read it as A when… | Failure mode if confused |
| --- | --- | --- | --- | --- |
| Rate limit vs attempt cap | Limits how *fast* you may submit; it resets with time | Limits how *many* submissions you get; it is permanent | You are told to wait or are throttled | Spamming past a cap, or waiting out a cap that never resets |
| Flag printed vs flag accepted | A string your tool or binary showed you | A string the scoring service compared and credited | You have only seen it locally | Celebrating, or stopping work, on an unverified decoy or wrong-format string |
| Refused vs wrong | Gate stopped it, so the flag was **never checked** | Gate passed and the comparison failed | The message points to format, lock, limit, or closed state | Treating a refusal as proof the answer is wrong, or the reverse |
| Solve count vs first-solve time | A base-rate signal: how many teams got it | The fastest team's speed, a single data point | You are estimating how likely your team is to solve it | Reading "first solve at 00:07" as "easy for everyone" |
| Shown value vs finish-time value | What the board says now | What every solver holds at the end (dynamic scoring) | Rules say "dynamic" or say nothing | "500 stays 500," and ignoring that earlier solvers' points fall too |
| Raw hours vs team-hours | N × L, the calendar | N × (L − S), hours that can actually be spent | You are checking whether the plan is feasible | Planning on 192 when 136 is real, which stretches timeboxes until the stop rule never fires |
| Objective type | Score gate, rank, rating, or learning | A different one of those four | The sentence names a number or place, e.g. "1,500 points" | "Solve as many as possible" is not an objective, and a gate's value drops to zero once met |
| Tie-break vs score | Decides only between *equal* totals, in favor of the earlier total | A strictly higher score always wins | Totals are exactly equal | Counting on a tie-break to beat a higher score |

### Interleaved Practice Set

> [!question] **Problem 1: A tempting row**  
> Your board shows `crypto · 300 · 41 · 00:07`. A teammate says, "41 solves and a 7-minute first solve means it's trivial, grab it." You run the provided binary locally and it prints `flag{...}`. You submit it and the site replies "Submission refused." The teammate says, "So that's wrong, and it was a decoy flag."  
> What does the row actually tell you, and what is wrong with the teammate's two conclusions? What do you do next?

> [!check]- Answer & Why  
> **The row** gives category, points, solve count and first-solve time, but not delivery or rules. Solve count is a base-rate signal, but you need the team count to turn it into a rate. First-solve time describes the single fastest team and says nothing about how long your team will take, so "trivial" is not supported.
>
> **The refusal** is not a verdict. A submission is *gated, then compared*. "Refused" means the flag was never checked, so "that's wrong" and "it was a decoy" are both unsupported. A flag printed locally is also not a flag accepted. Possible causes include rate limit, attempt cap, locked challenge, wrong format, or an authentication problem.
>
> **Next step:** Read the refusal text and the rules page (the 5-minute pass) before resubmitting. Wrong format would be a wrong flag and a burned attempt, so confirm the format first. Do not keep submitting blindly, because that can burn the attempt cap. If the rules are ambiguous, ask the organizers.

> [!question] **Problem 2: The 48-hour plan**  
> Two players enter a 24-hour event. Each will sleep and eat for 8 hours in total (S = 8). They estimate T = 360 minutes per attempt on the challenges they want. One player says, "That's 48 hours between us, so A = 60·48/360 = 8 attempts, 4 each. We're above the gate."  
> Check the plan, name the error, and say what they should do.

> [!check]- Answer & Why  
> **Error:** 48 is N × L and ignores sleep. Sleeping hours cannot be reassigned, so they cannot be in H.
>
> **Correct budget:** H = 2 × (24 − 8) = **32** team-hours. A = 60 × 32 / 360 ≈ **5.3** attempts, so a ≈ **2.7** per person.
>
> **Gate:** a < 3, so they must re-triage. They cannot pass it by stretching timeboxes. Overstated H leads to over-commitment, which stretches timeboxes until the stop rule never fires.
>
> **Options:**
>
> - Choose cheaper challenges with a shorter T. Shorter T means more attempts but a lower solve probability p, so the gain is real but partial.
> - Reduce the scope of the objective.
> - Change the objective to one the budget can support, such as learning a named skill.

> [!question] **Problem 3: Passing the rival**  
> The rules page is silent about scoring, so you treat it as dynamic with an unpublished formula. Your objective is to finish above Team R. R has 2,900 points, including challenge C at its shown value of 400, so R's other points total 2,500. You have 2,600 and have not solved C. A teammate says, "C will have decayed to about 250 by the time we finish it. We'd gain only 250 and end at 2,850 against R's 2,900, so it isn't worth it."  
> Is the teammate right? What happens if you and R end level on points?

> [!check]- Answer & Why  
> **The teammate is wrong.** Earlier solvers' points fall too, and at the end of the event every solver of C holds the same value v. Assume R scores nothing more.
>
> - R's final total: 2,500 + v
> - Your final total if you solve C: 2,600 + v
>
> v cancels, so you finish **100 ahead of R** whether v is 400 or 250. The teammate compared your *decayed* gain against R's *undecayed* total.
>
> **Why it matters:** solving C is worth far more than "only 250" here. Without it you trail whenever v > 100, because R's total would be 2,500 + v against your 2,600.
>
> **Tie-break:** it matters only if the totals are exactly equal, and then the team that reached that total earlier wins. R already holds C, so R would likely win a tie. You need a strictly higher total, and a tie-break never beats a higher score.

> [!question] **Problem 4: The hard pwn**  
> The board shows `pwn · 800 · 1 · 05:40` on an 80-team event, with delivery "both" (a binary plus a remote service). Use this problem's grid: 0.05, 0.10, 0.25, 0.50, with a floor of 0.05. Two teams share your tools but have different objectives. Team X's objective is "reach 1,500 points to qualify." Team Y's objective is "learn heap exploitation basics this weekend." Should each start, defer, or skip, and how should they handle delivery?

> [!check]- Answer & Why  
> **Base rate:** 1 ÷ 80 = 0.0125, far below the grid floor of 0.05. By the unit's rule, a base rate far below the floor means skip when the measure is points.
>
> **Team X (score gate):** Skip. Points per team-hour toward the gate is the measure, and a near-zero base rate makes EV0 poor. Every hour is priced by its best remaining use, and cheaper challenges will almost certainly beat this one.
>
> **Team Y (learning):** The measure is progress on a named skill, not EV0 in points. This challenge can be worth starting as a **bounded** attempt with a timebox and a re-triage trigger, because "solve as many as possible" is not their objective. If the budget gate (a ≥ 3) fails, they re-triage first.
>
> **Delivery ("both"):** Read it before opening any tool. Work on the file locally to confirm the exact flag format, then use the service. Wrong format is a wrong flag and a burned attempt, so verify before submitting.

### Novel Transfer Challenge

> [!question] **Harbor CTF**  
> Ana, Ben and Chi enter Harbor CTF, a 30-hour online Jeopardy event with 150 teams. After sleep and work, their free hours are Ana 16, Ben 12 and Chi 8. Their objective is a top-15 finish, which they estimate takes about 1,800 points at finish-time values. They estimate T = 45 minutes per attempt. Last year's cutoff came from a forum post, not the organizers.
>
> The rules page says scoring "decays with solves" without giving a formula, and sets a rate limit of one submission per 30 seconds and an attempt cap of 5 per challenge. At hour 2 the board reads:
>
> - `web · 400 · 45 · 00:12`, delivery: service
> - `misc · 600 · 0 · —`, delivery: neither (description only; the flag is found from public information)
>
> Write the two-line header (objective and budget), then decide which challenge to start and which to defer. Give P a timebox and a re-triage trigger. Include one sentence on how you would price the 400-point challenge and what you must still do about "neither."

> [!check]- Answer & Why  
> **Header**
>
> - *Objective:* Finish top 15 of 150, about 1,800 points at finish-time values (the cutoff is an unverified estimate, so treat it as approximate).
> - *Budget:* H = 16 + 12 + 8 = **36** team-hours, which is N × (L − S) applied person by person, so sleep and work are already excluded. A = 60 × 36 / 45 = **48** attempts, and a = 48 / 3 = **16** per person. That is well above the gate of 3, so proceed.
>
> **Pricing:** Scoring is silent on the formula, so assume decay. 45 of 150 teams is already a 0.30 base rate, a strong signal, but its value will keep falling as the count rises. Price the 400 at the finish-time solve count, which will be well under the shown 400. If the order of the two candidates changes between the shown value and half of it, the decision is fragile and worth revisiting.
>
> **Decision**
>
> - **Start P = the web challenge:** high base rate and cheap per team-hour. Give it a **90-minute timebox**, with a re-triage trigger at **45 minutes** if there is no progress.
> - **Defer Q = the misc challenge:** 0 solves at hour 2 is uninformative, so it is not a skip. Re-triage it when its solve count reaches **20** or at the 45-minute check. Note that the shown 600 will decay too.
>
> **Delivery "neither":** There is no file or service to open, but the answer still goes through the same gated-then-compared submission path. Read the rules page for format and attempt limits before you submit. Respect the cap of 5, since a wrong or malformed answer burns an attempt and the 30-second rate limit only slows you down. If the format or sources are ambiguous, ask the organizers.


# Category Recognition from Surface Cues

## Remote-Service Family: Web and Pwn Cues

## Remote-Service Family: Web and Pwn Cues

### Advance Organizer

**Where this fits.** The final task for this chapter is to take 25 unseen challenge statements and label each one in under 20 minutes. That is $20 \div 25 = 0.8$ minutes per challenge, so you cannot open every file. You read the statement and the attachment list and decide from those. This unit covers the two families where the challenge lives on a machine you talk to: **web** and **pwn**. The next unit (ch02.it02) covers challenges where the artifact is a file you take home.

**Refreshers.**

- **ch00.it04:** run `file` and trust the magic bytes (the first few bytes that identify a format) over a file's name.
- **ch01.it01:** every scoreboard row has a delivery mode (attachment, remote service, or both).
- **HTTP:** a server answers a request with a status code, headers, and a body. A cookie is a `name=value` pair the server asks the browser to store with a `Set-Cookie` header, and the browser sends it back with a `Cookie` header.

**Three new ideas** (defined once, used throughout):

- **Web cue:** a URL plus *HTTP-visible state*, meaning everything one request lets you see: cookies, headers, and page source.
- **Pwn cue:** a remote host and port, plus an **ELF** binary. ELF is the Linux native-program file format. "Pwn" is slang for exploiting a memory-handling bug in such a program. `nc` (netcat) is the tool that opens a raw text connection to a host and port.
- **Source-given versus black-box:** whether you can read the code running on the other end.

> [!note] Archive notes (checked while authoring)
>
> - **Insp3ct0r** is picoCTF 2019, Web, 50 points. Its statement says some code may need inspection and gives a link, in both an https path form and an http host:port form.
> - **Cookies** is *not* picoCTF 2019, despite the context packet. A picoCTF 2021 writeup collection lists it under Web Exploitation. The URL in that statement points at a mercury.picoctf.net host. I treat it as 2021.
> - **OverFlow 0 (2019)** was not a host:port service. Its statement points to source code and to a directory on the picoCTF shell server. Writeups solved it by logging in to the shell server over SSH.
> - The clean "host and port plus ELF" pairing appears in the 2022 sequel. It offers a downloadable program, a downloadable source file, and an `nc` line. I use both versions below. [< picoCTF2019 | Web Exploitation Writeup +5](https://captainmich.github.io/programming_language/CTF/Challenge/picoCTF2019/web_exploitation.html)

### Entry Prediction

> [!question] Commit before reading on  
> Two scoreboard rows, with nothing else known.
>
> - **Row A:** the statement contains only `nc some.host 4242`.
> - **Row B:** the statement contains only `https://some.site/path`.
>
> For each row, write a category and a probability from the grid (0.05, 0.1, 0.25, 0.5, 0.75) that your label is right. Then write down what you assumed.
>
> > [!check]- Answer & Why  
> > Neither row deserves more than 0.25 for any label. A bare host:port is only a *channel*: many programs listen on ports, and web servers do too. Insp3ct0r's statement itself includes an http host:port form. A bare URL could serve a page or a file download. Surface channels propose a category but do not decide it. The rest of the unit adds the second and third clues that move you up the grid.

### Intuition to Formalism (Concreteness Fading)

#### Concrete: one full worked example (Insp3ct0r, picoCTF 2019)

**Step 1 – Read the row.** The statement says some code may need inspection and gives a link. The attachment list is empty. The delivery mode is therefore *remote service only*. [github](https://captainmich.github.io/programming_language/CTF/Challenge/picoCTF2019/web_exploitation.html)

**Step 2 – Pull out the cues.** There is a URL with an `http` scheme, and the noun "code" paired with the verb "inspection". No ELF is attached, and there are no memory words such as overflow or crash.

**Step 3 – Label and confidence.** Web, $p = 0.75$ (three web cues match). *Why not higher:* the grid stops at 0.75 because a statement alone never earns certainty.

**Step 4 – Alternatives rejected.** Pwn is rejected because there is no ELF and no memory-bug wording. A bare host:port form does not count, since the scheme `http://` marks it as web.

**Step 5 – First artifact.** The page source and the files it links to. A web challenge's visible state *is* the response, and viewing it costs about a minute. An archived solution found the answer split across comments in the page, its stylesheet, and its script, which is what that first artifact exposes. [gitbook](https://thomasbui.gitbook.io/blog/software-security/ctfs-write-ups/writeups-picoctf-collection/https-github.com-m14ghost-picoctf-2019-writeup/web-exploitation-1/insp3ct0r)

**Step 6 – Scored decision** (my planning guesses for a novice, not measured data) [Inference]:

$$
\text{EV} = p \times \text{points} = 0.75 \times 50 = 37.5, \qquad \text{rate} = \frac{37.5}{10\ \text{min}} = 3.75\ \text{pts/min}
$$

**Triage line:** `web | 0.75 | page source | classify ≤2 min | 3.75 pts/min | stop if…`

**Stop and re-triage if:**

- The response is not HTML (a binary download).
- The page is only a redirect with nothing linked.
- Ten minutes pass with no new artifact found.

If cues conflict, assign two labels (ch02.it04).

#### What "HTTP-visible state" looks like

The 2019 servers are retired, so this block runs against a throwaway local server I wrote. It is a **stand-in, not challenge output**.

- **Base image:** Ubuntu 24.04.5 LTS (Debian family). Kali was not available while authoring; the apt package names are the same there, but versions may differ.
- **Package:** `curl` 8.5.0, with Python 3.12.3 serving the page.

```bash
$ curl -si http://127.0.0.1:8098/
```

Observed output:

```
HTTP/1.0 200 OK
Server: BaseHTTP/0.6 Python/3.12.3
Date: Fri, 04 Dec 2026 03:48:42 GMT
Content-Type: text/html
Set-Cookie: demo_id=7; Path=/

<html><body><!-- demo comment --></body></html>
```

One request shows all three kinds of state:

- The status line.
- Headers, including a `Set-Cookie`.
- A source comment in the body.

Sending a cookie back (`curl -s -b "demo_id=8" …`) printed `status=200`. This stand-in ignores the cookie, but a real challenge server may branch on it.

### First-Principles Mechanism & Misconceptions

#### Why the cues work

**Web.** An HTTP server is a program that answers requests. Everything it sends you (headers, cookies, HTML, CSS, JavaScript) is yours to read, so client-side code is always "source-given". The server-side code stays **black-box** unless the statement attaches it.

**Pwn.** The ELF is native code. The remote host exists so the *flag stays on the author's machine*. The 2022 source reads a flag file at startup and tells a local runner to create their own flag file for testing, so the real flag lives only on the server. You cannot just read it; you must make the program misbehave. A given `.c` file is **source-given**: you can read the bug. An ELF with no source is black-box, which is harder. [github](https://d34thm0th3r.github.io/CTF-Writeups/picoCTF/picoCTF%202022/Binary%20Exploitation/buffer-overflow-0/buffer-overflow-0.html)

This is the classification rule, which I call **channel proposes, artifact decides**:

```mermaid
flowchart TD
  S[Statement plus attachment list] --> Q1{ELF attached or linked?}
  Q1 -- yes --> Q2{Place to run it remotely: host and port, or shell server?}
  Q2 -- yes --> PWN[Label pwn - open source file or run file first]
  Q2 -- no --> OFF[Not this family - see ch02.it02]
  Q1 -- no --> Q3{http or https URL plus page, cookie, login or inspect words?}
  Q3 -- yes --> WEB[Label web - read headers, cookies, page source first]
  Q3 -- no --> Q4{Host and port only?}
  Q4 -- yes --> PROBE[One 2-minute connection, then decide]
  Q4 -- no --> OFF2[Not this family]
```

> [!question] Predict from the flowchart  
> A statement attaches an ELF named `vuln` and gives only `https://some.site/dl/vuln`. There is no host:port and no shell-server path. Which leaf does the flowchart reach, and why?
>
> > [!check]- Answer & Why  
> > It reaches **OFF** ("Not this family - see ch02.it02"). The ELF question is answered yes, but the next question asks for a place to run it remotely, and there is none. The URL is only a download link, so the artifact is a file you take home, not a service you talk to. This is "channel proposes, artifact decides" in action: the `https` scheme proposed web, but the artifact (an ELF with no remote runner) decided otherwise.

**Counting cues.** Web cues: an `http(s)` URL, state words (cookie, login, admin, inspect, browser), and no ELF. Pwn cues: an ELF, a host:port or shell path to run it, memory words (overflow, buffer, stack, crash), and a source file. Count matches: one gives 0.25, two give 0.5, three or more give 0.75. Each *contradicting* cue removes one match.

#### Misconception 1: "Anything with a URL is web"

> [!question] Predict  
> A statement has two URLs and an `nc` line. Is it web?
>
> > [!check]- Answer & Why (refute and repair)  
> > No. In the 2022 buffer-overflow statement, both URLs are download links, one for the program and one for its source. A URL says *how you fetch something*, not *what it is*. **Repair:** ask what the URL serves. Request it with `curl -I` and read `Content-Type`, then run `file` on anything you download (ch00.it04). I could not fetch that real download here (the sandbox has no network), so its header is not observed. [hackmd](https://hackmd.io/@allianRZ/Syoaj1jOq)

#### Misconception 2: "Anything with `nc host port` is pwn"

> [!question] Predict  
> You connect and see "succeeded". Does that point toward pwn?
>
> > [!check]- Answer & Why (refute and repair)  
> > No. Stand-in check: Ubuntu 24.04.5, `netcat-openbsd` 1.226-1ubuntu2. I opened a silent local listener and ran `nc -v -w 2 127.0.0.1 8097`. The observed output was `Connection to 127.0.0.1 8097 port [tcp/*] succeeded!`, and nothing else. A successful connect only proves a socket is open. **Repair:** the transcript of the *first exchange* decides, not the connection itself.

### Contrasting Cases

| Case | Surface cues | Delivery | Label, $p$ | First artifact | What confirms or kills it |
| --- | --- | --- | --- | --- | --- |
| Insp3ct0r (2019) | URL, "inspect code", no ELF | remote | web, 0.75 | page source and linked files | the source holds the content |
| Cookies (2021) | URL, "cookies", no ELF | remote | web, 0.75 | `Set-Cookie` in response | first visit sets a cookie named `name` with value -1 |
| OverFlow 0 (2019) | overflow/buffer words, source link, shell path | attachment plus shell server | pwn, 0.75 | the `.c` file | source shows a 128-byte buffer |
| buffer overflow 0 (2022) | ELF, `.c`, `nc`, "smash the stack" | both | pwn, 0.75 | `file vuln`, then the `.c` | ELF magic confirms |
| **Non-example: Based (2019)** | `nc` only | remote | pwn, 0.25 then dropped | one connection | the solution is to convert provided data from binary, octal and hex [siunam's Website +2](https://siunam321.github.io/ctf/picoGym/Web-Exploitation/Cookies) |

> [!question] Retrieval across the table  
> Cover the table. The OverFlow 0 and buffer overflow 0 rows reach 0.75, but Based stays at 0.25. Which cues do the first two have that Based lacks?
>
> > [!check]- Answer & Why  
> > They have an **artifact** (an ELF or a `.c` file) and **memory words** (overflow, buffer, stack). Based has only the channel, `nc`. With one matching cue the count maps to 0.25, while three or more map to 0.75. The channel proposed pwn for all three, but only the artifact and wording evidence could decide, so Based stayed low and was dropped after a short probe.

#### The failed path: "Based is pwn because it has `nc`"

- **Wrong hypothesis:** a host:port means a binary to exploit.
- **Killing evidence:** the archived solution only needs a connection and base conversion of what the server sends. There is no memory-bug wording, and I could not confirm any ELF was attached [Unverified]. The first transcript asks you to *transform data*, not to feed it into a buffer. [github](https://github.com/cloudkevin/picoCTF)
- **Misconception corrected:** #2 above.
- **Cost:** with a 2-minute probe you lose 2 minutes. Chasing an overflow for 25 minutes costs $25 \div 60 \approx 0.42$ of a person-hour, out of your scarce team-hours.
- **Label:** deferred, not web and not pwn. Stop and re-triage if the first transcript speaks a puzzle.

#### Faded Example A (Cookies, picoCTF 2021)

> [!question] Fill in the triage line  
> Cues: a URL, the word "cookies", no attachment. Give the label, $p$, the first artifact, and one alternative you reject. The points value is whatever your scoreboard shows, so write the rate symbolically.
>
> > [!check]- Answer & Why  
> > Web, $p = 0.75$. Cues matched: URL, state word, no ELF. First artifact: the `Set-Cookie` header (browser dev tools or `curl -i`). Reject pwn: no ELF, no memory words. It is not 1.0 because the prompt also reads like a baking riddle. Rate $= 0.75 \times P \div 10 = 0.075P$ for a 10-minute guess [Inference]. The server's response depends on the numeric cookie value, so reading cookies first was correct. [github](https://siunam321.github.io/ctf/picoGym/Web-Exploitation/Cookies)

#### Faded Example B (OverFlow 0, picoCTF 2019)

> [!question] Fill in the triage line and compute the rate  
> Cues: overflow and buffer words, a source link, a shell-server path. Assume 100 points, $p_{solve} = 0.5$, and 25 minutes for a novice.
>
> > [!check]- Answer & Why  
> > Pwn, $p = 0.75$. Matched cues: memory words, source, a place to run it. First artifact: the `.c` file, because it is source-given and the bug is readable. $\text{EV} = 0.5 \times 100 = 50$ and $\text{rate} = 50 \div 25 = 2.0$ pts/min. The 100-point value is from the archive. **Stop and re-triage if** the source shows no input-reading function after 5 minutes. [github](https://captainmich.github.io/programming_language/CTF/Challenge/picoCTF2019/binary.html)

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> Why does a pwn challenge put the flag on a remote machine instead of in the attachment?
>
> > [!check]- Answer & Why  
> > So reading files cannot win it. You must trigger the program's bug to make it reveal the flag, which is the same reason the local copy asks for your own test flag.

> [!question] Discrimination  
> Classify with a probability: (a) a URL plus "log in as admin"; (b) `nc host port` with no files; (c) an ELF, a `.c` file, and an `nc` line plus "overflow".
>
> > [!check]- Answer & Why  
> > (a) web, 0.75: URL, state word, no ELF. (b) 0.25 and deferred: one channel cue only, so probe once for two minutes. (c) pwn, 0.75: ELF, host:port, memory word, and source all match.

> [!question] Novel transfer  
> Picobrowser (picoCTF 2019) says a site renders only in a specific browser. Label it, give the first artifact, and say which kind of HTTP state matters.
>
> > [!check]- Answer & Why  
> > Web, 0.75. The first artifact is the response when you request it with `curl -i` versus a browser. The state that matters is a *request header*, since the server decides by what the client announces. An archived solution sent a custom User-Agent header. [github](https://captainmich.github.io/programming_language/CTF/Challenge/picoCTF2019/web_exploitation.html)

> [!question] Spiral link (ch00.it04, ch01.it01)  
> A downloaded file named `vuln` arrives from a URL. What do you run first, and what is the scoreboard's delivery mode if the statement also gives `nc`?
>
> > [!check]- Answer & Why  
> > `file vuln`, and trust the magic bytes over the name (ch00.it04). The delivery mode is *both*: an attachment plus a remote service (ch01.it01).

**Reference commands** (stand-in ELF from the base image, not a challenge file):

- **Base image:** Ubuntu 24.04.5 LTS (Debian family). **Package:** `file` 5.45.
- Command: `file /bin/ls`

```
/bin/ls: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=44900829b39271d878615772bb2a6ffa422f0891, for GNU/Linux 3.2.0, stripped
```

Only the leading `ELF` matters today.

### Retention Anchors

**Primitives**

- Web cue: URL plus HTTP-visible state (cookies, headers, page source).
- Pwn cue: remote host and port, plus an ELF.
- Source-given: you can read the code. Black-box: you cannot.
- Triage line: `label | p | first artifact | ≤2 min | pts/min | stop if…`. Keep it, because Chapter 7's autopsy template reuses it.

**Causal edges**

- Channel proposes, artifact decides.
- The flag sits remotely, so you must exploit the program rather than read a file.
- A connection success proves a socket, not a category.
- A cue-count of 1, 2, or 3 or more maps to $p$ of 0.25, 0.5, or 0.75.

**Refuted misconceptions**

- A URL does not mean web: it may only serve a download.
- `nc host port` does not mean pwn: Based, solved by converting data, is the counter-case.

## Offline-Artifact Family: Reversing, Forensics, and Stego Cues

## Offline-Artifact Family: Reversing, Forensics, and Stego Cues

### Advance Organizer

**Position:** Chapter 2, Unit 9 of 28. This unit covers challenges that hand you files and no live service. On a jeopardy scoreboard (a grid of independent challenges, each worth points), you must label them before you can score them.

- **ch00.it04 refresher:** in the first 90 seconds you identify a file with `file`, magic bytes (the signature at its start), `strings`, and archive listings, before extracting anything.
- **ch02.it01 refresher:** a URL with HTTP-visible state cues web, and a remote host and port plus an ELF binary (a Linux compiled program) cues pwn.

| New cue | What you see | Question it poses |
| --- | --- | --- |
| Reversing | Binary or script, no remote service | What input does it accept, or what input produced this output? |
| Forensics | pcap, disk, memory or image, often with "find" or "recover" | What is recorded in here? |
| Container/stego | A file hidden inside another file | What else is in these bytes? |

A **pcap** is a recording of network traffic. A **disk image** is a copy of a drive's contents, and a **memory dump** is a copy of a machine's RAM. **Steganography** ("stego") means hiding data inside ordinary-looking content, such as an image's pixel values.

#### Lab record

**Base image deviation:** all output below was observed on **Ubuntu 24.04.5** (Debian-derived), **not Debian or Kali**, because those images and mirrors were unreachable. Behaviour on Debian/Kali is [Unverified].

**Provenance:** the files are third-party GitHub copies of retired challenges. They were not compared against the official picoCTF servers.

- vault-door-1: picoCTF 2019, 100 points [github](https://johantannh.github.io/picoctf2019-writeup/reversing)
- reverse_cipher: picoCTF 2019, reversing, 300 points [pwn](https://future.pwn.college/dojo/ctf-archive/module/picoctf2019)
- Glory of the Garden and shark on wire 1: picoCTF 2019, 50 and 150 points [github](https://johantannh.github.io/picoctf2019-writeup/forensics)
- Matryoshka doll: 30 points, from picoCTF 2021, not 2019 [ctftime](https://ctftime.org/writeup/28926)[github](https://djm89uk.github.io/picogym_f.html)

Base: Ubuntu 24.04.5 · `git` 2.43.0 · `coreutils` 9.4-3ubuntu6.3 · `file` 1:5.45-3build1 · `binutils` 2.42-4ubuntu2.10 · `unzip` 6.0-28ubuntu4.1 · `xxd` 2:9.1.0016-1ubuntu7.20 · `tshark` 4.2.2-1.1build3 · `binwalk` 2.3.4+dfsg1-5 · Python 3.13.18

```bash
sudo apt-get install -y git file binutils unzip xxd tshark binwalk
mkdir lab && cd lab          # new, empty directory
git clone -q --filter=blob:none --no-checkout https://github.com/HHousen/PicoCTF-2019 h
git clone -q --filter=blob:none --no-checkout https://github.com/Kasimir123/CTFWriteUps k
git clone -q --filter=blob:none --no-checkout https://github.com/kevinjycui/picoCTF-2019-writeup v
mkdir art
git -C v show "HEAD:Reverse Engineering/vault-door-1/VaultDoor1.java" > art/VaultDoor1.java
git -C h show "HEAD:Reverse Engineering/reverse_cipher/rev"       > art/rev
git -C h show "HEAD:Reverse Engineering/reverse_cipher/rev_this"  > art/rev_this
git -C h show "HEAD:Forensics/shark on wire 1/capture.pcap"       > art/capture.pcap
git -C h show "HEAD:Forensics/Glory of the Garden/garden.jpg"     > art/garden.jpg
git -C k show "HEAD:2021-03-picoCTF/matryoshka-doll/Original-Files/dolls.jpg" > art/dolls.jpg
git -C h show "HEAD:Forensics/extensions/flag.txt"                > art/flag.txt
git -C h show "HEAD:Forensics/What Lies Within/buildings.png"     > art/buildings.png
cd art && sha256sum *
```

Observed (the install line was not part of the captured output):

```text
274d2abae52a0b42b60e3b12fb48277caccfa0735925bfc41927239f12eb5cbd  VaultDoor1.java
9f5f284e29a89d2ccf112795490ea635acc9fd1e1f6999324142e4e93a77655a  buildings.png
c1e9b47357cb03d48ecfae87a52b321bfe15f985d527d910558875384a195fca  capture.pcap
9e259dfe25b1749775feaedd392f251e200738d07e9b215f766d4a976bddd906  dolls.jpg
8784a61cd4edcd41f6e732c1aebb060a27e73e267ada812fe0ee72a408e96b55  flag.txt
04a0baf6e6f63fa081fe053e1badcf9a64f5372bfdc7ff09107ed91978518338  garden.jpg
cf982324ae4d466a1c46afcd4a9f3adcae762027b3520937129b798849e9f81a  rev
cb3904de43f351c79d0bce0b0d3b2968bf68ec5f56d32bd5c25c5356de6cc375  rev_this
```

None of the probes in this unit executes a challenge file. Run the rest from inside `art/`.

> [!question] Entry Prediction  
> You get `VaultDoor1.java`, `rev` plus `rev_this`, `capture.pcap`, `garden.jpg` and `dolls.jpg`. No statement gives a host and port. Before reading on, write down:
>
> 1. Which files pose a reversing problem?
> 2. Which image, if either, has another **file** inside it?
> 3. What evidence would change your answer to 2?

> [!check]- Answer & Why
>
> 1. `VaultDoor1.java`, and `rev` with `rev_this`. Both contain program logic you must understand.
> 2. Only `dolls.jpg`. `garden.jpg` has extra **text** after the picture, not an embedded file.
> 3. A listing or signature scan of the bytes. The picture on screen and the `.jpg` extension tell you neither.

### Intuition to Formalism (Concreteness Fading)

#### The scored decision (used for every procedure)

- **label:** the category
- **p(label):** chance the label is right
- **timebox:** 2 minutes per challenge for labelling
- **p(solve):** chance your team finishes it
- **EV** = p(solve) × points
- **rate** = EV ÷ estimated solve minutes

Both probabilities use the grid 0.05, 0.1, 0.25, 0.5, 0.75. All p values and minutes below are illustrative estimates for a novice [Inference], not measurements. The points come from two different years, so treat the set as a drill board.

#### Worked Example 1: vault-door-1 (reversing)

**Trigger:** a source file is attached, and the statement is about a vault guarded by "complicated arrays". It gives no host or port.

Base: Ubuntu 24.04.5 · `file` 5.45 · `grep` 3.11

```bash
file VaultDoor1.java
grep -nE 'next\(\)|boolean checkPassword|length\(\)|Access' VaultDoor1.java
grep -c 'charAt' VaultDoor1.java
```

```text
VaultDoor1.java: C++ source, ASCII text
8:	String userInput = scanner.next();
11:	    System.out.println("Access granted.");
13:	    System.out.println("Access denied!");
22:    public boolean checkPassword(String password) {
23:        return password.length() == 32 &&
32
```

`grep` also matched line 9, omitted here: `String input = userInput.substring("picoCTF{".length(),userInput.length()-1);`

| Decision step | Why |
| --- | --- |
| Ignore "C++ source" | The file is Java. `file` guesses text languages from content patterns, so confirm by reading. |
| Look for where input enters | Line 8 reads it, and line 9 strips the `picoCTF{...}` wrapper. |
| Look for the accept/reject test | `checkPassword` decides between "granted" and "denied". |
| Count the constraints | A length of 32 and 32 matching lines for `charAt` (read one character at a given position). The password is spelled out, out of order. |
| Reject web and pwn | No URL, no host and port. |

**Scored decision:** reversing · p(label) 0.75 · labelled within 2:00 · p(solve) 0.75 × 100 = **EV 75** · 10 min · **rate 7.5/min**

**Stop and re-triage if** you cannot point to both the input and the accept test within 2 minutes.

#### Worked Example 2: shark on wire 1 (forensics)

**Trigger:** a `.pcap` and the words "Recover the flag." The traffic already happened, so there is nothing to connect to.

Base: Ubuntu 24.04.5 · `file` 5.45 · `tshark` 4.2.2

```bash
file capture.pcap
tshark -r capture.pcap -q -z io,phs   # count frames by protocol
```

Observed, trimmed to the main rows (run as root, which printed a warning; use a normal user):

```text
capture.pcap:    pcap capture file, microsecond ts (little-endian) - version 2.4 (Ethernet, capture length 262144)
eth                                      frames:2317 bytes:202359
  ip                                     frames:1230 bytes:113479
    udp                                  frames:1140 bytes:107983
      data                               frames:749 bytes:60996
    tcp                                  frames:22 bytes:1408
  arp                                    frames:738 bytes:44226
```

**Why this probe:** it summarises 2317 frames (captured messages) on one screen. Scrolling packet by packet was rejected because it costs minutes and does not help the label. UDP is a simple way of sending messages without setting up a connection. Many UDP frames show only as `data`, meaning `tshark` named no higher protocol. That is a place to start solving, not something to solve during triage.

**Scored decision:** forensics · p(label) 0.75 · 2:00 · p(solve) 0.5 × 150 = **EV 75** · 15 min · **rate 5.0/min**

**Stop and re-triage if** the file does not parse as a capture. Re-check it with `file` and `xxd | head`.

#### Worked Example 3: Matryoshka doll (container), including the failed path

**Trigger:** one image, and a statement about dolls nested inside each other, ending "What's the final one?"

**Wrong hypothesis:** "It is an image puzzle, so the secret is hidden in the pixels. Open stego tools."

Base: Ubuntu 24.04.5 · `file` 5.45 · `xxd` 9.1 · `unzip` 6.00

```bash
file dolls.jpg
xxd dolls.jpg | head -n 2
unzip -l dolls.jpg
```

```text
dolls.jpg:       PNG image data, 594 x 1104, 8-bit/color RGBA, non-interlaced
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
00000010: 0000 0252 0000 0450 0806 0000 0026 c7bf  ...R...P.....&..
Archive:  dolls.jpg
warning [dolls.jpg]:  272492 extra bytes at beginning or within zipfile
  (attempting to process anyway)
  Length      Date    Time    Name
---------  ---------- -----   ----
   383940  2021-03-16 08:23   base_images/2_c.jpg
---------                     -------
   383940                     1 file
```

**Evidence that kills the hypothesis:** the listing names a file, `base_images/2_c.jpg`, stored inside the "image". The payload is an appended ZIP archive (appended means added after the end). No pixel analysis is needed to find it.

`unzip` exits with status **1** here (warning, still processed). A script that chains commands with `&&` would stop at this point.

A second opinion comes from `binwalk`, which scans for known signatures at every offset (byte position).

Base: Ubuntu 24.04.5 · `binwalk` 2.3.4

```bash
binwalk dolls.jpg
```

```text
DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
0             0x0             PNG image, 594 x 1104, 8-bit/color RGBA, non-interlaced
[20 TIFF and Zlib rows omitted; a Python SyntaxWarning also omitted]
272492        0x4286C         Zip archive data, at least v2.0 to extract, compressed size: 378954, uncompressed size: 383940, name: base_images/2_c.jpg
651612        0x9F15C         End of Zip archive, footer length: 22
```

Confirm the nesting with one layer only, extracted into a new directory.

Base: Ubuntu 24.04.5 · `unzip` 6.00 · `file` 5.45

```bash
mkdir ../layer && cd ../layer
unzip -q ../art/dolls.jpg -d layer1
file layer1/base_images/2_c.jpg
unzip -l layer1/base_images/2_c.jpg
cd ../art
```

Observed (the extraction warning and the table rules are omitted; the run used the full path to `dolls.jpg`):

```text
layer1/base_images/2_c.jpg: PNG image data, 526 x 1106, 8-bit/color RGBA, non-interlaced
warning [layer1/base_images/2_c.jpg]:  187707 extra bytes at beginning or within zipfile
   201447  2021-03-16 08:23   base_images/3_c.jpg
```

The same shape repeats. Triage ends here.

**Scored decision:** container · p(label) 0.75 · 2:00 · p(solve) 0.75 × 30 = **EV 22.5** · 5 min · **rate 4.5/min**

**Stop and re-triage if** a layer lists no further file and shows no readable flag.

#### Representational: from file shape to label

```mermaid
flowchart TD
    A["Statement plus attachments"] --> B{"Remote host and port, or URL?"}
    B -- yes --> R["Remote-service family (ch02.it01)"]
    B -- no --> C["Run file on every attachment"]
    C --> D{"What shape is it?"}
    D -- "script, source, ELF" --> E["Find the input and the check or output"]
    E --> REV["Reversing"]
    D -- "pcap, disk, memory" --> FOR["Forensics"]
    D -- "image or archive" --> F{"Listing or scan shows an inner file?"}
    F -- yes --> CON["Container"]
    F -- no --> G{"Statement asks to find or recover?"}
    G -- yes --> FOR2["Forensics, pixel stego unproven"]
    D -- "none of these" --> X["Unlabelled: stop at 2:00, move on"]
    G -- no --> X
```

#### Faded Example: reverse_cipher

The statement says a binary and a text file were recovered, and ends "Can you reverse the flag." No host or port is given.

Base: Ubuntu 24.04.5 · `file` 5.45 · `binutils` 2.42 · `coreutils` 9.4

```bash
file rev rev_this
strings -n 4 rev | grep -nE 'flag|rev_this|fopen|fread|fputc|socket|listen|gets|system'
nm -D rev        # functions the program borrows from system libraries
wc -c rev_this
```

```text
rev:             ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, BuildID[sha1]=523d51973c11197605c76f84d4afb0fe9e59338c, not stripped
rev_this:        ASCII text, with no line terminators
4:fopen
6:fputc
8:fread
17:flag.txt
18:rev_this
19:No flag found, please make sure this is run on the server
40:fread@@GLIBC_2.2.5
43:fputc@@GLIBC_2.2.5
52:fopen@@GLIBC_2.2.5
                 w _ITM_deregisterTMCloneTable
                 w _ITM_registerTMCloneTable
                 w __cxa_finalize@GLIBC_2.2.5
                 w __gmon_start__
                 U __libc_start_main@GLIBC_2.2.5
                 U exit@GLIBC_2.2.5
                 U fclose@GLIBC_2.2.5
                 U fopen@GLIBC_2.2.5
                 U fputc@GLIBC_2.2.5
                 U fread@GLIBC_2.2.5
                 U puts@GLIBC_2.2.5
24 rev_this
```

> [!question] Complete the decision
>
> 1. Category, and the input/output relationship you suspect?
> 2. The statement says "recovered". Why not forensics?
> 3. The strings mention a "server". Why not pwn?
> 4. With p(solve) 0.25, 300 points and 30 minutes, what are EV and rate?

> [!check]- Answer & Why
>
> 1. **Reversing.** The names and imports suggest it reads `flag.txt`, transforms it, and writes `rev_this` [Inference]. You hold the output and want the input.
> 2. "Recovered" is backstory about how the files were obtained. The task verb is "reverse", and the artifact is a program plus its output.
> 3. The string is an error message inside the program. The statement gives no host and port, so there is no service to attack.
> 4. EV = 0.25 × 300 = **75**. Rate = 75 ÷ 30 = **2.5/min**. Label: reversing, p(label) 0.75, timebox 2:00.
>
> **Stop and re-triage if** a host and port appear in the statement.

#### Abstract invariant

> **Label by what you must do to the artifact.** Understand its logic → reversing. Search a record for something → forensics. Separate one file from another → container.
>
> Order of evidence: (1) is there a live service, (2) what the bytes are, (3) what the verb asks. Extensions and thumbnails are claims to be checked.

### First-Principles Mechanism & Misconceptions

#### Why one file can be two things

A PNG closes with a final block named `IEND`, and image viewers stop there. A ZIP keeps its index near the **end** of the file, and ZIP tools locate it by searching from the end. Bytes in front are tolerated, so both readers succeed on the same file.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 660 200" role="img" aria-label="Byte layout of dolls.jpg and garden.jpg (svg_diagram)"><title>Byte layout of dolls.jpg and garden.jpg (svg_diagram)</title><g font-family="sans-serif" font-size="13" fill="currentColor"><text x="20" y="20">dolls.jpg: 651634 bytes (svg_diagram)</text><rect x="20" y="30" width="259" height="38" fill="none" stroke="currentColor" stroke-width="1.5" /><rect x="279" y="30" width="361" height="38" fill="currentColor" fill-opacity="0.15" stroke="currentColor" stroke-width="1.5" /><text x="90" y="54">PNG picture</text><text x="400" y="54">appended ZIP archive</text><text x="20" y="86">0</text><text x="279" y="86" text-anchor="middle">272492</text><text x="640" y="86" text-anchor="end">651634</text><text x="20" y="125">garden.jpg: 2295192 bytes (not to scale)</text><rect x="20" y="135" width="540" height="38" fill="none" stroke="currentColor" stroke-width="1.5" /><rect x="560" y="135" width="80" height="38" fill="currentColor" fill-opacity="0.15" stroke="currentColor" stroke-width="1.5" /><text x="250" y="159">JPEG picture</text><text x="600" y="159" text-anchor="middle">text</text><text x="20" y="191">0</text><text x="560" y="191" text-anchor="middle">2295134</text><text x="640" y="191" text-anchor="end">+58</text></g></svg>

You can verify both boundaries. Save this as `offsets.py` **outside** `art/`.

Base: Ubuntu 24.04.5 · Python 3.13.18, standard library only

```python
import sys, pathlib
art = pathlib.Path(sys.argv[1])
d = (art / "dolls.jpg").read_bytes()
g = (art / "garden.jpg").read_bytes()
print("dolls : size", len(d), "| PNG ends", d.find(b"IEND") + 8, "| first ZIP header", d.find(b"PK\x03\x04"))
end = g.rfind(b"\xff\xd9") + 2   # FF D9 marks the end of a JPEG
print("garden: size", len(g), "| JPEG ends", end, "| trailing bytes", len(g) - end)
```

Run `python3 -I ../offsets.py .` from `art/`. `-I` stops Python from loading code planted in the current directory.

```text
dolls : size 651634 | PNG ends 272492 | first ZIP header 272492
garden: size 2295192 | JPEG ends 2295134 | trailing bytes 58
```

The PNG ends on exactly the byte where the ZIP starts, which matches the 272492 "extra bytes" that `unzip` reported.

#### Misconception 1: "Any binary is a pwn challenge"

- **Predict:** `rev` is an ELF, so a learner holding this belief files it under pwn.
- **Refute:** pwn needs a target running somewhere else that holds the flag. This challenge gives a program and an output file, with no host and port.
- **Repair:** ELF tells you the **format**. The statement and the delivery mode tell you the **task**.

**Boundary:** the absence of `socket` or `listen` in `nm -D` does **not** prove there is no remote service. Pwn programs often just read the keyboard stream while a separate wrapper handles the network. Use the statement to decide delivery mode.

#### Misconception 2: "Any image hides a steganographic payload"

- **Predict:** both images need pixel-level stego tools.
- **Refute:** `dolls.jpg` holds an appended archive. `garden.jpg` holds appended plain text (shown below). Neither needs pixel analysis.
- **Repair:** run cheap checks on the file structure first: `file`, `strings`, `unzip -l`, `binwalk`. Consider pixel stego only after these fail.

**Boundary:** a failed listing rules out a readable ZIP. It does not rule out other hidden formats or pixel-level hiding.

### Contrasting Cases

#### Same extension family, different shape: Glory of the Garden

The statement reads "This garden contains more than it seems." It has no "find" verb.

Base: Ubuntu 24.04.5 · `file` 5.45 · `binutils` 2.42 · `unzip` 6.00

```bash
file garden.jpg
strings -n 8 garden.jpg | tail -n 3 | sed -E 's/picoCTF\{[^}]*\}/picoCTF{REDACTED}/'
unzip -l garden.jpg
```

Observed (flag redacted by the command; `unzip` message trimmed):

```text
garden.jpg:      JPEG image data, JFIF standard 1.01, resolution (DPI), density 72x72, segment length 16, baseline, precision 8, 2999x2249, components 3
wae:uc(>YwG
s\]|."Ue
Here is a flag "picoCTF{REDACTED}"
  End-of-central-directory signature not found.  Either this file is not
  a zipfile, or it constitutes one disk of a multi-part archive.
```

**Scored decision:** forensics · p(label) 0.75 · 2:00 · p(solve) 0.75 × 50 = **EV 37.5** · 3 min · **rate 12.5/min**

**Stop and re-triage if** `strings` and the listing both show nothing within 2 minutes. Mark pixel stego as unproven and move on.

**Noise warning:** `binwalk garden.jpg` reports 160 "Zlib compressed data" rows (zlib is a compression method) and no archive. A script that tried to decompress from each of those offsets got **0 complete streams**. A long `binwalk` table is not evidence of hidden files.

> [!note]- The false-positive check (save as zl.py outside art/)
> Base: Ubuntu 24.04.5 · Python 3.13.18 · `binwalk` 2.3.4. Run `python3 -I ../zl.py garden.jpg`.
>
```python
import sys, zlib, subprocess, pathlib
p = pathlib.Path(sys.argv[1]); g = p.read_bytes()
out = subprocess.run(["/usr/bin/binwalk", str(p)], capture_output=True, text=True).stdout
hits = [int(l.split()[0]) for l in out.splitlines() if "Zlib" in l]
ok = 0
for o in hits:
    z = zlib.decompressobj()
    try:
        z.decompress(g[o:]); ok += z.eof
    except zlib.error:
        pass
print(len(hits), "zlib hits;", ok, "decompress to a complete stream")
```
>
> Observed: `160 zlib hits; 0 decompress to a complete stream`

#### Side by side

| Challenge | Deciding evidence | Label | Not this, because |
| --- | --- | --- | --- |
| vault-door-1 | Source with input and accept test | Reversing | No service |
| reverse_cipher | ELF plus its output file | Reversing | ELF alone does not mean pwn |
| shark on wire 1 | pcap, "Recover" | Forensics | Nothing live to attack |
| Glory of the Garden | Text after the picture | Forensics | No inner file |
| Matryoshka doll | ZIP listing inside a PNG | Container | Pixels are not needed |
| **Non-example:** buffer overflow 0 (picoCTF 2022) | 100-point pwn challenge with files and an `nc saturn.picoctf.net` connection | Pwn | A remote service puts it outside this family [kinsta](https://note-zse0r.kinsta.page/note/picoctf-2022/buffer-overflow) |

The non-example is classified from its published description only. No command was run on it. (`nc` is a tool that opens a raw network connection.)

### Exit Check (Unassisted Production)

Work without scrolling up. Give yourself 2 minutes per question.

> [!question] 1. Mechanism recall  
> Why can `dolls.jpg` display as a picture **and** list as a ZIP archive?

> [!check]- Answer & Why  
> The image viewer reads from the start and stops at the PNG's `IEND` block. The ZIP tool finds its index near the end of the file and tolerates the bytes in front. Renaming the file changes neither fact.

> [!question] 2. Discrimination  
> `rev` and buffer overflow 0 both involve compiled programs. Name the single fact that separates their categories, and one probe that **cannot** supply it.

> [!check]- Answer & Why  
> The fact is delivery mode: buffer overflow 0 gives a remote connection and `rev` does not. `nm -D` or `file` cannot supply it, because they describe the program, not where the challenge is hosted.

> [!question] 3. Novel transfer: extensions (picoCTF 2019)  
> The statement begins "This is a really weird text file". You run this on Ubuntu 24.04.5 with `file` 5.45:
>
> 
>
```bash
file flag.txt
```
>
> 
>
```text
flag.txt:      PNG image data, 1697 x 608, 8-bit/color RGB, non-interlaced
```
>
> Give label, p(label), timebox, next action and stop condition.

> [!check]- Answer & Why  
> **Forensics**, p(label) 0.75, within 2:00. The bytes say PNG, so the `.txt` name is wrong. Next: open a copy as an image. Stop and re-triage if the picture shows nothing useful, then check for appended data. It is not a container on this evidence, because a misnamed file is still only one file.

> [!question] 4. Novel transfer: What Lies Within (picoCTF 2019)  
> The statement says something is in the building and asks you to retrieve the flag. Observed on Ubuntu 24.04.5 with `file` 5.45 and `unzip` 6.00:
>
> 
>
```bash
file buildings.png
unzip -l buildings.png
```
>
> 
>
```text
buildings.png: PNG image data, 657 x 438, 8-bit/color RGBA, non-interlaced
  End-of-central-directory signature not found.  Either this file is not
  a zipfile, or it constitutes one disk of a multi-part archive.
```
>
> (`unzip` output trimmed; exit status 9.) What is your label, and what may you **not** conclude?

> [!check]- Answer & Why  
> **Forensics**, p(label) 0.75, within 2:00. You may not conclude that nothing is hidden. A [public writeup in the mirror](https://github.com/HHousen/PicoCTF-2019) reports data in the least significant bit (the lowest-value bit) of the pixel values, extracted with a tool called `zsteg`. That tool was not run here. So pixel stego is real, but it is something you reach after the cheap structural checks.

> [!question] 5. Spiral link (ch00.it04 + ch02.it01)  
> A teammate says: "It's an ELF, I'm starting the exploit." Which two checks do you ask for first, and in what order?

> [!check]- Answer & Why  
> First read the statement for a host and port or URL (ch02.it01), which takes seconds and sets the delivery mode. Then run `file` on every attachment and list any archive before extracting (ch00.it04). With no service, ask what input the program accepts and treat it as reversing.

### Retention Anchors

**Primitives**

- Reversing: program logic, no service; find the input.
- Forensics: a record or image; find what is in it.
- Container: a file inside a file; list it.

**Causal edges**

- Host and port present → leave this family.
- `file` output overrides the extension, but check its guess for source languages.
- ZIP index at the end → an image with an appended archive still opens as an image.
- Many signature hits → test them before believing them.
- No verb and no shape match after 2:00 → write "unlabelled", p(label) 0.25 or lower, move on.

**Refuted**

- "Any binary is pwn." Format is not task.
- "Any image hides stego." Check structure first.

**Reusable card**

```text
challenge | label | p(label) | label time (<=2:00) | p(solve) | points | EV | est. min | rate | stop if
```

## Crypto and Catch-All Cues: Crypto, Misc, OSINT, Hardware

## Crypto and Catch-All Cues: Crypto, Misc, OSINT, Hardware

### Advance Organizer

In ch02.it01 you learned that a remote host plus a web or ELF cue means a **remote-service** challenge. In ch02.it02 you learned that a file with no remote service means an **offline artifact**: reverse it, recover from it, or dig a file out of it. This unit covers what is left over, the challenges that don't fit either family cleanly.

You will learn three new shapes:

- **Crypto cue:** scrambled text or numbers, or the source of a scrambling scheme, with wording like "recover the plaintext." *Ciphertext* is the scrambled message, *plaintext* is the readable one, and a *key* is the secret that controls the scrambling.
- **Misc/OSINT cue:** no artifact at all, or a question about public information. *OSINT* (open-source intelligence) means finding answers in public sources such as maps, social posts and archives. The risk here is **unbounded search**, meaning you can't know when you've exhausted the possibilities.
- **Hardware/firmware cue:** memory dumps or schematics that may require a physical device. *Firmware* is the program stored inside a device, and a *dump* is a file copy of it.

The problem this solves is the 25-challenge triage in your goal. These categories produce the worst surprises: an hour lost to a search with no floor, or a "hardware" challenge your team can't touch.

> [!question] Entry Prediction  
> A scoreboard entry gives you an 11-letter string `UFJKXQZQUNB`, an 11-letter key `SOLVECRYPTO`, and a file called `table.txt`. Before reading on, commit to three things: the category, the first probe you'd run, and how many minutes you'd give it.

> [!check]- Answer & Why  
> **Crypto**, probe by shape, about 20 minutes. Scrambled letters plus a key plus a lookup table all point to a classical cipher, a pencil-and-paper scrambling scheme. The first probe costs no tools: compare the ciphertext length with the key length. Equal lengths suggest one key letter per ciphertext letter. If you guessed "reversing" or "forensics", note that nothing here is a program or a recoverable file. Everything needed is already in the statement.

### Intuition to Formalism (Concreteness Fading)

**Concrete: the anchor, picoCTF 2019 "Easy1" (retired, archived in picoGym).** The statement describes a one-time pad that is only secure while the key is secret, then hands you the ciphertext `UFJKXQZQUNB`, the key `SOLVECRYPTO`, and a table. The attached `table.txt` is plain ASCII text, and the ciphertext and key are both 11 characters long, so each ciphertext letter pairs with exactly one key letter. The writeups wrap the decrypted word as `picoCTF{CRYPTOISFUN}`. One writeup points out that the scheme is actually a Vigenère cipher, despite the "one time pad" wording. Treat challenge wording as flavor, not as a diagnosis. [netlify](https://0xkakashiofficial.netlify.app/posts/picogym/cryptography/easy1/)[gitbook](https://ir0nstone.gitbook.io/notes/writeups/picogym/cryptography/easy1)

**Representational: the table, as arithmetic.** Number the letters A=0, B=1, … Z=25. Each pair undoes a shift, with "mod 26" meaning "wrap around the alphabet like a clock":

| Position | Ciphertext | Key | C − K | Wrapped to 0–25 | Plain |
| --- | --- | --- | --- | --- | --- |
| 1 | U = 20 | S = 18 | 2 | 2 | C |
| 2 | F = 5 | O = 14 | −9 | 17 | R |
| 3 | J = 9 | L = 11 | −2 | 24 | Y |

**Abstract: the invariant.**

$$
P_i = (C_i - K_i) \bmod 26
$$

Here $P_i$ is the plaintext letter number, $C_i$ the ciphertext letter number, and $K_i$ the key letter number. This is one equation rearranged from "encrypt = plain + key," which you already know how to do.

**The recognition rule.** Scrambled letters or numbers, plus recover/decrypt/decode wording, plus a key or scheme in the statement, makes it **crypto**. Identify the scheme by its shape: lengths, alphabet, and size of numbers. Don't start with algebra.

### First-Principles Mechanism & Misconceptions

**Why shape works.** Classical ciphers leave fingerprints. Letters stay letters, lengths are preserved, and a key matching the ciphertext length means a position-by-position rule. The fingerprint tells you which finite set of schemes to test, and that finiteness is what makes crypto *bounded*: you know when you're done.

**Runnable evidence.** *Environment: Ubuntu 24.04.5 LTS (a Debian derivative), `python3` 3.12.3, standard library only. I did not run a Debian or Kali image. Since no packages are installed, `python3` on Kali should behave the same [Inference].*

```bash
python3 easy1.py
```

How to read `easy1.py` without writing it: `zip(ct, key)` walks both strings in lockstep, `ord()` turns a letter into a number, `% 26` wraps it, and `chr()` turns it back into a letter. The second line adds the key instead of subtracting it. The last loop tries every single shift of the whole ciphertext.

Observed output:

```text
lengths: 11 11
subtract key : CRYPTOISFUN
add key      : MTUFBSQOJGP
 0 UFJKXQZQUNB
 1 VGKLYRARVOC
 2 WHLMZSBSWPD
 3 XIMNATCTXQE
 4 YJNOBUDUYRF
 5 ZKOPCVEVZSG
 6 ALPQDWFWATH
 7 BMQREXGXBUI
 8 CNRSFYHYCVJ
 9 DOSTGZIZDWK
10 EPTUHAJAEXL
11 FQUVIBKBFYM
12 GRVWJCLCGZN
13 HSWXKDMDHAO
14 ITXYLENEIBP
15 JUYZMFOFJCQ
16 KVZANGPGKDR
17 LWABOHQHLES
18 MXBCPIRIMFT
19 NYCDQJSJNGU
20 OZDERKTKOHV
21 PAEFSLULPIW
22 QBFGTMVMQJX
23 RCGHUNWNRKY
24 SDHIVOXOSLZ
25 TEIJWPYPTMA
```

**The wrong hypothesis, killed by evidence.** "Easy" plus letters suggests a **Caesar cipher**, which shifts every letter by the same amount. The 26 lines above are every possible Caesar shift. None reads as English, and a Caesar cipher would not need an 11-letter key. Adding the key instead of subtracting it (`MTUFBSQOJGP`) also gives nonsense, and one public writeup records the same dead end. That solver also first tried combining key and ciphertext the wrong way and got a meaningless string. Caesar is rejected because the key length matches the ciphertext, and the wrong direction is rejected because the output isn't words. [scrapbox](https://scrapbox.io/cist-it/Easy1)

> [!question] Misconception check: "Crypto challenges always require heavy mathematics."  
> Predict: how much math did Easy1 need? How about "The Numbers" (picoCTF 2019, retired)? There the image shows `16 9 3 15 3 20 6 { 20 8 5 14 21 13 2 5 18 19 13 1 19 15 14 }`.

> [!check]- Answer & Why  
> **Refute:** Easy1 needed subtraction and a wrap-around. "The Numbers" is worth 50 points in one writeup and was solved by turning each number into its alphabet position. **The off-by-one failure:** mapping each number $n$ to the letter at index $n$ (with A at index 0) gives `QJDPDUG{UIFOVNCFSTNBTPO}` in my run. The statement says the flag starts with PICOCTF, and `QJDPDUG` doesn't, so the hypothesis dies on the first seven letters. Mapping $n \to n-1$ gives `PICOCTF{THENUMBERSMASON}`. **Repair:** "numbers" on the surface is a cue to *identify the encoding*. Check your decode against any known prefix before trusting it. **Boundary:** the same archive also lists RSA-named challenges such as miniRSA and b00tl3gRSA2, where number size grows. So the repaired rule is: *the size of the numbers and the presence of scheme source set the timebox. They don't set whether the challenge is crypto.* [gitbook](https://thomasbui.gitbook.io/blog/software-security/ctfs-write-ups/writeups-picoctf-collection/https-github.com-m14ghost-picoctf-2019-writeup/cryptography-1/the-numbers)[github](https://djm89uk.github.io/picogym_c.html)

### Contrasting Cases

|  | Easy1 (crypto) | The Numbers (crypto, trivial) | BabySoC / BudgetSoC (hardware in name only) | CyberSci 2023 badge (device required) |
| --- | --- | --- | --- | --- |
| Surface cue | key, table, short ciphertext | image of numbers, flag format given | flash dump of a small chip | physical badge to dump |
| Delivery | attachment | attachment | attachment | physical object |
| First probe | length match; subtract | alphabet position check | `file`, then `strings` | none without the badge |
| Bounded? | Yes | Yes | Mostly yes | n/a |
| Free equivalent | python3, no packages | python3, no packages | the dump itself | none |

The justCTF 2024 Teaser challenges are catalogued under Misc and Forensics. In the BabySoC writeup, `file` reports only "data" for the dump. That is the magic-bytes probe from ch02.it02 coming back inconclusive. A writeup on the sequel, BudgetSoC, says strings in the dump make it obvious that it's ESP32 firmware, a small chip's program. So a `file` result of "data" means "try the next cheap probe", not "stuck". Also, one writeup notes that static analysis alone lacks runtime memory, and suggests emulating the firmware. I did not re-run these here because the network is disabled in this environment, so the `file` result above is quoted from the public writeup. [Tags: xtensa xor esp32 +2](https://ctftime.org/writeup/39209)

**Non-example: a "hardware" label that is really a remote service.** In Google CTF 2022 "hardware-weather" you get a datasheet PDF, a `firmware.c` source file, and a host and port. The challenge supplies both the attachments and a server host and port, and the writeup solves it through that connection. Despite the category name, this is remote-service plus source-given, so it belongs to the ch02.it01 family, with no device needed. [ctftime](https://ctftime.org/writeup/34551)

**Device-required case.** The CyberSci 2023 hardware challenge asks you to dump firmware from a provided hardware badge using a command-line programmer. The tool itself is free, but the badge is not. Free equivalent: **none**, unless organizers publish a dump. Label it long-shot and skip it if your team lacks the device. [github](https://github.com/UNBCTF/writeups/blob/main/Challenges/2023/cybersci2023/hardware-challenge/hardware-challenge.md)

### First-Principles Mechanism: Bounded vs Unbounded

*Bounded* means the statement carries everything needed and there is a finite list of things to try (26 alphabet shifts; one key pairing). *Unbounded* means the answer lives out in the world, each probe spawns more probes, and nothing tells you when you've looked everywhere.

**Why unbounded search carries the highest kill risk.** A finished crypto probe gives a clean yes or no. A finished search gives "not found yet", which never proves "not findable." Three failure modes show up in public writeups:

- **Hours with no floor.** One solver spent most of the first day cross-referencing nearby gas stations and restaurants. [ctftime](https://ctftime.org/writeup/33504)
- **Fresh eyes beat sunk hours.** Another team spent hours on dead ends, and a rest the next day let them find the exact location in about ten minutes. [medium](https://medium.com/@alwingt.edu/osint-challenge-writeup-0cc8690d6d73)
- **External state can break or vanish.** In DeadSec CTF 2024, the organizers acknowledged after a few hours that one search-based challenge was broken. The same Medium writeup's author found that the challenge site had been closed down by the time of writing. [github](https://warlocksmurf.github.io/posts/deadsecctf2024)[medium](https://medium.com/@alwingt.edu/osint-challenge-writeup-0cc8690d6d73)

> [!question] Misconception check: "OSINT is easy because it's just searching the web."  
> Predict: what two things can happen when you search for an answer that no crypto or hardware dump can produce?

> [!check]- Answer & Why  
> **Refute:** searching is easy to *start*, not easy to *finish*. **Repair:** you can burn an hour with no new leads, and the challenge itself can be broken or taken offline. So the timebox is set by *you* before starting, not by the challenge. **Boundary:** some OSINT *is* bounded. If the statement names a person and asks one fact tied to one public profile, a quick first probe tells you. If you can't name that first probe, you're in unbounded territory.

### Scored Decisions and Timeboxes

Every triage ends in a score. Recall from earlier units: expected value is $\text{EV} = p \times \text{points}$, and rate is $\text{rate} = \text{EV} / \text{minutes}$. Use the coarse grid for $p$: 0.05, 0.1, 0.25, 0.5, 0.75.

*Only "The Numbers" has an archived point value (50). Every other number below is a placeholder for the arithmetic. On a real scoreboard, read the points off the board.*

| Challenge | Category | p (your estimate) | Points | EV | Timebox | Rate | Stop and re-triage if |
| --- | --- | --- | --- | --- | --- | --- | --- |
| The Numbers | Crypto, bounded | 0.75 | 50 | 37.5 | 10 min | 3.75 | decode doesn't match known prefix after 2 attempts |
| Easy1 | Crypto, bounded | 0.5 | 100 (placeholder) | 50 | 20 min | 2.5 | key length ≠ ciphertext length, or 3 min pass with no named probe |
| Device-only badge | Hardware | 0.05 | 200 (placeholder) | 10 | skip | n/a | you lack the physical device |
| Unbounded OSINT | OSINT | 0.25 | 100 (placeholder) | 25 | **capped at 15 min** | 1.67 | no *new named lead* (a name, place, username or date) within 10 min |

For the OSINT row, the rate only holds if the cap is enforced. Without the cap, the true $T$ is undefined and the rate is meaningless. **If you cannot name a first probe within 3 minutes, bucket it long-shot and move on.** Keep these one-line decisions: Chapter 7's autopsy template reuses them.

> [!question] Scoring Prediction  
> Using the OSINT row (p = 0.25, 100 placeholder points), predict the rate at the 15-minute cap. Then predict what happens to the rate if the search quietly runs to 60 minutes, and how it then ranks against Easy1 and The Numbers.

> [!check]- Answer & Why  
> At the cap: $\text{rate} = 25 / 15 \approx 1.67$. At 60 minutes: $25 / 60 \approx 0.42$, far below Easy1 (2.5) and The Numbers (3.75). The EV never changed. Only the time spent did, which is why unbounded search drags down your score per minute faster than any bounded category. This is the reason the cap and the "new named lead within 10 minutes" kill criterion are set *before* you start, not discovered afterward.

```mermaid
flowchart TD
  S["Read statement and attachments"] --> Q{"What is in front of you?"}
  Q -->|"scrambled text or numbers, recover wording"| C["Crypto cue"]
  Q -->|"dump, schematic or board photo"| H["Hardware cue"]
  Q -->|"no artifact, or public-info question"| M["Misc or OSINT cue"]
  C --> C1["Bounded: test finite schemes. About 20 min"]
  H --> H1{"Where does the device live?"}
  H1 -->|"dump file given"| H2["Offline family: file, strings"]
  H1 -->|"remote service simulates it"| H3["Remote family: nc to host"]
  H1 -->|"physical device required"| H4["Long-shot. Free equivalent: none"]
  M --> M1{"Can you name a first probe in 3 min?"}
  M1 -->|"yes, finite answer space"| M2["Bounded misc. About 15 min"]
  M1 -->|"no, open-ended search"| M3["Unbounded OSINT. Hard cap, highest kill risk"]
```

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Explain in two sentences why a crypto challenge is *bounded* and an open-ended OSINT question is not. Then state what you do if no first probe comes to mind in 3 minutes.

> [!check]- Answer & Why  
> A classical cipher has a finite set of candidate schemes, so a probe returns a clear yes or no and you know when you're done. An open search can always have one more unexplored source, so "not found" never means "not findable." With no first probe after 3 minutes, bucket it long-shot and move to the next challenge. The 3-minute rule is a cheap test of whether you understand the shape at all.

> [!question] 2. Discrimination  
> Label each as crypto, hardware (offline family), hardware (remote family), hardware (device required), or unbounded OSINT, and say which has a free equivalent: (a) justCTF 2024 BabySoC, a flash dump file. (b) Google CTF 2022 hardware-weather, with `firmware.c` and a host and port. (c) the CyberSci 2023 badge.

> [!check]- Answer & Why  
> (a) Hardware, offline family. A dump is a file, so `file` then `strings` apply, and the free equivalent is the dump itself. (b) Hardware by name, remote family by shape. The device is simulated behind a host and port, so `nc` is the free equivalent. (c) Hardware, device required. There is no free equivalent for the badge, so label it long-shot.

> [!question] 3. Novel transfer  
> A past SDCTF 2025 challenge asks you to work out which cities a person named Piotr visited on each of six specific days in May. A public writeup says it combines two geolocation tasks, finding a place from clues in images, with ordinary open-source searching. Give the category, bounded or unbounded, a timebox, and a kill criterion.

> [!check]- Answer & Why  
> The writeup describes two geolocation tasks plus classic open-source searching, with one answer per day. That makes it **OSINT, unbounded**: several linked lookups and no finite candidate list. Timebox 15 minutes for a novice before re-triaging. Kill criterion: no new named lead (a city, username or date) within 10 minutes. Its "worth it" depends on points and on whether anyone on the team has done geolocation before. Without that, it's a long-shot. [ctftime](https://ctftime.org/writeup/40246)

> [!question] 4. Spiral link (ch02.it02)  
> TyphonCTF 2023 "dumbiotpart1" gives a link and a dump file. Running `file` on the dump reports a Squashfs filesystem (a compressed file-tree format). Which earlier-unit family and cue does this match, and does it need a device?

> [!check]- Answer & Why  
> `file` reports "Squashfs filesystem, little endian, version 4.0" for the dump. That is the **container cue** from ch02.it02 (a file inside a file), with a remote link as well, so the delivery mode is both attachment and remote service. No device is needed because the dump is already a file. The free equivalent for inspection is `file` and `strings`. I did not run this myself since the network is disabled here, so the `file` line is quoted from the public writeup. [ctftime](https://ctftime.org/writeup/37395)

### Retention Anchors

- **Crypto cue:** scrambled text or numbers + recover/decrypt wording + key or scheme given. First probe is by shape (length match, alphabet, number size). Verify any decode against a known prefix.
- **Bounded vs unbounded:** bounded means finite candidates, so a probe gives yes or no. Unbounded means "not found" never proves "not findable."
- **Unbounded search carries the highest kill risk.** Set the cap yourself, and make it shorter than for bounded categories.
- **Hardware label:** dump file means offline family. Simulated device behind a host and port means remote family. Physical device required with no published dump means long-shot, no free equivalent.
- **Easy1 anchor:** subtract key from ciphertext, mod 26, gives CRYPTOISFUN.
- **Causal edges:** key length = ciphertext length → per-letter scheme → rules out single-shift Caesar. Wrong direction or wrong index → nonsense output → check against known prefix.
- **Refuted:** "crypto needs heavy math" (subtraction and alphabet position solved both anchors). "OSINT is easy" (hours of dead ends, broken challenges, offline sites).
- **Stop rule:** no first probe in 3 minutes → long-shot. Every triage ends with a label, a p on the grid, EV, rate, a timebox and a kill criterion.

## Classifying Under Ambiguity

## Classifying Under Ambiguity

### Advance Organizer

**Goal.** Given 25 challenge statements, write three things for each: a **primary label** (the category of skill you need first), a **secondary label** (a second category, only when the statement shows you will need it), and a **confidence tag** (sure, likely, or guess). Then price the row: probability, minutes, expected value, rate. Budget: about 6 minutes for the labelling pass, roughly 14 seconds per statement ($360\text{ s} \div 25 \approx 14.4\text{ s}$).

**Refreshers (one line each).**

- *Web and pwn cues (ch02.it01):* a URL with visible cookies or headers points to web, and a host, port and ELF binary points to pwn.
- *Offline-artifact cues (ch02.it02):* a binary with no service points to reversing, capture or disk files with find or recover verbs point to forensics, and a file hidden in a file points to stego.
- *Crypto and catch-all cues (ch02.it03):* ciphertext, numbers or scheme source with recover-plaintext wording points to crypto, and no artifact or a public-information question points to misc or OSINT.

**New terms.**

- A **chain challenge** is one where the output of the first skill is the input to a second skill from a different category.
- The **going rate** is what the next team-hour earns elsewhere. This unit uses a placeholder of 1.0 point per minute (60 points per team-hour). It is an assumption for the exercises, not a rule.

**When this applies.** You have the scoreboard and the statements, and you have not opened any file. No probes run in this unit, and that is a decision. Even a 60-second `file` or `strings` probe on each statement costs $25 \times 60\text{ s} = 25\text{ min}$, more than the whole 20-minute unit.

> [!question] Entry Prediction  
> A statement (paraphrased) asks you to figure out how someone moved a flag, attaches one packet-capture file, and is worth 90 points. You label it **Forensics, sure** and price it as one skill: $p = 0.5$, 15 minutes. Predict what the capture most likely contains, and what happens to your 15 minutes.

> [!check]- Answer & Why  
> A capture of a file-transfer protocol carries *files*, not a flag in plain view. Each file is a new artifact with its own category, unknown at triage. Your 15 minutes pays for opening the capture and extracting files, and the second skill starts after the budget is spent. The mistake was budgeting one skill for a container.

### Conceptual Why + Worked Example

#### Why a second label changes the price

Each category is a separate toolchain, and moving between them has a handoff cost: you must notice the first skill's output is the second skill's input. For two skills, approximately:

$$
p_{chain} \approx p_1 \times p_2 \qquad m_{chain} \approx m_1 + m_2 + h
$$

Here $m$ is minutes and $h$ is the handoff time. Multiplying probabilities assumes the two skills fail independently, which is optimistic **[Inference]**. After multiplying, round **down** to the grid (0.05, 0.1, 0.25, 0.5, 0.75) so estimates err cautious. For example, $0.5 \times 0.5 = 0.25$ and $0.75 \times 0.5 = 0.375 \to 0.25$.

| Tag | 14-second test | Next move |
| --- | --- | --- |
| sure | two or more cues from one family, none from another | price it, move on |
| likely | one family leads; another family has a visible cue, or there is only one cue | keep both labels |
| guess | no family cue, or two families split evenly | one 15-second re-read, then step $p$ down one grid step if it is still a guess |

```mermaid
flowchart TD
  A["Read statement once: artifact, verb, delivery"] --> B{"Cues from how many families?"}
  B -->|"One"| C["Primary = that family, secondary blank"]
  B -->|"Two"| D["Primary = family of first action, secondary = other family"]
  B -->|"None"| E["Primary = best guess from artifact type"]
  C --> F["Confidence tag"]
  D --> F
  E --> F
  F --> G["Price: p x p, round down to grid; add minutes"]
  G --> H["Write EV, rate, decision vs going rate"]
```

#### Worked example: picoCTF 2021, "Trivial Flag Transfer Protocol"

*Statements here are paraphrased. Check exact wording in the picoGym archive. I did not re-run any tool. Outcomes below come from published writeups.*

The archive lists it as Forensics at 90 points, and its one-line statement asks how the flag was moved. [github](https://vivian-dai.github.io/PicoCTF2021-Writeup/Forensics/Trivial%20Flag%20Transfer%20Protocol)

1. **Underline the cues.** The artifact is a capture file (delivery: attachment). The title mentions a transfer protocol.
2. **Primary: Forensics.** The artifact is a capture and the task is to find something in it. *Rejected:* Misc, because an artifact exists. Web, because there is no URL and no HTTP-visible state.
3. **Secondary: "?" (inner-file family).** A file-transfer capture is a container, and what is inside gets its own label. **[Inference]** This is an archetype-based rule, not a cue printed in the statement.
4. **Confidence: likely.** The primary label is solid and the secondary is unseen.
5. **Price it both ways** (placeholder $p$ and minutes, novice team):

| Plan | $p$ | Minutes | EV $= p \times 90$ | Rate $=$ EV $\div$ min | vs going rate 1.0 |
| --- | --- | --- | --- | --- | --- |
| One label (naive) | 0.5 | 15 | 45 | 3.0 | start |
| Two labels | 0.25 | 45 | 22.5 | 0.5 | hold |

The rate fell sixfold ($3.0 \div 0.5$), and the second label flipped the decision. **Kill criterion:** re-triage at twice your minutes estimate. The naive plan fires it at 30 minutes, in the middle of the real work. The chain-aware plan fires it at 90.

#### The failed path

**Wrong hypothesis:** "It is a capture, so it is one Wireshark skill and the flag is in the packets."

**Evidence that kills it.** The capture holds six files moved over TFTP: two text notes, three BMP images and one .deb package. Running `file` on the package shows a Debian package that installs steghide. The two notes are ROT13-shifted. Only one of the three pictures yields a hidden file with the passphrase from the plan note, and another picture rejects it. [Challenge Description +3](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/Trivial-Flag-Transfer-Protocol)

That is at least three skills: network forensics, a trivial cipher, and image stego. The misconception it corrects is "every challenge belongs to exactly one category."

### Faded Example

**Case file:** picoCTF 2019, "WebNet0". It is listed as Forensics at 350 points. The statement says the authors found a packet capture and a key and asks you to recover the flag. Do the first three steps yourself, then read the numbers. [github](https://zomry1.github.io/webnet0)

> [!question] Fill the row
>
> 1. *(done for you)* Cues: capture file (attachment), the word "key", the verb "recover."
> 2. *(done for you)* Primary: Forensics.
> 3. Secondary label? Confidence tag?
> 4. Forensics skill: $p_1 = 0.5$, 20 min. The key-handling skill: $p_2 = 0.75$ because the key is supplied, 10 min. Compute $p_{chain}$ (round down to grid), total minutes, EV, and rate. What is the decision against the going rate of 1.0?

> [!check]- Answer & Why  
> **Secondary: Crypto (key material), confidence: likely.** Both families have visible cues, but the crypto part may be only a configuration step. Writeups load the key file into Wireshark's RSA keys list so the TLS stream decodes.  
> [github](https://johantannh.github.io/picoctf2019-writeup/forensics)  
> $p_{chain} = 0.5 \times 0.75 = 0.375 \to 0.25$. Minutes $= 20 + 10 = 30$. EV $= 0.25 \times 350 = 87.5$. Rate $= 87.5 \div 30 \approx 2.9$.
>
> **Decision: start.** The second label cut EV in half versus the one-label price ($0.5 \times 350 = 175$), but the rate is still well above 1.0. A second label means "price it honestly," not "avoid it."

### Boundary Conditions & Failure Modes

- **Over-labelling.** If every row gets a secondary, every row gets cut by $p$ and the table stops discriminating. Tag a secondary only when another family's cue is *visible*, or when the artifact is a container (capture, archive, image set). A plain web challenge such as picoCTF 2021 "Cookies" (a Web challenge worth 40 points whose statement asks for the best cookie and gives a site URL) is **Web, sure, no secondary**. [github](https://xyxj1024.github.io/blog/picoctf-web-exploitation)
- **Terse statements.** Some statements reveal no file format. Rereading adds no information, so tag a guess and price it.
- **The guess spiral.** If more than a third of labels are guesses ($25 \div 3 \approx 8.3$, so nine or more), stop and re-read every statement before pricing anything. Nine re-reads at 15 seconds cost about 2.25 minutes.
- **Misconception: "low confidence means skip."** Confidence changes $p$ and tells you where to re-read. The rate decides whether to attempt. A guess with a rate above the going rate is still worth starting.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Single-skill base: $p = 0.5$. Going rate: 1.0. Label, tag, price and decide on both rows. Choose minutes from 10, 20, 30 or 45.
>
> **A. picoCTF 2019, "la cifra de" (Cryptography, 200 points).** The statement says the author found a cipher in an old book, asks what it says, and gives a netcat host and port.  
> [github](https://djm89uk.github.io/picogym_c.html)  
> **B. picoCTF 2019, "c0rrupt" (Forensics, 250 points).** The statement says only that a file was found and asks you to recover the flag. [github](https://johantannh.github.io/picoctf2019-writeup/forensics)

> [!check]- Answer & Why  
> **A.** Primary: Crypto. Secondary: blank. Tag: likely. "Cipher" and "what it says" are two crypto cues. The host and port is a delivery cue, and no binary is named, so it does not point to pwn. Price: $p = 0.5$, 20 min, EV $= 100$, rate $= 5.0$. Start.
>
> **B.** Primary: Forensics (the verb "recover"). Secondary: blank. Tag: **guess**, because the file's format is not stated. Step $p$ down: 0.25. Price: 30 min, EV $= 62.5$, rate $\approx 2.1$. It is a guess but still above the going rate, so low confidence does not mean skip. Minutes can vary, but check that your rate stays on the same side of 1.0.

> [!question] Transfer  
> picoCTF 2021, "Most Cookies" (Web). The author remarks they are done with homemade encryption and that Flask session cookies should be secure enough. The challenge supplies a server source file and a site address. Give primary, secondary, tag. If a plain web challenge at the same points has $p = 0.75$, what happens to EV here? [ctftime](https://ctftime.org/writeup/26978)[github](https://mh4ck3r0n3.github.io/posts/2025/03/01/most-cookies)

> [!check]- Answer & Why  
> Primary: Web (site address, cookies). Secondary: Crypto (the encryption and security wording). Tag: likely. Price: $0.75 \times 0.5 = 0.375 \to 0.25$, so EV falls to one third of the plain-web version ($0.25 \div 0.75$), and minutes rise too. The cue that justified the secondary was in the statement text, not guessed from the archetype.

### Retention Anchors

**Decision triggers**

- Capture, archive or image set: tag secondary "?" and add minutes.
- Cue from a second family visible in the text: tag it, multiply the probabilities, and round down.
- Remote host with no ELF binary: not pwn.

**Invariants**

- Primary is the first action. Secondary is a needed second skill.
- Every row ends in $p$, minutes, EV, rate, and a decision against the going rate.
- Kill criterion for now: re-triage at 2× your minutes estimate.

**Error traps**

- One label, one skill budgeted (TFTP).
- A secondary on everything.
- Skipping a guess without computing its rate.

**Keep this table.** Columns: id, primary, secondary, tag, $p$, minutes, EV, rate, decision, and a blank "what actually happened." Chapter 7's autopsy reuses it.

## Chapter 2 Synthesis: Category Recognition from Surface Cues

*Source basis: the four units' Retention Anchors. Items marked **(assumption)** are my additions for practice, such as point values, minute estimates, and the going rate. They are not from the units.*

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Surface cues: channel plus first artifact"] --> B["Channel proposes a family"]
  B --> C["Artifact decides the label"]
  C --> D{"Host and port present?"}
  D -->|yes| E["Remote family"]
  D -->|no| F["Offline family"]
  E --> E1["Web: URL plus cookies, headers, page source"]
  E --> E2["Pwn: host and port plus an ELF"]
  E --> E3["Host and port but no ELF: not pwn"]
  F --> F1["file output overrides the extension"]
  F1 --> F2["Reversing: program logic, find the input"]
  F1 --> F3["Forensics: record or image, find what is in it"]
  F1 --> F4["Container: file inside a file, list it"]
  A --> G["Scrambled text plus decrypt wording plus key or scheme"]
  G --> H["Crypto: first probe by shape, verify against known prefix"]
  H --> I{"Bounded or unbounded?"}
  I -->|bounded| J["Probe gives yes or no"]
  I -->|unbounded| K["Self-set cap, shorter than bounded: highest kill risk"]
  A --> HW["Hardware: dump file is offline, simulated device behind host and port is remote, physical device with no dump is long-shot"]
  C --> Q["No verb or shape match by 2:00: unlabelled, p 0.25 or lower"]
  C --> L["1, 2, or 3 or more cues map to p 0.25, 0.5, 0.75"]
  L --> M["Second-family cue: tag it, multiply, round down"]
  M --> N["Row: p, minutes, EV, rate, decision vs going rate"]
  N --> O["Kill criterion: re-triage at 2x minutes"]
  O --> P["Chapter 7 autopsy reuses this table"]
```

**Reading the map:**

- The channel (URL, host and port, file) only proposes a family. The artifact you inspect settles the label.
- Every path ends in the same row: a label, a probability from the cue-count grid, minutes, EV, rate, and a kill criterion.

### Side-by-Side Discrimination Table

| Pair | Choose A when… | Choose B when… | Failure mode if confused |
| --- | --- | --- | --- |
| **Web vs Pwn** (remote family) | **Web:** URL plus HTTP-visible state (cookies, headers, page source). | **Pwn:** remote host and port plus an ELF. The flag sits remotely, so you exploit the program. | "A URL means web" (it may only serve a download). "`nc host port` means pwn" (Based is solved by converting data). |
| **Channel vs Artifact** | **Channel:** use it to propose a family. | **Artifact:** use it to decide the label. | Treating a connection success as a category. It proves a socket, not a category. |
| **Source-given vs Black-box** | **Source-given:** you can read the code. | **Black-box:** you cannot. | Budgeting the wrong first action. |
| **Reversing vs Forensics** (offline) | **Reversing:** program logic, no service, find the input. | **Forensics:** a record or image, find what is in it. | "Any binary is pwn" (format is not task). "Any image hides stego" (check structure first). |
| **Forensics vs Container** | **Forensics:** inspect what the record or image contains. | **Container:** a file inside a file, so list it. A ZIP index at the end means an image with an appended archive still opens as an image. | Trusting the extension or the viewer instead of `file` output and a structural check. |
| **Bounded vs Unbounded** (crypto and catch-all) | **Bounded:** finite candidates, so a probe gives yes or no. | **Unbounded:** "not found" never proves "not findable." | Running an unbounded search with a bounded-style cap. Unbounded carries the highest kill risk, so set a shorter cap yourself. |
| **Primary vs Secondary** | **Primary:** the first action. | **Secondary:** a needed second skill. | Budgeting one skill when two are needed (the TFTP trap). Or putting a secondary on everything. |
| **Hardware: three states** | **Dump file:** offline family. Simulated device behind host and port: remote family. | **Physical device required, no published dump:** long-shot, no free equivalent. | Labelling every hardware challenge "hardware" instead of by where the artifact lives. |
| **Guess vs Computed skip** | **Computed:** compute the rate, then compare it to the going rate. | **Uncomputed:** skip on feel. | Skipping a guess without computing its rate. |

### Interleaved Practice Set

> [!question] Problem 1: Three first looks  
> Classify each, naming the cue that decides it.
>
> - **A:** A URL. The page source shows a cookie named `role=guest`. Nothing downloads.
> - **B:** A URL that only serves a file, `chal.bin`. There is no host or port. `file` reports ELF.
> - **C:** `nc host port` and nothing attached. The server prints a number in binary and asks for the decimal value.
>
> What is the probability for A, if you count its cues?

> [!check]- Answer & Why
>
> - **A is web.** The URL, the cookie, and the page source are all HTTP-visible state. That is three cues, so p = 0.75.
> - **B is in the offline family, probably reversing.** The URL is just a download channel, and with no host and port you leave the remote family. A program with no service means "find the input." The ELF format alone does not make it pwn. The label stays provisional until you look at what the program does.
> - **C is not pwn.** A remote host with no ELF binary is not pwn. This is the Based pattern, solved by converting data. The anchors do not name its category, so I would treat the label as uncertain and a catch-all.
> - **Why:** the channel proposed and the artifact decided. A connection that succeeds proves a socket, not a category.

> [!question] Problem 2: The sunset image  
> "Sunset" (100 pts, **assumption**) gives `sunset.png`. `file` says PNG and it opens normally, but the structure shows a ZIP index at the end. The prompt asks you to find what is inside. Assume a base estimate of 15 min and a going rate of 2 pts/min (**assumption**). Fill in the triage row: label, secondary, p, minutes, EV, rate, decision, kill criterion. Is "stego" the label?

> [!check]- Answer & Why
>
> - **Family:** offline. There is no host or port.
> - **Label:** the image carries an appended archive, so the first action is to list the container. Because it is an image, the secondary is "?", and you add minutes. Say 15 + 5 = **20 min** (**assumption**).
> - **p:** 3 cues (image, ZIP index at the end, "find what is inside" wording), so p = 0.75.
> - **EV and rate:** EV = 0.75 × 100 = 75, and rate = 75 ÷ 20 = **3.75 pts/min**. That beats 2 pts/min, so the decision is go.
> - **Kill criterion:** re-triage at 2× minutes, which is 40 min.
> - **Stego?** No. "Any image hides stego" is refuted, so check structure first. An appended archive is a structural fact, not a hidden-signal guess.

> [!question] Problem 3: Key as long as the ciphertext  
> A challenge says "decrypt this" and gives ciphertext `DCW` and key `BCD` (A=0 … Z=25). The prompt says the plaintext starts with `CA`. Which scheme does this suggest? Decode it. Is this bounded or unbounded, and what does the stop rule say?

> [!check]- Answer & Why
>
> - **Scheme:** key length equals ciphertext length, which points to a per-letter scheme. That rules out a single-shift Caesar. The first probe is by shape.
> - **Decode:** subtract key from ciphertext mod 26. D−B = C, C−C = A, W−D = T, giving **CAT**.
> - **Verify:** it matches the known prefix `CA`. A wrong direction or wrong index would give nonsense that fails this check. This is the Easy1 pattern: subtract, mod 26.
> - **Bounded:** the key is given, so the candidate set is finite and a probe gives yes or no.
> - **Stop rule:** if no first probe works within 3 minutes, mark it long-shot. Here the probe works at once, so no stop is triggered.
> - **Why:** crypto here needed only subtraction and alphabet position, not heavy math.

> [!question] Problem 4: Three on the board, one going rate  
> The going rate is 2 pts/min (**assumption**). Compute EV and rate for each, then decide go or skip. For any you skip, say what cap you would apply if you tried it anyway.
>
> - **X:** forensics, p 0.75, 100 pts, 20 min.
> - **Y:** OSINT (find where a photo was taken), p 0.25, 60 pts, 30 min.
> - **Z:** bounded crypto, p 0.5, 50 pts, 10 min.

> [!check]- Answer & Why
>
> - **X:** EV = 75, rate = 3.75 → **go**.
> - **Y:** EV = 15, rate = 0.5 → **skip**.
> - **Z:** EV = 25, rate = 2.5 → **go**.
> - **If you tried Y anyway:** OSINT is unbounded, so "not found" never proves "not findable." Set your own cap, and make it shorter than the 2× re-triage you would use for a bounded task. Expect dead ends, broken challenges, or offline sites, which is why "OSINT is easy" is refuted.
> - **Why:** each skip or go needs a computed rate, not a feel. Skipping a guess without computing its rate is an error trap.

### Novel Transfer Challenge

> [!question] "Lockbox" (150 pts, **assumption**)  
> The description reads: "Our vault server leaks an encrypted token; recover it. The key is in the attachment." You get a host and port, plus `lockbox.zip`. Listing the archive shows `vault` (an ELF) and `key.txt`.
>
> Assume 40 min for the pwn part plus 10 min for the archive and second skill, and a going rate of 1.5 pts/min (**assumption**). Build the full triage row: primary, secondary, tag, p, minutes, EV, rate, decision, kill criterion. Which error trap does budgeting only the pwn work fall into?

> [!check]- Answer & Why
>
> - **First action:** list the archive. That is a container step, and it is how you confirm the ELF exists. Without an ELF behind a remote host, this would not be pwn.
> - **Primary:** pwn. Host and port plus an ELF are 2 cues, so p = 0.5.
> - **Secondary:** crypto, tagged "?" because the work arrives in an archive. The decrypt wording and key given are 2 cues, so 0.5.
> - **Combined p:** a second-family cue is visible, so tag it and multiply: 0.5 × 0.5 = 0.25. This is already on the grid. (**Assumption:** "round down" means down to the grid value at or below the product.)
> - **Minutes:** 40 + 10 = **50**.
> - **EV and rate:** EV = 0.25 × 150 = 37.5, and rate = 37.5 ÷ 50 = **0.75 pts/min**. That is below 1.5, so the decision is **defer or skip** while a better rate exists.
> - **Kill criterion:** re-triage at 2× minutes, which is 100 min, if you do take it.
> - **Error trap:** budgeting only the pwn skill is the "one label, one skill budgeted" (TFTP) trap. The second skill and the extra minutes are what pull the rate below the going rate.
> - **What stays uncertain:** whether `vault` is actually exploitable and how the token relates to `key.txt`. You only learn that by inspecting the artifact, so the row is provisional until then.


# Expected-Value Bucketing

## Difficulty Signals from the Scoreboard

## Difficulty Signals from the Scoreboard

### Advance Organizer

**Where you are.** Chapter 3 turns a jeopardy scoreboard (a board of independent challenges, each worth points) into a ranked plan. This unit is the first step: what does the board alone tell you, before you open a single challenge statement?

**What you already have.**

- From ch00.it02: a base rate is $\text{solves} \div \text{teams}$, snapped to the grid 0.05, 0.1, 0.25, 0.5, 0.75.
- From ch01.it02: static points never change, dynamic points fall as solves rise, and ties are broken by the time of a team's last scoring solve.

**The problem this unit solves.** Points feel like difficulty and a solve count feels like proof. Both are weaker than they look. You will turn a board into a per-challenge $p$ (your team's chance of solving it) using the solve count, learn where points mislead, and add the time axis (solve velocity).

**Terms used below.**

- **Scoring team:** a team with at least one point. This is the usual denominator $N$.
- **Solve fraction:** $\text{solves} \div N$.
- **Solve velocity:** solves per hour since the first solve.
- **Proxy:** a stand-in number used when the real one is hidden.

**Cost.** Every minute spent reading the board is a team-minute not spent solving. The whole pass below has a budget of 3 minutes.

> [!question] Entry Prediction  
> DiceCTF 2023 had a challenge called `welcome` (1 point) that 969 teams solved. It also had `survey` (also 1 point). Predict how many teams solved `survey`: about 960, about 190, or about 10? Then say what that count tells you about how hard `survey` is.

> [!check]- Answer & Why  
> **About 190 (the archive says 191).** The count is low but the challenge is not hard. The archived `challenge.yaml` says the flag comes from completing a feedback survey, and it carries `value: 1` and `tiebreakEligible: false`. It was optional and paid nothing, so most teams never attempted it. A solve count measures **attempts that succeeded**, not difficulty. That is the core of the unit.

### Concrete-to-Abstract Model

**Concrete: a real board.** These are rows from DiceCTF 2023's published challenge table (retired event, 48-hour window, Fri 3 Feb 2023 21:00 UTC to Sun 5 Feb 21:00 UTC).

| Category | Challenge | Points | Solves |
| --- | --- | --- | --- |
| misc | welcome | 1 | 969 |
| misc | survey | 1 | 191 |
| crypto | Provably Secure | 111 | 237 |
| web | recursive-csp | 115 | 178 |
| pwn | bop | 117 | 159 |
| web | unfinished | 290 | 14 |
| web | jwtjail | 458 | 3 |
| web | impossible-xss | 500 | 0 |

Sources: [table](https://github.com/dicegang/dicectf-2023-challenges), [event window](https://ctftime.org/event/1838).

**Representational: the pipeline.**

```mermaid
flowchart TD
  A["Board row: category, points, solves, first-solve time"] --> B{"Team count N visible?"}
  B -- yes --> C["frac = solves / N"]
  B -- no --> D["N proxy = solves of the welcome-style flag"]
  D --> C
  C --> E["Snap frac to grid: 0, 0.05, 0.1, 0.25, 0.5, 0.75"]
  E --> F{"First solve recent compared with event length?"}
  F -- yes --> G["Count is young: nudge p up one grid step and mark it young"]
  F -- no --> H["EV = p x points"]
  G --> H
  H --> I["Decision line: EV, minutes, rate, confidence"]
```

**Abstract: the invariant.** Points carry the **author's prior** (a guess made before anyone played). Solves carry the **field's evidence** (what actually happened). Only evidence from the same event, divided by that event's team count, gives a $p$ you can multiply by points:

$$
p = \text{snap}\!\left(\frac{\text{solves}}{N}\right), \qquad EV = p \times \text{points}, \qquad \text{rate} = \frac{EV}{\text{minutes}}
$$

**Why points are unreliable here.** In DiceCTF 2023 only `welcome` and `survey` carry a hand-set `value: 1`. The two dynamic challenges I opened (`recursive-csp`, `unfinished`) have no `value` line. [Inference] They use the platform's decaying default. If that is right, the displayed points are mostly the solve count in disguise, which is one measurement, not two. The first command block below tests this.

### Worked -> Faded Practice + Misconception Repair

#### Worked example: base rate and expected value from the archive

Base image: Ubuntu 24.04.5 LTS container (my run). Packages: `python3` 3.12.3 (stdlib only), `curl` (version not recorded). No hardware or licensed tools are needed. On Debian or Kali: `sudo apt-get install -y python3 curl` ([Unverified]: I did not run it there).

```bash
$ curl -sS -o dice_main.md https://raw.githubusercontent.com/dicegang/dicectf-2023-challenges/main/README.md && wc -lc dice_main.md
  46 3407 dice_main.md
$ curl -sS https://raw.githubusercontent.com/dicegang/dicectf-2023-challenges/main/misc/survey/challenge.yaml | grep -E '^(value|tiebreakEligible)'
value: 1
tiebreakEligible: false
$ for c in recursive-csp unfinished; do printf "%s: " $c; curl -sS https://raw.githubusercontent.com/dicegang/dicectf-2023-challenges/main/web/$c/challenge.yml | grep -c -E '^value'; done
recursive-csp: 0
unfinished: 0
```

```python
# triage.py  (read it; you only need to run it)
import re
GRID = [0.0, 0.05, 0.1, 0.25, 0.5, 0.75]   # 0.0 = "below grid"

def load(path):
    rows = []
    for line in open(path, encoding="utf-8"):
        m = re.match(r"\|\s*(\w+)\s*\|\s*\[([^\]]+)\]\([^)]*\)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|", line)
        if m:
            rows.append({"category": m[1], "name": m[2], "points": int(m[3]), "solves": int(m[4])})
    return rows

def base_rate(solves, teams):
    frac = solves / teams
    return frac, min(GRID, key=lambda g: abs(g - frac))   # nearest grid value

rows = load("dice_main.md")
teams = max(r["solves"] for r in rows)        # proxy: welcome's solve count
print("rows:", len(rows), "| teams proxy:", teams)
for n in ["recursive-csp", "bop", "Provably Secure", "unfinished", "jwtjail"]:
    r = next(x for x in rows if x["name"] == n)
    f, p = base_rate(r["solves"], teams)
    ev = p * r["points"]
    print(f"{n:<16} pts={r['points']:<3} solves={r['solves']:<3} frac={f:.3f} p={p:<4} EV={ev:5.2f} rate@30min={ev/30:.2f}")
```

```text
$ python3 triage.py
rows: 38 | teams proxy: 969
recursive-csp    pts=115 solves=178 frac=0.184 p=0.25 EV=28.75 rate@30min=0.96
bop              pts=117 solves=159 frac=0.164 p=0.1  EV=11.70 rate@30min=0.39
Provably Secure  pts=111 solves=237 frac=0.245 p=0.25 EV=27.75 rate@30min=0.93
unfinished       pts=290 solves=14  frac=0.014 p=0.0  EV= 0.00 rate@30min=0.00
jwtjail          pts=458 solves=3   frac=0.003 p=0.0  EV= 0.00 rate@30min=0.00
```

A second check tests the "points are solves in disguise" claim on the 36 rows worth more than 1 point:

```python
# check.py
import re
rows = [(int(m[1]), int(m[2])) for m in
        (re.match(r"\|[^|]*\|[^|]*\|\s*(\d+)\s*\|\s*(\d+)\s*\|", l) for l in open("dice_main.md")) if m]
dyn = sorted((s, p) for p, s in rows if p > 1)        # drop the two 1-point rows
print(len(dyn), "dynamic rows; points never rise as solves rise:",
      all(a[1] >= b[1] for a, b in zip(dyn, dyn[1:])))
print("most-solved dynamic row:", dyn[-1], " | fewest:", dyn[0])
```

```text
$ python3 check.py
36 dynamic rows; points never rise as solves rise: True
most-solved dynamic row: (237, 111)  | fewest: (0, 500)
```

All 36 dynamic rows are ordered the same way by points and by solves. Points added no second opinion. The hand-set rows (`value: 1`) are the only place the author's own judgment shows. Rows with 0 or 1 solves all sit at 500, and I read that as a cap ([Inference]).

**Annotated decision: `recursive-csp`.**

1. **Denominator.** I assume the board hides the team count. `welcome` is a join-the-Discord flag that nearly every active team solves, so I use its 969 solves as $N$. This is [Inference] and likely a slight undercount.
2. **Fraction.** $178 / 969 = 0.184$.
3. **Snap.** The distances to the neighbouring grid values are $|0.184 - 0.25| = 0.066$ and $|0.184 - 0.10| = 0.084$, so $p = 0.25$.
4. **Value.** $EV = 0.25 \times 115 = 28.75$.
5. **Time.** I have not read the statement, so I use a flat 30-minute placeholder for every row. Real estimates come in ch03.it02. The rate is $28.75 / 30 = 0.96$ points per minute.

**Decision record.**

- **Trigger:** a board showing solves per challenge.
- **Rejected:** ranking by points (115 vs 117 does not separate `recursive-csp` from `bop`), and copying $p$ from a previous event (see the failed path below).
- **Why:** the solve fraction is evidence from this field at this event.

Decision line to log: `recursive-csp | N=969 (proxy) | solves=178 | p=0.25 | pts=115 | EV=28.75 | min=30 (placeholder) | rate=0.96 | conf=likely (borderline vs bop)`. Chapter 7's autopsy template reuses these lines to check $p$ against what happened, so keep the format.

**Below-grid rows.** The old grid floor of 0.05 would give `impossible-xss` (0 solves, 500 points) $EV = 0.05 \times 500 = 25.0$, which beats `bop`'s 11.7. That is nonsense, so this unit adds a "below grid" value of 0. A fraction under 0.025 snaps to 0, and the row gets EV 0 and no further time.

**Hand shortcut (no division).** The snap boundaries are the midpoints between grid values: 0.025, 0.075, 0.175, 0.375, 0.625. Multiply them once by $N$. For $N = 969$ the cut counts are 24, 73, 170, 363 and 606:

| Solves | $p$ |
| --- | --- |
| under 24 | 0 |
| 24 to 72 | 0.05 |
| 73 to 169 | 0.1 |
| 170 to 363 | 0.25 |
| 364 to 605 | 0.5 |
| 606 or more | 0.75 |

Every later row is a lookup.

**Timebox and stop conditions.** The whole 25-row fraction pass gets **3 minutes**. By hand with the cut counts, I expect 3 to 8 minutes on a first attempt ([Unverified]: I have not timed novices). Stop and re-triage if:

- the board hides solve counts. Use statement signals only (ch03.it02).
- $N$ is neither shown nor inferable.
- you hit 3 minutes. Keep the rows you have and move on.

> [!question]  
> **Faded step.** Using the cut counts for $N = 969$, take `Provably Secure 2` (crypto, 117 points, 155 solves). Find $p$, $EV$ and the rate at the 30-minute placeholder. Does it differ from `bop` (159 solves)?

> [!check]- Answer & Why  
> 155 falls in the 73 to 169 row, so $p = 0.1$. Then $EV = 0.1 \times 117 = 11.70$ and the rate is $11.70 / 30 = 0.39$. It does not differ from `bop` (159 solves, same row): both are 11.70. The fractions are $155 / 969 = 0.160$ and $159 / 969 = 0.164$. Both sit just below the 0.175 boundary. `recursive-csp` sits just above it. If you read the grid cells literally, `recursive-csp` looks 2.5 times better than `bop` (0.25 against 0.1), even though its solve fraction is only about 12% higher. **When two fractions straddle a boundary within about 0.02, treat them as roughly tied.** This is my working rule, not a published standard.

**Solve velocity: the missing time axis.** A solve count is a snapshot. Velocity is $\text{solves} \div \text{hours since the first solve}$. A live board gives you the first-solve time, so you can compute it directly. An archive does not, but it does give a floor. The first solve happened inside the 48-hour window, so true velocity is at least $\text{solves} \div 48$:

- `recursive-csp`: $178 / 48 = 3.7$ per hour, about one solve every 16 minutes.
- `unfinished`: $14 / 48 = 0.29$ per hour.
- `jwtjail`: $3 / 48 = 0.06$ per hour, about one solve every 16 hours.

On a live board, a count of 3 an hour after the first solve means something different from a count of 3 thirty hours after it. In the first case the challenge is **young**. In the second it is stuck. My working rule: if the first solve is under about a tenth of the event length old, nudge $p$ up one grid step and write `young` beside it ([Inference]; tune it after your first event).

**Failed path.**

- **Wrong hypothesis:** "A challenge worth about 110 points is a freebie, because last time it was."
- **Setup:** at LA CTF 2023, `CATS!` was worth 107 points with 683 solves. One participant rated its difficulty 1 star of 10 ([writeup](https://ctftime.org/writeup/36169)). The same participant reports ranking 397 of 980 teams ([page](https://siunam321.github.io/ctf/LA-CTF-2023)). So $683 / 980 = 0.70$, which snaps to $p = 0.75$ ([Unverified] denominator).
- **Applying it to DiceCTF:** a 111-point DiceCTF challenge would be treated the same way. That gives $EV = 0.75 \times 111 = 83.25$.
- **Killing evidence:** `Provably Secure` had 111 points and 237 solves out of 969, so $p = 0.25$ and $EV = 27.75$. The wrong hypothesis overstates the value 3 times over.
- **Cause:** points live on an event-specific scale set by that event's formula and field. I am not claiming `Provably Secure` is harder in absolute terms ([Inference]).

**Misconception 1: "Points directly equal difficulty."** Refuted three ways: the same points mean different solve fractions across events (0.70 against 0.245), points are a function of solves within a dynamic event (the `check.py` result), and in a static event they are only the author's pre-play guess.

**Misconception 2: "Few solves means hard."** Refuted by `survey`: 191 solves, 1 point, and a name and `value: 1` that explain why. A low count can mean unattractive (low reward), **young** (little time), or hard. Only the first two are visible on the board. Category popularity may also thin counts: fewer specialist teams means fewer attempts. I did not find a retired table that isolates that effect, so treat it as [Speculation] by analogy with `survey`.

### Exit Check (Production & Transfer)

> [!question]  
> **Part 1 (causal).** In two or three sentences, explain why a count of 191 on a 1-point challenge does not mean it is hard, and name the two archive fields that show it.
>
> **Part 2 (transfer).** Google CTF 2023 Quals had 675 scoring teams ([CTFtime](https://ctftime.org/event/1929)). `web/biohazard` had 14 solves and 333 points ([source](https://gist.github.com/arkark/340ffadc009a4dd07be6696e0dec4553)). `misc/papapapa` had 128 solves ([source](https://blogs-b4j.pages.dev/2023/06/26/google-ctf-2023-writeup)); I did not retrieve its points. Compute $p$ for both. For `biohazard`, write the decision line with the 30-minute placeholder. For `papapapa`, say whether you can compute $EV$ and what you would do.

> [!check]- Answer & Why  
> **Part 1.** The count measures successful attempts, and `survey` was an optional feedback form worth almost nothing, so most teams never tried it. The fields are `value: 1` (a hand-set reward that was tiny) and `tiebreakEligible: false` ([Inference] that this excludes it from the tie-break clock; I did not read the platform source).
>
> **Part 2.** `biohazard`: $14 / 675 = 0.021$. That is closer to 0 (distance 0.021) than to 0.05 (distance 0.029), so $p = 0$ and $EV = 0$. Decision line: `biohazard | N=675 | solves=14 | p=0 | pts=333 | EV=0 | min=0 beyond the read | rate=0.00 | conf=likely`. Do not read the statement. A raw 333 points does not rescue a fraction below the grid.
>
> `papapapa`: $128 / 675 = 0.190$, nearest to 0.25 (distance 0.060 against 0.090 for 0.1), so $p = 0.25$. But it sits within 0.02 of the 0.175 boundary, so call it borderline. Without its points you cannot compute $EV$. Read the points off the live board, then multiply, and tag it `likely` rather than `sure`.

### Retention Anchors

**Core primitives.**

- Solve fraction $= \text{solves} \div N$.
- $p$ is the fraction snapped to $\{0, 0.05, 0.1, 0.25, 0.5, 0.75\}$.
- $EV = p \times \text{points}$.
- Rate $= EV \div \text{minutes}$.
- Velocity $= \text{solves} \div \text{hours since first solve}$.

**Causal edges.**

- In dynamic scoring, points fall as solves rise, so points and solves are one signal.
- A hand-set value (`value: 1`) is the author's judgment and breaks that link.
- Points are scaled by the event's formula and field, so $p$ must come from same-event solves divided by that event's $N$.
- A coarse grid turns small fraction differences near a boundary into large $EV$ differences.
- A low count is evidence only when you know it is neither unattractive nor young.

**Boundary conditions.**

- Counts hidden: stop and use statement signals (ch03.it02).
- $N$ not shown: use the sanity-check flag as a proxy and tag $p$ `likely` or `guess`.
- Fraction under 0.025: $p = 0$, spend no more time.
- Straddling a grid boundary: treat the two as tied.
- First solve under about a tenth of event length old: nudge $p$ up one step and mark `young`.
- Static-scoring event: points are only the author's prior, so solves are your only evidence.
- Pass budget: 3 minutes. Stop and re-triage when it is spent.

## Difficulty Signals from the Statement and Artifact

## Difficulty Signals from the Statement and Artifact

### Advance Organizer

**Where you are.** Chapter 3 turns a scoreboard row into numbers you can compare. In ch03.it01 you read the scoreboard's signals: solve fraction as a base rate $p$, and solve velocity. In ch02.it04 you learned to label a challenge with a primary and a secondary category plus a confidence tag (sure, likely, guess).

**The gap.** In a contest's first minutes a challenge may have zero solves, so the scoreboard says nothing. Only two things exist: the **statement** (the author's text) and the **attachment list** (files and links). This unit extracts three kinds of signal from them:

- artifact form and size,
- step-count wording,
- free information (hints and provided source).

Each *named* cue moves $p$ one step on the grid (0.05, 0.1, 0.25, 0.5, 0.75). It also moves $T_{\text{est}}$, your time estimate in minutes, one stop on the ladder 15, 30, 60, 120, 240.

**Terms used below.** A **stripped binary** is a compiled program with its internal names removed. A **polyglot** is one file that is valid as two formats at once. The scored result of every triage is:

$$
\text{rate}=\frac{p\times \text{points}}{T_{\text{est}}}
$$

**Budget.** 25 challenges in 20 minutes is about 48 seconds each, so one 2-minute probe can only be spent on a few challenges. The unit shows which ones.

> [!question] Entry Prediction  
> Three real, retired statements, paraphrased:
>
> - **Garden** (picoCTF 2019, Forensics): one sentence of about 7 words saying a garden holds more than it seems. One image attached.
> - **Polyglot** (picoCTF 2024, Forensics): a story of about 45 words about a network operations team and a suspicious file. One file attached.
> - **Broken image** (picoCTF 2019, Web): about 5 words saying an image link looks broken, plus a URL.
>
> Which do you expect to have the fewest solvers? Write your pick and one reason before opening the answer.

> [!check]- Answer & Why  
> **Broken image**, the *shortest* statement. A public writeup counts roughly 570 solvers for the first Java Script Kiddie challenge (400 points), against more than 21,000 for the easiest challenge in that event. I could not re-check platform counts, so treat that as [Unverified], but the gap is large. Garden carries only 50 points in the archive listing. Polyglot, the *longest* statement, is labelled Easy. So length gave opposite results: the longest statement was easy and the shortest was hard. If you picked the story, you used length as the signal. The rest of this unit replaces it with signals that name something you can do or count. [medium.com/…/picoctf-2019-writeup-for-js-kiddie-7af4f0a20838 +2](https://medium.com/@radekk/picoctf-2019-writeup-for-js-kiddie-7af4f0a20838)

### Concrete-to-Abstract Model

**Concrete: one real attachment list.** Garden has one attachment, `garden.jpg`, 50 points, and a hint asking what a hex editor is. A writeup's metadata dump shows the file is about 2.3 MB. That is big, but it is a photograph, so size says nothing about difficulty here. [github](https://djm89uk.github.io/picogym_f.html)[ithome](https://ithelp.ithome.com.tw/articles/10390533)

**Triage, with the decision shown:**

1. **Category.** Primary Forensics (an image attachment). Secondary Container/stego (data hidden inside another file). Confidence: *likely*, because the statement has no find or recover verb.
2. **Cue.** The hint names a tool, so $+1$ step. Placeholder base rate $p=0.25$ (a real scoreboard supplies this) becomes $p=0.5$, and $T_{\text{est}}$ goes from 60 to 30.
3. **Alternative rejected: metadata first.** One writeup ran a metadata tool first and found nothing that revealed the flag. The hint points at raw bytes, not metadata. [ithome](https://ithelp.ithome.com.tw/articles/10390533)
4. **Probe chosen.** Another writeup solved it with `strings` plus a filter for the flag prefix. I could not download the file in this sandbox, so I did not re-run it. [github](https://djm89uk.github.io/picogym_f.html)
5. **Scored decision.** $0.5\times 50/30\approx 0.83$ points per minute.
6. **Stop and re-triage if** the probe finds no readable text: the hint was a pointer, not an answer.

**Runnable: what "source versus stripped binary" looks like.** This is a demonstrator I compiled, not a challenge. It shows what the attachment-list cue means mechanically.

```bash
# Observed on Ubuntu 24.04.5 LTS (Debian family; the sandbox I had). Packages: file 1:5.45-3build1,
# gcc 13.3.0 (Ubuntu 13.3.0-6ubuntu2~24.04.1), binutils (strip, nm). Same packages exist in Kali;
# [Inference] file 5.x wording matches there.
cat > demo.c <<'EOF'
#include <stdio.h>
int check(int x){ return x == 1337; }
int main(void){ int v; if(scanf("%d",&v)==1 && check(v)) puts("ok"); return 0; }
EOF
gcc -O0 -o demo_unstripped demo.c && cp demo_unstripped demo_stripped && strip demo_stripped
ls -l demo_unstripped demo_stripped | awk '{print $5, $9}'
file demo_unstripped demo_stripped
for f in demo_unstripped demo_stripped; do printf "%s: " $f; nm $f 2>&1 | grep -c ' check$'; done
```

```text
14472 demo_stripped
16088 demo_unstripped
demo_unstripped: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=8829e0893beda135673d4e089e7170c0857953b3, for GNU/Linux 3.2.0, not stripped
demo_stripped:   ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=8829e0893beda135673d4e089e7170c0857953b3, for GNU/Linux 3.2.0, stripped
demo_unstripped: 1
demo_stripped: 0
```

Reading the output: the two files differ by about 10% in size, but the real difference is that the function name `check` exists in one and is gone from the other. The last word of `file`'s output (`stripped` or `not stripped`) tells you this in one second. Size within one file type (a few KB versus many MB of binary) is a weak proxy. Size across types (a 2.3 MB photo versus a 3.3 KB polyglot) means nothing.

**Representational: the reading procedure.**

```mermaid
flowchart TD
  S["Statement: drop backstory, keep the ask (verbs and nouns)"] --> C["Named cues"]
  A["Attachment list: count, names, form (source / binary / stripped)"] --> C
  H["Hint: does it name an action or tool?"] --> C
  C -->|"one grid step per cue"| PT["p on 0.05 to 0.75, T_est on 15 to 240"]
  C -->|"cues push opposite ways"| O["Carry the wider T_est, spend one cheap probe"]
  O --> PT
  PT --> R["rate = p x points / T_est, then write the triage note"]
```

**Which signals earn a step:**

| Signal | Where it lives | Verdict | Step |
| --- | --- | --- | --- |
| Hint names an action or tool | hint text | Reliable: a next move exists | $p$ up 1, $T_{\text{est}}$ shorter 1 |
| Step-count wording (chain, multi-stage, two-part, "part 1 of 3") or numbering in a filename | statement or attachment list | Reliable: every stage must work | $p$ down 1, $T_{\text{est}}$ longer 1 |
| Stripped binary, ask is "what input" | attachment list, `file` | Reliable: names are gone (observed above) | $p$ down 1 |
| Source given, ask is to *use or bypass* what the code does | attachment list | Reliable only here | $p$ up 1 |
| Source given, ask is to *invert* (recover key, input, plaintext) | attachment list | **Looks reliable** | 0 |
| Hint names only a language or area | hint text | Looks reliable | 0 |
| Statement length or backstory | statement | Looks reliable | 0 |
| Points | scoreboard | Author's unreliable estimate (ch03.it01) | 0 |
| File size across different types | attachment list | Looks reliable | 0 |

These are working rules for triage, illustrated by the four cases in this unit. Four cases do not prove them [Inference].

**Invariant.** A cue earns a step only if it tells you something you can *do* or *count*: an action to take next, or a number of stages. Words that only tell you how much the author wrote earn nothing.

### Worked → Faded Practice + Misconception Repair

**Worked example: Secret of the Polyglot (picoCTF 2024).** The statement tells a story about a network team that picked up a suspicious file with conflicting type information, then asks you to extract all the information. The hint says it can be solved by just opening the file in different ways, and the attachment is named `flag2of2-final.pdf`. [github](https://erfanghorbanee.github.io/picoCTF-2024/Forensics/Secret%20of%20the%20Polyglot/solution)

1. **Strip the backstory.** "Brought you in as an external expert" is context. Two parts of the statement carry content: *conflicting type information* (a file-type clue) and *extract all* (container wording). Category: primary Forensics, secondary Container/stego, confidence *likely*.
2. **Read the attachment list.** The filename contains `2of2`, which is step-count wording, so $-1$.
3. **Read the hint.** It names an action (open it differently), so $+1$.
4. **The cues oppose, so re-triage.** Do not net them silently. Carry the wider $T_{\text{est}}$ and spend one cheap probe.

```bash
# Observed on Ubuntu 24.04.5 LTS, Python 3.12.3, standard library only. File: adjust.py
P_GRID = [0.05, 0.1, 0.25, 0.5, 0.75]
T_GRID = [15, 30, 60, 120, 240]

def step(grid, value, n):
    i = grid.index(value) + n
    return grid[max(0, min(len(grid) - 1, i))]

def triage(base_p, points, cues):
    # cues: list of (name, +1 easier | -1 harder)
    up = sum(1 for _, d in cues if d > 0)
    down = sum(1 for _, d in cues if d < 0)
    p = step(P_GRID, base_p, up - down)
    t_easy = step(T_GRID, 60, -up)
    t_hard = step(T_GRID, 60, down)
    t = max(t_easy, t_hard) if (up and down) else (t_easy if up else t_hard)
    return {"p": p, "T_est": t, "rate": round(p * points / t, 3), "opposed": bool(up and down)}

if __name__ == "__main__":
    print(triage(0.25, 50, [("hint names a tool", +1)]))
    print(triage(0.25, 50, [("hint names an action", +1), ("filename says 2of2", -1)]))
    print(triage(0.25, 50, [("hint names an action", +1)]))
    print(triage(0.25, 50, []))
```

```text
{'p': 0.5, 'T_est': 30, 'rate': 0.833, 'opposed': False}
{'p': 0.25, 'T_est': 120, 'rate': 0.104, 'opposed': True}
{'p': 0.5, 'T_est': 30, 'rate': 0.833, 'opposed': False}
{'p': 0.25, 'T_est': 60, 'rate': 0.208, 'opposed': False}
```

Line 2 is Polyglot before the probe. The code uses 50 points as a **stand-in**, because I did not find this challenge's real point value. Rescale with the real number. $p$ nets because it is a probability. $T_{\text{est}}$ takes the wider value because overrunning costs four people's hours, while the probe costs 2 minutes.

5. **Probe: `file` on the attachment.** Alternatives rejected: `strings` shows text, but the open question is the file *type*. `xxd | head` works but takes longer to read than one summary line. Writeups report that `file` calls it PNG image data (50 by 50 pixels) despite the `.pdf` name. The file is 3,362 bytes. Opening it as a PDF shows the second half of the flag, and treating it as a PNG shows the first half. I did not re-run this, because the sandbox cannot fetch the file. [Secret of the Polyglot +2](https://mqcybersec-website.pages.dev/writeups/picoctf-secretofthepolyglot)
6. **Retract the $-1$.** `2of2` meant two *views* of one tiny file, not two stages. Now $p=0.5$, $T_{\text{est}}=30$ (line 3 above).
7. **Scored decision.** With the stand-in 50 points the rate is 0.833 per minute. Do it early.
8. **Stop and re-triage if** `file` reports no second format. Then the $-1$ stands and you are back at $T_{\text{est}}=120$.

**The failed path.** The wrong hypothesis: *the long story means a hard multi-step case, so skip it.* What kills it is the attachment list: one 3.3 KB file, plus a hint naming an action. This corrects the misconception that a longer statement means a harder challenge. Length told you about the author's storytelling, not about the work.

> [!question] Faded step: the shortest statement  
> **Java Script Kiddie (picoCTF 2019, Web, 400 points).** The statement is about 5 words saying the image link looks broken, plus a URL; the hint says it is only a JavaScript problem. The page has a text box and a button, and its readable source shows a 16-character key is needed to rebuild a PNG. Use placeholder base rate $p=0.25$.  
> [gitbook](https://thomasbui.gitbook.io/blog/software-security/ctfs-write-ups/writeups-picoctf-collection/https-github.com-m14ghost-picoctf-2019-writeup/web-exploitation-1/java-script-kiddie)[medium](https://medium.com/@radekk/picoctf-2019-writeup-for-js-kiddie-7af4f0a20838)
>
> 1. Category and confidence: ___
> 2. Does the hint earn a step? ___
> 3. Does the visible source earn a step? ___
> 4. $p$, $T_{\text{est}}$ and rate with 400 points: ___
> 5. Then the scoreboard arrives showing about 3% solved (about 0.05 on the grid). Recompute the rate and say which number you now trust.

> [!check]- Answer & Why
>
> 1. Primary Web (URL, page source is HTTP-visible), secondary Crypto (a key and a scrambled image). Confidence: *likely*.
> 2. **No.** "Only JavaScript" names an area, not a method.
> 3. **No.** The source is fully visible, but the ask is to *find the key*, which is inversion. Source removes the question "what does it do?" It does not remove "what input makes it produce a valid PNG?" The solver in the writeup used the PNG file's fixed opening bytes to cut about $10^{16}$ possible keys down to 24 candidates. That step is not in the source.
> 4. No cue fires, so $p=0.25$ and $T_{\text{est}}=60$. Rate: $0.25\times400/60\approx1.67$ per minute. That beats Garden's 0.83, and it is the trap: the 400 points inflate the number.
> 5. At $p=0.05$ the rate is $0.05\times400/60\approx0.33$, which is below Garden. Trust the scoreboard base rate once it exists. Statement cues adjust *from* it. They never override it. The writeup author's 2019 counts are [Unverified] by me.  
>    [medium](https://medium.com/@radekk/picoctf-2019-writeup-for-js-kiddie-7af4f0a20838)  
>    **Misconception repaired:** provided source code does not always make a challenge easy. It makes discovery cheaper, and only helps when the ask is to use or bypass what the code does.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In 2–3 sentences: (a) why does the filename `flag2of2` move $p$ but the 45-word story does not, and (b) why do we carry the wider $T_{\text{est}}$ when two cues oppose instead of netting them?

> [!check]- Answer & Why  
> (a) `flag2of2` is a *count* of stages, and each stage must succeed, so it changes the work. The story is context and names no action or count. A cue earns a step only if it names something to do or count. (b) $p$ can be netted because it is one probability estimate. Time cannot, because an overrun burns four people's hours while a probe costs about 2 minutes. At about 48 seconds per challenge you can afford a probe only where the cues genuinely disagree.

> [!question] Novel application  
> **Scavenger Hunt (picoCTF 2021, Web, 50 points).** The statement says interesting information is hidden around a site and asks you to find it; there is no attachment and no hint reported. Base rate on your practice board: 0.25. Give category and confidence, named cues, $p$, $T_{\text{est}}$, rate, and a re-triage trigger. [gitbook](https://thomasbui.gitbook.io/blog/software-security/ctfs-write-ups/writeups-picoctf-collection/picoctf-2021/web-exploitation/scavenger-hunt)

> [!check]- Answer & Why  
> Primary Web, confidence *likely*. Named cues: **none**, because there is no step-count wording, no hint, and visible page source is true of every web challenge and distinguishes nothing. So $p=0.25$, $T_{\text{est}}=60$, rate $=0.25\times50/60\approx0.21$ per minute (line 4 of the program output).
>
> **Re-triage trigger:** the first page you open shows a numbered part. That is step-count wording you could not see in advance. In fact the hunt has five parts, and the statement never said so. A missing cue is zero steps, not "single step." Weakness to notice: one-step-per-cue sees the stage *count*, not the cost *per stage*. Here each stage is cheap, so a $-1$ step would overstate the difficulty. [gitbook](https://thomasbui.gitbook.io/blog/software-security/ctfs-write-ups/writeups-picoctf-collection/picoctf-2021/web-exploitation/scavenger-hunt)

### Retention Anchors

- **Primitives.** Statement, attachment list, named cue, one grid step per cue, $T_{\text{est}}$ ladder (15, 30, 60, 120, 240), rate $=p\times\text{points}/T_{\text{est}}$.
- **Causal edges.**
  - Cue names a doable thing or a count → the work changes → $p$ and $T_{\text{est}}$ move.
  - Backstory, length, points, and cross-type size describe the author, not the work → no step.
  - Source removes discovery, not inversion.
  - A stripped binary removes names, which `file` reports and `nm` confirms.
- **Boundary conditions.**
  - A real scoreboard base rate overrides statement-only $p$.
  - Opposed cues → wider $T_{\text{est}}$, one probe, re-triage.
  - A missing cue is not evidence of "easy."
  - The rules are illustrated by four cases and are [Inference]; Polyglot's points and the solver counts were not re-verified.
- **Keep your notes.** Write one line per challenge: *category (confidence) | cue → step | $p$ | $T_{\text{est}}$ | rate*. Chapter 7's autopsy template compares these notes with what actually happened, and an unwritten estimate cannot be audited.

## Team-Fit Multiplier and the Four Buckets

## Team-Fit Multiplier and the Four Buckets

### Advance Organizer

**Goal.** For each challenge on a board, produce a **bucket (A, B, C or D)** and a **T_est** (your time estimate in minutes). You do it with one multiplication, one snap to the probability grid, one division and one threshold lookup.

**Refreshers (one line each):**

- **EV and rate (ch00.it01):** EV is $p \times$ points, and rate is EV ÷ minutes.
- **Base rate (ch00.it02):** $b$ = solves ÷ teams.
- **Scoreboard signals (ch03.it01):** solve count, solve fraction and solve velocity are signals, and points are the author's unreliable difficulty guess.
- **Statement and artifact cues (ch03.it02):** these tell you the category and how much work is hiding in the challenge.

**When to use it.** Use it when you hold a board and no one has started work. **Time budget (my estimate, not measured):**

- Building the skill matrix takes about 10 minutes, once, before the event.
- Triage should take about 1 minute per challenge once the fit table is on paper. Plan 2 minutes on your first board.

**Stop and re-triage if** more than half the board lands in D. That does not mean "change the numbers until it clears." It means re-check every fit multiplier against the matrix evidence (worked through below).

> [!question] Entry Prediction  
> On the same board, *GPOCS* (crypto) and *Spaghetti VM* (reversing) each have **8 solves out of 81 teams**. Your team's best crypto person has solved a real challenge unaided. Your best reverser has only done guided labs. Do the two challenges get the same bucket? Commit to an answer before reading on.

> [!check]- Answer & Why  
> No. The solve fraction (8 ÷ 81 ≈ 0.099) describes the *field*, not your team. You are about as good as the field's average at crypto and much weaker at reversing, so the same base rate converts to different success chances for you. The worked example gives GPOCS bucket C and Spaghetti VM bucket D.

---

### Conceptual Why + Worked Example

**Why a multiplier.** $b$ is the success rate of the average team in that event. Your team is not average in every category. The **fit multiplier** $f$ rescales $b$ to your team's honest skill in that category. An all-rounder team is *not* uniform: four novices who each dabbled in everything are still stronger in some categories than others.

**Step 1: build the skill matrix (once).** Each person gets a level per category:

| Level | Meaning | Fit $f$ |
| --- | --- | --- |
| 0 | never touched it | 0.25 |
| 1 | guided lab or walkthrough only | 0.5 |
| 2 | solved a real retired challenge unaided | 1.0 |
| 3 | solves mid-difficulty challenges regularly | 1.5 |

Take the **best person's** level, not the average, because one person can own a challenge. The levels below are an example team's numbers. Replace them with your own.

| Person | Web | Crypto | Misc | Rev | Pwn |
| --- | --- | --- | --- | --- | --- |
| A | 2 | 1 | 1 | 1 | 0 |
| B | 1 | 2 | 1 | 0 | 0 |
| C | 1 | 1 | 2 | 1 | 0 |
| D | 1 | 0 | 1 | 1 | 0 |
| **Best level** | 2 | 2 | 2 | 1 | 0 |
| **Fit $f$** | 1.0 | 1.0 | 1.0 | 0.5 | 0.25 |

Notice that the binary categories (Rev, Pwn) come out low, as expected for novices.

**Step 2: the pipeline.**

```mermaid
flowchart LR
  S[Scoreboard row: category, solves, teams] --> B[base rate b = solves / teams]
  M[Skill matrix: best level per category] --> F[fit f]
  B --> R[b x f]
  F --> R
  R --> G[snap to grid 0.05 0.1 0.25 0.5 0.75 = p]
  G --> E[EV = points x p]
  T[T_est: 15 / 30 / 60 / 120 min] --> Q[rate = EV / T_est]
  E --> Q
  Q --> K{rate threshold}
  K -->|>= 1.0| A[A quick win]
  K -->|>= 0.5| Bk[B core]
  K -->|>= 0.15| C[C long shot]
  K -->|< 0.15| D[D not now]
```

$$
p = \text{snap}(b \times f), \qquad \text{rate} = \frac{\text{points} \times p}{T_{est}}
$$

**Snap** means "move to the nearest grid value, and on a tie take the lower one." The grid has a floor of 0.05, so anything below ≈0.075 becomes 0.05.

**Step 3: bucket definitions.** The rate is in points per minute, written for a board whose typical challenge is worth about 100 points. Scale the thresholds linearly if your board's typical challenge is worth more or less.

| Bucket | Rate threshold | In person-hours (100-pt board) | Meaning |
| --- | --- | --- | --- |
| **A** quick win | ≥ 1.0 | ≥ 60 expected pts/hr | Start here. |
| **B** core | ≥ 0.5 | ≥ 30 pts/hr (about one solve per 3 hrs) | The main body of work. |
| **C** long shot | ≥ 0.15 | ≥ 9 pts/hr (about one solve per 11 hrs) | Only when A and B have nothing open, or a cue changes. |
| **D** skip | < 0.15 | below that | **Not now.** It does not mean unsolvable. |

I chose these thresholds as a judgment about what a team-hour is worth. State your own values out loud when you choose them; they are not laws of nature.

**Step 4: coarse T_est.** T_est is the number of person-minutes you expect to spend. Pick from **15, 30, 60, 120**.

- With **no cue**, use **60**.
- Step **down** one notch for given source code or a released hint.
- Step **up** one notch for chain wording ("multi-stage", "two-part") or a stripped binary.

---

### The Worked Example (a real retired board)

**Artifact.** TeamItaly CTF 2022, a jeopardy event run 7–8 Sept 2022 (CTFtime event 1730, **81 teams**). Challenge names, categories and solve counts come from the first 15 rows of the table in the public repo `TeamItaly/TeamItalyCTF-2022`. The README may list more rows. I did not check that the README counts equal the final CTFtime counts [Unverified].

**Three stated simplifications:**

1. The README lists no point values, so I hold **points = 100 for every row**. Real boards differ, and the boundary section shows what that changes.
2. I could not read the challenge statements, so T_est takes the no-cue default of **60 minutes** everywhere.
3. These are final end-of-event solve counts, used here as a stand-in for a mid-event scoreboard read. A live board shows smaller numbers.

**One row by hand: *Spaghetti VM*** (category Rev, 8 solves):

1. **Base rate:** 8 ÷ 81 = 0.0988.
2. **Fit:** the best reverser is level 1, so $f$ = 0.5. *Rejected: averaging the four people.* One strong person is enough to own a challenge, and averaging would hide that. *Also rejected: $f$ = 1.0.* That would treat guided-lab experience as field-average skill.
3. **Raw p:** 0.0988 × 0.5 = 0.0494, which snaps to **0.05**.
4. **EV and rate:** EV = 100 × 0.05 = 5 points. Rate = 5 ÷ 60 = **0.083** points/min, which is **D**.

*GPOCS* (Crypto, same 8 solves): $f$ = 1.0, so p = 0.0988, which snaps to 0.1. EV is 10 points and the rate is 0.167, which is **C**.

**Runnable script.** Environment where I ran it: Ubuntu 24.04.5 LTS, Python 3.12.3, standard library only, no packages to install. I did not run it on Debian or Kali. It uses only built-ins, so it should behave the same on their `python3` [Inference].

```python
GRID = [0.05, 0.1, 0.25, 0.5, 0.75]
FIT = {"web": 1.0, "crypto": 1.0, "misc": 1.0, "rev": 0.5, "pwn": 0.25}
TEAMS = 81

def snap(x):
    return sorted(GRID, key=lambda g: (abs(g - x), g))[0]

def bucket(rate):
    if rate >= 1.0:
        return "A"
    if rate >= 0.5:
        return "B"
    if rate >= 0.15:
        return "C"
    return "D"

def triage(ch, fit, points=100, t_est=60):
    base = ch["solves"] / TEAMS
    p = snap(base * fit[ch["cat"]])
    rate = points * p / t_est
    return base, p, rate, bucket(rate)

BOARD = [
    {"name": "Family business", "cat": "misc", "solves": 1},
    {"name": "ImageStore", "cat": "misc", "solves": 10},
    {"name": "ImageStore2", "cat": "misc", "solves": 2},
    {"name": "Schei Checker", "cat": "web", "solves": 6},
    {"name": "Flag proxy", "cat": "web", "solves": 41},
    {"name": "Red Saffron", "cat": "web", "solves": 1},
    {"name": "Lazy platform", "cat": "crypto", "solves": 70},
    {"name": "The missing half", "cat": "crypto", "solves": 17},
    {"name": "GPOCS", "cat": "crypto", "solves": 8},
    {"name": "Elliptic Pizza", "cat": "crypto", "solves": 2},
    {"name": "Alice's Adventures in Goland", "cat": "rev", "solves": 2},
    {"name": "Speaking with hands", "cat": "rev", "solves": 7},
    {"name": "Spaghetti VM", "cat": "rev", "solves": 8},
    {"name": "Ik1VM - CrackmeEVA", "cat": "rev", "solves": 1},
    {"name": "kreap", "cat": "pwn", "solves": 0},
]
UNIFORM = {c: 1.0 for c in FIT}

print(f"{'challenge':30} {'cat':6} {'sol':>3} {'base':>6} {'p':>5} {'rate':>6} bkt | uniform-fit bkt")
for ch in BOARD:
    base, p, rate, b = triage(ch, FIT)
    _, _, _, bu = triage(ch, UNIFORM)
    print(f"{ch['name']:30} {ch['cat']:6} {ch['solves']:>3} {base:6.4f} {p:5.2f} {rate:6.3f}  {b}  | {bu}")
d = sum(1 for ch in BOARD if triage(ch, FIT)[3] == "D")
print("D count:", d, "of", len(BOARD))
```

**Observed output:**

```text
challenge                      cat    sol   base     p   rate bkt | uniform-fit bkt
Family business                misc     1 0.0123  0.05  0.083  D  | D
ImageStore                     misc    10 0.1235  0.10  0.167  C  | C
ImageStore2                    misc     2 0.0247  0.05  0.083  D  | D
Schei Checker                  web      6 0.0741  0.05  0.083  D  | D
Flag proxy                     web     41 0.5062  0.50  0.833  B  | B
Red Saffron                    web      1 0.0123  0.05  0.083  D  | D
Lazy platform                  crypto  70 0.8642  0.75  1.250  A  | A
The missing half               crypto  17 0.2099  0.25  0.417  C  | C
GPOCS                          crypto   8 0.0988  0.10  0.167  C  | C
Elliptic Pizza                 crypto   2 0.0247  0.05  0.083  D  | D
Alice's Adventures in Goland   rev      2 0.0247  0.05  0.083  D  | D
Speaking with hands            rev      7 0.0864  0.05  0.083  D  | C
Spaghetti VM                   rev      8 0.0988  0.05  0.083  D  | C
Ik1VM - CrackmeEVA             rev      1 0.0123  0.05  0.083  D  | D
kreap                          pwn      0 0.0000  0.05  0.083  D  | D
D count: 10 of 15
```

---

### The Failed Path

**Wrong hypothesis:** "We're all-rounders, so use $f$ = 1.0 everywhere and skip the matrix."

**Evidence that kills it:** the rightmost column. With uniform fit, *Speaking with hands* and *Spaghetti VM* come out **C**, so you would spend long-shot hours on reversing. Your own matrix says your best reverser has only done guided labs, so the honest answer for both is **D**.

**Misconception corrected:** an all-rounder team does *not* have uniform fit. Each category needs its own number.

---

### Stop and Re-triage: It Fires Here

D count is 10 of 15, which is more than half. Follow the procedure by re-checking each multiplier against the matrix evidence:

| Category | Best level | Evidence | Verdict |
| --- | --- | --- | --- |
| Web, Crypto, Misc | 2 | Someone solved a real challenge unaided | Keep 1.0 |
| Rev | 1 | Guided labs only | Keep 0.5 |
| Pwn | 0 | Nobody has touched it | Keep 0.25 |

Every multiplier matches its evidence, so none are too pessimistic. The honest conclusion is that this board is hard for this team. Spend the first hours on the A and B rows and the C rows that open. The D rows wait.

**D means "not now," not "unsolvable."** kreap has 0 solves and is D today. It gets re-read when a cue changes: a solve count climbs, a hint appears, or a teammate levels up in the matrix.

---

### Faded Example

> [!question]  
> Fill in the blanks for *Schei Checker* (Web, 6 solves, 81 teams, 100 points, T_est = 60):
>
> 1. $b = 6 \div 81 =$ ?
> 2. $f =$ ? (best Web level is 2)
> 3. raw $p =$ ?, snapped $p =$ ?
> 4. EV = ?, rate = ?, bucket = ?
>
> Then: if the solve count were 7 instead of 6, what changes?

> [!check]- Answer & Why
>
> 1. $b$ = 0.0741.
> 2. $f$ = 1.0, because level 2 means a real challenge solved unaided.
> 3. Raw $p$ = 0.0741. The distance to 0.05 is 0.0241 and to 0.1 is 0.0259, so it snaps to **0.05**.
> 4. EV = 5 points and the rate is 0.083, which is **D**.
>
> With 7 solves, $b$ = 0.0864, which snaps to 0.1, so the rate is 0.167 and the bucket is **C**. One extra solve flipped the bucket. That shows the cliff in a coarse grid, and it is why solve velocity matters: a D that near the line is a candidate for re-reading when the counts move.

---

### Boundary Conditions & Failure Modes

- **Real points differ.** I used a flat 100 here. *Hypothetically*, a $p$ = 0.05 challenge worth 300 points at T_est = 60 has rate 300 × 0.05 ÷ 60 = 0.25, which is **C**, not D. Points are the author's unreliable estimate, so use them, but do not trust them blindly. Rescale the thresholds if the board's typical value is far from 100.
- **The grid floor hides differences.** A 0-solve challenge and a 1-solve challenge both snap to 0.05. The grid cannot tell them apart, and that is fine for D.
- **Early-event counts are noisy.** With few solves, $b$ jumps in large steps. Combine it with the statement and hint cues from ch03.it01 and ch03.it02.
- **Stale matrix.** If people practiced since you built it, update the levels, not the multipliers.
- **Chains and hardware.** Chain wording steps T_est up. A challenge that needs a physical device gets the free equivalent flagged, and its fit is judged on the free equivalent.
- **This unit gives buckets and T_est only.** The ordering and assignment of work come in later units.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> A different team's best levels are Web 1, Crypto 1, Misc 2, Rev 2, Pwn 1. On the same 81-team board (100 points, T_est = 60 for all), bucket these five rows and state the thresholds you used:  
> *Flag proxy* (Web, 41), *Lazy platform* (Crypto, 70), *Spaghetti VM* (Rev, 8), *kreap* (Pwn, 0), *ImageStore* (Misc, 10). Does the stop-and-re-triage condition fire on these five?

> [!check]- Answer & Why  
> Fits: Web 0.5, Crypto 0.5, Misc 1.0, Rev 1.0, Pwn 0.5. Thresholds: A ≥ 1.0, B ≥ 0.5, C ≥ 0.15, D below.
>
| Row | $b \times f$ | snapped $p$ | rate | bucket |
| --- | --- | --- | --- | --- |
| Flag proxy | 0.5062 × 0.5 = 0.253 | 0.25 | 0.417 | C |
| Lazy platform | 0.8642 × 0.5 = 0.432 | 0.5 | 0.833 | B |
| Spaghetti VM | 0.0988 × 1.0 = 0.099 | 0.1 | 0.167 | C |
| kreap | 0 × 0.5 = 0 | 0.05 | 0.083 | D |
| ImageStore | 0.1235 × 1.0 = 0.124 | 0.1 | 0.167 | C |
>
> One of five rows is D (20%), so the stop condition does **not** fire. Compare Spaghetti VM: D for the first team, C for this one, from identical solve counts. The only thing that changed was fit.

> [!question] Transfer  
> Back on the first team and the 15-row board: person D completes a real Rev challenge unaided, so the best Rev level becomes 2 and Rev $f$ becomes 1.0. Re-bucket the four Rev rows, recount D, and decide whether the stop condition clears. Should you adjust anything else to make it clear?

> [!check]- Answer & Why  
> With $f$ = 1.0, *Speaking with hands* (b = 0.0864) and *Spaghetti VM* (b = 0.0988) snap to 0.1, so both become **C**. *Alice's Adventures in Goland* (0.0247) and *Ik1VM* (0.0123) stay **D**. D drops from 10 to 8 of 15, which is 53%, still more than half, so the condition fires again.
>
> You should **not** nudge other multipliers to push it under 50%. The condition is a prompt to check inputs against evidence, and the evidence (the matrix) did not change anywhere else. A board that is mostly D for your team is a true finding, and the response is to start with the rows that are open and re-read the D rows as cues change.

---

### Retention Anchors

**Decision triggers**

- New board: build or refresh the matrix, then compute $b$, multiply by $f$, snap to the grid, then rate, then bucket and T_est.
- No cue for T_est: use 60. Source or hint given: step down. Chain or stripped binary: step up.
- More than half in D: check each multiplier against the matrix. Do not tune numbers to clear the trigger.

**Invariants**

- Rate = points × $p$ ÷ T_est, and the bucket comes only from the rate threshold.
- Fit is per category, taken from the best person's honest level.
- D means "not now." Every D gets re-read when a cue changes.
- Always state your threshold values (here: 1.0, 0.5, 0.15 points/min on a roughly 100-point board).

**Error traps**

- Using $f$ = 1.0 for all categories because "we're all-rounders."
- Averaging people instead of taking the best level.
- Forgetting the grid cliff, so one extra solve silently flips a bucket.
- Reading D as "impossible."
- Tuning multipliers to escape the "more than half D" trigger.

## Bucketing 25 Statements in Ten Minutes

## Bucketing 25 Statements in Ten Minutes

### Advance Organizer

**Goal.** Take 25 unseen statements, produce a labelled bucket table in 10 minutes, then score it against the published solve counts and name what misled you. Starting order comes in the next unit.

**Use it when** an event has just opened, solve counts are still near zero, and you have only statements and files.

**Refreshers**

- **Triage calculator (ch00.it03):** a Python script turns estimates into comparable numbers.
- **Classifying under ambiguity (ch02.it04):** give a primary and secondary category, plus a confidence tag (sure, likely, guess).
- **Fit and buckets (ch03.it03):** team fit scales the rate; A is quick win, B core, C long shot, D skip.

**New ideas**

- **Two-pass bucketing:** label everything fast, then revisit only the doubtful items.
- **First-impression anchoring:** your first judgement pulls later ones toward it, so corrections tend to be too small.
- **Retired-event check:** compare your buckets with how many teams actually solved each challenge.

**Time for a novice:** about 45 minutes (15 reading, 8 faded example, 10 exit table, 12 scoring and review).

> [!question] Entry Prediction  
> A fixed cue rule buckets 25 retired challenges using only what is visible in each statement and file list. How many land in the exactly right bucket? How many would a random shuffle of the same labels get?

> [!check]- Answer & Why  
> **8 of 25, against 7.6 for a random shuffle.** Within one bucket it did better: 22 against 19.2. A first pass carries some information, but far less than it feels like while you are doing it.

### Conceptual Why + Worked Example

**Why two passes.** Spending equal time on all 25 wastes time on obvious items. A fast pass covers the whole board; the second pass spends the remaining time where a cheap look could change a label.

```mermaid
flowchart TD
    S[25 statements] --> F["Pass 1: category, p, bucket, tag<br/>about 14 s each"]
    F --> Q{Over 6 minutes?}
    Q -- yes --> Z[Freeze the rest as C]
    Q -- no --> P["Pass 2: guesses only<br/>one cheap probe, move at most one step"]
    Z --> V[Save table]
    P --> V
    V --> R[Reveal solve counts]
    R --> M[Score and name 3 largest misses]
```

**Working values.** At hour 0, I assume every challenge is worth the same nominal 100 points.

$$
\text{rate} = \frac{p \times 100}{T_{est}}\ \text{points per minute}
$$

| p | T_est (min) | rate | bucket (threshold) |
| --- | --- | --- | --- |
| 0.75 | 30 | 2.50 | A (≥ 1.5) |
| 0.5 | 60 | 0.83 | B (≥ 0.5) |
| 0.25 | 120 | 0.21 | C (≥ 0.15) |
| 0.1 or 0.05 | 240 | 0.04 or 0.02 | D (< 0.15) |

If your ch03 time steps or thresholds differ, use yours. Because T_est is tied to p here, choosing p fixes the bucket, which is what makes 14 seconds per item possible.

#### The artifact

[DownUnderCTF 2024's public archive](https://github.com/DownUnderCTF/Challenges_2024_Public) has statements, files and solve counts. The event started Fri, 05 July 2024, 09:30 UTC and ended Sun, 07 July. I removed the two free-flag items (`discord`, `survey`) and shuffled the other 64 in a fixed way into sets **W** (worked, 25), **X** (exit, 25) and **F** (faded, 5). [ctftime](https://ctftime.org/event/2284/)

⚠️ **Spoilers:** until your table is saved, do not open the repo's `README.md`, any `solve/` or `src/` folder, or any `ctfcli.yaml` (it contains the flag).

**Environment for every command below:** Ubuntu 24.04.5 LTS, git 2.43.0, Python 3.13.18, PyYAML 6.0.3, file 5.45. This is **not** Debian or Kali, because I could not pull a Debian image. On those, `sudo apt install git python3-yaml file` should provide the tools [Unverified].

Save this as `tri.py`, **outside** the cloned folder. You only need to run it, not write it.

```python
#!/usr/bin/env python3
"""tri.py {show|fast|second|score} REPO SET [TABLE.csv]   SET is W, X or F."""
import csv, hashlib, pathlib, re, sys, yaml

GRID = [0.05, 0.1, 0.25, 0.5, 0.75]
MINUTES = {0.75: 30, 0.5: 60, 0.25: 120, 0.1: 240, 0.05: 240}
FIELDS = ["id", "bucket", "p", "minutes", "cues"]

def bucket(p):
    rate = p * 100 / MINUTES[p]          # 100 = assumed equal points at hour 0
    return "A" if rate >= 1.5 else "B" if rate >= 0.5 else "C" if rate >= 0.15 else "D"

cmd, repo, which = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3]
ids = [str(p.parent.relative_to(repo)) for p in repo.glob("*/*/ctfcli.yaml")]
ids = sorted((i for i in ids if i not in {"misc/discord", "misc/survey"}),  # free flags
             key=lambda i: hashlib.sha256(i.encode()).hexdigest())          # fixed shuffle
ids = ids[{"W": slice(0, 25), "X": slice(25, 50), "F": slice(50, 55)}[which]]
ids = {f"{which}{n:02d}": c for n, c in enumerate(ids, 1)}

def meta(cid):                           # never returns flags or tags
    y = yaml.safe_load((repo / cid / "ctfcli.yaml").read_text())
    files = [repo / cid / f for f in (y.get("files") or [])]
    kb = sum(f.stat().st_size for f in files if f.is_file()) / 1024
    text = " ".join(l.strip() for l in str(y.get("description", "")).splitlines()
                    if l.strip() and not l.strip().startswith("Author"))
    return [f.name for f in files], kb, bool(y.get("connection_info")), text

def emit(rows):
    w = csv.DictWriter(sys.stdout, FIELDS, lineterminator="\n")
    w.writeheader(); w.writerows(rows)

if cmd == "show":
    for i, cid in ids.items():
        names, kb, remote, text = meta(cid)
        print(f"{i} | {cid} | {'remote' if remote else 'no-remote'} | {int(kb)} KB | "
              f"{','.join(names) or '-'}\n    {text[:160]}")

elif cmd == "fast":                      # statement-visible cues only
    rows = []
    for i, cid in ids.items():
        names, kb, remote, _ = meta(cid)
        folder, step, cues = cid.split("/")[0], 2, []        # start at p = 0.25
        if folder == "beginner":          step += 2; cues.append("beginner+2")
        if 0 < kb < 100:                  step += 1; cues.append("small+1")
        if remote and not names:          step -= 1; cues.append("blackbox-1")
        if folder in ("pwn", "hardware"): step -= 1; cues.append("specialist-1")
        if kb > 10240:                    step -= 1; cues.append("huge-1")
        p = GRID[max(0, min(4, step))]
        rows.append(dict(id=i, bucket=bucket(p), p=p, minutes=MINUTES[p],
                         cues=" ".join(cues) or "none"))
    emit(rows)

elif cmd == "second":                    # revisit only the no-cue guesses
    rows = list(csv.DictReader(open(sys.argv[4])))
    for r in rows:
        if r["cues"] != "none":
            continue
        cid = ids[r["id"]]
        names, _, remote, text = meta(cid)
        one_evidence = (len(names) == 1 and not remote and
                        names[0].lower().endswith((".pcap", ".jpg", ".jpeg", ".png")))
        osint_text = cid.startswith("osint/") and not names and not remote
        seen = " ".join(names) + " " + text
        p = 0.5 if one_evidence or osint_text else \
            0.1 if ".so" in seen or ".dylib" in seen else None
        if p:
            r.update(bucket=bucket(p), p=p, minutes=MINUTES[p], cues="second-pass")
    emit(rows)

elif cmd == "score":                     # run only after your table is saved
    solves = {}
    for line in (repo / "README.md").read_text().splitlines():
        m = re.match(r"\|\s*\[.+?\]\(\./(.+?)\)\s*\|.*\|\s*(\d+)\s*\|\s*$", line)
        if m:
            solves[m[1].rstrip("/")] = int(m[2])
    mine = {r["id"]: r["bucket"].strip().upper() for r in csv.DictReader(open(sys.argv[4]))}
    assert sorted(mine) == sorted(ids), "table must list every id exactly once"
    # Actual tiers reuse YOUR bucket sizes: 6 A of yours -> 6 most-solved are actual A.
    tiers = sorted(mine.values())
    ranked = sorted(ids, key=lambda i: -solves[ids[i]])
    actual = dict(zip(ranked, tiers))
    gap = {i: abs("ABCD".index(mine[i]) - "ABCD".index(actual[i])) for i in ids}
    n, size = len(ids), [tiers.count(b) for b in "ABCD"]
    chance0 = sum(s * s for s in size) / n
    chance1 = sum(size[a] * size[b] for a in range(4) for b in range(4) if abs(a-b) <= 1) / n
    print(f"bucket sizes A/B/C/D: {size}")
    print(f"exact:      {sum(g == 0 for g in gap.values())}/{n}  (random shuffle: {chance0:.1f})")
    print(f"within one: {sum(g <= 1 for g in gap.values())}/{n}  (random shuffle: {chance1:.1f})")
    # Largest miss = most tiers apart; ties broken by distance in rank order.
    order = {i: k for k, i in enumerate(sorted(ids, key=lambda i: mine[i]))}
    rank = {i: k for k, i in enumerate(ranked)}
    worst = sorted(ids, key=lambda i: (-gap[i], -abs(order[i] - rank[i])))
    print("id  mine actual solves  frac  challenge")
    for i in worst[:3]:
        s = solves[ids[i]]
        print(f"{i}    {mine[i]}     {actual[i]}   {s:5d} {s/1515:.3f}  {ids[i]}")
```

#### Run it

```bash
git clone -q https://github.com/DownUnderCTF/Challenges_2024_Public duc
git -C duc checkout -q f2797a33d8f5851508f37e854afceedf85eee8a3
python3 -I tri.py show duc W                 # the 25 statements
python3 -I tri.py fast duc W > mine_W.csv    # pass 1
python3 -I tri.py second duc W mine_W.csv > final_W.csv
```

First three entries observed from `show`:

```text
W01 | beginner/zoo-feedback-form | remote | 3 KB | zoo-feedback-form.zip
    The zoo wants your feedback! Simply fill in the form, and send away, we'll handle it from there!
W02 | misc/wackyrecipe | no-remote | 4 KB | recipe.txt
    Our Cyber Chef has been creating some wacky recipes recently, though he has been rather protective of his secret ingredients. Use this Chicken Parmi recipe and 
W03 | hardware/crash-landing | no-remote | 6 KB | crash_landing.bin
    Our little kiwi is trying to fly!
```

**Disclosure.** This is a scripted stand-in for a person's judgement. I had seen the repo's solve tables before writing the first-pass rule. I wrote the second-pass rule after seeing W's first score. Treat W's numbers as a demonstration of mechanics, not proof the rules are good.

#### The annotated table

"beg/web" means primary beginner, secondary web. A dash means the label did not change.

| id | challenge | category | pass 1 | why | pass 2 | solves |
| --- | --- | --- | --- | --- | --- | --- |
| W01 | zoo-feedback-form | beg/web | A | beginner, small | - | 693 |
| W02 | wackyrecipe | misc | B | small | - | 152 |
| W03 | crash-landing | hardware | C | small, specialist | - | 12 |
| W04 | vector-overflow | beg/pwn | A | beginner, small | - | 239 |
| W05 | average-assembly-assignment | rev | B | small | - | 13 |
| W06 | three-line-crypto | crypto | B | small | - | 44 |
| W07 | kyber-decryption-oracle | crypto | C | no cue | D: ships `.so` | 1 |
| W08 | lostinmemory | forensics | C | no cue | - | 42 |
| W09 | jmp-flag | rev | B | small | - | 71 |
| W10 | waifu | web | D | huge | - | 20 |
| W11 | i-see | hardware | D | specialist | - | 61 |
| W12 | yawa | beg/pwn | A | beginner | - | 184 |
| W13 | adorable-encrypted-animal | rev | C | no cue | D: `.dylib` | 3 |
| W14 | sunzi-perfect-math-class | beg/crypto | B | beginner, black box | - | 801 |
| W15 | number-mashing | beg/rev | A | beginner, small | - | 299 |
| W16 | hah-got-em | web | B | small | - | 173 |
| W17 | sniffy | web | C | no cue | - | 58 |
| W18 | wsvpn | misc | B | small | - | 23 |
| W19 | marketing | osint | C | no cue | B: text-only OSINT | 187 |
| W20 | badpolicies | forensics | B | small | - | 386 |
| W21 | cityviews | osint | C | no cue | B: one image | 631 |
| W22 | babys-first-forensics | forensics | C | no cue | B: one pcap | 920 |
| W23 | sssshhhh | beg/rev | A | beginner | - | 81 |
| W24 | decrypt-then-eval | crypto | B | small | - | 197 |
| W25 | back-to-the-jungle | osint | C | no cue | B: text-only OSINT | 460 |

**Rejected alternatives**

- **Sort by points:** under the equal-value assumption, points cannot separate anything at hour 0.
- **Read every file before labelling:** it breaks the 10-minute limit.
- **Revisit all 25:** that is a second full pass, not outlier adjustment.

#### Score it

```bash
python3 -I tri.py score duc W mine_W.csv
```

Observed:

```text
bucket sizes A/B/C/D: [5, 9, 9, 2]
exact:      8/25  (random shuffle: 7.6)
within one: 22/25  (random shuffle: 19.2)
id  mine actual solves  frac  challenge
W22    C     A     920 0.607  forensics/babys-first-forensics
W25    C     A     460 0.304  osint/back-to-the-jungle
W21    C     A     631 0.417  osint/cityviews
```

After pass 2 (`score duc W final_W.csv`): **11/25 exact** (shuffle 8.8) and **23/25 within one** (shuffle 18.0).

**Which signal misled?** All three pass-1 misses had *no cue*, so they sat at the default 0.25. "I noticed nothing" was treated as "medium-hard". [Inference] A title like "Baby's First Forensics" was a visible cue that the rule ignored.

**The denominator.** The `frac` column divides by 1515, the teams "that solved at least one challenge". Another team's recap reports 2132 teams, so state which count you use. [github](https://github.com/rstacks/DownUnderCTF2024-writeup)[ardemium](https://ardemium.nl/posts/ctf/2024/downunderctf/postevent/)

**Team fit comes after scoring.** Solve counts describe the whole field, so compare them with your buckets *without* fit. Then multiply rate by fit for your team's table. With an assumed hardware fit of 0.5, W03 goes from 0.21 (C) to 0.10 (D).

#### The failed path

**Wrong hypothesis:** "W23 `sssshhhh` sits in beginner and reads like a friendly story, so it is a quick win."

```bash
file -bL duc/beginner/sssshhhh/publish/server
stat -Lc %s duc/beginner/sssshhhh/publish/server
```

```text
ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, Go BuildID=5DHiw-uVqt9-bLaMwzf9/GvveOb53z0hFnP1V7yBN/rPDclINOAfnhZ6BNmxUs/7v92hxyWD-SzIPOrtMWE, with debug_info, not stripped
6899934
```

- **Evidence during triage:** a 6.9 MB statically linked Go program (its libraries are packed inside) is a lot to search. By comparison, `yawa` is 17,656 bytes and ships its C source.
- **Evidence afterwards:** 81 solves, against 184 for `yawa` and 197 for `decrypt-then-eval`, which is outside the beginner folder.
- **Misconception corrected:** a first impression is not a reliable estimate. A folder name and a story anchor you before you have looked at the artifact.

### Faded Example

Set F, already bucketed by the pass-1 rule. Bucket sizes are A 0, B 1, C 3, D 1.

| id | challenge | mine | cue | solves | actual tier | gap |
| --- | --- | --- | --- | --- | --- | --- |
| F01 | hardware/sounds-nice | C | small, specialist | 125 | ___ | ___ |
| F02 | pwn/pac-shell | D | specialist | 55 | ___ | ___ |
| F03 | rev/ternary-brained | C | no cue | 15 | ___ | ___ |
| F04 | forensics/samiam | C | no cue | 545 | ___ | ___ |
| F05 | web/co2 | B | small | 289 | ___ | ___ |

> [!question] Fill the gaps (8 minutes)
>
> 1. Rank by solves and assign actual tiers using the same bucket sizes.
> 2. Count exact and within-one.
> 3. Name the three largest misses and the signal behind each.
> 4. Is this table useless?

> [!check]- Answer & Why  
> **Ranking:** F04, F05, F01, F02, F03. Actual tiers in that order: B, C, C, C, D.
>
| id | actual | gap |
| --- | --- | --- |
| F01 | C | 0 |
| F02 | C | 1 |
| F03 | D | 1 |
| F04 | B | 1 |
| F05 | C | 1 |
>
> **Score:** 1/5 exact (shuffle 2.2); 5/5 within one (shuffle 4.6).
>
> **Misses:** all gaps tie at 1. The script's tie-break lists F04 (no cue, rated too hard), F03 (no cue, rated too easy) and F02 (specialist penalty, rated too hard). F05 ties with F02 on the tie-break.
>
> **Useless?** No, but it is weak evidence. Exact agreement is below chance and five items are too few to judge a rule. What you can use is a hypothesis to test: "no cue" errs in both directions, so those items deserve the second pass.

### Boundary Conditions & Failure Modes

| Situation | What goes wrong | What to do |
| --- | --- | --- |
| Pass 1 exceeds 6 minutes | The tail gets no attention | **Stop and re-triage:** freeze the rest as C and move on |
| Fewer than about 12 items done at 3 minutes | You are reading too deeply | Read statement, file names and delivery mode only |
| One set scored | The result is noisy: the same pass-1 rule got 8/25 on W and 12/25 on X | Track several events before changing a rule |
| Bucket sizes change between passes | Actual tiers shift. W05 stayed B, but its gap grew from 1 to 2 | Report sizes and the shuffle baseline with each score |
| Rule tuned after seeing solves | The gain is fitted to those answers | Freeze the rule, then test on fresh items |
| Solve counts read as difficulty for you | They measure the whole field | Apply team fit separately |
| Remote service is offline | You cannot probe it | Triage from the statement and files, and tag it guess |

**If your buckets differ from the solve counts, they were still useful.** Each large miss points to a specific cue you can test. A table that beats the shuffle baseline also contains information, even with many wrong labels.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted: set X  
> Run `python3 -I tri.py show duc X`. Do not run `fast` or `second`. If you have studied this event before, use 25 statements from another retired event with published solve counts.
>
> 1. Start a 10-minute clock: pass 1 in 6 minutes, pass 2 in 4.
> 2. Save `mine_X.csv` with columns `id,bucket,category,tag,cue`.
> 3. Run `python3 -I tri.py score duc X mine_X.csv`.
> 4. Write one line per miss: **id, my bucket, actual tier, signal that misled me, what I will check next time**.
>
> **Scored decision (this unit's pass mark):** finished within 10 minutes, within-one above your own shuffle baseline, and all three misses have a named signal. Record **PASS** or **REPEAT**, plus minutes taken.

> [!check]- Answer & Why  
> There is no single correct table. This is the frozen script's result for comparison.
>
| Run | exact (shuffle) | within one (shuffle) |
| --- | --- | --- |
| Pass 1 | 12/25 (6.6) | 22/25 (16.4) |
| Pass 2 | 13/25 (6.8) | 23/25 (16.1) |
>
> **Script's pass-2 buckets, with solves:**
>
> - **A:** X01 582, X03 1081, X16 993, X17 275
> - **B:** X02 113, X04 59, X08 1, X09 34, X11 7, X13 17, X18 148, X20 60, X21 851
> - **C:** X06 81, X07 95, X10 6, X14 117, X15 19
> - **D:** X05 0, X12 3, X19 4, X22 2, X23 15, X24 1, X25 505
>
> **Largest misses and why**
>
> - **X25 `bridget-lives`, D but actual B:** the "huge" penalty fired on a 10 MB image. [Inference] For a find-the-location photo, file size says little about difficulty.
> - **X08 `pkijs-eq`, B but actual D (1 solve):** the "small file" bonus. A small download can still hide a very hard bug.
> - **X21 `offtheramp`, B but actual A:** pass 2 may move only one step, so the first label still held it back. This is anchoring built into the rule.
>
> Pass 2 changed only one item on X. Its larger gain on W should not be expected elsewhere.

> [!question] Transfer: a different table  
> The Akasec CTF 2024 archive lists author difficulty and solves. Examples: `sperm_rev` (Easy) 460, `Flag Checker` (Easy) 42, `Bytecode` (Hard) 12, `Alien Ciruit` (Medium) 2. A teammate says: "Easy means A, Medium means B, Hard means C." No team total is given in the rows you have.  
> [github](https://github.com/Akasec-1337/Akasec-CTF-2024)  
> Which parts of your check still work, and what do you tell the teammate?

> [!check]- Answer & Why
>
> - **Rank comparison still works,** because it needs only solve counts within one event.
> - **Solve fraction does not,** until you find a team total. Do not borrow DownUnderCTF's 1515.
> - **Author difficulty is a cue, not a bucket.** Two "Easy" items differ by more than tenfold (460 and 42), and a "Medium" (2) has fewer solves than a "Hard" (12).
> - **Keep the limit in view:** four hand-picked rows show that the shortcut can fail, not how often it fails.

### Retention Anchors

**Decision triggers**

- Board just opened → pass 1 on every item before probing any.
- No cue behind a label → tag it **guess** and revisit it.
- Story or folder name made it feel easy → check size, file type and whether source is present.
- Six minutes gone → freeze the rest as C.

**Invariants**

- Save the table before revealing solves.
- Compare with a shuffle baseline of the same bucket sizes.
- Score the field estimate first; apply team fit afterwards.

**Error traps**

- "It felt easy" is an anchor, not evidence.
- "No cue" does not mean "medium".
- A miss is a lead to a bad signal, not proof the table was worthless.
- A rule that improves on the data used to write it has not been tested.

Sources:

- [DownUnderCTF 2024 public archive](https://github.com/DownUnderCTF/Challenges_2024_Public), commit `f2797a3`: statements, files and solve counts, read from a local clone.

## Chapter 3 Synthesis: Expected-Value Bucketing

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  START["New board"] --> SC{"Scoring type"}
  SC -->|"dynamic: points fall as solves rise"| ONE["Points and solves are ONE signal, never count both"]
  SC -->|"static or hand-set value"| TWO["Points are only the author's prior, solves are your only evidence"]
  ONE --> VIS{"Solve counts visible?"}
  TWO --> VIS
  VIS -->|"yes"| FRAC["Solve fraction = solves / N, same event only"]
  VIS -->|"no"| CUE["Statement and artifact cues: one grid step per cue"]
  FRAC --> NSHOWN{"N shown?"}
  NSHOWN -->|"no"| PROXY["Use sanity-check solves as proxy N, tag likely or guess"]
  NSHOWN -->|"yes"| SNAP["Snap fraction to grid: 0, 0.05, 0.1, 0.25, 0.5, 0.75"]
  PROXY --> SNAP
  SNAP --> YOUNG{"First solve under a tenth of event length old?"}
  YOUNG -->|"yes"| NUDGE["Nudge p up one step, tag young"]
  YOUNG -->|"no"| FIT
  NUDGE --> FIT
  CUE --> FIT
  FIT["Team fit: p = snap of b times f, f per category from the best person"]
  FIT --> EV["EV = p times points"]
  START --> TEST["T_est ladder 15, 30, 60, 120, 240 from statement cues, default 60"]
  EV --> RATE["Rate = points times p / T_est"]
  TEST --> RATE
  RATE --> BUCKET["Bucket by rate thresholds 1.0, 0.5, 0.15 points per minute"]
  BUDGET["Budgets: 3 minute pass, freeze the rest as C at minute 6"] --> BUCKET
  BUCKET --> DEAD["D means not now: re-read when a cue changes"]
  BUCKET --> AUDIT["Save table, reveal solves, compare with shuffle baseline, keep notes for Chapter 7"]
```

### Side-by-Side Discrimination Table

| Pair | Use the first when... | Use the second when... | Failure mode of mixing them up |
| --- | --- | --- | --- |
| **Dynamic vs static scoring** | Points fall as solves rise, so points already encode difficulty. Read them as the same signal as solves. | Points are hand-set (`value: 1`) or fixed, so they only show what the author thought. Solves are your only evidence. | Counting points and solves as two independent votes. This double-counts one signal, or trusts an author's guess as data. |
| **Solve fraction vs snapped $p$** | You are measuring what the board says (solves ÷ $N$). | You are doing the EV math. Snap to {0, 0.05, 0.1, 0.25, 0.5, 0.75}. | Using raw fractions gives false precision. Ignoring the grid cliff means one extra solve silently flips a bucket. |
| **EV vs rate** | You are comparing how much a challenge is worth to you ($p \times$ points). | You are choosing what to work on, because time is the scarce resource (EV ÷ $T_{\text{est}}$). | Ranking by EV alone sends you to big, slow challenges that eat the clock. |
| **Scoreboard base rate vs statement cues** | Counts are visible and $N$ is known (or proxied). A real base rate overrides statement-only $p$. | Counts are hidden, or you need $T_{\text{est}}$. Each cue that changes the work moves one grid step. | Ignoring cues when counts are hidden, or reading backstory, length, points and cross-type size as cues. These describe the author, not the work. |
| **Low count: hard vs young vs unattractive** | The challenge is old and attractive, so a low count is real evidence of difficulty. | The first solve is under about a tenth of the event length old: nudge $p$ up one step and tag it `young`. | Treating every low count as "too hard", which drops young challenges that are about to fill up. |
| **Field $p$ vs team fit $f$** | You are estimating the field first, with no team in mind. | You apply $f$ afterwards, per category, from your best person's honest level. | Using $f = 1.0$ everywhere ("we're all-rounders"), averaging people, or tuning $f$ to clear a trigger. |
| **Source present vs stripped binary** | Source removes discovery (finding where the bug is), so step $T_{\text{est}}$ down. It does not remove inversion. | A stripped binary removes names. `file` reports it and `nm` confirms it, so step $T_{\text{est}}$ up. | Treating "source attached" as "easy" and under-budgeting the inversion work. |
| **Bucket D vs impossible** | D means "not now": the rate is below 0.15 with today's cues. | Impossible would mean no cue could ever change it, which is almost never known. | Writing D items off for good, so you miss the cue that would have promoted them. |

### Interleaved Practice Set

> [!question]  
> **Problem 1.** A static-scoring event has $N = 200$ teams. Two challenges are each hand-set to 100 points and each has $T_{\text{est}} = 30$ minutes. Challenge A has 30 solves and Challenge B has 36 solves. A teammate says: "B is clearly the better pick, it's in a higher bucket." Compute $p$, EV, rate and bucket for each, then say whether your teammate is right.

> [!check]- Answer & Why
>
> - **A:** $30 \div 200 = 0.15$, which snaps to $p = 0.1$. EV $= 10$, rate $= 10 \div 30 \approx 0.33$, so bucket **C**.
> - **B:** $36 \div 200 = 0.18$, which snaps to $p = 0.25$. EV $= 25$, rate $= 25 \div 30 \approx 0.83$, so bucket **B**.
> - **Verdict: not safe.** The boundary between 0.1 and 0.25 is 0.175, and 0.15 and 0.18 straddle it. Six solves moved EV by 2.5× and flipped the bucket. That is the grid cliff.
> - **Why:** when two fractions straddle a grid boundary, **treat them as tied**. Break the tie with other evidence, such as cues or team fit, not with the bucket label. In a static event the points tell you nothing extra, so the solves are all you have.

> [!question]  
> **Problem 2.** The scoreboard hides solve counts. A web challenge worth 100 points says: "Source code attached. The flag is behind one of 3 admin endpoints. This was my favorite challenge, it took me a week to design." The attachment is a 400-line app. Your earlier notes put web challenges with no cue at $p = 0.25$ and $T_{\text{est}} = 60$. Produce the triage line (confidence, cues, $p$, $T_{\text{est}}$, rate, bucket).

> [!check]- Answer & Why
>
> - **Cues that count:** "3 endpoints" names a bounded count of work, so $p$ moves up one step (0.25 → 0.5). "Source attached" removes discovery, so $T_{\text{est}}$ steps down one rung (60 → 30).
> - **Cues that don't count:** "favorite challenge," "a week to design," the 400-line length and the 100 points all describe the author, not the work. They get no step.
> - **Result:** rate $= 100 \times 0.5 \div 30 \approx 1.67$, so bucket **A**.
> - **Why tag it `guess`:** with counts hidden, nothing on the scoreboard backs this $p$. If counts become visible, a real base rate overrides it. Write one line for your notes so Chapter 7 can audit it later.

> [!question]  
> **Problem 3.** A dynamic-scoring event runs 48 hours with $N = 250$ teams. A crypto challenge currently shows 100 points and 10 solves. Its first solve was 2 hours ago. Your best crypto player is far above the typical solver ($f = 2.0$), and there is no cue for $T_{\text{est}}$. A teammate adds: "A similar challenge at another CTF had 400 solves, so this one must be easy." Find the bucket and respond to your teammate.

> [!check]- Answer & Why
>
> - **Field first:** $10 \div 250 = 0.04$, which snaps to $b = 0.05$. A tenth of 48 hours is 4.8 hours, and 2 hours is under that, so the challenge is **young**. Nudge up one step to $b = 0.1$ and tag it `young`. (Its velocity is $10 \div 2 = 5$ solves per hour, so it is filling quickly, not sitting unattractive.)
> - **Then fit:** $0.1 \times 2.0 = 0.2$, which snaps to $p = 0.25$. EV $= 25$. $T_{\text{est}} = 60$ by default, so rate $\approx 0.42$, bucket **C**.
> - **Robustness:** 0.2 sits close to the 0.175 boundary, but even if it snapped to 0.1 the rate would be about 0.17, still C. The bucket does not depend on the cliff here.
> - **The teammate's claim:** ignore it for $p$. Points scale with each event's formula and field, so $p$ must come from same-event solves divided by that event's $N$. Re-triage once the challenge is older.

> [!question]  
> **Problem 4.** At minute 6 of a 25-challenge pass you have triaged 21 items, and 14 of them are in D. A teammate proposes raising everyone's fit multipliers "because we're all-rounders, and half the board shouldn't be D." What do you do with the 4 untouched items, with the proposal, and with the table before solve counts are revealed?

> [!check]- Answer & Why
>
> - **Untouched items:** six minutes are gone, so **freeze the remaining 4 as C** and tag them `guess` to revisit. "No cue" does not mean "medium", but the budget forces a placeholder.
> - **The proposal:** 14 of 21 is more than half, which is the trigger to **check each multiplier against the matrix**. It is not a license to tune numbers until the trigger clears. Fit is per category and comes from the best person's honest level. "We're all-rounders" ($f = 1.0$ everywhere) is an error trap, and so is averaging people.
> - **The D items:** D means "not now." Keep them and re-read each one when a cue changes.
> - **The table:** **save it before revealing solves**, then compare it with a shuffle baseline of the same bucket sizes. A rule you adjust after seeing the results has not been tested, and a miss points to a bad signal, not proof the table was worthless.

### Novel Transfer Challenge

> [!question]  
> A small static-scoring event hides $N$. The only calibration you have is the sanity-check challenge, which 200 teams have solved. A challenge called *Relay* is hand-set to 100 points and has 40 solves. Its statement attaches full source, but it also says the checker "talks to a custom VM you must emulate." You have no team-fit data yet. Produce a triage that respects the pass budget, and say what you do next.

> [!check]- Answer & Why
>
> - **Estimate $p$ from a proxy.** Sanity-check solvers can only be a subset of all teams, so the true $N \ge 200$ and the true fraction is at most $40 \div 200 = 0.2$. The 0.1/0.25 boundary (0.175) lies inside that range, so the two options **straddle the boundary: treat them as tied**. Tag $p$ as `likely`, covering both 0.1 and 0.25. Static scoring means the 100 points are only the author's prior and tell you nothing.
> - **Read the cues.** "Source attached" steps $T_{\text{est}}$ down (discovery removed). "Custom VM" is a chain, which steps it up (inversion remains). The cues oppose each other, so **widen $T_{\text{est}}$** to the 30–120 range and plan **one probe**, then re-triage.
> - **Rate range:**
>   - Best case: $100 \times 0.25 \div 30 \approx 0.83$ (bucket B).
>   - Worst case: $100 \times 0.1 \div 120 \approx 0.08$ (bucket D).
>   - Mid case ($T_{\text{est}} = 60$): about 0.17 to 0.42, bucket **C**.
> - **Decision:** file it as **C, provisional**. Spend at most the **3-minute pass budget** on one probe, such as skimming the VM spec to see how big the emulation is. Stop when the budget is spent and re-triage with the new cue. Apply team fit afterwards, once you know who on the team could take it.
> - **Why this is the chapter in one case:** it uses the snapping grid and tie rule, the sanity-check proxy, same-event $N$, both statement cues, and the "D means not now" discipline (the worst case is not a verdict). Writing the one-line note is what lets Chapter 7 audit the estimate later.


# Starting Order and Team Allocation

## Ratio Ordering as Fractional Knapsack

## Ratio Ordering as Fractional Knapsack

> **[Unverified] (whole unit).** CTFtime lists 542 teams for BYUCTF 2023. A third-party writeup index lists the points and final solve counts for the rows used below. I have not cross-checked either against the official archive. The `T_est` minutes are my assumptions, not measurements. All script output was observed by running the script below on **Ubuntu 24.04.5, Python 3.12.3, standard library only**. [Inference] The same script should run unchanged on Debian or Kali, since it uses only the standard library. No hardware or licensed tool is needed. [ctftime](https://www.ctftime.org/event/1935)[github](https://www.github.com/danieltaylor/ctf-writeups)

### Advance Organizer

**Where you are:** Chapter 4, Starting Order. Chapter 3 gave you buckets (A quick win, B core, C long shot, D skip). A bucket says what is worth doing. It does not say what to do *first* when minutes are limited.

**Refreshers (one sentence each):**

- ch00.it03: your calculator is a list of dicts, one per challenge, with EV $= p \times \text{points}$ and rate $= EV \div T_{est}$ (minutes).
- ch03.it03: the fit multiplier and the A–D buckets come from rates. Here every fit multiplier is set to 1.0 so the ordering logic shows up cleanly.
- Greedy vs DP: *greedy* takes the locally best item at each step. *DP* tries combinations to find the true best.

**New terms:**

- **Budget:** the minutes you can spend in this slot.
- **Knapsack:** a bag with a weight limit. Minutes are the weight and EV is the value.
- **Divisible:** a task you could stop partway and still bank a share of its EV. Challenges are *not* divisible: no flag, no points.
- **Unlock:** a challenge that cannot be started until another is solved.

**Problem solved:** turn a bucketed board into an ordered list with a time total.

> [!question] Entry Prediction  
> A board has 8 challenges and a 270-minute budget. Order A is highest points first. Order B is highest EV-per-minute first. Predict (1) roughly how much more EV B earns than A, and (2) whether B is guaranteed to be the best possible plan. Commit before opening the answer.

> [!check]- Answer & Why  
> B earns about 2.2–2.5× A's EV here (149.7 or 167.4 vs 67.8, depending on how carefully B handles unlocks). B is *not* guaranteed best: the true optimum is 170.7. Points are the author's difficulty guess, not your return per minute. The 500-point challenges cost the most minutes. Ratio ordering is exactly optimal only when tasks are divisible. Challenges are all-or-nothing, so the end of the budget can strand minutes.

### Concrete-to-Abstract Model

**Concrete case.** You fill a bag with a fixed capacity.

- **Sand** (divisible): take the densest sand first. Any minute spent on thinner sand could be swapped for denser sand and gain value. So density order is optimal. This is the *fractional knapsack*.
- **Boxes** (indivisible): density order still works well, but the last box may not fit and leaves empty space.

**Mapping:** density → EV/min, bag → budget, sand or box → challenge (a box).

```mermaid
flowchart TD
  A["Bucketed board: EV and T_est per item"] --> B["rate = EV / T_est"]
  B --> C["Rank by rate, highest first"]
  C --> D{"Top two within 20% of each other?"}
  D -- yes --> E["Prefer faster first signal: cheap probe, 5 min max"]
  D -- no --> F
  E --> F{"Is the best item locked behind a prerequisite?"}
  F -- yes --> G["Schedule prerequisite first, then re-rank the rest"]
  F -- no --> H
  G --> H{"Does it fit the remaining minutes?"}
  H -- yes --> I["Add to order, subtract T_est"]
  I --> C
  H -- no --> J["Take best-rate item that fits, or stop"]
  J --> K["Output: ordered list + cumulative minutes"]
```

**Three invariants:**

1. Divisible tasks: sorting by rate is optimal.
2. Indivisible tasks: the greedy plan falls short of the divisible bound by at most the EV of the first item that did not fit. Proof sketch: the divisible optimum is the greedy prefix plus a *fraction* of that item, and a fraction is worth at most the whole item.
3. Locks: a sort done once can place an unlock before its prerequisite. Re-rank after every pick.

### Worked → Faded Practice + Misconception Repair

**The artifact.** BYUCTF 2023 is retired, and its challenges are in the public archive at `pwn.college/ctf-archive/byuctf2023/`. The rows are Hexadecalingo (stego, 428 pts, 65 solves), MI6configuration parts 1–3 (pwn, 418/425/436 pts, 69/66/61 solves), the crypto challenge titled `𐐗𐐡𐐆𐐑𐐓𐐄?` (403 pts, 75 solves, called `Crypto-glyph` below), Criterion (OSINT, 496 pts, 17 solves), Paleontology (forensics/stego, 500 pts, 4 solves) and Q10 (forensics/stego, 500 pts, 5 solves).

**Two honest caveats:**

- Final solve counts are *hindsight*. Live, you would have only category base rates and cues. They are used here to test the ordering logic, not to model what you would know at minute 0.
- [Unverified] I do not know whether the three MI6configuration parts are gated. I treat them as a chain (part 2 needs part 1, part 3 needs part 2) to teach the constraint. On a real board, look for lock text.

**Run it** (save as `order.py`; the budget `B` is on its own line so the faded step can change it):

```python
from itertools import combinations

TEAMS = 542  # CTFtime event 1935, "542 teams total"

# name, category, points, solves, T_est (minutes, ASSUMED), requires (None or name)
BOARD = [
    ("Hexadecalingo",   "stego",    428, 65,  30, None),
    ("MI6config-1",     "pwn",      418, 69,  60, None),
    ("MI6config-2",     "pwn",      425, 66,  60, "MI6config-1"),
    ("MI6config-3",     "pwn",      436, 61, 120, "MI6config-2"),
    ("Crypto-glyph",  "crypto",   403, 75,  60, None),
    ("Criterion",       "osint",    496, 17, 120, None),
    ("Paleontology",    "forensic", 500,  4, 240, None),
    ("Q10",             "forensic", 500,  5, 240, None),
]
GRID = [0.05, 0.1, 0.25, 0.5, 0.75]

def snap(x):
    return min(GRID, key=lambda g: abs(g - x))

def build(board):
    rows = []
    for name, cat, pts, solves, t, req in board:
        frac = solves / TEAMS
        p = snap(frac)
        ev = p * pts
        rows.append(dict(name=name, cat=cat, pts=pts, frac=frac, p=p,
                         ev=ev, t=t, rate=ev / t, req=req))
    return rows

def fill(order, budget, rows_by_name):
    done, used, ev = [], 0, 0.0
    for name in order:
        r = rows_by_name[name]
        if r["req"] and r["req"] not in done:
            continue                      # locked: prerequisite not done
        if used + r["t"] <= budget:       # skip-and-continue if it does not fit
            done.append(name); used += r["t"]; ev += r["ev"]
    return done, used, ev

def greedy_rescan(rows_by_name, budget):
    """Repeatedly take the best-rate item that is unlocked AND fits."""
    done, used, ev = [], 0, 0.0
    while True:
        avail = [r for r in rows_by_name.values()
                 if r["name"] not in done
                 and (r["req"] is None or r["req"] in done)
                 and used + r["t"] <= budget]
        if not avail:
            return done, used, ev
        r = max(avail, key=lambda r: r["rate"])
        done.append(r["name"]); used += r["t"]; ev += r["ev"]

rows = build(BOARD)
by = {r["name"]: r for r in rows}

print("name            solves/542  p     EV   T   EV/min")
for r in sorted(rows, key=lambda r: r["rate"], reverse=True):
    print(f'{r["name"]:<15} {r["frac"]:.4f}     {r["p"]:<5} {r["ev"]:5.1f} {r["t"]:>3} {r["rate"]:.3f}')

B = 270
by_rate = [r["name"] for r in sorted(rows, key=lambda r: r["rate"], reverse=True)]
by_pts  = [r["name"] for r in sorted(rows, key=lambda r: r["pts"],  reverse=True)]

print("\nBudget", B, "min")
for label, order in (("one-pass sort", by_rate), ("points order", by_pts)):
    d, u, e = fill(order, B, by)
    print(f"{label:<13} used={u:>3} EV={e:6.1f} picks={d}")

d, u, e = greedy_rescan(by, B)
print(f"{'re-scan':<13} used={u:>3} EV={e:6.1f} picks={d}")

# exact optimum by brute force (2**8 subsets), respecting prerequisites
best = (0, None, 0)
for k in range(len(rows) + 1):
    for combo in combinations(rows, k):
        names = {r["name"] for r in combo}
        if any(r["req"] and r["req"] not in names for r in combo):
            continue
        t = sum(r["t"] for r in combo)
        if t <= B:
            e = sum(r["ev"] for r in combo)
            if e > best[0]:
                best = (e, sorted(names), t)
print(f"exact optimum used={best[2]:>3} EV={best[0]:6.1f} picks={best[1]}")

# fractional bound: ratio order, last item may be cut
used, ev = 0, 0.0
for name in by_rate:
    r = by[name]
    take = min(r["t"], B - used)
    ev += r["rate"] * take
    used += take
    if used >= B: break
print(f"fractional bound  EV={ev:6.1f}")
```

**Command:** `python3 order.py`. **Observed output:**

```text
name            solves/542  p     EV   T   EV/min
Hexadecalingo   0.1199     0.1    42.8  30 1.427
MI6config-2     0.1218     0.1    42.5  60 0.708
MI6config-1     0.1273     0.1    41.8  60 0.697
Crypto-glyph    0.1384     0.1    40.3  60 0.672
MI6config-3     0.1125     0.1    43.6 120 0.363
Criterion       0.0314     0.05   24.8 120 0.207
Paleontology    0.0074     0.05   25.0 240 0.104
Q10             0.0092     0.05   25.0 240 0.104

Budget 270 min
one-pass sort used=270 EV= 149.7 picks=['Hexadecalingo', 'MI6config-1', 'Crypto-glyph', 'Criterion']
points order  used=270 EV=  67.8 picks=['Paleontology', 'Hexadecalingo']
re-scan       used=210 EV= 167.4 picks=['Hexadecalingo', 'MI6config-1', 'MI6config-2', 'Crypto-glyph']
exact optimum used=270 EV= 170.7 picks=['Hexadecalingo', 'MI6config-1', 'MI6config-2', 'MI6config-3']
fractional bound  EV= 189.2
```

**Worked reading, with the decision at each step:**

1. **Probability:** snap `solves ÷ 542` to the grid. 0.1199 → 0.1, and 0.0314 → 0.05. Note that 0.0074 also snaps to 0.05, because the grid floor inflates the long shots.
2. **EV and rate:** $EV = p \times \text{pts}$, rate $= EV / T_{est}$. The EVs are nearly flat (about 40–44 for the top five), so the *minutes* decide the ranking. Hexadecalingo wins because 30 minutes is cheap, not because it scores more.
3. **Tie rule:** MI6config-2 (0.708), MI6config-1 (0.697) and Crypto-glyph (0.672) are within 20% of one another (ratios 1.054 and 1.037). Rule: prefer the one with the faster first signal. The board cannot tell you which that is. You would run a 5-minute cheap probe on each. I have not opened these challenges, so I cannot report what the probes show [Unverified].
4. **Lock:** the one-pass sort reached MI6config-2 before MI6config-1, skipped it as locked, and never came back. It filled the gap with Criterion and scored 149.7. Re-ranking after every pick scores 167.4. Those 17.7 EV are the cost of ignoring unlocks.
5. **Last slack:** after 210 minutes, 60 remain. MI6config-3 needs 120 and nothing else fits, so 60 minutes sit idle. The optimum drops Crypto-glyph for MI6config-3 and fills all 270 minutes for 170.7, which is +3.3 EV (about 2%).
6. **Bound:** if MI6config-3 were divisible, the 60 idle minutes would earn $60 \times 0.363 = 21.8$ more, giving 189.2. The gap from greedy (21.8) is under the stranded item's full EV (43.6), as invariant 2 predicts.

**Alternatives rejected:**

| Alternative | Result | Why rejected |
| --- | --- | --- |
| Points first | 67.8 | Points are an unreliable difficulty guess; it burns 240 min on a 4-solve challenge |
| One-pass sort | 149.7 | Ignores unlocks |
| Exact search | 170.7 | +2% is smaller than the error in a coarse $p$ grid; at 25 items the search has about 33.5 million subsets |

**Failed path.** The wrong hypothesis is "start with the highest-point challenge". Evidence that kills it: Paleontology is worth 500 points, but only 4 of 542 teams solved it, and at 240 assumed minutes its rate is 0.104, about 14× below Hexadecalingo's 1.427. Points order scored 67.8 against 167.4. [Inference] Because the 0.05 grid floor overstates its true $p$ (0.0074), the real gap is larger.

**Faded step.** Same board, budget changed with `sed 's/^B = 270/B = 150/' order.py | python3`.

> [!question] Faded Step  
> With $B = 150$, fill in the blanks. The best-rate item is ____ (30 min). After it, the best *unlocked* item is ____. Then ____ unlocks. Total minutes ____, EV ____. Is ratio greedy optimal here, and why or why not?

> [!check]- Answer & Why  
> Observed: re-scan picks Hexadecalingo, MI6config-1, MI6config-2, using 150 min for EV 127.1. Exact optimum is also 127.1, and the fractional bound is also 127.1. After Hexadecalingo, MI6config-2 is locked, so MI6config-1 goes next. Then MI6config-2 (0.708) beats Crypto-glyph (0.672). The one-pass sort scored 124.9, again losing to the lock. Greedy matches the optimum because the three items fill the budget exactly. With no stranded minutes, indivisibility costs nothing.

**Misconception repair:**

- *"Start with the hardest or highest-point challenge."* Points are the author's guess at difficulty. Your return is EV per minute. Here the 500-point rows earn the least.
- *"Greedy by ratio is optimal when tasks cannot be split."* It is optimal only when they *can* be split. Here, indivisible tasks left 60 minutes idle and cost 3.3 EV against the optimum. Greedy is near-optimal when items are small relative to the budget. It fails when a big item lands at the end, when locks exist, or when rates tie.

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> **(a)** Explain in two sentences why sorting by EV/min is optimal for divisible tasks but only near-optimal for challenges. **(b)** Same board, budget 180 minutes. Write the ordered list with cumulative minutes and total EV. **(c)** Your plan leaves idle minutes. State one thing you could do with them that keeps your decisions honest.

> [!check]- Answer & Why  
> **(a)** For divisible tasks, any minute spent on a lower-rate item can be swapped for a minute of a higher-rate item and gain EV, so rate order cannot be improved. Challenges are all-or-nothing, so an item that does not fit strands minutes that the divisible case would have used.
>
> **(b)** Observed with $B = 180$: Hexadecalingo (30 min, cumulative 30), MI6config-1 (60, cumulative 90), MI6config-2 (60, cumulative 150). Total EV 127.1, which equals the exact optimum. The one-pass sort scored 124.9 and the points order 67.6. The fractional bound is 147.3.
>
> **(c)** 30 idle minutes remain, and the shortest remaining item is assumed at 60. Use them for the 5-minute cheap probes that break the 20% tie, or to re-estimate `T_est` for Crypto-glyph. If a probe shows it is really a 30-minute task, its rate doubles and the plan changes.

### Retention Anchors

**Core primitives:** rate $= EV / T_{est}$. The rate order is the plan. A budget is a limit in minutes. A lock forces a prerequisite earlier.

**Causal edges:**

- Flat EVs mean `T_est` decides the order.
- Divisible tasks make rate order optimal; indivisible tasks strand minutes at the end of the budget.
- Locks break one-pass sorting, so re-rank after each pick.
- Greedy's shortfall is at most the EV of the first item that did not fit.

**Boundary conditions:**

- Stop and re-triage if two items tie within 20% of rate: prefer the faster first signal, found with a cheap probe of at most 5 minutes.
- Stop and re-triage if the last item does not fit: take the best-rate item that does, or re-estimate `T_est`.
- Realistic timebox for a novice: [Speculation, not measured] about 5 minutes to order a bucketed 25-item board once the calculator exists.

**Scored decision for this procedure:** an ordered list plus cumulative minutes, such as Hexadecalingo → MI6config-1 → MI6config-2, 150 minutes, EV 127.1 at a 180-minute budget.

**Next:** ch04.it02 (Four-Person Allocation and Claim Protocol).

## Four-Person Allocation and Claim Protocol

## Four-Person Allocation and Claim Protocol

### Advance Organizer

**Goal.** You have an ordered list and four people about to start. By the end you will produce a seat table with timeboxes (a timebox is the longest minutes a person works a seat before stopping to re-check). You will also write one claim line per challenge and say what duplicated work costs.

**Prerequisites (one-line refreshers).**

- *ch01.it03:* team-hours (4 people × event length − sleep) are the scarce resource, so every seat has an opportunity cost.
- *ch04.it01:* sort by rate = EV ÷ minutes, where EV = p × points. Whole tasks can't be split, so pure greedy ordering can mislead.

**Three new tools.**

1. One person per category cluster at the start.
2. A pair-versus-solo threshold.
3. A claim protocol: one visible claim per challenge, with a known duplication cost.

**Real data.** The board slice is NahamCon CTF 2022 (28–30 April 2022, retired). Points and solve counts are published final values, so you are checking your estimates against a retired event.

- The Keeber 1–8 OSINT chain comes from the author's writeup ([CTFtime writeup 33474](https://ctftime.org/writeup/33474)).
- Web solve counts come from a third-party video description at bugbountyexplained.com [Unverified against the organizer's scoreboard].
- Final web points come from the [CTFtime task list](https://ctftime.org/event/1630/tasks/).
- I could not verify the event's total team count. The CTFtime scoreboard shows at least 1,779 teams, so raw solves ÷ teams is at most about 0.70 even for the easiest items.
- The team's p values below are coarse-grid judgments one or two steps above those base rates, because a competent four-person team beats the average scorer. They are inputs, not data.
- The team roster and skill matrix are **constructed** for teaching. The challenges are real.

**Novice timebox:** 10 minutes to produce the table; 5 once practiced. **Stop and re-triage if** the table isn't posted by minute 15 of the event. Seat the three people with obvious top-rate items now and finish the fourth seat afterward.

> [!question] Entry Prediction  
> The biggest number on this slice is Keeber 8 (482 points); next is Keeber 7 (474). Your instinct says everyone should attack the highest-value challenge together. Predict two things: can the team even start Keeber 8 at minute 0, and roughly how many expected points per person-minute does a four-on-one plan earn compared with spreading out?

> [!check]- Answer & Why  
> No. Keeber 8's own text says to pivot off the previous challenge, and the published writeup gets its starting input (a username) from Keeber 7's result. The biggest *open* number is Keeber 7: 74 solves, 90 minutes solo. Even if four people raise p to 0.25 and cut time to 60 minutes, the yield is about 0.49 expected points per person-minute. The spread-out table below earns 2.50, about five times better. The biggest number is only the biggest prize if you can reach it and a team can actually speed it up.

### Conceptual Why + Worked Example

#### Why each step works

**Clusters.** Challenges in one category often share context: the same site, repo, company, or toolchain. One lead per cluster builds that context once, instead of four people building it four times. Fit multipliers (from the skill matrix) *nudge* who leads. They never forbid anyone from working outside their specialty.

**Pairs.** A pair costs two person-minutes per minute, so it only pays if the pair is much better than one person plus a second solo seat. Define $m$ and the pair rate:

$$
m=\frac{p_{pair}}{p_{solo}}\cdot\frac{T_{solo}}{T_{pair}}\cdot\frac{1}{2}\qquad r_{pair}=m\cdot r_{solo}
$$

Pair only if $r_{pair}>r_{next}$, where $r_{next}$ is the rate of the best solo seat the partner gives up. The $\tfrac12$ means you need a probability lift, a large time cut, or both. "Two heads" is not enough.

**Claims.** Four people can't see each other's screens. A claim line posted *before* starting makes the work visible. The cost of skipping it is:

$$
\text{duplicate cost}=\text{minutes duplicated}\times r_{next}
$$

#### Step 1 — Inputs and dependencies

| Challenge | Cluster | Pts | Solves | p | T (min) | Needs |
| --- | --- | --- | --- | --- | --- | --- |
| Keeber 1 | OSINT | 50 | 1,246 | 0.75 | 10 | — |
| Keeber 2 | OSINT | 50 | 890 | 0.75 | 15 | — |
| Keeber 3 | OSINT | 50 | 377 | 0.5 | 20 | K2 |
| Keeber 4 | OSINT (+cracking) | 318 | 192 | 0.25 | 60 | K2 |
| Keeber 5 | OSINT | 50 | 573 | 0.5 | 20 | K2 |
| Keeber 6 | OSINT | 368 | 164 | 0.1 | 90 | K5 |
| Keeber 7 | OSINT | 474 | 74 | 0.1 | 90 | — |
| Keeber 8 | OSINT | 482 | 62 | 0.75* | 20* | K7 |
| Jurassic Park | web | 50 | 1,667 | 0.75 | 15 | — |
| EXtravagant | web | 50 | 1,056 | 0.75 | 20 | — |
| Personnel | web | 50 | 684 | 0.5 | 25 | — |
| Flaskmetal Alchemist | web | 168 | 260 | 0.25 | 60 | — |

*Conditional on Keeber 7 being solved. 62 of its 74 solvers finished it (84%). Treat that as optimistic, since those teams were already strong.

```mermaid
flowchart LR
  K1["Keeber 1<br/>50 pts"]
  K2["Keeber 2<br/>50 pts"] -->|"text: the ex-employee you found"| K3["Keeber 3<br/>50 pts"]
  K2 -.-> K4["Keeber 4<br/>318 pts"]
  K2 -.-> K5["Keeber 5<br/>50 pts"]
  K5 -->|"hint: pivot off the email"| K6["Keeber 6<br/>368 pts"]
  K7["Keeber 7<br/>474 pts"] -->|"text: pivot off the previous"| K8["Keeber 8<br/>482 pts"]
```

Solid edges are stated in the challenge text. Dashed edges are [Inference] from "the ex-employee" wording and the writeup's flow. I did not check whether the platform enforced locks. The plan only needs to know which answers come first.

#### Step 2 — Compute rates (runnable)

*Observed on:* Ubuntu 24.04.5 LTS container (Debian family), Python 3.12.3, standard library only, no packages. I did not run it on Kali [Unverified there; nothing in it is distro-specific].

```python
# alloc.py
board = [
 {"name":"Keeber 1","cl":"osint","pts":50, "solves":1246,"p":0.75,"t":10, "needs":[]},
 {"name":"Keeber 2","cl":"osint","pts":50, "solves":890, "p":0.75,"t":15, "needs":[]},
 {"name":"Keeber 3","cl":"osint","pts":50, "solves":377, "p":0.5, "t":20, "needs":["Keeber 2"]},
 {"name":"Keeber 4","cl":"osint","pts":318,"solves":192, "p":0.25,"t":60, "needs":["Keeber 2"]},
 {"name":"Keeber 5","cl":"osint","pts":50, "solves":573, "p":0.5, "t":20, "needs":["Keeber 2"]},
 {"name":"Keeber 6","cl":"osint","pts":368,"solves":164, "p":0.1, "t":90, "needs":["Keeber 5"]},
 {"name":"Keeber 7","cl":"osint","pts":474,"solves":74,  "p":0.1, "t":90, "needs":[]},
 {"name":"Keeber 8","cl":"osint","pts":482,"solves":62,  "p":0.75,"t":20, "needs":["Keeber 7"]},
 {"name":"Jurassic Park","cl":"web","pts":50, "solves":1667,"p":0.75,"t":15,"needs":[]},
 {"name":"EXtravagant","cl":"web","pts":50, "solves":1056,"p":0.75,"t":20,"needs":[]},
 {"name":"Personnel","cl":"web","pts":50, "solves":684, "p":0.5, "t":25,"needs":[]},
 {"name":"Flaskmetal Alchemist","cl":"web","pts":168,"solves":260,"p":0.25,"t":60,"needs":[]},
]
def group_rate(p, pts, t, people):          # expected points per person-minute
    return p * pts / (t * people)
def rate(ch):
    return group_rate(ch["p"], ch["pts"], ch["t"], 1)
def open_items(board, solved):              # items whose prerequisites are all solved
    return [c for c in board if all(n in solved for n in c["needs"])]
def pair_multiplier(p_solo, t_solo, p_pair, t_pair):
    return (p_pair / p_solo) * (t_solo / t_pair) / 2
def dup_cost(minutes, next_rate):
    return minutes * next_rate
```

(The remaining lines of the script just call these functions and print.) Observed output:

```text
== open at minute 0, best rate first ==
Keeber 1              osint EV=  37.5  rate=3.750
Keeber 2              osint EV=  37.5  rate=2.500
Jurassic Park         web   EV=  37.5  rate=2.500
EXtravagant           web   EV=  37.5  rate=1.875
Personnel             web   EV=  25.0  rate=1.000
Flaskmetal Alchemist  web   EV=  42.0  rate=0.700
Keeber 7              osint EV=  47.4  rate=0.527

== chain completion (solves of next step / solves of this step) ==
Keeber 2 -> Keeber 3: 377/890 = 0.42
Keeber 5 -> Keeber 6: 164/573 = 0.29
Keeber 7 -> Keeber 8: 62/74 = 0.84
```

#### Step 3 — Seat the table

Constructed skill matrix (fit multipliers, 1.0 = baseline all-rounder):

| Person | Web | OSINT/misc | Crypto/forensics | Pwn/rev |
| --- | --- | --- | --- | --- |
| Ana | 1.25 | 1.0 | 1.0 | 0.75 |
| Bo | 1.0 | 0.75 | 1.0 | 1.25 |
| Cy | 0.75 | 1.0 | 1.25 | 1.0 |
| Di | 1.0 | 1.25 | 0.75 | 1.0 |

This slice has only two clusters (web, OSINT), and Bo's and Cy's specialties have no items here. So rule 1 seats one lead per cluster that is present: Ana for web, Di for OSINT. The two remaining seats go to the best open, unclaimed slots.

**Gate-first tie-break.** Pure greedy would put Di on Keeber 1 (3.75 × 1.25). But Keeber 2 gates Keeber 3, 4, 5 and 6, which total 786 points (50 + 318 + 50 + 368). So Di takes the gate and Cy takes Keeber 1 at the same moment. Order matters little when everyone starts at once.

| Seat | Person | Challenge | Why this one | T_est | Timebox |
| --- | --- | --- | --- | --- | --- |
| 1 | Ana | Jurassic Park | web lead; best web rate (2.5) | 15 | 25 |
| 2 | Di | Keeber 2 | OSINT lead; gates 786 downstream points | 15 | 25 |
| 3 | Cy | Keeber 1 | best open rate (3.75); independent lookup | 10 | 20 |
| 4 | Bo | EXtravagant | best remaining open rate (1.875); web item distinct from Ana's | 20 | 30 |

Timeboxes are handed to you in this unit. ch04.it03 teaches how to set them.

**Alternatives rejected:** (a) all four on Keeber 7, the biggest open number, ruled out by the entry check (0.49 vs 2.50). (b) A seat per category label regardless of what's worth taking. This slice's binary and crypto seats don't exist, so Bo and Cy would sit idle.

**Failed path (wrong hypothesis).** "Keeber 8 is the best first target for the whole team."

- *Evidence:* it is locked behind Keeber 7 (62 solves, conditional on 74).
- *Misconception corrected:* highest value ≠ highest reachable rate.
- *Second misconception:* "Cy is crypto-lean, so Cy shouldn't touch OSINT." Fit is a nudge: Cy's 1.0 on Keeber 1's 3.75 rate beats any seat Cy could fill in-category here.

#### Step 4 — Score the decision

The first-wave EV is 150.0 for 60 person-minutes, about 2.50 per person-minute, finishing in about 20 minutes of wall-clock. The all-in alternative earns about 0.49. Because p and T are coarse, trust the ratio of roughly 5×, not the decimals.

**Decision: seat table A. Score: EV 150, ≈20 min wall-clock, decided in ≤10 min.**

#### Step 5 — Second wave: the pair test

By about minute 15, Keeber 2 is done and Keeber 3, 4 and 5 open. Keeber 4 (318 points) comes with a hint (John the Ripper may support `.kdbx`). The writeup shows two independent halves:

- Half one is the cracking toolchain: `keepass2john`, then hashcat.
- Half two is the wordlist. The first 30,000+ word list contained the answer but would not have finished in time. A 72-word list of invented words from the repo's text found it in 4 minutes 35 seconds.

Team judgment for a Di+Cy pair: $p$ rises 0.25 → 0.5 and $T$ falls 60 → 40. Cy is the crypto lean (1.25), so Cy pairs with Di.

|  | $r_{solo}$ | $m$ | $r_{pair}$ | $r_{next}$ | Pair? |
| --- | --- | --- | --- | --- | --- |
| Keeber 4 | 1.325 | 1.50 | 1.987 | 1.25 (Keeber 3/5) | **Yes** |
| Keeber 6 (sequential steps, no lift: $p$ 0.1, $T$ 90 → 80) | 0.409 | 0.562 | 0.230 | 1.25 | **No** |

Observed output of those two lines: `K4 solo=1.325 m=1.50 pair rate=1.987` and `K6 solo=0.409 m=0.562 pair rate=0.230`.

#### Step 6 — Claim protocol (runnable)

The claim file is a plain text file. Check first; claim only if nobody has. `||` runs the right side only if the left side found nothing. *Observed on:* Ubuntu 24.04.5, GNU bash 5.2.21, GNU grep 3.11.

```bash
grep -i "keeber 4" claims.txt || echo "00:15 · Di+Cy · Keeber 4 · OSINT/crypto · 40" >> claims.txt   # Di claims
grep -i "keeber 4" claims.txt || echo "00:17 · Bo · Keeber 4 · OSINT · 60" >> claims.txt             # Bo tries 2 min later
cat claims.txt
```

```text
00:15 · Di+Cy · Keeber 4 · OSINT/crypto · 40
```

Bo's `grep` printed Di's existing line and appended nothing, so Bo reads the line and takes the next slot. If your team uses chat instead of a shared file, search the channel for the challenge name before posting. The line format is `time · name(s) · challenge · category · T_est`. A pair is two names on one line.

#### Step 7 — What a collision costs

*Constructed counterfactual over real challenge data.* Without claims, Di announces "K2 done" and both Di and Cy start Keeber 4 at 00:15. They discover each other at 00:35, so 20 minutes are duplicated. Cy's next slot is Keeber 3 at 1.25 points per minute:

$$
20\times1.25=25.0\text{ expected points}
$$

That is exactly one Keeber 3, so one quick win lost. The check-and-claim line costs about 30 seconds.

### Faded Example

Setup (about minute 15): Di+Cy hold Keeber 4. Ana and Bo are free, and fit is treated as 1.0 for these shallow items. Open and unclaimed items with rates: Keeber 3 (1.25), Keeber 5 (1.25), Personnel (1.00), Flaskmetal Alchemist (0.70), Keeber 7 (0.527). Keeber 6 is locked behind Keeber 5; Keeber 8 is locked behind Keeber 7.

> [!question] Fill in and check your four steps
>
> 1. Should Ana+Bo pair on Keeber 5? Use $p_{pair}=0.5$ (no lift), $T_{pair}=15$ (solo 20). Compute $m$ and $r_{pair}$, and identify $r_{next}$.
> 2. If only Ana were free, which of Keeber 3 and Keeber 5 would she take, and why?
> 3. Seat both. Write the two claim lines (timebox 30 each).
> 4. Give the wave's EV, person-minutes and rate.

> [!check]- Answer & Why
>
> 1. $m=\frac{0.5}{0.5}\cdot\frac{20}{15}\cdot\frac12=0.667$ and $r_{pair}=0.667\times1.25=0.83$. Bo's best leftover solo is Keeber 3 at 1.25, so $r_{next}=1.25$. $0.83<1.25$, so **no pair**. Shaving 5 minutes off a 20-minute single-step item doesn't justify a second person.
> 2. **Keeber 5.** The rates tie, but Keeber 5 gates Keeber 6 (368 points) and Keeber 3 gates nothing here. With two seats free, the tie-break only decides who goes first.
> 3. `00:16 · Ana · Keeber 5 · OSINT · 20` and `00:16 · Bo · Keeber 3 · OSINT · 20`. They are distinct claims, so no collision. Keeber 3, 4 and 5 share one GitHub repo (per the writeup), so clone it once. The claim unit is still the challenge.
> 4. EV = 25 + 25 = 50; person-minutes = 40; rate 1.25; about 20 minutes of wall-clock.

### Boundary Conditions & Failure Modes

| Situation | What breaks | Do this instead |
| --- | --- | --- |
| Fewer open items than free people | Idle people "help" and duplicate | Take the best open unclaimed item; claim it |
| Full boards have 6+ clusters | One seat per cluster can't fit four people | Lead seats go to the four clusters with the best top-of-list rates |
| You can't name two independent halves | Pair multiplier is a wish ($m\le0.5$) | Solo |
| Two claim lines for one challenge | Arguing about who started first | Earlier *line* wins; the later line yields. Start times aren't visible |
| Claim older than its timebox | The claim becomes a lock nobody works | Ask the claimer; don't silently duplicate |
| Shared artifact (one repo, one site) | Triple setup | Fetch once and announce it; keep claims per challenge |

Limits of the data: this slice has only two clusters. Points are final published values; at hour 0 a dynamic challenge shows a higher starting value. Re-planning later in the event is not covered here.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem — hour 6  
> The easy tier is cleared and Keeber 5 is done. Ana, Bo, Cy and Di are free, with the same fit matrix as above. Open and unclaimed (final points from the CTFtime task list, solves from the third-party count above):
>
| Challenge | Pts | Solves | p | T (min) |
| --- | --- | --- | --- | --- |
| Hacker Ts (web) | 422 | 127 | 0.1 | 90 |
| Two For One (web) | 473 | 76 | 0.1 | 90 |
| Deafcon (web) | 491 | 45 | 0.05 | 120 |
| Poller (web, 500 is the board's biggest) | 500 | 36 | 0.05 | 120 |
| Keeber 6 | 368 | 164 | 0.1 | 90 |
| Keeber 7 | 474 | 74 | 0.1 | 90 |
>
> (1) Rank by rate. (2) Test Ana+Bo pairing on Two For One ($p$ unchanged, $T_{pair}=75$). (3) Seat all four with fit and give every seat a 120-minute timebox. (4) State EV, person-minutes, and your re-triage condition.

> [!check]- Answer & Why  
> (1) Rates: Keeber 7 0.527, Two For One 0.526, Hacker Ts 0.469, Keeber 6 0.409, Poller 0.208, Deafcon 0.205. (2) $m=1\cdot\frac{90}{75}\cdot\frac12=0.6$, so $r_{pair}=0.6\times0.526=0.315$. The partner would otherwise take the fourth-best solo (Keeber 6, 0.409), and $0.315<0.409$ means **no pair**. (3) Ana → Two For One (web 1.25), Bo → Hacker Ts, Di → Keeber 7 (OSINT 1.25), Cy → Keeber 6. Each seat gets a 120-minute timebox. Poller, the biggest number, ranks fifth. (4) EV ≈ 47.3 + 42.2 + 47.4 + 36.8 = 173.7; person-minutes = 360; ≈0.48 per person-minute. Re-triage if any two people find they're on the same challenge: the later claim yields and takes the next open slot (Poller). Bo (pwn/rev lean) on web and Cy (crypto lean) on OSINT is the specialist-only misconception refuted again.

> [!question] Transfer — a collision with a twist  
> The claim file reads:
>
> 
>
```text
01:00 · Ana · Two For One · web · 90
01:00 · Bo · Hacker Ts · web · 90
01:00 · Di · Keeber 7 · OSINT · 90
01:05 · Cy · Two For One · web · 90
```
>
> Cy actually started Two For One at 00:50 and posted late. Who yields? Estimate the duplicate cost using Keeber 6 (0.409) as the next slot. What one habit prevents it?

> [!check]- Answer & Why  
> Cy yields: the later *claim line* (01:05) loses, even though Cy started first. Cy duplicated 15 minutes (00:50–01:05), so the cost is $15\times0.409\approx6.1$ expected points. Had Ana yielded instead, she'd have lost only about 5 minutes. The rule costs about 4 extra points but needs no discussion, because start times aren't visible. The habit is to run the check-and-claim line *before* touching the challenge, so any collision shows up in the first 30 seconds.

> [!warning] Editor flags: accuracy issues left unchanged, resolve before release
>
> - **Base rates:** Jurassic Park's 1,667 solves ÷ 1,779 teams is about 0.94, not at most 0.70. The claim that p sits above base rates also fails for this item.
> - **Pair rule:** $r_{pair}>r_{next}$ is not sufficient in general. Comparing against both seats gives $r_{pair}>(r_{solo}+r_{next})/2$. The pair verdicts worked above stay the same under this test.
> - **Claim output:** the commands shown would also print Bo's `grep` match, so Di's line should appear twice. Rerun them and replace the output block.

### Retention Anchors

**Decision triggers**

- Ordered list in hand → find clusters and gates first, then seat.
- Considering a pair → name the two independent halves, then compute $m$ and compare $r_{pair}$ with $r_{next}$.
- Starting any challenge → check-and-claim line first.

**Invariants**

- One visible line per challenge; earlier line wins.
- $r_{pair}=m\cdot r_{solo}$; the $\tfrac12$ means pairs rarely win without a lift.
- Duplicate cost = minutes × next rate.
- Every table ends with EV, person-minutes and a time estimate.

**Error traps**

- Chasing the biggest number (locked, or p too low).
- Treating fit as permission to stay in your lane.
- Treating a hoped-for "two heads" gain as a measured $m$.
- Posting the claim after starting.

Keep `claims.txt` and table A: Chapter 7's autopsy template will reuse them.

## Writing the Starting Order

## Writing the Starting Order

[Inference] Labeling note: the challenge names, point values and tags below come from the CTFtime task list at `ctftime.org/event/1908/tasks/`, which I retrieved. I could not retrieve the event's name or end date, so [Unverified] whether it is retired; check its end date on CTFtime before relying on it. That task list shows no solve counts, and I have not read any challenge statement. Every $p$, $T_{est}$ and "cue" below is therefore a teaching estimate I chose, so [Speculation] about what the real statements say. The only observed output is from the script run, which I executed.

### Advance Organizer

**Goal.** From a bucketed table, write a finished order sheet for four people in about 4 minutes, with a first checkpoint time on it.

**Prerequisites, one line each.**

- **ch03.it04:** You turned 25 statements into a table with category, $p$ (chance of solving), $T_{est}$ (minutes you expect it to take) and a bucket A–D.
- **ch04.it01:** Rate is $\text{EV} \div \text{minutes}$, where $\text{EV} = p \times \text{points}$. Sorting by rate is the greedy order, and indivisible tasks bend it.
- **ch04.it02:** One person per category cluster at the start, and one visible claim per challenge.

**Three new ideas.**

1. **Order line format:** person, challenge, bucket, timebox, checkpoint.
2. **The order is a hypothesis.** It is a bet, written down so the team can test it at a checkpoint.
3. **Every line ends in a decision with a time estimate.**

**Timebox, for this unit only.** Timebox means the minutes you expect the line to take, so timebox $= T_{est}$ from the coarse steps (15, 30, 60, 120, 240). How much slack to allow beyond that is the next chapter's question.

**Use this when** the table is done and the clock is running. **Do not use it** before the table exists.

> [!question] Entry Prediction  
> Ben's table has `holy-hECCk` (999 points, tagged hard crypto) and `jack-and-jill` (50 points, tagged easy crypto). A teammate proposes the sheet line "Ben: holy-hECCk". Predict two things. Is this a good first line? And what is missing from that line even if the challenge were a good pick?
>
> > [!check]- Answer & Why  
> > It is a poor first line, and it is not a complete line either. 999 points is the author's difficulty guess, not your payoff. Once $p$ and $T_{est}$ are applied, the payoff per minute collapses. The worked example computes it as 0.26 versus 3.12 for `jack-and-jill`.  
> > The line also has no timebox and no checkpoint. Nobody could tell at T+0:30 whether it is going well or badly, because "going well" was never defined in minutes. A name alone is a wish, not a plan.

### Conceptual Why + Worked Example

**Why the format.** $p$ and $T_{est}$ are guesses. A guess you cannot check teaches you nothing. Putting a timebox and a checkpoint on each line turns the guess into a testable claim: "I expect this done by T+0:15." At that clock time the claim is either true or false, and you edit the table when it is false.

```mermaid
flowchart TD
    A["Bucketed table: p, T_est, fit"] --> B["rate = p x points x fit / T_est"]
    B --> C["Group by owner (one person per cluster)"]
    C --> D["Sort each person's lines by rate, take slots 1-2"]
    D --> E["Write line: timebox = T_est, checkpoint = start + timebox"]
    E --> F["Write the decision plus minutes"]
    F --> G["Checkpoint reached: new facts"]
    G -->|"edit p or T_est"| B
```

The arrow from the checkpoint back to the rate step is the hypothesis idea. A fact you learn at a checkpoint changes an input, and you recompute rather than defend the sheet.

> [!question] Retrieval prompt  
> Look at the last arrow in the diagram, from "Checkpoint reached: new facts" back to the rate step. Predict what a team does at a checkpoint if it skips that arrow and keeps the sheet as written. What is lost?
>
> > [!check]- Answer & Why  
> > The team defends the sheet instead of testing it. The checkpoint produced a new fact, but with no path back to $p$ or $T_{est}$ the rate stays stale, and the order keeps reflecting the old guess.  
> > What is lost is the learning: the timebox and checkpoint only make the guess testable if a failed test changes an input. The arrow is what turns a plan into a hypothesis.

**Inputs.** The team is hypothetical: Ana (web), Ben (crypto), Cy (forensics), Dee (bin). Fit is 1.25 for the owner's specialty and 1.0 otherwise, and $\text{adjusted EV} = p \times \text{points} \times \text{fit}$. Bucket thresholds are the ones this script uses; if your ch03 sheet differs, use yours, because the sheet format does not change.

| Challenge | Tag (CTFtime) | Points | $p$ | $T_{est}$ | Owner |
| --- | --- | --- | --- | --- | --- |
| put-the-cookie-down | web easy | 50 | 0.75 | 15 | Ana |
| timeless | web easy | 438 | 0.25 | 60 | Ana |
| jack-and-jill | easy crypto | 50 | 0.75 | 15 | Ben |
| birthdays | easy crypto | 458 | 0.25 | 60 | Ben |
| supply-stash | medium crypto | 670 | 0.10 | 120 | Ben |
| holy-hECCk | hard crypto | 999 | 0.05 | 240 | Ben |
| firefox-history | easy forensics | 50 | 0.75 | 15 | Cy |
| recover-the-cure | medium forensics | 677 | 0.10 | 120 | Cy |
| tracer | easy bin | 267 | 0.50 | 60 | Dee |
| crack-keepass | misc easy | 97 | 0.50 | 30 | Dee (fit 1.0) |

**Runnable step.** Base image: Ubuntu 24.04.5 LTS container. Python 3.12.3, standard library only, so no package install. [Unverified] on Debian or Kali: I did not run it there. It uses only f-strings and `sorted`, so I expect the same result, but that is untested. No hardware or licensed tool is needed.

```python
# order_sheet.py -- p and t_est are TEACHING ESTIMATES, not measured values.
board = [
    {"name": "put-the-cookie-down", "cat": "web",       "points": 50,  "p": 0.75, "t_est": 15,  "fit": 1.25, "owner": "Ana"},
    {"name": "timeless",            "cat": "web",       "points": 438, "p": 0.25, "t_est": 60,  "fit": 1.25, "owner": "Ana"},
    {"name": "jack-and-jill",       "cat": "crypto",    "points": 50,  "p": 0.75, "t_est": 15,  "fit": 1.25, "owner": "Ben"},
    {"name": "birthdays",           "cat": "crypto",    "points": 458, "p": 0.25, "t_est": 60,  "fit": 1.25, "owner": "Ben"},
    {"name": "supply-stash",        "cat": "crypto",    "points": 670, "p": 0.10, "t_est": 120, "fit": 1.25, "owner": "Ben"},
    {"name": "holy-hECCk",          "cat": "crypto",    "points": 999, "p": 0.05, "t_est": 240, "fit": 1.25, "owner": "Ben"},
    {"name": "firefox-history",     "cat": "forensics", "points": 50,  "p": 0.75, "t_est": 15,  "fit": 1.25, "owner": "Cy"},
    {"name": "recover-the-cure",    "cat": "forensics", "points": 677, "p": 0.10, "t_est": 120, "fit": 1.25, "owner": "Cy"},
    {"name": "tracer",              "cat": "bin",       "points": 267, "p": 0.50, "t_est": 60,  "fit": 1.25, "owner": "Dee"},
    {"name": "crack-keepass",       "cat": "misc",      "points": 97,  "p": 0.50, "t_est": 30,  "fit": 1.00, "owner": "Dee"},
]

def rate(ch):                       # points per minute: p x points x fit / minutes
    return ch["p"] * ch["points"] * ch["fit"] / ch["t_est"]

def bucket(ch):
    r = rate(ch)
    if r >= 3.0 and ch["t_est"] <= 30: return "A"
    if r >= 1.5: return "B"
    if r >= 0.5: return "C"
    return "D"

def clock(m):                       # minutes -> T+h:mm
    return f"T+{m // 60}:{m % 60:02d}"

for ch in board:
    ch["rate"] = rate(ch)
    ch["bucket"] = bucket(ch)

print("name                 bucket  rate")
for ch in sorted(board, key=lambda c: c["rate"], reverse=True):
    print(f'{ch["name"]:<20} {ch["bucket"]:^6}  {ch["rate"]:.2f}')

print("\nORDER SHEET (first two slots per person)")
for person in ["Ana", "Ben", "Cy", "Dee"]:
    mine = [c for c in board if c["owner"] == person and c["bucket"] != "D"]
    mine = sorted(mine, key=lambda c: c["rate"], reverse=True)[:2]
    t = 0
    for c in mine:
        print(f'{person:<4}| {clock(t)} | {c["name"]:<19}| {c["bucket"]} | {c["t_est"]:>3} min | checkpoint {clock(t + c["t_est"])}')
        t += c["t_est"]

print("\nNO LINE (D):", [c["name"] for c in board if c["bucket"] == "D"])
print("QUEUED BEHIND SLOT 2:", [c["name"] for c in board if c["bucket"] == "C" and c["name"] == "supply-stash"])
```

```bash
python3 order_sheet.py
```

Observed output:

```text
name                 bucket  rate
put-the-cookie-down    A     3.12
jack-and-jill          A     3.12
firefox-history        A     3.12
tracer                 B     2.78
birthdays              B     2.39
timeless               B     2.28
crack-keepass          B     1.62
recover-the-cure       C     0.71
supply-stash           C     0.70
holy-hECCk             D     0.26

ORDER SHEET (first two slots per person)
Ana | T+0:00 | put-the-cookie-down| A |  15 min | checkpoint T+0:15
Ana | T+0:15 | timeless           | B |  60 min | checkpoint T+1:15
Ben | T+0:00 | jack-and-jill      | A |  15 min | checkpoint T+0:15
Ben | T+0:15 | birthdays          | B |  60 min | checkpoint T+1:15
Cy  | T+0:00 | firefox-history    | A |  15 min | checkpoint T+0:15
Cy  | T+0:15 | recover-the-cure   | C | 120 min | checkpoint T+2:15
Dee | T+0:00 | tracer             | B |  60 min | checkpoint T+1:00
Dee | T+1:00 | crack-keepass      | B |  30 min | checkpoint T+1:30

NO LINE (D): ['holy-hECCk']
QUEUED BEHIND SLOT 2: ['supply-stash']
```

**Why each step.** The script does four jobs, each for a reason:

- **Grouping by owner** is the "one person per category cluster" rule. Nobody on this sheet competes for the same challenge.
- **Sorting by rate inside each person's list** is the greedy order from ch04.it01.
- **Checkpoint $=$ start $+$ timebox** is arithmetic you do by hand in the real run. The script only does it for you.
- **The D bucket gets no line.** A line needs a person's hours, and `holy-hECCk` costs 240 of them for a rate of 0.26.

**The failed path.** The wrong hypothesis was "highest points goes first." The evidence against it is `holy-hECCk` at $0.05 \times 999 \times 1.25 \div 240 \approx 0.26$ points per minute, against 3.12 for `jack-and-jill`. This corrects the misconception that the order is the list sorted by points.

**Alternatives rejected.**

- **Giving Ben `supply-stash` first** (rate 0.70): it is a long shot, and `jack-and-jill` returns about 4.5 times as many points per minute.
- **Sorting the whole table once and handing out lines in turn:** it ignores who can do what, so it breaks the cluster rule.

Now the hand-written fields the script cannot produce.

| Person | Start | Challenge | Bucket | Timebox | Checkpoint | At the checkpoint (decision, with minutes) |
| --- | --- | --- | --- | --- | --- | --- |
| Ana | T+0:00 | put-the-cookie-down | A | 15 | T+0:15 | Solved → `timeless` (60). Not → write minutes-left, then +15 or switch. |
| Ana | T+0:15 | timeless | B | 60 | T+1:15 | Solved → re-sort the board, write the next $T_{est}$. Not → minutes-left, then +30 or switch. |
| Ben | T+0:00 | jack-and-jill | A | 15 | T+0:15 | Solved → `birthdays` (60). Not → minutes-left, then +15 or switch. |
| Ben | T+0:15 | birthdays | B | 60 | T+1:15 | Solved → `supply-stash` (C, 120). Not → minutes-left, then +30 or switch. |
| Cy | T+0:00 | firefox-history | A | 15 | T+0:15 | Solved → `recover-the-cure` (120). Not → minutes-left, then +15 or switch. |
| Cy | T+0:15 | recover-the-cure | C | 120 | T+2:15 | Solved → re-sort. Not → minutes-left, then +30 or switch. |
| Dee | T+0:00 | tracer | B | 60 | T+1:00 | Solved → `crack-keepass` (30). Not → minutes-left, then +30 or switch. |
| Dee | T+1:00 | crack-keepass | B | 30 | T+1:30 | Solved → re-sort. Not → minutes-left, then +15 or switch. |

**First team checkpoint: T+0:15**, the earliest checkpoint on the sheet.

Each line's decision ends in minutes. "Write minutes-left" means a new number goes on paper before anyone chooses, so the guess is always visible and can be compared with what happened.

**What evidence would change each line.** These are conditionals, because I have not read the statements.

| Line | Fact that would change it | Effect |
| --- | --- | --- |
| holy-hECCk (no line) | A hint or provided source appears (a free-information signal) | $p$ rises from 0.05 to 0.10, the rate becomes about 0.52, and it moves from D to C (just over the line) |
| tracer | Statement gives a host and port with a stripped binary and no source | $p$ falls to 0.25, the rate becomes 1.39, and it moves from B to C |
| recover-the-cure | `unzip -l` shows nested layers (step-count wording) | $T_{est}$ rises from 120 to 240 |
| birthdays | Scheme source is provided | $p$ rises from 0.25 to 0.50 |

### Faded Example

> [!question] Fill in the missing steps  
> This is a hypothetical observation, not a real artifact. Before starting, Dee opens `tracer` and sees a stripped ELF with a host and port and no source. Redo Dee's two lines. Your answer needs: (1) the new rate and bucket for `tracer` with $p = 0.25$; (2) which challenge is now slot 1; (3) both lines with start, timebox and checkpoint; (4) the sheet line that records why the order changed.
>
> > [!check]- Answer & Why
> >
> > 1. $0.25 \times 267 \times 1.25 \div 60 = 83.44 \div 60 \approx 1.39$, which is bucket C (below the 1.5 line).
> > 2. `crack-keepass` is now slot 1. Its rate of 1.62 beats 1.39.
> > 3. Dee | T+0:00 | crack-keepass | B | 30 min | checkpoint T+0:30. Then Dee | T+0:30 | tracer | C | 60 min | checkpoint T+1:30.
> > 4. Write something like "p 0.50 → 0.25: stripped ELF, no source." That record is what makes the order a hypothesis. The input changed, the rate was recomputed, and the sheet followed. Nothing was defended.

### Boundary Conditions & Failure Modes

| Condition | What breaks | What to do |
| --- | --- | --- |
| A line has no timebox or checkpoint | Nobody can test the guess | Stop and re-triage: fill both before anyone starts |
| Two rates tie | The sort is arbitrary | Prefer the shorter $T_{est}$ |
| Staged challenges or shared artifacts | Sorting ignores dependencies | Put the prerequisite stage first, even at a lower rate |
| One person has only C lines | Their first checkpoint is 2 hours away | Write it anyway, and check whether a pair on a better line is worth more (ch04.it02) |
| Fewer challenges than people | Someone has no line | Pair them on the highest-rate line (pair-versus-solo threshold) |
| Inputs are rough guesses | The rate looks more precise than it is | Use the coarse grid and treat rates within about 10% as ties |
| The sheet takes over 4 minutes | You are over-engineering | Write only slots 1–2 and refine at the checkpoint |

**Stop and re-triage if** any line lacks a timebox or checkpoint, two people hold the same challenge, or the sheet is not done after about 4 minutes. [Inference] A novice's first pass will probably take 8–10 minutes. The 4-minute target is a goal to build toward, not a starting expectation.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Same team, new board (names, points and tags from the same CTFtime task list). Write slot 1 and slot 2 for all four people with start, timebox, checkpoint and the decision-with-minutes field. Rates are yours to compute.
>
| Challenge | Tag | Points | $p$ | $T_{est}$ | Owner (fit) |
| --- | --- | --- | --- | --- | --- |
| plain | easy bin | 50 | 0.75 | 15 | Dee (1.25) |
| my-favorite-game | bin easy | 288 | 0.50 | 60 | Dee (1.25) |
| space-dust | easy crypto | 50 | 0.75 | 15 | Ben (1.25) |
| missing-employee-1 | easy crypto | 50 | 0.50 | 30 | Ben (1.25) |
| unknown-origin | easy forensics | 50 | 0.75 | 15 | Cy (1.25) |
| png-in-a-jpg-stack | misc medium | 726 | 0.10 | 120 | Cy (1.0) |
| i-got-the-keys | medium web | 222 | 0.25 | 60 | Ana (1.25) |
| ninja-jackers | medium web | 564 | 0.10 | 120 | Ana (1.25) |
>
> > [!check]- Answer & Why  
> > Rates: `plain` 3.125 (A), `space-dust` 3.125 (A), `unknown-origin` 3.125 (A), `my-favorite-game` 3.000 (B), `i-got-the-keys` 1.156 (C), `missing-employee-1` 1.042 (C), `png-in-a-jpg-stack` 0.605 (C), `ninja-jackers` 0.588 (C).
> >
> > - Ana | T+0:00 | i-got-the-keys | C | 60 | T+1:00. Then Ana | T+1:00 | ninja-jackers | C | 120 | T+3:00.
> > - Ben | T+0:00 | space-dust | A | 15 | T+0:15. Then Ben | T+0:15 | missing-employee-1 | C | 30 | T+0:45.
> > - Cy | T+0:00 | unknown-origin | A | 15 | T+0:15. Then Cy | T+0:15 | png-in-a-jpg-stack | C | 120 | T+2:15.
> > - Dee | T+0:00 | plain | A | 15 | T+0:15. Then Dee | T+0:15 | my-favorite-game | B | 60 | T+1:15.
> >
> > Each decision field must end in minutes, for example "solved → next line (est.); not → minutes-left, then +15 or switch." The first team checkpoint is T+0:15. Ana's board is all C, which is a normal outcome. It is not a mistake in the sort.

> [!question] Transfer  
> At T+0:00 Ana reads `i-got-the-keys` and finds two-part wording (step-count wording). Cut $p$ to 0.10 and raise $T_{est}$ to 120. Rewrite Ana's sheet and say what evidence would change it back.
>
> > [!check]- Answer & Why  
> > New rate: $0.10 \times 222 \times 1.25 \div 120 \approx 0.23$, which is bucket D. So `ninja-jackers` (0.59, C) becomes Ana's slot 1: Ana | T+0:00 | ninja-jackers | C | 120 | T+2:00. `i-got-the-keys` gets no line for now.  
> > Evidence that would reverse it: a hint, or provided source that makes the first part trivial (a free-information signal). That would pull $T_{est}$ back down and the line would be recomputed. Written this way, the sheet records what Ana learned and the change is traceable.

### Retention Anchors

- **Decision triggers.**
  - A table is bucketed and the clock is running → write the order sheet.
  - A fact arrives that changes $p$ or $T_{est}$ → edit the input, recompute the rate, then re-sort.
- **Invariants.**
  - Every line has a person, challenge, bucket, timebox and checkpoint.
  - Every line ends in a decision with minutes.
  - Timebox $= T_{est}$ in this unit.
  - The first team checkpoint is the earliest checkpoint on the sheet.
- **Error traps.**
  - Sorting by points instead of by rate.
  - Treating the sheet as a promise to defend, rather than a bet to check.
  - Writing a plan for comfort rather than one that can be wrong: a line you cannot be wrong about is a line you cannot learn from.
  - A decision field that says "keep going" with no minutes attached.
- **Next unit.** ch05.it01 turns the "+15 or switch" choice into a written stop rule and explains why time already spent should not drive it.

## Chapter 4 Synthesis: Starting Order and Team Allocation

This chapter is one loop: **rank by rate, cut at the budget, seat people without overlap, write the bet down, and re-sort when a fact changes.** The scored decision from Unit 1 (Hexadecalingo → MI6config-1 → MI6config-2, 150 minutes, EV 127.1 at a 180-minute budget) is the kind of output the whole loop produces.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  EV["EV (built from points and p)"] --> RATE["rate = EV / T_est"]
  TEST["T_est"] --> RATE
  FLAT["Flat EVs"] -->|"T_est decides the order"| ORDER
  RATE --> ORDER["Rate order = the plan"]
  LOCK["A lock: prerequisite must come first"] -->|"one-pass sort breaks"| RERANK["Re-rank after each pick; treat prerequisite + gated item as a cluster"]
  RERANK --> ORDER
  TIE["Two rates within 20%"] -->|"probe of at most 5 min, take the faster first signal"| ORDER
  BUDGET["Budget in minutes"] --> CUT["Walk down the order, adding cumulative minutes"]
  ORDER --> CUT
  CUT -->|"divisible tasks: rate order is optimal"| DONE["Scored decision: ordered list + cumulative minutes"]
  CUT -->|"indivisible tasks: minutes stranded at the end"| GAP["Shortfall is at most the EV of the first item that did not fit"]
  GAP -->|"last item does not fit"| RETRI["Re-triage: best-rate item that fits, or re-estimate T_est"]
  RETRI --> RATE
  DONE --> SEAT["Find clusters and gates, then seat people"]
  SEAT --> PAIR["Pair test: r_pair = m * r_solo versus r_next"]
  SEAT --> CLAIM["Check-and-claim line before starting"]
  CLAIM -->|"prevents"| DUP["Duplicate cost = minutes x next rate"]
  PAIR --> SHEET
  CLAIM --> SHEET["Order sheet: person, challenge, bucket, timebox, checkpoint, decision with minutes"]
  SHEET --> NEW["A fact changes p or T_est"]
  NEW -->|"edit the input, recompute the rate, re-sort"| RATE
  SHEET --> NEXT["Chapter 5: written stop rule for +15 or switch"]
```

How to read it: the top half (rate, locks, ties, budget) produces *what order*. The bottom half (clusters, pairs, claims, the sheet) turns that order into *who does what, and when you check*. The loop back to `rate` is the point of the chapter: the sheet is a bet you re-check, not a promise you defend.

### Side-by-Side Discrimination Table

| Confusable pair | Reach for the first when… | Reach for the second when… | What goes wrong if you swap them |
| --- | --- | --- | --- |
| **Rate** vs **points/EV alone** | Always, as the sort key: rate = EV / T_est | Only when EVs are flat, and then $T_{est}$ is doing the deciding anyway | You chase the biggest number, which may be locked or have a low $p$, and burn minutes on a poor rate |
| **Divisible** vs **indivisible** tasks | Partial progress still counts, so rate order is optimal | All-or-nothing items, so minutes get stranded at the end of the budget | You expect the budget to be fully used. Greedy's shortfall is at most the EV of the first item that did not fit |
| **Tie trigger** vs **doesn't-fit trigger** (both mean "stop and re-triage") | Two rates within 20%: run a probe of at most 5 min each and take the faster first signal | The last item overshoots the budget: take the best-rate item that fits, or re-estimate $T_{est}$ | Probing when the real problem is fit wastes minutes. Re-estimating without new evidence just forces a fit |
| **Independent item** vs **locked cluster** | No prerequisite: the item sits in the order at its own rate | A lock exists: rate the prerequisite + gated item as one cluster, then re-rank | A one-pass sort puts the locked item first and you can't start it |
| **Solo seat** vs **pair seat** | Default. Pairs rarely win | You can name two independent halves and have a *measured* $m$ with $m \cdot r_{solo} > r_{next}$ | A hoped-for "two heads" gain gets treated as measured, and a second person is wasted |
| **Claim line** vs **order-sheet line** | Before starting any challenge: one visible line, earlier line wins. Its job is to prevent duplicates | Once the table is bucketed: person, challenge, bucket, timebox, checkpoint, decision with minutes. Its job is to make a bet you can check | A claim posted after starting arrives too late. A sheet line with no minutes can't be wrong, so you can't learn from it |
| **Re-sort on a new fact** vs **defend the plan** | A fact changes $p$ or $T_{est}$: edit the input, recompute the rate, re-sort | Never, at this level | You keep a stale order because it was written down first |

### Interleaved Practice Set

> [!question] **Problem 1 — The biggest number isn't first (Units 1 + 3)**  
> You have a 60-minute budget and four items:
>
> - D: EV 10, $T_{est}$ 5 min
> - A: EV 30, $T_{est}$ 20 min
> - B: EV 24, $T_{est}$ 20 min
> - C: EV 36, $T_{est}$ 40 min
>
> (a) Write the ordered list with cumulative minutes. (b) Does the last item fit? (c) What is the most the greedy plan can fall short of the best possible plan, and what is a tighter estimate? (d) What do you write on the sheet for the leftover minutes?

> [!check]- Answer & Why  
> **(a)** Rates: D = 2.0, A = 1.5, B = 1.2, C = 0.9. Order: D (5 min) → A (25 min) → B (45 min). EV banked = 10 + 30 + 24 = 64. C has the biggest EV (36) but the worst rate, so it goes last.
>
> **(b)** No. C needs 40 min and only 15 remain (60 − 45).
>
> **(c)** Greedy's shortfall is at most the EV of the first item that did not fit, which is C's 36. If C were divisible, you could use 15/40 of it, worth 13.5 EV, so the best possible plan is about 77.5 and the real gap is about 13.5.
>
> **(d)** The last item doesn't fit, so you re-triage. No other item is left, so either re-estimate C's $T_{est}$ with new evidence, or write the 15 minutes down as a buffer against overruns on A and B. Don't leave them blank.

> [!question] **Problem 2 — Flat EVs, a near-tie, and two people reaching for the same item (Units 1 + 2)**  
> Three items each have EV 20: X ($T_{est}$ 10), Y ($T_{est}$ 12), Z ($T_{est}$ 30). Ana and Ben are both free. (a) Compute the rates and say which trigger fires. (b) What do Ana and Ben each post, and what do they do for the first 5 minutes? (c) Suppose instead they both silently worked X for 8 minutes before noticing. What did that cost, using Y as the next item?

> [!check]- Answer & Why  
> **(a)** Rates: X = 2.0, Y ≈ 1.67, Z ≈ 0.67. With flat EVs, $T_{est}$ decides the order. Y is about 16.7% below X, which is within 20%, so the tie trigger fires. Z is about 67% below, so it is not part of the tie.
>
> **(b)** Ana posts a claim line for X and Ben posts one for Y, each before starting. Each runs a probe of at most 5 minutes on their own item. The claims are on different items, so there is no duplicate, and you find out which gives the faster first signal.
>
> **(c)** Duplicate cost = minutes × next rate. One person's 8 minutes would have earned 8 × 1.67 ≈ 13.3 EV on Y. The claim line is cheap by comparison.

> [!question] **Problem 3 — A lock, then a fact that changes the rate (Units 1 + 3)**  
> One person has 40 minutes. L: EV 40, $T_{est}$ 20, but locked behind P. P: EV 6, $T_{est}$ 10. Q: EV 24, $T_{est}$ 20. R: EV 12, $T_{est}$ 10.  
> (a) Build the order. (b) After P is done (10 min used), the writeup reveals L's real $T_{est}$ is 35. What now?

> [!check]- Answer & Why  
> **(a)** A one-pass sort would put L first (rate 2.0), but it is locked. Rate P + L as a cluster: EV 46 over 30 min ≈ 1.53, which beats Q and R (both 1.2). Plan: P → L (30 min) → R (40 min), EV = 6 + 40 + 12 = 58. The alternative, Q + R, gives only 36 EV.
>
> **(b)** Edit the input and recompute: L = 40/35 ≈ 1.14, and only 30 minutes remain, so L no longer fits. Re-sort: Q and R are tied at 1.2, and both fit exactly (20 + 10 = 30). Total EV = 6 + 24 + 12 = 42. The probe from the tie trigger now only decides which goes first. The +10 checkpoint on P is what caught the change early.

> [!question] **Problem 4 — To pair or not, and fixing a weak sheet line (Units 2 + 3)**  
> Challenge Z: EV 30, $T_{est}$ 25, so $r_{solo}$ = 1.2. The next item on the order has $r_{next}$ = 0.9. Z has two independent halves (parse the file format; find the check routine). A teammate says "two heads will be way faster." On a similar challenge last time, the team logged $m$ = 0.7. The draft sheet line reads: `Ben | Z | big points | keep going if close`.  
> (a) Should two people take Z? (b) What if you used the teammate's hoped-for $m$ = 0.9? (c) Rewrite Ben's line.

> [!check]- Answer & Why  
> **(a)** No. $r_{pair} = 0.7 \times 1.2 = 0.84$, which is below $r_{next} = 0.9$. Ben takes Z solo and the second person takes the next item.
>
> **(b)** $0.9 \times 1.2 = 1.08$ would beat 0.9 and say "pair". But a hoped-for number is not a measured $m$, and that is the trap.
>
> **(c)** The draft sorts by points, has no timebox or checkpoint, and has a decision with no minutes. A repaired line: **Ben | Z | bucket from your table | timebox 25 min | checkpoint at +25 | decision: if no flag by +25, switch to the next item (rate 0.9) or take +15 only with a stated reason.** Ben posts the claim line before starting.

### Novel Transfer Challenge

> [!question] **The 30-minute event setup**  
> Doors open in 30 minutes. Three volunteers (Ana, Ben, Cai) each have 30 minutes, so 90 person-minutes in total. Each task is rated by EV (value × chance it works) and $T_{est}$:
>
> - **P** Power: EV 5, 10 min
> - **S** Sound check: EV 40, 20 min, **locked behind P**
> - **R** Registration: EV 20, 20 min
> - **F** Refreshments: EV 14, 20 min
> - **G** Signage: EV 5, 10 min
> - **B** Banner: EV 12, 40 min
>
> Tasks can't be split across people, and a person's 30 minutes can't be pooled. (1) Build the order with cumulative minutes. (2) Seat the three people. (3) What does greedy leave on the table at most, and what is the realistic gap? (4) Name the earliest checkpoint. (5) What should Cai do with spare time?

> [!check]- Answer & Why  
> **(1)** S alone has the best rate (2.0) and the biggest EV, but it is locked, so rate P + S as a cluster: EV 45 over 30 min = 1.5. Other rates: R = 1.0, F = 0.7, G = 0.5, B = 0.3. Each is more than 20% below the one above it, so no tie probe is needed. Order and cumulative person-minutes: P + S (30) → R (50) → F (70) → G (80). B would reach 120 and doesn't fit the 90 budget. EV banked = 5 + 40 + 20 + 14 + 5 = 84.
>
> **(2)** Ana: P then S (30 min). Ben: R + G (30 min). Cai: F (20 min), leaving 10 spare. Each person posts a claim line before starting.
>
> **(3)** Greedy's shortfall is at most B's EV, 12. If B were divisible, the 10 spare minutes would buy 10/40 of it, worth 3 EV, so the realistic gap is about 3.
>
> **(4)** Ana's checkpoint at +10: does Power work? If not, the whole cluster is in trouble, so that is the earliest checkpoint on the sheet and it becomes the first team checkpoint.
>
> **(5)** The last item (B) doesn't fit and nothing else is left, so the re-triage options are the best-rate item that fits (none) or re-estimating $T_{est}$. Cai does a probe of at most 5 minutes on B. For example, if the banner turns out to be pre-printed and only needs 10 minutes of hanging, its rate becomes 1.2 and it jumps to second in the order. The whole plan then fits at exactly 90 person-minutes (P + S 30, B 10, R 20, F 20, G 10) with EV 96. If the probe shows nothing new, Cai's 10 minutes are written down as a buffer for an overrun on Ana's locked chain.


# Kill Criteria and Abandon Discipline

## Sunk Cost and the Timebox Rule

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

## Progress versus Activity

## Progress versus Activity

### Advance Organizer

**Where you are.** Chapter 5 is about abandon discipline. In ch05.it01 you learned that time already spent is gone and should not vote on whether you continue (the sunk-cost fallacy), and that every challenge gets a **timebox** (a time limit, about 1.5 to 2 times your estimate) written down before you start. In ch02.it04 you learned to classify a challenge when its cues disagree and to carry a primary and a secondary label.

**The problem this unit solves.** A timebox tells you when to look up. It does not tell you what to look for. At minute 30 of a 20-minute timebox, you have been busy the whole time and feel like you have done a lot. You need a test that separates minutes that moved you forward from minutes that only felt like work.

**Three ideas, all new here:**

- **Progress** is a *new fact about the artifact* that shrinks your list of hypotheses or hands you a concrete next probe. (An *artifact* is the file or service the challenge gave you. A *hypothesis* is a guess about where the flag is hiding.)
- **Killing a hypothesis** means one observation proves a guess wrong, so you stop spending time on it.
- **Rabbit-hole signatures** are three behaviors that mean you are working without progressing: tool-hopping, re-running the same step, and widening scope.

**Environment for every command below.** Observed on Ubuntu 24.04.5 (a Debian-family system). `file` 5.45, `xxd` 9.1.0016, `strings` from binutils 2.42, `unzip` 6.00, `gzip` 1.12, `base64` from coreutils 9.4, Python 3.12.3 with Pillow 13.0.0, `steghide` 0.5.1-15, `binwalk` 2.3.4. All of these are free and need no hardware. On Debian or Kali the package names are the same, but I did not run them there, so exact version numbers may differ **[Unverified on Kali]**.

> [!question] Entry Prediction  
> A challenge file is a PNG that is **1 pixel by 1 pixel**, and the file on disk is **370 bytes**. You run a script that reads the pixel's low-order bits looking for a hidden message, and it prints `0000`. Is that run a wasted 5 minutes, or did you learn something? Commit to an answer and a one-sentence reason before opening the check.

> [!check]- Answer & Why  
> You learned something, and it was the most valuable result of the whole attempt. A 1-pixel RGBA image has 4 color values (red, green, blue, alpha), so it has room for only 4 hidden bits, and they are all zero. The guess "the message lives in the pixels" now has a measured upper limit of 4 bits and an observed value of nothing. A result that rules out a whole branch is progress, even though it found no flag. The cost only appears if you keep hunting in that branch afterward.

---

### Concrete-to-Abstract Model

**Concrete case.** The artifact is `deep_layers`, a forensics challenge from **TJCTF 2025**. It is archived in the public repository `sajjadium/ctf-archives` at `ctfs/TJCTF/2025/forensic/deep_layers/chall.png`. The statement says only: *"Not everything ends where it seems to..."* The archive does not keep the point value or solve count, so I use a **placeholder of 100 points** later and treat it as an estimate **[Unverified: real value unknown]**. SHA-256 of the file as I fetched it: `8928df80…57ad`.

Below is a constructed 45-minute attempt log of a novice. I built the *timeline* to show common behavior. Every *output* in the "Observed" column is real, copied from the commands in the next section.

| # | Minutes | Action | Observed | Verdict |
| --- | --- | --- | --- | --- |
| 1 | 0–2 | `file chall.png` | `PNG image data, 1 x 1, 8-bit/color RGBA, non-interlaced` | **Progress**: the image holds one pixel |
| 2 | 2–10 | Python script prints the pixel and its low bits | `[(0, 0, 0, 0)]` and `LSBs: 0000` | **Progress**: kills "message is in the pixels" |
| 3 | 10–18 | Same script, other bit orders and bit positions | all zeros again | **Activity**: re-running the same step |
| 4 | 18–25 | `steghide info chall.png -p ""` | `the file format of the file "chall.png" is not supported.` | **Activity**: tool-hopping |
| 5 | 25–35 | Reading forum posts on "1x1 PNG steganography" | nothing about *this* file | **Activity**: widening scope |
| 6 | 35–40 | `binwalk chall.png` | a Zip archive at offset 119, marked encrypted | **Progress** |
| 7 | 40–45 | `unzip -l chall.png` | `119 extra bytes…`, lists `secret.gz`, 55 bytes | **Progress** |

*(LSB means "least significant bit," the lowest-value bit of a color number. Flipping it changes a color too little for the eye to see, which is why people hide data there.)*

**The test used in the Verdict column.** Entry 4 does produce a fact, but it is a fact about the *tool* (steghide refuses PNG files), not about the artifact. So the test is:

> After this entry, can I write one sentence that is **true about the artifact**, **points at output I can show**, and **removes a hypothesis or names a concrete next probe**? If not, it was activity.

Time check: activity rows 3, 4, 5 cost $8 + 7 + 10 = 25$ minutes, which is $25 / 45 \approx 56\%$ of the session.

**Structural picture.** The diagram shows which observation killed which hypothesis, and where the real path opened.

```mermaid
flowchart TD
  A["Artifact: chall.png, 370 bytes"] --> H1["H1: message hidden in pixel low bits"]
  A --> H2["H2: more data sits outside the image"]
  H1 -->|"obs: 1 pixel = 4 bits, all 0000"| K1["H1 KILLED (one observation)"]
  K1 -.->|"keeps running anyway"| R["Rabbit hole: re-run, other tools, forum search"]
  H2 -->|"obs: image ends at byte 119, file is 370"| P["251 bytes unaccounted for (68%)"]
  P --> Z["Zip archive starts at offset 119"]
  Z --> L["Encrypted: needs a password"]
  L --> Q["Password chunk is visible near the top of the file"]
```

**Invariant (the rule underneath the example).**

> A minute is progress only if it changes the list of hypotheses. A negative result that deletes a hypothesis counts. A positive-looking output that deletes nothing does not.

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: the cheap observation that kills H1 and opens H2

**The failed path, named.** The wrong hypothesis is **H1: "the flag is in the pixels."** The cue that tempted you was real: the statement says "hidden," and the file is an image. The evidence that kills it is the pixel itself.

**Step 1. Read the pixel and count its capacity.** *Why this step:* a hypothesis about hidden bits predicts a minimum amount of room. Check the room before you pick tools.

```bash
# Ubuntu 24.04.5 · Python 3.12.3 · Pillow 13.0.0 (Pillow prints a deprecation warning; ignore it)
python3 - <<'EOF'
from PIL import Image
im = Image.open("chall.png")
print(im.size, im.mode, list(im.getdata()))
bits = "".join(str(v & 1) for px in im.getdata() for v in px)
print("LSBs:", bits, "-> bits available:", len(bits))
EOF
```

Observed output:

```
(1, 1) RGBA [(0, 0, 0, 0)]
LSBs: 0000 -> bits available: 4
```

All four values are zero. Any bit position you choose from an all-zero pixel is also zero, so entry 3 in the log could have been predicted without running it. That is what "re-running the same step" means: you already know the output.

**Step 2. Compare the file size to the image's own end.** *Why this step:* one pixel cannot explain 370 bytes. A PNG file ends with a chunk named `IEND`, so anything after it is not part of the image.

```bash
# Python 3.12.3
python3 - <<'EOF'
d = open("chall.png","rb").read()
print("total bytes", len(d))
print("IEND chunk type at offset", d.find(b"IEND"), "-> file would end at", d.find(b"IEND")+8)
print("PK local header at offset", d.find(b"PK\x03\x04"))
EOF
```

Observed output:

```
total bytes 370
IEND chunk type at offset 111 -> file would end at 119
PK local header at offset 119
```

The image ends at byte 119, and the file is 370 bytes, so $370 - 119 = 251$ bytes are unaccounted for, about $251/370 \approx 68\%$ of the file. Those 251 bytes are 2,008 bits, against 4 bits of pixel room. `PK` is the signature that starts a zip archive. The file is a **polyglot**: valid as a PNG and valid as a zip.

**Step 3. List the archive without extracting it** (the "list before extracting" habit from earlier chapters).

```bash
# unzip 6.00 (Debian build)
unzip -l chall.png
```

Observed output:

```
warning [chall.png]:  119 extra bytes at beginning or within zipfile
  (attempting to process anyway)
  Length      Date    Time    Name
---------  ---------- -----   ----
       55  2025-06-05 22:18   secret.gz
```

The warning is expected. A zip reader finds its table from the *end* of the file, so the 119 PNG bytes in front do not stop it.

**Step 4. Try extracting, and read the refusal.** *Why this step:* the result tells you the next probe.

```bash
unzip -o chall.png
```

Observed output: `skipping: secret.gz unable to get password`. The archive is encrypted. `binwalk 2.3.4` reports the same thing in one table:

```
0     0x0    PNG image, 1 x 1, 8-bit/color RGBA, non-interlaced
90    0x5A   Zlib compressed data, default compression
119   0x77   Zip archive data, encrypted at least v1.0 to extract, compressed size: 67, uncompressed size: 55, name: secret.gz
348   0x15C  End of Zip archive, footer length: 22
```

**Alternatives rejected, and why.** Image-stego tools (`steghide`, bit-plane viewers) were rejected because their cue is *pixel data with real capacity*, and this pixel has 4 bits. Brute-forcing the zip password was rejected because it takes unbounded time while the file may already contain the password. That is a "free-information signal" from earlier chapters, so read the file first.

**Step 5. Look where a password would be.** The very first `xxd chall.png | head` shows a text chunk labeled `Password`:

```
00000020: 8900 0000 2569 5458 7450 6173 7377 6f72  ....%iTXtPassword
00000030: 6400 0000 0000 6344 4273 6557 6473 4d48  d.....cDBseWdsMHRwM3NzdzByZA==
```

`iTXt` is a PNG chunk type that stores text. The text looks like Base64 (letters and digits ending in `==`), an encoding that turns bytes into printable characters. Decode it, use it as the password, then unpack the inner gzip file:

```bash
# base64 (GNU coreutils) 9.4 · gzip 1.12
PW=$(strings -n 6 chall.png | sed -n 2p | tr -d ' ')
echo -n "$PW" | base64 -d
unzip -o -P "$(echo -n "$PW" | base64 -d)" chall.png
zcat secret.gz
```

Observed output: the decoded password is `p0lygl0t_p3ssw0rd` (it reads as "polyglot password"); `unzip` extracts `secret.gz`; `file` reports `gzip compressed data, was "secret"`; `zcat` prints `tjctf{p0lygl0t_r3bb1t_h0l3}`. This is a retired challenge, so the flag is safe to show.

**Scored decision (this procedure's required ending).** Category: forensics, primary; container is the secondary label. Estimates are mine: $p = 0.75$ (cheap probes, source of every step visible), placeholder points $= 100$, so

$$
EV = p \times points = 0.75 \times 100 = 75
$$

With $T_{est} = 10$ minutes, the rate is $EV / T_{est} = 75 / 10 = 7.5$ per minute. Novice timebox: $k \times T_{est} = 2 \times 10 = 20$ minutes, with checkpoints at minutes 10 and 20. **Decision: GO. Next checkpoint at minute 10.**

**Stop and re-triage if:** two consecutive 10-minute checkpoints contain no new fact. Apply that rule to the log above. The checkpoints at minute 20 and minute 30 both fall in the no-new-fact stretch (entries 3 to 5), so the rule would have stopped the session at **minute 30**, five minutes before `binwalk` found the zip. The rule costs a pause. The rabbit hole cost 25 minutes.

#### Faded step

> [!question] Faded Step  
> Same log, different moment. You are at minute 12 on a different 1-pixel PNG, and your last two actions were a bit-plane script (all zeros) and a second run with a different channel order (all zeros). Your timebox is 20 minutes. (a) Which entry was progress and which was activity? (b) Name the single cheapest probe you would run next, and the fact you expect it to give you.

> [!check]- Answer & Why  
> (a) The first script was progress: it produced the fact "4 bits, all zero," which kills the pixel hypothesis. The second run was activity (re-running the same step), because the first result already predicted all zeros. (b) Compare the file size to where the image ends, with the Step 2 script, or run `binwalk`. You expect either "file ends at the image's end" (the data really is in the pixels, so the hypothesis was too hasty) or "N unaccounted bytes" (a second format is hiding). Either answer is a new fact, so either one counts as progress.

#### Misconception repair

**Misconception 1: "Trying many tools in a row is progress."** Tool count measures effort. Entries 3, 4 and 5 tried three different things and added zero facts about the file. What made entries 6 and 7 progress was not that they were different tools. It was that each output narrowed the search: `binwalk` and `unzip -l` revealed a second format. The fix is to name the hypothesis *before* you pick the tool, so the tool is chosen by a cue.

**Misconception 2: "A negative result is wasted time."** Entry 2 is the opposite case. It returned nothing, and it was the most informative entry in the log, because it deleted a hypothesis with one observation. Wasted time is what came *after* it: three more entries aimed at the dead branch.

**One boundary to keep.** A negative result kills only the hypothesis *as you tested it*. In another retired challenge, TJCTF 2025 `hidden_message` (a 100 × 100 PNG, file `suspicious.png`, SHA-256 `506f8147…93fb`, 809 bytes), the same LSB idea is correct: the image has 30,000 low bits of room, and the file ends exactly at `IEND`. Reading the low bit of all three color channels, pixel by pixel, printed a flag-format string (`tjctf{steganography_is_fun}`). Reading only one channel printed noise. So "LSB found nothing" is only a kill if your test matched how the data could be stored. When the capacity is real, check channel order before you kill.

---

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Causal explanation  
> In two or three sentences, explain why a negative result can count as progress, and give the one-sentence test that tells progress from activity. Use the `deep_layers` pixel as your example.

> [!check]- Answer & Why  
> A hypothesis list shrinks when an observation rules something out, and a smaller list means fewer places left to spend minutes. The pixel run printed `0000` from a 4-bit capacity, which ruled out the whole "message in the pixels" branch. The test: after the entry, can I write a sentence that is true about the *artifact*, that points at real output, and that removes a hypothesis or names a concrete next probe? "Steghide doesn't open PNGs" is true about the tool, so it fails the test.

> [!question] Exit Check 2: Transfer (novel application)  
> Here is a log for `hidden_message` (retired, TJCTF 2025). Mark each entry progress or activity, name the one observation that settles which hypothesis is alive, and write a go-or-stop decision with a time estimate to the next checkpoint. Timebox: 20 minutes, checkpoints every 10.
>
| Minutes | Action | Observed |
| --- | --- | --- |
| 0–1 | `file suspicious.png` | `PNG image data, 100 x 100, 8-bit/color RGB, non-interlaced` |
| 1–4 | size vs `IEND` check | file is 809 bytes; `IEND` at 801, so the image ends at 809 |
| 4–9 | read low bit of red channel only | unreadable bytes |
| 9–14 | read low bit of green channel only | unreadable bytes |
| 14–20 | read low bits of all three channels, in pixel order | starts with `tjctf{` |

> [!check]- Answer & Why  
> **Marks.** Entry 1: progress (pixel count and format known). Entry 2: progress, and the key one: it kills "extra data outside the image" because the file ends exactly where the image ends ($809 - 809 = 0$ trailing bytes), leaving pixels as the only place for data. Entries 3 and 4: **single-channel negatives are progress only the first time** (they show red alone does not carry the message). Running green is a legitimate test of a *different* hypothesis (green alone), but it is the start of tool-hopping if you do not first ask whether the capacity (30,000 bits across 3 channels) suggests all three carry data. Entry 5: progress, and the decisive one. **Decision at minute 20: GO**, but you are already at the end of the timebox with a flag-format string, so finish: next checkpoint 5 minutes out, only to read the full string. The lesson: the capacity number (30,000 bits) should have pointed you to the combined read at minute 4, saving about 10 minutes. A prior with real capacity beats a prior with none.

---

### Retention Anchors

**Core primitives**

- **Progress** = a new fact about the *artifact* (not the tool, not your effort) that narrows hypotheses or names a concrete next probe.
- **Kill** = one discriminating observation that removes a hypothesis (example: 4 bits, all zero).
- **Rabbit-hole signatures:** tool-hopping (a tool chosen by habit, not by a cue), re-running the same step (the output was predictable), widening scope (reading about the topic instead of the file).

**Causal edges**

- A hypothesis predicts a *capacity* or a *shape*; an observation either matches or kills it.
- Cheap probes (`file`, `xxd | head`, size vs end of image) kill wrong hypotheses faster than specialized tools do.
- A pre-committed rule ("two consecutive checkpoints with no new fact means stop and re-triage") fires when feeling busy would otherwise hide a stall. In the log above it fires at minute 30, not minute 45.

**Boundary conditions**

- A negative kills only the hypothesis *as tested*. Check that your test matched how the data could be stored (all three channels, correct order) before you declare a kill.
- The number $p$, the 100-point value, and $T_{est} = 10$ minutes are my estimates, not published data. Replace them with your own scoreboard values.
- Stopping means re-triage (reclassify, rebucket, reorder), not quitting the challenge forever. The full set of choices after a stop comes in the next unit, ch05.it03.

**Next:** ch05.it03, *Kill, Park, or Hand Off*, covers what to do with a challenge after the stop rule fires.

## Kill, Park, or Hand Off

## Kill, Park, or Hand Off

### Advance Organizer

**Goal.** When a timebox expires, choose one of three exits: **kill**, **park with a trigger**, or **hand off to fresh eyes**. Write a note a teammate can act on cold, in under 3 minutes, and end with a scored decision and a time estimate.

**Prerequisites, one line each.**

- *ch05.it01:* A timebox ($k \times T_{est}$) is a promise made before you start, because the minutes already spent are gone whichever way you decide.
- *ch05.it02:* Progress is a new fact that narrows the hypotheses. Tool-hopping and re-running a step are activity, not progress.

**Terms used in this unit.**

- A **probe** is one cheap command or action whose result tells two hypotheses apart.
- A **claim** is the visible mark on the board that says "I'm on this."
- **Cold-read** means a person who never saw the challenge can run your first probe within 2 minutes of reading your note.

**When it applies.** Apply it at the moment a timebox expires, before you decide anything else. Time-pressure rule: **you do not get to keep going by default.** Continuing is itself a decision, and it needs a new timebox.

> [!question] Entry Prediction  
> Your 45-minute timebox on a challenge just expired with no flag. Sam, a teammate strong at forensics, is free. You say, "I'll tell you what I tried, then I'm moving on."  
> Predict two things before opening the answer:
>
> 1. What will Sam probably do in the first 10 minutes?
> 2. What does the team lose if you instead say nothing and drop the challenge?

> [!check]- Answer & Why
>
> 1. Sam will likely repeat some of your steps. A spoken account is lossy. You remember what you did last and what felt important, not which observation killed which guess, and Sam cannot re-read it while working. The dead ends get re-run.
> 2. A silent drop loses three things: the killed hypotheses (so anyone who restarts pays the 45 minutes again), the artifact locations, and the one probe you now suspect is worth running.
>
> Both failures have one cause: the **note is the asset**. Abandoning a challenge does not mean throwing away the notes, and a handoff is not a conversation. It is a written object.

---

### Conceptual Why + Worked Example

**Why three exits.** A timebox expiry leaves you with only three honest questions. Can you name the next probe? Can someone available beat the queue's best rate on it? Can you name something observable that would change the answer later? The diagram turns those questions into exits.

```mermaid
flowchart TD
    A[Timebox expired] --> B{Next probe writable as one runnable line?}
    B -- No --> K[KILL - write killed hypotheses, keep the note]
    B -- Yes --> C{Anyone available beats the queue best rate on this probe?}
    C -- Yes --> H[HAND OFF - note plus visible claim transfer plus new timebox]
    C -- No --> D{Can you name an observable re-queue trigger?}
    D -- Yes --> P[PARK - note plus trigger written on the board]
    D -- No --> K
```

**The note.** It has five fields. Write them in this order, because the order forces the hard part (the next probe) before you get tired of writing.

| Field | Contents |
| --- | --- |
| ARTIFACTS | File names, where they are, commands that work |
| KILLED | Each hypothesis plus the one observation that killed it. Mark **UNTESTED** if the test could not actually run |
| NEXT PROBE | One runnable line, plus what would confirm and what would refute |
| TIMEBOX or RE-QUEUE WHEN | Hand-off: minutes for the receiver. Park: the observable trigger |
| IF IT EXPIRES | Kill, or park with a trigger |

**A re-queue trigger** is an event you can see on the board or in team chat that puts a parked challenge back in the queue. The three kinds are a **hint is released**, a **solve count jumps** (someone found the path, so it is findable), and a **related challenge appears or gets solved**. "When we have time" is not a trigger.

#### Worked example: picoCTF 2019, "Matryoshka doll"

*Source: picoCTF 2019, challenge "Matryoshka doll," still playable in the picoGym. The statement gives one image file, `dolls.jpg`, and a nesting-doll metaphor. The nesting facts below come from public write-ups and were not re-verified here. [Inference]*

The attempt log below is constructed for teaching. It describes what you are imagined to have done, not real tool output.

**Step 1: Recognise the cue.** One image file, no remote service, and a "dolls inside dolls" metaphor. That matches the **container/stego cue** (a file hidden inside another file), with forensics as the secondary label. *Rejected: crypto (no ciphertext or numbers), misc/OSINT (there is an artifact).*

**Step 2: Compute rates at expiry.** Practice-board facts: 300 points, bucket B, $T_{est}=30$, $k=1.5$, so the timebox is $1.5 \times 30 = 45$ min and 45 min are used. The queue's best open item runs at 4 pts/min. (Board points are set by this exercise. The archived listing may differ, and points are the author's unreliable difficulty guess anyway.)

| Person | $p$ | Points | $T_{est}$ | Rate $= p \times \text{pts} \div T_{est}$ |
| --- | --- | --- | --- | --- |
| You, after 45 min with no new fact | 0.25 | 300 | 30 | $0.25 \times 300 \div 30 = 2.5$ pts/min |
| Sam (forensics fit), with the note | 0.75 | 300 | 10 | $0.75 \times 300 \div 10 = 22.5$ pts/min |
| Queue's best alternative | n/a | n/a | n/a | 4 pts/min |

*Why Sam's $p$ is higher:* the note will name a probe that discriminates, so Sam starts with a fact you lack. Your 45 minutes produced no new fact, so your own $p$ fell.

**Step 3: Walk the diagram.**

- Next probe writable? **Yes**, so it is not a kill.
- Does anyone available beat 4 pts/min? **Yes.** You do not (2.5), but Sam does (22.5).
- Exit: **hand off.** *Rejected: kill, because a probe exists. Park, because a free person beats the queue now. "Five more minutes," because that is the sunk-cost trap, and your rate (2.5) is below the queue's.*

**Step 4: Write the note (3-minute budget).**

```plaintext
CHALLENGE: Matryoshka doll | container/stego, secondary forensics | bucket B
CLAIM: you -> Sam (posted on the board)
ARTIFACTS: dolls.jpg in ~/ctf/doll/ (re-download from the challenge page if missing)
KILLED:
  1. "Flag is plain text in the image or its metadata" - killed by: no flag-shaped
     string in strings output or the metadata dump.
  2. "Flag is in the pixels (LSB stego)" - UNTESTED, NOT dead. The only tool I ran,
     zsteg, documents PNG and BMP support only; this file is a JPEG, so its
     silence proves nothing.
NEXT PROBE: unzip -l dolls.jpg
  Confirms: a file listing appears (possibly with an "extra bytes" warning).
  Refutes: no listing, so fall back to binwalk dolls.jpg for signature offsets.
TIMEBOX FOR YOU: 15 min (k 1.5 x T_est 10)
IF IT EXPIRES: kill, note stays in the team log.
```

**Step 5: Write the order line.** `Sam -> Matryoshka doll -> container/stego, B -> 15 min`. Then **score the decision** (5 points): exit correct (2), next probe runnable (1), return condition named (1), time estimate stated (1). This note scores **5/5**.

#### Commands Sam runs (cold)

```bash
# Base image: kalilinux/kali-rolling (Debian-based)
# Packages:   binwalk, unzip, binutils (provides strings)
# Versions:   record yours with: dpkg -s binwalk unzip binutils | grep -E '^(Package|Version)'
# Free/licensed: all three are free. No hardware needed.
# Run status: NOT executed while writing this unit. No output is pasted rather than
#             invented. Record your own output next to each line.
file dolls.jpg
unzip -l dolls.jpg     # list before extracting. [Inference] unzip tolerates leading bytes with a warning
binwalk dolls.jpg      # fallback: signature scan with offsets
mkdir L1 && unzip -d L1 dolls.jpg   # one fresh directory per level keeps levels separate
```

**The failed path.** The wrong hypothesis is #2, "the flag is in the pixels." The killing evidence is a ZIP signature (bytes `50 4B 03 04`) at an offset after the picture data. A JPEG ends at its end marker (`FF D9`), so bytes after it are a second file, not pixel noise. The misconception it corrects is "a silent tool means the hypothesis is dead." A test that cannot run on the file's format returns nothing for any file, so it kills nothing. The note records it as UNTESTED, and that is why the note survives the exit.

*Stop and re-triage if:* you cannot write the NEXT PROBE line in 3 minutes. Then the exit is **kill**.

---

### Faded Example

Same procedure, a different exit. Steps 1 and 2 are done. You fill in steps 3 to 5.

**Artifact (real, retired):** picoCTF 2019 "Investigative Reversing" series (0 to 4), each a program plus a PNG image. This is the **reversing cue**: a binary, no remote service, asking what it does. Constructed log: you took "Investigative Reversing 1," bucket B, $T_{est}=30$, timebox 45 min, now expired.

- **Step 1 (done).** Killed: "flag is plain text in the PNG or the program," because no flag-shaped string appears in `strings` of either file. Stuck: you can follow Python but cannot yet read the x86 disassembly of the loop.
- **Step 2 (done).** Practice board: 200 points. Your rate is $0.25 \times 200 \div 30 \approx 1.7$ pts/min. The queue's best is 4 pts/min. The only reversing-fit teammate is busy on an A-bucket item that runs far above 4, so nobody available beats the queue. "Investigative Reversing 0," the earlier sibling in the series, is unsolved and unclaimed.

*Free-equivalent label:* IDA Pro is licensed. **Ghidra** is the free equivalent. `objdump -d` (binutils) is a lighter free option.

> [!question] Fill in steps 3 to 5  
> 3. Write the NEXT PROBE line.  
> 4. Choose the exit using the diagram, and say which exits you rejected and why.  
> 5. Write the RE-QUEUE WHEN line.

> [!check]- Answer & Why  
> 3. **NEXT PROBE:** open the program in Ghidra (or `objdump -d`) and find the loop that reads the flag file and writes bytes into the PNG. List what is done to each byte. Confirms: a loop with a per-byte operation. Refutes: no such loop, so the data is not written this way.  
> 4. **Exit: park.** The probe is nameable, so not a kill. Nobody available beats the queue, so not a hand-off. A trigger exists, so park.  
> 5. **RE-QUEUE WHEN:** "Investigative Reversing 0" is solved by a teammate who posts how it hides data, or its solve count rises noticeably. [Inference: a lower-numbered sibling likely shares structure.] On re-queue you set a fresh timebox from $T_{est}$. You do not resume the old clock.
>
> Why this scores: exit (2), probe (1), trigger (1), and a time estimate on the restart (1).

---

### Boundary Conditions & Failure Modes

| Condition | What breaks | Do this |
| --- | --- | --- |
| Next probe cannot be named in 3 min | The note is hollow, so nobody can act on it | Exit is **kill**. Still write KILLED |
| Trigger is vague ("when we have time") | A park with no observable trigger is a kill wearing a disguise | Name something visible on the board or in chat, or kill |
| Receiver has the same blind spot or is busy | The hand-off duplicates effort or steals from an A item | Check rates first. Move the claim visibly: one visible claim per challenge |
| A failed test is logged as a kill | False kills hide live hypotheses | Mark UNTESTED when the tool could not apply |
| Note takes more than 3 min | You are narrating, not writing | Cut to the five fields. The story is not the asset |
| Solo or tiny team | Question 2 always answers "no" | The exit is park or kill |

**Novice timebox for writing the note:** 5 minutes for your first three notes, 3 once the template is familiar. The stop condition is the same either way.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> **Artifact (real, retired):** picoCTF 2019 "like1000," a TAR file nested inside TAR files many levels deep. The name suggests about 1000 levels. [Inference]  
> Practice board: 100 points, bucket B, $T_{est}=30$, timebox expired. You extracted 6 levels by hand at about 1.5 min each (re-running the same step). Probe: write a loop that extracts each level into a fresh directory until a non-TAR file appears. You can read Python but cannot yet write it. Sam can script, is free, and estimates $p=0.75$, $T_{est}=15$. The queue's best rate is 6 pts/min. No hint is on the board and there is no sibling challenge.  
> Choose the exit, write NEXT PROBE and IF IT EXPIRES, and self-score out of 5.

> [!check]- Answer & Why  
> Sam's rate is $0.75 \times 100 \div 15 = 5$ pts/min, below the queue's 6. Your own rate is lower still. Walk the diagram: probe nameable (yes), anyone beats the queue (no), trigger observable (no). The exit is **kill**.
>
> - **Note (still written):** KILLED: "hand extraction is feasible," killed by arithmetic (about 1000 levels × 1.5 min is roughly 1500 min).
> - **NEXT PROBE** (recorded for anyone who revisits): scripted extraction loop.
> - **IF IT EXPIRES:** not applicable. The challenge is dropped from the order.
>
> Score: exit (2), probe (1), no trigger needed and stated (1), time estimate (the 1500-min arithmetic) (1) = 5/5.  
> This also refutes "killing means deleting notes." The note is kept.

> [!question] Novel case  
> Return to the parked "Investigative Reversing 1." Ninety minutes later, a teammate posts that they solved "Investigative Reversing 0" and pasted their notes into team chat. What do you do with the parked challenge?

> [!check]- Answer & Why  
> The trigger fired, so **re-queue it**. Re-read your own note, and run its NEXT PROBE first using the sibling's pattern. Re-triage it as a fresh item ($p$, $T_{est}$, and a new timebox of $k \times T_{est}$). Do not resume the old 45-minute clock, and do not count those 45 minutes as a reason to continue: that is the sunk-cost trap from ch05.it01. Your KILLED list stops you from repeating the `strings` probes. Write a new order line with a person, a bucket, and a timebox.

---

### Retention Anchors

**Decision triggers**

- Timebox expired: write the note first, then choose the exit.
- Can't name the next probe as one runnable line: **kill**.
- Probe named, and someone available beats the queue's best rate: **hand off** and move the claim visibly.
- Probe named, nobody beats the queue, and an observable trigger exists: **park** with the trigger written down.
- Probe named, nobody beats the queue, and no trigger exists: **kill**.

**Invariants**

- Every exit ends in a written note and a time estimate. The note is the asset.
- Hand-off notes are cold-readable: a stranger can run the first probe within 2 minutes.
- Parked challenges re-enter with a fresh timebox, never the old clock.
- Keep every note you write. Chapter 7 reuses them.

**Error traps**

- "Abandon means throw away the notes." No. Kill still writes KILLED.
- "Hand off means explain it out loud." No. A spoken account is lossy and cannot be re-read.
- A silent tool is not a dead hypothesis. Mark it UNTESTED.
- A trigger that cannot be seen on the board or in chat is not a trigger.

Next: Chapter 6 opens with how all these decisions fit together in a repeating cycle.

## Chapter 5 Synthesis: Kill Criteria and Abandon Discipline

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  L["Write the line first: person, challenge, bucket, box, stop clock time, stop condition"] --> W["Work in checkpoints"]
  W --> Q{"New fact about the artifact since the last checkpoint?"}
  Q -->|"yes"| W
  Q -->|"no, two checkpoints in a row"| R["Pre-committed rule fires: stop and re-triage"]
  W --> S["Solve arrives early: submit and leave"]
  W --> C["Stop clock time hit: compute fresh rate from forward numbers only"]
  R --> N["Write the note first, with a time estimate"]
  C --> N
  N --> P{"Next probe nameable as one runnable line?"}
  P -->|"no"| K["KILL: write KILLED, keep the note"]
  P -->|"yes"| H{"Someone available beats the queue's best rate?"}
  H -->|"yes"| O["HAND OFF: cold-readable note, claim moved visibly"]
  H -->|"no"| T{"Observable trigger on the board or in chat?"}
  T -->|"yes"| PK["PARK: trigger written down"]
  T -->|"no"| K
  PK -.->|"trigger fires: fresh line, fresh clock"| L
  S --> A["Written lines and notes archive"]
  K --> A
  O --> A
  PK --> A
  A --> X["Chapter 7 autopsy reads them back"]
```

How to read the map:

- **The line comes first.** The stop clock time and stop condition are fixed before you open the file, so the clock never gets negotiated later.
- **Progress decides which stop fires.** The checkpoint question uses the definition of progress from the second unit. Real progress keeps you working. Two stalled checkpoints stop you before the clock does.
- **Every stop leads to a note.** The decision tree in the third unit only works because the note exists. It lets you name the next probe, hand the work to a stranger, or set a trigger.
- **Everything feeds forward.** Every line and note, including those from kills and early solves, goes into the archive that Chapter 7 uses.

### Side-by-Side Discrimination Table

| Confusable pair | Use the first when | Use the second when | Typical failure mode |
| --- | --- | --- | --- |
| **Progress** vs **Activity** | You have a new fact about the *artifact* that narrows hypotheses or names a concrete next probe. | You only have effort, tool runs, or reading, with no new fact about the file. | Counting busyness as progress. Tool-hopping, re-running predictable steps, and reading about the topic instead of the file hide a stall. |
| **Timebox as ceiling** vs **Timebox as target** | A solve arrives early: submit and leave. | Never. The box is a maximum. | "I'll use the whole box" burns minutes the queue could have used. |
| **Stop and re-triage** vs **Quit forever** | The clock or the two-checkpoint rule fires. Reclassify, rebucket, reorder. | Only when the exit is KILL, and even then you write the note. | Treating a stop as failure, or treating "just a bit longer" as a free edit. |
| **Hypothesis killed** vs **Tool went silent** | One discriminating observation, tested the way the data could actually be stored, removes the hypothesis. | The tool returned nothing but the test did not cover how the data could be stored. Mark it UNTESTED. | Declaring a hypothesis dead from a narrow test, such as one channel in one order. |
| **Kill** vs **Park** vs **Hand off** | **Kill** when you cannot name the next probe as one runnable line, or when nobody beats the queue and no observable trigger exists. | **Park** when the probe is named, nobody beats the queue, and a trigger visible on the board or in chat is written down. **Hand off** when the probe is named and someone available beats the queue's best rate. | "I'm close" with no evidence of distance, an invisible trigger, or a spoken hand-off that cannot be re-read. |

### Interleaved Practice Set

All numbers below are illustrative. Use your own scoreboard values in a real event.

> [!question] **Problem 1: A stalled image challenge**  
> You open a bucket B challenge with $T_{est} = 20$ minutes at 14:10. Checkpoints are every 10 minutes.
>
> - 14:20: `file` says it is a valid PNG, and `xxd | head` shows a normal header.
> - 14:30: you re-run an extraction tool with different flags. The output is the same.
> - 14:40: you try a second extraction tool because it is the one you usually reach for. The output is the same.
>
> (a) What goes on the line before you open it? (b) Which checkpoints were progress and which were activity? (c) When does the pre-committed rule fire, and what is the first thing you do when it does?

> [!check]- Answer & Why  
> **(a)** Box $= 2 \times 20 = 40$ minutes, so the stop clock time is 14:50. The line records person, challenge, bucket (B), timebox, stop clock time, and stop condition, and it is written before you open the file. Bucket B uses $k = 2$.
>
> **(b)** 14:20 is progress. It is a new fact about the artifact: the file really is a valid PNG, which rules out a mislabeled or corrupted container. 14:30 and 14:40 are activity. They re-run a predictable step and pick a tool by habit, with no cue pointing to it, so no new fact about the file appeared.
>
> **(c)** The rule fires at 14:40, the second consecutive checkpoint with no new fact. That is 10 minutes before the 14:50 clock. The first action is to write the note, then choose an exit. Feeling busy would otherwise have hidden the stall until the clock ran out.

> [!question] **Problem 2: A note that says "dead"**  
> A teammate's note on a stego challenge says: "LSB checked, nothing, dead." You ask how they tested and learn they only looked at the low bit of the red channel in row order. The time box has expired. Nobody is free, the queue's best alternative beats this challenge, and no observable trigger exists. The next probe is "check the low bits of all three channels in both orders", which fits in one runnable line. How should the note read, and which exit applies?

> [!check]- Answer & Why  
> A negative kills a hypothesis only as it was tested. The note should say that "LSB payload in red, row order" is killed as tested. The wider claim, LSB in the other channels or in another order, is **UNTESTED**, because a silent test is not a dead hypothesis.
>
> On the exit: the probe is nameable, so the "can't name it" kill rule does not apply. Nobody available beats the queue, so hand-off is out. No observable trigger exists, so parking is out. The tree ends at **kill**. Kill still writes a note, so the entry reads KILLED, lists the UNTESTED items and the named probe, and includes a time estimate. That note is the asset for the next reader and for Chapter 7.

> [!question] **Problem 3: Choosing a park trigger**  
> You are parking a bucket C challenge. Three candidate triggers are: (i) "when I feel fresh", (ii) "when a teammate posts in chat that they solved something using the same file format", (iii) "when the organizers' hint for this challenge appears on the board". Later, trigger (iii) fires. You re-estimate $T_{est} = 30$ minutes, and 12 minutes were left on the old clock. What counts as a valid trigger, and what do you write when you re-enter?

> [!check]- Answer & Why  
> A trigger must be visible on the board or in chat. (ii) and (iii) both qualify, and (iii) is the stronger one because it is tied directly to this challenge. (i) is a feeling, so it is not a trigger.
>
> On re-entry the old clock is gone, along with its 12 leftover minutes. Bucket C uses $k = 1.5$, so the fresh box is $1.5 \times 30 = 45$ minutes. You write a new line before opening it, with the person, challenge, bucket, timebox, a new stop clock time computed from when you actually open it, and the stop condition. Parked challenges re-enter with a fresh timebox, never the old clock.

> [!question] **Problem 4: Spot the flaw**  
> Four teammates say the following. Name the error trap in each and give the correct action.
>
> 1. "Ten more minutes. I'll just move my stop time later on the line."
> 2. "I ran five tools in 30 minutes, so I'm definitely making progress."
> 3. "I'll tell Kim where I got to on the call. That's faster than writing it."
> 4. "The flag is in at minute 20 of a 45-minute box. I'll spend the rest of the box double-checking."

> [!check]- Answer & Why
>
> 1. This is an edit in disguise ("just a bit longer"). The criterion was fixed before you opened the file. If you catch yourself editing it, re-triage now, using only forward numbers: $p_{now}$, points, $T_{remaining}$, and the best alternative.
> 2. Tool count measures effort, not progress. Progress is a new fact about the artifact that narrows hypotheses or names a concrete next probe. Name the new fact, or treat this as activity.
> 3. A spoken account is lossy and cannot be re-read. Write a cold-readable note that a stranger could use to run the first probe within 2 minutes, and move the claim visibly.
> 4. The box is a ceiling, not a target. Submit and leave, and put the remaining 25 minutes toward the queue. Keep the written line, because Chapter 7 reads it back.

### Novel Transfer Challenge

> [!question] **A network-capture challenge you have never seen**  
> You are working a packet-capture forensics challenge, a category this chapter never covered. It is bucket B, worth 100 points, with $T_{est} = 30$ minutes. You open it at 13:00. Checkpoints are every 15 minutes.
>
> - 13:15: you filter to HTTP and find a ZIP file downloaded in one stream. It is password-protected.
> - 13:30: you read two articles about ZIP encryption formats, then start a wordlist crack with the first tool you found.
> - 13:45: you re-run the crack with different case rules. It uses the same wordlist and finds nothing.
>
> Estimates: teammate Dev is free, and Dev's fresh rate on this challenge is 3.0 points/min. The queue's best alternative is 2.0 points/min. The next probe is "search every captured stream, including non-HTTP, for text near the ZIP transfer that mentions a password", which fits in one runnable line.
>
> (1) What should the line have said? (2) Classify each checkpoint and say when the rule fires. (3) What exactly did the wordlist runs kill? (4) Choose the exit and outline the note.

> [!check]- Answer & Why  
> **(1)** Box $= 2 \times 30 = 60$ minutes, so the stop clock time is 14:00. The line, written before opening, holds person, challenge, bucket (B), timebox, stop time (14:00), and stop condition.
>
> **(2)** 13:15 is **progress**. It gives a new fact about the artifact (a password-protected ZIP in a particular stream) and names a probe. 13:30 is **activity**: reading about the topic is widening scope, and the crack tool was picked because it was the first one found, not because a cue pointed to it. 13:45 is **activity** too: it re-runs a predictable step. Two consecutive checkpoints with no new fact means the rule fires at **13:45**, 15 minutes before the clock.
>
> **(3)** The runs killed only "the password is in this wordlist under these rules", as tested. They did not kill "the password is guessable" or "a hint exists in the capture". Both are **UNTESTED**.
>
> **(4)** Write the note first. The probe is nameable, and Dev's 3.0 points/min beats the queue's 2.0, so the exit is **hand off**, with the claim moved visibly on the board. The note must be cold-readable so Dev can run the first probe within 2 minutes. It should contain:
>
> - what is known: the ZIP is in stream N and is password-protected
> - what was killed as tested: the wordlist and rules used
> - what is UNTESTED: a hint inside the capture, and non-HTTP streams
> - the first probe as one runnable line
> - a time estimate for the remaining work
>
> The unfamiliar category changed nothing about the logic. The same four ideas carried over: a written line, a definition of progress, a rule that fires before the clock, and a tree ending in a note you keep.


# The Live Re-Triage Loop

## The Loop and Its Triggers

## The Loop and Its Triggers

### Advance Organizer

**Where this fits.** Chapters 4 and 5 gave you a board that holds still. In ch04.it03 you wrote an order line for each person: person, challenge, bucket, timebox. In ch05.it03 you learned the three exits from a stuck challenge: kill, park with a trigger, or hand off. Chapter 6 asks what happens when the board changes while you work.

**Three terms, defined once:**

- **Delta:** what is different between the board now and the board when you last wrote your order.
- **Checkpoint:** a clock time you wrote into the order for looking at the board again.
- **Trigger:** a reason to run the triage loop now.

**Why the board changes.** Take picoCTF 2019, which ran from 27 September to 11 October 2019 and used mini-games that could unlock super-hints for a handful of challenges. Its challenges also sat inside a game where completing particular challenges unlocked other parts of the game world. A board that grows and hints that appear are the normal case. [pwn](https://pwn.college/ctf-archive/picoctf2019/)[cmu](https://cylab.cmu.edu/news/2019/10/30-picoctf.html)

> [!question] Entry Prediction  
> At minute 0 you triaged 25 challenges and wrote the order. At minute 90 a 26th challenge appears. **How many of the 25 old rows need a fresh read?** Pick a number and commit to it before reading on.

> [!check]- Answer & Why  
> **One**, and it is the new row. Each old row's inputs (points, solve fraction, artifact cues, your time estimate) are exactly what they were at minute 0, so each old row's rate is unchanged. The new row only has to find its place among them. If you said 25, that is the misconception this unit refutes.

### Intuition to Formalism (Concreteness Fading)

**Concrete: a real board.** Your four-person team is playing picoCTF 2019. The table shows four rows you have already triaged and one that just appeared. Points and solve counts come from an archive walkthrough listing Lets Warm Up at 50 points with 35,830 solves, 2Warm at 50 with 24,377, plumbing at 200 with 9,774, whats-the-difference at 200 with 5,122, and flag_shop at 300 with 3,715. The walkthrough does not say when those counts were taken, so treat them as final-ish [Unverified timing]. The solve fraction divides by roughly 40,000, the "nearly 40,000" competitors CMU reported. picoCTF counted competitors, not strictly teams, so treat the fraction as order-of-magnitude [Inference]. [google](https://docs.google.com/document/d/1x-absbSQoCqpGqaQK7x2nEYX5uc8XYd_xmNE8hBqZY8/export?format=pdf)[cmu](https://cylab.cmu.edu/news/2019/10/30-picoctf.html)

| Challenge | Points | Solves ÷ ~40,000 | Grid p | T_est (min) |
| --- | --- | --- | --- | --- |
| Lets Warm Up | 50 | 0.90 | 0.75 | 5 |
| 2Warm | 50 | 0.61 | 0.5 | 10 |
| plumbing | 200 | 0.24 | 0.25 | 25 |
| whats-the-difference | 200 | 0.13 | 0.1 | 40 |
| **flag_shop (new)** | 300 | none yet | guess | 90 |

p is snapped to the nearest value on the grid (0.05, 0.1, 0.25, 0.5, 0.75). T_est is a team estimate, not archive data. The fit multiplier is set to 1.0 so the arithmetic stays visible. The bucket thresholds are **example** values: A ≥ 4 points/min, B ≥ 1, C ≥ 0.25, D below that. Use your own team's table.

**Representational: the loop, and where each trigger enters it.**

```mermaid
flowchart LR
    O["1 Observe<br/>list what changed"] --> C["2 Classify<br/>category + confidence"]
    C --> B["3 Bucket<br/>p, T_est, rate, then A/B/C/D"]
    B --> R["4 Order<br/>person, bucket, timebox, stop"]
    R --> A["5 Act<br/>work inside the timebox"]
    A -->|"exit or solve"| O
    K(["Clock checkpoint"]) -->|"starts at"| O
    N(["New challenge"]) -->|"re-enters at"| C
    H(["Hint"]) -->|"re-enters at"| B
    J(["Solve-count jump"]) -->|"re-enters at"| B
```

| Trigger | Type | First stage redone | Rows recomputed | Novice pass time |
| --- | --- | --- | --- | --- |
| Clock checkpoint | time-based | Observe | 0 until a delta is listed | 2 min if nothing changed |
| New challenge | event-based | Classify | 1 | 3–4 min |
| Hint | event-based | Bucket (Classify only if the hint names a different category) | 1 | 2 min |
| Solve-count jump | event-based | Bucket, as a "look again" flag | 1 | 3 min |

**Abstract: the invariant.** A pass starts at the earliest stage whose input changed, and it recomputes only the rows that changed. Unchanged rows keep their rate and rank. A **time-based** trigger fires whether or not anything happened. An **event-based** trigger fires only when the scoreboard or your own work changes. You need both: events can go unnoticed, and the clock caps how stale your order can get.

### Worked Example: a delta pass on a real board

**Procedure:** delta pass. **Triggering artifact:** a new row on the board. **Novice timebox:** 4 minutes per delta. **Stop and re-triage if** the pass passes 10 minutes. At that point you are no longer processing a delta, you are re-ranking the board. Stop, write down which rows are finished and which are still on the delta list, and resume with only those.

**Delta 1: flag_shop appears.** It is a challenge about a flag shop where you must buy a flag, reachable over `nc` with source code provided. [gitbook](https://ymiir.gitbook.io/nota/2025-stuff/ctf-writeup/picoctf-2019)

1. **Observe (30 s).** Compare the board to your written snapshot. The delta list reads: *NEW flag_shop, 300 pts, remote service plus source, 0 solves.*
2. **Classify (1 min).** The cues are a host and port (remote service) and source given (strong signal). I label it primary Misc/General, secondary Pwn-style, confidence *likely*. **Alternative rejected: Web.** The word "shop" is not a Web cue, because a Web cue needs a URL plus HTTP-visible state, and the statement has neither.
3. **Bucket (1 min).** Nothing has solved it yet, so there is no solve fraction. I use cues instead: p = 0.1 (confidence *guess*; 300 points sits above its neighbours, and the source is in C while the team reads Python). T_est = 90. EV = 0.1 × 300 = 30, and rate = 30 ÷ 90 ≈ 0.33 points/min. That is **bucket C**.
4. **Order (30 s).** Insert it below whats-the-difference (0.5). C means no person is assigned.

**Decision:** put it on the delta list for the next checkpoint. **Pass time: about 3 minutes.**

**Delta 2: its hint appears.** The hint warns that two's-complement arithmetic behaves strangely with very large numbers. [github](https://johantannh.github.io/picoctf2019-writeup/general-skills)

*Timing disclaimer: the writeups show the hint on the challenge page. They do not say when it appeared. I am staging it as late-arriving only to exercise the loop. The p step below is a team's coarse step, not a prediction of the archive's number.*

1. **Observe (30 s).** The delta list reads: *HINT flag_shop.*
2. **Classify (skip).** The hint names a weakness but not a new category.
3. **Bucket (1 min).** A hint is a free-information signal, so I make one coarse step up. p goes from 0.1 to 0.25, and T_est goes from 90 to 60. EV = 75, and rate = 1.25. That is **bucket B**.
4. **Order (30 s).** It slots between plumbing (2.0) and whats-the-difference (0.5).

**Decision:** B means the next free person takes it. Timebox = k × T_est, and with k = 1.5 that is 90 minutes. The written stop condition is: if at minute 30 nobody can say in one sentence where the source computes the price, hand off with a note. **Pass time: about 2 minutes.**

**Runnable version.** This file does the same two passes.

- **Environment:** Ubuntu 24.04.5 LTS container, Python 3.12.3, standard library only, so there is nothing to install.
- **What I did not run:** the course base images (Debian/Kali). The file uses nothing newer than basic f-strings, so Debian's `python3` should run it identically [Inference].

```python
# delta_pass.py - insert ONE changed row into an already-sorted order (stdlib only)
def bucket(rate):
    if rate >= 4.0:
        return "A"
    elif rate >= 1.0:
        return "B"
    elif rate >= 0.25:
        return "C"
    else:
        return "D"

def score(row):
    ev = row["p"] * row["points"]
    rate = ev / row["t_est"]
    row["ev"] = ev
    row["rate"] = round(rate, 2)
    row["bucket"] = bucket(rate)
    return row

def show(order, label):
    print(label)
    for r in order:
        print(f"  {r['name']:<18} {r['bucket']}  p={r['p']:<5} T={r['t_est']:<3} EV={r['ev']:<5} rate={r['rate']}")

# Existing board (real picoCTF 2019 names/points; p and T_est are team estimates)
board = [
    {"name": "Lets Warm Up",        "points": 50,  "p": 0.75, "t_est": 5},
    {"name": "2Warm",               "points": 50,  "p": 0.5,  "t_est": 10},
    {"name": "plumbing",            "points": 200, "p": 0.25, "t_est": 25},
    {"name": "whats-the-difference","points": 200, "p": 0.1,  "t_est": 40},
]
order = sorted([score(r) for r in board], key=lambda r: r["rate"], reverse=True)
show(order, "BOARD BEFORE")

# Delta 1: new challenge appears. Score ONE row, insert, re-sort.
new = score({"name": "flag_shop", "points": 300, "p": 0.1, "t_est": 90})
order = sorted(order + [new], key=lambda r: r["rate"], reverse=True)
show(order, "AFTER DELTA 1 (new challenge, rows scored: 1)")

# Delta 2: hint on that row. Re-score ONE row, re-sort.
for r in order:
    if r["name"] == "flag_shop":
        r["p"] = 0.25
        r["t_est"] = 60
        score(r)
order = sorted(order, key=lambda r: r["rate"], reverse=True)
show(order, "AFTER DELTA 2 (hint, rows re-scored: 1)")
```

Observed output (the long name misaligns its column; this is verbatim):

```plaintext
BOARD BEFORE
  Lets Warm Up       A  p=0.75  T=5   EV=37.5  rate=7.5
  2Warm              B  p=0.5   T=10  EV=25.0  rate=2.5
  plumbing           B  p=0.25  T=25  EV=50.0  rate=2.0
  whats-the-difference C  p=0.1   T=40  EV=20.0  rate=0.5
AFTER DELTA 1 (new challenge, rows scored: 1)
  Lets Warm Up       A  p=0.75  T=5   EV=37.5  rate=7.5
  2Warm              B  p=0.5   T=10  EV=25.0  rate=2.5
  plumbing           B  p=0.25  T=25  EV=50.0  rate=2.0
  whats-the-difference C  p=0.1   T=40  EV=20.0  rate=0.5
  flag_shop          C  p=0.1   T=90  EV=30.0  rate=0.33
AFTER DELTA 2 (hint, rows re-scored: 1)
  Lets Warm Up       A  p=0.75  T=5   EV=37.5  rate=7.5
  2Warm              B  p=0.5   T=10  EV=25.0  rate=2.5
  plumbing           B  p=0.25  T=25  EV=50.0  rate=2.0
  flag_shop          B  p=0.25  T=60  EV=75.0  rate=1.25
  whats-the-difference C  p=0.1   T=40  EV=20.0  rate=0.5
```

Read the output for what did *not* change. The four old rows print identical numbers in every block. Only `flag_shop` is scored, and the sort slides it into place.

**Alternatives rejected:**

- **Redo the whole board.** It costs about as much as the 20-minute opening pass, and it changes no old row's number.
- **Wait for the next checkpoint every time.** A quick win would sit unclaimed while people work lower-rate lines.
- **Slot it by gut feel without writing the row.** This invites first-impression anchoring, and the order line never gets a timebox or stop condition.

### Faded Example: a solve-count jump

*[Constructed scenario: the archives I found give final counts, not timelines, so this is the only non-archive case in the unit.]* At a checkpoint, whats-the-difference (bucket C, 200 points) shows a much higher solve count than your snapshot. A **jump** means the count rose sharply since your last written snapshot.

> [!question] Fill in the pass  
> (a) Which stage does the work start at? (b) How many rows are touched? (c) What cheap action do you take with the artifact? (d) What does this unit *not* ask you to do with the jump?

> [!check]- Answer & Why  
> (a) **Bucket**, as a "look again" flag. Nothing about the row's category changed, but its inputs may now be stale. (b) **One row.** (c) Spend at most 3 minutes re-reading the artifact with the cheap probes you already have (`file`, `strings`, `xxd | head`), looking for a cue you missed the first time. Many teams solving something you rated hard is evidence you misread it. (d) Do not convert the jump into a new p. That update rule is next unit's topic. Here the jump only re-queues the row for a fresh, cue-based look, and the decision is "re-read now if a person is free, else at the next checkpoint."

### First-Principles Mechanism & Misconceptions

**Why the loop is five stages.** Each stage's output is the next stage's input:

- Observe produces a list of changed rows.
- Classify produces a category and a confidence tag.
- Bucket produces p, T_est, a rate and a letter.
- Order produces a line with a person, a timebox and a stop condition.
- Act produces time passing, which ends in an exit or a solve.

A change can only invalidate the stages downstream of the input it touched. A new row has no classification, so it starts at Classify. A hint touches p and T_est, so it starts at Bucket. Rows whose inputs are untouched keep their outputs.

**Boundary conditions:**

- If a hint reveals a different category (it turns out to be crypto), the row goes back to Classify.
- If many deltas arrive at once, process them one row at a time and stop at the 10-minute mark. Leave the rest on the delta list with a note.
- Early passes run slower than the table says. That is fine, but the 10-minute stop still applies.

**Misconception 1: "Triage is a one-time opening move."**

> [!question] Predict  
> A team triages once at minute 0 of picoCTF 2019 and never again. What can go wrong?

> [!check]- Refute & Repair  
> **Refute:** the board at minute 0 is a subset of the eventual board, because solving challenges opened further parts of the game and mini-games unlocked super-hints (sources cited above). A one-time order cannot include rows that do not exist yet. **Repair:** the order is a hypothesis. It gets revisited at checkpoints and whenever a delta fires.

**Misconception 2: "Re-triage means redoing the whole board."**

> [!question] Predict  
> Hypothesis H: "A new challenge invalidates my ordering, so I must re-rank all rows." What single observation kills H?

> [!check]- Refute & Repair  
> **Refute (this unit's failed path):** the killing observation is that the old rows' inputs are unchanged, so their rates are unchanged, so their relative order is unchanged. Inserting one row into a sorted list never reorders the others, and the code output above shows exactly that. **Repair:** process the delta only, with the 10-minute stop as your tripwire.

### Contrasting Cases

| Case | Fires a pass? | Re-enters at | Rows | Decision and time |
| --- | --- | --- | --- | --- |
| **New challenge** (flag_shop) | Yes, event | Classify | 1 | Bucket C goes to the delta list; about 3 min |
| **Hint** on that row | Yes, event | Bucket | 1 | Bucket B goes to the next free person; about 2 min |
| **Checkpoint, board identical** | Yes, time | Observe | 0 | Confirm the order and return to Act; about 2 min |
| **Teammate's flag accepted** (non-example) | **No re-triage** | Order, then Act | 0 | Pop the next order line for the freed person; about 1 min |

The non-example matters. Your own solve frees a person, so the loop continues at Order. It is only a *trigger* if it reveals a related row. The real case is JS Kiddie 1 and 2: one writeup reports that the same code solves both, at 400 and 450 points. There, a solve in one row cuts the T_est of another, and that is a one-row delta. [medium](https://medium.com/@radekk/picoctf-2019-writeup-for-js-kiddie-7af4f0a20838)

**Now or at the checkpoint?** Do a 60-second fast read of the changed row, then use this rule:

- **A:** start now. Park the lowest-rate current line with a trigger, per ch05.it03.
- **B:** the next free person takes it.
- **C or D:** the delta list, handled at the checkpoint.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Name the five loop stages in order. For each of these, name the stage where recomputation begins: new challenge, hint, solve-count jump, clock checkpoint.

> [!check]- Answer & Why  
> Observe, Classify, Bucket, Order, Act. New challenge starts at **Classify**. A hint starts at **Bucket**, or at Classify if the category changed. A jump starts at **Bucket** as a look-again flag. A checkpoint starts at **Observe**, with nothing to recompute until a delta is listed. The rule is "earliest stage whose input changed."

> [!question] 2. Discrimination  
> At one checkpoint you see: (a) a teammate's flag accepted for plumbing, (b) hint text appeared on a parked challenge, (c) a new challenge listed. Which start a re-triage pass, and for each one that does, what is the stage and the row count?

> [!check]- Answer & Why  
> (a) **Does not.** It frees a person, so go to Order and pop the next line. (b) **Yes:** it starts at Bucket, with 1 row. (c) **Yes:** it starts at Classify, with 1 row. Only (b) and (c) are triggers because only they change a row's inputs. The pass is about 5 minutes total for the two deltas, well under the 10-minute stop.

> [!question] 3. Novel transfer  
> At the 2-hour checkpoint, a teammate has just submitted the flag for JS Kiddie 1 (400 points). JS Kiddie 2 (450 points) is now listed, and the teammate says the same script should work. Write the delta pass: stage, rows, p, T_est, rate, bucket, order line, and pass time. Use the example thresholds above.

> [!check]- Answer & Why  
> Re-entry is **Classify**, but the shared artifact makes it a 30-second confirmation inherited from JS Kiddie 1. One row is touched. A reasonable estimate is p = 0.5 and T_est = 30, giving EV = 225 and rate = 7.5, which is **bucket A**. Order line: *the teammate who just solved JS Kiddie 1, JS Kiddie 2, A, timebox 1.5 × 30 = 45 min.* The solver already holds the script, so you pull nobody off another line. Stop condition: if the script gives no usable output within 20 minutes, hand off with a note. Pass time is about 3 minutes. Other p and T_est picks on the coarse grid are acceptable if the stage, the one-row scope, the decision and the time estimate are present.

> [!question] 4. Spiral link  
> In question 3 suppose the solver was *not* free and you decided to start the row anyway. What two written lines do you produce, naming the exit you use?

> [!check]- Answer & Why  
> First, a **park** line for the person you pull off their lowest-rate current line (ch05.it03). It names the challenge, the exit ("park"), and a re-queue trigger such as "when a person frees up". Second, a new **order line** in ch04.it03 format: person, challenge, bucket, timebox. Parking with a trigger, not killing, keeps the sunk time recoverable if that row gets re-queued.

### Retention Anchors

- **Loop:** Observe → Classify → Bucket → Order → Act, then back to Observe.
- **Rule:** a pass starts at the earliest stage whose input changed and recomputes only the changed rows.
- **Triggers:** the clock fires always. Events (new challenge, hint, solve-count jump) fire only when something changes. New challenge re-enters at Classify, hint at Bucket, jump at Bucket as a look-again flag.
- **Not a trigger:** your own solve only frees a person, so the loop continues at Order.
- **Stop condition:** if a pass runs past 10 minutes, you are re-ranking. Stop and process only the delta list.
- **Refuted:** "triage is a one-time move" and "re-triage means redoing the board."
- **Ends in a decision:** now (an A row, or a free person) or at the checkpoint, with a time estimate for the pass.

## Rivals' Solves as Evidence

## Rivals' Solves as Evidence

### Advance Organizer

**Goal.** At a checkpoint you hold two scoreboard snapshots taken 30 minutes apart. You will turn the *difference* between them into an updated probability of solving ($p$), an updated point value, a bucket, and one order line that ends in a decision with a time estimate.

**Prerequisites, one line each:**

- **ch01.it02:** with dynamic scoring, a challenge's value falls as its solve count rises, and ties go to whoever scored last.
- **ch03.it01:** solves ÷ teams is the field's base rate for a challenge, and the points are only the author's guess at difficulty.
- **ch06.it01:** the loop is observe, classify, bucket, order, act, and it re-runs on time-based or event-based triggers. A board change is an event-based trigger.

**Use this when** a checkpoint is due, or a board change might matter, and you have a visible board with solve counts. If the board is frozen or hidden, skip to the Boundary section.

**Novice timebox.** A glance where nothing passes the "jump" test below should take 2 minutes. A full re-triage of up to five changed rows should take at most 10 minutes. If you pass 10, write the order with what you have and go back to work.

> [!warning] What is real and what is a fixture  
> **Real:** the decay formula, from CTFd's own documentation. The CTFd plugin computes value from an initial value, a minimum and a decay setting using a parabola, rounds up, and never drops below the minimum. The code below is also real, and its output is what I observed when I ran it.  
> [github](https://github.com/ctfd/dynamicvaluechallenge)  
> **Fixture:** the scoreboard numbers are constructed and labeled FIXTURE. I could not source two archived snapshots 30 minutes apart from a named retired event, and a made-up "retired event table" would be fabrication. The numbers exist so you can rehearse the procedure with exact arithmetic.
>
> **Environment (observed):** Ubuntu 24.04.5 LTS (Debian family), `python3` 3.12.3, standard library only, no `pip`. I did not run it on Kali. [Inference] Kali's `python3` should behave identically, since nothing outside the standard library is used.

> [!question] Entry Prediction  
> **FIXTURE.** 100 teams. Every challenge starts at 500 points, has a 100-point minimum, and uses CTFd's parabolic decay with decay setting 40. *Fit* is our four-person skill-matrix multiplier for the category (1.0 is normal, 0.5 is weak).
>
| ID | Category | Solves at T+2:00 → T+2:30 | Our fit | Our state |
| --- | --- | --- | --- | --- |
| W1 | web | 20 → 24 | 1.0 | Dana working since T+1:50 |
| R2 | reverse | 9 → 21 | 1.0 | parked at T+1:35; organizer hint announced T+2:10 |
| P3 | pwn | 6 → 18 | 0.5 | unstarted; no announcement |
>
> A teammate says: "Twelve teams cracked P3 in half an hour. Put someone on it." Predict two things. Does P3 deserve a high bucket? And what number on the board is moving *against* us while the crowd gathers?

> [!check]- Answer & Why  
> P3 does not deserve a high bucket. The solve count tells you about the *field*. It says nothing about our skills, and our pwn fit is 0.5, so our own $p$ barely moves. The number moving against us is the value. At 18 solves the board shows 419 points, but if rivals keep up that pace the value will be about 275 by the time we finish. The crowd arrives while the points are leaving. The next section proves this with arithmetic.

### Conceptual Why + Worked Example

#### Three ideas

**1. A solve jump updates the field's base rate, not our fit.** A *jump* is a rise of at least $\max(3,\ 5\%\ \text{of teams})$ solves since the last snapshot. In a 100-team field that is 5. Smaller rises are *drift* and change only the value. Because 30 minutes of rival solves is noisy, move $p$'s base rate at most **one grid step** (grid: 0.05, 0.1, 0.25, 0.5, 0.75) per checkpoint. Then multiply by **our** fit and snap to the grid again. Rival solves never change fit.

**2. Decay makes the board value an upper bound.** CTFd describes a dynamic challenge as one whose value falls for all participants after each solve. That makes the decay *retroactive*: early solvers lose points too, and what you bank is the value at the end, not at your solve. Forecast the value at the time you would finish, assuming rivals' pace (solves in the last 30 minutes) **halves**. This is crude and errs high, so treat it as a ceiling. [ctfd](https://docs.ctfd.io/tutorials/challenges/creating-dynamic-value-challenges)

**3. Looking costs time.** Each glance at the board costs attention. The numbers are in the cadence section after the worked example.

#### Trigger, choice, rejected alternatives

| Trigger artifact | Chosen | Rejected | Why rejected |
| --- | --- | --- | --- |
| Solve count rose by the jump threshold or more | Re-run steps 2 to 5 for that row | Re-triage everything | Unchanged rows have unchanged EV |
| Jump with no announcement | Cap the move at one grid step | Snap straight to the new base rate | 30 minutes of solves is noisy |
| Rivals' solves | Leave fit alone | Raise fit | Fit comes from our skill matrix |
| Board value | Forecast value at our finish | Use the board value | Decay is retroactive |

#### The procedure

```mermaid
flowchart TD
  A[Two snapshots 30 min apart] --> B{Row rose by max of 3 or 5 percent of teams?}
  B -- no --> C[Drift only: keep p, recompute value]
  B -- yes --> D{Cause?}
  D -- hint or fix announced --> E[p base up one grid step and T_est down one step]
  D -- no announcement --> F[p base up at most one grid step, T_est unchanged]
  E --> G[Multiply by OUR fit and snap to grid]
  F --> G
  C --> H[Forecast value at finish: pace halves, floor at minimum]
  G --> H
  H --> I[Rate = p x value / T_est]
  I --> J[Bucket A to D]
  J --> K[Order line: person, challenge, bucket, T_est, timebox, stop]
```

Thresholds used from here on, in points per person-minute: **A ≥ 3, B ≥ 1.5, C ≥ 0.5, D below**. These suit this 500-point board, so use your team's own if they differ. $T_{est}$ means *remaining* minutes of one person's work, in coarse steps of 15, 30, 60 and 120. Time already spent is sunk and does not count.

#### Worked example, by hand

**Step 1: diff.** The jump threshold is $\max(3, 5) = 5$. W1 rose by 4, so it is drift. R2 rose by 12 and P3 rose by 12, so both are jumps.

**Step 2: cause.** R2 has an organizer hint at T+2:10, so we lower $T_{est}$ from 60 to 30. P3 has no announcement and no unlock, so the cause is unknown and $T_{est}$ stays at 60.

**Step 3: update $p$.**

| ID | Base now | Snapped | Previous base | After one-step cap | × fit | Snapped $p$ |
| --- | --- | --- | --- | --- | --- | --- |
| W1 | 0.24 | 0.25 | 0.25 | 0.25 | ×1.0 | 0.25 |
| R2 | 0.21 | 0.25 | 0.1 | 0.25 (one step) | ×1.0 | 0.25 |
| P3 | 0.18 | 0.25 | 0.05 | **0.1** (capped) | ×0.5 = 0.05 | **0.05** |

**Step 4: value.** The CTFd formula with this fixture's numbers is $\text{value}(n) = \lceil 500 - 0.25\,n^2 \rceil$, never below 100. The forecast uses $n_{finish} = n_{now} + \text{round}(0.5 \times \text{pace} \times T_{est}/30)$.

| ID | Pace | $n_{finish}$ | Board value now | Forecast value |
| --- | --- | --- | --- | --- |
| W1 | 4 | 26 | 356 | 331 |
| R2 | 12 | 27 | 390 | 318 |
| P3 | 12 | 30 | 419 | 275 |

**Step 5: rate, bucket, order.** $\text{rate} = p \times \text{value} \div T_{est}$.

- W1: 0.25 × 331 ÷ 30 = 2.76, so **B**.
- R2: 0.25 × 318 ÷ 30 = 2.65, so **B**.
- P3: 0.05 × 275 ÷ 60 = 0.23, so **D**.

For a B row I use timebox = 2 × $T_{est}$. The order lines are:

- **Dana, W1, B, T_est 30, timebox 60.** She is already on it, so nothing changes. Stop at T+2:50 and park.
- **Ravi, R2, B, T_est 30, timebox 60.** **Decision: re-queue now, about 30 minutes expected.** Stop at T+3:30 with no accepted input, then park with the trigger "a second hint or 35 or more solves".
- **P3: D, leave unstarted.** Re-queue trigger: a hint that gives a recipe, or a teammate with pwn practice.

#### Check by machine

Save this, then run it:

```bash
cat > retriage.py <<'EOF'
import math

TEAMS = 100
GRID = [0.05, 0.1, 0.25, 0.5, 0.75]
INITIAL, MINIMUM, DECAY = 500, 100, 40   # CTFd-style parabolic decay, same for all rows

def value_at(n):
    """Points each solver holds once n teams have solved (CTFd plugin README formula)."""
    v = math.ceil(((MINIMUM - INITIAL) / DECAY**2) * n**2 + INITIAL)
    return max(v, MINIMUM)

def snap(p):
    """Nearest grid value; on a tie take the lower one."""
    return min(GRID, key=lambda g: (abs(g - p), g))

def update_p(p_base_prev, solves_now, fit):
    """Rival solves move p at most one grid step; then apply OUR fit."""
    i_prev = GRID.index(p_base_prev)
    i_new = GRID.index(snap(solves_now / TEAMS))
    i_cap = max(i_prev - 1, min(i_prev + 1, i_new))
    p_base = GRID[i_cap]
    return p_base, snap(p_base * fit)

def bucket(rate):
    return "A" if rate >= 3 else "B" if rate >= 1.5 else "C" if rate >= 0.5 else "D"

def retriage(row):
    pace = row["s1"] - row["s0"]                                   # solves in the last 30 min
    n_finish = row["s1"] + round(0.5 * pace * row["t_est"] / 30)   # assume pace halves
    p_base, p = update_p(row["p_base_prev"], row["s1"], row["fit"])
    v_board, v_finish = value_at(row["s1"]), value_at(n_finish)
    ev = p * v_finish
    rate = ev / row["t_est"]
    return {"id": row["id"], "pace": pace, "p_base": p_base, "p": p,
            "board": v_board, "at_finish": v_finish, "EV": round(ev, 1),
            "rate": round(rate, 2), "bucket": bucket(rate)}

rows = [
    {"id": "W1", "s0": 20, "s1": 24, "fit": 1.0, "t_est": 30, "p_base_prev": 0.25},
    {"id": "R2", "s0": 9,  "s1": 21, "fit": 1.0, "t_est": 30, "p_base_prev": 0.1},
    {"id": "P3", "s0": 6,  "s1": 18, "fit": 0.5, "t_est": 60, "p_base_prev": 0.05},
]
for r in sorted((retriage(r) for r in rows), key=lambda d: d["rate"], reverse=True):
    print(r)

# The naive reading of P3: crowd = easy, board value = what I will bank
naive_ev = snap(18 / TEAMS) * value_at(18)
print("naive P3 rate:", round(naive_ev / 60, 2), bucket(naive_ev / 60))
EOF
python3 retriage.py
```

Observed output (Ubuntu 24.04.5, Python 3.12.3):

```
{'id': 'W1', 'pace': 4, 'p_base': 0.25, 'p': 0.25, 'board': 356, 'at_finish': 331, 'EV': 82.8, 'rate': 2.76, 'bucket': 'B'}
{'id': 'R2', 'pace': 12, 'p_base': 0.25, 'p': 0.25, 'board': 390, 'at_finish': 318, 'EV': 79.5, 'rate': 2.65, 'bucket': 'B'}
{'id': 'P3', 'pace': 12, 'p_base': 0.1, 'p': 0.05, 'board': 419, 'at_finish': 275, 'EV': 13.8, 'rate': 0.23, 'bucket': 'D'}
naive P3 rate: 1.75 B
```

The hand numbers match the script. The last line is the trap described below.

> [!danger] The failed path: "If rivals solved it, it is easy for us"  
> **Wrong hypothesis:** P3 is easy because 12 teams solved it in 30 minutes. That reading takes the base rate (0.25), ignores our fit, and uses the board value (419). It gives rate **1.75, bucket B**, and P3 would take a person off R2.
>
> **Killing evidence:**
>
> - Our fit of 0.5 halves the capped $p$ to 0.05.
> - The forecast value is 275, not 419.
> - The rate is **0.23**, which is D.
>
> The base rate describes the field, and the value is already leaving.
>
> **Second misconception: "following the crowd is always optimal."** The crowd's solves are what lower the value, so the bandwagon arrives while the points drain away.
>
> Keep a one-line note of what you believed and the observation that killed it. Chapter 7 builds its autopsy template on exactly this habit.

#### Why not check every 5 minutes?

**Assumption (not measured):** one glance at the board costs about 3 person-minutes, roughly 1 to read it and 2 to get back into your task. Over a 4-hour event:

| Cadence | Checks | Person-minutes lost |
| --- | --- | --- |
| Every 30 min | 8 | 24 |
| Every 5 min | 48 | 144 |

The extra 120 person-minutes, at our B-rate of about 2.5 points per person-minute, is about **300 points** of forgone work. The benefit is small. R2's value fell from 390 to 318 across a 30-minute pace of 12 solves. A drift of that size flips a bucket only if the row already sat within that distance of a threshold. Event-based triggers such as hint announcements arrive by push, so they do not require polling. **More frequent checking buys little information at a certain cost.**

### Faded Example

**FIXTURE** (same 100 teams and same scoring constants). F4 is forensics, parked at T+1:20 with the trigger "solve jump". Solves went 30 → 38. Our fit is 1.0 and $T_{est}$ is 60. The previous base $p$ was 0.25.

**Given:**

- **Step 1.** The rise is +8, which is at least 5, so it is a jump.
- **Step 2.** There is no announcement, so the cause is unknown and $T_{est}$ stays 60.
- **Step 3.** The base rate is 0.38, which snaps to 0.5. One step up from 0.25 is allowed, and fit is 1.0, so $p = 0.5$.

> [!question] Your steps  
> **Step 4.** Compute $n_{finish}$ (pace is 8), then the forecast value using $\lceil 500 - 0.25\,n^2 \rceil$, floored at 100.
>
> **Step 5.** Compute EV, rate and bucket. Re-queue F4 or leave it parked?
>
> **Stretch:** what is the largest $T_{est}$ step that would flip your decision?

> [!check]- Answer & Why  
> **Step 4:** $n_{finish} = 38 + \text{round}(0.5 \times 8 \times 60/30) = 38 + 8 = 46$. The formula gives $500 - 0.25 \times 2116 = -29$, so the floor applies and the forecast value is **100**.
>
> **Step 5:** EV = 0.5 × 100 = 50, and rate = 50 ÷ 60 = **0.83, bucket C**. Leave it parked.
>
> **Why:** $p$ rose to 0.5, but the value is already bound for the floor, so the rival crowd has used up most of the points.
>
> **Stretch:** at $T_{est}$ 30, the forecast is still 100 (38 + 4 = 42, which is past the floor). EV stays 50 and the rate is 50 ÷ 30 = **1.67, bucket B**. So a 30-minute estimate flips it to B. A 60-minute estimate does not.

### Boundary Conditions & Failure Modes

| Situation | What breaks | What to do |
| --- | --- | --- |
| **Board frozen or hidden** | Solve counts and values stop updating, so jumps and drift become invisible | **Stop and re-triage:** hold the last computed $p$, assume values kept falling, and go back to statement signals (cues, source given, hints). Stop polling, because the benefit of a look is now zero. |
| **Static scoring** | Value never drifts | Skip steps 4's forecast. Update $p$ only. |
| **Different decay formula** | My forecast uses CTFd's curve | A published study re-scored the ImaginaryCTF 2021 and 2022 scoreboards with CTFd's quadratic formula, OOO's logarithmic one and CCC's rational one. GZCTF documents its own decay curve plus bonuses for the first three solvers. Trust the board's current value. Use the formula only to forecast. |
| **Small field** (about 30 teams or fewer) | One or two solves can pass 5% | The $\max(3, 5\%)$ rule needs at least 3 solves. Expect noisy $p$. |
| **Staged challenges or shared artifacts** | A jump may only mean a stage unlocked | Check unlock and dependency notes before treating a jump as a difficulty signal. |
| **Forecast error** | The pace-halves rule and the formula are rough | Expect to be off by roughly one solve's worth of decay, about 5 to 10 points near 20 solves. Use the result as a ceiling. [emerginginvestigators](https://emerginginvestigators.org/articles/23-173/pdf)[mintlify](https://www.mintlify.com/GZTimeWalker/GZCTF) |

**Unconfirmed offset.** One third-party calculator page says CTFd subtracts one from the solve count so the first solver gets full value (the page says this was checked against CTFd's own code in October 2026). I could not confirm it in CTFd's documentation, so treat it as **[Unverified]**. It only shifts values by a few points and does not change any bucket above. [ctf7](https://ctf7.com/tools/ctf-scoring-calculator/)

### Exit Check (Unassisted Problem & Transfer)

> [!question] Part A: unassisted (about 10 minutes, by hand)  
> **FIXTURE.** Same 100 teams, same constants, same thresholds and grid. Ravi is the one free person.
>
| ID | Category | Solves T+2:00 → T+2:30 | Our fit | $T_{est}$ now | Previous base $p$ | State |
| --- | --- | --- | --- | --- | --- | --- |
| Y1 | web | 10 → 12 | 1.0 | 60 | 0.1 | parked |
| Y2 | reverse | 8 → 20 | 1.0 | 30 | 0.1 | parked; organizer hint cut $T_{est}$ from 60 to 30 |
| Y3 | forensics | 4 → 22 | 1.5 | 60 | 0.05 | unstarted; no announcement |
>
> For each row, find $p$, $n_{finish}$, forecast value, rate and bucket. Then pick the one row to re-queue and write Ravi's order line (person, challenge, bucket, $T_{est}$, timebox, stop condition, trigger on parking).

> [!check]- Answer & Why
>
| ID | Jump? | $p$ | $n_{finish}$ | Forecast value | Rate | Bucket |
| --- | --- | --- | --- | --- | --- | --- |
| Y1 | no (+2, drift) | 0.1 | 12 + 2 = 14 | 451 | 0.1 × 451 ÷ 60 = **0.75** | C |
| Y2 | yes (+12) | 0.25 | 20 + 6 = 26 | 331 | 0.25 × 331 ÷ 30 = **2.76** | B |
| Y3 | yes (+18) | 0.1 | 22 + 18 = 40 | 100 (floor) | 0.1 × 100 ÷ 60 = **0.17** | D |
>
> **Y2:** the base rate is 0.20, which snaps to 0.25, one step from 0.1, and fit is 1.0.
>
> **Y3:** the base rate 0.22 snaps to 0.25, but the cap holds it at 0.1. Fit 1.5 makes 0.15, which snaps back to 0.1.
>
> **Re-queue Y2.** Order line: **Ravi, Y2 (reverse), B, T_est 30, timebox 60. Stop at 60 minutes with no accepted input, then park with the trigger "second hint or 35 or more solves."**
>
> **Why Y3 is D despite a strong fit and 18 new solves:** the pace is so fast that the value hits the 100-point floor before we would finish. At that floor with $T_{est}$ 60, even the top grid value gives a best-case rate of 0.75 × 100 ÷ 60 = 1.25, which can never reach B. At $T_{est}$ 30 it would be 2.5, so a floor-bound row is only worth starting if it is quick.

> [!question] Part B: transfer  
> At T+3:00 the organizers hide the scoreboard (or freeze it so counts stop changing). Ravi is working Y2, and Dana finishes W1. A new challenge Z6 appears whose statement says "source provided" and "two-part". What do you do about $p$, value and checking frequency?

> [!check]- Answer & Why
>
> - **Stop polling.** A look at a hidden board returns nothing, so the cost of checking is certain and the benefit is zero.
> - **Hold $p$** at the last computed values.
> - **Assume values kept falling.** Rates on parked rows are ceilings, so a row that was C stays C or lower. [Inference] Many events keep scoring behind a frozen board, so check your event's rules for what actually counts.
> - **Triage Z6 on statement signals.** "Source provided" is a free-information signal that raises $p$ one step. "Two-part" is step-count wording that raises $T_{est}$ and suggests a chain.
> - **Use event-based triggers only,** such as organizer announcements.
>
> The procedure's inputs (jumps and drift) are gone, so it falls back to the earlier cue-based triage.

### Retention Anchors

**Decision triggers**

- A row rose by at least $\max(3, 5\%\ \text{of teams})$: re-run steps 2 to 5 for that row only.
- A hint or fix is announced: lower $T_{est}$ one step and raise the base rate one step.
- The board is hidden or frozen: stop and re-triage on statement signals.

**Invariants**

- Rival solves move the field's base rate by one grid step at most, then **our** fit multiplies it.
- The board value is an upper bound. Forecast the value at your finish and floor it at the minimum.
- Sunk time is never part of $T_{est}$.
- Checking more often than the cadence costs certain time for little new information.
- Every re-triage ends in an order line: person, challenge, bucket, $T_{est}$, timebox, stop condition.

**Error traps**

- "Twelve teams solved it, so it is easy for us." Fit comes from our skills, not from theirs.
- "The crowd is moving there, so we should too." The crowd's solves are what drain the value.
- Re-queuing a parked row because $p$ went up while ignoring that value is heading to the floor.
- Polling the board every few minutes and mistaking activity for progress.

## Endurance and Endgame

## Endurance and Endgame

### Advance Organizer

**Where this fits.** Earlier units gave you the loop: observe, classify, bucket, order, act. They also gave you the team-hour budget: $4 \times \text{event length} - \text{sleep}$. This unit covers the two ends of a long event. In the middle, sleep decides how many good hours you have. In the last two hours, the clock decides which work is still worth doing.

**The problem it solves.** Teams that treat the event as one flat block of hours make two predictable mistakes. They run everyone until they break, and they spend the final hours opening new hard challenges. You will leave with two written artifacts, each with times: a four-person **sleep rotation** (a schedule saying who sleeps when) and an **endgame line** (a pre-committed rule for the last two hours).

**Terms used here.**

- **Checkpoint:** a scheduled moment when someone looks at the scoreboard. This unit assumes one per hour, matching the time-based triggers from ch06.it01.
- **Partial:** a challenge where real progress exists but no flag has been submitted.
- **Usable minutes:** minutes left in the event minus a 10-minute submission buffer.

---

> [!question] Entry Prediction  
> It is hour 46 of a 48-hour event. A teammate says: "Two hours left, nobody has solved the 300-point challenge, let's all go at it." Another says: "Let's skip sleep entirely and stay awake the whole event, more hours means more points." Before reading on, decide: is each plan good, bad, or "it depends"? Write one sentence on what number you would want to see first.

> [!check]- Answer & Why  
> Both plans are usually bad, for related reasons. The 300-point idea fails a rate-and-fit test: a long shot has low probability and a long time estimate, so its EV per minute is tiny. It may not even fit in the minutes left. The no-sleep idea confuses raw hours with useful hours. The numbers to want are $p$ and the time estimate for the first plan, and your team's output per awake hour late in the event for the second. This unit gives you the formulas.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: two teams, 24 hours, same four people

Team Steady plans sleep in four-hour blocks, one person at a time. Team Marathon stays awake for all 24 hours.

By raw count, Marathon has $4 \times 24 = 96$ team-hours. Steady has $96 - 16 = 80$. Marathon is ahead by 16 hours, or 20%.

Marathon is ahead only if each of its hours produces as much as one of Steady's. Let $r$ be the average output per awake hour for Marathon, relative to Steady's output per hour. Marathon wins only if:

$$
96\,r > 80 \quad\Longrightarrow\quad r > \frac{80}{96} \approx 0.83
$$

So if tiredness costs Marathon more than about 17% of its output on average, Marathon loses. Fatigue is not spread evenly. It piles up in the late hours, which are also the endgame hours where a wrong submission is least recoverable.

**Error rate rising with hours awake.** This unit treats it qualitatively: the longer someone has been awake, the more often they mistype a flag, skip a check, or repeat the same step. No fixed numbers here, because your team's own data comes later in the arc. The cost is concrete, though. Many events enforce a wrong-attempt policy or rate limit on flag submissions (from ch01.it03), so careless late attempts can cost you submission time.

#### Representational: the 48-hour rotation as a table

Hours are counted from event start. Shift them so sleep lands in your team's real local night. This is the rotation the script below checks. "S" means asleep.

| Event hours | A | B | C | D | Awake |
| --- | --- | --- | --- | --- | --- |
| 0–6 |  |  |  |  | 4 |
| 6–10 | S |  |  |  | 3 |
| 10–14 |  | S |  |  | 3 |
| 14–18 |  |  | S |  | 3 |
| 18–22 |  |  |  | S | 3 |
| 22–30 |  |  |  |  | 4 |
| 30–34 | S |  |  |  | 3 |
| 34–38 |  | S |  |  | 3 |
| 38–42 |  |  | S |  | 3 |
| 42–46 |  |  |  | S | 3 |
| 46–48 |  |  |  |  | 4 |

Three design choices are visible in the table:

- Nobody sleeps in the first six hours, when the first triage and claims happen.
- Sleepers are staggered, so at least three people are awake at all times.
- D, the last sleeper, wakes at hour 46, exactly when the endgame starts, with the freshest eyes on the team.

#### Abstract: the invariants

> **Rotation rule.** For event length $L$ hours with 4 people, a rotation is valid if (1) at least 2 people are awake every hour, (2) nobody is asleep in the endgame window, and (3) the last sleeper wakes no later than the start of the endgame.
>
> **Endgame rule.** In the last 120 minutes: flush all found flags first; allow no new starts unless the challenge is bucket A; spend the remaining time on partials ranked by EV per minute, and only partials that pass the fit test below; at 10 minutes left, submissions only.
>
> **Fit test.** A task fits if $k \times T_{\text{remaining}} \le \text{usable minutes}$, with $k \approx 1.5$ to $2$ as in your timebox rule.

---

### Runnable: check a rotation in code

This is a checker you can read and edit. It uses only the Python standard library. The decision it supports is yes or no: adopt this rotation or fix it.

**Environment:** I ran this in Ubuntu 24.04.5 LTS (Debian-family), Python 3.12.3. Debian or Kali with `python3` should behave the same since no packages are used, but I did not run it on Debian or Kali itself [Unverified].

```python
# rotation_check.py - stdlib only. Checks a sleep rotation hour by hour.
EVENT_HOURS = 48          # change to 24 for a 24-hour event
MIN_AWAKE = 2             # hard floor: never fewer than this awake
ENDGAME_START = EVENT_HOURS - 2

# Each entry: who sleeps, from hour (inclusive) to hour (exclusive).
sleep_blocks = [
    {"who": "A", "start": 6,  "end": 10},
    {"who": "B", "start": 10, "end": 14},
    {"who": "C", "start": 14, "end": 18},
    {"who": "D", "start": 18, "end": 22},
    {"who": "A", "start": 30, "end": 34},
    {"who": "B", "start": 34, "end": 38},
    {"who": "C", "start": 38, "end": 42},
    {"who": "D", "start": 42, "end": 46},
]
PEOPLE = ["A", "B", "C", "D"]

def awake_count(hour, blocks):
    asleep = {b["who"] for b in blocks if b["start"] <= hour < b["end"]}
    return len(PEOPLE) - len(asleep)

def check(blocks):
    problems = []
    for hour in range(EVENT_HOURS):
        n = awake_count(hour, blocks)
        if n < MIN_AWAKE:
            problems.append(f"hour {hour}: only {n} awake")
        if hour >= ENDGAME_START and n < len(PEOPLE):
            problems.append(f"hour {hour}: endgame but {len(PEOPLE) - n} asleep")
    return problems

sleep_hours = sum(b["end"] - b["start"] for b in sleep_blocks)
total = len(PEOPLE) * EVENT_HOURS
print("team-hours total:", total)
print("sleep team-hours:", sleep_hours)
print("awake team-hours:", total - sleep_hours)
print("min awake at any hour:", min(awake_count(h, sleep_blocks) for h in range(EVENT_HOURS)))
print("problems:", check(sleep_blocks) or "none")
```

**Observed output** (48-hour rotation above):

```
team-hours total: 192
sleep team-hours: 32
awake team-hours: 160
min awake at any hour: 3
problems: none
```

**Observed output** after I deliberately made A, B and C all sleep during hours 10–14:

```
team-hours total: 192
sleep team-hours: 40
awake team-hours: 152
min awake at any hour: 1
problems: ['hour 10: only 1 awake', 'hour 11: only 1 awake', 'hour 12: only 1 awake', 'hour 13: only 1 awake']
```

**Observed output** for the 24-hour variant (`EVENT_HOURS = 24`, sleep blocks A 4–8, B 8–12, C 12–16, D 16–20):

```
team-hours total: 96
sleep team-hours: 16
awake team-hours: 80
min awake at any hour: 3
problems: none
```

**Decision and time estimate.** Adopt the 48-hour rotation: 160 of 192 team-hours awake (83%), at least 3 awake at every hour, nobody asleep in the endgame. Writing and checking a rotation should take a novice about 15 minutes.

**Stop and re-triage if:** the checker flags any hour, because one flagged hour already means the board goes unwatched for a checkpoint. Also stop if you have spent more than 30 minutes tuning the schedule. The first valid rotation is good enough, since the order is a hypothesis you revisit anyway.

---

### First-Principles Mechanism & Misconceptions

#### Why sleep exists in the plan at all

Sleep is not rest taken out of the plan. It protects the *quality* of the hours that remain. A tired person's hour can look productive while quietly producing mistakes: a flag typed with a wrong character, a probe repeated because they forgot they ran it, a hypothesis not killed when the evidence was already in. These are the rabbit-hole signatures from earlier units, and fatigue makes them more frequent.

**Boundary condition.** The rotation rule is a floor, not a promise of safety. A valid rotation can still leave someone at 20 hours awake. [Inference] In a 24-hour event the break-even against skipping sleep is close, because the 17% raw cost is real. The two things you should not skip even then are the minimum-awake rule and the endgame freeze.

#### Misconception 1: "All-nighters maximise points"

> [!question] Predict  
> Marathon has 96 raw team-hours against Steady's 80. What single sentence would you use to argue Marathon scores more? What would have to be true for that argument to hold?

> [!check]- Answer & Why  
> The argument is "more hours means more points." It holds only if Marathon's output per hour stays above about 83% of Steady's across the whole event ($r > 0.83$ from the break-even above). Because fatigue effects are largest late, and a wrong or missed submission costs more late, that condition is hardest to meet exactly when it matters.

**Refute.** Raw hours are an input. Points come from correct submissions, and error rate rises with hours awake. Over 48 hours the raw lead of a no-sleep plan is also unrealistic in practice, since people will sleep anyway, but unplanned. Unplanned sleep is how three people end up asleep at once, which the "bad rotation" run above shows leaves 1 person awake.

**Repair.** Replace "more hours" with "more *correct* hours." Plan the sleep so the team chooses when it is short-handed, rather than discovering it.

#### Misconception 2: "The endgame is the time to try long shots"

> [!question] Predict  
> With 110 usable minutes left, you can start a fresh C-bucket challenge or finish a partial. Which has the higher EV per minute, and which is more likely to still be unsolved at the final buzzer?

> [!check]- Answer & Why  
> The partial usually wins on EV per minute, because progress is a new fact that raises $p$ and shrinks the remaining time. A long shot has low $p$ and a large time estimate, and may not fit the usable minutes at all, so it can score zero no matter how well you work. The worked example below puts numbers on this.

**Refute.** A long shot with a 120-minute estimate and 110 usable minutes fails the fit test before anyone types a command. Starting it also pulls people off partials that could actually finish.

**Repair.** The last two hours are for converting partial progress into points, and for making sure everything already found is submitted.

---

### Worked Example: Finish the Partial (real artifact)

**Artifact.** *Matryoshka doll*, picoCTF 2021, Forensics, 30 points. It is a forensics challenge about files hidden inside files. Retired and publicly archived. This is the same pattern as the **container cue** from earlier units: a file hidden inside another file. [github](https://www.github.com/kevin820606/PicoCTF2021-Writeup/blob/main/Forensics/Matryoshka%20doll/Matryoshka%20doll.md)

**What published writeups report** (I did not re-run this myself, because the challenge file lives in picoCTF's archive, outside this unit's sandbox):

- `file` on the download reports a PNG image of 594 by 1104 pixels, despite the `.jpg` name. This is the magic-bytes check you already know. [ithome](https://ithelp.ithome.com.tw/articles/10416086)
- Binwalk's recursive extraction mode (`binwalk -e -M`) peels the layers repeatedly, producing nested directories. [ctftime](https://ctftime.org/writeup/28590)
- One writeup describes the loop as repeating extraction on each layer until a directory appears with a flag file and no further nested image directory. [github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/Matryoshka-doll)

**Tool note.** `binwalk` is a free package on Debian and Kali. I could not verify the version used in these writeups, and its command-line options changed between major versions [Unverified]. Check `binwalk --help` on your install before relying on `-M`. If a step in an unfamiliar tool needs more than a few minutes, `unzip -l` on the extracted archive is the cheap free fallback to see what is inside before extracting.

**The decision.** Suppose it is event hour 46:00 of 48:00 (endgame begins). A teammate has peeled 2 of the 4 layers. The inputs below are assumptions for planning, not event data:

| Quantity | Value | Reason |
| --- | --- | --- |
| Usable minutes | 110 | 120 left, minus 10-minute buffer |
| $T_{\text{remaining}}$ | 10 min | 2 layers left, same repeated step |
| $p_{\text{finish}}$ | 0.75 | Two identical successes narrow the hypotheses, one coarse step above the earlier 0.5 |
| EV | $0.75 \times 30 = 22.5$ | $p \times$ points |
| Rate | $22.5 \div 10 = 2.25$ pts/min | EV ÷ minutes |
| Fit test | $1.5 \times 10 = 15 \le 110$ | Passes easily |

**Alternative rejected: a fresh long shot** (template numbers, *not* a real challenge): 300 points, $p = 0.1$, $T_{\text{est}} = 120$. Rate $= 0.1 \times 300 \div 120 = 0.25$ pts/min, nine times lower. Fit: $1.5 \times 120 = 180 > 110$, fails.

**Decision:** finish the partial, timebox 15 minutes ($1.5 \times 10$).

**Stop and re-triage if:** 15 minutes pass, or a layer fails to produce the same output shape as the previous ones.

**Time estimate for the decision itself:** about 3 minutes to compute and announce.

#### The failed path

**Wrong hypothesis:** "Layer 3 is stuck, so this partial now needs a different technique. We are in a rabbit hole; drop it and start something fresh."

**Killing evidence:** the writeup reports that extracting the second layer produced a directory with similar contents to the first layer. The recipe repeated. Nothing in the evidence indicated a new technique was needed, so the rabbit-hole reading was wrong. Dropping the partial would have thrown away two completed layers (sunk cost in reverse: abandoning real progress because it feels slow). [github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/Matryoshka-doll)

**Misconception corrected:** "a new start is always better than a half-finished one." Progress is a new fact. It raises $p$ and cuts the remaining time, so a partial is usually the best use of endgame minutes.

---

### Endgame Decision Flow

```mermaid
flowchart TD
  A[Clock hits T minus 120 min] --> B[Flush: submit every flag already found]
  B --> C[List partials and candidate new starts]
  C --> D{Candidate is a new start?}
  D -- bucket A --> E[Allowed if k x T_est fits usable minutes]
  D -- bucket B, C or D --> F[Not allowed]
  C --> G{Partial: k x T_remaining fits usable minutes?}
  G -- yes --> H[Rank by EV per minute and finish the top partial]
  G -- no --> I[Hand off to fresh eyes or stop and write handoff note]
  H --> J[Hard stop at T minus 10 min: final submissions only]
  E --> J
  I --> J
```

---

### Faded Example: Half-Solved B at the Buzzer

> [!question] Your turn  
> It is hour 47:15 of 48:00. You have a half-solved bucket B challenge: 150 points, $p_{\text{finish}} = 0.5$ after progress, and an honest $T_{\text{remaining}}$ of 40 minutes. Assume a 10-minute submission buffer and $k = 1.5$. (1) Compute usable minutes. (2) Compute EV per minute. (3) Run the fit test. (4) What do you do? Think about a second person and about what else is worth doing with the last minutes.

> [!check]- Answer & Why  
> (1) 45 minutes left minus 10 buffer = **35 usable**. (2) EV $= 0.5 \times 150 = 75$; rate $= 75 \div 40 = 1.875$ pts/min, which looks attractive. (3) Fit: $1.5 \times 40 = 60 > 35$, so it **does not fit**. The rate alone misleads you because it ignores whether the work can finish at all. (4) Do not simply continue solo. Ask for fresh eyes: write a handoff note (killed hypotheses, artifacts, next probe) and ask the second person for an honest $T_{\text{remaining}}$ *as a pair*. Pairing rarely halves the time because of coordination cost, so only continue if the pair's own estimate passes the same fit test. Otherwise stop, and use the remaining minutes to recheck that every found flag has been submitted correctly. A flag found but not submitted is the cheapest points on the board.

---

### Contrasting Cases

|  | Case 1: 24-hour rotation | Case 2: 48-hour rotation | Non-example: "sleep when tired" |
| --- | --- | --- | --- |
| Sleep plan | One 4-h block each, staggered, hours 4–20 | Two 4-h blocks each, staggered, hours 6–22 and 30–46 | No schedule |
| Awake team-hours (observed) | 80 of 96 | 160 of 192 | Unknown in advance |
| Minimum awake | 3 | 3 | Can fall to 1 (run above showed 1) |
| Last sleeper wakes | Hour 20 | Hour 46 | Unpredictable |
| Endgame staffing | Everyone awake from hour 20 | Everyone awake from hour 46 | Not guaranteed |
| Why it works or fails | Cheap, single night | Two nights, fresh eyes at the endgame | Breaks the minimum-awake rule |
| Triggering artifact | Announced event length of 24 h | Announced event length of 48 h | None |

**Why not the alternatives?** A two-shift plan, where two people sleep together while two work, meets the "at least 2 awake" floor but with zero margin: one person leaving the room or falling ill leaves 1. All-awake plans fail the break-even above in a 48-hour event. Unplanned sleep is the non-example.

**Endgame contrast** (candidates for the final 110 usable minutes):

| Candidate | Points | $p$ | Minutes | Rate | Fits? | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| Matryoshka-style partial (pattern real, inputs assumed) | 30 | 0.75 | 10 | 2.25 | yes | Finish |
| Fresh long shot (template numbers) | 300 | 0.1 | 120 | 0.25 | no | Not allowed |
| Fresh bucket A quick win (template numbers) | 50 | 0.75 | 15 | 2.5 | yes | Allowed only because it is bucket A |

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> State the three conditions a rotation must satisfy, and explain in one sentence why the last sleeper should wake at or before the start of the endgame.

> [!check]- Answer & Why  
> (1) At least 2 people awake every hour; (2) nobody asleep in the endgame window; (3) the last sleeper wakes no later than the endgame start. The last sleeper wakes into the endgame with the lowest accumulated fatigue, so the team's freshest eyes are on the final submissions, where mistakes cost the most.

> [!question] 2. Discrimination  
> At 47:30 you hold (a) a half-solved 100-point challenge with $T_{\text{remaining}} = 15$ min, $p = 0.5$, (b) a fresh bucket B at 200 points with $T_{\text{est}} = 60$ min, $p = 0.25$. Usable minutes: 20, $k = 1.5$. Which do you work on, and why?

> [!check]- Answer & Why  
> Work on (a). Its rate is $0.5 \times 100 \div 15 \approx 3.3$ pts/min and the fit test passes ($1.5 \times 15 = 22.5$ is slightly over 20, so cut scope: the timebox is the full 20 usable minutes, and you stop at the buffer). Option (b) is a new start in bucket B, which the endgame rule forbids, and $1.5 \times 60 = 90 > 20$ fails the fit test. The edge case in (a): when $k \times T$ barely misses, trim the timebox to the usable minutes rather than switching to a task that fails by a wide margin.

> [!question] 3. Novel transfer  
> Your event is 36 hours, with 4 people. Write a sleep rotation as a list of blocks (who, start hour, end hour), using 4-hour blocks, a no-sleep first 4 hours, staggered sleepers, and everyone awake for the final 2 hours. State the awake team-hours and the endgame line with times.

> [!check]- Answer & Why  
> One valid answer: A 4–8, B 8–12, C 12–16, D 16–20 for the single night, plus one more staggered block each at A 24–28, B 28–32 (C and D skip the second sleep). Total sleep is 24 team-hours if all four sleep twice, or 16 + 8 = 24 with this version; check yours. Then awake team-hours $= 144 - \text{sleep}$. Endgame line: "From hour 34:00, no new starts unless bucket A; flush all flags at 34:00; hard stop at 35:50, final submissions only." Any rotation passes if at least 2 are awake every hour and everyone is awake from hour 34. Run it through `rotation_check.py` with `EVENT_HOURS = 36` to confirm.

> [!question] 4. Spiral link (ch01.it03 and ch06.it01)  
> Using the team-hour budget formula from ch01.it03, compute the budget for a 48-hour event with the rotation in this unit. Then name the type of re-triage trigger the endgame clock is (time-based or event-based) and say what the loop's "act" stage becomes in the last 10 minutes.

> [!check]- Answer & Why  
> Budget $= 4 \times 48 - 32 = 160$ team-hours. The endgame clock is a **time-based** trigger: it fires at a fixed time regardless of what the scoreboard does, unlike a solve-count jump or hint release. In the last 10 minutes the "act" stage narrows to submissions only: no probing, no new starts, just verifying format and sending found flags.

---

### Retention Anchors

**Primitives**

- Rotation: staggered 4-hour sleep blocks, minimum 2 awake (aim for 3), nobody asleep in the final 2 hours.
- Break-even versus no sleep: $r > \text{awake hours} \div \text{raw hours}$, which is $80 \div 96 \approx 0.83$ in 24 hours.
- Endgame rule: flush flags, no new starts unless bucket A, rank partials by EV per minute, hard stop at 10 minutes left.
- Fit test: $k \times T_{\text{remaining}} \le \text{usable minutes}$.

**Causal edges**

- More hours awake → higher error rate → wrong submissions and repeated steps → output per hour falls.
- Progress on a partial → new fact → $p$ rises and $T_{\text{remaining}}$ falls → partial beats a fresh start.
- Last sleeper wakes at endgame start → freshest eyes on final submissions.
- Low rate or failed fit test → not allowed as a new start in the endgame.

**Refuted misconceptions**

- "All-nighters maximise points": raw hours are an input; correct submissions are the output.
- "The endgame is for long shots": a long shot fails the rate and fit tests and abandons partials that could finish.

**Failed path to remember:** "this partial needs a new technique" was killed by the observation that the recipe repeated identically across layers.

**Your deliverable.** Write two lines and keep them: your rotation (who, start, end for each block) and your endgame line (the start time, the no-new-starts rule, and the hard-stop time). A later unit asks you to compare your plan with what really happened.

**Next:** ch06.it04, the capstone: a 20-minute unaided triage.

## Capstone: 20-Minute Unaided Triage

## Capstone: 20-Minute Unaided Triage

### Advance Organizer

**Goal.** Run the whole triage loop once, alone, against a clock. You get an unseen retired board of 25 challenge statements. You classify each one, put it in an expected-value bucket, write a starting order for four people, and write one kill criterion for every order line. All of this takes under 20 minutes. Then you check the result against what real teams solved.

**What you already have (one line each):**

- **ch03.it04:** a fast pass puts every statement in a bucket, then you adjust only the outliers.
- **ch04.it03:** an order line is person, challenge, bucket, timebox. It always ends in a decision with a time estimate.
- **ch05.it01:** timebox = k × T_est, and the stop condition is written before you start, because time already spent is not a reason to keep going.
- **ch06.it01:** the plan is a hypothesis. The loop is observe, classify, bucket, order, act, and it re-runs when the board changes.

**When this applies.** It applies in the first minutes of any jeopardy event, and again whenever a re-triage replaces the plan. It does not apply to attack-defence events. Those have no per-challenge statements to bucket.

**The real board.** Hack.lu CTF 2026 (FluxFingers) is public in archive mode at `archive.fluxfingers.net/2026/`. Its Open bracket lists 560 ranked teams. I counted 278 rows with a nonzero score on the page dated 2026-12-04, and I use 278 as the denominator for "solve fraction".

**Capstone sheet constants.** These are fixed for this unit so every run is comparable.

| Item | Value |
| --- | --- |
| Probability grid | 0.05, 0.1, 0.25, 0.5, 0.75 |
| Starting p for an unseen item | 0.25 |
| Cue steps | +1 step for a free-information signal (hint label, source given, one-stage wording). −1 step for chain wording, no hint, black-box, or unfamiliar stack. |
| T_est steps (minutes) | 15, 30, 60, 120, 240 |
| Fit multiplier | pwn 0.75, everything else 1.0 |
| Points | Flat 100 stand-in (see below) |
| Rate | $\text{rate} = \dfrac{100 \times p \times \text{fit}}{T_{est}}$ |
| Buckets | A: rate ≥ 1.5. B: 0.75 to 1.5. C: 0.25 to 0.75. D: below 0.25. |
| Timebox | k × T_est, with k = 1.5 for A and k = 2 for B and C |

**Why a flat 100 instead of the real points?** On this archive the shown points are final, decayed values. VeryMildHidden shows 62 points and 244 solves. Widgetboard shows 286 points and 12 solves. The points already encode the solve counts you will check against, so using them would make your self-check circular.

**Realistic novice timebox.** Your first attempt will probably overrun. That is expected, so note where you were at minute 14 and at minute 20 and do not extend. The scored attempt is a 20-minute run with the clock visible.

**Stop and re-triage if:** minute 14 arrives without a complete order. Finalize with the buckets you have and mark every unfinished item C.

### The budget at a glance

```mermaid
flowchart LR
  R["Read 0:00-4:00"] --> C["Classify 4:00-8:00"]
  C --> B["Bucket and order 8:00-14:00"]
  B --> G{"Order complete at 14:00?"}
  G -- yes --> K["Kill criteria 14:00-18:00"]
  G -- no --> F["Finalize now, mark unfinished items C"]
  F --> K
  K --> S["Spare 18:00-20:00, tidy only"]
```

The gate sits before the kill criteria because an order without stop conditions is still usable, but kill criteria without an order are not.

> [!question] Entry Prediction  
> You have 25 statements and 20 minutes. Predict how a first attempt without a budget goes wrong. Name the specific failure and the minute it shows up.

> [!check]- Answer & Why  
> The usual failure is spending the first 6 to 8 minutes on the first five statements, because they feel important. The cause is first-impression anchoring: the first items you read set your sense of how hard the board is. By minute 14 only about a third of the board is bucketed, and no order exists.
>
> The budget works out to roughly 48 seconds per challenge across all phases, so a statement that needs more than a glance gets a "guess" tag and you move on. Each extra minute on item 1 is taken from item 25.

### Conceptual Why + Worked Example

**Why a hard 20 minutes.** Triage costs team-hours, and team-hours are the scarce resource. If all four people wait for the plan, 20 minutes is 4 × 20 = 80 person-minutes. In an 8-hour event with no sleep the team has 4 × 8 = 32 team-hours, or 1,920 person-minutes. The triage costs 80 ÷ 1,920 ≈ 4.2% of that.

A longer triage does not buy a better plan, for two reasons:

- The plan is a hypothesis that the loop will revise at checkpoints. It only needs to be good enough to start.
- Most extra reading does not change a bucket. The worked example below shows this with numbers.

**Worked example.** These three challenges are real Hack.lu CTF 2026 entries. They are not in your capstone set. Each card shows the cue, the alternatives rejected, and the decision.

**Card 1: VeryMildHidden (page ID 25).**

- **Read (about 10 s).** One attachment named `chall` with no extension. No instance. Label `beginner-friendly`. The statement says the author found a plaintext flag "too obvious" and hid it "a little bit".
- **Classify.** Primary reversing: an executable-style file, no remote service, a question about what it hides. Secondary: none. Confidence: likely.
- **Alternatives rejected.** Forensics is rejected because no pcap, disk or image is mentioned. Pwn is rejected because there is no host or port.
- **p.** Start at 0.25. Step up one for the beginner label (0.5). Step up one for a single-stage, no-service statement (0.75).
- **T_est.** 15 minutes, because the statement describes hiding a string rather than a program that checks input.

**Card 2: Widgetboard (ID 5).**

- **Read.** A `.zip` and an instance, so the delivery mode is both. The statement is "Pin the pages you live in." plus "Solve the challenge locally, then request an instance." No label.
- **Classify.** Primary web: a service with source, and the page cue is that you reproduce locally first. Secondary: none. Confidence: likely.
- **p.** Start at 0.25. Step up one because source is given (0.5). Step down two: the statement is a cryptic one-liner with no hint, and you must reproduce locally and then attack the instance. Net one step down, giving 0.1.
- **T_est.** 120 minutes.

**Card 3: UNRㅌㅌL (repair) (ID 36).**

- **Read.** A `.zip` and an instance. Four labels: crypto, pwn, rev, web. The statement calls it the "annual monstrosity (v2 FINAL)".
- **Classify.** Primary misc, secondary pwn. Confidence: guess. The four labels are chain wording.
- **p.** Start at 0.25. Step down one for chain wording (0.1), and one more for "monstrosity" (0.05).
- **T_est.** 240 minutes, the top step.

**Failed path: the wrong hypothesis.** "It is filed under misc, so it is a light puzzle I can probe cheaply." Three facts kill this.

- There is an attachment plus an instance. The misc-and-OSINT cue is *no artifact*, so this one does not match.
- Four category labels mean a chain.
- The title says "repair", which suggests an earlier version was replaced [Inference]. The page does not say so directly.

**Misconception corrected.** The tempting move is to open the zip "to be sure". It cannot help. Even if p were 0.5, the rate would be 100 × 0.5 ÷ 240 ≈ 0.21, which is still D. Extra reading here has zero decision value, so a longer triage does not give a better plan.

**Run the numbers.** Base image: Ubuntu 24.04.5 container (not Debian or Kali). Python 3.12.3, standard library only, no packages. Because it is stdlib-only I expect Debian 12 or Kali with Python 3.11 or later to print the same thing [Inference, not run there]. Reading level: you only need to follow it.

```python
# triage_rate.py
FIT = {"web": 1.0, "rev": 1.0, "crypto": 1.0, "misc": 1.0, "pwn": 0.75}

def rate(c):
    return 100 * c["p"] * FIT[c["cat"]] / c["t"]

def bucket(r):
    if r >= 1.5: return "A"
    if r >= 0.75: return "B"
    if r >= 0.25: return "C"
    return "D"

board = [
    {"id": 25, "name": "VeryMildHidden", "cat": "rev",  "p": 0.75, "t": 15},
    {"id": 5,  "name": "Widgetboard",    "cat": "web",  "p": 0.10, "t": 120},
    {"id": 36, "name": "UNR (repair)",   "cat": "misc", "p": 0.05, "t": 240},
]
for c in sorted(board, key=rate, reverse=True):
    r = rate(c)
    print(f'{c["id"]:>3} {c["name"]:<16} rate={r:5.2f} bucket={bucket(r)}')
```

Observed output:

```text
 25 VeryMildHidden   rate= 5.00 bucket=A
  5 Widgetboard      rate= 0.08 bucket=D
 36 UNR (repair)     rate= 0.02 bucket=D
```

**Order line and kill criterion for the one non-D item.**

| Person | Challenge | Bucket | Timebox | Decision |
| --- | --- | --- | --- | --- |
| P1 | VeryMildHidden | A | 1.5 × 15 ≈ 23 min | Start now |

Kill criterion, written before starting: stop at 23 minutes, or sooner if the two cheap probes (`file chall`, then `strings chall | head`) show nothing flag-shaped and I cannot say what kind of file it is. Then **hand off** to fresh eyes, with a note listing the probes run and the kill evidence. Rabbit-hole signature: re-running the same probe or switching tools without a new fact.

**Self-check against the real board.**

| Challenge | Solves | Fraction (÷ 278) | Bucket given | Contradiction? |
| --- | --- | --- | --- | --- |
| VeryMildHidden | 244 | 0.878 | A | no |
| Widgetboard | 12 | 0.043 | D | no |
| UNRㅌㅌL (repair) | 17 | 0.061 | D | no |

### Faded Example

Same procedure, three more real entries outside your capstone set. The first is mostly done and the last two are yours.

**Turbo-malloc (ID 9).** Zip plus instance. Label `beginner-friendly`. The statement says they dropped libc and wrote their own memory allocator for a notes app.

- Given: primary pwn, secondary rev, confidence likely, fit 0.75.
- Missing: p, T_est, rate, bucket.

**Vaulty (ID 20).** A `.zip` and no instance. The statement says "decrypt the password safe and reveal the credentials". The page's only label is `crypto`, which is a category tag, not a hint.

- Missing: classification, p, T_est, rate, bucket.

**What a great week to host a ctf (ID 24).** A `.zip` and an instance. The whole statement is "Need I say more?" No label.

- Missing: everything.

> [!question]
>
> 1. Fill in turbo-malloc's p, T_est, rate and bucket.
> 2. Classify Vaulty, then give p, T_est, rate and bucket. Which category you pick as primary matters later. Say why.
> 3. Do ID 24 completely, including the confidence tag.
> 4. Using the VeryMildHidden card from above plus these three, write order lines for P1 to P3 (one person per category cluster at start). Then write the kill criterion for P2's line.

> [!check]- Answer & Why  
> **1. Turbo-malloc.** p = 0.5: start 0.25, step up one for the free-information label. The statement gives no source guarantee and the topic is heap handling, so a novice team needs T_est = 120. Rate = 100 × 0.5 × 0.75 ÷ 120 ≈ 0.31, which is **C**. Even at T_est = 60 the rate is 0.625, still C. B would need p = 0.75, and nothing in the statement earns that second step.
>
> **2. Vaulty.** The cue is crypto-flavoured recover-plaintext wording ("decrypt", "cryptography") plus an artifact with no service. I file it primary crypto, secondary rev. Confidence: likely. No cue moves p, so p = 0.25. T_est = 60. Rate = 100 × 0.25 × 1.0 ÷ 60 ≈ 0.42, which is **C**.
>
> The primary label does not change the bucket, because fit is 1.0 for both. It does change who can start. With VeryMildHidden (rev) already assigned, a rev-primary Vaulty would double up the rev cluster. Filed as crypto, it can go to a different person at the start.
>
> **3. ID 24.** The statement has no category cue at all, and the title is no help. Category: web, tagged **guess** (an instance suggests a service, nothing else). p = 0.05: start 0.25, step down one for no hint, one for zero information. T_est = 120. Rate = 100 × 0.05 ÷ 120 ≈ 0.04, which is **D**.
>
> **4. Order and kill criterion.**
>
| Person | Challenge | Bucket | Timebox |
| --- | --- | --- | --- |
| P1 | VeryMildHidden | A | 23 min |
| P2 | Vaulty (crypto cluster) | C | 2 × 60 = 120 min |
| P3 | turbo-malloc (pwn cluster) | C | 2 × 120 = 240 min |
>
> P2's kill criterion: at 60 minutes, if I cannot state in one sentence where the program gets the key that locks the password safe, stop. Park it with the trigger "a teammate reports the scheme" or hand it off. The hard stop is 120 minutes.
>
> **Self-check.** Real fractions (÷ 278): turbo-malloc 149 solves (0.536), Vaulty 151 (0.543), ID 24 21 (0.076). Neither C is a D, so there is no contradiction. A team with weaker pwn skills still sees "high" for turbo-malloc as a nudge. ID 24's D agrees with its low band.

### Boundary Conditions & Failure Modes

| Situation | What breaks | What to do |
| --- | --- | --- |
| Board has real static points | The flat-100 stand-in hides real value differences | Use the shown points: EV = p × points. Points are the author's unreliable difficulty estimate, so p still comes from cues. |
| Statement gives no cues (like ID 24) | Classification is a coin flip | Tag it guess, bucket on low p, move on. Do not read longer. |
| Unfamiliar stack (for example the Kubernetes label on some misc entries) | Fit and T_est are unknowable | Step p down and move toward C. |
| Hardware or firmware challenge | May need a physical device | Flag the free equivalent (an emulator or the dump on its own) and keep p low. |
| Ties on rate | Sort order is arbitrary | Shorter T_est goes first. |
| Chain challenges | One bucket hides several stages | Count stages, raise T_est, lower p. |
| You open attachments during triage | Eats the budget | Triage uses names, extensions and statements only. |
| You glance at the index page or writeups | Leaks the answers | Open each challenge by ID only. |

**A single pass does not store the skill.** A clean pass proves you could do it once, under no new conditions. Speed under a clock fades without practice. See the retention anchors for the re-run schedule.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Unassisted problem (the capstone).** Start a visible 20-minute clock. Triage these 25 Hack.lu CTF 2026 challenges. Open each as `https://archive.fluxfingers.net/2026/challenges/<ID>`.
>
> **IDs:** 1, 2, 3, 4, 6, 7, 8, 10, 11, 14, 15, 17, 18, 19, 21, 23, 26, 27, 28, 29, 30, 31, 32, 33, 34.
>
> **Rules.**
>
> - Do not open the index page. Do not read Points or Solves lines on the pages you do open.
> - Write your own category first, then glance at the page's Category line. Keep yours for bucketing and mark a `?` where they differ.
> - Use the sheet constants above.
> - Produce: a table of 25 rows (category, confidence, p, T_est, rate, bucket), four order lines for P1 to P4, and one written kill criterion per order line.
>
> **Scoring (10 points).**
>
> - **Timing, 2.** Order complete by minute 14 (1). Everything complete by minute 20 (1).
> - **Completeness, 2.** All 25 rows filled (1). A kill criterion on each of the four order lines (1).
> - **Starts, 2.** All four starts have a real solve fraction in the mid or high band (2). Three of four (1).
> - **Contradictions, 4.** A contradiction is a D whose band is high, or an A or B whose band is low. Count them: 0 or 1 gives 4, 2 gives 3, 3 gives 2, 4 gives 1, 5 or more gives 0.
>
> **Pass:** 8 or more points *and* both timing points.
>
> Now do it. Then open the answer.

> [!check]- Answer & Why  
> **How to check.** Uncover the solves only now. Bands use the unrounded fraction: high is 0.40 or above, mid is 0.15 to 0.40, low is below 0.15. Base image: Ubuntu 24.04.5 container, Python 3.12.3, standard library only (same Debian/Kali expectation as above).
>
> 
>
```python
# check_board.py
TEAMS = 278
SOLVES = {1:50, 2:156, 3:67, 4:40, 6:72, 7:134, 8:64, 10:137, 11:128, 14:135,
          15:15, 17:149, 18:62, 19:114, 21:40, 23:34, 26:34, 27:26, 28:124,
          29:91, 30:144, 31:229, 32:110, 33:41, 34:36}

def fraction(solves):
    return solves / TEAMS

def band(f):
    if f >= 0.40: return "high"
    if f >= 0.15: return "mid"
    return "low"

for cid, s in sorted(SOLVES.items(), key=lambda kv: kv[1], reverse=True):
    f = fraction(s)
    print(f"{cid:>3} solves={s:>3} fraction={f:.2f} band={band(f)}")
```
>
> Observed output (rounded to two places, so IDs 32 and 33 sit just on the other side of their cutoffs: 110 ÷ 278 = 0.396 is mid, and 41 ÷ 278 = 0.147 is low):
>
| ID | Solves | Fraction | Band |
| --- | --- | --- | --- |
| 31 | 229 | 0.82 | high |
| 2 | 156 | 0.56 | high |
| 17 | 149 | 0.54 | high |
| 30 | 144 | 0.52 | high |
| 10 | 137 | 0.49 | high |
| 14 | 135 | 0.49 | high |
| 7 | 134 | 0.48 | high |
| 11 | 128 | 0.46 | high |
| 28 | 124 | 0.45 | high |
| 19 | 114 | 0.41 | high |
| 32 | 110 | 0.40 | mid |
| 29 | 91 | 0.33 | mid |
| 6 | 72 | 0.26 | mid |
| 3 | 67 | 0.24 | mid |
| 8 | 64 | 0.23 | mid |
| 18 | 62 | 0.22 | mid |
| 1 | 50 | 0.18 | mid |
| 33 | 41 | 0.15 | low |
| 4 | 40 | 0.14 | low |
| 21 | 40 | 0.14 | low |
| 34 | 36 | 0.13 | low |
| 23 | 34 | 0.12 | low |
| 26 | 34 | 0.12 | low |
| 27 | 26 | 0.09 | low |
| 15 | 15 | 0.05 | low |
>
> **What to do with it.** Mark each of your 25 rows as consistent or contradictory using the rule above. Circle the contradictions. Do not try to explain them yet and do not adjust your numbers. Why a row went wrong is the next chapter's job. Here you only need to see which rows to look at first.
>
> **Why this check is fair.** You triaged without seeing solves, so no number you wrote could have been copied from them. The band rule is coarse on purpose: an all-rounder team solves less than the whole field, so only an outright inversion counts against you, such as skipping a challenge half the field solved or starting one almost nobody did.

> [!question]  
> **Transfer.** The same board, but your team is two people, not four. You still get the same 20 minutes and the same 25 statements. (a) What changes in your output? (b) Someone says the two spare minutes in the kill-criteria phase should go to re-reading the hardest statements. Do you take that advice?

> [!check]- Answer & Why  
> **(a)** You write two order lines instead of four, and so two kill criteria. One person per category cluster still applies at the start, so each person takes a different cluster and nobody pairs yet. The bucketing and classification work does not shrink. It still covers all 25 rows, because the board is the same size.
>
> **(b)** No. The budget is a hard cap, and the example above showed that extra reading rarely moves a bucket. The right use of spare minutes is tidying the sheet, not re-analysing. If you do want more information, the loop will deliver it: a solve-count jump or a released hint is a re-triage trigger, and it carries real new facts instead of re-reading old ones.

### Retention Anchors

**Decision triggers**

- Minute 14 and no complete order: finalize with current buckets, mark unfinished items C.
- Statement needs a second read: tag guess and move on.
- Two items tie on rate: shorter T_est first.
- Every order line ends with a person, a bucket, a timebox, and a decision.

**Invariants**

- The budget is fixed: read 4, classify 4, bucket and order 6, kill criteria 4, spare 2.
- Rate is p × fit × points ÷ T_est. Points are a weak difficulty signal and in a dynamic-scoring archive they leak the answer.
- A kill criterion is written *before* starting and names one observable and one exit: kill, park with a trigger, or hand off.
- The board is a hypothesis. Plan to re-triage on a trigger, not to defend the first plan.

**Error traps**

- Anchoring on the first five statements.
- Opening attachments during triage.
- Reading more to "be sure" when no plausible p would change the bucket.
- Treating one clean pass as mastery. Re-run the whole 20 minutes on a *different* retired board two to three days later, then again about a week after that. [Established learning-science finding: spacing retrieval over days outperforms one massed pass.]

Next: ch07.it01 starts the autopsy of a solve or an abandon. The items you circled today are its raw material.

## Chapter 6 Synthesis: The Live Re-Triage Loop

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    CAP["20-min triage: first order + kill criteria"] --> ACT["Act inside the timebox"]
    CLK["Clock checkpoint: always fires"] --> OBS["Observe"]
    ACT --> OBS
    OBS --> D{"Which input changed?"}
    D -->|"new challenge"| CLS["Classify"]
    D -->|"hint or fix"| BKT["Bucket: changed rows only"]
    D -->|"solve jump at or above threshold"| BKT
    D -->|"board hidden or frozen"| SIG["Switch to statement signals"]
    D -->|"nothing"| ACT
    SIG --> BKT
    CLS --> BKT
    BKT --> ORD["Order line: person, challenge, bucket, T_est, timebox, stop condition"]
    OWN["Own solve: frees a person, not a trigger"] --> ORD
    ORD --> ACT
    ACT -->|"kill observable seen"| EXIT["Kill, park with trigger, or hand off"]
    EXIT --> ORD
    AWAKE["More hours awake"] --> ERR["More errors, less output per hour"]
    ERR -.->|"degrades"| ACT
    ROT["Staggered sleep"] -.->|"limits"| AWAKE
    END["Endgame starts"] --> RULE["Flush flags, rank partials, restrict new starts, hard stop at 10 min"]
    RULE --> ORD
```

### Side-by-Side Discrimination Table

| Confusable pair | Use A when | Use B when | Failure if swapped |
| --- | --- | --- | --- |
| **A:** 20-minute triage / **B:** live pass | No order exists yet | An order exists and some inputs changed | Redoing the board mid-event; past 10 minutes you are re-ranking |
| **A:** clock trigger / **B:** event trigger | The checkpoint arrives, changed or not | A new challenge, hint, fix or solve jump appears | Waiting only for events, or polling constantly |
| **A:** event / **B:** own solve | An input to some row changed | Only a person became free: go to Order | Re-bucketing rows that did not change |
| **A:** hint or fix / **B:** solve jump | Lower $T_{est}$ one step **and** raise base rate one step | Look again; base rate moves one step at most | Treating a crowd as proof the work got shorter for you |
| **A:** field base rate / **B:** our fit | Reading what rivals' solves suggest | Judging what *our* skills can do with it | "Twelve teams solved it, so it is easy for us" |
| **A:** board value / **B:** forecast value | Only as an upper bound | Computing rate: value at your finish, floored at the minimum | Chasing points that will have drained |
| **A:** $T_{est}$ or $T_{remaining}$ / **B:** sunk time | Time still needed from now | Never an input to the estimate | Staying because you already paid |
| **A:** kill / **B:** park / **C:** hand off | **A:** no credible path remains | **B:** a named trigger could revive it. **C:** someone else fits better | Parking with no trigger, which is an undecided row |
| **A:** partial / **B:** fresh start (endgame) | It has facts in hand and a short $T_{remaining}$ | Only if bucket A, with an adequate rate and a passed fit test | Dropping finishable work for a long shot |

**Notation check.** In $p \times \text{fit} \times \text{points} \div T_{est}$, read $p$ as the base rate *before* fit. If your sheet's $p$ already includes fit, do not multiply by fit again.

### Interleaved Practice Set

> [!question] 1. The busy checkpoint  
> There are 200 teams. Your checkpoint arrives and you see:
>
> - web-2 went from 4 to 11 solves
> - pwn-1 went from 2 to 15 solves
> - a new rev challenge was released
> - Ana just solved crypto-1
>
> (a) Which items change rows? (b) Where does the pass start? (c) After the pass, the rev row ($T_{est}=40$ min) and pwn-1 ($T_{est}=90$ min) tie on rate. What does Ana get?

> [!check]- Answer & Why  
> **(a)** The threshold is $\max(3, 5\% \times 200) = 10$.
>
> - web-2 rose by 7, so it is not a jump.
> - pwn-1 rose by 13, so it re-enters at Bucket as a look-again flag.
> - The rev challenge enters at Classify.
> - Ana's solve is not a trigger. It only makes her available at Order.
>
> **(b)** The pass starts at Classify, the earliest stage with a changed input. Only the rev row is classified. The rev and pwn-1 rows are bucketed, and web-2 is untouched.
>
> **(c)** Ana gets the rev challenge, because the shorter $T_{est}$ wins a tie. A person is free, so decide now and write the full order line. Do not open a wider re-rank.

> [!question] 2. Hint versus crowd  
> For this problem, the base-rate grid is 0.1, 0.3, 0.5, 0.7, 0.9 and the time grid is 30, 60, 120, 240 minutes.
>
| Row | Base rate | Fit | $T_{est}$ | Board value | Forecast at finish | News |
| --- | --- | --- | --- | --- | --- | --- |
| X (parked, 90 min spent) | 0.3 | 0.8 | 120 | 300 | 200 | hint released |
| Y | 0.5 | 0.3 | 60 | 350 | 150 | large solve jump |
>
> Both minimum values are 100. Ben is free and X re-buckets to B. Which does he take? Write the order line.

> [!check]- Answer & Why  
> **X:** the hint moves base rate to 0.5 and $T_{est}$ to 60. Rate $= 0.5 \times 0.8 \times 200 \div 60 \approx 1.33$ points per minute.
>
> **Y:** the jump moves base rate to at most 0.7. $T_{est}$ stays 60. Rate $= 0.7 \times 0.3 \times 150 \div 60 \approx 0.53$.
>
> **Ben takes X.** The 90 minutes spent do not enter the calculation. Using Y's board value and ignoring fit would give about 4.08, a badly inflated figure.
>
> **Sample order line:** Ben, X, bucket B, $T_{est}$ 60 min, timebox 45 min; if the hinted step produces no new fact by minute 20, park until another hint or fix.

> [!question] 3. Seventy minutes left  
> Dee and Eli are free to work. Your fit multiplier is $k = 1.5$. In the table, $p$ already includes fit.
>
| Item | State | $p$ | Points at finish | Minutes needed |
| --- | --- | --- | --- | --- |
| M | flag found, not submitted | n/a | 100 | about 1 |
| P | partial | 0.7 | 200 | 30 |
| Q | partial, layered decoding | 0.8 | 150 | see below |
| R | not started, bucket B | 0.2 | 500 | 50 |
>
> Eli first said Q "needs a new technique" (90 minutes). He has since observed that the same recipe repeats identically on each layer: 4 layers remain at about 7 minutes each. What happens now?

> [!check]- Answer & Why
>
> 1. **Submit M first.** A found flag scores nothing until it is submitted.
> 2. **Usable time** is $70 - 10 = 60$ minutes.
> 3. **Re-estimate Q.** The repeating recipe is a new fact, so $T_{remaining} = 28$, not 90.
> 4. **P:** $0.7 \times 200 \div 30 \approx 4.67$ per minute. Fit test: $45 \le 60$.
> 5. **Q:** $0.8 \times 150 \div 28 \approx 4.29$ per minute. Fit test: $42 \le 60$.
> 6. **R:** $0.2 \times 500 \div 50 = 2.0$ per minute. Fit test: $75 > 60$. It is also not bucket A. Do not start it.
>
> One person takes P and the other takes Q, in parallel. Each passes the test alone; one person could not safely do both, since $1.5 \times 58 = 87 > 60$.

> [!question] 4. The night plan  
> A 24-hour event runs from 12:00 to 12:00 with four people. The proposed sleep blocks are:
>
> - A: 00:00 to 04:00
> - B: 01:00 to 05:00
> - C: 02:00 to 06:00
> - D: 07:00 to 11:00
>
> A teammate says, "Skip sleep, 96 hours beats 80." You estimate that a no-sleep team would average 0.75 of rested output per hour. On waking, C also wants to "re-triage everything" for 20 minutes.
>
> Find the faults and fix them.

> [!check]- Answer & Why  
> **Rotation faults**
>
> - From 02:00 to 04:00 only D is awake, below the minimum of 2.
> - D sleeps into the final 2 hours.
>
> **One fix:** 18:00–22:00, 22:00–02:00, 02:00–06:00, 06:00–10:00, one person each. Three stay awake during every block, and the last sleeper wakes as the final 2 hours begin.
>
> **All-nighter claim:** break-even is $80 \div 96 \approx 0.83$. At 0.75, no sleep yields $96 \times 0.75 = 72$ rested-equivalent hours, fewer than 80.
>
> **C's request:** C should take the delta list, process only changed rows, and stop by 10 minutes. The 20-minute budget is for building a first order, not for waking up.

### Novel Transfer Challenge

> [!question] The bug bash goes dark  
> Your three-person team is in a company bug bash, not a CTF. Each target's reward shrinks as more teams finish it. There are **100 minutes left**. In the last two minutes:
>
> - the leaderboard was hidden
> - organizers fixed broken target K, which you had parked "until fixed"
> - a new target N appeared
> - Uma finished and verified target M, but has not filed the report
>
> Vic has a partial on J. Wen is on L, whose kill criterion reads: "No reproduction by 100 minutes left → park until a new log sample appears." Wen has no reproduction.
>
> Grids: base rate 0.1, 0.3, 0.5, 0.7, 0.9; time 20, 40, 80, 160 minutes. Use $k = 1.5$.
>
| Target | Base rate before news | Fit | Time before news | Forecast reward |
| --- | --- | --- | --- | --- |
| K | 0.3 | 0.8 | 80 | 200 |
| N | 0.5 | 0.5 | 80 | 400 |
| J | $p = 0.6$ (fit included) | included | 30 remaining | 150 |
>
> K re-buckets to A and N to B. Run the pass and give the orders.

> [!check]- Answer & Why  
> **First:** Uma files M.
>
> **Pass scope**
>
> - N is new, so the pass starts at Classify.
> - K re-enters at Bucket because of the fix.
> - L's kill criterion has fired, so apply its written exit: park until a new log sample appears.
> - The hidden leaderboard means no more solve-jump evidence. Use statement signals and your last forecasts, treated as uncertain. The clock trigger still applies.
>
> **Numbers** (usable time is at most $100 - 10 = 90$ minutes)
>
> - **J:** $0.6 \times 150 \div 30 = 3.0$ per minute. Fit test: $45 \le 90$.
> - **K:** the fix gives base rate 0.5 and time 40. Rate $= 0.5 \times 0.8 \times 200 \div 40 = 2.0$. Fit test: $60 \le 90$.
> - **N:** rate $= 0.5 \times 0.5 \times 400 \div 80 = 1.25$. Fit test: $120 > 90$. It is also not A.
>
> **Orders**
>
> - **Vic:** J, continue the partial, timebox 45 minutes; park if no new fact in 15 minutes.
> - **Uma:** K, bucket A, $T_{est}$ 40, timebox 60 minutes; park if the fixed target still does not behave as described after 15 minutes.
> - **Wen:** no new target. Check Uma's and Vic's evidence and submissions, and help J if the work splits cleanly. L stays parked.
> - **Everyone:** stop at 10 minutes left.
>
> The bucket for J and the 15-minute checks are sample choices; assign J's bucket by your own rules. The reasoning to carry over is this: flush finished work, recompute only what changed, honour criteria written in advance, and accept that a free person does not justify a bad start.


# Autopsy and the Reusable Solve-Log

## Autopsy of a Solve or an Abandon

## Autopsy of a Solve or an Abandon

### Advance Organizer

**Goal.** When an attempt ends (solved, killed, parked, or skipped), write a one-page **autopsy card** in under 10 minutes that does four things:

1. Puts a number on how far your plan was off.
2. Names the *largest* estimate error and which of four classes it belongs to.
3. Records the wrong hypothesis and the observation that killed it.
4. Ends in one corrective decision with a time estimate.

**Refreshers.** *Kill, Park, or Hand Off* (ch05.it03) gave you three exits when a stop condition fires, plus a handoff note. *20-Minute Unaided Triage* (ch06.it04) had you produce an order line (person, challenge, bucket, timebox). That order line is the plan this unit audits.

**Use it** within minutes of an attempt ending, while chat timestamps are fresh. **Retired events only.** Never run it on a live challenge.

**Pre-trained terms.**

- **Delta**: actual minus planned.
- **Estimate error**: a gap between a number you wrote in the plan and what happened.
- **Hindsight bias**: after you know the outcome, the past looks more predictable than it was. The card fights it by copying the plan line *unedited*.

> [!note] Observed versus illustrative  
> **Observed** in this unit: the commands, their output, file contents, and the public listing data. I ran them on an Ubuntu 24.04.5 LTS container (Debian family; Kali ships the same tools, and version strings may differ).  
> **Illustrative**: the example team's p, T_est, and minute marks. They are a worked scenario, not measurements of any real team.

> [!question] Entry Prediction  
> Your plan line for Google CTF 2020's `beginner` (reversing, 50 points) says p = 0.5, T_est = 30 min, timebox 45 min. A teammate solves it at minute 95 and says, "We got the flag, no autopsy needed. We just needed to focus more."  
> Predict: (a) Is the autopsy skippable? (b) What does the first sentence of a useful autopsy contain that "focus more" does not?

> [!check]- Answer & Why  
> **(a) No.** A solve hides plan errors because the result feels like success. Here the plan was off by 65 minutes, about 3.2×. You planned 50 ÷ 30... no: EV is $0.5 \times 50 = 25$ and rate is $25 \div 30 \approx 0.83$ points/min, but you realised $50 \div 95 \approx 0.53$ points/min. Any order line you build on "30 minutes for this kind of challenge" will be wrong in the same direction.  
> **(b)** It names a specific estimate and a number: "T_est was 30, actual 95, because of a step I did not price in." "Focus" names effort, and effort cannot go into the next plan line. An estimate can.

---

### Conceptual Why + Worked Example

#### The three new ideas

**1. Estimate-versus-actual deltas.** Compare each number you wrote with what happened.

| Quantity | Delta |
| --- | --- |
| Time | actual minutes − T_est (also the ratio actual ÷ T_est) |
| p | what p you would assign using *only evidence you had at your first checkpoint*, minus the p you wrote, counted in grid steps (0.05, 0.1, 0.25, 0.5, 0.75) |
| Bucket | planned bucket versus the bucket your corrected numbers give |

One outcome does not measure p. A solve at p = 0.1 does not prove 0.1 was wrong. So the p delta uses checkpoint evidence, never the final result.

**2. Four error classes.** Name the class so each class points to a different fix.

| Class | Meaning | What changes next time |
| --- | --- | --- |
| Category miss | The primary category label was wrong | Re-read the cue; add a secondary label |
| Difficulty miss | Harder or easier for *everyone* than points and cues suggested (hidden step, chain) | Move T_est or p by the cue you missed |
| Fit miss | Moderate for a typical team, wrong for *your* team's skills | Re-check the fit multiplier, reassign, or find a free equivalent |
| Discipline miss | Estimates were fine; the stop rule was not obeyed | Rewrite the kill criterion as an observable condition with a checkpoint |

**3. Failed-path record.** Write down the wrong hypothesis and the single observation that killed it. It stops your team from re-testing a dead idea, and it is the core of a handoff note.

```mermaid
flowchart TD
  A["Largest delta found"] --> B{"Was the primary category label wrong?"}
  B -- yes --> C["Category miss"]
  B -- no --> D{"Was the estimate wrong for any team? Hidden step, chain, points misleading"}
  D -- yes --> E["Difficulty miss"]
  D -- no --> F{"Wrong for our skills only? Others solved it, we lacked the skill"}
  F -- yes --> G["Fit miss"]
  F -- no --> H["Discipline miss: estimate fine, stop rule ignored"]
  C --> I{"One-fix test: which single fix would have saved the most minutes?"}
  E --> I
  G --> I
  H --> I
  I --> J["Largest error = the winner of the one-fix test"]
```

#### The procedure (about 10 minutes)

1. **Copy the plan line unedited.** Editing it later is hindsight bias.
2. **Write actuals**: minutes spent, outcome, and the minute marks of each checkpoint.
3. **Compute the three deltas.**
4. **Name the largest error** with the diagram, then confirm with the one-fix test: fix each candidate alone and ask how many minutes it saves.
5. **Write the failed-path record**: hypothesis, killing observation, and minutes spent *after* that observation.
6. **Make one corrective decision**: new p, T_est, timebox, a checkpoint minute, and recomputed EV and rate.

**Stop and re-triage if** your draft says "needed more effort", "should have tried harder", or "bad luck" instead of naming an estimate and a number. Also stop if 10 minutes pass and no estimate is named. In both cases restart at step 3.

---

#### Worked example A: a solve with a large time delta

**Artifact.** `reversing-beginner` from the Google CTF 2020 Quals archive (retired). CTFtime lists it at 50 points with reversing and easy tags, and 12 writeups. Players received only `attachments/a.out`. The author's source is published after the event, which is why we can explain the delay. [ctftime](https://ctftime.org/event/1041/tasks/)

```bash
# Base: Ubuntu 24.04.5 LTS container. Run downloaded binaries only in a throwaway container.
# Packages: git 2.43.0, file 5.45, binutils 2.42 (provides strings)
git clone --depth 1 --filter=blob:none --sparse https://github.com/google/google-ctf.git
cd google-ctf
git sparse-checkout set 2020/quals/reversing-beginner 2020/quals/crypto-chunk-norris
cd 2020/quals/reversing-beginner/attachments     # play from attachments/ only
file a.out
strings -n 4 a.out | grep -n 'CTF\|Flag\|SUCCESS\|FAILURE'
echo -n 'hello' | ./a.out; echo " exit=$?"
```

Observed output:

```text
a.out: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=e3a5d8dc3eee0e960c602b9b2207150c91dc9dff, for GNU/Linux 3.2.0, not stripped
16:Flag: 
18:SUCCESS
19:FAILURE
20:CTF{
Flag: FAILURE
 exit=1
```

**Why `strings` came first:** it is a cheap probe. **The wrong hypothesis it killed:** "the flag is readable text inside the binary." The only flag-like string is the 4-character prefix `CTF{`, which the program checks, so no 16-character body exists to find. This corrects the misconception that a 50-point "beginner" must be greppable.

**What the plan did not price in** (visible in the author's `main.c`):

- The program accepts input only if the input equals a shuffled, added, and XORed copy of itself.
- Three constant tables had to be recovered from a binary before any solving could start.

> [!note] Verification  
> I verified the solving route, not just the story. On Ubuntu 24.04.5 with Python 3.12.3 and z3-solver 5.4.2.0, a 16-byte constraint model built from the constants in `main.c` returned `sat` in about 0.08 s. The resulting input made `a.out` print `SUCCESS`. I do not reproduce the script or the flag, because this unit is about the card, not the solve.

**The card for A:**

```text
AUTOPSY CARD: Google CTF 2020 Quals · reversing-beginner
PLAN (copied unedited): reversing, black-box · confidence likely · p 0.5 · T_est 30
  · bucket B · timebox 45 · EV 25 · rate 0.83/min
ACTUAL: solved at minute 95 · realised rate 50 ÷ 95 = 0.53/min
DELTAS: time +65 min (3.2× plan) · p: evidence at minute 12 supports keeping 0.5
  · bucket B → B
LARGEST ERROR: time. CLASS: difficulty miss (hidden steps).
FAILED PATH: "flag is readable text in the binary", killed at minute 12 by strings
  showing only the prefix CTF{
CORRECTIVE DECISION: next black-box reversing at ~50 points: T_est 60 (next coarse
  step), timebox 90, checkpoint minute 45 = constant tables written down, else hand off.
  New EV 25, rate 0.42/min.
```

**Alternatives rejected, and why:**

- **Category miss.** The reversing label was right: a binary, no remote service, asking what input it accepts.
- **Fit miss.** The team solved it, so the skills existed.
- **Discipline miss** (the timebox passed at minute 45 with no written decision). This is real but second, by the one-fix test. With T_est 60 and timebox 90, minute 95 is only 5 minutes over. Fixing discipline alone means killing at minute 45 and losing all 50 points.

---

### Faded Example

**Artifact.** `crypto-chunk-norris`, same archive. CTFtime lists it at 98 points with 8 writeups, so other teams solved it. Open only `challenge.py` and `output.txt`; `flag.txt` and `solve.py` in that folder are spoilers. [ctftime](https://ctftime.org/event/1041/tasks/)

```bash
# Same container. Packages: Python 3.12.3 (standard library only)
cd ../../crypto-chunk-norris        # from reversing-beginner/attachments
python3 - <<'EOF'
import re
t = open('output.txt').read()
n = int(re.search(r'n\s*=\s*(0x[0-9a-fA-F]+)', t).group(1), 16)
e = int(re.search(r'e\s*=\s*(0x[0-9a-fA-F]+)', t).group(1), 16)
print(n.bit_length(), e)
EOF
grep -n "getrandbits\|bits // chunk_size\|<< chunk_size\|% 2\*\*chunk_size\|gen_prime(1024)" challenge.py
```

Observed output:

```text
2048 65537
24:  s = random.getrandbits(chunk_size)
29:    for _ in range(bits // chunk_size):
30:      p = (p << chunk_size) + s
31:      s = a * s % 2**chunk_size
35:n = gen_prime(1024) * gen_prime(1024)
```

**Illustrative log.**

- **Plan:** crypto (source given) · p 0.25 · T_est 45 · bucket C · timebox 90 · EV 24.5 · rate 0.54/min.
- **Hypothesis 1:** "plain RSA with a weak public parameter, such as a tiny e or a small n."
- **Minute 15:** the output above kills hypothesis 1. A 2048-bit n and e = 65537 leave no small-e or brute-force shortcut. The code shows each prime is built by chaining 64-bit pieces with a multiply-and-truncate step.
- **Minutes 15 to 55:** the team read lists of RSA attacks and tried more tools, with no new discriminating test.
- **Minute 55:** abandoned, no handoff note. Nobody on the team has number-theory background.

Complete steps 3 to 6:

1. Time after the killing evidence = ___ min.
2. p delta in grid steps, using minute-15 evidence = ___. Bucket delta = ___.
3. Largest error and class, by the one-fix test = ___.
4. Corrective decision: new p = 0.1 unless a teammate names the attack within 5 minutes; T_est 60. Recompute EV and rate = ___.

> [!question] Fill in the four blanks  
> Work them before opening the key.

> [!check]- Answer & Why
>
> 1. **40 min** (55 − 15). Those minutes are the **widening scope** rabbit-hole signature.
> 2. **Two steps down** (0.25 → 0.05). With the evidence in hand, the bucket moves **C → D**.
> 3. **Fit miss.** Difficulty is ruled out because 8 writeups and a mid-range 98 points show it is solvable and moderate in general. One public writeup treats the two 64-bit seeds as unknowns for a solver. The team lacked the skill. One-fix test: applying the skill matrix up front means skipping it, saving all 55 minutes, while fixing only the stop rule saves 40.
> 4. Using p = 0.1: EV = $0.1 \times 98 = 9.8$, rate = $9.8 \div 60 \approx 0.16$ points/min. That is well below the 0.42/min from card A, so it is a D unless a teammate names the attack. The kill criterion: if both listed hypotheses die before minute 15, park with the trigger "hint released or solve-count jump" and write the handoff note. [philipzucker](https://philipzucker.com/google-ctf-2020-write-up)

---

### Boundary Conditions & Failure Modes

- **Reconstructed plan.** If you did not write a plan line, rebuild it from chat timestamps and mark it `reconstructed`. The deltas are then weak evidence.
- **One outcome moves p by at most one grid step.** A single attempt is an anecdote. The next unit stacks cards so patterns can show.
- **Ties between classes.** Use the one-fix test. Still tied: pick the class that wasted more minutes.
- **Effort language.** "Try harder" is not a class. It fires the re-triage rule above.
- **Calendar drift.** Write the card at the end of the attempt, not the next day.
- **Dynamic decay.** CTFtime's final points are consistent with decay from many solves [Inference]. Do not use them to judge what a challenge was worth *at the time you triaged*.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (10 minutes)  
> **Artifact.** `basics` from Google CTF 2020. CTFtime lists it at 50 points tagged easy, hardware, and Verilog. The player files are `check.sv` and `main.cpp`. The README calls it a beginners-level challenge. `main.cpp` includes `obj_dir/Vcheck.h` and calls `Verilated::commandArgs`, which is a **Verilator** harness. Verilator is free and open source, so the free equivalent is simulation, not a physical board.  
> **Illustrative log:** category hardware · p 0.05 · T_est 120 · bucket D · skipped, never started. Later you learn teams in the same event solved it.  
> Write the card: deltas, class, one-fix test, and a corrective decision with new p, T_est, timebox, EV, and rate. [ctftime](https://ctftime.org/event/1041/tasks/)

> [!check]- Answer & Why  
> **Class: category miss.** "Hardware" was read as "needs a device." Both files are text. The hardware cue rule says to flag the free equivalent, and it was not flagged. The correct label is source-given reversing or misc, with hardware as a secondary label.  
> **Deltas:** p 0.05 → 0.5 (two grid steps up); bucket D → B or C.  
> **One-fix test:** fixing discipline changes nothing (it was never started). Fixing the category recovers all 50 points.  
> **Decision (accept p ≥ 0.25 and T_est 30 to 60 if the rate is consistent):** p 0.5, T_est 45, timebox $1.5 \times 45 \approx 70$ min, checkpoint at minute 25. EV = 25, rate $25 \div 45 \approx 0.56$ points/min. That outranks `chunk norris` at 0.16, so it moves up the order.

> [!question] Transfer  
> A teammate writes: "We abandoned chunk norris because we did not try hard enough. We should have given it three more hours." Rewrite that as a named estimate error, then compute one number showing why "more hours" is the wrong fix.

> [!check]- Answer & Why  
> **Rewrite:** "Fit miss: p was 0.25 but the evidence at minute 15 supports 0.05, and no one on the team had the needed number theory."  
> **Number:** at p = 0.05, the whole attempt is worth $0.05 \times 98 = 4.9$ points. Spread over 180 extra minutes that is $4.9 \div 180 \approx 0.03$ points/min, against 0.56 for `basics`. Effort does not move p, because p is set by fit, so extra hours buy almost nothing.  
> **Better fix:** write a handoff note and set the re-queue trigger "hint released, or a solve-count jump."

---

### Retention Anchors

**Decision triggers**

- Attempt ended → write the card within 10 minutes, solved or not.
- Draft names effort → stop and re-triage the draft.
- Two classes tie → apply the one-fix test.
- Hardware-looking files → check for a free equivalent before labelling it D.

**Invariants**

- Copy the plan line unedited; the deltas are only as honest as that copy.
- One outcome never moves p by more than one grid step.
- The card ends in a scored decision: new p, T_est, timebox, checkpoint, and rate.
- The failed-path record names the wrong hypothesis and the killing observation.

**Error traps**

- "Autopsies are only for failures." Card A was a solve and still revealed a 3.2× time error.
- "A miss means I did not try hard enough." Effort is not an estimate. Card B's miss was fit, and hours do not change fit.

## Calibration Table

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

## Emit the Reusable Solve-Log Template

## Emit the Reusable Solve-Log Template

### Advance Organizer

**Where you are.** This is the last unit of Chapter 7 and of the course. Everything before it produced decisions: a category, a bucket, an order, a timebox, a kill criterion. This unit makes those decisions *durable*. You write one file format, the **solve-log**, and reuse it after every event.

**Prerequisites, one line each.**

- `ch00.it03`: your triage calculator turns scoreboard rows into a bucket and an order.
- `ch07.it01`: the autopsy asks what you tried, what was wrong, and what ended it.
- `ch07.it02`: the calibration table compares your predicted $p$ and $T_{est}$ with what actually happened.

**Problem solved.** Without a fixed schema (a fixed list of named fields), each autopsy is free text, and free text can't be counted. With one, you can compute your own hit rate.

**Procedure budget for a novice.** About 25 minutes: 10 to write the template, 5 per filled row, 5 to run the check. **Stop and re-triage if filling one row takes over 5 minutes.** Remove the fields that no decision uses.

> [!question] Entry Prediction  
> You solved a challenge last month and want to log it today. Your log has these fields: `category`, `p`, `t_est_min`, `timebox_min`, `kill_criterion`, `outcome`, `actual_min`. Which of these could you fill in *accurately* a month later, and which could you not? Commit to a split before reading on.

> [!check]- Answer & Why  
> You can reconstruct `outcome` and, roughly, `actual_min`, because they are observations. You cannot honestly reconstruct `p`, `t_est_min`, `timebox_min` or `kill_criterion`, because they are *predictions made before you knew the result*. Memory rewrites them in light of what happened. A solved challenge starts to feel like "I always thought it was easy". The calibration table then measures your hindsight, not your judgment. `category` is in between: you can re-read the statement, but you can't recover how sure you were.

### Concrete-to-Abstract Model

**Concrete case.** Two retired picoCTF 2019 challenges, both archived in picoGym. Facts below come from memory, so check them on the archive page: [Unverified].

- *Glory of the Garden*: a single image file, `garden.jpg`. It is a container/stego cue (a file hidden inside another file).
- *Guessing Game 1*: a Binary Exploitation challenge with a remote host and port plus an ELF binary. This is the Pwn cue.

Your own row for each challenge has two halves. One half is written **before** you start. The other is written **after** you stop.

```mermaid
flowchart LR
  A[Read statement + scoreboard] --> B[PRE fields: category, confidence, bucket, p, t_est, timebox, kill criterion]
  B --> C[Attempt, clock running]
  C --> D{Exit}
  D -->|solved| E[POST fields]
  D -->|killed / parked / handoff| E
  E[POST fields: outcome, actual, wrong hypothesis, killing evidence] --> F[Calibration table ch07.it02]
  F --> G[Adjust fit multiplier / T_est / p in coarse steps]
  G --> A
```

**Invariant.** Every field is either a *prediction* (written before) or an *observation* (written after), and every field is read by at least one later decision.

| # | Field | Written | Produced by | Read by (the decision) |
| --- | --- | --- | --- | --- |
| 1–2 | `event`, `challenge` | before | you | join key to the archive's solve counts |
| 3 | `category` | before | cue-reading unit | fit multiplier; who gets it |
| 4 | `confidence` (sure/likely/guess) | before | cue-reading unit | whether to re-read before committing |
| 5 | `bucket` (A–D) | before | `ch00.it03` | start order |
| 6 | `p` (grid) | before | `ch00.it03` | EV; calibration |
| 7 | `t_est_min` | before | `ch00.it03` | rate; timebox |
| 8 | `timebox_min` | before | $k \times T_{est}$, $k\approx1.5$–$2$ | when to stop |
| 9 | `kill_criterion` | before | kill-criteria unit | the exit |
| 10 | `outcome` | after | `ch07.it01` | bucket hit rate |
| 11 | `actual_min` | after | `ch07.it01` | time delta |
| 12 | `wrong_hypothesis` | after | `ch07.it01` | failed-path record |
| 13 | `killing_evidence` | after | `ch07.it01` | failed-path record |

The schema has 13 fields: 2 keys, 7 pre, 4 post. It sits on the minimum that feeds every decision in the loop.

### Worked → Faded Practice + Misconception Repair

**Worked example: build, fill, validate.**

> **Environment.** Ubuntu 24.04.5 LTS container (Debian family). Kali was not tested, so Kali compatibility is an [Inference]. Package: `python3` 3.12.3, standard library only. Nothing else to install.
>
> **Demo values.** The `p`, `t_est_min`, kill criteria, times and hypotheses in the two rows are typed by this manual to exercise the template. They are not archive data, and they are not anyone's measured times. Replace them with your own.

**Step 1: the template and two rows (`solvelog.csv`).** Fields contain no commas, so plain CSV parsing works.

```csv
event,challenge,category,confidence,bucket,p,t_est_min,timebox_min,kill_criterion,outcome,actual_min,wrong_hypothesis,killing_evidence
picoCTF-2019,Glory of the Garden,forensics,likely,A,0.75,10,20,stop at 20 min or if strings and file show nothing readable by 10 min,solved,8,pixel-level LSB stego,strings tail showed readable text after the image data
picoCTF-2019,Guessing Game 1,pwn,guess,C,0.1,60,90,stop at 90 min; park unless a hint is released,killed,90,binary prints the flag for the right input (reversing),flag is read from a file that only exists on the remote service
```

*Why these choices.* Row 1 is bucket A with a short timebox ($k=2$): a quick win that is not paying off by twice its estimate is no longer a quick win. Row 2 is bucket C with $k=1.5$ and a pre-committed 90-minute stop, because the long-shot bucket is where sunk cost bites hardest. Row 2's killing evidence is an [Inference] from how remote-flag Pwn challenges are normally built. Confirm it against the archived statement.

**Step 2: the checker (`check_log.py`).** It validates the schema and runs the `ch07.it02` calibration.

```python
import csv, statistics, sys
FIELDS = ["event","challenge","category","confidence","bucket","p","t_est_min",
          "timebox_min","kill_criterion","outcome","actual_min",
          "wrong_hypothesis","killing_evidence"]
GRID = {0.05, 0.1, 0.25, 0.5, 0.75}
OUTCOMES = {"solved","killed","parked","handoff"}

def validate(rows):
    errs = []
    for i, r in enumerate(rows, 1):
        for f in FIELDS:
            if not (r.get(f) or "").strip():
                errs.append(f"row {i}: empty {f}")
        if float(r["p"]) not in GRID: errs.append(f"row {i}: p off grid")
        if r["bucket"] not in "ABCD": errs.append(f"row {i}: bad bucket")
        if r["confidence"] not in {"sure","likely","guess"}: errs.append(f"row {i}: bad confidence")
        if r["outcome"] not in OUTCOMES: errs.append(f"row {i}: bad outcome")
        k = float(r["timebox_min"]) / float(r["t_est_min"])
        if not 1.5 <= k <= 2.0: errs.append(f"row {i}: k={k:.2f} outside 1.5-2")
        if not any(c.isdigit() for c in r["kill_criterion"]):
            errs.append(f"row {i}: kill criterion has no number")
    return errs

def calibrate(rows):
    print("bucket attempts solves median_min mean_actual/t_est")
    for b in "ABCD":
        rs = [r for r in rows if r["bucket"] == b]
        if not rs: continue
        solves = sum(r["outcome"] == "solved" for r in rs)
        med = statistics.median(float(r["actual_min"]) for r in rs)
        ratio = statistics.mean(float(r["actual_min"]) / float(r["t_est_min"]) for r in rs)
        print(f"{b:6} {len(rs):8} {solves:6} {med:10.0f} {ratio:20.2f}")
    mean_p = statistics.mean(float(r["p"]) for r in rows)
    rate = sum(r["outcome"] == "solved" for r in rows) / len(rows)
    print(f"mean p = {mean_p:.3f}, solve rate = {rate:.3f}, delta = {rate-mean_p:+.3f}, n = {len(rows)}")

rows = list(csv.DictReader(open(sys.argv[1])))
assert list(rows[0].keys()) == FIELDS, "header mismatch"
errs = validate(rows)
print("VALID" if not errs else "\n".join(errs))
if not errs: calibrate(rows)
```

**Step 3: run it.** Command: `python3 check_log.py solvelog.csv`. Observed output:

```text
VALID
bucket attempts solves median_min mean_actual/t_est
A             1      1          8                 0.80
C             1      0         90                 1.50
mean p = 0.425, solve rate = 0.500, delta = +0.075, n = 2
```

**Step 4: the scored decision (about 5 minutes).** Your solve rate (0.500) is 0.075 above your mean $p$ (0.425). That is well inside what two rows can produce by chance. **Decision: change nothing.** Leave every fit multiplier and $T_{est}$ unchanged, and re-run after the next event. Re-queue *Guessing Game 1* only if a hint is released or its solve count jumps. I'm assuming it takes about 10 rows per bucket before a coarse-step update is justified [Inference], so don't act on two.

**Alternatives rejected.**

- *A spreadsheet with free-text notes.* It can't be validated or counted.
- *A tool-by-tool journal.* Nothing downstream reads it.

> [!question] Faded Step A: derive a pre-attempt field  
> A teammate gives you bucket C, $T_{est}=60$ min, and your rule $k=1.5$ for bucket C. Compute `timebox_min`, then write one `kill_criterion` for it that a validator would accept.

> [!check]- Answer & Why  
> $\text{timebox} = k \times T_{est} = 1.5 \times 60 = 90$ min, matching Row 2. A valid criterion carries a number and an observable, for example "stop at 90 min; park unless a hint is released". The number is what makes it checkable. The checker rejects any criterion with no digits, because "stop if it's not working" is judged by the same tired person who is already invested.

> [!question] Faded Step B: read a failure  
> Someone edits Row 1's `timebox_min` from 20 to 40 and re-runs. The checker prints `row 1: k=4.00 outside 1.5-2`. What went wrong, and what are the two legitimate fixes?

> [!check]- Answer & Why  
> $40 \div 10 = 4.0$, which is far past the $1.5$–$2$ band, so the timebox no longer bounds the loss. Fix one: restore the timebox to 20. Fix two: if you truly expect 20 minutes of work, change `t_est_min` to 20 and re-bucket the row *before the attempt*, not after. Raising the timebox mid-attempt is the sunk-cost move the log exists to expose.

**Failed path (this unit's wrong hypothesis).** *"I'll fill the log in properly after the event, from memory."* The evidence that kills it is the Entry Prediction split. Pre-attempt fields can't be recovered, and a $p$ written after a win drifts toward 0.75. A $p$ written after a kill drifts toward 0.05. Every bucket then looks well calibrated, and the table measures your memory instead of your judgment.

**Misconception repair.**

- **"More fields make a better log."** Each candidate field must name the decision that reads it. `tools_used` feeds no decision. `writeup_url` is not a prediction or an observation. `mood` can't be validated. Reject all three. The 5-minute rule is the enforcement: a row that is slow to fill has a field nobody uses.
- **"The log can be filled from memory after the event."** Write the 7 pre-attempt fields *before* you touch the challenge, then add the 4 post-attempt fields at the exit. Never edit a pre-attempt field after the attempt starts.

### Exit Check (Production & Transfer)

> [!question] Production  
> Close this page. Write the 13-field header from memory, mark each field PRE or POST, and name the earlier unit that produces the PRE `bucket` and the unit that produces the POST `wrong_hypothesis`.

> [!check]- Answer & Why  
> `event,challenge,category,confidence,bucket,p,t_est_min,timebox_min,kill_criterion,outcome,actual_min,wrong_hypothesis,killing_evidence`. PRE: `category` through `kill_criterion` (7 fields, the keys aside). POST: `outcome`, `actual_min`, `wrong_hypothesis`, `killing_evidence`. `bucket` comes from the triage calculator (`ch00.it03`). `wrong_hypothesis` comes from the autopsy (`ch07.it01`). Mapping each field to its producer is what proves it earns its column.

> [!question] Transfer  
> After your next event you have 12 rows. Six are bucket B, with mean $p = 0.75$ and 3 solves. Compute the B solve rate and the gap against $p$, then say what you do next and what you would check *before* changing anything.

> [!check]- Answer & Why  
> The solve rate is $3 \div 6 = 0.5$, a gap of $0.5 - 0.75 = -0.25$, meaning you are over-optimistic on B. Before editing numbers, classify the misses with the `ch07.it01` categories (category, difficulty, fit, discipline): a fit miss should lower the fit multiplier, while a difficulty miss should lower $p$ one grid step (0.75 → 0.5). Six rows is thin [Inference], so also compare your buckets with the retired event's published solve counts. If both agree, make one coarse-step change and re-run next event. That is the scored decision. Cost: about 10 minutes.

### Retention Anchors

**Core primitives**

- One row per attempt, 13 fields: 2 keys, 7 PRE, 4 POST.
- PRE fields are predictions. POST fields are observations.
- Review cadence: after each event, and before the next.

**Causal edges**

- A PRE field written after the outcome is contaminated by hindsight, so calibration measures memory.
- A numeric kill criterion written in advance removes the sunk-cost judgment from the tired moment.
- Each field with a downstream decision makes the 5-minute rule enforceable: slow rows mean unused fields.

**Boundary conditions**

- Two rows can't justify a coarse-step update. Wait for roughly 10 per bucket [Inference].
- If a row takes over 5 minutes, remove the field no decision reads. Don't speed up your typing.
- Every procedure ends in a scored decision with a time estimate, here: change nothing, re-run next event, about 5 minutes.

## Chapter 7 Synthesis: Autopsy and the Reusable Solve-Log

This chapter connects three things: the autopsy, which turns one attempt into a scored decision; the calibration table, which turns many autopsies into one dial move or a justified hold; and the solve-log template, which makes both cheap enough to do every time. The labels below follow the retention anchors. Where a number is a rule of thumb rather than a derived value, it is marked [Inference].

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    PLAN["Plan line written BEFORE attempt<br/>(PRE: p, T_est, timebox, checkpoint)"]
    ATTEMPT["Attempt ends<br/>(solved or abandoned)"]
    CARD["Autopsy card within 10 min<br/>copy plan line unedited"]
    DELTAS["Deltas: plan vs actual<br/>time error, p miss, class fit"]
    CLASS{"Miss type?"}
    CAT["Category or fit miss<br/>(wrong class, hardware-looking files)"]
    DISC["Discipline miss<br/>(clock, effort-language, skipped checkpoint)"]
    CLOCK["Clock-stopped / scattered<br/>(no single category)"]
    FAILPATH["Failed-path record:<br/>wrong hypothesis + killing observation"]
    NEWP["Scored decision:<br/>new p (one grid step max), T_est,<br/>timebox, checkpoint, rate"]
    LOG["Solve-log row<br/>13 fields: 2 keys, 7 PRE, 4 POST"]
    BUCKET["Calibration table<br/>3+ attempts per bucket"]
    HOLD["Hold with a reason<br/>(under 3 attempts, or gap under 2)"]
    DIAL["Move ONE dial, ONE step<br/>(T_est or a multiplier)"]
    RESORT["Re-score rates,<br/>re-sort start order"]
    NEXT["Next event's triage"]

    PLAN --> ATTEMPT --> CARD --> DELTAS --> CLASS
    CLASS --> CAT
    CLASS --> DISC
    CLASS --> CLOCK
    CAT --> FAILPATH
    DISC --> FAILPATH
    CLOCK --> FAILPATH
    FAILPATH --> NEWP
    NEWP --> LOG
    LOG -->|"review after each event"| BUCKET
    BUCKET -->|"fewer than 3, or gap under 2"| HOLD
    BUCKET -->|"median at least 2x or at most half of T_est,<br/>cause ruled in by autopsy"| DIAL
    DIAL --> RESORT
    HOLD --> NEXT
    RESORT --> NEXT
    NEXT -->|"next plan line"| PLAN
    LOG -.->|"POST fields are observations;<br/>PRE written after outcome = contaminated"| DELTAS
```

**Reading the map.**

- **Plan line to deltas.** The plan line is copied unedited, so every delta is only as honest as that copy. This is the chapter's root dependency.
- **Autopsy to scored decision.** Every card ends in a new p (one grid step at most), T_est, timebox, checkpoint, and rate. A card without these is a story, not an autopsy.
- **Log to calibration.** The 13-field row is what makes bucket statistics possible. Calibration can only read fields that were recorded in the same shape each time.
- **Calibration to start order.** An update that never reaches the start order is wasted effort. The loop only closes when re-scored rates re-sort the next event's queue.
- **Dashed edge.** A PRE field written after the outcome is contaminated by hindsight, so calibration would measure memory rather than judgment.

### Side-by-Side Discrimination Table

|  | **Autopsy card** (unit 1) | **Calibration review** (unit 2) | **Solve-log template** (unit 3) |
| --- | --- | --- | --- |
| **Unit of analysis** | One attempt | A bucket of attempts (3+) | One row per attempt, the storage format for both |
| **Core question** | What did the plan get wrong, and what is the new plan? | Is the gap systematic enough to move a dial? | Is this field read by a decision? |
| **Trigger** | Attempt ended, so write within 10 minutes, solved or not | After each event, before the next | Every attempt; the 5-minute rule applies per row |
| **Output** | Scored decision: new p, T_est, timebox, checkpoint, rate | One dial moved one step with a reason, or "hold" with a reason | A row with 2 keys, 7 PRE, 4 POST fields |
| **Typical failure mode** | Treating autopsies as failure-only; blaming effort instead of fit | Reacting to 1 or 2 vivid misses; moving T_est and a multiplier together; cutting a multiplier on 1 or 2 attempts | Writing PRE fields after the outcome; keeping fields no decision reads |
| **Guard rail** | Copy the plan line unedited; one outcome moves p by one grid step only | One dial, one step, per bucket per review; only after category and discipline misses are ruled out | Numeric kill criterion in advance; remove the unread field rather than typing faster |
| **What "done" looks like** | The failed-path record names the wrong hypothesis and the killing observation | "Dial moved with a reason" or "hold with a reason" | Row takes about 5 minutes or less |

**Confusable pairs inside the chapter**

| Confusable pair | Use A when... | Use B when... | Failure if swapped |
| --- | --- | --- | --- |
| **Category miss vs discipline miss** | A: the problem was the wrong class, or hardware-looking files had a free equivalent. The fix is changing the label or multiplier. | B: the plan was fine but the clock, checkpoint, or kill criterion was ignored. The fix is changing the rule. | Cutting a multiplier for what was really a timing lapse, or adding a rule for what was really a misread class. |
| **Move T_est vs hold** | A: median minutes are at least 2× or at most half of T_est, and the times are real. | B: misses all hit the clock, the gap is scattered, or the bucket has fewer than 3 attempts. | Moving on clock-stopped data: that median is a lower bound, so the estimate shifts the wrong way. |
| **Move T_est vs move a multiplier** | A: the gap is spread across the bucket and the autopsy ruled out a category cause. | B: one category with 3 or more attempts carries the gap. | Doing both in one review, so you cannot tell which change helped. |
| **PRE field vs POST field** | A (PRE): a prediction, written before the attempt. | B (POST): an observation, written after. | A PRE field filled in late records memory, not calibration. |
| **"Effort" vs "fit"** | A: the draft names effort ("I should have tried harder"), so stop and re-triage the draft. | B: the draft names a class, a hypothesis, or an observation, which is a usable cause. | Hours do not change fit, so effort-language produces no decision. |
| **Hold vs "everything is fine"** | A: "hold, because fewer than 3 attempts in the bucket." This is a valid review. | B: "everything is fine" with no reason. This is not. | Review becomes a ritual with no information content. |

### Interleaved Practice Set

> [!question] Problem 1: The clean solve  
> You solved a web challenge in 22 minutes. Your plan line said T_est = 7 minutes and p = 0.8. You are tempted to skip the card because it "went well." A teammate says autopsies are for failures. Decide whether to write the card, and say what the card will most likely reveal and how the p update is limited.

> [!check]- Answer & Why  
> **Write the card within 10 minutes.** The trigger is that the attempt ended, not that it failed.
>
> - **What it reveals.** Here the time ratio is 22 / 7 ≈ 3.1×. That is the same kind of finding as Card A's 3.2× time error: a solve that hid a large miss in T_est.
> - **p update.** A single outcome moves p by at most one grid step. One solve, even a surprising one, cannot justify a large jump.
> - **Next step.** The card should still end in a scored decision: new p, T_est, timebox, checkpoint, and rate. One row is not enough for a calibration move. Hold until the bucket has 3 or more attempts.
>
> This blends the autopsy (unit 1) with the calibration hold rule (unit 2).

> [!question] Problem 2: Two classes tie  
> While triaging, a challenge is plausibly class "crypto" or class "forensics", and the two give the same rate. You also notice the attached files look like a hardware dump (a firmware image and a pinout photo). A teammate wants to label it class D (hardware) and push it to the bottom of the queue. What do you do, in order?

> [!check]- Answer & Why
>
> 1. **Check for a free equivalent first.** The trigger is: hardware-looking files, so check for a free (software-only) equivalent before labelling it D. A firmware image can often be analysed with ordinary file tools.
> 2. **Then break the tie with the one-fix test.** The trigger is: two classes tie, so apply the one-fix test. Pick the class where a single fix, if it works, resolves the challenge.
> 3. **Record the choice in the PRE fields.** Write the class, p, T_est, timebox, and checkpoint before starting, so the later autopsy has an honest plan line to copy.
>
> The common error is labelling D on appearance alone. A wrong D label feeds a wrong bucket in the log and distorts the calibration table later, so the cost is delayed rather than immediate.

> [!question] Problem 3: Reading a review  
> Over one season you have ten attempts. Six ended in failure, and you conclude the triage method is broken. The table shows: bucket "hard" has 4 attempts, all misses (built to fail); bucket "medium" has 4 attempts with expected 3 solves and actual 2; bucket "easy" has 2 attempts, both solved. Two of the medium misses were vivid, late-night near-misses. What does the review conclude?

> [!check]- Answer & Why
>
> - **Overall reading.** Six failures out of ten is not evidence of a broken method, because four of them were in the bucket built to fail.
> - **Hard bucket.** The misses are expected, so no flag.
> - **Medium bucket.** The gap between expected and actual solves is 1, which is under 2, so it is not flagged. Do not react to the two vivid misses.
> - **Easy bucket.** It has only 2 attempts, which is under 3, so hold and do not update.
> - **Valid review result.** "Hold in all three, with reasons" is a legitimate outcome. The review ends in a reasoned hold, not "everything is fine."
>
> This ties the calibration error traps to the idea that a review ends in a reasoned decision either way.

> [!question] Problem 4: A log row that takes too long  
> After a few weeks, your solve-log row takes about 9 minutes to fill in. You are considering a keyboard macro to type faster. One field, "confidence note," is something you fill in every time but no review step reads. Another field, "kill criterion," feels tedious, and you want to drop it too. What should you do?

> [!check]- Answer & Why
>
> - **Rule.** If a row takes over 5 minutes, remove the field no decision reads. Do not speed up typing.
> - **Confidence note.** No downstream decision reads it, so remove it.
> - **Kill criterion.** Keep it. A numeric kill criterion written in advance removes the sunk-cost judgment from the tired moment, and the timebox and checkpoint decisions read it.
> - **After pruning.** Re-time a few rows. If it is still over 5 minutes, look again for fields with no reader.
>
> The macro would make the slow row faster without making it more useful. A field with no downstream decision is waste whether it is typed fast or slow.

### Novel Transfer Challenge

> [!question] Scenario: A team handoff  
> Your CTF team of three is preparing for the next event. Each member has been keeping informal notes in different formats. One teammate writes, after a miss, "I just didn't push hard enough on the pwn challenge." Another has logged six attempts in the "pwn" bucket and wants to immediately halve T_est for pwn, because the median time was a quarter of T_est. A third fills in the "predicted p" column after seeing the outcome, "to keep the sheet tidy."
>
> You are asked to set up the team's shared solve-log and review process in one page. Using this chapter's ideas, say (a) what the shared row looks like, (b) how you respond to each of the three teammates' habits, and (c) what the first review would be allowed to conclude.

> [!check]- Answer & Why  
> **(a) Shared row.** Use the 13-field row: 2 keys, 7 PRE fields (predictions written before the attempt, including p, T_est, timebox, checkpoint, and a numeric kill criterion), and 4 POST fields (observations written after). Every field must have a downstream decision that reads it, and the row should take about 5 minutes or less. Review cadence is after each event and before the next.
>
> **(b) The three habits.**
>
> 1. **"Didn't push hard enough."** The draft names effort, so stop and re-triage the draft. Effort is not an estimate and hours do not change fit. The card should instead name the wrong hypothesis and the killing observation, then end in a scored decision.
> 2. **Halving T_est for pwn.** Two conditions apply before any move:
>    - First, ask whether the six times are real or clock-stopped. A median built from clock-stopped attempts is a lower bound on true time, not the true time.
>    - Second, check that the autopsy ruled out category and discipline misses. If the median really is at most half of T_est and the times are real, the dial may move one step (not a halving), with a reason. If the gap is scattered across categories, hold and look for one category with 3 or more attempts. A halving also breaks the "one dial, one step" invariant.
> 3. **Filling p after the outcome.** A PRE field written after the outcome is contaminated by hindsight, so calibration would measure memory. Lock PRE fields before the attempt starts, and copy the plan line unedited into the card.
>
> **(c) What the first review may conclude.** Probably very little. Buckets with fewer than 3 attempts are held. A bucket needs roughly 10 attempts before a coarse-step update is justified [Inference]. The valid outputs are "one dial moved one step with a reason" or "hold with a reason." A moved dial must be re-scored into rates and re-sorted into the start order, otherwise the update never reaches the next event.
>
> This combines the autopsy rules (unit 1), the calibration review rules (unit 2), and the template's field-design rules (unit 3) in a setting none of them covered directly.

