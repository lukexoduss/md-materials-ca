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