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