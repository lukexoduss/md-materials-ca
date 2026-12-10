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
