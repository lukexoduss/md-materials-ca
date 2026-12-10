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