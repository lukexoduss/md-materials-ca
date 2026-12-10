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