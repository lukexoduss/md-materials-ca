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