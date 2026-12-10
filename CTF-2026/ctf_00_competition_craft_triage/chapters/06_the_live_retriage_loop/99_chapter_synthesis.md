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
