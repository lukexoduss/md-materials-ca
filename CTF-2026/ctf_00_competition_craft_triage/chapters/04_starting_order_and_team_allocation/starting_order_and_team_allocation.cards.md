---
deck: Tech::CA-CTF::ctf_00_competition_craft_triage
tags: [weave, ch04]
status: draft
---

<!-- anki-mod: 1796868150 -->
<!-- anki-hash: f04dcec053 -->
<!-- anki-id: 1796868150054 -->
<!-- status: approved -->
Q: [Ch4 / Ratio Ordering] Two challenges have the same EV. What decides which goes first, and why?  
A: `T_est`. The shorter estimate gives the higher rate.  
Extra: rate = EV / `T_est`, so with EV held flat the denominator is the only thing that moves the ratio.
---
<!-- anki-mod: 1796868150 -->
<!-- anki-hash: d627883925 -->
<!-- anki-id: 1796868150191 -->
<!-- status: approved -->
Q: [Ch4 / Ratio Ordering] Why is rate order optimal for divisible tasks but not for indivisible ones?  
A: Divisible tasks let you fill the budget exactly. Indivisible tasks leave minutes stranded when the last item doesn't fit.  
Extra: Rate order assumes you can take a fraction of the last item. Real challenges can't be split that way.
---
<!-- anki-mod: 1796868150 -->
<!-- anki-hash: ab420d8ed6 -->
<!-- anki-id: 1796868150337 -->
<!-- status: approved -->
Q: [Ch4 / Ratio Ordering] Why does a lock (a forced prerequisite) break a one-pass sort by rate?  
A: A locked item's place depends on its prerequisite being earlier, so one static sort can't capture it. You re-rank after each pick.  
Extra: Each pick can unlock or change the options, so the sorted list goes stale after every selection.
---
<!-- anki-mod: 1796868150 -->
<!-- anki-hash: cbbd1d28a9 -->
<!-- anki-id: 1796868150487 -->
<!-- status: approved -->
Q: [Ch4 / Ratio Ordering] How bad can the greedy rate-order plan be compared with the best plan?  
A: Its shortfall is at most the EV of the first item that did not fit.  
Extra: Greedy's only loss comes from the stranded boundary item, so that item's EV caps the damage.
---
<!-- anki-mod: 1796868150 -->
<!-- anki-hash: 5d1cebeb65 -->
<!-- anki-id: 1796868150631 -->
<!-- status: approved -->
Q: [Ch4 / Ratio Ordering] Two items tie within 20% of rate. What do you do?  
A: Stop and re-triage. Prefer the one with the faster first signal, found with a probe of at most 5 minutes.  
Extra: The rates are too close for the estimates to separate them, so a cheap probe gives better information than more debate.
---
<!-- anki-mod: 1796868150 -->
<!-- anki-hash: eb00981d4c -->
<!-- anki-id: 1796868150860 -->
<!-- status: approved -->
Q: [Ch4 / Ratio Ordering] The last item on the ordered list doesn't fit the remaining budget. What are your two options?  
A: Take the best-rate item that does fit, or re-estimate `T_est`.  
Extra: Stopping to re-triage here avoids committing to a plan that already strands minutes.
---
<!-- anki-mod: 1796868150 -->
<!-- anki-hash: cc3fc02d8c -->
<!-- anki-id: 1796868150996 -->
<!-- status: approved -->
Q: [Ch4 / Ratio Ordering] What does the scored output of the ordering procedure look like?  
A: An ordered list with cumulative minutes. Example: Hexadecalingo → MI6config-1 → MI6config-2, 150 minutes, EV 127.1 at a 180-minute budget.  
Extra: The cumulative minutes show whether each item fits the budget, which is why a bare ranking isn't enough.
---
<!-- anki-mod: 1796868151 -->
<!-- anki-hash: d2c5e734ef -->
<!-- anki-id: 1796868151121 -->
<!-- status: approved -->
Q: [Ch4 / Four-Person Allocation] You have an ordered list. What do you do before assigning anyone?  
A: Find the clusters and gates first, then seat people.  
Extra: Seating before you see the dependencies can put people on work that is blocked or that belongs together.
---
<!-- anki-mod: 1796868151 -->
<!-- anki-hash: c28d0e2007 -->
<!-- anki-id: 1796868151239 -->
<!-- status: approved -->
Q: [Ch4 / Four-Person Allocation] Before computing $m$ for a pair, what must you be able to name?  
A: The two independent halves of the challenge.  
Extra: Without independent halves, a second person has nothing separate to do, so any pairing gain is only hoped for.
---
<!-- anki-mod: 1796868151 -->
<!-- anki-hash: 53408a4847 -->
<!-- anki-id: 1796868151357 -->
<!-- status: approved -->
Q: [Ch4 / Four-Person Allocation] Why do pairs rarely win without a lift, given $r_{pair}=m\cdot r_{solo}$?  
A: The $\tfrac12$ reflects that pairing spends two people's minutes on one challenge, so $r_{pair}$ falls below $r_{next}$ unless $m$ is large enough.  
Extra: The decision rule is to compare $r_{pair}$ with $r_{next}$, the rate of the next item on the list.
---
<!-- anki-mod: 1796868151 -->
<!-- anki-hash: 9d5ce2ef83 -->
<!-- anki-id: 1796868151484 -->
<!-- status: approved -->
Q: [Ch4 / Four-Person Allocation] Why is a hoped-for "two heads are better" gain a trap when deciding on a pair?  
A: $m$ must be measured, not hoped for. An unmeasured gain inflates $r_{pair}$ and pulls a second person off the next item.  
Extra: The pairing decision depends on $m$, so a hopeful guess for $m$ corrupts it.
---
<!-- anki-mod: 1796868151 -->
<!-- anki-hash: 7aefb67461 -->
<!-- anki-id: 1796868151607 -->
<!-- status: approved -->
Q: [Ch4 / Four-Person Allocation] Transfer: two people each spend 20 minutes on the same challenge, and the next item's rate is 0.5 EV/min. What did the duplication cost?  
A: About 10 EV (20 min × 0.5 EV/min).  
Extra: Duplicate cost = minutes × next rate, because those minutes could have gone to the next item. The numbers here are illustrative.
---
<!-- anki-mod: 1796868151 -->
<!-- anki-hash: 7faa9c2751 -->
<!-- anki-id: 1796868151738 -->
<!-- status: approved -->
Q: [Ch4 / Claim Protocol] Why must the claim line be posted before you start a challenge, not after?  
A: Duplicate work happens in the gap between starting and claiming. The protocol is one visible line per challenge, and the earlier line wins.  
Extra: A claim posted after starting can lose to someone else's earlier line, and the work already done is wasted.
---
<!-- anki-mod: 1796868151 -->
<!-- anki-hash: 43d9c9ac0c -->
<!-- anki-id: 1796868151858 -->
<!-- status: approved -->
Q: [Ch4 / Four-Person Allocation] Someone fits a challenge well, but it sits low in the order. Why isn't fit permission to stay in your lane?  
A: Fit is an input to seating. It doesn't override the rate order or the clusters and gates.  
Extra: Staying in a lane regardless of the order is one of the listed error traps.
---
<!-- anki-mod: 1796868151 -->
<!-- anki-hash: 9db058c996 -->
<!-- anki-id: 1796868151988 -->
<!-- status: approved -->
Q: [Ch4 / Four-Person Allocation] Two reasons the challenge with the biggest number may be the wrong pick?  
A: It is locked behind a prerequisite, or its $p$ is too low.  
Extra: A big EV only helps if you can start now and finish with reasonable probability.
---
<!-- anki-mod: 1796868152 -->
<!-- anki-hash: 2035ca66ea -->
<!-- anki-id: 1796868152120 -->
<!-- status: approved -->
Q: [Ch4 / Claim Protocol] Why keep `claims.txt` and table A after the competition starts?  
A: Chapter 7's autopsy template reuses them.  
Extra: They record who claimed what and the EV, person-minutes and time estimate, which is the raw material for a post-mortem.
---
<!-- anki-mod: 1796868152 -->
<!-- anki-hash: e208b026a8 -->
<!-- anki-id: 1796868152290 -->
<!-- status: approved -->
Q: [Ch4 / Starting Order] A new fact changes $p$ or $T_{est}$ for a challenge. What is the correct update sequence?  
A: Edit the input, recompute the rate, then re-sort.  
Extra: Reshuffling lines by feel skips the recompute, so the order stops reflecting the rates.
---
<!-- anki-mod: 1796868152 -->
<!-- anki-hash: dd149df701 -->
<!-- anki-id: 1796868152424 -->
<!-- status: approved -->
Q: [Ch4 / Starting Order] Why is sorting the order sheet by points instead of rate an error?  
A: Points ignore time. A high-points item with a long `T_est` can have a lower rate than a cheaper one.  
Extra: The rate order is the plan, so the sort key has to be EV / `T_est`.
---
<!-- anki-mod: 1796868152 -->
<!-- anki-hash: ffc4ebb60e -->
<!-- anki-id: 1796868152567 -->
<!-- status: approved -->
Q: [Ch4 / Starting Order] What does it mean to treat the sheet as a bet to check rather than a promise to defend?  
A: Each line is an estimate that a checkpoint can show wrong, and you update it then instead of sticking to it.  
Extra: A plan written for comfort can't be wrong, so it can't be learned from.
---
<!-- anki-mod: 1796868152 -->
<!-- anki-hash: 091a14e90b -->
<!-- anki-id: 1796868152689 -->
<!-- status: approved -->
Q: [Ch4 / Starting Order] Why is a decision field that says "keep going" with no minutes a defect?  
A: Without minutes it commits nothing, so the checkpoint can never fail and the line can't be checked.  
Extra: Every line ends in a decision with minutes, such as "+15 or switch".
---
<!-- anki-mod: 1796868152 -->
<!-- anki-hash: 1fba4ae1f3 -->
<!-- anki-id: 1796868152816 -->
<!-- status: approved -->
Q: [Ch4 / Starting Order] Which checkpoint becomes the first team checkpoint?  
A: The earliest checkpoint on the sheet.  
Extra: That is the first moment any bet on the sheet can be checked, so the team syncs then.
---
<!-- anki-mod: 1796868152 -->
<!-- anki-hash: a4f813c70b -->
<!-- anki-id: 1796868152935 -->
<!-- status: approved -->
Q: [Ch4 / Starting Order → Ch5] Why should time already spent not drive the "+15 or switch" decision?  
A: Spent time is gone either way, so only the remaining rate should decide. Chapter 5 turns this into a written stop rule.  
Extra: Counting sunk time pulls you into extending a losing line. In this unit the timebox simply equals `T_est`.
