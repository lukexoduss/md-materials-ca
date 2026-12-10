---
deck: Tech::CA-CTF::ctf_00_competition_craft_triage
tags: [weave, ch06]
status: draft
---

<!-- anki-mod: 1796868155 -->
<!-- anki-hash: ad2391b56a -->
<!-- anki-id: 1796868155871 -->
<!-- status: approved -->
Q: [Ch06 / Loop & Triggers · Causal] Why does a re-triage pass start at the earliest stage whose input changed instead of always starting at Observe?  
A: Only rows whose inputs changed need recomputing, so downstream stages are redone for those rows alone.  
Extra: Restarting from Observe turns a delta update into "redo the board", which is exactly the error the rule refutes.
---
<!-- anki-mod: 1796868155 -->
<!-- anki-hash: 46c24f3eea -->
<!-- anki-id: 1796868155994 -->
<!-- status: approved -->
Q: [Ch06 / Loop & Triggers · Contrast] Why does a new challenge re-enter the loop at Classify, while an announced hint re-enters at Bucket?  
A: A new challenge has no class yet. A hint leaves the class intact and only shifts p and T_est, which are bucket inputs.  
Extra: The re-entry point is set by which input actually changed.
---
<!-- anki-mod: 1796868156 -->
<!-- anki-hash: 079240a0ca -->
<!-- anki-id: 1796868156124 -->
<!-- status: approved -->
Q: [Ch06 / Loop & Triggers · Contrast] How does the clock trigger differ from event triggers (new challenge, hint, solve-count jump)?  
A: The clock always fires on schedule. Events fire only when something changes.  
Extra: The clock is the guaranteed floor, so a silent board still gets looked at.
---
<!-- anki-mod: 1796868156 -->
<!-- anki-hash: 58ca99ee6a -->
<!-- anki-id: 1796868156265 -->
<!-- status: approved -->
Q: [Ch06 / Loop & Triggers · Causal] Why does your own solve not re-run Classify or Bucket, and instead continue the loop at Order?  
A: It frees a person but changes no row's class or bucket, so the only open question is who takes which row.  
Extra: Treating your own solve as a full trigger wastes a pass on rows that did not change.
---
<!-- anki-mod: 1796868156 -->
<!-- anki-hash: 105e2199d3 -->
<!-- anki-id: 1796868156390 -->
<!-- status: approved -->
Q: [Ch06 / Loop & Triggers · Causal] Why does a solve-count jump re-enter at Bucket as a "look-again" flag rather than triggering a full reclassify?  
A: Rivals' solves are weak evidence that nudges the base rate, not our fit, so a quick bucket check is enough.  
Extra: The jump says "look again", not "re-do".
---
<!-- anki-mod: 1796868156 -->
<!-- anki-hash: ed5b900f7c -->
<!-- anki-id: 1796868156513 -->
<!-- status: approved -->
Q: [Ch06 / Loop & Triggers · Transfer] You are 12 minutes into a re-triage pass and still reshuffling rows that did not change. What do you do?  
A: Stop and process only the delta list.  
Extra: A pass over 10 minutes means you have drifted into re-ranking the whole board.
---
<!-- anki-mod: 1796868156 -->
<!-- anki-hash: a7a4f5f21e -->
<!-- anki-id: 1796868156633 -->
<!-- status: approved -->
Q: [Ch06 / Loop & Triggers · Contrast] What separates a finished re-triage from just checking the board?  
A: A finished re-triage ends in a decision (act now on an A row or a free person, or defer to the checkpoint) with a time estimate for the pass.  
Extra: Observation without a decision is activity, not triage.
---
<!-- anki-mod: 1796868156 -->
<!-- anki-hash: 339b8a479e -->
<!-- anki-id: 1796868156787 -->
<!-- status: approved -->
Q: [Ch06 / Rivals' Solves · Transfer] The field has 200 teams and a row you parked gained 8 solves. Does the row-level re-run trigger fire?  
A: No. The threshold is max(3, 5% of 200) = 10, and 8 is below it.  
Extra: With 40 teams it would be max(3, 2) = 3, so the floor of 3 protects small fields from noise while the percentage scales with big ones.
---
<!-- anki-mod: 1796868156 -->
<!-- anki-hash: d390c4970a -->
<!-- anki-id: 1796868156908 -->
<!-- status: approved -->
Q: [Ch06 / Rivals' Solves · Causal] Why can rival solves shift the field's base rate by at most one grid step, with our fit then multiplying it?  
A: Their solves say the challenge is solvable in general, but not that it suits our skills.  
Extra: Fit comes from our team's skills, so crowd evidence cannot replace it.
---
<!-- anki-mod: 1796868157 -->
<!-- anki-hash: 12e1ea32ef -->
<!-- anki-id: 1796868157032 -->
<!-- status: approved -->
Q: [Ch06 / Rivals' Solves · Causal] Why is "twelve teams solved it, so it is easy for us" an error?  
A: It imports rivals' skills into our estimate, when our rate depends on our own fit and T_est.  
Extra: The correct move is one base-rate step up, then multiply by our fit.
---
<!-- anki-mod: 1796868157 -->
<!-- anki-hash: 037dfbd5a7 -->
<!-- anki-id: 1796868157163 -->
<!-- status: approved -->
Q: [Ch06 / Rivals' Solves · Causal] Why is "the crowd is moving there, so we should too" backwards for rate?  
A: Each additional solve drains the challenge's value, so the crowd's progress is what lowers the payoff.  
Extra: Rate depends on value at your finish time, not on current popularity.
---
<!-- anki-mod: 1796868157 -->
<!-- anki-hash: 7f40be5005 -->
<!-- anki-id: 1796868157284 -->
<!-- status: approved -->
Q: [Ch06 / Rivals' Solves · Contrast] The board shows 300 points. Why is that not the number to use in your rate calculation?  
A: The board value is an upper bound. Use the forecast value at your finish time, floored at the minimum.  
Extra: Dynamic scoring keeps dropping while you work.
---
<!-- anki-mod: 1796868157 -->
<!-- anki-hash: 8644b17c50 -->
<!-- anki-id: 1796868157407 -->
<!-- status: approved -->
Q: [Ch06 / Rivals' Solves · Transfer] A parked row's p just rose after rivals solved it, but its value is heading to the floor. Do you re-queue it?  
A: Only if the rate still wins when computed with the forecast value at your finish, not the current board value.  
Extra: Re-queuing on p alone ignores the value side of p × fit × points ÷ T_est.
---
<!-- anki-mod: 1796868157 -->
<!-- anki-hash: 0ffa461231 -->
<!-- anki-id: 1796868157533 -->
<!-- status: approved -->
Q: [Ch06 / Rivals' Solves · Causal] A hint or fix is announced for a challenge. How does the estimate change, and why?  
A: Lower T_est one step and raise the base rate one step.  
Extra: A hint removes a hard step, making the challenge both faster and more likely to be solved.
---
<!-- anki-mod: 1796868157 -->
<!-- anki-hash: 5dcd1ec1b8 -->
<!-- anki-id: 1796868157661 -->
<!-- status: approved -->
Q: [Ch06 / Rivals' Solves · Causal] The scoreboard is hidden or frozen. Why stop and re-triage on statement signals?  
A: The rival-solve evidence channel is gone, and a stale board would feed old base rates into the plan.  
Extra: Fall back to what the statements themselves tell you.
---
<!-- anki-mod: 1796868157 -->
<!-- anki-hash: 201185931f -->
<!-- anki-id: 1796868157787 -->
<!-- status: approved -->
Q: [Ch06 / Rivals' Solves · Causal] Why does sunk time never enter T_est?  
A: T_est forecasts remaining cost, and time already spent is unrecoverable and says nothing about what is left.  
Extra: Counting sunk time inflates T_est for rows you have worked on and biases you toward abandoning real progress.
---
<!-- anki-mod: 1796868157 -->
<!-- anki-hash: 6aa09c4f67 -->
<!-- anki-id: 1796868157911 -->
<!-- status: approved -->
Q: [Ch06 / Rivals' Solves · Causal] Why does checking the board more often than the set cadence hurt?  
A: It spends certain time for little new information.  
Extra: Polling every few minutes mistakes activity for progress.
---
<!-- anki-mod: 1796868158 -->
<!-- anki-hash: d3c919f715 -->
<!-- anki-id: 1796868158034 -->
<!-- status: approved -->
Q: [Ch06 / Endurance & Endgame · Causal] Why do all-nighters fail to maximise points?  
A: More hours awake raise the error rate, producing wrong submissions and repeated steps, which lowers output per hour.  
Extra: Raw hours are an input. Correct submissions are the output.
---
<!-- anki-mod: 1796868158 -->
<!-- anki-hash: 4d11699975 -->
<!-- anki-id: 1796868158159 -->
<!-- status: approved -->
Q: [Ch06 / Endurance & Endgame · Transfer] A team of 4 considers staggered 4-hour sleep blocks over 24 hours (80 awake hours versus 96 raw). What must hold for sleeping to beat no sleep?  
A: The rested-output factor must satisfy r > 80 ÷ 96 ≈ 0.83.  
Extra: In other words, rested hours must make up at least the 16 raw hours given up to sleep.
---
<!-- anki-mod: 1796868158 -->
<!-- anki-hash: 26deb0dd98 -->
<!-- anki-id: 1796868158284 -->
<!-- status: approved -->
Q: [Ch06 / Endurance & Endgame · Causal] Why should nobody be asleep in the final 2 hours, with the last sleeper waking at endgame start?  
A: The final submissions get the freshest eyes, which cuts costly errors when there is no time left to retry.  
Extra: This pairs with the staggered rotation, which keeps at least 2 awake and aims for 3.
---
<!-- anki-mod: 1796868158 -->
<!-- anki-hash: 2b2de7d966 -->
<!-- anki-id: 1796868158450 -->
<!-- status: approved -->
Q: [Ch06 / Endurance & Endgame · Causal] Why does a partial with real progress usually beat a fresh start in the endgame?  
A: Each bit of progress adds a fact that raises p and lowers T_remaining, so its rate climbs while a new start's does not.  
Extra: Ranking partials by EV per minute captures this directly.
---
<!-- anki-mod: 1796868158 -->
<!-- anki-hash: aef649071d -->
<!-- anki-id: 1796868158594 -->
<!-- status: approved -->
Q: [Ch06 / Endurance & Endgame · Transfer] 40 minutes remain, the hard stop is at 10 minutes left, and a partial has T_remaining = 20 minutes. With k = 2, does it pass the fit test?  
A: No. k × T_remaining = 40 exceeds the 30 usable minutes.  
Extra: At k = 1.5 it would need 30 ≤ 30 and pass, so the test depends on how conservative k is.
---
<!-- anki-mod: 1796868158 -->
<!-- anki-hash: 029991de09 -->
<!-- anki-id: 1796868158713 -->
<!-- status: approved -->
Q: [Ch06 / Endurance & Endgame · Contrast] Which endgame candidates are allowed as new starts, and which are ruled out?  
A: Only bucket A rows with a passing rate and fit test. Long shots that fail either test are not allowed.  
Extra: Long shots also pull time from partials that could have finished.
---
<!-- anki-mod: 1796868158 -->
<!-- anki-hash: a6539afd9c -->
<!-- anki-id: 1796868158839 -->
<!-- status: approved -->
Q: [Ch06 / Endurance & Endgame · Causal] A partial was labelled "needs a new technique", yet that label was dropped. What observation killed it?  
A: The same recipe repeated identically across layers, so the remaining work was repetition, not a new technique.  
Extra: That makes T_remaining small and predictable, which strengthens the case for finishing it.
---
<!-- anki-mod: 1796868158 -->
<!-- anki-hash: 90e1f94254 -->
<!-- anki-id: 1796868158968 -->
<!-- status: approved -->
Q: [Ch06 / Capstone · Transfer] It is minute 14 of the 20-minute triage and you have no complete order. What do you do?  
A: Finalize with the current buckets and mark all unfinished items C.  
Extra: A complete but imperfect order beats an unfinished plan, and C is the cheapest safe default.
---
<!-- anki-mod: 1796868159 -->
<!-- anki-hash: 272181116d -->
<!-- anki-id: 1796868159090 -->
<!-- status: approved -->
Q: [Ch06 / Capstone · Causal] Why must a kill criterion be written before starting the task?  
A: Once time is sunk, you tend to rationalise continuing. A pre-written criterion names one observable and one exit (kill, park with a trigger, or hand off).  
Extra: Writing it first moves the decision to a moment before sunk-cost pressure builds.
---
<!-- anki-mod: 1796868159 -->
<!-- anki-hash: 238aaa8e75 -->
<!-- anki-id: 1796868159207 -->
<!-- status: approved -->
Q: [Ch06 / Capstone · Causal] In a dynamic-scoring archive, why do points leak the answer to the triage exercise?  
A: The points reflect how many teams solved the challenge, so they reveal difficulty that you are supposed to judge from the statement.  
Extra: Points are only a weak difficulty signal in practice, and in an archive they contaminate your rate estimate.
---
<!-- anki-mod: 1796868159 -->
<!-- anki-hash: e8c79c5c29 -->
<!-- anki-id: 1796868159398 -->
<!-- status: approved -->
Q: [Ch06 / Capstone · Transfer] Two items tie on rate. Which goes first?  
A: The one with the shorter T_est.  
Extra: It frees a person or banks a result sooner, which gives you information earlier for the next pass.
---
<!-- anki-mod: 1796868159 -->
<!-- anki-hash: 9b37127462 -->
<!-- anki-id: 1796868159565 -->
<!-- status: approved -->
Q: [Ch06 / Capstone · Causal] Why is opening attachments during triage an error?  
A: It spends the fixed budget on solving rather than classifying, and the statement should already be enough to bucket the item.  
Extra: Under the budget (read 4, classify 4, bucket and order 6, kill criteria 4, spare 2), attachments belong to the Act stage.
---
<!-- anki-mod: 1796868159 -->
<!-- anki-hash: bc57a4f505 -->
<!-- anki-id: 1796868159701 -->
<!-- status: approved -->
Q: [Ch06 / Capstone · Boundary] When is reading more "to be sure" justified during triage?  
A: Only when some plausible value of p would change the bucket.  
Extra: If no plausible p moves the item out of its bucket, extra reading burns budget for nothing.
---
<!-- anki-mod: 1796868159 -->
<!-- anki-hash: e0225bd875 -->
<!-- anki-id: 1796868159851 -->
<!-- status: approved -->
Q: [Ch06 / Capstone · Causal] Why re-run the 20-minute triage on a different retired board after 2 to 3 days, then again about a week later?  
A: Spaced retrieval beats one massed pass, and a different board forces you to apply the process rather than recall the earlier board's answers.  
Extra: This rests on the established finding that spacing retrieval across days outperforms a single massed session.
