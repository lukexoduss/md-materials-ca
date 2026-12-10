---
deck: Tech::CA-CTF::ctf_00_competition_craft_triage
tags: [weave, ch07]
status: draft
---

<!-- anki-mod: 1796868159 -->
<!-- anki-hash: 26c9607963 -->
<!-- anki-id: 1796868159997 -->
<!-- status: approved -->
Q: [Ch07 / Autopsy] Why must the plan line be copied into the autopsy card unedited?  
A: Because every delta on the card is computed against that copy.  
Extra: If the plan is reworded after the outcome, the deltas measure your edited memory, not your original estimate.
---
<!-- anki-mod: 1796868160 -->
<!-- anki-hash: f20a0c0607 -->
<!-- anki-id: 1796868160114 -->
<!-- status: approved -->
Q: [Ch07 / Autopsy] Card A was a solve. Why was its autopsy still worth writing?  
A: It revealed a 3.2× error between estimated and actual time, which a "solved, move on" reaction would have hidden.  
Extra: A solve confirms the outcome, not the estimate. The time error would keep mis-ordering future starts.
---
<!-- anki-mod: 1796868160 -->
<!-- anki-hash: 1e8fcebc3e -->
<!-- anki-id: 1796868160241 -->
<!-- status: approved -->
Q: [Ch07 / Autopsy] Contrast: a miss from "not trying hard enough" vs a miss from poor fit. Which did Card B show, and what follows?  
A: Poor fit. Extra hours would not have fixed it, so the card changes the estimate or class instead of resolving to push harder.  
Extra: Effort is not an estimate. Hours change time spent, not whether the challenge matched your skills.
---
<!-- anki-mod: 1796868160 -->
<!-- anki-hash: 0fa1a2537f -->
<!-- anki-id: 1796868160393 -->
<!-- status: approved -->
Q: [Ch07 / Autopsy] Your draft autopsy says "I didn't focus enough." What is the next action?  
A: Stop and re-triage the draft, rewriting it in terms of class, fit, estimate, or discipline.  
Extra: A sentence that names effort cannot feed a scored decision, so the card has nothing to change.
---
<!-- anki-mod: 1796868160 -->
<!-- anki-hash: d5ae91df7a -->
<!-- anki-id: 1796868160535 -->
<!-- status: approved -->
Q: [Ch07 / Autopsy] Why does one outcome never move p by more than one grid step?  
A: One attempt is a single noisy sample, so it can justify a nudge but not a jump.  
Extra: [Inference] Without the cap, one lucky solve or one bad day would swing the start order.
---
<!-- anki-mod: 1796868160 -->
<!-- anki-hash: f31027d231 -->
<!-- anki-id: 1796868160713 -->
<!-- status: approved -->
Q: [Ch07 / Autopsy] What must the last line of every autopsy card contain, and why?  
A: A scored decision: new p, T_est, timebox, checkpoint, and rate.  
Extra: Without it the card is a diary entry. The decision is what reaches the next event's start order.
---
<!-- anki-mod: 1796868160 -->
<!-- anki-hash: d3a9b4d802 -->
<!-- anki-id: 1796868160927 -->
<!-- status: approved -->
Q: [Ch07 / Autopsy] What two things must the failed-path record name?  
A: The wrong hypothesis and the specific observation that killed it.  
Extra: [Inference] The killing observation is what you can watch for next time, so you abandon the dead end sooner.
---
<!-- anki-mod: 1796868161 -->
<!-- anki-hash: 7aa7439722 -->
<!-- anki-id: 1796868161073 -->
<!-- status: approved -->
Q: [Ch07 / Autopsy] You are about to label a challenge with hardware-looking files as D. What do you do first?  
A: Check for a free equivalent, such as a software or emulated route, before labelling it D.  
Extra: The trigger exists so that "looks like hardware" doesn't turn into an automatic skip.
---
<!-- anki-mod: 1796868161 -->
<!-- anki-hash: 636c70ec97 -->
<!-- anki-id: 1796868161224 -->
<!-- status: approved -->
Q: [Ch07 / Autopsy] Two classes tie when you classify the autopsy cause. How do you break the tie?  
A: Apply the one-fix test.  
Extra: A decision trigger, not a judgment call: it forces a choice so the card still ends in a decision.
---
<!-- anki-mod: 1796868161 -->
<!-- anki-hash: 0aefa6689c -->
<!-- anki-id: 1796868161357 -->
<!-- status: approved -->
Q: [Ch07 / Autopsy] Why write the card within 10 minutes of the attempt ending, solved or not?  
A: Recall of what you predicted and what killed the path decays quickly. A late card drifts toward a tidy story.  
Extra: [Inference] The same hindsight problem that makes the plan line copy matter.
---
<!-- anki-mod: 1796868161 -->
<!-- anki-hash: 585b3b53df -->
<!-- anki-id: 1796868161487 -->
<!-- status: approved -->
Q: [Ch07 / Calibration] A bucket has 2 attempts and a large gap between expected and actual solves. What do you do?  
A: Hold. Do not update any dial.  
Extra: Fewer than 3 attempts is too little evidence to separate signal from noise.
---
<!-- anki-mod: 1796868161 -->
<!-- anki-hash: 24ab1e631d -->
<!-- anki-id: 1796868161618 -->
<!-- status: approved -->
Q: [Ch07 / Calibration] Solves differ from expected by 2 or more in a bucket. What is the right response?  
A: Flag the bucket and look for a cause. Do not move a dial yet.  
Extra: Per the rule, a dial moves only after the autopsy rules out category and discipline misses.
---
<!-- anki-mod: 1796868161 -->
<!-- anki-hash: a15730c253 -->
<!-- anki-id: 1796868161746 -->
<!-- status: approved -->
Q: [Ch07 / Calibration] Contrast: when do you move T_est, and when do you leave it alone?  
A: Move it one step when the median minutes are at least 2× or at most half of T_est and the times are real. Leave it when misses all hit the clock or the gap is scattered across categories.  
Extra: Clock-hit misses say nothing about true solve time, and scattered gaps point to categories rather than the estimate.
---
<!-- anki-mod: 1796868161 -->
<!-- anki-hash: e659e7ed2d -->
<!-- anki-id: 1796868161873 -->
<!-- status: approved -->
Q: [Ch07 / Calibration] Why is a median built from clock-stopped attempts only a lower bound on true time?  
A: The attempts were cut off at the clock, so the real solve times were at least that long.  
Extra: Treating the cutoff as the true time makes T_est look more accurate than it is.
---
<!-- anki-mod: 1796868162 -->
<!-- anki-hash: 71eab4afa2 -->
<!-- anki-id: 1796868162024 -->
<!-- status: approved -->
Q: [Ch07 / Calibration] Why is moving T_est and a category multiplier in the same review a mistake?  
A: If results improve or worsen, you cannot tell which change caused it.  
Extra: This is the reason for the invariant of one dial, one step, per bucket per review.
---
<!-- anki-mod: 1796868162 -->
<!-- anki-hash: 73a8c349fa -->
<!-- anki-id: 1796868162221 -->
<!-- status: approved -->
Q: [Ch07 / Calibration] Why must an updated estimate be re-scored into rates and the start order re-sorted?  
A: The start order is where the estimate changes behavior. An update that never reaches it is wasted.  
Extra: Calibration is only useful if it changes which challenge you open first.
---
<!-- anki-mod: 1796868162 -->
<!-- anki-hash: aa63e3437e -->
<!-- anki-id: 1796868162718 -->
<!-- status: approved -->
Q: [Ch07 / Calibration] Six of ten attempts failed. Does that show the method is broken?  
A: Not by itself. Check where the failures fell, since most may sit in the bucket built to fail.  
Extra: Aggregate failure counts hide bucket structure. The bucket's gap from expected is what matters.
---
<!-- anki-mod: 1796868162 -->
<!-- anki-hash: 4d5119f2f0 -->
<!-- anki-id: 1796868162852 -->
<!-- status: approved -->
Q: [Ch07 / Calibration] Transfer: a review ends with "everything is fine" and no reason. A second review ends with "hold, because only 2 attempts." Which is valid?  
A: The second. A review must end with a dial moved for a reason, or "hold" for a reason.  
Extra: An unexplained "fine" cannot be checked later, so it does not count as a review outcome.
---
<!-- anki-mod: 1796868162 -->
<!-- anki-hash: 1d9ffbccef -->
<!-- anki-id: 1796868162995 -->
<!-- status: approved -->
Q: [Ch07 / Calibration] You have 2 vivid misses in a bucket whose overall gap is under 2. Should you cut the category multiplier?  
A: No. Cutting a multiplier on 1 or 2 attempts reacts to vividness, not evidence. Look for one category with 3 or more attempts first.  
Extra: Both the small sample and the sub-2 gap argue for holding.
---
<!-- anki-mod: 1796868163 -->
<!-- anki-hash: a76c97cf37 -->
<!-- anki-id: 1796868163107 -->
<!-- status: approved -->
Q: [Ch07 / Solve-Log] In the 13-field row, which fields are predictions and which are observations?  
A: The 7 PRE fields are predictions and the 4 POST fields are observations. The other 2 are keys.  
Extra: Keeping them separate lets calibration compare what you predicted to what happened.
---
<!-- anki-mod: 1796868163 -->
<!-- anki-hash: f1c9a887df -->
<!-- anki-id: 1796868163236 -->
<!-- status: approved -->
Q: [Ch07 / Solve-Log] Why is a PRE field filled in after the outcome a problem?  
A: It is contaminated by hindsight, so calibration ends up measuring memory instead of prediction.  
Extra: This is why PRE fields are written before the attempt and never edited afterward.
---
<!-- anki-mod: 1796868163 -->
<!-- anki-hash: 9c952335e4 -->
<!-- anki-id: 1796868163362 -->
<!-- status: approved -->
Q: [Ch07 / Solve-Log] Why write a numeric kill criterion before the attempt starts?  
A: It removes the sunk-cost judgment from the tired moment, because the stop rule is already decided.  
Extra: A criterion you set mid-attempt tends to move to justify more time already spent.
---
<!-- anki-mod: 1796868163 -->
<!-- anki-hash: bae212ac6e -->
<!-- anki-id: 1796868163484 -->
<!-- status: approved -->
Q: [Ch07 / Solve-Log] A log row takes over 5 minutes to fill in. What do you change?  
A: Remove the field that no decision reads. Do not try to type faster.  
Extra: Each field with a downstream decision keeps the 5-minute rule enforceable, so slow rows mean unused fields.
---
<!-- anki-mod: 1796868163 -->
<!-- anki-hash: 4eab0a68a0 -->
<!-- anki-id: 1796868163615 -->
<!-- status: approved -->
Q: [Ch07 / Solve-Log] You have 2 rows in a bucket. Can you make a coarse-step update?  
A: No. Wait for roughly 10 rows per bucket [Inference].  
Extra: Two rows can't justify a coarse step, and the 10 figure is a working estimate rather than a derived threshold.
---
<!-- anki-mod: 1796868163 -->
<!-- anki-hash: 98be1059f5 -->
<!-- anki-id: 1796868163743 -->
<!-- status: approved -->
Q: [Ch07 / Solve-Log] When is the log reviewed, and what should the review end in?  
A: After each event and before the next. It ends in a scored decision, for example "change nothing, re-run next event, about 5 minutes."  
Extra: Every procedure here closes with a decision and a time estimate, even when the decision is to hold.
