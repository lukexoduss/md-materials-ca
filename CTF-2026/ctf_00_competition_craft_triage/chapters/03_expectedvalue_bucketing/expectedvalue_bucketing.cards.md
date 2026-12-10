---
deck: Tech::CA-CTF::ctf_00_competition_craft_triage
tags: [weave, ch03]
status: draft
---

<!-- anki-mod: 1796868146 -->
<!-- anki-hash: 9b5dc3809e -->
<!-- anki-id: 1796868146389 -->
<!-- status: approved -->
Q: [Ch3 / Scoreboard signals] In a dynamic-scoring event, why is it double-counting to treat "low solves" and "high points" as two separate hard signals?  
A: Points fall as solves rise, so points are just the solve count rescaled. They are one signal read twice.  
Extra: A hand-set value (`value: 1`) breaks this link, because it is the author's judgment rather than a function of solves.
---
<!-- anki-mod: 1796868146 -->
<!-- anki-hash: 9777bebe08 -->
<!-- anki-id: 1796868146521 -->
<!-- status: approved -->
Q: [Ch3 / Scoreboard signals] In a static-scoring event, what do the points tell you about difficulty, and what is your only real evidence?  
A: Points are only the author's prior. Solve counts are your only evidence.  
Extra: Nothing in a static event pushes points to track how the field actually performed.
---
<!-- anki-mod: 1796868146 -->
<!-- anki-hash: b082cbb7bd -->
<!-- anki-id: 1796868146639 -->
<!-- status: approved -->
Q: [Ch3 / Scoreboard signals] Why must $p$ come from same-event solves divided by that event's $N$, not from a point value or solve count borrowed from another event?  
A: Points are scaled by the event's own formula and field size, so cross-event numbers don't share a scale.  
Extra: A challenge with 40 solves is hard in a 200-team field and easy in a 4,000-team one.
---
<!-- anki-mod: 1796868146 -->
<!-- anki-hash: ebd04504f5 -->
<!-- anki-id: 1796868146768 -->
<!-- status: approved -->
Q: [Ch3 / Scoreboard signals] The scoreboard shows 14 solves but doesn't show $N$. What do you use, and how do you record $p$?  
A: Use the sanity-check flag as a proxy for $N$ and tag $p$ as `likely` or `guess`.  
Extra: Recording confidence keeps a proxy-based $p$ from being mistaken for a measured one in the later autopsy.
---
<!-- anki-mod: 1796868146 -->
<!-- anki-hash: 09ffa912be -->
<!-- anki-id: 1796868146896 -->
<!-- status: approved -->
Q: [Ch3 / Grid snapping] A fraction of 0.02 snaps to $p = 0$. Why do you spend no more time on it?  
A: Under 0.025 it is closer to 0 than to the lowest nonzero grid step (0.05), so $EV = 0$.  
Extra: More minutes on a zero-EV item can't beat any positive-EV alternative.
---
<!-- anki-mod: 1796868147 -->
<!-- anki-hash: f1e90d8233 -->
<!-- anki-id: 1796868147036 -->
<!-- status: approved -->
Q: [Ch3 / Grid cliff] At 100 points, a challenge's fraction is 0.17 and another's is 0.18. Why can they land in very different places, and what do you do?  
A: The grid's boundary near 0.175 splits them into $p = 0.1$ and $p = 0.25$, so $EV$ goes from 10 to 25. Because they straddle a boundary, treat them as tied.  
Extra: The cliff comes from the coarse grid, not from any real difference between the challenges.
---
<!-- anki-mod: 1796868147 -->
<!-- anki-hash: f74d6a9368 -->
<!-- anki-id: 1796868147159 -->
<!-- status: approved -->
Q: [Ch3 / Young challenges] A 48-hour event's first solve on a challenge was 3 hours ago, and it has 2 solves. What do you do to $p$, and why?  
A: Nudge $p$ up one grid step and mark it `young`. A tenth of the event is 4.8 hours, so 3 hours is under that.  
Extra: A low count is evidence of difficulty only if the challenge is neither unattractive nor young; a young one hasn't had time to accumulate solves.
---
<!-- anki-mod: 1796868147 -->
<!-- anki-hash: 9c391f36f7 -->
<!-- anki-id: 1796868147312 -->
<!-- status: approved -->
Q: [Ch3 / Velocity] What question does velocity ($\text{solves} \div \text{hours since first solve}$) answer that raw solve count can't?  
A: It separates "few solves because it's hard" from "few solves because it's recent."  
Extra: Two challenges with 3 solves can differ a lot if one opened at hour 1 and the other at hour 30.
---
<!-- anki-mod: 1796868147 -->
<!-- anki-hash: d76651be47 -->
<!-- anki-id: 1796868147445 -->
<!-- status: approved -->
Q: [Ch3 / Scoreboard signals] Counts are hidden on the board. What is the fallback, and why can't you just guess $p$ from points?  
A: Fall back on the statement signals (ch03.it02). In a dynamic event, points are derived from the same hidden counts, and in a static one they are only the author's prior.  
Extra: When counts are hidden, points either hide the same information or carry no field evidence at all.
---
<!-- anki-mod: 1796868147 -->
<!-- anki-hash: 958de9dae8 -->
<!-- anki-id: 1796868147570 -->
<!-- status: approved -->
Q: [Ch3 / Statement signals] Why do backstory, statement length, point value and "cross-type size" earn no grid step?  
A: They describe the author's style and taste, not the work the solver must do.  
Extra: Only a cue that names a doable thing or a count changes the work, so only those move $p$ and $T_{\text{est}}$.
---
<!-- anki-mod: 1796868147 -->
<!-- anki-hash: ebbbd56695 -->
<!-- anki-id: 1796868147685 -->
<!-- status: approved -->
Q: [Ch3 / Statement signals] A challenge ships its source. Why does that lower $T_{\text{est}}$ but not make it trivial?  
A: Source removes discovery (finding the structure or bug) but not inversion (building the exploit or solving the logic).  
Extra: Step $T_{\text{est}}$ down one rung on the (15, 30, 60, 120, 240) ladder; don't treat the challenge as solved.
---
<!-- anki-mod: 1796868147 -->
<!-- anki-hash: 256ffcefe6 -->
<!-- anki-id: 1796868147819 -->
<!-- status: approved -->
Q: [Ch3 / Statement signals] Why is "stripped binary" a step-up cue, and how do you confirm it?  
A: Stripping removes function and symbol names, so recovery work is added. `file` reports it as stripped and `nm` confirms there are no symbols.  
Extra: This is the same file type as an unstripped binary, but the work is different, so it earns a different step.
---
<!-- anki-mod: 1796868147 -->
<!-- anki-hash: a52f036207 -->
<!-- anki-id: 1796868147967 -->
<!-- status: approved -->
Q: [Ch3 / Statement signals] A challenge has no cue pointing either way. Why is tagging it "medium" wrong, and what do you do instead?  
A: A missing cue is not evidence of "easy" or "medium". Use the default $T_{\text{est}} = 60$, tag it `guess`, and revisit it.  
Extra: Treating silence as a signal turns your ignorance into a confident bucket.
---
<!-- anki-mod: 1796868148 -->
<!-- anki-hash: 280a0ec80f -->
<!-- anki-id: 1796868148085 -->
<!-- status: approved -->
Q: [Ch3 / Conflicting cues] A challenge has one cue that makes it easier and one that makes it harder. What is the procedure?  
A: Widen $T_{\text{est}}$, run one probe, and re-triage.  
Extra: Opposed cues mean the estimate is uncertain, so a cheap probe is worth more than a point estimate.
---
<!-- anki-mod: 1796868148 -->
<!-- anki-hash: 71dbe2728c -->
<!-- anki-id: 1796868148215 -->
<!-- status: approved -->
Q: [Ch3 / Evidence precedence] You have a scoreboard base rate for a challenge and a statement-only guess for $p$. Which wins, and why?  
A: The scoreboard base rate wins, because it reflects real attempts by the field and the statement guess is [Inference].  
Extra: The statement cues refine an estimate when no real base rate exists.
---
<!-- anki-mod: 1796868148 -->
<!-- anki-hash: 4ba73a982f -->
<!-- anki-id: 1796868148342 -->
<!-- status: approved -->
Q: [Ch3 / Notes] Why write one line per challenge (category, confidence | cue → step | $p$ | $T_{\text{est}}$ | rate) during triage?  
A: Chapter 7's autopsy compares the notes with what actually happened, and an estimate you didn't write down can't be audited.  
Extra: Without the line, hindsight rewrites what you thought you believed.
---
<!-- anki-mod: 1796868148 -->
<!-- anki-hash: 2f93f02ea1 -->
<!-- anki-id: 1796868148470 -->
<!-- status: approved -->
Q: [Ch3 / EV vs rate] Challenge X: 100 points, $p = 0.5$, $T_{\text{est}} = 240$. Challenge Y: 30 points, $p = 0.5$, $T_{\text{est}} = 15$. Which do you prefer, and why not by EV?  
A: Y. Its rate is 30 × 0.5 ÷ 15 = 1.0 points/min against X's ≈ 0.21. X has the larger EV (50 vs 15), but EV ignores time.  
Extra: Buckets come only from the rate threshold, because your scarce resource is minutes, not points.
---
<!-- anki-mod: 1796868148 -->
<!-- anki-hash: f2403b59d2 -->
<!-- anki-id: 1796868148591 -->
<!-- status: approved -->
Q: [Ch3 / Team fit] Why is fit $f$ set per category using the best person's honest level, not the team average?  
A: A challenge needs one capable solver, and one expert at the keyboard beats a blended average.  
Extra: Averaging a strong pwner with two non-pwners understates your real pwn capability.
---
<!-- anki-mod: 1796868148 -->
<!-- anki-hash: 88c8997446 -->
<!-- anki-id: 1796868148718 -->
<!-- status: approved -->
Q: [Ch3 / Team fit] What goes wrong if you set $f = 1.0$ for every category "because we're all-rounders"?  
A: The multiplier stops discriminating, so buckets reflect only the field estimate and ignore your actual team's strengths and weaknesses.  
Extra: A uniform multiplier discards the one input that makes the buckets yours rather than the field's.
---
<!-- anki-mod: 1796868148 -->
<!-- anki-hash: ababafc984 -->
<!-- anki-id: 1796868148835 -->
<!-- status: approved -->
Q: [Ch3 / Buckets] More than half your challenges land in bucket D. What do you do, and what must you not do?  
A: Check each multiplier against the team matrix. Do not tune the numbers to clear the trigger.  
Extra: Tuning to escape the trigger adjusts the symptom while the estimate stays unreliable.
---
<!-- anki-mod: 1796868148 -->
<!-- anki-hash: 88ef8fd0b3 -->
<!-- anki-id: 1796868148961 -->
<!-- status: approved -->
Q: [Ch3 / Buckets] What does bucket D mean, and what is the misreading?  
A: D means "not now", and it gets re-read whenever a cue changes. The misreading is "impossible."  
Extra: A hint release, a new solve or a new cue can change $p$ or $T_{\text{est}}$ and move an item out of D.
---
<!-- anki-mod: 1796868149 -->
<!-- anki-hash: ce98a0233c -->
<!-- anki-id: 1796868149089 -->
<!-- status: approved -->
Q: [Ch3 / Thresholds] Why must you state your threshold values (1.0, 0.5, 0.15 points/min) alongside your buckets?  
A: Rate is in points per minute, so the cutoffs only mean something relative to the board's point scale (here, roughly 100 points).  
Extra: Unstated thresholds make buckets non-comparable across boards and unauditable afterwards.
---
<!-- anki-mod: 1796868149 -->
<!-- anki-hash: 8edb30f20c -->
<!-- anki-id: 1796868149226 -->
<!-- status: approved -->
Q: [Ch3 / 25-in-10 pass] Why run pass 1 on every item before probing any single one?  
A: A probe spends the time budget and anchors your estimates on whatever you probed. A full pass first gives every item the same shallow look.  
Extra: If six minutes pass first, freeze the unprocessed items as C rather than rushing them.
---
<!-- anki-mod: 1796868149 -->
<!-- anki-hash: 360fdb6329 -->
<!-- anki-id: 1796868149366 -->
<!-- status: approved -->
Q: [Ch3 / 25-in-10 pass] A challenge feels easy because of its story or folder name. What do you check instead of trusting that?  
A: Check the file size, the file type and whether source is present.  
Extra: "It felt easy" is an anchor, not evidence; only the artifact shows what the work will be.
---
<!-- anki-mod: 1796868149 -->
<!-- anki-hash: 013aba7d78 -->
<!-- anki-id: 1796868149492 -->
<!-- status: approved -->
Q: [Ch3 / Evaluation] Why save the bucket table before revealing solves?  
A: A saved table can't be edited in hindsight, so it is a true prediction to score. Edits after seeing results make the table look better than it was.  
Extra: Compare it with a shuffle baseline of the same bucket sizes to see whether the ordering beats chance.
---
<!-- anki-mod: 1796868149 -->
<!-- anki-hash: 796dc896da -->
<!-- anki-id: 1796868149620 -->
<!-- status: approved -->
Q: [Ch3 / Evaluation] Why score the field estimate first and apply team fit afterwards?  
A: It isolates the scoreboard and statement signals, so misses point to bad signals and not to a wrong team multiplier.  
Extra: Mixing the two in one score would make every miss ambiguous.
---
<!-- anki-mod: 1796868149 -->
<!-- anki-hash: d11e3a575e -->
<!-- anki-id: 1796868149750 -->
<!-- status: approved -->
Q: [Ch3 / Evaluation] Your bucket table misses on two challenges. Why is "the table was worthless" the wrong conclusion?  
A: A miss is a lead to a specific bad signal, which you can trace through your notes.  
Extra: Misses in unrelated categories would be noise; misses sharing a cue indicate a signal to fix.
---
<!-- anki-mod: 1796868149 -->
<!-- anki-hash: 959b94c12b -->
<!-- anki-id: 1796868149901 -->
<!-- status: approved -->
Q: [Ch3 / Evaluation] You adjust a triage rule until it beats your old results on the archive you read it from. Why isn't that proof it works?  
A: A rule that improves on the data used to write it has not been tested. It may be fitted to quirks of that archive.  
Extra: The four illustrated cases are [Inference] until the rule is scored on a board you haven't seen.
