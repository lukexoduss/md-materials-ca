---
deck: Tech::CA-CTF::ctf_00_competition_craft_triage
tags: [weave, ch05]
status: draft
---

<!-- anki-mod: 1796868153 -->
<!-- anki-hash: 87113b69df -->
<!-- anki-id: 1796868153071 -->
<!-- status: approved -->
Q: [Ch5 / Timebox Rule] The box is $k \times T_{est}$. Why is it a *ceiling* and not a target?  
A: A solve that arrives early should be submitted immediately so the leftover time goes to the next-best challenge.  
Extra: Treating the box as a budget to spend ("I'll use the whole box") burns the time that the forward-rate comparison says is worth more elsewhere.
---
<!-- anki-mod: 1796868153 -->
<!-- anki-hash: 8b8449be86 -->
<!-- anki-id: 1796868153210 -->
<!-- status: approved -->
Q: [Ch5 / Timebox Rule] Why is $k$ = 1.5 for buckets A and C but 2 for bucket B?  
A: B challenges carry higher estimate uncertainty, so a proportionally larger overrun margin is tolerated before the stop fires.  
Extra: Boundary condition: $k$ widens the box to absorb estimation error, never to excuse a stall.
---
<!-- anki-mod: 1796868153 -->
<!-- anki-hash: 95ee025796 -->
<!-- anki-id: 1796868153336 -->
<!-- status: approved -->
Q: [Ch5 / Timebox Rule] "I'm close" versus "my fresh $p_{now}$ is 0.4 with 20 minutes left." Which counts at the stop time, and why?  
A: Only the forward numbers ($p_{now}$, points, $T_{remaining}$, best alternative) count, because "I'm close" carries no evidence of remaining distance.  
Extra: Past effort is sunk, and only future expected rate can justify continuing.
---
<!-- anki-mod: 1796868153 -->
<!-- anki-hash: 3b372ae946 -->
<!-- anki-id: 1796868153465 -->
<!-- status: approved -->
Q: [Ch5 / Timebox Rule] The clock hits the stop time and you feel one more minute would finish it. What does the rule tell you to do?  
A: Compute the fresh rate from forward numbers and compare it to the best alternative, with no extension granted by default.  
Extra: "Just a bit longer" is an edit to the criterion in disguise, so it must pass the same forward-rate test as any other continuation.
---
<!-- anki-mod: 1796868153 -->
<!-- anki-hash: e7ab25223a -->
<!-- anki-id: 1796868153617 -->
<!-- status: approved -->
Q: [Ch5 / Timebox Rule] Why keep every written timebox line even after the challenge is solved or killed?  
A: Chapter 7's autopsy template reads them back, so they are the raw data for diagnosing your own estimation and abandon errors.  
Extra: A line that was never recorded cannot be audited later.
---
<!-- anki-mod: 1796868153 -->
<!-- anki-hash: 454621c84a -->
<!-- anki-id: 1796868153747 -->
<!-- status: approved -->
Q: [Ch5 / Progress vs Activity] What is the definition of *progress*, and why does "I ran three more tools" not qualify?  
A: Progress is a new fact about the artifact that narrows hypotheses or names a concrete next probe. Running tools is activity, which only counts if it yields such a fact.  
Extra: Effort and tool usage are facts about you, while progress is a fact about the file.
---
<!-- anki-mod: 1796868153 -->
<!-- anki-hash: a73c4608bf -->
<!-- anki-id: 1796868153865 -->
<!-- status: approved -->
Q: [Ch5 / Progress vs Activity] Why do cheap probes (`file`, `xxd | head`, size vs end of image) tend to beat specialized tools early in a stalled challenge?  
A: They kill wrong hypotheses faster, because each one gives a discriminating observation at near-zero cost.  
Extra: A specialized tool is only worth its setup cost once a cue has selected it.
---
<!-- anki-mod: 1796868153 -->
<!-- anki-hash: 1f9837ce63 -->
<!-- anki-id: 1796868153987 -->
<!-- status: approved -->
Q: [Ch5 / Progress vs Activity] How does a hypothesis connect to an observation in a way that makes a "kill" possible?  
A: A hypothesis predicts a capacity or a shape, so an observation either matches that prediction or removes the hypothesis.  
Extra: Example: if the hypothesis predicts payload bits in the low bits and the observed bits are all zero, the hypothesis dies.
---
<!-- anki-mod: 1796868154 -->
<!-- anki-hash: a63226e391 -->
<!-- anki-id: 1796868154111 -->
<!-- status: approved -->
Q: [Ch5 / Progress vs Activity] Tool-hopping versus re-running the same step: how do these two rabbit-hole signatures differ?  
A: Tool-hopping picks a tool by habit rather than by a cue from the artifact, while re-running repeats a step whose output was already predictable.  
Extra: Both produce activity without a new fact, and the third signature, widening scope, swaps the file for reading about the topic.
---
<!-- anki-mod: 1796868154 -->
<!-- anki-hash: 6d30a9513f -->
<!-- anki-id: 1796868154235 -->
<!-- status: approved -->
Q: [Ch5 / Progress vs Activity] Why does the pre-committed rule "two consecutive checkpoints with no new fact means stop and re-triage" beat judging by feel?  
A: Feeling busy hides a stall, while the rule fires on an observable absence of new facts. In the worked log it fires at minute 30, not 45.  
Extra: A rule fixed in advance does not depend on your in-the-moment sense of momentum.
---
<!-- anki-mod: 1796868154 -->
<!-- anki-hash: 72af1d95f7 -->
<!-- anki-id: 1796868154370 -->
<!-- status: approved -->
Q: [Ch5 / Progress vs Activity] You tested an LSB hypothesis and got a negative. When can you legitimately call it a kill?  
A: Only if the test matched how the data could actually be stored (all three channels, correct order). Otherwise you killed only the hypothesis as tested.  
Extra: A badly specified test turns a negative into a false kill and discards a live hypothesis.
---
<!-- anki-mod: 1796868154 -->
<!-- anki-hash: 71a4931f1c -->
<!-- anki-id: 1796868154481 -->
<!-- status: approved -->
Q: [Ch5 / Progress vs Activity] Does a stop trigger mean you abandon the challenge permanently?  
A: No. Stopping means re-triage (reclassify, rebucket, reorder), and the challenge can re-enter the queue.  
Extra: The stop ends the current spend of time, not the challenge's eligibility.
---
<!-- anki-mod: 1796868154 -->
<!-- anki-hash: 8e6252cfc2 -->
<!-- anki-id: 1796868154619 -->
<!-- status: approved -->
Q: [Ch5 / Kill, Park, or Hand Off] The timebox expires. What must you do *before* choosing kill, park, or hand off, and why?  
A: Write the note, because the note is the asset and every exit ends in one.  
Extra: Writing first also forces you to find out whether you can name a next probe, which the exit choice depends on.
---
<!-- anki-mod: 1796868154 -->
<!-- anki-hash: c212605103 -->
<!-- anki-id: 1796868154742 -->
<!-- status: approved -->
Q: [Ch5 / Kill, Park, or Hand Off] You cannot state the next probe as one runnable line. Which exit applies, and why?  
A: Kill, because with no concrete next probe there is nothing to hand off or to resume later.  
Extra: Park and hand off both depend on a probe someone can execute cold.
---
<!-- anki-mod: 1796868154 -->
<!-- anki-hash: 34a4449614 -->
<!-- anki-id: 1796868154868 -->
<!-- status: approved -->
Q: [Ch5 / Kill, Park, or Hand Off] You have a named probe and a teammate whose expected rate beats the queue's best. Which exit, and what must happen visibly?  
A: Hand off, and move the claim visibly on the board.  
Extra: An unmoved claim leaves a teammate blocked or two people duplicating the work.
---
<!-- anki-mod: 1796868154 -->
<!-- anki-hash: 692dc0744d -->
<!-- anki-id: 1796868154994 -->
<!-- status: approved -->
Q: [Ch5 / Kill, Park, or Hand Off] Park versus kill when you have a named probe, nobody beats the queue, and no trigger exists. Which applies, and why?  
A: Kill, because a park without an observable re-entry trigger is a kill that never admits it.  
Extra: A trigger that cannot be seen on the board or in chat is not a trigger.
---
<!-- anki-mod: 1796868155 -->
<!-- anki-hash: d4517b6241 -->
<!-- anki-id: 1796868155111 -->
<!-- status: approved -->
Q: [Ch5 / Kill, Park, or Hand Off] Why is a hand-off note held to the standard "a stranger can run the first probe within 2 minutes"?  
A: A cold reader has none of your context, so the note must carry everything needed to act, which makes it a re-readable asset.  
Extra: Contrast: explaining out loud is lossy and cannot be re-read.
---
<!-- anki-mod: 1796868155 -->
<!-- anki-hash: 281483d984 -->
<!-- anki-id: 1796868155244 -->
<!-- status: approved -->
Q: [Ch5 / Kill, Park, or Hand Off] A parked challenge comes back after its trigger fires. Why does it get a fresh timebox instead of resuming the old clock?  
A: The old clock was already spent. A fresh box restores a valid ceiling, so the re-entry is judged on a new forward-rate comparison.  
Extra: Resuming an expired clock would smuggle the earlier overrun back in as a sunk cost.
---
<!-- anki-mod: 1796868155 -->
<!-- anki-hash: ff16d7e82b -->
<!-- anki-id: 1796868155358 -->
<!-- status: approved -->
Q: [Ch5 / Kill, Park, or Hand Off] Misconception check: does "kill" mean you throw the notes away?  
A: No. A kill still writes a KILLED note, and the note stays as an asset.  
Extra: A KILLED note records what was tested, so nobody repeats it, and Chapter 7 reuses it.
---
<!-- anki-mod: 1796868155 -->
<!-- anki-hash: 0cd9da307a -->
<!-- anki-id: 1796868155482 -->
<!-- status: approved -->
Q: [Ch5 / Kill, Park, or Hand Off] Your tool produced no output on a hypothesis. Should you mark the hypothesis dead?  
A: No. A silent tool is not a dead hypothesis, so mark it UNTESTED.  
Extra: This applies the same rule as the LSB case: a kill requires a discriminating observation, and silence is not one.
---
<!-- anki-mod: 1796868155 -->
<!-- anki-hash: b3df70b267 -->
<!-- anki-id: 1796868155610 -->
<!-- status: approved -->
Q: [Ch5 / Transfer] You are 5 minutes past your stop time, have a named one-line probe, and your teammate has a fresh 2-point easy challenge. How do you decide?  
A: Write the note, then compare forward rates. If the teammate's rate beats the queue's best, hand off with a visible claim move. If nobody beats it and a visible trigger exists, park. Otherwise kill.  
Extra: This is the full decision tree, applied only to forward numbers.
---
<!-- anki-mod: 1796868155 -->
<!-- anki-hash: e0c8b2a34b -->
<!-- anki-id: 1796868155737 -->
<!-- status: approved -->
Q: [Ch5 / Transfer] Mid-solve you notice you have changed your stop condition from "no new fact by 14:30" to "no new fact by 14:50." Which rule did you break, and what do you do now?  
A: You edited the criterion after starting, so re-triage now rather than continuing under the new line.  
Extra: The decision trigger is "never negotiate with the clock," and a moved deadline is exactly that negotiation.
