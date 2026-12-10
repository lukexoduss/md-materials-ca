---
deck: Tech::CA-CTF::ctf_12_misc_jails_esoteric
tags: [weave, ch05]
status: draft
---

<!-- anki-mod: 1796868575 -->
<!-- anki-hash: a7ff80e124 -->
<!-- anki-id: 1796868575488 -->
<!-- status: approved -->
Q: [Ch05 / Cheapest-Experiment Heuristic] Why does a test that kills nothing on one outcome score zero, even if its other outcome is very likely?  
A: Because the score uses the *smaller* of the two kill counts, and that smaller count is zero.  
Extra: If one outcome leaves the alive set unchanged, you can get that outcome back having learned nothing, and likelihood doesn't prevent that.
---
<!-- anki-mod: 1796868575 -->
<!-- anki-hash: 18b2692a8d -->
<!-- anki-id: 1796868575616 -->
<!-- status: approved -->
Q: [Ch05 / Cheapest-Experiment Heuristic] What goes in the experiment ranking table, and when must you fill it in?  
A: Each candidate's human minutes, kills-if-YES, and kills-if-NO, written *before* running anything.  
Extra: Writing it first fixes your scoring before you've seen output you'd be tempted to rationalize.
---
<!-- anki-mod: 1796868575 -->
<!-- anki-hash: f20501dad9 -->
<!-- anki-id: 1796868575738 -->
<!-- status: approved -->
Q: [Ch05 / Cheapest-Experiment Heuristic] Two experiments kill the same number of hypotheses on their weaker outcome. Which runs first, and why?  
A: The cheaper one, because cheapest-first only applies when kill counts tie.  
Extra: Kill count dominates; cost is the tie-breaker, not the primary criterion.
---
<!-- anki-mod: 1796868575 -->
<!-- anki-hash: ce2e106a03 -->
<!-- anki-id: 1796868575862 -->
<!-- status: approved -->
Q: [Ch05 / Cheapest-Experiment Heuristic] Why must you recompute the ranking table after every result rather than follow the original order?  
A: Costs and payoffs change as the alive set shrinks, so the best next test may no longer be the one ranked second at the start.  
Extra: A test that once split five hypotheses may split zero among the two that remain.
---
<!-- anki-mod: 1796868576 -->
<!-- anki-hash: a69d451760 -->
<!-- anki-id: 1796868576003 -->
<!-- status: approved -->
Q: [Ch05 / Cheapest-Experiment Heuristic] "Run the test most likely to work" vs. "run the test with the best worst-case kill count": which does the heuristic endorse, and why?  
A: The best worst-case kill count, because a likely test can still fail silently and leave every hypothesis alive.  
Extra: Likelihood measures how often you win; elimination power measures what you learn when you don't.
---
<!-- anki-mod: 1796868576 -->
<!-- anki-hash: e261e0ec8f -->
<!-- anki-id: 1796868576139 -->
<!-- status: approved -->
Q: [Ch05 / Cheapest-Experiment Heuristic] Why do cheap triage outputs like `file -i` or a charset census score so high?  
A: Every possible outcome removes some category from the list, so both kill counts are nonzero.  
Extra: They cost seconds, and neither outcome is a wasted run.
---
<!-- anki-mod: 1796868576 -->
<!-- anki-hash: e6b8559a17 -->
<!-- anki-id: 1796868576260 -->
<!-- status: approved -->
Q: [Ch05 / Cheapest-Experiment Heuristic] A slow, thorough-looking tool can only confirm a hypothesis and teaches nothing when it fails. Where does it go in the ranking?  
A: Near the bottom, behind cheaper tests that kill on both outcomes.  
Extra: Thoroughness is irrelevant if failure leaves the alive set the same size.
---
<!-- anki-mod: 1796868576 -->
<!-- anki-hash: 0175841abe -->
<!-- anki-id: 1796868576386 -->
<!-- status: approved -->
Q: [Ch05 / Cheapest-Experiment Heuristic] An artifact shows 45 trailing whitespace characters. Why was treating this as the signal wrong?  
A: It turned out to be rotated indentation, so it was an odd-looking detail with no discriminating value.  
Extra: Oddness is not evidence; only a detail that splits the hypothesis list is.
---
<!-- anki-mod: 1796868576 -->
<!-- anki-hash: 45e77b2e24 -->
<!-- anki-id: 1796868576513 -->
<!-- status: approved -->
Q: [Ch05 / Compound Experiments] You hold three guesses and each seems to need its own test. What should you look for first?  
A: One measurement that all three guesses touch, so a single compound test can address them together.  
Extra: Artifacts are rich enough to answer several questions in one pass, so "one hypothesis, one test" wastes minutes.
---
<!-- anki-mod: 1796868576 -->
<!-- anki-hash: 69ba0b71c2 -->
<!-- anki-id: 1796868576635 -->
<!-- status: approved -->
Q: [Ch05 / Compound Experiments] What must be true of every printed line of a compound test's output?  
A: It maps to at least one row of the outcome table, and different outcomes mean different things to different hypotheses.  
Extra: A line that every hypothesis reads the same way discriminates nothing.
---
<!-- anki-mod: 1796868576 -->
<!-- anki-hash: b7052453ce -->
<!-- anki-id: 1796868576760 -->
<!-- status: approved -->
Q: [Ch05 / Compound Experiments] Why write the outcome table *before* running the compound script?  
A: So you can't reinterpret ambiguous output after the fact to fit whichever hypothesis you now favor.  
Extra: The table is a pre-commitment, and it keeps the test falsifiable.
---
<!-- anki-mod: 1796868576 -->
<!-- anki-hash: 556b853051 -->
<!-- anki-id: 1796868576885 -->
<!-- status: approved -->
Q: [Ch05 / Compound Experiments] A compound test confirms nothing but kills three of five guesses. Progress or failure?  
A: Progress. A test is measured by guesses eliminated, not guesses confirmed.  
Extra: Three fewer places to look cuts the remaining search space.
---
<!-- anki-mod: 1796868577 -->
<!-- anki-hash: 79709465f9 -->
<!-- anki-id: 1796868577019 -->
<!-- status: approved -->
Q: [Ch05 / Compound Experiments] A bundle contains one costly measurement and several cheap ones. How do you order the lines in the script?  
A: Cheap lines first, the costly one last.  
Extra: This stops one expensive measurement from hiding results the cheap lines would have given in seconds.
---
<!-- anki-mod: 1796868577 -->
<!-- anki-hash: 9c006acfc4 -->
<!-- anki-id: 1796868577142 -->
<!-- status: approved -->
Q: [Ch05 / Compound Experiments] Your file starts with a recognizable header such as `age-encryption.org/v1` or JPEG markers. What do you do before any other test?  
A: Read the header, since it can kill several guesses at no cost.  
Extra: A header identifies the format directly, so you don't have to infer it from behavior.
---
<!-- anki-mod: 1796868577 -->
<!-- anki-hash: 3e39caf6dd -->
<!-- anki-id: 1796868577264 -->
<!-- status: approved -->
Q: [Ch05 / Compound Experiments] A compound test returns a result that kills every hypothesis on your list. What is the correct move?  
A: Stop and rebuild the list from the five dimensions rather than patching the old one.  
Extra: When everything dies, the list's shared assumption was wrong, so the next guess will fail the same way.
---
<!-- anki-mod: 1796868577 -->
<!-- anki-hash: 35614f57f8 -->
<!-- anki-id: 1796868577386 -->
<!-- status: approved -->
Q: [Ch05 / Compound Experiments] How do you score a compound test against a single test?  
A: Total hypotheses eliminated per minute of writing *plus* running time.  
Extra: Writing the bundle costs minutes too, so a long script that kills two guesses may lose to a one-liner that kills two.
---
<!-- anki-mod: 1796868577 -->
<!-- anki-hash: 64dabb0f6c -->
<!-- anki-id: 1796868577517 -->
<!-- status: approved -->
Q: [Ch05 / Timeboxing] What do you write before an experiment, and what after it?  
A: Before, the box (time limit). After, the verdict: killed or parked.  
Extra: Writing both stops you from drifting past the limit or leaving a result unclassified.
---
<!-- anki-mod: 1796868577 -->
<!-- anki-hash: dce376bb16 -->
<!-- anki-id: 1796868577635 -->
<!-- status: approved -->
Q: [Ch05 / Timeboxing] "Everything above it on the list failed, so the next one must be right." What error is this?  
A: Treating the ranked list as exhaustive or as a chain.  
Extra: The list is a set of guesses made before evidence, so it may not contain the right answer at all.
---
<!-- anki-mod: 1796868577 -->
<!-- anki-hash: 7727f1f0a3 -->
<!-- anki-id: 1796868577764 -->
<!-- status: approved -->
Q: [Ch05 / Timeboxing] Contrast "killed" and "parked" for a negative result. Which one do you log when the negative is ambiguous?  
A: Parked. Killed means the hypothesis is ruled out; parked means the result was inconclusive.  
Extra: Logging an ambiguous negative as a kill removes the true answer from the alive set.
---
<!-- anki-mod: 1796868577 -->
<!-- anki-hash: 08162f2f9f -->
<!-- anki-id: 1796868577890 -->
<!-- status: approved -->
Q: [Ch05 / Timeboxing] When may you extend an expired box, and by how much?  
A: Only once, only with a named new observation, and at half the original length.  
Extra: "Feels close" is not an observation, and it's how a 10-minute box becomes an hour.
---
<!-- anki-mod: 1796868578 -->
<!-- anki-hash: b8f1996d18 -->
<!-- anki-id: 1796868578013 -->
<!-- status: approved -->
Q: [Ch05 / Timeboxing] You hit two dead ends. What does the rule say to rebuild: the next line of the list or the whole set?  
A: The whole set.  
Extra: Two failures from one list suggest the list's premise is wrong, and testing the next line only repeats that premise.
---
<!-- anki-mod: 1796868578 -->
<!-- anki-hash: f72cb7c8dd -->
<!-- anki-id: 1796868578138 -->
<!-- status: approved -->
Q: [Ch05 / Timeboxing] You re-triage after two dead ends and produce no new hypothesis. Did the re-triage happen?  
A: No. A re-triage that yields no new hypothesis hasn't happened.  
Extra: It has to change your picture of the artifact, not repeat the old one.
---
<!-- anki-mod: 1796868578 -->
<!-- anki-hash: 8d46303c06 -->
<!-- anki-id: 1796868578269 -->
<!-- status: approved -->
Q: [Ch05 / Timeboxing] You extract an inner file from a challenge archive. Do you continue the old ranked list or start over?  
A: Start over, because every extracted artifact is a new triage.  
Extra: The inner file has its own true format and its own end-of-file contents, which the outer file's triage said nothing about.
---
<!-- anki-mod: 1796868578 -->
<!-- anki-hash: f5ef7bff96 -->
<!-- anki-id: 1796868578386 -->
<!-- status: approved -->
Q: [Ch05 / Timeboxing] Your triage checked the head of the file and called it done. What did it miss?  
A: The end of the file and the true format, since triage that never checks them is incomplete.  
Extra: Appended data and magic bytes that disagree with the extension are common places for hidden payloads.
---
<!-- anki-mod: 1796868578 -->
<!-- anki-hash: c37f3fff98 -->
<!-- anki-id: 1796868578537 -->
<!-- status: approved -->
Q: [Ch05 / Worked Cycle] You have a cold file with no category. What runs first, before any guess?  
A: The census (E1).  
Extra: Guessing before the census spends experiments on a hypothesis space you haven't measured.
---
<!-- anki-mod: 1796868578 -->
<!-- anki-hash: 00b64d5e56 -->
<!-- anki-id: 1796868578672 -->
<!-- status: approved -->
Q: [Ch05 / Worked Cycle] Contrast an alphabet that matches a named esolang exactly with one that has fewer symbols than the language needs. What do you do in each case?  
A: Exact match: paste it into an interpreter. Fewer symbols: expect a lossy map and build a known-plaintext baseline.  
Extra: A missing symbol means the encoding collapsed distinct operations, so the interpreter can't recover them directly.
---
<!-- anki-mod: 1796868578 -->
<!-- anki-hash: 53d53f580f -->
<!-- anki-id: 1796868578785 -->
<!-- status: approved -->
Q: [Ch05 / Worked Cycle] What counts as a "dead end" under the two-dead-end rule?  
A: A committed lead that has been killed.  
Extra: An experiment that only kills non-lead hypotheses is useful but doesn't count, so it doesn't trigger the rule.
---
<!-- anki-mod: 1796868578 -->
<!-- anki-hash: 3d43b06c89 -->
<!-- anki-id: 1796868578910 -->
<!-- status: approved -->
Q: [Ch05 / Worked Cycle] An experiment fails, you tweak it and it fails the *same* way. What does that tell you, and what do you do?  
A: Nothing new. A failure that doesn't move is zero information, so switch to a different experiment type.  
Extra: Repeating the same experiment type samples the same wrong assumption again.
---
<!-- anki-mod: 1796868579 -->
<!-- anki-hash: 7b47385db6 -->
<!-- anki-id: 1796868579038 -->
<!-- status: approved -->
Q: [Ch05 / Worked Cycle] You get a flag-shaped output on your first attempt. Why isn't that enough to stop?  
A: It needs a tie-break, since the first flag-shaped output can be a decoy or a lossy-map artifact.  
Extra: Flag format is easy to match by accident; independent confirmation is not.
---
<!-- anki-mod: 1796868579 -->
<!-- anki-hash: 2016d4d37b -->
<!-- anki-id: 1796868579166 -->
<!-- status: approved -->
Q: [Ch05 / Worked Cycle] The flag matched and you solved the challenge. Why still close the ledger?  
A: Because a match doesn't mean the route was efficient, and the ledger shows which tests earned their cost.  
Extra: Skipping the review means repeating the same wasteful ordering on the next challenge.
---
<!-- anki-mod: 1796868579 -->
<!-- anki-hash: 94157f468e -->
<!-- anki-id: 1796868579291 -->
<!-- status: approved -->
Q: [Ch05 / Worked Cycle] A displayed decoded string wraps across lines. Is the line break part of the data?  
A: No. Display wrapping is not data.  
Extra: Counting or splitting on wrapped lines would corrupt length checks and decoding.
---
<!-- anki-mod: 1796868579 -->
<!-- anki-hash: b1d44d86d5 -->
<!-- anki-id: 1796868579412 -->
<!-- status: approved -->
Q: [Ch05 / Worked Cycle] An interpreter throws an error. Which part of the error tells you more, the wording or the location?  
A: The location, since it shows where the program's structure broke.  
Extra: Wording is generic and tempts you to guess a cause, while the position points to the specific symbol or token to investigate.
---
<!-- anki-mod: 1796868579 -->
<!-- anki-hash: 2babe68816 -->
<!-- anki-id: 1796868579537 -->
<!-- status: approved -->
Q: [Ch05 / Worked Cycle] Why is treating the cycle as a fallback for when your first guess fails a mistake?  
A: The cycle is the method from the start: census, ranked tests, timeboxes, and verdicts apply from the first command.  
Extra: Starting with a guess skips the census, so the guess runs against an unmeasured space.
---
<!-- anki-mod: 1796868579 -->
<!-- anki-hash: 095eb6e4fb -->
<!-- anki-id: 1796868579683 -->
<!-- status: approved -->
Q: [Ch05 / Spiral → ch04.it02, ch03.it01] Why was H4 (jail/service) parked rather than tested in the worked case?  
A: No signal triggered it. A stateful puzzle would have shown a host and prompt, and none appeared.  
Extra: Parking cost nothing, and that's the point of ranking by cost against evidence.
---
<!-- anki-mod: 1796868579 -->
<!-- anki-hash: 07851efe98 -->
<!-- anki-id: 1796868579809 -->
<!-- status: approved -->
Q: [Ch05 / Spiral → ch02.it01] How does Mind Boggle's hex-then-Base64 layering connect to ch05's census-first approach?  
A: It's a nested-encoding chain, and the charset census identifies each layer in turn.  
Extra: Each layer's alphabet tells you the next decoder without guessing.
---
<!-- anki-mod: 1796868579 -->
<!-- anki-hash: 73293d847d -->
<!-- anki-id: 1796868579936 -->
<!-- status: approved -->
Q: [Ch05 / Transfer] You get an unknown blob that could be an image carrier, an encrypted file, or an esolang source. Name one cheap test that splits all three.  
A: Check the header bytes and character set together, for example with `file -i` plus a charset census.  
Extra: Magic bytes separate image from non-image, high-entropy binary points to encryption, and a small printable alphabet points to esolang.
---
<!-- anki-mod: 1796868580 -->
<!-- anki-hash: 5402c90da1 -->
<!-- anki-id: 1796868580060 -->
<!-- status: approved -->
Q: [Ch05 / Transfer] Suppose you have five live hypotheses and a 3-minute test that kills two on YES and one on NO, vs. a 1-minute test that kills three on YES and zero on NO. Which goes first?  
A: The 3-minute test, because its score is min(2,1)/3 ≈ 0.33 while the 1-minute test scores 0.  
Extra: The cheap test can't kill anything on NO, so its worst case is learning nothing.
