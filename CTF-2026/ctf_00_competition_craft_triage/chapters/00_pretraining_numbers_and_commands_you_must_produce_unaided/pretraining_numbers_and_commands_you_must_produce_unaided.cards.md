---
deck: Tech::CA-CTF::ctf_00_competition_craft_triage
tags: [weave, ch00]
status: draft
---

<!-- anki-mod: 1796868135 -->
<!-- anki-hash: 8fb7a3688a -->
<!-- anki-id: 1796868135360 -->
<!-- status: approved -->
Q: [Ch00 / EV and Points per Hour] Write the two formulas that turn a guess `p` into a number you can rank cards by.  
A: EV = p × points, then Rate = EV × 60 ÷ minutes.  
Extra: EV says what a card is worth, but only the rate says what it is worth per hour of your limited clock.
---
<!-- anki-mod: 1796868135 -->
<!-- anki-hash: e77a796f22 -->
<!-- anki-id: 1796868135492 -->
<!-- status: approved -->
Q: [Ch00 / EV and Points per Hour] Compute the rate, unaided: p = 0.25, 200 points, 40 minutes.  
A: EV = 50, so rate = 50 × 60 ÷ 40 = 75 points/hour.  
Extra: Doing the EV step first keeps the arithmetic small enough to run in your head mid-event.
---
<!-- anki-mod: 1796868135 -->
<!-- anki-hash: c45f88810b -->
<!-- anki-id: 1796868135620 -->
<!-- status: approved -->
Q: [Ch00 / EV and Points per Hour] Card A: 100 pts, p = 0.5, 30 min. Card B: 300 pts, p = 0.1, 60 min. Which do you attack first, and why does ranking by points mislead?  
A: A first. Its rate is 100 pts/hr (EV 50) against B's 30 pts/hr (EV 30), even though B has triple the points.  
Extra: Points ignore both the odds and the time, and the rate captures both.
---
<!-- anki-mod: 1796868135 -->
<!-- anki-hash: a0d7b7637a -->
<!-- anki-id: 1796868135765 -->
<!-- status: approved -->
Q: [Ch00 / EV and Points per Hour] Two cards both have EV = 50, but one takes 30 minutes and the other 120. Why is "equal EV" not "equal value"?  
A: Their rates are 100 and 25 pts/hr, so the fast card is four times better.  
Extra: EV is blind to time, and time is the scarce resource in a competition.
---
<!-- anki-mod: 1796868135 -->
<!-- anki-hash: a2e6a1c4a1 -->
<!-- anki-id: 1796868135891 -->
<!-- status: approved -->
Q: [Ch00 / EV and Points per Hour] What is the ceiling check, and what does it let you do?  
A: Compute points ÷ hours, which is the best rate the card could have even if p were 1. If that is below a rival's rate, kill the card without estimating p.  
Extra: It is a cheap upper bound, so it eliminates cards without the guesswork a full EV needs.
---
<!-- anki-mod: 1796868136 -->
<!-- anki-hash: 62bb5aa1ca -->
<!-- anki-id: 1796868136012 -->
<!-- status: approved -->
Q: [Ch00 / EV and Points per Hour] Name the three events that force you to re-rank the remaining cards.  
A: A card finishes, a card dies, or an estimate changes.  
Extra: Each event changes either the set of options or one rate, so the old ordering may no longer be correct.
---
<!-- anki-mod: 1796868136 -->
<!-- anki-hash: d47246d492 -->
<!-- anki-id: 1796868136138 -->
<!-- status: approved -->
Q: [Ch00 / EV and Points per Hour] You are 60 minutes into a card and a fresh estimate says 20 more minutes. Should the 60 minutes already spent count in the decision to continue?  
A: No. Rate the card on the remaining 20 minutes and compare it with your alternatives.  
Extra: Sunk time is gone whichever way you choose, so counting it biases you toward stubbornness.
---
<!-- anki-mod: 1796868136 -->
<!-- anki-hash: 16c4dee902 -->
<!-- anki-id: 1796868136272 -->
<!-- status: approved -->
Q: [Ch00 / EV and Points per Hour] Two rates differ by 10%. Why should you not trust that ranking?  
A: Both rates rest on coarse guesses for p and minutes, so a 10% gap is smaller than the noise.  
Extra: A close ranking reflects the arithmetic, not the confidence behind the guesses.
---
<!-- anki-mod: 1796868136 -->
<!-- anki-hash: ccdda474f6 -->
<!-- anki-id: 1796868136396 -->
<!-- status: approved -->
Q: [Ch00 / Estimating p from Base Rates] Contrast f and p.  
A: f is the field's number (solves ÷ scoring teams) and p is your own probability of solving.  
Extra: f is the starting evidence, and you adjust it with cues about your team and this challenge to get p.
---
<!-- anki-mod: 1796868136 -->
<!-- anki-hash: 85609693f5 -->
<!-- anki-id: 1796868136517 -->
<!-- status: approved -->
Q: [Ch00 / Estimating p from Base Rates] Why use scoring teams rather than registered teams as the denominator of f?  
A: Registered teams include teams that never score, which inflates the denominator and makes the challenge look harder than it is.  
Extra: Using the wrong denominator shifts f silently, and nothing on the board tells you it happened.
---
<!-- anki-mod: 1796868136 -->
<!-- anki-hash: 72f8d7dd56 -->
<!-- anki-id: 1796868136641 -->
<!-- status: approved -->
Q: [Ch00 / Estimating p from Base Rates] Why does p live on the grid {0.05, 0.1, 0.25, 0.5, 0.75} instead of values like 0.337?  
A: Your inputs are too noisy to justify finer resolution, and a grid makes estimating fast.  
Extra: The floor and ceiling (0.05 and 0.75) also stop you from ever writing a certainty.
---
<!-- anki-mod: 1796868136 -->
<!-- anki-hash: 87a083f356 -->
<!-- anki-id: 1796868136766 -->
<!-- status: approved -->
Q: [Ch00 / Estimating p from Base Rates] A cue appears on this challenge but not on the others. How far do you shift p, and why?  
A: Exactly one grid step.  
Extra: A single cue is weak evidence, so a larger shift would let one hint outweigh the base rate.
---
<!-- anki-mod: 1796868136 -->
<!-- anki-hash: 2eb62bfce7 -->
<!-- anki-id: 1796868136882 -->
<!-- status: approved -->
Q: [Ch00 / Estimating p from Base Rates] Every challenge on the board has the same cue (for example, a beginner-friendly category). Do you shift p for it?  
A: No. A cue shared by all challenges does not distinguish this one, so counting it double-counts evidence the base rate already reflects.  
Extra: Only a cue unique to this challenge carries information for ranking.
---
<!-- anki-mod: 1796868137 -->
<!-- anki-hash: 2eccb8bec8 -->
<!-- anki-id: 1796868137007 -->
<!-- status: approved -->
Q: [Ch00 / Estimating p from Base Rates] Zero solves, 20 minutes into the event. Is p = 0?  
A: No. Zero solves this early usually means few people have attempted it yet, not that it is unsolvable.  
Extra: Treating absence of evidence as evidence of impossibility is the early-event error the 0.05 floor prevents.
---
<!-- anki-mod: 1796868137 -->
<!-- anki-hash: 0c7b6b4837 -->
<!-- anki-id: 1796868137142 -->
<!-- status: approved -->
Q: [Ch00 / Estimating p from Base Rates] Your estimate for a challenge is taking more than 2 minutes. What do you write, and why?  
A: Write 0.05, mark it "look later", and move on.  
Extra: Estimation exists to save time, so past two minutes the estimate costs more than it is worth.
---
<!-- anki-mod: 1796868137 -->
<!-- anki-hash: d1ec8e742f -->
<!-- anki-id: 1796868137262 -->
<!-- status: approved -->
Q: [Ch00 / Estimating p from Base Rates] Two rates are within a factor of 2 of each other. How do you choose?  
A: Call it a tie and break it with something other than arithmetic, such as which challenge your team is better placed to solve.  
Extra: Within a factor of 2, the guesses behind the rates are noisier than the gap between them.
---
<!-- anki-mod: 1796868137 -->
<!-- anki-hash: 643a43b348 -->
<!-- anki-id: 1796868137390 -->
<!-- status: approved -->
Q: [Ch00 / Triage Calculator in Python] Write the one call that ranks a list `cards` best-rate-first, using a key function named `rate`.  
A: `ranked = sorted(cards, key=rate, reverse=True)`  
Extra: `sorted` ranks ascending by default, so without `reverse=True` your best card ends up last.
---
<!-- anki-mod: 1796868137 -->
<!-- anki-hash: ffe9bdfb0c -->
<!-- anki-id: 1796868137509 -->
<!-- status: approved -->
Q: [Ch00 / Triage Calculator in Python] After `sorted(cards, key=rate)` runs on its own line, what is the state of `cards`?  
A: Unchanged. `sorted()` returns a new list, so you must assign the result.  
Extra: Forgetting the assignment makes the call appear to do nothing.
---
<!-- anki-mod: 1796868137 -->
<!-- anki-hash: c17ec14a9d -->
<!-- anki-id: 1796868137636 -->
<!-- status: approved -->
Q: [Ch00 / Triage Calculator in Python] What goes wrong if you write `key=rate()` instead of `key=rate`?  
A: `rate()` is called immediately with no argument and raises an error, instead of being handed to `sorted` to call on each item.  
Extra: The key is a function being passed along, not a value, so no parentheses.
---
<!-- anki-mod: 1796868137 -->
<!-- anki-hash: 984a86458f -->
<!-- anki-id: 1796868137763 -->
<!-- status: approved -->
Q: [Ch00 / Triage Calculator in Python] Your `rate` function computes the number but you forgot `return`. What happens when you sort?  
A: It returns `None` for every card, and sorting two or more cards raises a `TypeError`, because `None` values can't be ordered.  
Extra: A function that computes a value but doesn't return it gives the caller nothing to rank by.
---
<!-- anki-mod: 1796868137 -->
<!-- anki-hash: 2d61f14add -->
<!-- anki-id: 1796868137884 -->
<!-- status: approved -->
Q: [Ch00 / Triage Calculator in Python] Minute 25, and your triage script won't run. What do you do?  
A: Fall back to a paper table with the same EV and rate columns.  
Extra: The skill is the logic of ranking, and the language is only one way to run it.
---
<!-- anki-mod: 1796868138 -->
<!-- anki-hash: 58e1a8f325 -->
<!-- anki-id: 1796868138009 -->
<!-- status: approved -->
Q: [Ch00 / Fingerprinting] A file arrives named `photo.jpg`. What is your first command and why not just open it?  
A: `file photo.jpg`. The extension is a label anyone can set, while `file` reads the actual bytes.  
Extra: Trusting the name is the classic misfire, so measure first and read the label second.
---
<!-- anki-mod: 1796868138 -->
<!-- anki-hash: 802d5a3e99 -->
<!-- anki-id: 1796868138172 -->
<!-- status: approved -->
Q: [Ch00 / Fingerprinting] Which command shows a file's first two lines of raw bytes?  
A: `xxd FILE | head -n 2`  
Extra: The first bytes carry the format's signature, so they confirm or contradict what `file` said.
---
<!-- anki-mod: 1796868138 -->
<!-- anki-hash: 9b675bdeb2 -->
<!-- anki-id: 1796868138283 -->
<!-- status: approved -->
Q: [Ch00 / Fingerprinting] Why run `strings` at both ends of a file (`head` and `tail`) instead of only `strings | head`?  
A: Data appended after the real content only shows up near the end.  
Extra: `head` alone sees the file's front and never the tail, which is where appended payloads live.
---
<!-- anki-mod: 1796868138 -->
<!-- anki-hash: cc026bfb89 -->
<!-- anki-id: 1796868138408 -->
<!-- status: approved -->
Q: [Ch00 / Fingerprinting] Why list an archive's contents before extracting it?  
A: The listing shows names and sizes without committing, so you can judge what is inside and where it will land.  
Extra: Extraction is hard to undo cleanly, and listing is free.
---
<!-- anki-mod: 1796868138 -->
<!-- anki-hash: 912ad36c5d -->
<!-- anki-id: 1796868138537 -->
<!-- status: approved -->
Q: [Ch00 / Fingerprinting] `file` says one format and `xxd` suggests another. What do you do?  
A: Write the disagreement down and stop. Don't pick a side.  
Extra: Probes that disagree are themselves a finding, and guessing which one is right throws it away.
---
<!-- anki-mod: 1796868138 -->
<!-- anki-hash: 834b0b17cf -->
<!-- anki-id: 1796868138661 -->
<!-- status: approved -->
Q: [Ch00 / Fingerprinting] `strings` shows a promising name. Is the challenge done?  
A: No. A readable string is a lead to follow, not the answer.  
Extra: Treating a lead as completion stops your work at the first hint.
---
<!-- anki-mod: 1796868138 -->
<!-- anki-hash: be17bb4227 -->
<!-- anki-id: 1796868138788 -->
<!-- status: approved -->
Q: [Ch00 / Fingerprinting] Why log each row's estimated rate, actual minutes, and solved-or-not while you play?  
A: So you can compare prediction against outcome later; Chapter 7's autopsy template reuses exactly that record.  
Extra: Without logged guesses you can't tell whether your estimates were good or just lucky.
---
<!-- anki-mod: 1796868138 -->
<!-- anki-hash: acf3e4d455 -->
<!-- anki-id: 1796868138912 -->
<!-- status: approved -->
Q: [Ch00 / Whole Chapter] Why does this chapter insist on producing numbers and commands unaided rather than just recognizing them?  
A: Reading code or a command is not the same as writing it, and only an unaided run shows you can do it under time pressure.  
Extra: Recognition feels like knowledge while you read, then vanishes when you face an empty terminal.
