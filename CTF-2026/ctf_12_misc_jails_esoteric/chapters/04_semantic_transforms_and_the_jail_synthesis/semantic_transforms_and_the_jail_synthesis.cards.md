---
deck: Tech::CA-CTF::ctf_12_misc_jails_esoteric
tags: [weave, ch04]
status: draft
---

<!-- anki-mod: 1796868572 -->
<!-- anki-hash: 39984ba035 -->
<!-- anki-id: 1796868572813 -->
<!-- status: approved -->
Q: [Ch4 / Semantic Transforms · Causal] Why is running base64 or hex tools on non-ASCII output that is *shorter* than the input a mistake?  
A: Encodings preserve or expand length (base64 about 4/3, hex 2x), so shrinking output means information is being combined or discarded.  
Extra: Shrinkage points to a semantic transform such as pairing, packing, or counting, which is many-to-one and not a reversible re-spelling.
---
<!-- anki-mod: 1796868572 -->
<!-- anki-hash: 87c7e727d0 -->
<!-- anki-id: 1796868572937 -->
<!-- status: approved -->
Q: [Ch4 / Semantic Transforms · Contrast] Encoding vs. semantic transform: which observable separates them first?  
A: Length relation. An encoding gives output ≥ input length with a per-symbol or per-block reversible mapping. A semantic transform often gives shorter, non-ASCII output with a many-to-one mapping.  
Extra: Check length before choosing a tool, so you don't decode something that was never encoded.
---
<!-- anki-mod: 1796868573 -->
<!-- anki-hash: 2edd5d2a4b -->
<!-- anki-id: 1796868573061 -->
<!-- status: approved -->
Q: [Ch4 / Semantic Transforms · Causal] A one-position input change moves the output a large step in one position and a small step in another. What does that imply?  
A: The positions carry different weights, so the output is likely a number built from digits or bytes (place-value style).  
Extra: Equal-size changes with unequal effects mean the positions are not independent symbols but parts of one value.
---
<!-- anki-mod: 1796868573 -->
<!-- anki-hash: c20950d2e9 -->
<!-- anki-id: 1796868573186 -->
<!-- status: approved -->
Q: [Ch4 / Semantic Transforms · Transfer] You suspect the black box weights position 1 more than position 2. What test do you send?  
A: Two minimal pairs: change position 1 by one step, then position 2 by the same step, each from the same baseline. Compare the output deltas.  
Extra: The baseline stays fixed and exactly one thing changes per probe, so any delta is attributable.
---
<!-- anki-mod: 1796868573 -->
<!-- anki-hash: d48673adfd -->
<!-- anki-id: 1796868573312 -->
<!-- status: approved -->
Q: [Ch4 / Semantic Transforms · Causal] Why must a minimal pair change exactly one thing?  
A: With two changes in the input you cannot tell which one caused the output difference.  
Extra: Attribution is the whole value of the probe, so a multi-change probe yields no usable inference.
---
<!-- anki-mod: 1796868573 -->
<!-- anki-hash: 00f9715e27 -->
<!-- anki-id: 1796868573438 -->
<!-- status: approved -->
Q: [Ch4 / Semantic Transforms · Causal] Why is a candidate rule only "real" after it predicts an input you have not sent?  
A: Many different rules can fit the cases already observed. Only a held-out prediction can distinguish them.  
Extra: Fitting observed data is cheap. Predicting an unseen input is what falsifies wrong rules.
---
<!-- anki-mod: 1796868573 -->
<!-- anki-hash: d1f8c7562a -->
<!-- anki-id: 1796868573559 -->
<!-- status: approved -->
Q: [Ch4 / Semantic Transforms · Transfer] The black box crashes on odd-length input. How do you use that?  
A: Treat it as evidence that the working unit is a pair (or fixed-size chunk). Probe lengths 1, 2, 3, 4 and compare output length and content.  
Extra: A crash is an observable that reveals the grouping unit, so it is not a dead end.
---
<!-- anki-mod: 1796868573 -->
<!-- anki-hash: bc836c501a -->
<!-- anki-id: 1796868573685 -->
<!-- status: approved -->
Q: [Ch4 / Semantic Transforms · Boundary] Why probe the edge where two candidate rules diverge instead of repeating easy inputs like `a`, `b`, `c`?  
A: Easy cases satisfy every candidate rule, so they cannot eliminate any. Only inputs on which the candidates predict different outputs discriminate between them.  
Extra: First list the candidate rules, then construct the input where their predictions differ.
---
<!-- anki-mod: 1796868573 -->
<!-- anki-hash: 5b0f12d6a0 -->
<!-- anki-id: 1796868573814 -->
<!-- status: approved -->
Q: [Ch4 / Semantic Transforms · Transfer] The output is a string of unfamiliar glyphs and looks patternless. What is your first move?  
A: Convert each glyph to its numeric code point or byte value, then diff those numbers across minimal pairs.  
Extra: Glyphs hide arithmetic structure. Numbers expose steps, offsets, and weights.
---
<!-- anki-mod: 1796868573 -->
<!-- anki-hash: 23dc6f41e2 -->
<!-- anki-id: 1796868573937 -->
<!-- status: approved -->
Q: [Ch4 / Semantic Transforms · Contrast] Same input gives different outputs. How does that differ from a deterministic semantic transform, and what do you do?  
A: A deterministic transform is a fixed function of the input. Varying output for the same input means hidden state, timing, or randomness, so stop applying the minimal-pair procedure and switch hypotheses.  
Extra: Minimal-pair inference assumes determinism. Without it, deltas are noise.
---
<!-- anki-mod: 1796868574 -->
<!-- anki-hash: fd07b8ede6 -->
<!-- anki-id: 1796868574062 -->
<!-- status: approved -->
Q: [Ch4 / Jail Hypothesis · Transfer] A misc challenge drops you into a shell, REPL, or restricted `exec` prompt. What comes before applying a memorized bypass?  
A: One cheap probe that reveals this instance's specific boundary, such as what is blocked, what is echoed, and what errors say.  
Extra: A memorized bypass assumes a boundary you have not verified, and a probe is cheaper than a wrong guess.
---
<!-- anki-mod: 1796868574 -->
<!-- anki-hash: b59f48f6b0 -->
<!-- anki-id: 1796868574194 -->
<!-- status: approved -->
Q: [Ch4 / Jail Hypothesis · Causal] Why is getting a shell or execution primitive not necessarily the end of the challenge?  
A: The artifact may define its own separate win condition, such as RE of the jail's own source, which needs a second hypothesis layered on the escape.  
Extra: An escape is a tool. Check what the challenge actually asks you to obtain.
---
<!-- anki-mod: 1796868574 -->
<!-- anki-hash: ec63c996d2 -->
<!-- anki-id: 1796868574314 -->
<!-- status: approved -->
Q: [Ch4 / Jail Hypothesis · Boundary] How should the word "jail" or "sandbox" in a challenge title be treated?  
A: As one hypothesis among representation, encoding, state, timing, and semantics, and not as confirmation.  
Extra: Titles are flavor and misdirection. Evidence from probes decides the hypothesis.
---
<!-- anki-mod: 1796868574 -->
<!-- anki-hash: 388c3badff -->
<!-- anki-id: 1796868574440 -->
<!-- status: approved -->
Q: [Ch4 / Jail Hypothesis · Causal] Why does two uninformative probes mean you should re-open the hypothesis set instead of trying a third variant?  
A: A third variant stays in the same dimension as the first two. Repeated uninformative results suggest the dimension itself is wrong.  
Extra: Cap each hypothesis with a budget so you don't sink time into one frame.
---
<!-- anki-mod: 1796868574 -->
<!-- anki-hash: 7b408c665f -->
<!-- anki-id: 1796868574560 -->
<!-- status: approved -->
Q: [Ch4 / Jail vs Semantics · Contrast] What is the structural difference between a jail and a semantic puzzle behind a prompt?  
A: A jail is an interpreter behind a prompt. A semantic puzzle is a fixed function behind a prompt.  
Extra: Both restrict what you can do, but they respond differently to equivalent inputs.
---
<!-- anki-mod: 1796868574 -->
<!-- anki-hash: b6b6c9aabb -->
<!-- anki-id: 1796868574686 -->
<!-- status: approved -->
Q: [Ch4 / Jail vs Semantics · Causal] In the meaning-vs-bytes test (same value, two spellings), why do matching outputs imply an interpreter?  
A: Interpretation collapses different spellings to the same value, so the outputs match. Byte-level processing preserves spelling differences, so the outputs differ.  
Extra: Example pair: `1+1` vs `2`. Compare observables, not your expectations.
---
<!-- anki-mod: 1796868574 -->
<!-- anki-hash: a645ddf561 -->
<!-- anki-id: 1796868574828 -->
<!-- status: approved -->
Q: [Ch4 / Jail vs Semantics · Causal] Output length grows in 16-byte steps as input grows. What does that suggest?  
A: A block cipher with padding. Output length rounds up to a multiple of the block size.  
Extra: Step size in output length reveals the working block size, so vary input length one byte at a time.
---
<!-- anki-mod: 1796868574 -->
<!-- anki-hash: 90f2ae77b5 -->
<!-- anki-id: 1796868574971 -->
<!-- status: approved -->
Q: [Ch4 / Jail vs Semantics · Boundary] A prompt restricts input and echoes a transformed result. Does that rule out a jail?  
A: No. Neither the restriction nor the echo-and-transform proves or disproves a jail, because hybrids exist.  
Extra: Decide by running the meaning-vs-bytes test, not by the prompt's appearance.
---
<!-- anki-mod: 1796868575 -->
<!-- anki-hash: cf3bc35690 -->
<!-- anki-id: 1796868575098 -->
<!-- status: approved -->
Q: [Ch4 / Jail vs Semantics · Transfer] Your jail payload fails. What should you conclude, and what do you do next?  
A: You are likely in the wrong dimension, not facing a "harder jail." Run the meaning-vs-bytes test and re-open the hypothesis set.  
Extra: A failed payload is weak evidence about difficulty and strong evidence about your model being wrong.
---
<!-- anki-mod: 1796868575 -->
<!-- anki-hash: 7fdd23e32f -->
<!-- anki-id: 1796868575241 -->
<!-- status: approved -->
Q: [Ch4 / Habits · Causal] Why repeat a trial before reading anything into a single output?  
A: A single output can't separate signal from nondeterminism (state, timing, randomness), so a one-off result can produce a spurious pattern.  
Extra: Repeating also tests the determinism assumption that all minimal-pair inference depends on.
---
<!-- anki-mod: 1796868575 -->
<!-- anki-hash: bae8e7e980 -->
<!-- anki-id: 1796868575366 -->
<!-- status: approved -->
Q: [Ch4 / Habits · Transfer] How does the ordering of your carried-forward tools (CTF06 primitive recall, CTF08 RE triage) change in this chapter?  
A: Boundary probing now comes first, before recall-and-apply, instead of after a failed guess.  
Extra: Probing is cheap and tells you which recalled primitive is even applicable.
