---
deck: Tech::CA-CTF::ctf_12_misc_jails_esoteric
tags: [weave, ch01]
status: draft
---

<!-- anki-mod: 1796868553 -->
<!-- anki-hash: 6ac8fb4801 -->
<!-- anki-id: 1796868553836 -->
<!-- status: approved -->
Q: [Ch1 / Category as Mechanism] Why does a static file artifact let you drop whole dimensions from consideration before touching any tool?  
A: A static file form rules out state and timing.  
Extra: Neither needs interaction, so only representation, encoding, and fixed-content questions remain.
---
<!-- anki-mod: 1796868554 -->
<!-- anki-hash: 6b3e2732ee -->
<!-- anki-id: 1796868554010 -->
<!-- status: approved -->
Q: [Ch1 / Category as Mechanism] Why does a shorter hypothesis list make a cheap experiment decisive?  
A: With few candidates, one test eliminates a large share of them.  
Extra: A decisive experiment ends in a stop condition rather than open-ended exploration.
---
<!-- anki-mod: 1796868554 -->
<!-- anki-hash: 4be8859788 -->
<!-- anki-id: 1796868554143 -->
<!-- status: approved -->
Q: [Ch1 / Evidence Rule] Why is "the decoder ran without error" not evidence that your guess about a blob is right?  
A: Random letters also decode and disassemble cleanly.  
Extra: Clean output is the null result. Evidence is structure that random input would not produce.
---
<!-- anki-mod: 1796868554 -->
<!-- anki-hash: 5d4819d41e -->
<!-- anki-id: 1796868554276 -->
<!-- status: approved -->
Q: [Ch1 / Evidence Rule] Disassembly shows 16 identical instructions in a row. Why does that count as evidence when clean disassembly alone does not?  
A: Random text tops out around 3 identical instructions, so 16 is purposeful structure.  
Extra: Evidence is the gap between what you observe and the random-input baseline.
---
<!-- anki-mod: 1796868554 -->
<!-- anki-hash: bb8c8647dc -->
<!-- anki-id: 1796868554864 -->
<!-- status: approved -->
Q: [Ch1 / Refuted Framing] What refutes "Misc is a grab-bag with nothing to learn from it"?  
A: The same method (name the mechanism dimension, triage the artifact first) transfers across every mechanism.  
Extra: The category label is empty, but the diagnostic procedure is not.
---
<!-- anki-mod: 1796868554 -->
<!-- anki-hash: 25f00d0d54 -->
<!-- anki-id: 1796868554988 -->
<!-- status: approved -->
Q: [Ch1 / Artifact-First Triage] You get a category-less file. What do you do first, and why that before anything else?  
A: Read and inspect it without executing it, and write down signals.  
Extra: Reading is free and an experiment is not, so reading comes first.
---
<!-- anki-mod: 1796868555 -->
<!-- anki-hash: 54852a6606 -->
<!-- anki-id: 1796868555109 -->
<!-- status: approved -->
Q: [Ch1 / Artifact-First Triage] Why does triage on an unknown artifact never execute it?  
A: Identifying the mechanism doesn't require running it, and running an unknown artifact adds risk for no information gain.  
Extra: Mechanism identification is the goal, so stop once it is named.
---
<!-- anki-mod: 1796868555 -->
<!-- anki-hash: c3c6275a27 -->
<!-- anki-id: 1796868555241 -->
<!-- status: approved -->
Q: [Ch1 / Representation vs Encoding] What is the difference between representation and encoding?  
A: Representation is what the data is. Encoding is how it is wrapped.  
Extra: They are separate questions. Base64 wrapping a JPEG answers both, with different answers.
---
<!-- anki-mod: 1796868555 -->
<!-- anki-hash: d47c48a20f -->
<!-- anki-id: 1796868555366 -->
<!-- status: approved -->
Q: [Ch1 / Representation vs Encoding] Why can an encoder's output be wrapped by another encoder?  
A: Encoders accept any bytes and emit bytes, so their output is valid input to the next one.  
Extra: This is what makes chains possible.
---
<!-- anki-mod: 1796868555 -->
<!-- anki-hash: 6cac0a7e91 -->
<!-- anki-id: 1796868555486 -->
<!-- status: approved -->
Q: [Ch1 / Encoding Chains] In what order do you undo a chain of encodings, and why?  
A: In reverse order of wrapping.  
Extra: The last wrapper applied is the outermost layer, so it must come off first.
---
<!-- anki-mod: 1796868555 -->
<!-- anki-hash: db1081bbe0 -->
<!-- anki-id: 1796868555612 -->
<!-- status: approved -->
Q: [Ch1 / Base64 Boundary] Why does base64 reject a slice clipped from the middle of an encoded string?  
A: Base64 decodes in groups of 4 characters, and an unaligned slice breaks that grouping.  
Extra: The error says nothing about whether the content is base64.
---
<!-- anki-mod: 1796868555 -->
<!-- anki-hash: 6fb196a14e -->
<!-- anki-id: 1796868555736 -->
<!-- status: approved -->
Q: [Ch1 / Failed Path] A decode of a slice errors out. What did that failure kill?  
A: Only the slice, not the base64 hypothesis.  
Extra: Re-align to a group boundary or take the full string before concluding anything.
---
<!-- anki-mod: 1796868555 -->
<!-- anki-hash: 11d0441e71 -->
<!-- anki-id: 1796868555871 -->
<!-- status: approved -->
Q: [Ch1 / Encoding Chains] A decoder accepts your string. What have you proved, and what have you not?  
A: You proved that layer exists, not that you have reached the final payload.  
Extra: Hex64 alternated hex and base64 layers, so one peel was not final.
---
<!-- anki-mod: 1796868555 -->
<!-- anki-hash: 2ccbec1315 -->
<!-- anki-id: 1796868555999 -->
<!-- status: approved -->
Q: [Ch1 / Encoding Chains] After one successful peel, the output looks like hex text. What is the next move?  
A: Test for another layer and decode again.  
Extra: The Hex64 pattern is alternating hex and base64, so output that looks encoded is a signal for another layer.
---
<!-- anki-mod: 1796868556 -->
<!-- anki-hash: 9ab8c6d942 -->
<!-- anki-id: 1796868556112 -->
<!-- status: approved -->
Q: [Ch1 / Representation vs Encoding] Base64 decodes to a JPEG. Which part is the encoding and which is the representation?  
A: Base64 is the encoding, and the JPEG is the representation.  
Extra: Treating these as one question is the misconception this case refutes.
---
<!-- anki-mod: 1796868556 -->
<!-- anki-hash: 20e1504476 -->
<!-- anki-id: 1796868556251 -->
<!-- status: approved -->
Q: [Ch1 / Three Behavioral Dimensions] For a live service, what is the first question to ask, and what does a yes mean?  
A: Does identical input ever produce a different outcome across turns or connections? A yes means state dependence.  
Extra: Check this first, because only if it fails do you move on to timing, then semantic transform.
---
<!-- anki-mod: 1796868556 -->
<!-- anki-hash: b143b0a8e1 -->
<!-- anki-id: 1796868556365 -->
<!-- status: approved -->
Q: [Ch1 / Three Behavioral Dimensions] Identical input never changes the outcome. What do you ask next?  
A: Does elapsed time, rather than content, carry the secret? If so, it is a timing channel.  
Extra: If neither state nor timing applies, you are left with a fixed function to learn from input/output pairs.
---
<!-- anki-mod: 1796868557 -->
<!-- anki-hash: 24681bb77b -->
<!-- anki-id: 1796868557285 -->
<!-- status: approved -->
Q: [Ch1 / State Dependence] Why does an author build a challenge where later-stage content is withheld until an earlier check passes?  
A: They want you to practice multi-step protocol or session handling.  
Extra: Examples are the-substitution-game (`See next level?` gated on `Level passed!`) and TI-1337 Plus CE (session file gates what you can build).
---
<!-- anki-mod: 1796868557 -->
<!-- anki-hash: faf5284224 -->
<!-- anki-id: 1796868557545 -->
<!-- status: approved -->
Q: [Ch1 / Timing Channel] Why does an author make the rejection string constant while the check loop exits early on mismatch?  
A: To stop you trusting content, so that only elapsed time leaks the secret.  
Extra: Early exit makes time linear in matched-prefix length (about 1.2n in GammaSafe).
---
<!-- anki-mod: 1796868558 -->
<!-- anki-hash: f6e736b567 -->
<!-- anki-id: 1796868558567 -->
<!-- status: approved -->
Q: [Ch1 / Timing Channel] A service returns the same rejection string every time, but latency grows with how much of your guess is correct. What mechanism is this and what is the attack?  
A: A timing channel. Recover the secret by measuring latency to extend the matched prefix one position at a time.  
Extra: Content is uninformative here, so time is the only oracle.
---
<!-- anki-mod: 1796868559 -->
<!-- anki-hash: e2c10db3c6 -->
<!-- anki-id: 1796868559440 -->
<!-- status: approved -->
Q: [Ch1 / Semantic Transform vs State] How does a semantic transform differ from state dependence?  
A: A semantic transform is a fixed rule applied fresh each round with no memory or clock dependence. State dependence changes outcomes across turns.  
Extra: Because the rule is memoryless, you learn it from input/output pairs.
---
<!-- anki-mod: 1796868560 -->
<!-- anki-hash: d9e6a8edc2 -->
<!-- anki-id: 1796868560640 -->
<!-- status: approved -->
Q: [Ch1 / Semantic Transform] Why is Pwnvolution a semantic transform and not a stateful service?  
A: Each round applies the same rule (canary unchanged, change differs, set copies src to dest) with no carry-over, and the rule is demonstrated in the banner.  
Extra: Black-box rule inference is the skill being practiced.
---
<!-- anki-mod: 1796868561 -->
<!-- anki-hash: 8b64b68710 -->
<!-- anki-id: 1796868561465 -->
<!-- status: approved -->
Q: [Ch1 / Refuted Framing] Why is "misc with a port is just decode-what-comes-back" wrong?  
A: A live service has to be interrogated by acting and re-observing, not only by decoding output.  
Extra: Pure decoding suffices only for a static blob, such as in-a-pickle.
---
<!-- anki-mod: 1796868562 -->
<!-- anki-hash: 95b7efaf78 -->
<!-- anki-id: 1796868562290 -->
<!-- status: approved -->
Q: [Ch1 / Cold-Artifact Triage] Decision trigger: no category after 60 seconds. What do you do?  
A: Run triage and write down signals before touching any tool.  
Extra: This prevents the tool-first reflex from replacing the hypothesis set.
---
<!-- anki-mod: 1796868563 -->
<!-- anki-hash: 630d2415e0 -->
<!-- anki-id: 1796868563166 -->
<!-- status: approved -->
Q: [Ch1 / Hypothesis Set] You have only one hypothesis. Why force two more from other dimensions?  
A: A one-dimension set invites chasing the first plausible idea, such as crypto on gibberish.  
Extra: Cross-dimension alternatives give the first experiment something to eliminate.
---
<!-- anki-mod: 1796868564 -->
<!-- anki-hash: 193bd196a0 -->
<!-- anki-id: 1796868564047 -->
<!-- status: approved -->
Q: [Ch1 / Hypothesis Set] Why does a hypothesis need a named signal before it can be ranked?  
A: Without a signal, ranking is a guess dressed as analysis. No signal, no rank.  
Extra: The signal is what a later experiment can confirm or contradict.
---
<!-- anki-mod: 1796868565 -->
<!-- anki-hash: 4971a950e9 -->
<!-- anki-id: 1796868565117 -->
<!-- status: approved -->
Q: [Ch1 / Experiment Selection] You have two experiments: one interesting, one eliminating more hypotheses per minute. Which do you run?  
A: The one with higher eliminations per minute.  
Extra: Interest is not a selection criterion. Elimination rate is.
---
<!-- anki-mod: 1796868565 -->
<!-- anki-hash: 04853e49c5 -->
<!-- anki-id: 1796868565350 -->
<!-- status: approved -->
Q: [Ch1 / Dead-End Cap] Why cap dead ends at two before re-triaging?  
A: Repeated failures mean the signal set or hypothesis set is probably wrong, and continuing deepens sunk cost.  
Extra: Re-triage rebuilds the list from the signals instead of pushing further down one path.
---
<!-- anki-mod: 1796868565 -->
<!-- anki-hash: 7d74949e89 -->
<!-- anki-id: 1796868565597 -->
<!-- status: approved -->
Q: [Ch1 / Hypothesis Set] A tool result surprises you mid-challenge. What do you do with it?  
A: Add it as a signal and rebuild the hypothesis set.  
Extra: Surprise means your model of the artifact was wrong, so the old ranking is stale.
---
<!-- anki-mod: 1796868565 -->
<!-- anki-hash: bb1923ff74 -->
<!-- anki-id: 1796868565742 -->
<!-- status: approved -->
Q: [Ch1 / Hypothesis Set] Why is the hypothesis list a pre-tool plan and not post-mortem tooling?  
A: Its value is choosing experiments before spending effort, not documenting what happened afterward.  
Extra: Written after the fact, it cannot reduce wasted experiments.
---
<!-- anki-mod: 1796868565 -->
<!-- anki-hash: 5d32ce0887 -->
<!-- anki-id: 1796868565916 -->
<!-- status: approved -->
Q: [Ch1 / Hypothesis Set] Why is a challenge title not a decoy-proof signal?  
A: Titles can be deliberately misleading, so a title alone cannot justify ranking a hypothesis.  
Extra: Treat the title as weak evidence and corroborate it with artifact-derived signals.
