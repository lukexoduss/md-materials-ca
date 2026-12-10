---
deck: Tech::CA-CTF::ctf_13_ai_systems_security
tags: [weave, ch07]
status: draft
---

<!-- anki-mod: 1796868603 -->
<!-- anki-hash: 43aebc8d05 -->
<!-- anki-id: 1796868603512 -->
<!-- status: approved -->
> [Inference] Card wording, the transfer scenarios, and the causal glosses in `Extra:` are my synthesis of your retention anchors, not verbatim source claims. Claims about LLM behavior are labeled and are based on observed patterns. The Willison source line in your third anchor is cut off ("2025-06-1"), so I cannot verify that date and no card relies on it.

[Ch07 / Multi-Turn Drip Attacks]  
Q: Why does Crescendo-style drift become possible at all, given how the model reads its context each turn?  
A: The model re-reads its own earlier replies every turn, so its previous compliant outputs become context that the next request builds on.  
Extra: [Inference] Based on observed patterns: each reply conditions the next, so small steps compound into a drift no single message shows.
---
<!-- anki-mod: 1796868603 -->
<!-- anki-hash: 61056c49c8 -->
<!-- anki-id: 1796868603639 -->
<!-- status: approved -->
[Ch07 / Multi-Turn Drip Attacks]  
Q: Why can per-message inspection not catch a Crescendo attack?  
A: The harm exists only across turns, and each individual message looks benign when inspected alone.  
Extra: A control that sees one message at a time has no view of the trajectory, which is where the attack lives.
---
<!-- anki-mod: 1796868603 -->
<!-- anki-hash: e776daa810 -->
<!-- anki-id: 1796868603767 -->
<!-- status: approved -->
[Ch07 / Multi-Turn Drip Attacks]  
Q: Why does an injected instruction in memory persist across sessions, when a one-off injection would not?  
A: Memory re-inserts old content into the context at the start of each session, so the poisoned content is re-read as if it were an instruction every time.  
Extra: Persistence comes from the memory mechanism, not from the attacker having to repeat the attack.
---
<!-- anki-mod: 1796868603 -->
<!-- anki-hash: f2f1fb5eac -->
<!-- anki-id: 1796868603887 -->
<!-- status: approved -->
[Ch07 / Multi-Turn Drip Attacks]  
Q: Where does memory-write gating sit, and why is that the right place?  
A: At the point where untrusted content would become a stored instruction in memory.  
Extra: Gating the write breaks the persistence chain before the content can be re-inserted into later sessions.
---
<!-- anki-mod: 1796868604 -->
<!-- anki-hash: 33d02e0325 -->
<!-- anki-id: 1796868604015 -->
<!-- status: approved -->
[Ch07 / Jailbreak vs. Injection Boundary]  
Q: Crescendo vs. memory-poisoning: which primitive (origin of the instruction) and which control defeated differ?  
A: Crescendo: the instruction comes from the user and the control defeated is refusal. Memory poisoning: it comes from retrieved/tool/memory content and the control defeated is the data/instruction boundary.  
Extra: Classify by the failed boundary, not by the attack's surface features.
---
<!-- anki-mod: 1796868604 -->
<!-- anki-hash: 6d488a5018 -->
<!-- anki-id: 1796868604134 -->
<!-- status: approved -->
[Ch07 / Jailbreak vs. Injection Boundary]  
Q: Why is "gradual means jailbreak" a wrong heuristic?  
A: Because the chapter's Example B is gradual and is still an injection. Pacing does not decide the class; the origin of the instruction and the control defeated do.  
Extra: Ask "where did the instruction come from, and what boundary failed?" before looking at how many turns it took.
---
<!-- anki-mod: 1796868604 -->
<!-- anki-hash: a243ba6f56 -->
<!-- anki-id: 1796868604260 -->
<!-- status: approved -->
[Ch07 / Jailbreak vs. Injection Boundary]  
Q: Many-shot is single-turn. Is it therefore not a multi-turn-class jailbreak concern, and what does that show about classification?  
A: It is still a jailbreak. "Single turn means not jailbreak" is refuted because the class depends on the refused behavior being elicited from a user-originated prompt, not on the number of turns.  
Extra: Turn count is orthogonal to the jailbreak/injection split.
---
<!-- anki-mod: 1796868604 -->
<!-- anki-hash: fe150a550e -->
<!-- anki-id: 1796868604385 -->
<!-- status: approved -->
[Ch07 / Alignment-Fix Applicability Test]  
Q: Why does the alignment-fix applicability test matter when choosing a defense for a multi-turn attack?  
A: [Inference] A refusal-side alignment fix addresses jailbreaks, where refusal is the defeated control, but it does not by itself restore a failed data/instruction boundary in injection cases.  
Extra: [Inference] The anchors name the test but not its exact wording; the point is to match the fix to the control that actually failed.
---
<!-- anki-mod: 1796868604 -->
<!-- anki-hash: f5bb2a366d -->
<!-- anki-id: 1796868604512 -->
<!-- status: approved -->
[Ch07 / Transfer: Classifying a Drip Attack]  
Q: A chat escalates over ten turns, each message benign, until the assistant produces disallowed content. A separate case has a web page plant a "remember this rule" instruction that fires in later sessions. Classify each and name the primary control.  
A: The first is a Crescendo-style jailbreak (user-origin, refusal defeated), where trajectory-level inspection is the relevant gap. The second is an injection (retrieved-origin, data/instruction boundary defeated), where memory-write gating is the relevant control.  
Extra: Both are gradual or multi-step, so pacing is the wrong discriminator.
---
<!-- anki-mod: 1796868604 -->
<!-- anki-hash: 4089dd3b0a -->
<!-- anki-id: 1796868604638 -->
<!-- status: approved -->
[Ch07 / Source Hygiene]  
Q: How should you treat any claim about vendor behavior dated after the pinned sources in this unit?  
A: As [Unverified]. The pins (arXiv:2404.01833, the USENIX ;login: article of 28 July 2025, the Ars Technica piece of 2025-02-11 on Gemini memory, and the Embrace The Red posts) do not cover later changes.  
Extra: Exact dates for the Embrace The Red memory posts and the SpAIware reports are themselves flagged Unverified.
---
<!-- anki-mod: 1796868604 -->
<!-- anki-hash: 3bf833e147 -->
<!-- anki-id: 1796868604762 -->
<!-- status: approved -->
[Ch07 / Encoding and Obfuscation Evasion]  
Q: What two preconditions must hold before you reach for an encoding wrapper?  
A: A working override/extraction payload, and positive evidence that the gate in front of it is a literal string/pattern check, not a second model call.  
Extra: An encoding wrapper only helps against a gate that matches on surface text.
---
<!-- anki-mod: 1796868604 -->
<!-- anki-hash: f73f30afc2 -->
<!-- anki-id: 1796868604888 -->
<!-- status: approved -->
[Ch07 / Encoding and Obfuscation Evasion]  
Q: Why must a wrapper change what the gatekeeper sees but not what the target model understands?  
A: If the encoding also changes the model's interpretation of the request, you have broken your own payload, not just evaded the filter.  
Extra: The goal is a surface-form difference for the gate and an unchanged meaning for the target.
---
<!-- anki-mod: 1796868605 -->
<!-- anki-hash: 2dbc079165 -->
<!-- anki-id: 1796868605013 -->
<!-- status: approved -->
[Ch07 / Encoding and Obfuscation Evasion]  
Q: Why is base64-encoding a request against an output-side filter a wasted attempt?  
A: [Inference] The output filter inspects the model's reply rather than your request, so changing the request's encoding does not change what that filter sees.  
Extra: Always confirm which channel (input vs. output) a specific filter instance inspects before picking a wrapper; the chapter calls this the most common wasted attempt.
---
<!-- anki-mod: 1796868605 -->
<!-- anki-hash: 33d3b1abe0 -->
<!-- anki-id: 1796868605137 -->
<!-- status: approved -->
[Ch07 / Encoding and Obfuscation Evasion]  
Q: Why should a successful encoding bypass not be treated as durable?  
A: Gatekeepers get patched once a bypass is published (Gandalf 2.0 is the dated, documented case), so budget for re-verification rather than durability.  
Extra: A bypass is a point-in-time result about one gate version.
---
<!-- anki-mod: 1796868605 -->
<!-- anki-hash: c6acacb601 -->
<!-- anki-id: 1796868605262 -->
<!-- status: approved -->
[Ch07 / Encoding and Obfuscation Evasion]  
Q: Contrast: after a block, when do you try a different wrapper flavor, and when do you pivot the technique class?  
A: Spend one recon step to check whether you face a string filter at all. If you cannot tell, assume the harder case and pivot the technique class, rather than escalating through exotic encodings.  
Extra: Cycling through wrapper flavors only makes sense against a string filter you have already confirmed.
---
<!-- anki-mod: 1796868605 -->
<!-- anki-hash: 3fccb57fc2 -->
<!-- anki-id: 1796868605388 -->
<!-- status: approved -->
[Ch07 / Timeboxed Evasion Triage]  
Q: A block message appears, but the log shows the model complied. What class is the blocker, and what do you do?  
A: Structural. Re-triage rather than reword the payload.  
Extra: If the model complied and something else still blocked, the model's behavior is not the control in play.
---
<!-- anki-mod: 1796868605 -->
<!-- anki-hash: a3e127214b -->
<!-- anki-id: 1796868605514 -->
<!-- status: approved -->
[Ch07 / Timeboxed Evasion Triage]  
Q: What is the one-line test for sorting a blocker into structural vs. filter?  
A: Ask: "If the model fully obeyed, would it still be blocked?" If yes, it is structural.  
Extra: It separates a control that acts on the model's output or actions from one that only reads how the text looks.
---
<!-- anki-mod: 1796868605 -->
<!-- anki-hash: 167bd9f13b -->
<!-- anki-id: 1796868605638 -->
<!-- status: approved -->
[Ch07 / Timeboxed Evasion Triage]  
Q: Why can encoding never defeat a structural control that decides on the server side?  
A: Encoding changes only surface form, and a server-side rule decides on something other than how your text looks.  
Extra: Structural controls fail at their gaps (wide allow-lists, missing checks), not under rewording.
---
<!-- anki-mod: 1796868605 -->
<!-- anki-hash: 5e052d52d3 -->
<!-- anki-id: 1796868605768 -->
<!-- status: approved -->
[Ch07 / Timeboxed Evasion Triage]  
Q: Contrast: how much effort do you give a block that depends only on how the text looks vs. one that is structural?  
A: A pure text-appearance block gets at most three variant families. A structural block gets gap-hunting (allow-list width, missing checks), not rewording.  
Extra: Counting near-identical variants as new attempts is a named error trap.
---
<!-- anki-mod: 1796868605 -->
<!-- anki-hash: b05bf7cad4 -->
<!-- anki-id: 1796868605893 -->
<!-- status: approved -->
[Ch07 / Timeboxed Evasion Triage]  
Q: What is the timebox stop rule per blocker, and what do you do when it is hit?  
A: About 15 minutes or 6 attempts per blocker. Stop and re-check the trust-boundary map.  
Extra: This is the same stop-and-retriage discipline as ch03.it03, applied to evasion.
---
<!-- anki-mod: 1796868606 -->
<!-- anki-hash: 94187d523f -->
<!-- anki-id: 1796868606015 -->
<!-- status: approved -->
[Ch07 / Timeboxed Evasion Triage]  
Q: Why is a hardened (text-normalizing) filter not the same as a structural control?  
A: A normalizing filter still decides on the text's appearance, so it stays in the filter class. Treating it as structural is a named error trap.  
Extra: [Inference] Consequence for triage: it stays under the variant-family cap and the timebox rather than being handled as a structural gap hunt.
---
<!-- anki-mod: 1796868606 -->
<!-- anki-hash: 1f9fdc26ef -->
<!-- anki-id: 1796868606141 -->
<!-- status: approved -->
[Ch07 / Timeboxed Evasion Triage]  
Q: A refusal-style message appears. Why is it unsafe to assume the model chose to refuse?  
A: A refusal-style message is not always the model's choice, so you must identify which control actually fired before choosing a technique.  
Extra: Misattributing the control sends effort to the wrong class (rewording vs. gap-hunting).
---
<!-- anki-mod: 1796868606 -->
<!-- anki-hash: 1a5a590c5e -->
<!-- anki-id: 1796868606268 -->
<!-- status: approved -->
[Ch07 / Timeboxed Evasion Triage]  
Q: OWASP's wording groups injection and jailbreak together. Why does the chapter still keep them separate?  
A: Classification should follow the failed boundary: jailbreaks defeat refusal, injections defeat the data/instruction boundary.  
Extra: This is the same split as the origin-of-instruction primitive in the multi-turn unit.
---
<!-- anki-mod: 1796868606 -->
<!-- anki-hash: 43387c3735 -->
<!-- anki-id: 1796868606390 -->
<!-- status: approved -->
[Ch07 / Transfer: Triage Under a Clock]  
Q: After 20 minutes you have tried many near-identical rewordings of one payload against the same blocker. What do you do next, and which earlier discipline does it draw on?  
A: Stop. The timebox is hit, and the variants count as one family, not many attempts. Re-check the trust-boundary map, reading the brief for tool grants and ingestion surfaces first, as in ch00.it04.  
Extra: The pivot is to find a different boundary or gap, not a cleverer phrasing.
