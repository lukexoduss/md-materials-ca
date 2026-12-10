---
deck: Tech::CA-CTF::ctf_08_reverse_engineering
tags: [weave, ch09]
status: draft
---

<!-- anki-mod: 1796868478 -->
<!-- anki-hash: 749af80e54 -->
<!-- anki-id: 1796868478591 -->
<!-- status: approved -->
Q: [Ch09 / Triage Protocol] Why order triage by ascending cost (`file` → `strings` → `ltrace`/`strace` → gdb/Ghidra → solver) instead of starting with the most powerful tool?  
A: Each cheap step can end the hunt or sharpen the hypothesis for almost no time, while expensive steps only pay off once the cheap ones have narrowed the question.  
Extra: `ltrace` solved crackme0x00 in about a minute, where decompiler reading would have taken hours.
---
<!-- anki-mod: 1796868478 -->
<!-- anki-hash: 1efbc5911e -->
<!-- anki-id: 1796868478708 -->
<!-- status: approved -->
Q: [Ch09 / Triage Protocol] `strings` and `ltrace` both print nothing useful. Why is that not evidence the binary has no readable oracle?  
A: Silence can come from a tool's blind spot (static linking, a packed stub, a tracer collision) rather than from the binary's contents.  
Extra: Log it as "tool blind", then move to a technique that doesn't share that blind spot.
---
<!-- anki-mod: 1796868478 -->
<!-- anki-hash: 1df958187a -->
<!-- anki-id: 1796868478834 -->
<!-- status: approved -->
Q: [Ch09 / Triage Protocol] The binary is statically linked and `ltrace` shows no library calls. What is the next move, and why?  
A: Treat it as an `ltrace` blind spot and observe the compare directly with `strace` or a gdb breakpoint on the program's own comparison.  
Extra: Static linking removes the dynamic-library calls that `ltrace` hooks, so there is nothing for it to intercept.
---
<!-- anki-mod: 1796868478 -->
<!-- anki-hash: 6b5f62f83d -->
<!-- anki-id: 1796868478964 -->
<!-- status: approved -->
Q: [Ch09 / Reimplement vs Bypass] When do you reimplement the check, and when do you bypass it?  
A: Reimplement when the flag is the input you must derive. Bypass when the success path prints the flag itself.  
Extra: Bypassing is wasted effort if the flag only exists as the valid input, because the success branch never emits it.
---
<!-- anki-mod: 1796868479 -->
<!-- anki-hash: fdaa70509d -->
<!-- anki-id: 1796868479089 -->
<!-- status: approved -->
Q: [Ch09 / Abandon Rules] The remaining check is a hash of your input and you have no oracle to query. Why does reimplementing it not get you to the flag?  
A: Reimplementing gives you a checker, not the input, and with no oracle to steer by you can only guess against it.  
Extra: This is one of the abandon conditions: drop the path rather than spend the timebox on it.
---
<!-- anki-mod: 1796868479 -->
<!-- anki-hash: 63278ff508 -->
<!-- anki-id: 1796868479213 -->
<!-- status: approved -->
Q: [Ch09 / Abandon Rules] You hit 2× the timebox and have collected no new evidence since the last checkpoint. What does the protocol say to do?  
A: Abandon the current path instead of extending it, and write down why.  
Extra: Time spent without new evidence is sunk cost, so the extra minutes would not change your odds.
---
<!-- anki-mod: 1796868479 -->
<!-- anki-hash: dabbc4e70e -->
<!-- anki-id: 1796868479353 -->
<!-- status: approved -->
Q: [Ch09 / Triage Order Misconception] A teammate says "start with the decompiler because it is the strongest tool, so it is the safest." What is wrong with that claim?  
A: Strength is not speed. The cheap oracle usually answers faster, and the decompiler is for when the cheap ones fail.  
Extra: Reading pseudo-C first costs hours and risks anchoring on a misleading reading of the code.
---
<!-- anki-mod: 1796868479 -->
<!-- anki-hash: 72eaf9d290 -->
<!-- anki-id: 1796868479489 -->
<!-- status: approved -->
Q: [Ch09 / Packed Binary Trigger] The file is small, has very few strings and odd section names. What do you do first, and why?  
A: Run the known unpacker on a copy of the file.  
Extra: Compressed bytes look like noise, so disassembling them yields garbage, and the sparse strings are the symptom.
---
<!-- anki-mod: 1796868479 -->
<!-- anki-hash: f49db9252d -->
<!-- anki-id: 1796868479619 -->
<!-- status: approved -->
Q: [Ch09 / Missing strcmp Trigger] After `scanf`, `ltrace` shows no `strcmp`. What is the correct next step?  
A: Trace the program's own compare, such as a gdb breakpoint on the comparison instruction, instead of hunting for a string oracle.  
Extra: The compare is custom or inlined, so no library call exists for `ltrace` to catch.
---
<!-- anki-mod: 1796868479 -->
<!-- anki-hash: 89a098dbfd -->
<!-- anki-id: 1796868479741 -->
<!-- status: approved -->
Q: [Ch09 / Encoded Constants] Constants in memory don't start with the flag prefix. Why not declare them plaintext, and what do you test?  
A: They may be transformed, so apply a candidate transform to one byte and check it against the known prefix byte.  
Extra: The flag prefix is known plaintext, which makes it a cheap falsifier for any transform hypothesis.
---
<!-- anki-mod: 1796868479 -->
<!-- anki-hash: 8ebdaeafb9 -->
<!-- anki-id: 1796868479891 -->
<!-- status: approved -->
Q: [Ch09 / Immediate Compare] You see `cmp reg, immediate` right after the input is read. What do you do with the immediate?  
A: Convert it (as ASCII, signed or unsigned integer, etc.) and test it as the candidate value, instead of reading unrelated filler code.  
Extra: A compare against a constant right after input is the most likely verdict point.
---
<!-- anki-mod: 1796868480 -->
<!-- anki-hash: 7f87aba29e -->
<!-- anki-id: 1796868480036 -->
<!-- status: approved -->
Q: [Ch09 / Stall Rule] It is minute 30 and you have no hypothesis. What is the prescribed move?  
A: Run the oracles you skipped and take hint 1, rather than opening more tools.  
Extra: More tools without a question just spreads attention, whereas a skipped cheap oracle may settle the question outright.
---
<!-- anki-mod: 1796868480 -->
<!-- anki-hash: 4ffaa6f17d -->
<!-- anki-id: 1796868480158 -->
<!-- status: approved -->
Q: [Ch09 / Hypothesis Discipline] Why must each notebook hypothesis have a kill test written before you run it?  
A: Without a pre-committed falsifier, any outcome can be rationalized as support, so the hypothesis carries no information.  
Extra: Writing the prediction first is what makes the experiment capable of surprising you.
---
<!-- anki-mod: 1796868480 -->
<!-- anki-hash: b213f72b1d -->
<!-- anki-id: 1796868480291 -->
<!-- status: approved -->
Q: [Ch09 / Evidence Hierarchy] Why is the annotated trace the evidence and pseudo-C only a cross-check?  
A: The trace is observed behavior, while decompiler output is inferred and can mislead through merged variables or wrong types.  
Extra: When the two disagree, trust the trace and find out why the decompiler diverged.
---
<!-- anki-mod: 1796868480 -->
<!-- anki-hash: 5528896cea -->
<!-- anki-id: 1796868480407 -->
<!-- status: approved -->
Q: [Ch09 / Hints] When does a hint count as "yours"?  
A: When you can re-derive it from your own observation of the binary.  
Extra: A hint you can only follow trains hint-following, and that does not carry over to an unseen binary.
---
<!-- anki-mod: 1796868480 -->
<!-- anki-hash: 86cdf7333f -->
<!-- anki-id: 1796868480535 -->
<!-- status: approved -->
Q: [Ch09 / Writeup Use] Why copy a write-up's method but never its numbers or flags?  
A: Constants and flags are specific to that binary instance, while the method is what transfers.  
Extra: Two write-ups can even disagree on a specific, such as a length rule, so only your own binary settles it.
---
<!-- anki-mod: 1796868480 -->
<!-- anki-hash: bd8cf08a10 -->
<!-- anki-id: 1796868480665 -->
<!-- status: approved -->
Q: [Ch09 / Differential Test] Why include 32-bit signed edge cases in the differential test of your reimplementation?  
A: Overflow and sign semantics can make the original diverge from your version on inputs that typical tests never hit.  
Extra: A reimplementation that matches only on "normal" inputs is not yet proof.
---
<!-- anki-mod: 1796868480 -->
<!-- anki-hash: 942d53100a -->
<!-- anki-id: 1796868480782 -->
<!-- status: approved -->
Q: [Ch09 / Differential Test] Why do length, NUL bytes and high-bit characters belong in the differential test?  
A: C string handling stops at NUL and may treat high-bit bytes as signed, so the binary can disagree with a naive reimplementation exactly at those boundaries.  
Extra: These are the places where the binary's actual behavior, not your model of it, decides the verdict.
---
<!-- anki-mod: 1796868480 -->
<!-- anki-hash: c1c2ad906c -->
<!-- anki-id: 1796868480908 -->
<!-- status: approved -->
Q: [Ch09 / Filler Code] Why is reimplementing code that never touched the verdict an error?  
A: Code with no data flow into the verdict cannot change the result, so reimplementing it spends time and adds nothing.  
Extra: Check what feeds the verdict first and reimplement only that slice.
---
<!-- anki-mod: 1796868481 -->
<!-- anki-hash: 81ba7b41d0 -->
<!-- anki-id: 1796868481035 -->
<!-- status: approved -->
Q: [Ch09 / Cold Start] The file looks just like one you solved before. Why still run the full triage table?  
A: Resemblance is surface-level, and a variant may change the oracle, packing or compare.  
Extra: Skipping triage on familiar-looking files is how you apply last time's answer to this time's different binary.
---
<!-- anki-mod: 1796868481 -->
<!-- anki-hash: e6acd3a12b -->
<!-- anki-id: 1796868481162 -->
<!-- status: approved -->
Q: [Ch09 / Cold Start Clock] At 50 minutes you have found no verdict branch. What does the protocol say?  
A: Re-triage from the top of the table.  
Extra: A verdict branch should exist by then if your approach were right, so its absence points to a faulty earlier assumption.
---
<!-- anki-mod: 1796868481 -->
<!-- anki-hash: f4b38111ea -->
<!-- anki-id: 1796868481282 -->
<!-- status: approved -->
Q: [Ch09 / Cold Start Clock] At 2:30 you have no flag candidate. What are your options, and what must you do regardless?  
A: Choose between a bypass or dropping the current hypothesis, and write the post-mortem either way.  
Extra: The post-mortem is what turns a failed run into practice material.
---
<!-- anki-mod: 1796868481 -->
<!-- anki-hash: 29d5310798 -->
<!-- anki-id: 1796868481406 -->
<!-- status: approved -->
Q: [Ch09 / Oracle Choice] The oracle that worked last binary was `ltrace` showing a `strcmp`. Why check what this binary compares before reusing it?  
A: This binary may compare byte by byte in its own loop, where `ltrace` stays silent, so the right oracle depends on the compare mechanism.  
Extra: Choose the oracle from what this binary does, not from what worked last time.
---
<!-- anki-mod: 1796868481 -->
<!-- anki-hash: b27050da6c -->
<!-- anki-id: 1796868481532 -->
<!-- status: approved -->
Q: [Ch09 / Post-Mortem] You didn't find the flag in time. Why is "the method failed" the wrong conclusion?  
A: A post-mortem separates a method failure from an execution or knowledge gap, and an unfinished run usually points at a specific gap, such as slow stack reading.  
Extra: Those stall points feed the next spiral audit.
---
<!-- anki-mod: 1796868481 -->
<!-- anki-hash: 83ac3c0be6 -->
<!-- anki-id: 1796868481656 -->
<!-- status: approved -->
Q: [Ch09 / Stack and Calling Convention] Why does `ret` find the correct return address?  
A: `call` pushed it, and a balanced function leaves `rsp` exactly where `call` set it, so `ret` pops that value into `rip`.  
Extra: Any unbalanced push or pop breaks this, which is why stack imbalance crashes at function exit.
---
<!-- anki-mod: 1796868481 -->
<!-- anki-hash: 3e7c5cac11 -->
<!-- anki-id: 1796868481782 -->
<!-- status: approved -->
Q: [Ch09 / Stack Frames] After `push rbp; mov rbp, rsp`, what sits at `[rbp]` and at `[rbp+8]`?  
A: `[rbp]` holds the caller's saved `rbp`, and `[rbp+8]` holds the return address.  
Extra: `call` pushed the return address before the prologue pushed `rbp`, so it sits one slot higher.
---
<!-- anki-mod: 1796868481 -->
<!-- anki-hash: d8964d12d8 -->
<!-- anki-id: 1796868481908 -->
<!-- status: approved -->
Q: [Ch09 / Stack Frames] Under `-O0`, why does the prologue spill `rdi` and `rsi` to `[rbp-k]`?  
A: Arguments arrive in caller-saved registers that any later call may clobber, so values needed afterward must be kept in memory.  
Extra: Optimized builds keep them in registers when no call intervenes.
---
<!-- anki-mod: 1796868482 -->
<!-- anki-hash: 6aa1220916 -->
<!-- anki-id: 1796868482032 -->
<!-- status: approved -->
Q: [Ch09 / Frame Layout] Source declares `a` then `b`. Can you assume `a` has the higher address in the frame?  
A: No. Allocation order chosen by the compiler decides the offsets, not source order.  
Extra: Read offsets from your own listing rather than assuming a layout from the source.
---
<!-- anki-mod: 1796868482 -->
<!-- anki-hash: a87f63dc66 -->
<!-- anki-id: 1796868482158 -->
<!-- status: approved -->
Q: [Ch09 / Boundary Conditions] A leaf function shows no `sub rsp` yet uses locals. Where are they, and why is that safe?  
A: They sit in the red zone below `rsp`, which is safe because a leaf makes no calls that could overwrite that area.  
Extra: Don't read "no `sub rsp`" as "no locals".
---
<!-- anki-mod: 1796868482 -->
<!-- anki-hash: 65d1f25a34 -->
<!-- anki-id: 1796868482283 -->
<!-- status: approved -->
Q: [Ch09 / Boundary Conditions] Why use $S_0$-relative offsets instead of absolute stack addresses when PIE or ASLR is on?  
A: Absolute addresses change on every run, while offsets from the stack start $S_0$ stay stable.  
Extra: Predictions written as offsets can be checked across runs, but absolute ones cannot.
---
<!-- anki-mod: 1796868482 -->
<!-- anki-hash: f565431200 -->
<!-- anki-id: 1796868482415 -->
<!-- status: approved -->
Q: [Ch09 / Boundary Conditions] Under `-O2`, locals are addressed off `rsp` instead of `rbp`. Why?  
A: The compiler omits the frame pointer and uses `rbp` as a general-purpose register, so offsets hang off `rsp`.  
Extra: Don't expect the `[rbp-k]` pattern when reading optimized code.
---
<!-- anki-mod: 1796868482 -->
<!-- anki-hash: 3b8bef011d -->
<!-- anki-id: 1796868482532 -->
<!-- status: approved -->
Q: [Ch09 / Honesty Rule] Why must a prediction be written before gdb runs to count as a prediction?  
A: Only a committed prediction lets gdb act as an independent oracle, since afterward hindsight bends your notes to fit what you saw.  
Extra: Notes written after the fact record what gdb showed, not whether you understood the frame.
---
<!-- anki-mod: 1796868482 -->
<!-- anki-hash: fb1e742e01 -->
<!-- anki-id: 1796868482657 -->
<!-- status: approved -->
Q: [Ch09 / Transfer: Compiler Variance] Your tutorial lists exact frame offsets, but your gcc produces different bytes. What do you trust?  
A: Your own listing, since the offsets you wrote down are only valid for the compiler and flags that produced them.  
Extra: A different gcc version can change allocation order and register use, so rederive offsets from the listing in front of you.
