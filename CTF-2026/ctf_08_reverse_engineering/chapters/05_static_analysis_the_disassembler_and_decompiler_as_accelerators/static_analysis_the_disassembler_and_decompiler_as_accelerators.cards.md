---
deck: Tech::CA-CTF::ctf_08_reverse_engineering
tags: [weave, ch05]
status: draft
---

<!-- anki-mod: 1796868463 -->
<!-- anki-hash: b1dad42ce6 -->
<!-- anki-id: 1796868463745 -->
<!-- status: approved -->
Q: [Ch05 / Ghidra Orientation] Why is the file offset the safe shared coordinate between gdb and Ghidra?  
A: Runtime addresses move with the load base, and Ghidra's image base is its own choice. The file offset is fixed by the binary itself.  
Extra: Convert with offset = address − that tool's base, then add the other tool's base. Never type one tool's address into the other.
---
<!-- anki-mod: 1796868463 -->
<!-- anki-hash: 6296d2ad86 -->
<!-- anki-id: 1796868463883 -->
<!-- status: approved -->
Q: [Ch05 / Ghidra Orientation] You have a gdb breakpoint address from a PIE run and need that spot in Ghidra. What is the conversion?  
A: Subtract the run's base (from `info proc mappings`) to get the offset, add Ghidra's image base, then press `G`.  
Extra: Read the base again on every new run, because a stale base from an earlier run gives a wrong offset.
---
<!-- anki-mod: 1796868464 -->
<!-- anki-hash: 154a362280 -->
<!-- anki-id: 1796868464019 -->
<!-- status: approved -->
Q: [Ch05 / Ghidra Orientation] You land on `??` in the Listing. What do you do, and what do you check afterward?  
A: Press `D` to disassemble, then compare the decoded bytes against the bytes you saw in gdb.  
Extra: The Listing is only a decoding of the bytes. When it disagrees with what you observed, the bytes win.
---
<!-- anki-mod: 1796868464 -->
<!-- anki-hash: 9fb6ac17dc -->
<!-- anki-id: 1796868464169 -->
<!-- status: approved -->
Q: [Ch05 / Ghidra Orientation] Why is it risky to rename a function because its decompiled output looks like a known routine?  
A: `FUN_` names and types like `undefined8` are auto-generated guesses. A rename made from appearance bakes a guess into your database as if it were fact.  
Extra: Write down the trace evidence first, then rename. A name must come from something you observed.
---
<!-- anki-mod: 1796868464 -->
<!-- anki-hash: 5ed6353573 -->
<!-- anki-id: 1796868464296 -->
<!-- status: approved -->
Q: [Ch05 / Ghidra Orientation] Contrast: when you need to know who points at an address, and when should you instead open a different tool?  
A: For references, use `Ctrl+Shift+F` and go one hop. For tool trouble that lasts past 20 minutes, switch to Cutter or radare2.  
Extra: Both rules cap scope and time. The goal is understanding the binary, not winning an argument with the tool.
---
<!-- anki-mod: 1796868464 -->
<!-- anki-hash: b881e36efe -->
<!-- anki-id: 1796868464422 -->
<!-- status: approved -->
Q: [Ch05 / Finding main] Why is reading `_start` for program logic a mistake in a stripped binary?  
A: The entry point is a runtime stub that sets up registers and calls `__libc_start_main`. It is not `main` and holds no program logic.  
Extra: The useful fact in the stub is the value passed to `__libc_start_main`, not the stub's own code.
---
<!-- anki-mod: 1796868464 -->
<!-- anki-hash: 39ffc1fedc -->
<!-- anki-id: 1796868464570 -->
<!-- status: approved -->
Q: [Ch05 / Finding main] At the `__libc_start_main` call in the entry stub, which register holds the address of `main`?  
A: `rdi`.  
Extra: The call's `rsi` is `argc` and `rdx` is `argv`. Taking `rdi` is a fact from the call itself, not a guess from a code pattern.
---
<!-- anki-mod: 1796868464 -->
<!-- anki-hash: ae390bcf83 -->
<!-- anki-id: 1796868464752 -->
<!-- status: approved -->
Q: [Ch05 / Finding main] Why is an `objdump` label or a function-prologue pattern not enough to call a function `main`?  
A: Labels in a stripped binary are heuristic, and many functions share the same prologue. Neither one is tied to what actually runs.  
Extra: Stop at the candidate under gdb and check `argc` and `argv` against how you launched the program.
---
<!-- anki-mod: 1796868464 -->
<!-- anki-hash: 7b69a28239 -->
<!-- anki-id: 1796868464912 -->
<!-- status: approved -->
Q: [Ch05 / Finding main] Contrast: how do you compute the breakpoint address for `main` in a non-PIE binary versus a PIE one?  
A: Non-PIE: use the address directly. PIE: use `base + offset`, with the base read from `info proc mappings` for this run.  
Extra: In a PIE the file address is only an offset until a base is added.
---
<!-- anki-mod: 1796868465 -->
<!-- anki-hash: c3c37e1324 -->
<!-- anki-id: 1796868465078 -->
<!-- status: approved -->
Q: [Ch05 / Finding main] Why is `echo $?` a bad verdict on a check when its value never changed across inputs?  
A: A value identical for accepted and rejected inputs carries no information about the check. It may be a stale status from something else entirely.  
Extra: Take the verdict from the deciding branch and its operands at a breakpoint instead.
---
<!-- anki-mod: 1796868465 -->
<!-- anki-hash: a8b1f954ae -->
<!-- anki-id: 1796868465269 -->
<!-- status: approved -->
Q: [Ch05 / Backward Slicing] The failure message is visible but nothing has a name. What is the first move?  
A: Cross-reference the string, then go one block back to the branch that reaches it.  
Extra: The string is the one landmark you can see, so slice backward from it.
---
<!-- anki-mod: 1796868465 -->
<!-- anki-hash: c44b6fe662 -->
<!-- anki-id: 1796868465433 -->
<!-- status: approved -->
Q: [Ch05 / Backward Slicing] Why slice every xref to the failure string rather than stopping at the first?  
A: Each xref is a separate path into a failure block. The first may be a length check while a later one is the real content check.  
Extra: Ask of each xref: what condition reaches this block? Stopping at the first is a named trap.
---
<!-- anki-mod: 1796868465 -->
<!-- anki-hash: 0ce2adc08f -->
<!-- anki-id: 1796868465570 -->
<!-- status: approved -->
Q: [Ch05 / Backward Slicing] You reach a `cmp` or `test` while slicing. What do you do with its operands?  
A: Name both operands, then walk each backward until it ends in a load from the input buffer, a constant, a table entry, or a call result.  
Extra: Naming both sides turns a vague comparison into a concrete question about two values.
---
<!-- anki-mod: 1796868465 -->
<!-- anki-hash: 235924662b -->
<!-- anki-id: 1796868465685 -->
<!-- status: approved -->
Q: [Ch05 / Backward Slicing] One operand is a `call` result. What do you record, and when do you enter the callee?  
A: Record what went in (`rdi`, `rsi`, ...) and what came out (`rax`). Enter the callee only if the call is direct and you need its internals.  
Extra: Many calls can stay as black boxes, and the input/output pair is often enough to finish the slice.
---
<!-- anki-mod: 1796868465 -->
<!-- anki-hash: 8a88cce43a -->
<!-- anki-id: 1796868465820 -->
<!-- status: approved -->
Q: [Ch05 / Backward Slicing] Contrast: what is the difference between `lea` and a `mov` from `[...]` when tracing an operand?  
A: `lea` computes an address without touching memory. `mov` from `[...]` loads the value stored there.  
Extra: Mixing them up makes you trace a pointer when the value matters, or the reverse.
---
<!-- anki-mod: 1796868465 -->
<!-- anki-hash: ddcd09d876 -->
<!-- anki-id: 1796868465971 -->
<!-- status: approved -->
Q: [Ch05 / Backward Slicing] A `je` goes to a block. Why can't you read "taken" as success or as failure without more information?  
A: `je` taken only means the operands were equal. Whether that is success or failure depends on which successor holds the failure block in the CFG.  
Extra: Always check the arrow before labeling a branch outcome.
---
<!-- anki-mod: 1796868466 -->
<!-- anki-hash: 7c1d05f4b1 -->
<!-- anki-id: 1796868466109 -->
<!-- status: approved -->
Q: [Ch05 / Backward Slicing] Why does reading `ja` or `jb` as a signed or "≥" comparison put a length boundary off by one?  
A: They are unsigned and strict. `ja` jumps only when the left value is above the right, so equality does not jump.  
Extra: If `ja` leads to the failure block, a length equal to the limit is accepted.
---
<!-- anki-mod: 1796868466 -->
<!-- anki-hash: 76cbbecda7 -->
<!-- anki-id: 1796868466238 -->
<!-- status: approved -->
Q: [Ch05 / Backward Slicing] The slice is finished. What is the verification step?  
A: Set one breakpoint at the deciding branch, then read `eflags` and the two operands.  
Extra: This tests the slice against reality with a single stop instead of tracing the whole run.
---
<!-- anki-mod: 1796868466 -->
<!-- anki-hash: ee0898d276 -->
<!-- anki-id: 1796868466360 -->
<!-- status: approved -->
Q: [Ch05 / Backward Slicing] A write-up gives you a breakpoint address for a PIE. Why must you not copy its base address?  
A: The base is chosen per run, so another person's mapping does not describe yours.  
Extra: Read your own `info proc mappings` and compute `base + offset` for each new run.
---
<!-- anki-mod: 1796868466 -->
<!-- anki-hash: 2f7837ec36 -->
<!-- anki-id: 1796868466483 -->
<!-- status: approved -->
Q: [Ch05 / Decompiler Lies] Why do you run the trace first and read the pseudo-C second?  
A: The trace gives observed values, which are evidence. The pseudo-C is a hypothesis. Reading it first anchors you on a story that may be wrong.  
Extra: Diff three expressions between the trace and the pseudo-C, retype, then re-run a known input.
---
<!-- anki-mod: 1796868466 -->
<!-- anki-hash: 34c4ad4c15 -->
<!-- anki-id: 1796868466613 -->
<!-- status: approved -->
Q: [Ch05 / Decompiler Lies] Why might Ghidra show two variables where the source had one buffer or value?  
A: An inlined copy compiles to two stores, and the decompiler may model each store as a separate variable.  
Extra: The binary shows accesses, not the source's declared objects.
---
<!-- anki-mod: 1796868466 -->
<!-- anki-hash: 36e45953aa -->
<!-- anki-id: 1796868466736 -->
<!-- status: approved -->
Q: [Ch05 / Decompiler Lies] Why does the pseudo-C show a constant like `0xffffffa5` for a one-byte comparison?  
A: A one-byte immediate with its high bit set was sign-extended to 32 bits, and the decompiler printed the extended value.  
Extra: The real comparison was on one byte. The 32-bit constant is an artifact of extension.
---
<!-- anki-mod: 1796868466 -->
<!-- anki-hash: e5f2da688c -->
<!-- anki-id: 1796868466858 -->
<!-- status: approved -->
Q: [Ch05 / Decompiler Lies] Contrast: after `movzx`, what range does a one-byte value take, and how does that differ from sign extension?  
A: Zero-extension keeps the value in 0–255. Sign-extension turns a byte above 127 into a negative number.  
Extra: A signed-typed compare of an unsigned byte will never match values above 127.
---
<!-- anki-mod: 1796868466 -->
<!-- anki-hash: 2d5d3e552e -->
<!-- anki-id: 1796868466982 -->
<!-- status: approved -->
Q: [Ch05 / Decompiler Lies] The decompiled model says an input should be rejected, yet the trace shows it accepted. What does that signal?  
A: Stop trusting the decompiler's types. Retype the variable (for example, to an unsigned byte) and re-run the known input.  
Extra: A model that contradicts an observed result is wrong somewhere, and types are the usual place to look.
---
<!-- anki-mod: 1796868467 -->
<!-- anki-hash: 6bdd9a6d4b -->
<!-- anki-id: 1796868467118 -->
<!-- status: approved -->
Q: [Ch05 / Decompiler Lies] You see `imul` by a large rounded constant followed by `shr`. What is your hypothesis, and what do you not assume?  
A: It is probably division by a constant. Do not assume Ghidra will fold it to `/ 10`, because that idiom folding depends on the version.  
Extra: Check the divisor against a traced input and output instead of relying on how it was rendered.
---
<!-- anki-mod: 1796868467 -->
<!-- anki-hash: f42057cc61 -->
<!-- anki-id: 1796868467237 -->
<!-- status: approved -->
Q: [Ch05 / Decompiler Lies] Boundary: what does a trace prove, and what does it not?  
A: It proves the behaviour for the inputs you actually ran, but not for all inputs.  
Extra: Pair the trace with the code structure before generalizing from it.
---
<!-- anki-mod: 1796868467 -->
<!-- anki-hash: ce34b4264e -->
<!-- anki-id: 1796868467367 -->
<!-- status: approved -->
Q: [Ch05 / Decompiler Lies] Boundary: what can the binary not tell you about the original program's types?  
A: Declared sizes and source types. It only shows how memory was accessed.  
Extra: A recovered type is an inference from accesses, so check it against runtime behaviour.
---
<!-- anki-mod: 1796868467 -->
<!-- anki-hash: 74efb0f5fd -->
<!-- anki-id: 1796868467487 -->
<!-- status: approved -->
Q: [Ch05 / Decompiler Lies] Transfer: the pseudo-C ends a function with a stack-canary comparison. How should you treat it?  
A: As compiler hardening, not as program logic, so leave it out of your backward slice.  
Extra: Recognizing canary lines keeps you from chasing a check that has nothing to do with the success condition.
---
<!-- anki-mod: 1796868467 -->
<!-- anki-hash: 3ce4c6462e -->
<!-- anki-id: 1796868467613 -->
<!-- status: approved -->
Q: [Ch05 / Decompiler Lies] Transfer: the pseudo-C and your trace disagree about which input is accepted. Which earlier techniques do you reuse?  
A: Slice backward from the failure string to the real compare (ch05.it03), and check sign versus zero extension and the flags (ch03.it02).  
Extra: Re-triage if the disagreement stays unexplained for 20 minutes.
