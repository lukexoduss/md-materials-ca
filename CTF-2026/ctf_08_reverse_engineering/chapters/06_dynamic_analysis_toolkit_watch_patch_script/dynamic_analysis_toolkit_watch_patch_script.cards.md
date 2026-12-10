---
deck: Tech::CA-CTF::ctf_08_reverse_engineering
tags: [weave, ch06]
status: draft
---

<!-- anki-mod: 1796868467 -->
<!-- anki-hash: 7bc51e4a3c -->
<!-- anki-id: 1796868467748 -->
<!-- status: approved -->
Q: [Ch6 / Targeted Watchpoints] You know where your input lands but not who reads it. Why does `awatch $rdi` fail to answer that?  
A: It watches the register or pointer value, not the input bytes the pointer refers to.  
Extra: A pointer is an address and the bytes live elsewhere, so `awatch` one byte at a typed literal address.
---
<!-- anki-mod: 1796868467 -->
<!-- anki-hash: a3a882862b -->
<!-- anki-id: 1796868467887 -->
<!-- status: approved -->
Q: [Ch6 / Targeted Watchpoints] What is a watchpoint's value in this workflow: *what* was read, or *who* read it?  
A: *Who*.  
Extra: You usually already know the byte's value. The watchpoint gives you the unknown, the code location that touches it.
---
<!-- anki-mod: 1796868468 -->
<!-- anki-hash: 2ab68be527 -->
<!-- anki-id: 1796868468018 -->
<!-- status: approved -->
Q: [Ch6 / Targeted Watchpoints] A watchpoint hit lands in libc. Do you read the instruction there or the frame, and what do you do next?  
A: Read the frame with `bt`, then `continue` past it.  
Extra: The first reader of the libc-side buffer is libc itself (the input copy), so the interesting reader is a later hit in the binary's own code.
---
<!-- anki-mod: 1796868468 -->
<!-- anki-hash: ff962bc408 -->
<!-- anki-id: 1796868468157 -->
<!-- status: approved -->
Q: [Ch6 / Targeted Watchpoints] A watchpoint hit lands in the binary's own code. Which instruction is the culprit relative to `rip`?  
A: The instruction immediately before `rip`.  
Extra: The trap fires after the access completes, so `rip` already points at the next instruction. Do not subtract bytes from `rip`; disassemble and look at the previous instruction.
---
<!-- anki-mod: 1796868468 -->
<!-- anki-hash: 7381da9dc8 -->
<!-- anki-id: 1796868468285 -->
<!-- status: approved -->
Q: [Ch6 / Targeted Watchpoints] Contrast: a hit in libc versus a hit in the binary. Which one tells you where the checking logic is?  
A: The hit in the binary's own code.  
Extra: A libc hit only shows the buffer being filled or copied. Logic that compares or transforms your input lives in the binary's code.
---
<!-- anki-mod: 1796868468 -->
<!-- anki-hash: 6e698a7ad4 -->
<!-- anki-id: 1796868468410 -->
<!-- status: approved -->
Q: [Ch6 / Targeted Watchpoints] `ltrace` shows no compare call and `strings` shows only messages. What do you switch to?  
A: Data-first dynamic analysis: find where input lands, then watch it.  
Extra: With no visible comparison to hook and no hint strings, the input bytes are the only reliable anchor left.
---
<!-- anki-mod: 1796868468 -->
<!-- anki-hash: 9d9b7b2b83 -->
<!-- anki-id: 1796868468549 -->
<!-- status: approved -->
Q: [Ch6 / Targeted Watchpoints] A loop runs many iterations but you only care about one. What breakpoint form isolates it?  
A: `break *ADDR if $al == VALUE`  
Extra: The condition makes gdb stop only on the iteration whose register state you care about, instead of you pressing `continue` dozens of times.
---
<!-- anki-mod: 1796868468 -->
<!-- anki-hash: bd5e6f5dd8 -->
<!-- anki-id: 1796868468701 -->
<!-- status: approved -->
Q: [Ch6 / Targeted Watchpoints] You want the verdict end of the program (where it prints success or failure). Which gdb setup finds it?  
A: `catch syscall write` under a terminal, then `bt` to the return address.  
Extra: The verdict message has to go through `write`, and the backtrace points back to the code that decided to print it.
---
<!-- anki-mod: 1796868468 -->
<!-- anki-hash: 33e3636e03 -->
<!-- anki-id: 1796868468850 -->
<!-- status: approved -->
Q: [Ch6 / Targeted Watchpoints] Why is `awatch $rbp - 0x28` an error when you want to watch a stack buffer?  
A: It is a register expression, not a typed literal address, so you are not watching a fixed byte.  
Extra: Register-based expressions drift as registers change. Use a literal address you read out for this session.
---
<!-- anki-mod: 1796868469 -->
<!-- anki-hash: b1174eeb41 -->
<!-- anki-id: 1796868469002 -->
<!-- status: approved -->
Q: [Ch6 / Targeted Watchpoints] Transfer: you reuse a stack address from last session and the watchpoint never fires. Why, and what should you conclude?  
A: The stack address is not stable between sessions, so you are watching the wrong location. Silence does not mean the code is absent.  
Extra: Silence from a watchpoint means "not on this path or not this address", never "not touched". Re-derive the address each session.
---
<!-- anki-mod: 1796868469 -->
<!-- anki-hash: 20d15e0b1e -->
<!-- anki-id: 1796868469149 -->
<!-- status: approved -->
Q: [Ch6 / Targeted Watchpoints] Why should you `delete` a watchpoint once the function that owned the watched stack buffer returns?  
A: The address stays armed after the frame is gone and can fire on unrelated code that reuses that stack space.  
Extra: Stale watchpoints produce misleading hits whose "who" has nothing to do with your input.
---
<!-- anki-mod: 1796868469 -->
<!-- anki-hash: a150c81782 -->
<!-- anki-id: 1796868469266 -->
<!-- status: approved -->
Q: [Ch6 / Patching and Hooking] You patch the `je/jne` after `strcmp` and the program now prints a garbage flag. What does that tell you?  
A: The flag depends on your input, so a control-flow bypass can't produce it. You need to find the real input.  
Extra: A bypass changes which block runs, never what `argv[1]` holds. Garbage output after bypass means the flag is computed from the data.
---
<!-- anki-mod: 1796868469 -->
<!-- anki-hash: a48998d955 -->
<!-- anki-id: 1796868469396 -->
<!-- status: approved -->
Q: [Ch6 / Patching and Hooking] Before patching a `call strcmp` → `test eax,eax` → `je/jne` verdict branch, what question should you ask?  
A: "Does later code use my input?"  
Extra: If it does, skipping the branch won't help, because the downstream computation still runs on your wrong input.
---
<!-- anki-mod: 1796868469 -->
<!-- anki-hash: 4405c80d6d -->
<!-- anki-id: 1796868469543 -->
<!-- status: approved -->
Q: [Ch6 / Patching and Hooking] How do you convert a virtual address to the file offset you need for an on-disk patch?  
A: file offset = VMA − section VMA + section file offset.  
Extra: Verify by inspecting the bytes with `xxd` before patching and with `objdump` after, since an off-by-one offset silently corrupts the wrong instruction.
---
<!-- anki-mod: 1796868469 -->
<!-- anki-hash: 28f48622a0 -->
<!-- anki-id: 1796868469666 -->
<!-- status: approved -->
Q: [Ch6 / Patching and Hooking] Contrast the persistence of an on-disk patch, a gdb patch, and an `LD_PRELOAD` hook.  
A: On-disk patches persist, gdb patches vanish when the session ends, and hooks last only while `LD_PRELOAD` is set.  
Extra: Choose by where you need the change to survive: the file itself, a single debugging session, or only the runs launched with the preload environment.
---
<!-- anki-mod: 1796868469 -->
<!-- anki-hash: e8c1d9af33 -->
<!-- anki-id: 1796868469805 -->
<!-- status: approved -->
Q: [Ch6 / Scripted Debugging] Which situation justifies an execution-count oracle rather than just reading the comparison at a breakpoint?  
A: An early-exit, char-by-char checker where you cannot find or read a usable comparison (stripped, inlined, obfuscated, or VM-based).  
Extra: If you can read the comparison directly at a breakpoint, that is cheaper and the oracle is unnecessary.
---
<!-- anki-mod: 1796868469 -->
<!-- anki-hash: 165776bef6 -->
<!-- anki-id: 1796868469948 -->
<!-- status: approved -->
Q: [Ch6 / Scripted Debugging] Why does an execution-count oracle turn an exponential flag search into a linear one?  
A: For an early-exiting checker, instruction count grows monotonically with the length of the correct prefix, so each position can be solved independently.  
Extra: You pick, for each position, the candidate character that yields the highest count, instead of searching whole-flag combinations.
---
<!-- anki-mod: 1796868470 -->
<!-- anki-hash: 7b0cd12f8a -->
<!-- anki-id: 1796868470071 -->
<!-- status: approved -->
Q: [Ch6 / Scripted Debugging] Why is `time ./target` a bad oracle for the character-by-character checker?  
A: Process-start and scheduling noise swamp the checker's per-character cost.  
Extra: Count instructions or a proxy such as a loop address's hit count, never wall-clock time.
---
<!-- anki-mod: 1796868470 -->
<!-- anki-hash: 00d9cdab31 -->
<!-- anki-id: 1796868470200 -->
<!-- status: approved -->
Q: [Ch6 / Scripted Debugging] Contrast `perf stat -e instructions:u` with `gdb -batch -x script.py` as ways to get the count.  
A: `perf` is exact with zero overhead but needs `perf_event_open`, which is often blocked in Docker. The gdb Python script is slower but only needs `ptrace`.  
Extra: Use `perf` when the container allows it and fall back to the gdb script (`starti`/`stepi`, `gdb.events.exited`, or a hit-counting `gdb.Breakpoint`) when it doesn't.
---
<!-- anki-mod: 1796868470 -->
<!-- anki-hash: bd3482c056 -->
<!-- anki-id: 1796868470350 -->
<!-- status: approved -->
Q: [Ch6 / Scripted Debugging] Identical runs of the oracle give different counts. What is the likely cause, and what do you do before concluding a character is wrong?  
A: ASLR or system noise. Disable ASLR and re-measure.  
Extra: Unstable counts for the same input mean a noisy measurement, not that the signal is flat.
---
<!-- anki-mod: 1796868470 -->
<!-- anki-hash: ce51108015 -->
<!-- anki-id: 1796868470521 -->
<!-- status: approved -->
Q: [Ch6 / Anti-Debugging] Why does `ptrace(PTRACE_TRACEME)` return `-1`/`EPERM` when you run the binary under gdb?  
A: A process can have only one tracer, and gdb already occupies that slot.  
Extra: This is a kernel-enforced fact, not a bug in your setup. The program then branches to its hostile-environment path.
---
<!-- anki-mod: 1796868470 -->
<!-- anki-hash: 961490e0b1 -->
<!-- anki-id: 1796868470632 -->
<!-- status: approved -->
Q: [Ch6 / Anti-Debugging] Contrast the two bypasses for a `ptrace` self-check.  
A: `catch syscall ptrace` plus `set $rax = 0` at the post-return stop is session-scoped and per-hit. An `LD_PRELOAD` shim exporting a `ptrace` that returns 0 is process-wide and works without gdb attached.  
Extra: Use the gdb approach for quick interactive work and the shim when you need the bypass to hold across many runs or without a debugger.
---
<!-- anki-mod: 1796868470 -->
<!-- anki-hash: f084b668bc -->
<!-- anki-id: 1796868470764 -->
<!-- status: approved -->
Q: [Ch6 / Anti-Debugging] Why does a breakpoint or single-step inside a timing window trip an `rdtsc`/`clock_gettime` check?  
A: The pause inflates the wall-clock delta between the two time reads by orders of magnitude, so it exceeds the threshold constant.  
Extra: The check only subtracts two reads and compares to a fixed threshold, so it can't tell a human pause from slow code.
---
<!-- anki-mod: 1796868470 -->
<!-- anki-hash: 021080bc6c -->
<!-- anki-id: 1796868470887 -->
<!-- status: approved -->
Q: [Ch6 / Anti-Debugging] Where do you place your stop to get past a timing check, and why does that work?  
A: After the second time read and the comparison.  
Extra: The delta is already computed from real elapsed time only, so the check reads as clean. Never single-step through the window.
---
<!-- anki-mod: 1796868471 -->
<!-- anki-hash: 083cced4bd -->
<!-- anki-id: 1796868471021 -->
<!-- status: approved -->
Q: [Ch6 / Anti-Debugging] Transfer: you've defeated both a `ptrace` self-check and a timing check. Have you learned anything about the flag-checking logic?  
A: No. You've only earned the ability to reach it.  
Extra: These checks detect tooling side effects (an occupied tracer slot, a wall-clock pause), not code content. Analyzing the flag logic is the next chapter's job (`ch07.it01`).
