---
deck: Tech::CA-CTF::ctf_08_reverse_engineering
tags: [weave, ch04]
status: draft
---

<!-- anki-mod: 1796868459 -->
<!-- anki-hash: 1d04c5bc17 -->
<!-- anki-id: 1796868459743 -->
<!-- status: approved -->
**[Ch04 / Stack Mechanics: push, pop]**  
Q: In what order do the two steps of `push rax` happen, and what does that order do to `rsp`?  
A: `rsp` is decremented by 8 first, then the value is stored at the new `[rsp]`.  
Extra: The stack grows toward lower addresses, so a push moves `rsp` down (observed `…e868` → `…e860`).
---
<!-- anki-mod: 1796868459 -->
<!-- anki-hash: e8c4447850 -->
<!-- anki-id: 1796868459860 -->
<!-- status: approved -->
**[Ch04 / Stack Mechanics: push, pop]**  
Q: After `pop rbx`, is the popped value still in memory at the old slot?  
A: Yes. `pop` loads the value, then adds 8 to `rsp`; it never zeroes the slot.  
Extra: "Freed" stack memory is just below/above `rsp` by convention, so stale values stay readable in `x/4gx $rsp-16` until something overwrites them.
---
<!-- anki-mod: 1796868459 -->
<!-- anki-hash: 51543d75e1 -->
<!-- anki-id: 1796868459994 -->
<!-- status: approved -->
**[Ch04 / Stack Mechanics: call vs ret]**  
Q: What exactly does `call target` do to the stack and `rip`?  
A: It pushes the address of the next instruction (the return address), then sets `rip` to the target.  
Extra: `call` is equivalent to a push of the next-instruction address plus a jump, so `rsp` drops by 8.
---
<!-- anki-mod: 1796868460 -->
<!-- anki-hash: 7c87432049 -->
<!-- anki-id: 1796868460120 -->
<!-- status: approved -->
**[Ch04 / Stack Mechanics: call vs ret]**  
Q: Why does `ret` jump to wherever the top stack slot points, even if that slot was overwritten by a buffer overflow?  
A: `ret` is just `rip` ← `[rsp]`, then `rsp += 8`. The CPU has no notion of frames or valid return addresses.  
Extra: This is why an overwritten return slot redirects control flow: the hardware trusts the slot blindly.
---
<!-- anki-mod: 1796868460 -->
<!-- anki-hash: 2ebf664921 -->
<!-- anki-id: 1796868460592 -->
<!-- status: approved -->
**[Ch04 / Stack Mechanics: Debugging view]**  
Q: Which gdb command shows the top four 8-byte stack slots in hex, and what does `$rsp` point to in that output?  
A: `x/4gx $rsp`; `$rsp` is the address of the first (lowest-address) slot, the top of the stack.  
Extra: The following slots at higher addresses are older stack contents (e.g. caller's data and the return address deeper in).
---
<!-- anki-mod: 1796868460 -->
<!-- anki-hash: 0daf81fc11 -->
<!-- anki-id: 1796868460715 -->
<!-- status: approved -->
**[Ch04 / Frames: Prologue recognition]**  
Q: A function starts with `push rbp; mov rbp, rsp; sub rsp, 0x20`. Where do locals live, and how many bytes sit below the return address?  
A: Locals are at negative offsets from `rbp` (`[rbp-…]`), and 8 + 0x20 = 0x28 bytes sit below the return address.  
Extra: The 8 is the saved `rbp`; the return address sits just above it at `[rbp+8]`.
---
<!-- anki-mod: 1796868460 -->
<!-- anki-hash: 68aa51a45a -->
<!-- anki-id: 1796868460833 -->
<!-- status: approved -->
**[Ch04 / Frames: Contrast of anchors]**  
Q: Contrast: a function begins `sub rsp, 0x18` and never mentions `rbp`. How are locals addressed compared with an `rbp`-framed function?  
A: Locals are addressed at positive offsets from `rsp` (`[rsp+8]`), not at negative offsets from `rbp`.  
Extra: Without a frame pointer the compiler uses `rsp` as the anchor, so offsets count up from the lowest address of the block.
---
<!-- anki-mod: 1796868460 -->
<!-- anki-hash: 8e150dc09b -->
<!-- anki-id: 1796868460962 -->
<!-- status: approved -->
**[Ch04 / Frames: Optimisation boundary]**  
Q: Why must you confirm `push rbp` is actually present before reading `[rbp-0x14]` in an optimised binary?  
A: At `-O2` `rbp` is often just a general-purpose register, so `[rbp-…]` need not be a stack local.  
Extra: Reading frame offsets from an `rbp` that isn't a frame pointer produces a wrong layout map.
---
<!-- anki-mod: 1796868461 -->
<!-- anki-hash: 3080f2eafa -->
<!-- anki-id: 1796868461101 -->
<!-- status: approved -->
**[Ch04 / Frames: Variable identity]**  
Q: In a stripped or `-O0` binary without debug info, what actually identifies a local variable?  
A: An offset plus a size, never a name.  
Extra: Names exist only in `-g` debug sections; the code itself uses only addresses and widths.
---
<!-- anki-mod: 1796868461 -->
<!-- anki-hash: cf5826dbc9 -->
<!-- anki-id: 1796868461236 -->
<!-- status: approved -->
**[Ch04 / Frames: Mapping technique]**  
Q: What is the fastest way to identify a local's slot and size when annotating a frame?  
A: Find the initial `mov [slot], imm` store; its size word and constant identify the slot, then confirm with an `x/6gx $rsp` dump.  
Extra: The first store reveals the width (byte/word/dword/qword) and the planted value, which you can then spot in the dump.
---
<!-- anki-mod: 1796868461 -->
<!-- anki-hash: 86566afb4e -->
<!-- anki-id: 1796868461371 -->
<!-- status: approved -->
**[Ch04 / Frames: Epilogue]**  
Q: What does `leave; ret` do, in terms of `rsp`, `rbp` and `rip`?  
A: `leave` sets `rsp` ← `rbp` then pops the caller's `rbp`; `ret` then pops the return address into `rip`.  
Extra: This is why the return address sits just above the saved `rbp` in an `-O0` frame.
---
<!-- anki-mod: 1796868461 -->
<!-- anki-hash: 511af20d68 -->
<!-- anki-id: 1796868461488 -->
<!-- status: approved -->
**[Ch04 / Frames: Layout across builds]**  
Q: Two builds of the same source show the same total frame size but different local offsets. Why can't you reuse your slot map?  
A: Compilers choose slot placement independently of declaration order, so the layout can change even when the footprint matches.  
Extra: Never assume declaration order or offsets carry across builds; re-derive from the stores.
---
<!-- anki-mod: 1796868461 -->
<!-- anki-hash: 2ce5b84682 -->
<!-- anki-id: 1796868461624 -->
<!-- status: approved -->
**[Ch04 / Frames: Little-endian reading]**  
Q: In an `x/gx` dump, where is the highest-order byte of an 8-byte quad stored in memory?  
A: At the highest address of the quad.  
Extra: Little-endian puts the least significant byte first, so an ASCII character stored in the top byte (like `t`) appears at the end of the byte sequence.
---
<!-- anki-mod: 1796868461 -->
<!-- anki-hash: 32e6acd44b -->
<!-- anki-id: 1796868461733 -->
<!-- status: approved -->
**[Ch04 / Frames: gdb breakpoints]**  
Q: Contrast `break frame` with `break *frame` when you want to study a function's prologue.  
A: `break frame` stops after the prologue (at the first line of body code), whereas `break *frame` stops at the function's very first instruction.  
Extra: To watch `push rbp; mov rbp, rsp; sub rsp, N` execute, you need the `*` form.
---
<!-- anki-mod: 1796868461 -->
<!-- anki-hash: ff5ab51c64 -->
<!-- anki-id: 1796868461859 -->
<!-- status: approved -->
**[Ch04 / Calling Convention: Arguments]**  
Q: Which registers carry the first six integer/pointer arguments in System V AMD64, and which carries the return value?  
A: `rdi, rsi, rdx, rcx, r8, r9` in order; the return value is in `rax`.  
Extra: Further arguments go on the stack.
---
<!-- anki-mod: 1796868461 -->
<!-- anki-hash: 3f828746d6 -->
<!-- anki-id: 1796868461991 -->
<!-- status: approved -->
**[Ch04 / Calling Convention: Argument inspection]**  
Q: Where should you set a breakpoint to read the arguments of `strcmp(input, secret)` and which commands show them?  
A: On the `call strcmp` instruction in the caller (not inside the callee), then `x/s $rdi` and `x/s $rsi`.  
Extra: At the call site the registers still hold the arguments exactly as the caller prepared them; inside the callee they may already be clobbered.
---
<!-- anki-mod: 1796868462 -->
<!-- anki-hash: c2fdf1c12c -->
<!-- anki-id: 1796868462117 -->
<!-- status: approved -->
**[Ch04 / Calling Convention: Argument order]**  
Q: In `strcmp(a, b)`, which register holds `a` and which holds `b`, and what does that tell you about a binary that compares `input` with a hidden string?  
A: `a` is in `rdi` and `b` in `rsi`. Dump both at the call and one of them will be your input and the other the hidden string.  
Extra: Source argument order maps directly to register order, so you can identify which pointer is which by checking which contains what you typed.
---
<!-- anki-mod: 1796868462 -->
<!-- anki-hash: ce1c3030ba -->
<!-- anki-id: 1796868462262 -->
<!-- status: approved -->
**[Ch04 / Calling Convention: Register preservation]**  
Q: Why does a caller spill values it needs after a call into its own frame instead of leaving them in `rcx` or `rdx`?  
A: Those are caller-saved registers, so the callee may clobber them freely.  
Extra: Callee-saved registers (`rbx, rbp, r12–r15`) are preserved by the callee, so values held there survive the call.
---
<!-- anki-mod: 1796868462 -->
<!-- anki-hash: 0b43b0559c -->
<!-- anki-id: 1796868462398 -->
<!-- status: approved -->
**[Ch04 / Calling Convention: Compare results]**  
Q: Why does swapping the two arguments of `strcmp` flip the sign of its result?  
A: It returns (first − second) at the first differing byte, so reversing the operands negates it.  
Extra: Only the sign is guaranteed by the standard; the magnitude is libc-dependent, so predict the sign, not the number.
---
<!-- anki-mod: 1796868462 -->
<!-- anki-hash: e5ed096fd7 -->
<!-- anki-id: 1796868462514 -->
<!-- status: approved -->
**[Ch04 / Calling Convention: Boundary conditions]**  
Q: At `-O2` you set a breakpoint on `call strcmp` and it never fires, yet the function clearly runs. What is the likely explanation?  
A: The call was compiled as a tail call (`jmp strcmp`), so there is no `call` instruction to break on.  
Extra: Break on the `jmp` or at the callee's entry instead and re-read `rdi`/`rsi` there.
---
<!-- anki-mod: 1796868462 -->
<!-- anki-hash: 121d5f519c -->
<!-- anki-id: 1796868462645 -->
<!-- status: approved -->
**[Ch04 / Calling Convention: Variadic functions]**  
Q: Before `call printf`, `al` is set (for example `xor eax, eax`). Is that an argument?  
A: No. For variadic calls, `al` tells the callee how many vector registers are used.  
Extra: Don't count it when matching registers to source-level arguments.
---
<!-- anki-mod: 1796868462 -->
<!-- anki-hash: 281c8c5a70 -->
<!-- anki-id: 1796868462760 -->
<!-- status: approved -->
**[Ch04 / Calling Convention: 32-bit contrast]**  
Q: Contrast 32-bit x86 with System V AMD64: how are arguments passed and who removes them?  
A: 32-bit x86 pushes arguments on the stack and the caller cleans up (e.g. `add esp, 8`); AMD64 passes the first six in registers.  
Extra: So on 32-bit you read arguments from `[esp+…]` at the call, not from `rdi`/`rsi`.
---
<!-- anki-mod: 1796868462 -->
<!-- anki-hash: 98b05803a6 -->
<!-- anki-id: 1796868462890 -->
<!-- status: approved -->
**[Ch04 / Flag Check Trace: Anchoring]**  
Q: A stripped binary has no `main` symbol. How do you still land in the program's own check logic?  
A: Break on a surviving library function that handles the input (e.g. `scanf`/`read`), then use `finish` to return into the program's code.  
Extra: Library names survive stripping because they are dynamic symbols; the user code that called them is where the check lives.
---
<!-- anki-mod: 1796868463 -->
<!-- anki-hash: 3f1496f8f0 -->
<!-- anki-id: 1796868463041 -->
<!-- status: approved -->
**[Ch04 / Flag Check Trace: Locating the compare]**  
Q: You know the input buffer's stack offset from `rbp`. How does that help find the flag check in a whole-file disassembly?  
A: `grep` for that `[rbp-offset]` operand; the first read of it is typically the load feeding the one compare.  
Extra: Buffer address plus `rbp` gives a stable offset, so one text search maps from input to its `cmp`.
---
<!-- anki-mod: 1796868463 -->
<!-- anki-hash: efecb6475c -->
<!-- anki-id: 1796868463180 -->
<!-- status: approved -->
**[Ch04 / Flag Check Trace: Branch semantics]**  
Q: After `cmp eax, 0x539` followed by `jne fail`, which flag state and path correspond to the correct input?  
A: Equal means `ZF = 1`, so `jne` is not taken and execution falls through to the success path.  
Extra: Unequal sets `ZF = 0`, so `jne` is taken to the failure block.
---
<!-- anki-mod: 1796868463 -->
<!-- anki-hash: 4844546ca3 -->
<!-- anki-id: 1796868463328 -->
<!-- status: approved -->
**[Ch04 / Flag Check Trace: Verdict channel]**  
Q: Both the success and failure paths end with `mov eax, 0` before returning. Where do you read the verdict from?  
A: From the program's output (the printed message), not its exit status.  
Extra: An exit status of 0 on both paths makes `$?` useless as an oracle.
---
<!-- anki-mod: 1796868463 -->
<!-- anki-hash: 890142c036 -->
<!-- anki-id: 1796868463494 -->
<!-- status: approved -->
**[Ch04 / Flag Check Trace: Reasoning]**  
Q: You have found one compare that your input passes. Why is that not proof the input is the flag?  
A: A passing compare is necessary but not sufficient; other checks on the path to the success output may still reject it.  
Extra: Rank the compares by how large a set of inputs each lets through, and verify the one with the smallest pass-set last.
---
<!-- anki-mod: 1796868463 -->
<!-- anki-hash: 2bc05786c3 -->
<!-- anki-id: 1796868463621 -->
<!-- status: approved -->
**[Ch04 / Flag Check Trace: Stuck triage]**  
Q: After 30 minutes of tracing with no decisive branch, what is the backward strategy from the failure message?  
A: Find the failure string's address in `.rodata`, `grep` the disassembly for the instruction that references it, then `grep` for the jump targeting that block, and work backward.  
Extra: Starting from the known bad output narrows the search to the branch deciding between the two verdicts.
