---
deck: Tech::CA-CTF::ctf_08_reverse_engineering
tags: [weave, ch03]
status: draft
---

<!-- anki-mod: 1796868456 -->
<!-- anki-hash: e4a373d593 -->
<!-- anki-id: 1796868456525 -->
<!-- status: approved -->
Q: [Ch03 / Data Movement] You see `[` in an operand. What is the first thing to compute, before deciding what the line does?  
A: The plain number `base + index*scale + disp`.  
Extra: Every memory operand reduces to one address. Whether that address is read, written or just kept depends on the opcode.
---
<!-- anki-mod: 1796868456 -->
<!-- anki-hash: ec24cbefb9 -->
<!-- anki-id: 1796868456681 -->
<!-- status: approved -->
Q: [Ch03 / Data Movement] `lea rax, [rdi+rsi*4+8]` runs with `rdi=0x1000` and `rsi=3`. What is in `rax`, and why is no memory touched?  
A: `rax = 0x1014`. `lea` keeps the computed address as a number and never reads memory.  
Extra: 0x1000 + 3*4 + 8 = 0x1014. The brackets are syntax for the address formula, not a dereference.
---
<!-- anki-mod: 1796868456 -->
<!-- anki-hash: 52b47d1598 -->
<!-- anki-id: 1796868456812 -->
<!-- status: approved -->
Q: [Ch03 / Data Movement] `lea rax, [rbx]` versus `mov rax, [rbx]`. What is the difference in what ends up in `rax`?  
A: `lea` puts `rbx` itself in `rax`. `mov` puts the 8 bytes stored at address `rbx` in `rax`.  
Extra: The bracket on the right of a `mov` means a load. `lea` ignores the contents at that address.
---
<!-- anki-mod: 1796868456 -->
<!-- anki-hash: 9f72ed9648 -->
<!-- anki-id: 1796868456939 -->
<!-- status: approved -->
Q: [Ch03 / Data Movement] Why does `lea` survive an address like `0xdeadbeef00000000`, while `mov rax, [that]` dies with `SIGSEGV`?  
A: `lea` never accesses memory, so the address is never validated.  
Extra: A fault needs a memory access, and `lea` only does arithmetic on the address expression. This is the wild-address run that kills the "lea is a load" misreading.
---
<!-- anki-mod: 1796868457 -->
<!-- anki-hash: 9f8bc98d00 -->
<!-- anki-id: 1796868457074 -->
<!-- status: approved -->
Q: [Ch03 / Data Movement] Which operand form marks a store, and which marks a load, for `mov`?  
A: The bracket on the left, `mov [x], reg`, is a store. The bracket on the right, `mov reg, [x]`, is a load.  
Extra: The bracket side shows the direction of the transfer. This is the Intel flavor, with the destination first.
---
<!-- anki-mod: 1796868457 -->
<!-- anki-hash: 77a207abbc -->
<!-- anki-id: 1796868457216 -->
<!-- status: approved -->
Q: [Ch03 / Data Movement] Bytes `41 42 43 44` sit at `[rdi]`. After a 4-byte load, what does the register hold, and why?  
A: `0x44434241`. A load is little-endian, so the lowest-address byte lands in the lowest position.  
Extra: Reading memory dumps left to right and then reading a register value left to right gives the reversal. Expect it for every multi-byte load.
---
<!-- anki-mod: 1796868457 -->
<!-- anki-hash: 6ae7c2b962 -->
<!-- anki-id: 1796868457343 -->
<!-- status: approved -->
Q: [Ch03 / Data Movement] `movzx eax, byte ptr [rdi]` where the byte is `0x9c`. What is in `eax`, and what goes wrong if you use `mov al, [rdi]` instead?  
A: `eax = 0x0000009c`. `mov al, [rdi]` writes only the low byte and leaves the upper bits of `rax` stale.  
Extra: `movzx` loads fewer bytes than the register holds and zero-fills the rest, so it gives a clean widened value.
---
<!-- anki-mod: 1796868457 -->
<!-- anki-hash: c1b888730d -->
<!-- anki-id: 1796868457461 -->
<!-- status: approved -->
Q: [Ch03 / Data Movement] You are reading a listing and `mov rsi, rdi` produces a value you did not predict. What is the first check, and how do you confirm it?  
A: Check whether the listing is AT&T (source first) instead of Intel (destination first). Predict the result, single-step, and compare `rsi`.  
Extra: The two flavors reverse operand order silently. A mismatch between predicted and observed `rsi` exposes the wrong assumption.
---
<!-- anki-mod: 1796868457 -->
<!-- anki-hash: 6d79edb7d4 -->
<!-- anki-id: 1796868457586 -->
<!-- status: approved -->
Q: [Ch03 / Data Movement] The code stores `0xff` to `[rdi]`, and `[rdi]` held `0x5a` before the store. A later `movzx eax, byte ptr [rdi]` gives what, and why?  
A: `eax = 0xff`. A load after a store sees the new data, not the old.  
Extra: Memory is state that earlier lines mutate. Read the listing in execution order, not as isolated lines.
---
<!-- anki-mod: 1796868457 -->
<!-- anki-hash: 54ff94f1ab -->
<!-- anki-id: 1796868457713 -->
<!-- status: approved -->
Q: [Ch03 / Arithmetic and Flags] Why does a 32-bit write like `mov eax, 0x41` after `rax = 0xffffffffffffffff` leave `rax = 0x41`, while `mov al, 0x41` leaves `rax = 0xffffffffffffff41`?  
A: A 32-bit register write zero-extends into all 64 bits. An 8-bit or 16-bit write touches only its slice.  
Extra: This is observed behavior, not folklore. `mov al, …` does not clean the rest of `rax`.
---
<!-- anki-mod: 1796868457 -->
<!-- anki-hash: 8b27b35a4a -->
<!-- anki-id: 1796868457839 -->
<!-- status: approved -->
Q: [Ch03 / Arithmetic and Flags] `xor eax, eax` versus `xor al, al`. What does each clear?  
A: `xor eax, eax` clears all of `rax` through zero-extension. `xor al, al` clears only the low byte.  
Extra: When you spot a zeroing idiom, check which name it uses before assuming the whole register is zero.
---
<!-- anki-mod: 1796868457 -->
<!-- anki-hash: 1336ca4826 -->
<!-- anki-id: 1796868457969 -->
<!-- status: approved -->
Q: [Ch03 / Arithmetic and Flags] You find a flag set in `info registers eflags`. Which instruction do you blame for it?  
A: The most recent flag-writing instruction, not the nearest line.  
Extra: Flags are side effects of the last arithmetic or bitwise line, and the next one overwrites them. `mov`, `movzx`, `lea` and stores write no flags, so they are skipped when tracing.
---
<!-- anki-mod: 1796868458 -->
<!-- anki-hash: 3b72dc87cc -->
<!-- anki-id: 1796868458092 -->
<!-- status: approved -->
Q: [Ch03 / Arithmetic and Flags] Why can a `cmp`-less line like `sub eax, 1` feed a following `jz`?  
A: `sub` writes the destination and the flags, so ZF reflects its result.  
Extra: Arithmetic and bitwise lines write flags as a side effect. A branch does not need an explicit compare to have flags to read.
---
<!-- anki-mod: 1796868458 -->
<!-- anki-hash: 9075450e44 -->
<!-- anki-id: 1796868458218 -->
<!-- status: approved -->
Q: [Ch03 / Arithmetic and Flags] A trace shows `xor al, 0x5a` then `add al, 3` on each byte. How do you recover the original byte from the final one?  
A: Undo in reverse order: `sub 3`, then `xor 0x5a`.  
Extra: `a ^ k ^ k == a`, but `add` and `xor` do not commute with each other, so the order of undoing matters.
---
<!-- anki-mod: 1796868458 -->
<!-- anki-hash: fa5b20ec75 -->
<!-- anki-id: 1796868458352 -->
<!-- status: approved -->
Q: [Ch03 / Arithmetic and Flags] A function applies a run of `xor` lines to one register per byte. What do you suspect, and what do you write from the trace?  
A: Suspect an invertible per-byte transform, and write its inverse from the trace to recover the input.  
Extra: A pure `xor` with a constant is its own inverse. With mixed operations, reverse the sequence.
---
<!-- anki-mod: 1796868458 -->
<!-- anki-hash: 4706e503e3 -->
<!-- anki-id: 1796868458486 -->
<!-- status: approved -->
Q: [Ch03 / Arithmetic and Flags] An `add` on an 8-bit register overflows past 0xff. Which flag records this, and relative to which width?  
A: CF, set on carry out of the operand width (here 8 bits), not out of the full 64-bit register.  
Extra: `xor` and `and` clear CF. Only `add` and `sub` set it from carry or borrow.
---
<!-- anki-mod: 1796868458 -->
<!-- anki-hash: acb8d618be -->
<!-- anki-id: 1796868458611 -->
<!-- status: approved -->
Q: [Ch03 / Arithmetic and Flags] After an `imul`, should you branch-reason from its ZF or SF?  
A: No. Those flags are undefined after `imul`.  
Extra: Treating them as meaningful builds a trace on values the architecture does not promise.
---
<!-- anki-mod: 1796868458 -->
<!-- anki-hash: 2edfe085da -->
<!-- anki-id: 1796868458743 -->
<!-- status: approved -->
Q: [Ch03 / Compare and Branch] A `jne` target address is lower than the `jne` itself. What do you suspect, and what do you label?  
A: A loop. Label what changes each iteration (counter or pointer), what stops it, and what the failure exit is.  
Extra: A backward jump is the back-edge. The loop's meaning comes from the state that the body mutates.
---
<!-- anki-mod: 1796868458 -->
<!-- anki-hash: 9e867c9124 -->
<!-- anki-id: 1796868458871 -->
<!-- status: approved -->
Q: [Ch03 / Compare and Branch] A conditional jump follows `cmp eax, ebx`. Then `eax` is changed by an instruction that writes no flags before the jump. Does the jump see the new `eax`?  
A: No. The jump reads only the flags, which came from the `cmp`.  
Extra: Jumps never re-read the compared values. The flag state is a snapshot from the last flag-writing instruction.
---
<!-- anki-mod: 1796868458 -->
<!-- anki-hash: 2485c35b49 -->
<!-- anki-id: 1796868458991 -->
<!-- status: approved -->
Q: [Ch03 / Compare and Branch] `jl` versus `jb` on the compare `0xffffffff` against `1`. Which one jumps?  
A: `jl` jumps, since signed `-1 < 1`. `jb` does not, since unsigned `0xffffffff > 1`.  
Extra: `l`/`g` are signed and `b`/`a` are unsigned. Test a value with the top bit set to see which one the code uses.
---
<!-- anki-mod: 1796868459 -->
<!-- anki-hash: 1459d64eba -->
<!-- anki-id: 1796868459112 -->
<!-- status: approved -->
Q: [Ch03 / Compare and Branch] In a bottom-tested loop whose back-edge is `jle top`, when does the loop exit?  
A: When the opposite condition holds, i.e. `jg` would be taken (the compared value is greater).  
Extra: The fall-through path is the negation of the back-edge condition. Use it to derive the exit condition.
---
<!-- anki-mod: 1796868459 -->
<!-- anki-hash: f60364d894 -->
<!-- anki-id: 1796868459233 -->
<!-- status: approved -->
Q: [Ch03 / Compare and Branch] In `asm2`, the body ran 109 times but the compare ran 110 times. Why can these counts differ?  
A: The compare runs once more, to fail and exit the loop, after the last body iteration.  
Extra: Body count and compare count differ by the final failing test. Count both when you predict a result.
---
<!-- anki-mod: 1796868459 -->
<!-- anki-hash: 3e6cc15dde -->
<!-- anki-id: 1796868459358 -->
<!-- status: approved -->
Q: [Ch03 / Compare and Branch] You assume nothing happens after a loop exits, but a longer input behaves differently. What was the mistake and how do you catch it?  
A: You missed a check after the loop, or invented one. Catch it by running a longer input and comparing with the model.  
Extra: Loop-body reasoning must be validated against the code after the exit too.
---
<!-- anki-mod: 1796868459 -->
<!-- anki-hash: 94f5fba01e -->
<!-- anki-id: 1796868459486 -->
<!-- status: approved -->
Q: [Ch03 / Compare and Branch] A function's computed return is `0x141`. What does `echo $?` print, and why?  
A: `65` (`0x41`), because the shell exit status is the return value mod 256.  
Extra: `$?` is not the full return value. Use a debugger or `printf` if you need the whole register.
---
<!-- anki-mod: 1796868459 -->
<!-- anki-hash: 11e02cdb54 -->
<!-- anki-id: 1796868459623 -->
<!-- status: approved -->
Q: [Ch03 / Compare and Branch] You model a 32-bit loop in Python and the result is wrong once it passes `0xffffffff`. What is missing?  
A: Masking: `& 0xffffffff` (or `& 0xff` for byte registers) after each operation.  
Extra: Python integers do not wrap, but registers do. A faithful model reproduces the register width.
