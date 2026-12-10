---
deck: Tech::CA-CTF::ctf_08_reverse_engineering
tags: [weave, ch02]
status: draft
---

<!-- anki-mod: 1796868453 -->
<!-- anki-hash: 364b73843b -->
<!-- anki-id: 1796868453017 -->
<!-- status: approved -->
Q: [Ch02 / gdb Mechanics · Causal] Why must the breakpoint be set before `run`?  
A: A program that is already running finishes on its own, so nothing is left to freeze at the breakpoint.  
Extra: gdb can only inspect a process that is paused, and a breakpoint is how you get it paused at the point you care about.
---
<!-- anki-mod: 1796868453 -->
<!-- anki-hash: 3361101d8a -->
<!-- anki-id: 1796868453141 -->
<!-- status: approved -->
Q: [Ch02 / gdb Mechanics · Contrast] When do you use `break main` and when `break *ADDR`?  
A: `break main` works when names survive (source with `-g`, or `file` says "not stripped"). `break *ADDR` works on any binary, because it needs only an address.  
Extra: A stripped binary has no symbol `main` to resolve, so you supply the address yourself.
---
<!-- anki-mod: 1796868453 -->
<!-- anki-hash: e9f4153f3d -->
<!-- anki-id: 1796868453267 -->
<!-- status: approved -->
Q: [Ch02 / gdb Mechanics · Transfer] On a target, `break main` says "not defined". What are your next two moves?  
A: Run `readelf -h` to read the entry point address, then `break *ADDR` on it.  
Extra: "Not defined" means stripped, and the ELF header still records where execution begins.
---
<!-- anki-mod: 1796868453 -->
<!-- anki-hash: f8df3d1c95 -->
<!-- anki-id: 1796868453393 -->
<!-- status: approved -->
Q: [Ch02 / gdb Mechanics · Contrast] `next` or `step` vs `stepi`: why does only `stepi` work on a stripped binary?  
A: `next` and `step` need line information to know where a source line ends. `stepi` needs only an address, so it works everywhere.  
Extra: Typing `next` on a stripped binary and concluding "gdb is broken" is the classic misdiagnosis. Switch to `stepi`.
---
<!-- anki-mod: 1796868453 -->
<!-- anki-hash: 4a9a6a021e -->
<!-- anki-id: 1796868453515 -->
<!-- status: approved -->
Q: [Ch02 / gdb Mechanics · Transfer] You want to see what one source line does to the machine. Why do you press `stepi` repeatedly instead of once?  
A: One line compiles to several instructions, and `stepi` advances exactly one instruction per press.  
Extra: The instruction count per line is itself part of what you are observing.
---
<!-- anki-mod: 1796868453 -->
<!-- anki-hash: eda7e103eb -->
<!-- anki-id: 1796868453639 -->
<!-- status: approved -->
Q: [Ch02 / gdb Mechanics · Contrast] You are at a `call` and want the callee's work done without entering it. Which command do you use, and how does it differ from `stepi`?  
A: `nexti` runs the whole call and stops at the next instruction in the caller. `stepi` would descend into the callee.  
Extra: `nexti` only differs from `stepi` on instructions that transfer control into a callee. Elsewhere they behave the same.
---
<!-- anki-mod: 1796868453 -->
<!-- anki-hash: 4864157fd3 -->
<!-- anki-id: 1796868453760 -->
<!-- status: approved -->
Q: [Ch02 / gdb Mechanics · Contrast] `finish` vs `nexti` over the same call: where does each leave you?  
A: At the same address, the instruction right after the call. The difference is where you start: `finish` runs from inside the callee, `nexti` from the call site.  
Extra: Both stop at the return address. With symbols, `finish` also prints `Value returned`.
---
<!-- anki-mod: 1796868453 -->
<!-- anki-hash: ca88e10ca4 -->
<!-- anki-id: 1796868453888 -->
<!-- status: approved -->
Q: [Ch02 / gdb Mechanics · Causal] Why can you inspect registers and memory only while the program is stopped?  
A: Under gdb the target is a real process that is paused (`ps` shows state `t`). Its state is frozen only while it is stopped.  
Extra: `continue` unfreezes it, so any reading you want must be taken at the stop.
---
<!-- anki-mod: 1796868454 -->
<!-- anki-hash: 81948e18e6 -->
<!-- anki-id: 1796868454008 -->
<!-- status: approved -->
Q: [Ch02 / gdb Mechanics · Boundary] You stop on a function's first instruction and see `s=0x0`. Why is that not a real argument value?  
A: At the first instruction the prologue has not run, so gdb is reading a frame slot that has not been populated yet.  
Extra: Step past the prologue, or read the argument register directly, before trusting a parameter value.
---
<!-- anki-mod: 1796868454 -->
<!-- anki-hash: 2d9b9cb042 -->
<!-- anki-id: 1796868454132 -->
<!-- status: approved -->
Q: [Ch02 / gdb Mechanics · Boundary] Why does "next `rip` = current `rip` + a constant" fail as a prediction?  
A: Instructions have different lengths, so each step moves `rip` by a different amount.  
Extra: Predict the next `rip` by decoding the current instruction's length, not by assuming a fixed stride.
---
<!-- anki-mod: 1796868454 -->
<!-- anki-hash: 6058bc0c4e -->
<!-- anki-id: 1796868454285 -->
<!-- status: approved -->
Q: [Ch02 / gdb Mechanics · Transfer] The lab walkthrough shows `rax=0x...`, but your run shows different digits. Is yours wrong?  
A: No. Your compiler differs, so exact digits will differ. Compare the shapes (which registers change, in what pattern), not the digits.  
Extra: Copying the walkthrough's digits instead of reading your own output is a way to confirm what you expected rather than what happened.
---
<!-- anki-mod: 1796868454 -->
<!-- anki-hash: 5f3a8749e9 -->
<!-- anki-id: 1796868454410 -->
<!-- status: approved -->
Q: [Ch02 / gdb Mechanics · Transfer] You claim a "before/after diff" between two runs but captured only one register table. Is the claim valid?  
A: No. A diff exists only if you can show both tables, and a result you did not measure is not a result.  
Extra: Capture the state at both stops, then compare.
---
<!-- anki-mod: 1796868454 -->
<!-- anki-hash: 7b23dd96c6 -->
<!-- anki-id: 1796868454532 -->
<!-- status: approved -->
Q: [Ch02 / Examining Memory · Causal] `x/4xb` shows bytes `78 56 34 12`, but `x/1xw` on the same address shows `0x12345678`. Why?  
A: The machine is little-endian: the least significant byte is stored at the lowest address. A word view reassembles the bytes most significant first, so it appears reversed relative to the byte view.  
Extra: The memory is identical. Only the display grouping differs.
---
<!-- anki-mod: 1796868454 -->
<!-- anki-hash: e87a87101b -->
<!-- anki-id: 1796868454662 -->
<!-- status: approved -->
Q: [Ch02 / Examining Memory · Boundary] In `x/NFU addr`, how many bytes does `x/3xw` read?  
A: 12 bytes: the count `N` times the unit size `U` (`w` = 4 bytes).  
Extra: The size letter changes the grouping and the total, so check it before assuming how much you read.
---
<!-- anki-mod: 1796868454 -->
<!-- anki-hash: d38c3585c1 -->
<!-- anki-id: 1796868454796 -->
<!-- status: approved -->
Q: [Ch02 / Examining Memory · Boundary] How far does `x/s addr` read?  
A: Up to the first `00` byte, not a fixed length.  
Extra: It prints a C string, so an embedded `00` ends the display even if more data follows.
---
<!-- anki-mod: 1796868454 -->
<!-- anki-hash: 20d02e2e15 -->
<!-- anki-id: 1796868454918 -->
<!-- status: approved -->
Q: [Ch02 / Examining Memory · Contrast] A PIE (`DYN`) binary vs a non-PIE (`EXEC`) binary: what do the addresses in `readelf` mean for each?  
A: In PIE they are offsets from a load base chosen at run time. In `-no-pie` (`EXEC`) they are the real addresses and stay fixed.  
Extra: For a PIE, the runtime address is load base plus the link-time address.
---
<!-- anki-mod: 1796868455 -->
<!-- anki-hash: 1cca49dfee -->
<!-- anki-id: 1796868455032 -->
<!-- status: approved -->
Q: [Ch02 / Examining Memory · Causal] With ASLR on, why do the load base's low 12 bits stay the same across runs?  
A: ASLR randomizes the base in whole pages (4096 bytes), so the page offset in the low 12 bits does not change.  
Extra: This lets you recognize the same symbol across runs even though the high digits move.
---
<!-- anki-mod: 1796868455 -->
<!-- anki-hash: 361d0d65a1 -->
<!-- anki-id: 1796868455206 -->
<!-- status: approved -->
Q: [Ch02 / Examining Memory · Causal] Why do addresses in gdb match a `setarch -R` native run but not a normal native run?  
A: gdb disables ASLR by default, and `setarch -R` does the same for the native run.  
Extra: A normal native run has ASLR on, so its base differs from gdb's.
---
<!-- anki-mod: 1796868455 -->
<!-- anki-hash: 27edc7eaa5 -->
<!-- anki-id: 1796868455356 -->
<!-- status: approved -->
Q: [Ch02 / Examining Memory · Transfer] Computing a runtime address for `.data` in a PIE, do you add the load base to the section's file offset or to its address?  
A: To its address (from the section or symbol table). File offset and address differ for `.data` here.  
Extra: Using the file offset lands you at the wrong place in memory.
---
<!-- anki-mod: 1796868455 -->
<!-- anki-hash: 778b1aa607 -->
<!-- anki-id: 1796868455498 -->
<!-- status: approved -->
Q: [Ch02 / Examining Memory · Transfer] Your base-plus-address arithmetic disagrees with gdb twice. What do you check first?  
A: `readelf -h` Type (`EXEC` or `DYN`), then the first mapping row.  
Extra: A wrong assumption about PIE or the load base explains most repeated mismatches, so rule it out before debugging anything else.
---
<!-- anki-mod: 1796868455 -->
<!-- anki-hash: 70d291e5f7 -->
<!-- anki-id: 1796868455614 -->
<!-- status: approved -->
Q: [Ch02 / Instruction Is Bytes · Causal] What does `rip` hold at any stop?  
A: The address of the next instruction to execute.  
Extra: It does not point at the instruction that just ran. That is why a stop shows what is about to happen.
---
<!-- anki-mod: 1796868455 -->
<!-- anki-hash: d47c6c4aa2 -->
<!-- anki-id: 1796868455740 -->
<!-- status: approved -->
Q: [Ch02 / Instruction Is Bytes · Boundary] An instruction is how many bytes, and where is that boundary recorded in the file?  
A: 1 to 15 bytes, and the file does not record boundaries. The decoder infers each length from the bytes themselves.  
Extra: A start address plus the bytes determines the length, and `rip + length` gives the next start.
---
<!-- anki-mod: 1796868455 -->
<!-- anki-hash: 4135cc7ccc -->
<!-- anki-id: 1796868455883 -->
<!-- status: approved -->
Q: [Ch02 / Instruction Is Bytes · Causal] Why can `objdump -d` print a confident but wrong listing from a bad start address?  
A: It is a linear sweep. It decodes from the given start and moves forward by each decoded length, so a misaligned start produces a misaligned stream.  
Extra: A wrong start can decode silently (`nop %edx`) or loudly (`(bad)`), so a clean-looking listing is not proof of a correct one.
---
<!-- anki-mod: 1796868456 -->
<!-- anki-hash: bf8a71ef29 -->
<!-- anki-id: 1796868456051 -->
<!-- status: approved -->
Q: [Ch02 / Instruction Is Bytes · Transfer] A listing from `0x401001` looks odd. How do you repair it?  
A: Re-disassemble from a trustworthy start: a symbol, the entry point, or the section start.  
Extra: Those addresses are known instruction boundaries, so decoding from them stays in step.
---
<!-- anki-mod: 1796868456 -->
<!-- anki-hash: 63d77cb0e8 -->
<!-- anki-id: 1796868456250 -->
<!-- status: approved -->
Q: [Ch02 / Instruction Is Bytes · Contrast] `x/Nxb` vs `x/Ni`: what does `N` count in each?  
A: `x/Nxb` counts bytes and shows raw hex. `x/Ni` counts instructions and shows decoded ones.  
Extra: Use the byte view to see the encoding and the instruction view to read it, from the same start address.
---
<!-- anki-mod: 1796868456 -->
<!-- anki-hash: ac58d1d376 -->
<!-- anki-id: 1796868456393 -->
<!-- status: approved -->
Q: [Ch02 / Instruction Is Bytes · Refutation] Misconception: "`rip` increments by one per step." What observation kills it?  
A: `stepi` landed at `0x401004`, not `0x401001`, so `rip` advanced by that instruction's length.  
Extra: `rip` always moves to the next instruction boundary, never by one byte.
