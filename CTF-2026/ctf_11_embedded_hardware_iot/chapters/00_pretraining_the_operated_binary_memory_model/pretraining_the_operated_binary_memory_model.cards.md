---
deck: Tech::CA-CTF::ctf_11_embedded_hardware_iot
tags: [weave, ch00]
status: draft
---

<!-- anki-mod: 1796868525 -->
<!-- anki-hash: 4f031621cd -->
<!-- anki-id: 1796868525992 -->
<!-- status: approved -->
Q: [Ch00 / Operated Call Stack] In a frame-pointer-maintained function, why do saved `rbp` and the return address always sit at `[rbp+0x0]` and `[rbp+0x8]`, however many locals there are?  
A: `sub rsp, N` runs after `rbp` is fixed, so locals are allocated below `rbp` and never shift those two slots.  
Extra: Frame size changes `rsp`, not `rbp`, which is why the offsets are constant.
---
<!-- anki-mod: 1796868526 -->
<!-- anki-hash: 526690c2c6 -->
<!-- anki-id: 1796868526107 -->
<!-- status: approved -->
Q: [Ch00 / Operated Call Stack] You're at a breakpoint inside a nested call and need the return address. What do you compute, and what do you check it against?  
A: Compute `($rbp - $rsp) + 8`, then verify against raw memory (`x/2gx $rbp`) and an independent unwind (`bt`).  
Extra: One derivation isn't trusted until raw memory and the unwinder both agree.
---
<!-- anki-mod: 1796868526 -->
<!-- anki-hash: d3f9a01df0 -->
<!-- anki-id: 1796868526255 -->
<!-- status: approved -->
Q: [Ch00 / Operated Call Stack] Contrast: are "local variables" and "control-flow data" separate memory regions in a stack frame?  
A: No. They are adjacent offsets in one undivided frame.  
Extra: Any sufficiently long unchecked write to a local can therefore reach the control-flow data too.
---
<!-- anki-mod: 1796868526 -->
<!-- anki-hash: d56de8841f -->
<!-- anki-id: 1796868526384 -->
<!-- status: approved -->
Q: [Ch00 / Operated Call Stack] What must you check before assuming the return address is at `$rbp + 8`, and why?  
A: Check that `$rbp != $rsp`.  
Extra: At higher optimization levels the frame-pointer relationship silently stops holding, so the assumption can be wrong without any visible error.
---
<!-- anki-mod: 1796868526 -->
<!-- anki-hash: 621a678cc0 -->
<!-- anki-id: 1796868526509 -->
<!-- status: approved -->
Q: [Ch00 / Operated Call Stack] Under the System V AMD64 ABI with six or fewer integer/pointer arguments, what is the only implicit stack write for control-flow data, and what do you do when you suspect any other?  
A: `call` is the only one; verify anything else directly in the disassembly.  
Extra: Don't carry assumptions over from a different architecture or calling convention.
---
<!-- anki-mod: 1796868526 -->
<!-- anki-hash: e503876c00 -->
<!-- anki-id: 1796868526635 -->
<!-- status: approved -->
Q: [Ch00 / Operated Call Stack] Contrast the two overflow signatures: `*** stack smashing detected ***` with exit 134, versus a bare `SIGSEGV` at an address like `0x4242424242424242 in ?? ()`. What does each tell you?  
A: The first means a contiguous overflow into the canary, caught before `ret`. The second means no canary, and the faulting address is attacker-chosen.  
Extra: The crash message tells you whether a canary was present and where the overwrite landed.
---
<!-- anki-mod: 1796868526 -->
<!-- anki-hash: 743963e171 -->
<!-- anki-id: 1796868526786 -->
<!-- status: approved -->
Q: [Ch00 / Reading Disassembly] How do you classify an instruction as control flow versus data movement on sight?  
A: `call`, `cmp`+`jcc` and `ret` are control flow and can change where you are. `mov` and `lea` are data movement and only change a register or memory slot.  
Extra: This split tells you which instructions can alter the execution path at all.
---
<!-- anki-mod: 1796868526 -->
<!-- anki-hash: b02b7bd104 -->
<!-- anki-id: 1796868526947 -->
<!-- status: approved -->
Q: [Ch00 / Reading Disassembly] Why is narrating a function "line by line" from a disassembly listing unsafe?  
A: A listing is a map of possible paths, not a script. A `jcc`/`jmp` may skip or repeat blocks.  
Extra: Always check for branches before claiming what executes.
---
<!-- anki-mod: 1796868527 -->
<!-- anki-hash: fd33c857e7 -->
<!-- anki-id: 1796868527100 -->
<!-- status: approved -->
Q: [Ch00 / Reading Disassembly] The `call` that a frame's `ret` answers to is usually missing from a local excerpt. Where did it happen?  
A: One level up the call stack, in the caller.  
Extra: This links disassembly reading back to the call-stack unit, where `call` pushes the return address.
---
<!-- anki-mod: 1796868527 -->
<!-- anki-hash: e6ff007220 -->
<!-- anki-id: 1796868527269 -->
<!-- status: approved -->
Q: [Ch00 / Reading Disassembly] How do you determine where an overflow begins to matter, given a buffer declared in source?  
A: Read it off the stack offsets the compiler actually chose (e.g. `rbp-0x50` vs `rbp-0x4`) and confirm empirically. Don't use the declared size.  
Extra: The compiler's layout, not the source, decides which bytes sit above the buffer.
---
<!-- anki-mod: 1796868527 -->
<!-- anki-hash: 1efce0929d -->
<!-- anki-id: 1796868527407 -->
<!-- status: approved -->
Q: [Ch00 / Blob Literacy] Why can the same laptop read a big-endian PNG field and a little-endian gzip field in the same minute?  
A: The format fixes the byte order, not the host machine.  
Extra: Endianness applies to numbers wider than one byte. Little-endian puts the least significant byte first.
---
<!-- anki-mod: 1796868527 -->
<!-- anki-hash: d11f83878a -->
<!-- anki-id: 1796868527579 -->
<!-- status: approved -->
Q: [Ch00 / Blob Literacy] A short magic pattern shows up deep inside a blob. Why isn't that proof of the format?  
A: Short patterns match by chance (414 hits in this unit's example). Confirm by position and by whether the following header fields parse sensibly.  
Extra: Magic bytes name a format only at a known offset.
---
<!-- anki-mod: 1796868527 -->
<!-- anki-hash: bb750f627f -->
<!-- anki-id: 1796868527748 -->
<!-- status: approved -->
Q: [Ch00 / Blob Literacy] Transfer: a blob contains the ASCII tag `HDR0` and something at offset `0x400`. Can you state what they mean from the bytes alone?  
A: No. Without a spec, any meaning is [Unverified]. Record them as leads.  
Extra: The unit left `1550`, `HDR0` and `0x400` unexplained [Unverified] and warned against claiming meaning without a spec.
---
<!-- anki-mod: 1796868527 -->
<!-- anki-hash: ee40cab876 -->
<!-- anki-id: 1796868527875 -->
<!-- status: approved -->
Q: [Ch00 / Orienting Tools] `file` reports `data` on an unknown blob. What is the triage order, and what does `data` mean?  
A: Run `strings -n 8`, then a signature scan, then entropy. `data` means no rule matched.  
Extra: It never means "corrupted".
---
<!-- anki-mod: 1796868528 -->
<!-- anki-hash: e59a3b79f6 -->
<!-- anki-id: 1796868528014 -->
<!-- status: approved -->
Q: [Ch00 / Orienting Tools] Contrast: what does a confident `file` label tell you versus what it does not?  
A: It tells you the header looks like X. It does not tell you the file is intact.  
Extra: `file` inspects the header against rules, so the rest of the file is unchecked.
---
<!-- anki-mod: 1796868528 -->
<!-- anki-hash: 295b2655c7 -->
<!-- anki-id: 1796868528134 -->
<!-- status: approved -->
Q: [Ch00 / Orienting Tools] An entropy scan reads about 7.8. Why can't you conclude "exactly encrypted" or "exactly compressed"?  
A: Neither follows from the number alone. Entropy shows where data is unpredictable, not what it is.  
Extra: Entropy locates regions. Identifying them needs other evidence.
---
<!-- anki-mod: 1796868528 -->
<!-- anki-hash: 9b1b4c8982 -->
<!-- anki-id: 1796868528266 -->
<!-- status: approved -->
Q: [Ch00 / Orienting Tools] Why run `strings -n 8` first rather than reading hundreds of lines at `-n 4`?  
A: A low minimum length floods you with noise you'll chase, while `-n 8` leaves readable lines worth recording as leads.  
Extra: Readable lines are leads, not evidence the blob is healthy.
---
<!-- anki-mod: 1796868528 -->
<!-- anki-hash: 9c8a3361b9 -->
<!-- anki-id: 1796868528402 -->
<!-- status: approved -->
Q: [Ch00 / Orienting Tools] Transfer: strings, signature scan and entropy all come back empty on a blob. What do you record, and what do you avoid?  
A: Record "unidentified" and re-triage later. Don't declare the blob meaningless.  
Extra: A silent identifier means no rule fired. Run extraction only after triage has told you what's there.
