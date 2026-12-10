---
deck: Tech::CA-CTF::ctf_11_embedded_hardware_iot
tags: [weave, ch02]
status: draft
---

<!-- anki-mod: 1796868531 -->
<!-- anki-hash: a99b6b3c9e -->
<!-- anki-id: 1796868531515 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / Why Architecture Comes First] Why does a headerless firmware blob make a disassembler refuse, prompt, or silently guess?  
A: Autodetection reads header labels, not code, so with no header there is nothing to read.  
Extra: The tool never analyzes the bytes, so with no label it falls back to refusing, asking, or defaulting.
---
<!-- anki-mod: 1796868531 -->
<!-- anki-hash: 8e9254230a -->
<!-- anki-id: 1796868531642 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / Why Architecture Comes First] Why can a wrong-architecture decode of an ISA with dense encoding look almost clean?  
A: Dense encodings assign meaning to nearly every bit pattern, so almost any bytes decode to something.  
Extra: The wrong 32-bit decode in the unit's example had only about 0.1% errors, yet it was still the wrong dictionary.
---
<!-- anki-mod: 1796868531 -->
<!-- anki-hash: c2513ab8b1 -->
<!-- anki-id: 1796868531763 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / Why Architecture Comes First] A disassembly shows almost no decode errors. Does that confirm you chose the right architecture?  
A: No. Error rate is weak evidence, because dense encodings fail quietly rather than loudly.  
Extra: Confirm with structure instead, such as plausible function prologues and epilogues.
---
<!-- anki-mod: 1796868531 -->
<!-- anki-hash: a5bbfe3e91 -->
<!-- anki-id: 1796868531890 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / Why Architecture Comes First] Why can a correct architecture choice still yield garbage output?  
A: The bytes may be a wrong region or non-code data, and the right dictionary cannot decode data.  
Extra: Architecture is necessary but not sufficient, because you must also point it at actual code.
---
<!-- anki-mod: 1796868532 -->
<!-- anki-hash: 9cf675816f -->
<!-- anki-id: 1796868532009 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / Why Architecture Comes First] Flat entropy or a flat byte histogram across a region: keep trying architectures or stop?  
A: Stop guessing architectures.  
Extra: A flat profile means no code-like structure exists in that region for any dictionary to exploit.
---
<!-- anki-mod: 1796868532 -->
<!-- anki-hash: 7a81870c75 -->
<!-- anki-id: 1796868532146 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / Why Architecture Comes First] Why must you tell the architecture to the disassembler, emulator, and compiler separately?  
A: Each tool in the toolchain holds its own architecture setting and does not inherit it from the others.  
Extra: Getting one right proves nothing about the others, so a mismatch in any single tool produces bad results.
---
<!-- anki-mod: 1796868532 -->
<!-- anki-hash: 75212fc9fc -->
<!-- anki-id: 1796868532286 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / ARM Signature Recognition] In ARM, `bl` calls a function. What does it write, and what does it leave untouched?  
A: It writes the return address into `lr` and leaves `sp` untouched.  
Extra: Unlike x86 `call`, ARM `bl` never pushes to the stack, so a callee that makes further calls must save `lr` itself.
---
<!-- anki-mod: 1796868532 -->
<!-- anki-hash: 19b10ecece -->
<!-- anki-id: 1796868532427 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / ARM Signature Recognition] You see `push {r4, lr}` near the start of a function. What does that tell you about the function?  
A: It is a non-leaf function that saves its return address in software.  
Extra: A function that calls others overwrites `lr` via `bl`, so it must preserve the caller's `lr` first.
---
<!-- anki-mod: 1796868532 -->
<!-- anki-hash: e9b47ddcea -->
<!-- anki-id: 1796868532570 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / ARM Signature Recognition] You see `pop {r4, pc}` at the end of a function. What is it?  
A: A return.  
Extra: Popping the saved `lr` value straight into `pc` restores the caller's address and jumps there in one instruction.
---
<!-- anki-mod: 1796868532 -->
<!-- anki-hash: ccb13a1bd5 -->
<!-- anki-id: 1796868532685 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / ARM Signature Recognition] Leaf vs non-leaf ARM function: how does each typically end?  
A: Leaf functions end with `bx lr`; non-leaf functions end with `pop {…, pc}`.  
Extra: Only non-leaf functions had to save `lr`, so only they need to restore it into `pc`.
---
<!-- anki-mod: 1796868532 -->
<!-- anki-hash: 966b36da3e -->
<!-- anki-id: 1796868532809 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / ARM Signature Recognition] A function has no `lr` in its prologue and ends with `bx lr`. Is the disassembly broken?  
A: No. It is a leaf function, which never overwrote `lr`.  
Extra: Expecting a push of `lr` in every function is an error trap.
---
<!-- anki-mod: 1796868532 -->
<!-- anki-hash: 95eff59d32 -->
<!-- anki-id: 1796868532936 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / ARM Signature Recognition] A function's last instruction is `b other_func` rather than a return. What should you suspect?  
A: A tail call.  
Extra: The callee will return directly to the original caller, so the function needs no return instruction of its own.
---
<!-- anki-mod: 1796868533 -->
<!-- anki-hash: b26e1d591b -->
<!-- anki-id: 1796868533065 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / ARM Signature Recognition] Why is the `lr`-in / `pc`-out pair more reliable than frame-pointer setup like `add fp, sp, …` for recognizing ARM functions?  
A: Frame-pointer lines are optional and compiler-dependent, while the saved-`lr` and restored-`pc` pairing follows from how `bl` works.  
Extra: Stripped binaries from different toolchains vary in whether they set up `fp` at all.
---
<!-- anki-mod: 1796868533 -->
<!-- anki-hash: 29c658cd1d -->
<!-- anki-id: 1796868533185 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / ARM Signature Recognition] A listing is full of odd condition suffixes (`lt`, `vs`, `cc`) and `UNDEFINED` lines. What do you try first?  
A: Flip the decode between ARM and Thumb mode.  
Extra: The CPU family is likely correct, but ARM instructions are 4 bytes and Thumb mostly 2, so the wrong mode produces junk.
---
<!-- anki-mod: 1796868533 -->
<!-- anki-hash: 2e649fd99f -->
<!-- anki-id: 1796868533310 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / ARM Signature Recognition] Why is seeing 2-byte instructions in an ARM binary not evidence of a different CPU?  
A: Thumb is mostly 2-byte and part of the same ARM family, and one binary can mix ARM and Thumb code.  
Extra: Mode switching is normal, so the width alone should not change your architecture verdict.
---
<!-- anki-mod: 1796868533 -->
<!-- anki-hash: 8a792fc36a -->
<!-- anki-id: 1796868533434 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / ARM Signature Recognition] A tool prints `sp` where your notes say `r13`. Do you have a mismatch?  
A: No. They are the same register, as are `fp`/`r11`, `lr`/`r14`, and `pc`/`r15`.  
Extra: Tools use either alias, so normalize names before comparing listings.
---
<!-- anki-mod: 1796868533 -->
<!-- anki-hash: f1b1ccbeb6 -->
<!-- anki-id: 1796868533560 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / MIPS and the Byte-Order Trap] `file` reports a MIPS binary. What must you read before choosing any tool?  
A: Whether it is MSB (big-endian) or LSB (little-endian).  
Extra: The MIPS label does not fix byte order, and the tool flag depends on it.
---
<!-- anki-mod: 1796868533 -->
<!-- anki-hash: de951080d8 -->
<!-- anki-id: 1796868533685 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / MIPS and the Byte-Order Trap] Which flavor name goes with MSB and which with LSB in MIPS tooling?  
A: MSB means `mips`, and LSB means `mipsel`.  
Extra: The `el` stands for little-endian, so the wrong choice reverses every instruction word.
---
<!-- anki-mod: 1796868533 -->
<!-- anki-hash: 6181cfe28b -->
<!-- anki-id: 1796868533814 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / MIPS and the Byte-Order Trap] Why does the wrong MIPS byte order produce plausible nonsense instead of an error?  
A: Fixed-width 32-bit words decode as valid but different instructions when the bytes are reversed.  
Extra: The same word is `27 bd ff e0` in one order and `e0 ff bd 27` in the other, and both decode to something.
---
<!-- anki-mod: 1796868533 -->
<!-- anki-hash: cec7f46e5e -->
<!-- anki-id: 1796868533936 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / MIPS and the Byte-Order Trap] A prior write-up on a "MIPS device" used `-EB` and `qemu-mips`. Can you reuse that setup on your MIPS target?  
A: Not without checking your own binary's byte order.  
Extra: ISA and endianness are separate facts, and two devices at the same MIPS32 level can have opposite byte orders.
---
<!-- anki-mod: 1796868534 -->
<!-- anki-hash: d05a958a25 -->
<!-- anki-id: 1796868534067 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / MIPS and the Byte-Order Trap] How do you verify a MIPS byte-order choice, and how many times should you flip the flag?  
A: Check the first function for `addiu $sp`, `sw $ra`, and `jr $ra`, and flip the flag at most once.  
Extra: Header fields decide the first choice, so repeated flipping means the problem is something else.
---
<!-- anki-mod: 1796868534 -->
<!-- anki-hash: d2bf25d158 -->
<!-- anki-id: 1796868534190 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / MIPS and the Byte-Order Trap] The MIPS byte order is confirmed correct but the listing or emulation still fails. What else do you suspect?  
A: The loader, floating-point support, or the instruction-set level.  
Extra: Blaming endianness after the header has confirmed it wastes time on the wrong cause.
---
<!-- anki-mod: 1796868534 -->
<!-- anki-hash: 0912147e4c -->
<!-- anki-id: 1796868534316 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / MIPS and the Byte-Order Trap] `readelf` shows `Machine: MIPS R3000` on your firmware. Does it contain R3000-specific code?  
A: Not necessarily. `readelf` uses that label for 32-bit MIPS generally.  
Extra: Read it as an ISA-family tag rather than a specific chip.
---
<!-- anki-mod: 1796868534 -->
<!-- anki-hash: 2899534ff2 -->
<!-- anki-id: 1796868534436 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / End-to-End Procedure] Why can't an entropy plateau alone tell you whether a region is compressed or encrypted?  
A: Both approach the same randomness ceiling by design.  
Extra: Entropy only maps where to look, and a verdict needs other evidence.
---
<!-- anki-mod: 1796868534 -->
<!-- anki-hash: 8d2f793e61 -->
<!-- anki-id: 1796868534566 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / End-to-End Procedure] What is the decisive signal that a high-entropy region is compressed rather than encrypted?  
A: A recognizable container header or magic (LZMA properties, gzip, xz, SquashFS superblock) at or inside the span's edge.  
Extra: Encrypted data has no such structure, so an identifiable wrapper implies a compression format.
---
<!-- anki-mod: 1796868534 -->
<!-- anki-hash: 3151b1c05b -->
<!-- anki-id: 1796868534709 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / End-to-End Procedure] What combined evidence justifies calling an image encrypted?  
A: Signature scan silent across the entire image and opcode scan empty at every boundary.  
Extra: One unlabeled plateau in an otherwise resolved image is not enough.
---
<!-- anki-mod: 1796868534 -->
<!-- anki-hash: 0625fa7756 -->
<!-- anki-id: 1796868534838 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / End-to-End Procedure] Why is running the opcode-frequency scan inside the suspect high-entropy region pointless?  
A: It fails there whether the region is compressed or encrypted, so a null result carries no evidence.  
Extra: The scan only discriminates at the boundary, against adjacent plaintext or code.
---
<!-- anki-mod: 1796868534 -->
<!-- anki-hash: 524e03ff30 -->
<!-- anki-id: 1796868534991 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / End-to-End Procedure] `binwalk` finds nothing in one region, but the rest of the image resolves normally. Encrypted or compressed?  
A: Most likely compressed, not encrypted.  
Extra: Concluding encryption without checking whether the rest of the image resolved is the classic error trap, and most SOHO firmware is compressed.
---
<!-- anki-mod: 1796868535 -->
<!-- anki-hash: c7b2f11610 -->
<!-- anki-id: 1796868535110 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / End-to-End Procedure] What timebox applies to the signature/entropy correlation and the boundary opcode scan before you stop and retriage?  
A: 10–15 minutes for signature+entropy correlation, then up to 5 more for the boundary opcode scan.  
Extra: The cap prevents sinking time into a region that may simply be encrypted.
---
<!-- anki-mod: 1796868535 -->
<!-- anki-hash: e6f62f5070 -->
<!-- anki-id: 1796868535238 -->
<!-- status: approved -->
Q: [Ch02 Architecture Identification / End-to-End Procedure] When identifying firmware architecture, do you need physical hardware as the main route?  
A: No. Prefer the free emulation path when the project ships one, and treat flashing a device as a labeled optional alternative.  
Extra: Hardware is never the only route, so emulation avoids cost and risk for the same triage goal.
