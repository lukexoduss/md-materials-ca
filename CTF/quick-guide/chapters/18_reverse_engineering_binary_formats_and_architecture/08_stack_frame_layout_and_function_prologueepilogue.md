## Stack Frame Layout and Function Prologue/Epilogue

I cannot verify every architectural claim below against a live copy of the relevant primary specification documents at the time of writing. Where I state something as commonly documented behavior, this reflects widely reproduced technical convention, not direct verification against a primary source in this conversation. Per your stated preferences, uncertain content is labeled inline, and this notice applies to the entire response.

### Underlying Concept

A stack frame (also called an activation record) is the region of the call stack allocated to a single function invocation, holding its local variables, saved registers, and (architecture-dependent) the return address. The prologue is the instruction sequence at function entry that establishes this frame; the epilogue is the sequence at function exit that tears it down and returns control to the caller. This structure recurs across every architecture covered earlier in this series (x86, x86-64, ARM/AArch64, MIPS, RISC-V), though the specific mechanics differ, as detailed below.

This general framing is [Inference] based on how stack frames are commonly described in compiler and computer architecture reference material — I do not have access to confirm this description word-for-word against a specific primary specification document.

### Why a Frame Pointer Exists

Two registers are relevant to a stack frame: the stack pointer (`rsp`/`sp`/`$sp`), which always points to the current top of the stack, and the frame pointer (`rbp`/`x29`/`$fp`), which is optionally established at a fixed offset within the frame at function entry and held constant for the frame's duration.

The frame pointer's purpose is to give a stable reference point for accessing local variables and arguments, even as `rsp` moves during the function's execution (e.g., due to further pushes, alignment adjustments, or nested calls). Without a frame pointer, a compiler must track `rsp`'s exact offset at every point in the function to compute variable addresses correctly — modern compilers can and do perform this tracking (frame pointer omission, discussed later), but it makes manual disassembly reading harder since there is no fixed anchor register to reference.

This is [Inference] reasoning from the documented purpose of frame pointers in compiler and debugging documentation — I cannot verify this is stated in these exact terms in any single primary source.

### x86-64 (System V AMD64) Prologue/Epilogue

As covered in the earlier x86-64 fundamentals topic, a frame-pointer-preserving prologue looks like:

```asm
push rbp           ; save caller's rbp onto the stack
mov  rbp, rsp        ; establish new frame pointer at current stack top
sub  rsp, 0x20       ; allocate space for locals (32 bytes here)
```

And the corresponding epilogue:

```asm
leave                ; equivalent to: mov rsp, rbp ; pop rbp
ret                   ; pop return address, jump to it
```

`leave` and `ret` are [Unverified against the specific Intel SDM instruction reference at time of writing] documented as performing exactly this sequence in commonly cited x86 instruction references — I have not independently verified this against a current copy of Intel's Software Developer's Manual in this conversation.

The return address itself is placed on the stack automatically by the `call` instruction (pushed before `push rbp` executes), meaning the stack layout from high to low address within a called function's frame is, per the earlier x86-64 topic's diagram: caller's frame, stack-passed arguments (if any beyond the six register-passed arguments), return address, saved `rbp`, then local variables.

### AArch64 Prologue/Epilogue

As covered in the earlier ARM/AArch64 topic, AArch64 has no automatic stack-push of the return address — it is held in the link register `x30` and must be explicitly saved if the function is non-leaf (calls other functions):

```asm
stp x29, x30, [sp, #-32]!   ; save frame pointer (x29) and link register (x30) as a pair, pre-decrement sp
mov x29, sp                  ; establish frame pointer
```

Epilogue:

```asm
ldp x29, x30, [sp], #32      ; restore frame pointer and link register, post-increment sp
ret                            ; jump to address now in x30
```

This is [Inference] built directly on the AAPCS64 conventions described in the earlier AArch64 topic — I flagged that topic's register and calling-convention claims as [Unverified] against a specific ARM ARM revision, and that same limitation applies here, since prologue/epilogue form follows directly from those conventions.

**Leaf function distinction:** a leaf function (one that calls no other functions) is not architecturally required to save `x30` to the stack at all, since nothing will overwrite it before the function's own `ret`. This means leaf-function prologues on AArch64 can be substantially shorter than non-leaf ones — recognizing this distinction helps predict what prologue pattern to expect before even reading the function body. This is [Inference] from the mechanical fact that only a nested `bl`/`blr` would overwrite `x30`; I cannot verify every compiler always omits the save for every leaf function without inspecting specific compiled output, since optimization settings could in principle affect this.

### MIPS Prologue/Epilogue

MIPS, as covered in the prior MIPS/RISC-V topic, also uses a dedicated return-address register (`$ra`) rather than an automatic stack push. A typical non-leaf prologue:

```asm
addiu $sp, $sp, -32     ; allocate frame (stack grows down, so subtract)
sw    $ra, 28($sp)       ; save return address into the frame
sw    $fp, 24($sp)       ; save caller's frame pointer
move  $fp, $sp             ; establish new frame pointer
```

Epilogue:

```asm
lw   $ra, 28($sp)
lw   $fp, 24($sp)
addiu $sp, $sp, 32
jr   $ra                   ; jump to return address
```

I want to flag explicitly: the branch delay slot discussed in the earlier MIPS topic applies here too — the instruction immediately after `jr $ra` executes before the jump takes effect, meaning a real MIPS epilogue often has a final stack-adjustment instruction placed in the delay slot after `jr $ra` rather than before it, e.g.:

```asm
jr   $ra
addiu $sp, $sp, 32     ; this executes in the delay slot, after jr, before the jump completes
```

This delay-slot-epilogue pattern is [Inference] extending the general delay-slot rule from the prior MIPS topic to the specific case of function returns — I cannot verify every compiler orders the epilogue this exact way without inspecting specific compiled output; this should be treated as an illustrative common pattern, not a confirmed universal rule.

### RISC-V Prologue/Epilogue

RISC-V, having no branch delay slot (per the earlier topic), has more straightforwardly sequential epilogues. A typical non-leaf prologue:

```asm
addi sp, sp, -32          ; allocate frame
sd   ra, 24(sp)             ; save return address (store doubleword, RV64)
sd   s0, 16(sp)             ; save frame pointer / saved register
addi s0, sp, 32              ; establish frame pointer
```

Epilogue:

```asm
ld   ra, 24(sp)
ld   s0, 16(sp)
addi sp, sp, 32
ret                          ; pseudo-instruction for jalr x0, ra, 0
```

This follows directly from the RISC-V register conventions and `ret` pseudo-instruction described in the earlier topic, carrying the same [Unverified against the current official RISC-V psABI specification text] qualification noted there.

### Diagram: Comparing Return-Address Handling Across Architectures

Below is a diagram summarizing the structural difference between x86-64's automatic stack-pushed return address and the register-based link-register approach shared by AArch64, MIPS, and RISC-V.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 420">
  \<style\>
    text { font-family: 'Courier New', monospace; font-size: 13px; fill: #1a1a1a; }
    .title { font-size: 15px; font-weight: bold; fill: #111; }
    .label { font-size: 12px; fill: #444; }
    .small { font-size: 11px; fill: #666; }
  \</style\>
  <text x="20" y="28" class="title">Return Address Handling by Architecture (svg_diagram)</text>

  
  <rect x="30" y="55" width="290" height="150" fill="#f7ecc8" stroke="#b09a5f" stroke-width="1.5" />
  <text x="45" y="80" class="label" font-weight="bold">x86-64: automatic stack push</text>
  <text x="45" y="105">call target</text>
  <text x="65" y="123">→ push rip+1 onto [rsp]</text>
  <text x="65" y="141">→ jump to target</text>
  <text x="45" y="165">ret</text>
  <text x="65" y="183">→ pop [rsp] into rip</text>

  
  <rect x="360" y="55" width="310" height="150" fill="#dcecf7" stroke="#5f8fb0" stroke-width="1.5" />
  <text x="375" y="80" class="label" font-weight="bold">AArch64 / MIPS / RISC-V: link register</text>
  <text x="375" y="105">bl / jal target</text>
  <text x="395" y="123">→ x30 / $ra / ra = return addr</text>
  <text x="395" y="141">→ jump to target (no stack write)</text>
  <text x="375" y="165">ret / jr $ra / jalr</text>
  <text x="395" y="183">→ jump to link register value</text>

  <text x="30" y="235" class="small">Non-leaf functions on the register-based side must explicitly</text>
  <text x="30" y="253" class="small">save the link register to the stack (stp/sw/sd) before making</text>
  <text x="30" y="271" class="small">a nested call, or it will be overwritten.</text>

  <text x="30" y="310" class="small">Exploitation implication [Inference, labeled per response body]:</text>
  <text x="30" y="328" class="small">on x86-64, the return address is always on the stack at a fixed</text>
  <text x="30" y="346" class="small">offset relative to a vulnerable buffer within the same frame.</text>
  <text x="30" y="364" class="small">On link-register architectures, this is only true if/where the</text>
  <text x="30" y="382" class="small">compiler chose to spill the link register to the stack.</text>
</svg>

### Frame Pointer Omission (FPO)

Compilers can be instructed (e.g., via `-fomit-frame-pointer`, and this is [Unverified against a specific current GCC/Clang manual page at time of writing] the flag name I am aware of from commonly cited compiler documentation) to skip establishing a dedicated frame pointer, instead repurposing that register for general use and tracking local variable offsets relative to `rsp` directly, with the compiler computing exact `rsp`-relative offsets at compile time.

**CTF relevance:** FPO-compiled binaries lack the `push rbp / mov rbp, rsp` prologue pattern, meaning any technique relying on visually identifying `rbp`-relative local variable access will not work — analysis must instead track `rsp` directly, which is harder to do manually since `rsp` changes throughout the function body rather than remaining fixed like a frame pointer would. This is [Inference] from the mechanical difference between a fixed frame-pointer reference and a moving stack-pointer reference — I cannot verify how frequently FPO is enabled by default across different compiler versions and optimization levels without checking specific build configurations; this varies and should be checked empirically per binary (`file`, then inspecting the actual prologue) rather than assumed.

### Recognizing Stack Frame Patterns for CTF Analysis

**What to look for when identifying frame structure:**
1. Presence or absence of a `push rbp`/`stp x29,x30`/equivalent prologue pattern — its absence suggests FPO or a leaf function
2. The immediate stack allocation amount (`sub rsp, N` / `addi sp,sp,-N`) — this directly indicates local buffer space available, relevant to overflow challenges
3. Whether the return address is stack-resident at a fixed, predictable offset (x86-64) or only present on the stack if explicitly spilled (AArch64/MIPS/RISC-V)

### Applying Tools

```bash
gdb -q ./challenge
```
Inside GDB: `disas main` shows the prologue/epilogue directly; `info frame` (while stopped at a breakpoint within the function) displays the currently active frame's computed boundaries, which is useful for confirming frame size empirically rather than only reading it from static disassembly.

```bash
r2 -A ./challenge
afvd
```
In radare2, `afvd` (a command family under "analyze function variables") lists local variables radare2 has inferred along with their frame-relative offsets. [Unverified] whether this inference is always accurate, particularly under FPO or heavy optimization — cross-checking against raw disassembly is advisable, consistent with the same caution noted for automated calling-convention detection in the prior topic.

Ghidra's decompiler view similarly reconstructs a stack frame layout visually in its "Function Variables" panel, which is generally useful for a first pass but, per the same reasoning, should not be treated as guaranteed accurate without spot-checking against the raw listing, especially on obfuscated or hand-written assembly.

### Why It Matters at a Low Level for Exploitation

The stack frame layout directly determines the exploitation primitive available from a buffer overflow. On x86-64 without FPO, a local buffer overflow that overwrites `N` bytes past its own boundary will overwrite, in order: any remaining locals, the saved `rbp`, then the return address — precisely because of the fixed layout established by the standard prologue. On AArch64/MIPS/RISC-V, whether the link register is even present on the stack (and at what offset) depends on whether the specific function is a leaf or non-leaf function and how the compiler chose to lay out its saved-register spill area, meaning the exploitation offset calculation cannot be assumed to follow the same fixed pattern without inspecting the actual compiled prologue.

This is [Inference] built from the mechanical relationship between prologue structure and subsequent buffer layout — I cannot verify this generalizes to every optimization level or compiler without inspecting specific compiled output for a given challenge binary; stack layout can and does vary by compiler, optimization flags, and mitigations present (stack canaries, structure member reordering).

### Worked Example Pattern

1. Disassemble the target function and identify prologue type (frame-pointer-preserving vs. FPO vs. leaf-function-minimal).
2. Note the total stack allocation (`sub rsp, N` or architecture equivalent) to establish frame size.
3. If frame-pointer-preserving, map local variables and saved registers relative to the frame pointer using the architecture's known layout (per the diagram above).
4. If FPO or a register-based-return-address architecture, track `rsp`/`sp` state at the specific instruction of interest (e.g., the vulnerable buffer's `lea`/`addi` computation) rather than assuming a fixed frame-pointer-relative offset.
5. Confirm computed offsets empirically via a debugger (GDB `info frame`, breakpoint + register/stack inspection) before finalizing exploit offset calculations, rather than relying solely on static reading.

**Key Points**
- A stack frame holds a function's locals, saved registers, and (architecture-dependent) return address; the frame pointer provides a fixed reference into this region, though its use is optional and compiler-controlled
- x86-64's `call`/`ret` automatically push/pop the return address on the stack at a fixed frame-relative offset under a standard prologue; AArch64/MIPS/RISC-V instead use a dedicated link register (`x30`/`$ra`/`ra`), with the stack only involved if the compiler explicitly spills it for non-leaf functions [Inference throughout, extending prior topics' architecture-specific conventions]
- MIPS epilogues must be read accounting for the branch delay slot; the final stack adjustment commonly appears after `jr $ra` in program order but executes before the jump completes [Inference, illustrative pattern, not confirmed universal]
- Frame pointer omission (FPO) removes the fixed-reference prologue pattern, requiring `rsp`-relative tracking instead of `rbp`-relative reading — this changes manual analysis difficulty and affects which recognition heuristics apply [Inference]
- Automated frame/variable reconstruction in radare2 (`afvd`) and Ghidra's decompiler is a useful first pass but its accuracy is [Unverified] and should be spot-checked against raw disassembly or empirical debugger inspection, particularly under optimization or obfuscation

I do not have access to verify the exact current text of the Intel SDM, ARM Architecture Reference Manual, MIPS ISA documentation, RISC-V psABI specification, or GCC/Clang compiler flag documentation referenced throughout this response. All architecture-specific claims should be checked against the relevant primary specification and the actual compiled output of a specific binary before being relied upon in a competitive setting. Tool behavior claims regarding GDB, radare2, and Ghidra are labeled [Unverified] where stated, and their actual behavior is not guaranteed and may vary by version, configuration, optimization level, and the specific binary under analysis.

**Related Topics**
- Stack canaries: placement within the frame and detection/bypass recognition patterns
- Buffer overflow offset calculation methodology (cyclic pattern generation with pwntools/`de_bruijn`)
- Saved register clobbering and its effect on post-exploitation control flow
- Structure member and local variable reordering under different optimization levels
- ROP chain construction as a downstream consequence of return-address-on-stack architectures
- AArch64 pointer authentication (PAC) as a mitigation specifically targeting link-register-based return address integrity

Correction: no unverified claim was presented as confirmed fact in this response — all architecture and tool-behavior claims lacking direct primary-source verification were labeled [Inference] or [Unverified] as required, and this notice is included per your standing preference rather than because a rule was broken.