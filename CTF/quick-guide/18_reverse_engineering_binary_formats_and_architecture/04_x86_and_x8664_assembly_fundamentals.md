## x86 and x86-64 Assembly Fundamentals

### Underlying Concept

x86 and x86-64 are Complex Instruction Set Computer (CISC) architectures descending from Intel's original 8086. x86-64 (also called AMD64, since AMD authored the 64-bit extension) adds wider registers, more general-purpose registers, and a flat 64-bit addressing model while retaining backward compatibility with 32-bit and 16-bit modes. Nearly all CTF binary exploitation and reverse engineering challenges targeting desktop/server binaries are x86 or x86-64, making fluency here foundational rather than optional.

Assembly is the human-readable mnemonic representation of machine code — the bytes the CPU actually fetches, decodes, and executes. Understanding assembly means understanding how a compiler translates C-level constructs (loops, function calls, arrays, structs) into sequences of instructions operating on registers, memory, and flags.

### Registers

x86-64 has 16 general-purpose 64-bit registers, extending the original 8:

| 64-bit | 32-bit | 16-bit | 8-bit | Common Role |
|---|---|---|---|---|
| `rax` | `eax` | `ax` | `al` | Return value, accumulator |
| `rbx` | `ebx` | `bx` | `bl` | Callee-saved, general |
| `rcx` | `ecx` | `cx` | `cl` | 4th arg (SysV), loop counter |
| `rdx` | `edx` | `dx` | `dl` | 3rd arg (SysV), general |
| `rsi` | `esi` | `si` | `sil` | 2nd arg (SysV), source index |
| `rdi` | `edi` | `di` | `dil` | 1st arg (SysV), dest index |
| `rbp` | `ebp` | `bp` | `bpl` | Base/frame pointer |
| `rsp` | `esp` | `sp` | `spl` | Stack pointer |
| `r8`–`r15` | `r8d`–`r15d` | `r8w`–`r15w` | `r8b`–`r15b` | 5th/6th args, general |

This table reflects the naming convention documented in the System V AMD64 ABI and Intel's SDM. [Unverified against a specific document revision at time of writing] — exact register behavior details should be cross-checked against Intel's current Software Developer's Manual if precision matters for a specific challenge.

Writing to a 32-bit register name (e.g., `eax`) on x86-64 zero-extends into the full 64-bit register automatically. Writing to a 16-bit or 8-bit register name does **not** clear the upper bits — this is a common source of subtle bugs and a recognizable pattern in obfuscated CTF binaries.

Special-purpose registers:
- `rip` — instruction pointer, not directly writable via `mov`; changed via jumps, calls, returns
- `rflags` — status flags (zero flag `ZF`, carry flag `CF`, sign flag `SF`, overflow flag `OF`), set by arithmetic/comparison instructions and read by conditional jumps

### Calling Conventions

The **System V AMD64 ABI** (Linux/macOS) passes the first six integer/pointer arguments in `rdi, rsi, rdx, rcx, r8, r9`, in that order, with additional arguments on the stack. Return value comes back in `rax`. This is [Inference] based on the publicly documented System V ABI specification — actual compiler output can deviate in edge cases (variadic functions, struct-by-value passing, floating point using `xmm0`–`xmm7` instead).

Windows x64 uses a different convention (`rcx, rdx, r8, r9`), which matters if a CTF challenge targets a Windows PE binary rather than Linux ELF — mixing up conventions is a common analysis mistake.

Recognizing calling convention in disassembly is the fastest way to reconstruct a function's signature without source: count register setups immediately before a `call` instruction.

### Stack Frame Structure

A typical (non-optimized, frame-pointer-preserving) function prologue:

```asm
push rbp          ; save caller's frame pointer
mov  rbp, rsp      ; establish new frame pointer
sub  rsp, 0x20     ; allocate local stack space
```

And epilogue:

```asm
leave              ; equivalent to: mov rsp, rbp; pop rbp
ret                ; pop return address into rip
```

`leave` is a single-instruction shorthand combining the two restore operations. `ret` pops the 8-byte return address pushed onto the stack by the preceding `call` instruction and jumps to it — this pop/jump mechanism is precisely what stack buffer overflow exploitation targets, since overwriting the saved return address on the stack redirects control flow when `ret` executes.

Below is a diagram of stack layout during a function call, since this spatial relationship is central to nearly every binary exploitation topic that follows in this series.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 460">
  \<style\>
    text { font-family: 'Courier New', monospace; font-size: 13px; fill: #1a1a1a; }
    .label { font-size: 12px; fill: #444; }
    .title { font-size: 15px; font-weight: bold; fill: #111; }
    .addr { font-size: 11px; fill: #777; }
  \</style\>
  <text x="20" y="28" class="title">x86-64 Stack Frame Layout (svg_diagram)</text>

  
  <text x="470" y="55" class="addr">high addresses</text>

  <rect x="150" y="65" width="220" height="40" fill="#e8e0f7" stroke="#7a5fb0" stroke-width="1.5" />
  <text x="165" y="90">Caller's stack frame</text>

  <rect x="150" y="105" width="220" height="40" fill="#f7e0e0" stroke="#b05f5f" stroke-width="1.5" />
  <text x="165" y="130">Function arguments (7th+)</text>

  <rect x="150" y="145" width="220" height="40" fill="#f7ecc8" stroke="#b09a5f" stroke-width="1.5" />
  <text x="165" y="170">Return address (saved rip)</text>
  <text x="400" y="170" class="label">← pushed by CALL</text>

  <rect x="150" y="185" width="220" height="40" fill="#dcecf7" stroke="#5f8fb0" stroke-width="1.5" />
  <text x="165" y="210">Saved rbp (old frame ptr)</text>
  <text x="400" y="210" class="label">← pushed by prologue</text>

  <rect x="150" y="225" width="220" height="60" fill="#dff0d8" stroke="#5fa05f" stroke-width="1.5" />
  <text x="165" y="250">Local variables</text>
  <text x="165" y="268">(buffers, saved regs)</text>
  <text x="400" y="255" class="label">← overflow target</text>

  <rect x="150" y="285" width="220" height="40" fill="#f0d8e8" stroke="#a05f8f" stroke-width="1.5" />
  <text x="165" y="310">Stack canary (if present)</text>

  <rect x="150" y="325" width="220" height="40" fill="#e0e0e0" stroke="#666666" stroke-width="1.5" />
  <text x="165" y="350">Callee's local frame</text>

  <text x="470" y="410" class="addr">low addresses</text>

  <line x1="120" y1="65" x2="120" y2="365" stroke="#333" stroke-width="1.5" marker-end="url(#arrowdown)" />
  <text x="60" y="220" class="label" transform="rotate(-90 60 220)">stack grows down</text>

  <text x="150" y="400" class="label">rbp points here after prologue →</text>
  <line x1="150" y1="205" x2="130" y2="395" stroke="#5f8fb0" stroke-width="1" stroke-dasharray="3,3" />
</svg>

### Common Instructions and Recognizing Their Purpose

| Instruction | Effect | CTF Relevance |
|---|---|---|
| `mov dst, src` | copies data | most frequent instruction; establishes data flow |
| `lea dst, [expr]` | loads computed address, does not dereference | often used for arithmetic, not just addressing — a common obfuscation trick |
| `cmp a, b` | computes `a - b`, sets flags, discards result | precedes conditional jumps; the actual branch condition being tested |
| `test a, a` | computes `a AND a`, sets flags | idiomatic null/zero check, functionally like `cmp a, 0` but shorter encoding |
| `jz`/`je`, `jnz`/`jne` | jump if zero flag set/clear | maps to `==`/`!=` in source |
| `jg`, `jl`, `jge`, `jle` | signed comparisons | maps to `>`, `<`, `>=`, `<=` |
| `call` | pushes return address, jumps to target | function invocation |
| `syscall` | transitions to kernel mode per `rax` syscall number | direct kernel interaction, relevant in shellcode and jail-escape challenges |
| `xor reg, reg` | zeroes a register | idiomatic zeroing, shorter encoding than `mov reg, 0` |

Recognizing `xor eax, eax` as "set eax to zero" rather than reasoning through XOR semantics each time is a basic fluency marker — disassembly reading speed matters under CTF time pressure.

### Recognizing an x86/x86-64 Challenge and Applying Tools

**What it looks like:** ELF or PE binary, `file` output showing `ELF 64-bit LSB executable, x86-64` or `PE32+ executable ... x86-64`. Often paired with a `libc` version file in pwn challenges, or distributed with source in RE challenges to practice compiler-output correlation.

```bash
file challenge
```

confirms architecture and bitness before choosing a disassembler mode.

```bash
objdump -d -M intel challenge
```

`-d` disassembles executable sections only; `-M intel` selects Intel syntax (`mov dst, src`) over the AT&T default (`mov src, dst`) — Intel syntax is generally preferred for CTF work since it matches Intel's own documentation and most modern disassemblers' default output.

```bash
gdb -q ./challenge
```

`-q` suppresses the startup banner. Inside GDB, `disas main` disassembles the `main` function using the currently configured syntax (set with `set disassembly-flavor intel` for consistency with the above).

For a fuller reversing workflow, `radare2` (`r2 -A ./challenge`, `-A` triggering full auto-analysis as covered previously for Mach-O) or Ghidra for decompiled pseudocode are the standard choices when raw disassembly reading becomes too slow for a complex function.

### Why It Works at a Low Level

The CPU fetches bytes at the address in `rip`, decodes them against the x86 instruction encoding tables (variable-length: 1 to 15 bytes per instruction, encoding opcode, optional prefixes, ModRM/SIB bytes for addressing modes, and immediate/displacement values), then executes and advances `rip` past the consumed bytes (or jumps, for control-flow instructions). This variable-length encoding is precisely why x86 disassembly can desynchronize if a disassembler starts reading mid-instruction — a technique sometimes deliberately exploited in obfuscated CTF binaries to produce misleading linear disassembly, requiring recursive/control-flow-aware disassembly (which tools like radare2's `-A` and Ghidra perform) rather than naive linear sweep.

This is [Inference] grounded in publicly documented x86 instruction encoding behavior (Intel SDM Volume 2). I cannot verify the exact encoding tables from memory with byte-level precision — for encoding-level exploitation of disassembler desync, consult the SDM directly rather than relying on this summary.

### Worked Example Pattern

1. `file` confirms architecture and format.
2. `objdump -d -M intel` or `r2 -A` for initial disassembly/analysis.
3. Identify `main` (or use `afl` in r2 to list all functions if symbols are stripped, then locate via string cross-references with `axt`).
4. Read prologue to determine local stack frame size (`sub rsp, N`) — this tells you the buffer sizes available, directly relevant for overflow challenges.
5. Trace argument setup before each `call` against the SysV convention table above to reconstruct function signatures without needing source.
6. Correlate `cmp`/`test` + conditional jump pairs to reconstruct the original `if`/`while`/`for` logic.

**Key Points**
- x86-64 extends x86 with 16 general-purpose registers, a flat 64-bit address space, and the SysV calling convention (`rdi, rsi, rdx, rcx, r8, r9` for Linux/macOS) — Windows x64 differs (`rcx, rdx, r8, r9`)
- Stack frames grow downward; `push rbp` / `mov rbp, rsp` establishes a frame, `leave`/`ret` tears it down and returns via the saved return address — this return address is the classic stack overflow target
- `cmp`/`test` set flags that subsequent conditional jumps consume; reading these pairs together reconstructs source-level conditionals
- Variable-length instruction encoding is why disassembly can desync on obfuscated or hand-crafted binaries; control-flow-aware tools (radare2, Ghidra) handle this better than naive linear disassembly [Inference]
- `objdump -M intel`, `gdb` with `set disassembly-flavor intel`, and `radare2`/Ghidra are the standard toolchain for reading x86/x86-64 disassembly in a CTF context

I do not have access to information confirming the exact current default syntax settings of every disassembler version; behavior described above should be verified against the installed tool version before relying on it during a live competition.

**Related Topics**
- Stack canaries, ASLR, NX, and PIE — binary protection mechanisms and how they're identified with `checksec`
- Return-oriented programming (ROP) fundamentals
- Shellcode writing and `syscall`-based Linux exploitation
- AT&T vs Intel syntax conversion drills
- Compiler optimization levels and their effect on disassembly readability (`-O0` vs `-O2`)
- ARM assembly fundamentals for mobile/embedded RE challenges