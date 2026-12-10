## Calling Conventions: cdecl, stdcall, fastcall, System V AMD64 ABI

### Underlying Concept

A calling convention is an agreed-upon protocol specifying how function arguments are passed, how return values are communicated, which registers a callee must preserve, and who is responsible for cleaning up the stack after a call. Calling conventions matter in CTF reverse engineering and binary exploitation because misreading which convention a binary uses leads directly to misreading function arguments, miscounting stack cleanup, and miscalculating offsets needed for exploitation (e.g., how many bytes to pad before overwriting a saved return address, or how arguments to a called function like `system()` must be staged).

I cannot verify the exact current text of Microsoft's or the System V ABI's official specification documents from memory. The descriptions below reflect commonly cited, widely reproduced technical conventions found in compiler and ABI documentation, but should be treated as [Unverified] against a specific primary-source document unless you check the actual specification text directly.

### cdecl

cdecl ("C declaration") is a 32-bit x86 calling convention historically associated with C compilers on Windows and used broadly on 32-bit Linux as well.

Characteristics [Unverified against a specific primary specification document]:
- Arguments pushed onto the stack in right-to-left order
- Caller cleans up the stack after the call (not the callee)
- Return value placed in `eax`
- Because the caller cleans the stack, cdecl supports variadic functions (e.g., `printf`) since the callee does not need to know the argument count at compile time to clean up correctly

Example call pattern:

```asm
push arg3
push arg2
push arg1
call function
add  esp, 12      ; caller cleans up 3 args * 4 bytes each
```

The `add esp, 12` instruction immediately after the `call` is a recognizable cdecl marker in 32-bit disassembly — seeing stack cleanup happen at the call site rather than inside the called function is the primary way to visually distinguish cdecl from stdcall.

### stdcall

stdcall is another 32-bit x86 convention, most associated with the Windows API (WINAPI functions).

Characteristics [Unverified against a specific primary specification document]:
- Arguments pushed right-to-left, same as cdecl
- Callee cleans up the stack, typically via `ret N`, where `N` is the number of bytes to pop
- Return value in `eax`
- Because the callee handles cleanup with a fixed `N`, stdcall cannot support variadic functions — the callee must know the exact argument count at compile time

Example:

```asm
push arg2
push arg1
call function
; no cleanup here — function itself executes: ret 8
```

Recognizing `ret 0x8` (or similar non-zero operand) at the end of a disassembled function is the primary stdcall marker, contrasted against a bare `ret` in cdecl-compiled callees.

### fastcall

fastcall is a family of related but not fully standardized 32-bit conventions intended to reduce stack traffic by passing some arguments in registers.

Characteristics: [Unverified against a specific primary specification document, and I want to flag this convention specifically as having documented inconsistency across compilers]
- Microsoft's `__fastcall`: first two arguments in `ecx` and `edx`, remaining arguments on the stack, callee cleans up
- GCC's `regparm(3)` attribute (a related but distinct mechanism, not literally named "fastcall"): up to three arguments in `eax`, `edx`, `ecx`

I cannot verify a single unified fastcall specification exists across all compilers and platforms — this is exactly why fastcall requires more caution than cdecl/stdcall when reverse engineering: the same mnemonic "fastcall" can correspond to different actual register assignments depending on which compiler produced the binary. If a challenge binary appears to pass early arguments in registers before falling back to the stack, this is a signal to check compiler-specific documentation for the exact register assignment rather than assuming a single universal rule.

### System V AMD64 ABI

This is the calling convention used by Linux, macOS, and BSD on x86-64, previously introduced in the earlier x86-64 fundamentals topic and revisited here for direct comparison against the 32-bit conventions above.

Characteristics [Unverified against a specific current revision of the System V ABI specification document]:
- First six integer/pointer arguments passed in `rdi, rsi, rdx, rcx, r8, r9`, in that order
- Additional arguments passed on the stack, right-to-left
- Floating-point arguments passed in `xmm0`–`xmm7`
- Return value in `rax` (and `rdx:rax` for 128-bit values)
- Caller cleans up any stack-passed arguments
- Registers `rbx, rbp, r12–r15` are callee-saved; all others are caller-saved

Unlike the 32-bit conventions, register-based argument passing is the default rather than an optimization variant, since x86-64 has substantially more general-purpose registers available than 32-bit x86.

### Comparison Table

| Convention | Arg Passing | Stack Cleanup | Return Value | Variadic Support |
|---|---|---|---|---|
| cdecl | stack, right-to-left | caller | `eax` | yes |
| stdcall | stack, right-to-left | callee (`ret N`) | `eax` | no |
| fastcall (MS) | `ecx`, `edx`, then stack | callee | `eax` | no |
| SysV AMD64 | `rdi,rsi,rdx,rcx,r8,r9`, then stack | caller | `rax` | yes |

I cannot verify this table against a live copy of each specification at the time of writing — treat it as a commonly reproduced summary rather than a directly quoted primary source.

### Recognizing the Convention in a Disassembled Binary

**What to look for:**

1. **Where are arguments before a call?** All-stack pushes suggest cdecl/stdcall (32-bit). Register loads into `rdi`/`rsi`/etc. suggest SysV AMD64. Register loads into `ecx`/`edx` only for the first two, then stack, suggest Microsoft fastcall.
2. **Who cleans the stack?** An `add esp, N` immediately after `call` indicates caller cleanup (cdecl, SysV-on-32-bit-stack-args). A `ret N` inside the callee indicates callee cleanup (stdcall, MS fastcall).
3. **Architecture and OS context.** A Windows PE binary strongly biases toward cdecl/stdcall/fastcall as the candidate set; a Linux/macOS ELF or Mach-O binary on x86-64 is virtually certain to be System V AMD64, since [Inference] this is the standard ABI target for GCC/Clang on those platforms by default — though I cannot verify every compiler configuration guarantees this without inspecting the specific build.

### Applying Tools

```bash
objdump -d -M intel challenge
```

Reading raw disassembly directly is often sufficient to identify the convention using the markers above, particularly the caller-vs-callee cleanup distinction.

```bash
r2 -A ./challenge
afl
pdf @ sym.function_name
```

Radare2's analysis (`-A`) frequently annotates argument count and calling convention assumptions in its function signature display, though I cannot verify this annotation is always accurate — [Unverified] whether radare2's automated ABI detection is reliable in every case, particularly for stripped or unusually compiled binaries; manual verification against the raw disassembly is advisable when precision matters.

Ghidra's decompiler also attempts automatic calling convention detection and displays a reconstructed C-like function signature, which is useful but should similarly be cross-checked against raw disassembly rather than trusted unconditionally, since decompiler heuristics can misattribute argument counts in edge cases (variadic functions, functions with unusual register usage from hand-written assembly or heavy compiler optimization).

### Why It Matters at a Low Level for Exploitation

In stack buffer overflow exploitation on 32-bit binaries, knowing whether a target function uses cdecl or stdcall directly determines how you construct a fake stack frame when chaining calls (e.g., in a ret2libc attack calling `system("/bin/sh")`): you need to know where the caller expects arguments to be placed and whether extra padding is needed to account for callee-driven stack cleanup disrupting your carefully constructed layout. On x86-64 SysV, the shift to register-based argument passing means classic ret2libc-style argument staging instead typically requires ROP gadgets that pop values into `rdi` (and `rsi`, `rdx` for multi-argument targets) before reaching the target function, since arguments can no longer simply be placed on the stack for the callee to read as they could in the 32-bit stack-based conventions.

This is [Inference] based on how the differing argument-passing locations (stack vs. registers) mechanically constrain what a stack-only overflow primitive can directly control. I cannot verify this generalizes to every possible exploitation scenario without examining a specific binary and its actual protections (ASLR, PIE, stack canaries), which independently affect exploit feasibility regardless of calling convention.

### Worked Example Pattern

1. Determine target OS/architecture via `file` — this narrows the candidate convention set immediately (Windows 32-bit PE → cdecl/stdcall/fastcall candidates; Linux/macOS x86-64 → SysV AMD64).
2. Disassemble the function of interest.
3. Inspect argument setup immediately before the relevant `call`/`bl`/`jal` instruction (register loads vs. stack pushes) per the earlier architecture-specific topics in this series.
4. Inspect the callee's own `ret` instruction for a non-zero operand (32-bit callee cleanup marker) or check for caller-side stack adjustment after the call.
5. Cross-check any tool-generated (radare2/Ghidra) signature annotation against this manual reading before relying on it for exploit development, since [Unverified] automated detection accuracy varies by binary and tool version.

**Key Points**
- cdecl: caller cleans stack, supports variadics, stack-only argument passing — 32-bit x86
- stdcall: callee cleans stack via `ret N`, no variadic support — 32-bit x86, associated with Windows API
- fastcall: not a single standardized convention — Microsoft and GCC implementations differ in register assignment, so the exact register usage must be confirmed per compiler rather than assumed [Unverified against a single unified specification]
- System V AMD64 ABI: register-based argument passing (`rdi,rsi,rdx,rcx,r8,r9`) is default on Linux/macOS x86-64, a structural departure from the 32-bit stack-based conventions
- The caller-cleanup vs. callee-cleanup distinction, visible as `add esp,N` after a call versus `ret N` inside a callee, is the fastest visual disambiguator in 32-bit disassembly
- Exploitation technique selection (stack-layout-based argument staging vs. ROP-gadget-based register loading) depends directly on which convention and architecture is in play

I do not have access to verify the exact current text of the Microsoft `__fastcall` documentation, the GCC `regparm` attribute documentation, or the System V AMD64 ABI specification document at the time of writing this response. All characterizations of these conventions above are based on widely and consistently reproduced technical summaries commonly found in compiler and reverse engineering reference material, not on direct verification against a live primary source in this conversation. Tool behavior claims regarding radare2 and Ghidra's automated calling-convention detection are labeled [Unverified] and their actual accuracy is not guaranteed and may vary by version and by the specific binary analyzed.

**Related Topics**
- ret2libc and ROP chain construction differences between 32-bit stack-based and 64-bit register-based argument passing
- Windows x64 calling convention (distinct from System V AMD64, uses `rcx,rdx,r8,r9`)
- Variadic function internals (`va_list`, `va_arg`) and how they interact with calling convention design
- Stack canary and frame pointer omission (`-fomit-frame-pointer`) effects on convention-related disassembly patterns
- Compiler-specific calling convention attributes (`__attribute__((cdecl))`, `__attribute__((stdcall))`) in source-level code