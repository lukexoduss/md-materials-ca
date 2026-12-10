---
deck: Tech::CA-CTF::x86-64-Primitives
tags: [ctf, re, pwn, x86-64, assembly]
status: approved
---

<!-- anki-mod: 1796871506 -->
<!-- anki-hash: 80881c4102 -->
<!-- anki-id: 1796871506618 -->
Q: [T1 Registers & ABI] What is the Linux System V x86-64 integer/pointer argument register order for the first 6 arguments?
A: `RDI`, `RSI`, `RDX`, `RCX`, `R8`, `R9` (arguments 7+ are passed on the stack right-to-left).
Extra: Mnemonic: "**D**iane's **S**ilk **D**ress **C**osts **$89**" (`RDI, RSI, RDX, RCX, R8, R9`). In RE, immediately look at `RDI` right before a `call` to spot the first argument (e.g., format string in `printf` or buffer pointer in `puts`).
---
<!-- anki-mod: 1796871506 -->
<!-- anki-hash: d524e2fecf -->
<!-- anki-id: 1796871506742 -->
Q: [T1 Registers & ABI] Which register holds the integer/pointer return value in x86-64 (both Linux SysV and Windows x64)?
A: `RAX` (and `RDX:RAX` for 128-bit return values).
Extra: Immediately after any `call` instruction in a disassembly, watch how `RAX` (or `EAX`) is tested (`test eax, eax` or `cmp rax, 0`) to see how the program checks for success/failure.
---
<!-- anki-mod: 1796871506 -->
<!-- anki-hash: 127b62c7ce -->
<!-- anki-id: 1796871506870 -->
Q: [T1 Registers & ABI] Map the 64-bit, 32-bit, 16-bit, and 8-bit register aliases for `RAX`.
A: 64-bit: `RAX`; 32-bit: `EAX`; 16-bit: `AX`; high 8-bit of `AX`: `AH`; low 8-bit: `AL`.
Extra: Same pattern applies to `RBX`, `RCX`, `RDX`. For `RSI`/`RDI`/`RBP`/`RSP`, x86-64 added low-byte aliases `SIL`, `DIL`, `BPL`, `SPL` (no high-byte `H` alias).
---
<!-- anki-mod: 1796871507 -->
<!-- anki-hash: b1f2af6583 -->
<!-- anki-id: 1796871507029 -->
Q: [T1 Registers & ABI] How do the 32-bit, 16-bit, and 8-bit aliases work for the numbered x86-64 registers `R8`–`R15`?
A: Append `d` (32-bit doubleword), `w` (16-bit word), or `b` (8-bit byte) — e.g., `R8`, `R8d`, `R8w`, `R8b`.
Extra: Mnemonic: `d` = dword (32), `w` = word (16), `b` = byte (8). Remember that writing to `R8d` zeroes the upper 32 bits of `R8`, just like `EAX` zeroes upper `RAX`.
---
<!-- anki-mod: 1796871507 -->
<!-- anki-hash: 20da1dc0f5 -->
<!-- anki-id: 1796871507164 -->
Q: [T1 Registers & ABI] What are the roles of the three special-purpose registers `RIP`, `RSP`, and `RBP`?
A: `RIP` = Instruction Pointer (next instruction to execute); `RSP` = Stack Pointer (top of stack, lowest address); `RBP` = Base/Frame Pointer (anchor for local variables and saved frame).
Extra: On x86-64, the stack grows **downward** (toward lower memory addresses), so `push` decrements `RSP` by 8 and `pop` increments `RSP` by 8. `RIP` cannot be written directly with `mov`—only via control-flow instructions (`call`, `ret`, `jmp`).
---
<!-- anki-mod: 1796871507 -->
<!-- anki-hash: e155ffd1fb -->
<!-- anki-id: 1796871507285 -->
Q: [T1 Registers & ABI] Which registers are callee-saved (preserved across function calls) in the Linux SysV x86-64 ABI?
A: `RBX`, `RBP`, `R12`, `R13`, `R14`, `R15` (plus `RSP`).
Extra: Mnemonic: "**B**ase, **B**ox, and **12–15**" (`RBP, RBX, R12-R15`). In RE, if a function pushes these in its prologue, it's just obeying the ABI; in binary analysis, values in callee-saved registers survive across `call` instructions.
---
<!-- anki-mod: 1796871507 -->
<!-- anki-hash: 47a0b41077 -->
<!-- anki-id: 1796871507417 -->
Q: [T1 Registers & ABI] Which registers are caller-saved (volatile / scratch) in the Linux SysV x86-64 ABI?
A: `RAX`, `RDI`, `RSI`, `RDX`, `RCX`, `R8`, `R9`, `R10`, `R11`.
Extra: All 6 argument registers + return register (`RAX`) + `R10`/`R11`. A called function is free to overwrite them without restoring them, so never assume `RDI` or `RSI` still holds its old value after a `call`.
---
<!-- anki-mod: 1796871507 -->
<!-- anki-hash: d5c5420cab -->
<!-- anki-id: 1796871507543 -->
Q: [T1 Registers & ABI] How does 32-bit Linux `cdecl` pass function arguments compared to 64-bit Linux SysV?
A: 32-bit `cdecl` passes ALL arguments on the stack (pushed right-to-left, caller cleans stack); 64-bit SysV passes the first 6 integer args in registers (`RDI..R9`).
Extra: Classic RE tell: seeing `push` instructions right before a `call` followed by `add esp, 0x10` immediately identifies 32-bit `cdecl`. In 64-bit, you see `mov rdi, ...; mov rsi, ...; call ...`.
---
<!-- anki-mod: 1796871507 -->
<!-- anki-hash: f5aff50032 -->
<!-- anki-id: 1796871507672 -->
Q: [T1 Registers & ABI] What is the Windows x64 integer argument register order, and what is "shadow space"?
A: `RCX`, `RDX`, `R8`, `R9` (first 4 args), plus 32 bytes (`0x20`) of stack "shadow space" (home space) allocated by the caller before `call`.
Extra: Mnemonic: "**C**ount **D**own **8**, **9**" (`RCX, RDX, R8, R9`). Even if a function takes 0 arguments, the caller reserves 32 bytes on the stack (`sub rsp, 0x20`) so the callee can spill `RCX..R9` there if needed.
---
<!-- anki-mod: 1796871507 -->
<!-- anki-hash: 27e5232771 -->
<!-- anki-id: 1796871507813 -->
Q: [T1 Registers & ABI] Which registers pass floating-point arguments in Linux SysV x86-64, and what is `AL` used for in variadic functions like `printf`?
A: `XMM0`–`XMM7` pass floating-point args; for variadic functions (`printf`), `AL` holds the number of `XMM` vector registers used (usually `0`).
Extra: RE cue: seeing `mov eax, 0` (or `xor eax, eax`) right before `call printf` is NOT setting a return value—it's telling `printf` that 0 floating-point arguments were passed in `XMM` registers.
---
<!-- anki-mod: 1796871507 -->
<!-- anki-hash: 8419b4bd2e -->
<!-- anki-id: 1796871507935 -->
Q: [T1 Registers & ABI] What is RIP-relative addressing (`[rip + 0x1234]`) in x86-64, and why does PIE/PIC rely on it?
A: It accesses data at a fixed offset from the *next* instruction's `RIP`, allowing Position-Independent Code (PIC/PIE) to run at any base address without load-time text relocations.
Extra: Remember `RIP` points to the instruction **after** the current one when the offset is added. Disassemblers (Ghidra/GDB/objdump) calculate the resolved address for you in comments.
---
<!-- anki-mod: 1796871508 -->
<!-- anki-hash: e4055b54d0 -->
<!-- anki-id: 1796871508063 -->
Q: [T1 Registers & ABI] What does a standard x86-64 function prologue look like, and what sits at `[rbp+0x0]` and `[rbp+0x8]`?
A: `push rbp; mov rbp, rsp; sub rsp, N`. `[rbp+0x0]` holds the saved previous `RBP`; `[rbp+0x8]` holds the saved return address (`RIP`).
Extra: Local variables live at negative offsets (`[rbp - 0x10]`, `[rbp - 0x20]`). Note: with `-fomit-frame-pointer` (common in `-O2`), compilers skip `RBP` and index locals directly off `RSP`.
---
<!-- anki-mod: 1796871508 -->
<!-- anki-hash: aabc2b56ad -->
<!-- anki-id: 1796871508191 -->
Q: [T1 Registers & ABI] What is the `RFLAGS` register, and which four status flags matter most in RE?
A: The CPU status register updated by arithmetic/logic instructions. Key flags: `ZF` (Zero), `SF` (Sign), `CF` (Carry/unsigned overflow), `OF` (Overflow/signed overflow).
Extra: Conditional jumps (`je`, `jg`, `ja`, etc.) inspect combinations of these 4 flags: `ZF` checks equality/zero, `CF` governs unsigned comparisons, and `SF`/`OF` govern signed comparisons.
---
<!-- anki-mod: 1796871508 -->
<!-- anki-hash: 717759aa95 -->
<!-- anki-id: 1796871508324 -->
Q: [T1 Registers & ABI] In x86-64, what is the Linux "Red Zone" (128 bytes below `RSP`)?
A: A 128-byte scratch area below `RSP` (`[rsp - 0x80]` to `[rsp - 1]`) that leaf functions may use without adjusting `RSP`.
Extra: Linux SysV guarantees signal handlers won't clobber the Red Zone. Trap: Windows x64 and the Linux kernel have NO Red Zone (`-mno-red-zone`).
---
<!-- anki-mod: 1796871508 -->
<!-- anki-hash: e912beb433 -->
<!-- anki-id: 1796871508465 -->
Q: [T2 Syscalls & Traps] What is the Linux x86-64 `syscall` ABI register mapping for syscall number and arguments 1–6?
A: `RAX` = syscall number; args = `RDI`, `RSI`, `RDX`, `R10`, `R8`, `R9`; return value in `RAX`.
Extra: Almost identical to the SysV function ABI, EXCEPT arg 4 is `R10` instead of `RCX`! Classic CTF bug: putting arg 4 into `RCX` before `syscall` silently passes garbage to the kernel.
---
<!-- anki-mod: 1796871508 -->
<!-- anki-hash: 207cff89ce -->
<!-- anki-id: 1796871508597 -->
Q: [T2 Syscalls & Traps] Why does the Linux x86-64 `syscall` ABI use `R10` instead of `RCX` for the 4th argument?
A: Because the CPU's `syscall` instruction hardware-clobbers `RCX` (saving the return `RIP` into `RCX`) and `R11` (saving `RFLAGS` into `R11`).
Extra: When returning via `sysret`, the kernel restores `RIP` from `RCX` and `RFLAGS` from `R11`. Therefore, `RCX` and `R11` are always destroyed across a `syscall`.
---
<!-- anki-mod: 1796871508 -->
<!-- anki-hash: 20541f7d18 -->
<!-- anki-id: 1796871508711 -->
Q: [T2 Syscalls & Traps] Recall the Linux x86-64 syscall numbers for `read`, `write`, and `open`.
A: `read` = `0`, `write` = `1`, `open` = `2`.
Extra: Mnemonic: mirrors standard file descriptors (`0` = stdin/read, `1` = stdout/write, `2` = open). Bonus: `close` = `3`.
---
<!-- anki-mod: 1796871508 -->
<!-- anki-hash: 9f5f5a55b0 -->
<!-- anki-id: 1796871508848 -->
Q: [T2 Syscalls & Traps] Recall the Linux x86-64 syscall numbers for `mprotect`, `execve`, and `exit`.
A: `mprotect` = `10` (`0x0a`), `execve` = `59` (`0x3b`), `exit` = `60` (`0x3c`).
Extra: Mnemonic: `execve` is `0x3b` (59), and `exit` is right next door at `60` (`0x3c`). `mprotect(addr, len, prot)` changes page permissions (e.g., `PROT_READ|PROT_WRITE|PROT_EXEC` = `7`).
---
<!-- anki-mod: 1796871508 -->
<!-- anki-hash: 071a2a6d82 -->
<!-- anki-id: 1796871508961 -->
Q: [T2 Syscalls & Traps] Contrast the `execve` syscall number and instruction on 32-bit x86 vs 64-bit x86-64 Linux.
A: 32-bit: `int 0x80` with `EAX = 11` (`0x0b`) and args in `EBX, ECX, EDX`; 64-bit: `syscall` with `RAX = 59` (`0x3b`) and args in `RDI, RSI, RDX`.
Extra: Huge CTF trap: mixing up 32-bit (`0x0b`) and 64-bit (`0x3b`) syscall numbers! Also note `int 0x80` on a 64-bit kernel invokes the 32-bit compat syscall table (where `11` is still `execve`, using 32-bit pointers).
---
<!-- anki-mod: 1796871509 -->
<!-- anki-hash: e4f27a161d -->
<!-- anki-id: 1796871509095 -->
Q: [T2 Syscalls & Traps] What is the Linux SysV x86-64 stack alignment requirement before a `call` instruction?
A: `RSP` must be **16-byte aligned** (`RSP % 16 == 0`) immediately *before* `call` (so `RSP % 16 == 8` immediately *after* `call` pushes the 8-byte return address).
Extra: Compilers emit SSE instructions like `movaps` (Move Aligned Packed Single-Precision) inside glibc functions (`system()`, `printf()`, `scanf()`) that trigger a `SIGSEGV` if the stack address isn't 16-byte aligned.
---
<!-- anki-mod: 1796871509 -->
<!-- anki-hash: fb56885fb0 -->
<!-- anki-id: 1796871509212 -->
Q: [T2 Syscalls & Traps] Why does jumping directly into glibc `system()` often crash with `SIGSEGV` on a `movaps` instruction, and how is stack alignment conceptually restored?
A: Misaligned `RSP` (`RSP % 16 != 0` on entry to the callee) causes `movaps` to fault; adjusting the stack by 8 bytes (e.g., via an extra `ret` instruction in the control-flow chain) restores 16-byte alignment.
Extra: Debugging reflex: if GDB stops on `movaps xmmword ptr [rsp + ...], xmm0` inside `do_system`, check `p/x $rsp`—if it ends in `8` instead of `0` (or vice versa at the fault), you have a textbook 16-byte alignment mismatch.
---
<!-- anki-mod: 1796871509 -->
<!-- anki-hash: 0627cd010c -->
<!-- anki-id: 1796871509332 -->
Q: [T2 Syscalls & Traps] What is the x86-64 32-bit zero-extension rule (and its 16-bit/8-bit trap)?
A: Writing to a 32-bit register (e.g., `mov eax, 1`) **automatically zeroes** the upper 32 bits of `RAX`; writing to a 16-bit (`ax`) or 8-bit (`al`/`ah`) register does **NOT** zero the upper bits.
Extra: Why compilers love `xor eax, eax` instead of `xor rax, rax`: it's 1 byte shorter (no REX prefix) and still zeroes all 64 bits of `RAX`! Trap: `mov al, 0` leaves the upper 56 bits of `RAX` dirty.
---
<!-- anki-mod: 1796871509 -->
<!-- anki-hash: 93afb44d45 -->
<!-- anki-id: 1796871509460 -->
Q: [T2 Syscalls & Traps] What does a negative return value in `RAX` (e.g., `-1` to `-4095`, like `0xfffffffffffffffe`) after a Linux `syscall` mean?
A: The syscall failed, and `-RAX` is the Linux `errno` code (e.g., `-2` = `ENOENT`, `-13` = `EACCES`, `-14` = `EFAULT`).
Extra: Unlike C library wrappers (which return `-1` and set `errno`), raw Linux syscalls return `-errno` directly in `RAX`. Spotting `0xfffffffffffffff2` (`-14` = `EFAULT`) means you passed an invalid memory pointer.
---
<!-- anki-mod: 1796871509 -->
<!-- anki-hash: ab1af71cc0 -->
<!-- anki-id: 1796871509585 -->
Q: [T2 Syscalls & Traps] What is the difference between AT&T syntax (GDB default) and Intel syntax (`set disassembly-flavor intel`)?
A: Intel is `op dst, src` with clean brackets (`mov eax, [rbp-4]`); AT&T is `op src, dst` with `%` registers, `$` immediates, and size suffixes (`movl -4(%rbp), %eax`).
Extra: Trap: `sub $0x10, %rsp` (AT&T) means `rsp = rsp - 0x10`, matching `sub rsp, 0x10` (Intel). Always check which flavor your disassembler is using before reading `cmp` or `sub` operand order!
---
<!-- anki-mod: 1796871509 -->
<!-- anki-hash: 1febfaaa94 -->
<!-- anki-id: 1796871509720 -->
Q: [T2 Syscalls & Traps] What is the difference between `MOVZX` and `MOVSX` (or `MOVSXD`)?
A: `MOVZX` zero-extends a smaller unsigned value into a larger register; `MOVSX`/`MOVSXD` sign-extends a smaller signed value (copying the MSB into all upper bits).
Extra: Example: `0x80` (`-128` signed, `128` unsigned) -> `movzx eax, bl` gives `0x00000080`, while `movsx eax, bl` gives `0xFFFFFF80` (`-128`). In RE, `movsx` immediately tells you a variable is a **signed** `char`/`short`/`int`.
---
<!-- anki-mod: 1796871509 -->
<!-- anki-hash: eb64eba31b -->
<!-- anki-id: 1796871509842 -->
Q: [T2 Syscalls & Traps] What is a stack canary (stack cookie) in x86-64 Linux binaries, and how do you spot it in disassembly?
A: A random 8-byte value (always ending in a `0x00` null byte) loaded from `fs:0x28` at function entry and verified against `fs:0x28` before `ret` (calling `__stack_chk_fail` on mismatch).
Extra: RE cue: seeing `mov rax, qword ptr fs:[0x28]` in the prologue and `xor rax, fs:[0x28]; je ...; call __stack_chk_fail` in the epilogue confirms canary protection is active.
---
<!-- anki-mod: 1796871509 -->
<!-- anki-hash: e942ddc4ba -->
<!-- anki-id: 1796871509970 -->
Q: [T2 Syscalls & Traps] What do `NX` (No-Execute), `PIE` (Position-Independent Executable), and `RELRO` (Full vs Partial) protect?
A: `NX` makes stack/heap non-executable; `PIE` randomizes the binary's own code/data base address; Full `RELRO` makes the GOT (Global Offset Table) read-only after startup.
Extra: Always run `checksec` as your very first triage command on any CTF binary to map out which mitigations are enabled.
---
<!-- anki-mod: 1796871510 -->
<!-- anki-hash: 9b2249ff50 -->
<!-- anki-id: 1796871510125 -->
Q: [T2 Syscalls & Traps] Why do `PLT` (Procedure Linkage Table) and `GOT` (Global Offset Table) exist in dynamically linked ELF binaries?
A: `PLT` holds tiny jump stubs for external library calls (e.g., `puts@plt`); `GOT` holds the resolved runtime addresses of those functions in libc (populated lazily by the dynamic linker unless Full RELRO is enabled).
Extra: In RE, `call puts@plt` jumps through the `GOT` entry for `puts`. Under Partial RELRO, the `GOT` is writable; under Full RELRO, all symbols are resolved at startup and the `GOT` is mapped read-only.
---
<!-- anki-mod: 1796871510 -->
<!-- anki-hash: c298120ff5 -->
<!-- anki-id: 1796871510349 -->
Q: [T3 Assembly Semantics] What does `CMP a, b` do (in Intel syntax)?
A: Computes `a - b`, updates `RFLAGS` (`ZF`, `SF`, `CF`, `OF`), and discards the arithmetic result (neither operand is modified).
Extra: Always read the subsequent jump as `a <cond> b` in Intel syntax: `cmp eax, 5; jg target` means "jump if `eax > 5`." (Warning: in AT&T syntax, operands are reversed!).
---
<!-- anki-mod: 1796871510 -->
<!-- anki-hash: 51f79340bc -->
<!-- anki-id: 1796871510502 -->
Q: [T3 Assembly Semantics] What does `TEST a, a` do, and when is `ZF` set to `1`?
A: Computes bitwise `a & a`, updates `ZF`/`SF`/`PF` (clearing `CF`/`OF`), and discards the result. `ZF = 1` if and only if `a == 0`.
Extra: Compilers prefer `test eax, eax; jz ...` over `cmp eax, 0; je ...` because `test` is shorter and faster. Also used with a bitmask (`test al, 1; jnz odd`) to test if specific bits are set.
---
<!-- anki-mod: 1796871510 -->
<!-- anki-hash: 045c99aafd -->
<!-- anki-id: 1796871510657 -->
Q: [T3 Assembly Semantics] Contrast the x86-64 conditional jump mnemonics for **signed** vs **unsigned** comparisons.
A: Signed: `JL` / `JLE` / `JG` / `JGE` (**L**ess / **G**reater); Unsigned: `JB` / `JBE` / `JA` / `JAE` (**B**elow / **A**bove).
Extra: Mnemonic: "**G**reater/**L**ess = si**G**ned; **A**bove/**B**elow = unsigned." In RE, seeing `ja`/`jb` immediately tells you the C variable is `unsigned` (like `size_t`), whereas `jg`/`jl` means `signed` (`int`).
---
<!-- anki-mod: 1796871510 -->
<!-- anki-hash: baf1f24fdd -->
<!-- anki-id: 1796871510880 -->
Q: [T3 Assembly Semantics] What does `LEA reg, [expr]` (Load Effective Address) do, and how does it differ from `MOV reg, [expr]`?
A: `LEA` computes the memory address expression `[expr]` and stores the **address/value itself** in `reg` without dereferencing memory; `MOV` actually reads from memory at `[expr]`.
Extra: Compilers abuse `LEA` for fast 1-instruction arithmetic without touching flags—e.g., `lea eax, [rdi + rdi*4]` computes `eax = rdi * 5`!
---
<!-- anki-mod: 1796871511 -->
<!-- anki-hash: 486c4b6d3b -->
<!-- anki-id: 1796871511026 -->
Q: [T3 Assembly Semantics] What are the exact micro-operations of `CALL target` and `RET`?
A: `CALL target` = `push rip_next; jmp target`. `RET` = `pop rip` (pops the 8-byte address at `[rsp]` into `RIP` and increments `RSP` by 8).
Extra: Because `RET` simply pops whatever 8-byte value sits at `[rsp]` into `RIP`, stack integrity is critical—corrupting the saved return address redirects execution upon `RET`.
---
<!-- anki-mod: 1796871511 -->
<!-- anki-hash: 24d25608b4 -->
<!-- anki-id: 1796871511163 -->
Q: [T3 Assembly Semantics] What two instructions is `LEAVE` equivalent to?
A: `mov rsp, rbp` followed by `pop rbp`.
Extra: Tears down the current stack frame in a single 1-byte instruction (`0xC9`), restoring `RSP` to the saved frame pointer and popping the caller's `RBP`—almost always followed immediately by `RET`.
---
<!-- anki-mod: 1796871511 -->
<!-- anki-hash: e76244ce0a -->
<!-- anki-id: 1796871511295 -->
Q: [T3 Assembly Semantics] Why do compilers emit `XOR eax, eax` instead of `MOV eax, 0`?
A: `xor eax, eax` zeroes all 64 bits of `RAX` in just 2 bytes (`31 c0`) instead of 5 bytes (`b8 00 00 00 00`), avoids null bytes, and breaks CPU register-dependency chains.
Extra: Same idiom applies to any register (`xor rdi, rdi`, `xor esi, esi`). Note that `xor` modifies `RFLAGS` (`ZF=1, CF=0, OF=0`), whereas `mov` does not.
---
<!-- anki-mod: 1796871511 -->
<!-- anki-hash: 5f243f136b -->
<!-- anki-id: 1796871511423 -->
Q: [T3 Assembly Semantics] What is the opcode byte and behavior of `NOP` on x86/x86-64?
A: `0x90` (technically `xchg eax, eax`) — advances `RIP` by 1 byte with no architectural side effects.
Extra: Used by compilers to pad functions/loops for instruction-cache alignment (multi-byte NOPs also exist, e.g., `0f 1f 44 00 00`).
---
<!-- anki-mod: 1796871511 -->
<!-- anki-hash: b444302059 -->
<!-- anki-id: 1796871511660 -->
Q: [T3 Assembly Semantics] What is the opcode byte and purpose of `INT3` (`int 3`) on x86/x86-64?
A: `0xCC` — triggers a software breakpoint exception (`SIGTRAP` on Linux) to pause execution in a debugger.
Extra: Debuggers (GDB, x64dbg) set software breakpoints by temporarily overwriting the target instruction's first byte with `0xCC`. Anti-debugging CTF challenges sometimes scan their own `.text` section for `0xCC` bytes!
---
<!-- anki-mod: 1796871511 -->
<!-- anki-hash: 00a416338f -->
<!-- anki-id: 1796871511855 -->
Q: [T3 Assembly Semantics] What does `CDQ` / `CQO` do right before an `IDIV` instruction?
A: Sign-extends `EAX` into `EDX:EAX` (`CDQ`, 32-bit) or `RAX` into `RDX:RAX` (`CQO`, 64-bit) to prepare the dividend for signed division (`IDIV`).
Extra: `IDIV rcx` divides the 128-bit `RDX:RAX` by `RCX`, placing the **quotient in `RAX`** and the **remainder in `RDX`**. For unsigned `DIV`, compilers zero `RDX` (`xor edx, edx`) instead of `cqo`.
---
<!-- anki-mod: 1796871512 -->
<!-- anki-hash: ce4736576e -->
<!-- anki-id: 1796871512041 -->
Q: [T3 Assembly Semantics] What does `REP MOVSB` (or `REP STOSB`) do in x86-64 assembly?
A: `REP MOVSB` copies `RCX` bytes from `[RSI]` to `[RDI]` (inline `memcpy`); `REP STOSB` fills `RCX` bytes at `[RDI]` with `AL` (inline `memset`).
Extra: Mnemonic: `RSI` = **S**ource Index, `RDI` = **D**estination Index, `RCX` = **C**ount. Direction is controlled by the Direction Flag (`DF=0` via `CLD` increments pointers).
---
<!-- anki-mod: 1796871512 -->
<!-- anki-hash: 77a29c9575 -->
<!-- anki-id: 1796871512231 -->
Q: [T3 Assembly Semantics] What does `CMOVcc dst, src` (e.g., `cmove`, `cmovg`) do, and why do compilers use it?
A: Conditionally moves `src` into `dst` based on `RFLAGS` without branching—eliminating branch-misprediction penalties for simple `if/else` or ternary (`a ? b : c`) assignments.
Extra: RE cue: seeing `cmp eax, 0; mov edx, 1; cmove eax, edx` is a branchless `if (eax == 0) eax = 1;`.
