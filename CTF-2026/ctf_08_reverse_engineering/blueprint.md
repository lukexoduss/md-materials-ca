# Course Blueprint: CTF 08 — Reverse Engineering

- **Expertise Level:** `novice`
- **Learning Goal:** Given an unseen binary of unknown provenance, reconstruct its behaviour — including its flag-checking logic — well enough to reimplement or bypass the check, using static and dynamic tools together, unaided.
- **Assumed Prerequisites:** CTF 01: jeopardy format, flag format conventions, challenge triage and timeboxing, Linux shell fluency inside a Debian 12 (bookworm) or Kali container: cd, ls, cat, pipes, redirection, exit status via echo $?, Container workflow: docker run / exec, mounting a challenge directory into a throwaway image, Reading (not writing) Python at audit level; reading stack traces and logs, Process, stack and virtual memory as NAMED vocabulary only (never operated; re-derived from traces in ch02-ch04), Algorithmic complexity intuition (brute-force cost, search-space size), Network and HTTP literacy (not used here beyond reading ltrace/strace output that mentions sockets)
- **Detected Pre-Training Gaps:** Bytes, hexadecimal and ASCII as hands-on representations (xxd, printf, Python bytes), Bitwise operations (XOR, AND, OR, shifts, rotates) and XOR as a self-inverse operation, Fixed-width integers: wraparound, signed vs unsigned, little-endian byte order, Reading small C programs: char arrays, NUL-terminated strings, pointers as addresses, argc/argv, Unaided production of short Python solvers over bytes (ord/chr, loops, bytes.fromhex, brute-force inversion), Everything assembly, debugger, disassembler and memory-model related is deliberately NOT pretrained here: it is built from concrete traces in ch02-ch04

## Learner Baseline

Target Expertise Level: novice
General Background: Computer Science student and software engineer (2-5 years hands-on: async HTTP services, relational schema design and SQL, containerisation/deployment). Broad conceptual map — distributed systems, storage-engine internals, network layering — plus reading-level literacy in economics, accounting, political science, and history. Procedural layer is thin: I can follow and audit expert reasoning, but I cannot write code, derive formulas, or carry a formal proof unaided, because school mathematics and science were studied passively rather than from my own initiative. Treat me as a well-read novice rebuilding production ability from worked examples; do not mistake fluency for mastery. For adversarial security specifically: I have no competitive-CTF history, no debugger or disassembler fluency, and no operated memory model — I can name paging and stack frames but have never traced a return address, found an offset, or written shellcode.
Topic-Specific Background: Assumes CTF 01. Assumes NO assembly, no disassembler, no debugger workflow, and no C pointer debugging.
Preferred Notation: No single preference — choose what the content demands: Python for runnable systems examples, shell transcripts for tooling, pseudocode for algorithms, LaTeX ($...$ / $$...$$) for derivations, SQL for data models. For security units prefer exact commands with observed output over prose.
Known Foundations: Systems vocabulary: CAP, consistency models, quorums, leader election, replication, Storage engine internals: B-tree vs LSM, write-ahead logging, query planning, Async failure handling: backpressure, idempotency, retries, queues, Network layering: packets vs streams, DNS resolution, TLS as identity + confidentiality, Algorithmic complexity intuition; divide-and-conquer; recognising dynamic programming, Relational modelling and SQL semantics: joins, indexes, normalisation, migrations, Containerisation and deployment: images, logs, stack-trace triage, HTTP request/response, cookies, headers, status codes; CRUD app authoring, Reading-level literacy in economics, accounting, political science, and history
Do NOT Assume (teach from scratch if needed): Syntax-level code recall — I audit code but cannot write it unaided; make me produce it, never assume it, Manual derivation of formulas, Algebraic manipulation beyond rearranging a single equation, Calculus as an active tool (limits, derivatives, integrals), Probability and statistics formalism (distributions, estimators, hypothesis tests), Formal proof technique and abstraction hierarchies, Tutorial-style step-following that never requires unaided production, The OS process and memory model as an OPERATED model: stack frames, return addresses, calling conventions, syscalls as executable objects. I can name them; I have never traced or manipulated them. Re-derive from a concrete binary trace before relying on any of it., Assembly or instruction-set fluency of any kind, C-level pointer debugging (gdb, core dumps, `valgrind`), Filesystem, disk-image, or memory-image internals, Command-line forensics/RE tool fluency (Volatility, tshark, Ghidra, pwndbg), Offensive-web methodology (I have built apps, never exploited them), Firmware, MCU, UART/JTAG, or ARM/MIPS exposure, Any competitive-CTF mechanics: jeopardy scoring, flag format, triage, timeboxing, Review by re-reading. A prerequisite is 'refreshed' only when I have re-derived it from a concrete artifact and passed an unassisted production check. Passive re-reading of something I can already follow produces recall fluency, not storage strength.
Domain [Reverse Engineering | novice]: known=none specified (No assembly, no disassembler, no debugger workflow. Decompiler output must never precede the trace.)

## Prerequisite Flow

```mermaid
flowchart TD
    ch00_it01["ch00.it01: Bytes, Hex and ASCII by Hand"]
    ch00_it02["ch00.it02: Bitwise Operations and the XOR Involution"]
    ch00_it01 --> ch00_it02
    ch00_it03["ch00.it03: Fixed-Width Integers and Little-Endian Layout"]
    ch00_it01 --> ch00_it03
    ch00_it02 --> ch00_it03
    ch00_it04["ch00.it04: Reading a Small C Program: Strings, Pointers, argv"]
    ch00_it01 --> ch00_it04
    ch00_it03 --> ch00_it04
    ch00_it05["ch00.it05: Writing a Byte-Level Solver in Python, Unaided"]
    ch00_it02 --> ch00_it05
    ch00_it03 --> ch00_it05
    ch00_it04 --> ch00_it05
    ch01_it01["ch01.it01: Build-Your-Own Target: gcc, ELF and Exit Status"]
    ch00_it04 --> ch01_it01
    ch01_it02["ch01.it02: Artifact Identification: file, hashes and the Triage Fork"]
    ch01_it01 --> ch01_it02
    ch01_it03["ch01.it03: strings, ltrace and strace: Black-Box Interrogation"]
    ch01_it02 --> ch01_it03
    ch01_it04["ch01.it04: Sections, Symbols and Where Constants Live"]
    ch01_it02 --> ch01_it04
    ch00_it03 --> ch01_it04
    ch02_it01["ch02.it01: gdb Mechanics: Break, Run, Step, Inspect"]
    ch01_it01 --> ch02_it01
    ch01_it04 --> ch02_it01
    ch02_it02["ch02.it02: Examining Memory: x/ Formats, Endianness and the Load Base"]
    ch02_it01 --> ch02_it02
    ch00_it03 --> ch02_it02
    ch02_it03["ch02.it03: An Instruction Is Bytes: rip, Opcodes and Disassembly as Lookup"]
    ch02_it01 --> ch02_it03
    ch02_it02 --> ch02_it03
    ch03_it01["ch03.it01: Data Movement: mov, movzx, lea and Memory Operands"]
    ch02_it03 --> ch03_it01
    ch03_it02["ch03.it02: Arithmetic, Bitwise Instructions and the Flags They Set"]
    ch03_it01 --> ch03_it02
    ch00_it02 --> ch03_it02
    ch00_it03 --> ch03_it02
    ch03_it03["ch03.it03: Compare, Branch and the Loop Back-Edge"]
    ch03_it02 --> ch03_it03
    ch04_it01["ch04.it01: push, pop, call, ret: Watching the Return Address Move"]
    ch03_it03 --> ch04_it01
    ch02_it02 --> ch04_it01
    ch04_it02["ch04.it02: Frames: Prologue, Epilogue and Locals at Negative Offsets"]
    ch04_it01 --> ch04_it02
    ch04_it03["ch04.it03: System V AMD64 Calling Convention: Who Holds the Arguments"]
    ch04_it02 --> ch04_it03
    ch04_it04["ch04.it04: Tracing a Complete Flag Check from Input to Verdict"]
    ch04_it03 --> ch04_it04
    ch03_it03 --> ch04_it04
    ch05_it01["ch05.it01: Ghidra Orientation: Import, Analyse, Navigate"]
    ch04_it04 --> ch05_it01
    ch05_it02["ch05.it02: Finding main in a Stripped Binary"]
    ch05_it01 --> ch05_it02
    ch04_it03 --> ch05_it02
    ch05_it03["ch05.it03: Backward Slicing from the Failure String"]
    ch05_it02 --> ch05_it03
    ch04_it04 --> ch05_it03
    ch05_it04["ch05.it04: Decompiler as Hypothesis Generator: Where It Lies"]
    ch05_it03 --> ch05_it04
    ch03_it03 --> ch05_it04
    ch06_it01["ch06.it01: Targeted Breakpoints and Watchpoints"]
    ch04_it04 --> ch06_it01
    ch05_it03 --> ch06_it01
    ch06_it02["ch06.it02: Bypass vs Understanding: Patching and Hooking"]
    ch06_it01 --> ch06_it02
    ch03_it03 --> ch06_it02
    ch06_it03["ch06.it03: Scripted Debugging and the Instruction-Count Oracle"]
    ch06_it01 --> ch06_it03
    ch00_it05 --> ch06_it03
    ch06_it04["ch06.it04: Anti-Debugging Encounters: ptrace Self-Checks and Timing"]
    ch06_it02 --> ch06_it04
    ch01_it03 --> ch06_it04
    ch07_it01["ch07.it01: Transform-Then-Compare Checks: Invert the Per-Byte Transform"]
    ch05_it04 --> ch07_it01
    ch00_it05 --> ch07_it01
    ch06_it01 --> ch07_it01
    ch07_it02["ch07.it02: Position-Dependent Transforms, Accumulators and Permutations"]
    ch07_it01 --> ch07_it02
    ch07_it03["ch07.it03: Constraint Solving with z3: Declare, Don't Derive"]
    ch07_it02 --> ch07_it03
    ch00_it02 --> ch07_it03
    ch07_it04["ch07.it04: Reimplement and Differential-Test the Check"]
    ch07_it03 --> ch07_it04
    ch07_it01 --> ch07_it04
    ch08_it01["ch08.it01: Packed Binaries: Recognise, Unpack, Dump"]
    ch06_it01 --> ch08_it01
    ch01_it04 --> ch08_it01
    ch08_it02["ch08.it02: Runtime-Decoded Secrets: Break After the Decode"]
    ch07_it01 --> ch08_it02
    ch06_it01 --> ch08_it02
    ch08_it03["ch08.it03: Bytecode Targets: Python, Java and .NET Under the Same Triage"]
    ch01_it02 --> ch08_it03
    ch07_it01 --> ch08_it03
    ch08_it04["ch08.it04: Control-Flow Obfuscation and a Toy Custom VM"]
    ch08_it02 --> ch08_it04
    ch05_it03 --> ch08_it04
    ch07_it02 --> ch08_it04
    ch09_it01["ch09.it01: The RE Triage Protocol and Timebox Rules"]
    ch08_it04 --> ch09_it01
    ch06_it04 --> ch09_it01
    ch05_it04 --> ch09_it01
    ch09_it02["ch09.it02: Guided Capstone: Full Pipeline on a Retired Binary"]
    ch09_it01 --> ch09_it02
    ch07_it04 --> ch09_it02
    ch09_it03["ch09.it03: Unaided Cold-Start on an Unseen Binary"]
    ch09_it02 --> ch09_it03
    ch09_it04["ch09.it04: Spiral Audit: Re-Derive the Stack and Calling Convention Unaided"]
    ch09_it03 --> ch09_it04
```

## Chapter 0: Pretraining: Bytes, Bits, Integers and a Solver You Can Write *(Pre-Training)*

Build the five production-level primitives (hex, bitwise ops, fixed-width integers, C string reading, Python byte-solvers) that every later flag-check inversion depends on.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch00.it01` | Bytes, Hex and ASCII by Hand | `procedural` | Byte as 8 bits written as two hex digits, ASCII table lookup (printable range, flag chars), xxd / printf / Python bytes as three views of one value | - | Hex is a different 'kind' of data from text rather than a notation for the same bytes; Failed path: reading 0x31 as the number 31 instead of the character '1' (killed by xxd -r round trip) |
| `ch00.it02` | Bitwise Operations and the XOR Involution | `procedural` | AND / OR / XOR truth tables applied bytewise, Shifts and rotates as multiply/divide by 2 plus wrap, XOR is its own inverse (a ^ k ^ k == a) | ch00.it01 | XOR 'encrypts' so it must be hard to reverse; Failed path: treating a rotate as a shift and losing the high bits (killed by a round-trip test on 0x81) |
| `ch00.it03` | Fixed-Width Integers and Little-Endian Layout | `conceptual` | Wraparound at 8/32/64 bits (mod 2^n), Signed two's complement vs unsigned interpretation, Little-endian: least significant byte at the lowest address | ch00.it01, ch00.it02 | Memory shows bytes in the same order a human writes the number; Failed path: expecting integer overflow to raise an error, as in Python (killed by C program output) |
| `ch00.it04` | Reading a Small C Program: Strings, Pointers, argv | `conceptual` | char array with NUL terminator as a string, Pointer as an address (a number) and p[i] as address arithmetic, argc/argv as the program's input channel | ch00.it01, ch00.it03 | A C string knows its own length; Failed path: believing a pointer holds the string rather than its address (killed by printing the pointer value vs *p) |
| `ch00.it05` | Writing a Byte-Level Solver in Python, Unaided | `procedural` | Iterating bytes with ord/chr and bytes.fromhex, Inverting a per-byte transform by writing the inverse function, Brute force over a 1-byte keyspace with a validity predicate | ch00.it02, ch00.it03, ch00.it04 | If I can read the solver I can write it; Failed path: forgetting & 0xFF so Python's unbounded ints never wrap (killed by a mismatch against the C oracle) |

## Chapter 1: First Contact: Identify, Interrogate, Triage

Learn what can be learned about an unknown binary in ten minutes without disassembling anything, and learn where that approach stops working.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch01.it01` | Build-Your-Own Target: gcc, ELF and Exit Status | `procedural` | Compile and link pipeline (source to object to ELF executable), Exit status as the pass/fail channel (echo $?), Input channels: argv, stdin, file | ch00.it04 | A binary is 'the program' rather than one compiled rendering of it; Failed path: assuming silence means failure (killed by echo $? returning 0) |
| `ch01.it02` | Artifact Identification: file, hashes and the Triage Fork | `procedural` | Magic bytes and the file command (ELF vs PE vs script vs bytecode), Stripped vs not stripped, statically vs dynamically linked, Triage fork: which toolchain does this artifact select | ch01.it01 | The file extension tells you the type; Failed path: running an unknown binary on the host machine (rejected: always use a throwaway container; killed by sandbox policy) |
| `ch01.it03` | strings, ltrace and strace: Black-Box Interrogation | `procedural` | strings -n and what it can and cannot see, ltrace as a library-call oracle (strcmp arguments in the clear), strace as the syscall view (read, write, openat, ptrace) | ch01.it02 | strings will always find the flag if it is in the binary; Failed path: believing a decoy string near the prompt is the secret (killed by ltrace showing a different strcmp argument) |
| `ch01.it04` | Sections, Symbols and Where Constants Live | `conceptual` | .text / .rodata / .data / .bss as code, read-only data, initialised data, zeroed data, Symbol table and what stripping removes, readelf -S and objdump -s to locate and dump a constant | ch01.it02, ch00.it03 | Code and data are separate files rather than regions of one ELF; Failed path: assuming a stripped binary has no function boundaries at all (killed by observing the entry point and call targets) |

## Chapter 2: The Debugger as Microscope: Operating the Machine

Run a real program under gdb, one instruction at a time, until registers, addresses and the instruction pointer are things the learner has observed rather than named.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch02.it01` | gdb Mechanics: Break, Run, Step, Inspect | `procedural` | Breakpoints (break main, break *ADDR) and run/continue, stepi vs nexti vs finish, info registers and the register as a named 64-bit box | ch01.it01, ch01.it04 | The debugger executes a 'simulation' of the program; Failed path: using next (source-level) on a stripped binary and seeing no lines (killed by switching to stepi) |
| `ch02.it02` | Examining Memory: x/ Formats, Endianness and the Load Base | `mixed` | x/s, x/8xb, x/4gx as three lenses on the same bytes, Little-endian observed in a live dump, PIE and ASLR: why addresses differ run to run (info proc mappings) | ch02.it01, ch00.it03 | Addresses in a disassembly listing are the addresses at runtime; Failed path: hard-coding an absolute address from one gdb run into a script (killed by a native run under ASLR) |
| `ch02.it03` | An Instruction Is Bytes: rip, Opcodes and Disassembly as Lookup | `conceptual` | rip as the address of the next instruction to execute, Instruction encoding: x/6xb vs x/3i on the same address, Disassembly as a decoding step that can be wrong at misaligned addresses | ch02.it01, ch02.it02 | rip increments by one each step; Failed path: trusting a disassembly that started mid-instruction (killed by re-disassembling from a symbol boundary) |

## Chapter 3: Reading x86-64 as State Transitions

Treat each instruction as a before/after change to registers, flags and memory, and learn to read short loops and branches by annotated trace, not by lookup table.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch03.it01` | Data Movement: mov, movzx, lea and Memory Operands | `procedural` | Intel syntax operand order (destination first); set disassembly-flavor intel, [base + index*scale + disp] as address arithmetic, mov (load/store) vs lea (compute address only) | ch02.it03 | lea reads memory the way mov does; Failed path: reading AT&T-syntax output with Intel operand order (killed by a swapped-source/destination prediction mismatch) |
| `ch03.it02` | Arithmetic, Bitwise Instructions and the Flags They Set | `procedural` | add/sub/xor/and/shl/imul as register state changes, ZF, SF, CF set as side effects (info registers eflags), xor reg, reg zeroing idiom and sub-register names (eax inside rax) | ch03.it01, ch00.it02, ch00.it03 | Flags are stored results of 'questions' rather than side effects of the previous arithmetic instruction; Failed path: assuming mov al leaves the upper bits cleared (killed by the observed rax value) |
| `ch03.it03` | Compare, Branch and the Loop Back-Edge | `procedural` | cmp/test followed by jz/jnz/jl/jg: the flag-to-branch pair, A loop is a backward jump with a counter and an exit condition, Signed vs unsigned jump families (jl vs jb) | ch03.it02 | A jump 'decides' based on the previous line's value rather than the flags register; Failed path: reading jl as unsigned (killed by a negative value that takes the opposite branch) |

## Chapter 4: Stack, Calls and Calling Convention — Derived from a Live Trace

Rebuild the call stack as an operated model by watching rsp, return addresses and argument registers change across a real call, then trace a complete flag check end to end.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch04.it01` | push, pop, call, ret: Watching the Return Address Move | `conceptual` | rsp and the downward-growing stack (observed, not told), call pushes the return address; ret pops it into rip, x/4gx $rsp as the stack view | ch03.it03, ch02.it02 | The CPU knows about 'stack frames' as a structure; Failed path: believing the stack grows toward higher addresses (killed by rsp decreasing after push) |
| `ch04.it02` | Frames: Prologue, Epilogue and Locals at Negative Offsets | `procedural` | push rbp; mov rbp, rsp; sub rsp, N as frame setup, Local variables as [rbp - offset] slots, -O0 vs -O2: frame pointer omission and why offsets then hang off rsp | ch04.it01 | Locals are named things in the binary; Failed path: expecting rbp-based frames in an optimised binary (killed by reading the -O2 trace) |
| `ch04.it03` | System V AMD64 Calling Convention: Who Holds the Arguments | `mixed` | Integer arguments in rdi, rsi, rdx, rcx, r8, r9; return value in rax, Breaking before a call to read its arguments (x/s $rdi, x/s $rsi), Caller-saved vs callee-saved registers as who must preserve what | ch04.it02 | Arguments are always pushed on the stack; Failed path: breaking after the call prologue changed rdi (killed by re-breaking at the call instruction) |
| `ch04.it04` | Tracing a Complete Flag Check from Input to Verdict | `mixed` | Input acquisition in the trace (fgets/scanf/read and where the buffer lands), The verdict branch: finding the instruction that separates success from failure, Annotated trace as the primary artifact; pseudo-code is derived from it | ch04.it03, ch03.it03 | The check lives in main; Failed path: following the first compare seen, which was a length check or an anti-tamper compare (killed by the unchanged exit status) |

## Chapter 5: Static Analysis: The Disassembler and Decompiler as Accelerators

Use Ghidra to compress what a trace already taught, treating decompiler output as a hypothesis to verify against registers, never as the source of truth.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch05.it01` | Ghidra Orientation: Import, Analyse, Navigate | `procedural` | Project, import and auto-analysis in Ghidra (free, Apache-2.0; needs JDK 17+, pin 11.x at build), Listing, Symbol Tree, Defined Strings, Function Graph, Cross-references (xrefs) as the navigation primitive | ch04.it04 | Ghidra output is the binary's source; Failed path: renaming a function based on its decompiled look without checking the trace (killed by a mismatch against the gdb run) |
| `ch05.it02` | Finding main in a Stripped Binary | `procedural` | _start and the first argument to __libc_start_main (rdi = address of main), Recovering function boundaries without symbols, Naming and retyping from observed behaviour | ch05.it01, ch04.it03 | Without symbols there is no way to know where the program begins; Failed path: treating _start as the program logic (killed by observing it only sets up registers and calls libc) |
| `ch05.it03` | Backward Slicing from the Failure String | `procedural` | Basic blocks and the control-flow graph, Xref from a message string to its printing block, then up to the deciding branch, Data-flow back from the compare operands to the input buffer | ch05.it02, ch04.it04 | Reading the whole program top to bottom is the efficient way to find a check; Failed path: slicing from a different error string (killed by it appearing on a second, unrelated path) |
| `ch05.it04` | Decompiler as Hypothesis Generator: Where It Lies | `mixed` | Reading pseudo-C only after the annotated trace exists, Typical decompiler errors: wrong types and sizes, merged or split variables, lost sign information, Compiler idioms: jump tables, inlined string ops, magic-number division, stack canary | ch05.it03, ch03.it03 | Decompiler output is ground truth; Failed path: taking an int-typed variable that is really an unsigned char (killed by a value above 127 in the trace) |

## Chapter 6: Dynamic Analysis Toolkit: Watch, Patch, Script

Combine breakpoints, watchpoints, patches and scripted debugging to extract or bypass a check when reading alone is too slow.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch06.it01` | Targeted Breakpoints and Watchpoints | `procedural` | Conditional breakpoints (break *ADDR if $rax == 0x41), Hardware watchpoints (watch *(char*)ADDR) to find who touches the input buffer, catch syscall read / write to anchor on I/O | ch04.it04, ch05.it03 | Breakpoints must be placed on instructions you already understand; Failed path: watching the pointer variable instead of the buffer it points to (killed by no hit) |
| `ch06.it02` | Bypass vs Understanding: Patching and Hooking | `procedural` | In-debugger patches (set $eflags / set $rip / set {char}ADDR = V), On-disk byte patch: flip jz to jnz and verify with objdump, LD_PRELOAD shim to override strcmp (a shared library you write and compile) | ch06.it01, ch03.it03 | Bypassing the check is equivalent to solving the challenge; Failed path: patching only the display branch while the flag is derived from the correct input (killed by garbage flag output) |
| `ch06.it03` | Scripted Debugging and the Instruction-Count Oracle | `procedural` | gdb -batch -x script and the gdb Python API for automated runs, Side-channel oracle: instructions executed grows with the correct prefix length, Per-position brute force driven by the oracle | ch06.it01, ch00.it05 | Brute force is always infeasible; Failed path: using wall-clock time as the oracle (killed by noise, replaced by instruction counts) |
| `ch06.it04` | Anti-Debugging Encounters: ptrace Self-Checks and Timing | `mixed` | ptrace(PTRACE_TRACEME) failing under a debugger, seen in strace, Bypass by catch syscall ptrace and setting rax, or by LD_PRELOAD, Timing checks (rdtsc, clock) and why they flag single-stepping | ch06.it02, ch01.it03 | A program that behaves differently under a debugger is buggy; Failed path: single-stepping through a timing check, which always fails (killed by running to a breakpoint after the check) |

## Chapter 7: Recovering Check Logic and Reimplementing It

Classify what the check does to the input, invert it by hand or with a solver, and prove understanding by reimplementing it and testing against the original.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch07.it01` | Transform-Then-Compare Checks: Invert the Per-Byte Transform | `procedural` | Per-byte transform kinds: XOR key, add/sub constant, rotate, table lookup, Locating the expected-bytes array and the transform loop, Writing the inverse and verifying against the binary | ch05.it04, ch00.it05, ch06.it01 | The expected array is the flag; Failed path: applying the transform to the expected array instead of inverting it (killed by the original rejecting the output) |
| `ch07.it02` | Position-Dependent Transforms, Accumulators and Permutations | `procedural` | Index-dependent keys (b ^ i, b + i*k), Running accumulators and rolling sums as state across the loop, Permutation or shuffle of positions and how to invert it | ch07.it01 | All checks can be reversed one byte at a time; Failed path: assuming independence across bytes when a rolling sum links them (killed by changing one input byte and seeing later outputs change) |
| `ch07.it03` | Constraint Solving with z3: Declare, Don't Derive | `mixed` | Modelling the check as constraints over BitVec variables, Solver as a tool for checks that are tedious, not impossible, to invert by hand, Limits: hashes and large nonlinear state defeat it; use a sanity check on the model | ch07.it02, ch00.it02 | The solver replaces the need to understand the check; Failed path: modelling with unbounded Int instead of 8-bit BitVec and losing wraparound (killed by the binary rejecting the answer) |
| `ch07.it04` | Reimplement and Differential-Test the Check | `procedural` | Reimplementation as the proof of understanding, Differential testing: compare your function with the binary on many inputs, Edge cases: length, NUL bytes, high-bit characters | ch07.it03, ch07.it01 | If it prints the flag, my model is right; Failed path: validating only on the accepted input (killed by a random-input disagreement) |

## Chapter 8: Hostile and Non-Native Targets: Packers, Runtime Decoding, Bytecode, VMs

Recognise when the artifact hides its logic from static view and apply the same trace-first principle to packed, self-decoding, bytecode and virtualised targets.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch08.it01` | Packed Binaries: Recognise, Unpack, Dump | `procedural` | Signs of packing: few imports, high-entropy section, odd section names (UPX), upx -d for the known packer and manual unpack for the rest, Original entry point (OEP) and dumping memory after the stub has run | ch06.it01, ch01.it04 | Analysing the packed file statically still reveals the logic; Failed path: disassembling the packer stub and mistaking it for the program (killed by tiny code size and decompression loop) |
| `ch08.it02` | Runtime-Decoded Secrets: Break After the Decode | `procedural` | Secrets built or decrypted at runtime (empty xrefs, no strings), Breakpoint after the decode loop and x/s or dump memory, Why static extraction of the encoded blob alone is insufficient | ch07.it01, ch06.it01 | If the flag isn't in strings output it isn't in the binary; Failed path: dumping the buffer before the decode finishes (killed by partially decoded output) |
| `ch08.it03` | Bytecode Targets: Python, Java and .NET Under the Same Triage | `mixed` | Bytecode vs machine code: a VM interprets it, so the trace is of the VM's instructions, Per-runtime tools: python dis, javap and CFR or jadx, ILSpy or monodis (free), Decompilers are far more accurate here, but tracing the logic by hand still applies | ch01.it02, ch07.it01 | Bytecode challenges need a different method; Failed path: trusting a decompiled .pyc whose version differs from the decompiler's (killed by error output and a mismatch with dis) |
| `ch08.it04` | Control-Flow Obfuscation and a Toy Custom VM | `mixed` | Dispatch loop: fetch opcode, jump via table, loop back, Logging the (opcode, operand) trace to recover the program running inside, Reduction: write the VM program as a short Python function | ch08.it02, ch05.it03, ch07.it02 | The VM's logic must be understood from the dispatcher's code alone; Failed path: reading each handler in detail before logging the trace (killed by a 30-minute overrun with no progress) |

## Chapter 9: Capstone: The Unseen Binary Under a Clock

Integrate triage, tracing, static analysis and reimplementation into one unaided workflow, then audit what has decayed by re-deriving it from a fresh artifact.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch09.it01` | The RE Triage Protocol and Timebox Rules | `conceptual` | First-10-minutes decision tree keyed on artifact signals, Per-technique stop-and-re-triage conditions, Choosing between reimplementing, bypassing and abandoning | ch08.it04, ch06.it04, ch05.it04 | The best approach is the most powerful tool applied first; Failed path: spending 2 hours in a decompiler on a binary that ltrace solves in 30 seconds |
| `ch09.it02` | Guided Capstone: Full Pipeline on a Retired Binary | `procedural` | End-to-end workflow: identify, interrogate, trace, slice, invert, reimplement, Keeping a running notebook of hypotheses and the evidence that killed them, Hints withheld in stages (artifact-type hint, then method hint, then answer) | ch09.it01, ch07.it04 | Following hints is the same as solving; Failed path: committing to a hypothesis without a test that could falsify it |
| `ch09.it03` | Unaided Cold-Start on an Unseen Binary | `procedural` | Unassisted end-to-end execution with no hints or tool prompts, Post-mortem: where time went and which technique was chosen wrongly, Evidence-based write-up of the check's behaviour | ch09.it02 | Not finishing means the method failed; Failed path: skipping triage because the file looked familiar |
| `ch09.it04` | Spiral Audit: Re-Derive the Stack and Calling Convention Unaided | `mixed` | Refresh by re-derivation from a new trace, not by re-reading, Unassisted production check on call/ret, frame layout and argument registers, Targeted repair of the weakest earlier unit | ch09.it03 | I can still do this because I can follow my old notes; Failed path: recalling the argument register order and not noticing the wrong frame offset (killed by gdb values) |
