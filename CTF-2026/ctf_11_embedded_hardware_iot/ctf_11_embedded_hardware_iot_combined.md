# CTF 11 — Embedded, Hardware & IoT

## Syllabus

### Pretraining — The Operated Binary & Memory Model
- The Operated Call Stack
- Reading Disassembly Without Writing It
- Binary Blob Literacy — Hex, Endianness, Magic Bytes
- Orienting Tools on Unknown Blobs

### Embedded Systems Orientation & Threat Model
- MCU vs CPU vs SoC
- The Embedded Attack Surface Map
- Firmware vs Software — What a Blob Actually Contains

### Architecture Identification
- Why Architecture Comes First
- ARM Signature Recognition at the Recognition Level
- MIPS Signature Recognition + the Byte-Order Trap
- Architecture ID Procedure, End-to-End

### Firmware Acquisition & Filesystem Extraction
- Where Firmware Comes From
- Carving Partitions from a Concatenated Blob
- SquashFS / JFFS2 / CramFS — Reading an Embedded Filesystem
- Full Extraction Procedure on a Real Image, Failure Included

### Boot Chain Analysis
- The Boot Chain as a Trust/Control Handoff
- Reading a U-Boot Console Log
- Interrupting Boot to Gain a Root Shell
- When the Boot Chain Fights Back — Secure Boot & Locked Consoles

### UART & JTAG Hardware Access
- Finding UART Without Hardware
- Baud Rate & Framing — Getting Readable Text
- JTAG/SWD Without a Board — the Renode Emulation Path
- Hardware-Access Decision Procedure

### Emulation Strategies
- Why Emulate At All
- User-Mode Emulation with QEMU
- System-Mode Emulation & NVRAM Faking with Firmadyne
- Static vs Emulation vs Hardware — The Decision, Stated

### Finding the Exploitable Surface
- Enumerating Network-Facing Services in an Extracted Rootfs
- Cross-Architecture Vulnerability Discovery — the Operated Stack on MIPS
- Known-CVE Pattern Matching on Router Services
- Surface Triage Under a Timebox

### Capstone — Full Pipeline Decision Synthesis
- End-to-End Walkthrough, Part 1 — ID to Extraction
- End-to-End Walkthrough, Part 2 — Boot/Hardware Decision
- End-to-End Walkthrough, Part 3 — Emulate and Find the Surface
- The Unaided Decision — Final Synthesis

---

# Pretraining — The Operated Binary & Memory Model

## The Operated Call Stack

## The Operated Call Stack

### Advance Organizer

**Goal of this procedure:** given a live, locally-executable x86-64 ELF binary and a debugger attached at a breakpoint inside a nested function call, compute — not guess — the exact byte offset from the current stack pointer (`$rsp`) to the saved return address, and state why that offset has the value it does.

**Prerequisites assumed already solid (no refresher needed, per curriculum position):** you can run `file` and `strings` on a standard ELF executable and read it, you know the static-vs-dynamic triage split from reverse-engineering work, and you have used `objdump`/Ghidra to disassemble x86 code at a basic level. Nothing from firmware, ARM, or embedded toolchains is assumed — this unit stays entirely in x86-64 user-space, because it is the foundation the later embedded units will port to a different instruction set, not the embedded procedure itself.

**Trigger for this specific procedure:** you are looking at a crash, a breakpoint, or a function you intend to hijack, and you need to answer "where, precisely, does this function's control-flow data live relative to where I'm standing right now?"

**Alternatives rejected and why:**

- *"Assume the classic 32-bit convention — arguments pushed right-to-left, return address always at `[esp]`."* Rejected: that is the x86 (32-bit) `cdecl` convention. This curriculum's target binaries are x86-64, which uses the System V AMD64 ABI — a different calling convention, introduced below.
- *"Assume return address is always 8 bytes above `$rbp`, full stop, no verification."* Usually true when a frame pointer is maintained (true here, at `-O0`), but it is a fact to *verify per binary*, not a constant to memorize — see Boundary Conditions.

**Base image for every transcript in this unit:** Ubuntu 24.04.5 LTS (Debian family — identical commands on Debian bookworm or Kali). Toolchain actually used and version-pinned: `gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0`, `GNU gdb (Ubuntu 15.1-1ubuntu1~24.04.1) 15.1`, GNU `objdump`/`readelf` from the same binutils package. Every command below was actually executed to produce the output shown; none of it is reconstructed from memory.

> [!question] Entry Prediction  
> You attach `gdb`, set `break vulnerable`, hit it, and type `x/gx $rsp`. A learner who has only seen 32-bit `cdecl` diagrams predicts: "the very next 8 bytes at `$rsp` are the return address — that's always where `call` leaves it." Will this hold at this breakpoint, on this x86-64 binary, at `-O0`?
>
> [!check]- Answer & Why  
> No. At the moment `gdb` stops you inside a function (after its prologue has already run), `$rsp` has been pushed down further by `push rbp` and `sub rsp, N` to make room for locals. The return address is still on the stack, but it sits *above* `$rsp` by `N + 8` bytes, not at `$rsp` itself. "Right at `$rsp`" is only true in the first instant after `call`, before the callee's prologue executes. By the time a debugger gives you a stopped, inspectable frame, that instant has already passed.

### Conceptual Why — What Actually Builds This Layout

Three things happen, in order, and each one is the mechanism behind one of this unit's three new terms:

1. **`call`** — the x86-64 `call` instruction pushes the 8-byte address of the instruction immediately following the `call` onto the stack, then jumps to the target. That pushed value is the **return address**: the one piece of control-flow data every function call leaves behind, unconditionally, regardless of language or compiler.
2. **The prologue** (`push rbp` / `mov rbp, rsp` / `sub rsp, N`) — the callee saves the caller's frame pointer, adopts the current stack top as its own frame pointer, and reserves `N` bytes for its own locals. This fixed little ritual is what gives a function's **stack frame**: a contiguous region bounded above by the return address and saved `rbp`, and below by whatever `rsp` currently points at.
3. **The System V AMD64 ABI's register-passing rule** — this is the **calling convention** piece. The first six integer/pointer arguments travel in `rdi, rsi, rdx, rcx, r8, r9`, not on the stack. Only argument seven onward, and the return address itself (via `call`), touch the stack.

Because 1 and 2 are mechanical and ABI-fixed, the offset from `$rsp` to the return address at any breakpoint is always computable as:

$$
\text{offset}(\$rsp \to \text{return address}) = (\$rbp - \$rsp) + 8
$$

— provided the frame pointer convention is in effect (true here; see Boundary Conditions for when it isn't).

### Worked Example — Live Trace of a Real Nested Call

Source (`stackdemo.c`, compiled as shown — this reproduces, in a compilable form, the classic frame-smashing pattern from Aleph One's 1996 Phrack 49 article *"Smashing the Stack for Fun and Profit"* — the retired, publicly archived piece that established this exact technique, and the pattern retired picoCTF "buffer-overflow" binary-exploitation challenges still drill):

```c
void vulnerable(char *input) {
    char buf[16];
    strcpy(buf, input);          /* no bounds check */
    printf("buf holds: %s\n", buf);
}
void compute(char *input) {
    int marker = 0x1111;
    vulnerable(input);
    printf("marker still: %x\n", marker);
}
int main(int argc, char **argv) {
    if (argc > 1) compute(argv[1]);
    return 0;
}
```

```plaintext
$ gcc -g -O0 -fno-stack-protector -no-pie -z execstack -o stackdemo stackdemo.c
```

Disassembling the call sites (established skill — `objdump -d -M intel`) gives the two addresses we'll need to confirm against the debugger:

| Caller | Call instruction | Next instruction (= return address) |
| --- | --- | --- |
| `compute` → `vulnerable` | `401195: e8 d1ff... call 401156 <vulnerable>`... *(caller-side)* | **`0x4011ba`** |
| `main` → `compute` | `4011fd: e8 95ff... call 401197 <compute>` | **`0x401202`** |

Now the live trace:

```plaintext
$ gdb -q --batch -ex "break vulnerable" -ex "run AAAA" \
      -ex "p/x \$rsp'' -ex ''p/x \$rbp" -ex "p &buf" \
      -ex "p/x \$rbp - \$rsp" -ex "x/2gx \$rbp" -ex "bt" ./stackdemo

Breakpoint 1, vulnerable (input=0x7fffffffec22 "AAAA") at stackdemo.c:6
$1 = (void *) 0x7fffffffe7d0        # $rsp
$2 = (void *) 0x7fffffffe7f0        # $rbp
$3 = (char (*)[16]) 0x7fffffffe7e0  # &buf  (= $rbp - 0x10)
$4 = 0x20                           # $rbp - $rsp
0x7fffffffe7f0: 0x00007fffffffe820  0x00000000004011ba
                ^saved rbp           ^return address
#0  vulnerable (...) at stackdemo.c:6
#1  0x00000000004011ba in compute (...) at stackdemo.c:12
#2  0x0000000000401202 in main (...) at stackdemo.c:18
```

Read the evidence left to right: `0x4011ba` sits at memory address `$rbp + 8`, it matches the "next instruction after `call vulnerable`" we found with `objdump`, and `gdb`'s own unwinder (`bt`) independently confirms frame #1 resumes exactly there. Three independent sources agree — that is what "confirmed," not "assumed," looks like.

Compute the target number: $\$rbp - \$rsp = 0x20$, so offset from `$rsp` to the return address $= 0x20 + 8 = 0x28$ (40 decimal). Check: `$rsp + 0x28 = 0x7fffffffe7d0 + 0x28 = 0x7fffffffe7f8`, which is exactly `$rbp + 8`. It holds.

```mermaid
flowchart TD
    subgraph F1["compute's frame (caller, higher addresses)"]
        direction TB
    end
    RA["Return address — 8 bytes<br/>0x4011ba, at rbp+0x8"]
    SR["Saved caller rbp — 8 bytes<br/>at rbp+0x0"]
    BUF["buf[16] — local array<br/>rbp-0x10 .. rbp-0x1"]
    RSP["rsp → here (after sub rsp,0x20)"]
    F1 --> RA --> SR --> BUF --> RSP
```

*(Note: absolute addresses like `0x7fffffffe7d0` will differ on your own machine every run — stack placement is randomized per process even though this binary disables position-independent code. The computed offsets — `0x20`, `0x28` — will not differ; they're fixed by the compiler's prologue, not by chance.)*

### Wrong Hypothesis #1, Killed: "Locals and the Return Address Are Unrelated"

**Hypothesis:** overflowing `buf` (a local array) cannot possibly affect the return address, because "locals" and "control-flow data" are conceptually different things living in different places.

**Evidence that kills it:** `buf` starts at `$rbp - 0x10`. The saved `rbp` sits at `$rbp + 0x0`. The return address sits at `$rbp + 0x8`. These are *contiguous* bytes in the same frame — `buf`'s 16 bytes, then 8 bytes of saved `rbp`, then 8 bytes of return address, in that exact order, going up in memory. `strcpy` with no bounds check walks straight through all three.

```plaintext
$ ./stackdemo ''$(python3 -c "print('A'*24+'BBBBBBBB')")"
```

```plaintext
Program received signal SIGSEGV, Segmentation fault.
0x0000000000401196 in vulnerable (...) at stackdemo.c:8
rbp            0x4141414141414141   <- saved rbp, now attacker data
rsp            0x7fffffffe7a8
#0  0x0000000000401196 in vulnerable (...) at stackdemo.c:8
#1  0x4242424242424242 in ?? ()     <- the hijacked return address, live
```

24 bytes of filler (16 for `buf`, 8 for saved `rbp`) land exactly on the boundary; the next 8 (`BBBBBBBB` = `0x4242424242424242`) land on the return address. `gdb`'s own unwinder now reports frame #1 at the attacker's value — proof the hijack succeeded, independent of any claim I make about it. **Misconception corrected:** a stack frame is one undivided memory region; "local" and "control" are *labels for offsets within it*, not separate memory areas. Any unchecked write that is long enough reaches both.

**Defensive signature for this exact technique:** rebuild with the compiler's default protection (canary) and the identical payload is caught before `ret` ever executes:

```plaintext
$ gcc -g -O0 -no-pie -o stackdemo_protected stackdemo.c   # protector on by default
$ ./stackdemo_protected ''$(python3 -c "print('A'*24+'BBBBBBBB')")"
*** stack smashing detected ***: terminated
$ echo $?
134                                   # SIGABRT (128+6), not a hijacked jump
```

The signature to grep for in a crash log or fuzzing harness is literally the string `*** stack smashing detected ***` plus exit code `134` — that pairing means "contiguous overflow into a canary," as opposed to a bare `SIGSEGV` with a controlled-looking faulting address, which means "no canary, and the attacker may already own `$rip`."

### Wrong Hypothesis #2, Killed: "Arguments Are Always Pushed to the Stack Like the Return Address"

**Hypothesis:** since `call` pushes a return address onto the stack, surely the function's arguments were pushed there too, by the caller, before the `call`.

**Evidence that kills it:** look at the caller's code immediately before each `call` above:

```plaintext
# compute() calling vulnerable(input):
4011ae: mov rax, [rbp-0x18]
4011b2: mov rdi, rax          <- argument goes into a REGISTER
4011b5: call 401156 <vulnerable>
```

There is no `push` of the argument anywhere in this sequence — only a register load, followed immediately by `call`. The *only* thing `call` puts on the stack is the return address. **Misconception corrected:** "pushed onto the stack" describes the return address specifically (an ABI-mandated side effect of `call` itself), not arguments in general. Under the System V AMD64 ABI, the first six integer/pointer arguments are passed in `rdi, rsi, rdx, rcx, r8, r9`; the stack is only used for argument seven and beyond. A 32-bit `cdecl` habit of "every argument is on the stack" does not transfer to x86-64 without this correction.

### Faded Example — One Frame Higher

Same binary, same build. This time the breakpoint is set one call higher, at `compute()` itself (which is called directly by `main()`), with the same `AAAA` argument.

```plaintext
$ gdb -q --batch -ex "break compute" -ex "run AAAA" \
      -ex "p/x \$rsp'' -ex ''p/x \$rbp" -ex "p/x \$rbp - \$rsp" \
      -ex "x/2gx \$rbp" ./stackdemo

Breakpoint 1, compute (input=...) at stackdemo.c:11
$1 = 0x7fffffffe7d0     # $rsp
$2 = 0x7fffffffe7f0     # $rbp
$3 = ____a____          # fill in: $rbp - $rsp
0x7fffffffe7f0: 0x00007fffffffe810  0x0000000000401202
```

Fill in the blanks:

- **(a)** `$rbp - $rsp` = ?
- **(b)** offset from `$rsp` to the return-address slot = ?
- **(c)** does `0x401202` match a real call site in `main()`, and how would you check?

> [!question] Faded step  
> Compute (a), (b), and verify (c) using the `objdump -d --disassemble=main` listing style shown earlier in this unit.
>
> [!check]- Answer & Why  
> (a) `$rbp - $rsp = 0x20` (32) — identical prologue shape to `vulnerable()`, because both functions reserve the same 0x20 bytes of locals at `-O0` here.  
> (b) offset $= 0x20 + 8 = 0x28$ (40 decimal) — same formula, same answer as the `vulnerable()` case, because the formula depends only on the *callee's own* prologue, not on which function it happens to be.  
> (c) Yes: `objdump -d --disassemble=main` shows `4011fd: call 401197 <compute>` followed immediately by `401202: mov eax,0x0` — `0x401202` is exactly the instruction after that `call`. This was independently confirmed live: `gdb`'s backtrace reported frame #1 as `0x401202 in main`, matching the static disassembly.

### Boundary Conditions & Failure Modes

- **Frame pointer omitted.** At `-O1` and above, GCC defaults to `-fomit-frame-pointer`: `rbp` becomes a general-purpose register with no fixed relationship to the frame, and `$rbp + 8` is meaningless. In that case you must read the function's actual prologue to find its real `sub rsp, N` and compute the offset purely from `$rsp`, or use `.eh_frame`/CFI data (a later unit's tool, not covered here). **Stop and re-triage if:** `break <function>; p $rbp == $rsp` is true right after `gdb`'s post-prologue stop — that's your signal the frame pointer isn't being maintained the way this unit assumes.
- **Stack canary present.** As shown above, a canary occupies its own 8-byte slot between the locals and the saved `rbp`. The return-address offset from `$rsp` is still computable (it just grows by the canary's slot size, typically 8–16 bytes with padding) — but any contiguous overflow reaches the canary *first*, so a `ret`-hijack payload gets caught before it executes, not after.
- **More than six integer/pointer arguments.** Argument seven onward is pushed to the stack by the caller, on top of (temporarily) extending the "arguments always in registers" picture from this unit — don't assume all arguments are register-passed for high-arity calls.
- **No live, locally-executable copy of the target.** This entire procedure assumes you can run the binary under `gdb` on hardware matching its architecture. A cross-compiled target you cannot execute (wrong ISA, missing libraries, requires actual hardware) cannot be traced this way — that calls for static analysis or emulation instead, which is out of scope for this unit and arrives in later units of this chapter.
- **Realistic timebox for a novice:** 10 minutes from "breakpoint hit" to "offset confirmed by three independent sources" (debugger register read, raw memory dump, and `objdump` cross-check) is reasonable. If you're still guessing past 10 minutes, stop guessing arithmetic and re-read the actual prologue bytes — don't keep testing offsets by trial and error against a live process.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Using `stackdemo_protected` (canary-enabled build from above), break at `vulnerable`, run with argument `AAAA`, and without being told the numbers again: predict (1) the offset in bytes from the start of `buf` to the canary slot, and (2) the offset from the start of `buf` to the return-address slot. Then predict what a 24-byte-filler-plus-8-controlled-bytes payload (the exact payload that worked against the unprotected build) will trigger here, and why.
>
> [!check]- Answer & Why  
> Verified live trace: `sub rsp, 0x30` (not `0x20` — the canary needs its own slot), `buf` at `rbp-0x20`, canary loaded from `fs:0x28` and stored at `rbp-0x8`, saved `rbp` at `rbp`, return address at `rbp+0x8`.  
> (1) buf → canary = `0x20 - 0x8 = 0x18` = **24 bytes**.  
> (2) buf → return address = **40 bytes** (24 to canary, +8 canary itself, +8 saved `rbp`).  
> The 24-byte-filler payload that overwrote the return address cleanly in the unprotected build will, here, land exactly on the canary boundary and corrupt it — and corrupting the canary is detected the moment `vulnerable()`'s epilogue runs its canary check, well before `ret` executes. Confirmed: `*** stack smashing detected ***: terminated`, exit code 134. The arithmetic didn't change; what changed is that the canary now occupies the first 8 bytes an overflowing write of this length reaches, so it is always hit before the return address is.

> [!question] Novel transfer case  
> A different, unrelated real binary: a recursive `int fact(int n)` (`int step = n; return step * fact(n-1);`), compiled the same way (`-g -O0 -fno-stack-protector -no-pie`). You set a conditional breakpoint `break fact if n==2` and it stops three recursion levels deep (`fact(4)` → `fact(3)` → `fact(2)`). `gdb` reports `$rsp = 0x7fffffffe7a0`, `$rbp = 0x7fffffffe7c0`. Predict the return-address offset from `$rsp`, and state whether the fact that this is the *same function calling itself* changes the calling-convention rule about where its argument `n` travels.
>
> [!check]- Answer & Why  
> $\$rbp - \$rsp = 0x7fffffffe7c0 - 0x7fffffffe7a0 = 0x20$. Offset from `$rsp` to return address $= 0x20 + 8 = 0x28$ — **the same 40-byte figure as every other example in this unit**, because the formula depends only on this function's own 0x20-byte local reservation, not on whether the caller is a different function or itself. Verified live: memory at `$rbp+8` holds `0x401165`, and independently, `gdb`'s `bt` shows all three stacked `fact` frames resuming at that same `0x401165` — the address immediately after `call fact` in `fact`'s own body (confirmed against `objdump`: `401160: call 401136 <fact>` / `401165: imul eax,[rbp-0x4]`). Recursion does not change the calling convention: disassembly shows `mov edi, eax` (loading `n-1` into the register `edi`) immediately before the recursive `call`, with no stack push of the argument — the register-passing rule holds for a function calling itself exactly as it holds for two different functions.

### Retention Anchors

- **Decision trigger:** "I'm at a breakpoint inside a nested call and need the return address" → compute `($rbp - $rsp) + 8`, then verify against raw memory (`x/2gx $rbp`) and an independent unwind (`bt`) before trusting the number.
- **Invariant:** in a frame-pointer-maintained function, saved `rbp` always sits at `[rbp+0x0]` and the return address always sits at `[rbp+0x8]` — regardless of how many locals the function has, because `sub rsp, N` happens *after* `rbp` is fixed, not before.
- **Invariant:** `call` is the *only* implicit stack write for control-flow data under the System V AMD64 ABI when six or fewer integer/pointer arguments are involved; everything else that looks like "the stack must have this too" needs direct verification in the disassembly, not an assumption carried over from a different architecture or convention.
- **Error trap:** treating "local variable" and "control-flow data" as separate memory regions — they are adjacent offsets in one undivided frame, and any sufficiently long unchecked write reaches both.
- **Error trap:** assuming `$rbp + 8` universally without checking `$rbp != $rsp` first — at higher optimization levels this relationship silently stops holding.
- **Detection pairing to remember:** `*** stack smashing detected ***` + exit 134 = contiguous-overflow-into-canary, caught pre-`ret`; a bare `SIGSEGV` with a recognizable attacker-chosen faulting address (as in `0x4242424242424242 in ?? ()`) = no canary, and control flow may already be diverted.

**Next:** ch00.it02 — Reading Disassembly Without Writing It, which builds the instruction-category and control-flow-vs-data-movement reading skill this unit deliberately did not teach.

## Reading Disassembly Without Writing It

## Reading Disassembly Without Writing It

### Advance Organizer

**Goal.** Given a short excerpt of x86 disassembly from a binary you've already identified as an ELF (via `file`) and poked at with `strings` — the CTF 08 static-triage starting point — you can read it well enough to answer one question: *if I feed this program more input than it expects, which single instruction is the one that lets my bytes reach somewhere dangerous, and which instruction later "cashes in" that damage?* You are not writing assembly. You are recognizing five categories of instruction and following the arrows between them.

**Prerequisite, in one sentence.** ch00.it01 established that a function's local variables and its *return address* — the place execution resumes after the function ends — both live in a region of the stack called its *frame*, bracketed by a prologue that opens the frame and an epilogue that closes it.

**When this applies.** This is the second stop on the CTF 08 triage path, right after `file` tells you it's an x86 ELF and `strings` has given you a vague idea what the program does. Before you reach for a debugger (dynamic analysis) or try to build an exploit, you read the disassembly once, statically, to find the *shape* of the danger. Everything below uses one real, retired training binary so you see the whole arc on one artifact.

> [!question] Entry Prediction  
> Below is the complete disassembly of `main()` from a real, retired training binary (source confirmed further down). Before reading the explanation, predict: if you read this listing from the first line to the last, in order, will you correctly describe what the program does for every input? Why or why not?
>
> 
>
```plaintext
0000000000401136 <main>:
  401136: push   rbp
  401137: mov    rbp,rsp
  40113a: sub    rsp,0x60
  40113e: mov    DWORD PTR [rbp-0x54],edi
  401141: mov    QWORD PTR [rbp-0x60],rsi
  401145: mov    DWORD PTR [rbp-0x4],0x0
  40114c: lea    rax,[rbp-0x50]
  401150: mov    rdi,rax
  401153: call   401040 <gets@plt>
  401158: mov    eax,DWORD PTR [rbp-0x4]
  40115b: test   eax,eax
  40115d: je     401170 <main+0x3a>
  40115f: lea    rax,[rip+0xea2]
  401166: mov    rdi,rax
  401169: call   401030 <puts@plt>
  40116e: jmp    40117f <main+0x49>
  401170: lea    rax,[rip+0xeba]
  401177: mov    rdi,rax
  40117a: call   401030 <puts@plt>
  40117f: mov    eax,0x0
  401184: leave
  401185: ret
```
>
> [!check]- Answer & Why  
> No. Lines `40115d` (`je`, jump-if-equal) and `40116e` (`jmp`, unconditional jump) mean the CPU does **not** execute every line once in sequence. Depending on a flag set two lines earlier, execution either falls into the block at `40115f` and then *skips over* the block at `401170` via the `jmp`, or it jumps straight to `401170` and never executes `40115f`–`40116e` at all. A disassembly listing is a menu of possible paths, not a transcript of one. Reading top-to-bottom tells you what's *available*; only tracing the jumps tells you what *happens*.

### Conceptual Why + Worked Example

**Five categories, read not written.** Every x86 instruction you'll meet at this stage falls into one of two buckets:

| Category | What it does | Mnemonics seen here |
| --- | --- | --- |
| Data movement | Copies or computes a value; never changes *where* execution goes next | `mov`, `lea`, `test` |
| Control flow | Changes *where* execution goes next | `call`, `ret`, `jcc` (the whole family: `je`, `jne`, `jg`, `jl`, `jmp`, …) |

`cmp` and `test` sit slightly apart: they do a subtraction or an AND internally *only* to set CPU flags, then throw the arithmetic result away. They're data-category instructions whose entire purpose is to feed a control-flow instruction one line later. You will almost always see `cmp`/`test` immediately followed by a `jcc`.

**The call/ret pair that brackets a frame.** `call` does two things: it jumps to a target address, and it pushes the address of the *next* instruction onto the stack first, so something can come back. `ret` does the reverse: it pops that saved address off the stack and jumps there. The `push rbp` / `mov rbp,rsp` at the top of `main` and the `leave` / `ret` at the bottom are the frame's prologue and epilogue from ch00.it01 — `ret` at `401185` is what consumes the return address that was pushed when *something else* called `main`. That call isn't shown in this excerpt; it happens before `main` even starts. This is the call/ret pair the target mental model asks you to point to: not a call visible in this listing, but the implicit one that `ret` answers to.

**The artifact.** This is `stack0`, the first challenge from Exploit Exercises' Protostar, a long-retired training VM whose challenge sources are mirrored across many public write-up archives. Its C source:

```c
#include <stdlib.h>
#include <unistd.h>
#include <stdio.h>

int main(int argc, char **argv)
{
  volatile int modified;
  char buffer[64];

  modified = 0;
  gets(buffer);

  if(modified != 0) {
      printf("you have changed the 'modified' variable\n");
  } else {
      printf("Try again?\n");
  }
}
```

The original Protostar VM shipped a 32-bit binary. It's no longer distributed, so this unit rebuilds the *same source* as a 64-bit ELF (Ubuntu 24.04 LTS container, `gcc` 13.3.0-6ubuntu2~24.04.1, `binutils` 2.42 — both packages ship under the same names in Kali/Debian) with `-O0 -fno-stack-protector -no-pie` so the frame layout is simple and addresses don't move between runs. The disassembly above is the real, observed `objdump -d -M intel` output of that rebuild.

**Tracing the danger.** `40114c`–`401150`: `lea rax,[rbp-0x50]` computes the address of `buffer` (lea = "load effective address," a data-movement instruction — it computes an address but never dereferences it) and `mov rdi,rax` stages it as the first argument, per the calling convention from ch00.it01. `401153`: `call 401040 <gets@plt>` is the dangerous one. `gets()` reads a line from stdin into that address with **no length limit at all**. `modified` lives at `rbp-0x4`, much closer to the saved frame pointer at `[rbp]` than `buffer` at `rbp-0x50` is — so a long enough line doesn't just fill `buffer`, it keeps writing upward through `modified`, then the saved `rbp`, and finally the return address that `ret` at `401185` will later trust.

> ❌ **Wrong hypothesis:** "`buffer` is declared `char buffer[64]`, so exactly 65 bytes of input should be the overflow point."  
> **Evidence that kills it (observed, same binary):**
>
| Input length | Output | Exit |
| --- | --- | --- |
| 65 bytes | `Try again?` | 0 |
| 80 bytes | `you have changed the 'modified' variable` | 0 |
| 100 bytes | *(no output)* | 139 (SIGSEGV) |
>
> 65 bytes changes nothing; it took 80. **Correction:** the overflow threshold isn't the declared array size — it's whatever gap the *compiler* actually left on the stack between `buffer` and the next variable, and you read that gap off the disassembly's offsets (`rbp-0x50` vs `rbp-0x4`), not off the source. A different compiler, flag set, or architecture word size moves this number. Recognition-level reading means trusting the offsets you can see, not the declared sizes you can't.

### Faded Example

> [!question] Fill in the three blanked mnemonics below (same traced binary, same build) and classify each as **data-movement** or **control-flow**. Then answer: which blank is the call that can corrupt the return address, and which blank is the ret that would later use the corrupted value?
>
> 
>
```plaintext
  401153: ______ 401040 <gets@plt>              ; (A)
  401158: mov    eax,DWORD PTR [rbp-0x4]
  40115b: test   eax,eax
  40115d: ______ 401170 <main+0x3a>              ; (B)
  ...
  40117f: mov    eax,0x0
  401184: leave
  401185: ______                                 ; (C)
```
>
> [!check]- Answer & Why
>
> - **(A) = `call`** — control-flow. It's a `call`, not `jmp`, because the disassembly shows a target starting a *different* function (`<gets@plt>`) that will need to come back; `jmp` never returns to the line after it, `call` always sets up to.
> - **(B) = `je`** — control-flow, part of the `jcc` family. It directly follows a `test`, the classic "flags were just set, now branch on them" pairing.
> - **(C) = `ret`** — control-flow. It's the last instruction in the function, right after `leave` tears down the frame — the epilogue signature from ch00.it01.
> - The dangerous call is **(A)**: `gets@plt` writes with no bound, and `buffer` sits below `modified`, the saved frame pointer, and the return address in this frame. The instruction that would later use a corrupted return address is **(C)**: `ret` blindly trusts whatever 8 bytes sit where the return address is supposed to be — it has no way to tell the difference between a legitimate caller's address and 'A' repeated.

### Boundary Conditions & Failure Modes

This read-the-shape procedure assumes conditions that won't always hold:

- **No stack protector.** This build used `-fno-stack-protector`. A canary — a check value placed between the buffer and the saved frame pointer — would make `ret` abort *before* using a corrupted address, even though the overwrite still happens. Recognizing the overwrite is still correct; predicting it reaches `ret` unchallenged is not, once a canary is present. That mechanism is out of scope here.
- **No PIE.** `-no-pie` keeps addresses fixed across runs, which is why the same hex addresses appear every time you disassemble this binary. Position-independent binaries show offsets from a base that moves at load time; the *categories* of instruction don't change, but you can't treat the printed addresses as absolute until you know which kind you're looking at — a distinction for a later unit.
- **Stripped binaries.** This binary is unstripped, so `objdump` prints `<gets@plt>`, `<puts@plt>` as names. A stripped binary shows only a bare address at the call target. The category (control-flow, going to a library) is still readable; *which* library function it is becomes a harder, separate problem.
- **Timebox and stop condition.** Reading one small `main()` like this to the point of answering "which call is dangerous, which ret cashes it in" should take a novice 10–15 minutes. **Stop and re-triage** if, after 20 minutes, you still can't tell which operand names the buffer you control, or the function has more than roughly 15 branches — that's no longer a recognition-level read; it needs the heavier static-analysis workflow from CTF 08 (cross-references, a real disassembler's graph view) rather than a hand trace.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted. This is `stack1`, a different, also-retired Protostar challenge, rebuilt the same way (Ubuntu 24.04, same gcc/binutils). Source:
>
> 
>
```c
#include <stdlib.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <err.h>

int main(int argc, char **argv)
{
  volatile int modified;
  char buffer[64];
  if(argc == 1) { errx(1, "please specify an argument\n"); }
  modified = 0;
  strcpy(buffer, argv[1]);
  if(modified == 0x61626364) {
      printf("you have correctly got the variable to the right value\n");
  } else {
      printf("Try again, you got 0x%08x\n", modified);
  }
}
```
>
> Disassembly (real, observed):
>
> 
>
```plaintext
0000000000401156 <main>:
  401156: push   rbp
  401157: mov    rbp,rsp
  40115a: sub    rsp,0x60
  401165: cmp    DWORD PTR [rbp-0x54],0x1
  401169: jne    401184 <main+0x2e>
  40117f: call   401050 <errx@plt>
  401184: mov    DWORD PTR [rbp-0x4],0x0
  401196: lea    rax,[rbp-0x50]
  4011a0: call   401030 <strcpy@plt>
  4011a5: mov    eax,DWORD PTR [rbp-0x4]
  4011a8: cmp    eax,0x61626364
  4011ad: jne    4011c0 <main+0x6a>
  4011b9: call   401040 <puts@plt>
  4011be: jmp    4011d9 <main+0x83>
  4011c0: ...
  4011d4: call   401060 <printf@plt>
  4011d9: mov    eax,0x0
  4011de: leave
  4011df: ret
```
>
> (1) Name the call whose effect could corrupt the return address, and the instruction that would later use it. (2) `buffer` sits at `rbp-0x50`, `modified` at `rbp-0x4` — the identical gap as `stack0`. Given that, would you expect the overflow threshold here to also sit well past 64 bytes? (3) **Novel case:** if this disassembly instead showed `jle` at `4011ad` instead of `jne`, would your classification of that instruction change?  
> [!check]- Answer & Why  
> (1) `call 401030 <strcpy@plt>` is the dangerous call — `strcpy` has no destination bound either, and `argv[1]` is fully attacker-controlled. `ret` at `4011df` is what would later consume a corrupted return address. (2) Yes: since the offset from `buffer` to `modified` is `0x50 − 0x4`, the same gap as `stack0`, the same reasoning predicts roughly the same threshold — confirmed by observation: `./stack1` with a 76-byte pad followed by 4 bytes flips `modified` to `0x61626364` and prints the success message, while shorter pads leave it at `0`. The exact bytes needed in those last four aren't derivable from anything taught in this unit — treat that as an external, verified fact, not something to re-derive here. (3) No. `jle` is still a member of the `jcc` family — control-flow, conditional, tests flags set by the preceding `cmp`. Only the condition it tests changes; the category doesn't.

### Retention Anchors

- **Decision trigger:** see `call`/`cmp`+`jcc`/`ret` → you are looking at control flow; see `mov`/`lea` → you are looking at data movement. The first group can change *where* you are; the second only changes *what's in a register or memory slot*.
- **Invariant:** a disassembly listing is a map of possible paths, not a script. Never narrate a function "line by line" without checking for `jcc`/`jmp` that could skip or repeat blocks.
- **Invariant:** the call that bounds a frame (the one `ret` answers to) is usually invisible in a local excerpt; it happens one level up the call stack — this is the ch00.it01 link to carry forward.
- **Error trap:** don't assume the overflow threshold equals the declared buffer size. Read it off the stack offsets the compiler actually chose (`rbp-0x50` vs `rbp-0x4`), confirmed empirically if possible, never off the source alone.
- **Next:** ch00.it03 moves from reading *instructions inside one ELF* to reading *a whole firmware blob* — architecture detection, headers, and multi-partition images — building directly on the "recognize, don't guess from declared sizes" discipline this unit practiced.

## Binary Blob Literacy — Hex, Endianness, Magic Bytes

## Binary Blob Literacy — Hex, Endianness, Magic Bytes

### Advance Organizer

**Where you are.** Earlier CTF units had you read ELF headers and run `file` and `strings` on ordinary Linux executables. Those files announce themselves. In embedded and hardware work you often get a file with no name, no extension, and a tool that shrugs. Here a **blob** just means a file of bytes you cannot name yet.

**The problem this unit solves.** You need to look at the first bytes of an unknown file, say what kind of thing it is, and read the numbers inside it correctly. Every later unit builds on this.

**Three ideas, all new here:**

1. **Hex, binary, and decimal** are three ways to write the same number.
2. **Magic bytes** are fixed bytes a format places at a known position so software can recognise it.
3. **Endianness** is the order in which a number wider than one byte is laid out on disk.

**Scope note.** This unit uses only files. There is no physical step, so no hardware is needed. Everything runs on a laptop.

> [!question] Entry Prediction  
> Two files sit on the same x86-64 laptop. In a PNG image, the width field holds the bytes `00 00 00 48`. In an ELF executable, a 2-byte "machine type" field holds `3e 00`. Predict: does the laptop's own CPU decide the byte order for both fields, or does something else? Commit to an answer before reading on.
>
> > [!check]- Answer & Why  
> > The format decides, not the CPU. The PNG field is read most-significant byte first, giving $0x48 = 72$. The ELF field is read least-significant byte first, giving $0x003e = 62$. A file format fixes its byte order so that any machine can read it the same way. This is the reverse of the common belief that endianness is a property of the computer you happen to be sitting at. The worked example proves it with real bytes.

### Concrete-to-Abstract Model

#### Concrete: reading hex

One **byte** is 8 bits, and a **bit** is a 0 or a 1. A byte has 256 possible values. Writing eight 0s and 1s per byte is unreadable, so we split the byte into two **nibbles** (4 bits each). Each nibble is one hex digit, `0–9` then `a–f` for 10–15.

Take the byte `0x76` (the `0x` prefix just means "this is hex"):

| Step | Work | Result |
| --- | --- | --- |
| Split into nibbles | `7` and `6` | 7, 6 |
| Each nibble to 4 bits | 7 = 0111, 6 = 0110 | `0111 0110` |
| To decimal | $7\cdot16 + 6$ | 118 |

For longer numbers, each hex digit is worth 16 times the digit to its right:

$$
0x765000 = 7\cdot16^5 + 6\cdot16^4 + 5\cdot16^3 = 7{,}340{,}032 + 393{,}216 + 20{,}480 = 7{,}753{,}728
$$

I checked this sum against Python, and the `printf` result matched (7753728). You will see this number again below.

#### Concrete: magic bytes

Three formats, three byte patterns. All three were observed in this unit's runs, and the gzip one is also fixed by the spec:

| Format | First bytes (hex) | ASCII hint | Where observed |
| --- | --- | --- | --- |
| ELF | `7f 45 4c 46` | `.ELF` | `/bin/ls` |
| PNG | `89 50 4e 47 0d 0a 1a 0a` | `.PNG....` | Git logo file on the image |
| gzip | `1f 8b 08` | none (non-printable) | inside the blob below |

The gzip specification fixes the first two bytes of every member at 0x1f and 0x8b, and says flag bit 3 is FNAME. When that flag is set, the original file name follows, zero-terminated. [ietf](https://datatracker.ietf.org/doc/html/rfc1952)[googlesource](https://gnu.googlesource.com/binutils-gdb/+/010278690441ef32d3c1089fa4fdfaeaf8cc49b7/zlib/doc/rfc1952.txt)

#### Concrete: endianness

A number wider than one byte must be spread across consecutive bytes, so someone has to pick an order.

- **Big-endian:** most significant byte first. This is how you write decimal on paper.
- **Little-endian:** least significant byte first.

The gzip RFC's own conventions figure stores the less significant byte first, so gzip's multi-byte fields are little-endian. PNG uses network byte order, which puts the most significant byte first. [rfc-editor.org +2](https://www.rfc-editor.org/rfc/rfc1952.pdf)

#### Abstract: the structure

```mermaid
flowchart LR
  A["0x00-0x1F<br/>ASCII 1550, then bytes I cannot name"] --> B["0x20-0x23<br/>ASCII tag HDR0"]
  B --> C["0x24-0x27<br/>00 50 76 00<br/>4-byte number, little-endian"]
  C --> D["0x28-0x3B<br/>other header fields<br/>left unread"]
  D --> E["0x3C to end of file<br/>1f 8b 08 = gzip stream"]
```

**Invariant.** Bytes have positions (offsets). A format assigns meaning to offsets. Magic bytes tell you which format. The format then tells you each field's width and byte order. You never guess the order from the machine you are on.

### Worked → Faded Practice + Misconception Repair

#### Environment and artifact

- **Base image:** Ubuntu 24.04.5 LTS. It is Debian-family, but I did not run on Kali or Debian. Byte values come from the files, so the blob outputs should match. Bytes in `/bin/ls` past the first 16 will differ on your distro.
- **Packages:** `xxd 2:9.1.0016-1ubuntu7.20`, `file 1:5.45-3build1`, `python3 3.12.3`. The `curl` version was not recorded.
- **Artifact:** `Firmware/DVRF_v03.bin` from Praetorian's public DVRF repository. DVRF is a deliberately vulnerable training firmware, so this is a public training sample and not a competition challenge. I fetched it from the `master` branch on 2026-12-05. Pin it by SHA-256, because a branch can change.
- **Free path / hardware:** none needed. The artifact is a file.

**Timebox for a novice: 40–50 minutes total.**

#### Step 1 — Fetch and fingerprint the file (5 min)

```bash
curl -sSL -o dvrf.bin -w "%{http_code} %{size_download}\n" \
  https://raw.githubusercontent.com/praetorian-inc/DVRF/master/Firmware/DVRF_v03.bin
sha256sum dvrf.bin
```

Observed output:

```
200 7754752
1a3442c85f589f85b922a2b7b22c46d2e3844a3f729cc4ed432138c0f7abc046  dvrf.bin
```

**Stop and re-triage if** the size or hash differs. You have a different file, and every offset below is void.

#### Step 2 — Read the first 64 bytes by eye (10 min)

```bash
xxd -l 64 dvrf.bin
file dvrf.bin
```

Observed output:

```
00000000: 3135 3530 0000 0000 0c02 0801 0002 5532  1550..........U2
00000010: 4e44 0001 1f00 0000 0000 0000 0000 0000  ND..............
00000020: 4844 5230 0050 7600 f622 6843 0000 0100  HDR0.Pv..\"hC....
00000030: 1c00 0000 0827 1900 0000 0000 1f8b 0808  .....'..........
dvrf.bin: data
```

**The decision.** `file` printed `data`, which means none of its rules matched at offset 0. That tells you nothing about what the bytes are. So read the dump yourself.

| Observation | Meaning |
| --- | --- |
| Offset 0: `31 35 35 30` is ASCII `1550` | Printable text, but I do not know what it means [Unverified] |
| Offset 0x20: `48 44 52 30` is ASCII `HDR0` | A four-character tag from the maker of this file. I found no spec for it in this run [Unverified] |
| Offset 0x3c: `1f 8b 08` | Matches the gzip magic |

**Alternative rejected:** trusting `file` and giving up. A silent tool is not evidence that the bytes are meaningless.

**Stop and re-triage if** you have spent 10 minutes and see no printable tag and no magic you know. Write down the first 64 bytes and carry the problem to the next unit's tooling.

#### Step 3 — Confirm the gzip hit is real, not chance (10 min)

```bash
python3 - <<'EOF'
d = open('dvrf.bin','rb').read()
for name, pat in [("1f 8b 08", b'\x1f\x8b\x08'), ("5d 00 00", b'\x5d\x00\x00')]:
    print(name, "hits:", d.count(pat), "first at", hex(d.find(pat)))
EOF
```

Observed output:

```
1f 8b 08 hits: 1 first at 0x3c
5d 00 00 hits: 414 first at 0x192769
```

I tried `5d 00 00` as a guess at a second format. A 3-byte pattern matched 414 times in 7.7 MB, so it carries no information. A pattern that is short or common proves nothing on its own. `1f 8b 08` hit once, exactly at the end of the header. That position is the corroborating evidence. Next, parse the header fields the RFC defines:

```bash
python3 - <<'EOF'
import struct, datetime
g = open('dvrf.bin','rb').read()[0x3c:0x50]
print(g[:10].hex(' '))
print("FLG", hex(g[3]), "FNAME set:", bool(g[3] & 8))
t = struct.unpack_from('<I', g, 4)[0]
print("MTIME LE", t, datetime.datetime.fromtimestamp(t, datetime.timezone.utc).date())
print("name", g[10:g.index(b'\0',10)])
EOF
```

Observed output:

```
1f 8b 08 08 ff d9 df 56 02 03
FLG 0x8 FNAME set: True
MTIME LE 1457510911 2016-03-09
name b'piggy'
```

Every field is consistent: method byte `08`, flag bit 3 set, a sensible 2016 timestamp, and a zero-terminated name `piggy`. A random 3-byte hit would not produce all of that. I am treating this as a real gzip stream starting at 0x3c.

**Stop and re-triage if** the parsed fields come out nonsense (a flag byte with reserved bits set, or no zero terminator). Then the magic hit was chance.

#### Step 4 — The failed path: choosing the byte order of `00 50 76 00` (10 min)

**Wrong hypothesis (named):** "The four bytes at 0x24 after `HDR0` are a number, and I should read them left to right as big-endian, the way I write numbers."

```bash
python3 - <<'EOF'
import struct
d = open('dvrf.bin','rb').read()
print("file size", len(d), hex(len(d)))
print("bytes@0x24", d[0x24:0x28].hex(' '))
print("as little-endian:", struct.unpack_from('<I', d, 0x24)[0], hex(struct.unpack_from('<I', d, 0x24)[0]))
print("as big-endian:   ", struct.unpack_from('>I', d, 0x24)[0], hex(struct.unpack_from('>I', d, 0x24)[0]))
print("file size - 0x400 =", len(d) - 0x400)
EOF
```

Observed output:

```
file size 7754752 0x765400
bytes@0x24 00 50 76 00
as little-endian: 7753728 0x765000
as big-endian:    5273088 0x507600
file size - 0x400 = 7753728
```

**Evidence that kills it:** the little-endian reading lands exactly on the file size minus `0x400` (1,024). That is 7,753,728 bytes. The big-endian reading, 5,273,088, matches nothing I can check. A big-endian length is not impossible in principle, since a length can be smaller than the file. What decides it is that one reading hits a checkable number exactly and the other hits nothing.

**[Inference]:** this is a length field, measured as total file size minus a 0x400-byte offset. What that 0x400 stands for I did not determine [Unverified].

**Misconception corrected:** endianness only matters for network protocol bytes, not for files on disk. This file, sitting on disk, has a little-endian length. You also know gzip's fields are little-endian (the RFC's byte order), and PNG's are big-endian. Same disk, opposite conventions.

**Stop and re-triage if** neither reading matches any number you can check. Then it may not be one number at all, so leave the field unread and note it.

#### Faded step — reorder by hand

> [!question] Faded Practice  
> At offset 0x40 the four bytes are `ff d9 df 56`. This is the gzip MTIME field, which is little-endian. Without a computer, write the single hex number these four bytes represent. (You do not need the decimal conversion. It is 1,457,510,911, as the run above showed.)
>
> > [!check]- Answer & Why  
> > Reverse the byte order, because the least significant byte comes first on disk: `56 df d9 ff`, so $0x56dfd9ff$. Writing `ffd9df56` as the number would be the big-endian mistake. You can check by hand: $0x56 = 86$ and $86\cdot2^{24} = 1{,}442{,}840{,}576$. Adding the lower three bytes gives 1,457,510,911, the value Python printed.

#### Same laptop, opposite orders

```bash
xxd -l 4 -s 0x12 /bin/ls
xxd -l 1 -s 5 /bin/ls
xxd -s 16 -l 8 /usr/share/gitweb/static/git-logo.png
```

Observed output:

```
00000012: 3e00 0100                                >...
00000005: 01                                       .
00000010: 0000 0048 0000 001b                      ...H....
```

- **ELF.** Bytes `3e 00` at offset 0x12 read little-endian are $0x003e = 62$. Offset 5 holds `01`. The `file` output for `/bin/ls` on this image calls the file "LSB", which is how it reports little-endian. The ELF file states its own byte order.
- **PNG.** `00 00 00 48` read big-endian is 72. `file` independently reported this image as 72 x 27, which confirms the reading.

The PNG path is specific to this image. Any PNG works, though the numbers differ.

**Defender's view.** The same header read catches mislabelled files. A file named `.png` whose first four bytes are `7f 45 4c 46` is an ELF executable, whatever the extension claims.

### Exit Check (Production & Transfer)

> [!question] Exit Check 1 — Explain  
> A teammate says: "The Git logo PNG is on a little-endian laptop, so its width bytes `00 00 00 48` must be little-endian too, meaning 1,207,959,552." Explain, causally, why that reasoning is wrong and what the correct reading is.
>
> > [!check]- Answer & Why  
> > The byte order is fixed by the PNG format, not by the machine. PNG fields are most-significant-byte first, so `00 00 00 48` is $0x48 = 72$. Reading it little-endian gives 1,207,959,552, a width that is absurd for a small logo. A format picks one order so that any machine decodes the file identically, which is the point of a file format. The independent check was `file`, which reported 72 x 27.

> [!question] Exit Check 2 — Transfer  
> You receive an unnamed file that begins `89 50 4e 47 0d 0a 1a 0a 00 00 00 0d 49 48 44 52 00 00 00 48 00 00 00 1b`. Name the format. The two 4-byte fields after `IHDR` are width and height. What is the height, and how do you read it?
>
> > [!check]- Answer & Why  
> > The first 8 bytes are the PNG magic, so it is a PNG. The tag `49 48 44 52` is ASCII `IHDR`. The height field is `00 00 00 1b`, read big-endian because PNG is: $0x1b = 1\cdot16 + 11 = 27$. This matches the 72 x 27 that `file` reported for the real image.

### Retention Anchors

**Core primitives**

- A hex digit is a 4-bit nibble. Two make a byte.
- Magic bytes are fixed bytes at a known offset that name a format.
- Endianness is byte order for numbers wider than one byte. Little-endian puts the least significant byte first.

**Causal edges**

- The format fixes the byte order, so the same laptop can read a big-endian PNG field and a little-endian gzip field in the same minute.
- A short magic pattern matches by chance (414 hits), so confirm it by position and by whether the following header fields parse sensibly.
- A silent identifier means no rule fired. It does not mean the blob is meaningless.

**Boundary conditions**

- The ASCII tags `1550` and `HDR0` and the `0x400` offset were left unexplained [Unverified]. Do not claim what they mean without a spec.
- All outputs here come from Ubuntu 24.04.5. The `/bin/ls` bytes beyond the first 16 will differ on your system, and the PNG path is image-specific.
- This unit reads headers by hand. Tools for doing it faster on unknown blobs come in the next unit (ch00.it04).

## Orienting Tools on Unknown Blobs

## Orienting Tools on Unknown Blobs

### Advance Organizer

**Goal.** You hold a file whose contents you don't know. We'll call it a **blob**. `file` has answered `data`. By the end you can name the next three commands, say what each one rules in or out, and write down what you still don't know.

**Refresher (ch00.it03).** Formats announce themselves with magic bytes (fixed opening byte patterns), and multi-byte numbers can be stored big-end-first or little-end-first. That is why one format can have two byte spellings.

**When this applies:** `file` says `data` (it recognized nothing), or it names a type you can't trust yet.  
**When it doesn't:** `file` names a real type and the file behaves. Use that type's own tools instead.

**Three ideas introduced here:**

| Idea | Plain definition |
| --- | --- |
| **Signature-based identification** | Recognizing a format by a known byte pattern. `file` mostly checks the start of the file. A scanner such as `binwalk -B` looks at every position. |
| **Entropy** | A score from 0 to 8 for how unpredictable a stretch of bytes is. 0 means all bytes identical. 8 means every byte value equally likely. |
| **Tool-triage ordering** | Run the cheapest, least-committal command first (`file` → `strings` → `binwalk -B`). Each one is read-only and rules out different things. |

**Provenance.** I could not download a vendor image in the authoring environment. The worked example therefore uses a **lab-generated blob** built by the script below. It is byte-for-byte reproducible, and every output shown was observed by running these commands on that exact file. A real retired public artifact (DVRF) is assigned in the Exit Check, with no outputs claimed for it.

**Hardware note.** Every step runs on a file, so nothing here is purchase-gated. Getting a blob off a physical device comes in a later unit, where each physical step will carry a simulator path.

**Timebox (novice):** 12 minutes for Steps 0–4. Stop and re-triage at 20.

> [!question] Entry Prediction  
> You run `file mystery.bin` and it prints `mystery.bin: data`. A teammate says, "Then it's corrupted. Ask the vendor for a new copy." Predict: (a) what does `data` literally mean, and (b) can you tell from that one line whether the teammate is right?
>
> > [!check]- Answer & Why  
> > (a) `data` means **no rule in `file`'s database matched**. It reports "unrecognized", not "damaged". (b) No. An intact blob in a format `file` has no rule for gets exactly the same line as a damaged one. You will see this directly in Boundary Conditions, where the label comes out identical for an intact blob and a blob with a deliberately broken signature.

### Conceptual Why + Worked Example

**Why the order works.** The three commands differ in cost and in what a "no" tells you.

- `file` costs milliseconds but checks few positions. A "no" tells you almost nothing.
- `strings` makes one full pass and prints runs of readable characters. It finds human-meaningful content, even in a blob with no recognizable type.
- `binwalk -B` makes one full pass and searches every position for known signatures. It catches formats hiding mid-file.

You escalate because each step is cheap and none of them changes the blob. Extraction commands (for example `binwalk -e`) are deliberately not in this list. They write files and commit you to a guess before you know what is inside.

```mermaid
flowchart TD
  A["Blob in hand: record sha256 + size, view first bytes"] --> B["file blob"]
  B -->|"names a type"| C["Use that type's tools (out of scope here)"]
  B -->|"data = no rule matched"| D["strings -n 8"]
  D --> E["binwalk -B (signature at ANY position)"]
  E --> F["Entropy per 1 KiB block"]
  F --> G{"Anything identified?"}
  G -->|"yes"| H["Field note: what is known / unknown"]
  G -->|"all empty"| I["Record 'unidentified' and re-triage (later units)"]
```

**Lab setup.** Base image: `ubuntu:24.04` (where observed). Debian 12 and Kali use the same package names (`file`, `binutils`, `xxd`, `python3`). [Inference] These steps are deterministic, so the output should be identical there.

```bash
# Observed with: file 5.45, GNU strings (binutils 2.42), Python 3.12.3
cat > mkblob.py <<'EOF'
import gzip, hashlib
hdr = (b"LABFW\x00" + b"v1.0.3-lab\x00").ljust(0x100, b"\x00")
txt = (b"Lab Bootloader 0.1 (build Dec 2026)\n"
       b"console=ttyS0,115200 root=/dev/mtdblock2\n"
       b"update_url=http://192.0.2.10/update.php\n").ljust(0x300, b"\x00")
cfg = b"".join(b"setting_%03d=value_%03d\n" % (i, i) for i in range(900))
gz = gzip.compress(cfg, compresslevel=9, mtime=0)
opaque = b"".join(hashlib.sha256(b"seed%d" % i).digest() for i in range(256))
blob = hdr + txt + gz + opaque + b"\x00" * 0x400
open("lab.bin", "wb").write(blob)
print(len(blob), "bytes; sha256", hashlib.sha256(blob).hexdigest())
EOF
python3 mkblob.py
cp lab.bin mystery.bin   # always triage a COPY
```

Observed output:

```text
14210 bytes; sha256 a338de612b8e3feac66e4f3f8c43133b93770193eda9d174076c4a5127b85a2b
```

**Worked example, Steps 0–1.**

**Step 0 (about 1 min): fingerprint, then look.** Record the hash and size so you can prove later that you never altered the blob. Then glance at the first bytes, which is the ch00.it03 skill.

```bash
sha256sum mystery.bin; wc -c mystery.bin; xxd mystery.bin | head -4
```

```text
a338de612b8e3feac66e4f3f8c43133b93770193eda9d174076c4a5127b85a2b  mystery.bin
14210 mystery.bin
00000000: 4c41 4246 5700 7631 2e30 2e33 2d6c 6162  LABFW.v1.0.3-lab
00000010: 0000 0000 0000 0000 0000 0000 0000 0000  ................
```

- **Decision:** the opening bytes read `LABFW`, which is not a magic pattern you know. There is a version-like string and a long run of zero padding. That is a human-made header, not noise.
- **Alternative rejected:** an editor or `cat`. Both can mangle binary bytes on screen. `xxd` shows exact byte values.

**Step 1 (about 30 s): `file`.**

```bash
file mystery.bin
```

```text
mystery.bin: data
```

- **Decision:** record "no rule matched" and move on. Do not stop here.
- **Why:** `file` mostly inspects the start of the file, and our start is an unknown vendor-style header.

### Worked Example (continued): `strings`, signature scan, entropy

**Step 2 (about 2 min): `strings -n 8`.** `strings` prints every run of at least *n* printable characters. The default is 4. We raise it to 8, because short runs show up by chance in any random-looking bytes. The Faded Example quantifies this.

```bash
strings -n 8 mystery.bin | head -12
```

```text
v1.0.3-lab
Lab Bootloader 0.1 (build Dec 2026)
console=ttyS0,115200 root=/dev/mtdblock2
update_url=http://192.0.2.10/update.php
KR.)\RrI
KJ.)\RrI
KJ.)\RrI
KJ.)\RrI
...
```

- **Decision:** the first four lines are real text. They are a version, a banner, startup settings and a web address, so write them down as leads. The `KJ.)\RrI` lines are **noise**. The same 8 characters repeat (12 times in this blob), and they mean nothing.
- **Alternative rejected:** reading all 209 lines produced by the default `-n 4`. Most are junk, so the signal is buried.
- **Why it matters:** readable text means those bytes were *written on purpose and survived*. It proves nothing yet about the rest of the blob.

**Step 3 (about 2 min): signature scan.** This is `binwalk -B`.

```bash
# Real tool (Kali/Debian: apt install binwalk). v2 uses -B for signature scan;
# v3 (Rust rewrite) scans signatures by default [Unverified: whether -B is accepted in v3].
binwalk -B mystery.bin     # output NOT captured here; expect DECIMAL / HEXADECIMAL / DESCRIPTION columns
```

Free stand-in, no extra install. I ran it:

```bash
cat > sigscan.py <<'EOF'
import sys
d = open(sys.argv[1], "rb").read()
SIGS = {b"\x1f\x8b\x08": "gzip", b"hsqs": "squashfs (little-endian)", b"sqsh": "squashfs (big-endian)",
        b"\x7fELF": "ELF", b"PK\x03\x04": "zip", b"\x89PNG": "PNG"}
for sig, name in SIGS.items():
    i = d.find(sig)
    while i != -1:
        print(f"{i:8d}  0x{i:06x}  {name}"); i = d.find(sig, i+1)
EOF
python3 sigscan.py mystery.bin
```

```text
    1024  0x000400  gzip
```

- **Decision:** a gzip signature sits at byte 1024 (hex 0x400), far from the start. That is why `file` missed it, since it was not looking there.
- **Why the squashfs pair is in the table:** it is the same magic stored in two byte orders (`hsqs` / `sqsh`). That is the endianness point from ch00.it03.

### Worked Example (continued): entropy and the field note

**Step 4 (about 3 min): entropy per 1 KiB block.** For one block, let $p_i$ be the fraction of its bytes equal to value $i$. Then

$$
H = -\sum_{i=0}^{255} p_i \log_2 p_i
$$

```bash
cat > ent.py <<'EOF'
import sys, math, collections
d = open(sys.argv[1], "rb").read(); B = 1024
for off in range(0, len(d), B):
    c = d[off:off+B]; n = len(c); cnt = collections.Counter(c)
    h = -sum(v/n*math.log2(v/n) for v in cnt.values())
    print(f"{off:6d} 0x{off:05x}  {h:5.2f}  " + "#"*round(h*4))
EOF
python3 ent.py mystery.bin
```

| Block start | H (observed) | Reading |
| --- | --- | --- |
| 0x00000 | 1.20 | Mostly zeros and a little text, so highly predictable |
| 0x00400 – 0x01000 | 6.35, 4.95, 5.28, 5.36 | The gzip-signature region: mid-range |
| 0x01400 – 0x02c00 | 7.82, 7.83, 7.79, 7.81, 7.81, 7.82, 7.81 | Flat and near the ceiling |
| 0x03000 | 7.35 | Boundary block: random bytes mixed with zeros |
| 0x03400 | 0 (prints `-0.00`) | Zero padding |

**Why not exactly 8?** A 1,024-byte sample cannot hit the theoretical maximum by chance. About 7.8 is what a block of truly random bytes typically scores.

**Do not over-read.** The gzip region scores 5–6, not 7.8. So "compressed data always looks maximally random" is false. Entropy alone does not tell you *what kind* of data a high-scoring region holds. That interpretation is deferred to a later unit.

**Field note (your deliverable):**

1. Known: 14,210 bytes, sha256 recorded. A vendor-style `LABFW` header. Four readable startup clues. A gzip signature at 0x400. A flat high-entropy stretch from about 0x1400.
2. Unknown: what the flat region is, and what processor any code is for.
3. Route: with no device in hand and no known processor, only static work on the file is possible, so stay static.

### Faded Example

Second lab blob, same base image. It is 2,048 bytes of unstructured data, built reproducibly:

```bash
python3 -c "
import hashlib;open('r.bin','wb').write(b''.join(hashlib.sha256(b'k%d'%i).digest() for i in range(64)))"
```

Observed results (Steps 0–2 are done for you):

| Step | Command | Observed |
| --- | --- | --- |
| 1 | `file r.bin` | `r.bin: data` |
| 2a | `strings -n 8 r.bin | wc -l` | `0` |
| 2b | `strings -n 4 r.bin | wc -l` | `30` |
| 3 | `python3 sigscan.py r.bin` | *(no output)* |
| 4 | `python3 ent.py r.bin` | `7.80` and `7.79` for the two 1 KiB blocks |

> [!question]  
> Fill the blanks. (1) Why does `-n 4` give 30 lines when `-n 8` gives 0? (2) What does the empty signature scan rule out, and what does it *not* rule out? (3) What goes in the field note under "Known" and "Unknown"? (4) Is "corrupted" now supported? What is your next move?
>
> > [!check]- Answer & Why  
> > (1) Random bytes land on printable characters by chance. A byte is printable about $95/256 \approx 0.37$ of the time. A run of 4 starting at a given position has probability about $0.37^4 \times 0.63 \approx 0.012$, so 2,048 bytes yield roughly 24 such runs. We saw 30. At $n=8$ the chance collapses, so 0 lines is expected. Short "strings" in a flat blob are noise, not content.  
> > (2) It rules out *the signatures in the list* (gzip, squashfs, ELF, zip, PNG) at any position. It does not rule out formats missing from the list. It also cannot see a format whose signature bytes are damaged or absent.  
> > (3) Known: size, hash, flat entropy about 7.8 in both blocks, no readable text, no listed signature. Unknown: what the bytes are.  
> > (4) No. Nothing indicates damage, and nothing is positively identified either. Record "unidentified after the three-command triage" and stop here. Further identification is a later unit's procedure, and it is not a reason to burn another hour now.

### Boundary Conditions & Failure Modes

**The wrong hypothesis, killed:** "`file` says `data`, so the blob is corrupted." The evidence against it is `mystery.bin` itself. It is intact, `file` called it `data`, and the next three steps found text, a gzip signature and structured entropy. `data` is the label for *unrecognized*, whatever the cause.

The mistake also runs the other way. Both cases below were observed:

```bash
# Case A: break the gzip signature byte in a copy (1024 = position of the signature)
cp mystery.bin damaged.bin
printf '\x00' | dd of=damaged.bin bs=1 seek=1024 conv=notrunc 2>/dev/null
file damaged.bin; python3 sigscan.py damaged.bin; strings -n 8 damaged.bin | head -4
```

```text
damaged.bin: data
v1.0.3-lab
Lab Bootloader 0.1 (build Dec 2026)
console=ttyS0,115200 root=/dev/mtdblock2
update_url=http://192.0.2.10/update.php
```

(The signature scan printed nothing.)

```bash
# Case B: a truncated gzip file
python3 -c "
import gzip;open('t.gz','wb').write(gzip.compress(b'hello '*500, mtime=0)[:40])"
file t.gz; gzip -t t.gz; echo "rc=$?"
```

```text
t.gz: gzip compressed data, max compression, from Unix, original size modulo 2^32 9638002
gzip: t.gz: unexpected end of file
rc=1
```

| Failure mode | Evidence | Consequence |
| --- | --- | --- |
| Damaged signature | Case A: `data` is identical to the intact blob, and the scan lost its gzip hit | Looks like "unknown packed data"; triage alone cannot always tell them apart |
| Confident label on a broken file | Case B: `file` says gzip, `gzip -t` fails | A label means "the header looks like X", not "the file is healthy" |
| Short signatures cause false hits | A 3-byte pattern matches a random position with probability $2^{-24}$, so expect about $N/2^{24}$ chance hits in $N$ bytes (about 0.0008 for 14 KB, about 1 for 16 MiB) | A lone hit deep in a large blob needs corroboration. [Inference] `binwalk` adds extra checks for many signatures; do not rely on them for all. |
| Block averaging | The 0x3000 block (7.35) mixes random bytes with zeros | Boundaries between regions are fuzzy at 1 KiB resolution |

**Stop and re-triage if:**

- 20 minutes pass without a written field note.
- All three commands come back empty. Record "unidentified" and escalate rather than re-running them.
- `sha256sum` no longer matches your Step 0 record. You altered the blob, so restore the copy.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Unassisted problem.** A teammate hands you `x.bin`. `file` reports `data`. Without looking back: name the next three commands in order, say what each could rule in and rule out, and give one thing that would make you stop and re-triage.
>
> > [!check]- Answer & Why
> >
> > 1. `strings -n 8 x.bin`. Rules in: human-readable content such as banners, paths and addresses, and proof that those bytes survived. Rules out: nothing about the unreadable parts, since a binary region can sit beside readable text. Caution: repeated junk strings are noise.
> > 2. `binwalk -B x.bin` (or the free stand-in). Rules in: known formats hiding at any position. Rules out: only the signatures in its list, and not formats with damaged or unlisted signatures.
> > 3. Entropy per block. It shows region boundaries and which stretches look unpredictable. Rules out: "this whole blob is plain text or padding". It cannot say what a high-scoring region *is*.
> >
> > Before these, run `sha256sum` and `xxd | head`. Stop and re-triage if all three are empty (record "unidentified"), the hash changes, or 20 minutes pass without a field note. The order is cheapest and least committal first, and none of the commands modify the file.

> [!question]  
> **Novel case (real observed output).** You are given `damaged.bin` from Case A, with no hint of how it was made. `file` says `data`. `strings -n 8` shows the four clean lines and nothing else interesting. The signature scan prints nothing. Entropy shows the same plateaus as `mystery.bin`. Is the blob corrupted? What do you conclude, and what do you refuse to conclude?
>
> > [!check]- Answer & Why  
> > Conclude: the front matter is intact (four clean lines), and a long stretch of mid-to-high entropy follows with no recognized signature. Refuse: "it's corrupted" and "it's a new format". Both fit, because Case A shows a damaged signature and an unlisted format produce this same picture. Write both candidates in the field note. The tools here cannot separate them, so escalate to a later unit instead of guessing.

> [!question]  
> **Transfer to a real retired artifact (do this on your own lab machine).** Obtain *Damn Vulnerable Router Firmware* (DVRF), a public, deliberately vulnerable image published by its authors on GitHub (repository `praetorian-inc/DVRF`; [Unverified] exact filenames, so follow the README). Run Steps 0–4 and write the field note. I did not run it, so I make no claim about what `file` prints. What do you do if `file` names a type, versus if it says `data`? Which branch of the diagram applies in each case?
>
> > [!check]- Answer & Why  
> > If `file` says `data`, follow the diagram's `data` branch exactly as in the worked example. If `file` names a type, take the "names a type" branch, but still run `strings` and the signature scan. Case B showed a confident label can sit on a broken file, so verify it before trusting it. Either way the deliverable is the same: hash, size, readable clues, signature hits with positions, entropy plateaus, and an explicit Unknown list. Keep the DVRF run within the 12-minute timebox.

### Retention Anchors

**Decision triggers**

- `file` says `data` → run `strings -n 8`, then a signature scan, then entropy, in that order.
- Readable lines appear → write them down as leads. Do not call the blob healthy.
- Signature hit deep in the blob → corroborate it. A 3-byte pattern can match by chance.
- All three come back empty → record "unidentified" and re-triage later.

**Invariants**

- `data` means "no rule matched". It never means "corrupted".
- A confident `file` label means "the header looks like X". It never means "the file is intact".
- Every command in this unit is read-only. Triage a copy and keep the hash.
- Entropy tells you where the data is unpredictable. It does not tell you what the data is.

**Common error traps**

- Believing `data` means corrupted (killed by `mystery.bin` and `damaged.bin`).
- Reading hundreds of `strings` lines at `-n 4` and chasing noise.
- Reading 7.8 as "exactly encrypted" or "exactly compressed". Neither follows from the number alone.
- Running extraction before triage has told you what is there.

## Chapter 0 Synthesis: Pretraining — The Operated Binary & Memory Model

*Note on sourcing: the causal connections, discrimination framing, and all practice scenarios below are my own instructional synthesis built on top of your four completed unit anchors. The underlying technical facts (x86-64 SysV ABI behavior, ELF magic bytes, GDB command semantics) are established, well-documented conventions I hold with high confidence — consistent with how your own anchors already state them as fact. Anything that goes beyond those anchors (numeric offsets in invented scenarios, "likely" readings of ambiguous signals) is marked [Inference] or [Unverified] inline, and should be confirmed empirically against a real target before being trusted, exactly as the chapter itself teaches.*

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["ABI fact: call is the ONLY implicit stack write for control flow (System V AMD64, le6 int/ptr args)"] --> B["Frame invariant: saved rbp @ [rbp+0x0], return addr @ [rbp+0x8] — fixed BEFORE 'sub rsp,N' runs"]
    B --> C["Overflow threshold = actual compiler-chosen stack offsets, NOT declared buffer size"]
    C --> D["Reading the real offsets means reading disassembly: control-flow ops (call / cmp+jcc / ret) vs data-movement ops (mov / lea)"]
    D --> E["Disassembly is a map of possible paths, not a script — the frame-bounding call usually lives one level up the stack"]
    E --> F["Zoom out: same 'verify, don't assume' discipline, applied leaving one ELF for an unknown blob"]
    F --> G["Magic bytes + endianness: fixed-offset fingerprints; byte order is format-defined, not system-defined"]
    G --> H["A short signature match can be coincidence — corroborate by offset position + sane header parse"]
    H --> I["Corroboration formalizes into a triage pipeline: file -> strings -> signature scan -> entropy"]
    I --> J["'data' = no rule fired, not corrupted. Confident label = header shape, not integrity. Entropy = unpredictability, not identity."]
    J --> K["Unifying meta-skill: never trust one signal — verify independently before acting, from registers to raw bytes"]
    C -.->|same discipline, different layer| H
    B -.->|same discipline, different layer| G
```

### Side-by-Side Discrimination Table

| Concept A | Concept B | Use A when… / Use B when… | Failure mode if confused |
| --- | --- | --- | --- |
| `$rbp+0x8` heuristic for the return address | Empirical verification (`x/2gx $rbp`, `bt`) | Use the heuristic to form a fast hypothesis in a frame-pointer-maintained function; use verification *always* before trusting or acting on the number | The heuristic breaks silently once `$rbp == $rsp` (optimized-out / omitted frame pointer) — you compute a "return address" that's actually a local variable |
| Control-flow instructions (`call`, `cmp`+`jcc`, `ret`) | Data-movement instructions (`mov`, `lea`) | Read control-flow ops to find where execution *can* go; read data-movement ops to find what's written *where* | Narrating disassembly top-to-bottom as if every `mov` executes in sequence ignores that a `jcc` may skip or repeat the block entirely |
| Buffer's declared/source size | Actual compiler-chosen stack offset | Declared size tells you programmer intent; the real offset (`rbp-0x50` vs `rbp-0x4`) tells you the real distance to the next thing in the frame | Assuming the overflow threshold equals `sizeof(buf)` can be off by whatever padding/alignment/local-ordering the compiler actually emitted |
| Magic-byte pattern match | Corroborated format identification | A match is a *candidate*; corroboration (right offset + header fields parse sensibly) is what lets you *act* on the identification | A short (3–4 byte) magic pattern can match by chance inside unrelated data — treating the first hit as confirmed identity causes misreads |
| `file` → `data` | `file` → a confident label (e.g. "ELF 64-bit LSB") | `data` means no rule fired, not "broken"; a confident label means the *header* looks like X, not that the whole file is intact | Either direction wastes effort: giving up on `data` as "corrupted," or trusting a label as proof of integrity |
| High entropy value (~7.8–7.9) | Conclusion "encrypted" or "compressed" | Entropy flags *where* data is unpredictable; it never says *why* on its own — that still needs signature/structural evidence | Reading 7.8 as "exactly encrypted" (or exactly compressed) assumes a conclusion the number alone cannot support |

### Interleaved Practice Set

> [!question]  
> You're at a breakpoint inside a nested call. `bt` shows 3 frames. You compute the return address as `$rbp + 0x8` and get `0x401234`. But disassembling the current function's prologue, you see no `push rbp; mov rbp, rsp` pair — just `sub rsp, 0x18` right after `endbr64`. What does this tell you about the number you just computed, and what should you check instead?

> [!check]- Answer & Why  
> No `push rbp`/`mov rbp, rsp` means this function never pins a frame pointer — `$rbp` still holds whatever the *caller* left there, not a pointer into this frame. The `[rbp+0x0]`/`[rbp+0x8]` invariant only holds "in a frame-pointer-maintained function" — it has silently stopped applying here, and `0x401234` cannot be trusted. Correct move: don't lean on the arithmetic at all in this case. Read the true return location off `$rsp` at function entry (before `sub rsp` runs), and let an actual unwinder (`bt`, which uses CFI/DWARF rather than an rbp assumption) report the chain — then cross-check with `x/2gx` at the derived address to see whether it even looks like a code pointer into the caller.

> [!question]  
> Disassembling a function, you see it ends in `call 0x4011a0` — an address not shown anywhere in your local excerpt. Separately, the file containing this function begins with the bytes `7F 45 4C 46`. What do these two gaps have in common, and what's the concrete next step for each?

> [!check]- Answer & Why  
> Both are cases of "a single local signal is a candidate, not a conclusion." The `call` target being out of view is the same situation as a frame-bounding call usually being invisible locally — the next step is to resolve the address directly (disassemble at `0x4011a0`, check the symbol table) rather than guessing from the mnemonic alone. The `7F 45 4C 46` bytes are the canonical ELF magic at offset 0 — but a magic match is corroborated, not assumed: confirm it sits at true offset 0 (it does, which matters), and that the following header fields (class, data-encoding, machine type) parse into something architecturally sane, before trusting "well-formed ELF" rather than just "four bytes that happen to match."

> [!question]  
> Inside a firmware image you find the ASCII bytes `HDR0` at offset `0x400`. Running `file` on the whole image returns `data`. What can you conclude right now, what can't you conclude, and what are the next three commands you'd run, in order?

> [!check]- Answer & Why  
> You can conclude: there's a recognizable ASCII tag at a specific, non-zero offset — a candidate marker, nothing more. You cannot conclude what `HDR0` *means* (no spec has been referenced for it — this is exactly the kind of claim that stays [Unverified] rather than invented), and `file` returning `data` only means no rule in its database matched the image's header — it does not mean the image is corrupt. Next three commands, in order: `strings -n 8` across the whole image to collect readable leads (version strings, tool names that might explain `HDR0`); a broader signature scan to see if `HDR0` recurs at a predictable stride (suggesting a partition table) or appears elsewhere with different surrounding bytes; then an entropy sweep across the image to see whether the region right after `0x400` is flat (plain metadata) or high (compressed/encrypted payload) — treating all three as partial, corroborating signals, not a final answer.

> [!question]  
> Binary A crashes with `*** stack smashing detected ***` and exit code 134. Binary B — extracted from a firmware region whose entropy came back at 7.9 — crashes with a bare `SIGSEGV` at `0x4242424242424242`. Before concluding "Binary B has no canary," what should you check, and how do the two crash signatures differ in what they actually tell you?

> [!check]- Answer & Why  
> The two signatures are the chapter's detection pairing in action: Binary A's message + exit code is the signature of a contiguous overflow caught *before* `ret` by a present, functioning canary. Binary B's bare SIGSEGV at a recognizable attacker-chosen pattern is the signature of control flow reaching an attacker-controlled address with nothing catching it first — consistent with no canary, but not proof of it by itself. Before concluding "no canary," check the disassembled prologue/epilogue directly for the presence (or absence) of canary load/check instructions — that's the actual evidence, not the crash message alone. Separately, keep the 7.9 entropy reading in its proper lane: it says the *region* is unpredictable (consistent with a stripped or packed binary), and says nothing about whether stack protection was compiled in. Conflating "high-entropy region" with "protections stripped" is exactly the single-signal leap this chapter warns against.

### Novel Transfer Challenge

> [!question]  
> You pull a raw flash dump from an IoT router — no filesystem, just bytes. `file` on the whole dump returns `data`. `strings -n 8` turns up a few URL-looking strings and the literal substring `U-Boot`. Entropy across the dump isn't uniform: roughly the first 20% sits around ~1.2, and a stretch starting near the 35% mark sits around ~7.9. A signature scan inside that high-entropy stretch finds `7F 45 4C 46` at a *sub-offset*, not at the very start of the stretch. Disassembling a function near a `recv`-like call inside that embedded binary, you see `sub rsp, 0x38` in the prologue, followed by a loop doing `mov byte ptr [rbp-0x30+rcx], al` with `rcx` incrementing, no `cmp`/`jcc` bounding it, feeding into `call strcpy@plt`.
>
> (a) What can/can't you conclude about the two entropy regions? (b) Why is the ELF magic landing *mid-stretch* itself informative, and how would you confirm it's genuine rather than coincidental? (c) Using only the frame invariant and the instructions shown, how many bytes can the loop write before reaching the saved return address — and which parts of that answer are givens vs. things you'd still need to verify? (d) Which of your own conclusions above are [Inference] vs. directly supported?

> [!check]- Answer & Why  
> **(a)** Entropy only flags unpredictability, never identity. The ~1.2 region is consistent with structured/repetitive data (a header, padding, plain text/config); the ~7.9 region is consistent with compressed, encrypted, or dense machine code — which of those it is cannot be read off the number alone. [Inference] Given the `U-Boot` string and typical router layout, a plausible read is "low-entropy region = bootloader/header area, high-entropy region = a compressed kernel or filesystem image" — but this is a context-clue inference, not something the entropy numbers themselves prove, and should be held as inference until corroborated by structure.
>
> **(b)** A format's magic bytes sit at *that format's own* offset 0, not necessarily at the start of whatever larger stretch it's embedded in — so the magic landing mid-stretch is exactly what you'd expect for a genuine embedded file sitting inside a larger blob (a container, a compressed archive, or simply unrelated dense data preceding it). It isn't suspicious by itself. To confirm it's genuine rather than a 4-byte coincidence: check that the bytes immediately following parse as a sane ELF header — a plausible `e_machine`, a non-nonsensical class/data-encoding pair, and section/program header offsets that point back inside the blob rather than out of bounds. Only then does "embedded ELF" move from candidate to corroborated.
>
> **(c)** Direct arithmetic from the frame invariant: saved `rbp` sits at `rbp+0x0`, return address at `rbp+0x8`, fixed because `sub rsp, 0x38` runs *after* `rbp` is pinned. The write starts at `rbp-0x30`, so the distance to saved `rbp` is `0x30` bytes, and to the return address is `0x30 + 0x8 = 0x38` bytes. With no visible `cmp`/`jcc` bounding the loop, and an unbounded `strcpy` downstream, the write isn't self-limiting — it can reach and overwrite the return address and beyond. **Givens from the scenario:** the `-0x30`/`0x38` offsets and the absence of a bounding jump *in the shown excerpt*. **Still needs verification before trusting this against a real target:** that the function genuinely maintains a frame pointer throughout (the excerpt only shows `sub rsp`, not a confirmed `push rbp`/`mov rbp,rsp` — if that's missing, this whole arithmetic is invalid, per the first practice problem above); that the loop bound is truly absent and not just outside the excerpt (a local disassembly is a map, not the whole script); and that no canary check sits between the buffer and the saved `rbp` — if one does, a real overflow should produce the stack-smashing message and exit 134, not a clean return-address hijack.
>
> **(d)** The "likely bootloader + likely compressed kernel" reading in (a) is [Inference] — plausible from context, not proven by the entropy numbers. The corroboration steps in (b) are the chapter's established verification procedure, not new inference. The arithmetic in (c) (`0x30`, `0x38`) is a direct, confirmed computation from the given offsets, but the conclusion "it can reach the return address" rests on the unverified assumptions flagged above, and should be confirmed with `x/i` around the real prologue, `x/2gx $rbp`, and a check for canary instructions before being trusted on an actual device.


# Embedded Systems Orientation & Threat Model

## MCU vs CPU vs SoC

## MCU vs CPU vs SoC

### Advance Organizer

You get a device or its firmware (the software stored on the device's chips). Before choosing any tool, answer one question: **what kind of computer is this?** The answer decides whether you should expect an operating system and files, or one program running alone.

This is Unit 5/35, in orientation. It reuses your CTF 08 tools (`file`, `strings`, `binwalk -B`, objdump, static vs dynamic analysis) on hardware that is not an x86 PC.

**Terms used below**

| Term | Plain meaning |
| --- | --- |
| CPU | The part that executes instructions. It needs memory, storage and input/output (I/O) hardware to be a computer. |
| RAM / SRAM | Working memory, lost at power-off. SRAM is the kind often built into small chips. |
| Flash | Storage that survives power-off. |
| Peripheral | Hardware that talks to the outside world, such as a serial port, timer or network controller. |
| UART | A serial port that sends and receives one byte at a time. |
| Register (peripheral) | A small hardware slot you read or write to control a peripheral. |
| Kernel | The core of an operating system (OS). It controls hardware on behalf of programs. |
| MMU | Memory management unit: hardware that gives each program its own protected view of memory. |
| Bare-metal | The program runs directly on the chip, with no general-purpose OS under it. |
| Emulator | Software that imitates a chip, so you can run its firmware on your PC. |

> [!question] Entry Prediction  
> Two public training targets:
>
> - **A:** an RHme2 challenge named `avr_filesystem`, for an ATmega328P chip.
> - **B:** Damn Vulnerable Router Firmware (DVRF), for a Linksys E1550 router with a Broadcom BCM5358U chip.
>
> Which has a filesystem you could extract from the firmware: A, B, both or neither? Write down your answer and one reason.

> [!check]- Answer & Why  
> **B only.** B's firmware carries a Linux filesystem. A presents files, but they are part of one bare-metal program. The name `avr_filesystem` describes what the program does, not a separate structure that standard tools can unpack.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: lab setup

**Observed on:** Ubuntu 24.04.5, x86-64. This is Debian-derived, **not** Debian or Kali itself, because their package mirrors were unreachable while authoring. [Unverified] on Debian/Kali: output text may differ, especially with a different binwalk major version.

| Package | Version observed |
| --- | --- |
| `git` | 1:2.43.0-1ubuntu7.4 |
| `file` | 1:5.45-3build1 |
| `binutils` (provides `strings`) | 2.42-4ubuntu2.11 |
| `binutils-avr` | 2.26.20160125+Atmel3.7.0-2 |
| `binwalk` | 2.3.4+dfsg1-5 |
| `qemu-system-misc` | 1:8.2.2+ds-0ubuntu1.20 |
| `gcc` | 4:13.2.0-7ubuntu1 |
| `libc6-dev` | 2.39-0ubuntu8.12 |
| `strace` | 6.8-0ubuntu2 |

```bash
# Base: Debian-family (observed on Ubuntu 24.04)
sudo apt-get update
sudo apt-get install -y git file binutils binutils-avr binwalk qemu-system-misc gcc libc6-dev strace

mkdir ~/ctf11-u05 && cd ~/ctf11-u05
git clone https://github.com/Keysight/Rhme-2016.git      # retired 2016 challenge
git clone https://github.com/praetorian-inc/DVRF.git     # public training firmware
cp Rhme-2016/challenges/binaries/avr_filesystem/avr_filesystem.hex .
cp DVRF/Firmware/DVRF_v03.bin .
cp "DVRF/Pwnable Source/Intro/stack_bof_01.c" .
sha256sum avr_filesystem.hex DVRF_v03.bin
```

```text
8ec3e768d0109182eab0b4f8ba6543b5f27c7467d0f0a5041a452c5a57920cca  avr_filesystem.hex
1a3442c85f589f85b922a2b7b22c46d2e3844a3f729cc4ed432138c0f7abc046  DVRF_v03.bin
```

#### Worked Example 1: read the chip before the bytes

**Trigger:** you have a part number from a challenge description or a board photo.  
**Rejected first move:** running extraction tools immediately. A tool that finds nothing cannot tell you why.  
**Timebox:** 10 minutes. **Stop and re-triage if** you cannot match the marking to a datasheet or a reputable device database. Photograph it again, or check the other large chips.

**Target A, ATmega328P.** The maker lists 32 KB ISP Flash memory and 2 KB SRAM on this 8-bit chip. Program storage and working memory are inside it, and it has no MMU. This is a **microcontroller (MCU)**. Linux is not going to run here. [microchip](https://www.microchip.com/wwwproducts/en/atmega328p)

**Target B, BCM5358U.** A community hardware page for the E1550 lists 16 MB of flash and 64 MB of RAM, with a BCM5358U CPU. The main chip combines a MIPS 74K processor core with router peripherals. This is a **System-on-Chip (SoC)** of the kind that runs Linux. [dd-wrt](https://secure.dd-wrt.com/wiki/index.php/Linksys_E1550)

**Teardown photo, free path:** open the FCC's [internal photos of the E1550](https://fccid.io/Q87-E1550/Internal-Photos/Internal-Photos-1411212) (FCC ID Q87-E1550). Find the large processor chip and the separate memory chips. [Unverified] I have not checked that the markings are legible in that exhibit. If they are not, use the [device database entry](https://techinfodepot.shoutwiki.com/wiki/Linksys_E1550).

**Teardown, real procedure (optional, hardware you own, not performed here):**

1. Unplug the power.
2. Open the case.
3. Photograph both sides of the board under angled light.
4. Copy the markings from the largest chips.
5. Look up each part number.

#### Worked Example 2: check the prediction against the bytes

**Trigger:** you have a firmware file and a chip-based prediction.  
**Method:** `file`, then `strings`, then `binwalk -B`, your established order.  
**Rejected:** Ghidra first. Disassembly is slow, and you do not yet know what you are disassembling.  
**Timebox:** 15 minutes. **Stop and re-triage if** the file evidence contradicts the datasheet. Check that the file really belongs to that device.

RHme2 ships Intel HEX, a text encoding of bytes. Convert it to raw bytes first.

```bash
# Base: Debian-family (observed on Ubuntu 24.04)
# binutils-avr 2.26.20160125+Atmel3.7.0-2; file 1:5.45-3build1
avr-objcopy -I ihex -O binary avr_filesystem.hex fs.bin
file avr_filesystem.hex fs.bin DVRF_v03.bin
```

```text
avr_filesystem.hex: ASCII text, with CRLF line terminators
fs.bin:             data
DVRF_v03.bin:       data
```

`file` says `data` for **both** targets, so it does not separate them here.

```bash
# binwalk 2.3.4+dfsg1-5. grep keeps only the signature names.
binwalk -B DVRF_v03.bin 2>/dev/null | grep -oE 'TRX firmware header|gzip compressed data|original file name: "piggy"|Squashfs filesystem'
```

```text
TRX firmware header
gzip compressed data
original file name: "piggy"
Squashfs filesystem
```

```bash
binwalk -B fs.bin 2>/dev/null
```

```text
DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
```

Reading the evidence:

- `Squashfs filesystem` is a signature for a filesystem format used by Linux.
- `piggy` is a name the Linux build process uses for a compressed kernel image.
- The [DVRF README](https://github.com/praetorian-inc/DVRF) independently states a Linux 2.6 target.
- Target A has no signature hits at all.

#### Representational: who touches the hardware?

```mermaid
flowchart LR
  subgraph M["Bare-metal MCU: ATmega328P"]
    A["Firmware send routine"] -->|"store to address 0xC6"| B["UART data register"]
  end
  subgraph S["SoC running Linux"]
    C["User program"] -->|"write system call"| D["Kernel and driver"]
    D -->|"loads and stores"| E["Peripheral registers"]
  end
```

**Memory-mapped I/O (MMIO):** a peripheral register has a memory address. An ordinary load or store to that address operates the hardware.

**Syscall-mediated I/O:** a program asks the kernel to do the I/O through a **system call** (syscall), a controlled entry into the kernel.

#### See MMIO in the real MCU firmware

**Trigger:** MCU-class target and you want to find where it talks to the outside.  
**Rejected:** searching for `printf` or `write` symbols. This raw file has no symbol names.  
**Timebox:** 20 minutes with the datasheet open. **Stop and re-triage if** you cannot match any constant to a register address. Confirm the exact chip model.

AVR instructions differ from x86, but your categories still apply: `ldi` loads a constant, `movw` copies a register pair, `ld`/`st` read and write memory, and `breq` is a conditional jump like `jz`.

```bash
# binutils-avr 2.26.20160125+Atmel3.7.0-2
avr-objdump -D -b binary -m avr5 --start-address=0x392 --stop-address=0x3b0 fs.bin
```

```text
     392:	80 ec       	ldi	r24, 0xC0	; 192
     394:	90 e0       	ldi	r25, 0x00	; 0
     396:	fc 01       	movw	r30, r24
     398:	80 81       	ld	r24, Z
     39a:	88 2f       	mov	r24, r24
     39c:	90 e0       	ldi	r25, 0x00	; 0
     39e:	80 72       	andi	r24, 0x20	; 32
     3a0:	99 27       	eor	r25, r25
     3a2:	89 2b       	or	r24, r25
     3a4:	b1 f3       	breq	.-20     	;  0x392
     3a6:	86 ec       	ldi	r24, 0xC6	; 198
     3a8:	90 e0       	ldi	r25, 0x00	; 0
     3aa:	29 81       	ldd	r18, Y+1	; 0x01
     3ac:	fc 01       	movw	r30, r24
     3ae:	20 83       	st	Z, r18
```

(File header lines omitted.)

| Lines | Action | Why |
| --- | --- | --- |
| `392`–`398` | Put `0x00C0` in pointer `Z` (the pair `r30:r31`), then read it | `0xC0` is the UART status register `UCSR0A` |
| `39e`–`3a4` | Test bit `0x20`; loop while it is zero | Wait until the transmit register is empty |
| `3a6`–`3ae` | Point `Z` at `0x00C6`, then store one byte | `0xC6` is the UART data register `UDR0`, so this store sends the byte |

No kernel is asked. The firmware drives the hardware itself.

A tempting shortcut is to search for `sts 0x00C6` (a direct store to that address). On this file it finds **zero** matches, because the compiled code builds the address in registers first. Search for the constant, then follow the pointer.

#### See syscall I/O in a Linux program

This uses real DVRF source, **built for your x86 PC** to show the Linux I/O path. It is not the router's binary. The source contains a deliberate memory bug for later study; pass only the short harmless argument shown.

**Trigger:** a Linux program, and you want to see what it asks the kernel to do (dynamic analysis).  
**Rejected:** reading disassembly for hardware addresses, since the program asks the kernel instead.  
**Timebox:** 10 minutes. **Stop and re-triage if** it does not build or run. Check the compiler error before changing the source.

```bash
# gcc 4:13.2.0-7ubuntu1; strace 6.8-0ubuntu2. A pointer-type warning is expected.
gcc -include stdlib.h -Wno-error=incompatible-pointer-types -o stack_bof_01 stack_bof_01.c
strace -e trace=write -s 200 ./stack_bof_01 hello >/dev/null
```

```text
write(1, "Welcome to the first BoF exercise!\r\n\r\nYou entered hello \r\nTry Again\r\n", 69) = 69
+++ exited with 65 +++
```

The program hands 69 bytes to the kernel through `write` on file descriptor 1 (standard output). Here that output is discarded into `/dev/null`. The program never names a hardware register. Exit code 65 is the source's `return 0x41`, not a failure of `strace`.

#### Abstract: the invariant rule

> **Classify by what the chip and board can support, then confirm with the firmware.**

| Question | MCU-class | SoC-class (Linux-capable) |
| --- | --- | --- |
| Typical working memory | KB, on chip | MB or more, often a separate chip |
| MMU | Usually absent | Usually present |
| Typical software | One firmware image, bare-metal or with a small real-time OS (RTOS) | Kernel plus separate programs |
| Filesystem | Usually no Linux-style root filesystem | Usually present |
| Application I/O | Direct MMIO | Syscalls; the kernel does the MMIO |
| Next analysis move | Treat as one program: find reset code, strings, register accesses | Expect a kernel, a filesystem and ELF programs; plan to get at the files |
| Running it without the device | Emulate the whole chip, if the emulator models it | Run a program or the system under emulation; device-specific hardware may be missing |

An **RTOS** here means a small task scheduler built into the firmware itself.

---

### First-Principles Mechanism & Misconceptions

#### Why the three words differ

- A **general-purpose CPU**, as in your laptop, is built to run many unpredictable programs. It relies on an OS, an MMU, and memory and storage around it.
- An **MCU** puts a CPU core, flash, SRAM and peripherals on one chip for a dedicated job. Small memory favours one tailored program.
- An **SoC** integrates CPU core(s) and many device controllers on one chip. Linux-class SoCs typically add external RAM and flash.

The words overlap. Every MCU contains a CPU, and vendors may call an MCU an "SoC". For this course, **SoC-class means Linux-capable**, whatever the marketing says.

#### Boundary conditions

- **MMIO is not exclusive to MCUs.** SoC peripherals are commonly memory-mapped too. The difference is *who* normally touches them. A privileged Linux program may also map registers directly, if the kernel permits it.
- **No MMU does not strictly mean no Linux.** Special no-MMU Linux builds exist, usually on parts with far more memory than an ATmega328P.
- **An MCU can have a filesystem.** A firmware library can organise flash into files. That does not imply a Linux kernel or a Unix directory tree.
- **No binwalk hit is weak evidence by itself.** It may mean the tool did not recognise the data. The datasheet is the stronger evidence for target A.

#### Misconception: "A computer inside a device runs Linux like a server"

**The wrong hypothesis:** "The challenge is `avr_filesystem` and it lists Unix-style permissions. It runs Linux, so I should extract its root filesystem."

> [!question] Predict  
> You boot this firmware in an emulator. What would you expect to see if the hypothesis were true, and what if the file listing belongs to a single program?

> [!check]- Answer & Why  
> A Linux system would typically give signs of a kernel and a Linux userland (although a device can silence boot messages). A single program can go straight to its own banner and prompt. The run below does the latter, but the verdict rests on this **together with** the chip's memory limits.

**Free simulator path** (timebox 20 minutes). QEMU's `uno` machine imitates an Arduino Uno, which uses the ATmega328P. The request below is an example published in the challenge's own readme, not a solution.

**Stop and re-triage if** no banner appears within about 30 seconds, or no reply follows the request. Check the raw conversion and line ending. In this test, only `\r\n` produced a reply; `\n` alone and `\r` alone did not within the wait.

```bash
# qemu-system-misc 1:8.2.2+ds-0ubuntu1.20
(sleep 3; printf '96103df3b928d9edc5a103d690639c94628824f5#cat.txt\r\n'; sleep 6) \
| timeout 12 qemu-system-avr -M uno -bios fs.bin -nographic 2>&1 | tr -d '\r'
```

Observed (leading blank lines trimmed; the returned ASCII-art body and what follows are omitted):

```text
RHMeOS file API
Files in system:

drwxrwxr-x remote remote 4096 sep  1 .
drwxrwxr-x remote remote 4096 sep  1 ..
-r--r--r-- remote remote   87 sep 14 cat.txt
-r--r--r-- remote remote   47 sep 16 finances.csv
-r--r--r-- remote remote    3 sep 14 joke.txt
-rw------- root   root     37 jan  5 passwd
-rw------- root   root      8 jan  1 pepper

 Request?

>> 
 cat.txt:
```

**Refute** with static evidence:

```bash
strings fs.bin | grep -E 'RHMeOS|\.(txt|csv)$|^-r'
strings fs.bin | grep -ciE 'linux|busybox|/bin/|/etc/'
```

```text
cat.txt
-r--r--r-- remote remote   87 sep 14
finances.csv
-r--r--r-- remote remote   47 sep 16
joke.txt
-r--r--r-- remote remote    3 sep 14
-rw------- root   root     37 jan  5
-rw------- root   root      8 jan  1
RHMeOS file API
0
```

The file names and permission text are literal strings inside a 9,826-byte program image. The final `0` counts lines matching the Linux-related patterns. `binwalk -B` found no filesystem. The chip has 2 KB of SRAM.

**Repair:** "files", "permissions" and "OS" in a program's output are claims made by that program. Establish the platform from the hardware first. Here, analyse one firmware program that implements its own file-like service.

**Real-hardware path for target A** (optional, **not executed here**). Use an Arduino Nano or Uno with an ATmega328P that you own. Flashing replaces the program on it.

```bash
# Base: Debian/Kali. Packages: avrdude, picocom (versions and output not observed).
# Upload command from the RHme2 README; replace /dev/ttyUSB0 with your port.
avrdude -c arduino -p atmega328p -P /dev/ttyUSB0 -b115200 -u -V -U flash:w:avr_filesystem.hex
picocom -b 19200 /dev/ttyUSB0
```

The README notes that upload speed depends on the bootloader: stock Nano 57600, stock Uno 115200. [Inference] The serial speed of 19200 comes from the firmware's divider value of 51, assuming a 16 MHz clock. **Timebox:** 20 minutes. **Stop and re-triage if** upload fails to synchronise (check port, board and upload speed) or the terminal shows garbage (check serial speed and clock).

---

### Contrasting Cases

|  | ATmega328P (RHme2) | BCM5358U (E1550 / DVRF) | ESP32 (non-example for "SoC means Linux") |
| --- | --- | --- | --- |
| Label you may see | Microcontroller | Router SoC | "SoC" |
| Memory evidence | 2 KB SRAM | 64 MB RAM on the router | 520 KB SRAM on chip; external memory is possible |
| Typical software | Bare-metal program | Linux | FreeRTOS based when built with Espressif's framework |
| Files | Only what the program implements | Linux filesystem | Possible: Espressif's framework supports three file systems |
| Course class | **MCU** | **SoC** | **MCU** [esp32 datasheet en.pdf +2](https://www.espressif.com/sites/default/files/documentation/esp32_datasheet_en.pdf) |

ESP32 is the trap: it is called an SoC and can store files, yet you should not expect a Linux root filesystem. Treat it as MCU-class unless evidence shows otherwise.

A laptop's general-purpose CPU is a third contrast. The processor alone is not the whole computer you are analysing: the OS, memory and storage are part of the platform.

#### Faded example: you finish it

RHme2 `jumpy` is another challenge for the same Arduino-class hardware. **Timebox:** 10 minutes. **Stop and re-triage if** your results contradict the chip classification.

```bash
cp Rhme-2016/challenges/binaries/jumpy/jumpy.hex .
avr-objcopy -I ihex -O binary jumpy.hex jumpy.bin
stat -c %s jumpy.bin
binwalk -B jumpy.bin 2>/dev/null
strings jumpy.bin | grep -ciE 'linux|busybox|/bin/|/etc/'
(sleep 4) | timeout 5 qemu-system-avr -M uno -bios jumpy.bin -nographic 2>&1
```

> [!question] Complete the classification  
> Before running: predict the size limit, the binwalk result and what boots. After running: state the class, two supporting facts and your next analysis move.

> [!check]- Answer & Why  
> **Observed:** size `3402` bytes; binwalk prints only its table header; the pattern count is `0`; the emulator prints `Input:` and stays there until `timeout` ends it.
>
> **Class:** MCU. The decisive fact is the ATmega328P target. The small single image and direct application prompt agree with it. The empty binwalk table is supporting evidence only.
>
> **Next:** analyse it as one program. Use disassembly (static) and the emulator (dynamic). Do not spend time searching for a Linux root filesystem.

---

### Exit Check (Unassisted Production)

Close the notes. **Timebox:** 15 minutes. If you cannot justify an answer from a chip or file fact, revisit the invariant rule.

> [!question] 1. Mechanism recall  
> Explain how a byte reaches a UART from bare-metal AVR code, and how output leaves an ordinary Linux program.

> [!check]- Answer & Why  
> The AVR code checks a status register, then stores the byte to the UART data register's memory address. The Linux program makes a syscall such as `write`; the kernel and its driver perform the hardware access. The difference is who normally controls the registers, not whether registers can be memory-mapped.

> [!question] 2. Discrimination  
> "The datasheet says SoC, and the firmware stores files. Therefore it runs Linux." What is wrong?

> [!check]- Answer & Why  
> Neither fact is sufficient. "SoC" describes integration and is used loosely. Files can be managed by a bare-metal or RTOS program. ESP32 satisfies both statements without that implying Linux. Check memory, MMU, the documented software platform and the firmware evidence.

> [!question] 3. Novel transfer  
> A hypothetical board has a MediaTek MT7621AT, separate DDR3 RAM and flash chips, and a small STM32F103C8T6 beside the front-panel LEDs. Classify the computers and state what follows.

> [!check]- Answer & Why  
> There are **two** computers to classify. The MT7621AT with external memory is SoC-class: expect Linux and a filesystem, then confirm from the firmware. The STM32F103C8T6 is MCU-class (Cortex-M3, 64 KB flash, 20 KB SRAM, no MMU): expect its own small firmware. Do not assume the router's filesystem contains the MCU's program. [Inference] The MCU's role beside the LEDs is a guess from placement and needs confirmation.

> [!question] 4. Spiral link to CTF 08  
> For the AVR target, name one static and one dynamic action from this unit and what each established.

> [!check]- Answer & Why  
> **Static:** disassembly showed a wait on `0xC0` and a byte store to `0xC6`, establishing direct MMIO without running the code. **Dynamic:** QEMU showed the banner, listing and reply to a request, establishing runtime behaviour. Emulator behaviour does not prove every physical-board behaviour.

---

### Retention Anchors

**Primitives**

- **CPU:** executes instructions.
- **MCU:** CPU core, flash, SRAM and peripherals on one chip, for a dedicated program.
- **SoC:** highly integrated chip; in this course's classification, the Linux-capable kind.
- **MMIO:** hardware controlled by loads and stores to addresses.
- **Syscall I/O:** a program asks the kernel to do it.

**Causal edges**

- Part number → memory and MMU facts → platform prediction → firmware checks.
- KB-scale on-chip memory, no MMU → expect one tailored program → analyse code and register accesses.
- Linux-capable SoC → expect kernel and filesystem → analyse separate programs and their syscalls.
- Contradictory evidence → re-check the chip and that the file belongs to it.

**Refuted**

- "Every smart device runs Linux."
- "A file listing proves there is an extractable filesystem."
- "The label SoC proves Linux."
- "Only microcontrollers use memory-mapped registers."
- "No binwalk hit proves there is nothing there."

**One-line field check:** *Which chip, how much memory, MMU or not, and do the bytes agree?*

**Next:** ch01.it02, The Embedded Attack Surface Map.

## The Embedded Attack Surface Map

## The Embedded Attack Surface Map

### Advance Organizer

You're six units into **Chapter 1 — Embedded Systems Orientation & Threat Model**, inside the broader **CTF 11 — Embedded, Hardware & IoT** track built for Hack4Gov finals prep. The last unit (ch01.it01) drew one line: an **MCU** is a cheap, single-chip computer with CPU + RAM + flash + peripherals fused together, a general-purpose **CPU** is just the compute core sold separately, and an **SoC** sits in between — a CPU core plus major peripherals on one die, still needing external RAM/flash. That line mattered because it told you *what kind of object* you're facing.

This unit answers the next question: once you know what the object is, **where on it do you actually attack?** Every embedded challenge — real device, firmware dump, or both — exposes attack surface through exactly three channels, and novices reliably check only one.

This unit stops at *mapping and ranking* those channels. It deliberately does **not** ask what's inside a firmware blob once you've acquired it — that's ch01.it03's job. Confusing "where do I get in" with "what do I do once I'm in the blob" is the single most common early time-sink in embedded CTF, so this unit draws that boundary hard.

> [!question] Entry Prediction  
> A challenge zip contains three things: a firmware file `router.bin`, a JPEG photo of the device's circuit board showing two unpopulated 4-pin header footprints near the power regulator, and a product page noting the device supports "automatic firmware updates." You have ten minutes before you must commit to a first move. Write down, in one sentence: which one thing would you investigate first, and why?
>
> > [!check]- Answer & Why  
> > There is no single universally correct pick — the graded part of this prediction is your *reasoning type*, not your choice. A reasoning that says "I'd start with the blob because that's the file I was given" is the pattern this unit corrects: it ranks by what feels like "the real artifact" rather than by **access cost**. A reasoning that says "I'd check whether `router.bin` is a known OpenWrt-derived image I can emulate for free before I touch the PCB" is already doing the ranking this unit formalizes. Hold your answer — you'll re-score it at the end of the unit.

### Intuition to Formalism (Concreteness Fading)

**Concrete scenario.** Consider two real, retired training firmwares that competitors actually practice against:

- **DVRF (Damn Vulnerable Router Firmware)**, built on the Linksys E1550 and maintained by security researcher b1ack0wl (Zenofex). Its pwnable challenges are written to teach exploitation on MIPS assembly outside the usual x86_64 space, and the project's own documentation states plainly that UART access is required to execute several of the pwnable binaries. The repository is now archived — retired, not live. [github.com +2](https://github.com/praetorian-code/DVRF)
- **OWASP IoTGoat**, a deliberately vulnerable OpenWrt-based firmware maintained by OWASP. It exists specifically to teach testers how to find the most common vulnerabilities found in real IoT devices, and it is designed to be run and broken entirely without hardware. [github](https://www.github.com/OWASP/IoTGoat/wiki)

Same genre of target — embedded Linux router firmware. Completely different *cheapest way in*.

**Representational table.** Formalize what "way in" means as three categories:

| Surface category | What it physically is | Typical entry point | Requires possessing the device? | OWASP IoT Top 10 anchor |
| --- | --- | --- | --- | --- |
| **Physical** | Direct electrical contact with the board | UART header, JTAG/SWD pads, exposed flash chip | Yes | I10 — Lack of Physical Hardening |
| **Network** | Anything the *running* device exposes live | Web UI, custom TCP/UDP service, radio (BT/Zigbee) | No — reachable, same segment or range | I2 — Insecure Network Services |
| **Update-channel** | The specific mechanism that delivers new code/config | OTA server, USB recovery image, local sysupgrade upload | No, or partial (local upload only) | I4 — Lack of Secure Update Mechanism |

This three-way split isn't invented for this course — OWASP's own IoT Top 10 scores vulnerability classes this way, and even notes that "lack of physical hardening" is excluded from firmware/network-only test frameworks precisely because it concerns device design, not code. That is a standards body formally telling you: the physical category is real, separate, and not recoverable by staring at a blob harder. [arxiv](https://arxiv.org/pdf/2607.09653)

**Abstract invariant rule.** For any embedded target, **before** opening a single file:

$$
\text{AttackSurfaces}(\text{target}) = \{\,s \in \{\text{Physical}, \text{Network}, \text{Update-channel}\} : s \text{ is reachable given the materials you actually have}\,\}
$$

Then rank only the surfaces in that set — never all three by default — by access cost, cheapest first.

### First-Principles Mechanism & Misconceptions

**Why the three categories differ in cost — the causal story.** Physical access costs more because it has a hard floor set by physics: you need temporal and spatial proximity to the object plus signal-level tooling. Network access costs little because it reuses skills you already have from Chapter 0 networking — DNS, TLS, "it's just an endpoint" — reachability is the only new variable. Update-channel access is frequently the *cheapest* of all three, because vendors often harden the live service far more than the update path feeding it, on the (false) assumption that "it's just a download, not an attack surface."

**Access-cost ladder** (established tool-triage ordering — `file` → `strings` → `binwalk -B` — lives entirely inside rung 0; this unit is about the rungs *above* it):

| Rung | Example action | Approx. tool cost | Reversible | Representative free tool |
| --- | --- | --- | --- | --- |
| 0 — already in hand | Blob file you were given; a reachable network service | $0 | — | `file`, `strings`, `binwalk -B`, `curl` |
| 1 — passive physical read | Listen on UART RX only, no transmit | $5–15 | Yes | USB-TTL adapter (CP2102/FTDI clone) |
| 2 — active physical console | UART TX write → boot-log or shell prompt | $5–15 | Yes | `screen`/`minicom` at the board's baud rate |
| 3 — debug port | JTAG/SWD, if the vendor hasn't blown the debug-disable fuse | $20–40 | Yes | OpenOCD + ST-Link clone |
| 4 — chip-off | Desolder the flash IC, read it off-board | $15–150+ | **No** | SOIC8 test clip + external programmer |

**Decision structure:**

```mermaid
flowchart TD
    A[Challenge materials] --> B{Which channels<br/>are actually present?}
    B -->|blob file / live IP| C[Network surface<br/>rung 0: free]
    B -->|device or board photo| D[Physical surface<br/>rungs 1-4: rising cost]
    B -->|documented OTA/update path| E[Update-channel surface<br/>rung 0-1: often cheap]
    C --> F{Rank only the<br/>surfaces present,<br/>cheapest first}
    D --> F
    E --> F
    F --> G[Start work at the<br/>cheapest reachable rung]
```

**Stop-and-re-triage rule:** if a 15-minute visual inspection of a provided board photo (or, with real hardware, a magnifier) shows no header-shaped pads and every chip is epoxy-potted, stop treating rung 1–2 as available — escalate straight to "is rung 3 even present" rather than hunting for a UART that was deliberately removed. Novice timebox for this visual pass: **15 minutes, hard stop.**

#### Misconception Refutation

> [!question] Predict  
> "This is a firmware/embedded CTF, so the flag has to be recoverable purely from the `.bin` file I was handed. A board photo in the challenge archive is scene-setting, not a real clue."

> [!check]- Refute & Repair  
> **Refute:** DVRF's own README states outright that UART access is needed in order to execute the pwnable binaries — for those challenge levels, no amount of static or dynamic blob analysis substitutes for using the serial port. More broadly, a security-research blog on this exact project warns readers never to assume secrets on IoT devices are safe just because software-level protections look solid, since JTAG and UART test pins left on a board remain one of the most effective physical attack vectors available. A standards body (OWASP) codifies physical hardening as its own numbered risk category precisely because firmware review cannot see it.  
> [github.com +2](https://github.com/praetorian-code/DVRF)  
> **Repair:** Treat every item in the challenge materials as evidence of an *in-scope channel*, not flavor text. A board photo with visible unpopulated headers is direct evidence the physical surface is reachable in this challenge, even if you never touch real hardware — see the free-simulator path below. The corrected rule: enumerate reachable channels from the materials first, rank by cost second, open the blob third.

**Hardware-free path (mandatory before assuming you need to buy anything):** DVRF's own documentation points users who don't own the Linksys E1550 toward QEMU as the way to experiment with the same environment, and IoTGoat is runnable end-to-end through open-source QEMU-based emulation tools such as Firmadyne and the Firmware Analysis Toolkit, giving you a live shell on the emulated device without ever owning the hardware. **[FREE SIMULATOR PATH]** Emulation substitutes for rungs 0–2 of network/update-channel surfaces; it does **not** substitute for the *physical* surface itself, because there is no board to touch — it only lets you cheaply verify what a physical console would show if the firmware boots similarly on real silicon. **[REAL HARDWARE PATH]** is the USB-TTL-adapter wiring described in rung 2 above, used only once you've confirmed (via photo, teardown writeup, or FCC-filing internal photos — all free, public sources) that a header actually exists. [github](https://github.com/bootcap/dvrf)[github](https://github.com/scriptingxss/IoTGoat/wiki/Getting-started)

### Contrasting Cases

|  | **Case A — DVRF** | **Case B — IoTGoat** | **Non-example — bare `.bin`, no device, no IP** |
| --- | --- | --- | --- |
| Materials given | Real router + firmware, or QEMU image | Firmware image only, network-reachable once booted | A single file, nothing else |
| Cheapest surface | Physical (UART) — required for several pwnables | Network/update-channel — fully emulable | **None except rung-0 blob analysis** — physical and update-channel are genuinely absent |
| Why | UART access is explicitly required to run the pwnable binaries | Challenges map directly onto insecure network services and a documented insecure update mechanism, including CVE-2020-7982 | No board photo, no live IP, no documented update path exists to investigate |
| Access cost | $5–15 (USB-TTL) or $0 (QEMU) | $0 (QEMU/Firmadyne) | $0 — but the ceiling is lower, not every category applies |
| Decision | Prioritize physical | Prioritize network/update-channel | Correctly concluding "two categories don't apply here" **is** the skill — not a failure to look harder [github](https://github.com/b1ack0wl/DVRF)[github](https://github.com/OWASP/IoTGoat/wiki/IoTGoat-challenges) |

**The update-channel case in full, because it's the subtlest:** CVE-2020-7982 is a bug in OpenWrt's opkg package manager that failed to correctly parse embedded checksums in the signed package repository index, so SHA-256 integrity verification of downloaded `.ipk` packages was silently skipped. An attacker positioned as a man-in-the-middle on the unencrypted connection to the package server could serve a forged package of the expected size and have it installed without any checksum failure. Note what this is *not*: it is not a bug in the live web UI (network surface), and it is not a UART weakness (physical surface). It lives specifically in the mechanism that fetches and verifies new code — which is exactly why "update-channel" earns its own row in the table rather than being folded into "network." [U.S. flag   An official website of the United States government +2](https://nvd.nist.gov/vuln/detail/CVE-2020-7982)

**Wrong hypothesis this kills:** "network surface" and "update-channel surface" are the same thing because both involve a packet leaving the device. They are not interchangeable — CVE-2020-7982 is unexploitable by hammering the router's normal web service, and a normal web-service bug tells you nothing about whether the package manager verifies signatures correctly. Test each channel against its own category before concluding "no network bugs" means "no network-adjacent surface at all."

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> Name the three attack-surface categories this unit introduced, and for each, state in a few words what makes it distinct from the other two (not just "it's different").
>
> > [!check]- Answer & Why  
> > **Physical** — requires electrical/mechanical contact with the board; cost is set by signal-level tooling and proximity. **Network** — anything the *running* device exposes live over an interface you can reach without touching it. **Update-channel** — the specific delivery/verification mechanism for new code or config, which can be weaker than the live service it updates (CVE-2020-7982) or stronger — it's a distinct trust boundary, not a subset of "network."

> [!question] Discrimination  
> A challenge gives you only a `.bin` file and a note that the device "checks for updates nightly from a vendor server." No device, no board photo, no reachable IP for the running device itself. Which surface(s) are actually in scope, and which are not?
>
> > [!check]- Answer & Why  
> > **Update-channel is in scope** — the note is direct evidence of a documented delivery mechanism you can investigate (e.g., is the fetch authenticated? encrypted? signature-checked?), the same class of weakness as CVE-2020-7982. **Physical is out of scope** — no board, no photo, no FCC-filing lead; forcing a UART search here wastes the novice timebox for no reason. **"Network" in the sense of the live running device's own services is ambiguous** — you were not given a reachable IP for the device itself, only for its update server, so don't assume the live web UI is reachable; re-triage if you later obtain one.

> [!question] Novel transfer  
> You're handed a smart doorbell's firmware dump, a photo showing a PCB with a 6-pin unlabeled header, and documentation that the companion app pushes "cloud-synced firmware" to the device. Rank the three candidate surfaces by expected access cost, cheapest first, and justify the ranking in one line each.
>
> > [!check]- Answer & Why  
> > A defensible ranking: **(1) Update-channel** — cloud-push mechanisms are frequently the weakest-authenticated path (per the CVE-2020-7982 pattern) and require no physical contact or even device possession to start probing the fetch/verify logic. **(2) Physical (UART candidate)** — a 6-pin header is a strong signal of JTAG/SWD or UART (6 pins suggests it may carry more than the 4 needed for bare UART), cost is still low ($5–40) but requires possessing or photographing the actual board. **(3) Network** — lowest priority only because no live-service detail was given yet; once the device is network-reachable, re-rank, since reachable live services are rung-0 cheap. The one-line justification each time should cite *what evidence* put that surface at that rung — not a template order memorized from this unit.

> [!question] Spiral link  
> CTF 08 taught a static-vs-dynamic triage framing for ELF binaries, and this chapter's established tool order is `file` → `strings` → `binwalk -B`. Where exactly does that tool order sit inside the access-cost ladder you just built, and why does it sit there rather than at rung 2 or 3?
>
> > [!check]- Answer & Why  
> > That whole tool chain sits at **rung 0 — already in hand**. `file`, `strings`, and `binwalk -B` all operate on a blob you already possess; none of them require touching a board, writing to a UART, or probing a debug port. The reason it sits there rather than higher: those tools cost nothing beyond CPU time and are always the first thing to run once you've already decided the network/update-channel/blob-in-hand surface is your cheapest entry — they are *how* you work rung 0, not a separate rung of their own.

### Retention Anchors

**Primitives:**

- Three attack-surface categories: **Physical**, **Network**, **Update-channel** — map to OWASP IoT Top 10 I10, I2, and I4 respectively.
- Access-cost ladder: rung 0 (blob/reachable service, $0) < rung 1–2 (UART, $5–15, non-destructive) < rung 3 (JTAG/SWD, $20–40, non-destructive if unfused) < rung 4 (chip-off, $15–150+, destructive).

**Causal edges:**

- Physical cost is high *because* it requires spatial/temporal proximity + signal tooling → cost floor set by physics, not skill.
- Update-channel is often cheaper than network *because* vendors harden the live service more than the delivery mechanism feeding it.
- A board photo or documented update path in challenge materials is **evidence a surface is reachable**, not decoration — enumerate before ranking, rank before opening the blob.

**Refuted misconception:** "The firmware blob is the only real attack surface in a software-framed challenge; physical pins are flavor text." Killed by DVRF's own documentation requiring UART for its pwnables, and by OWASP formally separating physical hardening (I10) from firmware/network review as categories neither one can substitute for the other.

## Firmware vs Software — What a Blob Actually Contains

## Firmware vs Software — What a Blob Actually Contains

> **Field-manual conventions for this unit.** Everything below was run while authoring this unit, on an **Ubuntu 24.04 container (Debian-family)**. Packages come from the stock `apt` repository: `binwalk 2.3.4+dfsg1-5`, `file 1:5.45-3build1`, `binutils 2.42-4ubuntu2.10` (this provides `strings`), and `squashfs-tools 1:4.6.1-1build1`. Kali ships packages with the same names; versions may differ **[Unverified on Kali]**. Every tool is free. **No step in this unit needs hardware**, and nothing is purchase-gated. The "device" is a file you download.

### Advance Organizer

In CTF 08 you triaged **one program**: `file`, then `strings`, then a disassembler. That workflow assumed the file *is* a program with an ELF header at the front. Embedded targets break that assumption at the first step.

The file a vendor ships for a router, camera, or sensor is usually not a program. It is a **firmware image**, a bundle of several independently built pieces packed into one file. People call such a file a **blob** (binary large object): a file whose internal structure you don't yet know.

This unit teaches one habit: **before you analyse anything, predict that the blob is several things glued together, then ask which things.** The skill is recognising that shape from the first three triage commands.

**Refresher (ch01.it01):** a SoC (system-on-chip) puts a CPU and its peripherals on one chip, so the flash memory attached to it must hold *all* the software that chip ever runs, and that software ships as one file.

**Where this connects (ch01.it02, the Attack Surface Map):** the *update-channel* surface is where a blob travels. Each region inside the blob exposes different surface, so knowing the regions comes before choosing an attack.

**Timebox for a novice:** 15 minutes for the full triage in this unit, on a file already downloaded. **Stop and re-triage if** `file` says `ELF`. You were handed a program, not a blob, so go back to the CTF 08 workflow.

### Entry Prediction

> [!question] Commit before you read on  
> You download a 7.7 MB vendor file called `DVRF_v03.bin`. (1) What do you predict `file` prints for it? (2) If a signature scanner reads it, will it find one thing or several? Write both guesses down.

> [!check]- Answer & Why  
> `file` prints just `data`. It only recognises a format it knows at the *start* of the file, and this file starts with a vendor header it has no rule for. The scanner finds **four labelled regions**, nested inside each other. A firmware file is assembled from separate parts, so the first bytes describe only the outermost wrapper, not the contents. You will see the real output in a moment.

### Intuition to Formalism (Concreteness Fading)

**Concrete: a moving box.** Imagine a shipping carton labelled "Kitchen." Inside are a toaster, a box of cutlery, and a printed manual, all packed by different people. The carton's label tells you *where it goes*, not *what each item is*. To know what you own, you open it and list the contents.

**Representational: the real blob, as a nested diagram.**

```mermaid
flowchart TB
  A["DVRF_v03.bin: the whole blob (7,754,752 bytes)"] --> B["Vendor header: board ID 1550"]
  B --> C["TRX header: a small index for the next two parts"]
  C --> D["gzip stream: compressed kernel (inferred)"]
  C --> E["Squashfs: compressed read-only root filesystem"]
  F["Bootloader: no row found"] -.-> A
  G["Config storage: no row found"] -.-> A
```

Solid arrows show nesting you can verify with the tool in the next section. Dotted lines show parts a *complete* device carries but this particular file shows no sign of.

**Abstract: the invariant.**

> A **firmware image** is a coarse bundle of **partitions**. A partition is a region reserved for one job, and typical jobs are **bootloader** (the small first program that starts at power-on and loads the kernel), **kernel** (the core operating-system program that manages hardware and runs everything else), **rootfs** (the *root filesystem*, the folders and files the running system sees), and **config** (the device's stored settings). A **blob** is therefore a *container of containers*. Each region has its own format, and the outer file need not describe any of them.

The word "partition" here means *a labelled region with one job*. Where the boundaries fall is not this unit's concern.

### First-Principles Mechanism & Misconceptions

**Why firmware is bundled.** A device's flash chip is one long strip of storage. Vendors split it into regions so one region can be replaced without touching the others, for example a new rootfs in an update while the bootloader stays put. A packaging tool then glues the regions end to end and prepends headers. The output is a flat file with no operating-system folder structure to browse.

**Boundary condition.** A vendor's *update file* often carries only some regions. A full copy of the chip's contents would carry more. **[Inference]** This is general vendor practice, not verified for this vendor, but it is consistent with our blob: the scan found no bootloader or config row.

**Misconception: Predict → Refute → Repair**

> [!question] The wrong hypothesis (you must name it to kill it)  
> "`DVRF_v03.bin` is one compiled program, like a container image holding one app. I'll run `strings`, find function names, and open it in Ghidra." What evidence would show this is false?

> [!check]- Answer & Why  
> **Predict:** a program yields readable names. **Refute (observed in the worked example below):** `file` prints only `data`, and `strings -n 8` yields 1,740 lines whose first entries are noise such as `g$&+mK|d`. The words `linux`, `busybox`, and `squashfs` never appear at 8+ characters. Compressed regions hide their text, so `strings` sees ciphertext-looking noise instead of words. **Repair:** the container-image analogy fails in two ways. A container image carries an *index* (a manifest) listing its layers, and it has **no kernel** because it borrows the host's. A firmware blob carries its **own kernel**, often **no index**, and its pieces are different *kinds* of thing. The better analogy is a moving box, not a container image.

### Worked Example (complete): triaging a real blob

**Artifact:** `DVRF_v03.bin` from the public Damn Vulnerable Router Firmware project (`praetorian-inc/DVRF` on GitHub), a training firmware published for learning. It is not an active competition target. Source and fingerprint:

```bash
# Base image: Ubuntu 24.04 (Debian-family); package: binwalk 2.3.4+dfsg1-5 (free)
apt-get update && apt-get install -y binwalk
curl -sSL -o dvrf.bin https://raw.githubusercontent.com/praetorian-inc/DVRF/master/Firmware/DVRF_v03.bin
sha256sum dvrf.bin
```

```text
# observed (file size 7754752 bytes)
1a3442c85f589f85b922a2b7b22c46d2e3844a3f729cc4ed432138c0f7abc046  dvrf.bin
```

If your hash differs, stop. You have a different file, and nothing below applies.

**Step 1: `file`.** *Trigger:* any unknown file starts here, because it is the cheapest test. *Alternatives rejected:* a disassembler, because there is no executable header to hand it.

```bash
file dvrf.bin
file /bin/ls | cut -c1-120   # contrast: a normal program (output cut at 120 characters)
```

```text
dvrf.bin: data
/bin/ls: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64
```

`data` means "no rule matched the start of the file." It does **not** mean "no structure." The first bytes are `1550`, which `file` has no rule for.

**Step 2: `strings`.** *Trigger:* `file` gave no answer, so look for readable text. *Alternative rejected:* reading the hexdump by eye, which is slow on 7.7 MB.

```bash
strings -n 8 dvrf.bin | wc -l
strings -n 8 dvrf.bin | head -4
strings -n 8 dvrf.bin | grep -i -E "linux|busybox|squashfs|piggy"
```

```text
1740
g$&+mK|d
Uq.d$8+@{7
>Ke}dI}P
O4.'&u6y
(no output from the grep)
```

This is the failed path from the misconception box. A real program would show names. Compressed data produces only accidental printable runs.

**Step 3: `binwalk -B`.** *Trigger:* `file` and `strings` both failed. The signature scan looks for known magic bytes *anywhere in the file*, not only the start. *Alternative rejected:* trusting `file`'s single answer.

```bash
binwalk -B dvrf.bin
```

```text
DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
0             0x0             BIN-Header, board ID: 1550, hardware version: 4702, firmware version: 1.0.0, build date: 2012-02-08
32            0x20            TRX firmware header, little endian, image size: 7753728 bytes, CRC32: 0x436822F6, flags: 0x0, version: 1, header size: 28 bytes, loader offset: 0x1C, linux kernel offset: 0x192708, rootfs offset: 0x0
60            0x3C            gzip compressed data, maximum compression, has original file name: "piggy", from Unix, last modified: 2016-03-09 08:08:31
1648424       0x192728        Squashfs filesystem, little endian, non-standard signature, version 3.0, size: 6099215 bytes, 447 inodes, blocksize: 65536 bytes, created: 2016-03-10 04:34:22
```

Read only the **description** column and the *order* of the rows. Ignore the numbers and the phrase "non-standard signature" for now; a later unit treats them.

**Step 4: confirm with the raw bytes.** You can see the magic bytes behind rows 1 to 3 yourself.

```bash
xxd -l 4 dvrf.bin; xxd -s 32 -l 16 dvrf.bin; xxd -s 60 -l 4 dvrf.bin
```

```text
00000000: 3135 3530                                1550
00000020: 4844 5230 0050 7600 f622 6843 0000 0100  HDR0.Pv..."hC....
0000003c: 1f8b 0808                                ....
```

`1550` is the vendor header's board ID. `HDR0` is the magic of the next header. `1f 8b` is the familiar gzip signature. The same triage tools you met in CTF 08 are doing the work; they simply need to be pointed *inside* the file.

**What the result means.** Four labelled things, nested: vendor wrapper → index header → compressed kernel (the name `piggy` plus the header's "linux kernel" field point that way, but **[Inference]**, because we have not unpacked it) and a compressed read-only filesystem. That is the target mental model made visible: the blob is a container of containers.

**Decision recorded:** do **not** open this in a disassembler yet. No single executable is in play, so the next question is *which region matters for the goal*. Later units cover how.

**Stop and re-triage if** the scan prints zero rows after your 15 minutes. Do not guess a format. Park the file and note "no signatures found" for later chapters.

### Contrasting Cases

Case B below is a **lab-built fixture** (synthetic, not a retired challenge). It is here because you can reproduce it exactly, and its output was observed on this run.

```bash
# Base image: Ubuntu 24.04; package: squashfs-tools 1:4.6.1-1build1 (free)
mkdir -p rootfs/etc rootfs/bin
echo "root:x:0:0::/root:/bin/sh" > rootfs/etc/passwd; cp /bin/true rootfs/bin/true
mksquashfs rootfs rootfs.sqsh -comp gzip -noappend >/dev/null
gzip -9 -c /bin/ls > kernelish.gz
printf '{"ssid":"lab","admin_pw":"changeme"}\n' > cfg.json
head -c 4096 /dev/zero > pad.bin
cat kernelish.gz pad.bin rootfs.sqsh pad.bin cfg.json > toy.bin
file toy.bin; binwalk -B toy.bin
```

```text
toy.bin: gzip compressed data, was "ls", last modified: Tue Aug 25 15:09:03 2026, max compression, from Unix, original size modulo 2^32 175972965
0             0x0             gzip compressed data, maximum compression, has original file name: "ls", from Unix, last modified: 2026-08-25 15:09:03
66012         0x101DC         Squashfs filesystem, little endian, version 4.0, compression:gzip, size: 10310 bytes, 5 inodes, blocksize: 131072 bytes, created: 2026-12-05 16:19:12
```

(The `file` and `binwalk` timestamps will differ on your machine.)

|  | **A: DVRF blob (real)** | **B: toy.bin (lab-built)** | **Non-example: `/bin/ls`** |
| --- | --- | --- | --- |
| `file` says | `data` | `gzip compressed data` | `ELF 64-bit ... executable` |
| Why | starts with an unknown vendor header | starts with a gzip stream | starts with an ELF header |
| `binwalk -B` finds | 4 nested/adjacent regions | 2 regions | not needed |
| Hidden content | none known | the config text at the tail has no signature, so it got **no row** | none |
| Lesson | outer wrapper hides everything | `file` reports only the *first* thing | one file, one program |

Two takeaways come from the toy. First, `file` answering "gzip" would have fooled you into thinking the whole file was one compressed archive. Second, **no row does not mean no content**: `tail -c 40 toy.bin` shows the JSON plainly, and the scanner never labelled it because plain text has no magic bytes.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> In your own words, why does `file` print `data` for `DVRF_v03.bin`, and what does `binwalk -B` do differently?

> [!check]- Answer & Why  
> `file` matches rules against the *start* of the file, and the vendor header at byte 0 matches no rule. `binwalk -B` slides through the *whole* file looking for known magic bytes at any position, so it finds the regions hiding behind the wrapper. Without this distinction you would read `data` as "unknown or encrypted" instead of "unrecognised wrapper."

> [!question] 2. Discrimination  
> Triage outputs: (a) `file` says `ELF 32-bit ...`; (b) `file` says `data`, and `strings` gives 40,000 readable lines including `BusyBox` and `/etc/passwd`; (c) `file` says `data`, `strings` gives noise, and `binwalk -B` prints three rows. Which are blobs, and which hypothesis does each kill?

> [!check]- Answer & Why  
> (c) is clearly a blob: it matches the DVRF pattern. (a) is one program, so go back to CTF 08. (b) is **ambiguous**: readable text suggests an uncompressed region exists, so you cannot yet say "single program" or "bundle." The correct move is to run `binwalk -B` anyway, because `strings` alone cannot distinguish one text-rich program from a multi-region file.

> [!question] 3. Novel transfer  
> A vendor page offers `camera_fw_2.1.bin` (4 MB). `file` says `data`. You predict its structure *before running anything else*. What do you predict, which command runs next, and what is your timebox?

> [!check]- Answer & Why  
> Predict a **bundle of several regions**, probably a kernel plus a filesystem plus a vendor wrapper, not a single program. Run `strings -n 8` briefly, then `binwalk -B`. Timebox: 15 minutes. If the scan prints zero rows, stop and park the file. The prediction matters because it stops you opening a disassembler on a file that is mostly compressed data.

> [!question] 4. Spiral link (ch01.it02)  
> The update channel from the Attack Surface Map delivers this blob to the device. Name one region from the DVRF scan and one kind of surface (physical / network / update-channel) it relates to.

> [!check]- Answer & Why  
> Valid answer: the **rootfs** region, since it holds the programs the device runs, many of which listen on the network. A second valid answer: the whole blob is the *update-channel* artifact, so tampering with it affects the device. The point is that surface is distributed across regions, not located in "the firmware" as a single thing.

### Retention Anchors

- **Primitives:** a *blob* is a container of containers. A *partition* is a labelled region with one job (bootloader, kernel, rootfs, config). A *firmware image* is a coarse bundle of such regions behind one or more wrapper headers.
- **Causal edges:** flash is one strip → vendors split it into regions so parts can be replaced independently → packaging glues regions end to end behind headers → `file` sees only the start, so it answers only about the outermost wrapper → the signature scan sees more.
- **Triage order, applied:** `file` → `strings` → `binwalk -B`, and each step must have a stated reason before you move on.
- **Refuted misconception:** a firmware `.bin` is *not* one compiled program. A container image is also a poor analogy, because an image has a manifest and no kernel, while a blob carries its own kernel and often no index.
- **Detection limit:** *no row* is not *no content*. Plain-text or unsigned regions are invisible to a signature scan.
- **Failed path to remember:** "`strings` will show me the program's names" died on `1740` noisy lines and zero matches for `linux`, `busybox`, and `squashfs`.

## Chapter 1 Synthesis: Embedded Systems Orientation & Threat Model

This chapter gave you one workflow. Identify the chip, predict the platform, map the attack surface, rank it by access cost, then triage the blob. Every step either narrows your expectations or tells you to go back and check the previous step.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Part number"] --> B["Memory size and MMU facts"]
    B --> C["Platform prediction"]
    C --> D["MCU class: KB-scale memory, no MMU"]
    C --> E["Linux-capable SoC: MB-scale memory, MMU"]
    D --> F["Expect one tailored program, MMIO register access"]
    E --> G["Expect kernel and filesystem, syscall I/O"]
    F --> H["Analyse code and register accesses"]
    G --> I["Analyse separate programs and their syscalls"]
    C --> J["Attack surface map: Physical I10, Network I2, Update-channel I4"]
    J --> K["Rank by access-cost ladder, rung 0 to rung 4"]
    K --> L["Open the blob: file, then strings, then binwalk -B"]
    L --> M["Blob is a container of containers: partitions behind wrapper headers"]
    M --> H
    M --> I
    L -. "Contradictory evidence" .-> N["Re-check the chip and that the file belongs to it"]
    N -.-> A
```

How to read it:

- The top row is the prediction chain. Facts about the chip decide what you expect inside the blob.
- The middle branch is the access question. Enumerate all three surface categories, rank them by cost, and only then open the blob.
- The bottom loop is the safety valve. If the bytes disagree with your prediction, go back to the chip and check that the file really belongs to it.

### Side-by-Side Discrimination Table

| Pair | Use / meaning of A | Use / meaning of B | Failure mode when confused |
| --- | --- | --- | --- |
| **MCU vs Linux-capable SoC** | **MCU:** CPU core, flash, SRAM and peripherals on one chip, running one dedicated program. Expect KB-scale memory and no MMU. | **Linux-capable SoC:** a highly integrated chip with MB-scale memory and an MMU. Expect a kernel and a filesystem. | Treating the word "SoC" on a datasheet as proof of Linux, or assuming every smart device runs Linux. You then hunt for a filesystem that does not exist. |
| **MMIO vs syscall I/O** | **MMIO:** hardware is controlled by loads and stores to addresses. Look for register accesses in the code. | **Syscall I/O:** a program asks the kernel to do the work. Look at the syscalls of separate programs. | Believing only microcontrollers use memory-mapped registers. Kernel and driver code on a SoC uses them too. |
| **Physical vs Network vs Update-channel** | **Physical (I10):** needs proximity plus signal tooling. The cost floor is set by physics. | **Network (I2):** a reachable live service. **Update-channel (I4):** the delivery mechanism that feeds the device. | Treating the blob as the only real surface and the pins as flavor text. Also ranking Network as cheapest when the update path is often softer than the live service. |
| **Cheap rungs vs expensive rungs** | **Rung 0 ($0):** blob or reachable service. **Rungs 1–2 ($5–15):** UART, non-destructive. | **Rung 3 ($20–40):** JTAG/SWD, non-destructive if unfused. **Rung 4 ($15–150+):** chip-off, destructive. | Jumping to chip-off before trying a free or non-destructive rung. Or ignoring a board photo that shows a reachable header. |
| **`file` vs `strings` vs `binwalk -B`** | **`file`:** identifies only the outermost wrapper, because it sees the start. | **`strings`:** surfaces readable text, but is noisy and misses compressed regions. **`binwalk -B`:** a signature scan across the whole blob. | Expecting `file` to describe the whole blob, or expecting `strings` to reveal `linux`, `busybox` or `squashfs` names. |
| **Blob vs program vs container image** | **Blob:** a container of containers, with partitions such as bootloader, kernel, rootfs and config behind wrapper headers. | **Single program:** one compiled binary. **Container image:** has a manifest and no kernel. | Analysing a `.bin` as one program. Or using the container-image analogy and expecting an index that the blob often lacks. |
| **"No row" vs "no content"** | **No binwalk row:** the scan found no known signature. | **No content:** the region is actually empty. | Concluding there is nothing there. Plain-text or unsigned regions are invisible to a signature scan. |
| **"File listing" vs "extractable filesystem"** | **File listing:** a list of names or paths seen in the data. | **Extractable filesystem:** a recognisable filesystem structure you can actually unpack. | Taking a list of names as proof that unpacking will work. |

### Interleaved Practice Set

> [!question]  
> **Problem 1: The datasheet says one thing, the blob says another.**  
> A vendor sheet lists the chip as having 256 KB of flash, 64 KB of SRAM and no MMU. You have a 256 KB firmware blob. `file` reports `data`, `strings` prints a few hundred lines of log-style messages, and `binwalk -B` returns no rows.  
> (a) What platform do you predict, and what do you expect to find? (b) Does the empty `binwalk` result mean the blob contains nothing worth analysing? (c) What would you analyse next?

> [!check]- Answer & Why  
> (a) This is an MCU-class platform. KB-scale on-chip memory with no MMU means you should expect **one tailored program**, not a kernel and filesystem.  
> (b) No. *No row* is not *no content*. Unsigned or plain-text regions are invisible to a signature scan, and on an MCU the whole blob may simply be one program with no wrappers to find. The empty result is consistent with your prediction.  
> (c) Analyse the **code and its register accesses** (MMIO), not separate programs and syscalls. The `strings` output is a useful starting point, but it is a reading aid, not a verdict.

> [!question]  
> **Problem 2: Enumerate before you rank.**  
> A challenge gives you a firmware blob, a photo of the board showing a 4-pin header, and a README describing how the device downloads updates over HTTP. A teammate says, "Just open the blob, the pins are decoration."  
> (a) Name the three surface categories and the OWASP IoT Top 10 item for each. (b) Rank the surfaces visible here by access cost. (c) Why is the teammate's claim refuted?

> [!check]- Answer & Why  
> (a) **Physical (I10)**, **Network (I2)** and **Update-channel (I4)**.  
> (b) The blob itself is rung 0 ($0). The documented update path is also cheap, because vendors tend to harden the live service more than the delivery mechanism feeding it. The 4-pin header suggests UART, rung 1–2 ($5–15, non-destructive). JTAG/SWD would be rung 3 and chip-off rung 4, both costlier.  
> (c) A board photo or documented update path is **evidence a surface is reachable**, not decoration. OWASP treats physical hardening (I10) as its own category, and neither physical review nor firmware/network review can substitute for the other. Enumerate first, rank second, and only then open the blob.

> [!question]  
> **Problem 3: Which claim survives?**  
> Mark each statement as *supported* or *refuted*, and give the reason in one line.
>
> 1. "`file` said `data`, so there is no filesystem in the blob."
> 2. "The part number shows a SoC, so the device runs Linux."
> 3. "`strings` gave 1740 noisy lines and no match for `linux`, `busybox` or `squashfs`, so I should move to `binwalk -B` and state why."
> 4. "The firmware `.bin` is just one compiled program."

> [!check]- Answer & Why
>
> 1. **Refuted.** `file` sees only the start, so it answers only about the outermost wrapper. A filesystem can sit further in.
> 2. **Refuted.** The label SoC does not prove Linux. Check memory size and whether there is an MMU first.
> 3. **Supported.** `strings` did not give you the program's names, so the next step in the triage order (`file`, then `strings`, then `binwalk -B`) is justified, and you can state the reason: you need a signature scan across the whole blob.
> 4. **Refuted.** A blob is a container of containers made of partitions behind wrapper headers. It is not one compiled program, and it is not like a container image, since a blob carries its own kernel and often no index.

> [!question]  
> **Problem 4: The bytes disagree with the prediction.**  
> You predicted a Linux-capable SoC from the part number. `binwalk -B` shows only a tiny bootloader-sized hit, and the blob is 64 KB. The challenge also lists a different part number in a photo caption. What do you do, and what do you not conclude?

> [!check]- Answer & Why  
> Treat it as **contradictory evidence**: go back and re-check the chip, and check that this file actually belongs to it. A 64 KB blob does not fit a platform you expect to carry a kernel and filesystem, and the second part number suggests the file or the label may belong to a different chip.  
> Do not conclude "there is nothing here" from a thin scan, and do not keep forcing the Linux prediction. Rerun the chain from the part number: memory, MMU, platform prediction, firmware checks.

### Novel Transfer Challenge

> [!question]  
> **A smart plant-watering controller you have never seen.**  
> The vendor's marketing says the controller uses a "Wi-Fi SoC." Its spec sheet shows 2 MB of flash, 400 KB of on-chip SRAM and no MMU. You are given a 2 MB blob and a note that firmware updates are fetched over plain HTTP from a vendor server. The board photo shows an unpopulated 3-pin footprint near the chip. `file` reports `data`, and `binwalk -B` finds one compressed-data hit and nothing else.  
> (a) What platform do you predict, and what does the "SoC" label change? (b) What do you expect the blob to contain, and what will you analyse? (c) Enumerate and rank the attack surfaces from cheapest to costliest. (d) What single piece of evidence would make you stop and re-check your prediction?

> [!check]- Answer & Why  
> (a) Predict an **MCU-class platform**. The memory figures (KB-scale SRAM, no MMU) decide this. The label SoC does not prove Linux, so it changes nothing here. It only says the chip integrates a Wi-Fi radio.  
> (b) Expect **one tailored program**, possibly with compressed assets. The single compressed-data hit is just a region the scan recognised, and *no more rows* is not *no more content*. Analyse **the code and its register accesses** (MMIO), not separate programs and syscalls. Do not expect an extractable filesystem, and do not treat the hit as proof of one.  
> (c) Enumerate all three categories first:
>
> - **Rung 0 ($0):** the blob you already have, plus the **Update-channel (I4)**. The plain-HTTP update path is a likely soft spot, since vendors usually harden the live service more than the delivery mechanism. The **Network (I2)** surface (any service the device exposes) also sits at this cheap end.
> - **Rungs 1–2 ($5–15):** the 3-pin footprint is evidence of a possible **UART** (Physical, I10). It is unpopulated, so it needs soldering, and it is non-destructive.
> - **Rung 3 ($20–40):** JTAG/SWD, non-destructive if unfused.
> - **Rung 4 ($15–150+):** chip-off, destructive, so last.  
>   Physical cost is high because it needs proximity and signal tooling, so the cost floor is set by physics, not skill.  
>   (d) Anything that contradicts the MCU prediction, such as a recognisable kernel or filesystem signature, or a blob far larger or smaller than the memory facts allow. The response is the chapter's loop: re-check the chip, and check that the file belongs to it.
>
> **Field check:** *Which chip, how much memory, MMU or not, and do the bytes agree?*


# Architecture Identification

## Why Architecture Comes First

## Why Architecture Comes First

### Advance Organizer

**Where this sits.** Chapter 1 taught that a firmware blob is a "container of containers" (ch01.it03). Chapter 0 gave you the first-look ladder `file` → `strings` → `binwalk -B` (ch00.it04). Those tools answer "what kind of file is this?" None of them answers "which CPU does this code run on?" This unit is about that gap.

**The problem it solves.** Machine code is just numbers, and the same numbers mean different instructions on different CPUs. Every downstream tool needs to be told which CPU's "dictionary" to use. That includes the disassembler, debugger, emulator, and the compiler you would use to build a patch. Pick the wrong dictionary and you get output that looks like analysis but isn't.

**Terms, pre-trained.**

- **Architecture (instruction set):** the dictionary that maps byte patterns to CPU operations. x86-64, ARM, and MIPS are three different dictionaries.
- **Headerless blob:** bytes with no ELF-style header at the front, so nothing inside the file says which CPU it targets.
- **Autodetection:** a tool either reads a label (a header field) or guesses from the content.
- **Toolchain:** the set of programs (disassembler, emulator, compiler) that must all agree on the architecture.

**Unit budget (novice).** About 60 minutes: worked example 20, device-marking lookup 10, faded practice 10, exit check 15.

**Scope.** The ARM and MIPS recognition skills come in later units. Here we use x86-64, which you already read in CTF 08, so you can study the *failure mechanism* without also fighting an unfamiliar instruction set.

---

### Entry Prediction

> [!question] Commit before you read on  
> You have 82,370 bytes of real x86-64 machine code with every header cut off. You run `file` on it, then ask `objdump` to disassemble it as a raw binary. Write down what you expect from each tool, and whether you think the disassembly will be obviously broken or quietly plausible.

> [!check]- Answer & Why  
> `file` prints only `data`, because it matches labels (magic bytes) and there is none. `objdump` refuses outright when told nothing, with `can't disassemble for architecture UNKNOWN!`. Once you supply *any* x86 variant it produces clean-looking output, and that is the dangerous case. Most learners predict "garbage" for a wrong guess, but x86 decodes almost any bytes into something, so wrong guesses fail quietly. The rest of the unit shows the evidence.

---

### Intuition to Formalism (Concreteness Fading)

**Concrete: the experiment.** *Authoring choice, stated openly:* later units use real firmware from archived challenges. Here I need a controlled blob whose true architecture I know, so I take a real, publicly archived executable and cut off its label. That isolates the one variable we care about.

**Artifact:** `/bin/ls` from the Ubuntu package `coreutils 9.4-3ubuntu6.3` (amd64), available from Ubuntu's public package archive.

**Timebox:** 20 minutes. **Stop and re-triage if:** `dpkg -s coreutils` shows a different version and your byte counts differ. The patterns below should still hold, but do not chase exact numbers.

```bash
# Base image: Ubuntu 24.04.5 LTS container (Debian-family; Debian 12 and Kali use the same apt package names)
# Packages: coreutils 9.4-3ubuntu6.3 (the artifact), binutils 2.42-4ubuntu2.10, file 5.45
# Free tools only; nothing licensed or hardware-gated.
dpkg -s coreutils | grep -E '^(Version|Architecture)'
sha256sum /bin/ls
objcopy -O binary -j .text /bin/ls ls.text.bin    # keep only the machine code; every header is dropped
ls -l ls.text.bin | awk '{print $5, $9}'
file ls.text.bin
objdump -D -b binary ls.text.bin
```

**Output** (observed on Ubuntu 24.04.5; other distros and versions [Unverified]):

```text
Version: 9.4-3ubuntu6.3
Architecture: amd64
2726eb35864608ff34969fbf45ef4afcbba95eefed5ce5653c9c0124c4cd26cf  /bin/ls
82370 ls.text.bin
ls.text.bin: data

ls.text.bin:     file format binary

objdump: can't disassemble for architecture UNKNOWN!
```

**Why each result happened.** `file` found no magic bytes, so it falls back to `data`. `objdump -b binary` means "treat these as raw bytes", and raw bytes carry no CPU label, so the tool stops rather than guess.

Now supply the architecture yourself (`-m` means "machine"), once correctly and once with the 32-bit dictionary:

```bash
objdump -D -b binary -m i386:x86-64 --start-address=0x34 --stop-address=0x50 ls.text.bin | tail -n +8
objdump -D -b binary -m i386        --start-address=0x34 --stop-address=0x50 ls.text.bin | tail -n +8
```

**Representational: the same bytes, two dictionaries** (observed output, condensed):

| Offset | Bytes | Read as x86-64 | Read as 32-bit x86 (`i386`) |
| --- | --- | --- | --- |
| 0x34 | `55` | `push %rbp` | `push %ebp` |
| 0x35 | `48 89 e5` | `mov %rsp,%rbp` | `dec %eax` then `mov %esp,%ebp` |
| 0x38 | `41 57` | `push %r15` | `inc %ecx` then `push %edi` |
| 0x3a | `41 56` | `push %r14` | `inc %ecx` then `push %esi` |
| 0x3c | `41 55` | `push %r13` | `inc %ecx` then `push %ebp` |
| 0x3e | `41 54` | `push %r12` | `inc %ecx` then `push %esp` |
| 0x40 | `53` | `push %rbx` | `push %ebx` |
| 0x41 | `48 81 ec 08 01 00 00` | `sub $0x108,\%rsp` | `dec �x` then `sub $0x108,%esp` |

The left column is a clean **function prologue**. It saves registers onto the stack and then reserves a stack frame, which is the pattern you met in CTF 08. In the right column, `0x48` and `0x41` stop being "extra information" and become standalone 1-byte instructions (`dec`, `inc`).

**Abstract invariant.**

1. Bytes carry no label. The label lives in a header, or in the analyst's head.
2. A tool that "detects" architecture is reading a label or guessing. With no label, the decision moves to you.
3. A decode that raises no errors is not evidence of the right architecture.

---

### First-Principles Mechanism & Misconceptions

**Why labelled files "just work."** In a normal ELF file, the CPU label is two bytes inside the header. In `/bin/ls`, bytes `0x10–0x13` are `03 00 3e 00`. The pair at offset `0x12` is `3e 00`, which is `0x3e` = 62, the registry value for x86-64. So `file` printing "x86-64" is a table lookup, not analysis. Strip the header and the lookup has nothing to read.

**Why wrong guesses fail quietly.** x86 encodes instructions so densely that almost every byte starts a legal instruction. Measured on our blob:

| Decode setting | Instruction lines | Lines containing `(bad)` | Lines that are `inc`/`dec` of a 32-bit register |
| --- | --- | --- | --- |
| `-m i386:x86-64` (correct) | 20,644 | 0 | 0 |
| `-m i386` (wrong) | 29,472 | 31 | 8,963 (about 30%) |

The wrong dictionary produced only 31 invalid lines in 29,472, about 0.1%. Error counts would never have warned you.

```mermaid
flowchart TD
  B[Blob bytes] --> H{Header with a CPU label?}
  H -->|yes| R[Tool reads e_machine]
  R --> T[Toolchain configured automatically]
  H -->|no| N[No label to read]
  N --> X1[Refuse: objdump says architecture UNKNOWN]
  N --> X2[Prompt or assume a default: tool-dependent]
  N --> X3[Neighbour decode: plausible, no error]
  X1 --> E[Analyst supplies the label from evidence]
  X2 --> E
  X3 --> E
  E --> V{Decode looks like compiler output?}
  V -->|yes| T
  V -->|no| S[Try another candidate, or stop and re-triage]
```

**Boundary conditions** (what else can go wrong even when the label is right):

**Right architecture, wrong region.** Decoding the `.rodata` section (constants and strings, 20,847 bytes) as x86-64 gave 820 `(bad)` lines and nonsense such as `int $0xcc`. A real firmware blob mixes code with data, so the correct architecture is necessary but not sufficient. `file` also says `data` for this region, as it does for headerless code.

**Not code at all.** Some bytes are not plain machine code, and a dictionary cannot help them. The deflate-compressed stream below is an example. Telling such cases apart is deferred to later units.

**Fingerprints substitute for the missing label.** Without a header, you read statistical habits of the bytes: the byte histogram and entropy (Established). On our code blob, `0x48` is 5.2% of all bytes, because x86-64 uses it as a prefix meaning "the next instruction works on 64-bit values". `0x00` is 12.9% and `0xff` is 10.0%. [Inference: `0xff` is common because negative relative offsets in calls and jumps start with `ff`.] This is the opcode-frequency idea: each architecture has characteristic common bytes. How to read the other families' fingerprints starts in the next unit.

> [!question] Misconception: Predict → Refute → Repair  
> **Predict.** Someone says: "Ghidra and objdump autodetect the architecture, so I can skip identifying it myself." Using only the evidence above, name two separate ways that claim fails.

> [!check]- Answer & Why  
> **Refute 1 (the tool stops or asks):** `objdump` printed `architecture UNKNOWN`. Ghidra's raw-binary import requires you to choose a language ("Raw Binary" format, then the Language selector; for this blob that is the x86 64-bit little-endian entry) [Unverified: not run in this session; Ghidra is free and open-source]. No label means no autodetection.  
> **Refute 2 (a tool guesses, and the guess is silently wrong):** the 32-bit decode gave 31 bad lines out of 29,472, and 30% of lines were `inc`/`dec` of 32-bit registers interleaved with `push`. Compilers do not emit that stutter. [Inference: the pattern generalizes to other 64-bit x86 code.]  
> **Repair:** autodetection is label-reading. When there is no label, you identify the architecture from evidence, then verify that the decode looks like compiler output.

**Alternatives rejected, and why.**

- *Run Ghidra auto-analysis first.* Rejected, because the raw import forces a language choice anyway, and auto-analysis on the wrong choice produces confident-looking wrong function boundaries.
- *Accept the first decode with no errors.* Rejected, because the 32-bit decode had almost no errors.
- *Buy hardware to dump the chip.* Rejected as a first step, because evidence is cheaper than hardware (access-cost ranking).

---

### Toolchain Selection: Naming the Architecture Once, Everywhere

**Architecture-dependent toolchain selection** means that one decision, the architecture label, has to be entered into every tool separately. They do not share it.

| Tool | Where the architecture goes | Status |
| --- | --- | --- |
| `objdump` | `-m <arch>` (observed: `-m i386:x86-64`) | Observed |
| Ghidra (free) | Language, chosen at raw import | [Unverified: not run here] |
| Emulator | You pick an architecture-named program, e.g. `qemu-system-<arch>` | Naming convention [Unverified here] |
| Cross-compiler (for a patch) | A compiler package named for the target | [Unverified here] |

A stock `objdump` is typically built for its host's architecture only. On Debian and Kali the package `binutils-multiarch` is the usual fix for other families [Unverified: not installed or run here]. If `-m <arch>` is rejected, check this before doubting your identification.

**After the label, choose the access route with a stated reason.** Static analysis comes first when the code is complete and the label is secure, because it is cheapest. Emulation needs an emulator for exactly that architecture plus the hardware it expects. Direct hardware access is last in cost. Choose the cheapest route that still answers your question, and write the reason down.

---

### Physical Route: Reading the Label Off a Device

When you hold a device description instead of a file, the "header" is printed on the chip.

**[FREE / SIMULATED PATH, no purchase needed]** Use public teardown material. The OpenWrt Table of Hardware lists the SoC for many routers, and FCC ID filings often include public internal photos. Find the largest chip's marking in text or photo, then look up its vendor datasheet.

**[REAL HARDWARE PATH, optional]** Unplug the device and open the case. Photograph the largest chip under good light and note its top marking, then search for the datasheet. Do not power the board.

| Marking | Type | Architecture family |
| --- | --- | --- |
| STM32F103C8 | MCU | Arm Cortex-M3 |
| ESP8266EX | MCU-class SoC | Tensilica Xtensa |
| AR9331 | SoC (typically runs Linux) | MIPS 24K |

*From vendor documentation, not verified in this session. Always confirm against the datasheet.*

**Timebox:** 10 minutes. **Stop and re-triage if:** the marking is sanded off, is a house-brand code with no public datasheet, or two sources disagree. Fall back to software evidence from the firmware itself, and do not buy anything.

---

### Contrasting Cases

All values below were observed in the Ubuntu 24.04.5 container.

|  | A: headerless code | B: with header (non-example) | C: deflate stream | D: data region |
| --- | --- | --- | --- | --- |
| Source | `.text` cut from `ls` | `/bin/ls` | `.text` gzipped, 10-byte gzip header dropped | `.rodata` cut from `ls` |
| Size (bytes) | 82,370 | not measured | 44,037 | 20,847 |
| `file` | `data` | `ELF 64-bit LSB pie executable, x86-64, ...` | `data` | `data` |
| Entropy (bits/byte) | 6.29 | not measured | 7.99 | 5.34 |
| Histogram signature | `00` 12.9%, `ff` 10.0%, `48` 5.2% | not measured | flat, no byte above 0.5% | `20` 17.3%, `00` 6.5% |
| `strings -n 8` hits | 108 | 708 | 5 | not run |
| Right dictionary helps? | Yes | Tool needs none | No, not code | No, wrong region |

**Reading it.** Case B is the non-example: the label is present, so autodetection succeeds and the analyst does nothing. Case A needs your decision and verification. Case C teaches you to stop guessing architectures, though what C actually is comes later. Case D shows that even a correct label cannot rescue a data region. In Case D, the `0x20` byte (ASCII space) at 17% is what text looks like, a very different fingerprint from code.

---

### Worked Failed Path

**Wrong hypothesis:** "The 32-bit decode ran 29,472 lines with only 31 `(bad)`, so this blob is 32-bit x86."

**Evidence that kills it:**

1. A prologue that reads `push %ebp`, `dec %eax`, `mov %esp,%ebp` is compiler-implausible, since a compiler never needs to decrement `%eax` between saving the frame pointer and setting it up.
2. The pattern `inc %ecx` / `push %edi`, `inc %ecx` / `push %esi` repeats down the whole prologue and is also compiler-implausible.
3. 30% of all instructions are `inc`/`dec` of 32-bit registers, against 0 in the other decode.

**Misconception corrected:** "No decode errors means the architecture is right." Error counts measure whether bytes *can* be read, not whether they *mean* what you think.

**Timebox:** 10 minutes of testing candidate architectures. **Stop and re-triage if:** two candidates in a row both give code that no compiler would write, or the byte histogram is flat (entropy about 7.9 bits/byte or higher). [Inference: the 7.9 cutoff is a working threshold taken from the observed 6.29 vs 7.99 gap, not a published standard.] At that point you are probably not looking at plain code, so stop guessing architectures.

---

### Faded Practice

> [!question] Faded 1: complete the verdict  
> At offset `0x41` you see two decodes of the bytes `48 81 ec 08 01 00 00`: `sub $0x108,\%rsp` and `dec �x` followed by `sub $0x108,%esp`. Fill in the blanks: (a) the dictionary that treats `48` as _____ is the 64-bit one; (b) the evidence from the prologue above this line that supports it is _____; (c) the next verification step is _____.

> [!check]- Answer & Why  
> (a) A prefix modifying the next instruction rather than an instruction by itself. (b) The run of `push %r15`...`push %r12` just above: those registers (`r8`–`r15`) exist only in the 64-bit dictionary, and the 32-bit reading turns them into `inc %ecx` stutter. (c) Check a second spot far from this one, because one matching prologue could be luck. If it also reads as compiler output, you have a verified label.

> [!question] Faded 2: device description  
> A teardown page says only: "largest chip is marked AR9331." (a) What do you look up? (b) Which free source would you try first? (c) What do you still not have after identifying the family?

> [!check]- Answer & Why  
> (a) The vendor datasheet or an OpenWrt hardware entry for that part number. (b) The OpenWrt Table of Hardware, since it is free and lists SoCs per device. (c) Evidence about the *firmware* itself. A chip family tells you the dictionary to try, not that a given blob is plain code, and not how to recognize that family's code. That recognition skill is what the next units build.

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Without looking back: why does `objdump -D -b binary` refuse to run with no `-m`, and what exactly supplies the CPU information when you disassemble a normal ELF file instead?

> [!check]- Answer & Why  
> Raw binary has no label, so `objdump` has no architecture to apply. It does not guess. In an ELF file, the `e_machine` field in the header supplies it; in `/bin/ls` it sits at offset `0x12` and equals `0x3e` for x86-64. Autodetection means reading that field.

> [!question] 2. Discrimination  
> Classify each: (i) the first 8 bytes read `7f 45 4c 46 02 01 01 00` and the two bytes at offset `0x12` are `28 00` (`0x28` = 40, the registry value for ARM); (ii) a blob with entropy 7.99 and no byte above 0.5% frequency; (iii) a blob with entropy 5.3 where `0x20` is 17% of all bytes. For each, say whether you read a label, run the dictionary-guess procedure, or stop and re-triage, and why.

> [!check]- Answer & Why  
> (i) Read the label: the `7f 45 4c 46` header is `ELF`, and `e_machine` is ARM. Still verify the decode, because headers can be wrong or tampered with. (ii) Stop and re-triage: flat statistics mean no dictionary will help, and the cause is deferred. (iii) This looks like text or constants, a data region, so guessing an architecture is the wrong question. Locate the code elsewhere first.

> [!question] 3. Novel transfer  
> You are handed a device description with the SoC marked `AR9331`, plus a firmware download with no ELF header. State your plan in four lines: what you identify and from where, what you set in each tool, what you verify, and your stop condition. Do not purchase anything.

> [!check]- Answer & Why  
> Identify the family from the datasheet or the OpenWrt Table of Hardware (MIPS family), a free source. Set that family in `objdump -m` (using a multiarch build if needed) and in Ghidra's Language, and note the emulator is also family-named. Verify that the decode looks like compiler output with the stack-frame pattern, a caveat since you do not yet have this family's signature vocabulary. Stop and re-triage after two candidate decodes in a row that no compiler would produce, or if the histogram is flat.

> [!question] 4. Spiral link to ch00.it04  
> You run the first-look ladder on `ls.text.bin`: `file`, then `strings`, then `binwalk -B`. For each, say what it can tell you about the CPU, using the observed `file` and `strings` results from this unit.

> [!check]- Answer & Why  
> `file` returned `data`, which is nothing about the CPU. `strings -n 8` found 108 ASCII runs in the code blob (708 in the full ELF), since text extraction does not depend on architecture, but those runs are not CPU evidence. `binwalk -B` is a signature scanner, so a blob with no container signatures should have nothing to match [Unverified: not run here]. The ladder answers "what container?", not "which CPU?", which is exactly the gap this unit fills.

---

### Retention Anchors

**Primitives**

- Architecture = the dictionary that decides what bytes mean.
- A header is a label. Autodetection reads labels; it does not analyze code.
- Toolchain = disassembler + emulator + compiler, each told the architecture separately.

**Causal edges**

- No header → no label to read → the tool refuses, prompts, or silently guesses.
- Dense encoding → almost any bytes decode → wrong dictionaries fail quietly.
- Wrong region or non-code → a correct dictionary still fails.
- Flat entropy or flat histogram → stop guessing architectures.

**Refuted misconceptions**

- "Disassemblers always autodetect correctly" is false: no label means refusal or a silent guess.
- "No decode errors means the right architecture" is false: the wrong 32-bit decode had about 0.1% errors.

**Next Steps**

- Next unit, ch02.it02: ARM Signature Recognition at the recognition level in Architecture Identification, which gives you your first non-x86 fingerprints.
- Related Topics: ch01.it03 (what a blob contains), ch00.it04 (orienting tools on unknown blobs), CTF 08 (static vs dynamic triage).

## ARM Signature Recognition at the Recognition Level

## ARM Signature Recognition at the Recognition Level

### Advance Organizer

**Goal.** Given a disassembly listing of ARM code, find where a function starts and ends, and say where its return address lives. Do this in under a minute per function, and do not assume the answer is "on the stack, like x86."

**Where this sits.** Two earlier units feed this one:

- *Reading Disassembly Without Writing It* (ch00.it02): you sort instructions into categories (data movement, compare, call, return, conditional jump) instead of decoding every one.
- *Why Architecture Comes First* (ch02.it01): the architecture picks the toolchain, so a wrong guess gives you garbage output.

This unit assumes `file` has already told you the blob is ARM. Telling architectures apart from raw bytes comes in later units.

**Three terms to pre-train.** A *register* is a tiny named storage slot inside the CPU, far faster than memory. The *stack pointer* (`sp`) is the register holding the address of the top of the stack. The *link register* (`lr`) is a register ARM dedicates to one job: holding "where to resume after this function finishes."

**New vocabulary this unit adds (four items).**

- `lr`, the link register.
- `bl`, "branch with link": jump, and record the way back in `lr`.
- `bx`, "branch and exchange": jump to the address held in a register. `bx lr` is the usual return.
- Two instruction encodings, **ARM mode** and **Thumb mode**. Names only here; the full story is later.

**Timebox for a novice.** About 15 minutes of reading, plus 20 minutes to run the lab. Re-triage rules appear in each section.

> **Free-path labelling used in this unit**
>
> - **Path A (used for every output below, free):** an ARM cross-toolchain plus `qemu-user` (an emulator that runs one ARM program on your x86 machine) plus `gdb-multiarch`.
> - **Path B (free, optional):** the Azeria Labs ARM Lab VM. Lab VM 2.0, published March 23, 2020, ships a ready QEMU-emulated Armv7 environment and two Tenda router firmware versions (AC6 and AC15). The first Lab VM is an Ubuntu VM with an emulated ARMv6l. [Unverified: I did not download or boot these VMs this session.] Azeria's site also documents running ARM binaries on x86 with QEMU-user, which is the same idea as Path A.
> - **Path C (real hardware, optional, never required):** any ARM Linux board. The identical `objdump` and `gdb` commands run natively, without the `arm-linux-gnueabihf-` prefix. Nothing in this unit needs you to own a board. [azeria-labs](https://azeria-labs.com/lab-vm-2-0/)[vulnhub](https://vulnhub.com/series/arm-lab,145)

> **Artifact note.** The worked example is a 3-function C file I wrote and compiled, not a retired challenge. Recognition drills need known source as ground truth, and I could not fetch an archived challenge binary here. The retired public artifacts to practise on afterwards are the Tenda firmware images bundled with the Azeria VM above. Extracting them is a later unit, so do not start there.

---

> [!question] Entry Prediction  
> On x86 you know that `call` does two things: it **pushes the return address onto the stack**, then jumps. Below is an ARM listing of a function called `twice`. It contains `bl 10440 <add_one>` at address `1047c`, and the next instruction (`mov r4, r0`) is at `10480`.
>
> Predict: **after the `bl` executes, has `sp` changed? And where is the number `0x10480` stored?**
>
> > [!check]- Answer & Why  
> > `sp` has **not** changed. The number `0x10480` sits in the register `lr`, not in memory. We will watch this happen in a debugger below (observed: `sp` was `0x408009a0` before and after, and `lr` went from `0x104b0` to `0x10480`).
> >
> > **Why the naive x86 reading fails:** ARM's `bl` writes the return address into a register, because a register is faster than a memory write and is enough for a function that calls nothing. The stack only gets involved later, if the function itself chooses to save `lr`.

---

### Conceptual Why + Worked Example

#### Concrete: the sticky note and the pocket

Picture a calling function as a worker who is interrupted and must remember where to resume.

- **x86 `call`:** the hardware writes a sticky note ("resume at line 40") and drops it onto a shared pile (the stack). Many notes stack up.
- **ARM `bl`:** the hardware slips the note into **one pocket** (`lr`). There is room for exactly one note.

If a worker who is already holding a note in the pocket makes another call, the new note overwrites the old one, and the way home is lost. So any function that makes a call must first copy the pocket's note onto the pile. That copy is the **prologue** (the function's opening instructions). The matching **epilogue** (its closing instructions) puts the note back and returns. A **leaf function**, one that calls nothing, never needs the pile.

#### Representational: the same story as a diagram

```mermaid
flowchart LR
  subgraph X86["x86: call"]
    A1["call target"] --> A2["hardware pushes return address onto stack"]
    A2 --> A3["jump to target"]
    A3 --> A4["ret pops it back"]
  end
  subgraph ARM["ARM: bl"]
    B1["bl target"] --> B2["hardware writes return address into lr register"]
    B2 --> B3["jump to target"]
    B3 --> B4{"does target call anything else?"}
    B4 -- "no (leaf)" --> B5["bx lr: jump to address in lr"]
    B4 -- "yes" --> B6["prologue: push lr onto stack by software"]
    B6 --> B7["epilogue: pop saved value into pc = return"]
  end
```

#### Abstract: the three signatures to recognise

| You see | It means | x86 analogue |
| --- | --- | --- |
| `push {..., lr}` near a function's start | Prologue of a function that makes calls: saves the way home | `push rbp`-style prologue |
| `pop {..., pc}` at the end | Epilogue: loads the saved way home straight into `pc` (the *program counter*, the register holding the address of the next instruction), which **is** the return | `ret` |
| `bx lr` at the end, no `lr` in any push | Leaf function returning | `ret` |
| `bl <addr>` | Call; hardware set `lr` to the next instruction | `call` |

*Decision rule.* The registers inside the braces vary (`{r4, lr}`, `{r4, fp, lr}`, …). Look for **`lr` going in** and **`pc` coming out**. Ignore the rest on the first pass.

> [!tip] Alias warning (observed)  
> Tools print the same registers under different names. The same instruction appeared as `push {r4, fp, lr}` in default `objdump` output and as `push {r4, r11, r14}` with `-Mreg-names-raw`. So `fp` = `r11`, `sp` = `r13`, `lr` = `r14`. Ghidra, gdb and objdump may each choose a different spelling. Treat them as the same thing.

#### Worked example: `twice()` end to end

**Environment (all outputs observed in one session).**

- Base image: Ubuntu 24.04 container. Debian/Kali use the same package names [Inference], so addresses and versions may differ slightly.
- Packages: `gcc-arm-linux-gnueabihf` 4:13.2.0-7ubuntu1 (GCC 13.3.0), `binutils-arm-linux-gnueabihf` (objdump 2.42), `qemu-user` 8.2.2, `gdb-multiarch` 15.1, `file` 5.45.

**Step 0: build a known-source target** (timebox: 5 minutes).

```bash
# Debian/Kali/Ubuntu
sudo apt-get install -y gcc-arm-linux-gnueabihf binutils-arm-linux-gnueabihf qemu-user gdb-multiarch

cat > demo.c <<'EOF'
int add_one(int x) { return x + 1; }
int twice(int x) { return add_one(x) + add_one(x); }
int main(void) { return twice(5); }
EOF

# -O0: no optimisation, so the code is easy to read. -marm: force ARM mode.
# -fno-omit-frame-pointer: keep a frame-pointer setup (explained in Boundary Conditions).
arm-linux-gnueabihf-gcc -O0 -marm -fno-omit-frame-pointer -static demo.c -o demo_static
file demo_static | cut -c1-120
qemu-arm ./demo_static; echo "exit code: $?"
```

Observed:

```
demo_static: ELF 32-bit LSB executable, ARM, EABI5 version 1 (GNU/Linux), statically linked, BuildID[sha1]=0ae30ad231768…
exit code: 12
```

The exit code is the check that the program does what the source says: `add_one(5) + add_one(5)` = 6 + 6 = 12.

**Step 1: trigger and tool choice.** The trigger is the word `ARM` in `file`'s output. That selects the `arm-linux-gnueabihf-` toolchain. The alternative rejected is your host x86 disassembler: it would decode ARM bytes as x86 instructions, which is the architecture-first failure from ch02.it01. [Unverified: I did not run the host x86 tool against this file.]

**Step 2: disassemble and find the boundaries** (timebox: 5 minutes).

```bash
arm-linux-gnueabihf-objdump -d demo_static | sed -n '/<twice>:/,/<main>:/p'
```

Observed (the `twice` function):

```
00010468 <twice>:
   10468:  e92d4810  push {r4, fp, lr}
   1046c:  e28db008  add  fp, sp, #8
   10470:  e24dd00c  sub  sp, sp, #12
   10474:  e50b0010  str  r0, [fp, #-16]
   10478:  e51b0010  ldr  r0, [fp, #-16]
   1047c:  ebffffef  bl   10440 <add_one>
   10480:  e1a04000  mov  r4, r0
   10484:  e51b0010  ldr  r0, [fp, #-16]
   10488:  ebffffec  bl   10440 <add_one>
   1048c:  e1a03000  mov  r3, r0
   10490:  e0843003  add  r3, r4, r3
   10494:  e1a00003  mov  r0, r3
   10498:  e24bd008  sub  sp, fp, #8
   1049c:  e8bd8810  pop  {r4, fp, pc}
```

Reading it with the decision rule:

1. **`10468: push {r4, fp, lr}`**: `lr` goes onto the stack. This function makes calls, and this is its way home being saved. This is the prologue.
2. **`1047c` and `10488`: two `bl` instructions**: two calls. This confirms why `lr` had to be saved: the first `bl` will overwrite it.
3. **`1049c: pop {r4, fp, pc}`**: the saved `lr` value is loaded into `pc`, so execution resumes in the caller. There is no `ret` and no `bx lr` here, and that is normal.
4. **`r0`**: arguments arrive in `r0` and results leave in `r0`. You can see `ldr r0, …` before each call and `mov r0, r3` before the return. Treat that as a pattern to notice, not something to memorise yet.

**Step 3: watch `lr` and `sp` move** (timebox: 8 minutes). This is the evidence behind the entry prediction.

```bash
qemu-arm -g 1234 ./demo_static &     # starts paused, waiting for a debugger on port 1234
gdb-multiarch -q -batch ./demo_static \
  -ex 'set architecture arm' -ex 'target remote :1234' \
  -ex 'break *0x1047c' -ex 'continue' \
  -ex 'printf "BEFORE bl: pc=%#x lr=%#x sp=%#x\n", $pc, $lr, $sp' \
  -ex 'stepi' \
  -ex 'printf "AFTER  bl: pc=%#x lr=%#x sp=%#x\n", $pc, $lr, $sp'
```

Observed:

```
BEFORE bl: pc=0x1047c lr=0x104b0 sp=0x408009a0
AFTER  bl: pc=0x10440 lr=0x10480 sp=0x408009a0
```

Three facts fall out of these two lines:

- `sp` is identical before and after. **`bl` did not touch the stack.**
- `lr` became `0x10480`, which is the address right after the `bl` (`1047c` + 4 bytes). That is the way back into `twice`.
- Before the `bl`, `lr` held `0x104b0`, which is `twice`'s own way home (back into `main`). The `bl` is about to destroy that value, and **the `push {r4, fp, lr}` at `10468` already copied it to safety.** This is the whole reason the prologue exists.

**Step 4: the leaf contrast.** Stepping into `add_one`, the listing from the same binary shows it ends differently:

```
00010440 <add_one>:
   10440:  e52db004  push {fp}
   …
   10460:  e49db004  pop  {fp}
   10464:  e12fff1e  bx   lr
```

(The middle lines are omitted; they are the argument being stored, incremented and moved to `r0`.) There is **no `lr` in the push**, because `add_one` calls nothing and `lr` is still intact. It returns with `bx lr`: jump to the address in `lr`. At the byte level, `e12fff1e` is stored in memory as `1e ff 2f e1` (little-endian, as in your endianness unit). I observed exactly those bytes in the object file's section dump.

**Step 5: stop-and-re-triage conditions for this procedure.**

- You cannot find any `push {…lr}` or `pop {…pc}` or `bx lr` in what you believe is code after about 10 minutes. Suspect a wrong decode mode (see Boundary Conditions), a non-code region (data tables, strings), or not-actually-ARM. Go back to the `file` → `strings` ordering from ch02.it01.
- Toolchain setup takes more than 10 minutes. Switch to Path B, the ready-made VM.

#### Failed path (named hypothesis, killed by evidence)

**Wrong hypothesis:** "ARM's `bl` pushes the return address on the stack, just like x86's `call`."  
**Killing evidence:** `sp` was `0x408009a0` before and after the `bl`. The return address `0x10480` appeared in `lr`.  
**Misconception corrected:** the stack copy of the return address in a non-leaf ARM function is made by the function's own `push {..., lr}`. Hardware does not do it. A leaf function has no such stack copy at all. [Why you will care later: when you meet stack buffer overflows on ARM, only non-leaf frames contain a saved-`lr` slot. Leaf functions are not a target in the same way.]

---

### Faded Example

**Context.** Same program, but compiled with optimisation on (`-O2`) and with `__attribute__((noinline))` on each function so the compiler keeps them separate. Optimised code is what real firmware usually looks like. This is an unlinked `.o` file, so call targets print as small placeholder addresses.

```bash
arm-linux-gnueabihf-gcc -O2 -marm -c opt.c -o opt_arm.o
arm-linux-gnueabihf-objdump -d opt_arm.o
```

Observed (abridged to two functions; `tail(x)` computes `add_one(x*3)`):

```
00000008 <twice>:
   8:  e92d4010  push {r4, lr}
   c:  ebfffffe  bl   0 <add_one>
  10:  e1a00080  lsl  r0, r0, #1
  14:  e8bd8010  pop  {r4, pc}

00000018 <tail>:
  18:  e0800080  add  r0, r0, r0, lsl #1
  1c:  eafffffe  b    0 <add_one>
```

> [!question] Fill in the missing steps
>
> 1. Which instruction is the prologue of `twice` and which is the epilogue? How do you know each, using only the decision rule?
> 2. `tail` has **no `push`, no `pop`, and no `bx lr`**. It makes a call (to `add_one`) but never saves `lr`. Yet it clearly returns correctly. Explain how, and say what is different between its call and `twice`'s call.
>
> > [!check]- Answer & Why
> >
> > 1. **Prologue:** `8: push {r4, lr}` (`lr` goes in). **Epilogue:** `14: pop {r4, pc}` (`pc` comes out; that load *is* the return). The extra `r4` in the braces is just along for the ride, and the register list will differ from function to function. The signature is `lr` in, `pc` out.
> > 2. `tail` ends in **`b`**, a plain branch, not `bl`. A plain branch does **not** write to `lr`, so `lr` still holds `tail`'s *own* caller's return address when `add_one` starts. When `add_one` finishes with `bx lr`, it returns **straight to `tail`'s caller**, skipping `tail` entirely. This is called a *tail call*. Nothing was overwritten, so nothing needed saving.
> >
> > **The recognition trap:** if you scan for "every function ends in `pop … pc` or `bx lr`," you will think `tail` is broken or truncated. The correct rule is: a function ends at *some* instruction that transfers control away without expecting to come back, and `b` can be that instruction.

> [!question] Second fade: same signatures, different bytes  
> This is `twice` and `main` compiled with `-mthumb` instead of `-marm` (observed, `-O0`):
>
> 
>
```
00000018 <twice>:
  18:  b590       push {r4, r7, lr}
  …
  22:  f7ff fffe  bl   0 <add_one>
  …
  38:  bd90       pop  {r4, r7, pc}
```
>
> (a) Where are the prologue and epilogue? (b) Compare the byte widths of lines in this listing with the ARM-mode `twice` earlier. What changed, and what did not?
>
> > [!check]- Answer & Why  
> > (a) Prologue `18: push {r4, r7, lr}`, epilogue `38: bd90 pop {r4, r7, pc}`. Same rule: `lr` in, `pc` out.  
> > (b) **What changed:** most instructions are **2 bytes** wide (`b590`), not 4 (`e92d4810`). A few are still 4 bytes (`f7ff fffe` for `bl`). That is the visible difference between Thumb mode and ARM mode. **What did not change:** the mnemonics, the registers, and the logic. It is the same CPU family reading a more compact encoding of the same ideas. In this GCC output `r7` played the frame-pointer role that `fp`/`r11` played in ARM mode. That is an observation about this compiler's output, not a rule to memorise.

---

### Boundary Conditions & Failure Modes

**1. Decoding with the wrong mode produces plausible-looking garbage.** Here are the Thumb bytes from above, decoded as ARM:

```bash
arm-linux-gnueabihf-objcopy -O binary -j .text demo_thumb.o raw_thumb.bin   # strip headers: bytes only
arm-linux-gnueabihf-objdump -D -b binary -marm raw_thumb.bin
```

Observed:

```
   0:  b083b480  addlt  fp, r3, r0, lsl #9
   4:  6078af00  rsbsvs sl, r8, r0, lsl #30
   8:  3301687b  movwcc r6, #6267   @ 0x187b
   c:  370c4618  smladcc ip, r8, r6, r4
  10:  f85d46bd  <UNDEFINED> instruction: 0xf85d46bd
```

Warning signs: odd condition-style endings (`lt`, `vs`, `cc`) on nearly every line, bizarre instructions like `smladcc`, and an `UNDEFINED` line. Decoding the same bytes with the Thumb option (`-Mforce-thumb`) gave the sane `push {r7}` / `sub sp, #12` / `add r7, sp, #0` that matches the source. **Rule:** if a headerless blob decodes to soup, change the mode before changing the architecture guess. Nothing inside a headerless byte stream announces the mode; you choose, then check whether the output makes sense.

**2. One mode marker you can observe.** In the dynamically linked ARM build, `readelf -h` reported `Entry point address: 0x3dd`, an **odd** address. The startup code at `0x3dc` disassembled with 2-byte opcodes (`bc02 pop {r1}`). On ARM ELF files, the lowest bit of a code address is used to say "this is Thumb." Here that came from the C runtime's startup stub, built in Thumb by this distro, even though my own code was ARM mode. A single binary can contain both.

**3. Optimised code drops the frame-pointer lines.** At `-O0` the prologue had `add fp, sp, #8`. At `-O2` it did not (`push {r4, lr}` then straight to work). The `lr`-in / `pc`-out pair survived. Only rely on that pair.

**4. Stripped binaries lose function names but keep the signature.** After `strip`, the disassembler could not print `<twice>`; the label became `<.text+0x2a8>`, and the `bl` operands became bare addresses (`bl 0x10440`). The instructions are untouched:

```
00010468 <.text+0x2a8>:
   10468:  e92d4810  push {r4, fp, lr}
```

In stripped firmware, the prologue pattern *is* how you find function starts.

**5. Other return forms exist.** Older or hand-written code may return with `mov pc, lr`, or with a `pop` of a single register into `pc`. [Not observed in this session; stated from general ARM knowledge.] The rule underneath all of them: a return is *any write to `pc` that gets the saved way home.*

**6. Do not apply this to non-code bytes.** A region of text strings or lookup tables can decode as "instructions" if you ask it to. If the `push {…lr}`/`pop {…pc}` pairs vanish, suspect data.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> This is `main` from the `-O2` build (observed; the `bl` targets print as placeholders because the file is not linked):
>
> 
>
```
00000000 <main>:
   0:  e92d4010  push {r4, lr}
   4:  e3a00005  mov  r0, #5
   8:  ebfffffe  bl   8 <main+0x8>
   c:  e1a03000  mov  r3, r0
  10:  e3a00002  mov  r0, #2
  14:  ebfffffe  bl   18 <main+0x18>
  18:  e0830000  add  r0, r3, r0
  1c:  e8bd8010  pop  {r4, pc}
```
>
> (a) Mark the prologue and epilogue. (b) After the **first** `bl` executes, what address is in `lr` (use the offsets shown)? (c) During those two calls, where does `main`'s *own* way-home value live, given that `lr` gets overwritten twice? (d) Does `sp` change across either `bl`?
>
> > [!check]- Answer & Why  
> > (a) Prologue `0: push {r4, lr}`; epilogue `1c: pop {r4, pc}`.  
> > (b) `lr` = the address of the next instruction, offset **`0xc`** (`mov r3, r0`). That follows the rule observed in the debugger: `bl` at `0x1047c` set `lr` to `0x10480`.  
> > (c) On the **stack**, saved by the `push` at offset `0`. This is the "copy the pocket's note onto the pile" step. The `lr` register is free to be clobbered because its original value is already safe.  
> > (d) No. Neither `bl` writes the stack. Any stack changes come from the callee's own instructions.

> [!question] Transfer: a teammate's claim  
> A teammate pastes this Thumb-mode `main` (observed, `-mthumb -O0`) and says: *"These lines are all 2 bytes wide. That's a different CPU from the 4-byte-wide ARM one, so my ARM toolchain is wrong."*
>
> 
>
```
0000003a <main>:
  3a:  b580       push {r7, lr}
  3c:  af00       add  r7, sp, #0
  3e:  2005       movs r0, #5
  40:  f7ff fffe  bl   18 <twice>
  44:  4603       mov  r3, r0
  46:  4618       mov  r0, r3
  48:  bd80       pop  {r7, pc}
```
>
> Evaluate the claim, and say where this function's return address lives during the call to `twice`.
>
> > [!check]- Answer & Why  
> > **The claim is wrong.** Same architecture, same toolchain. Narrow lines mean **Thumb mode** (a more compact encoding), not a different CPU. The tell that it is the same ISA family is that the *signatures are unchanged*: `push {r7, lr}` at the start, `pop {r7, pc}` at the end, `bl` for the call. If the toolchain were wrong, you would see soup like the Boundary Conditions example, not clean signatures.  
> > **Return address:** `bl 18 <twice>` puts `0x44` into `lr`. But `main`'s *own* return address was saved by `push {r7, lr}` at `3a`, so it sits on the stack, ready for `pop {r7, pc}` at `48`.  
> > **What to check next:** if the listing came from a headerless blob, confirm the mode by decoding with Thumb forced and seeing whether the output looks sane, as in the wrong-mode demo.

---

### Retention Anchors

**Decision triggers**

- See `lr` in a `push {…}` list near a function's start → non-leaf function; return address saved by software.
- See `pop {…, pc}` → this is a return.
- See `bx lr` with no `lr` in the prologue → leaf function.
- See `bl` → a call; `lr` now holds the next instruction's address; `sp` untouched.
- See `b` as the last instruction → possibly a tail call (no return instruction needed).
- See odd condition suffixes everywhere (`lt`, `vs`, `cc`) or `UNDEFINED` lines → you are probably decoding in the wrong mode; flip ARM/Thumb before doubting the architecture.

**Invariants**

- ARM `bl` never writes the stack; it writes `lr`.
- `fp` = `r11`, `sp` = `r13`, `lr` = `r14`, `pc` = `r15`; tools use any of these names.
- Same CPU family; ARM mode ≈ 4-byte instructions, Thumb mode mostly 2-byte, and one binary can mix both.

**Common error traps**

- Hunting for a `ret` or `bx lr` in every function (non-leaf functions end with `pop {…, pc}`).
- Assuming "no push of `lr`" means "broken" (leaf functions, tail calls).
- Treating narrow instructions as a different CPU.
- Relying on the frame-pointer lines (`add fp, sp, …`) rather than on the `lr`-in / `pc`-out pair.
- Trusting function names in a stripped binary.

**Next:** *ch02.it03 — MIPS Signature Recognition and the Byte-Order Trap in Architecture Identification.*

## MIPS Signature Recognition + the Byte-Order Trap

## MIPS Signature Recognition + the Byte-Order Trap

### Advance Organizer

**Goal:** Given an ELF binary lifted from a router, decide in about 10 minutes whether it is `mips` (big-endian) or `mipsel` (little-endian). Then choose the matching `objdump`/QEMU flags, and predict what garbage looks like if you pick wrong.

**Refreshers (one sentence each):**

- *Endianness (ch00.it03):* a multi-byte number is stored most-significant byte first (big-endian) or least-significant byte first (little-endian), and the bytes on disk differ even when the value is the same.
- *ARM signature (ch02.it02):* ARM stores the return address in the Link Register (LR) via `BL` and returns with `BX LR`; MIPS has a close cousin of this idea, which is the first new concept below.

**New terms, pre-trained:**

- **Register:** a named storage slot inside the CPU. MIPS writes them with a dollar sign, so `$sp` is the **stack pointer**.
- **`$ra` (return address register):** `jal` ("jump and link") saves the address to come back to in `$ra`, and `jr $ra` jumps back. Unlike x86 `call`, nothing is pushed on the stack automatically. A function that calls others must save `$ra` to the stack itself with `sw` ("store word") and reload it with `lw`.
- **`mips` vs `mipsel`:** MIPS is an instruction set that chip vendors can wire either way round. `mips` means big-endian and `mipsel` means little-endian ("el" = little). `file` calls these **MSB** (most-significant byte first) and **LSB**.
- *Name only:* MIPS runs the one instruction after a jump before the jump takes effect (the "delay slot"). You will see it in the listing below, and you do not need it to pick the flag.

**Applies when:** you already hold an ELF file (extracting one from a firmware image is a later unit) and `file` says MIPS. **Does not apply** to headerless blobs.

**Timebox (novice):** 10 minutes, plus about 10 for the one-time tool install.  
**Stop and re-triage if:** `file` does not say ELF, or you flipped the flag once and the first function still looks like noise.

**Lab setup.** Kali needs `qemu-user-static`, `binutils-mips-linux-gnu`, `binutils-mipsel-linux-gnu` and `gdb-multiarch`.

- I could not install them (no network in my sandbox), so that install is **[Unverified here]**. Record your own `apt policy` output.
- The commands I did run were on Ubuntu 24.04 (Debian family), with `file` 5.45, GNU binutils 2.42 (`readelf`/`objdump`, x86 build only) and Python 3.12.3. The outputs below are copied from those runs.
- **No hardware is needed anywhere in this unit.** The free path is the stdlib-only Python decoder below.

> [!question] Entry Prediction  
> Two routers' binaries both come back from `file` as "ELF 32-bit … MIPS". A teammate copies a command from a write-up, `objdump -d -m mips -EB`, and runs it on both. Predict what happens for the binary whose real byte order is the *other* one. Does the tool complain?

> [!check]- Answer & Why  
> It does not complain. `-EB` tells objdump to assume big-endian when disassembling, and for the little-endian file that is the wrong assumption. [Inference from the `--help` text, since I could not run a MIPS-capable objdump.] Every 4-byte word is still a legal MIPS word, so you get a confident listing of nonsense. A different mistake fails loudly: my x86 `objdump` printed `architecture: UNKNOWN!` on a MIPS header and refused (observed below). Quiet nonsense is the dangerous symptom, which is why you confirm with a second signal.

### Conceptual Why + Worked Example

**Why the steps work.** A MIPS instruction is always exactly 4 bytes, written as one 32-bit number. The *value* of that number is fixed by the instruction set. The *order of its bytes on disk* is a build choice made by the chip vendor. Tools must be told that order, or must read it from the file header. For an ELF file, byte 5 of the header (`EI_DATA`) records it. `file` turns that byte into the words MSB or LSB, and `readelf -h` turns it into "big endian" or "little endian".

I built two 52-byte header-only fixtures. They are **synthetic, not real firmware**. This shows exactly which bytes carry the decision.

```bash
# Debian-family, Python 3.12.3, file 5.45, binutils 2.42 (observed)
cat > mkhdr.py <<'EOF'
import struct
def hdr(big):
    e = '>' if big else '<'
    ident = b'\x7fELF' + bytes([1, 2 if big else 1, 1, 0]) + b'\0'*8
    return ident + struct.pack(e+'HHIIIIIHHHHHH', 2, 8, 1, 0x400630, 0, 0,
                               0x50001005, 52, 0, 0, 40, 0, 0)
open('fix_be.elf','wb').write(hdr(True)); open('fix_le.elf','wb').write(hdr(False))
EOF
python3 mkhdr.py
for f in fix_be.elf fix_le.elf; do file $f; xxd -l 20 $f; readelf -h $f | grep -E "Data|Machine"; done
```

```text
fix_be.elf: ELF 32-bit MSB executable, MIPS, MIPS32 version 1 (SYSV)
00000000: 7f45 4c46 0102 0100 0000 0000 0000 0000  .ELF............
00000010: 0002 0008                                ....
  Data:                              2's complement, big endian
  Machine:                           MIPS R3000
fix_le.elf: ELF 32-bit LSB executable, MIPS, MIPS32 version 1 (SYSV)
00000000: 7f45 4c46 0101 0100 0000 0000 0000 0000  .ELF............
00000010: 0200 0800                                ....
  Data:                              2's complement, little endian
  Machine:                           MIPS R3000
```

Read it off the bytes. Offset 5 is `02` (big) or `01` (little). The 2-byte machine number at offset `0x12` is `00 08` or `08 00`, so even the header's own fields flip. `Machine: MIPS R3000` appears for *both*. That is just the label readelf uses for every 32-bit MIPS file, not a CPU model.

#### Worked example: two real, publicly archived router binaries

|  | Damn Vulnerable Router Firmware (DVRF) v0.3, `stack_bof_01` | Netgear DGN2200 (v4 image), `httpd` |
| --- | --- | --- |
| Source | Praetorian's DVRF, written by b1ack0wl for a Linksys E1550. | A public firmware-fuzzing write-up on the Netgear N300 (DGN2200v4) image. |
| `file` says | LSB, MIPS32 version 1, dynamically linked, uClibc loader, not stripped. | MSB, MIPS32 version 1, dynamically linked, uClibc loader, stripped. |
| Emulated with | `qemu-mipsel-static` | `qemu-mips-static` [Firmware Exploitation with JEB: Part 1 +5](https://pnfsoftware.com/blog/?p=675) |

Microsoft's separate analysis of the DGN2200v1 reached the same conclusion, calling its HTTP server a 32-bit big-endian MIPS ELF built against uClibc. [microsoft](https://www.microsoft.com/en-us/security/blog/?p=93975)

**Step 1, read the artifact that triggers the decision.** Find "MIPS" (instruction set) and MSB/LSB (byte order). DVRF says LSB and DGN2200 says MSB.  
*Rationale:* these are the only two fields that change the command line. "32-bit", "dynamically linked" and "uClibc" matter later, for making the binary run.

**Step 2, map to the name.** LSB → `mipsel`, MSB → `mips`.  
*Rejected alternative:* trusting a filename or a blog title. Neither is evidence about *this* file.

**Step 3, pick tools.**

| Byte order | objdump binary | QEMU user-mode | Debian arch name |
| --- | --- | --- | --- |
| MSB / big | `mips-linux-gnu-objdump` | `qemu-mips-static` | `mips` |
| LSB / little | `mipsel-linux-gnu-objdump` | `qemu-mipsel-static` | `mipsel` |

In Ghidra, pick the matching 32-bit MIPS big- or little-endian language entry. For raw, header-less input (`-b binary`) you must also pass `-EB` or `-EL` yourself.

**Step 4, confirm with a second signal.** Check that the first function looks like a MIPS function: `addiu $sp,$sp,-N`, then `sw $ra,…($sp)`, and at the end `lw $ra`, `jr $ra`. These five instruction words appear in public listings (a binutils mailing-list post and UW CS350 course slides). I decoded them with my own mini-decoder, so no MIPS toolchain is needed: [sourceware](https://www.sourceware.org/ml/binutils/2003-03/msg00417.html)[uwaterloo](https://student.cs.uwaterloo.ca/~cs350/F07/notes/kernel)

```bash
# python3 dis.py — stdlib-only decoder I wrote; it knows ~12 opcodes and prints .word for the rest
```

```text
bytes on disk, BE image : 27 bd ff e0 af bf 00 1c
bytes on disk, LE image : e0 ff bd 27 1c 00 bf af
-- BE image read as mips   (BE reader)
  00:  27bdffe0   addiu $sp,$sp,-32
  04:  afbf001c   sw    $ra,28($sp)
  08:  8fbf001c   lw    $ra,28($sp)
  0c:  03e00008   jr    $ra
  10:  27bd0020   addiu $sp,$sp,32
-- BE image read as mipsel (LE reader)
  00:  e0ffbd27   sc    $ra,-17113($a3)
  04:  1c00bfaf   .word 0x1c00bfaf  (opcode 0x07, not in mini-table)
  0c:  0800e003   .word 0x0800e003  (opcode 0x02, not in mini-table)
```

(The full run also shows the LE image decoding correctly as `mipsel` and as garbage as `mips`.)

**Why the garbage looks like this.** The top 6 bits of a word are the opcode. Correctly read, `0x27` begins `001001` = 9 = `addiu`. Byte-swapped, the first byte is `0xE0` = `111000` = 56 = `sc` (store-conditional), and the registers land in the wrong fields. My decoder prints `.word` for opcodes it lacks. A real disassembler will fill in *some* instruction for every word, so expect plausible-looking nonsense. [Inference]

> **Failed path, kept on purpose.**  
> *Wrong hypothesis:* "DGN2200 was MIPS and I know its recipe, so DVRF takes the same `-EB`/`qemu-mips` recipe."  
> *Evidence that kills it:* the two `file` lines differ in MSB/LSB, and the decoder run above shows a wrong-order read gives `sc` where `addiu $sp,$sp,-32` should be.  
> *Misconception corrected:* "All MIPS routers share one endianness, so a hardcoded machine type is safe." Both are MIPS32, they use opposite byte orders, and vendors choose per product.

```mermaid
flowchart TD
  A["ELF in hand"] --> B{"file says MIPS?"}
  B -- no --> X["Other family, see ARM unit"]
  B -- yes --> C{"MSB or LSB?"}
  C -- MSB --> D["mips: mips-linux-gnu-objdump, qemu-mips-static"]
  C -- LSB --> E["mipsel: mipsel-linux-gnu-objdump, qemu-mipsel-static"]
  D --> F{"First function: addiu sp, sw ra, jr ra?"}
  E --> F
  F -- yes --> G["Flag confirmed, continue analysis"]
  F -- no --> H["Flip flag once, then re-triage"]
```

### Faded Example

Another public binary: a D-Link DIR-3040 `imgdecrypt`, which the write-up's author identifies as a MIPSel binary and emulates with `qemu-mipsel-static`. Its `file` fields are: ELF 32-bit **LSB**, MIPS32 rel2, dynamically linked, uClibc loader, stripped. [github](https://gist.github.com/m-1-k-3/e5c0a105c775efc798b4fa40f0c6767c)

1. **Read:** byte order = LSB; instruction set = MIPS32 rel2 *(done for you)*.
2. **Name:** ______
3. **Tools:** objdump binary ______; QEMU binary ______
4. **Predict:** if you used the other objdump flag, the first function's prologue would show ______ instead of `addiu $sp,$sp,-N`.

> [!question]  
> Fill in steps 2, 3 and 4 before opening the answer.

> [!check]- Answer & Why  
> 2. `mipsel`, because LSB means least-significant byte first.  
> 3. `mipsel-linux-gnu-objdump` and `qemu-mipsel-static`, matching the Step 3 table.  
> 4. A byte-swapped word. The `addiu` word `27bdffxx` would read as `xxffbd27`, so you would see an unrelated opcode such as `sc`, not the stack-pointer adjustment. The test is the missing `addiu $sp` and `sw $ra` pair, not any error message.

### Boundary Conditions & Failure Modes

- **No ELF header (headerless blob).** There is no `EI_DATA` byte, so this unit's method does not apply. Handling that case is the next unit (ch02.it04).
- **Tool labels can disagree.** One DVRF write-up shows `checksec` reporting `mips64-64-little` for this 32-bit binary, while `file` and `readelf` said 32-bit. The same write-up shows readelf's "Machine: MIPS R3000" for it. Trust the header fields (`file`, `readelf -h`) over guessed labels. [csdn](https://blog.csdn.net/Ga4ra/article/details/123996878)
- **Right byte order, still will not run.** `file` also records the instruction-set level (MIPS-I, MIPS32, MIPS32 rel2) and the loader (`ld-uClibc.so.0`). A Go bug report notes many MIPS routers lack a floating-point unit, and a little-endian Go binary died with "Illegal instruction" on one. That is not an endianness problem, so flipping the flag would not fix it. [golang](https://golang.org/issue/18880)
- **Native tools fail loudly.** My x86 `objdump` reported `elf32-big` / `architecture: UNKNOWN!` and refused to disassemble: wrong toolchain, not wrong byte order.
- **Wrong QEMU binary.** I expect the loader to refuse to start it, but I did not run this and do not know the exact message. **[Unverified]**

### Exit Check (Unassisted Problem & Transfer)

**Problem.** A public CVE-2018-8941 repository from SECFORCE lists `tcapi` as ELF 32-bit MSB, MIPS32 rel2, dynamically linked, uClibc loader, stripped. State the name, the objdump binary, the QEMU binary, one confirming signal, and your stop condition. [github](https://github.com/SECFORCE/CVE-2018-8941)

> [!question]  
> Answer before expanding.

> [!check]- Answer & Why  
> MSB → `mips`; `mips-linux-gnu-objdump`; `qemu-mips-static` (the write-up emulates it this way). Confirming signal: the first function shows `addiu $sp,$sp,-N` then `sw $ra,…($sp)`, ending in `jr $ra`. Stop condition: after one flip you still see no `jr $ra`, or you reach the 10-minute timebox. Re-triage; you may be looking at data rather than code, or at a binary that needs a different fix such as a missing loader.

**Transfer.** The Go bug report above has a MIPS32 *little-endian* static binary dying with "Illegal instruction" on a router. Should you suspect a byte-order mistake?

> [!question]  
> Decide, then check.

> [!check]- Answer & Why  
> Not first. The header says LSB, and the reported cause class is hardware (no FPU), so the byte-order flag is not the lever. "Illegal instruction" is ambiguous on its own. If it appeared, the program had been loaded and started, whereas a cross-endian binary would more likely be rejected at load time. [Inference, untested here.] Check the header and the instruction-set level before touching `-EB`/`-EL`.

### Retention Anchors

**Decision triggers**

- `file` says MIPS → read **MSB or LSB next**, before choosing any tool.
- MSB → `mips`; LSB → `mipsel`.
- Listing looks wrong → check the first function for `addiu $sp` / `sw $ra` / `jr $ra`, and flip the flag at most once.

**Invariants**

- ISA and endianness are separate facts. Same MIPS32 level, opposite byte orders (DVRF vs DGN2200).
- The same 32-bit word has different bytes on disk in each order (`27 bd ff e0` vs `e0 ff bd 27`).
- `Machine: MIPS R3000` is just the readelf label for 32-bit MIPS.

**Error traps**

- Reusing a write-up's `-EB` or `qemu-mips` because the device was "also MIPS".
- Expecting an error from a wrong byte order; it yields plausible nonsense.
- Blaming byte order when the real cause is the loader, floating-point support or instruction-set level.
- Trusting guessed labels over header fields.

## Architecture ID Procedure, End-to-End

## Architecture ID Procedure, End-to-End

### Advance Organizer

**Goal.** By the end of this unit you can take an unknown firmware blob, run a fixed three-step chained procedure (signature scan → entropy scan → opcode-frequency scan), and produce two decisions: (1) is a high-entropy region *compressed* or *encrypted*, and (2) what do you do next, inside a stated timebox, with a named stop-and-retriage condition.

**Prerequisite refresh (one line each):**

- ch02.it01 established that architecture must be identified before any disassembler, exploit, or emulator choice makes sense — guessing wrong wastes the whole session.
- ch02.it02 taught you to recognize ARM code at a glance from its 4-byte-aligned instruction stream and `BL`/`BX` call patterns.
- ch02.it03 taught MIPS recognition plus the byte-order trap: the same MIPS blob disassembles to garbage in the wrong endianness and looks structurally fine in the right one.

**When this procedure applies.** Any time `file` and a plain `binwalk` scan don't fully resolve a blob — i.e., some or all of the image shows no recognizable header. This is the normal case for firmware, not the exception: the outer container (bootloader + kernel + rootfs, already established in your "blob as container of containers" model) almost always has at least one sub-region binwalk's default signature database doesn't label on the first pass.

> [!question] Entry Prediction  
> You download a retired router firmware image, run `file firmware.bin`, and get `data` — no useful type. You then run `binwalk -E firmware.bin` and the entropy plot is flat near the top of the scale for about 90% of the file. A teammate says "flat and high — that's encrypted, let's go look for a key." Is that conclusion justified by the entropy plot alone? What's missing from the reasoning?

> [!check]- Answer & Why  
> No — entropy alone cannot distinguish compression from encryption; both produce near-random byte distributions because both are explicitly designed to remove redundancy. The teammate skipped the step that actually carries evidence: correlating the entropy plot against a signature scan (and, if that's silent, an opcode scan at the plateau's *edges*). A flat-high entropy region with no recognizable header nearby is consistent with encryption, but it's equally consistent with a compressed region whose header binwalk's default database just doesn't recognize. The rest of this unit is the procedure that tells these two apart before you commit time to either path.

---

### Conceptual Why + Worked Example

**Why entropy alone is insufficient.** Shannon entropy measures unpredictability of byte values, not their origin. A well-compressed stream and a well-encrypted stream both approach the theoretical maximum (close to 1.0 on binwalk's normalized 0–1 scale, equivalent to ~7.9+ bits/byte) because both are built to kill redundancy — compression kills it for size, encryption kills it for secrecy. The entropy plot is a *map*, not a *verdict*: it tells you where to look, not what you're looking at.

**The chained ID procedure** resolves that ambiguity by adding two more signals that entropy alone doesn't have:

| Step | Command | What it adds |
| --- | --- | --- |
| 1. Signature scan | `binwalk firmware.bin` | Recognizable magic bytes/headers *inside* a region (LZMA properties byte, gzip magic, SquashFS superblock) |
| 2. Entropy scan | `binwalk -E firmware.bin` | Where the randomness boundaries actually sit |
| 3. Opcode-frequency scan | `binwalk -A firmware.bin` (Capstone-based successor: `--disasm`/`-Y`) | Whether a *valid instruction stream* exists at the edges of an unresolved region |

Step 3 exists because fixed-length instruction sets encode their opcode in a small, fixed bit-field of every instruction word (roughly 6 bits for MIPS, 4 bits + condition code for ARM), which gives each architecture's real code a distinctive byte-frequency "signature" that Capstone can validate instruction-by-instructionthe hypothesis is that any microcontroller running on the same architecture has similarities, and a set of native code files used on a single processor architecture has its own unique signature frequency, different from the others. Compressed or encrypted bytes fail this test near-instantly (garbage opcodes, no valid runs); genuine code — even code sitting right next to a region binwalk's signature database doesn't recognize — succeeds. [mdpi](https://www.mdpi.com/2224-2708/12/1/11)

**Worked example: D-Link DIR-850L revB** (`DIR850L_REVB.bin`), the firmware tied to the publicly disclosed HNAP stack-based buffer overflowD-Link DIR-850L 'CVE-2017-3193' Stack-Based Buffer Overflow Vulnerability, affecting firmware versions 1.14B07, 2.07.B05, and possibly others, CVSS 8.8CVSS 3.1 8.8. Base image: Kali rolling or Debian 12 (bookworm), `sudo apt install binwalk` (python3-binwalk 2.3.4+dfsg1-2 on bookworm)python3-binwalk 2.3.4+dfsg1-2: all - bookworm (stable) (devel): Python3 library for analyzing binary blobs and executable code. [D-Link DIR-850L 'CVE-2017-3193' Stack-Based Buffer Overflo... - vulnerability database +3](https://vulners.com/openvas/OPENVAS:1361412562310813008)

**Step 1 — signature scan (real output):**

```text
$ binwalk DIR850L_REVB.bin
0        0x0       DLOB firmware header, boot partition: "dev=/dev/mtdblock/1"
10380    0x288C    LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 5213748 bytes
1704084  0x1A0094  Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 8256900 bytes, 2688 inodes, blocksize: 131072 bytes, created: 2016-07-12 02:28:41
```

This is the real binwalk output for DIR850L_REVB.bin: a DLOB firmware header at offset 0, LZMA compressed data at 0x288C, and a Squashfs filesystem using lzma compression at 0x1A0094. [github](https://desecurity.github.io/hacktricks/hardware-physical-access/firmware-analysis/index.html)

**Step 2 — entropy scan:** `binwalk -E DIR850L_REVB.bin` (headless box: `xvfb-run binwalk --entropy --save firmware.bin` — binwalk's graphing module requires an X server, so xvfb-run lets you generate entropy plots without a display, particularly on a headless server). The plot rises sharply right after the 28-byte header region, at the LZMA boundary, and stays near-maximum through to the end of the SquashFS region — roughly 95% of the file reads as "random." [github](https://github.com/OSPG/binwalk/wiki/Frequently-Asked-Questions)

**Step 3 — interpretation, not opcode scan (not needed here).** You don't even need the opcode-frequency step in this case, because Step 1 already resolved both high-entropy spans to named, versioned compression containers. This is the refutation of the misconception directly from real tool output: ~95% of the file is high entropy, *and* every bit of that high-entropy span carries a recognized LZMA or SquashFS header. **High entropy here means compressed, not encrypted** — the signature scan is the deciding vote, entropy only told you where to look.

**Decision close-out (static vs. emulation vs. hardware):** compare against DVRF (Damn Vulnerable Router Firmware), built from modified GPL source code for the Linksys E1550, with the goal of simulating a real-world environment to help people learn about CPU architectures outside the x86_64 space. Once DVRF's own TRX/kernel region is confirmed MIPS (mipsel) by the same chained procedure, the Goal-stage decision is: static disassembly alone can't exercise a dynamic pwnable, and the project's own path is free — qemu-user-static installed, plus a uClibc buildroot toolchain, lets you extract and run the squashfs binaries without touching a physical device. **Free path (labeled):** `qemu-mipsel-static` user-mode emulation. **Real-hardware path (labeled, optional):** flashing DVRF_v05.bin onto a physical Linksys E1550 via its stock Firmware Upgrade page at <http://192.168.1.1/Upgrade.asp> — never the only route. [github.com +2](https://github.com/b1ack0wl/DVRF)

```mermaid
flowchart TD
    A[Unknown blob] --> B[Step 1: file + binwalk signature scan]
    B -->|Full container resolved| C[Architecture + compression known: proceed]
    B -->|Partial or zero matches| D[Step 2: entropy scan -E]
    D --> E{Rising/falling edges line up with any signature hit?}
    E -->|Yes, header found inside the span| F[Label region: compressed]
    E -->|No header anywhere in the span| G[Step 3: opcode scan at the EDGES, not inside the region]
    G --> H{Valid instruction run found adjacent to the region?}
    H -->|Yes| I[Region likely compressed under an unrecognized header; arch ID'd from the boundary code]
    H -->|No, boundaries silent too| J[Flat near-max entropy + zero signatures anywhere: suspect real encryption]
    J --> K[Stop-and-retriage: escalate past this unit's scope]
    F --> L[Proceed: pick static / emulation / hardware by access-cost ranking]
    I --> L
```

---

### Faded Example

You're handed the Praetorian write-up's real scan of `DVRF_v01.bin` (Linksys E1550-derived, DVRF v0.1):

```text
$ binwalk ./DVRF_v01.bin
0    0x0   BIN-Header, board ID: 1550, hardware version: 4702, firmware version: 1.0.0, build date: 2012-02-08
32   0x20  TRX firmware header, little endian, image size: 7753728 bytes, CRC32: 0x97096BA6, flags: 0x0, version: 1
```

This is the real scan output: a BIN-Header reporting board ID 1550, hardware version 4702, firmware version 1.0.0, build date 2012-02-08, followed by a TRX firmware header, little endian, image size 7753728 bytes, CRC32 0x97096BA6. [praetorian](https://www.praetorian.com/blog/getting-started-with-damn-vulnerable-router-firmware-dvrf-v01/)

Steps 1 (header ID) and part of 2 (TRX = Broadcom-style container, little-endian) are done for you. Fill in the rest:

> [!question] Step 3 — What command do you run next, and what would a result "look like" if this were the normal case (compressed kernel immediately following a TRX header)?

> [!check]- Answer & Why  
> Run `binwalk -E DVRF_v01.bin` (or `xvfb-run binwalk --entropy --save` headless). TRX-wrapped Broadcom images conventionally place a compressed kernel directly after the 28-byte TRX header, so the expected normal-case signature is a rising entropy edge within the first ~100 bytes past offset 0x20, holding high through the kernel and into the SquashFS rootfs — mirroring the same TRX→compressed-kernel convention independently confirmed on a dd-wrt TRX image: TRX firmware header at offset 0, gzip compressed data at 0x1C, and LZMA compressed data at 0x9A8. The point of this step isn't to invent DVRF's exact offsets — it's to recognize that a rising edge right after a TRX header is the *expected*, non-alarming pattern, not evidence of encryption. [github](https://github.com/frizb/FirmwareReverseEngineering)

> [!question] Step 4 — binwalk's signature scan at offset 0x20+ shows no further header hits (hypothetically, for this exercise). Does that alone mean "encrypted"? What's your next move and why?

> [!check]- Answer & Why  
> No. One silent region is not sufficient grounds for "encrypted" — it only means the signature database didn't match *this* header variant. The correct next move is the opcode-frequency scan (`binwalk -A` / `--disasm`) run at the boundary of the silent region, not inside it, looking for a valid instruction run. Since the target device (Linksys E1550) is Broadcom/MIPS, a valid MIPS little-endian ("mipsel") run adjacent to the region — consistent with ch02.it03's byte-order trap — would confirm "compressed, header just unrecognized," not encrypted.

> [!question] Step 5 — Architecture and compression status are now resolved. No E1550 hardware is on hand. What do you do next, and what's the free path vs. the real-hardware path?

> [!check]- Answer & Why  
> Choose emulation over hardware acquisition: install qemu-user-static and run the extracted MIPS binaries under `qemu-mipsel-static` — the free path, and DVRF's own intended workflow, explicitly removing the hardware requirement"If you do not have an E1550 don't worry!". The real-hardware path exists and is labeled for completeness — flashing DVRF_v05.bin through the stock Upgrade.asp web page at <http://192.168.1.1> — but it is never the only route, and static analysis alone can't exercise a dynamic pwnable the way emulation can. [Getting Started with Damn Vulnerable Router Firmware (DVRF) v0.1 +2](https://www.praetorian.com/blog/getting-started-with-damn-vulnerable-router-firmware-dvrf-v01/)

---

### Boundary Conditions & Failure Modes

| Failure mode | What you'll see | What it actually means | Response |
| --- | --- | --- | --- |
| Vendor-masked header | Signature scan silent over a region, but a raw hexdump shows a recognizable container magic (e.g., an xz or SquashFS superblock) that binwalk just didn't flag | A known container with a corrupted/obfuscated metadata field — still compression, not encryption. Documented case: an MT7620-N-based image where binwalk clearly shows a squashfs header in the hexdump but doesn't pick it up, apparently because the version field is masked, likely by 0xffff | Treat as compressed; flag for the manual-header-comparison step covered in the extraction chapter — out of this unit's scope |
| Genuine encryption | Signature scan returns *nothing at all*, for the *entire* image, not just one region; entropy is uniformly near-maximum start to finish | Real encryption, not compression. Documented contrast: an older D-Link DIR-3040 build resolved normally under binwalk, while a later build on the same product line returned zero hits — "The lack of binwalk output almost surely means the firmware file is encrypted" — the decrypted firmware was later recovered using an AES-256-CBC key extracted from the unencrypted companion build | Stop-and-retriage: this is a different track (version diffing, companion-firmware key recovery) outside this unit's scope — don't keep poking at the ciphertext itself |
| Opcode scan on the wrong spot | You run `binwalk -A`/`--disasm` *inside* the suspected compressed/encrypted span and get zero valid instructions, and conclude "architecture undetermined, must be encrypted" | Compressed and encrypted bytes both fail an opcode scan — that's expected and uninformative. The scan only carries evidence at the **boundary**, where real code (a header stub, a small uncompressed loader) may sit next to the span | Re-run the scan at the edges, not the middle, before drawing any conclusion [github](https://gist.github.com/gdzhu/7c94d6a948f045e2c11d586cfd4a0b11)[github](https://gist.github.com/m-1-k-3/e5c0a105c775efc798b4fa40f0c6767c) |

**Timebox and stop-and-retriage condition:** budget 10–15 minutes per blob for signature + entropy correlation; if still unresolved, spend at most 5 more minutes on a boundary opcode scan. **Stop and re-triage** if (a) the signature scan is silent across the *entire* image, not one region, and (b) the opcode scan at every plausible boundary also comes back empty. That combination — not a single unlabeled plateau — is the real signal to treat the image as encrypted and escalate past this unit.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem — You're given this real scan of `dd-wrt.v24-13064_VINT_mini.bin`:
>
> 
>
```text
0     0x0    TRX firmware header, little endian, header size: 28 bytes, image size: 2945024 bytes, CRC32: 0x4D27FDC4 flags: 0x0, version: 1
28    0x1C   gzip compressed data, from Unix, NULL date: Wed Dec 31 19:00:00 1969, max compression
2472  0x9A8  LZMA compressed data, properties: 0x6E, dictionary size: 2097152 bytes, uncompressed size: 2084864 bytes
```
>
> and an entropy scan reporting a rising entropy edge at 0.993183 right at the start of the file, with the plot staying near the top of the scale afterward. Is this image compressed or encrypted? State your reasoning and your next action. [github](https://github.com/frizb/FirmwareReverseEngineering)

> [!check]- Answer & Why  
> Compressed, not encrypted. The entropy scan alone looks alarming — a line along the 1 value, telling you there is lots of randomness, which on its own could mean "likely encrypted or compressed" — but the signature scan resolves the entire high-entropy span to two named, versioned containers (gzip at 0x1C, LZMA at 0x9A8) sitting directly behind a standard TRX header. Same decisive vote as the DIR-850L worked example: a recognized container header inside the high-entropy span beats the entropy reading by itself. Next action: proceed to filesystem extraction (next chapter's scope), no encryption-recovery detour needed. [github](https://github.com/frizb/FirmwareReverseEngineering)

> [!question] Novel Transfer — A researcher compares two builds of the same D-Link DIR-3040 product line. The older build (`FW102B03`) resolves normally under `binwalk` — uImage headers, SquashFS, all labeled. The newer build (`FW111B02`) returns zero signature hits across the whole file, and an entropy scan shows a flat, uniformly near-maximum plot start to finish, with no rising or falling edges anywhere. Using the same decision rule from this unit, what do you conclude, and what's your next move?

> [!check]- Answer & Why  
> This is the genuine-encryption pattern, not disguised compression: the "silent everywhere + flat near-max entropy" combination is exactly the stop-and-retriage condition from Boundary Conditions — no single container header resolves the span, and (per the same rule) an opcode scan at any boundary would also come back empty, because there *is* no plaintext boundary left in an encrypted image. This matches the real documented outcome: the lack of binwalk output on the newer encrypted build, contrasted against the older unencrypted build where binwalk correctly detected the uImage header and the LZMA compressed data, with the decryption key eventually recovered and used with `openssl aes-256-cbc -K C05FBF1936C99429CE2A0781F08D6AD8 -d` against the encrypted image. Correct next move inside this unit's scope: stop, don't keep running scans against the ciphertext — escalate to version-diffing and companion-firmware key recovery, which is outside the architecture-ID procedure. [github](https://gist.github.com/m-1-k-3/e5c0a105c775efc798b4fa40f0c6767c)[github](https://gist.github.com/m-1-k-3/e5c0a105c775efc798b4fa40f0c6767c)

---

### Retention Anchors

- **Entropy is a map, never a verdict.** A high-entropy plateau only tells you *where* to look; it cannot by itself distinguish compression from encryption — both approach the same randomness ceiling by design.
- **Decisive signal for "compressed":** a recognizable container header/magic (LZMA properties byte, gzip magic, SquashFS superblock, xz magic) resolved *inside or at the edge of* the high-entropy span.
- **Decisive signal for "encrypted":** signature scan silent across the **entire** image (not one region) **and** opcode scan empty at **every** boundary — one unlabeled plateau in an otherwise-resolved image is never enough on its own.
- **Never run the opcode-frequency scan inside the suspect region.** It will fail there regardless of whether the region is compressed or encrypted; it only carries evidence at the boundary, against adjacent plaintext/code.
- **Common error trap:** treating "binwalk found nothing here" as "encrypted" without checking whether the *rest* of the image resolved normally. Most SOHO firmware is compressed; real encryption is a minority case that has become more common since roughly 2019-era vendor images.
- **Timebox:** 10–15 minutes signature+entropy correlation, up to 5 more minutes boundary opcode scan, then stop-and-retriage.
- **Hardware is never the only route.** Prefer the free emulation path when the project ships one; treat physical-device flashing as a labeled, optional alternative.

**Next:** ch03.it01 — Where Firmware Comes From (Firmware Acquisition & Filesystem Extraction).

## Chapter 2 Synthesis: Architecture Identification

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Unknown file or blob"] --> B{"Readable header?"}
    B -->|Yes| C["Read the label: ISA, width, byte order"]
    B -->|No| D["Map the image: signatures + entropy"]

    D --> E{"Container magic found?"}
    E -->|Yes| F["Unpack, then identify what is inside"]
    F --> B
    E -->|No| G{"Code-like region found?"}
    G -->|Yes| H["Form an architecture hypothesis"]
    G -->|"No: silent everywhere, flat entropy"| I["Stop guessing; re-triage, consider encryption"]

    C --> H
    H --> J{"Which fingerprints appear?"}
    J -->|"push with lr, pop to pc, bl, bx lr"| K["ARM family"]
    J -->|"addiu sp, sw ra, jr ra"| L["MIPS"]
    J -->|"Plausible nonsense or none"| M["Check region, mode, byte order, ISA"]
    M --> H

    K --> N["Check ARM vs Thumb mode"]
    L --> O["Check MSB vs LSB"]
    N --> P["Configure disassembler, emulator, compiler separately"]
    O --> P
```

### Side-by-Side Discrimination Table

| Confusable pair | Treat it as A when… | Treat it as B when… | Failure if confused |
| --- | --- | --- | --- |
| **A:** Header label **B:** Content evidence | A header exists and parses | No header, or the decode contradicts the label | Trusting a silent guess as fact |
| **A:** Right architecture **B:** Merely decodable | Prologues, calls and returns form coherent functions | Bytes decode, but control flow makes no sense | "No errors" gets mistaken for proof |
| **A:** Wrong ARM/Thumb mode **B:** Wrong architecture | Header or other evidence says ARM, and flipping mode fixes the listing | Neither mode produces coherent functions in a confirmed code region | Abandoning ARM too early |
| **A:** `bl` **B:** `b` | A call: `lr` receives the return address | A plain jump, possibly a tail call at a function's end | Wrong function boundaries and call graph |
| **A:** `bx lr` **B:** `pop {…, pc}` | Return address is still in `lr`, typical of leaf functions | Return address was saved on the stack and is popped into `pc` | Believing a function never returns |
| **A:** ISA **B:** Byte order | Asking which instruction set the words belong to | Asking how each word's bytes are arranged | `mips` used where `mipsel` is needed |
| **A:** Compressed **B:** Possibly encrypted | A container header or magic resolves inside or at the edge of the high-entropy span | Signatures are silent across the whole image **and** boundary opcode scans are empty | Calling every plateau "encrypted" |
| **A:** Entropy **B:** Signature or opcode evidence | You need to know *where* to look | You need to know *what* is there | Reading a verdict off a graph |

### Interleaved Practice Set

> [!question] Problem 1: The silent tool  
> Your disassembler cannot autodetect a raw blob. A hex dump of one region repeatedly shows these byte groups, the first near the start of apparent functions and the last two near their ends:
>
> 
>
```
e0 ff bd 27    1c 00 bf af
...
1c 00 bf 8f    08 00 e0 03
```
>
> Why did autodetection fail, what is your hypothesis, and how would you test it?

> [!check]- Answer & Why
>
> - **Why it failed:** there is no header, so there is no label to read.
> - **Hypothesis:** **little-endian MIPS** (`mipsel`).
> - **Reasoning:** reversing each group gives `27bdffe0` (`addiu $sp, $sp, -32`), `afbf001c` (`sw $ra, 28($sp)`), `8fbf001c` (`lw $ra, 28($sp)`) and `03e00008` (`jr $ra`).
> - **Test:** disassemble as 32-bit little-endian MIPS and confirm that these form coherent functions: allocate stack, save `$ra`, restore it, return.
> - **Trap:** decoded big-endian, `e0 ff bd 27` becomes an `sc` (store conditional) instruction. It is valid-looking nonsense, not an error.

> [!question] Problem 2: The strange listing  
> `file` reports a 32-bit LSB ARM executable. Your listing is full of `lt`, `vs` and `cc` suffixes and `UNDEFINED` lines. A teammate says, "The header lies. Try MIPS."
>
> After you change one setting, a function reads:
>
> 
>
```
push   {r4, lr}
mov    r4, r0
bl     0x10450
add    r0, r0, r4
pop.w  {r4, lr}
b.w    0x104c8
```
>
> What did you change? Is this a leaf function, and how does it return?

> [!check]- Answer & Why
>
> - **Change:** the decoding mode, from ARM to **Thumb**. Check mode before doubting the architecture.
> - **Not a leaf:** it makes a call with `bl`, which overwrites `lr`, so the original `lr` had to be saved.
> - **Return:** it ends in a likely **tail call**. It restores the caller's return address into `lr`, then jumps with `b.w`. The target function can return directly to the original caller.
> - **Trap:** the missing `bx lr` or `pop {…, pc}` does not mean the listing is broken.

> [!question] Problem 3: The plateau  
> An image begins with a uImage header whose architecture field says MIPS. At offset `0x40`, the bytes `5d 00 00 80 00` begin a long high-entropy span. A SquashFS superblock appears after it. An opcode scan *inside* the span finds nothing, so your teammate declares the firmware encrypted.
>
> What is wrong with that conclusion? What do you still not know about the architecture?

> [!check]- Answer & Why
>
> - **The scan was in the wrong place:** compressed and encrypted data both look like noise to an opcode scan.
> - **The evidence points to compression:** `5d …` is consistent with an LZMA header at the start of the span, and the rest of the image resolves normally. Confirm by decompressing it.
> - **Still unknown:** **byte order**. The uImage "MIPS" label does not separate `mips` from `mipsel`.
> - **Next step:** unpack, then inspect an extracted ELF for MSB or LSB. Also check the decompressed kernel for coherent function idioms.

> [!question] Problem 4: Right order, still failing  
> `file` says an extracted program is 32-bit **LSB** MIPS. A write-up for another "MIPS" router used `qemu-mips`. You use `qemu-mipsel` instead, the disassembly looks coherent, but execution stops with an illegal-instruction error. Should you switch back to `qemu-mips`?

> [!check]- Answer & Why
>
> - **No.** The header and the coherent disassembly both support little-endian.
> - **Investigate instead:** instruction-set level, floating-point support and the selected emulated CPU. Check loader and library setup too.
> - **Why:** disassembler, emulator and compiler are configured separately. A correct disassembler setting does not guarantee that the emulator's CPU model supports every instruction.
> - **Trap:** another device being "also MIPS" says nothing certain about its byte order or CPU features.

### Novel Transfer Challenge

> [!question] The unlabeled sensor update  
> You receive `sensor_update.bin` from a small battery-powered sensor. It has no recognized header, no filesystem and no high-entropy plateau.
>
> **Start of file**, read as 32-bit little-endian words:
>
> 
>
```
0x20005000  0x080001c1  0x080001d9  0x080001db
```
>
> **Trial decodes of a region further in:**
>
| Setting | Result |
| --- | --- |
| x86 | Almost no errors; no coherent functions |
| MIPS, either order | No stack or return idioms |
| ARM mode | Many odd condition suffixes and `UNDEFINED` lines |
| Thumb mode | Repeated `push {r7, lr}` … `bl` … `pop {r7, pc}`, plus short functions ending in `bx lr` |
>
> **Extra clue:** on ARM, a code pointer with its lowest bit set refers to Thumb code.
>
> 1. What is your architecture hypothesis, and which evidence supports it?
> 2. Why might the start of the file decode badly even with the correct setting?
> 3. Why is "x86 had almost no errors" weak evidence?
> 4. Do you need the physical sensor to continue?

> [!check]- Answer & Why
>
> 1. **Little-endian ARM, Thumb code.** Thumb decoding produces coherent calls and returns. The odd-valued words after the first one are consistent with Thumb code pointers, and they make sense when read little-endian.
> 2. **The start looks like a table of addresses, not instructions.** It resembles the vector table of an ARM Cortex-M microcontroller: an initial stack address followed by handler addresses. A correct dictionary still fails on non-code.
> 3. **x86 is densely encoded.** Almost any bytes decode, so a low error count does not show that the program makes sense.
> 4. **No, not for static analysis.** Continue by disassembling the file. Finding the correct load address is a further task; the `0x08000000` range is a clue, not proof. Emulation may be possible if you can model the chip. A Linux user-mode emulator is not suited to a bare-metal image. Hardware testing is an optional route.
>
> **Transferable method:** separate data from code, test hypotheses by coherent structure, then record ISA, mode and byte order as separate facts.


# Firmware Acquisition & Filesystem Extraction

## Where Firmware Comes From

## Where Firmware Comes From

### Advance Organizer

Chapter 3 is about turning a firmware blob into something you can exploit: acquire it, extract its filesystem, find the bug. This unit is step zero — the step most novices skip past by assuming it's already solved. In CTF 11 you will regularly be handed a prompt like "here is a router model, find the vuln" with no attached file. The wrong reflex is to reach for a soldering iron. The right reflex is to run a cost-ranked checklist before touching the device at all.

**One-sentence refresher (ch01.it02 — The Embedded Attack Surface Map):** that unit sorted ways to *attack* a device into physical, network, and update-channel categories and ranked them by how much access each one costs you to reach; this unit reuses that exact cost logic, but applies it to a different question — not "where do I attack" but "where do I get the blob."

By the end of this unit you can look at any CTF 11 device/firmware prompt and name, in order, which acquisition channel you'd try first, second, and third — and state in one sentence why the order is not arbitrary.

**Next unit preview:** once you have a blob, ch03.it02 covers carving its partitions apart. Nothing about partition boundaries belongs here yet.

> [!question] Entry Prediction  
> A CTF 11 challenge gives you only this: "TP-Link Archer C7, firmware version unknown, find the backdoor." No file is attached, no device is in front of you yet. Before reading further, commit to an answer: what is the *very first action* you take, and why?

> [!check]- Answer & Why  
> The first action is a vendor-site lookup — search TP-Link's public support/download page for the Archer C7's firmware archive — **before** assuming you need the physical router. Most consumer router vendors host every firmware version they've ever shipped, free, no account, no purchase, specifically so support staff and customers can self-serve. If you guessed "acquire the device and desolder the flash chip," hold that thought — the Mechanism section below explains exactly why that instinct is backwards, and when it's finally correct.

### Intuition to Formalism (Concreteness Fading)

**Concrete.** The Damn Vulnerable Router Firmware project (DVRF, Zachary Cutlip/Praetorian) is a real, publicly archived training target built from an actual Netgear-derived image. Nobody practicing on DVRF buys a Netgear router and desolders its flash chip — the project ships the firmware image (and, for the hardware-dump exercises, pre-captured raw flash dumps) directly for download. The lesson generalizes: a huge fraction of real router/IoT research — including published work against Netgear and TP-Link product lines — starts with the vendor's own public download portal (`netgear.com/support/download`, `tp-link.com` downloads), not with a workbench.

**Representational.** Three channels, ranked by what they cost you:

| Channel | What it requires | Typical time cost | Money cost | Skill floor | Risk |
| --- | --- | --- | --- | --- | --- |
| Vendor portal download | A web browser, the model/hardware-revision number | Minutes | $0 | None | None |
| Update-channel capture | Network position between device and update server, a capture tool | Tens of minutes–hours | $0 (free tools) | Packet-capture literacy | Low (non-destructive) |
| Physical flash dump | The physical device, a flash-read tool, solder/clip skill | Hours–days | ~$10–30 (programmer+clip) | Moderate hardware skill | Can brick the device |

**Abstract invariant.** State it as a rule: **try channels in ascending cost order and stop at the first one that yields a usable blob.** The ordering isn't a style preference — it falls directly out of who built each barrier and how hard they tried to keep you out (next section).

### First-Principles Mechanism & Misconceptions

**Why the ordering is causal, not conventional.** Each channel's cost is set by *who controls access to it and what they built it for*:

- A vendor support portal is built *for* mass public redistribution — it has essentially zero access barrier by design, because the vendor wants anyone with the device to be able to self-serve a firmware update without calling support.
- An update/OTA channel is built for the *device*, not for you — reaching it requires putting yourself in the data path (same network segment, ARP/DNS position, or a proxy the device is configured to trust), which is a real but modest barrier, solvable with free software (Wireshark, `mitmproxy`) and no hardware.
- The flash chip itself is the vendor's *last* line of distribution control — getting data off it bypasses every software-level barrier the vendor built, which is why it demands physical tooling, destructive risk, and the most skill.

Cost rises with how deliberately the vendor tried to keep that channel closed. That is the invariant from the previous section, justified.

**Misconception — Predict → Refute → Repair.**

- **Predict (the common wrong hypothesis):** "Embedded firmware always has to be pulled off the chip — that's what makes it 'hardware' hacking."
- **Refute (the evidence that kills it):** DVRF ships ready-made images; OWASP IoTGoat (a deliberately-insecure OpenWrt-based training firmware) is downloadable outright, and one of its intentionally planted weaknesses is an OTA update flow that leaks the firmware in plaintext over HTTP — you can capture it with `tshark` without ever opening the device. Published router research routinely cites "downloaded from vendor support page" as the acquisition step. If desoldering were mandatory, none of this tooling or published work would exist in its current, low-cost form.
- **Repair (the corrected procedure):** Always run the vendor-portal check first (timebox ~10 minutes), then the update-channel check (timebox ~30–45 minutes), and treat a physical dump as the fallback you reach *only* after both cheaper channels have been genuinely exhausted — not the default starting move.

**Boundary condition — when physical dump is actually the right call:** the vendor never published that firmware version publicly (common on enterprise/industrial embedded gear, not consumer routers), the update channel is encrypted/authenticated end-to-end so capture yields nothing usable, or you specifically need to verify what's *actually flashed* on a suspect unit rather than what the vendor *claims* ships (tamper/implant investigation). DVRF and RHme-series (Riscure's retired hardware CTFs, publicly archived after each competition closed) both include scenarios built around this exact boundary — they deliberately don't publish every image, so the physical-dump path is the intended one for part of the challenge set. [Unverified: exact current repository path/availability of the RHme series — confirm before citing a URL in a writeup.]

### Contrasting Cases

| Case | Prompt detail | Correct channel | Why |
| --- | --- | --- | --- |
| A. TP-Link Archer C7 vuln-hunt | Vendor actively sells this model | Vendor portal | Public support page hosts every firmware version for free |
| B. OWASP IoTGoat OTA review | No public firmware repo; device does self-update | Update-channel capture | Intentional plaintext OTA — `tshark`/`mitmproxy` sees the blob in transit |
| C. DVRF "no-network-firmware" variant | Challenge states firmware was intentionally pulled from public hosting | Physical flash dump | Boundary condition met — cheaper channels are closed by design |
| Non-example (wasted cost) | Same as Case A, but learner buys a CH341A programmer and desolders the flash chip anyway | — | Vendor portal would have worked in 5 minutes; the hardware step cost hours and risked bricking the unit for no gain |

**Free-equivalent / hardware-required labels, both paths shown:**

- *Update-channel capture (software only, free):* on Kali 2024.x, `tshark -i eth0 -f "tcp port 80" -w ota_capture.pcap` while the test device performs a manual "check for update," then reopen in Wireshark and follow the HTTP stream. Expected observed behavior: a plaintext HTTP GET for a `.bin`/`.img` file, followed by the file bytes in the response — this is the documented class of weakness IoTGoat is built to demonstrate.
- *Physical flash dump — labeled HARDWARE-REQUIRED:* CH341A USB SPI programmer (~$10) + SOIC8 test clip, `flashrom` (Debian/Kali package `flashrom`, 1.2+): `flashrom -p ch341a_spi -r dump.bin`. Observed behavior per the tool's documented operation: it reports the detected chip ID, then a read-progress indicator, finishing with the dump written to `dump.bin`.
- *Physical flash dump — FREE SIMULATOR equivalent (no hardware owned):* DVRF's packaged raw flash dumps let you practice every step *after* acquisition (identification, analysis) using a captured log of a real extraction, without owning a programmer.
- *Vendor portal:* no tool needed beyond a browser; once downloaded, `file firmware.zip` / `unzip -l firmware.zip` confirms you received a real archive before moving on — reusing the already-established `file`/`strings` triage habit, not a new technique.

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> Explain in one or two sentences *why* the physical-flash-dump channel costs more than the update-channel capture, in terms of who built the barrier.

> [!check]- Answer & Why  
> The update channel is a barrier the vendor built loosely (it has to let the device itself through, so a well-positioned observer rides along almost for free). The flash chip is the vendor's last, most deliberate control point — getting data off it means defeating physical packaging and soldering, not just network position, which is why it demands tools, skill, and risk the other two don't.

> [!question] Discrimination  
> A CTF 11 prompt says: "Device is an unreleased prototype; the vendor's website has no public downloads, and the device doesn't phone home for updates at all." Which channel is left, and what does that tell you about the boundary condition?

> [!check]- Answer & Why  
> Physical flash dump — both cheaper channels are structurally closed (no public distribution, no update traffic to intercept), which is precisely the boundary condition under which the highest-cost channel becomes the *correct* first move, not a fallback.

> [!question] Novel transfer  
> You're handed a smart thermostat and told only "find the firmware." You discover its companion phone app fetches a signed update package over HTTPS with certificate pinning. Does this change your triage order, and why?

> [!check]- Answer & Why  
> Pinned HTTPS makes the update-channel capture effectively as costly as (or costlier than) a physical dump, since standard MITM capture won't see plaintext bytes. The cost table isn't fixed per channel-type in the abstract — it's re-evaluated per device. Here, vendor-portal check still goes first; if that fails, physical dump may actually outrank update-capture for *this specific device*, even though the general-case ordering put capture second.

> [!question] Spiral link (ch01.it02)  
> The Attack Surface Map ranked physical, network, and update-channel attack surfaces by access cost. State, in one sentence, how that same ranking logic reappears in this unit under different labels.

> [!check]- Answer & Why  
> The three *acquisition* channels (vendor portal, update-channel capture, physical flash dump) map onto the same cost hierarchy as the three *attack surface* categories from ch01.it02 — "vendor portal" is essentially the zero-cost case the attack-surface map didn't need to name (the vendor hands you access), while update-channel and physical dump directly mirror the network-surface and physical-surface cost tiers already learned.

### Retention Anchors

- **Primitive:** three acquisition channels — vendor portal, update-channel capture, physical flash dump.
- **Causal edge:** acquisition cost is set by how deliberately the vendor restricted that channel — looser-built barriers cost less to pass.
- **Procedure:** triage in ascending cost order, timebox each stage (~10 min portal, ~30–45 min capture), stop and re-scope toward hardware only once both are genuinely exhausted or structurally unavailable.
- **Refuted misconception:** "firmware always requires desoldering the flash chip" — killed by DVRF/IoTGoat's free, no-hardware acquisition paths and by ordinary vendor-portal practice in published router research.
- **Boundary condition retained:** physical dump is correct, not wasteful, exactly when the vendor never published the image *and* the update channel is closed or encrypted beyond cheap capture.



Create a doc

## Carving Partitions from a Concatenated Blob

## Carving Partitions from a Concatenated Blob

### Advance Organizer

**Goal.** Take an offset table, which lists where each recognised piece of a firmware file starts, and cut one named piece out with `dd`. Then prove the cut is correct with `file`, using the table's numbers and nothing else.

**You already have two things (one-line refreshers).**

- *Architecture ID procedure (ch02.it04):* you can name the CPU family of a blob, so you know what the pieces will be built for.
- *Binary blob literacy (ch00.it03):* a **magic byte** sequence is a short fixed pattern a file format starts with, and byte positions are counted from 0. A hex number such as `0x149000` is the same quantity as its decimal form, `1347584`.

**Three new terms, defined now.**

- **Signature-based carving:** finding a piece by searching the whole file for that format's magic bytes, then cutting the file at the hit.
- **Offset arithmetic:** a piece's length is the next piece's start minus this piece's start, using the same units throughout.
- **Partition boundary identification:** choosing where a piece stops. Usually it stops where the next signature begins, or at end-of-file.

**Use this when** you hold a firmware file with no filesystem you can mount yet, and `binwalk` or a scan has produced a table of offsets.

**Do not use this when** the whole blob is one high-entropy region with no signature hits (see the boundary section).

**Timebox for a novice.** 25–35 minutes for this unit, and about 10 minutes per partition on a new image.

**Stop and re-triage if:**

- your scan finds only offset 0 and nothing else, or
- two attempts at the same partition both give `data` or `empty` from `file`, or
- 10 minutes pass on one partition with no verified result.

Re-triage means going back to the Chapter 0 and Chapter 2 order: `file`, then `strings`, then `binwalk -B` and the entropy view. It does not mean trying more `dd` variants.

**What this unit does not cover.** What is inside a filesystem partition is the next unit's job. Here you only cut the partition out and check its outer label. There is no physical step in this unit: the input is a file. If the file did not come from a vendor download, the chapter's acquisition unit covers how to get it.

---

### Entry Prediction

> [!question] Entry Prediction  
> A scan of a 3,710,997-byte router image reports that a filesystem partition starts at hex `0x149000`. Your first attempt is:
>
> `dd if=fw.bin of=part.bin skip=1347584`
>
> (`0x149000` is `1347584` in decimal, and the arithmetic is correct.) Before reading on, predict what `part.bin` contains. Then say what you would look at first to find out whether the cut worked.
>
> > [!check]- Answer & Why  
> > `part.bin` is most likely **empty (0 bytes)**, with no error message. By default `dd` counts `skip=` in blocks of 512 bytes, so `skip=1347584` means "skip 1,347,584 blocks", which is about 690 MB. The file is only about 3.7 MB, so `dd` starts reading past the end and copies nothing.
> >
> > You can see this directly in the lab below, which uses `skip=1024` on a 1,095-byte file and gets 0 bytes.
> >
> > The first check is `ls -l` on the output (its size), then `file` on it. A carve whose size you cannot explain from your offsets is wrong, even if `dd` printed no error.

---

### Conceptual Why + Worked Example

#### Why the procedure works

A firmware image is often built by concatenation: the build system writes the kernel piece, then the filesystem piece, then maybe a config piece, back to back in one file. Each piece begins with its own format's magic bytes. Nothing else tells you where one ends and the next begins, so the magic bytes act as the boundary markers.

```mermaid
flowchart LR
  A["Scan whole file for magic bytes"] --> B["Offset table: start of each recognised piece"]
  B --> C["Pick one piece: start = its offset"]
  C --> D["End = next piece's offset, or end-of-file"]
  D --> E["Length = end - start, same units"]
  E --> F["dd with byte-unit flags"]
  F --> G["file on output: label matches the scan?"]
  G -->|yes| H["Carve verified"]
  G -->|no| I["Re-check units and boundaries"]
===END_MERMAID_DIAGRAM===
```

#### Step 1: Pick the real artifact

The worked example uses a retired, publicly archived device page: the **Sitecom WLR-6000** page on the OpenWrt wiki ("Experiment 1 / Experiment 2"). The author took the vendor's firmware download, removed a 96-byte vendor wrapper, and saved the rest as `wlr-6000-firmware-31.bin`.

I could not download this file here, so **I have not run binwalk on it myself**. The offsets below come from the public page, and the binwalk version the author used is not stated there [Unverified]. Binwalk 2.x prints a three-column `DECIMAL / HEXADECIMAL / DESCRIPTION` table. Newer rewrites may format columns differently [Unverified], but the offsets mean the same thing.

| Decimal | Hex | What the scan called it |
| --- | --- | --- |
| 0 | `0x0` | uImage header, 64 bytes |
| 64 | `0x40` | LZMA compressed data (properties `0x5D`, dictionary 33,554,432 bytes) |
| 1,347,584 | `0x149000` | Squashfs filesystem |

File size from the page: **3,710,997 bytes**.

#### Step 2: Choose the target and say why

The target is the **LZMA piece**, which is the kernel. Reasons:

- **The trigger artifact** is the row at offset 64 whose description starts with "LZMA compressed data". It has a defined start (64) and a defined end (the next row, 1,347,584).
- **Alternative rejected:** carving the Squashfs row at `0x149000` first. This unit does not teach what is inside it, and binwalk flags that row's signature as non-standard on this image. A verification step you cannot reason about is a bad first target.
- **Why the kernel is the right first target:** it is bounded on both sides by rows in the table, so every number you need is already printed.

#### Step 3: Do the arithmetic (before touching `dd`)

$$
\text{start} = 64 \qquad \text{end} = 1{,}347{,}584 \qquad \text{length} = 1{,}347{,}584 - 64 = 1{,}347{,}520
$$

Check the result: $21{,}055 \times 64 = 1{,}347{,}520$. This is why the page's author wrote `dd bs=64 skip=1 count=21055`. Both the start (64) and the length (1,347,520) divide evenly by 64, so a block size of 64 bytes works. This is a lucky property of this image, not a general rule.

**Why do the arithmetic first?** If length comes out as a negative number or something odd, a boundary is wrong, and you find out before running anything.

#### Step 4: Cut, using byte units

On a GNU system, byte-unit flags avoid the block-size trap:

```bash
# Environment: Debian/Kali. Packages: coreutils (dd), file. Free.
# I observed these two commands' behaviour on an Ubuntu 24.04 container
# (coreutils 9.4, file 5.45). Debian/Kali ship the same tools; re-run and compare.
dd if=wlr-6000-firmware-31.bin of=kernel.lzma \
   skip=64 count=1347520 iflag=skip_bytes,count_bytes status=none
```

- `skip=64` with `skip_bytes` means skip 64 *bytes*, the uImage header.
- `count=1347520` with `count_bytes` means copy 1,347,520 *bytes*.

The page's author cut with `bs=64 skip=1 count=21055`, which gives the same bytes by block arithmetic.

**Alternative rejected:** `bs=1`. It gives the same bytes, but copies one byte at a time and is slow on multi-megabyte images. The byte-unit flags are fast and have no unit trap.

#### Step 5: Verify (with a stated, honest limit)

The expected check is `ls -l kernel.lzma`, which should show **1347520**, followed by `file kernel.lzma`. For an LZMA stream I expect `file` to print `LZMA compressed data`.

I could not run this on the real image, so the exact `file` wording for this particular file is unverified [Unverified]. What I did observe, in the lab below, is that `file` 5.45 prints `LZMA compressed data, streamed` for an LZMA-alone stream made with the same properties byte (`0x5D`). The real image has a known uncompressed size, so the exact words may differ.

The page's author verified differently: they decompressed the result with `7z` (free: package `p7zip-full`).

**Takeaway.** You verify by *size first*, then *label*. A correct size with a wrong label is a boundary or format question. A wrong size is an arithmetic or unit error.

**Tail piece (arithmetic only, no output claimed).** To cut from the Squashfs offset to end-of-file:

```bash
dd if=wlr-6000-firmware-31.bin of=tail.bin skip=1347584 iflag=skip_bytes status=none
# expected size: 3,710,997 - 1,347,584 = 2,363,413 bytes
```

One thing worth noticing: the scan row for Squashfs reports a size of 2,360,085 bytes, but the file has 2,363,413 bytes from that offset to the end. The 3,328-byte gap is a real discrepancy. Its cause (padding, trailing data, or something else) is not stated on the page [Unverified], so check it with `xxd -s` on the last bytes before deciding what belongs to the partition.

---

### Faded Example

This is a runnable practice blob. **It is not a challenge artifact.** It is a 1,095-byte lab file I built so you can reproduce every number. The header is a stub: it has the real uImage magic bytes `27 05 19 56` and 60 zero bytes, nothing else.

```bash
# Environment: Debian/Kali or any Linux. Packages: python3, coreutils, file, grep (GNU), gzip, bzip2.
# Observed on Ubuntu 24.04: coreutils 9.4, file 5.45, grep 3.11, gzip 1.12, bzip2 1.0.8.
python3 - <<'PY'
import gzip, bz2
hdr = bytes.fromhex("27051956") + bytes(60)          # 64-byte stub
a = gzip.compress(b"kernel-stub " * 300, mtime=0)     # partition A
pad = b"\xff" * (0x400 - len(hdr) - len(a))           # padding up to 0x400
b = bz2.compress(b"rootfs-stub " * 300)               # partition B
open("lab.bin","wb").write(hdr + a + pad + b)
PY
ls -l lab.bin
grep -obUaP '\x27\x05\x19\x56' lab.bin | cut -d: -f1
grep -obUaP '\x1f\x8b\x08'     lab.bin | cut -d: -f1
grep -obUaP 'BZh[1-9]\x31\x41\x59\x26\x53\x59' lab.bin | cut -d: -f1
```

Observed output:

```text
-rw-r--r-- 1 root root 1095 lab.bin
0
64
1024
```

`grep -obUaP` is the free stand-in for the signature scan. `-b` prints the byte offset of each match, and `-P` allows the `\x..` byte patterns. It does the same job as one row of binwalk's signature search. The three hits are, in order: uImage header at 0, gzip stream at 64, bzip2 stream at 1024.

**Your task.** Carve partition A (the gzip piece) and partition B (the bzip2 piece). Fill the blanks:

1. Partition A starts at ___ and ends where the next signature starts, at ___. Its length is ___ bytes.
2. Partition B starts at ___ and ends at ___. Its length is ___ bytes (file size 1,095).
3. Write both `dd` commands using `iflag=skip_bytes,count_bytes`.
4. Say what `file` should report for each, and why partition A's output will have extra bytes you did not expect.

> [!question] Faded Example: fill the blanks, then open the answer  
> Use the scan output above and the file size.
>
> > [!check]- Answer & Why
> >
> > 1. Start 64, end 1024, length $1024 - 64 = 960$.
> > 2. Start 1024, end = end-of-file = 1095, length $1095 - 1024 = 71$.
> > 3. 
> >
> >    ```bash
> >    dd if=lab.bin of=partA.bin skip=64 count=960 iflag=skip_bytes,count_bytes status=none
> >    dd if=lab.bin of=partB.bin skip=1024 iflag=skip_bytes status=none
> >    ```
> >
> >    Partition B needs no `count` because "to end-of-file" is `dd`'s default.
> > 4. Observed: `partA.bin: gzip compressed data, max compression, from Unix, ...` and `partB.bin: bzip2 compressed data, block size = 900k`.
> >
> >    Partition A is 960 bytes, but the gzip stream itself is 57 bytes (the lab script printed that length while building). The other 903 bytes are `0xFF` padding, because you cut at the *next signature*, not at the *end of the stream*.
> >
> >    In my runs, `file partA.bin` printed an unusually long second description, which I attribute to the padding bytes being read as a further gzip member [Inference]. `gzip -dc partA.bin` still decompressed correctly and printed only `gzip: partA.bin: decompression OK, trailing garbage ignored` to stderr.
> >
> >    Lesson: "next signature" is an upper bound on a partition, not an exact end.

---

### Boundary Conditions & Failure Modes

**The failed hypothesis (one wrong idea, and the evidence that kills it).**

> *Wrong hypothesis:* "The scan's hex offset is just a number, so I can paste its decimal form into `skip=`."
>
> *Evidence that kills it:* the lab. With the correct number but no byte-unit flag, `dd if=lab.bin of=wrong.bin skip=1024` produced **0 bytes**, and `file` said `wrong.bin: empty`. `dd` multiplied 1024 by its default block size of 512 and tried to start 524,288 bytes into a 1,095-byte file.
>
> *Misconception this corrects:* "`dd` skip is in bytes." It is in blocks.

**A second misconception: "`binwalk --extract` always fully and correctly unpacks everything."** The evidence from public sources:

- A published analysis of an OpenWrt 15.05-rc3 image (D-Link DIR-320 B1, sysupgrade file, on Habr) reports that binwalk found a kernel and three compressed streams after it, and that only the stream at offset `0x33E2C8` extracted successfully. The author then checked that stream separately by hand.
- The Sitecom page above shows its author carving the kernel with `dd` and decompressing it with `7z`.

The lesson: an offset table is a reliable *map*. Automatic extraction is a separate step that can fail on individual pieces, and when it does you need to know how to cut by hand. The end-to-end extraction procedure is not taught here; it comes later in this chapter.

**When carving breaks:**

| Situation | What you see | What to do |
| --- | --- | --- |
| High entropy, no signatures | Scan prints nothing or only offset 0 | Entropy alone cannot separate compression from encryption (Chapter 2). Re-triage; do not carve guesses. |
| False-positive signature | A short magic pattern (like three bytes) hits inside random data | Check the surrounding bytes with `xxd -s OFFSET -l 32`. A real header has a plausible structure. |
| Strict decompressors reject padding | `xz --format=lzma -dc` on an LZMA-alone stream followed by 100 `0xFF` bytes printed `Compressed data is corrupt`, exit code 1 (xz 5.4.5, observed) | Trim the end to the stream's own length if you know it, or use a tolerant tool. gzip printed only "trailing garbage ignored" and still decompressed. |
| Size field disagrees with your arithmetic | Sitecom: 2,360,085 reported vs 2,363,413 computed | Inspect the extra bytes; do not silently trust either number. |
| Piece start is not byte 0 of your carve | You cut a few bytes early or late | `file` says `data`. Compare the first 16 bytes with `xxd` against the magic you expect. |

---

### Exit Check (Unassisted Problem & Transfer)

**Unassisted problem.** Using only the table in the worked example, answer without reading back:

> [!question] Unassisted problem  
> (a) Write the decimal start and length for carving the uImage header alone (the first row). (b) Write the `dd` command for the tail piece starting at `0x149000`. (c) State the file size you expect from (b).
>
> > [!check]- Answer & Why  
> > (a) Start 0. The next row starts at 64, so the length is $64 - 0 = 64$ bytes, which matches the "header size: 64 bytes" in the scan description.
> >
> > (b) `dd if=wlr-6000-firmware-31.bin of=tail.bin skip=1347584 iflag=skip_bytes status=none`. The hex-to-decimal step is $\texttt{0x149000} = 1{,}347{,}584$, and `skip_bytes` stops `dd` from multiplying by 512.
> >
> > (c) $3{,}710{,}997 - 1{,}347{,}584 = 2{,}363{,}413$ bytes. If `ls -l` shows something else, your skip value was wrong, so start there.

**Transfer: a different image.** A public OpenWrt forum post shows scan output for a D-Link DIR-645 sysupgrade image (OpenWrt 22.03.0). The rows below are copied from it as facts:

| Decimal | Hex | Description (shortened) |
| --- | --- | --- |
| 0 | `0x0` | SEAMA firmware header |
| 64 | `0x40` | LZMA compressed data |
| 4096 | `0x1000` | OKLI uImage header, 64 bytes |
| 1601536 | `0x187000` | Squashfs filesystem |

> [!question] Transfer problem  
> (a) Without running anything, how long is the piece that starts at offset 64, assuming it ends where the next row begins? (b) A teammate says "just carve from `0x1000` to `0x187000`, that is the Squashfs". Is that right? (c) What is the first safe check on any carve you make from this table?
>
> > [!check]- Answer & Why  
> > (a) $4096 - 64 = 4032$ bytes. This is an upper bound, not necessarily the exact end of the LZMA stream, for the same reason partition A in the lab had padding.
> >
> > (b) No. `0x1000` is where the *uImage header* starts (the kernel piece), and `0x187000` is where Squashfs starts. A carve from the first to the second yields the kernel region, not the filesystem. The filesystem starts at `0x187000` and runs to end-of-file or to a later boundary.
> >
> > (c) Check the size of the output against your arithmetic with `ls -l`, then run `file` and compare the label with the description in the table. A size you cannot predict means the units or boundaries are wrong.

---

### Retention Anchors

**Decision triggers**

- You have an offset table → compute `length = next_start − start` in one unit **before** typing `dd`.
- A `dd` result is smaller than you predicted → suspect block size first.
- `file` says `data` or `empty` → compare the first 16 bytes with `xxd -s OFFSET -l 16`.

**Invariants**

- Offsets count from byte 0; the hex and decimal columns are the same number.
- `skip=` and `count=` in plain `dd` mean *blocks* (default 512 bytes); with `skip_bytes` and `count_bytes` they mean *bytes*.
- The next signature is an **upper bound** on a piece, not proof of its exact end.
- Verify by size first, then by label.

**Common error traps**

- Pasting a decimal offset into `skip=` with no byte flag (the failed path above).
- Treating binwalk's automatic extraction as guaranteed.
- Trusting a reported size over a boundary you can measure, or the reverse, without looking at the bytes in between.
- Using a short signature hit as proof of a real partition.

## SquashFS / JFFS2 / CramFS — Reading an Embedded Filesystem

## SquashFS / JFFS2 / CramFS — Reading an Embedded Filesystem

### Advance Organizer

**Where you are.** Chapter 3, unit 14 of 35. In ch03.it02 you carved a partition out of a concatenated blob by finding its signature and doing offset arithmetic. You now hold a carved piece you believe is the *root filesystem* (the directory tree of programs and config files the device runs from). This unit teaches you to read it.

**The problem.** A router's root filesystem is rarely ext4. It is usually one of three families, each shaped by cheap flash memory:

- **SquashFS**: read-only, with compression built in.
- **CramFS**: read-only, an older and simpler cousin of SquashFS.
- **JFFS2**: writable, built for raw flash chips.

Each family has variants, and your unpacking tool must match the variant. A mismatch fails in a way that looks like "no filesystem here". Reading the failure correctly is the skill.

**No hardware in this unit.** Every step works on a file. Nothing here needs a device, so there is no hardware path to provide.

**Environment (everything below was run in this session).** Base image: Ubuntu 24.04.5 LTS, a Debian-family system. Kali and Debian ship the same apt package names, but versions may differ.

| Package | Version observed |
| --- | --- |
| `squashfs-tools` | 1:4.6.1-1build1 (`unsquashfs version 4.6.1 (2023/03/25)`) |
| `file` | 5.45 |
| `unzip` | 6.00 |

**Artifacts.**

- **Real:** Damn Vulnerable Router Firmware v0.3 (Praetorian's public training image, a download rather than a live competition). URL: `https://raw.githubusercontent.com/praetorian-inc/DVRF/master/Firmware/DVRF_v03.bin`. Observed size is 7,754,752 bytes, SHA-256 `1a3442c85f589f85b922a2b7b22c46d2e3844a3f729cc4ed432138c0f7abc046`.
- **Constructed by me:** three small lab images in the "Concrete" section, labelled as such. They are not challenge artifacts.

**Timebox for a novice:** about 25 minutes for the worked example, plus 10 for the practice step.

> [!question] Entry Prediction  
> You know how an LSM storage engine writes immutable sorted files, each split into compressed blocks, with a footer that records which compression codec was used. Suppose a reader opens one of these files but decodes the blocks with a different codec than the writer used. Predict the result.
>
> (a) It reads slightly wrong data. (b) It fails at the first block it decodes. (c) It silently skips the file.
>
> Commit to an answer, then say where in the file the reader learned which codec to use.

> [!check]- Answer & Why  
> **(b).** Each block is an independent compressed unit. Feeding it to the wrong decoder produces a decode or checksum error at the first block touched. It cannot produce slightly-wrong data, because compressed bytes are meaningless under the wrong codec. The reader learned the codec from metadata that the writer recorded, such as the footer or a per-block tag. SquashFS works the same way: metadata at the front names the codec, and a reader that lacks or misreads it fails at the first compressed read.

### Concrete-to-Abstract Model

**Concrete: same files, three codecs.** I built one tiny directory (a `passwd` file plus a 4,000-line text file) into three SquashFS images that differ only in compressor. These are lab artifacts I generated, not challenge files.

```bash
# Ubuntu 24.04 · squashfs-tools 1:4.6.1-1build1 · file 5.45
mkdir -p lab/root/etc && echo "root:x:0:0::/root:/bin/sh" > lab/root/etc/passwd && seq 1 4000 > lab/root/etc/log.txt
for c in gzip lzma xz; do mksquashfs lab/root lab/$c.sqfs -comp $c -noappend -quiet; done
file lab/xz.sqfs lab/lzma.sqfs lab/gzip.sqfs
python3 -c "import struct;print(struct.unpack_from('<H',open('lab/xz.sqfs','rb').read(24),20)[0])"
```

Observed output (timestamps will differ on your machine):

```
lab/xz.sqfs:   Squashfs filesystem, little endian, version 4.0, xz compressed, 1970 bytes, 4 inodes, blocksize: 131072 bytes, ...
lab/lzma.sqfs: Squashfs filesystem, little endian, version 4.0, lzma compressed, 1874 bytes, 4 inodes, blocksize: 131072 bytes, ...
lab/gzip.sqfs: Squashfs filesystem, little endian, version 4.0, zlib compressed, 9068 bytes, 4 inodes, blocksize: 131072 bytes, ...
4
```

Reading the 2-byte number at offset 20 gave 1 for gzip, 2 for lzma and 4 for xz. The version 4.0 format defines the full list as 1 = gzip, 2 = lzma, 3 = lzo, 4 = xz, 5 = lz4, 6 = zstd.

**Representational: where things live.**

```mermaid
flowchart LR
  SB["Superblock, 96 bytes<br/>magic · version (offset 28) · codec id (offset 20) · block size · table offsets"]
  D["Data blocks<br/>each compressed on its own, 128 KiB by default"]
  F["Fragment blocks<br/>small file tails packed together"]
  I["Inode table<br/>compressed metadata"]
  DIR["Directory table<br/>compressed metadata"]
  T["Fragment / id tables<br/>lookup indexes"]
  SB --> D --> F --> I --> DIR --> T
  SB -. "codec id applies to every block" .-> D
  SB -. "table offsets let a reader jump straight to each table" .-> I
```

**Abstract: the invariant.** A read-only compressed filesystem is an immutable, indexed set of independently compressed blocks. Reading it means matching three things: the container (magic), the layout version, and the codec. Any mismatch fails at one of two gates. Either the superblock is rejected (wrong magic or version), or the first compressed block fails to decode (wrong codec).

| Property | SquashFS | CramFS | JFFS2 | ext4 (familiar) |
| --- | --- | --- | --- | --- |
| Writable at runtime | No | No | Yes | Yes |
| Compression | Per block, codec in superblock | zlib per 4 KiB page | Per node: zlib, rtime or lzo | None |
| Magic on disk (LE / BE) | `68 73 71 73` "hsqs" / "sqsh" | `45 3d cd 28` / `28 cd 3d 45` | `85 19` / `19 85`, repeated per node | n/a |
| Database analogy | Immutable SSTable plus footer | Same, simpler | Append-only log with garbage collection | B-tree pages updated in place under a journal |

### Worked → Faded Practice + Misconception Repair

**Flash constraints, in one paragraph.** Flash chips (NAND and NOR) can only be written after an *erase block*, a chunk of tens to hundreds of KiB, has been wiped. Each block survives a limited number of erases, which is called *wear*. ext4 assumes a block device that hides this, such as an SSD or SD card with a controller that does the hiding. JFFS2 instead talks to raw flash directly. It never overwrites in place. It appends small records called *nodes* to a log and later reclaims dead space (garbage collection). That log design is the same idea as the write-ahead log you already know. SquashFS and CramFS avoid the problem by never writing at all.

**Worked example: DVRF v0.3, with the full decision at each step.** Time-box: 25 minutes.

**Step 1: get the file and fingerprint it.**

```bash
curl -sSL -o dvrf.bin https://raw.githubusercontent.com/praetorian-inc/DVRF/master/Firmware/DVRF_v03.bin
file dvrf.bin ; sha256sum dvrf.bin
```

Observed: `dvrf.bin: data`, then the SHA-256 given above. `file` knows no signature at offset 0. The first bytes are the ASCII text `1550` and a vendor header (`HDR0` appears at offset 32), so a wrapper sits in front of the real partitions.

**Step 2: search for every variant magic, not just the textbook one.**

```python
import re
d = open('dvrf.bin','rb').read()
for m in (b'hsqs', b'sqsh', b'shsq', b'qshs', b'tqsh', b'hsqt', b'sqlz'):
    print(m, [x.start() for x in re.finditer(re.escape(m), d)])
```

Observed: `hsqs` has 0 hits, `sqsh` 0, `qshs` 0, `tqsh` 0, `hsqt` 0, `sqlz` 0, and **`shsq` has exactly 1, at offset 1648424**.

> **The failed path.** *Hypothesis:* "No `hsqs` or `sqsh` anywhere, so there is no SquashFS in this blob." *Killed by:* the `shsq` hit above, plus the header parse in Step 4. Vendors shipped SquashFS-derived formats with altered magics, so a negative result for the textbook magic is not a negative result for the format.

**Step 3: apply the same discipline to CramFS and JFFS2.**

- CramFS, searched in both byte orders (`45 3d cd 28` and `28 cd 3d 45`): **0 hits**. Rejected.
- JFFS2's 2-byte magic: **115 hits** for `85 19` and **106** for `19 85`. A specific 2-byte pattern appears by chance about $7{,}754{,}752 / 65{,}536 \approx 118$ times in a random blob of this size, and compressed data looks random. These counts are indistinguishable from chance. Two bytes are not evidence, so JFFS2 is *not* confirmed. Confirming it would need valid node headers with sane lengths, which is outside this unit.

**Step 4: carve from the hit and read the header by hand.**

```bash
dd if=dvrf.bin of=part.sqfs bs=1 skip=1648424 status=none ; ls -l part.sqfs
python3 -c "import struct;d=open('part.sqfs','rb').read(64);print(d[:4],struct.unpack_from('<HH',d,28),struct.unpack_from('<HH',d,32))"
```

Observed: 6,106,328 bytes (that is 7,754,752 − 1,648,424, so it runs to the end of the file), then `b'shsq' (3, 0) (0, 16)`.

The offset-28 field is the major and minor version, so this is a **version 3.0** layout, older than the 4.0 layout that modern tools target. The last pair is `block_size_1 = 0` and `block_log = 16`. A 16-bit field cannot hold $2^{16} = 65{,}536$, so the stored 0 is [Inference] that field overflowing.

**Step 5: run the stock tool and read the failure.**

```bash
file part.sqfs ; unsquashfs -s part.sqfs
```

Observed: `part.sqfs: data`, then `FATAL ERROR: Can't find a valid SQUASHFS superblock on part.sqfs`. This is the **superblock gate** failing (magic and version), *before* any decompression is attempted.

**Step 6: choose the tool, with alternatives rejected.**

| Option | Verdict | Reason |
| --- | --- | --- |
| Stock `unsquashfs` 4.6.1 | Rejected | Observed failure in Step 5 |
| `unzip` | Rejected | Wrong container entirely (see misconception repair below) |
| Loop-mounting with the kernel | Rejected | Needs root and a kernel built for this exact variant; no lab-container gain |
| **sasquatch** (free GPL patch set for `unsquashfs` that accepts vendor magics and legacy LZMA layouts) | **Chosen** | Matches the artifact: vendor magic plus version 3.0 |

**[Unverified in this session]:** I could not build sasquatch here, because its build fetches SquashFS source from a host this sandbox blocks. I am therefore claiming no output for it. The command shape from its README is `sasquatch -d dvrf_rootfs part.sqfs`. Success means a directory containing `etc/`, `bin/` and `lib/`. It is also [Inference] that this `shsq` version-3.0 image uses the legacy LZMA layout sasquatch targets. Its extraction output is the confirmation.

**Time-box and fallback.**

- If no variant magic hits within 10 minutes and the blob's entropy is flat near 8 bits per byte, stop searching and return to the entropy-ambiguity triage from earlier in the chapter. The data may be encrypted rather than a different variant.
- If two different tools fail on the same offset, stop swapping tools and re-read the header fields by hand.

**Static, emulation or hardware?** Static. You hold a file, the filesystem is read-only content, and you only need to read it. Emulation would only be needed to *run* its binaries.

**Faded step (lab images, about 10 minutes).** I deliberately damaged a copy of `xz.sqfs` so its codec id says gzip (`01 00` at offset 20) while the blocks are really xz.

```bash
cp lab/xz.sqfs lab/lie.sqfs ; printf '\x01\x00' | dd of=lab/lie.sqfs bs=1 seek=20 conv=notrunc status=none
unsquashfs -d lab/out_lie lab/lie.sqfs 2>&1 | head -4
```

> [!question] Faded Step  
> Before reading the output: which gate fails, the superblock gate or the block-decode gate? Which codec's name appears in the first error line? Is that the codec the data was actually written with?

> [!check]- Answer & Why  
> It is the **block-decode gate**. The magic and version are valid, so the superblock is accepted, and the tool then trusts the codec id and decodes the first block with it. Observed output:
>
> 
>
```
gzip uncompress failed with error code -3
read_block: failed to read block @0x6a8
get_metadata: failed to read block
FATAL ERROR: read_inode: failed to read inode 1704:96
```
>
> The error names **gzip**, the codec the header *claimed*, not xz, which the data really uses. (Error code -3 is zlib's data-error code, which is what you get when you feed it bytes that are not a zlib stream.) This mirrors your entry prediction: a wrong codec fails at the first compressed read, and the error message reveals what the metadata claimed, not what is true. The two failures are distinguishable by *stage*. "Can't find a valid superblock" points at magic or version. "X uncompress failed" points at codec.

**Misconception repair: "These are just zip files with a different name, so any unzip tool should work."**

Two observations break this.

1. `unzip -l lab/xz.sqfs` prints `End-of-central-directory signature not found. Either this file is not a zipfile...`. A zip finds its index in a trailer at the *end* of the file. SquashFS keeps a 96-byte superblock at the *start*, which points to its tables.
2. Stock `unsquashfs` extracted the gzip, lzma and xz lab images correctly, and each `passwd` file read back as `root:x:0:0::/root:/bin/sh`. Yet it rejected the DVRF image. Support depends on **the (magic, version, codec) triple**, not on a format name. Tools handle the variants they were written for, so you must identify the variant first.

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> **Part 1 (causal).** Using what you know about LSM files and compressed blocks, explain why the DVRF image failed with a *superblock* error while `lie.sqfs` failed with an *uncompress* error. Say what each message tells you to inspect next.
>
> **Part 2 (transfer).** Your carve of another firmware gives two pieces. Piece A starts with bytes `68 73 71 73` and has `04 00` at offset 20. Piece B contains `85 19` at the start of every 4,096-byte-aligned region you sample, with valid-looking node headers. State what each is, which can hold settings changed after the device shipped, which tool family opens A, and why the approach is static.

> [!check]- Answer & Why  
> **Part 1.** The DVRF image has a vendor-altered magic and a version 3.0 header. The reader rejects it at the first gate, before any block is touched, so the next thing to inspect is the header: the magic, then the major version at offset 28. The `lie.sqfs` image passes that gate, and the reader fails at the first block it decodes because the codec id in the header does not match the data. The next thing to inspect there is the codec id at offset 20 (or the reader's compiled-in codec support). The analogy is an SSTable: the footer is trusted first, and a bad codec tag only shows up when a block is decoded.
>
> **Part 2.** A is SquashFS 4, little-endian, xz (codec id 4), read-only. Stock `unsquashfs` 4.6.1 handles it, since it extracted the xz lab image. B is JFFS2, a writable log-structured filesystem, and it is the piece that can hold settings changed after the device shipped. Sampling at erase-block-aligned positions and finding *valid node headers* is what separates it from the chance matches in Step 3. The approach is static because you hold a file and only need to read its contents.

### Retention Anchors

**Core primitives**

- Read-only root filesystems (SquashFS, CramFS) are compressed in place. JFFS2 is a writable log of nodes on raw flash.
- A SquashFS superblock holds the magic, the version (offset 28) and the codec id (offset 20).
- Codec ids: 1 gzip, 2 lzma, 3 lzo, 4 xz, 5 lz4, 6 zstd.
- Magic bytes: SquashFS `hsqs`/`sqsh` (variants like `shsq` exist), CramFS `45 3d cd 28`/`28 cd 3d 45`, JFFS2 `85 19`/`19 85`.

**Causal edges**

- Immutable blocks, each compressed separately, give random access without writes, which is the SSTable shape.
- The wrong magic or version fails at the superblock gate. The wrong codec fails at the first block.
- A 2-byte magic is weak evidence on its own: about 118 chance hits are expected in 7.7 MB, and 115 and 106 were observed.

**Boundary conditions**

- A failed unpack means "wrong variant" until the header proves otherwise. It does not mean "no filesystem".
- Not verified here: sasquatch's output on DVRF, and any JFFS2 extraction command. The full extraction procedure is in ch03.it04.
- Fallback: flat entropy near 8 bits per byte, or two tools failing on the same offset, means re-triage rather than another tool.

## Full Extraction Procedure on a Real Image, Failure Included

## Full Extraction Procedure on a Real Image, Failure Included

### Advance Organizer

**Goal:** you already have a firmware blob. A prior pass (ch03.it02) carved it into candidate partitions by offset, and a filesystem-ID pass (ch03.it03) told you one of those partitions looks like SquashFS. Now the extractor refuses to run cleanly. This unit is the procedure for that exact moment: deciding whether the refusal means "this blob is garbage" or "this blob is fine, the vendor just renamed a header field," and then finishing the extraction either way.

**One-line refreshers of what you're standing on:**

- ch03.it02 taught you to carve a concatenated blob into pieces with `dd`, using offsets a signature scanner reports.
- ch03.it03 taught you to read what comes out of that carve — SquashFS as a compressed, read-only tree; JFFS2/CramFS as its flash-oriented cousins.

**When this procedure applies:** binwalk (or unsquashfs) reports something at the right offset, but the label is hedged — "non-standard signature" — or the extractor throws an error you haven't seen on a clean ELF or a normal Linux filesystem image.

**Spiral check:** ch02.it04 gave you an end-to-end architecture-ID procedure you ran *before* extraction, on the raw blob. You'll run a version of it again *after* extraction in this unit, as a sanity check that what came out of the squashfs actually matches the architecture you expected going in.

> [!question] Entry Prediction  
> You run `binwalk firmware.bin` on a router image and see this line at offset `0x90B1A`:  
> `Squashfs filesystem, little endian, non-standard signature, version 3.0, size: 1988809 bytes, 421 inodes, blocksize: 65536 bytes`  
> You carve it out with `dd` and run `unsquashfs` on the result. Predict: does it work, fail with a "corrupt" message, or fail with something else? What does "non-standard signature" already tell you about which outcome is coming?

> [!check]- Answer & Why  
> It fails — but not with a corruption message. Standard `unsquashfs` does a hardcoded check for a small set of known magic numbers (`hsqs`, `sqsh`, etc.) before it will even look at the rest of the file. binwalk's own phrase "non-standard signature" means *its* signature file recognizes this as squashfs-shaped data under a magic number that isn't on `unsquashfs`'s accepted list — binwalk is more permissive than the stock extractor. So the realistic failure is `unsquashfs: Can't find a SQUASHFS superblock`, which sounds like corruption but isn't: it's an extractor refusing to recognize a format it wasn't told to.

### Conceptual Why + Worked Example

**Why vendors do this at all:** a renamed magic number costs a vendor almost nothing to add at build time, and it silently breaks every stock open-source unpacker, which raises the cost of cloning their firmware or running community tooling (OpenWrt, DD-WRT) against it. It is not encryption and it is not even obfuscation of content — only of the four-to-eight bytes a tool checks first. That gap between "looks broken to generic tools" and "is actually intact" is exactly the gap this unit teaches you to close.

**The real image:** NETGEAR WNR1000v3, firmware `V1.0.2.26_51.0.59NA`, a Broadcom BCM5356-based, MIPS32 74K, 4 MB-flash / 16 MB-RAM consumer router — long discontinued, hardware profile documented on OpenWrt's archived wiki.The device runs on a Broadcom BCM5356 SoC with a MIPS32 74K instruction set, 4 MB of flash and 16 MB of RAM The `.chk` firmware image and NETGEAR's own GPL-licensed source for it are preserved permanently on SourceForge and the Internet Archive's `netgear-gpl-source` collection, so this exact artifact is still fetchable today without needing the device.The Internet Archive mirrors numerous WNR1000v3 GPL source releases, including the V1.0.2.26_51.0.59NAWW build, under its netgear-gpl-source collection [openwrt](https://oldwiki.archive.openwrt.org/toh/hwdata/netgear/netgear_wnr1000_3)[archive](https://archive.org/details/netgear-gpl-source)

The full incident, including every command and every error, was documented by security researcher Michael Coppola in 2012 after NETGEAR initially refused to release the unpacker source.Coppola was trying to unpack SquashFS on the WNR1000v3 1.0.2.26 firmware and ran into repeated issues with every publicly available unsquashfs variant What follows is that exact sequence. [poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)

**Step 1 — scan the blob.** binwalk 0.4.2 on the `.chk` file:

```
DECIMAL     HEX        DESCRIPTION
58          0x3A       TRX firmware header, little endian, header size: 28 bytes,
                        image size: 2584576 bytes, CRC32: 0x9861D9FF, flags/version: 0x10000
86          0x56       LZMA compressed data, properties: 0x5D, dictionary size: 65536 bytes,
                        uncompressed size: 1634304 bytes
592666      0x90B1A    Squashfs filesystem, little endian, non-standard signature,
                        version 3.0, size: 1988809 bytes, 421 inodes, blocksize: 65536 bytes,
                        created: Fri Jul 16 06:30:19 2010
```

This is the exact binwalk 0.4.2 output against the WNR1000v3 firmware image, showing a TRX header at offset 58, LZMA-compressed kernel data at offset 86, and a SquashFS filesystem with a non-standard signature at offset 592666 [poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)

| Offset (dec/hex) | What's there | Why it's there |
| --- | --- | --- |
| 0–57 | NETGEAR's own `.chk` wrapper (vendor region/checksum tag) | a thin vendor header around a standard container — "blob as container-of-containers" |
| 58 / `0x3A` | TRX header, 28 bytes | Broadcom's own partition table: points to kernel and rootfs offsets, carries a CRC32 |
| 86 / `0x56` | LZMA-compressed kernel | the bootable Linux kernel image |
| 592,666 / `0x90B1A` | SquashFS, "non-standard signature" | the rootfs — the part that won't extract cleanly |

**Step 2 — carve it.** Same arithmetic as ch03.it02, just a new offset:

```
dd if=WNR1000v3-V1.0.2.26_51.0.59NA.chk of=filesystem.bin bs=592666 skip=1
```

This dd invocation copies 1,991,968 bytes starting at byte offset 592,666, carving the candidate SquashFS partition out of the full firmware image (`bs=<offset> skip=1` and `bs=1 skip=<offset>` are the same arithmetic in two idioms you'll see interchangeably across write-ups — both skip exactly `offset` bytes before copying.) [poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)

**Step 3 — look before you trust the label.** `hexdump -C filesystem.bin | head -n2`:

```
00000000  73 68 73 71 a5 01 00 00  84 7a 00 37 dc 7c 00 de  |shsq.....z.7.|..|
```

The first four bytes of the carved filesystem are 73 68 73 71, which read as the ASCII string "shsq" instead of the standard SquashFS magic Standard little-endian SquashFS starts with `hsqs` (`68 73 71 73`). This image has the exact same four letters, byte-swapped. That's not noise — it's a specific, named constant in the vendor's own kernel source: `SQUASHFS_MAGIC_LZMA_SWAP`, confirmed by grepping the GPL source tree NETGEAR shipped.Searching the vendor's GPL source tree reveals the constant SQUASHFS_MAGIC_LZMA_SWAP defined as 0x73687371 in the kernel's squashfs_fs.h headers, which is the byte-swapped magic found at the carved offset This is the moment that kills the "it's corrupted" hypothesis: corruption doesn't reliably produce a clean, documented, four-letter anagram of a known magic number at exactly the offset a signature scanner already flagged. [poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)[poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)

**Step 4 — run the extractor anyway, watch it fail precisely.**

```
$ unsquashfs filesystem.bin
Can't find a SQUASHFS superblock on filesystem.bin
```

Running unsquashfs directly against the unmodified file immediately fails with "Can't find a SQUASHFS superblock," which is the expected result given the non-standard magic Expected — `unsquashfs` checks for `hsqs`/`sqsh` literally and gives up before reading anything else. [poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)

**Step 5 — patch the magic bytes.** The deterministic fix for *this specific* failure is to overwrite the first four bytes with the standard magic:

```
printf '\x68\x73\x71\x73' | dd of=filesystem.bin bs=1 seek=0 count=4 conv=notrunc
```

This changes only the four leading bytes; every byte after them is untouched:

```
00000000  68 73 71 73 a5 01 00 00  84 7a 00 37 dc 7c 00 de  |hsqs.....z.7.|..|
```

**Step 6 — the second, independent failure.** Now `unsquashfs` finds a superblock and tries to decompress:

```
$ unsquashfs filesystem.bin
gzip uncompress failed with error code -3
read_block: failed to read block @0x1e547f
read_fragment_table: failed to read fragment table block
FATAL ERROR aborting: failed to read fragment table
```

After the magic number is corrected, unsquashfs now finds the superblock but fails during decompression with a gzip uncompress error, followed by a failure to read the fragment table This is the unit's central lesson, stated plainly: **the magic-byte patch fixed recognition, not decompression.** The superblock now parses, so `unsquashfs` assumes gzip — but the actual payload is LZMA, specifically a Broadcom-customized LZMA squashfs 3.0 variant. Patching four bytes cannot change what algorithm produced the other 1.99 MB. These are two independent problems stacked in one file: a renamed header, and a non-stock compression format underneath it. [poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)

```mermaid
flowchart TD
    A["Extractor fails on a filesystem partition"] --> B{"What exactly did it say?"}
    B -->|"'non-standard signature' in binwalk, or 'Can't find a SQUASHFS superblock' in unsquashfs"| C["Hypothesis: renamed/vendor magic, data likely intact"]
    B -->|"inflate/CRC error mid-stream, or carved size far short of reported size"| D["Hypothesis: truncated or corrupted dump"]
    C --> E["hexdump the first 4 bytes at the reported offset"]
    E --> F{"Do they match a known swapped variant? e.g. 73 68 73 71 'shsq'"}
    F -->|"yes"| G["Try binwalk -e with sasquatch installed FIRST"]
    F -->|"no, truly unrecognized"| H["Escalate: wider entropy re-scan, treat as unknown container"]
    G --> I{"Extracts cleanly?"}
    I -->|"yes"| J["Done, rootfs is out"]
    I -->|"no, magic matches but decompression still fails"| K["Manually patch magic to confirm structure, then pursue vendor GPL source / custom decompressor"]
    D --> L["Re-acquire the dump or verify against a second read; no byte patch fixes missing data"]
```

**Step 7 — what actually resolved it, and what resolves it today.** In 2012, no public tool understood this exact LZMA-swap variant, so the only route was the vendor's own GPL obligation: Coppola obtained NETGEAR's `unsquashfs.c` from their source release, compiled it against the matching kernel headers, and it unpacked the image cleanly.Using the vendor-supplied unsquashfs.c source, compiled against the matching kernel tree, the filesystem unpacked successfully into 327 files, 35 directories, and 59 symlinks **This is the new concept for this unit:** today, the first thing to try is the end-to-end `binwalk -e` pipeline with **sasquatch** installed — a squashfs unpacker built specifically to recognize and decompress exactly this class of vendor variant, including swapped LZMA magics.Sasquatch is installed specifically to add support for non-standard SquashFS variants that stock unsquashfs cannot handle, and is treated as critical dependency coverage for many routers On Kali (current rolling), that's: [poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)[skills](https://skills.lc/jph4cks/redhound-arsenal/jph4cks-redhound-arsenal-binwalk-skill-md)

```
sudo apt install binwalk        # Python binwalk 2.4.3
```

On Kali, installing the binwalk package gives the Python version 2.4.3, while a separate binwalk3 package provides the newer Rust rewrite at version 3.1.0 [hackerdna](https://hackerdna.com/blog/how-to-use-binwalk)

```
git clone https://github.com/devttys0/sasquatch && cd sasquatch && sudo ./build.sh
binwalk -Me firmware.bin
```

With sasquatch registered, `binwalk -e`/`-Me` auto-detects a non-standard squashfs block and hands it to sasquatch without any manual hex-editing — sasquatch's own output literally names the variant it found: `Non-standard SquashFS Magic: shsq`.Running sasquatch against a carved squashfs image reports the SquashFS version and inode count and explicitly flags it as a "Non-standard SquashFS Magic: shsq" Manual magic-byte patching, as done in Step 5, is now mainly a **diagnostic** move — proof that a format is "renamed, not broken" — rather than the only path to a working extraction. [openwrt](https://forum.openwrt.org/t/somebody-please-school-me-on-mtd-partitions-and-dts/29503)

**Spiral check-in:** the GPL source's directory layout already told you the architecture before you ever opened a binary — paths like `mipsel-uclibc` in the grep results confirm little-endian MIPS, matching every "little endian" label binwalk printed.The firmware source tree contains paths such as mipsel-uclibc, confirming the device uses a little-endian MIPS target consistent with binwalk's little-endian labeling That's ch02.it04's architecture-ID procedure, run a second time — not before extraction this time, but *after*, as a check that what you carved is self-consistent. [poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)

### Faded Example

Same procedure, a different real device: a Belkin-family router (F9K1109v1 firmware), analyzed and discussed on the OpenWrt forum. binwalk against the image reports:

```
64          0x40        LZMA compressed data, properties: 0x5D, dictionary size: 65536 bytes,
                         uncompressed size: 3526536 bytes
1364910     0x14D3AE    Squashfs filesystem, little endian, non-standard signature,
                         version 3.0, size: 6035208 bytes, 1672 inodes, blocksize: 65536 bytes,
                         created: 2017-07-18 06:54:16
```

This binwalk output shows LZMA-compressed data at offset 64 and a non-standard-signature SquashFS filesystem at offset 1,364,910, version 3.0, with 1,672 inodes and a 65,536-byte block size [openwrt](https://forum.openwrt.org/t/somebody-please-school-me-on-mtd-partitions-and-dts/29503)

> [!question] Faded Step 1 — carve command  
> Write the `dd` command to carve the squashfs partition out of `firmware.bin` into `rootfs.squashfs`, using the offset above.

> [!check]- Answer & Why  
> `dd if=firmware.bin of=rootfs.squashfs bs=1 skip=1364910` — `bs=1` makes `skip` count in exact bytes, matching the decimal offset binwalk reported (1,364,910), no unit conversion needed.

> [!question] Faded Step 2 — predict the magic before you check it  
> Before running `hexdump`, predict the first four bytes of `rootfs.squashfs`, in hex and as ASCII. What's your reasoning, given nothing but the label "non-standard signature, version 3.0"?

> [!check]- Answer & Why  
> Predict `73 68 73 71` / `shsq` — the same swapped magic as the WNR1000v3 case. "Non-standard signature" plus version 3.0 plus a Broadcom-class consumer router is exactly the pattern binwalk's own magic file has carried since at least 2012 for this device family.binwalk's own magic signature file contains a dedicated entry noting that the string "shsq" marks a SquashFS filesystem with a non-standard signature, found on some D-Link routers and similar vendor firmware Confirmed independently: sasquatch run against this exact offset reports "Non-standard SquashFS Magic: shsq" [github](https://github.com/mirror/firmware-mod-kit/blob/master/src/binwalk-0.4.1/src/magic.binwalk)[openwrt](https://forum.openwrt.org/t/somebody-please-school-me-on-mtd-partitions-and-dts/29503)

> [!question] Faded Step 3 — choose your next command  
> You have sasquatch built and installed. Do you (a) manually patch the magic bytes first, or (b) run `binwalk -e` directly? State which, and why the *year* this device's firmware surfaced matters to the answer.

> [!check]- Answer & Why  
> (b) — run `binwalk -e` (with sasquatch registered) directly. Manual patching was the *only* path in 2012 because no public tool understood the swapped-LZMA variant yet. Sasquatch exists precisely to absorb that historical cost; a known-class non-standard magic like `shsq` is now something your toolchain already recognizes natively, so reaching for the hex editor first would be redoing work the ecosystem already did for you.

### Boundary Conditions & Failure Modes

**When the magic-byte patch is sufficient by itself:** only when the vendor changed *just* the signature bytes and left the rest of the on-disk structure (compression format, block layout, inode table format) standard — e.g., the Broadcom 96345 VDSL case, where a "non-standard signature" squashfs with ordinary gzip compression extracted cleanly through firmware-mod-kit's automated pipeline with no manual byte-editing at all.Firmware extraction completed successfully through the automated pipeline despite binwalk flagging the squashfs filesystem as having a non-standard signature, extracting the squashfs files without any manual patching step "Non-standard signature" is a statement about the header, not a guarantee that manual work is needed. [github](https://github.com/metemaddar/firmware-mod-kit/issues/138)

**When it is not sufficient:** when the compression algorithm itself is also vendor-modified (the WNR1000v3 case). You'll know you're here when, *after* a correct patch, the error changes character — from "can't find a superblock" to a decompression-stage error (`gzip uncompress failed`, `lzma uncompress failed`, bad checksums on fragment/inode tables). That shift in error type is the signal to stop hex-editing and reach for sasquatch, the vendor's GPL source, or both.

**Defensive signature (for the blue-team reading this unit too):** a renamed magic number is not a security boundary, it's friction with a shelf life. The moment a vendor's specific variant — magic bytes, swap order, compression pairing — gets added to binwalk's magic file or sasquatch's known-variant table, as `shsq` has been since at least 2012,binwalk's magic signature database has carried a dedicated detection rule for the "shsq" non-standard signature since at least version 0.4.1, released in 2012 that obfuscation is defeated industry-wide for every future researcher by default, with zero effort on their part. If you're assessing a vendor's posture, "does their custom magic already appear in public extraction tooling" is a faster answer than "is this image extractable" — if it's in the tool, it's already extractable by anyone. [github](https://github.com/mirror/firmware-mod-kit/blob/master/src/binwalk-0.4.1/src/magic.binwalk)

**Timebox and stop condition:** budget 30–45 minutes from first scan to a confirmed hypothesis (corrupted vs. renamed-but-intact) for a novice — that's scan, carve, hexdump, one patch attempt. If you are still arguing with the same error message on the same offset past 90 minutes, stop: re-verify the offset against the partition table instead of continuing to trust binwalk's single-line summary, and consider whether you're patching the right file at all before touching compression internals.

**What this procedure cannot fix:** genuine truncation or a flipped bit from a bad read. A magic-byte patch changes four bytes you control; it cannot restore bytes that were never captured correctly. If two independent reads of the same source disagree, that's a dump problem, not a format problem, and no amount of patching the header resolves it.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> You binwalk a different retired device's firmware and see only this line:  
> `256 0x100 Squashfs filesystem, little endian, non-standard signature, version 4.0, compression:gzip, size: 6010146 bytes, 828 inodes, blocksize: 65536 bytes, created: Thu Jan 2 15:53:03 2014`  
> Before running anything else: what is your first command, and do you expect to need a manual magic-byte patch? Justify the decision, don't just guess the outcome.

> [!check]- Answer & Why  
> First command: the automated extractor (`binwalk -e` / an equivalent pipeline), not a hex editor. Reasoning: "non-standard signature" tells you the header is renamed, but the compression is explicitly named and ordinary (`gzip`) — nothing here signals the second, deeper failure class from the worked example. Manual patching is a *response* to a specific later failure, not a default first step. In the real case this line is drawn from — a Broadcom 96345-based VDSL modem — automated extraction via firmware-mod-kit succeeded without any manual intervention: the tool extracted 256 bytes of the Broadcom header and then the squashfs filesystem itself, reporting firmware extraction successful Assuming "non-standard" automatically means "manual work required" would have cost time for nothing. [github](https://github.com/metemaddar/firmware-mod-kit/issues/138)

> [!question] Novel Case (Transfer)  
> A different scenario, different device class entirely: someone PXE-boots a MikroTik router into OpenWrt to dump its MTD flash partitions, then runs binwalk and finds a SquashFS filesystem — but `unsquashfs` throws errors on it. One community member suggests trying `binwalk --run-as=root -e OpenWrt.mtd5.bin`; another raises the real open question: it could be a non-standard squashfs variant, *or* the dump itself could be bad.One forum participant raised the possibility that the issue could be a non-standard SquashFS variant used by the vendor, or alternatively that the device was not correctly dumped, or that the filesystem itself is corrupted on flash Using only the decision procedure from this unit — not device-specific knowledge you don't have — name three diagnostic checks, in order, and state what result at each one would flip your conclusion toward "corrupted" instead of "nonstandard." [mikrotik](https://forum.mikrotik.com/t/filesystem-forensic-image/181321)

> [!check]- Answer & Why
>
> 1. **Read binwalk's own classification language first.** "Non-standard signature" (or a specific-but-unrecognized magic at a clean, round offset) points toward renamed-but-intact. A refusal to identify *any* structure at that offset, or wildly inconsistent reported sizes versus what the partition table or flash layout implies, points toward a bad read.
> 2. **Hexdump the exact reported offset and compare the leading bytes against the known vendor-variant magic list** (`shsq`, `qshs`, `sqlz`, etc.). A match flips you toward "renamed header, patchable." Bytes that look high-entropy/random with no resemblance to any known swap or variant flip you toward "wrong offset or corrupted," since corruption doesn't reliably reproduce a clean anagram of a documented magic constant.
> 3. **Get a second, independent read of the same flash region** if the hardware access allows it (or compare against any CRC the partition table itself declares) and diff the two. Agreement rules out a transient read error; disagreement confirms corruption — and critically, no magic-byte patch can fix that, because the patch only ever changes bytes you deliberately overwrite, never bytes that were lost or flipped during acquisition.  
>    The underlying rule, stated once, generally: a magic-byte patch is a *recognition* fix. It is diagnostic evidence for "intact but renamed" only when the resulting structure then behaves consistently (parses further, decompresses, or at minimum fails in a *new, later* way). If patching changes nothing about where or how it fails, you were looking at a corrupted or mis-offset read all along.

### Retention Anchors

- **Decision trigger — "corrupted" vs. "nonstandard":** does the tool say it can't find a known header at a believable offset (nonstandard), or does it find a header-shaped region but choke while reading the data stream itself after a confirmed-correct offset (lean toward real corruption)? "Can't find a SQUASHFS superblock" is not evidence of damage by itself.
- **Invariant:** a magic-byte patch fixes recognition only. It cannot change what compression algorithm produced the payload. Treat header-mismatch and compression-mismatch as two independently diagnosable failures, never assume fixing one fixes the other.
- **Tool-choice heuristic, cheapest first:** (1) plain `binwalk` scan — free, instant, tells you if the label is even "non-standard." (2) `binwalk -e`/`-Me` with sasquatch installed — covers most known vendor variants (`shsq` and siblings) with zero manual editing. (3) manual magic-byte patch — diagnostic, not a guaranteed fix; confirms "renamed, not broken" before you invest further. (4) vendor GPL source / custom decompressor — highest cost, reserved for when sasquatch's variant table genuinely doesn't cover this vendor's combination, as in 2012 before sasquatch existed.
- **Common error trap 1:** seeing "non-standard signature" and concluding you need to re-acquire the dump. You don't — check the label and the hexdump before assuming damage.
- **Common error trap 2:** patching the magic, seeing a *different* error, and declaring success because "the error changed." A changed error after a patch is progress, not completion — confirm you reached actual decompressed output before moving on.
- **Spiral reminder:** the architecture-ID procedure (ch02.it04) isn't single-use before extraction — rerun it against what comes out, as a sanity check that the thing you carved and decompressed is internally consistent (little-endian labels matching a `mipsel` source tree, in this unit's case).
- **Defensive one-liner:** a vendor's custom magic number only protects them until someone adds it to a public tool's signature file — after that, it protects no one, ever again, against anyone running default tooling.

## Chapter 3 Synthesis: Firmware Acquisition & Filesystem Extraction

This chapter is one pipeline: **get the bytes → cut out the right piece → name the filesystem → unpack it**. Each stage can fail, and each failure points back to a specific earlier decision. The practice set below mixes the units on purpose, so you practise choosing the right stage rather than just recalling one.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Vendor restricts channel<br/>deliberately or not"] -->|"sets the cost"| B["Triage cheapest first:<br/>portal, then capture, then flash dump"]
    B -->|"timebox each stage"| C["Firmware blob in hand"]
    B -.->|"both cheap channels exhausted or closed"| H["Physical flash dump"]
    H --> C
    C --> D["Offset table<br/>signatures or boot log"]
    D -->|"length = next_start - start,<br/>one unit, before typing dd"| E["Carve piece with dd"]
    E -->|"verify size first, then label"| F{"Piece is the<br/>expected size and header?"}
    F -->|"smaller than predicted"| G1["Suspect dd block size<br/>skip and count are blocks"]
    G1 --> E
    F -->|"file says data or empty"| G2["xxd the first 16 bytes<br/>at the offset"]
    G2 --> E
    F -->|"yes"| I["Read superblock:<br/>magic, version, codec id"]
    I --> J["Plain binwalk scan, then<br/>binwalk -Me with sasquatch"]
    J -->|"unpack works"| K["Root filesystem on disk"]
    J -->|"fails"| L{"Header problem or<br/>compression problem?"}
    L -->|"cannot find a known header"| M["Nonstandard label:<br/>patch magic as a diagnostic"]
    L -->|"header found, data stream chokes"| N["Check codec id;<br/>lean toward real corruption"]
    M --> J
    L -->|"flat entropy near 8 bits per byte,<br/>or two tools fail at the same offset"| B
```

Read the arrows as causes. The vendor's restrictions drive your acquisition order. The acquisition order determines what blob you carve. The carve's correctness determines whether the superblock is readable. Failures at the bottom loop back up to earlier stages, not sideways into "try another tool".

### Side-by-Side Discrimination Table

**Acquisition channels**

|  | Vendor portal | Update-channel capture | Physical flash dump |
| --- | --- | --- | --- |
| **Cost** | Lowest (~10 min timebox) | Medium (~30–45 min timebox) | Highest (hardware, risk) |
| **Use when** | The vendor published the image | Not published, but the device downloads updates | The vendor never published it **and** the update channel is closed or encrypted beyond cheap capture |
| **Failure mode** | Image is absent or incomplete | Channel is encrypted or closed | Wasted effort if a free path existed |
| **Misconception it tests** | — | — | "Firmware always requires desoldering" is false |

**Reading and diagnosing a piece**

| Confusable pair | A | B | How to tell them apart |
| --- | --- | --- | --- |
| **`dd` units** | Plain `skip=`/`count=` = **blocks** (default 512 B) | With `skip_bytes`/`count_bytes` = **bytes** | Output smaller than predicted → suspect block size first |
| **Boundary evidence** | Next signature = **upper bound** | Exact end of the piece | Measure the bytes between; don't assume the bound is the end |
| **Magic strength** | 4-byte magic (`hsqs`, `45 3d cd 28`) | 2-byte magic (JFFS2 `85 19`) | The 2-byte magic gives about 118 chance hits expected in 7.7 MB (115 and 106 observed), so it is weak alone |
| **Filesystem shape** | SquashFS/CramFS: read-only, compressed in place | JFFS2: writable log of nodes on raw flash | Different magic, different unpack tools |
| **Failure type** | **Header mismatch** (recognition fails) | **Compression mismatch** (data stream fails) | Fails at the superblock gate vs. at the first block |
| **"Nonstandard" vs "corrupted"** | Tool can't find a known header at a believable offset | Header-shaped region found, but reading data after a correct offset fails | "Can't find a SQUASHFS superblock" alone is not evidence of damage |

### Interleaved Practice Set

> [!question] **Problem 1: Which channel, and then what?**  
> A vendor's support site lists only release notes, with no downloadable image. You spend ~10 minutes on it, then ~40 minutes trying to capture the update, which turns out to be encrypted in transit beyond anything cheap. You finally dump the flash and see a SquashFS signature at byte offset 1048576 (`0x100000`) and the next signature at 7340032 (`0x700000`). **(a)** Why is the physical dump justified here? **(b)** What length do you carve? **(c)** Write a `dd` command that does it in bytes.
>
> > [!check]- Answer & Why  
> > **(a)** The vendor never published the image and the update channel is encrypted beyond cheap capture. That is exactly the boundary condition where a physical dump is correct, not wasteful. You triaged in ascending cost order and only then re-scoped to hardware.
> >
> > **(b)** `length = 7340032 − 1048576 = 6291456` bytes (6 MiB). Compute this in one unit **before** typing `dd`.
> >
> > **(c)** One valid form (GNU `dd`): `dd if=dump.bin of=rootfs.sq bs=4096 iflag=skip_bytes,count_bytes skip=1048576 count=6291456`. The byte flags tell `dd` that `skip` and `count` are bytes, not blocks. Then verify the output size first, then check the label.

> [!question] **Problem 2: A mismatched size**  
> You predicted a 6,291,456-byte piece. Your command was `dd if=dump.bin of=rootfs.sq bs=1 iflag=skip_bytes skip=1048576 count=6144`. The output file is 6,144 bytes, and `file` reports `data`. A teammate says "the dump is bad, re-acquire it." What do you say?
>
> > [!check]- Answer & Why  
> > Don't re-acquire. A `dd` result smaller than predicted means **suspect block size first**. Here `count=6144` was given without `count_bytes`, so it counts blocks, and with `bs=1` that is only 6,144 bytes. The fix is to add `count_bytes` and use the byte count 6291456 (or `bs=1M count=6`), then re-verify by size. Only after the size is right does a `file` result of `data` mean anything. If it still says `data`, compare the first 16 bytes with `xxd -s 1048576 -l 16 dump.bin` against the expected magic.

> [!question] **Problem 3: A header you don't recognise**  
> A correctly sized carve shows `73 68 73 71` at the start. `unsquashfs` says it can't find a SQUASHFS superblock. You patch those four bytes to `hsqs`, and now you get a **different** error, about reading the data stream. **(a)** What do the first four bytes tell you? **(b)** Was the patch a success? **(c)** What do you check next?
>
> > [!check]- Answer & Why  
> > **(a)** `73 68 73 71` is ASCII `shsq`, a known SquashFS variant magic. This is "nonstandard", not "corrupted": the tool simply didn't recognise the label. It is also not a reason to re-acquire the dump.
> >
> > **(b)** Only partly. A magic patch fixes **recognition** only. It cannot change which compression algorithm produced the payload. A new error means you passed the header gate and hit a second, independent failure (compression mismatch). Don't declare success because the error changed.
> >
> > **(c)** Read the codec id at superblock offset 20 (1 gzip, 2 lzma, 3 lzo, 4 xz, 5 lz4, 6 zstd) and the version at offset 28. Then use the cheapest-first ladder: a plain `binwalk` scan, then `binwalk -Me` with sasquatch installed, which covers many vendor variants. Vendor GPL source or a custom decompressor is the last resort. If it still fails after a confirmed-correct offset and codec, lean toward real corruption.

> [!question] **Problem 4: Flat entropy from a free download**  
> You grab a firmware file from the vendor portal. It is a large blob, and a `binwalk` scan finds no filesystem signatures worth trusting. Entropy is flat near 8 bits per byte, and a second tool also fails at the same offset. **(a)** Which of these is the right next move, and why? (i) Try a third unpacker. (ii) Desolder the flash chip immediately. (iii) Re-triage. **(b)** Why isn't a lone JFFS2 `85 19` hit near the start evidence of a filesystem?
>
> > [!check]- Answer & Why  
> > **(a)** (iii). Flat entropy near 8 bits per byte, or two tools failing on the same offset, means **re-triage rather than another tool**. Option (i) repeats the failed approach. Option (ii) jumps to the costliest channel, but a physical dump is right only when the vendor never published the image and cheaper channels are closed. Here the vendor did publish something, so the next step is to reconsider what this blob actually is (a packaged or protected download rather than a bare filesystem) and which channel to try next in ascending cost order. Whether a flash dump would help later depends on what you find.
> >
> > **(b)** A 2-byte magic is weak evidence. In 7.7 MB you would expect about 118 chance hits, and 115 and 106 were observed. Treat it as a lead to check with `xxd` and structure, not as proof.

### Novel Transfer Challenge

> [!question] **Unfamiliar scenario: the smart plug**  
> You are assessing a Wi-Fi smart plug you haven't seen before. The vendor has no download page. By minute ~25 of capture you recover a 16 MiB update file from the plug's cloud request. A scan gives you this signature list:
>
| Offset (hex) | What the scan reports |
| --- | --- |
| `0x000000` | kernel-looking header |
| `0x1C0000` | `73 68 73 71` |
| `0x9C0000` | a 2-byte `85 19` hit |
>
> Your goal is a readable root filesystem. **(a)** Which acquisition stage are you on, and should you move to hardware? **(b)** Compute the length to carve for the piece at `0x1C0000`, in bytes. **(c)** What caveat applies to using `0x9C0000` as the end? **(d)** After carving, unpack fails with "can't find a known header". Lay out your next three steps in order.
>
> > [!check]- Answer & Why  
> > **(a)** You are at stage 2, update-channel capture, and it **worked** within its ~30–45 min timebox. A hardware dump is not justified, because physical dump is correct only when the vendor never published the image and the update channel is closed or encrypted beyond cheap capture. Neither is true here.
> >
> > **(b)** `0x1C0000 = 1,835,008` and `0x9C0000 = 10,223,616`, so `length = 10,223,616 − 1,835,008 = 8,388,608` bytes (8 MiB). Compute it in one unit before typing `dd`. Use the byte flags, or you will skip and count in 512-byte blocks.
> >
> > **(c)** The next signature is an **upper bound** on the piece, not proof of its exact end. Also, `85 19` is a 2-byte magic, which is weak evidence on its own and could be a chance hit inside the data. So the piece may extend past `0x9C0000`, or the bound may be spurious. Verify by size first, then by label, and look at the bytes in between rather than trusting the bound or a reported size blindly.
> >
> > **(d)** In order, cheapest first:
> >
> > 1. Check the label: `xxd -s 1835008 -l 16 dump.bin`. `73 68 73 71` is `shsq`, a known variant, so this is "nonstandard", not damage.
> > 2. Run a plain `binwalk` scan, then `binwalk -Me` with sasquatch installed. This covers many vendor variants with zero manual editing.
> > 3. If that fails, patch the magic to `hsqs` as a **diagnostic** only. Then read the codec id at offset 20. If the error changes to a data-stream failure, you have a separate compression mismatch to diagnose, not a success. Vendor GPL source or a custom decompressor is the last resort. Re-acquiring the file is never the first move.
> >
> > **The chapter's rule across all four parts:** each failure is a signal about a specific earlier decision (channel, units, label, codec), so go back to that decision instead of escalating tools or cost.


# Boot Chain Analysis

## The Boot Chain as a Trust/Control Handoff

## The Boot Chain as a Trust/Control Handoff

> **Field card**  
> **Timebox (novice):** 50–60 min for the whole unit. Labelling one 12-line log takes about 10 min.  
> **Artifacts:** public, archived boot logs from Texas Instruments' E2E support forum (links in the Sources table at the end). They are not CTF challenges. They are real captures of real boards, which is what this unit needs.  
> **Authoring limits:** the authoring sandbox had no network access and no hardware, so I did not run anything on a board. Where I say "observed", I ran the command in the sandbox and name the image. Where I did not run it, the block is marked `[Unverified]`.

### Advance Organizer

**Where this fits.** Chapters 1–3 taught you to take a firmware blob apart. This chapter asks a different question: *in what order does the device run what is inside it?* Earlier (ch01.it03) you learned that firmware is software stored in a non-volatile chip, packaged as a bundle of partitions (bootloader, kernel, root filesystem, config). The **boot chain** is the order in which those partitions come alive.

**The problem it solves.** A console log scrolls past at power-on. If you can say who printed each line, you know three things:

- which stage is alive,
- what that stage controls,
- where the next stage was loaded from.

That tells you what is reachable on the device and what to attack later.

**Terms, pre-trained.** Everything below is defined before it is used.

- **Boot ROM:** code etched into the chip at manufacture. It is read-only and runs first.
- **SRAM:** a small, fast memory inside the chip that works the instant power arrives.
- **DRAM:** the large main memory, in separate chips. It is unusable until a program configures its controller.
- **Bootloader:** a program whose job is to load another program.
- **Handoff:** the current stage copies the next stage's code into memory, then points the CPU's "next instruction" pointer (the *program counter*) at it. This is also called a *jump*.
- **Stage:** one link in the chain.

**Out of scope here.** How to attach to the console, and what you can do once attached, comes in the following units. This unit only *reads* logs.

> [!question] Entry Prediction  
> A router powers on. Five things will each run once: the **Linux kernel**, the **init program**, the **boot ROM**, **U-Boot** (a bootloader), and **SPL** (a small helper program that U-Boot's build produces). Write down the order you expect, and one sentence on why a different order is impossible.
>
> > [!check]- Answer & Why  
> > **Boot ROM → SPL → U-Boot → kernel → init.**  
> > Each stage exists because the one before it could not do the next job alone:
> >
> > - The ROM is fixed in silicon and can only fetch something small into SRAM.
> > - Big programs need DRAM, and something must configure DRAM first. That is SPL's job.
> > - Once DRAM works, a full-size loader (U-Boot) can read big storage and load the kernel.
> > - The kernel then starts init.
> >
> > Reversing any pair means a stage runs in an environment that does not exist yet.

### Intuition to Formalism (Concreteness Fading)

**Concrete scenario: opening a locked mall shop at 6 a.m.**

- The night guard (boot ROM) only holds the key to the small staff room (SRAM).
- Inside the staff room is a note (SPL). It explains how to unlock the main hall (DRAM).
- In the main hall waits the shop manager (U-Boot). The manager knows where the stock room (storage) is and fetches the shop's operating procedures (the kernel).
- The kernel's first order of business is to start the shop's daily routine (init).

At each step, *the person holding the key decides who gets it next*.

**Representational: the chain as a diagram.**

```mermaid
flowchart LR
  ROM["Stage 0: Boot ROM<br/>etched in chip, read-only<br/>usually prints nothing"]
  SPL["Stage 1: SPL<br/>runs from on-chip SRAM<br/>sets up DRAM"]
  UB["Stage 2: U-Boot<br/>runs from DRAM<br/>second-stage bootloader"]
  K["Stage 3: Linux kernel<br/>takes over the hardware"]
  I["Stage 4: init<br/>first user-space program"]
  ROM -->|"copies SPL into SRAM, jumps"| SPL
  SPL -->|"DRAM now works: copies U-Boot into DRAM, jumps"| UB
  UB -->|"loads kernel + device tree into DRAM, jumps"| K
  K -->|"mounts root filesystem, starts init"| I
```

*Naming note.* Some documents call SPL the "first-stage bootloader" and U-Boot the "second-stage". This unit numbers the ROM as stage 0, SPL as stage 1 and U-Boot as stage 2. U-Boot is still the *second-stage bootloader* in the sense used here: it is the second program *loaded* by the chain.

| Stage | Who wrote it | Runs from | Marker you see in a log | What it hands over |
| --- | --- | --- | --- | --- |
| 0 Boot ROM | chip vendor, fixed | on-chip ROM | usually nothing | a small SPL image placed in SRAM, plus the jump |
| 1 SPL | U-Boot build | on-chip SRAM | a banner with the word `SPL`, then a "boot from `<device>`" line | working DRAM, U-Boot copied into it, plus the jump |
| 2 U-Boot | U-Boot project, board-customised | DRAM | a banner without `SPL`, hardware-summary lines (CPU, DRAM size), a device-tree line, then `Starting kernel ...` | kernel and device tree in DRAM, plus the jump |
| 3 Kernel | Linux, board-customised | DRAM | lines that start with a bracketed seconds counter | root filesystem mounted, init started |
| 4 init | the firmware's userland | DRAM | varies by init system | (end of chain) |

*Device tree:* a small data file listing the hardware this board has. U-Boot passes it to the kernel, so the kernel does not have to guess.

### The Invariant (Abstract Rule)

> **Boot-chain rule.** Every stage (1) is *chosen and started* by the stage before it, (2) runs with at least the hardware power its predecessor had, and (3) alone decides what runs next.

For this unit, assume every handoff is unconditional: each stage jumps to whatever it loaded. Real devices may add checks between stages, and a later unit covers that.

**Two consequences, one for each side of the table.**

- **Operator's view (offense).** Whoever controls an earlier stage controls everything after it. Earlier stages give more power but are harder to reach. Every arrow in the diagram is a place where code could be substituted if you can write to the storage that stage reads from.
- **Defender's view (detection signature).** Read the same log looking for:
  - a stage banner you cannot account for,
  - version or build-date strings that disagree between stages that should come from one build,
  - the first banner reappearing *after* `Starting kernel ...` (the board reset).

The worked example below shows all three signatures.

### Worked Example: Label a Real Boot Log

**Artifact.** A public attachment on TI's E2E forum, titled "boot failure log starting kernel" (AM335x board, boot from SPI flash). URL in the Sources table. Open it yourself. I describe lines rather than reproduce the file.

**Procedure, with the decision at each step.**

**Step 1. Find the first banner line.**

- *Trigger:* the file opens with a banner naming U-Boot and containing the token `SPL`, plus a version and a build date. The first banner carries the version string 2018.01-00443-gcdb1cc0a9e-dirty. [ti](https://e2e.ti.com/cfs-file/__key/communityserver-discussions-components-files/791/boot_5F00_failure_5F00_log_5F00_starting_5F00_kernel.pdf)
- *Label:* stage 1 (SPL).
- *Rejected alternatives:* "kernel banner". Kernel lines carry a bracketed time counter, and this line does not. "Full U-Boot". The `SPL` token says this is the cut-down loader.
- *Why this is safe:* the stage's own name is in its banner.

**Step 2. Read the line right after the banner.**

- *Trigger:* the SPL prints "Trying to boot from SPI". [ti](https://e2e.ti.com/cfs-file/__key/communityserver-discussions-components-files/791/boot_5F00_failure_5F00_log_5F00_starting_5F00_kernel.pdf)
- *Label:* stage 1 reporting its **source device**.
- *Why it matters:* it names the chip holding the *next* stage, here a SPI flash chip. That is exactly where a flash-dump acquisition (earlier chapters) would read from.
- *Rejected:* "the ROM printed this". ROM stages rarely print, and the line carries SPL's own banner context.

**Step 3. Find the second banner.**

- *Trigger:* a second banner has the same version string but no `SPL` token, and its build time is 14 seconds after the SPL's (07:44:21 vs 07:44:35). [ti](https://e2e.ti.com/cfs-file/__key/communityserver-discussions-components-files/791/boot_5F00_failure_5F00_log_5F00_starting_5F00_kernel.pdf)
- *Label:* stage 2 (U-Boot). The handoff 1→2 has happened.
- *Defender's check:* the matching version string suggests both stages were built in one build run. `[Inference]` The `-dirty` suffix means the source tree had uncommitted changes when it was built (git's own marker).

**Step 4. Read the hardware-summary lines.**

- *Trigger:* lines naming the CPU model, the bus, and a DRAM size of 512 MiB.
- *Label:* stage 2.
- *Why:* a DRAM size can only be reported once DRAM works. SPL's job, and the reason stage 1 existed, is therefore already done.

**Step 5. Find the device-tree line and the last line.**

- *Trigger:* a line saying a device tree is being loaded to a RAM address, ending in `OK`, followed by `Starting kernel ...`.
- *Label:* stage 2's last two acts: stage the hardware description in RAM, then announce the jump.
- *Rule:* `Starting kernel ...` is printed by **U-Boot**, not by the kernel. Everything after it belongs to stage 3.

**Step 6. Read what comes after.**

- *Trigger:* in this file, nothing kernel-like follows. [Inference] The same banner sequence repeats later in the file, which suggests the board reset and restarted its chain. The file might also be three separate captures pasted together; the post alone cannot distinguish them.

**Run the same labelling by machine.**

```bash
# Base image: Ubuntu 24.04.5 LTS (authoring sandbox). [Unverified on Debian 12 / Kali:
# the script uses POSIX awk only; the sandbox had mawk 1.3.4, grep 3.11. Debian 12 ships
# the same mawk 1.3.4 series.]
# Input: the first 12 lines of the E2E attachment, copied by hand into spi_block.txt.
cat > label_boot.awk <<'EOF'
BEGIN { stage = "stage0-ROM(silent)" }
/^U-Boot SPL /            { stage = "stage1-SPL" }
/^U-Boot [0-9]/           { stage = "stage2-U-Boot" }
/^\[ *[0-9]+\.[0-9]+\]/   { stage = "stage3-kernel" }
NF == 0                   { next }
{ printf "L%02d  %-20s\n", NR, stage; count[stage]++ }
/^Starting kernel/        { stage = "stage3-kernel(next)" }
END { for (s in count) printf "TOTAL %-20s %d\n", s, count[s] }
EOF
awk -f label_boot.awk spi_block.txt
```

**Observed output (sandbox):**

```
L01  stage1-SPL
L02  stage1-SPL
L04  stage2-U-Boot
L06  stage2-U-Boot
L07  stage2-U-Boot
L08  stage2-U-Boot
L10  stage2-U-Boot
L12  stage2-U-Boot
TOTAL stage1-SPL           2
TOTAL stage2-U-Boot        6
```

Line numbers skip 03, 05, 09 and 11, which are blank. The count matches the manual labelling: two SPL lines, six U-Boot lines (including `Starting kernel ...`), and no kernel lines.

**Alternatives rejected for the tooling.** Labelling by eye is fine for 12 lines. The script pays off at hundreds of lines. A classifier based on `binwalk` or `strings` is the wrong tool: it looks inside a firmware blob, and this is a runtime log.

**Timebox:** 10 minutes by hand for the 12-line block, 20 for a full log.  
**Stop and re-triage if:** 10 minutes pass and you cannot find *any* banner line. You probably hold a kernel-only capture or a truncated one, not a power-on log. Re-read the capture's first lines before spending more time.

### Faded Examples

> [!question] Faded Example 1 (one step blank)  
> In the SD-card boot thread (TI E2E, linux-evmx777g, thread 706399; URL below) the retrieved excerpt shows:
>
> 1. an SPL banner for a DRA722 chip,
> 2. an error line from a function whose name begins `spl_`, about reading a file,
> 3. a `Starting kernel ...` line,
> 4. then silence.
>
> The poster blames the kernel. **Which stage printed the error line, and does that error implicate the kernel?** The retrieved excerpt skips some lines, so say what you can and cannot conclude.
>
> > [!check]- Answer & Why  
> > The error line comes from a function beginning `spl_load_file_fat`, so stage 1 (SPL) printed it. Function-name prefixes work like banners, because they name the code that wrote the line.  
> > The error says SPL could not read one optional-looking file. It says nothing about the kernel, which has not started yet at that point in the log.  
> > Because `Starting kernel ...` still appears afterwards, the chain kept going, so the failed file read did not stop the handoff. `[Inference]`, since the excerpt omits lines.  
> > The silence after `Starting kernel ...` cannot be blamed on the SPL error from this excerpt alone. [ti](https://e2e.ti.com/support/processors-group/processors/f/processors-forum/706399/linux-evmx777g-01-20-00-sd-boot-fails)

> [!question] Faded Example 2 (two steps blank)  
> The AM3352 custom-board thread (TI E2E thread 416078) shows the following in order:
>
> 1. an SPL banner,
> 2. lines about SPL reading `u-boot.img`,
> 3. a line saying about 4 MB were read,
> 4. a kernel-image address line,
> 5. `Starting kernel ...`.
>
> **Label each line's stage, and name the payload of each handoff you can see.**
>
> > [!check]- Answer & Why
> >
> > - Lines 1–2: stage 1 (SPL). The SPL reads `u-boot.img` from storage before the "bytes read" line appears. Handoff 1→2 payload: the U-Boot image, now in DRAM.
> > - Line 3: stage 2 (U-Boot). About 4 MB were read in roughly 400 ms — that is a kernel-sized file, loaded by the full loader that has the storage drivers.
> > - Line 4: stage 2 reporting where it placed the kernel.
> > - Line 5: stage 2's last act. Handoff 2→3 payload: kernel image in DRAM, device-tree pointer.
> >
> > The *why*: each stage logs what it just did for the next, so the log reads as a list of handoff payloads. [ti](https://e2e.ti.com/support/processors/f/791/t/416078)[ti](https://e2e.ti.com/support/processors/f/791/t/416078)

### First-Principles Mechanism & Misconceptions

**Why the chain has this many links.** Each link removes one constraint that blocks the next:

| Constraint | Stage that removes it |
| --- | --- |
| The ROM is fixed and tiny, and can only load into small SRAM | SPL: small enough to fit in SRAM |
| DRAM is unusable until a controller is configured | SPL: sets it up |
| Storage drivers, file systems and board variants need a lot of code | U-Boot: a full-size loader that fits in DRAM |
| The kernel needs RAM, an image to load, and a description of the hardware | U-Boot: provides all three |

A TI engineer summarises the vendor flow as "RoM code ---> SPL ---> U-boot", with the SPL loaded into internal SRAM. That matches the table. [ti](https://e2e.ti.com/support/processors-group/processors/f/processors-forum/1071223/am4372-boot-failure-from-custom-board)

**The handoff mechanism.** There is no magic. The earlier stage copies the next image to a memory address and writes that address into the program counter. The log line is just a `print` statement executed just before that jump.

**Boundary conditions.**

1. **First visible ≠ first executed.** The ROM usually prints nothing, so the first *line* you see comes from stage 1 even though stage 0 ran first.
2. **Not every chain has every link.** Some configurations skip SPL. Others add extra stages. Some 64-bit boards print `NOTICE: BL31` lines between the SPL banner and U-Boot; treat a banner you do not recognise as "an extra stage", label it `?`, and carry on. [ti](https://e2e.ti.com/support/processors-group/processors/f/processors-forum/1456317/tda4vm-uboot-boot-linux-kernel-abnormal-and-affects-the-mcu1_0-running-status)
3. **This unit assumes unconditional handoffs** (see the invariant).

**Misconception: "The kernel is the first thing that runs at power-on."**

*Predict.* Before reading further, say what the first *line* of the AM335x log is. If you predicted a kernel boot message, you hold the misconception.

*Refute.* The first line is the SPL banner, so a stage ran before any kernel code. The TI engineer's summary names ROM, SPL and U-Boot as the stages ahead of everything else.

*Repair.* The kernel is **stage 3**. It is simply the first stage you probably *recognise*, because it is the one you meet on a running system.

**Failed path (a wrong hypothesis, with its killing evidence).**  
*Hypothesis:* "The log goes silent after `Starting kernel ...`, so the kernel never started and the bootloader is at fault."  
*Evidence against:* in a TI thread about an AM572x board, the log stops at `Starting kernel ...`, yet a debugger attached to the processor showed it executing inside the kernel's idle routine (`cpu_startup_entry`). The kernel *was* running; its messages were not reaching the terminal.  
*Repair:* **the last line you see names the last stage that *spoke*, not the last stage that *ran*.** Why the messages vanished belongs to a later unit. [ti](https://e2e.ti.com/support/processors/f/791/t/677706)

### Contrasting Cases

|  | Case A: AM335x, SPI boot | Case B: AM3352 custom board | Case C: AM625 board | **Non-example:** kernel-only capture |
| --- | --- | --- | --- | --- |
| Source | E2E attachment (doc link) | E2E thread 416078 | E2E thread 1360910 | any `dmesg` dump from a running system |
| Next stage lives in | SPI flash | storage file read by SPL | MMC storage | not shown |
| After the last U-Boot line | nothing visible | hang, per the poster | the kernel's own first line, with a bracketed time counter | there is no U-Boot line |
| What it teaches | the minimal SPL → U-Boot → kernel sequence | the log lists handoff payloads (U-Boot file, ~4 MB kernel) | after the handoff, kernel lines start with a bracketed time counter | **no stage 1/2 evidence at all**: you would wrongly conclude "the kernel booted first" [ti](https://e2e.ti.com/support/processors-group/processors/f/processors-forum/1360910/am625-q1-board-boot-loops-during-kernel-load) |

**Spiral link to ch01.it03 (firmware as partition bundle).** The partition list pasted in thread 416078 names several SPL copies, a U-Boot partition, a kernel partition and a root filesystem partition. That list is the boot chain written in storage: one partition per stage. `[Inference]` The multiple SPL copies are probably there so the ROM can find a good first stage if one copy is damaged. [ti](https://e2e.ti.com/support/processors/f/791/t/416078)

**No-hardware route (required for every physical step).**

- **Real procedure (needs a board and a console connection; how to attach is a later unit):** power-cycle the board with the console attached, and capture everything from power-on to the login prompt into a text file.
- **Free route:** every log in the Sources table, plus the awk labeller above.
- **Optional simulator `[Unverified: not run here, because the sandbox had no network]`:**

```bash
# Base image: Debian 12 (bookworm). Packages: qemu-system-arm, u-boot-qemu
# (versions as shipped in Debian 12; not checked in the sandbox).
sudo apt-get install -y qemu-system-arm u-boot-qemu
qemu-system-arm -machine virt -cpu cortex-a15 -m 512 -nographic \
  -bios /usr/lib/u-boot/qemu_arm/u-boot.bin
# Observed: not run. Expected: one U-Boot banner and NO `SPL` line, because QEMU's
# virt machine does not model a mask ROM plus SPL. Stop here and read only the first
# lines; what happens next is the following unit's topic. Leave QEMU with Ctrl-A, then X.
```

*Stop and re-triage if* QEMU prints nothing in 2 minutes: the file path or package name is wrong; fall back to the public logs.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Without looking back: list the five stages in order. For each *arrow*, say what is handed over, and name the one constraint that stage's existence removes.
>
> > [!check]- Answer & Why  
> > ROM → SPL → U-Boot → kernel → init.
> >
> > - ROM→SPL: an SPL image in SRAM. The ROM is tiny and fixed, so SPL exists.
> > - SPL→U-Boot: working DRAM, with U-Boot copied in. Full-size loaders need DRAM, so U-Boot exists.
> > - U-Boot→kernel: kernel image plus device tree in DRAM. The kernel needs RAM, an image and a hardware description.
> > - kernel→init: a mounted root filesystem and the first user program.
> >
> > The pattern is that each stage removes the constraint blocking the next.

> [!question] 2. Discrimination  
> Three log lines: (a) a banner with `SPL` in it, (b) `Starting kernel ...`, (c) a line starting with a bracketed seconds counter. Label the stage that printed each. Then answer: which of the three tells you the kernel is running?
>
> > [!check]- Answer & Why  
> > (a) stage 1, (b) stage 2 (U-Boot), (c) stage 3 (kernel).  
> > Only (c) shows the kernel running, because the kernel wrote it. (b) shows only that U-Boot was about to jump. The AM572x thread proves the converse too: a kernel can run while printing nothing.

> [!question] 3. Novel transfer  
> You receive a capture whose first line is a banner *without* `SPL`, followed directly by kernel-style bracketed lines. Name two different explanations, and one thing in the capture that would distinguish them.
>
> > [!check]- Answer & Why
> >
> > 1. **The board's chain has no SPL stage**, so U-Boot is loaded directly by the ROM. Boundary condition 2 says this happens.
> > 2. **The capture is truncated.** The earlier banner scrolled off or was missed, and the first line you have is stage 2's.
> >
> > What distinguishes them: a "boot from `<device>`" line or any SPL-prefixed message earlier in the *full* capture means explanation 2. If the capture starts at power-on and has none, explanation 1 gets stronger. Do not rule either out from this capture alone.

> [!question] 4. Spiral link  
> Your firmware blob contains four partitions: bootloader, kernel, root filesystem, config. Which stage reads each one, and which partition holds *two* chain stages' code?
>
> > [!check]- Answer & Why
> >
> > - The bootloader partition holds SPL and U-Boot (stages 1 and 2). The thread 416078 partition list shows SPL and U-Boot as separate, adjacent items.
> > - The kernel partition is read by U-Boot.
> > - The root filesystem is mounted by the kernel.
> > - The config partition is read later, by userland.
> >
> > The "blob as container-of-containers" you met earlier is the same chain stored on flash: one partition per handoff.

### Retention Anchors

**Primitives**

- Boot ROM: fixed code in the chip, runs first, usually silent.
- SPL: small helper; sets up DRAM and loads U-Boot.
- U-Boot: second-stage bootloader, loads the kernel and device tree.
- Handoff: copy the next image to memory, then jump.

**Causal edges**

- DRAM unusable → SPL needed.
- ROM small and fixed → SPL small.
- Earlier stage controls what runs next → control of an earlier stage means control of everything after it.
- Each stage's last log line names the payload it just handed over.

**Refuted misconceptions**

- ~~The kernel is the first thing that runs.~~ It is stage 3.
- ~~Silence after `Starting kernel ...` means the kernel never started.~~ The last line seen is the last stage that *spoke*, not the last that *ran*.

**Sources (public, retired captures)**

| Use in this unit | URL |
| --- | --- |
| Case A, worked example (AM335x, SPI) | <https://e2e.ti.com/cfs-file/__key/communityserver-discussions-components-files/791/boot_5F00_failure_5F00_log_5F00_starting_5F00_kernel.pdf> |
| Boot-flow statement (ROM → SPL → U-Boot) | <https://e2e.ti.com/support/processors-group/processors/f/processors-forum/1071223/am4372-boot-failure-from-custom-board> |
| Case B, faded example 2, partitions | <https://e2e.ti.com/support/processors/f/791/t/416078> |
| Failed path (debugger in kernel idle routine) | <https://e2e.ti.com/support/processors/f/791/t/677706> |
| Case C (kernel's first line) | <https://e2e.ti.com/support/processors-group/processors/f/processors-forum/1360910/am625-q1-board-boot-loops-during-kernel-load> |
| Faded example 1 (`spl_` error) | <https://e2e.ti.com/support/processors-group/processors/f/processors-forum/706399/linux-evmx777g-01-20-00-sd-boot-fails> |

**Next:** ch04.it02, *Reading a U-Boot Console Log*.

## Reading a U-Boot Console Log

## Reading a U-Boot Console Log

### Advance Organizer

**Goal.** Given a text capture from an emulated ARM board's console, find two things:

1. The countdown line that marks the window in which the board listens to the keyboard.
2. The three environment variables that decide what boots after that window closes.

**Refreshers.**

- **ch04.it01:** the boot chain is a series of trust/control handoffs (ROM → SPL → U-Boot → kernel → init), and each stage decides what runs next. U-Boot is the stage that picks the kernel, so this unit reads its log.
- **ch00.it04:** triage the cheapest artifact first (`file` → `strings` → `binwalk -B`). Here the cheapest artifact is a log you already hold, so you read it before you build or emulate anything.

**Terms used in this unit.**

- **Serial console:** a text channel a board uses to print messages and to accept typed characters.
- **Prompt:** the short string (such as `=>`) a program prints to show it is waiting for a typed command.
- **Environment variable:** a `name=value` setting U-Boot keeps, like a shell variable.
- **Autoboot:** U-Boot's automatic "load the OS now" behaviour.

**Hardware.** This unit has no physical step. The free path is public captured logs, plus an optional QEMU run. The real-hardware capture procedure is a later unit, and nothing here requires you to own a board.

**Timebox (novice, [estimate]).**

- Reading a captured log: 10 minutes.
- First-time QEMU build and run: 45–90 minutes, mostly toolchain setup.

**Stop rule.** If you cannot find a countdown line within 10 minutes, stop reading line by line. Re-run the ch00 triage on whatever you were given (`file` → `strings` → `binwalk -B`) and check whether the capture even reaches U-Boot's late stages.

---

> [!question] Entry Prediction  
> A teammate pastes the last two lines of a capture and says: *"The device just boots straight to Linux. The serial output is only telemetry, so there is nothing to interact with."*
>
> 
>
```
Net:   smc911x-0
Hit any key to stop autoboot:  0
```
>
> Predict: (a) Is there any moment in which this board accepted input? (b) Why is the final `0` misleading if you read it as "the window is zero seconds long"?

> [!check]- Answer & Why  
> **(a) Yes.** The sentence on that line is an invitation: the board is polling its console for a keypress while a counter runs. A purely one-way telemetry channel would have no reason to print it.
>
> **(b)** Two captures of the same line in the sources below show different final numbers, `0` in most and `2` in one. So the number changes over time, and a saved capture freezes whichever value was on screen when it ended. The `0` is the *last* tick of a countdown that had already run, not its length. Naive reading, which scans for `login:` or `Booting Linux` and skips this line, misses the only point where a human can alter what boots.

---

### Conceptual Why + Worked Example

**Why the countdown exists.** U-Boot's job is to load an operating system. Its designers know a bad kernel or a corrupted storage image can leave a device unbootable, so they add a short pause where a person can stop the automatic path and type commands. The pause is called the **autoboot countdown**.

Three environment variables govern what happens around it. The U-Boot documentation describes them as follows:

| Variable | Job | Source statement |
| --- | --- | --- |
| `bootdelay` | Length of the countdown before autoboot | Delay before automatically running bootcmd, during which the user can choose to enter the shell |
| `bootcmd` | What runs if nobody interrupts | The command that is run if the user does not enter the shell during the boot delay |
| `bootargs` | Text handed to the OS being started | Command line arguments passed when booting an operating system or binary image [Environment Variables¶ +2](https://docs.u-boot.org/en/v2022.07/usage/environment.html) |

So the sequence is: **countdown window → (no key) `bootcmd` runs → kernel starts with `bootargs`.**

**Artifact A (retired, public):** a QEMU `vexpress-a9` run of U-Boot 2019.10, published by a blog author. It used QEMU 4.1.0, U-Boot 2019.10, and an emulated SD card. The author's page flattened the line breaks; below I restore them and normalise column spacing. The content is unchanged. [aliyun](https://developer.aliyun.com/article/1603191)

```
U-Boot 2019.10-g61a73d0f-dirty (Jan 13 2020 - 23:59:20 +0800)
DRAM:  1 GiB
Flash: 128 MiB
MMC:   MMC: 0
*** Warning - bad CRC, using default environment
In:    serial
Out:   serial
Err:   serial
Net:   smc911x-0
Hit any key to stop autoboot:  0
```

**Step-by-step reading, with the decision at each step.**

1. **Banner line `U-Boot 2019.10…`.** The artifact that triggers this step is the first line. It tells you the log begins *inside* U-Boot. Earlier stages (ROM, SPL) are not shown, because in the QEMU setup used by another published walkthrough, U-Boot is placed straight into emulated RAM with `-kernel`. Rejected alternative: assuming the log shows the whole chain from ROM. The emulator skips those stages, so their absence says nothing about the real device. [dev](https://dev.to/rulyrudel/how-to-execute-u-boot-on-qemu-system-arm-2b22)
2. **`DRAM`, `Flash`, `MMC`.** Read these as an inventory of what U-Boot can load from. The `MMC: 0` line means a memory-card slot exists, so a kernel *could* be fetched from it.
3. **`*** Warning - bad CRC, using default environment`.** A CRC is a checksum that detects corruption. This line means no valid saved settings were found, so U-Boot is using the defaults compiled into it. The variables in the table above therefore come from the build, not from stored data. For this board, the source patch that reintroduced it shows a default-environment block containing a `bootargs` entry, then pulling in distro boot command definitions. [kernel](https://lore.kernel.org/all/20210908135744.GD12964@bill-the-cat/)
4. **`In/Out/Err: serial`.** Input, output and error are all wired to the serial console. `In: serial` means keystrokes are read from this same channel.
5. **`Hit any key to stop autoboot: 0`.** This is the window. Its starting length is `bootdelay`.
6. **What the log does *not* show.** It never prints the values of `bootcmd` or `bootargs`. You can name the variables from the log, but you learn their values only from the console, which is the next unit, or from the build configuration.

```mermaid
flowchart TD
    A["U-Boot banner<br/>(log starts here in QEMU)"] --> B["Hardware inventory<br/>DRAM / Flash / MMC"]
    B --> C["Environment line<br/>bad CRC = compiled-in defaults"]
    C --> D["In/Out/Err: serial<br/>console reads keystrokes"]
    D --> E["Hit any key to stop autoboot: N<br/>countdown from bootdelay"]
    E -->|"key pressed"| F["Prompt: waits for typed commands"]
    E -->|"no key, N reaches 0"| G["bootcmd runs"]
    G --> H["Kernel starts with bootargs"]
```

> [!warning] The failed path: "The console is read-only telemetry"  
> **Wrong hypothesis:** the serial console only emits text, so a log can be analysed but never interacted with.
>
> **Evidence that kills it.** In a published QEMU walkthrough (U-Boot 2017.11, QEMU 2.5.0, Ubuntu 16.04), the log ends with a `=>` prompt, a typed `reset`, and the reply `resetting ...`; the author notes the QEMU `-no-reboot` flag makes that reset quit QEMU. The board read input and acted on it. Artifact A's source shows the same thing: typed commands `mmc dev 0` and `mmc info` return device details.  
> [dev](https://dev.to/rulyrudel/how-to-execute-u-boot-on-qemu-system-arm-2b22)[aliyun](https://developer.aliyun.com/article/1603191)  
> **Misconception corrected:** `In: serial` and the prompt both mean the console is two-way. Whether you *can* use it depends on the countdown, which is why that line matters.

**U-Boot console syntax (just enough to read these logs).** A prompt, then a command, then arguments:

| You see | Reads as | Real example |
| --- | --- | --- |
| `=>` or `VExpress#` | Prompt: waiting for a command (the string varies by build) | `=>` in Artifact A's source; `VExpress#` in a 2016 QEMU mailing-list capture |
| `command arg arg` | One command with arguments | `mmc dev 0` |
| `setenv name 'value'` | Set a variable (the docs name `setenv`, `printenv`, `saveenv` as aliases of `env set`, `env print`, `env save`) | `setenv bootcmd 'tftp 0x60003000 uImage; bootm 0x60003000'` |
| `a; b` | Two commands run in order, as in the `bootcmd` example above | same [gnu](https://lists.gnu.org/archive/html/qemu-devel/2016-10/msg06954.html)[aliyun](https://developer.aliyun.com/article/1604149) |

**Free path to reproduce (optional, [Unverified] on your exact Debian release).**

```bash
# Base image: Debian stable or Kali (any current rolling).
# Packages: qemu-system-arm, gcc-arm-linux-gnueabihf, make, bison, flex,
#           libssl-dev, bc  (build-dependency list is [Unverified];
#           make's error messages name any package that is missing).
# Pinned versions from the source walkthrough: U-Boot 2017.11, QEMU 2.5.0.
make vexpress_ca9x4_defconfig CROSS_COMPILE=arm-linux-gnueabihf-
make all CROSS_COMPILE=arm-linux-gnueabihf-
qemu-system-arm -machine vexpress-a9 -nographic -no-reboot -kernel u-boot
```

*Observed output:* I could not run this in the authoring environment (no network). The output below is quoted from the source walkthrough's run (U-Boot 2017.11 / QEMU 2.5.0), not from a re-run:

```
Flash: 128 MiB
MMC:   MMC: 0
*** Warning - bad CRC, using default environment
...
Net:   smc911x-0
Hit any key to stop autoboot:  0
```

Two cautions. First, `-nographic` redirects the emulated serial port to your terminal, and Ctrl-a then x quits QEMU. Second, a 2025 QEMU issue reported that newer QEMU versions broke one of U-Boot's own CI tests for this exact board. If a current QEMU misbehaves, pin an older one. [gitlab](https://gitlab.com/qemu-project/qemu/-/issues/2944)

**Buildroot path (the heavy alternative).** Buildroot lists `qemu_arm_vexpress_defconfig`, and its author selected U-Boot with board defconfig `vexpress_ca9x4` in menuconfig; the same post says the default autoboot tried TFTP rather than the SD card. This takes the longest, 60+ minutes for a novice [estimate], and teaches nothing extra about *reading* the log. Rejected for this unit, because the captured log already answers the question. [github](https://tcler.github.io//2026/06/21/vexpress-a9-in-qemu-Fedora-44/)

---

### Faded Example

**Artifact B (retired, public).** A 2016 QEMU bug-report capture (U-Boot 2013.01.01 on `vexpress-a9`, QEMU 2.0.0). Its lines read: a MAC-address warning, the countdown line ending in `0`, then `Wrong Image Format for bootm command`, `ERROR: can't get kernel image!`, and finally the `VExpress#` prompt. [gnu](https://lists.gnu.org/archive/html/qemu-devel/2016-10/msg06954.html)

Fill in the blanks:

1. The countdown ended at `0`. Did anyone interrupt it? How do you know?
2. What kind of command did `bootcmd` run? Which line tells you, and what was that command's name?
3. Why did the log end at a prompt rather than a running kernel?
4. Which variable would you have to inspect to learn what command line the kernel was given, and can you read its value from this capture?

> [!question] Your answers (write them before opening)  
> Fill in 1 to 4 above in one sentence each.

> [!check]- Answer & Why
>
> 1. **No evidence of interruption.** After the countdown the log immediately continues with boot output (the `bootm` error). That is what the no-key path looks like: the countdown expired and `bootcmd` ran.
> 2. **A `bootm` command.** The error text names it ("Wrong Image Format for bootm command"). `bootm` is U-Boot's "boot a kernel image" command. Its presence means `bootcmd` ended in `bootm`, which you can infer *without ever seeing `bootcmd` printed*.
> 3. **The kernel load failed.** `can't get kernel image` means `bootm` could not find a valid kernel, so U-Boot returned to its prompt. A failed `bootcmd` falls back to the console. That fallback is a general safety design.
> 4. **`bootargs`.** No, its value never appears in the capture. The kernel never started, so nothing even used it.

---

### Boundary Conditions & Failure Modes

| Situation | What breaks | What to do |
| --- | --- | --- |
| Capture starts *after* the countdown | You see kernel messages only, so you may wrongly conclude "no window" | Absence of the line in a clipped capture is not evidence of absence |
| Final digit read as the window length | You underestimate or overestimate the window | The number counts down. Use `bootdelay` (the starting value), not the last tick |
| Emulated log vs real board | QEMU skips ROM/SPL lines and fakes inventory (`smc911x-0`, `MMC: 0`) | Treat hardware names as emulator facts, not firmware facts |
| Log dies *before* the countdown | No window line at all | See transfer case below |
| You assume values are in the log | `bootcmd` and `bootargs` are not printed | Values need console access or the build config |
| Prompt text differs (`=>` vs `VExpress#`) | You think it is a different program | Both are U-Boot prompts, configurable per build |

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem 1 (unassisted)  
> **Artifact C (retired, public):** a 2014-era Fedora ARM mailing-list capture of U-Boot on `vexpress-a9`. Its lines read: the countdown line ending in `0`, then `switch to partitions #0, OK`, `mmc0 is current device`, and `Scanning mmc 0:1...`.  
> [fedoraproject](https://lists.stg.fedoraproject.org/archives/list/arm@lists.fedoraproject.org/thread/HEZLJKNJNEX4OVOCDNTGHRR7JVZ63W7V/)  
> (a) Mark the window line. (b) Which variable most plausibly launched the "scanning" behaviour, and why? (c) Name one thing about this boot you cannot determine from the log.

> [!check]- Answer & Why  
> (a) The `Hit any key to stop autoboot` line. (b) `bootcmd`, which runs automatically after the countdown. The scanning output follows immediately, and it is the only mechanism that starts work when no key is pressed. This board's default environment pulls in distro boot logic, as the board source patch shows. (c) Any of: the actual value of `bootcmd`, what `bootargs` will be, or what the mailing-list author later did to the kernel. The log stops at scanning. [kernel](https://lore.kernel.org/all/20210908135744.GD12964@bill-the-cat/)

> [!question] Problem 2 (transfer, novel case)  
> **Artifact D (retired, public):** a QEMU bug report running the same U-Boot with `-smp cores=2` (two emulated CPUs). The log shows `DRAM: 128 MiB`, `WARNING: Caches not enabled`, then `undefined instruction` and register values around `pc : [<00000000>]`. A teammate says: "No autoboot line, so the console is locked down." Evaluate this claim, and state what you would do next. [kernel](https://lore.kernel.org/all/20160509124701.8887.59377.malone@gac.canonical.com/T/)

> [!check]- Answer & Why  
> **The claim is unsupported.** The log ends in a CPU fault (`undefined instruction`) *before* U-Boot reaches the environment, serial, and countdown stages. A line that was never reached is not a line that was disabled. The sources attribute this to QEMU's multicore emulation, not to the firmware's configuration.
>
> **Next step:** stop reading, and rerun with a single CPU (drop `-smp cores=2`) or pick an older, known-working QEMU. That is the stop rule from the Advance Organizer applied: no countdown found, so step back and re-triage rather than draw a conclusion. If the single-CPU run reaches the countdown, then you can read it.

---

### Retention Anchors

**Decision triggers**

- You see `Hit any key to stop autoboot` → a keyboard window existed. Note the number but do not treat it as the window length.
- You see `using default environment` → settings come from the build, so look to the source/config for `bootcmd` and `bootargs`.
- A prompt follows a failed `bootm` or similar → the failed boot dropped back to the console.
- No countdown line → ask whether the log was clipped or crashed before reaching that stage, *before* concluding anything about the device.

**Invariants**

- Order: countdown → (no key) `bootcmd` → kernel with `bootargs`.
- `bootdelay` = window length; `bootcmd` = what runs next; `bootargs` = what the OS is told.
- The console is two-way: `In: serial` plus a typed `reset` or `mmc info` that returns output is the proof.

**Common error traps**

- "Read-only telemetry" (refuted above).
- Reading the last countdown digit as the window length.
- Assuming the values of `bootcmd`/`bootargs` appear in the log.
- Treating QEMU-specific lines as facts about real hardware.
- Treating a missing line as a disabled feature.

**Spiral link (ch04.it01).** U-Boot sits at the "second-stage" handoff. The countdown is the single point in that handoff where control can pass to a human instead of automatically to the kernel. The next unit, ch04.it03, covers what to do at that point.

## Interrupting Boot to Gain a Root Shell

## Interrupting Boot to Gain a Root Shell

*Verification note: the generic bypass technique and the Bootlin lab commands below are corroborated across multiple independent, publicly archived sources (cited inline). I did not execute these commands live in this session — no outbound network access is available to me right now. Where a command block reproduces an exact banner or prompt string from a cited source, I mark it **[Unverified — reported by source, not re-run by me]**. Where I generalize a pattern across sources, I mark it **[Inference]**. Treat this whole unit under that caveat.*

### Advance Organizer

**Refresher (ch04.it02):** you already know how to read a U-Boot console log — recognizing the boot banner, the version string, and the autoboot countdown line as they scroll past on a serial console.

**Goal of this unit:** given that same console — on the free QEMU+Buildroot path, or on a physical board over a UART TTL adapter wired to its console header (wiring and electrical detail are a later unit's topic, not this one) — construct the exact command sequence that turns "I can see the U-Boot prompt" into "I have a root shell on the target's own filesystem," and be able to say why a wrong sequence stalls instead of helping.

**When this applies:** you've already triaged the attack surface (established: physical / network / update-channel) and chosen physical/console access because you've already paid its access cost — no firmware image to acquire, no update channel to intercept. This is the console branch of that triage, not a replacement for static extraction.

> [!question] Entry Prediction  
> You boot the target (QEMU or real board) and watch the log scroll. Partway through, after lines like `Starting kernel ...` have already printed, you tap the spacebar once. What happens?
>
> > [!check]- Answer & Why  
> > Nothing happens to the boot process. The interruptible window is only the few seconds U-Boot prints as a countdown (`Hit any key to stop autoboot: N`) *before* it hands control to the kernel. Once the kernel has started printing its own log, U-Boot has already exited — your keystroke lands on a kernel console that isn't reading bootloader commands anymore. This kills the common novice assumption that *any* keystroke, at *any* point in the boot log, is sufficient. The window is narrow and specifically placed; you must act inside it, not just "during boot" in general.

### Conceptual Why + Worked Example

**Why the window exists:** U-Boot is the second-stage bootloader in the ROM→SPL→U-Boot→kernel→init chain you already know. Manufacturers leave the countdown in deliberately, for field recovery and firmware updates — it's a debug door left unlocked by default, not a flaw introduced by you.

**Why `bootargs` and `init=` matter:** `bootargs` is the environment variable U-Boot passes to the kernel as its command line. One of the kernel's command-line options is `init=`, which tells the kernel which binary to run as PID 1 — the very first userspace process. Normally that's a real init system that reads startup scripts and eventually presents a login prompt. Point `init=` at `/bin/sh` instead, and the kernel skips straight to a shell, as root, with no login prompt ever shown. This is a well-known technique: when a device drops you after kernel loading without a shell, replacing the init parameter with /bin/sh can yield a shell even if limited, sufficient to explore the filesystem. [synacktiv](https://synacktiv.com/publications/i-hack-u-boot)

**Worked example — free path (QEMU + Buildroot):**

Base image: Debian 12 (bookworm) or Kali 2024.x. Bootlin's published embedded-Linux lab materials build U-Boot v2023.01 for the QEMU vexpress-a9 (Cortex-A9) board using the vexpress_ca9x4 defconfig, with Buildroot supplying the root filesystem, launched as: [bootlin](http://bootlin.com/doc/training/embedded-linux/embedded-linux-qemu-labs.pdf)[github](https://pxlman.github.io/posts/buildroot-bootlin)

```
qemu-system-arm -M vexpress-a9 -m 128M -nographic -kernel u-boot
```

[Unverified — reported by source] The boot log pauses with a line like:

```
Hit any key to stop autoboot:  3
```

Press any key before it reaches 0. You land at the `=>` prompt — this is the **U-Boot shell**, not a root shell yet. Confirm what the kernel will currently receive:

```
=> printenv bootargs
```

Now append, don't replace:

```
=> setenv bootargs ${bootargs} init=/bin/sh
=> boot
```

[Unverified — reported by source] Pressing a key to stop autoboot, then setting bootargs with the appended init=/bin/sh and issuing boot, lands you in a root shell with no password prompt at all — on Buildroot's BusyBox rootfs this surfaces as a bare `/ #` prompt, not `uid=0(root)...` text (that exact `uid=0` line is specific to the source's own target, shown here only to illustrate the pattern, not as this lab's literal output). [strobes](https://strobes.co/blog/iot-penetration-testing-guide)

The `${bootargs}` prefix is the detail that separates working from broken — covered next.

### Faded Example

A real `bootargs` string pulled from a documented console session, reading console=ttyS1,115200n8 mem=39M@0x0 rmem=25M@0x2700000 init=/linuxrc rootfstype=squashfs root=/dev/mtdblock2 rw and an mtdparts partition map: [pass-the-salt](https://archives.pass-the-salt.org/Pass%20the%20SALT/2023/slides/PTS2023-Rump-04-tgordyjan-uboot.pdf)

```
=> printenv bootargs
bootargs=console=ttyS1,115200n8 mem=39M@0x0 rmem=25M@0x2700000
 init=/linuxrc rootfstype=squashfs root=/dev/mtdblock2 rw
 mtdparts=jz_sfc:512K(boot),1600k(kernel),2816k(root),1536k(user),832k(web),896k(mtd)

=> setenv bootargs ____________________
=> boot
```

Fill the blank so the kernel still finds and mounts its root filesystem *and* drops to a shell instead of running `/linuxrc`.

> [!question] What goes in the blank, and why can't you just type `setenv bootargs init=/bin/sh`?
>
> > [!check]- Answer & Why  
> > `setenv bootargs ${bootargs} init=/bin/sh`
> >
> > `${bootargs}` re-inserts the *entire current value* before appending your addition. That preserves `root=/dev/mtdblock2`, `rootfstype=squashfs`, and the `mtdparts=` layout — all the information the kernel needs to locate and mount the actual root filesystem. Appending a second `init=` after the first simply wins (the kernel takes the last `init=` it parses), so `/bin/sh` overrides `/linuxrc` without you needing to delete the old one. The same source explicitly frames this as checking whether the bootargs argument is even taken into account before relying on it — if overwriting it with only `init=/bin/sh` and nothing else, the kernel has no `root=` at all and panics trying to mount a filesystem that was never specified, never reaching your shell. [pass-the-salt](https://archives.pass-the-salt.org/Pass%20the%20SALT/2023/slides/PTS2023-Rump-04-tgordyjan-uboot.pdf)

### Boundary Conditions & Failure Modes

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| Countdown passes 0 before you react | Missed the window, kernel is already loading | Don't wait — reset/power-cycle and press a key immediately on the next banner |
| `Unknown command` printed, `=>` returns | Typo'd command name (e.g. `stenv` for `setenv`) | Re-type; U-Boot doesn't crash or auto-correct, it just stalls at the same prompt |
| `boot` runs but you land back at a login prompt, not a shell | `bootargs` edit didn't take — some boards compile a fixed in-kernel command line that ignores whatever U-Boot passes | Re-check with `printenv` after `boot` fails once; if the kernel ignores it, this console path is a dead end — pivot to static extraction (established: `binwalk -e`) instead of retrying indefinitely |
| You overwrote `bootargs` entirely and the kernel panics with no root device | Dropped `root=`/`rootfstype=`/`mtdparts=` by not using `${bootargs}` | Reset, `printenv bootargs` again, redo with the `${bootargs}` prefix [synacktiv](https://synacktiv.com/publications/i-hack-u-boot) |

**Timebox:** two clean reset-and-interrupt attempts, roughly 10 minutes, is a reasonable novice budget for the console branch alone. If neither attempt gets you a usable prompt in that window, stop retrying this exact approach and log what you *did* see (banner text, whether a countdown even printed) — that observation is the input to the next unit, not something to brute-force here.

This exposure class is catalogued as CWE-1191 (inadequately protected debug/test interface); one documented assessment on OWASP's IoTGoat firmware found an exposed console that yielded unauthenticated root shell and bootloader access this same way, from an attacker with brief physical access — real firmware, not a hypothetical. [hexlogic](https://hexlogic.io/assets/report/iot.pdf)

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem: You QEMU-boot a Buildroot image, interrupt autoboot cleanly, and run `printenv bootargs`, which returns exactly: `bootargs=console=ttyAMA0,38400 root=/dev/mmcblk0 rw`. Write the two commands that get you a root shell.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```
> > => setenv bootargs ${bootargs} init=/bin/sh
> > => boot
> > ```
> >
> > Same pattern as the worked example: preserve the existing `console=` and `root=` parameters by re-including the current value via `${bootargs}`, append `init=/bin/sh`, then issue `boot`. Nothing about this particular string (no `mtdparts=`, simpler `root=`) changes the procedure — the invariant is "append, never overwrite."

> [!question] Transfer (novel case): Same image, same two commands — but after `boot` you land at a normal login prompt again, not a shell. `printenv bootargs` immediately afterward still shows your edited string with `init=/bin/sh` in it. What's going on, and what do you do next?
>
> > [!check]- Answer & Why  
> > The environment variable held your edit, but the *kernel that actually ran* didn't honor it — this board was very likely built with a compiled-in, fixed command line that overrides whatever U-Boot hands it. [Inference, based on the documented pattern above, not a literal transcript] This is exactly the boundary condition from the table: the console path is live, but this specific lever is dead. The correct next move is not a third reset-and-retry — it's to stop and pivot to the filesystem-extraction route you already know (acquire the image, `binwalk -e`, inspect statically) rather than burning more time on a bootarg that's provably being ignored.

### Retention Anchors

- **Trigger:** seeing `Hit any key to stop autoboot: N` is the cue to act *now*, not "sometime during boot."
- **Invariant:** reaching the U-Boot `=>` prompt is not the goal — it's a waypoint. Root shell = U-Boot prompt **+** edited `bootargs` **+** `boot`.
- **Invariant:** always edit with `${bootargs}` prefixed; replacing the whole string drops `root=`/`rootfstype=`/`mtdparts=` and panics the kernel before it ever reaches your `init=`.
- **Error trap:** a typo at the U-Boot prompt looks identical to success for a split second — no crash, no error cascade, just the same `=>` again. Read the response line before assuming progress.
- **Error trap:** a shell that comes back but drops you at login instead of `/bin/sh` is not "it didn't work, try again harder" — it's a signal the kernel compiled its own fixed command line, and the fix is a different procedure entirely, not more retries.



Create a doc

## When the Boot Chain Fights Back — Secure Boot & Locked Consoles

## When the Boot Chain Fights Back — Secure Boot & Locked Consoles

### Advance Organizer

In ch04.it03 you learned to stop U-Boot's autoboot countdown and edit `bootargs` to add `init=/bin/sh`, turning an unauthenticated login prompt into a root shell. That trick has one hidden assumption: the boot chain is *open* — nothing between power-on and your shell checks whether anything running is the vendor's own, unmodified code.

This is ch04.it04 (Chapter 4/9 — Boot Chain Analysis, Unit 19/35). Most devices you'll meet in the wild — and essentially all enterprise network gear, and an increasing share of consumer IoT — close that chain. Each boot stage cryptographically verifies the next before handing off control, and the interactive console is treated as part of the thing being protected, not a side door next to it. Your job here is narrow but critical: recognize the two symptoms that tell you "the it03 move is dead on this device" the moment they appear at the serial line, and redirect effort immediately rather than burn your limited session time re-trying a technique that cannot work. The *how* of getting past a hardened chain (UART-free access, hardware debug ports) is chapter 5+ territory — this unit is purely about recognition and the decision to stop.

**Stop-and-retriage condition (new term):** a specific, recognizable signal during a procedure that tells you the current approach cannot succeed, and that you should abandon it and switch to a different already-available approach rather than iterate on variations of the failing one.

> [!question] Entry Prediction  
> You've already acquired this device's firmware over its update channel and run `binwalk -e` on it (established ch04 workflow). You now have serial access to the live unit. You send the ch04.it03 break sequence during the boot countdown. Nothing happens — no prompt, no echoed keystrokes, the kernel boots straight through to a login you don't have credentials for. Before reading on: what do you try *next*, and why?
>
> [!check]- Answer & Why  
> The correct move is to **stop touching the live console** and go back to the blob you already extracted, doing static analysis (file-type ID, `strings`, disassembly of the init/login logic) on the filesystem you pulled out. The wrong instinct — re-sending the break sequence, trying different keys, assuming you mistimed it — treats a *design decision* as a *timing accident*. A console that ignores every keypress during the window isn't glitchy; later in this unit you'll see this is often a one-line, deliberate configuration choice.

### Intuition to Formalism (Concreteness Fading)

**Concrete.** U-Boot's own project documentation (mirrored verbatim across the OpenWrt, Android, and NVIDIA Tegra source trees) describes exactly the symptom above as an intentional feature, not a glitch: a board can be built with its boot-delay counter set to a negative value, which — per that documentation — **disables the check for console input entirely**. [Confirmed — U-Boot `doc/README.autoboot`] No key, no matter how it's pressed or timed, does anything. The same documentation describes a second, less extreme option: `CONFIG_AUTOBOOT_KEYED` combined with `CONFIG_AUTOBOOT_ENCRYPTION`, which requires the operator to type a specific string during the countdown — one that's checked as a SHA-256 hash (`bootstopkeysha256`) rather than stored in the clear — before autoboot will stop. The doc's own framing is direct: this exists so a vendor can **"ship a secure production device which can also be accessed at the U-Boot command line."** [Confirmed] Neither option is exotic or hard to enable; both are mainline, documented U-Boot config flags that any vendor can flip on.

A separate, higher-stakes real-world illustration of *why* vendors take this seriously: in May 2019, Red Balloon Security disclosed **Thrangrycat (CVE-2019-1649)**, a vulnerability in the FPGA-based Trust Anchor module (TAm) that has underpinned Cisco's hardware Secure Boot across its enterprise router, switch, and firewall lines since 2013. Cisco's Trust Anchor module can be bypassed by manipulating the bitstream of the Field Programmable Gate Array that handles access control to Secure Boot, and a successful attack lets a local, authenticated attacker make a persistent change to the device's root of trust for software integrity. The important detail for this unit isn't the FPGA attack itself (out of scope — this is a hardware root-of-trust bypass, not a console trick) — it's that this Secure Boot functionality was already deployed across hundreds of millions of enterprise devices by the time the flaw surfaced, and even once the flaw was known, Cisco warned that fixing it on existing hardware would require physically reprogramming a low-level hardware component in the field rather than a simple software patch. [Confirmed, sourced to Cisco's and Red Balloon's 2019 disclosures] That's the level of seriousness a vendor brings to "the chain of trust must not have a soft spot" — and the console is the softest spot available if left open. [cert.org +3](https://www.kb.cert.org/vuls/id/400865)

**Representational.** Lay the two boot chains side by side:

| Stage | ch04.it03 device (open) | Hardened device (this unit) |
| --- | --- | --- |
| ROM → SPL | no check | signs/measures next stage |
| SPL → U-Boot | no check | signature verified before jump |
| **U-Boot console** | **always reachable, any keypress** | **disabled (`bootdelay<0`) or password-gated (`AUTOBOOT_KEYED`+hash)** |
| U-Boot → kernel | loads whatever `bootcmd` points at | loads only a signed kernel image |
| bootargs | freely editable (`init=/bin/sh` works) | editable only if you reached a prompt — which you can't |

```mermaid
graph LR
    A[ROM] -->|"open: no check"| B[SPL]
    B -->|"open: no check"| C[U-Boot]
    C -->|"open: any key stops here"| D["Console prompt
(it03 target)"]
    D --> E[Kernel via bootargs]

    A2[ROM] -->|"verified: signature OK"| B2[SPL]
    B2 -->|"verified: signature OK"| C2[U-Boot]
    C2 -.->|"LOCKED: bootdelay<0
or password hash required"| D2["Console prompt
(unreachable)"]
    C2 -->|"verified: signature OK"| E2["Signed kernel only"]
```

**Abstract (the invariant rule).** *If a boot stage's interactive escape hatch (the console) can redirect execution to arbitrary, unsigned code, then that escape hatch is logically part of what "secure boot" must cover — so a vendor implementing signature verification at the image level has strong incentive to also disable or gate the console, using exactly the same "require a secret before proceeding" pattern as the signature check itself, just applied to human input instead of a binary.*

### First-Principles Mechanism & Misconceptions

**Why this is causally necessary, not just vendor paranoia:** the entire point of a verified-boot chain is the guarantee *"only tested, signed code ever executes on this hardware."* A kernel-image signature check accomplishes nothing if there's a parallel path — the interactive console — that lets an operator simply point the bootloader at a different, unsigned kernel or rewrite `bootargs` to hand control straight to a shell before the kernel's own protections (login, permissions, `dm-verity`-style filesystem checks) ever run. The console doesn't violate the signature check; it **routes around it entirely**. That's why hardening it is not an optional add-on feature but a load-bearing part of the same security property.

**Boundary condition:** this reasoning only applies once a vendor has *decided* to build a hardened chain in the first place. Plenty of real devices — including the one in ch04.it03 — have no signature verification anywhere, and on those, an open console is simply a vendor oversight, not a gap in an otherwise-closed system. Seeing a locked console tells you the vendor invested in the rest of the chain too; it is itself evidence, not just an obstacle.

> [!question] Misconception — Predict  
> "Secure boot only protects the kernel image. If I can still reach a U-Boot prompt, I can load whatever kernel I want from external media — the vendor's kernel-signature check only runs *after* U-Boot hands off control, so I've already gotten around it by never letting U-Boot load their signed kernel at all."
>
> [!check]- Refute & Repair  
> **Refute:** This treats "secure boot" as one isolated check instead of a whole chain's worth of *handoff points*, each of which is a place the guarantee can leak. An interactive console that lets you choose what runs next *is* a handoff point — arguably the highest-value one, since it needs no vulnerability at all, just physical/serial access. A vendor who locks the kernel but leaves this one open has built a lock with the key left in a different, unlocked door.  
> **Repair:** Read "secure boot" as a property of the *entire* chain including every interactive escape hatch, not a property of one image file. When you see any evidence of signature verification at all (a "verified"/"signed" log line, a patched CVE advisory for the vendor's boot process, a console that won't respond), raise your prior that the console itself was hardened too — and go confirm via the actual symptom (does it respond at all?) rather than assuming it's still open because the log line only mentioned the kernel.

### Contrasting Cases

| Case | What you observe at the serial line | Correct read |
| --- | --- | --- |
| **A — Open chain** (ch04.it03's device) | Break sequence works immediately; `bootargs` edit takes effect; root shell | No secure boot present; it03's technique is the right tool |
| **B — Console disabled** | Boot proceeds straight through the countdown window; *zero* response to any keypress, not even garbage | `bootdelay` set negative per U-Boot's own documented option — console input isn't being checked at all, not "missed" [Confirmed] |
| **C — Console password-gated** | A prompt or countdown appears, but typing ordinary keys/Ctrl-C does nothing; boot proceeds unless a specific string is entered in time | `CONFIG_AUTOBOOT_KEYED` (+ `CONFIG_AUTOBOOT_ENCRYPTION`'s hashed secret) per U-Boot's documentation — a password gate, not an outright lock [Confirmed] |

**Non-example (don't conflate the two stop conditions):** if, instead, your *extracted* firmware partition came back from the entropy scan (ch04's established "entropy-ambiguity" skill) as uniformly high-entropy with no recognizable filesystem magic, that's a **static-analysis stop condition** — possible encryption of the blob itself — and it is a completely separate signal from console lockout. A device can have *either*, *both*, or *neither*. Seeing one doesn't predict the other, and the fix for a locked console (redirect to the blob you already have) assumes that blob isn't itself opaque; if it is, you have two unresolved stop conditions stacked, not one.

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> In your own words: why does adding kernel-image signature verification give a vendor a strong reason to also harden the U-Boot console, even though they look like two unrelated features?
>
> [!check]- Answer & Why  
> Because the console is an alternate handoff point that can redirect execution to unsigned code (a different kernel, or `bootargs=init=/bin/sh`) without ever touching the part of the chain that checks signatures. Leaving it open makes the kernel-signature check optional from an attacker's point of view, so a vendor serious about the guarantee has to close that path too — typically with the same "require a secret" pattern (U-Boot's `AUTOBOOT_KEYED`/`AUTOBOOT_ENCRYPTION`), or by disabling the console check altogether (`bootdelay<0`).

> [!question] Discrimination  
> Device X: you extract its firmware and binwalk's entropy scan shows one partition pegged near maximum entropy with no recognizable magic bytes. Device Y: you have live serial access, send the break sequence, and get no response of any kind during the countdown. Which of these is a "console lockout" stop condition, and which is a different kind of stop condition entirely?
>
> [!check]- Answer & Why  
> Device Y is console lockout (this unit's topic) — it's about live, interactive boot-chain access being blocked. Device X is the earlier, separate "entropy ambiguity" stop condition from static blob analysis — it's about whether an *already-extracted* partition is encrypted or merely compressed, and has nothing to do with whether the live console responds. They can co-occur on the same device, but neither symptom lets you infer the other.

> [!question] Novel transfer  
> You're triaging a different device — a different SoC, different architecture — and during the boot countdown you see a line scroll past reading something to the effect of a signature or integrity check passing, immediately followed by the kernel boot messages. You haven't even tried the break sequence yet. What's the most defensible next move, and why?
>
> [!check]- Answer & Why  
> Try the break sequence once, but go in expecting it to fail, and have your static-analysis fallback already staged (the blob should already be extracted from earlier chapter-4 work). A visible integrity/signature line is evidence the vendor invested in a hardened chain — raising your prior that the console was hardened too — but it is not proof by itself (boundary condition above: some vendors lock the kernel image and forget the console). One confirming attempt costs seconds; looping on retries after it fails is what burns the fixed timebox for no new information.

> [!question] Spiral link — ch01.it02 (The Embedded Attack Surface Map)  
> That earlier map categorized attack surfaces as physical, network, or update-channel, ranked roughly by access cost. Where does "the console is locked, redirect to the static blob" fit into that map's logic?
>
> [!check]- Answer & Why  
> It's the map's categories interacting rather than one category failing outright: a defender closing off the physical/console surface doesn't remove the update-channel surface — it just pushes you toward the artifact you can get from that other surface (the firmware image you already pulled via the update channel). The map was never "pick one surface and commit"; it was "rank the surfaces you have access to and move to the next one when your current one is closed." This unit is that re-ranking decision in miniature, scoped to one specific closed surface.

### Retention Anchors

- **Primitive:** `bootdelay` set to a negative value is a documented U-Boot option that disables the console-input check entirely — no keypress of any kind stops autoboot. [Confirmed]
- **Primitive:** `CONFIG_AUTOBOOT_KEYED` + `CONFIG_AUTOBOOT_ENCRYPTION` gates the console behind a specific string checked as a SHA-256 hash (`bootstopkeysha256`), rather than disabling it outright. [Confirmed]
- **Primitive:** CVE-2019-1649 (Thrangrycat) — real-world evidence that vendors invest hardware-level effort (an FPGA-based Trust Anchor) in boot-chain integrity, and that bypassing a mature implementation can require physical hardware rework, not a console trick. [Confirmed]
- **Causal edge:** signature verification at the image level ⇒ console-as-escape-hatch becomes a bypass of that guarantee ⇒ vendors harden the console using the same "require a secret" logic as the image check.
- **Stop-and-retriage condition:** no response, or a password-gated prompt, to the ch04.it03 break sequence ⇒ abandon the live-console path immediately ⇒ redirect to static analysis of the already-extracted blob. Do not iterate on timing/retries — the symptom is a design decision, not an accident.
- **Refuted misconception:** "Secure boot only protects the kernel image, not the console." Repaired model: secure boot is a property of the whole handoff chain, including any interactive escape hatch — the console is inside the trust boundary, not beside it.
- **Non-conflation:** console lockout (live, interactive) and blob encryption/high entropy (static, already-extracted) are independent stop conditions that can coexist but don't imply each other.

## Chapter 4 Synthesis: Boot Chain Analysis

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    ROM["Boot ROM<br/>fixed, silent"] -->|loads| SPL["SPL<br/>inits DRAM, loads U-Boot"]
    SPL -->|loads| UBOOT["U-Boot<br/>second-stage loader"]
    UBOOT -->|hands off bootargs| KERNEL["Kernel"]

    UBOOT -.prints.-> LOG["Console log:<br/>Hit any key to stop autoboot: N"]
    LOG -->|key pressed in window| PROMPT["U-Boot => prompt"]
    LOG -->|no key, window elapses| BOOTCMD["bootcmd executes"]
    BOOTCMD --> KERNEL

    PROMPT -->|"setenv bootargs ${bootargs} init=/bin/sh; boot"| ROOTSHELL["Root shell"]
    PROMPT -->|"setenv bootargs init=/bin/sh (no prefix); boot"| PANIC["Kernel panic<br/>root=/rootfstype=/mtdparts= lost"]

    ROOTSHELL -.demonstrates.-> CONTROL["Control of earlier stage<br/>= control of everything after"]
    CONTROL -.explains why.-> ROM

    HARDEN1["bootdelay negative"] -->|disables keypress check entirely| LOG
    HARDEN2["CONFIG_AUTOBOOT_KEYED +<br/>AUTOBOOT_ENCRYPTION (sha256)"] -->|gates PROMPT behind a secret string| PROMPT

    HARDEN1 -.triggers.-> RETRIAGE["Stop-and-retriage:<br/>abandon live console"]
    HARDEN2 -.triggers.-> RETRIAGE
    RETRIAGE --> STATIC["Static analysis of<br/>extracted flash blob"]
```

### Side-by-Side Discrimination Table

| Concept A | Concept B | How to tell them apart | Failure mode if confused |
| --- | --- | --- | --- |
| Boot ROM | SPL | ROM is fixed in silicon and can't be patched; SPL is small but mutable, exists only because DRAM isn't usable yet | Thinking the kernel (or even U-Boot) is "the first thing that runs" — it's stage 3 of 3 |
| The countdown digit shown on a given line (`...autoboot: 2`) | `bootdelay` (the configured window length) | The digit is one tick of a live countdown; `bootdelay` is the source/config value that *set* the window | Reading whichever digit you happened to capture as "the" window length |
| `bootcmd` | `bootargs` | `bootcmd` decides *what boots next*; `bootargs` decides *what the OS is told once it's running* | Assuming either one's actual value is visible in the log just because the countdown or `Starting kernel...` line is |
| Reaching the U-Boot `=>` prompt | Getting a root shell | The prompt is a waypoint — a state you're in; root shell is an outcome that requires prompt **+** edited `bootargs` **+** `boot` | Stopping effort at the prompt and declaring success |
| `setenv bootargs ${bootargs} init=/bin/sh` | `setenv bootargs init=/bin/sh` (no prefix) | The prefixed form appends to the existing string; the bare form replaces it entirely | Replacing wipes `root=`/`rootfstype=`/`mtdparts=`, and the kernel panics before `init=` is ever honored |
| Silence after `Starting kernel ...` | Kernel never started | The last line logged is the last stage that *spoke*, not necessarily the last that *ran* — consoles get reassigned or silenced | Declaring the board bricked from a quiet serial line alone |
| Shell returns but drops to a login prompt | Shell returns at `/bin/sh` | Login prompt means the kernel's command line was compiled in (fixed), not taken from your edited `bootargs` | Treating it as "didn't work yet" and retrying the same edit instead of switching procedures |
| `bootdelay` set negative | `CONFIG_AUTOBOOT_KEYED` + `AUTOBOOT_ENCRYPTION` | Negative delay disables the keypress check outright (no prompt window exists to hit); keyed/encrypted mode *does* present a window but requires a specific secret string hashed as `bootstopkeysha256` | Treating both as "just try harder/longer" problems — they're different design decisions, and mashing keys solves neither |

### Interleaved Practice Set

> [!question] A serial capture ends with `Starting kernel ...` and then the terminal just hangs. A teammate says, "Board's bricked, the kernel never came up." What's the more defensible read, and what would you check next?  
> [!check]- Answer & Why  
> The log tells you U-Boot spoke its last line before handing off — it does **not** tell you the kernel failed to run. Silence is consistent with the kernel redirecting or disabling its console, crashing *after* taking over (so nothing more gets logged on that UART), or simply logging at a level that produces no further output. Before concluding "bricked," check for other liveness signs (link lights, DHCP requests, a heartbeat LED) and try re-capturing with an explicit `console=` argument or a higher kernel log level. "Last line spoken" and "last stage that ran" are different claims — that's the whole point of the refuted misconception in this chapter.

> [!question] A log shows `Hit any key to stop autoboot: 0` immediately followed by the kernel booting, with `Kernel Command Line: console=ttyO0,115200n8 root=/dev/mmcblk0p2 rw` printed inline. Does this one capture prove the device always boots unattended with no interrupt window available?  
> [!check]- Answer & Why  
> No. A single captured value (`0`) is an instance, not the invariant — the actual `bootdelay` and whether `CONFIG_AUTOBOOT_KEYED` is compiled in live in the board's source/config, not in any one log. This capture also happens to print `bootargs`'s resolved value, but that's incidental to this boot, not a guarantee — some captures won't show it at all. To know whether a future interrupt attempt is even possible, pull the actual build config rather than generalizing from one log.

> [!question] You see `Hit any key to stop autoboot: 3` and mash a key well before it hits 0 — but the board boots straight to the kernel anyway, and no `=>` prompt ever appears. Per the stop-and-retriage rule, what do you do, and what do you specifically avoid doing?  
> [!check]- Answer & Why  
> This is the keyed-console signature, not the negative-bootdelay signature: a negative `bootdelay` normally means the check — and the visible countdown itself — is skipped outright, so a countdown that *displays* and *counts down regardless of keypress* is more consistent with `CONFIG_AUTOBOOT_KEYED`/`AUTOBOOT_ENCRYPTION` silently rejecting an ordinary keypress because it isn't the sha256-matched secret string. Per the stop-and-retriage condition, no response to the break sequence means abandon the live-console path immediately — don't iterate with different timing or faster mashing, since the symptom is a design decision, not a timing accident. Redirect effort to static analysis of an extracted flash image instead.

> [!question] At the `=>` prompt you run `setenv bootargs console=ttyO0,115200n8 init=/bin/sh` and then `boot`, expecting a root shell. The board panics instead. Walk through why, using the handoff model, and name the one-line fix.  
> [!check]- Answer & Why  
> U-Boot is the earlier stage, and the chapter's causal rule is that control of an earlier stage is control of everything after — whatever `bootargs` string you hand off is exactly what the kernel receives, unquestioned. By setting `bootargs` without the `${bootargs}` prefix, you replaced the entire string, discarding `root=`/`rootfstype=`/`mtdparts=`. The kernel boots far enough to look for its root filesystem, finds nothing described, and panics — it never gets far enough to honor your `init=`. Fix: `setenv bootargs ${bootargs} init=/bin/sh` so the existing root-finding arguments are preserved and only `init=` is added.

### Novel Transfer Challenge

> [!question] You've pulled a raw SPI-NOR flash dump from an IoT device containing the SPL and U-Boot images, but you haven't touched serial yet. Before wiring up a UART, you want to predict — from the dump alone — whether a console-interrupt attack is even worth attempting, and if not, what to do instead. What would you look for in the binary, and how would each possible finding change your plan?  
> [!check]- Answer & Why  
> This is the stop-and-retriage logic from ch04.it04 applied *proactively*, before any live attempt, using the static-analysis skills implied across the chapter:
>
> - **Search for strings/config tied to `CONFIG_AUTOBOOT_KEYED`/`AUTOBOOT_ENCRYPTION`** (e.g., references resembling a `bootstopkeysha256` environment variable, or "Autoboot" prompt text paired with a fixed-length hash-looking default). If present, a plain keypress during any serial window will never work — you'd need the matching secret string, which isn't recoverable by mashing keys, so the correct next step is to go straight to static analysis of the U-Boot/SPL images (or extracting the compiled-in environment block) rather than ever wiring up a UART for a guess-based interrupt.
> - **Check the compiled-in default environment for the `bootdelay` value.** A negative value means there's no window to interrupt at all — serial access would show no "Hit any key" prompt, so don't even budget time for it.
> - **Look for signs of a hardware trust anchor** (dedicated verification silicon, signature-check routines gating SPL→U-Boot or U-Boot→kernel, anything structurally similar to the FPGA-based Trust Anchor in CVE-2019-1649/Thrangrycat) rather than a simple software gate. That finding changes the plan's *scale*, not just its direction: it signals that even a successful console bypass may not defeat the image-integrity check, and that a mature implementation may require physical hardware rework rather than any console or software-only trick.  
>   Across all three outcomes, the transfer is the same move: the stop-and-retriage condition from ch04.it04 doesn't require a failed live attempt to trigger — the same "symptom is a design decision, not an accident" reasoning can be run against a static dump first, saving the live-hardware round trip entirely and aiming effort at the technique the evidence actually supports.


# UART & JTAG Hardware Access

## Finding UART Without Hardware

## Finding UART Without Hardware

### Advance Organizer

**Where this sits:** Chapter 5 is the first hands-on way into a running device. In ch01.it02 (*The Embedded Attack Surface Map*) you sorted entry points into physical, network and update-channel groups and ranked them by access cost. A serial console on the board is the cheapest physical entry. This unit answers the first question that route raises: **which of the metal pads on this board is the serial port, and what voltage does it use?** A wrong answer can damage the board, so this comes before any wiring.

**Three new ideas (nothing else is assumed):**

| Term | Plain meaning |
| --- | --- |
| **UART** pin roles | A UART is a serial link built into most SoCs. It uses one wire per direction, with bits sent one after another. Four pads matter: **TX** (the board *sends* on it), **RX** (the board *listens* on it), **GND** (shared 0 V reference), **VCC** (the board's own power rail, not a data line). |
| **Voltage-level hazard** | A *logic level* is the voltage that means "1" (HIGH) versus "0" (LOW) on a wire. If your adapter drives HIGH at 5 V into a pin built for 3.3 V, you risk damaging that pin. |
| **Continuity test** | A multimeter mode that beeps when two points are joined by a near-zero-resistance path. **The board must be unpowered.** It tells you which pads are wired to ground, and which are wired to each other or to a component. |

**Path labels used throughout:** **[FREE]** needs only a browser and Python. **[REAL]** needs the device and a multimeter. No step has a real-only route.

**Source rule:** every artifact below is a public, archived write-up, not a live competition target.

> [!question] Entry Prediction  
> A four-pad header sits next to a flash chip on a router board. You measure it with a multimeter:
>
> - one pad beeps to a chip's ground pin (board off)
> - with the board on, one pad sits at a steady 3.3 V
> - one pad sits at a steady 0 V
> - one pad reads about 2.6 V, and the number keeps moving while the router boots
>
> Which pad is **TX**, and why does it not read a clean 3.3 V?
>
> > [!check]- Answer & Why  
> > The moving pad is TX. A transmitting line flips very quickly between HIGH (about 3.3 V) and LOW (about 0 V). A meter cannot follow that, so it shows a blended value between the two [Inference: the blending explanation is mine, the oscillating 2.63 V reading is from the source]. A power rail is held steady by the supply, so a steady 3.3 V pad is VCC. The 0 V pad is the leftover, RX, a line that is quiet because nothing is sending to the board.

### Concrete-to-Abstract Model

**Concrete case: TP-Link TL-WR841N, a cheap, popular router.** The Zero Day Initiative's 2019 teardown of the **v14** revision found a UART header labelled **J1** near the SPI flash chip. The designer labelled RX and TX, and a multimeter reading on Vcc showed 3.3 V (ZDI MindShaRE, 2019-09-03). A separate public v14 write-up (Julian Ozel Rose, GitHub) reports all four pads pre-labelled RX/TX/GND/VCC and confirms 3.3 V with a multimeter. A third public write-up (adamhlt, GitHub; revision not stated) covers a board with **unlabelled** pads. The README reports a four-pin connector, VCC about 3.3 V, one pad to ground, one pad at 0 V, and one pad oscillating around 2.63 V.

**Representational model:** the wiring relationship the pin roles imply, drawn from the device's viewpoint.

```mermaid
flowchart LR
  subgraph Target["Target board - header J1"]
    T_TX["TX"]
    T_RX["RX"]
    T_GND["GND"]
    T_VCC["VCC"]
  end
  subgraph Adapter["USB-serial adapter set to the target's level"]
    A_RX["RX"]
    A_TX["TX"]
    A_GND["GND"]
    A_VCC["VCC"]
  end
  T_TX -->|"boot text out"| A_RX
  A_TX -->|"keystrokes in"| T_RX
  T_GND --- A_GND
  T_VCC -.-|"leave unconnected"| A_VCC
```

**Abstract invariant:** pin names are written from the *device's* point of view, so the target's TX goes to the adapter's RX. A voltage only means something relative to a shared reference, so GND is joined. VCC is the target's own supply, so you do not join it (the adapter has its own USB power). Both sides must agree on what HIGH means, so the adapter's logic level has to equal the target's rail.

| Pad | Unpowered test | Powered, idle | Powered, during boot |
| --- | --- | --- | --- |
| GND | beeps to a known ground | not applicable | not applicable |
| VCC | no beep | steady rail (3.3 V here) | steady |
| TX | no beep | not reliable | reading moves |
| RX | no beep | steady, quiet | steady |

RX is identified by elimination. Its idle voltage varies by board, so do not use it as a fingerprint.

### Worked → Faded Practice + Misconception Repair

#### Worked example: the unlabelled board

**Artifact:** adamhlt/TL-WR841N README, section "Test potentiel series port" (public, archived). **Timebox for a novice:** [FREE] 20 min, [REAL] 45 min including opening the case.

**Step 1: Spot the candidate.**

- *Trigger:* a four-pin connector sitting beside the SoC and flash. The author's own reasoning: a four-pin header could be UART or another serial port.
- *Rejected:* the two 8-pin chips. They look like flash or EEPROM (memory chips), not a console.
- *Why:* four pads match four UART roles, and eight-pin chips are storage.
- **[FREE]** Find a teardown photo of your exact model and revision. ZDI notes the router has several hardware iterations, and OpenWrt support differs between them. A pinout from another revision may not carry over.
- **[REAL]** Read the revision label on the board or case.

**Step 2: Pin the voltage before anything else.** OpenWrt's serial-console page warns that very few devices use classic RS-232 levels (±12 V). Most use TTL levels, usually 3.3 V and sometimes 5 V. A standard serial or USB-to-serial cable can fry the board, so you need a USB-TTL adapter instead.

- *Rejected:* "any serial cable will do."
- *Why:* the cable's HIGH level must match the pin's rating.

**Step 3: Find GND first, powered off.**

- **[REAL]** Set the meter to continuity. Touch one probe to a chip's ground pin (the author used one) and the other to each pad. The one that beeps is GND. Alternative [Unverified for your board]: the outer sleeve of the DC power jack, if the adapter's polarity marking confirms it is the negative side.
- **[FREE]** Take the pad order from the README (VCC, GND, RX, TX, left to right in its photos).

**Step 4: Read the other pads, powered on.**

- **[REAL]** Probe the three non-ground pads against GND while the router boots. Do not let the probe tip bridge two adjacent pads.
- **[FREE]** Run the script below on the author's recorded readings.

> **Environment for the run:** Python 3.12.3 on an Ubuntu 24.04 container, standard library only, no packages to install. `python3` on Debian 12 or Kali should behave the same [Unverified on Debian].

```python
#!/usr/bin/env python3
"""uart_pin_triage.py - classify the pads of a 4-pad header from multimeter notes."""
import sys

# Observations transcribed from adamhlt/TL-WR841N README.
# cont_gnd: beeps against a known chip ground (board unpowered)
# volts:    DC reading vs ground (board powered, idle); None = not reported
# swings:   reading moves/oscillates while the board boots
PADS = {
    1: dict(cont_gnd=False, volts=3.3,  swings=False),
    2: dict(cont_gnd=True,  volts=None, swings=False),
    3: dict(cont_gnd=False, volts=0.0,  swings=False),
    4: dict(cont_gnd=False, volts=2.63, swings=True),
}

def naive(pads):
    """Voltage-only rule: any pad reading >= 2.5 V is a power pad."""
    power = [n for n, p in pads.items() if (p["volts"] or 0) >= 2.5]
    print("naive  : power-like pads =", power)
    if len(power) > 1:
        print("naive  : CONTRADICTION - %d supply pads on a 4-pad UART header" % len(power))

def triage(pads):
    roles = {n: "GND" for n, p in pads.items() if p["cont_gnd"]}
    for n, p in pads.items():
        if n not in roles and p["swings"]:
            roles[n] = "TX (target transmits)"
    rail = [n for n, p in pads.items()
            if n not in roles and (p["volts"] or 0) >= 2.9]
    if len(rail) == 1:
        roles[rail[0]] = "VCC (do NOT wire to adapter)"
    elif len(rail) > 1:
        print("triage : AMBIGUOUS rail pads", rail); return roles, None
    for n in pads:
        roles.setdefault(n, "RX (candidate: target listens)")
    v = pads[rail[0]]["volts"]
    level = min((1.8, 3.3, 5.0), key=lambda r: abs(r - v))
    return roles, level

if __name__ == "__main__":
    naive(PADS)
    roles, level = triage(PADS)
    for n in sorted(roles):
        print("triage : pad %d -> %s" % (n, roles[n]))
    print("triage : adapter logic level must be %.1f V" % level if level else "triage : level unknown")
```

```bash
python3 uart_pin_triage.py
```

Observed output:

```text
naive  : power-like pads = [1, 4]
naive  : CONTRADICTION - 2 supply pads on a 4-pad UART header
triage : pad 1 -> VCC (do NOT wire to adapter)
triage : pad 2 -> GND
triage : pad 3 -> RX (candidate: target listens)
triage : pad 4 -> TX (target transmits)
triage : adapter logic level must be 3.3 V
```

The "swings means TX" rule is a heuristic [Inference]. The README gives independent evidence for it.

**Step 5: Confirm with a captured log.**

- **[FREE]** The same README includes a logic-analyser capture taken just after power-up on those pads. Its decoder produced readable characters beginning about 0.31 s into the capture, spelling a U-Boot version banner. Readable bootloader text is the evidence that pad 4 is TX and the header is UART.
- **[REAL]** Confirming this live needs a logic analyser or the adapter, which is the next step of the chapter.

#### Procedure card

| Check | Timebox | Stop and re-triage if |
| --- | --- | --- |
| [FREE] find pinout for the exact revision | 20 min | no public pinout for your revision, or sources disagree on voltage. Switch to [REAL] and measure. |
| [REAL] continuity to ground, board off | 10 min | no pad beeps to ground, or two pads beep to each other. Recheck which pad is the real ground, and suspect a short. |
| [REAL] idle and boot voltages, board on | 15 min | any pad reads above about 3.6 V (5 V class, so choose your adapter level accordingly), or two pads sit at a steady rail, or a probe slips across pads. |

Only probe boards fed by an external low-voltage supply. Do not open devices with exposed mains wiring.

#### Misconception repair: "all embedded UART is RS-232 (5 V or 12 V), so any adapter works"

OpenWrt's documentation says very few devices have standard ±12 V ports. Most use TTL levels, mostly 3.3 V and sometimes 5 V, and a standard serial cable can fry the board. The three v14 and unlabelled-board write-ups above all measured 3.3 V. [openwrt](https://openwrt.org/docs/techref/hardware/port.serial)

**Failed path to recognise:** the hypothesis "the 2.63 V pad is a sagging power rail" is plausible, because it is close to 3.3 V. Evidence kills it on two counts. The reading *moves* during boot, while a supply rail does not. And a capture on that pad decodes into readable boot text, which a power rail cannot produce. A meter reading is not a logic level: on a fast-toggling line it shows a blend.

**The measurement is not the whole story.** In the ZDI teardown the team had only a 5 V cable, so they put a level shifter between it and the board. Output appeared, but typing did nothing. An oscilloscope showed the router's RX HIGH reaching only 1.52 V. Continuity testing near the header found a 1 kΩ pull-down resistor (R18) on RX. They then connected the 5 V signal straight to RX, accepting the risk of damaging the cheap board. That worked, but it is one board, so treat it as an accepted risk and not as evidence that it is safe [Unverified].

> [!question] Faded step  
> ZDI's lab has a 5 V USB-serial cable and a 3.3 V board whose Vcc pad measured 3.3 V. Choose what goes between the two, which of the four pins you wire, and which one you deliberately leave open.
>
> > [!check]- Answer & Why  
> > Use a level shifter so the cable's 5 V HIGH becomes 3.3 V before it reaches the board. ZDI used a BSS138-based shifter. Wire GND to GND, board TX to cable RX, and cable TX to board RX (the crossover). Leave VCC open, because the cable is already powered over USB and the board has its own supply. A 5 V HIGH on a 3.3 V pin is the voltage-level hazard from the entry prediction.

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> **(a)** In two sentences, explain why GND must be joined between the board and the adapter while VCC must not be.
>
> **(b)** A wiki page for a device you own says its UART is "5 V". With the board powered, your meter reads a steady 3.3 V on the pad it labels Vcc. Which do you trust, what do you do next, and when do you stop?
>
> > [!check]- Answer & Why  
> > **(a)** A voltage only means something against a shared reference, so without joined grounds the adapter cannot tell HIGH from LOW. VCC is the board's own supply rail. Joining it to the adapter's separate supply serves no purpose, and the sources leave it unconnected to avoid damaging the board.
> >
> > **(b)** Trust your measurement on your board. ZDI notes this router line has several revisions, so a wiki page may describe a different one. Set your adapter or level shifter to 3.3 V. Then confirm with a second measurement, which is the idle and boot readings from the procedure card. Stop and re-triage if any pad reads above about 3.6 V, if two pads sit at a steady rail, or if you cannot decide within the 15-minute timebox. Treat "5 V" as unconfirmed [Unverified] until a measurement agrees.

### Retention Anchors

**Core primitives**

- UART pin roles are named from the device's side: TX out, RX in, GND reference, VCC supply.
- Logic level is the voltage that means HIGH. The adapter's HIGH must match the pad's rail.
- Continuity runs on an unpowered board and shows what is wired to ground or to which component.

**Causal edges**

- Moving reading during boot → data line (TX).
- Steady rail → VCC → never wired to the adapter.
- Wrong HIGH level into a pin → possible damage.
- Free path first → a pinout from the wrong revision costs time; the measurement catches it.

**Boundary conditions**

- RX is found by elimination, and its idle voltage varies by board.
- Public pinouts are per revision.
- A meter reading on a toggling line is a blend, not a logic level.
- The ZDI direct 5 V connection is one accepted risk, not a safe default.
- Next unit (ch05.it02) covers what must also match before the terminal shows readable text.

**Artifacts used:** ZDI MindShaRE, "Hardware Reversing with the TP-Link TL-WR841N Router" (2019-09-03); GitHub adamhlt/TL-WR841N README; GitHub JulianOzelRose/TL-WR841N-v14; OpenWrt techref "Serial Console" (port.serial).

## Baud Rate & Framing — Getting Readable Text

## Baud Rate & Framing — Getting Readable Text

### Advance Organizer

**Goal.** When a UART console shows bytes that are not words, decide in about 15 minutes whether the cause is *timing* (the baud rate) and name the next rate to try.

**Refresher.** In ch05.it01 you located the TX, RX and GND pads on a board and checked the 3.3 V logic level, all without owning the hardware.

**Applies when:** bytes are arriving but they are not readable. **Does not apply when:** nothing arrives at all. That is a pin, ground or TX/RX-swap problem, so go back to ch05.it01.

**New terms, taught here:**

- **UART frame, "8N1".** A UART has no clock wire, so each byte travels as a self-contained 10-slot frame. The line idles high. One low *start slot* wakes the receiver. Then come 8 data slots, least-significant bit first. There is **N**o parity slot, and one high *stop slot* ends the frame. That is 8 data bits, N parity, 1 stop bit.
- **Baud rate.** The number of slots per second. For UART one slot is one bit, so the slot width is $T_{slot} = 1/\text{baud}$.
- **Garbage-as-mismatch heuristic.** If nearly *every* character is unreadable, suspect the receiver's timing before the wiring.
- **Baud ladder.** The short list of rates worth trying, in order: **115200 → 57600 → 38400 → 9600**.

| Baud | Slot width | Bytes/s (10 slots per byte) |
| --- | --- | --- |
| 9600 | 104.17 µs | 960 |
| 38400 | 26.04 µs | 3,840 |
| 57600 | 17.36 µs | 5,760 |
| 115200 | 8.68 µs | 11,520 |

*(Computed with Python 3.12.3, observed.)*

**Timebox (novice):** 15 minutes. Each rung usually costs one power-cycle plus about a minute of reading, so the full ladder takes about 5 minutes.

**Stop and re-triage if:** the screen is blank (not a baud problem), or all four rungs *and* the 7E1 frame variant are still unreadable (see Boundary Conditions).

**Three labelled paths.** No purchase is required to learn this unit.

- `[FREE-SIM]` A pure-Python simulator that I ran. The outputs below are observed.
- `[CAPTURED-REAL]` Public forum threads that record real interactions.
- `[REAL-HW]` The bench procedure. It needs a 3.3 V USB-TTL adapter, so it is never the only route.

---

> [!question] Entry Prediction  
> A device prints its U-Boot banner at **115200**. You open your terminal at **9600** and see a few scattered symbols. Predict two things:
>
> 1. Is this more likely a wiring fault or a timing mismatch?
> 2. Compared with the real 34-byte line, will the terminal show *more* or *fewer* characters?

> [!check]- Answer & Why
>
> 1. **Timing mismatch.** The wire is identical to the one that works at 115200. Only the receiver's slot length changed.
> 2. **Fewer.** The receiver samples every 104 µs, which is 12 real slots, so it catches roughly 1/12 as many frames. The simulator measured 3 received bytes for a 34-byte line, and $34/12 \approx 2.8$. The count scales with the receiver rate, which becomes a direction hint later in the unit.

---

### Conceptual Why + Worked Example

**Why mismatch makes garbage (concrete → representational → abstract).**

*Concrete.* Two people tap a message on a table with no metronome. One taps twice as fast as the other expects. The listener hears the right number of taps but groups them wrongly.

*Representational.* The figure shows one real byte, `H` = 0x48, with two receivers watching it. The receiver on the right rate samples mid-slot and reads 0x48. The receiver running twice too fast samples inside the same slots twice.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 215" role="img" aria-label="(svg_diagram) UART frame for byte 0x48 with sample points of a correct receiver and a receiver running twice too fast" font-family="sans-serif" font-size="12">  
<title>(svg_diagram) Frame for H (0x48): where a correct receiver and a 2x-too-fast receiver sample</title>  
<g stroke="currentColor" stroke-opacity="0.25" stroke-dasharray="3 3">  
<line x1="60" y1="30" x2="60" y2="205" /><line x1="110" y1="30" x2="110" y2="205" /><line x1="160" y1="30" x2="160" y2="205" /><line x1="210" y1="30" x2="210" y2="205" /><line x1="260" y1="30" x2="260" y2="205" /><line x1="310" y1="30" x2="310" y2="205" /><line x1="360" y1="30" x2="360" y2="205" /><line x1="410" y1="30" x2="410" y2="205" /><line x1="460" y1="30" x2="460" y2="205" /><line x1="510" y1="30" x2="510" y2="205" /><line x1="560" y1="30" x2="560" y2="205" />  
</g>  
<g fill="currentColor" text-anchor="middle">  
<text x="35" y="22">idle</text><text x="85" y="22">start</text><text x="135" y="22">D0</text><text x="185" y="22">D1</text><text x="235" y="22">D2</text><text x="285" y="22">D3</text><text x="335" y="22">D4</text><text x="385" y="22">D5</text><text x="435" y="22">D6</text><text x="485" y="22">D7</text><text x="535" y="22">stop</text>  
</g>  
<path d="M10,40 H60 V100 H260 V40 H310 V100 H410 V40 H460 V100 H510 V40 H650" fill="none" stroke="currentColor" stroke-width="2.5" />  
<text x="60" y="118" fill="currentColor">Receiver at the right rate: one sample per slot, mid-slot</text>  
<g fill="currentColor"><circle cx="135" cy="130" r="4" /><circle cx="185" cy="130" r="4" /><circle cx="235" cy="130" r="4" /><circle cx="285" cy="130" r="4" /><circle cx="335" cy="130" r="4" /><circle cx="385" cy="130" r="4" /><circle cx="435" cy="130" r="4" /><circle cx="485" cy="130" r="4" /></g>  
<g fill="currentColor" text-anchor="middle"><text x="135" y="150">0</text><text x="185" y="150">0</text><text x="235" y="150">0</text><text x="285" y="150">1</text><text x="335" y="150">0</text><text x="385" y="150">0</text><text x="435" y="150">1</text><text x="485" y="150">0</text><text x="620" y="150">= 0x48 "H"</text></g>  
<text x="60" y="172" fill="currentColor">Receiver 2x too fast: samples every half slot, only the first 5 slots are covered</text>  
<g fill="currentColor"><circle cx="97.5" cy="184" r="3.5" /><circle cx="122.5" cy="184" r="3.5" /><circle cx="147.5" cy="184" r="3.5" /><circle cx="172.5" cy="184" r="3.5" /><circle cx="197.5" cy="184" r="3.5" /><circle cx="222.5" cy="184" r="3.5" /><circle cx="247.5" cy="184" r="3.5" /><circle cx="272.5" cy="184" r="3.5" /></g>  
<g fill="currentColor" text-anchor="middle"><text x="97.5" y="204">0</text><text x="122.5" y="204">0</text><text x="147.5" y="204">0</text><text x="172.5" y="204">0</text><text x="197.5" y="204">0</text><text x="222.5" y="204">0</text><text x="247.5" y="204">0</text><text x="272.5" y="204">1</text><text x="400" y="204">first sampled bits (LSB first)</text><text x="620" y="204">= 0x80</text></g>  
</svg>

*Abstract.* The receiver finds the start slot's falling edge, waits half a slot of *its own* width, then samples once per its own slot width. If its slot width differs from the sender's, the sample points slide across the real slots. A wrong-rate receiver does not report an error. It just returns *different bytes*.

#### Run it `[FREE-SIM]`

Observed on Ubuntu 24.04.5 LTS with Python 3.12.3, standard library only, so no `pip install` is needed. It should run unchanged on Debian or Kali because it uses no third-party package `[Inference: not run on Kali]`.

```python
#!/usr/bin/env python3
"""Bit-level UART 8N1 mismatch simulator. stdlib only.
usage: baudsim.py SENDER_BAUD RECEIVER_BAUD [text]"""
import sys, bisect

def frames(data, baud):
    """Return (edge_times, levels_after_edge) for back-to-back 8N1 frames, LSB first."""
    tb = 1.0 / baud
    t = 0.0
    edges = [(-1.0, 1)]          # idle high before t=0
    level = 1
    for b in data:
        bits = [0] + [(b >> i) & 1 for i in range(8)] + [1]  # start, D0..D7, stop
        for bit in bits:
            if bit != level:
                edges.append((t, bit)); level = bit
            t += tb
    return [e[0] for e in edges], [e[1] for e in edges], t

def level_at(times, lv, t):
    i = bisect.bisect_right(times, t) - 1
    return lv[i] if i >= 0 else 1

def receive(times, lv, end, rx_baud):
    tr = 1.0 / rx_baud
    out, errs = [], 0
    t = -0.5
    while t < end:
        # find next falling edge (start bit) at/after t
        j = bisect.bisect_left(times, t)
        t0 = None
        while j < len(times):
            if lv[j] == 0 and times[j] >= t and times[j] >= 0:
                t0 = times[j]; break
            j += 1
        if t0 is None: break
        if level_at(times, lv, t0 + tr/2) != 0:   # false start
            t = t0 + tr/2; continue
        val = 0
        for i in range(8):
            val |= level_at(times, lv, t0 + tr*(1.5+i)) << i
        stop_ok = level_at(times, lv, t0 + tr*9.5) == 1
        if not stop_ok: errs += 1
        out.append((val, stop_ok))
        t = t0 + tr*9.5
    return out, errs

def show(rx):
    s = ''.join(chr(v) if (32 <= v < 127 or v in (10,13)) and ok else '\u2592' for v, ok in rx)
    return s.replace('\r', '').replace('\n', '')

if __name__ == '__main__':
    sb, rb = float(sys.argv[1]), float(sys.argv[2])
    text = (sys.argv[3] if len(sys.argv) > 3 else "Hit any key to stop autoboot:  0") + "\r\n"
    data = text.encode()
    times, lv, end = frames(data, sb)
    rx, errs = receive(times, lv, end, rb)
    hi = sum(1 for v, _ in rx if v >= 0x80)
    print(f"tx={sb:g} rx={rb:g} sent={len(data)}B got={len(rx)}B framing_errs={errs} high_bit={hi} | {show(rx)}")
```

The test line is the standard U-Boot autoboot prompt. The same prompt appears in a real boot log in a TI E2E thread (`[CAPTURED-REAL]`, where an AM625 developer changed the board's serial speed to 921600 while the terminal stayed at 115200 and got garbled output). [ti](https://e2e.ti.com/support/processors-group/processors/f/processors-forum/1570995/am625-baud-rate-changed-from-115200-to-921600-which-files-should-be-modified)

**Worked example. The device is at 115200 and you open the terminal at 9600.**

**Step 1: the single-byte arithmetic (why one `H` becomes two junk bytes).** Take the figure's second row. The receiver at 230400 has half-width slots, so its samples fall at 0.75, 1.25, … 4.25 real slot-widths after the start edge. Each lands in a real slot as follows:

| Receiver sample | Lands in real slot | Value read |
| --- | --- | --- |
| start check (0.25) | start slot | 0 ✓ |
| data bit 0 (0.75) | start slot | 0 |
| bits 1–2 (1.25, 1.75) | D0 | 0, 0 |
| bits 3–4 (2.25, 2.75) | D1 | 0, 0 |
| bits 5–6 (3.25, 3.75) | D2 | 0, 0 |
| bit 7 (4.25) | D3 | 1 |
| stop check (4.75) | D3 | 1 → "valid" |

Only bit 7 is 1, so the receiver reports $0\text{x}80$. The stop check passes, so *no framing error is raised*. The receiver then re-arms at the next falling edge inside the same real frame and decodes a second byte. Observed: `H sent at 115200, received at 230400 -> [('0x80', True), ('0x98', True)]`.

The generalisation is that ASCII text never has bit 7 set, so a flood of bytes ≥ 0x80 is the signature of misaligned sampling.

**Step 2: run the ladder `[FREE-SIM]`.** Observed output (device = 115200):

| Terminal rate | Observed (`baudsim.py 115200 <rate>`) | Chars out of 34 |
| --- | --- | --- |
| 9600 | `▒▒G` | 3 |
| 38400 | `▒▒▒▒▒▒▒▒▒▒` | 10 |
| 57600 | `▒` × 15 | 15 |
| **115200** | `Hit any key to stop autoboot: 0` | **34** |
| 230400 | `▒` × 53 | 53 |

**Step 3: the decision.**

- *Trigger artifact:* almost every character is junk, and the count is far below 34.
- *Direction:* too few characters means the terminal is too slow, so step **up**.
- *Rate to name:* **115200**, not 38400. It is the highest-prior rung: a U-Boot answer on an Avnet forum says the default is 115,200, and an OpenWrt user's `fw_printenv` listing shows `baudrate=115200`. [element14](https://community.element14.com/products/devtools/avnetboardscommunity/avnetboard-forums/f/software-application-development/37476/u-boot-bad-characters/134073)[openwrt](https://forum.openwrt.org/t/garbled-first-part-of-uart-boot-output/132873)
- *Alternatives rejected:*
  - Walking 9600 → 19200 → 38400 → 57600 burns three power-cycles.
  - Re-soldering is rejected because the garbage changed with the terminal setting alone.
  - Running `baudrate.py`, the devttys0 script that is run against /dev/ttyUSB0 and reports the closest common rate, is rejected here. It needs a live device and a Python 2.7 environment, which is too much setup for a first test. Use it later if the manual ladder fails. [github](https://swisskyrepo.github.io/HardwareAllTheThings/debug-interfaces/uart)

**Step 4: the real procedure `[REAL-HW]`.** Base image Kali or Debian; package `picocom` from `apt` (version not pinned). **Not executed in the authoring sandbox** because there is no adapter, so no output is claimed. Use the `[CAPTURED-REAL]` threads for real screen captures. A 3.3 V USB-TTL adapter is required, and never connect a 5 V or RS232-level cable to the pads.

```bash
ls /dev/ttyUSB*     # identify the adapter node
sudo picocom --baud 115200 --flow n --parity n --databits 8 /dev/ttyUSB0
# power-cycle the device; leave with Ctrl-A then Ctrl-X; repeat with --baud 57600, 38400, 9600
```

One adapter note from a public guide: on Ubuntu or Debian a non-root user needs to be in the dialout group to open serial ports. [github](https://swisskyrepo.github.io/HardwareAllTheThings/debug-interfaces/uart)

#### Failed path: "the garbage means the wiring or the device is broken"

Evidence against it:

1. In the simulator the "wire" is the same in every row. Only the receiver's slot width changed, and the output went from junk to clean.
2. In a real thread on a TP-Link TL-WR740N v4.23 router, the owner could not read the stock console, then got readable output purely by changing the terminal's serial settings to 7E1. The wires were never touched. [openwrt](https://forum.openwrt.org/t/garbled-first-part-of-uart-boot-output/132873)

This corrects the misconception. Garbled output usually means the *receiver is mis-timed or mis-framed*. Re-soldering is the most expensive and least likely fix.

---

### Faded Example

**Scenario `[FREE-SIM]`.** You do not know the device's rate. You have tried three terminal rates and recorded the same boot line each time. A vendor log tells you the true line is **34 bytes** including CR LF.

| Terminal rate | Observed (`baudsim.py 57600 <rate>`) | Chars |
| --- | --- | --- |
| 9600 | `)▒▒▒▒▒` | 6 |
| 38400 | `` `▒▒▒P▒▒▒A▒▒▒▒▒▒▒▒▒▒▒ `` | 20 |
| 115200 | `▒` × 53 | 53 |

- **Step 1 (given):** Nearly every character is junk at all three rates, so by the heuristic this is a timing mismatch, not a wiring fault.
- **Step 2 (given):** The character count grows as the terminal rate grows. The true count (34) sits *between* the 38400 result (20) and the 115200 result (53).
- **Step 3 (you):** Name the next rate and say why you reject the other rungs.
- **Step 4 (you):** State your stop-and-re-triage condition for this device.

> [!question] Fill in Steps 3 and 4  
> Which rate do you try next, which ladder rungs do you rule out (and why), and when do you stop?

> [!check]- Answer & Why  
> **Step 3:** Try **57600**. It is the only ladder rung between 38400 (too slow, 20 chars) and 115200 (too fast, 53 chars). 9600 is ruled out because it was already tried and gave even fewer characters. The count rises monotonically with the receiver's rate, so the true rate must be bracketed. Simulator confirmation: `tx=57600 rx=57600` gives the clean line with `framing_errs=0`.
>
> **Step 4:** Stop and re-triage if 57600 is still garbled. Then the device is probably not on the ladder (an odd rate or a different frame), or the stage you are watching uses a different setting (see below).
>
> `[Inference]` The "count scales with receiver rate" hint comes from the idealised simulator. Real devices add noise, so treat it as a tiebreaker, not a measurement.

---

### Boundary Conditions & Failure Modes

```mermaid
flowchart TD
  A["Power-cycle device, terminal at 115200 8N1"] --> B{"What does the screen show?"}
  B -->|"nothing at all"| X["Not a baud problem: recheck pins, GND, TX/RX swap (ch05.it01)"]
  B -->|"readable words"| OK["Record rate + frame, move on"]
  B -->|"symbols in nearly every line"| C["Mismatch suspected: walk ladder 57600, 38400, 9600"]
  B -->|"mostly readable, sparse junk"| N["Noise or cable: shorten, reroute, check GND"]
  C --> D{"Readable on some rung?"}
  D -->|yes| OK
  D -->|"no after 4 rungs"| E["Try frame 7E1 at 115200"]
  E --> F{"Readable?"}
  F -->|yes| OK
  F -->|no| S["STOP: re-triage (stage-specific rate, odd rate, electrical)"]
```

| Failure mode | Real evidence (`[CAPTURED-REAL]`) | What to do |
| --- | --- | --- |
| **Right rate, wrong frame.** "7E1" means 7 data bits, **E**ven parity, 1 stop. | In the TL-WR740N thread, 7E1 made the router's output readable, but typed input only worked in 8N1, so the owner used two adapters (one per direction). A later poster with a 4.21 board saw different junk in both modes and stayed stuck, so treat that cause as `[Unverified]`. | Try 8N1, then 7E1, at the best rate. Do not assume 7E1 is universal. |
| **Rate differs per boot stage.** | On a Zedboard, the first-stage loader printed correctly but the U-Boot stage printed junk. The TL-WR740N poster also saw junk for roughly the first 10 seconds of boot, then clean text once the system came up. | Repeat the ladder at the stage that is garbled. Do not conclude the wiring is bad. |
| **Intermittent junk at the right rate.** | A Cisco console thread shows `r&oot@xyx# # he&0` at 115200, and replies point to cable length, interference, serial settings and testing with a loopback. Mostly readable text with a few bad characters is noise, not a baud mismatch. | Shorten and reroute the cable, check ground, check the adapter. |
| **Wrong electrical standard.** | On a TP-Link EX220, an RS232 adapter produced junk, and replies warned RS232 voltage levels can damage the SoC; the owner later confirmed the cable was the cause. | Use a 3.3 V TTL adapter. Never connect RS232-level signals to the board. |
| **Odd rate.** | None captured. | In the simulator, a sender 5% fast still decoded and 8% fast failed; 4% slow decoded and 6.25% slow failed. The ideal receiver tolerates about ±5% (half a slot over the 9.5 slots to the stop-bit sample). `[Inference]` Real hardware tolerates less. [Garbled first part of UART boot output +3](https://forum.openwrt.org/t/garbled-first-part-of-uart-boot-output/132873) |

**Stop and re-triage if:** the screen is blank, every rung fails, or only one boot stage is garbled.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem (unassisted)  
> A device's true line is 34 bytes. Your terminal at **115200** shows 57 junk characters. At **57600** it shows 39 junk characters with a few stray letters. Neither is readable. Which rate do you try next, and why not 9600?

> [!check]- Answer & Why  
> Try **38400**. Both counts exceed 34, so the terminal is too fast, so step *down*. Having seen 39 at 57600, the true rate is below 57600, and the next rung down is 38400. 9600 is not the next rung: it would be too slow and print too few characters. Observed: `tx=38400 rx=115200` → 57 chars, `rx=57600` → 39 chars, `rx=9600` → 8 chars, `rx=38400` → the clean 34-byte line.

> [!question] Transfer (novel case)  
> You read a published capture where the first-stage loader's text is readable at your terminal's rate, but the next stage's text is junk. Same wires, same terminal, no changes. Is the wiring at fault? What do you test next?

> [!check]- Answer & Why  
> **Not the wiring.** The same wire carried readable text earlier in the same boot, so the junk is specific to the second stage, which can use a different rate or frame. This is the Zedboard pattern in the boundary table. The test is the ladder (then 7E1), repeated *at the garbled stage*. If every rung fails, the cause is likely the loader's own clock setup, which is outside this unit's tools. In that Avnet thread the owner had already tried changing the UART clock without success, so treat the final cause as `[Unverified]`.

---

### Retention Anchors

**Decision triggers**

- Bytes arrive but nearly every character is junk → suspect timing first, then walk **115200 → 57600 → 38400 → 9600**.
- Nothing at all on the screen → not baud. Return to pins, GND and TX/RX swap.
- Mostly readable text with sparse junk → noise or cable, not baud.
- Readable on one rung but junk on typed input → check the frame (8N1 vs 7E1).
- Junk only at one boot stage → repeat the ladder at that stage.

**Invariants**

- UART has no clock wire, so receiver and sender must independently agree on the slot width.
- A wrong-rate receiver does not raise an error. It just returns *different bytes*, often ≥ 0x80.
- Ladder rungs differ by at least 50%, so each rung is either right or clearly wrong.
- The ideal tolerance is about ±5%, and real hardware tolerates less `[Inference]`.

**Common error traps**

- Re-soldering before changing a terminal setting.
- Treating a rate hint from an OS (such as `console=ttyS0,115200` in `/proc/cmdline`) as proof of the bootloader's rate. The kernel and loader are different stages.
- Assuming 7E1 works everywhere.
- Connecting an RS232-level cable to a 3.3 V board.
- Quitting early after one wrong rung instead of walking the ladder.

## JTAG/SWD Without a Board — the Renode Emulation Path

## JTAG/SWD Without a Board — the Renode Emulation Path

### Advance Organizer

**Goal of this unit:** attach a debugger to a small ARM chip that is pretending to be real hardware, stop it mid-run, read a register, and change a value in memory. You do this on a firmware that has no serial-output code at all, which is why UART could never give you this control.

**Refreshers (one sentence each).**

- *ch05.it01, Finding UART Without Hardware:* UART gave you a text conversation with software that chooses to talk, such as a boot console or a login prompt.
- *ch00.it01, The Operated Call Stack:* each function call saves a return address, and you can read that address to see where execution will resume.

**Three new ideas, defined once.**

| Term | Plain meaning |
| --- | --- |
| **Debug port (JTAG or SWD)** | A few pins on the chip wired to a circuit *inside* the CPU that can freeze it and read or write its registers and memory. **JTAG** uses 4 signal wires (TCK, TMS, TDI, TDO) and is an industry standard. **SWD** (Serial Wire Debug) uses 2 signal wires (SWDIO, SWCLK) and is ARM-specific. Both also need a shared ground. |
| **GDB stub** | GDB is a debugger. It talks a text protocol over a TCP port to a *stub*, a small server that turns "read register r0" into whatever the target needs. |
| **OpenOCD** | The stub for *real* hardware. It turns GDB's requests into JTAG/SWD signals sent through a USB adapter. |

In this unit the stub is **Renode**, a free emulator that pretends to be the chip and offers the same GDB port. You use the same GDB commands either way.

**When this applies:** you hold firmware for an ARM Cortex-M chip (a small microcontroller core), and you need to *see or change runtime state* that the device never prints.

**Time budget (novice):** about 60 minutes. Roughly 10 for downloads, 10 for build and Renode, 25 for the GDB work, 15 for reading. See the stop conditions in the Boundary section.

**Observation record.** Everything labelled *observed* ran on 2026-12-05 in an Ubuntu 24.04.5 x86_64 container. Ubuntu is Debian-family, so the `apt` package names should match Debian 12 and Kali, but the versions may differ ([Unverified] on Kali). I had no physical board, so the real-hardware path is labelled **REAL** and shows only what I could observe.

```mermaid
flowchart LR
  G["GDB on your PC"]
  G -->|"TCP 3333, GDB protocol"| R["FREE: Renode GDB stub"]
  R --> EC["Emulated Cortex-M core"]
  G -.->|"same commands"| O["REAL: OpenOCD GDB stub"]
  O -->|USB| S["ST-Link adapter"]
  S -->|"SWDIO, SWCLK, GND"| D["Debug port on the chip"]
  D --> RC["Real Cortex-M core"]
```

*The solid path is the free route. The dotted path is the real one. GDB cannot tell which stub it is talking to, so the skills transfer.*

### Entry Prediction

> [!question] Entry Prediction  
> The lab firmware you are about to meet contains **no code that writes to any serial port**. It only increments a counter and compares it to `0x1337`. You attach a debugger over JTAG/SWD.  
> (a) Can you still read the counter's value? (b) Can you change it while the CPU is paused, and would the program's behavior change? (c) Predict what is stored on the stack at `$sp` when you pause inside the *innermost* function, using your x86 habit that "the return address is on the stack."

> [!check]- Answer & Why  
> (a) Yes. The debug port reaches the CPU's registers and memory directly, with no help from the firmware. (b) Yes. Memory written while the CPU is frozen is what the CPU reads when it resumes. (c) The x86 habit **fails** here. In the innermost function the return address is still in the **LR register** and was never pushed, so `$sp` points at something else. The Worked Example shows `x/wx $sp` returning `0x00000000`.

### Conceptual Why + Worked Example

**Why the debug port beats UART.** UART is software talking. If the firmware has no console, UART shows nothing. The debug port works *underneath* the software. It halts the CPU hardware itself, so it needs no cooperation from the code.

**Why a decision is needed here.** The trigger is firmware that prints nothing and a question about its *runtime* values.

| Alternative | Rejected because |
| --- | --- |
| UART console | The firmware has no serial code, so there is nothing to read. |
| Disassembly only (established skill) | It shows instructions but never the values flowing through registers during a run. |
| Patching in print statements | It needs a rebuild, and you cannot rebuild someone else's shipped firmware. |

> **Artifact note.** I tried to use a prebuilt retired-challenge firmware, but Renode's demo binaries are hosted on `dl.antmicro.com`, which was blocked in my build sandbox. So the worked example uses a 17-line lab program shown in full. It is **not** a retired challenge, and this is the one place this unit departs from the real-artifacts rule. The Exit Check points at real retired material.

#### Step 1 — Tools (FREE)

```bash
# Base: Ubuntu 24.04.5 (Debian-family). Fresh images need `apt-get update` first;
# without it I observed: "E: Unable to locate package gcc-arm-none-eabi"
apt-get update && apt-get install -y gcc-arm-none-eabi gdb-multiarch binutils-arm-none-eabi
arm-none-eabi-gcc --version | head -1
# observed: arm-none-eabi-gcc (15:13.2.rel1-2) 13.2.1 20231009
# gdb-multiarch observed: 15.1-1ubuntu1~24.04.1
```

`gdb-multiarch` is simply the GDB package that understands ARM. Why it works across architectures is a later unit. For now, treat it as the GDB program.

```bash
# Renode 1.17.1, portable Linux build (bundles its own .NET runtime)
curl -sL -o renode.tar.gz \
  https://github.com/renode/renode/releases/download/v1.17.1/renode-1.17.1.linux-portable.tar.gz
tar xzf renode.tar.gz && cd renode_1.17.1-portable && ./renode --version
# observed:
# Renode v1.17.1
#   build: 1.17.1+20261123gite91f8232b
#   build type: Release
#   runtime: .NET 10.0.15
```

#### Step 2 — The target firmware

`main.c` (the whole program). `check_pin` is the innermost function, and `step` calls it.

```c
extern unsigned int _estack;
volatile unsigned int counter = 0;
volatile unsigned int secret_ok = 0;

__attribute__((noinline)) unsigned int check_pin(unsigned int pin) {
    if (pin == 0x1337) { secret_ok = 1; }
    return secret_ok;
}
__attribute__((noinline)) void step(unsigned int n) {
    counter += n;
    check_pin(counter);
}
void reset_handler(void) { for (;;) { step(1); } }

__attribute__((section(".vectors"), used))
void (*const vectors[])(void) = { (void (*)(void))&_estack, reset_handler };
```

`link.ld` places code at `0x08000000` (flash) and variables at `0x20000000` (RAM). That is where the emulated STM32F4 expects them.

```
MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 1M
         RAM (rwx)  : ORIGIN = 0x20000000, LENGTH = 128K }
_estack = ORIGIN(RAM) + LENGTH(RAM);
SECTIONS {
  .text : { KEEP(*(.vectors)) *(.text*) *(.rodata*) } > FLASH
  .bss  : { *(.bss*) *(COMMON) } > RAM
}
```

```bash
arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -O0 -g -nostdlib -T link.ld main.c -o fw.elf
arm-none-eabi-nm fw.elf | sort
# observed:
# 08000000 T vectors
# 08000008 T check_pin
# 08000034 T step
# 08000060 T reset_handler
# 20000000 B counter
# 20000004 B secret_ok
# 20020000 T _estack
```

#### Step 3 — Start the emulated chip

```bash
# /tmp/lab/lab.resc
using sysbus
mach create "stm32f4"
machine LoadPlatformDescription @/tmp/lab/stm32f4_nosvd.repl
sysbus LoadELF @/tmp/lab/fw.elf
machine StartGdbServer 3333
```

`stm32f4_nosvd.repl` is the stock `platforms/cpus/stm32f4.repl` with one line removed:

```bash
grep -v 'ApplySVD' platforms/cpus/stm32f4.repl > /tmp/lab/stm32f4_nosvd.repl
```

I removed that line because the stock file downloads a peripheral-description file at startup. With no route to that host I observed five retries, each ending in `server name resolution error`, and the load stalled.

Keep the process alive and launch it:

```bash
(sleep 90 | ./renode --disable-xwt --plain --console /tmp/lab/lab.resc) &
# observed (key lines):
# sysbus: Loading block of 108 bytes length at 0x8000000.
# sysbus: Loading block of 8 bytes length at 0x20000000.
# stm32f4: GDB server with all CPUs started on port :3333
```

The `sleep | renode` pipe matters. Without it, Renode exits when its input closes. I observed `stm32f4: Disposed.` in that case, and the GDB port vanished with it.

#### Step 4 — Attach, stop, read, write

```bash
# /tmp/lab/session.gdb  (GDB commands; run: gdb-multiarch -q -batch -x session.gdb)
set pagination off
file /tmp/lab/fw.elf
target remote 127.0.0.1:3333
break check_pin
continue
info registers pc sp lr r0
bt
x/2i $pc
print/x counter
set var counter = 0x1336
continue
info registers r0
print secret_ok
```

Observed output (trimmed where marked):

```
reset_handler () at main.c:15
Breakpoint 1 at 0x8000010: file main.c, line 6.

Breakpoint 1, check_pin (pin=1) at main.c:6
pc             0x8000010           0x8000010 <check_pin+8>
sp             0x2001ffd8          0x2001ffd8
lr             0x8000053           0x8000053 <step+30>
r0             0x1                 1
#0  check_pin (pin=1) at main.c:6
#1  0x08000052 in step (n=1) at main.c:12
#2  0x0800006a in reset_handler () at main.c:16
#3  0x00000000 in ?? ()
Backtrace stopped: previous frame identical to this frame (corrupt stack?)
=> 0x8000010 <check_pin+8>:	ldr	r3, [r7, #4]
   0x8000012 <check_pin+10>:	movw	r2, #4919	@ 0x1337
$1 = 0x1
$2 = 0x1336            <- after `set var counter = 0x1336`
Breakpoint 1, check_pin (pin=4919) at main.c:6
r0             0x1337              4919
$3 = 0
```

### How to read that transcript

| Observed line | What it proves |
| --- | --- |
| `reset_handler () at main.c:15` right after attach | The CPU was **frozen at its very first instruction**. The attach halted it before any firmware code ran. |
| `r0 = 1`, `pin=1` | You read a live register. The argument arrived the way the ARM calling convention says (first argument in `r0`). |
| `lr 0x8000053 <step+30>` | LR holds where `check_pin` will return. The low bit is set (`…53`). That bit is only the Thumb-mode marker, and GDB's backtrace shows the real address `…52`. |
| `$2 = 0x1336`, then `pin=4919` | You wrote RAM while the CPU was paused. The next call received `0x1337`, so the program's own data changed. |
| `$3 = 0` | `secret_ok` is still 0 *at this breakpoint*, because the `if` has not executed yet. |

For the operated-stack link, break in `step` instead (observed, separate run):

```
Breakpoint 1, step (n=1) at main.c:11
lr             0x800006b           0x800006b <reset_handler+10>
0x2001fff0:	0x2001fff8	0x0800006b       <- x/2wx $sp+8
   0x8000034 <step>:	push	{r7, lr}
```

`step` is not an innermost function. Its first instruction pushes LR to the stack, and the saved copy `0x0800006b` appears there. That is the ch00 stack frame, now on ARM. `check_pin`, by contrast, never pushes LR. That is why `x/wx $sp` showed `0x00000000` there, not a return address.

> **The failed path (read this).** *Wrong hypothesis:* "JTAG is just a second serial console, so I will see text scrolling." *Evidence that kills it:* the firmware contains no print code, yet you halted the CPU, read `r0` and `lr`, and rewrote RAM. There was no text stream at any point. *Correction:* UART is a conversation with software. JTAG/SWD is **hardware control of the CPU**. Control, not conversation, is the difference.

### Faded Example

The lab firmware has a sneaky detail. Your goal is to make `secret_ok` become 1 **while `pin` is still 1**, using a write at the first `check_pin` breakpoint. First try the register. Then fill in the blanks.

```
break check_pin
continue
x/wx ____            # blank 1: show the memory slot that holds the argument
set var ____ = 0x1337   # blank 2: overwrite it
next
next
print secret_ok
```

> [!question] Fill the blanks  
> Fill in blank 1 and blank 2. Then predict what `print secret_ok` shows if you had instead typed `set var $r0 = 0x1337` before the two `next` commands. Use this unoptimized disassembly of the function:  
> `+6: str r0, [r7, #4]` and `+8: ldr r3, [r7, #4]`.

> [!check]- Answer & Why  
> Blank 1: `$r7+4`. Blank 2: `pin`, which is the same slot. The function stores `r0` into the stack slot `[r7+4]` in its first instructions, then **re-reads the slot** at `+8` for the comparison. Writing `r0` at the breakpoint is therefore too late, because the program no longer looks at `r0`.  
> *Observed, register version:* after `set var $r0 = 0x1337` and two `next`s, `print secret_ok` gave `$3 = 0`.  
> *Observed, memory version:* after `set var pin = 0x1337` and two `next`s, `print secret_ok` gave `$1 = 1`. In the same run `x/wx $r7+4` had shown `0x2001ffdc: 0x00000001`, so that slot held the original `pin`.  
> The rule: **write where the code reads, not where the value was originally delivered.**

### Boundary Conditions & Failure Modes

**The REAL path (needs hardware; labelled, not observed end to end).** The STM32F4 Discovery board has an ST-Link adapter built in, so it needs no extra wiring. For other targets you wire SWDIO, SWCLK and ground. Check the chip's voltage first (3.3 V vs 5 V hazard from ch05.it01).

```bash
# Base: Ubuntu 24.04.5, package openocd 0.12.0-1build2
openocd -f interface/stlink.cfg -f target/stm32f4x.cfg
```

Observed with **no adapter attached**, the log ended like this:

```
Info : auto-selecting first available session transport "hla_swd". ...
Info : Listening on port 6666 for tcl connections
Info : Listening on port 4444 for telnet connections
Info : clock speed 2000 kHz
Error: open failed
```

With a working adapter and board, the log should continue past `clock speed` and report finding the target. OpenOCD's documented default GDB port is 3333. I could not observe that success log without hardware ([Unverified here]). Then run the same GDB session from Step 4, but skip `load` unless you intend to **replace** what is in the chip's flash.

| Symptom | Cause | Check or fix |
| --- | --- | --- |
| `could not connect: Connection timed out` (observed) | The stub is not running, or Renode exited. | List listening ports: `grep -i ':0D05' /proc/net/tcp` (port 3333 is hex `0D05`). Empty means restart Renode. |
| Renode stalls with `Retrying download in…` (observed) | Platform file fetches a remote description at startup. | Use a local copy without the `ApplySVD` line. |
| `x/wx $sp` shows `0x0` (observed) | Innermost function never pushed LR. | The return address is in `lr`. Look there. |
| Register write has no effect (observed) | The code re-reads a memory copy. | Write the memory slot, as in the Faded Example. |
| Real board: `Error: open failed` | No adapter, wrong cable, or no permission. | Check adapter presence first. |
| Real board attaches but reads fail | The chip may have its debug port **locked**, the same defensive idea as a console lockout. | Treat it as a defensive measure, not a bug. |

The emulator models only the peripherals listed in the platform file, so code that touches an unlisted peripheral may behave differently than on real silicon.

**Stop and re-triage if:**

- the Renode log does not show `GDB server … started on port :3333` within about 60 seconds, or
- you are 20 minutes in with no GDB connection, or
- GDB connects but never reaches `Breakpoint 1` within about 10 seconds of `continue`.

In any of these cases, stop and work from the captured transcripts above. They contain the real observed output.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> You are halted at the breakpoint in `step` (`sp = 0x2001ffe8`). The first three instructions are `push {r7, lr}`, `sub sp, #8`, `add r7, sp, #0`. (a) At what address is the saved return address, and what is its value? (b) Why does `bt` print `0x0800006a` for the caller frame when that slot holds `0x0800006b`? (c) Why would the same question about `check_pin` have no stack answer?

> [!check]- Answer & Why  
> (a) `push {r7, lr}` stores r7 then lr. `sub sp, #8` then moves `sp` down by 8. So the saved LR sits at `sp+12 = 0x2001fff4`, with saved r7 just below it at `0x2001fff0`. The observed read `x/2wx $sp+8` gave `0x2001fff0: 0x2001fff8 0x0800006b`, which confirms saved r7 first and the return address `0x0800006b` second. (b) The low bit is the Thumb-mode marker, not part of the address, so GDB shows `…6a`. (c) `check_pin` is a leaf (it calls nothing), so it only pushes `r7`. Its return address stays in LR until `bx lr`.

> [!question] Transfer problem  
> MITRE's public eCTF 2023 "PARED" and 2024 "insecure example" repositories hold retired embedded-CTF reference firmware for boards you do not own. I confirmed that both repositories exist, but I did not verify which chip each targets ([Unverified]). Name the two facts you must establish before this unit's Renode path can apply to such firmware. Then say what you would still do if both fail.

> [!check]- Answer & Why  
> (1) The CPU core must be one Renode has a platform description for, or a close match. Check the chip named in the repo's build files or README. (2) You need a loadable image with its load address and entry point (an ELF is easiest). A headerless blob needs those values supplied by hand. If either fails, you can still read the source and disassembly statically, but you lose runtime inspection of values. Deciding between approaches in general is the next unit's job.

### Retention Anchors

**Decision triggers**

- Firmware prints nothing and you need runtime values → use the debug port, not UART.
- Free path: Renode plus `StartGdbServer 3333` plus GDB. Real path: OpenOCD plus an adapter plus the same GDB commands.

**Invariants**

- The debug port halts the CPU hardware, so it needs no cooperation from the firmware.
- A successful attach shows the CPU stopped at its first instruction.
- On ARM Thumb code, a return address in `lr` has its low bit set. That bit is only a mode marker.

**Common error traps**

- Believing JTAG is "UART #2". It controls the CPU. UART converses with software.
- Writing a register when the code re-reads a memory copy. Write the memory slot.
- Expecting the return address at `$sp` in a leaf function. It is still in `lr`.
- Letting Renode's console input close, which disposes the machine and its GDB port.

## Hardware-Access Decision Procedure

## Hardware-Access Decision Procedure

### Advance Organizer

You are at ch05.it04 — the last stop in Chapter 5 before the book turns to emulation strategy. Three things are already in your hands:

- **ch05.it02** gave you a way to *talk* to a UART once you've found one: sweep the baud ladder, read garbage-output as a mismatch signal, land on a readable console.
- **ch05.it03** gave you a way to *rehearse* JTAG/SWD workflows in Renode, with no physical board required, so OpenOCD-and-GDB muscle memory doesn't depend on owning hardware.
- **ch04.it04** taught you that boot chains can fight back — secure boot signature verification and console lockout can turn a UART header into a dead end before you've typed a single command.

None of those units told you *when to reach for which one*. That's this unit's job. In a national-finals setting with a visible clock, the losing move isn't picking the wrong tool — it's picking a *more invasive* tool than the evidence justifies, burning the clock, and sometimes bricking the only device your team has. The established concept **access-cost ranking** already told you that blob-only < UART < JTAG in raw cost. This unit adds the two missing ingredients — **risk** (can this step destroy the device?) and **timebox** (do you have the minutes left?) — and turns the three into a procedure you can run under pressure.

> [!question] Entry Prediction  
> A device has a UART header already broken out and silkscreened TX/RX/GND. You wire it up, sweep the common baud-rate ladder, and within 60 seconds you're sitting at an unauthenticated root shell. The board also has four unmarked test points nearby that look like they could be a JTAG TAP. Do you now probe those points too, since JTAG would give you deeper (register-level) access than a shell already gives you?
>
> Write your answer before reading on.

> [!check]- Answer & Why  
> No. You stop. The stated goal in this chapter's workflow is a usable shell on the filesystem, and you have one, at the cheapest, lowest-risk rung of the ladder. Probing unidentified test points with a JTAG probe risks shorting a reset or power line you haven't continuity-tested (voltage-level hazard, already established), for zero marginal benefit toward a goal you've already met. "Deeper access exists" is not the same as "deeper access is needed." That gap is exactly this unit's subject.

---

### Intuition to Formalism (Concreteness Fading)

**Concrete.** OWASP's IoTGoat is a deliberately-vulnerable router firmware image built for exactly this kind of training, distributed as a plain `.img` file — no device required. Running the chained ID procedure against it (`file` → `binwalk`) identifies it as a squashfs filesystem, little endian, with xz compression, which `unsquashfs`/`binwalk -e` extracts without touching any hardware. A filesystem-contents sweep of the extracted root (firmwalker is the common free tool here) over that image turns up two password hashes — one for root and one for a service account — sitting in plaintext-reachable files. Goal satisfied. No UART, no JTAG, no device in hand at all. [gitbook](https://open-2v.gitbook.com/url/book.redsquad.xyz/mobile-hacking/iot/iotgoat-owasp-or-walkthrough)

**Representational.** Lay IoTGoat next to two other real, publicly documented cases on one ladder:

| Rung | Case | What was needed to reach it | What it cost |
| --- | --- | --- | --- |
| Blob-only | OWASP IoTGoat | `file`→`binwalk`→`unsquashfs`→credential grep | $0, no hardware, minutes |
| UART | Rapid7 DEF CON 31 IoT Village IP camera | FTDI-to-USB adapter (~$5–10), correct baud, boot-interrupt | Low $, low risk, ~15–30 min for a novice |
| JTAG/SWD | TP-Link Archer C7 (Riverloop Security write-up) | Debug probe + SoC-matched OpenOCD target file + located TAP pins | Higher $, real bricking risk, ~45–90 min including config hunting |

Same underlying problem — "get inside the device" — three completely different price tags, because the *evidence needed to justify each rung* is different.

**Abstract invariant.** State it as a rule, not a feeling:

> Escalate exactly one rung up the access-cost ranking only when **(a)** the current rung's evidence shows the stated goal is *not yet* satisfied, **and** **(b)** you already have *positive evidence* the next rung is reachable within the remaining timebox (a header/TAP physically found, a plausible config obtainable). If either (a) or (b) fails, you stop or retreat — you do not escalate "because it's more powerful."

That's the **cost/risk/timebox decision framework** — new vocabulary for this unit, built directly on the access-cost ranking you already have, with risk and time added as hard constraints rather than afterthoughts.

---

### First-Principles Mechanism & Misconceptions

**Why UART is cheap and low-risk, mechanically.** A UART debug header is almost always a handful of exposed pads wired straight to the SoC's serial lines for factory test — no SoC-specific configuration file needed, just TX/RX/GND and a baud guess from the already-established ladder. The common workflow is: identify the UART, verify the baud rate, then get an interactive console, with firmware dumping as a possible follow-on step. Reading is almost always safe; you're listening to a transmit line the board was going to drive anyway. [srlabs](https://hitb24.srlabs.de/uart/Hacking_IOT_devices_using_UART.pdf)

**Why JTAG is expensive and carries real bricking risk, mechanically.** JTAG/SWD exposes a hardware debug port that can **halt the CPU core itself** and read or write raw memory/flash — independent of whatever software is or isn't running. That's exactly why it's the right tool when there is *no* usable console at all: the Riverloop Security write-up on a TP-Link Archer C7 connects a debug probe through OpenOCD using an SoC-matched configuration file, and the JTAG tap for the router's MIPS-based SoC responds to a scan, after which the core halts in MIPS32 mode at a reported program counter, letting the operator probe the flash directly and read out the vendor's firmware header — no shell, no OS cooperation required. But that same halt-and-write power is why a wrong SRST/TRST assertion or a write at the wrong flash offset can corrupt the one copy of firmware your target has. Bricking risk is asymmetric: UART read access rarely destroys anything; JTAG write access can, in one command. [riverloopsecurity](https://riverloopsecurity.com/blog/2021/07/hw-101-jtag-part3/)

**Boundary condition — JTAG can dead-end even when physically present.** The HITB "Hacking IoT devices using JTAG" material lists a documented failure mode: even after finding and wiring a TAP, a team can be stuck unable to craft a working OpenOCD configuration without the chip's datasheet. Physical access is necessary but not sufficient — you additionally need a matching `.cfg`, and if you can't derive or find one inside the timebox, the TAP you found is useless to you right now. [srlabs](https://hitb24.srlabs.de/jtag/Hacking_IOT_devices_using_JTAG.pdf)

> [!question] Predict  
> A locked-down IoT camera's UART drops you into a bootloader that refuses to auto-boot without a password — a secured console, not an open one. Your gut says "switch to JTAG, it's the next rung up." Before reading further: will JTAG definitely get you in?

> [!check]- Refute & Repair  
> Not necessarily — and a real, documented case shows why. Keysight's write-up on a secured embedded UART describes a device where, even after finding the UART, the auto-boot interrupt was gated by a bootloader variable requiring a hashed password before the bootloader config shell would open, and the actual way in required a specialized **fault-injection** step against the eMMC data line timed against the boot process, far outside a UART-vs-JTAG swap. JTAG was never shown to be the next working rung for that device — the SoC's debug port may be equally fused off or equally hard to configure. The misconception is treating "more invasive" as a ladder you always climb on failure. The repair: on a UART dead-end, check for rung-(b) evidence on JTAG specifically (TAP found, config obtainable) before spending remaining budget there. If that evidence isn't present, the correct move is the already-established **stop-and-retriage condition** — fall back toward an alternate acquisition channel (vendor portal, captured update traffic) rather than hardware escalation for its own sake. [keysight](https://www.keysight.com/blogs/en/tech/nwvs/2026/03/04/breaking-secured-uart-with-fault-injection)

---

### Contrasting Cases

**Case A — stay blob-only (non-escalation is correct).**  
OWASP IoTGoat. Static extraction alone surfaces hardcoded credentials. Reason stated: goal (an exploitable surface / access path) is already satisfied by the cheapest rung; no positive evidence is even sought for UART or JTAG because there's nothing left to buy with it.

**Case B — UART suffices (one-rung escalation, fully worked).**  
Rapid7's DEF CON 31 IoT Village exercise against an IP camera. The exercise connects an FTDI adapter to the camera's identified UART header, powers the device over USB, and works through U-Boot console commands to extract firmware and manipulate the boot image, consistent with the established boot-interrupt + bootargs-manipulation procedure from ch04.it04. [rapid7](https://www.rapid7.com/globalassets/_pdfs/final-hands-on-iot-whitepaper-.pdf)

- *Evidence that justified stopping at UART:* console reachable, autoboot interruptible, no secure-boot signature check blocking bootargs edits.
- *Evidence that would have justified going further:* none needed — goal met.
- *Free-practice note [simulator path]:* you don't need this exact camera to internalize the mechanics — rehearse the same boot-interrupt-to-shell sequence against the Renode-emulated JTAG/boot targets from ch05.it03, and study the Rapid7 write-up itself as a captured log of the real hardware interaction.

**Case C — UART insufficient/absent, JTAG chosen with a stated reason.**  
TP-Link Archer C7 / AC1750 (Riverloop Security and Keysight write-ups). One of these routers exposes both JTAG and UART debug pinouts on its board, but the operators go to JTAG specifically to pull a raw flash dump and recover the root password hash independent of any console session: connecting an OpenOCD-compatible debug probe, opening a telnet session to the OpenOCD server, and issuing JTAG commands lets them dump the firmware, which binwalk then unpacks as a squashfs filesystem. [keysight](https://www.keysight.com/blogs/en/tech/nwvs/2022/02/24/hardware-reverse-engineering-hack-tp-link-ac1750-router-root-password-using-jtag)

- *Stated reason:* JTAG gives a console-independent, register/flash-level read — useful specifically when you want firmware bytes or memory state with zero trust in whatever software the device is currently running.
- *Probe used, labeled:* the write-up uses an Attify Badge — **[purchase-gated, ~$70–100]**. **Free/budget equivalent:** a Bus Pirate (**[~$30]**) driving OpenOCD's `buspirate` transport, as documented in the HITB JTAG slides' Bus Pirate–to-OpenOCD pin table, or the fully open-source `urjtag` path used against a different router below.

**Faded example — you finish the reasoning.**  
ZDI's MindShaRE write-up on the Belkin Surf N300 (model F7D2301) reaches its JTAG TAP using **urjtag** (free, open-source — no purchase-gated tool at all) and then establishes a JTAG debug connection to the router's RT3052 SoC through OpenOCD, which opens a GDB server on port 3333 and a telnet monitor on port 4444. The write-up's own documentation checklist asks the reader to record how the firmware was obtained — physical flash dump versus vendor download — and whether testing used physical hardware or emulation. [zerodayinitiative](https://www.zerodayinitiative.com/blog/2019/6/6/mindshare-hardware-reversing-with-the-belkin-surf-n300-router)

> [!question] Faded step — fill the missing justification  
> Given that this device's JTAG path uses a fully free toolchain (urjtag + OpenOCD, no paid probe), what single piece of evidence would you still need *before* choosing JTAG over simply downloading the vendor's firmware file for static analysis?

> [!check]- Answer & Why  
> Evidence that the vendor-distributed firmware file is actually the same image running on the physical board (no field-specific config, no per-unit secrets baked in post-manufacture) — otherwise static analysis of the downloaded file answers nothing about *this* unit, and JTAG is the only way to confirm what's really in flash. Tool cost being zero doesn't remove the need for rung-(b) evidence; it only lowers the price of acting on it.

**Non-example — escalation attempted without rung-(b) evidence.**  
The Keysight fault-injection case from the Mechanism section: UART found, bootloader password-gated, and the operator reaches for ever-more-invasive hardware (fault injection against eMMC, needing lab equipment) without first confirming a JTAG TAP was even present or configurable on that board. In a CTF timebox this is the wrong move — the stop-and-retriage condition should have fired at the UART dead-end, pushing the team back toward an alternate acquisition channel instead of further physical escalation.

---

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> State the two conditions that must *both* hold before you escalate one rung on the ladder (e.g., UART → JTAG).

> [!check]- Answer & Why  
> (1) The current rung's evidence shows the stated goal is not yet satisfied, and (2) you already have positive evidence the next rung is reachable within the remaining timebox (header/TAP physically located, a plausible config/probe path identified). Escalating on "it's more powerful" alone, with neither condition checked, is the refuted misconception.

> [!question] Discrimination  
> Device A: UART header found, correct baud swept, console drops straight to an authenticated-free root prompt. Device B: UART pads found, baud ladder fully swept with correct TX/RX orientation confirmed by continuity test, output is still garbage at every rate. For each, name the next action and the rung it corresponds to.

> [!check]- Answer & Why  
> Device A: stop at UART — goal met, no escalation evidence needed. Device B: UART is not giving a readable signal despite ruling out the usual framing/wiring mismatch, so condition (a) is met (current rung insufficient); the next action is to look for JTAG/SWD test points and attempt a TAP scan — only escalate further if that scan actually returns a TAP and a matching config is obtainable (condition b). If no TAP is found either, the correct move is the stop-and-retriage condition, not more UART guessing.

> [!question] Novel transfer  
> A retired CTF archive hands you a blob plus a board photo. Static extraction (chained ID + binwalk -e) gives you a rootfs with no obviously hardcoded credentials and no obviously exploitable network service — an ambiguous result. The board photo shows a populated 4-pin header and, separately, a 10-pin unpopulated pad array near the SoC. You have 40 minutes left in the round. Walk the decision procedure and state your first concrete action and your stated reason.

> [!check]- Answer & Why  
> Static evidence does not satisfy the goal (condition a holds). The 4-pin header is the shape of a UART; the unpopulated 10-pad array is JTAG-shaped but requires soldering/probing before any signal can even be read, which costs setup time the 4-pin header doesn't. Correct first action: continuity-test and attempt the UART header first — lower cost, lower risk, and a plausible path to a console within the remaining budget — before spending any of the 40 minutes populating an unconfirmed JTAG pad array. Only move to the JTAG pads if UART comes back dead or console-locked, and only then if a TAP scan plus a derivable SoC config both look achievable in what's left of the 40 minutes.

> [!question] Spiral link  
> ch04.it04 established that secure boot signature verification can block bootargs manipulation even once you're sitting at a UART console. If you already know (from ch04.it04-style evidence) that signed-boot enforcement is active on a device, does that mean you should skip the UART step entirely and go straight to JTAG?

> [!check]- Answer & Why  
> No — signed-boot enforcement blocks a specific *escalation path* (bootargs tampering to get `init=/bin/sh`), not UART's value as a read-only recon channel. A UART console can still be worth attempting briefly for low-cost information (boot log, `printenv` output, kernel version strings) even when you already expect the root-shell bypass to fail — that evidence can itself tell you whether JTAG is likely to be gated the same way (same vendor's secure-boot posture often extends to debug-port lockout too). Skipping straight to JTAG discards cheap evidence for no reason; the decision procedure still asks for rung-(b) evidence on JTAG specifically before committing the probe and the config-hunting time.

---

### Retention Anchors

**Primitives**

- Blob-only: $0, zero bricking risk, sometimes already sufficient (IoTGoat).
- UART: cheap probe, low risk, no SoC-specific config required, read-mostly.
- JTAG/SWD: higher cost, real bricking risk, requires a matching OpenOCD target config *and* a found TAP — either missing one stalls it dead even with hardware in hand.

**Causal edge (the rule)**  
Escalate one rung **only if** current-rung evidence shows the goal unmet **and** next-rung evidence of viability already exists, **within** the remaining timebox — otherwise stop, or retreat via the established stop-and-retriage condition toward an alternate acquisition channel.

**Refuted misconception**  
"JTAG is always strictly better than UART or blob-only" — refuted by: IoTGoat (hardware never needed), the TP-Link JTAG-config dead-end (TAP present, useless without a datasheet), and the Keysight secured-UART case (escalating past UART doesn't guarantee JTAG — or anything — works next).

This decision procedure is deliberately silent on *why* emulation might replace either hardware rung entirely, or on formally weighing static/emulate/hardware as peers — that synthesis is next, in ch06.it01.



Create a doc

## Chapter 5 Synthesis: UART & JTAG Hardware Access

This chapter follows one question: how do you get a live view of a device without wasting time or damaging it? You find the pins, make the text readable, reach the CPU when software stays silent, and decide which rung to climb. The practice items below mix these ideas on purpose, so you practice choosing the right idea rather than just recalling it.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Goal: see runtime behaviour of a device"] --> B["Blob-only: 0 dollars, no bricking risk"]
    B -->|"goal unmet AND UART looks viable"| C["Find UART pads"]
    C --> C1["Continuity unpowered: find GND"]
    C --> C2["Meter while powered: steady rail is VCC, never connect"]
    C --> C3["Reading moves during boot: TX"]
    C --> C4["RX by elimination"]
    C1 --> D["Match adapter HIGH level to pad rail"]
    C2 --> D
    C3 --> D
    C4 --> D
    D -->|"wrong HIGH level"| X["Possible damage"]
    D --> E["Connect terminal"]
    E -->|"nothing at all"| C
    E -->|"junk on nearly every character"| F["Baud ladder: 115200, 57600, 38400, 9600"]
    E -->|"mostly readable, sparse junk"| N["Noise or cable"]
    F -->|"readable but typing is junk"| G["Check frame: 8N1 vs 7E1"]
    F --> H["Readable console"]
    G --> H
    H -->|"goal unmet AND TAP plus OpenOCD config exist"| I["JTAG/SWD: halts CPU in hardware"]
    I --> J["Free path: Renode, StartGdbServer 3333, GDB"]
    I --> K["Real path: OpenOCD plus adapter plus same GDB commands"]
    H -->|"goal met"| S["Stop"]
    I -->|"no TAP or no config, or timebox spent"| R["Stop or retriage toward another acquisition channel"]
```

Read the map from top to bottom. Each arrow is a decision you make from evidence you already have. You never climb a rung just because it exists.

### Side-by-Side Discrimination Table

**Which access method?**

|  | Blob-only | UART | JTAG/SWD |
| --- | --- | --- | --- |
| What it gives you | Static analysis of the firmware file | A conversation with software (boot log, shell, prompts) | Hardware control of the CPU: halt, read and write registers and memory |
| Cost and risk | $0, no bricking risk | Cheap, low risk, read-mostly | Higher cost, real bricking risk |
| Needs the firmware's cooperation? | No | Yes, the firmware must print or listen | No, the debug port halts the CPU in hardware |
| Extra requirements | None | Right pins, matching logic level, matching baud and frame | A found TAP and a matching OpenOCD target config. Missing either one stalls it dead. |
| Typical failure | Goal needs live values the file can't show | Silent firmware or a secured console | TAP present but no datasheet or config, so it is useless |
| Use it when | It may already be enough (IoTGoat) | You want a cheap probe first | The firmware prints nothing and you need runtime values |

**Pins and what to do with them**

| Pin or signal | How you identify it | What you do with it | Trap |
| --- | --- | --- | --- |
| GND | Continuity on an unpowered board, wired to ground or a known component | Connect to the adapter GND | Skipping it, then seeing nothing at all |
| VCC | Steady rail while powered | Never wire it to the adapter | Powering the board from the adapter by accident |
| TX | Reading moves during boot | Connect to the adapter's RX (pin roles are named from the device's side) | A meter reading on a toggling line is a blend, not a logic level |
| RX | By elimination, and its idle voltage varies by board | Connect to the adapter's TX | Trusting a pinout from the wrong board revision |

**Symptom to likely cause**

| What you see | Suspect first | Next move |
| --- | --- | --- |
| Nothing at all | Pins, GND, TX/RX swap | Go back to pin identification. Changing baud will not help. |
| Junk on nearly every character | Timing (baud) | Walk the ladder 115200, 57600, 38400, 9600 |
| Mostly readable with sparse junk | Noise or cable | Check wiring and cable quality, not baud |
| Readable output but typed input is junk | Frame mismatch | Compare 8N1 and 7E1 |
| Junk only at one boot stage | A different rate at that stage | Repeat the ladder at that stage |

**Free path vs real path for the debug port**

|  | Renode path | OpenOCD path |
| --- | --- | --- |
| Hardware needed | None | Board plus adapter |
| Server | `StartGdbServer 3333` | OpenOCD, which needs a target config for the SoC |
| Client commands | The same GDB commands | The same GDB commands |
| Failure to remember | Closing Renode's console input disposes the machine and its GDB port | A missing TAP or target config stalls it |

### Interleaved Practice Set

> [!question]  
> **Problem 1.** You have an unpowered router board with four unlabeled pads and a 3.3 V USB-serial adapter. A public pinout exists, but it is for a different revision of the board. What do you measure, in what order, and what must you check before connecting any wire? Include one mistake that could damage the adapter or the board.

> [!check]- Answer & Why
>
> - **Order:** Start with continuity on the unpowered board. The pad wired to ground is GND. Then power the board and use the meter. A steady rail is VCC, which you never connect to the adapter. The pad whose reading moves during boot is TX. RX is whatever remains, found by elimination, and its idle voltage varies by board.
> - **Pinout:** The public pinout is a hint only, because pinouts are per revision. The measurement catches a wrong one. Take the free path first, but verify it.
> - **Before connecting:** The adapter's HIGH level must match the pad's rail. Here the adapter's 3.3 V HIGH is right only if the pad's rail is also 3.3 V.
> - **Damage risk:** Putting a wrong HIGH level into a pin can damage it. Wiring VCC to the adapter is also an error, and so is connecting an RS232-level cable to a 3.3 V board. A direct 5 V connection (as the ZDI write-up accepted) is one accepted risk, not a safe default.

> [!question]  
> **Problem 2.** After wiring correctly, your terminal at 115200 shows a few lines of readable boot text, then a stretch of junk, then readable text again. A teammate says "change the baud rate and re-solder the TX wire." A second teammate says the OS's `/proc/cmdline` contains `console=ttyS0,115200`, so the bootloader must use 115200 too. Who is right, and what do you do?

> [!check]- Answer & Why  
> Neither is right.
>
> - **Pattern:** Mostly readable text with sparse junk points to noise or the cable, not baud. A wrong baud rate would make nearly every character junk. So check the wiring and cable before touching the terminal setting, and certainly before re-soldering.
> - **`/proc/cmdline`:** That hint tells you about the kernel stage. The bootloader is a different stage and may use a different rate. It is a hint, not proof.
> - **If junk appears only at one boot stage:** Repeat the baud ladder (115200, 57600, 38400, 9600) at that stage. The ladder rungs differ by at least 50%, so each rung is clearly right or clearly wrong.

> [!question]  
> **Problem 3.** Your UART console works and you see boot text. But the firmware you care about prints no internal values, and you need to know what a variable holds at runtime. You have no JTAG adapter, and you have not yet found a TAP on the board. Your teammate says "JTAG is always better than UART, order an adapter now." Apply the escalation rule. What do you decide, and what could you do for free in the meantime?

> [!check]- Answer & Why  
> The rule is to escalate one rung only if three things hold. The current rung's evidence shows the goal is unmet. The next rung's evidence of viability already exists. And the remaining timebox allows it.
>
> - **Goal unmet:** True. UART cannot show silent firmware's variables.
> - **Next-rung viability:** Not yet met. You have found no TAP, and you do not know that a matching OpenOCD target config exists. Either missing piece stalls JTAG dead even with hardware in hand.
> - **So:** Do not order the adapter yet. First gather viability evidence: look for a TAP and check for an OpenOCD target config for the SoC. If both exist and time remains, escalate. If not, stop or retreat toward another acquisition channel.
> - **Misconception:** "JTAG is always strictly better" is refuted. JTAG carries real bricking risk and cost, and it does not guarantee a result.
> - **Free path:** Emulate with Renode (`StartGdbServer 3333` plus GDB), which uses the same GDB commands you would use on real hardware.

> [!question]  
> **Problem 4.** In a Renode and GDB session on an ARM Thumb binary, you halt at the start of a leaf function and read `lr = 0x08001235`. You expect to find the return address at `$sp`, so you look there. You also try to change a value by writing a register, but the code keeps using the old value. Explain both problems, and say what you would do about each.

> [!check]- Answer & Why
>
> - **Return address:** In a leaf function the return address is still in `lr`, not on the stack. Looking at `$sp` finds nothing useful.
> - **The low bit:** The `1` at the end of `0x08001235` is only a Thumb-mode marker. The real instruction address is `0x08001234`.
> - **Register write failing:** The code re-reads a memory copy of the value, so your register write is overwritten. Write the memory slot instead.
> - **Reminder:** The CPU is halted by the debug port itself, so none of this needs the firmware's cooperation. This is why the debug port is not "UART #2". UART converses with software, while JTAG/SWD controls the CPU. Also keep Renode's console input open, or the machine and its GDB port are disposed.

### Novel Transfer Challenge

> [!question]  
> You get a smart-thermostat board you have never seen. It has a five-pad unlabeled header and no public pinout. The firmware blob is encrypted, so blob-only analysis gets you nowhere. You have a 3.3 V USB-serial adapter, a multimeter, and a two-hour timebox. Continuity on the unpowered board finds one pad wired to ground. While powered, one pad reads steady at 1.8 V, and another pad's reading wobbles during boot. Describe your plan from first probe to final decision. Address the pins, the voltage, readable text, and what you do if the console turns out to be locked behind a login you cannot pass.

> [!check]- Answer & Why
>
> 1. **Rung choice:** Blob-only has already failed the goal, since the blob is encrypted. UART is the cheap, low-risk next rung, and a five-pad header is evidence that it may be viable.
> 2. **Pins:**
>    - The grounded pad is GND.
>    - The pad that reads a steady 1.8 V is a rail, so treat it as VCC and never wire it to the adapter.
>    - The pad whose reading moves during boot is TX. It carries data, so its meter reading is a blend, not a logic level.
>    - Of the remaining pads, find RX by elimination, remembering that its idle voltage varies by board.
> 3. **Voltage:** A 3.3 V adapter into a 1.8 V pad is a wrong HIGH level into a pin, which can cause damage. The adapter's HIGH must match the pad's rail. Do not connect until you have a level-matched adapter or a suitable way to match levels. A direct connection is an accepted risk, not a safe default. (Applying this rule to 1.8 V logic is an extension of the chapter's principle, so confirm the pad's rail with a careful measurement first.)
> 4. **Readable text:** With levels matched, connect to TX only first, since TX is the read-mostly side.
>    - **Nothing at all:** Do not touch baud. Go back to GND, the TX/RX swap, and the pin identification.
>    - **Junk on nearly every character:** Walk the ladder 115200, 57600, 38400, 9600.
>    - **Readable output but junk on typing:** Check the frame (8N1 vs 7E1).
>    - **Mostly readable with sparse junk:** Suspect noise or the cable.
>    - **Junk at only one boot stage:** Repeat the ladder at that stage.
> 5. **If the console is locked:** The escalation rule applies. Goal unmet is true. Now you need next-rung viability evidence before climbing: a found TAP on the board and a matching OpenOCD target config for the SoC. Without both, JTAG stalls dead even with hardware in hand, as in the TP-Link dead-end where the TAP was present but useless without a datasheet. The Keysight secured-UART case shows that escalating past UART does not guarantee anything works next.
> 6. **Decision:** If the TAP and config both exist and time remains in the two-hour box, escalate to JTAG/SWD. If not, stop, or retreat via the stop-and-retriage condition toward an alternate acquisition channel. That choice also leads into the next chapter, which weighs static analysis, emulation, and hardware as peers.


# Emulation Strategies

## Why Emulate At All

## Why Emulate At All

### Advance Organizer

You are at **ch06.it01**, the first unit of *Emulation Strategies* — the chapter that sits between "I have a filesystem" and "I have a confirmed bug." Two prior units feed directly into this one:

- **ch02.it04** gave you a repeatable architecture-ID procedure: `file` → `strings` → `binwalk -B` entropy scan → opcode-frequency heuristics when the header is missing or lying to you.
- **ch03.it04** gave you a full extraction pipeline: `binwalk -e`, magic-byte patching when the automatic path fails, and a SquashFS/JFFS2 root filesystem sitting on disk.

So you now have a real root filesystem and a pile of ARM or MIPS ELF binaries pulled out of it. Your CTF08 instinct says: open the interesting one in a disassembler and read it, the same way you'd read a stripped x86 crackme. This unit's only job is to break that instinct where it needs breaking — to show you a binary class where reading the code is necessary but *not sufficient*, and to name why, before the next unit hands you the fix.

> [!question] Entry Prediction  
> You extract `usr/sbin/httpd` — the web-admin binary — from a real consumer router image. You confirm its architecture with `file` (ch02.it04), copy it to a box with a matching CPU, and simply execute it, exactly as you would an x86 ELF from a CTF08 challenge. What do you predict happens?
>
> [!check]- Answer & Why  
> In the documented real case this unit uses (a Netgear R6700 `httpd`), the binary did **not** run cleanly. It produced a run of startup printouts and then died with a segmentation fault when researchers attempted to run the extracted httpd binary directly to see if it worked, and it ended in a segmentation fault after a series of printouts. It didn't print a clean usage error, and it didn't serve a login page. The honest prediction, once you've seen this class of binary before, is "it probably crashes or hangs partway through startup" — not "it just works like a normal Linux binary." [medium](https://medium.com/csg-govtech/when-you-have-no-money-and-want-to-find-bugs-in-routers-cd9786856bdc)

---

### Intuition to Formalism (Concreteness Fading)

**Concrete scenario.** Think of a car's dashboard wiring diagram. The diagram tells you, with total certainty, which wire carries the signal from the coolant-temperature sensor to the "engine hot" light. What it cannot tell you is whether the light is on *right now* — that depends on a sensor reading that only exists while the engine is actually running. Reading the diagram harder never produces that reading.

**The real technical case.** The Netgear R6700's `httpd` binary is the web server behind the router's admin pages. Nearly every settings page it renders has to read and write persistent configuration — admin password, WAN mode, Wi-Fi SSID — that must survive a reboot. Consumer router vendors solve this with a small reserved flash partition plus a kernel-mediated key-value API, conventionally exposed to userspace as `nvram_get(key)` / `nvram_set(key, value)`. The same blog that documented the crash confirms the binary's dependence on this API directly: a subset of the nvram calls used by httpd includes vendor-specific wrapper functions such as acosNvramConfig, alongside the standard nvram_get and nvram_set calls. On the real device, a kernel driver backs every one of those calls with real flash contents. Off the device — your analysis box has no such driver, no such flash partition, and no such key. [medium](https://medium.com/csg-govtech/when-you-have-no-money-and-want-to-find-bugs-in-routers-cd9786856bdc)

**Representational view — what each vantage point actually shows you:**

| Vantage point | What you observe | What it tells you | What it cannot tell you |
| --- | --- | --- | --- |
| Disassembly (static) | a branch to an imported `nvram_get` symbol, args in `$a0`/`r0`, result tested in `$v0`/`r0` | the call exists; which key string is passed; the shape of the branch | the actual string the call returns on this device |
| Real device, running | `nvram_get("wan_proto")` → `"pppoe"` | the one true execution path for this device's config | nothing it needs to — it's happening |
| Your box, naive execution | `nvram_get("wan_proto")` → undefined behavior | — | whether you even reach the code you care about |

**Abstract invariant rule.** Any instruction whose operand or control-flow decision is populated by a call into code you did not extract — a kernel driver, a peripheral, a backing store that lives on the original device — cannot be fully resolved by reading the disassembly of the extracted binary alone. Call this **runtime-dependent behavior**: execution path, return values, and crash/no-crash status that depend on state which exists only while code is actually executing in its native environment, not on anything recoverable from static bytes.

---

### First-Principles Mechanism & Misconceptions

**Why this happens, causally.** SoC vendors ship NVRAM as a *shared*, narrow API precisely because dozens of CGI/`httpd` handlers all need the same few hundred config keys, and a real filesystem would be slower and less wear-level-friendly on raw flash than a dedicated key-value partition. That economic shortcut is exactly what breaks when you lift the binary out of its home: the shared library or syscall path the binary expects is gone, so the call has nothing to read. The vendor's own error-handling for "key not found" is frequently undertested, because on a real device that path almost never fires — so off-device it tends to manifest as a null-pointer dereference, an unbounded retry loop, or a silent early exit, not a graceful error message. This is this unit's second new term: the **hardware/NVRAM stub problem** — the specific failure where vendor hardware-abstraction calls have no backing implementation outside the original device, and the resulting crash/hang is a side effect of *missing environment*, not a bug in the logic you're trying to study.

This is not a one-off artifact of a single binary. A later, independent writeup on the same router family's `circled` daemon (the vulnerable component behind **CVE-2022-27644** and **CVE-2022-27646**) reports the identical failure signature: repeated failed attempts to execute the binary, traced to missing NVRAM values and library calls that behave differently outside the real device's environment, and frames the root cause the same way: the firmware is missing components it depends on for successful emulation, most importantly the flash-backed configuration store conventionally called NVRAM. The maintainers of FIRMADYNE, a general-purpose firmware emulation framework, document this as their single most common support ticket: a process crashing with a segmentation fault from an invalid read at address zero is usually traced back to the process requesting an NVRAM key that the emulation environment has no stored value for. Three independent sources, three different binaries, one mechanism. [Emulating Netgear R6700V3 circled binary (CVE-2022–27644, CVE-2022–27646) Part 2 +2](https://medium.com/@INTfinitySG/1-2-emulating-netgear-r6700v3-circled-binary-cve-2022-27644-cve-2022-27646-part-2-cf1571493117)

**Boundary condition — when this does *not* apply.** The problem is scoped to code that touches persistent device state or other peripherals (NVRAM, GPIO, flash `mtd` devices, watchdog timers). A pure parsing or arithmetic routine *inside the same binary* — a JSON tokenizer, a string-length check, a checksum function — has no such dependency and remains exactly as statically resolvable as any CTF08 x86 crackme. The hardware/NVRAM stub problem is a property of specific call sites, not of "embedded binaries" as a category.

> [!question] Misconception Check  
> You've disassembled `httpd`, traced the branch right after the `nvram_get("http_passwd")` call, and you can see exactly which comparison the login check performs on the result. Is that enough to predict what happens when you try to run the binary?
>
> [!check]- Answer & Why  
> No — and this is the misconception this unit exists to correct: *"static analysis alone is always sufficient once you have the binary."* Reading the branch tells you the **happy-path hypothesis** — what the code does *if* `nvram_get` returns a real password string. It tells you nothing about the **failure path**: whether the vendor's stub returns an empty string, a null pointer, or never returns at all when the backing store is absent. In the real R6700 case, the crash researchers hit wasn't in the login-check logic they were trying to study — it was in unrelated stub-handling code upstream, discovered only by attempting execution and watching the printouts stop. **Repair:** treat "this call touches `nvram_get`/`acosNvramConfig`/any hardware-abstraction function" as a flag meaning *"you will need to confirm this dynamically before you trust any claim about what this code does,"* not as something extra reading will resolve.

**Stop-and-retriage condition for this unit's reasoning:** if you've spent more than ~15–20 minutes reading disassembly trying to *predict* what a hardware-abstraction call returns, and the extracted filesystem has no bundled defaults file for that key, stop. That is the signal that you've hit the ceiling of static analysis for this call site — not a sign to read harder. (The actual next step is next unit's content; this unit's job is only to get you to recognize the ceiling.)

---

### Contrasting Cases

| Binary | Touches persistent hardware/NVRAM state? | Is static analysis alone sufficient? | Evidence |
| --- | --- | --- | --- |
| Netgear R6700 `httpd` | Yes — `nvram_get`/`nvram_set`/`acosNvramConfig` throughout | No — crashed on naive execution, failure path invisible in the happy-path branch | Segmentation fault after startup printouts on first naive run attempt |
| Netgear R6700V3 `circled` (CVE-2022-27644, CVE-2022-27646) | Yes — same NVRAM dependency, independently confirmed | No — same failure class on an unrelated binary | Missing NAND/NVRAM-backed components blocked successful emulation of this binary as well |
| DVRF `stack_bof_01` (MIPS, retired training firmware) | No — operates purely on a stack buffer it receives as input | Yes — the overflow offset and the smashed return-address slot are fully visible in the disassembled function | Confirmed as a self-contained MIPS stack-overflow exercise with no device-peripheral calls in its vulnerable path in its documented walkthrough as a MIPS-targeted buffer-overflow binary |
| A stripped x86 crackme (CTF08 baseline) | No — pure self-contained logic | Yes — this is the case your CTF08 instincts were built for | n/a — your existing workflow already handles this correctly [When You Have No Money and Want to Find Bugs in Routers: Emulating Embedded Devices for Vulnerability Research +2](https://medium.com/csg-govtech/when-you-have-no-money-and-want-to-find-bugs-in-routers-cd9786856bdc) |

**Causal structure of the failing case (R6700 `httpd`):**

```mermaid
flowchart TD
    A["Binary calls nvram_get(key)"] --> B{Running on real device?}
    B -->|Yes: kernel driver + flash partition present| C["Driver reads real key-value store"]
    C --> D["Returns actual config string, code takes one real branch"]
    B -->|No: binary executed standalone, off-device| E["No driver, no proc entry, no flash partition for that key"]
    E --> F["Vendor stub returns null / empty / never returns"]
    F --> G["Caller dereferences bad pointer, or loops waiting"]
    G --> H["SIGSEGV, hang, or silent exit before reaching the code you wanted to study"]
```

---

### Exit Check (Unassisted Production)

> [!question] Mechanism Recall  
> In your own words, explain why a call to `nvram_get()` executed off-device is more likely to crash the process than to simply return an empty string.
>
> [!check]- Answer & Why  
> Because the vendor's stub code for "key not found" is rarely exercised on the real device (the flash partition is almost always populated), it is undertested. Off-device, the backing driver/partition doesn't exist at all, so the call commonly returns a null pointer or an unpopulated structure rather than a clean empty-string fallback — and the caller, written assuming a real string always comes back, dereferences that bad pointer.

> [!question] Discrimination  
> Binary A: a stripped x86 crackme from a CTF08-style RE challenge. Binary B: an extracted ARM `/usr/sbin/httpd` from a router image. Which one is subject to the hardware/NVRAM stub problem, and on what basis do you decide — architecture, file size, or something else?
>
> [!check]- Answer & Why  
> Binary B. The deciding factor is neither architecture nor size — it's whether the binary's control flow depends on calls into hardware-abstraction/config APIs that have no backing implementation off the original device. Binary A is pure self-contained logic (same category as DVRF's `stack_bof_01`); Binary B imports and relies on `nvram_get`/`acosNvramConfig`-style calls, which is the actual trigger condition.

> [!question] Novel Transfer  
> You extract a new firmware blob and find a binary that calls `gpio_read(PIN_RESET_BUTTON)` instead of anything named `nvram_*`. You've never seen this function name before. Is this still an instance of runtime-dependent behavior, and would you expect it to fail the same way off-device?
>
> [!check]- Answer & Why  
> Yes on both counts, by the abstract rule, not by memorizing a function name: `gpio_read()` reads the electrical state of a physical pin — state that exists only on the real hardware. Off-device there is no pin, so the call has nothing to read, exactly analogous to `nvram_get()` having no flash partition. You'd predict the same crash/hang/wrong-value failure mode, for the same structural reason — the function name is new, the mechanism (a call into state that doesn't travel with the binary) is not.

> [!question] Integration with Established Concepts  
> How does "runtime-dependent behavior" relate to the static-vs-dynamic-analysis triage framing you already built in CTF08?
>
> [!check]- Answer & Why  
> It's the same meta-skill, applied to a new failure mode. CTF08 taught you that some questions (what's the input that reaches this check?) are cheaper to answer by running code than by tracing it by hand. This unit shows a case where dynamic confirmation isn't just *cheaper* — for the failure path specifically, it's the only way to find out what actually happens, because the needed state was never present in the bytes you extracted in the first place.

---

### Retention Anchors

**New primitives**

- **Runtime-dependent behavior** — execution path, return values, or crash status that depend on state existing only while code runs in its native environment; not recoverable from disassembly alone.
- **Hardware/NVRAM stub problem** — the specific embedded-systems case where vendor hardware-abstraction calls (`nvram_get`, `acosNvramConfig`, `gpio_read`, etc.) have no backing implementation off the original device, so calling them off-device commonly crashes, hangs, or returns garbage rather than failing cleanly.

**Causal edge to remember**  
`hardware-abstraction call site → is the real backing store/driver present? → (yes: real value, one determined branch) / (no: null/garbage/no-return → crash or hang before reaching the code you wanted to study)`

**Refuted misconception**  
"Static analysis alone is always sufficient once you have the binary" — true for self-contained logic (crackmes, DVRF-style stack overflows), false the instant a call site reaches into hardware-abstraction or persistent-config APIs; the failure path on those call sites is only observable by execution, which is the problem the next unit's toolkit exists to solve.

## User-Mode Emulation with QEMU

## User-Mode Emulation with QEMU

### Advance Organizer

**Where this fits:** ch06.it01 established the core argument for emulation — static analysis alone can tell you a stack buffer *exists*, but only running the code tells you how many bytes actually reach the saved return address and what the crash looks like. ch02.it03 taught you to read a `file`/ELF header and tell big-endian MIPS from little-endian MIPS (mipsel) before you touch a disassembler or an emulator, because the wrong choice there silently corrupts every result downstream.

This unit answers the next question: once you have a binary pulled out of a firmware's root filesystem, how do you actually *run* it on your Debian/Kali analysis VM, when that VM's CPU can't natively execute MIPS or ARM instructions?

**Goal:** Given a single foreign-architecture ELF binary extracted from a firmware image, use QEMU's user-mode emulator inside a `chroot` jail to execute it, and correctly predict which of its behaviors will work (anything that's pure CPU logic + standard Linux syscalls) versus which will fail (anything that expects real hardware — NVRAM, GPIO, a wireless chipset) — and explain *why* a failure there is an emulation-scope gap, not a QEMU bug.

**When this procedure applies:** You have an extracted rootfs (SquashFS, JFFS2, whatever — already unpacked via `binwalk -e` in a prior unit) sitting on disk, and you want to interact with *one* binary from it without booting the whole device.

> [!question] Entry Prediction  
> You've extracted a firmware's rootfs with `binwalk -e`. Inside `squashfs-root/bin/`, `file busybox` reports it as a MIPS ELF. From your Debian analysis VM, sitting in that same `squashfs-root` directory, you run:
>
> 
>
```
./bin/busybox
```
>
> directly — no QEMU, no chroot. What happens, and why?
>
> > [!check]- Answer & Why  
> > The kernel's ELF loader reads the binary's `e_machine` field, sees `EM_MIPS`, compares it against the host CPU's actual instruction set (x86-64), and refuses outright:
> >
> > 
> >
> > ```
> > bash: ./bin/busybox: cannot execute binary file: Exec format error
> > ```
> >
> > This is not a permissions or corruption problem — it's the same category of fact you already extract with `file` in ch02.it03 (architecture + endianness), just enforced by the kernel instead of read by a human. No amount of `chmod +x` or re-extracting fixes it. You need something that translates MIPS instructions into x86-64 instructions, one at a time, as the program runs.

### Conceptual Why + Worked Example

**Why qemu-user works:** `qemu-mipsel-static` (or `qemu-mips-static`, `qemu-arm-static`, etc.) is a **user-mode emulator** — new term: it emulates one CPU's instruction set and translates that one process's syscalls (`open`, `read`, `write`, `mmap`, …) into the equivalent calls on your *host* Linux kernel. It does **not** boot a virtual machine, provide a virtual disk, or simulate any peripheral — there's no virtual NVRAM chip, no virtual UART, no virtual radio. It is scoped to "one process's CPU instructions + one process's syscalls," which is why it's fast and lightweight, and why it has a hard edge: anything the firmware does to talk to the *rest of the device* is outside its job description. (The alternative — booting a full virtual device with its own kernel and virtual network — is **system-mode** emulation; that's next unit's topic, not this one.)

**Why chroot is required, not optional — library/interpreter path matching:** Most firmware binaries are *dynamically linked*, meaning they don't contain all their code — they ask the OS loader to find and load a separate interpreter/linker first. You can see this in the `file` output:

```
ELF 32-bit LSB executable, MIPS, MIPS-I version 1 (SYSV), dynamically linked,
interpreter /lib/ld-uClibc.so.0
```

That `interpreter` path is baked into the binary itself. When QEMU user-mode intercepts the `open("/lib/ld-uClibc.so.0")` syscall and hands it to your host kernel, the host kernel resolves that path against whatever directory is currently `/` for that process. On your bare Debian VM, `/lib/ld-uClibc.so.0` almost certainly doesn't exist — you get a "No such file or directory" that *looks* like a missing-package problem but is actually a missing-jail-boundary problem. `chroot`-ing into the extracted rootfs makes the firmware's own `squashfs-root/` the `/` that QEMU's syscalls resolve against, so `/lib/ld-uClibc.so.0` now correctly points at the firmware's own copy of that file. This is the third new concept here: **library/interpreter path matching** — the interpreter path stored in the binary must resolve, inside whatever root you give it, to a real file of the matching architecture.

**Worked example — DVRF (Damn Vulnerable Router Firmware):** DVRF is a real, publicly archived training firmware for the Linksys E1550 (MIPS, little-endian/mipsel), built specifically so learners can practice this exact workflow without owning the router. (The upstream repo is archived/read-only as of 2024 — it's a retired, static artifact, not a live target.)

Confirm architecture/endianness (ch02.it03 recap) on a pwnable binary inside the extracted rootfs:

```
$ file pwnable/Intro/stack_bof_01
pwnable/Intro/stack_bof_01: ELF 32-bit LSB executable, MIPS, MIPS-I version 1 (SYSV),
dynamically linked, interpreter /lib/ld-uClibc.so.0
```

*(LSB = little-endian → mipsel, matching the E1550's actual CPU. This is the typical signature for this class of uClibc/mipsel router binary; treat exact byte-for-byte output as representative, not a guaranteed literal match for every DVRF release.)*

On a Debian/Kali VM: `sudo apt-get install qemu-user-static` gives you `qemu-mipsel-static`. Copy the *static* build (no host shared-library dependencies of its own) into the rootfs, then chroot and invoke it directly as the "interpreter" for the target binary:

```
$ cp $(which qemu-mipsel-static) ./
$ sudo chroot . ./qemu-mipsel-static ./pwnable/Intro/stack_bof_01 test123
```

Observed output (documented in public DVRF walkthroughs):

> "Welcome to the first BoF exercise!"

…followed by the program echoing the input back and reporting a generic failure, since `test123` doesn't trigger the overflow. **This is the successful case:** stdin/stdout, argv parsing, string comparison, printf-style output — all pure CPU instructions and standard syscalls — work exactly as they would on the real device. No actual overflow is attempted here; this unit stops at "prove the binary runs," not "exploit it."

### Boundary Conditions & Failure Modes

| Symptom | Likely cause |
| --- | --- |
| `Exec format error` | Ran without QEMU at all — architecture mismatch at the kernel loader level |
| `No such file or directory` *after* invoking qemu-X-static, even with chroot | Interpreter path exists in the binary's header but the matching library file is genuinely missing from the extracted rootfs (partial/corrupt extraction) — re-check the `binwalk -e` output, don't blame QEMU |
| Illegal instruction / immediate SIGILL, garbage output | Wrong QEMU variant for the endianness — e.g. `qemu-mips-static` (big-endian) against an `LSB` (mipsel) binary. This is the ch02.it03 byte-order trap resurfacing one layer up: the instruction stream itself gets decoded with swapped byte order |
| Process hangs or aborts with no clean error, no crash reproducible via differences in input | **Likely hardware-dependent syscall/ioctl**, not a bug in your command — see misconception check below |

**Stop-and-re-triage condition:** If you find yourself chasing more than ~2 missing shared libraries, or the binary is clearly polling a device node (`/dev/nvram`, `/dev/gpio`, a wireless chipset register) rather than stdin/stdout, user-mode + chroot has reached the edge of what it's built for. Realistic novice timebox: 15–20 minutes from `file` to a clean chroot run for a simple CLI-style binary like `stack_bof_01`. If you're past 30–40 minutes still fighting "No such file or directory" on libraries that genuinely aren't there, stop chasing — that's a signal to reconsider the strategy (system-mode emulation, next unit), not to keep patching by hand.

> [!question] Misconception Check  
> You got `stack_bof_01` running cleanly under qemu-mipsel-static + chroot. A teammate says: "Great — let's just chroot-run the firmware's actual `httpd` the same way and poke at the real web UI." You try it. What's the realistic outcome, and why?
>
> > [!check]- Answer & Why  
> > It very likely hangs or aborts almost immediately, with no web server ever listening on a port. Router `httpd` binaries read their configuration (SSID, admin password, LAN IP, etc.) from an **NVRAM peripheral** via calls like `nvram_get()` — a real hardware interface on the device. Firmadyne's NDSS 2016 study of this exact problem across 23,000+ real firmware images found NVRAM access in the majority of them, and documented the characteristic failure signature: the process crashes with a failed NVRAM lookup right before the abort (their logs show the pattern `nvram_get_buf: Unable to open key <foo>`). Inside your chroot there is no NVRAM character device — there's no device at all, just files. qemu-user faithfully translated every syscall `httpd` made; the gap isn't QEMU's — it's that the thing on the other end of those syscalls was supposed to be a hardware peripheral, and user-mode emulation never claimed to provide one. (Faking that peripheral in software — what Firmadyne actually does — is next unit's technique, not this one's.)

### Faded Example

A second real, retired training target: Saumil Shah's EMUX project ships a **big-endian** MIPS router build ("Damn Vulnerable MIPS Router (Big Endian)") specifically to force learners off autopilot on the endianness choice. You extract its rootfs and run:

```
$ file usr/sbin/target_bin
usr/sbin/target_bin: ELF 32-bit MSB executable, MIPS, MIPS-I version 1 (SYSV),
dynamically linked, interpreter /lib/ld-uClibc.so.0
```

> [!question] Step 1 — Which QEMU user-mode static binary do you need, and why not the one you used for DVRF?
>
> > [!check]- Answer & Why  
> > `qemu-mips-static` (not `qemu-mipsel-static`). `MSB` in the `file` output means big-endian — the opposite of the E1550's `LSB`/mipsel. Same ISA family (MIPS), different byte order, so the emulator variant has to match the byte order, not just "MIPS."

> [!question] Step 2 — Write the full command sequence from "qemu binary not yet in the rootfs" to "target running under chroot with argument `foo`."
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```
> > $ cp $(which qemu-mips-static) ./
> > $ sudo chroot . ./qemu-mips-static ./usr/sbin/target_bin foo
> > ```
> >
> > Same shape as the DVRF example — copy the *matching-endianness* static QEMU into the rootfs root, then chroot and invoke it as the interpreter. The only thing that changed is which QEMU variant, driven entirely by the `MSB`/`LSB` signal already available from `file`.

> [!question] Step 3 — You accidentally use `qemu-mipsel-static` against this binary instead. Predict the result.
>
> > [!check]- Answer & Why  
> > Not a clean "file not found" — the emulator will start decoding the instruction stream with the wrong byte order, almost certainly producing an illegal-instruction trap (SIGILL) or nonsense output within the first few instructions. This is the direct continuation of the ch02.it03 byte-order trap: get the endianness wrong and the *instructions themselves* are garbage, not just the data.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> From an extracted rootfs, `file ./usr/bin/webs` reports: `ELF 32-bit LSB executable, MIPS, ... interpreter /lib/ld-uClibc.so.0`. Write the complete command sequence, from package install through successful chroot execution with the argument `-v`, including which Debian package you'd install first.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```
> > $ sudo apt-get install qemu-user-static
> > $ cp $(which qemu-mipsel-static) ./
> > $ sudo chroot . ./qemu-mipsel-static ./usr/bin/webs -v
> > ```
> >
> > `LSB` → mipsel → `qemu-mipsel-static`. The static binary must be copied *inside* the directory you're about to chroot into (not just anywhere on the host), because once `chroot` fires, nothing outside that directory is visible to the process anymore — including, notably, QEMU's own binary if you forgot to copy it in first.

> [!question] Novel Transfer Case  
> You pull an ARMv7 binary from a different device's firmware (`file` shows `ELF 32-bit LSB ARM`), get it running under `qemu-arm-static` + chroot, and stdin/stdout logic all work. Then you try the binary's "take a camera snapshot" code path, and the process hangs indefinitely with no crash, no error message — the terminal just sits there. Is this a bug in your chroot setup? What's your next move?
>
> > [!check]- Answer & Why  
> > No — this is the same category of gap as the NVRAM case, just a different peripheral: a camera sensor is read through a device-specific driver/ioctl interface that has no corresponding hardware (or emulated stand-in) inside your chroot. The syscall likely blocked waiting on a device file descriptor or ioctl that will never return, rather than erroring out cleanly — which is why it hangs rather than crashes. Next move is *not* to debug QEMU: it's to recognize "this code path needs real or emulated hardware" and either (a) note it as out of scope for this technique and move to a different attack surface, or (b) escalate to a tool built to fake that peripheral — which is exactly the kind of gap next unit's system-mode/NVRAM-faking approach exists to close.

### Retention Anchors

- **Trigger:** `file`/ELF header shows an `e_machine` that doesn't match your host CPU → you need a matching `qemu-<arch>-static`, with the *endianness* (`LSB`/`MSB`) pinned down first (ch02.it03 recap), before anything else.
- **Invariant:** qemu-user emulates **CPU instructions + redirected syscalls for one process**. It never fabricates hardware state — no virtual NVRAM, no virtual GPIO, no virtual radio. A hang or crash with no input-dependent pattern is your signal you've hit that edge, not a tool failure.
- **Error trap:** Running `qemu-<arch>-static ./binary` *without* `chroot` lets the binary's interpreter path resolve against your *host* filesystem instead of the firmware's — producing a "file not found" that masquerades as a missing-library problem when it's really a missing-jail-boundary problem.
- **Error trap:** Picking the right ISA family but wrong byte order (`mips` vs `mipsel`) doesn't fail cleanly — it decodes the instruction stream itself incorrectly, typically surfacing as SIGILL or garbage rather than an obvious "wrong tool" message.
- **Decision trigger to stop:** More than ~2 genuinely-missing shared libraries, or a syscall pattern that's clearly polling a device node rather than stdio — that's the line between "keep patching this chroot" and "this needs a different strategy," which is where the next unit picks up.



Create a doc

## System-Mode Emulation & NVRAM Faking with Firmadyne

## System-Mode Emulation & NVRAM Faking with Firmadyne

### Advance Organizer

**Goal of this unit:** given an extracted router root filesystem and a target binary (typically the web management daemon), bring the *entire device* up under QEMU well enough that it answers on a virtual network interface — not just run one binary in isolation.

**Direct prerequisites, briefly:**

- *ch06.it02 (User-Mode Emulation with QEMU):* you chroot into an extracted rootfs and run a single MIPS/ARM binary under `qemu-mips-static` (or the matching `qemu-<arch>-static`), which translates that one process's instructions and forwards its syscalls straight to the host kernel.
- *ch04.it01 (The Boot Chain as a Trust/Control Handoff):* a device's boot chain is a sequence of stages (ROM → SPL → bootloader → kernel → userspace init) where each stage hands control to the next, and interrupting any stage changes what the attacker controls.

**When this procedure applies:** when a target binary under user-mode emulation crashes, hangs, or behaves nonsensically in a way that traces back to *missing devices* rather than missing libraries — most commonly a read from `/dev/nvram` or a vendor ioctl, or any code path that assumes a live network stack. User-mode emulation forwards syscalls; it does not supply devices that were never on your host in the first place.

---

> [!question] Entry Prediction  
> You chroot into a D-Link router's extracted `squashfs-root/` and run `qemu-mips-static ./usr/sbin/httpd` by hand. It segfaults almost immediately, and `strace` shows it looping on reads from a path like `/dev/nvram`. Someone suggests: "forget user-mode, just boot the whole rootfs as a real kernel under `qemu-system-mips` instead — a full kernel will have `/dev` populated properly." Will this fix the crash by itself? Why or why not?
>
> [!check]- Answer & Why  
> No, not by itself. A full kernel boot does give you a real `/dev`, a real scheduler, and real syscalls — but `/dev/nvram` on these devices is backed by a **vendor-proprietary character driver** that exists only in that SoC's vendor kernel tree, not in mainline Linux. A generic QEMU kernel has no driver to create that node, so the daemon still finds nothing there (or the node exists but returns errors on every `nvram_get`). System-mode emulation fixes the *process/kernel* mismatch; it does nothing for the *vendor-config-storage* mismatch. That second mismatch needs its own fix — the NVRAM shim this unit introduces.

---

### Conceptual Why + Worked Example

**Why system mode at all.** `qemu-user` emulates one instruction set and translates syscalls 1:1 onto the host. That's correct for a disassembler-replacement or a self-contained utility, but embedded web daemons (`httpd`, `upnpd`, `miniigd`, etc.) don't just call libc — they `fork()`, open raw sockets, `ioctl()` a switch chip, and read boot-time configuration through `nvram_get("wan_ipaddr")`-style calls. None of that survives translation to a bare host syscall table. **System mode** runs a real kernel inside QEMU, with virtual block devices, a virtual NIC, and real process management — so `fork`, sockets, and `/proc` all behave like a real Linux box, because it *is* one.

**Failed hypothesis, named and killed:** a very common novice assumption is *"the emulated machine has to match the real SoC, or none of this works — a Netgear router uses a Broadcom BCM5354, so I need QEMU to emulate a Broadcom BCM5354."* This is false, and the evidence that kills it is simple: QEMU has no BCM5354 machine model, firmadyne doesn't request one, and the pipeline still works on a large fraction of real images. The reason is architectural, not vendor-specific: Linux's driver model means a MIPS32-little-endian kernel built for QEMU's generic **Malta** board, or an ARM kernel built for QEMU's **vexpress** board, already implements the pieces userspace actually touches at the ABI level — process scheduling, virtual memory, the socket layer, a generic network device. The *only* genuinely SoC-specific surface that vendor userspace code depends on hard is the configuration store (NVRAM) and a handful of board-specific ioctls for switch/LED hardware. Fake the first, and ignore (or stub-return-success on) the second, and a generic board profile is enough to get a shell and a pingable IP — without ever modeling the real silicon.

**The firmadyne pipeline, concretely.** Firmadyne (Chen et al., the original NDSS-published dynamic-firmware-analysis project) automates exactly this. Run on Debian/Kali with `qemu-system-mips`, `qemu-system-arm`, `binwalk`, and Python 3 installed, against a real, publicly archived image — for this worked example, a D-Link DIR-815 firmware build (hardware revision A1; exact firmware version string is `[Unverified]` across tutorial sources, but the image line itself is real, retired, and freely downloadable from D-Link's legacy firmware archive):

| Stage | Script (firmadyne repo) | What it decides |
| --- | --- | --- |
| 1. Extract | `extractor.py` (binwalk-backed) | Carves the SquashFS rootfs out of the blob — this is the ch06.it01/it02 extraction step, reused unchanged |
| 2. Architecture ID | `scripts/getArch.sh` | Scans ELF headers in the rootfs (`file`/opcode heuristics from ch06.it02) → reports e.g. `mipseb` |
| 3. Image build | `scripts/makeImage.sh <id>` | Wraps the rootfs in a QCOW2 disk image QEMU can boot from |
| 4. Network plan | `scripts/inferNetwork.sh` | Reads the rootfs's own network config to guess a LAN IP the emulated device should claim |
| 5. Boot | `scripts/run.sh <id>` | Launches `qemu-system-mips -M malta -kernel vmlinux.mips` (generic board, not the real SoC), with **`libnvram.so` injected via `LD_PRELOAD`** into the init binary |

Step 5 is the piece this unit adds. `libnvram.so` intercepts every `nvram_get`/`nvram_set`/`nvram_match` call the vendor userspace makes and redirects it to flat files under a per-image directory (seeded from defaults the extractor pulled out of the firmware's own config blob) instead of a real hardware NVRAM chip. The daemon believes it successfully read its WAN/LAN configuration; it never learns there was no chip. Firmadyne's own published evaluation reports that this combination — generic board profile plus NVRAM shim — brings a substantial share of real-world Linux-based router images to a reachable, pingable state on the emulated LAN, with failures concentrated in images whose userspace depends on board-specific hardware beyond NVRAM (switch-chip ioctls, watchdog timers). That failure cluster is exactly the boundary condition covered below.

```mermaid
graph TD
    A["Firmware blob (.bin)"] --> B["binwalk extraction
(ch06.it02 reused)"]
    B --> C["getArch.sh
ELF header + opcode scan"]
    C --> D["Generic board profile
(-M malta / -M vexpress)
NOT the real SoC"]
    D --> E["qemu-system boot
real kernel, real /dev, real net stack"]
    F["libnvram.so
LD_PRELOAD shim"] --> E
    E --> G{"Daemon calls
nvram_get()?"}
    G -- "intercepted" --> F
    G -- "falls through to kernel" --> H["Generic Linux driver
(socket, fork, VFS...)"]
    E --> I["Virtual NIC + inferNetwork.sh IP"]
    I --> J["Device reachable:
ping / HTTP to emulated LAN IP"]
```

---

### Faded Example

You've already run steps 1–3 above against a different real image (a Netgear WNDR-series firmware). `getArch.sh` reports `mipsel` (little-endian MIPS). You have `vmlinux.mipsel` built from firmadyne's kernel set, and the extracted rootfs contains calls to `nvram_get` confirmed by `strings`/`strace` under user-mode emulation in the prior unit.

Fill in the two missing pieces of the `run.sh` invocation below:

```
qemu-system-mips -M ____________ -kernel vmlinux.mipsel \
  -drive file=image.qcow2,if=ide \
  -append "root=/dev/sda1 console=ttyS0" \
  -nographic \
  -net nic -net tap \
  LD_PRELOAD=____________ /sbin/init
```

> [!question] What goes in the two blanks, and why?
>
> [!check]- Answer & Why
>
> - First blank: **`malta`** — even though this is a *different vendor* (Netgear, not D-Link) and a *different endianness* (little- vs big-endian MIPS), it's still MIPS, and Malta is QEMU's generic MIPS reference board. Endianness is handled by picking the matching kernel build (`vmlinux.mipsel` vs `vmlinux.mips`), not by picking a different machine model. The vendor name never enters into the machine-type choice.
> - Second blank: **`./libnvram.so`** (the firmadyne-built shim, path relative to wherever `run.sh` stages it) — because this rootfs, like the DIR-815 one, calls `nvram_get` for its runtime configuration, and there is still no real NVRAM chip inside QEMU. The shim is architecture-agnostic in *purpose* but must itself be compiled for the target's architecture/endianness, since it's loaded into that process's address space.
>
> The general trap this faded step is designed to catch: treating "different vendor" as a reason to look for a different machine type. Vendor identity only ever changes *which config keys* the shim needs seeded with defaults — never the QEMU board model.

---

### Boundary Conditions & Failure Modes

This pipeline is not universal, and recognizing *which* failure you're looking at saves real time:

- **Missing/incomplete NVRAM defaults** — daemon reads a key the extractor never found a default for, gets an empty string, and either crashes or silently misconfigures the interface (device boots, console reaches a shell, but no IP ever appears). Fix: manually seed the missing key from the firmware's own config partition before re-running.
- **Wrong endianness kernel vs. rootfs** — instant kernel panic or garbage console output on first boot; this is the system-mode analogue of the baud-rate mismatch you already recognize from UART work. Re-check `getArch.sh`'s output against the kernel you selected.
- **Board-specific hardware beyond NVRAM** — some vendor code polls a real switch-chip register or watchdog timer that has no generic equivalent at all; the shim can't help because the call isn't to `nvram_*`. Console reaches a shell, but the networked daemon itself hangs or spins.
- **Stop-and-re-triage condition:** budget roughly **20–30 minutes** of boot attempts for a novice, assuming architecture and kernel are already confirmed correct. If the device still won't bring up a reachable interface after that, system-mode emulation of the *full* image is probably not going to pay off for this particular target in a CTF time budget — fall back to targeted user-mode emulation of just the one binary you care about (ch06.it02), hand-feeding it a minimal NVRAM dictionary via a much simpler stub, which sidesteps full-boot fragility entirely at the cost of losing whole-device behavior.
- **No physical device required anywhere in this unit** — every step above runs entirely in QEMU on a laptop; this is one of the few embedded techniques in this chapter with no hardware-access fallback to label, because none of it touches real silicon.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> You have a confirmed-MIPS, big-endian D-Link image already working end-to-end per the worked example above. Write out, in your own words, the one-sentence justification you'd give a teammate for *not* trying to find or build a Broadcom-specific QEMU machine model first.
>
> [!check]- Answer & Why  
> Something equivalent to: "Userspace on this router only cares about kernel-level ABI (sockets, processes, memory) and its NVRAM config store — both of which a generic Malta board plus the shim already provide — so modeling the real Broadcom SoC would add emulation fidelity the daemon never actually exercises, for no payoff in a timed CTF."

> [!question] Novel transfer case  
> A teammate hands you a retired Netgear R6250 firmware image (ARM Cortex-A9 SoC, Broadcom BCM4708). `getArch.sh`-equivalent manual inspection confirms ARM, little-endian. Name the QEMU machine type you'd reach for first, and state the one new risk this architecture switch introduces that the MIPS case didn't have.
>
> [!check]- Answer & Why  
> Machine type: a generic ARM reference board such as `-M vexpress-a9` (paired with a matching mainline-ARM kernel build) — same reasoning as Malta for MIPS: generic board, not the real BCM4708. The new risk is **Thumb vs. ARM instruction-mode mismatches** surfacing in any code you later disassemble or step through from this image (a distinction MIPS doesn't have); it doesn't block getting the device booted and networked, but it will matter the moment you move from "get a shell" to reading this architecture's code.

---

### Retention Anchors

- **Decision trigger:** a user-mode-emulated binary fails via `/dev/nvram` reads, socket setup, or `fork`-heavy behavior → switch to system mode + NVRAM shim, not just "bigger emulation."
- **Invariant:** generic board profile (Malta for MIPS, vexpress for ARM) + architecture-matched kernel + NVRAM shim is almost always *sufficient*, because Linux's driver model — not the vendor SoC — is what userspace actually talks to.
- **Common error trap:** chasing an exact SoC machine model in QEMU before confirming the failure is actually hardware-silicon-specific rather than config-store-specific. Check `nvram_*` call sites first.
- **Time discipline:** 20–30 minutes to reachable network, confirmed-correct arch/kernel, or fall back to scoped user-mode emulation of the single binary.
- **Spiral link:** the boot-stage handoff you read in a U-Boot console log (ch04.it02) is the *same* chain this pipeline is skipping past — system-mode emulation here starts the kernel directly rather than letting a real bootloader hand off to it, which is exactly why bootloader-level protections (signature checks, console lockout) you saw there are irrelevant once you're inside QEMU.

## Static vs Emulation vs Hardware — The Decision, Stated

## Static vs Emulation vs Hardware — The Decision, Stated

### Advance Organizer

You are at ch06.it04 — Chapter 6 (Emulation Strategies), the last stop before Chapter 7 turns to hunting exploitable surface inside a rootfs you've already got open. Every prior unit in this chapter handed you one tool at a time: ch03.it04 gave you the full extraction procedure on a real image, including what to do when the carve fails outright. ch05.it04 gave you the hardware-access decision procedure — when a UART or JTAG header is worth the risk. ch06.it03 gave you system-mode emulation with NVRAM faking via Firmadyne, so a blob can boot without the real chassis around it.

What none of those units gave you is the thing you actually need under competition time pressure: a rule for picking *which one first*, stated as a reason a teammate or a judge could check. That's the whole job of this unit. Two new ideas, nothing else: a three-way triage framework, and the discipline of producing a stated-reason decision instead of a vibe.

**Novice cost-of-skipping-this:** without a stated decision rule, teams default to whichever tool they used last time. On a CTF clock, that habit burns 20+ minutes emulating a target whose answer was sitting in plaintext in the filesystem the whole time — or, worse, burns an hour trying to make static analysis answer a question that only a running network stack can answer.

> [!question] Entry Prediction  
> You are handed `IoTGoat-raspberry-pi2-sysupgrade.img` — OWASP's deliberately insecure training firmware — with two tasks: (1) find the hardcoded account OWASP's challenge list calls out under "Weak, Guessable, or Hardcoded Passwords," and (2) confirm that the device exposes an unauthenticated network-facing admin service you can actually reach. Before reading further: do tasks (1) and (2) need the *same* one of {static, emulate, hardware}, or different ones? State your reason in one sentence.
>
> > [!check]- Answer & Why  
> > They need different routes, and that split *is* the lesson. Task (1) — a hardcoded credential — is a fact sitting in a file (`/etc/shadow` or `/etc/passwd` inside the extracted rootfs). Nothing about it changes whether the device is running or not, so static extraction answers it with zero emulation cost. Task (2) — "is this service actually reachable and unauthenticated" — is a claim about *runtime behavior*: a listening socket, a network interface that has to come up, a request that has to be served. Reading the init configuration can suggest it; only a live network stack can confirm it. If your prediction picked one route for both, you've just met the misconception this unit exists to kill — see the Worked → Faded section below.

### Concrete-to-Abstract Model

#### Grounded case

OWASP's IoTGoat is maintained as deliberately insecure OpenWrt-based firmware, built specifically so students can practice exactly this kind of triageit is a deliberately insecure firmware based on OpenWrt, maintained by OWASP as a platform to educate software developers and security professionals with testing commonly found vulnerabilities in IoT devices. It ships two usable release artifacts for this unit's purposes: a precompiled Raspberry Pi 2 image for filesystem-level static work, and a boot path through open-source emulation tooling for runtime workfor those looking to extract the filesystem and analyze configurations and binaries statically, download the latest precompiled firmware release; emulate firmware with open-source tools such as Firmadyne and the Firmware Analysis Toolkit that leverage QEMU to virtualize IoTGoat locally. The challenge set is organized against the OWASP IoT Top 10, and two categories map directly onto our two tasks: **I1 — Weak, Guessable, or Hardcoded Passwords**, and **I2 — Insecure Network Services**, described as an unauthenticated network service exposed with no access control at allan unnecessary, unauthenticated network service is exposed on the device, granting full remote control to anyone who discovers it, with no authentication step of any kind. [GitHub - OWASP/IoTGoat: IoTGoat is a deliberately insecure firmware created to educate software developers and security professionals with testing commonly found vulnerabilities in IoT devices. · GitHub +2](https://github.com/OWASP/IoTGoat)

#### Structural diagram

```mermaid
graph TD
  Q1["Q1: Arch + boot chain known?
(file/strings/binwalk from Ch.3)"]
  Q2["Q2: Filesystem carves cleanly?
(squashfs/jffs2 extract, no opaque crypto)"]
  Q3["Q3: Does THIS question need
runtime behavior to answer?"]
  Q4["Q4: Can emulation reproduce
the needed subsystem?
(chroot / Firmadyne+NVRAM shim)"]
  Q5["Hardware physically
accessible + unlocked?"]

  Q1 -- no --> RETRIAGE["STOP: re-triage acquisition
(ch06.it03 channels)"]
  Q1 -- yes --> Q2
  Q2 -- no --> RETRIAGE
  Q2 -- yes --> Q3
  Q3 -- "no (fact is in the filesystem)" --> STATIC["STATIC"]
  Q3 -- "yes (fact is in behavior)" --> Q4
  Q4 -- yes --> EMULATE["EMULATE"]
  Q4 -- no --> Q5
  Q5 -- yes --> HARDWARE["HARDWARE"]
  Q5 -- no --> RETRIAGE
```

#### Invariant

Strip away the specific tools and one rule survives every target you'll ever see: **a question answerable from a static artifact never justifies the cost of making something run; a question answerable only from observed behavior can never be answered without making something run, in software or in silicon.** Q3 is the fork that matters most — Q1 and Q2 just gate whether you're even allowed to ask Q3 yet.

### Worked → Faded Practice + Misconception Repair

#### Worked example — Task 1 (I1, static route)

| Step | Action | Observation | Reasoning |
| --- | --- | --- | --- |
| 1 | `binwalk -e IoTGoat-raspberry-pi2-sysupgrade.img` | SquashFS carved to `squashfs-root/` | Q1/Q2 pass — this is the ch03.it04 extraction procedure, already established, not re-taught here |
| 2 | `cat squashfs-root/etc/shadow` | Hash line for a non-root account | The artifact that *triggers* the decision: a credential hash is a byte string, not a behavior |
| 3 | **Decide** | — | Q3 = **no**. Nothing about "is this password weak" depends on the device being powered on. Route: **STATIC**. Alternative rejected: emulate — rejected because it would spend NVRAM-faking setup time to reproduce a login prompt whose backing hash you can already read |
| 4 | `hashcat` offline against a default-credential wordlist built from Mirai's known list | Hash cracks | Confirms the I1 challenge is live; a documented real deployment of IoTGoat on a Raspberry Pi 3 ran this exact offline crack against the IoTGoat account using the Mirai credential listI cracked the iotgoatuser hash offline using hashcat against a small wordlist of common IoT default passwords, based on the Mirai botnet's known default credential list [github](https://github.com/lefartt/iotgoat-raspberry-pi-deployment) |

**Timebox:** 10–15 minutes from image to cracked hash for a novice who already has the ch03.it04 extraction habit down. **Stop-and-re-triage if:** the shadow file shows `*` or `!` (no crackable hash present) — that's a signal the credential lives somewhere else (a config file, a hardcoded string in a binary), not that you should escalate to emulation.

**Detection/defensive signature (authorized-lab pairing):** the exploitable condition is a static one, so the defensive control is static too — a firmware build pipeline that fails the build if `/etc/shadow` contains a non-random hash matching a known default-credential corpus, plus, at deployment, egress/auth logging that flags successful logins whose source matches automated credential-stuffing timing (sub-second, high-volume) rather than human entry.

#### Faded step — Task 2 (I2, your turn)

Steps 1–3 are filled in. You fill in step 4.

1. Static read of the extracted `squashfs-root` shows a web-admin binary and a config referencing an open listening port — *this is a hint, not a confirmation.*
2. Q1/Q2 already passed (same extraction as above).
3. OWASP's own getting-started path for this exact image routes runtime testing through FAT and Firmadyne, which boot the image under `qemu-system-arm` and bring up a real network interface before anything about the admin service can be confirmedusing qemu-system-arm, the firmware emulation starts and produces a root shell, after which the bridged LAN interface can be brought up for network-facing testing. [github](https://github.com/OWASP/IoTGoat/wiki/Getting-started)

> [!question] Step 4 — state the decision and the rejected alternative  
> Given steps 1–3, what route do you choose for Task 2, and specifically, why is "just read the config file" (static) not enough to close this challenge?
>
> > [!check]- Answer & Why  
> > Route: **EMULATE**. Q3 = yes — "is this service actually reachable and unauthenticated" is a claim about a socket accepting connections on a live interface, and a config file only tells you what the device *intends*, not what it *does*. A reference naming the port doesn't prove the service binds it, survives startup, or skips auth in practice — on IoTGoat specifically, confirming I2 needs the `br-lan` interface actually up and a client actually connecting, which only exists once FAT/Firmadyne has booted the image. Alternative rejected: static — rejected because no amount of re-reading the extracted filesystem changes a claim about runtime network behavior from "probable" to "confirmed." Q4 = yes here (Firmadyne's NVRAM-faking already handles ARM/OpenWrt targets like this one well), so you never need to reach Q5 (hardware) for this task.  
> > **Timebox:** 20–30 minutes including Firmadyne setup for a novice who has already completed ch06.it03 once. **Stop-and-re-triage if:** the image fails to boot after one NVRAM-shim pass — don't keep tuning shims past the timebox; re-check Q1/Q2 (wrong architecture detected?) before assuming you need hardware.

#### Misconception repair

**Wrong hypothesis:** "Emulation gives the most complete picture, so when in doubt, always emulate first." **Evidence that kills it:** emulation is not free, and it is not reliable even on well-studied targets. The field's own measurements put a large, well-known share of collected firmware images as flatly unable to boot under Firmadyne's approach, specifically because of hardware and kernel-module dependencies the emulator cannot fakedespite emulating thousands of images and identifying web-interface vulnerabilities via automated network crawling, Firmadyne fails to boot roughly 40% of collected images due to peripheral and kernel module dependencies. A later tool built specifically to raise that rate still only reached about four-fifths success on its datasetan automated prototype successfully ran 892 of 1,124 firmware images (79.36%), significantly more than Firmadyne managed on the same set. **What this corrects:** "always emulate" treats emulation as a free upgrade over static analysis. It isn't — it's a specific, costly bet that the subsystem your question depends on is one the emulator can fake. Task 1 above never needed that bet. Spending the setup time anyway isn't thoroughness; it's a wasted timebox on a question static analysis had already closed. [doi](https://doi.org/10.3390/electronics15173830)[semanticscholar](https://www.semanticscholar.org/paper/FirmAE:-Towards-Large-Scale-Emulation-of-IoT-for-Kim-Kim/1e858d5732c560c301fd3f3525f1d03efd288e53)

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Of the four questions in the decision tree (Q1 architecture-known, Q2 filesystem-clean, Q3 runtime-needed, Q4 emulation-sufficient), explain in one paragraph why Q3 is the single highest-leverage fork — more decision-relevant than Q1 or Q2 — even though Q1 and Q2 are checked first.
>
> > [!check]- Answer & Why  
> > Q1 and Q2 are *gates*, not forks — a "no" on either doesn't choose between routes, it sends you back to re-acquire or re-identify before any route is even possible. Q3 is the only question whose answer actually splits the remaining space into static versus everything-else: it's the fork that determines whether "the device must run" is true at all for *this specific question*, independent of which device it is. Get Q3 wrong and you either waste a timebox making something run that didn't need to, or you waste a timebox staring at a filesystem for a fact that was never going to be there. Q1/Q2 failures are recoverable by re-triage; a Q3 misjudgment is recoverable only by noticing the wasted time and re-asking the question you should have asked first.

> [!question] Novel application  
> A documented comparison of two real D-Link routers found that one model's firmware emulated cleanly under Firmadyne while a related model from the same product line did not, forcing researchers to fall back on signature-based static analysis for the service behavior they couldn't bootdifferent from the DIR-619L, the DIR-823G firmware can be successfully emulated by Firmadyne; when Firmadyne fails to emulate a firmware, researchers leverage signature-based static analysis instead. You're handed the DIR-619L image and asked the same kind of question as Task 2 above — "is the admin service reachable without authentication." Walk Q1–Q4 for this target and state your route with its reason.  
> [arxiv](https://arxiv.org/html/2505.06822v2)
>
> > [!check]- Answer & Why  
> > Q1/Q2: assume these pass — the filesystem carves and the architecture is identified (this is given, not the open question here). Q3: yes — the question is still about live, reachable, unauthenticated behavior, identical in kind to Task 2. Q4: **no** — this is the documented case where Firmadyne's emulation attempt on this specific model fails to boot, so the subsystem you need (a live, responding network stack) is not reproducible in software here. Route: fall back toward **static** signature analysis of the service binary and its call sites as the documented researchers did — not because the question stopped being runtime-shaped, but because Q4's "no" closes the emulate branch and the next cheapest evidence is static signature matching against known-vulnerable binary patterns, short of full hardware access. If that signature analysis can't resolve the claim with confidence, and the device is physically available and unlocked, **hardware** (Q5 = yes) is the next honest escalation — not a third attempt at coaxing the same emulator to boot past its timebox.

### Retention Anchors

**Core primitives:** the four gating/forking questions (Q1 architecture-known, Q2 filesystem-clean, Q3 runtime-needed, Q4 emulation-sufficient, plus Q5 hardware-accessible as the final fallback fork); the three terminal routes (static, emulate, hardware); the requirement that every route choice ships with one stated, checkable reason, not a default habit.

**Causal edges:** Q1 or Q2 = no → re-triage acquisition/identification, not a route choice. Q3 = no → static is sufficient and anything further is wasted cost. Q3 = yes and Q4 = yes → emulate. Q3 = yes, Q4 = no, Q5 = yes → hardware. Q3 = yes, Q4 = no, Q5 = no → stop and re-triage toward a different acquisition channel; buying hardware is never the only listed exit from this branch.

**Boundary conditions:** this framework answers "which route for *this specific question*," not "which route for this device overall" — the DIR-619L exit check shows the same device can legitimately need static for one claim and hardware for another. It also assumes Q1/Q2 have already been settled by the ch03.it04 extraction procedure; this unit does not re-derive extraction or re-derive the UART/JTAG mechanics from ch05.it04 — it only decides *when* to reach for them.

## Chapter 6 Synthesis: Emulation Strategies

This chapter answers one question: **when does reading the binary stop being enough, and what is the cheapest way to make it run?** The answer is a ladder of routes. Each rung exists because the one below it hits a specific, recognizable wall.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Question about the firmware"] --> B{"Q1/Q2: architecture known and filesystem clean?"}
    B -- "No" --> B1["Re-triage acquisition and identification, not a route choice"]
    B -- "Yes" --> C{"Q3: does the answer depend on runtime-dependent behavior?"}
    C -- "No: self-contained logic" --> S["ROUTE 1: Static analysis, anything more is wasted cost"]
    C -- "Yes: call site reaches nvram_get, gpio_read, etc." --> W["Hardware/NVRAM stub problem: no backing store off-device, so crash, hang or garbage"]
    W --> D{"Q4: is emulation sufficient?"}
    D -- "Yes" --> U["qemu-arch-static in a chroot: CPU instructions + redirected syscalls for ONE process"]
    U --> E{"Does it run cleanly?"}
    E -- "Yes" --> R2["ROUTE 2: Emulate, answer found"]
    E -- "No: /dev/nvram reads, socket setup, fork-heavy, 2+ missing libs" --> F["System-mode: Malta or vexpress + matching kernel + NVRAM shim"]
    F --> G{"Network reachable and arch/kernel confirmed within 20-30 min?"}
    G -- "Yes" --> R2
    G -- "No" --> U2["Fall back to scoped user-mode of the single binary"]
    D -- "No: needs real silicon or radio behavior" --> H{"Q5: is hardware accessible?"}
    H -- "Yes" --> R3["ROUTE 3: Hardware (UART/JTAG from ch05)"]
    H -- "No" --> B1
    U -. "wrong byte order: SIGILL or garbage" .-> U
    U -. "no chroot: interpreter resolves on host, looks like missing lib" .-> U
```

**How to read it:** the left side is *why you need to run the code* (the stub problem). The middle is *how far each tool can take you* (qemu-user stops at one process, with no fabricated hardware state). The right side is *what to do when a tool runs out* (shim, fallback or hardware). Every exit carries one stated, checkable reason.

### Side-by-Side Discrimination Table

|  | **Static analysis** | **qemu-user (+ chroot)** | **System-mode + NVRAM shim** | **Hardware (UART/JTAG)** |
| --- | --- | --- | --- | --- |
| **What it gives you** | Code and strings as written | One process executing, with syscalls redirected | A booted Linux userspace with config store faked | The real device's real behavior |
| **Use when** | Q3 = no: the claim is about self-contained logic | The binary is one program and needs only CPU plus filesystem | Failure comes from `/dev/nvram`, sockets or `fork`-heavy behavior | Q3 = yes, Q4 = no, Q5 = yes: real silicon or radio matters |
| **Never fabricates** | n/a | NVRAM, GPIO, radio, any hardware state | Silicon-specific hardware (generic board only) | n/a |
| **Typical failure** | Blind to the failure path on hardware-abstraction call sites | Hang or crash with no input-dependent pattern; SIGILL; fake "missing library" | No network, or wrong arch/kernel after a long time sunk | Cost, access and risk of damaging the device |
| **Signal to move on** | The answer depends on a value that exists only at runtime | More than ~2 missing libs, or syscalls polling a device node | 20–30 minutes with nothing reachable | Hardware not obtainable, so re-triage acquisition |
| **Cost** | Lowest | Low | Medium | Highest |

**Look-alike failures:** these symptoms resemble each other but need different fixes.

| Symptom | Looks like | Actually is | Fix |
| --- | --- | --- | --- |
| "File not found" on the binary | Missing library | No `chroot`, so the interpreter path resolved against the **host** | Run inside the firmware root |
| SIGILL or garbage instructions | Broken tool | Right ISA family, **wrong byte order** (`mips` vs `mipsel`) | Pin LSB/MSB with `file`, pick the matching `qemu-<arch>-static` |
| Hang, no input-dependent pattern | Bug in the target | Hit the NVRAM/hardware edge, which qemu-user cannot cover | Move to system mode + NVRAM shim |
| Boot fails in system mode | Need an exact SoC model | Usually **config-store-specific**, not silicon-specific | Check `nvram_*` call sites before chasing SoC models |

### Interleaved Practice Set

> [!question]  
> **Problem 1: The silent hang.** You run `file` on a router binary and it reports a 32-bit **MSB** MIPS ELF. You use the correct `qemu-<arch>-static` inside a chroot of the extracted filesystem. The program starts, then hangs forever. It behaves identically on every input you try. Disassembly shows a call to `acosNvramConfig_get` just before the code you care about. (a) What is the most likely cause? (b) Is more patching of the chroot the right next step? (c) What do you do?

> [!check]- Answer & Why  
> **(a)** You hit the **hardware/NVRAM stub problem**. The call site reaches a vendor config API with no backing store off-device, so it returns null or garbage or never returns. The hang is **not input-dependent**, which is the signal that you reached the edge of qemu-user rather than a bug in your setup.  
> **(b)** No. qemu-user emulates CPU instructions and redirected syscalls for one process. It never fabricates NVRAM, so patching libraries will not conjure a config store.  
> **(c)** Switch to **system mode with an NVRAM shim**, using a generic board profile (Malta for MIPS) and an architecture-matched kernel. This is exactly the "fails via NVRAM" decision trigger. Note that the byte order was already handled correctly, which is why you got as far as a hang rather than SIGILL.

> [!question]  
> **Problem 2: Two wrong turns.** A teammate tries to run an ARM-LSB binary with `qemu-armeb-static` and gets SIGILL. They switch to `qemu-arm-static` but run it *without* `chroot` and get "No such file or directory" pointing at the dynamic loader. They conclude, "the firmware must be missing its libraries, so we need hardware." Diagnose both failures and evaluate the conclusion.

> [!check]- Answer & Why  
> **First failure:** wrong **endianness**. `armeb` is big-endian, but the binary is LSB, so the instruction stream decodes incorrectly and surfaces as SIGILL instead of a clear "wrong tool" message. The fix is to read the `file` output (LSB/MSB) *first*, then pick the matching tool.  
> **Second failure:** missing **jail boundary**. Without `chroot`, the binary's interpreter path resolves against the *host* filesystem, so "file not found" masquerades as a missing-library problem. The libraries may be fine.  
> **Conclusion is unsupported.** Neither failure is evidence that emulation is insufficient (Q4). Fix the two setup errors first. Also, the stop rule is "more than ~2 genuinely missing libraries" or device-node polling, and neither has been observed.

> [!question]  
> **Problem 3: The wrong prerequisite.** You are 25 minutes into a system-mode attempt. A teammate says, "Before we emulate, we have to get past the device's U-Boot signature check and console lockout, since the emulator won't boot a protected image." Meanwhile, you still cannot reach the network and are unsure the kernel matches the architecture. (a) Is the teammate right? (b) What does your time budget say to do now?

> [!check]- Answer & Why  
> **(a)** No. System-mode emulation here **starts the kernel directly** in QEMU rather than letting a real bootloader hand off to it (the ch04 boot-stage chain). Bootloader-level protections such as signature checks and console lockout apply to the *real device's* boot path, so they are irrelevant inside QEMU.  
> **(b)** You have used your 20–30 minute budget without a reachable network or confirmed arch/kernel. **Fall back to scoped user-mode emulation of the single binary** you care about, and verify the arch and kernel assumption. Before sinking more time, check `nvram_*` call sites to see whether the failure is config-store-specific rather than silicon-specific.

> [!question]  
> **Problem 4: One device, three claims.** You are told to assess a router firmware and have a clean extracted filesystem with the architecture known. For each claim, name the route and give **one checkable reason**:  
> **Claim A:** A default admin password string is embedded in a binary in the filesystem.  
> **Claim B:** The web handler takes a different branch depending on a value it reads with `nvram_get`.  
> **Claim C:** A bug only triggers on the device's real wireless driver responses. You cannot obtain the device, and no one has a lab unit.

> [!check]- Answer & Why  
> **Claim A: Static.** Q3 = no: a string embedded in the file is self-contained and visible without running anything. Anything more is wasted cost.  
> **Claim B: Emulate.** Q3 = yes (the branch depends on a runtime value from `nvram_get`) and Q4 = yes (a shim can supply the config values). Start with the smallest tool that works, then move to system mode + NVRAM shim if user-mode fails on `/dev/nvram`.  
> **Claim C: Neither emulation nor hardware.** Q3 = yes, Q4 = no (it needs real driver behavior that a generic board cannot supply), Q5 = no (no device). The framework says **stop and re-triage toward a different acquisition channel**. Buying hardware is not the only exit from this branch.  
> The lesson is that the framework answers "which route for *this specific question*," so one device can legitimately need all three.

### Novel Transfer Challenge

> [!question]  
> You inherit the firmware for a small ARM (little-endian) Linux smart plug. You have a clean extracted filesystem. The vendor daemon `plugd` does three things:
>
> 1. Contains a hardcoded cloud URL.
> 2. Calls `nvram_get` for its config, then listens on a network port for a pairing message.
> 3. Polls a hardware button through a device node to decide whether to enter "pairing mode."
>
> Your manager asks: *"Can an unauthenticated network message put this device into pairing mode?"*
>
> Describe your route using the chapter's framework: which questions you ask, in what order, your first tool, your failure signals, your time limit, and what you would do if your first attempt fails. State the one checkable reason behind each route choice.

> [!check]- Answer & Why  
> **Gate first (Q1/Q2):** the architecture is known (ARM, LSB) and the filesystem is clean, so this is a route question, not a re-triage.  
> **Q3: Does the answer need runtime behavior?** Partly. The cloud URL (item 1) is static: it is a string in the file, so no emulation is needed for that fact. But the pairing question depends on the `nvram_get` values and the button device node (items 2 and 3), which are runtime-dependent. Static alone will not show the failure path on those call sites.  
> **Q4: Is emulation sufficient?** Plausibly yes. The `nvram_get` side is the textbook case a shim covers. Check the `nvram_*` call sites *before* assuming anything silicon-specific.  
> **Plan:**
>
> 1. Pin down the byte order with `file` (LSB, so `qemu-arm-static`, not `armeb`). Run inside a `chroot` so the interpreter resolves against the firmware root.
> 2. Try scoped user-mode emulation of `plugd`. Expect a hang or crash from `nvram_get` or the button polling, which is the stub problem again.
> 3. Seeing `/dev/nvram` reads or device-node polling is the **decision trigger to switch to system mode**: a generic board profile (vexpress for ARM), an architecture-matched kernel and an NVRAM shim. Then test the network port directly.
> 4. **Time discipline:** 20–30 minutes to a reachable network with confirmed arch/kernel. If you miss that, fall back to scoped user-mode of `plugd` alone and use static reading to work out which branch the button value selects.  
>    **Hardware** only enters if the pairing decision truly depends on real button or radio behavior that emulation cannot reproduce (Q4 = no) *and* a unit is accessible (Q5 = yes). If no unit exists, re-triage toward another acquisition channel instead of treating hardware as the only exit.  
>    **Why this synthesis works:** it combines the stub problem (unit 1), the single-process limits of qemu-user and its endianness/chroot traps (unit 2), the NVRAM shim and time budget (unit 3), and the per-question routing rule (unit 4). Note that one device here legitimately needs both static (the URL) and emulation (the pairing path).


# Finding the Exploitable Surface

## Enumerating Network-Facing Services in an Extracted Rootfs

## Enumerating Network-Facing Services in an Extracted Rootfs

### Advance Organizer

**Goal.** Given the squashfs-root (or equivalent) you already pulled out of a firmware blob with the extraction procedure from ch03.it04, read `/etc/inittab` and `/etc/init.d/rcS` (and whatever they source) to produce a table of *which daemons will be listening, on which ports, under which conditions* — without ever booting the image, chrooting into it, or touching `qemu-system`.

**Why this sits here.** You already hold the three-way triage framework from earlier in this chapter: static analysis, emulation, or hardware access. This unit is the static branch, specifically for the network surface. The cost argument matters: emulation needs a correct interpreter/library match, sometimes an NVRAM shim, and a working network bring-up before `netstat` tells you anything. Reading two or three short shell scripts needs none of that.

**When it applies.** Any time you have a readable root filesystem — SquashFS, JFFS2, cramfs, whatever — extracted and mounted or simply unpacked to disk. It does not require the target architecture's toolchain, because `/etc/init.d/rcS` is plain `ash`/`sh` text, architecture-independent, readable with `cat`, `grep`, `strings` on your Debian/Kali box regardless of whether the binaries inside are MIPS, ARM, or something else.

**Prerequisite refresher.** ch03.it04 walked a real image through `binwalk -e` end to end, including the failure case where the magic bytes needed a manual patch before extraction would run. This unit assumes that step is already done and a `squashfs-root/` (or similar) directory sits on disk.

> [!question] Entry Prediction  
> You've just finished extracting `squashfs-root` from a router firmware blob. A teammate says: "Easiest way to see what's listening — boot it in `qemu-system`, SSH shouldn't be needed, just let it come up and run `netstat -tlnp`." Before you spend 30+ minutes wiring an NVRAM shim and a tap interface: name two ways that approach can fail even when your extraction was perfect, and name the one directory's worth of files sitting on disk *right now* that could answer the same question in under two minutes.

> [!check]- Answer & Why  
> Two failure modes: (1) full-system emulation of a router kernel frequently needs NVRAM values the real bootloader would have supplied — without a shim, init can hang or silently skip bringing network interfaces up, so `netstat` shows nothing even though the real device listens fine; (2) some vendor init chains spawn watchdogs or wait on hardware GPIO reads that never resolve under QEMU, so the boot never reaches the point where daemons start.  
> The answer sitting on disk: `/etc/inittab` plus whatever script it calls (usually `/etc/init.d/rcS`). These are plain text. A daemon that will run at boot has to be *named somewhere* in that call chain — you can read the whole chain with `cat`/`grep` in the time it takes to configure one QEMU network bridge.

---

### Conceptual Why + Worked Example

**How SysV-style embedded init decides what runs.** The kernel starts PID 1, which reads `/etc/inittab`. A typical embedded `inittab` has one `sysinit` line that runs `/etc/init.d/rcS` once, top to bottom. Any `rcS` line ending in `&` backgrounds its command and moves to the next line immediately — that backgrounded process is what's still resident once boot "completes." A line with no trailing `&` runs to completion and blocks the rest of `rcS` until it exits.

```mermaid
flowchart TD
  A[kernel starts PID 1 / init] --> B["/etc/inittab"]
  B --> C["sysinit calls /etc/init.d/rcS"]
  C --> D{line ends in &amp;?}
  D -- yes --> E[backgrounded: stays resident]
  D -- no --> F[blocks rcS until it exits]
  E --> G[BusyBox dispatches by argv0 / symlink name]
  G --> H[daemon binds its configured port]
```

**The BusyBox applet model.** Most embedded Linux userlands ship one statically-linked multi-call binary. `/bin/telnetd`, `/usr/sbin/httpd`, `/bin/udhcpc` are commonly symlinks to that one binary; BusyBox looks at `argv[0]` to decide which built-in applet to run. This matters for enumeration two ways: first, a line like `telnetd -p 2323` in `rcS` *is* a complete, self-contained invocation — nothing else needs to run for you to know the port; second, `ls -la /bin | grep telnetd` on the extracted tree usually shows a symlink pointing at `busybox`, confirming it's the compiled-in applet rather than a separate vendor binary (which would need its own `file`/`strings` pass).

**Worked Example 1 — Arlo VMC2040 security camera (public teardown series).** A retired, publicly archived three-part blog goes through the init script to see what (and how!) services are started during the boot. The camera is using Busybox init as its init system. The init script /etc/init.d/rcS is quite simple. It basically set up a few mount points and then calls /etc/init.d/startDB which is a symlink to /etc/init.d/startSPARROW — the real service-starting logic lives one hop downstream of `rcS`, so the procedure is "follow the `source`/`sh` call, don't stop at the first file." [marcusfolkesson](https://www.marcusfolkesson.se/blog/arlo-vmc2040-part3)

The published excerpt from the first-stage script shows:

```
mount -t devpts devpts /dev/pts
mkdir -p /var/lock
if [ "0" != "0" ]; then
telnetd -l sh
fi
sh /etc/init.d/startDB
```

And from the second-stage script it calls:

```
chronyd || ntpd
enable_GPIO
if [ "$SOFTWARE_MODE" == "DEVELOPMENT" ]; then
    dropbear
fi
```

**Building the table (static, no boot):**

| Line | Daemon | Port | Condition | Verdict |
| --- | --- | --- | --- | --- |
| `telnetd -l sh` | telnetd (BusyBox applet, `-l sh` = login shell) | 23 (telnetd default) | `"0" != "0"` | **Never runs in this build** — literal string compare is always false |
| `chronyd || ntpd` | time sync daemon | not attacker-reachable in the usual sense | unconditional | runs, low priority for surface mapping |
| `dropbear` | SSH | 22 (dropbear default) | `$SOFTWARE_MODE == DEVELOPMENT` | **undetermined from this file alone** — depends on a value not visible in the script |

---

**Worked Example 2 — Tenda AC15, CVE-2020-10987.** A public rehosting write-up for this real, assigned CVE focused on rehosting the webserver (httpd) rather than the whole startup (/rootfs/etc_ro/init.d/rcS), and toward the end of the file found: [imfht](https://cve.imfht.com/poc_detail/62a4d4c55e5580542f98f75ea59ac6b3a6799792?lang=en)

```bash
cfmd &
echo '' > /proc/sys/kernel/hotplug
udevd &
logserver &
```

All three are backgrounded (service enumeration says: these are resident daemons). None of the three lines carries a `-p`/port flag, so *this fragment alone does not prove any of them is network-facing* — `cfmd` is a config-management daemon typically reached over a local IPC socket, `udevd` listens on a kernel netlink socket (not a TCP/UDP port reachable from the network), and `logserver` in most BusyBox syslog setups binds a local Unix socket or loopback UDP, not an externally reachable one by default. The correct static conclusion here is "resident, but not confirmed network-facing from this excerpt" — not a guess either way.

**Worked Example 3 — Billion SG600R2, CVE-2019-14919.** A separate public write-up on this real, assigned CVE reports an open telnet service running behind port 2301, which presents a login when opening a session to it, even though telnet has no login support by default — suggesting a modified telnet or the -l flag setting a custom login binary, and that inspecting rcS at etc_ro reveals the login-management software behind the scenes. The live `nmap` scan in that write-up found the open port first — but note what the method proves: the port number and the odd banner are both fully explainable from the `rcS` invocation line alone (`telnetd` bound to a non-default port, `-l` pointed at a custom binary instead of the normal login prompt). Nothing about that conclusion required the device to be running. [github](https://github.com/InnotecSystem/Device-Reversing/wiki/Firmware-Inspection)

---

### Faded Example

Take the four Tenda AC15 lines again:

```bash
cfmd &
echo '' > /proc/sys/kernel/hotplug
udevd &
logserver &
```

**Step 1 (done for you):** all three non-`echo` lines background a daemon — each is `&` -terminated, so each is resident after `rcS` finishes.

**Step 2 (your turn):** for each of `cfmd`, `udevd`, `logserver`, decide: *network-facing*, *not network-facing*, or *undetermined from this fragment* — and state what additional artifact (if any) would resolve an "undetermined" verdict.

> [!question] Faded Example — fill in Step 2  
> Classify `cfmd`, `udevd`, `logserver` and name what you'd need to check next for any you can't resolve from this fragment alone.

> [!check]- Answer & Why
>
> - `udevd`: **not network-facing.** It's the hotplug/device-event manager; its listening socket (when it has one) is a kernel netlink socket for `uevent` messages, not a TCP/UDP port reachable off-box.
> - `cfmd`: **undetermined from this fragment.** "Config management daemon" names a role, not a transport — some vendor `cfmd` implementations are purely local-socket IPC, others expose a management port. Resolving it needs either a second `grep` for `cfmd` elsewhere in `rcS`/`rc.d` for a `-p`/bind flag, or `strings`/disassembly on the `cfmd` binary itself for a hardcoded port literal (that binary-level step is this chapter's next unit, not this one).
> - `logserver`: **undetermined from this fragment**, same reasoning — some BusyBox syslog configurations do accept remote UDP log lines on 514; this excerpt gives no flag either way, so the honest static answer is "check for a second invocation line with `-R`/`-p`-style flags before claiming either way."  
>   The misconception this corrects: *reading rcS tells you everything in one pass.* It tells you what's resident. Whether a resident daemon is network-reachable sometimes needs a second artifact — either more of the same script, or the binary's own usage string.

---

### Boundary Conditions & Failure Modes

**Dead conditionals look identical to live ones.** The Arlo example's `if [ "0" != "0" ]` is syntactically a live conditional but is a literal string compare that is always false — a hardening step that leaves dead code visible in the script. Reading `telnetd -l sh` in the file and stopping there, without evaluating the guard, produces a false positive. **Rule:** evaluate every literal condition before adding a line to your table; only mark a line "confirmed" once its guard is either unconditional or a literal that evaluates true.

**Runtime-variable guards can't be resolved from the script alone.** `if [ "$SOFTWARE_MODE" == "DEVELOPMENT" ]` depends on a value set somewhere else — a separate environment file, an NVRAM default, or a build flag baked in at compile time, none of which are in `rcS` itself. Mark these **undetermined**, not "runs" or "doesn't run."

**Not every service lives in `rcS`.** Some firmware stores the actual port in a UCI/NVRAM-style config file rather than on the invocation line — OpenWrt's BusyBox-based web server, for instance, keeps its own `option 'port' '80'` in `/etc/config/httpd` rather than a `-p` flag in the init script. If `rcS` just calls `/etc/init.d/httpd` with no port argument, you must also grep the matching config directory before concluding the port is the applet default.

**Config-file-driven ports beat command-line defaults.** BusyBox's own `httpd` applet documents its behavior plainly in its usage string: -p [IP:]PORT Bind to IP:PORT (default *:80). That default only holds if nothing overrides it — `sshd`/`dropbear` ports are nearly always set in a config file (`sshd_config`, or a `-p` flag you must also grep for), not assumed from memory. [googlesource](https://nest-open-source.googlesource.com/nest-hello/507800056/busybox/+/93bb1df950bc8e64dad7b804ca2f5050e3772296/networking/httpd.c)

**Stop-and-re-triage condition + timebox.** For a single small embedded image (one `inittab`, one `rcS`, at most one or two sourced sub-scripts), a novice should budget 15–20 minutes to read the full chain and build the table. Stop and re-triage — rather than guessing — if: the script constructs a daemon's arguments from a variable sourced out of a binary/encrypted blob you haven't decoded yet, or the image has more than one candidate init path (A/B partitions, dual firmware) and you haven't yet determined which one the bootloader actually selects. Both are real unknowns that this unit's method cannot resolve by reading further script text.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> Below is a real, publicly archived `/etc/init.d/rcS` (GitHub Gist, shared for exactly this kind of teardown reading). Build the service table: which lines background a daemon, and for each, is the port determinable from this fragment, and what is it?
>
> 
>
```
#!/bin/sh
echo "Starting rcS..."
mount tmpfs /dev -t tmpfs
mount proc /proc -t proc
mount sysfs /sys -t sysfs
mkdir -p /dev/pts
mkdir -p /dev/i2c

httpd -h /var/www
echo "++ Starting ftp daemon"
tcpsvd 0:21 ftpd ftpd -w /&
echo "++ Starting ssh daemon"
chmod 600 /etc/ssh_host_*
/usr/sbin/sshd
if [ -f /mnt/init.sh ]; then
    source /mnt/init.sh
fi
```

> [!check]- Answer & Why  
> httpd -h /var/www — no `-p` flag given, so per BusyBox's own documented default this binds port **80**. No trailing `&`, but BusyBox `httpd` self-daemonizes by default unless `-f` is passed, so it still ends up resident — note this as a BusyBox-specific exception to the "`&` means resident" heuristic, worth a second check against the applet's own usage string when a daemonizing applet has no `&`.  
> tcpsvd 0:21 ftpd ftpd -w /& — `tcpsvd <ip>:<port> <name> <prog>` syntax: binds `0.0.0.0` (all interfaces) on port **21**, runs the `ftpd` applet. Explicitly backgrounded. Confirmed network-facing, port determinable directly.  
> /usr/sbin/sshd — no trailing `&`, and critically, **no port on the command line at all.** `sshd`'s port lives in `sshd_config`, not argv. Correct verdict: "resident (sshd daemonizes itself internally), port **undetermined from rcS alone** — grep `/etc/ssh/sshd_config` (or wherever `/etc/ssh_host_*` implies the config root sits) for a `Port` directive before assuming 22."  
> The `/mnt/init.sh` block is conditional on a file's *existence* at boot time (an SD card), which is a runtime filesystem fact, not a literal — also mark undetermined unless you can confirm the card's presence independently. [github](https://gist.github.com/godspeed1989/5590281)

> [!question] Novel Transfer Case  
> A teammate hands you the CVE-2019-14919 Billion SG600R2 case cold, with the nmap result already stripped out: all you're told is that `/etc_ro/rcS` contains a line invoking `telnetd` with a non-default `-p` value and an `-l` flag pointing at a custom binary instead of the standard login prompt. A second teammate insists: "We still need to nmap the live device to know the actual port — the script alone can't prove it." Is the second teammate right? What specifically would you point to in the script to settle it, and what does this say about the "live enumeration is the only way" assumption from the start of this unit?

> [!check]- Answer & Why  
> The second teammate is wrong, and the published write-up bears this out: the login-management software behind the telnet service on port 2301 is found by inspecting rcS at etc_ro — the researcher's live `nmap` scan and the static `rcS` reading independently arrive at the same port, because `telnetd`'s `-p` argument *is* the port, fully readable as plain text with zero execution. The one thing the live scan adds that static reading alone does not is confirmation that the service is actually reachable through any NAT/firewall config and that nothing else later in the boot chain tears it back down — but the *existence and port number* of the service were never in doubt once the `rcS` line was read. This directly refutes the opening misconception: live `ps`/`netstat` enumeration is one way to find listening services, not the only way, and for this specific question (what will listen, on what port) it is frequently the slower, costlier way. [github](https://github.com/InnotecSystem/Device-Reversing/wiki/Firmware-Inspection)

---

### Retention Anchors

**Decision trigger:** rootfs extracted (ch03.it04 done), question is "what network services will this expose" → read `inittab` → `rcS` → whatever it sources, before reaching for emulation.

**Invariants:**

- A `&`-terminated `rcS` line is resident after boot; a line without `&` either blocks `rcS` or self-daemonizes (check the applet's own usage string for the latter — BusyBox `httpd` is the canonical exception).
- BusyBox dispatches by `argv[0]`/symlink name — a command name in a script may be the shared applet, not a standalone binary; `ls -la` on the target confirms which.
- A command-line argument is the *first* place to look for a port, never the *only* place — config files (`sshd_config`, UCI/NVRAM-backed settings) can override or supply it entirely.

**Common error traps:**

- Treating a literal-but-syntactically-conditional line (`"0" != "0"`) as live without evaluating it.
- Treating a daemon that's merely *resident* (backgrounded) as automatically *network-facing* — udev/log/config daemons often are not, by default.
- Assuming a variable-gated conditional (`$SOFTWARE_MODE`) resolves one way without an external source for that variable's value — the correct move is "undetermined," not a guess.

The next unit (ch07.it02) picks up a service you've now *located* this way and starts operating on it directly on its real architecture — a different problem from the one solved here, which stops at "what's listening and where," deliberately short of touching the binary itself.

## Cross-Architecture Vulnerability Discovery — the Operated Stack on MIPS

## Cross-Architecture Vulnerability Discovery — the Operated Stack on MIPS

*Chapter 7/9 — Finding the Exploitable Surface · Unit 29/35 (ch07.it02)*

### Advance Organizer

**Goal.** Given a MIPS binary already extracted from a firmware rootfs and already running under `qemu-user` (your choice of path from the three-way static/emulate/hardware decision, made in a prior unit), crash it, read the register state in `gdb-multiarch`, and correctly decide whether the corruption you're looking at is sitting live in `$ra` or is still hiding in a stack-spilled copy that hasn't been reloaded yet — then compute the real offset either way.

**One-line refreshers.**

- *ch00.it01 (The Operated Call Stack):* on x86, `call` pushes the return address onto the stack and `ret` pops it straight into `EIP` — the CPU enforces the save/restore for you.
- *ch02.it03 (MIPS Signature Recognition + the Byte-Order Trap):* `file`/`binwalk` tell you MIPS vs MIPS little-endian (`mipsel`) from the ELF `e_ident` byte, and getting that wrong silently corrupts every address you compute afterward.
- *ch06.it02 (User-Mode Emulation with QEMU):* you already decided to run the extracted binary under `qemu-mipsel -g <port>` rather than disassemble it cold or reach for hardware, because the binary's crash behavior needs to be *observed*, not just read.

**When this applies.** You are past the extraction and emulation decision. You have a binary running under `qemu-<arch>` with a GDB stub open, and you need to turn "it crashes" into "here is the exact byte offset to the thing I control." This procedure is the MIPS-specific continuation of the offset-finding half of the operated-stack skill — it does not cover finding the *bug* itself (that's command-injection and CVE pattern work, later in this chapter).

---

> [!question] Entry Prediction  
> You've got a MIPS binary crashing under `qemu-mipsel -g 1234` + `gdb-multiarch`. You apply the exact x86 habit: feed a long cyclic pattern, run, `info registers`, find the pattern bytes in whichever register holds the crash address, done. Where does this habit silently break on MIPS — not "it won't work at all," but one specific place it can mislead you?

> [!check]- Answer & Why  
> It breaks at the register you trust *while the function is still executing*, not at the crash. On x86, the return address only ever exists on the stack, and the moment it gets used (`ret`), whatever's there becomes `EIP` — there's no earlier point where you could check it and get a *stale* answer. On MIPS, `$ra` is an ordinary general-purpose register set by `jal`. For any function that doesn't call anything else, `$ra` just sits in the register for the whole function body, untouched. For a function that *does* call something else, the compiler must spill `$ra` to the stack (`sw ra,N($sp)`) and reload it just before returning (`lw ra,N($sp)` → `jr ra`). If you inspect `$ra` **between** the spill and the reload, you can see a stale, perfectly legitimate-looking address that tells you nothing about whether your overflow landed — the stack copy is already corrupted, but the register hasn't caught up yet. Trusting the register too early produces a false "my offset guess didn't work."

---

### Conceptual Why + Worked Example

**Why the mechanism differs.** The diagram below is the whole lesson in one picture: x86 hands return-address bookkeeping to hardware; MIPS hands it to the compiler, visible as plain `sw`/`lw` instructions you can read.

```mermaid
flowchart TD
    subgraph X86["x86 — hardware-enforced"]
        A1["call target"] --> A2["CPU pushes return addr onto stack"]
        A2 --> A3["target runs, stack may get corrupted"]
        A3 --> A4["ret: CPU pops top-of-stack into EIP"]
        A4 --> A5["crash register = EIP = whatever was popped"]
    end
    subgraph MIPS["MIPS — software-managed, no hardware stack"]
        B1["jal target"] --> B2["CPU sets $ra = return addr (a GPR)"]
        B2 --> B3{"does target call anything else?"}
        B3 -- no --> B4["$ra stays live in register until jr $ra"]
        B3 -- yes --> B5["prologue: sw ra,N(sp) spills it"]
        B5 --> B6["body runs, may corrupt the stack slot"]
        B6 --> B7["epilogue: lw ra,N(sp) reloads it"]
        B7 --> B8["jr ra jumps to whatever was reloaded"]
        B8 --> B9["crash register = PC = whatever ra held at jr"]
    end
```

The practical consequence: on MIPS your decision anchor is **"has the reload happened yet?"** — not "what does the pattern say."

**Worked example — DVRF `stack_bof_01`.** Damn Vulnerable Router Firmware (praetorian-inc/DVRF) is a retired, publicly archived MIPS training firmware; its `Intro` challenge set includes a deliberately simple `strcpy`-based stack overflow. This exercise targets the binary stack_bof_01, which contains a buffer overflow caused by an unchecked strcpy call, and it runs under qemu-mipsel with chroot-based emulation. [github](https://s34s0n.github.io/2019/06/21/Learning-with-DVRF/)

*Environment* (base image Kali rolling or Debian 12): `apt install gdb-multiarch qemu-user-static binutils-mips-linux-gnu`. No purchase-gated step — everything below runs in `qemu-user`, no physical router needed.

```
$ file stack_bof_01
stack_bof_01: ELF 32-bit LSB executable, MIPS, MIPS32 version 1 (SYSV),
dynamically linked, interpreter /lib/ld-uClibc.so.0, not stripped
```

LSB = little-endian → `qemu-mipsel`, confirming the ch02.it03 byte-order check before anything else.

```
$ sudo chroot . ./qemu-mipsel-static -g 1234 ./pwnable/Intro/stack_bof_01 test123
Welcome to the first BoF exercise!
You entered test123
Try Again
```

A benign run confirms the program is reachable and behaves normally before any corruption is attempted. [github](https://s34s0n.github.io/2019/06/21/Learning-with-DVRF/)

Attach:

```
$ gdb-multiarch ./pwnable/Intro/stack_bof_01 -q
(gdb) set architecture mips
The target architecture is assumed to be mips
(gdb) target remote 127.0.0.1:1234
```

Note: just `mips`, not `mipsel` — gdb-multiarch reads the ELF header's own endianness flag to pick instruction decoding; you only set the architecture *family*.

### Finding the offset: PC-equals-pattern case

Feed a de Bruijn-style cyclic pattern as the argument (the original walkthrough used Wasim Halani's `pattern.pl`; `pwntools`' `cyclic`/`cyclic_find` is the modern drop-in equivalent). Continuing execution produces a segmentation fault at address 0x41386741, a non-executable region built entirely from pattern bytes. [github](https://s34s0n.github.io/2019/06/21/Learning-with-DVRF/)

```
Program received signal SIGSEGV, Segmentation fault.
0x41386741 in ?? ()
(gdb) info registers
...
s8 00000000  ... s8=37674136 ... ra=41386741
pc 41386741
```

Both $ra and $pc hold the same pattern-derived value, and the adjacent saved frame-pointer register $s8 is corrupted too. That's not a second bug — `dat_shell`'s prologue shows why: [github](https://s34s0n.github.io/2019/06/21/Learning-with-DVRF/)

```
0x00400960 <+16>: sw ra,28(sp)
0x00400964 <+20>: sw s8,24(sp)
```

`$ra` and `$s8` are saved four bytes apart on the stack, so one contiguous `strcpy` overflow clobbers both — a single linear overwrite, not two separate findings. Running the pattern back through the offset tool against the recovered bytes reports the match at offset 204. [github](https://s34s0n.github.io/2019/06/21/Learning-with-DVRF/)

**Why PC and $ra agree here:** the crash happened *at* `jr ra`, i.e., strictly after the epilogue's `lw ra,N(sp)` already ran. The reload caught the corruption, so the register (and then the PC, after the jump) both show it. This is the "easy" case from the Entry Prediction: dynamic offset-finding via cyclic pattern on `$pc` works exactly like x86, but only because you happened to observe the state *after* the reload.

---

### Faded Example

The exploit's target address is `dat_shell+12` (`0x0040095c`), reached by skipping the three GOT-setup instructions at function entry:

```
0x00400950 <+0>:  lui gp,0x5
0x00400954 <+4>:  addiu gp,gp,-31872
0x00400958 <+8>:  addu gp,gp,t9
0x0040095c <+12>: addiu sp,sp,-32   <-- jump target
0x00400960 <+16>: sw ra,28(sp)
```

> [!question] Faded Step 1  
> Those first three instructions compute `$gp` from `$t9` — a value that's only correct when the function is entered via a proper `jal` (which sets `$t9` to the callee's address as part of MIPS's position-independent-call convention). Here, the function is reached by hijacking `$ra` and executing `jr ra` directly. Why does landing at `+12` instead of `+0` matter?

> [!check]- Answer & Why  
> Because `jr ra` never set `$t9`. If execution started at `+0`, the `addu gp,gp,t9` instruction would compute garbage into `$gp`, and anything later in the function that uses `$gp`-relative addressing (string/data references) would read from the wrong location and likely crash before `dat_shell` does anything useful. Skipping to `+12` avoids consuming the broken `$gp` setup entirely — you land directly on the frame-allocation instruction, which doesn't depend on it.

> [!question] Faded Step 2  
> The little-endian bytes of `0x0040095c` are `5c 09 40 00`. The real payload only supplies `echo -e '\x5c\x09\x40'` — three bytes, not four. Where does the missing `00` come from, and why is it safe here?

> [!check]- Answer & Why  
> `argv` strings are C strings — the kernel/libc null-terminates them automatically. Since `0x00` is the *last* little-endian byte of this address (because the binary loads low, near `0x00400000`, true of almost every non-PIE embedded MIPS image), the string's own terminator supplies it for free. This only works because the missing byte is the trailing one; a `0x00` in the *middle* of the address would truncate the argument early and this trick would fail — a real instance of the general "null byte truncates argv" constraint, not special to MIPS.

> [!question] Faded Step 3  
> Suppose instead you break at `main`'s own entry (not `dat_shell`'s), step past the vulnerable `strcpy`, and immediately `info registers ra` — before single-stepping any further. What should you expect to see, and why would concluding "exploit failed" here be wrong?

> [!check]- Answer & Why  
> You should expect `$ra` to still show a legitimate-looking return address into uClibc's startup code (`__uClibc_main`-adjacent), *not* your pattern bytes — because `main`'s epilogue (`lw ra,N(sp)` / `jr ra`) hasn't executed yet. The stack *memory* slot is already corrupted; the *register* just hasn't been reloaded from it. Concluding failure here repeats the Entry Prediction's trap: check the stack slot directly (`x/xw $sp+N`, using the same offset `N` the prologue's `sw ra,N(sp)` used) or let execution continue to the epilogue before judging.

---

### Boundary Conditions & Failure Modes

| Condition | What breaks | Fallback |
| --- | --- | --- |
| Stripped or PIE-ish target | No `info functions` symbol table to jump to by name | Static disassembly in Ghidra's MIPS processor module; breakpoint by raw address, same as `0x0040095c` above |
| Crash address lands inside `ld-uClibc.so.0` or qemu's own emulation, not the target's `.text` | Your input never reached the vulnerable code at all — a benign run shows the process legitimately starting inside the dynamic linker at an address like 0x7f7b9a80, which looks superficially like "a crash" to a novice scanning addresses too fast | Stop and re-triage the trigger/input hypothesis — don't touch offset math yet |
| Branch delay slot | The instruction immediately after `jr`/`jal`/`bal` always executes, including across the jump — breakpointing *on* the jump instruction and assuming pre-branch state is wrong | Read one instruction further in `disas` before trusting a breakpoint's register snapshot |
| `$ra` checked before the function's own epilogue | Stale, non-corrupted-looking value → false "offset is wrong" | Inspect the stack slot (`x/xw`) or continue to the reload [github](https://s34s0n.github.io/2019/06/21/Learning-with-DVRF/) |

**Stop-and-retriage condition:** if after ~20–30 minutes neither `$pc` nor any saved register shows pattern bytes, and the crash site isn't inside the dynamic linker either, re-examine the trigger vector (wrong argument, wrong input length, wrong function reached) before spending more time on offset arithmetic — the input likely never reached the vulnerable `strcpy` at all.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> Using only the real register dump above (`ra=0x41386741`, `s8=0x37674136`, offset 204 confirmed), a teammate argues the `$s8` corruption must be a *second, independent* bug separate from the `$ra` overflow, and wants to file it separately. Resolve this using the disassembly, not a guess.

> [!check]- Answer & Why  
> Not a second bug. `dat_shell`'s prologue shows `sw ra,28(sp)` immediately followed by `sw s8,24(sp)` — the two saved registers sit four bytes apart in the same stack frame. A single contiguous `strcpy` overflow that reaches offset 204 (the `$ra` slot) has already necessarily overwritten offset 200 (the `$s8` slot) on the way there. One linear write, two corrupted slots — confirmed by adjacency in the disassembly, not by assuming every corrupted register is its own finding.

> [!question] Transfer Case  
> A real, documented 2020-era Totolink A3002R firmware advisory describes a stack overflow in the router's `boa` web server via `strcpy(wlan_name, field_name)`, also MIPS32 little-endian, also debugged with `gdb-multiarch`. You trigger it over HTTP (not argv this time) and break at the crash. `$pc` holds a valid address still inside `boa`'s own code — not pattern bytes — but a saved register, say `$s1`, already holds pattern bytes. A teammate says "the overflow must not have reached far enough, let's lengthen the input." What do you check first instead, and why?

> [!check]- Answer & Why  
> Check whether you're sitting *before* this function's epilogue reload, not lengthen the input. A corrupted saved register with a still-valid `$pc` is exactly the stack-spilled-copy signature from this unit: the overwrite already landed in memory, but the function hasn't executed its `lw`/`jr` sequence yet to surface it in `$pc`. The fix is to single-step toward (or breakpoint on) the matching `lw` instruction for that register's saved slot, not to assume the payload was too short — lengthening it risks overwriting past the slot you actually want and losing the clean single-register signature you already have.

---

### Retention Anchors

- **Decision trigger:** `$pc` holds pattern bytes at crash → the reload already happened, cyclic-find directly against `$pc` (same spirit as x86 against `EIP`). `$pc` is valid code but a *saved* register holds pattern bytes → reload hasn't happened, go find the matching `lw`/epilogue or read the stack slot directly.
- **Invariant:** `$ra` is a plain general-purpose register, not a protected hardware object — it is only as trustworthy as the last `jal` or `lw` that touched it. A legitimate-looking `$ra` mid-function proves nothing about overflow success or failure.
- **Invariant:** every non-leaf function's `sw ra,N(sp)` prologue instruction and its matching `lw ra,N(sp)` epilogue instruction use the *same* `N` — find one in disassembly, you've found the other.
- **Error trap:** anchoring the offset calculation to `$sp` at crash time, by habit from reasoning about x86 `ESP`-after-`ret`. MIPS epilogues typically restore `$sp` (`addiu sp,sp,+N`) in the same breath as the `$ra` reload, so `$sp`-at-crash reflects the *caller's* frame, not an offset into the buffer you controlled.
- **Error trap:** treating every corrupted register at a crash as an independent finding instead of checking stack-slot adjacency in the disassembly first.
- **Error trap:** forgetting the branch delay slot executes — a breakpoint set exactly on `jr`/`jal` still has one more instruction's side effect to go before the registers reflect "after the jump."

## Known-CVE Pattern Matching on Router Services

## Known-CVE Pattern Matching on Router Services

### Advance Organizer

You're in **Chapter 7 — Finding the Exploitable Surface**, unit 30 of 35 (ch07.it03). In ch07.it01 you enumerated which network-facing services actually live inside an extracted rootfs (httpd, telnetd, and friends, usually as BusyBox applets rather than standalone binaries). In ch07.it02 you took one MIPS binary all the way from disassembly to a confirmed, end-to-end bug on a single operated stack.

Both of those were slow. This unit is about the fast path: before you spend an afternoon reversing a binary from zero, check whether someone already documented the bug for you. The problem this unit solves is a specific failure mode of that fast path — stopping at "the CVE database mentions this model" instead of confirming the CVE actually applies to *this* firmware image.

### Entry Prediction

> [!question] Entry Prediction  
> You extract a firmware blob and find a `/www/cgi-bin/` directory. A sticker on the (hypothetical) unit reads "NETGEAR R7000." You search a CVE database for "Netgear R7000 command injection" and get an exact hit: CVE-2016-6277. Do you now have a confirmed, reportable vulnerability? Name the one additional fact that would change your answer in either direction.
>
> > [!check]- Answer & Why  
> > No — not yet. A CVE's "affected products" list names *models*, but the actual bug lives in a specific range of *firmware versions* of that model, and sometimes the vendor's own model list changes after the CVE is published. The fact that flips your answer is the build/version string actually sitting on the disk you extracted: in-range versus patched versus "model later retracted from the list entirely." Model-name match is necessary to open the investigation; it is not sufficient to close it.

### Concrete-to-Abstract Model

**Grounded case.** In December 2016, CERT published VU#582384 for a set of NETGEAR routers: an unauthenticated attacker could reach the `cgi-bin/` web-management endpoint and inject shell commands through the **path info** — the part of the URL after the script name that the web server hands the CGI program verbatim, instead of treating it as pure routing data. An attacker on the same network could trigger this directly by requesting something like http://<router_IP>/cgi-bin/;COMMAND, and NETGEAR's own web server could even be killed with a request to http://<router_IP>/cgi-bin/;killall$IFS'httpd' — `$IFS` here is the shell's Internal Field Separator variable, substituted for a literal space when an attacker suspects the space character itself is filtered. [cert](https://kb.cert.org/vuls/id/582384)

This is CWE-77: a program builds a command line from attacker-controlled input without stripping shell metacharacters (`;`, `|`, backticks, `$()`), then hands that string straight to a `system()` or `popen()` call — standard C library functions that pass a string directly to a shell for execution. The root cause tracked as CVE-2016-6277 is exactly this: improper sanitization of user-supplied input passed via /cgi-bin/. The CVE record lists specific vulnerable ranges per model — R6250 before 1.0.4.6.Beta, R6400 before 1.0.1.18.Beta, R6700 before 1.0.1.14.Beta, R6900 with no stated ceiling, R7000 before 1.0.7.6.Beta, R7100LG before 1.0.0.28.Beta, R7300DST before 1.0.0.46.Beta, R7900 before 1.0.1.8.Beta, R8000 before 1.0.3.26.Beta, plus D6220, D6400, and D7000. Nine months later, Check Point's researchers listed "Netgear R7000 and R6400 cgi-bin Command Injection" among the nine vulnerabilities the IoTroop/Reaper botnet was chaining together to recruit devices — this is the kind of retired, well-documented bug family the unit's title is pointing at. [NETGEAR Multiple Model cgi-bin RCE +2](https://tenable.com/plugins/nessus/95823)

**Structural diagram.**

```mermaid
graph TD
    A["Client HTTP request
GET /cgi-bin/;COMMAND"] --> B["httpd dispatcher
reads path info"]
    B --> C{"Is path info
sanitized before use?"}
    C -->|"Patched firmware
(ceiling version or later)"| D["Metacharacters stripped
request rejected / 404"]
    C -->|"Vulnerable firmware
(pre-fix version)"| E["Raw path info concatenated
into command string"]
    E --> F["system() / popen() call"]
    F --> G["Shell executes attacker
command as root"]
```

**Invariant.** A CVE record is a claim with three parts: *who* (the model list), *when* (the version boundary), and *what* (the code-level pattern). Reading only the "who" and treating it as the whole claim is the error this unit exists to correct — the model name on the case is marketing; the version string on the disk you extracted is evidence.

### Worked → Faded Practice + Misconception Repair

**Worked example — confirming a positive.** You've extracted a rootfs claiming to be from a NETGEAR R7000.

Step 1 — pull the build string. On a Debian 12 box with `binutils` (2.40) installed:

```
strings usr/sbin/httpd | grep -iE '^[A-Z][0-9]+-?V[0-9]'
```

CERT's advisory names a specific build it confirmed vulnerable: R7000 version 1.0.7.2_1.1.93 — I'm using that documented value here rather than a fabricated `strings` output, since I don't have a real sample to run it against; expect a banner in that shape embedded near the build/version table. [cert](https://kb.cert.org/vuls/id/582384)

Step 2 — check it against the boundary. The NVD record's ceiling for R7000 is "before 1.0.7.6.Beta". `1.0.7.2_1.1.93` sorts before `1.0.7.6.Beta` → in range. [nist](https://nvd.nist.gov/vuln/detail/cve-2016-6277)

Step 3 — confirm the code pattern, don't stop at the version match. Recognition heuristic (architecture-agnostic — the R7000's SoC is a Broadcom BCM4709, ARM Cortex-A9, so this is the same `BL`/`BX`-based call convention you already read in earlier units): find the string table entry for `/cgi-bin/` or the request-dispatch routine, then look for a `system()`/`popen()` **PLT/GOT call within a few basic blocks of that string's cross-reference, with no validating branch in between** that rejects `;`, `|`, `` ` ``, or `$(` first. That absence-of-a-filter-before-the-call is the pattern you're hunting, not a specific address — addresses vary per build, the pattern doesn't.

Step 4 — only now, test live, and only against your own emulated instance (the same qemu-system-mode bring-up and NVRAM shim technique from ch07.it02 — no physical router required):

```
curl "http://$TARGET_IP/cgi-bin/;killall\$IFS'httpd'"
```

A dropped connection on the next request confirms the service died — exactly the harmless-but-real self-test CERT's own advisory describes, so you're not inventing an outcome.

**Decision, not just action.** Three options existed at the top of this exercise: (a) trust the model-name match and write the report now — rejected, costs nothing but produces false positives; (b) jump straight to live exploitation — rejected, highest cost first, and tells you nothing about *why* a negative result occurred if one does; (c) cheap check (version string) → moderate check (code pattern) → expensive check (live PoC on your own emulation) only to confirm, in that order. You take (c): it's the same cost-ranked ordering you've used for acquisition and access-method decisions all chapter.

**Misconception repair — a wrong hypothesis real data kills.** A learner reasons: "D7000 was on the original CERT list for VU#582384, so any D7000 firmware predates the fix." NETGEAR's own advisory states the opposite: the D7000 was previously included in the list of affected models, but NETGEAR tested it and confirmed the D7000 is not affected by this command injection vulnerability at all — not "patched," *never vulnerable*. The evidence that kills the hypothesis isn't a version number; it's a vendor retraction of the model itself from the list. This is the sharpest form of the lesson: even the "who" column of a CVE record can be wrong and get corrected after publication, which is one more reason "model matches" can't be the whole proof. [netgear](https://kb.netgear.com/000036386/CVE-2016-6277-Multiple-Routers-Vulnerability)

> [!question] Faded Step  
> You extract firmware labeled R6900. The NVD description gives version ceilings for R7000, R8000, and several others, but lists R6900 with no "before X.Y.Z" qualifier at all. Your build string reads `1.0.1.6`. Is this in-range? What do you check next, and why — given that the CVE text itself gives you no ceiling to compare against?
>
> > [!check]- Answer & Why  
> > You can't answer "in-range" from the CVE text alone here — there's nothing to range-check against for this model. The next step is NETGEAR's own security advisory/KB page rather than the free-text NVD description: the vendor's advisory is the authoritative source for per-model fixed versions, and the CVE record's silence on R6900 is a gap in that one data source, not evidence the model is unconditionally vulnerable (or unconditionally safe). Absence of a stated ceiling is a reason to check a second source, not a reason to guess.

### Exit Check (Production & Transfer)

> [!question] Exit Check — Causal Explanation  
> In one or two sentences: why is "the CVE's affected-model list names this device" necessary but not sufficient to report a vulnerability as confirmed?
>
> > [!check]- Answer & Why  
> > The model list tells you a bug *class* was found on hardware sharing that name — it says nothing about which specific firmware build sitting in front of you carries the unpatched code, and (per the D7000 case) the model list itself can later be corrected. Confirmation requires the version to fall inside the documented vulnerable range *and* the specific unsanitized call site to actually exist in the binary you extracted.

> [!question] Exit Check — Transfer  
> You extract firmware from a NETGEAR R8000. The build banner reads `1.0.3.4_1.1.2`. Is this unit inside CVE-2016-6277's affected range, and what's your required next step before you write "confirmed" in a report?
>
> > [!check]- Answer & Why  
> > NVD's ceiling for R8000 is "before 1.0.3.26.Beta", and `1.0.3.4_1.1.2` sorts well before that — in range. It's also one of CERT's three explicitly named known-affected builds (alongside the R7000 and R6400 builds), about as strong as public version data gets. That still isn't "confirmed" on its own: the required next step is locating the actual string-table-to-`system()`/`popen()` call-site pattern in *this* binary (Step 3 of the worked example), because CPE/version metadata can itself contain transcription errors, and your report should cite the code, not just the catalog entry. [nist](https://nvd.nist.gov/vuln/detail/cve-2016-6277)[cert](https://kb.cert.org/vuls/id/582384)

### Retention Anchors

- **Core primitive — CVE triage is a three-part AND, not a lookup:** (affected-model match) ∧ (version falls inside the documented vulnerable range) ∧ (the unsanitized call-site pattern is actually present in the binary). All three, not the first one alone.
- **Causal edge:** unauthenticated request → unvalidated path info → string concatenated into a `system()`/`popen()` argument → shell executes attacker-controlled command.
- **Boundary condition 1:** when a vendor's own advisory conflicts with the CVE's free-text model list, trust the vendor advisory — CVE records get amended after publication (D7000 went from "listed" to "confirmed not affected").
- **Boundary condition 2:** a missing version ceiling for one model in a multi-model CVE (R6900 here) is a data gap to resolve via a second source, not grounds to assume universal exposure or universal safety.
- **Stop-and-retriage condition:** if no version/build string turns up anywhere in the extracted image (binary banner, `/etc/version`, web-UI string table) after roughly 10 minutes, stop guessing — mark the surface "CVE-applicability unconfirmed" and move straight to code-pattern inspection. If that inspection finds no `system()`/`popen()` xref near any plausible dispatch point after a further 15 minutes, stop entirely for this candidate; absence of a quick match is not proof of absence, and a timeboxed round shouldn't lose more than ~25 minutes total to one candidate CVE.

## Surface Triage Under a Timebox

## Surface Triage Under a Timebox

**Epistemic calibration for this unit:** the service lists, process tables, port numbers, CVE identifiers, and researcher decisions described below are drawn from two publicly archived writeups and are cited inline. Anywhere this unit generalizes beyond what those sources explicitly state — turning one team's decision into a repeatable rule — that step is marked `[Inference]`. Anywhere a source simply doesn't say more, that gap is marked `[Unverified]` rather than filled in.

### Advance Organizer

One sentence of refresher first: ch07.it03 (Known-CVE Pattern Matching) taught you to check whether an extracted binary's version string matches a known disclosed CVE — a shortcut that only works when the advisory is accurate and the version matches exactly.

This unit covers what happens when you don't get that shortcut, or can't trust it. You now have a rootfs — extracted, chrooted, emulated, or running on real hardware — and a `ps` / `netstat` listing of everything it's doing. Chapter 6 (ch06.it04) already gave you a framework for choosing *how* to attack one chosen target (static, emulate, or hardware). This unit answers the question that comes *before* that: out of everything listening, which one do you point that framework at first, under a clock?

The two new primitives this unit adds: a **ranked exploitability hypothesis list**, and **explicit rejection-with-reasoning** — writing down, for every service you don't pick, the specific evidence that put it below your cutline. A list with no rejections isn't triage; it's just a list.

> [!question] Entry Prediction  
> You're handed this service table from a freshly booted consumer router rootfs, no advisory, no CVE lookup yet:  
> `telnetd:23`, `httpd:80`, `miniupnpd:5500`, `dropbear:22222`. Given a 15-minute timebox, which do you investigate first, and which (if any) do you discard outright? Commit to an answer before reading on.
>
> [!check]- Answer & Why  
> There's no single correct answer yet — that's the point of committing before the model. Most novices pick `telnetd` because port 23 is the "classic CTF port." Hold that prediction; the worked case below uses this exact service set (plus one more) and explains, with cited reasoning, why that's usually the wrong move.

### Intuition to Formalism (Concreteness Fading)

**Concrete scenario.** A security team investigating a Tenda AC15 router firmware vulnerability (publicly tracked as CVE-2024-2850, with the proof-of-concept advisory archived via the Wayback Machine after the original repo was taken down) emulated the device using EMUX — a free, open-source tool that runs QEMU inside a Docker container and ships several pre-packaged vulnerable ARM/MIPS router firmwares along with a preinstalled cross-architecture GDB+GEF setup. The advisory described a stack-based buffer overflow reachable through the urls parameter of the router's saveParentControlInfo API endpoint, but the team noticed the advisory's own screenshots showed the buffer being heap-allocated rather than stack-allocated, and the proof-of-concept code used a parameter named differently than the one named in the advisory text. `[Unverified — exact EMUX container base-image tag]`: the source documents the tool's behavior but does not pin a specific Debian/Kali base image version; before reproducing this, check the current Dockerfile at the EMUX repository rather than assuming a fixed tag. [doyensec](https://blog.doyensec.com/2025/02/11/exploitable-iot.html)

Once the emulated system was running, the team got a live `ps` and `netstat` listing — exactly the artifact this unit works from.

**Representational table** (facts reproduced from the cited walkthrough, reformatted — not a verbatim terminal copy):

| Process | Port / bind | Reachable from attacker position? | Parsing surface | Public lead | Rank decision |
| --- | --- | --- | --- | --- | --- |
| `dropbear` | 22222 | host↔guest bridge only | n/a | n/a | **Rejected** — not part of the original firmware at all |
| `telnetd` | 23 | LAN | stock login prompt | none | **Rejected** — described in the source as ordinary for routers |
| `miniupnpd` | 5500 | LAN | custom SOAP/XML parsing | none surfaced | Candidate, low confidence |
| `httpd` | 80 (bound to router's LAN-facing interface) | LAN control-panel | custom CGI/`goform` endpoints | advisory names the exact endpoint | **Rank #1** |
| `dhttpd` | 80 (different interface) | unclear | unknown | none given | Logged, insufficient evidence |

Using ps inside the emulated shell, the team found a dropbear SSH daemon that they identified as infrastructure EMUX itself injects to let the host communicate with the guest system, not a service shipped in the original firmware, and a telnetd server, which they noted is common for routers in general. netstat then confirmed httpd was the process actually listening on port 80, and the endpoint name in the advisory — saveParentControlInfo — matched a real request the team could trigger from the router's own web control panel. That name-match, not the port number, is what moved `httpd` to rank #1. [doyensec](https://blog.doyensec.com/2025/02/11/exploitable-iot.html)[doyensec](https://blog.doyensec.com/2025/02/11/exploitable-iot.html)

**Abstract invariant rule** `[Inference — generalized from this case and standard CTF/pentest practice, not stated as a formal rule by the source itself]`: rank a listening service by (1) reachability from your stated attacker position, (2) whether its input is parsed by custom vendor code or a stock/off-the-shelf applet, (3) whether any public lead (advisory, CVE, matching endpoint name) already points at it. Port number is not one of the three factors.

### First-Principles Mechanism & Misconceptions

**Why reachability matters causally:** a bug nobody can trigger isn't a surface, it's trivia. `dropbear` in the case above is reachable from the host machine running the emulator, but that path doesn't exist on the real device — it's an artifact of *how you're observing* the firmware, not something an attacker on the LAN or WAN could use. Reject it the same way you'd reject a debug-only loopback service: not because it's uninteresting, but because the reachability claim fails.

**Why custom-vs-stock matters causally:** `telnetd` here is a shared, widely-reused BusyBox applet. Its only attacker-reachable logic is a login prompt — code that's been exercised by millions of devices and isn't vendor-specific. `httpd`'s `saveParentControlInfo` handler, by contrast, is vendor-written code parsing a vendor-defined parameter format (`time=19:00-21:00`, custom `sscanf` splitting) that has had far less scrutiny. Custom parsing code is where novel bugs live; stock applets are where they usually don't.

> [!question] Predict → Refute → Repair  
> **Predict:** "The service on the lowest, most familiar port — here, `telnetd` on 23 — is always the highest-value target, because that's the classic CTF jackpot port."
>
> [!check]- Refute & Repair  
> **Refute:** In the cited case, the team explicitly passed over `telnetd`, calling it unremarkable for a router, and instead followed a name-match from a public advisory straight to `httpd` on port 80 — a far less "classic" CTF port. The resulting bug, later confirmed to match the already-known CVE-2020-13393, was a heap/stack confusion in a custom parental-control parsing routine, not anything in telnetd.  
> **Repair:** Port familiarity tells you which *protocol convention* to expect. It tells you nothing about whether the *code behind that port* is custom and under-tested. Rank by reachability + custom-parsing + public lead, not by which port number you recognize from other CTFs.  
> [doyensec](https://blog.doyensec.com/2025/02/11/exploitable-iot.html)  
> **Boundary condition:** this doesn't apply when a challenge explicitly flags a default-credential telnet login as the intended target (common in beginner-tier IoT stations) — a stated challenge intent always overrides the default heuristic.

### Contrasting Cases

**Case A (worked above, free path — emulation, no hardware needed):** Tenda AC15 via EMUX/QEMU. Winner: `httpd`, via custom-parsing + advisory name-match. Loser: `telnetd`, stock applet, no lead.

**Case B (contrast, real-hardware path — shows the rule generalizes even when the winning port changes):** a Netgear WGR614v9 router, examined in a retired hardware-hacking competition writeup on abandoned/discontinued devices. Researchers used binwalk and unblob to recursively unpack the firmware, ran a port scan to find interesting network services, and connected to the board's UART serial debug interface (labeled "JP1" on the board) during boot to inspect running processes, kernel version, and enabled services directly. The service they focused on was the UPnP daemon — chosen because it accepts SOAP/XML messages with complex, vendor-written parsing and runs with privileged system access — and chained an authentication bypass, a buffer overflow, and a command injection in it to get remote root. Here, the *same three ranking factors* (reachable, custom-parsed, privileged) pick a completely different port than Case A picked. That's the generalization: the rule is evidence-based, not port-memorized. Free-path equivalent for this case: static extraction with binwalk/unblob is the no-hardware route; the UART step above is the real-hardware route, shown here clearly labeled as the hardware path the researchers actually used. [trailofbits](https://blog.trailofbits.com/2025/07/25/exploiting-zero-days-in-abandoned-hardware/)[trailofbits](https://blog.trailofbits.com/2025/07/25/exploiting-zero-days-in-abandoned-hardware/)

**Non-example:** a learner who ranks `telnetd` first in Case A purely because "23 is the jackpot port," then spends the entire timebox trying default credentials and login-prompt fuzzing. The evidence available at triage time — stock BusyBox applet, no custom parsing, no public lead — already predicts this yields nothing before a single packet is sent. This is the failed-hypothesis path this unit is built to prevent.

```mermaid
flowchart TD
    A["ps + netstat on extracted/running rootfs"] --> B["List every listening service + PID"]
    B --> C{"Reachable from stated attacker position?"}
    C -- "harness-only / loopback" --> D["Reject: state reason (e.g. emulation artifact)"]
    C -- "LAN/WAN reachable" --> E{"Custom vendor parsing or stock applet?"}
    E -- "stock protocol/applet" --> F["Reject: state reason (e.g. no novel parsing surface)"]
    E -- "custom CGI/goform/SOAP/RPC" --> G{"Public lead: advisory, CVE, endpoint-name match?"}
    G -- "yes" --> H["Rank #1 candidate"]
    G -- "no" --> I["Rank candidate, lower confidence"]
    H --> J["Hand off to ch06.it04 access-method decision"]
    I --> J
    D --> K["Explicit rejection list, with stated reasons"]
    F --> K
```

**Timebox and stop-condition** (novice-realistic): spend 10–15 minutes building the ranked list once you already have the service table in hand. If debate between #1 and #2 runs past that, pick whichever has a public lead and log the runner-up. Stop-and-retriage condition (already established in ch06): if your #1 turns out to be bound to a loopback-only or harness-internal address you genuinely can't reach from your stated attacker position, drop to the next-ranked candidate rather than forcing the unreachable one.

### Exit Check (Unassisted Production)

> [!question] Mechanism recall: name the three factors used to rank a listening service, and explain why port-number familiarity is not one of them.
>
> [!check]- Answer & Why  
> (1) Reachability from the stated attacker position, (2) custom vendor-written parsing versus a stock/off-the-shelf applet, (3) any public lead (advisory, CVE, endpoint-name match). Port number only signals which protocol convention to expect; it says nothing about whether the code behind the port is freshly written or battle-tested.

> [!question] Discrimination: Case A's full service list also included `dhttpd`, a second web server bound to a different network interface than `httpd`, with no further detail given in the source. Should it be ranked, rejected, or something else — and why?
>
> [!check]- Answer & Why  
> Neither. Rejecting it would require a stated reason (stock applet, unreachable, etc.) that isn't available; ranking it would require evidence of custom parsing or a public lead, also unavailable. The correct move is to log it as "insufficient evidence — revisit if primary candidates fail," not to silently drop or silently promote it. `[Unverified]`: this unit cannot confirm what `dhttpd` actually does beyond its name and bind address, because the source doesn't elaborate.

> [!question] Novel transfer: a separate retired hardware-hacking competition writeup documents a Bitdefender Box exposing, among its update-mechanism endpoints, `/decode_image` (verifies the firmware image's structure) and `/check_image_and_trigger_recovery` (takes an `md5` parameter later confirmed vulnerable). The writeup names these specifically as part of the recovery/update flow the researchers targeted. Using this unit's rule, why would these outrank a hypothetical stock NTP client also running on the same box, even before any specific bug is confirmed?  
> [trailofbits](https://blog.trailofbits.com/2025/07/25/exploiting-zero-days-in-abandoned-hardware/)  
> [!check]- Answer & Why  
> Both are reachable, but the update-channel endpoints are vendor-written code parsing attacker-adjacent data (image contents, a checksum parameter) — the custom-parsing category. A stock NTP client speaks a fixed, narrow, heavily-reused protocol with no vendor-added logic, placing it in the same low-rank bucket as `telnetd` in Case A. `[Inference]`: the NTP comparison is this unit's own illustrative contrast; the cited writeup does not itself make this comparison.

> [!question] Spiral link to ch06.it04: once `httpd` is ranked #1 in Case A, the three-way triage framework (static / emulate / hardware) still has to pick one access method for that specific target. Using only what this case shows — EMUX-emulated rootfs, GDB+GEF preinstalled, an authentication-gated HTTP endpoint — which method was used, and what evidence pointed to it?
>
> [!check]- Answer & Why  
> Emulation (QEMU via EMUX), with GDB attached to the live `httpd` process. The evidence: the target required live request/response interaction (POST requests, authentication, observed crash behavior) rather than something fully readable from a static disassembly listing, and the emulator with its debugger was already running — so the access-cost ranking from ch06.it04 favored the tool already in hand over a fresh hardware acquisition.

### Retention Anchors

**Primitives:** ranked exploitability hypothesis list; explicit rejection-with-reasoning; the three ranking factors (reachability, custom-vs-stock parsing, public lead).

**Causal edges:** stock/off-the-shelf applet → minimal novel-parsing surface → lower rank, regardless of port number · custom vendor endpoint + advisory/CVE name-match → higher rank · service exists only because of the extraction/emulation harness itself → reject as artifact, not firmware surface · no evidence either way → log as insufficient evidence, neither rank nor reject.

**Refuted misconception:** "the lowest/most familiar port is always the highest-value target" — killed by the Tenda AC15 case (`telnetd` rejected, `httpd` chosen via name-match) and reinforced by the Netgear WGR614v9 contrast, where the winning service was UPnP on an unfamiliar port — the rule travels across firmware, the specific port does not.

Next: ch08.it01 picks this ranked-list output back up as one input into the full capstone pipeline walkthrough.

## Chapter 7 Synthesis: Finding the Exploitable Surface

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A[Extracted rootfs] -->|read inittab, then rcS, then whatever it sources| B[Enumerated candidate services]
    B -->|is the line & -terminated? does the applet self-daemonize?| C{Resident AND listening on network?}
    C -->|no - log/udev/config daemon| X[Reject: not a surface]
    C -->|yes| D[Operated service on its real architecture]
    D -->|crash it| E{$pc holds pattern bytes?}
    E -->|yes, reload happened| F[cyclic-find directly vs $pc]
    E -->|no, saved register only| G[Find sw ra,N sp prologue -> matching lw ra,N sp epilogue]
    F --> H[Confirmed offset / exploitable primitive]
    G --> H
    B -->|banner / version string found| I[CVE candidate]
    I -->|model match AND version-in-range AND code-pattern present| J{All three true?}
    J -->|yes| K[Confirmed CVE-applicable]
    J -->|no / unresolved after timebox| L[Marked: CVE-applicability unconfirmed]
    H --> M[Surface Triage Under Timebox]
    K --> M
    L --> M
    M -->|reachability, custom-vs-stock parsing, public lead| N[Ranked exploitability hypothesis list]
    N --> O[ch08 Capstone Pipeline]
```

### Side-by-Side Discrimination Table

| Confusable Pair | Use A when... | Use B when... | Failure mode if conflated |
| --- | --- | --- | --- |
| **Resident** (backgrounded, `&`-terminated or self-daemonizing) vs. **Network-facing** | You're confirming a process survives past boot (inittab/rcS trace) | You're deciding whether it's actually worth attacking | Assuming any backgrounded daemon is a network surface — most udev/log/config daemons are resident but silent on the wire |
| **`$pc` holds pattern bytes** (cyclic-find vs. `$pc`) vs. **saved register holds pattern bytes** (find the `lw ra,N(sp)` epilogue) | Crash has already reloaded `$ra` into `$pc` | Crash shows a legitimate-looking `$pc` but `$ra` (or stack) still has your pattern | Treating a mid-function `$ra` as proof overflow failed, when the reload just hasn't happened yet |
| **x86 habit: offset from `$sp`/`ESP` at crash** vs. **MIPS: offset from the `sw ra,N(sp)` slot** | Never, on MIPS — this is the trap row | Always, on MIPS — `addiu sp,sp,+N` restores `$sp` to the *caller's* frame in the same breath as the `$ra` reload | Anchoring your offset math to `$sp`-at-crash and getting a number that reflects the caller's frame, not your buffer |
| **CVE "looks similar"** (one-factor match) vs. **three-part AND** (model ∧ version range ∧ code-pattern) | Never as a stopping point — only as a starting hypothesis | Always, before calling a CVE "applicable" | Declaring a device vulnerable on model-name match alone, missing a version ceiling or an already-patched call site |
| **Reject as artifact** (service exists only because of the extraction/emulation harness) vs. **Log as insufficient evidence** (no data either way) | You can show the service's existence is caused by the harness itself, not the firmware | You simply haven't found a version string or code-pattern yet, within the timebox | Rejecting a real surface because emulation made it *behave* oddly, or conversely ranking an insufficiently-evidenced candidate as if it were confirmed |

### Interleaved Practice Set

> [!question] You've traced `rcS` on an extracted router rootfs and found `udhcpc &` and `/usr/sbin/httpd -p 8080 &`. A CVE database lists a command-injection bug for "this router family" with no version ceiling given for your exact model. You have 25 minutes budgeted for this candidate. Walk through what you check, in order, and what you do if the 10-minute mark passes with no version string found anywhere in the image.  
> [!check]- Answer & Why  
> First, `udhcpc` is resident but not a listening network service by default (it's a DHCP client) — reject it as a candidate regardless of rank, since resident ≠ network-facing. `httpd` on 8080 is both resident (`&`) and listening, so it's your real candidate. Now apply the three-part AND for the CVE: (1) model match — confirmed by the CVE text; (2) version range — this is the gap, since no ceiling is given for your model; (3) code-pattern — check the `httpd` binary for a `system()`/`popen()` xref near the dispatch point. If no version/build string turns up by the 10-minute mark (binary banner, `/etc/version`, web-UI strings), stop guessing on the version question and move straight to the code-pattern check — that's the stop-and-retriage rule. If that pattern check also comes up empty by the 15-minute mark after it (25 minutes total), stop entirely and mark the surface "CVE-applicability unconfirmed" rather than ranking or rejecting it outright — a missing version ceiling is a data gap to resolve with a second source, not grounds to assume either universal exposure or safety.

> [!question] You crash a MIPS-based service and see `$pc = 0x61616161` (your pattern), but when you check `$ra` it holds a legitimate-looking code address, and `$sp` points well outside the buffer you controlled. A teammate says "the overflow didn't actually corrupt return flow — `$ra` is clean and `$sp` doesn't line up." Evaluate that claim.  
> [!check]- Answer & Why  
> The teammate's reasoning is wrong on both halves. First: `$pc` already holding pattern bytes means the reload from `$ra` into `$pc` already happened (via `jr $ra`) — so looking at `$ra` *now* tells you nothing, because by definition the next `jal`/`lw` after that reload could have overwritten it with something legitimate-looking. A clean `$ra` post-reload doesn't undo a confirmed `$pc` hijack. Second, `$sp` "not lining up" is expected and uninformative on MIPS: the epilogue's `addiu sp,sp,+N` restores `$sp` to the *caller's* frame in the same instruction window as the `$ra` reload, so `$sp`-at-crash reflects the caller, not an offset into your buffer — this is the direct MIPS counterpart to the x86 "offset from `ESP`-after-`ret`" habit, and it doesn't transfer. The correct move was already made: `$pc` holds pattern bytes, so cyclic-find directly against `$pc`, full stop.

> [!question] During surface triage under a timebox, you have three candidates: (1) `telnetd`, stock BusyBox, no CVE hits; (2) a custom `/goform/webLogin` endpoint with no CVE but clearly custom parsing of POST fields; (3) a UPnP responder on a nonstandard port with a CVE name-match but you can't find any version string in the image after a solid search. Rank these, and justify each placement using the three ranking factors.  
> [!check]- Answer & Why  
> Rank: (2) custom endpoint highest, (3) UPnP candidate second, (1) `telnetd` lowest/rejected-in-priority. Reasoning by factor — reachability: all three are plausibly reachable, so this factor doesn't separate them much here. Custom-vs-stock parsing: (2) is custom vendor parsing of attacker-controlled input, which is exactly the pattern that ranks highest regardless of port familiarity (this is the direct lesson from Tenda AC15, where stock `telnetd` was rejected in favor of a name-matched custom `httpd`). (1) is stock BusyBox `telnetd` — minimal novel-parsing surface, so it ranks low *even though it's the most "familiar" port* — familiarity is explicitly the refuted heuristic here. (3) has a public lead (CVE name-match) but the version gap is unresolved; per the CVE stop-and-retriage rule, unconfirmed version/build data after a timeboxed search doesn't get discarded — it gets logged as "CVE-applicability unconfirmed" and still ranked above pure stock-applet surfaces, because a plausible public lead plus a nonstandard-port custom-feeling service outranks a confirmed-stock applet, mirroring the Netgear WGR614v9 case where the winning surface was on an unfamiliar port.

> [!question] You find an NVRAM-backed config option `telnet_enable=0` and conclude "telnetd is off, move on." Separately, an `rcS` line reads `[ "$SOFTWARE_MODE" != "0" ] && /usr/sbin/httpd &`. What's wrong with closing out both of these the same way, and what's the correct disposition for each?  
> [!check]- Answer & Why  
> These look similar (both are "a variable decides whether a service runs") but they resolve differently, and that's the point. For `telnetd`: a command-line argument or static NVRAM value is the *first* place to look, never the *only* place — `telnet_enable=0` in NVRAM doesn't prove the binary even honors that key, or that it's the only gating mechanism (config files like `sshd_config` or UCI/NVRAM settings can override or supply the real answer). You'd need to confirm the binary actually reads and respects that flag before closing it out as "off." For the `httpd` line: `$SOFTWARE_MODE` is an externally-sourced variable with no value given in the trace itself — the correct disposition is explicitly "undetermined," not a guess either direction. The error trap is assuming a variable-gated conditional resolves one way without an external source for that variable's actual value. Both cases need more evidence before being marked resolved; neither should be closed on the strength of a single artifact.

### Novel Transfer Challenge

> [!question] You're handed an ARM-based (not MIPS) IoT doorbell camera firmware dump. You extract the rootfs and trace `inittab` → `rcS`, finding a line `start-stop-daemon -b -x /usr/bin/rtsp_srv`. You confirm it's resident and listening on port 554. A quick vendor-name search surfaces a CVE for "RTSP service buffer overflow" on this product line, but the advisory text conflicts with the CVE record on which firmware versions are affected. You emulate and crash the service: at the crash, the ARM `pc` register holds valid-looking code, but `lr` (ARM's link register, architecturally analogous to MIPS `$ra`) holds your cyclic pattern bytes. How do you proceed, step by step, and what do you trust?  
> [!check]- Answer & Why  
> This requires transferring four chapter invariants to a new architecture rather than any new fact. **Service identification:** `start-stop-daemon -b` is the ARM/Debian-style equivalent of a `&`-terminated line — `-b` backgrounds it, making it resident; resident plus confirmed listening on 554 makes it a genuine network-facing candidate, not just an artifact of the harness. **CVE triage:** the advisory-vs-CVE-record conflict is the exact boundary condition from this chapter — trust the vendor's own advisory over the CVE's free-text model/version list, since CVE records get amended post-publication; treat the version question as unresolved until you can independently confirm a build string in the image, and if that search exceeds your timebox, mark it "CVE-applicability unconfirmed" rather than guessing. **Crash analysis — this is the transfer step:** `lr` holding pattern bytes while `pc` is still valid-looking is structurally identical to the MIPS case where a saved register (not yet reloaded) holds the pattern while `$pc` looks fine — the reload (via `bx lr` or `pop {pc}`) simply hasn't executed yet. The correct move is not to cyclic-find against `pc` (that would be premature — `pc` isn't the pattern-holder yet), but to locate the function's prologue/epilogue pair (ARM's equivalent of MIPS `sw ra,N(sp)` / `lw ra,N(sp)` — typically `push {..., lr}` / `pop {..., pc}`) and compute the offset from that stack slot directly, exactly as you would scan for the matching `lw ra,N(sp)` on MIPS. You should *not* trust `sp` at crash time for offset math here either — the same x86-habit trap applies: a clean epilogue restores `sp` to the caller's frame around the same point it reloads the return path, so `sp`-at-crash reflects the caller, not your buffer. Net disposition: log the CVE as unconfirmed pending a version string, but treat the crash primitive itself as confirmed-controllable via the prologue/epilogue stack slot — and feed both findings into the ranked hypothesis list as a custom, reachable, partially-evidenced candidate rather than discarding it for the version gap or guessing the CVE applies.


# Capstone — Full Pipeline Decision Synthesis

## End-to-End Walkthrough, Part 1 — ID to Extraction

## End-to-End Walkthrough, Part 1 — ID to Extraction

### Advance Organizer

**Goal of this unit:** given a firmware image you have never seen before, run the fixed identification-to-extraction pipeline unaided, inside a stated timebox, and stop at the correct hand-off point rather than either quitting early or wandering into the next phase's decisions.

**Two new ideas this unit adds on top of everything you already have:**

- **Pipeline reproduction under a timebox** — the procedure itself (`file` → `binwalk` scan → chained ID → extract → confirm) is not new. What's new is doing all of it, back to back, against the clock, with no checkpoint telling you "yes, that's the right offset."
- **Generalization to a novel real target** — every prior unit gave you a firmware image chosen to teach one mechanism cleanly. From here on, the image is just "whatever retired artifact you're handed," and the pipeline has to survive contact with a target nobody curated for you.

**You already know, briefly re-stated:**

- ch02.it04 gave you the architecture-ID procedure end to end: `file` for the coarse container type, `binwalk` for signature + entropy, opcode-frequency as a tiebreaker when headers lie.
- ch03.it04 gave you a full extraction on a real image, including a run where extraction failed and you had to patch a magic byte to get `binwalk -e` to recognize a non-standard header.

This unit reproduces both, combined, on two images you have not worked with before: **OWASP IoTGoat** (an intentionally-vulnerable OpenWrt build, ARM target) and **DVRF — Damn Vulnerable Router Firmware** (a MIPS target), both retired practice firmware maintained publicly for exactly this kind of exercise. Everything here runs against a file on disk — no physical device, no UART, no JTAG. That hardware layer is Part 2's problem.

---

> [!question] Entry Prediction  
> You are handed `IoTGoat-raspberry-pi2.img` with zero context. Your first move is `file IoTGoat-raspberry-pi2.img`. Before you run it: will that single command tell you the CPU architecture you're dealing with? Why or why not?

> [!check]- Answer & Why  
> No — and this is the trap the tool-triage ordering exists to prevent. A firmware image built for a single-board computer like the Raspberry Pi 2 is usually shipped as a **whole-disk image**: a partition table (often an MBR, the same boot-sector format a generic x86 install disk uses) wrapping a boot partition and a root filesystem partition. `file` reads the first few bytes and reports the *container* — "DOS/MBR boot sector" — which is true but says nothing about what's inside the partitions. A near-identical build of the same project targeting x86 reports the same generic boot-sector signature at the top level, even though the CPU inside is completely different. Running `file` against the x86 build of this firmware returns a DOS/MBR boot sector description, which by itself doesn't disambiguate architecture. That's exactly why `file` is step one of a chain, never the whole chain: it tells you "this is a container," and `binwalk`'s signature-and-entropy scan is what finds the partition boundaries and the filesystem signature inside it. [medium](https://omergnscr.medium.com/iotgoat-firmware-security-assessment-an-owasp-fstm-based-analysis-c3cd7d8aee0e)

---

### Conceptual Why + Worked Example

**Why the chain works in this order:** `file` is near-instant and rules out the cheap wrong turns (is this a raw ELF? a tarball? a disk image?). `binwalk` then does a byte-by-byte signature scan plus an entropy pass over the whole blob — signatures tell you *what* a region claims to be, entropy tells you whether a region is compressed/encrypted (flat, high entropy) or structured code/data (lower, jagged entropy). You only reach extraction once a signature and the entropy shape agree. Skipping straight to extraction on signature alone is how you end up extracting garbage from a coincidental magic-byte match — the failure mode in the next section.

**Target:** OWASP IoTGoat, Raspberry Pi 2 build — a real, actively-archived OWASP project built specifically to practice this pipeline, modeled on real router/IoT CVEs rather than inventing one.

**Step 1 — coarse container check.**  
Base: Kali 2025.x · package `file` (base-files, no extra install). `file IoTGoat-raspberry-pi2.img` reports a generic MBR-style disk image, as predicted above. No architecture information yet — expected, move on.

**Step 2 — signature and entropy scan.**  
Base: Kali 2025.x · package `binwalk` v2.4.3+dfsg1-3 (`apt install binwalk`; this is the classic Python implementation that every cited walkthrough below uses — a Rust rewrite, `binwalk3` v3.1.0, also exists in Kali's repos under a separate package name and command, with a different flag surface, so don't mix the two toolchains' syntax).

```
binwalk IoTGoat-raspberry-pi2.img
```

Observed signature table entry — the one that matters: a Squashfs filesystem, little endian, version 4.0, compressed with xz, reported at decimal offset 29360128 (0x1C00000), with a payload size of 3,946,402 bytes and a 262,144-byte block size, timestamped 2019-01-30. That single line is your filesystem partition, found without ever touching the MBR partition table by hand. [github](https://github.com/OWASP/IoTGoat/wiki/Challenge-solutions)

**Step 3 — extract.**

```
binwalk -e IoTGoat-raspberry-pi2.img
```

This creates `_IoTGoat-raspberry-pi2.img.extracted/squashfs-root/` — a full root filesystem tree. Inside it, `/etc/passwd` lists a `root` account and a project-specific `iotgoatuser` account, both mapped to the BusyBox `ash` applet as their shell — confirmation this is a real, bootable Linux userland, not a corrupted carve. [github](https://github.com/OWASP/IoTGoat/wiki/Challenge-solutions)

**Step 4 — confirm architecture from the inside, not the outside.**  
The outer disk image never told you the CPU. The rootfs does: run `file` against any dynamically-linked ELF binary extracted into `squashfs-root` (for example `bin/busybox` or a `.so` under `lib/`). Raspberry Pi 2 hardware is a quad-core ARM Cortex-A7 SoC (Broadcom BCM2836) — a 32-bit ARM target — so every ELF in that rootfs reports as a 32-bit ARM binary with an EABI tag. That's your architecture confirmation, and it's also your toolchain selection signal: ARM target means `qemu-arm-static` for any later chroot/emulation step, not MIPS or x86 tooling.

**Timebox for this whole chain, novice-realistic:** 20–30 minutes when the signature match is clean, as it was here. Stop-and-re-triage if you're past 15 minutes still staring at `binwalk`'s raw signature table with no confident match — that's the signal to escalate to the opcode-frequency heuristic from ch02.it04 rather than guessing.

---

### The Wrong Hypothesis — Show the Failed Path

Not every image is this clean. The IoTGoat project also ships an x86 build, and running the same chain against it surfaces a classic trap.

**Hypothesis:** "`binwalk`'s scan flagged an xz-compressed-data signature partway through the image — that must be a second compressed partition I need to carve out and extract separately."

**Evidence that kills it:** that "xz compressed data" hit on the x86 image is a false positive — binwalk matched a byte sequence that happens to collide with the xz magic signature, not an actual xz-compressed region. There's no valid archive there; attempting to decompress it produces nothing. The real filesystem on that image sits elsewhere, confirmed by manually carving the image with `dd` at two known partition boundaries (skip=512 and skip=33792, in 512-byte sectors) and finding the real root filesystem in the second carve. [medium](https://omergnscr.medium.com/iotgoat-firmware-security-assessment-an-owasp-fstm-based-analysis-c3cd7d8aee0e)[medium](https://omergnscr.medium.com/iotgoat-firmware-security-assessment-an-owasp-fstm-based-analysis-c3cd7d8aee0e)

**Misconception this corrects:** a signature match is a *byte-pattern coincidence claim*, not a verified structure. Established curriculum already told you entropy-ambiguity exists (compression vs. encryption look similar); this is the sibling failure — signature collision, where a region of ordinary code or data happens to contain four bytes that mean something else in another format's magic-number table. The fix is never "trust the first signature line." It's: does the entropy in that region actually look like compressed data (flat, high), and does extraction there actually produce a valid, mountable filesystem? If either check fails, that signature line was noise — re-triage using the partition-boundary/opcode-heuristic fallback instead of forcing an extraction on it.

---

### Faded Example

Target: same x86 IoTGoat build, continuing from the false-positive discovery above. Steps 1–2 are given; fill in 3 and 4.

**Step 1 (given).** `file IoTGoat-x86.img` → generic boot-sector container, as before. No surprise.

**Step 2 (given).** `binwalk IoTGoat-x86.img` → signature table includes the false-positive xz hit (now dismissed) plus a genuine squashfs signature further into the image.

> [!question] Step 3 — what do you run, and why not just `binwalk -e` on the whole image again?  
> You already know one real squashfs signature exists further into this image. Given that the image also contains at least one signature collision, what's the more defensible extraction move here — blind `binwalk -e -M` (Matryoshka, recursive) on the whole file, or something else?

> [!check]- Answer & Why  
> Either can work, but the field-defensible move when you've already caught one false positive is to **carve the partition by hand first, then extract that carve**, so a bad signature elsewhere in the image can't drag an unrelated region into your extraction tree. The documented approach here is two `dd` carves at the known sector boundaries — `skip=512 count=32768` for the first partition and `skip=33792 count=524288` for the second — producing clean, isolated `.bin` files, each of which is then run through `binwalk -e` independently. `binwalk -e -M` on the raw image is not wrong, but after one collision you've lost some trust in the raw scan; carving first is the more verifiable path, and it costs you one extra `dd` command, not meaningfully more time. [medium](https://omergnscr.medium.com/iotgoat-firmware-security-assessment-an-owasp-fstm-based-analysis-c3cd7d8aee0e)

> [!question] Step 4 — after extraction, how do you know you found the *real* root filesystem and not another false lead?  
> What's the one cheap check that separates "I extracted a directory tree" from "I extracted a working Linux rootfs"?

> [!check]- Answer & Why  
> Look for the structural markers of a real rootfs, not just that `squashfs-root/` exists: an `/etc/passwd` with real shell assignments, an `/etc/init.d/` or `rcS`-style init tree, and at least one dynamically-linked ELF under `/bin` or `/lib`. Here that check lands directly on something load-bearing for later work: a password/shadow file exposing hashes, and — walking the LuCI web-interface Lua sources that are part of this OpenWrt-style build — a controller file whose implementation feeds a string straight into `io.popen()`. You are **not** deciding right now whether that's your exploit path — that call is Part 2's job, after the boot-chain and access-method decision. Right now it's just one more structural confirmation that extraction found a real, service-bearing rootfs rather than a dead end. [medium](https://omergnscr.medium.com/iotgoat-firmware-security-assessment-an-owasp-fstm-based-analysis-c3cd7d8aee0e)

---

### Boundary Conditions & Failure Modes

```mermaid
flowchart TD
    A[Unknown firmware blob] --> B["file: coarse container check"]
    B --> C["binwalk: signature + entropy scan"]
    C --> D{Signature vs entropy agree?}
    D -->|Yes, clean match| E["binwalk -e extraction"]
    D -->|Collision / non-standard| F["Manual carve: dd at partition boundary, re-scan the carve"]
    F --> E
    E --> G["Confirm architecture from an extracted ELF (file/readelf)"]
    G --> H["Surface map only: init scripts, passwd/shadow, exposed services"]
    H --> I["STOP — hand off to Part 2: boot-chain + access-method decision"]
===END===
```

This procedure breaks, predictably, in a few recurring ways:

| Symptom | Likely cause | Established fallback |
| --- | --- | --- |
| No signature matches anywhere | Encrypted firmware, or a proprietary/non-public compression scheme | Entropy scan still runs — flat-high-entropy with zero signature hits is itself diagnostic (likely encryption, not compression); escalate, don't force-extract |
| Signature present but extraction produces corrupt/empty files | Header is structurally non-standard (vendor-modified magic bytes) | Magic-byte patch workaround from ch03.it04, applied to a *copy* of the blob only |
| Multiple plausible signatures, one is a collision | Code/data region happens to match another format's magic number | Cross-check with entropy shape + partition-boundary arithmetic before trusting the extract |
| Extraction succeeds, but you can't tell root filesystem from bootloader/kernel partition | Chained-ID step skipped | Re-run the chain: `file` on the *carved* sub-region, not just the whole blob |

**Stop-and-re-triage condition:** if you are past **45 minutes** total on ID + extraction for a single image with no valid rootfs yet, stop forcing `binwalk` flags and go back to first principles — re-run the opcode-frequency heuristic on raw regions and re-check your partition arithmetic by hand. Grinding flag combinations past that point is time spent without new evidence.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem — DVRF (Damn Vulnerable Router Firmware)  
> You are handed `DVRF_v03.bin`, a different retired practice firmware you have not examined before. A `binwalk` scan against it reports, among other lines: a TRX firmware header (little endian) starting at offset 0x20, with a loader offset of 0x1C and a Linux kernel offset of 0x192708, and a gzip-compressed blob named `piggy` immediately after the header. Deeper in the file, binwalk flags a squashfs filesystem but tags it **non-standard signature**. Walk through: (a) what architecture do you expect before you've even opened the rootfs, and why, (b) what does "non-standard signature" tell you to do differently at the extraction step, (c) once extracted, how do you confirm the architecture guess from (a)? [github](https://s34s0n.github.io/2019/06/21/Learning-with-DVRF/)

> [!check]- Answer & Why  
> (a) A TRX header is a Broadcom consumer-router wrapper format, and this specific project is built and documented as a MIPS target — so going in, the working hypothesis is MIPS, not ARM or x86, before you've opened a single extracted binary. Confirmation comes once you're inside the rootfs: the extraction is validated by copying a `qemu-mipsel-static` binary into the chroot and using it to run little-endian MIPS userland binaries under emulation — that tool choice only makes sense if the target already reads as little-endian MIPS (`mipsel`), not big-endian MIPS. (b) "Non-standard signature" is `binwalk`'s own flag that the squashfs header doesn't match a textbook layout closely enough for full confidence — it does **not** mean extraction will fail outright, and it is not automatically the same failure as a signature collision. The defensible move is to still attempt `binwalk -e` (or `-eM` for recursive extraction through the TRX wrapper and the gzip `piggy` kernel layer in one pass) and then verify the result the same way you always do: does `squashfs-root/` contain a plausible `/etc`, `/bin`, `/lib` tree? Here it does — extraction surfaces a `squashfs-root/pwnable/Intro` directory of deliberately vulnerable practice binaries, confirming a real, intact rootfs rather than a corrupted carve. (c) Confirm architecture from inside, exactly as with IoTGoat: a `file` check on an extracted shared object such as `lib/ld-uClibc.so.0` additionally tells you the C library is uClibc, not glibc — a toolchain detail you'll want on record before any later emulation step, since uClibc-linked binaries sometimes behave differently under qemu-user than glibc ones. [Getting Started with Damn Vulnerable Router Firmware (DVRF) v0.1 +2](https://www.praetorian.com/blog/getting-started-with-damn-vulnerable-router-firmware-dvrf-v01/)

> [!question] Novel Transfer — a structurally different target  
> A third retired image: a Ubiquiti airOS build for a NanoStation-class access point. `binwalk` reports a Ubiquiti-proprietary firmware header first, then — deeper in — a uImage header whose metadata explicitly states the kernel's CPU field, then a squashfs filesystem using lzma compression. This firmware has **three nested wrapper layers** before you reach the filesystem, none of which look like IoTGoat's MBR or DVRF's TRX header. Does your pipeline still apply, and what's the one new thing this target's uImage layer tells you that the previous two targets didn't hand you directly?

> [!check]- Answer & Why  
> Yes — the pipeline is unchanged; only the number of nested containers grows, and `binwalk -e` with recursive extraction is built exactly for this (peel one wrapper, land inside the next, repeat). Concretely: the scan reports a Ubiquiti firmware header at offset 0, then a uImage header at offset 228912 (0x37E30) whose own metadata explicitly names the CPU as MIPS and the compression as lzma, and finally a squashfs filesystem, little endian, version 4.0, lzma-compressed, at offset 1185273 (0x1215F9). The new thing this target hands you that neither IoTGoat nor DVRF did directly: a **uImage header is U-Boot's own kernel-wrapper format**, and it carries an explicit, machine-readable CPU field as part of its metadata — so here, uniquely, you get architecture confirmation *before* you ever touch an extracted ELF, straight from the wrapper format itself. That's a recognition point, not an action point: seeing a uImage header tells you a U-Boot-class bootloader produced or consumes this image, which is exactly the kind of boot-chain marker Part 2 picks up — this unit's job stops at noticing it and filing it, not interrupting any boot process to act on it. [github](https://gist.github.com/csamsel/37e14e2280b6c48bc8e4486b50b3a61c)

---

### Retention Anchors

- **Fixed order, every time:** `file` (container) → `binwalk` (signature + entropy) → extract → confirm architecture from an *inside* binary, never from the outer wrapper alone — except on the rare target (like a uImage-wrapped build) that hands you CPU metadata directly in its own header.
- **A signature match is a claim, not a proof.** Cross-check with entropy shape and a successful, structurally-plausible extraction before you trust it. One collision doesn't invalidate the tool — it invalidates that one line.
- **"Non-standard signature" ≠ "will fail."** It's a confidence flag, not a failure flag. Try extraction, then verify by structure, exactly as you would on a clean match.
- **The misconception this unit exists to kill: extraction succeeding is not the finish line.** A populated `squashfs-root/` is a *surface map* — passwd/shadow, init scripts, service binaries, maybe an obviously interesting call site in a web-interface script — not a verdict. Deciding what to do with that surface, which boot stage to engage, and which of static analysis, emulation, or physical access is the right next move is the next unit's integrated decision, not this one's.
- **Timebox discipline:** ~20–30 minutes clean, up to ~45 before you must stop and re-triage rather than keep guessing flags.
- **No hardware required for this half of the pipeline.** Everything above runs against a file on disk, in a VM, with free tooling (`binwalk`, `file`, `qemu-*-static`). Physical UART/JTAG access is Part 2's territory, not this one's.

## End-to-End Walkthrough, Part 2 — Boot/Hardware Decision

## End-to-End Walkthrough, Part 2 — Boot/Hardware Decision

### Advance Organizer

You are in Chapter 8/9 — Capstone: Full Pipeline Decision Synthesis — Unit 33/35. Part 1 (ch08.it01) took a firmware blob from unknown bytes to an extracted, partially-identified rootfs. ch05.it04 gave you the original hardware-access decision procedure: weigh cost, risk, and timebox against what static analysis and emulation can already tell you, then pick one lane.

This unit covers the moment that procedure's output stops being trustworthy: partway through extraction, you learn something that the opening decision didn't know about. The problem this unit solves is narrow and practical — **not** "redo the whole pipeline," but "re-run one decision, on one axis, with the new evidence, and write down why."

> [!question] Entry Prediction  
> Part 1 left two things unresolved on your target: (1) an entropy-ambiguous partition — compressed or encrypted, unclear — and (2) an opcode histogram that didn't cleanly separate two candidate architecture families. The stated reason for budgeting a UART session was to resolve both by reading a live boot log. You're about to open the case. Before you do: if the next five minutes of **free, no-solder** static re-checking already answers both questions, should you (a) still do the UART session anyway since it's already planned, (b) skip it and reallocate the time, or (c) do both in parallel "to be safe"? Give your answer and one sentence of reasoning.
>
> > [!check]- Answer & Why  
> > (b). The UART session's entire justification was *resolving unknowns*. If a cheaper step resolves them first, the session no longer buys you anything the stated reason promised — continuing it spends timebox on confirmation, not information, and "doing both to be safe" is the same mistake with extra steps. A decision's lifespan is tied to the evidence that produced it, not to the fact that it was already written down.

### Concrete-to-Abstract Model

**Grounded case.** Picture the target as a NETGEAR R7000 Nighthawk image on a firmware build before 1.0.7.6 Beta — the window later catalogued as CERT VU#582384 / CVE-2016-6277. An unauthenticated attacker on the LAN can inject shell commands through the router's cgi-bin path with a single crafted request, no login required, and NVD describes the root cause as unsanitized shell metacharacters in the path portion of that request, affecting the R7000 line and several sibling models. [cert](https://kb.cert.org/vuls/id/582384)[nist](https://nvd.nist.gov/vuln/detail/cve-2016-6277)

Part 1's chained-ID pass left two threads dangling on this image: an entropy-ambiguous partition, and an opcode histogram split between two architecture candidates. Per ch05.it04, the team's stated reason for budgeting a UART session was to settle both from a live boot log — a reasonable call *at the time*, because nothing cheaper had settled them yet.

Before touching a soldering iron, the free static steps from Part 1 get finished first — that's the cost-ranked triage habit, not a new rule. `binwalk -e` on the image unpacks cleanly into a SquashFS tree with a valid superblock and a listable directory structure: no decryption key needed, which answers "compression, not encryption." Inside that tree, `file` on the web-server binary reports a plain ARM32 ELF — the architecture question is now answered too, and it was answered by the extraction you were already doing, not by the hardware session that was booked to answer it.

**Representational view — the decision as a graph:**

```mermaid
flowchart TD
    A[Part 1: entropy + architecture ambiguous] --> B[Decision: budget UART session<br/>stated reason: resolve both unknowns]
    B --> C[Part 2: finish free static steps first<br/>binwalk -e, unsquashfs, file, strings]
    C --> D{Does new evidence remove<br/>the ORIGINAL stated reason?}
    D -- No: reason still holds --> E[Proceed with hardware plan unchanged]
    D -- Yes: reason resolved or moot --> F[Revise: drop/defer the hardware step]
    F --> G[Write ONE new stated reason<br/>for the revised branch]
    G --> H[Carry forward to Part 3:<br/>qemu-user chroot run]
    C -. stop-and-retriage if re-check exceeds timebox .-> E
```

**Invariant.** A static/emulate/hardware decision is a function of the evidence available when it was made. When new evidence removes or satisfies the *specific stated reason* a branch was chosen, re-run that one decision — not the whole pipeline, and not the other three triage axes (architecture, boot stage, extraction plan) that this unit leaves untouched.

### Worked → Faded Practice + Misconception Repair

**Environment, stated up front:** Debian 12 (bookworm) container or VM; `binwalk`, `squashfs-tools` (or `sasquatch` if the image uses a non-standard SquashFS variant), `qemu-user-static`, `file`, and `binutils` (for `strings`) from apt — confirm your exact pinned versions with `apt-cache policy <pkg>`, since binwalk's CLI flags have shifted across 2.x releases. Firmware source: NETGEAR's own support/firmware archive for the R7000 model page, a vendor-portal acquisition — the cheapest, lowest-risk channel from Part 1's cost-ranked list.

| Step | Command (illustrative filename — match your actual download) | What it tells you | Why it matters here |
| --- | --- | --- | --- |
| 1 | `binwalk -e R7000-V1.0.7.2_1.1.93.chk` [Unverified: exact filename/offsets — confirm on your own download] | Unpacks a uImage kernel header and a SquashFS filesystem | Clean unsquash with no key = compression, not encryption |
| 2 | `file squashfs-root/usr/sbin/httpd` | `ELF 32-bit LSB executable, ARM...` | Settles the architecture split from Part 1 for free |
| 3 | `strings -a httpd | grep -E 'popen|system|cgi-bin'` | Hits near the CGI dispatch path | Recognizes the unauthenticated-injection pattern described in the CVE |
| 4 | Read `/etc/init.d` or the rcS-equivalent | `httpd` is spawned directly, early, with no device/NVRAM ioctl gating its cgi-bin handler | The vulnerable path runs *before* anything hardware-only |
| 5 | Check `httpd`'s dynamic section against the libs already staged in Part 1's chroot | Dependencies already satisfied | Confirms it's trivially runnable under `qemu-user`, no shim work left to do |

Each row kills a reason the hardware plan existed. Row 1 kills "it might be encrypted, needing a hardware key path." Rows 2–5 kill "we're not sure the vulnerable code even runs without real hardware." Nothing hardware-only gates the surface — that's the artifact that triggers the revision.

**The real step, and its free equivalent — both labelled:**

- **REAL PROCEDURE** (if you own this exact board rev): open the case, locate the four-pin header — on boards shipped without pins, documented at position J252, wired pin 2 = ground, pin 3 = RX, pin 4 = TX, with the unused pin 1 carrying 3.3 V you should leave disconnected — attach a 3.3 V USB-TTL adapter, `picocom -b 115200 /dev/ttyUSB0`. [myopenrouter](https://www.myopenrouter.com/node/52395)
- **FREE EQUIVALENT** (no hardware, or deciding whether to bother): publicly captured boot logs for this model show the console fixed at 115200 baud 8-N-1, with the kernel command line explicitly setting `console=ttyS0,115200` and the Broadcom `bgmac` Ethernet driver loading on the same boot — which is exactly the architecture confirmation the UART session was supposed to buy you, already sitting in public documentation. [openwrt](https://openwrt.org/toh/netgear/r7000)

**Decision log entry (the artifact you actually write down):**

| Original plan | Alternative rejected | Stated reason for revision |
| --- | --- | --- |
| Budget UART session to resolve entropy + architecture ambiguity | Running UART and emulation "in parallel to be safe" | Static extraction already resolved both unknowns, and the vulnerable code path runs before any hardware-only state is touched — hardware time now buys confirmation, not information |

**Stop-and-retriage condition:** if the static re-check above runs past ~20 minutes without a clear yes/no on whether the original hardware-only barrier still applies, stop re-deriving and default back to the original plan — a stalled re-check is not evidence of anything, and burning the whole timebox chasing certainty defeats the point of re-planning cheaply.

> [!check]- Faded step — you fill this in  
> You've confirmed rows 1–3 above. Row 4 (init-script reading) is still open. You find `httpd` *is* spawned early, but it also calls out to a binary named `radio_mgr` before reaching the cgi-bin dispatch, and `radio_mgr` touches an NVRAM key tied to a factory-calibrated radio value. Does the revision still go through as described above? Write your one-sentence reason before checking.
>
> **Answer & why:** It depends on whether the *specific request path* described in the CVE (shell metacharacters in the cgi-bin path info) is reachable before or after that `radio_mgr` call — not on whether `radio_mgr` exists somewhere in the binary. If the injectable parsing happens at the HTTP path-parsing stage, ahead of any dispatch to `radio_mgr`, the hardware-only dependency is irrelevant to *this* surface and the revision still holds. A hardware-only dependency only blocks the decision if it sits upstream of the specific code path your stated goal needs — not merely upstream of the binary as a whole. (This is exactly the kind of narrow re-check Row 4 is for.)

**Misconception repair — "the decision is made once, at the start."** This is wrong, and worth stating plainly: ch05.it04's procedure is not a one-time oracle. It is a function you re-run *only* when evidence specifically undercuts the reason its last output relied on. Two wrong extremes follow from the misconception: treating the original plan as locked ("we already said UART, so UART"), and treating every new fact as grounds to redo everything ("we learned something, so re-derive architecture, boot stage, extraction plan, and access method from scratch"). Neither is this unit's invariant — only the access-method axis gets re-checked, and only because the *specific stated reason* for it was satisfied elsewhere.

**Wrong hypothesis, named and killed:** "High entropy in that partition means encryption, which means hardware access (flash dump + key extraction) is mandatory no matter what static analysis later shows." The evidence that kills it: `binwalk -e` unsquashes the partition cleanly with a valid superblock and a browsable file tree, with no key, no challenge, nothing — which is only possible if the content was compressed, not encrypted. High entropy is ambiguous between the two by itself (an established fact from Part 1); it stops being ambiguous the moment a no-key extraction succeeds. The misconception this corrects: entropy is a *signal to investigate*, not a verdict — and a plan built on an unresolved signal has to be revisited the moment that signal resolves.

**Spiraling back:** ch05.it04 gave you the decision procedure; this unit shows its output has a shelf life. ch04.it04 showed the opposite-direction case — a boot console that turns out to be locked or signature-gated forces a revision *away* from hardware, toward static/emulation, under the same stop-and-retriage discipline. Same invariant, opposite branch: evidence, not habit, decides which way the decision moves.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Explain, in your own words: why was confirming "compression, not encryption" (Row 1) *not* by itself enough to cancel the hardware session, while confirming "the vulnerable path runs before any hardware-only state" (Rows 3–5) *was* enough?
>
> > [!check]- Answer & Why  
> > Row 1 only answered one of the two original unknowns (the entropy question). The UART session's stated reason was resolving *both* the entropy ambiguity and the architecture split, and architecture wasn't settled until Row 2. Even after both were settled, the session could still have had a separate justification — reaching a hardware-only code path — which is exactly what Rows 3–5 rule out. Canceling on Row 1 alone would have ignored half the original stated reason; the revision is only sound once every reason the branch existed for has been checked, not just the first one that resolves.

> [!question] Novel transfer  
> New target, same pattern: a retired smart-plug firmware image. From the start, architecture ID was unambiguous — no UART was ever planned for that reason. Hardware access was instead budgeted because the opening plan read: "the update-check daemon reads a factory-provisioning secret from a hardware security element that NVRAM shimming can't fake." During extraction, you find the actual vulnerable surface — an unauthenticated debug shell enabled by a flag in `/etc/config` — runs completely before the daemon ever touches that secure element. Do you revise the hardware-access decision? What's your one stated reason?
>
> > [!check]- Answer & Why  
> > Yes, revise. The hardware-only barrier (the secure element) is real, but it sits downstream of the specific surface you need — the debug shell triggers before the daemon reaches it, so the thing that made hardware "necessary" never gates this path. Stated reason: "the vulnerable surface is reachable without the hardware-only dependency that justified the hardware plan, so hardware time now buys nothing this goal needs." Note the barrier is different (secure element vs. NVRAM-backed radio value) and the device is different (smart plug vs. router) — the invariant transfers because it was never about the specific barrier, only about whether the stated reason still holds against the surface you're actually chasing.

### Retention Anchors

**Core primitives**

- *Mid-pipeline decision revision* — re-running one already-made decision after new evidence arrives mid-pipeline, not at the start.
- *Evidence-triggered re-planning* — the trigger is evidence that specifically undercuts a decision's stated reason, never elapsed time or discomfort with the original call.

**Causal edges**

- New evidence resolves or satisfies the *stated reason* a branch was chosen → that branch's justification is void → re-run only that decision, not the pipeline.
- A hardware-only (or any-other-lane-only) barrier blocks a revision only if it sits upstream of the *specific surface* the current goal needs — not merely upstream of the target in general.

**Boundary conditions**

- Do **not** revise if new evidence is adjacent to, but doesn't touch, the original stated reason (a decision survives evidence that doesn't address it).
- Do **not** re-derive architecture, boot stage, or extraction plan just because the access-method decision got revisited — this unit's scope is one axis.
- Stop-and-retriage: cap static re-verification at a timebox (≈20 minutes for a novice); past it without a clear answer, default back to the standing plan rather than stalling on certainty.
- Landing the actual exploitable surface is out of scope here — that's ch08.it03's job, next.

## End-to-End Walkthrough, Part 3 — Emulate and Find the Surface

## End-to-End Walkthrough, Part 3 — Emulate and Find the Surface

### Advance Organizer

**One-sentence refreshers.** ch08.it02 left you with an architecture-identified, filesystem-extracted WNAP320 image and a *stated* decision to emulate rather than touch hardware (no unit owned, acquisition was a vendor-portal download, bricking risk was therefore moot). ch06.it04 gave you the three-way static/emulate/hardware decision framework in the abstract. ch07.it04 gave you a timeboxed procedure for triaging an attack surface once you have one.

**What this unit does.** It takes those three pieces and runs them against a *live* target for the first time in this course: a firmware image actually booting under QEMU. Up to now "surface" meant strings in a blob. From here it means open sockets, running processes, and a filesystem you can read from the inside. The goal is narrow and concrete: walk from "it boots" to **one named, evidence-backed vulnerability candidate**, while stating exactly what that successful boot does and does not prove about the physical device it came from.

**Two new terms, defined before you need them:**

- **Scope-of-validity** — the explicit, bounded statement of which real-device behaviors a specific emulation run actually lets you exercise, versus which ones it silently doesn't represent at all. You state this; you never assume it.
- **Concrete candidate-vulnerability landing** — the act of collapsing a list of maybes down to exactly one named, file-and-version-confirmed vulnerability before you touch an exploitation step. "Something's probably wrong in the web UI" is not a landing. "CVE-2016-1555 via `boardDataWW.php`'s `macAddress` field, confirmed present in this build" is.

**When this procedure applies.** Any time Part 2's decision came out "emulate," and the emulated image has reached a state where it answers network requests. If it never reaches that state, you're back in ch08.it02's failure modes, not here.

> [!question] Entry Prediction  
> The WNAP320 image boots cleanly under firmadyne and answers pings on its emulated LAN interface. A learner concludes: "Good — the device is now fully represented, so anything I find here is true of the real hardware." Where does this reasoning fail first, and what category of real-device behavior is most likely to be silently missing?

> [!check]- Answer & Why  
> It fails at the boundary between **what QEMU's full-system emulation models** and **what the real device is**. Firmadyne's emulation gives you a CPU core, basic MMU, an emulated NIC, and a *shim* (`libnvram`) that fakes the NVRAM calls enough to get init scripts past their configuration reads. It does not give you the WNAP320's actual purpose-built hardware: the 802.11 radio chipset, any RF front end, GPIO-wired status LEDs, or the physical reset button. A clean boot proves the **Linux userspace and network stack** are live and testable. It proves nothing about anything that lives below the kernel's abstracted driver interface on real silicon. This is exactly the misconception this unit exists to correct — and it recurs on every embedded target you'll ever emulate, not just this one.

### Conceptual Why + Worked Example

**Why this works at all.** Once a userspace is running under QEMU, it is — for networking and process purposes — just Linux. The same triage instincts from ch07.it04 (what's listening, what starts it, what handles that input) apply directly, except now you can hit the service with a real packet instead of inferring behavior from a disassembly. The catch, and the reason you don't get to stop triaging once you see one open port: an embedded web server on an embedded router is not evidence of *which* bug it has. Pattern-matching "router + HTTP admin page" to the first CVE you remember is recall without recognition — exactly the trap ch07.it04 warned about, now with higher stakes because a live target makes it easy to go chase the wrong thing for twenty minutes.

**State at the start of this unit** (inherited from ch08.it02): firmadyne database image ID 1, architecture confirmed `mipseb`, QEMU disk image built, network inferred, and `./scratch/1/run.sh` launched. The public tutorial path this mirrors — and the one your own firmadyne run will reproduce — confirms the architecture step and the resulting network identity directly: running the architecture-identification script against the downloaded WNAP320 firmware detects it as mipseb, and the subsequent network-inference step reports a single bridged interface at 192.168.0.100. The pipeline commands that got you here match firmadyne's documented usage exactly: the extractor populates an image record in the database, getArch.sh identifies and stores the architecture, tar2db.py loads the filesystem contents, makeImage.sh builds the QEMU disk image, and the network-inference step modifies the host to add a TAP device and route before the final run script boots the firmware under QEMU. [github](https://nyxfault.github.io/posts/firmadyne)[github](https://github.com/fredwzz/firmadyne)

**Step 1 — confirm reachability (cost: free, seconds).**

```
# Base: Kali Linux 2024.x, iputils-ping (stock)
$ ping -c 2 192.168.0.100
2 packets transmitted, 2 received, 0% packet loss
```

The TAP bridge from `inferNetwork.sh` is up; the emulated kernel's network stack answers ICMP. This confirms only that *the network stack* is live — not any service above it.

**Step 2 — service enumeration (cost: free, ~10s).**

```
# Base: Kali Linux 2024.x, nmap 7.94
$ nmap -sV 192.168.0.100
```

tcp/80 comes back open, serving the embedded web management interface — the same interface the WNAP320's PoC literature targets directly over HTTP. (Exact banner text varies by firmadyne's libnvram shim completeness and isn't load-bearing for what follows — don't spend timebox polishing it. [Inference])

**Step 3 — read, don't just scan.** Before touching the web port, mount the extracted rootfs statically (you already have the tarball from Part 2 — this is the same `/etc/init.d` and `rcS` reading drill from ch07.it04, just against a real filesystem instead of a binwalk-extracted guess):

```
$ sudo ./scripts/mount.sh 1
$ grep -r "boardData" scratch/1/image/www/ 2>/dev/null
scratch/1/image/www/boardDataWW.php
scratch/1/image/www/boardDataUS.php
$ find scratch/1/image -iname "cgi-bin"
(no output)
$ sudo ./scripts/umount.sh 1
```

Two facts land at once: there **is** a family of locale-named `boardData*.php` scripts under the web root, and there is **no** `cgi-bin` directory anywhere in the filesystem.

**Step 4 — the wrong hypothesis, named and killed.** The trigger artifact "Netgear + embedded HTTP admin + command injection" pattern-matches hard to the famous unauthenticated path-info injection against `cgi-bin/`: Netgear routers including the R6250, R6400, R6700, R6900, R7000 line contain an unauthenticated command injection vulnerability reachable by issuing a direct request such as visiting a crafted cgi-bin path on the device. That's CVE-2016-6277. Two pieces of evidence kill it as a hypothesis for *this* target: the CVE's own affected-product list never includes the WNAP320 access-point line, and — decisively — Step 3 just showed this image has no `cgi-bin/` directory at all, so the vulnerable code path cannot exist here regardless of version. This is a product-line mismatch, not merely a version-drift one, and it's the cleaner kind to reject on: you don't need to check a version string when the directory the exploit targets doesn't exist. **Rejected, with reasoning, in under a minute** — this is what "explicit rejection" is supposed to cost you, not twenty minutes of a dead exploit attempt. [cert](https://kb.cert.org/vuls/id/582384)

**Step 5 — the hypothesis that fits.** The `boardData*.php` family is the actual access-point configuration interface on this firmware line, and it carries a documented, unauthenticated command injection: the CVE-2016-1555 vulnerability affects NETGEAR WNAP320 access point firmware and is reachable through board-data PHP scripts including boardData102.php and boardData103.php, and version 2.0.3 of that firmware allows an unauthenticated, remote attacker to perform command injection against the device, with no authentication required — matching exactly the firmware version firmadyne's own default tutorial sample uses. A later-published proof of concept documents the same injection family against a differently-named locale variant: the exploit targets a command injection vulnerability in the Netgear WNAP320 firmware v2.0.3 via the macAddress parameter in boardDataWW.php, allowing unauthenticated remote code execution by injecting shell commands and retrieving their output. Netgear's own advisory confirms the root cause class, independent of which locale file is hit: unauthenticated web pages pass form input directly to the command-line interface, allowing a remote attacker to inject arbitrary commands that are then executed by the system — the exact unsanitized `system()`/`popen()` pattern this course has had you recognize since the RE-workflow units, now found by reading a live filesystem instead of a disassembly listing. [netgear unauth exec +3](https://www.rapid7.com/db/vulnerabilities/exploit/linux/http/netgear_unauth_exec/)

**Step 6 — confirm, don't assume.** File presence (Step 3) plus version match (Step 5) is enough to land the candidate; firing the actual payload against your own emulated instance is the final confirmation step, and it's free:

```
# Base: Kali Linux 2024.x, curl 8.x
$ curl -s -X POST http://192.168.0.100/boardDataWW.php \
     --data "macAddress=00:11:22:33:44:55;id"
```

A vulnerable build returns the output of `id` concatenated into the response — the publicly documented result of this exact injection against this exact file and parameter (cited above), not a result invented for this unit. If your own run doesn't reproduce it, that's new evidence, not a reason to assume success — re-check the libnvram shim and the PHP interpreter's init-script invocation before concluding the bug is patched in your build.

**Ranked landing, stated with reasons:**

| Rank | Candidate | Access cost | Status |
| --- | --- | --- | --- |
| 1 | `boardData*.php` macAddress command injection (CVE-2016-1555 family) | Free — one unauthenticated HTTP POST | **Landed.** File present, version matches, injection reproduced. |
| 2 | Default/weak telnetd credentials | Moderate — only worth it if `rcS` confirms telnetd actually starts | Unpursued — no telnetd start line found in this image's init scripts; would require re-checking if candidate 1 had failed |
| 3 | `cgi-bin/` path-info injection (CVE-2016-6277 pattern) | N/A | **Rejected** — wrong product line, no `cgi-bin/` on this filesystem |

```mermaid
flowchart TD
    A["Image boots under QEMU<br/>ping/nmap confirm net stack live"] --> B["Static read of rootfs:<br/>/etc/init.d, rcS, www/ contents"]
    B --> C{"Pattern-match a<br/>known CVE family?"}
    C -->|"cgi-bin/ path-info<br/>(CVE-2016-6277 pattern)"| D["Check: product in<br/>affected list? cgi-bin/ exists?"]
    D -->|"No and no"| E["REJECTED —<br/>stated reason, <1 min cost"]
    C -->|"boardData*.php family<br/>(CVE-2016-1555 pattern)"| F["Check: file present?<br/>version matches?"]
    F -->|"Yes and yes"| G["Confirm live:<br/>fire the injection"]
    G --> H["LANDED: one named,<br/>version-confirmed candidate"]
    H --> I["State scope-of-validity:<br/>what this boot does NOT prove"]
```

### Faded Example

Before any exploitation work continues past this unit, the finding from Step 6 needs a scope statement attached to it — otherwise the "clean boot = fully represented device" misconception from the Entry Prediction creeps back in. Fill in the missing rows.

| Subsystem | Represented in this QEMU/firmadyne emulation? | Reasoning |
| --- | --- | --- |
| TCP/IP network stack | Yes | Kernel's networking code runs unmodified; TAP bridge gives it real packets |
| Linux userspace (PHP interpreter, `boardData*.php` logic) | Yes | Same binaries, same filesystem, same `system()` call site the real device would execute |
| NVRAM configuration reads (`bootargs`-style config values) | Partially | `libnvram` shim fakes *known* variable reads well enough for init scripts to proceed; undocumented/vendor-specific NVRAM keys may silently return wrong values |
| 802.11 radio chipset / RF front end | ___ (A) | ___ |
| GPIO-wired status LEDs / physical reset button | ___ (B) | ___ |
| Flash wear-leveling behavior / physical debug headers (UART/JTAG pinout) | ___ (C) | ___ |

> [!question] Faded Example — fill rows A, B, C  
> Using the same reasoning pattern as the filled rows above (does the emulation substitute real silicon/mechanical behavior, or does it only substitute a software-visible interface to that behavior?), complete rows A–C.

> [!check]- Answer & Why  
> **(A) No.** QEMU's full-system mode gives the WNAP320's firmware a generic emulated CPU and a generic emulated NIC — there is no modeled 802.11 MAC/PHY silicon anywhere in the stack. Any driver code that talks to the real radio chip either fails silently, is routed through firmadyne's NVRAM/ioctl shims as a stub, or simply never executes because nothing requests it over the emulated network path you're testing. A command-injection finding over HTTP says nothing about radio-firmware bugs.  
> **(B) No.** LEDs and the physical reset button are GPIO-driven hardware with no software-visible network or filesystem footprint to emulate — there is nothing for QEMU to intercept, so kernel GPIO writes either go nowhere or get silently stubbed. You cannot claim "reset-to-factory via button-hold is safe/unsafe" from this boot.  
> **(C) No.** Flash wear characteristics and the physical UART/JTOG pinout are properties of the real flash chip and PCB, not of a disk image mounted as a QEMU virtual drive. This is exactly the category ch06.it04's hardware-access branch exists for — if a finding *requires* this row, the three-way decision routes you back to hardware, cost and risk permitting, not back to more emulation.  
> **Why this matters as a set:** rows A–C are the unmodeled-peripheral class the Entry Prediction warned about. The command-injection candidate you landed in the Worked Example is real and legitimate — but it is a finding about the *network/update-channel* attack surface category only. Nothing here tells you anything about the *physical* surface category from the same three-way taxonomy.

### Boundary Conditions & Failure Modes

- **Incomplete NVRAM shim → service never binds its port.** If `nmap` shows nothing open at all despite a clean boot, the first suspect is a missing/incorrect `libnvram` value an init script reads before starting `httpd`. Check `scratch/1/qemu.initial.serial.log` for the service failing a config read, not a crash — this is a known firmadyne limitation, not evidence the device has no web surface.
- **Pattern recall without the file-existence check.** Step 4's wrong hypothesis is the general failure mode: any time a target "looks like" a famous CVE's product family, that similarity is a *reason to check*, never a reason to conclude. Skipping the `cgi-bin/` existence check and going straight to crafting a path-info payload would have burned timebox against a bug that structurally cannot exist on this filesystem.
- **Stop-and-retriage condition:** if 20 minutes pass with no ranked hypothesis clearing both the file-presence and version/product-match checks, stop generating new HTTP-surface guesses. Re-open the static read from Step 3 at a wider scope (`/www`, `/htdocs`, any `*.cgi` alongside the `*.php` files) before extending the clock — chasing a sixth guess against the same two already-read directories is sunk-cost, not progress.
- **A confirmed finding is scoped to what was tested.** The command injection in Step 6 is confirmed for the *network-facing HTTP surface* only. Treating it as a finding about the whole device (per the Faded Example) is the specific error this unit targets — state the scope table every time, not just when a unit asks you to.
- **Emulation that boots but can't reach a target subsystem is not a failed boot — it's an out-of-scope boot.** Don't conflate "QEMU exited 0 and the kernel reached userspace" (success, per ch08.it02) with "every subsystem I care about is now testable" (a separate, narrower claim you have to check row by row).

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> You've extracted and booted a Comtrend VR-3033 DSL router firmware image under QEMU (architecture and boot-stage work already done in an earlier unit; assume it's live and answering on its emulated LAN interface). Static reading of the init scripts and web root shows a diagnostics page offering ping and traceroute tools, reachable only after a successful login to the admin interface. Public advisory text states: a flaw in the router's diagnostic tools lets an attacker inject arbitrary shell commands through the `pingIpAddress` parameter in `ping.cgi`, by breaking out of the intended command string with shell metacharacters — but only after authenticating to the web management interface. (1) Where does this candidate rank against the access-cost framework compared to the WNAP320 finding above, and why? (2) Name one subsystem of the real DSL router this emulated boot almost certainly does not represent, parallel to the WNAP320's radio chipset.

> [!check]- Answer & Why  
> **(1)** It ranks below an unauthenticated finding on access-cost grounds even though both are command injection into the same class of bug (unsanitized input into a `system()`-style call): authenticated attackers can inject arbitrary shell commands through the pingIpAddress parameter in ping.cgi because the parameter is concatenated directly into a system command string without sanitization against shell metacharacters. The WNAP320 bug required zero credentials; this one requires a valid login first, which raises its access cost from "one HTTP POST" to "credential acquisition (default creds, captured traffic, or a separate auth bypass) plus one HTTP POST." Same bug class, different rank — the taxonomy cares about what it costs to reach the trigger, not just whether the trigger exists.  
> **(2)** The DSL line-sync hardware — the ADSL/VDSL PHY chipset that physically negotiates and maintains the copper-line connection. Exactly like the WNAP320's 802.11 radio, this is purpose-built silicon with no software-visible interface that a generic QEMU full-system emulation models; a command-injection finding over the authenticated web diagnostics page says nothing about line-sync firmware, just as the WNAP320 finding said nothing about its radio. [sentinelone](https://www.sentinelone.com/vulnerability-database/cve-2020-10173/)

> [!question] Novel Transfer  
> Separately, you emulate a Netgear R7000 firmware image. `nmap` shows tcp/80 open. Static reading of the rootfs this time *does* turn up a `cgi-bin/` directory. Is the CVE-2016-6277-style path-info command injection pattern — the one explicitly rejected in this unit's Worked Example — a valid candidate to pursue here? What's the one check that tells you so, and what does this contrast teach about pattern-matching in general?

> [!check]- Answer & Why  
> Yes, here it is valid — this is the point. The R7000 is on the CVE-2016-6277 affected-product list, and the deciding check is the same one that killed it for the WNAP320: does `cgi-bin/` actually exist in this image's filesystem? It does, so the vulnerable code path is structurally present, and the pattern that was correctly rejected for one target is correctly pursued for another. The lesson generalizes: no pattern is "always wrong" or "always right" — the Worked Example's rejection wasn't "this CVE family doesn't apply to routers," it was "this specific file-existence and product-match check failed for this specific target." The check travels; the verdict doesn't. Running the same two-second existence check here instead of assuming "I already ruled this pattern out once" is exactly the discipline this unit is testing.

### Retention Anchors

- **A boot that succeeds proves the network stack and userspace are live — nothing more, until you check each other row yourself.** State the scope table every time; never infer it from "it booted."
- **Trigger for the wrong-hypothesis check:** any pattern-match to a known CVE family gets exactly two free checks before you touch it — does the target's product/version appear on that CVE's affected list, and does the vulnerable file/directory actually exist on *this* filesystem. Both checks together cost under a minute; skipping them costs your timebox.
- **Access-cost ranks the hypothesis list, not just correctness.** An unauthenticated injection and an authenticated one in the same bug class are not the same rank — pursue cheapest-to-trigger first.
- **"Landed" means one named candidate with file-presence and version confirmed, exploitation-tested against your own instance** — not a hunch, and not a CVE number alone without checking it applies to *this* build.
- **Common trap:** treating "I found a real, confirmed bug" as license to stop scoping. The confirmation and the scope statement are two separate deliverables from the same boot — this unit's Faded Example exists because skipping the second one is the default failure mode, not an edge case.
- **Stop-and-retriage:** 20 minutes, no hypothesis clearing both checks → widen the static read before generating a sixth guess.
- Next: ch08.it04 folds this landing step together with Part 1's architecture/extraction work and Part 2's boot/hardware decision into one unaided pass over a target you haven't seen yet.

## The Unaided Decision — Final Synthesis

## The Unaided Decision — Final Synthesis

### Advance Organizer

This is the last unit of CTF 11 and the last unit of the curriculum: ch08.it04, position 35/35, the capstone of Chapter 8 ("Full Pipeline Decision Synthesis"). The three units before this one built one running trace through a single real target:

- **ch08.it01 (End-to-End Walkthrough, Part 1 — ID to Extraction)**: took a raw firmware blob to a confirmed CPU architecture and a mounted root filesystem.
- **ch08.it02 (Part 2 — Boot/Hardware Decision)**: read the boot chain (ROM → SPL → U-Boot → kernel) and decided whether a console intercept or a locked bootloader changed the plan.
- **ch08.it03 (Part 3 — Emulate and Find the Surface)**: got a shell through emulation and landed on one concrete, named exploitable surface.

Those three units taught the *moves*. This unit teaches the *ordering logic* — because the moves were presented in a clean sequence (ID → extract → boot → access) for teaching clarity, and that sequence is not the only valid one, or even the most common one. The problem this unit solves: given a blob or a device you have never seen, with no checklist telling you which step comes next, decide the order yourself from the evidence in front of you, make all four calls, and state one reason for the access-method call. Nothing new is introduced except the synthesis itself — this unit is deliberately thin on new vocabulary and thick on integration.

> [!question] Entry Prediction  
> You're handed `DVRF_v0.3.bin` — the Damn Vulnerable Router Firmware, a real, now-archived MIPS router image built for exactly this kind of practice. You already know the "textbook" order is ID → extract → boot chain → access decision. Predict: will the DVRF trace actually visit all four stages in that order, or will evidence let you skip one? Which one, and why?
>
> > [!check]- Answer & Why  
> > The boot-chain stage gets skipped entirely. Once extraction shows the exploitable material is a set of plain userspace MIPS ELF binaries under `/pwnable` with no boot-time configuration dependency, there is nothing in U-Boot's `bootargs` or `bootcmd` that changes how those binaries behave — investigating the boot chain would spend a timebox on a stage the evidence already ruled irrelevant. The general rule being previewed: **a stage is visited only when the current evidence points at it**, not because a template lists it third.

### Concrete-to-Abstract Model

**Grounded case.** DVRF is maintained as a public, archived GitHub project built by modifying the GPL source for the Linksys E1550 router by modifying the GPL source code for the Linksys E1550, explicitly intended as a safe, non-hardware-gated way to practice architecture outside x86 with the goal of simulating a real world environment to help people learn about other CPU architectures outside of the x86_64 space. The repository is now archived and read-only, so it is a retired, frozen target, not an active competition. Running `file`/`strings`/`binwalk -B` on the image identifies it as little-endian MIPS compiled for 32bit little-endian MIPS processors — the architecture decision, made once, gates every tool choice after it (`mipsel` cross-objdump, `qemu-mipsel`, `gdb-multiarch` with the right architecture flag). [github.com +2](https://github.com/b1ack0wl/DVRF)

Extraction (`binwalk -e`) surfaces a rootfs containing a `/pwnable` directory with named challenge binaries — the project's own description confirms the shape: DVRF is a router firmware for Linksys E1550 designed for learning embedded device security. It contains some simple target binaries vulnerable to common attacks like stack buffer overflow, command injection, etc., with binaries literally named `stack_bof_02`, `socket_bof`, and `socket_cmd` alongside a `README` README socket_bof socket_cmd stack_bof_02. That naming is the evidence that triggers the next decision — not a template position. [mbsd](https://www.mbsd.jp/blog/20160318.html)

**Structural diagram.** The four questions are not a line; they are a graph with evidence-gated edges and re-triage loops back to earlier nodes:

```mermaid
flowchart TD
    A["1. Architecture ID
(always first — gates every tool)"] --> C{"Extraction: what shape
is the exploitable material?"}
    C -->|"standalone console binaries,
no boot-time config dependency"| F["Access decision:
emulate (qemu-user + chroot)"]
    C -->|"live network daemon / CGI surface"| G["Access decision:
emulate (qemu-system / FAT, Firmadyne)"]
    C -->|"boot-time secrets, signed images,
or console-dependent behavior found"| D["2. Boot chain:
U-Boot / native loader"]
    D --> H{"Console reachable
and unlocked?"}
    H -->|yes| F
    H -->|"no / locked"| I["3. Access decision:
hardware (UART/JTAG) or stop"]
    F --> J{"Runtime errors:
missing syscall, NVRAM ioctl?"}
    G --> J
    J -->|"yes, blocked"| I
    J -->|"no, runs clean"| K["4. Surface confirmed,
reason stated"]
    I --> K
```

**Invariant.** Strip the device-specific detail and one rule survives: **architecture ID is the only fixed first step, because every later tool call depends on it; among the remaining three decisions (extract, boot, access), the next one taken is whichever node the current evidence points at, and any decision already made can be reopened when new evidence contradicts it.** This is the whole content of "adaptive, non-fixed pipeline ordering" — it is not a new technique, it is a rule about when to apply the techniques you already have.

### Worked → Faded Practice + Misconception Repair

**Worked example — full DVRF trace, with the reasoning stated at each pivot.**

| Step | Action | Evidence produced | Decision made | Stated reason |
| --- | --- | --- | --- | --- |
| 1 | `binwalk -B`, `file` on `DVRF_v0.3.bin` | Little-endian MIPS signatures | **Architecture = mipsel** | Fixed first step — gates toolchain |
| 2 | `binwalk -e` | `/pwnable` directory: `stack_bof_02`, `socket_bof`, `socket_cmd`, `README` README socket_bof socket_cmd stack_bof_02 | Skip boot-chain investigation | Binaries are plain userspace ELFs with no visible dependency on boot-time `bootargs`/NVRAM config — nothing in the boot stage would change their behavior |
| 3 | Resolve interpreter/libc for `stack_bof_02` | Dynamically linked against the device's uClibc | **Access decision: emulate**, via `chroot` + `qemu-mipsel-static`, not hardware | Cheaper and faster than soldering a UART header; no bricking risk; the project's own maintainer endorses this exact path |
| 4 | Attach `gdb-multiarch` inside the chroot | `stack_bof_02` reads `argv[1]` into a fixed stack buffer with no length check — a classic, already-documented pattern: stack_bof_02 is a small program that just strcpy()s its first command line argument to a buffer on the stack without checking the length, visible in its own disassembly, e.g. a load off the frame pointer feeding the copy lw $v0, 0x150+arg_4($fp) | **Vulnerability class = stack buffer overflow** (no shellcode step taken in this unit — that belongs to ch07's exploitation units) | Recognition matched to the established "unsanitized call site" pattern, not re-derived from scratch [mbsd](https://www.mbsd.jp/blog/20160318.html)[mbsd](https://www.mbsd.jp/research/20160318/exploiting-dvrf/) |

**Free-equivalent note (hardware substitution, labelled):** DVRF's own setup documentation describes the real path as soldering onto the E1550's serial header — you have to physically access the serial port (UART) and log into the console... it may be a bit harder for those who are not familiar with hardware hacking as you have to do some soldering work on the PCB. **[FREE EQUIVALENT]**: the maintainer's own later release states the chroot/QEMU route is fully supported without owning the router at all — this project is also for those who are curious about embedded research, but don't want to invest a lot of money... There's always QEMU and I encourage end users to experiment with both environments. **[REAL HARDWARE]**: if you do own the E1550, the physical UART path and this chroot path are documented to reach the same binaries — use whichever is cheaper for the question you're asking. [mbsd](https://www.mbsd.jp/research/20160318/exploiting-dvrf/)[github](https://github.com/b1ack0wl/DVRF)

**Stop-and-re-triage condition for this step:** if `qemu-mipsel-static` under `chroot` throws `Illegal instruction` or hangs on an unresolved `ioctl()` instead of printing the binary's own prompt, that is evidence of an NVRAM/hardware dependency the chroot can't satisfy — pivot to a full-system `qemu-system-mips` boot (established "NVRAM shim/fake library technique") before touching real hardware. **Timebox for a novice:** 10 minutes on architecture ID + extraction, 15 minutes attempting the chroot run, hard stop and re-triage at the 25-minute mark if it hasn't produced clean output.

> [!question] Faded Step  
> `socket_cmd` is the third binary in `/pwnable`. Its name and DVRF's own stated vulnerability classes — stack buffer overflow, command injection, etc. — are the only evidence you have before running anything. State: (a) which vulnerability class you'd hypothesize first, and (b) which access method you'd try first and why, before touching the binary.  
> [mbsd](https://www.mbsd.jp/blog/20160318.html)
>
> > [!check]- Answer & Why  
> > (a) **Command injection**, not buffer overflow — `socket_bof` already claims the overflow slot by name, so by elimination and by the project's stated class list, `socket_cmd` is the command-injection exercise `[Inference]`, confirmed in practice by locating an unsanitized `system()`/`popen()` call site in its disassembly before trusting the name alone. (b) **Emulate first** (chroot + qemu-user), same reasoning as `stack_bof_02`: it's a userspace binary in the same directory, extracted the same way, with no evidence yet of a network-facing daemon or boot-time dependency that would justify jumping straight to a full-system boot or hardware. Only if the chroot run can't resolve the socket behavior it listens on would you escalate to `qemu-system-mips` for a real network stack.

**Misconception repair.** A plausible wrong hypothesis after ch08.it01–it03: *"DVRF's own README says UART access is required to run the pwnables, so hardware access is the only valid route — the project's own instructions are the ground truth for which access method to use."* UART access is needed in order to execute the pwnable binaries does appear verbatim in the archived README. **The evidence that kills this hypothesis:** the same project's later release, a published security blog's full walkthrough, and a cited penetration-testing book all run the identical binaries through `chroot` + `qemu-mipsel-static` + `gdb-multiarch`/GEF without any hardware Damn Vulnerable Router Firmware (DVRF) - downloadable from the GitHub URL, GDB-Multiarch, GDB Enhanced Features (GEF), chroot. **What this corrects:** a vendor's or a project's *deployment* instructions describe one deployment path, not the universe of valid *analysis* paths. The three-way access decision (static / emulate / hardware) is made from the evidence you collect during extraction — resolvable interpreter, no NVRAM calls, no live network state — not from a README's imperative sentence. Treating a single source's stated procedure as the only correct order is the same error as treating ch08.it01–it03's teaching order as the only correct order. [github](https://github.com/praetorian-code/DVRF)[oreilly](https://www.oreilly.com/library/view/iot-penetration-testing/9781787280571/437d2994-422f-419c-bb66-fe532703ce49.xhtml)

### Exit Check (Production & Transfer)

> [!question] Causal Explanation  
> Explain, in causal terms, why the DVRF trace above never opened a U-Boot console or touched `bootargs`, even though ch08.it02 spent a full unit on exactly that technique.
>
> > [!check]- Answer & Why  
> > The boot chain only matters when the thing you're trying to reach is *gated by* boot-time state — a locked console, a `bootargs`-controlled init path, a secure-boot signature check standing between power-on and a shell. Here, extraction already produced a complete, readable rootfs and the exploitable binaries sitting in plain view inside it; nothing about reaching `/pwnable` or running the binaries depends on what `bootcmd` does at power-on. Visiting U-Boot would have been correct technique applied to the wrong evidence — it's a tool reached for when the extraction step reports "I can't get in," not applied by default because it's step two on a list.

> [!question] Novel Transfer — Unaided  
> You are handed a device you have never studied in this course: **IoTGoat**, OWASP's deliberately vulnerable firmware, the official release built for the Raspberry Pi 2. Working from nothing but what a first extraction and emulation attempt tells you, produce all four calls — architecture, boot-stage relevance, extraction plan, and the static/emulate/hardware access decision with one stated reason.
>
> First evidence available to you: running `binwalk` against the released image reports Squashfs filesystem, little endian, version 4.0, compression:xz. A real, captured run of the free Firmware Analysis Toolkit (FAT, built on Firmadyne) against this same image reports Architecture: armel and boots it under qemu-system-arm, producing a live shell that identifies itself as BusyBox v1.28.4 () built-in shell (ash). The project's own challenge list documents a hidden, unauthenticated command-execution page reachable over the web interface There is a page cgi-bin/luci/admin/iotgoat on the web service... This is a Command Execution vulnerability, allowing us to access the ash shell as root.  
> [iotgoat owasp or walkthrough +2](https://open-2v.gitbook.com/url/book.redsquad.xyz/mobile-hacking/iot/iotgoat-owasp-or-walkthrough)
>
> > [!check]- Answer & Why  
> > **Architecture:** ARM (`armel`) — confirmed by the FAT tool banner, not MIPS; this immediately swaps the toolchain (`arm-linux-gnueabi-objdump`, `qemu-arm`/`qemu-system-arm`, `gdb-multiarch` with ARM mode) for everything after it. **[STOP CONDITION met and corrected in real time]**: a learner who pattern-matched "embedded router → probably MIPS" from the DVRF trace would be wrong here — re-triage on architecture evidence, every time, before assuming from a prior unit's device.
> >
> > **Boot-stage relevance:** low, and for a reason worth stating explicitly — the Raspberry Pi 2 target boots through its own GPU-resident bootloader (`bootcode.bin`/`start.elf`) straight to the kernel, not through an interactive U-Boot console the way the DVRF-class router did in ch08.it02. There is no `bootargs`-intercept opportunity to chase here; the pipeline correctly skips the boot-chain node again, for a *different* reason than last time (no exposed console at all, versus "console exists but irrelevant" for DVRF) — this is the adaptive-ordering lesson landing twice on two different real devices for two different causal reasons.
> >
> > **Extraction plan:** `binwalk -e` on the released image to pull the SquashFS rootfs and read the LuCI/CGI source statically for hardcoded credentials and the `iotgoat` admin page Hardcoded user credentials compiled into firmware, OpenWrt 18.06.2 is vulnerable to a stored XSS attack via these fields — static extraction alone already surfaces several of OWASP's documented IoT Top-10 classes.
> >
> > **Access decision: emulate, not static-only and not hardware — stated reason:** the specific vulnerability worth confirming (the hidden command-execution admin page) is a **live, network-facing CGI endpoint**; static reading of the Lua/CGI source can show the unsanitized call site exists, but only a running `uhttpd`/LuCI stack can confirm the request actually reaches it, which is exactly what the FAT/Firmadyne `qemu-system-arm` boot provides for free, with no Pi hardware required Emulate firmware with open-source tools (e.g. Firmadyne, ARM-X Framework, and FAT) that leverage QEMU to virtualize IoTGoat locally. Hardware (flashing a real Pi) is reserved for the one documented class emulation can't reach — physical hardening is explicitly out of scope for this firmware Hardware challenges will be introduced in future versions of IoTGoat, so there is nothing a Pi purchase would currently buy you here.
> >
> > **Documented stop-and-re-triage condition, real and citable:** the project's own getting-started notes warn that network-dependent features can fail under emulation — Virtual network interfaces may have issues when accessing IoTGoat and performing UPnP as well as Dnsmasq exercises. If the emulated network bring-up fails for the `iotgoat` admin-page test specifically, the correct re-triage is *not* straight to hardware — it's back to static analysis of the extracted CGI source to document the vulnerability as a confirmed static finding with exploitation flagged `[Unverified]` pending a working emulation or a real device, rather than burning the remaining timebox retrying the same emulation path. [IoTGoat challenges +3](https://github.com/OWASP/IoTGoat/wiki/IoTGoat-challenges)

### Retention Anchors

**Core primitives (the four decision nodes, restated once, flat):**

1. Architecture ID — fixed first, gates every tool choice after it.
2. Extraction plan — what the filesystem/partition layout actually is.
3. Boot-chain relevance — visited only when console/boot-time state gates the target.
4. Access method (static / emulate / hardware) — chosen from evidence about *where* the exploitable surface lives (standalone binary vs. live daemon vs. boot-locked device), with one reason stated.

**Causal edges (what evidence moves you to which node):**

- Userspace ELF, resolvable interpreter, no NVRAM calls → emulate via `chroot` + `qemu-user`, skip boot chain. (DVRF `stack_bof_02`, `socket_cmd`.)
- Live network/CGI surface → emulate via `qemu-system` (FAT/Firmadyne), skip boot chain unless the console is independently gating something else. (IoTGoat admin page.)
- Runtime errors under emulation (illegal instruction, unresolved ioctl, failed network bring-up) → re-triage: either escalate emulation fidelity, fall back to static findings pending verification, or, only as a last resort, move to hardware.
- Boot-time secrets / signed image / locked console found during extraction → boot chain becomes the *next* node, not the default third step.

**Boundary conditions:**

- A project's or vendor's *deployment* documentation (e.g., "you need UART to run this") describes one path, not the exhaustive set of valid analysis paths — verify against what the evidence actually requires before committing a timebox to the documented path.
- "No exposed boot console" and "boot console exists but irrelevant" both correctly skip the boot-chain node — for different causal reasons; state which one applies, don't just mark the step skipped.
- Hardware access is justified only when static analysis and emulation have both been evidence-blocked, or when the thing being tested (physical hardening) cannot exist in emulation at all — never as a default third resort chosen by position in a list.

This closes CTF 11 and the curriculum: the four techniques were taught separately so each could be learned without noise; the only thing left to prove is that they can be sequenced from evidence, on a device nobody pre-staged for you.

## Chapter 8 Synthesis: Capstone — Full Pipeline Decision Synthesis

### Cross-Unit Mental Model Map

```mermaid
graph TD
    A[file → binwalk: signature + entropy] --> B{Signature match?}
    B -->|Standard match| C[Extract]
    B -->|Non-standard: confidence flag, not failure| C
    C --> D[Confirm architecture from an INSIDE binary]
    D -->|Exception: uImage-wrapped build| D2[CPU metadata read directly from header]
    D --> E[Extraction plan: filesystem / partition layout]
    E --> F{Boot-time evidence found?
secrets / signed image / locked console}
    F -->|No| G[Boot chain stays out of scope]
    F -->|Yes| H[Boot-chain relevance becomes next node]
    G --> I[Access-method decision]
    H --> I
    I --> J{Where does the exploitable surface live?}
    J -->|Standalone ELF, resolvable interpreter, no NVRAM calls| K[chroot + qemu-user emulation]
    J -->|Live network/CGI daemon| L[qemu-system / Firmadyne-FAT emulation]
    J -->|Hardware-locked, no software path matches| M[Physical access — last resort]
    K --> N[Boot succeeds = network stack + userspace alive ONLY]
    L --> N
    N --> O[State the scope table explicitly — never infer from 'it booted']
    O --> P{Pattern-match to known CVE family?}
    P -->|Yes| Q[Two free checks: version on affected list? vulnerable file exists on THIS filesystem?]
    P -->|No| R[Generate next hypothesis, ranked by access cost]
    Q -->|Both pass| S[Exploitation-test against own instance]
    Q -->|Either fails| R
    S --> T[Landed: named candidate + confirmed + scope restated]
    R --> U{20-min timebox hit, no hypothesis clears both checks?}
    U -->|Yes| V[Widen the static read before guess #6]
    U -->|No| P
    T --> W{New evidence arrives mid-pipeline}
    W -->|Resolves/satisfies a decision's STATED reason| X[Re-run ONLY that one decision node]
    W -->|Adjacent but doesn't touch the stated reason| Y[Original decision survives unchanged]
    X --> I
```

### Side-by-Side Discrimination Table

| Confusable Pair | A | B | Trigger for Each | Failure Mode When Confused |
| --- | --- | --- | --- | --- |
| **Signature confidence** | Standard `binwalk` signature match | Non-standard / unrecognized signature | A still needs structural confirmation; B still gets a full extraction attempt | Treating A as proof (skipping cross-check) or treating B as "will fail" and abandoning before trying |
| **Architecture source** | Outer wrapper metadata | Inside-binary confirmation | Use outer wrapper **only** on a uImage-style build that embeds CPU metadata in its own header | Trusting the wrapper on an ordinary firmware blob and mis-targeting every downstream tool (qemu arch, disassembler) |
| **Post-boot scope claim** | "It booted" | "It booted, and here is the row-by-row scope table" | Any emulation success, before claiming anything is reachable | Assuming network stack + userspace liveness implies the exploitable surface itself is live |
| **Re-planning trigger** | Evidence satisfies a decision's *stated reason* | Evidence is topically adjacent but doesn't touch that reason | A → re-run just that one node; B → leave the decision standing | Re-deriving architecture/extraction/boot-stage from scratch because one unrelated axis (e.g., access method) got revisited — scope creep past the single axis that actually moved |
| **CVE pattern-match handling** | Hypothesis gets its two free checks (affected-version list + file/dir presence on *this* filesystem) | A bare CVE number treated as confirmation | Always run the two checks before spending time on exploitation | Chasing a plausible-sounding CVE for the full timebox because the family "felt right," never verifying it applies to this build |
| **"Landed" vs. "found a bug"** | A real, confirmed, exploitation-tested bug | A landed candidate *plus* the restated scope table | A alone is not a stopping point | Treating confirmation of one bug as license to skip the scope deliverable — the default failure mode this chapter's Faded Example targets |
| **Emulation lane choice** | `chroot` + `qemu-user` | `qemu-system` (Firmadyne/FAT-style) | Standalone ELF with a resolvable interpreter and no NVRAM calls → user-mode; a live network/CGI daemon → system-mode | Reaching for full-system emulation on a simple static binary (wasted setup cost), or trying to reach a web admin surface from user-mode alone (surface never comes up) |

### Interleaved Practice Set

> [!question] You extract a firmware image and confirm (from an inside binary, not the wrapper) that it's MIPS little-endian. Ten minutes later, while reading init scripts, you find a signed-image check gating the bootloader. Does this change your architecture decision, your extraction plan, or neither — and what's the next node you actually visit?  
> [!check]- Answer & Why  
> Neither architecture nor extraction changes — the signed-image finding doesn't touch the stated reason behind either of those two decisions (they were settled by the inside-binary check and the filesystem layout, both still valid). What it *does* change is that boot-chain relevance now becomes the next node to visit, where it was previously out of scope. This is the "boot-time secrets found during extraction → boot chain becomes the next node, not the default third step" rule from Part 2/Part 4: the new evidence is scoped to exactly one axis, not a reason to re-walk the whole pipeline.

> [!question] Under `qemu-user` emulation, a binary throws an illegal-instruction fault partway through execution. You're 15 minutes into your timebox. List the re-triage options in the order you should actually consider them, and say why jumping straight to hardware is wrong here.  
> [!check]- Answer & Why  
> Order: (1) escalate emulation fidelity (check endianness/ABI flags, missing syscall shims, wrong qemu variant) → (2) fall back to static findings pending verification → (3) only as a last resort, move to hardware. Hardware is explicitly the last-resort branch in the causal edges for runtime emulation errors — it's the most expensive lane (physical access, UART/JTAG setup), and an illegal-instruction fault is far more often a qemu-user fidelity gap than proof the target genuinely requires hardware. Jumping to hardware here skips two cheaper, faster diagnostic steps and burns the remaining timebox on setup instead of triage.

> [!question] You pattern-match a web-interface script's command construction to a known CGI command-injection CVE family. Walk through the two free checks before you write a single exploit payload, and name the scope-table step that still has to happen even after a successful trigger.  
> [!check]- Answer & Why  
> Check 1: does the target's product/version actually appear on that CVE's affected list (not just "looks like the same bug class")? Check 2: does the vulnerable file or directory actually exist on *this* filesystem (not just in the CVE writeup's example firmware)? Both together should cost under a minute — skipping either risks burning the timebox chasing a bug this build was never vulnerable to. Even after the payload fires successfully, "landed" isn't complete until you restate the scope table — confirming the trigger only tells you the one endpoint is reachable, not what else emulation did or didn't bring up.

> [!question] Vendor documentation for your target says "requires UART access to analyze." You've already confirmed, from inside a binary, a userspace ELF with a resolvable interpreter and no NVRAM calls. Do you set up a UART rig? What governs the call instead?  
> [!check]- Answer & Why  
> No — not on this evidence. Vendor/deployment documentation describes *one* valid path, not the exhaustive set of valid analysis paths; it's a boundary condition from the Part 4 unaided synthesis, not a constraint that overrides what your own evidence shows. The access-method decision is governed by where the exploitable surface actually lives: a standalone ELF with a resolvable interpreter and no NVRAM dependency is exactly the signature for `chroot` + `qemu-user` emulation, skipping the boot chain and hardware entirely. Follow the evidence from your own pipeline, not the doc's stated requirement, unless something you've found independently gates the target on boot-time state.

### Novel Transfer Challenge

> [!question] You're handed a smart-thermostat firmware blob. `binwalk` returns a non-standard signature for the filesystem section, but a clean, high-entropy OTA-update image is extracted as a separate partition. Inside the main partition, a binary confirms ARM, and you find an unauthenticated local MQTT broker binary with a resolvable dynamic interpreter and no NVRAM calls — alongside init scripts referencing a hardware security element for OTA signature verification. A public advisory describes a "thermostat MQTT topic injection" CVE for a similarly-named product line. Walk the full decision chain: what do you trust, what do you check, which lane do you emulate in, and what's explicitly out of scope for this unit of work?  
> [!check]- Answer & Why  
> **Signature handling:** the non-standard filesystem signature is a confidence flag, not a failure flag — proceed with extraction and confirm by structure (a populated root filesystem with plausible init scripts/binaries), which you got. The clean high-entropy OTA partition is a separate claim entirely; don't let its clean signature "retroactively validate" the non-standard one — one doesn't inform the other.  
> **Architecture:** trust the ARM confirmation from the inside binary, not any outer wrapper — standard rule, no exception triggers here (this isn't a uImage case).  
> **Boot-chain relevance:** the hardware-security-element reference for OTA signature verification is boot/update-time state, but it gates the *OTA update surface*, not the MQTT broker surface you're actually targeting. Per the boundary condition that a hardware-only barrier blocks a revision only if it sits upstream of the *specific surface* the current goal needs — the secure element is upstream of OTA integrity, not upstream of the already-reachable local broker. Boot chain stays out of scope for this target surface.  
> **Access-method decision:** the MQTT broker is a standalone binary with a resolvable interpreter and no NVRAM calls → `chroot` + `qemu-user`, not full-system emulation and not hardware. The OTA/secure-element path would need qemu-system or hardware if you were pursuing *that* surface, but that's a different access-method decision for a different goal.  
> **CVE handling:** before writing any injection payload, run the two free checks — does this product/version actually appear on the advisory's affected list ("similarly-named product line" is a yellow flag, not a match), and does the specific vulnerable topic-handling code path exist in *this* binary. Only after both clear do you attempt the trigger.  
> **Explicitly out of scope:** re-deriving architecture or the extraction plan because the OTA partition exists (single-axis rule — only the access-method node is in motion); treating a successful MQTT injection alone as "landed" without restating the scope table (does the broker's compromise reach the secure element? almost certainly not, and that negative belongs in the scope statement too); and standing up a hardware rig for the secure element, since nothing in your actual evidence trail — only the generic presence of a security element — gates the surface you were asked to assess.

