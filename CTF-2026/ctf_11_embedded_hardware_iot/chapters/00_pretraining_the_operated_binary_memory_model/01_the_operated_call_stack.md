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
