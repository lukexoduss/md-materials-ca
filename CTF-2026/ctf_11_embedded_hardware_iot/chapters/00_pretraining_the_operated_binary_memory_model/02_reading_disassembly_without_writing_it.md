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
