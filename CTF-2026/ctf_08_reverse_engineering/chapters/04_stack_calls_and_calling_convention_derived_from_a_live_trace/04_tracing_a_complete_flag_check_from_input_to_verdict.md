## Tracing a Complete Flag Check from Input to Verdict

### Advance Organizer

**Where you are.** Chapter 4, unit 4. Two earlier facts do the heavy lifting here.

- **ch04.it03:** a function's first integer arguments sit in `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9`, and its result comes back in `rax`.
- **ch03.it03:** `cmp` subtracts two values only to set flags, and a conditional jump (`jne`, `jz`, …) reads one flag to choose the next instruction.

**The problem.** You are handed a stripped program with no names, no source and hundreds of instructions. Somewhere inside is the one decision that separates "right" from "wrong". You will produce one artifact, an **annotated trace**: a table of address, instruction, observed state and reason, running from the moment input arrives to the moment the verdict is printed. You mark the decisive branch in it and state the accepted input. Any pseudo-code comes *after* the table, derived from it.

Four words, defined once:

| Term | Meaning in this unit |
| --- | --- |
| **Verdict** | The program's yes/no outcome, visible as a message printed or an action taken. |
| **Decisive branch** | The conditional jump whose direction selects the success path or the failure path. |
| **Trace** | A record of instructions actually executed, with registers and memory observed along the way. |
| **Decoy** | Instructions that do work but never affect the verdict. |

**Artifact and environment (pinned).**

| Item | Value |
| --- | --- |
| Artifact | picoCTF 2022 "Bbbbloat" (Reverse Engineering, 300 pts), retired. Third-party mirror: `github.com/Tzion0/CTF`, path `PicoCTF/2022/Reverse_Engineering/Bbbbloat/bbbbloat` |
| Pin | 14472 bytes, sha256 `6676a9c9e4eb5870c7312e21c403f5ea7b34c9ed510d161e049d26fcde3f705d` |
| Observed on | Ubuntu 24.04.5: gdb 15.1-1ubuntu1~24.04.1, ltrace 0.7.3, strace 6.8, binutils 2.42. This was the only image I could run. |
| Your image | `debian:bookworm`. Install with `apt install -y gdb ltrace strace binutils file curl`. **[Unverified]** I did not run bookworm. Expect older tool versions (my recollection: gdb 13.x, binutils 2.40) and small wording differences in gdb output. |
| Licensed tools | None needed. Everything is free. |

**Timebox (novice): 90 minutes.** Triage 10, anchor on input 15, locate the load 15, trace 20, write the table and pseudo-code 30. **Stop and re-triage if** no decisive branch is identified at 30 minutes. The fallback is in the last section of this unit.

> [!question] Entry Prediction  
> You run the program, type `15`, and it prints a "Sorry" message. Before looking at any machine code, commit to three predictions:  
> (a) What will `echo $?` print right after the run?  
> (b) What kind of instruction pair decides the verdict?  
> (c) When that decision is made, where in memory is your `15`?

> [!check]- Answer & Why  
> (a) **0.** This is the trap in the prediction. Exit status is only the pass/fail channel when the programmer makes it one, and this program returns 0 on both paths (you will see the `mov eax, 0` that does it). The verdict is the text on screen.  
> (b) A `cmp` (or `test`) followed by a conditional jump. That is the only way compiled code makes a two-way choice.  
> (c) In a small slot on the stack. `scanf` needs a destination address and the program must have passed one in `rsi`. You will read that address off the register. If you guessed "in a register", the register only holds it after the program loads it from that slot.

### Concrete-to-Abstract Model

**Step 1: black-box triage.** This is the ch01 toolkit and costs about ten minutes.

```bash
# Image: ubuntu:24.04 (observed). Packages: binutils 2.42, file, strace 6.8, ltrace 0.7.3
curl -L -o bbbbloat https://raw.githubusercontent.com/Tzion0/CTF/master/PicoCTF/2022/Reverse_Engineering/Bbbbloat/bbbbloat
sha256sum bbbbloat; chmod +x bbbbloat; file bbbbloat
```

```text
6676a9c9e4eb5870c7312e21c403f5ea7b34c9ed510d161e049d26fcde3f705d  bbbbloat
bbbbloat: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=99c5c1ce06be240322c15bcabc3cd90318eb2003, for GNU/Linux 3.2.0, stripped
```

```bash
strings -n 8 bbbbloat | grep -iE "favorite|sorry|picoCTF|number"
echo 15 | ./bbbbloat; echo "exit=$?"
echo 15 | ltrace ./bbbbloat
```

```text
What's my favorite number? 
Sorry, that's not it!
What's my favorite number? Sorry, that's not it!
exit=0
printf("What's my favorite number? ")            = 27
__isoc99_scanf(0x55c3c9066020, 0x7ffe616fcbb0, 0xd2c49, 0xd2c49) = 1
puts("Sorry, that's not it!")                    = 22
```

Reading these results:

- `stripped` plus PIE means the program's own functions have no names. `break main` fails (observed: `Function "main" not defined.`). Library functions still have names, because the dynamic linker needs them.
- `strings` finds both messages and no flag or secret. The secret is not stored as readable text.
- `ltrace` shows `scanf` with format `"%d"` (the format string is the byte sequence `25 64 00` in `.rodata`; you can confirm with `objdump -s -j .rodata bbbbloat`). So the input is a **number**, and there is no `strcmp` to spy on. The compare must be done by the program itself.
- `exit=0` on the failure path. Remember it.

**Step 2: anchor on the input, then read the structure.** The causal chain you will verify is below.

```mermaid
flowchart TD
  A["0x1459 call scanf: rsi = address of 4-byte slot rbp-0x40"] --> B["0x145e-0x14c5 decoy arithmetic: touches only rbp-0x3c"]
  B --> C["0x14c8 mov eax, DWORD PTR rbp-0x40: first read of the input"]
  C --> D["0x14cb cmp eax, 0x86187: sets ZF"]
  D --> E{"0x14d0 jne 0x1583: reads ZF"}
  E -->|"ZF=0, jump taken"| F["0x1583 lea rdi to Sorry message, 0x158a call puts"]
  E -->|"ZF=1, falls through"| G["0x14d6 onward: call 0x1249, fputs flag, 0x1581 jmp"]
  F --> H["0x158f mov eax, 0 then return: exit status 0"]
  G --> H
```

The invariant behind the diagram, which you can apply to any flag check:

> **Input lands at an address the program handed to an input function. Some instruction later loads from that address. A compare sets flags. A conditional jump reads them. The two successors differ in what verdict they produce.**

Two tests separate the decisive branch from everything else.

- **Test A (input-dependence):** is the compared value derived from the input buffer?
- **Test B (verdict-divergence):** do the two successors lead to different verdict outputs?

A branch that fails either test is not your target. A branch that passes both may still not be the *whole* answer (see the length-check misconception below).

### Worked → Faded Practice + Misconception Repair

#### Worked example: the full trace for a wrong input (`15`)

**Decision log.** Each row states what triggered the choice and what was rejected.

| Observed artifact | Technique chosen | Rejected, and why |
| --- | --- | --- |
| `stripped`, and `Function "main" not defined.` | Break on a *library* function by name | Finding `main` by hand needs tools from ch05. |
| `ltrace` line `__isoc99_scanf(...)` (this gives the exact symbol name) | Break on `__isoc99_scanf`, read `rdi`/`rsi`, then `finish` | Breaking at program start puts you at the top of ~100 irrelevant instructions. |
| No `strcmp` in `ltrace` | Expect a numeric compare against an immediate | Hunting for the secret with `strings`. It found nothing. |

**Session 1: anchor on the input.** The `(gdb)` prompts are added by me. Output lines are verbatim, with `warning:` and thread-debugging noise trimmed. I fed these exact commands to gdb non-interactively to capture them.

```text
# Image ubuntu:24.04, gdb 15.1-1ubuntu1~24.04.1; input file made with: echo 15 > in15.txt
(gdb) set disassembly-flavor intel
(gdb) break __isoc99_scanf
Breakpoint 1 at 0x1140
(gdb) run < in15.txt
Breakpoint 1, __isoc99_scanf (format=0x555555556020 "%d") at ./stdio-common/isoc99_scanf.c:25
(gdb) x/s $rdi
0x555555556020:	"%d"
(gdb) p/x $rsi
$1 = 0x7fffffffe800
(gdb) finish
0x000055555555545e in ?? ()
Value returned is $2 = 1
```

Note on `Breakpoint 1 at 0x1140`: that is the program's stub for `scanf`, which exists before the program is loaded. The source-file and `Value returned` lines appear because Ubuntu's gdb package pulls in libc debug data. **[Unverified]** On bookworm without `libc6-dbg` I expect plain `in __isoc99_scanf () from /lib/x86_64-linux-gnu/libc.so.6`. The addresses are what matter.

What each line proves:

- `rdi` holds the format `"%d"`, and `rsi` (the second argument) holds the address where the number will be stored: `0x7fffffffe800`. This is the **input buffer**.
- `finish` ran until `scanf` returned, landing at `0x55555555545e`. That is the instruction right after the `call`. It is inside the program's own code, and we got there without knowing any function name.
- `rax = 1` is `scanf`'s return value, "one item converted".

Stack addresses depend on your environment and will differ. The *difference* between `rbp` and the buffer will not (next step).

**Session 2: from the load to the verdict.** The offset `0x14c8` comes from a pipe, not from reading the whole program:

```bash
objdump -d -M intel --no-show-raw-insn bbbbloat > bbbbloat.s
grep -B1 -A3 'DWORD PTR \[rbp-0x40\]' bbbbloat.s
```

```text
    14c5:	mov    DWORD PTR [rbp-0x3c],eax
    14c8:	mov    eax,DWORD PTR [rbp-0x40]
    14cb:	cmp    eax,0x86187
    14d0:	jne    1583 <strdup@plt+0x433>
    14d6:	mov    DWORD PTR [rbp-0x3c],0x3078
```

Two cautions. First, `<strdup@plt+0x433>` is not a function name. On a stripped file `objdump` labels an address with the nearest earlier symbol plus an offset, which is misleading. Second, `grep 'rbp-0x40'` over the whole file returns exactly two lines (`1446: lea rax,[rbp-0x40]` and `14c8`), so nothing else in the program reads the slot.

Now run to the load. The first line of `info proc mappings` gives the PIE base `0x555555554000`, and `0x555555554000 + 0x14c8 = 0x5555555554c8`.

```text
(gdb) break *0x5555555554c8
Breakpoint 2 at 0x5555555554c8
(gdb) continue
Breakpoint 2, 0x00005555555554c8 in ?? ()
(gdb) info registers rbp
rbp            0x7fffffffe840      0x7fffffffe840
(gdb) x/dw $rbp-0x40
0x7fffffffe800:	15
(gdb) x/dw $rbp-0x3c
0x7fffffffe804:	863305
(gdb) x/3i $rip
=> 0x5555555554c8:	mov    eax,DWORD PTR [rbp-0x40]
   0x5555555554cb:	cmp    eax,0x86187
   0x5555555554d0:	jne    0x555555555583
(gdb) nexti
0x00005555555554cb in ?? ()
(gdb) info registers rax
rax            0xf                 15
(gdb) nexti
0x00005555555554d0 in ?? ()
(gdb) info registers eflags
eflags         0x287               [ CF PF SF IF ]
(gdb) nexti
0x0000555555555583 in ?? ()
(gdb) x/2i $rip
=> 0x555555555583:	lea    rdi,[rip+0xa99]        # 0x555555556023
   0x55555555558a:	call   0x5555555550f0 <puts@plt>
(gdb) nexti
0x000055555555558a in ?? ()
(gdb) x/s $rdi
0x555555556023:	"Sorry, that's not it!"
(gdb) continue
What's my favorite number? Sorry, that's not it!
[Inferior 1 (process 482) exited normally]
```

`x/dw` is the same `x` command you know, with format `d` (signed decimal) and size `w` (a 4-byte word).

#### The annotated trace (the primary artifact)

| Address (PIE offset) | Instruction (Intel) | Observed state | Why it matters |
| --- | --- | --- | --- |
| `0x1459` | `call __isoc99_scanf@plt` | `rdi` → `"%d"`; `rsi` = `0x…e800` | Input acquisition. `rsi` is the buffer. |
| `0x145e` | *(return address)* | `rax = 1` | `scanf` converted one number. |
| `0x145e`–`0x14c5` | 26 instructions | `[rbp-0x3c]` ends at `863305` | **Decoy.** Touches only `[rbp-0x3c]` and immediates. |
| `0x14c8` | `mov eax, [rbp-0x40]` | `eax = 0xf` (15) | First instruction to read the input. Passes Test A. |
| `0x14cb` | `cmp eax, 0x86187` | flags: `ZF = 0` | Compares input to a constant held by the program. |
| **`0x14d0`** | **`jne 0x1583`** | **taken** (`rip = …583`) | **Decisive branch.** Reads `ZF`. |
| `0x1583` | `lea rdi, [rip+0xa99]` | `rdi` → `"Sorry, that's not it!"` | Failure message. Passes Test B. |
| `0x158a` | `call puts@plt` | prints Sorry | Verdict emitted. |
| `0x158f` | `mov eax, 0` … return | exit status 0 | Same on both paths. |

Reading `0x287`: `ZF` is not set (gdb lists `CF PF SF IF`), so `jne`, "jump if not equal", jumps. The other flags are side effects of the subtraction that `jne` ignores.

**Accepted input.** `0x86187 = 8·65536 + 6·4096 + 1·256 + 8·16 + 7 = 549255`. Check it:

```text
$ echo 549255 | ./bbbbloat; echo ''exit=$?"
What's my favorite number? picoCTF{cu7_7h3_bl047_36dd316a}
exit=0
```

The flag text varies between copies of this challenge (another public writeup shows a different suffix), while the compare constant matched in the writeups I found. Always check *your* copy.

> [!question]  
> **Faded step 1.** Same program, input `549255`. Predict the eflags line at `0x14d0` and where `rip` goes after the next `nexti`. Which message path runs?

> [!check]- Answer & Why  
> `eax − 0x86187 = 0`, so `ZF = 1`. Observed: `eflags 0x246 [ PF ZF IF ]`. `jne` jumps only when `ZF = 0`, so it is *not* taken and `rip` becomes `0x5555555554d6`, the instruction right after the `jne`. That begins the success path. At `0x154c` the program calls the helper at `0x1249` (observed `rdi = 0`, `rsi = 0x7fffffffe810`) and then `fputs` prints the flag. The helper's internals are untraced here. `ltrace` shows only a `strdup` of a scrambled 31-character string and then the `fputs` of the flag.

> [!question]  
> **Faded step 2.** At the `scanf` breakpoint you saw `rsi = 0x7fffffffe800`. Later `rbp = 0x7fffffffe840`. Before reading any disassembly, what stack-slot expression should the compare load from?

> [!check]- Answer & Why  
> `0x…e840 − 0x…e800 = 0x40`, so the buffer is `[rbp-0x40]`. That matches the `lea rax,[rbp-0x40]` at `0x1446` (building the argument for `scanf`) and the load at `0x14c8`. Tying the buffer to a frame offset is how you find the compare without reading the 100-odd instructions before it.

#### Derived pseudo-code (written from the table, not from a decompiler)

```text
n = read_int()                       # 0x1459  scanf("%d") into slot rbp-0x40
(decoy arithmetic on slot rbp-0x3c)  # 0x145e-0x14c5, never reads n
if n == 0x86187:                     # 0x14c8-0x14d0
    print(helper_0x1249())           # flag text
else:
    print("Sorry, that's not it!")   # 0x1583-0x158a
return 0                             # 0x158f
```

#### The failed path: a wrong hypothesis, and the evidence that kills it

**Hypothesis H1:** "The long run of arithmetic after `scanf` transforms my input, so the check is on the transformed value."

It is tempting, because the arithmetic is the first thing you meet after the input. The evidence against it:

1. **Static:** the whole-file `grep` for `[rbp-0x40]` returns only `0x1446` (hand the address to `scanf`) and `0x14c8` (the load). None of the 26 instructions between them touch the input slot.
2. **Dynamic:** `[rbp-0x3c]` holds `863305` at the compare for input `15`. Re-running with `549255` gives the same `863305`. A value that does not change with the input cannot be a function of it.

**Correction:** the "bloat" is a decoy. Failing Test A removes it from consideration.

**Time rule:** if you have spent more than about 10 minutes reading instructions between the input call and the first read of the buffer, stop and run the `grep` for the buffer slot instead.

#### Misconception repair

| Misconception | Evidence in this unit | Repair |
| --- | --- | --- |
| "The check lives in `main`, so read `main` top to bottom." | Here the compare does sit in the function that called `scanf`, but about 100 instructions precede it and 77 of them come before the input even arrives. | Start from the input buffer and read *forward* from its first use. |
| "The first compare I see is the check." | **[Unverified by me, from a public writeup]** A writeup of picoCTF 2021 "Easy as GDB" (a 32-bit binary) reports a compare of the length against 30 *and* a per-byte compare inside a loop. The length check passes tests A and B but rejects only wrong-length inputs. | Rank candidate compares by the size of the set of inputs that pass them. |
| "Exit status will show pass/fail." | `exit=0` on both paths (observed). | Use `ltrace`: the failing run shows `puts`; the passing run adds `strdup`, `strlen`, `fputs`, `putchar`, `free`. |

### Exit Check (Production & Transfer)

> [!question]  
> **Q1 (causal).** In your own words, explain why `echo $?` is useless as a verdict signal for this binary. Name two *observations* from this unit that you use instead, and say which of Test A or Test B each one supports.

> [!check]- Answer & Why  
> Both paths execute `mov eax, 0` at `0x158f` and return, so the exit status is 0 whether you pass or fail. The verdict is carried by *which library call runs*, not by `$?`. First, the `ltrace` comparison: `puts("Sorry…")` against `strdup`/`fputs` shows the two successors differ, which supports **Test B**. Second, the `x/dw` dump showing `15` at `[rbp-0x40]` before the `cmp`, together with the whole-file `grep` for `[rbp-0x40]`, shows the compared value comes from the buffer, which supports **Test A**.

> [!question]  
> **Q2 (transfer, hypothetical).** A cousin of this program has the same load and `cmp eax, 0x86187` but the next instruction is `jl 0x…583`. (This is a thought experiment, not an observed trace.) Which inputs reach the success path? Does the same "type the constant" shortcut still work?

> [!check]- Answer & Why  
> `jl` is the *signed* "less than" jump, and it jumps (to the failure message) when `n < 0x86187` as a signed number. The success path is reached by every `n ≥ 549255` that fits a signed 32-bit integer, which is a huge set. Typing the constant still works, because `549255` is in the set, but it is no longer the *only* answer. This is the point of ranking a compare by its pass-set: `jne` against an immediate pins one value, while `jl` pins only a boundary.

> [!question]  
> **Q3 (transfer, new binary).** You are given a different stripped x86-64 PIE binary. `ltrace` shows its input arriving through `fgets` (the program reads a text line), not `scanf`. Without running anything, state your first three actions in order, and which register holds the buffer when you break.

> [!check]- Answer & Why  
> (1) Break on the input function by name, `break fgets`, and `run`. (2) Read the buffer address from `rdi`, which is the *first* argument of `fgets(buf, size, stream)`, then `finish` to return into the program's own code. (3) Search the disassembly for the first use of that buffer address, via a stack-offset `grep` as here, or a `call` to `strcmp` in `ltrace`, and break just before the compare. The two differences from this unit: `fgets` puts its destination in `rdi` (not `rsi` as `scanf` does, since `scanf`'s first argument is the format), and a text compare may be a library call visible to `ltrace` rather than an inline `cmp`.

### Retention Anchors

**Core primitives**

- Input channel plus **buffer address** (`rsi` for `scanf("%d", &x)`).
- **First read** of that buffer.
- `cmp` → flag → conditional jump.
- Two successors with different verdict outputs.
- Annotated trace table first; pseudo-code second.

**Causal edges**

- Stripped binary → no `main` symbol → anchor on a *library* function whose name survives → `finish` lands you in the program's own code.
- Buffer address + `rbp` → stack offset → the whole-file `grep` finds the one compare.
- `cmp` equal → `ZF = 1` → `jne` not taken → success path; unequal → `ZF = 0` → `jne` taken → failure path.
- Both paths run `mov eax, 0` → exit status 0, so the verdict lives in the output.

**Boundary conditions**

- Test A and Test B are necessary but not sufficient. Rank the compares by pass-set size.
- Frame offsets and stack addresses vary by environment. The PIE-relative offsets and the `rbp − buffer` difference were stable in my runs.
- **[Unverified]** Debian 12 output wording and the "Easy as GDB" details were not run by me. Verify before relying on them.
- **Re-triage at 30 minutes with no decisive branch.** Dump the failure string's address with `objdump -s -j .rodata bbbbloat` (`Sorry` starts at `0x2023`), then `grep '# 2023' bbbbloat.s` to find the instruction that refers to it, then `grep '1583' bbbbloat.s` to find the jump that targets that block. Work backward from the message to the jump. Ghidra automates this navigation in ch05.

**Next:** ch05.it01, Ghidra Orientation: Import, Analyse, Navigate.
