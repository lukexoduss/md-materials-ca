## Finding main in a Stripped Binary

### Advance Organizer

**Goal.** Given a stripped x86-64 Linux executable, find the address where the program's own logic starts (`main`). Do it twice, in `gdb` first and then in Ghidra. Then give that function a name and argument types based on what you observed.

**Prerequisites (one-line refreshers).**

- *ch04.it03:* the first six integer arguments of a call travel in `rdi, rsi, rdx, rcx, r8, r9`, in that order.
- *ch05.it01:* Ghidra turns a file into a project, runs auto-analysis, and lets you move around with the Symbol Tree, the Listing, and cross-references.

**When this procedure applies.**

- `file` says *stripped*, and `nm` or `break main` finds nothing.
- You need a starting point before any other reading.

**Timebox (novice).** 40 minutes in total. **Stop and re-triage if** you have no candidate for `main` after 15 minutes. Then break at the entry point, single-step to the first `call`, and read the registers. If the entry bytes look nothing like the startup code below (no `call`, or no `__libc_start_main`), suspect a packed or non-glibc binary. Go back to `file` and `strings -n` before spending more time.

**Provenance of everything below.**

| Item | Value |
| --- | --- |
| Artifact | AlexCTF 2017 (Feb 2017), challenge **RE2** (retired). File `re2`, 10720 bytes |
| Archive | `HackThisCode/CTF-Writeups`, path `2017/AlexCTF/RE2-C++-is-awesome/re2`, commit `d9a63fb11838d9be61953d9dc927b4b5fdf4e50e` |
| SHA-256 | `5294e214a30f129c3b70b9c13edce6bed89a336b6dd3cbff3cb36cf2076cc6ab` |
| `file` | `ELF 64-bit LSB executable, x86-64 … dynamically linked … stripped` |
| Observed on | Ubuntu 24.04.5 build sandbox, `gdb` 15.1, `objdump` (binutils) 2.42, Ghidra 11.3.2 (build 20250415) on OpenJDK 21 `[Verified]` |
| Course image | Debian 12. `docker run --rm -it -v "$PWD":/ctf -w /ctf debian:12`, then `apt-get update && apt-get install -y gdb binutils file` |

The addresses in this unit come from the file, which is not PIE, so they are the same on every machine. Stack addresses vary by environment. `[Unverified]` Debian 12's `gdb` (13.x) prints the same values for the file-fixed addresses. This is expected but I did not run it there.

> [!question] Entry Prediction  
> `nm re2` will say there are no symbols, so nothing is named `main`. Predict two things before you open the answer.
>
> 1. When the process starts, does the CPU's first instruction belong to `main`? If not, where does execution begin?
> 2. Name one fact that survives stripping and could still lead you to `main`.
>
> > [!check]- Answer & Why
> >
> > 1. No. Execution begins at the **entry point** stored in the ELF header (`readelf -h` prints it; here `0x400a60`). That is a small startup stub, conventionally named `_start`. Its job is to set up registers and hand control to the C library, which later calls `main`.
> > 2. The program must still ask the C library to start it. The name `__libc_start_main` survives stripping because the dynamic loader resolves it by name at load time. The *first argument* of that call is the address of `main`. You find `main` by reading one call site, not by guessing.

### Conceptual Why + Worked Example

**Why this works.** A C program does not begin at `main`. The C library starts the process, prepares things such as `argc` and `argv`, and then calls your `main`. The compiler therefore writes the stub at the entry point that calls `__libc_start_main(main, argc, argv, …)`. By the calling convention, the address of `main` must be in `rdi` right before that `call`. Stripping removes names from the file. It cannot remove the instruction that loads `rdi`, because the program would not start without it.

This is the shape of the startup chain:

<svg xmlns="http://www.w3.org/2000/svg" width="100%" viewBox="0 0 680 250" role="img" style="max-width:680px">  
<title>(svg_diagram) Startup chain on a stripped x86-64 ELF: entry stub loads rdi with the address of main, then calls __libc_start_main, which calls main</title>  
<desc>Three boxes left to right. The entry stub at the ELF entry point sets rdi to main's address, rsi to argc, rdx to argv. It calls __libc_start_main in libc. libc calls main(argc, argv).</desc>  
<g fill="none" stroke="currentColor" stroke-width="1.5" font-family="monospace" font-size="12">  
<rect x="10" y="40" width="190" height="130" rx="4" />  
<rect x="250" y="40" width="190" height="130" rx="4" />  
<rect x="490" y="40" width="180" height="130" rx="4" />  
<line x1="200" y1="105" x2="248" y2="105" marker-end="url(#a)" />  
<line x1="440" y1="105" x2="488" y2="105" marker-end="url(#a)" />  
</g>  
<g fill="currentColor" font-family="monospace" font-size="12">  
<text x="20" y="30" font-weight="bold">1. entry stub (0x400a60)</text>  
<text x="20" y="64">rdi = 0x400b89 (main)</text>  
<text x="20" y="84">rsi = argc (popped)</text>  
<text x="20" y="104">rdx = argv</text>  
<text x="20" y="124">rcx = 0x400dc0 r8 = 0x400e30</text>  
<text x="20" y="150">call [0x601ff8]</text>  
<text x="260" y="30" font-weight="bold">2. libc (not in the file)</text>  
<text x="260" y="64">__libc_start_main</text>  
<text x="260" y="84">uses rdi as a function</text>  
<text x="260" y="104">pointer and calls it</text>  
<text x="260" y="150">never returns here</text>  
<text x="500" y="30" font-weight="bold">3. main (0x400b89)</text>  
<text x="500" y="64">edi = argc = 2</text>  
<text x="500" y="84">rsi = argv (pointer)</text>  
<text x="500" y="104">program logic starts</text>  
<text x="500" y="124">here</text>  
<text x="20" y="215">The one fact to extract: the value in rdi at the call. Everything else is setup.</text>  
</g>  
</svg>

#### Worked example, part 1: the entry stub as an annotated trace

Static view first. Container image `debian:12`, package `binutils`:

```bash
readelf -h re2 | grep Entry
objdump -d -M intel --start-address=0x400a60 --stop-address=0x400a90 re2
```

Observed `[Verified]`: `Entry point address: 0x400a60`, then the instructions below. The right-hand column is my line-by-line reading. Read the first seven rows once and move on. The row that matters is the highlighted one.

| Address | Instruction | What it does and why it is there |
| --- | --- | --- |
| `400a60` | `xor ebp,ebp` | Zeroing idiom. Clears `rbp` so stack-frame walkers know this is the outermost frame. Not needed to find `main`. |
| `400a62` | `mov r9,rdx` | Saves `rdx`, which the loader fills with a cleanup routine. It becomes the 6th argument (`r9`). Ignore. |
| `400a65` | `pop rsi` | Pops the top of the stack into `rsi`. At process start the top of the stack holds `argc`. So `rsi = argc` (this is the 2nd argument). |
| `400a66` | `mov rdx,rsp` | `rsp` now points just past `argc`, at the array of argument pointers. So `rdx = argv` (3rd argument). |
| `400a69` | `and rsp,0xfffffffffffffff0` | Rounds the stack pointer down to a multiple of 16, as the calling convention requires. Ignore. |
| `400a6d`, `400a6e` | `push rax` / `push rsp` | Two stack pushes (padding, then an extra argument for libc). Ignore. |
| `400a6f` | `mov r8,0x400e30` | 5th argument: the address of a startup-cleanup helper. |
| `400a76` | `mov rcx,0x400dc0` | 4th argument: the address of a startup-init helper. |
| **`400a7d`** | **`mov rdi,0x400b89`** | **1st argument = the address of `main`.** |
| `400a84` | `call [rip+0x20156e] # 601ff8` | Indirect call through a pointer slot at `0x601ff8`. The loader fills that slot with the real library function. |
| `400a8a` | `hlt` | A crash-if-reached guard. `[Unverified in this binary]` standard glibc behaviour is that `__libc_start_main` never returns. |

Check which function the slot at `0x601ff8` points to:

```bash
readelf -r re2 | grep 601ff8
```

Observed `[Verified]`: `000000601ff8 … R_X86_64_GLOB_DAT … __libc_start_main@GLIBC_2.2.5 + 0`.

> **Alternatives rejected, and why.**
>
> - `break main` in `gdb` was tried first and fails (below).
> - `strings` shows messages but not where code starts.
> - Reading the whole file from the top wastes the timebox. The startup stub is 43 bytes and always has the same shape.
> - `objdump` alone gives only the static claim "`rdi` is loaded with `0x400b89`". The next section confirms it by running the program.

### Worked Example, part 2: confirm in gdb, then repeat in Ghidra

Container `debian:12`, package `gdb`. Interactive session (the commands are the same ones used to capture the output below):

```gdb
$ gdb -q ./re2
(gdb) set disassembly-flavor intel
(gdb) break main
(gdb) info files
(gdb) break *0x400a84
(gdb) run ALEXCTF
(gdb) info registers rdi rsi rcx r8
(gdb) x/3i $rdi
```

Observed `[Verified]`:

- `break main` prints `Function "main" not defined.` (the failed first attempt: there is no symbol).
- `info files` prints `Entry point: 0x400a60`.
- At the breakpoint (just before the call executes): `rdi 0x400b89`, `rsi 0x2`, `rcx 0x400dc0`, `r8 0x400e30`.
- `x/3i $rdi` prints `push rbp`, `mov rbp,rsp`, `push rbx`, which is a function-frame setup.

`rsi = 2` fits the trace: one argument (`ALEXCTF`) plus the program name makes `argc = 2`. Now prove that `0x400b89` is `main`, not just *something* libc calls. Stop at its first instruction and read the arguments:

```gdb
(gdb) break *0x400b89
(gdb) continue
(gdb) info registers rdi rsi
(gdb) x/s *(char**)($rsi+8)
```

`*(char**)($rsi+8)` reads the 8-byte pointer at `rsi + 8`. That is argv[1], the second pointer in the array. Observed `[Verified]`: `rdi 0x2`, `rsi` is a stack address (varies per machine), and `x/s` prints `"ALEXCTF"`. At `0x400b89` the registers hold `argc` and `argv`. That is exactly what `main` receives.

**Then Ghidra** (11.3.2, JDK 21 here; the unit's pin is "11.x, JDK 17+").

- Import `re2` and run auto-analysis.
- In the Symbol Tree, open `entry` (the entry point).
- Read the call to `__libc_start_main` and note its first argument.

Ghidra's decompiled `entry`, with its generated names, `[Verified]` (headless run):

```text
(*(code *)PTR___libc_start_main_00601ff8)
          (FUN_00400b89,param_2,&stack0x00000008,FUN_00400dc0,FUN_00400e30,param_1,auStack_8);
```

The first argument is `FUN_00400b89`, the same `0x400b89`. Ghidra did **not** name it `main` on this file. It calls it `FUN_` plus its address.

### Recovering function boundaries and naming from observation

**Boundaries.** A function's start is a place something *refers to*: an entry point, a call target, or an address stored as data. Ghidra's recovered list for `re2` includes `0x400b89` (size 301 bytes) and also exactly the addresses sitting in `rcx` and `r8` (`FUN_00400dc0`, size 101, and `FUN_00400e30`, size 2) `[Verified]`. `[Inference]` it found them because the entry code references them. The 301 matches the size radare2 reports for `main` in a public write-up of the same binary `[Verified in write-up text; not re-run by me]`.

A prologue pattern is a weaker clue. The `push rbp; mov rbp,rsp` pattern at `0x400b89` fits, but at `-O2` the frame pointer may be omitted. References beat patterns.

**Naming and retyping.** Rename and retype only from *observed* facts. You saw `rdi = 2`, which is an integer count, and `rsi` pointing at an array of string pointers. So in Ghidra, right-click the function and choose *Edit Function Signature*. Set `int main(int argc, char **argv)`. (A rename hotkey, `L`, exists in the Decompiler `[Unverified in the GUI]`.)

Before, `[Verified]`: `undefined8 FUN_00400b89(int param_1,undefined8 *param_2)`. After, `[Verified]` (applied by a script; in the GUI you type the prototype): `int main(int argc,char **argv)`. The decompiled `entry` then shows `main` as its first argument.

> [!question] Failed path: "_start is the program"  
> A tempting hypothesis: the entry point is where the program logic begins, so read `0x400a60` for the flag check. Using only the trace above, find one piece of evidence that kills it.
>
> > [!check]- Answer & Why  
> > The entire stub from `400a60` to `400a8a` contains no comparison against input, no string address, and ends in `call` then `hlt`. It only moves registers and calls libc. The first comparison on user input is at `0x400b99` (`cmp DWORD PTR [rbp-0x64],0x2`, inside `0x400b89`). `[Verified]` The misconception it corrects is "no symbols means no way to know where the program begins". The entry point is in the ELF header and the call to `__libc_start_main` survives stripping.

### Faded Example

You have the first nine instructions of `main` (`[Verified]` objdump):

```text
400b89: push rbp
400b8a: mov  rbp,rsp
400b8d: push rbx
400b8e: sub  rsp,0x68
400b92: mov  DWORD PTR [rbp-0x64],edi
400b95: mov  QWORD PTR [rbp-0x70],rsi
400b99: cmp  DWORD PTR [rbp-0x64],0x2
400b9d: je   400bd7
400b9f: mov  rax,QWORD PTR [rbp-0x70]
```

Fill in the blanks, then run `./re2` with **no** arguments and compare.

1. `edi` holds ____, which `400b92` stores in the slot at `rbp-____`.
2. `rsi` holds ____, which `400b95` stores at `rbp-____`.
3. With no arguments, `cmp` compares ____ with ____, so `ZF` is ____ and `je` is ____.
4. Predict what the program does on that path.

> [!question] Fill in, then open the answer
>
> > [!check]- Answer & Why
> >
> > 1. `edi` holds `argc`; it goes to the slot `rbp-0x64`.
> > 2. `rsi` holds `argv`; it goes to `rbp-0x70`. These two lines are the "arguments" you confirmed in `gdb`.
> > 3. `argc = 1` is compared with `2`. They differ, so `ZF = 0` and `je` is **not taken**. The program falls through to `400b9f`.
> > 4. It takes the path that loads `argv[0]` (`mov rax,[rbp-0x70]`, then `mov rbx,[rax]`) and uses a string at `0x400f09`. Observed `[Verified]`: `x/s 0x400f09` prints `"Usage: "`, and running `./re2` prints `Usage: ./re2 flag`.

### Boundary Conditions & Failure Modes

- **PIE binaries.** The address in the file is an *offset*; the runtime address is `base + offset`. `break *0x1a0f` before `run` failed on my PIE test file with `Cannot access memory at address 0x1a0f` `[Verified]`. See the Exit Check.
- **`objdump` invents labels.** In this stripped file it printed the jump target `400bd7` as `<_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE5beginEv@plt+0x187>` `[Verified]`. That is the nearest *known* symbol plus an offset, not a function. Do not trust labels in a stripped binary.
- **Do not trust one pattern.** A frame-setup prologue is a hint; the reference from the entry stub is the evidence.
- **Exit status does not decide here.** `./re2`, `./re2 ALEXCTF`, and `./re2 zzz` all returned `0` `[Verified]`, so `echo $?` could not separate success from failure in this file.
- **Non-glibc or packed files.** If the entry code has no `__libc_start_main` call, re-triage (see the timebox).

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem: find main in a PIE binary  
> In your `debian:12` container, copy `/usr/bin/true` to a working directory. It is a stripped PIE binary. Using only the recipe above, find the address of `main`, then show it is `main` by reading its first-instruction registers. Notes: `starti` is a `gdb` command that runs the program and stops at its very first instruction. `readelf -h` and `info proc mappings` will help. Self-check (offset-independent): at your breakpoint, `rdi` is `1` and `x/s *(char**)$rsi` prints the path you ran.
>
> > [!check]- Answer & Why  
> > Observed on Ubuntu 24.04, `coreutils 9.4-3ubuntu6.3` `[Verified]`; Debian 12 has a different build, so **your offsets will differ** `[Unverified]`:
> >
> > - `readelf -h`: entry offset `0x19f0`.
> > - The stub is the same shape, but `rdi` is set with `lea rdi,[rip+0xfffffffffffffa81]` at offset `0x1a08`. The next instruction is at `0x1a0f`, so the target is `0x1a0f - 0x57f = 0x1490` (that is what `objdump` shows in its `#` comment).
> > - `break *0x1a0f` before `run` fails. After `starti`, `gdb` stopped at `_start` in `/lib64/ld-linux-x86-64.so.2`, the loader's own start, not the program's. `info proc mappings` shows the program's base `0x555555554000` (ASLR is off under `gdb`). Break at `base + 0x1a0f`; there `info registers rdi` shows `0x555555555490`.
> > - `break *$rdi`, `continue`: `rdi 0x1`, and `x/s *(char**)$rsi` shows the path. That confirms `main`.  
> >   The recipe is the same: the stub's `rdi` argument at the `__libc_start_main` call. The only change is that `lea` with `rip` replaces a fixed address.

> [!question] Transfer: a listing you did not run  
> This is the end of a startup stub from a retired CTF binary, NahamCon CTF 2020 "Dangerous", copied from a public write-up's listing `[Unverified: I did not run it; labels removed]`:
>
> 
>
```text
401101: push rax
401102: push rsp
401103: mov  r8,0x4013e0
40110a: mov  rcx,0x401370
401111: mov  rdi,0x4011d6
401118: call qword [0x403ff0]
40111e: hlt
```
>
> What is the address of `main`? What are `rcx` and `r8`? What should you check about the slot `0x403ff0`, and with which command?
>
> > [!check]- Answer & Why  
> > `main` is `0x4011d6` (`rdi`). `rcx = 0x401370` and `r8 = 0x4013e0` are the init and cleanup helpers, not `main`. Run `readelf -r <file> | grep 403ff0` and expect a relocation naming `__libc_start_main`. If it names something else, this is not a glibc startup stub; re-triage. The write-up says this binary is non-PIE, so the addresses are the runtime ones.

### Retention Anchors

**Decision triggers**

- *Stripped, no `main`:* read the entry stub and take the `rdi` value at the `__libc_start_main` call.
- *PIE:* offset is `base + offset`. Find the base with `info proc mappings`.
- *Unsure it is `main`:* stop at it and check `argc` and `argv`.

**Invariants**

- The entry point is not `main`.
- `rdi` at the call is the address of `main`; `rsi` is `argc`, `rdx` is `argv`.
- A name you give in Ghidra must come from something you observed.

**Error traps**

- Reading `_start` for program logic.
- Trusting `objdump` labels or a prologue pattern alone.
- Using `echo $?` as the verdict when it never changed.

*Next:* ch05.it03, backward slicing from the failure string.
