## System V AMD64 Calling Convention: Who Holds the Arguments

### Advance Organizer

**Where you are.** Chapter 4, unit 3 of 4 on the stack and calls. Last unit (ch04.it02) showed that a function builds its frame with `push rbp; mov rbp, rsp; sub rsp, N` and keeps its locals at `[rbp - offset]`.

**The problem this unit solves.** In a stripped binary you will see `call strcmp@plt` (the call into libc's string-compare function through the PLT, the stub table that dynamically linked programs call through). The call instruction itself contains no operands. You need to know where the two strings being compared are held at that instant. Answer: in named registers, and you can read them before the call executes.

**Concepts introduced (three):**

1. Integer and pointer arguments travel in `rdi, rsi, rdx, rcx, r8, r9` (in that order), and the return value comes back in `rax`.
2. Break on the `call` instruction itself, then read the arguments with `x/s $rdi` and `x/s $rsi`.
3. Caller-saved vs callee-saved registers: which registers a callee may destroy and which it must restore.

**Provenance (read this).**

| Item | Status |
| --- | --- |
| Artifact | `chk.c`, 9 lines, source given below. It is a purpose-built training binary, **not** a retired challenge. I could not fetch an archived challenge binary and verify it in this session, and I will not describe one from memory. |
| Observed here | gcc 13.3.0 and objdump (binutils) in an Ubuntu 24.04 container; the binary's real run output; disassembly of 32-bit and 64-bit builds of the same call. |
| **Not observed here** | The gdb 13.1 and ltrace 0.7.3 sessions. Neither is installed in my authoring sandbox. Those steps give commands and the values you should see, derived from the source and the observed disassembly. They are marked **[Unverified-in-session]**. Your terminal is the authority. |
| Transfer target | Any retired, archived crackme from your CTF 01 practice set that calls `strcmp`. |

**Setup (Debian 12 image, expected bookworm packages: gcc 12.2.0, gdb 13.1, ltrace 0.7.3, binutils 2.40):**

```bash
docker run --rm -it -v "$PWD":/w -w /w debian:12 bash
apt-get update && apt-get install -y gcc gdb ltrace binutils
```

```c
/* chk.c */
#include <string.h>
#include <stdio.h>
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    int r = strcmp(argv[1], "hunter2");
    int m = memcmp(argv[1], "hunter2", 4);
    printf("strcmp=%d memcmp=%d\n", r, m);
    return 0;
}
```

```bash
gcc -O0 -fcf-protection=none -o chk chk.c
```

The `-fcf-protection=none` flag keeps instruction offsets identical across Debian and Ubuntu. Ubuntu's default adds a 4-byte `endbr64` at each function start, which would shift every address.

**Timebox:** 60 minutes. **Stop and re-triage if** you are reciting `rdi, rsi, rdx...` from memory instead of reading them off the trace. Return to the 3-argument `memcmp` trace below and re-derive the order from the instructions.

> [!question] Entry Prediction  
> `main` is about to call `strcmp(argv[1], "hunter2")`. You run `./chk hunter1`. Before reading further, commit to two predictions:
>
> 1. Which register holds the pointer to `"hunter1"`, and which holds `"hunter2"`?
> 2. Will `rax` after the call be zero, negative, or positive?
>
> > [!check]- Answer & Why
> >
> > 1. `rdi` holds `"hunter1"` (the first argument) and `rsi` holds `"hunter2"` (the second). The convention assigns argument 1 to `rdi` and argument 2 to `rsi`. You will confirm this from instructions rather than recall.
> > 2. Negative. The strings first differ at the last character, `'1'` (0x31) vs `'2'` (0x32), and the first string is smaller. The return value is `rax`. This build returned exactly `-1`, but only the sign is guaranteed by the C standard.

### Concrete-to-Abstract Model

**Concrete: the call site as actually compiled.** This is real `objdump -d -M intel` output of `chk` (gcc 13.3.0, Ubuntu 24.04, built with the flags above), trimmed to the `strcmp` call:

```
1175:  mov    rax,QWORD PTR [rbp-0x20]    ; rax = argv
1179:  add    rax,0x8                     ; rax = &argv[1]   (8-byte pointers)
117d:  mov    rax,QWORD PTR [rax]        ; rax = argv[1]    (a pointer to text)
1180:  lea    rdx,[rip+0xe7d]            ; rdx = 0x1187+0xe7d = 0x2004
1187:  mov    rsi,rdx                    ; rsi <- second argument
118a:  mov    rdi,rax                    ; rdi <- first argument
118d:  call   1050 <strcmp@plt>
1192:  mov    DWORD PTR [rbp-0x8],eax    ; r = return value, saved to local slot
```

The `lea` at `1180` is address arithmetic only (ch03 `lea`: compute the address, do not load). It points into `.rodata`. `objdump -s -j .rodata chk` shows `68756e74 65723200` at address `0x2004`, which is `hunter2` plus its NUL byte.

**Structural model.**

```mermaid
flowchart LR
  subgraph CALLER["Caller (main): sets up before the call"]
    A1["rdi = argv[1]"]
    A2["rsi = ptr to 'hunter2'"]
    A3["rdx = 4 (memcmp only)"]
  end
  CALLER -->|"call pushes return address"| CALLEE["strcmp / memcmp (libc)"]
  CALLEE -->|"result"| R["rax = return value"]
  R --> S["caller copies rax to a frame slot [rbp-0x8]"]
```

**Invariant (the rule to carry out of this section).** At the instant *before* a `call`, argument *n* sits in the *n*th register of the list `rdi, rsi, rdx, rcx, r8, r9`. At the instant *after* the call returns, the result sits in `rax`. The stack is not involved for the first six integer or pointer arguments.

**Re-derive the order from a three-argument call.** The `memcmp` call in the same binary takes three arguments:

```
11a0:  mov    edx,0x4          ; third argument = length 4
11a5:  lea    rcx,[rip+0xe58]  ; rcx = 0x11ac+0xe58 = 0x2004  ("hunter2")
11ac:  mov    rsi,rcx          ; second argument
11af:  mov    rdi,rax          ; first argument (rax = argv[1], loaded just above)
11b2:  call   1040 <memcmp@plt>
```

C's `memcmp(a, b, n)` becomes `rdi=a`, `rsi=b`, `rdx=n`. The compiler uses `edx` (the lower 32 bits of `rdx`) because `4` fits in an `int`-sized constant. This is the sub-register naming you already know.

The `main` prologue shows the same rule from the callee's side:

```
1161:  mov DWORD PTR [rbp-0x14],edi   ; argc arrived in edi (inside rdi)
1164:  mov QWORD PTR [rbp-0x20],rsi   ; argv arrived in rsi
```

`main` itself was called with `argc` in `rdi` and `argv` in `rsi`, then spilled both into locals. This is the "argc/argv as input channel" you already know, now seen at the register level.

### Worked → Faded Practice + Misconception Repair

#### Worked example: read `strcmp`'s arguments live

**Decision, stated.** *Trigger:* `ltrace` or `objdump` shows `call strcmp@plt`, and you want the exact two strings. *Alternatives rejected:*

- `strings` shows every printable string but cannot say which one is compared against your input.
- Reading the stack would mean hunting for pushed arguments that do not exist on this ABI.
- `ltrace` is quick, but it only works for dynamically linked binaries and only for library calls it knows. Breaking on the `call` works on anything.

**Step 1.** Find the call address. Do not memorise offsets; read the disassembly and find the line:

```
gdb -q ./chk
(gdb) set disassembly-flavor intel
(gdb) disassemble main
```

Look for `call ... <strcmp@plt>`. In my observed build it is `main+0x34`, because `main` starts at `0x1159` and the call is at `0x118d`. Check the arithmetic: `0x118d - 0x1159 = 0x34`.

**Step 2.** Break on the **call instruction**, then run with your input. Using `main+0x34` resolves correctly even under PIE and ASLR (the address randomisation you met in ch03), because gdb relocates `main` for you:

```
(gdb) break *main+0x34
(gdb) run hunter1
```

**Step 3.** Read the arguments:

```
(gdb) x/s $rdi
(gdb) x/s $rsi
(gdb) x/i $rip
```

**[Unverified-in-session]** Expected: `x/s $rdi` prints `''hunter1''`, `x/s $rsi` prints `"hunter2"`, and `x/i $rip` shows the `call` line. The pointer values (stack and PIE addresses) will differ per machine, so record yours.

**Step 4.** Predict `rax` before you act:

```
(gdb) nexti
(gdb) info registers rax
```

`nexti` steps *over* the call (you know `nexti` vs `stepi`). The result is the byte difference `'1' - '2'`. Observed program output for the same input is `strcmp=-1 memcmp=0`. Note that `memcmp(…, 4)` is `0` because it only compares `hunt` vs `hunt`.

**Step 5.** Link to ltrace:

```
ltrace ./chk hunter1
```

**[Unverified-in-session]** ltrace's line for `strcmp` should show the two strings in quotes and the return value after `=`. These are the same two values you read from `rdi` and `rsi`, so the techniques agree. ltrace's rendering of `memcmp`'s arguments (pointers vs strings) depends on its prototype table, so verify it yourself rather than expect a particular format.

**Time check.** Steps 1 to 5 should take a novice 15 to 20 minutes. **Stop and re-triage if** `x/s $rdi` shows garbage: you are probably not stopped at the `call` line (check `x/i $rip`).

#### Caller-saved vs callee-saved, read from this trace

Look again at what `main` does right after `call strcmp@plt`:

```
1192:  mov    DWORD PTR [rbp-0x8],eax    ; save rax immediately
1195:  mov    rax,QWORD PTR [rbp-0x20]   ; reload argv from memory, not from a register
```

`main` does not trust `rax`, `rdi` or `rsi` to survive the call, so it copies the result into a frame slot and reloads `argv` from its own stack slot. That is the **caller-saved** rule: `rax, rcx, rdx, rsi, rdi, r8, r9, r10, r11` may be overwritten by any callee, so a caller that needs a value later must keep it in memory.

The **callee-saved** registers (`rbx, rbp, r12–r15`, and `rsp`) are the opposite: a callee that wants to use one must restore it before returning. You already saw this obligation without the name: `push rbp ... leave` in the prologue and epilogue is `main` preserving `rbp` for its own caller.

> [!question] Faded Step  
> Fill in the blanks for the `printf` call at the end of `main`. The source line is `printf("strcmp=%d memcmp=%d\n", r, m);`. Observed instructions:
>
> 
>
```
11ba:  mov    edx,DWORD PTR [rbp-0x4]   ; m
11bd:  mov    eax,DWORD PTR [rbp-0x8]   ; r
11c0:  mov    esi,eax
11c2:  lea    rax,[rip+0xe43]           ; format string address
11c9:  mov    rdi,rax
11cc:  mov    eax,0x0
11d1:  call   1030 <printf@plt>
```
>
> (a) Which register holds the format string, which holds `r`, which holds `m`? (b) Which line proves `r` is the *second* argument rather than the third? (c) The line `mov eax,0x0` writes a register that is not an argument. Is that a counter-example to "arguments only go in the six registers"?
>
> > [!check]- Answer & Why  
> > (a) `rdi` holds the format string, `esi` (lower half of `rsi`) holds `r`, `edx` (lower half of `rdx`) holds `m`.  
> > (b) `mov esi,eax` where `eax` was loaded from `[rbp-0x8]`, which is where `main` stored `r` after the `strcmp` call. `r` is the second argument to `printf`, so it goes to `rsi`.  
> > (c) No. `printf` takes a variable number of arguments. The convention reserves `al` (the low byte of `rax`) to tell a variadic callee how many vector registers carry floating-point values. Here that is zero because only integers are passed. It is a side channel, not an argument, so the six-register rule stands.

#### Failed path: "I'll break inside `strcmp` and read `rdi` there"

**Wrong hypothesis.** "`break strcmp`, then `x/s $rdi` will show the first argument."

**What happens.** `break strcmp` stops at the first instruction of libc's function, which is usually fine on its own. The mistake is continuing to step forward and then reading `rdi`. By then the callee's own code has already reused or advanced the argument registers, because they are caller-saved scratch space as far as it is concerned. `x/s $rdi` then shows a suffix of the string, a different address, or something unrelated.

**Evidence that kills it.** Re-run, but stop at the **`call` instruction in `main`** (`break *main+0x34`). There `x/s $rdi` and `x/s $rsi` give the clean pair. Move forward a few instructions with `stepi` and re-run the same two commands. If the values change, your hypothesis is dead. **[Unverified-in-session]**: the exact intermediate values depend on libc's implementation.

**The misconception this corrects.** "Arguments are always pushed on the stack." That is true on 32-bit x86, and I can show it from real disassembly. This is the same C line compiled for both:

```
; gcc -m32 -O0, observed objdump (arguments are pushed):
  push   0x0            ; second argument ("hunter2" address, unresolved in the .o file)
  push   eax            ; first argument  (argv[1])
  call   ...            ; the call itself targets strcmp
  add    esp,0x10       ; caller removes the pushed arguments afterwards

; gcc -O0 for x86-64, observed objdump (arguments go in registers):
  mov    esi,0x0        ; second argument (address unresolved in the .o file)
  mov    rdi,rax        ; first argument
  call   ...
```

The `0x0` is a placeholder in an unlinked `.o` file; the linker fills in the real address. The point is the structure: 32-bit code uses `push` and later `add esp,N`; 64-bit code uses register moves. Check the architecture with `file` before choosing which rule to apply.

**Boundary condition: -O2.** Compile the same function with `-O2` and the observed output is:

```
mov    rdi,QWORD PTR [rdi+0x8]
mov    esi,0x0
jmp    ...
```

There is no `call` at all: the compiler turned it into a jump (a tail call), so a `break` on a `call` instruction will never trigger. When the call you expect is missing, look for a `jmp` into the same function.

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Causal explanation  
> In one or two sentences: why does `main` re-load `argv` from `[rbp-0x20]` after the `strcmp` call instead of reusing the register it used before? Use the words caller-saved and callee in your answer.
>
> > [!check]- Answer & Why  
> > `argv[1]` was held in `rax` (then `rdi`), and both are caller-saved. The callee (`strcmp`) is allowed to overwrite them, so the caller must not assume they still hold the old value after the call returns. `main` keeps the durable copy in its own frame slot `[rbp-0x20]` and reloads it, which is safe because the callee cannot touch the caller's frame by the convention.

> [!question] Exit Check 2: Novel application  
> Without running anything first, predict for `./chk hunter22`: (a) the sign of `rax` after the `strcmp` call, (b) the value of `rax` after the `memcmp(…, 4)` call, (c) whether swapping the argument order (putting `"hunter2"` in `rdi`) would change the sign. Then check your predictions with the observed program output: `./chk hunter22` printed `strcmp=50 memcmp=0`.
>
> > [!check]- Answer & Why  
> > (a) Positive. `"hunter22"` and `"hunter2"` match through the seventh character; the eighth is `'2'` (0x32 = 50) in the first string and the NUL terminator (0) in the second, so the first string is "greater". The observed value `50` is exactly `0x32 - 0`. (Other libc builds are only required to return a positive number, not necessarily `50`; [Inference] for Debian 12's glibc, which may differ in magnitude but not in sign.)  
> > (b) `0`. `memcmp` only looks at the first 4 bytes, `hunt` vs `hunt`, which are equal.  
> > (c) Yes: the sign flips, because the result is "first minus second". This is why you must read which register is the *first* argument (`rdi`) rather than guess. Reading it backwards leads to inverted conclusions about which string is "larger".

> [!question] Exit Check 3: Transfer  
> You open an unfamiliar x86-64 crackme and find `call strcmp@plt`. State the three-step procedure (commands included) to recover the secret string it compares your input against, and name the one observation that would tell you the procedure does not apply.
>
> > [!check]- Answer & Why
> >
> > 1. `disassemble main` (or the function containing the call) and note the address of the `call strcmp@plt` line.
> > 2. `break *ADDR` on that address (or `main+OFFSET`), `run` with a test input, then `x/s $rdi` and `x/s $rsi`. One of them is your input; the other is the secret.
> > 3. Cross-check with `ltrace ./binary testinput`: the same pair should appear in the `strcmp(...)` line.
> >
> > The procedure does not apply if `file` reports a 32-bit binary (arguments are pushed, not in registers), or if the disassembly shows a `jmp` where you expected the `call` (tail call under optimisation), or if the binary is statically linked with a non-`strcmp` comparison routine. In those cases re-triage using the matching toolchain from your triage fork.

### Retention Anchors

**Core primitives**

- Argument registers, in order: `rdi, rsi, rdx, rcx, r8, r9`. Return value: `rax`.
- Break on the `call` instruction (not inside the callee), then `x/s $rdi`, `x/s $rsi`.
- Caller-saved: `rax, rcx, rdx, rsi, rdi, r8–r11`. Callee-saved: `rbx, rbp, r12–r15, rsp`.

**Causal edges**

- Source argument order becomes register order, so `strcmp(a, b)` puts `a` in `rdi` and `b` in `rsi`.
- Callees may clobber caller-saved registers, so a caller spills what it needs later into its frame and reloads it.
- `strcmp`'s result is first minus second at the first difference, so swapping arguments flips the sign.

**Boundary conditions**

- Only the sign of `strcmp`/`memcmp` is guaranteed; the magnitude depends on libc. Predict the sign, not the number.
- 32-bit x86 pushes arguments and the caller cleans them up with `add esp,N`.
- At `-O2`, the `call` may be a `jmp` (tail call) and your breakpoint never fires.
- Variadic calls like `printf` also set `al`; that is not an argument.
- Everything labelled **[Unverified-in-session]** above is derived from observed disassembly and the source, not from a gdb or ltrace session I ran. Your own run decides.

**Next:** ch04.it04 traces a complete flag check from input to verdict.
