## Frames: Prologue, Epilogue and Locals at Negative Offsets

### Advance Organizer

**Goal.** Read the first lines of any function and turn them into a table: *slot → size → first value stored → value later*. Later units hide the flag check inside functions like this, so you need the table before you can follow the check.

**Refreshers you already own.**

- ch04.it01: `push` lowers rsp by 8 and writes there, `pop` reads there and raises rsp by 8, `call` pushes a return address, `ret` pops it into rip.
- ch03.it01: `mov DWORD PTR [rbp-0x4], 0x11` is a *store* to the address `rbp − 4`. It is pure address arithmetic.

**New in this unit (4 ideas).**

1. Frame setup: `push rbp; mov rbp, rsp; sub rsp, N`.
2. Locals as `[rbp - offset]` slots.
3. Teardown: `leave; ret`.
4. At `-O2` the rbp anchor disappears and offsets hang off rsp.

**Vocabulary, pre-trained.**

- *Frame*: the stretch of stack one running call uses.
- *Prologue / epilogue*: the instructions at a function's start and end that build and tear down its frame.
- *Slot*: a fixed-size piece of the frame holding one local.
- *Anchor*: the register all offsets are measured from.
- *Size words*: `BYTE`, `WORD`, `DWORD`, `QWORD` are 1, 2, 4 and 8 bytes.

**Trigger.** Use this on the first instructions of any function you are about to read.

**Timebox (novice): 60 min.** Setup 10, `-O0` mapping 20, `-O2` 15, exit check 15.  
**Stop and re-triage if** the slot table is not done after 20 minutes. Then ignore every load and annotate only the stores (`mov [..], imm`). Stores alone give slot, size and initial value.

> [!note] Provenance and environment (read this)  
> **Artifact.** The fixture is a teaching program written for this unit, printed in full below, so it is not a retired challenge. It is deliberately argument-free, because function arguments are a later unit. Every disassembly, trace row and stack dump below is real output from running these commands. Nothing was typed from memory. [Unverified]: a retired-challenge cross-reference for this unit has not been added.  
> **Observed on** Ubuntu 24.04.5, gcc 13.3.0, GNU objdump 2.42.  
> **Your target** is `debian:12` (gcc 12.2, binutils 2.40, gdb 13.1 are the bookworm release versions; I did not run them). [Inference]: the shape will match, but your offsets may differ from mine. That is fine, because the method maps by trace and never by remembered numbers.  
> **Traces.** My sandbox had no gdb, so I used a ptrace single-stepper that prints rip, rsp and rbp before each instruction (the same registers `info registers` shows). Stack addresses are shown abbreviated: `e8a8` means `0x7fffffffe8a8`. Yours will differ in the high digits, so compare differences, not absolutes.  
> **Cost.** All tools are free (gcc, binutils, gdb); nothing is licensed.

```bash
# base image: debian:12   (packages: gcc, binutils, gdb)
docker run --rm -it -v "$PWD":/w -w /w debian:12 bash
apt-get update && apt-get install -y gcc binutils gdb
```

```c
/* frames.c */
void tick(void);                 /* defined in tick.c: does nothing */

void frame(void) {
    volatile int  a = 0x11;
    volatile int  b = 0x22;
    volatile long c = 0x3333;
    volatile char t = 'Z';
    tick();
    a = a + b;
    c = c + a;
    t = t + 1;
}

int main(void) { frame(); return 0; }
```

```c
/* tick.c */
void tick(void) { }
```

Two choices in this source are deliberate. `tick` lives in its own file so the compiler cannot see it is empty. `volatile` forbids the compiler from keeping a local in a register, so every local keeps a memory slot even at `-O2`.

```bash
F="-fcf-protection=none -fno-stack-protector -fno-pie -no-pie -g0"
gcc -O0 $F frames.c tick.c -o f_O0
gcc -O2 $F frames.c tick.c -o f_O2
./f_O0; echo $?      # observed: 0
./f_O2; echo $?      # observed: 0
```

### Entry Prediction

> [!question] Before you look at any disassembly, commit to three guesses
>
> 1. Will the names `a`, `b`, `c`, `t` appear anywhere in `f_O0`'s symbol table?
> 2. Locals are declared `a, b, c, t`. Where will `a` land, and will `b` sit above or below it?
> 3. The `-O2` build contains the same function. Will its instructions contain `[rbp-…]` slots?
>
> > [!check]- Answer & Why
> >
> > 1. **No.** `readelf -s f_O0 | awk '{print $8}' | grep -xE 'a|b|c|t' | wc -l` printed `0`. The CPU has no variables, only addresses. Names exist only if you compile with `-g`, and then they live in separate `.debug_*` sections (`readelf -S` showed 6). The instructions in `frame` were identical with and without `-g`.
> > 2. **A guess here is a coin-flip.** The compiler chooses the layout. In `-O0` it happened to be `a` at `rbp-0x4`, `b` at `rbp-0x8`, `c` at `rbp-0x10` and `t` at `rbp-0x11`, which looks like declaration order. The `-O2` build breaks that pattern (see the Worked Example), so never assume it.
> > 3. **No.** `grep -c rbp` on the disassembly gave **14** for `-O0` and **0** for `-O2`.

### Conceptual Why + Worked Example

**Why the prologue exists.** A function needs scratch memory that is private to one call. Stack space is the obvious source, and the stack only moves in 8-byte steps because of `push`, `pop`, `call` and `ret`. The compiler wants each local to sit at a *fixed distance from something that does not move*. rsp moves whenever the function pushes or calls, so at `-O0` the compiler plants a second, stable register as the anchor.

The prologue does three jobs:

1. `push rbp` parks the caller's anchor, because we are about to overwrite it.
2. `mov rbp, rsp` makes the anchor equal to the current stack top.
3. `sub rsp, N` claims N bytes *below* the anchor. Memory below rsp is fair game for the next push or call, so you claim it first.

Stack grows downward, so everything claimed lies below rbp, which is why the offsets are **negative**. The epilogue reverses it: `leave` is shorthand for `mov rsp, rbp` then `pop rbp`, and then `ret` pops the return address.

The diagram is the `-O0` frame captured at `rip = 0x401154` (just before `leave`):

<svg xmlns="http://www.w3.org/2000/svg" width="100%" viewBox="0 0 700 330" role="img" font-family="monospace" font-size="13">  
<title>(svg_diagram) -O0 stack frame of frame(), observed at rip 0x401154: slot addresses, sizes, rbp and rsp</title>  
<text x="190" y="18" fill="currentColor" font-weight="bold">higher addresses</text>  
<g stroke="currentColor" stroke-width="1.5">  
<rect x="190" y="26" width="230" height="36" fill="#888" fill-opacity="0.25" />  
<rect x="190" y="62" width="230" height="36" fill="#888" fill-opacity="0.12" />  
<rect x="190" y="98" width="230" height="36" fill="none" />  
<rect x="190" y="134" width="230" height="36" fill="none" />  
<rect x="190" y="170" width="230" height="36" fill="none" />  
<rect x="190" y="206" width="230" height="36" fill="none" />  
<rect x="190" y="242" width="230" height="36" fill="#888" fill-opacity="0.06" stroke-dasharray="5 4" />  
</g>  
<g fill="currentColor">  
<text x="95" y="49">e8a8</text><text x="200" y="49">return address 40115f</text><text x="435" y="49">pushed by call (caller's)</text>  
<text x="95" y="85">e8a0</text><text x="200" y="85">saved rbp …e8b0</text><text x="435" y="85">pushed by push rbp</text>  
<text x="95" y="121">e89c</text><text x="200" y="121">a = 0x33 (4 B)</text><text x="435" y="121">[rbp-0x4]</text>  
<text x="95" y="157">e898</text><text x="200" y="157">b = 0x22 (4 B)</text><text x="435" y="157">[rbp-0x8]</text>  
<text x="95" y="193">e890</text><text x="200" y="193">c = 0x3366 (8 B)</text><text x="435" y="193">[rbp-0x10]</text>  
<text x="95" y="229">e88f</text><text x="200" y="229">t = 0x5b (1 B)</text><text x="435" y="229">[rbp-0x11]</text>  
<text x="95" y="265">e880</text><text x="200" y="265">unused, 15 bytes</text><text x="435" y="265">e880..e88e</text>  
<text x="20" y="85" font-weight="bold">rbp ▶</text>  
<text x="20" y="265" font-weight="bold">rsp ▶</text>  
<text x="190" y="304">sub rsp,0x20 claimed e880..e89f. Lower addresses are below.</text>  
<text x="190" y="322">Row addresses are each slot's lowest byte.</text>  
</g>  
</svg>

**Worked example, part 1: the `-O0` trace.** Command: `objdump -d -M intel --no-show-raw-insn --disassemble=frame f_O0`. The "rsp before" and "rbp before" columns are observed.

| addr | instruction | rsp before | rbp before | what changed, and why |
| --- | --- | --- | --- | --- |
| 401106 | `push rbp` | e8a8 | e8b0 | rsp → e8a0. The caller's rbp value (`…e8b0`) is written at `[e8a0]`. We are about to reuse rbp, so we park its old value. |
| 401107 | `mov rbp, rsp` | e8a0 | e8b0 | rbp → e8a0. The anchor now sits on the saved-rbp slot and will not move again. |
| 40110a | `sub rsp, 0x20` | e8a0 | e8a0 | rsp → e880 (`e8a0 − 0x20`). Bytes e880..e89f are claimed. |
| 40110e | `mov DWORD PTR [rbp-0x4], 0x11` | e880 | e8a0 | 4-byte store at e89c. First slot: value 0x11. |
| 401115 | `mov DWORD PTR [rbp-0x8], 0x22` | e880 | e8a0 | 4-byte store at e898. Value 0x22. |
| 40111c | `mov QWORD PTR [rbp-0x10], 0x3333` | e880 | e8a0 | 8-byte store covering e890..e897. Value 0x3333. |
| 401124 | `mov BYTE PTR [rbp-0x11], 0x5a` | e880 | e8a0 | 1-byte store at e88f. `0x5a` is ASCII `Z`. |
| 401128 | `call 401166 <tick>` | e880 | e8a0 | Pushes return address `40112d`. By the call rule that is at e880 − 8 = e878. `tick` runs, `ret` pops it. The next row shows rsp back at e880. |

The slot table now exists without a single name: **offset + size + first value**. Rows 40112d through 401154 all show rsp = e880 and rbp = e8a0 (observed), so the anchor held still for the whole body.

**Part 2: the body.** This is a read-modify-write on each slot. `eax` and `edx` are only scratch registers. `movsxd` widens a 32-bit value to 64 bits keeping its sign, and `movzx` widens without sign.

| addr | instruction | effect |
| --- | --- | --- |
| 40112d | `mov edx, DWORD PTR [rbp-0x4]` | load slot −0x4 (0x11) |
| 401130 | `mov eax, DWORD PTR [rbp-0x8]` | load slot −0x8 (0x22) |
| 401133 | `add eax, edx` | 0x33 |
| 401135 | `mov DWORD PTR [rbp-0x4], eax` | store back: slot −0x4 = 0x33 |
| 401138 | `mov eax, DWORD PTR [rbp-0x4]` | reload it |
| 40113b | `movsxd rdx, eax` | widen to 64 bits (the next add is 8-byte) |
| 40113e | `mov rax, QWORD PTR [rbp-0x10]` | load the 8-byte slot (0x3333) |
| 401142 | `add rax, rdx` | 0x3366 |
| 401145 | `mov QWORD PTR [rbp-0x10], rax` | store: slot −0x10 = 0x3366 |
| 401149 | `movzx eax, BYTE PTR [rbp-0x11]` | load the 1-byte slot (0x5a) |
| 40114d | `add eax, 0x1` | 0x5b |
| 401150 | `mov BYTE PTR [rbp-0x11], al` | store the low byte: slot −0x11 = 0x5b |
| 401153 | `nop` | does nothing |

**Part 3: confirm with the stack view.** In gdb: `break *frame`, `run`, `stepi` repeatedly, then `x/6gx $rsp`. (`break frame` without the `*` skips the prologue and hides everything above. Use the star.) Here are the observed dumps from the real run.

```text
at 40112d (after tick returns)     at 401154 (before leave)
e880: 0000000000000000             e880: 0000000000000000
e888: 5a00000000000000             e888: 5b00000000000000
e890: 0000000000003333             e890: 0000000000003366
e898: 0000001100000022             e898: 0000003300000022
e8a0: 00007fffffffe8b0             e8a0: 00007fffffffe8b0
e8a8: 000000000040115f             e8a8: 000000000040115f
```

Reading it, using little-endian (low byte at the lowest address):

- The quad at e898 holds two dwords. Low half at e898 is **b** (`rbp-0x8`). High half at e89c is **a** (`rbp-0x4`): 0x11 before, 0x33 after.
- The quad at e890 is **c**: 0x3333 before, 0x3366 after.
- The *top* byte of the quad at e888 sits at e88f. That is **t**: 0x5a before, 0x5b after.
- e8a0 holds the saved rbp. e8a8 holds the return address `40115f`, which is the instruction in `main` after `call frame`.
- Arithmetic cross-check: 0x11+0x22 = 0x33, 0x3333+0x33 = 0x3366, 0x5a+1 = 0x5b. All three match.

**Part 4: the epilogue.**

| addr | instruction | rsp before | rbp before | effect |
| --- | --- | --- | --- | --- |
| 401154 | `leave` | e880 | e8a0 | `mov rsp, rbp` gives rsp = e8a0. `pop rbp` reads `[e8a0]` = …e8b0 into rbp and gives rsp = e8a8. The next observed row shows rsp e8a8, rbp e8b0, so the caller's anchor is restored. |
| 401155 | `ret` | e8a8 | e8b0 | Pops `[e8a8]` = 40115f into rip. rsp becomes e8b0 (derived by the pop rule; the trace window ends here). |

#### The `-O2` build, and the hypothesis it kills

> [!warning] Failed path  
> **Wrong hypothesis H:** "The `-O2` build is the same frame with fewer instructions, so I will keep reading `[rbp-0x..]`."  
> **Evidence that kills it.**
>
> - `grep -c rbp` on the `-O2` disassembly of `frame` gave **0**.
> - In the `-O2` trace the rbp column reads `…e950` on all 18 rows and is never written. It is just whatever the caller left in it.
>
> **Alternatives rejected.** (a) "objdump is hiding rbp": rejected because the register value never changes in the trace. (b) "the locals were optimised away": rejected because the stores to memory are still there, which is what `volatile` bought us.  
> **Corrected misconceptions.**
>
> - Locals are *not* named things in the binary. A tool that shows `local_8` or `var_4` is inventing that name from an offset.
> - "Optimised means rbp frames" is false.

Observed `-O2` disassembly (`objdump -d -M intel --no-show-raw-insn --disassemble=frame f_O2`):

```text
401120: sub    rsp,0x28
401124: mov    DWORD PTR [rsp+0x10],0x11
40112c: mov    DWORD PTR [rsp+0x14],0x22
401134: mov    QWORD PTR [rsp+0x18],0x3333
40113d: mov    BYTE PTR [rsp+0xf],0x5a
401142: call   401180 <tick>
...
401173: add    rsp,0x28
401177: ret
```

Here rsp is the anchor. Rsp is e8a8 on entry (return address at `[rsp]`) and e880 for every row after the `sub` (observed). So the offsets are **positive**, measured *up* from the lowest address. Putting both builds side by side on the same stack:

| local | size | `-O0` slot | `-O0` address | `-O2` slot | `-O2` address |
| --- | --- | --- | --- | --- | --- |
| a | 4 | `rbp-0x4` | e89c | `rsp+0x10` | e890 |
| b | 4 | `rbp-0x8` | e898 | `rsp+0x14` | e894 |
| c | 8 | `rbp-0x10` | e890 | `rsp+0x18` | e898 |
| t | 1 | `rbp-0x11` | e88f | `rsp+0xf` | e88f |

Same function, same stack depth, different layout. Also the total footprint below the return address is the same in both builds: `-O0` is 8 (push) + 0x20 = 0x28, and `-O2` is 0x28. Only the anchor changed. At `-O2` the end of the `-O2` dump at `401173` read `e890: 0000002200000033`, `e898: 0000000000003366` and top byte 0x5b at e88f, which confirms the mapping. The quad at `e8a0` holds leftover junk, an unused slot in the reserved block, and `e8a8` is the return address.

**Decision log (the artifact, the choice, and the rejected alternative).**

| Artifact you see | Decision | Rejected alternative, and why |
| --- | --- | --- |
| `push rbp; mov rbp, rsp` at entry | Anchor is rbp, offsets negative | Reading offsets from rsp: rsp moves with every push and call, while rbp held e8a0 on all rows |
| No rbp anywhere, `sub rsp, N` first | Anchor is rsp, offsets positive | Assuming `-O2` means rbp frames: killed by `grep -c rbp` = 0 |
| `mov [slot], imm` stores | Identify each slot by its first stored constant | Assuming declaration order: it held at `-O0` and broke at `-O2` (t is the lowest slot) |
| Mapping finished | Confirm with `x/6gx $rsp` at two points | Trusting the listing alone: a dump catches misread sizes |

### Faded Example

Real `-O0` output for a second function. The source is `short s = 0x0102; int x = 0x40; int y = 2; tick(); x = x + y; s = s + 1;`, all `volatile`.

```text
401106: push   rbp
401107: mov    rbp,rsp
40110a: sub    rsp,0x10
40110e: mov    WORD PTR [rbp-0x2],0x102
401114: mov    DWORD PTR [rbp-0x8],0x40
40111b: mov    DWORD PTR [rbp-0xc],0x2
401122: call   4011a0 <tick>
401127: mov    edx,DWORD PTR [rbp-0x8]
40112a: mov    eax,DWORD PTR [rbp-0xc]
40112d: add    eax,edx
40112f: mov    DWORD PTR [rbp-0x8],eax
401132: movzx  eax,WORD PTR [rbp-0x2]
401136: add    eax,0x1
401139: mov    WORD PTR [rbp-0x2],ax
40113d: nop
40113e: leave
40113f: ret
```

**Done for you.** The anchor is rbp (the setup triple appears at entry). The store at 40110e has size word `WORD`, so that slot is 2 bytes, holds 0x0102, and sits at `rbp-0x2`.

> [!question] Fill in the rest
>
> 1. How many bytes does the frame take below the return address, including the saved rbp?
> 2. Complete the slot table for `x` and `y`: slot, size, first value.
> 3. What are the final values of `x`, `y` and `s`?
> 4. If rsp is e8a8 on entry, what are the addresses of `s`, `x`, `y`, and which bytes are unused?
>
> > [!check]- Answer & Why
> >
> > 1. **0x18 (24 bytes):** 8 for `push rbp` plus 0x10 from `sub rsp, 0x10`.
> > 2. **`x` is `[rbp-0x8]`, DWORD, 0x40. `y` is `[rbp-0xc]`, DWORD, 2.** The size comes from the size word on the first store, and the first constant identifies which variable it is.
> > 3. **`x` = 0x42 (0x40 + 2), `y` = 2 (never written again), `s` = 0x103 (0x0102 + 1).** The loads at 401127 and 40112a feed `add`, and the store at 40112f writes back to `x`'s slot; the WORD store at 401139 does the same for `s`. (Derived by hand; confirm with `x/4gx $rsp`.)
> > 4. **rbp = e8a8 − 8 = e8a0, and rsp = e8a0 − 0x10 = e890.** `s` is at e89e..e89f, `x` at e898..e89b, `y` at e894..e897. Unused: e89c..e89d (2 bytes) and e890..e893 (4 bytes). That is 6 unused bytes plus 10 used, which equals 16 = 0x10.

### Boundary Conditions & Failure Modes

- **`-O2` without `volatile`.** Ordinary optimised code keeps most locals in registers, so many have *no slot at all*. My fixture used `volatile` to force slots. (Known gcc behaviour; I did not run the non-volatile variant.)
- **rsp-anchored offsets drift on a push.** After any `push` inside the function, rsp is 8 lower, so every `[rsp+k]` that follows points 8 bytes lower than the same-looking `[rsp+k]` before it. Track rsp changes as you read. In this fixture rsp stayed fixed from the `sub` to the `add` (observed), so you were spared this.
- **Frame pointers can survive `-O2`.** A binary built with `-fno-omit-frame-pointer` shows `push rbp` at any level, and gcc also keeps rbp for some variable-size frames (known gcc behaviour, not run here). Decide by what the first instructions *are*, not by the optimisation level you guess.
- **Layouts are not portable.** Different compiler, version or flags give different offsets, as the table showed even inside one source file. Re-map by stores each time.
- **Misaligned disassembly.** If the prologue looks like garbage, you may be decoding from the middle of an instruction (ch03).
- **Re-triage rule.** If the slot table is still not done at the 20-minute mark, annotate only the stores first.

### Exit Check (Unassisted Problem & Transfer)

Real output from `frames2.c`, `gcc -O0` then `-O2`, flags as above. The source is `long p = 0x77; char q = 'A'; int r = 5; int u = 9; tick(); r = r + u; q = q + 1; p = p + r;`, all `volatile`.

```text
-O0 frame3                                       -O2 frame3
401140: push   rbp                               401170: sub    rsp,0x28
401141: mov    rbp,rsp                           401174: mov    QWORD PTR [rsp+0x18],0x77
401144: sub    rsp,0x20                          40117d: mov    BYTE PTR [rsp+0xf],0x41
401148: mov    QWORD PTR [rbp-0x8],0x77          401182: mov    DWORD PTR [rsp+0x10],0x5
401150: mov    BYTE PTR [rbp-0x9],0x41           40118a: mov    DWORD PTR [rsp+0x14],0x9
401154: mov    DWORD PTR [rbp-0x10],0x5          401192: call   4011d0 <tick>
40115b: mov    DWORD PTR [rbp-0x14],0x9          401197: mov    eax,DWORD PTR [rsp+0x10]
401162: call   4011a0 <tick>                     40119b: mov    edx,DWORD PTR [rsp+0x14]
401167: mov    edx,DWORD PTR [rbp-0x10]          40119f: add    eax,edx
40116a: mov    eax,DWORD PTR [rbp-0x14]          4011a1: mov    DWORD PTR [rsp+0x10],eax
40116d: add    eax,edx                           4011a5: movzx  eax,BYTE PTR [rsp+0xf]
40116f: mov    DWORD PTR [rbp-0x10],eax          4011aa: add    eax,0x1
401172: movzx  eax,BYTE PTR [rbp-0x9]            4011ad: mov    BYTE PTR [rsp+0xf],al
401176: add    eax,0x1                           4011b1: movsxd rax,DWORD PTR [rsp+0x10]
401179: mov    BYTE PTR [rbp-0x9],al             4011b6: mov    rdx,QWORD PTR [rsp+0x18]
40117c: mov    eax,DWORD PTR [rbp-0x10]          4011bb: add    rax,rdx
40117f: movsxd rdx,eax                           4011be: mov    QWORD PTR [rsp+0x18],rax
401182: mov    rax,QWORD PTR [rbp-0x8]           4011c3: add    rsp,0x28
401186: add    rax,rdx                           4011c7: ret
401189: mov    QWORD PTR [rbp-0x8],rax
40118d: nop
40118e: leave
40118f: ret
```

> [!question] Unassisted problem (use the `-O0` column only)  
> Without looking back, produce: (1) the slot table (slot, size, first value) for `p`, `q`, `r`, `u`; (2) the frame footprint below the return address; (3) how many bytes of the claimed block are unused; (4) the final value of each local.
>
> > [!check]- Answer & Why
> >
> > 1. **`p`: `[rbp-0x8]`, QWORD, 0x77. `q`: `[rbp-0x9]`, BYTE, 0x41. `r`: `[rbp-0x10]`, DWORD, 5. `u`: `[rbp-0x14]`, DWORD, 9.** Each comes from the first store: size word, constant, offset.
> > 2. **0x28 (40 bytes):** 8 from `push rbp` plus 0x20 from `sub rsp, 0x20`.
> > 3. **15 unused.** Used bytes are 8 + 1 + 4 + 4 = 17, and 32 − 17 = 15. They sit at `rbp-0x20..-0x15` (12 bytes) and `rbp-0xc..-0xa` (3 bytes).
> > 4. **`r` = 14 (0xe), `q` = 0x42 (`B`), `p` = 0x77 + 0xe = 0x85, `u` = 9.** The `movsxd` at 40117f widens `r` to 64 bits before the 8-byte add into `p`. (Derived by hand; confirm with `x/6gx $rsp` before `leave`.)

> [!question] Transfer (the `-O2` column, a case you have not traced)  
> A teammate says: "Offset 0x10 appears in both listings, so `[rsp+0x10]` in `-O2` and `[rbp-0x10]` in `-O0` are the same local at the same address." Let E be the entry rsp (the address holding the return address). Express each of `p`, `q`, `r`, `u` as `E − something` in *both* builds, then say which locals share an address across the builds and whether the teammate's rule is sound.
>
> > [!check]- Answer & Why  
> > **Setup.** `-O0`: after `push rbp`, rbp = E − 8. `-O2`: after `sub rsp,0x28`, rsp = E − 0x28.
> >
> > | local | `-O0` (rbp − k) | `-O2` (rsp + j) |
> > | --- | --- | --- |
> > | p | E − 0x10 | E − 0x28 + 0x18 = **E − 0x10** |
> > | q | E − 0x11 | E − 0x28 + 0xf = **E − 0x19** |
> > | r | E − 0x18 | E − 0x28 + 0x10 = **E − 0x18** |
> > | u | E − 0x1c | E − 0x28 + 0x14 = **E − 0x14** |
> >
> > **Result.** `p` and `r` land on the same address in both builds, while `q` and `u` do not. The teammate's rule is unsound: the offsets have opposite signs and different anchors, and `p` and `r` matching is a coincidence of layout. Converting both builds to "distance below entry rsp" is the safe way to compare them. If a `push` appeared between the `sub` and the first store, every `[rsp+k]` after it would need +8 to refer to the same slot, which is why rsp-anchored reading must track rsp changes.

### Retention Anchors

**Decision triggers.**

- First instructions are `push rbp; mov rbp, rsp; sub rsp, N` → rbp anchor, locals at **negative** offsets, frame = 8 + N below the return address.
- First instruction is `sub rsp, N` and rbp is never mentioned → rsp anchor, locals at **positive** offsets from the lowest address.
- Mapping stalls past 20 minutes → annotate only the `mov [slot], imm` stores.

**Invariants.**

- A local is an offset plus a size, never a name.
- The first store (size word + constant) is how you identify a slot, and the `x/6gx $rsp` dump is how you confirm it.
- `leave; ret` restores the caller's rbp and pops the return address. The return address always sits just above the saved rbp (`-O0`) or just above the claimed block (`-O2`).
- Total footprint can match across builds even when the layout does not.

**Error traps.**

- Believing the names: they exist only in `-g` debug sections, never in the code.
- Reading `[rbp-…]` in an optimised binary without checking that `push rbp` is really there.
- Assuming declaration order or the same offsets across builds.
- Using `break frame` instead of `break *frame`, which skips the prologue you are trying to read.
- Forgetting little-endian: the top byte of a quad is at the *highest* address (that is where `t` hid).
