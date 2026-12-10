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
