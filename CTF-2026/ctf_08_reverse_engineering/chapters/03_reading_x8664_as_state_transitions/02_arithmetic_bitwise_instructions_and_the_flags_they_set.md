## Arithmetic, Bitwise Instructions and the Flags They Set

### Advance Organizer

**Goal.** Read a short run of arithmetic and bitwise instructions (`add`, `sub`, `xor`, `and`, `shl`, `imul`) as a ledger of state changes. After each line you write down two things: the new value of `rax`, and which of the three flags `ZF`, `SF`, `CF` are now on. Then you recognise the per-byte transform from ch00.it05 in assembly form.

**You already own the parts** (one-line refreshers):

- ch03.it01: `mov` copies, `movzx` copies and widens, and `lea` computes an address-shaped number without touching memory.
- ch00.it02: `a ^ k ^ k == a`, so XOR undoes itself.
- ch00.it03: an 8-bit result wraps mod $2^8$, so `0xff + 1` is `0x00` with a carry out the top.

**New vocabulary, defined before use:**

- **Flag:** one bit inside a 64-bit register called `rflags` (gdb shows its low 32 bits as `eflags`). The CPU overwrites some of these bits as a side effect of most arithmetic and bitwise instructions.
- **ZF (zero flag):** 1 if the result was all zeros, else 0.
- **SF (sign flag):** a copy of the top bit of the result. It is 1 when the top bit is 1, which means "negative" under signed two's complement.
- **CF (carry flag):** for `add`, 1 if the true sum did not fit and a carry left the top bit. For `sub`, 1 if a borrow was needed (unsigned `a < b`). For `xor` and `and`, always cleared to 0.
- **Sub-register:** a named slice of a 64-bit register. `rax` is all 64 bits, `eax` the low 32, `ax` the low 16, `al` the low 8. `rcx`, `ecx`, `cl` and `rdx`, `edx`, `dl` follow the same pattern.

**When this applies.** Every time a checker transforms a byte before comparing it to something. You must be able to say what the transform does before you can bypass or invert it.

**Timebox (novice): 60 minutes.** **Stop and re-triage if** you mispredict a flag or register value **more than twice**. Go back to ch00.it03, redo the wraparound by hand for the failing line, then resume.

**Scope fence.** This unit never looks at how flags get *used*. How a later instruction reads a flag is ch03.it03. Here flags are only observed.

---

> [!question] Entry Prediction  
> Registers start with `rax = 0xffffffffffffffff`. The next two instructions run in this order:
>
> 
>
```
mov al, 0x41
mov eax, 0x41
```
>
> Predict `rax` after **each** line. Also decide: is the "clean" result (`rax = 0x41`) produced by the `al` line, the `eax` line, or both?
>
> > [!check]- Answer & Why  
> > After `mov al, 0x41`: `rax = 0xffffffffffffff41`. Only the bottom byte changed. After `mov eax, 0x41`: `rax = 0x0000000000000041`. The `eax` line wipes the upper 32 bits too.
> >
> > The rule: an instruction that writes the 32-bit name (`eax`) also sets bits 32–63 to zero. This is called zero-extension. An instruction that writes the 8-bit name (`al`) or 16-bit name (`ax`) leaves every other bit alone.
> >
> > If you predicted `0x41` after the `al` line, you assumed a small write cleans the rest of the box. That is the failed hypothesis this unit kills with observed output below.

---

### Conceptual Why + Worked Example

#### Why these instructions are "state changes"

At this level, a program is a list of lines. Each line reads some boxes (registers) and writes some boxes. Arithmetic and bitwise lines write **two** things:

1. the destination register (the answer), and
2. the flags (a by-product summary of the answer).

Flags are not an answer to a question someone asked. Nothing asked. The CPU stamps the summary every time, whether or not any later instruction cares. Two consequences follow:

- A `mov` or `lea` in between does **not** touch the flags, so the stamp from the last arithmetic line stays.
- The next arithmetic line **overwrites** the stamp. The flags always describe the most recent flag-writing instruction, nothing older.

```mermaid
flowchart LR
    A["add / sub / xor / and / shl / imul<br/>(operation line)"] -->|"writes answer"| R["destination register<br/>(rax, or its al/eax slice)"]
    A -->|"writes side-effect summary"| F["ZF · SF · CF<br/>(plus PF AF OF IF, ignored here)"]
    M["mov / movzx / lea"] -->|"writes answer"| R
    M -. "does NOT touch" .-> F
    F -->|"stays until the next<br/>flag-writing line overwrites it"| N["next arithmetic line"]
```

#### The three flags, concretely (8-bit examples)

| Operation | True math result | 8-bit result (`al`) | ZF | SF | CF |
| --- | --- | --- | --- | --- | --- |
| `0xff + 1` | `0x100` | `0x00` | 1 | 0 | 1 (carry out) |
| `0x00 - 1` | $-1$ | `0xff` | 0 | 1 | 1 (borrow) |
| `0x7f + 1` | `0x80` | `0x80` | 0 | 1 | 0 |
| `x ^ x` | `0` | `0x00` | 1 | 0 | 0 (cleared) |

#### Provenance of every number below (read this first)

> [!warning] Where the output came from
>
> - Lab container: **Ubuntu 24.04.5, x86-64, GNU as/ld/objdump 2.42, gcc 13.3.0**. This is not the Debian 12 / Kali base image the course targets.
> - gdb was **not installed** in that container. I captured the values by single-stepping with a ~20-line `ptrace` program (`trace.c`, below). It reads the same registers gdb's `stepi` + `info registers rax eflags` would. The values are real observations. The *gdb-formatted transcript* is not one.
> - **Reproduce on your own base image.** Debian 12 (`bookworm`) is the course target. Run the gdb commands in the next block. If your `rax` or flag list differs from the tables here, that is a real finding. Report it.
> - The tracer prints the state **before** each instruction runs. Row `n` = state after instruction `n−1`.

#### Part 1: the failed path, observed

Build the flag lab. Free tools only (GNU binutils, no licence needed).

```bash
# Base image: debian:12 (or kalilinux/kali-rolling)
#   apt-get update && apt-get install -y binutils gdb      # binutils 2.40 / gdb 13.1 on bookworm
# Lab build used for the observed output below: Ubuntu 24.04, binutils 2.42
mkdir -p /lab && cd /lab
cat > flaglab.s <<'EOF'
.intel_syntax noprefix
.globl _start
.text
_start:
    mov  rax, 0xffffffffffffffff
    mov  al, 0x41
    mov  eax, 0x41
    mov  al, 0xff
    add  al, 1
    mov  bl, 7
    lea  rbx, [rax+rax*2]
    sub  al, 1
    xor  eax, eax
    mov  eax, 0x7f
    add  al, 1
    mov  eax, 0xffffffff
    add  eax, 1
    mov  eax, 5
    imul eax, eax, 3
    mov  eax, 60
    xor  edi, edi
    syscall
EOF
as -o flaglab.o flaglab.s && ld -o flaglab flaglab.o
objdump -d -M intel --no-show-raw-insn flaglab | sed -n '7,40p'
```

Observed disassembly (this is Intel syntax: destination first, so the leftmost operand is written):

```
  401000: mov    rax,0xffffffffffffffff
  401007: mov    al,0x41
  401009: mov    eax,0x41
  40100e: mov    al,0xff
  401010: add    al,0x1
  401012: mov    bl,0x7
  401014: lea    rbx,[rax+rax*2]
  401018: sub    al,0x1
  40101a: xor    eax,eax
  40101c: mov    eax,0x7f
  401021: add    al,0x1
  401023: mov    eax,0xffffffff
  401028: add    eax,0x1
  40102b: mov    eax,0x5
  401030: imul   eax,eax,0x3
  401033: mov    eax,0x3c
  401038: xor    edi,edi
  40103a: syscall
```

The gdb session to reproduce on your image (the commands are standard; I did not run this transcript):

```bash
gdb -q ./flaglab
(gdb) set disassembly-flavor intel
(gdb) starti
(gdb) stepi
(gdb) info registers rax eflags      # repeat stepi + this line once per instruction
```

Observed values from the ptrace tracer (`rax` and the flag names that were set):

| After instruction | `rax` | Flags set (of ZF SF CF) |
| --- | --- | --- |
| `mov rax, 0xffff…ffff` | `0xffffffffffffffff` | none |
| `mov al, 0x41` | `0xffffffffffffff41` | none |
| `mov eax, 0x41` | `0x0000000000000041` | none |

**The failed hypothesis dies on that second row.** "A write to `al` leaves the upper bits cleared" predicts `0x41`. The observed value is `0xffffffffffffff41`. Only the `eax` write zero-extended.

---

#### Part 2: flags as side effects, line by line

Continue the same observed trace. The table below annotates each instruction with **why** the flags look the way they do.

| After instruction | `rax` | ZF | SF | CF | Rationale |
| --- | --- | --- | --- | --- | --- |
| `mov al, 0xff` | `0xff` | 0 | 0 | 0 | `mov` writes no flags. They are still the startup state. |
| `add al, 1` | `0x00` | **1** | 0 | **1** | $0xff+1=0x100$ does not fit in 8 bits. The low byte is `0x00` (ZF=1) and a carry left the top (CF=1). The upper bits of `rax` are still zero because the previous `eax` write cleared them. |
| `mov bl, 7` | `0x00` | 1 | 0 | 1 | A `mov` leaves the flags exactly as they were. |
| `lea rbx, [rax+rax*2]` | `0x00` | 1 | 0 | 1 | `lea` is an address computation and also leaves flags alone. |
| `sub al, 1` | `0xff` | 0 | **1** | **1** | $0-1$ needs a borrow (CF=1). The wrapped result `0xff` has top bit 1 (SF=1). ZF is rewritten to 0. |
| `xor eax, eax` | `0x00` | **1** | 0 | **0** | Zeroing idiom: any value XOR itself is 0. `xor` clears CF and sets ZF/SF from the result. |
| `mov eax, 0x7f` | `0x7f` | 1 | 0 | 0 | Flags unchanged by `mov`. They still describe the `xor`. |
| `add al, 1` | `0x80` | 0 | **1** | 0 | No carry (CF=0), but the top bit became 1. Read as signed, `0x80` is negative, so SF=1. |
| `mov eax, 0xffffffff` | `0xffffffff` | 0 | 1 | 0 | Stamp from the previous `add` persists. |
| `add eax, 1` | `0x00` | **1** | 0 | **1** | A 32-bit add. The result is zero-extended, so `rax` is `0`, **not** `0x100000000`. |
| `mov eax, 5` | `0x05` | 1 | 0 | 1 | Unchanged. |
| `imul eax, eax, 3` | `0x0f` | 0 | 0 | 0 | See the warning below. |

> [!warning] `imul` and flags  
> Intel's manual lists SF and ZF as **undefined** after `imul`. That means "do not rely on them", even if one machine prints plausible values. Here the observed flags happened to be ZF=0, SF=0, CF=0. Treat CF only as "the product did not fit" and ignore ZF/SF for `imul`. [Inference: other CPU models may print different ZF/SF for the same instruction.]

Also ignore any `PF`, `AF`, `OF`, `IF` that gdb lists next to the three flags above. `IF` is simply always on in a normal user process. `PF`, `AF`, `OF` are not in this unit's budget.

---

#### Part 3: the 5-instruction transform

**Real artifact.** picoCTF 2021, *Let's Get Dynamic* (retired, publicly archived). Public writeups, for example CTFtime writeup 28043 (mirrored from the IRS-Cybersec `ctfdump` repository), describe the decompiled per-byte step as this shape: each output byte is the XOR of a stored byte, a second table byte, the loop index `i`, and the constant `19` (`0x13`).

> [!note] Honest limits of this example
>
> - I did **not** have the challenge ELF in the lab. Nothing below is its machine code or its flag. Only the *algebraic shape* of the transform is borrowed.
> - The five instructions below are my **hand-written reduction** of that shape. A compiler's real `-O0` output would load `i` and the tables from stack slots. You will meet that in a later unit. [Inference] The real binary's instruction sequence is therefore longer than five lines.
> - The key and input bytes are my own test values, not the challenge's secrets.

Why this triggers recognition: three `xor` lines in a row, each against a different operand (a register, another register, an immediate). That is the signature of "XOR with several keys". By XOR's involution rule it is invertible by repeating the same three XORs.

Build and trace it:

```bash
# Base image: debian:12 or kali; lab build used: Ubuntu 24.04, binutils 2.42
cd /lab
cat > xform.s <<'EOF'
.intel_syntax noprefix
.globl _start
.data
src: .byte 0x70,0x69,0x63,0x6f
dst: .byte 0,0,0,0
.text
_start:
    lea  rdi, [rip+src]
    lea  rsi, [rip+dst]
    mov  ecx, 3
    mov  edx, 0xa5
    mov  rax, 0x1122334455667788
    movzx eax, byte ptr [rdi+rcx]
    xor  al, dl
    xor  al, cl
    xor  al, 0x13
    mov  [rsi+rcx], al
    movzx edi, byte ptr [rsi+rcx]
    mov  eax, 60
    syscall
EOF
as -o xform.o xform.s && ld -o xform xform.o
file xform
./xform; echo "exit=$?"
```

Observed:

```
xform: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, not stripped
exit=218
```

The five lines, with encodings (observed from `objdump -d -M intel`) and the observed state **after** each:

| # | Instruction | Bytes | `rax` after | Flags after (ZF SF CF) | Why |
| --- | --- | --- | --- | --- | --- |
| 1 | `movzx eax, byte ptr [rdi+rcx]` | `0f b6 04 0f` | `0x6f` | 0 0 0 | `rdi+rcx` is `src+3`, holding `0x6f`. Before this line `rax` was `0x1122334455667788` (a pre-set "dirty" value). Writing `eax` zero-extends, so the whole dirty value is gone. `movzx` writes no flags. |
| 2 | `xor al, dl` | `30 d0` | `0xca` | 0 **1** 0 | $\texttt{0x6f}\oplus\texttt{0xa5}=\texttt{0xca}$. Top bit is 1 so SF=1. CF is cleared. |
| 3 | `xor al, cl` | `30 c8` | `0xc9` | 0 **1** 0 | $\texttt{0xca}\oplus 3=\texttt{0xc9}$. `cl` is the low byte of `rcx`, which holds the index `3`. Top bit still 1. |
| 4 | `xor al, 0x13` | `34 13` | `0xda` | 0 **1** 0 | $\texttt{0xc9}\oplus\texttt{0x13}=\texttt{0xda}$. Still negative-looking top bit. |
| 5 | `mov [rsi+rcx], al` | `88 04 0e` | `0xda` | 0 1 0 | A store. Writes memory, not `rax`, and no flags. The stamp from line 4 persists. |

The program exits with the transformed byte as its status, which is the pass/fail channel you already know: `218` is `0xda`.

Cross-check by inverting with Python. XOR is its own inverse, so the same three operands in any order undo it:

```bash
python3 -c "print(hex(0xda ^ 0x13 ^ 3 ^ 0xa5))"
```

Observed:

```
0x6f
```

That is the original `'o'`. The inverse function is the same XOR chain, which is the "write the inverse function" move from ch00.it05.

**Decision, not just action.**

- *Trigger:* three consecutive `xor`s on `al` against different operands.
- *Alternative rejected:* "it is an encryption routine I need to understand deeply". Rejected, because XOR commutes and self-cancels, so the order of the three lines does not matter and inverting needs no cipher knowledge.
- *Alternative rejected:* brute forcing the keyspace. A 1-byte keyspace is only 256 tries, but you already have all three operands in the trace. Reading beats guessing.

**Decompiler as accelerator.** With the trace in hand, the decompiler's one-liner is a summary you can already verify:

```c
out[i] = in[i] ^ key[i] ^ i ^ 0x13;   /* simplified shape from the public writeup */
```

Without the trace you would have no way to know whether the tool dropped a line or reordered one.

---

### Faded Example

Same procedure, different transform. This one mixes `add`, `shl`, `xor`, `sub`, `and`, so it also exercises the **wrap** from ch00.it03. Disassembly (observed, `objdump -d -M intel`):

```
  401007: movzx  eax,BYTE PTR [rdi]     ; [rdi] holds 0xc3
  40100a: add    al,0x40
  40100c: shl    al,1
  40100e: xor    al,0x5a
  401010: sub    al,0x10
  401012: and    al,0xf
```

Source file (build as before, `as` + `ld`, then `./faded; echo $?`):

```bash
cat > faded.s <<'EOF'
.intel_syntax noprefix
.globl _start
.data
src: .byte 0xc3
.text
_start:
    lea  rdi, [rip+src]
    movzx eax, byte ptr [rdi]
    add  al, 0x40
    shl  al, 1
    xor  al, 0x5a
    sub  al, 0x10
    and  al, 0x0f
    movzx edi, al
    mov  eax, 60
    syscall
EOF
as -o faded.o faded.s && ld -o faded faded.o && ./faded; echo "exit=$?"
```

> [!question] Fill in the table  
> Reasoning from the instructions only (do not run it yet), predict `al`, **CF**, **ZF**, **SF** after each of the six lines. Rows 1 and 2 are done for you.
>
| After | `al` | CF | ZF | SF |
| --- | --- | --- | --- | --- |
| `movzx eax, [rdi]` | `0xc3` | (unchanged) | (unchanged) | (unchanged) |
| `add al, 0x40` | `0x03` | 1 | 0 | 0 |
| `shl al, 1` | ? | ? | ? | ? |
| `xor al, 0x5a` | ? | ? | ? | ? |
| `sub al, 0x10` | ? | ? | ? | ? |
| `and al, 0x0f` | ? | ? | ? | ? |
>
> Then predict the exit status that `./faded; echo $?` prints.
>
> > [!check]- Answer & Why  
> > Observed values from the ptrace tracer, which match the reasoning below:
> >
> > | After | `al` | CF | ZF | SF | Why |
> > | --- | --- | --- | --- | --- | --- |
> > | `add al, 0x40` | `0x03` | 1 | 0 | 0 | $0xc3+0x40=0x103$, so the low byte is `0x03` and a carry leaves (CF=1). |
> > | `shl al, 1` | `0x06` | 0 | 0 | 0 | Doubling: $3\times2=6$. CF becomes the last bit shifted out, which was bit 7 of `0x03`, i.e. 0. So CF is *rewritten* to 0, not left at 1. |
> > | `xor al, 0x5a` | `0x5c` | 0 | 0 | 0 | $0x06\oplus0x5a=0x5c$. Top bit 0. |
> > | `sub al, 0x10` | `0x4c` | 0 | 0 | 0 | $0x5c-0x10=0x4c$. No borrow. |
> > | `and al, 0x0f` | `0x0c` | 0 | 0 | 0 | Mask keeps the low nibble: `0x4c & 0x0f = 0x0c`. |
> >
> > Exit status: `12` (that is `0x0c`).
> >
> > **Where people slip.**
> >
> > - Keeping CF=1 from the `add` through the `shl`. Every flag-writing line rewrites the flags, so each line gets its own answer.
> > - Forgetting that `add al, 0x40` wraps inside 8 bits. `0xc3 + 0x40` is `0x103` in math but `0x03` in `al`, with the extra bit going into CF.
> > - Treating `shl` as "multiply, so it can grow past 8 bits". It cannot. The overflowing bit goes to CF and is not kept in `al`.
>
> **Invert it.** Only if you ignore the `and`, which throws away the high nibble. The transform is **not** invertible: many inputs give `0x0c`. Spotting a lossy `and` mask tells you to *brute force* the 256 possible input bytes with a validity predicate, as in CTF 01, instead of writing an inverse.

---

### Boundary Conditions & Failure Modes

| Situation | What breaks | What to do |
| --- | --- | --- |
| You read flags **between** a `mov` and the arithmetic line before it | You blame the `mov`. Flags are the stamp from the last arithmetic line, so they look "stale" | Walk back to the nearest flag-writing instruction, not the nearest line |
| `imul` followed by a flag read | ZF and SF are architecturally undefined | Trust only `rax` and CF; recompute ZF/SF yourself if needed |
| An 8-bit or 16-bit register write | Upper bits survive, so a "clean" `rax` is an illusion | When a later full-width use matters, check whether an earlier `mov eax,…` or `movzx` cleared the box |
| A 32-bit `add`/`xor` | Result zero-extends, so `rax` can never exceed 32 bits afterward | Predict `rax` as 32-bit result padded with zeros |
| `shl` by a count other than 1 | OF is defined only for count 1; CF is the last bit out | Ignore OF here; compute CF as the bit shifted out last |
| Disassembly wrong at a misaligned address (ch02) | You decode garbage as `xor`/`add` | Confirm alignment with `x/6xb` vs `x/3i` on the same address |

**Re-triage trigger.** More than two wrong predictions in this unit means your wraparound arithmetic is shaky, not that assembly is hard. Redo three 8-bit adds by hand ($\bmod 2^8$) and mark which carry out. Then restart the trace.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> A transform routine is disassembled as:
>
> 
>
```
movzx eax, byte ptr [rdi]
xor   al, 0x20
add   al, 0x30
```
>
> The input byte is `0xd5`. Predict `rax`, CF, ZF and SF after the `xor` and after the `add`. Then say: is this transform **invertible**, and by what inverse function?
>
> > [!check]- Answer & Why  
> > **After `movzx`:** `rax = 0xd5`, flags unchanged.
> >
> > **After `xor al, 0x20`:** $0xd5\oplus0x20=0xf5$. So `rax = 0xf5`, CF=0, ZF=0, SF=1 (top bit of `0xf5` is 1).
> >
> > **After `add al, 0x30`:** $0xf5+0x30=0x125$, so the 8-bit result is `0x25`, with a carry out. So `rax = 0x25`, CF=1, ZF=0, SF=0 (top bit of `0x25` is 0).
> >
> > **Invertible:** yes. `xor` with a constant is its own inverse. `add 0x30` mod $2^8$ is undone by `sub 0x30` mod $2^8$. Undo in reverse order: first `sub al, 0x30`, then `xor al, 0x20`.  
> > Check: $0x25-0x30=-0x0b\to0xf5$ (mod 256), and $0xf5\oplus0x20=0xd5$. ✓
> >
> > **Why the order matters:** XOR commutes with other XORs, but it does **not** commute with `add`. Undoing in the wrong order gives a different byte.

> [!question] Novel case (transfer)  
> You are handed a different routine from an unseen binary:
>
> 
>
```
xor   eax, eax
mov   al, 0x80
shl   eax, 1
```
>
> (a) Predict `rax` after each line. (b) After which line is ZF 1? (c) The disassembler instead shows `xor al, al` as the first line, and `rax` was `0xffffffffffffff00` before it. How does `rax` differ at the end, and what does that teach about the zeroing idiom?
>
> > [!check]- Answer & Why  
> > **(a)** `xor eax, eax`: `rax = 0`. `mov al, 0x80`: `rax = 0x80`. `shl eax, 1`: `rax = 0x100`. There is no 8-bit wrap here because the shift is on the 32-bit `eax`, so the bit that left bit 7 lands in bit 8.
> >
> > **(b)** ZF is 1 only after the `xor eax, eax` line. `xor` stamps ZF=1 for a zero result. The `mov` does not touch flags, so ZF stays 1 after it. `shl eax, 1` then rewrites ZF from the new result `0x100`, which is non-zero, so ZF=0.
> >
> > **(c)** `xor al, al` clears only the low byte. Starting from `0xffffffffffffff00`, `rax` stays `0xffffffffffffff00` after it, then `mov al, 0x80` makes it `0xffffffffffffff80`, and `shl eax, 1` (a 32-bit write) zero-extends: `eax` was `0xffffff80`, doubling gives `0xffffff00` with the carry-out bit dropped, so `rax = 0x00000000ffffff00`.
> >
> > The lesson: `xor eax, eax` zeroes all 64 bits because it writes `eax`. `xor al, al` does not. When you see a zeroing idiom, **read the register name's width**; it decides how much of `rax` was actually cleared.

---

### Retention Anchors

**Decision triggers**

- A line that writes `al`, `ax`, `eax` or `rax`: first ask "which slice, and does it zero-extend?"
- A run of `xor` lines on one register: suspect an invertible per-byte transform; write the inverse from the trace.
- `xor reg, reg` with the same name twice: zeroing idiom. Check whether the name is `eax` (clears all of `rax`) or `al` (clears only a byte).
- A flag listed in `info registers eflags`: attribute it to the **most recent flag-writing instruction**, not the nearest line.

**Invariants**

- Arithmetic and bitwise lines write the destination **and** the flags. `mov`, `movzx`, `lea` and stores write no flags.
- A 32-bit register write zero-extends into the full 64-bit register. An 8-bit or 16-bit write does not.
- `xor` and `and` clear CF. `add` and `sub` set CF on carry or borrow out of the *operand width*.
- `a ^ k ^ k == a`, but `add` and `xor` do **not** commute with each other. Undo in reverse order.

**Common error traps**

- "Flags remember a question someone asked." No. They are side effects of the last arithmetic line, overwritten by the next one.
- "`mov al, …` cleans the rest of `rax`." Observed false: `rax` stayed `0xffffffffffffff41` after the `al` write.
- Reading `imul`'s ZF/SF as meaningful. They are undefined.
- Assuming a retired-challenge writeup's decompiler line is the same as its assembly. It is the shape, not the five lines.

**Time check.** If you are past 45 minutes and still unsure of the `eax` vs `al` rule, replay the flag-lab table once with your hand covering the right-hand columns.
