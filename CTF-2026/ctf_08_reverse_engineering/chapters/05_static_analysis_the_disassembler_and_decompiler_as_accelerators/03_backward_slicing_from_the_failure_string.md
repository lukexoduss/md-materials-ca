## Backward Slicing from the Failure String

### Advance Organizer

**Goal.** Start from the message a program prints when you are wrong, and work *backwards* until you can say, in four lines, what the program compares and where each side of the comparison comes from. Then confirm that summary with one gdb breakpoint.

**Prerequisites (one-sentence refreshers).**

- ch05.it02: in a stripped binary you find `main` by reading the first argument that `_start` passes to `__libc_start_main` (it arrives in `rdi`).
- ch04.it04: you already traced a flag check from input to verdict, and you know the verdict is a branch that picks "success" or "failure".

**When to use this.** You hold an unseen binary, you can see a failure message when you run it, and you want the check without reading the whole program.

**New vocabulary (three ideas).**

- A **basic block** is a run of instructions with one way in (the top) and one way out (the bottom). It never jumps into its own middle.
- A **control-flow graph (CFG)** draws basic blocks as boxes and branches as arrows. Ghidra's *Function Graph* is this drawing.
- A **slice** is the small set of instructions that *can influence* one value. "Slicing backwards" means starting at a value you care about and asking, one step at a time, "where did this come from?"

**Timebox (novice): 45 minutes.** Stop and re-triage if either of these happens:

- The string's cross-reference (xref) list is empty. The string is probably built at runtime, so go to ch08.it02.
- The slice passes through an *indirect call*, meaning a call through a register or pointer instead of a fixed address.

---

### Entry Prediction

You run an unknown program and it prints `Incorrect!`. You search the binary and find that exact string is used by **two different** `puts` calls in two different places.

> [!question] Prediction  
> If you slice backwards from only the *first* `Incorrect!` you happen to land on, will you necessarily learn the flag check? What would you want to know before trusting that slice?

> [!check]- Answer & Why  
> **No, not necessarily.** One message can be printed by several failure paths, and only some of them are the check you want. One path may reject bad *length*, another bad *content*. A slice from the wrong one gives you a true but incomplete story. Before trusting a slice, list **every** reference to the string, and ask of each one: "what condition leads here?" You will do exactly this in the worked example, and the second reference turns out to be the one that matters.

---

### Conceptual Why + Worked Example

#### Why slicing works

A flag check has to end in a branch that chooses between a success message and a failure message. Reading the whole program in order buries that branch under setup code, library glue and bookkeeping you do not need. The failure string is a **landmark**: the program must reference its address in the instruction that prints it. Everything that decides whether execution reaches that print sits upstream of it. So you can skip the rest.

The recipe has three moves:

| Move | Question | Tool |
| --- | --- | --- |
| 1. String → printing block | Which instructions reference this string's address? | Ghidra *Defined Strings* → xrefs (shell equivalent below) |
| 2. Printing block → deciding branch | Which conditional jump decides whether we reach this block? | Follow the CFG arrow backwards one block |
| 3. Branch → operands → input | What two values does the compare before that branch look at, and where did each come from? | Walk backwards through loads, calls and stores until you hit the input buffer |

#### The artifact (retired, public)

**CSAW CTF 2019 Qualifiers, "beleaf"** (a reverse-engineering challenge). It is a 64-bit, PIE, **stripped** binary, so there are no function names to help you. A copy is archived in the public `guyinatuxedo/nightmare` repository.

**Environment note, so you can reproduce this.**

- *I observed every output below on:* Ubuntu 24.04 container, `gdb` 15.1, GNU binutils 2.42 (`objdump`, `readelf`, `strings`), glibc 2.39.
- *Your target image is Debian 12.* I did **not** run these there. The binary and its addresses are fixed, so expect the same addresses. [Inference] Only the comment text after `#` in `objdump` lines (names like `__cxa_finalize@plt+0x39b`) may differ between binutils versions. Install with `apt install gdb binutils` and compare.
- **Ghidra** (free, Apache-2.0, needs JDK 17+) is the tool you will use for steps 1 and 2 on real challenges. I did not run the Ghidra GUI for this unit, so I give you its click path but no screenshots or output. The `objdump` commands below do the same job from the shell, and I ran them.
- The memory base address in the gdb session below (`0x555555400000`) is what **my** run printed. On a typical Debian host it is often `0x555555554000`. Always read it from `info proc mappings` rather than copying mine.

```bash
# base image: Debian 12 (observed on Ubuntu 24.04), packages: binutils, curl
mkdir ~/ch05it03 && cd ~/ch05it03
curl -sO https://raw.githubusercontent.com/guyinatuxedo/nightmare/master/modules/03-beginner_re/csaw19_beleaf/beleaf
chmod +x beleaf
sha256sum beleaf
file beleaf
```

Observed:

```
443d56b403ef0d859b9862758b4911403ba606e5f4c9c048f4ef99722de0c68b  beleaf
beleaf: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.
```

(`file` continues with the build ID and ends with `stripped`; I cut the line at 120 characters.)

#### Step 0: run it once and see the failure

```bash
python3 -c "print('a'*33)" | ./beleaf; echo "exit=${PIPESTATUS[1]}"
```

```
Enter the flag
>>> Incorrect!
exit=1
```

The pass/fail channel is visible: the message is `Incorrect!` and the exit status is `1`.

> **Honest side note.** Some other 33-character inputs make `beleaf` crash with exit status 139 instead of printing `Incorrect!`. For example, 33 copies of `C`, `1` or `z` all crashed in my runs. Why they crash lives inside a function this unit deliberately does not open. I chose `a` repeated 33 times because it reaches the compare cleanly. If your input crashes, change the character.

#### Step 1: the string is the landmark

*Decision.* `strings -n 4` can see the text but cannot say **who uses it**. We need addresses, so we need xrefs.

```bash
strings -n 4 beleaf | grep -n -i "incorrect\|correct\|enter"
```

```
24:Enter the flag
26:Incorrect!
27:Correct!
```

In Ghidra: *Window → Defined Strings*, filter for `Incorrect`, then right-click the entry → *References → Show References to Address*. [Inference] Ghidra loads PIE images at a default base of `0x00100000`, so file address `0x914` should display as `00100914`. Check this in your own project before relying on it.

The shell equivalent is to find every instruction that loads the string's address (`a7b` in `.rodata`, found by `objdump -s -j .rodata beleaf`):

```bash
objdump -d -M intel --no-show-raw-insn beleaf | grep "# a7b"
```

```
 914:	lea    rdi,[rip+0x160]        # a7b <__cxa_finalize@plt+0x39b>
 97f:	lea    rdi,[rip+0xf5]        # a7b <__cxa_finalize@plt+0x39b>
```

**Two xrefs, two printing blocks.** Entry Prediction was right to worry. We must slice from both.

#### Step 2: the CFG around the two blocks

I disassembled `main` (found at `0x8a1` using the ch05.it02 method) and cut it into basic blocks. Every address and instruction in the diagram is from the observed disassembly.

```mermaid
flowchart TD
  A["A 8a1-90a<br/>setup, printf prompt, scanf into [rbp-0x90],<br/>strlen into [rbp-0xa0], cmp len, 0x20"]
  A -->|"ja 92a taken: len above 0x20"| C
  A -->|"fall through"| B["B 914-925<br/>puts Incorrect!, exit(1)"]
  C["C 92a-935<br/>i = 0, jmp to loop test"] --> L
  L["L 99d-9ab<br/>cmp i, len  then  jb 937"]
  L -->|"jb taken: i below len"| D
  L -->|"fall through"| S["S 9ad-9b9<br/>puts Correct!, return 0"]
  D["D 937-976<br/>call 7fa with input[i];  result into [rbp-0x98];<br/>load table slot i;  cmp"] -->|"je 995 taken: equal"| N
  D -->|"fall through"| E["E 97f-990<br/>puts Incorrect!, exit(1)"]
  N["N 995-99d<br/>i = i + 1"] --> L
```

Read it like a map. The two failure blocks are **B** and **E**, and the success block is **S**. Block **D** ends with the compare that guards **E**, and block **A** ends with the compare that guards **B**. The loop **L → D → N → L** is what makes S reachable: you only get to S by passing D's compare once for every input position.

The `fs:0x28` lines at the very start (`8b9`) and end (`9c2`) of `main` are bookkeeping that never touches the verdict. They are not on any slice, so skip them.

#### Step 3: slice back from block E (the content check)

Now we walk **backwards** from the instruction that decides E. Each line gives the instruction, then why we care.

```
 976: cmp  QWORD PTR [rbp-0x98], rax
 97d: je   995          ; the DECIDING BRANCH for E
```

- `je` jumps when the zero flag (ZF) is set, i.e. when the compare found the two values **equal**. Equal → go to `995`, continue the loop. Not equal → fall through into block E and print `Incorrect!`.
- So to survive, the two compare operands must be equal at **every** position. That gives us two things to trace: operand A = `[rbp-0x98]` and operand B = `rax`.

**Operand B: where did `rax` come from?** Walk upward from the compare:

```
 95c: mov  rax, QWORD PTR [rbp-0xa8]            ; rax = i  (the loop counter)
 963: lea  rdx, [rax*8+0x0]                     ; rdx = i * 8
 96b: lea  rax, [rip+0x200b6e]                  ; rax = 0x2014e0 (a fixed address)
 972: mov  rax, QWORD PTR [rdx+rax*1]           ; rax = the 8-byte slot number i at 0x2014e0
```

`lea` only computes an address, so line `96b` just loads the constant `0x2014e0`. The `mov` on `972` is the real **load** (the mov-vs-lea distinction from ch03). That address is inside `.data` (`readelf -S -W beleaf` lists `.data` as `0x201000` to `0x2015e8`). **Operand B is one entry, chosen by `i`, from a table of 8-byte values stored in the file.** Dumping and decoding that table is a later job; for this unit, "the program's built-in answer for position `i`" is all we need to name.

**Operand A: where did `[rbp-0x98]` come from?**

```
 937: lea  rdx, [rbp-0x90]        ; rdx = start of the buffer
 93e: mov  rax, [rbp-0xa8]        ; rax = i
 945: add  rax, rdx               ; rax = buffer + i   (address arithmetic)
 948: movzx eax, BYTE PTR [rax]   ; eax = input[i]  (one byte)
 94b: movsx eax, al               ; widen that byte (sign-extend)
 94e: mov  edi, eax               ; first argument  <- input[i]
 950: call 7fa                    ; some function f(input[i])
 955: mov  [rbp-0x98], rax        ; operand A = f(input[i])   (return value is rax)
```

Operand A is **the return value of calling a function `7fa` on the i-th input byte.** We record *what goes in* (`edi` = one input byte) and *what comes out* (`rax`) and **do not read inside `7fa`**. It is a direct call to a fixed address, so the slice does not hit an indirect call and we are not forced to stop. What `7fa` does with the byte is its own investigation.

**Where does the buffer come from?** Go further up, past the loop, into block A:

```
 8d9: lea  rax, [rbp-0x90]
 8e0: mov  rsi, rax               ; second argument of scanf = buffer address
 8e3: lea  rdi, [rip+0x18e]       ; first argument = a7 8 (format string)
 8ef: call scanf
```

`scanf` writes the typed text into the buffer at `[rbp-0x90]`. The slice has reached the **input**.

#### Step 4: slice back from block B (the length check)

```
 8fb: mov  rdi, rax               ; rdi = buffer
 8fe: call strlen
 903: mov  [rbp-0xa0], rax        ; len = strlen(buffer)
 90a: cmp  QWORD PTR [rbp-0xa0], 0x20
 912: ja   92a                    ; jump if len is ABOVE 0x20 (unsigned)
 914: lea  rdi, ... a7b  (block B: Incorrect!)
```

`ja` is the *unsigned* "above" jump, so it is taken when `len > 0x20`, which means 33 or more characters. Anything of 32 characters or fewer falls into block B. **Block B is a length check; block E is a content check.** Same message, two different reasons.

#### The four-line summary (the slice's product)

```
1. Read one string with scanf into a buffer on the stack ([rbp-0x90]).
2. If strlen(buffer) <= 0x20 (32), print Incorrect! and exit(1).
3. For each position i below strlen: compute f(input[i]) with the call at 0x7fa, and compare it to the
   8-byte table entry i at 0x2014e0; if they differ, print Incorrect! and exit(1).
4. If every position matched, print Correct! and return 0.
```

Nothing in these four lines required reading anywhere except the slice.

#### Confirm with one breakpoint

Statics can lie, so we check the summary at the deciding branch. In gdb, `break *ADDR` on a PIE needs the **runtime** address, so first read the base with `info proc mappings` (the PIE/ASLR idea from ch03). I typed these lines at the `(gdb)` prompt with the input redirected from a file; I removed the `(gdb)` prompts and banner lines from the transcript.

```bash
# base image: Debian 12 (observed on Ubuntu 24.04), package: gdb 15.1 observed
python3 -c "print('a'*33)" > in.txt
gdb -q -nx ./beleaf
```

```
starti < in.txt
info proc mappings
```

```
      0x555555400000     0x555555401000     0x1000        0x0  r-xp   /tmp/w/beleaf
```

(This is the first line of my mappings table; the file path differs on your machine.) Now set the base and break at the deciding `je`:

```
set $b = 0x555555400000
break *($b+0x97d)
continue
info registers rip
x/s $rbp-0x90
x/gx $rbp-0xa0
x/gx $rbp-0xa8
x/gx $rbp-0x98
p/x $rax
info registers eflags
```

Observed:

```
Breakpoint 1, 0x000055555540097d in ?? ()
rip            0x55555540097d      0x55555540097d
0x7fffffffe7d0:	'a' <repeats 33 times>
0x7fffffffe7c0:	0x0000000000000021
0x7fffffffe7b8:	0x0000000000000000
0x7fffffffe7c8:	0x0000000000000011
$1 = 0x1
eflags         0x202               [ IF ]
```

Line-by-line:

- `x/s $rbp-0x90` shows our 33 `a` characters: the buffer is where the summary said.
- `[rbp-0xa0]` = `0x21` = 33: that is `strlen`.
- `[rbp-0xa8]` = `0`: the loop counter `i` is 0, the first position.
- `[rbp-0x98]` = `0x11`: operand A, the result of `f('a')`.
- `rax` = `0x1`: operand B, table entry 0.
- `eflags` shows `[ IF ]` and **no `ZF`**, so the compare found the values unequal and `je` will **not** be taken.

Now `stepi` once, then `continue`:

```
0x000055555540097f in ?? ()
Enter the flag
>>> Incorrect!
[Inferior 1 (process 511) exited with code 01]
```

Execution fell through to `0x97f`, which is the first instruction of block E, and the program printed `Incorrect!` and exited with status 1. **All four lines of the summary were confirmed**, and note that the breakpoint address came from the slice, not from reading the program in order.

---

### Faded Example

Here is the slice from **block B** (the length check), with the middle steps removed. Fill them in, using the observed gdb output above and the Step 4 disassembly as your evidence.

I ran `echo "abcdefghijklmnopqrstuvwxyz012345" | ./beleaf` (a 32-character input) with a breakpoint at `*($b+0x914)` and then ran `x/gx $rbp-0xa0`. Observed: `0x7fffffffe7c0: 0x0000000000000020`.

> [!question] Fill in the three blanks
>
> 1. At `0x912` the branch `ja 92a` was **(taken / not taken)** for this input.
> 2. The value stored in `[rbp-0xa0]` is the return value of which call, and why does that mean `0x20` is a **length**, not a character?
> 3. What is the smallest length that avoids block B?

> [!check]- Answer & Why
>
> 1. **Not taken.** `ja` is "jump if above (unsigned)". `0x20` is not above `0x20`, so execution falls through into block B and prints `Incorrect!`. I confirmed the program does print it for this 32-character input.
> 2. It is the return value (`rax`) of the `strlen` call at `0x8fe`, saved by `mov [rbp-0xa0], rax` at `0x903`. Because a `strlen` result is a count of bytes before the terminating NUL (the char-array-with-NUL idea from ch01), `0x20` here means "32 bytes long".
> 3. **33 (`0x21`).** The test is "above 0x20", so 0x21 is the first value that gets through. This is exactly why the first run, with 33 characters, reached block D.
>
> *Why this matters:* you just proved block B is a **length gate**, different from block E. This is the evidence that kills the "all `Incorrect!` messages mean the same check" hypothesis in the next section.

---

### Boundary Conditions & Failure Modes

**The wrong hypothesis, and the evidence that kills it.**

- *Hypothesis:* "The first `Incorrect!` I find (at `0x914`) is the flag check, so slicing from it is enough."
- *Evidence against:* the xref list has **two** entries. Slicing from `0x914` yields only "length must be above 32" and says nothing about content. Setting a breakpoint at `0x97d` instead showed the compare of `f('a')` (`0x11`) against a table value (`0x1`). A correct summary needs both.
- *Misconception this corrects:* "reading the whole program top to bottom is the efficient way". The slice read about 20 of roughly 90 lines of `main`, ignored everything else, and was enough to name the check.

**Stop and re-triage if:**

| Symptom | What it means | What to do |
| --- | --- | --- |
| Xref list for the string is empty | The string is assembled at runtime, or loaded some other way | Leave this procedure; go to ch08.it02 |
| The slice reaches `call rax` / `call [reg]` | The data flow goes through an indirect call; the target is unknown statically | Stop slicing; ch08 material |
| One message, many xrefs, and you cannot tell which matters | Several failure paths share a string | Slice *each* xref; compare their deciding branches |
| The process crashes (exit 139) before the compare | Your test input hit a bad path in code you have not read | Try other input characters; do not blame the slice |
| You have used 45 minutes | The timebox | Write down what you have (operands found, buffer found) and move to the next challenge |

**Limits of this method.** The slice names *what is compared* but not *how `f` works* or *what is in the table*. Those are deliberately left for later units. A slice that reaches the input buffer and the compare operands is a **complete** answer to this unit's question.

---

### Exit Check (Unassisted Problem & Transfer)

**Artifact for the unassisted problem:** `rev` from the helithumper RE challenge (also archived in `guyinatuxedo/nightmare`, folder `modules/03-beginner_re/helithumper_re/`). It is a 64-bit PIE and is **not stripped**, SHA-256 `2b704c51b17fe6ed1461f4068eb7d8824a7a66d37eae56dc9adcf0d2cbd0cce2`.

```bash
# base image: Debian 12 (observed on Ubuntu 24.04), package: binutils
curl -sO https://raw.githubusercontent.com/guyinatuxedo/nightmare/master/modules/03-beginner_re/helithumper_re/rev
chmod +x rev
echo "x" | ./rev; echo "exit=$?"
```

Observed:

```
Welcome to the Salty Spitoon™, How tough are ya?
Yeah right. Back to Weenie Hut Jr™ with ya
exit=1
```

The failure string sits at file address `0x2050`. Here is its use in `main` (observed from `objdump -d -M intel --no-show-raw-insn rev`):

```
 118c: mov  [rbp-0x8], rax        ; rax came back from calloc(0x32, 1)
 119c: mov  rax, [rbp-0x8]
 11a0: mov  rsi, rax              ; scanf's second argument
 11af: call scanf
 11b4: mov  rax, [rbp-0x8]
 11b8: mov  rdi, rax              ; first argument: the same pointer
 11bb: call 11ea <validate>
 11c0: test eax, eax
 11c2: je   11d7                  ; target block begins at 11d7
 11d7: lea  rdi, [rip+0xe72]      ; # 2050   <- the failure string
```

> [!question] Unassisted problem  
> Using only the listing above, answer:
>
> 1. Which instruction is the deciding branch, and does the failure block run when it is taken or not taken?
> 2. What are the compare operands of the deciding `test`, and which of them is "input"?
> 3. Write the slice as three lines: where the input lands, what function it goes to, and what the verdict depends on.
> 4. (Distinguish) `strings -n 4 rev | grep -i weenie` prints `Yeah right. Back to Weenie Hut Jr`, cutting off the `™`. Why does a string search lose the end of the message, and does it change your slice?

> [!check]- Answer & Why
>
> 1. **`je 11d7` at `0x11c2`.** The failure block starts at `0x11d7`, and `je` jumps when ZF is set. `test eax, eax` sets ZF when `eax` is **zero**, so a zero return from `validate` jumps to the failure block (taken = failure).
> 2. `test eax, eax` has only **one** value, `eax`, tested against itself. It is the return value of the call `validate` at `0x11bb`. It is *not* the input directly; it is a verdict computed from the input.
> 3. (a) `scanf` stores the typed text at the pointer `calloc` returned, held in `[rbp-0x8]` (on the heap, not the stack). (b) That same pointer goes in `rdi` to `validate` at `0x11ea`. (c) `validate` returns nonzero for success and zero for failure; zero leads to `Yeah right...`, and `main` returns 1 on that path (`mov eax, 0x1` at `0x11e3`).
> 4. `™` is stored as three bytes (`e2 84 a2`; look at `objdump -s -j .rodata rev` around `0x2070`), and those bytes are outside the printable-ASCII range. `strings -n 4` only reports runs of printable ASCII, so it stops at the first non-ASCII byte. The slice is unaffected: the xref uses the string's **address**, and the address of its first byte is unchanged. (Searching for the string by its visible prefix works; copying the whole printed message does not.)
>
> *Transfer point:* here the deciding value is a **function result**, so slicing continues *into* `validate`. That means the slice can cross a call, but only because the call is **direct** (`call 11ea`). An indirect call there would be your stop condition.

> [!question] Transfer problem (novel case)  
> You open a new stripped binary. Its failure message `Nope` shows no xrefs in Ghidra. You search for the string in `.rodata` and it is there, but nothing references its address. You *did* notice earlier that a run of `.data` bytes looks scrambled and a loop appears to rewrite them before a `puts`. What does the procedure tell you to do, and why is slicing from `Nope` the wrong tool right now?

> [!check]- Answer & Why  
> **Re-triage; go to ch08.it02.** A slice starts from a *reference to an address*. If no instruction refers to the string, the program is not using it the usual way, and the likely cause is a string assembled at runtime from scrambled bytes. The text at that address in the file is not what gets printed. The timebox rule exists for this: stop, write down the evidence (empty xref list, a rewriting loop before a `puts`), and change method instead of spending your 45 minutes searching for a reference that is not there.

---

### Retention Anchors

**Decision triggers**

- Failure message visible, no function names → **xref from the string**, then one block back to the branch.
- More than one xref → **slice every one**; ask of each, "what condition reaches this block?"
- Reached a `cmp` or `test` → **name both operands**, then walk each one backwards until it is a load from the input buffer, a constant, a table entry, or a call result.
- Operand is a `call` result → record **what went in** (`rdi`, `rsi`, ...) and **what came out** (`rax`); only enter the callee if the call is direct and you need to.
- Slice done → write **four lines**, then **one breakpoint at the deciding branch** and read `eflags` plus the two operands.

**Invariants**

- The deciding branch sits at the **end of a basic block**; its target and fall-through are the two successors in the CFG.
- `je` taken means "equal"; whether that is success or failure depends on **which side the failure block is on**, so always check the arrow.
- `lea` computes an address, `mov` from `[...]` loads a value.
- In a PIE, the file address in `objdump` plus the runtime base (from `info proc mappings`) is the breakpoint address.

**Common error traps**

- Slicing from the first xref and stopping (the second one was the real content check).
- Forgetting that `ja`/`jb` are **unsigned** jumps and getting the length boundary off by one.
- Copying someone else's base address instead of reading your own mappings.
- Treating a crash (exit 139) as part of the check, when it is only a bad test input.
- Opening a callee "just to see" and burning the timebox before the slice is written down.

**Next:** ch05.it04, *Decompiler as Hypothesis Generator: Where It Lies*. You will see the decompiler's version of this same `main`, and you will be able to judge it against the trace you just built.
