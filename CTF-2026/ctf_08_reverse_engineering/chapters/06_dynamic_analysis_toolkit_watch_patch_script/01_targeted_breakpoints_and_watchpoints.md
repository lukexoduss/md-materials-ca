## Targeted Breakpoints and Watchpoints

### Advance Organizer

**Goal.** Given a running binary and one test input, find the instruction that first reads each input byte, and the loop it belongs to, without reading the whole disassembly first.

**Two refreshers.**

- In ch04.it04 you walked a flag check forward, from input to verdict, and kept an annotated trace.
- In ch05.it03 you started at the failure string and sliced backward to the deciding branch.

Today you start from the data, the input bytes, and let the CPU tell you who touches them. The failure-string side of the slice reappears at the end, so the two ends meet.

**When this applies.** You can run the binary, the input arrives as a string, and the cheap oracles do not hand you the answer. `ltrace` shows no `strcmp` with the secret in the clear, and `strings` shows only messages.

**Timebox: 50 minutes for a novice.** Setup 10, worked example 25, faded example 5, exit check 10.

**Stop and re-triage if** no watchpoint fires within 15 minutes. Check these in order:

1. Is the buffer address from this run?
2. Is the address typed as a literal number and not a register?
3. Did you use `awatch`, not `watch`?
4. Did the run actually reach the check?

If all four hold, re-read where the input lands via ch02.it02.

**Artifact.** `crackme0x04` from the IOLI crackmes, using the x86-64 port in `BinaryResearch/IOLI64`. It is a long-published teaching crackme, so it is retired material. Per the repo's Makefile it is built with `-no-pie -z execstack -fno-stack-protector`, so code addresses are the same for everyone.

```bash
# Intended base image: debian:12 (gdb 13.1).
# OBSERVED ON: ubuntu:24.04 — gdb 15.1-1ubuntu1~24.04.1, ltrace 0.7.3-6.4ubuntu3, strace 6.8-0ubuntu2.
# Debian 12 was not re-run. Expect the same shape, but libc frame text will differ [Unverified].
apt-get update && apt-get install -y gdb ltrace strace curl unzip file binutils
curl -sL https://codeload.github.com/BinaryResearch/IOLI64/zip/refs/heads/main -o ioli64.zip
unzip -q ioli64.zip && cd IOLI64-main/binaries && chmod +x crackme0x04
sha256sum crackme0x04
echo 1234 > /tmp/in04.txt
```

Observed: `1eb6c77fc732510eeb27b04c5deff21354cd2c03ab67e6d04dd78178b12c3a8c crackme0x04`

If your hash differs, you have a different build. Stop and re-fetch.

> [!question] Entry Prediction  
> `ltrace ./crackme0x04 < /tmp/in04.txt` prints this (observed):
>
> 
>
```
__isoc99_scanf(0x40204b, 0x7ffecc5054f0, 0, 0)   = 1
strlen("1234")                                   = 4
__isoc99_sscanf(0x7ffecc5054cf, 0x402018, 0x7ffecc5054d0, 0) = 1
strlen("1234")                                   = 4
... (five strlen lines in total, then puts("Password Incorrect!"))
```
>
> You will plant a watchpoint on the **third** input byte (index 2, the character `3`) and let the program run. How many times will it fire before the instruction in the check function that reads that byte, and which code will be responsible for those firings?
>
> > [!check]- Answer & Why  
> > It fires **3 times, all inside `strlen`**. The ltrace output shows `strlen` called once before every `sscanf`, so the check calls `strlen` at the top of each pass. `strlen` reads the whole string every time, including byte 2. Passes 0, 1 and 2 each call it before pass 2 reads `input[2]` itself. The lesson is that a data watchpoint reports every toucher, library code included, so you must learn to sort hits by who caused them. The observed run below confirms this.

### Conceptual Why + Worked Example

A **breakpoint** asks "when does execution reach this address?". A **watchpoint** asks "when does anyone touch this data?". That is the right question when you do not yet know which code matters.

The CPU has a few special **debug registers** that hold addresses and compare them against every memory access. x86-64 has four, each covering up to 8 bytes, so you can have at most four watchpoints at once. The comparison happens in hardware at no slowdown. gdb labels such a watchpoint `Hardware watchpoint`. If gdb cannot use the registers, it falls back to a **software watchpoint**, single-stepping every instruction, which is very slow, and it prints only `Watchpoint`, with no `Hardware`.

| New tool | Question it answers | Form |
| --- | --- | --- |
| Conditional breakpoint | "Stop at this address, but only when the data looks like X" | `break *0x401229 if $al == 0x33` |
| Hardware watchpoint | "Who writes (`watch`) or touches (`awatch`: read or write) these bytes?" | `awatch *(char*)0x7fffffffe7b2` |
| Syscall catchpoint | "Stop when the process asks the kernel to read or write" | `catch syscall read` |

I use `awatch` throughout because reading is what we want to catch. gdb also has `rwatch` (reads only); I did not test it here.

One display helper appears below. `bt` prints the chain of saved return addresses, innermost first. It is not a new idea, just the "call pushes the return address" fact you already know, printed as a list.

```mermaid
flowchart TD
  A["catch syscall read, fd 0<br/>anchor: input enters the process"] --> B["Data lands in libc's own stdio buffer<br/>(heap, 0x4062b0) - NOT what check reads"]
  B --> C["break check, then x/s $rdi<br/>find the buffer the check actually receives"]
  C --> D["awatch *(char*)LITERAL_ADDR<br/>one input byte, typed as a number"]
  D --> E["each hit: rip = instruction AFTER the toucher<br/>bt tells you whose code it was"]
  E --> F{"Frame is libc<br/>(strlen, sscanf)?"}
  F -->|"yes"| G["noise for now - continue"]
  F -->|"no, binary's own code"| H["culprit = instruction just before rip<br/>read it in the function listing"]
  H --> I["break *ADDR if $al == VALUE<br/>jump to the interesting iteration"]
```

#### Step 1 — Anchor on input (decision: no symbol knowledge needed)

`ltrace` showed no comparison and `strings` showed only the messages (`Password Incorrect!`, `Password OK!`, `Password:` ), so nothing is exposed. We go dynamic. First we find where input enters. `catch syscall read` stops on every `read`. The loader also reads the libc file on fd 3, so we add a condition to keep only reads from fd 0.

```
(gdb) catch syscall read
Catchpoint 1 (syscall 'read' [0])
(gdb) condition 1 $rdi == 0
(gdb) run < /tmp/in04.txt
Catchpoint 1 (call to syscall read), 0x00007ffff7d1bcf1 in __GI___libc_read (fd=0, buf=0x4062b0, nbytes=4096) at ../sysdeps/unix/sysv/linux/read.c:26
(gdb) info registers rdi rsi rdx
rdi            0x0                 0
rsi            0x4062b0            4219568
rdx            0x1000              4096
```

*Trace rationale.* At a syscall, the argument registers hold the arguments: `rdi` is the fd (0 = stdin), `rsi` is the destination buffer, `rdx` is the size (4096). So the kernel will write `1234\n` to `0x4062b0`. That is a low, heap-looking address, owned by libc's input buffering. It is **not** where the check will look. Step 2 shows that.

#### Step 2 — Find the buffer the check receives

```
(gdb) break check
Breakpoint 1 at 0x4011de
(gdb) run < /tmp/in04.txt
Breakpoint 1, 0x00000000004011de in check ()
(gdb) info registers rip rdi
rip            0x4011de            0x4011de <check+8>
rdi            0x7fffffffe7b0      140737488349104
(gdb) x/s $rdi
0x7fffffffe7b0: "1234"
(gdb) x/8xb $rdi
0x7fffffffe7b0: 0x31    0x32    0x33    0x34    0x00    0x00    0x00    0x00
```

*Trace rationale.*

- The first integer argument is in `rdi`, so `rdi` is the pointer given to `check`. It holds `0x7fffffffe7b0`, a stack address, different from the `0x4062b0` libc buffer. `scanf` copied the bytes from one to the other.
- The breakpoint is on a function entry we have not read at all. Breakpoints need not sit on understood instructions; they only need to sit somewhere informative.
- **Your stack addresses will differ.** Stack placement depends on environment size. Always take the address from your own `info registers rdi`. The code addresses (`0x4011de` and the like) match everyone's.

#### Step 3 — The failed path: watching the pointer

*Wrong hypothesis:* "The function stores its argument in a variable, so I should watch that variable." A look at the first lines shows `mov QWORD PTR [rbp-0x28], rdi`, which stores the pointer in a slot. The learner takes this slot as "the input".

```
(gdb) print $rbp
$1 = (void *) 0x7fffffffe7a0
(gdb) print/x $rbp - 0x28
$2 = 0x7fffffffe778
(gdb) watch *(long*)($rbp - 0x28)
Watchpoint 2: *(long*)($rbp - 0x28)
```

Two warnings appear before it even runs. The expression contains `$rbp`, a register, so gdb cannot use the debug registers. The label is `Watchpoint`, not `Hardware watchpoint`. That is the slow software fallback.

Restart the session and use the literal number:

```
(gdb) watch *(long*)0x7fffffffe778
Hardware watchpoint 2: *(long*)0x7fffffffe778
(gdb) continue
Hardware watchpoint 2: *(long*)0x7fffffffe778
Old value = 0
New value = 140737488349104
0x00000000004011e6 in check ()
(gdb) continue
Hardware watchpoint 2: *(long*)0x7fffffffe778
Old value = 140737488349104
New value = 140737488349040
_dl_fini () at ./elf/dl-fini.c:63
```

*Evidence that kills the hypothesis.*

- The slot fired **once**, at `check+16`, and it stored `140737488349104`. That is `0x7fffffffe7b0`, the buffer's **address**, not its bytes.
- The next hit, `_dl_fini`, is process teardown reusing that stack memory, long after the check finished.
- Across the whole loop, the pointer slot was only read, never written, so a write-watch saw nothing. Even an access-watch on it would only show that the pointer is loaded each pass, not which bytes are consumed.

The pointer says where the buffer is. The buffer holds the bytes. Watch the bytes.

A second trap: `awatch *(char*)$rdi` is refused outright with `Expression cannot be implemented with read/access watchpoint.` The fix is the same: evaluate the register yourself and type the number.

#### Step 4 — Watch the byte

Index 2 is `0x7fffffffe7b0 + 2 = 0x7fffffffe7b2`.

```
(gdb) break check
(gdb) run < /tmp/in04.txt
(gdb) awatch *(char*)0x7fffffffe7b2
Hardware access (read/write) watchpoint 2: *(char*)0x7fffffffe7b2
(gdb) continue          # repeat, running bt 1 at each stop
```

Observed hit sequence (trimmed to the first line of `bt` per hit):

| # | Value seen | Stopped in | Caller | Meaning |
| --- | --- | --- | --- | --- |
| 1 | `51 '3'` | `__strlen_evex` | `check` | loop head, pass 0 |
| 2 | `51 '3'` | `__strlen_evex` | `check` | pass 1 |
| 3 | `51 '3'` | `__strlen_evex` | `check` | pass 2 |
| 4 | `51 '3'` | `0x0000000000401229 in check ()` | `main` | **the check reads the byte** |
| 5, 6 | `51 '3'` | `__strlen_evex` | `check` | passes 3 and 4 |
| 7 | `Old 51, New -1` | `__GI___call_tls_dtors` | exit code | stack reused at exit: ignore |

This matches the entry prediction exactly. The `strlen` name depends on your CPU's libc variant (`__strlen_evex` here, possibly `__strlen_avx2` elsewhere). Do not memorize it. The first hit lands on `kmovd` inside `strlen`, an instruction nobody asked you to understand. It still helped, because all we used was *whose code it is*, from `bt`.

#### Step 5 — From the hit to the culprit and the loop (annotated trace first)

**A watchpoint reports after the access finishes, so `rip` is the *next* instruction.** At hit 4, `rip = 0x401229`. Do not subtract bytes from `rip`, because x86 instructions vary in length and decoding at a wrong offset gives garbage. Instead, read the function listing from its start and take the line above `rip`.

```
(gdb) set disassembly-flavor intel
(gdb) x/3i 0x401226
   0x401226 <check+80>: movzx  eax,BYTE PTR [rax]
   0x401229 <check+83>: mov    BYTE PTR [rbp-0x11],al
   0x40122c <check+86>: lea    rdx,[rbp-0x10]
```

The block from `check+67` to `check+83`, annotated:

| Address | Instruction | What it does, and why it matters |
| --- | --- | --- |
| `0x401219` (+67) | `mov eax,[rbp-0x8]` | loads the loop counter `i` (this is the slot that `add [rbp-0x8],1` increments at +126) |
| `0x40121c` (+70) | `movsxd rdx,eax` | widens it to 64 bits (sign-extend) so it can join an address calculation |
| `0x40121f` (+73) | `mov rax,[rbp-0x28]` | loads the saved pointer: the slot we wrongly watched in step 3 |
| `0x401223` (+77) | `add rax,rdx` | pointer + index = the address of `input[i]` (for `i = 2` this is `0x7fffffffe7b0 + 2`, by arithmetic) |
| `0x401226` (+80) | `movzx eax,BYTE PTR [rax]` | **the read.** One byte loaded, zero-extended; the watchpoint culprit |
| `0x401229` (+83) | `mov [rbp-0x11],al` | stores that byte in a local char slot |

Loop shape, read from the same listing:

- **Head:** `check+30` (`0x4011f4`).
- **Counter:** slot `[rbp-0x8]`, incremented at `check+126`.
- **Backward jump:** `jmp 0x4011f4` at `check+130`.
- **Exit one:** the `cmp eax,[rbp-0x8]` / `jg` pair at +48 and +51. When the length is no longer greater than the counter, execution falls through to the `puts` at +60.
- **Exit two:** a second `cmp` / `je` pair at +120 and +124, comparing slot `[rbp-0x4]` with `0xf`.

Slot `[rbp-0x4]` is changed each pass using what `sscanf` produced, and what that means for valid inputs is **deliberately left unexplained here**. Mark it `?` on your trace. Locating the read and the loop was today's job; decoding the per-pass update is a later unit.

#### Step 6 — Conditional breakpoint: land on the iteration you care about

Instead of pressing `continue` through noise, stop only when the loop has just loaded `3` (`0x33`):

```
(gdb) break *0x401229 if $al == 0x33
Breakpoint 1 at 0x401229
(gdb) run < /tmp/in04.txt
Breakpoint 1, 0x0000000000401229 in check ()
(gdb) info registers rax rip
rax            0x33                51
rip            0x401229            0x401229 <check+83>
(gdb) x/dw $rbp-0x8
0x7fffffffe798: 2
(gdb) info breakpoints
Num     Type           Disp Enb Address            What
1       breakpoint     keep y   0x0000000000401229 <check+83>
	stop only if $al == 0x33
	breakpoint already hit 1 time
```

*Rationale.* `$al` is the low byte of `rax`. The loop counter reads 2, so we are on the third byte. This breakpoint sits on an address we learned **from the watchpoint**, not from understanding the code beforehand. Conditions let you skip past passes you do not care about.

#### Step 7 — The verdict side: `catch syscall write`

Output has to reach the kernel through `write`, so the failure message is a second anchor. Run this under a terminal, because stdout to a pipe or file is block-buffered. With stdout redirected, `strace` showed a single 54-byte `write` at the very end, which hides the call chain.

```
(gdb) catch syscall write
(gdb) run < /tmp/in04.txt        # first stop: fd=1, nbytes=24, the banner. continue twice to reach the next entry.
Catchpoint 1 (call to syscall write), ... (fd=1, buf=0x4052a0, nbytes=30)
(gdb) bt -frame-arguments none 12
#5  0x00007ffff7c87eba in __GI__IO_puts (str=...) at ./libio/ioputs.c:41
#6  0x0000000000401217 in check ()
#7  0x00000000004012c0 in main ()
(gdb) x/2i 0x401212
   0x401212 <check+60>: call   0x401090 <puts@plt>
   0x401217 <check+65>: jmp    0x401271 <check+155>
```

Return address `0x401217` sits right after `call puts` at `check+60`, and that is the failure message block you reach by falling through the `jg` at +51. The data end (`check+80`) and the verdict end (`check+60`) are now both pinned inside one function, so `check` is the whole check, found without reading `main`.

### Faded Example

Same binary, same input `1234`, same session. Fill in the blanks, then expand the answer.

> [!question]
>
> 1. Index 3 is the character `4`. What is its address, given the base `0x7fffffffe7b0`?
> 2. Predict the hit sequence for an `awatch` on that address: how many hits inside `strlen` come before the one from `check`, what `rip` value does the `check` hit show, and how many `strlen` hits come after?
> 3. Which observed fact tells you the `strlen` total?
>
> > [!check]- Answer & Why
> >
> > 1. `0x7fffffffe7b0 + 3 = 0x7fffffffe7b3`.
> > 2. Observed: **4** `__strlen_evex` hits, then one hit at `0x0000000000401229 in check ()`, then **1** more `strlen` hit, then stray stack-reuse hits in `__GI___call_tls_dtors` at exit (ignore them).
> > 3. The five `strlen("1234")` lines in the `ltrace` output. `strlen` runs at every loop head for passes 0 to 4. The first four precede `check` reading `input[3]` on pass 3. The fifth (pass 4) is the length test that ends the loop. The `check` hit has the **same `rip`** as for byte 2 because it is the same single read instruction. Only the iteration changes, which is exactly why one instruction address was enough to find the loop.

### Boundary Conditions & Failure Modes

| Failure | Evidence | What to do |
| --- | --- | --- |
| Watch expression contains a register | `Watchpoint N:` (no "Hardware"); or `awatch` says `Expression cannot be implemented with read/access watchpoint.` | Evaluate the register yourself, type the number. A software fallback is labelled and very slow. |
| Hardware watchpoints unavailable | gdb prints no "Hardware" even for a literal address | Some containers and VMs hide the debug registers. Retry in a privileged container; the software fallback works but is slow. [Unverified here: I did not reproduce this] |
| Stale address | Hits never come, or the wrong function | Stack addresses differ per machine and per environment. Re-read `rdi` in your own run. |
| Watching the pointer slot | One hit, then a hit at exit | Watch the bytes it points to (step 3). |
| Stray hits after the check ends | `__call_tls_dtors`, `_dl_fini` | The stack was reused. `delete` the watchpoint. |
| Hit shows the instruction after the toucher | `rip` is one past the read | Read the function listing from its start and take the line above `rip`. |
| Only four debug registers | Fifth watchpoint will not install | Watch one byte at a time. |
| Dynamic coverage | Code on paths your input never takes never fires | A silent watchpoint proves nothing about unexecuted code. See the transfer question below. |
| Pipe-buffered stdout | One late `write` at exit | Run under a terminal before using `catch syscall write`. |

If the symbol `check` does not exist (a stripped binary), step 2's `break check` is unavailable. The archive's `crackme0x07` is built with `-s` per its Makefile, so it is a stripped practice target, though it also reads an environment variable and will be noisier. The anchor `catch syscall read` still works there, but I did not run the stripped path in this unit [Unverified].

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Problem.** Use `crackme0x05` from the same archive (sha256 `df55c8977d665bb29d1504c10719348e11b5c0824f31c1866ad3e99e790f6f8e`) with input `88`, which passes (verify with `echo 88 | ./crackme0x05`). Break at `check`, take `rdi` from your own run, then `awatch` **byte index 1** (the second `8`) and `continue` repeatedly, running `bt` at each stop.  
> (a) Which instruction in `check` reads the byte?  
> (b) A new function name appears in later backtraces. Which one, and what return address does it show?  
> (c) What does that tell you that `strings` and `ltrace` alone would not?
>
> > [!check]- Answer & Why  
> > In my run `rdi` was `0x7fffffffe7b0`, so index 1 was `0x7fffffffe7b1` (yours may differ).  
> > (a) Observed hits, in order: two `__strlen_evex` hits from `check` (return address `0x40124f`); then one stop at `0x0000000000401278 in check ()`. The culprit is the line above, `0x401275 <check+80>: movzx eax,BYTE PTR [rax]`.  
> > (b) After that, two more hits in libc `sscanf` internals (`_IO_str_init_static_internal` calling `strlen`, then `__vfscanf_internal`), both under **`parell`**. Its frame shows return address `0x401202`, called from `check` at `0x4012af`, called from `main` at `0x401304`. The program then printed `Password OK!` and exited.  
> > (c) The same input buffer is consumed by a **second function**, a second stage of the check, found from dynamic evidence alone. A static listing shows `parell` exists, but only the run proves it received *your* bytes.

> [!question]  
> **Transfer.** Run the same `awatch` on byte 1 of `crackme0x05`, but with input `1234`, and you see no `parell` frame. Does that prove `parell` never touches the input?
>
> > [!check]- Answer & Why  
> > No. The disassembly of `check` shows the only `call parell` is at `0x4012aa`, behind the `cmp DWORD PTR [rbp-0x4],0x10` / `jne` pair at `0x40129d` to `0x4012a1`. If your input never satisfies that comparison, the call is never executed and the watchpoint has nothing to report. A watchpoint proves what ran, never what could run. This is also why `88` was needed: it is an input that takes the second path.

### Retention Anchors

**Decision triggers.**

- `ltrace` shows no compare and `strings` shows only messages → go to data-first dynamic analysis.
- You know where input lands but not who reads it → `awatch` one byte, with a literal address.
- A hit lands in libc → read the frame (`bt`), not the instruction. Continue past it.
- A hit lands in the binary's own code → the culprit is the instruction **before** `rip`.
- Many iterations and you want one → `break *ADDR if $al == VALUE`.
- You need the verdict end → `catch syscall write` under a terminal, then `bt` to the return address.

**Invariants.**

- A breakpoint does not need to be on code you understand; a watchpoint's value is *who*, not *what*.
- A pointer is an address; the bytes live elsewhere. Watch the bytes.
- The first reader of the libc-side buffer is libc.
- Silence from a watchpoint means "not on this path or not this address", never "not touched".

**Error traps.**

- Watching `$rdi` or `$rbp - 0x28` instead of a typed number.
- Subtracting bytes from `rip` to find the culprit.
- Reusing last session's stack address.
- Forgetting to `delete` a watchpoint after the function returns.
- Reading a missing `parell`-style hit as proof the code is absent.
