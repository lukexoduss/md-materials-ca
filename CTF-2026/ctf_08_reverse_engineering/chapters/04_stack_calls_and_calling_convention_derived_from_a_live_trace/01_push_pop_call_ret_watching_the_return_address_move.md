## push, pop, call, ret: Watching the Return Address Move

### Advance Organizer

In ch03 you learned that `rip` holds the address of the next instruction, and that a branch changes `rip`. A `jnz` carries its destination inside its own bytes. This unit covers the other kind of control transfer: `call` and `ret`. `ret` has no destination in its bytes at all. It finds out where to go by reading memory, at an address held in a register called `rsp`.

Every later unit in this chapter depends on this, so the goal is narrow: predict `rsp`, the top stack slot and `rip` across one call, then confirm in gdb.

**Artifact provenance (read this).** The worked artifact is `callret.s`, a 12-line fixture written for this unit. It is not a retired challenge, because no archived challenge isolates a three-instruction function cleanly. Everything below is real observed output from that fixture. Part of it is also a real artifact: the first stack slot holds the return address of `main` itself, inside the system's C library.

**Environment and honesty.**

- Target environment: `debian:12`, with `apt-get install -y gdb gcc binutils` (expected gdb 13.1).
- I could not run Debian 12 here, so the output below was captured on **Ubuntu 24.04.5, gdb 15.1, gcc 13.3.0, GNU ld 2.42**.
- [Unverified] gdb 13.1 prints these lines identically. The `rsp` deltas and the `call`/`ret` behaviour belong to the CPU, not to gdb, so they do not change.
- Your absolute stack addresses will differ. Compare differences, not absolute values.
- [Inference] If gdb in a container warns that it cannot disable address randomization, rerun with `--security-opt seccomp=unconfined` on `docker run`.

**Timebox: 60 minutes for a novice.**

- 10 minutes setup.
- 20 minutes writing the prediction table.
- 20 minutes tracing.
- 10 minutes for the exit check.

**Stop and re-triage if** you mispredict an `rsp` change twice. Go back and trace `push rax` alone first, then return here.

> [!question] Entry Prediction  
> `main` starts with `rsp` = some number $S$. Then it runs `push rax`. Will `rsp` become $S+8$, $S-8$, or stay $S$? And what 8 bytes will be at the address `rsp` now holds? Commit to an answer before reading on.
>
> Then predict `call f`. Before it, `rip` is at the `call` instruction. After it, what is `rip`? What new value appears at the top of the stack?

> [!check]- Answer & Why  
> The trace below shows `rsp` becoming $S-8$ after a push, and the top slot holding the pushed register's value. If you guessed $S+8$, you applied a natural but wrong picture, and the trace kills it in step 2. For `call f`: `rip` becomes the address of `f`, and the top slot becomes the address of the instruction right after the `call`.

### Intuition to Formalism (Concreteness Fading)

**Concrete.** Picture a desk with a pile of index cards. You may only add a card on top or remove the top card. You are working on task A and need to do sub-task B. Before leaving, you write "resume A at step 17" on a card and put it on top. When B ends, you read the top card and go back to step 17. `rsp` is your finger on the top card. `call` writes the card and jumps. `ret` reads the card and jumps back.

**Representational.** Here is the fixture. One stack slot is 8 bytes.

```
# callret.s — teaching fixture (authored for this unit, not a retired challenge)
    .intel_syntax noprefix
    .text
    .globl main
main:
    mov rax, 0x1122334455667788
    push rax
    pop rbx
    call f
    xor eax, eax
    ret
f:
    mov eax, 7
    add eax, 1
    ret
```

```
# base image: Debian 12 (target) | observed on Ubuntu 24.04.5, gcc 13.3.0, ld 2.42
$ gcc -no-pie -o callret callret.s && ./callret; echo ''exit=$?"
exit=0
```

The linker also prints a warning about a missing `.note.GNU-stack` section. It is irrelevant here, so ignore it.

`main` is written by hand with no setup code, so `break main` lands on its first instruction.

Fill in the blank cells in this table **before** running gdb. The answers are in the check below.

| After executing | `rip` | `rsp` vs. start | top slot `[rsp]` |
| --- | --- | --- | --- |
| (at `main` entry) | `main` | $S$ | (observe it) |
| `push rax` | ? | ? | ? |
| `pop rbx` | ? | ? | ? |
| `call f` | ? | ? | ? |
| `ret` (at end of `f`) | ? | ? | ? |

> [!question] Faded Step 1 of 2: first two rows  
> Using the cards analogy and the definitions of `push`/`pop`, fill the `push rax` and `pop rbx` rows. Give `rsp` as $S\pm$ something.

> [!check]- Answer & Why  
> `push rax`: `rsp` = $S-8$, top slot = the value of `rax`. `pop rbx`: `rsp` back to $S$, and `rbx` receives the 8 bytes from the top slot. `rip` moves to the next instruction each time. The causal rule is that `push` makes room and then writes. `pop` reads and then gives the room back.

> [!question] Faded Step 2 of 2: call and ret rows  
> A `call` at address `0x401112` is 5 bytes long. Predict the `rsp` change after `call f`. Also predict the top slot's value and whether `ret` restores `rsp`.

> [!check]- Answer & Why  
> After `call f`, `rsp` is $S-8$. The top slot holds `0x401112 + 5 = 0x401117`, which is the next instruction's address. After `ret`, `rsp` is $S$ again and `rip` = `0x401117`. A `call` is "push the address of the next instruction, then set `rip` to the target." A `ret` is "pop the top slot into `rip`."

### First-Principles Mechanism & Misconceptions

Now confirm in gdb. Every step below is annotated line by line. No decompiler is used in this unit.

```
# base image: Debian 12 (target) | observed on Ubuntu 24.04.5, gdb 15.1
$ gdb -q ./callret
(gdb) set disassembly-flavor intel
(gdb) break main
Breakpoint 1 at 0x401106
(gdb) run
Breakpoint 1, 0x0000000000401106 in main ()
(gdb) info registers rip rsp
rip            0x401106            0x401106 <main>
rsp            0x7fffffffe868      0x7fffffffe868
(gdb) x/4gx $rsp
0x7fffffffe868:	0x00007ffff7c2a1ca	0x00007fffffffe8b0
0x7fffffffe878:	0x00007fffffffe988	0x0000000100400040
```

**Annotation.**

- `x/4gx $rsp` means "show 4 giant (8-byte) words in hex, starting at the address in `rsp`." This is your stack view. Use it after every step.
- The first word is `0x00007ffff7c2a1ca`. That is not our code. In a separate run, `x/2i 0x7ffff7c2a1ca` showed `<__libc_start_call_main+122>: mov edi,eax`. So the top slot already holds the return address that `main` itself will use to go back to the C library. `main` was also called by something.

```
(gdb) stepi
(gdb) stepi
0x0000000000401111 in main ()
(gdb) info registers rax rip rsp
rax            0x1122334455667788  1234605616436508552
rip            0x401111            0x401111 <main+11>
rsp            0x7fffffffe860      0x7fffffffe860
(gdb) x/4gx $rsp
0x7fffffffe860:	0x1122334455667788	0x00007ffff7c2a1ca
0x7fffffffe870:	0x00007fffffffe8b0	0x00007fffffffe988
```

The first `stepi` ran the `movabs` and the second ran `push rax`. Two annotations:

- `rsp` went from `…e868` to `…e860`, so it **decreased by 8**.
- The new top slot is `0x1122334455667788`, and the old top is now one slot further along. New data landed at the *lower* address.

**Failed path.**

- *Wrong hypothesis:* "A stack grows toward higher addresses, so `push` should raise `rsp`."
- *Evidence that kills it:* `rsp` fell from `0x7fffffffe868` to `0x7fffffffe860`.
- *Repair:* On x86-64 the stack grows toward lower addresses. Pushed items sit at lower addresses than older ones.

> [!question] Predict -> Refute -> Repair  
> After `pop rbx`, what will `rsp` be? And will the memory at `0x7fffffffe860` still contain `0x1122334455667788`, or will `pop` have erased it?

> [!check]- Answer & Why  
> Observed after `pop rbx`: `rbx = 0x1122334455667788`, `rip = 0x401112`, `rsp = 0x7fffffffe868`. A separate dump at the `call` shows `x/gx 0x7fffffffe860` is still `0x1122334455667788`. `pop` only moves `rsp` back up. It does not erase memory. The slot is simply free space that a later push can overwrite, and the next step does exactly that.

Now the call:

```
(gdb) x/6xb $rip
0x401112 <main+12>:	0xe8	0x03	0x00	0x00	0x00	0x31
(gdb) stepi
0x000000000040111a in f ()
(gdb) info registers rip rsp
rip            0x40111a            0x40111a <f>
rsp            0x7fffffffe860      0x7fffffffe860
(gdb) x/4gx $rsp
0x7fffffffe860:	0x0000000000401117	0x00007ffff7c2a1ca
0x7fffffffe870:	0x00007fffffffe8b0	0x00007fffffffe988
(gdb) x/3i $rip
=> 0x40111a <f>:	mov    eax,0x7
   0x40111f <f+5>:	add    eax,0x1
   0x401122 <f+8>:	ret
```

**Annotation.**

- `e8 03 00 00 00` is a 5-byte `call`. The `0x31` is the first byte of the next instruction, `xor eax,eax`.
- After `stepi`, `rip` = `0x40111a`, the start of `f`.
- `rsp` fell by 8 again, and the new top slot is **`0x401117`**. That is `0x401112 + 5`, the address of `xor eax,eax` inside `main`. That value is the return address.
- The old `0x1122…` value was overwritten, which confirms it was only free space.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 210" role="img" aria-label="(svg_diagram) Stack slots right after call f">  
<title>(svg_diagram) Stack slots right after call f: rsp points at the pushed return address</title>  
<text x="10" y="18" font-size="13" font-family="monospace">higher addresses</text>  
<rect x="150" y="30" width="400" height="50" fill="none" stroke="currentColor" />  
<text x="160" y="52" font-size="12" font-family="monospace">0x7fffffffe868 0x00007ffff7c2a1ca</text>  
<text x="160" y="70" font-size="11" font-family="monospace">main's own return address (into libc)</text>  
<rect x="150" y="90" width="400" height="50" fill="none" stroke="currentColor" stroke-width="3" />  
<text x="160" y="112" font-size="12" font-family="monospace">0x7fffffffe860 0x0000000000401117</text>  
<text x="160" y="130" font-size="11" font-family="monospace">pushed by call: the instruction after the call</text>  
<text x="40" y="120" font-size="13" font-family="monospace">rsp →</text>  
<text x="10" y="165" font-size="13" font-family="monospace">lower addresses ↓ (new pushes land here)</text>  
<text x="10" y="190" font-size="12" font-family="monospace">ret: rip = [rsp]; rsp = rsp + 8</text>  
</svg>

```
(gdb) stepi      # mov eax,0x7
(gdb) stepi      # add eax,0x1
(gdb) stepi      # ret
0x0000000000401117 in main ()
(gdb) info registers rip rsp
rip            0x401117            0x401117 <main+17>
rsp            0x7fffffffe868      0x7fffffffe868
(gdb) x/i $rip
=> 0x401117 <main+17>:	xor    eax,eax
```

Before the `ret`, a separate run showed `rax = 0x8` and `rsp = 0x7fffffffe860`. After it, `rip = 0x401117` and `rsp` is back to `0x7fffffffe868`. The return address was found at the top of the stack, as the table predicted.

**Decision record.**

- *Trigger artifact:* a `call` in an `x/i` listing, plus the question "where does execution resume?"
- *Rejected: `nexti` over the call.* It steps across `f` and you never see the pushed slot.
- *Rejected: `info registers rsp` alone.* It gives an address, not the contents. You need `x/4gx $rsp`.
- *Chosen:* `stepi` into the call, then `x/4gx $rsp`.

> [!question] Misconception Check: "the CPU knows about stack frames"  
> A common belief is that the CPU tracks "this function's stuff" as a structure, so `ret` returns to the right place because it knows which function it is in. Predict what happens if we overwrite the top slot at the `ret` instruction with `0x401119`, the address of `main`'s final `ret`.

> [!check]- Answer & Why  
> Observed: at `ret` (`0x401122`), `x/gx $rsp` was `0x401117`. We ran `set {unsigned long}$rsp = 0x401119`, which writes 8 bytes at the address `rsp` holds. Then `stepi` gave `rip = 0x401119`, `rsp = 0x7fffffffe868`, and `=> 0x401119 <main+19>: ret`. The `xor eax,eax` was skipped. `ret` did not check anything. It popped 8 bytes into `rip` and obeyed. The CPU tracks only `rsp` and `rip`. "Frame" is a human reading convention, and the next unit shows what compilers do with it.

### Contrasting Cases

| Case | `rip` after | `rsp` change | Where the destination comes from |
| --- | --- | --- | --- |
| `push rax` | next instruction | $-8$ | no jump; value is `rax` |
| `pop rbx` | next instruction | $+8$ | no jump; `rbx` receives `[rsp]` |
| `call f` (`e8 03 00 00 00`) | `f` | $-8$ | displacement inside the instruction bytes |
| `ret` (`c3`) | old top slot | $+8$ | memory at `rsp` |
| **Non-example:** `jnz` (ch03) | target or next | $0$ | displacement inside the bytes |

The non-example matters. A `jnz` also changes `rip` and never touches `rsp`, so it cannot return anywhere. Only `call` writes a way back.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Without looking, write the net effect of `call` and of `ret` in terms of `rsp`, the top slot and `rip`.

> [!check]- Answer & Why  
> `call T`: `rsp` decreases by 8, the new top slot holds the address of the instruction after the `call`, and `rip` = `T`. `ret`: `rip` = the top slot, and `rsp` increases by 8. The return address is data in memory that the `ret` reads. That is why it can differ from what you expect.

> [!question] 2. Discrimination  
> Three single-`stepi` observations: (a) `rsp` $-8$, top slot equals a register's value, `rip` moved to the next instruction. (b) `rsp` $-8$, top slot equals the address right after this instruction, `rip` is somewhere else. (c) `rsp` $+8$, `rip` now equals the old top slot. Name the instruction for each.

> [!check]- Answer & Why  
> (a) `push`. (b) `call`. (c) `ret`. A `pop` would also give $+8$, but its `rip` just moves to the next instruction. A `ret` sets `rip` from memory, which separates the two.

> [!question] 3. Novel transfer  
> Suppose `f` were `call g` followed by `ret`, and `g` were just `ret`. Starting from `rsp` = $S$ at `main`'s `call f`, give `rsp` and the top two slots (as "return address into ___") at each of: inside `f` at entry, inside `g` at entry, back in `f`, back in `main`. Then verify it in gdb.

> [!check]- Answer & Why  
> Inside `f` at entry: $S-8$, top = return into `main`. Inside `g` at entry: $S-16$, top = return into `f`, next slot = return into `main`. Back in `f`: $S-8$, top = return into `main`. Back in `main`: $S$. Two nested calls leave two return addresses on the stack at once, because each `call` pushes one more. Predicting this needs only the invariants, with no frame knowledge.

> [!question] 4. Spiral link (ch03.it03 and ch02.it02)  
> (a) The call's bytes at `0x401112` are `e8 03 00 00 00`. Using its length, show how the target `0x40111a` follows. (b) The binary is `-no-pie`, so `main` is at `0x401106` every run. What would you expect for a PIE binary's return addresses, and what command from ch02 would show the load base?

> [!check]- Answer & Why  
> (a) The call is 5 bytes, so the next instruction is `0x401117`. Adding the displacement `0x03` gives `0x40111a`. This is the same displacement idea as `jnz`, so the destination is in the bytes. (b) In a PIE binary, code addresses, and therefore return addresses, shift with the load base each run. `info proc mappings` shows the base. Stack addresses are in a different region, so compare differences, not absolute values.

### Retention Anchors

- **Primitives.** `rsp` is the address of the top stack slot. The stack grows toward lower addresses. `x/4gx $rsp` is the stack view.
- **Causal edges.**
  - `push`: $rsp \leftarrow rsp-8$, then store.
  - `pop`: load, then $rsp \leftarrow rsp+8$.
  - `call`: push the next instruction's address, then set `rip` = target.
  - `ret`: `rip` = top slot, then $rsp \leftarrow rsp+8$.
- **Refuted.**
  - "The stack grows toward higher addresses": `rsp` fell from `…e868` to `…e860` after a push.
  - "The CPU knows about stack frames": `ret` obeyed an overwritten slot.
  - "`pop` erases the slot": the old value was still in memory.
- **Next:** ch04.it02, how compilers organise the area just below the return address.
