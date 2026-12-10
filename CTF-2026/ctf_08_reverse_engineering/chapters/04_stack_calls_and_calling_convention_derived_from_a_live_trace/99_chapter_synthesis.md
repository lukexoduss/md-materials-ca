## Chapter 4 Synthesis: Stack, Calls and Calling Convention — Derived from a Live Trace

### Cross-Unit Mental Model Map

```mermaid
graph TD
    ARGS["Caller loads arguments: rdi, rsi, rdx, rcx, r8, r9"] --> CALL["call target"]
    CALL --> PUSHRET["Pushes next-instruction address: rsp falls by 8"]
    PUSHRET --> RIP["rip = target"]
    RIP --> PRO["Prologue: push rbp, mov rbp rsp, sub rsp N"]
    PRO --> LOC["Locals = offset plus size: negative from rbp at -O0, positive from rsp at -O2"]
    PUSHRET -->|"the slot is plain data, the CPU has no frame concept"| OVER["Overwritten slot means ret jumps elsewhere"]
    LOC --> LEAVE["leave: restore caller rbp, then ret"]
    LEAVE --> RET["ret: rip = top slot, rsp rises by 8"]
    RIP --> RAX["Callee returns its result in rax"]
    RAX --> CMP["cmp or test sets ZF"]
    LOC --> BUF["Input buffer is a slot: rsi = its address"]
    BUF --> FIRST["First read of the buffer finds the compare"]
    FIRST --> CMP
    CMP --> JNE{"jne taken?"}
    JNE -->|"ZF = 0, taken"| FAIL["Failure path and message"]
    JNE -->|"ZF = 1, not taken"| OK["Success path and message"]
```

### Side-by-Side Discrimination Table

| Confusable pair | Option A | Option B | How to tell them apart / failure mode |
| --- | --- | --- | --- |
| `push` vs `pop` | `rsp ← rsp−8`, then store | load, then `rsp ← rsp+8` | The order of move and memory access flips. After `pop`, the old value is still in memory, so it is not erased. |
| `call` vs `ret` | Pushes the next instruction's address, then `rip = target` | `rip` = top slot, then `rsp ← rsp+8` | They are mirror images. `ret` trusts whatever sits in the top slot, so an overwritten slot redirects it. |
| rbp-anchored vs rsp-anchored frame | Starts `push rbp; mov rbp, rsp; sub rsp, N`. Locals are at negative offsets from `rbp`. | Starts with `sub rsp, N` and never mentions `rbp`. Locals are at positive offsets from `rsp`. | Check the first instructions before reading any `[rbp-…]`. Wrong anchor means wrong slot. |
| `break frame` vs `break *frame` | Skips the prologue | Stops on the first instruction | Use `break *frame` when you want to read the prologue itself. |
| Argument registers vs 32-bit stack arguments | `rdi, rsi, rdx, rcx, r8, r9`, with the result in `rax` | Pushed on the stack, with the caller cleaning up using `add esp, N` | Know the architecture before you look for arguments. In 64-bit, break on the `call` and run `x/s $rdi`, `x/s $rsi`. |
| Caller-saved vs callee-saved | `rax, rcx, rdx, rsi, rdi, r8–r11` can be clobbered by the callee | `rbx, rbp, r12–r15, rsp` must be preserved | If the caller needs a value after a call, it spills it to its frame and reloads it. Do not assume a caller-saved register survived. |
| `strcmp` sign vs magnitude | Sign is guaranteed: first minus second at the first difference | Magnitude depends on libc | Predict the sign, not the number. Swapping arguments flips the sign. |
| `jne` taken vs not taken | `ZF = 0` (unequal), so the jump is taken: failure path | `ZF = 1` (equal), so it falls through: success path | Both paths exit with status 0, so the verdict is in the output, not the exit code. |
| Necessary vs sufficient compare | A test with a huge pass-set, such as `>= 0` | A test with a tiny pass-set, such as `== 0x539` | Rank compares by pass-set size. The smallest one usually pins down the input. |
| Names vs offsets | `-g` debug sections hold variable names | Code holds only offset plus size | Never trust a name. Identify a slot by its first store and confirm it with `x/6gx $rsp`. |

### Interleaved Practice Set

> [!question]  
> **Problem 1: One call, one frame.** Just before a `call`, `rsp = 0x7fffffffe870`. The callee begins `push rbp; mov rbp, rsp; sub rsp, 0x20`, then runs `mov DWORD PTR [rbp-0x4], 0x539`.  
> (a) At the end of those four instructions, what are `rsp` and `rbp`?  
> (b) At what address is the return address?  
> (c) At what address does the 4-byte local sit?  
> (d) You run `x/6gx $rsp`. Which quad holds the local, and is `0x539` in its low half or its high half?

> [!check]- Answer & Why  
> (a) `call` pushes the return address, so `rsp = …e868`. `push rbp` makes it `…e860`, and `mov rbp, rsp` gives `rbp = …e860`. `sub rsp, 0x20` makes `rsp = …e840`.
>
> (b) The return address is at `…e868`, which is `rbp+8`, just above the saved `rbp`. The frame below it is 8 + 0x20 = 0x28 bytes, and `e868 − 0x28 = e840` matches `rsp`.
>
> (c) The local is at `rbp−4 = …e85c`, covering `e85c–e85f`.
>
> (d) `x/6gx $rsp` shows quads at `e840, e848, e850, e858, e860, e868`, which is the whole frame including the return address. The local is in the quad at `e858`. Little-endian puts the highest address in the top bytes, so `0x539` is in the **high** half, like `0x00000539????????`. The low half is whatever was there before.

> [!question]  
> **Problem 2: Reading a call site.** Source: `if (strcmp(buf, "letmein") == 0) puts("OK"); else puts("NO");`. You break on the `call strcmp` instruction and the user typed `abc`.  
> (a) Which register holds `buf` and which holds `"letmein"`? What do `x/s $rdi` and `x/s $rsi` show?  
> (b) After the call, is `rax` positive, zero or negative? Can you predict the exact number?  
> (c) The next instructions are `test eax, eax; jne L_fail`. Is the jump taken, and what does the user see?  
> (d) The caller needs its loop counter after this call. Why shouldn't it keep it in `rcx`?

> [!check]- Answer & Why  
> (a) Source order becomes register order, so `rdi = buf` (shows `abc`) and `rsi = "letmein"`.
>
> (b) The first difference is `'a'` (0x61) against `'l'` (0x6c), so first minus second is **negative**. Only the sign is guaranteed. The exact magnitude depends on libc, so don't predict it.
>
> (c) `eax ≠ 0` means `ZF = 0`, so `jne` is **taken** and the program prints `NO`. The exit status is 0 on both paths, so the output is the verdict.
>
> (d) `rcx` is caller-saved, so `strcmp` may clobber it. The caller spills the counter into its frame (a negative `rbp` offset at `-O0`) and reloads it after the call.

> [!question]  
> **Problem 3: A tampered return slot.** At a `leave` instruction, `rbp = 0x7fffffffe860`. Memory holds `[e860] = 0x7fffffffe880` (the saved rbp) and `[e868] = 0x4011a6`. The original return address was `0x401234`, but an earlier overflow overwrote it with `0x4011a6`. Execution runs `leave; ret`.  
> (a) After `leave`, what are `rsp` and `rbp`?  
> (b) After `ret`, what are `rip` and `rsp`?  
> (c) Did the CPU notice that something was wrong?

> [!check]- Answer & Why  
> (a) `leave` sets `rsp = rbp = …e860`, then pops the saved `rbp`. That loads `rbp = 0x7fffffffe880` and makes `rsp = …e868`.
>
> (b) `ret` sets `rip = 0x4011a6` (the overwritten value) and `rsp = …e870`.
>
> (c) No. The CPU has no idea what a stack frame is. `ret` pops whatever is in the top slot, and the stack holds plain data.

> [!question]  
> **Problem 4: A stripped binary at a different optimisation level.** A friend's notes say "the input buffer is at `[rbp-0x14]`," copied from a previous binary. In your new stripped binary the function starts with `sub rsp, 0x18` and never touches `rbp`. You see `lea rsi, [rsp+0xc]` before a `scanf("%d", …)` call. Later you find two compares on that slot:
>
> - `cmp DWORD PTR [rsp+0xc], 0x0; jl L_fail`
> - `cmp DWORD PTR [rsp+0xc], 0x539; jne L_fail`
>
> (a) What is wrong with the borrowed note?  
> (b) How far above the return address is the buffer?  
> (c) Which compare actually pins down the input? What number should you type, and which path does it take?

> [!check]- Answer & Why  
> (a) There is no `push rbp`, so this is an rsp-anchored frame with locals at **positive** offsets. Offsets and layout aren't portable between builds, and a `[rbp-…]` read would be meaningless.
>
> (b) After the `call`, `rsp` points at the return address. `sub rsp, 0x18` claims 0x18 bytes just below it, so the return address is at `rsp+0x18`. The buffer at `rsp+0xc` is 0xc bytes below it (`0x18 − 0xc`). Confirm with `x/6gx $rsp`.
>
> (c) The `== 0x539` compare has a pass-set of one value. The `>= 0` compare passes nearly everything and is necessary but not sufficient. Type `1337` (`0x539`). `cmp` equal gives `ZF = 1`, `jne` is not taken, and the program reaches the success path.

### Novel Transfer Challenge

> [!question]  
> You meet a **32-bit x86** binary you have never seen. All you know from this chapter is that 32-bit code pushes arguments and the caller cleans them up. Before the first instruction below, `esp = 0xffffd0a0`. Each `push` and `call` moves `esp` by 4, because slots are 4 bytes wide here.
>
> 
>
```
push 0x804a008
push eax
call strcmp
add  esp, 8
test eax, eax
jne  L_fail
```
>
> (a) What is `esp` after each of the two pushes, and just after the `call` (at the callee's first instruction)?  
> (b) Inside the callee, where are the return address and the two arguments relative to `esp`? Which argument is the **first** one, `0x804a008` or `eax`?  
> (c) You want to see both strings. Where do you break, and what do you run?  
> (d) What do `ret` and `add esp, 8` do to `esp`, and is the pushed data erased?  
> (e) Which parts of your 64-bit model carried over unchanged, and which parts had to change?

> [!check]- Answer & Why  
> This is derived from the rules above, not from a live gdb run. Check it in your own session.
>
> (a) After `push 0x804a008`, `esp = 0xffffd09c`. After `push eax`, `esp = 0xffffd098`. The `call` pushes the return address, so `esp = 0xffffd094`.
>
> (b) The return address is at `[esp]`. `[esp+4]` is the argument pushed last (`eax`), and `[esp+8]` is the argument pushed first (`0x804a008`). Pushes go right to left, so the last push is the **first** argument. That makes `eax` the first argument and `0x804a008` the second.
>
> (c) Break on the `call` instruction, not inside the callee. Run `x/2wx $esp` to see the two pointers, then `x/s` on each pointer value. This is the same "break on the call" habit as `x/s $rdi` and `x/s $rsi`, with the stack standing in for the registers.
>
> (d) `ret` pops the return address, so `esp = 0xffffd098`. `add esp, 8` then makes `esp = 0xffffd0a0`, back to where it started. Nothing is erased. The values stay in memory, and only `esp` moved, just like a `pop` leaving the old value behind.
>
> (e) **Carried over:** `call` pushes the next instruction's address and `ret` pops it, the stack grows toward lower addresses, and the prologue and epilogue idea still holds. `strcmp` still returns a sign, so `jne` is taken when `eax ≠ 0` (failure). **Changed:** arguments travel on the stack instead of in registers, the stack pointer is `esp` and moves by 4, and the caller cleans up with `add esp, N`.
