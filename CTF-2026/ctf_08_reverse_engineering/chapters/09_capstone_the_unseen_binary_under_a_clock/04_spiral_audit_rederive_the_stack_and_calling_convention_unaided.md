## Spiral Audit: Re-Derive the Stack and Calling Convention Unaided

**Evidence status.** The disassembly listings in this unit are observed output (Ubuntu 24.04, gcc 13.3.0, GNU objdump 2.42, x86-64). Every register and stack value is **[Inference]**: I derived it by hand from those listings and did not observe it in gdb. gdb was not installed in my environment and I had no network to install it. I cannot verify what gdb prints on your machine, so your session is what confirms or kills each prediction below.

### Advance Organizer

**Where you are.** This is the last audit before the capstone. The unseen binary under a clock will not give you time to look up how `call` or `ret` works. Everything you read in ch09.it03 (annotated traces, argument registers, frame offsets) has to be producible from memory.

**Prerequisites, one line each.**

- ch04.it01: `call` pushes a return address and `ret` pops it into `rip`.
- ch04.it02: a frame is `push rbp; mov rbp, rsp`, with locals at negative offsets from `rbp`.
- ch04.it03: the first integer arguments go in `rdi`, `rsi`, `rdx`, and the result comes back in `rax`.
- ch03.it01: `mov` loads and stores, and `[rbp-0x18]` is address arithmetic.
- ch09.it03: the cold-start workflow.

**Problem solved.** Old notes feel like knowledge because you can follow them. This unit tests production. You will build a stack-and-registers table for one call from your own gdb session, with your notes closed.

**Artifact note.** The artifact is a self-written 8-line drill, not a retired CTF challenge. An audit needs a binary you have not memorised, and I cannot verify output for a specific archived binary here. The method is the same on any retired challenge ELF.

> [!question] Entry Prediction  
> Close all notes. Before any listing, commit to answers for a function `f` called as `call f`, where `rsp` equals $P$ just before the call.
>
> 1. What is `rsp` after the `call` executes, and what is stored at `[rsp]`?
> 2. When `f` reaches its `ret` (frame already torn down), what are `rsp` and `[rsp]`?
> 3. After `ret` executes, what are `rip` and `rsp`?
> 4. Which register carries the result?
>
> > [!check]- Answer & Why
> >
> > 1. `rsp` is $P - 8$, and `[rsp]` is the address of the instruction right after the `call`. The stack grows downward and `call` is a push of the return address plus a jump.
> > 2. The same: `rsp` is $P - 8$ and `[rsp]` is that return address. A function that balances its own pushes and pops leaves `rsp` where `call` put it. That balance is why `ret` can find its way home.
> > 3. `rip` is the return address and `rsp` is $P$. `ret` is a pop into `rip`, so it undoes the push.
> > 4. `rax`, by the System V AMD64 convention.
> >
> > If you missed 1 to 3, the gap is ch04.it01. If you missed 4, the gap is ch04.it03.

### Concrete-to-Abstract Model

**Concrete case.** Build the drill binary.

```bash
# Base image (yours):   debian:12   (bookworm)
# Packages (yours):     gcc, gdb, binutils   -> record `gcc --version`, `gdb --version`, `objdump --version`
docker run --rm -it -v "$PWD":/w -w /w debian:12 bash
apt-get update && apt-get install -y gcc gdb binutils

cat > drill.c <<'EOF'
long mix(long a, long b) {
    long t = a * 3;
    return t + b;
}
int main(void) {
    long r = mix(7, 5);
    return (int)r;
}
EOF
gcc -O0 -g0 -no-pie -fno-stack-protector -fcf-protection=none -o drill drill.c
./drill; echo "exit=$?"
```

**Observed (Ubuntu 24.04, gcc 13.3.0-6ubuntu2~24.04.1; I did not test Debian 12):** `exit=26`.

Each flag removes one distraction you already know. `-no-pie` fixes addresses, `-fno-stack-protector` removes the canary, `-fcf-protection=none` removes `endbr64`, and `-O0` keeps the frame pointer. **[Unverified]** On Debian 12's gcc, instruction bytes or offsets may differ slightly. If your `objdump` differs from mine, use yours for every step. The method is the point.

```bash
objdump -d -M intel drill | sed -n '/<mix>:/,/ret/p;/<main>:/,/ret/p'
```

**Observed output:**

```
0000000000401106 <mix>:
  401106: 55                    push   rbp
  401107: 48 89 e5              mov    rbp,rsp
  40110a: 48 89 7d e8           mov    QWORD PTR [rbp-0x18],rdi
  40110e: 48 89 75 e0           mov    QWORD PTR [rbp-0x20],rsi
  401112: 48 8b 55 e8           mov    rdx,QWORD PTR [rbp-0x18]
  401116: 48 89 d0              mov    rax,rdx
  401119: 48 01 c0              add    rax,rax
  40111c: 48 01 d0              add    rax,rdx
  40111f: 48 89 45 f8           mov    QWORD PTR [rbp-0x8],rax
  401123: 48 8b 55 f8           mov    rdx,QWORD PTR [rbp-0x8]
  401127: 48 8b 45 e0           mov    rax,QWORD PTR [rbp-0x20]
  40112b: 48 01 d0              add    rax,rdx
  40112e: 5d                    pop    rbp
  40112f: c3                    ret
0000000000401130 <main>:
  401130: 55                    push   rbp
  401131: 48 89 e5              mov    rbp,rsp
  401134: 48 83 ec 10           sub    rsp,0x10
  401138: be 05 00 00 00        mov    esi,0x5
  40113d: bf 07 00 00 00        mov    edi,0x7
  401142: e8 bf ff ff ff        call   401106 <mix>
  401147: 48 89 45 f8           mov    QWORD PTR [rbp-0x8],rax
  40114b: 48 8b 45 f8           mov    rax,QWORD PTR [rbp-0x8]
  40114f: c9                    leave
  401150: c3                    ret
```

**Reading the call encoding.** `e8 bf ff ff ff` is a call whose distance is stored as a signed 32-bit number, `0xffffffbf` = −0x41. The next instruction is at `0x401147`, and 0x401147 − 0x41 = 0x401106, which is `mix`. The return address is therefore `0x401147`, and you can read it off the listing without running anything.

**Structural model.** Call $S_0$ the value of `rsp` at the first instruction of `main`, before its `push`. The stack is a column of 8-byte slots. High addresses are at the top.

```mermaid
flowchart TB
  A["S0 : main's return address, into libc"]
  B["S0-0x08 : main's saved rbp"]
  C["S0-0x10 : main local r  at rbp-0x8"]
  D["S0-0x18 : unused padding, main rsp after sub 0x10"]
  E["S0-0x20 : return address 0x401147, pushed by call"]
  F["S0-0x28 : mix saved rbp. rsp = rbp = here"]
  G["S0-0x30 : mix local t  at rbp-0x8"]
  H["S0-0x38 : unused  at rbp-0x10"]
  I["S0-0x40 : mix a  at rbp-0x18"]
  J["S0-0x48 : mix b  at rbp-0x20"]
  A --> B --> C --> D --> E --> F --> G --> H --> I --> J
```

**Invariants.**

1. `call` pushes the address after itself, so `rsp` drops by 8.
2. After the prologue, `rbp == rsp`, `[rbp]` is the caller's `rbp`, and `[rbp+8]` is the return address.
3. Locals and spilled arguments sit at `rbp - k`, in the order the compiler allocated them. That order is not the order of your source.
4. `ret` restores `rsp` to its pre-call value.

### Worked -> Faded Practice + Misconception Repair

**Worked example: `mix`, line by line [Inference].** The state is after each instruction, with $S_0$-relative addresses.

| Addr | Instruction | State after | Why |
| --- | --- | --- | --- |
| 401106 | `push rbp` | `rsp = S0-0x28`; slot S0-0x28 holds S0-0x8 | Saves main's frame pointer. `rsp` was `S0-0x20` after `call`. |
| 401107 | `mov rbp, rsp` | `rbp = S0-0x28` | Anchors the new frame. |
| 40110a | `mov [rbp-0x18], rdi` | slot S0-0x40 = 7 | A store of the first argument, which is in `rdi`. |
| 40110e | `mov [rbp-0x20], rsi` | slot S0-0x48 = 5 | A store of the second argument. |
| 401112 | `mov rdx, [rbp-0x18]` | `rdx = 7` | A load. It overwrites `rdx`, which is allowed because `rdx` is caller-saved. |
| 401116 | `mov rax, rdx` | `rax = 7` | Register copy. |
| 401119 | `add rax, rax` | `rax = 14` | `rax` now holds 2a. |
| 40111c | `add rax, rdx` | `rax = 21` | 2a + a. There is no `imul` here, so this is how `a * 3` was compiled. |
| 40111f | `mov [rbp-0x8], rax` | slot S0-0x30 = 21 | This is `t`. |

**Faded step.** Close the answer and fill in the remaining rows from the listing.

> [!question]  
> (a) For `401123`, `401127`, `40112b`, `40112e` and `40112f`, give `rdx`, `rax`, `rsp`, `rbp` after each one executes. Skip a column if the instruction does not touch it.  
> (b) In `main`, what are `rsp` and `rbp` after `leave` at `40114f`? `leave` means `mov rsp, rbp` then `pop rbp`.
>
> > [!check]- Answer & Why  
> > (a)
> >
> > - `401123`: `rdx = 21`, loaded back from `t`.
> > - `401127`: `rax = 5`, which is `b` reloaded.
> > - `40112b`: `rax = 26` (0x1a), which is the return value. `add` also sets the flags.
> > - `40112e`: `rbp = S0-0x8` (main's frame pointer restored) and `rsp = S0-0x20`.
> > - `40112f`: `ret` pops `[S0-0x20] = 0x401147` into `rip`, and `rsp = S0-0x18`.
> >
> > The structure works because `pop rbp` leaves `rsp` pointing at the return address.
> >
> > (b) `rsp` becomes `S0-0x8` (from `rbp`), then `pop rbp` makes it `S0`. `rbp` becomes the caller's original value, the one main saved. The following `ret` pops the libc return address from `[S0]`.

**Confirm in gdb.** I cannot verify the output, so no output is shown here. Write each prediction in a blank table first and then run this session.

```bash
gdb -q ./drill
(gdb) set disassembly-flavor intel
(gdb) break *0x401130            # main entry
(gdb) run
(gdb) p/x $rsp                   # this value is S0; write it down
(gdb) break *0x401142            # the call
(gdb) continue
(gdb) info registers rdi rsi rsp rbp rip
(gdb) stepi                      # now inside mix
(gdb) x/i $rip
(gdb) x/gx $rsp                  # predicted: 0x401147
(gdb) stepi
(gdb) stepi
(gdb) info registers rsp rbp     # predicted: equal
(gdb) break *0x40112f
(gdb) continue
(gdb) info registers rax rsp rbp rip
(gdb) x/gx $rsp
(gdb) stepi
(gdb) info registers rip rsp
```

**Misconception 1: "I can still do this because I can follow my old notes."** Following is recognition. Auditing is production. The kill condition is simple: if your table needs the notes open, the cell is a gap, not a pass.

**Misconception 2 (the failed path): "mix works like main."** Wrong hypothesis: *"mix does `sub rsp, N`, and its locals sit just above `rsp`. `a` is the first slot, at `[rbp-0x8]`."* Notice that this learner recalled the register order correctly (`rdi`, then `rsi`) and still got the frame wrong.

The listing kills the hypothesis two ways.

- No `sub rsp` appears between `401106` and `40112f`.
- `a` is stored at `[rbp-0x18]` and `b` at `[rbp-0x20]`, while `t` took `[rbp-0x8]`. Offsets follow allocation order, not argument order.

The consequence is that `rbp-0x18` is below `rsp`. This is legal because `mix` calls nothing, and the ABI lets such leaf functions use the 128 bytes below `rsp` (the red zone) without lowering it. **[Inference]** In gdb, `p/x $rbp-0x18` should come out lower than `p/x $rsp`, and `x/gd $rbp-0x18` should show 7. If those values disagree with the prediction, trust gdb and find the instruction you misread.

**Decision record.**

| Signal | Chosen | Rejected | Why |
| --- | --- | --- | --- |
| Unseen ELF, not stripped | `objdump -d` then gdb | Ghidra decompile first | Pseudo-C hides the frame, which is what you are auditing. |
| You need runtime `rsp` and `rdi` | gdb with `break *ADDR` | Reading disassembly only | Values and addresses exist only at run time. |

### Exit Check (Production & Transfer)

Build `drill2.c` and run it.

```c
long mix(long a, long b) { long t = a * 3; return t + b; }
long wrap(long x, long y, long z) { long u = mix(x, y); return u - z; }
int main(void) { long r = wrap(9, 4, 2); return (int)r; }
```

The same flags apply: `gcc -O0 -g0 -no-pie -fno-stack-protector -fcf-protection=none -o drill2 drill2.c`. **Observed on Ubuntu 24.04, gcc 13.3.0:** `./drill2; echo $?` printed `29`. `mix` is unchanged from the listing above and sits at `401106`. Here are the new functions.

```
0000000000401130 <wrap>:
  401130: 55                    push   rbp
  401131: 48 89 e5              mov    rbp,rsp
  401134: 48 83 ec 28           sub    rsp,0x28
  401138: 48 89 7d e8           mov    QWORD PTR [rbp-0x18],rdi
  40113c: 48 89 75 e0           mov    QWORD PTR [rbp-0x20],rsi
  401140: 48 89 55 d8           mov    QWORD PTR [rbp-0x28],rdx
  401144: 48 8b 55 e0           mov    rdx,QWORD PTR [rbp-0x20]
  401148: 48 8b 45 e8           mov    rax,QWORD PTR [rbp-0x18]
  40114c: 48 89 d6              mov    rsi,rdx
  40114f: 48 89 c7              mov    rdi,rax
  401152: e8 af ff ff ff        call   401106 <mix>
  401157: 48 89 45 f8           mov    QWORD PTR [rbp-0x8],rax
  40115b: 48 8b 45 f8           mov    rax,QWORD PTR [rbp-0x8]
  40115f: 48 2b 45 d8           sub    rax,QWORD PTR [rbp-0x28]
  401163: c9                    leave
  401164: c3                    ret
0000000000401165 <main>:
  401165: 55                    push   rbp
  401166: 48 89 e5              mov    rbp,rsp
  401169: 48 83 ec 10           sub    rsp,0x10
  40116d: ba 02 00 00 00        mov    edx,0x2
  401172: be 04 00 00 00        mov    esi,0x4
  401177: bf 09 00 00 00        mov    edi,0x9
  40117c: e8 af ff ff ff        call   401130 <wrap>
  401181: 48 89 45 f8           mov    QWORD PTR [rbp-0x8],rax
  401185: 48 8b 45 f8           mov    rax,QWORD PTR [rbp-0x8]
  401189: c9                    leave
  40118a: c3                    ret
```

> [!question]  
> With `S0` defined as `rsp` at `main`'s first instruction (`401165`), predict the following before touching gdb.
>
> 1. Right after `stepi` steps into `mix` from the call at `401152`: `rip`, `rsp`, and `[rsp]`.
> 2. `wrap`'s `rbp` after its prologue.
> 3. At `401152`, what do `rdi` and `rsi` hold?
>
> > [!check]- Answer & Why  
> > **[Inference]** The values are derived by hand from the listing. Build the chain from `main`:
> >
> > - `main` pushes (`S0-0x8`) and runs `sub rsp,0x10` (`S0-0x18`).
> > - `call wrap` pushes the return address, so `rsp = S0-0x20` and `[rsp] = 0x401181`.
> > - `wrap` pushes `rbp` (`S0-0x28`), sets `rbp = S0-0x28`, then `sub rsp,0x28` makes `rsp = S0-0x50`.
> >
> > 1. `call mix` pushes again: `rip = 0x401106`, `rsp = S0-0x58`, `[rsp] = 0x401157`.
> > 2. `rbp = S0-0x28`.
> > 3. `rdi = 9` and `rsi = 4`. The listing shows `mov rdi, rax` after loading `x` into `rax`, and `mov rsi, rdx` after loading `y` into `rdx`.
> >
> > If the `rsp` chain was wrong, return to ch04.it01. If the `rbp` offsets were wrong, return to ch04.it02. If the argument registers were wrong, return to ch04.it03.

> [!question]  
> `main` loads `z = 2` into `rdx` and calls `wrap`. `wrap` stores it at `[rbp-0x28]` before calling `mix`. Why is that spill necessary? Predict the exit status from the listing alone, then confirm it with `echo $?`.
>
> > [!check]- Answer & Why  
> > `rdx` is caller-saved. `mix` may overwrite it, and it actually does so at `401112`. If `wrap` kept `z` only in `rdx`, `z` would be lost across the call.
> >
> > The status follows from `mix(9, 4) = 9*3 + 4 = 31`, then 31 − 2 = **29**, which matches my observed run.
> >
> > If you attributed the spill to "the compiler being wasteful", re-read ch04.it03 on who must preserve what.

**Scoring and routing.** Count your wrong predictions across both exit-check questions and the earlier blocks.

| Wrong predictions | Action |
| --- | --- |
| 0 or 1 | Pass. Move on to the capstone. |
| More than 1 | **Stop and re-triage.** Return to the named unit (ch04.it01, it02, it03, or ch03.it01) and repeat it on a **new** binary. For example, change `mix` to take three arguments and keep one local. I have not run that variant, so you are the observer. |

**Timebox: 90 minutes for a novice.**

| Phase | Minutes |
| --- | --- |
| Build and read the listing | 10 |
| Write the blank table and make predictions with notes closed | 25 |
| gdb confirmation | 25 |
| Annotate each instruction | 15 |
| Score and route | 15 |

If one phase runs at double its time, stop and start the repair for the gap you hit.

### Retention Anchors

- **Core primitives:**
  - `call` pushes the address of the next instruction and `ret` pops it into `rip`.
  - A frame is `push rbp; mov rbp, rsp`, and afterward `[rbp]` is the saved `rbp` and `[rbp+8]` is the return address.
  - Arguments arrive in `rdi`, `rsi`, `rdx`, and the result leaves in `rax`.
  - Locals and spilled arguments are at `rbp - k`.
- **Causal edges:**
  - The stack grows downward, so a push lowers `rsp`.
  - A balanced function leaves `rsp` as `call` set it, and that is why `ret` finds the return address.
  - Caller-saved registers can be overwritten by the callee, so a value needed after a call must be spilled to memory.
  - Allocation order, not source order, decides frame offsets.
- **Boundary conditions:**
  - A leaf function may skip `sub rsp` and use the red zone, so locals can be below `rsp`.
  - With PIE or ASLR, absolute addresses change, so use $S_0$-relative offsets.
  - Under `-O2`, offsets may hang off `rsp` instead of `rbp`.
  - A different gcc version may produce different bytes. Trust your own listing.
- **Honesty rule:** a prediction counts only if you wrote it before gdb ran. gdb is the oracle, and your notes are not.
