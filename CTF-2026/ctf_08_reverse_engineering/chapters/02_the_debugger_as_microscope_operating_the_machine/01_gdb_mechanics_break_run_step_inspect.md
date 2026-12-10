## gdb Mechanics: Break, Run, Step, Inspect

### Advance Organizer

**Goal.** By the end you will:

- freeze a running program at a place you choose,
- advance it one machine instruction at a time,
- read the CPU's named storage boxes (registers) before and after,
- say exactly which boxes changed.

This is the base skill under every later reverse-engineering unit.

**Prerequisites (one-line refreshers).**

- *ch01.it01:* `gcc` turns `toy.c` into an ELF executable, and the program's exit status (`echo $?`) is its pass/fail channel.
- *ch01.it04:* A stripped binary has had its symbol table removed, so names like `main` are gone. Which names exist decides which gdb commands work.

**When to use this.** Any time `strings`, `ltrace` and `strace` have told you what a binary *touches* but not what it *decides*, and you need to watch it decide.

**Timebox: 60 min for a novice.**

- **Stop and re-triage if** you have been stuck on gdb *syntax* (not on understanding) for 20 minutes. Use the cheat transcript at the end of this unit and carry on.

**Environment and honesty label.**

- Target environment: `debian:12`, package `gdb` (13.1).
- **Every output block below was observed by me on Ubuntu 24.04, gdb 15.1, gcc 13.3.0.** I could not run Debian 12 here. [Unverified on Debian 12]
- Your addresses will differ, because a different `gcc` lays out code differently, and the gdb banner text may differ. **Compare the shape of the output, not the digits.** Where a number matters, I tell you how to read it off your own machine.
- Plain gdb is all you need. pwndbg and GEF are **optional** free add-ons that decorate the same commands. Nothing here requires them.

**Set up (runnable).**

```bash
# host: any machine with Docker
docker run --rm -it --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  -v "$PWD":/w -w /w debian:12 bash

# inside the container (debian:12)
apt-get update && apt-get install -y gdb gcc binutils procps file
```

- Why the two flags: Docker's default settings can stop gdb from controlling a process. A common symptom is a warning about disabling address-space randomization. [Unverified here: my sandbox did not need the flags.]

**The toy target** (`toy.c`, 13 lines; same program as the earlier build-your-own-target unit in spirit, but I wrote this exact file, so build it yourself):

```c
#include <stdio.h>
#include <string.h>

int check(const char *s) {
    return strcmp(s, "hunter2") == 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    int ok = check(argv[1]);
    puts(ok ? "yes" : "no");
    return ok ? 0 : 1;
}
```

```bash
# debian:12, gcc from apt. Observed on Ubuntu 24.04 / gcc 13.3.0:
gcc -O0 -g -no-pie -fno-pie toy.c -o toy
cp toy toy_stripped && strip toy_stripped
./toy hunter2; echo $?      # observed: yes, then 0
./toy wrong;   echo $?      # observed: no, then 1
```

- `-g` asks gcc to record which source line each machine instruction came from. `-no-pie` keeps the code at fixed addresses so a trace stays readable. Why addresses can differ at all comes in a later unit.
- `toy_stripped` is the same program with its names removed.

**Four words, pre-trained.**

- **Instruction**: one tiny command the CPU executes, such as "copy this number" or "add these two". One C line becomes several instructions.
- **Register**: a named, fixed-size storage box inside the CPU. On this machine each box is 64 bits, which is 16 hex digits. Names here: `rax`, `rbx`, `rcx`, `rdx`, `rsi`, `rdi`, `rsp`, `rip`.
- **Breakpoint**: a place where you told gdb "freeze the program here."
- **Inferior**: gdb's word for the program it is controlling.

### Entry Prediction

> [!question] Entry Prediction  
> You run `gdb -q ./toy_stripped` (the stripped copy) and type `break main`. Predict gdb's response, and say which earlier unit explains it.

> [!check]- Answer & Why  
> Observed output:
>
> 
>
```text
Function "main" not defined.
Make breakpoint pending on future shared library load? (y or [n]) [answered N; input not from terminal]
```
>
> **Why:** `break main` is a *name* lookup, and the name lives in the symbol table (ch01.it04). `strip` deleted that table, so there is nothing to look up. gdb answers honestly instead of guessing. The consequence is practical: if you then typed `run` with no breakpoint set, the program would simply run to completion and you would learn nothing. So the first skill on a stripped target is to freeze it at an *address* instead of a name. The worked example below shows the named case first, and the failure section returns to this one.

### Conceptual Why + Worked Example

**Why these commands work (and the "simulation" misconception).**

A common belief is that a debugger runs your program in a pretend sandbox that imitates it. That is false.

- gdb starts the *real* program as an ordinary operating-system process.
- gdb then asks the kernel to pause it and let gdb read its registers.
- Each `stepi` asks the kernel to let the process run exactly one instruction and pause again.

Here is the evidence. The next block was taken while the program was frozen at a breakpoint, using gdb's `shell` command to run `ps` on the side:

```text
(gdb) info inferiors
  Num  Description       Connection           Executable        
* 1    process 447       1 (native)           /tmp/w/toy        
(gdb) shell ps -o pid,stat,comm -C toy
  PID STAT COMMAND
  447 t    toy
```

- The inferior is a numbered operating-system process (447 here).
- `ps` shows it in state `t`. On Linux that letter means "stopped by a debugger."
- A simulation would have no process for `ps` to find. This process is real and sitting paused.

```mermaid
stateDiagram-v2
    [*] --> Stopped: run (halts at your breakpoint)
    Stopped --> Running: continue
    Running --> Stopped: breakpoint is reached
    Stopped --> Stopped: stepi / nexti (one instruction)
    Stopped --> Stopped: finish (until this function returns)
    Running --> Exited: program ends (exit status)
    Exited --> [*]
```

*Reading the diagram:* the program is in exactly one state at a time. Every inspection command (`info registers`) only works in `Stopped`. The stepping commands move you between "frozen" positions without ever letting it free-run.

**Worked example: break, run, step three, diff the registers.**

Artifact trigger: a binary we can run and want to watch decide. We have source here and symbols, so we choose `break main` (a name). The alternative, `break *ADDR`, needs an address we would have to dig out first; we use it later when the name is missing.

*Step 1: set the breakpoint, start the program with an argument.*

```text
(gdb) break main
Breakpoint 1 at 0x401194: file toy.c, line 9.
(gdb) run hunter2
Breakpoint 1, main (argc=2, argv=0x7fffffffe998) at toy.c:9
9	    if (argc < 2) return 2;
```

- `run hunter2` supplies `argv[1]`, the input channel from ch01.
- gdb froze the program *before* line 9 executed.
- The breakpoint's address `0x401194` is a little past the very start of `main`. gdb skips the function's opening sequence on purpose; why comes later. Do not worry about it now.

*Step 2: read the "before" registers.* We name the registers we want, so gdb does not print its full list. A bare `info registers` prints extra rows (flag and segment registers) that this unit does not interpret.

```text
(gdb) info registers rax rbx rcx rdx rsi rdi rsp rip
rax            0x401181            4198785
rbx            0x7fffffffe998      140737488349592
rcx            0x403e00            4210176
rdx            0x7fffffffe9b0      140737488349616
rsi            0x7fffffffe998      140737488349592
rdi            0x2                 2
rsp            0x7fffffffe850      0x7fffffffe850
rip            0x401194            0x401194 <main+19>
```

Read each row left to right: **box name | contents in hex | the same contents in decimal (or as a symbolic address)**. For example, `rdi` holds `0x2`, which is the `argc=2` gdb printed in the banner.

*Step 3: take three single steps.*

```text
(gdb) stepi
0x0000000000401198	9	    if (argc < 2) return 2;
(gdb) stepi
10	    int ok = check(argv[1]);
(gdb) stepi
0x00000000004011a5	10	    int ok = check(argv[1]);
```

- Each reply says "now stopped here." A leading address with a source line means we are in the middle of that line. A line number alone means we landed exactly at the start of a line.
- Line 9 took one instruction; we have already moved to line 10 after two. **A source line is not one instruction.**

*Step 4: read the "after" registers and diff.*

```text
(gdb) info registers rax rbx rcx rdx rsi rdi rsp rip
rax            0x7fffffffe998      140737488349592
rbx            0x7fffffffe998      140737488349592
rcx            0x403e00            4210176
rdx            0x7fffffffe9b0      140737488349616
rsi            0x7fffffffe998      140737488349592
rdi            0x2                 2
rsp            0x7fffffffe850      0x7fffffffe850
rip            0x4011a5            0x4011a5 <main+36>
```

**The diff (this is the deliverable):**

| Box | Before | After | Changed? |
| --- | --- | --- | --- |
| rax | 0x401181 | 0x7fffffffe998 | **yes** |
| rbx | 0x7fffffffe998 | 0x7fffffffe998 | no |
| rcx | 0x403e00 | 0x403e00 | no |
| rdx | 0x7fffffffe9b0 | 0x7fffffffe9b0 | no |
| rsi | 0x7fffffffe998 | 0x7fffffffe998 | no |
| rdi | 0x2 | 0x2 | no |
| rsp | 0x7fffffffe850 | 0x7fffffffe850 | no |
| rip | 0x401194 | 0x4011a5 | **yes** |

*Reading the trace line by line:*

1. **`rax` changed** from `0x401181` to `0x7fffffffe998`. That new value equals the `argv=0x7fffffffe998` in the breakpoint banner, and it also equals `rbx` and `rsi`. All we may claim is the observation: *after three steps, `rax` holds the same number that gdb labelled `argv`.* What the instructions did to cause it is the job of later units.
2. **`rip` changed** every time we stepped (`0x401194`, then `0x401198`, `0x4011a5` in the stops above). We record it, but we do not interpret it yet. Its meaning is introduced in ch02.it02.
3. **Everything else held still.** "No change" is a result too. In three steps, five of the eight boxes you chose were untouched.

Your numbers will differ on Debian 12. That is fine. What you must reproduce is the *form*: before table, three steps, after table, and a short list of which boxes changed.

**The three step commands, compared on a real call.** Same starting breakpoint, seven steps each, only the command differs:

| Step # | `stepi` x7 landed at | `nexti` x7 landed at |
| --- | --- | --- |
| 1 | `0x401198` (line 9) | `0x401198` (line 9) |
| 2 | line 10 start | line 10 start |
| 3 | `0x4011a5` | `0x4011a5` |
| 4 | line 10 | line 10 |
| 5 | `0x4011ac` | `0x4011ac` |
| 6 | `0x4011af` | `0x4011af` |
| 7 | `check (s=0x0) at toy.c:4` | `0x4011b4` (still in `main`, line 10) |

- `stepi` at step 7 *went inside* `check`. `nexti` at step 7 *went past it*: the whole of `check` ran, and we were frozen again in `main`.
- The `s=0x0` printed on the first instruction of `check` is not a real value; gdb read it too early. Do not trust argument values on a function's very first instruction. Why comes later.
- `finish` is the third option: "keep running until the function I am in returns." Observed from a breakpoint in `check`:

```text
(gdb) break check
Breakpoint 1 at 0x401166: file toy.c, line 5.
(gdb) run hunter2
Breakpoint 1, check (s=0x7fffffffec45 "hunter2") at toy.c:5
5	    return strcmp(s, "hunter2") == 0;
(gdb) finish
0x00000000004011b4 in main (argc=2, argv=0x7fffffffe998) at toy.c:10
10	    int ok = check(argv[1]);
Value returned is $1 = 1
(gdb) continue
yes
[Inferior 1 (process 468) exited normally]
```

- `finish` stopped at `0x4011b4`, **the same address `nexti` stopped at after stepping over the call.** Two routes, one place.
- `Value returned is $1 = 1`: `check` answered "match."
- `continue` let the real program finish. It printed `yes`, and gdb reported it "exited normally", which is exit status 0 (the same channel as `echo $?` in ch01.it01). The debugger changed nothing about the program's behaviour.

### Faded Example

Same procedure, but on the **stripped** copy, where there is no `main` to name. Part of the solution is given; you finish it.

```bash
# debian:12 (or any shell where you built toy_stripped)
readelf -h toy_stripped | grep -i entry
```

Observed on my build: `Entry point address: 0x401070`. **On yours the number will differ. Use yours.** The "entry point" is the address of the very first instruction the program runs. You can read it with a tool from ch01.it04's toolbox, with no symbol table needed.

Given (my build's numbers):

```text
(gdb) break *0x401070
Breakpoint 1 at 0x401070
(gdb) run hunter2
Breakpoint 1, 0x0000000000401070 in ?? ()
(gdb) info registers rax rdx rsp rip
rax            0x38                56
rdx            0x7ffff7fca380      140737353917312
rsp            0x7fffffffe980      0x7fffffffe980
rip            0x401070            0x401070
```

> [!question] Faded Example  
> You now run `stepi` three times and run the same `info registers rax rdx rsp rip` again. Fill in the blanks, using only what you have been taught:
>
> 1. Which of the four boxes do you expect to change, and which not? Commit to a guess before opening the answer.
> 2. After step 3, what does `rip` read, and by how much does it move per step?
> 3. gdb prints `in ?? ()` on every line. What is gdb telling you, and does it block `stepi`?

> [!check]- Answer & Why  
> Observed on my build, after three `stepi`:
>
> 
>
```text
0x0000000000401074 in ?? ()
0x0000000000401076 in ?? ()
0x0000000000401079 in ?? ()
rax            0x38                56
rdx            0x7ffff7fca380      140737353917312
rsp            0x7fffffffe980      0x7fffffffe980
rip            0x401079            0x401079
```
>
> 1. **Only `rip` changed** (`0x401070` to `0x401079`). `rax`, `rdx` and `rsp` are identical. If you guessed "something else changes too," that is a normal first guess and it was wrong here, which is the point. *A stretch of single steps can touch none of the boxes you happen to be watching.* Watching a different box (for example `rcx`) may show a change. "No change" is a valid, recordable result, not a failed step.
> 2. `rip` read `0x401079`. It moved by 4, then 2, then 3 across the three steps. The steps are **not equal-sized**, so you must never predict the next `rip` by adding a constant. Why they differ is exactly what ch02.it02 will teach, so do not try to explain it yet.
> 3. `?? ()` means "gdb has no name for this address," because the symbol table was stripped. It does **not** block `stepi`, which needs only an address and no names. It does block name-based commands (`break main`, `finish` from a named function) and line-based commands (`next`, `step`), as the next section shows.

### Boundary Conditions & Failure Modes

**The failed path (the one wrong hypothesis for this unit).**

> *Hypothesis:* "I'll use `next` on the stripped binary, like I do on source code. It steps one line, and lines are the natural unit."

Here is the evidence that kills it. Observed on `toy_stripped`, stopped at the entry point:

```text
(gdb) next
Cannot find bounds of current function
```

- `next` and `step` are **source-level** commands: they advance "to the next line of C." They need a table that maps instructions to source lines. `-g` produced that table, and `strip` deleted it. (On a *non-stripped* program that was compiled without `-g`, the symbol names may exist while line information does not. [Inference] Check with your own build; `stepi` works in both cases.)
- With nothing to count lines by, gdb refuses. In another stripped-binary run I also saw the softer variant: `Single stepping until exit from function puts@plt, which has no line number information.` That means gdb *ran ahead a whole stretch* instead of one step.
- **The fix is `stepi` (or `nexti`).** They count machine instructions, which exist in every binary. This is why the decision rule is: *line commands need line information; instruction commands need nothing.*

**Other ways this procedure breaks:**

| Symptom | Cause | Response |
| --- | --- | --- |
| `Function "main" not defined.` | Stripped, so no name | `readelf -h` for the entry address; `break *ADDR` |
| `run` ends immediately, "exited normally" | No breakpoint was set (or it was set after the program ended) | Set the breakpoint **before** `run` |
| Program exits when you wanted a pause, and you see exit code `01` | The program really failed its own check | Normal; check your input (`run wrong` exits with code 01 in the toy) |
| Warning about disabling address-space randomization inside Docker | Container restrictions [Unverified here] | Re-launch the container with the two flags in the set-up block |
| You stepped past the interesting instruction | `stepi` only moves forward | Re-`run`; do not try to reverse. Cheaper than it sounds, because your breakpoint is already set. |

**Stop and re-triage if:** you have spent 20 minutes on command syntax rather than on the registers. Switch to the cheat transcript below.

**Retired-challenge artifact (pin and verify).** The candidate is picoCTF 2019 **GDB Test Drive** (Reverse Engineering category), shipped as a file called `gdbme`. It is retired and publicly archived.

- **I could not download it** (my sandbox's network is restricted to package hosts), so I show **no output for it**. Do not trust any number I might have implied.
- Public write-ups agree that `file gdbme` reports a 64-bit ELF that is **not stripped**, and that `ltrace` shows it calling `sleep`. [Unverified by me; confirm on your own copy.]
- **Pin:** record `sha256sum gdbme` in your notes and confirm the file name and category on the archive page before relying on any of this.
- Solving it end to end uses commands later units introduce. **In this unit your only job on `gdbme` is the stepping record in the Exit Check.**

### Exit Check (Unassisted Problem & Transfer)

> [!question] Exit Check  
> **Problem A (unassisted, about 10 min).** Using only your own `toy` built in the Debian 12 container:
>
> 1. Set a breakpoint on `check`, run with the argument `wrong`, and use `finish`.
> 2. Report the `Value returned`, then `continue` and report the exact line gdb prints when the process ends.
> 3. Explain in one sentence why this exit differs from the earlier `hunter2` run, and name the channel that carries the difference.
>
> **Problem B (transfer, about 20 min).** Obtain `gdbme` (see the pinned-artifact note above; if you cannot, repeat this on `toy_stripped` with your own entry address).
>
> 1. Run `file gdbme` and note whether it is stripped. That tells you whether `break main` can work.
> 2. Pick the right breakpoint type, run, and take **exactly three** `stepi`.
> 3. Produce a before/after table for `rax rbx rcx rdx rsi rdi rsp rip` and list **which boxes changed**.
> 4. State, with evidence from your own screen, one reason the process is not a simulation.

> [!check]- Answer & Why  
> **Problem A.** Observed on my build:
>
> 
>
```text
(gdb) break check
Breakpoint 1 at 0x401166: file toy.c, line 5.
(gdb) run wrong
Breakpoint 1, check (s=0x7fffffffec47 "wrong") at toy.c:5
(gdb) finish
0x00000000004011b4 in main (argc=2, argv=0x7fffffffe998) at toy.c:10
Value returned is $1 = 0
(gdb) continue
no
[Inferior 1 (process 513) exited with code 01]
```
>
> - `Value returned is $1 = 0` (the strings differ, so `check` says "no match"). Your return address may differ from `0x4011b4`; the *value* 0 should not.
> - The final line is `exited with code 01`, against `exited normally` for `hunter2`. **The difference travels through the exit status**, the same pass/fail channel as `echo $?`. A plain `./toy wrong; echo $?` prints 1, which agrees with gdb. The debugger reports the status; it does not invent it.
> - If you wrote "the program crashed", re-read: code 01 is a deliberate return value, not a crash.
>
> **Problem B.** I cannot supply `gdbme`'s numbers, because I did not obtain the file. Here is how to check *your* answer is sound:
>
> - **Breakpoint choice.** If `file` says "not stripped", `break main` should work. If it says "stripped", it will fail as in the Entry Prediction, and you need `readelf -h` and `break *ADDR`. Either way, your table must be filled from your own run, never copied from mine.
> - **Table sanity.** `rip` must differ between before and after; if it does not, you took zero steps (typically `stepi` was typed before `run` finished stopping). Expect a small handful of changed boxes at most, and expect that some boxes you chose do not change at all. "None except `rip`" is a legitimate result, as the Faded Example showed.
> - **Not-a-simulation evidence.** Any of these is acceptable: `info inferiors` shows a numbered `process`; `shell ps -o pid,stat,comm -C gdbme` shows state `t`; or `continue` makes the program really run, print and exit with a status.
> - **Why this matters:** the skill being checked is not the commands themselves but the *diff discipline*: take a before snapshot, take a precisely counted number of steps, take an after snapshot, and write down only what changed, without explaining it. Later units will give each change a meaning, and they depend on you having recorded it first.

### Retention Anchors

**Decision triggers:**

- Source and `-g` available, or `file` says "not stripped" with names present: `break main` (name).
- `break main` says "not defined": stripped. `readelf -h` for the entry address, then `break *ADDR`.
- Want to see what one line does: `stepi` repeatedly (a line is several instructions).
- Want to skip a whole function call but stay in the caller: `nexti`.
- Already inside a function and want its result: `finish` (look for `Value returned`).
- Want the program to proceed to the next breakpoint or to the end: `continue`.

**Invariants:**

- The program under gdb is a real, paused process. `ps` shows state `t`.
- You can only inspect while it is frozen.
- `stepi` needs only an address; `next` and `step` need line information.
- `finish` and `nexti` over the same call land at the same address.
- A register is a named 64-bit box: 16 hex digits.

**Common error traps:**

- Typing `next` on a stripped binary and concluding "gdb is broken." (Use `stepi`.)
- Setting the breakpoint *after* `run`, so the program has already ended.
- Reading `s=0x0` on a function's first instruction as a real argument. (Not trustworthy yet.)
- Predicting the next `rip` as "current plus a constant." (Steps are different sizes.)
- Copying my digits instead of reading yours. (Your compiler differs; compare shapes.)
- Reporting a diff you did not measure. (If you cannot show both tables, you have no result.)

**Cheat transcript (command crib for the 20-minute rule).**

```text
gdb -q ./target            open the program (nothing is running yet)
break main                 freeze at a named function (symbols needed)
break *0x401070            freeze at a raw address (star = address, not name)
run ARG1                   start it with an argument; stops at the breakpoint
info registers rax rip     print only the boxes you name
stepi                      one instruction, going into calls
nexti                      one instruction, stepping over calls
finish                     run until the current function returns
continue                   resume until the next stop or the end
info inferiors             show the process number gdb is controlling
quit                       leave (kills the controlled process)
```

**Next:** ch02.it02, *Examining Memory: x/ Formats, Endianness and the Load Base*.
