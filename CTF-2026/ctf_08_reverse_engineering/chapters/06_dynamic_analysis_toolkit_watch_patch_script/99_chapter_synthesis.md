## Chapter 6 Synthesis: Dynamic Analysis Toolkit: Watch, Patch, Script

This chapter gave you four moves for a binary that won't give up its secret to static reading: **watch** the data (breakpoints and watchpoints), **patch or hook** the verdict (bypass), **script** a measurement (instruction-count oracle), and **neutralize** the environment checks that detect you (anti-debugging). The synthesis below connects them and trains you to choose between them under pressure.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    START["Target binary: static tools show little<br/>(ltrace: no compare, strings: only messages)"] --> ANTI{"Does it behave differently<br/>under a debugger?"}

    ANTI -- "Yes: hostile-environment path" --> TRACER["Debugger occupies tracer slot<br/>self-ptrace returns -1/EPERM"]
    ANTI -- "Yes: delta over threshold" --> TIMING["Stop landed inside timed window<br/>rdtsc / clock_gettime delta inflates"]
    TRACER --> BYP1["catch syscall ptrace + set rax=0<br/>OR LD_PRELOAD ptrace shim"]
    TIMING --> BYP2["Place stop AFTER 2nd time read<br/>and compare, never step the window"]
    BYP1 --> CLEAN["Clean run: checker logic reachable"]
    BYP2 --> CLEAN
    ANTI -- "No" --> CLEAN

    CLEAN --> DATA["Data-first dynamic analysis"]
    DATA --> WATCH["awatch ONE byte at a literal address<br/>value = WHO touches it, not WHAT"]
    WATCH --> LIBC{"Where did the hit land?"}
    LIBC -- "In libc" --> BT["Read frame with bt, continue past it"]
    LIBC -- "In binary code" --> CULPRIT["Culprit = instruction BEFORE rip"]
    BT --> WATCH
    CULPRIT --> VERDICT["Find verdict branch:<br/>call strcmp, test eax,eax, je/jne"]

    VERDICT --> READABLE{"Can you read the comparison<br/>at a breakpoint?"}
    READABLE -- "Yes" --> READ["Break there, read expected value.<br/>Conditional: break *ADDR if $al == VALUE"]
    READABLE -- "No: stripped, inlined,<br/>obfuscated, VM" --> ORACLE["Instruction-count oracle<br/>(grows with correct prefix)"]
    ORACLE --> PERF["perf stat -e instructions:u<br/>if perf_event_open available"]
    ORACLE --> GDBPY["gdb -batch -x script.py<br/>only needs ptrace"]
    PERF --> LINEAR["Exponential search becomes<br/>linear per-position recovery"]
    GDBPY --> LINEAR

    VERDICT --> BYPASS{"Does later code USE my input?"}
    BYPASS -- "No" --> PATCH["Bypass: flip control flow<br/>(file patch, gdb patch, or hook)"]
    BYPASS -- "Yes" --> GARBAGE["Garbage flag after bypass:<br/>go find the input instead"]
    GARBAGE --> READ
    GARBAGE --> ORACLE
    PATCH --> FLAG["Flag"]
    READ --> FLAG
    LINEAR --> FLAG
```

Read the map as a decision flow with one loop: you clear anti-debug obstacles first, locate the verdict through data, then choose between *bypassing* the check, *reading* the answer, or *measuring* your way to it. A garbage flag after a bypass sends you back into the read or measure branches, because the flag depended on your input.

### Side-by-Side Discrimination Table

| Situation | Reach for | Why it fits | Characteristic failure mode |
| --- | --- | --- | --- |
| You know where input lands but not who reads it | `awatch` on **one byte** at a literal address | A watchpoint answers *who*, not *what* | Watching `$rdi` or `$rbp - 0x28` instead of a typed number; watching a pointer instead of the bytes it points to |
| A watchpoint hit lands in libc | `bt`, read the frame, `continue` | The first reader of the libc-side buffer is libc itself | Staring at the libc instruction instead of the caller frame |
| A watchpoint hit lands in the binary's own code | Inspect the instruction **before** `rip` | `rip` already points past the culprit | Subtracting bytes from `rip` instead of reading the previous instruction |
| Many loop iterations, you want exactly one | `break *ADDR if $al == VALUE` | Conditional breakpoint skips the noise | Reusing a stale address from a previous session (ASLR) |
| You need the verdict end of the program | `catch syscall write` under a terminal, then `bt` to the return address | The output syscall is a fixed landmark near the verdict | Leaving old watchpoints enabled after the function returns |
| Checker is readable at a breakpoint | Read the comparison directly | Cheapest technique; no oracle needed | Over-engineering with an oracle when a breakpoint would do |
| Checker is stripped, inlined, obfuscated, or VM-based, early-exiting char by char | Instruction-count oracle | Count grows monotonically with the correct prefix | Using wall-clock `time` as the oracle (noise swamps the signal) |
| Exact instruction counts wanted | `perf stat -e instructions:u` | Exact, near-zero overhead | `perf_event_open` unavailable in a default Docker container |
| Portable counting | `gdb -batch -x script.py` (`starti`, `stepi`, hit-counting `gdb.Breakpoint`) | Only needs `ptrace` | Stale counts from ASLR; a count that climbs forever past the expected flag end |
| Verdict branch found and later code ignores your input | Patch or hook the branch (control flow) | Bypass changes *which block runs* | Expecting a bypass to change *data* such as `argv[1]` |
| Flag is garbage after a bypass | Go find the real input | The flag was derived from your input | Patching harder instead of changing approach |
| Self-`ptrace` returns `-1` under gdb | `catch syscall ptrace` + `set $rax = 0`, or `LD_PRELOAD` shim | Tracer slot is occupied; the check is about tooling | Applying the gdb-scoped fix and expecting it to persist without gdb |
| Timing check fires under the debugger | Stop **after** the second time read and compare | Delta is computed from real elapsed time only | Single-stepping through the timed window |

**Persistence cheat-line:** on-disk patches persist, gdb patches die with the session, and an `LD_PRELOAD` hook lasts only while the variable is set.

**Scope reminder:** the anti-debugging bypasses detect and defeat *tooling side effects*. They tell you nothing about the flag logic. They only earn you access to it.

### Interleaved Practice Set

> [!question]  
> **Problem 1.** A crackme prints "Wrong!" for bad input. `ltrace` shows no string compare, and `strings` shows only the success and failure messages. You run it under gdb and it immediately takes a different path than it does outside gdb, printing a decoy message. You've confirmed that the program calls `ptrace` early.
>
> (a) What is the first thing to neutralize, and give two ways to do it. (b) Once past that, what is your next technique for finding where the input is examined, and what exactly do you watch?

> [!check]- Answer & Why  
> **(a)** The self-`ptrace(PTRACE_TRACEME)` check. Your debugger occupies the single tracer slot, so the program's own call returns `-1`/`EPERM` and it branches to its hostile-environment path. Two bypasses:
>
> 1. `catch syscall ptrace`, then at the post-return stop `set $rax = 0`. This is session-scoped and needs repeating on every hit.
> 2. An `LD_PRELOAD` shim exporting a `ptrace` that always returns 0. This is process-wide and works even without gdb attached.
>
> **(b)** `ltrace` showing no compare and `strings` showing only messages is the trigger for data-first dynamic analysis. Find where your input lands, then `awatch` **one byte** of the buffer using a literal address (not `$rdi` or a stack expression). The watchpoint tells you *who* reads that byte. Expect the first hit in libc (the reader of the libc-side buffer), so use `bt` to read the frame and `continue` past it until a hit lands in the binary's own code.
>
> **Why:** Anti-debug must be cleared first because it corrupts every later observation. A wrong path under gdb would send your watchpoint session after decoy logic.

> [!question]  
> **Problem 2.** You `awatch` a byte of your input buffer. The first hit is inside `__strlen_avx2`. Your teammate says, "The check is in libc, so there's nothing to reverse." A second hit then lands in the binary at `0x401236`, and `rip` shows `0x401239`. The instruction at `0x401236` is `movzx eax, byte ptr [rbx+rcx]`. Later you see `call strcmp` → `test eax,eax` → `jne`. (a) Is your teammate right? (b) Which instruction is the culprit for the second hit? (c) You now want to patch `jne` to skip the failure. What question must you answer before you do?

> [!check]- Answer & Why  
> **(a)** No. The first reader of the libc-side buffer is libc itself, so a libc hit is expected. Read the frame with `bt`, not the libc instruction, and continue past it.
>
> **(b)** The instruction at `0x401236`, the one **before** `rip`. A watchpoint reports after the access completes, so `rip` points past the culprit. You do not subtract a byte count; you look at the previous instruction.
>
> **(c)** "Does later code use my input?" A bypass changes control flow (which block runs), never data (what `argv[1]` holds). If the success path derives the flag from the input, patching `jne` produces a garbage flag. In that case you must recover the real input (read the expected value at the `strcmp` breakpoint, or use the oracle) rather than patch.
>
> **Why:** This chains the watchpoint invariant ("the first reader is libc"), the post-access `rip` rule, and the bypass-vs-understanding decision.

> [!question]  
> **Problem 3.** A stripped binary checks a 12-character password one character at a time and exits at the first mismatch. The comparison is inlined and heavily obfuscated, so no breakpoint shows you the expected byte. A teammate proposes timing each guess with `time ./target` and picking the slowest. You find that `perf stat -e instructions:u` fails with a `perf_event_open` error inside your Docker container.
>
> (a) Why is the teammate's approach wrong? (b) What do you use instead? (c) Why does this make the search tractable? (d) After you recover the first 5 characters, the counts stop being stable between identical runs. What do you check?

> [!check]- Answer & Why  
> **(a)** Wall-clock time is swamped by process-start and scheduling noise long before the per-character cost is visible. Count instructions (or a proxy), don't time them.
>
> **(b)** The portable fallback: `gdb -batch -x script.py` using the Python API (`starti` + `stepi` with a counter, or a hit-counting `gdb.Breakpoint` on a loop address, with `gdb.events.exited` to report). It only needs `ptrace`, which `perf_event_open` restrictions don't affect.
>
> **(c)** For a correctly early-exiting checker, the instruction count grows monotonically with the length of the correct prefix. The correct character at each position is the one yielding the highest count, so you solve 12 positions × a small alphabet (linear) instead of searching the whole 12-character space (exponential).
>
> **(d)** Suspect ASLR or system noise, not a genuinely flat signal. Disable ASLR and re-measure before concluding a character is wrong.
>
> **Why:** The oracle is only the right tool because the comparison cannot be read directly. If you could read it at a breakpoint, that would be cheaper.

> [!question]  
> **Problem 4.** You want to use the instruction-count oracle from Problem 3's technique, but the binary also contains an `rdtsc` pair bracketing its work and a threshold check. Under your gdb script, which single-steps with `stepi`, the program always takes its "too slow" branch. (a) Why? (b) What is the minimal fix to the placement of your measurement? (c) Does fixing this tell you anything about the password?

> [!check]- Answer & Why  
> **(a)** Every `stepi` is a stop inside the timed window. The wall-clock delta between the two `rdtsc` reads inflates by orders of magnitude, exceeding the threshold constant, so the timing branch fires.
>
> **(b)** Don't stop inside the window. Place your stop **after** the second time read and the comparison, so the delta is computed from real elapsed time only. For counting, use a method that doesn't pause within the window (for example, hit-counting a breakpoint that is outside the timed region, or counting from a point after the check has already read clean).
>
> **(c)** No. Timing and `ptrace` checks detect tooling side effects, not code content. Defeating them only earns you access to the checker logic; recovering the password is still the oracle's job.
>
> **Why:** This forces you to combine the oracle (needs stepping or counting) with the timing boundary condition (stepping inside the window is itself the trigger).

### Novel Transfer Challenge

> [!question]  
> You are handed an unfamiliar stripped binary, `vault`. It reads a license key from `argv[1]` and prints either `Access granted: <8 hex chars>` or `Access denied`. Observations:
>
> - `ltrace` shows no compare call; `strings` shows only the two messages.
> - Run directly, it behaves normally. Run under gdb, it prints `Access denied` even for inputs you believe are close.
> - You suspect the check is char-by-char with early exit, but the loop body is a tangle of inlined arithmetic you cannot read.
> - In a container, `perf stat` is denied.
> - A colleague patches the final `jne` so `vault` always prints `Access granted`, but the 8 hex chars it prints change every time you vary your input.
>
> Lay out a complete plan, in order, to recover the real key and flag. Name each technique, say why it is needed at that step, and explain what the colleague's result tells you.

> [!check]- Answer & Why  
> **Step 0: Interpret the colleague's result first.** The patched binary prints "Access granted" but the hex chars change with the input. That means the flag is *derived from the input*. A bypass changes control flow, never data, so patching cannot give you the right flag. This tells you to stop bypassing and recover the real key. (The error trap: garbage flag after a bypass means "go find the input.")
>
> **Step 1: Defeat the environment check.** The different behavior only under gdb points to an anti-debugging check, likely a `ptrace(PTRACE_TRACEME)` self-check (your debugger occupies the tracer slot, so it returns `-1`/`EPERM`). Use `catch syscall ptrace` + `set $rax = 0` at the post-return stop, or build an `LD_PRELOAD` shim exporting a `ptrace` that returns 0. If the symptom persists, suspect a timing check next, and keep all your stops outside any timed window (after the second read and compare). This only gets you to the checker; it reveals nothing about the key.
>
> **Step 2: Decide read vs. measure.** You could try data-first analysis (`awatch` one byte of `argv[1]` at a literal address, treat the libc hit as expected, `bt` past it, then find the instruction before `rip` in the binary) to locate the loop. But the comparison is obfuscated and unreadable at a breakpoint, so reading the expected value directly is not available. That is exactly the trigger for the oracle.
>
> **Step 3: Build the instruction-count oracle.** `perf stat -e instructions:u` is unavailable (`perf_event_open` blocked), so use the portable fallback: `gdb -batch -x script.py` with the Python API (`starti`, `stepi`, or a hit-counting `gdb.Breakpoint` on a loop address, ending with `gdb.events.exited`). Never use `time` as the oracle. Disable ASLR so counts are stable across identical runs.
>
> **Step 4: Recover the key linearly.** Fix the first position, try each candidate character, and keep the one producing the highest count (the correct prefix grows monotonically with early exit). Repeat for each position. This is linear per position rather than an exponential search over the whole key. If counts become unstable or climb forever past where the key should end, re-check ASLR and noise before trusting a character.
>
> **Step 5: Verify.** Run `./vault <recovered key>` normally (no gdb). It should print `Access granted: <hex>`, and that hex is the real flag, derived from the true input.
>
> **Why this plan is correct:** It sequences the chapter's ideas by their dependencies: the colleague's garbage flag rules out the bypass branch; anti-debug must be cleared before any observation is trustworthy; and the unreadable comparison selects the oracle over a direct breakpoint read, with the gdb-Python variant chosen because `perf` is unavailable.
