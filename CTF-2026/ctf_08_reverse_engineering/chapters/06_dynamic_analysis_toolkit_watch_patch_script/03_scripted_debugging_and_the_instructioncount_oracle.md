## Scripted Debugging and the Instruction-Count Oracle

### Advance Organizer

**Goal.** You will take an unseen, early-exit flag checker — one that tests the input character by character and bails out the moment a byte is wrong — and recover the flag without ever reading the comparison logic itself. Instead you will watch how *much work the program does* for each candidate character and let that measurement pick the right one.

**Why this is worth a dedicated unit.** Up to now, every "find the hidden byte" technique you've used (ch00.it05) assumed you could watch the comparison directly — read `strcmp`'s arguments with `ltrace`, or dump an embedded constant from `.rodata`. Sometimes you can't. The binary might be stripped, statically linked, hand-written in assembly, or deliberately obfuscated so that there is no clean `cmp` instruction to break on. The check still *exists* — it still has to execute more code for a correct prefix than a wrong one — but you can no longer read that logic. This unit gives you a way to extract the answer from the checker's *behavior* instead of its *source*.

**One-sentence refreshers on what you already have:**

- ch06.it01 (Targeted Breakpoints and Watchpoints): you can already stop a program at a chosen address or on a memory access and inspect registers when it hits.
- ch00.it05 (Writing a Byte-Level Solver in Python, Unaided): you've already written, from a blank file, a Python loop that tries every byte value against a validity test and keeps the one that passes.

This unit combines both: the "validity test" is no longer a clean predicate you can read off a register — it's a number that has to be *measured*.

> [!question] Entry Prediction  
> A checker reads a 20-byte key, compares it one character at a time, and calls `exit()` the instant a character is wrong. You can't find a usable `cmp` to break on (it's buried in inlined, repeated code). Someone on your team suggests: "just wrap the binary in `time` and try every character — the version that takes longest to run is the one that got further before exiting." You try it. What happens?
>
> > [!check]- Answer & Why  
> > It mostly doesn't work. `time`'s wall-clock measurement is dominated by things that have nothing to do with the checker: process creation overhead, scheduler jitter from whatever else is running on the machine, page-cache warm-up on the first run of a binary, and CPU frequency scaling. For a checker whose "do one more character right" cost is a few hundred extra instructions — a few hundred *nanoseconds* — that signal is far smaller than the noise floor of `fork`+`exec`+process teardown, which is milliseconds. You'll see the "right" character's time jump around run to run, sometimes beaten by a wrong character that happened to get scheduled generously.
> >
> > This is exactly what happened to the team that first solved the RECon 2015 crackme1 challenge referenced below: they spent time trying to get a reliable way to measure a program's execution time before settling on a different approach. Wall-clock time is the wrong oracle. The right oracle is a *count*, not a *duration* — specifically, a count of CPU instructions, which doesn't care how busy the rest of the machine is. [dustri](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

### Conceptual Why + Worked Example

#### Why instruction count works as an oracle

Picture the checker as a loop (you've seen this shape since ch03.it03: compare, branch, loop back-edge):

```mermaid
flowchart TD
    A[i = 0] --> B{input byte i
correct?}
    B -- "no" --> F[call exit
program ends HERE]
    B -- "yes" --> C[run transform / bookkeeping
for position i]
    C --> D{i == length - 1?}
    D -- "no" --> E[i = i + 1] --> B
    D -- "yes" --> G[print success]
```

Every pass through the loop body before the exit costs a roughly fixed number of instructions. If position *i* is wrong, the program executes the instructions for positions `0..i-1` plus a handful to call `exit`, and then it's gone. If position *i* is right, it executes all of that *plus* another full pass through the loop. So: **the total instruction count the program executes is a monotonically increasing function of how many leading characters of your guess are correct.** You don't need to know what the loop body does. You only need to count how many instructions ran before the process died.

#### Why this doesn't blow up combinatorially

This is the point to directly confront the misconception that brute force is "always infeasible." A full brute force over a 20-character printable-ASCII key is $94^{20}$ guesses — astronomically infeasible. But the oracle lets you brute-force **one position at a time**: fix the confirmed prefix, try each of ~94 printable characters for the next position, keep the one that maximizes the count, move on. That's $94 \times 20 = 1880$ tries in the worst case for a 20-character key — linear, not exponential. A documented real case puts this concretely: a 37-character flag checked against roughly 95 printable characters needed only about 3,500 total executions to recover — fast enough to feel instant. The oracle is what converts an exponential search into a linear one; that's the whole trick. [ctftime](https://ctftime.org/writeup/40689)

#### Worked example: the RECon 2015 `crackme1` triage

The real binary here is `crackme1`, released at the end of Christopher Domas's 2015 REcon talk on his M/o/Vfuscator — a compiler that emits programs built almost entirely out of `mov` instructions, specifically to make static reading miserable. It was solved and written up publicly by security researcher Julien Voisin (dustri.org), and the archived binary and write-up are still available from his blog.

Static triage (the kind you already do with `readelf`/`objdump`/`strings`) on this binary turns up something odd: its import list contains printf, fgets, exit, and sigaction — and nothing else. That's a strong signal before you've read a single instruction of logic: [dustri](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

- `fgets` / `printf` instead of raw `read`/`write` → ordinary stdio, nothing weird on the I/O side.
- `sigaction` with no obvious signal-handling need → this is almost certainly how the obfuscated "big loop" of mov-only code drives its own control flow, since mov alone can't branch. [dustri](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)
- `exit` called from inside what looks like VM dispatch code → this is the side channel: a clean way for the program to stop early, meaning it isn't running the same amount of code on every wrong guess. [dustri](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

That third bullet is the whole insight. You don't need to crack the mov-only VM to use it.

#### The oracle, two ways

**Way 1 — hardware instruction counter (`perf`), when you have it.** The original solve used the kernel's performance-monitoring counters through `perf stat`, which count real executed instructions with no stepping overhead at all:

```
# Debian 12 (bookworm) / Kali, package linux-perf (or linux-perf-6.1 depending on kernel)
$ perf stat -x, -e instructions:u ./crackme1 <<< "flag{lorem_ipsum}"
```

Running this against a guess reports an exact user-space instruction count on its stderr/CSV output. Their Python driver tried every printable character at each position and kept whichever one produced the highest count, exactly the "per-position brute force" shape above. [dustri](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

**Label, per the rule about hardware/licensed tools:** `perf stat -e instructions:u` needs the `perf_event_open` syscall, which Docker's default seccomp profile blocks unless the container runs with `--privileged` or `--cap-add=SYS_ADMIN`/`--cap-add=PERFMON` *and* the host's `/proc/sys/kernel/perf_event_paranoid` allows it for a non-root user. In a shared CTF container you frequently won't have this. **Free, always-available equivalent: GDB**, which only needs `ptrace`, almost always permitted.

**Way 2 — raw instruction stepping with gdb's Python API (this unit's new tool).** This is the generalizable template you can run anywhere GDB runs, because it counts instructions by literally stepping through them:

```python
# count_instructions.py — Debian 12, gdb 13.1-3 (built against libpython3.11)
# Usage: gdb -batch -q -x count_instructions.py ./target

import gdb

_exited = {"done": False}
gdb.events.exited.connect(lambda ev: _exited.__setitem__("done", True))

def count_instructions(stdin_path):
    _exited["done"] = False
    gdb.execute(f"starti < {stdin_path}", to_string=True)
    n = 0
    while not _exited["done"]:
        gdb.execute("stepi", to_string=True)
        n += 1
    return n
```

`starti` stops the program at its very first instruction (before any libc startup code has a chance to run), with stdin already redirected from the file you pass in. From there, `stepi` executes exactly one machine instruction and returns control to the script — you're not relying on any particular breakpoint address, which is valuable precisely when (as here) static analysis hasn't given you one yet.

### Faded Example

The idea above — count instructions with the gdb Python API, maximize per position — is exactly what was published against a second real movfuscator crackme: SwampCTF 2019's **`future_fun`**, write-up by Ammar Askar, binary mirrored in the `guyinatuxedo/ctf` archive. Rather than stepping every instruction one by one (which, for a mov-only VM running millions of instructions, is punishingly slow — more on that in Boundary Conditions below), the published solution picks a single address inside the obfuscated VM's dispatch loop and counts how many times *execution revisits it* in one run. Revisits of a loop address are a cheap, countable proxy for "how many instructions ran," and GDB's breakpoint object gives you that count for free via `hit_count`.

Below is the structure of that script with four blanks. Fill them in, then check your answer.

```python
import gdb
import string

gdb.execute("file future_fun")
# (1) __________________________  # keep the inferior alive instead of
                                   # letting signals from the VM's
                                   # dispatch mechanism stop it

class LoopHit(gdb.Breakpoint):
    def stop(self):
        return False   # never actually halt execution — just count hits

bp = LoopHit("*0x805262f")   # address inside the VM dispatch loop
bp.ignore_count = 90000000

flag = ""
while not flag.endswith("}"):
    for ch in string.printable:
        # (2) __________________________  # reset the counter before each try

        candidate = flag + ch
        with open("flagfile", "w") as f:
            f.write(candidate + "\n")

        gdb.execute("r < flagfile > /dev/null")

        # (3) __________________________  # the decision: is this candidate
                                           # an improvement over the best
                                           # one seen so far at this position?
        if bp.hit_count > (len(candidate) + 1) * 1000:
            flag = candidate
            # (4) __________________________  # stop trying more characters
                                               # at this position
```

> [!question] Fill in blanks (1)–(4) before expanding.
>
> > [!check]- Answer & Why
> >
> > 1. `gdb.execute("handle SIGSEGV nostop noprint pass"); gdb.execute("handle SIGILL nostop noprint pass")` — the movfuscator's dispatch mechanism uses SIGSEGV/SIGILL handlers internally to implement calls and loops, so GDB must be told to pass these signals straight through instead of stopping on them, or the "VM" never actually runs.
> > 2. `bp.hit_count = 0` — each new candidate character needs its own fresh count; otherwise hits from the previous (confirmed-correct) run leak into this one and the comparison is meaningless.
> > 3. Nothing to fill — the `if` line is given as written in the skeleton. The *why* is the whole unit: `bp.hit_count` grows with how much of the input matched before the VM bailed, so a jump well above the previous confirmed length means this character extended the correct prefix. A threshold scaled to the candidate's length (rather than a fixed number) keeps the test meaningful as the flag gets longer.
> > 4. `break` — out of the `for ch in string.printable` loop, so the outer `while` starts the next position with the newly confirmed, longer flag.
> >
> > Running this against the real binary recovers the flag flag{g00d_th1ng5_f0r_w41ting} character by character, confirming correct prefixes like g00d along the way before the next wrong guess is detected. [SwampCTF 2019 Future Fun (Reverse) Writeup +2](https://blog.ammaraskar.com/swampctf-future)

### Boundary Conditions & Failure Modes

| Signal you'll see | What's actually happening | What to do |
| --- | --- | --- |
| Counts are identical across several distinct runs of the *same* candidate | ASLR is re-randomizing addresses each run, and/or a background process is stealing cycles mid-measurement | Disable ASLR for the session: `echo 0 > /proc/sys/kernel/randomize_va_space` (needs root) or wrap the target with `setarch $(uname -m) -R ./target`. Re-run the same candidate 2–3 times before trusting a count. |
| Count keeps climbing even past where you're fairly sure the flag ends | Noise, not signal — the "stop and re-triage" trigger from the Target Mental Model | Periodically stop the automated search and run the candidate *interactively* against the live binary to get a ground-truth verdict, rather than trusting the oracle indefinitely. |
| No count differences at all, for any character, at any position | The checker uses a **constant-time compare**: it touches every byte and does the same work regardless of correctness, specifically to defeat this technique | The oracle has nothing to measure. Fall back to static/dynamic reading of the comparison logic itself (ch05/ch06.it01 territory) — this procedure cannot recover the answer here. |
| `stepi`-based counting takes minutes per candidate | Raw single-instruction stepping doesn't scale once the checker (or its obfuscation) runs into the millions of instructions | Switch to a loop-address hit-count (Faded Example above) or, if available, `perf`'s hardware counter — both read the same signal without executing one Python round-trip per machine instruction. |

The "noise past the true boundary" row above is not hypothetical — it is exactly what happened in the RECon 2015 solve: the automated search kept extending the candidate past {recon2016} before being interrupted, while a direct interactive run showed the program already printing its success message for just {recon2016} entered on its own. This is reported here as the real, slightly ambiguous data it is [Unverified beyond what the source shows] — not a fabricated clean ending — precisely so you recognize what a genuine oracle-noise situation looks like on your own screen, rather than only in a sanitized textbook example. [dustri](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> A separate, real solve (PlaidCTF 2012, the challenge "simple" — a 112-byte custom VM) published its raw per-character counts while brute-forcing the last character of the key `l3ss_1s_m0r3`:
>
> 
>
```
trying key 'l3ss_1s_m0r3z'... 12309
trying key 'l3ss_1s_m0r3_'... 12309
trying key 'l3ss_1s_m0r3-'... 12309
trying key 'l3ss_1s_m0r3!'... 14559
trying key 'l3ss_1s_m0r30'... 12309
trying key 'l3ss_1s_m0r31'... 12309
trying key 'l3ss_1s_m0r32'... 12309
```
>
> Which character is correct, and what in the data tells you that — and what in the data tells you it's probably also the *last* character of the flag?
>
> > [!check]- Answer & Why  
> > `!` is correct: it produces a count of 14559 against 12309 for every other candidate tried at that position — a clear jump, exactly the oracle signature this unit is built around. That it's the *last* character is a secondary inference, not something the count alone proves: in a flag-format challenge you'd next try extending past it and expect counts to flatten out (no further jump for any candidate), which is weaker evidence than a jump but is the natural stopping signal when there's no closing brace to watch for. The published write-up in fact stopped here and confirmed the complete key directly against the live binary, which printed it back successfully. [epita](https://blog.lse.epita.fr/2020/04/11/2012-04-30-plaidctf-2012-simple-writeup.html)[epita](https://blog.lse.epita.fr/2020/04/11/2012-04-30-plaidctf-2012-simple-writeup.html)

> [!question] Transfer: a case where you should *not* reach for this unit's technique  
> picoCTF 2021's "Easy as GDB" is a stripped, 32-bit, PIE ELF binary that checks a flag one byte at a time and exits on mismatch — on the surface, the same shape as everything in this unit. Its real solve sets a GDB breakpoint at the comparison address and reads al and dl directly at that point, for each position, rather than brute-forcing candidate characters at all. Why does that solve skip the oracle entirely, and when would you make the same call?  
> [github](https://0xk4n3ki.github.io/posts/gdb-picoCTF)
>
> > [!check]- Answer & Why  
> > The oracle (counting instructions/hits across many guessed characters) is a workaround for when you **can't read the comparison itself** — it's obfuscated, inlined, or otherwise opaque. "Easy as GDB" is *not* obfuscated: it's an ordinary, un-obscured byte compare, and a single breakpoint sitting right at that `cmp` lets you read the expected byte straight out of a register, once per position, with zero brute forcing. That's strictly less work: one run per position instead of up to ~94.
> >
> > The recognition rule: **if a breakpoint can show you the expected value directly, read it — only reach for the instruction-count oracle when the check itself resists being read**, as with the mov-only VM in this unit's worked examples. Confusing these two is the single most common wasted-effort mistake in this chapter: don't brute-force what you can simply look at.

### Retention Anchors

- **Trigger:** an early-exit, char-by-char checker where you *cannot* find or read a usable comparison (stripped, inlined, obfuscated, or VM-based) → reach for an execution-count oracle. If you *can* read the comparison directly at a breakpoint, do that instead — it's cheaper and this unit's technique is unnecessary there.
- **Invariant:** for a correctly early-exiting checker, instructions executed (or a chosen loop address's hit count) grows monotonically with the length of the correct prefix. This is what turns an exponential whole-flag search into a linear per-position one.
- **Never use wall-clock time as the oracle.** `time ./target` is swamped by process-start and scheduling noise long before the checker's per-character cost is visible. Count instructions (or a proxy for them), don't time them.
- **`perf stat -e instructions:u`** is the exact, zero-overhead way to get this count, when `perf_event_open` is actually available in your container (it frequently isn't, by default, under Docker). **`gdb -batch -x script.py` with the Python API** (`starti`, `stepi`, `gdb.events.exited`, or a hit-counting `gdb.Breakpoint`) is the portable fallback that only needs `ptrace`.
- **Error trap:** stale counts across identical runs mean ASLR or system noise, not a flat signal — disable ASLR and re-measure before concluding a character is wrong. A count that seems to climb forever past where you expect the flag to end is the same symptom in reverse — re-verify against the live binary rather than trusting the automation indefinitely.
- **Hard stop:** a constant-time comparison defeats this entire family of techniques outright — there's no information to measure. Recognize that failure mode quickly (identical counts for every character at every position) and switch back to static/structural analysis rather than burning your timebox on a dead approach.
