## The RE Triage Protocol and Timebox Rules

> [!warning] Provenance and verification  
> Every command below is real and runnable on `debian:12`. This unit was written **without executing them**, so I describe the *signal* each command should produce instead of pasting output. Capture your own output and compare it to the signal. Where a fact comes from public documentation rather than a run, it is labelled `[Unverified]` until you reproduce it.  
> **Hazard:** an unseen binary is untrusted code. Run it only inside the throwaway container below, with networking off.

### Advance Organizer

**Where this fits.** Chapters 1–8 gave you tools: `file`, `strings`, `ltrace`, `strace`, gdb, Ghidra, solvers, unpackers and bytecode decompilers. This capstone unit teaches you to choose among them under a clock.

**The problem it solves.** In a jeopardy CTF (a contest with many independent challenges worth points), the usual loss is time spent on the wrong technique, not a missing skill. This unit gives you three tools:

1. **A first-10-minutes decision tree** keyed on what the artifact shows you.
2. **A stop-and-re-triage condition** for each technique. *Re-triage* means redoing the quick classification because new evidence arrived.
3. **A rule for the endgame:** reimplement the check, bypass it, or abandon the challenge.

**Refreshers.**

- ch08.it04: a toy VM runs bytecode through a dispatch loop, so you trace the VM's instructions, not the host CPU's.
- ch06.it04: anti-debugging checks such as `ptrace(PTRACE_TRACEME)` and timing reads change behaviour when you watch.
- ch05.it04: a decompiler produces a hypothesis about the code, which you must confirm against a trace.

**Unit timebox:** 45 minutes (about 20 reading, 25 on the exit checks).

> [!question] Entry Prediction  
> You get an unseen 64-bit Linux ELF (the Linux executable format) with 45 minutes. It is dynamically linked and not stripped. It reads a line from stdin and prints "Access granted" or "Access denied". Before reading further, commit to your first three commands, in order, and your first stop condition (what would make you abandon your first tool).
>
> > [!check]- Answer & Why  
> > Expected: `file` (plus `sha256sum`), then `strings -n 6`, then `ltrace` with a test input. Stop condition: no comparison call appears with your input in it.  
> > Why: each command costs seconds and each narrows the next choice. Many novices pick Ghidra or gdb first because they feel "serious". That is the misconception this unit corrects. The costs are measured in minutes, so the cheapest oracle goes first.

### Intuition to Formalism (Concreteness Fading)

#### Concrete: one artifact, two ways to spend an afternoon

The artifact is the **IOLI crackme0x00**. It is a small public teaching crackme set, mirrored in many places and not tied to any live contest. Download it from an archive you trust and record its hash yourself (`sha256sum`). This unit asserts no hash.

Set up the tools once, with network on:

```dockerfile
# Dockerfile — base image: debian:12 (bookworm)
FROM debian:12
RUN dpkg --add-architecture i386 && apt-get update \
 && apt-get install -y --no-install-recommends \
    file binutils ltrace strace gdb xxd upx-ucl libc6:i386 \
 && rm -rf /var/lib/apt/lists/*
```

```bash
docker build -t re-triage .
docker run --rm -it --network none \
  --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  -v "$PWD/chal:/chal:ro" re-triage bash
dpkg -s ltrace gdb upx-ucl | grep -E '^(Package|Version)'   # record versions
```

`libc6:i386` is there because the IOLI binaries are 32-bit. `SYS_PTRACE` is needed because `ltrace`, `strace` and `gdb` all use the kernel's process-tracing call, `ptrace`.

**Path A, the tempting one.** Open Ghidra, auto-analyse, find `main`, read pseudo-C, work out the password check. For a novice this is realistically 30–120 minutes.

**Path B, the triage one.**

```bash
cd /chal
file ./crackme0x00 && sha256sum ./crackme0x00     # 30 s
strings -n 6 ./crackme0x00 | head -40             # 1 min
echo test | ltrace ./crackme0x00 2>&1 | head -30  # 1 min; ltrace prints to stderr
```

Signal to look for: a line shaped like `strcmp("test", "<some string>")` with a non-zero result. The first argument is your input and the second is the expected value, both in the clear. Widely documented, `[Unverified until you run it]`: the expected string for this binary is `250381`. Feed it back in and check with `echo $?` and the printed verdict.

#### Representational: the trace explains why `ltrace` sees the secret

The snippet below is **schematic**, built to teach the shape. It is not a capture from any binary. It is the 64-bit form of what the 32-bit IOLI binary does with stack arguments.

| Line | Meaning |
| --- | --- |
| `lea rdi, [rbp-0x20]` | `rdi` (argument 1) = address of the input buffer, a local slot at `rbp-0x20` |
| `lea rsi, [rip+0x...]` | `rsi` (argument 2) = address of the expected string in `.rodata` |
| `call strcmp@plt` | calls the library comparison through the PLT (procedure linkage table: the stub the dynamic linker fills in) |
| `test eax, eax` | `eax` holds the return value, 0 if equal; `test` sets ZF from it |
| `jne fail` | the verdict branch: non-zero means mismatch |

`ltrace` places a breakpoint on that PLT stub and prints `rdi` and `rsi` as strings. It reads your two operands for you, so the decompiler is not needed.

#### Abstract: the invariant

> **Rule 1 (cost ordering):** run techniques in order of increasing cost, and let each result select the next. A tool earns its place by what the artifact's signals say, not by how powerful it is.  
> **Rule 2 (every procedure has an exit):** each technique carries a condition that, when true, sends you back to triage.

#### The first-10-minutes decision tree

```mermaid
flowchart TD
  A["0-2 min: file, sha256sum, ls -l"] --> B{"file says?"}
  B -->|"Java class / Python bytecode / .NET"| C["Bytecode path: javap+CFR, python dis, ILSpy. Stop if VM dispatch loop -> log opcode trace"]
  B -->|"ELF or PE, native code"| D["2-5 min: strings -n 6"]
  D --> E{"Signals?"}
  E -->|"UPX! marker, few imports, odd section names"| F["Packed: upx -d. If refused, break after stub, dump memory"]
  E -->|"Message strings and strcmp/memcmp imports"| G["5-8 min: ltrace + strace with test input"]
  E -->|"No message strings, secret decoded at runtime"| H["gdb: break after decode loop, x/s the buffer"]
  G --> I{"ltrace result?"}
  I -->|"Compare args in the clear"| J["Reimplement: the flag is the input or is derived trivially"]
  I -->|"ptrace returns -1 or timing flags"| K["Anti-debug: bypass via catch syscall ptrace or LD_PRELOAD, then rerun G"]
  I -->|"Nothing useful (static binary, custom loop)"| L["Ghidra xref from verdict string, then gdb trace"]
  L --> M{"Check is invertible or solvable?"}
  M -->|"XOR/add/rotate/table, or small constraints"| J
  M -->|"Hash or large nonlinear state, no oracle"| N["Park the challenge"]
```

### First-Principles Mechanism & Misconceptions

**Why cost ordering works.** Every technique costs two things: setup time and the chance of a dead end. Cheap tools answer a binary question ("is the secret visible?") in seconds. Expensive tools answer broad questions ("what does all of this code do?") in hours. You want the narrow answer first, because a *yes* skips the expensive step entirely.

**Why each technique needs a stop condition.** Without one, a failed tool still looks like progress. You keep reading pseudo-C and each function seems nearly meaningful. A stop condition is a pre-committed observation, made while calm, that says "this path is dead".

> [!question] Misconception Refutation: Predict → Refute → Repair  
> **Predict.** Someone says: "Ghidra shows everything, so using it first can't lose anything." Predict what goes wrong on the IOLI crackme0x00 path.
>
> > [!check]- Answer & Why  
> > **Refute.** It loses time, not information. On this binary, `ltrace` (about 1 minute) already prints the expected string. The decompiler would show the same string after analysis and reading, plus type and size noise you then have to distrust (ch05.it04).  
> > **The failed hypothesis.** "The password is computed, so I must read the code." The evidence that kills it is a single `ltrace` line with both `strcmp` operands in the clear.  
> > **Repair.** Order by cost and let the artifact choose the next tool. A powerful tool belongs *after* the cheap oracles have failed. This is the failed path of spending two hours in a decompiler on a binary `ltrace` solves in 30 seconds.

**Boundary conditions where the cheap tool fails:**

- **Statically linked binary:** `ltrace` hooks the PLT, and a static binary has none, so it prints almost nothing. A silent `ltrace` here is not evidence of "no check", only of a blind tool.
- **Custom compare loop:** a hand-written per-byte loop never calls `strcmp`. Move to gdb or Ghidra.
- **Anti-debug:** `ltrace` and `strace` use `ptrace`, so a `PTRACE_TRACEME` self-check fails under them (ch06.it04). Look for `ptrace(...)` returning `-1` in `strace`.

#### Per-technique stop-and-re-triage conditions

Timeboxes are for a novice and are upper bounds.

| Technique | Fires on | Timebox | Stop and re-triage if |
| --- | --- | --- | --- |
| `strings -n 6` | any native binary | 3 min | very few strings, a `UPX!` marker, or no message strings |
| `ltrace` | dynamic ELF with compare imports | 5 min | no input-derived compare after 2 different inputs; binary is static; `ptrace` fails |
| `strace` | any ELF | 3 min | no `read` of your input (it uses a file or argv) |
| `upx -d` | UPX markers | 10 min | `upx -d` refuses (header modified) → manual unpack |
| gdb break at compare | stripped or custom loop | 15 min | expected bytes only appear after a decode loop → break after it |
| Ghidra xref | message strings present | 20 min | no xref to the string, or the decompiler contradicts your trace → trust the trace |
| bytecode tool | `file` names a runtime | 10 min | names are obfuscated or a dispatch loop appears → log the opcode trace |
| solver (BitVec model) | tedious but invertible check | 20 min | model includes a hash or nonlinear state → stop |
| bypass (patch/`LD_PRELOAD`) | anti-debug, or flag printed on success | 10 min | the flag is derived from your input, so a bypass won't produce it |

#### Choosing: reimplement, bypass or abandon

| Choose | When | Why |
| --- | --- | --- |
| **Reimplement** | the flag *is* the input that passes, or is derived invertibly from it | you need the correct input value, and writing the inverse and checking it against the binary proves it |
| **Bypass** | the program prints or decrypts the flag itself once past a gate (anti-debug, a date check) | patching the gate costs less than inverting what follows |
| **Abandon (park)** | the only route is a hash or large nonlinear state with no oracle, or you've spent 2× a technique's timebox with no new evidence | in jeopardy, an unsolved challenge costs only time; sinking more in is the loss |

> [!example] Worked decision: bypass versus reimplement  
> A bypass that flips `jz` to `jnz` gets you "Access granted". If the flag was the password you typed, you still don't have it, because the patched binary accepts *any* input. Bypass only wins when success *prints* the flag.

### Contrasting Cases

| Case | Signals | Next tool | Alternative rejected, and why |
| --- | --- | --- | --- |
| **A. IOLI crackme0x00** (public crackme set) | dynamic 32-bit ELF, message strings, `strcmp` import | `ltrace` | Ghidra first: costs 30+ min to learn what 1 min gives |
| **B. UPX-packed sample** (reproduce: `cp /bin/true /tmp/p && upx /tmp/p` in the container) | `strings` shows the UPX marker text; few imports | `upx -d`, then re-triage | `ltrace` on the packed file: it sees the stub's calls, not the real program (ch08.it01) |
| **C. ptrace self-check** (ch06.it04 pattern) | `strace` shows `ptrace(PTRACE_TRACEME)` returning `-1 EPERM` | bypass the check (`catch syscall ptrace` in gdb, or `LD_PRELOAD`), then retry the oracle | reading the whole binary: the check is one syscall, found in seconds from the trace |
| **D. Bytecode** (`file` says compiled Java class or Python byte-compiled) | runtime named in `file` output | `javap`+CFR, `python dis` | native-code gdb: you'd trace the VM, not the program (ch08.it04) |
| **Non-example** | **statically linked** stripped ELF | `ltrace` gives nothing | the right tool under the wrong precondition. Re-triage to gdb with `catch syscall read` |

> [!question] Failed-path check  
> In Case C, the learner ran `ltrace` and got an early "debugger detected" exit. They concluded the binary is "too protected" and parked it. What did they misread?
>
> > [!check]- Answer & Why  
> > They treated a **tool failure** as **artifact difficulty**. The exit is the anti-debug check firing, and it is the cheapest piece of the challenge to defeat. Re-triage means asking "which of my tools did the binary notice?" rather than "is this too hard?".

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Without looking back, state Rule 1 and say why a silent `ltrace` on a static binary does not mean "no comparison exists".
>
> > [!check]- Answer & Why  
> > Rule 1: order techniques by increasing cost, and let each result choose the next. `ltrace` works by hooking calls routed through the PLT. A static binary has no PLT entries, so nothing triggers the hook. The silence reflects the tool's blind spot, not the artifact's behaviour.

> [!question] 2. Discrimination: five signal profiles  
> These profiles are *archetypes* built from the signals above, not captures. For each, name the next tool, a stop condition, and one alternative you reject.
>
> 1. `file`: dynamic ELF, not stripped. `strings`: "Enter key:", "OK", "Wrong". `ltrace`: `strcmp(<input>, <string>)`.
> 2. `file`: statically linked, stripped. `strings`: very few strings, one containing UPX text.
> 3. `file`: dynamic ELF. `ltrace`: exits at once. `strace`: `ptrace(PTRACE_TRACEME)` returning `-1`.
> 4. `file`: "compiled Java class data".
> 5. `file`: dynamic ELF. `strings` shows "Correct!". `ltrace` shows only `fgets` and `puts`, no compare call.
>
> > [!check]- Answer & Why
> >
> > 1. `ltrace` already did it, so reimplement/enter the string. Reject Ghidra: the secret is visible. Stop if the string fails (then check for a transform on your input first).
> > 2. `upx -d`; stop if it refuses, then manual unpack by dumping after the stub. Reject `ltrace`: it sees the stub only.
> > 3. Bypass `ptrace` (`catch syscall ptrace`, set `rax`), then rerun `ltrace`. Stop if timing checks flag single-stepping. Reject full static reading: it's one syscall.
> > 4. `javap`/CFR decompile (free). Stop if names are obfuscated or a dispatch loop appears, then log the opcode trace. Reject native gdb: you'd trace the JVM.
> > 5. A custom compare loop. Take the xref from "Correct!" up to the verdict branch, then trace in gdb. Reject more `ltrace`: it has no compare call to show. Stop if the xref list is empty (the string is built at runtime), then break after the decode loop.

> [!question] 3. Novel transfer  
> A new unseen ELF is dynamic, and `ltrace` shows `memcmp(<your 8 bytes>, <8 bytes>, 8)` where the second operand does not match anything in `strings`. Which tool is next, and does your plan reimplement or bypass?
>
> > [!check]- Answer & Why  
> > `ltrace` printed the expected bytes (shown escaped), so you already hold the comparand. `strings` misses them because they aren't printable text. Next: check whether they are the answer directly or the *output* of a per-byte transform on the input. If the bytes are exactly what you must type, reimplement. If the expected array differs from the printed verdict logic, break just before the compare and read both with `x/8xb`. Don't open the decompiler yet.

> [!question] 4. Spiral link (ch06.it04 and ch01.it03)  
> Why does `strace` show a different `ptrace` result from running the binary without it, and what does that imply for your triage order?
>
> > [!check]- Answer & Why  
> > A process can be traced by only one tracer. `strace` is that tracer, so a `PTRACE_TRACEME` call inside the binary fails with `-1`. Your *own triage tools* can trip anti-debug checks. Run the binary once with no tracer to see its true behaviour before you read a traced failure as "the check is hard".

### Retention Anchors

- **Primitive:** triage ordering = cost ascending (`file` → `strings` → `ltrace`/`strace` → gdb/Ghidra → solver).
- **Causal edge:** artifact signals → technique → result → either the next technique or re-triage.
- **Causal edge:** a tool's blind spot (static binary, packed stub, tracer collision) yields silence, and silence is not evidence.
- **Primitive:** reimplement when the flag is the input; bypass when success prints the flag; abandon when a hash or no oracle remains, or 2× timebox passes with no new evidence.
- **Refuted misconception:** "the most powerful tool first is safest." The cheap oracle first is the faster path, as with `ltrace` solving crackme0x00 in about a minute against hours of decompiler reading.
- **Next:** ch09.it02, a guided capstone run on a retired binary.
