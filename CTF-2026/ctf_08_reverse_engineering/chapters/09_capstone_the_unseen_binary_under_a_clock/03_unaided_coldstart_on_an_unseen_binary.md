## Unaided Cold-Start on an Unseen Binary

### Advance Organizer

**Goal.** You get a binary you have never seen and no prompts. Within 3 hours you reconstruct its flag-checking logic well enough to reimplement the check or bypass it. Then you write a post-mortem that says where the time went.

**Refresher (ch09.it02).** You ran the full pipeline (identify, interrogate, trace, slice, invert, reimplement) on a retired binary while a guide prompted each step. Here every prompt is removed.

**When this applies.** The artifact's provenance is unknown, the verdict logic is hidden, and a clock is running.

**New ideas (three):**

1. Unassisted end-to-end execution.
2. The post-mortem.
3. The evidence-based write-up of the check's behaviour.

Everything else is reused. The timebox rules come from ch09.it01, and the pipeline comes from ch09.it02.

**Rules of the run.**

- Allowed: your own notebook, man pages, tool documentation, and your earlier units.
- Not allowed: public writeups of the held-out binary, and anyone's help.
- The sealed hint ladder stays sealed until the hard stop. Its stages are artifact-type hint, then method hint, then answer.
- Clock: **3:00 hard stop.** The post-mortem (about 30 more minutes) is written either way.

> [!warning] Provenance of this unit  
> I did not execute any command below while preparing it. I therefore print **no** tool output. Each command block names its base image and packages, and says "Observed output: yours to record". The only facts about the worked-example binary come from public writeups, cited where used. Anything I derived myself is tagged `[Inference]`.

> [!question] Entry Prediction  
> You have a never-seen 64-bit Linux executable that reads a flag from stdin. Your last three wins came from `strings` and `ltrace`. Predict three things:  
> (a) what your first 15 minutes should produce;  
> (b) what happens if you skip straight to `ltrace` because "it looks like a crackme";  
> (c) at 2:55 you have three killed hypotheses and no flag. Did the method fail?

> [!check]- Answer & Why  
> (a) The first 15 minutes produce a **classification** and a **dated notebook**, not a flag. The classification covers file type, stripped or not, linked how, whether packing signals are present, and the input channel. Every later choice depends on it, which is the "triage fork" you already know.  
> (b) On this kind of binary the shortcut is a trap. If the program checks one character at a time through a function and never does a whole-string compare, `ltrace` has no `strcmp` to show. Without a stop condition, the next hour goes to re-running the same oracle. This is the "looked familiar" failure path.  
> (c) No. The method's outputs are *evidence-backed eliminations* and a *write-up*. Three hypotheses killed with logged evidence is a successful run of the method, and it is exactly what the post-mortem consumes. Failing to finish measures the binary, your speed, or your triage. It does not measure whether the method works.

---

### Conceptual Why + Worked Example

#### Why the protocol works

Three artifacts make an unaided run reliable:

- **The clock** forces a re-triage at fixed checkpoints, so one bad idea cannot eat the afternoon.
- **The notebook** stores a *prediction* before each test. A test that confirms nothing then still kills something.
- **Evidence IDs** (E1, E2, …) tie every later claim in the write-up to something you observed.

```mermaid
flowchart TD
  A["Clock starts: hash the file, mount read-only"] --> B["Triage: file, readelf -S, strings, ltrace, strace"]
  B --> C{"Artifact class?"}
  C -->|"native ELF"| D["Find the verdict branch"]
  C -->|"bytecode"| E["Per-runtime decompiler"]
  C -->|"packed or runtime-built secret"| F["Unpack or dump after the decode"]
  D --> G["Annotated trace, then slice back to the input buffer"]
  E --> G
  F --> G
  G --> H["Write hypothesis + a prediction in the notebook"]
  H --> I["Cheapest test"]
  I -->|"prediction holds"| J["Invert or patch, then differential test"]
  I -->|"prediction fails"| K["Log killed hypothesis + evidence"]
  K --> H
  J --> L["Clock checkpoint: reimplement, bypass, or abandon"]
  L --> M["Post-mortem written either way"]
```

#### Setup (do this before the clock starts)

**Base image:** `debian:bookworm` (Debian 12). **Packages:** `binutils file gdb ltrace strace xxd python3`; `upx-ucl` and `python3-z3` are optional. Ghidra runs on your host (free, Apache-2.0, needs JDK 17+, pin 11.x).

```dockerfile
FROM debian:bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
    binutils file gdb ltrace strace xxd python3 python3-z3 upx-ucl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
```

```bash
docker build -t re-cold .
docker run --rm -it --network none --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  -v "$PWD/chal:/chal:ro" re-cold bash
# inside: work on a copy; the mount stays read-only
mkdir /work && cp /chal/* /work/ && cd /work && chmod +x ./*
sha256sum /chal/*
dpkg-query -W gdb binutils ltrace strace file xxd python3
```

Observed output: yours to record as E0 (digest and package versions). `--network none` keeps an unknown binary off the network. The two `docker run` flags let gdb attach to a process inside the container. Without them gdb commonly warns that it cannot disable address randomization.

#### Worked example: CSAW Quals 2019 `beleaf` (retired)

A public archive lists this as a 50-point task tagged *reverse* in CSAW CTF Qualification Round 2019. A study blog links the source at github.com/osirislab/CSAW-CTF-2019-Quals, under rev/beleaf. This is **not** your held-out binary. It shows the run you will do unaided, with the decisions visible. [ctftime](https://ctftime.org/task/9208)[github](https://sigchill.github.io/study_blog/ctfs/beleaf-csaw19-ctf)

**Step 1: Triage (target 0:00–0:15).** Run these in the container.

```bash
file beleaf
readelf -S beleaf | head -40
strings -n 6 beleaf | head -60
ltrace ./beleaf < /dev/null ; echo $?
strace -f ./beleaf < /dev/null 2>&1 | tail -20
```

Observed output: yours to record as E1–E5. **Before running, write predictions.** Here are mine, each with its source:

- **P1:** ELF with a low address range. Both public walkthroughs quote addresses like `0x8e0` and `0x201020`, which is what an unrelocated PIE image looks like `[Inference]`.
- **P2:** Imports include `puts`, `strlen`, a stdin reader, and `exit`, matching what the address walkthrough describes (strlen, a compare loop, puts of Incorrect!, exit). [ctftime](https://ctftime.org/writeup/16550)
- **P3:** Helper functions are unnamed. A writeup calls the checker `sub_7fa`, an auto-generated name, so the binary is probably stripped `[Inference]`. Expect `break main` to fail and file addresses to be needed. [ctftime](https://ctftime.org/writeup/16549)
- **P4:** No readable flag in `strings`. The lookup table is described as an array of 4-byte integers (`int32_t bst[300]`). ASCII values stored in 4 bytes, little-endian, leave three NUL bytes between letters, so `strings -n` cannot see them `[Inference]`. [ctftime](https://ctftime.org/writeup/16549)

*Rejected:* jumping to Ghidra without triage. You would not know whether P3 holds, so you could not tell a name you recovered from a name that was never there.

---

### Worked Example (continued): from verdict to reimplementation

**Step 2: Interrogate the verdict channel (target 0:15–0:30).** Run `./beleaf` with a wrong input, then `echo $?`. The public reconstruction has the failure path print "Incorrect!" and call exit(1), so predict status 1. The learner's own notes (E6) decide whether the *message* or the *status* is the verdict channel. [ctftime](https://ctftime.org/writeup/16550)

**Step 3: Anchor on the verdict (target 0:30–0:50).** Two equivalent routes are available. The Ghidra route is Defined Strings, then the xref of the failure message, then up to the deciding branch. The first writeup gives the message address as `puts(0xa7b)`. The gdb route follows. [github](https://cesena.github.io/2019/09/17/beleaf/)

**Base image:** `debian:bookworm`, `gdb`. Observed output: yours to record.

```bash
gdb -q ./beleaf
(gdb) set disassembly-flavor intel
(gdb) break puts
(gdb) run
#   type a wrong string; if the stop is not the verdict message, `continue`
(gdb) x/s $rdi
(gdb) x/gx $rsp
(gdb) info proc mappings
```

At the first instruction of `puts`, `rsp` points at the return address, which is where the failing `call` sits. Subtract the load base from `info proc mappings` and compare against the offsets in the table below. Allow a few bytes of difference, because the return address is *after* the call.

*Rejected:* reading from `_start` down to `main`. It works, but it takes about 20 minutes to reach a point the message xref reaches in two.

---

### Worked Example (continued): the annotated trace comes first

**Step 4: Annotate before you decompile (target 0:50–1:20).** The table pairs each address range with its meaning from a public walkthrough that was lifted by Binary Ninja. Its author warns that the ranges may not include every instruction of the described action. My predictions for the instruction shape are in the third column. Reproduce them with `objdump -d -M intel --start-address=0x8e0 --stop-address=0x9c0 beleaf` and edit them where the real instructions disagree. [ctftime](https://ctftime.org/writeup/16549)

| Offset range | Public-record meaning | Predicted instruction-level shape `[Inference]` |
| --- | --- | --- |
| `0x8e0..0x8ef` | the flag string is read from stdin into a stack buffer | a call to a stdin reader with `rdi`/`rsi` holding an address like `[rbp - N]`; after it returns, `x/s` on that slot shows what you typed |
| `0x8fb..0x912` | the length is taken with strlen and compared against 32 | `call strlen`, result in `rax` stored to a local slot, then `cmp …, 0x20`. `size_t` is unsigned, so expect `ja`/`jbe`, not `jg`/`jl`. A mismatch here is a finding |
| `0x92a`, `0x93e..0x94e` | counter `i` starts at 0; character `c = flag[i]` is loaded | a counter stored to a `[rbp - offset]` slot; a byte load at `[buffer + i]`. Sign- or zero-extension matters for high-bit characters |
| `0x950` | the checker is called on `c` | `c` in `edi`, result in `eax` |
| `0x955..0x97d` | the result is compared with `check_array[i]`, an array of 8-byte integers | an address of the form `[base + i*8]`, so the table's 8-byte element width shows up as a scale of 8 |
| `0x986..0x990`, `0x91b` | failure blocks: print "Incorrect!" then exit(1) | a call to `puts` and then a call to `exit` |
| `0x9b4` | the success message | the only `puts` reached when the loop finishes [ctftime.org +6](https://ctftime.org/writeup/16550) |

**Step 5: Only now, the decompiler.** Compare Ghidra's pseudo-C with your table and confirm that they agree. The first writeup records a typical error: the decompiler typed the table array wrongly, and the author had to re-parse it as 4-byte integers. This matches your annotation, which has an 8-byte array and a 4-byte one. When your trace and the decompiler disagree, the trace wins. [github](https://cesena.github.io/2019/09/17/beleaf/)

---

### Worked Example (continued): hypotheses, inversion, and the failed path

**Step 6: Slice back from the compare.** The left side of the compare depends on `flag[i]`, and the right side is constant data. If the left side can be inverted, you do not need the tree walk at all. You need only to know the function's *shape*: it walks an array, moving to `2i+1` when the character is smaller and `(i+1)*2` when larger, and returns the index where the character matched. That is a **table lookup**, so its inverse is a direct read: `flag[i] = table[expected[i]]`. It is an established kind of per-byte transform from earlier units. [github](https://cesena.github.io/2019/09/17/beleaf/)

**The failed path (the wrong hypothesis this unit corrects).** **H1: "the expected array is the flag under a per-byte XOR key."** One public writeup reports the first expected values as 1, 9, 11, 27 and states that value 1 corresponds to the letter 'f'. Assume the flag starts `flag{`. Only the 1 ↔ 'f' pairing is stated, and the rest is the hypothesis under test. Then: [github](https://sigchill.github.io/study_blog/ctfs/beleaf-csaw19-ctf)

| i | char | expected | char ⊕ expected |
| --- | --- | --- | --- |
| 0 | `f` = 0x66 | 0x01 | 0x67 |
| 1 | `l` = 0x6c | 0x09 | 0x65 |
| 2 | `a` = 0x61 | 0x0b | 0x6a |
| 3 | `g` = 0x67 | 0x1b | 0x7c |

A single XOR key would give one constant in the last column. It gives four different values, so H1 is dead. The first two rows kill it, which is under a minute of work once you have dumped four expected values. The same four values kill the other arithmetic guesses too (add a constant, index-dependent keys). That is the lesson, and the exit check asks you to do it yourself.

**Alternatives costed and rejected:**

| Option | Cost | Verdict |
| --- | --- | --- |
| Brute-force the whole input | $95^{33} \approx 10^{65}$ guesses | impossible by search-space size |
| Per-position oracle (count instructions per guess) | at most $33 \times 95 = 3135$ runs plus a gdb script | feasible, but about an hour of scripting for a novice; reading the loop is cheaper |
| Bypass (flip the verdict jump) | minutes | rejected. The program asks for the flag, so the task is to create an input (the flag) that prints "correct". A bypass changes the verdict without producing the string [github](https://cesena.github.io/2019/09/17/beleaf/) |

**Step 7: Reimplement and prove it.** Read the two arrays straight from the file. Take each array's section address and section offset from `readelf -S`, and compute `file_offset = vaddr - section_Addr + section_Off`. The writeup places the table at address `0x201020`. You must locate the expected array yourself. [ctftime](https://ctftime.org/writeup/16550)

**Base image:** `debian:bookworm`, `python3`. Observed output: yours to record.

```python
import struct, sys
elf = open(sys.argv[1], "rb").read()
bst_off, exp_off, n = (int(x, 0) for x in sys.argv[2:5])
exp = struct.unpack_from(f"<{n}q", elf, exp_off)               # 8-byte signed, little-endian
chars = [struct.unpack_from("<i", elf, bst_off + 4*j)[0] for j in exp]   # 4-byte table reads
print(bytes(chars))   # raises ValueError if any entry is -1 or > 255: a built-in sanity check
```

Then run differential tests. Feed the candidate with `printf '%s\n' "$CAND'' | ./beleaf`. Also feed mutants: flip one character at positions 0, 16 and 32, drop the last character, and append one. Record the verdict message and `echo $?` for each in the notebook.

**A source disagreement worth testing.** One writeup says the length gate is exactly 0x21 = 33. Another reconstructs it as `len > 0x20`. The "append one character" mutant is the experiment that separates them, and only the binary can settle it. Both sources cannot be trusted to the byte, so you test. [github](https://cesena.github.io/2019/09/17/beleaf/)[ctftime](https://ctftime.org/writeup/16550)

---

### Worked Example (continued): the model post-mortem

A post-mortem is a table, not an apology. Sketch for a run of this binary, where **target** times are my schedule rather than measurements:

| Block | Target | Actual | Technique chosen | Better choice? |
| --- | --- | --- | --- | --- |
| Triage | 0:15 | *(yours)* | five-command sweep | n/a |
| Verdict branch | 0:50 | *(yours)* | message xref | gdb `break puts` as a cross-check |
| Slice | 1:20 | *(yours)* | address-range table | n/a |
| Invert | 1:50 | *(yours)* | table read | the oracle: costlier |

| Hypothesis | Evidence that killed it | Minutes spent | Cheaper test that would have killed it |
| --- | --- | --- | --- |
| H1: XOR key on expected values | four differing key bytes (0x67, 0x65, 0x6a, 0x7c) | *(yours)* | two values and the flag-format prior |
| H0: `ltrace` will show the compare | no whole-string `strcmp` in the described loop `[Inference]; not run here` | *(yours)* | read the loop shape before choosing the oracle |

**Evidence-based write-up (skeleton).** Each sentence carries an evidence ID.

- Input arrives on stdin (E2).
- A length gate runs before the loop (E7).
- Each character goes through a lookup (E9).
- Each result is compared with an 8-byte constant array (E10).
- The first failure ends the program with status 1 (E6).
- My reimplementation agrees with the binary on N of N tests (E12).

---

### Faded Example

**Case: picoCTF 2022 "Fresh Java"** (retired; 200 points). Public record: a Java program run as `java KeygenMe`, which asks for a key and prints "Valid key" on success. One solver decompiled it to text, extracted the single-quoted characters, reversed their order, and verified with the program. [github](https://hhyleung.github.io/writeups/picoctf-2022-reverse)[github](https://hhyleung.github.io/writeups/picoctf-2022-reverse)

Steps 1 and 2 are given. You fill the rest.

1. **Triage signal.** `file` on the class file reports Java class data and `strings` shows readable method names `[Inference]`. Bytecode, not machine code: the trace is of the VM's instructions.
2. **Tool.** `javap -c` shows raw bytecode. CFR or jadx (free) give decompiled source, and decompilers are far more accurate on bytecode.
3. **Blank A.** What shape do you search the decompiled text for, and which shell tool extracts it?
4. **Blank B.** The extracted characters are in source order. What must you check before submitting?
5. **Blank C.** Name one wrong hypothesis carried over from native ELF triage, and the evidence that kills it quickly.
6. **Blank D.** What is your proof of understanding?

> [!question]  
> Fill blanks A–D in your own words before opening the answer.

> [!check]- Answer & Why  
> **A.** Look for character literals compared to key positions, and extract them with a pipeline of the kind the solver used (`grep` for the quote character, then `cut`). The structure of a keygen-style check is one comparison per key position, so literals are the data.  
> **B.** Check the *order*. Source order is not key order. The solver reversed the characters, so that ordering was a discovery and not an assumption. Verify by running `java KeygenMe` on your reconstruction and seeing the success message.  
> **C.** "`ltrace` the program to find a `strcmp`." You would see the JVM starting and many syscalls, while the check runs inside the VM and never as a visible libc compare `[Inference]`. The kill is a 2-minute run that shows no useful `strcmp` argument.  
> **D.** Differential testing: your key accepted, plus one-character mutants rejected, plus a length edge case.

---

### Boundary Conditions & Failure Modes

| Signal in your notebook | What it means | Re-triage to |
| --- | --- | --- |
| few imports, high-entropy section, odd section names | probably packed | `upx -d` if it is UPX; otherwise run to the original entry point and dump memory |
| no strings, empty xrefs for the messages | secret built or decoded at runtime | break after the decode loop, then `x/s` or dump |
| `strace` shows `ptrace(PTRACE_TRACEME)` failing under gdb | anti-debug check | `catch syscall ptrace` and set `rax`, or an `LD_PRELOAD` shim |
| behaviour changes when you single-step; `rdtsc` or `clock` calls | timing check | stop stepping; use breakpoints only |
| `file` says bytecode, or a dispatch loop dominates the trace | a VM is interpreting | log the (opcode, operand) trace and reduce it to a short Python function |
| compare operands come from hashes or large nonlinear state | a solver will not invert it | sanity-check your model; if it stays hard, consider abandoning |
| `ltrace`/`strace` shows sockets | the binary may only be a client | reread the challenge text before spending time on the check |
| 50 minutes with no verdict branch address | a triage error | go back to the triage table and ask which signal you missed |

**Decision at 2:30.** If you hold a candidate input, spend the last half hour on differential tests. If you hold the verdict branch but no candidate, **bypass** (patch the jump on a copy and confirm with `objdump`). If you hold neither, **abandon the hypothesis, not the run**. Write down what you know, and use the remaining time on the post-mortem.

**Misconception refuted.** "If I did not finish, the method failed" is false. A run that ends at the hard stop with a clean hypothesis log has done what the method asks.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Part A: unassisted problem.** Pin the held-out binary: **picoCTF 2022 "Bbbbloat"** (picoGym archive). A public CTF archive lists it as a Reverse Engineering challenge worth 300 points in picoCTF 2022, and picoGym's list includes it among the 2022 reverse-engineering challenges. `[Unverified]` assumption: ch09.it02 did not use picoGym, since the context packet does not name its archive. If it did, ask for a substitute from a different archive. I have not verified a second pin.  
> [ctftime](https://ctftime.org/writeup/32824)[github](https://djm89uk.github.io/picogym_re.html)  
> Do the following:
>
> 1. Download the binary on your host and record `sha256sum` as E0. A free picoGym account is needed.
> 2. Mount it read-only into the container above.
> 3. Do **not** search for or read any writeup of it.
> 4. Run the three-hour cold start.
> 5. Submit the notebook, a working reimplementation or bypass, and the post-mortem, whether or not you finished.

> [!check]- Answer & Why  
> A passing submission shows these observable facts:
>
> - A written classification within about 15 minutes, with predictions made before the first commands.
> - A verdict branch identified by address and tied to a message string.
> - An annotated trace that comes before any decompiler output.
> - At least one logged killed hypothesis, with the evidence and the cheaper test that would have killed it sooner.
> - A reimplementation or bypass verified by differential tests, including length and high-bit edge cases.
> - A post-mortem table with actual times against the targets.
>
> The rubric scores **process evidence**, not the flag, because that is the capstone's claim: an operator's work is checkable even when the binary wins.

> [!question]  
> **Part B: transfer.** A classmate writes: "I did not finish `beleaf` in 3 hours, so the method does not work." Their notebook shows triage done at 0:12, the verdict branch found at 1:10, and 50 minutes spent on "the expected values are the flag plus a constant" and then "…plus `i*k`". Using the four values reported earlier (1, 9, 11, 27) and the flag prefix `flag`:  
> (a) Kill "add a constant" in one line.  
> (b) Kill "add `i*k` plus a constant".  
> (c) Rewrite their post-mortem in evidence form.

> [!check]- Answer & Why  
> **(a)** `0x66 − 0x01 = 0x65` but `0x6c − 0x09 = 0x63`. One constant would give equal values, and these differ, so the hypothesis is dead after two pairs.  
> **(b)** Solve $c$ from $i=0$: $102 + c \equiv 1$, so $c \equiv -101$. From $i=1$: $108 - 101 + k = 9$, so $k = 2$. Check $i=2$: $97 - 101 + 4 = 0$, but the expected value is 11. A linear key cannot fit, so it is dead after three pairs.  
> **(c)** "Triage complete at 0:12 (E1–E5). Verdict branch at 1:10, later than the 0:50 target, because I read from the entry point instead of using the message xref. H1 (add constant) and H2 (add `i*k`) were both killed by the same four values in under 5 minutes. I spent 50 minutes because I never wrote predictions down. Next time: dump the expected array at minute 20 and test arithmetic hypotheses against the flag prefix before reading any function."  
> Why: the data to kill both guesses was available early. The loss was process (no prediction log, a slower anchor), not method.

---

### Retention Anchors

**Decision triggers**

- A familiar-looking file does not skip triage. The triage table runs first, every time.
- No verdict branch at 50 minutes means re-triage.
- No candidate at 2:30 means choose between bypass and abandoning the hypothesis, and write the post-mortem either way.

**Invariants**

- A prediction is written before every test, and an evidence ID is attached to every claim.
- The trace comes before the decompiler. When they disagree, the trace wins.
- Reimplementation is the proof, tested differentially, with edge cases for length, NUL bytes and high-bit characters.

**Common error traps**

- Reading a writeup's phrasing as fact. Two writeups gave different length rules, and only the binary settles it.
- Treating "I did not finish" as "the method failed".
- Assuming the first oracle that worked last time will work again. Check what the binary compares before choosing it.

**Next unit (ch09.it04).** It is a spiral audit that re-derives the stack and calling convention unaided. Your post-mortem lines about where you stalled while reading arguments and frames are its input.
