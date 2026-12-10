## Guided Capstone: Full Pipeline on a Retired Binary

### Advance Organizer

**Goal.** You will run the whole reverse-engineering pipeline once, on real retired challenge binaries, with a notebook and a hint ladder. You finish with a `validate()` function that agrees with the binary, and the flag your own copy prints.

**Prerequisites (one-line refreshers).**

- *ch09.it01, RE Triage Protocol:* in the first ten minutes, read the file's signals (type, stripped or not, packed or not), choose one toolchain, and set a timebox.
- *ch07.it04, Reimplement and Differential-Test the Check:* rewrite the check as your own function, then run it and the binary on many inputs. Any disagreement means you misunderstood something.

**When this applies.** You have an unseen executable, a pass/fail check somewhere inside it, and a clock.

**Three new ideas** (everything else is reused):

1. **The pipeline:** identify → interrogate → trace → slice → invert → reimplement.
2. **The notebook:** a running log of hypotheses, each paired with the test that could kill it.
3. **The hint ladder:** hints come in stages (artifact type, then method, then answer). Taking one costs you a notebook entry.

**Artifacts (both are retired picoCTF 2022 Reverse Engineering challenges, 300 points).** The competition ran March 15–29, 2022 and has ended, so nothing here is live. [github](https://github.com/HHousen/PicoCTF-2022)

| Role | Challenge | Pin this |
| --- | --- | --- |
| Worked example | `Bbbbloat` (challenge page: play.picoctf.org/practice/challenge/255) | `sha256sum` of your download |
| Guided capstone | `unpackme` (file `unpackme-upx`), found by name in the picoCTF practice gym | `sha256sum` before *and* after unpacking [scrapbox](https://scrapbox.io/cist-it/Bbbbloat) |

**Pin and verify.** Two published write-ups of `unpackme` report different unpacked file sizes (1006445 bytes vs 1002408 bytes) and different flag suffixes. So picoCTF hands out per-download builds. **Copy the method from write-ups, never the numbers or flags.** Your sha256 is your artifact's identity. [github](https://printn.github.io/posts/unpackme-picoctf)[ctftime](https://ctftime.org/writeup/32825)

```bash
# Base image: debian:bookworm (Debian 12)
# Packages: gdb binutils ltrace upx-ucl file python3
# Versions: [Unverified] I expect gdb 13.x, binutils 2.40, upx-ucl 3.96, python3 3.11 on bookworm.
#           Record yours: gdb --version; upx -V | head -1; python3 --version
docker run --rm -it -v "$PWD/chal:/chal" --cap-add=SYS_PTRACE \
  --security-opt seccomp=unconfined debian:bookworm bash
apt-get update && apt-get install -y gdb binutils ltrace upx-ucl file python3
# Observed output: yours to record. (ptrace needs the two flags above inside Docker.)
# If `upx -d` later refuses your file: get a newer UPX from upstream (free, GPL) and label it as such.
```

**Timebox (novice planning budget, 3 hours total).**

| Stage | Budget | Stop and re-triage if… |
| --- | --- | --- |
| Identify | 10 min | you cannot say "packed / stripped / plain" |
| Interrogate | 20 min | no notebook entry names a hypothesis about the check |
| Trace | 45 min | you cannot point at the instruction that separates success from failure |
| Slice + invert | 45 min | you have not isolated what the compared value depends on |
| Reimplement + differential test | 40 min | `validate()` disagrees with the binary and you have no new hypothesis |
| Buffer | 20 min | — |

**Hard rule: at minute 30, if your notebook has no hypothesis about the check, stop.** Run the cheap oracles you skipped (`ltrace`, `strace`, a breakpoint at `scanf`), then take hint stage 1.

---

> [!question] Entry Prediction  
> You run `strings -n 8 ./target | grep picoCTF` and get nothing. A teammate says, "Then the flag isn't in the binary, move on." Give **two different reasons** the flag could still be recoverable from this file. Then name the **one observation** that tells the two reasons apart.

> [!check]- Answer & Why  
> **Reasons:** (1) The file is *packed*: compressed with a tool that unpacks itself at run time, so the real text is not visible on disk. (2) The flag is *encoded*: the file holds scrambled bytes, and the program unscrambles them only when the check passes. Both challenges in this unit turn out to use encoding, and `unpackme` uses packing as well.
>
> **Separating observation:** check the signals from triage: `file`, `readelf -S` (odd section names, few sections) and the file size. Then run the program under `ltrace` and `strace`. A packed file looks wrong *before* it runs (UPX leaves tell-tale section names). An encoded flag only shows up when you reach the success path.
>
> **Why the teammate is wrong:** `strings` shows only runs of printable bytes. Absence from `strings` tells you nothing about whether the program can *produce* the flag. Never let a negative from one cheap tool end a hypothesis.

---

### Conceptual Why + Worked Example

#### Why this order

Each stage is cheap and wide first, then expensive and narrow. Each produces the input the next one needs.

```mermaid
flowchart LR
  A["1 Identify<br/>file, readelf -S, sha256sum<br/>OUT: packed? stripped?"] --> B["2 Interrogate<br/>strings, ltrace, strace<br/>OUT: input channel, verdict message"]
  B --> C["3 Trace<br/>gdb: break at read, step to the cmp/jz<br/>OUT: the verdict branch"]
  C --> D["4 Slice<br/>walk data-flow backward from the cmp<br/>OUT: what the compared value depends on"]
  D --> E["5 Invert<br/>undo the transform<br/>OUT: accepted input or decoded flag"]
  E --> F["6 Reimplement<br/>validate() + differential test<br/>OUT: proof you understand"]
  F -. "disagreement = new hypothesis" .-> C
  B -. "minute 30, no hypothesis" .-> G["Re-triage: run skipped oracles, take hint 1"]
  G --> B
```

Skipping ahead fails predictably. If you open the decompiler at minute 2, you have no question to ask it. If you reimplement before slicing, you copy filler code that never touched the verdict.

#### The notebook

One row per hypothesis, written **before** the test. "Killed" is a result, not a failure.

| Time | Hypothesis | Test that could falsify it | Result | Status |
| --- | --- | --- | --- | --- |

#### The hint ladder

| Stage | What it gives | What you must write before taking it |
| --- | --- | --- |
| 1 Artifact type | What kind of thing this is | Your current best guess, and what you already ran |
| 2 Method | Which technique to apply | The observation you *expect* that technique to produce |
| 3 Answer | The result | Your own derivation of it, from your own trace |

> **Misconception corrected: "following hints is the same as solving."** A hint you cannot re-derive is borrowed knowledge. You have solved a step only when you can state the observation that would have proved the step *wrong*. If you took stage 2 and cannot say what it would have shown, log the step as **unowned** and redo it.

#### Worked example: `Bbbbloat` (retired, public)

**Step 1: Identify.** Run `file bbbbloat` and `sha256sum bbbbloat`.

- **Trigger:** any unseen file.
- **Observed:** a published session found the binary stripped, meaning its function names were removed. Record your own `file` line. [scrapbox](https://scrapbox.io/cist-it/Bbbbloat)
- **Rejected:** opening Ghidra now. You have no hypothesis yet, so you would not know what to look for.

**Step 2: Interrogate.** Run `strings` and `ltrace`.

- **Observed (published):** `strings` showed no flag. A library-call trace showed a `printf`, then `__isoc99_scanf` (the C function that reads a formatted value), then `puts` with the failure message when the input was wrong. The prompt reads "What's my favorite number?". [scrapbox](https://scrapbox.io/cist-it/Bbbbloat)
- **Why `%d` is missing from `strings`:** the format string `%d` is 2 characters long, and `strings` defaults to a 4-character minimum. This is the "what it cannot see" lesson from triage.
- **Decision:** the input is read as a number, and no `strcmp` appears. So the verdict is *not* a library string comparison. It lives in the program's own code. Hypothesis H1 below dies here.

| Time | Hypothesis | Test that could falsify it | Result | Status |
| --- | --- | --- | --- | --- |
| 0:12 | H1: input is compared to a secret with `strcmp` | `ltrace` shows `strcmp` args | no `strcmp` in trace | **killed** |
| 0:15 | H2: check is a number compare inside `main` | break after `scanf`, read the next `cmp` | see Step 3 | open |

**Step 3: Trace (read the instructions before any decompiler).** Break at `main`, step to just after `scanf`. In a stripped binary you find `main` from the call chain above `scanf`, or from `_start` (its first argument to `__libc_start_main` is the address of `main`). Compare the verdict region, quoted from the published session; your addresses will differ:

```asm
; Syntax: Intel (set disassembly-flavor intel). Source: published session (Debian-family gdb, PIE base 0x555555554000)
0x5555555554c8: mov eax, DWORD PTR [rbp-0x40]
0x5555555554cb: cmp eax, 0x86187
0x5555555554d0: jne 0x555555555583
```

Line by line:

1. `mov eax, [rbp-0x40]` loads 4 bytes from a stack slot 0x40 bytes below the frame base into `eax`, the lower half of `rax`. The session found this slot is the address given to `scanf` as its second argument, so `eax` now holds *the number you typed*.
2. `cmp eax, 0x86187` subtracts without saving the result and only sets flags. `0x86187` is an *immediate*, a number written inside the instruction. `ZF` (zero flag) becomes 1 exactly when the two are equal.
3. `jne` means "jump if not equal", that is, if `ZF` is 0. The session found its target is the `puts` that prints the failure message. So **falling through** (equal) leads to the success path, which uses `fputs`.

This is the verdict branch. H2 is confirmed: the whole check is `typed number == 0x86187`.

**Step 4: Slice.** The session noticed many instructions between `scanf` and the compare that never touch the input slot, and suspected they were padding (the challenge name is the joke). A *backward slice* starts at the compared register and follows only the writes that feed it: `eax` ← `[rbp-0x40]` ← `scanf`'s buffer. Everything else is filler you may skip. *Rejected:* reading top to bottom, which spends your timebox on decoys. [scrapbox](https://scrapbox.io/cist-it/Bbbbloat)

**Step 5: Decompiler as cross-check.** Ghidra's pseudo-C for this binary: `if (local_48 == 0x86187)` on the success side, calling a helper then `fputs`, else `puts("Sorry, that's not it!")`. The two write-ups name the slot differently (`[rbp-0x40]` vs `local_48`) because they were different downloads. **Match the shape, not the numbers.** [ctftime](https://ctftime.org/writeup/32824)

**Step 6: Invert, reimplement.** There is nothing to invert; the immediate is the answer: `0x86187` = `549255` (confirmed by Python). Your `validate(n)` is `n == 549255`. Run it against the real binary:

```bash
# Base image: debian:bookworm; python3 from apt. Run next to your ./bbbbloat
python3 - <<'EOF'
import subprocess
def binary_says_yes(n):
    out = subprocess.run(["./bbbbloat"], input=f"{n}\n", capture_output=True,
                         text=True, timeout=5).stdout
    return "Sorry, that's not it!" not in out
def validate(n): return n == 549255
for n in [0, 1, 549254, 549255, 549256, -549255, 549255 + 2**32]:
    print(n, validate(n), binary_says_yes(n))
EOF
# Observed: yours to record. Any row where the last two columns differ is a bug in YOUR model.
```

> **Decision recorded: reimplement or bypass?** Reimplement is trivial here, and the binary prints its own flag once you type the number. Rewriting the flag-decoding helper would be wasted time. **Your flag differs from every write-up's.** That is expected.

#### Failed path (named for this unit)

**Wrong hypothesis H3:** "The success-path constants shown by the decompiler *are* the flag text." Published `Bbbbloat` pseudo-C has the constant `local_20 = 0x4e603234363266`. Written as bytes in memory order (little-endian: lowest byte first), that is `66 32 36 34 32 60 4e`, or `f2642\`N`. **Test that could falsify it:** a flag ends with` }`(0x7d). The last byte here is`N` (0x4e).  
**Result:** fails, so H3 is **killed**. The bytes are encoded.  
**Misconception corrected:** committing to "I found the data, so I'm done" without a test that could say no. [ctftime](https://ctftime.org/writeup/32824)

---

### Faded Example

**Guided capstone artifact: `unpackme-upx`.** You have not seen it. Work in your notebook first. Open hints only after writing your pre-hint entry. Every answer block below also names the observation you should have made yourself.

> [!question] Step F1: Identify.   
> You have `unpackme-upx`. `strings -n 8` shows almost nothing readable, and the file is small for a program that prints text. Write down (a) your hypothesis, (b) the test, and (c) the tool you would try. Do this **before** opening a hint.

> [!tip]- Hint 1 (artifact type)  
> The challenge name ends in a tool's name, and that tool is a *packer*, a program that compresses an executable and wraps it in a small stub that decompresses it in memory on launch.

> [!tip]- Hint 2 (method)  
> That packer has a free, open-source unpacker mode. Run it on a **copy** of the file.

> [!check]- Answer & Why  
> **Hypothesis:** packed with UPX. **Test:** the unpacker either succeeds or refuses; `readelf -S` should show UPX-style section names rather than ordinary `.text`/`.rodata`. **Do:**
>
> 
>
```bash
# Base image: debian:bookworm, package upx-ucl (version: record yours)
cp unpackme-upx work.elf && sha256sum unpackme-upx work.elf
upx -d work.elf && file work.elf && sha256sum work.elf
```
>
> **Published observation (UPX 4.2.2, one build):** the output reported 1006445 bytes from 379188, a 37.68% ratio, format linux/amd64, "Unpacked 1 file." Your sizes may differ. **Why unpack first:** compressed bytes are high-entropy noise; static analysis of them is useless until the stub's work is undone. **If `upx -d` fails** (modified UPX): stop. That is a manual-unpack case (find the original entry point, dump memory after the stub runs). Re-triage rather than burning the clock. [github](https://printn.github.io/posts/unpackme-picoctf)

> [!question] Step F2: Interrogate + hypothesis.   
> Run the unpacked copy once with a wrong number. It prints the prompt "What's my favorite number?" and, for a wrong guess, "Sorry, that's not it!" From `Bbbbloat`, write the hypothesis you will test next and the observation that would kill it.

> [!check]- Answer & Why  
> **Hypothesis:** the verdict is `cmp <4-byte int>, <immediate>` after a `scanf("%d")`, with `jne` to the failure message. **Killer:** `ltrace` showing a `strcmp` (kills the "number" idea), or a compare against a *register* instead of a constant (the constant is computed, so slice backward further). **Why it is a hypothesis and not a guess:** it names an observation that can refute it.

> [!question] Step F3: Trace, then slice.   
> Break just after `scanf` returns. Find the instruction that separates success from failure and write the three lines you expect, annotated line by line like the `Bbbbloat` trace. Only afterwards compare with the decompiler.

> [!tip]- Hint 2 (method)  
> Same shape as `Bbbbloat`: one `mov` from a stack slot, one `cmp` against an immediate, one conditional jump. Read the immediate in hex, then convert to decimal.

> [!check]- Answer & Why  
> **Your trace should contain:** a `mov eax, [rbp-X]`, a `cmp eax, IMM`, and a `jne FAIL` or `jz`/`je`, whose target prints the failure message. (`[Inference]` that your build matches this shape; your own trace is the evidence.) **Cross-check (published Ghidra pseudo-C):** the success branch is `local_44 == 0xb83cb`. `0xb83cb` = `754635` (confirmed by Python). **Why trace first:** the decompiler can show a wrong type or merged variable; your annotated instructions are the primary evidence. The pseudo-C is derived from them, not the reverse. [github](https://printn.github.io/posts/unpackme-picoctf)

> [!question] Step F4: Invert the flag production.   
> The success branch passes five stack constants to a function the decompiler named `rotate_encrypt`, then prints the result. Published constants, in memory order (little-endian), are:  
> `0x4c75257240343a41`, `0x30623e306b6d4146`, `0x6865666430486637`, `0x36636433` (4 bytes), `0x4e` stored as 2 bytes.  
> (a) Turn the first constant into bytes. (b) Test whether it is plaintext. (c) Using the known flag prefix `picoCTF{`, determine the transform. Your own build's constants may differ.

> [!tip]- Hint 1 (artifact type)  
> The name says *rotate*: each printable character is shifted by a fixed amount within the printable ASCII range (33 to 126, that is 94 symbols), wrapping around.

> [!tip]- Hint 2 (method)  
> One known pair fixes the shift: the first encoded byte must decode to `p`. Then test the shift on the other seven bytes; if any fails, the hypothesis is dead.

> [!check]- Answer & Why  
> **(a)** `0x4c75257240343a41` → bytes `41 3a 34 40 72 25 75 4c` → `A:4@r%uL`. **(b)** Plaintext hypothesis fails: it does not start with `picoCTF{`. (Failed-path logic again: a test that could say no said no.) **(c)** `A` is 65 and `p` is 112. In the 94-symbol range, 65 − 33 = 32 and 112 − 33 = 79, a shift of 47. Check it on the other seven bytes: all land on `icoCTF{`. This is a one-parameter keyspace (94 candidates), so brute force with the `picoCTF{` predicate would also find it. Because 47 + 47 = 94, applying the same shift twice returns the original. This is the "ROT47" family, so encode and decode are the same function.

> [!question] Step F5: Reimplement and verify.   
> Fill the blank so that `decode()` reproduces the flag, and name the one printed check that shows the shift is self-inverse.

```python
# Base image: debian:bookworm, python3. Pure function: output is identical across Python 3.x.
consts = [(0x4c75257240343a41, 8), (0x30623e306b6d4146, 8),
          (0x6865666430486637, 8), (0x36636433, 4), (0x4e, 2)]
blob = b"".join(v.to_bytes(n, "little") for v, n in consts)
def shift(c, k=47):
    return ___ if 33 <= c <= 126 else c     # <- fill this in
def decode(b): return bytes(shift(c) for c in b)
print(decode(blob))
print(decode(decode(blob)) == blob)
def validate(n): return n == 754635
```

> [!check]- Answer & Why  
> **Blank:** `33 + ((c - 33 + k) % 94)`. **Observed** (Python 3.12.3, scratch Ubuntu 24 sandbox; this is a pure function, so Debian 12's python3 prints the same): `b'picoCTF{up><_m3_f7w_5769b54e}\x00'` then `True`. The trailing `\x00` is the NUL terminator, the 2-byte store of `0x4e`: `}` then NUL. **Why `"little"`:** x86-64 stores the lowest byte at the lowest address, so the constant's byte order is reversed in memory. This flag matches one published write-up; a different download printed a different suffix, so **your** constants decode to **your** flag. Differential test: run `validate` and the binary over the Step-6 input list from `Bbbbloat`, and confirm only your confirmed number passes. [ctftime](https://ctftime.org/writeup/32825)

---

### Boundary Conditions & Failure Modes

| Symptom | What it means | Action (and stop condition) |
| --- | --- | --- |
| `upx -d` refuses | Modified or newer-format packing | Stop; this needs manual unpacking. Re-triage, then consider abandoning if >30 min |
| Compare is against a computed value, not a constant | Verdict depends on transforms upstream | Slice further back; if state grows to a hash-like mix, do not try to invert it by hand |
| No `strcmp` in `ltrace` | Not a library string check | Trace the program's own code (as in `Bbbbloat` Step 2) |
| Your constants differ from the write-up | Different build of the challenge | Keep the method; re-derive the shift from *your* bytes |
| `validate()` and binary disagree on edge input | Model is wrong, not the binary | New notebook row; do not "fix" the binary's output |
| You took hint 2 before writing a hypothesis | You are following, not solving | Mark the step *unowned*; redo it from your own trace |
| No hypothesis at minute 30 | Triage stalled | Run skipped oracles (`ltrace`, `strace`, breakpoint at `scanf`), then hint 1 |

> [!warning] Edge cases are part of the model.  
> `scanf("%d")` reads *decimal* into a 32-bit signed int. Hex-looking text, negative numbers, and values larger than 32 bits can behave differently from your `n == K`. Predict, then record the binary's real answer. Do not assume.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem (close the hints).   
> Using only your notebook for `unpackme`, write the `validate()` function and a **six-input differential test list**. Each input must target a different way your model could be wrong. State what each one tests, and write down your *predicted* binary behaviour before running it.

> [!check]- Answer & Why  
> `validate(n)` is `n == 754635`. Suggested inputs:
>
> 1. `754635`: the expected pass.
> 2. `754634` and `754636`: off-by-one on either side (catches a misread constant).
> 3. `-754635`: sign handling.
> 4. `754635 + 2**32`: 32-bit wrap. Predict whether the binary treats it as out of range; `[Unverified]` until you run it, because overflow in `%d` is not something to assume.
> 5. `0xb83cb` as text: `%d` reads decimal, so I would predict it parses as `0` and fails (confirm by running it).
> 6. An empty line or non-numeric text: what the binary does when `scanf` reads nothing.
>
> **Why six different tests:** passing on the same kind of input six times proves nothing. A differential test earns its value from *distinct* hypotheses about where the model could break.

> [!question] Transfer (novel case, different binary).   
> Back to `Bbbbloat`. Its published pseudo-C contains the constant `0x4e603234363266`, the last in a run of locals. You have **not** been told how it is encoded. Using only what you learned in F4, hypothesise a transform, state a test that could falsify it, and decode the constant.

> [!check]- Answer & Why  
> **Bytes (little-endian):** `66 32 36 34 32 60 4e` = `` f2642`N ``. **Hypothesis:** same rotation family as `unpackme`. **Falsifying test:** the last byte `N` must decode to `}`, since flags end with it. Under the 47 shift: `N`(78) → 78 − 33 = 45; 45 + 47 = 92 < 94, so 92 + 33 = 125 = `}` ✓. **Full decode (confirmed by Python):** `7aeca1}`. **Cross-check:** the published `Bbbbloat` flag from the ctftime write-up ends in the same `7aeca1}`. **Honest limit:** this confirms only the tail constant. `[Unverified]` that the helper function is ROT47 for the *whole* flag, and the rest of your build's constants differ anyway. **Why it transfers:** unfamiliar bytes plus a known format constraint gives you a one-byte test that can kill the hypothesis before you decode anything else. [ctftime](https://ctftime.org/writeup/32824)

---

### Retention Anchors

**Decision triggers (recognition before recall).**

| You see… | Do… | Not… |
| --- | --- | --- |
| Few strings, small file, odd section names | Try the known unpacker on a copy | Disassemble compressed bytes |
| `scanf` then no `strcmp` in `ltrace` | Trace the program's own compare | Keep hunting for a string oracle |
| Constants in memory that don't start with the flag prefix | Test a transform against the prefix byte | Declare them plaintext |
| `cmp reg, immediate` after reading input | Convert the immediate, test it | Rewrite unrelated filler code |
| Minute 30, no hypothesis | Run skipped oracles, take hint 1 | Open more tools |

**Invariants.**

- Every hypothesis in the notebook has a test that could kill it, written before running it.
- The annotated trace is the evidence; pseudo-C is a cross-check.
- A hint you cannot re-derive from your own observation is not yet *yours*.
- Copy the method from a write-up, never its numbers or flags.

**Error traps.**

- Treating "not in `strings`" as "not in the binary".
- Skipping the 32-bit signed edge cases in the differential test.
- Reimplementing filler code that never touched the verdict.
- Believing hint-following equals solving.

**Next unit:** ch09.it03, an unseen binary where you decide the order yourself.
