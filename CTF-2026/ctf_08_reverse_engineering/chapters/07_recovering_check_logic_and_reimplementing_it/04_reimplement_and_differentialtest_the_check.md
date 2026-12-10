## Reimplement and Differential-Test the Check

### Advance Organizer

**Goal.** Given a check you have already traced, write a Python function `validate(data)` from scratch. Then prove it agrees with the binary by running both on many inputs, and derive the flag from your function, not from the binary.

**Prerequisites (one line each).**

- *ch07.it01:* you can invert a per-byte transform by writing the inverse function.
- *ch07.it03:* a solver (z3) answers questions about a model you declare. It cannot tell you whether the model matches the binary.

**When this applies.** Use it when the annotated trace shows a loop of arithmetic over the input buffer and one verdict branch, and you are about to trust your reading of it.

**New vocabulary.**

- *Reimplementation:* your own code that does what the binary does, built only from the trace.
- *Differential testing:* feeding the same input to your function and to the binary, and comparing their verdicts.
- *Edge case:* an input at the boundary of what the code handles. Here that means length, NUL bytes (the value `0x00`, which ends a C string), and high-bit bytes (`0x80`–`0xff`).

> [!warning] Provenance and what was actually run
>
> - **Artifact.** The worked example is a **teaching build** whose source and SHA-256 are given below. It is not a retired public challenge, because I could not retrieve one from the authoring environment. Your graded artifact is the **ch07.it01 binary (or the ch04.it04 binary)**. This packet carries no hash for it, so pin it yourself: `sha256sum` it and write the hash down before you start. `[Unverified]`
> - **Environment.** Every output printed here was observed on **Ubuntu 24.04.5, gcc 13.3.0, binutils 2.42, Python 3.12.3**. Nothing was run on `debian:12`.
> - **Not run.** gdb, ltrace, strace and Ghidra were not available. The gdb script and the Ghidra step below have **no pinned output**. You will observe those yourself.
> - **Address shifts.** Ubuntu's gcc inserts `endbr64` at function starts by default. Debian's may not `[Unverified]`, so your addresses may shift by a few bytes. Trust the pattern, not the numbers, and re-read your own addresses with the same `objdump` commands.

**Timebox (novice).** 90 minutes total. **Stop and re-triage if** a disagreement is still unexplained after 30 minutes. Then pick one failing input and trace the binary on it (recipe in Boundary Conditions).

---

> [!question] Entry Prediction  
> You inverted a check (ch07.it01 style) and got a string. You pipe it into the binary and it prints `ok`. You then run your Python model and the binary on 200 random byte strings, and every single one prints `no` in both.
>
> Is your model proven right? What would you test next?
>
> > [!check]- Answer & Why  
> > No. `ok` on one string shows that one input is accepted. It says nothing about the other inputs the binary accepts. Random byte strings are almost never accepted, so "all `no` in both" only proves your model also says `no` to garbage. A model that is just `s == "DiffTest"` passes that test. Below, the binary accepts 0 of 200 random inputs. Test inputs *near* the accepted one (one byte changed), plus deliberate edge cases.

---

### Conceptual Why + Worked Example

**Why reimplementation proves understanding.** Reading a disassembly gives you a belief about the code. Writing `validate()` forces you to commit to every detail: byte width, wraparound, string end, which bytes are ignored. Comparing it with the binary then tests that belief on inputs you did not hand-pick. Any disagreement is concrete evidence that a specific line of your understanding is wrong.

**Alternatives rejected, and why.**

| Route | Why not here |
| --- | --- |
| Pipe the inverted answer in and stop | Proves one input only. This is the misconception we are killing. |
| Feed the model to z3 and trust the answer | z3 faithfully solves *your model*. A wrong model gives a confidently wrong solution. |
| Reimplement, then differential-test | Cheap, and it tells you which line of the model is wrong. |

```mermaid
flowchart TD
  A[Annotated trace] --> B[Write validate from the trace]
  B --> C[Run model and binary on three input pools]
  C -->|zero disagreements| D[Derive flag from validate and confirm in binary]
  C -->|any disagreement| E[Keep ONE failing input]
  E --> F[Trace binary on it: first instruction where state differs from model]
  F --> G[Fix the model line that mirrors that instruction]
  G --> C
```

#### Step 0 — Build and probe the artifact

```bash
# Base image: debian:12 (bookworm); authoring run on Ubuntu 24.04 (see provenance note)
docker run --rm -it -v "$PWD":/work -w /work debian:12 bash
apt-get update && apt-get install -y gcc binutils python3 file xxd gdb   # gdb only needed for the trace recipe
```

Save the source from the collapsed block below as `chk.c`. Open it **only after** you have read the annotated listing. It is the answer key for the demonstration.

> [!note]- Answer key: `chk.c` (sha256 `e1464a38128ce3e0410b33082f57cbe5652254527d64d4a89dc030ca3566bff4`)
>
> 
>
```c
#include <stdio.h>
#include <string.h>

static const unsigned char want[8] = { 0x65, 0xaf, 0xf2, 0x35, 0x8a, 0xd0, 0x26, 0x81 };

static int check(const char *s)
{
    size_t n = strlen(s);
    if (n != 8)
        return 0;
    unsigned char acc = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i] & 0x5f;
        unsigned char t = (unsigned char)((c ^ (0x21 + i)) + acc);
        if (t != want[i])
            return 0;
        acc = acc + c;
    }
    return 1;
}

int main(void)
{
    char buf[64];
    if (!fgets(buf, sizeof buf, stdin))
        return 2;
    buf[strcspn(buf, "\n")] = 0;
    if (check(buf)) { puts("ok"); return 0; }
    puts("no"); return 1;
}
```

```bash
gcc -O0 -no-pie -fno-stack-protector -o chk chk.c
file chk
# Observed: chk: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked,
#   interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=fc41f15beb61329440fda82442b9f6eedac37e18,
#   for GNU/Linux 3.2.0, not stripped
```

This build keeps its symbols (`check`, `main`) for readability. After `strip chk` the names disappear but the instructions do not. You would then recover function boundaries by following the cross-reference from the `ok`/`no` strings, as in ch04.

Now probe it. The verdict channel is the printed word plus the exit status:

```bash
t(){ printf "%-10s " "$1''; printf ''$2" | ./chk | tr '\n' ' '; echo "rc=${PIPESTATUS[1]}"; }
t exact 'DiffTest\n'; t lower 'difftest\n'; t short 'DiffTes\n'; t nul 'DiffTest\0junk\n'
t highbit '\xc4\xe9\xe6\xe6\xd4\xe5\xf3\xf4\n'; t AAAA 'AAAAAAAA\n'; t empty '\n'; t eof ''
# Observed:
# exact      ok rc=0
# lower      ok rc=0
# short      no rc=1
# nul        ok rc=0
# highbit    ok rc=0
# AAAA       no rc=1
# empty      no rc=1
# eof        rc=2
```

Even before reading any disassembly, the probes already show something odd. Lower-case, a NUL-padded string and a string of high-bit bytes are all accepted. Hold that thought.

#### Step 1 — The annotated trace of `check` (read this before any decompiler)

```bash
objdump -d -M intel --no-show-raw-insn chk | awk '/<check>:/,/<main>:/'   # binutils 2.42, observed below
```

Stack slots, deduced from the listing (`[rbp-0x28]` is written first from `rdi`, the first argument):

| Slot | Holds | Evidence |
| --- | --- | --- |
| `[rbp-0x28]` | `s`, the pointer to the input | `mov [rbp-0x28], rdi` |
| `[rbp-0x18]` | `n`, the length | `mov [rbp-0x18], rax` right after `call strlen` |
| `[rbp-0x10]` | `i`, the loop counter | starts at 0, `add …,1`, compared with `n` |
| `[rbp-0x01]` | `acc`, a 1-byte running sum | starts at 0, `add [rbp-1], al` |
| `[rbp-0x19]` | `c`, a 1-byte masked input | stored from `al` after the `and` |
| `[rbp-0x1a]` | `t`, a 1-byte computed value | stored from `al`, then compared |

**Prologue and length gate**

```
401196 endbr64                      ; landing-pad marker; no effect on our model
40119a push rbp / mov rbp,rsp       ; frame setup
40119e sub rsp,0x30                 ; room for the locals above
4011a2 mov [rbp-0x28],rdi           ; save arg 1: s
4011a6 mov rax,[rbp-0x28]
4011aa mov rdi,rax                  ; (-O0 reload) put s back in rdi as strlen's argument
4011ad call strlen@plt              ; rax = length of s, stopping at the FIRST NUL
4011b2 mov [rbp-0x18],rax           ; n = strlen(s)
4011b6 cmp [rbp-0x18],0x8           ; n vs 8
4011bb je 4011c4                    ; equal -> go on; otherwise fall through
4011bd mov eax,0x0                  ; return value 0 = reject
4011c2 jmp 401233                   ; to leave/ret
4011c4 mov BYTE [rbp-0x1],0x0       ; acc = 0
4011c8 mov QWORD [rbp-0x10],0x0     ; i = 0
4011d0 jmp 401224                   ; jump to the loop test at the bottom
```

**Loop body, part 1: build `c`**

```
4011d2 mov rdx,[rbp-0x28]           ; rdx = s
4011d6 mov rax,[rbp-0x10]           ; rax = i
4011da add rax,rdx                  ; rax = s + i  (address arithmetic: &s[i])
4011dd movzx eax,BYTE [rax]         ; eax = s[i], ZERO-extended (unsigned byte)
4011e0 and eax,0x5f                 ; clear bits 7 and 5 of the byte  <-- remember this line
4011e3 mov [rbp-0x19],al            ; c = s[i] & 0x5f
```

**Loop body, part 2: build `t` and compare**

```
4011e6 mov rax,[rbp-0x10]           ; rax = i
4011ea add eax,0x21                 ; eax = i + 0x21   (the key depends on the index)
4011ed xor al,[rbp-0x19]            ; al = (i+0x21) ^ c
4011f0 mov edx,eax                  ; edx = that
4011f2 movzx eax,BYTE [rbp-0x1]     ; eax = acc
4011f6 add eax,edx                  ; eax = acc + ((i+0x21)^c)   (may exceed 0xff)
4011f8 mov [rbp-0x1a],al            ; t = low byte only: the mod-256 wrap happens HERE
4011fb lea rdx,[rip+0xe06]          ; rdx = address 0x402008 (lea: address only, no load)
401202 mov rax,[rbp-0x10]           ; rax = i
401206 add rax,rdx                  ; rax = &want[i]
401209 movzx eax,BYTE [rax]         ; eax = want[i]
40120c cmp [rbp-0x1a],al            ; t vs want[i]      <-- the deciding compare
40120f je 401218                    ; equal -> next byte
401211 mov eax,0x0 / 401216 jmp 401233   ; mismatch: return 0 (reject)
```

**Loop body, part 3: update and loop back**

```
401218 movzx eax,BYTE [rbp-0x19]    ; eax = c
40121c add [rbp-0x1],al             ; acc += c (byte-wide, wraps mod 256)
40121f add QWORD [rbp-0x10],0x1     ; i += 1
401224 mov rax,[rbp-0x10]
401228 cmp rax,[rbp-0x18]           ; i vs n
40122c jb 4011d2                    ; jb = unsigned "below": a backward jump, so a loop
40122e mov eax,0x1                  ; fell out of the loop: accept
401233 leave / 401234 ret           ; return rax (0 or 1)
```

The table at `0x402008` in `.rodata` is `want`:

```bash
objdump -s -j .rodata chk
# Observed:
#  402000 01000200 00000000 65aff235 8ad02681  ........e..5..&.
#  402010 0a006f6b 006e6f00                    ..ok.no.
```

So `want` = `65 af f2 35 8a d0 26 81`. The bytes at `0x402010` are the `"\n"` string handed to `strcspn`, then `"ok"` at `0x402012` and `"no"` at `0x402015`.

**The front end in `main`.** The annotation is in brief, because it matters for the edge cases:

- `fgets(buf, 0x40, stdin)` reads at most 63 bytes and stops after a newline.
- A NULL return (EOF with no data) goes `test rax,rax` / `jne` and falls to `mov eax,2`. That is the third verdict, exit status 2.
- `strcspn(buf, "\n")` returns the index of the first newline.
- `mov [rbp+rax*1-0x40], 0` writes a NUL there.
- `call check` follows. Its result drives `puts("no")` with status 1 or `puts("ok")` with status 0.

#### Step 2 — Hand-computed trace (derived from the annotation, not observed in a debugger)

Verify these in gdb at `0x40120c`, where `[rbp-0x1a]` is `t` and `al` is `want[i]`.

| i | `s[i]` | `c = s[i] & 0x5f` | key `i+0x21` | key ^ c | + acc | `t` (low byte) | `want[i]` | acc after |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | `D` 0x44 | 0x44 | 0x21 | 0x65 | 0x00 | 0x65 | 0x65 ✓ | 0x44 |
| 1 | `i` 0x69 | 0x49 | 0x22 | 0x6b | 0x44 | 0xaf | 0xaf ✓ | 0x8d |
| 2 | `f` 0x66 | 0x46 | 0x23 | 0x65 | 0x8d | 0xf2 | 0xf2 ✓ | 0xd3 |
| 3 | `f` 0x66 | 0x46 | 0x24 | 0x62 | 0xd3 | 0x135 → **0x35** | 0x35 ✓ | 0x19 |

Row 3 shows the wraparound. The sum is `0x135`, but only `al` is stored at `4011f8`, so `t = 0x35`. A Python model that forgets `& 0xff` fails here.

**Pseudo-code, derived by hand from the annotation (not decompiler output):**

```
if strlen(s) != 8: reject
acc = 0
for i in 0..7:
    c = s[i] & 0x5f
    t = ((c ^ (0x21+i)) + acc) & 0xff
    if t != want[i]: reject
    acc = (acc + c) & 0xff
accept
```

#### Step 3 — The model and the harness

The harness below contains three models, and you will meet each below:

- `v1`: "only the accepted input".
- `v2`: "case-insensitive", via `toupper`.
- `v3`: the full model.

```python
# difftest.py — Python 3.12.3 observed; run next to ./chk
import random, subprocess

WANT = bytes([0x65,0xaf,0xf2,0x35,0x8a,0xd0,0x26,0x81])

def binary(data: bytes) -> str:
    r = subprocess.run(["./chk"], input=data, capture_output=True)
    return {0:"ok",1:"no",2:"eof"}[r.returncode]

def front_end(data: bytes):
    """What main() does before check(): fgets(buf,64) -> strcspn newline -> (strlen inside check)."""
    if not data: return None
    line = data[:63].split(b"\n")[0]
    return line.split(b"\0")[0]

def v1(data):                       # "validate only the accepted input"
    return "ok" if data.rstrip(b"\n") == b"DiffTest" else "no"

def v2(data):                       # "case-insensitive": toupper() for a-z only, not the real mask
    s = front_end(data)
    if s is None: return "eof"
    if len(s) != 8: return "no"
    acc = 0
    for i, b in enumerate(s):
        c = b - 32 if 0x61 <= b <= 0x7a else b
        t = ((c ^ (0x21 + i)) + acc) & 0xff
        if t != WANT[i]: return "no"
        acc = (acc + c) & 0xff
    return "ok"

def v3(data):                       # full model
    s = front_end(data)
    if s is None: return "eof"
    if len(s) != 8: return "no"
    acc = 0
    for i, b in enumerate(s):
        c = b & 0x5f
        t = ((c ^ (0x21 + i)) + acc) & 0xff
        if t != WANT[i]: return "no"
        acc = (acc + c) & 0xff
    return "ok"

def invert():                       # ch07.it01: run the transform backwards
    acc, out = 0, bytearray()
    for i, w in enumerate(WANT):
        c = ((w - acc) & 0xff) ^ ((0x21 + i) & 0xff)
        out.append(c); acc = (acc + c) & 0xff
    return bytes(out)

edge = {
 "eof": b"", "empty": b"\n", "len7": b"DiffTes\n", "len9": b"DiffTestx\n",
 "no-newline": b"DiffTest", "upper": b"DIFFTEST\n",
 "nul-after8": b"DiffTest\0junk\n", "nul-inside": b"Diff\0est\n",
 "highbit": bytes.fromhex("c4e9e6e6d4e5f3f4") + b"\n",
 "long": b"DiffTest" + b"x"*70 + b"\n",
}

def run(model, name):
    rng = random.Random(7)
    bad, rand_acc, mut_acc = [], 0, 0
    for _ in range(200):                                   # pool 1: random
        d = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 14))) + b"\n"
        b_, m_ = binary(d), model(d); rand_acc += (b_ == "ok")
        if b_ != m_: bad.append(("random", d))
    for _ in range(200):                                   # pool 2: near-miss (1 byte changed)
        s = bytearray(b"DiffTest"); p = rng.randrange(8)
        s[p] ^= rng.choice([0x20, 0x80, 0xa0, rng.randrange(1, 256)])
        d = bytes(s) + b"\n"
        b_, m_ = binary(d), model(d); mut_acc += (b_ == "ok")
        if b_ != m_: bad.append(("mutant", d))
    for k, d in edge.items():                              # pool 3: edge
        if binary(d) != model(d): bad.append(("edge:" + k, d))
    print(f"{name}: random-accepted-by-binary={rand_acc}/200  mutants-accepted-by-binary={mut_acc}/200  disagreements={len(bad)}")
    return bad

if __name__ == "__main__":
    print("inverse ->", invert())
    for m, n in ((v1, "v1"), (v2, "v2"), (v3, "v3")):
        bad = run(m, n); by = {}
        for k, d in bad: by.setdefault(k.split(":")[0], []).append((k, d))
        for grp, items in by.items():
            print("   ", grp, len(items), "e.g.", items[0][0], items[0][1][:16])
```

```bash
python3 difftest.py
# Observed (Python 3.12.3; a different Python may shift counts slightly, but not the pattern):
# inverse -> b'DIFFTEST'
# v1: random-accepted-by-binary=0/200  mutants-accepted-by-binary=146/200  disagreements=150
#     mutant 146 e.g. mutant b'DiffTe\xf3t\n'
#     edge 4 e.g. edge:eof b''
# v2: random-accepted-by-binary=0/200  mutants-accepted-by-binary=146/200  disagreements=85
#     mutant 84 e.g. mutant b'DiffTe\xf3t\n'
#     edge 1 e.g. edge:highbit b'\xc4\xe9\xe6\xe6\xd4\xe5\xf3\xf4\n'
# v3: random-accepted-by-binary=0/200  mutants-accepted-by-binary=146/200  disagreements=0
```

#### Step 4 — Read the evidence

**The failed path, killed by evidence.**

- *Hypothesis A: "if it prints `ok`, my model is right."* `v1` accepts `DiffTest` and rejects everything else. It has **zero** disagreements on the 200 random inputs and **150** in total. The 146 near-miss disagreements are inputs the binary accepts and `v1` rejects.
- *Hypothesis B: "the check is case-insensitive."* `v2` accepts `DiffTest` and `DIFFTEST`, so a natural reading of the probes confirms it. It still disagrees 85 times. The smallest witness is the `highbit` edge input, where the binary says `ok` and `v2` says `no`. Instruction `4011e0 and eax,0x5f` is the line your model got wrong: `0xe9 & 0x5f = 0x49`, the same as `'i' & 0x5f`. The mask ignores two bits, bit 5 and bit 7, so every byte has four equivalent forms.

**Why the pools matter.**

| Pool | Binary accepted | `v1` caught | `v2` caught |
| --- | --- | --- | --- |
| 200 random | 0 | 0 | 0 |
| 200 near-miss | 146 | 146 | 84 |
| 10 edge | 5 of 10 | 4 | 1 |

Random inputs have almost no power here, because a random 8-byte string passes with negligible probability. Near-miss inputs and edge cases do the work. Keep the 200 random anyway. They are cheap, and they catch harness mistakes and wrong exit statuses.

**The flag, from the model.** `invert()` gives `DIFFTEST` as the canonical form. Each of the 8 positions has 4 equivalent byte values, so the accepted 8-byte strings number $4^8 = 65{,}536$ (derived, not exhaustively run). In a real challenge you submit the form the challenge expects, which is normally the canonical one.

---

### Faded Example

Same binary, you do the steps. Part 1 completes the front end of the model.

> [!question] Faded step 1 — complete `validate`'s front end
>
> 
>
```python
def validate(data: bytes) -> str:
    if not data: return ____                  # (1) verdict word when stdin is empty
    line = data[:____].split(b"\n")[0]        # (2) bytes fgets(buf, 0x40, stdin) can read
    s = line.split(____)[0]                   # (3) what ends the string inside check()
    # ... length gate, loop as in v3 ...
```
>
> Then predict the binary's verdict on `b"Diff\0est\n"`.
>
> > [!check]- Answer & Why  
> > (1) `"eof"`. `fgets` returns NULL, `test rax,rax` / `jne` falls through, and `mov eax,2` makes exit status 2. (2) `63`. The size argument `0x40` includes room for the terminating NUL. (3) `b"\0"`. `strlen` inside `check` stops at the first NUL, however many bytes follow. `Diff\0est` therefore has `n = 4`, fails the `n != 8` gate, and prints `no` (matches the `nul-inside` edge case, which agreed in all three models). By contrast, `DiffTest\0junk` has `n = 8` and is accepted, which is the `nul-after8` case.

Part 2 is to trace a disagreement back to an instruction.

> [!question] Faded step 2 — from disagreement to instruction  
> You keep `v2`. It says `no` on `DiffTe\xf3t\n` and the binary says `ok`. Without a debugger, use the annotated listing to explain, byte by byte, why the binary accepts the `\xf3`. Name the instruction.
>
> > [!check]- Answer & Why  
> > At position 6 the binary computes `0xf3 & 0x5f = 0x53`, the same as `'s' & 0x5f`. That happens at `4011e0 and eax,0x5f`, after `movzx` loaded the byte as unsigned. Everything after that sees `c = 0x53`, so `t` and `acc` are identical to the accepted case. `v2` computed `c = 0xf3` (it only handled a–z), so its `t` differs and it rejects. The fix is to mirror the instruction exactly: `c = b & 0x5f`. Confirm this in gdb with the recipe below.

---

### Boundary Conditions & Failure Modes

**The single-input trace recipe (use at the 30-minute mark).** This script was **not run** in the authoring sandbox, because gdb was absent. `[Unverified]` syntax. If gdb rejects a line, fix it and carry on. Addresses are from the Ubuntu build, so substitute yours.

```bash
# Base image: debian:12, package gdb (bookworm ships 13.x [Unverified])
cat > trace.gdb <<'EOF'
set disassembly-flavor intel
break *0x40120c
commands
  silent
  printf "i=%lu  t=%02x  want=%02x\n", *(unsigned long*)($rbp-0x10), *(unsigned char*)($rbp-0x1a), $al
  continue
end
run < probe.bin
EOF
gdb -q -batch -x trace.gdb ./chk
# Observed: not run here. Compare each printed t with your model's t for the same input.
# The first i where they differ names the model line to fix.
```

**Where the procedure breaks.**

- **Nondeterminism.** A check that depends on the clock or random numbers makes the diff noisy. Pin the inputs and repeat a failing input several times. If the verdict flips, it is not your model.
- **Verdict is the only observable.** Two models can agree on every verdict and still differ internally. Differences inside an accepted equivalence class (like our 4 forms per byte) only show up if you probe inside it. Near-miss mutants that flip bits 5 and 7 did this.
- **Harness bugs masquerade as disagreements.** If *all 200* random inputs disagree, suspect the harness first: a missing trailing newline, wrong stdin framing, or a wrong exit-status mapping.
- **Huge accepted-set vs. tiny search power.** If a check accepts one string in $2^{64}$, random inputs say nothing. Build near-miss inputs from the accepted string.
- **Anti-debug.** If the binary refuses to run under gdb (ptrace in strace), your *diagnosis* step breaks, but the black-box differential harness does not.
- **Hashes and big nonlinear state.** You can still reimplement and diff-test them, but you cannot invert them. Do not claim a flag from `validate` unless you actually invert it.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem — the pinned course binary  
> **Artifact:** the ch07.it01 binary (or the ch04.it04 binary). Run `sha256sum` on it first and record the hash.
>
> Without looking at your earlier solution script, do all of the following within the 90-minute timebox:
>
> 1. Write an annotated trace of its check, with every slot and every jump explained.
> 2. Write `validate(data)` from scratch, covering the front end (how it reads input) and the loop.
> 3. Differential-test it on 200 random inputs, 200 near-miss inputs and at least 10 edge cases. Include at least one case each for **length**, **NUL byte** and **high-bit byte**.
> 4. Get zero disagreements, then derive the flag from `validate` and confirm the binary accepts it.
> 5. For any disagreement you saw, keep the smallest failing input and name the instruction that explains it.
>
> **Stop and re-triage if** a disagreement is unexplained at 30 minutes: run the single-input trace.
>
> > [!check]- Answer & Why  
> > A correct submission shows: (a) the pinned hash; (b) the annotated trace, with a table mapping each instruction to a line of your model; (c) harness output with all three pools and zero disagreements; (d) a flag that the binary accepts; (e) for each disagreement along the way, one input and one instruction.
> >
> > Use the disagreement pattern to locate the fault:
> >
> > - *Only near-miss inputs disagree:* the accepted set is under-modelled. Look for ignored bits, case folding or a masked byte.
> > - *Only edge cases disagree:* the front end is mis-modelled (read size, newline strip, NUL handling).
> > - *Only the high-bit pool disagrees:* suspect signed vs. unsigned loads (`movsx` vs. `movzx`) or masks.
> > - *Everything disagrees:* suspect the harness.
> >
> > Why these criteria: a flag derived from a model nobody tested is a guess. The pools and the "name the instruction" requirement turn it into evidence.

> [!question] Novel case — a different front end  
> A different binary reads `argv[1]` instead of stdin. Its loop loads each byte with `movsx` instead of `movzx`. Which of your three edge categories disappears, which becomes sharper, and what input exposes the `movsx`?
>
> > [!check]- Answer & Why  
> > **NUL disappears.** Command-line arguments are NUL-terminated C strings, so you cannot pass an embedded NUL. The nearest equivalent edge is the empty argument `''`. **High-bit becomes sharper.** `movsx` sign-extends bytes `0x80`–`0xff` to negative 32-bit values. Any later 32-bit add, compare or signed jump (`jl`/`jg`) then behaves differently from the unsigned case. To expose it, put bytes `0x80`–`0xff` in each position and compare against a model that sign-extends. The length category stays as is, plus the question of whether the argument is missing entirely (`argc == 1`). Your harness must pass arguments instead of stdin.

---

### Retention Anchors

**Decision triggers**

- Annotated trace shows arithmetic over the input plus one verdict branch → write `validate()` before inverting anything.
- A model that "works" on the accepted input → run near-miss and edge pools before you trust it.
- The binary accepts inputs your model rejects → find the first instruction where state differs, on one input.

**Invariants**

- Reimplementation is the proof of understanding: the model must agree with the binary on every input you can think of.
- Any disagreement traces to one instruction.
- A solver or an inversion is only as good as the model fed to it.

**Common error traps**

- "It printed `ok`, so I'm done" validates one input out of tens of thousands.
- Believing random inputs test a check. They mostly test the reject path.
- Forgetting `& 0xff` at the store: here `4011f8` stores only `al`.
- Treating `movzx` vs. `movsx`, or `jb` vs. `jl`, as cosmetic. They change high-bit behaviour.
- Forgetting the front end: `fgets` reads at most 63 bytes, `strcspn` cuts at the newline, and `strlen` stops at the first NUL.

**Next:** ch08.it01 (Packed Binaries: Recognise, Unpack, Dump in Hostile and Non-Native Targets: Packers, Runtime Decoding, Bytecode, VMs).
