## Constraint Solving with z3: Declare, Don't Derive

> **What was and wasn't run**
>
> - **Challenge:** Google CTF 2020 Quals, reversing "beginner" (retired).
> - **Binary:** a **reconstruction** in C from constants in public write-ups, not the original file. It accepts the published flag.
> - **Observed on:** Ubuntu 24.04, gcc 13.3.0, gdb 15.1, Python 3.11.
> - **Target environment, not run here:** Debian 12 (`gcc`, `gdb`, `python3`, `python3-venv`). Your addresses may differ.
> - **z3 was not run.** It was unavailable and could not be installed. Expected z3 results are derived from a separate exhaustive search, shown at the end.

### Advance Organizer

**Where you are.** You can locate a check, trace it, and invert per-byte and position-dependent transforms.

**Refreshers.**

- *Position-dependent transforms:* an output byte may depend on where the input byte sits or on state from earlier bytes, so order matters.
- *XOR involution:* `(a ^ k) ^ k == a`.

**Problem.** Some checks can be inverted by hand, but the bookkeeping (shuffles, carries, chains of dependencies) is error-prone. A **solver** lets you state what must be true and searches for values that make it true.

**Three terms**

- **Constraint:** a statement that must hold, such as "output byte 0 equals input byte 0".
- **BitVec:** z3's fixed-width bit string. `BitVec("x0", 8)` is an unknown byte whose arithmetic wraps at $2^8$.
- **Model:** one assignment of values to the unknowns that satisfies every constraint. z3 answers `sat` (there is one) or `unsat` (there is none).

This check is a system of equations mixing addition and XOR, so it is not linear in the strict mathematical sense. A purely linear check is transcribed the same way.

**Timebox: 75 min**

| Step | Minutes | Stop and re-triage if |
| --- | --- | --- |
| Trace the check | 25 | You cannot say which operands reach the compare |
| Extract constants | 10 | Dumped bytes disagree with the registers in gdb |
| Write the model | 20 | An instruction's effect is still a guess |
| Solve | 5 max | No answer in 5 min: model too wide, or a hash. Return to hand inversion |
| Sanity check and verify | 15 | The binary rejects the answer: fix the model, don't resubmit |

> [!question] Entry Prediction  
> The check requires `out0 = (in2 + 0xEF) ^ 0x76` and `out0 == in0`. The correct input has `in0 = 'C'` (0x43) and `in2 = 'F'` (0x46). If you compute this with ordinary unlimited integers, does the equation hold? Commit to yes or no, with a reason.

> [!check]- Answer & Why  
> **No.** `0x46 + 0xEF = 0x135`, and `0x135 ^ 0x76 = 0x143`, not `0x43`. A byte keeps only the low 8 bits: `0x35 ^ 0x76 = 0x43`.
>
> Observed:
>
> 
>
```text
$ python3.11 -c 'print(hex((0x46+0xEF)^0x76), hex(((0x46+0xEF)&0xff)^0x76))'
0x143 0x43
```
>
> Width is part of the check. Leave it out and you are solving a different problem.

### Concrete-to-Abstract Model

#### Get the artifact

Save as `chk.c`:

```c
// Reconstruction of Google CTF 2020 Quals "reversing/beginner" check, from published write-ups
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <tmmintrin.h>
static const uint8_t SHUFFLE[16]={0x02,0x06,0x07,0x01,0x05,0x0b,0x09,0x0e,0x03,0x0f,0x04,0x08,0x0a,0x0c,0x0d,0x00};
static const uint8_t ADD32[16]={0xef,0xbe,0xad,0xde,0xad,0xde,0xe1,0xfe,0x37,0x13,0x37,0x13,0x66,0x74,0x63,0x67};
static const uint8_t XOR[16]={0x76,0x58,0xb4,0x49,0x8d,0x1a,0x5f,0x38,0xd4,0x23,0xf8,0x34,0xeb,0x86,0xf9,0xaa};
int main(void){
  char in[16]={0}, out[16];
  printf("Flag: ");
  if(scanf("%15s",in)!=1) return 2;
  __m128i x=_mm_loadu_si128((const __m128i*)in);
  x=_mm_shuffle_epi8(x,_mm_loadu_si128((const __m128i*)SHUFFLE));
  x=_mm_add_epi32(x,_mm_loadu_si128((const __m128i*)ADD32));
  x=_mm_xor_si128(x,_mm_loadu_si128((const __m128i*)XOR));
  _mm_storeu_si128((__m128i*)out,x);
  if(!strncmp(in,out,16) && !strncmp(out,"CTF{",4)){puts("SUCCESS");return 0;}
  puts("FAILURE");return 1;
}
```

The source is here so you can build the target. Treat the binary as your evidence from now on.

```bash
# Observed: Ubuntu 24.04, gcc 13.3.0 (target: Debian 12, package gcc)
gcc -O1 -mssse3 -fno-builtin -no-pie -o chk chk.c
echo 'CTF{S1MDf0rM3!}' | ./chk; echo $?    # published flag
echo 'CTF{AAAAAAAAAA}' | ./chk; echo $?
```

```text
Flag: SUCCESS
0
Flag: FAILURE
1
```

#### Read the instructions

Three new instructions work on `xmm0`, a 128-bit register holding 16 bytes:

| Instruction | Effect |
| --- | --- |
| `pshufb` | Rearranges bytes: here `new[i] = old[SHUF[i]]` |
| `paddd` | Four **separate** 32-bit additions. Each 4-byte group is a **lane**; carries never cross lanes |
| `pxor` | XOR across all 128 bits |

```bash
# Observed: Ubuntu 24.04, binutils objdump (target: Debian 12, package binutils)
objdump -d -M intel --no-show-raw-insn chk | awk '/<main>:/,/^$/'
```

Excerpt, annotated:

```text
401212: movdqa xmm0,XMMWORD PTR [rsp]       ; load 16 input bytes from the stack
401217: pshufb xmm0,XMMWORD PTR [rip+0xe10] ; permute, indexes at 0x402030
401220: paddd  xmm0,XMMWORD PTR [rip+0xe18] ; add 4 words from 0x402040
401228: pxor   xmm0,XMMWORD PTR [rip+0xe20] ; XOR key at 0x402050
401230: movaps XMMWORD PTR [rsp+0x10],xmm0  ; result -> second stack buffer
401235: lea    rsi,[rsp+0x10]               ; arg 2 = transformed bytes
40123a: mov    rdi,rsp                      ; arg 1 = your input
40123d: mov    edx,0x10                     ; compare up to 16 (stops at NUL)
401242: call   401080 <strncmp@plt>
401247: test   eax,eax
401249: jne    401267                       ; differ -> FAILURE
...
40125c: call   401080 <strncmp@plt>         ; result must start "CTF{"
```

```bash
# Observed: Ubuntu 24.04, binutils objdump
objdump -s -j .rodata chk
```

```text
 402030 02060701 050b090e 030f0408 0a0c0d00  ................
 402040 efbeadde addee1fe 37133713 66746367  ........7.7.ftcg
 402050 7658b449 8d1a5f38 d423f834 eb86f9aa  vX.I.._8.#.4....
```

#### Watch the registers

```bash
# Observed: Ubuntu 24.04, gdb 15.1 (target: Debian 12, package gdb)
echo 'CTF{S1MDf0rM3!}' > good.txt
gdb -q -batch -ex 'break *0x401217' -ex 'run < good.txt' \
  -ex 'p/x $xmm0.v16_int8' -ex 'si' -ex 'p/x $xmm0.v16_int8' \
  -ex 'si' -ex 'p/x $xmm0.v16_int8' -ex 'si' -ex 'p/x $xmm0.v16_int8' ./chk
```

```text
$1 = {0x43, 0x54, 0x46, 0x7b, 0x53, 0x31, 0x4d, 0x44, 0x66, 0x30, 0x72, 0x4d, 0x33, 0x21, 0x7d, 0x0}
$2 = {0x46, 0x4d, 0x44, 0x54, 0x31, 0x4d, 0x30, 0x7d, 0x7b, 0x0, 0x53, 0x66, 0x72, 0x33, 0x21, 0x43}
$3 = {0x35, 0xc, 0xf2, 0x32, 0xde, 0x2b, 0x12, 0x7c, 0xb2, 0x13, 0x8a, 0x79, 0xd8, 0xa7, 0x84, 0xaa}
$4 = {0x43, 0x54, 0x46, 0x7b, 0x53, 0x31, 0x4d, 0x44, 0x66, 0x30, 0x72, 0x4d, 0x33, 0x21, 0x7d, 0x0}
```

| Line | State | How to read it |
| --- | --- | --- |
| `$1` | input | `C T F { ...` and a NUL |
| `$2` | after `pshufb` | byte 0 is `0x46`, which was input byte 2 |
| `$3` | after `paddd` | lane 0: `0x54444D46 + 0xDEADBEEF` keeps `0x32F20C35` (little-endian: `35 0c f2 32`) |
| `$4` | after `pxor` | identical to `$1`, so the check passes |

#### The structure

```mermaid
flowchart LR
    I["input: 16 unknown bytes"] --> P["pshufb: permute positions"]
    P --> A["paddd: 4 lanes, each mod 2^32"]
    A --> X["pxor: 16 key bytes"]
    X --> C{"output == input?"}
    I --> C
    C -->|"yes, and starts CTF{"| S["SUCCESS"]
    C -->|no| F["FAILURE"]
```

**Invariant:** for the accepted input $x$, with permutation $P$, per-lane addition $\boxplus$ and key $K$:

$$
(P(x) \boxplus A) \oplus K = x
$$

#### Show the decision

**Trigger:** the compare is between your input and a transform *of that same input*. There is no stored expected array to run backwards.

| Alternative | Verdict |
| --- | --- |
| Read the secret from the `strncmp` arguments | Rejected: argument 2 is the transform of your guess, not the flag |
| Brute force | Rejected: 10 unknown printable characters is about $95^{10} \approx 6\times10^{19}$ |
| Hand inversion | Possible, but a chain through all 16 positions with carries |
| z3 | Chosen: 16 byte unknowns, short transform, exact widths |

The hand chain starts like this. From `in0 = 'C'`:

$$
in_2 = ((\texttt{0x43} \oplus \texttt{0x76}) - \texttt{0xEF}) \bmod 256 = \texttt{0x46}
$$

The next link gives `in7`, but it needs the carry out of byte 1, which depends on `in6`, which you have not recovered yet. You must guess and backtrack. The solver does that bookkeeping.

### Worked -> Faded Practice + Misconception Repair

#### Worked example

| Seen in trace | Write in z3 | Why |
| --- | --- | --- |
| 16 input bytes | 16 `BitVec(..., 8)` | The unknowns are bytes |
| `pshufb` | reindex a Python list | Moving bytes needs no arithmetic |
| `paddd` | join 4 bytes into 32 bits, add | Carries must move within a lane |
| little-endian lane | `Concat(b3,b2,b1,b0)` | `Concat` takes the most significant part first |
| `pxor` | `Extract` each byte, `^ key` | `Extract(high, low, v)` slices bits |
| `strncmp` results | `==` constraints | Success *is* the constraint |

Save as `solve.py`:

```python
from z3 import BitVec, Concat, Extract, Solver, sat, Or

SHUF = bytes.fromhex("0206070105 0b090e030f04080a0c0d00")
ADD  = bytes.fromhex("efbeadde addee1fe 37133713 66746367")
KEY  = bytes.fromhex("7658b449 8d1a5f38 d423f834 eb86f9aa")

x = [BitVec(f"x{i}", 8) for i in range(16)]          # one unknown per input byte
shuffled = [x[j] for j in SHUF]                      # pshufb

def word(bs):                                        # little-endian: bs[3] is most significant
    return Concat(bs[3], bs[2], bs[1], bs[0])

s = Solver()
for lane in range(4):
    i = 4 * lane
    a = int.from_bytes(ADD[i:i+4], "little")
    total = word(shuffled[i:i+4]) + a                # paddd: wraps at 2^32
    for k in range(4):                               # pxor, then must equal the input
        s.add(Extract(8*k+7, 8*k, total) ^ KEY[i+k] == x[i+k])

for i, c in enumerate(b"CTF{"):                      # second strncmp
    s.add(x[i] == c)

assert s.check() == sat, s.check()
m = s.model()
flag = bytes(m.eval(v, model_completion=True).as_long() for v in x)
print(flag)

s.add(Or([v != b for v, b in zip(x, flag)]))         # block this model: is there another?
print("second solution:", s.check())
```

```bash
# NOT RUN. Debian 12, python3.11, z3-solver==4.15.0.0 from PyPI
python3.11 -m venv v && . v/bin/activate
pip install z3-solver==4.15.0.0
timeout 300 python solve.py; echo $?    # exit 124 means the 5-minute limit hit
```

**Expected, not observed:** the bytes `CTF{S1MDf0rM3!}\x00`, then `second solution: unsat`.

What was checked: I ran this script against a stand-in module (not z3) that substitutes the published flag's bytes, and every constraint held. That tests the transcription, not z3 or its API. The binary accepting that flag is the observed run above.

angr is a heavier free tool that explores binaries automatically. You do not need it here.

#### Sanity check the model before trusting it

| Check | How | Catches |
| --- | --- | --- |
| Model matches machine | Fix `x` to any input; compare the model's transformed bytes with gdb | Wrong order, width or constant |
| Uniqueness | Block the model and solve again | Missing constraints |
| Final judge | Feed the answer to the binary and read `$?` | Everything else |

For the first check, use the wrong input in the failed path below. Your model should turn it into the same bytes gdb shows.

If you later add range limits, note that `<=` on a BitVec is **signed**. Use `ULE` and `UGE` for unsigned byte ranges.

#### Failed path: the carry is wrong

**Wrong hypothesis:** "These are byte operations, so each byte can be solved on its own width."

A [published write-up](https://github.com/TFNS/writeups/blob/master/2020-08-24-GoogleCTF/beginner/README.md) reports that its solver first produced `CTF{S1NCf0rM3!}`, caused by a carry error. On the rebuilt binary:

```bash
# Observed: Ubuntu 24.04, gdb 15.1
echo 'CTF{S1NCf0rM3!}' | ./chk; echo $?
echo 'CTF{S1NCf0rM3!}' > bad.txt
gdb -q -batch -ex 'break *0x401242' -ex 'run < bad.txt' -ex 'x/s $rdi' -ex 'x/s $rsi' ./chk
```

```text
Flag: FAILURE
1
0x7fffffff9710:	"CTF{S1NCf0rM3!}"
0x7fffffff9720:	"CUE{S1MDf0rM3!}"
```

(gdb startup lines omitted.)

**Evidence that kills it:** the two strings differ, so the binary rejects the answer, however plausible it looks.

An extreme version of the mistake drops every carry (`shuffled[i] + ADD[i]` on 8 bits). The exhaustive search finds **no** solution for that model, so z3 should report `unsat`. An `unsat` for a check that a real flag passes means your model is wrong.

**The related `Int` mistake.** `Int` is an unbounded integer: it never wraps, as in the `0x143` result above. In z3py it also has no `^` operator, so this script would fail with a type error (not run here). Use BitVecs at the machine's width.

#### Misconception repair

> **"The solver replaces understanding the check."**  
> It does not. z3 never reads the binary. It solves the equations *you typed*. Lane width, byte order, permutation direction and the `CTF{` test all came from your trace. A wrong transcription gives a correct answer to the wrong question.

#### Faded practice

> [!question] Finish byte 1  
> Byte 0's sum was `0x135`. Byte 1 of the shuffled data is `0x4D`, its add byte is `0xBE`, its key byte `0x58`.
>
> 1. Compute output byte 1.
> 2. Fill the blanks for lane 0 only:
>
> 
>
```python
total = Concat(____, ____, ____, ____) + 0x________
s.add(Extract(____, ____, total) ^ 0x58 == x[1])
```

> [!check]- Answer & Why
>
> 1. `0x4D + 0xBE + 1 = 0x10C`. Keep `0x0C`, then `0x0C ^ 0x58 = 0x54 = 'T'`, which equals input byte 1. Without the carry you get `0x0B ^ 0x58 = 0x53 = 'S'`, which fails.
> 2. Code:
>
> 
>
```python
total = Concat(x[1], x[7], x[6], x[2]) + 0xDEADBEEF
s.add(Extract(15, 8, total) ^ 0x58 == x[1])
```
>
> The shuffled lane is `x[2], x[6], x[7], x[1]` in memory order. `Concat` needs it reversed. Byte 1 occupies bits 15 down to 8.

### Exit Check (Production & Transfer)

> [!question] 1. Explain the limit  
> A different check computes SHA-256 of your input and compares it with 32 stored bytes. You can write that as BitVec operations. Why should you still expect z3 to fail?

> [!check]- Answer & Why  
> SHA-256 is a **cryptographic hash**: a function designed so that no practical way is known to find an input from its output. It mixes the input through 64 rounds of rotations, XORs, ANDs and modular additions, so each output bit depends on the input in a large, tangled, nonlinear way.
>
> Being able to *state* the constraints does not make them *easy to satisfy*. The solver finds little structure to exploit and its search approaches brute force.
>
> What to do: stop at 5 minutes and re-triage. Ask whether the input space is small enough to brute force (for example, a short or mostly known string), or whether there is another route such as patching the verdict branch. A patch passes the check but does not recover the input.
>
> "Hash" alone is not the test. A tiny homemade hash over a short input may be solvable.

> [!question] 2. Transfer to a changed instruction  
> This is a hypothetical variant of the retired check: `paddd` becomes `paddq` (two independent **64-bit** additions), with the same constant bytes.
>
> - What changes in `solve.py`?
> - What should z3 report with the `CTF{` constraints, and without them?

> [!check]- Answer & Why
>
> 
>
```python
for lane in range(2):
    i = 8 * lane
    a = int.from_bytes(ADD[i:i+8], "little")
    total = Concat(*shuffled[i:i+8][::-1]) + a
    for k in range(8):
        s.add(Extract(8*k+7, 8*k, total) ^ KEY[i+k] == x[i+k])
```
>
> - **With `CTF{`:** `unsat`.
> - **Without it:** `sat`. The exhaustive search finds exactly two solutions, both full of non-printable bytes. Blocking the first yields the second; blocking both gives `unsat`.
>
> **Why:** carries now cross from byte 3 to 4 and from byte 11 to 12, so the equations differ. And `sat` only means "satisfies what you wrote". It does not mean "this is the flag". (These results come from the search script below, not a z3 run.)

> [!note]- Independent cross-check: what was run in place of z3  
> It relies on this permutation forming one 16-step cycle: guess every carry and `in0`, derive the rest, keep only consistent cases.
>
> 
>
```python
from itertools import product
S = bytes.fromhex("0206070105 0b090e030f04080a0c0d00")
A = bytes.fromhex("efbeadde addee1fe 37133713 66746367")
K = bytes.fromhex("7658b449 8d1a5f38 d423f834 eb86f9aa")

cycle = [0]                                   # S is one 16-step cycle
while S[cycle[-1]] != 0:
    cycle.append(S[cycle[-1]])

for width in (1, 4, 8):                       # bytes per add lane
    inner = [i for i in range(16) if i % width != width - 1]
    found = []
    for bits in product((0, 1), repeat=len(inner)):    # guess every carry
        c = [0] * 16
        for i, b in zip(inner, bits):
            c[i + 1] = b
        for first in range(256):                       # guess in[0]
            x = {0: first}
            for a, b in zip(cycle, cycle[1:]):         # invert round the cycle
                x[b] = ((x[a] ^ K[a]) - A[a] - c[a]) & 255
            z = cycle[-1]
            if x[z] != ((first + A[z] + c[z]) & 255) ^ K[z]:
                continue
            if all(c[i+1] == (x[S[i]] + A[i] + c[i]) >> 8 for i in inner):
                found.append(bytes(x[i] for i in range(16)))
    print(width, len(set(found)), sorted(set(found)))
```
>
> Observed (Ubuntu 24.04, Python 3.11, standard library only, about 15 s):
>
> 
>
```text
1 0 []
4 1 [b'CTF{S1MDf0rM3!}\x00']
8 2 [b"\xba'\xddOn5\xc0\xbbR\xbd]Q(\x1a\x84\x8b", b'\xf3D\x96j\xa2\x81]tu "\xbccQM\xf0']
```

### Retention Anchors

**Core primitives**

- `BitVec(name, width)`: an unknown that wraps like the machine.
- `Concat` (most significant first) and `Extract(high, low, v)`: move between bytes and words.
- `Solver`, `add`, `check`, `model`.

**Causal edges**

- Trace → operations, widths, order → constraints → model → **binary verdict**.
- Wrong width → wrong carries → rejected answer or `unsat`.
- Too few constraints → extra models that satisfy your equations but may not be the flag.

**Boundary conditions**

- Good fit: short, exact transforms that are tedious to invert.
- Poor fit: cryptographic hashes and large nonlinear state.
- No answer in 5 minutes: stop, narrow the model or invert by hand.
- `sat` is a candidate. Exit status 0 from the target is the proof it passes. Here that target is a reconstruction, so it is not proof about the original file.

**Spiral links:** XOR undoes itself (ch00.it02), fixed widths and little-endian layout decide the carries (ch00.it03), and the permutation is ch07.it02 inside one instruction.

**Next:** ch07.it04, reimplementing and testing the check.

**Sources:**

- [bcaller: Google CTF 2020 write-up](https://gist.github.com/bcaller/72c860e6046ff9a287ae8364aaff21d8) (constants, flag)
- [TFNS: beginner write-up](https://github.com/TFNS/writeups/blob/master/2020-08-24-GoogleCTF/beginner/README.md) (constants, flag, carry error)
- [pleasedonthack.me: Google CTF 2020 beginner](https://pleasedonthack.me/blog/Google-CTF-2020-beginner/) (constants, order of operations)
- [PyPI: z3-solver 4.15.0.0](https://pypi.org/project/z3-solver/4.15.0.0/) (version pin)
