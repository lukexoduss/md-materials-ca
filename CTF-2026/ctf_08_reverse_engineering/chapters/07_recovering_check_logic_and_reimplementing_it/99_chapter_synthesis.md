## Chapter 7 Synthesis: Recovering Check Logic and Reimplementing It

Chapter 7 is one loop, repeated: read the artifact, name the pattern, invert or declare it, then prove the result against a model and against the binary. Each unit answers one question in that loop. Unit 1 asks what the single-step inverse is. Unit 2 asks which pattern you are in when that inverse stops working. Unit 3 asks who does the inverting. Unit 4 asks whether your model of the check is correct at all.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Annotated trace or disassembly"] --> B["Locate the cmp against the expected array E"]
    B --> C{"What feeds the cmp one step above it?"}
    C -->|"f of input at i only, no use of i"| D["Transform-then-compare (it01)"]
    C -->|"Key or branch reads i, or counter slot used in arithmetic"| E["Index-dependent (it02)"]
    C -->|"A slot is read before it is written in the body"| F["Accumulator (it02)"]
    C -->|"Read index differs from write index"| G["Permutation (it02)"]
    D --> H["Hand inverse: opposite op, reverse the order, mask with 0xff"]
    E --> I["Per-byte inverse that takes i"]
    F --> J["Front to back: s at i = f inverse of E at i and E at i-1"]
    G --> K["Build src table, then sol at src of i = target at i"]
    D --> Z["Declare operations in z3 with exact widths (it03)"]
    E --> Z
    F --> Z
    H --> L["Candidate input"]
    I --> L
    J --> L
    K --> L
    Z --> L
    L --> M["Reimplement validate and differential-test it (it04)"]
    M -->|"Model agrees with binary on near-miss and edge pools"| N["Binary verdict: exit status 0"]
    M -->|"Disagreement"| O["Find first instruction where state differs on one input"]
    O --> A
    P["Error traps: width, 0xff mask, movzx or movsx, loop bound, front-end limits"] -.-> M
    P -.-> H
    P -.-> Z
```

Read it from the top. The pattern name decides the inverse, and the inverse (or the solver) only produces a candidate. The model check and the binary's exit status decide whether you are finished. Every disagreement loops back to the trace, never to guessing.

### Side-by-Side Discrimination Table

**Which pattern is this?**

|  | Transform-then-compare (it01) | Index-dependent (it02) | Accumulator (it02) | Permutation (it02) |
| --- | --- | --- | --- | --- |
| **Artifact signal** | `cmp` against an indexed load from `lea reg,[rip+…]`; one op such as `xor`, `add`, `sub` or a rotate one step above it | `and eax,1`, a branch on the counter, or the counter slot used in arithmetic | A slot read before it is written in the body, and set before the loop | Read formula differs from write formula (`0x17 - i`, `0x2e - i`) |
| **Effect of changing one input byte** | Only the same output position changes | Same position changes, but the key depends on that position | That output and every later output change | A different output position changes |
| **Solve move** | Invert the op, reverse the order, `& 0xff` | Per-byte inverse that takes $i$ | Front to back, using the previous **output** from E | Build `src[output] = input index`, then `sol[src[i]] = target[i]` |
| **Classic failure** | Applying instead of inverting (XOR hides it); undoing a two-step transform in the original order | One inverse applied to every byte when a branch on $i$ chose the forward key | Using the previous input; skipping the seed and the first element | Trusting a table that does not hold each input index exactly once |
| **Quick test** | Is the candidate printable? If not, check direction and constant | Does the code read $i$? | Is the slot read before written? A leftover value in the first trace row does not count | Do read and write indices differ? |

**Who does the inverting, and what proves it?**

| Situation | Prefer | Why | Failure mode |
| --- | --- | --- | --- |
| One or two invertible instructions per byte | Hand inversion | Fast and transparent | Forgetting `& 0xff`, wrong undo order |
| Short, exact, mixed operations that are tedious to invert | z3 with `BitVec` | You declare operations and widths; the solver derives | Wrong width means wrong carries, so `unsat` or a rejected answer; too few constraints means extra models |
| Hash-like or large nonlinear state | Neither; stop after about 5 minutes and narrow the model or invert by hand | Poor fit for a solver | Burning time on a model that will not finish |
| A "working" model or a solver answer disagrees with the binary | Reimplement and differential-test | The model is the thing that is wrong, so fix it before solving anything | Testing only the accepted input, or random inputs that mostly hit the reject path |
| Any candidate, from any method | Binary exit status | It is the only verdict that counts | Treating `sat` or one `ok` as proof |

**Look-alikes that bite:**

- A trace row shows state **before** the instruction runs, not after.
- `jle 0x1f` means $i \le 31$, which is 32 iterations. `cmp 0x16` with `jg` means $i \le 22$ is transformed.
- `movzx` and `movsx`, or `jb` and `jl`, change high-bit behaviour, so they are not cosmetic.

### Interleaved Practice Set

> [!question] Problem 1: Two steps, one bound  
> A loop body does `movzx eax, byte [input+i]`, then `add eax, 0x13`, then `xor eax, 0x5a`, then `cmp al` against `E[i]` loaded from a `lea`/rip-relative table. The loop test is `cmp dword [rbp-0x14], 0x1` followed by `jle`. `E` starts `2c 3f`.  
> (a) How many bytes does the loop check? (b) Recover them. (c) Your friend gets `Cv` by subtracting first. Why is "it's printable" not enough to rule that out, and what should both of you do?

> [!check]- Answer & Why  
> **(a)** `jle 0x1` means $i \le 1$, so 2 iterations, not 1.
>
> **(b)** The table is the **output** of the transform, so undo in reverse order: XOR first, then subtract.
>
> - `0x2c ^ 0x5a = 0x76`, then `(0x76 - 0x13) & 0xff = 0x63` → `c`
> - `0x3f ^ 0x5a = 0x65`, then `(0x65 - 0x13) & 0xff = 0x52` → `R`
>
> The input is `cR`. Forward check for `R`: `0x52 + 0x13 = 0x65`, and `0x65 ^ 0x5a = 0x3f`. ✓
>
> **(c)** Subtracting first undoes the steps in the original order. It gives `0x43` and `0x76` (`Cv`), which are both printable. Forward check: `0x43 + 0x13 = 0x56`, and `0x56 ^ 0x5a = 0x0c`, which is not `0x2c`, so `Cv` fails. A printable candidate only tells you the direction is not obviously wrong. Write `validate()` for the two-step transform, run both candidates through it, then confirm the survivor by the binary's exit status.

> [!question] Problem 2: The slot that remembers  
> The loop body loads a byte from `[rbp-8]`, does `add al, byte [input+i]`, stores `al` back to `[rbp-8]`, then compares `al` to `E[i]`. `[rbp-8]` is set to 0 before the loop. `E` starts `41 92 f4`.  
> (a) Which pattern is this, and which fact in the body proves it? (b) Recover the first three bytes. (c) A teammate subtracts the previous **input** instead and gets a non-printable third byte. Which byte, and what does that tell you?

> [!check]- Answer & Why  
> **(a)** Accumulator. The slot at `[rbp-8]` is read before it is written in the body, and it is seeded before the loop. A one-byte change would spread to every later output.
>
> **(b)** Front to back using the previous **output** from `E`, with seed 0:
>
> - `s0 = 0x41 - 0 = 0x41` → `A`
> - `s1 = (0x92 - 0x41) & 0xff = 0x51` → `Q`
> - `s2 = (0xf4 - 0x92) & 0xff = 0x62` → `b`
>
> The input starts `AQb`.
>
> **(c)** The third byte. Using the previous input gives `0xf4 - 0x51 = 0xa3`, which is non-printable. The previous output is already sitting in `E`, so the previous input is never the right thing to subtract. Since the check is `acc = acc + s`, a non-printable result is the cue to stop and check direction and constants before anything else.

> [!question] Problem 3: `sat`, but the binary says no  
> You model a check in z3 using Python integers and `Concat` over four input bytes. z3 returns `sat` and gives a model. You type the resulting string into the target and the exit status is 1. List, in order, what you would check, linking at least three different causes from this chapter.

> [!check]- Answer & Why  
> `sat` is a candidate, not a proof. The binary's exit status decides. Work through these in order:
>
> 1. **Reproduce on one input.** Run your `validate()` reimplementation on the candidate. If it says accept while the binary rejects, your model is wrong. Find the first instruction where state differs on that one input, not on a pile of inputs.
> 2. **Widths.** Plain Python integers do not wrap, so declare `BitVec(name, 8)` and `BitVec(name, 32)` to match the machine. A wrong width means wrong carries. The store at `4011f8` writes only `al`, so the mask must be there too. Also check `Concat` order (most significant first) against little-endian layout.
> 3. **Instruction semantics.** `movzx` or `movsx`, `jb` or `jl`, and the loop bound (`jle 0x1f` is 32 iterations) are not cosmetic.
> 4. **Front end.** `fgets` reads at most 63 bytes, `strcspn` cuts at the newline, and `strlen` stops at the first NUL. A candidate containing a newline or NUL, or one that is too long, is cut before the check ever sees it.
> 5. **Too few constraints.** The solver may have returned a different model that satisfies your equations but is not the flag. Add constraints (such as printable range) or compare against the binary on several models.
>
> Then run near-miss and edge pools against both the model and the binary. Random inputs mostly test the reject path, so they prove little.

> [!question] Problem 4: Three snippets, three inverses  
> Name the pattern and give the inverse for each. All three compare their output to an expected array `E`.  
> (a) `and eax,1`, then a branch: if the result is 0 the byte goes through `xor 0x21`, otherwise through `add 5`.  
> (b) For $i$ from 0 to 15: `out[0x0f - i] = in[i] ^ 0x33`, then `out` is compared with `E`.  
> (c) `shl al,3` on a copy, `shr bl,5` on the original, then `or al,bl`.

> [!check]- Answer & Why  
> **(a)** Index-dependent. The code reads $i$, so the inverse takes $i$. For even $i$: `in[i] = E[i] ^ 0x21`. For odd $i$: `in[i] = (E[i] - 5) & 0xff`. Applying one inverse to every byte is the classic trap.
>
> **(b)** Permutation. The read index is $i$ and the write index is $15 - i$, so `src[p] = 15 - p`. First confirm the table holds each input index exactly once. Then `sol[15 - p] = E[p] ^ 0x33` for each output position $p$. A one-byte change in the input lands at a different output position.
>
> **(c)** Transform-then-compare, in the rotate family. A shift-shift-or triple whose shift amounts add to 8 is a rotate left by 3 on a byte. Undo it by rotating the other way: rotate right by 3 within 8 bits. Mask with `& 0xff`, since the intermediate values are wider than a byte.

### Novel Transfer Challenge

> [!question] Key table, running total, and two tables to tell apart  
> A checker reads 3 input bytes. The loop test is `cmp 2` followed by `jle`. For each $i$:
>
> 1. `t = input[i] ^ K[i]`, where `K = 10 a0 30` is loaded from a `lea`/rip-relative table.
> 2. `acc = (acc + t) & 0xff`, where `acc` is a byte slot seeded with 0 before the loop.
> 3. `cmp acc` against `E[i]`, where `E = 43 08 5b` is loaded from a **second** `lea`/rip-relative table.
>
> (a) Which pattern(s) is this, and which of the two tables is the expected array? (b) Recover the input. (c) What does a one-byte change in `input[0]` do to the outputs, and what would you declare if you used z3? (d) What finishes the job?

> [!check]- Answer & Why  
> **(a)** This is two patterns stacked. Step 2 is an accumulator, because `acc` is read before it is written and is seeded before the loop. Step 1 is an index-dependent per-byte transform, because the XOR key `K[i]` changes with $i$. The expected array is the table that feeds the `cmp`, which is `E`. `K` feeds the `xor`, so it is a key, not a target. The expected array is always the **output** of the transform.
>
> **(b)** Work front to back, undoing the accumulator first and the XOR second, in the reverse of the forward order. Seed 0, mask with `& 0xff`:
>
> - `t0 = 0x43`, `t1 = (0x08 - 0x43) & 0xff = 0xc5` (the subtraction wraps), `t2 = (0x5b - 0x08) & 0xff = 0x53`
> - `in0 = 0x43 ^ 0x10 = 0x53` → `S`, `in1 = 0xc5 ^ 0xa0 = 0x65` → `e`, `in2 = 0x53 ^ 0x30 = 0x63` → `c`
>
> The input is `Sec`. Forward check: `0x53^0x10 = 0x43`, then `0x43 + (0x65^0xa0) = 0x43 + 0xc5 = 0x108`, and `& 0xff` gives `0x08`. Then `0x08 + (0x63^0x30) = 0x08 + 0x53 = 0x5b`. ✓
>
> **(c)** Changing `input[0]` changes `acc` at position 0 and therefore every later output, which is the accumulator signature. If you used z3, declare three 8-bit `BitVec`s, build `acc` with 8-bit addition so it wraps like the machine, and constrain each running total to equal its `E` entry. Add a printable-range constraint to avoid extra models. This is a good fit: it is short and exact, with no hash-like mixing.
>
> **(d)** Reimplement it as `validate()` with the `& 0xff` and the 3-iteration bound, then run near-miss inputs (flip one byte, shift a byte by one) and edge inputs (newline, NUL, over-long input) through both the model and the binary. Only the binary's exit status counts as the verdict. If a recovered input disagrees, find the first instruction where state differs on that single input.
