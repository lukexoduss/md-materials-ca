## Transform-Then-Compare Checks: Invert the Per-Byte Transform

### Advance Organizer

**Goal.** Take a binary that prints "Access denied!", find the 32 bytes it compares against, find the one-line transform it applies to your input before comparing, run that transform backwards in Python, and feed the result to the original binary.

**When this applies.** The verdict branch (the `je`/`jne` that picks success or failure) sits at the bottom of a loop. Inside the loop, an instruction changes one input byte, and a `cmp` then checks it against a byte read from a fixed address. No `strcmp` or `memcmp` call is involved.

**Refreshers (one sentence each).**

- ch05.it04: a decompiler's pseudo-C is a hypothesis, so it is checked against the trace.
- ch00.it05: `bytes.fromhex`, `ord`/`chr` and a byte-level loop are enough to write a solver without help.
- ch06.it01: `break *ADDR` plus a `commands` block can print registers every time a line runs.

**Timebox (novice): 90 minutes total.** Spend about 20 minutes on triage and the trace, 20 on extraction, 15 on the inverse, and keep the rest in reserve.

**Stop and re-triage if:**

- 20 minutes pass and you still can't find a `cmp` inside a loop that reads from a `lea reg,[rip+…]` address. Go back to the verdict-branch method from chapter 5.
- Your candidate has more than a couple of non-printable bytes. The direction or the constant is wrong.
- The inverse is right for 31 of 32 bytes. Look for an off-by-one in the index or an 8-bit wrap (see Boundary Conditions).

**Artifact and environment.**

- The real artifact is the check logic of picoCTF 2019 **vault-door-6** (Java, retired, still hosted in the picoGym archive).
- A Java source file doesn't give you a native register trace, so I wrote a **C port** of its check for this unit. It has the same transform and the same 32 expected bytes, and it is compiled and stripped so it behaves like an unseen binary.
- I could not re-fetch the original Java source here. I transcribed the array and the `^ 0x55` loop from it. [Unverified against the live archive] The decoded result below reads as coherent text, which is strong evidence the transcription is right, but compare it against the picoGym copy.
- Every block below was run in an **Ubuntu 24.04.5** sandbox. Debian 12 or Kali should accept the same commands, but I did not run them there [Unverified]. Package versions and compiler output will differ on bookworm, so do not copy my addresses. Find yours using the pattern in the trace.

```bash
# Base image: ubuntu:24.04 (observed). Debian 12 / Kali: same packages expected [Unverified]
apt-get update && apt-get install -y gcc gdb binutils python3 xxd file
gcc --version | head -1   # observed: gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0
gdb --version | head -1   # observed: GNU gdb (Ubuntu 15.1-1ubuntu1~24.04.1) 15.1
python3 --version         # observed: Python 3.12.3
```

> [!note]- Build source for the C port (instructor copy: do not read before you trace)
>
> 
>
```c
/* C port of the check in picoCTF 2019 "vault-door-6" (Java original, retired). */
#include <stdio.h>
#include <string.h>
static const unsigned char expected[32] = {
    0x3b, 0x65, 0x21, 0x0a, 0x38, 0x00, 0x36, 0x1d,
    0x0a, 0x3d, 0x61, 0x27, 0x11, 0x66, 0x27, 0x0a,
    0x21, 0x1d, 0x61, 0x3b, 0x0a, 0x2d, 0x65, 0x27,
    0x0a, 0x6c, 0x61, 0x6d, 0x37, 0x6d, 0x6d, 0x6d,
};
int check(const char *s) {
    if (strlen(s) != 32) return 0;
    for (int i = 0; i < 32; i++)
        if (((unsigned char)s[i] ^ 0x55) != expected[i]) return 0;
    return 1;
}
int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: %s INNER\n", argv[0]); return 2; }
    if (check(argv[1])) { puts("Access granted."); return 0; }
    puts("Access denied!"); return 1;
}
```
>
> Build: `gcc -O0 -g0 -no-pie -o vd6 vd6.c && strip vd6`

---

> [!question] Entry Prediction  
> The binary computes `t = f(c)` for each input byte `c` and compares `t` with the byte `E[i]` stored in the file. You can dump `E`. Two shortcuts tempt a newcomer: **(a)** submit `E` itself as the input, or **(b)** run `f` over `E`. Predict whether each works for `f = c ^ 0x55`, and for `f = c + 0x13`.

> [!check]- Answer & Why  
> **(a) fails for every `f`.** `E` is what `f(input)` must equal, so `E` is the *output* of the transform, not the input. In this binary, 9 of the 32 expected bytes are control characters (one `0x00`, five `0x0a`, two `0x1d`, one `0x11`), and a flag is made of printable characters. A `0x00` also can't be passed through `argv` at all, because NUL ends a string.
>
> **(b) works for XOR and fails for add.** XOR is its own inverse (`a ^ k ^ k == a`), so running `f` forward over `E` happens to undo it. Add has a different inverse (subtract), so running it forward moves away from the answer. The XOR success is a coincidence that hides the bug. The drill below shows the add case failing against a real binary.

---

### Conceptual Why + Worked Example

**Why inversion works.** The check is `f(input[i]) == E[i]` for each position `i`. If `f` is one-to-one on bytes (no two inputs give the same output), exactly one input byte satisfies each position. That byte is `f⁻¹(E[i])`, so you compute it with one pass and never search for it.

```mermaid
flowchart LR
  subgraph BIN["What the binary does, per position i"]
    C["input byte c = s[i]"] --> F["transform f(c)"]
    F --> T["t"]
    T --> CMP{"t == E[i] ?"}
    E["E[i] read from .rodata"] --> CMP
  end
  subgraph YOU["What you do, per position i"]
    E2["E[i] dumped from file"] --> INV["inverse f_inv(E[i])"]
    INV --> C2["c = flag byte"]
  end
  C2 -. "feed back as argv[1]" .-> C
```

**The kinds of per-byte transform and their inverses.** Recognize the transform from the instruction it compiles to.

| Transform `f(c)` | Instruction cue | Inverse `f⁻¹(t)` | Trap |
| --- | --- | --- | --- |
| XOR key `k` | `xor eax, imm` | `t ^ k` (same function) | Self-inverse, so a wrong direction goes unnoticed |
| Add `k` | `add eax, imm` | `(t - k) & 0xff` | Python needs `& 0xff` or a negative number breaks `bytes()` |
| Sub `k` | `sub eax, imm` | `(t + k) & 0xff` | Same wrap |
| Rotate left `n` | `rol` or a shift-left, shift-right and `or` triple | rotate right `n` | Rotate left by `n` is not rotate left by `-n` in a shift expression |
| Table lookup | indexed load where the **input byte is the index** | build the reverse table `{T[c]: c}` | Only valid if no two inputs share an output |

The table-lookup row is described but not built in this unit.

#### Worked example: `vd6`, a stripped native binary

**Step 1: Triage (the black-box view).** Base image Ubuntu 24.04.5, binutils from the same repository.

```bash
./vd6 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA; echo "exit=$?"
# observed: Access denied!
# observed: exit=1
strings -n 8 vd6 | grep -i -E "access|usage"
# observed: lam7mmmusage: %s INNER
# observed: Access granted.
# observed: Access denied!
readelf -S vd6 | grep -E "\.rodata|\.text"
# observed: [15] .text   PROGBITS  0000000000401090  00001090
# observed: [17] .rodata PROGBITS  0000000000402000  00002000
```

- **Decision:** the exit status is the pass/fail channel (0 or 1), and the two message strings are the labels on the verdict.
- **Trap in the output:** `strings` printed `lam7mmmusage…` as one run. The last seven bytes of the expected array are printable and have no NUL after them, so `strings` glued them onto the next string. Never take array boundaries from `strings`.
- **Rejected:** `ltrace`. The compare happens inside the binary's own loop, not in a `strcmp` call, so there is no library call whose arguments contain the secret (this follows from the disassembly below; I did not run `ltrace`).

**Step 2: Dump `.rodata` and spot the candidate array.**

```bash
objdump -s -j .rodata vd6     # binutils from Ubuntu 24.04.5
# observed (relevant lines):
#  402020 3b65210a 3800361d 0a3d6127 1166270a  ;e!.8.6..=a'.f'.
#  402030 211d613b 0a2d6527 0a6c616d 376d6d6d  !.a;.-e'.lam7mmm
```

This is 32 bytes starting at `0x402020`, but a candidate is only a hypothesis. Step 3 proves the code reads it.

**Step 3: Annotate the disassembly line by line.** The binary is stripped, so `objdump -d` shows no function names. I found the check by following the `call` out of `main`. Intel syntax (`objdump -M intel`).

| Address | Instruction | What it does and why |
| --- | --- | --- |
| `40117a` | `push rbp` / `mov rbp,rsp` | Frame setup (chapter 3 pattern). |
| `401182` | `mov [rbp-0x18], rdi` | Saves argument 1 (the input pointer `s`) in a local slot. |
| `40118d`–`401196` | `call strlen` / `cmp rax,0x20` / `je 40119f` | The length must be `0x20` = 32. Otherwise it falls to `mov eax,0` and returns 0. |
| `40119f` | `mov [rbp-4], 0` | `i = 0`. |
| `4011a6` | `jmp 4011dc` | Jumps to the loop condition at the bottom. |
| `4011dc`–`4011e0` | `cmp [rbp-4],0x1f` / `jle 4011a8` | Loop while `i <= 31`, which is 32 iterations. |
| `4011a8`–`4011ab` | `mov eax,[rbp-4]` / `movsxd rdx,eax` | `rdx = i`, sign-extended to 64 bits. |
| `4011ae`–`4011b5` | `mov rax,[rbp-0x18]` / `add rax,rdx` / `movzx eax, BYTE PTR [rax]` | `eax = s[i]`, one byte zero-extended. |
| **`4011b8`** | **`xor eax, 0x55`** | **The transform: `f(c) = c ^ 0x55`.** |
| `4011bb` | `mov ecx, eax` | Parks the transformed byte in `cl`. |
| `4011bd`–`4011c0` | `mov eax,[rbp-4]` / `cdqe` | `rax = i`. |
| **`4011c2`** | **`lea rdx,[rip+0xe57]`** | `rdx = 0x4011c9 + 0xe57 = 0x402020`. This is the **array base**, and it matches the dump. `lea` computes an address without reading memory. |
| `4011c9` | `movzx eax, BYTE PTR [rax+rdx*1]` | `eax = E[i]`, using `[base + index*scale]` addressing. |
| **`4011cd`** | **`cmp cl, al`** | **Compares `f(s[i])` with `E[i]`.** |
| `4011cf`–`4011d6` | `je 4011d8` / `mov eax,0` / `jmp 4011e7` | Mismatch: return 0 immediately. |
| `4011d8` | `add [rbp-4], 1` | `i++`. |
| `4011e2` | `mov eax, 1` | The loop finished, so return 1. |

The array's address comes from the `lea` at `4011c2`, and the byte compared against it is `E[i]` at `4011c9`. That ties the dump from Step 2 to the code, so the candidate is confirmed.

*Decompiler output is not shown.* I did not run Ghidra in this build [Unverified claim excluded]. [Inference] Its pseudo-C should show `s[i] ^ 0x55` against a 32-byte array, and ch05.it04 applies: if it shows the array as signed `char`, convert negative values by adding 256.

**Step 4: Confirm in a live run.** Break on the `cmp` and print both sides.

```bash
# Base: ubuntu:24.04; gdb 15.1. Non-PIE build, so 0x4011cd is stable on this build only.
cat > t.gdb <<'EOF'
set pagination off
set disassembly-flavor intel
break *0x4011cd
commands 1
silent
printf "i=%d  cl(user^0x55)=0x%02x  al(expected)=0x%02x\n", *(int*)($rbp-4), $rcx & 0xff, $rax & 0xff
continue
end
run AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
EOF
gdb -q -batch -x t.gdb ./vd6
# observed: i=0  cl(user^0x55)=0x14  al(expected)=0x3b
# observed: Access denied!
```

`'A'` is `0x41`, and `0x41 ^ 0x55 = 0x14`. The compare stopped at i=0, so the check fails at the first mismatching byte. This kills the misconception that the array is the flag. The register holding `E[i]` is compared against a modified input byte, not against the input.

**Step 5: Write the inverse unaided in Python.**

```python
# Python 3.12.3 (observed)
hexdump = ("3b65210a3800361d0a3d6127" "1166270a"
           "211d613b0a2d65270a6c616d376d6d6d")
E = bytes.fromhex(hexdump)
print(bytes(b ^ 0x55 for b in E))
# observed: b'n0t_mUcH_h4rD3r_tH4n_x0r_948b888'
```

**Step 6: Verify against the binary, not against your belief.**

```bash
./vd6 'n0t_mUcH_h4rD3r_tH4n_x0r_948b888'; echo "exit=$?"
# observed: Access granted.
# observed: exit=0
```

The original vault-door-6 wraps this inner string as `picoCTF{…}`, which the Java `main` strips before calling the check. Check the wrapper against your copy.

> **Failed path, named.** Hypothesis: "the expected array is the flag." Evidence that kills it: at `i=0` the register holds `0x3b` while the input byte is `0x41`, and 9 of the 32 array bytes are control characters. Misconception corrected: `E` is the *output* side of the check.

**Trace trick: the correct input advances `i`.** With the right input, the same breakpoint script prints one line per position instead of stopping at once:

```bash
sed -i 's/^run .*/run n0t_mUcH_h4rD3r_tH4n_x0r_948b888/' t.gdb
gdb -q -batch -x t.gdb ./vd6 | grep '^i=' | head -4
# observed: i=0  cl(user^0x55)=0x3b  al(expected)=0x3b
# observed: i=1  cl(user^0x55)=0x65  al(expected)=0x65
# observed: i=2  cl(user^0x55)=0x21  al(expected)=0x21
# observed: i=3  cl(user^0x55)=0x0a  al(expected)=0x0a
```

---

### Faded Example

**Task: invert an addition.** I built a variant (`vd6add`) from the same 32 characters, but with `f(c) = c + 0x13`. It is a constructed drill, not an archived challenge, and it is stripped like the original. Generator (any compiler flags as above):

> [!note]- Drill generator (writes `add.c` and `rol.c`; compile each with `gcc -O0 -no-pie -o vd6add add.c && strip vd6add`)
>
> 
>
```python
inner = b"n0t_mUcH_h4rD3r_tH4n_x0r_948b888"
arr = lambda f: ", ".join("0x%02x" % f(c) for c in inner)
rol = lambda c, n: ((c << n) | (c >> (8 - n))) & 0xff
tpl = r'''#include <stdio.h>
#include <string.h>
static const unsigned char expected[32] = { %s };
int check(const char *s){
    if (strlen(s)!=32) return 0;
    for (int i=0;i<32;i++){ unsigned char c=(unsigned char)s[i]; unsigned char t=%s; if (t!=expected[i]) return 0; }
    return 1;
}
int main(int argc,char**argv){
    if(argc!=2) return 2;
    if(check(argv[1])){puts("Access granted.");return 0;}
    puts("Access denied!");return 1;
}
'''
open("add.c","w").write(tpl % (arr(lambda c:(c+0x13)&0xff), "(unsigned char)(c + 0x13)"))
open("rol.c","w").write(tpl % (arr(lambda c:rol(c,3)), "(unsigned char)((c << 3) | (c >> 5))"))
```

Observed in `vd6add` (Ubuntu 24.04.5, gcc 13.3.0, binutils from the same repo):

```text
  40119f:  add    eax,0x13
  4011a2:  mov    BYTE PTR [rbp-0x5],al
  4011aa:  lea    rdx,[rip+0xe6f]        # 402020
  4011b1:  movzx  eax,BYTE PTR [rax+rdx*1]
  4011b5:  cmp    BYTE PTR [rbp-0x5],al
  # .rodata at 402020: 81438772 8068765b 727b4785 57468572 ...
```

**Steps 1 and 2 (done for you).**

1. Transform: `f(c) = (c + 0x13) & 0xff`, seen at `40119f`. The result is stored at `[rbp-0x5]`.
2. Expected bytes: start at `0x402020`, read with `[rax+rdx*1]`, compared with `cmp` at `4011b5`.

**Steps 3 to 5 (yours).**  
3. Write `f⁻¹` as a Python expression.  
4. Compute the first four input bytes by hand from `81 43 87 72`.  
5. State what the first four bytes should look like if your inverse is right, and what a wrong direction gives.

> [!question] Fill in steps 3 to 5 before opening the answer.

> [!check]- Answer & Why  
> 3. `f⁻¹(t) = (t - 0x13) & 0xff`. In Python, `bytes((t - 0x13) & 0xff for t in E)`. The `& 0xff` keeps a result below zero inside the byte range.  
> 4. `0x81 - 0x13 = 0x6e` (`n`), `0x43 - 0x13 = 0x30` (`0`), `0x87 - 0x13 = 0x74` (`t`), `0x72 - 0x13 = 0x5f` (`_`). That spells `n0t_`.  
> 5. A correct inverse gives printable ASCII from the first byte. The wrong direction (adding `0x13` to `E`) starts `94 56 9a 85 …`, all above `0x7f` and so not printable. Observed: with the full correct inverse, `./vd6add` printed `Access granted.` with exit 0. With the forward transform applied to `E`, the output contained non-ASCII bytes, and the binary printed `Access denied!` with exit 1. This is the failed path from the prediction, and the observed outputs kill it.

---

### Boundary Conditions & Failure Modes

**Where this procedure breaks:**

- **The transform isn't one-to-one.** If two inputs give the same output (for example, a lookup table with repeated entries), there is no single inverse. Either several inputs pass or you must pick among them.
- **The loop bound is wrong in your reading.** In `vd6` the bound is `jle` against `0x1f`, which is 32 iterations. Reading it as `<` gives 31 iterations, so you drop the last byte. This is the classic "31 of 32 bytes right" failure (re-triage trigger).
- **Python negative numbers.** Without `& 0xff`, `bytes([x - 0x13 ...])` raises `ValueError` for any `x < 0x13` (Python's rule that bytes must be in `range(0, 256)`).
- **The array is wider than you assumed.** An array of 32-bit values would show a stride of 4 in `[rax*4+rdx]`. Always read the scale in the addressing mode, not just the base.
- **The transform is more than one instruction.** One instruction (`xor`) is easy. A rotate showed up in my `vd6rol` build as `lea edx,[rax*8+0x0]`, `shr al,0x5`, `or eax,edx`. That is a shift-left-by-3, a shift-right-by-5 and an `or`, which together are a rotate-left-by-3 on a byte. A compiler can express one idea in three instructions. If the transform seems to take several instructions, ask what the combination does to one byte.
- **Do not trust addresses from this page.** The compiler on your system may place the loop elsewhere.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Build `rol.c` from the generator above and compile it with `gcc -O0 -no-pie -o vd6rol rol.c && strip vd6rol`. Do **not** read `rol.c`. Using only the binary, a disassembler and gdb, (1) find the transform and the expected array, (2) derive the inverse, (3) produce the 32-character input, and (4) verify it with the binary's exit status. Timebox: 25 minutes.

> [!check]- Answer & Why
>
> - Transform, observed in the disassembly: `lea edx,[rax*8+0x0]`, `shr al,0x5`, `or eax,edx`. That is `(c << 3) | (c >> 5)` on a byte, so a **rotate left by 3**. The compare is `cmp BYTE PTR [rbp-0x5], al` against bytes read from `0x402020`.
> - Expected bytes begin `73 81 a3 fa 6b aa 1b 42 fa 43 a1 93 22 99 93 fa` (the first 16, observed from the `.rodata` dump).
> - Inverse: **rotate right by 3**, `((t >> 3) | (t << 5)) & 0xff`.
> - Check by hand: `0x73 = 0111 0011`. Rotating right by 3 moves the low three bits `011` to the top, giving `0110 1110 = 0x6e`, which is `n`. Rotating `n` left by 3 gives `0x73`.
> - Observed: the Python inverse produced `b'n0t_mUcH_h4rD3r_tH4n_x0r_948b888'`, and `./vd6rol` printed `Access granted.` with exit 0. Applying the *forward* rotate to `E` instead printed `Access denied!` with exit 1.
> - Why: a rotate loses no bits, so it is one-to-one, and inverting it means rotating the other way by the same count.

> [!question] Transfer (novel case, arithmetic only; this binary is hypothetical and not built)  
> A binary applies two steps per byte, in this order: `t = (c ^ 0x55) + 0x13`, and it compares `t` with `E[i]`. For the byte `E[i] = 0x4e`, what is `c`? What do you get if you undo the steps in the *same* order as the code applies them?

> [!check]- Answer & Why  
> **Undo in reverse order.** The code does XOR then add, so you undo the add first, then the XOR: `0x4e - 0x13 = 0x3b`, then `0x3b ^ 0x55 = 0x6e`, which is `n`.
>
> **Same order gives garbage.** `0x4e ^ 0x55 = 0x1b`, then `0x1b - 0x13 = 0x08`, a backspace control character. Inverses of a sequence run in the opposite order, like taking off socks and shoes: whatever was done last is undone first. Check any candidate against the original binary before trusting it.

---

### Retention Anchors

**Decision triggers.**

- Seeing `cmp` against an indexed load from a `lea reg,[rip+…]` address inside a loop: it is a transform-then-compare check, so find the transform one step above the `cmp`.
- Seeing `xor` with an immediate: run the same function backwards. Seeing `add` or `sub` with an immediate: reverse it with the opposite operation and mask with `& 0xff`. Seeing a rotate or a shift-shift-or triple: rotate the other way.
- Your candidate is non-printable: stop and check the direction and the constant before anything else.

**Invariants.**

- The expected array is the **output** of the transform, never the input.
- The check holds for position `i` exactly when `f(input[i]) == E[i]`, so each position can be solved on its own.
- Verification against the binary comes last, by exit status.

**Error traps.**

- XOR hides the "apply instead of invert" mistake because it is self-inverse.
- Taking array boundaries from `strings` output (it glued the array's tail onto `usage:`).
- Forgetting `& 0xff` after subtracting.
- Reading `jle 0x1f` as 31 iterations instead of 32.
- Undoing a two-step transform in the original order.

**Next.** ch07.it02 covers transforms whose behaviour depends on position (a key that changes with `i`), state carried across the loop, and shuffled positions. The single-instruction inverse from this unit does not carry over to those cases unchanged.
