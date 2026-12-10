## Chapter 3 Synthesis: Reading x86-64 as State Transitions

Every instruction in this chapter does the same thing: it takes the current machine state (registers, flags, memory) and produces the next one. The three units answer different parts of one question: *what exactly changed on this line, and what will the next line see?*

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Flavor check: Intel = destination first, AT&T = destination last"] --> B["See a bracket: compute base + index*scale + disp as a plain number"]
  B --> C{"Which opcode?"}
  C -->|"lea"| D["Keep the number: no memory access, never faults"]
  C -->|"mov or movzx, bracket on right"| E["Load: N bytes, little-endian"]
  C -->|"mov, bracket on left"| F["Store: memory state changes"]
  F -.->|"a later load sees the new bytes"| E
  D --> G["Which register slice was written? 32-bit write zero-extends, 8-bit or 16-bit write does not"]
  E --> G
  G --> H["Arithmetic or bitwise line: writes destination AND flags"]
  H --> I["Flags = side effect of the LAST flag-writing instruction"]
  I --> J["cmp: subtract, throw away the result, keep only the flags"]
  J --> K["Conditional jump reads flags only: l and g signed, b and a unsigned"]
  K --> L{"Jump target lower than the jump?"}
  L -->|"yes: back-edge"| M["Loop: exit condition is the OPPOSITE of the back-edge condition"]
  M -->|"next iteration"| B
  L -->|"no"| N["Forward skip: if or early exit"]
```

**How to read it:** the top row is *where does the data come from* (Unit 1). The middle is *what did the line do to the registers and flags* (Unit 2). The bottom is *how the flags steer control flow* (Unit 3). The arrow from the loop back to the top is why all three units appear together in almost every real listing.

### Side-by-Side Discrimination Table

| Confusable pair | Choose A when… | Choose B when… | Failure mode and how to catch it |
| --- | --- | --- | --- |
| `lea` vs `mov` with a bracket on the right | **`lea`**: you want the *address number itself*. It is arithmetic, with no memory read. | **`mov`**: you want the *bytes stored at* that address. | Reading `lea` as a load. Catch it with the wild-address run: `lea` survives, `mov` gets `SIGSEGV`. |
| `mov` load vs `mov` store | **Load**: bracket on the **right**. Memory flows into a register. | **Store**: bracket on the **left**. A register or immediate flows into memory. | Forgetting that a later load sees the stored data (the faded example's `0xff`, not `0x5a`). |
| `mov` vs `movzx` | **`mov`**: the load width matches the register width. | **`movzx`**: it loads fewer bytes than the register holds and zero-fills the rest. | Assuming the upper bits are clean after a plain `mov al, …`. They are not. |
| Intel vs AT&T | **Intel**: `op dest, src`, with brackets like `[rbx+rcx*4]`. | **AT&T**: `op src, dest`, with `%` registers, `$` immediates, and `disp(base,index,scale)`. | Misreading the operand order. Catch it by predicting, stepping, and comparing (the `rsi` mismatch). |
| 32-bit write vs 8/16-bit write | **`eax`, `ecx`, …**: zero-extends into the full 64-bit register. | **`al`, `ax`, …**: changes only that slice. | `rax` stayed `0xffffffffffffff41` after an `al` write. `xor eax, eax` clears all of `rax`; `xor al, al` clears one byte. |
| Flag-writing vs non-flag-writing lines | **`add`, `sub`, `xor`, `and`, `cmp`**: write the flags. | **`mov`, `movzx`, `lea`, stores**: write no flags. | Attributing a flag to the *nearest* line instead of the *most recent flag writer*. |
| `xor` undo vs `add` undo | **`xor`**: `a ^ k ^ k == a`, so the same operation undoes it. | **`add`**: undo with `sub`. | `add` and `xor` do not commute with each other. Undo a chain in **reverse order**. |
| `jl`/`jg` vs `jb`/`ja` | **`l`/`g`**: signed. | **`b`/`a`**: unsigned. | Reading `jl` as unsigned. Test a value with the top bit set. |
| `cmp` vs the jump after it | **`cmp`**: does the subtraction and sets the flags. | **`jcc`**: reads *only* the flags that exist when it runs. | Assuming the jump re-reads the compared values (the 999999 experiment). Anything flag-writing in between changes the decision. |
| Body count vs compare count (bottom-tested loops) | **Body count**: times the loop work ran. | **Compare count**: times the `cmp`/`jcc` ran. | They can differ (109 and 110 in `asm2`). Count both, and try a longer input. |
| `$?` vs the full return value | **`$?`**: only the low 8 bits (mod 256). | **`rax`/`eax`**: the full value. | Reading `$?` as the whole return. Mask in Python with `0xff` or `0xffffffff`. |

### Interleaved Practice Set

> [!question] Problem 1: One listing, three units  
> Intel syntax. Before the listing: `rbx = 0x2000`, `rcx = 2`, and memory holds these bytes starting at `0x2000`:
>
| Address | 0x2000 | 0x2001 | 0x2002 | 0x2003 | 0x2004 | 0x2005 | 0x2006 | 0x2007 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Byte | 10 | 20 | 30 | 40 | 50 | 60 | 70 | 80 |
>
> 
>
```
1: lea   rax, [rbx+rcx*4+1]
2: mov   edx, dword ptr [rbx+rcx*2]
3: movzx esi, byte ptr [rbx+rcx*2]
4: add   sil, 0xc0
```
>
> (a) What are `rax`, `rdx` and `rsi` after line 4? (b) Which line wrote flags, and what is CF? (c) If `rbx` were `0` instead, which lines could crash?

> [!check]- Answer & Why  
> **(a)** Compute the bracket as a number first.
>
> - Line 1: `0x2000 + 2*4 + 1 = 0x2009`. `lea` keeps the number, so **`rax = 0x2009`**.
> - Line 2: the address is `0x2000 + 4 = 0x2004`. The 4 bytes there are `50 60 70 80`, and little-endian puts the lowest address in the lowest position, so `edx = 0x80706050`. A 32-bit write zero-extends, so **`rdx = 0x0000000080706050`**.
> - Line 3: the same address, but only 1 byte is loaded (`0x50`) and the rest is zero-filled, so `rsi = 0x50`.
> - Line 4: `0x50 + 0xc0 = 0x110`, which doesn't fit in 8 bits. `sil` becomes `0x10`. It is an 8-bit write, so the upper bits are untouched (they were already zero). **`rsi = 0x10`**.
>
> **(b)** Only line 4 wrote flags. `lea`, `mov` and `movzx` do not. The add carried out of the 8-bit operand width, so **CF = 1**. ZF and SF are 0 because the 8-bit result `0x10` is nonzero and its top bit is clear.
>
> **(c)** Lines **2 and 3** can crash, because they are loads from address `0x4` (unmapped, so `SIGSEGV`). Line 1 only does arithmetic, so it never faults, even on a wild address.

> [!question] Problem 2: Read AT&T, then read the loop  
> The function receives `rdi` pointing at the bytes `01 02 03 04`.
>
> 
>
```
  xor   %eax, %eax
  xor   %ecx, %ecx
.L1:
  movzbl (%rdi,%rcx), %edx
  xor   $0x20, %edx
  add   %edx, %eax
  inc   %rcx
  cmp   $4, %rcx
  jl    .L1
  ret
```
>
> (a) What is the flavor, and what is the Intel form of the `movzbl` line? (b) What does the function return? (c) How many times does the body run, how many times does `jl` get taken, and which instruction's flags does `jl` use? (d) State the exit condition.

> [!check]- Answer & Why  
> **(a)** AT&T. The clues are `%` registers, `$` immediates, and the destination last. The Intel form is `movzx edx, byte ptr [rdi+rcx]`. The parentheses are the AT&T bracket, so it is a load.
>
> **(b)** Each byte `b` becomes `b ^ 0x20` (`0x21`, `0x22`, `0x23`, `0x24`, i.e. 33, 34, 35, 36), and these are summed. 33 + 34 + 35 + 36 = 138, so **`eax = 138` (`0x8a`)**. The opening `xor %eax, %eax` zeroes all of `rax`, because it is a 32-bit name.
>
> **(c)** The body runs **4 times** (`rcx` = 0, 1, 2, 3). The `cmp` also runs 4 times, and `jl` is taken **3 times** (it falls through when `rcx` reaches 4). `jl` uses the flags from the **`cmp`**, the last flag writer before it. The `inc` is earlier, so the `cmp` result overrides it.
>
> **(d)** The back-edge condition is `rcx < 4` (signed), so the exit condition is the opposite: **`rcx >= 4`**.

> [!question] Problem 3: Which flag, which jump?  
> Intel syntax:
>
> 
>
```
mov  al, 0x80
mov  bl, 0x01
cmp  al, bl
jl   path_signed
jb   path_unsigned
ja   path_above
```
>
> (a) Which jump is taken, and why? Give CF, ZF, SF and OF after the `cmp`. (b) Now suppose `xor ecx, ecx` is inserted between the `cmp` and the first jump. Which path is taken now?

> [!check]- Answer & Why  
> **(a)** `cmp al, bl` computes `0x80 - 0x01 = 0x7f` and discards it, keeping only the flags.
>
> - **CF = 0**: unsigned 128 minus 1 needs no borrow.
> - **ZF = 0**: the result is nonzero.
> - **SF = 0**: `0x7f` has its top bit clear.
> - **OF = 1**: signed, -128 - 1 = -129 is out of range.
>
> `jl` is taken when SF ≠ OF, and 0 ≠ 1, so **`path_signed`** is taken. Signed, the value is -128, which is less than 1. Unsigned it would be 128, which is above 1. This is the "test a value with the top bit set" check.
>
> **(b)** `xor` is a flag-writing line, so it replaces the `cmp`'s flags: ZF = 1, SF = 0, CF = 0, OF = 0.
>
> - `jl`: SF = OF, so not taken.
> - `jb`: CF = 0, so not taken.
> - `ja`: needs CF = 0 **and** ZF = 0, but ZF = 1, so not taken.
>
> None of the three is taken and execution falls through. The jumps never re-read `al` and `bl`. They only read whatever the flags say at that moment.

> [!question] Problem 4: Invert the transform, then find the dirty-register bug  
> A trace shows each input byte going through `xor al, 0x5a` and then `add al, 3`. The output byte for one input is `0x62`.
>
> (a) What was the input byte? What goes wrong if you undo the two steps in the *same* order they ran?
>
> (b) Before the transform, `rax = 0xffffffffffffff41`. The code loads the input byte (`0x05`) in one of two ways:
>
> - **Variant X:** `mov al, [rsi]`
> - **Variant Y:** `movzx eax, byte ptr [rsi]`
>
> After the transform, the program does `cmp rax, 0x62`. What does ZF show for each variant?

> [!check]- Answer & Why  
> **(a)** Undo in **reverse order**: first undo the add (`0x62 - 3 = 0x5f`), then undo the xor (`0x5f ^ 0x5a = 0x05`). The input was **`0x05`**. Check it forward: `0x05 ^ 0x5a = 0x5f`, then `0x5f + 3 = 0x62`. ✓
>
> Undoing in the same order gives `0x62 ^ 0x5a = 0x38`, then `0x38 - 3 = 0x35`, which is wrong. `xor` and `add` do not commute, so the order matters.
>
> **(b)**
>
> - **Variant X:** `mov al, …` writes only the low byte, so `rax` becomes `0xffffffffffffff05`. The `xor al` and `add al` (no carry out of the byte) leave the upper bytes alone, so the final `rax = 0xffffffffffffff62`. Comparing against `0x62` gives **ZF = 0**, no match, even though the low byte is right.
> - **Variant Y:** `movzx eax, …` zero-fills, and a 32-bit write also clears the top half of `rax`. So `rax = 0x62` and **ZF = 1**.
>
> This is the slice question from Unit 2: always ask which slice was written and whether the write zero-extends.

### Novel Transfer Challenge

> [!question] An unfamiliar function: predict it, then break it  
> You have never seen this function before. Intel syntax. `rdi` is a pointer to a byte buffer and `rsi` is its length.
>
> 
>
```
f:
    xor   eax, eax
    xor   ecx, ecx
.top:
    movzx edx, byte ptr [rdi+rcx]
    lea   edx, [rdx+rdx*2]
    xor   edx, 0x11
    add   eax, edx
    add   rcx, 1
    cmp   rcx, rsi
    jb    .top
    ret
```
>
> 1. Say in one sentence what the `lea` line does, and whether it can ever fault.
> 2. With `rdi` pointing at the bytes `01 02 03` and `rsi = 3`, what is the return value?
> 3. Is the exit condition on `jb` signed or unsigned, and what is it written as?
> 4. What happens if the caller passes `rsi = 0`? Which instruction is the one that could fault?
> 5. A teammate says "there's a run of `xor`, so I'll just invert the whole function from the return value." Why won't that work here?

> [!check]- Answer & Why  
> **1.** `lea edx, [rdx+rdx*2]` computes `rdx + rdx*2`, i.e. **3 × the byte**, as plain arithmetic. The brackets are only a syntax trick for the multiply-and-add. Nothing is read from memory, so it **can never fault**, whatever value `rdx` holds. It also writes no flags.
>
> **2.** Step through each byte:
>
> - `b = 1`: `3`, then `3 ^ 0x11 = 0x12` (18).
> - `b = 2`: `6`, then `6 ^ 0x11 = 0x17` (23).
> - `b = 3`: `9`, then `9 ^ 0x11 = 0x18` (24).
>
> Sum: 18 + 23 + 24 = 65, so **`eax = 0x41`**. (Python shape: `sum((3*b) ^ 0x11 for b in data) & 0xffffffff`.)
>
> **3.** `jb` is **unsigned** (`b`/`a` family), and it reads the flags from the `cmp rcx, rsi`. The back-edge condition is `rcx < rsi`, so the exit condition is the opposite: **`rcx >= rsi`**, unsigned. The `add rcx, 1` is also a flag writer, but the `cmp` runs after it and overrides it.
>
> **4.** The loop is **bottom-tested**: the body runs once *before* the first `cmp`. With `rsi = 0`, it still loads `[rdi+0]` and processes one byte. Then `rcx = 1`, and `1 < 0` is false for an unsigned compare, so the loop exits. The function returns a value built from a byte it should never have touched. The instruction that could fault is the **`movzx` load**, if `rdi` is bad. The `lea` still never faults. This is the body count and compare count lesson: here both are 1 when the "expected" count is 0.
>
> **5.** The `xor` is **not** a per-byte transform feeding a stored output. The function **sums** all the transformed bytes into one `eax`, so the individual bytes are lost. Many different inputs give 65. You can invert a single-byte step (undo `xor`, then divide by 3) only if you know the output for *that one byte*. The "invertible run of `xor` lines" trigger applies only when each byte's result is kept separately.
