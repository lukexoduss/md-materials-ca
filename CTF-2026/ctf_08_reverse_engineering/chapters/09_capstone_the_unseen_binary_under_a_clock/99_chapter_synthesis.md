## Chapter 9 Synthesis: Capstone: The Unseen Binary Under a Clock

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Unseen binary, clock starts"] --> B["Cheap triage: file, strings"]
    B --> C["Dynamic oracles: ltrace, strace"]
    C -->|"signal found"| E["Hypothesis plus written prediction"]
    C -->|"silence"| D["Name the blind spot: static, packed, tracer collision"]
    D -->|"pick a tool that can see"| E
    E --> F["gdb trace, with Ghidra as cross-check"]
    S["Stack and calling convention: args, frame, return value"] --> F
    F --> G{"Verdict branch located?"}
    G -->|"no, at the 50 min mark"| B
    G -->|"yes"| H{"What does success give you?"}
    H -->|"flag is the input"| I["Reimplement or invert the check"]
    H -->|"program prints the flag"| J["Bypass, if output does not depend on input"]
    H -->|"hash or no oracle, or 2x timebox with no new evidence"| K["Abandon"]
    I --> L["Differential test with edge cases"]
    J --> M["Confirm the flag output"]
    L --> N["Post-mortem: evidence IDs and stall points"]
    M --> N
    K --> N
    N -->|"stalls on args or frames"| S
```

### Side-by-Side Discrimination Table

| Confusable pair | Use A when | Use B when | Failure mode if you confuse them |
| --- | --- | --- | --- |
| **`ltrace` (A) vs `strace` (B)** | You want library calls and their arguments, such as `strcmp` | You want system calls, including from static binaries | Reading empty `ltrace` output as "no comparison happens". The compare may be inlined or statically linked. |
| **Silence (A) vs negative evidence (B)** | The tool could not have seen the event | The tool could see it, and a control test shows that it does | Discarding a correct hypothesis because a blind tool said nothing |
| **Packed (A) vs stripped (B)** | Few strings and odd sections: unpack a copy first | Symbols are gone but code is readable: analyze it | Disassembling compressed bytes, or hunting for an unpacker that isn't needed |
| **Trace (A) vs decompiler (B)** | You need what happened for this input | You need a map of paths you have not run yet | Trusting pseudo-C types or signedness over the executed instructions |
| **Reimplement (A) vs bypass (B)** | The flag is the input | Success itself prints the flag | Patching a branch and getting "Correct!" with no flag |
| **Re-triage (A) vs abandon (B)** | A skipped oracle or untested signal remains | A hash or no oracle remains, or 2× timebox passed with nothing new | Quitting too early, or sinking hours into a dead line |
| **Following a hint (A) vs owning it (B)** | You are unblocking a guided run | You can re-derive it from your own observation | Believing you can solve the next unseen binary when you cannot yet |
| **`[rbp]` (A) vs `[rbp+8]` (B)** | You want the saved `rbp` | You want the return address | Misreading the frame and misplacing every offset after it |
| **Argument register (A) vs spill slot (B)** | At function entry, read `rdi`, `rsi`, `rdx` | After a call, read the value saved at `rbp - k` | Treating a clobbered register as still holding your input |

### Interleaved Practice Set

Write your answer before opening each one. Run any unknown binary only in a disposable VM, because `ltrace`, `strace` and gdb all execute it.

> [!question] Problem 1: The quiet binary  
> `file` reports a statically linked, stripped x86-64 ELF. `strings` shows `Wrong` and `Correct` but nothing flag-like. `ltrace` shows no comparison. A teammate concludes, "No `strcmp`, so it must be hashing."
>
> In gdb you stop at an unnamed call. `rdi` points to a stack buffer, `rsi` points to 16 bytes in `.rodata`, and `rdx = 0x10`. After the call you see `test eax, eax` followed by `jne` to the `Wrong` path.
>
> What is wrong with the teammate's claim, what is your hypothesis, and what test could kill it?

> [!check]- Answer & Why  
> **The claim:** `ltrace` cannot see calls inside a static binary. Its silence says nothing about hashing.
>
> **Hypothesis:** the call is `memcmp`-like, comparing 16 bytes, with return value 0 meaning equal. The argument registers and the branch suggest this, but they do not prove it.
>
> **Test, with the prediction written first:** enter 16 distinct characters such as `ABCDEFGHIJKLMNOP`, then dump `x/16bx $rdi` and `x/16bx $rsi`.
>
> - If `rdi` holds your characters unchanged, the `rsi` bytes are the expected input.
> - If `rdi` holds different bytes, a transform runs before the compare. Trace it. Distinct characters also reveal any reordering.
> - If changing one input byte scrambles most of the output, reconsider hashing or encryption.
>
> If the `rsi` bytes do not begin with the flag prefix, do not declare them plaintext.

> [!question] Problem 2: Frame, then inverse  
> Let $S_0$ be `rsp` at the first instruction of `check`. The function calls nothing.
>
> 
>
```
push rbp
mov  rbp, rsp
mov  QWORD PTR [rbp-0x18], rdi
mov  DWORD PTR [rbp-0x4], 0
; loop body, i = counter, rax = input + i
movzx eax, BYTE PTR [rax]
xor   eax, 0x2a
add   eax, 3
; al is compared with table[i]; mismatch fails
```
>
> The table begins `6c 81 6f 54`. Success prints only `Correct!`.
>
> 1. Give the $S_0$-relative addresses of the return address, the input pointer and the counter.
> 2. There is no `sub rsp`. Is that a problem?
> 3. Reimplement or bypass? Decode the four bytes.

> [!check]- Answer & Why  
> **1.** After `push rbp`, `rbp` $= S_0 - 8$.
>
> - Return address: `[rbp+8]` $= S_0$.
> - Input pointer: `[rbp-0x18]` $= S_0 - 0x20$.
> - Counter: `[rbp-0x4]` $= S_0 - 0xc$.
>
> **2.** No. This is a leaf function using the red zone, so its locals can sit below `rsp`.
>
> **3.** Reimplement, because the flag is the input. Undo the operations in reverse order: $p = ((t - 3) \bmod 256) \oplus \texttt{0x2a}$. The result is `CTF{`.
>
> **Trap:** applying XOR first and then subtracting 3 still gives `C` for the first byte, but gives `0xa8` for the second. One matching byte does not validate an inverse.

> [!question] Problem 3: It only fails when watched  
> Run normally, a dynamically linked binary prompts for a password. Under `ltrace` it exits at once, and the last interesting line is `ptrace(0, 0, 1, 0) = -1`. You are at minute 35 with no password hypothesis, and you are about to open Ghidra and a solver together.
>
> What happened, and what are your next two moves?

> [!check]- Answer & Why  
> **What happened:** this is a tracer collision. Request 0 is `PTRACE_TRACEME`, which fails because `ltrace` is already tracing the process. The program detects that and exits before it reaches the password logic.
>
> **Move 1:** write the finding down with an evidence ID, plus a prediction: "If the `ptrace` result reads as 0, the prompt will appear under the debugger."
>
> **Move 2:** test it in gdb. Use `catch syscall ptrace`, continue to the syscall's *return* stop, run `set $rax = 0`, then continue toward the input read and the compare.
>
> A solver is premature because you have no constraints to give it. Ghidra can help you find other anti-debug checks, but the trace remains the evidence. In a guided run, minute 30 with no hypothesis would also mean taking hint 1. In an unaided run, your next hard checkpoint is 50 minutes without a verdict branch.

> [!question] Problem 4: The test suite passed  
> The trace of a check shows:
>
> 
>
```
movsx eax, BYTE PTR [rdx]      ; next input byte
add   DWORD PTR [rbp-0x8], eax ; running total
; after the loop:
cmp   DWORD PTR [rbp-0x8], 0x2d9
```
>
> Your Python model does `total += byte` and then tests `total == 0x2d9`. It matches the binary on 10,000 random printable inputs. A writeup says the length must be 8.
>
> Is your model proven? What do you test next?

> [!check]- Answer & Why  
> **Not proven.** `movsx` sign-extends, so a byte of `0x80` or above contributes $b - 256$. Python's `bytes` values are unsigned. Printable ASCII never exercises that difference.
>
> **Fix:** `total = (total + (b - 256 if b >= 128 else b)) & 0xffffffff`.
>
> **Test next:** high-bit bytes, a total that goes negative, embedded NULs, and lengths 0, 7, 8, 9 and very long. Respect how input arrives: `argv` cannot carry an embedded NUL, and string functions stop at the first one.
>
> **Length:** the writeup is a lead, not evidence. Find the length compare in this binary, or show by trace that none exists. The target is `0x2d9` = 729, and many inputs can share a sum, so look for further constraints before calling any candidate the flag.

### Novel Transfer Challenge

> [!question] The patch that "worked"  
> A stripped PIE binary built with `-O2` takes its input as `argv[1]`. `ltrace` shows only `strlen` and `puts`. Inside the check, `rdi` points to your input, and the length must be 4:
>
> 
>
```
mov eax, DWORD PTR [rdi]
xor eax, 0x5a5a5a5a
cmp eax, 0x7b2c6928
jne fail
; success: for i in 0..19
;     out[i] = enc[i] ^ input[i & 3]
; out is at [rsp+0x10], then puts(out)
```
>
> `enc` begins `31 67 30 5a`. A teammate enters `AAAA`, forces the branch, gets garbage, and declares the binary a decoy.
>
> 1. Why is the output garbage?
> 2. Recover the input.
> 3. Name an independent check on your answer.
> 4. How do you break and inspect `out` despite PIE and `-O2`?
> 5. What refinement does the bypass rule need?

> [!check]- Answer & Why  
> **1.** The input is also the decryption key. Forcing the branch skips the check but still decrypts with `AAAA`.
>
> **2.** x86-64 is little-endian, so the immediate corresponds to memory bytes `28 69 2c 7b`. XOR each with `0x5a` to get `72 33 76 21`, which is **`r3v!`**. Reading the immediate left to right would give the reversed string.
>
> **3.** Assuming the flag starts with `CTF{`, XOR that prefix with `31 67 30 5a`. This also gives `r3v!`. The two derivations use different data, so their agreement is strong evidence. Then run the unpatched binary with that argument, quoted as `'r3v!'` so the shell leaves `!` alone.
>
> **4.** Use `starti`, read the load base with `info proc mappings`, and break at base plus the instruction's file offset. Break at the call to `puts` and run `x/s $rdi`, or `x/20bx $rsp+0x10`. Do not expect an `rbp`-based frame, and trust the offsets in your own listing.
>
> **5.** Bypass when success prints the flag **and the printed bytes do not depend on the input you skipped validating**. Here they do, so solve the check and let the program decrypt.
