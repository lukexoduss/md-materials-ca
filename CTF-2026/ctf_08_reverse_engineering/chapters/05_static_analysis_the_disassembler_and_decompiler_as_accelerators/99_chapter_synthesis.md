## Chapter 5 Synthesis: Static Analysis: The Disassembler and Decompiler as Accelerators

Static tools are fast, but they only produce *claims*. Your job in this chapter is to turn each claim into something you observed. Orientation, finding `main`, slicing and decompiler skepticism are one loop: **find the code, slice the decision, trace it, then check the decompiler against the trace.**

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  S["Stripped binary<br/>no main label"]
  E["Entry stub<br/>_start is not main"]
  M["rdi at the __libc_start_main call<br/>= candidate main"]
  V["Verify in gdb:<br/>rsi = argc, rdx = argv"]
  C["Shared coordinate:<br/>file offset"]
  G["Ghidra import and analyse<br/>Listing = decoding of bytes"]
  X["Xref from failure string<br/>slice EVERY xref, one hop"]
  B["Deciding branch<br/>end of basic block, cmp or test"]
  SL["Slice each operand back to:<br/>input byte, constant,<br/>table entry, call result"]
  F["Four-line summary"]
  BP["One breakpoint at deciding branch<br/>read eflags and both operands"]
  T["Trace<br/>observed values = source of truth"]
  D["Decompiler pseudo-C<br/>= hypothesis"]
  DF["Diff three expressions<br/>against the trace"]
  R["Retype, re-run a known input,<br/>then rename with written evidence"]
  TR["Stuck 20+ minutes<br/>switch to Cutter or radare2"]

  S --> E --> M --> V
  V -->|"main confirmed"| X
  G -->|"navigate, press D on ??"| X
  C -->|"convert addresses"| G
  C -->|"base + offset"| BP
  X --> B --> SL --> F --> BP --> T
  G --> D
  D --> DF
  T --> DF
  DF -->|"agree"| R
  DF -->|"disagree"| SL
  DF -->|"tool trouble or no progress"| TR
  R -.->|"names feed the Listing"| G
```

**How to read it:** The left side answers "where is the code?" (entry stub, `main`, Ghidra navigation). The middle answers "what decides the outcome?" (xref, branch, slice). The bottom is the check: the trace is compared with the decompiler, and only agreement earns a rename.

### Side-by-Side Discrimination Table

| Confusable pair | Use A when... | Use B when... | Failure mode if you mix them up |
| --- | --- | --- | --- |
| **Ghidra address vs gdb address** | A: you are in Ghidra's Listing or Go-to (`G`). | B: you are setting a breakpoint or reading memory in gdb. | Typing one tool's address into the other lands on the wrong bytes or on `??`. Convert through the **file offset** first. |
| **Base from an old run vs base from this run** | A: you just ran `info proc mappings` in the current process. | B: never, for a breakpoint. | A stale base means the breakpoint never fires, or you misread the evidence. |
| **`_start` vs `main`** | A (`_start`): you want to find the `__libc_start_main` call. | B (`main`): you want program logic. It is the address in `rdi` at that call. | Reading `_start` for program logic wastes time on startup glue. |
| **Xref from a string vs backward slice** | A: you have a message but no function names. Find who points at it, one hop. | B: you reached the `cmp` or `test`. Walk each operand backward. | Stopping at the xref means you never learn what the check compares. |
| **First xref vs every xref** | A: one xref only. | B: more than one. Slice each and ask what condition reaches that block. | Slicing only the first one can land on a length check instead of the content check. |
| **`lea` vs `mov` from `[...]`** | A (`lea`): computes an *address*. | B (`mov` from `[...]`): loads a *value*. | Treating an address as the compared value, or the reverse. |
| **`je` taken vs "success"** | A: "equal" is the fact the CPU gives you. | B: whether it means success depends on which side the failure block is on. Check the CFG arrow. | Reading `je` as "pass" and flipping your conclusion. |
| **`ja`/`jb` vs `jg`/`jl`** | A (`ja`/`jb`): **unsigned** comparison. | B (`jg`/`jl`): signed comparison. | Off-by-one at the length boundary, or a "negative" byte that never matches. |
| **`movzx` vs `movsx`** | A (`movzx`): zero-extends, so bytes above 127 stay positive. | B (`movsx`): sign-extends, so bytes above 127 become negative. | A `0xffffffa5` in the output where the trace shows `0xa5`. |
| **Trace vs decompiler pseudo-C** | A (trace): what actually happened for the inputs you ran. | B (pseudo-C): a readable *hypothesis* to check. | Trusting `FUN_` names or `undefined8` types as if they were source. |
| **Rename after looking vs rename after observing** | A: write the trace evidence first, then rename. | B: never rename from how the code "looks". | A confident wrong name that misleads every later step. |
| **Ghidra vs Cutter or radare2** | A (Ghidra): normal work. | B (Cutter or radare2): tool trouble past 20 minutes. | Burning an hour on a tool problem instead of the binary. |

### Interleaved Practice Set

> [!question] **Problem 1: The breakpoint that never fires**  
> You are working on a stripped PIE binary. In the entry stub, the `lea rdi, [rip+...]` before the `__libc_start_main` call resolves to file offset `0x1189`. Yesterday's `info proc mappings` showed a base of `0x555555554000`. Today you start a fresh process, set `break *0x555555555189`, and the program runs to the end without stopping.  
> (a) Give two possible reasons.  
> (b) Say what you do next.  
> (c) Say where you would look in Ghidra, assuming its image base is `0x100000`.

> [!check]- Answer & Why  
> **(a)** The most likely reason is the **old base**: PIE can load somewhere new on each run, and a base copied from an earlier run is wrong. A second possibility is that `0x1189` is not really `main`, so the code you broke on was not reached.
>
> **(b)** Re-run, then read **this process's** mappings with `info proc mappings` and compute `base + 0x1189`. Break there. When it stops, check that `rsi` looks like `argc` and `rdx` looks like `argv`.
>
> **(c)** Convert through the file offset: `0x100000 + 0x1189 = 0x101189`. Press `G` and enter that. If you land on `??`, press `D` and compare the bytes with what gdb shows. Check your own image base in Ghidra rather than assuming it.
>
> **Why:** This mixes the shared coordinate (file offset), the PIE base rule, and the "verify `main`" trigger. The error traps are "trusting an old base" and "typing one tool's address into the other".

> [!question] **Problem 2: Right length, still rejected**  
> The program prints `Access denied` and exits. In Ghidra you press `Ctrl+Shift+F` on that string and get **two** xrefs. You slice the first one: it sits behind `cmp rax, 8` followed by `ja`, so you conclude "the password is 8 characters". You enter an 8-character string and still get `Access denied`.  
> (a) What went wrong?  
> (b) What exactly do you do next?  
> (c) Is length 8 itself accepted or rejected by that `ja`?

> [!check]- Answer & Why  
> **(a)** You stopped at the first xref. It was a **length check** and the second xref was probably the **content check**. Each xref is a different path to the failure message, and you have to slice every one.
>
> **(b)** For the second xref, ask "what condition reaches this block?", move one block back to the branch, and name both operands of the `cmp` or `test`. Walk each operand back until it is an input byte, a constant, a table entry or a call result. Write your four lines, then put **one breakpoint at the deciding branch** and read `eflags` plus both operands.
>
> **(c)** `ja` is an **unsigned** "above" jump, so with `cmp rax, 8` it is taken only when the length is greater than 8. Length exactly 8 is *not* rejected by that branch. Check which side the failure block is on before deciding anything. The boundary is easy to get off by one.
>
> **Why:** This combines xref-then-one-hop, slicing every xref, and the unsigned-jump trap.

> [!question] **Problem 3: The decompiler says it can never match**  
> You have traced an input and know it is **accepted**. The disassembly shows `movzx eax, byte [rbx+rcx]` followed by `cmp al, 0xa5`, and gdb confirms `al = 0xa5` at that moment. Ghidra's pseudo-C for the same spot reads `if (local_c == 0xffffffa5)`, where `local_c` is declared `char`.  
> (a) Why does the decompiled condition look impossible?  
> (b) What is the correct reading?  
> (c) Before renaming anything, what do you do?

> [!check]- Answer & Why  
> **(a)** The one-byte immediate `0xa5` has been **sign-extended** to 32 bits (`0xffffffa5`). A `char` holding a byte above 127 is read as a negative number. The pseudo-C compares the wrong thing, so it appears to never match, even though the real code compares one byte after `movzx`.
>
> **(b)** The real check is a **one-byte compare** of an input byte against the constant `0xa5`. The `movzx` means zero-extension, so the byte stays `0xa5`.
>
> **(c)** The model rejects an input the trace says is accepted, so **stop trusting the types**. Diff the three key expressions in the pseudo-C against the trace, retype `local_c` to an unsigned byte, re-run the known accepted input, and confirm the pseudo-C now agrees. Write the evidence first, then rename.
>
> **Why:** This links sign vs zero extension, "the trace is the source of truth", and "never rename from how it looks".

> [!question] **Problem 4: Odd arithmetic and a stuck tool**  
> Inside the function you are slicing, the pseudo-C shows `(ulong)x * 0xcccccccd >> 0x23` feeding a comparison, and the disassembly has an `imul` by `0xcccccccd` followed by a `shr`. Separately, your Ghidra import has been stuck on analysis for 25 minutes and you keep restarting it.  
> (a) What is the arithmetic probably doing, and how do you confirm it?  
> (b) What do you do about the stuck tool?

> [!check]- Answer & Why  
> **(a)** It is the compiler's **magic-number division**. An `imul` by a rounded reciprocal followed by a `shr` stands in for a divide, here most likely by 10. Confirm it by tracing: pick a known input, read the value of `x` and the result at the breakpoint, and check that the result is `x / 10`. Ghidra sometimes folds this into `/ 10` and sometimes does not, and that folding is version-dependent, so do not rely on it.
>
> **(b)** You are past the 20-minute mark with tool trouble, so **switch to Cutter or radare2** and keep slicing there. Your trace evidence and four-line summaries carry over, because they were never in the tool.
>
> **Why:** This covers decompiler idiom folding and the tool-trouble trigger in one scenario.

### Novel Transfer Challenge

> [!question] **A binary that gives nothing away**  
> You are given a stripped PIE binary, `gate`. Running it with any input prints `Nope.` and exits with status `0`, even for inputs that you are told are correct and print something else. The Ghidra function list shows only `FUN_` names. The string `Nope.` has **three** xrefs. One of them is inside a function that runs only when `argc` is wrong. In the pseudo-C of another candidate function you see `if ((int)local_14 == 0x41)` with `local_14` typed `undefined8`, and the disassembly there reads `movzx eax, byte [rdi]` then `cmp eax, 0x41`.
>
> Describe, in order, how you would find the real check and decide whether the pseudo-C is right. Name which tools and coordinates you use at each step, and say what you would **not** trust.

> [!check]- Answer & Why  
> **1. Find `main`.** The entry point is not `main`, so do not read `_start` for logic. In the entry stub, take the `rdi` value at the `__libc_start_main` call as the candidate `main`. Break there in gdb (using `base + offset` from **this run's** `info proc mappings`) and check that `rsi` looks like `argc` and `rdx` like `argv`.
>
> **2. Do not use the exit code as the verdict.** `echo $?` stays `0` and never changed, so it tells you nothing about success. Use the printed output and the trace.
>
> **3. Slice from the failure string.** Press `Ctrl+Shift+F` on `Nope.` in Ghidra, using Ghidra's address for the Listing, and **slice all three xrefs**. For each, ask "what condition reaches this block?". The one in the wrong-`argc` handler is an argument check, not the content check. The one at the end of a `cmp`-based branch on input is your candidate. Check the CFG arrow to see which side is the failure block, rather than assuming `je` means success.
>
> **4. Name both operands and slice each back.** At the `cmp`, one operand is a byte loaded with `movzx` from the input buffer and the other is the constant `0x41`. If an operand is a `call` result, record what went in (`rdi`, `rsi`) and what came out (`rax`), and enter the callee only if the call is direct and you need to.
>
> **5. Trace it.** Write four lines, then put **one breakpoint at the deciding branch** and read `eflags` and both operands for a known-good and a known-bad input.
>
> **6. Treat the pseudo-C as a hypothesis.** `(int)local_14 == 0x41` hides a one-byte compare after `movzx`, and `undefined8` is not a source type. Retype to a byte, re-run a known input, and confirm the pseudo-C agrees with the trace. Only then rename, and put the observed evidence in the comment.
>
> **7. If you stall.** With more than 20 minutes of unexplained disagreement between trace and pseudo-C, re-triage. If the tool itself is the problem, move to Cutter or radare2.
>
> **Not to trust:** `FUN_` names, `undefined8` types, objdump labels or a prologue pattern alone for `main`, the exit status, an old base address, and the first xref alone.
>
> **Why:** The task needs the chapter's whole loop. The `main` hunt and PIE base come from the second unit, xref and slicing from the third, the pseudo-C skepticism and extension rules from the fourth, and the coordinate rules and rename-after-evidence discipline from the first. It also revisits flags and extension from `ch03.it02`. The trace proves only what you ran, so repeat it for more than one input before claiming the whole check.
