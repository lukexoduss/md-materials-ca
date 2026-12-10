## Chapter 8 Synthesis: Hostile and Non-Native Targets: Packers, Runtime Decoding, Bytecode, VMs

Every unit in this chapter answers the same question: **where is the real program right now, and at what moment is it readable?** A packer hides code on disk. A runtime decoder hides data until its last writer runs. Bytecode hides the program behind an interpreter. A custom VM hides it inside data. In each case you find the moment or layer where it becomes readable, then check your result with an independent test.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Unknown target: file, strings, sections"] --> B{"What does triage say?"}
  B -->|"Few strings, tiny code, UPX! marker"| C["Packed: real code hidden on disk"]
  B -->|"Magic bytes name a runtime"| H["Bytecode: a VM interprets it"]
  B -->|"Normal ELF, expected string missing"| F["Runtime-decoded secret"]
  C --> D["upx -t, then upx -d"]
  D -->|"Works"| G["Unpacked image"]
  D -->|"Refuses or output will not run"| E["Let stub run, catch last syscall, dump at OEP"]
  E --> G
  G -->|"Strings only partly useful"| F
  F --> F2["Watchpoint on the writer, break after its backward jump"]
  F2 --> V["Verify with a pass/fail oracle: exit status"]
  H --> H2["Native disassembler: dis, javap -c -p, monodis. Annotate a stack column"]
  H2 --> V
  H -->|"VM is custom and inside the binary"| K["Dispatch loop: fetch, bounds check, table lookup, one indirect jump"]
  K --> L["Trace vpc, opcode, operands"]
  L --> M["Reduce to pseudo-code, then a short Python function"]
  M --> V
  F2 -.->|"Same trick: key depends on index i"| M
```

**How to read it:** Triage picks the branch. Packing sits upstream of everything else, because you must get the real code out before you can look for runtime-decoded data or a VM inside it. All three branches end at the same checkpoint: a pass/fail oracle, not "the text looks right."

### Side-by-Side Discrimination Table

| Choice | Use A when… | Use B when… | Typical failure mode |
| --- | --- | --- | --- |
| **`upx -d` vs. dump at the OEP** | **A:** the `UPX!` marker is present and `upx -t` passes. | **B:** `upx -d` refuses or its output will not run, or the marker is wiped. Let the stub run, catch its last syscall, and dump. | Using A on a tampered file and stopping. Or reading the 2,354-byte stub as "the program." |
| **Packed vs. runtime-decoded** | **A (packed):** few strings *and* no sections *and* a tiny code area after the entry point. Code is hidden. | **B (runtime-decoded):** the file looks normal, but the compare reads a stack or heap slot with no matching string in `.rodata` or `.data`. Data is hidden. | Treating a `strings` miss as "not packed" or as "no secret." It only means "not stored as a printable run." |
| **Break before vs. after the decode** | **A (before):** you want to see the encoded blob and the decoder's inputs. | **B (after):** you want plaintext. Break on the first instruction *after* the writer's backward jump. | Dumping one instruction early (the missing `}`) or mid-loop and guessing the tail. |
| **gdb vs. the native bytecode tool** | **A (gdb):** the VM is part of the target, as in a toy custom VM. The dispatcher is native code you can trace. | **B (`dis`, `javap -c -p`, `monodis`):** a standard runtime executes the bytecode. gdb would show the VM's CPU instructions, not the program's. | Attaching gdb to a Python or Java target and drowning in interpreter internals. |
| **Decompiler vs. disassembly listing** | **A (decompiler):** the version label matches the bytecode and nothing is obfuscated. | **B (listing):** the decompiler errors, or the output reads oddly. A version mismatch picks the wrong opcode table. Fall back to the listing. | Trusting decompiled text from a mismatched version. Spending past the 60-minute timebox on a failing tool. |
| **One-trace reading vs. multi-trace** | **A:** the check is a straight pipeline (transform, then compare). One trace shows it all. | **B:** the check could branch, or handlers never ran. Re-trace with a different input. | Assuming the fail/success code you never saw does not exist. A trace shows only the executed path. |
| **Single-byte XOR vs. index-dependent key** | **A:** every output byte uses the same key byte. | **B:** the key depends on `i`. A backward slice from the compare exposes this. | Brute-forcing one key byte and getting garbage. Or using `movsx` where `movzx` is needed, so bytes above `0x7f` break. |

### Interleaved Practice Set

> [!question] Problem 1: Two layers, one binary  
> A challenge ELF has no section headers, very few strings, and a `UPX!` marker. You run `upx -t`, then `upx -d`. The unpacked file runs and prints a failure message, but `strings` shows only one of the two expected messages. In `objdump`, the password check compares your input against a stack buffer that nothing in `.rodata` or `.data` accounts for.  
> (a) What is your next move for each problem, in order?  
> (b) A teammate says "the missing message means the unpack failed." Respond.

> [!check]- Answer & Why  
> (a) Unpack first, because code you cannot read cannot be analysed. Then treat the stack buffer as a runtime-decoded secret. Put a watchpoint on the buffer to find its writer, then break on the first instruction after the writer's backward jump and read the buffer there. Check the result with the exit status, not by whether the text looks plausible.  
> (b) The unpack didn't fail. The program runs and behaves correctly, and `strings` is not all-or-nothing: one of two messages survived because only that one is stored as a printable run. The other is built at runtime. A `strings` miss means "not stored printably," never "not producible."  
> **Why:** this problem layers two hiding techniques. Packing hides code, runtime decoding hides data, and removing the first does not remove the second.

> [!question] Problem 2: The stub, the sizes, and the proof  
> A teammate dumps process memory at the start of a UPX-packed program and gets 2,354 bytes. They say, "That's tiny, so the program is a tiny keygen." They also say your `upx -d` output (1,002,408 bytes) must be wrong because their friend's was 1,006,877 bytes. Using `strace`, how do you settle both claims, and what is your proof?

> [!check]- Answer & Why  
> In `strace`, find the stub's reservation `mmap`, which gives the image's start and length (here `0x400000` and `929792`). Then find the first control transfer into the freshly mapped, executable range. That is the OEP (here `0x401c90`, `_start`). The 2,354 bytes are the stub's bookkeeping, not the program. Dump from the reserved range instead.  
> The size difference is expected: output sizes vary across UPX versions, so size alone proves nothing. The proof is behavioural. Two independent methods (`upx -d` and the dump) should produce the same code bytes, and the program should behave identically on both.  
> **Why:** two error traps are in play here: reading the stub as the program, and trusting output sizes across versions.

> [!question] Problem 3: "Just attach gdb"  
> You are handed a file whose magic bytes say it is compiled Python bytecode. A teammate attaches gdb and reports thousands of unfamiliar instructions. They then try a decompiler built for a different Python minor version and get errors. Later they find the flag-check ends with a transform that, on 94 printable characters, undoes itself when applied twice.  
> (a) Explain why gdb was the wrong lens.  
> (b) What should they do instead?  
> (c) How does the self-inverse transform help?

> [!check]- Answer & Why  
> (a) gdb traces the **CPU** executing the Python VM, not the program the VM interprets. The program's logic exists only as bytecode data.  
> (b) Name the runtime from `file` and the magic bytes. Disassemble with `dis` using the same minor version as the bytecode. A decompiler picks its opcode table from the version label, so a mismatch gives errors or misleading text. Annotate a **stack column**, not registers. If a decompiler still fails, fall back to the disassembly listing. On Debian 12, expect Python 3.11.x, not the 3.12.3 seen in the chapter's output, so check your own version.  
> (c) A transform that is its own inverse (ROT47 on 94 characters is the example) means one function both encodes and decodes. Apply that same function to the stored target data to recover the expected input.  
> **Why:** this combines the "VM interprets, so the trace is of the VM" causal edge with the version-mismatch edge.

> [!question] Problem 4: A trace that looks too clean  
> You log a toy VM's dispatcher as (vpc, opcode, operand bytes) for one wrong input. The vpc values run 0x00, 0x02, 0x05, 0x06 and then loop back to 0x02 several times before a compare and exit. You see no success or fail handler in the log. Your reduction shows an XOR against a constant, and brute-forcing that one byte gives garbage.  
> (a) How do you get each instruction's length from the log?  
> (b) Why might the handlers be missing, and what do you do?  
> (c) What probably went wrong with the XOR, and what else could corrupt bytes above `0x7f`?  
> (d) What should you confirm yourself?

> [!check]- Answer & Why  
> (a) Read lengths from the gaps between consecutive vpc values (here 2, 3 and 1 bytes). The numbers are illustrative.  
> (b) A trace shows only the executed path, and one input shows one path. Re-trace with a different input if the check could branch. Do not conclude the handlers don't exist.  
> (c) Backward-slice from the compare to see what actually feeds it. The key probably depends on the loop index `i`, so it is not a single-byte XOR. Because the trace shows a loop, annotate the body once and apply it to every iteration. Sign handling is the other suspect: `movsx` where the code needs `movzx` mangles bytes above `0x7f`.  
> (d) The dispatcher annotation is from a teaching build and the Simple VM handler facts come from a writeup, not a run of your own. Confirm both against your own binary in gdb, and verify the final answer with the exit-status oracle.  
> **Why:** this connects trace limits, index-dependent keys, and "don't trust addresses from a writeup."

### Novel Transfer Challenge

> [!question] The wiped marker  
> You receive a small ELF called `loader`. `file` reports almost no sections. `strings` finds just a few lines. There is no `UPX!` marker, and `upx -t` reports that the file is not packed by UPX. When you run it with a wrong input it prints a short failure message. Under `strace` you see a large reservation `mmap` followed by repeated `mmap`/`mprotect` pairs. Once you dump the result, you find a dispatch loop with a bounds check on an opcode byte read from a blob, and the final compare reads a heap slot.  
> Write your attack plan in order, name which chapter idea justifies each step, and say what you would not trust until verified.

> [!check]- Answer & Why
>
> 1. **Don't take "no marker" as "not packed."** The decision trigger for "nothing recognisable" is `strace`, and the reservation `mmap` followed by `mmap`/`mprotect` pairs is the stub's fingerprint. A missing `UPX!` marker, and `upx -t` failing, do not prove the file is unpacked. *(Packed Binaries)*
> 2. **Read the image's start and length off the reservation `mmap`.** Find the OEP as the first control transfer into the freshly mapped, executable range. Let the stub run and dump from there. *(Packed Binaries)*
> 3. **Check the dump by behaviour.** `upx -d` isn't an option here, so use a second check: the dump should behave identically to the original on the same inputs, with the same exit status. Ignore the stub's bookkeeping. *(Packed Binaries)*
> 4. **Recognise the dispatch loop.** Fetch `code[vpc]`, bounds check, table lookup, one indirect jump, loop back. The program is in the opcode blob, not the native control flow. The bounds-check constant gives the opcode-table size. The VM is native code here, so gdb *is* the right lens for tracing it (unlike Python or Java bytecode). Log (vpc, opcode, operands) at the dispatch jump. *(Custom VM)*
> 5. **Reduce the trace.** Annotate the loop body once, backward-slice from the compare, and write a short Python function. Expect an index-dependent transform, and watch for `movsx` vs `movzx`. *(Custom VM, Runtime-Decoded Secrets)*
> 6. **Find the plaintext.** The compare reads a heap slot, and no string accounts for it. Put a watchpoint on the slot to find its last writer, then read it on the first instruction *after* that writer's backward jump. If a counter resets right after a loop exit, there is another stage. *(Runtime-Decoded Secrets)*
> 7. **Re-trace with a second input** to check for branches you didn't see. A trace shows only the executed path. *(Custom VM)*
> 8. **Verify with the exit status.** Submit only a result produced from your own run of the target, not a suffix from someone else's run or a flag that merely looks right.
>
> **Don't trust until verified:** any address or handler detail copied from a writeup (check with your own `objdump` and gdb), the stub's size as the program's size, and any "looks plausible" plaintext.  
> **Why:** the task needs all four units in sequence: get past the hiding layer (packing), recognise a non-native VM, trace it, and recover data that exists only after its last writer runs. The shared invariant is that the program is readable only at a specific moment or layer, and an oracle confirms you found it.
