## Decompiler-Assisted Pseudocode Triage

### Identification: Recognizing When to Lean on the Decompiler

**Key Points**
- Pseudocode triage is the practice of reading decompiler output (Ghidra, IDA, Binary Ninja) strategically rather than exhaustively — you're hunting for the handful of functions that matter, not reading every line the decompiler produces.
- Trigger conditions for prioritizing decompiler-first analysis: the binary is large (hundreds of functions), time pressure makes full disassembly reading impractical, or the logic is high-level enough (loops, comparisons, string operations) that C-like pseudocode will be dramatically faster to parse than raw assembly.
- Fast signal-gathering before diving into pseudocode: check `main` first, then trace outward via call graph; look for suspiciously named functions the decompiler preserved from symbols (`check_flag`, `validate`, `xor_decrypt`); use string cross-references to jump directly to the functions that touch interesting strings ("Correct!", "flag{", "Access granted").
- Entropy and string clustering matter here too — a function with high arithmetic density and no external calls is a strong candidate for a crypto/encoding routine worth prioritizing.

### Decision Tree: Where to Start Reading

```mermaid
flowchart TD
    A[Binary loaded in decompiler] --> B{Symbols present?}
    B -->|Yes, meaningful names| C[Jump to check_/validate_/verify_ named functions]
    B -->|No, stripped| D[Locate main via entry point trace]
    D --> E{Interesting strings found via xrefs?}
    E -->|Yes| F[Jump to functions referencing those strings]
    E -->|No obvious strings| G[Examine main call graph, find largest/most-complex callee]
    C --> H[Read pseudocode of target function]
    F --> H
    G --> H
    H --> I{Pseudocode readable/high-level?}
    I -->|Yes| J[Extract logic, reimplement in Python/solve directly]
    I -->|No, garbled/optimized away| K[Cross-check against raw disassembly]
    K --> L{Decompiler misrepresenting logic?}
    L -->|Yes| M[Manually correct types/casts, re-decompile with fixed signature]
    L -->|No, just complex| N[Break into sub-blocks, rename variables incrementally]
    M --> J
    N --> J
```

### Investigative Questions, In Order

1. **Are symbols present, or is the binary stripped?** This determines whether you can navigate by name (`check_password`) or need to navigate by structure (entry point → call graph → string xrefs).
2. **What strings does the binary reference, and which functions touch them?** The string "Incorrect flag" or "Access denied" is almost always adjacent to the exact comparison logic you need — find it via cross-reference before reading anything else.
3. **Does the pseudocode look trustworthy, or does it contain suspicious artifacts** (unexplained casts, `__int64` sign confusion, missing loop bodies, functions the decompiler couldn't resolve)? Decompilers make mistakes, especially with hand-optimized or obfuscated code — treat every pseudocode read as a hypothesis to confirm against disassembly, not ground truth.
4. **Is the function self-contained, or does it call out to library functions that matter?** A call to `memcmp`, `strcmp`, or a custom XOR loop tells you immediately what class of check you're facing — resolve library calls before spending time reverse-engineering surrounding logic.
5. **Can this logic be extracted and reimplemented, or must it be patched in-binary?** For validation checks (compare input against expected value), reimplementing the logic in Python to brute-force or directly compute the answer is usually faster than manipulating the binary.

### Tool-and-Command Cheatsheet

**Ghidra**
```
# Auto-analysis on load: keep default analyzers on for first pass
# Window > Functions: sort by size, cross-reference against strings window
# Right-click function -> "Edit Function Signature" to fix decompiler misreads
# Window > Defined Strings: find target strings, double-click -> References
# Script Manager -> Python: batch-rename or batch-extract for scripted triage
```

```python
# Ghidra headless analysis for scripted/CI-style triage
analyzeHeadless /path/to/project ProjectName -import binary -postScript ExtractStrings.py
```

**IDA / IDA Free**
```
Shift+F12          # Strings window
Ctrl+X              # Cross-references to the current item
F5                  # Decompile current function (Hex-Rays)
Alt+T               # Text search (search all disassembly for a pattern)
```

**Binary Ninja**
```
# High Level IL (HLIL) view for closest-to-C pseudocode
# Right-click variable -> "Change Type" to fix decompiler type inference
# Triage view auto-highlights suspicious functions (loops with XOR, etc.)
```

**Cross-Checking Pseudocode Against Ground Truth**
```bash
objdump -d binary --start-address=0x<addr> --stop-address=0x<addr+len>
# compare decompiler's claimed logic against actual instruction sequence
# especially important around: signed/unsigned comparisons, loop bounds, XOR/rotate ops
```

**Extracting Logic to Python for Reimplementation**
```python
# Common pattern: reimplementing a discovered XOR/transform loop
def decrypt(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

# Common pattern: brute-forcing a discovered single-byte or small-keyspace check
for candidate in range(256):
    if transform(candidate) == target_value:
        print(candidate)
        break
```

### Common Red Herrings and Misdiagnosis Traps

- **Trusting decompiler variable types blindly.** Ghidra/IDA frequently misinfer signedness, struct layouts, or array bounds — a loop that looks like it runs 4 times might actually run until a sentinel byte, and the decompiler's `for (i = 0; i < 4; i++)` framing can be simply wrong. Cross-check against raw bytes when the logic seems too convenient.
- **Reading every function top-to-bottom instead of navigating by xref.** In time-pressured CTF triage, exhaustively reading pseudocode top-to-bottom is almost always the wrong strategy — string/constant cross-referencing gets you to the relevant function in a fraction of the time.
- **Assuming stripped binaries mean the logic is obfuscated.** Stripping only removes symbol names — the pseudocode structure is often just as clean as a symboled binary. Don't over-invest in anti-obfuscation techniques before confirming obfuscation is actually present.
- **Missing inlined or auto-vectorized logic.** Compiler optimizations can inline small check functions directly into `main` or unroll loops, making the pseudocode look deceptively flat. If you expect a separate "check" function and don't find one, look inside the caller — it may have been inlined.
- **Chasing decompiler artifacts that are actually compiler noise.** Stack canary checks, `__stack_chk_fail`, and PIE/ASLR-related setup code appear in nearly every function's pseudocode and are not part of the challenge logic — filter these out mentally before analyzing real logic.
- **Over-relying on auto-generated function names.** Decompiler-guessed names (`FUN_00101234`, `sub_401000`) are meaningless placeholders, not hints — don't let a coincidentally suggestive auto-name (e.g., a Ghidra guess referencing a libc function) mislead you about the function's actual purpose.

### Getting Unstuck: Pivot Checklist

- **Switch decompilers.** Ghidra, IDA's Hex-Rays, and Binary Ninja's HLIL each handle optimization and obfuscation differently — a function that decompiles into garbage in one tool sometimes decompiles cleanly in another.
- **Manually fix function signatures/types and re-decompile.** If a pseudocode block looks wrong, explicitly setting parameter/return types (rather than trusting auto-inference) often dramatically improves readability on the next decompile pass.
- **Drop to raw disassembly for the specific suspicious block.** You don't need to abandon the decompiler entirely — read the 10–20 instructions around the confusing point in assembly, then return to pseudocode with corrected understanding.
- **Rename variables incrementally as you understand them.** Renaming `iVar1` to `input_length` the moment you figure out its purpose compounds readability gains for every subsequent read of that function.
- **Diff against a similar known-clean binary/library version**, if one exists, to isolate exactly which parts of the pseudocode are challenge-specific logic vs. boilerplate.
- **Extract the suspected logic into a standalone script and test against known input/output pairs** (if any are given in the challenge) to confirm your reading of the pseudocode is correct before investing further time.
- **When completely stuck on a function's purpose, check its callers and callees** rather than staring at the function itself — the surrounding call context often reveals purpose faster than the function body does.

**Related Topics**
- Reverse Engineering — Static Disassembly Fundamentals (raw assembly reading as ground-truth cross-check)
- Reverse Engineering — Anti-Debug and Anti-Analysis Bypass (previous session)
- Reverse Engineering — Packed and Obfuscated Binaries (decompiler limitations against packed code)
- Binary Exploitation — Stack Overflow Fundamentals (stack canary artifacts referenced above)
- Cryptography — XOR and Encoding Chains (common pattern extracted via pseudocode triage)