## Static Disassembly and Control Flow Analysis

### Overview

Static disassembly is the process of converting a compiled binary's raw machine code back into human-readable assembly instructions without executing the program, and control flow analysis is the practice of reconstructing the program's logical structure — functions, branches, loops, and call relationships — from that disassembly. This is the foundational skill for Reverse Engineering challenges: before any dynamic debugging, exploit development, or algorithm recovery can happen, the binary's structure must be understood well enough to know *what* to look at and *why*. Static analysis is generally the first step because it requires no execution environment setup, carries no risk of triggering anti-debug or destructive behavior, and provides a map before diving into dynamic investigation.

**Key Points**
- Static analysis reads the binary as data; dynamic analysis (debugging) runs it and observes behavior — the two are complementary, and CTF RE challenges typically require both
- Control flow is reconstructed from disassembly by following jump/branch/call instructions; a decompiler (Ghidra, IDA) automates most of this into pseudo-C, dramatically speeding up comprehension versus reading raw assembly line-by-line
- Function boundaries, calling conventions, and string/constant references are usually the fastest entry points into understanding what a binary does, rather than reading from the program's literal entry point forward
- Static analysis alone cannot resolve values that depend on runtime input, environment, or randomness — these require dynamic analysis to observe directly

### File and Artifact Identification

**Key Points**
- Confirm architecture, bitness, and OS/ABI target before choosing tools — a 32-bit vs 64-bit or x86 vs ARM binary changes calling conventions, register names, and disassembly output entirely
- Check whether the binary is statically or dynamically linked, and whether it's stripped (symbol table removed) — both dramatically affect how much initial structure is visible
- Determine if the binary is packed or obfuscated before investing time in disassembling what may be a packer stub rather than the real program logic (this pivots to a separate specialized workflow)

**Tool-and-Command Cheatsheet**
```bash
file binary
readelf -h binary                    # ELF header - architecture, entry point, type
checksec --file=binary                # security mitigations: NX, PIE, canary, RELRO
nm binary                             # symbol table, if not stripped
strings binary | grep -iE "flag|password|http"
```

### Decision Tree

```mermaid
flowchart TD
    A[Binary received] --> B[file / readelf - confirm arch, bitness, type]
    B --> C{Statically or dynamically linked?}
    C -->|Dynamic| D[Note imported library functions - strong hints about behavior]
    C -->|Static| E[More code to sift through - library functions mixed with program logic]
    D --> F{Stripped of symbols?}
    E --> F
    F -->|No, symbols present| G[Load in Ghidra/IDA - function names guide initial reading]
    F -->|Yes, stripped| H[Load in Ghidra/IDA - rely on entry point, string xrefs, and structural patterns]
    G --> I[Identify main/entry function]
    H --> I
    I --> J{Packed or obfuscated - high entropy, few recognizable functions, unusual section names?}
    J -->|Yes| K[Pivot to Packed/Obfuscated Binaries workflow]
    J -->|No| L[Follow control flow from main - map function calls and branches]
    L --> M{Interesting string or comparison found - flag check, password compare, key derivation?}
    M -->|Yes| N[Focus control flow analysis around that comparison]
    M -->|No obvious target yet| O[Cross-reference all string usages - xref from string to function]
    N --> P{Logic understood well enough to derive input or bypass check statically?}
    O --> M
    P -->|Yes| Q[Derive/construct answer, verify]
    P -->|No, depends on runtime state| R[Pivot to Dynamic Debugging]
```

### Ordered Investigative Questions

1. **What architecture, bitness, and OS does the binary target?** — this is non-negotiable groundwork; disassembling ARM code with x86 assumptions (or vice versa) produces nonsense.
2. **Is the binary stripped, and does it use standard library functions (libc) statically or dynamically linked?** — dynamically linked, unstripped binaries offer the most free structural information; statically linked, stripped binaries require the most manual work (though signature-matching tools can partially recover known library function names even in stripped statically-linked binaries).
3. **Where is `main` (or the functional entry point), and what does it call first?** — establishing the top-level control flow before diving into any single function prevents getting lost in a subroutine whose purpose isn't yet clear.
4. **What strings does the binary reference, and which functions reference them?** — cross-referencing a string like `"Correct!"` or `"Enter password:"` back to its usage location is frequently the fastest route to the interesting logic, bypassing large amounts of irrelevant code.
5. **Does the control flow contain an obvious comparison, validation, or key-derivation routine?** — this is usually the actual "challenge" logic; everything else (input handling, printf calls, setup) is typically scaffolding.
6. **Can the relevant logic be fully understood and solved from static reading alone, or does it depend on values only known at runtime** (user input transformed through several steps, a value read from the environment, timing-dependent behavior)? — this determines whether static analysis is sufficient or dynamic debugging is now required.
7. **Does the disassembly/decompilation show signs of anti-analysis behavior** (checks for debugger presence, unusual timing checks, self-modifying code regions)? — if so, this needs to be accounted for before or during any subsequent dynamic phase.

### Static Analysis Workflow in Practice

**Step 1 — Triage and orientation**
```bash
file binary
readelf -h binary
checksec --file=binary
strings -n 6 binary | grep -iE "flag|correct|wrong|password|key|usage"
```

**Step 2 — Load into a decompiler**

Ghidra (free, widely used in CTF) and IDA Pro (commercial, industry standard) both auto-analyze a binary on load, identifying functions, applying calling-convention analysis, and producing pseudo-C decompilation alongside raw assembly. For CTF work, Ghidra's decompiler view is typically the fastest starting point:

```bash
# Ghidra headless analysis (useful for scripting/automation)
analyzeHeadless /path/to/project ProjectName -import binary -postScript AnalyzeScript.java
```

More commonly, Ghidra is used interactively: `File > New Project`, import the binary, let auto-analysis complete, then navigate via the Symbol Tree and Decompiler pane.

**Step 3 — Establish control flow from entry point**

In the decompiler, start at `main` (or `entry` if `main` isn't directly identifiable in a stripped binary) and read the top-level function calls before descending into any single subroutine. Ghidra's Function Call Graph view (`Window > Function Call Graph`) visualizes this relationship directly.

**Step 4 — Cross-reference strings to usage**

```
Right-click a string in Ghidra's Defined Strings window → "Show References to Address"
```

This immediately surfaces which function uses a given string, often jumping straight to validation logic without needing to trace the entire call graph manually.

**Step 5 — Annotate as understanding builds**

Renaming variables and functions in the decompiler (`L` key in Ghidra to rename) as their purpose becomes clear compounds readability gains — a decompiled function named `FUN_00401234` calling `FUN_00401567` is far harder to reason about than `check_password` calling `derive_key`.

### Control Flow Graph Reference

The diagram below (svg_diagram) illustrates how raw sequential assembly reconstructs into a control flow graph, and why branch/jump instructions are the structural backbone of that reconstruction.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 340">
  <text x="10" y="20" font-family="monospace" font-size="14" fill="#222">Assembly to Control Flow Graph (svg_diagram)</text>

  <g transform="translate(10,40)">
    <rect x="0" y="0" width="300" height="140" fill="#0a0a1a" stroke="#444" />
    <text x="10" y="18" font-family="monospace" font-size="10" fill="#7fd97f">mov eax, [input]</text>
    <text x="10" y="34" font-family="monospace" font-size="10" fill="#7fd97f">cmp eax, 0x1337</text>
    <text x="10" y="50" font-family="monospace" font-size="10" fill="#e0a05f">je correct_label</text>
    <text x="10" y="66" font-family="monospace" font-size="10" fill="#7fd97f">mov ecx, fail_msg</text>
    <text x="10" y="82" font-family="monospace" font-size="10" fill="#7fd97f">call printf</text>
    <text x="10" y="98" font-family="monospace" font-size="10" fill="#e0a05f">jmp end_label</text>
    <text x="10" y="118" font-family="monospace" font-size="10" fill="#5fc9e0">correct_label:</text>
    <text x="10" y="134" font-family="monospace" font-size="10" fill="#7fd97f">call print_flag</text>
  </g>

  <g transform="translate(370,20)">
    <rect x="0" y="0" width="160" height="50" fill="#2b3a55" rx="4" />
    <text x="80" y="20" text-anchor="middle" font-family="monospace" font-size="10" fill="#fff">cmp eax, 0x1337</text>
    <text x="80" y="36" text-anchor="middle" font-family="monospace" font-size="9" fill="#cdd6e6">(branch point)</text>
  </g>

  <path d="M420,70 L370,140" stroke="#e0a05f" stroke-width="2" marker-end="url(#arrow2)" />
  <text x="365" y="105" font-family="monospace" font-size="9" fill="#e0a05f">je (equal)</text>

  <path d="M500,70 L550,140" stroke="#666" stroke-width="2" marker-end="url(#arrow2)" />
  <text x="500" y="105" font-family="monospace" font-size="9" fill="#666">fall-through</text>

  <g transform="translate(290,150)">
    <rect x="0" y="0" width="160" height="45" fill="#3a7050" rx="4" />
    <text x="80" y="18" text-anchor="middle" font-family="monospace" font-size="10" fill="#fff">correct_label:</text>
    <text x="80" y="34" text-anchor="middle" font-family="monospace" font-size="9" fill="#cfe8db">call print_flag</text>
  </g>

  <g transform="translate(470,150)">
    <rect x="0" y="0" width="160" height="45" fill="#8a3a3a" rx="4" />
    <text x="80" y="18" text-anchor="middle" font-family="monospace" font-size="10" fill="#fff">fail branch:</text>
    <text x="80" y="34" text-anchor="middle" font-family="monospace" font-size="9" fill="#f0dcdc">printf(fail_msg)</text>
  </g>

  <g transform="translate(10,220)">
    <text x="0" y="0" font-family="monospace" font-size="10" fill="#333">Every conditional jump (je, jne, jl, jg, etc.) creates a graph branch point.</text>
    <text x="0" y="18" font-family="monospace" font-size="10" fill="#333">Decompilers automate this reconstruction into readable if/else pseudo-C.</text>
    <text x="0" y="36" font-family="monospace" font-size="10" fill="#333">Manual reading follows the same logic: find the compare, find both branch targets, read each.</text>
  </g>

  </svg>

### Example

**Example**
A stripped, dynamically-linked 64-bit ELF binary named `check` is provided.

```bash
file check
```

**Output**
```
check: ELF 64-bit LSB executable, x86-64, dynamically linked, stripped
```

```bash
strings check | grep -iE "correct|wrong|flag"
```

**Output**
```
Correct! Here's your flag:
Wrong password, try again.
```

Loading in Ghidra and cross-referencing the `"Correct! Here's your flag:"` string surfaces exactly one function referencing it. The decompiler view of that function (auto-named `FUN_00101234` since the binary is stripped) shows:

```c
undefined8 FUN_00101234(void) {
  char input[64];
  int check_result;
  
  printf("Enter password: ");
  fgets(input, 64, stdin);
  check_result = FUN_00101189(input);   // renamed candidate: validation function
  
  if (check_result == 1) {
    printf("Correct! Here's your flag:\n");
    FUN_00101201();                      // likely: print_flag or similar
  } else {
    printf("Wrong password, try again.\n");
  }
  return 0;
}
```

Following the call into `FUN_00101189` (renamed `check_password` for clarity) reveals a simple per-character XOR comparison against a hardcoded byte array — at this point the logic is fully understood statically, and the password (and thus the flag-triggering input) can be derived directly without ever running the binary:

```python
xor_key = 0x42
target_bytes = bytes.fromhex("2b3f28203e2c223f")  # extracted from the binary's .rodata section
password = bytes(b ^ xor_key for b in target_bytes)
print(password)
```

**Output**
```
b'ctf_static_win'
```

### Red Herrings and Misdiagnosis Traps

- **Starting analysis at the literal binary entry point (`_start`) instead of `main`** — `_start` and surrounding runtime-initialization code (`__libc_start_main` setup, etc.) is boilerplate present in virtually every compiled C/C++ binary and rarely contains challenge-relevant logic; jump straight to `main` when it's identifiable.
- **Assuming a stripped binary has no recoverable structure** — decompilers still identify function boundaries and control flow even without symbol names; "stripped" removes convenient labels, not the underlying structure, and signature-matching (Ghidra's FID, IDA's FLIRT) can often recover recognizable library function names even in stripped, statically-linked binaries.
- **Treating decompiler pseudo-C as always perfectly accurate** — decompilers make heuristic guesses about types, variable boundaries, and structure that are occasionally wrong, especially around unusual calling conventions, hand-optimized assembly, or compiler-specific quirks; when decompiled logic looks contradictory or impossible, cross-checking against the raw disassembly is warranted.
- **Getting lost reading every function in call order from the top rather than working backward from the interesting string/behavior** — string cross-referencing is almost always faster than linear top-down reading for finding the specific validation/check logic that matters in a CTF binary.
- **Assuming static analysis alone should always be sufficient and getting stuck trying to force it** — some logic genuinely depends on runtime values (randomized seeds, network input, environment-dependent behavior) that cannot be resolved by reading code alone; recognizing this boundary and pivoting to dynamic debugging promptly avoids significant wasted time.

### Getting Unstuck Checklist

- Overwhelmed by binary size / function count → start from string cross-references (`"Correct"`, `"flag"`, `"Enter"`, error messages) rather than attempting to read every function; this alone resolves a large fraction of CTF RE challenges.
- Stripped binary with no useful names anywhere → check for statically-linked library code first (Ghidra's FID/FunctionID analysis, or IDA's FLIRT signatures) to auto-identify known libc/standard-library functions, narrowing focus to genuinely custom code.
- Decompiler output looks confusing, contradictory, or clearly wrong → cross-check against the raw disassembly view for that same address range; decompilation is a heuristic reconstruction and occasionally misrepresents true program logic, especially around optimized code.
- Control flow understood but a specific value (key, seed, comparison target) isn't visible in the static disassembly → check the binary's data sections (`.rodata`, `.data`) directly, since constants are frequently stored separately from the code referencing them.
- Logic appears to depend on something only known at runtime → stop pushing further on pure static analysis and pivot to Dynamic Debugging to observe the actual runtime value directly, rather than trying to fully hand-simulate program state.
- Suspect the binary is packed/obfuscated because very little recognizable structure exists even after decompiler auto-analysis → pivot immediately to the Packed/Obfuscated Binaries workflow rather than continuing to force normal static analysis on what may be a packer stub.

### Related Topics

- **Reverse Engineering — Dynamic Debugging** (the natural next step once static analysis establishes a map but runtime values remain unknown)
- **Reverse Engineering — Packed and Obfuscated Binaries** (pivot point when static structure is unusually sparse or entropy is abnormally high)
- **Reverse Engineering — Anti-Debug Techniques** (control flow patterns that specifically check for and react to analysis tooling)
- **Binary Exploitation — Stack Overflow** (control flow understanding is a direct prerequisite for identifying exploitable memory corruption)
- **Cryptography — Custom and Homebrew Cipher Analysis** (when static analysis reveals the binary's "check" logic is itself a homebrew cipher implemented in code rather than a simple comparison)