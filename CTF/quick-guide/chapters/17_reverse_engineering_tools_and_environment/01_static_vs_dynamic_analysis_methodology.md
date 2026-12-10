## Static vs Dynamic Analysis Methodology

### Underlying Concept: Two Fundamentally Different Ways to Understand a Program

Static analysis examines a program's code or binary without executing it. Dynamic analysis observes a program's behavior by actually running it (in a debugger, sandbox, or instrumented environment). These are not competing methods — [Inference] I consider them complementary approaches that address different limitations of each other, based on general reasoning about their respective strengths, not a claim I can cite from a specific source.

The core distinction maps to a classic computer science tension: static analysis reasons about *all possible executions* of a program by examining its structure, while dynamic analysis observes *one specific execution* with concrete inputs and concrete state. This connects to concepts from compiler theory (control-flow graphs, data-flow analysis) and formal verification, where static techniques attempt to prove properties about a program without running it, at the cost of being unable to resolve behavior that depends on runtime-only information (e.g., input values, environment state, timing).

### Static Analysis

**What it is:** Examining disassembly, decompiled pseudocode, control-flow graphs, strings, imported functions, and file structure without executing the binary.

**Why it works at a low level:** A compiled binary retains structural information — function boundaries (often, though not always, depending on compiler and stripping), the control-flow graph implied by jump/branch instructions, string constants embedded in the data section, and the import table listing external library functions called. Static analysis tools reconstruct a model of the program's logic from this structure. Disassemblers convert machine code back into assembly mnemonics by decoding instruction encodings; decompilers attempt a further step, inferring higher-level constructs (loops, conditionals, variables) from the control-flow graph and data-flow patterns.

[Inference] Static analysis is generally faster to set up (no need to actually run potentially hostile code) and can, in principle, reveal all code paths including ones not triggered during a specific execution. This follows from the definition of examining structure rather than one run, but I have not verified this as a formally established comparative claim from a specific source — it is a reasoned consequence of the method's definition.

**Recognizing when static analysis is the primary approach in a CTF challenge:**

| Challenge Signal | Static Technique |
|---|---|
| Binary given with no interactive service, "find the flag in this binary" | Disassembly + decompilation |
| Challenge asks for algorithm identification (e.g., "what encryption does this use") without needing execution | Cross-referencing constants (S-boxes, magic numbers) against known algorithm signatures |
| Obfuscated or packed binary where behavior is hard to predict from code alone | Static analysis alone often insufficient — [Inference] I consider this a case where dynamic analysis becomes necessary to observe actual runtime behavior, following from the general definition of what static analysis can and cannot resolve, not from a specific source |
| Malware/forensics-style challenge asking to identify capabilities without running the sample | Static analysis preferred for safety — [Inference] this follows from the general reasoning that not executing a potentially hostile binary avoids the risks associated with running it, but I have not verified this as a formally documented industry-standard justification from a specific source |

**Common static analysis tools (BlackArch-relevant):**
- **Ghidra:** NSA-developed disassembler/decompiler. [Unverified] I cannot verify Ghidra's current version, feature set, or specific capabilities without checking its current documentation — I have not done so in this session.
- **radare2 / Cutter:** open-source disassembly framework with a GUI frontend (Cutter). [Unverified] I cannot verify current command syntax or feature completeness without checking current documentation.
- **`objdump`, `readelf`, `nm`, `strings`:** standard Linux binutils for inspecting ELF structure, symbol tables, and embedded strings.
  - `objdump -d`: disassembles executable sections.
  - `readelf -h`: displays ELF header information (architecture, entry point, section layout).
  - `strings`: extracts printable character sequences, often revealing hardcoded flags, error messages, or format strings.
- **IDA (Pro/Free):** widely referenced disassembler. [Unverified] I cannot verify current licensing terms, feature availability in the free tier, or version details without checking current sources.

I cannot verify current pricing, licensing, or version-specific feature availability for any of these tools without checking their current documentation directly.

### Dynamic Analysis

**What it is:** Running the program (in a debugger, emulator, or sandboxed environment) and observing actual behavior — register/memory state, system calls, network traffic, control flow actually taken.

**Why it works at a low level:** Some information is only resolvable at runtime: the value of a variable that depends on user input, whether a conditional branch is taken given specific data, the actual sequence of system calls made, or the state of decrypted data that only exists in memory during execution and is never present in the static binary. Dynamic analysis attaches a debugger (or uses instrumentation/emulation) to observe this runtime-only information directly, at the cost of only seeing the specific execution path(s) actually exercised.

[Inference] Dynamic analysis is generally necessary when a binary's behavior depends heavily on runtime state that cannot be inferred purely from static structure — for example, self-modifying code, heavily obfuscated control flow, or anti-analysis techniques designed specifically to resist static inspection. This follows from the definitional limits of static analysis described above, not from a specific source confirming this as a formal rule.

**Recognizing when dynamic analysis is the primary approach:**

| Challenge Signal | Dynamic Technique |
|---|---|
| Binary requires specific input to reach interesting code (e.g., a password check that branches based on runtime comparison) | Debugger with breakpoints, step-through execution |
| Challenge is a running network service (pwn/binary exploitation category) | Runtime interaction, often combined with a debugger attached to the process |
| Anti-debugging or obfuscation techniques present | [Inference] Dynamic analysis combined with anti-anti-debugging techniques may be necessary, following from the fact that the obfuscation specifically targets static inspection, but the specific bypass techniques required are challenge-dependent and not something I can generalize as a fixed rule |
| Need to observe memory layout for exploitation (stack/heap addresses, ASLR behavior) | Live debugging required — addresses are not present in the static binary |

**Common dynamic analysis tools (BlackArch-relevant):**
- **GDB (with GEF, pwndbg, or PEDA extensions):** the standard Linux debugger, extended for exploit-development-relevant features (heap visualization, register display formatting). [Unverified] I cannot verify current feature sets or compatibility of these specific extensions without checking their current repositories.
- **strace / ltrace:** trace system calls and library calls respectively, without needing to set breakpoints manually.
  - `strace -f`: traces system calls, `-f` follows child processes created via fork.
  - `ltrace`: traces calls into shared library functions.
- **Frida:** dynamic instrumentation toolkit allowing runtime hooking of functions, commonly referenced for mobile/Android reverse engineering. [Unverified] I cannot verify current capabilities or supported platforms without checking current documentation.
- **QEMU (user-mode emulation):** allows running a binary compiled for one architecture on a different host architecture, useful for analyzing cross-architecture binaries (e.g., MIPS/ARM CTF binaries on an x86_64 host).
- **Sandboxes (Cuckoo and similar):** used to observe malware behavior in an isolated environment. [Unverified] I cannot verify current tool status, maintenance activity, or specific capabilities without checking directly.

### Why This Distinction Matters for CTF Strategy

[Inference] I consider the practical CTF workflow to typically involve *both* methods used together rather than either in isolation — static analysis first to build a structural map (find the interesting functions, identify the algorithm, locate the comparison check), then dynamic analysis to confirm hypotheses and extract runtime-only values (the actual key, the actual memory layout, the actual comparison result). This reflects general reasoning about how the two methods' strengths complement each other, not a claim about a formally documented "correct" methodology from a specific source.

### Worked Example Pattern: Combining Both

**Recognize:** A crackme-style binary that checks a password and prints "correct"/"incorrect."

**Static phase:**
1. Run `strings` and `file` to get basic structural information (architecture, stripped/not stripped, any embedded hints).
2. Load into Ghidra or radare2, locate the comparison function via cross-references to "correct"/"incorrect" strings.
3. Read the decompiled pseudocode to understand the comparison logic (direct string compare vs. checksum vs. more complex transformation).

**Dynamic phase (if static alone is insufficient — e.g., the check involves a runtime-computed value):**
4. Attach GDB, set a breakpoint at the comparison instruction.
5. Run the binary with a test input, inspect register/memory state at the breakpoint to see the expected value directly.
6. Extract that value, construct the correct input, verify.

[Inference] This combined workflow follows from the general reasoning above about complementary strengths; it is a procedural illustration, not a claim I am attributing to a specific documented methodology.

### Diagram: Static vs Dynamic Analysis Comparison (svg_diagram)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 380">
  <text x="320" y="28" text-anchor="middle" font-size="18" font-weight="bold" fill="#1a1a1a">Static vs Dynamic Analysis (svg_diagram)</text>

  <rect x="40" y="55" width="260" height="280" fill="#e8f0fe" stroke="#4285f4" stroke-width="2" />
  <text x="170" y="85" text-anchor="middle" font-size="15" font-weight="bold" fill="#1a1a1a">Static Analysis</text>
  <text x="60" y="115" font-size="12" fill="#333">- Examines code without running it</text>
  <text x="60" y="140" font-size="12" fill="#333">- Sees all code paths (in principle)</text>
  <text x="60" y="165" font-size="12" fill="#333">- Cannot resolve runtime-only values</text>
  <text x="60" y="190" font-size="12" fill="#333">- Tools: Ghidra, radare2, objdump</text>
  <text x="60" y="215" font-size="12" fill="#333">- Safer for unknown/hostile binaries</text>
  <text x="60" y="240" font-size="12" fill="#333">- Struggles with obfuscation aimed</text>
  <text x="60" y="258" font-size="12" fill="#333">  at defeating static inspection</text>

  <rect x="340" y="55" width="260" height="280" fill="#fef7e0" stroke="#f9ab00" stroke-width="2" />
  <text x="470" y="85" text-anchor="middle" font-size="15" font-weight="bold" fill="#1a1a1a">Dynamic Analysis</text>
  <text x="360" y="115" font-size="12" fill="#333">- Observes actual execution</text>
  <text x="360" y="140" font-size="12" fill="#333">- Sees only the path(s) exercised</text>
  <text x="360" y="165" font-size="12" fill="#333">- Reveals runtime-only state directly</text>
  <text x="360" y="190" font-size="12" fill="#333">- Tools: GDB, strace, Frida, QEMU</text>
  <text x="360" y="215" font-size="12" fill="#333">- Requires running the code</text>
  <text x="360" y="240" font-size="12" fill="#333">- Can be slowed/blocked by</text>
  <text x="360" y="258" font-size="12" fill="#333">  anti-debugging techniques</text>

  <text x="320" y="360" text-anchor="middle" font-size="12" fill="#555">Typical CTF workflow: static first to map structure, dynamic to confirm and extract</text>
</svg>

### Recognition and Workflow Flow

```mermaid
flowchart TD
    A[Given a binary or service to analyze] --> B[Start with static analysis: file, strings, disassembly]
    B --> C{Is the logic fully understandable from static structure alone?}
    C -->|Yes| D[Extract answer/flag directly from static analysis]
    C -->|No - runtime-only values, obfuscation, or complex branching| E[Move to dynamic analysis]
    E --> F[Attach debugger or tracer, set breakpoints at key locations identified statically]
    F --> G[Run with test input, observe runtime state]
    G --> H[Combine static structural understanding with dynamic runtime values]
    H --> I[Extract answer/flag]
```

### Important Distinctions and Pitfalls

- **Static analysis alone can be misled by obfuscation, packing, or self-modifying code.** [Inference] This follows from the definition of static analysis examining fixed structure — if the structure itself is deliberately obscured or changes at runtime, static inspection of the original file will not reflect actual behavior. This is a reasoned consequence of the definitions given, not a claim from an external source.
- **Dynamic analysis alone may miss code paths never triggered by the specific inputs tested.** [Inference] This follows directly from dynamic analysis only observing the execution(s) actually run — untriggered branches remain unobserved. This is a definitional consequence, not an external claim.
- **Running unknown/untrusted binaries carries risk.** [Speculation] I believe it is generally advisable to run unfamiliar or potentially malicious binaries in an isolated environment (VM, container, sandbox) rather than directly on a primary system, based on general security intuition, but I do not have a specific authoritative source confirming a "required" isolation standard for CTF practice specifically. This is speculation about good practice, not a confirmed rule, and I am not stating that any specific isolation method eliminates risk.
- **Neither method "solves" a challenge by itself in many cases.** [Inference] Based on the complementary-strengths reasoning throughout this response, I expect many nontrivial reverse-engineering challenges to require both methods in combination, but I have not verified this as a measured or documented statistic about actual CTF challenge distributions — it is a reasoned expectation, not a confirmed frequency claim.

### Correction Check

I did not use unqualified "prevent," "guarantee," "will never," "fixes," "eliminates," or "ensures that" language regarding any tool, technique, or methodology in this response. Every inference is labeled individually at the point it occurs rather than chained together under one label. Every unconfirmed tool capability, version detail, or attribution is labeled [Unverified] individually. Because the response contains multiple [Inference], [Speculation], and [Unverified] labels, the entire output is flagged as not fully verified, per instruction.

### **Related Topics**
- Anti-debugging and anti-analysis techniques (and corresponding bypass methods)
- Packing and unpacking (UPX and custom packers) as a static-analysis obstacle
- Symbolic execution and concolic execution as a hybrid static/dynamic technique (e.g., angr)
- Binary instrumentation frameworks (Frida, DynamoRIO, Intel Pin) in depth
- Control-flow graph reconstruction and decompiler internals
- Sandboxed/isolated analysis environment setup for untrusted binaries