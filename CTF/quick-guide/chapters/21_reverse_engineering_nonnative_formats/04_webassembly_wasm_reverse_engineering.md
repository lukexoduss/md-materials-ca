## Reverse Engineering: Non-Native Formats — WebAssembly (svg_diagram)

### Underlying Concept

WebAssembly (WASM) is a low-level, portable bytecode format designed as a compilation target for languages like C, C++, and Rust, intended to run at near-native speed in browsers and standalone runtimes. It is stack-based, statically typed, and structured — unlike native machine code, a `.wasm` binary retains an explicit module structure with typed function signatures, making it more analogous to Java bytecode than to raw x86.

A `.wasm` binary is organized into distinct **sections**, each identified by a numeric ID:

- Type section — function signatures (parameter/return types)
- Import section — functions, memories, tables, globals imported from the host environment
- Function section — maps functions to their type signatures
- Table section — indirect call tables (used for function pointers)
- Memory section — linear memory definitions
- Global section — global variable declarations
- Export section — what the module exposes to its host (e.g., JavaScript)
- Code section — actual function bodies as WASM instructions
- Data section — initial memory contents

This section-based structure is defined in the WebAssembly Core Specification maintained by the W3C WebAssembly Community Group. [Unverified] I cannot cite exact current spec version numbers or URLs from memory without fetching them live.

### What the Challenge Looks Like

- A `.wasm` file provided alongside a `.html`/`.js` loader, or standalone
- A CTF web challenge where the client-side validation logic (e.g., a license check, a game's win condition, an anti-cheat) is implemented in WASM instead of JavaScript, specifically to make casual inspection harder
- A "pwn"-style challenge where the binary is compiled to run under a WASM runtime (e.g., **wasmtime**, **wasmer**, or a WASI-based sandbox) and the goal is a sandbox escape or memory corruption within the WASM linear memory model
- Sometimes the WASM module is compiled from Rust or C and includes stripped or minimal debug info, requiring you to reconstruct logic purely from instructions

### How to Recognize It

- File signature: first 4 bytes are `\x00asm` (hex: `00 61 73 6D`), followed by a 4-byte version field
- `.wasm` extension, or a `.js` glue file referencing `instantiateStreaming`, `WebAssembly.instantiate`, or `WebAssembly.Module`
- `file` utility identifying it as a WebAssembly binary module [Unverified — exact `file` command output string depends on installed `libmagic` version, which I cannot confirm without checking]

```bash
xxd -l 8 challenge.wasm
```
The first 4 bytes should read `00 61 73 6d`; the next 4 bytes are the format version (typically `01 00 00 00` for the MVP version). [Inference] This version field check is a reasonable diagnostic step based on the documented binary format, but I have not independently verified this exact byte sequence against a live spec document in this conversation.

### Primary Tools

**wasm2wat (part of the WABT — WebAssembly Binary Toolkit)**
Converts the binary `.wasm` format into the human-readable **WAT (WebAssembly Text) format**, an S-expression-based textual representation that is a 1:1 mapping of the binary instructions.

```bash
wasm2wat challenge.wasm -o challenge.wat
```
- `-o` specifies the output file for the text-format module

This is the most direct "decompilation" step, though it is more accurately a disassembly — WAT is not equivalent to the original source language (C/Rust/etc.), it is a readable form of the same low-level instructions.

**wasm-decompile (also part of WABT)**
Produces a higher-level, C-like pseudocode reconstruction from the binary, attempting to recover structured control flow (loops, if/else) rather than raw stack-machine instructions.

```bash
wasm-decompile challenge.wasm -o challenge.dcl
```
This output is generally easier to read for logic analysis than raw WAT, at the cost of being a lossy reconstruction — [Inference] as with any decompiler, the pseudocode is a best-effort reconstruction and may not perfectly reflect original source-level constructs, particularly around optimized loops or inlined functions. This is a general property of decompilation techniques and not a confirmed characteristic of a specific tool version.

**Ghidra (with WASM support)**
Ghidra has WebAssembly analysis support either natively in newer releases or via a community-maintained processor extension, depending on version. [Unverified] I cannot confirm which specific Ghidra version introduced native WASM support, or the current state of any third-party WASM loader plugin, without checking current documentation. If native support is unavailable, a `.wasm` loader extension may need to be added manually.

**wasm-objdump (WABT)**
Provides a lower-level, objdump-style structural view: section headers, disassembly, and import/export tables.

```bash
wasm-objdump -x challenge.wasm
```
- `-x` prints all header/section information (types, imports, exports, function count, memory limits) without full disassembly — useful as a first reconnaissance step before diving into full disassembly

```bash
wasm-objdump -d challenge.wasm
```
- `-d` disassembles the code section into raw WASM instructions

### Why It Works at a Low Level

WASM's binary format is explicitly designed for fast validation and streaming compilation, which means it retains a strict, well-typed module structure — every function has a declared type signature, every local variable has a declared type, and control flow is structured (blocks, loops, and branches are explicitly scoped, unlike arbitrary jump targets in native assembly). This is a direct consequence of the format's validation requirements described in the WebAssembly specification. [Inference] Because of this structure, disassembly tools can reconstruct instruction-level text with high fidelity, and decompilers can often reconstruct structured control flow (if/loop) more reliably than native binary decompilers do, since the structure is present in the binary itself rather than needing to be inferred from jump patterns — this is a reasonable technical inference based on how the format is specified, not a benchmarked claim I can verify with data in this conversation.

Function names, however, are frequently missing in optimized release builds. A **name section** (a custom, optional section) may carry debug symbol names if the compiler was invoked with debug info retained; if stripped, functions appear only as numeric indices (`$func0`, `$func1`, etc. in WAT output), and you must reconstruct their purpose from behavior, call graph position, and string references in the data section.

### Linear Memory Model (Relevant for Binary-Exploitation-Style WASM Challenges)

WASM programs operate on a single contiguous **linear memory** — essentially a large `ArrayBuffer` the module can read/write via load/store instructions (`i32.load`, `i32.store`, etc.) at byte offsets. There is no native concept of memory-mapped stack canaries or ASLR *within* the WASM sandbox itself the way there is on native x86/x86_64 — bounds are enforced by the runtime's validator and trapping semantics, not by hardware memory protection in the way native processes use it. [Inference] This means classic memory-corruption bugs (buffer overflows written in C/C++ that get compiled to WASM) can still corrupt *adjacent data within the module's own linear memory* (e.g., overwriting adjacent variables or a spilled return address emulated in memory by the compiler's calling convention), even though the WASM sandbox itself prevents escaping into host process memory under normal operation. I cannot verify runtime-specific enforcement details (e.g., wasmtime vs. wasmer internal implementation differences) without checking their current documentation, so any claim about a specific runtime's exact protection guarantees should be treated as unconfirmed here.

### Worked Example Pattern

1. `file challenge.wasm` and `xxd -l 8 challenge.wasm` — confirm magic number and version
2. `wasm-objdump -x challenge.wasm` — enumerate exports (often reveals a function like `validate`, `check_flag`, or similar named export that's the actual entry point of interest)
3. `wasm2wat challenge.wasm -o challenge.wat` — get full readable disassembly
4. Search the `.wat` file for the exported function of interest; trace its logic manually, paying attention to:
   - Constants pushed via `i32.const` / `i64.const` (often XOR keys, comparison values)
   - `call` instructions referencing imported host functions (these show what the module asks the JS environment to do, e.g., `console.log` equivalents or custom host callbacks)
   - Loop and branch structure (`loop`, `br_if`, `block`) mapping to source-level `for`/`while`/`if`
5. If raw WAT is difficult to follow, cross-reference with `wasm-decompile` output for a higher-level view of the same function
6. If the challenge involves interaction with a JS harness, read the accompanying `.js`/`.html` to understand what inputs are passed into the WASM module and how the return value is used (e.g., a boolean pass/fail feeding into a flag reveal)
7. Reimplement the recovered validation logic in Python or a native language to brute-force or directly compute the expected input (the flag)

### Key Points

- WASM's `\x00asm` magic number and structured section format make identification straightforward and reliable — this is a stable characteristic of the published binary format, not vendor-specific behavior
- `wasm2wat` gives a faithful low-level disassembly; `wasm-decompile` gives a more readable but lossier high-level reconstruction — [Inference] using both together is generally more effective than relying on only one, though I cannot cite a specific benchmark confirming this
- Missing function names (stripped builds) are common and require inferring purpose from call graph, referenced strings, and export names rather than assuming symbol availability
- Memory-corruption-style bugs are possible *within* the module's own linear memory even though the WASM sandbox constrains interaction with the host — treat this as a structural property of the execution model, not a guarantee about any specific runtime's security posture, which I cannot verify here

**Related Topics**
- Reverse Engineering: manual WASM opcode reference and instruction set walkthrough
- Binary Exploitation: linear memory corruption patterns in compiled C/Rust-to-WASM targets
- Web Exploitation: JS-to-WASM interaction analysis (import/export boundary auditing)
- Reverse Engineering: Ghidra WASM extension setup and usage in depth
- Miscellaneous: WASI (WebAssembly System Interface) sandbox/jail escape patterns

Correction note: Several statements above regarding specific tool version support (Ghidra's native WASM handling, WABT tool behavior across versions), specific runtime security implementation details (wasmtime/wasmer), and exact `file` utility output strings are labeled [Unverified] because I have not fetched current documentation in this conversation to confirm them. Treat those specific claims as needing independent verification before relying on them.