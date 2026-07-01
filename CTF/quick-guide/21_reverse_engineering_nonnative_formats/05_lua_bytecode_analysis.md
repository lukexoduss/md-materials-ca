## Reverse Engineering: Non-Native Formats — Lua Bytecode Analysis (svg_diagram)

### Underlying Concept

Lua source (`.lua`) is compiled by the reference Lua compiler (`luac`) into a stack-based bytecode format stored in `.luc`/`.out`/precompiled chunk files (extension varies by project convention; Lua itself does not mandate one). This bytecode is executed by the Lua Virtual Machine, a register-based VM (notably, unlike CPython's stack-based VM, Lua's VM from 5.0 onward uses a register-based architecture, which changes how instructions encode operands).

A precompiled Lua chunk contains:
- A **header** identifying the format: signature bytes (`\x1bLua`), a version byte, a format byte, and a block of size/endianness/integer-type metadata used to validate compatibility between the chunk and the interpreter that will run it
- A **function prototype** structure containing the bytecode instruction array, constant table, upvalue information, debug info (if not stripped), and nested function prototypes for closures

This structure is documented in the Lua reference implementation's source code (`lundump.c`/`lundump.h` in the CPython-equivalent Lua source tree) and in community-maintained bytecode format references. [Unverified] I cannot cite exact current line numbers or a live URL for this source without fetching it.

### What the Challenge Looks Like

- A standalone precompiled Lua chunk file (often `.luac`, `.lua.bin`, or no extension), given directly
- Lua bytecode embedded inside a larger binary — common in games and game mods, where Lua is used as a scripting layer (e.g., logic for a "keygen" style validation routine, or game-specific anti-cheat/license checks)
- A CTF "misc" or "reversing" challenge providing a `.lua` file that turns out to actually be compiled bytecode with a `.lua` extension applied to obscure it
- Sometimes bundled with a custom or modified Lua VM, where challenge authors alter opcode semantics specifically to break standard disassemblers — this is a known challenge-design pattern in CTF reversing generally. [Inference] I present this as a reasonable inference based on common CTF challenge design trends I am aware of, not as a confirmed statistic about frequency.

### How to Recognize It

- File signature: first 4 bytes are `1B 4C 75 61` (`\x1bLua` in ASCII)
- `file` utility may identify it as "Lua bytecode" [Unverified — the exact output string depends on the installed `libmagic` database version, which I cannot confirm without checking the local system]
- A `.lua` file that fails to open as readable text in a text editor (shows binary garbage) despite the extension

```bash
xxd -l 4 challenge.lua
```
If the first four bytes are `1b 4c 75 61`, the file is compiled Lua bytecode rather than source. This is a direct check against the documented signature and does not depend on version-specific behavior.

### Identifying the Lua Version

The byte immediately following the signature is the version byte, encoded as `(major << 4) | minor` in the reference implementation's convention (e.g., `0x51` for Lua 5.1, `0x52` for Lua 5.2, `0x53` for Lua 5.3). [Unverified] I am recalling this encoding scheme from general familiarity with the Lua source format rather than from a document fetched in this session, so treat the specific hex mapping as needing independent confirmation before relying on it operationally. Version identification matters because:
- Lua 5.0/5.1 and 5.2+ have differences in instruction encoding and opcode sets
- Lua 5.4 introduced integer subtype and instruction format changes relative to 5.3
- A disassembler built for one version will frequently misparse or crash on bytecode from another version [Inference — this follows from the general principle that format-specific parsers are sensitive to structural changes between versions, not from a specific tested case I can confirm here]

### Primary Tools

**luadec**
A community-maintained Lua decompiler targeting primarily Lua 5.1 bytecode, attempting to reconstruct Lua source from the bytecode.
```bash
luadec challenge.lua
```
[Unverified] I cannot confirm the current maintenance status, exact supported version range, or accuracy characteristics of this specific tool without checking its current repository.

**unluac**
A Java-based Lua decompiler with broader version support across multiple Lua releases (historically covering a wider range than luadec, including later 5.x versions in various builds). [Unverified] I cannot confirm the exact current version coverage without checking the tool's current documentation.
```bash
java -jar unluac.jar challenge.lua
```

**luadec53 / other version-specific forks**
Various community forks target specific Lua versions (5.2, 5.3) where the mainline `luadec` does not parse correctly. [Unverified] I cannot confirm which specific forks are currently maintained or their exact compatibility scope.

**Manual disassembly via the Lua reference VM source**
When no decompiler correctly handles the target version (common with 5.4, or with custom/modified VMs), the most reliable fallback is compiling or referencing the actual `lopcodes.h`/`lopcodes.c` from the matching Lua source release and manually decoding each instruction. This works because the opcode table is publicly defined in the reference source for every released version. [Inference] This is presented as a logically sound fallback method given that the format is open source and documented, not as a claim I have tested against a live challenge in this conversation.

**ChunkSpy**
An older but still referenced Lua bytecode disassembler/analysis script (Lua-based) that prints structural information (constants, instruction listing, upvalues) without attempting full source reconstruction — useful as a lower-risk alternative to decompilation when you only need to read instruction logic manually.
```bash
lua ChunkSpy.lua challenge.lua
```
[Unverified] I cannot confirm current compatibility of ChunkSpy with modern Lua versions without checking its current source.

### Why It Works at a Low Level

Lua's VM is register-based: instructions like `MOVE`, `LOADK`, `GETGLOBAL`/`GETTABUP` (naming varies by version), `CALL`, and `RETURN` operate on a fixed set of numbered registers per function activation record, rather than a stack of pushed/popped operands as in CPython bytecode. Each instruction is typically encoded in a fixed-width 32-bit format (in most Lua 5.x versions), split into an opcode field and operand fields (register indices, constant table indices, or signed jump offsets depending on instruction mode). [Inference] This fixed-width, field-based encoding is why disassembly is generally reliable even when full decompilation to source fails — you can always mechanically decode the opcode and its operands from the fixed bit layout, even if reconstructing structured `if`/`for` control flow from the raw instruction stream is comparatively harder. I present this as a reasoned technical inference based on the register-based, fixed-width design as generally described in Lua VM documentation, not as a benchmarked claim about any specific tool's success rate.

The constant table (`k` array in the function prototype) holds literal values (strings, numbers) referenced by index from `LOADK`-style instructions, so — similar to CPython's `co_consts` — string literals and numeric constants used in comparisons (e.g., an expected flag string, an XOR key) are typically recoverable directly from this table even without decompiling control flow, because they are stored as plain data rather than being synthesized by instructions.

### Debug Info and Stripping

Lua chunks can be compiled with `luac -s` to strip debug information (line numbers, local variable names, source file name). [Unverified] I am recalling the `-s` flag from general familiarity with `luac`'s documented command-line options, not from a live-fetched manual page in this session — confirm against the installed `luac --help` output before relying on it. When debug info is stripped:
- Decompilers lose access to original local variable names, falling back to generic names like `local_0`, `r0`, etc.
- Function names for anonymous functions/closures are not recoverable and must be inferred from context (what they're called with, what they return, call-site position)

This does not prevent disassembly or logic recovery — the actual instructions and constant table remain fully present regardless of stripping — it only removes human-readable labeling.

### Custom/Modified VMs

Some CTF challenges intentionally ship a modified Lua interpreter with reordered or renamed opcodes specifically so that stock disassemblers (built against the standard `lopcodes.h` ordering) misinterpret the instruction stream. [Inference] This is a reasonable expectation based on general CTF challenge-design patterns aimed at defeating automated tooling, but I cannot confirm how common this specific technique is in current competitions without survey data I do not have access to. When this is suspected (disassembly output looks structurally implausible — e.g., nonsensical operand combinations, crashes in the decompiler), the correct approach is:
1. Locate and analyze the bundled custom Lua VM binary itself (via Ghidra/IDA) rather than trusting a stock disassembler
2. Extract the actual opcode-to-behavior mapping from the VM's interpreter loop (typically a large `switch` statement or computed-goto dispatch table in the VM's C source, if provided, or in the compiled interpreter binary if not)
3. Build or adapt a disassembler using the recovered, challenge-specific opcode table

### Worked Example Pattern

1. `xxd -l 4 challenge.lua` — confirm `1b 4c 75 61` signature
2. `xxd -l 6 challenge.lua` — inspect version/format bytes to identify target Lua version [Unverified — confirm exact byte offsets and meanings against the specific version's `lundump.h` rather than assuming universally]
3. Attempt decompilation with the version-appropriate tool (`unluac` for broader version coverage, `luadec` for 5.1-specific chunks)
4. If decompilation fails or output looks implausible, fall back to `ChunkSpy` or manual disassembly referencing the matching version's `lopcodes.h`
5. Extract constants from the constant table directly — this often reveals hardcoded strings (comparison targets, XOR keys) even without full control-flow reconstruction
6. Trace the relevant function's instruction sequence manually if needed, focusing only on the validation/check routine relevant to the flag rather than the entire file
7. Reimplement the recovered logic in Python to compute or brute-force the required input

### Key Points

- The `\x1bLua` signature and subsequent version byte are the first and most important identification steps — mismatched version assumptions are a likely cause of failed or corrupted decompilation output [Inference]
- Lua's register-based, fixed-width instruction encoding generally allows disassembly (opcode + operand extraction) to succeed even when full source-level decompilation does not — this is a structural property of the format, not a guarantee about any specific tool's output quality
- Stripped debug info removes names but not logic; the bytecode and constant table remain analyzable regardless
- Custom/modified VMs defeat stock disassemblers by design; when disassembly output looks implausible, treat the bundled VM binary itself as the primary source of truth for opcode semantics rather than trusting a standard opcode table

**Related Topics**
- Reverse Engineering: register-based vs. stack-based VM analysis techniques generally
- Reverse Engineering: extracting custom opcode tables from a VM's dispatch loop in Ghidra/IDA
- Reverse Engineering: game-modding-adjacent Lua scripting layers as a CTF challenge category
- Miscellaneous: recognizing embedded scripting-language bytecode inside larger native binaries
- Binary Exploitation: analyzing custom interpreter/VM implementations for logic bugs

I cannot verify the following without live access to current documentation: exact current maintenance status of luadec/unluac/ChunkSpy, precise `libmagic` output strings, and exact `luac` CLI flag behavior across versions. These are labeled [Unverified] above individually rather than inferred from one another.