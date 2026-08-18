## Scripting Language Bytecode Reversing

### Identification: Recognizing Scripting-Language Compiled Artifacts

**Key Points**
- This category covers interpreted/scripting languages that ship a compiled or packaged intermediate form distinct from mainstream managed runtimes — Lua bytecode (`.luac`), PHP opcode caches, Perl compiled scripts, Ruby YARV bytecode, and standalone-packaged scripts (PyInstaller/Nuitka-frozen Python, `pkg`-frozen Node.js) that wrap an interpreter and script together into a single native-looking binary.
- Key distinguishing trait vs. the managed-bytecode category: these formats are often less standardized, less tooled, and more version-fragile — decompiler support is patchier, and sometimes no decompiler exists at all, making disassembly-level reading the primary technique rather than a fallback.
- Fast identification: Lua bytecode files start with `\x1bLua` followed by a version byte; PyInstaller-frozen binaries contain an embedded `PYZ` archive discoverable via `strings`/binwalk and a distinctive overlay structure at the end of the ELF/PE; Node.js `pkg` binaries embed a V8 snapshot and are identifiable by `strings` output referencing `pkg/prelude` or similar bootstrap markers.
- These challenges frequently combine two problems at once: (1) extracting the actual interpreted script/bytecode from the wrapping native executable, then (2) reversing that extracted script — treat these as sequential sub-problems, not one step.

### Decision Tree: Scripting-Language Artifact Triage

```mermaid
flowchart TD
    A[Artifact received, not standard JVM/.NET/Python.pyc] --> B{Standalone-looking native binary?}
    B -->|Yes, but suspiciously large/references interpreter| C[Check for frozen/packaged script: PyInstaller, pkg, etc]
    B -->|No, raw bytecode file with distinct magic| D{Identify magic bytes}
    C --> E[Extract embedded script/bytecode using format-specific unpacker]
    E --> F[Proceed to bytecode/source analysis of extracted content]
    D -->|\x1bLua header| G[Lua bytecode: use luadec/unluac matched to version]
    D -->|PHP opcode / bytecode cache| H[PHP: identify cache format - VLD or bytecode dump]
    D -->|Ruby YARV / .rbc| I[Ruby: use ruby --dump=insns or YARV disassembly tools]
    D -->|Perl compiled / B::Deparse target| J[Perl: use B::Deparse on the .pl or extracted structure]
    G --> K{Decompiler version matches bytecode version exactly?}
    K -->|Yes| L[Recover readable source]
    K -->|No match available| M[Manual opcode-by-opcode disassembly reading]
    F --> K
    H --> L
    I --> L
    J --> L
    L --> N[Solve logic, extract flag]
    M --> N
```

### Investigative Questions, In Order

1. **Is this a native-looking binary that's actually a frozen/packaged interpreter+script bundle, or genuine native code?** Check for embedded interpreter markers (`strings` output referencing `PyInstaller`, `pkg/prelude`, a Lua/Ruby/Perl runtime signature) before committing to native-binary RE techniques on something that's actually a wrapped script.
2. **What exact version of the source language/bytecode format is this?** As with Python `.pyc`, version fragility is severe across this entire category — Lua 5.1 vs 5.3 bytecode, Ruby YARV version differences, and PHP opcode cache format changes all require matched tooling.
3. **Does a maintained decompiler/deparser exist for this exact version**, or is manual disassembly reading the only viable path? Some ecosystems (Perl's `B::Deparse`) have excellent built-in decompilation; others (older/unusual Lua versions) may have no working public decompiler, changing your entire strategy upfront.
4. **If extraction from a packaged binary is needed, what tool matches the packager** (PyInstaller Extractor for `.exe`/ELF PyInstaller bundles, `pkg-fetch`/`pkg-unpack`-style tools for Node `pkg` binaries)? Using a mismatched extractor produces corrupted or incomplete output that looks like a bytecode-format problem but is actually an extraction problem.
5. **Once extracted, is the actual content plaintext source (sometimes packagers don't even bytecode-compile), compiled bytecode, or further-obfuscated bytecode** (e.g., a custom Lua bytecode encryption layer some CTF authors add)? Confirm this before assuming standard decompilation tools will work unmodified.

### Tool-and-Command Cheatsheet

**Lua — Identification and Decompilation**
```bash
xxd file.luac | head -1                    # confirm \x1bLua magic + version byte

# unluac - actively maintained, broad version support
java -jar unluac.jar file.luac

# luadec - older tool, sometimes handles cases unluac doesn't
luadec file.luac

# Manual: load and inspect via Lua itself if interpreter available
lua -e "local f = loadfile('file.luac'); print(f)"
```

**PHP — Opcode/Bytecode Analysis**
```bash
# VLD (Vulcan Logic Disassembler) extension - dumps opcodes from source or cache
php -d vld.active=1 -d vld.execute=0 suspicious.php

# For pre-compiled opcode caches (rare in CTF, more common in production configs)
# typically requires matching the exact PHP/OPcache version to deserialize
```

**Ruby — YARV Bytecode Analysis**
```bash
ruby --dump=insns suspicious.rb            # dump YARV instructions from source
ruby -e "puts RubyVM::InstructionSequence.compile_file('file.rb').disasm"

# For compiled .rbc files (version-specific, less common)
# requires matching Ruby version for RubyVM to load and disassemble correctly
```

**Perl — Deparsing Compiled/Obfuscated Scripts**
```bash
perl -MO=Deparse suspicious.pl > deparsed.pl
# B::Deparse reconstructs readable Perl source from the compiled parse tree,
# effective even against many manual obfuscation attempts
```

**PyInstaller-Frozen Binary Extraction**
```bash
# pyinstxtractor - the standard community tool for this
python3 pyinstxtractor.py frozen_binary
# produces extracted .pyc files plus a PYZ-extracted directory;
# .pyc files then feed into standard Python bytecode decompilation
# (decompyle3/uncompyle6, or manual dis module reading as in prior session)

# Confirm PyInstaller presence first
strings frozen_binary | grep -i pyinstaller
```

**Node.js `pkg`-Frozen Binary Extraction**
```bash
# pkg embeds a virtual filesystem plus V8 snapshot; extraction tools include
# community scripts targeting the specific pkg version's bundle format
strings frozen_binary | grep -i "pkg/prelude\|pkg-fetch"

# Once extracted, resulting .js may be minified/bundled (webpack) rather than
# raw bytecode - treat as a JS deobfuscation problem, not binary RE, at that point
node --prof extracted.js   # dynamic profiling as a fallback if static reading stalls
```

**Generic Embedded-Archive Discovery (when packager is unknown)**
```bash
binwalk frozen_binary                      # scan for embedded archive signatures
foremost frozen_binary                     # carve out embedded files by signature
strings frozen_binary | grep -iE 'python|lua|ruby|perl|node|v8'  # identify runtime
```

### Common Red Herrings and Misdiagnosis Traps

- **Treating a frozen/packaged binary as a pure native-code RE problem from the start.** If you begin disassembling a PyInstaller ELF as if it were hand-written C, you'll spend significant time reading interpreter bootstrap code that has nothing to do with the actual challenge logic — always check for packaging signatures first.
- **Assuming no decompiler exists means the format is unsolvable.** Several scripting bytecode formats without full decompilers still have excellent *disassemblers* — the challenge logic is usually simple enough that reading raw opcodes by hand is entirely tractable once you're not trying to reconstruct full source.
- **Using a mismatched-version decompiler and misreading corrupted output as intentional obfuscation.** Version mismatches in this category often don't fail cleanly — they can produce plausible-looking but subtly wrong logic, which is more dangerous than an outright crash because you may not realize the output is unreliable.
- **Missing that an extracted "bytecode" file is actually plaintext or lightly-encoded source.** Not every packager bytecode-compiles by default — sometimes `strings`-ing the extracted content immediately reveals readable source, skipping the decompilation step entirely.
- **Ignoring bundler/minifier artifacts in extracted JavaScript as if they were bytecode-level obfuscation.** A `pkg`-extracted or webpack-bundled `.js` file requires JS deobfuscation/deminification techniques (a different skillset), not bytecode disassembly — misclassifying this wastes time reaching for the wrong toolchain.
- **Assuming B::Deparse or similar always produces a perfect match to original source.** Deparsers reconstruct *equivalent* logic, not necessarily the original exact source (variable names, comments, and some control-flow idioms are lost) — this is usually sufficient for CTF purposes but shouldn't be mistaken for a byte-perfect original.

### Getting Unstuck: Pivot Checklist

- **Confirm the exact runtime version through every available signal** (embedded version strings, magic byte version fields, packager-specific metadata) before continuing to fight a tool that may simply be mismatched.
- **Try multiple extraction/decompilation tools in sequence** — this category has more tooling fragmentation than mainstream managed languages, so a second or third tool succeeding where the first failed is common, not exceptional.
- **When no decompiler works, commit fully to manual disassembly reading** rather than continuing to search for a nonexistent perfect tool — scripting bytecode instruction sets are generally small and quick to learn well enough for CTF-level logic.
- **Run the extracted script/bytecode in a matched interpreter version dynamically**, using print-debugging or interpreter-level tracing, when static reading of unusual bytecode stalls.
- **Treat bundler-obfuscated JavaScript as a separate deobfuscation problem** — use dedicated JS beautifiers/deobfuscators rather than trying to apply bytecode-analysis techniques to what is actually just minified source.
- **Search for the exact packager/version combination in public CTF writeups** — frozen-binary extraction techniques are heavily challenge-specific and community solutions for a given packager version are often directly reusable.
- **If extraction itself is the blocker, try generic archive-carving tools (binwalk, foremost) even without knowing the exact packager** — many packaging formats use recognizable embedded archive signatures regardless of the wrapping tool's specific conventions.

**Related Topics**
- Reverse Engineering — Managed Language Bytecode Analysis (Python `.pyc` decompilation referenced directly as a sub-step here)
- Reverse Engineering — Custom VM and Bytecode Interpreter Analysis (for entirely bespoke bytecode with no known format)
- Web Exploitation — JavaScript Deobfuscation and Deminification (distinct skillset needed for bundled/packed JS output)
- Reverse Engineering — Decompiler-Assisted Pseudocode Triage (native-binary techniques for frozen-binary bootstrap/wrapper code)
- Forensics — Archive and Embedded File Carving (binwalk/foremost techniques shared with archive recovery workflows)