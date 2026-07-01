## Reverse Engineering: Tools and Environment — objdump, readelf, nm, strings

### Conceptual Foundation

A compiled binary is the end product of a pipeline: source code → compiler → assembler → linker → executable. Each stage embeds structured metadata into the final file — symbol tables, section headers, relocation entries, string literals — even when the compiler strips away high-level semantics like variable names and comments. Static triage tools exist because the ELF (Executable and Linkable Format) specification mandates a predictable, parseable structure. This structure is not optional decoration; the OS loader depends on it to map segments into memory, resolve dynamic symbols, and set execution permissions. Because the format is standardized, general-purpose tools can extract this information without needing to understand the program's actual logic.

The core insight for CTF work: before you touch a disassembler or debugger, the binary's own metadata often tells you most of what you need to know — architecture, linking type, embedded strings, function names, and library dependencies. This is "triage" — a fast, low-cost pass to decide where deeper analysis (Ghidra, IDA, gdb) should focus.

### What the Challenge Looks Like

You're given a binary with no source code, often named `chall`, `prog`, or similar, sometimes with a `.pcap` or `flag.txt` alongside it. The prompt might say "find the flag" or "what does this program print under X condition." Before running it — especially on unfamiliar or potentially malicious CTF binaries — you triage.

### How to Recognize When to Use Each Tool

- If you need to know **what the file is** (architecture, bit-width, static/dynamic) → `file`, then `readelf -h`
- If you need to know **what functions exist and whether symbols survived stripping** → `nm`, `objdump -t`
- If you need **section layout, entry point, dynamic dependencies** → `readelf -S`, `readelf -d`
- If you need **human-readable text embedded in the binary** (hardcoded flags, format strings, error messages, hints) → `strings`
- If you need **actual disassembly** → `objdump -d` (a bridge tool before Ghidra/IDA)

### `file` — The Zero-Cost First Step

```bash
file chall
```

`file` inspects magic bytes and reports architecture (x86-64, ARM, etc.), bit-width, static or dynamically linked, and whether the binary is stripped. This determines your entire subsequent toolchain — a stripped ARM binary demands different handling than a dynamically-linked x86-64 one.

### `readelf` — ELF Structure Inspector

`readelf` parses the ELF format directly according to spec, independent of the binutils disassembly backend.

```bash
readelf -h chall
```
`-h` (header) shows entry point address, ELF type (EXEC vs DYN — the latter indicates PIE, Position Independent Executable, relevant for binary exploitation ASLR bypass later), and target architecture.

```bash
readelf -S chall
```
`-S` (section headers) lists sections like `.text` (code), `.data` (initialized globals), `.bss` (uninitialized globals), `.rodata` (read-only constants, often where format strings live), and `.plt`/`.got` (used for dynamic linking — critical in binary exploitation for GOT overwrite attacks).

```bash
readelf -d chall
```
`-d` (dynamic section) lists shared library dependencies (`NEEDED` entries) and confirms dynamic linking. Useful for identifying whether `libc` version matters for exploitation.

```bash
readelf -r chall
```
`-r` shows relocation entries — useful when analyzing how dynamic symbols get resolved at load time, relevant to GOT/PLT-based exploitation.

### `nm` — Symbol Table Lister

```bash
nm chall
```
`nm` lists symbols from the symbol table: function names, global variables, their addresses, and type codes (`T` = defined in `.text`, `U` = undefined/external, `t` = local text symbol, `W` = weak symbol). This only works meaningfully if the binary retains its symbol table — stripped binaries (common in harder CTF challenges) will yield little or nothing.

```bash
nm -D chall
```
`-D` forces display of the dynamic symbol table instead of the regular one — relevant for stripped binaries that still expose dynamic symbols needed for runtime linking (imported libc functions like `system`, `strcpy` often remain visible even when everything else is stripped, since the dynamic linker needs them by name).

If `nm chall` returns "no symbols," that itself is diagnostic information: the binary was stripped, and you'll rely more heavily on `strings`, cross-referencing with `objdump -d`, or a decompiler's own heuristics for function boundary detection.

### `objdump` — Disassembler and Metadata Extractor

`objdump` sits between pure metadata tools and a full disassembler.

```bash
objdump -d chall
```
`-d` disassembles executable sections into assembly mnemonics (AT&T syntax by default). For quick triage this is mainly used to skim `main` or look for suspicious function names (`win`, `backdoor`, `check_flag`) before committing to a full Ghidra session.

```bash
objdump -d -M intel chall
```
`-M intel` switches the disassembly syntax to Intel format (`mov eax, ebx` instead of AT&T's `mov %ebx, %eax`) — most CS students find Intel syntax more readable coming from textbook material.

```bash
objdump -t chall
```
`-t` displays the symbol table (similar output domain to `nm`, different formatting).

```bash
objdump -T chall
```
`-T` shows dynamic symbol table entries — parallel to `nm -D`.

```bash
objdump -R chall
```
`-R` shows dynamic relocation entries — helpful for identifying which GOT entries point to which libc functions, a precursor step to GOT-overwrite exploitation techniques covered later in Binary Exploitation.

### `strings` — Embedded Text Extraction

```bash
strings chall
```
`strings` scans the binary for sequences of printable characters above a minimum length (default 4) and prints them. This is often the single fastest way to find a hardcoded flag, a suspicious URL, a format string vulnerability hint (`%s%s%s%s`), or a password check string.

```bash
strings -n 8 chall
```
`-n 8` raises the minimum sequence length to 8 characters, cutting noise from short incidental matches (common in binaries with lots of unrelated short symbol fragments).

```bash
strings -t x chall
```
`-t x` prefixes each found string with its file offset in hexadecimal, which lets you cross-reference the string's location against `readelf -S` section boundaries or jump directly to that offset in a hex editor.

**Important caveat:** `strings` matches raw byte patterns and has no understanding of program logic. A string it finds may be dead code, a decoy, or unrelated to the actual flag logic. Treat `strings` output as leads to investigate, not confirmed answers. [Inference] — flags found this way in CTFs are frequently intentional "bait" placed by challenge authors specifically because organizers know competitors run `strings` first.

### Underlying Mechanics — Why This Works

**mermaid**

```mermaid
flowchart TD
    A["Source Code (.c)"] --> B["Compiler (gcc/clang)"]
    B --> C["Object File (.o) - symbols, relocations"]
    C --> D["Linker (ld)"]
    D --> E["ELF Executable"]
    E --> F["ELF Header - readelf -h"]
    E --> G["Section Headers - readelf -S"]
    E --> H["Symbol Table - nm / objdump -t"]
    E --> I[".rodata strings - strings"]
    E --> J[".text disassembly - objdump -d"]
```

The ELF format's persistence of this metadata is a direct consequence of how dynamic linking works at the OS level: `ld.so` (the dynamic linker) must resolve symbol names like `printf` to actual addresses in `libc.so` at load time, which requires the binary to carry human-readable symbol names rather than pre-resolved addresses alone. This is why dynamic symbols frequently survive stripping even when local/static symbols do not — the loader has a functional dependency on them.

### Worked Example — Triage Walkthrough Pattern

Given a binary `chall`:

```bash
file chall
# ELF 64-bit LSB pie executable, x86-64, dynamically linked, stripped

readelf -h chall
# Type: DYN (Position-Independent Executable) — confirms PIE is enabled

nm chall
# nm: chall: no symbols  → confirms stripped, local symbols gone

nm -D chall
# u@GLIBC_2.2.5, printf@GLIBC_2.2.5, strcpy@GLIBC_2.2.5, system@GLIBC_2.2.5
# → 'system' import is a strong signal this binary may shell out —
#   relevant lead for later exploitation phases

strings -n 6 chall
# "Enter password: "
# "Access granted"
# "flag{...}"  ← possible hardcoded flag, or a decoy — verify by tracing logic

objdump -d -M intel chall | grep -A 20 "<main>:"
# Skim main's disassembly for calls to strcpy/system and any comparison
# against the string found above
```

At this point you have: architecture and mitigation posture (PIE), confirmation the binary is stripped, a shortlist of dangerous libc calls actually imported, and a candidate flag string to verify against actual control flow — all before opening a disassembler GUI or running the binary once.

**Key Points**
- `file` and `readelf -h` establish architecture and binary type before anything else
- `nm` / `objdump -t` reveal whether the binary is stripped, shaping your entire strategy
- `nm -D` / `objdump -T` frequently survive stripping and reveal dangerous imported functions (`system`, `strcpy`, `gets`)
- `strings` is fast but produces leads, not verified answers — [Inference] challenge authors sometimes plant decoy strings deliberately, though this is not something confirmable in general
- `objdump -d` is a lightweight bridge before committing to a full decompiler session

**Next Steps**
- Reverse Engineering: Static Analysis Deep Dive — Ghidra decompiler workflow and function signature recovery
- Reverse Engineering: Dynamic Analysis — gdb with GEF/pwndbg for runtime inspection
- Reverse Engineering: Anti-Debugging and Anti-Disassembly Tricks
- Binary Exploitation: Understanding PIE, ASLR, and GOT/PLT in the context of exploitation primitives
- Reverse Engineering: Identifying and Defeating Packers/UPX