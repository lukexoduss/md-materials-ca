## PE Format — Headers, Sections, Imports, Exports (svg_diagram implied in visuals below)

### Underlying Concept

The Portable Executable (PE) format is the file structure Windows uses for executables (.exe), dynamic libraries (.dll), drivers (.sys), and object files. It descends from the Common Object File Format (COFF) used on Unix systems, extended by Microsoft for Windows NT. Its core job is to describe, in a structured binary layout, how a loader should map a file from disk into a running process's virtual address space, what code/data it contains, what external functions it needs, and what functions it exposes to others.

The format is built around one central idea: **everything is described in terms of Relative Virtual Addresses (RVAs)** — offsets relative to the image's base load address in memory, not offsets in the file on disk. This distinction (file offset vs. RVA) is the single most common source of confusion for students starting reverse engineering, and nearly all PE parsing bugs and CTF "gotchas" trace back to conflating the two.

### High-Level Layout

A PE file is composed of, in order:

1. **DOS Header** (`IMAGE_DOS_HEADER`) — legacy compatibility header
2. **DOS Stub** — a small real-mode program, usually just prints "This program cannot be run in DOS mode"
3. **PE Header** (`IMAGE_NT_HEADERS`) — signature + COFF File Header + Optional Header
4. **Section Headers** — one `IMAGE_SECTION_HEADER` entry per section
5. **Section Data** — actual code, data, resources, import/export tables, etc.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 460">
  <text x="360" y="28" text-anchor="middle" font-size="16" font-weight="bold" fill="#1a1a1a">PE File Layout (svg_diagram)</text>

  <rect x="60" y="50" width="600" height="40" fill="#dbeafe" stroke="#1e3a8a" stroke-width="1.5" />
  <text x="360" y="75" text-anchor="middle" font-size="13" fill="#1a1a1a">IMAGE_DOS_HEADER (e_magic = "MZ", e_lfanew → offset of PE header)</text>

  <rect x="60" y="95" width="600" height="35" fill="#e5e7eb" stroke="#374151" stroke-width="1.5" />
  <text x="360" y="117" text-anchor="middle" font-size="12" fill="#1a1a1a">DOS Stub (real-mode compatibility program)</text>

  <rect x="60" y="135" width="600" height="30" fill="#fef3c7" stroke="#92400e" stroke-width="1.5" />
  <text x="360" y="155" text-anchor="middle" font-size="12" fill="#1a1a1a">PE Signature "PE\0\0"</text>

  <rect x="60" y="170" width="290" height="45" fill="#fde68a" stroke="#92400e" stroke-width="1.5" />
  <text x="205" y="188" text-anchor="middle" font-size="11" fill="#1a1a1a">COFF File Header</text>
  <text x="205" y="203" text-anchor="middle" font-size="10" fill="#1a1a1a">Machine, NumSections, TimeDateStamp</text>

  <rect x="370" y="170" width="290" height="45" fill="#fcd34d" stroke="#92400e" stroke-width="1.5" />
  <text x="515" y="188" text-anchor="middle" font-size="11" fill="#1a1a1a">Optional Header</text>
  <text x="515" y="203" text-anchor="middle" font-size="10" fill="#1a1a1a">EntryPoint, ImageBase, Data Directories</text>

  <rect x="60" y="225" width="600" height="35" fill="#fecaca" stroke="#7f1d1d" stroke-width="1.5" />
  <text x="360" y="247" text-anchor="middle" font-size="12" fill="#1a1a1a">Section Headers (.text, .data, .rdata, .rsrc, ...)</text>

  <rect x="60" y="270" width="140" height="150" fill="#bbf7d0" stroke="#065f46" stroke-width="1.5" />
  <text x="130" y="345" text-anchor="middle" font-size="12" fill="#1a1a1a">.text</text>
  <text x="130" y="360" text-anchor="middle" font-size="9" fill="#1a1a1a">code</text>

  <rect x="210" y="270" width="140" height="150" fill="#a7f3d0" stroke="#065f46" stroke-width="1.5" />
  <text x="280" y="345" text-anchor="middle" font-size="12" fill="#1a1a1a">.rdata</text>
  <text x="280" y="360" text-anchor="middle" font-size="9" fill="#1a1a1a">imports/exports</text>

  <rect x="360" y="270" width="140" height="150" fill="#99f6e4" stroke="#065f46" stroke-width="1.5" />
  <text x="430" y="345" text-anchor="middle" font-size="12" fill="#1a1a1a">.data</text>
  <text x="430" y="360" text-anchor="middle" font-size="9" fill="#1a1a1a">globals</text>

  <rect x="510" y="270" width="150" height="150" fill="#7dd3fc" stroke="#065f46" stroke-width="1.5" />
  <text x="585" y="345" text-anchor="middle" font-size="12" fill="#1a1a1a">.rsrc</text>
  <text x="585" y="360" text-anchor="middle" font-size="9" fill="#1a1a1a">resources</text>

  <text x="360" y="445" text-anchor="middle" font-size="10" fill="#4b5563">File offsets on disk → RVAs once mapped into memory (loader applies SectionAlignment)</text>
</svg>

[Unverified] I cannot verify exact byte-level field ordering, offsets, or struct sizes against the current Microsoft PE/COFF specification document from memory alone. The structural description above (header order, section types, general purpose of each field) reflects the widely documented and stable PE format design as taught in standard reverse engineering references (e.g., Microsoft's own "PE Format" documentation, "Practical Malware Analysis," CTF write-ups). If you need exact struct definitions (field names, byte offsets, sizes) for a tool you're building or a writeup you're citing, I'd recommend pulling them directly from `winnt.h` or the current Microsoft PE/COFF spec rather than trusting my recall of exact offsets.

---

### DOS Header and Stub

**Key Points**
- Begins with magic bytes `MZ` (0x5A4D) — named after Mark Zbikowski, a Microsoft engineer [Unverified — this attribution is commonly repeated in RE literature but I cannot independently confirm its origin].
- Contains `e_lfanew`, a field holding the file offset to the actual PE header. This is the pivot point every parser uses to jump from the legacy DOS structure to the real header.
- The DOS stub is executable 16-bit code that runs if the file is launched under real-mode DOS; it typically just prints an error and exits.

**CTF Relevance**
- Challenges sometimes hide data or a flag inside the DOS stub region (the space between the DOS header and the PE header) since it's rarely inspected by generic tools.
- Recognize this: file loads fine in a debugger/disassembler, but a hex viewer shows extra bytes between offset 0x40 and `e_lfanew` beyond the expected stub code.
- Tool: `xxd file.exe | head -50` or a hex editor (e.g., `bless`, `ghex`) to manually inspect this region; `pefile` (Python library) to parse `e_lfanew` programmatically.

---

### COFF File Header

**Key Points**
- Identifies target architecture (`Machine` field — e.g., 0x8664 for x64, 0x14c for x86).
- `NumberOfSections` tells the loader/parser how many `IMAGE_SECTION_HEADER` entries follow.
- `TimeDateStamp` — a Unix timestamp of compilation. Frequently used in forensics/OSINT-adjacent CTF challenges to establish a build timeline or detect tampering (a suspiciously round or future timestamp is a red flag).
- `Characteristics` flags indicate whether the file is executable, a DLL, whether relocation info was stripped, etc.

**CTF Relevance**
- Recognize: a challenge asks "when was this binary compiled?" → parse `TimeDateStamp`.
- Tool: `objdump -p file.exe` (works on Linux via binutils), or Python `pefile`:
  ```python
  import pefile, datetime
  pe = pefile.PE("file.exe")
  print(datetime.datetime.utcfromtimestamp(pe.FILE_HEADER.TimeDateStamp))
  ```
  Here `pefile.PE()` parses the full structure lazily; `.FILE_HEADER` exposes the COFF header fields as Python attributes.

---

### Optional Header

Despite the name, this header is **not optional** for executables — the name is historical (it's optional in plain COFF object files, mandatory in PE images).

**Key Points**
- `AddressOfEntryPoint` — RVA of the first instruction executed. This is the first thing a reverse engineer locates in a disassembler.
- `ImageBase` — preferred virtual address where the loader tries to map the file. If ASLR is enabled (`DllCharacteristics` has `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` set), actual load address is randomized regardless of this value.
- `SectionAlignment` / `FileAlignment` — how sections are aligned in memory vs. on disk. These often differ (e.g., 0x1000 in memory, 0x200 on disk), which is why file offset ≠ RVA and why you must compute the conversion per-section.
- `DataDirectory` array — 16 fixed-purpose entries pointing to important tables: Import Table, Export Table, Resource Table, Base Relocation Table, TLS Table, Debug Directory, etc. Each entry is an (RVA, Size) pair.

**Why It Matters at a Low Level**

The `DataDirectory` array is the map that lets a loader (or reverse engineer) find every structurally important table without needing to parse section contents heuristically. Index 0 is always the Export Table, index 1 is always the Import Table — this is fixed by specification, not by convention, so tools can jump directly to `DataDirectory[1].VirtualAddress` and know it's the import table regardless of section names.

$$
\text{FileOffset} = \text{RVA} - \text{Section.VirtualAddress} + \text{Section.PointerToRawData}
$$

This formula (applied per-section, using whichever section's virtual range contains the RVA) is the fundamental RVA-to-file-offset conversion every PE parser implements. Getting this wrong is the most common bug when writing a custom PE parser for a CTF tool.

---

### Section Headers and Section Data

**Key Points**
- Each `IMAGE_SECTION_HEADER` (40 bytes, fixed size) [Unverified — exact byte size not independently confirmed from memory, but 40 bytes is the widely cited figure in PE documentation] describes one section: its name (8 bytes, not necessarily null-terminated), `VirtualAddress` (RVA in memory), `VirtualSize`, `PointerToRawData` (file offset), `SizeOfRawData`, and `Characteristics` (readable/writable/executable flags).
- Common sections:
  - `.text` — executable code (typically R+X)
  - `.data` — initialized global/static variables (R+W)
  - `.rdata` — read-only data, often includes import/export tables, string literals
  - `.bss` — uninitialized data (may have `VirtualSize` > `SizeOfRawData`, since it doesn't need disk space)
  - `.rsrc` — resources (icons, dialogs, embedded files — a favorite CTF hiding spot)
  - `.reloc` — base relocation table, used when the image can't load at its preferred base

**Recognizing Anomalies (CTF Signal)**

- `VirtualSize` >> `SizeOfRawData`: could indicate a packer inflating the section at runtime, or legitimately just a large `.bss`.
- Section named something non-standard (e.g., `UPX0`, `UPX1`) → strong indicator of a packer (UPX specifically). Recognize this pattern immediately; run `upx -d file.exe` to attempt unpacking before further analysis.
- `Characteristics` showing a `.text`-like section marked writable → possible self-modifying code or packer stub, common in binaries designed to resist static analysis.
- Section header `PointerToRawData` misaligned or overlapping with another section → sometimes an intentional PE format abuse to confuse static tools while still executing correctly (a known anti-analysis technique). [Inference] This is a documented class of technique in offensive security literature, though I cannot verify how frequently it appears in any specific CTF circuit without seeing that circuit's past challenge set.

**Tool Usage**
```
objdump -h file.exe
```
`-h` prints section headers (name, size, VMA, LMA, file offset, alignment). Useful for a fast overview before loading into a full disassembler.

```
readpe file.exe   # from pev toolkit, common on BlackArch
```

---

### Import Table (IAT / IDT)

### Underlying Concept

Dynamic linking means a PE file doesn't contain the code for functions like `CreateFileW` or `printf` — it contains a reference to "get this function from this DLL at load time." The **Import Directory Table** lists which DLLs are needed and which functions from each; the **Import Address Table (IAT)** is where the loader writes the actual resolved function addresses after mapping those DLLs into memory.

**Key Points**
- `DataDirectory[1]` points to the Import Directory Table — an array of `IMAGE_IMPORT_DESCRIPTOR` structs, one per imported DLL.
- Each descriptor has `Name` (RVA to a null-terminated DLL name string) and `FirstThunk` (RVA to that DLL's IAT entries).
- Functions can be imported **by name** (via a `IMAGE_IMPORT_BY_NAME` struct with a hint + ASCII name) or **by ordinal** (a numeric index into the DLL's export table, no name lookup needed — faster but less portable/readable, and a common obfuscation choice since ordinal-only imports don't show function names in a simple listing).
- Before the loader resolves anything, the IAT entries hold RVAs into the Import Lookup Table (a "double indirection" structure); after resolution, they're overwritten with real function pointers.

**Why It Matters at a Low Level**

At the assembly level, calls to imported functions in the compiled binary are actually indirect calls through the IAT:
```
call [IAT_entry]
```
not
```
call ActualFunctionAddress
```
This is why disassemblers show something like `call ds:CreateFileW` — under the hood that's a memory dereference into the IAT slot the loader populated.

**CTF Relevance**

- **Recognizing challenge type**: a binary with almost no interesting imports (just `LoadLibrary` and `GetProcAddress`) is a strong signal of **manual/dynamic API resolution**, often used to evade static analysis or as an anti-debugging/anti-RE pattern — you'll need to trace runtime behavior (dynamic analysis, e.g., x64dbg or a debugger breakpoint on `GetProcAddress`) to discover what's actually being called.
- Imports referencing crypto libraries (`CryptEncrypt`, `bcrypt.dll` functions) hint at a crypto/reversing hybrid challenge.
- Imports referencing `WinInet`/`WinHTTP`/`ws2_32.dll` hint at network exfiltration or C2-style behavior — relevant in malware-analysis-flavored CTF tracks.

**Tools**
```
objdump -p file.exe | grep -A20 "DLL Name"
```
Lists imported DLLs and functions.

```python
import pefile
pe = pefile.PE("file.exe")
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    print(entry.dll.decode())
    for imp in entry.imports:
        print(f"  {imp.name} @ {hex(imp.address)}")
```
`DIRECTORY_ENTRY_IMPORT` is `pefile`'s parsed representation of the import table; iterating gives you DLL names and each imported function's name/address.

Also usable: `strings file.exe | grep -i "\.dll"` as a fast, low-fidelity first pass (does not distinguish real imports from unrelated string references).

---

### Export Table

### Underlying Concept

The Export Table is the mirror image of the Import Table: it's how a DLL advertises which functions other modules can call into. Only relevant for DLLs (and occasionally EXEs that export functions, which is unusual but valid).

**Key Points**
- `DataDirectory[0]` points to `IMAGE_EXPORT_DIRECTORY`.
- Contains parallel arrays: `AddressOfFunctions` (RVAs of the actual function code), `AddressOfNames` (RVAs of name strings), `AddressOfNameOrdinals` (maps name-table index to function-table index).
- A function can be exported **by ordinal only**, with no name — meaning `AddressOfNames` doesn't cover every exported function. This is why ordinal-to-address resolution and name-to-address resolution are separate lookup paths.

**Why It Matters at a Low Level**

The indirection between names and ordinals exists because ordinals are stable, compact numeric identifiers while names are for human/linker convenience. A caller using `GetProcAddress(hDLL, "FunctionName")` triggers a linear-ish search through `AddressOfNames`, cross-referenced via `AddressOfNameOrdinals` to find the matching index into `AddressOfFunctions`.

**CTF Relevance**

- Reversing a DLL-based challenge: dumping exports tells you the "public API surface" you're meant to interact with, often the actual entry points to analyze (rather than internal helper functions).
- A DLL exporting a suspiciously generic function (`DllMain` only, or a single oddly-named export) narrows your focus immediately — that's very likely where the interesting logic is.

**Tools**
```
objdump -p file.dll | grep -A50 "Export Table"
```

```python
import pefile
pe = pefile.PE("file.dll")
for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
    print(hex(exp.address), exp.name, exp.ordinal)
```

---

### Worked Example Pattern (Typical CTF Reversing Warmup)

1. **Identify file type**: `file challenge.exe` → confirms PE32/PE32+ (x86 vs x64), and whether it's an EXE or DLL.
2. **Static triage**: `objdump -f -h -p challenge.exe` for architecture, sections, and header summary in one pass; check `TimeDateStamp`, entry point RVA, section names for packer signatures.
3. **Import triage**: dump imports with `pefile` or `objdump -p`. Look for suspicious API combinations (e.g., `VirtualAlloc` + `VirtualProtect` + `CreateThread` together strongly suggests runtime code injection/self-decryption — common in crackme-style challenges that decrypt themselves at runtime).
4. **Locate entry point**: convert `AddressOfEntryPoint` RVA to a file offset using the section-containing formula above, or simply load the binary in a disassembler (Ghidra, IDA, radare2/Cutter — all on BlackArch) which handles this automatically and lets you navigate by RVA directly.
5. **Cross-reference imports with disassembly**: find where `call [IAT_slot]` instructions occur near the entry point or near suspicious logic (e.g., a call to `IsDebuggerPresent` near the start signals anti-debugging you'll need to patch or bypass).
6. **If packed**: attempt `upx -d`, or if a custom packer, set a breakpoint after the unpacking stub executes (commonly identified by a jump to a dynamically-written memory region) and dump memory at that point.

---

### Data Directory Reference Table

| Index | Directory | Purpose |
|---|---|---|
| 0 | Export Table | Functions this module exposes |
| 1 | Import Table | Functions this module needs |
| 2 | Resource Table | Icons, strings, dialogs, embedded files |
| 5 | Base Relocation Table | Fixups needed if loaded at non-preferred base |
| 6 | Debug Directory | Debug info pointers (e.g., PDB path — sometimes leaks build environment info, an OSINT-adjacent forensic clue) |
| 9 | TLS Table | Thread Local Storage callbacks — notably, TLS callbacks execute **before** `main`/entry point, a classic anti-debugging trick since debuggers often break at the entry point, missing TLS callback logic entirely |

[Inference] The full 16-entry list and exact index numbering is standard per Microsoft's PE/COFF specification; I've listed the entries most relevant to CTF reversing rather than the complete table from memory, since I cannot guarantee perfect recall of every index without checking the source spec.

---

### Related Topics

- PE32 vs PE32+ (32-bit vs 64-bit structural differences)
- Resource section (.rsrc) parsing and embedded file extraction (common steganography/forensics crossover)
- TLS callbacks as an anti-debugging mechanism
- Manual/dynamic API resolution (`GetProcAddress`/`LoadLibrary` patterns) as an obfuscation technique
- Packers and unpacking workflows (UPX, custom packers, OEP recovery)
- Base relocations and ASLR interaction with `ImageBase`
- ELF format as a comparative baseline (Linux equivalent structure) — natural next topic given prior ELF/binary format coverage
- Using Ghidra/IDA/radare2 to auto-parse and navigate these structures instead of manual offset math