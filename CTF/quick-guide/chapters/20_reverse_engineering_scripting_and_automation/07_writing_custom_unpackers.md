## Writing Custom Unpackers

### Underlying Concept

Packing is the transformation of an executable's original code and data into a compressed or encrypted form, wrapped with a small stub that reverses the transformation at runtime and transfers control to the original entry point (OEP). This is distinct from obfuscation in intent (packers primarily target size reduction or signature evasion) though the practical effect on a reverse engineer is similar: the on-disk bytes do not represent the executing logic.

At the CS level, a packed binary is a self-modifying program. The packer stub is the only code visible to static disassembly at load time. Execution proceeds as:

1. OS loader maps the packed image into memory according to its PE/ELF headers.
2. Control transfers to the stub's entry point (not the original program's).
3. The stub allocates memory (or reuses existing sections), decompresses/decrypts the payload into it, and optionally resolves imports.
4. The stub jumps or calls into the now-reconstructed original code at the OEP.

Because step 3 happens in memory, the original code does not exist in a directly disassemblable form on disk. A custom unpacker's job is to either (a) statically reverse the stub's transformation algorithm, or (b) let the stub do the work at runtime and capture the result before or as it transfers control away.

### How to Recognize It

Indicators a binary is packed:

- High file entropy, especially concentrated in one or two sections. Shannon entropy near 7.9–8.0 bits/byte across a section strongly suggests compression or encryption.
- Very few imports in the Import Address Table (IAT) — often just `LoadLibrary`, `GetProcAddress`, `VirtualAlloc`, `VirtualProtect` (Windows) or `mmap`, `mprotect` (Linux). The real imports are resolved manually by the stub at runtime.
- A small number of sections with unusual names (`UPX0`, `UPX1`, `.aspack`, or blank names) or sections marked writable+executable.
- Entry point (EP) located outside the conventional `.text` section, or very close to the end of the file.
- Disassembly at the EP shows tight loops with heavy XOR/ADD/ROR-style byte manipulation and indirect jumps, rather than typical compiler-generated prologue code.

**[Inference]** A section with executable and writable permissions simultaneously is a strong but not absolute signal of self-modifying/unpacking code, since some legitimate JIT-related binaries also do this.

Common tools used to fingerprint the packer:

```bash
die packed_binary          # Detect It Easy — signature-based packer identification
peid_wine packed_binary.exe # PEiD via Wine, older but still bundled in some distros
binwalk packed_binary       # entropy graph + embedded file signatures
```

`die` (Detect It Easy) and PEiD both maintain signature databases matching known stub byte patterns (e.g., UPX, ASPack, Themida) against the entry point bytes. A match tells you which family you're dealing with, which determines whether an existing public unpacker suffices or a custom one is required.

### Why Custom Unpackers Are Needed

Public tools (`upx -d`, generic OEP finders) work only when:
- The packer is a known, unmodified public tool (UPX, ASPack, etc.), and
- The stub has not been patched to resist standard unpacking (e.g., UPX's `--force` bypass, or modified magic bytes to break `upx -d`).

CTF challenge authors frequently:
- Take a known packer and hand-patch the stub's magic bytes or checksum so `upx -d` refuses to run.
- Write a **fully custom stub** (simple XOR loop, RC4, or a home-rolled LCG-based keystream) with no public signature.
- Add anti-debug checks inside the stub itself so dynamic unpacking (dumping memory) is also non-trivial.

In these cases you must either reverse-engineer the stub's algorithm and reimplement it in a script, or dynamically unpack via a debugger/emulator and dump memory once decryption completes — then reconstruct a loadable file from that dump.

### Approach 1: Static Reversal (Algorithmic Unpacking)

This is scripting the exact inverse of the stub's transformation, without ever running the target.

**Workflow:**

1. Disassemble the stub (objdump, IDA, Ghidra, radare2) and identify the decryption/decompression loop.
2. Identify the key, the algorithm (XOR, RC4, custom LFSR, RLE, LZ-variant), and the boundaries (start offset, length) of the encrypted payload.
3. Reimplement the inverse transformation in Python, applied directly to the file's raw bytes.
4. Write the recovered bytes back into the appropriate section(s) of a copy of the binary, and fix the entry point to point at the OEP if it changed.

**Worked example pattern — simple XOR stub:**

Suppose static analysis of the stub in Ghidra reveals a loop resembling:

```c
for (i = 0; i < payload_len; i++) {
    payload[i] ^= key[i % key_len];
}
```

with `key` visible as a hardcoded byte array in the stub's data section, and `payload_len`/`payload_offset` as immediate values in the disassembly.

```python
#!/usr/bin/env python3
import struct

with open("packed_binary", "rb") as f:
    data = bytearray(f.read())

key = bytes.fromhex("deadbeefcafebabe")   # extracted from stub's .data
payload_offset = 0x1000                    # extracted from stub disassembly
payload_len = 0x4000                       # extracted from stub disassembly

for i in range(payload_len):
    data[payload_offset + i] ^= key[i % len(key)]

with open("unpacked_binary", "wb") as f:
    f.write(data)
```

- `bytearray(f.read())` gives a mutable byte buffer, since `bytes` objects in Python are immutable and cannot be modified in place.
- `key[i % len(key)]` implements the repeating-key XOR pattern (the CS reasoning: XOR is its own inverse — `(p XOR k) XOR k == p` — so applying the same operation with the same key reverses it, which is why simple XOR stubs are common and simultaneously trivial to reverse once the key is known).
- Fixing the entry point (if the stub jumped somewhere other than file offset 0) typically requires patching the PE `AddressOfEntryPoint` field or ELF `e_entry` field with a hex editor or a library such as `pefile` / `lief`.

```python
import pefile
pe = pefile.PE("unpacked_binary")
pe.OPTIONAL_HEADER.AddressOfEntryPoint = 0x1500  # recovered OEP RVA
pe.write("unpacked_binary_fixed.exe")
```

`pefile` parses and rewrites PE headers programmatically, avoiding manual byte-offset calculation for header fields, which vary based on optional header size and section table layout.

### Approach 2: Dynamic Unpacking (Runtime Dump + Reconstruction)

When the algorithm is too complex to fully reverse statically (multi-stage decryption, virtualized stubs, or when time pressure in a CTF favors letting the CPU do the work), the strategy shifts to: run the stub under controlled conditions, let it decrypt itself in memory, then dump memory at the moment the OEP is reached.

**Finding the OEP dynamically:**

- Set a hardware breakpoint on writes to the section that will hold decrypted code (`x64dbg`'s memory breakpoint on `.text`, or a GDB watchpoint), since the stub must write there before jumping to it.
- Alternatively, single-step and watch `ESP`/`RSP` at entry (the "ESP trick"): many stubs `pushad` (save all registers) at the start, so a hardware breakpoint on the value of ESP right after that push often fires exactly when the corresponding `popad` executes just before the jump to OEP.

```bash
# GDB example: break on decrypted region write
gdb ./packed_binary
(gdb) b *0x401000        # stub entry
(gdb) run
(gdb) watch *0x403000    # watch first dword of the target decrypted region
(gdb) continue
```

`watch` sets a hardware watchpoint that triggers on any write to the specified memory address, not just execution reaching it — this catches the exact instruction where decrypted bytes land, letting you single-step from there to find the final jump to OEP.

**Dumping and reconstructing:**

Once at OEP, tools like **Scylla** (paired with x64dbg) or **LordPE** dump the process memory image and rebuild a valid PE:

- They walk the in-memory sections and copy them out (since decrypted code now exists as live memory pages, distinct from the on-disk packed sections).
- They rebuild the IAT: because the stub resolved imports manually via `GetProcAddress`, the dumped image's import table is typically empty or points to a single thunk. Scylla's IAT AutoSearch scans memory for pointer patterns consistent with resolved API addresses, then rebuilds a proper Import Directory Table referencing those addresses.

**[Unverified]** The exact heuristics Scylla's IAT AutoSearch uses to distinguish valid API pointers from coincidental data are not something I can confirm in detail without consulting its source or documentation directly.

On Linux, equivalent manual reconstruction uses `gcore` to dump a live process's memory to a core file, followed by extracting the relevant `LOAD` segment with a script using `pyelftools` or manual parsing of `/proc/PID/maps`:

```bash
gcore -o dump $(pgrep packed_binary)
```

`gcore` invokes GDB internally to attach and produce a core dump without terminating the process, preserving the full address space at the moment of capture — useful when timing the dump to coincide with the exact instant after decryption but before any further self-modification or anti-debug cleanup.

### Handling Anti-Debug Inside the Stub

Custom stubs in harder challenges often check for debuggers before or during decryption (e.g., `ptrace(PTRACE_TRACEME, ...)` self-attach trick on Linux, or `IsDebuggerPresent`/PEB flag checks on Windows), causing the decryption key or logic to diverge if a debugger is detected.

Countermeasures commonly scripted around this:

- Patch out the check itself (NOP the conditional jump following the check) once located via static analysis.
- Use an emulation framework (`unicorn-engine` or `qiling`) instead of a real debugger, since these emulate CPU instructions in a sandboxed environment without triggering OS-level anti-debug primitives that rely on `ptrace` or PEB inspection.

**Worked example — Unicorn-based emulation unpacker:**

```python
from unicorn import *
from unicorn.x86_const import *

CODE_ADDR = 0x400000
STACK_ADDR = 0x0

with open("packed_binary", "rb") as f:
    code = f.read()

mu = Uc(UC_ARCH_X86, UC_MODE_64)
mu.mem_map(CODE_ADDR, 2 * 1024 * 1024)
mu.mem_write(CODE_ADDR, code)
mu.mem_map(STACK_ADDR, 1024 * 1024)
mu.reg_write(UC_X86_REG_RSP, STACK_ADDR + 0x800000)

def hook_code(uc, address, size, user_data):
    if address == 0x401500:  # known OEP from prior static analysis
        dumped = uc.mem_read(CODE_ADDR, 2 * 1024 * 1024)
        with open("dumped_unpacked.bin", "wb") as out:
            out.write(dumped)
        uc.emu_stop()

mu.hook_add(UC_HOOK_CODE, hook_code)
mu.emu_start(CODE_ADDR + 0x1000, CODE_ADDR + 0x2000000)
```

- `Uc(UC_ARCH_X86, UC_MODE_64)` instantiates a CPU emulator rather than a real execution context, so OS-level anti-debug syscalls either fail harmlessly or must be separately hooked and faked.
- `mem_map` reserves emulated memory regions; real memory protection semantics (guard pages, ASLR) are absent unless explicitly modeled, which is why this approach sidesteps many anti-debug checks that specifically fingerprint hardware breakpoints or debugger-attached process flags.
- `hook_add(UC_HOOK_CODE, ...)` fires a Python callback on every instruction executed, letting you stop precisely at a known OEP address and extract memory at that instant.

**[Inference]** Emulation-based unpacking is generally more reliable against anti-debug checks that specifically test for `ptrace` attachment or Windows debug APIs, since those checks query facilities that do not exist in a pure instruction emulator — but this does not hold for anti-debug checks based on timing side channels (e.g., `rdtsc`-based detection of slow single-stepping), which emulators can still trigger due to execution speed differences.

### Diagram: Static vs Dynamic Unpacking Decision Flow (svg_diagram)

```mermaid
flowchart TD
    A[Packed binary identified] --> B{Known packer signature?}
    B -->|Yes, unmodified| C[Use public tool: upx -d, etc.]
    B -->|No / modified stub| D{Stub algorithm simple enough to reverse statically?}
    D -->|Yes| E[Disassemble stub, extract key and offsets]
    E --> F[Script inverse transform in Python]
    F --> G[Patch OEP in file header]
    D -->|No, complex or anti-debug present| H{Anti-debug present?}
    H -->|No| I[Debugger: hardware breakpoint at OEP, dump memory]
    H -->|Yes| J[Emulate with Unicorn/Qiling, hook at OEP, dump memory]
    I --> K[Reconstruct IAT with Scylla/manual script]
    J --> K
    K --> L[Loadable unpacked binary for static analysis]
    G --> L
```

### Key Points

- Packing is runtime self-decryption/decompression; the disassembler only sees the stub, not the real program, until that transformation runs.
- XOR-based stubs are reversible by re-applying the same XOR operation, a direct consequence of XOR being its own inverse.
- Static reversal requires full understanding of the stub's algorithm; dynamic unpacking exploits the fact that the CPU (or an emulator) will do the decryption for you if you can capture memory at the right moment.
- IAT reconstruction is the second half of dynamic unpacking that is easy to overlook — a raw memory dump alone rarely produces a directly loadable file.
- Emulation frameworks (Unicorn, Qiling) sidestep many anti-debug checks by never invoking real OS debug facilities, though **[Inference]** timing-based anti-debug checks can still succeed against emulation due to execution speed anomalies.

### Related Topics

- Reverse Engineering: Static Analysis — Identifying OEP via PE/ELF header anomalies
- Reverse Engineering: Anti-Debug and Anti-VM Bypass Techniques
- Reverse Engineering: Symbolic Execution with angr for Unpacking-Adjacent Path Exploration
- Binary Exploitation: Shellcode Encoding and Self-Decrypting Payloads (inverse relationship to unpacking)
- Reverse Engineering: Import Address Table Reconstruction Deep Dive
- Miscellaneous CTF Skills: Scripting with `pyelftools` and `pefile` for Binary Manipulation