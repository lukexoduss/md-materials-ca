## Self-Modifying Code Analysis

### Underlying Concept

Self-modifying code (SMC) is code that alters its own instructions in memory during execution, so that the bytes present at a given address at program start differ from the bytes actually executed when the instruction pointer reaches that address later on. This is possible because, on most general-purpose architectures, code and data share the same addressable memory space (the Von Neumann architecture model), and a program has no inherent restriction against writing to the memory region that holds its own instructions unless the OS or hardware specifically enforces write-protection on executable pages (e.g., via `W^X` / DEP policies, which mark memory as either writable or executable but not both).

From a static analysis standpoint, this breaks a foundational assumption: that the bytes visible in the binary file on disk (or loaded into memory before execution) represent what will actually run. A disassembler examining the file will only ever see the *original* bytes — any modification happens purely at runtime, in memory, and is invisible to a tool that never executes the program.

### What the Challenge Looks Like

- A reversing challenge where the disassembled function looks incomplete, contains what appears to be inert data or filler bytes, or decompiles into code that clearly cannot produce the program's observed behavior.
- The binary contains a decryption, decoding, or "unpacking" stub near the entry point — a short loop that reads bytes from one memory region, transforms them (XOR, addition, table substitution), and writes them into another region that is later jumped to or called.
- Memory permissions on a code section are explicitly changed at runtime (calls to `mprotect` on Linux, `VirtualProtect` on Windows) shortly before or after a write to that same region — a strong signal that code is being unpacked or patched in place before execution continues.
- Static string analysis (`strings`) shows little or no readable content, or shows content inconsistent with the program's known behavior, because the meaningful strings/logic only exist in memory after the self-modification runs.

### Recognizing It in Disassembly and Behavior

Indicators to look for:

- Calls to `mprotect(addr, len, PROT_READ | PROT_WRITE | PROT_EXEC)` on Linux, or `VirtualProtect(addr, size, PAGE_EXECUTE_READWRITE, ...)` on Windows, especially when the target address overlaps the program's own code section.
- A loop that writes computed byte values into memory addresses that are later the target of a `jmp` or `call` — the write destination and the later control-flow target coinciding is the key tell.
- Sections in the binary marked with unusually small or entirely absent initial code, combined with a nearby data blob (often high-entropy, suggesting encryption or packing) that is never directly referenced except by a small unpacking stub.
- A debugger session where breakpoints set on statically-visible addresses are never hit, or where stepping through execution reveals the instruction pointer jumping into memory regions whose disassembly (viewed live, not from the original file) differs from the static file's disassembly at the same address.

### Why It Works at a Low Level

**Memory permission model.** On modern systems, memory pages are typically marked with a combination of read (R), write (W), and execute (X) permissions. Historically, many systems allowed pages to be both writable and executable simultaneously, which made self-modification trivial — a program could simply write new bytes directly into its own code section and the CPU would execute them without any special steps. Contemporary systems commonly enforce `W^X` (a page is never both writable and executable at the same time) as a security mitigation against certain exploitation techniques, which means legitimate self-modifying code (and packers) must explicitly call `mprotect`/`VirtualProtect` to toggle a page from writable to executable (or vice versa) before and after the modification. [Inference — based on widely documented OS security hardening practices; the exact default policy varies by OS, distribution, and configuration, and I cannot verify the specific enforcement state of any particular target system without direct inspection.]

**Instruction cache coherency.** On some CPU architectures, the instruction cache (I-cache) and data cache (D-cache) are not automatically kept in sync when code is modified via a data write — meaning that after self-modifying code writes new instruction bytes, an explicit cache-flush or synchronization step may be required before the CPU reliably fetches and executes the updated instructions rather than a stale cached copy. [Unverified — the precise cache coherency behavior differs significantly across CPU microarchitectures and I do not have access to definitive current specifications for any particular target CPU; this should be verified against relevant architecture manuals if precise behavior matters for the analysis.]

**Why static disassembly fails here.** A disassembler has no execution model — it reads bytes from the file exactly as they exist on disk and decodes them according to the ISA's encoding rules. It cannot know that a particular region of bytes will be overwritten by a runtime loop before that region is ever executed, so it either shows the original (pre-modification, often meaningless or encrypted) bytes, or — if the region is unreferenced by any visible code path — may not disassemble it as code at all.

### Bypass and Analysis Techniques

**1. Dynamic tracing to capture the "unpacked" state.**
Run the binary under a debugger (`gdb`, `x64dbg`) and set a breakpoint immediately after the self-modifying loop completes (e.g., right after the `mprotect`/`VirtualProtect` call returns, or after the loop's exit condition). At that point, dump the modified memory region directly from the live process rather than relying on the file's static content.

```
gdb ./target
(gdb) break *0x<address_after_unpack_loop>
(gdb) run
(gdb) dump memory unpacked.bin 0x<start_addr> 0x<end_addr>
```

Here, `dump memory` writes the specified live memory range to a file exactly as it exists in the running process at that breakpoint — capturing the post-modification bytes rather than the original file bytes.

**2. Re-disassembling the dumped region.**
Once you have the unpacked bytes (either from a memory dump or from a debugger's live disassembly view), load them into a disassembler as raw binary at the correct base address (matching the original virtual address, so relative jumps/calls resolve correctly), and proceed with normal static analysis on this now-accurate byte stream.

**3. Watchpoints on code sections.**
Set a hardware watchpoint on writes to the code section's address range (`watch *0x<addr>` in `gdb`, for a specific address, or a memory-range watch if supported) to catch the exact moment self-modification occurs, and step through the modifying loop itself to understand the transformation algorithm (useful if you need to replicate the unpacking logic outside the debugger, e.g., in a standalone script).

**4. Automated unpacking via emulation.**
Emulators such as `unicorn` can execute the unpacking stub programmatically in an isolated environment, after which the emulator's memory state can be dumped to recover the unpacked code without needing to interact with a live debugger session each time. [Inference — this is a documented general-purpose use case for CPU emulation frameworks; I have not tested a specific unicorn-based unpacking pipeline against a specific challenge and cannot confirm behavior without doing so.]

**5. Snapshot-diffing.**
Take a memory snapshot of the process at load time (before execution begins) and another snapshot after the self-modifying code has run, then diff the two to precisely identify which byte ranges changed — this both locates the self-modification and shows exactly what changed, which is useful when the modifying logic is scattered across multiple small patches rather than one large unpacking stub.

### Worked Example Pattern

1. Statically load the binary in Ghidra; observe a function whose disassembly looks incomplete or nonsensical, and a nearby `mprotect`/`VirtualProtect` call referencing an address range that overlaps the function you're examining.
2. Set a breakpoint in `gdb` at the instruction immediately following the `mprotect`/`VirtualProtect` call (confirm via the return value or by stepping past it) — this is the moment the target region becomes writable-and-executable (or is about to be written to).
3. Continue execution and single-step through the subsequent write loop, observing in the debugger's memory view how bytes at the target address change over successive iterations.
4. Once the loop completes, set a breakpoint at the address the program subsequently jumps/calls to (the newly modified region) and confirm execution actually reaches it.
5. Dump the memory range at that point using `dump memory` (as shown above) or equivalent, then load the dumped bytes into Ghidra/IDA as a fresh binary blob at the matching base address for full static analysis.
6. Cross-check the recovered logic against dynamic behavior (e.g., known program output) to confirm the unpacked code is complete and correctly interpreted.

### Key Points

- Self-modifying code defeats static analysis by ensuring the bytes on disk differ from the bytes actually executed at runtime — the fix is always to capture the *runtime* state rather than trust the file alone.
- `mprotect`/`VirtualProtect` calls targeting a program's own code region are one of the strongest static indicators that self-modification or unpacking is about to occur, and are a good place to set breakpoints.
- I cannot verify the specific instruction cache coherency behavior or default `W^X` enforcement policy for any particular target system without direct inspection of that system; the general mechanisms described above are based on widely documented OS/CPU security design principles, not confirmed behavior of a specific target.
- Dynamic memory dumping and snapshot-diffing are generally reliable ways to recover the true, post-modification code state, but exact debugger commands and available features vary by tool and version — verify against the specific tool in use.

### Related Topics / Next Steps

- Reverse Engineering: Packer identification and generic unpacking workflows (UPX and custom packers)
- Reverse Engineering: Using memory snapshot-diffing tools for change detection
- Reverse Engineering: Emulation-based automated unpacking with unicorn/qiling
- Reverse Engineering: W^X, DEP, and executable memory protections as they relate to both anti-analysis and exploit mitigation
- Reverse Engineering: Anti-disassembly tricks and overlapping instructions (related static-analysis evasion category)
- Binary Exploitation: Shellcode that self-decodes at runtime (decoder stubs) as an SMC-adjacent technique

**Correction:** No unverified claims were presented as fact in this response beyond those explicitly labeled [Inference] or [Unverified] with accompanying disclaimers.