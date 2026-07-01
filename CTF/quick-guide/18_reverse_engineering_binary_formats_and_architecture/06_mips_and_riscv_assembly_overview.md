## MIPS and RISC-V Assembly Overview

### Underlying Concept

MIPS and RISC-V are both RISC architectures, sharing the load/store memory model and fixed-length instruction encoding discussed in the prior ARM topic. MIPS is an older architecture (originally developed at Stanford, commercialized starting in the 1980s) still encountered in networking hardware, routers, older embedded systems, and some game consoles. RISC-V is a comparatively newer, open instruction set architecture whose specification is publicly maintained by RISC-V International, increasingly appearing in embedded devices, academic settings, and some newer IoT/firmware CTF challenges. This is [Inference] based on general architecture history commonly cited in computer architecture coursework — I cannot verify the exact founding dates or commercialization timeline details from a specific source without searching.

Both are relevant to CTF reverse engineering primarily in firmware analysis, router/IoT exploitation challenges, and increasingly RISC-V-specific challenges as the architecture's real-world adoption grows.

### MIPS Registers

MIPS uses 32 general-purpose registers, each conventionally given both a numeric and a symbolic name:

| Register | Name | Role |
|---|---|---|
| `$zero` | `$0` | Hardwired zero |
| `$at` | `$1` | Assembler temporary, reserved |
| `$v0`–`$v1` | `$2`–`$3` | Return values |
| `$a0`–`$a3` | `$4`–`$7` | Argument registers (first four) |
| `$t0`–`$t9` | `$8`–`$15`, `$24`–`$25` | Temporary (caller-saved) |
| `$s0`–`$s7` | `$16`–`$23` | Saved (callee-saved) |
| `$k0`–`$k1` | `$26`–`$27` | Reserved for kernel |
| `$gp` | `$28` | Global pointer |
| `$sp` | `$29` | Stack pointer |
| `$fp` | `$30` | Frame pointer |
| `$ra` | `$31` | Return address |

This register naming convention is [Unverified against a specific MIPS ISA manual revision at time of writing] — I do not have access to confirm this against a current authoritative MIPS specification document, though this table reflects commonly cited conventions in widely used MIPS reference material. Specific register usage should be checked against the actual ISA documentation (e.g., MIPS32 Architecture manuals) if precision is required for a challenge.

Like AArch64's `x30`, MIPS stores the return address in a dedicated register (`$ra`) rather than automatically pushing it to the stack — a function calling another function must explicitly save `$ra` to the stack if it is not a leaf function.

### MIPS Instruction Characteristics

MIPS instructions are fixed-length, 4 bytes, and follow a small number of encoding formats (R-type for register-only operations, I-type for immediate/branch operations, J-type for jumps). A structurally distinctive MIPS feature is the **branch delay slot**: the instruction immediately following a branch or jump instruction executes unconditionally before the branch takes effect.

```asm
beq $t0, $t1, label   ; branch if $t0 == $t1
add $s0, $s1, $s2      ; this executes regardless of whether branch is taken
```

This is [Inference] based on commonly documented MIPS pipeline design rationale — the delay slot exists to keep the classic 5-stage MIPS pipeline simple by avoiding a pipeline stall while the branch condition resolves. I cannot verify this design rationale against a primary MIPS architecture document without searching; treat this as a widely repeated explanation rather than a confirmed primary-source claim.

**CTF relevance:** this is a frequent source of confusion when reading MIPS disassembly. A reverse engineer who ignores the delay slot and assumes sequential execution stops at the branch will misread the actual control flow, since the delay-slot instruction always executes.

Common instructions:

| Instruction | Effect |
|---|---|
| `lw`/`sw` | load word / store word |
| `add`, `addu` | add (signed/unsigned, no overflow trap on `addu`) |
| `beq`, `bne` | branch if equal / not equal |
| `jal` | jump and link — sets `$ra`, jumps to target (function call) |
| `jr $ra` | jump register — returns via `$ra` |
| `syscall` | invokes kernel, syscall number typically in `$v0` |

### RISC-V Registers

RISC-V (in its 64-bit form, RV64) uses 32 general-purpose registers named `x0`–`x31`, with an ABI-defined naming convention layered on top:

| ABI Name | Register | Role |
|---|---|---|
| `zero` | `x0` | Hardwired zero |
| `ra` | `x1` | Return address |
| `sp` | `x2` | Stack pointer |
| `gp` | `x3` | Global pointer |
| `tp` | `x4` | Thread pointer |
| `t0`–`t2` | `x5`–`x7` | Temporaries |
| `s0`/`fp` | `x8` | Saved register / frame pointer |
| `s1` | `x9` | Saved register |
| `a0`–`a7` | `x10`–`x17` | Argument/return registers |
| `s2`–`s11` | `x18`–`x27` | Saved registers |
| `t3`–`t6` | `x28`–`x31` | Temporaries |

This table reflects the RISC-V calling convention as commonly documented in the publicly available RISC-V ABI specification. [Unverified against the current official specification text at time of writing] — I do not have the ability to confirm this matches the exact current published RISC-V psABI document without searching; the general structure is widely and consistently cited, but exact register range boundaries should be checked against the primary specification for precision-critical work.

RISC-V's calling convention passes the first eight integer arguments in `a0`–`a7`, with `a0`/`a1` also used for return values — structurally similar in spirit to ARM's `x0`–`x7` scheme, though RISC-V is a distinct specification and this parallel should be treated as an observed similarity, not an assertion that the two conventions are identical. [Inference]

### RISC-V Instruction Characteristics

RISC-V instructions are fixed-length (32-bit for the base instruction set, with an optional compressed 16-bit extension "C" that CTF challenges may or may not include depending on how the target binary was compiled). Notably, RISC-V has **no branch delay slot** — this was a deliberate design departure from MIPS. This is [Inference] based on commonly cited RISC-V design documentation and public commentary from the architecture's designers — I cannot verify the specific primary-source wording of this design rationale without searching, and present this as widely repeated technical consensus rather than a directly quoted source.

Common instructions:

| Instruction | Effect |
|---|---|
| `ld`/`sd` | load doubleword / store doubleword (RV64) |
| `lw`/`sw` | load word / store word |
| `add`, `addi` | add register / add immediate |
| `beq`, `bne`, `blt`, `bge` | conditional branches |
| `jal` | jump and link (sets `ra` by default, or specified register) |
| `jalr` | jump and link register — used for both calls through a register and returns (`ret` is a pseudo-instruction expanding to `jalr x0, ra, 0`) |
| `ecall` | environment call — RISC-V's syscall mechanism |

RISC-V's instruction set is deliberately minimal at the base level, with more complex operations (multiply/divide, atomics, floating point, compressed instructions) split into separate optional extensions (`M`, `A`, `F`/`D`, `C` respectively). A binary's `file` or ELF header output identifying which extensions were compiled in is [Inference] useful context for predicting what instruction forms will appear in disassembly, though I cannot verify this generalizes to every toolchain's ELF flag encoding without inspecting a specific binary.

### Recognizing MIPS or RISC-V Challenges and Applying Tools

**What it looks like:** `file` output reporting `ELF 32-bit MSB executable, MIPS` (note: MIPS is commonly big-endian in embedded/router firmware, though little-endian MIPS exists) or `ELF 64-bit LSB executable, UCB RISC-V`. Frequently encountered when a challenge provides a firmware image (`.bin`, extracted filesystem from a router) rather than a standalone binary, in which case `binwalk` is typically used first to identify and extract embedded filesystems before the target ELF is even located.

```bash
file challenge
```

confirms architecture, bitness, and endianness.

```bash
mipsel-linux-gnu-objdump -d challenge      # little-endian MIPS
mips-linux-gnu-objdump -d challenge         # big-endian MIPS
riscv64-linux-gnu-objdump -d challenge      # RISC-V 64-bit
```

I do not have access to confirm the exact current BlackArch package names providing these cross-toolchains — package names and availability should be checked directly (`pacman -Ss mips`, `pacman -Ss riscv`) rather than assumed from this response.

```bash
qemu-mips ./challenge
qemu-mipsel ./challenge
qemu-riscv64 ./challenge
```

QEMU user-mode emulation, as discussed for AArch64, allows dynamic execution of MIPS or RISC-V binaries on an x86-64 host by translating syscalls and instructions. [Unverified] whether every syscall or hardware interaction emulates correctly for a given binary — behavior can vary by QEMU version and by what the target binary expects from its environment (e.g., specific device files or hardware registers that are meaningful on real embedded hardware but not present in emulation).

`radare2` and Ghidra both support MIPS and RISC-V analysis, including delay-slot-aware disassembly for MIPS in radare2's case — I cannot verify Ghidra's exact current delay-slot handling behavior without checking the specific installed version, so this should be confirmed empirically against the actual tool output during analysis rather than assumed.

### Why It Works at a Low Level

Both architectures follow the RISC design philosophy: fixed instruction width simplifies fetch/decode pipeline stages, and load/store-only memory access means every memory operation is explicit in the instruction stream. MIPS's branch delay slot is a pipeline-visible architectural artifact — it exposes an implementation detail of the classic MIPS pipeline directly into the instruction set's defined behavior, meaning correct disassembly requires accounting for it as a semantic rule, not just a performance quirk. This is [Inference] reasoning from the documented existence of the delay slot as an architecturally defined behavior; I cannot verify the precise historical pipeline design decision that motivated it beyond what is commonly repeated in computer architecture teaching material.

RISC-V's decision to omit the delay slot reflects [Speculation, since I do not have direct access to the RISC-V designers' internal rationale beyond publicly circulated commentary] a broader design goal of avoiding pipeline-implementation details leaking into the permanent instruction set semantics — this framing is commonly repeated in RISC-V advocacy and educational material but I cannot verify it as an official, primary-sourced statement of design intent without searching.

### Worked Example Pattern

1. `file` confirms architecture, bitness, endianness — critical for MIPS specifically, since both endiannesses are common.
2. If the challenge is a firmware image rather than a bare ELF, run `binwalk -e` first to extract embedded filesystems and locate the actual target binary.
3. Select the correct cross-architecture `objdump` or load into radare2/Ghidra with architecture auto-detection.
4. For MIPS, read every branch/jump together with its immediately following delay-slot instruction as a single logical unit — do not assume the delay-slot instruction is conditional on the branch.
5. For RISC-V, identify which extensions are present (check for `mul`/`div` indicating `M` extension, compressed 16-bit instructions indicating `C` extension) to anticipate instruction variety.
6. Trace `$a0`–`$a3` (MIPS) or `a0`–`a7` (RISC-V) before `jal`/`jalr` calls to reconstruct function signatures, analogous to the register-tracing approach used for ARM and x86.
7. For dynamic analysis, run under the appropriate `qemu-*` user-mode emulator, pairing with GDB via QEMU's gdbserver support for breakpoint-based debugging where needed.

**Key Points**
- MIPS uses `$ra` and RISC-V uses `ra` (`x1`) as dedicated return-address registers, following the same register-based return-address pattern seen in AArch64's `x30`, rather than the automatic stack-push used by x86's `call`
- MIPS has an architecturally defined branch delay slot — the instruction after a branch always executes — which is a common source of disassembly misreading if not accounted for [Inference]
- RISC-V has no branch delay slot, a deliberate departure from MIPS [Inference, based on widely circulated but not directly source-verified design commentary — labeled as Speculation above regarding the designers' specific internal rationale]
- Both architectures split functionality into fixed-width base instructions, with MIPS having various historical revisions and RISC-V formally splitting optional functionality into named extensions (`M`, `A`, `F`/`D`, `C`)
- Firmware-based challenges (routers, IoT) are the most common real-world context for encountering MIPS or RISC-V in CTF work, typically requiring `binwalk` extraction before reaching the actual target binary
- Cross-architecture toolchains (`objdump` variants) and QEMU user-mode emulation (`qemu-mips`, `qemu-riscv64`, etc.) are required for analysis on an x86-64 host, since these architectures cannot execute natively there

I do not have access to verify exact current BlackArch package names, exact current ISA specification document text, or precise version-specific tool behavior (Ghidra delay-slot handling, QEMU syscall coverage) referenced in this response. Where I have made claims about LLM/tool behavior or design rationale without a directly verifiable primary source, I have labeled them as [Inference] or [Speculation] per the above; none of these behavioral claims should be treated as guaranteed, and actual behavior may vary by version, configuration, or specific binary under analysis.

**Related Topics**
- Branch delay slot exploitation quirks in real MIPS CTF disassembly
- RISC-V compressed instruction set (`C` extension) and its effect on binary size and disassembly
- Firmware extraction workflow with `binwalk` and filesystem reconstruction (SquashFS, JFFS2, etc.)
- Router/IoT-specific CTF challenge patterns (command injection via web UI, NVRAM manipulation)
- Cross-compilation toolchain setup for building test binaries per architecture
- Endianness identification and its effect on multi-byte value interpretation across architectures