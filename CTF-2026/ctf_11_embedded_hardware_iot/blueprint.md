# Course Blueprint: CTF 11 — Embedded, Hardware & IoT

- **Expertise Level:** `novice`
- **Learning Goal:** Given a firmware blob or a physical device description, identify the architecture and boot chain, extract the filesystem, find the exploitable surface, and choose between static analysis, emulation, or hardware access with a stated reason — unaided.
- **Assumed Prerequisites:** CTF 08 RE workflow: static vs dynamic analysis triage framing, basic disassembler usage (objdump/Ghidra) on x86 ELF binaries, ELF header literacy and basic use of `file`/`strings` on standard executables, Systems vocabulary: CAP theorem, consistency models, quorums, leader election, replication, Storage engine internals: B-tree vs LSM, write-ahead logging, query planning, Async failure handling: backpressure, idempotency, retries, queues, Network layering: packets vs streams, DNS resolution, TLS as identity + confidentiality, Relational modelling and SQL semantics: joins, indexes, normalisation, migrations, Containerisation and deployment: images, logs, stack-trace triage, General algorithmic complexity intuition; divide-and-conquer; recognising dynamic programming
- **Detected Pre-Training Gaps:** Operated OS process/memory model: stack frames, return addresses, and calling conventions as traceable, manipulable objects rather than named concepts, Recognition-level disassembly reading (control-flow instructions, call/return patterns) independent of writing assembly, Raw binary blob literacy: magic bytes, endianness, hex/binary/decimal conversion outside the familiar ELF-container case, Command-line triage tool orientation (`file`, `strings`, `binwalk` signature scanning) on unlabeled, non-ELF blobs

## Learner Baseline

Target Expertise Level: novice
General Background: Computer Science student and software engineer (2-5 years hands-on: async HTTP services, relational schema design and SQL, containerisation/deployment). Broad conceptual map — distributed systems, storage-engine internals, network layering — plus reading-level literacy in economics, accounting, political science, and history. Procedural layer is thin: I can follow and audit expert reasoning, but I cannot write code, derive formulas, or carry a formal proof unaided, because school mathematics and science were studied passively rather than from my own initiative. Treat me as a well-read novice rebuilding production ability from worked examples; do not mistake fluency for mastery. For adversarial security specifically: I have no competitive-CTF history, no debugger or disassembler fluency, and no operated memory model — I can name paging and stack frames but have never traced a return address, found an offset, or written shellcode.
Topic-Specific Background: Assumes CTF 08 (RE workflow). No firmware, MCU, UART/JTAG, or ARM/MIPS exposure.
Preferred Notation: No single preference — choose what the content demands: Python for runnable systems examples, shell transcripts for tooling, pseudocode for algorithms, LaTeX ($...$ / $$...$$) for derivations, SQL for data models. For security units prefer exact commands with observed output over prose.
Known Foundations: Systems vocabulary: CAP, consistency models, quorums, leader election, replication, Storage engine internals: B-tree vs LSM, write-ahead logging, query planning, Async failure handling: backpressure, idempotency, retries, queues, Network layering: packets vs streams, DNS resolution, TLS as identity + confidentiality, Algorithmic complexity intuition; divide-and-conquer; recognising dynamic programming, Relational modelling and SQL semantics: joins, indexes, normalisation, migrations, Containerisation and deployment: images, logs, stack-trace triage, HTTP request/response, cookies, headers, status codes; CRUD app authoring, Reading-level literacy in economics, accounting, political science, and history
Do NOT Assume (teach from scratch if needed): Syntax-level code recall — I audit code but cannot write it unaided; make me produce it, never assume it, Manual derivation of formulas, Algebraic manipulation beyond rearranging a single equation, Calculus as an active tool (limits, derivatives, integrals), Probability and statistics formalism (distributions, estimators, hypothesis tests), Formal proof technique and abstraction hierarchies, Tutorial-style step-following that never requires unaided production, The OS process and memory model as an OPERATED model: stack frames, return addresses, calling conventions, syscalls as executable objects. I can name them; I have never traced or manipulated them. Re-derive from a concrete binary trace before relying on any of it., Assembly or instruction-set fluency of any kind, C-level pointer debugging (gdb, core dumps, `valgrind`), Filesystem, disk-image, or memory-image internals, Command-line forensics/RE tool fluency (Volatility, tshark, Ghidra, pwndbg), Offensive-web methodology (I have built apps, never exploited them), Firmware, MCU, UART/JTAG, or ARM/MIPS exposure, Any competitive-CTF mechanics: jeopardy scoring, flag format, triage, timeboxing, Review by re-reading. A prerequisite is 'refreshed' only when I have re-derived it from a concrete artifact and passed an unassisted production check. Passive re-reading of something I can already follow produces recall fluency, not storage strength.
Domain [Embedded Firmware | novice]: known=none specified (No firmware, MCU, UART/JTAG, or ARM/MIPS exposure. Every hardware step needs a free path.)

## Prerequisite Flow

```mermaid
flowchart TD
    ch00_it01["ch00.it01: The Operated Call Stack"]
    ch00_it02["ch00.it02: Reading Disassembly Without Writing It"]
    ch00_it01 --> ch00_it02
    ch00_it03["ch00.it03: Binary Blob Literacy — Hex, Endianness, Magic Bytes"]
    ch00_it04["ch00.it04: Orienting Tools on Unknown Blobs"]
    ch00_it03 --> ch00_it04
    ch01_it01["ch01.it01: MCU vs CPU vs SoC"]
    ch01_it02["ch01.it02: The Embedded Attack Surface Map"]
    ch01_it01 --> ch01_it02
    ch01_it03["ch01.it03: Firmware vs Software — What a Blob Actually Contains"]
    ch01_it01 --> ch01_it03
    ch02_it01["ch02.it01: Why Architecture Comes First"]
    ch01_it03 --> ch02_it01
    ch00_it04 --> ch02_it01
    ch02_it02["ch02.it02: ARM Signature Recognition at the Recognition Level"]
    ch00_it02 --> ch02_it02
    ch02_it01 --> ch02_it02
    ch02_it03["ch02.it03: MIPS Signature Recognition + the Byte-Order Trap"]
    ch00_it03 --> ch02_it03
    ch02_it02 --> ch02_it03
    ch02_it04["ch02.it04: Architecture ID Procedure, End-to-End"]
    ch02_it01 --> ch02_it04
    ch02_it02 --> ch02_it04
    ch02_it03 --> ch02_it04
    ch03_it01["ch03.it01: Where Firmware Comes From"]
    ch01_it02 --> ch03_it01
    ch03_it02["ch03.it02: Carving Partitions from a Concatenated Blob"]
    ch02_it04 --> ch03_it02
    ch00_it03 --> ch03_it02
    ch03_it03["ch03.it03: SquashFS / JFFS2 / CramFS — Reading an Embedded Filesystem"]
    ch03_it02 --> ch03_it03
    ch03_it04["ch03.it04: Full Extraction Procedure on a Real Image, Failure Included"]
    ch03_it02 --> ch03_it04
    ch03_it03 --> ch03_it04
    ch04_it01["ch04.it01: The Boot Chain as a Trust/Control Handoff"]
    ch01_it03 --> ch04_it01
    ch04_it02["ch04.it02: Reading a U-Boot Console Log"]
    ch04_it01 --> ch04_it02
    ch00_it04 --> ch04_it02
    ch04_it03["ch04.it03: Interrupting Boot to Gain a Root Shell"]
    ch04_it02 --> ch04_it03
    ch04_it04["ch04.it04: When the Boot Chain Fights Back — Secure Boot & Locked Consoles"]
    ch04_it03 --> ch04_it04
    ch05_it01["ch05.it01: Finding UART Without Hardware"]
    ch01_it02 --> ch05_it01
    ch05_it02["ch05.it02: Baud Rate & Framing — Getting Readable Text"]
    ch05_it01 --> ch05_it02
    ch05_it03["ch05.it03: JTAG/SWD Without a Board — the Renode Emulation Path"]
    ch05_it01 --> ch05_it03
    ch00_it01 --> ch05_it03
    ch05_it04["ch05.it04: Hardware-Access Decision Procedure"]
    ch05_it02 --> ch05_it04
    ch05_it03 --> ch05_it04
    ch04_it04 --> ch05_it04
    ch06_it01["ch06.it01: Why Emulate At All"]
    ch02_it04 --> ch06_it01
    ch03_it04 --> ch06_it01
    ch06_it02["ch06.it02: User-Mode Emulation with QEMU"]
    ch06_it01 --> ch06_it02
    ch02_it03 --> ch06_it02
    ch06_it03["ch06.it03: System-Mode Emulation & NVRAM Faking with Firmadyne"]
    ch06_it02 --> ch06_it03
    ch04_it01 --> ch06_it03
    ch06_it04["ch06.it04: Static vs Emulation vs Hardware — The Decision, Stated"]
    ch06_it03 --> ch06_it04
    ch05_it04 --> ch06_it04
    ch03_it04 --> ch06_it04
    ch07_it01["ch07.it01: Enumerating Network-Facing Services in an Extracted Rootfs"]
    ch03_it04 --> ch07_it01
    ch07_it02["ch07.it02: Cross-Architecture Vulnerability Discovery — the Operated Stack on MIPS"]
    ch00_it01 --> ch07_it02
    ch02_it03 --> ch07_it02
    ch06_it02 --> ch07_it02
    ch07_it03["ch07.it03: Known-CVE Pattern Matching on Router Services"]
    ch07_it01 --> ch07_it03
    ch07_it02 --> ch07_it03
    ch07_it04["ch07.it04: Surface Triage Under a Timebox"]
    ch07_it03 --> ch07_it04
    ch08_it01["ch08.it01: End-to-End Walkthrough, Part 1 — ID to Extraction"]
    ch02_it04 --> ch08_it01
    ch03_it04 --> ch08_it01
    ch08_it02["ch08.it02: End-to-End Walkthrough, Part 2 — Boot/Hardware Decision"]
    ch08_it01 --> ch08_it02
    ch05_it04 --> ch08_it02
    ch08_it03["ch08.it03: End-to-End Walkthrough, Part 3 — Emulate and Find the Surface"]
    ch08_it02 --> ch08_it03
    ch06_it04 --> ch08_it03
    ch07_it04 --> ch08_it03
    ch08_it04["ch08.it04: The Unaided Decision — Final Synthesis"]
    ch08_it01 --> ch08_it04
    ch08_it02 --> ch08_it04
    ch08_it03 --> ch08_it04
```

## Chapter 0: Pretraining — The Operated Binary & Memory Model *(Pre-Training)*

Refresh the operated binary/memory model and raw-blob literacy you can name but have never traced, so ARM/MIPS and firmware work later has a grounded base to extend.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch00.it01` | The Operated Call Stack | `procedural` | Stack frame, Return address, Calling convention | - | Local variables and the return address occupy unrelated memory regions, so overwriting one can't reach the other; Arguments and return addresses are always pushed onto the stack regardless of calling convention |
| `ch00.it02` | Reading Disassembly Without Writing It | `procedural` | Instruction categories (mov/cmp/call/ret/jcc), Control-flow vs data-movement instructions, Recognition-level disassembly reading | ch00.it01 | Disassembly listings execute strictly top-to-bottom like source code, with no branching |
| `ch00.it03` | Binary Blob Literacy — Hex, Endianness, Magic Bytes | `mixed` | Magic bytes / file signatures, Endianness (big vs little), Hex/binary/decimal conversion | - | Endianness only matters for network protocol bytes, not for files sitting on disk |
| `ch00.it04` | Orienting Tools on Unknown Blobs | `procedural` | Signature-based identification, Entropy as a randomness signal, Tool-triage ordering (`file` → `strings` → `binwalk -B`) | ch00.it03 | If `file` can't identify a blob, the blob must be corrupted |

## Chapter 1: Embedded Systems Orientation & Threat Model

Reframe 'computer' away from server/container assumptions to embedded reality: what a device's main chip actually is and where an attacker can touch it.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch01.it01` | MCU vs CPU vs SoC | `conceptual` | Microcontroller (MCU) vs general-purpose CPU, System-on-Chip (SoC), Memory-mapped I/O vs syscall-mediated I/O | - | A 'computer inside a device' always runs a Linux kernel like a server, so there's always a filesystem to extract |
| `ch01.it02` | The Embedded Attack Surface Map | `conceptual` | Attack surface categories (physical / network / update-channel), Access-cost ranking | ch01.it01 | The firmware blob is the only attack surface; physical pins don't count in a 'software' challenge |
| `ch01.it03` | Firmware vs Software — What a Blob Actually Contains | `conceptual` | Firmware image as a coarse multi-partition bundle, Partition concept (bootloader+kernel+rootfs+config), 'Blob' as a container-of-containers | ch01.it01 | A firmware .bin file is analogous to one compiled program, the way a container image holds one app |

## Chapter 2: Architecture Identification

Before any tool can be trusted, pin down which instruction-set architecture you're holding and why that choice gates everything downstream.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch02.it01` | Why Architecture Comes First | `conceptual` | Architecture-dependent toolchain selection, Autodetection failure modes on headerless blobs | ch01.it03, ch00.it04 | Disassemblers always autodetect architecture correctly, so manual ID can be skipped |
| `ch02.it02` | ARM Signature Recognition at the Recognition Level | `procedural` | ARM calling convention basics (LR register, BL/BX), Thumb vs ARM instruction mode (name-level) | ch00.it02, ch02.it01 | ARM pushes a return address onto the stack exactly the way x86's `call` does |
| `ch02.it03` | MIPS Signature Recognition + the Byte-Order Trap | `procedural` | MIPS register convention ($ra, $sp), MIPS endianness variants (mips vs mipsel) | ch00.it03, ch02.it02 | All MIPS-based routers share one endianness, so a hardcoded machine type is safe |
| `ch02.it04` | Architecture ID Procedure, End-to-End | `procedural` | Chained ID procedure (binwalk entropy scan → `file` → opcode-frequency heuristic), Entropy-ambiguity interpretation (compression vs encryption) | ch02.it01, ch02.it02, ch02.it03 | High entropy always means encryption, never compression |

## Chapter 3: Firmware Acquisition & Filesystem Extraction

Turn one concatenated firmware blob into a mounted, readable root filesystem — and recognize when the standard tool chain lies to you.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch03.it01` | Where Firmware Comes From | `conceptual` | Acquisition channels (vendor portal vs flash dump vs update-traffic capture), Cost-ranked acquisition triage | ch01.it02 | You always need to desolder the flash chip to get the firmware |
| `ch03.it02` | Carving Partitions from a Concatenated Blob | `procedural` | Signature-based carving, Offset arithmetic, Partition boundary identification | ch02.it04, ch00.it03 | binwalk's `--extract` always fully and correctly unpacks everything automatically |
| `ch03.it03` | SquashFS / JFFS2 / CramFS — Reading an Embedded Filesystem | `mixed` | SquashFS layout, JFFS2/flash-oriented filesystem constraints, Read-only root + compression-in-place vs familiar ext4/relational storage | ch03.it02 | These are just zip files with a different name, so any unzip tool should work |
| `ch03.it04` | Full Extraction Procedure on a Real Image, Failure Included | `procedural` | End-to-end binwalk -e extraction procedure, Magic-byte patch workaround for nonstandard headers | ch03.it02, ch03.it03 | An extraction failure means the image is corrupted or not really firmware |

## Chapter 4: Boot Chain Analysis

Trace the handoff from power-on to a running kernel so you know which stage to interrupt, and when that door is deliberately locked.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch04.it01` | The Boot Chain as a Trust/Control Handoff | `conceptual` | Boot stage handoff (ROM → SPL → U-Boot → kernel → init), U-Boot's role as second-stage bootloader, Trust/control chain framing | ch01.it03 | The kernel is the first thing that runs at power-on |
| `ch04.it02` | Reading a U-Boot Console Log | `procedural` | U-Boot console syntax, Autoboot countdown, Environment variables (bootargs/bootcmd) | ch04.it01, ch00.it04 | The UART console is read-only telemetry, not an interactive shell |
| `ch04.it03` | Interrupting Boot to Gain a Root Shell | `procedural` | Boot-interrupt procedure, bootargs manipulation (init=/bin/sh) to bypass login | ch04.it02 | Interrupting the bootloader alone, with any keystroke, is sufficient to get a shell |
| `ch04.it04` | When the Boot Chain Fights Back — Secure Boot & Locked Consoles | `conceptual` | Secure boot signature verification, Console lockout as a defensive measure, Stop-and-retriage condition | ch04.it03 | Secure boot only protects the kernel image, not the bootloader's own console access |

## Chapter 5: UART & JTAG Hardware Access

Reach a device's physical debug interfaces without owning hardware, and know when touching hardware isn't worth the risk.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch05.it01` | Finding UART Without Hardware | `mixed` | UART pin roles (TX/RX/GND/VCC), Voltage-level hazard (3.3V vs 5V), Continuity-testing method | ch01.it02 | All embedded UART runs at classic RS-232 levels (5V/12V), so any adapter works |
| `ch05.it02` | Baud Rate & Framing — Getting Readable Text | `procedural` | Baud rate, Garbage-output-as-mismatch heuristic, Common baud-rate ladder (9600/38400/57600/115200) | ch05.it01 | Garbled UART output means the wiring or the device itself is broken |
| `ch05.it03` | JTAG/SWD Without a Board — the Renode Emulation Path | `procedural` | JTAG/SWD debug access, OpenOCD's role as the real-hardware bridge, GDB-stub attach for register/memory read-write | ch05.it01, ch00.it01 | JTAG is just another serial console, functionally the same as UART |
| `ch05.it04` | Hardware-Access Decision Procedure | `conceptual` | Cost/risk/timebox decision framework, Bricking risk as a stop condition | ch05.it02, ch05.it03, ch04.it04 | More invasive access (JTAG) is always strictly better than less invasive access or staying blob-only |

## Chapter 6: Emulation Strategies

Decide when a static blob must be run to reveal its real behavior, and run it cheaply before reaching for real silicon.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch06.it01` | Why Emulate At All | `conceptual` | Runtime-dependent behavior, Hardware/NVRAM stub problem | ch02.it04, ch03.it04 | Static analysis alone is always sufficient once you have the binary |
| `ch06.it02` | User-Mode Emulation with QEMU | `procedural` | qemu-user mode, chroot-based execution of an extracted rootfs binary, Library/interpreter path matching | ch06.it01, ch02.it03 | qemu-user mode fully emulates the device, including its network stack and NVRAM state |
| `ch06.it03` | System-Mode Emulation & NVRAM Faking with Firmadyne | `procedural` | qemu-system-mode full-image boot, NVRAM shim/fake library technique, Emulated network bring-up | ch06.it02, ch04.it01 | System-mode emulation requires modeling the exact physical SoC's silicon to work at all |
| `ch06.it04` | Static vs Emulation vs Hardware — The Decision, Stated | `mixed` | Three-way triage framework (static/emulate/hardware), Stated-reason decision production | ch06.it03, ch05.it04, ch03.it04 | One route (e.g. 'always emulate') is the generally best choice regardless of the target's specific constraints |

## Chapter 7: Finding the Exploitable Surface

Convert a booted or statically-read rootfs into a ranked list of concrete, time-boxed exploit candidates.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch07.it01` | Enumerating Network-Facing Services in an Extracted Rootfs | `procedural` | Init-script reading (/etc/init.d, rcS), Service enumeration, BusyBox applet model (httpd/telnetd as applets) | ch03.it04 | Live enumeration (ps/netstat on a running system) is the only way to find which services run |
| `ch07.it02` | Cross-Architecture Vulnerability Discovery — the Operated Stack on MIPS | `procedural` | gdb-multiarch usage, Cross-architecture breakpointing, Offset-to-return-address on MIPS ($ra vs stack-spilled copy) | ch00.it01, ch02.it03, ch06.it02 | The x86 technique of finding the saved-return-address offset on the stack transfers unchanged to MIPS |
| `ch07.it03` | Known-CVE Pattern Matching on Router Services | `mixed` | Command-injection pattern recognition (unsanitized system()/popen() call sites), Version-drift confirmation before claiming a bug | ch07.it01, ch07.it02 | Finding a CVE number that matches the device model means the vulnerability is confirmed present |
| `ch07.it04` | Surface Triage Under a Timebox | `conceptual` | Ranked exploitability hypothesis list, Explicit rejection-with-reasoning | ch07.it03 | The service on the lowest/most familiar port (e.g. telnet/23) is always the highest-value target |

## Chapter 8: Capstone — Full Pipeline Decision Synthesis

Run the entire identify→extract→decide→exploit pipeline unaided on a device you've never seen, revising earlier calls as new evidence arrives.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch08.it01` | End-to-End Walkthrough, Part 1 — ID to Extraction | `procedural` | Pipeline reproduction under a timebox, Generalization to a novel real target | ch02.it04, ch03.it04 | Once extraction succeeds, the hard part of the challenge is over |
| `ch08.it02` | End-to-End Walkthrough, Part 2 — Boot/Hardware Decision | `mixed` | Mid-pipeline decision revision, Evidence-triggered re-planning | ch08.it01, ch05.it04 | The static/emulation/hardware decision is made once at the start and never revisited |
| `ch08.it03` | End-to-End Walkthrough, Part 3 — Emulate and Find the Surface | `procedural` | Scope-of-validity for a successful emulation, Concrete candidate-vulnerability landing | ch08.it02, ch06.it04, ch07.it04 | A clean emulated boot means the device is now fully represented, including physical sensors/actuators |
| `ch08.it04` | The Unaided Decision — Final Synthesis | `mixed` | Integrated four-part decision synthesis (architecture, boot stage, extraction plan, access-method + reason), Adaptive, non-fixed pipeline ordering | ch08.it01, ch08.it02, ch08.it03 | There is one universally correct pipeline order (always ID → extract → boot → exploit), rather than an order that adapts to incoming evidence |
