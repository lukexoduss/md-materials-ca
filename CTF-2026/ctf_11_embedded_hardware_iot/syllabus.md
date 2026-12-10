## Table of Contents: CTF 11 — Embedded, Hardware & IoT

### Pretraining — The Operated Binary & Memory Model

- The Operated Call Stack
- Reading Disassembly Without Writing It
- Binary Blob Literacy — Hex, Endianness, Magic Bytes
- Orienting Tools on Unknown Blobs

### Embedded Systems Orientation & Threat Model

- MCU vs CPU vs SoC
- The Embedded Attack Surface Map
- Firmware vs Software — What a Blob Actually Contains

### Architecture Identification

- Why Architecture Comes First
- ARM Signature Recognition at the Recognition Level
- MIPS Signature Recognition + the Byte-Order Trap
- Architecture ID Procedure, End-to-End

### Firmware Acquisition & Filesystem Extraction

- Where Firmware Comes From
- Carving Partitions from a Concatenated Blob
- SquashFS / JFFS2 / CramFS — Reading an Embedded Filesystem
- Full Extraction Procedure on a Real Image, Failure Included

### Boot Chain Analysis

- The Boot Chain as a Trust/Control Handoff
- Reading a U-Boot Console Log
- Interrupting Boot to Gain a Root Shell
- When the Boot Chain Fights Back — Secure Boot & Locked Consoles

### UART & JTAG Hardware Access

- Finding UART Without Hardware
- Baud Rate & Framing — Getting Readable Text
- JTAG/SWD Without a Board — the Renode Emulation Path
- Hardware-Access Decision Procedure

### Emulation Strategies

- Why Emulate At All
- User-Mode Emulation with QEMU
- System-Mode Emulation & NVRAM Faking with Firmadyne
- Static vs Emulation vs Hardware — The Decision, Stated

### Finding the Exploitable Surface

- Enumerating Network-Facing Services in an Extracted Rootfs
- Cross-Architecture Vulnerability Discovery — the Operated Stack on MIPS
- Known-CVE Pattern Matching on Router Services
- Surface Triage Under a Timebox

### Capstone — Full Pipeline Decision Synthesis

- End-to-End Walkthrough, Part 1 — ID to Extraction
- End-to-End Walkthrough, Part 2 — Boot/Hardware Decision
- End-to-End Walkthrough, Part 3 — Emulate and Find the Surface
- The Unaided Decision — Final Synthesis
