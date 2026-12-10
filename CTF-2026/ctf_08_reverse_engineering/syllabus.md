## Table of Contents: CTF 08 — Reverse Engineering

### Pretraining: Bytes, Bits, Integers and a Solver You Can Write

- Bytes, Hex and ASCII by Hand
- Bitwise Operations and the XOR Involution
- Fixed-Width Integers and Little-Endian Layout
- Reading a Small C Program: Strings, Pointers, argv
- Writing a Byte-Level Solver in Python, Unaided

### First Contact: Identify, Interrogate, Triage

- Build-Your-Own Target: gcc, ELF and Exit Status
- Artifact Identification: file, hashes and the Triage Fork
- strings, ltrace and strace: Black-Box Interrogation
- Sections, Symbols and Where Constants Live

### The Debugger as Microscope: Operating the Machine

- gdb Mechanics: Break, Run, Step, Inspect
- Examining Memory: x/ Formats, Endianness and the Load Base
- An Instruction Is Bytes: rip, Opcodes and Disassembly as Lookup

### Reading x86-64 as State Transitions

- Data Movement: mov, movzx, lea and Memory Operands
- Arithmetic, Bitwise Instructions and the Flags They Set
- Compare, Branch and the Loop Back-Edge

### Stack, Calls and Calling Convention — Derived from a Live Trace

- push, pop, call, ret: Watching the Return Address Move
- Frames: Prologue, Epilogue and Locals at Negative Offsets
- System V AMD64 Calling Convention: Who Holds the Arguments
- Tracing a Complete Flag Check from Input to Verdict

### Static Analysis: The Disassembler and Decompiler as Accelerators

- Ghidra Orientation: Import, Analyse, Navigate
- Finding main in a Stripped Binary
- Backward Slicing from the Failure String
- Decompiler as Hypothesis Generator: Where It Lies

### Dynamic Analysis Toolkit: Watch, Patch, Script

- Targeted Breakpoints and Watchpoints
- Bypass vs Understanding: Patching and Hooking
- Scripted Debugging and the Instruction-Count Oracle
- Anti-Debugging Encounters: ptrace Self-Checks and Timing

### Recovering Check Logic and Reimplementing It

- Transform-Then-Compare Checks: Invert the Per-Byte Transform
- Position-Dependent Transforms, Accumulators and Permutations
- Constraint Solving with z3: Declare, Don't Derive
- Reimplement and Differential-Test the Check

### Hostile and Non-Native Targets: Packers, Runtime Decoding, Bytecode, VMs

- Packed Binaries: Recognise, Unpack, Dump
- Runtime-Decoded Secrets: Break After the Decode
- Bytecode Targets: Python, Java and .NET Under the Same Triage
- Control-Flow Obfuscation and a Toy Custom VM

### Capstone: The Unseen Binary Under a Clock

- The RE Triage Protocol and Timebox Rules
- Guided Capstone: Full Pipeline on a Retired Binary
- Unaided Cold-Start on an Unseen Binary
- Spiral Audit: Re-Derive the Stack and Calling Convention Unaided
