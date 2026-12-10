## Why Architecture Comes First

### Advance Organizer

**Where this sits.** Chapter 1 taught that a firmware blob is a "container of containers" (ch01.it03). Chapter 0 gave you the first-look ladder `file` → `strings` → `binwalk -B` (ch00.it04). Those tools answer "what kind of file is this?" None of them answers "which CPU does this code run on?" This unit is about that gap.

**The problem it solves.** Machine code is just numbers, and the same numbers mean different instructions on different CPUs. Every downstream tool needs to be told which CPU's "dictionary" to use. That includes the disassembler, debugger, emulator, and the compiler you would use to build a patch. Pick the wrong dictionary and you get output that looks like analysis but isn't.

**Terms, pre-trained.**

- **Architecture (instruction set):** the dictionary that maps byte patterns to CPU operations. x86-64, ARM, and MIPS are three different dictionaries.
- **Headerless blob:** bytes with no ELF-style header at the front, so nothing inside the file says which CPU it targets.
- **Autodetection:** a tool either reads a label (a header field) or guesses from the content.
- **Toolchain:** the set of programs (disassembler, emulator, compiler) that must all agree on the architecture.

**Unit budget (novice).** About 60 minutes: worked example 20, device-marking lookup 10, faded practice 10, exit check 15.

**Scope.** The ARM and MIPS recognition skills come in later units. Here we use x86-64, which you already read in CTF 08, so you can study the *failure mechanism* without also fighting an unfamiliar instruction set.

---

### Entry Prediction

> [!question] Commit before you read on  
> You have 82,370 bytes of real x86-64 machine code with every header cut off. You run `file` on it, then ask `objdump` to disassemble it as a raw binary. Write down what you expect from each tool, and whether you think the disassembly will be obviously broken or quietly plausible.

> [!check]- Answer & Why  
> `file` prints only `data`, because it matches labels (magic bytes) and there is none. `objdump` refuses outright when told nothing, with `can't disassemble for architecture UNKNOWN!`. Once you supply *any* x86 variant it produces clean-looking output, and that is the dangerous case. Most learners predict "garbage" for a wrong guess, but x86 decodes almost any bytes into something, so wrong guesses fail quietly. The rest of the unit shows the evidence.

---

### Intuition to Formalism (Concreteness Fading)

**Concrete: the experiment.** *Authoring choice, stated openly:* later units use real firmware from archived challenges. Here I need a controlled blob whose true architecture I know, so I take a real, publicly archived executable and cut off its label. That isolates the one variable we care about.

**Artifact:** `/bin/ls` from the Ubuntu package `coreutils 9.4-3ubuntu6.3` (amd64), available from Ubuntu's public package archive.

**Timebox:** 20 minutes. **Stop and re-triage if:** `dpkg -s coreutils` shows a different version and your byte counts differ. The patterns below should still hold, but do not chase exact numbers.

```bash
# Base image: Ubuntu 24.04.5 LTS container (Debian-family; Debian 12 and Kali use the same apt package names)
# Packages: coreutils 9.4-3ubuntu6.3 (the artifact), binutils 2.42-4ubuntu2.10, file 5.45
# Free tools only; nothing licensed or hardware-gated.
dpkg -s coreutils | grep -E '^(Version|Architecture)'
sha256sum /bin/ls
objcopy -O binary -j .text /bin/ls ls.text.bin    # keep only the machine code; every header is dropped
ls -l ls.text.bin | awk '{print $5, $9}'
file ls.text.bin
objdump -D -b binary ls.text.bin
```

**Output** (observed on Ubuntu 24.04.5; other distros and versions [Unverified]):

```text
Version: 9.4-3ubuntu6.3
Architecture: amd64
2726eb35864608ff34969fbf45ef4afcbba95eefed5ce5653c9c0124c4cd26cf  /bin/ls
82370 ls.text.bin
ls.text.bin: data

ls.text.bin:     file format binary

objdump: can't disassemble for architecture UNKNOWN!
```

**Why each result happened.** `file` found no magic bytes, so it falls back to `data`. `objdump -b binary` means "treat these as raw bytes", and raw bytes carry no CPU label, so the tool stops rather than guess.

Now supply the architecture yourself (`-m` means "machine"), once correctly and once with the 32-bit dictionary:

```bash
objdump -D -b binary -m i386:x86-64 --start-address=0x34 --stop-address=0x50 ls.text.bin | tail -n +8
objdump -D -b binary -m i386        --start-address=0x34 --stop-address=0x50 ls.text.bin | tail -n +8
```

**Representational: the same bytes, two dictionaries** (observed output, condensed):

| Offset | Bytes | Read as x86-64 | Read as 32-bit x86 (`i386`) |
| --- | --- | --- | --- |
| 0x34 | `55` | `push %rbp` | `push %ebp` |
| 0x35 | `48 89 e5` | `mov %rsp,%rbp` | `dec %eax` then `mov %esp,%ebp` |
| 0x38 | `41 57` | `push %r15` | `inc %ecx` then `push %edi` |
| 0x3a | `41 56` | `push %r14` | `inc %ecx` then `push %esi` |
| 0x3c | `41 55` | `push %r13` | `inc %ecx` then `push %ebp` |
| 0x3e | `41 54` | `push %r12` | `inc %ecx` then `push %esp` |
| 0x40 | `53` | `push %rbx` | `push %ebx` |
| 0x41 | `48 81 ec 08 01 00 00` | `sub $0x108,\%rsp` | `dec �x` then `sub $0x108,%esp` |

The left column is a clean **function prologue**. It saves registers onto the stack and then reserves a stack frame, which is the pattern you met in CTF 08. In the right column, `0x48` and `0x41` stop being "extra information" and become standalone 1-byte instructions (`dec`, `inc`).

**Abstract invariant.**

1. Bytes carry no label. The label lives in a header, or in the analyst's head.
2. A tool that "detects" architecture is reading a label or guessing. With no label, the decision moves to you.
3. A decode that raises no errors is not evidence of the right architecture.

---

### First-Principles Mechanism & Misconceptions

**Why labelled files "just work."** In a normal ELF file, the CPU label is two bytes inside the header. In `/bin/ls`, bytes `0x10–0x13` are `03 00 3e 00`. The pair at offset `0x12` is `3e 00`, which is `0x3e` = 62, the registry value for x86-64. So `file` printing "x86-64" is a table lookup, not analysis. Strip the header and the lookup has nothing to read.

**Why wrong guesses fail quietly.** x86 encodes instructions so densely that almost every byte starts a legal instruction. Measured on our blob:

| Decode setting | Instruction lines | Lines containing `(bad)` | Lines that are `inc`/`dec` of a 32-bit register |
| --- | --- | --- | --- |
| `-m i386:x86-64` (correct) | 20,644 | 0 | 0 |
| `-m i386` (wrong) | 29,472 | 31 | 8,963 (about 30%) |

The wrong dictionary produced only 31 invalid lines in 29,472, about 0.1%. Error counts would never have warned you.

```mermaid
flowchart TD
  B[Blob bytes] --> H{Header with a CPU label?}
  H -->|yes| R[Tool reads e_machine]
  R --> T[Toolchain configured automatically]
  H -->|no| N[No label to read]
  N --> X1[Refuse: objdump says architecture UNKNOWN]
  N --> X2[Prompt or assume a default: tool-dependent]
  N --> X3[Neighbour decode: plausible, no error]
  X1 --> E[Analyst supplies the label from evidence]
  X2 --> E
  X3 --> E
  E --> V{Decode looks like compiler output?}
  V -->|yes| T
  V -->|no| S[Try another candidate, or stop and re-triage]
```

**Boundary conditions** (what else can go wrong even when the label is right):

**Right architecture, wrong region.** Decoding the `.rodata` section (constants and strings, 20,847 bytes) as x86-64 gave 820 `(bad)` lines and nonsense such as `int $0xcc`. A real firmware blob mixes code with data, so the correct architecture is necessary but not sufficient. `file` also says `data` for this region, as it does for headerless code.

**Not code at all.** Some bytes are not plain machine code, and a dictionary cannot help them. The deflate-compressed stream below is an example. Telling such cases apart is deferred to later units.

**Fingerprints substitute for the missing label.** Without a header, you read statistical habits of the bytes: the byte histogram and entropy (Established). On our code blob, `0x48` is 5.2% of all bytes, because x86-64 uses it as a prefix meaning "the next instruction works on 64-bit values". `0x00` is 12.9% and `0xff` is 10.0%. [Inference: `0xff` is common because negative relative offsets in calls and jumps start with `ff`.] This is the opcode-frequency idea: each architecture has characteristic common bytes. How to read the other families' fingerprints starts in the next unit.

> [!question] Misconception: Predict → Refute → Repair  
> **Predict.** Someone says: "Ghidra and objdump autodetect the architecture, so I can skip identifying it myself." Using only the evidence above, name two separate ways that claim fails.

> [!check]- Answer & Why  
> **Refute 1 (the tool stops or asks):** `objdump` printed `architecture UNKNOWN`. Ghidra's raw-binary import requires you to choose a language ("Raw Binary" format, then the Language selector; for this blob that is the x86 64-bit little-endian entry) [Unverified: not run in this session; Ghidra is free and open-source]. No label means no autodetection.  
> **Refute 2 (a tool guesses, and the guess is silently wrong):** the 32-bit decode gave 31 bad lines out of 29,472, and 30% of lines were `inc`/`dec` of 32-bit registers interleaved with `push`. Compilers do not emit that stutter. [Inference: the pattern generalizes to other 64-bit x86 code.]  
> **Repair:** autodetection is label-reading. When there is no label, you identify the architecture from evidence, then verify that the decode looks like compiler output.

**Alternatives rejected, and why.**

- *Run Ghidra auto-analysis first.* Rejected, because the raw import forces a language choice anyway, and auto-analysis on the wrong choice produces confident-looking wrong function boundaries.
- *Accept the first decode with no errors.* Rejected, because the 32-bit decode had almost no errors.
- *Buy hardware to dump the chip.* Rejected as a first step, because evidence is cheaper than hardware (access-cost ranking).

---

### Toolchain Selection: Naming the Architecture Once, Everywhere

**Architecture-dependent toolchain selection** means that one decision, the architecture label, has to be entered into every tool separately. They do not share it.

| Tool | Where the architecture goes | Status |
| --- | --- | --- |
| `objdump` | `-m <arch>` (observed: `-m i386:x86-64`) | Observed |
| Ghidra (free) | Language, chosen at raw import | [Unverified: not run here] |
| Emulator | You pick an architecture-named program, e.g. `qemu-system-<arch>` | Naming convention [Unverified here] |
| Cross-compiler (for a patch) | A compiler package named for the target | [Unverified here] |

A stock `objdump` is typically built for its host's architecture only. On Debian and Kali the package `binutils-multiarch` is the usual fix for other families [Unverified: not installed or run here]. If `-m <arch>` is rejected, check this before doubting your identification.

**After the label, choose the access route with a stated reason.** Static analysis comes first when the code is complete and the label is secure, because it is cheapest. Emulation needs an emulator for exactly that architecture plus the hardware it expects. Direct hardware access is last in cost. Choose the cheapest route that still answers your question, and write the reason down.

---

### Physical Route: Reading the Label Off a Device

When you hold a device description instead of a file, the "header" is printed on the chip.

**[FREE / SIMULATED PATH, no purchase needed]** Use public teardown material. The OpenWrt Table of Hardware lists the SoC for many routers, and FCC ID filings often include public internal photos. Find the largest chip's marking in text or photo, then look up its vendor datasheet.

**[REAL HARDWARE PATH, optional]** Unplug the device and open the case. Photograph the largest chip under good light and note its top marking, then search for the datasheet. Do not power the board.

| Marking | Type | Architecture family |
| --- | --- | --- |
| STM32F103C8 | MCU | Arm Cortex-M3 |
| ESP8266EX | MCU-class SoC | Tensilica Xtensa |
| AR9331 | SoC (typically runs Linux) | MIPS 24K |

*From vendor documentation, not verified in this session. Always confirm against the datasheet.*

**Timebox:** 10 minutes. **Stop and re-triage if:** the marking is sanded off, is a house-brand code with no public datasheet, or two sources disagree. Fall back to software evidence from the firmware itself, and do not buy anything.

---

### Contrasting Cases

All values below were observed in the Ubuntu 24.04.5 container.

|  | A: headerless code | B: with header (non-example) | C: deflate stream | D: data region |
| --- | --- | --- | --- | --- |
| Source | `.text` cut from `ls` | `/bin/ls` | `.text` gzipped, 10-byte gzip header dropped | `.rodata` cut from `ls` |
| Size (bytes) | 82,370 | not measured | 44,037 | 20,847 |
| `file` | `data` | `ELF 64-bit LSB pie executable, x86-64, ...` | `data` | `data` |
| Entropy (bits/byte) | 6.29 | not measured | 7.99 | 5.34 |
| Histogram signature | `00` 12.9%, `ff` 10.0%, `48` 5.2% | not measured | flat, no byte above 0.5% | `20` 17.3%, `00` 6.5% |
| `strings -n 8` hits | 108 | 708 | 5 | not run |
| Right dictionary helps? | Yes | Tool needs none | No, not code | No, wrong region |

**Reading it.** Case B is the non-example: the label is present, so autodetection succeeds and the analyst does nothing. Case A needs your decision and verification. Case C teaches you to stop guessing architectures, though what C actually is comes later. Case D shows that even a correct label cannot rescue a data region. In Case D, the `0x20` byte (ASCII space) at 17% is what text looks like, a very different fingerprint from code.

---

### Worked Failed Path

**Wrong hypothesis:** "The 32-bit decode ran 29,472 lines with only 31 `(bad)`, so this blob is 32-bit x86."

**Evidence that kills it:**

1. A prologue that reads `push %ebp`, `dec %eax`, `mov %esp,%ebp` is compiler-implausible, since a compiler never needs to decrement `%eax` between saving the frame pointer and setting it up.
2. The pattern `inc %ecx` / `push %edi`, `inc %ecx` / `push %esi` repeats down the whole prologue and is also compiler-implausible.
3. 30% of all instructions are `inc`/`dec` of 32-bit registers, against 0 in the other decode.

**Misconception corrected:** "No decode errors means the architecture is right." Error counts measure whether bytes *can* be read, not whether they *mean* what you think.

**Timebox:** 10 minutes of testing candidate architectures. **Stop and re-triage if:** two candidates in a row both give code that no compiler would write, or the byte histogram is flat (entropy about 7.9 bits/byte or higher). [Inference: the 7.9 cutoff is a working threshold taken from the observed 6.29 vs 7.99 gap, not a published standard.] At that point you are probably not looking at plain code, so stop guessing architectures.

---

### Faded Practice

> [!question] Faded 1: complete the verdict  
> At offset `0x41` you see two decodes of the bytes `48 81 ec 08 01 00 00`: `sub $0x108,\%rsp` and `dec �x` followed by `sub $0x108,%esp`. Fill in the blanks: (a) the dictionary that treats `48` as _____ is the 64-bit one; (b) the evidence from the prologue above this line that supports it is _____; (c) the next verification step is _____.

> [!check]- Answer & Why  
> (a) A prefix modifying the next instruction rather than an instruction by itself. (b) The run of `push %r15`...`push %r12` just above: those registers (`r8`–`r15`) exist only in the 64-bit dictionary, and the 32-bit reading turns them into `inc %ecx` stutter. (c) Check a second spot far from this one, because one matching prologue could be luck. If it also reads as compiler output, you have a verified label.

> [!question] Faded 2: device description  
> A teardown page says only: "largest chip is marked AR9331." (a) What do you look up? (b) Which free source would you try first? (c) What do you still not have after identifying the family?

> [!check]- Answer & Why  
> (a) The vendor datasheet or an OpenWrt hardware entry for that part number. (b) The OpenWrt Table of Hardware, since it is free and lists SoCs per device. (c) Evidence about the *firmware* itself. A chip family tells you the dictionary to try, not that a given blob is plain code, and not how to recognize that family's code. That recognition skill is what the next units build.

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Without looking back: why does `objdump -D -b binary` refuse to run with no `-m`, and what exactly supplies the CPU information when you disassemble a normal ELF file instead?

> [!check]- Answer & Why  
> Raw binary has no label, so `objdump` has no architecture to apply. It does not guess. In an ELF file, the `e_machine` field in the header supplies it; in `/bin/ls` it sits at offset `0x12` and equals `0x3e` for x86-64. Autodetection means reading that field.

> [!question] 2. Discrimination  
> Classify each: (i) the first 8 bytes read `7f 45 4c 46 02 01 01 00` and the two bytes at offset `0x12` are `28 00` (`0x28` = 40, the registry value for ARM); (ii) a blob with entropy 7.99 and no byte above 0.5% frequency; (iii) a blob with entropy 5.3 where `0x20` is 17% of all bytes. For each, say whether you read a label, run the dictionary-guess procedure, or stop and re-triage, and why.

> [!check]- Answer & Why  
> (i) Read the label: the `7f 45 4c 46` header is `ELF`, and `e_machine` is ARM. Still verify the decode, because headers can be wrong or tampered with. (ii) Stop and re-triage: flat statistics mean no dictionary will help, and the cause is deferred. (iii) This looks like text or constants, a data region, so guessing an architecture is the wrong question. Locate the code elsewhere first.

> [!question] 3. Novel transfer  
> You are handed a device description with the SoC marked `AR9331`, plus a firmware download with no ELF header. State your plan in four lines: what you identify and from where, what you set in each tool, what you verify, and your stop condition. Do not purchase anything.

> [!check]- Answer & Why  
> Identify the family from the datasheet or the OpenWrt Table of Hardware (MIPS family), a free source. Set that family in `objdump -m` (using a multiarch build if needed) and in Ghidra's Language, and note the emulator is also family-named. Verify that the decode looks like compiler output with the stack-frame pattern, a caveat since you do not yet have this family's signature vocabulary. Stop and re-triage after two candidate decodes in a row that no compiler would produce, or if the histogram is flat.

> [!question] 4. Spiral link to ch00.it04  
> You run the first-look ladder on `ls.text.bin`: `file`, then `strings`, then `binwalk -B`. For each, say what it can tell you about the CPU, using the observed `file` and `strings` results from this unit.

> [!check]- Answer & Why  
> `file` returned `data`, which is nothing about the CPU. `strings -n 8` found 108 ASCII runs in the code blob (708 in the full ELF), since text extraction does not depend on architecture, but those runs are not CPU evidence. `binwalk -B` is a signature scanner, so a blob with no container signatures should have nothing to match [Unverified: not run here]. The ladder answers "what container?", not "which CPU?", which is exactly the gap this unit fills.

---

### Retention Anchors

**Primitives**

- Architecture = the dictionary that decides what bytes mean.
- A header is a label. Autodetection reads labels; it does not analyze code.
- Toolchain = disassembler + emulator + compiler, each told the architecture separately.

**Causal edges**

- No header → no label to read → the tool refuses, prompts, or silently guesses.
- Dense encoding → almost any bytes decode → wrong dictionaries fail quietly.
- Wrong region or non-code → a correct dictionary still fails.
- Flat entropy or flat histogram → stop guessing architectures.

**Refuted misconceptions**

- "Disassemblers always autodetect correctly" is false: no label means refusal or a silent guess.
- "No decode errors means the right architecture" is false: the wrong 32-bit decode had about 0.1% errors.

**Next Steps**

- Next unit, ch02.it02: ARM Signature Recognition at the recognition level in Architecture Identification, which gives you your first non-x86 fingerprints.
- Related Topics: ch01.it03 (what a blob contains), ch00.it04 (orienting tools on unknown blobs), CTF 08 (static vs dynamic triage).
