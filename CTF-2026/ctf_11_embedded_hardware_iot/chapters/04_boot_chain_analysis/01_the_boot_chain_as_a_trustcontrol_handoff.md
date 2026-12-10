## The Boot Chain as a Trust/Control Handoff

> **Field card**  
> **Timebox (novice):** 50–60 min for the whole unit. Labelling one 12-line log takes about 10 min.  
> **Artifacts:** public, archived boot logs from Texas Instruments' E2E support forum (links in the Sources table at the end). They are not CTF challenges. They are real captures of real boards, which is what this unit needs.  
> **Authoring limits:** the authoring sandbox had no network access and no hardware, so I did not run anything on a board. Where I say "observed", I ran the command in the sandbox and name the image. Where I did not run it, the block is marked `[Unverified]`.

### Advance Organizer

**Where this fits.** Chapters 1–3 taught you to take a firmware blob apart. This chapter asks a different question: *in what order does the device run what is inside it?* Earlier (ch01.it03) you learned that firmware is software stored in a non-volatile chip, packaged as a bundle of partitions (bootloader, kernel, root filesystem, config). The **boot chain** is the order in which those partitions come alive.

**The problem it solves.** A console log scrolls past at power-on. If you can say who printed each line, you know three things:

- which stage is alive,
- what that stage controls,
- where the next stage was loaded from.

That tells you what is reachable on the device and what to attack later.

**Terms, pre-trained.** Everything below is defined before it is used.

- **Boot ROM:** code etched into the chip at manufacture. It is read-only and runs first.
- **SRAM:** a small, fast memory inside the chip that works the instant power arrives.
- **DRAM:** the large main memory, in separate chips. It is unusable until a program configures its controller.
- **Bootloader:** a program whose job is to load another program.
- **Handoff:** the current stage copies the next stage's code into memory, then points the CPU's "next instruction" pointer (the *program counter*) at it. This is also called a *jump*.
- **Stage:** one link in the chain.

**Out of scope here.** How to attach to the console, and what you can do once attached, comes in the following units. This unit only *reads* logs.

> [!question] Entry Prediction  
> A router powers on. Five things will each run once: the **Linux kernel**, the **init program**, the **boot ROM**, **U-Boot** (a bootloader), and **SPL** (a small helper program that U-Boot's build produces). Write down the order you expect, and one sentence on why a different order is impossible.
>
> > [!check]- Answer & Why  
> > **Boot ROM → SPL → U-Boot → kernel → init.**  
> > Each stage exists because the one before it could not do the next job alone:
> >
> > - The ROM is fixed in silicon and can only fetch something small into SRAM.
> > - Big programs need DRAM, and something must configure DRAM first. That is SPL's job.
> > - Once DRAM works, a full-size loader (U-Boot) can read big storage and load the kernel.
> > - The kernel then starts init.
> >
> > Reversing any pair means a stage runs in an environment that does not exist yet.

### Intuition to Formalism (Concreteness Fading)

**Concrete scenario: opening a locked mall shop at 6 a.m.**

- The night guard (boot ROM) only holds the key to the small staff room (SRAM).
- Inside the staff room is a note (SPL). It explains how to unlock the main hall (DRAM).
- In the main hall waits the shop manager (U-Boot). The manager knows where the stock room (storage) is and fetches the shop's operating procedures (the kernel).
- The kernel's first order of business is to start the shop's daily routine (init).

At each step, *the person holding the key decides who gets it next*.

**Representational: the chain as a diagram.**

```mermaid
flowchart LR
  ROM["Stage 0: Boot ROM<br/>etched in chip, read-only<br/>usually prints nothing"]
  SPL["Stage 1: SPL<br/>runs from on-chip SRAM<br/>sets up DRAM"]
  UB["Stage 2: U-Boot<br/>runs from DRAM<br/>second-stage bootloader"]
  K["Stage 3: Linux kernel<br/>takes over the hardware"]
  I["Stage 4: init<br/>first user-space program"]
  ROM -->|"copies SPL into SRAM, jumps"| SPL
  SPL -->|"DRAM now works: copies U-Boot into DRAM, jumps"| UB
  UB -->|"loads kernel + device tree into DRAM, jumps"| K
  K -->|"mounts root filesystem, starts init"| I
```

*Naming note.* Some documents call SPL the "first-stage bootloader" and U-Boot the "second-stage". This unit numbers the ROM as stage 0, SPL as stage 1 and U-Boot as stage 2. U-Boot is still the *second-stage bootloader* in the sense used here: it is the second program *loaded* by the chain.

| Stage | Who wrote it | Runs from | Marker you see in a log | What it hands over |
| --- | --- | --- | --- | --- |
| 0 Boot ROM | chip vendor, fixed | on-chip ROM | usually nothing | a small SPL image placed in SRAM, plus the jump |
| 1 SPL | U-Boot build | on-chip SRAM | a banner with the word `SPL`, then a "boot from `<device>`" line | working DRAM, U-Boot copied into it, plus the jump |
| 2 U-Boot | U-Boot project, board-customised | DRAM | a banner without `SPL`, hardware-summary lines (CPU, DRAM size), a device-tree line, then `Starting kernel ...` | kernel and device tree in DRAM, plus the jump |
| 3 Kernel | Linux, board-customised | DRAM | lines that start with a bracketed seconds counter | root filesystem mounted, init started |
| 4 init | the firmware's userland | DRAM | varies by init system | (end of chain) |

*Device tree:* a small data file listing the hardware this board has. U-Boot passes it to the kernel, so the kernel does not have to guess.

### The Invariant (Abstract Rule)

> **Boot-chain rule.** Every stage (1) is *chosen and started* by the stage before it, (2) runs with at least the hardware power its predecessor had, and (3) alone decides what runs next.

For this unit, assume every handoff is unconditional: each stage jumps to whatever it loaded. Real devices may add checks between stages, and a later unit covers that.

**Two consequences, one for each side of the table.**

- **Operator's view (offense).** Whoever controls an earlier stage controls everything after it. Earlier stages give more power but are harder to reach. Every arrow in the diagram is a place where code could be substituted if you can write to the storage that stage reads from.
- **Defender's view (detection signature).** Read the same log looking for:
  - a stage banner you cannot account for,
  - version or build-date strings that disagree between stages that should come from one build,
  - the first banner reappearing *after* `Starting kernel ...` (the board reset).

The worked example below shows all three signatures.

### Worked Example: Label a Real Boot Log

**Artifact.** A public attachment on TI's E2E forum, titled "boot failure log starting kernel" (AM335x board, boot from SPI flash). URL in the Sources table. Open it yourself. I describe lines rather than reproduce the file.

**Procedure, with the decision at each step.**

**Step 1. Find the first banner line.**

- *Trigger:* the file opens with a banner naming U-Boot and containing the token `SPL`, plus a version and a build date. The first banner carries the version string 2018.01-00443-gcdb1cc0a9e-dirty. [ti](https://e2e.ti.com/cfs-file/__key/communityserver-discussions-components-files/791/boot_5F00_failure_5F00_log_5F00_starting_5F00_kernel.pdf)
- *Label:* stage 1 (SPL).
- *Rejected alternatives:* "kernel banner". Kernel lines carry a bracketed time counter, and this line does not. "Full U-Boot". The `SPL` token says this is the cut-down loader.
- *Why this is safe:* the stage's own name is in its banner.

**Step 2. Read the line right after the banner.**

- *Trigger:* the SPL prints "Trying to boot from SPI". [ti](https://e2e.ti.com/cfs-file/__key/communityserver-discussions-components-files/791/boot_5F00_failure_5F00_log_5F00_starting_5F00_kernel.pdf)
- *Label:* stage 1 reporting its **source device**.
- *Why it matters:* it names the chip holding the *next* stage, here a SPI flash chip. That is exactly where a flash-dump acquisition (earlier chapters) would read from.
- *Rejected:* "the ROM printed this". ROM stages rarely print, and the line carries SPL's own banner context.

**Step 3. Find the second banner.**

- *Trigger:* a second banner has the same version string but no `SPL` token, and its build time is 14 seconds after the SPL's (07:44:21 vs 07:44:35). [ti](https://e2e.ti.com/cfs-file/__key/communityserver-discussions-components-files/791/boot_5F00_failure_5F00_log_5F00_starting_5F00_kernel.pdf)
- *Label:* stage 2 (U-Boot). The handoff 1→2 has happened.
- *Defender's check:* the matching version string suggests both stages were built in one build run. `[Inference]` The `-dirty` suffix means the source tree had uncommitted changes when it was built (git's own marker).

**Step 4. Read the hardware-summary lines.**

- *Trigger:* lines naming the CPU model, the bus, and a DRAM size of 512 MiB.
- *Label:* stage 2.
- *Why:* a DRAM size can only be reported once DRAM works. SPL's job, and the reason stage 1 existed, is therefore already done.

**Step 5. Find the device-tree line and the last line.**

- *Trigger:* a line saying a device tree is being loaded to a RAM address, ending in `OK`, followed by `Starting kernel ...`.
- *Label:* stage 2's last two acts: stage the hardware description in RAM, then announce the jump.
- *Rule:* `Starting kernel ...` is printed by **U-Boot**, not by the kernel. Everything after it belongs to stage 3.

**Step 6. Read what comes after.**

- *Trigger:* in this file, nothing kernel-like follows. [Inference] The same banner sequence repeats later in the file, which suggests the board reset and restarted its chain. The file might also be three separate captures pasted together; the post alone cannot distinguish them.

**Run the same labelling by machine.**

```bash
# Base image: Ubuntu 24.04.5 LTS (authoring sandbox). [Unverified on Debian 12 / Kali:
# the script uses POSIX awk only; the sandbox had mawk 1.3.4, grep 3.11. Debian 12 ships
# the same mawk 1.3.4 series.]
# Input: the first 12 lines of the E2E attachment, copied by hand into spi_block.txt.
cat > label_boot.awk <<'EOF'
BEGIN { stage = "stage0-ROM(silent)" }
/^U-Boot SPL /            { stage = "stage1-SPL" }
/^U-Boot [0-9]/           { stage = "stage2-U-Boot" }
/^\[ *[0-9]+\.[0-9]+\]/   { stage = "stage3-kernel" }
NF == 0                   { next }
{ printf "L%02d  %-20s\n", NR, stage; count[stage]++ }
/^Starting kernel/        { stage = "stage3-kernel(next)" }
END { for (s in count) printf "TOTAL %-20s %d\n", s, count[s] }
EOF
awk -f label_boot.awk spi_block.txt
```

**Observed output (sandbox):**

```
L01  stage1-SPL
L02  stage1-SPL
L04  stage2-U-Boot
L06  stage2-U-Boot
L07  stage2-U-Boot
L08  stage2-U-Boot
L10  stage2-U-Boot
L12  stage2-U-Boot
TOTAL stage1-SPL           2
TOTAL stage2-U-Boot        6
```

Line numbers skip 03, 05, 09 and 11, which are blank. The count matches the manual labelling: two SPL lines, six U-Boot lines (including `Starting kernel ...`), and no kernel lines.

**Alternatives rejected for the tooling.** Labelling by eye is fine for 12 lines. The script pays off at hundreds of lines. A classifier based on `binwalk` or `strings` is the wrong tool: it looks inside a firmware blob, and this is a runtime log.

**Timebox:** 10 minutes by hand for the 12-line block, 20 for a full log.  
**Stop and re-triage if:** 10 minutes pass and you cannot find *any* banner line. You probably hold a kernel-only capture or a truncated one, not a power-on log. Re-read the capture's first lines before spending more time.

### Faded Examples

> [!question] Faded Example 1 (one step blank)  
> In the SD-card boot thread (TI E2E, linux-evmx777g, thread 706399; URL below) the retrieved excerpt shows:
>
> 1. an SPL banner for a DRA722 chip,
> 2. an error line from a function whose name begins `spl_`, about reading a file,
> 3. a `Starting kernel ...` line,
> 4. then silence.
>
> The poster blames the kernel. **Which stage printed the error line, and does that error implicate the kernel?** The retrieved excerpt skips some lines, so say what you can and cannot conclude.
>
> > [!check]- Answer & Why  
> > The error line comes from a function beginning `spl_load_file_fat`, so stage 1 (SPL) printed it. Function-name prefixes work like banners, because they name the code that wrote the line.  
> > The error says SPL could not read one optional-looking file. It says nothing about the kernel, which has not started yet at that point in the log.  
> > Because `Starting kernel ...` still appears afterwards, the chain kept going, so the failed file read did not stop the handoff. `[Inference]`, since the excerpt omits lines.  
> > The silence after `Starting kernel ...` cannot be blamed on the SPL error from this excerpt alone. [ti](https://e2e.ti.com/support/processors-group/processors/f/processors-forum/706399/linux-evmx777g-01-20-00-sd-boot-fails)

> [!question] Faded Example 2 (two steps blank)  
> The AM3352 custom-board thread (TI E2E thread 416078) shows the following in order:
>
> 1. an SPL banner,
> 2. lines about SPL reading `u-boot.img`,
> 3. a line saying about 4 MB were read,
> 4. a kernel-image address line,
> 5. `Starting kernel ...`.
>
> **Label each line's stage, and name the payload of each handoff you can see.**
>
> > [!check]- Answer & Why
> >
> > - Lines 1–2: stage 1 (SPL). The SPL reads `u-boot.img` from storage before the "bytes read" line appears. Handoff 1→2 payload: the U-Boot image, now in DRAM.
> > - Line 3: stage 2 (U-Boot). About 4 MB were read in roughly 400 ms — that is a kernel-sized file, loaded by the full loader that has the storage drivers.
> > - Line 4: stage 2 reporting where it placed the kernel.
> > - Line 5: stage 2's last act. Handoff 2→3 payload: kernel image in DRAM, device-tree pointer.
> >
> > The *why*: each stage logs what it just did for the next, so the log reads as a list of handoff payloads. [ti](https://e2e.ti.com/support/processors/f/791/t/416078)[ti](https://e2e.ti.com/support/processors/f/791/t/416078)

### First-Principles Mechanism & Misconceptions

**Why the chain has this many links.** Each link removes one constraint that blocks the next:

| Constraint | Stage that removes it |
| --- | --- |
| The ROM is fixed and tiny, and can only load into small SRAM | SPL: small enough to fit in SRAM |
| DRAM is unusable until a controller is configured | SPL: sets it up |
| Storage drivers, file systems and board variants need a lot of code | U-Boot: a full-size loader that fits in DRAM |
| The kernel needs RAM, an image to load, and a description of the hardware | U-Boot: provides all three |

A TI engineer summarises the vendor flow as "RoM code ---> SPL ---> U-boot", with the SPL loaded into internal SRAM. That matches the table. [ti](https://e2e.ti.com/support/processors-group/processors/f/processors-forum/1071223/am4372-boot-failure-from-custom-board)

**The handoff mechanism.** There is no magic. The earlier stage copies the next image to a memory address and writes that address into the program counter. The log line is just a `print` statement executed just before that jump.

**Boundary conditions.**

1. **First visible ≠ first executed.** The ROM usually prints nothing, so the first *line* you see comes from stage 1 even though stage 0 ran first.
2. **Not every chain has every link.** Some configurations skip SPL. Others add extra stages. Some 64-bit boards print `NOTICE: BL31` lines between the SPL banner and U-Boot; treat a banner you do not recognise as "an extra stage", label it `?`, and carry on. [ti](https://e2e.ti.com/support/processors-group/processors/f/processors-forum/1456317/tda4vm-uboot-boot-linux-kernel-abnormal-and-affects-the-mcu1_0-running-status)
3. **This unit assumes unconditional handoffs** (see the invariant).

**Misconception: "The kernel is the first thing that runs at power-on."**

*Predict.* Before reading further, say what the first *line* of the AM335x log is. If you predicted a kernel boot message, you hold the misconception.

*Refute.* The first line is the SPL banner, so a stage ran before any kernel code. The TI engineer's summary names ROM, SPL and U-Boot as the stages ahead of everything else.

*Repair.* The kernel is **stage 3**. It is simply the first stage you probably *recognise*, because it is the one you meet on a running system.

**Failed path (a wrong hypothesis, with its killing evidence).**  
*Hypothesis:* "The log goes silent after `Starting kernel ...`, so the kernel never started and the bootloader is at fault."  
*Evidence against:* in a TI thread about an AM572x board, the log stops at `Starting kernel ...`, yet a debugger attached to the processor showed it executing inside the kernel's idle routine (`cpu_startup_entry`). The kernel *was* running; its messages were not reaching the terminal.  
*Repair:* **the last line you see names the last stage that *spoke*, not the last stage that *ran*.** Why the messages vanished belongs to a later unit. [ti](https://e2e.ti.com/support/processors/f/791/t/677706)

### Contrasting Cases

|  | Case A: AM335x, SPI boot | Case B: AM3352 custom board | Case C: AM625 board | **Non-example:** kernel-only capture |
| --- | --- | --- | --- | --- |
| Source | E2E attachment (doc link) | E2E thread 416078 | E2E thread 1360910 | any `dmesg` dump from a running system |
| Next stage lives in | SPI flash | storage file read by SPL | MMC storage | not shown |
| After the last U-Boot line | nothing visible | hang, per the poster | the kernel's own first line, with a bracketed time counter | there is no U-Boot line |
| What it teaches | the minimal SPL → U-Boot → kernel sequence | the log lists handoff payloads (U-Boot file, ~4 MB kernel) | after the handoff, kernel lines start with a bracketed time counter | **no stage 1/2 evidence at all**: you would wrongly conclude "the kernel booted first" [ti](https://e2e.ti.com/support/processors-group/processors/f/processors-forum/1360910/am625-q1-board-boot-loops-during-kernel-load) |

**Spiral link to ch01.it03 (firmware as partition bundle).** The partition list pasted in thread 416078 names several SPL copies, a U-Boot partition, a kernel partition and a root filesystem partition. That list is the boot chain written in storage: one partition per stage. `[Inference]` The multiple SPL copies are probably there so the ROM can find a good first stage if one copy is damaged. [ti](https://e2e.ti.com/support/processors/f/791/t/416078)

**No-hardware route (required for every physical step).**

- **Real procedure (needs a board and a console connection; how to attach is a later unit):** power-cycle the board with the console attached, and capture everything from power-on to the login prompt into a text file.
- **Free route:** every log in the Sources table, plus the awk labeller above.
- **Optional simulator `[Unverified: not run here, because the sandbox had no network]`:**

```bash
# Base image: Debian 12 (bookworm). Packages: qemu-system-arm, u-boot-qemu
# (versions as shipped in Debian 12; not checked in the sandbox).
sudo apt-get install -y qemu-system-arm u-boot-qemu
qemu-system-arm -machine virt -cpu cortex-a15 -m 512 -nographic \
  -bios /usr/lib/u-boot/qemu_arm/u-boot.bin
# Observed: not run. Expected: one U-Boot banner and NO `SPL` line, because QEMU's
# virt machine does not model a mask ROM plus SPL. Stop here and read only the first
# lines; what happens next is the following unit's topic. Leave QEMU with Ctrl-A, then X.
```

*Stop and re-triage if* QEMU prints nothing in 2 minutes: the file path or package name is wrong; fall back to the public logs.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Without looking back: list the five stages in order. For each *arrow*, say what is handed over, and name the one constraint that stage's existence removes.
>
> > [!check]- Answer & Why  
> > ROM → SPL → U-Boot → kernel → init.
> >
> > - ROM→SPL: an SPL image in SRAM. The ROM is tiny and fixed, so SPL exists.
> > - SPL→U-Boot: working DRAM, with U-Boot copied in. Full-size loaders need DRAM, so U-Boot exists.
> > - U-Boot→kernel: kernel image plus device tree in DRAM. The kernel needs RAM, an image and a hardware description.
> > - kernel→init: a mounted root filesystem and the first user program.
> >
> > The pattern is that each stage removes the constraint blocking the next.

> [!question] 2. Discrimination  
> Three log lines: (a) a banner with `SPL` in it, (b) `Starting kernel ...`, (c) a line starting with a bracketed seconds counter. Label the stage that printed each. Then answer: which of the three tells you the kernel is running?
>
> > [!check]- Answer & Why  
> > (a) stage 1, (b) stage 2 (U-Boot), (c) stage 3 (kernel).  
> > Only (c) shows the kernel running, because the kernel wrote it. (b) shows only that U-Boot was about to jump. The AM572x thread proves the converse too: a kernel can run while printing nothing.

> [!question] 3. Novel transfer  
> You receive a capture whose first line is a banner *without* `SPL`, followed directly by kernel-style bracketed lines. Name two different explanations, and one thing in the capture that would distinguish them.
>
> > [!check]- Answer & Why
> >
> > 1. **The board's chain has no SPL stage**, so U-Boot is loaded directly by the ROM. Boundary condition 2 says this happens.
> > 2. **The capture is truncated.** The earlier banner scrolled off or was missed, and the first line you have is stage 2's.
> >
> > What distinguishes them: a "boot from `<device>`" line or any SPL-prefixed message earlier in the *full* capture means explanation 2. If the capture starts at power-on and has none, explanation 1 gets stronger. Do not rule either out from this capture alone.

> [!question] 4. Spiral link  
> Your firmware blob contains four partitions: bootloader, kernel, root filesystem, config. Which stage reads each one, and which partition holds *two* chain stages' code?
>
> > [!check]- Answer & Why
> >
> > - The bootloader partition holds SPL and U-Boot (stages 1 and 2). The thread 416078 partition list shows SPL and U-Boot as separate, adjacent items.
> > - The kernel partition is read by U-Boot.
> > - The root filesystem is mounted by the kernel.
> > - The config partition is read later, by userland.
> >
> > The "blob as container-of-containers" you met earlier is the same chain stored on flash: one partition per handoff.

### Retention Anchors

**Primitives**

- Boot ROM: fixed code in the chip, runs first, usually silent.
- SPL: small helper; sets up DRAM and loads U-Boot.
- U-Boot: second-stage bootloader, loads the kernel and device tree.
- Handoff: copy the next image to memory, then jump.

**Causal edges**

- DRAM unusable → SPL needed.
- ROM small and fixed → SPL small.
- Earlier stage controls what runs next → control of an earlier stage means control of everything after it.
- Each stage's last log line names the payload it just handed over.

**Refuted misconceptions**

- ~~The kernel is the first thing that runs.~~ It is stage 3.
- ~~Silence after `Starting kernel ...` means the kernel never started.~~ The last line seen is the last stage that *spoke*, not the last that *ran*.

**Sources (public, retired captures)**

| Use in this unit | URL |
| --- | --- |
| Case A, worked example (AM335x, SPI) | <https://e2e.ti.com/cfs-file/__key/communityserver-discussions-components-files/791/boot_5F00_failure_5F00_log_5F00_starting_5F00_kernel.pdf> |
| Boot-flow statement (ROM → SPL → U-Boot) | <https://e2e.ti.com/support/processors-group/processors/f/processors-forum/1071223/am4372-boot-failure-from-custom-board> |
| Case B, faded example 2, partitions | <https://e2e.ti.com/support/processors/f/791/t/416078> |
| Failed path (debugger in kernel idle routine) | <https://e2e.ti.com/support/processors/f/791/t/677706> |
| Case C (kernel's first line) | <https://e2e.ti.com/support/processors-group/processors/f/processors-forum/1360910/am625-q1-board-boot-loops-during-kernel-load> |
| Faded example 1 (`spl_` error) | <https://e2e.ti.com/support/processors-group/processors/f/processors-forum/706399/linux-evmx777g-01-20-00-sd-boot-fails> |

**Next:** ch04.it02, *Reading a U-Boot Console Log*.
