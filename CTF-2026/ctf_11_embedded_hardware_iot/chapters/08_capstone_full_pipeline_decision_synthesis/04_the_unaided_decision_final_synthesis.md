## The Unaided Decision — Final Synthesis

### Advance Organizer

This is the last unit of CTF 11 and the last unit of the curriculum: ch08.it04, position 35/35, the capstone of Chapter 8 ("Full Pipeline Decision Synthesis"). The three units before this one built one running trace through a single real target:

- **ch08.it01 (End-to-End Walkthrough, Part 1 — ID to Extraction)**: took a raw firmware blob to a confirmed CPU architecture and a mounted root filesystem.
- **ch08.it02 (Part 2 — Boot/Hardware Decision)**: read the boot chain (ROM → SPL → U-Boot → kernel) and decided whether a console intercept or a locked bootloader changed the plan.
- **ch08.it03 (Part 3 — Emulate and Find the Surface)**: got a shell through emulation and landed on one concrete, named exploitable surface.

Those three units taught the *moves*. This unit teaches the *ordering logic* — because the moves were presented in a clean sequence (ID → extract → boot → access) for teaching clarity, and that sequence is not the only valid one, or even the most common one. The problem this unit solves: given a blob or a device you have never seen, with no checklist telling you which step comes next, decide the order yourself from the evidence in front of you, make all four calls, and state one reason for the access-method call. Nothing new is introduced except the synthesis itself — this unit is deliberately thin on new vocabulary and thick on integration.

> [!question] Entry Prediction  
> You're handed `DVRF_v0.3.bin` — the Damn Vulnerable Router Firmware, a real, now-archived MIPS router image built for exactly this kind of practice. You already know the "textbook" order is ID → extract → boot chain → access decision. Predict: will the DVRF trace actually visit all four stages in that order, or will evidence let you skip one? Which one, and why?
>
> > [!check]- Answer & Why  
> > The boot-chain stage gets skipped entirely. Once extraction shows the exploitable material is a set of plain userspace MIPS ELF binaries under `/pwnable` with no boot-time configuration dependency, there is nothing in U-Boot's `bootargs` or `bootcmd` that changes how those binaries behave — investigating the boot chain would spend a timebox on a stage the evidence already ruled irrelevant. The general rule being previewed: **a stage is visited only when the current evidence points at it**, not because a template lists it third.

### Concrete-to-Abstract Model

**Grounded case.** DVRF is maintained as a public, archived GitHub project built by modifying the GPL source for the Linksys E1550 router by modifying the GPL source code for the Linksys E1550, explicitly intended as a safe, non-hardware-gated way to practice architecture outside x86 with the goal of simulating a real world environment to help people learn about other CPU architectures outside of the x86_64 space. The repository is now archived and read-only, so it is a retired, frozen target, not an active competition. Running `file`/`strings`/`binwalk -B` on the image identifies it as little-endian MIPS compiled for 32bit little-endian MIPS processors — the architecture decision, made once, gates every tool choice after it (`mipsel` cross-objdump, `qemu-mipsel`, `gdb-multiarch` with the right architecture flag). [github.com +2](https://github.com/b1ack0wl/DVRF)

Extraction (`binwalk -e`) surfaces a rootfs containing a `/pwnable` directory with named challenge binaries — the project's own description confirms the shape: DVRF is a router firmware for Linksys E1550 designed for learning embedded device security. It contains some simple target binaries vulnerable to common attacks like stack buffer overflow, command injection, etc., with binaries literally named `stack_bof_02`, `socket_bof`, and `socket_cmd` alongside a `README` README socket_bof socket_cmd stack_bof_02. That naming is the evidence that triggers the next decision — not a template position. [mbsd](https://www.mbsd.jp/blog/20160318.html)

**Structural diagram.** The four questions are not a line; they are a graph with evidence-gated edges and re-triage loops back to earlier nodes:

```mermaid
flowchart TD
    A["1. Architecture ID
(always first — gates every tool)"] --> C{"Extraction: what shape
is the exploitable material?"}
    C -->|"standalone console binaries,
no boot-time config dependency"| F["Access decision:
emulate (qemu-user + chroot)"]
    C -->|"live network daemon / CGI surface"| G["Access decision:
emulate (qemu-system / FAT, Firmadyne)"]
    C -->|"boot-time secrets, signed images,
or console-dependent behavior found"| D["2. Boot chain:
U-Boot / native loader"]
    D --> H{"Console reachable
and unlocked?"}
    H -->|yes| F
    H -->|"no / locked"| I["3. Access decision:
hardware (UART/JTAG) or stop"]
    F --> J{"Runtime errors:
missing syscall, NVRAM ioctl?"}
    G --> J
    J -->|"yes, blocked"| I
    J -->|"no, runs clean"| K["4. Surface confirmed,
reason stated"]
    I --> K
```

**Invariant.** Strip the device-specific detail and one rule survives: **architecture ID is the only fixed first step, because every later tool call depends on it; among the remaining three decisions (extract, boot, access), the next one taken is whichever node the current evidence points at, and any decision already made can be reopened when new evidence contradicts it.** This is the whole content of "adaptive, non-fixed pipeline ordering" — it is not a new technique, it is a rule about when to apply the techniques you already have.

### Worked → Faded Practice + Misconception Repair

**Worked example — full DVRF trace, with the reasoning stated at each pivot.**

| Step | Action | Evidence produced | Decision made | Stated reason |
| --- | --- | --- | --- | --- |
| 1 | `binwalk -B`, `file` on `DVRF_v0.3.bin` | Little-endian MIPS signatures | **Architecture = mipsel** | Fixed first step — gates toolchain |
| 2 | `binwalk -e` | `/pwnable` directory: `stack_bof_02`, `socket_bof`, `socket_cmd`, `README` README socket_bof socket_cmd stack_bof_02 | Skip boot-chain investigation | Binaries are plain userspace ELFs with no visible dependency on boot-time `bootargs`/NVRAM config — nothing in the boot stage would change their behavior |
| 3 | Resolve interpreter/libc for `stack_bof_02` | Dynamically linked against the device's uClibc | **Access decision: emulate**, via `chroot` + `qemu-mipsel-static`, not hardware | Cheaper and faster than soldering a UART header; no bricking risk; the project's own maintainer endorses this exact path |
| 4 | Attach `gdb-multiarch` inside the chroot | `stack_bof_02` reads `argv[1]` into a fixed stack buffer with no length check — a classic, already-documented pattern: stack_bof_02 is a small program that just strcpy()s its first command line argument to a buffer on the stack without checking the length, visible in its own disassembly, e.g. a load off the frame pointer feeding the copy lw $v0, 0x150+arg_4($fp) | **Vulnerability class = stack buffer overflow** (no shellcode step taken in this unit — that belongs to ch07's exploitation units) | Recognition matched to the established "unsanitized call site" pattern, not re-derived from scratch [mbsd](https://www.mbsd.jp/blog/20160318.html)[mbsd](https://www.mbsd.jp/research/20160318/exploiting-dvrf/) |

**Free-equivalent note (hardware substitution, labelled):** DVRF's own setup documentation describes the real path as soldering onto the E1550's serial header — you have to physically access the serial port (UART) and log into the console... it may be a bit harder for those who are not familiar with hardware hacking as you have to do some soldering work on the PCB. **[FREE EQUIVALENT]**: the maintainer's own later release states the chroot/QEMU route is fully supported without owning the router at all — this project is also for those who are curious about embedded research, but don't want to invest a lot of money... There's always QEMU and I encourage end users to experiment with both environments. **[REAL HARDWARE]**: if you do own the E1550, the physical UART path and this chroot path are documented to reach the same binaries — use whichever is cheaper for the question you're asking. [mbsd](https://www.mbsd.jp/research/20160318/exploiting-dvrf/)[github](https://github.com/b1ack0wl/DVRF)

**Stop-and-re-triage condition for this step:** if `qemu-mipsel-static` under `chroot` throws `Illegal instruction` or hangs on an unresolved `ioctl()` instead of printing the binary's own prompt, that is evidence of an NVRAM/hardware dependency the chroot can't satisfy — pivot to a full-system `qemu-system-mips` boot (established "NVRAM shim/fake library technique") before touching real hardware. **Timebox for a novice:** 10 minutes on architecture ID + extraction, 15 minutes attempting the chroot run, hard stop and re-triage at the 25-minute mark if it hasn't produced clean output.

> [!question] Faded Step  
> `socket_cmd` is the third binary in `/pwnable`. Its name and DVRF's own stated vulnerability classes — stack buffer overflow, command injection, etc. — are the only evidence you have before running anything. State: (a) which vulnerability class you'd hypothesize first, and (b) which access method you'd try first and why, before touching the binary.  
> [mbsd](https://www.mbsd.jp/blog/20160318.html)
>
> > [!check]- Answer & Why  
> > (a) **Command injection**, not buffer overflow — `socket_bof` already claims the overflow slot by name, so by elimination and by the project's stated class list, `socket_cmd` is the command-injection exercise `[Inference]`, confirmed in practice by locating an unsanitized `system()`/`popen()` call site in its disassembly before trusting the name alone. (b) **Emulate first** (chroot + qemu-user), same reasoning as `stack_bof_02`: it's a userspace binary in the same directory, extracted the same way, with no evidence yet of a network-facing daemon or boot-time dependency that would justify jumping straight to a full-system boot or hardware. Only if the chroot run can't resolve the socket behavior it listens on would you escalate to `qemu-system-mips` for a real network stack.

**Misconception repair.** A plausible wrong hypothesis after ch08.it01–it03: *"DVRF's own README says UART access is required to run the pwnables, so hardware access is the only valid route — the project's own instructions are the ground truth for which access method to use."* UART access is needed in order to execute the pwnable binaries does appear verbatim in the archived README. **The evidence that kills this hypothesis:** the same project's later release, a published security blog's full walkthrough, and a cited penetration-testing book all run the identical binaries through `chroot` + `qemu-mipsel-static` + `gdb-multiarch`/GEF without any hardware Damn Vulnerable Router Firmware (DVRF) - downloadable from the GitHub URL, GDB-Multiarch, GDB Enhanced Features (GEF), chroot. **What this corrects:** a vendor's or a project's *deployment* instructions describe one deployment path, not the universe of valid *analysis* paths. The three-way access decision (static / emulate / hardware) is made from the evidence you collect during extraction — resolvable interpreter, no NVRAM calls, no live network state — not from a README's imperative sentence. Treating a single source's stated procedure as the only correct order is the same error as treating ch08.it01–it03's teaching order as the only correct order. [github](https://github.com/praetorian-code/DVRF)[oreilly](https://www.oreilly.com/library/view/iot-penetration-testing/9781787280571/437d2994-422f-419c-bb66-fe532703ce49.xhtml)

### Exit Check (Production & Transfer)

> [!question] Causal Explanation  
> Explain, in causal terms, why the DVRF trace above never opened a U-Boot console or touched `bootargs`, even though ch08.it02 spent a full unit on exactly that technique.
>
> > [!check]- Answer & Why  
> > The boot chain only matters when the thing you're trying to reach is *gated by* boot-time state — a locked console, a `bootargs`-controlled init path, a secure-boot signature check standing between power-on and a shell. Here, extraction already produced a complete, readable rootfs and the exploitable binaries sitting in plain view inside it; nothing about reaching `/pwnable` or running the binaries depends on what `bootcmd` does at power-on. Visiting U-Boot would have been correct technique applied to the wrong evidence — it's a tool reached for when the extraction step reports "I can't get in," not applied by default because it's step two on a list.

> [!question] Novel Transfer — Unaided  
> You are handed a device you have never studied in this course: **IoTGoat**, OWASP's deliberately vulnerable firmware, the official release built for the Raspberry Pi 2. Working from nothing but what a first extraction and emulation attempt tells you, produce all four calls — architecture, boot-stage relevance, extraction plan, and the static/emulate/hardware access decision with one stated reason.
>
> First evidence available to you: running `binwalk` against the released image reports Squashfs filesystem, little endian, version 4.0, compression:xz. A real, captured run of the free Firmware Analysis Toolkit (FAT, built on Firmadyne) against this same image reports Architecture: armel and boots it under qemu-system-arm, producing a live shell that identifies itself as BusyBox v1.28.4 () built-in shell (ash). The project's own challenge list documents a hidden, unauthenticated command-execution page reachable over the web interface There is a page cgi-bin/luci/admin/iotgoat on the web service... This is a Command Execution vulnerability, allowing us to access the ash shell as root.  
> [iotgoat owasp or walkthrough +2](https://open-2v.gitbook.com/url/book.redsquad.xyz/mobile-hacking/iot/iotgoat-owasp-or-walkthrough)
>
> > [!check]- Answer & Why  
> > **Architecture:** ARM (`armel`) — confirmed by the FAT tool banner, not MIPS; this immediately swaps the toolchain (`arm-linux-gnueabi-objdump`, `qemu-arm`/`qemu-system-arm`, `gdb-multiarch` with ARM mode) for everything after it. **[STOP CONDITION met and corrected in real time]**: a learner who pattern-matched "embedded router → probably MIPS" from the DVRF trace would be wrong here — re-triage on architecture evidence, every time, before assuming from a prior unit's device.
> >
> > **Boot-stage relevance:** low, and for a reason worth stating explicitly — the Raspberry Pi 2 target boots through its own GPU-resident bootloader (`bootcode.bin`/`start.elf`) straight to the kernel, not through an interactive U-Boot console the way the DVRF-class router did in ch08.it02. There is no `bootargs`-intercept opportunity to chase here; the pipeline correctly skips the boot-chain node again, for a *different* reason than last time (no exposed console at all, versus "console exists but irrelevant" for DVRF) — this is the adaptive-ordering lesson landing twice on two different real devices for two different causal reasons.
> >
> > **Extraction plan:** `binwalk -e` on the released image to pull the SquashFS rootfs and read the LuCI/CGI source statically for hardcoded credentials and the `iotgoat` admin page Hardcoded user credentials compiled into firmware, OpenWrt 18.06.2 is vulnerable to a stored XSS attack via these fields — static extraction alone already surfaces several of OWASP's documented IoT Top-10 classes.
> >
> > **Access decision: emulate, not static-only and not hardware — stated reason:** the specific vulnerability worth confirming (the hidden command-execution admin page) is a **live, network-facing CGI endpoint**; static reading of the Lua/CGI source can show the unsanitized call site exists, but only a running `uhttpd`/LuCI stack can confirm the request actually reaches it, which is exactly what the FAT/Firmadyne `qemu-system-arm` boot provides for free, with no Pi hardware required Emulate firmware with open-source tools (e.g. Firmadyne, ARM-X Framework, and FAT) that leverage QEMU to virtualize IoTGoat locally. Hardware (flashing a real Pi) is reserved for the one documented class emulation can't reach — physical hardening is explicitly out of scope for this firmware Hardware challenges will be introduced in future versions of IoTGoat, so there is nothing a Pi purchase would currently buy you here.
> >
> > **Documented stop-and-re-triage condition, real and citable:** the project's own getting-started notes warn that network-dependent features can fail under emulation — Virtual network interfaces may have issues when accessing IoTGoat and performing UPnP as well as Dnsmasq exercises. If the emulated network bring-up fails for the `iotgoat` admin-page test specifically, the correct re-triage is *not* straight to hardware — it's back to static analysis of the extracted CGI source to document the vulnerability as a confirmed static finding with exploitation flagged `[Unverified]` pending a working emulation or a real device, rather than burning the remaining timebox retrying the same emulation path. [IoTGoat challenges +3](https://github.com/OWASP/IoTGoat/wiki/IoTGoat-challenges)

### Retention Anchors

**Core primitives (the four decision nodes, restated once, flat):**

1. Architecture ID — fixed first, gates every tool choice after it.
2. Extraction plan — what the filesystem/partition layout actually is.
3. Boot-chain relevance — visited only when console/boot-time state gates the target.
4. Access method (static / emulate / hardware) — chosen from evidence about *where* the exploitable surface lives (standalone binary vs. live daemon vs. boot-locked device), with one reason stated.

**Causal edges (what evidence moves you to which node):**

- Userspace ELF, resolvable interpreter, no NVRAM calls → emulate via `chroot` + `qemu-user`, skip boot chain. (DVRF `stack_bof_02`, `socket_cmd`.)
- Live network/CGI surface → emulate via `qemu-system` (FAT/Firmadyne), skip boot chain unless the console is independently gating something else. (IoTGoat admin page.)
- Runtime errors under emulation (illegal instruction, unresolved ioctl, failed network bring-up) → re-triage: either escalate emulation fidelity, fall back to static findings pending verification, or, only as a last resort, move to hardware.
- Boot-time secrets / signed image / locked console found during extraction → boot chain becomes the *next* node, not the default third step.

**Boundary conditions:**

- A project's or vendor's *deployment* documentation (e.g., "you need UART to run this") describes one path, not the exhaustive set of valid analysis paths — verify against what the evidence actually requires before committing a timebox to the documented path.
- "No exposed boot console" and "boot console exists but irrelevant" both correctly skip the boot-chain node — for different causal reasons; state which one applies, don't just mark the step skipped.
- Hardware access is justified only when static analysis and emulation have both been evidence-blocked, or when the thing being tested (physical hardening) cannot exist in emulation at all — never as a default third resort chosen by position in a list.

This closes CTF 11 and the curriculum: the four techniques were taught separately so each could be learned without noise; the only thing left to prove is that they can be sequenced from evidence, on a device nobody pre-staged for you.
