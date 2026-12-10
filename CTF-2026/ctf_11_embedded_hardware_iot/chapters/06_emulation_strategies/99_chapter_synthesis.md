## Chapter 6 Synthesis: Emulation Strategies

This chapter answers one question: **when does reading the binary stop being enough, and what is the cheapest way to make it run?** The answer is a ladder of routes. Each rung exists because the one below it hits a specific, recognizable wall.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Question about the firmware"] --> B{"Q1/Q2: architecture known and filesystem clean?"}
    B -- "No" --> B1["Re-triage acquisition and identification, not a route choice"]
    B -- "Yes" --> C{"Q3: does the answer depend on runtime-dependent behavior?"}
    C -- "No: self-contained logic" --> S["ROUTE 1: Static analysis, anything more is wasted cost"]
    C -- "Yes: call site reaches nvram_get, gpio_read, etc." --> W["Hardware/NVRAM stub problem: no backing store off-device, so crash, hang or garbage"]
    W --> D{"Q4: is emulation sufficient?"}
    D -- "Yes" --> U["qemu-arch-static in a chroot: CPU instructions + redirected syscalls for ONE process"]
    U --> E{"Does it run cleanly?"}
    E -- "Yes" --> R2["ROUTE 2: Emulate, answer found"]
    E -- "No: /dev/nvram reads, socket setup, fork-heavy, 2+ missing libs" --> F["System-mode: Malta or vexpress + matching kernel + NVRAM shim"]
    F --> G{"Network reachable and arch/kernel confirmed within 20-30 min?"}
    G -- "Yes" --> R2
    G -- "No" --> U2["Fall back to scoped user-mode of the single binary"]
    D -- "No: needs real silicon or radio behavior" --> H{"Q5: is hardware accessible?"}
    H -- "Yes" --> R3["ROUTE 3: Hardware (UART/JTAG from ch05)"]
    H -- "No" --> B1
    U -. "wrong byte order: SIGILL or garbage" .-> U
    U -. "no chroot: interpreter resolves on host, looks like missing lib" .-> U
```

**How to read it:** the left side is *why you need to run the code* (the stub problem). The middle is *how far each tool can take you* (qemu-user stops at one process, with no fabricated hardware state). The right side is *what to do when a tool runs out* (shim, fallback or hardware). Every exit carries one stated, checkable reason.

### Side-by-Side Discrimination Table

|  | **Static analysis** | **qemu-user (+ chroot)** | **System-mode + NVRAM shim** | **Hardware (UART/JTAG)** |
| --- | --- | --- | --- | --- |
| **What it gives you** | Code and strings as written | One process executing, with syscalls redirected | A booted Linux userspace with config store faked | The real device's real behavior |
| **Use when** | Q3 = no: the claim is about self-contained logic | The binary is one program and needs only CPU plus filesystem | Failure comes from `/dev/nvram`, sockets or `fork`-heavy behavior | Q3 = yes, Q4 = no, Q5 = yes: real silicon or radio matters |
| **Never fabricates** | n/a | NVRAM, GPIO, radio, any hardware state | Silicon-specific hardware (generic board only) | n/a |
| **Typical failure** | Blind to the failure path on hardware-abstraction call sites | Hang or crash with no input-dependent pattern; SIGILL; fake "missing library" | No network, or wrong arch/kernel after a long time sunk | Cost, access and risk of damaging the device |
| **Signal to move on** | The answer depends on a value that exists only at runtime | More than ~2 missing libs, or syscalls polling a device node | 20–30 minutes with nothing reachable | Hardware not obtainable, so re-triage acquisition |
| **Cost** | Lowest | Low | Medium | Highest |

**Look-alike failures:** these symptoms resemble each other but need different fixes.

| Symptom | Looks like | Actually is | Fix |
| --- | --- | --- | --- |
| "File not found" on the binary | Missing library | No `chroot`, so the interpreter path resolved against the **host** | Run inside the firmware root |
| SIGILL or garbage instructions | Broken tool | Right ISA family, **wrong byte order** (`mips` vs `mipsel`) | Pin LSB/MSB with `file`, pick the matching `qemu-<arch>-static` |
| Hang, no input-dependent pattern | Bug in the target | Hit the NVRAM/hardware edge, which qemu-user cannot cover | Move to system mode + NVRAM shim |
| Boot fails in system mode | Need an exact SoC model | Usually **config-store-specific**, not silicon-specific | Check `nvram_*` call sites before chasing SoC models |

### Interleaved Practice Set

> [!question]  
> **Problem 1: The silent hang.** You run `file` on a router binary and it reports a 32-bit **MSB** MIPS ELF. You use the correct `qemu-<arch>-static` inside a chroot of the extracted filesystem. The program starts, then hangs forever. It behaves identically on every input you try. Disassembly shows a call to `acosNvramConfig_get` just before the code you care about. (a) What is the most likely cause? (b) Is more patching of the chroot the right next step? (c) What do you do?

> [!check]- Answer & Why  
> **(a)** You hit the **hardware/NVRAM stub problem**. The call site reaches a vendor config API with no backing store off-device, so it returns null or garbage or never returns. The hang is **not input-dependent**, which is the signal that you reached the edge of qemu-user rather than a bug in your setup.  
> **(b)** No. qemu-user emulates CPU instructions and redirected syscalls for one process. It never fabricates NVRAM, so patching libraries will not conjure a config store.  
> **(c)** Switch to **system mode with an NVRAM shim**, using a generic board profile (Malta for MIPS) and an architecture-matched kernel. This is exactly the "fails via NVRAM" decision trigger. Note that the byte order was already handled correctly, which is why you got as far as a hang rather than SIGILL.

> [!question]  
> **Problem 2: Two wrong turns.** A teammate tries to run an ARM-LSB binary with `qemu-armeb-static` and gets SIGILL. They switch to `qemu-arm-static` but run it *without* `chroot` and get "No such file or directory" pointing at the dynamic loader. They conclude, "the firmware must be missing its libraries, so we need hardware." Diagnose both failures and evaluate the conclusion.

> [!check]- Answer & Why  
> **First failure:** wrong **endianness**. `armeb` is big-endian, but the binary is LSB, so the instruction stream decodes incorrectly and surfaces as SIGILL instead of a clear "wrong tool" message. The fix is to read the `file` output (LSB/MSB) *first*, then pick the matching tool.  
> **Second failure:** missing **jail boundary**. Without `chroot`, the binary's interpreter path resolves against the *host* filesystem, so "file not found" masquerades as a missing-library problem. The libraries may be fine.  
> **Conclusion is unsupported.** Neither failure is evidence that emulation is insufficient (Q4). Fix the two setup errors first. Also, the stop rule is "more than ~2 genuinely missing libraries" or device-node polling, and neither has been observed.

> [!question]  
> **Problem 3: The wrong prerequisite.** You are 25 minutes into a system-mode attempt. A teammate says, "Before we emulate, we have to get past the device's U-Boot signature check and console lockout, since the emulator won't boot a protected image." Meanwhile, you still cannot reach the network and are unsure the kernel matches the architecture. (a) Is the teammate right? (b) What does your time budget say to do now?

> [!check]- Answer & Why  
> **(a)** No. System-mode emulation here **starts the kernel directly** in QEMU rather than letting a real bootloader hand off to it (the ch04 boot-stage chain). Bootloader-level protections such as signature checks and console lockout apply to the *real device's* boot path, so they are irrelevant inside QEMU.  
> **(b)** You have used your 20–30 minute budget without a reachable network or confirmed arch/kernel. **Fall back to scoped user-mode emulation of the single binary** you care about, and verify the arch and kernel assumption. Before sinking more time, check `nvram_*` call sites to see whether the failure is config-store-specific rather than silicon-specific.

> [!question]  
> **Problem 4: One device, three claims.** You are told to assess a router firmware and have a clean extracted filesystem with the architecture known. For each claim, name the route and give **one checkable reason**:  
> **Claim A:** A default admin password string is embedded in a binary in the filesystem.  
> **Claim B:** The web handler takes a different branch depending on a value it reads with `nvram_get`.  
> **Claim C:** A bug only triggers on the device's real wireless driver responses. You cannot obtain the device, and no one has a lab unit.

> [!check]- Answer & Why  
> **Claim A: Static.** Q3 = no: a string embedded in the file is self-contained and visible without running anything. Anything more is wasted cost.  
> **Claim B: Emulate.** Q3 = yes (the branch depends on a runtime value from `nvram_get`) and Q4 = yes (a shim can supply the config values). Start with the smallest tool that works, then move to system mode + NVRAM shim if user-mode fails on `/dev/nvram`.  
> **Claim C: Neither emulation nor hardware.** Q3 = yes, Q4 = no (it needs real driver behavior that a generic board cannot supply), Q5 = no (no device). The framework says **stop and re-triage toward a different acquisition channel**. Buying hardware is not the only exit from this branch.  
> The lesson is that the framework answers "which route for *this specific question*," so one device can legitimately need all three.

### Novel Transfer Challenge

> [!question]  
> You inherit the firmware for a small ARM (little-endian) Linux smart plug. You have a clean extracted filesystem. The vendor daemon `plugd` does three things:
>
> 1. Contains a hardcoded cloud URL.
> 2. Calls `nvram_get` for its config, then listens on a network port for a pairing message.
> 3. Polls a hardware button through a device node to decide whether to enter "pairing mode."
>
> Your manager asks: *"Can an unauthenticated network message put this device into pairing mode?"*
>
> Describe your route using the chapter's framework: which questions you ask, in what order, your first tool, your failure signals, your time limit, and what you would do if your first attempt fails. State the one checkable reason behind each route choice.

> [!check]- Answer & Why  
> **Gate first (Q1/Q2):** the architecture is known (ARM, LSB) and the filesystem is clean, so this is a route question, not a re-triage.  
> **Q3: Does the answer need runtime behavior?** Partly. The cloud URL (item 1) is static: it is a string in the file, so no emulation is needed for that fact. But the pairing question depends on the `nvram_get` values and the button device node (items 2 and 3), which are runtime-dependent. Static alone will not show the failure path on those call sites.  
> **Q4: Is emulation sufficient?** Plausibly yes. The `nvram_get` side is the textbook case a shim covers. Check the `nvram_*` call sites *before* assuming anything silicon-specific.  
> **Plan:**
>
> 1. Pin down the byte order with `file` (LSB, so `qemu-arm-static`, not `armeb`). Run inside a `chroot` so the interpreter resolves against the firmware root.
> 2. Try scoped user-mode emulation of `plugd`. Expect a hang or crash from `nvram_get` or the button polling, which is the stub problem again.
> 3. Seeing `/dev/nvram` reads or device-node polling is the **decision trigger to switch to system mode**: a generic board profile (vexpress for ARM), an architecture-matched kernel and an NVRAM shim. Then test the network port directly.
> 4. **Time discipline:** 20–30 minutes to a reachable network with confirmed arch/kernel. If you miss that, fall back to scoped user-mode of `plugd` alone and use static reading to work out which branch the button value selects.  
>    **Hardware** only enters if the pairing decision truly depends on real button or radio behavior that emulation cannot reproduce (Q4 = no) *and* a unit is accessible (Q5 = yes). If no unit exists, re-triage toward another acquisition channel instead of treating hardware as the only exit.  
>    **Why this synthesis works:** it combines the stub problem (unit 1), the single-process limits of qemu-user and its endianness/chroot traps (unit 2), the NVRAM shim and time budget (unit 3), and the per-question routing rule (unit 4). Note that one device here legitimately needs both static (the URL) and emulation (the pairing path).
