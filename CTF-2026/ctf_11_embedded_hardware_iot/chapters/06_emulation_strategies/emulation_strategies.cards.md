---
deck: Tech::CA-CTF::ctf_11_embedded_hardware_iot
tags: [weave, ch06]
status: draft
---

<!-- anki-mod: 1796868546 -->
<!-- anki-hash: 83ea74a5b6 -->
<!-- anki-id: 1796868546015 -->
<!-- status: approved -->
**[Ch06 / Why Emulate At All]**  
Q: Why does calling `nvram_get` off the original device commonly crash or hang instead of returning an error?  
A: The vendor hardware-abstraction call has no backing store or driver off-device, so it returns null or garbage, or never returns.  
Extra: The code path depends on state that exists only on the native device, so execution dies before reaching the logic you wanted to study.
---
<!-- anki-mod: 1796868546 -->
<!-- anki-hash: defb7f57d3 -->
<!-- anki-id: 1796868546135 -->
<!-- status: approved -->
**[Ch06 / Why Emulate At All]**  
Q: What is the causal chain at a hardware-abstraction call site, and where does it split?  
A: Call site → is the real backing store or driver present? Yes: a real value and one determined branch. No: null, garbage, or no return, ending in a crash or hang.  
Extra: The split is about the environment, not the code, which is why disassembly alone can't tell you which side you'll land on.
---
<!-- anki-mod: 1796868546 -->
<!-- anki-hash: 2ec1295326 -->
<!-- anki-id: 1796868546260 -->
<!-- status: approved -->
**[Ch06 / Why Emulate At All]**  
Q: Static analysis is fine for a DVRF-style stack overflow, but not for code that calls `acosNvramConfig`. What separates the two?  
A: The overflow logic is self-contained in the binary, while the NVRAM call returns a runtime-dependent value that disassembly can't show.  
Extra: "Static is always sufficient" fails the moment a call site reaches persistent-config or hardware APIs.
---
<!-- anki-mod: 1796868546 -->
<!-- anki-hash: ce81d70cfa -->
<!-- anki-id: 1796868546390 -->
<!-- status: approved -->
**[Ch06 / User-Mode QEMU]**  
Q: `file` reports an ELF `e_machine` that doesn't match your host CPU. What do you need before anything else, and what must you settle first?  
A: A matching `qemu-<arch>-static`, with endianness (LSB vs MSB) pinned down first.  
Extra: The architecture family alone doesn't select the emulator, because byte order picks the binary variant (e.g. `mips` vs `mipsel`).
---
<!-- anki-mod: 1796868546 -->
<!-- anki-hash: cfa007a6d7 -->
<!-- anki-id: 1796868546520 -->
<!-- status: approved -->
**[Ch06 / User-Mode QEMU]**  
Q: How does picking `qemu-mips-static` for a little-endian MIPS binary usually show up?  
A: As SIGILL or garbage behavior, not a clean "wrong tool" message.  
Extra: The instruction stream gets decoded with the wrong byte order, so failures look like random corruption rather than a configuration error.
---
<!-- anki-mod: 1796868546 -->
<!-- anki-hash: b5c02d3b32 -->
<!-- anki-id: 1796868546647 -->
<!-- status: approved -->
**[Ch06 / User-Mode QEMU]**  
Q: Why does running `qemu-<arch>-static ./binary` without `chroot` often give a misleading "file not found"?  
A: The binary's interpreter and library paths resolve against the host filesystem, not the firmware's root.  
Extra: It looks like a missing library but is really a missing jail boundary, so the fix is `chroot` into the extracted rootfs, not hunting for libraries.
---
<!-- anki-mod: 1796868546 -->
<!-- anki-hash: 2386bd00a6 -->
<!-- anki-id: 1796868546766 -->
<!-- status: approved -->
**[Ch06 / User-Mode QEMU]**  
Q: What does qemu-user emulate, and what does it never provide?  
A: It emulates CPU instructions plus redirected syscalls for one process. It never provides hardware state such as NVRAM, GPIO, or radios.  
Extra: A hang or crash with no input-dependent pattern usually means you've hit this edge, not that the tool is broken.
---
<!-- anki-mod: 1796868546 -->
<!-- anki-hash: 691423077c -->
<!-- anki-id: 1796868546885 -->
<!-- status: approved -->
**[Ch06 / User-Mode QEMU]**  
Q: What signals say to stop patching a user-mode chroot and change strategy?  
A: More than ~2 genuinely missing shared libraries, or a syscall pattern that polls a device node rather than stdio.  
Extra: Past this point each patch fixes one symptom while the underlying dependency is the device environment itself.
---
<!-- anki-mod: 1796868547 -->
<!-- anki-hash: 405f835fa4 -->
<!-- anki-id: 1796868547021 -->
<!-- status: approved -->
**[Ch06 / System-Mode & NVRAM Faking]**  
Q: A user-mode-emulated binary fails on `/dev/nvram` reads and `fork`-heavy startup. What is the right next move, and what is the wrong one?  
A: Switch to system-mode emulation plus an NVRAM shim, not simply "bigger" user-mode emulation.  
Extra: These failures come from missing kernel and device context, which user-mode emulation structurally cannot supply.
---
<!-- anki-mod: 1796868547 -->
<!-- anki-hash: 15d740c5d4 -->
<!-- anki-id: 1796868547137 -->
<!-- status: approved -->
**[Ch06 / System-Mode & NVRAM Faking]**  
Q: Why is a generic board profile (Malta for MIPS, vexpress for ARM) usually enough to boot vendor userspace?  
A: Userspace talks to Linux's driver model, not to the vendor SoC directly, so an architecture-matched kernel plus the NVRAM shim satisfies it.  
Extra: The vendor silicon matters only where userspace reaches past the driver abstraction.
---
<!-- anki-mod: 1796868547 -->
<!-- anki-hash: 8c80c5d7e9 -->
<!-- anki-id: 1796868547261 -->
<!-- status: approved -->
**[Ch06 / System-Mode & NVRAM Faking]**  
Q: What is the common error when a system-mode boot fails, and what should you check first?  
A: Chasing an exact SoC machine model in QEMU. First check `nvram_*` call sites to see whether the failure is config-store-specific rather than silicon-specific.  
Extra: Config-store failures are cheap to shim, while exact-SoC emulation is expensive and often unnecessary.
---
<!-- anki-mod: 1796868547 -->
<!-- anki-hash: 74d19e5489 -->
<!-- anki-id: 1796868547385 -->
<!-- status: approved -->
**[Ch06 / System-Mode & NVRAM Faking]**  
Q: What time discipline bounds a Firmadyne-style attempt?  
A: 20–30 minutes to reach a reachable network and a confirmed-correct arch and kernel, otherwise fall back to scoped user-mode emulation of the single binary.  
Extra: The cap prevents an open-ended sink of effort when the question only needs one binary running.
---
<!-- anki-mod: 1796868547 -->
<!-- anki-hash: 796fe7e1de -->
<!-- anki-id: 1796868547510 -->
<!-- status: approved -->
**[Ch06 / System-Mode & NVRAM Faking]**  
Q: Why are the bootloader protections you saw in a U-Boot log (signature checks, console lockout) irrelevant under system-mode QEMU?  
A: Emulation starts the kernel directly, skipping the bootloader handoff chain that those protections guard.  
Extra: They matter for hardware-route work (UART access) but are bypassed entirely when you control the kernel entry point.
---
<!-- anki-mod: 1796868547 -->
<!-- anki-hash: bc8c149c4f -->
<!-- anki-id: 1796868547640 -->
<!-- status: approved -->
**[Ch06 / Static vs Emulation vs Hardware]**  
Q: In the route decision, what does Q3 = no ("is runtime behavior needed?") imply?  
A: Static analysis is sufficient, and any further emulation or hardware work is wasted cost.  
Extra: Route choice follows the specific claim you need to verify, not how interesting the device is.
---
<!-- anki-mod: 1796868547 -->
<!-- anki-hash: f790d930ff -->
<!-- anki-id: 1796868547761 -->
<!-- status: approved -->
**[Ch06 / Static vs Emulation vs Hardware]**  
Q: Runtime behavior is needed, emulation is insufficient, and hardware is not accessible. What is the correct exit?  
A: Stop and re-triage toward a different acquisition channel.  
Extra: Buying hardware is never the only listed exit from this branch, since firmware dumps or alternative sources may satisfy the need.
---
<!-- anki-mod: 1796868547 -->
<!-- anki-hash: 9dad80e2c5 -->
<!-- anki-id: 1796868547884 -->
<!-- status: approved -->
**[Ch06 / Static vs Emulation vs Hardware]**  
Q: What does Q1 or Q2 = no (architecture unknown, or filesystem not clean) tell you about the next step?  
A: It's an acquisition and identification problem to re-triage, not a route choice.  
Extra: Choosing emulate or hardware on an unidentified or corrupt image only moves the failure downstream.
---
<!-- anki-mod: 1796868548 -->
<!-- anki-hash: 8ead8ee40d -->
<!-- anki-id: 1796868548012 -->
<!-- status: approved -->
**[Ch06 / Static vs Emulation vs Hardware]**  
Q: Does the decision framework pick one route for a device overall, or for something narrower?  
A: It picks a route for one specific question, so the same device can need static for one claim and hardware for another (the DIR-619L exit check).  
Extra: Treating the route as per-device hides cheap static wins and overpays for hardware.
---
<!-- anki-mod: 1796868548 -->
<!-- anki-hash: 18ee89abd8 -->
<!-- anki-id: 1796868548137 -->
<!-- status: approved -->
**[Ch06 / Static vs Emulation vs Hardware]**  
Q: Your teammate says "let's just emulate it" on a new router firmware. What must accompany any route choice?  
A: One stated, checkable reason tied to the gating questions, not a default habit.  
Extra: A checkable reason (e.g. "Q3 = yes because the auth branch depends on an NVRAM value") lets you notice early when the route is wrong.
