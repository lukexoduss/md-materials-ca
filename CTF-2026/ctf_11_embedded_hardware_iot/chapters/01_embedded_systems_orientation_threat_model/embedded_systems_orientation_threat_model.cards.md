---
deck: Tech::CA-CTF::ctf_11_embedded_hardware_iot
tags: [weave, ch01]
status: draft
---

<!-- anki-mod: 1796868528 -->
<!-- anki-hash: 235c7d7b39 -->
<!-- anki-id: 1796868528548 -->
<!-- status: approved -->
Q: [Ch01 / MCU vs CPU vs SoC] Why does a chip's part number let you predict how to analyse its firmware before you open any file?  
A: The part number gives you its memory sizes and whether it has an MMU, and those facts fix the platform class, which tells you what the firmware should look like.  
Extra: Part number → memory and MMU facts → platform prediction → firmware checks.
---
<!-- anki-mod: 1796868528 -->
<!-- anki-hash: bca8fdc3eb -->
<!-- anki-id: 1796868528669 -->
<!-- status: approved -->
Q: [Ch01 / MCU vs CPU vs SoC] A target has KB-scale on-chip memory and no MMU. What do you expect the firmware to be, and what do you analyse?  
A: One tailored program with no kernel or filesystem. Analyse its code and its register accesses.  
Extra: With no MMU and so little memory, there is no room for an OS that separates programs.
---
<!-- anki-mod: 1796868528 -->
<!-- anki-hash: 3b89ad7fd6 -->
<!-- anki-id: 1796868528792 -->
<!-- status: approved -->
Q: [Ch01 / MCU vs CPU vs SoC] A target is a Linux-capable SoC. What do you expect to find, and what do you analyse?  
A: A kernel and a filesystem. Analyse the separate programs on it and the syscalls they make.  
Extra: The work shifts from reading raw register access to reading userland programs.
---
<!-- anki-mod: 1796868528 -->
<!-- anki-hash: e9fff6c142 -->
<!-- anki-id: 1796868528912 -->
<!-- status: approved -->
Q: [Ch01 / MCU vs CPU vs SoC] How does a program reach hardware on an MCU compared with a Linux userland program?  
A: On an MCU the program does MMIO, loads and stores to peripheral addresses. A Linux userland program makes a syscall and the kernel does the I/O.  
Extra: Spotting MMIO accesses in code points to bare-metal, while syscalls point to a kernel underneath.
---
<!-- anki-mod: 1796868529 -->
<!-- anki-hash: 27ed2173dc -->
<!-- anki-id: 1796868529038 -->
<!-- status: approved -->
Q: [Ch01 / MCU vs CPU vs SoC] Why is the claim "the label SoC proves the device runs Linux" wrong?  
A: SoC only means a highly integrated chip, and Linux needs enough memory and an MMU on top of that.  
Extra: In this course "SoC" names the Linux-capable class, so confirm it from memory size and MMU, not from the name.
---
<!-- anki-mod: 1796868529 -->
<!-- anki-hash: 58ff01a70f -->
<!-- anki-id: 1796868529167 -->
<!-- status: approved -->
Q: [Ch01 / MCU vs CPU vs SoC] Is "only microcontrollers use memory-mapped registers" true? What is wrong with it?  
A: No. Linux-capable SoCs use MMIO too, but the kernel's drivers do it, not the application.  
Extra: MMIO is how hardware is controlled everywhere, and what changes is which layer performs it.
---
<!-- anki-mod: 1796868529 -->
<!-- anki-hash: be4fc195ec -->
<!-- anki-id: 1796868529292 -->
<!-- status: approved -->
Q: [Ch01 / MCU vs CPU vs SoC] A file listing shows a squashfs filename in a firmware package. Why does that not prove an extractable filesystem exists?  
A: A name or listing is only a claim. You still have to confirm that the bytes of that region really match.  
Extra: The field check ends with "do the bytes agree?", and evidence from the chip and from the file must line up.
---
<!-- anki-mod: 1796868529 -->
<!-- anki-hash: 13608310ed -->
<!-- anki-id: 1796868529418 -->
<!-- status: approved -->
Q: [Ch01 / MCU vs CPU vs SoC] The part number says a small MCU with 64 KB SRAM and no MMU, but the file you were given looks like a multi-megabyte Linux-style image. What do you do first?  
A: Treat it as contradictory evidence and re-check the chip identification and whether the file actually belongs to that chip.  
Extra: Either the chip was misidentified or the file came from a different device, so analysing it unchecked wastes effort.
---
<!-- anki-mod: 1796868529 -->
<!-- anki-hash: c6a9de84a4 -->
<!-- anki-id: 1796868529549 -->
<!-- status: approved -->
Q: [Ch01 / Attack Surface Map] Which attack-surface category corresponds to OWASP IoT Top 10 I4 (lack of a secure update mechanism)?  
A: Update-channel.  
Extra: Physical maps to I10 and Network to I2, and each is a separate category that the others cannot substitute for.
---
<!-- anki-mod: 1796868529 -->
<!-- anki-hash: 8ac6325d0d -->
<!-- anki-id: 1796868529688 -->
<!-- status: approved -->
Q: [Ch01 / Attack Surface Map] Why is the cost of physical attack surfaces high even for a skilled attacker?  
A: Physical access needs spatial and temporal proximity to the device plus signal tooling, so the cost floor comes from physics.  
Extra: Skill can reduce effort on a rung but cannot remove the need to be there with a probe.
---
<!-- anki-mod: 1796868529 -->
<!-- anki-hash: 2d3cf90cb4 -->
<!-- anki-id: 1796868529818 -->
<!-- status: approved -->
Q: [Ch01 / Attack Surface Map] Why is the update channel often cheaper to attack than the live network service?  
A: Vendors tend to harden the running service more than the delivery mechanism that feeds it.  
Extra: A weakly protected update path can hand over the same firmware or code execution at lower cost.
---
<!-- anki-mod: 1796868529 -->
<!-- anki-hash: 10cb21e007 -->
<!-- anki-id: 1796868529942 -->
<!-- status: approved -->
Q: [Ch01 / Attack Surface Map] Compare rung 1–2 (UART) with rung 3 (JTAG/SWD) on cost and risk to the board.  
A: UART costs about $5–15 and is non-destructive. JTAG/SWD costs about $20–40 and is non-destructive only if the debug port is unfused.  
Extra: If debug is fused off, rung 3 stops being cheap and you must climb to costlier options.
---
<!-- anki-mod: 1796868530 -->
<!-- anki-hash: 3de72a3ab7 -->
<!-- anki-id: 1796868530068 -->
<!-- status: approved -->
Q: [Ch01 / Attack Surface Map] Why does chip-off sit at the top of the access-cost ladder?  
A: It is destructive, it costs about $15–150+, and it can only be done once per board.  
Extra: Rungs 0–3 leave the target intact, so you exhaust them before committing to rung 4.
---
<!-- anki-mod: 1796868530 -->
<!-- anki-hash: a2c789b4de -->
<!-- anki-id: 1796868530187 -->
<!-- status: approved -->
Q: [Ch01 / Attack Surface Map] A challenge gives you a .bin and a board photo showing an unlabelled 4-pin header. What is the correct order of work?  
A: Enumerate the surfaces, rank them by access cost, then open the blob.  
Extra: The photo is evidence that a surface is reachable, so ranking comes before diving into the first artefact.
---
<!-- anki-mod: 1796868530 -->
<!-- anki-hash: d7b7e18ac4 -->
<!-- anki-id: 1796868530317 -->
<!-- status: approved -->
Q: [Ch01 / Attack Surface Map] Why is "physical pins are flavor text in a software-framed challenge" wrong?  
A: Some challenges require them. DVRF's own documentation needs UART for its pwnables, and OWASP treats physical hardening (I10) as a category that firmware or network review cannot replace.  
Extra: Challenge materials that mention hardware are describing a real access route.
---
<!-- anki-mod: 1796868530 -->
<!-- anki-hash: cbea091942 -->
<!-- anki-id: 1796868530447 -->
<!-- status: approved -->
Q: [Ch01 / Attack Surface Map] Documentation says the device updates over HTTP from a vendor server. Which surface does that expose, and why is it a lead?  
A: The update-channel surface. It is a documented path by which code reaches the device, and it is often weaker than the live service.  
Extra: A documented update path is evidence that the surface is reachable.
---
<!-- anki-mod: 1796868530 -->
<!-- anki-hash: d55e8dbfc0 -->
<!-- anki-id: 1796868530586 -->
<!-- status: approved -->
Q: [Ch01 / Firmware vs Software] Why is a firmware `.bin` not "one compiled program"?  
A: It is a container of containers: a bundle of partitions such as bootloader, kernel, rootfs and config behind wrapper headers.  
Extra: Flash is one strip, vendors split it into regions so parts can be replaced independently, and packaging glues them together.
---
<!-- anki-mod: 1796868530 -->
<!-- anki-hash: 5d955fd7cd -->
<!-- anki-id: 1796868530736 -->
<!-- status: approved -->
Q: [Ch01 / Firmware vs Software] Why does `file` on a firmware blob tell you little about its contents?  
A: It reads only the start of the file, so it identifies only the outermost wrapper.  
Extra: Regions deeper in the blob need a signature scan such as `binwalk -B`.
---
<!-- anki-mod: 1796868530 -->
<!-- anki-hash: 8683a14ed3 -->
<!-- anki-id: 1796868530857 -->
<!-- status: approved -->
Q: [Ch01 / Firmware vs Software] Why is a firmware blob a poor match for a container image?  
A: A container image has a manifest and no kernel, while a blob carries its own kernel and often has no index.  
Extra: You cannot list a blob's contents from a manifest, so you have to find the regions by scanning.
---
<!-- anki-mod: 1796868530 -->
<!-- anki-hash: 9e677afdf1 -->
<!-- anki-id: 1796868530996 -->
<!-- status: approved -->
Q: [Ch01 / Firmware vs Software] `strings` on a blob returns 1,740 noisy lines and zero hits for `linux`, `busybox` and `squashfs`. Is that evidence the blob lacks them?  
A: No. Compressed or packed regions hide their text, so `strings` can miss everything inside them.  
Extra: Switch to a signature scan with `binwalk -B` instead of drawing conclusions from the missing strings.
---
<!-- anki-mod: 1796868531 -->
<!-- anki-hash: 49d709b36b -->
<!-- anki-id: 1796868531111 -->
<!-- status: approved -->
Q: [Ch01 / Firmware vs Software] `binwalk -B` finds no signature rows in a blob. What may you conclude?  
A: Only that no known signature was matched. Plain-text or unsigned regions can still hold content.  
Extra: No row does not mean no content, because a signature scan cannot see what has no signature.
---
<!-- anki-mod: 1796868531 -->
<!-- anki-hash: 8257270af4 -->
<!-- anki-id: 1796868531237 -->
<!-- status: approved -->
Q: [Ch01 / Firmware vs Software] What is the triage order for an unknown blob, and what rule governs each step?  
A: `file`, then `strings`, then `binwalk -B`, with a stated reason for each step before you move to the next.  
Extra: Each step answers a different question, so the reason keeps you from running tools by habit.
---
<!-- anki-mod: 1796868531 -->
<!-- anki-hash: d2c2d689e1 -->
<!-- anki-id: 1796868531381 -->
<!-- status: approved -->
Q: [Ch01 / Integration] `binwalk -B` shows a Linux kernel and a squashfs at separate offsets in a blob, and the chip has an MMU and MB-scale memory. What do you predict, and what do you analyse?  
A: A Linux-capable SoC platform. Extract the filesystem and analyse its separate programs and their syscalls.  
Extra: The blob evidence and the chip evidence agree, which is what the field check asks for.
