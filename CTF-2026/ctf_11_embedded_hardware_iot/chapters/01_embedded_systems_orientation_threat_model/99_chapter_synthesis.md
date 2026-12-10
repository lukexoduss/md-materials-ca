## Chapter 1 Synthesis: Embedded Systems Orientation & Threat Model

This chapter gave you one workflow. Identify the chip, predict the platform, map the attack surface, rank it by access cost, then triage the blob. Every step either narrows your expectations or tells you to go back and check the previous step.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Part number"] --> B["Memory size and MMU facts"]
    B --> C["Platform prediction"]
    C --> D["MCU class: KB-scale memory, no MMU"]
    C --> E["Linux-capable SoC: MB-scale memory, MMU"]
    D --> F["Expect one tailored program, MMIO register access"]
    E --> G["Expect kernel and filesystem, syscall I/O"]
    F --> H["Analyse code and register accesses"]
    G --> I["Analyse separate programs and their syscalls"]
    C --> J["Attack surface map: Physical I10, Network I2, Update-channel I4"]
    J --> K["Rank by access-cost ladder, rung 0 to rung 4"]
    K --> L["Open the blob: file, then strings, then binwalk -B"]
    L --> M["Blob is a container of containers: partitions behind wrapper headers"]
    M --> H
    M --> I
    L -. "Contradictory evidence" .-> N["Re-check the chip and that the file belongs to it"]
    N -.-> A
```

How to read it:

- The top row is the prediction chain. Facts about the chip decide what you expect inside the blob.
- The middle branch is the access question. Enumerate all three surface categories, rank them by cost, and only then open the blob.
- The bottom loop is the safety valve. If the bytes disagree with your prediction, go back to the chip and check that the file really belongs to it.

### Side-by-Side Discrimination Table

| Pair | Use / meaning of A | Use / meaning of B | Failure mode when confused |
| --- | --- | --- | --- |
| **MCU vs Linux-capable SoC** | **MCU:** CPU core, flash, SRAM and peripherals on one chip, running one dedicated program. Expect KB-scale memory and no MMU. | **Linux-capable SoC:** a highly integrated chip with MB-scale memory and an MMU. Expect a kernel and a filesystem. | Treating the word "SoC" on a datasheet as proof of Linux, or assuming every smart device runs Linux. You then hunt for a filesystem that does not exist. |
| **MMIO vs syscall I/O** | **MMIO:** hardware is controlled by loads and stores to addresses. Look for register accesses in the code. | **Syscall I/O:** a program asks the kernel to do the work. Look at the syscalls of separate programs. | Believing only microcontrollers use memory-mapped registers. Kernel and driver code on a SoC uses them too. |
| **Physical vs Network vs Update-channel** | **Physical (I10):** needs proximity plus signal tooling. The cost floor is set by physics. | **Network (I2):** a reachable live service. **Update-channel (I4):** the delivery mechanism that feeds the device. | Treating the blob as the only real surface and the pins as flavor text. Also ranking Network as cheapest when the update path is often softer than the live service. |
| **Cheap rungs vs expensive rungs** | **Rung 0 ($0):** blob or reachable service. **Rungs 1–2 ($5–15):** UART, non-destructive. | **Rung 3 ($20–40):** JTAG/SWD, non-destructive if unfused. **Rung 4 ($15–150+):** chip-off, destructive. | Jumping to chip-off before trying a free or non-destructive rung. Or ignoring a board photo that shows a reachable header. |
| **`file` vs `strings` vs `binwalk -B`** | **`file`:** identifies only the outermost wrapper, because it sees the start. | **`strings`:** surfaces readable text, but is noisy and misses compressed regions. **`binwalk -B`:** a signature scan across the whole blob. | Expecting `file` to describe the whole blob, or expecting `strings` to reveal `linux`, `busybox` or `squashfs` names. |
| **Blob vs program vs container image** | **Blob:** a container of containers, with partitions such as bootloader, kernel, rootfs and config behind wrapper headers. | **Single program:** one compiled binary. **Container image:** has a manifest and no kernel. | Analysing a `.bin` as one program. Or using the container-image analogy and expecting an index that the blob often lacks. |
| **"No row" vs "no content"** | **No binwalk row:** the scan found no known signature. | **No content:** the region is actually empty. | Concluding there is nothing there. Plain-text or unsigned regions are invisible to a signature scan. |
| **"File listing" vs "extractable filesystem"** | **File listing:** a list of names or paths seen in the data. | **Extractable filesystem:** a recognisable filesystem structure you can actually unpack. | Taking a list of names as proof that unpacking will work. |

### Interleaved Practice Set

> [!question]  
> **Problem 1: The datasheet says one thing, the blob says another.**  
> A vendor sheet lists the chip as having 256 KB of flash, 64 KB of SRAM and no MMU. You have a 256 KB firmware blob. `file` reports `data`, `strings` prints a few hundred lines of log-style messages, and `binwalk -B` returns no rows.  
> (a) What platform do you predict, and what do you expect to find? (b) Does the empty `binwalk` result mean the blob contains nothing worth analysing? (c) What would you analyse next?

> [!check]- Answer & Why  
> (a) This is an MCU-class platform. KB-scale on-chip memory with no MMU means you should expect **one tailored program**, not a kernel and filesystem.  
> (b) No. *No row* is not *no content*. Unsigned or plain-text regions are invisible to a signature scan, and on an MCU the whole blob may simply be one program with no wrappers to find. The empty result is consistent with your prediction.  
> (c) Analyse the **code and its register accesses** (MMIO), not separate programs and syscalls. The `strings` output is a useful starting point, but it is a reading aid, not a verdict.

> [!question]  
> **Problem 2: Enumerate before you rank.**  
> A challenge gives you a firmware blob, a photo of the board showing a 4-pin header, and a README describing how the device downloads updates over HTTP. A teammate says, "Just open the blob, the pins are decoration."  
> (a) Name the three surface categories and the OWASP IoT Top 10 item for each. (b) Rank the surfaces visible here by access cost. (c) Why is the teammate's claim refuted?

> [!check]- Answer & Why  
> (a) **Physical (I10)**, **Network (I2)** and **Update-channel (I4)**.  
> (b) The blob itself is rung 0 ($0). The documented update path is also cheap, because vendors tend to harden the live service more than the delivery mechanism feeding it. The 4-pin header suggests UART, rung 1–2 ($5–15, non-destructive). JTAG/SWD would be rung 3 and chip-off rung 4, both costlier.  
> (c) A board photo or documented update path is **evidence a surface is reachable**, not decoration. OWASP treats physical hardening (I10) as its own category, and neither physical review nor firmware/network review can substitute for the other. Enumerate first, rank second, and only then open the blob.

> [!question]  
> **Problem 3: Which claim survives?**  
> Mark each statement as *supported* or *refuted*, and give the reason in one line.
>
> 1. "`file` said `data`, so there is no filesystem in the blob."
> 2. "The part number shows a SoC, so the device runs Linux."
> 3. "`strings` gave 1740 noisy lines and no match for `linux`, `busybox` or `squashfs`, so I should move to `binwalk -B` and state why."
> 4. "The firmware `.bin` is just one compiled program."

> [!check]- Answer & Why
>
> 1. **Refuted.** `file` sees only the start, so it answers only about the outermost wrapper. A filesystem can sit further in.
> 2. **Refuted.** The label SoC does not prove Linux. Check memory size and whether there is an MMU first.
> 3. **Supported.** `strings` did not give you the program's names, so the next step in the triage order (`file`, then `strings`, then `binwalk -B`) is justified, and you can state the reason: you need a signature scan across the whole blob.
> 4. **Refuted.** A blob is a container of containers made of partitions behind wrapper headers. It is not one compiled program, and it is not like a container image, since a blob carries its own kernel and often no index.

> [!question]  
> **Problem 4: The bytes disagree with the prediction.**  
> You predicted a Linux-capable SoC from the part number. `binwalk -B` shows only a tiny bootloader-sized hit, and the blob is 64 KB. The challenge also lists a different part number in a photo caption. What do you do, and what do you not conclude?

> [!check]- Answer & Why  
> Treat it as **contradictory evidence**: go back and re-check the chip, and check that this file actually belongs to it. A 64 KB blob does not fit a platform you expect to carry a kernel and filesystem, and the second part number suggests the file or the label may belong to a different chip.  
> Do not conclude "there is nothing here" from a thin scan, and do not keep forcing the Linux prediction. Rerun the chain from the part number: memory, MMU, platform prediction, firmware checks.

### Novel Transfer Challenge

> [!question]  
> **A smart plant-watering controller you have never seen.**  
> The vendor's marketing says the controller uses a "Wi-Fi SoC." Its spec sheet shows 2 MB of flash, 400 KB of on-chip SRAM and no MMU. You are given a 2 MB blob and a note that firmware updates are fetched over plain HTTP from a vendor server. The board photo shows an unpopulated 3-pin footprint near the chip. `file` reports `data`, and `binwalk -B` finds one compressed-data hit and nothing else.  
> (a) What platform do you predict, and what does the "SoC" label change? (b) What do you expect the blob to contain, and what will you analyse? (c) Enumerate and rank the attack surfaces from cheapest to costliest. (d) What single piece of evidence would make you stop and re-check your prediction?

> [!check]- Answer & Why  
> (a) Predict an **MCU-class platform**. The memory figures (KB-scale SRAM, no MMU) decide this. The label SoC does not prove Linux, so it changes nothing here. It only says the chip integrates a Wi-Fi radio.  
> (b) Expect **one tailored program**, possibly with compressed assets. The single compressed-data hit is just a region the scan recognised, and *no more rows* is not *no more content*. Analyse **the code and its register accesses** (MMIO), not separate programs and syscalls. Do not expect an extractable filesystem, and do not treat the hit as proof of one.  
> (c) Enumerate all three categories first:
>
> - **Rung 0 ($0):** the blob you already have, plus the **Update-channel (I4)**. The plain-HTTP update path is a likely soft spot, since vendors usually harden the live service more than the delivery mechanism. The **Network (I2)** surface (any service the device exposes) also sits at this cheap end.
> - **Rungs 1–2 ($5–15):** the 3-pin footprint is evidence of a possible **UART** (Physical, I10). It is unpopulated, so it needs soldering, and it is non-destructive.
> - **Rung 3 ($20–40):** JTAG/SWD, non-destructive if unfused.
> - **Rung 4 ($15–150+):** chip-off, destructive, so last.  
>   Physical cost is high because it needs proximity and signal tooling, so the cost floor is set by physics, not skill.  
>   (d) Anything that contradicts the MCU prediction, such as a recognisable kernel or filesystem signature, or a blob far larger or smaller than the memory facts allow. The response is the chapter's loop: re-check the chip, and check that the file belongs to it.
>
> **Field check:** *Which chip, how much memory, MMU or not, and do the bytes agree?*
