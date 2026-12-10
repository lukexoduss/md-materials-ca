## Hardware-Access Decision Procedure

### Advance Organizer

You are at ch05.it04 — the last stop in Chapter 5 before the book turns to emulation strategy. Three things are already in your hands:

- **ch05.it02** gave you a way to *talk* to a UART once you've found one: sweep the baud ladder, read garbage-output as a mismatch signal, land on a readable console.
- **ch05.it03** gave you a way to *rehearse* JTAG/SWD workflows in Renode, with no physical board required, so OpenOCD-and-GDB muscle memory doesn't depend on owning hardware.
- **ch04.it04** taught you that boot chains can fight back — secure boot signature verification and console lockout can turn a UART header into a dead end before you've typed a single command.

None of those units told you *when to reach for which one*. That's this unit's job. In a national-finals setting with a visible clock, the losing move isn't picking the wrong tool — it's picking a *more invasive* tool than the evidence justifies, burning the clock, and sometimes bricking the only device your team has. The established concept **access-cost ranking** already told you that blob-only < UART < JTAG in raw cost. This unit adds the two missing ingredients — **risk** (can this step destroy the device?) and **timebox** (do you have the minutes left?) — and turns the three into a procedure you can run under pressure.

> [!question] Entry Prediction  
> A device has a UART header already broken out and silkscreened TX/RX/GND. You wire it up, sweep the common baud-rate ladder, and within 60 seconds you're sitting at an unauthenticated root shell. The board also has four unmarked test points nearby that look like they could be a JTAG TAP. Do you now probe those points too, since JTAG would give you deeper (register-level) access than a shell already gives you?
>
> Write your answer before reading on.

> [!check]- Answer & Why  
> No. You stop. The stated goal in this chapter's workflow is a usable shell on the filesystem, and you have one, at the cheapest, lowest-risk rung of the ladder. Probing unidentified test points with a JTAG probe risks shorting a reset or power line you haven't continuity-tested (voltage-level hazard, already established), for zero marginal benefit toward a goal you've already met. "Deeper access exists" is not the same as "deeper access is needed." That gap is exactly this unit's subject.

---

### Intuition to Formalism (Concreteness Fading)

**Concrete.** OWASP's IoTGoat is a deliberately-vulnerable router firmware image built for exactly this kind of training, distributed as a plain `.img` file — no device required. Running the chained ID procedure against it (`file` → `binwalk`) identifies it as a squashfs filesystem, little endian, with xz compression, which `unsquashfs`/`binwalk -e` extracts without touching any hardware. A filesystem-contents sweep of the extracted root (firmwalker is the common free tool here) over that image turns up two password hashes — one for root and one for a service account — sitting in plaintext-reachable files. Goal satisfied. No UART, no JTAG, no device in hand at all. [gitbook](https://open-2v.gitbook.com/url/book.redsquad.xyz/mobile-hacking/iot/iotgoat-owasp-or-walkthrough)

**Representational.** Lay IoTGoat next to two other real, publicly documented cases on one ladder:

| Rung | Case | What was needed to reach it | What it cost |
| --- | --- | --- | --- |
| Blob-only | OWASP IoTGoat | `file`→`binwalk`→`unsquashfs`→credential grep | $0, no hardware, minutes |
| UART | Rapid7 DEF CON 31 IoT Village IP camera | FTDI-to-USB adapter (~$5–10), correct baud, boot-interrupt | Low $, low risk, ~15–30 min for a novice |
| JTAG/SWD | TP-Link Archer C7 (Riverloop Security write-up) | Debug probe + SoC-matched OpenOCD target file + located TAP pins | Higher $, real bricking risk, ~45–90 min including config hunting |

Same underlying problem — "get inside the device" — three completely different price tags, because the *evidence needed to justify each rung* is different.

**Abstract invariant.** State it as a rule, not a feeling:

> Escalate exactly one rung up the access-cost ranking only when **(a)** the current rung's evidence shows the stated goal is *not yet* satisfied, **and** **(b)** you already have *positive evidence* the next rung is reachable within the remaining timebox (a header/TAP physically found, a plausible config obtainable). If either (a) or (b) fails, you stop or retreat — you do not escalate "because it's more powerful."

That's the **cost/risk/timebox decision framework** — new vocabulary for this unit, built directly on the access-cost ranking you already have, with risk and time added as hard constraints rather than afterthoughts.

---

### First-Principles Mechanism & Misconceptions

**Why UART is cheap and low-risk, mechanically.** A UART debug header is almost always a handful of exposed pads wired straight to the SoC's serial lines for factory test — no SoC-specific configuration file needed, just TX/RX/GND and a baud guess from the already-established ladder. The common workflow is: identify the UART, verify the baud rate, then get an interactive console, with firmware dumping as a possible follow-on step. Reading is almost always safe; you're listening to a transmit line the board was going to drive anyway. [srlabs](https://hitb24.srlabs.de/uart/Hacking_IOT_devices_using_UART.pdf)

**Why JTAG is expensive and carries real bricking risk, mechanically.** JTAG/SWD exposes a hardware debug port that can **halt the CPU core itself** and read or write raw memory/flash — independent of whatever software is or isn't running. That's exactly why it's the right tool when there is *no* usable console at all: the Riverloop Security write-up on a TP-Link Archer C7 connects a debug probe through OpenOCD using an SoC-matched configuration file, and the JTAG tap for the router's MIPS-based SoC responds to a scan, after which the core halts in MIPS32 mode at a reported program counter, letting the operator probe the flash directly and read out the vendor's firmware header — no shell, no OS cooperation required. But that same halt-and-write power is why a wrong SRST/TRST assertion or a write at the wrong flash offset can corrupt the one copy of firmware your target has. Bricking risk is asymmetric: UART read access rarely destroys anything; JTAG write access can, in one command. [riverloopsecurity](https://riverloopsecurity.com/blog/2021/07/hw-101-jtag-part3/)

**Boundary condition — JTAG can dead-end even when physically present.** The HITB "Hacking IoT devices using JTAG" material lists a documented failure mode: even after finding and wiring a TAP, a team can be stuck unable to craft a working OpenOCD configuration without the chip's datasheet. Physical access is necessary but not sufficient — you additionally need a matching `.cfg`, and if you can't derive or find one inside the timebox, the TAP you found is useless to you right now. [srlabs](https://hitb24.srlabs.de/jtag/Hacking_IOT_devices_using_JTAG.pdf)

> [!question] Predict  
> A locked-down IoT camera's UART drops you into a bootloader that refuses to auto-boot without a password — a secured console, not an open one. Your gut says "switch to JTAG, it's the next rung up." Before reading further: will JTAG definitely get you in?

> [!check]- Refute & Repair  
> Not necessarily — and a real, documented case shows why. Keysight's write-up on a secured embedded UART describes a device where, even after finding the UART, the auto-boot interrupt was gated by a bootloader variable requiring a hashed password before the bootloader config shell would open, and the actual way in required a specialized **fault-injection** step against the eMMC data line timed against the boot process, far outside a UART-vs-JTAG swap. JTAG was never shown to be the next working rung for that device — the SoC's debug port may be equally fused off or equally hard to configure. The misconception is treating "more invasive" as a ladder you always climb on failure. The repair: on a UART dead-end, check for rung-(b) evidence on JTAG specifically (TAP found, config obtainable) before spending remaining budget there. If that evidence isn't present, the correct move is the already-established **stop-and-retriage condition** — fall back toward an alternate acquisition channel (vendor portal, captured update traffic) rather than hardware escalation for its own sake. [keysight](https://www.keysight.com/blogs/en/tech/nwvs/2026/03/04/breaking-secured-uart-with-fault-injection)

---

### Contrasting Cases

**Case A — stay blob-only (non-escalation is correct).**  
OWASP IoTGoat. Static extraction alone surfaces hardcoded credentials. Reason stated: goal (an exploitable surface / access path) is already satisfied by the cheapest rung; no positive evidence is even sought for UART or JTAG because there's nothing left to buy with it.

**Case B — UART suffices (one-rung escalation, fully worked).**  
Rapid7's DEF CON 31 IoT Village exercise against an IP camera. The exercise connects an FTDI adapter to the camera's identified UART header, powers the device over USB, and works through U-Boot console commands to extract firmware and manipulate the boot image, consistent with the established boot-interrupt + bootargs-manipulation procedure from ch04.it04. [rapid7](https://www.rapid7.com/globalassets/_pdfs/final-hands-on-iot-whitepaper-.pdf)

- *Evidence that justified stopping at UART:* console reachable, autoboot interruptible, no secure-boot signature check blocking bootargs edits.
- *Evidence that would have justified going further:* none needed — goal met.
- *Free-practice note [simulator path]:* you don't need this exact camera to internalize the mechanics — rehearse the same boot-interrupt-to-shell sequence against the Renode-emulated JTAG/boot targets from ch05.it03, and study the Rapid7 write-up itself as a captured log of the real hardware interaction.

**Case C — UART insufficient/absent, JTAG chosen with a stated reason.**  
TP-Link Archer C7 / AC1750 (Riverloop Security and Keysight write-ups). One of these routers exposes both JTAG and UART debug pinouts on its board, but the operators go to JTAG specifically to pull a raw flash dump and recover the root password hash independent of any console session: connecting an OpenOCD-compatible debug probe, opening a telnet session to the OpenOCD server, and issuing JTAG commands lets them dump the firmware, which binwalk then unpacks as a squashfs filesystem. [keysight](https://www.keysight.com/blogs/en/tech/nwvs/2022/02/24/hardware-reverse-engineering-hack-tp-link-ac1750-router-root-password-using-jtag)

- *Stated reason:* JTAG gives a console-independent, register/flash-level read — useful specifically when you want firmware bytes or memory state with zero trust in whatever software the device is currently running.
- *Probe used, labeled:* the write-up uses an Attify Badge — **[purchase-gated, ~$70–100]**. **Free/budget equivalent:** a Bus Pirate (**[~$30]**) driving OpenOCD's `buspirate` transport, as documented in the HITB JTAG slides' Bus Pirate–to-OpenOCD pin table, or the fully open-source `urjtag` path used against a different router below.

**Faded example — you finish the reasoning.**  
ZDI's MindShaRE write-up on the Belkin Surf N300 (model F7D2301) reaches its JTAG TAP using **urjtag** (free, open-source — no purchase-gated tool at all) and then establishes a JTAG debug connection to the router's RT3052 SoC through OpenOCD, which opens a GDB server on port 3333 and a telnet monitor on port 4444. The write-up's own documentation checklist asks the reader to record how the firmware was obtained — physical flash dump versus vendor download — and whether testing used physical hardware or emulation. [zerodayinitiative](https://www.zerodayinitiative.com/blog/2019/6/6/mindshare-hardware-reversing-with-the-belkin-surf-n300-router)

> [!question] Faded step — fill the missing justification  
> Given that this device's JTAG path uses a fully free toolchain (urjtag + OpenOCD, no paid probe), what single piece of evidence would you still need *before* choosing JTAG over simply downloading the vendor's firmware file for static analysis?

> [!check]- Answer & Why  
> Evidence that the vendor-distributed firmware file is actually the same image running on the physical board (no field-specific config, no per-unit secrets baked in post-manufacture) — otherwise static analysis of the downloaded file answers nothing about *this* unit, and JTAG is the only way to confirm what's really in flash. Tool cost being zero doesn't remove the need for rung-(b) evidence; it only lowers the price of acting on it.

**Non-example — escalation attempted without rung-(b) evidence.**  
The Keysight fault-injection case from the Mechanism section: UART found, bootloader password-gated, and the operator reaches for ever-more-invasive hardware (fault injection against eMMC, needing lab equipment) without first confirming a JTAG TAP was even present or configurable on that board. In a CTF timebox this is the wrong move — the stop-and-retriage condition should have fired at the UART dead-end, pushing the team back toward an alternate acquisition channel instead of further physical escalation.

---

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> State the two conditions that must *both* hold before you escalate one rung on the ladder (e.g., UART → JTAG).

> [!check]- Answer & Why  
> (1) The current rung's evidence shows the stated goal is not yet satisfied, and (2) you already have positive evidence the next rung is reachable within the remaining timebox (header/TAP physically located, a plausible config/probe path identified). Escalating on "it's more powerful" alone, with neither condition checked, is the refuted misconception.

> [!question] Discrimination  
> Device A: UART header found, correct baud swept, console drops straight to an authenticated-free root prompt. Device B: UART pads found, baud ladder fully swept with correct TX/RX orientation confirmed by continuity test, output is still garbage at every rate. For each, name the next action and the rung it corresponds to.

> [!check]- Answer & Why  
> Device A: stop at UART — goal met, no escalation evidence needed. Device B: UART is not giving a readable signal despite ruling out the usual framing/wiring mismatch, so condition (a) is met (current rung insufficient); the next action is to look for JTAG/SWD test points and attempt a TAP scan — only escalate further if that scan actually returns a TAP and a matching config is obtainable (condition b). If no TAP is found either, the correct move is the stop-and-retriage condition, not more UART guessing.

> [!question] Novel transfer  
> A retired CTF archive hands you a blob plus a board photo. Static extraction (chained ID + binwalk -e) gives you a rootfs with no obviously hardcoded credentials and no obviously exploitable network service — an ambiguous result. The board photo shows a populated 4-pin header and, separately, a 10-pin unpopulated pad array near the SoC. You have 40 minutes left in the round. Walk the decision procedure and state your first concrete action and your stated reason.

> [!check]- Answer & Why  
> Static evidence does not satisfy the goal (condition a holds). The 4-pin header is the shape of a UART; the unpopulated 10-pad array is JTAG-shaped but requires soldering/probing before any signal can even be read, which costs setup time the 4-pin header doesn't. Correct first action: continuity-test and attempt the UART header first — lower cost, lower risk, and a plausible path to a console within the remaining budget — before spending any of the 40 minutes populating an unconfirmed JTAG pad array. Only move to the JTAG pads if UART comes back dead or console-locked, and only then if a TAP scan plus a derivable SoC config both look achievable in what's left of the 40 minutes.

> [!question] Spiral link  
> ch04.it04 established that secure boot signature verification can block bootargs manipulation even once you're sitting at a UART console. If you already know (from ch04.it04-style evidence) that signed-boot enforcement is active on a device, does that mean you should skip the UART step entirely and go straight to JTAG?

> [!check]- Answer & Why  
> No — signed-boot enforcement blocks a specific *escalation path* (bootargs tampering to get `init=/bin/sh`), not UART's value as a read-only recon channel. A UART console can still be worth attempting briefly for low-cost information (boot log, `printenv` output, kernel version strings) even when you already expect the root-shell bypass to fail — that evidence can itself tell you whether JTAG is likely to be gated the same way (same vendor's secure-boot posture often extends to debug-port lockout too). Skipping straight to JTAG discards cheap evidence for no reason; the decision procedure still asks for rung-(b) evidence on JTAG specifically before committing the probe and the config-hunting time.

---

### Retention Anchors

**Primitives**

- Blob-only: $0, zero bricking risk, sometimes already sufficient (IoTGoat).
- UART: cheap probe, low risk, no SoC-specific config required, read-mostly.
- JTAG/SWD: higher cost, real bricking risk, requires a matching OpenOCD target config *and* a found TAP — either missing one stalls it dead even with hardware in hand.

**Causal edge (the rule)**  
Escalate one rung **only if** current-rung evidence shows the goal unmet **and** next-rung evidence of viability already exists, **within** the remaining timebox — otherwise stop, or retreat via the established stop-and-retriage condition toward an alternate acquisition channel.

**Refuted misconception**  
"JTAG is always strictly better than UART or blob-only" — refuted by: IoTGoat (hardware never needed), the TP-Link JTAG-config dead-end (TAP present, useless without a datasheet), and the Keysight secured-UART case (escalating past UART doesn't guarantee JTAG — or anything — works next).

This decision procedure is deliberately silent on *why* emulation might replace either hardware rung entirely, or on formally weighing static/emulate/hardware as peers — that synthesis is next, in ch06.it01.



Create a doc
