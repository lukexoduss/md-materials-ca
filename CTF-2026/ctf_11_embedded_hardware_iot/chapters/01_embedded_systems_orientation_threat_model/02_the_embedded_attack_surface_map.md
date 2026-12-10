## The Embedded Attack Surface Map

### Advance Organizer

You're six units into **Chapter 1 — Embedded Systems Orientation & Threat Model**, inside the broader **CTF 11 — Embedded, Hardware & IoT** track built for Hack4Gov finals prep. The last unit (ch01.it01) drew one line: an **MCU** is a cheap, single-chip computer with CPU + RAM + flash + peripherals fused together, a general-purpose **CPU** is just the compute core sold separately, and an **SoC** sits in between — a CPU core plus major peripherals on one die, still needing external RAM/flash. That line mattered because it told you *what kind of object* you're facing.

This unit answers the next question: once you know what the object is, **where on it do you actually attack?** Every embedded challenge — real device, firmware dump, or both — exposes attack surface through exactly three channels, and novices reliably check only one.

This unit stops at *mapping and ranking* those channels. It deliberately does **not** ask what's inside a firmware blob once you've acquired it — that's ch01.it03's job. Confusing "where do I get in" with "what do I do once I'm in the blob" is the single most common early time-sink in embedded CTF, so this unit draws that boundary hard.

> [!question] Entry Prediction  
> A challenge zip contains three things: a firmware file `router.bin`, a JPEG photo of the device's circuit board showing two unpopulated 4-pin header footprints near the power regulator, and a product page noting the device supports "automatic firmware updates." You have ten minutes before you must commit to a first move. Write down, in one sentence: which one thing would you investigate first, and why?
>
> > [!check]- Answer & Why  
> > There is no single universally correct pick — the graded part of this prediction is your *reasoning type*, not your choice. A reasoning that says "I'd start with the blob because that's the file I was given" is the pattern this unit corrects: it ranks by what feels like "the real artifact" rather than by **access cost**. A reasoning that says "I'd check whether `router.bin` is a known OpenWrt-derived image I can emulate for free before I touch the PCB" is already doing the ranking this unit formalizes. Hold your answer — you'll re-score it at the end of the unit.

### Intuition to Formalism (Concreteness Fading)

**Concrete scenario.** Consider two real, retired training firmwares that competitors actually practice against:

- **DVRF (Damn Vulnerable Router Firmware)**, built on the Linksys E1550 and maintained by security researcher b1ack0wl (Zenofex). Its pwnable challenges are written to teach exploitation on MIPS assembly outside the usual x86_64 space, and the project's own documentation states plainly that UART access is required to execute several of the pwnable binaries. The repository is now archived — retired, not live. [github.com +2](https://github.com/praetorian-code/DVRF)
- **OWASP IoTGoat**, a deliberately vulnerable OpenWrt-based firmware maintained by OWASP. It exists specifically to teach testers how to find the most common vulnerabilities found in real IoT devices, and it is designed to be run and broken entirely without hardware. [github](https://www.github.com/OWASP/IoTGoat/wiki)

Same genre of target — embedded Linux router firmware. Completely different *cheapest way in*.

**Representational table.** Formalize what "way in" means as three categories:

| Surface category | What it physically is | Typical entry point | Requires possessing the device? | OWASP IoT Top 10 anchor |
| --- | --- | --- | --- | --- |
| **Physical** | Direct electrical contact with the board | UART header, JTAG/SWD pads, exposed flash chip | Yes | I10 — Lack of Physical Hardening |
| **Network** | Anything the *running* device exposes live | Web UI, custom TCP/UDP service, radio (BT/Zigbee) | No — reachable, same segment or range | I2 — Insecure Network Services |
| **Update-channel** | The specific mechanism that delivers new code/config | OTA server, USB recovery image, local sysupgrade upload | No, or partial (local upload only) | I4 — Lack of Secure Update Mechanism |

This three-way split isn't invented for this course — OWASP's own IoT Top 10 scores vulnerability classes this way, and even notes that "lack of physical hardening" is excluded from firmware/network-only test frameworks precisely because it concerns device design, not code. That is a standards body formally telling you: the physical category is real, separate, and not recoverable by staring at a blob harder. [arxiv](https://arxiv.org/pdf/2607.09653)

**Abstract invariant rule.** For any embedded target, **before** opening a single file:

$$
\text{AttackSurfaces}(\text{target}) = \{\,s \in \{\text{Physical}, \text{Network}, \text{Update-channel}\} : s \text{ is reachable given the materials you actually have}\,\}
$$

Then rank only the surfaces in that set — never all three by default — by access cost, cheapest first.

### First-Principles Mechanism & Misconceptions

**Why the three categories differ in cost — the causal story.** Physical access costs more because it has a hard floor set by physics: you need temporal and spatial proximity to the object plus signal-level tooling. Network access costs little because it reuses skills you already have from Chapter 0 networking — DNS, TLS, "it's just an endpoint" — reachability is the only new variable. Update-channel access is frequently the *cheapest* of all three, because vendors often harden the live service far more than the update path feeding it, on the (false) assumption that "it's just a download, not an attack surface."

**Access-cost ladder** (established tool-triage ordering — `file` → `strings` → `binwalk -B` — lives entirely inside rung 0; this unit is about the rungs *above* it):

| Rung | Example action | Approx. tool cost | Reversible | Representative free tool |
| --- | --- | --- | --- | --- |
| 0 — already in hand | Blob file you were given; a reachable network service | $0 | — | `file`, `strings`, `binwalk -B`, `curl` |
| 1 — passive physical read | Listen on UART RX only, no transmit | $5–15 | Yes | USB-TTL adapter (CP2102/FTDI clone) |
| 2 — active physical console | UART TX write → boot-log or shell prompt | $5–15 | Yes | `screen`/`minicom` at the board's baud rate |
| 3 — debug port | JTAG/SWD, if the vendor hasn't blown the debug-disable fuse | $20–40 | Yes | OpenOCD + ST-Link clone |
| 4 — chip-off | Desolder the flash IC, read it off-board | $15–150+ | **No** | SOIC8 test clip + external programmer |

**Decision structure:**

```mermaid
flowchart TD
    A[Challenge materials] --> B{Which channels<br/>are actually present?}
    B -->|blob file / live IP| C[Network surface<br/>rung 0: free]
    B -->|device or board photo| D[Physical surface<br/>rungs 1-4: rising cost]
    B -->|documented OTA/update path| E[Update-channel surface<br/>rung 0-1: often cheap]
    C --> F{Rank only the<br/>surfaces present,<br/>cheapest first}
    D --> F
    E --> F
    F --> G[Start work at the<br/>cheapest reachable rung]
```

**Stop-and-re-triage rule:** if a 15-minute visual inspection of a provided board photo (or, with real hardware, a magnifier) shows no header-shaped pads and every chip is epoxy-potted, stop treating rung 1–2 as available — escalate straight to "is rung 3 even present" rather than hunting for a UART that was deliberately removed. Novice timebox for this visual pass: **15 minutes, hard stop.**

#### Misconception Refutation

> [!question] Predict  
> "This is a firmware/embedded CTF, so the flag has to be recoverable purely from the `.bin` file I was handed. A board photo in the challenge archive is scene-setting, not a real clue."

> [!check]- Refute & Repair  
> **Refute:** DVRF's own README states outright that UART access is needed in order to execute the pwnable binaries — for those challenge levels, no amount of static or dynamic blob analysis substitutes for using the serial port. More broadly, a security-research blog on this exact project warns readers never to assume secrets on IoT devices are safe just because software-level protections look solid, since JTAG and UART test pins left on a board remain one of the most effective physical attack vectors available. A standards body (OWASP) codifies physical hardening as its own numbered risk category precisely because firmware review cannot see it.  
> [github.com +2](https://github.com/praetorian-code/DVRF)  
> **Repair:** Treat every item in the challenge materials as evidence of an *in-scope channel*, not flavor text. A board photo with visible unpopulated headers is direct evidence the physical surface is reachable in this challenge, even if you never touch real hardware — see the free-simulator path below. The corrected rule: enumerate reachable channels from the materials first, rank by cost second, open the blob third.

**Hardware-free path (mandatory before assuming you need to buy anything):** DVRF's own documentation points users who don't own the Linksys E1550 toward QEMU as the way to experiment with the same environment, and IoTGoat is runnable end-to-end through open-source QEMU-based emulation tools such as Firmadyne and the Firmware Analysis Toolkit, giving you a live shell on the emulated device without ever owning the hardware. **[FREE SIMULATOR PATH]** Emulation substitutes for rungs 0–2 of network/update-channel surfaces; it does **not** substitute for the *physical* surface itself, because there is no board to touch — it only lets you cheaply verify what a physical console would show if the firmware boots similarly on real silicon. **[REAL HARDWARE PATH]** is the USB-TTL-adapter wiring described in rung 2 above, used only once you've confirmed (via photo, teardown writeup, or FCC-filing internal photos — all free, public sources) that a header actually exists. [github](https://github.com/bootcap/dvrf)[github](https://github.com/scriptingxss/IoTGoat/wiki/Getting-started)

### Contrasting Cases

|  | **Case A — DVRF** | **Case B — IoTGoat** | **Non-example — bare `.bin`, no device, no IP** |
| --- | --- | --- | --- |
| Materials given | Real router + firmware, or QEMU image | Firmware image only, network-reachable once booted | A single file, nothing else |
| Cheapest surface | Physical (UART) — required for several pwnables | Network/update-channel — fully emulable | **None except rung-0 blob analysis** — physical and update-channel are genuinely absent |
| Why | UART access is explicitly required to run the pwnable binaries | Challenges map directly onto insecure network services and a documented insecure update mechanism, including CVE-2020-7982 | No board photo, no live IP, no documented update path exists to investigate |
| Access cost | $5–15 (USB-TTL) or $0 (QEMU) | $0 (QEMU/Firmadyne) | $0 — but the ceiling is lower, not every category applies |
| Decision | Prioritize physical | Prioritize network/update-channel | Correctly concluding "two categories don't apply here" **is** the skill — not a failure to look harder [github](https://github.com/b1ack0wl/DVRF)[github](https://github.com/OWASP/IoTGoat/wiki/IoTGoat-challenges) |

**The update-channel case in full, because it's the subtlest:** CVE-2020-7982 is a bug in OpenWrt's opkg package manager that failed to correctly parse embedded checksums in the signed package repository index, so SHA-256 integrity verification of downloaded `.ipk` packages was silently skipped. An attacker positioned as a man-in-the-middle on the unencrypted connection to the package server could serve a forged package of the expected size and have it installed without any checksum failure. Note what this is *not*: it is not a bug in the live web UI (network surface), and it is not a UART weakness (physical surface). It lives specifically in the mechanism that fetches and verifies new code — which is exactly why "update-channel" earns its own row in the table rather than being folded into "network." [U.S. flag   An official website of the United States government +2](https://nvd.nist.gov/vuln/detail/CVE-2020-7982)

**Wrong hypothesis this kills:** "network surface" and "update-channel surface" are the same thing because both involve a packet leaving the device. They are not interchangeable — CVE-2020-7982 is unexploitable by hammering the router's normal web service, and a normal web-service bug tells you nothing about whether the package manager verifies signatures correctly. Test each channel against its own category before concluding "no network bugs" means "no network-adjacent surface at all."

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> Name the three attack-surface categories this unit introduced, and for each, state in a few words what makes it distinct from the other two (not just "it's different").
>
> > [!check]- Answer & Why  
> > **Physical** — requires electrical/mechanical contact with the board; cost is set by signal-level tooling and proximity. **Network** — anything the *running* device exposes live over an interface you can reach without touching it. **Update-channel** — the specific delivery/verification mechanism for new code or config, which can be weaker than the live service it updates (CVE-2020-7982) or stronger — it's a distinct trust boundary, not a subset of "network."

> [!question] Discrimination  
> A challenge gives you only a `.bin` file and a note that the device "checks for updates nightly from a vendor server." No device, no board photo, no reachable IP for the running device itself. Which surface(s) are actually in scope, and which are not?
>
> > [!check]- Answer & Why  
> > **Update-channel is in scope** — the note is direct evidence of a documented delivery mechanism you can investigate (e.g., is the fetch authenticated? encrypted? signature-checked?), the same class of weakness as CVE-2020-7982. **Physical is out of scope** — no board, no photo, no FCC-filing lead; forcing a UART search here wastes the novice timebox for no reason. **"Network" in the sense of the live running device's own services is ambiguous** — you were not given a reachable IP for the device itself, only for its update server, so don't assume the live web UI is reachable; re-triage if you later obtain one.

> [!question] Novel transfer  
> You're handed a smart doorbell's firmware dump, a photo showing a PCB with a 6-pin unlabeled header, and documentation that the companion app pushes "cloud-synced firmware" to the device. Rank the three candidate surfaces by expected access cost, cheapest first, and justify the ranking in one line each.
>
> > [!check]- Answer & Why  
> > A defensible ranking: **(1) Update-channel** — cloud-push mechanisms are frequently the weakest-authenticated path (per the CVE-2020-7982 pattern) and require no physical contact or even device possession to start probing the fetch/verify logic. **(2) Physical (UART candidate)** — a 6-pin header is a strong signal of JTAG/SWD or UART (6 pins suggests it may carry more than the 4 needed for bare UART), cost is still low ($5–40) but requires possessing or photographing the actual board. **(3) Network** — lowest priority only because no live-service detail was given yet; once the device is network-reachable, re-rank, since reachable live services are rung-0 cheap. The one-line justification each time should cite *what evidence* put that surface at that rung — not a template order memorized from this unit.

> [!question] Spiral link  
> CTF 08 taught a static-vs-dynamic triage framing for ELF binaries, and this chapter's established tool order is `file` → `strings` → `binwalk -B`. Where exactly does that tool order sit inside the access-cost ladder you just built, and why does it sit there rather than at rung 2 or 3?
>
> > [!check]- Answer & Why  
> > That whole tool chain sits at **rung 0 — already in hand**. `file`, `strings`, and `binwalk -B` all operate on a blob you already possess; none of them require touching a board, writing to a UART, or probing a debug port. The reason it sits there rather than higher: those tools cost nothing beyond CPU time and are always the first thing to run once you've already decided the network/update-channel/blob-in-hand surface is your cheapest entry — they are *how* you work rung 0, not a separate rung of their own.

### Retention Anchors

**Primitives:**

- Three attack-surface categories: **Physical**, **Network**, **Update-channel** — map to OWASP IoT Top 10 I10, I2, and I4 respectively.
- Access-cost ladder: rung 0 (blob/reachable service, $0) < rung 1–2 (UART, $5–15, non-destructive) < rung 3 (JTAG/SWD, $20–40, non-destructive if unfused) < rung 4 (chip-off, $15–150+, destructive).

**Causal edges:**

- Physical cost is high *because* it requires spatial/temporal proximity + signal tooling → cost floor set by physics, not skill.
- Update-channel is often cheaper than network *because* vendors harden the live service more than the delivery mechanism feeding it.
- A board photo or documented update path in challenge materials is **evidence a surface is reachable**, not decoration — enumerate before ranking, rank before opening the blob.

**Refuted misconception:** "The firmware blob is the only real attack surface in a software-framed challenge; physical pins are flavor text." Killed by DVRF's own documentation requiring UART for its pwnables, and by OWASP formally separating physical hardening (I10) from firmware/network review as categories neither one can substitute for the other.
