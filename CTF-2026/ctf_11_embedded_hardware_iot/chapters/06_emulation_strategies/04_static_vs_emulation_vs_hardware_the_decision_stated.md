## Static vs Emulation vs Hardware — The Decision, Stated

### Advance Organizer

You are at ch06.it04 — Chapter 6 (Emulation Strategies), the last stop before Chapter 7 turns to hunting exploitable surface inside a rootfs you've already got open. Every prior unit in this chapter handed you one tool at a time: ch03.it04 gave you the full extraction procedure on a real image, including what to do when the carve fails outright. ch05.it04 gave you the hardware-access decision procedure — when a UART or JTAG header is worth the risk. ch06.it03 gave you system-mode emulation with NVRAM faking via Firmadyne, so a blob can boot without the real chassis around it.

What none of those units gave you is the thing you actually need under competition time pressure: a rule for picking *which one first*, stated as a reason a teammate or a judge could check. That's the whole job of this unit. Two new ideas, nothing else: a three-way triage framework, and the discipline of producing a stated-reason decision instead of a vibe.

**Novice cost-of-skipping-this:** without a stated decision rule, teams default to whichever tool they used last time. On a CTF clock, that habit burns 20+ minutes emulating a target whose answer was sitting in plaintext in the filesystem the whole time — or, worse, burns an hour trying to make static analysis answer a question that only a running network stack can answer.

> [!question] Entry Prediction  
> You are handed `IoTGoat-raspberry-pi2-sysupgrade.img` — OWASP's deliberately insecure training firmware — with two tasks: (1) find the hardcoded account OWASP's challenge list calls out under "Weak, Guessable, or Hardcoded Passwords," and (2) confirm that the device exposes an unauthenticated network-facing admin service you can actually reach. Before reading further: do tasks (1) and (2) need the *same* one of {static, emulate, hardware}, or different ones? State your reason in one sentence.
>
> > [!check]- Answer & Why  
> > They need different routes, and that split *is* the lesson. Task (1) — a hardcoded credential — is a fact sitting in a file (`/etc/shadow` or `/etc/passwd` inside the extracted rootfs). Nothing about it changes whether the device is running or not, so static extraction answers it with zero emulation cost. Task (2) — "is this service actually reachable and unauthenticated" — is a claim about *runtime behavior*: a listening socket, a network interface that has to come up, a request that has to be served. Reading the init configuration can suggest it; only a live network stack can confirm it. If your prediction picked one route for both, you've just met the misconception this unit exists to kill — see the Worked → Faded section below.

### Concrete-to-Abstract Model

#### Grounded case

OWASP's IoTGoat is maintained as deliberately insecure OpenWrt-based firmware, built specifically so students can practice exactly this kind of triageit is a deliberately insecure firmware based on OpenWrt, maintained by OWASP as a platform to educate software developers and security professionals with testing commonly found vulnerabilities in IoT devices. It ships two usable release artifacts for this unit's purposes: a precompiled Raspberry Pi 2 image for filesystem-level static work, and a boot path through open-source emulation tooling for runtime workfor those looking to extract the filesystem and analyze configurations and binaries statically, download the latest precompiled firmware release; emulate firmware with open-source tools such as Firmadyne and the Firmware Analysis Toolkit that leverage QEMU to virtualize IoTGoat locally. The challenge set is organized against the OWASP IoT Top 10, and two categories map directly onto our two tasks: **I1 — Weak, Guessable, or Hardcoded Passwords**, and **I2 — Insecure Network Services**, described as an unauthenticated network service exposed with no access control at allan unnecessary, unauthenticated network service is exposed on the device, granting full remote control to anyone who discovers it, with no authentication step of any kind. [GitHub - OWASP/IoTGoat: IoTGoat is a deliberately insecure firmware created to educate software developers and security professionals with testing commonly found vulnerabilities in IoT devices. · GitHub +2](https://github.com/OWASP/IoTGoat)

#### Structural diagram

```mermaid
graph TD
  Q1["Q1: Arch + boot chain known?
(file/strings/binwalk from Ch.3)"]
  Q2["Q2: Filesystem carves cleanly?
(squashfs/jffs2 extract, no opaque crypto)"]
  Q3["Q3: Does THIS question need
runtime behavior to answer?"]
  Q4["Q4: Can emulation reproduce
the needed subsystem?
(chroot / Firmadyne+NVRAM shim)"]
  Q5["Hardware physically
accessible + unlocked?"]

  Q1 -- no --> RETRIAGE["STOP: re-triage acquisition
(ch06.it03 channels)"]
  Q1 -- yes --> Q2
  Q2 -- no --> RETRIAGE
  Q2 -- yes --> Q3
  Q3 -- "no (fact is in the filesystem)" --> STATIC["STATIC"]
  Q3 -- "yes (fact is in behavior)" --> Q4
  Q4 -- yes --> EMULATE["EMULATE"]
  Q4 -- no --> Q5
  Q5 -- yes --> HARDWARE["HARDWARE"]
  Q5 -- no --> RETRIAGE
```

#### Invariant

Strip away the specific tools and one rule survives every target you'll ever see: **a question answerable from a static artifact never justifies the cost of making something run; a question answerable only from observed behavior can never be answered without making something run, in software or in silicon.** Q3 is the fork that matters most — Q1 and Q2 just gate whether you're even allowed to ask Q3 yet.

### Worked → Faded Practice + Misconception Repair

#### Worked example — Task 1 (I1, static route)

| Step | Action | Observation | Reasoning |
| --- | --- | --- | --- |
| 1 | `binwalk -e IoTGoat-raspberry-pi2-sysupgrade.img` | SquashFS carved to `squashfs-root/` | Q1/Q2 pass — this is the ch03.it04 extraction procedure, already established, not re-taught here |
| 2 | `cat squashfs-root/etc/shadow` | Hash line for a non-root account | The artifact that *triggers* the decision: a credential hash is a byte string, not a behavior |
| 3 | **Decide** | — | Q3 = **no**. Nothing about "is this password weak" depends on the device being powered on. Route: **STATIC**. Alternative rejected: emulate — rejected because it would spend NVRAM-faking setup time to reproduce a login prompt whose backing hash you can already read |
| 4 | `hashcat` offline against a default-credential wordlist built from Mirai's known list | Hash cracks | Confirms the I1 challenge is live; a documented real deployment of IoTGoat on a Raspberry Pi 3 ran this exact offline crack against the IoTGoat account using the Mirai credential listI cracked the iotgoatuser hash offline using hashcat against a small wordlist of common IoT default passwords, based on the Mirai botnet's known default credential list [github](https://github.com/lefartt/iotgoat-raspberry-pi-deployment) |

**Timebox:** 10–15 minutes from image to cracked hash for a novice who already has the ch03.it04 extraction habit down. **Stop-and-re-triage if:** the shadow file shows `*` or `!` (no crackable hash present) — that's a signal the credential lives somewhere else (a config file, a hardcoded string in a binary), not that you should escalate to emulation.

**Detection/defensive signature (authorized-lab pairing):** the exploitable condition is a static one, so the defensive control is static too — a firmware build pipeline that fails the build if `/etc/shadow` contains a non-random hash matching a known default-credential corpus, plus, at deployment, egress/auth logging that flags successful logins whose source matches automated credential-stuffing timing (sub-second, high-volume) rather than human entry.

#### Faded step — Task 2 (I2, your turn)

Steps 1–3 are filled in. You fill in step 4.

1. Static read of the extracted `squashfs-root` shows a web-admin binary and a config referencing an open listening port — *this is a hint, not a confirmation.*
2. Q1/Q2 already passed (same extraction as above).
3. OWASP's own getting-started path for this exact image routes runtime testing through FAT and Firmadyne, which boot the image under `qemu-system-arm` and bring up a real network interface before anything about the admin service can be confirmedusing qemu-system-arm, the firmware emulation starts and produces a root shell, after which the bridged LAN interface can be brought up for network-facing testing. [github](https://github.com/OWASP/IoTGoat/wiki/Getting-started)

> [!question] Step 4 — state the decision and the rejected alternative  
> Given steps 1–3, what route do you choose for Task 2, and specifically, why is "just read the config file" (static) not enough to close this challenge?
>
> > [!check]- Answer & Why  
> > Route: **EMULATE**. Q3 = yes — "is this service actually reachable and unauthenticated" is a claim about a socket accepting connections on a live interface, and a config file only tells you what the device *intends*, not what it *does*. A reference naming the port doesn't prove the service binds it, survives startup, or skips auth in practice — on IoTGoat specifically, confirming I2 needs the `br-lan` interface actually up and a client actually connecting, which only exists once FAT/Firmadyne has booted the image. Alternative rejected: static — rejected because no amount of re-reading the extracted filesystem changes a claim about runtime network behavior from "probable" to "confirmed." Q4 = yes here (Firmadyne's NVRAM-faking already handles ARM/OpenWrt targets like this one well), so you never need to reach Q5 (hardware) for this task.  
> > **Timebox:** 20–30 minutes including Firmadyne setup for a novice who has already completed ch06.it03 once. **Stop-and-re-triage if:** the image fails to boot after one NVRAM-shim pass — don't keep tuning shims past the timebox; re-check Q1/Q2 (wrong architecture detected?) before assuming you need hardware.

#### Misconception repair

**Wrong hypothesis:** "Emulation gives the most complete picture, so when in doubt, always emulate first." **Evidence that kills it:** emulation is not free, and it is not reliable even on well-studied targets. The field's own measurements put a large, well-known share of collected firmware images as flatly unable to boot under Firmadyne's approach, specifically because of hardware and kernel-module dependencies the emulator cannot fakedespite emulating thousands of images and identifying web-interface vulnerabilities via automated network crawling, Firmadyne fails to boot roughly 40% of collected images due to peripheral and kernel module dependencies. A later tool built specifically to raise that rate still only reached about four-fifths success on its datasetan automated prototype successfully ran 892 of 1,124 firmware images (79.36%), significantly more than Firmadyne managed on the same set. **What this corrects:** "always emulate" treats emulation as a free upgrade over static analysis. It isn't — it's a specific, costly bet that the subsystem your question depends on is one the emulator can fake. Task 1 above never needed that bet. Spending the setup time anyway isn't thoroughness; it's a wasted timebox on a question static analysis had already closed. [doi](https://doi.org/10.3390/electronics15173830)[semanticscholar](https://www.semanticscholar.org/paper/FirmAE:-Towards-Large-Scale-Emulation-of-IoT-for-Kim-Kim/1e858d5732c560c301fd3f3525f1d03efd288e53)

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Of the four questions in the decision tree (Q1 architecture-known, Q2 filesystem-clean, Q3 runtime-needed, Q4 emulation-sufficient), explain in one paragraph why Q3 is the single highest-leverage fork — more decision-relevant than Q1 or Q2 — even though Q1 and Q2 are checked first.
>
> > [!check]- Answer & Why  
> > Q1 and Q2 are *gates*, not forks — a "no" on either doesn't choose between routes, it sends you back to re-acquire or re-identify before any route is even possible. Q3 is the only question whose answer actually splits the remaining space into static versus everything-else: it's the fork that determines whether "the device must run" is true at all for *this specific question*, independent of which device it is. Get Q3 wrong and you either waste a timebox making something run that didn't need to, or you waste a timebox staring at a filesystem for a fact that was never going to be there. Q1/Q2 failures are recoverable by re-triage; a Q3 misjudgment is recoverable only by noticing the wasted time and re-asking the question you should have asked first.

> [!question] Novel application  
> A documented comparison of two real D-Link routers found that one model's firmware emulated cleanly under Firmadyne while a related model from the same product line did not, forcing researchers to fall back on signature-based static analysis for the service behavior they couldn't bootdifferent from the DIR-619L, the DIR-823G firmware can be successfully emulated by Firmadyne; when Firmadyne fails to emulate a firmware, researchers leverage signature-based static analysis instead. You're handed the DIR-619L image and asked the same kind of question as Task 2 above — "is the admin service reachable without authentication." Walk Q1–Q4 for this target and state your route with its reason.  
> [arxiv](https://arxiv.org/html/2505.06822v2)
>
> > [!check]- Answer & Why  
> > Q1/Q2: assume these pass — the filesystem carves and the architecture is identified (this is given, not the open question here). Q3: yes — the question is still about live, reachable, unauthenticated behavior, identical in kind to Task 2. Q4: **no** — this is the documented case where Firmadyne's emulation attempt on this specific model fails to boot, so the subsystem you need (a live, responding network stack) is not reproducible in software here. Route: fall back toward **static** signature analysis of the service binary and its call sites as the documented researchers did — not because the question stopped being runtime-shaped, but because Q4's "no" closes the emulate branch and the next cheapest evidence is static signature matching against known-vulnerable binary patterns, short of full hardware access. If that signature analysis can't resolve the claim with confidence, and the device is physically available and unlocked, **hardware** (Q5 = yes) is the next honest escalation — not a third attempt at coaxing the same emulator to boot past its timebox.

### Retention Anchors

**Core primitives:** the four gating/forking questions (Q1 architecture-known, Q2 filesystem-clean, Q3 runtime-needed, Q4 emulation-sufficient, plus Q5 hardware-accessible as the final fallback fork); the three terminal routes (static, emulate, hardware); the requirement that every route choice ships with one stated, checkable reason, not a default habit.

**Causal edges:** Q1 or Q2 = no → re-triage acquisition/identification, not a route choice. Q3 = no → static is sufficient and anything further is wasted cost. Q3 = yes and Q4 = yes → emulate. Q3 = yes, Q4 = no, Q5 = yes → hardware. Q3 = yes, Q4 = no, Q5 = no → stop and re-triage toward a different acquisition channel; buying hardware is never the only listed exit from this branch.

**Boundary conditions:** this framework answers "which route for *this specific question*," not "which route for this device overall" — the DIR-619L exit check shows the same device can legitimately need static for one claim and hardware for another. It also assumes Q1/Q2 have already been settled by the ch03.it04 extraction procedure; this unit does not re-derive extraction or re-derive the UART/JTAG mechanics from ch05.it04 — it only decides *when* to reach for them.
