## End-to-End Walkthrough, Part 2 — Boot/Hardware Decision

### Advance Organizer

You are in Chapter 8/9 — Capstone: Full Pipeline Decision Synthesis — Unit 33/35. Part 1 (ch08.it01) took a firmware blob from unknown bytes to an extracted, partially-identified rootfs. ch05.it04 gave you the original hardware-access decision procedure: weigh cost, risk, and timebox against what static analysis and emulation can already tell you, then pick one lane.

This unit covers the moment that procedure's output stops being trustworthy: partway through extraction, you learn something that the opening decision didn't know about. The problem this unit solves is narrow and practical — **not** "redo the whole pipeline," but "re-run one decision, on one axis, with the new evidence, and write down why."

> [!question] Entry Prediction  
> Part 1 left two things unresolved on your target: (1) an entropy-ambiguous partition — compressed or encrypted, unclear — and (2) an opcode histogram that didn't cleanly separate two candidate architecture families. The stated reason for budgeting a UART session was to resolve both by reading a live boot log. You're about to open the case. Before you do: if the next five minutes of **free, no-solder** static re-checking already answers both questions, should you (a) still do the UART session anyway since it's already planned, (b) skip it and reallocate the time, or (c) do both in parallel "to be safe"? Give your answer and one sentence of reasoning.
>
> > [!check]- Answer & Why  
> > (b). The UART session's entire justification was *resolving unknowns*. If a cheaper step resolves them first, the session no longer buys you anything the stated reason promised — continuing it spends timebox on confirmation, not information, and "doing both to be safe" is the same mistake with extra steps. A decision's lifespan is tied to the evidence that produced it, not to the fact that it was already written down.

### Concrete-to-Abstract Model

**Grounded case.** Picture the target as a NETGEAR R7000 Nighthawk image on a firmware build before 1.0.7.6 Beta — the window later catalogued as CERT VU#582384 / CVE-2016-6277. An unauthenticated attacker on the LAN can inject shell commands through the router's cgi-bin path with a single crafted request, no login required, and NVD describes the root cause as unsanitized shell metacharacters in the path portion of that request, affecting the R7000 line and several sibling models. [cert](https://kb.cert.org/vuls/id/582384)[nist](https://nvd.nist.gov/vuln/detail/cve-2016-6277)

Part 1's chained-ID pass left two threads dangling on this image: an entropy-ambiguous partition, and an opcode histogram split between two architecture candidates. Per ch05.it04, the team's stated reason for budgeting a UART session was to settle both from a live boot log — a reasonable call *at the time*, because nothing cheaper had settled them yet.

Before touching a soldering iron, the free static steps from Part 1 get finished first — that's the cost-ranked triage habit, not a new rule. `binwalk -e` on the image unpacks cleanly into a SquashFS tree with a valid superblock and a listable directory structure: no decryption key needed, which answers "compression, not encryption." Inside that tree, `file` on the web-server binary reports a plain ARM32 ELF — the architecture question is now answered too, and it was answered by the extraction you were already doing, not by the hardware session that was booked to answer it.

**Representational view — the decision as a graph:**

```mermaid
flowchart TD
    A[Part 1: entropy + architecture ambiguous] --> B[Decision: budget UART session<br/>stated reason: resolve both unknowns]
    B --> C[Part 2: finish free static steps first<br/>binwalk -e, unsquashfs, file, strings]
    C --> D{Does new evidence remove<br/>the ORIGINAL stated reason?}
    D -- No: reason still holds --> E[Proceed with hardware plan unchanged]
    D -- Yes: reason resolved or moot --> F[Revise: drop/defer the hardware step]
    F --> G[Write ONE new stated reason<br/>for the revised branch]
    G --> H[Carry forward to Part 3:<br/>qemu-user chroot run]
    C -. stop-and-retriage if re-check exceeds timebox .-> E
```

**Invariant.** A static/emulate/hardware decision is a function of the evidence available when it was made. When new evidence removes or satisfies the *specific stated reason* a branch was chosen, re-run that one decision — not the whole pipeline, and not the other three triage axes (architecture, boot stage, extraction plan) that this unit leaves untouched.

### Worked → Faded Practice + Misconception Repair

**Environment, stated up front:** Debian 12 (bookworm) container or VM; `binwalk`, `squashfs-tools` (or `sasquatch` if the image uses a non-standard SquashFS variant), `qemu-user-static`, `file`, and `binutils` (for `strings`) from apt — confirm your exact pinned versions with `apt-cache policy <pkg>`, since binwalk's CLI flags have shifted across 2.x releases. Firmware source: NETGEAR's own support/firmware archive for the R7000 model page, a vendor-portal acquisition — the cheapest, lowest-risk channel from Part 1's cost-ranked list.

| Step | Command (illustrative filename — match your actual download) | What it tells you | Why it matters here |
| --- | --- | --- | --- |
| 1 | `binwalk -e R7000-V1.0.7.2_1.1.93.chk` [Unverified: exact filename/offsets — confirm on your own download] | Unpacks a uImage kernel header and a SquashFS filesystem | Clean unsquash with no key = compression, not encryption |
| 2 | `file squashfs-root/usr/sbin/httpd` | `ELF 32-bit LSB executable, ARM...` | Settles the architecture split from Part 1 for free |
| 3 | `strings -a httpd | grep -E 'popen|system|cgi-bin'` | Hits near the CGI dispatch path | Recognizes the unauthenticated-injection pattern described in the CVE |
| 4 | Read `/etc/init.d` or the rcS-equivalent | `httpd` is spawned directly, early, with no device/NVRAM ioctl gating its cgi-bin handler | The vulnerable path runs *before* anything hardware-only |
| 5 | Check `httpd`'s dynamic section against the libs already staged in Part 1's chroot | Dependencies already satisfied | Confirms it's trivially runnable under `qemu-user`, no shim work left to do |

Each row kills a reason the hardware plan existed. Row 1 kills "it might be encrypted, needing a hardware key path." Rows 2–5 kill "we're not sure the vulnerable code even runs without real hardware." Nothing hardware-only gates the surface — that's the artifact that triggers the revision.

**The real step, and its free equivalent — both labelled:**

- **REAL PROCEDURE** (if you own this exact board rev): open the case, locate the four-pin header — on boards shipped without pins, documented at position J252, wired pin 2 = ground, pin 3 = RX, pin 4 = TX, with the unused pin 1 carrying 3.3 V you should leave disconnected — attach a 3.3 V USB-TTL adapter, `picocom -b 115200 /dev/ttyUSB0`. [myopenrouter](https://www.myopenrouter.com/node/52395)
- **FREE EQUIVALENT** (no hardware, or deciding whether to bother): publicly captured boot logs for this model show the console fixed at 115200 baud 8-N-1, with the kernel command line explicitly setting `console=ttyS0,115200` and the Broadcom `bgmac` Ethernet driver loading on the same boot — which is exactly the architecture confirmation the UART session was supposed to buy you, already sitting in public documentation. [openwrt](https://openwrt.org/toh/netgear/r7000)

**Decision log entry (the artifact you actually write down):**

| Original plan | Alternative rejected | Stated reason for revision |
| --- | --- | --- |
| Budget UART session to resolve entropy + architecture ambiguity | Running UART and emulation "in parallel to be safe" | Static extraction already resolved both unknowns, and the vulnerable code path runs before any hardware-only state is touched — hardware time now buys confirmation, not information |

**Stop-and-retriage condition:** if the static re-check above runs past ~20 minutes without a clear yes/no on whether the original hardware-only barrier still applies, stop re-deriving and default back to the original plan — a stalled re-check is not evidence of anything, and burning the whole timebox chasing certainty defeats the point of re-planning cheaply.

> [!check]- Faded step — you fill this in  
> You've confirmed rows 1–3 above. Row 4 (init-script reading) is still open. You find `httpd` *is* spawned early, but it also calls out to a binary named `radio_mgr` before reaching the cgi-bin dispatch, and `radio_mgr` touches an NVRAM key tied to a factory-calibrated radio value. Does the revision still go through as described above? Write your one-sentence reason before checking.
>
> **Answer & why:** It depends on whether the *specific request path* described in the CVE (shell metacharacters in the cgi-bin path info) is reachable before or after that `radio_mgr` call — not on whether `radio_mgr` exists somewhere in the binary. If the injectable parsing happens at the HTTP path-parsing stage, ahead of any dispatch to `radio_mgr`, the hardware-only dependency is irrelevant to *this* surface and the revision still holds. A hardware-only dependency only blocks the decision if it sits upstream of the specific code path your stated goal needs — not merely upstream of the binary as a whole. (This is exactly the kind of narrow re-check Row 4 is for.)

**Misconception repair — "the decision is made once, at the start."** This is wrong, and worth stating plainly: ch05.it04's procedure is not a one-time oracle. It is a function you re-run *only* when evidence specifically undercuts the reason its last output relied on. Two wrong extremes follow from the misconception: treating the original plan as locked ("we already said UART, so UART"), and treating every new fact as grounds to redo everything ("we learned something, so re-derive architecture, boot stage, extraction plan, and access method from scratch"). Neither is this unit's invariant — only the access-method axis gets re-checked, and only because the *specific stated reason* for it was satisfied elsewhere.

**Wrong hypothesis, named and killed:** "High entropy in that partition means encryption, which means hardware access (flash dump + key extraction) is mandatory no matter what static analysis later shows." The evidence that kills it: `binwalk -e` unsquashes the partition cleanly with a valid superblock and a browsable file tree, with no key, no challenge, nothing — which is only possible if the content was compressed, not encrypted. High entropy is ambiguous between the two by itself (an established fact from Part 1); it stops being ambiguous the moment a no-key extraction succeeds. The misconception this corrects: entropy is a *signal to investigate*, not a verdict — and a plan built on an unresolved signal has to be revisited the moment that signal resolves.

**Spiraling back:** ch05.it04 gave you the decision procedure; this unit shows its output has a shelf life. ch04.it04 showed the opposite-direction case — a boot console that turns out to be locked or signature-gated forces a revision *away* from hardware, toward static/emulation, under the same stop-and-retriage discipline. Same invariant, opposite branch: evidence, not habit, decides which way the decision moves.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> Explain, in your own words: why was confirming "compression, not encryption" (Row 1) *not* by itself enough to cancel the hardware session, while confirming "the vulnerable path runs before any hardware-only state" (Rows 3–5) *was* enough?
>
> > [!check]- Answer & Why  
> > Row 1 only answered one of the two original unknowns (the entropy question). The UART session's stated reason was resolving *both* the entropy ambiguity and the architecture split, and architecture wasn't settled until Row 2. Even after both were settled, the session could still have had a separate justification — reaching a hardware-only code path — which is exactly what Rows 3–5 rule out. Canceling on Row 1 alone would have ignored half the original stated reason; the revision is only sound once every reason the branch existed for has been checked, not just the first one that resolves.

> [!question] Novel transfer  
> New target, same pattern: a retired smart-plug firmware image. From the start, architecture ID was unambiguous — no UART was ever planned for that reason. Hardware access was instead budgeted because the opening plan read: "the update-check daemon reads a factory-provisioning secret from a hardware security element that NVRAM shimming can't fake." During extraction, you find the actual vulnerable surface — an unauthenticated debug shell enabled by a flag in `/etc/config` — runs completely before the daemon ever touches that secure element. Do you revise the hardware-access decision? What's your one stated reason?
>
> > [!check]- Answer & Why  
> > Yes, revise. The hardware-only barrier (the secure element) is real, but it sits downstream of the specific surface you need — the debug shell triggers before the daemon reaches it, so the thing that made hardware "necessary" never gates this path. Stated reason: "the vulnerable surface is reachable without the hardware-only dependency that justified the hardware plan, so hardware time now buys nothing this goal needs." Note the barrier is different (secure element vs. NVRAM-backed radio value) and the device is different (smart plug vs. router) — the invariant transfers because it was never about the specific barrier, only about whether the stated reason still holds against the surface you're actually chasing.

### Retention Anchors

**Core primitives**

- *Mid-pipeline decision revision* — re-running one already-made decision after new evidence arrives mid-pipeline, not at the start.
- *Evidence-triggered re-planning* — the trigger is evidence that specifically undercuts a decision's stated reason, never elapsed time or discomfort with the original call.

**Causal edges**

- New evidence resolves or satisfies the *stated reason* a branch was chosen → that branch's justification is void → re-run only that decision, not the pipeline.
- A hardware-only (or any-other-lane-only) barrier blocks a revision only if it sits upstream of the *specific surface* the current goal needs — not merely upstream of the target in general.

**Boundary conditions**

- Do **not** revise if new evidence is adjacent to, but doesn't touch, the original stated reason (a decision survives evidence that doesn't address it).
- Do **not** re-derive architecture, boot stage, or extraction plan just because the access-method decision got revisited — this unit's scope is one axis.
- Stop-and-retriage: cap static re-verification at a timebox (≈20 minutes for a novice); past it without a clear answer, default back to the standing plan rather than stalling on certainty.
- Landing the actual exploitable surface is out of scope here — that's ch08.it03's job, next.
