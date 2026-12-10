---
deck: Tech::CA-CTF::ctf_11_embedded_hardware_iot
tags: [weave, ch08]
status: draft
---

<!-- anki-mod: 1796868548 -->
<!-- anki-hash: 880ea3b506 -->
<!-- anki-id: 1796868548270 -->
<!-- status: approved -->
Q: In the full firmware-analysis pipeline, why must architecture be confirmed from a binary *inside* the extracted filesystem rather than from the outer wrapper?  
A: The outer container/wrapper format doesn't reliably indicate CPU architecture; an inside binary's actual header does.  
Extra: [Ch08 Capstone / Pipeline Order] Exception: a uImage-style wrapper that embeds CPU metadata directly in its own header can be trusted without opening an inner binary.
---
<!-- anki-mod: 1796868548 -->
<!-- anki-hash: ef4b309d78 -->
<!-- anki-id: 1796868548392 -->
<!-- status: approved -->
Q: A `binwalk` signature matches a known filesystem type. Is that sufficient to proceed with extraction as confirmed fact?  
A: No — treat it as a claim requiring cross-check against entropy shape and a structurally-plausible successful extraction.  
Extra: [Ch08 Capstone / Evidence Discipline] One false-positive signature invalidates that single match, not the tool's general reliability.
---
<!-- anki-mod: 1796868548 -->
<!-- anki-hash: eea7334121 -->
<!-- anki-id: 1796868548516 -->
<!-- status: approved -->
Q: `binwalk` reports a non-standard/unrecognized signature on a firmware blob. What's the correct next action?  
A: Attempt extraction anyway and verify the result by structure — non-standard is a confidence flag, not a failure flag.  
Extra: [Ch08 Capstone / Misconception Kill] Treating it as automatic failure causes premature abandonment of a viable target.
---
<!-- anki-mod: 1796868548 -->
<!-- anki-hash: 72bf5953fc -->
<!-- anki-id: 1796868548642 -->
<!-- status: approved -->
Q: You've successfully extracted a populated `squashfs-root/` with passwd, init scripts, and service binaries visible. Is the analysis task complete?  
A: No — extraction success is a surface map, not a verdict; deciding the next move (static/emulate/hardware) is a separate, later decision.  
Extra: [Ch08 Capstone / Core Misconception] This is the exact gap the capstone's decision-synthesis step exists to close.
---
<!-- anki-mod: 1796868548 -->
<!-- anki-hash: e0be12c240 -->
<!-- anki-id: 1796868548765 -->
<!-- status: approved -->
Q: [Contrast] What distinguishes "mid-pipeline decision revision" from simply restarting the whole pipeline?  
A: Revision re-runs one already-made decision node using new evidence; it never re-derives upstream nodes (e.g. architecture, extraction plan) that the new evidence didn't touch.  
Extra: [Ch08 Capstone / Scope Discipline] Re-deriving architecture or boot stage just because access-method was revisited is an explicit boundary violation.
---
<!-- anki-mod: 1796868548 -->
<!-- anki-hash: b2b5a96fa9 -->
<!-- anki-id: 1796868548889 -->
<!-- status: approved -->
Q: What is the only valid trigger for re-opening a previously-made pipeline decision?  
A: Evidence that specifically undercuts that decision's *stated reason* — never elapsed time or discomfort with the original call.  
Extra: [Ch08 Capstone / Evidence-Triggered Re-planning] Vague unease or a long timebox is not grounds for revision; a contradicted premise is.
---
<!-- anki-mod: 1796868549 -->
<!-- anki-hash: a5dca52cc1 -->
<!-- anki-id: 1796868549014 -->
<!-- status: approved -->
Q: New evidence appears that is topically related to a decision but doesn't address its stated justification. Do you revise that decision?  
A: No — a decision survives evidence that is merely adjacent to, but doesn't actually touch, its stated reason.  
Extra: [Ch08 Capstone / Boundary Condition] Distinguishes disciplined re-planning from reflexive second-guessing.
---
<!-- anki-mod: 1796868549 -->
<!-- anki-hash: 6bdf26f418 -->
<!-- anki-id: 1796868549156 -->
<!-- status: approved -->
Q: You discover a hardware-only barrier (e.g., locked UART) partway through analysis. Does this always block revising your access-method decision?  
A: Only if that barrier sits upstream of the *specific surface* your current goal needs — not merely upstream of the target in general.  
Extra: [Ch08 Capstone / Hardware-Barrier Scope] A barrier to one surface (e.g. bootloader secrets) doesn't block a decision targeting an unrelated surface (e.g. a userspace CGI script).
---
<!-- anki-mod: 1796868549 -->
<!-- anki-hash: 9ca44d5c98 -->
<!-- anki-id: 1796868549284 -->
<!-- status: approved -->
Q: During static re-verification after a triggered revision, you hit the ~20-minute novice timebox with no clear answer. What do you do?  
A: Default back to the standing plan rather than stalling for certainty.  
Extra: [Ch08 Capstone / Stop-and-Retriage] Mirrors the pipeline-wide discipline of capping investigation time over chasing perfect confidence.
---
<!-- anki-mod: 1796868549 -->
<!-- anki-hash: e02a18dc98 -->
<!-- anki-id: 1796868549415 -->
<!-- status: approved -->
Q: An emulated firmware image boots cleanly and responds on the network. What exactly has this proven?  
A: Only that the network stack and userspace are live — nothing about any other subsystem (e.g. NVRAM, specific daemons) until checked individually.  
Extra: [Ch08 Capstone / Scope Table Discipline] State the scope table every boot; never infer untested rows from "it booted."
---
<!-- anki-mod: 1796868549 -->
<!-- anki-hash: 0441d66940 -->
<!-- anki-id: 1796868549545 -->
<!-- status: approved -->
Q: You pattern-match a target to a known CVE family. Before pursuing it, what two checks must you run, and how costly are they?  
A: Confirm the target's product/version is on the CVE's affected list, and confirm the vulnerable file/directory actually exists on this filesystem — both together take under a minute.  
Extra: [Ch08 Capstone / Wrong-Hypothesis Check] Skipping these two free checks is what burns an entire timebox on a hypothesis that was never viable.
---
<!-- anki-mod: 1796868549 -->
<!-- anki-hash: 88f0f95f9c -->
<!-- anki-id: 1796868549667 -->
<!-- status: approved -->
Q: [Contrast] You have two equally plausible bug hypotheses in the same bug class — one needs authentication, one doesn't. Which do you pursue first, and why?  
A: The unauthenticated one first — access-cost ranks the hypothesis list, not just technical correctness.  
Extra: [Ch08 Capstone / Hypothesis Ranking] "Equally correct" hypotheses are not equally worth pursuing; cheapest-to-trigger wins the queue.
---
<!-- anki-mod: 1796868549 -->
<!-- anki-hash: 44216b9eee -->
<!-- anki-id: 1796868549793 -->
<!-- status: approved -->
Q: What two separate deliverables must a successful exploit confirmation produce, and what's the default failure mode?  
A: (1) the confirmed bug itself — named candidate, file/version-checked, exploit-tested — and (2) a stated scope of what the boot proved; the default failure is stopping after (1) and treating it as license to skip (2).  
Extra: [Ch08 Capstone / Common Trap] Finding a real bug doesn't retroactively validate assumptions about the rest of the booted system.
---
<!-- anki-mod: 1796868549 -->
<!-- anki-hash: 24fc207022 -->
<!-- anki-id: 1796868549911 -->
<!-- status: approved -->
Q: What are the four decision nodes of the full pipeline, in their fixed evaluation order?  
A: Architecture ID → extraction plan → boot-chain relevance (visited only if boot/console state gates the target) → access method (static/emulate/hardware).  
Extra: [Ch08 Capstone / Core Primitives] Architecture is fixed first because it gates every tool choice downstream; boot-chain is conditional, not default.
---
<!-- anki-mod: 1796868550 -->
<!-- anki-hash: e3f6c721a2 -->
<!-- anki-id: 1796868550037 -->
<!-- status: approved -->
Q: Evidence shows a userspace ELF binary with a resolvable interpreter and no NVRAM calls. Which access method does this select, and which node gets skipped?  
A: `chroot` + `qemu-user` emulation; boot chain is skipped entirely.  
Extra: [Ch08 Capstone / Causal Edge] Worked example: DVRF's `stack_bof_02` and `socket_cmd` — standalone binaries don't need full-system boot.
---
<!-- anki-mod: 1796868550 -->
<!-- anki-hash: a98af84313 -->
<!-- anki-id: 1796868550165 -->
<!-- status: approved -->
Q: [Contrast] Evidence shows a live network/CGI admin interface on the device. Which emulation strategy does this select versus the userspace-ELF case above, and why?  
A: Full-system emulation via `qemu-system` (e.g. FAT/Firmadyne) — because the surface is a running daemon/service, not a standalone binary, so the full userspace/network stack must be live.  
Extra: [Ch08 Capstone / Contrast] Worked example: IoTGoat's admin page. Same "skip boot chain" default applies unless console independently gates something else.
---
<!-- anki-mod: 1796868550 -->
<!-- anki-hash: ea8193f6ba -->
<!-- anki-id: 1796868550289 -->
<!-- status: approved -->
Q: Under emulation you hit a runtime error (illegal instruction, unresolved ioctl, failed network bring-up). What is the correct escalation order?  
A: First try escalating emulation fidelity; if that fails, fall back to verified static findings; only as a last resort, move to physical hardware.  
Extra: [Ch08 Capstone / Retriage Order] Hardware is the most expensive lane and is reserved for when cheaper lanes are provably exhausted, not the first fallback.
---
<!-- anki-mod: 1796868550 -->
<!-- anki-hash: 96644a3857 -->
<!-- anki-id: 1796868550415 -->
<!-- status: approved -->
Q: During extraction you find boot-time secrets, a signed image, or a locked console. How does this change the pipeline's node order?  
A: Boot-chain relevance becomes the mandatory *next* node to evaluate — not an optional default third step.  
Extra: [Ch08 Capstone / Causal Edge] Without this trigger, boot-chain analysis is skipped by default (see userspace-ELF and live-CGI cases above).
---
<!-- anki-mod: 1796868550 -->
<!-- anki-hash: fb183e9f24 -->
<!-- anki-id: 1796868550544 -->
<!-- status: approved -->
Q: A vendor's deployment docs state "you need UART to run this." Should this be treated as the exhaustive set of valid analysis paths?  
A: No — vendor/deployment documentation describes one intended operational path, not every valid analysis path; verify access-method choice against the evidence you actually gathered.  
Extra: [Ch08 Capstone / Boundary Condition] A device requiring UART for normal operation can still be fully analyzable via static extraction or emulation if the exploitable surface doesn't depend on boot-time hardware state.
---
<!-- anki-mod: 1796868550 -->
<!-- anki-hash: 4c8a73f9f9 -->
<!-- anki-id: 1796868550661 -->
<!-- status: approved -->
Q: [Transfer] You extract a firmware image and find a standalone CLI utility binary with a dynamically resolvable linker and no hardware-register access. No CVE match yet. What's the single next decision, and what's the justification you must state?  
A: Choose emulation via `chroot` + `qemu-user`, skipping the boot chain, with the stated reason: the surface is a standalone userspace binary, not a boot-locked or live-daemon surface.  
Extra: [Ch08 Capstone / Applied Synthesis] Tests whether the four-node model and its causal edges can be applied cold to a new instance rather than just recalled.
---
<!-- anki-mod: 1796868550 -->
<!-- anki-hash: 573837b2d4 -->
<!-- anki-id: 1796868550787 -->
<!-- status: approved -->
Q: [Transfer] Mid-emulation (qemu-system) of a device, you discover the web-admin surface you targeted actually requires a session token minted only during a signed secure-boot handshake. What happens to your access-method decision?  
A: It gets revisited — the hardware/boot-locked barrier sits directly upstream of the specific surface (the admin token) your goal needs, satisfying the revision trigger; boot-chain relevance becomes the next node.  
Extra: [Ch08 Capstone / Applied Synthesis] Contrast with the barrier-boundary rule: this barrier blocks *this* surface specifically, so revision is justified — not a generic "hardware exists somewhere" objection.
