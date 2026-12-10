---
deck: Tech::CA-CTF::ctf_11_embedded_hardware_iot
tags: [weave, ch04]
status: draft
---

<!-- anki-mod: 1796868538 -->
<!-- anki-hash: 2d5f7dfbe0 -->
<!-- anki-id: 1796868538464 -->
<!-- status: approved -->
## [Boot Chain / Trust Handoff — Causal]

Q: Why does the boot chain need a separate SPL stage before U-Boot can run?  
A: DRAM is unusable when the Boot ROM runs, so a small SPL stage has to initialize DRAM before anything larger can be loaded.  
Extra: The Boot ROM is fixed/masked into the chip and must stay minimal, so DRAM init is deliberately pushed downstream into SPL rather than built into ROM.
---
<!-- anki-mod: 1796868538 -->
<!-- anki-hash: e3f3436a2b -->
<!-- anki-id: 1796868538593 -->
<!-- status: approved -->
## [Boot Chain / Trust Handoff — Contrast]

Q: Boot ROM vs. SPL — what's the key functional boundary between them?  
A: Boot ROM is fixed, immutable silicon code that runs first and is usually silent; SPL is a small *loaded* program whose job is DRAM setup and loading U-Boot.  
Extra: Boot ROM can't be patched post-fabrication; SPL ships as part of the firmware image and can be swapped or updated.
---
<!-- anki-mod: 1796868538 -->
<!-- anki-hash: 961e2b9e3a -->
<!-- anki-id: 1796868538716 -->
<!-- status: approved -->
## [Boot Chain / Trust Handoff — Causal]

Q: Why does compromising an earlier boot stage give an attacker control over every stage after it?  
A: Each stage decides which code runs next and hands it full control, so owning any one stage lets you dictate everything downstream of it.  
Extra: This is the core trust-handoff model — trust isn't re-checked at each step unless secure boot explicitly verifies a signature there.
---
<!-- anki-mod: 1796868538 -->
<!-- anki-hash: 252065b0fe -->
<!-- anki-id: 1796868538835 -->
<!-- status: approved -->
## [Boot Chain / Trust Handoff — Transfer]

Q: A boot log shows "Starting kernel ..." and then goes silent. What's the correct conclusion?  
A: Only that U-Boot handed off to the kernel — not that the kernel crashed or never ran.  
Extra: The last line logged is the last stage that *spoke*, not necessarily the last stage that *ran*; the kernel may simply have no working console output yet.
---
<!-- anki-mod: 1796868538 -->
<!-- anki-hash: 72646e89bd -->
<!-- anki-id: 1796868538962 -->
<!-- status: approved -->
## [U-Boot Console Log / Reading — Transfer]

Q: A log says "using default environment" with no printed bootcmd value. Where do you actually find what will run next?  
A: In the build's source or board config (defconfig / env defaults) — not in the log itself.  
Extra: "Default environment" tells you the *source* of the settings, not their literal values; the log won't print bootcmd/bootargs unless something explicitly dumps the environment.
---
<!-- anki-mod: 1796868539 -->
<!-- anki-hash: acb1a66e92 -->
<!-- anki-id: 1796868539091 -->
<!-- status: approved -->
## [U-Boot Console Log / Reading — Contrast]

Q: bootdelay vs. bootcmd vs. bootargs — what does each one actually control?  
A: bootdelay = length of the keypress interrupt window; bootcmd = what U-Boot runs next; bootargs = what gets handed to the OS/kernel.  
Extra: Conflating these causes misreads — e.g. assuming the countdown number tells you what will boot, when it only tells you how long you have to interrupt it.
---
<!-- anki-mod: 1796868539 -->
<!-- anki-hash: 079d3208b3 -->
<!-- anki-id: 1796868539209 -->
<!-- status: approved -->
## [U-Boot Console Log / Reading — Causal, Error Trap]

Q: Why is reading the last digit of a boot countdown as "the window length" a mistake?  
A: The printed countdown counts *down* from the configured bootdelay to 0, so the last digit shown is the remaining time, not the total window.  
Extra: The real window length is the starting value of the countdown, printed before it begins ticking down.
---
<!-- anki-mod: 1796868540 -->
<!-- anki-hash: 4864fc49bd -->
<!-- anki-id: 1796868540220 -->
<!-- status: approved -->
## [U-Boot Console Log / Reading — Transfer]

Q: A captured log has no countdown line at all. What must you rule out before concluding anything about the device's autoboot config?  
A: That the log was clipped before reaching that point, or that boot crashed before the countdown stage ran — not jump straight to "interrupt is disabled."  
Extra: A missing line has multiple causes; only one of them (e.g. negative bootdelay, covered in it04) is an actual device-config conclusion.
---
<!-- anki-mod: 1796868540 -->
<!-- anki-hash: 7fba1804ba -->
<!-- anki-id: 1796868540404 -->
<!-- status: approved -->
## [U-Boot Console Log / Reading — Causal]

Q: Why does a prompt appearing right after a failed `bootm` prove the console is genuinely interactive, not just read-only telemetry?  
A: A failed boot command drops U-Boot back into its own interactive shell, and a typed command (e.g. `reset`, `mmc info`) that returns real output confirms two-way communication.  
Extra: `In: serial` alone isn't proof — it's the combination of that line plus a command *returning output* that demonstrates interactivity.
---
<!-- anki-mod: 1796868540 -->
<!-- anki-hash: f06a5bc3ca -->
<!-- anki-id: 1796868540537 -->
<!-- status: approved -->
## [Root Shell Interrupt / Boot Break — Transfer]

Q: You see "Hit any key to stop autoboot: 5". What's the correct action?  
A: Press a key immediately — treat it as a cue to act *now*, not a 5-second window you can act on at any point.  
Extra: Treating this as a loose deadline instead of an instant trigger is the most common way the interrupt window gets missed.
---
<!-- anki-mod: 1796868540 -->
<!-- anki-hash: 315c1ed017 -->
<!-- anki-id: 1796868540674 -->
<!-- status: approved -->
## [Root Shell Interrupt / Boot Break — Contrast]

Q: Reaching the U-Boot `=>` prompt vs. getting a root shell — what's the actual difference?  
A: The `=>` prompt is just a waypoint; a root shell requires *also* editing bootargs (typically adding `init=/bin/sh`) and running `boot`.  
Extra: Stopping at the prompt and calling it done is a common false-finish-line mistake.
---
<!-- anki-mod: 1796868540 -->
<!-- anki-hash: 7ba5ff7c72 -->
<!-- anki-id: 1796868540822 -->
<!-- status: approved -->
## [Root Shell Interrupt / Boot Break — Causal, Error Trap]

Q: Why must a bootargs edit be prefixed with `${bootargs}` instead of replacing the whole string?  
A: Overwriting the whole string drops existing values like `root=`, `rootfstype=`, and `mtdparts=`, which panics the kernel before your `init=` override is ever reached.  
Extra: You're *appending* an override onto the existing command line, not substituting it wholesale.
---
<!-- anki-mod: 1796868540 -->
<!-- anki-hash: 6e45c06fe2 -->
<!-- anki-id: 1796868540938 -->
<!-- status: approved -->
## [Root Shell Interrupt / Boot Break — Transfer]

Q: After your edited boot, the system drops you at a login prompt instead of `/bin/sh`. What does this signal, and what should you do?  
A: The kernel was compiled with its own fixed command line that ignores your `init=` override — retrying the same bootargs edit won't change the outcome.  
Extra: This is a design-level mismatch, not a transient glitch; it calls for a different procedure, not more attempts at the same one.
---
<!-- anki-mod: 1796868541 -->
<!-- anki-hash: 6c7abf112a -->
<!-- anki-id: 1796868541072 -->
<!-- status: approved -->
## [Secure Boot & Locked Consoles — Causal]

Q: Why does setting `bootdelay` to a negative value shut the console-interrupt path completely, unlike a key-gated console?  
A: A negative `bootdelay` is a documented U-Boot option that disables the console-input *check* entirely — no keypress is even read.  
Extra: Contrast with key-gated consoles, which still read input but require it to match a secret before responding.
---
<!-- anki-mod: 1796868541 -->
<!-- anki-hash: 838cc32a17 -->
<!-- anki-id: 1796868541188 -->
<!-- status: approved -->
## [Secure Boot & Locked Consoles — Contrast]

Q: Negative `bootdelay` vs. `CONFIG_AUTOBOOT_KEYED` + `CONFIG_AUTOBOOT_ENCRYPTION` — how do these two lockdown mechanisms differ?  
A: Negative `bootdelay` removes the console-input check entirely; the keyed/encryption option keeps the console listening but requires a string matching a SHA-256 hash (`bootstopkeysha256`) before it responds.  
Extra: One is "no escape hatch exists at all"; the other is "an escape hatch exists but is cryptographically gated."
---
<!-- anki-mod: 1796868541 -->
<!-- anki-hash: aa4d132826 -->
<!-- anki-id: 1796868541309 -->
<!-- status: approved -->
## [Secure Boot & Locked Consoles — Transfer]

Q: Your break-sequence keypress at the countdown (from ch04.it03) gets zero response. What's the correct next move?  
A: Abandon the live-console path immediately and redirect to static analysis of the already-extracted firmware blob — don't iterate on timing or keep retrying the keypress.  
Extra: No response is a design decision (e.g. negative bootdelay or a gated console), not a timing accident, so retries won't fix it.
---
<!-- anki-mod: 1796868541 -->
<!-- anki-hash: 25ce694b03 -->
<!-- anki-id: 1796868541432 -->
<!-- status: approved -->
## [Secure Boot & Locked Consoles — Causal, Misconception Repair]

Q: Why is "secure boot only protects the kernel image, not the console" an incomplete model?  
A: Secure boot is a property of the *whole* handoff chain, including any interactive escape hatch — so a mature implementation hardens the console with the same signature/secret logic used for image verification.  
Extra: CVE-2019-1649 (Thrangrycat) shows vendors invest hardware-level effort (an FPGA-based Trust Anchor) precisely because the console sits inside the trust boundary, not beside it.



Create a doc
