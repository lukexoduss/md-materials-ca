## Chapter 8 Synthesis: Capstone — Full Pipeline Decision Synthesis

### Cross-Unit Mental Model Map

```mermaid
graph TD
    A[file → binwalk: signature + entropy] --> B{Signature match?}
    B -->|Standard match| C[Extract]
    B -->|Non-standard: confidence flag, not failure| C
    C --> D[Confirm architecture from an INSIDE binary]
    D -->|Exception: uImage-wrapped build| D2[CPU metadata read directly from header]
    D --> E[Extraction plan: filesystem / partition layout]
    E --> F{Boot-time evidence found?
secrets / signed image / locked console}
    F -->|No| G[Boot chain stays out of scope]
    F -->|Yes| H[Boot-chain relevance becomes next node]
    G --> I[Access-method decision]
    H --> I
    I --> J{Where does the exploitable surface live?}
    J -->|Standalone ELF, resolvable interpreter, no NVRAM calls| K[chroot + qemu-user emulation]
    J -->|Live network/CGI daemon| L[qemu-system / Firmadyne-FAT emulation]
    J -->|Hardware-locked, no software path matches| M[Physical access — last resort]
    K --> N[Boot succeeds = network stack + userspace alive ONLY]
    L --> N
    N --> O[State the scope table explicitly — never infer from 'it booted']
    O --> P{Pattern-match to known CVE family?}
    P -->|Yes| Q[Two free checks: version on affected list? vulnerable file exists on THIS filesystem?]
    P -->|No| R[Generate next hypothesis, ranked by access cost]
    Q -->|Both pass| S[Exploitation-test against own instance]
    Q -->|Either fails| R
    S --> T[Landed: named candidate + confirmed + scope restated]
    R --> U{20-min timebox hit, no hypothesis clears both checks?}
    U -->|Yes| V[Widen the static read before guess #6]
    U -->|No| P
    T --> W{New evidence arrives mid-pipeline}
    W -->|Resolves/satisfies a decision's STATED reason| X[Re-run ONLY that one decision node]
    W -->|Adjacent but doesn't touch the stated reason| Y[Original decision survives unchanged]
    X --> I
```

### Side-by-Side Discrimination Table

| Confusable Pair | A | B | Trigger for Each | Failure Mode When Confused |
| --- | --- | --- | --- | --- |
| **Signature confidence** | Standard `binwalk` signature match | Non-standard / unrecognized signature | A still needs structural confirmation; B still gets a full extraction attempt | Treating A as proof (skipping cross-check) or treating B as "will fail" and abandoning before trying |
| **Architecture source** | Outer wrapper metadata | Inside-binary confirmation | Use outer wrapper **only** on a uImage-style build that embeds CPU metadata in its own header | Trusting the wrapper on an ordinary firmware blob and mis-targeting every downstream tool (qemu arch, disassembler) |
| **Post-boot scope claim** | "It booted" | "It booted, and here is the row-by-row scope table" | Any emulation success, before claiming anything is reachable | Assuming network stack + userspace liveness implies the exploitable surface itself is live |
| **Re-planning trigger** | Evidence satisfies a decision's *stated reason* | Evidence is topically adjacent but doesn't touch that reason | A → re-run just that one node; B → leave the decision standing | Re-deriving architecture/extraction/boot-stage from scratch because one unrelated axis (e.g., access method) got revisited — scope creep past the single axis that actually moved |
| **CVE pattern-match handling** | Hypothesis gets its two free checks (affected-version list + file/dir presence on *this* filesystem) | A bare CVE number treated as confirmation | Always run the two checks before spending time on exploitation | Chasing a plausible-sounding CVE for the full timebox because the family "felt right," never verifying it applies to this build |
| **"Landed" vs. "found a bug"** | A real, confirmed, exploitation-tested bug | A landed candidate *plus* the restated scope table | A alone is not a stopping point | Treating confirmation of one bug as license to skip the scope deliverable — the default failure mode this chapter's Faded Example targets |
| **Emulation lane choice** | `chroot` + `qemu-user` | `qemu-system` (Firmadyne/FAT-style) | Standalone ELF with a resolvable interpreter and no NVRAM calls → user-mode; a live network/CGI daemon → system-mode | Reaching for full-system emulation on a simple static binary (wasted setup cost), or trying to reach a web admin surface from user-mode alone (surface never comes up) |

### Interleaved Practice Set

> [!question] You extract a firmware image and confirm (from an inside binary, not the wrapper) that it's MIPS little-endian. Ten minutes later, while reading init scripts, you find a signed-image check gating the bootloader. Does this change your architecture decision, your extraction plan, or neither — and what's the next node you actually visit?  
> [!check]- Answer & Why  
> Neither architecture nor extraction changes — the signed-image finding doesn't touch the stated reason behind either of those two decisions (they were settled by the inside-binary check and the filesystem layout, both still valid). What it *does* change is that boot-chain relevance now becomes the next node to visit, where it was previously out of scope. This is the "boot-time secrets found during extraction → boot chain becomes the next node, not the default third step" rule from Part 2/Part 4: the new evidence is scoped to exactly one axis, not a reason to re-walk the whole pipeline.

> [!question] Under `qemu-user` emulation, a binary throws an illegal-instruction fault partway through execution. You're 15 minutes into your timebox. List the re-triage options in the order you should actually consider them, and say why jumping straight to hardware is wrong here.  
> [!check]- Answer & Why  
> Order: (1) escalate emulation fidelity (check endianness/ABI flags, missing syscall shims, wrong qemu variant) → (2) fall back to static findings pending verification → (3) only as a last resort, move to hardware. Hardware is explicitly the last-resort branch in the causal edges for runtime emulation errors — it's the most expensive lane (physical access, UART/JTAG setup), and an illegal-instruction fault is far more often a qemu-user fidelity gap than proof the target genuinely requires hardware. Jumping to hardware here skips two cheaper, faster diagnostic steps and burns the remaining timebox on setup instead of triage.

> [!question] You pattern-match a web-interface script's command construction to a known CGI command-injection CVE family. Walk through the two free checks before you write a single exploit payload, and name the scope-table step that still has to happen even after a successful trigger.  
> [!check]- Answer & Why  
> Check 1: does the target's product/version actually appear on that CVE's affected list (not just "looks like the same bug class")? Check 2: does the vulnerable file or directory actually exist on *this* filesystem (not just in the CVE writeup's example firmware)? Both together should cost under a minute — skipping either risks burning the timebox chasing a bug this build was never vulnerable to. Even after the payload fires successfully, "landed" isn't complete until you restate the scope table — confirming the trigger only tells you the one endpoint is reachable, not what else emulation did or didn't bring up.

> [!question] Vendor documentation for your target says "requires UART access to analyze." You've already confirmed, from inside a binary, a userspace ELF with a resolvable interpreter and no NVRAM calls. Do you set up a UART rig? What governs the call instead?  
> [!check]- Answer & Why  
> No — not on this evidence. Vendor/deployment documentation describes *one* valid path, not the exhaustive set of valid analysis paths; it's a boundary condition from the Part 4 unaided synthesis, not a constraint that overrides what your own evidence shows. The access-method decision is governed by where the exploitable surface actually lives: a standalone ELF with a resolvable interpreter and no NVRAM dependency is exactly the signature for `chroot` + `qemu-user` emulation, skipping the boot chain and hardware entirely. Follow the evidence from your own pipeline, not the doc's stated requirement, unless something you've found independently gates the target on boot-time state.

### Novel Transfer Challenge

> [!question] You're handed a smart-thermostat firmware blob. `binwalk` returns a non-standard signature for the filesystem section, but a clean, high-entropy OTA-update image is extracted as a separate partition. Inside the main partition, a binary confirms ARM, and you find an unauthenticated local MQTT broker binary with a resolvable dynamic interpreter and no NVRAM calls — alongside init scripts referencing a hardware security element for OTA signature verification. A public advisory describes a "thermostat MQTT topic injection" CVE for a similarly-named product line. Walk the full decision chain: what do you trust, what do you check, which lane do you emulate in, and what's explicitly out of scope for this unit of work?  
> [!check]- Answer & Why  
> **Signature handling:** the non-standard filesystem signature is a confidence flag, not a failure flag — proceed with extraction and confirm by structure (a populated root filesystem with plausible init scripts/binaries), which you got. The clean high-entropy OTA partition is a separate claim entirely; don't let its clean signature "retroactively validate" the non-standard one — one doesn't inform the other.  
> **Architecture:** trust the ARM confirmation from the inside binary, not any outer wrapper — standard rule, no exception triggers here (this isn't a uImage case).  
> **Boot-chain relevance:** the hardware-security-element reference for OTA signature verification is boot/update-time state, but it gates the *OTA update surface*, not the MQTT broker surface you're actually targeting. Per the boundary condition that a hardware-only barrier blocks a revision only if it sits upstream of the *specific surface* the current goal needs — the secure element is upstream of OTA integrity, not upstream of the already-reachable local broker. Boot chain stays out of scope for this target surface.  
> **Access-method decision:** the MQTT broker is a standalone binary with a resolvable interpreter and no NVRAM calls → `chroot` + `qemu-user`, not full-system emulation and not hardware. The OTA/secure-element path would need qemu-system or hardware if you were pursuing *that* surface, but that's a different access-method decision for a different goal.  
> **CVE handling:** before writing any injection payload, run the two free checks — does this product/version actually appear on the advisory's affected list ("similarly-named product line" is a yellow flag, not a match), and does the specific vulnerable topic-handling code path exist in *this* binary. Only after both clear do you attempt the trigger.  
> **Explicitly out of scope:** re-deriving architecture or the extraction plan because the OTA partition exists (single-axis rule — only the access-method node is in motion); treating a successful MQTT injection alone as "landed" without restating the scope table (does the broker's compromise reach the secure element? almost certainly not, and that negative belongs in the scope statement too); and standing up a hardware rig for the secure element, since nothing in your actual evidence trail — only the generic presence of a security element — gates the surface you were asked to assess.
