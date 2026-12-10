## Chapter 4 Synthesis: Boot Chain Analysis

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    ROM["Boot ROM<br/>fixed, silent"] -->|loads| SPL["SPL<br/>inits DRAM, loads U-Boot"]
    SPL -->|loads| UBOOT["U-Boot<br/>second-stage loader"]
    UBOOT -->|hands off bootargs| KERNEL["Kernel"]

    UBOOT -.prints.-> LOG["Console log:<br/>Hit any key to stop autoboot: N"]
    LOG -->|key pressed in window| PROMPT["U-Boot => prompt"]
    LOG -->|no key, window elapses| BOOTCMD["bootcmd executes"]
    BOOTCMD --> KERNEL

    PROMPT -->|"setenv bootargs ${bootargs} init=/bin/sh; boot"| ROOTSHELL["Root shell"]
    PROMPT -->|"setenv bootargs init=/bin/sh (no prefix); boot"| PANIC["Kernel panic<br/>root=/rootfstype=/mtdparts= lost"]

    ROOTSHELL -.demonstrates.-> CONTROL["Control of earlier stage<br/>= control of everything after"]
    CONTROL -.explains why.-> ROM

    HARDEN1["bootdelay negative"] -->|disables keypress check entirely| LOG
    HARDEN2["CONFIG_AUTOBOOT_KEYED +<br/>AUTOBOOT_ENCRYPTION (sha256)"] -->|gates PROMPT behind a secret string| PROMPT

    HARDEN1 -.triggers.-> RETRIAGE["Stop-and-retriage:<br/>abandon live console"]
    HARDEN2 -.triggers.-> RETRIAGE
    RETRIAGE --> STATIC["Static analysis of<br/>extracted flash blob"]
```

### Side-by-Side Discrimination Table

| Concept A | Concept B | How to tell them apart | Failure mode if confused |
| --- | --- | --- | --- |
| Boot ROM | SPL | ROM is fixed in silicon and can't be patched; SPL is small but mutable, exists only because DRAM isn't usable yet | Thinking the kernel (or even U-Boot) is "the first thing that runs" — it's stage 3 of 3 |
| The countdown digit shown on a given line (`...autoboot: 2`) | `bootdelay` (the configured window length) | The digit is one tick of a live countdown; `bootdelay` is the source/config value that *set* the window | Reading whichever digit you happened to capture as "the" window length |
| `bootcmd` | `bootargs` | `bootcmd` decides *what boots next*; `bootargs` decides *what the OS is told once it's running* | Assuming either one's actual value is visible in the log just because the countdown or `Starting kernel...` line is |
| Reaching the U-Boot `=>` prompt | Getting a root shell | The prompt is a waypoint — a state you're in; root shell is an outcome that requires prompt **+** edited `bootargs` **+** `boot` | Stopping effort at the prompt and declaring success |
| `setenv bootargs ${bootargs} init=/bin/sh` | `setenv bootargs init=/bin/sh` (no prefix) | The prefixed form appends to the existing string; the bare form replaces it entirely | Replacing wipes `root=`/`rootfstype=`/`mtdparts=`, and the kernel panics before `init=` is ever honored |
| Silence after `Starting kernel ...` | Kernel never started | The last line logged is the last stage that *spoke*, not necessarily the last that *ran* — consoles get reassigned or silenced | Declaring the board bricked from a quiet serial line alone |
| Shell returns but drops to a login prompt | Shell returns at `/bin/sh` | Login prompt means the kernel's command line was compiled in (fixed), not taken from your edited `bootargs` | Treating it as "didn't work yet" and retrying the same edit instead of switching procedures |
| `bootdelay` set negative | `CONFIG_AUTOBOOT_KEYED` + `AUTOBOOT_ENCRYPTION` | Negative delay disables the keypress check outright (no prompt window exists to hit); keyed/encrypted mode *does* present a window but requires a specific secret string hashed as `bootstopkeysha256` | Treating both as "just try harder/longer" problems — they're different design decisions, and mashing keys solves neither |

### Interleaved Practice Set

> [!question] A serial capture ends with `Starting kernel ...` and then the terminal just hangs. A teammate says, "Board's bricked, the kernel never came up." What's the more defensible read, and what would you check next?  
> [!check]- Answer & Why  
> The log tells you U-Boot spoke its last line before handing off — it does **not** tell you the kernel failed to run. Silence is consistent with the kernel redirecting or disabling its console, crashing *after* taking over (so nothing more gets logged on that UART), or simply logging at a level that produces no further output. Before concluding "bricked," check for other liveness signs (link lights, DHCP requests, a heartbeat LED) and try re-capturing with an explicit `console=` argument or a higher kernel log level. "Last line spoken" and "last stage that ran" are different claims — that's the whole point of the refuted misconception in this chapter.

> [!question] A log shows `Hit any key to stop autoboot: 0` immediately followed by the kernel booting, with `Kernel Command Line: console=ttyO0,115200n8 root=/dev/mmcblk0p2 rw` printed inline. Does this one capture prove the device always boots unattended with no interrupt window available?  
> [!check]- Answer & Why  
> No. A single captured value (`0`) is an instance, not the invariant — the actual `bootdelay` and whether `CONFIG_AUTOBOOT_KEYED` is compiled in live in the board's source/config, not in any one log. This capture also happens to print `bootargs`'s resolved value, but that's incidental to this boot, not a guarantee — some captures won't show it at all. To know whether a future interrupt attempt is even possible, pull the actual build config rather than generalizing from one log.

> [!question] You see `Hit any key to stop autoboot: 3` and mash a key well before it hits 0 — but the board boots straight to the kernel anyway, and no `=>` prompt ever appears. Per the stop-and-retriage rule, what do you do, and what do you specifically avoid doing?  
> [!check]- Answer & Why  
> This is the keyed-console signature, not the negative-bootdelay signature: a negative `bootdelay` normally means the check — and the visible countdown itself — is skipped outright, so a countdown that *displays* and *counts down regardless of keypress* is more consistent with `CONFIG_AUTOBOOT_KEYED`/`AUTOBOOT_ENCRYPTION` silently rejecting an ordinary keypress because it isn't the sha256-matched secret string. Per the stop-and-retriage condition, no response to the break sequence means abandon the live-console path immediately — don't iterate with different timing or faster mashing, since the symptom is a design decision, not a timing accident. Redirect effort to static analysis of an extracted flash image instead.

> [!question] At the `=>` prompt you run `setenv bootargs console=ttyO0,115200n8 init=/bin/sh` and then `boot`, expecting a root shell. The board panics instead. Walk through why, using the handoff model, and name the one-line fix.  
> [!check]- Answer & Why  
> U-Boot is the earlier stage, and the chapter's causal rule is that control of an earlier stage is control of everything after — whatever `bootargs` string you hand off is exactly what the kernel receives, unquestioned. By setting `bootargs` without the `${bootargs}` prefix, you replaced the entire string, discarding `root=`/`rootfstype=`/`mtdparts=`. The kernel boots far enough to look for its root filesystem, finds nothing described, and panics — it never gets far enough to honor your `init=`. Fix: `setenv bootargs ${bootargs} init=/bin/sh` so the existing root-finding arguments are preserved and only `init=` is added.

### Novel Transfer Challenge

> [!question] You've pulled a raw SPI-NOR flash dump from an IoT device containing the SPL and U-Boot images, but you haven't touched serial yet. Before wiring up a UART, you want to predict — from the dump alone — whether a console-interrupt attack is even worth attempting, and if not, what to do instead. What would you look for in the binary, and how would each possible finding change your plan?  
> [!check]- Answer & Why  
> This is the stop-and-retriage logic from ch04.it04 applied *proactively*, before any live attempt, using the static-analysis skills implied across the chapter:
>
> - **Search for strings/config tied to `CONFIG_AUTOBOOT_KEYED`/`AUTOBOOT_ENCRYPTION`** (e.g., references resembling a `bootstopkeysha256` environment variable, or "Autoboot" prompt text paired with a fixed-length hash-looking default). If present, a plain keypress during any serial window will never work — you'd need the matching secret string, which isn't recoverable by mashing keys, so the correct next step is to go straight to static analysis of the U-Boot/SPL images (or extracting the compiled-in environment block) rather than ever wiring up a UART for a guess-based interrupt.
> - **Check the compiled-in default environment for the `bootdelay` value.** A negative value means there's no window to interrupt at all — serial access would show no "Hit any key" prompt, so don't even budget time for it.
> - **Look for signs of a hardware trust anchor** (dedicated verification silicon, signature-check routines gating SPL→U-Boot or U-Boot→kernel, anything structurally similar to the FPGA-based Trust Anchor in CVE-2019-1649/Thrangrycat) rather than a simple software gate. That finding changes the plan's *scale*, not just its direction: it signals that even a successful console bypass may not defeat the image-integrity check, and that a mature implementation may require physical hardware rework rather than any console or software-only trick.  
>   Across all three outcomes, the transfer is the same move: the stop-and-retriage condition from ch04.it04 doesn't require a failed live attempt to trigger — the same "symptom is a design decision, not an accident" reasoning can be run against a static dump first, saving the live-hardware round trip entirely and aiming effort at the technique the evidence actually supports.
