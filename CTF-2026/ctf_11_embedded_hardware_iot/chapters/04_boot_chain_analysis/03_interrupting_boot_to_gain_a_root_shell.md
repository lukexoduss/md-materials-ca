## Interrupting Boot to Gain a Root Shell

*Verification note: the generic bypass technique and the Bootlin lab commands below are corroborated across multiple independent, publicly archived sources (cited inline). I did not execute these commands live in this session — no outbound network access is available to me right now. Where a command block reproduces an exact banner or prompt string from a cited source, I mark it **[Unverified — reported by source, not re-run by me]**. Where I generalize a pattern across sources, I mark it **[Inference]**. Treat this whole unit under that caveat.*

### Advance Organizer

**Refresher (ch04.it02):** you already know how to read a U-Boot console log — recognizing the boot banner, the version string, and the autoboot countdown line as they scroll past on a serial console.

**Goal of this unit:** given that same console — on the free QEMU+Buildroot path, or on a physical board over a UART TTL adapter wired to its console header (wiring and electrical detail are a later unit's topic, not this one) — construct the exact command sequence that turns "I can see the U-Boot prompt" into "I have a root shell on the target's own filesystem," and be able to say why a wrong sequence stalls instead of helping.

**When this applies:** you've already triaged the attack surface (established: physical / network / update-channel) and chosen physical/console access because you've already paid its access cost — no firmware image to acquire, no update channel to intercept. This is the console branch of that triage, not a replacement for static extraction.

> [!question] Entry Prediction  
> You boot the target (QEMU or real board) and watch the log scroll. Partway through, after lines like `Starting kernel ...` have already printed, you tap the spacebar once. What happens?
>
> > [!check]- Answer & Why  
> > Nothing happens to the boot process. The interruptible window is only the few seconds U-Boot prints as a countdown (`Hit any key to stop autoboot: N`) *before* it hands control to the kernel. Once the kernel has started printing its own log, U-Boot has already exited — your keystroke lands on a kernel console that isn't reading bootloader commands anymore. This kills the common novice assumption that *any* keystroke, at *any* point in the boot log, is sufficient. The window is narrow and specifically placed; you must act inside it, not just "during boot" in general.

### Conceptual Why + Worked Example

**Why the window exists:** U-Boot is the second-stage bootloader in the ROM→SPL→U-Boot→kernel→init chain you already know. Manufacturers leave the countdown in deliberately, for field recovery and firmware updates — it's a debug door left unlocked by default, not a flaw introduced by you.

**Why `bootargs` and `init=` matter:** `bootargs` is the environment variable U-Boot passes to the kernel as its command line. One of the kernel's command-line options is `init=`, which tells the kernel which binary to run as PID 1 — the very first userspace process. Normally that's a real init system that reads startup scripts and eventually presents a login prompt. Point `init=` at `/bin/sh` instead, and the kernel skips straight to a shell, as root, with no login prompt ever shown. This is a well-known technique: when a device drops you after kernel loading without a shell, replacing the init parameter with /bin/sh can yield a shell even if limited, sufficient to explore the filesystem. [synacktiv](https://synacktiv.com/publications/i-hack-u-boot)

**Worked example — free path (QEMU + Buildroot):**

Base image: Debian 12 (bookworm) or Kali 2024.x. Bootlin's published embedded-Linux lab materials build U-Boot v2023.01 for the QEMU vexpress-a9 (Cortex-A9) board using the vexpress_ca9x4 defconfig, with Buildroot supplying the root filesystem, launched as: [bootlin](http://bootlin.com/doc/training/embedded-linux/embedded-linux-qemu-labs.pdf)[github](https://pxlman.github.io/posts/buildroot-bootlin)

```
qemu-system-arm -M vexpress-a9 -m 128M -nographic -kernel u-boot
```

[Unverified — reported by source] The boot log pauses with a line like:

```
Hit any key to stop autoboot:  3
```

Press any key before it reaches 0. You land at the `=>` prompt — this is the **U-Boot shell**, not a root shell yet. Confirm what the kernel will currently receive:

```
=> printenv bootargs
```

Now append, don't replace:

```
=> setenv bootargs ${bootargs} init=/bin/sh
=> boot
```

[Unverified — reported by source] Pressing a key to stop autoboot, then setting bootargs with the appended init=/bin/sh and issuing boot, lands you in a root shell with no password prompt at all — on Buildroot's BusyBox rootfs this surfaces as a bare `/ #` prompt, not `uid=0(root)...` text (that exact `uid=0` line is specific to the source's own target, shown here only to illustrate the pattern, not as this lab's literal output). [strobes](https://strobes.co/blog/iot-penetration-testing-guide)

The `${bootargs}` prefix is the detail that separates working from broken — covered next.

### Faded Example

A real `bootargs` string pulled from a documented console session, reading console=ttyS1,115200n8 mem=39M@0x0 rmem=25M@0x2700000 init=/linuxrc rootfstype=squashfs root=/dev/mtdblock2 rw and an mtdparts partition map: [pass-the-salt](https://archives.pass-the-salt.org/Pass%20the%20SALT/2023/slides/PTS2023-Rump-04-tgordyjan-uboot.pdf)

```
=> printenv bootargs
bootargs=console=ttyS1,115200n8 mem=39M@0x0 rmem=25M@0x2700000
 init=/linuxrc rootfstype=squashfs root=/dev/mtdblock2 rw
 mtdparts=jz_sfc:512K(boot),1600k(kernel),2816k(root),1536k(user),832k(web),896k(mtd)

=> setenv bootargs ____________________
=> boot
```

Fill the blank so the kernel still finds and mounts its root filesystem *and* drops to a shell instead of running `/linuxrc`.

> [!question] What goes in the blank, and why can't you just type `setenv bootargs init=/bin/sh`?
>
> > [!check]- Answer & Why  
> > `setenv bootargs ${bootargs} init=/bin/sh`
> >
> > `${bootargs}` re-inserts the *entire current value* before appending your addition. That preserves `root=/dev/mtdblock2`, `rootfstype=squashfs`, and the `mtdparts=` layout — all the information the kernel needs to locate and mount the actual root filesystem. Appending a second `init=` after the first simply wins (the kernel takes the last `init=` it parses), so `/bin/sh` overrides `/linuxrc` without you needing to delete the old one. The same source explicitly frames this as checking whether the bootargs argument is even taken into account before relying on it — if overwriting it with only `init=/bin/sh` and nothing else, the kernel has no `root=` at all and panics trying to mount a filesystem that was never specified, never reaching your shell. [pass-the-salt](https://archives.pass-the-salt.org/Pass%20the%20SALT/2023/slides/PTS2023-Rump-04-tgordyjan-uboot.pdf)

### Boundary Conditions & Failure Modes

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| Countdown passes 0 before you react | Missed the window, kernel is already loading | Don't wait — reset/power-cycle and press a key immediately on the next banner |
| `Unknown command` printed, `=>` returns | Typo'd command name (e.g. `stenv` for `setenv`) | Re-type; U-Boot doesn't crash or auto-correct, it just stalls at the same prompt |
| `boot` runs but you land back at a login prompt, not a shell | `bootargs` edit didn't take — some boards compile a fixed in-kernel command line that ignores whatever U-Boot passes | Re-check with `printenv` after `boot` fails once; if the kernel ignores it, this console path is a dead end — pivot to static extraction (established: `binwalk -e`) instead of retrying indefinitely |
| You overwrote `bootargs` entirely and the kernel panics with no root device | Dropped `root=`/`rootfstype=`/`mtdparts=` by not using `${bootargs}` | Reset, `printenv bootargs` again, redo with the `${bootargs}` prefix [synacktiv](https://synacktiv.com/publications/i-hack-u-boot) |

**Timebox:** two clean reset-and-interrupt attempts, roughly 10 minutes, is a reasonable novice budget for the console branch alone. If neither attempt gets you a usable prompt in that window, stop retrying this exact approach and log what you *did* see (banner text, whether a countdown even printed) — that observation is the input to the next unit, not something to brute-force here.

This exposure class is catalogued as CWE-1191 (inadequately protected debug/test interface); one documented assessment on OWASP's IoTGoat firmware found an exposed console that yielded unauthenticated root shell and bootloader access this same way, from an attacker with brief physical access — real firmware, not a hypothetical. [hexlogic](https://hexlogic.io/assets/report/iot.pdf)

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem: You QEMU-boot a Buildroot image, interrupt autoboot cleanly, and run `printenv bootargs`, which returns exactly: `bootargs=console=ttyAMA0,38400 root=/dev/mmcblk0 rw`. Write the two commands that get you a root shell.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```
> > => setenv bootargs ${bootargs} init=/bin/sh
> > => boot
> > ```
> >
> > Same pattern as the worked example: preserve the existing `console=` and `root=` parameters by re-including the current value via `${bootargs}`, append `init=/bin/sh`, then issue `boot`. Nothing about this particular string (no `mtdparts=`, simpler `root=`) changes the procedure — the invariant is "append, never overwrite."

> [!question] Transfer (novel case): Same image, same two commands — but after `boot` you land at a normal login prompt again, not a shell. `printenv bootargs` immediately afterward still shows your edited string with `init=/bin/sh` in it. What's going on, and what do you do next?
>
> > [!check]- Answer & Why  
> > The environment variable held your edit, but the *kernel that actually ran* didn't honor it — this board was very likely built with a compiled-in, fixed command line that overrides whatever U-Boot hands it. [Inference, based on the documented pattern above, not a literal transcript] This is exactly the boundary condition from the table: the console path is live, but this specific lever is dead. The correct next move is not a third reset-and-retry — it's to stop and pivot to the filesystem-extraction route you already know (acquire the image, `binwalk -e`, inspect statically) rather than burning more time on a bootarg that's provably being ignored.

### Retention Anchors

- **Trigger:** seeing `Hit any key to stop autoboot: N` is the cue to act *now*, not "sometime during boot."
- **Invariant:** reaching the U-Boot `=>` prompt is not the goal — it's a waypoint. Root shell = U-Boot prompt **+** edited `bootargs` **+** `boot`.
- **Invariant:** always edit with `${bootargs}` prefixed; replacing the whole string drops `root=`/`rootfstype=`/`mtdparts=` and panics the kernel before it ever reaches your `init=`.
- **Error trap:** a typo at the U-Boot prompt looks identical to success for a split second — no crash, no error cascade, just the same `=>` again. Read the response line before assuming progress.
- **Error trap:** a shell that comes back but drops you at login instead of `/bin/sh` is not "it didn't work, try again harder" — it's a signal the kernel compiled its own fixed command line, and the fix is a different procedure entirely, not more retries.



Create a doc
