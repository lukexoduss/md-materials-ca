## Reading a U-Boot Console Log

### Advance Organizer

**Goal.** Given a text capture from an emulated ARM board's console, find two things:

1. The countdown line that marks the window in which the board listens to the keyboard.
2. The three environment variables that decide what boots after that window closes.

**Refreshers.**

- **ch04.it01:** the boot chain is a series of trust/control handoffs (ROM → SPL → U-Boot → kernel → init), and each stage decides what runs next. U-Boot is the stage that picks the kernel, so this unit reads its log.
- **ch00.it04:** triage the cheapest artifact first (`file` → `strings` → `binwalk -B`). Here the cheapest artifact is a log you already hold, so you read it before you build or emulate anything.

**Terms used in this unit.**

- **Serial console:** a text channel a board uses to print messages and to accept typed characters.
- **Prompt:** the short string (such as `=>`) a program prints to show it is waiting for a typed command.
- **Environment variable:** a `name=value` setting U-Boot keeps, like a shell variable.
- **Autoboot:** U-Boot's automatic "load the OS now" behaviour.

**Hardware.** This unit has no physical step. The free path is public captured logs, plus an optional QEMU run. The real-hardware capture procedure is a later unit, and nothing here requires you to own a board.

**Timebox (novice, [estimate]).**

- Reading a captured log: 10 minutes.
- First-time QEMU build and run: 45–90 minutes, mostly toolchain setup.

**Stop rule.** If you cannot find a countdown line within 10 minutes, stop reading line by line. Re-run the ch00 triage on whatever you were given (`file` → `strings` → `binwalk -B`) and check whether the capture even reaches U-Boot's late stages.

---

> [!question] Entry Prediction  
> A teammate pastes the last two lines of a capture and says: *"The device just boots straight to Linux. The serial output is only telemetry, so there is nothing to interact with."*
>
> 
>
```
Net:   smc911x-0
Hit any key to stop autoboot:  0
```
>
> Predict: (a) Is there any moment in which this board accepted input? (b) Why is the final `0` misleading if you read it as "the window is zero seconds long"?

> [!check]- Answer & Why  
> **(a) Yes.** The sentence on that line is an invitation: the board is polling its console for a keypress while a counter runs. A purely one-way telemetry channel would have no reason to print it.
>
> **(b)** Two captures of the same line in the sources below show different final numbers, `0` in most and `2` in one. So the number changes over time, and a saved capture freezes whichever value was on screen when it ended. The `0` is the *last* tick of a countdown that had already run, not its length. Naive reading, which scans for `login:` or `Booting Linux` and skips this line, misses the only point where a human can alter what boots.

---

### Conceptual Why + Worked Example

**Why the countdown exists.** U-Boot's job is to load an operating system. Its designers know a bad kernel or a corrupted storage image can leave a device unbootable, so they add a short pause where a person can stop the automatic path and type commands. The pause is called the **autoboot countdown**.

Three environment variables govern what happens around it. The U-Boot documentation describes them as follows:

| Variable | Job | Source statement |
| --- | --- | --- |
| `bootdelay` | Length of the countdown before autoboot | Delay before automatically running bootcmd, during which the user can choose to enter the shell |
| `bootcmd` | What runs if nobody interrupts | The command that is run if the user does not enter the shell during the boot delay |
| `bootargs` | Text handed to the OS being started | Command line arguments passed when booting an operating system or binary image [Environment Variables¶ +2](https://docs.u-boot.org/en/v2022.07/usage/environment.html) |

So the sequence is: **countdown window → (no key) `bootcmd` runs → kernel starts with `bootargs`.**

**Artifact A (retired, public):** a QEMU `vexpress-a9` run of U-Boot 2019.10, published by a blog author. It used QEMU 4.1.0, U-Boot 2019.10, and an emulated SD card. The author's page flattened the line breaks; below I restore them and normalise column spacing. The content is unchanged. [aliyun](https://developer.aliyun.com/article/1603191)

```
U-Boot 2019.10-g61a73d0f-dirty (Jan 13 2020 - 23:59:20 +0800)
DRAM:  1 GiB
Flash: 128 MiB
MMC:   MMC: 0
*** Warning - bad CRC, using default environment
In:    serial
Out:   serial
Err:   serial
Net:   smc911x-0
Hit any key to stop autoboot:  0
```

**Step-by-step reading, with the decision at each step.**

1. **Banner line `U-Boot 2019.10…`.** The artifact that triggers this step is the first line. It tells you the log begins *inside* U-Boot. Earlier stages (ROM, SPL) are not shown, because in the QEMU setup used by another published walkthrough, U-Boot is placed straight into emulated RAM with `-kernel`. Rejected alternative: assuming the log shows the whole chain from ROM. The emulator skips those stages, so their absence says nothing about the real device. [dev](https://dev.to/rulyrudel/how-to-execute-u-boot-on-qemu-system-arm-2b22)
2. **`DRAM`, `Flash`, `MMC`.** Read these as an inventory of what U-Boot can load from. The `MMC: 0` line means a memory-card slot exists, so a kernel *could* be fetched from it.
3. **`*** Warning - bad CRC, using default environment`.** A CRC is a checksum that detects corruption. This line means no valid saved settings were found, so U-Boot is using the defaults compiled into it. The variables in the table above therefore come from the build, not from stored data. For this board, the source patch that reintroduced it shows a default-environment block containing a `bootargs` entry, then pulling in distro boot command definitions. [kernel](https://lore.kernel.org/all/20210908135744.GD12964@bill-the-cat/)
4. **`In/Out/Err: serial`.** Input, output and error are all wired to the serial console. `In: serial` means keystrokes are read from this same channel.
5. **`Hit any key to stop autoboot: 0`.** This is the window. Its starting length is `bootdelay`.
6. **What the log does *not* show.** It never prints the values of `bootcmd` or `bootargs`. You can name the variables from the log, but you learn their values only from the console, which is the next unit, or from the build configuration.

```mermaid
flowchart TD
    A["U-Boot banner<br/>(log starts here in QEMU)"] --> B["Hardware inventory<br/>DRAM / Flash / MMC"]
    B --> C["Environment line<br/>bad CRC = compiled-in defaults"]
    C --> D["In/Out/Err: serial<br/>console reads keystrokes"]
    D --> E["Hit any key to stop autoboot: N<br/>countdown from bootdelay"]
    E -->|"key pressed"| F["Prompt: waits for typed commands"]
    E -->|"no key, N reaches 0"| G["bootcmd runs"]
    G --> H["Kernel starts with bootargs"]
```

> [!warning] The failed path: "The console is read-only telemetry"  
> **Wrong hypothesis:** the serial console only emits text, so a log can be analysed but never interacted with.
>
> **Evidence that kills it.** In a published QEMU walkthrough (U-Boot 2017.11, QEMU 2.5.0, Ubuntu 16.04), the log ends with a `=>` prompt, a typed `reset`, and the reply `resetting ...`; the author notes the QEMU `-no-reboot` flag makes that reset quit QEMU. The board read input and acted on it. Artifact A's source shows the same thing: typed commands `mmc dev 0` and `mmc info` return device details.  
> [dev](https://dev.to/rulyrudel/how-to-execute-u-boot-on-qemu-system-arm-2b22)[aliyun](https://developer.aliyun.com/article/1603191)  
> **Misconception corrected:** `In: serial` and the prompt both mean the console is two-way. Whether you *can* use it depends on the countdown, which is why that line matters.

**U-Boot console syntax (just enough to read these logs).** A prompt, then a command, then arguments:

| You see | Reads as | Real example |
| --- | --- | --- |
| `=>` or `VExpress#` | Prompt: waiting for a command (the string varies by build) | `=>` in Artifact A's source; `VExpress#` in a 2016 QEMU mailing-list capture |
| `command arg arg` | One command with arguments | `mmc dev 0` |
| `setenv name 'value'` | Set a variable (the docs name `setenv`, `printenv`, `saveenv` as aliases of `env set`, `env print`, `env save`) | `setenv bootcmd 'tftp 0x60003000 uImage; bootm 0x60003000'` |
| `a; b` | Two commands run in order, as in the `bootcmd` example above | same [gnu](https://lists.gnu.org/archive/html/qemu-devel/2016-10/msg06954.html)[aliyun](https://developer.aliyun.com/article/1604149) |

**Free path to reproduce (optional, [Unverified] on your exact Debian release).**

```bash
# Base image: Debian stable or Kali (any current rolling).
# Packages: qemu-system-arm, gcc-arm-linux-gnueabihf, make, bison, flex,
#           libssl-dev, bc  (build-dependency list is [Unverified];
#           make's error messages name any package that is missing).
# Pinned versions from the source walkthrough: U-Boot 2017.11, QEMU 2.5.0.
make vexpress_ca9x4_defconfig CROSS_COMPILE=arm-linux-gnueabihf-
make all CROSS_COMPILE=arm-linux-gnueabihf-
qemu-system-arm -machine vexpress-a9 -nographic -no-reboot -kernel u-boot
```

*Observed output:* I could not run this in the authoring environment (no network). The output below is quoted from the source walkthrough's run (U-Boot 2017.11 / QEMU 2.5.0), not from a re-run:

```
Flash: 128 MiB
MMC:   MMC: 0
*** Warning - bad CRC, using default environment
...
Net:   smc911x-0
Hit any key to stop autoboot:  0
```

Two cautions. First, `-nographic` redirects the emulated serial port to your terminal, and Ctrl-a then x quits QEMU. Second, a 2025 QEMU issue reported that newer QEMU versions broke one of U-Boot's own CI tests for this exact board. If a current QEMU misbehaves, pin an older one. [gitlab](https://gitlab.com/qemu-project/qemu/-/issues/2944)

**Buildroot path (the heavy alternative).** Buildroot lists `qemu_arm_vexpress_defconfig`, and its author selected U-Boot with board defconfig `vexpress_ca9x4` in menuconfig; the same post says the default autoboot tried TFTP rather than the SD card. This takes the longest, 60+ minutes for a novice [estimate], and teaches nothing extra about *reading* the log. Rejected for this unit, because the captured log already answers the question. [github](https://tcler.github.io//2026/06/21/vexpress-a9-in-qemu-Fedora-44/)

---

### Faded Example

**Artifact B (retired, public).** A 2016 QEMU bug-report capture (U-Boot 2013.01.01 on `vexpress-a9`, QEMU 2.0.0). Its lines read: a MAC-address warning, the countdown line ending in `0`, then `Wrong Image Format for bootm command`, `ERROR: can't get kernel image!`, and finally the `VExpress#` prompt. [gnu](https://lists.gnu.org/archive/html/qemu-devel/2016-10/msg06954.html)

Fill in the blanks:

1. The countdown ended at `0`. Did anyone interrupt it? How do you know?
2. What kind of command did `bootcmd` run? Which line tells you, and what was that command's name?
3. Why did the log end at a prompt rather than a running kernel?
4. Which variable would you have to inspect to learn what command line the kernel was given, and can you read its value from this capture?

> [!question] Your answers (write them before opening)  
> Fill in 1 to 4 above in one sentence each.

> [!check]- Answer & Why
>
> 1. **No evidence of interruption.** After the countdown the log immediately continues with boot output (the `bootm` error). That is what the no-key path looks like: the countdown expired and `bootcmd` ran.
> 2. **A `bootm` command.** The error text names it ("Wrong Image Format for bootm command"). `bootm` is U-Boot's "boot a kernel image" command. Its presence means `bootcmd` ended in `bootm`, which you can infer *without ever seeing `bootcmd` printed*.
> 3. **The kernel load failed.** `can't get kernel image` means `bootm` could not find a valid kernel, so U-Boot returned to its prompt. A failed `bootcmd` falls back to the console. That fallback is a general safety design.
> 4. **`bootargs`.** No, its value never appears in the capture. The kernel never started, so nothing even used it.

---

### Boundary Conditions & Failure Modes

| Situation | What breaks | What to do |
| --- | --- | --- |
| Capture starts *after* the countdown | You see kernel messages only, so you may wrongly conclude "no window" | Absence of the line in a clipped capture is not evidence of absence |
| Final digit read as the window length | You underestimate or overestimate the window | The number counts down. Use `bootdelay` (the starting value), not the last tick |
| Emulated log vs real board | QEMU skips ROM/SPL lines and fakes inventory (`smc911x-0`, `MMC: 0`) | Treat hardware names as emulator facts, not firmware facts |
| Log dies *before* the countdown | No window line at all | See transfer case below |
| You assume values are in the log | `bootcmd` and `bootargs` are not printed | Values need console access or the build config |
| Prompt text differs (`=>` vs `VExpress#`) | You think it is a different program | Both are U-Boot prompts, configurable per build |

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem 1 (unassisted)  
> **Artifact C (retired, public):** a 2014-era Fedora ARM mailing-list capture of U-Boot on `vexpress-a9`. Its lines read: the countdown line ending in `0`, then `switch to partitions #0, OK`, `mmc0 is current device`, and `Scanning mmc 0:1...`.  
> [fedoraproject](https://lists.stg.fedoraproject.org/archives/list/arm@lists.fedoraproject.org/thread/HEZLJKNJNEX4OVOCDNTGHRR7JVZ63W7V/)  
> (a) Mark the window line. (b) Which variable most plausibly launched the "scanning" behaviour, and why? (c) Name one thing about this boot you cannot determine from the log.

> [!check]- Answer & Why  
> (a) The `Hit any key to stop autoboot` line. (b) `bootcmd`, which runs automatically after the countdown. The scanning output follows immediately, and it is the only mechanism that starts work when no key is pressed. This board's default environment pulls in distro boot logic, as the board source patch shows. (c) Any of: the actual value of `bootcmd`, what `bootargs` will be, or what the mailing-list author later did to the kernel. The log stops at scanning. [kernel](https://lore.kernel.org/all/20210908135744.GD12964@bill-the-cat/)

> [!question] Problem 2 (transfer, novel case)  
> **Artifact D (retired, public):** a QEMU bug report running the same U-Boot with `-smp cores=2` (two emulated CPUs). The log shows `DRAM: 128 MiB`, `WARNING: Caches not enabled`, then `undefined instruction` and register values around `pc : [<00000000>]`. A teammate says: "No autoboot line, so the console is locked down." Evaluate this claim, and state what you would do next. [kernel](https://lore.kernel.org/all/20160509124701.8887.59377.malone@gac.canonical.com/T/)

> [!check]- Answer & Why  
> **The claim is unsupported.** The log ends in a CPU fault (`undefined instruction`) *before* U-Boot reaches the environment, serial, and countdown stages. A line that was never reached is not a line that was disabled. The sources attribute this to QEMU's multicore emulation, not to the firmware's configuration.
>
> **Next step:** stop reading, and rerun with a single CPU (drop `-smp cores=2`) or pick an older, known-working QEMU. That is the stop rule from the Advance Organizer applied: no countdown found, so step back and re-triage rather than draw a conclusion. If the single-CPU run reaches the countdown, then you can read it.

---

### Retention Anchors

**Decision triggers**

- You see `Hit any key to stop autoboot` → a keyboard window existed. Note the number but do not treat it as the window length.
- You see `using default environment` → settings come from the build, so look to the source/config for `bootcmd` and `bootargs`.
- A prompt follows a failed `bootm` or similar → the failed boot dropped back to the console.
- No countdown line → ask whether the log was clipped or crashed before reaching that stage, *before* concluding anything about the device.

**Invariants**

- Order: countdown → (no key) `bootcmd` → kernel with `bootargs`.
- `bootdelay` = window length; `bootcmd` = what runs next; `bootargs` = what the OS is told.
- The console is two-way: `In: serial` plus a typed `reset` or `mmc info` that returns output is the proof.

**Common error traps**

- "Read-only telemetry" (refuted above).
- Reading the last countdown digit as the window length.
- Assuming the values of `bootcmd`/`bootargs` appear in the log.
- Treating QEMU-specific lines as facts about real hardware.
- Treating a missing line as a disabled feature.

**Spiral link (ch04.it01).** U-Boot sits at the "second-stage" handoff. The countdown is the single point in that handoff where control can pass to a human instead of automatically to the kernel. The next unit, ch04.it03, covers what to do at that point.
