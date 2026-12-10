## User-Mode Emulation with QEMU

### Advance Organizer

**Where this fits:** ch06.it01 established the core argument for emulation — static analysis alone can tell you a stack buffer *exists*, but only running the code tells you how many bytes actually reach the saved return address and what the crash looks like. ch02.it03 taught you to read a `file`/ELF header and tell big-endian MIPS from little-endian MIPS (mipsel) before you touch a disassembler or an emulator, because the wrong choice there silently corrupts every result downstream.

This unit answers the next question: once you have a binary pulled out of a firmware's root filesystem, how do you actually *run* it on your Debian/Kali analysis VM, when that VM's CPU can't natively execute MIPS or ARM instructions?

**Goal:** Given a single foreign-architecture ELF binary extracted from a firmware image, use QEMU's user-mode emulator inside a `chroot` jail to execute it, and correctly predict which of its behaviors will work (anything that's pure CPU logic + standard Linux syscalls) versus which will fail (anything that expects real hardware — NVRAM, GPIO, a wireless chipset) — and explain *why* a failure there is an emulation-scope gap, not a QEMU bug.

**When this procedure applies:** You have an extracted rootfs (SquashFS, JFFS2, whatever — already unpacked via `binwalk -e` in a prior unit) sitting on disk, and you want to interact with *one* binary from it without booting the whole device.

> [!question] Entry Prediction  
> You've extracted a firmware's rootfs with `binwalk -e`. Inside `squashfs-root/bin/`, `file busybox` reports it as a MIPS ELF. From your Debian analysis VM, sitting in that same `squashfs-root` directory, you run:
>
> 
>
```
./bin/busybox
```
>
> directly — no QEMU, no chroot. What happens, and why?
>
> > [!check]- Answer & Why  
> > The kernel's ELF loader reads the binary's `e_machine` field, sees `EM_MIPS`, compares it against the host CPU's actual instruction set (x86-64), and refuses outright:
> >
> > 
> >
> > ```
> > bash: ./bin/busybox: cannot execute binary file: Exec format error
> > ```
> >
> > This is not a permissions or corruption problem — it's the same category of fact you already extract with `file` in ch02.it03 (architecture + endianness), just enforced by the kernel instead of read by a human. No amount of `chmod +x` or re-extracting fixes it. You need something that translates MIPS instructions into x86-64 instructions, one at a time, as the program runs.

### Conceptual Why + Worked Example

**Why qemu-user works:** `qemu-mipsel-static` (or `qemu-mips-static`, `qemu-arm-static`, etc.) is a **user-mode emulator** — new term: it emulates one CPU's instruction set and translates that one process's syscalls (`open`, `read`, `write`, `mmap`, …) into the equivalent calls on your *host* Linux kernel. It does **not** boot a virtual machine, provide a virtual disk, or simulate any peripheral — there's no virtual NVRAM chip, no virtual UART, no virtual radio. It is scoped to "one process's CPU instructions + one process's syscalls," which is why it's fast and lightweight, and why it has a hard edge: anything the firmware does to talk to the *rest of the device* is outside its job description. (The alternative — booting a full virtual device with its own kernel and virtual network — is **system-mode** emulation; that's next unit's topic, not this one.)

**Why chroot is required, not optional — library/interpreter path matching:** Most firmware binaries are *dynamically linked*, meaning they don't contain all their code — they ask the OS loader to find and load a separate interpreter/linker first. You can see this in the `file` output:

```
ELF 32-bit LSB executable, MIPS, MIPS-I version 1 (SYSV), dynamically linked,
interpreter /lib/ld-uClibc.so.0
```

That `interpreter` path is baked into the binary itself. When QEMU user-mode intercepts the `open("/lib/ld-uClibc.so.0")` syscall and hands it to your host kernel, the host kernel resolves that path against whatever directory is currently `/` for that process. On your bare Debian VM, `/lib/ld-uClibc.so.0` almost certainly doesn't exist — you get a "No such file or directory" that *looks* like a missing-package problem but is actually a missing-jail-boundary problem. `chroot`-ing into the extracted rootfs makes the firmware's own `squashfs-root/` the `/` that QEMU's syscalls resolve against, so `/lib/ld-uClibc.so.0` now correctly points at the firmware's own copy of that file. This is the third new concept here: **library/interpreter path matching** — the interpreter path stored in the binary must resolve, inside whatever root you give it, to a real file of the matching architecture.

**Worked example — DVRF (Damn Vulnerable Router Firmware):** DVRF is a real, publicly archived training firmware for the Linksys E1550 (MIPS, little-endian/mipsel), built specifically so learners can practice this exact workflow without owning the router. (The upstream repo is archived/read-only as of 2024 — it's a retired, static artifact, not a live target.)

Confirm architecture/endianness (ch02.it03 recap) on a pwnable binary inside the extracted rootfs:

```
$ file pwnable/Intro/stack_bof_01
pwnable/Intro/stack_bof_01: ELF 32-bit LSB executable, MIPS, MIPS-I version 1 (SYSV),
dynamically linked, interpreter /lib/ld-uClibc.so.0
```

*(LSB = little-endian → mipsel, matching the E1550's actual CPU. This is the typical signature for this class of uClibc/mipsel router binary; treat exact byte-for-byte output as representative, not a guaranteed literal match for every DVRF release.)*

On a Debian/Kali VM: `sudo apt-get install qemu-user-static` gives you `qemu-mipsel-static`. Copy the *static* build (no host shared-library dependencies of its own) into the rootfs, then chroot and invoke it directly as the "interpreter" for the target binary:

```
$ cp $(which qemu-mipsel-static) ./
$ sudo chroot . ./qemu-mipsel-static ./pwnable/Intro/stack_bof_01 test123
```

Observed output (documented in public DVRF walkthroughs):

> "Welcome to the first BoF exercise!"

…followed by the program echoing the input back and reporting a generic failure, since `test123` doesn't trigger the overflow. **This is the successful case:** stdin/stdout, argv parsing, string comparison, printf-style output — all pure CPU instructions and standard syscalls — work exactly as they would on the real device. No actual overflow is attempted here; this unit stops at "prove the binary runs," not "exploit it."

### Boundary Conditions & Failure Modes

| Symptom | Likely cause |
| --- | --- |
| `Exec format error` | Ran without QEMU at all — architecture mismatch at the kernel loader level |
| `No such file or directory` *after* invoking qemu-X-static, even with chroot | Interpreter path exists in the binary's header but the matching library file is genuinely missing from the extracted rootfs (partial/corrupt extraction) — re-check the `binwalk -e` output, don't blame QEMU |
| Illegal instruction / immediate SIGILL, garbage output | Wrong QEMU variant for the endianness — e.g. `qemu-mips-static` (big-endian) against an `LSB` (mipsel) binary. This is the ch02.it03 byte-order trap resurfacing one layer up: the instruction stream itself gets decoded with swapped byte order |
| Process hangs or aborts with no clean error, no crash reproducible via differences in input | **Likely hardware-dependent syscall/ioctl**, not a bug in your command — see misconception check below |

**Stop-and-re-triage condition:** If you find yourself chasing more than ~2 missing shared libraries, or the binary is clearly polling a device node (`/dev/nvram`, `/dev/gpio`, a wireless chipset register) rather than stdin/stdout, user-mode + chroot has reached the edge of what it's built for. Realistic novice timebox: 15–20 minutes from `file` to a clean chroot run for a simple CLI-style binary like `stack_bof_01`. If you're past 30–40 minutes still fighting "No such file or directory" on libraries that genuinely aren't there, stop chasing — that's a signal to reconsider the strategy (system-mode emulation, next unit), not to keep patching by hand.

> [!question] Misconception Check  
> You got `stack_bof_01` running cleanly under qemu-mipsel-static + chroot. A teammate says: "Great — let's just chroot-run the firmware's actual `httpd` the same way and poke at the real web UI." You try it. What's the realistic outcome, and why?
>
> > [!check]- Answer & Why  
> > It very likely hangs or aborts almost immediately, with no web server ever listening on a port. Router `httpd` binaries read their configuration (SSID, admin password, LAN IP, etc.) from an **NVRAM peripheral** via calls like `nvram_get()` — a real hardware interface on the device. Firmadyne's NDSS 2016 study of this exact problem across 23,000+ real firmware images found NVRAM access in the majority of them, and documented the characteristic failure signature: the process crashes with a failed NVRAM lookup right before the abort (their logs show the pattern `nvram_get_buf: Unable to open key <foo>`). Inside your chroot there is no NVRAM character device — there's no device at all, just files. qemu-user faithfully translated every syscall `httpd` made; the gap isn't QEMU's — it's that the thing on the other end of those syscalls was supposed to be a hardware peripheral, and user-mode emulation never claimed to provide one. (Faking that peripheral in software — what Firmadyne actually does — is next unit's technique, not this one's.)

### Faded Example

A second real, retired training target: Saumil Shah's EMUX project ships a **big-endian** MIPS router build ("Damn Vulnerable MIPS Router (Big Endian)") specifically to force learners off autopilot on the endianness choice. You extract its rootfs and run:

```
$ file usr/sbin/target_bin
usr/sbin/target_bin: ELF 32-bit MSB executable, MIPS, MIPS-I version 1 (SYSV),
dynamically linked, interpreter /lib/ld-uClibc.so.0
```

> [!question] Step 1 — Which QEMU user-mode static binary do you need, and why not the one you used for DVRF?
>
> > [!check]- Answer & Why  
> > `qemu-mips-static` (not `qemu-mipsel-static`). `MSB` in the `file` output means big-endian — the opposite of the E1550's `LSB`/mipsel. Same ISA family (MIPS), different byte order, so the emulator variant has to match the byte order, not just "MIPS."

> [!question] Step 2 — Write the full command sequence from "qemu binary not yet in the rootfs" to "target running under chroot with argument `foo`."
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```
> > $ cp $(which qemu-mips-static) ./
> > $ sudo chroot . ./qemu-mips-static ./usr/sbin/target_bin foo
> > ```
> >
> > Same shape as the DVRF example — copy the *matching-endianness* static QEMU into the rootfs root, then chroot and invoke it as the interpreter. The only thing that changed is which QEMU variant, driven entirely by the `MSB`/`LSB` signal already available from `file`.

> [!question] Step 3 — You accidentally use `qemu-mipsel-static` against this binary instead. Predict the result.
>
> > [!check]- Answer & Why  
> > Not a clean "file not found" — the emulator will start decoding the instruction stream with the wrong byte order, almost certainly producing an illegal-instruction trap (SIGILL) or nonsense output within the first few instructions. This is the direct continuation of the ch02.it03 byte-order trap: get the endianness wrong and the *instructions themselves* are garbage, not just the data.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> From an extracted rootfs, `file ./usr/bin/webs` reports: `ELF 32-bit LSB executable, MIPS, ... interpreter /lib/ld-uClibc.so.0`. Write the complete command sequence, from package install through successful chroot execution with the argument `-v`, including which Debian package you'd install first.
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```
> > $ sudo apt-get install qemu-user-static
> > $ cp $(which qemu-mipsel-static) ./
> > $ sudo chroot . ./qemu-mipsel-static ./usr/bin/webs -v
> > ```
> >
> > `LSB` → mipsel → `qemu-mipsel-static`. The static binary must be copied *inside* the directory you're about to chroot into (not just anywhere on the host), because once `chroot` fires, nothing outside that directory is visible to the process anymore — including, notably, QEMU's own binary if you forgot to copy it in first.

> [!question] Novel Transfer Case  
> You pull an ARMv7 binary from a different device's firmware (`file` shows `ELF 32-bit LSB ARM`), get it running under `qemu-arm-static` + chroot, and stdin/stdout logic all work. Then you try the binary's "take a camera snapshot" code path, and the process hangs indefinitely with no crash, no error message — the terminal just sits there. Is this a bug in your chroot setup? What's your next move?
>
> > [!check]- Answer & Why  
> > No — this is the same category of gap as the NVRAM case, just a different peripheral: a camera sensor is read through a device-specific driver/ioctl interface that has no corresponding hardware (or emulated stand-in) inside your chroot. The syscall likely blocked waiting on a device file descriptor or ioctl that will never return, rather than erroring out cleanly — which is why it hangs rather than crashes. Next move is *not* to debug QEMU: it's to recognize "this code path needs real or emulated hardware" and either (a) note it as out of scope for this technique and move to a different attack surface, or (b) escalate to a tool built to fake that peripheral — which is exactly the kind of gap next unit's system-mode/NVRAM-faking approach exists to close.

### Retention Anchors

- **Trigger:** `file`/ELF header shows an `e_machine` that doesn't match your host CPU → you need a matching `qemu-<arch>-static`, with the *endianness* (`LSB`/`MSB`) pinned down first (ch02.it03 recap), before anything else.
- **Invariant:** qemu-user emulates **CPU instructions + redirected syscalls for one process**. It never fabricates hardware state — no virtual NVRAM, no virtual GPIO, no virtual radio. A hang or crash with no input-dependent pattern is your signal you've hit that edge, not a tool failure.
- **Error trap:** Running `qemu-<arch>-static ./binary` *without* `chroot` lets the binary's interpreter path resolve against your *host* filesystem instead of the firmware's — producing a "file not found" that masquerades as a missing-library problem when it's really a missing-jail-boundary problem.
- **Error trap:** Picking the right ISA family but wrong byte order (`mips` vs `mipsel`) doesn't fail cleanly — it decodes the instruction stream itself incorrectly, typically surfacing as SIGILL or garbage rather than an obvious "wrong tool" message.
- **Decision trigger to stop:** More than ~2 genuinely-missing shared libraries, or a syscall pattern that's clearly polling a device node rather than stdio — that's the line between "keep patching this chroot" and "this needs a different strategy," which is where the next unit picks up.



Create a doc
