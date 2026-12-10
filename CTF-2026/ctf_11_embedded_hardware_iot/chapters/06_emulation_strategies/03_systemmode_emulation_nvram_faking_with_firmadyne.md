## System-Mode Emulation & NVRAM Faking with Firmadyne

### Advance Organizer

**Goal of this unit:** given an extracted router root filesystem and a target binary (typically the web management daemon), bring the *entire device* up under QEMU well enough that it answers on a virtual network interface — not just run one binary in isolation.

**Direct prerequisites, briefly:**

- *ch06.it02 (User-Mode Emulation with QEMU):* you chroot into an extracted rootfs and run a single MIPS/ARM binary under `qemu-mips-static` (or the matching `qemu-<arch>-static`), which translates that one process's instructions and forwards its syscalls straight to the host kernel.
- *ch04.it01 (The Boot Chain as a Trust/Control Handoff):* a device's boot chain is a sequence of stages (ROM → SPL → bootloader → kernel → userspace init) where each stage hands control to the next, and interrupting any stage changes what the attacker controls.

**When this procedure applies:** when a target binary under user-mode emulation crashes, hangs, or behaves nonsensically in a way that traces back to *missing devices* rather than missing libraries — most commonly a read from `/dev/nvram` or a vendor ioctl, or any code path that assumes a live network stack. User-mode emulation forwards syscalls; it does not supply devices that were never on your host in the first place.

---

> [!question] Entry Prediction  
> You chroot into a D-Link router's extracted `squashfs-root/` and run `qemu-mips-static ./usr/sbin/httpd` by hand. It segfaults almost immediately, and `strace` shows it looping on reads from a path like `/dev/nvram`. Someone suggests: "forget user-mode, just boot the whole rootfs as a real kernel under `qemu-system-mips` instead — a full kernel will have `/dev` populated properly." Will this fix the crash by itself? Why or why not?
>
> [!check]- Answer & Why  
> No, not by itself. A full kernel boot does give you a real `/dev`, a real scheduler, and real syscalls — but `/dev/nvram` on these devices is backed by a **vendor-proprietary character driver** that exists only in that SoC's vendor kernel tree, not in mainline Linux. A generic QEMU kernel has no driver to create that node, so the daemon still finds nothing there (or the node exists but returns errors on every `nvram_get`). System-mode emulation fixes the *process/kernel* mismatch; it does nothing for the *vendor-config-storage* mismatch. That second mismatch needs its own fix — the NVRAM shim this unit introduces.

---

### Conceptual Why + Worked Example

**Why system mode at all.** `qemu-user` emulates one instruction set and translates syscalls 1:1 onto the host. That's correct for a disassembler-replacement or a self-contained utility, but embedded web daemons (`httpd`, `upnpd`, `miniigd`, etc.) don't just call libc — they `fork()`, open raw sockets, `ioctl()` a switch chip, and read boot-time configuration through `nvram_get("wan_ipaddr")`-style calls. None of that survives translation to a bare host syscall table. **System mode** runs a real kernel inside QEMU, with virtual block devices, a virtual NIC, and real process management — so `fork`, sockets, and `/proc` all behave like a real Linux box, because it *is* one.

**Failed hypothesis, named and killed:** a very common novice assumption is *"the emulated machine has to match the real SoC, or none of this works — a Netgear router uses a Broadcom BCM5354, so I need QEMU to emulate a Broadcom BCM5354."* This is false, and the evidence that kills it is simple: QEMU has no BCM5354 machine model, firmadyne doesn't request one, and the pipeline still works on a large fraction of real images. The reason is architectural, not vendor-specific: Linux's driver model means a MIPS32-little-endian kernel built for QEMU's generic **Malta** board, or an ARM kernel built for QEMU's **vexpress** board, already implements the pieces userspace actually touches at the ABI level — process scheduling, virtual memory, the socket layer, a generic network device. The *only* genuinely SoC-specific surface that vendor userspace code depends on hard is the configuration store (NVRAM) and a handful of board-specific ioctls for switch/LED hardware. Fake the first, and ignore (or stub-return-success on) the second, and a generic board profile is enough to get a shell and a pingable IP — without ever modeling the real silicon.

**The firmadyne pipeline, concretely.** Firmadyne (Chen et al., the original NDSS-published dynamic-firmware-analysis project) automates exactly this. Run on Debian/Kali with `qemu-system-mips`, `qemu-system-arm`, `binwalk`, and Python 3 installed, against a real, publicly archived image — for this worked example, a D-Link DIR-815 firmware build (hardware revision A1; exact firmware version string is `[Unverified]` across tutorial sources, but the image line itself is real, retired, and freely downloadable from D-Link's legacy firmware archive):

| Stage | Script (firmadyne repo) | What it decides |
| --- | --- | --- |
| 1. Extract | `extractor.py` (binwalk-backed) | Carves the SquashFS rootfs out of the blob — this is the ch06.it01/it02 extraction step, reused unchanged |
| 2. Architecture ID | `scripts/getArch.sh` | Scans ELF headers in the rootfs (`file`/opcode heuristics from ch06.it02) → reports e.g. `mipseb` |
| 3. Image build | `scripts/makeImage.sh <id>` | Wraps the rootfs in a QCOW2 disk image QEMU can boot from |
| 4. Network plan | `scripts/inferNetwork.sh` | Reads the rootfs's own network config to guess a LAN IP the emulated device should claim |
| 5. Boot | `scripts/run.sh <id>` | Launches `qemu-system-mips -M malta -kernel vmlinux.mips` (generic board, not the real SoC), with **`libnvram.so` injected via `LD_PRELOAD`** into the init binary |

Step 5 is the piece this unit adds. `libnvram.so` intercepts every `nvram_get`/`nvram_set`/`nvram_match` call the vendor userspace makes and redirects it to flat files under a per-image directory (seeded from defaults the extractor pulled out of the firmware's own config blob) instead of a real hardware NVRAM chip. The daemon believes it successfully read its WAN/LAN configuration; it never learns there was no chip. Firmadyne's own published evaluation reports that this combination — generic board profile plus NVRAM shim — brings a substantial share of real-world Linux-based router images to a reachable, pingable state on the emulated LAN, with failures concentrated in images whose userspace depends on board-specific hardware beyond NVRAM (switch-chip ioctls, watchdog timers). That failure cluster is exactly the boundary condition covered below.

```mermaid
graph TD
    A["Firmware blob (.bin)"] --> B["binwalk extraction
(ch06.it02 reused)"]
    B --> C["getArch.sh
ELF header + opcode scan"]
    C --> D["Generic board profile
(-M malta / -M vexpress)
NOT the real SoC"]
    D --> E["qemu-system boot
real kernel, real /dev, real net stack"]
    F["libnvram.so
LD_PRELOAD shim"] --> E
    E --> G{"Daemon calls
nvram_get()?"}
    G -- "intercepted" --> F
    G -- "falls through to kernel" --> H["Generic Linux driver
(socket, fork, VFS...)"]
    E --> I["Virtual NIC + inferNetwork.sh IP"]
    I --> J["Device reachable:
ping / HTTP to emulated LAN IP"]
```

---

### Faded Example

You've already run steps 1–3 above against a different real image (a Netgear WNDR-series firmware). `getArch.sh` reports `mipsel` (little-endian MIPS). You have `vmlinux.mipsel` built from firmadyne's kernel set, and the extracted rootfs contains calls to `nvram_get` confirmed by `strings`/`strace` under user-mode emulation in the prior unit.

Fill in the two missing pieces of the `run.sh` invocation below:

```
qemu-system-mips -M ____________ -kernel vmlinux.mipsel \
  -drive file=image.qcow2,if=ide \
  -append "root=/dev/sda1 console=ttyS0" \
  -nographic \
  -net nic -net tap \
  LD_PRELOAD=____________ /sbin/init
```

> [!question] What goes in the two blanks, and why?
>
> [!check]- Answer & Why
>
> - First blank: **`malta`** — even though this is a *different vendor* (Netgear, not D-Link) and a *different endianness* (little- vs big-endian MIPS), it's still MIPS, and Malta is QEMU's generic MIPS reference board. Endianness is handled by picking the matching kernel build (`vmlinux.mipsel` vs `vmlinux.mips`), not by picking a different machine model. The vendor name never enters into the machine-type choice.
> - Second blank: **`./libnvram.so`** (the firmadyne-built shim, path relative to wherever `run.sh` stages it) — because this rootfs, like the DIR-815 one, calls `nvram_get` for its runtime configuration, and there is still no real NVRAM chip inside QEMU. The shim is architecture-agnostic in *purpose* but must itself be compiled for the target's architecture/endianness, since it's loaded into that process's address space.
>
> The general trap this faded step is designed to catch: treating "different vendor" as a reason to look for a different machine type. Vendor identity only ever changes *which config keys* the shim needs seeded with defaults — never the QEMU board model.

---

### Boundary Conditions & Failure Modes

This pipeline is not universal, and recognizing *which* failure you're looking at saves real time:

- **Missing/incomplete NVRAM defaults** — daemon reads a key the extractor never found a default for, gets an empty string, and either crashes or silently misconfigures the interface (device boots, console reaches a shell, but no IP ever appears). Fix: manually seed the missing key from the firmware's own config partition before re-running.
- **Wrong endianness kernel vs. rootfs** — instant kernel panic or garbage console output on first boot; this is the system-mode analogue of the baud-rate mismatch you already recognize from UART work. Re-check `getArch.sh`'s output against the kernel you selected.
- **Board-specific hardware beyond NVRAM** — some vendor code polls a real switch-chip register or watchdog timer that has no generic equivalent at all; the shim can't help because the call isn't to `nvram_*`. Console reaches a shell, but the networked daemon itself hangs or spins.
- **Stop-and-re-triage condition:** budget roughly **20–30 minutes** of boot attempts for a novice, assuming architecture and kernel are already confirmed correct. If the device still won't bring up a reachable interface after that, system-mode emulation of the *full* image is probably not going to pay off for this particular target in a CTF time budget — fall back to targeted user-mode emulation of just the one binary you care about (ch06.it02), hand-feeding it a minimal NVRAM dictionary via a much simpler stub, which sidesteps full-boot fragility entirely at the cost of losing whole-device behavior.
- **No physical device required anywhere in this unit** — every step above runs entirely in QEMU on a laptop; this is one of the few embedded techniques in this chapter with no hardware-access fallback to label, because none of it touches real silicon.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> You have a confirmed-MIPS, big-endian D-Link image already working end-to-end per the worked example above. Write out, in your own words, the one-sentence justification you'd give a teammate for *not* trying to find or build a Broadcom-specific QEMU machine model first.
>
> [!check]- Answer & Why  
> Something equivalent to: "Userspace on this router only cares about kernel-level ABI (sockets, processes, memory) and its NVRAM config store — both of which a generic Malta board plus the shim already provide — so modeling the real Broadcom SoC would add emulation fidelity the daemon never actually exercises, for no payoff in a timed CTF."

> [!question] Novel transfer case  
> A teammate hands you a retired Netgear R6250 firmware image (ARM Cortex-A9 SoC, Broadcom BCM4708). `getArch.sh`-equivalent manual inspection confirms ARM, little-endian. Name the QEMU machine type you'd reach for first, and state the one new risk this architecture switch introduces that the MIPS case didn't have.
>
> [!check]- Answer & Why  
> Machine type: a generic ARM reference board such as `-M vexpress-a9` (paired with a matching mainline-ARM kernel build) — same reasoning as Malta for MIPS: generic board, not the real BCM4708. The new risk is **Thumb vs. ARM instruction-mode mismatches** surfacing in any code you later disassemble or step through from this image (a distinction MIPS doesn't have); it doesn't block getting the device booted and networked, but it will matter the moment you move from "get a shell" to reading this architecture's code.

---

### Retention Anchors

- **Decision trigger:** a user-mode-emulated binary fails via `/dev/nvram` reads, socket setup, or `fork`-heavy behavior → switch to system mode + NVRAM shim, not just "bigger emulation."
- **Invariant:** generic board profile (Malta for MIPS, vexpress for ARM) + architecture-matched kernel + NVRAM shim is almost always *sufficient*, because Linux's driver model — not the vendor SoC — is what userspace actually talks to.
- **Common error trap:** chasing an exact SoC machine model in QEMU before confirming the failure is actually hardware-silicon-specific rather than config-store-specific. Check `nvram_*` call sites first.
- **Time discipline:** 20–30 minutes to reachable network, confirmed-correct arch/kernel, or fall back to scoped user-mode emulation of the single binary.
- **Spiral link:** the boot-stage handoff you read in a U-Boot console log (ch04.it02) is the *same* chain this pipeline is skipping past — system-mode emulation here starts the kernel directly rather than letting a real bootloader hand off to it, which is exactly why bootloader-level protections (signature checks, console lockout) you saw there are irrelevant once you're inside QEMU.
