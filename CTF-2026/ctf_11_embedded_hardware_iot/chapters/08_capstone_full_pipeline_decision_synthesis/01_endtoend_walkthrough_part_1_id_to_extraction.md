## End-to-End Walkthrough, Part 1 — ID to Extraction

### Advance Organizer

**Goal of this unit:** given a firmware image you have never seen before, run the fixed identification-to-extraction pipeline unaided, inside a stated timebox, and stop at the correct hand-off point rather than either quitting early or wandering into the next phase's decisions.

**Two new ideas this unit adds on top of everything you already have:**

- **Pipeline reproduction under a timebox** — the procedure itself (`file` → `binwalk` scan → chained ID → extract → confirm) is not new. What's new is doing all of it, back to back, against the clock, with no checkpoint telling you "yes, that's the right offset."
- **Generalization to a novel real target** — every prior unit gave you a firmware image chosen to teach one mechanism cleanly. From here on, the image is just "whatever retired artifact you're handed," and the pipeline has to survive contact with a target nobody curated for you.

**You already know, briefly re-stated:**

- ch02.it04 gave you the architecture-ID procedure end to end: `file` for the coarse container type, `binwalk` for signature + entropy, opcode-frequency as a tiebreaker when headers lie.
- ch03.it04 gave you a full extraction on a real image, including a run where extraction failed and you had to patch a magic byte to get `binwalk -e` to recognize a non-standard header.

This unit reproduces both, combined, on two images you have not worked with before: **OWASP IoTGoat** (an intentionally-vulnerable OpenWrt build, ARM target) and **DVRF — Damn Vulnerable Router Firmware** (a MIPS target), both retired practice firmware maintained publicly for exactly this kind of exercise. Everything here runs against a file on disk — no physical device, no UART, no JTAG. That hardware layer is Part 2's problem.

---

> [!question] Entry Prediction  
> You are handed `IoTGoat-raspberry-pi2.img` with zero context. Your first move is `file IoTGoat-raspberry-pi2.img`. Before you run it: will that single command tell you the CPU architecture you're dealing with? Why or why not?

> [!check]- Answer & Why  
> No — and this is the trap the tool-triage ordering exists to prevent. A firmware image built for a single-board computer like the Raspberry Pi 2 is usually shipped as a **whole-disk image**: a partition table (often an MBR, the same boot-sector format a generic x86 install disk uses) wrapping a boot partition and a root filesystem partition. `file` reads the first few bytes and reports the *container* — "DOS/MBR boot sector" — which is true but says nothing about what's inside the partitions. A near-identical build of the same project targeting x86 reports the same generic boot-sector signature at the top level, even though the CPU inside is completely different. Running `file` against the x86 build of this firmware returns a DOS/MBR boot sector description, which by itself doesn't disambiguate architecture. That's exactly why `file` is step one of a chain, never the whole chain: it tells you "this is a container," and `binwalk`'s signature-and-entropy scan is what finds the partition boundaries and the filesystem signature inside it. [medium](https://omergnscr.medium.com/iotgoat-firmware-security-assessment-an-owasp-fstm-based-analysis-c3cd7d8aee0e)

---

### Conceptual Why + Worked Example

**Why the chain works in this order:** `file` is near-instant and rules out the cheap wrong turns (is this a raw ELF? a tarball? a disk image?). `binwalk` then does a byte-by-byte signature scan plus an entropy pass over the whole blob — signatures tell you *what* a region claims to be, entropy tells you whether a region is compressed/encrypted (flat, high entropy) or structured code/data (lower, jagged entropy). You only reach extraction once a signature and the entropy shape agree. Skipping straight to extraction on signature alone is how you end up extracting garbage from a coincidental magic-byte match — the failure mode in the next section.

**Target:** OWASP IoTGoat, Raspberry Pi 2 build — a real, actively-archived OWASP project built specifically to practice this pipeline, modeled on real router/IoT CVEs rather than inventing one.

**Step 1 — coarse container check.**  
Base: Kali 2025.x · package `file` (base-files, no extra install). `file IoTGoat-raspberry-pi2.img` reports a generic MBR-style disk image, as predicted above. No architecture information yet — expected, move on.

**Step 2 — signature and entropy scan.**  
Base: Kali 2025.x · package `binwalk` v2.4.3+dfsg1-3 (`apt install binwalk`; this is the classic Python implementation that every cited walkthrough below uses — a Rust rewrite, `binwalk3` v3.1.0, also exists in Kali's repos under a separate package name and command, with a different flag surface, so don't mix the two toolchains' syntax).

```
binwalk IoTGoat-raspberry-pi2.img
```

Observed signature table entry — the one that matters: a Squashfs filesystem, little endian, version 4.0, compressed with xz, reported at decimal offset 29360128 (0x1C00000), with a payload size of 3,946,402 bytes and a 262,144-byte block size, timestamped 2019-01-30. That single line is your filesystem partition, found without ever touching the MBR partition table by hand. [github](https://github.com/OWASP/IoTGoat/wiki/Challenge-solutions)

**Step 3 — extract.**

```
binwalk -e IoTGoat-raspberry-pi2.img
```

This creates `_IoTGoat-raspberry-pi2.img.extracted/squashfs-root/` — a full root filesystem tree. Inside it, `/etc/passwd` lists a `root` account and a project-specific `iotgoatuser` account, both mapped to the BusyBox `ash` applet as their shell — confirmation this is a real, bootable Linux userland, not a corrupted carve. [github](https://github.com/OWASP/IoTGoat/wiki/Challenge-solutions)

**Step 4 — confirm architecture from the inside, not the outside.**  
The outer disk image never told you the CPU. The rootfs does: run `file` against any dynamically-linked ELF binary extracted into `squashfs-root` (for example `bin/busybox` or a `.so` under `lib/`). Raspberry Pi 2 hardware is a quad-core ARM Cortex-A7 SoC (Broadcom BCM2836) — a 32-bit ARM target — so every ELF in that rootfs reports as a 32-bit ARM binary with an EABI tag. That's your architecture confirmation, and it's also your toolchain selection signal: ARM target means `qemu-arm-static` for any later chroot/emulation step, not MIPS or x86 tooling.

**Timebox for this whole chain, novice-realistic:** 20–30 minutes when the signature match is clean, as it was here. Stop-and-re-triage if you're past 15 minutes still staring at `binwalk`'s raw signature table with no confident match — that's the signal to escalate to the opcode-frequency heuristic from ch02.it04 rather than guessing.

---

### The Wrong Hypothesis — Show the Failed Path

Not every image is this clean. The IoTGoat project also ships an x86 build, and running the same chain against it surfaces a classic trap.

**Hypothesis:** "`binwalk`'s scan flagged an xz-compressed-data signature partway through the image — that must be a second compressed partition I need to carve out and extract separately."

**Evidence that kills it:** that "xz compressed data" hit on the x86 image is a false positive — binwalk matched a byte sequence that happens to collide with the xz magic signature, not an actual xz-compressed region. There's no valid archive there; attempting to decompress it produces nothing. The real filesystem on that image sits elsewhere, confirmed by manually carving the image with `dd` at two known partition boundaries (skip=512 and skip=33792, in 512-byte sectors) and finding the real root filesystem in the second carve. [medium](https://omergnscr.medium.com/iotgoat-firmware-security-assessment-an-owasp-fstm-based-analysis-c3cd7d8aee0e)[medium](https://omergnscr.medium.com/iotgoat-firmware-security-assessment-an-owasp-fstm-based-analysis-c3cd7d8aee0e)

**Misconception this corrects:** a signature match is a *byte-pattern coincidence claim*, not a verified structure. Established curriculum already told you entropy-ambiguity exists (compression vs. encryption look similar); this is the sibling failure — signature collision, where a region of ordinary code or data happens to contain four bytes that mean something else in another format's magic-number table. The fix is never "trust the first signature line." It's: does the entropy in that region actually look like compressed data (flat, high), and does extraction there actually produce a valid, mountable filesystem? If either check fails, that signature line was noise — re-triage using the partition-boundary/opcode-heuristic fallback instead of forcing an extraction on it.

---

### Faded Example

Target: same x86 IoTGoat build, continuing from the false-positive discovery above. Steps 1–2 are given; fill in 3 and 4.

**Step 1 (given).** `file IoTGoat-x86.img` → generic boot-sector container, as before. No surprise.

**Step 2 (given).** `binwalk IoTGoat-x86.img` → signature table includes the false-positive xz hit (now dismissed) plus a genuine squashfs signature further into the image.

> [!question] Step 3 — what do you run, and why not just `binwalk -e` on the whole image again?  
> You already know one real squashfs signature exists further into this image. Given that the image also contains at least one signature collision, what's the more defensible extraction move here — blind `binwalk -e -M` (Matryoshka, recursive) on the whole file, or something else?

> [!check]- Answer & Why  
> Either can work, but the field-defensible move when you've already caught one false positive is to **carve the partition by hand first, then extract that carve**, so a bad signature elsewhere in the image can't drag an unrelated region into your extraction tree. The documented approach here is two `dd` carves at the known sector boundaries — `skip=512 count=32768` for the first partition and `skip=33792 count=524288` for the second — producing clean, isolated `.bin` files, each of which is then run through `binwalk -e` independently. `binwalk -e -M` on the raw image is not wrong, but after one collision you've lost some trust in the raw scan; carving first is the more verifiable path, and it costs you one extra `dd` command, not meaningfully more time. [medium](https://omergnscr.medium.com/iotgoat-firmware-security-assessment-an-owasp-fstm-based-analysis-c3cd7d8aee0e)

> [!question] Step 4 — after extraction, how do you know you found the *real* root filesystem and not another false lead?  
> What's the one cheap check that separates "I extracted a directory tree" from "I extracted a working Linux rootfs"?

> [!check]- Answer & Why  
> Look for the structural markers of a real rootfs, not just that `squashfs-root/` exists: an `/etc/passwd` with real shell assignments, an `/etc/init.d/` or `rcS`-style init tree, and at least one dynamically-linked ELF under `/bin` or `/lib`. Here that check lands directly on something load-bearing for later work: a password/shadow file exposing hashes, and — walking the LuCI web-interface Lua sources that are part of this OpenWrt-style build — a controller file whose implementation feeds a string straight into `io.popen()`. You are **not** deciding right now whether that's your exploit path — that call is Part 2's job, after the boot-chain and access-method decision. Right now it's just one more structural confirmation that extraction found a real, service-bearing rootfs rather than a dead end. [medium](https://omergnscr.medium.com/iotgoat-firmware-security-assessment-an-owasp-fstm-based-analysis-c3cd7d8aee0e)

---

### Boundary Conditions & Failure Modes

```mermaid
flowchart TD
    A[Unknown firmware blob] --> B["file: coarse container check"]
    B --> C["binwalk: signature + entropy scan"]
    C --> D{Signature vs entropy agree?}
    D -->|Yes, clean match| E["binwalk -e extraction"]
    D -->|Collision / non-standard| F["Manual carve: dd at partition boundary, re-scan the carve"]
    F --> E
    E --> G["Confirm architecture from an extracted ELF (file/readelf)"]
    G --> H["Surface map only: init scripts, passwd/shadow, exposed services"]
    H --> I["STOP — hand off to Part 2: boot-chain + access-method decision"]
===END===
```

This procedure breaks, predictably, in a few recurring ways:

| Symptom | Likely cause | Established fallback |
| --- | --- | --- |
| No signature matches anywhere | Encrypted firmware, or a proprietary/non-public compression scheme | Entropy scan still runs — flat-high-entropy with zero signature hits is itself diagnostic (likely encryption, not compression); escalate, don't force-extract |
| Signature present but extraction produces corrupt/empty files | Header is structurally non-standard (vendor-modified magic bytes) | Magic-byte patch workaround from ch03.it04, applied to a *copy* of the blob only |
| Multiple plausible signatures, one is a collision | Code/data region happens to match another format's magic number | Cross-check with entropy shape + partition-boundary arithmetic before trusting the extract |
| Extraction succeeds, but you can't tell root filesystem from bootloader/kernel partition | Chained-ID step skipped | Re-run the chain: `file` on the *carved* sub-region, not just the whole blob |

**Stop-and-re-triage condition:** if you are past **45 minutes** total on ID + extraction for a single image with no valid rootfs yet, stop forcing `binwalk` flags and go back to first principles — re-run the opcode-frequency heuristic on raw regions and re-check your partition arithmetic by hand. Grinding flag combinations past that point is time spent without new evidence.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem — DVRF (Damn Vulnerable Router Firmware)  
> You are handed `DVRF_v03.bin`, a different retired practice firmware you have not examined before. A `binwalk` scan against it reports, among other lines: a TRX firmware header (little endian) starting at offset 0x20, with a loader offset of 0x1C and a Linux kernel offset of 0x192708, and a gzip-compressed blob named `piggy` immediately after the header. Deeper in the file, binwalk flags a squashfs filesystem but tags it **non-standard signature**. Walk through: (a) what architecture do you expect before you've even opened the rootfs, and why, (b) what does "non-standard signature" tell you to do differently at the extraction step, (c) once extracted, how do you confirm the architecture guess from (a)? [github](https://s34s0n.github.io/2019/06/21/Learning-with-DVRF/)

> [!check]- Answer & Why  
> (a) A TRX header is a Broadcom consumer-router wrapper format, and this specific project is built and documented as a MIPS target — so going in, the working hypothesis is MIPS, not ARM or x86, before you've opened a single extracted binary. Confirmation comes once you're inside the rootfs: the extraction is validated by copying a `qemu-mipsel-static` binary into the chroot and using it to run little-endian MIPS userland binaries under emulation — that tool choice only makes sense if the target already reads as little-endian MIPS (`mipsel`), not big-endian MIPS. (b) "Non-standard signature" is `binwalk`'s own flag that the squashfs header doesn't match a textbook layout closely enough for full confidence — it does **not** mean extraction will fail outright, and it is not automatically the same failure as a signature collision. The defensible move is to still attempt `binwalk -e` (or `-eM` for recursive extraction through the TRX wrapper and the gzip `piggy` kernel layer in one pass) and then verify the result the same way you always do: does `squashfs-root/` contain a plausible `/etc`, `/bin`, `/lib` tree? Here it does — extraction surfaces a `squashfs-root/pwnable/Intro` directory of deliberately vulnerable practice binaries, confirming a real, intact rootfs rather than a corrupted carve. (c) Confirm architecture from inside, exactly as with IoTGoat: a `file` check on an extracted shared object such as `lib/ld-uClibc.so.0` additionally tells you the C library is uClibc, not glibc — a toolchain detail you'll want on record before any later emulation step, since uClibc-linked binaries sometimes behave differently under qemu-user than glibc ones. [Getting Started with Damn Vulnerable Router Firmware (DVRF) v0.1 +2](https://www.praetorian.com/blog/getting-started-with-damn-vulnerable-router-firmware-dvrf-v01/)

> [!question] Novel Transfer — a structurally different target  
> A third retired image: a Ubiquiti airOS build for a NanoStation-class access point. `binwalk` reports a Ubiquiti-proprietary firmware header first, then — deeper in — a uImage header whose metadata explicitly states the kernel's CPU field, then a squashfs filesystem using lzma compression. This firmware has **three nested wrapper layers** before you reach the filesystem, none of which look like IoTGoat's MBR or DVRF's TRX header. Does your pipeline still apply, and what's the one new thing this target's uImage layer tells you that the previous two targets didn't hand you directly?

> [!check]- Answer & Why  
> Yes — the pipeline is unchanged; only the number of nested containers grows, and `binwalk -e` with recursive extraction is built exactly for this (peel one wrapper, land inside the next, repeat). Concretely: the scan reports a Ubiquiti firmware header at offset 0, then a uImage header at offset 228912 (0x37E30) whose own metadata explicitly names the CPU as MIPS and the compression as lzma, and finally a squashfs filesystem, little endian, version 4.0, lzma-compressed, at offset 1185273 (0x1215F9). The new thing this target hands you that neither IoTGoat nor DVRF did directly: a **uImage header is U-Boot's own kernel-wrapper format**, and it carries an explicit, machine-readable CPU field as part of its metadata — so here, uniquely, you get architecture confirmation *before* you ever touch an extracted ELF, straight from the wrapper format itself. That's a recognition point, not an action point: seeing a uImage header tells you a U-Boot-class bootloader produced or consumes this image, which is exactly the kind of boot-chain marker Part 2 picks up — this unit's job stops at noticing it and filing it, not interrupting any boot process to act on it. [github](https://gist.github.com/csamsel/37e14e2280b6c48bc8e4486b50b3a61c)

---

### Retention Anchors

- **Fixed order, every time:** `file` (container) → `binwalk` (signature + entropy) → extract → confirm architecture from an *inside* binary, never from the outer wrapper alone — except on the rare target (like a uImage-wrapped build) that hands you CPU metadata directly in its own header.
- **A signature match is a claim, not a proof.** Cross-check with entropy shape and a successful, structurally-plausible extraction before you trust it. One collision doesn't invalidate the tool — it invalidates that one line.
- **"Non-standard signature" ≠ "will fail."** It's a confidence flag, not a failure flag. Try extraction, then verify by structure, exactly as you would on a clean match.
- **The misconception this unit exists to kill: extraction succeeding is not the finish line.** A populated `squashfs-root/` is a *surface map* — passwd/shadow, init scripts, service binaries, maybe an obviously interesting call site in a web-interface script — not a verdict. Deciding what to do with that surface, which boot stage to engage, and which of static analysis, emulation, or physical access is the right next move is the next unit's integrated decision, not this one's.
- **Timebox discipline:** ~20–30 minutes clean, up to ~45 before you must stop and re-triage rather than keep guessing flags.
- **No hardware required for this half of the pipeline.** Everything above runs against a file on disk, in a VM, with free tooling (`binwalk`, `file`, `qemu-*-static`). Physical UART/JTAG access is Part 2's territory, not this one's.
