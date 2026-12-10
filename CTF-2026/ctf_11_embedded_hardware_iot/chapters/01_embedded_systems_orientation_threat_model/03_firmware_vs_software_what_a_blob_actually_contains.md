## Firmware vs Software — What a Blob Actually Contains

> **Field-manual conventions for this unit.** Everything below was run while authoring this unit, on an **Ubuntu 24.04 container (Debian-family)**. Packages come from the stock `apt` repository: `binwalk 2.3.4+dfsg1-5`, `file 1:5.45-3build1`, `binutils 2.42-4ubuntu2.10` (this provides `strings`), and `squashfs-tools 1:4.6.1-1build1`. Kali ships packages with the same names; versions may differ **[Unverified on Kali]**. Every tool is free. **No step in this unit needs hardware**, and nothing is purchase-gated. The "device" is a file you download.

### Advance Organizer

In CTF 08 you triaged **one program**: `file`, then `strings`, then a disassembler. That workflow assumed the file *is* a program with an ELF header at the front. Embedded targets break that assumption at the first step.

The file a vendor ships for a router, camera, or sensor is usually not a program. It is a **firmware image**, a bundle of several independently built pieces packed into one file. People call such a file a **blob** (binary large object): a file whose internal structure you don't yet know.

This unit teaches one habit: **before you analyse anything, predict that the blob is several things glued together, then ask which things.** The skill is recognising that shape from the first three triage commands.

**Refresher (ch01.it01):** a SoC (system-on-chip) puts a CPU and its peripherals on one chip, so the flash memory attached to it must hold *all* the software that chip ever runs, and that software ships as one file.

**Where this connects (ch01.it02, the Attack Surface Map):** the *update-channel* surface is where a blob travels. Each region inside the blob exposes different surface, so knowing the regions comes before choosing an attack.

**Timebox for a novice:** 15 minutes for the full triage in this unit, on a file already downloaded. **Stop and re-triage if** `file` says `ELF`. You were handed a program, not a blob, so go back to the CTF 08 workflow.

### Entry Prediction

> [!question] Commit before you read on  
> You download a 7.7 MB vendor file called `DVRF_v03.bin`. (1) What do you predict `file` prints for it? (2) If a signature scanner reads it, will it find one thing or several? Write both guesses down.

> [!check]- Answer & Why  
> `file` prints just `data`. It only recognises a format it knows at the *start* of the file, and this file starts with a vendor header it has no rule for. The scanner finds **four labelled regions**, nested inside each other. A firmware file is assembled from separate parts, so the first bytes describe only the outermost wrapper, not the contents. You will see the real output in a moment.

### Intuition to Formalism (Concreteness Fading)

**Concrete: a moving box.** Imagine a shipping carton labelled "Kitchen." Inside are a toaster, a box of cutlery, and a printed manual, all packed by different people. The carton's label tells you *where it goes*, not *what each item is*. To know what you own, you open it and list the contents.

**Representational: the real blob, as a nested diagram.**

```mermaid
flowchart TB
  A["DVRF_v03.bin: the whole blob (7,754,752 bytes)"] --> B["Vendor header: board ID 1550"]
  B --> C["TRX header: a small index for the next two parts"]
  C --> D["gzip stream: compressed kernel (inferred)"]
  C --> E["Squashfs: compressed read-only root filesystem"]
  F["Bootloader: no row found"] -.-> A
  G["Config storage: no row found"] -.-> A
```

Solid arrows show nesting you can verify with the tool in the next section. Dotted lines show parts a *complete* device carries but this particular file shows no sign of.

**Abstract: the invariant.**

> A **firmware image** is a coarse bundle of **partitions**. A partition is a region reserved for one job, and typical jobs are **bootloader** (the small first program that starts at power-on and loads the kernel), **kernel** (the core operating-system program that manages hardware and runs everything else), **rootfs** (the *root filesystem*, the folders and files the running system sees), and **config** (the device's stored settings). A **blob** is therefore a *container of containers*. Each region has its own format, and the outer file need not describe any of them.

The word "partition" here means *a labelled region with one job*. Where the boundaries fall is not this unit's concern.

### First-Principles Mechanism & Misconceptions

**Why firmware is bundled.** A device's flash chip is one long strip of storage. Vendors split it into regions so one region can be replaced without touching the others, for example a new rootfs in an update while the bootloader stays put. A packaging tool then glues the regions end to end and prepends headers. The output is a flat file with no operating-system folder structure to browse.

**Boundary condition.** A vendor's *update file* often carries only some regions. A full copy of the chip's contents would carry more. **[Inference]** This is general vendor practice, not verified for this vendor, but it is consistent with our blob: the scan found no bootloader or config row.

**Misconception: Predict → Refute → Repair**

> [!question] The wrong hypothesis (you must name it to kill it)  
> "`DVRF_v03.bin` is one compiled program, like a container image holding one app. I'll run `strings`, find function names, and open it in Ghidra." What evidence would show this is false?

> [!check]- Answer & Why  
> **Predict:** a program yields readable names. **Refute (observed in the worked example below):** `file` prints only `data`, and `strings -n 8` yields 1,740 lines whose first entries are noise such as `g$&+mK|d`. The words `linux`, `busybox`, and `squashfs` never appear at 8+ characters. Compressed regions hide their text, so `strings` sees ciphertext-looking noise instead of words. **Repair:** the container-image analogy fails in two ways. A container image carries an *index* (a manifest) listing its layers, and it has **no kernel** because it borrows the host's. A firmware blob carries its **own kernel**, often **no index**, and its pieces are different *kinds* of thing. The better analogy is a moving box, not a container image.

### Worked Example (complete): triaging a real blob

**Artifact:** `DVRF_v03.bin` from the public Damn Vulnerable Router Firmware project (`praetorian-inc/DVRF` on GitHub), a training firmware published for learning. It is not an active competition target. Source and fingerprint:

```bash
# Base image: Ubuntu 24.04 (Debian-family); package: binwalk 2.3.4+dfsg1-5 (free)
apt-get update && apt-get install -y binwalk
curl -sSL -o dvrf.bin https://raw.githubusercontent.com/praetorian-inc/DVRF/master/Firmware/DVRF_v03.bin
sha256sum dvrf.bin
```

```text
# observed (file size 7754752 bytes)
1a3442c85f589f85b922a2b7b22c46d2e3844a3f729cc4ed432138c0f7abc046  dvrf.bin
```

If your hash differs, stop. You have a different file, and nothing below applies.

**Step 1: `file`.** *Trigger:* any unknown file starts here, because it is the cheapest test. *Alternatives rejected:* a disassembler, because there is no executable header to hand it.

```bash
file dvrf.bin
file /bin/ls | cut -c1-120   # contrast: a normal program (output cut at 120 characters)
```

```text
dvrf.bin: data
/bin/ls: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64
```

`data` means "no rule matched the start of the file." It does **not** mean "no structure." The first bytes are `1550`, which `file` has no rule for.

**Step 2: `strings`.** *Trigger:* `file` gave no answer, so look for readable text. *Alternative rejected:* reading the hexdump by eye, which is slow on 7.7 MB.

```bash
strings -n 8 dvrf.bin | wc -l
strings -n 8 dvrf.bin | head -4
strings -n 8 dvrf.bin | grep -i -E "linux|busybox|squashfs|piggy"
```

```text
1740
g$&+mK|d
Uq.d$8+@{7
>Ke}dI}P
O4.'&u6y
(no output from the grep)
```

This is the failed path from the misconception box. A real program would show names. Compressed data produces only accidental printable runs.

**Step 3: `binwalk -B`.** *Trigger:* `file` and `strings` both failed. The signature scan looks for known magic bytes *anywhere in the file*, not only the start. *Alternative rejected:* trusting `file`'s single answer.

```bash
binwalk -B dvrf.bin
```

```text
DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
0             0x0             BIN-Header, board ID: 1550, hardware version: 4702, firmware version: 1.0.0, build date: 2012-02-08
32            0x20            TRX firmware header, little endian, image size: 7753728 bytes, CRC32: 0x436822F6, flags: 0x0, version: 1, header size: 28 bytes, loader offset: 0x1C, linux kernel offset: 0x192708, rootfs offset: 0x0
60            0x3C            gzip compressed data, maximum compression, has original file name: "piggy", from Unix, last modified: 2016-03-09 08:08:31
1648424       0x192728        Squashfs filesystem, little endian, non-standard signature, version 3.0, size: 6099215 bytes, 447 inodes, blocksize: 65536 bytes, created: 2016-03-10 04:34:22
```

Read only the **description** column and the *order* of the rows. Ignore the numbers and the phrase "non-standard signature" for now; a later unit treats them.

**Step 4: confirm with the raw bytes.** You can see the magic bytes behind rows 1 to 3 yourself.

```bash
xxd -l 4 dvrf.bin; xxd -s 32 -l 16 dvrf.bin; xxd -s 60 -l 4 dvrf.bin
```

```text
00000000: 3135 3530                                1550
00000020: 4844 5230 0050 7600 f622 6843 0000 0100  HDR0.Pv..."hC....
0000003c: 1f8b 0808                                ....
```

`1550` is the vendor header's board ID. `HDR0` is the magic of the next header. `1f 8b` is the familiar gzip signature. The same triage tools you met in CTF 08 are doing the work; they simply need to be pointed *inside* the file.

**What the result means.** Four labelled things, nested: vendor wrapper → index header → compressed kernel (the name `piggy` plus the header's "linux kernel" field point that way, but **[Inference]**, because we have not unpacked it) and a compressed read-only filesystem. That is the target mental model made visible: the blob is a container of containers.

**Decision recorded:** do **not** open this in a disassembler yet. No single executable is in play, so the next question is *which region matters for the goal*. Later units cover how.

**Stop and re-triage if** the scan prints zero rows after your 15 minutes. Do not guess a format. Park the file and note "no signatures found" for later chapters.

### Contrasting Cases

Case B below is a **lab-built fixture** (synthetic, not a retired challenge). It is here because you can reproduce it exactly, and its output was observed on this run.

```bash
# Base image: Ubuntu 24.04; package: squashfs-tools 1:4.6.1-1build1 (free)
mkdir -p rootfs/etc rootfs/bin
echo "root:x:0:0::/root:/bin/sh" > rootfs/etc/passwd; cp /bin/true rootfs/bin/true
mksquashfs rootfs rootfs.sqsh -comp gzip -noappend >/dev/null
gzip -9 -c /bin/ls > kernelish.gz
printf '{"ssid":"lab","admin_pw":"changeme"}\n' > cfg.json
head -c 4096 /dev/zero > pad.bin
cat kernelish.gz pad.bin rootfs.sqsh pad.bin cfg.json > toy.bin
file toy.bin; binwalk -B toy.bin
```

```text
toy.bin: gzip compressed data, was "ls", last modified: Tue Aug 25 15:09:03 2026, max compression, from Unix, original size modulo 2^32 175972965
0             0x0             gzip compressed data, maximum compression, has original file name: "ls", from Unix, last modified: 2026-08-25 15:09:03
66012         0x101DC         Squashfs filesystem, little endian, version 4.0, compression:gzip, size: 10310 bytes, 5 inodes, blocksize: 131072 bytes, created: 2026-12-05 16:19:12
```

(The `file` and `binwalk` timestamps will differ on your machine.)

|  | **A: DVRF blob (real)** | **B: toy.bin (lab-built)** | **Non-example: `/bin/ls`** |
| --- | --- | --- | --- |
| `file` says | `data` | `gzip compressed data` | `ELF 64-bit ... executable` |
| Why | starts with an unknown vendor header | starts with a gzip stream | starts with an ELF header |
| `binwalk -B` finds | 4 nested/adjacent regions | 2 regions | not needed |
| Hidden content | none known | the config text at the tail has no signature, so it got **no row** | none |
| Lesson | outer wrapper hides everything | `file` reports only the *first* thing | one file, one program |

Two takeaways come from the toy. First, `file` answering "gzip" would have fooled you into thinking the whole file was one compressed archive. Second, **no row does not mean no content**: `tail -c 40 toy.bin` shows the JSON plainly, and the scanner never labelled it because plain text has no magic bytes.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> In your own words, why does `file` print `data` for `DVRF_v03.bin`, and what does `binwalk -B` do differently?

> [!check]- Answer & Why  
> `file` matches rules against the *start* of the file, and the vendor header at byte 0 matches no rule. `binwalk -B` slides through the *whole* file looking for known magic bytes at any position, so it finds the regions hiding behind the wrapper. Without this distinction you would read `data` as "unknown or encrypted" instead of "unrecognised wrapper."

> [!question] 2. Discrimination  
> Triage outputs: (a) `file` says `ELF 32-bit ...`; (b) `file` says `data`, and `strings` gives 40,000 readable lines including `BusyBox` and `/etc/passwd`; (c) `file` says `data`, `strings` gives noise, and `binwalk -B` prints three rows. Which are blobs, and which hypothesis does each kill?

> [!check]- Answer & Why  
> (c) is clearly a blob: it matches the DVRF pattern. (a) is one program, so go back to CTF 08. (b) is **ambiguous**: readable text suggests an uncompressed region exists, so you cannot yet say "single program" or "bundle." The correct move is to run `binwalk -B` anyway, because `strings` alone cannot distinguish one text-rich program from a multi-region file.

> [!question] 3. Novel transfer  
> A vendor page offers `camera_fw_2.1.bin` (4 MB). `file` says `data`. You predict its structure *before running anything else*. What do you predict, which command runs next, and what is your timebox?

> [!check]- Answer & Why  
> Predict a **bundle of several regions**, probably a kernel plus a filesystem plus a vendor wrapper, not a single program. Run `strings -n 8` briefly, then `binwalk -B`. Timebox: 15 minutes. If the scan prints zero rows, stop and park the file. The prediction matters because it stops you opening a disassembler on a file that is mostly compressed data.

> [!question] 4. Spiral link (ch01.it02)  
> The update channel from the Attack Surface Map delivers this blob to the device. Name one region from the DVRF scan and one kind of surface (physical / network / update-channel) it relates to.

> [!check]- Answer & Why  
> Valid answer: the **rootfs** region, since it holds the programs the device runs, many of which listen on the network. A second valid answer: the whole blob is the *update-channel* artifact, so tampering with it affects the device. The point is that surface is distributed across regions, not located in "the firmware" as a single thing.

### Retention Anchors

- **Primitives:** a *blob* is a container of containers. A *partition* is a labelled region with one job (bootloader, kernel, rootfs, config). A *firmware image* is a coarse bundle of such regions behind one or more wrapper headers.
- **Causal edges:** flash is one strip → vendors split it into regions so parts can be replaced independently → packaging glues regions end to end behind headers → `file` sees only the start, so it answers only about the outermost wrapper → the signature scan sees more.
- **Triage order, applied:** `file` → `strings` → `binwalk -B`, and each step must have a stated reason before you move on.
- **Refuted misconception:** a firmware `.bin` is *not* one compiled program. A container image is also a poor analogy, because an image has a manifest and no kernel, while a blob carries its own kernel and often no index.
- **Detection limit:** *no row* is not *no content*. Plain-text or unsigned regions are invisible to a signature scan.
- **Failed path to remember:** "`strings` will show me the program's names" died on `1740` noisy lines and zero matches for `linux`, `busybox`, and `squashfs`.
