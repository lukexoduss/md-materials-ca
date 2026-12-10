## Full Extraction Procedure on a Real Image, Failure Included

### Advance Organizer

**Goal:** you already have a firmware blob. A prior pass (ch03.it02) carved it into candidate partitions by offset, and a filesystem-ID pass (ch03.it03) told you one of those partitions looks like SquashFS. Now the extractor refuses to run cleanly. This unit is the procedure for that exact moment: deciding whether the refusal means "this blob is garbage" or "this blob is fine, the vendor just renamed a header field," and then finishing the extraction either way.

**One-line refreshers of what you're standing on:**

- ch03.it02 taught you to carve a concatenated blob into pieces with `dd`, using offsets a signature scanner reports.
- ch03.it03 taught you to read what comes out of that carve — SquashFS as a compressed, read-only tree; JFFS2/CramFS as its flash-oriented cousins.

**When this procedure applies:** binwalk (or unsquashfs) reports something at the right offset, but the label is hedged — "non-standard signature" — or the extractor throws an error you haven't seen on a clean ELF or a normal Linux filesystem image.

**Spiral check:** ch02.it04 gave you an end-to-end architecture-ID procedure you ran *before* extraction, on the raw blob. You'll run a version of it again *after* extraction in this unit, as a sanity check that what came out of the squashfs actually matches the architecture you expected going in.

> [!question] Entry Prediction  
> You run `binwalk firmware.bin` on a router image and see this line at offset `0x90B1A`:  
> `Squashfs filesystem, little endian, non-standard signature, version 3.0, size: 1988809 bytes, 421 inodes, blocksize: 65536 bytes`  
> You carve it out with `dd` and run `unsquashfs` on the result. Predict: does it work, fail with a "corrupt" message, or fail with something else? What does "non-standard signature" already tell you about which outcome is coming?

> [!check]- Answer & Why  
> It fails — but not with a corruption message. Standard `unsquashfs` does a hardcoded check for a small set of known magic numbers (`hsqs`, `sqsh`, etc.) before it will even look at the rest of the file. binwalk's own phrase "non-standard signature" means *its* signature file recognizes this as squashfs-shaped data under a magic number that isn't on `unsquashfs`'s accepted list — binwalk is more permissive than the stock extractor. So the realistic failure is `unsquashfs: Can't find a SQUASHFS superblock`, which sounds like corruption but isn't: it's an extractor refusing to recognize a format it wasn't told to.

### Conceptual Why + Worked Example

**Why vendors do this at all:** a renamed magic number costs a vendor almost nothing to add at build time, and it silently breaks every stock open-source unpacker, which raises the cost of cloning their firmware or running community tooling (OpenWrt, DD-WRT) against it. It is not encryption and it is not even obfuscation of content — only of the four-to-eight bytes a tool checks first. That gap between "looks broken to generic tools" and "is actually intact" is exactly the gap this unit teaches you to close.

**The real image:** NETGEAR WNR1000v3, firmware `V1.0.2.26_51.0.59NA`, a Broadcom BCM5356-based, MIPS32 74K, 4 MB-flash / 16 MB-RAM consumer router — long discontinued, hardware profile documented on OpenWrt's archived wiki.The device runs on a Broadcom BCM5356 SoC with a MIPS32 74K instruction set, 4 MB of flash and 16 MB of RAM The `.chk` firmware image and NETGEAR's own GPL-licensed source for it are preserved permanently on SourceForge and the Internet Archive's `netgear-gpl-source` collection, so this exact artifact is still fetchable today without needing the device.The Internet Archive mirrors numerous WNR1000v3 GPL source releases, including the V1.0.2.26_51.0.59NAWW build, under its netgear-gpl-source collection [openwrt](https://oldwiki.archive.openwrt.org/toh/hwdata/netgear/netgear_wnr1000_3)[archive](https://archive.org/details/netgear-gpl-source)

The full incident, including every command and every error, was documented by security researcher Michael Coppola in 2012 after NETGEAR initially refused to release the unpacker source.Coppola was trying to unpack SquashFS on the WNR1000v3 1.0.2.26 firmware and ran into repeated issues with every publicly available unsquashfs variant What follows is that exact sequence. [poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)

**Step 1 — scan the blob.** binwalk 0.4.2 on the `.chk` file:

```
DECIMAL     HEX        DESCRIPTION
58          0x3A       TRX firmware header, little endian, header size: 28 bytes,
                        image size: 2584576 bytes, CRC32: 0x9861D9FF, flags/version: 0x10000
86          0x56       LZMA compressed data, properties: 0x5D, dictionary size: 65536 bytes,
                        uncompressed size: 1634304 bytes
592666      0x90B1A    Squashfs filesystem, little endian, non-standard signature,
                        version 3.0, size: 1988809 bytes, 421 inodes, blocksize: 65536 bytes,
                        created: Fri Jul 16 06:30:19 2010
```

This is the exact binwalk 0.4.2 output against the WNR1000v3 firmware image, showing a TRX header at offset 58, LZMA-compressed kernel data at offset 86, and a SquashFS filesystem with a non-standard signature at offset 592666 [poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)

| Offset (dec/hex) | What's there | Why it's there |
| --- | --- | --- |
| 0–57 | NETGEAR's own `.chk` wrapper (vendor region/checksum tag) | a thin vendor header around a standard container — "blob as container-of-containers" |
| 58 / `0x3A` | TRX header, 28 bytes | Broadcom's own partition table: points to kernel and rootfs offsets, carries a CRC32 |
| 86 / `0x56` | LZMA-compressed kernel | the bootable Linux kernel image |
| 592,666 / `0x90B1A` | SquashFS, "non-standard signature" | the rootfs — the part that won't extract cleanly |

**Step 2 — carve it.** Same arithmetic as ch03.it02, just a new offset:

```
dd if=WNR1000v3-V1.0.2.26_51.0.59NA.chk of=filesystem.bin bs=592666 skip=1
```

This dd invocation copies 1,991,968 bytes starting at byte offset 592,666, carving the candidate SquashFS partition out of the full firmware image (`bs=<offset> skip=1` and `bs=1 skip=<offset>` are the same arithmetic in two idioms you'll see interchangeably across write-ups — both skip exactly `offset` bytes before copying.) [poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)

**Step 3 — look before you trust the label.** `hexdump -C filesystem.bin | head -n2`:

```
00000000  73 68 73 71 a5 01 00 00  84 7a 00 37 dc 7c 00 de  |shsq.....z.7.|..|
```

The first four bytes of the carved filesystem are 73 68 73 71, which read as the ASCII string "shsq" instead of the standard SquashFS magic Standard little-endian SquashFS starts with `hsqs` (`68 73 71 73`). This image has the exact same four letters, byte-swapped. That's not noise — it's a specific, named constant in the vendor's own kernel source: `SQUASHFS_MAGIC_LZMA_SWAP`, confirmed by grepping the GPL source tree NETGEAR shipped.Searching the vendor's GPL source tree reveals the constant SQUASHFS_MAGIC_LZMA_SWAP defined as 0x73687371 in the kernel's squashfs_fs.h headers, which is the byte-swapped magic found at the carved offset This is the moment that kills the "it's corrupted" hypothesis: corruption doesn't reliably produce a clean, documented, four-letter anagram of a known magic number at exactly the offset a signature scanner already flagged. [poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)[poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)

**Step 4 — run the extractor anyway, watch it fail precisely.**

```
$ unsquashfs filesystem.bin
Can't find a SQUASHFS superblock on filesystem.bin
```

Running unsquashfs directly against the unmodified file immediately fails with "Can't find a SQUASHFS superblock," which is the expected result given the non-standard magic Expected — `unsquashfs` checks for `hsqs`/`sqsh` literally and gives up before reading anything else. [poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)

**Step 5 — patch the magic bytes.** The deterministic fix for *this specific* failure is to overwrite the first four bytes with the standard magic:

```
printf '\x68\x73\x71\x73' | dd of=filesystem.bin bs=1 seek=0 count=4 conv=notrunc
```

This changes only the four leading bytes; every byte after them is untouched:

```
00000000  68 73 71 73 a5 01 00 00  84 7a 00 37 dc 7c 00 de  |hsqs.....z.7.|..|
```

**Step 6 — the second, independent failure.** Now `unsquashfs` finds a superblock and tries to decompress:

```
$ unsquashfs filesystem.bin
gzip uncompress failed with error code -3
read_block: failed to read block @0x1e547f
read_fragment_table: failed to read fragment table block
FATAL ERROR aborting: failed to read fragment table
```

After the magic number is corrected, unsquashfs now finds the superblock but fails during decompression with a gzip uncompress error, followed by a failure to read the fragment table This is the unit's central lesson, stated plainly: **the magic-byte patch fixed recognition, not decompression.** The superblock now parses, so `unsquashfs` assumes gzip — but the actual payload is LZMA, specifically a Broadcom-customized LZMA squashfs 3.0 variant. Patching four bytes cannot change what algorithm produced the other 1.99 MB. These are two independent problems stacked in one file: a renamed header, and a non-stock compression format underneath it. [poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)

```mermaid
flowchart TD
    A["Extractor fails on a filesystem partition"] --> B{"What exactly did it say?"}
    B -->|"'non-standard signature' in binwalk, or 'Can't find a SQUASHFS superblock' in unsquashfs"| C["Hypothesis: renamed/vendor magic, data likely intact"]
    B -->|"inflate/CRC error mid-stream, or carved size far short of reported size"| D["Hypothesis: truncated or corrupted dump"]
    C --> E["hexdump the first 4 bytes at the reported offset"]
    E --> F{"Do they match a known swapped variant? e.g. 73 68 73 71 'shsq'"}
    F -->|"yes"| G["Try binwalk -e with sasquatch installed FIRST"]
    F -->|"no, truly unrecognized"| H["Escalate: wider entropy re-scan, treat as unknown container"]
    G --> I{"Extracts cleanly?"}
    I -->|"yes"| J["Done, rootfs is out"]
    I -->|"no, magic matches but decompression still fails"| K["Manually patch magic to confirm structure, then pursue vendor GPL source / custom decompressor"]
    D --> L["Re-acquire the dump or verify against a second read; no byte patch fixes missing data"]
```

**Step 7 — what actually resolved it, and what resolves it today.** In 2012, no public tool understood this exact LZMA-swap variant, so the only route was the vendor's own GPL obligation: Coppola obtained NETGEAR's `unsquashfs.c` from their source release, compiled it against the matching kernel headers, and it unpacked the image cleanly.Using the vendor-supplied unsquashfs.c source, compiled against the matching kernel tree, the filesystem unpacked successfully into 327 files, 35 directories, and 59 symlinks **This is the new concept for this unit:** today, the first thing to try is the end-to-end `binwalk -e` pipeline with **sasquatch** installed — a squashfs unpacker built specifically to recognize and decompress exactly this class of vendor variant, including swapped LZMA magics.Sasquatch is installed specifically to add support for non-standard SquashFS variants that stock unsquashfs cannot handle, and is treated as critical dependency coverage for many routers On Kali (current rolling), that's: [poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)[skills](https://skills.lc/jph4cks/redhound-arsenal/jph4cks-redhound-arsenal-binwalk-skill-md)

```
sudo apt install binwalk        # Python binwalk 2.4.3
```

On Kali, installing the binwalk package gives the Python version 2.4.3, while a separate binwalk3 package provides the newer Rust rewrite at version 3.1.0 [hackerdna](https://hackerdna.com/blog/how-to-use-binwalk)

```
git clone https://github.com/devttys0/sasquatch && cd sasquatch && sudo ./build.sh
binwalk -Me firmware.bin
```

With sasquatch registered, `binwalk -e`/`-Me` auto-detects a non-standard squashfs block and hands it to sasquatch without any manual hex-editing — sasquatch's own output literally names the variant it found: `Non-standard SquashFS Magic: shsq`.Running sasquatch against a carved squashfs image reports the SquashFS version and inode count and explicitly flags it as a "Non-standard SquashFS Magic: shsq" Manual magic-byte patching, as done in Step 5, is now mainly a **diagnostic** move — proof that a format is "renamed, not broken" — rather than the only path to a working extraction. [openwrt](https://forum.openwrt.org/t/somebody-please-school-me-on-mtd-partitions-and-dts/29503)

**Spiral check-in:** the GPL source's directory layout already told you the architecture before you ever opened a binary — paths like `mipsel-uclibc` in the grep results confirm little-endian MIPS, matching every "little endian" label binwalk printed.The firmware source tree contains paths such as mipsel-uclibc, confirming the device uses a little-endian MIPS target consistent with binwalk's little-endian labeling That's ch02.it04's architecture-ID procedure, run a second time — not before extraction this time, but *after*, as a check that what you carved is self-consistent. [poppopret](https://poppopret.org/2012/04/18/netgear-unsquashfs-c-version-1-3/)

### Faded Example

Same procedure, a different real device: a Belkin-family router (F9K1109v1 firmware), analyzed and discussed on the OpenWrt forum. binwalk against the image reports:

```
64          0x40        LZMA compressed data, properties: 0x5D, dictionary size: 65536 bytes,
                         uncompressed size: 3526536 bytes
1364910     0x14D3AE    Squashfs filesystem, little endian, non-standard signature,
                         version 3.0, size: 6035208 bytes, 1672 inodes, blocksize: 65536 bytes,
                         created: 2017-07-18 06:54:16
```

This binwalk output shows LZMA-compressed data at offset 64 and a non-standard-signature SquashFS filesystem at offset 1,364,910, version 3.0, with 1,672 inodes and a 65,536-byte block size [openwrt](https://forum.openwrt.org/t/somebody-please-school-me-on-mtd-partitions-and-dts/29503)

> [!question] Faded Step 1 — carve command  
> Write the `dd` command to carve the squashfs partition out of `firmware.bin` into `rootfs.squashfs`, using the offset above.

> [!check]- Answer & Why  
> `dd if=firmware.bin of=rootfs.squashfs bs=1 skip=1364910` — `bs=1` makes `skip` count in exact bytes, matching the decimal offset binwalk reported (1,364,910), no unit conversion needed.

> [!question] Faded Step 2 — predict the magic before you check it  
> Before running `hexdump`, predict the first four bytes of `rootfs.squashfs`, in hex and as ASCII. What's your reasoning, given nothing but the label "non-standard signature, version 3.0"?

> [!check]- Answer & Why  
> Predict `73 68 73 71` / `shsq` — the same swapped magic as the WNR1000v3 case. "Non-standard signature" plus version 3.0 plus a Broadcom-class consumer router is exactly the pattern binwalk's own magic file has carried since at least 2012 for this device family.binwalk's own magic signature file contains a dedicated entry noting that the string "shsq" marks a SquashFS filesystem with a non-standard signature, found on some D-Link routers and similar vendor firmware Confirmed independently: sasquatch run against this exact offset reports "Non-standard SquashFS Magic: shsq" [github](https://github.com/mirror/firmware-mod-kit/blob/master/src/binwalk-0.4.1/src/magic.binwalk)[openwrt](https://forum.openwrt.org/t/somebody-please-school-me-on-mtd-partitions-and-dts/29503)

> [!question] Faded Step 3 — choose your next command  
> You have sasquatch built and installed. Do you (a) manually patch the magic bytes first, or (b) run `binwalk -e` directly? State which, and why the *year* this device's firmware surfaced matters to the answer.

> [!check]- Answer & Why  
> (b) — run `binwalk -e` (with sasquatch registered) directly. Manual patching was the *only* path in 2012 because no public tool understood the swapped-LZMA variant yet. Sasquatch exists precisely to absorb that historical cost; a known-class non-standard magic like `shsq` is now something your toolchain already recognizes natively, so reaching for the hex editor first would be redoing work the ecosystem already did for you.

### Boundary Conditions & Failure Modes

**When the magic-byte patch is sufficient by itself:** only when the vendor changed *just* the signature bytes and left the rest of the on-disk structure (compression format, block layout, inode table format) standard — e.g., the Broadcom 96345 VDSL case, where a "non-standard signature" squashfs with ordinary gzip compression extracted cleanly through firmware-mod-kit's automated pipeline with no manual byte-editing at all.Firmware extraction completed successfully through the automated pipeline despite binwalk flagging the squashfs filesystem as having a non-standard signature, extracting the squashfs files without any manual patching step "Non-standard signature" is a statement about the header, not a guarantee that manual work is needed. [github](https://github.com/metemaddar/firmware-mod-kit/issues/138)

**When it is not sufficient:** when the compression algorithm itself is also vendor-modified (the WNR1000v3 case). You'll know you're here when, *after* a correct patch, the error changes character — from "can't find a superblock" to a decompression-stage error (`gzip uncompress failed`, `lzma uncompress failed`, bad checksums on fragment/inode tables). That shift in error type is the signal to stop hex-editing and reach for sasquatch, the vendor's GPL source, or both.

**Defensive signature (for the blue-team reading this unit too):** a renamed magic number is not a security boundary, it's friction with a shelf life. The moment a vendor's specific variant — magic bytes, swap order, compression pairing — gets added to binwalk's magic file or sasquatch's known-variant table, as `shsq` has been since at least 2012,binwalk's magic signature database has carried a dedicated detection rule for the "shsq" non-standard signature since at least version 0.4.1, released in 2012 that obfuscation is defeated industry-wide for every future researcher by default, with zero effort on their part. If you're assessing a vendor's posture, "does their custom magic already appear in public extraction tooling" is a faster answer than "is this image extractable" — if it's in the tool, it's already extractable by anyone. [github](https://github.com/mirror/firmware-mod-kit/blob/master/src/binwalk-0.4.1/src/magic.binwalk)

**Timebox and stop condition:** budget 30–45 minutes from first scan to a confirmed hypothesis (corrupted vs. renamed-but-intact) for a novice — that's scan, carve, hexdump, one patch attempt. If you are still arguing with the same error message on the same offset past 90 minutes, stop: re-verify the offset against the partition table instead of continuing to trust binwalk's single-line summary, and consider whether you're patching the right file at all before touching compression internals.

**What this procedure cannot fix:** genuine truncation or a flipped bit from a bad read. A magic-byte patch changes four bytes you control; it cannot restore bytes that were never captured correctly. If two independent reads of the same source disagree, that's a dump problem, not a format problem, and no amount of patching the header resolves it.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> You binwalk a different retired device's firmware and see only this line:  
> `256 0x100 Squashfs filesystem, little endian, non-standard signature, version 4.0, compression:gzip, size: 6010146 bytes, 828 inodes, blocksize: 65536 bytes, created: Thu Jan 2 15:53:03 2014`  
> Before running anything else: what is your first command, and do you expect to need a manual magic-byte patch? Justify the decision, don't just guess the outcome.

> [!check]- Answer & Why  
> First command: the automated extractor (`binwalk -e` / an equivalent pipeline), not a hex editor. Reasoning: "non-standard signature" tells you the header is renamed, but the compression is explicitly named and ordinary (`gzip`) — nothing here signals the second, deeper failure class from the worked example. Manual patching is a *response* to a specific later failure, not a default first step. In the real case this line is drawn from — a Broadcom 96345-based VDSL modem — automated extraction via firmware-mod-kit succeeded without any manual intervention: the tool extracted 256 bytes of the Broadcom header and then the squashfs filesystem itself, reporting firmware extraction successful Assuming "non-standard" automatically means "manual work required" would have cost time for nothing. [github](https://github.com/metemaddar/firmware-mod-kit/issues/138)

> [!question] Novel Case (Transfer)  
> A different scenario, different device class entirely: someone PXE-boots a MikroTik router into OpenWrt to dump its MTD flash partitions, then runs binwalk and finds a SquashFS filesystem — but `unsquashfs` throws errors on it. One community member suggests trying `binwalk --run-as=root -e OpenWrt.mtd5.bin`; another raises the real open question: it could be a non-standard squashfs variant, *or* the dump itself could be bad.One forum participant raised the possibility that the issue could be a non-standard SquashFS variant used by the vendor, or alternatively that the device was not correctly dumped, or that the filesystem itself is corrupted on flash Using only the decision procedure from this unit — not device-specific knowledge you don't have — name three diagnostic checks, in order, and state what result at each one would flip your conclusion toward "corrupted" instead of "nonstandard." [mikrotik](https://forum.mikrotik.com/t/filesystem-forensic-image/181321)

> [!check]- Answer & Why
>
> 1. **Read binwalk's own classification language first.** "Non-standard signature" (or a specific-but-unrecognized magic at a clean, round offset) points toward renamed-but-intact. A refusal to identify *any* structure at that offset, or wildly inconsistent reported sizes versus what the partition table or flash layout implies, points toward a bad read.
> 2. **Hexdump the exact reported offset and compare the leading bytes against the known vendor-variant magic list** (`shsq`, `qshs`, `sqlz`, etc.). A match flips you toward "renamed header, patchable." Bytes that look high-entropy/random with no resemblance to any known swap or variant flip you toward "wrong offset or corrupted," since corruption doesn't reliably reproduce a clean anagram of a documented magic constant.
> 3. **Get a second, independent read of the same flash region** if the hardware access allows it (or compare against any CRC the partition table itself declares) and diff the two. Agreement rules out a transient read error; disagreement confirms corruption — and critically, no magic-byte patch can fix that, because the patch only ever changes bytes you deliberately overwrite, never bytes that were lost or flipped during acquisition.  
>    The underlying rule, stated once, generally: a magic-byte patch is a *recognition* fix. It is diagnostic evidence for "intact but renamed" only when the resulting structure then behaves consistently (parses further, decompresses, or at minimum fails in a *new, later* way). If patching changes nothing about where or how it fails, you were looking at a corrupted or mis-offset read all along.

### Retention Anchors

- **Decision trigger — "corrupted" vs. "nonstandard":** does the tool say it can't find a known header at a believable offset (nonstandard), or does it find a header-shaped region but choke while reading the data stream itself after a confirmed-correct offset (lean toward real corruption)? "Can't find a SQUASHFS superblock" is not evidence of damage by itself.
- **Invariant:** a magic-byte patch fixes recognition only. It cannot change what compression algorithm produced the payload. Treat header-mismatch and compression-mismatch as two independently diagnosable failures, never assume fixing one fixes the other.
- **Tool-choice heuristic, cheapest first:** (1) plain `binwalk` scan — free, instant, tells you if the label is even "non-standard." (2) `binwalk -e`/`-Me` with sasquatch installed — covers most known vendor variants (`shsq` and siblings) with zero manual editing. (3) manual magic-byte patch — diagnostic, not a guaranteed fix; confirms "renamed, not broken" before you invest further. (4) vendor GPL source / custom decompressor — highest cost, reserved for when sasquatch's variant table genuinely doesn't cover this vendor's combination, as in 2012 before sasquatch existed.
- **Common error trap 1:** seeing "non-standard signature" and concluding you need to re-acquire the dump. You don't — check the label and the hexdump before assuming damage.
- **Common error trap 2:** patching the magic, seeing a *different* error, and declaring success because "the error changed." A changed error after a patch is progress, not completion — confirm you reached actual decompressed output before moving on.
- **Spiral reminder:** the architecture-ID procedure (ch02.it04) isn't single-use before extraction — rerun it against what comes out, as a sanity check that the thing you carved and decompressed is internally consistent (little-endian labels matching a `mipsel` source tree, in this unit's case).
- **Defensive one-liner:** a vendor's custom magic number only protects them until someone adds it to a public tool's signature file — after that, it protects no one, ever again, against anyone running default tooling.
