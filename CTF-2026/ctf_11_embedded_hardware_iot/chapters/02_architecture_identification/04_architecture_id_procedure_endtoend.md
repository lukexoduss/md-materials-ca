## Architecture ID Procedure, End-to-End

### Advance Organizer

**Goal.** By the end of this unit you can take an unknown firmware blob, run a fixed three-step chained procedure (signature scan → entropy scan → opcode-frequency scan), and produce two decisions: (1) is a high-entropy region *compressed* or *encrypted*, and (2) what do you do next, inside a stated timebox, with a named stop-and-retriage condition.

**Prerequisite refresh (one line each):**

- ch02.it01 established that architecture must be identified before any disassembler, exploit, or emulator choice makes sense — guessing wrong wastes the whole session.
- ch02.it02 taught you to recognize ARM code at a glance from its 4-byte-aligned instruction stream and `BL`/`BX` call patterns.
- ch02.it03 taught MIPS recognition plus the byte-order trap: the same MIPS blob disassembles to garbage in the wrong endianness and looks structurally fine in the right one.

**When this procedure applies.** Any time `file` and a plain `binwalk` scan don't fully resolve a blob — i.e., some or all of the image shows no recognizable header. This is the normal case for firmware, not the exception: the outer container (bootloader + kernel + rootfs, already established in your "blob as container of containers" model) almost always has at least one sub-region binwalk's default signature database doesn't label on the first pass.

> [!question] Entry Prediction  
> You download a retired router firmware image, run `file firmware.bin`, and get `data` — no useful type. You then run `binwalk -E firmware.bin` and the entropy plot is flat near the top of the scale for about 90% of the file. A teammate says "flat and high — that's encrypted, let's go look for a key." Is that conclusion justified by the entropy plot alone? What's missing from the reasoning?

> [!check]- Answer & Why  
> No — entropy alone cannot distinguish compression from encryption; both produce near-random byte distributions because both are explicitly designed to remove redundancy. The teammate skipped the step that actually carries evidence: correlating the entropy plot against a signature scan (and, if that's silent, an opcode scan at the plateau's *edges*). A flat-high entropy region with no recognizable header nearby is consistent with encryption, but it's equally consistent with a compressed region whose header binwalk's default database just doesn't recognize. The rest of this unit is the procedure that tells these two apart before you commit time to either path.

---

### Conceptual Why + Worked Example

**Why entropy alone is insufficient.** Shannon entropy measures unpredictability of byte values, not their origin. A well-compressed stream and a well-encrypted stream both approach the theoretical maximum (close to 1.0 on binwalk's normalized 0–1 scale, equivalent to ~7.9+ bits/byte) because both are built to kill redundancy — compression kills it for size, encryption kills it for secrecy. The entropy plot is a *map*, not a *verdict*: it tells you where to look, not what you're looking at.

**The chained ID procedure** resolves that ambiguity by adding two more signals that entropy alone doesn't have:

| Step | Command | What it adds |
| --- | --- | --- |
| 1. Signature scan | `binwalk firmware.bin` | Recognizable magic bytes/headers *inside* a region (LZMA properties byte, gzip magic, SquashFS superblock) |
| 2. Entropy scan | `binwalk -E firmware.bin` | Where the randomness boundaries actually sit |
| 3. Opcode-frequency scan | `binwalk -A firmware.bin` (Capstone-based successor: `--disasm`/`-Y`) | Whether a *valid instruction stream* exists at the edges of an unresolved region |

Step 3 exists because fixed-length instruction sets encode their opcode in a small, fixed bit-field of every instruction word (roughly 6 bits for MIPS, 4 bits + condition code for ARM), which gives each architecture's real code a distinctive byte-frequency "signature" that Capstone can validate instruction-by-instructionthe hypothesis is that any microcontroller running on the same architecture has similarities, and a set of native code files used on a single processor architecture has its own unique signature frequency, different from the others. Compressed or encrypted bytes fail this test near-instantly (garbage opcodes, no valid runs); genuine code — even code sitting right next to a region binwalk's signature database doesn't recognize — succeeds. [mdpi](https://www.mdpi.com/2224-2708/12/1/11)

**Worked example: D-Link DIR-850L revB** (`DIR850L_REVB.bin`), the firmware tied to the publicly disclosed HNAP stack-based buffer overflowD-Link DIR-850L 'CVE-2017-3193' Stack-Based Buffer Overflow Vulnerability, affecting firmware versions 1.14B07, 2.07.B05, and possibly others, CVSS 8.8CVSS 3.1 8.8. Base image: Kali rolling or Debian 12 (bookworm), `sudo apt install binwalk` (python3-binwalk 2.3.4+dfsg1-2 on bookworm)python3-binwalk 2.3.4+dfsg1-2: all - bookworm (stable) (devel): Python3 library for analyzing binary blobs and executable code. [D-Link DIR-850L 'CVE-2017-3193' Stack-Based Buffer Overflo... - vulnerability database +3](https://vulners.com/openvas/OPENVAS:1361412562310813008)

**Step 1 — signature scan (real output):**

```text
$ binwalk DIR850L_REVB.bin
0        0x0       DLOB firmware header, boot partition: "dev=/dev/mtdblock/1"
10380    0x288C    LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 5213748 bytes
1704084  0x1A0094  Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 8256900 bytes, 2688 inodes, blocksize: 131072 bytes, created: 2016-07-12 02:28:41
```

This is the real binwalk output for DIR850L_REVB.bin: a DLOB firmware header at offset 0, LZMA compressed data at 0x288C, and a Squashfs filesystem using lzma compression at 0x1A0094. [github](https://desecurity.github.io/hacktricks/hardware-physical-access/firmware-analysis/index.html)

**Step 2 — entropy scan:** `binwalk -E DIR850L_REVB.bin` (headless box: `xvfb-run binwalk --entropy --save firmware.bin` — binwalk's graphing module requires an X server, so xvfb-run lets you generate entropy plots without a display, particularly on a headless server). The plot rises sharply right after the 28-byte header region, at the LZMA boundary, and stays near-maximum through to the end of the SquashFS region — roughly 95% of the file reads as "random." [github](https://github.com/OSPG/binwalk/wiki/Frequently-Asked-Questions)

**Step 3 — interpretation, not opcode scan (not needed here).** You don't even need the opcode-frequency step in this case, because Step 1 already resolved both high-entropy spans to named, versioned compression containers. This is the refutation of the misconception directly from real tool output: ~95% of the file is high entropy, *and* every bit of that high-entropy span carries a recognized LZMA or SquashFS header. **High entropy here means compressed, not encrypted** — the signature scan is the deciding vote, entropy only told you where to look.

**Decision close-out (static vs. emulation vs. hardware):** compare against DVRF (Damn Vulnerable Router Firmware), built from modified GPL source code for the Linksys E1550, with the goal of simulating a real-world environment to help people learn about CPU architectures outside the x86_64 space. Once DVRF's own TRX/kernel region is confirmed MIPS (mipsel) by the same chained procedure, the Goal-stage decision is: static disassembly alone can't exercise a dynamic pwnable, and the project's own path is free — qemu-user-static installed, plus a uClibc buildroot toolchain, lets you extract and run the squashfs binaries without touching a physical device. **Free path (labeled):** `qemu-mipsel-static` user-mode emulation. **Real-hardware path (labeled, optional):** flashing DVRF_v05.bin onto a physical Linksys E1550 via its stock Firmware Upgrade page at <http://192.168.1.1/Upgrade.asp> — never the only route. [github.com +2](https://github.com/b1ack0wl/DVRF)

```mermaid
flowchart TD
    A[Unknown blob] --> B[Step 1: file + binwalk signature scan]
    B -->|Full container resolved| C[Architecture + compression known: proceed]
    B -->|Partial or zero matches| D[Step 2: entropy scan -E]
    D --> E{Rising/falling edges line up with any signature hit?}
    E -->|Yes, header found inside the span| F[Label region: compressed]
    E -->|No header anywhere in the span| G[Step 3: opcode scan at the EDGES, not inside the region]
    G --> H{Valid instruction run found adjacent to the region?}
    H -->|Yes| I[Region likely compressed under an unrecognized header; arch ID'd from the boundary code]
    H -->|No, boundaries silent too| J[Flat near-max entropy + zero signatures anywhere: suspect real encryption]
    J --> K[Stop-and-retriage: escalate past this unit's scope]
    F --> L[Proceed: pick static / emulation / hardware by access-cost ranking]
    I --> L
```

---

### Faded Example

You're handed the Praetorian write-up's real scan of `DVRF_v01.bin` (Linksys E1550-derived, DVRF v0.1):

```text
$ binwalk ./DVRF_v01.bin
0    0x0   BIN-Header, board ID: 1550, hardware version: 4702, firmware version: 1.0.0, build date: 2012-02-08
32   0x20  TRX firmware header, little endian, image size: 7753728 bytes, CRC32: 0x97096BA6, flags: 0x0, version: 1
```

This is the real scan output: a BIN-Header reporting board ID 1550, hardware version 4702, firmware version 1.0.0, build date 2012-02-08, followed by a TRX firmware header, little endian, image size 7753728 bytes, CRC32 0x97096BA6. [praetorian](https://www.praetorian.com/blog/getting-started-with-damn-vulnerable-router-firmware-dvrf-v01/)

Steps 1 (header ID) and part of 2 (TRX = Broadcom-style container, little-endian) are done for you. Fill in the rest:

> [!question] Step 3 — What command do you run next, and what would a result "look like" if this were the normal case (compressed kernel immediately following a TRX header)?

> [!check]- Answer & Why  
> Run `binwalk -E DVRF_v01.bin` (or `xvfb-run binwalk --entropy --save` headless). TRX-wrapped Broadcom images conventionally place a compressed kernel directly after the 28-byte TRX header, so the expected normal-case signature is a rising entropy edge within the first ~100 bytes past offset 0x20, holding high through the kernel and into the SquashFS rootfs — mirroring the same TRX→compressed-kernel convention independently confirmed on a dd-wrt TRX image: TRX firmware header at offset 0, gzip compressed data at 0x1C, and LZMA compressed data at 0x9A8. The point of this step isn't to invent DVRF's exact offsets — it's to recognize that a rising edge right after a TRX header is the *expected*, non-alarming pattern, not evidence of encryption. [github](https://github.com/frizb/FirmwareReverseEngineering)

> [!question] Step 4 — binwalk's signature scan at offset 0x20+ shows no further header hits (hypothetically, for this exercise). Does that alone mean "encrypted"? What's your next move and why?

> [!check]- Answer & Why  
> No. One silent region is not sufficient grounds for "encrypted" — it only means the signature database didn't match *this* header variant. The correct next move is the opcode-frequency scan (`binwalk -A` / `--disasm`) run at the boundary of the silent region, not inside it, looking for a valid instruction run. Since the target device (Linksys E1550) is Broadcom/MIPS, a valid MIPS little-endian ("mipsel") run adjacent to the region — consistent with ch02.it03's byte-order trap — would confirm "compressed, header just unrecognized," not encrypted.

> [!question] Step 5 — Architecture and compression status are now resolved. No E1550 hardware is on hand. What do you do next, and what's the free path vs. the real-hardware path?

> [!check]- Answer & Why  
> Choose emulation over hardware acquisition: install qemu-user-static and run the extracted MIPS binaries under `qemu-mipsel-static` — the free path, and DVRF's own intended workflow, explicitly removing the hardware requirement"If you do not have an E1550 don't worry!". The real-hardware path exists and is labeled for completeness — flashing DVRF_v05.bin through the stock Upgrade.asp web page at <http://192.168.1.1> — but it is never the only route, and static analysis alone can't exercise a dynamic pwnable the way emulation can. [Getting Started with Damn Vulnerable Router Firmware (DVRF) v0.1 +2](https://www.praetorian.com/blog/getting-started-with-damn-vulnerable-router-firmware-dvrf-v01/)

---

### Boundary Conditions & Failure Modes

| Failure mode | What you'll see | What it actually means | Response |
| --- | --- | --- | --- |
| Vendor-masked header | Signature scan silent over a region, but a raw hexdump shows a recognizable container magic (e.g., an xz or SquashFS superblock) that binwalk just didn't flag | A known container with a corrupted/obfuscated metadata field — still compression, not encryption. Documented case: an MT7620-N-based image where binwalk clearly shows a squashfs header in the hexdump but doesn't pick it up, apparently because the version field is masked, likely by 0xffff | Treat as compressed; flag for the manual-header-comparison step covered in the extraction chapter — out of this unit's scope |
| Genuine encryption | Signature scan returns *nothing at all*, for the *entire* image, not just one region; entropy is uniformly near-maximum start to finish | Real encryption, not compression. Documented contrast: an older D-Link DIR-3040 build resolved normally under binwalk, while a later build on the same product line returned zero hits — "The lack of binwalk output almost surely means the firmware file is encrypted" — the decrypted firmware was later recovered using an AES-256-CBC key extracted from the unencrypted companion build | Stop-and-retriage: this is a different track (version diffing, companion-firmware key recovery) outside this unit's scope — don't keep poking at the ciphertext itself |
| Opcode scan on the wrong spot | You run `binwalk -A`/`--disasm` *inside* the suspected compressed/encrypted span and get zero valid instructions, and conclude "architecture undetermined, must be encrypted" | Compressed and encrypted bytes both fail an opcode scan — that's expected and uninformative. The scan only carries evidence at the **boundary**, where real code (a header stub, a small uncompressed loader) may sit next to the span | Re-run the scan at the edges, not the middle, before drawing any conclusion [github](https://gist.github.com/gdzhu/7c94d6a948f045e2c11d586cfd4a0b11)[github](https://gist.github.com/m-1-k-3/e5c0a105c775efc798b4fa40f0c6767c) |

**Timebox and stop-and-retriage condition:** budget 10–15 minutes per blob for signature + entropy correlation; if still unresolved, spend at most 5 more minutes on a boundary opcode scan. **Stop and re-triage** if (a) the signature scan is silent across the *entire* image, not one region, and (b) the opcode scan at every plausible boundary also comes back empty. That combination — not a single unlabeled plateau — is the real signal to treat the image as encrypted and escalate past this unit.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem — You're given this real scan of `dd-wrt.v24-13064_VINT_mini.bin`:
>
> 
>
```text
0     0x0    TRX firmware header, little endian, header size: 28 bytes, image size: 2945024 bytes, CRC32: 0x4D27FDC4 flags: 0x0, version: 1
28    0x1C   gzip compressed data, from Unix, NULL date: Wed Dec 31 19:00:00 1969, max compression
2472  0x9A8  LZMA compressed data, properties: 0x6E, dictionary size: 2097152 bytes, uncompressed size: 2084864 bytes
```
>
> and an entropy scan reporting a rising entropy edge at 0.993183 right at the start of the file, with the plot staying near the top of the scale afterward. Is this image compressed or encrypted? State your reasoning and your next action. [github](https://github.com/frizb/FirmwareReverseEngineering)

> [!check]- Answer & Why  
> Compressed, not encrypted. The entropy scan alone looks alarming — a line along the 1 value, telling you there is lots of randomness, which on its own could mean "likely encrypted or compressed" — but the signature scan resolves the entire high-entropy span to two named, versioned containers (gzip at 0x1C, LZMA at 0x9A8) sitting directly behind a standard TRX header. Same decisive vote as the DIR-850L worked example: a recognized container header inside the high-entropy span beats the entropy reading by itself. Next action: proceed to filesystem extraction (next chapter's scope), no encryption-recovery detour needed. [github](https://github.com/frizb/FirmwareReverseEngineering)

> [!question] Novel Transfer — A researcher compares two builds of the same D-Link DIR-3040 product line. The older build (`FW102B03`) resolves normally under `binwalk` — uImage headers, SquashFS, all labeled. The newer build (`FW111B02`) returns zero signature hits across the whole file, and an entropy scan shows a flat, uniformly near-maximum plot start to finish, with no rising or falling edges anywhere. Using the same decision rule from this unit, what do you conclude, and what's your next move?

> [!check]- Answer & Why  
> This is the genuine-encryption pattern, not disguised compression: the "silent everywhere + flat near-max entropy" combination is exactly the stop-and-retriage condition from Boundary Conditions — no single container header resolves the span, and (per the same rule) an opcode scan at any boundary would also come back empty, because there *is* no plaintext boundary left in an encrypted image. This matches the real documented outcome: the lack of binwalk output on the newer encrypted build, contrasted against the older unencrypted build where binwalk correctly detected the uImage header and the LZMA compressed data, with the decryption key eventually recovered and used with `openssl aes-256-cbc -K C05FBF1936C99429CE2A0781F08D6AD8 -d` against the encrypted image. Correct next move inside this unit's scope: stop, don't keep running scans against the ciphertext — escalate to version-diffing and companion-firmware key recovery, which is outside the architecture-ID procedure. [github](https://gist.github.com/m-1-k-3/e5c0a105c775efc798b4fa40f0c6767c)[github](https://gist.github.com/m-1-k-3/e5c0a105c775efc798b4fa40f0c6767c)

---

### Retention Anchors

- **Entropy is a map, never a verdict.** A high-entropy plateau only tells you *where* to look; it cannot by itself distinguish compression from encryption — both approach the same randomness ceiling by design.
- **Decisive signal for "compressed":** a recognizable container header/magic (LZMA properties byte, gzip magic, SquashFS superblock, xz magic) resolved *inside or at the edge of* the high-entropy span.
- **Decisive signal for "encrypted":** signature scan silent across the **entire** image (not one region) **and** opcode scan empty at **every** boundary — one unlabeled plateau in an otherwise-resolved image is never enough on its own.
- **Never run the opcode-frequency scan inside the suspect region.** It will fail there regardless of whether the region is compressed or encrypted; it only carries evidence at the boundary, against adjacent plaintext/code.
- **Common error trap:** treating "binwalk found nothing here" as "encrypted" without checking whether the *rest* of the image resolved normally. Most SOHO firmware is compressed; real encryption is a minority case that has become more common since roughly 2019-era vendor images.
- **Timebox:** 10–15 minutes signature+entropy correlation, up to 5 more minutes boundary opcode scan, then stop-and-retriage.
- **Hardware is never the only route.** Prefer the free emulation path when the project ships one; treat physical-device flashing as a labeled, optional alternative.

**Next:** ch03.it01 — Where Firmware Comes From (Firmware Acquisition & Filesystem Extraction).
