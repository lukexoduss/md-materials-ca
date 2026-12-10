## SquashFS / JFFS2 / CramFS — Reading an Embedded Filesystem

### Advance Organizer

**Where you are.** Chapter 3, unit 14 of 35. In ch03.it02 you carved a partition out of a concatenated blob by finding its signature and doing offset arithmetic. You now hold a carved piece you believe is the *root filesystem* (the directory tree of programs and config files the device runs from). This unit teaches you to read it.

**The problem.** A router's root filesystem is rarely ext4. It is usually one of three families, each shaped by cheap flash memory:

- **SquashFS**: read-only, with compression built in.
- **CramFS**: read-only, an older and simpler cousin of SquashFS.
- **JFFS2**: writable, built for raw flash chips.

Each family has variants, and your unpacking tool must match the variant. A mismatch fails in a way that looks like "no filesystem here". Reading the failure correctly is the skill.

**No hardware in this unit.** Every step works on a file. Nothing here needs a device, so there is no hardware path to provide.

**Environment (everything below was run in this session).** Base image: Ubuntu 24.04.5 LTS, a Debian-family system. Kali and Debian ship the same apt package names, but versions may differ.

| Package | Version observed |
| --- | --- |
| `squashfs-tools` | 1:4.6.1-1build1 (`unsquashfs version 4.6.1 (2023/03/25)`) |
| `file` | 5.45 |
| `unzip` | 6.00 |

**Artifacts.**

- **Real:** Damn Vulnerable Router Firmware v0.3 (Praetorian's public training image, a download rather than a live competition). URL: `https://raw.githubusercontent.com/praetorian-inc/DVRF/master/Firmware/DVRF_v03.bin`. Observed size is 7,754,752 bytes, SHA-256 `1a3442c85f589f85b922a2b7b22c46d2e3844a3f729cc4ed432138c0f7abc046`.
- **Constructed by me:** three small lab images in the "Concrete" section, labelled as such. They are not challenge artifacts.

**Timebox for a novice:** about 25 minutes for the worked example, plus 10 for the practice step.

> [!question] Entry Prediction  
> You know how an LSM storage engine writes immutable sorted files, each split into compressed blocks, with a footer that records which compression codec was used. Suppose a reader opens one of these files but decodes the blocks with a different codec than the writer used. Predict the result.
>
> (a) It reads slightly wrong data. (b) It fails at the first block it decodes. (c) It silently skips the file.
>
> Commit to an answer, then say where in the file the reader learned which codec to use.

> [!check]- Answer & Why  
> **(b).** Each block is an independent compressed unit. Feeding it to the wrong decoder produces a decode or checksum error at the first block touched. It cannot produce slightly-wrong data, because compressed bytes are meaningless under the wrong codec. The reader learned the codec from metadata that the writer recorded, such as the footer or a per-block tag. SquashFS works the same way: metadata at the front names the codec, and a reader that lacks or misreads it fails at the first compressed read.

### Concrete-to-Abstract Model

**Concrete: same files, three codecs.** I built one tiny directory (a `passwd` file plus a 4,000-line text file) into three SquashFS images that differ only in compressor. These are lab artifacts I generated, not challenge files.

```bash
# Ubuntu 24.04 · squashfs-tools 1:4.6.1-1build1 · file 5.45
mkdir -p lab/root/etc && echo "root:x:0:0::/root:/bin/sh" > lab/root/etc/passwd && seq 1 4000 > lab/root/etc/log.txt
for c in gzip lzma xz; do mksquashfs lab/root lab/$c.sqfs -comp $c -noappend -quiet; done
file lab/xz.sqfs lab/lzma.sqfs lab/gzip.sqfs
python3 -c "import struct;print(struct.unpack_from('<H',open('lab/xz.sqfs','rb').read(24),20)[0])"
```

Observed output (timestamps will differ on your machine):

```
lab/xz.sqfs:   Squashfs filesystem, little endian, version 4.0, xz compressed, 1970 bytes, 4 inodes, blocksize: 131072 bytes, ...
lab/lzma.sqfs: Squashfs filesystem, little endian, version 4.0, lzma compressed, 1874 bytes, 4 inodes, blocksize: 131072 bytes, ...
lab/gzip.sqfs: Squashfs filesystem, little endian, version 4.0, zlib compressed, 9068 bytes, 4 inodes, blocksize: 131072 bytes, ...
4
```

Reading the 2-byte number at offset 20 gave 1 for gzip, 2 for lzma and 4 for xz. The version 4.0 format defines the full list as 1 = gzip, 2 = lzma, 3 = lzo, 4 = xz, 5 = lz4, 6 = zstd.

**Representational: where things live.**

```mermaid
flowchart LR
  SB["Superblock, 96 bytes<br/>magic · version (offset 28) · codec id (offset 20) · block size · table offsets"]
  D["Data blocks<br/>each compressed on its own, 128 KiB by default"]
  F["Fragment blocks<br/>small file tails packed together"]
  I["Inode table<br/>compressed metadata"]
  DIR["Directory table<br/>compressed metadata"]
  T["Fragment / id tables<br/>lookup indexes"]
  SB --> D --> F --> I --> DIR --> T
  SB -. "codec id applies to every block" .-> D
  SB -. "table offsets let a reader jump straight to each table" .-> I
```

**Abstract: the invariant.** A read-only compressed filesystem is an immutable, indexed set of independently compressed blocks. Reading it means matching three things: the container (magic), the layout version, and the codec. Any mismatch fails at one of two gates. Either the superblock is rejected (wrong magic or version), or the first compressed block fails to decode (wrong codec).

| Property | SquashFS | CramFS | JFFS2 | ext4 (familiar) |
| --- | --- | --- | --- | --- |
| Writable at runtime | No | No | Yes | Yes |
| Compression | Per block, codec in superblock | zlib per 4 KiB page | Per node: zlib, rtime or lzo | None |
| Magic on disk (LE / BE) | `68 73 71 73` "hsqs" / "sqsh" | `45 3d cd 28` / `28 cd 3d 45` | `85 19` / `19 85`, repeated per node | n/a |
| Database analogy | Immutable SSTable plus footer | Same, simpler | Append-only log with garbage collection | B-tree pages updated in place under a journal |

### Worked → Faded Practice + Misconception Repair

**Flash constraints, in one paragraph.** Flash chips (NAND and NOR) can only be written after an *erase block*, a chunk of tens to hundreds of KiB, has been wiped. Each block survives a limited number of erases, which is called *wear*. ext4 assumes a block device that hides this, such as an SSD or SD card with a controller that does the hiding. JFFS2 instead talks to raw flash directly. It never overwrites in place. It appends small records called *nodes* to a log and later reclaims dead space (garbage collection). That log design is the same idea as the write-ahead log you already know. SquashFS and CramFS avoid the problem by never writing at all.

**Worked example: DVRF v0.3, with the full decision at each step.** Time-box: 25 minutes.

**Step 1: get the file and fingerprint it.**

```bash
curl -sSL -o dvrf.bin https://raw.githubusercontent.com/praetorian-inc/DVRF/master/Firmware/DVRF_v03.bin
file dvrf.bin ; sha256sum dvrf.bin
```

Observed: `dvrf.bin: data`, then the SHA-256 given above. `file` knows no signature at offset 0. The first bytes are the ASCII text `1550` and a vendor header (`HDR0` appears at offset 32), so a wrapper sits in front of the real partitions.

**Step 2: search for every variant magic, not just the textbook one.**

```python
import re
d = open('dvrf.bin','rb').read()
for m in (b'hsqs', b'sqsh', b'shsq', b'qshs', b'tqsh', b'hsqt', b'sqlz'):
    print(m, [x.start() for x in re.finditer(re.escape(m), d)])
```

Observed: `hsqs` has 0 hits, `sqsh` 0, `qshs` 0, `tqsh` 0, `hsqt` 0, `sqlz` 0, and **`shsq` has exactly 1, at offset 1648424**.

> **The failed path.** *Hypothesis:* "No `hsqs` or `sqsh` anywhere, so there is no SquashFS in this blob." *Killed by:* the `shsq` hit above, plus the header parse in Step 4. Vendors shipped SquashFS-derived formats with altered magics, so a negative result for the textbook magic is not a negative result for the format.

**Step 3: apply the same discipline to CramFS and JFFS2.**

- CramFS, searched in both byte orders (`45 3d cd 28` and `28 cd 3d 45`): **0 hits**. Rejected.
- JFFS2's 2-byte magic: **115 hits** for `85 19` and **106** for `19 85`. A specific 2-byte pattern appears by chance about $7{,}754{,}752 / 65{,}536 \approx 118$ times in a random blob of this size, and compressed data looks random. These counts are indistinguishable from chance. Two bytes are not evidence, so JFFS2 is *not* confirmed. Confirming it would need valid node headers with sane lengths, which is outside this unit.

**Step 4: carve from the hit and read the header by hand.**

```bash
dd if=dvrf.bin of=part.sqfs bs=1 skip=1648424 status=none ; ls -l part.sqfs
python3 -c "import struct;d=open('part.sqfs','rb').read(64);print(d[:4],struct.unpack_from('<HH',d,28),struct.unpack_from('<HH',d,32))"
```

Observed: 6,106,328 bytes (that is 7,754,752 − 1,648,424, so it runs to the end of the file), then `b'shsq' (3, 0) (0, 16)`.

The offset-28 field is the major and minor version, so this is a **version 3.0** layout, older than the 4.0 layout that modern tools target. The last pair is `block_size_1 = 0` and `block_log = 16`. A 16-bit field cannot hold $2^{16} = 65{,}536$, so the stored 0 is [Inference] that field overflowing.

**Step 5: run the stock tool and read the failure.**

```bash
file part.sqfs ; unsquashfs -s part.sqfs
```

Observed: `part.sqfs: data`, then `FATAL ERROR: Can't find a valid SQUASHFS superblock on part.sqfs`. This is the **superblock gate** failing (magic and version), *before* any decompression is attempted.

**Step 6: choose the tool, with alternatives rejected.**

| Option | Verdict | Reason |
| --- | --- | --- |
| Stock `unsquashfs` 4.6.1 | Rejected | Observed failure in Step 5 |
| `unzip` | Rejected | Wrong container entirely (see misconception repair below) |
| Loop-mounting with the kernel | Rejected | Needs root and a kernel built for this exact variant; no lab-container gain |
| **sasquatch** (free GPL patch set for `unsquashfs` that accepts vendor magics and legacy LZMA layouts) | **Chosen** | Matches the artifact: vendor magic plus version 3.0 |

**[Unverified in this session]:** I could not build sasquatch here, because its build fetches SquashFS source from a host this sandbox blocks. I am therefore claiming no output for it. The command shape from its README is `sasquatch -d dvrf_rootfs part.sqfs`. Success means a directory containing `etc/`, `bin/` and `lib/`. It is also [Inference] that this `shsq` version-3.0 image uses the legacy LZMA layout sasquatch targets. Its extraction output is the confirmation.

**Time-box and fallback.**

- If no variant magic hits within 10 minutes and the blob's entropy is flat near 8 bits per byte, stop searching and return to the entropy-ambiguity triage from earlier in the chapter. The data may be encrypted rather than a different variant.
- If two different tools fail on the same offset, stop swapping tools and re-read the header fields by hand.

**Static, emulation or hardware?** Static. You hold a file, the filesystem is read-only content, and you only need to read it. Emulation would only be needed to *run* its binaries.

**Faded step (lab images, about 10 minutes).** I deliberately damaged a copy of `xz.sqfs` so its codec id says gzip (`01 00` at offset 20) while the blocks are really xz.

```bash
cp lab/xz.sqfs lab/lie.sqfs ; printf '\x01\x00' | dd of=lab/lie.sqfs bs=1 seek=20 conv=notrunc status=none
unsquashfs -d lab/out_lie lab/lie.sqfs 2>&1 | head -4
```

> [!question] Faded Step  
> Before reading the output: which gate fails, the superblock gate or the block-decode gate? Which codec's name appears in the first error line? Is that the codec the data was actually written with?

> [!check]- Answer & Why  
> It is the **block-decode gate**. The magic and version are valid, so the superblock is accepted, and the tool then trusts the codec id and decodes the first block with it. Observed output:
>
> 
>
```
gzip uncompress failed with error code -3
read_block: failed to read block @0x6a8
get_metadata: failed to read block
FATAL ERROR: read_inode: failed to read inode 1704:96
```
>
> The error names **gzip**, the codec the header *claimed*, not xz, which the data really uses. (Error code -3 is zlib's data-error code, which is what you get when you feed it bytes that are not a zlib stream.) This mirrors your entry prediction: a wrong codec fails at the first compressed read, and the error message reveals what the metadata claimed, not what is true. The two failures are distinguishable by *stage*. "Can't find a valid superblock" points at magic or version. "X uncompress failed" points at codec.

**Misconception repair: "These are just zip files with a different name, so any unzip tool should work."**

Two observations break this.

1. `unzip -l lab/xz.sqfs` prints `End-of-central-directory signature not found. Either this file is not a zipfile...`. A zip finds its index in a trailer at the *end* of the file. SquashFS keeps a 96-byte superblock at the *start*, which points to its tables.
2. Stock `unsquashfs` extracted the gzip, lzma and xz lab images correctly, and each `passwd` file read back as `root:x:0:0::/root:/bin/sh`. Yet it rejected the DVRF image. Support depends on **the (magic, version, codec) triple**, not on a format name. Tools handle the variants they were written for, so you must identify the variant first.

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> **Part 1 (causal).** Using what you know about LSM files and compressed blocks, explain why the DVRF image failed with a *superblock* error while `lie.sqfs` failed with an *uncompress* error. Say what each message tells you to inspect next.
>
> **Part 2 (transfer).** Your carve of another firmware gives two pieces. Piece A starts with bytes `68 73 71 73` and has `04 00` at offset 20. Piece B contains `85 19` at the start of every 4,096-byte-aligned region you sample, with valid-looking node headers. State what each is, which can hold settings changed after the device shipped, which tool family opens A, and why the approach is static.

> [!check]- Answer & Why  
> **Part 1.** The DVRF image has a vendor-altered magic and a version 3.0 header. The reader rejects it at the first gate, before any block is touched, so the next thing to inspect is the header: the magic, then the major version at offset 28. The `lie.sqfs` image passes that gate, and the reader fails at the first block it decodes because the codec id in the header does not match the data. The next thing to inspect there is the codec id at offset 20 (or the reader's compiled-in codec support). The analogy is an SSTable: the footer is trusted first, and a bad codec tag only shows up when a block is decoded.
>
> **Part 2.** A is SquashFS 4, little-endian, xz (codec id 4), read-only. Stock `unsquashfs` 4.6.1 handles it, since it extracted the xz lab image. B is JFFS2, a writable log-structured filesystem, and it is the piece that can hold settings changed after the device shipped. Sampling at erase-block-aligned positions and finding *valid node headers* is what separates it from the chance matches in Step 3. The approach is static because you hold a file and only need to read its contents.

### Retention Anchors

**Core primitives**

- Read-only root filesystems (SquashFS, CramFS) are compressed in place. JFFS2 is a writable log of nodes on raw flash.
- A SquashFS superblock holds the magic, the version (offset 28) and the codec id (offset 20).
- Codec ids: 1 gzip, 2 lzma, 3 lzo, 4 xz, 5 lz4, 6 zstd.
- Magic bytes: SquashFS `hsqs`/`sqsh` (variants like `shsq` exist), CramFS `45 3d cd 28`/`28 cd 3d 45`, JFFS2 `85 19`/`19 85`.

**Causal edges**

- Immutable blocks, each compressed separately, give random access without writes, which is the SSTable shape.
- The wrong magic or version fails at the superblock gate. The wrong codec fails at the first block.
- A 2-byte magic is weak evidence on its own: about 118 chance hits are expected in 7.7 MB, and 115 and 106 were observed.

**Boundary conditions**

- A failed unpack means "wrong variant" until the header proves otherwise. It does not mean "no filesystem".
- Not verified here: sasquatch's output on DVRF, and any JFFS2 extraction command. The full extraction procedure is in ch03.it04.
- Fallback: flat entropy near 8 bits per byte, or two tools failing on the same offset, means re-triage rather than another tool.
