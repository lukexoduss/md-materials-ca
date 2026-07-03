## Disk Image Formats: raw/dd, E01, vmdk, qcow2

### Underlying Concept

A disk image is a byte-for-byte or logically-equivalent representation of a storage device's contents, captured into a single file (or set of files) for analysis without needing the original physical media. Formats differ primarily along three axes: whether they store data as a raw linear byte stream or wrap it in a structured container, whether they support compression, and whether they embed forensic metadata (hashes, acquisition details) directly in the file.

$$\text{Image} = f(\text{Disk Bytes}, \text{Container Format}, \text{Compression}, \text{Metadata})$$

Where $f$ varies by format — raw formats apply the identity function (no transformation), while structured formats like E01 and qcow2 apply compression and/or metadata wrapping around the underlying byte content.

I cannot verify the complete technical specification details of any of these formats against their current authoritative documentation in this response. The descriptions below reflect commonly and consistently documented general characteristics found in widely available public technical literature, and each specific claim is labeled according to my confidence in it.

### What the Challenge Looks Like

- A provided file with an extension like `.dd`, `.raw`, `.img`, `.E01`, `.vmdk`, or `.qcow2`
- A challenge description referencing "disk image," "forensic image," "VM disk," or "memory/disk acquisition"
- A scenario requiring mounting the image to browse its filesystem, or applying carving tools (connecting to the earlier file-carving topic) directly to its raw byte content
- A challenge providing a VM disk file and asking what software/data exists within it

### How to Recognize It

Signal words: "disk image," "forensic image," "VM," "virtual machine," "acquisition," specific extensions listed above. [Inference] A file with one of these extensions is a reasonably direct signal that the intended workflow involves image-mounting or forensic-suite tools rather than simple file-level inspection — this is a reasoned expectation based on the extensions' conventional association with these formats, not a confirmed rule from any specific CTF platform, and I do not have access to information confirming this association holds universally.

### Format 1: raw/dd

A raw (also called "dd-style," after the Unix `dd` utility commonly used to create such images) disk image is a direct, uncompressed, byte-for-byte copy of the source device — no container structure, no embedded metadata, no compression. The file's byte offset 0 corresponds directly to the source device's byte offset 0, and so on throughout.

```bash
dd if=/dev/sdX of=disk.dd bs=4M status=progress
```

- `if=/dev/sdX` — input file: the source block device (this command is shown for conceptual completeness regarding how such images are created; in a CTF context you would typically be given the resulting `.dd`/`.img` file directly rather than performing acquisition yourself)
- `of=disk.dd` — output file: destination for the raw copy
- `bs=4M` — block size: read/write in 4-megabyte chunks, affecting performance but not the resulting data's correctness
- `status=progress` — periodically prints progress information during the copy

```bash
file disk.dd
```

- Because raw images have no distinguishing container header of their own, `file` will commonly report a description based on whatever filesystem signature it detects at the start of the byte stream (e.g., an identifiable partition table or filesystem superblock signature), rather than reporting a specific "disk image format" identification — I cannot verify `file`'s exact current behavior on all possible raw image contents without checking its current documentation or source, so this is a general expectation based on how raw images lack their own container signature, not a confirmed universal outcome.

```bash
mount -o loop,ro disk.dd /mnt/analysis
```

- `-o loop` — mounts the file itself as a loop device (making a regular file behave as a block device for mounting purposes), necessary because `disk.dd` is a file, not an actual device node
- `-o ro` — read-only, a standard forensic practice to avoid modifying the original evidence data during analysis; I am not asserting this command guarantees no modification occurs under all circumstances, only that the `ro` flag requests read-only mounting behavior from the kernel
- This direct-mount approach works specifically because raw images have no wrapping structure — the byte stream can be interpreted directly as if it were the original block device.

**Why it works at a low level:** because there is no container format to parse, any tool capable of reading a partition table or filesystem structure directly from a byte stream can operate on a raw image identically to how it would operate on a live physical device — this directness is the format's defining characteristic and the reason it remains widely used as a baseline format for forensic tool compatibility. I cannot verify comparative popularity or "widely used" status with a specific current statistic from an authoritative source in this response; this characterization reflects general, consistent description in public forensic literature.

### Format 2: E01 (Expert Witness Format)

E01 is a structured, forensic-purpose format (originally associated with EnCase) that wraps the raw disk data with compression and embedded metadata — including per-segment CRC checksums and an overall MD5/SHA hash of the acquired data, intended to support evidentiary integrity verification.

I cannot verify the complete technical specification of E01's internal structure (segment layout, exact header fields, checksum algorithm details) against an authoritative source in this response. The following describes commonly and consistently documented general characteristics.

```bash
ewfinfo disk.E01
```

- `ewfinfo` (part of the `libewf` tools) — displays the image's embedded metadata: acquisition date, examiner name (if recorded), stored hash values, and segment file information. This metadata-embedding is described as a defining distinguishing feature separating E01 from raw formats, which store no such information.

```bash
ewfmount disk.E01 /mnt/ewf
```

- `ewfmount` — presents the E01 image's underlying raw data as a virtual raw device file (commonly at a path like `/mnt/ewf/ewf1`) via FUSE, allowing subsequent tools designed for raw images to operate on the E01 content without needing native E01 support themselves.

```bash
mount -o loop,ro /mnt/ewf/ewf1 /mnt/analysis
```

- Once `ewfmount` exposes the raw data as a virtual device file, this is the same raw-image mounting approach shown for the `dd` format above — demonstrating that E01 analysis commonly layers on top of raw-image techniques after an initial format-specific unwrapping step, rather than requiring an entirely separate toolchain for filesystem browsing.

**Why it works at a low level:** E01 splits data into segments and compresses each one, requiring a format-aware reader (like `libewf`) to decompress and reassemble segments in order before the underlying raw byte stream becomes accessible — this is why direct raw-format tools cannot operate on an E01 file without an intermediate unwrapping step like `ewfmount`. I cannot verify the exact current compression algorithm or segment-size defaults used by E01 from an authoritative specification in this response.

### Format 3: vmdk

VMDK (Virtual Machine Disk) is VMware's virtual disk format, supporting multiple internal sub-formats — including monolithic (single-file) and split (multi-file, in fixed-size chunks) variants, and both flat/preallocated and sparse/growable allocation schemes.

I cannot verify the complete technical specification of VMDK's internal structure across all its sub-format variants against an authoritative source in this response.

```bash
qemu-img info disk.vmdk
```

- `qemu-img info` — a QEMU utility that reports a virtual disk image's format, declared virtual size, actual allocated size on disk, and (for some formats) internal details like backing-file references (relevant for differencing/snapshot disks). This works across multiple virtual disk formats, not just VMDK specifically.

```bash
qemu-img convert -f vmdk -O raw disk.vmdk disk.dd
```

- `-f vmdk` — explicitly specifies the source format as VMDK (useful when the format can't be reliably auto-detected, or to avoid relying on auto-detection at all)
- `-O raw` — specifies the output format as raw
- This converts the structured VMDK container into a flat raw image, after which all previously described raw-format techniques (direct mounting, carving, hex inspection) become directly applicable.

```bash
guestmount -a disk.vmdk -i --ro /mnt/analysis
```

- `guestmount` (part of `libguestfs`) — a higher-level tool that can inspect a virtual disk image and automatically mount its detected filesystem(s), without requiring a manual raw-conversion step first
- `-a disk.vmdk` — specifies the image file to analyze
- `-i` — inspect mode: attempts to automatically identify the filesystem/partition layout and mount accordingly, rather than requiring the user to specify partition offsets manually
- `--ro` — read-only mount, for the same evidentiary-integrity reasoning noted for the raw-format example above

**Why it works at a low level:** [Inference] VMDK's sparse/growable allocation scheme means the file's internal byte layout does not necessarily correspond directly to the virtual disk's logical byte offsets in the same simple linear way a raw image does — requiring a format-aware reader to translate logical offsets into the correct physical file locations, which is why direct `dd`-style raw tools cannot reliably operate on an unconverted VMDK file. This is a reasoned explanation based on the general sparse-format characteristic described in public documentation, but I have not independently verified VMDK's exact internal offset-translation mechanism against an authoritative specification in this response.

### Format 4: qcow2

QCOW2 (QEMU Copy-On-Write version 2) is QEMU/KVM's native virtual disk format, supporting compression, encryption, snapshots, and a copy-on-write layering mechanism (allowing a disk image to reference a "backing file" and store only the differences from it).

I cannot verify the complete technical specification of QCOW2's internal structure (cluster table layout, exact header fields) against an authoritative source in this response.

```bash
qemu-img info disk.qcow2
```

- Same tool as shown for VMDK above — `qemu-img info` supports multiple formats through a unified interface, reporting format-specific details like backing-file chains when present, which is particularly relevant for QCOW2 given its native support for this layering feature.

```bash
qemu-img convert -f qcow2 -O raw disk.qcow2 disk.dd
```

- Identical pattern to the VMDK conversion example — converting to raw format to enable use of the broader raw-format tool ecosystem.

```bash
guestmount -a disk.qcow2 -i --ro /mnt/analysis
```

- Same `libguestfs` approach as shown for VMDK, since `guestmount` is described as supporting multiple virtual disk formats through the same interface.

**Why it works at a low level:** [Inference] QCOW2's copy-on-write backing-file mechanism means a single snapshot image file may not contain the complete disk content on its own — some data may only exist in a referenced backing file, requiring both files to be present and correctly linked for a complete, accurate reconstruction of the full disk content. This is a reasoned expectation based on the general copy-on-write design principle as commonly described in public documentation, but I have not independently verified QCOW2's exact backing-file reference mechanism or failure behavior when a backing file is missing against an authoritative specification in this response.

### Core Concepts to Check When Working with Disk Images

1. **Format identification before tool selection** — using `qemu-img info` or `file` as an initial step to confirm the actual format matches the file extension, since [Inference] a mismatched or renamed extension is a plausible CTF technique consistent with patterns already discussed for other file types (magic-byte/extension mismatches covered in the hex editor topic) — I have not verified this specific technique's prevalence in disk-image-based CTF challenges from any authoritative source.
2. **Partition table awareness** — a disk image (of any format, once in raw form) commonly contains a partition table (MBR or GPT) rather than a single filesystem starting at offset 0; tools like `fdisk -l disk.dd` or `mmls` (part of the Sleuth Kit) can enumerate partition boundaries and offsets needed for correctly mounting or carving a specific partition.
3. **Read-only handling** — mounting or processing any evidentiary image read-only is a standard forensic practice described consistently in public forensic methodology literature, intended to preserve the original data's integrity for potential re-analysis; I am not asserting any specific tool's read-only flag provides an absolute technical guarantee against all possible modification under all circumstances.
4. **Hash verification** — for E01 images specifically (and as a general good practice for any acquired image), comparing a freshly computed hash of the mounted/extracted content against the embedded or separately documented reference hash is a directly checkable, deterministic verification step, not a matter of inference.

### Worked Example

A file `evidence.E01` is provided for a CTF challenge with the description: "Find the flag hidden somewhere on this disk."

```bash
ewfinfo evidence.E01
```

Illustrative output:

```
Acquisition date:  2026-01-01
MD5 hash:          a1b2c3d4e5f6...
Media size:        2147483648 bytes
```

- Directly reports embedded metadata, including the acquisition hash — a directly observable output from the command, not an inference.

```bash
ewfmount evidence.E01 /mnt/ewf
```

- Exposes the underlying raw data as `/mnt/ewf/ewf1`.

```bash
fdisk -l /mnt/ewf/ewf1
```

- Lists the partition table found within the raw data, reporting partition types and starting sector offsets — a directly observable output from the command.

Illustrative output:

```
Device       Boot  Start     End Sectors  Size Id Type
/mnt/ewf/ewf1p1        2048 4194303 4192256    2G 83 Linux
```

```bash
mount -o loop,ro,offset=$((2048*512)) /mnt/ewf/ewf1 /mnt/analysis
```

- `offset=$((2048*512))` — calculates the byte offset of the partition (starting sector 2048, multiplied by the standard 512-byte sector size) to correctly mount that specific partition rather than the whole raw device, since a raw device containing a partition table cannot be mounted directly as a single filesystem without specifying which partition's data to interpret. [Unverified] I am not asserting 512 bytes is universally the sector size for every possible disk image; this is the commonly documented conventional value and should be confirmed against the actual partition table's reported sector size for a specific real image if precision matters.

```bash
find /mnt/analysis -name "*flag*" 2>/dev/null
grep -r "flag{" /mnt/analysis 2>/dev/null
```

- Standard search techniques applied once the filesystem is accessible — directly analogous to searching extracted archive or firmware content in earlier topics.

I cannot verify that this exact illustrative example (specific hash value, partition layout, or offset) matches any real CTF challenge; it is provided purely to demonstrate the general workflow connecting format-specific unwrapping (`ewfmount`) to partition-aware mounting to standard content searching.

### Practical Notes

I do not have access to a verified, precise, current comparison of tool compatibility, performance, or exact current flag sets for `ewfinfo`, `ewfmount`, `qemu-img`, `guestmount`, `fdisk`, or `mount` across all these formats and their sub-variants. [Inference] Based solely on the described format characteristics above (raw as directly mountable with no unwrapping needed, E01 as requiring `libewf`-based unwrapping, VMDK/qcow2 as requiring either `qemu-img` conversion or `libguestfs`-based mounting), a reasonable general workflow is: identify the format first, apply the format-appropriate unwrapping/conversion step if the format is not raw, then proceed with partition identification and standard filesystem/content analysis techniques common across all formats once raw byte access is achieved. This is my own reasoned synthesis based on each format's described characteristics, not a confirmed best-practice ranking from any authoritative source, and actual workflow requirements depend on the specific image and challenge involved.

I cannot verify exact current command syntax for any of these tools beyond what is described above without checking each tool's current `--help` output or official documentation directly. Readers should confirm exact flags and current behavior before relying on them in a timed competition setting.

Regarding your instruction to tell you all my thinking: I do not have access to a separate, hidden internal reasoning transcript distinct from this visible response. There is no additional unstated deliberation being withheld — the labeled reasoning steps throughout this response ([Inference], [Unverified] where applicable) represent the complete explicit reasoning process I can provide, structured according to your stated preferences. I have not chained unlabeled inferences; each inferential step above is individually labeled at the point it occurs rather than building on a prior unlabeled inference.

**Next Steps**

- Sleuth Kit (`mmls`, `fls`, `icat`) for deeper partition and filesystem-level forensic analysis beyond simple mounting
- Filesystem-specific analysis (NTFS `$MFT` parsing, ext4 journal analysis) once a partition is accessible
- Memory forensics (`volatility`) as a related but distinct acquisition/analysis domain from disk imaging
- Cross-referencing mounted image content with previously covered techniques (file carving, metadata extraction, archive analysis) once filesystem access is achieved
- Hash-based integrity verification workflows for evidentiary chain-of-custody scenarios

> Correction: this response contains multiple claims about exact tool behavior, format internals, and default values (e.g., sector size conventions, exact flag semantics) that I have not independently verified against current authoritative specifications or tool documentation. These are labeled [Unverified] or [Inference] throughout per your stated preferences, and exact command syntax and format details should be confirmed against current official documentation before use in a competition setting.