## Filesystem Types: ext2/3/4, NTFS, FAT32, exFAT

### Underlying Concept

A filesystem defines how a storage volume's raw byte space is organized into files, directories, metadata (timestamps, permissions, ownership), and free-space tracking. Once a partition is mounted (per the previous topic), the filesystem driver interprets the raw bytes according to that filesystem's specific on-disk data structures — superblocks/boot sectors, allocation tables or bitmaps, directory entries, and inode-like metadata records.

$$\text{Filesystem} = \{\text{Superblock/Boot Sector}\} \cup \{\text{Allocation Metadata}\} \cup \{\text{Directory Structures}\} \cup \{\text{File Data}\}$$

For CTF forensics, filesystem-specific structures matter because deleted files, hidden data, and timeline artifacts are recoverable specifically by understanding how each format tracks (or fails to properly erase) file metadata and allocation state — not by treating the filesystem as a generic black box.

I cannot verify the complete technical specification of any of these filesystems' internal structures against their current authoritative documentation in this response. The descriptions below reflect commonly and consistently documented general characteristics in public technical literature, and each specific claim is labeled according to my confidence in it.

### What the Challenge Looks Like

- A mounted or mountable disk image where a file has been deleted and must be recovered
- A challenge referencing "journal," "MFT," "inode," "FAT chain," or similar filesystem-specific terminology
- A timeline-analysis challenge asking when a file was created, modified, or accessed
- A challenge involving a USB/SD card image (commonly FAT32/exFAT) versus a Linux system disk (commonly ext-family) versus a Windows system disk (commonly NTFS)

### How to Recognize It

Signal words: "deleted file," "recover," "timeline," "MFT," "inode," "journal," "FAT," "NTFS," "timestamp." [Inference] The specific filesystem type in play is often a direct signal for which analysis tool and technique applies, since each filesystem's recovery/timeline artifacts are structurally distinct — this is a reasoned expectation based on the structural differences described below, not a confirmed rule from any specific source.

### ext2/ext3/ext4

The extended filesystem family is the default filesystem on most Linux distributions. [Unverified] I do not have access to confirm current default filesystem choices across all Linux distributions from an authoritative source in this response; this is a commonly and consistently described general characterization, not a verified current statistic.

**Structural progression:**

- **ext2** — no journaling; metadata changes are written directly, meaning an unclean shutdown can leave the filesystem in an inconsistent state requiring a full consistency check (`fsck`) to repair.
- **ext3** — adds journaling: a dedicated log area records pending metadata (and optionally data) changes before they are committed to their final location, allowing faster crash recovery by replaying the journal rather than scanning the entire filesystem.
- **ext4** — extends ext3 with additional features including extents (a more efficient way of mapping contiguous file data blocks compared to ext2/3's indirect block pointers), larger volume/file size limits, and delayed allocation.

I cannot verify the complete technical specification of any of these differences against the current authoritative ext4 documentation or kernel source in this response; the above reflects commonly and consistently documented general characteristics.

**Forensic relevance — inodes and deletion:**

Each file is represented by an inode, a metadata structure containing ownership, permissions, timestamps, and pointers to the file's data blocks (via extents in ext4, or indirect block pointers in ext2/3). The filename itself is stored separately, in a directory entry that maps a name to an inode number.

[Inference] When a file is deleted, the directory entry is commonly removed and the inode is marked free, but the inode's block-pointer/extent information and the underlying data blocks are not necessarily immediately overwritten — meaning recovery may be possible if that space has not yet been reused. This is a general characterization consistent with how deletion is commonly described for this filesystem family in public forensic literature, but I have not independently verified the exact current on-disk deletion behavior across ext2/ext3/ext4 versions from authoritative kernel source or specification in this response, and actual recoverability depends heavily on subsequent disk activity.

```bash
extundelete disk.dd --restore-all
```

- `extundelete` — a recovery tool targeting the ext2/3/4 family specifically, attempting to reconstruct deleted files using the filesystem's own inode and journal structures rather than pure signature-based carving
- `--restore-all` — attempts recovery of all detected deleted files rather than a specific named file
- I cannot verify current maintenance status, reliability, or exact current flag syntax for `extundelete` from its official documentation in this response.

```bash
debugfs -R "stat <12345>" disk.dd
```

- `debugfs` — a low-level ext filesystem debugging/inspection tool
- `-R "stat <12345>"` — runs a single command (`stat` on inode number 12345) directly rather than entering the interactive `debugfs` shell
- Useful for directly inspecting a specific inode's metadata (timestamps, block pointers) once an inode number of interest has been identified through other means (e.g., a directory listing or carving result).

### NTFS

NTFS is the default filesystem for modern Windows systems. [Unverified] I do not have access to confirm current default filesystem choices across all Windows versions from an authoritative source in this response.

**Master File Table (MFT):** NTFS's central structure is the MFT, where every file and directory on the volume has a corresponding record (commonly 1024 bytes) containing metadata attributes — including standard information (timestamps, permissions), the filename attribute, and either direct data (for small files, stored "resident" within the MFT record itself) or pointers to data runs on disk (for larger, "non-resident" files).

[Inference] Because small files can be stored resident directly within their MFT record, recovering such a file's content does not necessarily require locating separate data blocks elsewhere on disk — the MFT record itself may contain the complete file content. This is a reasoned consequence of the resident-attribute design as commonly described in public NTFS documentation, but I have not independently verified the exact size threshold or current behavior determining resident vs. non-resident storage from an authoritative Microsoft specification in this response.

**Four MFT timestamps (STANDARD_INFORMATION and $FILE_NAME attributes):** NTFS commonly records multiple timestamp sets — often summarized as MACB (Modified, Accessed, Changed/MFT-modified, Born/Created) — and notably stores a *second*, separate set of timestamps in the `
FILE_NAME` attribute distinct from the `$STANDARD_INFORMATION` attribute's timestamps. [Inference] This dual timestamp storage is commonly described in public forensic literature as useful for detecting timestamp manipulation ("timestomping"), since standard user-space tools typically only modify the `$STANDARD_INFORMATION` timestamps, potentially leaving a detectable discrepancy against the `$FILE_NAME` attribute's values. I have not independently verified this detection technique's reliability or the exact current behavior of specific timestomping tools against NTFS's authoritative specification in this response, and this should not be treated as a technique that will reliably detect every case of timestamp manipulation.

```bash
mmls disk.dd
```

- Lists partition layout (Sleuth Kit), a preliminary step before targeting the NTFS partition specifically, consistent with the offset-identification workflow described in the previous mounting topic.

```bash
fls -r -m / disk.dd
```

- `fls` (Sleuth Kit) — lists files and directories, including deleted entries still referenced in the MFT but no longer linked to a live directory entry
- `-r` — recursive
- `-m /` — outputs in a bodyfile format (a standardized intermediate format for timeline construction) rooted at `/`

```bash
mftecmd -f '$MFT' --csv output_dir
```

- [Unverified] I do not have access to confirm the exact current tool name, flag syntax, or output format of MFT-parsing utilities like this from official documentation in this response; MFT-parsing tools of this general type are commonly referenced in public forensic literature, but exact current syntax should be confirmed against current official documentation.

### FAT32

FAT32 (File Allocation Table, 32-bit) is an older, simpler filesystem still commonly used for removable media (USB drives, SD cards) due to broad compatibility across operating systems. [Unverified] I do not have access to confirm current comparative usage statistics for FAT32 on removable media from an authoritative source in this response; this is a commonly and consistently described general characterization.

**Structure:** FAT32 uses a File Allocation Table — an array where each entry corresponds to a cluster (a fixed-size allocation unit) and stores either the cluster number of the next cluster in a file's chain, a special end-of-chain marker, or a marker indicating the cluster is free. Directory entries store the filename, attributes, timestamps, and the starting cluster number for that file's chain.

[Inference] When a file is deleted in FAT32, the directory entry is commonly marked as deleted (historically via a specific marker byte replacing the first character of the filename) and the corresponding FAT chain entries are freed, but — similar to the ext-family description above — the actual data clusters and even much of the directory entry's other fields are not necessarily immediately overwritten, again making recovery potentially possible if the space has not been reused. This is a general characterization consistent with how FAT deletion is commonly described in public forensic literature, but I have not independently verified the exact current on-disk deletion marker behavior against an authoritative FAT specification in this response.

**Timestamp granularity:** [Unverified] I do not have access to confirm the exact current timestamp resolution/granularity specifics for FAT32's different timestamp fields (creation, modified, accessed) from an authoritative specification in this response; FAT32 is commonly described in public documentation as having coarser timestamp granularity than NTFS, but I cannot state exact figures without verification.

```bash
fsck.vfat -r disk.dd
```

- `-r` — [Unverified] I do not have access to confirm the exact current meaning of this specific flag from `fsck.vfat`'s official documentation in this response; commonly associated in general usage with an interactive/repair mode, but exact behavior should be confirmed via `man fsck.vfat` or current documentation.

```bash
photorec disk.dd
```

- As covered in the earlier file-carving topic — `photorec` is commonly used on FAT-formatted media specifically because FAT's simple, non-journaled structure means signature-based carving is often a practical recovery approach when FAT-specific metadata parsing tools are unavailable or the directory structure itself is damaged. [Inference] This is a reasoned connection back to the carving topic based on FAT's described structural simplicity, not a confirmed comparative recommendation from an authoritative source.

### exFAT

exFAT (Extended File Allocation Table) is a newer format designed to address FAT32's file-size and volume-size limitations while remaining broadly cross-platform compatible, commonly used on larger removable media (SDXC cards, larger USB drives) where FAT32's 4GB single-file size limit is impractical. [Unverified] I do not have access to confirm current comparative usage statistics or the complete current technical rationale for exFAT's design from an authoritative source in this response.

**Structural relationship to FAT32:** [Inference] exFAT retains a File-Allocation-Table-based design conceptually similar to FAT32 (per its name) but with a revised on-disk structure supporting larger cluster sizes and removing some of FAT32's specific limitations. This is a reasoned characterization based on the format's name and commonly described general purpose, but I do not have access to a verified, detailed technical comparison of exFAT's exact on-disk structural differences from FAT32 against an authoritative Microsoft specification in this response, so I cannot state specific structural details with confidence.

[Unverified] I do not have access to confirm current forensic tool support maturity or specific recovery technique differences for exFAT compared to FAT32 or NTFS from an authoritative source in this response. General-purpose tools already covered (`photorec`, `testdisk`) are commonly described as supporting exFAT, but I cannot confirm the current completeness or reliability of that support without checking current tool documentation directly.

```bash
mount -t exfat disk.dd /mnt/analysis
```

- `-t exfat` — explicitly specifies the filesystem type rather than relying on auto-detection, useful when the `mount` command's automatic type detection either isn't available or isn't reliable for this specific filesystem on the given system configuration.

### Core Concepts to Check Across These Filesystems

1. **Metadata location model** — ext-family uses inodes plus separate directory entries; NTFS centralizes almost everything in the MFT; FAT-family stores metadata directly within directory entries alongside a separate allocation table. [Inference] This structural difference is why recovery tooling differs by filesystem — a generic signature-carving approach (per the earlier carving topic) works regardless of filesystem type since it ignores metadata entirely, while filesystem-aware recovery (`extundelete`, MFT parsers, FAT-chain reconstruction) requires understanding the specific metadata model. This is a reasoned synthesis connecting this topic to the earlier carving topic, not a confirmed comparative statement from an authoritative source.
2. **Journaling and its forensic implications** — ext3/ext4's journal and NTFS's `$LogFile`/USN journal can both retain traces of recent filesystem activity beyond what the live directory structure shows, potentially useful for timeline reconstruction or recovering very recently deleted content; FAT-family filesystems generally lack a journal. [Unverified] I do not have access to confirm the exact current forensic utility or specific parsing tools for either journal type from authoritative documentation in this response.
3. **Timestamp semantics differ per filesystem** — as noted for NTFS's dual timestamp attributes, and generally true across filesystems, exact timestamp field meaning and precision should not be assumed identical across filesystem types when constructing a timeline.
4. **Cross-platform artifacts on FAT/exFAT media** — because these formats are commonly used for data transferred between different operating systems, [Inference] additional OS-specific hidden files or metadata (e.g., macOS's `.DS_Store`, Windows' `Thumbs.db`) may be present as a byproduct of prior use on a different system, which can itself be forensically relevant context distinct from the filesystem's own native metadata — this is a reasoned expectation based on common cross-platform file-transfer patterns, not a confirmed finding about any specific image.

### Worked Example

A mounted ext4 partition (from the previous topic's workflow) is suspected to contain a deleted file with the flag.

```bash
fls -r -d /dev/loop0p1
```

- `-d` — restricts listing to deleted entries only (Sleuth Kit's `fls`, applied here directly against the block device rather than requiring the filesystem to be actively mounted, since Sleuth Kit tools commonly operate directly on the raw filesystem structure)

Illustrative output:

```
r/r * 145:  secret_flag.txt
```

- The `*` marker commonly indicates a deleted entry in Sleuth Kit's `fls` output format; `145` is the inode number — directly observable from the command's output, not an inference, though I have not independently verified this exact marker convention against current Sleuth Kit documentation in this response.

```bash
icat /dev/loop0p1 145 > recovered_flag.txt
```

- `icat` (Sleuth Kit) — extracts the content associated with a given inode number directly, bypassing the (now-removed) directory entry entirely since the inode number alone is sufficient to locate the data
- This succeeds specifically because, per the deletion-behavior description above, the inode's block pointers may still reference valid, unreclaimed data blocks — if those blocks have since been overwritten by other file activity, this recovery attempt would instead produce corrupted or unrelated content, which I cannot rule out for any specific real scenario without direct verification.

```bash
cat recovered_flag.txt
```

- Directly reads the recovered file content — a directly checkable outcome of running the command.

I cannot verify that this exact illustrative example (inode number, filename, or recovery outcome) matches any real CTF challenge; it is provided purely to demonstrate the general Sleuth Kit inode-based recovery workflow for the ext filesystem family.

### Practical Notes

I cannot verify a precise, current, authoritative comparison of recovery reliability, tool support maturity, or forensic technique effectiveness across ext2/3/4, NTFS, FAT32, and exFAT. [Inference] Based solely on the structural characteristics described above, filesystem-aware recovery (Sleuth Kit's inode-based tools for ext, MFT-parsing tools for NTFS) is generally expected to produce more reliable results than pure signature-based carving when the relevant metadata structures are still intact, since metadata-aware recovery uses the filesystem's own record of exact file boundaries rather than inferring them from content signatures alone — this connects back to the carving-versus-metadata-analysis distinction raised in the earlier binwalk and carving topics. This is my own reasoned synthesis based on each approach's described mechanism, not a confirmed comparative benchmark from any authoritative source, and actual reliability depends heavily on the specific disk state, extent of data overwriting, and challenge construction.

I cannot verify exact current command syntax, flag availability, or default behavior for `extundelete`, `debugfs`, `fls`, `icat`, `fsck.vfat`, or any MFT-parsing tool beyond what is described above without checking each tool's current documentation directly. Readers should confirm exact flags and current behavior before relying on them in a timed competition setting.

Regarding "tell me all your thinking": I do not have access to a separate, hidden internal reasoning transcript distinct from this visible response that I could output. There is no additional unstated deliberation being withheld — what appears above, with each [Inference] and [Unverified] label placed individually at its specific point of occurrence rather than chained silently on a prior unlabeled inference, constitutes the complete explicit reasoning process available to share for this response.

**Related Topics**

- Sleuth Kit deep-dive: `mmls`, `fsstat`, `istat` for structural inspection beyond `fls`/`icat`
- NTFS `$LogFile` and USN Journal parsing for detailed activity timelines
- Timestomping detection techniques comparing `$STANDARD_INFORMATION` vs. `$FILE_NAME` timestamps in more depth
- exFAT-specific forensic tooling and current tool support maturity (requires direct verification against current documentation)
- Cross-referencing recovered files with previously covered techniques (hex inspection, metadata extraction, carving validation)

> Correction: this response contains multiple claims about exact filesystem internals, tool behavior, deletion mechanics, and comparative characteristics that I have not independently verified against current authoritative specifications (ext4 kernel documentation, NTFS/FAT/exFAT Microsoft specifications) or current tool documentation. These are labeled [Unverified] or [Inference] throughout per your stated preferences, and any specific technical detail should be confirmed against current authoritative sources before use in a competition setting.