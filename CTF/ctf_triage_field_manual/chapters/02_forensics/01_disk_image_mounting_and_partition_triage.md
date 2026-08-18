## Disk Image Mounting and Partition Triage

### Why Mounting Strategy Is the First Fork in Any Disk Challenge

A disk image is a container, not a file — the actual evidence lives inside a filesystem that must first be located, understood, and mounted (or parsed) correctly before any file-level analysis is possible. Getting this step wrong (guessing the wrong offset, misidentifying the filesystem, or mounting read-write and corrupting metadata) can cost significant time or destroy evidence integrity. This is the mandatory first fork before any forensics deep-dive.

### Core Identification Steps

1. Identify the image format itself (raw/dd, E01/EWF, VMDK, VHD, qcow2) before assuming raw.
2. Enumerate partitions and their offsets — never assume a single-partition layout.
3. Identify each partition's filesystem type independently; a multi-partition image can mix filesystem types.
4. Always mount read-only first; write access is only for controlled, deliberate modification, never default.
5. If standard mounting fails, check for an unusual/corrupted partition table before assuming the image itself is bad.

### Tool-and-Command Cheatsheet

```
# Identify image format and basic info
file disk.img
qemu-img info disk.img              # for qcow2/vmdk/vhd formats

# Enumerate partition table and offsets
fdisk -l disk.img
mmls disk.img                        # Sleuth Kit - works on raw and many formats
parted disk.img print

# Convert E01/EWF to raw if needed
ewfinfo disk.img.E01
ewfmount disk.img.E01 /mnt/ewf/      # exposes raw .dd inside mountpoint

# Calculate mount offset from mmls/fdisk sector output
# offset = start_sector * sector_size (usually 512)
echo $((start_sector * 512))

# Mount read-only at calculated offset
mkdir /mnt/evidence
mount -o ro,loop,offset=<calculated_offset> disk.img /mnt/evidence

# Alternative: let the OS handle multi-partition raw images automatically
losetup -Pf disk.img                 # creates /dev/loopXpN partition devices
mount -o ro /dev/loop0p1 /mnt/evidence

# Filesystem-specific identification if mount fails
blkid disk.img
fsstat -o <offset> disk.img          # Sleuth Kit filesystem details
```

### Branching Decision Tree

```mermaid
flowchart TD
    A[Run file/qemu-img on disk image] --> B{Raw/dd format or container format E01/VMDK/qcow2?}
    B -- Container format --> C[Convert or mount via format-specific tool - ewfmount/qemu-nbd]
    B -- Raw/dd --> D[Run mmls or fdisk -l to enumerate partitions]
    C --> D
    D --> E{Partition table readable?}
    E -- Yes --> F[Calculate offsets per partition]
    E -- No --> G[Suspect corrupted/missing partition table - try fsstat scan for filesystem signatures directly]
    F --> H{Multiple partitions found?}
    H -- Yes --> I[Identify filesystem type per partition independently]
    H -- No --> J[Identify single filesystem type]
    I --> K[Mount each read-only at correct offset]
    J --> K
    G --> L{Filesystem signature found via direct scan?}
    L -- Yes --> M[Mount directly at found offset, bypass partition table]
    L -- No --> N[Treat as unallocated/raw blob - pivot to file carving instead of mounting]
    K --> O[Proceed to file-level triage within mounted filesystem]
    M --> O
```

### Investigative Question Order

1. Is this a raw disk image, or a container format that needs conversion/format-specific mounting first?
2. Does the partition table parse cleanly, or is it corrupted/absent?
3. How many partitions exist, and does each need independent filesystem identification?
4. What is the exact byte offset for the partition I need to mount, and have I calculated it correctly (sector count × sector size)?
5. Am I mounting read-only, and have I confirmed that before executing the mount command?

### Common Red Herrings and Misdiagnosis Traps

- Assuming a single-partition layout and missing additional partitions containing the actual evidence (a small "boot" or "recovery" partition sometimes holds the flag, not the main OS partition).
- Mounting read-write by default, risking journal replay or metadata changes that can alter timestamps relevant to a forensic timeline challenge.
- Miscalculating the mount offset by forgetting sector size can be 512 or 4096 bytes depending on the image, silently mounting at the wrong location.
- Assuming a failed mount means a corrupted or fake image, when the actual issue is an unsupported/exotic filesystem type that just needs a different driver or tool.
- Treating unallocated space or slack space as empty and skipping it — deleted files and hidden data frequently live outside the active partition boundaries and require carving, not mounting, to recover.

### Getting Unstuck Checklist

- If `mount` fails outright, run `fsstat` or `blkid` directly on the calculated offset to check if the filesystem type was misidentified.
- If the partition table looks corrupted, scan the raw image for known filesystem superblock signatures at common offsets rather than assuming total data loss.
- Check unallocated space and any gaps between partitions with a carving tool (`binwalk`, `foremost`) independently of the mounted filesystem — evidence is sometimes deliberately placed outside any active partition.
- If sector size is ambiguous, test both 512 and 4096 byte assumptions for the offset calculation rather than assuming the common default.
- For container formats without a mounting tool available, extract to raw with `qemu-img convert` as a fallback before attempting offset-based mounting.

**Related Topics**
- File Carving From Unallocated and Slack Space
- Filesystem-Specific Metadata Analysis (NTFS $MFT, ext4 Journals)
- Deleted File Recovery via Filesystem Journal Parsing
- E01/EWF Evidence Container Handling and Chain-of-Custody Notes
- Timeline Reconstruction From Filesystem Timestamps