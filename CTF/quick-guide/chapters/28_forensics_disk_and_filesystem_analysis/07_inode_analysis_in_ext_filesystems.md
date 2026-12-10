## Inode Analysis in ext Filesystems

### Underlying Concept

In ext2/ext3/ext4, an **inode** (index node) is the metadata structure describing a file or directory. Unlike NTFS's MFT (a single monolithic table), ext filesystems distribute inodes across **block groups**, each with its own inode table, inode bitmap, and block bitmap. This is a design difference rooted in Unix filesystem philosophy: separate the *name* of a file (stored in a directory entry) from its *metadata and data* (stored in the inode).

An inode does **not** store the filename. It stores:

- File type and permissions (mode bits)
- UID/GID (owner, group)
- Size in bytes
- Timestamps: **atime** (access), **mtime** (modify), **ctime** (inode/metadata change — not "creation" despite the name), and in ext4, **crtime** (creation time, if the filesystem has extended attributes enabled)
- Link count (number of directory entries pointing to this inode)
- Pointers to data blocks — in ext2/3 via direct/indirect/double-indirect/triple-indirect block pointers; in ext4 typically via **extents** (contiguous block ranges), which is more efficient for large files

The mapping from filename to inode happens in the **directory entry** (a directory is itself a special file whose data blocks contain a list of `(inode_number, filename)` pairs). This separation is why multiple filenames (hard links) can point to the same inode, and why deleting a file just decrements the link count rather than necessarily erasing data immediately.

### Why This Matters for CTF Forensics

Challenges built on ext filesystems test whether you understand that on Linux:

- Filenames are not part of file identity — the inode number is.
- Deletion semantics differ fundamentally from NTFS: unlinking a name doesn't delete data until link count hits zero *and* no process holds the file open.
- Deleted-but-still-open files can be recovered from `/proc/<pid>/fd/` on a live system, or via inode/block carving on an image.
- Timestamp semantics (atime/mtime/ctime/crtime) are commonly confused, and challenges exploit that confusion deliberately.

### Recognizing the Challenge

Likely an ext-inode challenge when:

- You're given a `.img`, `.dd`, or `.raw` file and `file` or `mmls` identifies an ext2/3/4 partition.
- The prompt references "someone deleted a file," "recover the original file," or "find out what really happened to this file."
- You're asked to explain discrepancies between file metadata and its apparent history.
- The challenge involves a live-mounted Linux system snapshot or a memory dump referencing open file descriptors.

### Tools and Technique

**Partition and filesystem identification:**

```bash
mmls disk.dd
```
Lists partition table entries with starting sector offsets — needed before pointing any ext-aware tool at the image.

```bash
fsstat -o <offset> disk.dd
```
`fsstat` (Sleuth Kit) prints filesystem-level superblock details: block size, inode count, inode size, block group layout. This confirms ext2 vs ext3 vs ext4 and gives you the numbers needed for manual inode math if required.

**Listing inodes and file entries:**

```bash
fls -o <offset> -r -p disk.dd
```
- `-r` — recurse into subdirectories
- `-p` — show full path instead of just filename
This produces a listing with inode numbers next to each file, including deleted entries (marked, typically with a `*` prefix in Sleuth Kit output) where the directory entry still exists but the inode has been unlinked.

**Inspecting a specific inode:**

```bash
istat -o <offset> disk.dd <inode_number>
```
`istat` dumps full inode metadata: mode, UID/GID, size, all four timestamp fields (where available), link count, and the block pointers or extent list. This is the primary tool for direct inode inspection — the ext equivalent of parsing an individual MFT record.

**Recovering file content from an inode:**

```bash
icat -o <offset> disk.dd <inode_number> > recovered_file
```
`icat` reads the data blocks referenced by the inode and writes them out. If the inode's block pointers/extents are still intact (not yet overwritten by a new allocation), this recovers file content even after deletion — because unlinking only removes the directory entry and decrements the link count; the inode's data block pointers can persist until the inode itself is reallocated.

**Timeline construction:**

```bash
fls -o <offset> -r -m / disk.dd > bodyfile.txt
mactime -b bodyfile.txt -d > timeline.csv
```
Same workflow pattern as NTFS: bodyfile format, then `mactime` for a sorted, human-readable timeline across all four timestamp types where present.

**Live system recovery (deleted-but-open files):**

```bash
ls -la /proc/<pid>/fd/
cat /proc/<pid>/fd/<fd_number> > recovered_file
```
On a live or memory-imaged system, a process holding an unlinked file open still has a valid file descriptor referencing the inode. Reading through `/proc/<pid>/fd/<n>` accesses the data directly, since the kernel keeps the inode allocated as long as any open file descriptor references it, regardless of link count.

### Why It Works at a Low Level

- **Unlink vs delete**: `unlink()` removes a directory entry and decrements the inode's link count. The inode and its data blocks are only freed (marked available in the inode bitmap and block bitmap) when the link count reaches zero *and* no open file descriptors remain. [Inference] This means forensic recovery windows on ext filesystems depend heavily on whether a process still had the file open at capture time — a distinction that doesn't have a direct NTFS parallel. This is a reasoned consequence of documented Unix filesystem semantics, not something I can independently verify for a specific challenge's disk image without inspecting it directly.
- **Bitmap-based allocation**: ext filesystems track free/used inodes and blocks via bitmaps rather than flags embedded in each record (as NTFS does with allocated/deleted flags in the MFT header). Recovery tools check whether an inode's bitmap bit is cleared but its metadata is still readable — the classic "orphaned inode" recovery scenario.
- **ctime is not creation time**: this is a frequent point of confusion in challenge design. `ctime` updates on *any* metadata change (permission change, rename, link count change) — not just content modification. [Unverified] Whether a specific challenge author used `ctime` correctly or intentionally mislabeled it in the prompt to test your understanding cannot be determined without seeing that challenge's actual text.
- **crtime availability**: true creation time (`crtime`) is only present in ext4 with the appropriate inode extensions, and even then, not all tools surface it by default. `istat` on ext4 will show it if present; `debugfs` can also query it directly.

### Worked Example Pattern

1. Run `mmls` to find the ext partition offset; confirm filesystem type with `fsstat`.
2. Run `fls -o <offset> -r -p disk.dd` and grep for the filename mentioned in the challenge, or for deleted-entry markers if searching broadly.
3. Note the inode number next to the target entry.
4. Run `istat -o <offset> disk.dd <inode>` to inspect full metadata — check link count (0 or low values suggest deletion), timestamps, and block/extent pointers.
5. If block pointers are non-zero, attempt recovery: `icat -o <offset> disk.dd <inode> > recovered`.
6. Run `file recovered` and inspect content/hexdump to confirm successful recovery before assuming the flag is inside.
7. If block pointers are zeroed (common after inode reuse), content is likely unrecoverable via `icat` alone; consider block-level carving (`photorec`, `scalpel`) as a fallback, understood as a different recovery mechanism (pattern-matching on raw disk blocks rather than following inode metadata).

**Example**

```
istat -o 2048 disk.dd 145823
```
Output excerpt:
```
Inode: 145823
Allocated
Group: 4
Link count: 0
uid / gid: 1000 / 1000
Mode: rrw-r--r--
size: 44
...
Direct Blocks:
21983
```
A link count of `0` with an allocated inode and intact block pointer is a strong indicator this is a just-deleted file whose data has not yet been overwritten — `icat` against block `21983` (or inode `145823` directly) should recover the 44-byte content.

### ext Inode vs Directory Entry Relationship (svg_diagram)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 300">
\<style\>
  text { font-family: monospace; font-size: 13px; fill: #222; }
  .title { font-size: 15px; font-weight: bold; }
  .box { fill: #eef3fb; stroke: #35507a; stroke-width: 1.5; }
  .attr { fill: #fff7e6; stroke: #b8860b; stroke-width: 1; }
  .arrow { stroke: #444; stroke-width: 1.5; fill: none; marker-end: url(#arrow); }
\</style\>
<text x="20" y="25" class="title">ext Inode vs Directory Entry (svg_diagram)</text>

<rect x="30" y="55" width="280" height="90" class="box" rx="6" />
<text x="45" y="80" font-weight="bold">Directory Data Block</text>
<text x="45" y="100">inode 145823 -&gt; "notes.txt"</text>
<text x="45" y="120">inode 145823 -&gt; "notes_hardlink.txt"</text>

<path d="M310,80 Q400,80 400,110" class="arrow" />
<path d="M310,120 Q400,120 400,140" class="arrow" />

<rect x="410" y="60" width="280" height="140" class="attr" rx="6" />
<text x="425" y="85" font-weight="bold">Inode 145823</text>
<text x="425" y="105">Link count: 2</text>
<text x="425" y="122">Size, mode, uid/gid</text>
<text x="425" y="139">atime / mtime / ctime / crtime</text>
<text x="425" y="156">Block pointers or extents</text>
<text x="425" y="180">--&gt; points to actual data blocks</text>
</svg>

### Deleted File Recovery Decision Flow

```mermaid
flowchart TD
    A[Locate inode via fls / directory entry] --> B[Run istat on inode]
    B --> C{Link count 0 and inode still allocated?}
    C -->|Yes| D{Block pointers / extents non-zero?}
    C -->|No, inode reused or bitmap cleared| H["Metadata likely gone - consider carving [Inference]"]
    D -->|Yes| E[icat inode to extract data]
    D -->|No, zeroed| H
    E --> F[Verify recovered content with file/hexdump]
    F --> G[Confirm before treating as solved]
```

**Related Topics**

- ext4 extents vs classic block pointer trees (indirect/double-indirect/triple-indirect)
- Journal analysis (`jbd2` / ext3-ext4 journal) for reconstructing recent filesystem operations
- Block-level carving with `photorec` / `scalpel` when inode metadata is unrecoverable
- `debugfs` for interactive low-level ext filesystem inspection and manual inode/block exploration
- `/proc/<pid>/fd/` and `/proc/<pid>/maps` analysis in live-system or memory-forensics contexts
- Sparse files and hole-punching effects on block pointer interpretation

I cannot verify how any specific CTF challenge's disk image was constructed, what tooling or timestamp behavior its author intended, or whether any particular recovery command will succeed against it — all tool behavior and recovery outcomes described above depend on the actual state of the target image and are not guaranteed.