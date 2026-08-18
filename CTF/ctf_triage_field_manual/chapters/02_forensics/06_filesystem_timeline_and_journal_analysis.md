## Filesystem Timeline and Journal Analysis

### Overview

Timeline and journal challenges test the ability to reconstruct *what happened, when* from filesystem metadata rather than file contents — MAC(B) timestamps, journal replay records, and deleted-entry remnants. The flag is rarely inside a file's data; it's usually reconstructed from timestamp ordering, a filename recovered from an unallocated inode, or a value that only appears in a journal transaction log before it was overwritten.

### File/Artifact Identification

**Key Points**
- Identification here is less "what magic bytes" and more "what filesystem am I looking at, and does it carry a journal."
- Confirm filesystem type before choosing tooling — journal formats differ completely between ext4, NTFS, and HFS+/APFS.

**Signature / structural identifiers**

| Filesystem | Signature / Offset | Journal Mechanism | Key Artifact |
|---|---|---|---|
| ext4 | Superblock magic `0xEF53` at offset 1080 (0x438) | `jbd2` journal (usually inode 8) | `debugfs`, journal blocks |
| NTFS | `NTFS    ` at boot sector offset 3 | `$LogFile`, `$UsnJrnl` | MFT (`$MFT`), USN journal |
| HFS+/APFS | `H+`/`HX` signature in volume header | Journal header in catalog file | HFS+ catalog B-tree |
| FAT32 | `FAT32   ` in boot sector | none (no journal) | FAT table, directory entries only |

**Command cheatsheet**
```bash
file disk.img
fsstat disk.img                 # Sleuth Kit: filesystem type + summary stats
mmls disk.img                   # partition table, offsets for fsstat/fls
blkid disk.img                  # quick fs type guess
```

### Decision Tree

```mermaid
flowchart TD
    A[Disk/partition image provided] --> B[mmls to find partition offsets]
    B --> C{fsstat identifies filesystem type}
    C -- ext2/3/4 --> D{Journal present? jbd2 inode 8 non-empty}
    C -- NTFS --> E{$LogFile or $UsnJrnl present and non-empty?}
    C -- FAT/exFAT --> F[No journal: rely on directory entries + slack space only]
    C -- HFS+/APFS --> G[Extract journal header, replay pending transactions]

    D -- Yes --> H[Extract journal blocks with debugfs/jls]
    D -- No/wiped --> I[Fall back to inode table scan for deleted entries]

    E -- Yes --> J[Parse with MFTECmd / LogFileParser / analyzeMFT]
    E -- No --> K[MFT-only: reconstruct from $MFT records + $STANDARD_INFORMATION vs $FILE_NAME timestamps]

    H --> L{Journal shows transaction referencing target file?}
    L -- Yes --> M[Extract pre-deletion metadata/content from journal blocks]
    L -- No --> I

    J --> N{Timestamps show anti-forensic tampering? STD_INFO vs FILE_NAME mismatch}
    N -- Yes --> O[Trust FILE_NAME timestamps: harder to forge, updated only on rename/create]
    N -- No --> P[Build chronological timeline: mactime/plaso]

    I --> P
    K --> P
    M --> P
    O --> P
    G --> P
```

### Investigative Question Sequence

1. **What filesystem, and does it journal at all?** — FAT has no journal; ext4/NTFS/HFS+ do. This alone determines your toolchain branch.
2. **Is the journal populated or empty/wrapped?** — Journals are circular buffers; a busy system may have already overwritten the transaction you need.
3. **Do the four MAC(B) timestamps for the file of interest agree with each other?** — Modify time older than Create time, or Access time in the future, signals tampering or timestomping.
5. **For NTFS: does `$STANDARD_INFORMATION` disagree with `$FILE_NAME` timestamps?** — `$FILE_NAME` is updated far less often and by fewer tools, making it a reliable tamper-detection baseline.
6. **Does the deleted/renamed entry still have a resident inode, or has the inode been reallocated?** — Determines whether direct recovery or a carving fallback is needed.
7. **Does building a full system timeline reveal a burst of activity (mass timestamp changes) around a suspicious event?** — Timestomping tools often modify a batch of files identically, which stands out in a sorted timeline.

### Tool-and-Command Cheatsheet

**Key Points**

*Sleuth Kit fundamentals*
```bash
mmls disk.img                                  # list partitions + byte offsets
fsstat -o <sector_offset> disk.img             # filesystem details
fls -o <sector_offset> -r -m / disk.img > bodyfile.txt   # recursive listing, mactime body format
mactime -b bodyfile.txt -d > timeline.csv      # build sorted CSV timeline
icat -o <sector_offset> disk.img <inode> > recovered_file   # recover file by inode number
istat -o <sector_offset> disk.img <inode>      # inspect all timestamps for one inode
```

*ext4 journal (jbd2)*
```bash
debugfs -R "stats" disk.img                    # confirm journal inode/size
debugfs -R "logdump -a" disk.img > journal_dump.txt   # dump all journal transactions
extundelete disk.img --restore-all             # recover deleted files via journal+inode scan
photorec disk.img                              # signature-based carving fallback for ext
```

*NTFS journal and MFT*
```bash
# MFTECmd (Eric Zimmerman tools) - parse $MFT into CSV
MFTECmd.exe -f '$MFT' --csv out/

# Parse $LogFile (NTFS transaction log)
LogFileParser.exe -f '$LogFile' --csv out/

# Parse $UsnJrnl (change journal - file/rename/delete events)
MFTECmd.exe -f '$J' --csv out/

# analyzeMFT (cross-platform Python alternative)
python3 analyzeMFT.py -f '$MFT' -o mft_timeline.csv

# icat-style extraction from Sleuth Kit for NTFS
icat -o <offset> disk.img <mft_record_number> > recovered_file
```

*Timeline aggregation across sources*
```bash
log2timeline.py plaso.dump disk.img            # plaso: ingest filesystem + registry + logs
psort.py -o l2tcsv -w timeline.csv plaso.dump  # export unified super-timeline
```

### Timestomping Detection Branch

**Key Points**
- **Timestomping** = deliberately altering MAC(B) timestamps (commonly via `touch -t`, PowerShell `Set-ItemProperty`, or dedicated anti-forensic tools) to hide the true creation/modification time of a file.
- The core detection principle: compare timestamp sources that are updated by *different mechanisms*, because tampering tools rarely patch all of them consistently.

```mermaid
flowchart TD
    A[Suspect file identified] --> B{NTFS: STD_INFO vs FILE_NAME timestamps}
    B -- Match --> C[Likely untouched]
    B -- Mismatch --> D[Timestomping likely: trust FILE_NAME as baseline]
    A --> E{ext4: crtime vs mtime vs ctime}
    E -- ctime newer than mtime unexpectedly --> F[Metadata changed without content change: possible tamper]
    E -- All consistent with narrative --> G[Likely untouched]
    D --> H[Cross-check $UsnJrnl / $LogFile for the true original timestamp event]
    F --> I[Cross-check journal/backup superblock for original timestamp]
```

```bash
# ext4: view crtime (creation), atime, mtime, ctime together
stat filename
debugfs -R "stat <inode>" disk.img

# NTFS: compare both timestamp attributes for one MFT record
MFTECmd.exe -f '$MFT' --csv out/ --de <entry_number>   # dumps both $SI and $FN timestamps
```

### Deleted File / Slack Space Recovery Branch

```mermaid
flowchart TD
    A[File known deleted, name given] --> B{fls shows entry marked deleted with valid inode?}
    B -- Yes, inode intact --> C[icat directly by inode number]
    B -- Inode reallocated/zeroed --> D{Journal still has old block pointers?}
    D -- Yes --> E[Recover via debugfs logdump / extundelete]
    D -- No --> F[Fall back to signature-based carving: photorec/scalpel/foremost]
    B -- No fls entry at all, name unknown --> G[Search unallocated space directly: strings + grep, or full carve]
```

```bash
fls -o <offset> -rd disk.img                   # list ONLY deleted entries recursively
blkls -o <offset> disk.img > unallocated.raw   # extract all unallocated blocks
strings unallocated.raw | grep -i "flag{"      # brute grep for flag pattern in slack
foremost -i unallocated.raw -o carved/
```

### Common Red Herrings, Dead Ends, Misdiagnosis Traps

- **Trusting a single timestamp field**: relying only on `mtime` (shown by default `ls -l`) misses timestomping entirely — always pull all four MAC(B)/crtime values before drawing conclusions.
- **Assuming journal = guaranteed recovery**: journals are circular and finite; a busy or long-running system image may have already wrapped past the transaction you need. Don't spend excessive time on `debugfs logdump` if the journal is clearly small relative to disk activity.
- **Confusing `$MFT` deletion with data destruction**: on NTFS, marking a file deleted only flips a flag and frees the MFT record for reuse — the data clusters (and sometimes the MFT record itself, if not yet reallocated) are frequently still fully recoverable.
- **Timezone confusion**: `mactime` and various parsers default to different timezone assumptions (UTC vs local); a timeline that "doesn't add up" is often a timezone mismatch rather than a genuinely anomalous event — always normalize to one timezone before analysis.
- **Ignoring `$LogFile`/`$UsnJrnl` in favor of `$MFT` alone**: `$MFT` shows the *current* state; the transaction logs show *history*, including events for since-deleted files — skipping them misses the actual narrative the challenge wants reconstructed.
- **Chasing every timestamp anomaly as significant**: system updates, antivirus scans, and backup software legitimately touch large batches of files — a mass timestamp change isn't automatically the "attacker" event; correlate with other evidence before concluding tampering.

### Getting Unstuck Checklist

- Rebuild the full-disk timeline (`mactime`/`plaso`) even if you think you only need one file — surrounding events often reveal the antecedent action (e.g., what tool created the timestomped file).
- If NTFS `$MFT` parsing looks incomplete, check for a `$MFT` mirror (`$MFTMirr`) as a fallback source of records.
- Explicitly diff `$STANDARD_INFORMATION` against `$FILE_NAME` timestamps for every suspect file, not just the primary target — mismatches on adjacent files can reveal the tampering tool's blast radius.
- If a target inode looks empty/zeroed, don't stop — check the journal for a stale copy of that block before falling back to full-disk carving.
- Re-run `fls` with the deleted-only flag (`-d`) separately from a full listing; deleted entries can be visually buried in a large directory listing otherwise.
- Verify partition offset math with `mmls` before any Sleuth Kit command — a wrong `-o` offset silently returns garbage or empty results rather than an obvious error.
- If timestamps seem internally consistent but contextually implausible (e.g., file "created" before the OS install date), suspect a bulk/scripted timestomp and search for the tool's default epoch or pattern.

**Related Topics**
- Forensics — Disk Image Analysis and Partition Recovery
- Forensics — Memory Dump (RAM) Analysis
- Forensics — Windows Registry Forensics
- Forensics — Log File Analysis and Event Correlation
- Forensics — Anti-Forensic Technique Detection (wiping, timestomping, log clearing)
- OSINT — Metadata Forensics (cross-reference with file-level timestamp analysis)