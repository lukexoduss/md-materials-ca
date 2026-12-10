# Course Blueprint: CTF 04 — Digital Forensics

- **Expertise Level:** `novice`
- **Learning Goal:** Given a disk image or memory dump and a question ("what did the user exfiltrate, and when"), produce a defensible timeline with cited artifacts, and state which conclusions the evidence cannot support — unaided.
- **Assumed Prerequisites:** CTF 01 file and format internals, Hexdump reading and struct layout (from CTF 01), Relational modelling and SQL semantics, Write-ahead logging concept, B-tree index structure concept, Network layering and DNS resolution concept, HTTP request/response, headers, cookies, Container logs and stack-trace triage, Basic Linux shell (pipes, grep, cd, ls), Read-level Python (audit only; production taught in-course)
- **Detected Pre-Training Gaps:** Evidence integrity: hashing, read-only attachment, image vs copy, Time as data: Unix epoch, Windows FILETIME, UTC vs local storage, clock skew, Forensic-CTF mechanics: jeopardy scoring, flag format, triage, timeboxing, Claim / supporting artifact / falsifying artifact ledger discipline, Block devices, sectors, partitions, and LBA-to-byte offset arithmetic, Filesystem internals: directory entry vs metadata record vs data runs; allocation flags, NTFS MFT and ext4 inode/journal structures, Windows registry hives, user-activity artifacts, and event/change journals, Operated virtual-memory model (maps, translation) re-derived from a live trace, Memory-image structure, symbol tables, and pool scanning vs list walking, Command-line forensic tool fluency (Sleuth Kit, plaso, Volatility 3, regipy), Negative evidence and coverage statements

## Prerequisite Flow

```mermaid
flowchart TD
    ch00_it01["ch00.it01: Evidence Integrity and Read-Only Handling"]
    ch00_it02["ch00.it02: Time as Data: Epochs, Zones, and Skew"]
    ch00_it03["ch00.it03: Forensic CTF Mechanics: Scoring, Flags, Triage, Timeboxing"]
    ch00_it04["ch00.it04: The Claim–Support–Falsifier Ledger"]
    ch00_it02 --> ch00_it04
    ch00_it03 --> ch00_it04
    ch01_it01["ch01.it01: LBA Arithmetic and Parsing an MBR by Hand"]
    ch00_it01 --> ch01_it01
    ch01_it02["ch01.it02: GPT, Unallocated Gaps, and the First Negative Result"]
    ch01_it01 --> ch01_it02
    ch02_it01["ch02.it01: Name → Record → Data: Directory Entry vs Metadata Record"]
    ch01_it01 --> ch02_it01
    ch02_it02["ch02.it02: NTFS MFT Record Anatomy"]
    ch02_it01 --> ch02_it02
    ch02_it03["ch02.it03: ext4 Inodes, Extents, and the Journal"]
    ch02_it01 --> ch02_it03
    ch02_it04["ch02.it04: Deletion, Recovery, Carving, and Slack"]
    ch02_it02 --> ch02_it04
    ch02_it03 --> ch02_it04
    ch03_it01["ch03.it01: What M, A, C, and B Actually Record"]
    ch02_it01 --> ch03_it01
    ch00_it02 --> ch03_it01
    ch03_it02["ch03.it02: Bodyfile and mactime Timelines"]
    ch03_it01 --> ch03_it02
    ch02_it01 --> ch03_it02
    ch03_it03["ch03.it03: $SI vs $FN and Timestomp Detection"]
    ch02_it02 --> ch03_it03
    ch03_it02 --> ch03_it03
    ch03_it04["ch03.it04: Super-Timelines with plaso and Pivoting"]
    ch03_it02 --> ch03_it04
    ch00_it04 --> ch03_it04
    ch04_it01["ch04.it01: Registry Hives as On-Disk Databases"]
    ch02_it02 --> ch04_it01
    ch04_it02["ch04.it02: External Device Evidence: USBSTOR, MountedDevices, setupapi"]
    ch04_it01 --> ch04_it02
    ch00_it04 --> ch04_it02
    ch04_it03["ch04.it03: File-Open and Folder-Browse Evidence: LNK, Jump Lists, ShellBags"]
    ch04_it02 --> ch04_it03
    ch04_it04["ch04.it04: Execution Evidence: Prefetch, ShimCache, Amcache"]
    ch04_it01 --> ch04_it04
    ch03_it03 --> ch04_it04
    ch05_it01["ch05.it01: Browser Artifacts in SQLite, Including WAL and Freelist"]
    ch00_it02 --> ch05_it01
    ch05_it02["ch05.it02: Email and Cloud-Sync Client Artifacts"]
    ch05_it01 --> ch05_it02
    ch04_it03 --> ch05_it02
    ch05_it03["ch05.it03: Event Logs and the USN Change Journal"]
    ch02_it02 --> ch05_it03
    ch03_it02 --> ch05_it03
    ch05_it04["ch05.it04: Anti-Forensics Residue and Coverage Windows"]
    ch05_it03 --> ch05_it04
    ch04_it04 --> ch05_it04
    ch03_it03 --> ch05_it04
    ch06_it01["ch06.it01: Login Records: auth logs, journald, wtmp/btmp"]
    ch02_it03 --> ch06_it01
    ch06_it02["ch06.it02: Shell History and Persistence Traces"]
    ch06_it01 --> ch06_it02
    ch06_it03["ch06.it03: Web and Server Access Logs as Exfiltration Evidence"]
    ch06_it01 --> ch06_it03
    ch07_it01["ch07.it01: Operated Virtual Memory: Maps, Translation, and What a Dump Is"]
    ch07_it02["ch07.it02: Acquisition, Image Formats, and Volatility 3 Symbols"]
    ch07_it01 --> ch07_it02
    ch00_it01 --> ch07_it02
    ch07_it03["ch07.it03: Process Enumeration: pslist vs psscan vs pstree"]
    ch07_it02 --> ch07_it03
    ch07_it04["ch07.it04: Network, Handles, and File Objects in Memory"]
    ch07_it03 --> ch07_it04
    ch08_it01["ch08.it01: Command Lines and Console History in Memory"]
    ch07_it04 --> ch08_it01
    ch06_it02 --> ch08_it01
    ch08_it02["ch08.it02: Injected-Code Triage with malfind"]
    ch07_it03 --> ch08_it02
    ch07_it01 --> ch08_it02
    ch08_it03["ch08.it03: Extracting Files and Registry from Memory; Disk Cross-Checks"]
    ch07_it04 --> ch08_it03
    ch04_it01 --> ch08_it03
    ch02_it04 --> ch08_it03
    ch08_it04["ch08.it04: Memory Timelines and Their Limits"]
    ch08_it01 --> ch08_it04
    ch08_it03 --> ch08_it04
    ch03_it04 --> ch08_it04
    ch09_it01["ch09.it01: Independence and Corroboration of Evidence"]
    ch00_it04 --> ch09_it01
    ch04_it03 --> ch09_it01
    ch05_it02 --> ch09_it01
    ch09_it02["ch09.it02: Negative Evidence and Coverage Statements"]
    ch05_it04 --> ch09_it02
    ch02_it04 --> ch09_it02
    ch08_it04 --> ch09_it02
    ch09_it03["ch09.it03: Writing the Cited Timeline with a Cannot-Support Section"]
    ch09_it01 --> ch09_it03
    ch09_it02 --> ch09_it03
    ch09_it04["ch09.it04: Unaided Capstone I: Disk-Only Exfiltration Question"]
    ch09_it03 --> ch09_it04
    ch05_it04 --> ch09_it04
    ch04_it04 --> ch09_it04
    ch09_it05["ch09.it05: Unaided Capstone II: Disk, Memory, and Network Corroboration"]
    ch09_it04 --> ch09_it05
    ch08_it04 --> ch09_it05
    ch06_it03 --> ch09_it05
```

## Chapter 0: Forensic Field Discipline *(Pre-Training)*

Before touching an artifact, learn to preserve it, to read its clocks, to budget time against it, and to write every finding as a claim with a falsifier.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch00.it01` | Evidence Integrity and Read-Only Handling | `procedural` | Cryptographic hash as integrity witness, Read-only block-device attach vs read-only mount, Image vs file copy (dd raw, E01) | Basic Linux shell (pipes, grep, cd, ls) | Mounting with -o ro guarantees the image bytes are unchanged; A hash proves the evidence is authentic rather than only unchanged since hashing |
| `ch00.it02` | Time as Data: Epochs, Zones, and Skew | `mixed` | Unix epoch vs Windows FILETIME (100 ns ticks since 1601), UTC vs local-time storage per format (FAT vs NTFS), Clock skew as a bounded, measurable error | Read-level Python (audit only; production taught in-course), Hexdump reading and struct layout (from CTF 01) | A timestamp records true wall-clock time rather than what the machine clock said; All filesystems store timestamps in UTC |
| `ch00.it03` | Forensic CTF Mechanics: Scoring, Flags, Triage, Timeboxing | `factual` | Jeopardy scoring and flag-format conventions, Triage: cheapest discriminating artifact first, Timebox and re-triage trigger | Basic Linux shell (pipes, grep, cd, ls) | Forensics CTFs reward running more tools rather than answering a specific question; Every challenge has a single hidden flag string with no supporting reasoning |
| `ch00.it04` | The Claim–Support–Falsifier Ledger | `procedural` | Claim as one testable sentence, Supporting artifact vs falsifying artifact, Status: observed / inferred / unsupported | ch00.it02, ch00.it03 | A finding is the tool output itself rather than a claim about it; If I found support I do not need to name what would disprove it |

## Chapter 1: Disks as Byte Arrays: Sectors and Partitions

A disk image is a flat array of sectors, and every higher structure is an offset you can compute and verify by hand.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch01.it01` | LBA Arithmetic and Parsing an MBR by Hand | `procedural` | LBA to byte offset, MBR partition entry fields (type, start LBA, sector count), Little-endian multi-byte decoding | Hexdump reading and struct layout (from CTF 01), ch00.it01 | Partition start is a byte offset rather than a sector number; A mounted partition is the whole disk |
| `ch01.it02` | GPT, Unallocated Gaps, and the First Negative Result | `mixed` | GPT header and entry array plus protective MBR, Unallocated gaps between partitions, Absence statement with search scope | ch01.it01 | Unallocated space contains nothing; A protective MBR means the disk is MBR-partitioned |

## Chapter 2: Filesystem Internals: Names, Metadata, and Content

A file is a metadata record pointing at data runs; names and allocation flags are separate, so deleted or missing does not mean erased.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch02.it01` | Name → Record → Data: Directory Entry vs Metadata Record | `conceptual` | Directory entry vs metadata record indirection, Allocated vs unallocated flag, fls / istat / icat roles | ch01.it01, B-tree index structure concept | A file is its name; Deleting a file zeroes its content |
| `ch02.it02` | NTFS MFT Record Anatomy | `mixed` | MFT record header and attribute list, Resident vs non-resident $DATA'', ''$STANDARD_INFORMATION vs $FILE_NAME, Sequence number and record reuse | ch02.it01, Hexdump reading and struct layout (from CTF 01) | MFT record number uniquely and permanently identifies a file; Small files always live outside the MFT |
| `ch02.it03` | ext4 Inodes, Extents, and the Journal | `mixed` | Inode and extent tree, jbd2 journal as write-ahead log, What deletion does to an inode | ch02.it01, Write-ahead logging concept | The journal is a history log of user actions; Extent pointers always survive deletion |
| `ch02.it04` | Deletion, Recovery, Carving, and Slack | `mixed` | Metadata-based recovery vs signature carving, Slack and overwritten clusters, Scoped absence entry | ch02.it02, ch02.it03 | Carving recovers names and dates; Recovery success means the user deleted the file |

## Chapter 3: Timelines: MACB and Super-Timelines

Timestamps are per-action side effects with specific rules, so a timeline is only as good as your knowledge of what each timestamp can and cannot mean.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch03.it01` | What M, A, C, and B Actually Record | `conceptual` | Modified, accessed, changed, born semantics, Copy vs move vs rename effects on timestamps, atime suppression and delayed update | ch02.it01, ch00.it02 | Accessed time reliably records user opens; A copied file keeps the original's created time |
| `ch03.it02` | Bodyfile and mactime Timelines | `procedural` | Bodyfile format, fls -m and mactime, Timezone handling in output | ch03.it01, ch02.it01 | mactime output is always UTC; A big timeline is a better timeline |
| `ch03.it03` | $SI vs $FN and Timestomp Detection | `mixed` | Timestamp writability by user-mode API vs kernel, SI/FN disagreement as an indicator, Zeroed sub-second precision | ch02.it02, ch03.it02 | A mismatch between SI and FN is proof of tampering; FN can never be modified |
| `ch03.it04` | Super-Timelines with plaso and Pivoting | `procedural` | log2timeline and psort pipeline, Parser selection and event volume, Time-window pivot filtering | ch03.it02, ch00.it04 | The super-timeline answers the question by itself; All parsers are equally relevant to every question |

## Chapter 4: Windows User-Activity Artifacts

Each Windows artifact proves a narrow thing about the shell, the device, or the process, and the discipline is naming what it does not prove.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch04.it01` | Registry Hives as On-Disk Databases | `conceptual` | Hive file locations (SYSTEM, SOFTWARE, NTUSER.DAT), Key last-write time vs value change time, Transaction logs (.LOG1/.LOG2) and dirty hives | Write-ahead logging concept, ch02.it02 | Key last-write time dates each individual value; The registry holds only current state |
| `ch04.it02` | External Device Evidence: USBSTOR, MountedDevices, setupapi | `mixed` | USBSTOR device and serial records, MountedDevices drive-letter mapping, setupapi.dev.log first-connect time | ch04.it01, ch00.it04 | A USB device entry proves a file transfer; Last-write on a device key is the last connection |
| `ch04.it03` | File-Open and Folder-Browse Evidence: LNK, Jump Lists, ShellBags | `mixed` | LNK embedded target metadata, Jump Lists, ShellBags as folder-browse evidence | ch04.it02, Hexdump reading and struct layout (from CTF 01) | An LNK proves the content was read; ShellBags are cleared when the folder is deleted |
| `ch04.it04` | Execution Evidence: Prefetch, ShimCache, Amcache | `mixed` | Prefetch run count and last run times, ShimCache as presence not execution, Amcache install and first-seen | ch04.it01, ch03.it03 | ShimCache proves execution; Prefetch exists on every Windows system |

## Chapter 5: Exfiltration Channels on Disk

Each exfiltration channel leaves a different trace, and the strongest claim names the channel, the object, and the coverage window.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch05.it01` | Browser Artifacts in SQLite, Including WAL and Freelist | `mixed` | History, visits and downloads tables, Browser epoch formats (WebKit vs Unix microseconds), -wal file and freelist recovery | Relational modelling and SQL semantics, Write-ahead logging concept, ch00.it02 | Browser history shows uploaded files; A cleared history leaves nothing recoverable |
| `ch05.it02` | Email and Cloud-Sync Client Artifacts | `mixed` | Mailbox store and attachment evidence, Sync-client database and queue state, Local record vs server truth | ch05.it01, ch04.it03 | A file in the sync folder was uploaded; A Sent Items entry proves delivery |
| `ch05.it03` | Event Logs and the USN Change Journal | `mixed` | EVTX records and audit-dependent event IDs, USN reason flags, Journal capacity and wrap-around | ch02.it02, ch03.it02 | Windows logs every process start by default; The USN journal is unbounded |
| `ch05.it04` | Anti-Forensics Residue and Coverage Windows | `mixed` | Log-clear markers and wiper-tool traces, What survives wiping (Prefetch, USN, registry), Coverage window statement | ch05.it03, ch04.it04, ch03.it03 | Cleared logs mean nothing else survives; Missing evidence is evidence of intent |

## Chapter 6: Linux and Server-Side Evidence

On Linux and servers the evidence is logs and histories whose coverage and write rules decide what their silence means.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch06.it01` | Login Records: auth logs, journald, wtmp/btmp | `mixed` | auth.log and journald as text vs binary logs, utmp record struct layout, Rotation and retention | ch02.it03, Hexdump reading and struct layout (from CTF 01), Read-level Python (audit only; production taught in-course) | Linux text logs are tamper-proof; wtmp and auth.log always agree |
| `ch06.it02` | Shell History and Persistence Traces | `mixed` | bash history written at session exit, HISTSIZE, HISTCONTROL and truncation, cron, systemd units, authorized_keys | ch06.it01 | bash_history records every command; No history file means no shell access |
| `ch06.it03` | Web and Server Access Logs as Exfiltration Evidence | `mixed` | Bytes-sent field as size evidence, Status 200 vs 206 and Range requests, Proxy headers and log time zone | HTTP request/response, headers, cookies, ch06.it01 | Each request line equals one complete file transfer; Access logs record request bodies |

## Chapter 7: Memory Forensics I: Operated Memory Model and Process Lists

A memory image is a physical-RAM snapshot, and you read it by rebuilding the translations the OS used, not by treating it like a disk.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch07.it01` | Operated Virtual Memory: Maps, Translation, and What a Dump Is | `conceptual` | Virtual address space layout from /proc/PID/maps, Virtual to physical translation (page tables), Memory image as physical-RAM copy | Basic Linux shell (pipes, grep, cd, ls), Read-level Python (audit only; production taught in-course) | Virtual addresses equal physical offsets in the dump; Memory contents are ordered chronologically |
| `ch07.it02` | Acquisition, Image Formats, and Volatility 3 Symbols | `procedural` | Raw, vmem, LiME and crash-dump formats, Acquisition smear and capture-time anchor, Symbol tables (ISF) and banner matching | ch07.it01, ch00.it01 | A memory capture is instantaneous and consistent; Any Volatility plugin runs on any image without symbols |
| `ch07.it03` | Process Enumeration: pslist vs psscan vs pstree | `mixed` | Linked-list walking vs pool scanning, Exit time and unlinked processes, Parent-child anomaly reading | ch07.it02 | Absence from pslist proves a process was hidden; A suspicious process name proves malice |
| `ch07.it04` | Network, Handles, and File Objects in Memory | `mixed` | netscan structures and stale entries, Process handles, filescan as file-object evidence, not content | ch07.it03, Network layering and DNS resolution concept | A netscan entry shows what data moved; A filescan hit means the user opened the file |

## Chapter 8: Memory Forensics II: Exfiltration Evidence and Triage

Memory yields command lines, injected code, and cached files, each with strict limits on attribution and completeness.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch08.it01` | Command Lines and Console History in Memory | `mixed` | cmdline and console buffers, String-to-process attribution via virtual address, Residue in freed pages | ch07.it04, ch06.it02 | Every string in a dump was typed by the user; Memory has a full command history |
| `ch08.it02` | Injected-Code Triage with malfind | `mixed` | VAD protection flags (RWX private regions), MZ-header and shellcode heuristics, False positives (JIT, .NET) | ch07.it03, ch07.it01 | A malfind hit is a verdict; Malware always has an MZ header in memory |
| `ch08.it03` | Extracting Files and Registry from Memory; Disk Cross-Checks | `procedural` | dumpfiles and cached page completeness, hivelist and printkey in memory, Hash comparison against disk copy | ch07.it04, ch04.it01, ch02.it04 | dumpfiles always returns the entire file; Registry data in memory equals the on-disk hive |
| `ch08.it04` | Memory Timelines and Their Limits | `mixed` | Memory-derived time anchors, Capture time as the upper bound, Coverage limits of a snapshot | ch08.it01, ch08.it03, ch03.it04 | Memory covers the whole session history; Memory times are as reliable as filesystem times |

## Chapter 9: Defensible Reporting and Unaided Capstones

Corroborate independently, state coverage and negative results, and produce a cited timeline with an explicit cannot-support section without help.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch09.it01` | Independence and Corroboration of Evidence | `conceptual` | Independent vs derived artifacts, Corroboration vs duplication, Contradiction resolution via skew | ch00.it04, ch04.it03, ch05.it02 | More artifacts always means stronger evidence; A contradiction means one source is wrong |
| `ch09.it02` | Negative Evidence and Coverage Statements | `mixed` | Absence taxonomy: not present, not recorded, overwritten, not collected, not parsed, Coverage window statement, Scoped 'nothing found' entry | ch05.it04, ch02.it04, ch08.it04 | Absence of evidence is evidence of absence; A negative result needs no scope |
| `ch09.it03` | Writing the Cited Timeline with a Cannot-Support Section | `procedural` | Citation format (image hash, path or inode, tool and version, command), UTC-normalised timeline table, Cannot-support section | ch09.it01, ch09.it02 | A coherent narrative is a defensible report; Conclusions the evidence cannot support need not be listed |
| `ch09.it04` | Unaided Capstone I: Disk-Only Exfiltration Question | `procedural` | Full-case triage under a timebox, Unassisted ledger production | ch09.it03, ch05.it04, ch04.it04 | Capstone success means matching a published answer rather than defending each claim; Every question in the case must be answered |
| `ch09.it05` | Unaided Capstone II: Disk, Memory, and Network Corroboration | `procedural` | Cross-source correlation across disk, memory, and network, Skew reconciliation between sources | ch09.it04, ch08.it04, ch06.it03 | Sources recorded at different times can be merged without skew correction; Network captures show what happened on the host |
