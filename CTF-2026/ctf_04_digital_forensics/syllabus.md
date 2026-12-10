## Table of Contents: CTF 04 — Digital Forensics

### Forensic Field Discipline

- Evidence Integrity and Read-Only Handling
- Time as Data: Epochs, Zones, and Skew
- Forensic CTF Mechanics: Scoring, Flags, Triage, Timeboxing
- The Claim–Support–Falsifier Ledger

### Disks as Byte Arrays: Sectors and Partitions

- LBA Arithmetic and Parsing an MBR by Hand
- GPT, Unallocated Gaps, and the First Negative Result

### Filesystem Internals: Names, Metadata, and Content

- Name → Record → Data: Directory Entry vs Metadata Record
- NTFS MFT Record Anatomy
- ext4 Inodes, Extents, and the Journal
- Deletion, Recovery, Carving, and Slack

### Timelines: MACB and Super-Timelines

- What M, A, C, and B Actually Record
- Bodyfile and mactime Timelines
- $SI vs $FN and Timestomp Detection
- Super-Timelines with plaso and Pivoting

### Windows User-Activity Artifacts

- Registry Hives as On-Disk Databases
- External Device Evidence: USBSTOR, MountedDevices, setupapi
- File-Open and Folder-Browse Evidence: LNK, Jump Lists, ShellBags
- Execution Evidence: Prefetch, ShimCache, Amcache

### Exfiltration Channels on Disk

- Browser Artifacts in SQLite, Including WAL and Freelist
- Email and Cloud-Sync Client Artifacts
- Event Logs and the USN Change Journal
- Anti-Forensics Residue and Coverage Windows

### Linux and Server-Side Evidence

- Login Records: auth logs, journald, wtmp/btmp
- Shell History and Persistence Traces
- Web and Server Access Logs as Exfiltration Evidence

### Memory Forensics I: Operated Memory Model and Process Lists

- Operated Virtual Memory: Maps, Translation, and What a Dump Is
- Acquisition, Image Formats, and Volatility 3 Symbols
- Process Enumeration: pslist vs psscan vs pstree
- Network, Handles, and File Objects in Memory

### Memory Forensics II: Exfiltration Evidence and Triage

- Command Lines and Console History in Memory
- Injected-Code Triage with malfind
- Extracting Files and Registry from Memory; Disk Cross-Checks
- Memory Timelines and Their Limits

### Defensible Reporting and Unaided Capstones

- Independence and Corroboration of Evidence
- Negative Evidence and Coverage Statements
- Writing the Cited Timeline with a Cannot-Support Section
- Unaided Capstone I: Disk-Only Exfiltration Question
- Unaided Capstone II: Disk, Memory, and Network Corroboration
