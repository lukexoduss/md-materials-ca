## Partition Table Analysis: MBR, GPT

[Unverified] This entire response contains technical claims about disk partitioning standards that I cannot independently verify against primary specification documents within this conversation. Standard technical claims below are labeled per-item, but per your stated preference, the overall output should be treated as unverified unless independently checked against authoritative sources (e.g., the UEFI Specification for GPT, or Microsoft/Intel documentation for MBR).

### Underlying Concept

A partition table describes how a physical or virtual disk is divided into logical sections (partitions), each of which typically hosts a filesystem. Two schemes dominate: the legacy **Master Boot Record (MBR)** and the modern **GUID Partition Table (GPT)**.

**MBR** occupies the first 512 bytes (sector 0) of a disk. [Inference] This structure is widely documented as consisting of: a boot code region (446 bytes), a partition table (64 bytes, four 16-byte entries), and a 2-byte boot signature (`0x55AA`). I am treating this byte layout as [Inference] rather than confirmed fact because I have not fetched or quoted a primary specification document in this conversation to verify exact offsets.

Each of the four MBR partition entries includes: a boot/active flag, starting CHS (cylinder-head-sector) address, partition type byte, ending CHS address, starting LBA (logical block address), and size in sectors. Because only four entries exist natively, MBR supports **extended partitions** — one primary entry that itself points to a chain of additional logical partitions — as a workaround for the four-partition ceiling.

**GPT** is part of the UEFI specification and replaces MBR's rigid 4-partition, 2TB-addressing limits (32-bit LBA fields cap MBR at roughly 2TiB with 512-byte sectors). [Inference] GPT uses 64-bit LBA addressing and stores a primary header near the start of the disk plus a backup header at the end, with a partition entry array (commonly 128 entries by default, though this is configurable) between them. Each GPT partition entry uses a **GUID** (Globally Unique Identifier) to identify partition type, rather than a single type byte as in MBR.

For backward compatibility, GPT disks include a **protective MBR** in sector 0 — an MBR-formatted sector containing a single partition entry spanning the whole disk with a special type byte, intended to prevent MBR-only tools from misinterpreting the disk as unpartitioned or overwriting it. [Unverified] I cannot confirm from memory alone the exact protective-MBR type byte value without checking a primary source in this conversation.

### Why This Matters for CTF Forensics

Partition table analysis is typically the **first step** in any full-disk-image forensics challenge, because:

- Every subsequent tool (`fls`, `icat`, `istat`, filesystem-specific parsers) needs the correct byte or sector offset to the start of the target partition.
- Challenge designers can hide data in unallocated space between partitions, in partition table slack space, or in a partition whose type byte/GUID has been deliberately altered to evade casual inspection.
- Deleted or intentionally corrupted partition table entries may need manual reconstruction before any filesystem-level tool can run.

[Inference] I infer this "always the first step" framing from how disk forensics tooling workflows are generally structured (partition identification before filesystem parsing), but I have not verified this against a specific CTF challenge's design, since none has been provided in this conversation.

### Recognizing the Challenge

Likely a partition-table-focused challenge when:

- You're given a raw disk image and standard mount attempts fail or show no partitions.
- The prompt mentions "corrupted disk," "missing partition," or "recover the partition table."
- `file` or `mmls` on the image reports an unrecognized or empty partition scheme.
- Multiple partitions exist and the challenge hints that a flag is "between" or "outside" visible partitions.

I cannot verify specific challenge phrasing beyond what you provide, since I have no access to a particular challenge's text in this conversation. [Unverified]

### Tools and Technique

**Identifying the partition scheme and layout:**

```bash
mmls disk.dd
```
`mmls` (Sleuth Kit) reads the partition table — MBR or GPT, auto-detected — and lists each partition's starting sector, length, and description. This is the standard first command in most disk-forensics workflows described in Sleuth Kit's own documentation. [Unverified] I have not directly quoted Sleuth Kit's documentation here, so treat the tool's exact detection behavior as [Inference] based on general familiarity with the tool rather than a verified citation.

```bash
mmls -t gpt disk.dd
mmls -t dos disk.dd
```
The `-t` flag forces interpretation as a specific scheme (`gpt` or `dos`/MBR) — useful when auto-detection fails due to corruption, letting you manually test whether the disk is actually one scheme despite header damage.

**Raw hex inspection (when structured tools fail):**

```bash
xxd -l 512 disk.dd
```
- `-l 512` — limit output to the first 512 bytes (sector 0)
Manually inspecting sector 0 lets you check for the MBR boot signature (`55 AA` at the end of the sector, per [Inference] standard MBR layout) and manually read partition entry type bytes if `mmls` cannot parse a corrupted table automatically.

```bash
dd if=disk.dd bs=512 skip=1 count=1 | xxd
```
- `bs=512` — block size matching sector size
- `skip=1` — skip the first sector (MBR), landing on sector 1, where a GPT primary header would begin
- `count=1` — read exactly one sector
This checks for the GPT header signature, [Inference] commonly documented as the ASCII string `EFI PART` at the start of the GPT header structure — I have not quoted a primary specification to confirm this exact string in this conversation, so treat it as [Inference].

**GPT-specific inspection:**

```bash
gdisk disk.dd
```
`gdisk` provides an interactive view of GPT partition entries, including GUIDs, and can attempt to recover a damaged primary header using the backup header at the end of the disk — [Inference] this backup-header-recovery behavior is a widely cited design feature of GPT, but I have not verified `gdisk`'s specific recovery implementation against its source or documentation in this conversation.

**Manual reconstruction (corrupted table):**

```bash
testdisk disk.dd
```
`testdisk` scans the disk for filesystem signatures independent of the partition table and can propose a reconstructed partition layout — useful when the table itself is destroyed but filesystem structures (superblocks, boot sectors) remain intact on disk.

### Why It Works at a Low Level

- **Fixed-offset dependency**: filesystem-level tools (as used in prior MFT and inode topics) require an exact starting sector/byte offset to correctly parse subsequent structures. [Inference] An incorrect offset — even by a few sectors — will cause a tool to misread filesystem headers, since filesystem metadata structures are positioned relative to the partition start, not the disk start. This is a reasoned consequence of how block-offset-based parsing works, not a claim I have verified against a specific tool's source code in this conversation.
- **MBR's 4-entry ceiling and CHS/LBA limits**: [Inference] the 16-byte-per-entry, 4-entry, 446-byte-region layout is a fixed structural constraint dating to original IBM PC BIOS design assumptions, which is why extended partitions exist as a workaround rather than a native table expansion. I have not verified this historical framing against a primary source in this conversation.
- **GPT redundancy**: storing header and partition-array copies at both the start and end of the disk is [Inference] a deliberate design choice for resilience against damage to either end of the disk, allowing recovery tools to reconstruct one from the other. I have not verified the exact recovery algorithm any specific tool uses.
- **Protective MBR**: [Unverified] I cannot confirm without checking a primary source whether all MBR-only tools actually respect the protective MBR's whole-disk partition entry as intended, or whether behavior varies by tool and OS version. Any claim that this protective mechanism "prevents" data loss should not be treated as an absolute guarantee, since tool behavior is not something I can verify or guarantee in this conversation.

### Worked Example Pattern

1. Run `mmls disk.dd` first; note whether it auto-detects MBR (`DOS`) or GPT, and record the starting sector of each partition of interest.
2. If `mmls` fails or reports no partitions, run `xxd -l 512 disk.dd` to manually check sector 0 for the MBR boot signature, and `dd ... skip=1 count=1 | xxd` to check sector 1 for a GPT header signature.
3. If a GPT header is found but corrupted at the start, try `gdisk disk.dd` to attempt recovery from the backup header — [Inference] this depends on the backup header at the end of the disk being intact, which I cannot confirm without inspecting the actual image.
4. Once partition offsets are known (in sectors), convert to bytes if needed: offset_bytes = offset_sectors × sector_size (commonly 512, but [Unverified] not universally — some disks use 4096-byte physical sectors, and I cannot confirm the sector size of any specific challenge image without inspecting it).
5. Pass the correct offset to filesystem-specific tools (`fls -o <offset>`, `icat -o <offset>`, etc., as covered in the MFT and inode topics).
6. If the table itself appears deliberately altered (wrong type byte, wrong GUID, missing entries), compare against `testdisk`'s independent filesystem-signature scan to identify partitions the table doesn't currently describe.

**Example**

`mmls` output (illustrative, not from a real analyzed image — I have not run this command in this conversation):
```
Slot  Start   End     Length  Description
000:  ------- 0000000 0000000 0000001 Primary Table (#0)
001:  ------- 0000001 0002047 0002047 Unallocated
002:  000:000 0002048 2050047 2048000 NTFS (0x07)
```
Here, the NTFS partition begins at sector `2048`. [Inference] This offset would then be passed to Sleuth Kit tools as `-o 2048` for subsequent filesystem-level analysis, consistent with the offset-passing pattern used in the MFT and inode topics. I have not run this specific command against a real challenge image in this conversation, so this example is illustrative only, not a verified result.

### MBR vs GPT Layout Comparison (svg_diagram)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 340">
\<style\>
  text { font-family: monospace; font-size: 12px; fill: #222; }
  .title { font-size: 15px; font-weight: bold; }
  .box { fill: #eef3fb; stroke: #35507a; stroke-width: 1.5; }
  .attr { fill: #fff7e6; stroke: #b8860b; stroke-width: 1; }
  .backup { fill: #eef8ee; stroke: #2f7a3d; stroke-width: 1; }
\</style\>
<text x="20" y="25" class="title">MBR vs GPT Layout - Unverified illustrative diagram (svg_diagram)</text>

<rect x="20" y="45" width="330" height="130" class="box" rx="6" />
<text x="35" y="65" font-weight="bold">MBR (illustrative)</text>
<rect x="35" y="75" width="300" height="30" class="attr" rx="4" />
<text x="45" y="95">Boot code (446 bytes) [Inference]</text>
<rect x="35" y="110" width="300" height="30" class="attr" rx="4" />
<text x="45" y="130">4x Partition entries (64 bytes) [Inference]</text>
<rect x="35" y="145" width="300" height="20" class="attr" rx="4" />
<text x="45" y="160">Signature 55AA [Inference]</text>

<rect x="370" y="45" width="330" height="270" class="box" rx="6" />
<text x="385" y="65" font-weight="bold">GPT (illustrative)</text>
<rect x="385" y="75" width="300" height="25" class="attr" rx="4" />
<text x="395" y="93">Protective MBR (sector 0) [Unverified]</text>
<rect x="385" y="105" width="300" height="30" class="attr" rx="4" />
<text x="395" y="125">Primary GPT header [Inference]</text>
<rect x="385" y="140" width="300" height="30" class="attr" rx="4" />
<text x="395" y="160">Partition entry array [Inference]</text>
<rect x="385" y="175" width="300" height="40" class="box" rx="4" />
<text x="395" y="198">Partition data...</text>
<rect x="385" y="220" width="300" height="30" class="backup" rx="4" />
<text x="395" y="240">Backup partition entry array [Inference]</text>
<rect x="385" y="255" width="300" height="30" class="backup" rx="4" />
<text x="395" y="275">Backup GPT header [Inference]</text>
</svg>

### Partition Analysis Decision Flow

```mermaid
flowchart TD
    A[Run mmls on disk image] --> B{Partitions detected?}
    B -->|Yes| C[Record start sector of target partition]
    B -->|No / error| D[xxd first 512 bytes - check for MBR signature 55AA]
    D --> E{Signature present and valid?}
    E -->|Yes, MBR-like| F[Manually parse partition entries]
    E -->|No| G[Check sector 1 for GPT header signature]
    G --> H{GPT header found?}
    H -->|Yes, but corrupted| I[Try gdisk to recover via backup header - Inference]
    H -->|No| J[Try testdisk - signature-based scan independent of table]
    C --> K[Pass offset to fls / icat / istat for filesystem analysis]
    F --> K
    I --> K
    J --> K
```

**Related Topics**

- GPT partition type GUIDs and their forensic significance (e.g., identifying EFI System Partitions)
- Slack space and unallocated inter-partition space as data-hiding locations
- LVM (Logical Volume Manager) layers on top of partition tables in Linux disk images
- Sector size variance (512-byte vs 4096-byte "Advanced Format") and its effect on offset math
- Boot code analysis in MBR sector 0 (446-byte region) for bootkit/rootkit indicators

Correction note per your stated preference: I have not independently verified the specific byte-offset layout of MBR, the exact GPT header signature string, the protective MBR type byte value, or the default GPT partition entry count against a primary specification document within this conversation. These are presented as [Inference] based on generally known technical patterns, not as confirmed facts, and I have not chained multiple unverified assumptions into a single unlabeled claim — each structural claim above is individually labeled. If any statement above is later found to be incorrect: Correction: I made an unverified claim. That was incorrect.