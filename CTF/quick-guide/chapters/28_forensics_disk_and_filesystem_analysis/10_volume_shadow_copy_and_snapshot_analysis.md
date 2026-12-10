## Volume Shadow Copy and Snapshot Analysis

### Underlying Concept

Volume Shadow Copy Service (VSS) is a Windows component that creates point-in-time copies of a volume's data, called shadow copies (or restore points, in the context of System Restore). [Inference] The core mechanism is generally described as copy-on-write: when a shadow copy is created, the system does not duplicate the entire volume; instead, it begins tracking changes, and when a block on the live volume is about to be modified, the original block's prior state is preserved so the shadow copy can still present the volume as it existed at snapshot time. I cannot verify the exact internal implementation details of Microsoft's VSS copy-on-write mechanism against a primary Microsoft specification within this conversation, so this description should be treated as [Inference] based on generally cited behavior, not a confirmed technical fact.

VSS operates through several components: a **VSS provider** (which performs the actual snapshot mechanics, often at the storage or filesystem level), a **VSS writer** (application-specific components that ensure data consistency at snapshot time, e.g., for open databases), and a **VSS requestor** (the component or tool that initiates a snapshot). [Unverified] I do not have a verified source confirming the exact division of responsibility between these components beyond general familiarity with commonly cited VSS architecture descriptions.

Shadow copies are stored on NTFS volumes in a special, normally inaccessible area, and are exposed through device paths such as `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\`. [Unverified] I cannot verify this exact path format against a primary Microsoft document in this conversation.

### Why This Matters for CTF Forensics

[Inference] Shadow copies can retain earlier versions of files, including files that have since been deleted or modified on the live volume, because copy-on-write snapshots preserve pre-modification data blocks. This makes VSS a common forensic vector for recovering:

- Deleted files that no longer exist in the live filesystem's MFT
- Earlier versions of a file that has been overwritten (relevant to timestomping or data-tampering scenarios covered in the MFT topic)
- Registry hive states as they existed at snapshot time

I cannot verify that any specific CTF challenge you may encounter actually relies on this mechanism, since I have no access to a specific challenge in this conversation. [Unverified]

### Recognizing the Challenge

Possible VSS-focused challenge when:

- You are given a full disk image (not just a single extracted file) of an NTFS volume, particularly one from a Windows system with System Restore or File History historically enabled.
- The prompt mentions "the file was there before," "recover an earlier version," or "something changed on this system over time."
- Standard MFT/inode analysis (as covered in earlier topics) shows only the current state of files, and the challenge implies a prior state matters.

I cannot verify specific challenge wording beyond what you provide, since none has been given in this conversation. [Unverified]

### Tools and Technique

**On a live or mounted Windows system:**

```powershell
vssadmin list shadows
```
[Unverified] I cannot verify the exact current output format or full flag set of `vssadmin` against a primary Microsoft document in this conversation. Generally, this command is described as listing existing shadow copies with identifiers and creation timestamps.

```powershell
mklink /d C:\shadow_mount \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\
```
[Unverified] This creates a symbolic link to a shadow copy device path, allowing normal filesystem tools to browse it as a directory. I cannot verify this exact syntax against a primary source in this conversation; treat it as commonly cited usage, not confirmed working syntax.

**On a disk image, offline analysis (Linux/BlackArch):**

```bash
vshadowinfo -o <offset> disk.dd
```
[Unverified] `vshadowinfo`, part of the `libvshadow` toolset, is generally described as parsing VSS metadata structures from an NTFS volume image and listing available shadow copy stores. I cannot verify its exact current option set or output format against primary documentation in this conversation.

```bash
vshadowmount -o <offset> disk.dd /mnt/vss/
```
[Unverified] `vshadowmount` is generally described as mounting discovered shadow copies as accessible block devices or files under a mount point, each representing a distinct point-in-time volume state, which can then be passed to standard filesystem tools (`fls`, `icat`, etc., as covered in the MFT topic) for further analysis. I cannot verify this exact command syntax or behavior against primary `libvshadow` documentation in this conversation.

```bash
mmls /mnt/vss/vss1
fls -o <offset> /mnt/vss/vss1
```
[Inference] Once a shadow copy is exposed as a mountable image, it can be treated with the same partition/filesystem analysis workflow described in the earlier MBR/GPT and MFT topics, since it represents a historical NTFS volume state rather than a fundamentally different structure. I have not verified this specific chaining of tools against a real shadow copy image in this conversation.

### Why It Works at a Low Level

- **Copy-on-write preservation**: [Inference] Because a shadow copy provider intercepts writes to the live volume and preserves the pre-write state of affected blocks, a file that is deleted or overwritten after a shadow copy's creation may still have its earlier data recoverable from that shadow copy, since the shadow copy's block state reflects the volume as it existed before the change. I have not verified the precise block-tracking implementation against Microsoft's technical documentation in this conversation, so this explanation should be treated as a reasoned inference from generally cited VSS behavior, not a confirmed low-level specification.
- **Independent MFT state per snapshot**: [Inference] Each shadow copy, when mounted, effectively exposes its own MFT state as of the snapshot time, distinct from the live volume's current MFT — this follows from the shadow copy representing a full point-in-time volume view rather than a diff-only structure exposed to standard tools. I cannot verify this against primary documentation in this conversation.
- **Retention and deletion**: [Unverified] I do not have a verified source confirming exact default shadow copy retention behavior, storage limits, or automatic deletion policies for any specific Windows version. This varies and I cannot state a specific retention guarantee.

### Worked Example Pattern

1. Identify the NTFS partition offset using `mmls`, as described in the MBR/GPT topic.
2. Run `vshadowinfo -o <offset> disk.dd` to check whether shadow copy stores exist on the volume and list their identifiers/timestamps. [Unverified] — exact output format not verified in this conversation.
3. If shadow copies are present, mount them with `vshadowmount -o <offset> disk.dd /mnt/vss/`.
4. For each mounted shadow copy (e.g., `/mnt/vss/vss1`, `/mnt/vss/vss2`), run `fls -r -p` against it to obtain a file listing as of that snapshot's time, following the same Sleuth Kit workflow as live-volume analysis (MFT topic).
5. Compare file listings and specific file states (via `icat`/`istat`) across different shadow copies and the live volume to identify what changed, was deleted, or was overwritten between snapshot times.
6. Extract any file of interest from the relevant shadow copy using `icat` against that mounted image, exactly as you would against a live volume.

**Example**

[Speculation] A file `report.docx` present in `vss1` (an earlier snapshot) but absent from the live volume's `fls` listing would suggest the file was deleted at some point between the `vss1` snapshot time and the present. I am labeling this as [Speculation] rather than [Inference] because I have not actually run this comparison against a real image in this conversation — this is an illustrative scenario only, not an observed result.

### VSS Snapshot Timeline Concept (svg_diagram)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 260">
\<style\>
  text { font-family: monospace; font-size: 12px; fill: #222; }
  .title { font-size: 15px; font-weight: bold; }
  .box { fill: #eef3fb; stroke: #35507a; stroke-width: 1.5; }
  .attr { fill: #fff7e6; stroke: #b8860b; stroke-width: 1; }
  .live { fill: #eef8ee; stroke: #2f7a3d; stroke-width: 1; }
\</style\>
<text x="20" y="25" class="title">VSS Snapshot Timeline - Illustrative, Unverified (svg_diagram)</text>

<rect x="20" y="50" width="200" height="80" class="attr" rx="6" />
<text x="30" y="75">Shadow Copy 1</text>
<text x="30" y="95">[Unverified time T1]</text>

<rect x="260" y="50" width="200" height="80" class="attr" rx="6" />
<text x="270" y="75">Shadow Copy 2</text>
<text x="270" y="95">[Unverified time T2]</text>

<rect x="500" y="50" width="200" height="80" class="live" rx="6" />
<text x="510" y="75">Live Volume</text>
<text x="510" y="95">[Current state]</text>

<line x1="20" y1="160" x2="700" y2="160" stroke="#444" stroke-width="1.5" />
<text x="330" y="180">Time (direction not independently verified in this diagram)</text>

<text x="30" y="210">Each block represents a distinct point-in-time</text>
<text x="30" y="228">NTFS volume state per [Inference] VSS behavior</text>
</svg>

### VSS Analysis Decision Flow

```mermaid
flowchart TD
    A[Identify NTFS partition offset via mmls] --> B["vshadowinfo -o offset disk.dd [Unverified syntax]"]
    B --> C{Shadow copy stores found?}
    C -->|No| D["No VSS data available - state this, do not guess [Unverified]"]
    C -->|Yes| E["vshadowmount -o offset disk.dd mountpoint [Unverified syntax]"]
    E --> F[For each mounted snapshot: fls -r -p]
    F --> G[Compare file listings across snapshots and live volume]
    G --> H{Discrepancy found - file present in snapshot, absent live?}
    H -->|Yes| I["icat to extract from relevant snapshot [Speculation on outcome until run]"]
    H -->|No| J[No recoverable discrepancy identified in this pass]
```

**Related Topics**

- System Restore point structure and `rp.log`/`change.log` artifacts on older Windows versions
- File History as a related but architecturally distinct backup mechanism
- Registry hive comparison across shadow copies for configuration-change timelines
- `libvshadow` / `vshadowmount` version-specific behavior differences
- Correlating VSS snapshot creation events with Windows Event Log entries

I cannot verify the exact command syntax, output formats, internal VSS architecture details, or default retention behavior described above against primary Microsoft or `libvshadow` documentation within this conversation. This entire response should be treated as containing [Inference] and [Unverified] technical claims based on generally cited patterns, not confirmed specifications. I have not chained unverified assumptions into a single unlabeled statement — each structural or behavioral claim is individually labeled per your stated preference.