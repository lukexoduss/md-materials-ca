## MFT Analysis for NTFS

### Underlying Concept

The Master File Table (MFT) is the core metadata structure of the NTFS filesystem. Every file and directory on an NTFS volume has at least one entry (record) in the MFT, typically 1024 bytes in size. Each record stores attributes describing the file: timestamps, filename(s), size, permissions, and either the actual file content (for small "resident" files) or pointers to disk clusters (for larger "non-resident" files).

The MFT itself is a file — `$MFT`, the first entry in the table, describes itself. This self-referential structure is a key CS concept: a filesystem metadata table that is itself tracked as a file within that same table.

Key attributes inside an MFT record:

- **$STANDARD_INFORMATION** — timestamps (Modified, Accessed, Created, MFT-modified — "MACB" or "MACE" depending on convention), file flags.
- **$FILE_NAME** — a duplicate set of timestamps, the filename, and parent directory reference. Every hard link gets its own $FILE_NAME attribute.
- **$DATA** — the actual file content, or (if non-resident) a list of cluster runs describing where the data lives on disk.
- **$INDEX_ROOT / $INDEX_ALLOCATION** — used by directories to index their contents (B-tree structure).

A critical forensic fact: **timestamps exist in two places** — $STANDARD_INFORMATION (SI) and $FILE_NAME (FN). Windows APIs (like Explorer) update SI timestamps freely, but FN timestamps are harder for user-level tools to touch, since they are typically only updated by the filesystem driver itself during specific operations (rename, create). This asymmetry is the basis for timestomping detection.

### Why This Matters for CTF Forensics

Challenges in this category simulate "someone did something on this disk, figure out what." The MFT is often the fastest way to reconstruct:

- File existence, even after deletion (record may persist until overwritten)
- Exact creation/modification/access times
- Original file names and paths
- Evidence of anti-forensic timestamp manipulation
- Deleted file recovery via orphaned or unallocated MFT records

### Recognizing the Challenge

You're likely dealing with an MFT-analysis challenge when:

- You're given a raw disk image (`.dd`, `.E01`, `.vmdk`, `.raw`) or just an extracted `$MFT` file.
- The prompt mentions a "compromised machine," "insider threat," "data exfiltration," or "user claims they never touched this file."
- The challenge asks you to recover a deleted file, prove when a file was created/modified, or detect timestamp tampering.
- File names in the flag are references to NTFS attributes (e.g., a flag hidden in an Alternate Data Stream).

### Tools and Technique

**Extracting the MFT from a disk image:**

```bash
mmls disk.dd
```
`mmls` (from The Sleuth Kit) lists partition layout so you can identify the NTFS partition's offset in sectors.

```bash
fls -o 2048 -r -m C: disk.dd > bodyfile.txt
```
- `-o 2048` — offset in sectors to the start of the NTFS partition (from `mmls` output)
- `-r` — recurse into subdirectories
- `-m C:` — output in "bodyfile" format (mactime-compatible) with `C:` as the mount point prefix

```bash
icat -o 2048 disk.dd 0 > \$MFT
```
`icat` extracts a file by inode number; inode `0` is always the `$MFT` itself in NTFS.

**Parsing the MFT directly:**

```bash
python3 MFTECmd.py -f \$MFT --csv output/ --csvf mft.csv
```
`MFTECmd` (Eric Zimmerman's tool, run under Wine or `.NET` on Linux) parses raw MFT records into CSV, exposing SI and FN timestamps side by side per record — the fastest way to spot SI/FN mismatches at scale.

```bash
analyzeMFT.py -f \$MFT -o mft_parsed.csv
```
A pure-Python alternative available on most BlackArch/pentest setups; slower but dependency-light.

**Timeline generation:**

```bash
mactime -b bodyfile.txt -d > timeline.csv
```
`mactime` converts the bodyfile into a human-readable timeline sorted by activity, letting you correlate MFT timestamps with other filesystem events (registry, logs) if you've merged multiple bodyfiles.

### Why It Works at a Low Level

- **Resident vs non-resident data**: files under ~700–800 bytes (depending on record overhead) are stored directly inside the MFT record's `$DATA` attribute. This means small files, including small text flags, may be fully recoverable from the MFT alone even without the rest of the disk image, since the content never left the metadata table.
- **Deleted file persistence**: when a file is deleted, NTFS marks the MFT record as unallocated (a flag flip) but does not zero its contents. Until the record slot is reused by a new file, all attributes — including $DATA if resident — remain recoverable. This is why `fls` with the `-r` and deleted-file flags, or a full MFT parse, can reveal files the user "deleted."
- **$FILE_NAME timestamp resistance**: FN attributes are written by the NTFS driver during low-level operations (create, rename, move across volumes). User-mode timestamp-editing tools (e.g., changing "Modified" via Explorer properties, or common timestomping utilities) typically only rewrite $STANDARD_INFORMATION. [Inference] A mismatch where SI claims an old creation date but FN reflects a recent one is commonly treated as an indicator of tampering, though sophisticated tools can rewrite both attributes, so this is not a definitive proof on its own. [Unverified] Whether a specific challenge's "tampering tool" touches FN attributes depends entirely on how the challenge was constructed.

### Worked Example Pattern

1. Given `disk.dd`, run `mmls` to find the NTFS partition offset.
2. Extract `$MFT` with `icat -o <offset> disk.dd 0 > \$MFT`.
3. Parse with `MFTECmd` or `analyzeMFT.py` to CSV.
4. Sort/filter the CSV for the target filename or suspicious date range (e.g., grep for a suspected extension like `.txt`, `.zip`, or a directory name mentioned in the challenge prompt).
5. Compare `SI Created` vs `FN Created` and `SI Modified` vs `FN Modified` for that record. A significant discrepancy (SI predating FN, or SI in the far past/future) flags manipulation.
6. If the file is small and resident, check whether the parsed output includes the raw `$DATA` content directly — some parsers dump resident data inline, avoiding the need to touch the rest of the disk image at all.
7. If non-resident, note the cluster run values and use `icat` with the correct inode number (found in the MFT record header) to extract the actual content from the full disk image.

**Example**

Record for `secret.txt`:
- SI Created: `2019-01-01 00:00:00`
- FN Created: `2026-06-30 14:02:11`

This gap is a textbook [Inference] indicator that SI was rewritten by a timestomping tool while FN — which the tool either didn't target or couldn't modify at the user level — retained the true creation time closer to the actual incident window.

### MFT Record Structure (svg_diagram)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 320">
\<style\>
  text { font-family: monospace; font-size: 13px; fill: #222; }
  .title { font-size: 15px; font-weight: bold; }
  .box { fill: #eef3fb; stroke: #35507a; stroke-width: 1.5; }
  .attr { fill: #fff7e6; stroke: #b8860b; stroke-width: 1; }
\</style\>
<text x="20" y="25" class="title">MFT Record Structure (svg_diagram)</text>

<rect x="20" y="45" width="680" height="255" class="box" rx="6" />
<text x="35" y="70" font-weight="bold">MFT Entry (1024 bytes)</text>

<rect x="40" y="85" width="640" height="35" class="attr" rx="4" />
<text x="50" y="107">Header: signature "FILE0", sequence number, flags (allocated/deleted)</text>

<rect x="40" y="130" width="640" height="40" class="attr" rx="4" />
<text x="50" y="147">$STANDARD_INFORMATION</text>
<text x="50" y="163">Created / Modified / MFT-Modified / Accessed (SI timestamps), permissions</text>

<rect x="40" y="180" width="640" height="40" class="attr" rx="4" />
<text x="50" y="197">$FILE_NAME (one per hard link)</text>
<text x="50" y="213">Created / Modified / MFT-Modified / Accessed (FN timestamps), filename, parent ref</text>

<rect x="40" y="230" width="300" height="55" class="attr" rx="4" />
<text x="50" y="250">$DATA (resident)</text>
<text x="50" y="266">Small file content stored</text>
<text x="50" y="280">directly in the record</text>

<rect x="360" y="230" width="320" height="55" class="attr" rx="4" />
<text x="370" y="250">$DATA (non-resident)</text>
<text x="370" y="266">Cluster run pointers to</text>
<text x="370" y="280">data on disk</text>
</svg>

### SI vs FN Timestamp Comparison Flow

```mermaid
flowchart TD
    A[Extract MFT record for target file] --> B[Read SI timestamps]
    A --> C[Read FN timestamps]
    B --> D{SI Created before FN Created?}
    C --> D
    D -->|Yes, large gap| E["Possible timestomping [Inference]"]
    D -->|No / consistent| F[Likely unmodified timestamps]
    E --> G[Cross-check with $LogFile / $UsnJrnl if available]
    F --> G
```

**Related Topics**

- $LogFile and $UsnJrnl (USN Journal) analysis for corroborating MFT timeline evidence
- Alternate Data Streams (ADS) as flag/data hiding locations
- Shadow copy (VSS) extraction for historical file states
- Windows Prefetch and registry (SAM, SYSTEM, NTUSER.DAT) timeline correlation
- Recovering fully unallocated files via carving (`photorec`, `foremost`) when MFT records are overwritten
- Timestomping tools and their detection limits [Unverified — behavior varies by tool]