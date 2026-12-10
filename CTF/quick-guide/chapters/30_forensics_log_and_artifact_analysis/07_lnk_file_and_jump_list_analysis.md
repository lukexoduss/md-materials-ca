## LNK File and Jump List Analysis

### Underlying Concept

Windows creates shortcut files (`.lnk`) and Jump List files automatically as a byproduct of user interaction with the shell (Explorer), independent of any deliberate shortcut the user creates. These artifacts persist evidence of file and application access — including access to files on removable media, network shares, or files that have since been deleted — making them valuable for reconstructing user activity timelines in forensics challenges.

Both artifact types are built on the **Shell Link Binary File Format**, a Microsoft-documented binary structure that embeds metadata about the target file, the system it was created on, and the access history.

### LNK File Analysis

**What it is**

An `.lnk` file is a shortcut created automatically when a user opens a file through Explorer (e.g., double-clicking a document), or manually via "Create Shortcut." Automatically generated LNK files are stored in:

- `C:\Users\<user>\AppData\Roaming\Microsoft\Windows\Recent\` (recently opened files, any type)
- `C:\Users\<user>\AppData\Roaming\Microsoft\Office\Recent\` (Office-specific)

**Key forensic fields**

- Target file full path
- Target file size
- MAC timestamps (Modified/Accessed/Created) of the **target file**, as recorded at LNK creation time — this can reveal timestamps of a file that has since been deleted or altered
- Volume serial number and volume label of the drive the target resided on
- NetBIOS name of the originating machine (relevant if the LNK was created on a network share or transferred between systems)
- MAC address of the network adapter, embedded via the target's tracking identifier in some cases [Unverified — presence depends on LNK creation method and Windows version; not guaranteed to be present in every LNK file]

**How it works at a low level**

The Shell Link binary structure includes a `LinkTargetIDList` (encodes the shell namespace path to the target, e.g., drive → folder → file), and optionally a `LinkInfo` structure containing volume and network share information. Because the LNK stores the target's original MAC timestamps as a snapshot, comparing these against the current file's timestamps (if it still exists) or against other artifacts (if it was deleted) is a standard timeline-reconstruction technique.

**Recognizing the challenge**

- A disk image or extracted `AppData\Roaming\Microsoft\Windows\Recent` folder provided
- Question asks about "what file was accessed," "what removable drive was used," "what was the original filename of a deleted file," or "what machine did this file originate from"

**Tool and technique**

```
LECmd.exe -f <file.lnk> --csv <output_dir>
```

- `-f` specifies a single LNK file for parsing
- `--csv` outputs structured results

For batch analysis of an entire Recent folder:

```
LECmd.exe -d <Recent_folder> --csv <output_dir>
```

- `-d` specifies a directory to recursively parse all `.lnk` files within it

On Linux/BlackArch, `exiftool` can extract limited LNK metadata, and Python's `LnkParse3` library is a common open-source alternative for scripted extraction. [Unverified — exact feature parity with LECmd depends on library version]

**Worked example pattern**

1. Extract all `.lnk` files from the Recent folder of a user profile.
2. Parse each with LECmd to obtain target paths and embedded timestamps.
3. Identify LNK files pointing to removable drives (via volume serial number) to establish USB/external media usage.
4. Cross-reference target file MAC times against the current filesystem — a mismatch or missing target file suggests deletion or tampering after the LNK was created.

### Jump List Analysis

**What it is**

Jump Lists are the "recently used items" lists visible when right-clicking a taskbar or Start Menu application icon. They are stored as compound binary files (OLE/CFBF format) containing embedded LNK-like streams, split into two categories:

- **AutomaticDestinations**: `C:\Users\<user>\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\<AppID>.automaticDestinations-ms` — populated automatically by the OS as files are opened
- **CustomDestinations**: same parent directory, `CustomDestinations` subfolder, `.customDestinations-ms` — populated when a user manually pins an item to a Jump List

**Key forensic fields**

- Application ID (AppID) — a hash identifying which application the Jump List belongs to, even if the executable name isn't directly visible in the filename
- Embedded DestList stream (AutomaticDestinations only) — contains entry count, last-accessed order, and access counts per target file
- Embedded LNK streams — same target metadata fields as standalone LNK files (path, timestamps, volume info)

**How it works at a low level**

Each `.automaticDestinations-ms` file is a structured storage (OLE Compound File) container holding multiple numbered streams, most of which are individually valid embedded LNK structures, plus one special `DestList` stream containing a binary array of entry metadata (including a pin/unpin flag and access counter). Because the AppID maps to a specific application, Jump List analysis can prove which **application** was used to open a file — a level of granularity LNK files alone cannot always provide (since one file type may be openable by multiple applications).

**Recognizing the challenge**

- Question asks "which application was used to open file X," "how many times was this file accessed via application Y," or "what files did application Z access" — especially relevant if the target application no longer exists on the system or was portable/no-install

**Tool and technique**

```
JLECmd.exe -f <file.automaticDestinations-ms> --csv <output_dir>
```

- `-f` specifies a single Jump List file
- `--csv` outputs structured results, separating DestList entries from embedded LNK metadata

Resolving an AppID to its associated application typically requires cross-referencing a known AppID lookup table (community-maintained lists exist; JLECmd includes AppID resolution for common applications built in). [Unverified — the completeness of any given AppID lookup table depends on the specific list/tool version used]

**Worked correlation walkthrough**

1. Identify the AppID of interest from the Jump List filename.
2. Resolve the AppID against a known-application list to determine which program it belongs to.
3. Parse the DestList stream to get access order and counts.
4. Parse embedded LNK streams for target file paths and timestamps.
5. Cross-reference with Prefetch (if the application itself was executed) to build a combined "application launched → file accessed" timeline.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 300">
<text x="400" y="25" text-anchor="middle" font-size="16" font-weight="bold" fill="#1a1a1a">LNK and Jump List Artifact Structure (svg_diagram)</text>

<rect x="40" y="55" width="320" height="110" rx="6" fill="#dbeafe" stroke="#2563eb" stroke-width="1.5" />
<text x="200" y="78" text-anchor="middle" font-size="13" font-weight="bold" fill="#1e3a8a">Standalone LNK File</text>
<text x="200" y="98" text-anchor="middle" font-size="11" fill="#1e3a8a">LinkTargetIDList</text>
<text x="200" y="114" text-anchor="middle" font-size="11" fill="#1e3a8a">LinkInfo (volume/network)</text>
<text x="200" y="130" text-anchor="middle" font-size="11" fill="#1e3a8a">Target MAC timestamps</text>
<text x="200" y="146" text-anchor="middle" font-size="11" fill="#1e3a8a">One file, one target reference</text>

<rect x="440" y="55" width="320" height="110" rx="6" fill="#fef3c7" stroke="#d97706" stroke-width="1.5" />
<text x="600" y="78" text-anchor="middle" font-size="13" font-weight="bold" fill="#78350f">Jump List (OLE Container)</text>
<text x="600" y="98" text-anchor="middle" font-size="11" fill="#78350f">AppID identifies application</text>
<text x="600" y="114" text-anchor="middle" font-size="11" fill="#78350f">DestList stream (order/counts)</text>
<text x="600" y="130" text-anchor="middle" font-size="11" fill="#78350f">Multiple embedded LNK streams</text>
<text x="600" y="146" text-anchor="middle" font-size="11" fill="#78350f">One file, many target references</text>

<line x1="200" y1="165" x2="200" y2="210" stroke="#666" stroke-width="1.5" />
<line x1="600" y1="165" x2="600" y2="210" stroke="#666" stroke-width="1.5" />
<line x1="200" y1="210" x2="600" y2="210" stroke="#666" stroke-width="1.5" />
<line x1="400" y1="210" x2="400" y2="240" stroke="#666" stroke-width="1.5" />

<rect x="270" y="240" width="260" height="45" rx="6" fill="#ede9fe" stroke="#7c3aed" stroke-width="2" />
<text x="400" y="267" text-anchor="middle" font-size="12" font-weight="bold" fill="#4c1d95">Shared: Shell Link Binary Format</text>
</svg>

### Anti-Forensic Considerations

- Deleting the LNK file or Jump List itself removes the artifact, but the target file's own MAC timestamps (if the file still exists) remain independently discoverable — deletion of one does not eliminate the other.
- Clearing "Recent Items" via Windows Settings removes visible entries but may not always remove all underlying `.lnk`/`.automaticDestinations-ms` files depending on the OS version and method used. [Unverified — behavior depends on Windows version and the specific clearing mechanism invoked; I do not have access to version-by-version confirmation of this]
- Because LNK files record the target's timestamps *as of LNK creation*, a LNK file surviving after its target was timestomped can reveal the target's pre-tampering MAC times — a discrepancy detectable through cross-artifact comparison. [Inference — this depends on the LNK having been created before the timestomping occurred]

I cannot verify exact AppID-to-application mappings without a specific lookup table for the challenge's application set, and I do not have access to confirm Windows-version-specific behavioral differences in Jump List/Recent Items clearing mechanisms beyond what is stated as inference above.

**Related Topics**
- Windows Registry `RecentDocs` and `RunMRU` key analysis
- Volume Shadow Copy analysis for recovering deleted LNK/Jump List artifacts
- Prefetch correlation with Jump List AppID execution evidence
- USB device history reconstruction (registry `USBSTOR`, `MountedDevices`, LNK volume serials)
- Shell Bag analysis for folder-access timeline reconstruction
- OLE Compound File Binary Format parsing fundamentals

Correction: none required — all version-dependent, tool-dependent, or environment-dependent claims in this response were labeled as [Unverified] or [Inference] at the point they occurred, rather than presented as confirmed fact.