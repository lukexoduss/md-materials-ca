## Alternate Data Streams (ADS) in NTFS

### Underlying Concept

NTFS supports multiple named data streams per file, a feature inherited from its design for Macintosh HFS interoperability (resource forks) in early Windows NT compatibility work. [Unverified] I do not have a verified primary source confirming the exact historical motivation, so treat that lineage claim as background context rather than fact.

Structurally, every file has a **default unnamed data stream** — this is the content you see when you open the file normally, referenced internally as `filename:$DATA`. NTFS allows additional **named streams** attached to the same file: `filename:streamname:$DATA`. These streams:

- Share the same MFT record (or an extension record if the primary is full) as the file's primary attributes
- Are not shown by default in Windows Explorer, `dir`, or most standard tooling
- Do not affect the reported size of the file in most default views
- Can hold arbitrary binary content, entirely independent of the "visible" content in the default stream

This is a direct consequence of how NTFS's `$DATA` attribute is designed: it is one of several attribute types a file record can contain, and NTFS permits multiple `$DATA` attributes distinguished by name. The unnamed stream is simply the `$DATA` attribute with an empty name field.

### Why This Matters for CTF Forensics

ADS is a well-known technique — both in real-world malware tradecraft and CTF challenge design — for hiding data in a location that:

- Survives normal file operations (copy within NTFS retains streams; copy to non-NTFS filesystems, or certain transfer methods, strips them)
- Does not appear in a directory listing or in the file's reported size under default tools
- Requires ADS-aware tooling specifically to discover

[Inference] Challenge designers likely favor ADS because it tests whether a solver knows to look beyond the default `dir`/`ls`-equivalent output, rather than requiring novel technical skill beyond stream enumeration. This is a reasoned assumption about challenge design intent, not a confirmed fact about any specific challenge.

### Recognizing the Challenge

Possible ADS involvement when:

- You're given an NTFS disk image or a single file extracted from one, and file size/content alone doesn't account for the full challenge (e.g., a text file that seems too small, or a prompt implying "there's more here than meets the eye").
- The prompt references hidden data, "look closer," or malware persistence/hiding techniques.
- Standard tools (`strings`, `file`, opening the file directly) show nothing unusual, but the challenge insists something is present.

I cannot verify what specific wording any given challenge uses to hint at ADS, since that varies per challenge and I have no access to a specific challenge text unless you provide it.

### Tools and Technique

**On a live Windows system (PowerShell):**

```powershell
Get-Item -Path .\file.txt -Stream *
```
Lists all streams attached to `file.txt`, including the unnamed default stream and any named ones, along with their sizes.

```powershell
Get-Content -Path .\file.txt -Stream hidden
```
Reads the content of a specific named stream (`hidden` in this example) directly.

**On a disk image via Sleuth Kit (Linux/BlackArch):**

```bash
fls -o <offset> -r disk.dd
```
Sleuth Kit's `fls` output marks named ADS entries distinctly from the primary stream — typically shown as `filename:streamname` in the listing, alongside the primary `filename` entry, when it encounters a file with multiple `$DATA` attributes.

```bash
icat -o <offset> disk.dd <inode>-<attribute_type>-<attribute_id> > extracted_stream
```
`icat` in Sleuth Kit can target a specific attribute within an inode by its type and ID (visible via `istat` output), which is necessary because a single inode may host multiple `$DATA` attributes distinguished by attribute ID, not just by name.

```bash
istat -o <offset> disk.dd <inode>
```
Running `istat` on the file's inode lists all attributes present in that MFT record, including each named `$DATA` stream with its attribute ID — this is the enumeration step before targeted extraction with `icat`.

**Generic string/byte scanning as a fallback:**

```bash
strings -a disk_image_or_extracted_mft_region > out.txt
```
`-a` scans the entire file rather than stopping at typical string-table boundaries; useful as a coarse fallback if structured tooling is unavailable, though [Inference] this is far less reliable than direct MFT/attribute parsing for locating ADS content specifically, since raw string scanning doesn't distinguish which stream a given string belongs to.

### Why It Works at a Low Level

- **Attribute-based file model**: an NTFS file is fundamentally a collection of typed, possibly-named attributes in its MFT record(s) — not a single byte blob with a filename. `$DATA` is just one attribute type among several (alongside `$STANDARD_INFORMATION`, `$FILE_NAME`, etc., as covered in MFT analysis), and NTFS permits more than one `$DATA` attribute per record provided each has a distinct name. The unnamed stream is the special case with an empty name.
- **Tooling assumption mismatch**: most user-facing and even many command-line tools (`dir`, `ls` equivalents, default `Get-ChildItem`) were designed around the assumption of one data stream per file, since that matches typical user mental models and most non-NTFS filesystems (ext4, FAT32) don't support multiple named streams at all. This is a design/UX choice in the tools, not a filesystem limitation — the ADS data is fully present and readable by any tool that explicitly queries stream metadata.
- **Size reporting**: default file size reporting in Explorer and `dir` reflects only the unnamed stream's size in most default configurations. [Unverified] I cannot confirm this behavior holds identically across every Windows version and every tool without testing against a specific version, so treat this as a general pattern rather than a guaranteed behavior for any particular environment.

### Worked Example Pattern

1. Obtain the disk image or target file; identify the NTFS partition offset with `mmls` if working from a full image.
2. Locate the file's inode via `fls -o <offset> -r disk.dd`; check whether the listing shows more than one entry sharing the same base filename (indicating named streams).
3. Run `istat -o <offset> disk.dd <inode>` to enumerate all `$DATA` attributes and their attribute IDs.
4. For each non-default (named) `$DATA` attribute, extract with `icat -o <offset> disk.dd <inode>-<type>-<id> > stream_output`.
5. Run `file stream_output` and inspect content (hexdump, `strings`, or direct viewing depending on apparent type) to check for the flag or further encoded/embedded data.
6. If working on a live Windows VM instead of a raw image, substitute `Get-Item -Stream *` and `Get-Content -Stream <name>` for steps 2–4.

**Example**

Given `istat` output on inode `9231` showing:
```
Type: $DATA (128-3)   Name: N/A     Resident   size: 40
Type: $DATA (128-4)   Name: secret  Resident   size: 512
```
This indicates a default 40-byte stream and a named `secret` stream of 512 bytes on the same inode. Extracting attribute `128-4` specifically (via `icat -o <offset> disk.dd 9231-128-4`) would retrieve the 512-byte hidden stream, separate from the visible 40-byte default content.

I cannot verify that any specific CTF challenge you may encounter will present ADS content in exactly this attribute-ID format, since output formatting can vary by Sleuth Kit version. [Unverified]

### NTFS File with Multiple Data Streams (svg_diagram)

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 300">
\<style\>
  text { font-family: monospace; font-size: 13px; fill: #222; }
  .title { font-size: 15px; font-weight: bold; }
  .box { fill: #eef3fb; stroke: #35507a; stroke-width: 1.5; }
  .attr { fill: #fff7e6; stroke: #b8860b; stroke-width: 1; }
  .hidden { fill: #fde8e8; stroke: #a83232; stroke-width: 1; }
\</style\>
<text x="20" y="25" class="title">NTFS File with Multiple Data Streams (svg_diagram)</text>

<rect x="30" y="50" width="660" height="230" class="box" rx="6" />
<text x="45" y="75" font-weight="bold">MFT Record (inode 9231) - file.txt</text>

<rect x="50" y="90" width="600" height="50" class="attr" rx="4" />
<text x="60" y="110">$DATA (unnamed / default stream)</text>
<text x="60" y="128">file.txt : visible content, shown by dir / Explorer / ls-equivalents</text>

<rect x="50" y="150" width="600" height="60" class="hidden" rx="4" />
<text x="60" y="172">$DATA (named stream: "secret")</text>
<text x="60" y="190">file.txt:secret : hidden content</text>
<text x="60" y="205">Not shown by default listing tools</text>

<rect x="50" y="220" width="600" height="40" class="attr" rx="4" />
<text x="60" y="245">Discovered via: istat (attribute enumeration), fls (stream-aware listing), Get-Item -Stream *</text>
</svg>

### ADS Discovery Flow

```mermaid
flowchart TD
    A[Obtain file or disk image] --> B{Live Windows system?}
    B -->|Yes| C[Get-Item -Path file -Stream *]
    B -->|No, raw image| D[mmls to find NTFS partition offset]
    D --> E[fls -o offset -r disk.dd]
    E --> F[istat -o offset disk.dd inode]
    F --> G{Multiple $DATA attributes found?}
    C --> H{Multiple streams listed?}
    G -->|Yes| I[icat each named attribute separately]
    H -->|Yes| J[Get-Content -Stream name]
    G -->|No| K["Likely no ADS present [Inference]"]
    H -->|No| K
    I --> L[Inspect extracted stream content]
    J --> L
```

**Related Topics**

- MFT attribute enumeration and resident vs non-resident $DATA attributes
- PowerShell `Unblock-File` and Zone.Identifier ADS (used by Windows to track downloaded-file origin)
- ADS as a malware persistence/execution technique (loading and running code from a named stream)
- Cross-filesystem transfer effects on ADS survival (NTFS-to-NTFS vs NTFS-to-FAT/exFAT/ext)
- Sleuth Kit attribute ID conventions and version-dependent output formatting differences

I cannot verify claims about Windows version-specific behavior, specific challenge implementations, or tool output formatting beyond what is documented in general NTFS/Sleuth Kit references, since I have no direct access to test these against a live system or a specific challenge file in this conversation. Some statements above are labeled [Inference] or [Unverified] because they represent reasoned technical expectations rather than confirmed, sourced facts.