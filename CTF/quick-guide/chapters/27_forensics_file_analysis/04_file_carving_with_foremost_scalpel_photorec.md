## File Carving: foremost, scalpel, photorec

### Underlying Concept

File carving is the recovery of files from a raw data stream (a disk image, memory dump, or unstructured binary blob) without relying on filesystem metadata such as directory entries, inodes, or a file allocation table. This matters because deleted files, damaged filesystems, or raw dumps often retain the actual file *content* on disk even when the filesystem's bookkeeping structures no longer point to it.

Carving tools work by scanning the byte stream for known **file signatures** (magic numbers marking the start of a file) and, where possible, corresponding **end-of-file markers** or **length fields** marking where the file's data ends. Once a start and end boundary are identified, the tool extracts (carves out) that byte range as a standalone file.

$$\text{Carved File} = \text{Data}[\text{offset}_{\text{start}} : \text{offset}_{\text{end}}]$$

Where $\text{offset}_{\text{start}}$ is located by matching a known magic number and $\text{offset}_{\text{end}}$ is determined either by a format-specific footer signature, a declared length field, or (in the weakest case) a fixed maximum carve size when no reliable end marker exists.

This is a different technique from the manual signature-searching shown in the earlier hex editor topic — carving tools automate that search across an entire image and apply it to every known format signature in their configuration, rather than a single manually identified offset.

### What the Challenge Looks Like

- A raw disk image (`.dd`, `.img`, `.raw`) or memory dump provided without a mounted or intact filesystem
- A challenge stating files were "deleted" and need to be "recovered"
- A large binary blob (sometimes labeled as network capture memory, RAM dump, or "corrupted drive") where the flag is inside one of several embedded files
- A scenario where `binwalk` or manual hex inspection has already shown multiple file signatures present in a single blob, and full automated extraction is needed

### How to Recognize It

Signal words: "deleted," "recover," "disk image," "raw dump," "unallocated space," "corrupted filesystem," "memory dump." This differs from the polyglot-file scenario in the hex editor topic (a single file with one embedded second file) in that carving challenges typically involve larger images with potentially many recoverable files, and the filesystem structure itself may be partially or fully unusable.

### Tool 1: `foremost`

`foremost` is a command-line carving tool that scans input data for a configurable set of file-type signatures.

```bash
foremost -i disk.img -o output_dir
```

- `-i disk.img` — specifies the input file (the raw image or blob to scan)
- `-o output_dir` — specifies the output directory; `foremost` requires this directory to not already exist, or to be empty, depending on version behavior. [Unverified] — I cannot verify current version-specific behavior on this point without checking the tool's current documentation.

```bash
foremost -t jpg,pdf,zip -i disk.img -o output_dir
```

- `-t jpg,pdf,zip` — restricts carving to the specified file types, reducing runtime and false-positive noise compared to scanning for every supported type.

```bash
foremost -v -i disk.img -o output_dir
```

- `-v` — verbose mode, printing progress and matched signatures as the scan proceeds, useful for gauging scan progress on large images and for early confirmation that expected file types are being found.

Output structure: `foremost` creates subdirectories per file type inside the output directory (e.g., `output_dir/jpg/`, `output_dir/pdf/`) along with an `audit.txt` log file listing each carved file's offset and size.

**Why it works at a low level:** `foremost` matches against a signature configuration file (`foremost.conf`) defining header and footer byte sequences per file type. For formats with reliable footer markers (like JPEG's `FF D9`), it extracts data between matched header and footer. For formats without a consistent footer, it falls back to a maximum size cutoff, which [Inference] can result in truncated or partially corrupted output when the actual file is smaller than that cutoff and adjacent unrelated data gets included — this is a reasoned expectation based on how signature-only carving without length validation must behave, not a confirmed report of `foremost`'s exact internal fallback logic, which I have not verified against current source code.

### Tool 2: `scalpel`

`scalpel` is a fork of an earlier version of `foremost`, generally noted in public discussion as being optimized for speed and lower memory usage on large images. [Unverified] — I cannot verify current comparative performance benchmarks between `scalpel` and `foremost` without checking up-to-date independent testing; treat any specific speed claim as unconfirmed.

Unlike `foremost`, `scalpel` requires signatures to be explicitly enabled in its configuration file before it will search for them.

```bash
sudo nano /etc/scalpel/scalpel.conf
```

- Opens the configuration file for editing. Each file type entry is commented out (`#`) by default in the shipped config; the relevant lines must be uncommented to enable carving for that type.

Example configuration line (illustrative format):

```
jpg     y     5000000     \xff\xd8\xff     \xff\xd9
```

- `jpg` — the label/type name for this signature rule
- `y` — enabled flag (must be `y` for scalpel to search for this signature; `n` disables it)
- `5000000` — maximum carve size in bytes, used as a safety cutoff if no footer match is found within this range
- `\xff\xd8\xff` — the header byte signature to search for
- `\xff\xd9` — the footer byte signature marking the end of the file

```bash
scalpel disk.img -o output_dir
```

- `disk.img` — input file (positional argument)
- `-o output_dir` — output directory, following the same non-existing/empty-directory convention noted for `foremost`. [Unverified] — exact current requirement not independently confirmed by me.

**Why it works at a low level:** identical underlying signature-matching principle to `foremost`, but the explicit enable/disable configuration step means `scalpel` will only report matches for signatures a user has deliberately turned on — reducing false positives at the cost of requiring the user to know or guess relevant file types in advance.

### Tool 3: `photorec`

`photorec` is part of the `testdisk` toolset and performs signature-based carving with a broader default file-type database and additional filesystem-aware logic layered on top of raw signature matching. [Unverified] — I cannot verify the current exact scope of `photorec`'s filesystem-aware features (e.g., cluster-size alignment optimizations) without checking current official documentation.

```bash
photorec disk.img
```

- Launches an interactive, menu-driven text UI (not a single-shot command like `foremost`/`scalpel`) rather than accepting most options as flags.

Interactive workflow (general steps, exact menu wording may vary by version — [Unverified]):

1. Select the target partition/image region to scan
2. Choose the filesystem type context (e.g., ext, NTFS, FAT, "other"), which [Inference] likely affects how `photorec` interprets cluster boundaries and alignment during carving, though I have not verified the precise internal effect of this selection.
3. Choose whether to scan the whole disk image or only unallocated space (if filesystem metadata is still partially readable)
4. Select an output directory for recovered files
5. Start the scan; recovered files are grouped into numbered subdirectories (e.g., `recup_dir.1`, `recup_dir.2`) as each directory fills with a batch of recovered files

Because `photorec` is interactive by default, it is less directly scriptable than `foremost`/`scalpel`, but is commonly used in CTF contexts specifically because its default file-type signature database is described in community writeups as broader out of the box. [Unverified] — I cannot verify this comparative breadth claim from primary documentation at this time.

### Core Concepts to Understand When Carving

1. **Header-only vs. header+footer signatures** — carving accuracy depends heavily on whether the target format has a reliable end marker. ZIP (End of Central Directory record) and JPEG (`FF D9`) carve cleanly; formats without consistent footers rely on size cutoffs and are more prone to truncation or over-inclusion of trailing garbage data.
2. **Fragmentation** — on a real (non-CTF-simplified) filesystem, a file's data blocks may not be contiguous on disk. Simple signature-based carving assumes contiguous data between header and footer, so a fragmented file may carve incorrectly or incompletely. [Inference] CTF-provided images are commonly constructed to avoid fragmentation for the target file specifically, since reliable challenge-solving requires the carve to succeed — but I have not verified this as a universal design pattern across all CTF authors or platforms.
3. **False positives** — a signature byte sequence can coincidentally occur within unrelated binary data (compressed data, executable code), causing carving tools to attempt extraction of a "file" that is not actually a valid instance of that format. Output should always be validated (e.g., with `file`, or by attempting to open it) rather than assumed correct solely because a tool extracted it.
4. **Nested/overlapping carves** — a carved ZIP or archive file may itself contain further embedded files, requiring recursive application of carving or extraction tools (this connects directly to the polyglot/embedded-file concept from the hex editor topic).

### Worked Example

A raw image `evidence.dd` is provided with the description: "The suspect deleted the file before we arrived."

```bash
file evidence.dd
```

- Confirms this is raw binary data (e.g., reported as `data` or a generic block device image) rather than a directly mountable, intact filesystem — indicating carving is the appropriate approach rather than simple file browsing.

```bash
foremost -t jpg,png,zip,pdf -v -i evidence.dd -o carved_output
```

- Restricts the scan to a plausible set of relevant types based on the challenge narrative (a "photo" or "document" is implied), reducing runtime and noise.
- `-v` provides progress visibility during the scan.

```bash
cat carved_output/audit.txt
```

Illustrative output:

```
File: 00000512.jpg
Size: 45231 bytes
Offset: 512

File: 00089344.zip
Size: 12890 bytes
Offset: 89344
```

- Each entry lists the carved file's assigned name (derived from its byte offset), size, and starting offset within the original image — this log is the authoritative record of what was found and where, useful for citing exact evidence locations in a forensic report deliverable.

```bash
file carved_output/jpg/00000512.jpg
exiftool carved_output/jpg/00000512.jpg
```

- Validates the carved file is a genuine, openable JPEG (connecting back to the file-signature verification concept) and then checks it for embedded metadata (connecting to the previous metadata-extraction topic), since a carved image is a strong candidate for containing a directly embedded flag string in a Comment or similar field.

If the carved `.zip` is of interest:

```bash
unzip carved_output/zip/00089344.zip -d extracted_zip
```

- Standard extraction of the recovered archive for further inspection, continuing the investigation into its contents.

### [Inference] Practical Tool Selection Notes

Based on the differing design choices described above (`foremost`'s type-flag simplicity, `scalpel`'s explicit config requirement, `photorec`'s broader interactive scanning), a reasonable approach for a CTF setting is to start with `foremost` for known, narrow file-type targets due to its single-command simplicity, and fall back to `photorec` when the target file type is unknown or when `foremost`/`scalpel` fail to recover anything of interest. This is a reasoned recommendation based on the tools' documented interface differences, not a confirmed best-practice ranking from any authoritative source, and actual effectiveness depends on the specific image and file types involved in a given challenge.

I cannot verify current default configurations, exact CLI flag sets, or version-specific behavioral differences for any of these three tools without checking their current official documentation or source code directly. Readers should confirm exact flags and defaults against the installed version (`foremost -h`, `scalpel -h`, `photorec` in-app help) before relying on them in a timed competition setting.

**Related Topics**

- `binwalk` for combined signature-scanning and recursive extraction (bridges hex-editor manual inspection and full automated carving)
- Filesystem forensics: inode/MFT analysis with `sleuthkit`/`autopsy` as an alternative to signature-only carving
- Memory forensics with `volatility` for carving files directly out of RAM dumps
- Archive-specific carving nuances (ZIP central directory recovery, PDF `%%EOF` markers)
- Anti-carving/anti-forensics: how data can be deliberately fragmented or signature-obscured to defeat carving tools

> Correction: several claims above regarding version-specific tool behavior, comparative performance, and default configurations are labeled [Unverified] because I do not have the ability to check current official documentation or source code in this response; they should not be treated as confirmed facts.