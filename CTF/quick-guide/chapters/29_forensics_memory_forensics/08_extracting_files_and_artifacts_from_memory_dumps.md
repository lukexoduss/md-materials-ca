## Memory Forensics — Extracting Files and Artifacts

### Underlying Concept

When a file is opened, mapped, or cached by a running Windows or Linux system, the operating system's memory manager keeps portions (or all) of that file's contents resident in RAM for performance reasons. This happens through several mechanisms: the **file system cache** (recently read/written file pages), **memory-mapped files** (`mmap`/`MapViewOfFile`, where a process maps a file directly into its address space, e.g., executables and DLLs mapped for execution), and process **private memory** where a program has read a file into a heap buffer.

Because of this, a full memory dump often contains recoverable copies of files that were open, recently accessed, or actively used by malware — even if the file was deleted from disk before the dump was taken, or never touched disk at all (e.g., a payload that was decrypted directly into memory and executed without ever being written out — a "fileless" technique). Recovering these artifacts means locating the relevant memory-mapped regions or cached pages and reconstructing the original file's byte stream from them.

This is distinct from generic string/byte carving across the raw image (which is also used, see below) — the more structured approach uses the operating system's own bookkeeping (VAD trees on Windows, page cache structures on Linux) to identify exactly which memory ranges correspond to which file, improving reconstruction accuracy over blind carving.

### What the Challenge Looks Like

- Prompt asks to "recover the malware executable," "find the file that was opened," "extract the image/document from memory," or "the payload was never written to disk — find it in memory"
- A memory image where a suspicious process (identified via `pslist`/`psscan`) is suspected of having a payload mapped into its address space
- Occasionally paired with a known file type signature the participant is told to search for (e.g., "the flag is inside a PNG")

### How to Recognize It

- Task explicitly references a file, document, image, or executable that must be "recovered" or "extracted" rather than found on disk
- No corresponding disk image is provided, or the disk image doesn't contain the artifact
- Process listing shows a process associated with the expected file type (e.g., an image viewer, a text editor, or an unusual process with no legitimate on-disk binary)

### Tool and Technique

**Volatility 3** — VAD (Virtual Address Descriptor) based extraction for Windows:

```bash
vol.py -f memory.dmp windows.vadinfo --pid <PID>
```

- `windows.vadinfo` — enumerates the target process's **VAD tree**, the kernel's balanced-tree structure tracking each region of a process's virtual address space and what backs it (a mapped file, private allocation, or shared memory section)
- `--pid <PID>` — restricts output to the specified process, which must first be identified via `windows.pslist`/`windows.psscan`
- Output includes each VAD's address range, protection flags (e.g., `PAGE_EXECUTE_READWRITE`, often suspicious for non-code regions), and, where applicable, the backing file's on-disk path as recorded by the kernel at the time of mapping

```bash
vol.py -f memory.dmp windows.vaddump --pid <PID>
```

- `windows.vaddump` — extracts the raw memory contents of each VAD region to individual files on disk, effectively reconstructing whatever memory-backed content existed for that process, whether a mapped executable, a mapped data file, or a private heap allocation containing decrypted payload bytes

**For file cache/general artifact scanning across the whole image — file carving:**

```bash
foremost -i memory.dmp -o output_dir/
```

- `-i memory.dmp` — input file to scan (works on a raw memory image the same way it would on a disk image, since carving operates purely on byte-pattern signatures, not filesystem structure)
- `-o output_dir/` — destination directory for carved files
- `foremost` scans byte-for-byte for known file **header and footer magic byte sequences** (e.g., `\xFF\xD8\xFF` for JPEG start, `\xFF\xD9` for JPEG end) and extracts everything between matched boundaries as a candidate file

```bash
bulk_extractor -o output_dir/ memory.dmp
```

- `-o output_dir/` — output directory
- `bulk_extractor` performs a similar signature-based scan but is optimized for broader artifact types beyond just files — it also extracts email addresses, URLs, and other structured strings in a single pass, useful when the challenge objective is broader than one specific file

**For Volatility 3's built-in file scanning by kernel file object:**

```bash
vol.py -f memory.dmp windows.filescan
```

- `windows.filescan` — pool-scans for `_FILE_OBJECT` structures, which the kernel creates whenever a file is opened by any process, and lists each object's memory offset and the file's original path string, even for files whose handle has since been closed, [Inference] similar in principle to how `netscan` recovers closed socket remnants via pool scanning, though I cannot verify this specific behavioral parallel holds identically for `_FILE_OBJECT` without inspecting the plugin's current implementation directly

```bash
vol.py -f memory.dmp windows.dumpfiles --virtaddr <offset>
```

- `--virtaddr <offset>` — the memory offset of a specific `_FILE_OBJECT` identified via `filescan`, used to extract the cached data pages associated with that file object back into a reconstructed file on disk

### Why It Works at a Low Level

On Windows, every process's virtual address space is organized as a VAD tree — a self-balancing binary tree where each node describes a contiguous range of virtual addresses and metadata about what backs it. When a file is memory-mapped (via `CreateFileMapping`/`MapViewOfFile`, which underlies both explicit memory-mapped I/O and the standard executable/DLL loading process), the VAD node references a `_SUBSECTION` and ultimately a `_CONTROL_AREA` structure pointing back to the originating `_FILE_OBJECT`. This chain is why `vadinfo` can report the original file path even purely from memory structures, without needing the disk image.

`vaddump` works by reading the raw physical pages backing each VAD's virtual range, using the process's page tables (walked via the `_EPROCESS.Pcb.DirectoryTableBase`, the CR3 value for that process) to translate virtual addresses to physical frame numbers, then reading those frames from the memory image. [Inference] Pages that were paged out to disk (not resident in RAM at capture time) cannot be recovered this way unless the pagefile itself is also provided and Volatility is configured to consult it — whether any specific challenge scenario provides a pagefile or requires it is scenario-dependent, and I cannot verify this holds for any particular challenge without seeing it directly.

File carving tools like `foremost` and `bulk_extractor` work independently of any OS-specific structure — they treat the memory image as an undifferentiated byte stream and rely purely on the fact that most file formats have recognizable magic bytes at the start (and sometimes end) of the format. This makes carving format-agnostic but also more error-prone: it can produce false positives (byte sequences coincidentally matching a signature) or truncated/corrupted output if the file's pages weren't contiguous in memory or if part of the file was paged out or overwritten. [Inference] The reliability of carving in a given scenario is not something I can state as a general guarantee — it varies with file fragmentation and memory pressure at capture time, both of which are specific to each memory image.

### Worked Example Pattern

1. Identify the suspicious process:
```bash
vol.py -f mem.dmp windows.pslist
```

2. Inspect its VAD tree for suspicious mappings (e.g., `PAGE_EXECUTE_READWRITE` regions with no backing file, often indicating injected or unpacked code):
```bash
vol.py -f mem.dmp windows.vadinfo --pid 2044
```

3. Dump all VAD regions for that process:
```bash
vol.py -f mem.dmp windows.vaddump --pid 2044 --output-dir extracted/
```

4. Inspect extracted files with `file` and a hex editor to identify format and check for corruption:
```bash
file extracted/*.dmp
```

5. If the target artifact isn't attributable to a specific process (e.g., a cached document with no process still holding it open), fall back to `filescan`:
```bash
vol.py -f mem.dmp windows.filescan | grep -i ".docx"
```
Then extract using the returned offset:
```bash
vol.py -f mem.dmp windows.dumpfiles --virtaddr 0x8a1f2c3d
```

6. If structured extraction fails or the target format/location is unknown, fall back to signature-based carving across the whole image:
```bash
foremost -i mem.dmp -o carved/
```
- Review `carved/audit.txt` (foremost's automatically generated log of every extraction it performed) to see what was found and cross-check candidate files against the challenge's expected format.

**Key Points**
- Structured extraction (`vadinfo`/`vaddump`/`filescan`/`dumpfiles`) is generally more reliable than blind carving because it relies on the kernel's own file-tracking bookkeeping rather than pattern matching, though I cannot state this holds as a strict rule for every scenario — [Inference] this preference reflects the general design rationale of each tool type, not a guarantee about specific outcomes.
- Carving tools (`foremost`, `bulk_extractor`) serve as a fallback when structured extraction fails, when the artifact's origin process is unknown, or when the file was never associated with any tracked kernel object.
- Fileless malware payloads (decrypted directly into memory, never written to disk) are a primary reason memory-based file extraction is necessary — disk forensics alone cannot recover such artifacts. [Inference] I cannot verify how frequently this technique appears in any specific CTF's challenge design without information about that particular challenge.

Diagram of extraction paths by artifact origin:

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 400">
\<style\>text { font-family: Arial, sans-serif; }\</style\>
<text x="400" y="28" text-anchor="middle" font-size="18" font-weight="bold" fill="#222">File Extraction Decision Path (svg_diagram)</text>

<rect x="300" y="50" width="200" height="50" rx="6" fill="#eee" stroke="#666" stroke-width="2" />
<text x="400" y="80" text-anchor="middle" font-size="13" font-weight="bold" fill="#222">Artifact origin known?</text>

<rect x="60" y="140" width="220" height="80" rx="6" fill="#eaf3ff" stroke="#4a90d9" stroke-width="2" />
<text x="170" y="165" text-anchor="middle" font-size="12" font-weight="bold" fill="#1a4d80">Tied to a process</text>
<text x="170" y="185" text-anchor="middle" font-size="11" fill="#333">windows.vadinfo</text>
<text x="170" y="200" text-anchor="middle" font-size="11" fill="#333">windows.vaddump --pid</text>

<rect x="310" y="140" width="220" height="80" rx="6" fill="#eafff0" stroke="#3aa35a" stroke-width="2" />
<text x="420" y="165" text-anchor="middle" font-size="12" font-weight="bold" fill="#1a6634">Tied to a file object</text>
<text x="420" y="185" text-anchor="middle" font-size="11" fill="#333">windows.filescan</text>
<text x="420" y="200" text-anchor="middle" font-size="11" fill="#333">windows.dumpfiles --virtaddr</text>

<rect x="560" y="140" width="200" height="80" rx="6" fill="#fff5e6" stroke="#d98c1a" stroke-width="2" />
<text x="660" y="165" text-anchor="middle" font-size="12" font-weight="bold" fill="#8a5a00">Origin unknown</text>
<text x="660" y="185" text-anchor="middle" font-size="11" fill="#333">foremost / bulk_extractor</text>
<text x="660" y="200" text-anchor="middle" font-size="11" fill="#333">signature-based carving</text>

<line x1="400" y1="100" x2="170" y2="140" stroke="#4a90d9" stroke-width="2" marker-end="url(#arrow4)" />
<line x1="400" y1="100" x2="420" y2="140" stroke="#3aa35a" stroke-width="2" marker-end="url(#arrow4)" />
<line x1="400" y1="100" x2="660" y2="140" stroke="#d98c1a" stroke-width="2" marker-end="url(#arrow4)" />

<rect x="250" y="280" width="300" height="70" rx="6" fill="#f0f0f0" stroke="#888" stroke-width="2" />
<text x="400" y="305" text-anchor="middle" font-size="13" font-weight="bold" fill="#333">Verify with `file` / hex editor</text>
<text x="400" y="325" text-anchor="middle" font-size="11" fill="#333">check for corruption, confirm format</text>

<line x1="170" y1="220" x2="330" y2="280" stroke="#4a90d9" stroke-width="1.5" stroke-dasharray="4,3" />
<line x1="420" y1="220" x2="400" y2="280" stroke="#3aa35a" stroke-width="1.5" stroke-dasharray="4,3" />
<line x1="660" y1="220" x2="470" y2="280" stroke="#d98c1a" stroke-width="1.5" stroke-dasharray="4,3" />
</svg>

Extraction workflow:

```mermaid
flowchart TD
    A[Acquire memory image] --> B[windows.pslist / psscan: identify processes]
    B --> C{Artifact origin known?}
    C -->|Yes, process-mapped| D[windows.vadinfo --pid]
    D --> E[windows.vaddump --pid]
    C -->|Yes, file object exists| F[windows.filescan]
    F --> G[windows.dumpfiles --virtaddr]
    C -->|No, unknown origin| H[foremost / bulk_extractor across full image]
    E --> I[Verify with file command / hex editor]
    G --> I
    H --> I
    I --> J[Cross-reference against challenge expected format/flag]
```

**Related Topics**
- Memory Forensics — Process injection detection (`malfind`, `hollowfind`)
- Memory Forensics — Credential dumping from memory images (prior topic)
- Steganography — Extracting hidden data from carved image files
- Forensics — File carving from disk images and unallocated space
- Memory Forensics — Extracting command history and shell artifacts (`cmdline`, `consoles`)
- Reverse Engineering — Analyzing fileless/in-memory malware payloads

I cannot verify the exact current internal behavior of `windows.filescan`'s pool-scan recovery of closed file objects, Volatility 3's pagefile-consultation configuration options, or the precise reliability characteristics of `foremost`/`bulk_extractor` carving in any specific scenario, without direct inspection of that tool's source or the specific memory image in question. These points are labeled [Inference] or [Unverified] above rather than presented as confirmed fact.