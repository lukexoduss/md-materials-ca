## File Carving and Fragmented Data Recovery

### Why Carving Is Different From Extraction

File carving recovers data based purely on content signatures — header/footer patterns, internal structure — with no reliance on filesystem metadata at all. This matters because the metadata is exactly what's often missing or misleading in a CTF: deleted files, formatted partitions, raw network captures, or data hidden outside any recognized filesystem structure all require carving rather than normal extraction. The core challenge is that carving is inherently heuristic — it can produce false positives, truncated files, and fragmented data that needs manual reassembly.

### Core Identification Steps

1. Determine whether normal extraction (mounted filesystem, `binwalk -e`) has already been exhausted before reaching for carving — carving is a fallback, not a first step, since it's slower and noisier.
2. Identify whether the target data is contiguous or likely fragmented (fragmentation is common in used filesystems, less common in freshly-imaged or purpose-built CTF images).
3. Choose a carving tool based on target file type — generic carvers work broadly but miss format-specific nuances that specialized tools handle better.
4. Validate every carved output — signature-based carving produces false positives (a header match with no valid trailing structure) that need filtering.
5. If exact carving fails, consider fragment-recovery/reassembly techniques for split files before concluding the data is unrecoverable.

### Tool-and-Command Cheatsheet

```
# Generic signature-based carving
foremost -i disk.img -o output/
foremost -t jpg,pdf,zip -i disk.img -o output/    # restrict to known types, reduces noise

scalpel disk.img -o output/                        # config-driven, similar to foremost

binwalk -e disk.img                                 # good for embedded/appended data in single files
binwalk --dd='.*' disk.img -e                        # carve all recognized signatures

# Photorec for broader/damaged filesystem recovery
photorec disk.img

# Manual carving when automated tools miss a known offset
dd if=disk.img of=carved_file bs=1 skip=<start_offset> count=<length>
# Or using head/tail combinations for byte-range extraction
dd if=disk.img of=carved_file bs=1 skip=<offset> count=<size>

# Validate carved output
file carved_file
xxd carved_file | head        # check header integrity
xxd carved_file | tail        # check trailer/footer integrity where format requires one

# Bulk validate a directory of carved candidates
for f in output/*; do echo "$f: $(file -b "$f")"; done
```

### Branching Decision Tree

```mermaid
flowchart TD
    A[Normal extraction/mount exhausted, target still missing] --> B{Target likely a known common format?}
    B -- Yes --> C[Run foremost/scalpel restricted to that type]
    B -- Unknown/mixed --> D[Run binwalk -e and/or photorec broadly]
    C --> E{Carved files validate as intact?}
    D --> E
    E -- Yes --> F[Proceed to analyze carved artifact as new file]
    E -- No, truncated/corrupted --> G{Fragmentation suspected?}
    G -- Yes --> H[Attempt manual reassembly via offset mapping across fragments]
    G -- No --> I[Header matched but structure invalid - likely false positive, discard]
    H --> J{Reassembly produces valid file?}
    J -- Yes --> F
    J -- No --> K[Escalate to manual hex-level offset search for true boundaries]
    K --> L{Manual boundaries found?}
    L -- Yes --> M[Extract via dd with confirmed offset/length]
    L -- No --> N[Data likely deliberately obfuscated beyond carving - pivot to entropy/stego analysis]
    M --> F
```

### Investigative Question Order

1. Have I actually exhausted `binwalk -e` and normal filesystem extraction before starting a broader carve, or am I carving prematurely?
2. What file type(s) am I actually looking for — does the prompt or context narrow this enough to restrict the carve and cut false positives?
3. Does each carved candidate validate structurally (correct header AND correct footer/internal consistency), or only match the header signature?
4. If a carve is truncated, is the missing data due to fragmentation (recoverable via reassembly) or genuine data loss/corruption?
5. If automated carving fails entirely, can I manually identify start/end offsets via hex inspection and extract with `dd`?

### Common Red Herrings and Misdiagnosis Traps

- Running an unrestricted carve on a large image and drowning in false-positive header matches instead of narrowing the search by expected file type first.
- Treating any header-signature match as a valid file without checking the footer/trailer or internal structure — many carved "hits" are false positives from coincidental byte sequences.
- Assuming a truncated carved file is unrecoverable when it's actually a fragmentation issue solvable by locating and reassembling the remaining piece elsewhere in the image.
- Forgetting that some formats have no fixed-length footer (making automatic carving inherently ambiguous) and require manual boundary determination via structural knowledge of that format.
- Carving directly on a mounted mirror/writable copy and inadvertently modifying the source data before completing analysis — always carve from a read-only or copied image.

### Getting Unstuck Checklist

- If a specialized carving tool exists for the suspected format (e.g., format-specific PNG/ZIP repair tools), prefer it over generic carvers for better structural validation.
- Cross-reference carved file sizes against what's plausible for the challenge context — an implausibly tiny or huge carved candidate is a signal to re-examine offsets.
- If fragmentation is suspected, search for a second header/signature instance elsewhere in the image that might represent the continuation of the same file.
- Manually inspect bytes immediately before a carved header and immediately after a truncated end — the true boundary is sometimes just outside the tool's default detection window.
- If carving genuinely produces nothing valid, reconsider whether the data was ever filesystem-resident at all — it may require memory or network-capture analysis instead.

**Related Topics**
- Format-Specific Repair Tools for Corrupted Carved Files
- Fragment Reassembly Strategies for Split File Recovery
- Distinguishing False-Positive Header Matches From Genuine Files
- Manual Hex-Level Boundary Determination for Footerless Formats
- Cross-Source Pivoting When Carving Yields No Valid Data