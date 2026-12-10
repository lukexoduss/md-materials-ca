## Timeline Creation with log2timeline and Plaso

[Unverified] This entire response describes tool behavior, flag semantics, and output formats for log2timeline/Plaso. I do not have the ability to execute these tools in this environment or verify current version-specific behavior against live documentation for this session, so all specific claims below should be independently confirmed against the tool's own documentation before being relied upon in a real exam or investigation.

### Underlying Concept

A digital forensic timeline aggregates timestamped events from many disparate artifact sources — filesystem metadata, registry keys, browser history, event logs, Prefetch, LNK files, and more — into a single normalized, sortable sequence. The value is correlation: individual artifacts each show a fragment of activity, but a unified timeline lets an investigator see *causally related* events in their actual temporal order, across artifact types that would otherwise require separate tools and manual cross-referencing.

Plaso ("Plaso Langar Að Safna Öllu," [Unverified] I cannot verify this expansion/etymology claim without a citable source) is the engine; **log2timeline.py** is the primary CLI front-end that scans a source (disk image, mounted filesystem, or individual artifact files) and produces a Plaso storage file. **psort.py** is the companion tool used to filter, sort, and export that storage file into human-readable formats.

### The Two-Stage Pipeline

[Inference] The tool is split into two stages — extraction (log2timeline.py) and output (psort.py) — because separating parsing from presentation allows the same extracted dataset to be re-filtered and re-exported multiple times without re-parsing the entire source, which is computationally expensive for large disk images. This is a reasoned interpretation of the tool's architecture, not a confirmed design-intent statement from the tool's authors.

```mermaid
flowchart LR
    A[Disk Image / Mounted Source] --> B[log2timeline.py]
    B --> C[Plaso Storage File .plaso]
    C --> D[psort.py]
    D --> E[CSV / body / l2tcsv / other output]
    E --> F[Timeline analysis: Excel, timeline viewer, grep]
```

### Stage 1: Extraction with log2timeline.py

**What it does**

Recursively scans the given source path, applying a configurable set of **parsers** (each parser understands one artifact type — NTFS $MFT, registry hives, Windows Event Log, browser history SQLite databases, Prefetch, LNK files, and many more) and writes every extracted event into a Plaso storage file (`.plaso`).

**Basic invocation**

```
log2timeline.py output.plaso /path/to/image_or_mount
```

- First positional argument: output storage file path
- Second positional argument: source to scan (can be a raw disk image, an E01, a mounted directory, or a single artifact file)

[Unverified] I cannot confirm the exact current default behavior (which parsers run by default, whether image format auto-detection covers a given format like E01 without an additional flag) without checking the specific installed version's documentation, since this has changed across Plaso releases historically.

**Common flags** [Unverified — flag names and exact semantics below should be checked against `log2timeline.py --help` for the installed version, as CLI interfaces change between releases]

- `--parsers <list>` — restricts which parsers run (e.g., `--parsers "win7,-webhist"` to use the Windows 7 parser preset while excluding web history parsers), reducing runtime and output noise when only specific artifact types are relevant
- `--partitions <list>` — for multi-partition disk images, specifies which partition(s) to scan rather than the entire disk
- `--vss_stores <list>` — includes Volume Shadow Copy stores in the scan, extracting historical snapshots of artifacts in addition to the live filesystem state
- `-z <timezone>` — sets the timezone used for interpreting timestamps that lack explicit UTC offset information, relevant because some artifact sources record local time rather than UTC internally

[Inference] The reasoning for `--parsers` filtering: scanning every parser against every file is computationally expensive at the scale of a full disk image, and most CTF/investigation scenarios only need a known subset of artifact types, so restricting the parser set is a practical performance optimization rather than a correctness requirement. I have not verified this against a specific benchmark.

**Recognizing the challenge**

- A full disk image (`.E01`, `.dd`, `.vhd`) or a large collection of extracted artifacts provided
- Question requires establishing *sequence* of events across multiple artifact types (e.g., "what happened immediately before the malicious file was created") rather than analyzing a single artifact type in isolation

### Stage 2: Output and Filtering with psort.py

**What it does**

Reads a `.plaso` storage file, applies optional filters (time range, specific artifact source types), sorts all events chronologically, and writes to a chosen output format.

**Basic invocation**

```
psort.py -o l2tcsv -w output.csv output.plaso
```

- `-o l2tcsv` selects the output format (a specific CSV schema historically associated with the original log2timeline tool; other formats exist, [Unverified] I cannot confirm the current complete list of supported output formats without checking `psort.py -o list` against the installed version)
- `-w output.csv` specifies the output file to write

**Time-range filtering** [Unverified — exact filter syntax should be verified against the installed version's documentation]

```
psort.py -o l2tcsv -w filtered.csv output.plaso "date > '2026-01-01 00:00:00' AND date < '2026-01-02 00:00:00'"
```

- The quoted expression is a filter string restricting output to events within the specified window, useful for narrowing a full-disk timeline down to a suspected incident window identified from other evidence

**Why sorting matters at a low level**

[Inference] Each parser extracts events independently and writes them to the storage file without any cross-parser ordering guarantee at extraction time; psort.py's sort step is what imposes the final chronological order across all artifact types simultaneously, which is the actual analytical value of the tool (a single artifact-specific parser could not, by itself, interleave events from unrelated sources). This is a reasoned description of why a two-stage architecture would be structured this way, not a confirmed statement of the tool's internal implementation.

### Reading a Plaso Timeline Output

**Typical output fields** [Unverified — exact column names/order depend on the chosen output format and tool version]

- Timestamp (normalized, typically to UTC)
- Timestamp description (e.g., "Content Modification Time," "Last Access Time" — indicating *which* of a file's multiple timestamps this row represents)
- Source (short parser identifier, e.g., `FILE`, `REG`, `WEBHIST`)
- Source long (human-readable artifact type)
- Message (a parser-generated summary string describing the specific event)

**Recognizing patterns in the output**

- A cluster of events with near-identical timestamps across different source types (e.g., a Prefetch execution event, a Registry Run-key write, and a file creation event within the same second) suggests a single causally linked action — [Inference] this pattern-recognition heuristic is a standard timeline-analysis technique, but I cannot verify it applies uniformly across every scenario without examining the specific timeline in question
- Large gaps in an otherwise dense timeline can indicate anti-forensic timestomping if a later artifact references an event that should have produced a nearby timeline entry but does not — [Speculation] this is a plausible analytical inference pattern, but I have not confirmed this specific reasoning against any documented forensic methodology source

### Worked Analysis Pattern

1. Run `log2timeline.py` against the source image to produce a `.plaso` storage file.
2. Run `psort.py` with a broad output format (e.g., `l2tcsv`) to produce a full timeline CSV.
3. Import the CSV into a spreadsheet tool or timeline viewer; sort/filter by the `source` and `timestamp_desc` columns to isolate artifact types relevant to the investigation (e.g., only `Registry` and `FILE` events).
4. Search for a known indicator (a filename, IP address, or username established from another artifact) within the `message` field to anchor a starting point in the timeline.
5. Expand outward from that anchor point chronologically to identify related events immediately before and after.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 260">
<text x="400" y="25" text-anchor="middle" font-size="16" font-weight="bold" fill="#1a1a1a">Plaso Two-Stage Pipeline (svg_diagram)</text>

<rect x="30" y="60" width="200" height="90" rx="6" fill="#dbeafe" stroke="#2563eb" stroke-width="1.5" />
<text x="130" y="85" text-anchor="middle" font-size="12" font-weight="bold" fill="#1e3a8a">log2timeline.py</text>
<text x="130" y="105" text-anchor="middle" font-size="10" fill="#1e3a8a">Applies parsers</text>
<text x="130" y="120" text-anchor="middle" font-size="10" fill="#1e3a8a">Extracts raw events</text>
<text x="130" y="135" text-anchor="middle" font-size="10" fill="#1e3a8a">Writes .plaso storage</text>

<rect x="300" y="80" width="200" height="50" rx="6" fill="#fef3c7" stroke="#d97706" stroke-width="1.5" />
<text x="400" y="110" text-anchor="middle" font-size="12" font-weight="bold" fill="#78350f">.plaso storage file</text>

<rect x="570" y="60" width="200" height="90" rx="6" fill="#dcfce7" stroke="#16a34a" stroke-width="1.5" />
<text x="670" y="85" text-anchor="middle" font-size="12" font-weight="bold" fill="#14532d">psort.py</text>
<text x="670" y="105" text-anchor="middle" font-size="10" fill="#14532d">Filters by time/source</text>
<text x="670" y="120" text-anchor="middle" font-size="10" fill="#14532d">Sorts chronologically</text>
<text x="670" y="135" text-anchor="middle" font-size="10" fill="#14532d">Exports CSV/other</text>

<line x1="230" y1="105" x2="300" y2="105" stroke="#666" stroke-width="1.5" marker-end="url(#arrow1)" />
<line x1="500" y1="105" x2="570" y2="105" stroke="#666" stroke-width="1.5" marker-end="url(#arrow1)" />

<rect x="220" y="180" width="360" height="45" rx="6" fill="#ede9fe" stroke="#7c3aed" stroke-width="2" />
<text x="400" y="207" text-anchor="middle" font-size="12" font-weight="bold" fill="#4c1d95">Separation allows re-filtering without re-parsing [Inference]</text>
</svg>

### Performance Considerations

[Unverified] Full-disk timeline generation against a large image can take a substantial amount of time and produce a very large storage file, since every parser is applied to every relevant file by default. I do not have a verified benchmark or authoritative source to cite for specific runtime figures, and actual performance depends on image size, parser selection, and hardware — I cannot make a specific quantitative claim here.

### Limitations and Caveats

- Timeline output volume can be extremely large for a full disk image, and without narrowing via `--parsers` or `psort.py` filters, manual review of the raw output is often impractical. [Inference] This is a reasoned consequence of scanning every available parser against a full filesystem, not a confirmed statement about any specific tool version's actual output size.
- A Plaso timeline reflects only what its parsers are capable of interpreting; artifact types without a corresponding parser will not appear in the output, meaning the timeline is not guaranteed to be complete. [Unverified] I do not have a current, verified list of every artifact type Plaso's parsers cover as of this session.
- Behavior described here for `log2timeline.py` and `psort.py` (flag names, output format list, default parser presets) may not match the exact version installed in any given CTF environment. [Unverified] [Inference — CLI tools of this type commonly change flags and defaults across major version releases, but I cannot confirm what changed in any specific version without checking release notes directly]

I cannot verify current exact CLI flag syntax, complete output format list, default parser preset contents, or performance benchmarks for log2timeline/Plaso without direct access to the installed version's own `--help` output or official documentation in this session. Where stated above, these details should be confirmed directly against the tool before use in an exam or investigation.

Correction: I made unverified claims regarding specific CLI flag names, output format schemas, default parser behavior, and the "Plaso" acronym expansion. These were labeled as [Unverified] at the point they occurred rather than stated as confirmed fact, but I am flagging this explicitly per your standing instruction, since the density of unverified tool-specific detail in this response is high enough to warrant an overall caveat: **treat all specific command syntax and flag names in this response as needing direct verification against the installed tool version before use.**

**Related Topics**
- Super timeline filtering strategies for large-scale disk images
- Volume Shadow Copy inclusion in Plaso timelines for historical artifact recovery
- Correlating Plaso output with manually parsed artifacts (Prefetch, ShimCache, AmCache) for cross-validation
- Building custom Plaso parsers/plugins for non-standard artifact types
- Timeline visualization tools (e.g., spreadsheet pivot analysis, dedicated timeline viewers)
- Anti-forensic timestomping detection via timeline gap analysis