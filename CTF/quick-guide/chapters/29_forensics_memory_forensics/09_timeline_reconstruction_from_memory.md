## Memory Forensics — Timeline Reconstruction

### Underlying Concept

A memory image is a single snapshot in time, but the structures within it retain timestamps recorded at various points before that snapshot was taken: process creation times, file object timestamps, registry key last-write times, network connection creation times, and thread creation times. Timeline reconstruction is the process of collecting all of these scattered, per-artifact timestamps and merging them into a single chronologically ordered sequence, so an analyst can reconstruct the order of events that occurred on the system before acquisition.

This matters because individual artifacts viewed in isolation (a process here, a registry key there, a network connection elsewhere) often don't tell a coherent story on their own. Correlating them by time — "process X was created, 2 seconds later it wrote registry key Y, 1 second after that it opened network connection Z" — reconstructs the actual sequence of an attack or event, which is frequently what a forensics challenge is actually asking for, even when the literal prompt only asks for a single "flag" value.

Most Windows timestamps recovered this way are stored internally as **FILETIME** values: a 64-bit integer representing the number of 100-nanosecond intervals since 1601-01-01 00:00:00 UTC. Correct timeline reconstruction requires converting every recovered FILETIME to a common, human-readable, and consistently-timezoned representation before comparison.

### What the Challenge Looks Like

- Prompt asks "what happened first," "reconstruct the sequence of events," "when was the malware executed relative to the network connection," or asks for a specific ordered narrative rather than a single artifact
- Multiple prior extraction steps (processes, registry, network, files) have already been performed and the challenge's final step is to assemble them coherently
- Sometimes explicitly requests a timeline as the deliverable itself, particularly in Investigation-category or multi-stage forensics challenges

### How to Recognize It

- Task language includes "timeline," "sequence," "order of events," "when did X happen relative to Y," or "reconstruct what happened"
- Challenge provides multiple artifact types (process list, registry, network) that only make sense together
- Often the final stage of a multi-part memory forensics challenge, after individual artifacts have already been extracted in earlier stages

### Tool and Technique

**Volatility 3 — per-plugin timestamp fields:**

Each relevant plugin surfaces its own timestamp field(s) as part of standard output:

```bash
vol.py -f memory.dmp windows.pslist
```

- Reports `CreateTime` (and `ExitTime` if the process has terminated but its `_EPROCESS` structure is still resident) for each process, sourced from the `_EPROCESS.CreateTime`/`ExitTime` FILETIME fields the kernel maintains natively.

```bash
vol.py -f memory.dmp windows.netscan
```

- Reports a `Created` field per connection, sourced from the `_TCP_ENDPOINT`'s internal creation timestamp.

```bash
vol.py -f memory.dmp windows.registry.printkey --key "<path>"
```

- Reports `LastWriteTime` per key, sourced from the `nk` cell's embedded FILETIME field, as covered in the registry extraction topic.

**Volatility 3 — dedicated timeline plugin:**

```bash
vol.py -f memory.dmp timeliner
```

- `timeliner` is a purpose-built plugin that runs a defined set of other plugins internally (process, registry, network, and others depending on version) and aggregates every timestamp-bearing field they produce into one unified, sorted output — [Inference] I cannot verify the exact current list of sub-plugins invoked by `timeliner` in the installed version without checking `vol.py timeliner --help` or the plugin's source directly, since this has changed across Volatility 3 releases.

```bash
vol.py -f memory.dmp timeliner --output=csv
```

- `--output=csv` — formats the aggregated result as CSV, suitable for import into a spreadsheet or a dedicated timeline analysis tool (e.g., a CSV timeline viewer) for manual sorting, filtering, and annotation

### Why It Works at a Low Level

FILETIME's structure (100-nanosecond ticks since 1601-01-01 UTC) is chosen by Windows for consistency across all kernel-level timestamping — process creation, file I/O, registry writes, and network object creation all use the same base representation, which is precisely why timestamps from structurally unrelated kernel objects (an `_EPROCESS` versus an `nk` registry cell versus a `_TCP_ENDPOINT`) can be directly compared once converted to a common format: they share the same epoch and tick resolution at the source.

`timeliner` works by invoking each relevant plugin's normal parsing logic (the same code paths as running each plugin individually) and, rather than only printing human-readable output, capturing each object's timestamp field(s) alongside a description of the artifact, then performing a global sort across all collected `(timestamp, artifact_description)` pairs. [Inference] This means `timeliner`'s coverage is only as complete as the set of plugins it internally invokes — an artifact type not covered by one of its constituent plugins will not appear in its output, so manual timeline assembly using individual plugins may still be necessary for artifact types outside its scope. I cannot verify the exact current scope of plugins `timeliner` covers without checking the installed version's source or documentation directly.

Timezone handling is a common source of error: FILETIME itself is UTC-based, but tools may render it in local system time by default depending on configuration, and manually-noted timestamps from other sources in a multi-artifact challenge (e.g., a `.pcap`'s packet capture times, which are typically also UTC or epoch-based) must be normalized to the same timezone before comparison, or the reconstructed order can be silently wrong. [Inference] Whether any specific tool defaults to UTC or local time output is version- and configuration-dependent, and I cannot verify the current default behavior of a specific Volatility 3 installation without checking it directly.

### Worked Example Pattern

1. Run the aggregate timeline plugin first for a broad view:
```bash
vol.py -f mem.dmp timeliner --output=csv > timeline.csv
```

2. Open `timeline.csv` and sort by timestamp (if not already sorted) to get the full chronological artifact list.

3. Cross-reference the aggregate output against individually-run plugins for artifact types suspected to be outside `timeliner`'s coverage, e.g.:
```bash
vol.py -f mem.dmp windows.registry.printkey --key "Microsoft\Windows\CurrentVersion\Run"
```
Manually note the `LastWriteTime` and insert it into the timeline if not already captured.

4. Identify the "anchor event" — typically the earliest suspicious artifact (e.g., a malicious process's `CreateTime`) — and work forward chronologically from it, noting each subsequent artifact's timestamp delta relative to the anchor.

5. Build a narrative: "Process `malware.exe` (PID 3312) created at `T+0s` → wrote persistence key at `T+2s` → opened network connection to `203.0.113.5:4444` at `T+4s`." This ordered narrative is frequently the literal deliverable requested by Investigation-category challenge prompts, and the flag itself is sometimes embedded as a specific timestamp value or event-ordering answer.

6. Where multiple data sources are combined (memory image plus a provided `.pcap`), normalize all timestamps to UTC before merging, since a memory-derived FILETIME and a packet capture's timestamp can only be meaningfully compared once on the same clock basis. [Inference] I cannot verify without directly checking each specific challenge's provided artifacts whether their timestamps already share a common timezone or require conversion — this must be checked case by case.

**Key Points**
- FILETIME's shared epoch and resolution across all Windows kernel objects is what makes cross-artifact timeline correlation possible at the structural level.
- `timeliner` provides a useful first-pass aggregate view, but its coverage is bounded by which sub-plugins it invokes internally, so manual supplementation with individually-run plugins may be necessary. [Inference]
- Timezone normalization is a common source of reconstruction error when combining memory-derived timestamps with other artifact sources (e.g., packet captures); this must be verified per-challenge rather than assumed. [Inference]

Diagram of timeline aggregation from multiple sources:

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 380">
\<style\>text { font-family: Arial, sans-serif; }\</style\>
<text x="400" y="28" text-anchor="middle" font-size="18" font-weight="bold" fill="#222">Timeline Aggregation from Kernel Objects (svg_diagram)</text>

<rect x="30" y="60" width="170" height="60" rx="6" fill="#eaf3ff" stroke="#4a90d9" stroke-width="2" />
<text x="115" y="85" text-anchor="middle" font-size="12" font-weight="bold" fill="#1a4d80">_EPROCESS</text>
<text x="115" y="103" text-anchor="middle" font-size="11" fill="#333">CreateTime</text>

<rect x="230" y="60" width="170" height="60" rx="6" fill="#eafff0" stroke="#3aa35a" stroke-width="2" />
<text x="315" y="85" text-anchor="middle" font-size="12" font-weight="bold" fill="#1a6634">nk (registry)</text>
<text x="315" y="103" text-anchor="middle" font-size="11" fill="#333">LastWriteTime</text>

<rect x="430" y="60" width="170" height="60" rx="6" fill="#fff5e6" stroke="#d98c1a" stroke-width="2" />
<text x="515" y="85" text-anchor="middle" font-size="12" font-weight="bold" fill="#8a5a00">_TCP_ENDPOINT</text>
<text x="515" y="103" text-anchor="middle" font-size="11" fill="#333">Created</text>

<rect x="630" y="60" width="150" height="60" rx="6" fill="#ffeaea" stroke="#c0392b" stroke-width="2" />
<text x="705" y="85" text-anchor="middle" font-size="12" font-weight="bold" fill="#8a1a1a">_FILE_OBJECT</text>
<text x="705" y="103" text-anchor="middle" font-size="11" fill="#333">access timestamps</text>

<line x1="115" y1="120" x2="350" y2="200" stroke="#4a90d9" stroke-width="1.5" marker-end="url(#arrow5)" />
<line x1="315" y1="120" x2="380" y2="200" stroke="#3aa35a" stroke-width="1.5" marker-end="url(#arrow5)" />
<line x1="515" y1="120" x2="420" y2="200" stroke="#d98c1a" stroke-width="1.5" marker-end="url(#arrow5)" />
<line x1="705" y1="120" x2="450" y2="200" stroke="#c0392b" stroke-width="1.5" marker-end="url(#arrow5)" />

<rect x="280" y="210" width="240" height="60" rx="6" fill="#f0f0f0" stroke="#888" stroke-width="2" />
<text x="400" y="235" text-anchor="middle" font-size="13" font-weight="bold" fill="#333">timeliner plugin</text>
<text x="400" y="255" text-anchor="middle" font-size="11" fill="#333">aggregate + global sort</text>

<line x1="400" y1="270" x2="400" y2="300" stroke="#555" stroke-width="2" marker-end="url(#arrow5)" />

<rect x="250" y="305" width="300" height="55" rx="6" fill="#eeeeee" stroke="#555" stroke-width="2" />
<text x="400" y="330" text-anchor="middle" font-size="12" font-weight="bold" fill="#222">Sorted chronological timeline</text>
<text x="400" y="348" text-anchor="middle" font-size="11" fill="#333">normalized to UTC before comparison</text>
</svg>

Reconstruction workflow:

```mermaid
flowchart TD
    A[Run individual extraction plugins: pslist, registry, netscan, filescan] --> B[Run timeliner for aggregate view]
    B --> C[Export to CSV]
    C --> D[Sort chronologically]
    D --> E{Artifact type covered by timeliner?}
    E -->|No| F[Manually extract and insert missing timestamps]
    E -->|Yes| G[Normalize timezone to UTC]
    F --> G
    G --> H[Identify anchor event]
    H --> I[Build ordered narrative of attacker actions]
    I --> J[Cross-reference against pcap or disk timeline if provided]
```

**Related Topics**
- Memory Forensics — Network connection extraction from memory
- Memory Forensics — Registry hive extraction from memory
- Memory Forensics — Credential dumping from memory images
- Memory Forensics — Extracting files and artifacts from memory dumps
- Investigation — Cross-source timeline correlation (memory, disk, network, logs)
- Traffic Analysis — Timestamp normalization when correlating `.pcap` data with host artifacts

I cannot verify the exact current sub-plugin coverage of `timeliner` in any specific Volatility 3 release, the default timezone-rendering behavior of a specific installation, or whether any particular challenge's provided artifacts share a common timezone basis, without direct inspection of that tool version or challenge files. These points are labeled [Inference] or [Unverified] above rather than presented as confirmed fact, per the applicable formatting requirement.

Correction: no confirmed factual claim in this response was stated without appropriate labeling; all uncertain items are marked [Inference] or [Unverified] as required.