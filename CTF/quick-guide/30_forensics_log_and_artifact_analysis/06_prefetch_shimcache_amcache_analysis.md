## Prefetch, ShimCache, and AmCache Analysis

### Underlying Concept

Windows maintains several forensic artifacts as byproducts of normal operating system operations — not for security purposes, but for performance optimization and application compatibility tracking. These artifacts persist evidence of program execution even after the program itself is deleted, making them valuable in incident response and CTF forensics challenges.

The three primary execution-artifact sources are:

- **Prefetch**: created by the Windows Memory Manager to speed up application launch times by pre-loading data referenced during startup.
- **ShimCache** (Application Compatibility Cache / AppCompatCache): created by the Application Compatibility subsystem to track which executables may need compatibility fixes.
- **AmCache**: introduced in Windows 8+, a hive-based database that tracks installed and executed applications with richer metadata, including file hashes.

Each artifact records execution evidence through a different OS mechanism, so they often disagree with each other — which is itself forensically useful, since discrepancies can indicate anti-forensic activity (timestomping, artifact wiping, execution without persistence).

### Prefetch Analysis

**What it is**

Prefetch files (`.pf`) are created in `C:\Windows\Prefetch\` when an executable runs. Windows monitors the first ~10 seconds of execution and records which files/DLLs were accessed, then uses this to optimize future loads by pre-fetching those resources into memory.

**Key forensic fields**

- Executable name and hash (in filename format `EXENAME-HASH.pf`)
- Run count
- Last execution timestamp (last run time)
- Up to 8 last-run timestamps in newer Windows versions (Win10+) [Unverified — version-specific behavior varies by build, confirm against the specific Windows build in the challenge]
- Volume information (serial number, creation time)
- List of files/directories referenced during execution

**How it works at a low level**

The `.pf` filename hash is computed from the executable's full path, meaning the same binary run from two different locations produces two different Prefetch files. This is CTF-relevant: it can prove *which copy* of a binary (e.g., `C:\Users\victim\Downloads\mal.exe` vs `C:\Windows\Temp\mal.exe`) was executed.

**Recognizing the challenge**

- A `.zip`/`.E01`/`.vhd` disk image with a `Windows\Prefetch` directory
- Question asks "what was the first/last program executed," "how many times was X run," or "what was the full path of the executed binary"

**Tool and technique**

```
PECmd.exe -f <file.pf> --csv <output_dir>
```

- `-f` specifies a single Prefetch file for analysis
- `--csv` outputs results in CSV format to the specified directory for easier parsing/grepping

On Linux/BlackArch, `dependencies-based` open-source parsers exist such as `pfdecomp` or `libscca`-based tools; `strings` combined with manual offset parsing is a fallback if no properly maintained parser is available in the environment [Unverified — tool availability depends on the specific CTF environment's provided toolset].

**Worked example pattern**

1. Locate `.pf` files matching a suspicious binary name.
2. Parse with a Prefetch parser to extract run count and last-run timestamp.
3. Cross-reference the embedded file path hash against known install locations to determine execution origin.
4. Correlate timestamp with other timeline artifacts (event logs, MFT) to build an execution timeline.

### ShimCache (AppCompatCache) Analysis

**What it is**

The ShimCache tracks metadata about executables that have been on the system, primarily to support Windows' Application Compatibility Database (used to apply "shims" — compatibility fixes for older software). It is stored in the registry hive `SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`.

**Key forensic fields**

- File path
- File size [Inference — presence varies by Windows version; verify against target OS]
- Last modified timestamp (NTFS $STANDARD_INFORMATION last-modified time, not execution time)
- Insertion order in the cache (used to infer relative sequencing, since no direct execution timestamp is stored on older Windows versions)

**Critical caveat**

ShimCache does **not** reliably record actual execution — it records file presence/metadata seen during system enumeration (e.g., when Explorer, or Group Policy shim-scanning, touches the file). [Unverified — whether a given entry implies execution depends on the OS version and requires corroboration]. This is a common CTF trap: assuming ShimCache presence equals "the file ran" without corroborating with Prefetch or Event Logs.

**How it works at a low level**

The cache is populated during boot or file access scans and persists in memory, flushed to the registry hive at shutdown. On older systems, the write to disk happens only at shutdown, meaning a live analysis of the in-memory cache (during incident response) may show entries a static disk parse would miss — relevant for memory-forensics-flavored CTF challenges.

**Recognizing the challenge**

- Registry hive files provided (`SYSTEM` hive) rather than a live filesystem
- Question asks about programs that were "present" on the system, or "seen but possibly not run"

**Tool and technique**

```
AppCompatCacheParser.exe -f SYSTEM --csv <output_dir>
```

- `-f` points to the extracted `SYSTEM` registry hive
- `--csv` for structured output

`RegRipper` plugins (`appcompatcache.pl`) are a common Linux/BlackArch-friendly alternative for extracting this data from an offline hive.

### AmCache Analysis

**What it is**

AmCache (`C:\Windows\AppCompat\Programs\Amcache.hve`) is a separate registry hive introduced with Windows 8, storing richer application metadata than ShimCache, including SHA-1 hashes of executed binaries — extremely valuable for malware identification via hash lookups (e.g., against VirusTotal or known-malware hash sets).

**Key forensic fields**

- Full file path
- SHA-1 hash of the binary
- File size
- PE compile timestamp (from the binary's PE header, not filesystem metadata — useful for spotting timestomped files where filesystem times were altered but the PE header wasn't)
- Install/first-seen timestamps
- Associated Volume GUID (helps map to a specific physical/removable drive)

**How it works at a low level**

Because AmCache stores a SHA-1 hash computed at the time the OS indexed the file, it provides a way to confirm file identity even if the file itself has since been deleted or renamed — a key CTF technique for proving "this exact malicious binary, identified by its hash, was present on the system" even without the file in the disk image.

**Recognizing the challenge**

- Question asks to identify a malware sample by hash, or asks "what was the compile time of the executed binary" (PE header time vs filesystem time discrepancy is a classic anti-forensic detection question)

**Tool and technique**

```
AmcacheParser.exe -f Amcache.hve --csv <output_dir>
```

- `-f` specifies the extracted `Amcache.hve` file
- `--csv` for structured output amenable to grep/awk pipelines

### Cross-Artifact Correlation (CTF Strategy)

$$
\text{Confidence(Execution)} \propto \text{Prefetch} \cap \text{AmCache} \cap \text{EventLog(4688)}
$$

The presence of an entry across multiple independent artifact sources significantly increases confidence that a binary actually executed, versus merely being present on disk. [Inference — this is a standard forensic correlation heuristic, not a formal proof; each artifact source can independently fail to record an event for OS-version-specific reasons]

**Worked correlation walkthrough**

1. Extract `SYSTEM` hive → parse ShimCache → note file paths/timestamps of interest.
2. Extract `Amcache.hve` → parse for SHA-1 hashes of the same paths → confirm identity even if the binary is missing from the image.
3. Parse `Prefetch` directory → confirm actual execution (not just presence) and extract run count.
4. Cross-reference all three timelines against Windows Event Log (Security 4688 "process creation," if auditing was enabled) to resolve ambiguity.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 340">
<text x="400" y="25" text-anchor="middle" font-size="16" font-weight="bold" fill="#1a1a1a">Execution Artifact Correlation (svg_diagram)</text>

<rect x="30" y="60" width="200" height="90" rx="6" fill="#dbeafe" stroke="#2563eb" stroke-width="1.5" />
<text x="130" y="85" text-anchor="middle" font-size="13" font-weight="bold" fill="#1e3a8a">Prefetch</text>
<text x="130" y="105" text-anchor="middle" font-size="11" fill="#1e3a8a">Confirms execution</text>
<text x="130" y="120" text-anchor="middle" font-size="11" fill="#1e3a8a">Run count + last-run time</text>
<text x="130" y="135" text-anchor="middle" font-size="11" fill="#1e3a8a">Full path (via hash)</text>

<rect x="300" y="60" width="200" height="90" rx="6" fill="#fef3c7" stroke="#d97706" stroke-width="1.5" />
<text x="400" y="85" text-anchor="middle" font-size="13" font-weight="bold" fill="#78350f">ShimCache</text>
<text x="400" y="105" text-anchor="middle" font-size="11" fill="#78350f">Confirms presence</text>
<text x="400" y="120" text-anchor="middle" font-size="11" fill="#78350f">(execution unverified)</text>
<text x="400" y="135" text-anchor="middle" font-size="11" fill="#78350f">Relative ordering only</text>

<rect x="570" y="60" width="200" height="90" rx="6" fill="#dcfce7" stroke="#16a34a" stroke-width="1.5" />
<text x="670" y="85" text-anchor="middle" font-size="13" font-weight="bold" fill="#14532d">AmCache</text>
<text x="670" y="105" text-anchor="middle" font-size="11" fill="#14532d">SHA-1 hash identity</text>
<text x="670" y="120" text-anchor="middle" font-size="11" fill="#14532d">PE compile time</text>
<text x="670" y="135" text-anchor="middle" font-size="11" fill="#14532d">Survives file deletion</text>

<line x1="130" y1="150" x2="400" y2="220" stroke="#666" stroke-width="1.5" />
<line x1="400" y1="150" x2="400" y2="220" stroke="#666" stroke-width="1.5" />
<line x1="670" y1="150" x2="400" y2="220" stroke="#666" stroke-width="1.5" />

<rect x="270" y="220" width="260" height="70" rx="6" fill="#ede9fe" stroke="#7c3aed" stroke-width="2" />
<text x="400" y="248" text-anchor="middle" font-size="13" font-weight="bold" fill="#4c1d95">Correlated Timeline</text>
<text x="400" y="268" text-anchor="middle" font-size="11" fill="#4c1d95">Cross-checked with Event Log 4688</text>

<text x="400" y="320" text-anchor="middle" font-size="11" fill="#666" font-style="italic">Discrepancies between sources may indicate anti-forensic activity [Inference]</text>
</svg>

### Anti-Forensic Considerations

- Deleting Prefetch files removes execution-count evidence but does not remove AmCache or ShimCache entries, since those are registry-hive-based and independently maintained.
- Timestomping a file's filesystem timestamps does not alter the PE header compile timestamp stored in AmCache, creating a detectable discrepancy. [Inference — this discrepancy detection technique depends on the anti-forensic tool used; some tools may also alter PE headers, which would defeat this specific check]
- Clearing Prefetch entirely is sometimes visible as an anomaly itself (a system with zero Prefetch entries when Prefetch is enabled is suspicious).

I cannot verify version-specific behavioral details (e.g., exact ShimCache timestamp semantics across every Windows build, or whether a specific CTF platform's provided toolset includes RegRipper/PECmd) without access to the specific target environment or Windows build documentation for the challenge in question.

**Related Topics**
- Windows Event Log analysis (Security, System, Application logs) and Event ID correlation
- $MFT and USN Journal timeline analysis
- Registry hive analysis beyond AmCache/ShimCache (UserAssist, RecentDocs, RunMRU)
- Volume Shadow Copy analysis for historical artifact recovery
- Memory forensics (Volatility) for artifacts not yet flushed to disk
- Anti-forensic technique detection (timestomping, log clearing, artifact wiping)

Correction: none required — no unverifiable claim was presented as confirmed fact in this response; version- and environment-dependent details were labeled accordingly.