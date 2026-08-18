## Memory Dump Analysis and Volatility Workflows

### Why Memory Forensics Is a Different Discipline From Disk

A memory dump is a snapshot of running state, not a filesystem — processes, network connections, injected code, and encryption keys that never touch disk can live only here. The tooling and mental model differ from disk triage entirely: instead of mounting a filesystem, you're reconstructing kernel data structures from a raw memory image using a profile/symbol table matched to the source OS. Getting the profile wrong makes every subsequent command fail or return garbage, so identification is even more front-loaded here than in disk forensics.

### Core Identification Steps

1. Identify the dump format (raw, LiME, crash dump, VMware .vmem, hibernation file) before selecting tooling.
2. Determine the source OS and, for Volatility 2, the specific profile (build/version); Volatility 3 auto-detects symbols more often but still needs verification.
3. Confirm the dump isn't truncated or corrupted — run a basic plugin (`pslist`) as a sanity check before deep analysis.
4. Decide the investigative goal early: process/network state, injected code, credentials, or file extraction — this determines which plugin family to prioritize.
5. Cross-reference multiple plugins against each other (e.g., `pslist` vs `psscan`) since hidden/unlinked processes only show up in the scanning variants, not the list-walking ones.

### Tool-and-Command Cheatsheet

```
# Identify dump format
file memdump.raw
vol.py -f memdump.raw imageinfo          # Volatility 2 - suggests profile candidates
vol3 -f memdump.raw windows.info         # Volatility 3 - auto symbol detection

# Sanity-check the dump with a basic plugin
vol.py -f memdump.raw --profile=<Profile> pslist
vol3 -f memdump.raw windows.pslist

# Process and network reconnaissance
vol.py -f memdump.raw --profile=<Profile> psscan       # finds hidden/unlinked processes
vol.py -f memdump.raw --profile=<Profile> pstree
vol.py -f memdump.raw --profile=<Profile> netscan
vol.py -f memdump.raw --profile=<Profile> connections

# Credential and secret hunting
vol.py -f memdump.raw --profile=<Profile> hashdump
vol.py -f memdump.raw --profile=<Profile> lsadump
vol.py -f memdump.raw --profile=<Profile> cachedump

# Injected code / malware indicators
vol.py -f memdump.raw --profile=<Profile> malfind
vol.py -f memdump.raw --profile=<Profile> ldrmodules

# File and registry extraction
vol.py -f memdump.raw --profile=<Profile> filescan
vol.py -f memdump.raw --profile=<Profile> dumpfiles -Q <offset> -D output/
vol.py -f memdump.raw --profile=<Profile> hivelist
vol.py -f memdump.raw --profile=<Profile> printkey -K "<registry path>"

# Command-line history and clipboard
vol.py -f memdump.raw --profile=<Profile> cmdscan
vol.py -f memdump.raw --profile=<Profile> consoles
vol.py -f memdump.raw --profile=<Profile> clipboard

# Raw string search as a fallback that doesn't depend on profile correctness
strings -n 8 memdump.raw | grep -i "flag\|password\|key"
```

### Branching Decision Tree

```mermaid
flowchart TD
    A[Identify dump format with file/imageinfo] --> B{Profile/symbols resolved successfully?}
    B -- Yes --> C[Run pslist as sanity check]
    B -- No --> D[Try vol3 auto-detection or manual profile guess from OS hints in prompt]
    D --> C
    C --> E{pslist returns plausible process list?}
    E -- No, garbage/empty --> F[Profile likely wrong - retry identification or try raw strings fallback]
    E -- Yes --> G{Investigative goal known?}
    G -- Process/network focus --> H[Run psscan, netscan, malfind]
    G -- Credential focus --> I[Run hashdump, lsadump, cachedump]
    G -- File extraction focus --> J[Run filescan + dumpfiles]
    G -- Unclear --> K[Run pstree + netscan broadly, look for anomalies to narrow focus]
    H --> L{Anomaly found - hidden process, suspicious connection, injected memory region?}
    I --> M{Credentials extracted successfully?}
    J --> N{Target file located and dumped?}
    L -- Yes --> O[Pivot to deep-dive on that specific process/region]
    L -- No --> K
    M -- No --> P[Try alternate hash source - registry hives directly via hivelist/printkey]
    N -- No --> Q[Broaden filescan filter or check for file carved directly from raw dump]
```

### Investigative Question Order

1. What format is this dump, and does it need conversion before Volatility can read it at all?
2. Is the profile/symbol resolution actually correct, verified by a sane `pslist` output, or just assumed?
3. What is the actual investigative goal implied by the prompt — processes, network, credentials, or files — and which plugin family does that map to first?
4. Does a scanning-based plugin (`psscan`, `filescan`) reveal anything a listing-based plugin (`pslist`, standard directory listing) missed — indicating hiding/unlinking?
5. If structured plugins return nothing useful, does a raw `strings` pass across the entire dump surface anything the profile-dependent tooling is missing?

### Common Red Herrings and Misdiagnosis Traps

- Trusting `imageinfo`'s suggested profile list blindly when multiple candidates are offered — the first suggestion isn't always correct; verify with `pslist` before proceeding.
- Only running `pslist` and missing hidden or terminated-but-recoverable processes that only `psscan` surfaces.
- Assuming Volatility 2 syntax works unmodified in Volatility 3, or vice versa — plugin names and invocation differ meaningfully between versions.
- Spending excessive time perfecting profile resolution when a raw `strings`/`grep` pass across the dump would have surfaced the flag directly without needing structured parsing at all.
- Overlooking that `hashdump`/`lsadump` require the SAM/SYSTEM (or equivalent) hives to be present in memory at dump time — if the target process wasn't running, credential plugins will legitimately return nothing, which isn't a tooling failure.

### Getting Unstuck Checklist

- If the profile won't resolve, check the challenge prompt/filename for OS version hints instead of only relying on automated detection.
- Run a broad `strings -n 8 | grep -i flag` pass early as a cheap parallel path — it sometimes succeeds even before profile identification is solved.
- Cross-check `pslist` against `psscan` and `pstree` — a process visible in one but not another is itself a strong lead worth pursuing immediately.
- If a specific plugin returns nothing, verify the underlying data source (hive, process, connection) genuinely existed at capture time rather than assuming the plugin or command is broken.
- For heavily obfuscated or unusual dumps, extract the target process's memory region directly (`memdump`/`procdump` plugins) and run standard file/entropy triage on that extracted blob as its own artifact.

**Related Topics**
- Volatility Plugin Selection by Investigative Goal
- Hidden and Unlinked Process Detection via Scanning Plugins
- Registry Hive Extraction and Offline Credential Recovery
- Injected Code and Process Hollowing Identification (`malfind`)
- Cross-Referencing Memory Artifacts With Disk and Network Evidence