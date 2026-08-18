## Windows Registry and Event Log Analysis

### Overview

Registry and event log challenges reconstruct system and user activity from Windows' two primary persistence stores of "what happened here" — the registry hives (system configuration, user activity, program execution evidence) and Event Logs (structured records of security, system, and application events). The flag typically appears as a value buried in a rarely-examined key (RunMRU, UserAssist, ShimCache), or as an event record whose message field contains the answer once decoded from binary/XML form.

### File/Artifact Identification

**Key Points**
- Registry hives are separate binary files, not part of a live registry until loaded — identify them by filename/location and magic bytes, not by querying a running system.
- Event logs come in two eras with completely different formats: legacy `.evt` (pre-Vista) and modern `.evtx` (Vista onward, XML-based).

**Signature / location table**

| Artifact | Location (offline image) | Magic Bytes | Notes |
|---|---|---|---|
| SYSTEM hive | `Windows/System32/config/SYSTEM` | `72 65 67 66` (`regf`) | Services, device config, ControlSet |
| SOFTWARE hive | `Windows/System32/config/SOFTWARE` | `regf` | Installed apps, some persistence |
| SAM hive | `Windows/System32/config/SAM` | `regf` | User account hashes |
| SECURITY hive | `Windows/System32/config/SECURITY` | `regf` | LSA secrets, cached policy |
| NTUSER.DAT | `Users/<user>/NTUSER.DAT` | `regf` | Per-user: RunMRU, UserAssist, TypedPaths |
| UsrClass.dat | `Users/<user>/AppData/Local/Microsoft/Windows/UsrClass.dat` | `regf` | Shellbags, per-user COM/file-association activity |
| Legacy Event Log | `*.evt` | `30 00 00 00 4C 66 4C 65` | Fixed binary record format |
| Modern Event Log | `*.evtx` | `45 6C 66 46 69 6C 65` (`ElfFile`) | Binary XML (BinXML) chunked format |

**Command cheatsheet**
```bash
file SYSTEM SOFTWARE NTUSER.DAT
xxd SYSTEM | head -2                  # confirm 'regf' magic
file Security.evtx
python3 -c "import Evtx.Evtx as evtx" # confirm python-evtx available
```

### Decision Tree

```mermaid
flowchart TD
    A[Registry hive or event log file provided] --> B{regf magic present?}
    B -- Yes --> C{Which hive by filename/path?}
    B -- No --> D{ElfFile / evtx magic present?}

    C -- SYSTEM --> E[ControlSet, Services, computer name, timezone]
    C -- SOFTWARE --> F[Installed software, some autoruns]
    C -- SAM --> G[User accounts, RID, hash extraction with secretsdump]
    C -- NTUSER.DAT --> H[Per-user activity: RunMRU, UserAssist, RecentDocs]
    C -- UsrClass.dat --> I[Shellbags: folder access even after folder deleted]

    D -- Yes, evtx --> J{python-evtx/Get-WinEvent parses cleanly?}
    D -- No --> K{Legacy .evt format?}

    J -- Yes --> L{Specific Event ID known/suspected?}
    L -- Yes --> M[Filter directly by EventID, extract EventData fields]
    L -- No --> N[Full dump + grep for flag pattern or suspicious keywords]

    K -- Yes --> O[Use legacy evtparse tools, format differs from evtx]
    K -- No --> P[Not a recognized hive/log: re-check file, may be corrupted/truncated]

    E --> Q[Cross-reference: RegRipper plugins per hive type]
    F --> Q
    G --> Q
    H --> Q
    I --> Q
    M --> R[Build timeline: correlate registry LastWrite times with event timestamps]
    N --> R
```

### Investigative Question Sequence

1. **Which hive is this, identified by filename or embedded computer/key names?** — Determines which RegRipper plugins and manual key paths apply.
2. **Is a specific Event ID already implicated by the challenge narrative?** (login = 4624/4625, process creation = 4688, PowerShell = 4104) — Filtering by ID first is dramatically faster than a full manual scan.
3. **Does the hive's LastWrite timestamp on a key correlate with a suspicious event log timestamp?** — Registry keys carry a single LastWrite time per key (not per value), useful for correlating "when was this key touched" with log-based activity.
4. **For NTUSER.DAT: does UserAssist show execution of an unexpected/suspicious binary?** — UserAssist logs GUI-launched program execution with a ROT13-obfuscated value name and run count/timestamp.
5. **For SYSTEM: does ShimCache/AmCache show execution evidence for a binary no longer on disk?** — Execution artifacts frequently outlive the executable itself.
6. **Does the event log contain PowerShell Script Block logging (Event ID 4104)?** — Often the single richest source of literal command content, including flags embedded in attacker-run commands.
7. **Are there gaps in event log sequence numbers?** — Missing/renumbered records suggest log clearing or tampering (Event ID 1102 = "Audit log was cleared" is itself a critical event to check for).

### Tool-and-Command Cheatsheet

**Key Points**

*Registry hive parsing*
```bash
# RegRipper - plugin-based, the standard for quick hive triage
rip.pl -r SYSTEM -p compname            # computer name plugin
rip.pl -r SOFTWARE -p installed_sw       # installed software list
rip.pl -r NTUSER.DAT -p userassist       # UserAssist (GUI program execution)
rip.pl -r NTUSER.DAT -p runmru           # Run dialog history
rip.pl -r UsrClass.dat -p shellbags      # folder access history
rip.pl -l -r SYSTEM                      # list all plugins applicable to this hive

# python-registry - programmatic access
python3 -c "
from Registry import Registry
reg = Registry.Registry('NTUSER.DAT')
key = reg.open('Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU')
for v in key.values():
    print(v.name(), v.value())
"

# Manual key inspection via reged/hivexsh (Linux-native tools)
hivexsh SYSTEM
> cd ControlSet001\Services
> ls

# Credential/hash extraction (SYSTEM + SAM together)
secretsdump.py -sam SAM -system SYSTEM LOCAL
```

*Key artifact locations worth checking directly*
```
NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count
NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs
NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths
SYSTEM\ControlSet001\Control\Session Manager\AppCompatCache   (ShimCache)
SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Amcache  (via separate Amcache.hve)
SYSTEM\ControlSet001\Services   (persistence, driver/service install)
SOFTWARE\Microsoft\Windows\CurrentVersion\Run   (autorun persistence)
```

*Event log (.evtx) parsing*
```bash
# python-evtx - cross-platform evtx parsing
python3 -c "
import Evtx.Evtx as evtx
import Evtx.Views as e_views
with evtx.Evtx('Security.evtx') as log:
    for record in log.records():
        print(record.xml())
" > full_dump.xml

# evtx_dump (Rust, fast, common in CTF environments)
evtx_dump.py Security.evtx > dump.xml
evtx_dump Security.evtx --output json > dump.json

# Windows-native (if analyzing live/mounted on Windows)
Get-WinEvent -Path .\Security.evtx | Where-Object {$_.Id -eq 4624} | Format-List
wevtutil qe Security.evtx /f:text

# grep-based rapid triage across dumped XML/JSON
grep -o 'EventID>[0-9]*' dump.xml | sort | uniq -c | sort -rn   # frequency of event IDs present
grep -i "flag{" dump.xml
```

*Key Event IDs cheatsheet*

| Event ID | Meaning |
|---|---|
| 4624 / 4625 | Successful / failed logon |
| 4688 | New process created (command line if auditing enabled) |
| 4104 | PowerShell script block logging (often contains full command text) |
| 4720 | User account created |
| 4732 | User added to security-enabled group |
| 1102 | Audit log cleared (tampering indicator) |
| 7045 | New service installed |

### Log Clearing / Tampering Detection Branch

```mermaid
flowchart TD
    A[Event log analysis begins] --> B{Event ID 1102 present anywhere in log?}
    B -- Yes --> C[Log was cleared at that timestamp: treat everything before as potentially attacker-controlled/missing]
    B -- No --> D{Record sequence numbers/timestamps have unexplained gaps?}
    D -- Yes --> E[Possible selective record deletion or log manipulation tooling used]
    D -- No --> F[Log likely intact: proceed with full-content analysis]
    C --> G[Check registry LastWrite times and file timestamps for corroborating post-clear activity]
    E --> G
```

```bash
grep "EventID>1102" dump.xml                    # explicit clear-log event
python3 -c "
import Evtx.Evtx as evtx
with evtx.Evtx('Security.evtx') as log:
    ids = [r.eid() for r in log.records()]
    # look for large gaps in sequential record IDs
    print(sorted(set(ids)))
"
```

### Common Red Herrings, Dead Ends, Misdiagnosis Traps

- **Confusing key LastWrite time with value creation time**: registry LastWrite is per-*key*, not per-*value* — multiple values under the same key can have wildly different actual ages while sharing one LastWrite timestamp; don't over-interpret precision that isn't there.
- **Forgetting UserAssist encoding**: UserAssist value names are ROT13-encoded by default in the raw hive — a raw dump will show gibberish unless decoded, easily mistaken for corrupted data.
- **Ignoring ShimCache/AmCache execution-order caveats**: ShimCache entry order isn't strictly reliable as an execution timeline on its own (it can reflect last-modified/insertion order depending on Windows version) — cross-reference with AmCache or event logs rather than trusting ShimCache order alone. [Inference — exact ordering semantics vary meaningfully by Windows version and should be verified against the specific build.]
- **Missing that deleted registry keys can persist in unallocated hive space**: similar to filesystem carving, a hive file can contain remnants of deleted keys/values recoverable via tools like `Registry Explorer` or manual bulk parsing of the hive's cell structure, even though standard parsers only walk the live key tree.
- **Assuming `.evt` and `.evtx` tooling is interchangeable**: legacy `.evt` requires different parsers entirely (structure predates XML-based BinXML) — running `.evtx`-only tools against `.evt` silently fails or errors rather than degrading gracefully.
- **Overlooking that 1102 (log cleared) is itself evidence**: competitors sometimes see a suspiciously short/clean log and conclude "nothing here" rather than recognizing the clearing event itself as the finding.
- **Not checking multiple hive copies**: Windows retains registry backups in `Windows/System32/config/RegBack/` and Volume Shadow Copies — a modified/cleared live hive may have an untouched backup copy holding the original values.

### Getting Unstuck Checklist

- Run RegRipper's full applicable plugin list against every hive (`rip.pl -l -r <hive>`) rather than guessing which single plugin applies — triage tools are cheap to run broadly.
- Dump every event log fully to text/XML/JSON and grep broadly for the flag format string before attempting targeted Event ID filtering — sometimes the direct search is faster than the structured approach.
- Check `Windows/System32/config/RegBack/` for backup hive copies if the live hive appears to be missing expected data.
- Cross-correlate registry LastWrite timestamps against event log timestamps to build a combined timeline — inconsistencies between the two sources often pinpoint the exact moment of interest.
- If UserAssist output looks like gibberish, manually ROT13-decode the value names before concluding the data is unusable.
- Check for Amcache.hve as a separate file from SYSTEM — it's a distinct hive with its own rich execution-evidence dataset, easily overlooked if only the standard SYSTEM/SOFTWARE/SAM/NTUSER hives are gathered.
- If working with an `.evtx` file that won't parse, verify it isn't actually a renamed `.evt`, and check for truncation (evtx files are chunk-based; a partial file may still yield some fully-intact chunks even if the whole file doesn't parse cleanly).

**Related Topics**
- Forensics — Filesystem Timeline and Journal Analysis
- Forensics — Memory Dump (RAM) Analysis
- Forensics — Anti-Forensic Technique Detection (wiping, timestomping, log clearing)
- Network — C2 Beacon Analysis (correlating host-based and network evidence)
- Machine/System Exploitation — Privilege Escalation (registry as persistence/enumeration source)