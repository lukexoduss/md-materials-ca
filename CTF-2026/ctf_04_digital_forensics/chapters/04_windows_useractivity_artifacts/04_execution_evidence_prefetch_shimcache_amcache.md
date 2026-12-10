## Execution Evidence: Prefetch, ShimCache, Amcache

[Unverified] **Verification status:** The behavior claims about the three artifacts come from sources I retrieved while writing this unit, and they are cited. I did not run any command below against the CFReDS image in this session. I show what to record, never what I saw, and every `‹…›` is a blank for you to fill from your own run.

### Advance Organizer

**Where you are:** Chapter 4 (Windows user-activity artifacts), unit 18. The goal is a defensible timeline, so each timeline row needs a claim, the artifact that supports it, and the artifact that would falsify it.

**Two refreshers:**

- From ch04.it01: a registry hive is a database file, and a SYSTEM hive can hold several numbered copies of configuration called *control sets*. A hive left dirty by a crash or unclean shutdown has recent changes sitting in its transaction logs.
- From ch03.it03: when $STANDARD_INFORMATION and $FILE_NAME timestamps disagree, treat that as a warning about the timestamp.

**Problem solved:** "Did this program run, and when?" Three artifacts look alike, but each answers a different question, and mixing them up is the commonest way to put an unsupported row on a timeline.

**Lab setup:**

- **Artifact:** NIST CFReDS Data Leakage Case, PC image.
- **Images:** NIST publishes the PC as a DD image converted from VMDK and as EnCase E01 segments. [nist](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html)
- **Machine:** a VMware virtual machine running Windows 7 Ultimate SP1 on a 20 GB NTFS disk. [nist](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)
- **Question we ask:** did Chrome run on this PC? The scenario says it did: the suspect searched with Chrome on 2015-03-23 around 14:02. [scribd](https://www.scribd.com/document/518447859/leakage-answers)
- **Time zone:** the VM's local zone is not assumed here. You read it from the SYSTEM hive later. Artifact times in this unit are UTC (Windows FILETIME).

**Timebox:** 60 minutes for a novice.

| Step | Minutes |
| --- | --- |
| Verify and attach | 10 |
| Is Prefetch even possible? | 5 |
| Parse Prefetch | 15 |
| Parse ShimCache | 15 |
| Amcache absence check | 5 |
| Write the ledger | 10 |

**Stop and re-triage if:** Prefetch is disabled on this OS configuration, or you pass 60 minutes. Then write down what is *unsupported* and move on.

> [!question] Entry Prediction  
> Chrome is on the machine and the scenario says it ran. Before reading further, predict three things. (1) Which of Prefetch, ShimCache and Amcache can tell you *when it was launched*, and which can only say the file was *there*? (2) Name two situations where a Windows machine that really ran a program has no Prefetch record. (3) A ShimCache row has a time column. What event do you think that time marks?

> [!check]- Answer & Why  
> (1) Only Prefetch records launches, as a run count plus a last-run time. ShimCache and Amcache record presence or inventory. ShimCache does not record execution time, run count or user. Amcache also has no execution times, and the safer reading is evidence of existence.  
> (2) Prefetch can be switched off, because the EnablePrefetcher setting uses 0 for disabled, 1 for app launch, 2 for boot only and 3 for both. Prefetch can also lose old records, because Windows 7 and older keep at most 128 prefetch files. A third option is that someone deleted the file.  
> (3) The time is the file's last-modified time, not a run time. AppCompatCacheParser's own column description says it is the file's last modified time when it was added to the cache. Keep that last point in mind, because it is the trap in the exit check. [www.cybertriage.com +4](https://www.cybertriage.com/?p=27792)

### Concrete-to-Abstract Model

**Concrete case:** you double-click Chrome. Windows launches it, and a component called the *prefetcher* (a Windows speed-up feature that watches a program's first moments and saves a trace so the next start is faster) watches it. That trace is a `.pf` file in `C:\Windows\Prefetch`. Separately, Windows' *compatibility layer* (code that checks whether old programs need workarounds) notes the program file in a cache held in RAM. A third inventory, Amcache, catalogues program files without needing a launch.

The diagram shows which event feeds which record.

```mermaid
flowchart LR
  L["Program launched"] -->|"prefetcher watches about 10 s"| PF["Prefetch .pf file: run count, last run time, files touched"]
  L -.->|"compat check"| SC["ShimCache in RAM: path + file's own mtime"]
  V["File merely shown in Explorer"] -.->|"also adds an entry"| SC
  SC -->|"written to disk only at shutdown"| SYS["SYSTEM hive AppCompatCache value"]
  INV["Compat inventory scan"] --> AM["Amcache.hve, or RecentFileCache.bcf on unpatched Win7"]
  PF --> E1["Evidence of launch"]
  SYS --> E2["Evidence of presence"]
  AM --> E3["Evidence of presence / first seen"]
```

The sources behind the diagram:

- Prefetch observes a program for about ten seconds after launch, which is why its file-creation time sits about ten seconds after the first run. [sans](https://isc.sans.edu/diary/Forensic+Value+of+Prefetch/29168/)
- ShimCache lives in memory and is written to the registry on shutdown, and entries are generally added when a file was executed or was visible in Explorer. [cybertriage](https://www.cybertriage.com/blog/shimcache-and-amcache-forensic-analysis-2025/)

|  | Prefetch | ShimCache | Amcache |
| --- | --- | --- | --- |
| **Triggered by** | Launch | Launch or Explorer visibility | Inventory scan |
| **Shows launch?** | Yes | No | No |
| **Time field means** | Last launch (Win7 keeps one) | File's last-modified time | Presence or first-seen; semantics vary by version |
| **Absent when** | Disabled, evicted, deleted | Unclean shutdown, cache overflow | Not on unpatched Win7 |

Three facts sit behind that table:

- On Windows 7 the embedded format version is 23, and the file-creation time marks the first run. [forensics](https://forensics.wiki/prefetch)
- ShimCache holds at most 1024 entries. [cybertriage](https://www.cybertriage.com/blog/shimcache-and-amcache-forensic-analysis-2026/)
- Amcache.hve reached Windows 7 only through update KB2952664. Unpatched Windows 7 has the older RecentFileCache.bcf instead. [cyber](https://cyber.gouv.fr/sites/default/files/2019/01/anssi-coriin_2019-analysis_amcache.pdf)[docs](https://docs.rs/crate/forensicnomicon/latest/source/src/version_history.rs)

**Invariant:** a record is a witness only to the event that triggers its writer. Read what triggers it before reading what it says.

### Worked → Faded Practice + Misconception Repair

**Claim C1 (one testable sentence):** "A Chrome executable was launched at least once on this PC, and the last launch is the Prefetch last-run time."

- **Supporting artifact:** a `CHROME.EXE-*.pf` with run count ≥ 1.
- **Falsifying artifact:** Prefetch demonstrably enabled with room to spare, and no Chrome `.pf` (including deleted entries).
- **Chosen witness:** Prefetch, with the other two as support only.
- **Rejected:** ShimCache alone, because it cannot show launch.

**Step 0, verify and attach read-only** (Kali rolling; [Unverified] package availability and versions, so record your own):

```bash
sudo apt update && sudo apt install -y sleuthkit ewf-tools libhivex-bin libscca-utils
dpkg-query -W -f='${Package} ${Version}\n' sleuthkit ewf-tools libhivex-bin libscca-utils   # record these
sha1sum cfreds_2015_data_leakage_pc.E0{1,2,3,4}   # compare with NIST's hash page
sudo mkdir -p /mnt/ewf && sudo ewfmount cfreds_2015_data_leakage_pc.E0{1,2,3,4} /mnt/ewf
mmls /mnt/ewf/ewf1                                # note NTFS partition start sector -> OFF
```

NIST lists a SHA1 for each segment, and the first segment's is 72432916933F5A309A8C456B40C9601D1F8D2A4F. Do not proceed until all four match. [nist](https://cfreds-archive.nist.gov/data_leakage_case/hash_values.html)

**Step 1, cheapest discriminating artifact first: can Prefetch exist here at all?** If it cannot, no later step matters for execution.

```bash
OFF=‹start sector from mmls›
fls -o $OFF -r -p /mnt/ewf/ewf1 > /tmp/fls_all.txt
grep -ciE 'Windows/Prefetch/[^/]+\.pf$' /tmp/fls_all.txt        # count of .pf entries: ‹__›
grep -iE 'Windows/System32/config/SYSTEM' /tmp/fls_all.txt       # note the MFT entry numbers
icat -o $OFF /mnt/ewf/ewf1 ‹MFT-entry-of-SYSTEM› > SYSTEM       # also export any SYSTEM.LOG* beside it
hivexget SYSTEM '\Select' Current                                # which control set is active: ‹__›
hivexget SYSTEM '\ControlSet00‹n›\Control\Session Manager\Memory Management\PrefetchParameters' EnablePrefetcher
```

**Decision:**

- Value 1 or 3 plus a populated folder: continue.
- Value 0 or 2: stop and re-triage, because app-launch tracing is off. Chrome's execution then becomes *unsupported*, not *refuted*.
- One wiki states Prefetch is disabled by default on SSDs. [Unverified] I do not know whether this VM's virtual disk triggers that, so the registry value, not the hardware guess, decides. [forensics](https://forensics.wiki/prefetch)

**Step 2, parse Prefetch.**

```bash
mkdir -p pf
grep -iE '^r/r [0-9]+-[0-9]+-[0-9]+:\s+Windows/Prefetch/[^/]+\.pf$' /tmp/fls_all.txt | \
while IFS= read -r line; do e=${line#r/r }; e=${e%%-*}; n=${line##*/}; icat -o $OFF /mnt/ewf/ewf1 "$e'' > ''pf/$n"; done
dotnet PECmd.dll -d pf --csv out --csvf pf.csv      # Eric Zimmerman PECmd, free, .NET; record --version
head -1 out/pf*.csv | tr ',' '\n' | nl             # find the columns yourself
```

[Unverified] Whether PECmd needs the .NET 10 runtime or a different one depends on your download, so check its README. The README says to run it as `dotnet PECmd.dll` on Linux. It documents a `PathValidated` column that tells you whether the executable's path matches the prefetch hash. [githubusercontent](https://raw.githubusercontent.com/EricZimmerman/PECmd/master/README.md)[githubusercontent](https://raw.githubusercontent.com/EricZimmerman/PECmd/master/README.md)

**Free alternative (labeled):** `sccainfo pf/‹file›.pf` from `libscca-utils`. Debian lists that package with `/usr/bin/sccainfo`. I have not verified its output labels. [debian](https://packages.debian.org/ru/trixie/arm64/libscca-utils/filelist)

**Record:**

| Field | Value |
| --- | --- |
| ExecutableName | ‹__› |
| RunCount | ‹__› |
| LastRun (UTC) | ‹__› |
| PathValidated | ‹__› |

**Prefetch limits on Windows 7:**

- It holds one last-run time. If Chrome ran on both 2015-03-23 and 2015-03-24, only the later one is embedded. The run count then tells you "more than once", not when.
- First-run time comes from the `.pf` creation time minus about ten seconds, per the SANS note cited earlier.
- Check that creation time with `istat` ($SI against $FN, the ch03.it03 habit). A mismatch means the number is suspect.
- A re-created `.pf` resets "first run", so the claim becomes "no earlier than". [Inference]

**Step 3, ShimCache as support, never as proof.**

```bash
dotnet AppCompatCacheParser.dll -f SYSTEM --csv out --csvf shim.csv      # [Unverified] exact invocation
grep -i chrome out/shim.csv
```

The parser's documented columns include ControlSet, CacheEntryPosition (most recently added first), Path, LastModifiedTimeUTC and an Executed column. For Windows 7 that Executed value is derived from an insertion flag of 0x2. Other write-ups describe that flag as an indication of execution, not a definitive one. Treat it as a hint that earns a row in the ledger, not a verdict. [AppCompatCache 2026.10.3 +2](https://www.nuget.org/packages/AppCompatCache/)

The tool refuses a dirty hive without its transaction logs unless you pass `--nl`. That is why you exported the `SYSTEM.LOG*` files in Step 1. If you must use `--nl`, record that the hive may be stale. [nuget](https://feed.nuget.org/packages/AppCompatCache/2026.10.1)

**Failed path, a wrong hypothesis to kill:** H1: "A ShimCache row means that program ran." Take every ShimCache path from user-writable or removable locations and look for its `.pf`.

- **Killed when:** Prefetch is enabled (value 1 or 3), the `.pf` folder is below its cap, and no `.pf` or deleted `.pf` exists for that executable name. A run count of zero is also not a launch witness, and I [Unverified] cannot name the mechanism that produces it.
- **Not killed when:** Prefetch was off or full. Then H1 is simply untested.

> [!question] Faded Step (Step 4, Amcache absence)  
> Hypothetical premise, not from the image: you list `Windows/AppCompat/Programs/` with `fls -o $OFF -r -p` and it contains only `RecentFileCache.bcf`, with no `Amcache.hve`. Write the one-sentence absence entry for your ledger, including its search scope, and say what this result does to claim C1.

> [!check]- Answer & Why  
> **Entry:** "No `Amcache.hve` found. Searched: the NTFS partition at sector ‹OFF› of the E01 set, the `\Windows\AppCompat\Programs` directory, allocated and deleted directory entries listed by `fls`. Not searched: unallocated-space carving, shadow copies, other partitions."  
> **Effect on C1:** none. Amcache never supported launch, so losing it removes only a presence cross-check. [Inference] The pattern fits an unpatched Windows 7: Amcache.hve arrived on Windows 7 only with an update. A scoped absence is a result, but "not found in these places" is not "never existed". [cyber](https://cyber.gouv.fr/sites/default/files/2019/01/anssi-coriin_2019-analysis_amcache.pdf)

**Misconception repair:**

- **"ShimCache proves execution."** It records that Windows' compatibility layer *saw* the file. The file's last-modified date, not a last-executed time, is what Windows 7 and later store. Files merely visible in Explorer also get entries. [infosecinstitute](https://infosecinstitute.com/resources/digital-forensics/understanding-critical-windows-artifacts-and-their-relevance-during-investigation-part-2/)
- **"Prefetch exists on every Windows system."** It exists only if it is enabled, has room, and the record survived. The Microsoft setting table shows a 0 state that turns it off. Windows 8 and newer raise the cap to 1,024. [sans](https://isc.sans.edu/diary/Forensic+Value+of+Prefetch/29168/)

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> Hypothetical premises, not tool output from the image. On a Windows 7 PC an analyst finds a ShimCache row for `E:\tools\sync.exe` with `LastModifiedTimeUTC` = 2015-03-25 02:10 and Executed = true. Prefetch is enabled (value 3), the Prefetch folder holds 40 `.pf` files, none for `SYNC.EXE`, and no deleted `.pf` entries exist. No `Amcache.hve` is present. The analyst writes: "sync.exe was executed at 02:10 UTC on 2015-03-25." Rewrite this as ledger rows, each with a status (observed, inferred or unsupported), its supporting artifact and its falsifying artifact. Explain the causal reason for each downgrade.

> [!check]- Answer & Why  
> **Row 1 (observed):** "The compatibility cache listed `E:\tools\sync.exe`, whose file last-modified time was 02:10." Support: the ShimCache row. Falsifier: a re-parse with transaction logs replayed showing the row absent.  
> **Row 2 (unsupported or contradicted):** "sync.exe executed on this PC." The 02:10 is the *file's* modification time, not a launch time. The flag is a hint, not proof. Prefetch is enabled with 40 of 128 slots used and has no `.pf`, no deleted `.pf` either, so this is a real negative from a witness that could have spoken. Support: the Executed flag only. Falsifier: the missing `.pf`.  
> **Row 3 (inferred):** "The file was visible to this system, for example browsed in Explorer." This is consistent with ShimCache's documented triggers. Falsifier: any launch record found elsewhere.  
> **Row 4 (scoped absence):** "No `.pf` for `SYNC.EXE` in allocated or deleted entries at `\Windows\Prefetch`."  
> **Why:** the time is a file property, the flag is only a hint, and the `.pf` absence counts because Prefetch was on and had room.

### Retention Anchors

**Core primitives:**

- A record witnesses only its trigger.
- Prefetch gives launch count and a last launch (Win7: one time).
- ShimCache gives path plus the file's own mtime.
- Amcache gives presence or inventory, and exists on Win7 only if patched.

**Causal edges:**

- Launch → prefetcher watches about ten seconds → `.pf`.
- Launch or Explorer view → compat check → ShimCache in RAM → flushed to the SYSTEM hive at shutdown.
- The embedded last-run, `.pf` creation time and $SI/$FN disagree → distrust the timestamp.

**Boundary conditions:**

- `EnablePrefetcher` of 0 or 2, a full cap (128 on Win7), eviction or deletion means the absence is *unsupported*, not *refuted*.
- A dirty hive means replay the logs or flag the result as possibly stale.
- No clean shutdown means ShimCache may lack recent entries.
- Absence statements need a search scope.
- Stop and re-triage at 60 minutes, or when Prefetch is off.

**Next:** ch05.it01 (Browser Artifacts in SQLite).
