## Anti-Forensics Residue and Coverage Windows

### Advance Organizer

**Where you are.** Chapter 5 (Exfiltration Channels on Disk), Unit 22. Earlier units gave you the pieces. Event logs and the USN change journal recorded *what happened and when* on an NTFS volume (ch05.it03). Prefetch and ShimCache showed *which programs ran* (ch04.it04). Disagreement between `$STANDARD_INFORMATION` and `$FILE_NAME` timestamps exposed tampered times (ch03.it03).

**The problem.** The question is "what did the user exfiltrate, and when?" Then you find that someone cleared logs or ran a *wiper*, a program that overwrites a file's contents before deleting it. Two bad reactions are common:

1. "Everything is gone, so I can't say anything."
2. "Everything is gone, so the user was hiding something."

Both are wrong. This unit teaches the correct sequence: **search for residue first**, then **state the window where your evidence exists** and where it cannot speak.

**Three new ideas** (pre-trained here, used below):

- **Log-clear marker and wiper trace.** A *clear* empties an event log. Windows usually writes one record announcing it, and that record is the *marker*. A wiper leaves *traces*: its own execution record, renamed or deleted file entries, and settings it saved.
- **What survives wiping.** Wiping targets one artifact at a time. Prefetch, the USN journal, and the registry are written by other parts of Windows, so a wipe aimed at files or logs usually misses them.
- **Coverage window statement.** One sentence per evidence source: the time span it can speak about, the event types it would have recorded, and the known holes inside it.

> [!info] Environment, artifact, timebox  
> **Base image:** Kali rolling. **Packages:** `ewf-tools`, `sleuthkit`, `libscca-utils`, `libevtx-utils`, `reglookup`. After installing, record versions with `dpkg -s ewf-tools sleuthkit libscca-utils libevtx-utils reglookup | grep -E '^(Package|Version)'`.  
> **Artifact:** the NIST CFReDS *Data Leakage Case* PC image (retired, publicly archived at cfreds-archive.nist.gov; verify against the published hash).  
> **Timebox:** 75 minutes for a novice. **Stop and re-triage if** Prefetch, USN, and registry searches have all returned nothing by minute 45: record the window as *uncovered* and move on.  
> **Provenance:** command blocks below give the exact commands and the *shape* of the output. Values come from your own run, so record them. If your output differs from the stated shape, your output wins and my description is what needs correcting.

### Entry Prediction

> [!question] Entry Prediction  
> You open `Security.evtx` from a Windows PC. Its very first record is a "log was cleared" event stamped at time $T$. Before touching any other artifact, predict: (a) can this file tell you anything about what happened *before* $T$? (b) Name two *other* artifacts, not event logs, that could still hold evidence from before $T$. (c) Does the clear prove the user was hiding exfiltration?

> [!check]- Answer & Why  
> (a) No. A clear removes the earlier records from that file, so the file's own window starts at $T$. (b) Any two of: Prefetch files, the USN change journal, registry keys such as USBSTOR, deleted-but-present MFT entries. They are written by different Windows components and a log clear does not touch them. (c) No. A clear proves a clear happened. Who did it, and why, are separate claims that need their own artifacts. The rest of the unit builds the procedure for checking.

### Concrete-to-Abstract Model

**Concrete case.** The case documentation's scenario timeline says that on its final day the suspect searched for anti-forensic tools, installed Eraser and CCleaner, then ran Eraser to wipe a Desktop\temp directory of practice files (one executable, eight images). That timeline is the *answer key*. Use it only to grade a claim after you have committed to it. Its clock times are the scenario's own and are not guaranteed to be UTC. Read the timezone from the SYSTEM hive before comparing them with EVTX or Prefetch times, which are UTC. [scribd](https://www.scribd.com/document/518447859/leakage-answers)

**Structure.** Each artifact is a lane on a time axis. A wipe or clear is a vertical cut. Each lane has a different relationship to the cut.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 660 270" role="img" aria-labelledby="t1" font-family="sans-serif" font-size="12">  
<title id="t1">Coverage lanes per artifact around a wipe event W (svg_diagram) — schematic, not CFReDS data</title>  
<rect x="190" y="30" width="150" height="190" fill="none" stroke="currentColor" stroke-dasharray="4 3" />  
<text x="195" y="44" fill="currentColor">E: window you are asked about</text>  
<line x1="340" y1="30" x2="340" y2="225" stroke="currentColor" stroke-width="2" />  
<text x="344" y="44" fill="currentColor">W: clear / wipe</text>  
<text x="10" y="82" fill="currentColor">Security.evtx</text>  
<rect x="340" y="68" width="300" height="20" fill="currentColor" fill-opacity="0.25" stroke="currentColor" />  
<text x="345" y="102" fill="currentColor" font-size="11">starts at the clear marker; silent over E</text>  
<text x="10" y="132" fill="currentColor">USN journal</text>  
<rect x="205" y="118" width="435" height="20" fill="currentColor" fill-opacity="0.25" stroke="currentColor" />  
<text x="210" y="152" fill="currentColor" font-size="11">oldest surviving record sets the left edge; covers E here</text>  
<text x="10" y="182" fill="currentColor">Prefetch (.pf)</text>  
<circle cx="430" cy="178" r="5" fill="currentColor" /><circle cx="520" cy="178" r="5" fill="currentColor" />  
<text x="400" y="198" fill="currentColor" font-size="11">wiper's own run times, after W</text>  
<text x="10" y="232" fill="currentColor">Registry key</text>  
<circle cx="470" cy="228" r="5" fill="currentColor" />  
<text x="380" y="250" fill="currentColor" font-size="11">last-write time of wiper's key</text>  
<line x1="150" y1="262" x2="650" y2="262" stroke="currentColor" /><text x="620" y="258" fill="currentColor">time →</text>  
</svg>

**Invariant.** *A source can support "X did not happen" only inside the interval where it would have recorded X.* Outside that interval the status is **unsupported**, not "false".

### Worked → Faded Practice + Misconception Repair

#### Worked example: the clear marker and the wiper's own trace

**Claim to test (one sentence):** "Eraser ran on this PC, and the Security log cannot speak about events before time $T$."

**Step 1: attach read-only and verify.** *Decision:* use `ewfmount`, which exposes an E01 as a read-only raw device, so nothing can write to evidence. *Rejected:* a normal mount, because it risks timestamp and journal writes.

```bash
# Base: Kali rolling; ewf-tools, sleuthkit (versions: record yours)
sudo mkdir -p /mnt/ewf
sudo ewfmount cfreds_2015_data_leakage_pc.E01 /mnt/ewf   # first segment; the rest are found automatically
ewfverify cfreds_2015_data_leakage_pc.E01                # compare reported hash to NIST's published hash
IMG=/mnt/ewf/ewf1
mmls "$IMG"
```

*Observed (you record):* `ewfverify` ends with a success line and a hash. `mmls` prints a partition table. Set `OFF` to the **Start** sector of the large NTFS partition.

**Step 2: cheapest discriminating artifact first, Prefetch names.** *Why:* one listing command answers "did a wiper ever run?" with no parsing. *Rejected:* building a full timeline first (large event volume, and it answers a broader question) and carving the log (answers a different question).

```bash
OFF=<start sector from mmls>
fls -r -p -o "$OFF'' ''$IMG" | grep -i '\.pf$'
```

*Observed shape:* lines like `r/r <MFT>-128-<id>: Windows/Prefetch/<NAME>.EXE-<8 hex>.pf`. Look for `ERASER`, `CCLEANER`, and any other wiper names. Then parse one:

```bash
icat -o "$OFF'' ''$IMG" <MFT>-128-<id> > eraser.pf
sccainfo eraser.pf     # libscca-utils; reports executable name, run count, last run time(s)
```

*Observed shape:* executable name, a run count, and at least one last-run time (UTC).

**Step 3: read the clear marker and measure the log's own window.** *Why:* the first record of a cleared Security log is the clear event itself. Event 1102 is logged in the Security log, and event 104 goes in the System log when other logs are cleared. Both name the account that cleared.

```bash
fls -r -p -o "$OFF'' ''$IMG" | grep -i 'winevt/Logs/Security.evtx'
icat -o "$OFF'' ''$IMG" <MFT>-128-<id> > Security.evtx
evtxexport -f xml Security.evtx > sec.xml
grep -oE 'SystemTime="[^"]*"' sec.xml | sort | sed -n '1p;$p'     # earliest and latest record
grep -cE '<EventID[^>]*>1102<' sec.xml                             # count of clear markers
```

*Observed (you record):* two timestamps (the file's coverage window) and a count. If `grep` finds nothing, run `evtxexport Security.evtx | head -40` to see the actual field format and adjust the patterns. That is the runnable check.

**Step 4: write the claim, its support, and its falsifier.**

| Part | Content |
| --- | --- |
| Claim | Eraser executed at least once, last at $T_p$ (UTC). |
| Supports | The `.pf` file's run count and last-run time. |
| Falsifies | USN records for that `.pf` file, if the journal covers $T_p$, showing no write activity near $T_p$. |
| Status | *observed* for "ran". *Unsupported* for "what it wiped" until a task or configuration artifact or USN renames name targets. |

> [!warning] Failed path: "logs cleared, so the user hid the exfiltration"  
> **Hypothesis H0:** a clear marker exists, so the user cleared the log to hide exfiltration. **Evidence that kills it:** (1) the marker's account and logon session are a system or service account, not the suspect's session. (2) Clears recur at regular intervals, which suggests a scheduled archive-and-clear job. (3) The marker's time precedes the first exfiltration artifact, so it cannot have hidden what had not yet happened. (4) Archive files (`Archive-Security-*.evtx`) exist beside the live log and still cover the window. Check all four before writing a motive. Without them, the supportable sentence is only "the Security log was cleared at $T$ by account $A$".

> [!question] Faded step: USN journal  
> You must decide whether the USN journal covers the exfiltration window. The journal is circular, so old records are overwritten. Fill the blanks: (1) which USN record bounds the left edge of the window? (2) How do you triage cheaply for wiper-style renames before running a full parser?
>
> 
>
```bash
# Base: Kali rolling; sleuthkit, binutils (strings)
fls -r -p -o "$OFF'' ''$IMG" | grep -F 'UsnJrnl'
istat -o "$OFF'' ''$IMG" <MFT>-128-<id>        # check size first: the sparse zero prefix is normal
icat  -o "$OFF'' ''$IMG" <MFT>-128-<id> > usnj.bin
strings -el -n 6 usnj.bin | grep -iE '<name hints>'    # UTF-16LE file names
```
>
> Full parse with flags and timestamps: `MFTECmd` (free, needs a .NET runtime; not an apt package). Label your own run accordingly.

> [!check]- Answer & Why  
> (1) The **oldest surviving USN record** sets the left edge: the journal wraps, so nothing before it can be claimed. (2) `strings -el` pulls UTF-16 names, so you can ask "do the target names or wiper-style renamed names appear?" in seconds. It loses reason flags and times, so it is triage only. Wiping shows up as `RENAME_OLD_NAME` (0x1000), `RENAME_NEW_NAME` (0x2000), `DATA_OVERWRITE` (0x1), and `FILE_DELETE` (0x200) reasons on the same file reference. Run the parser to get them. If the journal's oldest record is later than the exfiltration window, record that window as **uncovered by USN**.

**Lab extension (15 minutes).** Two more residue searches. Extract the user's `NTUSER.DAT` with `fls -r -p ... | grep -i 'NTUSER.DAT$'` and `icat`, then run `reglookup -H -p /Software NTUSER.DAT | grep -iE 'eraser|ccleaner|piriform'`. The last column is the key's last-write time. Then list deleted MFT entries under the wiped folder with `fls -r -d -p -o ''$OFF" "$IMG" | grep -i 'temp'`. Record the names you see, and whether they look renamed.

#### Misconception repair

| Misconception | Refutation |
| --- | --- |
| "Cleared logs mean nothing else survives." | A clear acts on one file. Prefetch, USN, and registry are written by separate components. Steps 2 and 3 found a wiper's run record without needing any event log. Deleting residue also creates residue: an NTFS delete produces its own USN record. |
| "Missing evidence is evidence of intent." | Absence shows only that something was *not recorded*, for a reason you have not yet ruled out (rotation, journal wrap, audit settings, a disabled Prefetch). Intent needs an affirmative artifact, such as a saved task naming specific targets, and is still an *inference*. |

### Exit Check (Production & Transfer)

> [!question] Exit check 1: causal explanation  
> In two or three sentences, explain why a log clear and a wiper run leave *different* residue, and why the USN journal can cover a window the Security log cannot.

> [!check]- Answer & Why  
> The two actions act on different objects. A clear removes records from one event-log file, and Windows writes a marker as the new file's first record. A wiper acts on files, and the file system and OS record that activity elsewhere: the USN journal logs renames and deletes, Prefetch logs the program's run, and the registry logs its settings. The journal's window depends on its own wrap point, not on the log's clear time. So it can extend earlier than the clear.

> [!question] Exit check 2: transfer  
> On the CFReDS PC you find `ERASER` Prefetch entries but **no** 1102 or 104 events in any log. The USN journal's oldest record is *after* the exfiltration day. Write the coverage window statement for the question "was the secret file copied to USB on the exfiltration day?", and give a status for each of: (i) Eraser ran, (ii) logs were not cleared, (iii) the user wiped evidence of the copy, (iv) the user intended to hide the copy.

> [!check]- Answer & Why  
> **Statement:** the USN journal cannot speak about the exfiltration day (its oldest record is later), and the event logs contain no clear marker, so their silence on that day reflects what the audit settings recorded, not a clear. USB evidence must come from registry and log artifacts outside both windows (USBSTOR, MountedDevices, `setupapi.dev.log`, LNK, ShellBags). **Statuses:** (i) *observed* (Prefetch). (ii) *observed, scoped*: no marker in the logs searched; state the search scope. (iii) *unsupported*: Eraser ran, but no artifact links its targets to the copied files, and the USN window does not cover it. (iv) *unsupported*: intent is never read from a tool run or from missing data.

### Retention Anchors

**Core primitives**

- **Clear marker:** 1102 (Security log) or 104 (System log, for other logs); the clearing account is recorded.
- **Wiper trace:** Prefetch `.pf`, USN rename/delete records, deleted MFT entries, registry key and last-write time, the tool's saved configuration.
- **Coverage window statement:** source, span, event types it would record, known holes, and what its silence means.

**Causal edges**

- A clear acts on one log file, so artifacts from other components survive it.
- Wiping a file creates rename, overwrite, and delete records in the journal and MFT.
- Deleting residue creates new residue (USN delete).
- The journal's oldest record, and the first record of a log, set the left edge of each window.

**Boundary conditions**

- Prefetch can be disabled, so its absence is a scoped absence (record why you believe Prefetch was or was not enabled).
- The USN window can be shorter than the logs' window; check both.
- A dirty hive needs its transaction log replayed before you trust a registry absence.
- If no residue exists after a timeboxed search, the window is **uncovered**, and uncovered is a finding.
