## Chapter 7 Synthesis: Memory Forensics I: Operated Memory Model and Process Lists

This sheet ties the four units together. The thread running through all of them: **a dump is a copy of RAM organised by location, every plugin reads a specific kind of kernel record, and every claim must be scoped to what that record actually says.**

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    subgraph U1["Unit 1: Memory model"]
        A["Per-process page tables"] --> B["Same virtual address can mean different frames"]
        A --> C["Page-by-page placement scatters neighbouring data"]
        D["Copying and page cache"] --> E["One string, many physical locations"]
        F["No frame in RAM"] --> G["Nothing there to copy"]
        B --> H["Dump = copy of RAM organised by location"]
        C --> H
        E --> H
        G --> H
    end

    subgraph U2["Unit 2: Acquisition and symbols"]
        H --> I["Hash, chmod a-w, log"]
        I --> J["Check sidecars and first 16 bytes"]
        J --> K["Identify container, then OS build"]
        K --> L["windows.info or banners.Banners"]
        L --> M["Exact ISF supplied or built"]
        M --> N["Content plugins can run"]
        J --> T["Capture is an interval: record anchor or say unknown"]
    end

    subgraph U3["Unit 3: Process lists"]
        N --> O["pslist: walk the chain"]
        N --> P["psscan: scan for process records"]
        O --> Q["pstree: same chain data arranged by PPID"]
        O --> R["Compare lists: terminated, unlinked, or hidden candidate"]
        P --> R
    end

    subgraph U4["Unit 4: Network, handles, files"]
        N --> S["Connection, socket, handle, file records"]
        R --> V["PID joins records into attribution chain"]
        S --> V
        V --> W["Stale entry or reused PID: owner claim only inferred"]
    end

    T --> X["Time claims limited to the record's own fields"]
    W --> Y["Findings ledger: sentence, supporting artifact, falsifying artifact, status"]
    X --> Y
    R --> Y
    Y --> Z["Status: observed, inferred, or unsupported"]

    H -. "refutes: virtual address equals dump offset" .-> B
    M -. "failed run is not an empty result" .-> N
```

**How to read it:** Unit 1 explains *what the bytes are*. Unit 2 gets you *permission to interpret them* (right container, right build, right symbols). Units 3 and 4 are *two families of kernel records* joined by PID. The ledger at the bottom is where every claim has to pass through.

### Side-by-Side Discrimination Table

| Contrast | Use A when… | Use B when… | Failure mode if you mix them up |
| --- | --- | --- | --- |
| **`maps` vs `mem` vs `pagemap`** (live process view) | `maps`: you need to know which virtual ranges exist. | `mem`: you need the bytes in those ranges. `pagemap`: you need to know which frame, if any, backs a page. | Treating a `maps` range as proof that bytes are in RAM. A page with no frame has nothing to copy into a dump. |
| **Virtual address vs dump offset** | Virtual address: location inside one process's view. | Dump offset: position in a physical-memory image, organised by location. | Believing "virtual address = dump offset", or "lower offset = earlier". Offsets say where, not when. |
| **One hit vs all hits** | A single string hit tells you the string exists somewhere in RAM. | Many hits are expected because of copying and the page cache. | Assuming a string "lives on the heap" or belongs to the process you guessed. "Not found" never means "never existed". |
| **Windows first step vs Linux first step** | Windows suspected: `windows.info`. | Linux suspected: `banners.Banners`. | Running content plugins before identifying the OS build, then misreading the failure. |
| **Failed run vs empty result** | Empty result: the plugin completed and found nothing in the columns it reads. | "Unsatisfied requirement …": the run failed, and symbols are missing. | Reading a failed run as "nothing there". |
| **Suggestion vs confirmation** (Vol 2.6 fallback) | A completed plugin run confirms the profile. | `imageinfo`'s suggestion is only a hint. | Treating a suggestion as a fact. Also assuming "same OS" means "same build" for symbols. |
| **`pslist` vs `psscan`** | `pslist` walks the linked chain, so it shows what the OS still lists. | `psscan` scans memory for process records, so it can find unlinked or terminated ones. | Trusting one list alone. Only the candidate left after *both* checks is a hidden live process. |
| **`pslist` vs `pstree`** | `pslist` for the flat list of records. | `pstree` for the same chain data arranged by PPID. | Treating `pstree` as new evidence. It is a re-arrangement. A plausible parent proves nothing about intent. |
| **ExitTime vs absence from a list** | ExitTime: the record's own statement that the process ended. | Missing from `pslist` but present in `psscan`: unlinked but still scannable. | Calling any `psscan`-only process "hidden malware". Check ExitTime first. |
| **Connection/socket entry vs handle vs file object** | Connection or socket: endpoints, PID, sometimes a Create Time. | Handle: links a process to an open object (no timestamp). File object: an opened path with flags and counters. | Expecting payload, contents, or timestamps that these records do not hold. |
| **`netscan` vs `connscan` vs `sockets`** | `netscan` targets Vista and later. | XP: `connscan` (no time field) and `sockets` (socket Create Time). | Using the wrong plugin family for the OS build, or treating a socket time as a connection time or data time. |
| **Observed vs inferred vs unsupported** | Observed: the artifact says it directly. | Inferred: it follows from a join, such as PID. Unsupported: nothing in the artifacts backs it. | A stale entry or reused PID quietly upgrading an "inferred" owner claim to "observed". |

### Interleaved Practice Set

> [!question]  
> **Problem 1: The "empty" dump**  
> A colleague sends `case-114.raw` with no notes. You skip straight to a process listing and get "Unsatisfied requirement …". You write in your report: "No processes found in memory." Describe (a) everything wrong with that sentence and (b) what you should have done, in order, from the moment the file arrived.

> [!check]- Answer & Why
>
> - **(a) What's wrong:**
>   - The run *failed*; it did not complete and return nothing. A failed run says nothing about the dump's contents.
>   - Nobody identified the container or OS build first, so the symbols requirement was never satisfied.
>   - The sentence has no supporting artifact, no falsifying artifact, and no status. As written it is *unsupported*.
> - **(b) Correct order:**
>   1. Hash the file, `chmod a-w`, and log it.
>   2. Check for sidecar files and read the first 16 bytes to identify the container.
>   3. Run `windows.info` if Windows is suspected, or `banners.Banners` if Linux is suspected.
>   4. On "Unsatisfied requirement …", supply or build the **exact** ISF for that build and start your 20-minute gate.
>   5. If the gate is reached without success, fall back to a labeled Vol 2.6 container, and confirm the profile with a completed plugin (not `imageinfo`'s suggestion alone).
>   6. Only then run content plugins, and record a capture-time anchor or write "unknown".
> - **Why:** Identify the container, then the OS build, then run content plugins. Skipping the order converts a symbols problem into a false forensic claim.

> [!question]  
> **Problem 2: The string at 0x1a2b3c4**  
> A string search over a physical-memory image finds `http://203.0.113.50/stage2` at dump offset `0x1a2b3c4`, and another copy at a higher offset. A teammate writes: "The process's heap pointer was 0x1a2b3c4. The URL was in PID 880's heap, and the higher-offset copy is the later one." Which parts of this claim can you accept? What would you need before attributing the string to PID 880?

> [!check]- Answer & Why
>
> - **Accept:** The string exists in RAM at those two offsets. That is the *observed* part.
> - **Reject:**
>   - "Heap pointer = dump offset." A virtual address is not a dump offset. Per-process page tables map virtual addresses to physical frames, and the dump is organised by physical location.
>   - "Higher offset = later." Lower or higher offset says nothing about time.
>   - "In PID 880's heap." Strings do not necessarily live on the heap. Copying and the page cache mean one string can sit in many physical places, and sometimes one frame is shared by many processes.
> - **To attribute to PID 880 you would need** a process-aware artifact, such as a connection or handle record carrying PID 880. Even then, the PID join gives you an *inferred* owner, not an observed one.
> - **Why:** Two hits do not give you provenance or order. Both come from the memory model, not from the string.

> [!question]  
> **Problem 3: The PID that only one scan can see**  
> On a Windows 7 image, `pslist` shows no `updater.exe`, but `psscan` shows `updater.exe` (PID 1234) with an ExitTime. `netscan` shows a connection to an external address owned by PID 1234. The report draft says: "Hidden malware, unlinked from the process list, beaconed out." Assess each part of that sentence and write replacement ledger lines.

> [!check]- Answer & Why
>
> - **"Hidden":** Not supported as written. The record has an ExitTime, which is the record's own statement that the process ended. A terminated process can be unlinked yet still scannable, so `psscan`-only plus ExitTime fits "terminated", not "hidden live". A hidden live process is the candidate that remains after both checks, and this one doesn't qualify.
> - **"Beaconed out":** A connection record holds endpoints, PID, and sometimes a Create Time. It holds no payload and says nothing about repetition, so "beaconed" is unsupported.
> - **Owner:** The PID join makes ownership *inferred*. A stale entry or a reused PID could mean this connection record belongs to a different or earlier process. With the owner exited, re-triage.
> - **Plugin choice:** `netscan` is the correct family for Windows 7, since it targets Vista and later. XP would use `connscan` (no time) and `sockets`.
> - **Replacement ledger lines:**
>   1. *Observed:* `psscan` has a record for `updater.exe`, PID 1234, with an ExitTime. Falsifier: the same PID/record appears in `pslist` without an ExitTime.
>   2. *Observed:* `netscan` has a connection entry carrying PID 1234. Falsifier: the entry's PID or endpoints differ on re-check.
>   3. *Inferred:* the connection belonged to `updater.exe`. Falsifier: evidence of PID reuse or a different owner.
>   4. *Unsupported:* "hidden" and "beaconed".

> [!question]  
> **Problem 4: "Both lists agree, so it's clean"**  
> You compare `pslist` and `psscan` for a suspicious `svc_helper.exe`. Both show it, and `pstree` shows a perfectly ordinary parent. You've spent 60 minutes. `filescan` also shows a file object with the path `C:\Users\dana\Documents\payroll.xlsx` linked to the process. Your teammate concludes: "Not malicious (lists agree, parent normal), but it opened payroll.xlsx, so Dana's file was accessed and is on disk." Evaluate both conclusions and say what you do next.

> [!check]- Answer & Why
>
> - **"Not malicious":** Identical lists prove *list agreement*, not absence of hiding. A plausible parent edge proves nothing about intent. `pstree` reuses the same chain data, so it is no new evidence.
> - **"Opened payroll.xlsx … Dana's file was accessed and is on disk":** A file object records an opened path: name, flags, counters. It holds no contents and no time. It never shows disk presence, user access, or content. At most you can say a record of that path exists. Whether it ties to this process is *inferred* through the handle/PID link.
> - **Next step:** You've hit the 60-minute time rule: lists agree and the process still seems suspicious, so move to network and command-line evidence (the next unit onward). Record the claim as *unsupported* until then.
> - **Why:** Each plugin family answers a narrow question. Absence and presence are scoped to the columns you read.

### Novel Transfer Challenge

> [!question]  
> **Scenario: "Confirm the callback at 09:40"**  
> You get `ir-box.vmem` from a hypervisor admin. There are no sidecar files, no capture notes, and no organisation policy approving symbol downloads. The request: *"Someone says a rogue `updater.exe` phoned home to 203.0.113.9 at 09:40. Confirm it."*
>
> You work through it and find:
>
> - `windows.info` first fails with "Unsatisfied requirement …".
> - After you supply the exact ISF, it completes, and the dump is Windows 7.
> - `pslist` and `pstree` do not show `updater.exe`. `psscan` shows `updater.exe`, PID 2210, with ExitTime 09:12.
> - `netscan` shows a connection entry to 203.0.113.9 with PID 2210 and no byte counts. It also shows a Create Time of 09:38.
> - You don't know whether the VM was paused when the `.vmem` was written.
>
> Write (a) your acquisition and setup steps, (b) three ledger lines with supporting artifact, falsifying artifact, and status, and (c) the one-sentence answer you would give the requester.

> [!check]- Answer & Why
>
> - **(a) Steps, in order:**
>   1. Hash the file, `chmod a-w`, and log it.
>   2. Look for sidecars (none) and check the first 16 bytes to identify the container.
>   3. Run `windows.info` (Windows suspected). Treat "Unsatisfied requirement …" as a failed run, not an empty result, and start the 20-minute gate.
>   4. Supply or build the exact ISF, and do not let Volatility 3 fetch symbols from the internet because no policy approval exists. This confirms the OS build and unlocks content plugins.
>   5. Record that you don't know whether the VM was paused. A `.vmem` is not assumed consistent without that knowledge, and a live capture is an interval, so the capture-time anchor is "unknown".
>   6. Run `pslist`, `psscan`, and `pstree`, then `netscan` (correct family for Windows 7).
> - **(b) Ledger lines:**
>   1. *Observed:* `psscan` has an `updater.exe` record, PID 2210, with ExitTime 09:12, absent from `pslist`/`pstree`. Falsifier: the record appears in `pslist` without an ExitTime, or the ExitTime differs on re-check.
>   2. *Observed:* `netscan` has a connection entry to 203.0.113.9, PID 2210, Create Time 09:38, with no byte fields. Falsifier: re-running shows a different PID or endpoint.
>   3. *Unsupported:* "`updater.exe` phoned home at 09:40" and "data was sent". Falsifier would be any record tying a live PID 2210 `updater.exe` to that endpoint at 09:40, plus an artifact with transferred bytes.
> - **(c) Answer to the requester:** "Memory shows an `updater.exe` record (PID 2210) that had already ended at 09:12, and a connection entry to 203.0.113.9 carrying that PID with a Create Time of 09:38. That does not confirm a 09:40 callback or any data sent, because the record's times and the owner link point to a stale or reused-PID entry, the connection record carries no payload or byte data, and capture time is unknown."
> - **Why this is the right shape:**
>   - Setup comes first because symbols gate every plugin.
>   - ExitTime before the connection's Create Time means the owner claim is only *inferred*: a stale entry or a reused PID would produce the same view.
>   - A socket or connection Create Time is not a data time.
>   - No byte field means "unknown", never "nothing was sent", and absence is scoped to the columns you read.
>   - `psscan`-only plus ExitTime points to a terminated process, not a hidden live one.
>   - The next move is command-line and further network evidence rather than adding certainty the records don't hold.
