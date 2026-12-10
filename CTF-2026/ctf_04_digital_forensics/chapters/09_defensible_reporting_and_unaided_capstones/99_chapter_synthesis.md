## Chapter 9 Synthesis: Defensible Reporting and Unaided Capstones

The chapter comes down to one habit: **never claim more than your recorders, clocks and coverage can carry.**

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    Q["Case question: what, when, how"] --> D["Decompose into claims and channels"]
    D --> H["Hash image data, attach read-only"]
    H --> P["Probe cheapest source first"]
    P --> F{"Artifact found?"}

    F -- "No" --> G["Check gates: collected, parsed, recorded, retained"]
    G --> A["Classify absence, or write unclassified"]
    A --> W["Scoped nothing-found entry with coverage window"]

    F -- "Yes" --> R["Identify the recorder"]
    R --> I{"Can the two recorders fail independently?"}
    I -- "No" --> ONE["Count as one source family"]
    I -- "Yes" --> TWO["Count as corroboration for this claim"]

    ONE --> T["Convert to UTC once, keep local value"]
    TWO --> T
    T --> S["Bound each host's skew from event pairs"]
    S --> C{"Gap beyond what zone, skew and resolution explain?"}
    C -- "Yes" --> X["Record contradiction, test suspects"]
    C -- "No" --> OK["Consistent within bounds"]

    X --> L["Ledger row: claim, citation, falsifier, status"]
    OK --> L
    W --> N["Cannot-support section"]
    L --> N
    N --> REP["Defensible report"]

    P -. "Timebox hit without support" .-> RT["Re-triage and downgrade"]
    RT --> D
```

### Side-by-Side Discrimination Table

| Confusable pair | Use A when | Use B when | Failure if you mix them up |
| --- | --- | --- | --- |
| **A: Independent** vs **B: Derived** | One recorder can fail while the other still records | Both come from the same recorder and event (LNK + Jump List) | Copies get counted as witnesses |
| **A: Zone offset** vs **B: Clock skew** | The difference comes from how time is *displayed or stored* | The machine's clock is actually fast or slow | A format problem is reported as tampering, or real skew is hidden |
| **A: Contradiction** vs **B: Expected gap** | A residual remains after UTC conversion, skew and resolution | Those factors explain the whole difference | False alarms, or real conflicts explained away |
| **A: Citation** vs **B: Falsifier** | You are saying where the evidence is and how to reproduce it | You are saying what finding would prove the claim wrong | A reproducible row that was never tested |
| **A: Observed** vs **B: Inferred** | The artifact directly records the claimed event | You reason from artifacts to an event none of them records | A story is presented as fact |
| **A: Inferred** vs **B: Unsupported** | Evidence makes the claim reasonable, and you state the reasoning | Evidence does not reach the claim | Guesses enter the findings |
| **A: Image data hash** vs **B: Container file hash** | Identifying the evidence itself | Checking that one particular `.E01` file transferred intact | Citations point to the packaging, not the evidence |
| **A: Local action** vs **B: Remote receipt** | The record shows queueing, creating or sending | A record from the receiving side or equivalent proof shows arrival | "Queued" becomes "uploaded" |

**Absence classes**

| Class | Use when | What you may conclude |
| --- | --- | --- |
| **Not present** | Collected, parsed, recorded and retained all pass | Supports non-occurrence, only within scope |
| **Not recorded** | The feature or auditing was off | Nothing about occurrence |
| **Overwritten** | Capacity or age-out moved coverage past the event | Nothing about the lost period |
| **Not collected** | The source was never acquired | Nothing; name the missing source |
| **Not parsed** | Tool error, missing symbols or unreplayed logs | Nothing; the search failed |
| *Unclassified* (holding label) | You cannot decide within the timebox | Nothing; state what would settle it |

**A caution about $E = \text{zone offset} + |\delta| + \rho$:** convert to UTC first, so the zone term drops out, then compare what remains with $|\delta| + \rho$. A zone offset is a specific shift, not spare tolerance. An 8-hour offset does not excuse a random 3-hour gap.

### Interleaved Practice Set

> [!question] Problem 1: The confident row  
> A draft ledger says: *"`pricing.xlsx` was exfiltrated to USB. Strength: high (LNK and Jump List agree)."* Both artifacts show the file opened from `E:\`. There are no Security 4663 events, and you confirm object-access auditing was disabled. The analyst adds: "No audit events, so nobody else touched it."
>
> 1. How many independent recorders support the open?
> 2. What status does "exfiltrated" get?
> 3. Classify the missing 4663 events.
> 4. Rewrite the claim.

> [!check]- Answer & Why
>
> 1. **One.** The Windows shell produced both the LNK and the Jump List entry.
> 2. **Unsupported.** Opening a file from `E:\` does not show where it came from or that it left anyone's control.
> 3. **Not recorded.** Auditing was off, so the silence says nothing about who accessed the file.
> 4. *"The shell recorded `pricing.xlsx` being opened from a path on `E:\` (observed; one recorder). Copying from the host and transfer to another party are not established."*
>
> **Falsifier example:** parsing shows the LNK target is a different path or volume from the one claimed.  
> **Next probe:** confirm what device `E:` was, and examine that device's file system if you can acquire it. A device attach record would support attachment, not copying.

> [!question] Problem 2: Five hours apart  
> A workstation artifact shows a transfer starting at `14:07:14` local. The workstation's time-zone key shows UTC−05:00 in effect. The pcap shows the matching flow starting at `19:05:10Z`. From *other* event pairs, this workstation's skew (host minus pcap) is +120 to +126 s. DC01's skew is +2 s. Take $\rho = 2$ s.
>
> Analyst A says the sources conflict by nearly five hours. Analyst B applies DC01's skew and says 122 s is unexplained. Who is right?

> [!check]- Answer & Why  
> **Neither.**
>
> - Convert once: `14:07:14` at UTC−05:00 is `19:07:14Z`.
> - Apply the workstation's own bound: $19{:}07{:}14 - [120, 126]\text{ s} = [19{:}05{:}08,\ 19{:}05{:}14]$.
> - The flow start, `19:05:10Z`, falls inside that interval. There is **no contradiction**.
>
> A skipped the zone conversion. B borrowed another host's clock.
>
> The skew had to come from *other* event pairs. Deriving it from the pair you are testing would force them to agree.
>
> Agreement on time also does not identify the content. If the flow is encrypted, the pcap shows that bytes moved, not which file they were.

> [!question] Problem 3: The silent capture  
> A memory image taken at `11:25Z` shows an ESTABLISHED connection with a creation time of `11:12Z`. The supplied pcap covers `09:10Z–11:00Z` and has no such flow. You do not know whether the sensor stopped at 11:00 or someone trimmed the file before giving it to you.
>
> A draft says: *"The pcap proves the connection never happened."* Correct it and write the scoped entry.

> [!check]- Answer & Why  
> The pcap **cannot speak about 11:12Z**. It is outside the coverage window, so this is not a contradiction between the two sources.
>
| Field | Entry |
| --- | --- |
| Looked for | Flow matching the memory connection's addresses and ports |
| Where | Supplied pcap, identified by hash |
| How | Named tool and version, exact filter, after confirming it prints rows |
| Window | `09:10Z–11:00Z` |
| Result | No matching flow in the supplied file |
| Class | **Unclassified** between not recorded (sensor stopped) and not collected (later data not supplied) |
| Strength | None for non-occurrence at `11:12Z` |
>
> **What would settle it:** sensor configuration or logs, or the untrimmed capture.
>
> The netscan result is still evidence of state recovered from memory. It does not show that any particular data moved. Also check the entry's frame and possible staleness before relying on its state or time.

> [!question] Problem 4: Repair the finding  
> *"10:14: User uploaded `design.zip` to cloud storage. Status: observed. Evidence: USN record of the zip being created; sync client `CREATE` entry; timestamp copied from an online write-up. Evidence hash: SHA-256 of `laptop.E01`."*
>
> Identify the defects, then state what can be claimed.

> [!check]- Answer & Why  
> **Defects**
>
> 1. A zip creation and a sync `CREATE` do not show a completed upload.
> 2. "User" attributes the action to a person without support.
> 3. `10:14` has no zone or UTC conversion.
> 4. A write-up's timestamp is not evidence. Re-derive it from the image.
> 5. The container file was hashed instead of the evidence data inside it.
> 6. The citation lacks path or inode, tool and version, and command.
> 7. There is no falsifier.
>
> **Defensible version:** *"`design.zip` was created on the volume, and the sync client recorded a `CREATE` entry for it (observed). Queueing for upload is at most inferred, depending on what `CREATE` means for this client. Receipt by the cloud service is unsupported."*
>
> NTFS and the sync client are different writers, so they can corroborate that the file appeared locally. They do not add up to proof of upload. Provider-side records would be the next source to request.

### Novel Transfer Challenge

> [!question] The print room  
> You are asked: **"Did Jdoe print the confidential bid and take it?"** None of these sources is a standard disk-forensics artifact from this chapter.
>
| Source | What it shows |
| --- | --- |
| Print server `page_log` | Job 5521, account `jdoe`, `bid_final.pdf`, 12 pages, `18:42:10 +0800` |
| Print server access log | The same job submission |
| Printer's internal log | Job 5521, `jdoe`, `bid_final.pdf`, 12 pages printed, `10:40:37` (no zone shown) |
| Door controller | Jdoe's badge entered the print room at `18:15` local (UTC+08:00); there is no exit reader |
| Camera recorder | Keeps 7 days; you asked 12 days after the event |
>
> Other jobs give printer-minus-server differences of −96 to −93 s, after the server time is converted to UTC. The server's time synchronization has been verified. The printer receives the account name and file name from the server's job header. The door controller's clock has not been checked.
>
> Produce: (a) the source independence analysis, (b) the time check, (c) a status for each sub-claim, and (d) a cannot-support section.

> [!check]- Answer & Why  
> **(a) Independence depends on the claim, even field by field**
>
> - The server's two logs are **one source family**.
> - For *"a 12-page job physically printed"*, the printer adds its own observation of the output.
> - For *account name and file name*, the printer only repeats what the server sent. Those fields are **derived**.
>
> **(b) Time check**
>
> - Server: `18:42:10 +0800` = `10:42:10Z`.
> - Printer minus server: `10:40:37 − 10:42:10` = **−93 s**, within the measured bound.
> - The event pairs show the printer's clock is effectively on a UTC frame and running behind. This is not a contradiction.
> - The door controller has **no skew bound**. Its nominal time is about 27 minutes earlier, but state that cross-source ordering as unverified.
>
> **(c) Status by sub-claim**
>
| Sub-claim | Status | Basis | Falsifier |
| --- | --- | --- | --- |
| A job labelled `bid_final.pdf` was submitted under account `jdoe` | Observed | Server (one source family) | Server records show job 5521 has a different account or file |
| A 12-page job 5521 was printed | Observed | Server and printer | Printer data shows the job was cancelled or produced no pages |
| The pages held the confidential bid's content | Inferred | File name and page count | Recovered spool data has different content |
| Jdoe personally submitted the job | Unsupported | An account name is not a person | Not yet a claim; needs authentication and workstation evidence |
| Jdoe collected and removed the pages | Unsupported | Badge entry does not show collection or removal | Not yet a claim; needs direct evidence of collection |
>
> **(d) Cannot support**
>
> - Who was at the keyboard.
> - Who held the badge, or whether that person was still in the room at print time.
> - Who collected the pages, or whether they left the building.
> - Anything from camera footage. Class: **overwritten**, based on 7-day retention and a request after 12 days. This neither places Jdoe there nor clears Jdoe.
>
> Each final row still needs its full citation. For log exports, give the evidence data hash, path, tool and version, and command or export method.
>
> **Report sentence:** *"Records show a 12-page job, labelled `bid_final.pdf` and submitted under account `jdoe`, was printed. The examined evidence does not establish who submitted or collected it."*
