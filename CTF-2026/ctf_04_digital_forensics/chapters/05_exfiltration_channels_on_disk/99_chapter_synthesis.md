## Chapter 5 Synthesis: Exfiltration Channels on Disk

This chapter has one rule underneath it. **Every artifact speaks about one narrow thing, inside a window you must be able to state.** Browser history speaks about page loads. Email and sync clients speak about local submission and local copies. The USN journal and event logs speak about changes on one volume and one audit policy. Anti-forensics residue and coverage windows tell you where those voices go silent. The practice below makes you switch between these on purpose, because real cases never arrive sorted by unit.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    Q["Question: did data leave, and by what channel?"]

    subgraph U1["ch05.it01 Browser SQLite"]
        B1["Commit to WAL frame"] --> B2["Checkpoint to main file"]
        B3["DELETE releases cell or page"] --> B4["Freelist may keep old bytes"]
        B5["urls and visits: page LOADED"]
    end

    subgraph U2["ch05.it02 Email and Cloud-Sync"]
        E1["Send writes local copy: Sent Items = SUBMISSION"]
        E2["Copy into sync folder: local_entry created"]
        E3["Upload is a LATER separate record: mapping to cloud_entry"]
    end

    subgraph U3["ch05.it03 USN journal and EVTX"]
        J1["USN record: file identity, UTC, reason bitmask"]
        J2["Journal is bounded: oldest record = left edge"]
        J3["Audit policy off = no event written"]
    end

    subgraph U4["ch05.it04 Anti-forensics and coverage"]
        A1["Clear marker 1102 or 104: acts on ONE log"]
        A2["Wiper leaves rename, overwrite, delete records, Prefetch, registry"]
        A3["Coverage window: source, span, event types, holes"]
    end

    Q --> B5
    Q --> E1
    Q --> E2
    Q --> J1

    B5 -. "page load is not a file send" .-> L
    E1 -. "submission is not delivery" .-> L
    E2 -. "local copy is not upload" .-> L
    J1 -. "same-volume changes only, no reads, no removable-media copy record" .-> L

    A1 -->|"other components survive"| A2
    A2 -->|"deleting residue makes new residue"| J1
    J2 --> A3
    J3 --> A3
    B4 --> A3
    A3 -->|"no residue after timeboxed search"| UNC["Window is UNCOVERED: a finding"]

    L["Claim-support-falsifier ledger (ch00.it04)"]
    A3 --> L
    L --> S["Status: observed, inferred, or unsupported, with search scope"]
    UNC --> S
```

### Side-by-Side Discrimination Table

| Confusable pair | Use A when... | Use B when... | Failure mode if you mix them up |
| --- | --- | --- | --- |
| **Page loaded** (browser `visits`) vs **file sent** | You can show a URL was loaded and when | You have a transfer artifact (client record, upload evidence, log) | Writing "user uploaded X" from history alone. History never proves a send, so this is a claim without support |
| **WAL** vs **freelist** | You want the newest committed changes not yet merged into the main file | You want released pages that may still hold old bytes | Copying only the db file misses WAL frames. Searching only live rows misses freelist remnants |
| **Sent Items** (submission) vs **delivery** | The PST shows a message was handed off from this client | You have evidence from outside the client (server or recipient side) | Reporting "recipient received it" from a local folder |
| **`local_entry`** vs **`cloud_entry`** (via `mapping`) | A file was copied into the sync folder and a local record exists | The chain reaches a `cloud_entry`, and the file MD5 matches the checksum column | Reporting a sync-folder copy as an upload. Upload is a later, separately recorded step |
| **Absent row** vs **absent action** | You can name the sidecars, free space, and browsers/clients searched | Never, without that scope | "No row, so it never happened." A deletion or sync can remove rows, so the absence only describes your search |
| **Missing EVTX event** vs **action did not occur** | You know the audit policy was on for that event ID | Policy was off or unknown | A missing event may describe the policy, not the user's action |
| **Log clear marker 1102** vs **104** | Security log was cleared | A log other than Security was cleared (System log carries 104) | Searching the wrong log for the marker. Either way the clearing account is recorded |
| **USN record** vs **EVTX event** | You need file identity, parent, UTC time, and a reason bitmask for a change on this volume | You need an audited, numbered event (policy permitting) | Expecting reads or removable-media copies in the journal. It records neither |
| **Sequence match** vs **sequence mismatch** | MFT entry and sequence both match | Sequence differs from the file you are tracking | The slot was reused, so the record belongs to a different file |
| **Unsupported** vs **uncovered** | A claim has no artifact backing it inside a covered window | No residue exists after a timeboxed search and the window itself has holes | Treating "we found nothing" as "nothing happened" instead of writing "uncovered" as a finding |
| **Chrome time** vs **Firefox time** | WebKit microseconds since 1601: divide by 1,000,000, subtract 11644473600 | Unix microseconds | Wrong epoch produces impossible dates (e.g. 2384), which means stop and re-triage |

### Interleaved Practice Set

> [!question]  
> **Problem 1: The tidy copy.** A teammate hands you a Chrome `History` file copied off a suspect laptop. The profile directory also held a `-wal` file, but it was not copied. The teammate reports: "No visit to any webmail or file-sharing site. The user never used one." Another teammate opens the copy directly in a SQLite tool to check. List every problem with this workflow, and rewrite the absence statement so it is defensible.

> [!check]- Answer & Why  
> **Problems:**
>
> 1. **Missing sidecar.** The `-wal` holds the newest committed changes not yet merged into the main file. A db-only copy misses un-merged frames, so recent visits may be invisible.
> 2. **No hash first.** Opening a copy that has a WAL can change it, so the evidence should have been hashed first and the work done on a copy.
> 3. **Unlisted profile directory.** 2015-era Chrome may use `History-journal` instead of `-wal` [Inference], so list the whole profile directory before deciding which sidecars exist.
> 4. **Unscoped absence.** Free space (freelist) was not searched, and other browsers were not covered.
> 5. **Wrong claim type even if a visit were found.** History proves a page loaded, never that a file was sent.
>
> **Defensible rewrite:** "In the live rows of the Chrome `History` database plus its `-wal` sidecar (hash recorded before work), and after searching freelist pages, no visit to a webmail or file-sharing URL was found. Other browsers and profiles were not examined. Status: unsupported (searched, with scope), not 'did not happen'."

> [!question]  
> **Problem 2: The impossible date.** A Chrome `visits` value reads `13300000000000000`. Your tool treated it as Unix seconds-style time after dividing by 1,000,000 and printed a date in the 24th century (about 2391). Meanwhile the USN journal, in UTC, shows a related file was renamed on 2022-06-18. (a) What went wrong? (b) What is the correct conversion, and what UTC time results? (c) Does the matching date prove the file in that rename was sent anywhere?

> [!check]- Answer & Why  
> **(a)** Wrong epoch. Chrome time is WebKit microseconds since 1601, not Unix. An impossible date is the signal to stop and re-triage the epoch rather than "explain" it.
>
> **(b)** Divide by 1,000,000: 13,300,000,000 seconds. Subtract 11,644,473,600: 1,655,526,400 Unix seconds. That is 2022-06-18 04:26:40 UTC [Verified by arithmetic from the stated formula]. This lines up with the journal's UTC date, which is why you should still record the measured offset and error bound if anyone tells the story in local time.
>
> **(c)** No. History proves a page loaded, and the journal records changes on its own volume, never reads or transfers. Two artifacts agreeing on a date makes a *timeline*, not a *transfer*. The ledger status for "file was sent" stays inferred at best until a transfer artifact is found.

> [!question]  
> **Problem 3: Copied but was it uploaded?** In a cloud-sync client database, you find a `local_entry` for `Q3_payroll.xlsx`, created when the file was copied into the sync folder. There is no `mapping` row and no `cloud_entry`. The USN journal's first record is dated *after* the copy. A manager says: "So it was never uploaded, and we can't say when it was copied." Evaluate this and write the ledger rows.

> [!check]- Answer & Why  
> **Evaluation:** The manager is half right and half over-reaching.
>
> - `local_entry` shows a local record from copying into the sync folder. Upload is a later, separately recorded step, so no `cloud_entry` means the *client* shows no completed upload. Client rows never prove server state, and a deletion or sync could have removed rows, so even this is scoped.
> - The journal's first record sets the left edge of what it can speak about. The copy predates that edge, so the journal is silent about the copy. The client's `local_entry` timestamp is the only support for "when."
>
> **Ledger rows:**
>
| Claim | Supporting artifact | Falsifying artifact | Status | Search scope |
| --- | --- | --- | --- | --- |
| The file was copied into the sync folder | `local_entry` row | Evidence the row was created by some other process | Observed (client record) | Sync client DB with sidecars |
| The file was uploaded to the cloud | None found | A `mapping`/`cloud_entry` chain with MD5 matching the checksum column | Unsupported (not shown in this DB) | Same DB; server not examined |
| When the copy happened, per the journal | None possible | n/a | Uncovered: journal window starts after the event | USN `$UsnJrnl:$J`, first record dated after copy |

> [!question]  
> **Problem 4: "The logs were wiped, so there is nothing."** A Windows 7 image shows Security event 1102 on Tuesday, recorded with the clearing account. The user's lawyer argues that clearing the logs destroyed all evidence of exfiltration. You also find a Prefetch `.pf` file for a disk-wiping tool, and the USN journal's first record is the Monday before. (a) Why is the lawyer's claim too broad? (b) What would you search next? (c) What would make you declare a window uncovered?

> [!check]- Answer & Why  
> **(a)** A clear acts on one log file. Artifacts from other components (USN journal, Prefetch, registry, MFT, browser and client databases) survive it. Also, the 1102 marker itself is evidence, and it names the account that cleared the log.
>
> **(b)** Look for the wiper's footprint: USN rename, overwrite, and delete records for the targeted files, deleted MFT entries, the tool's registry key and last-write time (replay the transaction log first if the hive is dirty), and its saved configuration. Remember that deleting residue creates new residue. Windows 7 writes V2 USN records, so confirm the major version is 2 before trusting your decoder.
>
> **(c)** If, after a timeboxed search, no residue exists and the covering sources have holes (journal left edge, Prefetch possibly disabled, audit policy unknown), the window is **uncovered**, and you report that as a finding. Do not report it as "nothing happened."

### Novel Transfer Challenge

> [!question]  
> **Unfamiliar channel: a desktop chat client.** You receive a Windows 7 image. The employee installed a chat app, "Pigeon," that you have never analyzed. The case question: *"Did the employee send the customer list `clients.zip` to an outside contact on or about the 14th?"*
>
> What you find:
>
> - Pigeon stores messages in a SQLite database. Its profile directory contains the database and a `-wal` file.
> - A message row, dated the 14th, references an attachment named `clients.zip`. The message has a "sent" flag but no "delivered" or "read" column.
> - The USN journal contains an OLD/NEW rename pair, `clients.zip` → `x.dat`, on the 15th. The journal's first record is dated the 13th.
> - The Security log was cleared on the 16th (event 1102).
> - Windows Prefetch has no entry for Pigeon's executable, but you cannot tell whether Prefetch was enabled.
> - The scenario script given to you for the exercise says "the employee sent the file."
>
> Describe your analysis plan, then write the ledger rows (claim, support, falsifier, status, scope) and a coverage window statement for the USN journal.

> [!check]- Answer & Why  
> **Plan, applying each unit's rule to an unknown app:**
>
> 1. **Preserve first** (ch05.it01): hash the database and `-wal`, then work on a copy that includes the sidecar. List the whole profile directory before deciding which sidecars exist. Check the app's timestamp epoch with a known row before trusting any date (an impossible year means re-triage). Search freelist pages for remnants. The app's `secure_delete` behavior is not stored in the database file [Inference], so absence of remnants proves little.
> 2. **Classify what the message row can say** (ch05.it02): a "sent" flag is the same kind of claim as Sent Items, which is *submission*, not delivery. Without a delivery or server-side artifact, "the contact received it" is unsupported.
> 3. **Match the file to the attachment** (ch05.it02): compare the attachment's hash (MD5 or whatever checksum the app stores) against the file's hash. The filename alone does not tie the message to this file.
> 4. **Use the journal for local file history** (ch05.it03): the rename `clients.zip` → `x.dat` on the 15th is a *local change* and tells you the file existed and was renamed. It does not record reads or transfers. Check the sequence number so you know the record belongs to *this* file and not a reused slot. The first record is the 13th, so the journal can speak about the 14th and 15th, and the event is inside its window.
> 5. **Treat the clear and the missing Prefetch as coverage questions** (ch05.it04): the 1102 on the 16th is a marker (note the clearing account) that tells you Security-log events about the 14th are gone, but it does not touch the Pigeon database, the journal, or registry. Prefetch's absence is a *scoped* absence, so record why you believe it was or was not enabled. If you cannot determine it, say so. A rename to an innocuous extension after sending suggests concealment, but that is an inference about intent, not an observation. Label it [Inference].
> 6. **The scenario script is ground truth for the exercise, never evidence.** Do not cite it in the ledger as support.
>
> **Ledger rows:**
>
| Claim | Supporting artifact | Falsifying artifact | Status | Search scope |
| --- | --- | --- | --- | --- |
| A message referencing `clients.zip` was submitted via Pigeon on the 14th | Message row with sent flag, in db plus `-wal` | A different epoch or a draft-state row | Observed | Pigeon db with sidecar; freelist searched |
| The attachment is the same file as `clients.zip` on disk | Attachment hash equals file hash (if it matches) | Hash mismatch | Inferred until the hashes are compared, then observed | Same db; file on the image |
| The recipient received the file | None | Server or recipient-side records | Unsupported | Client rows never prove server state |
| `clients.zip` was renamed to `x.dat` on the 15th | USN OLD/NEW pair, UTC, matching MFT entry and sequence | Sequence mismatch | Observed | `$UsnJrnl:$J`, V2 records |
| The rename was an attempt to conceal | Timing after the send | Benign explanation (an admin tool, an automated rename) | Inferred [Inference] | Local volume only |
| Security log shows who sent the file | None | n/a | Unsupported (cleared by 1102) | Security log |
>
> **USN coverage window statement:** *Source:* `$UsnJrnl:$J` on the system volume, V2 records. *Span:* first record on the 13th through the end of the image. *Would record:* creates, renames, deletes, and overwrites with reason bits for files on this volume, in UTC. *Known holes:* it records no reads and no copies to removable media, it covers only this volume, and it says nothing before the 13th. *What its silence means:* absence of a record in the span means no logged change to that file on this volume, nothing about transfers or about events before the 13th.
>
> **Why this works:** no step needed to know Pigeon's internals. Each artifact was assigned the narrow thing it can speak about (submission, local change, policy-dependent events), each absence was scoped, and the conclusion the case question wants (that the recipient received the customer list) stays honestly **unsupported** rather than being filled in from the script.
