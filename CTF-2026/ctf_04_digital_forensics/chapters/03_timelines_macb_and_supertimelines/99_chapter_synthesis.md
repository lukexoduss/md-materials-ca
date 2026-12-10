## Chapter 3 Synthesis: Timelines: MACB and Super-Timelines

This sheet joins the four units into one picture. Read the map first. Then use the table to settle which tool or field to reach for. Then work the problems without looking back at the unit pages.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  EV["Events: create, write, read, rename, copy or move"] --> MACB["MACB fields: M, A, C, B"]
  MOUNT["Mount policy: relatime, noatime, strictatime"] -->|"decides whether a read is recorded"| MACB
  MACB --> BM["B later than M: content time carried in, inferred only"]
  USERSET["User-mode set-times: SI only"] --> NTFS["NTFS record: SI and FN, four times each"]
  KERNEL["Kernel name events: FN, often SI too"] --> NTFS
  NTFS --> STOMP["SI vs FN mismatch: an indicator, not proof"]
  MACB --> BODY["Bodyfile from fls: epochs, one row per file"]
  NTFS --> BODY
  ZONE["Zone: ask first on FAT, attach to every reported time"] --> BODY
  ZONE --> MACTIME
  BODY --> MACTIME["mactime: -y -z UTC together, then -d before grep"]
  BODY -.->|"same two-stage idea, richer store"| PLASO["plaso: stores UTC, narrow --parsers, pin --output_time_zone UTC"]
  PLASO --> PIVOT["Anchor, then slice, then pivot on paths; no anchor: burst histogram"]
  MACTIME --> CLAIM["Claim: one sentence, supporting artifact, falsifier, status"]
  PIVOT --> CLAIM
  STOMP --> CLAIM
  BM --> CLAIM
  CLAIM --> ABSENCE["Absence statements carry scope: image, offset, tool, parsers, window"]
```

How to read the map:

- **Top row.** What happened to a file (events) and what the mount policy lets the system record decide which of the four times (MACB) move. Only the events and the policy feed the fields, so you reason from cause to timestamp, not from timestamp to story.
- **Middle.** NTFS keeps two sets of those times in one record. Tools that set times from user mode and kernel-level name events touch different sets, and that is why a mismatch is worth noticing.
- **Bottom.** The bodyfile, mactime and plaso turn the stored times into something you can read. Zone handling is the step where a correct timestamp most often becomes a wrong report.
- **Every path ends at the claim box.** Each finding needs a supporting artifact, a falsifier and a status. Absences need a scope.

### Side-by-Side Discrimination Table

| Confusable pair | Use the first when… | Use the second when… | Failure mode when they are swapped |
| --- | --- | --- | --- |
| **M** vs **C** | Content was written. | Metadata changed, such as a same-volume rename (C only). | Reading C as "created", or reading a rename as an edit. |
| **B** vs **M** | You want when this record appeared on this volume. | You want when the content was last written. | Assuming a copy keeps the original's created time. Every new record gets a new B, even with `cp -p`. |
| **A** vs "the user opened it" | You can say A is the last read *written back*, and only if the mount policy writes it (`relatime`: first read after a write; `noatime`: never; `strictatime`: always). | You need evidence of a person opening the file, which A alone cannot give. | Treating A as an open event. A scanner moved A for unopened files. |
| **`fls -m` + `mactime`** vs **plaso** | The question is about filesystem times across many files, and you have a filesystem image. | You need more evidence classes than filesystem times, so you want a richer store (and must then control the parsers). | Running plaso with no `--parsers` and getting a kitchen-sink run. Treating a bigger timeline as a better one. |
| **`-y`** vs **`-z`** | `-y` labels the output as UTC. | `-z UTC` fixes how your time window is read. | Using only one. The window is then selected under an unstated zone. |
| **Epoch zone choice after collection** vs **FAT zone before `fls`** | NTFS and ext4: the bodyfile holds epochs, so zone choices later change only display and window. | FAT: ask for the machine's zone before running `fls`. | Fixing a FAT zone mistake at the `mactime` stage, when the epochs are already wrong. |
| **SI** vs **FN** | SI is what user-mode set-times tools change. | FN is changed by kernel name events (create, rename, move). | Treating any disagreement as proof of timestomping. Extraction, copy and same-volume move also produce mismatches. |
| **Indicator** vs **finding** | A zeroed fraction or an SI/FN gap is an indicator. | A finding states claim, artifact, falsifier and status (observed, inferred or unsupported). | A zeroed fraction means nothing without a baseline from the same volume. |
| **Scoped absence** vs **"nothing found"** | You state image, offset, tool, parsers, window and what was excluded. | Never acceptable as a bare phrase. | "No `File Created` line" is a result about the ext4 inode format, not about the file. Silence in an unparsed evidence class is not "none". |

### Interleaved Practice Set

> [!question]  
> **Problem 1: The USB stick report.**  
> A teammate has a FAT image of a USB stick. They run `fls -m -r` without asking anything, then run `mactime` with default output. They write in the report: "Report.docx was opened at 14:02 UTC." One other row shows `0000-00-00`, so they add: "This file dates from 1970."
>
> List every problem with this workflow and say how you would redo it.

> [!check]- Answer & Why  
> There are four problems.
>
> 1. **Zone asked too late.** FAT is the one case where you must ask for the machine's zone *before* `fls`. On other filesystems the bodyfile holds epochs, so a later zone choice changes only display and window. On FAT the epochs themselves depend on the zone, and a `mactime` flag cannot repair them. Redo it: get the zone, rerun `fls` with it, then rebuild the bodyfile.
> 2. **"UTC" was assumed.** Default `mactime` output is not UTC. Use `-y -z UTC` together: `-y` labels the output, `-z` fixes how any window is read.
> 3. **"Opened" is not what A means.** A is the last read written back, and only if the mount policy writes it. The most you can write is "A shows 14:02 (zone)", plus the caveat. A scanner stand-in moved A for two unopened files.
> 4. **`0000-00-00` is not 1970.** Treat it as "no valid time recorded here", not as an early date.
>
> The report line also lacks a zone, so it is not evidence as written. Also run `-d` before grepping.

> [!question]  
> **Problem 2: The invoice.**  
> On an NTFS image, `invoice.pdf` shows SI Created `2021-03-01 10:00:00.0000000` and FN Created `2026-11-20 08:41:17.3321904`. A colleague writes: "Timestomp proven." You also see that the same file's SI times all have zeroed fractions.
>
> (a) Name two non-malicious ways to get this mismatch. (b) What baseline do you need before the zeroed fractions mean anything? (c) Rewrite the colleague's sentence as a claim a reviewer could check.

> [!check]- Answer & Why  
> **(a)** Archive extraction, copy and a same-volume move each produce SI/FN mismatches without tampering. A copy also gets a new B, so a record newer than its content time is expected.
>
> **(b)** A baseline of other files from the *same volume*, such as the same folder or the same extraction tool. Zeroed fractions can come from whole-second tool input, so they only mean something relative to how ordinary files on that volume look. One file alone proves nothing.
>
> **(c)** A defensible version is: "SI Created predates FN Created by about five years, which is consistent with user-mode set-times, but also with extraction or copy. Status: inferred. Supporting artifact: the SI/FN values and the zeroed fractions. Falsifying artifact: other files from the same archive or folder showing the same pattern, which would point to the tool rather than to tampering."
>
> Why it works: SI/FN disagreement is an indicator. User-mode set-times change SI only, while kernel name events change FN and often SI. Raw-disk or kernel-level writers can forge FN, so even a *matching* pair is not proof of innocence.

> [!question]  
> **Problem 3: The USB question.**  
> Scenario notes say the incident happened "around 3:40 pm local, UTC+8". You parsed the image with only the filesystem and MFT parsers, then asked about USB devices and got zero hits. Your colleague wants to write "No USB device was used on 20 November" and filter the timeline for `15:40`.
>
> What UTC window should you center on, what settings go on every plaso output call, and what can you actually write?

> [!check]- Answer & Why
>
> - **Window.** 15:40 at UTC+8 is 07:40 UTC. Center your slice on 07:40 UTC, not on `15:40`. Using the scenario notes' local time as a UTC filter is a named error trap.
> - **Settings.** plaso stores UTC. Pin `--output_time_zone UTC` on every call, and keep the zone stated in the report.
> - **What you can write.** USB evidence classes were not parsed, so "none" is not supported. Write a scoped absence: "No USB-related events appear in this plaso store for [image], parsers [list], window [range]. Evidence classes not parsed were not examined." To answer the real question, rerun with parsers for the missing classes. You have an anchor (a time and a path), so narrow the parsers and slice rather than building a larger timeline.

> [!question]  
> **Problem 4: The 200 GB image with no lead.**  
> You have no time or path anchor. You started plaso without `--parsers`. At minute 30 the parse is still running. Later, a burst histogram shows two spikes. Spike 1 is dominated by operating-system update paths. In spike 2, about forty files under a user's Documents folder have B later than M. Your colleague writes: "Exfiltration confirmed."
>
> What should you have done at minute 30, how do you judge the spikes, and what is wrong with the colleague's sentence?

> [!check]- Answer & Why
>
> - **Minute 30.** Do not keep waiting. Restrict the parsers and rerun. This is the same timeboxing habit from the opening chapter. Omitting `--parsers` was the original mistake.
> - **Spikes.** Without an anchor, a burst histogram is a fair place to start, but a burst is not a finding. Judge each burst by its paths: update paths are routine, while forty user documents is worth a pivot.
> - **The sentence.** B later than M means the content time was carried in from somewhere else. It is inferred staging, not proof of exfiltration, and it says nothing about where the files came from. Rewrite it as a claim with a supporting artifact (the B/M pairs), a falsifier (for example, an archive extraction or restore that produces the same pattern) and the status "inferred".

### Novel Transfer Challenge

> [!question]  
> A design studio suspects that `Q4_pricing.xlsx` was taken from a Linux jump host (ext4, mounted `relatime`) and placed on an employee's Windows laptop (NTFS) around 02:10 UTC on 18 November. You are given one image of each. Notes from the laptop owner say the laptop's clock is set to UTC+8.
>
> You find:
>
> - **Jump host (ext4):** `istat` for the source file shows Modified `2026-11-02`, Accessed `2026-11-18 02:09`. Your colleague points out there is no `File Created` line.
> - **Laptop (NTFS):** the file's FN Created is `2026-11-18 02:10:44` and its SI Modified is `2026-11-02`. SI times on this file have zeroed fractions, but you have not looked at neighbouring files.
>
> Your manager asks for one sentence: "Yes, the file was copied from the jump host at 02:10 UTC."
>
> (1) Which parts of the evidence support a claim, and what does each actually show? (2) What cannot be concluded? (3) What would you do next, and how would you word the report's finding and its absences?

> [!check]- Answer & Why  
> **(1) What the evidence supports**
>
> - **Laptop B later than M.** A new record on this volume at 02:10:44, carrying a content time of 2 November. That is consistent with the content time having been carried in from elsewhere. It is inferred, not proof of the source. A copy gets a new B even with `cp -p`, so the new B is expected and unremarkable.
> - **Jump host A at 02:09.** Under `relatime`, A is recorded for the first read after a write, so it fits "something read the file at 02:09". It does not show that a *person* opened it, and a scanner or backup job would produce the same A. Because only the first read after the last write is recorded, a later read could be invisible.
> - **Matching M values on both sides (2 November).** This ties the two records' content time. A hash comparison of the actual content would be the stronger supporting artifact.
>
> **(2) What cannot be concluded**
>
> - The missing `File Created` line on ext4 is a result about the inode format in that image, not evidence about the file. Do not read it as "never created" or "planted".
> - SI/FN disagreement and zeroed fractions are indicators only. Neighbouring files from the same extraction, copy or folder may show the same pattern, and you have not examined them yet. Raw-disk or kernel-level writers could also forge FN.
> - Neither record says who or what did the copy, or that it crossed between these two machines.
> - Time zone. The 02:10 UTC stated in the manager's sentence has to be checked against the laptop's UTC+8 setting. If the relevant filter or note was written in local time, the UTC window is eight hours earlier. Build the bodyfile and mactime window with `-y -z UTC` together, or pin `--output_time_zone UTC` in plaso, so every time in the report has a stated zone.
>
> **(3) Next steps and wording**
>
> - Build a bodyfile with `fls -m -r -o N` for each image and run `mactime -y -z UTC` over a window around 02:10 UTC. Run `-d` before grepping. Pivot on the file's name and path to see what else moved nearby.
> - Pull a baseline of other files from the same folder or extraction on the laptop, so the zeroed-fraction pattern has something to be compared with.
> - If you need more evidence classes, use plaso with narrowed `--parsers` and `--output_time_zone UTC`, and say which parsers you used.
>
> Suggested finding: "The laptop holds a record of `Q4_pricing.xlsx` born at 02:10:44 UTC with content time 2 November, and the jump host's copy shows a read at 02:09 UTC. Together these are consistent with a copy from the jump host to the laptop. Status: inferred. Supporting artifacts: the two records above. Falsifying artifacts: a hash mismatch between the two files, a scanner or backup job on the jump host that explains the 02:09 read, or the same B/M pattern across unrelated files on the laptop."
>
> Suggested scoped absence: "No attribution of the actor was possible from these two images using [tools and parsers], within [window]. Evidence classes not examined: [list]."
