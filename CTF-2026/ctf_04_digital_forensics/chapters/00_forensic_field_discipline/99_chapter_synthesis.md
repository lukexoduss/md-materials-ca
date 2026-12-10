## Chapter 0 Synthesis: Forensic Field Discipline

Four units, one chain: **protect the bytes → decode them correctly → spend your time deliberately → claim only what the artifacts show.** Each link depends on the one before it.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Original download + published hash from the ORIGINAL source"] -->|"verify first"| B{"Hash matches?"}
  B -->|"no"| B2["Stop and re-download"]
  B -->|"yes"| C["Keep original, remove write permission, work on a copy"]
  C --> D["Protect at the lowest layer: losetup -r, mount ro,noload"]
  D --> E["Hash after = unchanged since hashing"]
  E -->|"stable bytes"| F["Stamp = unit + epoch + zone rule"]
  F --> G["Normalise to UTC at ingest"]
  G --> H["Skew estimate with uncertainty"]
  T["Triage: cheapest discriminating step first, inside a timebox"] --> K["Candidate: flag-prefix hit"]
  K --> L["Ledger row: claim + verb"]
  L --> N["Name the falsifier BEFORE searching"]
  N --> M["Support = artifact for THAT verb"]
  E --> M
  H --> M
  M --> O["Status capped by weakest link"]
  O -->|"shown"| P["Defensible answer"]
  O -->|"not shown"| Q["Unsupported, which is not the same as did not happen"]
  T -->|"T_re = 0.25 T and no supported claim"| R["Re-triage"]
  Q --> R
  R --> T
```

**Reading the map**

- **Integrity underwrites everything.** If the image may have changed, neither a decoded timestamp nor a ledger row can be trusted, so settle integrity first.
- **Time feeds support.** A timestamp only counts as support after its unit, epoch and zone are labelled and, for true-time claims, skew is estimated.
- **Triage and the ledger form a loop.** An unsupported claim isn't a dead end. It is the signal to re-triage.
- **A candidate is not a claim.** A flag-prefix hit has to pass through the ledger before it becomes an answer.

### Side-by-Side Discrimination Table

| Confusable pair | Reach for A when… | Reach for B when… | Failure mode if confused |
| --- | --- | --- | --- |
| **Hash matched** vs **authentic** | You need to show the bytes are unchanged since you hashed them | You need to show the bytes are what the organiser published, which means verifying the published hash from the original source first | Treating a match as proof of authenticity. Matching a hash copied from a secondary page proves nothing about the original. |
| **`-o ro`** vs **`losetup -r` + `ro,noload`** | Never rely on `-o ro` alone for a journaled filesystem | The image has a journal or dirty flag. Protect at the block layer and skip the replay. | Journal replay is a write, so the "safe" mount changes the image and the after-hash differs. |
| **Image** vs **file copy** | You only need live, allocated content | You need deleted data, slack or unallocated space. The image holds bytes a file copy loses. | Concluding "not there" from a listing when the bytes are in the image. |
| **E01 file hash** vs **content hash** | Verifying the container you downloaded | Verifying the acquired content inside it | Citing one when you meant the other, so the hashes appear to disagree. |
| **FILETIME** vs **Unix time** | 8 bytes of 100 ns ticks since 1601-01-01 UTC (NTFS) | Seconds since 1970-01-01 UTC. The epochs differ by 11,644,473,600 s. | Wrong epoch gives absurd years, which is loud. Unix-seconds decoded as FILETIME lands in 1601. |
| **NTFS time** vs **FAT time** | NTFS stores UTC, so convert and compare directly | FAT stores local clock readings, with no zone and 2-second resolution. You must state the zone as an assumption. | A wrong or missing zone label gives a plausible but wrong time, the dangerous case. |
| **Loud** vs **quiet** time errors | Year 1601, or years far out of range, mean check epoch and byte order | A believable time that is off by whole hours means check the zone label and skew | Fixing the loud error while the quiet one ships in your write-up. |
| **Flag candidate** vs **defensible answer** | A prefix hit tells you where to look next | A claim with a ledger row: an artifact for the verb, a named falsifier, and a capped status | Submitting or writing up a string match as a finding. |
| **Cheapest** vs **most powerful** step | Low cost and the result changes the plan, so do it first | Only after cheap steps stop discriminating | Burning the timebox on a heavy tool before a 10-second check. |
| **Re-triage** vs **giving up** | `T_re = 0.25 T` has passed with no supported claim, so reset the plan with a new cheapest step | Giving up only applies once you have exhausted discriminating steps | Staying on a failed path because "the flag is in the first file I open". |
| **Unsupported** vs **did not happen** | The artifacts don't show the claim, so status is "not shown" | You have an artifact positively contradicting the claim | Writing "no copying occurred" when you only found no evidence of copying. |
| **Tool output** vs **finding** | The tool printed a value | You can say what the value means, for which verb, at what confidence | Pasting output as a conclusion. |

### Interleaved Practice Set

> [!question] **Problem 1: The writable gzip**  
> You are 15 minutes into a 60-minute box. Your log reads: *"`file` says gzip. Ran `strings` on the decompressed output, got one `flag{…}` hit."* You haven't hashed anything, and the download is still writable. Do you submit the flag?

> [!check]- Answer & Why  
> **No.** Three anchors apply together.
>
> - **Triage:** `T_re = 0.25 × 60 = 15 min`, and you have no supported claim yet, so the re-triage trigger has fired. "It's a gzip file" is setup, not a supported claim.
> - **Ledger:** A flag-prefix hit is a search-key hit, so it is a candidate. You have no ledger row, no artifact for a verb and no falsifier. Decoys exist, so name what would show this hit is wrong (for example, where it sits in the carrier and whether it appears in a decoy).
> - **Integrity:** Hash the download, keep the original, remove write permission, and work on a copy. Hashing before work is what lets you later say the bytes were unchanged.
>
> Next move: do those steps, then pick the cheapest discriminating check on the candidate.

> [!question] **Problem 2: "Copied at the same time"**  
> A draft line reads: *"The file was copied to the USB stick at 14:05:12, matching the NTFS record at 06:05:12."* The NTFS time came from an NTFS artifact. The 14:05:12 came from the USB's FAT directory entry. What is wrong with the sentence, and how do you fix the ledger row?

> [!check]- Answer & Why  
> Three problems, in order of severity.
>
> 1. **Zones:** NTFS stores UTC. FAT stores a local clock reading with no zone. Label both before comparing. The two only "match" if you assume the FAT clock was UTC+8, and that assumption must be written down as an assumption. The format doesn't provide it.
> 2. **Verb:** The sentence says *copied*. A FAT directory entry's timestamp shows that an entry has a time. It doesn't show the copy operation, so it is a neighbouring artifact. Find the artifact for *that verb*, or downgrade the verb.
> 3. **Skew:** A statement about true time needs a skew estimate for each machine, reported with an uncertainty.
>
> Fixed row: *Claim:* "A file with this name was present on the USB at approx 06:05:12Z, assuming a UTC+8 FAT clock." *Falsifier named in advance:* "if the FAT zone was not UTC+8, the times differ by hours." *Status:* partial. "Copied" is **unsupported**, which means not shown, not "did not happen".

> [!question] **Problem 3: The 1601 dates and the changed hash**  
> Your parser prints 1601 dates for every file. A teammate says: "Re-run it on the image." But the image's SHA-256 now differs from the one you recorded yesterday. What do you do first, and what does the 1601 tell you?

> [!check]- Answer & Why  
> **Integrity first.** A differing hash means the image changed. Likely causes are a read-write mount, journal replay, or a corrupted copy. Stop, recover a verified copy from the original (checking the published hash against the original source), and re-protect it with `losetup -r` and `ro,noload`. Debugging timestamps on bytes that may have changed gives you results you can't trust.
>
> **Then the 1601:** that is the loud epoch error. A Unix-seconds value read as FILETIME ticks lands about 110 seconds after 1601-01-01 for a 2004-era value, because ~10⁹ ticks × 100 ns ≈ 110 s. Check the unit, epoch and byte order. The offset between the two epochs is 11,644,473,600 s.
>
> **Stop rule:** a decoded date in 1601 or 1970, or after 2004-09-20 for this case, means re-check epoch and byte order. Don't continue on those values.

> [!question] **Problem 4: The write-up says it was deleted at 09:14**  
> A public write-up states the image's SHA-256, says a file was "deleted at 09:14 (UTC+8)", and quotes the same flag you found. Your file listing doesn't show the file, but carving the image recovers its content. The write-up is the only place you've seen the hash and the zone. How do you record this?

> [!check]- Answer & Why
>
> - **Hash:** This is a secondary page. Take the published hash from the original source and verify the image against it. A matching hash then shows unchanged-since-hashing, and it shows authenticity only if the original source is the one you matched against.
> - **Image vs listing:** Content recovered from the image while the listing is silent fits the "image holds bytes a file copy loses" trigger. Existence of the bytes is supported.
> - **Verb:** *Deleted at 09:14* needs an artifact for deletion, not just for existence. A write-up is an answer key, not an artifact, so cite it for nothing. If your only zone evidence is a write-up, stop and re-check.
> - **Ledger:** *"Content present in the image but not the listing": supported. "Deleted at 09:14 UTC+8": unsupported, zone assumed and verb not shown.*

### Novel Transfer Challenge

> [!question] **A chat database you haven't seen before**  
> An organiser gives you two files: `chat.db` and `chat.db-wal`. The organiser's original page publishes a SHA-256 for each. A column `read_ts` holds the integer `720000123`. The app's own documentation says: *"Timestamps are seconds since 2001-01-01 00:00:00 UTC. Offset from the Unix epoch: 978,307,200 s."* A draft claim reads: *"The user read the message at 16:02 Manila time (UTC+8) on 26 Oct 2023."*
>
> Describe a safe workflow and write the ledger row. Opening a `-wal` database can fold pending changes into the main file, which is the same risk as a dirty journal.

> [!check]- Answer & Why  
> **1. Integrity (unit 1).**
>
> - Verify both hashes against the **original** organiser page.
> - Remove write permission on the originals and work on **copies of both files together**. Copying `chat.db` alone drops the transactions pending in the WAL, which is the "image holds bytes a file copy loses" trap.
> - Treat a WAL like a dirty journal. Opening it for a normal read can modify the files, so never open the originals. Re-hash the originals afterwards: unchanged-since-hashing is the claim.
>
> **2. Decode (unit 2).** A stored time is (unit, epoch, zone rule). Documentation gives you seconds, a 2001 UTC epoch and an offset.
>
> - 720,000,123 + 978,307,200 = **1,698,307,323** Unix seconds.
> - That is 2023-10-26 **08:02:03 UTC**, which is **16:02:03** at UTC+8. The conversion works out.
> - Sanity check: applying the Unix epoch by mistake lands in 1992, the loud error that tells you the epoch is wrong. Normalise to UTC at ingest and convert to local time only for display.
>
> **3. Ledger (unit 4).**
>
> - **Verb:** the claim says *read*. Confirm that `read_ts` is the read-receipt field and not the sent or delivered time. Otherwise you are using a neighbouring artifact.
> - **Falsifier, named before searching:** "if `read_ts` is also populated for messages the user could not have opened, or equals the delivery time, the column does not show reading."
> - **Zone:** the stored value is UTC per the vendor documentation. The Manila time is a display conversion and adds no evidence.
> - **Skew:** the value is a phone-clock reading. A claim about *true* time needs a skew estimate with an uncertainty.
> - **Status:** supported as "the app recorded a read time of 08:02:03Z" once the column's meaning is confirmed. Supported as true-time reading only up to the skew uncertainty.
>
> **4. Triage (unit 3).** Hashing, copying both files and checking the documentation are the cheapest discriminating steps. Set a timebox with `T_re = 0.25 T`. If it expires with no supported claim, re-triage rather than keep decoding.
