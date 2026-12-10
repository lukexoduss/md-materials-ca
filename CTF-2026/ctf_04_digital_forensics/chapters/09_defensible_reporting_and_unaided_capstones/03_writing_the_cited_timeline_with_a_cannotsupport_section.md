## Writing the Cited Timeline with a Cannot-Support Section

### Advance Organizer

**Goal.** Given one disk image and the question *"what did the user exfiltrate, and when?"*, produce a timeline where every row can be reproduced from its citation. The last section lists what the evidence cannot support. You do this unaided in the capstone (next unit), so this unit builds the habit.

**Refreshers.**

- *Independence and corroboration (ch09.it01):* two artifacts corroborate each other only if neither was derived from the other.
- *Negative evidence (ch09.it02):* "nothing found" is a result only when you state what you searched, where, and with what.

**Three new things (plain definitions).**

| Term | Plain meaning |
| --- | --- |
| **Citation** | Four fields that let a stranger repeat your finding: image hash, path or inode, tool and version, exact command. |
| **UTC-normalised timeline table** | One table, every time converted to UTC, with the original local time kept beside it so the conversion can be audited. |
| **Cannot-support section** | The last section of the report. It lists statements a reader might assume are proven, and says why they are not. |

**Dataset.** NIST CFReDS Data Leakage Case, a retired, publicly archived training case. Question scope: the PC image only (`cfreds_2015_data_leakage_pc`).

**Timebox for a novice:** 90 minutes. **Stop and re-triage if** more than 20% of your rows have no falsifier, or `ewfverify` disagrees with NIST's hash.

> [!note] Evidence policy for this unit  
> Row values come from NIST's published answer key (*CFReDS Data Leakage Case*, 2018-07-23, cited as "Q" numbers). I did not run `fls` or `icat` against the 7.28 GB image while writing, so no filesystem-tool output is printed. Fields that only your run can fill show as ⟨yours⟩. I did run the time conversions, on **Ubuntu 24.04.5, GNU coreutils 9.4, Python 3.12.3**, not Kali. [Inference: Kali's `date` is the same GNU program, but record your own version.] A row with a ⟨yours⟩ blank is a lead, not a row.

---

> [!question] Entry Prediction  
> The key's scenario reads: files copied from a USB stick at 14:39, renamed at 14:41, then an email at 14:44 saying "Successfully secured." A junior analyst writes: *"At 14:44 on 23 March 2015 the user emailed the stolen files to the conspirator."* It reads smoothly. Which part of that sentence would fail if someone tried to reproduce it, and what single check would show it?

> [!check]- Answer & Why  
> The failing part is "emailed the stolen files." Per the key, the 14:44 Sent Items message has a body but **no attachment** (Q21, Q45). The first attachment, `space_and_earth.mp4`, is on a later message at 15:19. The one-step check is to list that message's attachment records in the mailbox store.
>
> The sentence failed because *coherence is a property of prose, reproducibility is a property of citations*. The story fits (copy, rename, email), but nothing was cited that links the files to that message. A secondary error: 14:44 is Eastern **daylight** time, so the UTC time is 18:44:31, not 19:44:31 (see Boundary Conditions).

---

### Conceptual Why + Worked Example

**Why the procedure works.** A reader cannot re-inspect your evidence, but they can re-run your commands. Each row therefore *names its own reproduction*. If a row cannot be reproduced, you find out before your reader does. The cannot-support section does the opposite job: it stops a reader from filling gaps with the story.

```mermaid
flowchart LR
  A["Artifact on the image"] --> B["Citation: image hash, path or inode, tool and version, command"]
  B --> C["Row: UTC time, claim, status"]
  C --> D{"Falsifier checked and survived?"}
  D -->|"yes"| E["Row stays in timeline"]
  D -->|"no falsifier exists"| F["Downgrade to inferred, or drop"]
  C --> G["Ask: what does this row NOT show?"]
  G --> H["Cannot-support section"]
```

**Step 1 — Fix the image and the header block.**  
*Trigger:* every report starts here. *Rejected:* running `sha1sum` on the `.E01` file. That hashes the *container*, not the evidence. NIST's download page lists a separate SHA-1 for each downloadable segment file; the `.E01` segment's is 72432916933F5A309A8C456B40C9601D1F8D2A4F. The acquisition hash that belongs in your header is the one for the *data inside*. [nist](https://cfreds-archive.nist.gov/data_leakage_case/hash_values.html)

```bash
# Base: Kali rolling. Packages: ewf-tools, sleuthkit  (record versions)
dpkg-query -W -f='${Package} ${Version}\n' ewf-tools sleuthkit
ewfverify cfreds_2015_data_leakage_pc.E01      # recomputes the hash of the data inside the container
mmls cfreds_2015_data_leakage_pc.E01           # partition table
# Observed output: ⟨yours⟩
# NIST states (Q1, Q2): MD5 A49D1254C873808C58E6F1BCD60B5BDE,
#   SHA-1 AFE5C9AB487BD47A8A9856B1371C2384D44FD785;
#   NTFS partition 2 starts at sector 206,848
```

*Stop if* either hash or the partition start differs. You are not holding the case image.

**Step 2 — Normalise time once, before any row.**  
The key says the PC zone is Eastern with daylight saving active (Q4, Q8). The Google Drive client's own log lines carry `-0400`, which confirms UTC−4 on 23 March. Convert like this:

```bash
date -u -d 'TZ="America/New_York" 2015-03-23 14:44:31' '+%FT%TZ'
# Observed (Ubuntu 24.04.5, coreutils 9.4): 2015-03-23T18:44:31Z
```

---

**Step 3 — Build rows, cheapest discriminating artifact first.**

| Decision | Trigger | Rejected | Why |
| --- | --- | --- | --- |
| Email channel | Question says "exfiltrate"; email is the quickest channel to rule in or out | Reading Outlook screenshots | A screenshot has no command to repeat |
| Cloud channel | Sync client installed (Q10) | Browser history alone | History shows *visiting*, not *syncing* |
| USB channel | Removable-device records | Assuming the USB copy from the story | Device presence is not a copy log |

Here is the table. UTC is computed; "local" is as the key lists it. Image shown as `pc#AFE5…D785`.

| ID | UTC | Local as listed | Claim (one testable sentence) | Status | Citation | Falsifier |
| --- | --- | --- | --- | --- | --- | --- |
| R1 | 2015-03-23T19:19:22Z | 15:19:22 EDT | A Sent Items message to [spy.conspirator@nist.gov](mailto:spy.conspirator@nist.gov) carried the attachment name `space_and_earth.mp4` | observed | pc#AFE5…D785 · `…\Windows\…\Windows.edb` (Q45), MFT# ⟨istat⟩ · esedbexport ⟨version⟩ · ⟨your export-and-grep command⟩ | Item is in Drafts/Outbox, or no attachment record exists |
| R2a | 2015-03-23T20:32:35Z | 16:32:35 −0400 | Drive client logged CREATE of `happy_holiday.jpg` (440,517 B) and `do_u_wanna_build_a_snow_man.mp3` (6,844,294 B) in the sync folder | observed | pc#AFE5…D785 · `\Users\informant\AppData\Local\Google\Drive\user_default\sync_log.log`, MFT# ⟨istat⟩ · icat ⟨version⟩ · `icat -o 206848 <img> <MFT#> | grep -n 'RawEvent(CREATE'` | Text time and epoch field in the same line disagree |
| R2b | 2015-03-23T20:42:17Z | 16:42:17 −0400 | Same client logged DELETE of both files | observed | same file · `… | grep -n 'RawEvent(DELETE'` | No DELETE line, or it names a different path |
| R3 | 2015-03-24T13:58:32Z | 09:58:32 EDT | A USB storage device, serial 4C530012550531106501, first connected | observed | pc#AFE5…D785 · `C:\Windows\inf\setupapi.dev.log` (Q22) · ⟨version⟩ · `… | grep -n -A2 4C530012550531106501` | Serial absent from setupapi *and* from USBSTOR |

> **Path discipline.** The key abbreviates the Drive path as `\User\informant\AppData\Google\…` (Q29–31), but the client's own log line shows `…\AppData\Local\Google\Drive\…`. Your citation path comes from `fls -r -p -o 206848 <img>`, never from someone's write-up.

---

**Step 4 — Cross-check clocks inside the artifact.**  
The R2a log line carries a human time and an epoch field (`time=1427142755.056`). They must agree.

```bash
date -u -d @1427142755 '+%FT%TZ'
# Observed (coreutils 9.4): 2015-03-23T20:32:35Z   ← matches 16:32:35 −0400
```

The DELETE line's epoch (1427143336.964) gives 20:42:16.964Z, which also matches 16:42:17 −0400. I computed that one by subtraction, not by running `date` on the fractional value.

**Step 5 — Set status honestly.** R1 to R3 are *observed*: you saw the record. None of them is "the user exfiltrated X". A sync-client `CREATE` event is the local folder watcher noticing a file, not a completed upload (*local record vs server truth*). R3 shows a device was attached. It does not show a copy. Evidence for those claims goes through the Faded Example and the section below.

**Step 6 — Write the cannot-support section.** This is a required part of the deliverable, not an afterthought:

| # | Statement the evidence cannot support | Why | Absence class | What would settle it |
| --- | --- | --- | --- | --- |
| C1 | The 14:44 email carried the confidential files | The message record lists no attachment (Q21, Q45) | contradicted | — (killed by R1 context) |
| C2 | The `space_and_earth.mp4` attachment is byte-identical to the confidential `.ppt` | Only a *name* is recorded; renamed files keep old content | not parsed | Extract the attachment stream; hash it against an independent copy of the original |
| C3 | The conspirator received or opened the Drive files | Server-side truth is not on the PC | not collected | Drive activity logs / recipient-side data |
| C4 | Which files were written to the stick, and when | PC holds presence (R3) and folder-browsing traces, not a copy log | not collected (RM#2 image is outside scope) | Examine the RM#2 image |
| C5 | No other channel was used (CD-R burn, browser upload, iCloud client) | Key says burning leaves PC-side traces (Q32–34); this unit's timebox did not parse them | not parsed | Parse System log, burn staging folder, USN for those paths |
| C6 | Which file was renamed on 23 March | Scenario text lists the copied file as `…_proposal.docx` but the rename row (USN, Q23) names `…_detailed_proposal.docx`. [Unverified: typo or a second file] | unresolved | Read the MFT/USN records for the `S data` folder |

C5 is a *scoped* "nothing found" entry. The coverage statement reads: "Parsed: mailbox store, Windows Search index, Drive sync log, setupapi, ShellBags. Not parsed: the rest." A reader must never conclude "no CD-R exfiltration" from this report.

---

### Faded Example

Fill the blanks for row **R4**: the user sent an email with two Google Drive share links, listed in the key at 16:38:48 local on 2015-03-23. (Q21 recovered it from unused space in the mailbox store; Q45 lists it in the Windows Search index.)

| Field | Value |
| --- | --- |
| UTC | ⟨a⟩ |
| Claim | A message to [spy.conspirator@nist.gov](mailto:spy.conspirator@nist.gov) containing two `drive.google.com/file/d/…` links was sent |
| Falsifier | ⟨b⟩ |
| Corroborating artifact for "the links point at the uploaded files" | ⟨c⟩ — and are the two email sources independent? ⟨d⟩ |

> [!question] Fill in a, b, c, d  
> The key's Drive client database records (Q49) give a `doc_id` and a `shared` flag per file. The two IDs in the links are `0Bz0ye6gXtiZaVl8yVU5mWHlGbWc` and `0Bz0ye6gXtiZaakx6d3R3c0JmM1U`.

> [!check]- Answer & Why  
> **(a)** 2015-03-23T20:38:48Z (16:38:48 EDT = UTC−4; I verified this with `date`).  
> **(b)** The `doc_id` values in the message body do not appear in the Drive client's file records (or appear with `shared = 0`). That is the one check that could contradict "these links point at these files."  
> **(c)** The Drive client's `snapshot.db` `cloud_entry` records (key: recovered from the Volume Shadow Copy, Q47–49). They give `0Bz0ye6gXtiZaVl8yVU5mWHlGbWc` for the `.mp3` and `0Bz0ye6gXtiZaakx6d3R3c0JmM1U` for the `.jpg`, both shared.  
> **(d)** No. The Windows Search index holds Outlook items (Q43), so it is *derived from* the mailbox store. Two copies of the same message are duplication, not corroboration. The independent tie is between two **different writers**: Outlook wrote the link text, the Drive client wrote the `doc_id`. When they match, the claim is *observed twice, independently*. When only the email half is present, it stays one observation.

---

### Boundary Conditions & Failure Modes

**Wrong hypothesis killed in this unit:** *"the story is coherent, so the 14:44 email carried the files."* The attachment check kills it, and the correction is: *a row without a reproducible citation is not evidence, however well it fits.*

| Failure | Symptom | Fix |
| --- | --- | --- |
| Clean-running wrong conversion | `TZ=America/New_York date -d '2015-03-23 14:44:31' -u '+%F %T %Z'` prints `2015-03-23 14:44:31 UTC` (observed, coreutils 9.4). The `-u` made it *read* the input as UTC, so nothing shifted | Use the `TZ="…"` prefix form shown in Step 2 |
| Standard offset applied in DST | Scenario text says "(UTC−05)" but 23 March is daylight time, UTC−4. Using −5 puts every row one hour late (19:44:31Z instead of 18:44:31Z) | Take the offset from the artifact (the `-0400` in the log) |
| Artifact timestamp is soft | The key warns ShellBag, Jump List and WordWheelQuery times "may not be accurate" (Q17, Q25–27) | Cap the status at *inferred*; keep the caveat in the row |
| Wiped or deleted artifact | Live `snapshot.db` and `sync_config.db` are gone; the client deleted them at sign-out on 25 March (Q30–31, Q52) | Class the absence as *deleted*, not *not recorded*; look in the Volume Shadow Copy |
| Different clocks in one claim | A row ordered "before" another row from a different writer | Don't assert the order unless you have bounded the difference (the next units cover this) |
| Procedure out of scope | The question needs RAM or network data | Say so in cannot-support; don't improvise |

**Seeding rows faster.** A plaso super-timeline filtered to the time window (*ch03.it04*) can suggest where to look, for example `psort.py … "date > '2015-03-23 18:30:00' AND date < '2015-03-23 21:00:00'"`. [Unverified: flag spelling for the output time zone varies by plaso version; check `psort.py --help` and record the version.] A psort line is a lead. The row still needs its own citation.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> A colleague's draft says: *"By 16:41 on 23 March the conspirator had already downloaded both Drive files, so the user deleted them at 16:42."* The key lists a message from [spy.conspirator@nist.gov](mailto:spy.conspirator@nist.gov) at 16:41:19 reading "I got it." (Q21, Q45) and the DELETE events at 16:42:17 (R2b). Using the PC image only: (1) split the draft into claims; (2) write UTC times for the rows that can stand; (3) put the rest in cannot-support with an absence class.

> [!check]- Answer & Why  
> **Rows that can stand**
>
> - A message from [spy.conspirator@nist.gov](mailto:spy.conspirator@nist.gov), 16:41:19 EDT = **2015-03-23T20:41:19Z**, with body "I got it." (observed; falsifier: it is not in the Inbox or the sender differs).
> - The client logged DELETE of both files at 16:42:17 = **20:42:17Z** (this is R2b).
>
> **Cannot-support**
>
> - "Downloaded" is *not collected*: a reply says the other party claims receipt; it is not a transfer record. Only server-side data could show a download.
> - "Already / before" is *not established*. The two times come from different writers (a received message vs the PC's client log) and are only 58 seconds apart, so a clock difference of just over a minute would reverse the order. No bound was measured here.
> - "So the user deleted them" is a motive. No artifact on the image can support it.
>
> The draft failed because each clause borrowed credibility from the clauses around it.

> [!question] Transfer (same case, new question: "what did the user do to hide it?")  
> A draft says: *"On 25 March he wiped the stolen files with Eraser."* The key lists `Eraser.exe` Prefetch last-run 11:13:30 local (Q11). Its wipe targets are the contents of `Desktop\Temp`: one installer and eight stock images (Q52). The `S data` folder was deleted a day earlier with a normal Shift+Delete (scenario table). Write the rows and the cannot-support lines.

> [!check]- Answer & Why  
> **Row:** Eraser executed, last run 11:13:30 EDT on 2015-03-25 = **2015-03-25T15:13:30Z** (observed; falsifier: no `ERASER…​.pf`, or the run precedes the 10:50 install time).  
> **Row:** USN rename sequence shows the Temp files being overwritten-by-rename between 11:13:39 and 11:14:44 local (Q52; observed).  
> **Cannot-support:** "Wiped the stolen files." The wipe targets listed are Temp files, not `S data` content. Phrase the entry as a scoped search: *"Searched `$UsnJrnl:$J` for the Eraser rename pattern on names under `Desktop\S data`: ⟨your result⟩."* If you find none, the class is *not recorded in the searched journal window*, not "never wiped." A normal Shift+Delete leaves metadata that can often be recovered, which is a different act from wiping.

---

### Retention Anchors

**Decision triggers**

- Header block first: image hash (data inside, not the container), partition offset, tool versions.
- Convert every time to UTC *once*, keep the local value beside it, take the offset from the artifact.
- Before saving a row, write its falsifier. If you can't, downgrade the row.

**Invariants**

- Citation = image hash · path or inode · tool and version · command. Four fields, none blank.
- Status is *observed*, *inferred*, or *unsupported*; one artifact type never earns "exfiltrated."
- Two copies of the same message are duplication. Independence means different writers.
- The cannot-support section always exists, even if short.

**Common error traps**

- "It fits the story, so it's in the table."
- Hashing the `.E01` file and calling it the evidence hash.
- Treating a sync-client `CREATE` as an upload, or a device record as a copy.
- Writing "nothing found" without a coverage statement.
