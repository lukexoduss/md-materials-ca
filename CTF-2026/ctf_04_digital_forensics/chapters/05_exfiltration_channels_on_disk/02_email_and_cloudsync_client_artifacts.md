## Email and Cloud-Sync Client Artifacts

### Advance Organizer

**Where you are:** Chapter 5, *Exfiltration Channels on Disk*. In the last unit you read browser history in SQLite, including the `-wal` sidecar and freelist. Earlier, ShellBags and LNK files showed which folders were browsed and which files were opened. Both leave traces on the *client* (the user's own computer). This unit applies the same discipline to two more exits: **email** and **cloud-sync folders**.

**Refreshers:**

- *ch05.it01:* a SQLite file may have unmerged changes in a sidecar, so you copy the file *and* its sidecars before you query.
- *ch04.it03:* LNK, Jump Lists and ShellBags show that a file was opened or a folder was browsed, not that anything was sent anywhere.

**Problem solved:** you are asked "what did the user exfiltrate, and when?" and you must say, for each file, whether it was **present**, **queued** or **uploaded**. You must also say which parts only a server could confirm.

**New ideas (3):**

1. **Mailbox store and attachment evidence:** a mail client keeps its own local file of folders and messages, with attachments stored inside messages.
2. **Sync-client database and queue state:** a sync client keeps a small database recording what it has seen locally and what it has linked to the server.
3. **Local record vs server truth:** everything on this disk is the client's *belief* about the server.

**Artifact:** the NIST CFReDS *Data Leakage Case* (a retired, publicly archived practice image set). Its scenario has an informant using Outlook email and a personal Google Drive. The suspect PC image is distributed as `cfreds_2015_data_leakage_pc.E01`.

> [!warning] Evidence status of this unit  
> The author did not run the commands below against the image in this authoring pass. So every "Observed output" slot says **[RECORD YOURS]**. Nothing is invented. Table and column names for the sync database come from public write-ups, so you verify them with `.schema` before trusting them. The scenario script is the *exercise's ground truth*. It is not evidence. Your job is to find out whether the disk agrees with it.

> [!question] Entry Prediction  
> A file named `X.pptx` sits in the Google Drive sync folder on a suspect's PC. Before reading on, write one sentence that says **what is proven** and one that says **what is not proven**.
>
> > [!check]- Answer & Why  
> > Proven: a file with that name existed in that folder at some point. Not proven: that it left the machine. A file can land in the folder by being *downloaded* from the cloud, or by being copied in and still waiting to upload. Folder presence records where bytes sit. It does not record where they travelled. You need a *record the sync client wrote about its own work*.

### Concrete-to-Abstract Model

**Concrete case 1: email.** The scenario script has the informant receive a greeting at 13:29, send a short confirmation ("Successfully secured.") at 14:44, and receive a reply at 15:14 (NIST scenario timeline). On disk, Outlook keeps this in a **PST file**: one local file holding folders (Inbox, Sent Items, Drafts, Outbox, Deleted Items) and messages. Attachments live *inside* the message objects. Extracting one means extracting from the PST, not finding a loose file. [nist](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)

**Concrete case 2: cloud sync.** On Windows 7, per a public Forensic Focus write-up, the Google Drive client keeps two SQLite databases, a small `sync_config.db` holding the account and sync-folder location, and a larger `snapshot.db` holding per-file entries with Unix-epoch times, names, a numeric file type and an MD5 value. [forensicfocus](https://www.forensicfocus.com/articles/what-are-gdocs-google-drive-data-part-2/)

**Structural diagram:**

```mermaid
flowchart LR
  A["File in sync folder (on disk)"] --> B["local_entry row: client saw it locally"]
  B --> C["mapping row: client linked it to a server ID"]
  C --> D["cloud_entry row: client's copy of the server's record"]
  D -.-> E["Server (NOT on this disk)"]
  A -. "MD5 of file vs checksum column" .-> D
```

**Which layer answers which question:**

| Layer | Artifact | Can show | Cannot show |
| --- | --- | --- | --- |
| Present | file in folder, `local_entry` | bytes sat locally | any transfer |
| Queued | `local_entry` with no linked `cloud_entry` [Inference] | client saw it, had not reconciled | that it never uploaded later |
| Uploaded | linked `cloud_entry` with matching checksum | client believes server holds same bytes | server acceptance or who else can read it |
| Server truth | server logs | all of the above | not on this disk |

**Invariant:** *A client-side row is a witness to the client's belief. Hashes tie a belief to specific bytes, and only server-side data confirms what the server holds.*

### Worked -> Faded Practice + Misconception Repair

**Step 0: locate and copy the evidence (timebox 25 min).**

Base image: Kali rolling. Packages: `sleuthkit`, `readpst`, `sqlite3`, `ewf-tools` (apt). Record the versions in your notebook.

```bash
mmls -V; readpst -V; sqlite3 --version
mmls cfreds_2015_data_leakage_pc.E01
fls -r -o <START_SECTOR> cfreds_2015_data_leakage_pc.E01 | grep -i -E '\.pst$|snapshot\.db|sync_config\.db|sync_log'
```

Observed output: **[RECORD YOURS]**. Expect one line per hit, each with an MFT entry number.

- **Decision:** `mmls` first, because the sector offset is the cheapest discriminating fact. Then `fls` with a filename filter, because a full listing is too long to eyeball.
- **Rejected:** mounting the image read-write (it changes evidence), and browsing the Windows profile by hand (slow and easy to miss files).
- **Fallback:** if TSK cannot open the E01, use `ewfmount` and point TSK at `ewf1`.

Copy a hit out with `icat -o <START_SECTOR> <image> <MFT_ENTRY> > ./work/<name>`. Run `sha256sum` before and after any step that touches the copy.

**Worked example A: the email claim.**

*Claim (one testable sentence):* "On 2015-03-23 at 14:44 host-local, the informant's Outlook sent a message to `spy.conspirator@nist.gov` reading 'Successfully secured.'"

```bash
readpst -V && readpst -h | head -40    # confirm flags on YOUR version first
readpst -r -D -S -o ./out ./work/<mailbox>.pst
grep -r -l "Successfully secured" ./out
```

Observed output: **[RECORD YOURS]**.

1. **Recognition trigger:** the grep hit gives you a path. The *folder directory name in that path* is the first artifact, because Sent Items, Drafts and Outbox mean different things.
2. **Support:** the message sits in Sent Items with the right sender, recipient and date.
3. **Falsifiers, checked in order:** the hit is in Drafts or Outbox, the date disagrees, or no copy exists in the recipient's reply chain.
4. **Time conversion:** a third-party walkthrough reports the host viewer showing times in UTC-4. [Unverified until you read `ActiveTimeBias` in the SYSTEM hive.] If so, 14:44 local is 18:44 UTC. Confirm how `readpst` renders the `Date:` header on your run [Unverified], then compare in UTC. [tistory](https://holywaterkim.tistory.com/?page=8)
5. **Delivery corroboration:** the 15:14 reply in the Inbox is *indirect* evidence the message arrived. That is inference, not observation.

**Worked example B: the cloud claim (faded).** Fill the blanks *before* opening the answer.

*Claim:* "File F was uploaded to the personal Drive." F is a name from the scenario script, for example `space_and_earth.mp4`.

```bash
cp snapshot.db* ./work/                          # file AND any -wal / -journal sidecars
sqlite3 -readonly ./work/snapshot.db ".tables"
sqlite3 -readonly ./work/snapshot.db ".schema cloud_entry"
```

Observed output: **[RECORD YOURS]**. Use the column names printed here, not the ones in this unit.

> [!question] Faded step  
> (1) Which command gives F's MD5 from the image without extracting to the sync folder? (2) Which comparison turns "a row exists" into "a row for *these bytes* exists"? (3) If the row is present but the file is gone, what is the status?
>
> > [!check]- Answer & Why  
> > (1) `icat -o <START_SECTOR> <image> <MFT_ENTRY> | md5sum`. Streaming avoids creating a new file in an investigator-controlled folder.  
> > (2) Compare that MD5 with the checksum column of `cloud_entry`, ignoring hex case. A name match alone can be a coincidence, and a hash match ties the row to content.  
> > (3) The row means the client once believed the server held it. The write-up above notes local deletions are only reflected in the database after the app next runs and syncs. So record "uploaded (inferred)" and note what the missing local file does *not* prove. [forensicfocus](https://www.forensicfocus.com/articles/what-are-gdocs-google-drive-data-part-2/)

**Misconception repair:**

| Belief | Why it fails | Artifact that kills it |
| --- | --- | --- |
| "File in sync folder = uploaded" | the same folder receives *downloads* and not-yet-synced copies | file present, but no linked `cloud_entry` |
| "Sent Items entry = delivered" | Sent Items is the local copy written at send time | the message sits in Outbox or Drafts, or has no corroborating reply |

**Failed path (named):** "Sent Items entry means delivered." It dies when a message in Outbox or Drafts has no delivery evidence. Check whether *this image* has such a case. If every message is in Sent Items, record "not falsified here" and do not claim it was refuted here.

**Stop and re-triage if (any):**

- No PST after 10 minutes of `fls` across all partitions. Record an absence with the scope searched, then pivot to webmail in browser artifacts (ch05.it01).
- `snapshot.db` is absent from the live tree. The case write-up says the shadow-copy view showed it flagged deleted, with an older copy recoverable that way, which is out of scope for this unit. Record "absent in allocated tree, searched X" and do not conclude "no uploads". [tistory](https://holywaterkim.tistory.com/?page=8)
- Printed schema differs from this unit: stop and rely only on `.schema`.
- Queue state is ambiguous: log it as **unsupported** and move on.

**Ledger (fill your own rows):**

| Claim | Supporting artifact | Falsifying artifact | Status | Scope |
| --- | --- | --- | --- | --- |
| Message sent 14:44 | Sent Items copy | Drafts/Outbox copy, date mismatch | observed / inferred | which PST, which folders |
| F uploaded | linked `cloud_entry`, MD5 match | no link, MD5 mismatch | inferred | which db copy |
| Server holds F now | none on disk | none on disk | unsupported | needs server data |

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In two sentences, explain why a hash match between a local file and a `cloud_entry` row is stronger evidence than a filename match, yet still not proof that the server holds the file today.
>
> > [!check]- Answer & Why  
> > A hash is computed from the bytes, so a match ties the row to the same *content*. A filename can be reused or renamed, so it ties nothing. The row is still only the client's last-known record of the server. Server-side deletion or changes after the last sync would not appear here, so the server's present state needs server data.

> [!question] Novel application (hypothetical, not from the image)  
> On a different PC you find: (a) an Outbox message with an attachment whose MD5 matches a file on the Desktop, (b) a `local_entry` row for a sync-folder file with no linked `cloud_entry`, and (c) no PST copy of any message to the same recipient in Sent Items. Give a status (observed / inferred / unsupported) for "the Desktop file was emailed" and "the sync-folder file was uploaded".
>
> > [!check]- Answer & Why  
> > Emailed: **unsupported**. An Outbox item is by definition a message not yet confirmed as sent, and nothing shows a send or delivery. Uploaded: **unsupported**, with "queued" as the best-supported inference. The client saw the file locally but never linked it. Both statements also need a scope ("in this PST and this database copy") so absence cannot be over-read.

### Retention Anchors

- **Primitives:** PST folder name; attachment inside message; `local_entry` / `mapping` / `cloud_entry` chain; file MD5 vs checksum column; observed / inferred / unsupported.
- **Causal edges:** sending writes a local copy → Sent Items proves *submission*, not *delivery*. Copying a file into the sync folder → creates a local record → upload is a later, separately recorded step.
- **Boundaries:** client rows never prove server state. Absence of a row proves nothing without a scope, since a deletion or sync can remove it. The scenario script is ground truth for the exercise, never evidence.
- **Spiral:** copy databases *with* sidecars (ch05.it01). Folder or file opens (ch04.it03) corroborate user *involvement*, not transfer. Every conclusion goes into the claim-support-falsifier ledger (ch00.it04).
- **Next:** ch05.it03, event logs and the USN change journal.
