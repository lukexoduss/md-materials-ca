## Event Logs and the USN Change Journal

### Advance Organizer

**Where you are.** Chapter 5, unit 21 of 38. You are on the exfiltration-channels leg of CTF 04. The question is "what did the user exfiltrate, and when". The job is a timeline where every line cites an artifact and every gap is labelled.

**Two refreshers.**

- *NTFS MFT record anatomy (ch02.it02):* every file has a numbered metadata record, the MFT entry, and that record carries a **sequence number** that increments each time the slot is reused.
- *Bodyfile and mactime (ch03.it02):* a timeline built from the four timestamps (Modified, Accessed, Changed, Born) of every file.

**The problem this unit solves.** A bodyfile shows only each file's *latest* state. If a file was created, renamed and deleted, the bodyfile cannot show that sequence. Two Windows sources can:

1. **The USN change journal** is an append-only list of file-level changes on one NTFS volume. "USN" stands for Update Sequence Number. Each entry (a *record*) says "this file, with this name, changed in this way, at this time."
2. **EVTX event logs** are Windows' event logs. Each *event* has a numeric **event ID**. Many security-relevant IDs are written only if an **audit policy** (a machine setting that says "record this kind of action") was switched on.

**Introduced here:** EVTX records and audit-dependent event IDs, USN reason flags, and journal capacity and wrap-around.

**The artifact.** This is the NIST CFReDS *Data Leakage Case*, a retired, public training image: a Windows 7 Ultimate SP1 virtual machine with a 20 GB NTFS disk. NIST publishes it as `cfreds_2015_data_leakage_pc.7z.001–.003` (about 5 GB compressed, about 21 GB as `cfreds_2015_data_leakage_pc.dd`) at `cfreds.nist.gov` (archive: `cfreds-archive.nist.gov/data_leakage_case/`). Verify the hashes against NIST's own hash file before you start.

> [!warning] Provenance of outputs in this unit  
> The authoring environment had no network access and no copy of the image, so **no tool output from the image is reproduced here**, and none is invented. Each command block ends with a **Record:** line. You paste your observed output into your ledger, and the decisions are written to hold whatever you observe. The USN decoder below was tested only on a hand-built two-record buffer (Python 3.12.3, Debian-based sandbox), not on real evidence.

---

> [!question] Entry Prediction  
> You decode the journal for a volume and search it for the filename of a file you know was copied onto the machine at 14:39 on 23 March 2015. **Zero records** match. Before reading on, write one sentence: what may you conclude, and what *single number* would you need to look at first to decide?

> [!check]- Answer & Why  
> You may conclude nothing yet. The number to check is the **timestamp of the journal's first surviving record**.
>
> The journal has a maximum size. When it fills, Windows discards the oldest history. If the first surviving record is *later* than 14:39, the journal has no memory of that moment, so "no records" is silence, not evidence of absence. Only if the first record is *earlier* than 14:39 does "no records" mean "the journal was watching and saw nothing."

---

### Concrete-to-Abstract Model

**Concrete: a notebook with a fixed number of pages.** Every file change on the volume gets one line. When the notebook is full, the oldest pages are torn out to make room. Someone who opens it later sees only the pages that survive. A search that finds no mention of an event proves absence only if the surviving pages span the event's date.

**Representational: what one record holds.** Each record in the stream `$UsnJrnl:$J` (a named data stream, hidden inside the NTFS system folder `$Extend`) is a fixed 60-byte header plus the filename. You met struct layouts in the hexdump unit, and this is another one:

| Field | Size | What it gives you |
| --- | --- | --- |
| RecordLength | 4 | How far to jump to the next record |
| Major/MinorVersion | 2+2 | Record format. Windows 7 writes V2, which the decoder below handles. If you see another major version, stop and re-triage. |
| FileReferenceNumber | 8 | Low 48 bits are the MFT entry number and high 16 bits are the **sequence number** (the MFT fields from ch02.it02) |
| ParentFileReferenceNumber | 8 | Same encoding, pointing at the containing folder |
| Usn | 8 | The record's byte position in the stream |
| TimeStamp | 8 | Windows FILETIME in **UTC** (100 ns ticks since 1601) |
| Reason | 4 | A **bitmask**: one number whose binary digits are separate yes/no flags |
| FileName | variable | UTF-16LE name only, not the full path |

Reading a bitmask: `0x80000100` is `0x80000000` (CLOSE, the file handle was closed) plus `0x00000100` (FILE_CREATE). A single record can carry several flags.

| Flag | Value | Meaning |
| --- | --- | --- |
| FILE_CREATE | 0x100 | The file came into existence |
| FILE_DELETE | 0x200 | The file was deleted |
| RENAME_OLD_NAME / RENAME_NEW_NAME | 0x1000 / 0x2000 | A rename or move, logged as a before/after pair |
| DATA_EXTEND / DATA_OVERWRITE | 0x2 / 0x1 | Content was written |
| CLOSE | 0x80000000 | The change is finished and the handle closed |

**Structural diagram: why the beginning is empty.**

```mermaid
flowchart LR
  A["Zeroed region. Old records discarded. Byte positions 0 to F-1"] --> B["First surviving record. USN = F. Time = T_first"]
  B --> C["Live records. Later times"]
  C --> D["Newest record. Time = T_last"]
  D --> E["Next change is appended here"]
  A -. "history before T_first is gone" .-> B
```

Because a record's USN is its byte position, a large first USN means a lot of history was already thrown away.

**Invariant.**

> The journal can testify only about times **at or after its first surviving record**. Inside that span, a missing record is evidence. Before it, a missing record is silence.

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: bracketing file creation in the `S data` folder

**Setup (not in the timebox).** Install the tools and fetch the image. The image is about 21 GB once extracted, so check your free disk space.

```bash
# Base image: Kali rolling.  Packages: sleuthkit, p7zip-full
sudo apt install -y sleuthkit p7zip-full
fls -V                        # Record: the Sleuth Kit version string
7z x cfreds_2015_data_leakage_pc.7z.001
sha256sum cfreds_2015_data_leakage_pc.dd | tee image.sha256
# Record: your SHA-256. Write the hash before analysis, so you can show the image never changed.
```

**The claim, as one testable sentence.** "Files were created in a folder named `S data` on the user's Desktop during the 14:30–15:00 window on 23 March 2015."

- *Supports:* USN `FILE_CREATE` records whose parent resolves to that folder.
- *Falsifies:* a journal that spans the whole window but holds no such record.
- *Scope check:* NIST's scenario describes copying "confidential files" into `Desktop\S data` at 14:39. That is the seeded story and counts as a grading key, not as evidence. Its clock zone is unstated, so read the zone from the image (step 4).

**Timebox: 75 minutes for a novice.** Budget about 10 / 5 / 10 / 20 / 20 / 10 minutes across steps 1–6.

**Step 1 — Find the partition (10 min).**  
*Trigger:* you need the NTFS volume's start sector. *Rejected:* mounting the image. The Sleuth Kit reads the file directly with `-o <sector>`, so nothing is mounted and nothing can be written.

```bash
mmls cfreds_2015_data_leakage_pc.dd
# Record: the start sector of the large NTFS partition. Call it $OFF below.
```

**Step 2 — Look for the journal in the cheapest place (5 min).**  
*Trigger:* NTFS keeps system files in `$Extend`, which conventionally sits at MFT entry 11. *Rejected:* `fls -r` over the whole disk (slow), and carving for record signatures (the metadata route is cheaper, per the chapter-3 recovery contrast).

```bash
fls -o $OFF cfreds_2015_data_leakage_pc.dd 11
# Record: the lines for $UsnJrnl:$J and $UsnJrnl:$Max, and their inode triplets (e.g. NNN-128-N).
```

Decision. If `$UsnJrnl:$J` is absent from `$Extend`, record a **scoped absence**: "No `$UsnJrnl:$J` in `$Extend` of partition at $OFF as listed by `fls`." Then stop this path. That is a finding, and the journal was never an option. [Inference] A Windows 7 system volume normally has a journal. Confirm it by listing, not by assuming.

**Step 3 — Extract the journal and read its size limit (10 min).**

```bash
icat -o $OFF cfreds_2015_data_leakage_pc.dd <J-inode>   > J.bin
icat -o $OFF cfreds_2015_data_leakage_pc.dd <Max-inode> > Max.bin
sha256sum J.bin Max.bin | tee J.sha256
python3 -c "import struct;print(struct.unpack('<QQ',open('Max.bin','rb').read(16)))"
# Record: file size of J.bin, and the two numbers (maximum size in bytes, allocation delta).
```

*Why:* `$Max` is the machine's own statement that the journal is capped. It is the direct refutation of "the journal is unbounded." `J.bin` is mostly zeros at the front, because the discarded history is a sparse region.

**Step 4 — Decode, then gate on the first record (20 min).**

```python
#!/usr/bin/env python3
# usn_v2.py — stdlib only. Base: Kali rolling, python3 (record `python3 --version`).
import re, struct, sys, datetime
FLAGS = {0x1:"DATA_OVERWRITE",0x2:"DATA_EXTEND",0x4:"DATA_TRUNCATION",
 0x100:"FILE_CREATE",0x200:"FILE_DELETE",0x1000:"RENAME_OLD_NAME",
 0x2000:"RENAME_NEW_NAME",0x8000:"BASIC_INFO_CHANGE",0x80000000:"CLOSE"}
EPOCH = datetime.datetime(1601, 1, 1)
NONZERO = re.compile(rb"[^\x00]")
HDR = struct.Struct("<IHHQQQQIIIIHH")            # 60-byte header

def records(buf):
    pos = 0
    while True:
        m = NONZERO.search(buf, pos)              # skip the zeroed region quickly
        if not m: return
        pos = m.start() & ~7                      # records are 8-byte aligned
        if pos + HDR.size > len(buf): return
        (rlen,maj,mnr,ref,pref,usn,ts,reason,src,sid,attr,nlen,noff) = HDR.unpack_from(buf,pos)
        if maj != 2 or rlen < HDR.size or rlen > 0x10000 or pos+rlen > len(buf):
            pos += 8; continue                    # implausible: resync
        name = buf[pos+noff:pos+noff+nlen].decode("utf-16le","replace")
        yield (usn, EPOCH + datetime.timedelta(microseconds=ts//10),
               ref & 0xFFFFFFFFFFFF, ref >> 48, pref & 0xFFFFFFFFFFFF, reason, name)
        pos += (rlen + 7) & ~7

if __name__ == "__main__":
    buf = open(sys.argv[1], "rb").read(); first = last = None; n = 0
    print("usn\tutc\tmft\tseq\tparent\treasons\tname")
    for r in records(buf):
        first = first or r; last = r; n += 1
        rs = "|".join(v for k, v in FLAGS.items() if r[5] & k) or hex(r[5])
        print(f"{r[0]}\t{r[1]:%Y-%m-%d %H:%M:%S}\t{r[2]}\t{r[3]}\t{r[4]}\t{rs}\t{r[6]}")
    print(f"# records={n} first_usn={first and first[0]} first_utc={first and first[1]} "
          f"last_utc={last and last[1]}", file=sys.stderr)
```

```bash
python3 usn_v2.py J.bin > usn.tsv 2> usn.summary ; cat usn.summary
# Record: records, first_usn, first_utc, last_utc.  If "no records", check the version bytes (maj != 2 is skipped).
```

*Convert the window to UTC.* The journal is UTC, but NIST's story times are wall-clock. Read `ActiveTimeBias` under `TimeZoneInformation` in the SYSTEM hive (hive extraction is established from the registry units) and write the offset as a number. Clock skew is a bounded error: note its bound next to it.

**The gate.**

```mermaid
flowchart TD
  G{"first_utc earlier than window start in UTC?"}
  G -- "yes" --> Y["Span covers the window. Absence of FILE_CREATE is evidence. Go to step 5"]
  G -- "no" --> N["STOP. Journal wrapped. Write a scoped absence. Re-triage to MFT SI/FN, LNK, Jump Lists, ShellBags"]
```

**Stop and re-triage if** `first_utc` is later than your window start. Do not keep searching a journal that cannot answer.

**Step 5 — Pivot on the window and resolve the folder (20 min).**

```bash
awk -F'\t' '$2>=''<window-start-UTC>'' && $2<="<window-end-UTC>"' usn.tsv | grep FILE_CREATE
# Record: the matching rows (usn, utc, mft, seq, parent, name).
ffind -o $OFF cfreds_2015_data_leakage_pc.dd <parent-mft>     # which path owns that folder entry?
istat -o $OFF cfreds_2015_data_leakage_pc.dd <mft>            # current sequence number of the file's slot
# Record: the path ffind prints and the "Sequence" line from istat.
```

*Why check the sequence:* if the journal's `seq` differs from the MFT's current `seq`, the slot was reused. The journal record describes an earlier occupant that was deleted, and your file is not the one in the MFT now.

**Step 6 — Add EVTX context only if auditing was on (10 min).**  
*Trigger:* you need who or what was running. *Rejected:* assuming process-start events exist. Logon and process events in the Security log depend on audit policy.

```bash
# Base: Kali rolling. python-evtx from PyPI inside a venv (Kali blocks system-wide pip).
python3 -m venv ev && . ev/bin/activate && pip install python-evtx && pip show python-evtx
ifind -n Windows/System32/winevt/Logs/Security.evtx -o $OFF cfreds_2015_data_leakage_pc.dd
icat -o $OFF cfreds_2015_data_leakage_pc.dd <Security-inode> > Security.evtx
evtx_dump.py Security.evtx > sec.xml
grep -oE '<EventID[^>]*>[0-9]+' sec.xml | sed 's/.*>//' | sort | uniq -c | sort -rn
grep -o 'SystemTime="[^"]*"' sec.xml | sed -n '1p;$p'
# Record: python-evtx version, the ID histogram, and the first and last SystemTime (UTC).
```

*How to read the result.* Event ID 4688 (a process was created) appears only if "Audit Process Creation" was enabled. If the Security log has many events but no 4688, the observed fact is "no 4688 events in this log." The explanation "auditing was off" is [Inference] until you read the policy or find a second artifact. The log is also a fixed-size store, so its own first and last times bound what it can say. Prefetch run times (established) falsify any "nothing ran" reading.

#### The failed path, named

**Wrong hypothesis:** "Nothing in the journal means no such file operation took place."  
**What kills it:** `first_utc` later than the event time (the gate above). The journal wrapped, and the missing records were discarded.  
**Misconception corrected:** the USN journal is not unbounded.

**Second wrong hypothesis:** "Windows logs every process start by default, so a missing 4688 means nothing ran." **What kills it:** the event-ID histogram shows no 4688 while Prefetch shows the program running. The process ran. The logging was not on.

#### Faded step

> [!question]  
> **Constructed exercise (not from the image).** The decoder prints these three rows for one file, with the folder `S data` resolved as MFT entry 55 and a folder named `Downloads` resolved as entry 40:
>
> 
>
```
mft  seq  parent  reasons                    name
700  2    40      RENAME_OLD_NAME            plan.docx
700  2    55      RENAME_NEW_NAME            plan.docx
700  2    55      RENAME_NEW_NAME|CLOSE      plan.docx
```
>
> (a) State the claim these rows support, as one sentence. (b) Name one thing they cannot support.

> [!check]- Answer & Why  
> (a) *Claim:* a file was moved or renamed on this volume from `Downloads` into `S data`. The same MFT entry and sequence on all three rows show it is one file. The parent changes between the old-name and new-name rows, and no FILE_CREATE appears, so this is a move on the same volume and not a copy. **Status: observed** for the records, **inferred** for the "move" reading.  
> (b) The rows cannot support *who* did it, or that the file *left* the machine. The journal records changes on this volume and never reads, so copying data *out* to a USB stick leaves no trace on this journal. A FAT-formatted stick has no journal at all.

---

### Exit Check (Production & Transfer)

> [!question]  
> **Part A (causal).** In your own words, explain why a first USN of 0 and a first USN of several billion lead to different conclusions about "no FILE_DELETE record found." Use the idea of what the first USN tells you about discarded history.

> [!check]- Answer & Why  
> A record's USN is its byte position in the stream. A first USN of 0 means no history has ever been discarded, so the journal spans everything since it was created, and a missing delete record is real evidence. A first USN of several billion means that many bytes of earlier history were discarded, and the oldest surviving record's timestamp is the earliest moment the journal can speak about. Anything older is unanswerable, so "no FILE_DELETE" is silence and not evidence.

> [!question]  
> **Part B (transfer).** **Constructed exercise (not tool output).** A different NTFS image yields `first_usn = 6,100,000,000` and `first_utc = 2015-03-25 07:00:00`. The Security log has 40,000 events but no event ID 4688. You are asked: "Did the user delete `plan.xlsx` on 2015-03-23, and did they run a compression tool?" Write two ledger rows. Each needs a claim, a supporting artifact, a falsifying artifact, a status, and the search scope.

> [!check]- Answer & Why  
> **Row 1:** *Claim:* `plan.xlsx` was deleted on 2015-03-23. *Support:* none in the journal. *Falsifier:* a journal span covering 03-23 with no FILE_DELETE, which is **unavailable**, because the journal begins 03-25 07:00. *Status:* **unsupported**. *Scoped absence:* "No FILE_DELETE for `plan.xlsx` in `$UsnJrnl:$J` from 2015-03-25 07:00 UTC onward." Re-triage to the MFT (allocated flag, sequence number, SI/FN timestamps) and the bodyfile.  
> **Row 2:** *Claim:* a compression tool was run. *Support:* none yet. *Falsifier:* Prefetch showing no matching run, which has not been checked. *Status:* **unsupported**, not "no". "No 4688" in a log that has 40,000 other events shows only that the event was not recorded. [Inference] auditing for process creation was off. Check Prefetch run counts and ShimCache before writing a verdict.

---

### Retention Anchors

- **Core primitives.**
  - USN record = file identity (MFT entry + sequence) + parent + UTC time + reason bitmask + name.
  - Rename = an OLD/NEW pair.
  - Journal = bounded stream whose USN is a byte position.
  - EVTX event = numeric ID plus UTC time, where many IDs exist only if an audit policy was on.
- **Causal edges.**
  - Full journal → oldest history discarded → first record's time becomes the earliest time the journal can speak about.
  - Audit policy off → no event written → a missing event describes the policy, not the action.
  - Sequence mismatch → slot was reused → the record belongs to a different file.
- **Boundary conditions.**
  - The journal records changes on its own volume, never reads, and has no record of copies out to removable media.
  - Windows 7 writes V2 records, and other versions need a different decoder.
  - The journal is UTC, so convert local-time stories with a measured offset and its error bound.
- **Ledger row template (spiral to ch00.it04).** Claim (one sentence) | Supporting artifact | Falsifying artifact | Status: observed / inferred / unsupported | Search scope.
- **Stop and re-triage if:** the first record postdates the window, `$UsnJrnl:$J` is missing, or the record major version is not 2. Next unit: ch05.it04.
