## NTFS MFT Record Anatomy

### Advance Organizer

**Where you are.** Chapter 2 is about how a filesystem turns *names* into *metadata* into *content*. The previous unit (ch02.it01) taught the two-step lookup: a **directory entry** holds a name and a pointer, and the pointer leads to a **metadata record** that describes the file and says where its data is. This unit opens up that metadata record for NTFS, the Windows filesystem. NTFS keeps these records in one big table called the **MFT** (Master File Table).

**Prerequisites in one line each.**

- *Directory entry vs metadata record:* the name lives in one place, the facts about the file live in another, and a number links them.
- *Hexdump reading and struct layout:* you can read bytes at known offsets, decode little-endian integers (low byte first), and turn a spec table into field values.

**The problem this unit solves.** Your end goal is a defensible timeline of what a user did. Every row of that timeline will cite a metadata record. If you cannot read one by hand, you cannot tell a parser bug from real evidence, and you cannot tell whether a record number still refers to the file you think it does.

**What you will be able to do.** Decode one MFT record from hex. Name its attributes. Say whether its data is **resident** (stored inside the record) or **non-resident** (stored elsewhere on disk). Say whether a reference to it is current or stale.

> [!warning] Provenance and lab honesty  
> The real artifact is the NIST CFReDS **Data Leakage Case** image. I could not run `istat`, `icat` or the parsers against it while writing this, so I have not invented any observed output from it. The decode drill below uses a **synthetic specimen** built from the documented NTFS field offsets, labeled as such everywhere it appears. The lab section tells you exactly what to capture from the real image and where to record it. Treat the exact CFReDS download name and hash as **[Unverified]** and check them against the NIST page.

> [!question] Entry Prediction  
> NTFS has a table with one record per file. Suppose a record slot is later given to a brand-new file. A log line elsewhere still says "see record 43". Predict: what, if anything, inside record 43 could tell you the log line is out of date?
>
> **Commit to a guess before opening the answer.**

> [!check]- Answer & Why  
> The record carries a small counter called the **sequence number**, which goes up each time the slot is handed to a new file. A reference that stores the old counter value alongside "43" no longer matches. Without a counter, "record 43" would be an address with no way to tell which file lived there. This is the idea behind the failed path later in the unit.

---

### Concrete-to-Abstract Model

#### Concrete: one record is a 1024-byte block with a fixed shape

On almost all NTFS volumes, each MFT record is **1024 bytes**. Verify this on your image; it comes from the volume's boot sector, and the record size is not guaranteed. If the MFT file is extracted whole, record $N$ starts at byte offset $N \times 1024$.

Every record has the same shape: a short header, then a run of **attributes** (labeled chunks of information about the file), then an end marker.

```mermaid
flowchart TB
  subgraph REC["One MFT record (1024 bytes)"]
    H["Header: 'FILE', fixup array, sequence number, flags, offset to first attribute"]
    A1["Attribute 0x10 $STANDARD_INFORMATION (always resident)"]
    A2["Attribute 0x30 $FILE_NAME (always resident)"]
    A3["Attribute 0x80 $DATA (resident OR non-resident)"]
    E["End marker FF FF FF FF"]
    H --> A1 --> A2 --> A3 --> E
  end
  A3 -- "resident flag = 0x00" --> R["file bytes sit INSIDE this record"]
  A3 -- "non-resident flag = 0x01" --> N["record holds a map to clusters elsewhere on disk"]
```

The word "attribute list" in this unit means this plain sequence of attributes inside one record. It does not refer to the separate attribute called `$ATTRIBUTE_LIST`, which is for files too big for one record.

#### Representational: the header fields you must know

All integers are little-endian.

| Offset | Size | Field | Why you care |
| --- | --- | --- | --- |
| 0x00 | 4 | Signature `FILE` (46 49 4C 45) | First validity check. Anything else means stop (see timebox). |
| 0x04 | 2 | Offset to fixup array | Where to find the repair bytes (next section). |
| 0x06 | 2 | Fixup array entry count | 3 for a 1024-byte record: 1 check value + 2 sectors. |
| 0x10 | 2 | **Sequence number** | Reuse counter. |
| 0x12 | 2 | Hard link count | How many names point here. |
| 0x14 | 2 | Offset to first attribute | Where decoding continues. |
| 0x16 | 2 | Flags: `0x01` in use, `0x02` directory | The allocated/unallocated flag you already know. |
| 0x18 | 4 | Bytes used in record |  |
| 0x1C | 4 | Bytes allocated (1024) |  |
| 0x2C | 4 | This record's own number | Present on NTFS 3.1 and later. |

---

#### The fixup trick (read this before trusting any hex)

NTFS protects against half-written records. On disk, the **last two bytes of every 512-byte sector** inside the record are overwritten with a shared check value (the first entry of the fixup array). The real bytes are parked in the array. A parser must put them back.

If you read the raw hex at offsets `0x1FE` and `0x3FE` and skip this, you will decode garbage there. If the two bytes at `0x1FE` or `0x3FE` do **not** equal the check value, the record is torn or damaged. Stop.

#### Attribute header, then the two attribute families

Every attribute starts with the same 16 bytes:

| Off | Size | Field |
| --- | --- | --- |
| 0x00 | 4 | Type (0x10, 0x30, 0x80, … 0xFFFFFFFF = end) |
| 0x04 | 4 | Total length of this attribute |
| 0x08 | 1 | **Non-resident flag** (0 = resident, 1 = non-resident) |
| 0x09 | 1 | Name length (0 for unnamed) |
| 0x0A | 2 | Name offset |
| 0x0C | 2 | Flags |
| 0x0E | 2 | Attribute ID |

For a **resident** attribute, the next fields are content size (4 bytes at 0x10) and content offset (2 bytes at 0x14). For a **non-resident** one, the header instead carries cluster-range and size fields, plus a compact map of where the data sits on disk.

**$STANDARD_INFORMATION (0x10)** holds the file's flags, four timestamps, and owner and security identifiers. **$FILE_NAME (0x30)** holds the *parent directory's file reference*, the name in UTF-16LE, a namespace byte, and its own copy of four timestamps. What those timestamps mean and how they relate is a later unit's job. Here you only need to know *which attribute you are looking at*.

> [!tip] Spiral link: time as data (ch00.it02)  
> Timestamps in both attributes are 8-byte **FILETIME** values: 100 ns ticks since 1601-01-01 UTC. Drill: bytes `00 80 3E D5 DE B1 9D 01` read little-endian are `0x019DB1DED53E8000` = 116,444,736,000,000,000 ticks = 11,644,473,600 s, which is exactly 1970-01-01 00:00:00 UTC. That is the Unix epoch expressed as FILETIME, a handy sanity value when a timestamp field looks wrong.

#### Abstract: the invariant

> **A file reference is 8 bytes: a 6-byte record number plus a 2-byte sequence number. It names a file only if the number *and* the sequence both match the record as it stands now.** The record number alone names a *slot*. The (number, sequence) pair names a *file occupying the slot at one time*.

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: decode a synthetic specimen by hand

> [!note] Synthetic specimen  
> The bytes below are **constructed from the spec offsets for practice**. They are not output from the CFReDS image or any tool. Field values (record 43, sequence 3) are chosen to make the arithmetic visible.

```
0x00: 46 49 4C 45 30 00 03 00 12 34 56 00 00 00 00 00
0x10: 03 00 01 00 38 00 01 00 50 01 00 00 00 04 00 00
0x20: 00 00 00 00 00 00 00 00 04 00 00 00 2B 00 00 00
0x30: 5A 00 00 00 00 00 00 00 10 00 00 00 60 00 00 00
0x40: 00 00 18 00 00 00 00 00 48 00 00 00 18 00 00 00
```

**Step 1: signature (0x00).** `46 49 4C 45` is ASCII `FILE`. *Why first:* it is the cheapest check that you are looking at a record at all. It passes, so continue.

**Step 2: fixups (0x04, 0x06).** `30 00` → offset `0x0030`; `03 00` → 3 entries. *Why:* the array is at 0x30, so the check value is the two bytes there, `5A 00`. In a real record you would now confirm that bytes at `0x1FE` and `0x3FE` equal `5A 00` and swap in the saved bytes (this specimen shows only the first 0x50 bytes, so that step is deferred to the real image).

**Step 3: sequence and link count (0x10, 0x12).** `03 00` → sequence **3**; `01 00` → **1** link.

**Step 4: first attribute offset (0x14).** `38 00` → `0x38`. *Why this matters:* this is not hard-coded. You always read it from here. The fixup array occupies 0x30 to 0x35 and padding fills to 0x38, which agrees.

**Step 5: flags (0x16).** `01 00` → bit `0x01` set: in use, not a directory.

**Step 6: used size and allocated size (0x18, 0x1C).** `50 01 00 00` → 0x150 = 336 bytes used; `00 04 00 00` → 0x400 = 1024 allocated. Used ≤ allocated, consistent.

**Step 7: own record number (0x2C).** `2B 00 00 00` → 0x2B = **43**.

**Step 8: first attribute header (0x38).** `10 00 00 00` → type 0x10, `$STANDARD_INFORMATION`. `60 00 00 00` → length 0x60 = 96, so the next attribute begins at `0x38 + 0x60 = 0x98`. Byte `0x40` is `00` → **resident**. Content size `48 00 00 00` = 72 bytes, content offset `18 00` = 0x18.

**Result: one-sentence claim.** "Record 43 is an in-use, non-directory record at sequence 3, whose first attribute is a resident `$STANDARD_INFORMATION` of 72 content bytes."

- *Supporting artifacts:* bytes at 0x00, 0x10, 0x16, 0x2C, 0x38.
- *Falsifying artifact:* a fixup mismatch at `0x1FE`/`0x3FE` in the real record would mean the whole decode is untrustworthy.
- *Status:* **observed** (about the specimen only).

---

#### Faded step: resident or not?

Here is the start of a `$DATA` attribute, also synthetic. You do the decode.

```
80 00 00 00 28 00 00 00 00 00 18 00 00 00 03 00
0C 00 00 00 18 00 00 00
```

> [!question] Faded step  
> (a) What attribute type is this? (b) Is the data resident or non-resident, and which byte tells you? (c) How many bytes of file content are stored, and where in the attribute do they begin? (d) A user says "that file is tiny, so it must live outside the MFT." Using only these bytes, can you refute that?

> [!check]- Answer & Why  
> (a) `80 00 00 00` → **0x80 = $DATA**.  
> (b) The flag is the byte at attribute offset 0x08: it is `00`, so **resident**.  
> (c) Content size at 0x10 is `0C 00 00 00` = **12 bytes**; content offset at 0x14 is `18 00` = **0x18**, so the 12 bytes begin 24 bytes into this attribute. Check: `0x18 + 12 = 36`, padded to the next 8-byte boundary = 40 = `0x28`, matching the length field. That consistency check is your parser-free proof that you split the fields correctly.  
> (d) Yes. The content is **inside the record**. No cluster on the data area holds it. For a small file, NTFS may store the bytes straight in the `$DATA` attribute, so "small files always live outside the MFT" is false. There is no fixed size cutoff; it depends on how much room is left in the 1024-byte record after the other attributes.

---

#### Failed path: "the record number identifies one file forever"

**Wrong hypothesis.** "A $FILE_NAME says its parent is record 43, so that directory is whatever record 43 is."

**Evidence that kills it.** A real example you can verify: the root directory is record **5**, and its own reference normally reads `05 00 00 00 00 00 05 00` (record 5, sequence 5). Now take a synthetic parent reference `2B 00 00 00 00 00 02 00`: record 43, sequence **2**. Our specimen record 43 has sequence **3** at 0x10. 2 ≠ 3, so the reference points at an **earlier occupant** of slot 43, not the file now there.

**Misconception corrected:** the number names a slot, not a file. Only (number, sequence) together pin down the occupant.

**What the evidence cannot support.** The mismatch says the reference is stale. It does *not* say who the earlier occupant was, what it contained, or when the slot changed hands. Those need other artifacts.

> [!question] Misconception check  
> Someone says: "The MFT record number of `report.docx` was 43 in 2024 and 43 today, so it's the same file." Name the one extra field you need, and what outcome would falsify the claim.

> [!check]- Answer & Why  
> You need the **sequence number** from both observations. If the sequence differs, record 43 held a different file at the two times and the claim is falsified. If the sequence matches, the claim is *supported* (not proven): matching sequence says the slot was not reassigned in between, which is the strongest this one field can say.

---

#### Lab: do it on the real image

**Environment.** Kali rolling. Packages: `sleuthkit` (provides `mmls`, `fsstat`, `istat`, `icat`), `xxd`. Free alternative parser: `analyzeMFT` (pip, install in a venv). MFTECmd is an optional free alternative but needs the .NET runtime; label it as such in your notes. Tool versions in Kali rolling change over time, so record what you get with `apt-cache policy sleuthkit` and `pip show analyzeMFT` instead of trusting a number from this page.

**Artifact.** NIST CFReDS Data Leakage Case, the PC image. Download from the NIST CFReDS site and check your copy's hash against the published hash before use **[Unverified: exact filename and hash, confirm on the NIST page]**. Treat the image as read-only (use a read-only attach, as you learned in earlier chapters).

```bash
# Kali rolling, sleuthkit from apt (record version: apt-cache policy sleuthkit)
mmls image.dd                         # find NTFS partition start sector, call it S
fsstat -o S image.dd | head -40       # confirm bytes per MFT record (expect 1024)
icat -o S image.dd 0 > MFT            # extract $MFT (record 0 is the MFT itself)
xxd -s $((43*1024)) -l 1024 MFT       # raw bytes of record 43 (choose any in-use record)
istat -o S image.dd 43                # tool's view of the same record
```

**Expected output shape (not observed by me; record yours):** `istat` prints an "MFT Entry Header Values" block containing `Entry:`, `Sequence:` and flags, then an "Attributes:" list with lines like `Type: $STANDARD_INFORMATION (16-0)`, `Type: $FILE_NAME (48-2)` and `Type: $DATA (128-3)`, each marked `Resident size:` or with cluster runs. Paste your own output in your lab log next to your hand decode. Choose the record that reads best for you, ideally one whose `$DATA` is resident.

Then decode the same record in Python (read-level; I have not run this script here, so test it on your extracted `MFT`):

```python
import struct
data = open("MFT", "rb").read()
N = 43
rec = bytearray(data[N*1024:(N+1)*1024])
assert rec[0:4] == b"FILE", "bad signature: re-triage"
usa_off, usa_cnt = struct.unpack_from("<HH", rec, 4)
usn = bytes(rec[usa_off:usa_off+2])
for i in range(1, usa_cnt):                      # undo the fixups sector by sector
    end = i*512 - 2
    assert bytes(rec[end:end+2]) == usn, f"fixup mismatch sector {i}: re-triage"
    rec[end:end+2] = rec[usa_off+2*i : usa_off+2*i+2]
seq, links, first, flags, used, alloc = struct.unpack_from("<HHHHII", rec, 0x10)
print("seq", seq, "links", links, "flags", hex(flags))
off = first
while struct.unpack_from("<I", rec, off)[0] != 0xFFFFFFFF:
    atype, alen, nonres = struct.unpack_from("<IIB", rec, off)
    print(hex(atype), alen, "non-resident" if nonres else "resident")
    off += alen
```

**Decision log (fill in).**

- *Triggering artifact:* a `istat` entry or reference whose sequence you need to check.
- *Chosen:* hand decode of one record before any parser, then compare against `istat` and analyzeMFT.
- *Rejected:* parser-only reading, because if a parser misreads a field or skips the fixups, you have no independent check and the error flows into your timeline unnoticed.

**Timebox: 75 minutes for a novice.** Setup and image attach 20; locate and extract the MFT 10; hand decode one record 25; cross-check with `istat` and a parser 20.

**Stop and re-triage if:** the signature at 0x00 is not `FILE` (zeroed slot, an error-marked record, or a record size that is not 1024), **or** the bytes at `0x1FE`/`0x3FE` do not equal the fixup check value. Do not decode further; check the record size with `fsstat` and try a different in-use record before spending more time.

---

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: causal explanation  
> In your own words, explain why NTFS keeps a sequence number in each MFT record, and why a (record number, sequence) pair is a better identifier than the record number alone. Then name one thing a sequence mismatch *proves* and one thing it does *not* prove.

> [!check]- Answer & Why  
> Record slots are reused for new files, so the number alone names a *position*. The sequence number counts how many times the slot has been assigned, which lets a stored reference be checked against the record as it is now. A mismatch **proves** the reference was created when the slot held an earlier occupant, so the current record is not the file it meant. It does **not** prove who the earlier occupant was, what it contained, or when the slot changed hands. Those claims are **unsupported** by this field and need other evidence.

> [!question] Exit Check 2: novel application  
> You are given a $FILE_NAME whose parent reference is `A2 01 00 00 00 00 07 00`. You extract record `0x1A2` and find at its offset 0x10 the bytes `09 00`, with flags at 0x16 of `03 00`. (a) Decode the reference. (b) Is the reference current? (c) Write one testable claim, naming its supporting artifact and a falsifying artifact. (d) Name one conclusion you must *not* draw.

> [!check]- Answer & Why  
> (a) Record number = `A2 01 00 00 00 00` little-endian = `0x1A2` = 418; sequence = `07 00` = **7**.  
> (b) Current record's sequence is `09 00` = **9**. 7 ≠ 9, so the reference is **stale**. (Flags `0x03` = in use + directory, so the slot now holds a directory, which says nothing about the earlier occupant.)  
> (c) *Claim:* "The directory the file's name referenced was an earlier occupant of record 418, not the directory now in that slot." *Supporting artifact:* the 7 vs 9 comparison. *Falsifying artifact:* an independent copy of the same reference in the same file showing sequence 9, or evidence that you decoded the wrong record or misread offset 0x10. A fixup failure on this record would also undermine it. *Status:* **observed** for the mismatch, **inferred** for "earlier occupant".  
> (d) You must not conclude what the old parent directory was named or where the file lived, because the current record 418 describes a different directory. Any claim about the original path is **unsupported** without further evidence.

---

### Retention Anchors

**Core primitives**

- MFT record: 1024 bytes (verify per volume), starts with `FILE`, then fixup array, header fields, attributes, end marker `FF FF FF FF`.
- Attributes seen here: `0x10` $STANDARD_INFORMATION, `0x30` $FILE_NAME, `0x80` $DATA. Each begins with type, length and a resident/non-resident byte.
- File reference: 6-byte record number + 2-byte sequence number.

**Causal edges**

- Slot reused → sequence incremented → old references no longer match.
- Fixups applied on write → you must undo them before decoding sector-end bytes.
- `$DATA` resident → file bytes live inside the record; `$DATA` non-resident → the record holds a map to the data elsewhere.

**Boundary conditions**

- No `FILE` signature, or fixup mismatch → stop and re-triage, do not decode on.
- "Resident" has no fixed size cutoff; it depends on free room in the record.
- A sequence mismatch shows staleness, not identity of the earlier occupant.
- Synthetic specimens in this unit are for decoding practice only; your lab log must hold the real image's observed output.

**Next:** ch02.it03 covers the ext4 counterpart: inodes, extents and the journal.
