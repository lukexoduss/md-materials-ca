## Chapter 2 Synthesis: Filesystem Internals: Names, Metadata, and Content

This sheet ties the four units together. The first two units gave you the chain (name, then record, then bytes) and how NTFS stores the record. Unit three showed the ext4 version, and unit four showed what survives deletion and how to recover it. Work the practice set without looking back at the unit notes first. The effort of retrieving is what makes the material stick.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    N["Directory entry: name + record number + in-use flag (fls)"]
    R["Metadata record: size + content locations + in-use flag (istat)"]
    B["Content bytes (icat)"]
    N -->|"record number"| R
    R -->|"content locations"| B

    R --> NT["NTFS MFT record: FILE signature, fixups, attributes 0x10 / 0x30 / 0x80, file reference = record number + sequence"]
    R --> EX["ext4 inode: extent header 0a f3 + 12-byte entries (logical start, length, 48-bit physical start)"]

    NT --> RES["$DATA resident: bytes live inside the record"]
    NT --> NRES["$DATA non-resident: record holds a map to clusters"]
    RES --> B
    NRES --> B
    EX --> B

    DEL["Deletion"]
    DEL -->|"NTFS: allocated flag cleared"| NTKEEP["Record and clusters survive until reuse"]
    DEL -->|"ext4 last link gone: size, links, extents cleared, dtime set, blocks freed"| EXBARE["Bare inode, data bytes remain until reallocated"]
    NTKEEP --> MREC["Metadata recovery: record, cluster list, bytes"]
    EXBARE --> NOLINK["No inode-to-block link left in the inode"]

    JRN["jbd2 journal: descriptor, block images, commit"]
    JRN -->|"older metadata block image may persist"| OLD["Older copy of inode block may still hold the extents"]
    OLD -->|"only until the ring is overwritten"| NOLINK
    OLD --> MREC
    NOLINK --> CARVE["Signature carving: bytes to guessed file, no name, no times"]

    REUSE["Reuse of clusters, blocks or MFT slots"]
    REUSE -->|"slot reused: sequence incremented"| STALE["Old file references no longer match (staleness, not identity)"]
    REUSE -->|"clusters reused"| MIX["Hash mismatch, mixed bytes, check realloc"]
    MIX --> MREC
    MREC --> CLAIM["Claims: observed / inferred / unsupported"]
    CARVE --> CLAIM
    STALE --> CLAIM
    CLAIM --> ABS["Scoped absence: not found + where + how + what was not covered"]
    CLAIM --> NEXT["Timestamps are recorded values until ch03.it01 (MACB)"]
```

**How to read the map.** The top three boxes are the chain from the first unit. Every other box is a way one hop can change while the others stay put. Deletion and reuse are the two events that break the chain at different places, and the claims box at the bottom is where your report has to stay honest about which hop you actually saw.

### Side-by-Side Discrimination Table

| Pair | Use A when | Use B when | Failure mode if confused |
| --- | --- | --- | --- |
| **Directory entry vs metadata record** | A: you need names and the record number each name points to (`fls`). | B: you need size, content locations, or the in-use flag of one record (`istat`). | Treating a name as the file. The name is only the first hop. A surviving name does not prove the record or the content is intact, and a missing name does not prove the record is gone. |
| **`fls` vs `istat` vs `icat`** | `fls` to list names. `istat` to read one record. | `icat` to follow a record to bytes, after `istat` has told you what to expect. | Running `icat` first and trusting whatever comes out. Check size and header against what `istat` printed. |
| **NTFS deletion vs ext4 deletion (last link gone)** | NTFS: the allocated flag is cleared, so the record and its cluster list survive until reuse. This gives you metadata recovery. | ext4: the kernel clears size, links, and extent entries, sets `dtime`, and frees the blocks. Expect a bare inode. The bytes remain but nothing in the inode ties them to the file. | Expecting the cluster list from an ext4 inode, or expecting a bare record from a freshly deleted NTFS file. The two filesystems differ, so test per filesystem and kernel. |
| **Resident vs non-resident `$DATA`** | Resident: the file's bytes are inside the MFT record, so there is no separate cluster run to chase. | Non-resident: the record holds a map to data elsewhere. | Assuming a size cutoff. Residency depends on free room in the record, not a fixed number. |
| **Metadata recovery vs signature carving** | Metadata: the record is still present, so you get the name, times, and cluster list, and you try this first. | Carving: the record is gone, so you guess the file type from byte signatures. | Carving when a record exists throws away names and times. Expecting names or times from carving is a mistake, because carving never recovers either. |
| **Slack vs overwritten clusters** | Slack: the allocated but unused tail of a cluster. It may hold leftovers and belongs to a live allocation. | Overwritten (reused) clusters: the old content is replaced or mixed with new content. | Reading a hash mismatch as corruption or tampering. Cluster reuse is the first suspect, so check `(realloc)` before trusting a name. |
| **Sequence mismatch vs identity of earlier occupant** | Mismatch: the slot was reused and the old reference is stale. | Identity: needs other evidence, such as a recovered record or journal copy of the earlier occupant. | Concluding "this was the earlier file." A mismatch shows staleness, not who used to live there. |
| **Journal copy vs file content** | Journal: stores metadata block images (descriptor, block images, commit). Comparing two logged copies of one block can show a change. | Content: the file's bytes in data blocks, which the ring does not hold. | Expecting recoverable content, or a recorded "action," from the journal. It keeps images, not actions and not content. |
| **"Not found" vs "never existed"** | Not found: true only within a stated scope (which journal, how many blocks, scanned by what). | Never existed: needs far stronger evidence than a search miss. | Writing absence as a fact about the world. It only describes what you searched. |

### Interleaved Practice Set

Each problem mixes ideas from more than one unit, so you have to decide which idea applies before you apply it. Try each one before opening the answer.

> [!question]  
> **Problem 1: The hash that does not match.**  
> On an NTFS image, `fls` lists a deleted name pointing to a record number. `istat` on that record shows the allocated flag cleared and `$DATA` non-resident with a cluster list. You run `icat`, and the output is the right length but its hash does not match the hash a witness gave for the original file. The name in `fls` is flagged `(realloc)`. A teammate says, "The file was tampered with, and that's why the hash differs."  
> What is your first explanation, what do you check, and how do you label each statement in your notes?

> [!check]- Answer & Why  
> **First explanation:** cluster reuse, not tampering. Deletion cleared the allocated flag, so the record and clusters survived until something else was allocated. Once clusters are reused, the record no longer reliably leads to the original bytes, and the recovered content may be mixed. That is the causal edge "reuse breaks the link between record and content," and a mismatched hash points first at it.
>
> **What to check:**
>
> - The `(realloc)` flag, which warns you not to trust the name.
> - The header against the type you expected.
> - The size against what `istat` printed.
>
> The `(realloc)` flag means a different file may now sit where the old one was, so the name and the bytes may belong to different files.
>
> **Labels:**
>
> - "Record has the allocated flag cleared" is *observed* (from `istat`).
> - "Hash differs from the witness hash" is *observed*.
> - "Clusters were reused" is *inferred* until you show an overlapping allocation.
> - "The file was tampered with" is *unsupported*. Nothing in the chain shows who changed anything, and recovery shows existence, not a deleting user.
>
> Run the control first (a file you know the answer for), then `istat` before `icat`, as the discipline from the first unit says.

> [!question]  
> **Problem 2: The "wiped" ext4 file.**  
> On an ext4 image (1 KiB blocks, `journal_64bit` and checksum v3), `istat` on a deleted inode shows size 0, links 0, a `dtime`, and no extent entries. A colleague writes: "The content was zeroed on delete, so it is unrecoverable. I also searched the journal and found nothing, so no copy ever existed."  
> Which parts of this claim hold, which fall, and what would you do next?

> [!check]- Answer & Why  
> **What holds:** a bare inode is what unlink with the last link gone produces. The kernel clears size, links, and extent entries, sets `dtime`, and frees the blocks. So the colleague's *observation* about the inode is consistent with deletion.
>
> **What falls:**
>
> - **"Content was zeroed."** Deletion edits the name, the inode, and the free bitmap. The data bytes remain until the blocks are reallocated. The universal claim "deletion zeroes content" falls to a single counterexample, and survival has to be tested per file.
> - **"Nothing in the journal, so no copy existed."** An absence claim needs a scope: which journal, how many blocks, scanned by what. And because metadata blocks are logged before they are applied, an older copy of the inode's block can persist until later transactions overwrite the ring. Comparing two logged copies of that block is the only way the journal "shows" a deletion.
>
> **Next steps:**
>
> 1. Re-scan the journal with a stated scope, looking for an earlier image of the inode block that still holds the extent entries.
> 2. If you find one, the 12-byte entries (logical start, length, 48-bit physical start, little-endian) give you the physical blocks, and you can read those blocks to test whether the bytes survive.
> 3. If no copy exists, nothing ties any bytes to this file. The bytes may still be there, so carve, and accept that carving returns no name and no times.
>
> Re-test on the evidence's own kernel rather than assuming the behavior seen on kernel `6.18.44-fc-v1252`.

> [!question]  
> **Problem 3: The stale reference.**  
> In an NTFS `$FILE_NAME` attribute, a parent reference reads record number 300, sequence 3. When you open record 300 in the MFT, its header shows sequence 5. Separately, an analyst decoded timestamp bytes near the end of the first 512-byte sector of record 300 without applying fixups and got nonsense, then wrote: "Record 300 was originally the directory `Reports`, which has since been replaced."  
> What does the sequence mismatch support, what went wrong with the decoding, and what should the analyst do before writing any conclusion?

> [!check]- Answer & Why  
> **What the mismatch supports:** the slot was reused. When a slot is reused, its sequence number is incremented, so references holding the old sequence no longer match. That shows the reference is *stale*. It does **not** show what the earlier occupant was. The claim "it was originally the directory `Reports`" is unsupported by the mismatch alone. The name might come from somewhere else in the evidence, but the sequence number cannot say it.
>
> **What went wrong with decoding:** fixups are applied on write, so bytes at the end of each sector are replaced and must be undone before you decode them. Decoding sector-end bytes without undoing the fixups produces nonsense.
>
> **Before concluding:**
>
> 1. Confirm the record starts with `FILE`.
> 2. Check that the fixup values match. If the signature is missing or the fixups mismatch, stop and re-triage rather than decoding on.
> 3. Undo the fixups, then re-decode the attributes (`0x10`, `0x30`, `0x80`).
> 4. Quote timestamps as recorded values only. What each field means is a question for ch03.it01.
>
> Also note that the synthetic specimens in the unit were for decoding practice. The lab log must hold the real image's observed output.

> [!question]  
> **Problem 4: Sorting the report lines.**  
> You recovered a file by carving after an NTFS record could not be found for it. Your draft report contains these four lines:  
> a. "The carved file starts with a valid JPEG header."  
> b. "The file was named `holiday.jpg` and was last modified on 3 March."  
> c. "The user deleted this file on purpose."  
> d. "No other copy exists anywhere on the device."  
> Label each line observed, inferred, or unsupported, and fix any line that cannot stay as written.

> [!check]- Answer & Why
>
> - **a. Observed.** You looked at the bytes and saw the header. Keep it, and add the offset and the tool you used.
> - **b. Unsupported.** Carving recovers bytes guessed from a signature. It never recovers names or times. If a name and time exist, they came from somewhere else, and you would need to cite that source. Remove the line, or replace it with "no name or timestamps were recovered by carving."
> - **c. Unsupported.** Recovery shows existence, not a deleting user. Nothing in the chain says who removed the file or whether it was intentional.
> - **d. Unsupported as written.** This is an unscoped absence claim. Rewrite it as a scoped entry: *not found, in which volume and regions, by which method, and what was not covered*. Absence means "not in this scope," not "never existed."
>
> A line can only be *inferred* when you can point at the observed lines it rests on. None of b through d has that support here.

### Novel Transfer Challenge

> [!question]  
> **A filesystem you have not seen.**  
> You receive an image from a small embedded device. The vendor's one-page note says its filesystem, "TRAYFS," has three parts:
>
> - a **name table**, where each entry holds a name, a record ID, and an in-use flag;
> - a **record table**, where each record holds a size, a list of block numbers, and an in-use flag;
> - a **free map** of which blocks are in use.
>
> The note says nothing about deletion and mentions no journal. Your tools can list the name table, dump one record, and read blocks. A client asks: "A configuration file was deleted from this device. Can you get it back, and can you prove the file existed?"  
> Write a short plan: what you predict, how you test the prediction, what you do with each outcome, and what you will be careful to claim.

> [!check]- Answer & Why  
> **Map TRAYFS onto the chain.** The name table is the directory entry, the record table is the metadata record, and the blocks are content. So the chain is name → record ID → record → block list → bytes. This is the same three-store structure from the first unit, and the lesson that any hop can be marked not-in-use without the next hop changing carries over.
>
> **Predict, but do not assume.** Two filesystems you know already disagree. On NTFS, deletion clears the allocated flag and the record and cluster list survive until reuse. On ext4 (last link gone), the kernel clears size, links, and extents, so the inode is bare. TRAYFS could behave like either, or differently. So the plan treats "what survives" as a hypothesis for each hop, not a fact:
>
> - Does the name entry survive with only its flag changed?
> - Does the record keep its size and block list?
> - Do the blocks keep their bytes, or does the free map change and the blocks get reused sooner?
>
> **Test on a control first.** On a test device or image of the same version, create a file with known content, delete it, and inspect each hop. Record, per hop, what changed. This is the "control first" discipline, and survival is tested per file rather than assumed from a universal rule.
>
> **Branch on what the evidence image shows:**
>
> 1. **Record present with a block list:** do metadata recovery first. Read the record, then the blocks, and check size and header. Compare against the free map for signs that blocks were reused, since reuse breaks the link between record and content and can leave mixed bytes.
> 2. **Record cleared but bytes may remain:** carve by signature, and say plainly that carving gives no name and no times, so it cannot show *this* file was the configuration file.
> 3. **Nothing found:** report a scoped absence, covering which tables and which blocks you examined, by what method, and what you did not cover.
>
> **What to claim.**
>
> - "Existed" is supported only if you recover a name entry or record that you can point to. Otherwise the answer is "not shown in this scope."
> - Do not claim *who* deleted it or *when*. If timestamp-like fields appear, quote them as recorded values.
> - Label every line observed, inferred, or unsupported, and state that your behavior model of TRAYFS comes from the control test, not from the NTFS or ext4 behavior.
>
> The transfer here is that the chain, the "what survives" question, the metadata-first decision rule, and the scoped-absence discipline all apply to a filesystem you have never seen. The specific details (flags, extent layouts, journal behavior) do not carry over until you have tested them.
