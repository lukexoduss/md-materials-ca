## What M, A, C, and B Actually Record

### Advance Organizer

**Where this fits.** Chapter 3 builds timelines. A timeline is only as good as its rows, and almost every row starts as one of four timestamps stored in a file's metadata record. This unit teaches what each timestamp records and which file operations move it. The next unit (ch03.it02) collects these timestamps at scale.

**The problem it solves.** The scenario is "what did the user exfiltrate, and when." A copied file has an old content date and a new arrival date. Reading those two dates correctly turns one record into a defensible sentence. Reading them wrongly (for example, "accessed means they opened it") produces a confident claim that the evidence cannot support.

**Refresher (prerequisites).**

- *Directory entry vs metadata record* (ch02.it01): a name points to a separate record (an ext4 inode or an NTFS MFT record), and the timestamps live in that record, not in the name.
- *Time as data* (ch00.it02): the numbers are epoch ticks, and the filesystem's own clock produced them. `istat` prints them in UTC in this unit.

**Four terms, defined once.**

| Letter | Meaning | One-line definition |
| --- | --- | --- |
| **M** | Modified | Last time the file's *content* was written |
| **A** | Accessed | Last time the content was *read*, if the system chose to record it |
| **C** | Changed | Last time the metadata *record* changed (not "created") |
| **B** | Born | When this record came into existence on this volume |

`istat` labels them differently per filesystem:

|  | B | M | C | A |
| --- | --- | --- | --- | --- |
| ext4 | `File Created` | `File Modified` | `Inode Modified` | `Accessed` |
| NTFS (`$STANDARD_INFORMATION` group) | `Created` | `File Modified` | `MFT Modified` | `Accessed` |

On NTFS, `istat` prints a second group of times under `$FILE_NAME`. This unit reads only the `$STANDARD_INFORMATION` group.

---

> [!question] Entry Prediction  
> On ext4 you create `a.txt` at 10:00. At 10:05 you run plain `cp a.txt b.txt`. At 10:10 you run `mv a.txt c.txt` (a rename in the same directory). Commit to answers before reading on:
>
> 1. What are B and M of `b.txt`?
> 2. After the rename, which of the four values of `c.txt` changed?
> 3. A reader asks, "Did anyone open `a.txt` between 10:00 and 10:10?" What do you say if its A reads 10:00?
>
> > [!check]- Answer & Why
> >
> > 1. `b.txt` is a new record, so B is about 10:05. Plain `cp` writes new content, so M is also about 10:05 (a few milliseconds after B in the lab run below). It does not inherit `a.txt`'s times.
> > 2. Only C changed. A rename edits the directory entry and the record's metadata (the link/name bookkeeping). It does not touch content, so M stays, and it does not create a record, so B stays.
> > 3. You cannot say. A = 10:00 is *consistent* with nobody having read it. It is equally consistent with a reader whose read was never written back to A. The mechanism section shows when reads are not recorded.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: a library book card

A library card records when the book was **printed**, when its **text was last revised**, when its **shelf label last changed**, and when it was **last checked out**.

- Moving the book to a new shelf changes only the label (**C**).
- Photocopying the book makes a new book, printed today (**B**) with fresh text (**M**).
- A librarian might skip writing the "last checked out" line for cheap reads. That is **A**, and it is the unreliable one.

#### Representational: what happens to the record

```mermaid
flowchart TD
    OP[File operation] --> Q{Does it allocate a NEW metadata record?}
    Q -- "yes: cp, cross-volume mv" --> NEW[New record: B = now, C = now]
    NEW --> TOOL{Did the tool restore old M and A afterwards?}
    TOOL -- "no (plain cp)" --> PLAIN["M = now, A = now  =>  B ~ M"]
    TOOL -- "yes (cp -p, mv across volumes)" --> KEPT["M, A = copied from source  =>  B > M"]
    Q -- "no: same-volume rename, edit, read" --> SAME[Same record: B unchanged]
    SAME --> WHAT{What changed?}
    WHAT -- "name/metadata only" --> RC[C = now]
    WHAT -- "content written" --> RM[M = now, C = now]
    WHAT -- "content read" --> RA["A = now ONLY IF the mount policy writes it"]
```

The diagram encodes one causal rule. **B is decided by whether a new record was allocated, and nothing else.**

#### Worked Example 1: ext4 lab, every step with its reason

**Setup, stated exactly.**

- **Base image for you:** Debian stable. Run as root with loop devices. Install with `apt install sleuthkit e2fsprogs`. Record `istat -V` and `mkfs.ext4 -V` in your notes.
- **Author's observed run:** Ubuntu 24.04.5 sandbox, kernel 6.18.44, The Sleuth Kit 4.12.1, mke2fs 1.47.0. This is not Debian stable, so record your own versions and expect small differences.
- **Free equivalent:** everything here is free. No licensed tool is needed.
- **Timebox:** 35 minutes for ext4 plus NTFS. **Stop and re-triage if** a mount fails after 10 minutes (check `losetup -f` and that you are root), **or** if observed output contradicts your prediction twice.

```bash
truncate -s 16M t.img; truncate -s 16M t2.img
mkfs.ext4 -q -F -I 256 t.img; mkfs.ext4 -q -F -I 256 t2.img   # -I 256: see Boundary note
mkdir -p m m2; mount -o loop t.img m; mount -o loop t2.img m2
cd m
S(){ sync; echo "--- $1 (inode $(stat -c %i $2))"
     istat ../$3 $(stat -c %i $2) | grep -E "^(Accessed|File Modified|Inode Modified|File Created)"; }
echo hello > a.txt;           S "T0 create a.txt" a.txt t.img
sleep 3; cat a.txt >/dev/null; S "T1 first read" a.txt t.img
sleep 3; cat a.txt >/dev/null; S "T2 second read" a.txt t.img
sleep 3; cp a.txt b.txt;       S "T3 a.txt after cp" a.txt t.img; S "T3 b.txt (copy)" b.txt t.img
sleep 3; mv a.txt c.txt;       S "T4 c.txt after rename" c.txt t.img
sleep 3; cp -p c.txt d.txt;    S "T5 d.txt (cp -p)" d.txt t.img
sleep 3; echo more >> c.txt; sleep 2; cat c.txt >/dev/null; S "T6 append, then read" c.txt t.img
sleep 3; mv c.txt ../m2/e.txt; cd ../m2; S "T7 e.txt after cross-fs mv" e.txt t2.img
```

**Observed output** (all times 2026-12-04 UTC, hour 23, shown as `mm:ss.mmm`, trimmed from nanoseconds for width):

| Step | Record | B | M | C | A |
| --- | --- | --- | --- | --- | --- |
| T0 create `a.txt` | inode 12 | 04:37.836 | 04:37.836 | 04:37.836 | 04:37.836 |
| T1 first read (+3 s) | 12 | 04:37.836 | 04:37.836 | 04:37.836 | **04:40.852** |
| T2 second read (+6 s) | 12 | unchanged from T1 |  |  | A **unchanged** |
| T3 `cp`: `a.txt` itself | 12 | unchanged from T1 |  |  |  |
| T3 `cp`: `b.txt` | **13** | 04:46.884 | 04:46.888 | 04:46.888 | 04:46.884 |
| T4 rename → `c.txt` | 12 | 04:37.836 | 04:37.836 | **04:49.916** | 04:40.852 |
| T5 `cp -p` → `d.txt` | **14** | **04:52.932** | 04:37.836 | 04:52.934 | 04:40.852 |
| T6 append, read 2 s later | 12 | 04:37.836 | **04:55.948** | **04:55.948** | **04:57.948** |
| T7 cross-fs `mv` → `e.txt` | 12 on `t2.img` | **05:00.964** | 04:55.948 | 05:00.967 | 04:57.948 |

(T7: the inode number 12 is coincidence. It is a different record on a different filesystem.)

**Causal reading, line by line.**

- **T1 vs T2.** The first read moved A and the second did not. Both reads happened, but only one was written back.
- **T3.** `cp` itself *read* `a.txt`, yet `a.txt`'s A did not move. This is the same suppression. The copy is a different record (13) with every time fresh.
- **T4.** A rename moved only C.
- **T5.** `cp -p` produced a new record (14) with a new B and C. It carried over M and A from the source, so **B (04:52.932) is later than M (04:37.836)**.
- **T6.** The append moved M and C. The read afterwards moved A, because A (04:40.852) was now older than M.
- **T7.** A cross-filesystem `mv` is a copy plus a delete. The result looks like T5: new B and C, old M and A.
- **T1 vs C.** A changed at T1 but C did not. So C does not mean "any byte of the record changed." Here it means a change to the file's metadata other than A.

**Boundary note: a scoped absence.** My first run used plain `mkfs.ext4 -q -F` on a 16 MB image, and `istat` printed **no `File Created` line** for any file. After re-making the image with `-I 256`, `File Created` appeared, and `dumpe2fs -h` reported inode size 256. The cause of the first run's missing line is most likely a 128-byte inode, which has no birth field. [Inference]: I did not dump the first image's inode size before overwriting it. The reportable statement is "no B recorded in this image's inode format," not "B is zero."

> [!question] Faded Example (ext4, derived from the table above)  
> The Worked Example 1 chmod test (below, "A-policy test") is on the same ext4 volume. After `chmod 600 f.txt` at time X, a read at X+2 s moved A (A = 59.952 vs C = 57.952). Under the same default mount, you read `f.txt` once more at X+10 s. Predict A, and name the rule you used.
>
> > [!check]- Answer & Why  
> > A stays at the X+2 s value. After the first read, A is newer than both M and C, so the "update only if A is older than M or C" rule has no reason to fire. This is derived from the rule, not observed. Verify it in your own lab before you rely on it. The rule's 24-hour clause (update A if it is older than a day) is [Unverified]: recalled from mount documentation, not tested here.

#### Abstract: the invariants

$$
B \le M \text{ and } B \le C \text{ for a record that was created and then written here}
$$

- **B is fixed at record creation.** It moves only if a new record is allocated.
- **C ≥ M** in every row observed above, because writing content is also a metadata change.
- **If B > M, the content timestamp predates this record's existence on this volume.** The content time was carried in from somewhere else.
- **A is a policy output.** It records "a read happened *and the mount chose to write it*."

---

### First-Principles Mechanism & Misconceptions

#### Why A is unreliable: it costs a write

Every read would force a metadata write just to update A. Systems therefore suppress or delay it, which is the third concept this unit introduces. The A-policy test below used one file on ext4, run in sequence (all hour 23 UTC):

| Step | Mount option | Action | A after |
| --- | --- | --- | --- |
| R0 | relatime (default) | create, read, read | moved once, on the first read (05:53.924) |
| R1 | relatime | `chmod` (C moves to 05:57.952), then read | moved to 05:59.952 |
| R2 | `remount,noatime` | read | **unchanged** (05:59.952) |
| R3 | `remount,strictatime` | read, read | moved to 06:06.000 |

**Rule consistent with R0 to R2:** under `relatime`, A is rewritten on a read only if A is older than or equal to M or C. `noatime` never rewrites it. `strictatime` rewrites it on every read.

**NTFS adds a second case.** In the NTFS run (below), an append at 05:29.399 followed by a read 2 s later did *not* move A (A stayed 05:12.317). The ext4 run at T6 *did* move A in the equivalent situation. I did not determine why `ntfs-3g` behaved differently. [Unverified]: the cause. Do not generalize beyond "ntfs-3g 2022.10.3, mounted as `fuseblk rw,relatime`, did not move A here."

> [!warning] Windows is a different driver  
> This lab uses the Linux `ntfs-3g` driver. A Windows machine's own policy for A is separate. [Unverified]: I recall that recent Windows versions can disable or delay last-access updates (check with `fsutil behavior query disablelastaccess` on a Windows host). Treat A from a Windows image as policy-dependent until you have checked that image's evidence.

#### Worked Example 2: NTFS, same sequence

**Base image:** Debian stable. `apt install ntfs-3g sleuthkit`. Author's run used `ntfs-3g 2022.10.3 integrated FUSE 28` and TSK 4.12.1 on the Ubuntu 24.04.5 sandbox. Mount: `mkntfs -F -Q -q n.img; mount -t ntfs-3g -o loop n.img mn`. Read only the `$STANDARD_INFORMATION` group of `istat` (the MFT record number is `stat -c %i` masked to 48 bits).

| Step | MFT record | B (Created) | M | C (MFT Modified) | A |
| --- | --- | --- | --- | --- | --- |
| N0 create `a.txt` | 64 | 05:08.299 | 05:08.299 | 05:08.299 | 05:08.299 |
| N1 first read | 64 | same | same | same | **05:12.317** |
| N2 second read | 64 | unchanged from N1 |  |  | unchanged |
| N3 `cp`: `a.txt` | 64 | unchanged from N1 |  |  |  |
| N3 `cp`: `b.txt` | **65** | 05:20.351 | 05:20.351 | 05:20.351 | 05:20.351 |
| N4 rename → `c.txt` | 64 | 05:08.299 | 05:08.299 | **05:25.383** | 05:12.317 |
| N5 append, read 2 s later | 64 | 05:08.299 | **05:29.399** | **05:29.399** | 05:12.317 (**not moved**) |
| N6 cross-fs `mv` | 64 on a second NTFS | **05:35.419** | 05:29.399 | 05:35.419 | 05:12.317 |

**Same decisions, same rule.** A new record (N3 `b.txt`, N6) gets a new B. A rename (N4) moves only C. A cross-volume move (N6) shows B > M. The deviation is only in A at N5.

**Decision record.**

| Question | Chosen | Rejected | Why |
| --- | --- | --- | --- |
| How do I learn what each operation does? | Controlled experiment, then `istat` | Recalled lookup table | The table is silent about mount policy and driver (see N5). |
| How do I read a record? | `istat` on the image file | `stat` on a mounted copy | `stat` reads through the kernel mount; `istat` reads the stored record directly. |
| How do I explain "A moved"? | "A read occurred and the policy wrote it" | "The user opened it" | See the failed path below. |

#### Misconception 1: "Accessed time reliably records user opens"

**Predict.** You expect that if A moved, a person opened the file.  
**Refute (observed).** On ext4, I created `x1.txt` and `x2.txt`, waited, and read nothing. A for both was 06:45.048. Then I ran `grep -rl zzz x1.txt x2.txt` as a stand-in for an antivirus or indexer. A for both moved to **06:51.072**, and no human opened either file. This is the failed path for this unit. Any process that reads the file can move A.  
**Repair.** A means "some process read this file and the mount wrote it back." It never names who, or whether a human was involved.

#### Misconception 2: "A copied file keeps the original's created time"

**Predict.** You expect `b.txt` to inherit B from `a.txt`.  
**Refute (observed).** In T3, `b.txt` is a new record with B = 04:46.884, not 04:37.836. Even `cp -p` (T5) gave B = 04:52.932, because `-p` carried over M and A but not B.  
**Repair.** B belongs to the *record*. A new record always gets a new B. "Created" in a file listing is the copy's birth, not the original's.

---

### Contrasting Cases

| Case | New record? | B | M | C | A | Signature |
| --- | --- | --- | --- | --- | --- | --- |
| Plain copy (T3, N3) | yes | now | now | now | now | **B ≈ M** |
| Preserving copy or cross-volume move (T5, T7, N6) | yes | now | old | now | old | **B > M** |
| Same-volume rename (T4, N4) | no | old | old | **now** | old | only C moved |
| Edit (T6, N5) | no | old | now | now | policy-dependent | **B < M** |
| Non-example: read only (T1, E1) | no | old | old | old | now *if policy writes it* | **A only** |

**Reading the table.** The signature relationships between B and M are what let you classify an unknown record. "B > M" fits a preserving copy or a cross-volume move, but not an edit. "B ≈ M and both are recent" fits a plain copy or a file created from scratch. The non-example is the trap row: a read can look like activity without changing anything the other three timestamps would corroborate.

#### Artifact check: CFReDS Data Leakage Case

This applies the same behavior to a retired, public reference image.

- **Source:** NIST CFReDS Data Leakage Case. The PC image is distributed as a split 7z. The course lab write-up (samsclass.info F221) lists the first part's MD5 as `c327db25292296ab10c2670b94ef28b5` and gives an extracted size of about 21 GB.
- **Ground truth:** NIST's answer document ("leakage-answers.pdf") lists the scenario's seed files, including `space_and_earth.mp4`, and the suspect's documented actions.
- **Timebox:** 35 minutes after the download is done. **Stop and re-triage if** free disk space is under about 25 GB, or `mmls` shows no NTFS volume after 10 minutes.
- **Author's status:** I did not run this block. The `<>` fields are blank on purpose. No output is claimed.

```bash
# Base image: Debian stable; apt install p7zip-full sleuthkit
7z x cfreds_2015_data_leakage_pc.7z.001
md5sum cfreds_2015_data_leakage_pc.7z.001     # compare to the published MD5
mmls cfreds_2015_data_leakage_pc.dd           # observed: <record the NTFS start LBA>
fls -r -o <START_LBA> cfreds_2015_data_leakage_pc.dd | grep -i space_and_earth
                                              # observed: <record every hit and its MFT number>
istat -o <START_LBA> cfreds_2015_data_leakage_pc.dd <MFT_NUMBER>
                                              # observed: <record B, M, C, A for each hit>
```

**What to claim, and with what.** Compare the *order* of events and the B-versus-M relationship across the hits. Do not compare absolute clock strings against the answer key yet (clock-string handling is a later topic).

| Claim | Supports | Falsifies | Status |
| --- | --- | --- | --- |
| "This record for `space_and_earth.mp4` was born on this volume at its B." | `istat` shows that B | A record with an earlier B for the same content | observed |
| "The content's modification time predates its arrival here." | B > M on that record | B ≈ M (then it is a plain copy or an original) | inferred |
| "The copy was made by a human." | nothing in B, M, C, or A | not testable from these four values | unsupported |

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> State in two sentences what decides whether B changes, and what C records.
>
> > [!check]- Answer & Why  
> > B changes only when a new metadata record is allocated, and C records the last change to the record's metadata other than an access-time update. In the lab, `cp`, `cp -p`, and a cross-volume `mv` all gave a new record and a new B (T3, T5, T7). A same-volume rename kept B and moved only C (T4). A moved without moving C at T1.

> [!question] 2. Discrimination  
> A record shows B = 10:02, M = 09:15, C = 10:02, A = 09:15 (same day, same volume). A second record shows B = 08:00, M = 10:30, C = 10:30, A = 10:31. For each, name the most likely operation family and the evidence.
>
> > [!check]- Answer & Why  
> > The first is a preserving copy or a cross-volume move: B ≈ C and B > M, matching T5 and T7. The second is an edit of a file born earlier: B < M and M = C, matching T6. These are *inferences from the pattern*, because the tool that restored M in the first record is not named.

> [!question] 3. Novel transfer  
> You find one record where A is 3 minutes after B, and M = B. A colleague writes: "The user opened the file 3 minutes after saving it." Write the strongest claim the record supports, and the strongest claim it does not.
>
> > [!check]- Answer & Why  
> > Supported (observed): a read of the file occurred about 3 minutes after the record was born, and the mount wrote it back. Not supported: that the *user* did it. The scanner test (E0 to E1) moved A for two files nobody opened. Also, under `relatime`, the first read after a write is the one most likely to be recorded, so A near B often marks the first reader of any kind.

> [!question] 4. Spiral link (ch02.it02 and ch02.it03)  
> Where do the four values physically live in an NTFS record and in an ext4 inode? What does "no `File Created` line" tell you about an ext4 image?
>
> > [!check]- Answer & Why  
> > In NTFS they sit in the `$STANDARD_INFORMATION` attribute of the MFT record, and `istat` prints the `$FILE_NAME` group separately. In ext4 they sit in the inode's own time fields, and B exists only in inodes large enough to hold it. A missing `File Created` line is a *scoped absence*: "no B recorded in this image's inode format," most likely 128-byte inodes [Inference: I did not inspect the first image's inode size]. It does not mean B is zero.

> [!question] 5. Prediction retest  
> Rerun the Entry Prediction in your lab. If your output contradicts your prediction a second time, what do you do?
>
> > [!check]- Answer & Why  
> > Stop running new operations and write the contradiction as one testable sentence. Then check mount options and inode size (`mount | grep`, `dumpe2fs -h`) before the next run. N5 above is such a case: the surprise was explained only partly, and the honest outcome was "unexplained under these options," not a smoothed-over rule.

---

### Retention Anchors

**Primitives**

- **M** = content last written. **A** = content last read *and written back*. **C** = metadata last changed. **B** = record created on this volume.
- `istat` names: ext4 `File Created` / `File Modified` / `Inode Modified` / `Accessed`; NTFS `Created` / `File Modified` / `MFT Modified` / `Accessed`.

**Causal edges**

- New record → new B and new C; whether M and A are new depends on the tool.
- Same-volume rename → C only.
- Content write → M and C.
- Read → A, only if the mount policy writes it (`relatime`: first read after a write; `noatime`: never; `strictatime`: always).
- B > M → the content time was carried in from somewhere else (inferred, not proof of source).

**Refuted misconceptions**

- "A means the user opened it" is false. A scanner stand-in moved A for two unopened files.
- "A copy keeps the original's created time" is false. Every new record gets a new B, even with `cp -p`.
- "C means created" is false. C is the last metadata change.

**Scoped absence to keep.** "No `File Created` line in this ext4 image" is a result about the inode format, not about the file.
