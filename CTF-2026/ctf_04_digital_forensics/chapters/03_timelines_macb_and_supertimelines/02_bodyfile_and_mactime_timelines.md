## Bodyfile and mactime Timelines

### Advance Organizer

**Goal:** turn a filesystem image into one time-ordered list of file events, print it in UTC, and cut it down to a window you can defend.

**Where this fits:** the question is "what happened, and when?" and you have a disk image. This is the cheapest first pass because one command pair covers every file and every timestamp.

**Refreshers.**

- *M, A, C, B (ch03.it01):* the four per-file times are Modified (content changed), Accessed (read), Changed (metadata changed) and Born (record created).
- *Name → Record → Data (ch02.it01):* a directory entry only holds a name and a pointer. The timestamps live in the metadata record it points to, so a timeline walks records.

**New terms.**

- A **bodyfile** is a plain text file with one line per file and 11 fields separated by `|` (the "pipe" character).
- `fls -m` writes that file.
- `mactime` reads it and prints events in time order.

**Timebox (novice):** 60 minutes.

**Stop and re-triage if:** the first event in your window is *earlier* than the image's creation time. Before you read anything into it, check three things: your window, your zone flags, and whether the time was carried over by a copy (ch03.it01). Also re-triage if you are 15 minutes in and have not yet confirmed the partition offset and the filesystem type.

```mermaid
flowchart LR
  IMG["Disk image + partition start sector N"] -->|"fls -m / -r -o N"| BODY["Bodyfile: 1 line per file, times as epoch seconds"]
  FATZ["FAT only: -z machine-zone applied HERE, baked into the epochs"] -.-> BODY
  BODY -->|"mactime -b -d -y -z UTC WINDOW"| TL["Timeline rows: date, size, M A C B flags, name"]
  MZ["-z sets how the WINDOW is read and how local-style dates print. -y prints Z"] -.-> TL
```

> [!question] Entry Prediction  
> Your analysis laptop is set to one time zone. The suspect's machine used another. You run `fls -m` and then `mactime` with no zone flags on an ext4 image. Predict (a) whether the numbers inside the bodyfile depend on your laptop's zone, and (b) whether the dates `mactime` prints do. Would the answer change for a FAT image?

> [!check]- Answer & Why  
> For ext4 (and NTFS), (a) is **no** and (b) is **yes**. These filesystems store UTC epoch seconds, so the bodyfile holds zone-free integers. `mactime` then renders them in whatever zone it finds, which by default is your laptop's. I observed this below.
>
> FAT is the exception. It stores wall-clock time with no zone, so `fls -m` must guess a zone to produce epoch seconds. A wrong guess is baked into the bodyfile itself, and no later `mactime` flag can undo it.

### Conceptual Why + Worked Example

**Why two tools?** `fls -m` separates *collecting* (walk every metadata record once, write raw integers) from *presenting* (sort, filter, format). You can re-present the same bodyfile in any zone or window without touching the image again. That is what makes the work repeatable and checkable.

#### Step 1 (concrete): a one-file lab image

Base image: Ubuntu 24.04 (my sandbox, not Kali). Packages: `sleuthkit 4.12.1+dfsg-1.1ubuntu2`, `e2fsprogs`. Record your own versions with `fls -V`.

```bash
mkdir src && echo "report" > src/plan.txt && touch -d '2004-08-20 15:00:00 UTC' src/plan.txt
mke2fs -q -t ext4 -d src -b 1024 ext4.img 2M
fls -m / -r ext4.img | grep plan
```

Observed:

```
0|/plan.txt|12|r/rrw-r--r--|0|0|7|1093014000|1093014000|1796425444|1796425444
```

#### Step 2 (representational): decode the line

| # | Field | Value | Meaning |
| --- | --- | --- | --- |
| 1 | MD5 | `0` | no hash requested (`-h` adds one) |
| 2 | name | `/plan.txt` | the `/` I passed to `-m` is prefixed |
| 3 | inode | `12` | the metadata record number |
| 4 | mode | `r/rrw-r--r--` | type and permissions |
| 5–6 | UID, GID | `0`, `0` | owner IDs |
| 7 | size | `7` | bytes |
| 8–11 | **atime, mtime, ctime, crtime** | `1093014000`, `1093014000`, `1796425444`, `1796425444` | epoch seconds in UTC |

The last two values are when I ran `mke2fs`. That is the filesystem's own birth, and it is later than the file's preserved mtime. This is the copy effect from ch03.it01.

#### Step 3 (abstract): the zone behavior, observed

I ran `mactime -b ext4.body` on that same bodyfile under different settings:

| Command | Printed mtime | Zone label? |
| --- | --- | --- |
| default, `TZ` unset | `Fri Aug 20 2004 15:00:00` | none |
| `TZ=America/Chicago` in the environment | `Fri Aug 20 2004 10:00:00` | none |
| `-z America/Chicago` | `Fri Aug 20 2004 10:00:00` | none |
| `-z UTC` | `Fri Aug 20 2004 15:00:00` | none |
| `-y` (any zone setting) | `2004-08-20T15:00:00Z` | `Z` |

**Refuted: "mactime output is always UTC."** Default output follows the analyst's environment, and it carries *no label*. A screenshot of default output is therefore not a timestamp. It is an unlabeled number.

> **Wrong hypothesis (killed).** "The witness says 15:00 but my timeline shows 10:00, so the user lied." The *same bodyfile* printed both values. Only the display zone changed, so the discrepancy was ours, not the user's.
>
> There is real-world evidence of this trap on the retired Hacking Case: one published write-up gives the OS install time as 2004-08-19 22:48:27, NIST's answer sheet lists 08/19/04 05:48:27PM, and a third write-up gives 12:48:27 PM (UTC). [Inference] The first two are consistent with a 5-hour offset between UTC and a US Central summer clock. I did not trace how the third was derived. Either way, an unlabeled time is not evidence. [exploit-db.com +2](https://exploit-db.com/docs/48254)

#### Step 4: the explicit-UTC recipe, and the trap inside it

Observed on my practice image `pract.img` (built in the Faded Example below):

| Setting | Window `2004-08-20T14:00:00..16:00:00` returns |
| --- | --- |
| `-y` only, `TZ` unset | 2 rows |
| `-y` only, `TZ=America/Chicago` | **0 rows** |
| `-y -z America/Chicago` | **0 rows** |
| `-y -z UTC` | 2 rows |

`-y` fixes only the *printed* label. The *window string* is still read in the zone from `TZ` or `-z`. Anything labeled `Z` on screen may have been selected using a different zone. So the rule is both flags together:

```bash
mactime -b pract.body -d -y -z UTC 2004-08-20T14:00:00..2004-08-20T16:00:00
```

Here `-d` gives CSV, so each row carries its own date (see Boundary Conditions).

#### Step 5: the same procedure on the retired artifact

Base image: Kali rolling (apt `sleuthkit`; record `dpkg -s sleuthkit | grep ^Version`). Artifact: the CFReDS **Hacking Case** (`SCHARDT.001`, or the E01 pair `4Dell Latitude CPi.E01/E02`). **[Unverified]** My sandbox's network allowlist excluded the NIST host, so I could not run this on the real image. No output is shown, and you must record yours.

```bash
# 1. integrity first: NIST's published sheet lists the image hash AEE4FCD9301C03B3B054623CA261959A
md5sum SCHARDT.001            # raw dd form (if you have the split parts, hash the concatenation)
# 2. partition start sector N and filesystem type
mmls "4Dell Latitude CPi.E01" "4Dell Latitude CPi.E02"
fsstat -o N "4Dell Latitude CPi.E01" "4Dell Latitude CPi.E02" | head
# 3. collect, then present in explicit UTC
fls -m / -r -o N "4Dell Latitude CPi.E01" "4Dell Latitude CPi.E02" > hacking.body
mactime -b hacking.body -d -y -z UTC 2004-08-19..2004-08-28 > hacking_window.csv
```

**Decision log.**

- Chosen: `fls -m` + `mactime -y -z UTC`. It is one pass over every record, with a zone you can state.
- Rejected: `fls -l` per directory. It does not order events across directories.
- Rejected: opening files one at a time with `istat`. That gives no cross-file order.
- Rejected: default `mactime`. It prints in your laptop's zone and does not say so.

**Claim card for the lab.**

- *Claim:* "`/outbox/data.zip` has a recorded modification time of 2004-08-20T15:30:00Z."
- *Status:* observed (it is a recorded value).
- *Supporting artifact:* bodyfile mtime `1093015800`.
- *Falsifying artifact:* none exists inside the filesystem. A preserved-on-copy mtime would look identical (ch03.it01).

### Faded Example

Build the practice image (same environment as above):

```bash
mkdir -p src2/outbox
echo plan    > src2/notes.txt;          touch -d '2004-08-20 14:10:00 UTC' src2/notes.txt
echo payload > src2/outbox/data.zip;    touch -d '2004-08-20 15:30:00 UTC' src2/outbox/data.zip
echo old     > src2/old.log;            touch -d '2004-08-18 09:00:00 UTC' src2/old.log
mke2fs -q -t ext4 -d src2 -b 1024 pract.img 2M
```

Your 2026-style rows will show *your* build time, not mine.

> **Step 1 (done):** `fls -m / -r pract.img > pract.body`  
> **Step 2:** Write the `mactime` command that prints CSV, labeled UTC, with the window read as UTC, covering 14:00–16:00 on 2004-08-20.  
> **Step 3:** Write one claim about `data.zip` with its status and its falsifier.  
> **Step 4:** Write one *scoped absence* sentence about `/outbox`.  
> **Step 5:** Copy the image, delete the file with `debugfs -w -R "rm /outbox/data.zip" pract_del.img`, re-run Steps 1–2 on the copy, and say what changes.

> [!question] Your turn: complete Steps 2–5 before opening the answer.

> [!check]- Answer & Why  
> **Step 2.** `mactime -b pract.body -d -y -z UTC 2004-08-20T14:00:00..2004-08-20T16:00:00`  
> Observed:
>
> 
>
```
Date,Size,Type,Mode,UID,GID,Meta,File Name
2004-08-20T14:10:00Z,5,ma..,r/rrw-r--r--,0,0,12,"/notes.txt"
2004-08-20T15:30:00Z,8,ma..,r/rrw-r--r--,0,0,15,"/outbox/data.zip"
```
>
> You need `-z UTC` for the window and `-y` for the label. Either alone fails one of the two jobs.
>
> **Step 3.** Claim: "`/outbox/data.zip` was last modified at 2004-08-20T15:30:00Z." Status: observed. Supporting artifact: the row above. Falsifier: a source showing the time was carried over from elsewhere. The timeline alone cannot show that the file left the machine.
>
> **Step 4.** "In `pract.body` (`fls -m -r` of `pract.img`, names reachable from the root, allocated and deleted), no entry under `/outbox` other than `data.zip` has any M, A, C or B in 2004-08-20T14:00:00Z..16:00:00Z." It does not cover carved data, other partitions, or file contents.
>
> **Step 5.** The row survives with `" (deleted)"` appended to the name and the same `15:30:00Z` times. Deleted names stay visible in the bodyfile.  
> Caution: `debugfs rm` is a gentler delete than a normal kernel delete. Use it to see the suffix, not to predict what a real deletion leaves behind (ch02 and ch03.it01).

### Boundary Conditions & Failure Modes

| Situation | What breaks | What to do |
| --- | --- | --- |
| **FAT image** | The zone is applied at `fls` time (observed). `fls -m` with no zone gave mtime `1093014000`. With `-z America/Chicago` it gave `1093032000`, 5 hours later. | Pass the *machine's* zone to `fls -z`. Treat that zone as an **inferred** input: it is stated by case notes, not by the filesystem. |
| **FAT dates** | Access time is date-only (`00:00:00` local, which printed as `05:00:00Z` under CDT). No ctime exists, so it prints `0000-00-00T00:00:00Z` (observed). | Read the zeros as "field absent," not "an event in 1970." |
| **grep on default output** | `mactime` prints the date once and leaves it blank on following rows with the same time (observed). `grep outbox` kept blank-date rows that *looked* like 15:30 but belonged to 2026-12-04T23:04:55Z, whose dated row `grep` had removed. | Use `-d`. Every CSV row carries its own date. |
| **"A big timeline is better"** | In my image *every* file shares one build time, which buried the 2004 events in a mass of identical rows. A real OS install does the same. | Narrow the window to the question. Row count measures volume, not evidence quality. |
| **Wrong offset or wrong filesystem** | `fls` reads nothing useful or the wrong volume. | Re-check `mmls` and `fsstat` (LBA × sector size) before trusting any empty result. |
| **Memory dump** | `fls` needs a filesystem image, not RAM. | Out of scope for this tool. |

**What a filesystem timeline cannot support:** that data *left* the machine, or that a given person caused an event. It shows records touched at times. Transmission needs evidence from other artifact families, taught in later units. NTFS images add further rows that the next unit (ch03.it03) explains.

The harmless Perl warning `Old package separator "'" deprecated` appeared on stderr from `mactime` in my build. Your version may differ.

### Exit Check (Unassisted Problem & Transfer)

Build the FAT practice image (Ubuntu 24.04, `dosfstools`, `mtools`, `sleuthkit 4.12.1`):

```bash
echo report > plan.txt && touch -d '2004-08-20 15:00:00 UTC' plan.txt
mkfs.vfat -C -F 12 fat.img 1024 >/dev/null
TZ=UTC mcopy -m -i fat.img plan.txt ::PLAN.TXT
```

> [!question] Problem  
> The case notes say the suspect's machine ran on US Central **daylight** time (UTC−5 in August). Produce a UTC timeline row for `PLAN.TXT`'s modification, state the claim, its status, and what would falsify it.

> [!check]- Answer & Why
>
> 
>
```bash
fls -m / -r -z America/Chicago fat.img > fat_cdt.body
mactime -b fat_cdt.body -y -z UTC
```
>
> Observed (modified and born rows share a time, so they merge):
>
> 
>
```
0000-00-00T00:00:00Z        7 ..c. r/rrwxrwxrwx 0        0        3        /PLAN.TXT
2004-08-20T05:00:00Z        7 .a.. r/rrwxrwxrwx 0        0        3        /PLAN.TXT
2004-08-20T20:00:00Z        7 m..b r/rrwxrwxrwx 0        0        3        /PLAN.TXT
```
>
> **Claim:** "`PLAN.TXT` was last modified at 2004-08-20T20:00:00Z."  
> **Status:** *inferred.* The recorded value is wall-clock 15:00:00, which is observed. The 20:00Z depends on the zone assumption, which comes from outside the filesystem.  
> **Falsifier:** evidence the machine's clock was set to a different zone.  
> **Why `-z` on `fls`:** FAT stores no zone, so the conversion must happen at collection time.

> [!question] Transfer  
> A teammate on an ext4 image pastes `Fri Aug 20 2004 10:00:00 ... /plan.txt` into the report. What do you ask, and what would you rewrite?

> [!check]- Answer & Why  
> Ask which zone `mactime` was using (`TZ`, `-z`) and whether `-y` was used. Default output prints no zone label. That row is consistent with `TZ=America/Chicago` rendering a 15:00:00Z mtime (observed above), but it does not prove it.  
> Re-run with `-d -y -z UTC`, and report `2004-08-20T15:00:00Z`. On ext4 the stored epochs are zone-free, so no `fls -z` is needed. Only the display and the window zone matter.

### Retention Anchors

**Decision triggers**

- "When did X happen across many files" and you have a filesystem image → `fls -m -r -o N`, then `mactime`.
- FAT volume → ask for the machine's zone *before* running `fls`.
- Any time you write a time in a report → attach its zone, or it is not evidence.

**Invariants**

- Explicit UTC means `-y -z UTC` together. `-y` labels, and `-z` fixes how the window is read.
- The bodyfile holds epochs. Zone choices after collection change only display and window, except on FAT.
- Always use `-d` before grepping.

**Error traps**

- Reading default output as UTC.
- Trusting a window selected under an unstated zone.
- Reading `0000-00-00` as 1970.
- Treating a bigger timeline as a better one.
- Writing "nothing found" without scope: image, offset, tool, window, what is excluded.
