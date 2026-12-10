## Browser Artifacts in SQLite, Including WAL and Freelist

### Advance Organizer

**Where you are.** This is unit 19 of 38, in the chapter on exfiltration channels on disk. By now you can read a disk image, build a timeline, and read Registry hives. Browsers are the next evidence source, and they store their data in **SQLite**, a database held in a single ordinary file.

**Refreshers.**

- *SQL*: tables hold rows, and `SELECT ... JOIN ...` links rows across tables by matching IDs.
- *Write-ahead logging (WAL)*: new changes are first appended to a side file and merged into the main file later.
- *Time as data* (ch00.it02): a timestamp is a number plus an epoch, which is the starting date it counts from. The wrong epoch gives a wrong date.
- *Registry hives* (ch04.it01): the newest data can sit in `.LOG1`/`.LOG2` files rather than the hive. A browser's `-wal` file plays the same role.

**Problem this unit solves.** The question is "what did the user exfiltrate, and when?" The browser database can place a user on a page at a time. It cannot show which file left the machine. You will learn to query it, convert its times, and decide whether a missing row is really missing.

**Environment and honesty notes.**

- Target tool: `sqlite3` CLI on Kali rolling (`sudo apt install sqlite3`). Record the output of `sqlite3 --version`.
- Target artifact: the browser profile in the NIST CFReDS *Data Leakage Case* image, a public 2015 case. The profile path is `\Users\<user>\AppData\Local\Google\Chrome\User Data\Default\` [Unverified: confirm with `fls`].
- My build environment had no network, no `sqlite3` CLI, and no copy of the case image. Every output below was observed on **Ubuntu 24.04** using Python's `sqlite3` module (SQLite library **3.45.1**) against a **synthetic fixture** I built. The SQL is identical to what you would type in the CLI.
- I quote no row from the case image. For the case itself I give a procedure and a recording template, because I did not run it.

**Timebox for a novice:** 60 minutes. **Stop and re-triage if** converted times fall outside the case's plausible window (a wrong-epoch signal), or if a query returns zero rows when you expected hits (check the `-wal` and the copy first).

> [!question] Entry Prediction  
> You copy only the file `History` from a browser profile that was in use at seizure. The query shows the newest visit at 08:12. The case window runs to 10:00. Can you write "no visits after 08:12"? Commit to yes or no and one reason.

> [!check]- Answer & Why  
> **No.** The browser appends recent changes to a `-wal` side file and merges them into `History` later. A copy of `History` alone can miss the newest committed rows. The statement you can support is "no visits after 08:12 *in the main file*", and you must say whether sidecar files existed. The fixture below reproduces this.

---

### Concrete-to-Abstract Model

**Concrete case (observed on the fixture).** I created a Chrome-style `History` database in WAL mode, with browser-style tables. One visit was merged into the main file. A second visit was committed but still sat in the `-wal` file, which is the state of a browser seized mid-session. I then copied the files two ways:

| Copy | Files copied | `select count(*) from visits` |
| --- | --- | --- |
| A | `History` only | **1** |
| B | `History` + `History-wal` | **2** |

Copy A silently loses the 10:00 visit. A query that finds nothing is not evidence of absence.

**Vocabulary, pre-taught.**

- **Page**: SQLite stores the file in fixed-size blocks (4096 bytes here). Rows live inside pages.
- **Frame**: one page-sized entry in the `-wal` file, preceded by a 24-byte header.
- **Checkpoint**: the step that copies WAL frames into the main file.
- **Freelist**: a list of pages the database has released and may reuse. Released pages are not erased unless the writer asked for that.

**The three tables you need (Chrome).** Column sets vary by version, so run `.schema` first.

| Table | One row means | Key columns |
| --- | --- | --- |
| `urls` | one distinct URL | `id`, `url`, `title`, `visit_count`, `last_visit_time` |
| `visits` | one load of a URL | `url` (points to `urls.id`), `visit_time`, `from_visit` |
| `downloads` | one file **received** | `target_path`, `start_time`, `total_bytes`, `tab_url` |

`downloads` is inbound. Nothing in this schema records a file *sent*.

```mermaid
flowchart TD
  B[Browser process] -->|commit new rows| W["-wal file: newest committed frames"]
  W -->|checkpoint| M["main file: History"]
  M -->|DELETE row| P["page keeps old bytes, or page goes to freelist"]
  W -.->|"db-only copy never sees this"| Q["your query"]
  M --> Q
  P -.->|"only byte search / recovery sees this"| Q
```

**Browser epoch formats.**

| Browser | Unit | Epoch | To UTC (SQLite) |
| --- | --- | --- | --- |
| Chrome / Chromium | microseconds | 1601-01-01 (WebKit) | `datetime(t/1000000 - 11644473600, 'unixepoch')` |
| Firefox (`moz_historyvisits.visit_date`) | microseconds | 1970-01-01 (Unix) | `datetime(t/1000000, 'unixepoch')` |

The constant `11644473600` is the number of seconds between 1601 and 1970. This is the same 1601 epoch as Windows FILETIME, but counted in microseconds instead of 100 ns ticks.

**Recognition heuristic** [Inference]: a 2015 Chrome time has 17 digits (~1.3×10¹⁶). A 2015 Firefox time has 16 digits (~1.4×10¹⁵). Digit count is a check, not a proof. Convert and see if the date is plausible.

**Invariant:** *A row is only "absent" after you have (1) included every sidecar file, (2) converted times with the right epoch, and (3) searched freed space. State that scope in the finding.*

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: from image to defensible timeline row

**Step 1. Find the files (decision: locate sidecars, not just the database).**

```bash
# Kali rolling; apt: sleuthkit, run `fls -V` and record the version
mmls case.dd                      # lists partitions; note the NTFS start sector
fls -r -p -o <START_SECTOR> case.dd | grep -iE 'History|places\.sqlite'
# NOT RUN by me on the case image. You record: path, MFT entry number, each sidecar present.
```

- *Why:* a 2015-era Chrome may use a rollback journal (`History-journal`) instead of `History-wal` [Inference: confirm by listing]. Firefox's `places.sqlite` uses `-wal`. Whichever sidecar exists, copy it.
- *Rejected alternative:* copying only the file named `History`, which gives the Copy A failure above.
- *Scope note:* Internet Explorer stores history in an ESE file, not SQLite. Anything this unit says about absence covers only the SQLite profiles you actually found.

**Step 2. Extract by entry number, then hash.**

```bash
icat -o <START_SECTOR> case.dd <ENTRY_History>      > pristine/History
icat -o <START_SECTOR> case.dd <ENTRY_History-wal>  > pristine/History-wal   # only if it exists
sha256sum pristine/* > pristine.sha256
cp -a pristine work
```

- *Why:* opening a database with a pending `-wal` can fold the WAL into the main file. On the fixture, copy B's `History-wal` had disappeared after one normal open-and-close, and the `History` file had changed.
- *Rejected alternative:* querying the original in place, which can modify evidence.

**Step 3. Query and convert (fixture output, observed on Ubuntu 24.04, SQLite 3.45.1).**

```sql
select v.id, u.url, v.visit_time,
       datetime(v.visit_time/1000000 - 11644473600, 'unixepoch')
from visits v join urls u on u.id = v.url order by v.visit_time;
-- (1, 'http://intranet.example/home', 13071661200000000, '2015-03-24 09:00:00')
-- (2, 'http://upload.example/send',   13071664800000000, '2015-03-24 10:00:00')
```

**Step 4. Wrong epoch, the re-triage trigger (observed).**

```sql
select id, visit_time, datetime(visit_time/1000000, 'unixepoch') from visits;
-- (1, 13071661200000000, '2384-03-23 09:00:00')
```

A date in 2384 is impossible. Time-box rule: **stop and re-triage if row times fall outside the plausible window.** The cause is almost always the wrong epoch.

> [!question] Faded step  
> Convert `visit_time = 13071668400000000` to UTC by hand, using only the 11644473600 offset. Then name the visit's `id` if its time falls one hour after row 2 above.

> [!check]- Answer & Why  
> 13071668400000000 / 1,000,000 = 13071668400 s. Subtract 11644473600 → 1427194800 Unix seconds → **2015-03-24 11:00:00 UTC** (arithmetic from the observed 10:00 row plus 3600 s; verify in SQL). Dividing first converts microseconds to seconds, and subtracting the offset moves the epoch from 1601 to 1970. Skipping either step gives the 2384-style error. The `id` is not determinable from the number. It is a database key, not time-derived.

---

#### Freelist: what deleting a row leaves behind

I inserted 300 rows with a recognisable filename string, deleted all of them, and counted. Output (observed):

| `secure_delete` | `freelist_count` | `page_count` | rows left | raw-file hits for the string |
| --- | --- | --- | --- | --- |
| OFF | 6 | 8 | 0 | **353** |
| ON | 6 | 8 | 0 | **0** |

```bash
# Debian/Ubuntu: binutils (strings); output observed on the OFF fixture
strings -a -t d fl_OFF.db | grep -c 'payroll_Q1.xlsx'                       # 353
strings -a fl_OFF.db | grep -o 'http://cloud.example/share/[0-9]*/payroll_Q1.xlsx' | sort -u | wc -l   # 300
```

- *Reading it:* `freelist_count > 0` means released pages exist. The 353 hits against 300 distinct URLs show that raw byte search **overcounts**. Stale copies were left behind when rows moved between pages during inserts [Inference]. Deduplicate before you count.
- *Setting not recorded in the file:* whether remnants survive depends on the writer's `secure_delete` setting, which I could not find in the database file [Inference]. Chrome and Firefox ship their own SQLite, so your tool's default tells you nothing about theirs. On my Ubuntu build, a fresh connection reported `secure_delete = 1` (ON), the opposite of what many examiners assume. Measure remnants. Do not assume them.
- *Not run here:* the SQLite CLI's `.recover` command could not be run in my environment, so I report no output for it.

**Hex view of the WAL (observed).** Here are the first 16 bytes of the fixture's `-wal` file. Read them with your struct-layout skills:

```
0000000 37 7f 06 82 00 2d e2 18 00 00 10 00 00 00 00 00
```

`37 7f 06 82` is the WAL magic number (big-endian `0x377f0682`). `00 2d e2 18` is the SQLite version, 3007000. `00 00 10 00` is the page size, 4096. A 3-frame file was 32 + 3×(24 + 4096) = 12392 bytes, which matched the observed size. A WAL that is too small or has the wrong magic is damaged, not "empty".

---

#### Misconception repair

**Failed path (wrong hypothesis):** *"Uploads appear in History."*

**Killing evidence:** the visit row for `http://upload.example/send` exists, but `.schema` shows no table or column recording a file name sent (observed: `visits` has `id, url, visit_time, from_visit, transition`). The only file-bearing table, `downloads`, is inbound. A visit proves the page loaded. It does not prove a file was sent. **Status: unsupported** until other evidence (request traffic or cloud-side artifacts, covered later) supports it.

**Second misconception: "A cleared history leaves nothing."** Clearing deletes rows. Deleted rows can persist in free pages, in the `-wal`, or in stale page copies, depending on the settings above. The correct statement is "nothing recovered *within this scope*", not "nothing existed".

**Finding template (claim, support, falsifier):**

| Claim (one testable sentence) | Supporting artifact | Falsifying artifact | Status |
| --- | --- | --- | --- |
| User loaded `upload.example/send` at 10:00 UTC | `visits` row 2 (fixture) | a clock-skew bound that moves it out of the window | observed |
| User uploaded a file there | none in History | any request or cloud record contradicting or confirming | unsupported |
| History was cleared | `freelist_count > 0` with remnants | a clean database with zero free pages | inferred |

---

### Exit Check (Production & Transfer)

> [!question] Explain  
> In two or three sentences, explain *why* a copy of `History` alone can return fewer rows than the live browser saw, and *why* `freelist_count = 0` on a copy still does not prove nothing was deleted.

> [!check]- Answer & Why  
> Recent commits are appended to the `-wal` file and only merged into `History` at a checkpoint, so a db-only copy lacks anything not yet merged (observed: 1 row vs 2). `freelist_count = 0` shows no *free pages*, but deleted cells can remain inside still-allocated pages, and a checkpoint or secure-delete setting may have already overwritten remnants. So zero free pages limits what one search can find. It does not rule out earlier deletion.

> [!question] Transfer  
> A Firefox `places.sqlite` and its `places.sqlite-wal` are both recovered. The newest `moz_historyvisits.visit_date` is `1427191200000000`. (a) Convert it. (b) The same `-wal` is 0 bytes. Write one scoped absence statement about visits after that time.

> [!check]- Answer & Why  
> (a) Firefox uses Unix microseconds, so no 1601 offset: 1427191200000000 / 1,000,000 = 1427191200 → **2015-03-24 10:00:00 UTC**. Applying the Chrome offset would give a nonsense 1970s date. That is the recognisable wrong-epoch signal.  
> (b) *"Within `places.sqlite` and a zero-byte `places.sqlite-wal` recovered from the image, no visit after 10:00:00 UTC was found; free pages were [searched/not searched]; Internet Explorer's ESE store was not examined."* It states the scope, names what was not searched, and avoids "the user did not browse after 10:00".

---

### Retention Anchors

**Core primitives**

- Chrome: `urls`, `visits`, `downloads`. `downloads` is inbound only.
- Chrome time = WebKit microseconds since 1601. Subtract 11644473600 after dividing by 1,000,000. Firefox time = Unix microseconds.
- `-wal` = newest committed changes not yet merged. Freelist = released pages that may still hold old bytes.

**Causal edges**

- Commit → WAL frame → (checkpoint) → main file. A db-only copy misses un-merged frames.
- DELETE → cell or page released, not necessarily zeroed. The writer's `secure_delete` setting decides remnants, and it is not stored in the database file [Inference].
- Opening a copy with a WAL can change it. Hash first and work on a copy.
- Wrong epoch → impossible dates (e.g. 2384) → re-triage.

**Boundary conditions**

- History proves a page loaded. It never proves a file was sent, so uploads are inferred from other evidence.
- Absence statements must name sidecars included, free space searched, and browsers not covered.
- 2015-era Chrome may use `History-journal` instead of `-wal` [Inference]. Always list the profile directory first.
- All outputs above come from a synthetic fixture. Your case-image rows are yours to observe and record.

**Next:** ch05.it02, Email and Cloud-Sync Client Artifacts in Exfiltration Channels on Disk.
