## Super-Timelines with plaso and Pivoting

### Advance Organizer

**Goal.** Turn a disk image into one sorted, searchable list of timestamped events (a *super-timeline*). Shrink it to a short window around an *anchor* (a known time or path). Then *pivot* (use a time or path from one row to pull in related rows) and write down what the rows do and do not prove.

**Refreshers.** In ch03.it02 you turned `fls -m` output (a bodyfile) into a readable timeline with `mactime`. plaso does the same two-stage job with many more input formats. In ch00.it04 you learned that every finding is a one-sentence *claim*, plus a *supporting* artifact, plus a *falsifying* artifact, plus a status (observed, inferred or unsupported).

**Use this when** the question has a time or a path to hang on ("what was copied, and when?") and one data source will not answer it.

**Environment (record every line in your notes):**

| Item | Value |
| --- | --- |
| Base | Kali rolling |
| Image | NIST CFReDS Data Leakage Case, PC image |
| plaso source, route A | `apt`, if packaged. Packaged plaso on Kali/Debian frequently lags behind upstream. |
| plaso source, route B | upstream container `log2timeline/plaso` (free). Upstream shipped release 20260512, and a later pre-release exists. |
| Version | whatever `--version` prints. Write it down; never assume. [pdx](https://web.cecs.pdx.edu/~dmcgrath/courses/Su26/forensics/plaso.html)[forensicfocus](https://www.forensicfocus.com/news/digital-forensics-round-up-may-20-2026/) |

The PC image comes as an EnCase image in four segments (pc.E01–pc.E04, about 7.28 GB). Get it from the NIST CFReDS archive (`cfreds-archive.nist.gov/data_leakage_case/`). We use the E01 because it carries its own acquisition hash. The DD alternative needs a 7-Zip unpack first. [nist](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html)

> [!note] Provenance: what this unit does and does not show  
> I could not run these commands against the 7.28 GB image while writing. Every command below follows the upstream plaso documentation. Every "Record yours" cell is deliberately empty, with a pass criterion beside it, because I will not print tool output I did not see. The only facts about the case taken from outside are NIST's published scenario notes, which I label as such.

**Timebox: 90 minutes for a novice**

| Step | Budget |
| --- | --- |
| Install, version, hash check (start the hash check and keep going) | 15 min |
| Pass 1 parse, narrow parsers | ≤ 30 min wall clock |
| Export + find anchor | 10 min |
| Slice + pivot | 20 min |
| Ledger | 15 min |

> **Stop and re-triage if** the parse is still running at minute 30. A parse that slow means the parser list is too broad (see Boundary Conditions).

---

> [!question] Entry Prediction  
> A teammate says: "Just run plaso with defaults on the whole image, export everything to CSV, and we'll search it for the leak." Predict two things. (1) What does the default run do? (2) Where does this plan fail, even if it finishes on time?

> [!check]- Answer & Why  
> (1) The default run enables the whole parser set. The plaso docs describe it as going through the entire data set to produce a "kitchen sink" timeline from all discovered files. It reads every file type it recognises, so it is slow and the output is huge. (2) It fails at the question, not at the tool. Volume is not evidence. A claim needs a named supporting artifact and a named falsifier, and "search it later" names neither. You would be hunting through rows with no hypothesis to test. The fix is to choose the parsers and the time window from the question *before* you run anything. [debian](https://sources.debian.org/src/plaso/20190131-1/docs/sources/user/Using-log2timeline.md)

---

### Conceptual Why + Worked Example

#### Three ideas, in order

**1. The pipeline: two tools, one file between them.**

- `log2timeline` reads the image and writes **events** into a *storage file* (`.plaso`). An event is one timestamp plus a description of what that timestamp means. This stage produces nothing a human reads.
- `psort` reads the storage file, sorts it, filters it, and writes text (CSV).
- `pinfo` shows what is inside a storage file without exporting it.

```mermaid
flowchart LR
  IMG["pc.E01 (read-only)"] --> L2T["log2timeline<br/>--parsers filestat,mft"]
  L2T --> PL["pass1.plaso<br/>(event store)"]
  PL --> PINFO["pinfo<br/>events per parser"]
  PL --> PS["psort<br/>--output_time_zone UTC<br/>-o dynamic"]
  PS --> ALL["pass1_all.csv"]
  ALL --> ANC["burst histogram<br/>to find anchor"]
  ANC --> SL["psort --slice anchor<br/>--slice_size minutes"]
  SL --> PIV["pivot by path<br/>and by time"]
  PIV --> LED["Claim / Support /<br/>Falsifier / Status"]
```

**2. Parser selection controls event volume.** A *parser* is a small reader for one file format. It converts that format's internal timestamps into events. Each parser you enable adds rows and runtime, and each parser can only see its own format. Choosing parsers decides which questions the timeline *can* answer.

**3. Time-window pivot filtering.** The window is the anchor time plus or minus a half-width. Choose the half-width as (how long the activity could take) plus (your clock-skew bound). Pivoting means taking one field from a row you trust, a time or a path, and using it as the filter key to pull in rows from other sources.

#### Chosen vs rejected

| Decision | Chosen | Rejected | Why |
| --- | --- | --- | --- |
| Parsers | `filestat,mft` | all parsers | Our question ("what was copied in?") is answered by file-system records. |
| Window | anchor ± minutes | all time | A whole-disk list has no testable claim in it. |
| Image format | E01 | DD | Carries its own hash, which gives integrity for free. |
| Install | container if apt is old | `pip` into system Python | Dependency breakage; the container is isolated. |

What the two parsers contribute:

- `filestat` asks the file-system library for each file's four timestamps (modified, accessed, changed, born).
- `mft` reads the MFT file directly, so it can show `$STANDARD_INFORMATION` and `$FILE_NAME` timestamps separately. That separation is what lets you do the SI/FN disagreement check.

#### Worked example: from the image to a defensible window

**Step 0. Install and record the version.**

```bash
# Debian/Kali. Route A: check what apt offers before installing.
apt-cache search plaso        # find the package name on YOUR Kali
apt-cache policy plaso-tools  # [Unverified] exact name; substitute what search shows
# Route B: upstream container (free)
sudo apt install -y docker.io ewf-tools
alias PLASO='sudo docker run --rm -v "$PWD":/data log2timeline/plaso'
PLASO log2timeline --version
```

*Why:* a timeline you cannot re-run with the same version is not defensible. Container tools are called `log2timeline`, `psort` and `pinfo`; apt packages may use a `.py` suffix.  
**Record yours:** source (apt / container) ____ · version string ____

**Step 1. Verify the image (integrity witness).**

```bash
ewfverify pc.E01      # all four segments must sit in the same directory
```

*Why:* every later claim depends on the image being the image NIST published. Compare the printed hash with the hash NIST lists on the case page. Do not interpret anything until they match. Start this early and let it run.  
**Record yours:** match? yes / no ____

**Step 2. Parse narrowly.**

```bash
PLASO log2timeline --storage-file /data/pass1.plaso \
  --parsers filestat,mft --partitions all --status_view linear /data/pc.E01
PLASO pinfo /data/pass1.plaso
```

*Why:* this deliberately names the parsers. If you omit `--parsers`, you get the default kitchen-sink run. `pinfo` shows events per parser, so you can see what each parser contributed.  
**Pass criterion:** `pinfo` lists non-zero counts for both parsers. A zero for one of them is a parser problem, so investigate before going on.  
**Record yours:** runtime ____ min · filestat ____ · mft ____

**Step 3. Export with one pinned time convention.**

```bash
PLASO psort --output_time_zone UTC -o dynamic -w /data/pass1_all.csv /data/pass1.plaso
```

*Why:* psort outputs UTC by default, and NTFS stores UTC, so UTC rows match the disk. Pinning the flag keeps the convention visible on every run. psort also prints a counter at the end that gives "Stored Events" and "Events Included".  
**Record yours:** stored ____ · included ____ [debian](https://sources.debian.org/src/plaso/20190131-1/docs/sources/user/Using-psort.md)[github](https://github.com/log2timeline/plaso/blob/main/docs/sources/user/Using-psort.md)

**Step 4. Find the anchor from the artifact.** Count how many files were *born* in each minute (`cut -c1-16` keeps `YYYY-MM-DDTHH:MM`), restricted to user-profile paths:

```bash
head -3 pass1_all.csv    # confirm the column order and path style first
grep ',Creation Time,' pass1_all.csv | grep -i '/Users/' \
| cut -c1-16 | sort | uniq -c | sort -rn | head -15
```

*Why:* copying many files creates many births in a short span. Zero matches means my assumed labels differ from your rows. Read `head` and adjust the patterns; do not guess. [Inference] System-generated bursts (installs, updates) will probably compete with the user's, so judge each burst by its paths.  
**Record yours:** top burst minute (UTC) ____ · count ____

**Step 4b. Cross-check against NIST's scenario notes.** NIST's published scenario lists the confidential files being copied from a network drive to the PC's Desktop "S data" folder at 16:28 on 2015-03-23. That time is local to the machine's clock. Our rows are UTC. Compute `offset = scenario local − your burst UTC`. It should be a whole or half hour, give or take a few minutes (the note is minute-granular). If it comes out as something like 3 h 47 m, you have the wrong burst or a skewed clock, so re-triage.  
**Record yours:** offset ____ [scribd](https://www.scribd.com/document/518447859/leakage-answers)

**Step 5. Slice the window around the anchor.**

```bash
PLASO psort --output_time_zone UTC --slice "<anchor UTC, ISO e.g. YYYY-MM-DDTHH:MM:SS>" \
  --slice_size 10 -o dynamic -w /data/pass1_slice.csv /data/pass1.plaso
```

*Why:* the docs show `--slice` taking an ISO time to present "a small time slice based on a particular event of interest". Slice size is in minutes. Confirm with `psort --help`, and check that your anchor row sits near the middle of the slice. If it does not, your time convention is off.  
**Record yours:** rows in slice ____ vs `included` from Step 3 ____ [readthedocs](https://plaso.readthedocs.io/en/latest/sources/user/Log2Timeline-Perl-%28Legacy%29.html)

**Step 6. Pivot twice.**

```bash
grep -F 'S data' pass1_slice.csv | head           # pivot by path
grep -F '<one file name from above>' pass1_all.csv \
| grep -E 'Creation Time|Content Modification Time'   # pivot across parsers
```

For one copied file, compare the filestat rows with the mft rows. Read the message field to see which mft rows come from `$STANDARD_INFORMATION` and which from `$FILE_NAME`.

| Observation | Reading | Status |
| --- | --- | --- |
| Many files: born in a tight window, modified long before | consistent with a **copy** (a copy gets a new birth time and keeps the source's modified time) | inferred |
| Born equals modified | created in place, not copied | observed |
| `$STANDARD_INFORMATION` and `$FILE_NAME` disagree | indicator of tampering, not proof (user-mode code can write one set and not the other) | inferred |

**Step 7. Write the ledger.**

| Claim (one sentence) | Supporting artifact | Falsifier | Status ceiling |
| --- | --- | --- | --- |
| Files were created by copy into a folder named "S data" during the window | born-after-modified pattern in `filestat` + `mft` rows | born == modified, or births spread over days | inferred (timestamps are observed; "copy" is inferred) |
| The files left the machine | none in this timeline | n/a | **unsupported** |
| A specific person did it | none (file-system rows have no identity) | n/a | **unsupported** |

**Absence entry (scoped):** "In `pass1.plaso` (parsers `filestat`, `mft`; window ±10 min), no rows show evidence of a transfer off this machine. This does not rule out a transfer. The enabled parsers cannot see other evidence classes, which later chapters cover."

---

### Faded Example

A teammate asks of the same image: **"Did anything get created in the Desktop folder after the copy finished?"** Fill the blanks, then open the answer.

1. Parsers needed: ____ (reuse or re-run?)
2. Anchor: ____ (from where?)
3. Window: start = ____, end = ____ (how do you pick the end?)
4. Command: `psort --output_time_zone UTC --slice ____ --slice_size ____ ...`
5. Reading rule: which `timestamp_desc` value marks "created", and which two files would make you doubt a *post-copy* claim?
6. Ledger line and absence entry: ____

> [!question] Write your six answers before opening the check.

> [!check]- Answer & Why
>
> 1. `filestat,mft`: the question is about file creation, so pass 1's `.plaso` already covers it. Re-running is wasted time.
> 2. The last birth time in the Step 4 burst, taken from the rows. It is an artifact-derived anchor and does not depend on the notes' clock.
> 3. Start at the burst's last birth. Choose the end from your timebox and clock-skew bound. A wider window is cheap to filter and easy to narrow.
> 4. `--slice "<last burst birth, UTC>" --slice_size <minutes>`. Because the slice is centred on the anchor, read only the rows after it.
> 5. "Creation Time". Doubt the claim if a file's `$STANDARD_INFORMATION` birth is later than `$FILE_NAME`'s, or if its birth equals the earlier burst's. Either one hints at a tampered or reused timestamp, not at a post-copy creation.
> 6. Claim: "N files were created in the Desktop folder after the copy window" (inferred). Absence entry: "None found outside the window in `pass1.plaso` (`filestat,mft`)", scoped to those parsers.

---

### Boundary Conditions & Failure Modes

**The failed path (name it).**

- **Hypothesis:** "More events means more evidence. Run every parser, search later."
- **What kills it:** the Ledger Test. Before reading any row, you must name the artifact that would support your claim and the one that would falsify it. A wide timeline gives you volume, not a named artifact.
- **Measure it yourself (cap 15 minutes):** compare `stored` in Step 3 with the rows in your Step 5 slice and with the rows matching "S data". Record the ratio. Most rows will not touch your claim.
- **Misconception corrected:** "all parsers are equally relevant to every question." Relevance is set by which evidence class answers the question.

**Misconception 2: "The super-timeline answers by itself."** It lists rows. A claim is the sentence you test them against.

| Condition | Symptom | Action |
| --- | --- | --- |
| Parser list too broad | parse not done at minute 30 | stop; re-run with `mft` alone (it reads one file), then add `filestat` |
| Wrong time convention | anchor not near the middle of the slice | pin `--output_time_zone UTC`; re-run Step 5 |
| Clock skew | offset not a whole or half hour | the wrong burst, or a skewed clock; re-pick the burst |
| Evidence class not parsed | question about devices, mail, cloud | write a scoped absence; do not claim "none happened" |

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> On the CFReDS PC image, with the scenario brief only (not the answer key), and a fresh 90-minute timebox:
>
> 1. Produce a burst histogram. Pick an anchor and justify it from the rows.
> 2. Produce a slice and one path pivot.
> 3. Write a three-line ledger (one claim, one unsupported claim, one scoped absence).
>
> Which two statements must your ledger refuse to make?

> [!check]- Answer & Why  
> It must refuse (a) "the files were exfiltrated" and (b) "this user did it". Pass-1 rows are file-system timestamps. They show staging on this machine. They contain no transfer record and no identity. A passing ledger line names the supporting artifact (the born-after-modified rows), the falsifier (born equals modified, or spread-out births), and a status of *inferred*, because "copy" is an interpretation of timestamp semantics. A passing absence entry names parsers, window and image.

> [!question] Transfer  
> You get an ext4 image (from CTF 01) and the question "was anything deleted from `/home/alice` yesterday afternoon?" Which parts of this procedure change, and which stay the same? What does "nothing in the journal" mean if plaso produced no journal rows?

> [!check]- Answer & Why  
> The pipeline, UTC pinning, slice and pivot stay the same. The `mft` parser no longer applies, so the parser list changes: use `filestat` and check `log2timeline --info` for others. `filestat` reads inode timestamps, but a deleted file's name is gone from the directory, so a path pivot will miss it. [Unverified] Check `--info` for any parser mentioning the journal. If none exists, "no journal rows" says nothing about the journal. It only says plaso did not read it. The entry becomes: "No journal-derived events in `pass.plaso` (parsers X; window Y); jbd2 not examined by plaso." Reading the journal itself is a separate step (`istat`/`icat`/journal tooling from ch02).

---

### Retention Anchors

**Decision triggers**

- A time or path anchor exists → narrow parsers, then slice.
- No anchor → burst histogram, but judge each burst by its paths.
- Parse not done at minute 30 → restrict parsers; do not wait.
- Question about an evidence class you did not parse → scoped absence, not "none".

**Invariants**

- plaso stores UTC; pin `--output_time_zone UTC` on every call.
- A claim is one sentence plus a supporting artifact, a falsifier and a status.
- Absence statements carry their scope: parsers, window, image.

**Common error traps**

- Omitting `--parsers` and getting a kitchen-sink run.
- Using the scenario notes' local time as a UTC filter.
- Reading born-after-modified as proof of exfiltration. It is inferred staging.
- Treating `$STANDARD_INFORMATION`/`$FILE_NAME` disagreement as proof instead of an indicator.

**Spiral links.** ch03.it02 bodyfile → mactime is the same two-stage idea with a richer store. ch00.it03 timeboxing is the 30-minute parse trigger.
