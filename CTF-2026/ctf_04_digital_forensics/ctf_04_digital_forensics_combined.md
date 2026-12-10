# CTF 04 — Digital Forensics

## Syllabus

### Forensic Field Discipline
- Evidence Integrity and Read-Only Handling
- Time as Data: Epochs, Zones, and Skew
- Forensic CTF Mechanics: Scoring, Flags, Triage, Timeboxing
- The Claim–Support–Falsifier Ledger

### Disks as Byte Arrays: Sectors and Partitions
- LBA Arithmetic and Parsing an MBR by Hand
- GPT, Unallocated Gaps, and the First Negative Result

### Filesystem Internals: Names, Metadata, and Content
- Name → Record → Data: Directory Entry vs Metadata Record
- NTFS MFT Record Anatomy
- ext4 Inodes, Extents, and the Journal
- Deletion, Recovery, Carving, and Slack

### Timelines: MACB and Super-Timelines
- What M, A, C, and B Actually Record
- Bodyfile and mactime Timelines
- $SI vs $FN and Timestomp Detection
- Super-Timelines with plaso and Pivoting

### Windows User-Activity Artifacts
- Registry Hives as On-Disk Databases
- External Device Evidence: USBSTOR, MountedDevices, setupapi
- File-Open and Folder-Browse Evidence: LNK, Jump Lists, ShellBags
- Execution Evidence: Prefetch, ShimCache, Amcache

### Exfiltration Channels on Disk
- Browser Artifacts in SQLite, Including WAL and Freelist
- Email and Cloud-Sync Client Artifacts
- Event Logs and the USN Change Journal
- Anti-Forensics Residue and Coverage Windows

### Linux and Server-Side Evidence
- Login Records: auth logs, journald, wtmp/btmp
- Shell History and Persistence Traces
- Web and Server Access Logs as Exfiltration Evidence

### Memory Forensics I: Operated Memory Model and Process Lists
- Operated Virtual Memory: Maps, Translation, and What a Dump Is
- Acquisition, Image Formats, and Volatility 3 Symbols
- Process Enumeration: pslist vs psscan vs pstree
- Network, Handles, and File Objects in Memory

### Memory Forensics II: Exfiltration Evidence and Triage
- Command Lines and Console History in Memory
- Injected-Code Triage with malfind
- Extracting Files and Registry from Memory; Disk Cross-Checks
- Memory Timelines and Their Limits

### Defensible Reporting and Unaided Capstones
- Independence and Corroboration of Evidence
- Negative Evidence and Coverage Statements
- Writing the Cited Timeline with a Cannot-Support Section
- Unaided Capstone I: Disk-Only Exfiltration Question
- Unaided Capstone II: Disk, Memory, and Network Corroboration

---

# Forensic Field Discipline

## Evidence Integrity and Read-Only Handling

## Evidence Integrity and Read-Only Handling

### Advance Organizer

**Goal of this unit.** Before you analyze any disk image or memory dump, you will learn to answer one question with proof: *"Can this operation change the evidence bytes?"* You predict first, then check with a hash.

**You need:** one Linux shell skill. A *pipe* (`|`) feeds one command's output into the next, and `grep` filters lines. Nothing else from the shell is new here.

**When this procedure applies:** every time you touch evidence, meaning a disk image, a memory dump, or any file you were handed to answer a question like "what did the user exfiltrate, and when?" It comes first because a timeline built from altered evidence cannot be defended.

**Three ideas this unit introduces:**

| Term | Plain meaning |
| --- | --- |
| **Cryptographic hash** | A function that turns any amount of bytes into a short fixed-length fingerprint. Change one bit of the input and the fingerprint changes completely. It is your *integrity witness*. |
| **Read-only attach vs read-only mount** | *Attach* makes the image file look like a disk to the kernel. *Mount* makes the filesystem inside it browsable. Each step has its own read-only switch, and the two do different jobs. |
| **Image vs file copy** | An *image* is a bit-for-bit copy of the whole disk (raw `dd` format, or the E01 container used by forensic tools). A *file copy* is only what the filesystem currently lists. |

**Environment and versions.** The commands below were run for this unit in an Ubuntu 24.04.5 LTS container. Ubuntu is Debian-family, and these tools have the same names in Kali. You target **Kali rolling**, so record your own versions when you run them.

| Package | Version observed |
| --- | --- |
| coreutils (`sha256sum`) | 9.4 |
| util-linux (`losetup`) | 2.39.3 |
| e2fsprogs (`debugfs`, `mkfs.ext4`) | 1.47.0 |
| ewf-tools (E01) | 20140814-1build3 (`apt install ewf-tools`) |

> **Timebox for a novice:** 40 minutes total.  
> **Stop condition:** if your hash of the downloaded evidence differs from the published value, stop, re-download, and do not analyze. Analyzing evidence that fails its hash check wastes the time you spent.

> [!question] Entry Prediction  
> You have an ext4 disk image whose filesystem was not shut down cleanly (a "dirty" image). You hash it, attach it with plain `losetup -f` (no `-r`), then run `mount -o ro` and unmount. You hash it again. **Will the two hashes match? Commit to an answer before opening the check.**

> [!check]- Answer & Why  
> **They will not match.** `-o ro` tells the filesystem driver to mount read-only, but a driver can still decide to repair a dirty filesystem first. ext4 keeps a *journal*, a write-ahead log (you met this concept earlier). If the journal contains committed-but-unapplied changes, the mount **replays** them into the image, which means writing. The attach step was writable, so nothing below the driver stopped it.
>
> The next sections show that result with real hashes. If you predicted "unchanged," you made the first misconception this unit refutes: *"mounting with `-o ro` guarantees the image bytes are unchanged."*

---

### Conceptual Why + Worked Example

#### Why the steps work: protection lives at the lowest layer you control

Evidence handling is a stack. Each layer can write to the layer below it, so the safest place to block writes is **as low as you can reach**.

```mermaid
flowchart TD
  A["Image file on disk<br/>(sha256 recorded here)"] --> B["losetup -r<br/>read-only ATTACH<br/>kernel refuses ALL writes"]
  B --> C["/dev/loopN<br/>looks like a disk"]
  C --> D["mount -o ro,noload<br/>read-only MOUNT<br/>driver told: do not replay journal"]
  D --> E["Browse files<br/>in /mnt"]
  C -. "plain mount: driver may replay journal (WRITE)" .-> A
  B -. "with -r the replay is refused, mount fails" .-> C
```

- `losetup -r` sets the attach read-only. Even if a later step *tries* to write, the kernel refuses. This is your **guarantee**.
- `mount -o ro,noload` is your **courtesy to the filesystem**. `noload` means "do not process the journal." It lets the mount *succeed* on a dirty ext4 filesystem instead of failing.
- A hash before and after is your **proof**. You do not need to trust the layers, because you measure the result.

**Why a hash can serve as the proof.** A cryptographic hash such as SHA-256 maps any input to 256 bits. Equal hashes mean the bytes are, for practical purposes, identical. Different hashes mean at least one byte differs. It witnesses one thing only: *these bytes are the same bytes I hashed earlier.* It does not witness that the bytes were ever genuine. Keep that in mind, because it is the second misconception below.

#### Worked example: one dirty ext4 image, three handlings

This is a lab you build yourself, so you see the failure instead of taking it on faith. It is a learner-built image, not a retired challenge. The real archived artifact comes after it.

**Step 1: build a dirty ext4 image.** `debugfs` writes a journal transaction *without* applying it, which leaves the filesystem flagged as needing recovery.

```bash
# Ubuntu 24.04 container (Debian-family); e2fsprogs 1.47.0, coreutils 9.4
truncate -s 64M dirty.img
mkfs.ext4 -q -F -O has_journal -L LAB dirty.img
printf 'jo\njw -b 300 /dev/zero\njc\n' > cmds.txt
debugfs -w -f cmds.txt dirty.img
dumpe2fs -h dirty.img 2>/dev/null | grep -Ei 'features|state|journal (features|start)'
sha256sum dirty.img | tee before.sha
```

Observed (trimmed): the feature list contains `needs_recovery`, `Journal start: 1`, and

```
2048fe70b6c0b8eae0d2a59cf0d835a9bf77aa1c46dfcdc0f04246656205c6d6  dirty.img
```

*Rationale:* `needs_recovery` plus a non-zero journal start means unapplied journal content exists. That is the trigger condition for a write-on-mount.

**Step 2: handling A, the naive handling (writable attach, `-o ro` mount).**

```bash
cp dirty.img A.img
LA=$(losetup -f --show A.img); mount -o ro $LA mnt; echo mount_rc=$?
umount mnt; losetup -d $LA
sha256sum A.img
cmp -l dirty.img A.img | wc -l
```

Observed: `mount_rc=0`, hash `4c114e3a…c3d16`, and **15 bytes differ** from the original. `needs_recovery` is gone from the feature list.

*Rationale:* the mount "succeeded" and `-o ro` was honored for your *browsing*, yet the driver replayed the journal first. Fifteen changed bytes out of 67,108,864 are enough to change the entire fingerprint. This is the **failed path**: the wrong hypothesis "`-o ro` cannot alter the image" is killed by a hash diff.

**Step 3: handling B, read-only attach with a plain `-o ro` mount.**

```bash
LB=$(losetup -r -f --show dirty.img); mount -o ro $LB mnt; echo mount_rc=$?
```

Observed: `mount_rc=32` and `mount: cannot mount /dev/loop0 read-only`. The kernel log says: `INFO: recovery required on readonly filesystem` and `write access unavailable, cannot proceed (try mounting with noload)`.

*Rationale:* the kernel *tried* to replay and was blocked by the read-only attach. The evidence stays intact, but you cannot browse. [Inference] The exact message wording can vary between kernel versions, so read your own `dmesg`.

**Step 4: handling C, the chosen method (`losetup -r` plus `-o ro,noload`).**

```bash
cp dirty.img C.img
LC=$(losetup -r -f --show C.img); mount -o ro,noload $LC mnt; echo mount_rc=$?; ls mnt
umount mnt; losetup -d $LC
sha256sum C.img; cat before.sha
```

Observed: `mount_rc=0`, `ls` shows `lost+found`, and `C.img` has hash `2048fe70…6c6d6`, **identical** to `before.sha`.

*Rationale:* the attach blocks any write, and `noload` stops the driver from even attempting a replay, so the mount succeeds. I also tested the in-between case (writable attach, `-o ro,noload`) and the hash again matched. Two protections agreeing is better than one, and the hash settles it.

**Decision summary.**

| Option | Result on dirty ext4 | Decision |
| --- | --- | --- |
| Writable attach + `-o ro` | Hash changed (15 bytes) | **Rejected.** Replay writes. |
| Read-only attach + `-o ro` | Mount refused | Safe but unusable. |
| Read-only attach + `-o ro,noload` | Hash unchanged, mount works | **Chosen.** |

**Plain `mount` was rejected** because journaling filesystems may replay on mount, and you do not assume that, you observe it.

#### Why the hash cannot prove authenticity

Look back at `A.img`. After handling A, `sha256sum` gives a perfectly valid hash, but it is a hash of the **altered** bytes. A hash computed after tampering still matches itself forever. This refutes the second misconception: *"a hash proves the evidence is authentic."* It proves only that the bytes are unchanged **since the moment you hashed them**. Authenticity depends on *when* and *by whom* the first hash was taken.

#### Image vs file copy, observed

```bash
truncate -s 32M f.img && mkfs.ext4 -q -F -L F f.img
LF=$(losetup -f --show f.img); mount $LF mnt
printf 'LAB-MARKER-7f3a exfil-notes-draft\n' > mnt/draft.txt; sync
rm mnt/draft.txt; sync
mkdir -p /tmp/filecopy; cp -a mnt/. /tmp/filecopy/
umount mnt; losetup -d $LF
ls -A /tmp/filecopy
grep -a -b -o 'LAB-MARKER-7f3a' f.img
```

Observed: the file copy contains only `lost+found`, while the raw image still contains the marker at byte position `6344704`.

*Rationale:* deleting a file removes its *listing*, not necessarily its data. A copy of "the files" misses that. A raw image keeps every byte. This is why forensics acquires an **image**.

#### E01: an image with a built-in witness

E01 is a container format from the EnCase forensic tool, written by free tools in `ewf-tools`. It stores the data (optionally compressed) plus the case metadata and a hash of the contents.

```bash
# ewf-tools 20140814-1build3
ewfacquire -u -t lab -c none -C case1 -D "lab img" -e shide -E ev1 -N notes \
  -m fixed -M logical -f encase6 -S 1.5GiB -d sha256 -b 64 dirty.img
ewfverify -d sha256 lab.E01
```

Observed: the acquisition reports a content SHA-256 of `2048fe70…6c6d6`, identical to the raw hash. `ewfverify` ends with `ewfverify: SUCCESS`. The E01 file itself is 67,136,896 bytes, and `sha256sum lab.E01` gives `eb7125a30755cda2…`. **That differs from the content hash because the file is a wrapper.** Always say which one you are citing: the container file or the data inside.

#### The real artifact: NIST CFReDS "Hacking Case"

The Hacking Case is a retired, publicly archived practice image (a Windows disk, file names `SCHARDT.001` and following segments). Your job here is only **integrity verification**. Do not analyze yet.

```bash
# Kali rolling; coreutils sha256sum / md5sum. Record versions at run time.
md5sum SCHARDT.00*          # compare with the value(s) on the CFReDS page
sha256sum SCHARDT.00* | tee schardt.sha256   # YOUR own baseline
```

> **Author's note on honesty:** this download was not run in the author's sandbox, so no output is shown here. Take the published hash(es) **from the CFReDS page itself** (search "CFReDS Hacking Case" at cfreds.nist.gov) and never from this unit. [Unverified] NIST has historically published MD5 values for this case, and the exact segment layout is for you to confirm on the page. MD5 can be matched to the publisher's value, but **also record a SHA-256 of your own at first contact** as your baseline, since MD5 is weak against deliberate collisions.

**Failed path stated plainly.** Wrong hypothesis: *"`-o ro` guarantees the image bytes are unchanged."* The evidence that kills it is the `A.img` hash diff above. It corrects the misconception that mount options are a write blocker.

**Free equivalent, labeled.** Professionals often use a *hardware write blocker*, a device that physically refuses write commands to a real disk. Where one is unavailable, `losetup -r` is the **free software equivalent**. [Inference] It is weaker as a procedural control, because it protects only what you attach through it, so organizational policy may still require hardware for physical disks.

---

### Faded Example

You must verify and handle a fresh image, `case2.img`. Fill in each blank and keep the order: some steps are only valid *before* others.

```bash
# 1. Record the baseline BEFORE any other command touches the file
______ case2.img | tee case2.before

# 2. Work on a copy, never the original
cp case2.img work.img

# 3. Attach the COPY with the kernel refusing writes
L=$(______ -f --show work.img)

# 4. Mount it browse-only, and skip journal replay
mount -o ______ $L /mnt

# 5. Look around, then release in reverse order
umount /mnt
losetup -d $L

# 6. Prove the original and the copy are unchanged
______ case2.img work.img
```

> [!question]  
> Fill in the four blanks (blank 1, blank 3 with its flag, blank 4's option list, blank 6). Then state which single step would invalidate the whole procedure if you swapped steps 1 and 2, and why.

> [!check]- Answer & Why
>
> 1. `sha256sum case2.img`: baseline first, so any later change is detectable.
> 2. `losetup -r -f --show work.img`: the `-r` is the read-only attach.
> 3. `ro,noload`: read-only mount, no journal replay.
> 4. `sha256sum case2.img work.img`: both hashes should equal `case2.before`.
>
> **Swapping steps 1 and 2:** if you copy before hashing, your baseline describes whatever the file looked like *after* anything that happened in between. A hash taken late can only witness "unchanged since *then*," not "unchanged since acquisition." Order is part of the evidence.
>
> **Why work on a copy:** if something goes wrong (as in handling A), you recopy from the hashed original instead of losing it.

---

### Boundary Conditions & Failure Modes

- **`noload` is an ext3/ext4 option.** Other filesystems handle dirty state differently. [Inference] The same *principle* applies (attach read-only first), but each filesystem's mount options differ, so check its documentation and hash before and after.
- **The kernel version can change messages.** Your `dmesg` text may differ from the observed text. The hash result is what you trust.
- **A hash only covers what you hashed.** Hashing the E01 *wrapper* and hashing the *contents* are different claims. Name which one.
- **Late hashing proves little.** If the first hash is taken after tampering, it is a valid fingerprint of altered evidence.
- **Large images take time.** A hash is a full read. Plan it into your timebox, and never skip it to save minutes.
- **Mismatch on a handling you expected to be safe means stop.** Discard the working copy, recopy from the hashed original, and re-run. If the *original* fails its hash, re-download or re-acquire instead of analyzing.
- **Free vs hardware:** `losetup -r` is a software control. It does not protect a physical disk that was plugged in writable and mounted by your desktop's auto-mount. Check that auto-mount is off.

---

### Exit Check (Unassisted Problem & Transfer)

**Setup (build it yourself).** Use the builder from the worked example to create `exit.img` and record `sha256sum exit.img`.

> [!question]  
> **Part 1: unassisted.** Without running anything, predict whether `exit.img`'s hash will change for each handling, then run them to check.  
> (a) `cp exit.img backup.img` (hash `exit.img`)  
> (b) `losetup -r` + `mount -o ro,noload`  
> (c) `losetup` (writable) + `mount -o ro`  
> (d) `losetup -r` + `mount -o ro`
>
> **Part 2: transfer.** A colleague writes in a case note: *"Mounted the image with -o ro. The hash matches the published value, so the evidence is authentic and unaltered."* Name the two errors and say what they should have written.

> [!check]- Answer & Why  
> **Part 1.**  
> (a) **Unchanged.** Copying only *reads* the source.  
> (b) **Unchanged.** The attach blocks writes and `noload` avoids replay. Matched in the worked example.  
> (c) **Changed** (on a dirty image). The attach was writable, so the driver's replay wrote to it.  
> (d) **Unchanged, but mount fails.** The kernel refuses the replay and aborts, as in handling B.
>
> **Part 2.**  
> *Error 1:* `-o ro` is not a write protection. A hash match only helps if the mount happened **after** the hash and the attach was read-only. They stated the wrong control.  
> *Error 2:* a hash match proves the bytes are the same as the bytes the **publisher** hashed. It does not prove the original disk was genuine or unmodified before that point.  
> A defensible note: *"Image verified against the publisher's value; read-only attach via losetup -r; mounted ro,noload; SHA-256 before and after recorded and identical. This shows no change since hashing, not authenticity of the original."*

---

### Retention Anchors

**Decision triggers**

- See a filesystem journal or a dirty flag → attach read-only, mount `ro,noload`, and hash before and after.
- See "published hash" → verify it first; if it differs, stop and re-download.
- See an image and a file listing that disagree (deleted data present in the image) → an image holds bytes a file copy loses.

**Invariants**

- Hash first, then copy, then work only on the copy.
- Protection goes at the lowest layer: `losetup -r`.
- Measure, do not assume: the hash result is the proof.

**Common error traps**

- "`-o ro` means safe" is false. Replay is a write.
- "Hash matched, therefore authentic" is false. It means unchanged since hashing.
- Citing the E01 file hash when you meant the content hash (or the reverse).
- Taking the "published" hash from a secondary page instead of the original.

**Next:** ch00.it02 (Time as Data: Epochs, Zones, and Skew in Forensic Field Discipline).

## Time as Data: Epochs, Zones, and Skew

## Time as Data: Epochs, Zones, and Skew

### Advance Organizer

**Where you are.** Chapter 0 (Forensic Field Discipline), unit 2 of 38. Unit 1 covered evidence integrity: attach read-only, hash, never touch the original. This unit covers the next problem. Once you can safely read an image, every artifact carries a time, and a timeline is only as good as your reading of those times.

**What you already have.** Two refreshers, one sentence each:

- *Hexdump and struct layout (CTF 01):* a field is a run of bytes at a known offset, and `struct.unpack` turns it into a number.
- *Read-level Python:* you can read `struct`, `datetime` and `timedelta` calls and predict what they do. You will not write production code here.

**Problem solved.** The course goal is a defensible timeline for "what did the user exfiltrate, and when". Every row of that timeline begins as raw bytes that mean nothing until you know three things: the **unit** (seconds? 100-nanosecond ticks?), the **epoch** (the zero point), and the **zone rule** (is the number UTC or local time?). Get any one wrong and the row is silently wrong, and nothing errors.

**Three new ideas (budget: 3):**

1. Unix epoch versus Windows FILETIME.
2. UTC versus local time, depending on the format that stored the value.
3. Clock skew as a bounded, measurable error.

**Time budget for a novice: 60 minutes.** About 15 to read, 20 to run the worked example, 15 for the faded step, 10 for the exit check.

> [!warning] Provenance: read this before trusting any bytes below  
> The artifact family is the retired NIST CFReDS **Hacking Case** (a Dell laptop image published as `4Dell Latitude CPi.E01/E02`). The published answer sheet gives the install date as 08/19/04 05:48:27PM and the timezone as Central Daylight Time (-05hrs GMT). My sandbox had no network, so I could **not** extract raw bytes from the image. The 8-byte values below are **constructed by me** from that published time, then decoded by real code. They show the method. They are not a hexdump of the image. Locating real timestamp bytes inside an image is a later unit's job. Everything labelled *Observed* was run by me. [nist](https://cfreds-archive.nist.gov/images/TestAnswers.pdf)[nist](https://cfreds-archive.nist.gov/images/TestAnswers.pdf)

---

> [!question] Entry Prediction  
> A laptop's clock is set to Central Daylight Time (UTC−5). At one real moment, 17:48 on its wall clock, the user saves file A to the laptop's **NTFS** disk and file B to a **FAT** USB stick. You decode both raw timestamp fields with no conversion at all. **Do the two decoded times match?** Commit to yes or no, and say which one you expect to look "off" and by how much.

> [!check]- Answer & Why  
> **No. They differ by 5 hours.** NTFS stores its timestamp as UTC, so file A decodes to about 22:48. FAT stores the machine's *local clock reading* with no zone information, so file B decodes to about 17:48. Both are correct for their own format. A reader who assumes "all timestamps are the same kind of thing" is wrong about one of them, and an investigator who merges them sorts a 5-hour phantom gap into the timeline. The rest of the unit is the machinery for not making that mistake.

---

### Concrete-to-Abstract Model

**Concrete first: one instant, three encodings.** I fixed one instant: 2004-08-19 17:48:27 CDT, which is 22:48:27 UTC. Here is how three formats would store it.

| Format | What is stored | Unit | Zero point (epoch) | Zone rule |
| --- | --- | --- | --- | --- |
| **NTFS FILETIME** | 8 bytes, unsigned integer | 100 ns "ticks" | 1601-01-01 00:00:00 **UTC** | **UTC** |
| **Unix epoch** | integer (commonly 4 or 8 bytes) | 1 second | 1970-01-01 00:00:00 **UTC** | **UTC** |
| **FAT** | two packed 16-bit fields (date, time) | 2 seconds | calendar fields, year offset from 1980 | **Local clock reading, no zone recorded** |

The gap between the two epochs is a fixed 11,644,473,600 seconds (confirmed in the output below). This is why a wrong-epoch mistake produces garbage dates instead of a small error.

**Representational: the pipeline.**

```mermaid
flowchart LR
  A["Raw bytes in the artifact"] --> B{"Which format stored them?"}
  B -->|"NTFS: 8 bytes"| C["ticks / 10^7 seconds after 1601-01-01 UTC"]
  B -->|"Unix-style integer"| D["seconds after 1970-01-01 UTC"]
  B -->|"FAT: 2 + 2 bytes"| E["local clock fields, NO zone"]
  C --> G["UTC datetime"]
  D --> G
  E -->|"zone taken from SEPARATE evidence"| G
  G --> H["Timeline row: UTC + source artifact + skew note"]
  R["Trusted reference reading"] --> S["skew = machine clock minus reference"]
  S --> H
```

**Abstract: the invariant.**

> Every stored time is a triple **(unit, epoch, zone rule)**. A raw value without all three is not yet a time.

For FILETIME the arithmetic is

$$
t_{\text{UTC}} = \text{1601-01-01T00:00:00Z} + \frac{\text{ticks}}{10^{7}}\ \text{seconds}
$$

and for a Unix value $s$ it is $t_{\text{UTC}} = \text{1970-01-01T00:00:00Z} + s$ seconds.

**Decision, with the rejected alternative.** *Chosen:* normalise every value to UTC at **ingest**, the moment you first decode it. Store UTC plus a note of the source format. *Rejected:* convert at display time, keeping raw local values in the table. Reason: with mixed zones in one table, sorting by the stored value orders FAT rows by local time and NTFS rows by UTC. The sort looks fine and is wrong, and nothing warns you.

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: decode 8 bytes, step by step

**Trigger artifact.** You are handed 8 bytes from a record (here, constructed from the Hacking Case install time, see the provenance box). You must produce a UTC string.

> **Environment (Observed).** Ubuntu 24.04.5 LTS container, `python3` 3.12.3, standard library only (`struct`, `datetime`). I did **not** run this on Debian stable. The calls used are stable across Python 3.x, so Debian's `python3` should behave the same, but re-run it and compare. No licensed tool or hardware needed.

```python
import struct
from datetime import datetime, timedelta, timezone

UTC = timezone.utc
FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)

def filetime_to_utc(raw8: bytes) -> datetime:
    (ticks,) = struct.unpack("<Q", raw8)   # 8 bytes -> one unsigned 64-bit integer
    return FILETIME_EPOCH + timedelta(microseconds=ticks // 10)  # 10 ticks = 1 microsecond

def unix_to_utc(secs: int) -> datetime:
    return datetime.fromtimestamp(secs, tz=UTC)

raw = bytes.fromhex("80 2f f4 a3 3e 86 c4 01")
print(filetime_to_utc(raw).isoformat())
print(unix_to_utc(1092955707).isoformat())
```

**Observed output:**

```
2004-08-19T22:48:27+00:00
2004-08-19T22:48:27+00:00
```

**Why each step is there:**

1. **`"<Q"`:** `Q` means "unsigned 64-bit integer", which matches the 8-byte width. The `<` means the least-significant byte is stored first, the way CTF 01 struct layouts read. That is why the printed bytes `80 2f f4 a3 3e 86 c4 01` become the integer `0x01c4863ea3f42f80` (127374293070000000 in decimal).
2. **`// 10`:** FILETIME counts 100 ns ticks, and `timedelta` takes microseconds, so 10 ticks make 1 microsecond.
3. **`FILETIME_EPOCH`:** the zero point is 1601, not 1970. This is the only difference between the two functions' logic.
4. **Result is UTC:** NTFS stores UTC, so the decoded value is already UTC. No offset is applied. The 5-hour shift between the answer sheet's 17:48:27 and this 22:48:27 is the zone, not an error.

**Why decoding right matters: I broke it on purpose (Observed):**

| Mistake | What Python did |
| --- | --- |
| Treat the FILETIME integer as Unix seconds | `OSError: [Errno 75] Value too large for defined data type` |
| Read the same bytes the other way round (`">Q"`) | `OverflowError: date value out of range` |
| All-zero bytes | `1601-01-01T00:00:00+00:00` |
| Decode correctly, then wrongly stick `-05:00` on the UTC result | `2004-08-19T22:48:27-05:00` (silently wrong by 5 h, no error) |

The first two fail loudly, which is good. The last one is the dangerous kind: it prints a plausible date. **Stop and re-triage if** a decoded date lands in **1601 or 1970** (an unset field or the wrong epoch), is far in the future (wrong byte order), or falls after **2004-09-20**, the date the case says the laptop was found (09/20/04). Re-check epoch and byte order before you believe the data. [hatenablog](https://zarat.hatenablog.com/entry/2021/12/19/223735)

#### Faded step

> [!question]  
> Your decoder from above gets these 8 bytes: `80 c3 86 1a 23 8c c4 01`. (Constructed by me, not from the image.)  
> (a) Decode them to UTC. Do **not** apply any offset.  
> (b) The earlier install time was 2004-08-19T22:48:27Z. How long between the two?  
> (c) What do you write in the timeline's zone column, and why?

> [!check]- Answer & Why  
> (a) **2004-08-27T10:46:27+00:00** (Observed). Same function, same epoch (1601), same `"<Q"`. Only the input changed.  
> (b) **7 days, 11:58:00** (Observed). Subtracting two UTC values is safe because both share one zone rule. Subtracting a UTC value from a FAT local value would not be.  
> (c) **UTC.** The decoded value is NTFS-style FILETIME, so the format guarantees UTC. You do not need a write-up to tell you the zone, and in practice you should not trust one. The published shutdown answer is 2004/08/27-10:46:27, but that write-up does not label a zone. A displayed time with no zone label is unusable until you decode the original. [exploit-db](https://exploit-db.com/docs/48254)

#### The failed path: "a timestamp is when the event happened"

**Hypothesis (wrong):** the time in an artifact is the true wall-clock time of the event.

**What kills it: a reading you can check against a reference.** A timestamp is **what the machine's clock said** when it wrote the field. The machine's clock may be off. Two tests expose that:

- Find a moment where the machine recorded its own time and an independent trustworthy source recorded the same moment. Examples: a server's HTTP `Date:` header for a download, against the downloaded file's stored time on the machine.
- Compute $\text{skew} = t_{\text{machine}} - t_{\text{reference}}$.

> **Illustrative arithmetic. These numbers are NOT read from the Hacking Case image; I found no published skew reading for it.** Reference 15:00:00Z, machine clock 15:07:30Z, so skew = 450 s (Observed from the arithmetic). A file stamped 2004-09-18T03:00:00Z becomes 02:52:30Z once corrected. That correction holds **only if the skew was constant**. A drifting clock needs several readings across time.

Skew is therefore a **bounded, measurable error**: "about 450 s, ± a few seconds from header resolution and network delay", not "unknown" and not "zero".

**Related trap, seen in real write-ups.** For this same case I found three public renderings of the install time. The NIST sheet gives 5:48:27 PM and says CDT (UTC−5). A blog labels 12:48:27 PM (UTC). A third says a nearby file was created 6:04PM CST. [Inference] The blog's value is exactly 5 hours earlier than NIST's, which is what you would get by subtracting the offset from a time that was already local, a double conversion. "CST" is UTC−6, which contradicts the case's own CDT setting. I cannot resolve this without the raw bytes. The lesson holds anyway: **a label is a claim, not evidence.** [vercel](https://bakeery.vercel.app/blog/hacking-case)[blogspot](https://betweentwodfirns.blogspot.com/2016/04/)

#### Misconception repair

| Misconception | Refutation | Evidence |
| --- | --- | --- |
| "A timestamp records the true time." | It records the machine's clock reading, which may be skewed. | Skew arithmetic above. |
| "All filesystems store UTC." | FAT stores local time with no zone, and only 2-second resolution. | Next block. |

**Observed (FAT, constructed bytes, same Ubuntu/Python 3.12.3 environment).** I asked the packer for 17:48:**27** on 2004-08-19:

```
packed bytes: 13 31 0d 8e
decoded     : 2004-08-19T17:48:26 tzinfo = None
```

Two lessons. The decoded result is **naive**: `tzinfo = None`, meaning Python has no zone to attach because the format never stored one. And the odd second **27 became 26**, because FAT stores seconds in units of 2. FAT's zone must come from separate evidence (such as the machine's timezone setting), and that is itself an assumption you state.

---

### Exit Check (Production & Transfer)

> [!question]  
> **Part 1 (causal).** In your own words, explain why converting to local time at *display* time, instead of normalising to UTC at *ingest*, can reorder events without any error message.
>
> **Part 2 (transfer).** The machine's zone setting is CDT (UTC−5). One timeline row comes from an NTFS FILETIME that decodes to 2004-08-19T22:48:27Z. Another comes from a FAT stick showing 2004-08-19 17:48:26 with no zone. An analyst writes: "The FAT file was written first, one second before the NTFS file." Write the UTC value for the FAT row, then say which parts of that sentence the evidence **does** support and which it **cannot** support.

> [!check]- Answer & Why  
> **Part 1.** If the table holds raw values from mixed formats, a sort or comparison treats them as one kind of number. FAT values are local clock readings and NTFS values are UTC, so they sit on different scales, and any comparison between them is off by the zone offset. In the example it is 5 hours. The result still looks like a clean ordered list, so nothing alerts you. Normalising to UTC at ingest forces every row onto one scale once, at the point where you still know each row's format.
>
> **Part 2.** FAT value as UTC: 17:48:26 CDT + 5 h = **2004-08-19T22:48:26Z**. This assumes the stick was written on a machine set to CDT. That is an assumption, because the FAT stamp does not carry a zone.
>
> *Supported:* if that assumption holds, the two stamps differ by about one second, and the FAT one reads earlier.  
> *Not supported:*
>
> - **"Written first."** FAT stores only even seconds, so its real value could be 22:48:26 or 22:48:27. A one-second difference sits inside the format's own rounding.
> - **True order.** Each stamp is a machine clock reading, and skew is unmeasured.
> - **Same machine.** Nothing here shows both writes used the same clock.
>
> The defensible sentence is "the two writes are within about a second of each other by their stamps; their true order cannot be established from these two artifacts." Saying what the evidence cannot support is part of the result.

---

### Retention Anchors

**Core primitives**

- A stored time is **(unit, epoch, zone rule)**.
- FILETIME is 8 bytes of 100 ns ticks since 1601-01-01 UTC. A Unix value is seconds since 1970-01-01 UTC. The epochs differ by 11,644,473,600 s.
- NTFS stores UTC. FAT stores local clock readings with no zone and 2-second resolution.
- Skew is machine clock minus trusted reference, reported with an uncertainty.

**Causal edges**

- Wrong epoch leads to absurd years. Wrong byte order leads to out-of-range dates. A wrong zone label leads to a plausible but wrong time, the dangerous case.
- Mixed zones in one table lead to silently corrupted ordering, so normalise to UTC at ingest.
- A stamp is a machine clock reading, so claims about true time need a skew estimate.

**Boundary conditions**

- The unit's bytes are **constructed** from published answer-sheet times, not extracted from the image.
- A constant-skew correction fails if the clock drifted.
- A FAT zone is an assumption you must state, not a fact the format provides.

**Time budget and stop rule.** 60 minutes. Stop and re-check epoch and byte order if a decoded date falls in 1601 or 1970, or after 2004-09-20 for this case, or if your only evidence for a zone is somebody's write-up.

**Spiral link (ch00.it01).** Hash the image before and after you work. If your timestamp conversions ever disagree between sessions, a changed image is one cause you can rule out immediately, because read-only handling plus a matching hash means the bytes did not change.

**Next:** ch00.it03, Forensic CTF Mechanics (scoring, flags, triage, timeboxing).

## Forensic CTF Mechanics: Scoring, Flags, Triage, Timeboxing

## Forensic CTF Mechanics: Scoring, Flags, Triage, Timeboxing

### Advance Organizer

In earlier units you learned what an image is, how to attach one read-only, how to hash it, and how time is stored. Those units covered the evidence. This unit covers the game and the clock around it.

Three new ideas:

1. **Jeopardy scoring and flag format.** What a CTF scoreboard accepts as an answer.
2. **Triage: cheapest discriminating artifact first.** Run the check that costs least and whose result changes your plan the most.
3. **Timebox and re-triage trigger.** A time budget per question, plus a rule that forces a change of approach.

Shell refresher: `|` feeds one command's output into the next, and `grep 'text'` keeps only the lines containing `text`.

> [!question] Entry Prediction  
> You get a 2 GB disk image and the instruction "find the flag." You have 30 minutes. List the first three things you would do, in order. Which would you try first: mount the image and browse it, open a full forensic suite, or run `file` on it? Commit to an order before you open the answer.
>
> > [!check]- Answer & Why  
> > A good order is `file` (seconds), then "does it have a partition table?", then one targeted search tied to the question. Mounting and opening a suite cost minutes and give no hint where to look. `file` costs about a second, and its result decides your next step: decompress, treat as a whole disk, or treat as a single filesystem. If you ranked tools by power, you were thinking "which tool is strongest?" The better question is "which check cheaply tells me where not to look?"

### Chunked Structure & Dual Coding

**Chunk A: Jeopardy scoring and flag format**

| Term | Plain meaning | What it means for you |
| --- | --- | --- |
| Jeopardy board | Independent challenges in categories (Forensics, Web, …), each worth points | You pick which to attempt, so time allocation is your decision |
| Flag | A secret string. Submitting it proves you solved the challenge | It is a receipt for answering a question, not the answer itself |
| Flag format | A fixed shape such as `prefix{body}` | The prefix is a search key you can grep for before you understand anything else |
| Points | The organizers' difficulty signal (some platforms lower them as more teams solve) | A weak hint about effort, not a promise of how long it takes |

Submission is an exact string match. Keep the braces, the case, and any leetspeak spelling (digits swapped for letters). Anything that looks like a flag is a *candidate* until you confirm where it came from.

**Chunk B: The triage ladder (cheapest first)**

| Order | Check | Typical cost | Why it discriminates |
| --- | --- | --- | --- |
| 1 | `file` on the download: type and wrapper layers (gzip, E01, raw) | seconds | Decides whether to decompress or open as an image |
| 2 | Partition table present? (`mmls`) | about a minute | A whole-disk image has one and a single-filesystem image does not, so this chooses the branch |
| 3 | The cheapest artifact that bears on the question (a flag-prefix string search, or a time-bearing file for "when") | minutes | Gives your first evidence, and it is what you will cite |
| Skipped on purpose | Mounting, full-suite ingest, carving everything | tens of minutes | Costs most before you have any hypothesis |

**Chunk C: Timebox and re-triage trigger**

| Term | Rule |
| --- | --- |
| Timebox $T$ | A time budget you set per question *before* starting |
| Re-triage trigger | At $0.25\,T$ with no supported claim, stop and choose a different cheap check |
| Supported claim | Something you have learned *about the answer* and can point to saved output for. "It's a gzip file" is setup, so it does not count |
| Planning drill | 30 minutes: read the statement, list three checks, set $T$, write the trigger |

For a 20-minute box, $0.25 \times 20 = 5$ minutes.

```mermaid
flowchart TD
  S["Read statement: question? flag format?"] --> B["Set timebox T"]
  B --> C1["Check 1: file type and wrapper"]
  C1 --> C2["Check 2: partition table present?"]
  C2 --> C3["Check 3: cheapest artifact for the question"]
  C3 --> D{"Clock at 0.25 T: any supported claim?"}
  D -- yes --> E["Stay on this branch, keep notes"]
  D -- no --> R["Re-triage: choose a different cheap check"]
  R --> C3
  E --> F{"T spent?"}
  F -- no --> C3
  F -- yes --> G["Stop. Write what is known and what was ruled out"]
```

#### Worked Example: picoCTF 2021 "Disk, disk, sleuth!"

This is a retired challenge in picoGym, which needs a free account. Confirm the event is over before you attempt it. The statement is the first artifact. It is worth 110 points, names `srch_strings` from The Sleuth Kit, and has a hint asking whether you have used `file` to learn what a file is. The image is `dds1-alpine.flag.img.gz`. The flag format is `picoCTF{...}`. [github](https://vivian-dai.github.io/PicoCTF2021-Writeup/Forensics/Disk,%20disk,%20sleuth!)

**Box:** 20 minutes for a novice, so the trigger is at 5 minutes.

```bash
# Base image: debian:12 (bookworm) or kalilinux/kali-rolling
# Packages:   file, gzip, sleuthkit (provides srch_strings, mmls), binutils (provides strings)
# Versions:   record yours with the dpkg line below. I did not verify bookworm's versions [Unverified].
apt-get update && apt-get install -y file gzip sleuthkit binutils
dpkg -s file gzip sleuthkit | grep -E '^(Package|Version):'

# Artifact: dds1-alpine.flag.img.gz
sha256sum dds1-alpine.flag.img.gz | tee notes.txt     # integrity witness for the as-downloaded file
chmod a-w dds1-alpine.flag.img.gz

# CHECK 1 (<= 2 min). Stop and re-triage if the type is one you cannot name.
file dds1-alpine.flag.img.gz
gunzip -k dds1-alpine.flag.img.gz                      # -k keeps the original .gz
file dds1-alpine.flag.img

# CHECK 2 (<= 3 min). An error is a result: record it and move on.
mmls dds1-alpine.flag.img

# CHECK 3 (until the 5-minute mark). The statement itself names this tool.
srch_strings -t d dds1-alpine.flag.img | grep 'picoCTF{' | tee -a notes.txt
# Free equivalent if sleuthkit is unavailable: strings -a -t d dds1-alpine.flag.img | grep 'picoCTF{'
```

> [!warning] Output status  
> I did not run these commands while writing this unit, so I am not printing "observed" output, because that would mean inventing it. Paste your own output into `notes.txt`. Expectations below are marked [Inference].
>
> - Step 1: a write-up of another picoCTF disk challenge shows `file` identifying the download as gzip-compressed. Expect the same here [Inference].
> - Step 2: a write-up of a different picoCTF disk challenge shows `mmls` opening with a line that names the partition-table type. Do not decode the columns yet. That comes later.
> - Step 3: expect lines made of a decimal byte offset followed by a flag-shaped string [Inference]. [github](https://amirh32.github.io/portfolio/misc/pico-disk-forensics/)[github](https://nightxade.github.io/ctf-writeups/writeups/1337/picoCTF/forensics/Operation-Oni.html)

**Decisions and rejected alternatives**

| Decision | Triggering artifact | Chosen | Rejected | Why |
| --- | --- | --- | --- | --- |
| How to open | `.gz` extension | `file`, then `gunzip -k` | Guessing from the name | Extensions can lie, and the file's own header does not |
| How to look inside | Statement names `srch_strings` and gives the flag prefix | Search for the prefix | Mount and browse; ingest into a full suite | Both cost minutes before you have any hypothesis |
| Handling the original | Integrity matters | Hash first, keep the `.gz`, remove write permission | Plain `gunzip` (deletes the `.gz`) | You keep an untouched original to compare against |

A hit is a candidate. A search with no hit means only that this one search found nothing. Record the exact command you ran, because "nothing found" is a result too. Formal rules for writing it down come in ch00.it04.

#### Failed Path (and the misconception it corrects)

| Wrong hypothesis | Why it is attractive | What kills it | Misconception corrected |
| --- | --- | --- | --- |
| "The flag is hidden in the first file I open." | Mounting and browsing feels like real forensics | In this challenge's sibling, the statement gives a target file name, so the first file you open is unlikely to be it [Inference]. Also, the DISKO 1 write-up author describes about an hour spent mounting and examining partitions when a two-second `strings | grep` would have worked. By rule the hypothesis is dead at 5 minutes with no supported claim, and with no notes you cannot even say what it ruled out | "Forensics rewards running more tools." It rewards answering a specific question cheaply [dev](https://dev.to/rudycandy/disko-1-picoctf-writeup-561d) |

The flag is also not the whole point. Two public write-ups of this same challenge print different trailing characters in the flag, so a copied flag may be rejected [Inference: per-account flags]. The string is a receipt for work you did on your own copy. [github](https://vivian-dai.github.io/PicoCTF2021-Writeup/Forensics/Disk,%20disk,%20sleuth!)[ctftime](https://ctftime.org/writeup/26971)

#### Faded Example: "Disk, disk, sleuth! II"

This sibling challenge is worth 130 points. The statement says only that the target file is named `down-at-the-bottom.txt`, and the hints point to Sleuth Kit documentation. The image is `dds2-alpine.flag.img.gz`. [github](https://vivian-dai.github.io/PicoCTF2021-Writeup/Forensics/Disk,%20disk,%20sleuth!%20II)

> [!question] Fill the blanks, step 1  
> (a) Set a timebox for a novice. (b) Compute the re-triage trigger. (c) Name the first check and what its result decides.
>
> > [!check]- Answer & Why  
> > (a) 25 to 30 minutes, because the harder statement gives you less direct guidance than the first. (b) $0.25 \times 25 = 6.25$ minutes, or about 7.5 minutes for a 30-minute box. (c) `file`: it tells you whether to decompress, and it costs a second. Fixing the trigger before you start matters because you will not judge your progress honestly in the middle of a hunt.

> [!question] Fill the blanks, step 2  
> The statement gives you two usable search keys. Name them. Then predict: does a flag-prefix string search earn two minutes here, and what does each outcome change?
>
> > [!check]- Answer & Why  
> > The keys are the file name `down-at-the-bottom.txt` and the `picoCTF{` prefix. The search earns two minutes because both outcomes change your plan. A hit gives you a candidate to confirm against the named file later. No hit tells you that this search found nothing and sends you to a name-based approach taught in later chapters. A hit does *not* prove the file is the right one, and no hit does not prove the flag is absent from the image [Inference].

### Discriminative Contrast

| Twin A | Twin B | The tell |
| --- | --- | --- |
| Flag (scoreboard token) | Defensible answer (what an incident question needs) | A string earns points, but "what was exfiltrated, and when" needs the reasoning behind it, so this course asks for both |
| Cheapest check | Most powerful tool | Ask "what does this result change?", not "what can this tool do?" |
| Timebox | Event deadline | You set the timebox per question, and the event clock is not yours to set |
| Re-triage | Giving up | Re-triage keeps your notes and changes the next check. Giving up discards both |

### Exit Check (Retrieval & Discrimination)

> [!question] 1. Compute and act  
> Your box is 40 minutes. At what minute does the trigger fire, and what must be in your notes at that moment?
>
> > [!check]- Answer & Why  
> > $0.25 \times 40 = 10$ minutes. Your notes need the commands you ran and the output of each, plus any supported claim. If there is no claim, the rule forces a switch, and the notes tell you which checks are already spent so you do not repeat them.

> [!question] 2. Produce a plan  
> The question is "what did the user exfiltrate, and when?" and you have a Linux disk image. Write your first three cheap checks, each with the result that would change your plan.
>
> > [!check]- Answer & Why
> >
> > 1. `file` on the download, to decide whether to decompress or treat it as a whole disk.
> > 2. A partition-table check, to choose the whole-disk or single-filesystem branch.
> > 3. Locate the cheapest time-bearing artifact (a log, a shell history file, a name listing) and confirm it exists before parsing it.
> >
> > You rank these by cost and by what each result changes. Parsing the timestamps is later work.

> [!question] 3. Diagnose  
> A teammate pastes a flag from a public write-up of your challenge, and the scoreboard rejects it. Give two explanations and a check that separates them.
>
> > [!check]- Answer & Why  
> > Either the flag is per-account and your copy produces a different string, or the paste has a format error such as lost braces, extra whitespace, or wrong case. Run your own prefix search on your own image. If your hit differs from the pasted string in its body, the flag is per-account. If the bodies match and only the wrapper differs, it is a format error.

> [!question] 4. Spot the failure  
> At minute 8 of a 20-minute box you have opened five files and logged nothing. Which rule did you break, and what is the real failure?
>
> > [!check]- Answer & Why  
> > The trigger fires at minute 5, so you are three minutes past it. The deeper failure is the empty log. With no record you cannot say which checks are spent, so you cannot re-triage deliberately and you will probably repeat work.

### Retention Anchors

- **Cheapest discriminating first:** low cost, and the result changes the plan.
- **Flag prefix = search key.** A hit is a candidate, not an answer.
- **Trigger:** $T_{re} = 0.25\,T$, with no supported claim.
- **"It's a gzip file" is setup, not a supported claim.**
- **Hash the download, keep the original, remove write permission.**
- **Contrast pairs:** flag vs defensible answer; cheapest vs most powerful; re-triage vs giving up.
- **Failed path:** "the flag is in the first file I open" is killed by the clock and an empty log.

## The Claim–Support–Falsifier Ledger

## The Claim–Support–Falsifier Ledger

### Advance Organizer

**Goal.** You are given a disk image and a question: "what did the user exfiltrate (secretly move out of the organization), and when?" By the end you can turn your findings into a timeline where every line is a ledger row, and you can list the conclusions the evidence cannot support, unaided.

**Refreshers.**

- *Time as Data (ch00.it02):* a timestamp is a number plus an encoding plus a zone, and a clock can be off by a bounded, measurable amount, so every time you record carries its zone.
- *Forensic CTF Mechanics (ch00.it03):* you triage by checking the cheapest artifact that separates your hypotheses, inside a timebox with a re-triage trigger.

**Three new ideas.**

1. A **claim** is one sentence saying one specific thing happened. Tool output is raw material for a claim, not a claim.
2. An **artifact** is a stored trace you can point to by path or offset, such as a file, a log line, or a registry value. A **supporting artifact** backs the claim. A **falsifying artifact** is a trace that, if it existed, would prove the claim wrong.
3. **Status** is one of *observed*, *inferred*, or *unsupported*.

**Evidence used.** The NIST CFReDS Data Leakage Case is a retired, publicly archived 2015 scenario: a Windows 7 PC plus USB sticks and CD-Rs. Its published answer sheet (dated 2018-07-23, `cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf`) has numbered questions about the PC. We use those questions as a source of claims. **I did not run forensic tools on the images.** Cells that would need the image say "not re-run" and "checked: no". That is an honest ledger state, not a gap to hide.

**Timebox and re-triage.** Allow 45 minutes for the exercises as a novice. **Stop and re-triage if any row still has no falsifier after 5 minutes.** Split the claim or drop it.

> [!question] Entry Prediction  
> A junior analyst reads the answer to Q22 ("external storage devices attached to PC"): a SanDisk Cruzer Fit, serial `4C530012450531101593`, first connected `2015-03-23 14:31:10`. They write: "Informant copied confidential data to a USB stick at 14:31 on 23 March." Which words in that sentence does the Q22 row not support?

> [!check]- Answer & Why  
> Unsupported: **"copied"**, **"confidential data"**, **"to"** (direction), and **"at 14:31"** as the copy time. The row supports only that a device with that serial was attached, and that 14:31:10 is its first attachment. It contains no file names, no direction, and no write event. Attachment and copying are different events, each needing its own artifact.

### Conceptual Why + Worked Example

#### Why the falsifier is named first

If you search for "evidence of exfiltration," you will find some, because to a motivated reader every artifact looks like evidence. A confirmation search always finds something. So you write down what would prove you wrong before the search runs. If you cannot name a falsifying artifact, your sentence is a story, not a claim.

| Status | Meaning | Wording rule |
| --- | --- | --- |
| **observed** | A named artifact shows it, and the claim says no more than the artifact shows. | Quote the path and tool. |
| **inferred** | It follows from observed rows by one step you can state. | Write the step, and mark it `[Inference]` if it could be wrong. |
| **unsupported** | No artifact in hand supports it, or its falsifier is unchecked. | It is a result, not a failure. It means "not shown," not "did not happen." |

**Alternatives rejected.** (a) Pasting tool output as the finding, because output has no scope or meaning attached. (b) Collecting supporting hits only, because it cannot fail.

#### Worked example: from the question to a chain of claims

**Step 1: split the question into a chain.** "Exfiltrated to USB" is really five claims in order, and each needs its own artifact. Plain-word glossary for the artifacts used:

- *Registry:* Windows' settings database, stored in files called hives.
- *`setupapi.dev.log`:* a text log Windows writes while installing device drivers. The first time a USB stick is plugged in, it leaves a line.
- *ShellBag:* registry entries recording folders a user browsed in Windows Explorer. They record that a folder was viewed, not that anything was copied.
- *JumpList:* per-application "recent items" files.

```mermaid
flowchart LR
  A["1. Drive attached<br/>setupapi.dev.log + USBSTOR<br/>OBSERVED"] --> B["2. Folders browsed, path starts E:<br/>ShellBag<br/>OBSERVED"]
  B --> C["3. File opened on E:<br/>JumpList + ShellBag<br/>INFERRED (E: letter, file open)"]
  C -.->|no artifact in hand| D["4. Files written to drive<br/>UNSUPPORTED"]
  D -.->|no artifact in hand| E["5. Drive left the building<br/>UNSUPPORTED"]
```

The solid arrows have artifacts behind them. The dotted arrows are where a conclusion would outrun the evidence.

**Step 2: write each row, falsifier first.** All sources are the NIST sheet, not re-run.

| Row | Claim (zone stated) | Supporting artifact | Falsifier (named before searching) | Checked? | Status |
| --- | --- | --- | --- | --- | --- |
| R1 | USB serial `4C530012450531101593` was first attached 2015-03-23 14:31:10 local (Q22) | `C:\Windows\inf\setupapi.dev.log`; `HKLM\SYSTEM\ControlSet###\Enum\USBSTOR\` | An earlier log line for the same serial, or proof the log was cleared (then 14:31:10 is only the earliest surviving line) | no | observed |
| R2 | A file was opened on the drive labelled `IAMAN $_@` at about 2015-03-24 10:01 local (Q25, Q26) | ShellBag and JumpList entries under `E:\Secret Project Data\design\` | `E:` belonged to a different volume at 10:01 | yes, against Q22's device list only | inferred |
| R3 | Confidential files were written to that drive | none in hand | The drive's own image holds none of those file names | no | unsupported |

**Zone handling in R1 (spiral link).** Q22 does not label its zone. Q4 gives the machine's setting: Eastern, UTC−5, with a +1 daylight bias. On 2015-03-23 that is UTC−4, because US daylight saving began 2015-03-08. So 14:31:10 local is **18:31:10 UTC** `[Inference]`. The sheet's Google Drive log lines for that day carry `-0400`, which agrees (Q30). Also, "observed" means what the PC's own clock recorded, not true time.

**Why R2 is only inferred.** NIST's own note on Q26 says the list actually shows *directories*, and that a file open is inferred. The `E:` letter is also inferred from Q22. NIST adds that these timestamps "may not be accurate."

#### Failed path: "USB seen, therefore data copied"

**Hypothesis.** "Drive RM#1 was attached at 14:31, so Informant copied data onto it."

**What kills it.** Q22 gives serials and attach times, nothing else. The file-activity rows (Q25, Q26) are scoped to the drive labelled `IAMAN $_@`, and none of Q22–Q28 lists files on RM#1. So the hypothesis has no supporting artifact for writes. Its ledger status is **unsupported**.

**Reveal.** The scenario's behaviour table (Section 3) is an answer key. A real analyst would not have it, and a row may never cite it as support. It shows the files went the *opposite* way: copied from RM#1 *to the PC* at 14:39. Section 2 labels RM#1 "Authorized USB" and says it holds company files. The attach record was genuine support, yet the conclusion drawn from it would have been backwards. This corrects both misconceptions: a finding is a scoped claim about output, and having support does not excuse skipping the falsifier.

**Runnable: the ledger checker.** The checker enforces the 5-minute rule and a "report-ready" gate. Environment: Debian-family. I ran it on Ubuntu 24.04.5 LTS with `mawk` 1.3.4 20240123, the default `awk` on Debian-family systems `[Unverified on Kali's exact build]`. No hardware or licence is needed.

```bash
cat > ledger.psv <<'EOF'
id|claim|artifact|tool_version|falsifier|checked|status
R0|Image analysed is identical to the image NIST acquired|local hash of the image vs NIST sheet Q1|not run|local hash differs from the sheet value|no|unsupported
R1|USB serial 4C530012450531101593 first attached 2015-03-23 14:31:10 local|setupapi.dev.log; Enum\USBSTOR|NIST Q22 sheet, not re-run|earlier setupapi entry for same serial, or log cleared|no|observed
R2|A file was opened on the drive labelled IAMAN $_@ at about 2015-03-24 10:01 local|ShellBag + JumpList (Q25,Q26)|NIST Q25-26 sheet, not re-run|E: assigned to another volume at 10:01 (checked vs Q22 list only)|yes|inferred
R3|Confidential files were written to that drive|none in hand|none|that drive own image holds none of those file names|no|unsupported
R4|Informant tried to hide the leak||||no|unsupported
EOF
awk -F'|' 'NR==1{next} {v="OK for report"; if($5=="") v="STOP: no falsifier, re-triage"; else if($7=="unsupported") v="HOLD: unsupported"; else if($6!="yes") v="HOLD: falsifier unchecked"; printf "%s\t%s\n",$1,v}' ledger.psv
```

**Output** (observed):

```text
R0	HOLD: unsupported
R1	HOLD: falsifier unchecked
R2	OK for report
R3	HOLD: unsupported
R4	STOP: no falsifier, re-triage
```

**Key Points.**

- R0 holds because a hash printed in a PDF is NIST's claim about its image. The hash *you compute* is the observation. Q1 lists the PC image MD5 as `A49D1254C873808C58E6F1BCD60B5BDE`.
- R4 trips the 5-minute rule because "tried to hide the leak" bundles many events (searching, installing, wiping), each with different artifacts. Split it, for example into "Eraser 6.2.0.2962 was executed on 2015-03-25."
- The checker tests presence, not truth. It cannot tell a good falsifier from a weak one. That judgment is yours.

### Faded Example

Use Q10 (installed-programs list) and Q15 (web history). Both say "timezone is applied."

- Q10: Google Chrome 41.0.2272.101 installed `2015-03-22 10:11:51`.
- Q15: the Google installer URL was fetched at `11:11:06`, and Chrome's first welcome page loaded at `11:11:58`, same day.

Claim: "Chrome was installed on 2015-03-22 at 10:11:51."

| Step | Your turn |
| --- | --- |
| 1. Claim | Given above. |
| 2. Falsifier (name it first) | ___ |
| 3. Check against Q15 | ___ |
| 4. Status and surviving claim | ___ |

> [!question] Fill in steps 2–4.

> [!check]- Answer & Why  
> **2.** Any artifact showing the cause (the installer fetched) *after* the claimed effect (the install). An effect cannot precede its cause. **3.** Q15's installer fetch at 11:11:06 and first-run page at 11:11:58 both come an hour *after* 10:11:51, so the claim as written is falsified. **4.** The status is unsupported as written. The surviving claim is: "Chrome was installed after 11:11:06 local on 2015-03-22." The one-hour gap equals the daylight-saving offset, so Q10 may be shown without daylight saving, while Q15 is in daylight time `[Inference]`; the sheet does not say. The fix is to read the raw values and their stored zone, not to guess. This is a zone trap of the kind ch00.it02 taught.

### Boundary Conditions & Failure Modes

| Condition | What breaks | What to do |
| --- | --- | --- |
| You cite the answer key (Section 3, or the "possible answer" column) as support | It is someone's claim, not an artifact | Cite only artifact paths or offsets. |
| The falsifier is "nothing contradicts it" | It names no artifact, so it can never fail | Name a path or artifact type. If you can't within 5 min, re-triage. |
| Compound claim (R4) | One row, many artifacts, no single falsifier | Split into one sentence per event. |
| Zones unlabeled or mixed (Q3 is GMT, Q8 is Eastern with daylight saving, Q10 vs Q15) | Rows sort in the wrong order | Convert, label, and cap the status at *inferred* until the stored zone is read. |
| The falsifying artifact does not exist in this image (log cleared, device absent) | The check can never complete | Leave "checked: no." The row stays out of the report as supported. |
| Everything marked unsupported | Over-correction hides real findings | Use *inferred* when you can state the one step. |

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem. Q8 gives the last recorded shutdown as `2015-03-25 11:31:05` (Eastern with daylight saving), from the registry value `ShutdownTime`. Q12's event log lists a Logoff at `11:30:57` and a Shutdown event (ID 1100) at `11:31:00`, same day. Write one ledger row for "the PC last shut down at 11:31:05," naming its falsifier and status, and decide whether the 5-second difference contradicts it.

> [!check]- Answer & Why  
> **Claim:** "The PC last shut down at 2015-03-25 11:31:05 EDT (15:31:05 UTC)." **Supporting artifacts:** `HKLM\SYSTEM\ControlSet###\Control\Windows`, value `ShutdownTime`, plus the Event ID 1100 line. **Falsifier:** any logon or startup event stamped *after* 11:31:05. **Checked:** against the Q12 list only, and Q12 covers only 09:00–18:00, so the check has limits. **Status:** observed. The 5-second gap is not a contradiction. The two artifacts timestamp two different moments, the service stopping and the shutdown time being written, and the difference is small and bounded (the clock-skew idea from ch00.it02).

> [!question] Transfer. Q37 asks how and when the suspect printed the resignation letter. The sheet says it was printed to XPS format at `2015-03-25 11:28:34`, producing `\Users\informant\Desktop\Resignation_Letter_(Iaman_Informant).xps`. NIST notes there are no real printer devices, and the registry lists only Fax and Microsoft XPS Document Writer. A colleague writes: "A paper copy of the letter was printed." Rule on that sentence.

> [!check]- Answer & Why  
> The claim is falsified by the printer list. With only a virtual XPS writer and Fax installed, "printing" produced a file, not paper. Surviving claim: "The letter was 'printed' to an XPS file on the Desktop at 11:28:34 local." The falsifier was the registry's printer list, found by asking what would have to be true for paper to exist. The word "printed" is the same trap as "copied" in the entry prediction: a familiar verb carrying more than the artifact shows.

### Retention Anchors

**Decision triggers.**

- About to write a verb (copied, printed, deleted, exfiltrated)? Find the artifact for *that verb*, not a neighbouring one.
- Can't name the falsifier in 5 minutes? Split the claim or re-triage.
- Two timestamps from different artifacts? Label both zones before comparing.

**Invariants.**

- Falsifier named *before* the search.
- Status never exceeds what the weakest link in the chain shows.
- "Unsupported" means not shown, never "did not happen."

**Error traps.**

- Treating tool output as the finding.
- Citing an answer key as an artifact.
- Letting a real supporting artifact stand in for a conclusion it doesn't reach.

**Next Steps.** Every row's "artifact path or offset" assumes you can locate bytes inside an image. Next unit, ch01.it01 (*LBA Arithmetic and Parsing an MBR by Hand*, in *Disks as Byte Arrays: Sectors and Partitions*), shows how to turn a sector number into a byte position and read a partition table by hand.

**Related Topics.** ch00.it02 (*Time as Data: Epochs, Zones, and Skew*), ch00.it03 (*Forensic CTF Mechanics: Scoring, Flags, Triage, Timeboxing*).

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


# Disks as Byte Arrays: Sectors and Partitions

## LBA Arithmetic and Parsing an MBR by Hand

## LBA Arithmetic and Parsing an MBR by Hand

### Advance Organizer

**Goal.** Take the first 512 bytes of a raw disk image, find the four partition entries, and compute where each partition starts and ends, in bytes. Then check your numbers against `mmls`, the Sleuth Kit tool that prints the partition map.

**Prerequisites (refreshers).**

- *Hexdump reading (CTF 01):* `xxd` prints a file as rows of 16 bytes, each row labelled with its byte offset in hex on the left.
- *Evidence integrity (ch00.it01):* hash the image before you touch it, work read-only, and hash again afterwards. A matching hash is your proof that nothing changed.

**Terms, pre-trained.**

- **Sector:** the smallest block a disk reads or writes. Here, 512 bytes.
- **LBA (Logical Block Address):** a sector's number, counting from 0. LBA 63 is the 64th sector.
- **MBR (Master Boot Record):** the name for sector 0 when it holds a partition table.
- **Partition:** a run of consecutive sectors that one file system (or one purpose) owns.

**When this applies.** You have a raw disk image and need the offset to hand to a tool. Tools like `mount` want bytes, and Sleuth Kit tools want sectors. Use this procedure when you must trust the number, or when two tools disagree.

**Artifact.** `SCHARDT.001`, the first segment of the NIST CFReDS "Hacking Case" image (a retired, publicly archived case).

**Environment and provenance.**

- Install on Kali rolling with `sudo apt install sleuthkit xxd`. Then record your versions with `mmls -V`, `xxd -v` and `apt-cache policy sleuthkit`.
- The author of this unit had no network access and no copy of the image. So there are three kinds of output below, and each is labelled:
  - **Observed:** run by the author, in an Ubuntu 24.04 sandbox. The Python and arithmetic blocks only.
  - **Published:** copied from third-party write-ups, not re-run, and carrying no version information.
  - **Derived:** computed from published values.
- Nothing is invented. Where a byte is unknown, the text prints `??`.

**Timebox: 45 minutes for a novice.**

| Block | Minutes |
| --- | --- |
| Setup and hash | 10 |
| Decode by hand | 15 |
| `mmls` cross-check | 10 |
| Write the claim | 10 |

**Stop and re-triage if** any computed `start + length` exceeds the image size in sectors, or if your arithmetic and `mmls` disagree by anything. In both cases, stop interpreting and re-read the raw bytes.

---

> [!question] Entry Prediction  
> `mmls` reports the NTFS partition starting at **63**. A teammate runs `mount -o ro,loop,offset=63 SCHARDT.dd /mnt/x` and gets an error. Before reading on, predict why. Then state what number they should have typed.

> [!check]- Answer & Why  
> The 63 is a **sector number** (an LBA), but `mount`'s `offset=` option wants **bytes**. Byte 63 is still inside sector 0, so the loop device points into the MBR itself and no file system starts there. The correct value is $63 \times 512 = 32256$. The exact error text varies by version and I did not observe it, so never rely on the message. Rely on the arithmetic. Sleuth Kit tools use the opposite convention: their `-o` flag takes sectors, so `-o 63` is right there. One number can therefore be correct for one tool and wrong for the next.

---

### Conceptual Why + Worked Example

#### Concrete: house numbers versus metres

A street has numbered houses, and each house is exactly 512 m wide. "House 63" and "32,256 m from the start of the street" name the same spot. Mixing the two is the classic mistake.

- **Representational:** a disk is a long array of bytes cut into 512-byte sectors. An LBA is an index into that array of sectors.
- **Abstract:** $\text{byte offset} = \text{LBA} \times 512$ (assuming 512-byte sectors; see the boundary conditions).

#### Where the partition table lives

The MBR is sector 0. Its last 66 bytes hold the whole partition table. That is four 16-byte entries (64 bytes) plus a 2-byte signature, `55 aa`.

```mermaid
flowchart TB
  S0["Sector 0 = bytes 0x000-0x1FF (512 B)"]
  S0 --> BC["0x000-0x1BD: everything before the table (446 B)"]
  S0 --> E1["0x1BE-0x1CD: entry 1 (16 B)"]
  S0 --> E2["0x1CE-0x1DD: entry 2"]
  S0 --> E3["0x1DE-0x1ED: entry 3"]
  S0 --> E4["0x1EE-0x1FD: entry 4"]
  S0 --> SIG["0x1FE-0x1FF: signature 55 aa"]
  E1 --> T["entry +4: type (1 B)"]
  E1 --> L["entry +8: start LBA (4 B, little-endian)"]
  E1 --> N["entry +12: sector count (4 B, little-endian)"]
```

| Entry offset | Size | Field | Use in this unit |
| --- | --- | --- | --- |
| +0 | 1 B | status (0x80 marks "bootable") | ignore |
| +1 | 3 B | start in legacy CHS (cylinder-head-sector) form | ignore |
| **+4** | 1 B | **type** (0x07 = NTFS/exFAT family; 0x00 = empty) | read |
| +5 | 3 B | end in CHS form | ignore |
| **+8** | 4 B | **start LBA** | decode |
| **+12** | 4 B | **sector count** | decode |

Note that the table stores a **start and a count**, not an end. You compute the end yourself.

#### Little-endian in one rule

On this format, multi-byte numbers are stored **least significant byte first**. So reverse the bytes, then read the result as an ordinary hex number. It is easy to misread: the bytes `3f 00 00 00` are *not* the number 0x3f000000.

---

#### Worked example: SCHARDT.001

**Step 0: setup, read-only (spiral to ch00.it01).**

A third-party lab write-up reports that the first segment is 666,238,976 bytes and has the MD5 28a9b613d6eefe8a0515ef0a675bdebd. This is a single secondary source, so confirm it against NIST's own hash list before relying on it. [github](https://github.com/fuzyai/CIP-B104-NIST-Hacking-Case-Suspect-Attribution)

```bash
# Kali rolling; sleuthkit + xxd from apt (record your versions)
md5sum SCHARDT.001
chmod 444 SCHARDT.001      # evidence stays read-only
```

*Published expected output (not re-run):* `28a9b613d6eefe8a0515ef0a675bdebd SCHARDT.001`

*Decision.* Sector 0 sits inside segment `.001`, so `xxd` works on that file alone. Do not attempt full-disk checks until you have joined all eight segments.

**Step 1: pick the cheapest discriminating artifact.**

Read 80 bytes, from 0x1B0 to 0x1FF:

```bash
xxd -s 0x1b0 -l 0x50 SCHARDT.001
```

*Alternatives rejected:*

- **`mmls` alone** prints a conclusion and hides the arithmetic. You need that arithmetic when tools disagree.
- **Mounting and seeing if it works** only exercises one partition (see the failed path below).

**Step 2: place the fields before you look at the bytes.**

Entry 1 starts at 0x1BE, so these are the byte positions:

- type at $0x1BE + 4 = 0x1C2$
- start LBA at $0x1BE + 8 = 0x1C6$
- count at $0x1BE + 12 = 0x1CA$

All three land in the `xxd` row labelled `000001c0`, at byte positions 2, 6 and 10 within that row. Here is the pattern that row must satisfy for SCHARDT, derived from the published `mmls` values below:

```
000001c0: ???? 07?? ???? 3f00 0000 111e 9100 0000
```

`??` marks bytes that this unit neither needs nor claims. The last `0000` is the first two bytes of entry 2. It is zero only if entry 2 is empty, which you must confirm from your own dump. This is a pattern to match, not captured output. Your real row should agree with it. If it does not, stop and re-triage.

**Step 3: decode by hand.**

- Type byte: `07`, which is NTFS/exFAT.
- Start: bytes `3f 00 00 00`. Reversed they are `00 00 00 3f`, which is 0x3f = **63** (LBA).
- Count: bytes `11 1e 91 00`. Reversed they are `00 91 1e 11`.  
  $0x11 + 0x1e \times 256 + 0x91 \times 65536 = 17 + 7680 + 9{,}502{,}720 = 9{,}510{,}417$ sectors.

Let the machine check the decode. This is **observed** output from the author's sandbox (Ubuntu 24.04, Python 3.12.3). Integer decoding is deterministic, so yours should match.

```python
import struct
print(struct.unpack('<I', bytes.fromhex('3f000000'))[0],
      struct.unpack('<I', bytes.fromhex('111e9100'))[0])      # little-endian
print(int.from_bytes(bytes.fromhex('3f000000'), 'big'),
      int.from_bytes(bytes.fromhex('111e9100'), 'big'))       # the wrong reading
```

Observed: `63 9510417` then `1056964608 287215872`.

**Step 4: convert to bytes and find the end.**

*Observed* in the author's sandbox (bash 5.2.21):

```bash
echo $((63*512))              # start byte
echo $((63+9510417-1))        # last sector of the partition
echo $((9510417*512))         # partition size in bytes
echo $((9510480*512-1))       # last byte of the partition
```

Observed: `32256`, `9510479`, `4869333504`, `4869365759`.

**Step 5: confirm with `mmls`.**

```bash
mmls SCHARDT.dd        # after joining the segments; see the boundary conditions
```

*Published output (not re-run).* A SIFT-workstation write-up shows an NTFS / exFAT (0x07) partition starting at sector 63 and ending at 9510479, with length 9510417. The raw rows were: [github](https://github.com/LunaM00n/LOL-Bin/blob/master/Forensics/Labs/01_CFReDS_Hacking_Case.md)

```
    Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)
001:  -------   0000000000   0000000062   0000000063   Unallocated
002:  000:000   0000000063   0009510479   0009510417   NTFS / exFAT (0x07)
003:  -------   0009510480   0009514259   0000003780   Unallocated
```

Row 002 matches your hand decode exactly. The rows labelled `Unallocated` mark sector ranges that no entry describes. What those ranges contain is the question of ch01.it02, so make **no claim about them** here. Another write-up independently converts sector 63 to byte offset 32256 for mounting, which agrees with your Step 4. [blogspot](https://betweentwodfirns.blogspot.com/2016/04/nist-hacking-case-tutorial-wrap-up-old.html)

**Step 6: write the finding as claim, support, falsifier, status.**

| Part | Content |
| --- | --- |
| **Claim** | The SCHARDT disk's partition table describes one partition: type 0x07, starting at LBA 63 (byte 32,256), 9,510,417 sectors long. |
| **Supports** | Entry 1 bytes at 0x1C2, 0x1C6 and 0x1CA, decoded by hand and matched to `mmls` row 002. |
| **Would falsify** | A non-zero type or size in entry 2, 3 or 4 (bytes 0x1CE–0x1FD), or a computed `start + count` beyond the image size. |
| **Status** | Entry 1: *observed*, once you have your own dump. "Only one entry": *unsupported* until you have read all 48 bytes of entries 2–4. |

---

### Faded Example

Same image, same entry. Fill in the missing steps before opening the key.

You have: start LBA = 63, count = 9,510,417, sector size = 512.

1. The last sector of the partition is ______.
2. The last **byte** of the partition is ______.
3. The image holds $9{,}514{,}260$ sectors in total, taken from the last `mmls` row. Is $\text{start} + \text{count} \le 9{,}514{,}260$?
4. Name one artifact that would **falsify** "this disk has one partition".

> [!question] Faded steps  
> Complete 1–4 yourself, then compare.

> [!check]- Answer & Why
>
> 1. $63 + 9{,}510{,}417 - 1 = 9{,}510{,}479$. You subtract 1 because the count includes the start sector itself. Forgetting this is the classic off-by-one.
> 2. The first byte *after* the partition is $(9{,}510{,}479+1) \times 512 = 4{,}869{,}365{,}760$. The last byte is one less: **4,869,365,759**. This was observed above.
> 3. $63 + 9{,}510{,}417 = 9{,}510{,}480 \le 9{,}514{,}260$, so the check **passes**, with 3,780 sectors (1,935,360 bytes) to spare. [Inference] That image size comes from the last `mmls` row, which reaches the end of the image. Confirm it with `stat -c %s` on the joined file, which should print 4,871,301,120.
> 4. Any of these would do: a non-zero type byte at 0x1D2, 0x1E2 or 0x1F2 (the type bytes of entries 2–4); a non-zero count in entries 2–4; or a computed partition end past the image size. The test is one you could actually fail. "It mounted fine" cannot fail in that way.

---

### Boundary Conditions & Failure Modes

**Failed path (one wrong hypothesis, named).** *"The image has one partition because the one I mounted works."*

- **Why it feels right:** the mount succeeds, and NTFS files appear.
- **Why it fails:** mounting reads only the region you pointed it at (here, byte 32,256). It says nothing about entries 2–4, and nothing about whatever sits outside the described partition.
- **Evidence that kills it:** reading entries 2, 3 and 4 at 0x1CE–0x1FD. Any non-zero type or count refutes it.
- **Outcome on SCHARDT:** `mmls` lists no further partitions, which is consistent with empty entries. So the *conclusion* survives here, but only after the bytes are read. The reasoning was never valid.
- **Misconception corrected:** a mounted partition is not the whole disk. The first 63 sectors (32,256 bytes), including the MBR itself, are invisible inside the mounted volume.

**Other failure modes.**

| Situation | Symptom | Response |
| --- | --- | --- |
| Only `SCHARDT.001` present | The partition end is far past the file size. | Published first segment: 666,238,976 bytes = 1,301,248 sectors. Join all eight segments (`cat SCHARDT.00[1-8] > SCHARDT.dd`, about 4.9 GB free) before size checks. |
| Big-endian misread | Start = 1,056,964,608 sectors; count = 287,215,872 sectors. | The count alone would be 147,054,526,464 bytes against a 4.87 GB image. This trips the re-triage rule. Re-read the bytes in reverse. |
| Start treated as bytes | `mount` offset points into the MBR. | Multiply by 512 for `mount`. Pass raw sectors to Sleuth Kit `-o`. |
| Sector size is not 512 | All byte offsets are wrong. | `mmls` prints "Units are in N-byte sectors". Use that N, not an assumed 512. |
| `mmls` and your arithmetic disagree | Different start or length. | Trust neither yet. Re-dump the bytes and check your byte positions. |

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem A (unassisted)  
> A published `mmls` row for a different image, `physicalUSBraw.001`, reads: type `DOS FAT16 (0x06)`, start `0000000512`, length `0001957376`. The write-up says that the start field's little-endian value is 0x200 and the end sector is 512 + 1957376 − 1 = 1957887. The image is not archived with a hash, so only the arithmetic is checkable [Unverified].  
> (a) Write the 8 bytes expected at entry offsets +8 to +15.  
> (b) Give the partition's first byte offset.  
> (c) Give the last sector. [syang](https://syang.io/2014/10/18/Sleuth-Kit-03.html)

> [!check]- Answer & Why  
> (a) Start $512 = 0x00000200$, stored reversed as `00 02 00 00`. Count $1{,}957{,}376 = 0x001dde00$, stored reversed as `00 de 1d 00`. So the 8 bytes are `00 02 00 00 00 de 1d 00`. These bytes are **derived** from the published row, not captured output. Read the other way, `00 de 1d 00` as big-endian would give 14,556,416, a value that matches nothing published.  
> (b) $512 \times 512 = 262{,}144$.  
> (c) $512 + 1{,}957{,}376 - 1 = 1{,}957{,}887$, which matches the published row.

> [!question] Problem B (transfer)  
> A teammate mounts SCHARDT at byte offset 32,256, sees a clean NTFS volume, and writes: *"The disk is a single NTFS partition and nothing else is on it."* Rewrite this as a testable claim with its supporting artifact, falsifying artifact and status. Then say which part of their sentence your evidence cannot support.

> [!check]- Answer & Why  
> **Claim:** the partition table has exactly one non-empty entry, type 0x07, start LBA 63, count 9,510,417.  
> **Supports:** decoded entry 1 and the matching `mmls` row 002.  
> **Would falsify:** any non-zero type or count in entries 2–4.  
> **Status:** *observed* for entry 1. "Only one entry" becomes *observed* once the 48 bytes of entries 2–4 are read, and until then it is *unsupported*.  
> **Cannot be supported:** "nothing else is on it". The mount covers one byte range, and this table describes partitions, not every byte on the disk. Whatever lies outside the described range is unexamined, and ch01.it02 is where you learn to state that formally.

---

### Retention Anchors

**Decision triggers**

- Raw image in hand and a tool wants an offset → dump sector 0 first (`xxd -s 0x1b0 -l 0x50`).
- Two tools disagree, or a number feels wrong → decode the 16-byte entry by hand.
- Before any claim about "how many partitions" → read all four entries, not just the one you mounted.

**Invariants**

- $\text{byte} = \text{LBA} \times 512$, but confirm the sector size from `mmls` first.
- $\text{end} = \text{start} + \text{count} - 1$.
- Entry $n$ begins at $0x1BE + 16(n-1)$. Within it: type at +4, start at +8, count at +12.
- Little-endian means reverse the bytes, then read.
- The check $\text{start} + \text{count} \le \text{image sectors}$ must always pass.

**Error traps**

| Trap | Counter |
| --- | --- |
| Feeding sector 63 to `mount` | `mount` takes bytes (32,256). Sleuth Kit `-o` takes sectors (63). |
| Reading `3f 00 00 00` as 0x3f000000 | Reverse first, giving 0x0000003f. |
| Forgetting the −1 on the end sector | The count includes the start sector. |
| "It mounted, so it's the whole disk" | A mount touches one range only. Read entries 2–4. |
| Trusting `mmls` without the bytes | Keep the hand arithmetic as your cross-check. |

## GPT, Unallocated Gaps, and the First Negative Result

## GPT, Unallocated Gaps, and the First Negative Result

### Advance Organizer

**Where you are.** Chapter 1, Unit 6. In ch01.it01 you turned an LBA into a byte offset (offset = LBA × 512) and decoded an MBR partition entry by hand (type, start LBA, sector count, little-endian). That skill carries over here.

**The problem this unit solves.** A modern disk usually uses a different layout called **GPT** (GUID Partition Table). A GPT disk still carries an MBR-shaped first sector, and between its partitions there are stretches of sectors that no partition claims. Your job in a case is to say what is on the disk, and also what is *not* there. "I found nothing" is only evidence if you can state exactly what you looked at and how.

**Three new ideas (budget: 3):**

| Idea | One-line meaning |
| --- | --- |
| GPT header + entry array + protective MBR | A signed header at LBA 1, a list of partition entries, a backup copy at the disk's end, and a decoy MBR in LBA 0 |
| Unallocated gap | Sectors that **no partition entry covers**. In this unit, "unallocated" means only that |
| Absence statement with search scope | "No partition at X" plus what you tested, how, and what you did not test |

**Environment (record yours).** Every output below was captured in this build. The container was **Ubuntu 24.04.5 LTS** (Debian family), **not Kali**. Tools: `sgdisk` (gdisk 1.0.10-1build1) and `mmls` (The Sleuth Kit 4.12.1, package `4.12.1+dfsg-1.1ubuntu2`). Kali rolling may carry different versions, so run `sgdisk --version` and `mmls -V` and put the results in your lab notes. I did not run these commands on Kali. The lab uses a plain file as the disk. The brief's loop-device variant needs root and loop support, which this build lacked, and the on-disk bytes are the same either way.

**Timebox for a novice: 50 minutes.** Stop and re-triage if the primary and backup GPT copies disagree (see the worked example).

> [!question] Entry Prediction  
> A 64 MiB GPT disk has two partitions. `mmls` prints an `Unallocated` row of 20,480 sectors between them. You hash that whole range and also hash 20,480 sectors of zeros. What do you predict the two hashes will show, and what are you allowed to write in your notes before you have run it?
>
> > [!check]- Answer & Why  
> > There is no safe prediction. "Unallocated" only tells you that no table entry claims those sectors. It says nothing about their *content*, because no rule forces the sectors to be zero. Before running the hash, the only supportable note is: "No partition entry covers this range; content untested." You will see below that this exact gap is *not* all zeros.

### Concrete-to-Abstract Model

**Concrete: the image we build.** Three commands create a 64 MiB image with two partitions and a deliberate hole between them.

```bash
# Ubuntu 24.04.5 container, gdisk 1.0.10-1build1
truncate -s 64M gpt.img
sgdisk -o gpt.img                                    # new empty GPT (output discarded in my run)
sgdisk -n 1:2048:20479 -t 1:8300 -c 1:p1 gpt.img
sgdisk -n 2:40960:81919 -t 2:8300 -c 2:p2 gpt.img
```

Observed: each `-n` call printed a warning that "the kernel is still using the old partition table", then `The operation has completed successfully.` The warning is harmless here because an image file has no kernel partition table. Now read it back the way an investigator would:

```bash
mmls gpt.img     # TSK 4.12.1
```

```text
GUID Partition Table (EFI)
Offset Sector: 0
Units are in 512-byte sectors

      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Safety Table
001:  -------   0000000000   0000002047   0000002048   Unallocated
002:  Meta      0000000001   0000000001   0000000001   GPT Header
003:  Meta      0000000002   0000000033   0000000032   Partition Table
004:  000       0000002048   0000020479   0000018432   p1
005:  -------   0000020480   0000040959   0000020480   Unallocated
006:  001       0000040960   0000081919   0000040960   p2
007:  -------   0000081920   0000131071   0000049152   Unallocated
```

**Representational: the same layout as a strip.**

```mermaid
flowchart LR
  A["LBA 0<br/>Protective MBR<br/>type EE"] --> B["LBA 1<br/>Primary GPT header<br/>EFI PART"] --> C["LBA 2-33<br/>Primary entry array<br/>128 entries x 128 B"] --> D["LBA 34-2047<br/>GAP A"] --> E["LBA 2048-20479<br/>p1"] --> F["LBA 20480-40959<br/>GAP B"] --> G["LBA 40960-81919<br/>p2"] --> H["LBA 81920-131038<br/>GAP C"] --> I["LBA 131039-131070<br/>Backup entry array"] --> J["LBA 131071<br/>Backup GPT header"]
```

**Abstract: the invariant.** The primary header sits at LBA 1 and a mirror-image backup header sits at the last LBA. Everything between "first usable" and "last usable" is either covered by an entry or is a gap. The header tells you that range, so you never have to guess where the gaps are.

Check the arithmetic. The entry array is 128 entries × 128 bytes = 16,384 bytes = 32 sectors, so it fills LBA 2–33 and the first usable LBA is **34**. The backup copy mirrors it at the end, so the last usable LBA is 131072 − 34 = **131038**.

### Reading the Structures by Hand

Decode the first 96 bytes of LBA 1 (byte offset 512). Everything is little-endian, as in ch01.it01.

```bash
xxd -s 512 -l 96 gpt.img
```

```text
00000200: 4546 4920 5041 5254 0000 0100 5c00 0000  EFI PART....\...
00000210: a36a 9147 0000 0000 0100 0000 0000 0000  .j.G............
00000220: ffff 0100 0000 0000 2200 0000 0000 0000  ........".......
00000230: deff 0100 0000 0000 2302 ad7a 1880 9a43  ........#..z...C
00000240: bb8b afe8 7fbc bc98 0200 0000 0000 0000  ................
00000250: 8000 0000 8000 0000 4b88 4d3a 0000 0000  ........K.M:....
```

| Header offset | Bytes | Meaning | Decoded |
| --- | --- | --- | --- |
| +0 | `45 46 49 20 50 41 52 54` | Signature | ASCII `EFI PART` |
| +12 | `5c 00 00 00` | Header size | 92 |
| +24 | `01 00 …` | MyLBA (where this header lives) | 1 |
| +32 | `ff ff 01 00 …` | AlternateLBA (where the backup lives) | 0x1ffff = 131071 |
| +40 | `22 00 …` | FirstUsableLBA | 34 |
| +48 | `de ff 01 00 …` | LastUsableLBA | 0x1ffde = 131038 |
| +72 | `02 00 …` | Entry array starts at LBA | 2 |
| +80 / +84 | `80 00 00 00` ×2 | Entry count / entry size | 128 / 128 |

The header also stores two CRC32 checksums, one over the header and one over the entry array. You will use them below.

The **protective MBR** is the entry at offset 446 of LBA 0:

```bash
xxd -s 446 -l 16 gpt.img
```

```text
000001be: 0000 0200 ee28 2008 0100 0000 ffff 0100  .....( .........
```

Type byte `ee`, start LBA `01 00 00 00` = 1, sector count `ff ff 01 00` = 0x1ffff = 131071. One fake MBR partition covers the whole disk except LBA 0. Old MBR-only tools see a fully "used" disk and leave it alone.

The first real entry is at byte 1024 (LBA 2). Its first-LBA field decodes to `00 08 00 00` = 2048, its last-LBA field `ff 4f 00 00` = 0x4fff = 20479, and its name field `70 00 31 00` is UTF-16LE for `p1`. Those match `mmls`.

### Worked Example: From a Gap to a Scoped Negative Result

**Trigger artifact.** The `mmls` rows marked `Unallocated` between and after partitions.

**Alternatives rejected.**

- *Assume the gaps are empty.* Rejected because it is an untested claim.
- *Eyeball hexdumps.* Rejected because gap B alone is 10 MiB.
- *Hash every sector of every gap first.* Rejected as a first pass because it costs a hash per sector. A cheaper yes/no question comes first.

**Chosen.** Hash the whole gap, hash the same number of zero bytes, and compare. Only on a mismatch do you localize.

First I planted a marker in gap B at LBA 30000. This is a learner-planted test string in an image I built, not a challenge flag.

```bash
printf 'LAB-PLANT-01 learner-planted marker, not a flag' | dd of=gpt.img bs=512 seek=30000 conv=notrunc
```

Then the yes/no pass (16 hex characters shown per hash):

```bash
gaphash() { n=$(( $2 - $1 + 1 ))
  g=$(dd if=gpt.img bs=512 skip=$1 count=$n 2>/dev/null | sha256sum | cut -c1-16)
  z=$(dd if=/dev/zero bs=512 count=$n 2>/dev/null | sha256sum | cut -c1-16)
  [ "$g" = "$z" ] && r="MATCH (all zero)" || r="DIFFER (non-zero content)"
  echo "LBA $1-$2 n=$n gap=$g zeros=$z -> $r"; }
gaphash 34 2047; gaphash 20480 40959; gaphash 81920 131038
```

```text
LBA 34-2047 n=2014 gap=2c4881bc6abcae1b zeros=2c4881bc6abcae1b -> MATCH (all zero)
LBA 20480-40959 n=20480 gap=33e798939fbbed4b zeros=e5b844cc57f57094 -> DIFFER (non-zero content)
LBA 81920-131038 n=49119 gap=15b41dc7360ba498 zeros=15b41dc7360ba498 -> MATCH (all zero)
```

Gap B differs. Now localize with a per-sector pass. The zero-sector SHA-256 is `076a27c7…36560`.

```bash
dd if=gpt.img bs=512 skip=20480 count=20480 2>/dev/null \
| split -b 512 --filter='sha256sum | cut -c1-64' | nl -v 20480 -w1 -s' ' \
| awk -v z=076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560 '$2!=z{print "nonzero LBA",$1,$2}'
```

```text
nonzero LBA 30000 2ba3de987660ebb7a2c9befa326954ac8bda675b91b2e3bd7570f07dca568678
```

Confirm by eye (30000 × 512 = 0xEA6000):

```text
00ea6000: 4c41 422d 504c 414e 542d 3031 206c 6561  LAB-PLANT-01 lea
```

**The failed path.** Hypothesis: "Unallocated means empty." Evidence that kills it: sector 30000 inside a range that no partition covers is non-zero.

**The ledger entry** (spiral to ch00.it04):

| Claim (one sentence) | Supporting artifact | Falsifying artifact | Status |
| --- | --- | --- | --- |
| No GPT entry covers LBA 20480–40959 | `mmls` and `sgdisk -p` list only p1 and p2 | A third entry in either entry array covering the range | observed |
| LBA 20480–40959 is all zero | would need a whole-gap hash match | a non-zero sector (found at LBA 30000) | **falsified** |
| Gap A (34–2047) is all zero | whole-gap hash match | any non-zero sector | observed (scope below) |

**Absence statement for gap A.** "No partition entry covers LBA 34–2047 (`mmls` 4.12.1 and `sgdisk` 1.0.10, image SHA-256 recorded). Whole-range SHA-256 equals that of 2,014 zero sectors. Not tested: any other image, any range outside LBA 34–2047, or whether data was ever present and later zeroed." The last clause is why the zero-read supports "no data now" and does not support "nothing was ever hidden" (**unsupported**).

> [!check]-  
> **Faded step 1: Gap C.** `mmls` lists `Unallocated` at 81920–131071 and the whole-range hash of *that* row also DIFFERs. Which sectors are non-zero, and is that hidden data? Use the header fields to decide.
>
> **Answer & Why.** The per-sector scan found exactly two non-zero sectors: **LBA 131039** (the start of the backup entry array) and **LBA 131071** (the backup header). They are not hidden data. They are the backup GPT, which `mmls` 4.12.1 folded into its tail `Unallocated` row in this run. The header's LastUsableLBA is 131038, and the range 81920–131038 hashed as all zero (the MATCH line above). Decision rule: **bound your gap by FirstUsable/LastUsable from the header, not by the last row of a tool's table.**

> [!check]-  
> **Faded step 2: Gap length.** From the `mmls` rows, how many MiB is gap B, and does it cover the sector you planted?
>
> **Answer & Why.** 40959 − 20480 + 1 = 20,480 sectors × 512 B = 10,485,760 B = 10 MiB. Sector 30000 lies inside 20480–40959, so the planted marker is in the gap. This is the same LBA-to-offset arithmetic as ch01.it01.

### Re-triage Trigger: When the Two GPT Copies Disagree

I copied the image and overwrote bytes of the primary entry for p1 (`printf '\xfe' | dd … seek=$((1024+40)) conv=notrunc`). Under `/bin/sh` (dash), `printf` wrote the four literal characters `\xfe`, not one byte. That is why the end LBA below is a large number and not 20478.

```text
$ sgdisk -v bad.img
Warning! Main partition table CRC mismatch! Loaded backup partition table
instead of main partition table!
...
Main header: OK
Backup header: OK
Main partition table: ERROR
Backup partition table: OK
...
Identified 1 problems!

$ mmls bad.img        (rows 004-006 only)
004:  000       0000002048   1701214300   1701212253   p1
005:  001       0000040960   0000081919   0000040960   p2
006:  -------   0000081920   0000131071   0000049152   Unallocated
```

Two tools read the same file and returned different layouts. `sgdisk` detected the checksum mismatch and fell back to the backup table. `mmls` printed the primary table's values, including a nonsense end LBA that runs far past the end of the disk. I did not read the `mmls` source, so [Inference] it does not reject a table whose CRC fails.

**Stop and re-triage.** Do not write any "no partition at X" statement from one copy. Record both layouts and the CRC result, and state which table you treated as authoritative and why. Choosing between them is a design decision to escalate. It is not yours to resolve silently.

### Misconception Repair

**"Unallocated space contains nothing."** It means only that no entry claims the range. Gap B is the counterexample: the table says nothing about it, yet LBA 30000 holds data.

**"A protective MBR means the disk is MBR-partitioned."** In this image LBA 0 holds one entry of type `ee` covering LBA 1 through the end of the disk. The partitions live in the GPT, and the `EFI PART` signature at LBA 1 is the proof. The test has two parts: type `ee` in LBA 0, and the signature at byte 512. A falsifier is a type-`ee` entry with no `EFI PART` at LBA 1, which would be an inconsistent disk you must report as such.

**Public cross-check (do this in your lab notes).** Pick a GPT-partitioned image from a public reference collection, record its URL, retrieval date and SHA-256, run `mmls`, and compare against the dataset's own documentation. NIST's CFReDS portal says most of its datasets describe the type and location of their significant artifacts, so you can compare your findings against documented placements. Digital Corpora's NPS test images are approved for public release and free of non-public PII. **[Unverified]:** I did not confirm that any specific listed image uses GPT, so check the dataset's description before you rely on it. If the public image's layout contradicts your `mmls` reading, treat that as the re-triage trigger above. [commerce](https://data.commerce.gov/node/211544)[digitalcorpora](https://digitalcorpora.org/corpora/disk-images/)

### Exit Check (Production & Transfer)

> [!question]  
> **1. Causal.** Gap B read non-zero, but gap A read all zero. Explain why neither result lets you claim "the user hid nothing," and rewrite gap A's result as an absence statement with scope.
>
> > [!check]- Answer & Why  
> > "Unallocated" is a statement about table coverage, not content. A zero-read shows content *now*. It cannot show that data was never there or that nothing else was tested. A defensible statement names the LBA range, the test (whole-range SHA-256 equal to equal-length zeros), the tool versions and image hash, and lists what was not tested: other ranges, other images, and history before the zeroing.
>
> **2. Transfer.** A 500 GiB gap lies between two partitions on a real disk. Per-sector hashing means 1,048,576,000 hashes. What is your first pass, what does a DIFFER cost you, and what must the absence statement say if you stop at the timebox?
>
> > [!check]- Answer & Why  
> > First pass: a single streaming yes/no comparison of the gap against zeros, ideally one that exits at the first difference. That variant was not run in this build. On DIFFER, bisect the range by halves and then run the per-sector pass only on the small surviving range. If you hit the 50-minute timebox first, the absence statement must give the exact LBA range *actually* scanned and say the remainder is untested. Otherwise you have claimed coverage you do not have.

### Retention Anchors

- **Primitives.** The protective MBR (type `ee`, start LBA 1) is a decoy. The primary header is at LBA 1 and a mirror backup is at the last LBA. The entry array is 32 sectors starting at LBA 2. FirstUsable and LastUsable bound the gaps.
- **Causal edges.** The header's range bounds the gaps, a gap is any sector no entry covers, and a zero-hash comparison tests a gap's content. The result is a claim only when it carries its scope.
- **Boundary conditions.** Use the header's usable range, not a tool's last "Unallocated" row, because the backup GPT sits in that row. If the primary and backup copies disagree, stop and escalate. A zero-read does not prove that data was never there.

**Next:** ch02.it01, Name → Record → Data: how a filename leads to the metadata that describes a file's content.

## Chapter 1 Synthesis: Disks as Byte Arrays: Sectors and Partitions

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    DISK["Disk image = flat array of bytes"] --> SS["Sector size: confirm with mmls"]
    SS --> LBA["byte = LBA x sector size"]
    LBA --> MBR["Sector 0: MBR, entry n at 0x1BE + 16 x n-1"]
    MBR --> LE["Little-endian decode: type +4, start +8, count +12"]
    LE --> END["end = start + count - 1"]
    END --> CHK["Bounds check: start + count <= image sectors"]
    CHK --> UNITS["mount takes bytes, Sleuth Kit -o takes sectors"]
    CHK -.->|"hand arithmetic cross-checks"| TOOL["mmls output"]
    MBR --> PMBR["Type ee entry = protective MBR, a decoy"]
    PMBR --> GPT["Primary header LBA 1, array from LBA 2, backup at last LBA"]
    GPT --> USE["FirstUsable and LastUsable bound the gaps"]
    GPT --> DIS["Primary and backup disagree: stop and escalate"]
    USE --> GAP["Gap = usable sector no entry covers"]
    GAP --> HASH["Zero-hash comparison of the gap"]
    HASH --> CLAIM["Negative result is a claim only with its scope"]
```

The first half of the chapter turns bytes into ranges: sector size, offset, decoded entry, end sector, bounds check. The second half uses those ranges to find what no entry covers, and it limits what you may claim about that space.

### Side-by-Side Discrimination Table

| Confusable pair | Use A when | Use B when | Failure mode if confused |
| --- | --- | --- | --- |
| **Byte offset** vs **sector offset** | **Bytes:** `mount -o offset=` | **Sectors:** Sleuth Kit `-o` (`mmls`, `fls`) | Feeding 63 to `mount` or 32,256 to `-o` points at the wrong place or fails |
| **Count** vs **end sector** | **Count:** reading the entry's +12 field | **End:** stating the range, hashing, bounding a gap | Skipping the −1 puts the end one sector too far, into the next range |
| **Raw bytes** vs **decoded value** | **Raw:** what `xxd` shows on disk | **Decoded:** reverse bytes, then read, before any arithmetic | `3f 00 00 00` read as 0x3f000000 gives a start far beyond the image |
| **Protective MBR** vs **real MBR table** | **Protective:** type `ee` at start LBA 1, so go read the GPT | **Real:** types like `83` or `07` with real ranges | Treating `ee` as a partition, or mounting it |
| **Primary GPT** vs **backup GPT** | **Primary:** header LBA 1, array from LBA 2, normal reading | **Backup:** last LBA, used only to compare | A tool's last "Unallocated" row swallows the backup, and its non-zero bytes look like hidden data |
| **Header usable range** vs **tool's last Unallocated row** | **Header:** FirstUsable to LastUsable, to bound gaps | **Tool row:** a hint only | A wrong gap boundary makes the hash fail, or the claim wrong |
| **Hand decode** vs **`mmls`** | **Hand:** when tools disagree or a number feels wrong | **`mmls`:** quick listing, once you can cross-check it | Trusting one tool with no independent check |
| **Zero-read** vs **"never had data"** | **Zero-read:** "this range hashed equal to zeros" | **"Never had data":** not supportable from this evidence | An unscoped "nothing was there" claim goes beyond what you tested |

### Interleaved Practice Set

> [!question] Problem 1: "It mounted, so that's the disk"  
> A 512-byte-sector image has 1,048,576 sectors. An analyst mounted entry 1 (start 2048, count 204,800, so it ends at 206,847) and reports "single-partition disk." You run `xxd -s 0x1b0 -l 0x50 disk.img` and find this 16-byte entry:
>
> `00 fe ff ff 83 fe ff ff 00 28 03 00 00 b8 0c 00`
>
> (a) At what file offset does this entry begin? (b) Decode its type, start, count and end. (c) Give the `mount` offset and the Sleuth Kit `-o` value. (d) Does the bounds check pass? (e) Correct the analyst's claim.

> [!check]- Answer & Why  
> **(a)** This is entry 2, so it starts at $0x1BE + 16 = 0x1CE$.
>
> **(b)** Type is `83`. Start bytes `00 28 03 00` reverse to 0x00032800, which is **206,848**. Count bytes `00 b8 0c 00` reverse to 0x000CB800, which is **833,536**. End is $206{,}848 + 833{,}536 - 1 = $ **1,040,383**.
>
> **(c)** `mount` takes bytes: $206{,}848 \times 512 = $ **105,906,176**. Sleuth Kit `-o` takes sectors: **206848**, after confirming 512-byte sectors with `mmls`.
>
> **(d)** $206{,}848 + 833{,}536 = 1{,}040{,}384 \le 1{,}048{,}576$, so it passes.
>
> **(e)** A mount touches one range only. Entry 2 is a second populated entry that starts right after entry 1 ends (206,847 then 206,848). The table holds at least two partitions, and entries 3 and 4 are still unread, so no total can be claimed yet.
>
> **Why:** this combines the little-endian and −1 invariants with the "read all four entries" decision trigger.

> [!question] Problem 2: The "hidden data" in the tail  
> A GPT image has 20,971,520 sectors of 512 bytes. The primary header gives FirstUsable = 34 and LastUsable = 20,971,486. The entries are P1 at LBA 2048–1,050,623 and P2 at LBA 1,050,624–20,000,000. `mmls` lists a last row, "Unallocated 20,000,001–20,971,519." An analyst hashes that whole row, sees a mismatch against an all-zero hash of the same length, and writes "hidden data in unallocated space."
>
> (a) What range should be hashed for the tail gap, and how many sectors is it? (b) Explain the mismatch. (c) Give the `dd` command for the correct range. (d) If the corrected range then matches the zero hash, write the claim. (e) The backup header's LastUsable differs from the primary's. What do you do?

> [!check]- Answer & Why  
> **(a)** Use the header's range: LBA 20,000,001–20,971,486. That is $20{,}971{,}486 - 20{,}000{,}001 + 1 = $ **971,486 sectors**.
>
> **(b)** The tool's row runs to the last LBA and includes the backup GPT: LBA 20,971,487–20,971,519, which is 32 sectors of backup entry array plus 1 backup header, 33 in all. Those sectors are not zero, so the mismatch has an ordinary explanation.
>
> **(c)** `dd if=disk.img bs=512 skip=20000001 count=971486 | sha256sum`, compared against the hash of 971,486 × 512 zero bytes.
>
> **(d)** "In disk.img, LBA 20,000,001–20,971,486 (971,486 sectors) hashed equal to an all-zero range of the same length (SHA-256, date). The head gap at LBA 34–2047 and the backup GPT region were not examined. This does not show that data was never there; it could have been wiped."
>
> **(e)** Stop and escalate. Do not pick a copy and continue.
>
> **Why:** the backup GPT sits inside the tool's last Unallocated row, so only the header's usable range bounds a gap correctly. A zero-read is a scoped claim.

> [!question] Problem 3: Two tools, two answers  
> The image has 1,040,448 sectors of 512 bytes. `mmls` shows a partition starting at sector 63. Teammate A ran `mount -o loop,offset=63 disk.img /mnt/x` and it failed. Teammate B decoded the entry bytes `3f 00 00 00` as 0x3f000000, and the count bytes are `00 e0 0f 00`.
>
> (a) What went wrong for each teammate? (b) Give the correct start, count, end and `mount` offset. (c) Run the bounds check. (d) Which decision trigger applies?

> [!check]- Answer & Why  
> **(a)** A passed sectors to a bytes-taking tool. B forgot to reverse the bytes first. 0x3f000000 is 1,056,964,608, far past the end of the image.
>
> **(b)** Start `3f 00 00 00` reverses to 0x0000003f, which is **63**. Count `00 e0 0f 00` reverses to 0x000FE000, which is **1,040,384**. End is $63 + 1{,}040{,}384 - 1 = $ **1,040,446**. `mount` offset is $63 \times 512 = $ **32,256**.
>
> **(c)** $63 + 1{,}040{,}384 = 1{,}040{,}447 \le 1{,}040{,}448$, so it passes. B's value would have failed this check at once.
>
> **(d)** "Two tools disagree, or a number feels wrong → decode the 16-byte entry by hand."
>
> **Why:** the units trap and the byte-order trap are independent. The bounds check catches the second one quickly.

> [!question] Problem 4: One entry in sector 0  
> The same 10 GiB image (20,971,520 sectors, 512 bytes) has a single entry in sector 0:
>
> `00 00 01 00 ee ff ff ff 01 00 00 00 ff ff 3f 01`
>
> A teammate says "one partition, type `ee`, mount it at offset 512." (a) Decode start, count and end. (b) Does the bounds check pass? (c) What does the entry tell you about partitions? (d) What do you read next, and at what byte offsets? (e) What claim is currently allowed?

> [!check]- Answer & Why  
> **(a)** Type is `ee`. Start `01 00 00 00` reverses to **1**. Count `ff ff 3f 01` reverses to 0x013FFFFF, which is **20,971,519**. End is $1 + 20{,}971{,}519 - 1 = $ **20,971,519**, the last LBA.
>
> **(b)** $1 + 20{,}971{,}519 = 20{,}971{,}520 \le 20{,}971{,}520$, so it passes. Passing only shows the range is consistent, not that it is a real partition.
>
> **(c)** Almost nothing. Type `ee` is the protective MBR placeholder spanning the disk. It is a decoy, and offset 512 is the GPT header, not a filesystem.
>
> **(d)** The primary header at LBA 1 is byte offset **512**. The entry array starts at LBA 2, byte **1024**, and is 32 sectors long. The backup header is at LBA 20,971,519, byte 10,737,417,728, and is used only to compare.
>
> **(e)** "Sector 0 holds a protective MBR; the partition count is undetermined until the GPT entry array is read."
>
> **Why:** this combines the MBR entry layout with the GPT primitives.

### Novel Transfer Challenge

> [!question] The 4 KiB-sector USB image  
> `mmls` reports a GPT image with **4096-byte logical sectors** and 1,048,576 sectors in total (4 GiB). One entry lists a partition at LBA 256–262,399. Assume the GPT entry array is the minimum 16,384 bytes. (The 32-sector figure from this chapter is that 16,384 bytes divided by 512.)
>
> (a) Give the `mount` byte offset, and the wrong value a 512-byte habit would give. (b) Where, in bytes, are the primary header and the entry array? (c) Derive FirstUsable and LastUsable. (d) Give the tail gap range, its sector count, and a command to hash it against zeros. (e) Write the claim if the hash matches zeros.

> [!check]- Answer & Why  
> **(a)** $256 \times 4096 = $ **1,048,576**. The 512-byte habit gives $256 \times 512 = 131{,}072$, which is wrong. The invariant is $\text{byte} = \text{LBA} \times \text{sector size}$, with the sector size taken from `mmls`.
>
> **(b)** The header is at LBA 1, byte **4096**. The entry array starts at LBA 2, byte **8192**. At 4096 bytes per sector, 16,384 bytes is only 4 sectors, so the array occupies LBA 2–5 rather than 32 sectors.
>
> **(c)** FirstUsable = 6. The last LBA is 1,048,575. The backup header is at 1,048,575 and the backup array at 1,048,571–1,048,574, so LastUsable = **1,048,570**. On real evidence, read both values from the header and use this derivation only as a cross-check.
>
> **(d)** The partition ends at $256 + 262{,}144 - 1 = 262{,}399$, so the tail gap is LBA **262,400–1,048,570**, which is **786,171 sectors**. For example: `dd if=usb.img bs=4096 skip=262400 count=786171 | sha256sum`, compared with `head -c $((786171*4096)) /dev/zero | sha256sum`. The gap starts at byte 1,074,790,400. A tool's last Unallocated row would also include the 5 backup-GPT sectors, LBA 1,048,571–1,048,575.
>
> **(e)** "In usb.img (4096-byte sectors), LBA 262,400–1,048,570 hashed equal to an all-zero range of the same length (SHA-256, date). The head gap at LBA 6–255 (250 sectors) and the backup GPT were not examined. This does not show data was never present."
>
> **Why:** the chapter's rules were stated with 512-byte numbers, but what they depend on is the sector size. The same checks carry over to any sector size once you recompute the numbers.


# Filesystem Internals: Names, Metadata, and Content

## Name → Record → Data: Directory Entry vs Metadata Record

## Name → Record → Data: Directory Entry vs Metadata Record

> [!warning] Verification status  
> [Unverified] This unit contains no observed tool output. When I wrote it, the authoring sandbox had neither Sleuth Kit nor network access, so I could not run `fls`, `istat` or `icat` on the real image. Every "Observed output" slot below is an empty template for your run. I have not invented output to fill it. Sentences about what this specific image will show carry a label. Sentences about how the tools work are standard documented behavior, and I checked them against my own knowledge only. Where your run disagrees with me, believe your run.

### Advance Organizer

**Where this fits.** Chapter 1 taught you to find a partition from raw bytes. This chapter goes one level in: once you can see a filesystem, how does a *name* lead to *content*? The unit's goal is narrow: tell apart three things people usually blur into one thing called "the file", and learn which tool reads which.

**Two-line refreshers on prerequisites.**

- *LBA arithmetic (ch01.it01):* byte offset = LBA × 512, and an MBR partition entry stores its start LBA as a 4-byte little-endian number at entry offset 8.
- *B-tree index (concept):* a sorted lookup structure that finds a key without scanning everything. A directory is such an index, mapping a name to something else.

**Terms we will define as we meet them:** *directory entry*, *metadata record*, *record number*, *content locations* ("data runs"), *allocated*.

**The problem it solves.** The scenario is "what did the user exfiltrate, and when?" Much of the evidence is files that were deleted. You cannot cite a file by name once the name is gone, so you need another way to point at it.

> [!question] Entry Prediction  
> A user deletes `report.doc` from a folder. Before reading on, commit to answers for three things:
>
> 1. Does a listing of that folder still show the name `report.doc`?
> 2. Does the disk still hold something that records the file's size and where its content sits?
> 3. Are the content bytes zeroed?
>
> Write down yes/no/unsure for each.
>
> > [!check]- Answer & Why  
> > Most beginners predict "no, no, yes", because they picture a file as one object that is removed as a unit. The unit argues for a different picture. (1) A normal listing hides the name. A listing that asks for not-in-use entries (`fls -d`) can still show it. (2) A separate record of size and content location can still be present and marked not-in-use. (3) Content is not automatically zeroed. Whether it survives is something you test, not assume. The rest of the unit builds the picture that makes "yes/yes/not necessarily" sensible.

---

### Intuition to Formalism (Concreteness Fading)

**Concrete: a library.** A paper card in the card catalog says "*Tides of the Bay* → accession no. 4471". That card is not the book. Accession number 4471 points to a ledger sheet that says "212 pages, shelf 9B, positions 14–15". The pages sit on the shelf. Pull the card out of the catalog and the sheet and the pages are still there. You just no longer have a name to look them up by. You can still walk to the ledger and ask for sheet 4471 directly.

**Representational: the same thing as a table.**

| Library | Filesystem term | Holds | Has its own "in use?" flag |
| --- | --- | --- | --- |
| Catalog card | **Directory entry** | a name and a record number | yes |
| Ledger sheet | **Metadata record** | size, content locations (*data runs*), and more we skip today | yes |
| Pages on shelf | **Content** | the bytes | no, it is just bytes |

```mermaid
flowchart LR
  A["Directory entry<br/>name + record number + in-use flag"] -->|"record number"| B["Metadata record<br/>size + content locations + in-use flag"]
  B -->|"content locations (data runs)"| C["Content<br/>bytes on disk"]
  F["fls reads this"] -.-> A
  I["istat reads this"] -.-> B
  X["icat follows B to C"] -.-> C
```

**Abstract invariant.** Name → record number → metadata record → content locations → bytes. Each hop is separate, and the first two hops each carry their own *allocated* flag. "Allocated" means "the filesystem currently treats this as in use". "Unallocated" means "marked not-in-use". It does not mean "erased".

**The three tools by role, not by flags:**

- `fls` lists **names** and the record number each name points to.
- `istat` prints **one metadata record**, chosen by record number.
- `icat` follows a record number to its content and writes the **bytes** to standard output.

---

### First-Principles Mechanism & Misconceptions

**Why content can outlive a name.** Content is found through the record's content locations, not through the name. The name is a convenience for humans. The path the filesystem follows is *record number → record → locations*. If the name entry is marked not-in-use, nothing in that chain has to change for the content to stay put.

**Boundary.** Today we only *observe* what is intact. Exactly which fields change at deletion, and why content sometimes does not survive, are later units. Treat survival as a hypothesis, and treat `icat` as the experiment that tests it.

**Two flags, four possible combinations:**

| Entry flag (seen in `fls`) | Record flag (seen in `istat`) | What it usually means | Today's action |
| --- | --- | --- | --- |
| in use | in use | ordinary live file | control case |
| not in use (`*` in `fls`) | not in use | **deleted file, target case** | proceed to `icat` |
| not in use | in use | record now belongs to something else, or another name points to it | **stop**, you cannot cite it as the deleted file |
| in use | not in use | should not occur in a healthy filesystem [Inference] | **stop**, re-triage |

> [!question] Misconception 1 (Predict → Refute → Repair): "A file is its name."  
> Predict: if you rename nothing but only hide the name, what do you lose, the file or only a way to find it? Then say what evidence in this unit would refute "file = name".
>
> > [!check]- Answer & Why  
> > **Refute:** the chain has two other hops after the name. A deleted-entry listing that returns a record number, plus a record that shows a size and content locations, is direct evidence that something file-like exists apart from the name. **Repair:** a file is better modelled as record + content. The name is one *index entry* pointing at it. That also explains why `icat` takes a record number, not a path.

> [!question] Misconception 2 (Predict → Refute → Repair): "Deleting a file zeroes its content."  
> Predict: what single observation would refute this universal claim, and what would you conclude if you never find that observation on this image?
>
> > [!check]- Answer & Why  
> > **Refute:** one deleted entry whose `icat` output is non-zero, correctly sized and has a plausible format header is enough to kill a universal claim. [Unverified] I did not observe such an entry on this image. Your run supplies it. **Repair:** replace the universal claim with a per-file test. If every deleted entry you try returns zeros or errors, that is a finding too. Record it as a scoped result, not as proof about all deletions.

---

### Contrasting Cases

Patterns below describe how the tools behave in general. [Unverified] None of them is an observed result on SCHARDT.

|  | A. Live file (control) | B. Deleted, content intact (**target**) | C. Record reassigned | Non-example: browsing a mounted image |
| --- | --- | --- | --- | --- |
| `fls` shows it | in `fls -r` with no `*` | only with `-d`, line starts with `*` | with `-d`, `*` present | **not at all** |
| `istat` record flag | in use | not in use | in use | n/a (never reached) |
| `istat` size and locations | present | present | may not match the deleted name | n/a |
| `icat` by record number | bytes | bytes (if intact) | bytes of **something else** | n/a |
| Safe to cite as "the deleted file"? | not applicable | yes, after the checks in the worked example | **no** | **no** |

**Why each differs.** A and B share the same chain and differ only in flags. C breaks the link between name and record: the number still resolves, but to a different file. The non-example never sees B at all, because a mounted view shows only in-use names. That is why browsing is rejected as a method for this task.

> [!question] Discrimination drill  
> You see `* 1234` in `fls -d` output. `istat` on `1234` says the record is **in use**. Which column are you in, and what do you do?
>
> > [!check]- Answer & Why  
> > Column C, record reassigned. Do not run `icat` and cite the result as the deleted file, because the record may now describe a different file. Log the entry as "name seen, record reassigned, content unattributable", and move on. The reassignment mechanism is a later unit.

---

### Worked Example: one deleted entry in SCHARDT.001

**Artifact and provenance.**

- This is the NIST CFReDS "Hacking Case" image. A third-party writeup lists it as an EnCase image split across two E01 segments named "4Dell Latitude CPi". [vercel](https://bakeery.vercel.app/blog/hacking-case)
- Dissect's documentation uses the name SCHARDT.001 for this same case's image. [readthedocs](https://dissect.readthedocs.io/en/stable/usage/introduction.html)
- [Unverified] I could not confirm which formats NIST's archive serves today.
- The answer key gives an image hash of AEE4FCD9301C03B3B054623CA261959A and Windows XP as the OS. [Unverified] I do not know if that value applies to the E01 set or to a raw copy, so use it as a comparison, not a verdict. [nist](https://cfreds-archive.nist.gov/images/TestAnswers.pdf)

**Timebox for a novice: 60 minutes.** Budget: setup 10, listing 10, control 10, `istat` 15, `icat` and checks 10, ledger 5.

**Decision before any command.**

| Question | Choice | Rejected | Why rejected |
| --- | --- | --- | --- |
| Cheapest discriminating artifact | `fls -d` | full `fls -r` first | the deleted-only list is shorter and answers "which names are not in use" directly |
| How to point at the content | `istat` the record, then `icat` by record number | `cat` by name | fails once the name entry is gone |
| Alternative | none from raw search | grepping raw bytes for content | finds bytes with no name, no record, no allocation status, so nothing citable at file level |

#### Step 0: integrity and offset (10 min)

```bash
# Base image: Kali rolling | packages: sleuthkit, ewf-tools (only if you hold the E01), xxd, coreutils
sudo apt install sleuthkit ewf-tools
fls -V                                   # RECORD this version string in your notes
# If you have the E01 pair (free, no licence needed):
mkdir -p /mnt/ewf
ewfmount "4Dell Latitude CPi.E01" /mnt/ewf   # [Unverified] it should find the .E02 segment by name
IMG=/mnt/ewf/ewf1
# If you have a single raw file instead: IMG=SCHARDT.001
md5sum "$IMG"                            # compare with the answer-key value above, do not assume a match
xxd -s 446 -l 16 "$IMG"                  # first MBR partition entry
```

Observed output: *paste yours here.*

**Predicted shape of `xxd`.** [Inference] A third-party writeup mounts this volume with an offset of 32256 bytes. Since $32256 \div 512 = 63$, the start LBA should be 63. That is `3f 00 00 00` in little-endian, at entry offset 8. If your bytes differ, trust your bytes, redo the arithmetic, and use your LBA in every `-o` flag below. [infosecinstitute](https://resources.infosecinstitute.com/registry-forensics-regripper-command-line-linux/)

**Stop and re-triage if** `xxd` shows all zeros (wrong image or failed mount), or your `md5sum` differs from the answer key. In that case, check you have the whole image before continuing.

#### Step 1: list deleted names (10 min)

```bash
fls -o 63 -r -d -p "$IMG" | wc -l        # how many first
fls -o 63 -r -d -p "$IMG" | head -40
```

Observed output: *paste yours here.*

**Schematic only, not output:** `<type>/<type> * <R>-<…>: <path>`. The `*` marks a not-in-use name. The number before the first hyphen is the record number *R*. The rest of the address is a later-unit detail, so copy it as printed if a tool asks.

Pick one regular-file entry, note path and *R*.

**Stop and re-triage if** `fls` prints "cannot determine file system type" (wrong `-o`), or the count is huge (narrow with `grep -i` on the path before reading).

---

### Worked Example (continued): control, then target

#### Step 2: build the control (10 min)

A control proves your `icat` route works on a file you can read another way. A third-party writeup says the image contains a `C:\Boot.ini`, so use it. [github](https://github.com/Pruthviraj-S/Computer-Forensics)

```bash
# Base image: Kali rolling | packages: sleuthkit, ntfs-3g (free)
fls -o 63 -r -p "$IMG" | grep -i -m1 'boot.ini'      # get record number R_ctl
icat -o 63 "$IMG" R_ctl | sha256sum                  # route 1: by record

sudo mkdir -p /mnt/ctl
sudo mount -t ntfs-3g -o ro,loop,offset=32256 "$IMG" /mnt/ctl   # read-only mount
f=$(find /mnt/ctl -maxdepth 1 -iname boot.ini)
sha256sum "$f"                                       # route 2: through a mounted view
sudo umount /mnt/ctl
```

Observed output: *paste yours here. The two hashes should match.*

**Stop and re-triage if** the hashes differ: that is the unit's re-triage trigger. Fix offset, image or record number before touching the deleted entry. Do not proceed on an unvalidated route.

#### Step 3: `istat` the target record (15 min)

```bash
istat -o 63 "$IMG" R | less
```

Read **four things only**, and ignore everything else (timestamps and the rest are later units):

1. allocation line, expected "Not Allocated" for a deleted file [Unverified exact wording]
2. size
3. a non-empty list of content locations
4. that the record number matches *R*

**Stop and re-triage if** the record says allocated (Case C), or there is no content-location list (a case deferred to ch02.it02). Pick another deleted entry.

#### Step 4: `icat` and validate (10 min)

```bash
icat -o 63 "$IMG" R > /tmp/E.bin
wc -c /tmp/E.bin                         # must equal the size from istat
file /tmp/E.bin                          # does the format match the extension?
xxd /tmp/E.bin | head -4                 # header sanity (CTF 01 skills)
sha256sum /tmp/E.bin
```

Observed output: *paste yours here.*

#### Step 5: the ledger entry (5 min, spiral to ch00.it04)

| Field | Entry |
| --- | --- |
| **Claim (one sentence)** | The deleted entry at path *P* (record *R*, partition at LBA 63) still has recoverable content. |
| **Supporting artifact** | `istat R`: not allocated, size *S*, non-empty location list. `icat R`: *S* bytes, `file` reports type *T*. |
| **Falsifying artifact** | `icat R` returns fewer than *S* bytes, all zeros, or a header that contradicts the extension. |
| **Status** | `icat` output exists: *observed*. Those bytes are the file's original content: *inferred*. That anyone opened, copied or sent it, or when it was deleted: *unsupported* by anything read today. |

**The failed path.**

- **Wrong hypothesis:** "absent from the directory listing means the file is gone."
- **Killing evidence:** `istat` shows a not-allocated record with a size and a content-location list, and `icat` returns bytes with a plausible header.
- **Honest caveat:** [Unverified] I could not run this on SCHARDT, so your Step 3 and Step 4 output is the evidence. If instead it shows no locations or zeros, record "content not recoverable via this record for entry *P*" as a scoped result.

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Without looking back, state what `fls`, `istat` and `icat` each return, and which of the two "in use" flags each one exposes.
>
> > [!check]- Answer & Why  
> > `fls` returns names with record numbers and exposes the **entry's** flag (`*` when not in use). `istat` returns one record's details and exposes the **record's** flag. `icat` returns content bytes by following a record number and exposes neither flag. Knowing which tool reads which hop is what lets you tell "name gone" from "record gone" from "content gone".

> [!question] 2. Discrimination  
> `istat` says Not Allocated, size 8,192 bytes, a non-empty location list. `icat` returns 8,192 bytes of `00`. Which statuses go in the ledger, observed, inferred or unsupported, for "the original content survives"?
>
> > [!check]- Answer & Why  
> > *Observed:* the record is unallocated and `icat` returned 8,192 zero bytes. *Unsupported:* that the original content survived. The all-zeros output is the falsifier from your ledger row. Record it as a falsified claim for this entry, not as a tool failure.

> [!question] 3. Novel transfer  
> A teammate writes "no file called `plan.xlsx` was ever on this disk: it's not in the `fls -r` listing." Rewrite that as a defensible absence statement with scope, and name one search that would widen it.
>
> > [!check]- Answer & Why  
> > "No in-use directory entry named `plan.xlsx` appears in `fls -r` of the partition at LBA 63 in image *X* (hash *H*)." That covers only in-use names in one partition. Widen it with `fls -r -d` on the same partition. Other partitions and the unallocated gaps remain unsearched, so "never on this disk" is unsupported.

> [!question] 4. Spiral link (ch01.it01)  
> A partition's start LBA in the MBR bytes is `80 00 00 00`. Give the `-o` value and the byte offset for a mount.
>
> > [!check]- Answer & Why  
> > Little-endian `80 00 00 00` = $0x80 = 128$, so `-o 128` and offset $128 \times 512 = 65536$ bytes. The same arithmetic produced 63 and 32256 for this image's predicted start.

---

### Retention Anchors

- **Primitives:** directory entry (name + record number + in-use flag); metadata record (size + content locations + in-use flag); content (bytes).
- **Causal edges:** name → record number → record → content locations → bytes. Any hop can be marked not-in-use without the next hop changing.
- **Tool roles:** `fls` reads names, `istat` reads one record, `icat` follows a record to bytes.
- **Refuted misconceptions:** a file is its name (the chain has two more hops). Deleting zeroes content (universal claims fall to one counterexample, and survival is tested per file).
- **Discipline:** control first, `istat` before `icat`, size and header checks, and an observed/inferred/unsupported status on every line.
- **Next:** ch02.it02, NTFS MFT Record Anatomy. Everything `istat` printed that you skipped today is next.

## NTFS MFT Record Anatomy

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

## ext4 Inodes, Extents, and the Journal

## ext4 Inodes, Extents, and the Journal

### Advance Organizer

**Where you are.** Chapter 2 asks how a filesystem turns a *name* into *content*, and what it leaves behind when that chain is cut. In ch02.it01 you learned that a directory entry holds only a name and an inode number, and the metadata record it points to holds everything else. This unit opens that record on ext4 and the log that protects it. Spiral link: in ch01.it02 you wrote a negative result about an unallocated gap, including where you searched. "Nothing in the journal" needs the same discipline.

**Three new ideas, pre-trained:**

- **Inode:** ext4's fixed-size metadata record (256 bytes on our image). It holds size, link count, flags, a deletion-time field (`dtime`), and a 60-byte field `i_block` that says where the data lives.
- **Extent:** one run of contiguous blocks, written as *(logical start, length, physical start)*. The **extent tree** is a 12-byte header plus 12-byte entries. Four entries fit inside `i_block`.
- **jbd2 journal:** ext4's write-ahead log. Refresher: write the intended change to a log first, apply it second, so a crash can be replayed. It lives in a reserved ring (inode 8) and stores whole 1,024-byte images of metadata blocks.

**The problem this solves.** After `rm`, which of these still exist: the name, the inode's fields, the extent entry, the data bytes, an older copy of the inode in the journal? You must label each one *observed*, *inferred* or *unsupported*.

**Environment actually used** (the brief says Debian stable; I ran Ubuntu, and the package names are the same on Debian but the versions differ, so record yours with `dpkg -l`):

| Item | Value |
| --- | --- |
| Base image | Ubuntu 24.04.5 LTS (noble), kernel 6.18.44-fc-v1252, run as root (loop mount) |
| e2fsprogs | 1.47.0-2.4~exp1ubuntu4.1 (`debugfs 1.47.0`) |
| sleuthkit | 4.12.1+dfsg-1.1ubuntu2 (`apt-get update && apt-get install -y sleuthkit`) |
| Python | 3, read-level, one script below |

**Provenance.** Every output below is from my own run of the learner-built image. I could not obtain the Honeynet image in this session, so that step is a field task with no recorded output (see the end of the worked section).

---

> [!question] Entry Prediction  
> You mount a fresh ext4 filesystem and create a 63,000-byte file. You unmount it cleanly, then mount it again and run `rm` on the file. For each item, answer **yes or no** (can you still find it in the unmounted image?) and give a one-sentence reason:  
> (a) the file's name in its directory listing; (b) the inode's size field; (c) the extent entry in the inode; (d) the file's data bytes; (e) an older copy of the inode, with size and extent intact, somewhere in the image.

> [!check]- Answer & Why  
> **(a) no, (b) no, (c) no, (d) yes, (e) yes, with a caveat.** The kernel removes the name, zeroes the inode's size and extent entry, and marks the blocks free. It never walks the freed data blocks to erase them. The journal copied whole blocks of metadata *before* the change, so an earlier copy of the inode block can survive in the ring. The caveat is the whole point of this unit. That copy lasts only until later transactions overwrite it, and nothing guarantees it will be there. You will see each answer in real output below.

---

### Concrete-to-Abstract Model

#### Concrete: create, snapshot, delete

```bash
# base: Ubuntu 24.04.5 (noble), kernel 6.18.44-fc-v1252, root.  e2fsprogs 1.47.0, sleuthkit 4.12.1
truncate -s 16M lab.img
mke2fs -q -t ext4 -L ctf04 -b 1024 -O ^resize_inode lab.img   # 1 KiB blocks keep numbers small
mkdir -p mnt && mount -o loop lab.img mnt
python3 -c "
for i in range(3000): print('EXFIL-DEMO-LINE %04d' % i)" > mnt/secret.txt   # 3000 x 21 B = 63,000 B
sync; sleep 1; sync
umount mnt; cp lab.img before_delete.img; mount -o loop lab.img mnt
rm mnt/secret.txt; sync; sleep 1; sync
umount mnt; cp lab.img after_delete.img
fls -f ext4 before_delete.img;  fls -f ext4 after_delete.img;  fls -r -d -f ext4 after_delete.img
```

Observed:

```text
d/d 11:	lost+found                      <- fls before
r/r 12:	secret.txt
V/V 4097:	$OrphanFiles
---
d/d 11:	lost+found                      <- fls after: name gone
V/V 4097:	$OrphanFiles
---
-/r * 12:	$OrphanFiles/OrphanFile-12  <- fls -r -d: TSK's own placeholder label, not a user-chosen name
```

`OrphanFile-12` is a label TSK invents for an unallocated inode that no directory entry points to. The old name is not recoverable from it. This is the ch02.it01 indirection in action: the name layer lost its entry, and the inode layer still exists.

Now the inode itself (`istat -f ext4 IMG 12`, with the timestamp block trimmed because those fields get their own unit):

```text
BEFORE                         AFTER
Allocated                      Not Allocated
Flags: Extents,                Flags: Extents,
size: 63000                    size: 0
num of links: 1                num of links: 0
Direct Blocks:                 (timestamps trimmed; "Deleted:" line now present)
9219 9220 9221 ... 9280        Direct Blocks:      <- empty
```

TSK prints extent-mapped blocks under the heading "Direct Blocks". That label is TSK's, not ext4's.

#### Representational: how the pieces connect

```mermaid
flowchart LR
  subgraph NAME["Directory block, FS block 1031"]
    D["entry: inode 12, name_len 10, secret.txt"]
  end
  subgraph REC["Inode table block, FS block 9, slot 3"]
    I["inode 12: size, links, dtime, i_block"]
  end
  subgraph MAP["i_block, 60 bytes"]
    H["header: magic, entries, max, depth"]
    E["extent: ee_block 0, len 62, start 9219"]
  end
  subgraph DATA["Data blocks 9219 to 9280"]
    B["file bytes"]
  end
  subgraph LOG["jbd2 journal, inode 8"]
    J1["jblk 4: image of FS block 9, seq 2, before delete"]
    J2["jblk 13: image of FS block 9, seq 5, after delete"]
  end
  D -->|"inode number"| I
  I --> H --> E -->|"physical start plus length"| B
  I -. "block image logged before apply" .-> J1
  I -. "block image logged before apply" .-> J2
```

#### Abstract: the invariant

**Three separate stores and one log.** Names live in directory blocks. Metadata lives in the inode table. Content lives in data blocks. Deletion edits the first two and the free-block bitmap, and never touches the third. The journal holds *copies of metadata blocks*, never content, and only until the ring is overwritten.

---

#### Decoding the 60 bytes

Inode 12 is at byte `7×1024 + 11×256 = 9984` (the inode table starts at block 7, per `dumpe2fs`; inode 12 is slot index 11). `i_block` begins 0x28 = 40 bytes in, at byte 10024:

```bash
od -A d -t x1 -j 10024 -N 60 before_delete.img     # then after_delete.img
```

```text
BEFORE
0010024 0a f3 01 00 04 00 00 00 00 00 00 00 00 00 00 00
0010040 3e 00 00 00 03 24 00 00 00 00 00 00 00 00 00 00
0010056 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
0010072 00 00 00 00 00 00 00 00 00 00 00 00
AFTER
0010024 0a f3 00 00 04 00 00 00 00 00 00 00 00 00 00 00
0010040 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
*
```

Little-endian decoding, as in CTF 01:

| Bytes | Field | Before → After |
| --- | --- | --- |
| `0a f3` | header magic `0xF30A` | unchanged: header survives |
| `01 00` | entries in use | **1 → 0** |
| `04 00` | max entries (60 B = 12 + 4×12) | unchanged |
| `00 00` | depth (0 = entries point straight at data) | unchanged |
| `00 00 00 00` | first logical block | → zeroed |
| `3e 00` | length = 62 blocks (62×1024 ≥ 63,000) | → zeroed |
| `03 24 00 00` | physical start = `0x2403` = **9219** | → zeroed |

`debugfs -R "ex <12>"` after deletion prints only the column headings. `icat -f ext4 after_delete.img 12 | wc -c` prints `0`.

### The journal as a write-ahead log

jbd2 groups changes into **transactions**. Each one is a *descriptor block* listing which filesystem blocks follow, then those block images, then a *commit block* with a timestamp. This script walks the descriptors and finds every logged copy of one inode. It assumes 1 KiB blocks, 256-byte inodes and `journal_64bit` + `journal_checksum_v3` (16-byte tags), which `dumpe2fs -h IMG` confirms for this image.

```python
#!/usr/bin/env python3
# jscan.py JOURNAL.bin INODE ITABLE_START_BLOCK NAME   (run: python3 -I jscan.py ...)
import struct, sys
BS, ISZ, MAGIC = 1024, 256, 0xC03B3998
j = open(sys.argv[1], 'rb').read()
ino, itab, name = int(sys.argv[2]), int(sys.argv[3]), sys.argv[4].encode()
want_fsblk = itab + ((ino - 1) * ISZ) // BS
slot = (((ino - 1) * ISZ) % BS) // ISZ
n = len(j) // BS
print(f"journal blocks: {n}; inode {ino} lives in FS block {want_fsblk}, slot {slot}")
def hdr(b): return struct.unpack('>III', j[b*BS:b*BS+12])
found = 0
for b in range(n):
    m, t, seq = hdr(b)
    if m != MAGIC or t != 1: continue
    off, pos, tags = 12, b + 1, []
    while off + 16 <= BS - 4:
        blk, flags, hi, cs = struct.unpack('>IIII', j[b*BS+off:b*BS+off+16]); off += 16
        if not flags & 2: off += 16
        tags.append((pos, blk)); pos += 1
        if flags & 8: break
    commit = '?'
    if pos < n and hdr(pos)[0:2] == (MAGIC, 2):
        commit = struct.unpack('>Q', j[pos*BS+48:pos*BS+56])[0]
    for jb, fb in tags:
        if fb != want_fsblk or jb >= n: continue
        s = j[jb*BS + slot*ISZ: jb*BS + (slot+1)*ISZ]
        size = struct.unpack('<I', s[4:8])[0]; dt = struct.unpack('<I', s[0x14:0x18])[0]
        links = struct.unpack('<H', s[0x1a:0x1c])[0]
        magic, ents = struct.unpack('<HH', s[0x28:0x2c])
        ent = s[0x28+12:0x28+24].hex() if ents else '-'
        print(f"seq {seq} (commit_sec {commit}) jblk {jb} = FS{fb}: inode {ino} size={size} links={links} dtime={dt} extent_entries={ents} entry={ent}")
        found += 1
print(f"inode-table copies of inode {ino} found: {found}")
hits = [b for b in range(n) if name in j[b*BS:(b+1)*BS]]
print(f"blocks containing name {name.decode()!r}: {hits if hits else 'none'}")
body = [b for b in range(n) if b'EXFIL-DEMO-LINE' in j[b*BS:(b+1)*BS]]
print(f"blocks containing file content: {body if body else 'none'}")
```

```bash
icat -f ext4 after_delete.img 8 > journal.bin       # inode 8 = the journal
python3 -I jscan.py journal.bin 12 7 secret.txt
```

Observed:

```text
journal blocks: 1024; inode 12 lives in FS block 9, slot 3
seq 2 (commit_sec 1796425449) jblk 4 = FS9: inode 12 size=63000 links=1 dtime=0 extent_entries=1 entry=000000003e00000003240000
seq 5 (commit_sec 1796425456) jblk 13 = FS9: inode 12 size=0 links=0 dtime=1796425456 extent_entries=0 entry=-
inode-table copies of inode 12 found: 2
blocks containing name 'secret.txt': [6]
blocks containing file content: none
```

Journal block 4 is the *before* picture: size 63,000, one extent, and the entry `3e00 0000 0324 0000` that we just decoded (length 62, start 9219). Journal block 13 is the *after* picture. Journal block 6 is an image of the root directory's block (FS block 1031, confirmed with `debugfs -R "stat <2>"`) and still holds the entry `0c 00 00 00 | c8 03 | 0a | 01 | secret.txt`: inode 12, name length 10, type regular file.

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: the decision at each step

**Step 1: `fsstat -f ext4 IMG` (about 2 min).**

- *Trigger:* any unknown image. This is the cheapest discriminating artifact, so it comes first.
- *Why:* it settles *which* filesystem you have. Here it reported `File System Type: Ext4`, `Compat Features: Journal, ...` and `InCompat Features: ... Extents, 64bit ...`. That tells you both the journal and the extent tree exist.
- *Alternative rejected:* going straight to an undelete tool. Such tools hide which structures were actually intact when they produced output, so you could not tell a finding from a guess.

**Step 2: `fls`, then `istat` (about 5 min).**

- *Trigger:* a name you care about.
- *Why:* `fls` shows whether any directory still points at the inode. `istat` shows whether it is allocated, its link count, and its blocks.
- *Observed:* `OrphanFile-12`, `Not Allocated`, `links 0`.

**Step 3: raw `i_block` (about 10 min).**

- *Why:* `istat` printing an empty block list is a tool's summary. The bytes show *why*: the entry count went `1 → 0` and the entry was zeroed. This is the evidence for the claim "pointers did not survive".

**Step 4: journal walk (about 15 min).**

- *Trigger:* the live inode no longer tells you where the content was.
- *Decision about tools:* `jls -f ext4` also lists the journal, but on this image its block labels for the second transaction disagreed with the bytes. `jls` printed `13: Unallocated FS Block 0` and `14: ... FS Block 9`, while the inode bytes show journal block 13 is the copy of FS block 9. I trusted the descriptor parse and the inode contents over the label. Verify any tool label against bytes before you cite it.

**Step 5: link content to the inode (about 5 min).**

- `dd if=after_delete.img bs=1024 skip=9219 count=1 | head -c 60` printed `EXFIL-DEMO-LINE 0000` lines.
- `debugfs -R "testb 9219"` said `Block 9219 not in use` after, and `marked in use` before.
- The bytes survived, and the bitmap says nothing owns them. Only the journal's *before* copy (extent start 9219, length 62) ties them to inode 12.

**What deletion changed on this kernel:**

| Item | Before | After |
| --- | --- | --- |
| Directory entry | present (journal block 6 copy) | not listed by `fls` |
| Inode size / links | 63000 / 1 | 0 / 0 |
| `dtime` | 0 | 1796425456 (Unix epoch seconds) |
| Extent entries | 1 (start 9219, len 62) | 0, entry bytes zeroed |
| Block 9219 bitmap | in use | free |
| Bytes in block 9219 | file text | same file text |

---

> [!question] Faded Step  
> Same procedure, different image. On a second image (`churn_a.img`, built identically but with different block allocation), `jscan.py` printed this *before* copy of inode 12: `entry=000000003e00000014040000`. Using the field table above, **which physical blocks did the file occupy?**

> [!check]- Answer & Why  
> Split the 12 bytes into fields: `ee_block = 00000000` (starts at logical block 0), `ee_len = 3e00` = 0x003E = **62 blocks**, `ee_start_hi = 0000`, `ee_start_lo = 14040000`. Read little-endian that is `0x00000414` = **1044**. So the file occupied blocks **1044–1105** (1044 + 62 − 1). Reading `14 04` as `0x1404` is the classic byte-order mistake; it gives 5124 and points at the wrong blocks.

---

#### The failed path: "the journal will always show the deleted file"

I tested this directly. Starting from `churn_a.img` (journal right after the delete), I ran 450 create-then-`sync` cycles followed by 450 delete-then-`sync` cycles, which is 900 more transactions, then re-ran the scan:

```text
churn_a (just after delete)  : copies of inode 12: 2 (seq 2 before, seq 3 after); name in blk [6]; content: none
churn   (after 900 more txns): journal blocks: 1024
                               inode-table copies of inode 12 found: 0
                               blocks containing name 'secret.txt': none
                               blocks containing file content: none
```

The hypothesis is dead. The ring (1,024 blocks) was overwritten, and the evidence went with it. The inode is still `Not Allocated` in `istat`, so the *fact of deletion* survives, but the name, size, and block list are gone.

**Absence statement with search scope** (the form to put in your notes): "In `churn.img`'s journal (inode 8, 1,024 blocks, scanned by `jscan.py`): no logged copy of inode 12's table slot, no block containing `secret.txt`, no block containing the content string. This supports: the journal window no longer covers the deletion. It does not support: the file never existed, or was never deleted."

#### Two misconceptions, refuted

- **"The journal is a history of user actions."** *Evidence:* journal block 4 is a raw 1,024-byte image of an inode table block, with no user, process, or syscall field in it. "A delete happened" is not stored anywhere. You infer it by *comparing* journal block 4 with journal block 13 and seeing size, links, and extent entries change. The owner `uid` in an inode names the file's owner, not who deleted it.
- **"Extent pointers always survive deletion."** *Evidence:* entry count `1 → 0` and the entry bytes zeroed. *Scope:* this is one kernel, `6.18.44-fc-v1252`. [Inference] The zeroing most likely comes from the kernel emptying the extent tree when it frees the blocks; I did not read the kernel source. Do not assume the same on the machine that produced your evidence. Run this experiment on that kernel version (`uname -r` goes in your notes).

#### Claims ledger

| Claim (one testable sentence) | Supporting artifact | Falsifying artifact | Status |
| --- | --- | --- | --- |
| `secret.txt` existed as inode 12 with a 62-block extent at 9219 | journal block 4 (seq 2) + journal block 6 name entry | the same slots showing a different inode number or size | **observed** (journal copy) |
| inode 12 was released | `istat`: not allocated, links 0, `dtime` ≠ 0 | allocated bit set or links > 0 | **observed** |
| the release happened at epoch 1796425456 | inode `dtime` = commit_sec of seq 5, same second | a commit time earlier than `dtime` | **inferred**: both values come from one machine clock, so agreement does not validate wall-clock time (clock skew is a bounded error you still owe an estimate for) |
| blocks 9219–9280 still hold the file's bytes | block 9219 bytes + free bitmap bit | different bytes or an owner in the bitmap | **observed** for block 9219 only; the rest of the run is **inferred** |
| which user or process deleted it | none in this image | n/a | **unsupported** |
| the file's content appears in the journal | `jscan.py`: "file content: none" | any block with the content string | **unsupported** (ext4's default `data=ordered` mode logs metadata only; observed with default mount options, `rw,relatime`) |

#### Field task: the retired public image (not run in this session)

The Honeynet Project's [Forensic Challenge 7, "Analysis of a Compromised Server"](https://honeynet.org/challenges/forensic-challenge-7-analysis-of-a-compromised-server), published March 2011 and closed to submissions on March 30, 2011, provides `victoria-v8.sda1.img.zip` (a disk image of the server's sda1 partition) plus two memory dumps. The page lists checksums but, in my fetch, no download link, and it does not say what filesystem the image uses. I could not find a trustworthy direct link, so **I have no recorded `fsstat` output for it and I'm not presenting any.** When you have the file:

```bash
# verify the zip against the hashes on the challenge page first (hash as integrity witness)
sha1sum victoria-v8.sda1.img.zip
unzip victoria-v8.sda1.img.zip && fsstat victoria-v8.sda1.img    # let fsstat auto-detect; record the full output
```

- If `File System Type` is **Ext4** with `Extents` in InCompat Features, repeat Steps 2–5 above.
- If it says **Ext3** or **Ext2**, the extent decoding does not apply, and `istat` lists blocks through the older block-map scheme instead. Ext2 has no journal at all, so "no journal" becomes your first scoped negative result.

**No-root alternative for the lab** [Unverified, not run here]: `mke2fs -d DIR` to populate an image and `debugfs -w -R "rm /secret.txt"` to delete. That exercises the inode and extent half, but `debugfs -w` writes straight to the image without a mounted kernel, so [Inference] you will not get a realistic journal.

#### Timebox and stop conditions (novice, 75 min total)

| Step | Time | Stop and re-triage if |
| --- | --- | --- |
| Build, snapshot, delete | 10 min | `mount -o loop` fails: use the alternative above and skip the journal steps |
| `fsstat`, `fls`, `istat` | 10 min | no `Extents` flag: the extent decoding does not apply to this image |
| Decode `i_block` | 15 min | header magic ≠ `0a f3`: you are at the wrong offset, recompute from `dumpe2fs` |
| Journal scan | 20 min | `jscan.py` says `found: 0`: write the absence statement and stop searching the journal |
| Churn failed-path test | 15 min | none, but expect hits to drop to zero |
| Ledger | 5 min | any row you cannot support with an artifact becomes **unsupported** |

---

### Exit Check (Production & Transfer)

> [!question] Causal Explanation  
> In your own words: why can an older copy of inode 12 sit in the journal after the live inode has been zeroed, yet the file's text never appears in the journal? And what single event removes that older copy?

> [!check]- Answer & Why  
> Write-ahead logging copies a *whole metadata block* into the ring before it is applied in place, so the pre-change image of the inode table block is logged and then left behind when the live copy is edited. File data is not logged under the default `data=ordered` mode, so no copy of the content ever enters the ring. The older copy disappears only when later transactions wrap around and overwrite those ring blocks, which is exactly what the 900-transaction churn test did.

> [!question] Novel Application  
> A hypothetical incident image shows: `fls -r -d` lists `$OrphanFiles/OrphanFile-5120`; `istat 5120` says `Not Allocated`, `links 0`, `size 0`, empty block list; `jscan.py` for inode 5120 reports `found: 0` and no name hits; and the question asks "what did the user exfiltrate from this file, and when?" (a) State what the evidence supports and what it does not. (b) Name the next artifact you would check, and why it comes before any recovery tool.

> [!check]- Answer & Why  
> **(a)** Supported (*observed*): inode 5120 was once in use and has been released; the `dtime` field, if nonzero, gives a machine-clock time for the release. Unsupported: the file's name, size, content, or block locations, because the live inode is zeroed and the journal window no longer holds a before copy. Write the absence as a scoped statement (journal inode 8, N blocks, searched by descriptor tags and by name), not as "no such file existed." Also unsupported: *who* deleted it and *whether anything was exfiltrated*. A filesystem record of deletion says nothing about where the bytes went. **(b)** Check the cheapest artifact in a *different layer* that could carry the missing fact, for example an application log, a shell history, or a network capture (the claim lives in "what left the machine"). Only then reach for a recovery tool, and only to answer a question you can already state as a one-sentence claim.

---

### Retention Anchors

**Core primitives**

- Name, inode, and data are three separate stores. Deletion edits the first two and the free bitmap.
- The extent header (`0a f3`, entries, max, depth) is followed by 12-byte entries: logical start, length, 48-bit physical start, little-endian.
- jbd2 transactions are *descriptor → block images → commit*. The ring stores metadata block images, not actions and not content.

**Causal edges**

- Unlink with the last link gone → the kernel clears size, links, and extent entries, sets `dtime`, and frees the blocks → `istat` shows a bare record, and the data bytes remain until reallocated.
- Metadata block logged before apply → an older copy can persist → it persists only until later transactions overwrite the ring.
- Comparing two logged copies of one block is the only way the journal "shows" a deletion.

**Boundary conditions**

- Everything above is observed on kernel `6.18.44-fc-v1252`, ext4 with 1 KiB blocks and `journal_64bit` + checksum v3. Re-test on the evidence's own kernel and verify tool labels against bytes.
- No journal copy, no inode-to-block link. The bytes may still be there, but nothing ties them to the file.
- Every "nothing in the journal" needs a search scope: which journal, how many blocks, scanned by what.

## Deletion, Recovery, Carving, and Slack

## Deletion, Recovery, Carving, and Slack

### Advance Organizer

**Where you are:** Chapter 2 (Filesystem Internals), unit 10. You can already follow a name to its metadata record to its data (ch02.it01). You know the NTFS MFT record (ch02.it02) and the ext4 inode, extents, and journal (ch02.it03). In both, deletion flips an "allocated" flag and releases space, but does not erase it.

**Problem this unit solves:** The question is "what did the user exfiltrate, and when?", and the files you need are gone. You have two recovery routes, and they leave you with different evidence:

| Route | Starts from | You keep | You lose |
| --- | --- | --- | --- |
| **Metadata-based recovery** | A surviving metadata record (an MFT record or inode) marked unallocated | Name, parent directory, recorded timestamps, size, cluster list | Nothing, unless the clusters were reused |
| **Signature carving** | Raw bytes, using known file-start patterns (magic numbers) | Content only | Name, path, timestamps, and often the exact end of the file |

**Three new ideas (budget of 4, using 3):**

1. **Metadata recovery vs signature carving** and when to choose each.
2. **Slack and overwritten clusters**, meaning why recovered bytes can be wrong or partly someone else's.
3. **Scoped absence entry**, a written "not found" that states exactly where you looked.

**Environment (free, no hardware):** Kali rolling. `sleuthkit`, `foremost`, and `testdisk` (which provides `photorec`) install with `apt`. Record versions with `dpkg -l sleuthkit foremost testdisk`. **Artifact:** deleted files in the NIST CFReDS *Data Leakage Case* PC image (public, archived at cfreds.nist.gov).

> [!question] Entry Prediction  
> A Windows user deletes a 5,000-byte report. The disk uses 4,096-byte clusters, and nothing else has been written since. Which of these should still exist on disk: (a) the file name and parent folder, (b) the recorded timestamps, (c) the list of clusters holding the content, (d) the content bytes? Then: if you ignore the filesystem and scan raw bytes for a document signature, which of (a) to (d) can you get back?
>
> > [!check]- Answer & Why  
> > All four survive in the metadata route, because deletion only clears the allocated flag on the MFT record and releases the clusters. The record still holds the name, timestamps, and cluster list, and the clusters still hold the bytes until something reuses them. A raw scan gets only (d), and only part of it: the signature tells you where a file starts. It tells you nothing about what the file was called or when it was touched, because those live in the record, which carving never reads.

### Concrete-to-Abstract Model

**Concrete case.** One 5,000-byte file at 4,096 bytes per cluster occupies two clusters, 8,192 bytes. The bytes between the logical end of the file and the end of its last cluster are **slack**: space the file owns but does not use.

$$
\text{slack} = \left\lceil \tfrac{s}{c} \right\rceil \cdot c - s = 2 \cdot 4096 - 5000 = 3192 \text{ bytes}
$$

Here $s$ is the file size and $c$ the cluster size. Slack can hold leftovers from whatever occupied those clusters before. Whether it actually does depends on how the OS wrote the file, so test on your image rather than assume. [Inference]

**Structural diagram.**

```mermaid
flowchart TD
  A["Deleted file: what survives?"] --> B{"Is the metadata record still present and unallocated?"}
  B -->|"Yes"| C["fls shows name; istat shows cluster list"]
  C --> D{"Are those clusters still unallocated and unreused?"}
  D -->|"Yes"| E["icat gives intact content WITH name and recorded times"]
  D -->|"Partly"| F["icat gives mixed bytes: part yours, part another file"]
  D -->|"No"| G["Content gone; metadata alone still proves a file existed"]
  B -->|"No: record reused or wiped"| H["blkls to extract unallocated space, then foremost or photorec"]
  H --> I["Content only: offset, no name, no path, no times"]
```

**Invariant.** *Recovery quality equals the provenance that survives.* Each step down the diagram keeps less. A metadata-route file stays anchored to a path and a record. A carved file is anchored only to a byte offset in your image. Pick the route that keeps the most provenance, and write down what the other route could not tell you.

### Worked → Faded Practice + Misconception Repair

**Choice made:** metadata recovery first. **Rejected:** carving first. It is faster to run and finds files with no surviving record, but it discards name and time, which are exactly what "what, and when?" needs. Carving is the fallback when the record is gone.

**Honesty note.** This session had no network and did not have the NIST image, so none of the commands below were executed here. Rather than invent tool output, each block shows the *shape* of what the tool prints, taken from Sleuth Kit documentation. Your real output replaces it in your ledger. Placeholders `$IMG`, `$OFF`, `$REF` are values you read from your own run.

**Step 0: integrity witness (≈5 min).** Record the filename and published hash from the NIST case page, then compare.

```bash
# Kali rolling; sleuthkit, foremost, testdisk from apt (record versions)
dpkg -l sleuthkit foremost testdisk | tail -n 3
sha256sum "$IMG"      # must match the hash NIST publishes for this image file; if not, stop
```

**Step 1: locate the partition (≈5 min).**

```bash
mmls "$IMG"           # shape: slot, start sector, end sector, length, description
```

Pick the NTFS data partition; its start sector is `$OFF` (LBA → bytes: `$OFF × 512`).

**Step 2: list deleted names (≈10 min).**

```bash
fls -r -d -o "$OFF" "$IMG"   # -d = deleted entries only
```

*Shape:* lines like `-/r * <mft>-128-<id>: <name>`. The `*` marks an unallocated entry, and `<mft>` is the record number. A suffix `(realloc)` on the record number is, as I recall, how TSK flags a record that was reused for something else. [Unverified: confirm on your build.] A name with `(realloc)` should not be trusted to describe the record's current content.

**Step 3: read the record (≈10 min).** Choose a file relevant to the case, then:

```bash
istat -o "$OFF" "$IMG" "$REF"
```

*Shape:* a header with `Not Allocated File`, a block of recorded timestamps, and attributes. Check whether `$DATA` is resident or non-resident, and for non-resident files read the `Clusters:` list. **Report timestamp values as "recorded in the record" only.** What each one means comes next unit.

**Step 4: extract and hash (≈5 min).**

```bash
icat -o "$OFF" "$IMG" "$REF" > rec.bin
sha256sum rec.bin
```

**Why this order:** each command is cheaper than the next and discriminates before you spend time on it. Hashing the image comes first because nothing else is defensible without it.

> [!question] Faded Step  
> `rec.bin` is 20 KiB, but its hash matches none of your known intact copies. Twenty minutes have passed. Name one wrong hypothesis and the cheapest command that would kill it.
>
> > [!check]- Answer & Why  
> > **Hypothesis to test:** "the recovered content is the original file." The cheapest discriminating check is whether the clusters from Step 3's `Clusters:` list now belong to another file:
> >
> > 
> >
> > ```bash
> > ifind -o "$OFF'' -d <cluster> ''$IMG"   # finds the metadata record owning that cluster
> > ```
> >
> > If it returns a different, allocated record, those clusters were reused, so `rec.bin` is partly another file's data. A mismatched hash is therefore a *result*, not a failure: record the claim as unsupported or inferred, not observed. This is also the 20-minute re-triage trigger. If no hash matches a known file by then, stop recovering and decide whether to carve or report the limit.

**Failed path, killed.** *Hypothesis: "I recovered the file, so the user had it."* Run the carving fallback and see what you get:

```bash
blkls -o "$OFF" "$IMG" > unalloc.blk
foremost -t pdf,jpg,doc -i unalloc.blk -o carved/
```

*Shape:* output files named by sector offset (e.g. `00012345.jpg`), plus `audit.txt` listing offsets. The content may match your evidence file, but nothing in `carved/` records a path or a time. The claim "the user had this file" needs *whose* disk and *where on it* (a path in a user's folder), and carving gives neither. The hypothesis fails because that evidence is absent.

**Misconception repair.**

- **"Carving recovers names and dates."** It cannot, because names and dates are in metadata records that carving never reads. Foremost's only naming input is an offset.
- **"Recovery success means the user deleted it."** Recovery only shows the record was marked unallocated. It does not say who did it or why. The OS, an installer, or a cleanup routine can also delete files. The filesystem has no field for "who."

**Ledger entry (spiral: ch00.it04, claim–support–falsifier).**

| Claim (one testable sentence) | Status | Supporting artifact | Falsifying artifact |
| --- | --- | --- | --- |
| Record `$REF` named `<name>` existed under `<parent>` and is now unallocated | observed | `fls` line; `istat` header | Record shows different parent or `(realloc)` |
| `rec.bin` equals the original file | unsupported until hash matches | `sha256sum` match to known copy | `ifind` shows clusters reused |
| The user deleted it | unsupported | none in the filesystem | n/a: no artifact here can decide this |

**Scoped absence entry (new idea 3).** A bare "no other copies" is indefensible. Write the scope:

> *No carved JPEG or PDF in `unalloc.blk` matched `<hash>`. Scope: partition at sector `$OFF` of image `<sha256>`; unallocated space only; foremost `<version>`, types `pdf,jpg,doc`. Not covered: slack space, other partitions, formats outside the signature list, fragmented files.*

**Timebox:** 60 minutes total for a novice. **Re-triage if** no recovered hash matches any known file after 20 minutes.

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> **(1) Explain:** In your own words, why can a metadata-recovered file support a claim about path and time while a carved file cannot?
>
> **(2) Transfer:** On an ext4 image, `fls -d` lists a deleted name, but `icat` on its inode returns empty output (recall ch02.it03: deletion clears the inode's pointers). Name the next artifact you would check, the route if it fails, and what the carved result could claim. Write the matching scoped absence if the carve finds nothing.
>
> > [!check]- Answer & Why  
> > **(1)** Name, parent, and timestamps live in the directory entry and metadata record. Metadata recovery reads that record, so the evidence carries a path and recorded times. Carving reads only content bytes, so it keeps no record-level fields.
> >
> > **(2)** Check the jbd2 journal next: it may hold an earlier copy of the inode block from before deletion, with the extent list intact (`jls` and `jcat` can list and read journal blocks). If no useful copy exists, extract unallocated blocks with `blkls` and carve. A carved file can support "this content existed on the disk" at best, status *inferred*, with no name, path, or time. If the carve finds nothing: *"No signature match for `<types>` in unallocated blocks of partition `<offset>`, image `<sha256>`, tool `<version>`. Not covered: journal beyond the blocks read, slack, fragmented files."* Because the evidence covers only part of the disk, "nothing found" here is a bounded result, not proof the file never existed.

### Retention Anchors

- **Core primitives:** metadata recovery (record → cluster list → bytes); signature carving (bytes → guessed file); slack (allocated but unused tail of a cluster); overwritten clusters (reused, so recovered bytes may be mixed); scoped absence entry (not found + where + how + what was not covered).
- **Causal edges:** deletion clears the allocated flag, so the record and clusters survive until reuse. Reuse breaks the link between record and content. A mismatched hash therefore points first at cluster reuse.
- **Decision rule:** record present means metadata first; record gone means carve, and say what carving cannot tell you.
- **Boundary conditions:** recovery shows existence, not a deleting user. Carving never recovers names or times. Absence means "not in this scope," not "never existed." Check `(realloc)` before trusting a name.
- **Spiral and next:** a recovered record gives you timestamp values, but what each field *means* is the question for ch03.it01 (MACB and super-timelines). Until then, quote them as "recorded values."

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


# Timelines: MACB and Super-Timelines

## What M, A, C, and B Actually Record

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

## Bodyfile and mactime Timelines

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

## $SI vs $FN and Timestomp Detection

## $SI vs $FN and Timestomp Detection

### Advance Organizer

**Where you are.** Chapter 3 (Timelines), unit 13 of 38. Two earlier units feed this one:

- **ch02.it02:** one NTFS MFT record holds a list of attributes. Two of them each carry a full set of four times: `$STANDARD_INFORMATION` (**SI**) and `$FILE_NAME` (**FN**).
- **ch03.it02:** `fls -m` and `mactime` turn those times into timeline rows.

**The problem.** A timeline is only as honest as its clock source. Most timeline rows come from SI. If someone rewrote SI, every row built on it is wrong. This unit teaches you to test SI against FN and to say how far the result can be trusted.

**Three new ideas (budget: 3).**

1. Who can write a timestamp: a normal program (*user mode*) or the OS core (*kernel*)?
2. SI/FN disagreement as an indicator, never as proof.
3. Zeroed sub-second precision. NTFS stores time in 100 ns *ticks*, so a time can have seven digits after the seconds. A "zeroed" time has all seven digits equal to 0.

**Timebox: 60 min.** Lab 25, case image 25, write-up 10.

**Re-triage if** you cannot name a harmless (*benign*) explanation for a mismatch before you call it hostile. Stop and list the benign explanations first.

> [!warning] Authoring status (read this)  
> The Python block in the lab was run for this unit on Ubuntu 24.04 / Python 3.12.3. It uses only the standard library, and its output is quoted exactly. The authoring environment had no NTFS tooling and no network, so the `mkntfs`, `mount`, `istat` and `fls` blocks were **not executed here**.  
> Their output cells are blank tables for you to fill in. Nothing is invented. Where Windows behaviour is stated from documentation rather than observation, it is tagged `[Inference]`.

**Environment (record your versions; do not assume mine):**

```bash
# Base image: Debian stable (13 "trixie"), normal user + sudo for mount only
sudo apt-get install -y sleuthkit ntfs-3g ewf-tools p7zip-full python3
dpkg-query -W -f='${Package} ${Version}\n' sleuthkit ntfs-3g ewf-tools python3
# Observed output: not captured at authoring time. Paste yours into your notes.
```

> [!question] Entry Prediction  
> You create a file on an NTFS volume, then call Python's `os.utime()` to set its modified and accessed times to a date in 2015. Using the *Windows* rule (programs ask the kernel to change disk structures), which of the eight stored times (SI and FN, each with Born, Modified, Changed, Accessed) do you expect to differ from "now"? Write your answer before opening the check.

> [!check]- Answer & Why  
> Expect only **SI Modified** and **SI Accessed** to take your 2015 values. That is all `os.utime` asks for.
>
> - **SI Born** stays at real creation time, because `os.utime` has no argument for it.
> - **SI Changed** (the "MFT modified" time) moves to *now*. It records the metadata change itself, and a normal program cannot choose it through `os.utime`.
> - **FN** (all four times) is expected to stay untouched. The NTFS driver writes FN when a name is created, renamed or moved, not when someone sets times.
>
> `[Inference]` The last point is the Windows rule. `ntfs-3g` is a different driver and may sync FN differently. The lab below measures that rather than assuming it. If your FN moves too, you have learned that `ntfs-3g` is an imperfect stand-in for Windows, not that FN is user-writable.

### Concrete-to-Abstract Model

#### Concrete: stomp two files yourself

Timestomping means deliberately rewriting a file's times to hide when it was made or changed. Build a throwaway NTFS image you own, so writing to it is fine. (Evidence images stay read-only.)

```bash
# Base image: Debian stable; ntfs-3g (mkntfs, mount.ntfs-3g), sleuthkit (fls, istat)
truncate -s 64M lab.img
mkntfs -F -Q -L LAB lab.img
sudo mkdir -p /mnt/lab && sudo mount -t ntfs-3g -o loop,rw lab.img /mnt/lab
sudo chown "$USER" /mnt/lab
echo payload > /mnt/lab/stomp_int.txt
echo payload > /mnt/lab/stomp_ns.txt
sleep 2   # so "now" and "creation" are visibly different later
python3 - <<'EOF'
import os
os.utime("/mnt/lab/stomp_int.txt", (1427120465, 1427120465))          # whole seconds
t = 1427120465_421725100
os.utime("/mnt/lab/stomp_ns.txt",  ns=(t, t))                         # nanoseconds
EOF
sudo umount /mnt/lab
fls -z UTC lab.img            # entry number is the digits before the first dash
istat -z UTC lab.img <entry>  # run once per file
```

Observed output: not captured at authoring time. Fill in this table from your two `istat` runs:

| Time | Expected `[Inference]` | `stomp_int.txt` | `stomp_ns.txt` |
| --- | --- | --- | --- |
| SI Created | real creation time |  |  |
| SI File Modified | 2015-03-23 14:21:05 UTC |  |  |
| SI MFT Modified | about "now" |  |  |
| SI Accessed | 2015-03-23 14:21:05 UTC |  |  |
| FN Created / Modified | real creation time (if unchanged) |  |  |

**Stop and re-triage if** the mount fails after 10 minutes (no FUSE, no sudo). Skip to the faded step below, which needs no mount.

**Why "whole seconds" matters.** Here is the real output of the conversion helper (Ubuntu 24.04, Python 3.12.3). The helper was written for this unit and uses only the standard library:

```text
int-seconds  st_mtime_ns=1427120465000000000  FILETIME=130715940650000000  -> 2015-03-23 14:21:05.0000000 UTC  zero_fraction=True
ns=          st_mtime_ns=1427120465421725100  FILETIME=130715940654217251  -> 2015-03-23 14:21:05.4217251 UTC  zero_fraction=False
```

The date `2015-03-23 14:21:05` is an illustration value I chose. It is not a value from any evidence image. Passing integers produces a time whose seven fractional digits are all zero. That is a property of the *tool call*, not of "being stomped".

#### Structural model

```mermaid
flowchart LR
  U["User-mode program<br/>SetFileTime / os.utime"] -->|"asks kernel to write"| SI["$STANDARD_INFORMATION<br/>B M C A"]
  K["NTFS driver in kernel<br/>on create / rename / move"] -->|"writes"| SI
  K -->|"writes"| FN["$FILE_NAME<br/>B M C A"]
  U -.->|"no direct request exists"| FN
  R["Raw disk write<br/>offline tool or kernel-level code"] -->|"can write any byte"| SI
  R -->|"can write any byte"| FN
  FN --> W["Witness for: last time the NAME was bound<br/>NOT for: last time the DATA was written"]
```

**Invariant.** SI can be set by an ordinary program. FN is written as a side effect of name events. So FN is a *witness to the last naming event*. It is not a second copy of SI.

### Worked → Faded Practice + Misconception Repair

#### Normal events leave different fingerprints

Test benign explanations first. This is the decision table you use before any hostile claim.

| Event | SI Born | SI Modified | FN times | Fingerprint |
| --- | --- | --- | --- | --- |
| Ordinary edit | unchanged | new | unchanged | FN earlier than SI on *Modified* is **normal** |
| Copy to a new file | copy time | kept from source | copy time | SI Modified earlier than SI Born |
| Same-volume move/rename | kept | kept | rewritten `[Inference]` | SI Born earlier than FN Born, no tampering |
| User-mode stomp | settable | settable | untouched | SI Born earlier than FN Born, SI often whole-second |
| Archive extraction `[Inference]` | per archive | per archive | extraction time | whole-second SI, many sibling files alike |

The move row is the Windows rule. Confirm it with a rename in your own lab, or on a Windows VM, before relying on it.

#### Worked example on a retired public artifact

**Artifact:** NIST CFReDS *Data Leakage Case*. The PC image is distributed as `pc.7z.001`–`.003` (about 5.05 GB compressed), as E01 converted from VMDK. The case's published answer document names the seed file `[secret_project]_design_concept.ppt`. It is a retired practice case, not an active competition.

I could not retrieve the image's own record values while authoring. The record numbers and times below are therefore **yours to fill in**. The decisions are what is being taught.

```bash
# Base image: Debian stable; sleuthkit, ewf-tools, p7zip-full. EVIDENCE: read-only only.
7z x pc.7z.001                      # reads .002/.003 automatically
fls -i list                         # does your sleuthkit build list ewf?
mmls <extracted>.E01                # note the NTFS partition's Start sector (S)
fls -o S -r -p -z UTC <extracted>.E01 | grep -F 'secret_project'
istat -o S -z UTC <extracted>.E01 <entry>
# Observed output: not captured at authoring time. Expect two attribute blocks
# headed "$STANDARD_INFORMATION" and "$FILE_NAME", each with Created, File Modified,
# MFT Modified, Accessed. [Inference: exact spacing varies by version]
```

Decisions, in order:

1. **Choose `istat`** to read both attribute blocks. *Rejected:* mounting and running `stat`. That shows SI only and touches evidence. *Rejected:* hand-decoding with Python `struct`. It is slower and is the fallback for audit only.
2. **Check the sequence number.** Confirm the record is the file you mean and not a reused slot.
3. **Compare every FN block.** A file can have two (long name and short 8.3 name). Compare SI against each.
4. **Run the benign tests from the table first.** Only if none fits do you write the stomp claim.

**Timebox:** 25 min. **Stop and re-triage if** `istat` shows no `$FILE_NAME` block at all or an unexpected record. Re-run `fls` and recheck the entry and sequence before reasoning from it.

#### Fill in your own record

|  | SI | FN |
| --- | --- | --- |
| Created |  |  |
| File Modified |  |  |
| MFT Modified |  |  |
| Accessed |  |  |

#### Faded step (synthetic values, real arithmetic)

Synthetic values, converted with the helper's method:

| Field | FILETIME | UTC |
| --- | --- | --- |
| SI Born | `130715940650000000` | 2015-03-23 14:21:05.0000000 |
| FN Born | `130715954508112345` | 2015-03-23 14:44:10.8112345 |

The gap is 13,858,112,345 ticks, which is 1385.8112345 s (about 23 min 6 s).

> [!question]  
> SI Born is **earlier** than FN Born, and SI has a zeroed fraction while FN has a full one. (a) Name the two hypotheses that fit. (b) Which single observation would falsify the stomp hypothesis? (c) Write the claim with a status.

> [!check]- Answer & Why  
> **(a)** Stomp, or a benign history: a same-volume move, or a file extracted from an archive. A move leaves SI alone and rewrites FN, which gives SI Born earlier than FN Born. A zeroed fraction can come from an archive that stores whole seconds. The move explains the gap but not the zeros. The archive explains the zeros but not the 23-minute gap. Neither explains both.
>
> **(b)** Look at sibling files extracted at the same time. If neighbours share the same whole-second SI times, a batch origin is likely. That falsifies "this one file was stomped". Also measure the baseline: how many *other* files on this volume have a zero fraction? If most do, zeros mean nothing here.
>
> **(c)** *Claim:* "The SI Born time of this file is not the moment the current name was created." *Status:* **observed** for the mismatch. "Tampering" is **unsupported** until the sibling and baseline checks are done. The stomp reading is **inferred**, and only after those checks.

#### Failed path (named wrong hypothesis)

> **Wrong hypothesis:** "FN is earlier than SI, so it was timestomped."  
> **Killed by:** an ordinary edit. Create a file, edit it an hour later, and SI Modified is later than FN Modified. FN stayed where it was. A copy kills the converse: SI Modified comes out earlier than SI Born, and nobody tampered.

#### Misconception repair

- **"A mismatch is proof of tampering."** A mismatch is a *question*. It starts a list of benign explanations: edit, copy, move, archive extraction. You rule them out one at a time, or you say you could not.
- **"FN can never be modified."** FN is hard to forge from a normal program, but not unforgeable. Anyone who can write raw disk bytes can edit it. A rename or move makes the kernel rewrite FN `[Inference: follows from the table; verify with your own rename lab]`.

### Exit Check (Production & Transfer)

> [!question]  
> **Part 1 (explain).** In two or three sentences, say why FN is a stronger witness than SI for a file's creation time, and why it still cannot *prove* tampering.
>
> **Part 2 (transfer).** A directory holds eight files. All eight have SI Born at `2015-03-23 14:21:05.0000000` UTC and FN Born values that differ by minutes. You are asked: "was this folder timestomped?" Write one claim sentence, its supporting artifact, its falsifying artifact, a status, and one scoped absence statement.

> [!check]- Answer & Why  
> **Part 1.** A normal program can ask the kernel to set SI. It has no request that sets FN, since FN changes only on name events. So an SI that disagrees with FN has been changed by something other than a normal edit. But name events (move, copy, extraction) also create disagreements, and raw-disk tools can edit FN. So the mismatch narrows the field. It does not close it.
>
> **Part 2.**
>
> - *Claim:* "Eight files share one whole-second SI Born time that does not match their FN times."
> - *Supporting artifact:* the eight SI/FN pairs from `istat`.
> - *Falsifying artifact:* the zero-fraction baseline over other files on the volume, or evidence the folder was extracted from one archive.
> - *Status:* **observed** for the shared time. "Timestomped" is **unsupported**.
> - *Scoped absence:* "In the eight MFT records read, I found no SI Born earlier than a still-present FN Born with a distinct sub-second value. I did not search sources outside these records."
>
> Why this is the right call: eight identical whole-second times is more consistent with one batch operation (an archive extraction) than with eight separate manual stomps. That is `[Inference]` until you check the baseline.

### Retention Anchors

**Core primitives**

- SI and FN each hold four times (B, M, C, A) in one MFT record.
- One tick is 100 ns, and seven fractional digits are stored.
- FILETIME counts ticks since 1601-01-01.

**Causal edges**

- User-mode set-times → SI only. Kernel name events (create, rename, move) → FN, and often SI too.
- Normal edit → SI Modified later than FN Modified.
- Whole-second tool input → zeroed fraction.

**Boundary conditions**

- Archive extraction, copy and same-volume move each produce mismatches without tampering.
- A zeroed fraction only means something against a baseline from the same volume.
- Raw-disk or kernel-level writers can forge FN, and `ntfs-3g` is only a stand-in for the Windows driver.
- Every finding is a claim, its supporting artifact, its falsifying artifact and a status (observed / inferred / unsupported). "No evidence in these records" is a result only when you state what you searched.

## Super-Timelines with plaso and Pivoting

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

## Chapter 3 Synthesis: Timelines: MACB and Super-Timelines

This sheet joins the four units into one picture. Read the map first. Then use the table to settle which tool or field to reach for. Then work the problems without looking back at the unit pages.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  EV["Events: create, write, read, rename, copy or move"] --> MACB["MACB fields: M, A, C, B"]
  MOUNT["Mount policy: relatime, noatime, strictatime"] -->|"decides whether a read is recorded"| MACB
  MACB --> BM["B later than M: content time carried in, inferred only"]
  USERSET["User-mode set-times: SI only"] --> NTFS["NTFS record: SI and FN, four times each"]
  KERNEL["Kernel name events: FN, often SI too"] --> NTFS
  NTFS --> STOMP["SI vs FN mismatch: an indicator, not proof"]
  MACB --> BODY["Bodyfile from fls: epochs, one row per file"]
  NTFS --> BODY
  ZONE["Zone: ask first on FAT, attach to every reported time"] --> BODY
  ZONE --> MACTIME
  BODY --> MACTIME["mactime: -y -z UTC together, then -d before grep"]
  BODY -.->|"same two-stage idea, richer store"| PLASO["plaso: stores UTC, narrow --parsers, pin --output_time_zone UTC"]
  PLASO --> PIVOT["Anchor, then slice, then pivot on paths; no anchor: burst histogram"]
  MACTIME --> CLAIM["Claim: one sentence, supporting artifact, falsifier, status"]
  PIVOT --> CLAIM
  STOMP --> CLAIM
  BM --> CLAIM
  CLAIM --> ABSENCE["Absence statements carry scope: image, offset, tool, parsers, window"]
```

How to read the map:

- **Top row.** What happened to a file (events) and what the mount policy lets the system record decide which of the four times (MACB) move. Only the events and the policy feed the fields, so you reason from cause to timestamp, not from timestamp to story.
- **Middle.** NTFS keeps two sets of those times in one record. Tools that set times from user mode and kernel-level name events touch different sets, and that is why a mismatch is worth noticing.
- **Bottom.** The bodyfile, mactime and plaso turn the stored times into something you can read. Zone handling is the step where a correct timestamp most often becomes a wrong report.
- **Every path ends at the claim box.** Each finding needs a supporting artifact, a falsifier and a status. Absences need a scope.

### Side-by-Side Discrimination Table

| Confusable pair | Use the first when… | Use the second when… | Failure mode when they are swapped |
| --- | --- | --- | --- |
| **M** vs **C** | Content was written. | Metadata changed, such as a same-volume rename (C only). | Reading C as "created", or reading a rename as an edit. |
| **B** vs **M** | You want when this record appeared on this volume. | You want when the content was last written. | Assuming a copy keeps the original's created time. Every new record gets a new B, even with `cp -p`. |
| **A** vs "the user opened it" | You can say A is the last read *written back*, and only if the mount policy writes it (`relatime`: first read after a write; `noatime`: never; `strictatime`: always). | You need evidence of a person opening the file, which A alone cannot give. | Treating A as an open event. A scanner moved A for unopened files. |
| **`fls -m` + `mactime`** vs **plaso** | The question is about filesystem times across many files, and you have a filesystem image. | You need more evidence classes than filesystem times, so you want a richer store (and must then control the parsers). | Running plaso with no `--parsers` and getting a kitchen-sink run. Treating a bigger timeline as a better one. |
| **`-y`** vs **`-z`** | `-y` labels the output as UTC. | `-z UTC` fixes how your time window is read. | Using only one. The window is then selected under an unstated zone. |
| **Epoch zone choice after collection** vs **FAT zone before `fls`** | NTFS and ext4: the bodyfile holds epochs, so zone choices later change only display and window. | FAT: ask for the machine's zone before running `fls`. | Fixing a FAT zone mistake at the `mactime` stage, when the epochs are already wrong. |
| **SI** vs **FN** | SI is what user-mode set-times tools change. | FN is changed by kernel name events (create, rename, move). | Treating any disagreement as proof of timestomping. Extraction, copy and same-volume move also produce mismatches. |
| **Indicator** vs **finding** | A zeroed fraction or an SI/FN gap is an indicator. | A finding states claim, artifact, falsifier and status (observed, inferred or unsupported). | A zeroed fraction means nothing without a baseline from the same volume. |
| **Scoped absence** vs **"nothing found"** | You state image, offset, tool, parsers, window and what was excluded. | Never acceptable as a bare phrase. | "No `File Created` line" is a result about the ext4 inode format, not about the file. Silence in an unparsed evidence class is not "none". |

### Interleaved Practice Set

> [!question]  
> **Problem 1: The USB stick report.**  
> A teammate has a FAT image of a USB stick. They run `fls -m -r` without asking anything, then run `mactime` with default output. They write in the report: "Report.docx was opened at 14:02 UTC." One other row shows `0000-00-00`, so they add: "This file dates from 1970."
>
> List every problem with this workflow and say how you would redo it.

> [!check]- Answer & Why  
> There are four problems.
>
> 1. **Zone asked too late.** FAT is the one case where you must ask for the machine's zone *before* `fls`. On other filesystems the bodyfile holds epochs, so a later zone choice changes only display and window. On FAT the epochs themselves depend on the zone, and a `mactime` flag cannot repair them. Redo it: get the zone, rerun `fls` with it, then rebuild the bodyfile.
> 2. **"UTC" was assumed.** Default `mactime` output is not UTC. Use `-y -z UTC` together: `-y` labels the output, `-z` fixes how any window is read.
> 3. **"Opened" is not what A means.** A is the last read written back, and only if the mount policy writes it. The most you can write is "A shows 14:02 (zone)", plus the caveat. A scanner stand-in moved A for two unopened files.
> 4. **`0000-00-00` is not 1970.** Treat it as "no valid time recorded here", not as an early date.
>
> The report line also lacks a zone, so it is not evidence as written. Also run `-d` before grepping.

> [!question]  
> **Problem 2: The invoice.**  
> On an NTFS image, `invoice.pdf` shows SI Created `2021-03-01 10:00:00.0000000` and FN Created `2026-11-20 08:41:17.3321904`. A colleague writes: "Timestomp proven." You also see that the same file's SI times all have zeroed fractions.
>
> (a) Name two non-malicious ways to get this mismatch. (b) What baseline do you need before the zeroed fractions mean anything? (c) Rewrite the colleague's sentence as a claim a reviewer could check.

> [!check]- Answer & Why  
> **(a)** Archive extraction, copy and a same-volume move each produce SI/FN mismatches without tampering. A copy also gets a new B, so a record newer than its content time is expected.
>
> **(b)** A baseline of other files from the *same volume*, such as the same folder or the same extraction tool. Zeroed fractions can come from whole-second tool input, so they only mean something relative to how ordinary files on that volume look. One file alone proves nothing.
>
> **(c)** A defensible version is: "SI Created predates FN Created by about five years, which is consistent with user-mode set-times, but also with extraction or copy. Status: inferred. Supporting artifact: the SI/FN values and the zeroed fractions. Falsifying artifact: other files from the same archive or folder showing the same pattern, which would point to the tool rather than to tampering."
>
> Why it works: SI/FN disagreement is an indicator. User-mode set-times change SI only, while kernel name events change FN and often SI. Raw-disk or kernel-level writers can forge FN, so even a *matching* pair is not proof of innocence.

> [!question]  
> **Problem 3: The USB question.**  
> Scenario notes say the incident happened "around 3:40 pm local, UTC+8". You parsed the image with only the filesystem and MFT parsers, then asked about USB devices and got zero hits. Your colleague wants to write "No USB device was used on 20 November" and filter the timeline for `15:40`.
>
> What UTC window should you center on, what settings go on every plaso output call, and what can you actually write?

> [!check]- Answer & Why
>
> - **Window.** 15:40 at UTC+8 is 07:40 UTC. Center your slice on 07:40 UTC, not on `15:40`. Using the scenario notes' local time as a UTC filter is a named error trap.
> - **Settings.** plaso stores UTC. Pin `--output_time_zone UTC` on every call, and keep the zone stated in the report.
> - **What you can write.** USB evidence classes were not parsed, so "none" is not supported. Write a scoped absence: "No USB-related events appear in this plaso store for [image], parsers [list], window [range]. Evidence classes not parsed were not examined." To answer the real question, rerun with parsers for the missing classes. You have an anchor (a time and a path), so narrow the parsers and slice rather than building a larger timeline.

> [!question]  
> **Problem 4: The 200 GB image with no lead.**  
> You have no time or path anchor. You started plaso without `--parsers`. At minute 30 the parse is still running. Later, a burst histogram shows two spikes. Spike 1 is dominated by operating-system update paths. In spike 2, about forty files under a user's Documents folder have B later than M. Your colleague writes: "Exfiltration confirmed."
>
> What should you have done at minute 30, how do you judge the spikes, and what is wrong with the colleague's sentence?

> [!check]- Answer & Why
>
> - **Minute 30.** Do not keep waiting. Restrict the parsers and rerun. This is the same timeboxing habit from the opening chapter. Omitting `--parsers` was the original mistake.
> - **Spikes.** Without an anchor, a burst histogram is a fair place to start, but a burst is not a finding. Judge each burst by its paths: update paths are routine, while forty user documents is worth a pivot.
> - **The sentence.** B later than M means the content time was carried in from somewhere else. It is inferred staging, not proof of exfiltration, and it says nothing about where the files came from. Rewrite it as a claim with a supporting artifact (the B/M pairs), a falsifier (for example, an archive extraction or restore that produces the same pattern) and the status "inferred".

### Novel Transfer Challenge

> [!question]  
> A design studio suspects that `Q4_pricing.xlsx` was taken from a Linux jump host (ext4, mounted `relatime`) and placed on an employee's Windows laptop (NTFS) around 02:10 UTC on 18 November. You are given one image of each. Notes from the laptop owner say the laptop's clock is set to UTC+8.
>
> You find:
>
> - **Jump host (ext4):** `istat` for the source file shows Modified `2026-11-02`, Accessed `2026-11-18 02:09`. Your colleague points out there is no `File Created` line.
> - **Laptop (NTFS):** the file's FN Created is `2026-11-18 02:10:44` and its SI Modified is `2026-11-02`. SI times on this file have zeroed fractions, but you have not looked at neighbouring files.
>
> Your manager asks for one sentence: "Yes, the file was copied from the jump host at 02:10 UTC."
>
> (1) Which parts of the evidence support a claim, and what does each actually show? (2) What cannot be concluded? (3) What would you do next, and how would you word the report's finding and its absences?

> [!check]- Answer & Why  
> **(1) What the evidence supports**
>
> - **Laptop B later than M.** A new record on this volume at 02:10:44, carrying a content time of 2 November. That is consistent with the content time having been carried in from elsewhere. It is inferred, not proof of the source. A copy gets a new B even with `cp -p`, so the new B is expected and unremarkable.
> - **Jump host A at 02:09.** Under `relatime`, A is recorded for the first read after a write, so it fits "something read the file at 02:09". It does not show that a *person* opened it, and a scanner or backup job would produce the same A. Because only the first read after the last write is recorded, a later read could be invisible.
> - **Matching M values on both sides (2 November).** This ties the two records' content time. A hash comparison of the actual content would be the stronger supporting artifact.
>
> **(2) What cannot be concluded**
>
> - The missing `File Created` line on ext4 is a result about the inode format in that image, not evidence about the file. Do not read it as "never created" or "planted".
> - SI/FN disagreement and zeroed fractions are indicators only. Neighbouring files from the same extraction, copy or folder may show the same pattern, and you have not examined them yet. Raw-disk or kernel-level writers could also forge FN.
> - Neither record says who or what did the copy, or that it crossed between these two machines.
> - Time zone. The 02:10 UTC stated in the manager's sentence has to be checked against the laptop's UTC+8 setting. If the relevant filter or note was written in local time, the UTC window is eight hours earlier. Build the bodyfile and mactime window with `-y -z UTC` together, or pin `--output_time_zone UTC` in plaso, so every time in the report has a stated zone.
>
> **(3) Next steps and wording**
>
> - Build a bodyfile with `fls -m -r -o N` for each image and run `mactime -y -z UTC` over a window around 02:10 UTC. Run `-d` before grepping. Pivot on the file's name and path to see what else moved nearby.
> - Pull a baseline of other files from the same folder or extraction on the laptop, so the zeroed-fraction pattern has something to be compared with.
> - If you need more evidence classes, use plaso with narrowed `--parsers` and `--output_time_zone UTC`, and say which parsers you used.
>
> Suggested finding: "The laptop holds a record of `Q4_pricing.xlsx` born at 02:10:44 UTC with content time 2 November, and the jump host's copy shows a read at 02:09 UTC. Together these are consistent with a copy from the jump host to the laptop. Status: inferred. Supporting artifacts: the two records above. Falsifying artifacts: a hash mismatch between the two files, a scanner or backup job on the jump host that explains the 02:09 read, or the same B/M pattern across unrelated files on the laptop."
>
> Suggested scoped absence: "No attribution of the actor was possible from these two images using [tools and parsers], within [window]. Evidence classes not examined: [list]."


# Windows User-Activity Artifacts

## Registry Hives as On-Disk Databases

## Registry Hives as On-Disk Databases

> [!warning] Artifact provenance and what was actually run  
> The packet names the CFReDS Data Leakage Case hives. The authoring environment could not reach that archive, so I did not run anything against it, and the CFReDS steps below have empty "Capture" slots for you to fill.  
> The observed outputs come from public, archived hives in the regipy test fixtures (`github.com/mkorman90/regipy`, `regipy_tests/data/`).  
> They were run on **Ubuntu 24.04.5, Python 3.12.3, regipy 6.5.0, python-registry 1.3.1**. Kali rolling is Debian-based and should behave the same, but that is `[Unverified]`.

### Advance Organizer

**Where this fits.** Chapter 4 turns a disk image into a timeline of user activity. Almost every later artifact is read through the registry, so this unit teaches you to trust a hive before you read it.

**The problem.** A question like "what changed on this machine, and when?" is answered by a key's timestamp. If you read a half-written hive, the timestamp is wrong, and every later conclusion is wrong too.

**Prerequisites in one sentence each.**

- *Write-ahead logging:* a change is recorded in a log before it is applied to the main file, so a crash can be repaired by re-applying the log.
- *NTFS MFT record (ch02.it02):* a file is an MFT record whose `$DATA` attribute holds its bytes. A hive you pull out with `icat` is exactly that `$DATA` stream.

**New terms.**

- A **hive** is one registry file, and a **key** is a folder-like node inside it.
- A **value** is a named item inside a key, and a **last-write time** is the FILETIME stored on a key.
- A hive is **dirty** when its header says a write was started but not finished.
- **Replaying** a log means applying its saved pages to a *copy* of the hive.

> [!question] Entry Prediction  
> You extract two hives from an image. Hive A's header has primary sequence number 749 and secondary sequence number 749. Hive B has 567 and 566. Which one can you read directly, and what do you think the mismatch means?
>
> > [!check]- Answer & Why  
> > Read A directly. Windows bumps the primary number *before* a write and the secondary number *after* it, so equal numbers mean the last write finished. B's mismatch means a write began and did not finish, so the primary file may be stale, and the missing changes may sit in the `.LOG1`/`.LOG2` files. This is write-ahead logging applied to a database.

### Intuition to Formalism (Concreteness Fading)

**Concrete.** Picture a clerk's ledger and a pad of sticky notes. The clerk writes each change on a note first, then updates the ledger later. If you photograph the ledger mid-shift, the notes hold changes the ledger doesn't show yet. The hive is the ledger and the `.LOG1`/`.LOG2` files are the notes.

**Representational: where the files live.**

| Hive | Appears at runtime as | File path in the image |
| --- | --- | --- |
| SYSTEM | `HKLM\SYSTEM` | `Windows\System32\config\SYSTEM` |
| SOFTWARE | `HKLM\SOFTWARE` | `Windows\System32\config\SOFTWARE` |
| NTUSER.DAT | `HKCU` (per user) | `Users\<name>\NTUSER.DAT` |

Each hive's logs sit next to it, for example `SYSTEM.LOG1` and `SYSTEM.LOG2`. I did not parse memory-resident hives here.

**Representational: the first 4096 bytes of a hive (the header).** Offsets match the public regf specification, and I confirmed them by decoding the fixtures.

| Offset | Size | Field |
| --- | --- | --- |
| 0x00 | 4 | signature `regf` |
| 0x04 | 4 | primary sequence number |
| 0x08 | 4 | secondary sequence number |
| 0x0C | 8 | last-written FILETIME |
| 0x14 / 0x18 | 4 / 4 | major / minor version |
| 0x30 | 64 | embedded file name (UTF-16LE) |

**Abstract invariant.**

1. A key carries **one** timestamp and a value carries **none**.
2. The trustworthy state of a hive is the primary file plus its valid logs, applied whenever the two sequence numbers differ.

Conversion from FILETIME (100 ns ticks since 1601) to Unix seconds is $t = \text{FILETIME}/10^{7} - 11644473600$.

### Worked Example (Complete)

**Artifact:** `transactions_NTUSER.DAT`, `transactions_ntuser.dat.log1` and `transactions_ntuser.dat.log2` from the regipy fixtures. They are `xz`-compressed in the repo, so decompress them with `xz -dk`. Never modify the evidence copy, and hash it before and after.

**Step 1 — Header triage (cheapest discriminating artifact).**

```python
import struct, datetime
def ft(t): return datetime.datetime(1601,1,1)+datetime.timedelta(microseconds=t//10)
def hdr(p):
    b=open(p,'rb').read(4096)
    p1,p2,ts=struct.unpack_from('<IIQ',b,4)
    name=b[0x30:0x70].decode('utf-16le',errors='replace').split('\x00')[0]
    print(p,b[:4],'seq1',p1,'seq2',p2,'dirty' if p1!=p2 else 'clean','ts',ft(ts),'name',name)
```

Observed:

```
SYSTEM_B                 b'regf' seq1 1622 seq2 1621 dirty ts 1601-01-01 00:00:00 name SYSTEM
transactions_NTUSER.DAT  b'regf' seq1 567  seq2 566  dirty ts 1601-01-01 00:00:00 name \??\C:\Users\tony\ntuser.dat
NTUSER.DAT               b'regf' seq1 749  seq2 749  clean ts 2012-04-07 18:50:45.338885 name ?\C:\Users\vibranium\ntuser.dat
```

All four log files have `HvLE` at offset 0x200 (observed).

*Decision:* the two dirty hives have a zeroed header time while the clean one has a real time (observed). I have not explained the cause, so do not use a dirty hive's header time as evidence.

**Step 2 — Chosen: replay both logs onto a copy.**

```
regipy-process-transaction-logs transactions_NTUSER.DAT \
  -p transactions_ntuser.dat.log1 -s transactions_ntuser.dat.log2 -o ntuser_replayed.dat
```

Observed last line: `Recovered 141 dirty pages. Restored hive is at /tmp/h/ntuser_replayed.dat`. The header of the output reads 589/589, consistent.

**Step 3 — Rejected alternative: read the dirty hive raw.** I did read it raw, to measure the cost of that choice.

|  | Raw (dirty) | Replayed |
| --- | --- | --- |
| Keys enumerated | 2,590 | 3,101 |
| Key paths present only in replayed | — | 521 |
| Keys (in both) whose timestamp or value count differs | 171 |  |

Reading raw would have *silently missed* 521 key paths.

**Step 4 — Read one key in both.** `\Control Panel\Desktop` has 45 values in both hives.

|  | Last-write (UTC) |
| --- | --- |
| Raw | 2017-07-12 17:19:52.971 |
| Replayed | 2019-02-13 21:00:41.471 |

A raw reading would have been wrong by about 19 months.

**Step 5 — Write the finding as a claim.**

| Claim | Supporting | Falsifying | Status |
| --- | --- | --- | --- |
| Key `\Control Panel\Desktop` was last written 2019-02-13 21:00:41 UTC in this hive | Key timestamp after replay | A later transaction page, or a second parser disagreeing | observed |
| A value under that key changed at that time | Two values differ raw vs replayed | None found | inferred |
| A named person did it | Nothing in this unit | — | unsupported |

**Timebox:** 60 minutes for a novice (about 15 locating hives, 10 header triage, 10 replay, 15 reading keys, 10 claims).

**Stop and re-triage if:** the hive is dirty and a log is missing, replay recovers 0 pages, or the parser prints errors.

**An open item from my own run.** The replayed hive produced 9 "Could not parse VK" warnings (the raw hive produced 0). Some key names under one subtree came out garbled. The key counts also imply about 10 raw paths absent from the replayed hive (2,590 + 521 − 3,101), and I did not inspect them. Treat those subtrees as `[Unverified]` until a second parser agrees.

### First-Principles Mechanism & Misconceptions

```mermaid
flowchart TD
  A[Locate hive in image: fls / icat to a copy] --> B[Read header: seq1 vs seq2]
  B -->|equal| C[Read keys directly]
  B -->|different| D{Both logs present?}
  D -->|yes| E[Replay logs onto a copy]
  E --> F[Re-read header: seq1 = seq2?]
  F -->|yes| C
  F -->|no| G[Stop: re-triage]
  D -->|no| G
  G --> H[Report claims as scoped or unsupported]
```

**Why it works.** Windows keeps the hive in memory and records changes in a log first, then writes them to the primary file later. An image taken from a running or crashed machine can catch the primary file between those two steps.

**Boundary conditions.**

- Windows 7-era logs may use an older layout than the `HvLE` layout observed here (`[Unverified]`).
- I did not test whether regipy 6.5.0 replays that older layout. If the log header at 0x200 is not `HvLE`, treat it as a re-triage trigger.
- A *clean* hive needs no replay.

**Misconception 1 — "Key last-write time dates each individual value."**

*Predict:* `\Control Panel\Desktop` shows one time and has 45 values, so all 45 were last changed then.

*Refute (observed):* comparing raw and replayed values, 2 of 45 differ. `MaxVirtualDesktopDimension` went from 2048 to 2880, and `TranscodedImageCache` changed. The other 43 are identical but still share the new key time. On the sibling key `\Control Panel\Desktop\WindowMetrics`, 7 of 22 values differ.

*Repair:* a key time says "something in this key changed at or after this moment." The fields regipy exposes for a value are only `name`, `value`, `value_type` and `is_corrupted`, with no time. Which value moved is `inferred` only by diffing two states.

**Misconception 2 — "The registry holds only current state."**

*Predict:* a hive on disk is the machine's current settings.

*Refute (observed):* one install produced two different key sets, 2,590 versus 3,101 keys, depending on whether logs were applied.

*Repair:* the on-disk primary file is a state as of its last completed flush, and the logs can be ahead of it. The registry is also not a history, since one timestamp survives per key. "No earlier value" is a scoped absence, not a fact.

### Contrasting Cases

| Case | Header | Logs | Action | Result |
| --- | --- | --- | --- | --- |
| A: `NTUSER.DAT` (fixture) | 749/749 clean | n/a | Read directly | Header time 2012-04-07 18:50:45 UTC |
| B: `transactions_NTUSER.DAT` | 567/566 dirty | both `HvLE` | Replay, then read | 141 pages recovered, 589/589 |
| C (non-example, decision only) | mismatch | one or both missing | Stop | Replay is impossible, so raw-read claims are downgraded |

*Differentiator:* the same file type needs different handling depending on the header and on what sits beside it. The rule belongs in your triage, not in the filename.

**Faded example (SYSTEM_B).**

> [!question] Faded Step  
> `SYSTEM_B` has sequence numbers 1622/1621, and both `SYSTEM_B.LOG1` and `SYSTEM_B.LOG2` begin with `HvLE`. Write the replay command, say what the header should show afterwards, and name one thing you must *not* conclude.
>
> > [!check]- Answer & Why  
> > Use `regipy-process-transaction-logs SYSTEM_B -p SYSTEM_B.LOG1 -s SYSTEM_B.LOG2 -o system_replayed`. Afterwards you expect equal sequence numbers; I did not run this replay, so that is `[Inference]`. Do not conclude that the replayed timestamps tell you which value changed, or who changed it. They bound when a *key* changed, not the actor.

### Lab: Do It on the CFReDS Hives

**Base image:** Kali rolling (not run by the author). **Install:** `python3 -m venv ~/v && . ~/v/bin/activate && pip install regipy==6.5.0` (I used `--break-system-packages` on Ubuntu; a venv is the PEP 668-safe equivalent on Kali). **Free equivalent:** RegRipper (free, GitHub) can read the restored hive, but I did not run it (`[Unverified]`).

1. `mmls <image>` to get the partition start sector, then `fls -o <start> -r -p <image> | grep -iE 'config/(SYSTEM|SOFTWARE)$|NTUSER\.DAT'`.
2. `icat -o <start> <image> <inode> > hive` for each hive and its `.LOG1`/`.LOG2`.
3. Run the header script, then replay if the sequence numbers differ.

Capture: `[record your fls lines, header output and replay output here]`

**Re-triage if:** the hives are clean (that is a valid result), a log is missing, or replay recovers 0 pages.

### Exit Check (Unassisted Production)

> [!question] Mechanism  
> Which two header fields decide "dirty", and what exactly does replay change?
>
> > [!check]- Answer & Why  
> > The primary and secondary sequence numbers at 0x04 and 0x08. Replay writes saved pages from the logs into a *copy* of the hive so its primary state catches up. It never edits the evidence, which keeps the integrity witness (hash) valid.

> [!question] Discrimination  
> A key is dated 2019-02-13 21:00:41 UTC after replay. Which of these can you support: (a) the key was last written then, (b) the value `Wallpaper` was edited then, (c) the user did it?
>
> > [!check]- Answer & Why  
> > Only (a) is `observed`. (b) is not supportable without a before/after diff of that specific value, because values carry no time. (c) is `unsupported`; the registry does not attribute actions.

> [!question] Novel Transfer  
> You find a dirty `SYSTEM` hive with `LOG1` present and `LOG2` missing. You have 15 minutes left. What do you do and what do you write?
>
> > [!check]- Answer & Why  
> > Stop and re-triage rather than guess. Try replaying with the log you have, only if the tool supports a single log and you record that. Otherwise report key times as read from a possibly stale primary file, with the scope: "searched SYSTEM, LOG2 absent, replay not performed; timestamps may predate the true state." That is a scoped absence, not a clean result.

> [!question] Spiral Link  
> Convert FILETIME `131443535929713786` to UTC, and say how this time differs from the `$STANDARD_INFORMATION` modified time of the `NTUSER.DAT` *file* itself.
>
> > [!check]- Answer & Why  
> > $131443535929713786/10^7 - 11644473600 \approx 1499879992.97$, which is 2017-07-12 17:19:52 UTC (the raw Desktop time above). The MFT time describes the *file's* metadata on the volume. The key time lives *inside* the file's data. They are two independent records and can legitimately differ.

### Retention Anchors

- **Primitives:** hive = file with a header and keys. Key = one timestamp. Value = no timestamp. Dirty = seq1 ≠ seq2.
- **Causal edges:** write-ahead log → primary file lags → dirty header → replay before reading. Key time → bounds the change but does not name the value or the actor.
- **Refuted:** "key time dates each value" (2 of 45 changed, 43 identical). "Registry = current state only" (2,590 versus 3,101 keys).
- **Decision:** chosen replay on a copy. Rejected raw reading. Failed path: "the key time is when *my* value changed."
- **Next:** ch04.it02 reads external-device evidence from these hives, so a trustworthy hive comes first.

## External Device Evidence: USBSTOR, MountedDevices, setupapi

## External Device Evidence: USBSTOR, MountedDevices, setupapi

### Advance Organizer

**Where you are:** Chapter 4 (Windows User-Activity Artifacts), unit 2. The chapter goal is a defensible timeline for "what did the user exfiltrate, and when." This unit handles the first slice: **which removable device was attached, and when did the machine first see it?** It also covers what this evidence cannot tell you.

**Two refreshers:**

- **ch04.it01:** A registry hive (SYSTEM, SOFTWARE, NTUSER.DAT) is one on-disk file holding a tree of keys (folders) and values (named data). Every key carries a *last-write time*, a FILETIME stamped when something in that key last changed.
- **ch00.it04:** A finding is one testable sentence (the *claim*), the artifact that supports it, the artifact that would falsify it, and a status of observed, inferred, or unsupported.

**Three new terms:**

| Term | Plain meaning | Lives in | Time format |
| --- | --- | --- | --- |
| **USBSTOR device and serial records** | One registry key per device model, with a subkey named after the device's serial number | `SYSTEM` hive | FILETIME, UTC |
| **MountedDevices drive-letter mapping** | A registry list of "drive letter X: was assigned to this device or volume" | `SYSTEM` hive | none stored |
| **setupapi.dev.log** | A plain-text log of every driver installation, including the first time a new device was plugged in | `Windows/inf/` folder | local time, text |

**Artifact:** the NIST CFReDS Data Leakage Case PC image, a retired public training case. NIST's case document lists two SanDisk Cruzer Fit USB sticks with different serial numbers: 4C530012450531101593 (exFAT, label "Authorized USB") and 4C530012550531106501 (FAT32, label "IAMAN $_@"). Treat those as an answer key to check *after* your own run, never as a shortcut. [nist](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)

**Environment:** Kali rolling. **Timebox: 75 minutes** (15 extract hives and log, 20 USBSTOR, 10 MountedDevices, 15 setupapi and time conversion, 15 write the ledger). **Stop and re-triage if** the serial from one source does not exactly match the serial from another.

> [!question] Entry Prediction  
> A never-seen USB stick is plugged into a Windows machine. No file has been opened yet. (a) Will Windows leave one record of this, or several in different places? (b) Which of those records store a clock time, and are those times all in the same time zone?

> [!check]- Answer & Why  
> **Several records, in different time zones.** Windows must install a driver for unfamiliar hardware. That install writes a text log entry in **local time**, unlike the registry timestamps, which are stored in UTC. It also creates registry keys in the SYSTEM hive (FILETIME, UTC), and the volume manager records a drive letter, with no timestamp. Different writers mean different failure modes, so the sources can cross-check each other. It also means a naive comparison of times can be off by hours. [magnetforensics](https://magnetforensics.com/blog/artifact-profile-usb-devices)

### Concrete-to-Abstract Model

**Concrete case.** Your NIST answer key lists two sticks of the same make and model whose serials differ in only a few characters:

|  | Serial (from NIST case document) |
| --- | --- |
| Stick 1 | `4C530012450531101593` |
| Stick 2 | `4C530012550531106501` |

Compare serials as **whole strings**, never by their first characters. These two share a 8-character prefix and agree again in the middle.

**Structure.** The diagram shows what plugging in writes and what it does *not* write.

```mermaid
flowchart TD
  A["Device plugged in"] --> B["Windows enumerates device and reads its serial"]
  B --> C["Driver install"]
  C --> D["setupapi.dev.log section: text, LOCAL time"]
  B --> E["SYSTEM hive: Enum/USBSTOR/model/serial key, FILETIME UTC"]
  B --> F["SYSTEM hive: Enum/USB key for the bus-level record, FILETIME UTC"]
  B --> G["Volume mounted: MountedDevices letter mapping, no time"]
  H["User copies a file to the stick"] -.->|"no record in these three"| X["Not shown here"]
```

**Invariant.** These three artifacts record the **device's appearance to the operating system** (identity, letter, time of arrival). None of them records a file name, a byte count, or a direction of transfer.

Each time source gives either a **point** or a **bound**:

- The setupapi section start is a *point*: this install began then.
- A key's last-write time is an *upper bound* on first connection: the key existed by then, but anything later that touched the key could have moved the stamp.

**Why three sources for first-connect, and why not one registry timestamp?**

- A lone key stamp cannot tell "created at first connect" from "rewritten last week."
- The log is a different file with a different time zone, so agreement between log and registry is real evidence.
- The Enum/USB key is a different key but the *same hive*, so it is independent of the log, not of the hive. Say so in your ledger.

### Worked → Faded Practice + Misconception Repair

**Setup (Kali rolling).** All tools are free. Registry Explorer is a Windows-only GUI equivalent, not used here. I did not run these commands on your image. Capture your own output and record versions rather than trusting a number from this page.

```bash
# Kali rolling (Debian-based)
sudo apt install -y sleuthkit regripper python3
dpkg -s sleuthkit regripper | grep -E '^(Package|Version)'   # record both versions
regripper -l | grep -iE 'usbstor|mountdev|timezone|^usb'     # confirms plugin names on YOUR install
# if `regripper` is not on PATH: dpkg -L regripper | grep -i bin
sha256sum <image>   # integrity witness; compare with the hash NIST lists, if any
```

**Step 1: find the NTFS partition and extract files read-only** (decision: `icat` reads without mounting, so nothing can be written).

```bash
mmls <image>                                   # note the NTFS partition Start sector, decimal
fls -r -p -o START <image> | grep -iE 'config/SYSTEM(\.LOG[12]?)?$|inf/setupapi'
icat -o START <image> <inode-from-fls> > SYSTEM
icat -o START <image> <inode-from-fls> > setupapi.dev.log
```

- `fls` prints lines of the shape `r/r <inode>-128-<n>:<TAB><path>`, so you read the inode number from there.
- Copy any `SYSTEM.LOG*` files too. If the hive is dirty (ch04.it01), state that in the claim's scope.
- **Scope check:** also list rotated siblings with `fls ... | grep -i 'inf/setupapi'`. If `setupapi.dev.*.log` files exist, grep them all, or any absence you report is scoped only to the file you searched.

**Step 2: pick the right control set** (decision: an offline hive has no `CurrentControlSet`, because that name is a live alias that exists only on a running machine). Read `Select\Current`, a number such as 1, which tells you whether to read `ControlSet001` or `ControlSet002`.

**Step 3: USBSTOR.**

```bash
regripper -r SYSTEM -p usbstor
regripper -r SYSTEM -p usb
```

Record, per device: vendor and product strings, the serial subkey, and the key last-write time. The subkey name embeds the device's unique instance ID, which for many devices is its serial number. Expected per the NIST case document: both serials above, **[Unverified until your run]**. [csdn](https://blog.csdn.net/seng_/article/details/50948387)

One trap: Windows can generate its own serial for devices that report none, and those generated values are not unique hardware serials. If the instance ID's second character is `&`, treat it as Windows-made, and do not call it "the device's serial." [infosecwriteups](https://infosecwriteups.com/digital-forensics-windows-usb-artifacts-insider-threat-case-938c35a13b7e)

**Step 4: MountedDevices.** For a removable stick, the value's data is the device path stored as UTF-16LE (two bytes per character, low byte first). Pre-train the decoding with a self-test:

```bash
python3 -c "print('USBSTOR'.encode('utf-16le').hex(' '))"
# 55 00 53 00 42 00 53 00 54 00 4f 00 52 00
```

```bash
regripper -r SYSTEM -p mountdev2
```

Read each `\DosDevices\X:` value and find your serial inside it. Status: **observed** for "letter X was last mapped to this serial," never "X was in use on date D." The key keeps the *latest* assignment only, so a later device overwrites an earlier one.

**Step 5: setupapi, the independent first-connect point.**

```bash
grep -n -i -A1 '<serial-exactly-as-in-USBSTOR>' setupapi.dev.log | head -n 20
```

Look for a header shaped like `>>> [Device Install (...) - USBSTOR\Disk&Ven_...\<serial>&0]`, followed by `>>> Section start YYYY/MM/DD HH:MM:SS.mmm`. That shape is the format, not captured output. Take the **earliest** matching section start. Windows 7 and later use `C:\Windows\INF\setupapi.dev.log`. [magnetforensics](https://magnetforensics.com/blog/artifact-profile-usb-devices)

**Step 6: convert and cross-check.** Read `ControlSet00N\Control\TimeZoneInformation\ActiveTimeBias` (`regripper -p timezone`). Then $\text{UTC} = \text{local} + \text{ActiveTimeBias (minutes)}$. Convert FILETIME to UTC with a self-test whose answer is fixed by definition:

```bash
python3 -c "from datetime import datetime,timedelta as t; print(datetime(1601,1,1)+t(microseconds=116444736000000000//10))"
# 1970-01-01 00:00:00
```

**Agreement rule:** setupapi time (UTC) must be **≤** each key last-write. If it is later, the sources contradict each other, so stop and re-triage.

**Faded step.** *Hypothetical arithmetic drill, not from the image.* A log line says local time `2015-01-01 10:00:00` and `ActiveTimeBias` is `300`.

> [!question] Faded Step  
> What is the UTC time, and what is wrong with using the log time directly against a USBSTOR key stamp?

> [!check]- Answer & Why  
> $10{:}00 + 300\text{ min} = 15{:}00$ UTC. Using `10:00` as if it were UTC places the install five hours *earlier* than it happened and breaks the agreement rule in the wrong direction. The registry stamp is UTC and the log is local, so every comparison must convert first.

**Misconception repair.**

| Wrong belief | Evidence that kills it |
| --- | --- |
| **"A USB entry proves a file was transferred."** | Nothing in the three artifacts has a field for a file name, size, or direction. A key exists the moment the stick is enumerated, even if the user never opened the drive. |
| **"A device key's last-write is the last connection."** | Last-write marks when *something in that key* last changed, not a plug-in event. Treat it as a bound ([Inference]: later connections that change nothing in the key leave the stamp alone). Only the log gives per-install points. |

**Failed path, named.** *Hypothesis: "The user copied the project files to stick 2."* Test it against what you hold: no field in USBSTOR, MountedDevices, or setupapi can support or falsify it. A file-open or folder-browse record tied to that drive letter *would* bear on it, and that search belongs to ch04.it03. Until then the claim is **unsupported**, which is different from refuted.

**Ledger entries to write:**

| Claim | Supports | Falsifies | Status |
| --- | --- | --- | --- |
| Serial S was first connected no later than T (UTC) | setupapi section start (point), USBSTOR and Enum/USB key stamps (upper bounds) | Any source earlier than T; setupapi later than a key stamp | observed, if all three agree |
| As of the hive's state, letter X was last mapped to S | MountedDevices value contains S | A later write to the value (not detectable from the hive alone) | observed |
| User copied files to S | none in this unit | none runnable yet | unsupported |
| No match for S in `setupapi*.log` in `inf/` | grep over every file listed | a rotated or deleted log outside scope | scoped absence |

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Causal explanation  
> Explain why the key last-write time is an *upper bound* on first connection but not a record of first connection, and why setupapi supplies the missing piece.

> [!check]- Answer & Why  
> The key is created when the device is first enumerated, so its last-write is never earlier than that moment: first connect ≤ last-write. But any later change to the key moves the stamp forward and erases the creation time. setupapi writes a separate text section for each install, so its earliest section start is a point event, not a bound. Together they bracket the first connection, and the log's separate file and time zone make agreement meaningful.

> [!question] Exit Check 2: Novel application  
> In a different case, setupapi (converted to UTC) says serial S was first installed **exactly one hour later** than the USBSTOR key's last-write for the same S. List the likely causes and what you check, in order. What status does the first-connect claim get meanwhile?

> [!check]- Answer & Why  
> The agreement rule says the log time must be ≤ the key stamp, so this is a contradiction. An exact one-hour gap points first at the conversion: wrong `ActiveTimeBias`, a daylight-saving mismatch, or the wrong control set. Check the bias in the control set that `Select\Current` names, then check the other sets. Next, check that the grep hit is the *same serial string* and is the earliest hit across rotated logs, and consider a system clock change. Until it resolves, mark the claim **inferred** at best, and record the failed agreement.

### Retention Anchors

**Core primitives**

- USBSTOR gives device model plus serial (or a Windows-made ID); MountedDevices gives letter-to-device; setupapi gives install time.
- Three clocks: FILETIME UTC (hive keys), local text (setupapi), and none (MountedDevices).

**Causal edges**

- Enumeration → driver install → log section, key creation, and letter assignment.
- Later rewrites move key stamps forward; they do not move the log's section start.
- Different file, key, and time zone → agreement is evidence.

**Boundary conditions**

- Connection is not copying; the drive letter is the bridge to the next unit's artifacts.
- MountedDevices keeps only the latest letter assignment.
- A Windows-generated instance ID is not a hardware serial.
- Absence in the log is scoped to the files you searched.

**Next Steps:** ch04.it03 (File-Open and Folder-Browse Evidence) tests whether anything ties a file or folder to the drive letter you just mapped. That search is what can support or falsify the exfiltration claim you left **unsupported**.

## File-Open and Folder-Browse Evidence: LNK, Jump Lists, ShellBags

## File-Open and Folder-Browse Evidence: LNK, Jump Lists, ShellBags

### Advance Organizer

**Where you are.** Chapter 4 covers Windows user-activity artifacts. In ch04.it02 you learned device-side evidence: USBSTOR gives a device's serial number, MountedDevices maps drive letters to devices, and `setupapi.dev.log` gives first-connect time. All of it answers "which device was plugged in?" None of it answers "what did the user touch on that device?" That gap is this unit's problem.

**What you reuse.** From ch04.it02, you reuse the device serial and the letter-to-device mapping. From CTF 01, you reuse hexdump reading (you will read a 4-byte field out of a boot sector).

**Three new terms, defined before use:**

- **Shell**: the part of Windows that draws the desktop, folder windows and Open/Save dialogs (`explorer.exe` and friends). A double-click on a file is a request *to the Shell*.
- **LNK (shortcut) file**: a `.lnk` file. When a file is opened through the Shell, Windows silently writes one into the user's `Recent` folder. Inside is a snapshot of the target: its path, its size, its timestamps, and the volume it lived on.
- **Jump List**: a per-application "recent items" file, stored beside the LNKs.
- **ShellBag**: registry records that remember a folder window's view settings (size, sort order). A side effect is that they prove the user browsed that folder.

**Provenance (read this once).** I did not execute the commands below in this session, and the unit's rules forbid invented output. For every command I give the **output schema**, meaning the fields the tool documents. Your first lab step is to paste your own real output next to each schema and record package versions. Where I am unsure of an exact flag or name, it is tagged `[Unverified]`.

**Artifact.** NIST CFReDS *Data Leakage Case* (public, retired, archived at `cfreds-archive.nist.gov/data_leakage_case/`). RM#2 is a 4 GB USB stick formatted FAT32 with serial 4C530012550531106501, and the case's published questions ask which directories were traversed and which files were opened in RM#2 and on the company network drive. Treat that serial as a hypothesis until your own ch04.it02 USBSTOR output agrees with it. [nist](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html)

> [!question] Entry Prediction  
> The user opens `report.docx` from a USB stick by double-clicking it in Explorer. Later the file is deleted from the stick, the stick is unplugged, and the stick is destroyed. Commit to an answer: **which of these can still exist on the PC?** (a) a record that the Shell opened that path, (b) a record that the user browsed that folder, (c) the text of `report.docx`. For each, say *where* it would be stored and *why* it survives or doesn't.

> [!check]- Answer & Why  
> (a) and (b) survive. (c) does not, from these artifacts. The Shell writes LNKs, Jump Lists and ShellBags into the **user's profile on the PC** (the Recent folder and the user's registry hives), so they live or die with the PC, not the stick. They are written at the moment of interaction, from the Shell's view of the target. They store *where the target was and what it looked like*, never its contents. Removing the stick removes the target, not the PC-side notes about it.

---

### Concrete-to-Abstract Model

**Concrete case.** The case's scenario timeline places this sequence on 2015-03-24. The suspect copies the Secret Project Data directory to RM#2 at 09:59, then at 10:00 traverses RM#2 and opens `winter_whether_advisory.zip` with Windows Explorer, then at 10:07 deletes the staging directory from the PC with Shift+Delete. That timeline is the case author's ground truth. Use it to *grade* your work, never as *evidence* in your report. [scribd](https://www.scribd.com/document/518447859/leakage-answers)

**Representation: what each artifact is, and what it cannot be.**

|  | LNK | Jump List | ShellBag |
| --- | --- | --- | --- |
| Lives in | `…\Recent\<target name>.lnk` | `…\Recent\AutomaticDestinations\<AppID>.automaticDestinations-ms` | `UsrClass.dat` (and `NTUSER.DAT`), key `BagMRU` |
| Written when | a file is opened via the Shell | an app records a recent/frequent item | a folder is browsed in a Shell window |
| Proves | the Shell was asked to open *this target* on *this volume* | which app listed the item, plus a per-entry last-access time and count | the user viewed that folder |
| Does **not** prove | content read, copied, or what the app did | same | which files, or any file action |

Vocabulary you need in that table:

- **AppID**: a hash-like name identifying the application the list belongs to. Resolve it from a public table; never guess.
- **MRU** ("most recently used"): an ordered list the system keeps of recent things.
- **BagMRU**: the registry tree mirroring the folder tree the user browsed.
- **UsrClass.dat**: a per-user registry hive at `Users\<user>\AppData\Local\Microsoft\Windows\UsrClass.dat`. It sits beside `NTUSER.DAT` in the hive family you already know, and holds most Windows 7 ShellBags. `NTUSER.DAT` holds a smaller set, so check both.

```mermaid
flowchart LR
  U1[User browses folder on RM#2] --> S[Windows Shell on the PC]
  U2[User opens file on RM#2] --> S
  S --> B[ShellBag: BagMRU node in UsrClass.dat]
  S --> L[LNK in Recent: target path, volume serial, target size and times]
  S --> J[Jump List: per-app list, DestList last-access and count]
  B --> C2[Supports: user viewed this folder listing]
  L --> C1[Supports: Shell was asked to open this target]
  J --> C1
  C1 -. cannot reach .-> X[Content read, copied, exfiltrated]
  C2 -. cannot reach .-> X
```

**What an LNK embeds** (the "target metadata"):

- *Header*: the target's created / accessed / written times (FILETIME, UTC, from CTF 01) and its size, as the Shell saw them when the LNK was written or updated.
- *Volume block*: drive type (fixed disk, removable, CD-ROM or remote), the **volume serial number** (a 4-byte filesystem ID written at format time), the volume label, and the local path. For network targets it holds a **UNC path** instead (`\\server\share\…`, the Windows network-path form).
- *Tracker block* (when present): the machine name, plus volume and file GUIDs.

The LNK file *itself* is also a file with its own MACB times (ch03.it01). The target's times *inside* the LNK and the LNK's own times are two different clocks. The common heuristic is that the LNK's own created time is the first open and its modified time is a later open. `[Inference: validate per Windows version]`

**Invariant.** *Each artifact records Shell interaction with a path, made at the time of interaction. None records content.* Every finding is a claim, plus the artifact that supports it, plus the artifact that would falsify it.

---

### Worked → Faded Practice + Misconception Repair

**Claim under test (one testable sentence):** *"Between 09:59 and 10:07 on 2015-03-24 (case-author local time), the user opened `winter_whether_advisory.zip` from RM#2 through the Shell."*

**Timebox for a novice: 75 min.** Split as: steps 1–2 take 15, steps 3–4 take 25, step 5 takes 10, step 6 takes 10, step 7 takes 15.

**Re-triage trigger:** if the LNK's volume serial matches no device you already know, stop after 10 minutes and use the branch table in step 4. Do not hunt for the device.

#### Step 1. Attach evidence read-only and verify integrity

**Decision:** first prove the image is the real one, then touch it read-only. Both are habits from ch02 and ch03.

```bash
# Base: Kali rolling | pkgs: p7zip-full, ewf-tools, sleuthkit  (record: dpkg -l p7zip-full ewf-tools sleuthkit)
# Observed output: not captured here; schema below
sha1sum cfreds_2015_data_leakage_pc.7z.00*      # compare to NIST's hash_values page
7z x cfreds_2015_data_leakage_pc.7z.001          # .002/.003 are picked up automatically; yields .E01 segments
sudo mkdir -p /mnt/ewf_pc
sudo ewfmount cfreds_2015_data_leakage_pc.E01 /mnt/ewf_pc   # exposes a read-only raw file: /mnt/ewf_pc/ewf1
mmls /mnt/ewf_pc/ewf1
```

NIST publishes SHA-1 values for each archive and image segment, so a mismatch there means a bad download. Do not analyze it. `mmls` prints columns `Slot, Start, End, Length, Description`. Choose the large NTFS partition holding `Users\` and call its Start sector `START`. [nist](https://cfreds-archive.nist.gov/data_leakage_case/hash_values.html)

**Stop and re-triage if:** hashes mismatch (re-download), or no partition holds a `Users` directory.

#### Step 2. Cheapest discriminating artifact first: list the LNKs

```bash
# Base: Kali rolling | pkg: sleuthkit
fls -r -p -o START /mnt/ewf_pc/ewf1 | grep -i '/Recent/[^/]*\.lnk$' > recent_lnks.txt
wc -l recent_lnks.txt
```

Schema, per line: `<r/r or -/r *> <mft>-<type>-<id>:<TAB><path>`. A leading `*` means unallocated, so the LNK was deleted but its metadata remains (allocated vs unallocated, from ch03).

**Why this first.** One `grep` over a listing answers "did the Shell touch anything named like our target?" in seconds. **Rejected:** a full `log2timeline` run. It buries the answer under event volume and costs far more than a one-line filter at this stage.

#### Step 3. Extract and parse the LNK

```bash
# Base: Kali rolling | pkg: LnkParse3 (pip, in a venv; record: pip show LnkParse3)
icat -o START /mnt/ewf_pc/ewf1 <mft>-<type>-<id> > target.lnk     # use the token from recent_lnks.txt
python3 -m venv ~/lnk && . ~/lnk/bin/activate && pip install LnkParse3
lnkparse target.lnk                                               # see `lnkparse -h` for output formats
```

**Free equivalent, labeled:** Eric Zimmerman's *LECmd* is a free .NET tool from his EZTools download page, not in Kali's apt `[Unverified for your snapshot]`. It needs a .NET runtime, so check `dotnet --list-runtimes`. Run it as `dotnet LECmd.dll -f target.lnk --csv out/` (confirm flags with `-h`).

**Read these fields** (names vary by tool): target created, accessed and written times; target size; drive type; drive serial number; volume label; local path or network path; machine identifier.

#### Step 4. Decide what the volume block means, then cross-check with ch04.it02

| Drive type says | Meaning | Next artifact |
| --- | --- | --- |
| Fixed disk | A local disk. If the path is under the user's Desktop, this is the *staging copy*, not RM#2. | Compare the serial to the PC's `C:` serial (NTFS boot sector, offset `0x48`) |
| Removable | Candidate USB stick | Compare to RM#2's volume serial (below), and the drive letter to MountedDevices |
| CD-ROM | Optical disc. USBSTOR **cannot** corroborate this, because a CD-R is not a USB device. | Optical-drive evidence, different artifacts |
| Remote | A network share (UNC path). There is no local device to match. | Network-drive questions |

**The trap.** The USBSTOR serial from ch04.it02 is the *device's* hardware ID. The LNK's serial is the *filesystem's* volume serial, which is written at format time. They are two different numbers. They are joined only through the **drive letter** (LNK path `X:\…` → MountedDevices letter map) and through reading the volume serial off the RM#2 image itself:

```bash
# Base: Kali rolling | pkgs: p7zip-full, xxd
7z x 'cfreds_2015_data_leakage_rm#2.7z'      # quote the '#'
xxd -s 0x52 -l 8 <rm2.dd>    # FAT32 BPB filesystem-type field; ASCII "FAT32   " means the image starts at the filesystem
xxd -s 0x43 -l 4 <rm2.dd>    # FAT32 volume serial, little-endian
# Schema: bytes b0 b1 b2 b3  ->  value 0xb3b2b1b0  ->  Windows prints it as B3B2-B1B0
```

If the first read is not `FAT32`, the image has a partition table in front. Use `mmls`, add the partition start to the offsets, and re-read. Convert both serials to the same base before comparing.

**Stop and re-triage if** no known device matches after 10 minutes. Walk the table above. Only "removable, no match anywhere" means an unknown or reformatted device. Then record it as a *finding* ("volume serial X, not in USBSTOR inventory") and move on. Reformatting changes the serial, so a mismatch is not proof of a different device.

#### Step 5. Time cross-check (spiral to ch03.it01)

```bash
fls -r -p <rm2.dd> | grep -i 'winter_whether'      # gives the FAT inode
istat <rm2.dd> <inode>                              # Created / Accessed / Written as the filesystem holds them
```

Predict before you compare:

- FAT stores **local time**. The LNK's embedded times are UTC FILETIME. A gap equal to the PC's time-zone offset (from the SYSTEM hive, ch04.it01) is *expected*, not tampering. `[Inference: confirm against your data]`
- FAT written time has 2-second resolution.
- FAT *accessed* time is date-only. If the LNK's embedded accessed time has no time-of-day, that is consistent with this, not damage.

**Falsifier:** a written-time gap that the time-zone offset and 2-second rounding do not explain. That means the file on RM#2 is not the one that was opened (same name, different version, or modified afterward).

#### Step 6. Second, independent artifact: the Jump List

```bash
# Base: Kali rolling | pkg: olefile (pip; record: pip show olefile)
fls -r -p -o START /mnt/ewf_pc/ewf1 | grep -i 'AutomaticDestinations'
icat -o START /mnt/ewf_pc/ewf1 <token> > list.automaticDestinations-ms
pip install olefile
python3 -c "import olefile as o; f=o.OleFileIO('list.automaticDestinations-ms'); print([('/'.join(s), f.get_size('/'.join(s))) for s in f.listdir()])"
```

Schema: a list of stream names. Each hex-named stream is an embedded LNK, so re-use step 3's parser on it. A stream named `DestList` holds per-entry last-access times and counts. `[Unverified: layout varies by Windows version]`. Free full parser: *JLECmd* (same author and runtime as LECmd). Resolve the AppID from a public table.

**Rejected:** relying on the LNK alone. A single artifact can be cleaned, pruned, or misread, and two artifacts from different mechanisms make a stronger claim.

#### Step 7. Folder browsing: ShellBags

Extract `UsrClass.dat`, `UsrClass.dat.LOG1`, `UsrClass.dat.LOG2` and `NTUSER.DAT` with `icat`. If the hive is **dirty** (transaction logs not yet merged, from ch04.it01), replay the logs first, or you read a stale tree.

```bash
# Base: Kali rolling | pkg: regipy (pip; record: pip show regipy)
pip install regipy
regipy-plugins-list | grep -i shell        # exact plugin name differs by version [Unverified]
regipy-plugins-run -p <plugin_name> UsrClass.dat   # [Unverified syntax; confirm with --help]
```

**Free equivalent, labeled:** *SBECmd* (EZTools, .NET): `dotnet SBECmd.dll -d <folder_with_hives> --csv out/` (confirm with `-h`).

Read the **reconstructed folder path** per node, the node's **key last-write time**, and the folder timestamps *inside* the shell item. Two cautions:

- The key last-write time says when that node's child list last changed. It is not a guaranteed last-browse time.
- The in-item folder times are FAT-style (local time, 2 s) and describe the *folder*, not your browse event.

#### The claim ledger (the deliverable)

| Claim | Status | Supporting artifact | Falsifying artifact |
| --- | --- | --- | --- |
| C1: Shell opened `winter_whether_advisory.zip` on RM#2 | observed *iff* your LNK, serial and time checks pass | LNK + Jump List entry | LNK serial matches another device or the C: volume; target times unexplained by tz and rounding |
| C2: User browsed RM#2 directories | inferred (browsing, not file actions) | ShellBag nodes under the RM#2 letter | nodes only under a letter that MountedDevices mapped elsewhere at that time |
| C3: User read the zip's contents | **unsupported** | none | n/a |
| C4: Files were exfiltrated via RM#2 | **unsupported by these artifacts** | none from this unit | n/a (needs device and file-system evidence on RM#2 and the PC) |

#### The failed path (named wrong hypothesis)

**H1: "An LNK for the zip proves the user read it."** What kills it:

- The Shell writes the LNK at open *request* time, before and independent of whatever the opening application does. An open that fails or shows nothing still leaves an LNK.
- The LNK carries no content, no duration and no application result.
- Explorer can open a `.zip` as a browsable folder, so "opened" and "looked inside" are different events. A ShellBag for a path inside the zip, if one exists, would be separate evidence. `[Inference]`
- An LNK also appears for network-share targets, where no local device is involved.

#### Misconception repair

**"ShellBags are cleared when the folder is deleted."** No. ShellBags live in the *user's registry hive*, written when the folder was browsed. Deleting a folder touches filesystem metadata (ch03), not that hive. The same goes for unplugging a stick. So at 10:07 the scenario's Shift+Delete of `Desktop\S data` is not expected to remove its ShellBag nodes. **Check it yourself:** look for a node named `S data` or `Secret Project Data`, and note its last-write time against 10:07. Bags can still be missing, because a user or a cleaning tool can delete them, or because they were never written. So their absence is a scoped result, not proof of "never browsed".

> [!question] Faded Step  
> In step 3 your LNK reports drive type **fixed disk** and a local path beginning `C:\Users\<user>\Desktop\S data\…`. (a) Does this support claim C1 (opened on RM#2)? (b) What does it support instead? (c) Name the one check that would confirm your answer.

> [!check]- Answer & Why  
> (a) No. The target was on the PC's own disk, so the Shell interacted with the *staging copy*. (b) It supports "the user opened a staged copy on the PC", which fits the scenario's copy into `Desktop\S data` before the USB copy. It says nothing about RM#2. (c) Compare the LNK's volume serial with the PC `C:` volume serial in the NTFS boot sector (offset `0x48`). A match confirms the target was on `C:`. A non-match is a surprise to re-triage, because the "fixed disk" label and the serial disagree.

---

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Causal explanation  
> In your own words: (a) Why can even a perfectly parsed LNK, Jump List and ShellBag set never show that file *content* was copied? (b) Why does the LNK's embedded size and timestamp still help you tie it to a specific file on a specific stick?

> [!check]- Answer & Why  
> (a) All three artifacts are produced by the Shell at interaction time from its view of a *path*. They store identity and location, not data, and the Shell is not involved in the byte-level copy at all. Content transfer would be shown by artifacts on the destination (the file present with its times) and on the source, which are other evidence. (b) Size and times in the LNK are a snapshot of the target when the Shell touched it. If a file with that name, size and written time exists on the stick image, and the volume serial matches, the open and that file become a *joined* claim. If size or time disagree beyond tz and rounding, you have a falsifier that stops you from claiming "the same file".

> [!question] Exit Check 2: Novel application  
> In a different image you find an LNK for `budget.xlsx` with drive type **remote** and a UNC path `\\FS01\finance\budget.xlsx`. USBSTOR (ch04.it02) lists no devices. `NTUSER.DAT` has ShellBag nodes under the same server and share. You search `Recent` and `AutomaticDestinations` for any LNK or entry pointing to removable or optical media and find none. Write: (a) one testable claim; (b) its supporting artifact and its falsifying artifact; (c) the **absence statement** for the removable-media search, with scope; (d) when you would stop and re-triage.

> [!check]- Answer & Why  
> (a) *"The Shell on this PC opened `budget.xlsx` from `\\FS01\finance` at the time shown by the LNK and Jump List."* (b) Supporting: the remote-type LNK plus a matching Jump List entry and a share ShellBag. Falsifying: an LNK or Jump List with the same name but a *local* path would mean you misread the share, and target size or time inconsistent with the server's file record would mean a different version. (c) *"No LNK, Jump List entry or ShellBag for removable or optical media was found in `Recent`, `AutomaticDestinations` and the two registry hives, for this user profile, as parsed on [date] with [tool and version]."* That is a result bounded by scope. It does not mean the user never used removable media, because Recent can be pruned or cleaned, other profiles exist, and the artifacts only catch Shell interaction. (d) If the LNK's serial matches no known device after 10 minutes, or the share path cannot be tied to any network-evidence source, branch via the table in step 4 instead of continuing to dig.

---

### Retention Anchors

**Core primitives**

- LNK = one shortcut per target, in `Recent`, written by the Shell when a file is opened through it. It embeds the target's path, volume type and serial, size, and times.
- Jump List = per-application recent-item file (a container of LNK-like streams plus a `DestList` index).
- ShellBag = registry tree (`BagMRU`) of folders browsed, mainly in `UsrClass.dat`, with a smaller set in `NTUSER.DAT`.
- Volume serial (filesystem, 4 bytes, set at format) ≠ USBSTOR serial (hardware). They are bridged by drive letter and by reading the boot sector.

**Causal edges**

- Shell interaction → artifact written on the PC → survives deletion of the target or removal of the device.
- Drive type → which evidence can corroborate it (removable → USBSTOR; CD-ROM → not USBSTOR; remote → network evidence).
- FAT local time vs LNK UTC → an expected offset, not tampering.
- Dirty hive → read the stale tree unless logs are replayed first.

**Boundary conditions**

- None of the three artifacts proves content was read or copied. An "opened" claim is a Shell-interaction claim.
- Absence of an LNK, Jump List entry or ShellBag is a *scoped* result (which folders and hives, which tools, which date).
- A volume-serial mismatch can mean a different device or a reformat. Record it, do not over-interpret it.
- Stop and re-triage if the LNK serial matches no known device after 10 minutes, or if hashes of your evidence do not match NIST's.

## Execution Evidence: Prefetch, ShimCache, Amcache

## Execution Evidence: Prefetch, ShimCache, Amcache

[Unverified] **Verification status:** The behavior claims about the three artifacts come from sources I retrieved while writing this unit, and they are cited. I did not run any command below against the CFReDS image in this session. I show what to record, never what I saw, and every `‹…›` is a blank for you to fill from your own run.

### Advance Organizer

**Where you are:** Chapter 4 (Windows user-activity artifacts), unit 18. The goal is a defensible timeline, so each timeline row needs a claim, the artifact that supports it, and the artifact that would falsify it.

**Two refreshers:**

- From ch04.it01: a registry hive is a database file, and a SYSTEM hive can hold several numbered copies of configuration called *control sets*. A hive left dirty by a crash or unclean shutdown has recent changes sitting in its transaction logs.
- From ch03.it03: when $STANDARD_INFORMATION and $FILE_NAME timestamps disagree, treat that as a warning about the timestamp.

**Problem solved:** "Did this program run, and when?" Three artifacts look alike, but each answers a different question, and mixing them up is the commonest way to put an unsupported row on a timeline.

**Lab setup:**

- **Artifact:** NIST CFReDS Data Leakage Case, PC image.
- **Images:** NIST publishes the PC as a DD image converted from VMDK and as EnCase E01 segments. [nist](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html)
- **Machine:** a VMware virtual machine running Windows 7 Ultimate SP1 on a 20 GB NTFS disk. [nist](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)
- **Question we ask:** did Chrome run on this PC? The scenario says it did: the suspect searched with Chrome on 2015-03-23 around 14:02. [scribd](https://www.scribd.com/document/518447859/leakage-answers)
- **Time zone:** the VM's local zone is not assumed here. You read it from the SYSTEM hive later. Artifact times in this unit are UTC (Windows FILETIME).

**Timebox:** 60 minutes for a novice.

| Step | Minutes |
| --- | --- |
| Verify and attach | 10 |
| Is Prefetch even possible? | 5 |
| Parse Prefetch | 15 |
| Parse ShimCache | 15 |
| Amcache absence check | 5 |
| Write the ledger | 10 |

**Stop and re-triage if:** Prefetch is disabled on this OS configuration, or you pass 60 minutes. Then write down what is *unsupported* and move on.

> [!question] Entry Prediction  
> Chrome is on the machine and the scenario says it ran. Before reading further, predict three things. (1) Which of Prefetch, ShimCache and Amcache can tell you *when it was launched*, and which can only say the file was *there*? (2) Name two situations where a Windows machine that really ran a program has no Prefetch record. (3) A ShimCache row has a time column. What event do you think that time marks?

> [!check]- Answer & Why  
> (1) Only Prefetch records launches, as a run count plus a last-run time. ShimCache and Amcache record presence or inventory. ShimCache does not record execution time, run count or user. Amcache also has no execution times, and the safer reading is evidence of existence.  
> (2) Prefetch can be switched off, because the EnablePrefetcher setting uses 0 for disabled, 1 for app launch, 2 for boot only and 3 for both. Prefetch can also lose old records, because Windows 7 and older keep at most 128 prefetch files. A third option is that someone deleted the file.  
> (3) The time is the file's last-modified time, not a run time. AppCompatCacheParser's own column description says it is the file's last modified time when it was added to the cache. Keep that last point in mind, because it is the trap in the exit check. [www.cybertriage.com +4](https://www.cybertriage.com/?p=27792)

### Concrete-to-Abstract Model

**Concrete case:** you double-click Chrome. Windows launches it, and a component called the *prefetcher* (a Windows speed-up feature that watches a program's first moments and saves a trace so the next start is faster) watches it. That trace is a `.pf` file in `C:\Windows\Prefetch`. Separately, Windows' *compatibility layer* (code that checks whether old programs need workarounds) notes the program file in a cache held in RAM. A third inventory, Amcache, catalogues program files without needing a launch.

The diagram shows which event feeds which record.

```mermaid
flowchart LR
  L["Program launched"] -->|"prefetcher watches about 10 s"| PF["Prefetch .pf file: run count, last run time, files touched"]
  L -.->|"compat check"| SC["ShimCache in RAM: path + file's own mtime"]
  V["File merely shown in Explorer"] -.->|"also adds an entry"| SC
  SC -->|"written to disk only at shutdown"| SYS["SYSTEM hive AppCompatCache value"]
  INV["Compat inventory scan"] --> AM["Amcache.hve, or RecentFileCache.bcf on unpatched Win7"]
  PF --> E1["Evidence of launch"]
  SYS --> E2["Evidence of presence"]
  AM --> E3["Evidence of presence / first seen"]
```

The sources behind the diagram:

- Prefetch observes a program for about ten seconds after launch, which is why its file-creation time sits about ten seconds after the first run. [sans](https://isc.sans.edu/diary/Forensic+Value+of+Prefetch/29168/)
- ShimCache lives in memory and is written to the registry on shutdown, and entries are generally added when a file was executed or was visible in Explorer. [cybertriage](https://www.cybertriage.com/blog/shimcache-and-amcache-forensic-analysis-2025/)

|  | Prefetch | ShimCache | Amcache |
| --- | --- | --- | --- |
| **Triggered by** | Launch | Launch or Explorer visibility | Inventory scan |
| **Shows launch?** | Yes | No | No |
| **Time field means** | Last launch (Win7 keeps one) | File's last-modified time | Presence or first-seen; semantics vary by version |
| **Absent when** | Disabled, evicted, deleted | Unclean shutdown, cache overflow | Not on unpatched Win7 |

Three facts sit behind that table:

- On Windows 7 the embedded format version is 23, and the file-creation time marks the first run. [forensics](https://forensics.wiki/prefetch)
- ShimCache holds at most 1024 entries. [cybertriage](https://www.cybertriage.com/blog/shimcache-and-amcache-forensic-analysis-2026/)
- Amcache.hve reached Windows 7 only through update KB2952664. Unpatched Windows 7 has the older RecentFileCache.bcf instead. [cyber](https://cyber.gouv.fr/sites/default/files/2019/01/anssi-coriin_2019-analysis_amcache.pdf)[docs](https://docs.rs/crate/forensicnomicon/latest/source/src/version_history.rs)

**Invariant:** a record is a witness only to the event that triggers its writer. Read what triggers it before reading what it says.

### Worked → Faded Practice + Misconception Repair

**Claim C1 (one testable sentence):** "A Chrome executable was launched at least once on this PC, and the last launch is the Prefetch last-run time."

- **Supporting artifact:** a `CHROME.EXE-*.pf` with run count ≥ 1.
- **Falsifying artifact:** Prefetch demonstrably enabled with room to spare, and no Chrome `.pf` (including deleted entries).
- **Chosen witness:** Prefetch, with the other two as support only.
- **Rejected:** ShimCache alone, because it cannot show launch.

**Step 0, verify and attach read-only** (Kali rolling; [Unverified] package availability and versions, so record your own):

```bash
sudo apt update && sudo apt install -y sleuthkit ewf-tools libhivex-bin libscca-utils
dpkg-query -W -f='${Package} ${Version}\n' sleuthkit ewf-tools libhivex-bin libscca-utils   # record these
sha1sum cfreds_2015_data_leakage_pc.E0{1,2,3,4}   # compare with NIST's hash page
sudo mkdir -p /mnt/ewf && sudo ewfmount cfreds_2015_data_leakage_pc.E0{1,2,3,4} /mnt/ewf
mmls /mnt/ewf/ewf1                                # note NTFS partition start sector -> OFF
```

NIST lists a SHA1 for each segment, and the first segment's is 72432916933F5A309A8C456B40C9601D1F8D2A4F. Do not proceed until all four match. [nist](https://cfreds-archive.nist.gov/data_leakage_case/hash_values.html)

**Step 1, cheapest discriminating artifact first: can Prefetch exist here at all?** If it cannot, no later step matters for execution.

```bash
OFF=‹start sector from mmls›
fls -o $OFF -r -p /mnt/ewf/ewf1 > /tmp/fls_all.txt
grep -ciE 'Windows/Prefetch/[^/]+\.pf$' /tmp/fls_all.txt        # count of .pf entries: ‹__›
grep -iE 'Windows/System32/config/SYSTEM' /tmp/fls_all.txt       # note the MFT entry numbers
icat -o $OFF /mnt/ewf/ewf1 ‹MFT-entry-of-SYSTEM› > SYSTEM       # also export any SYSTEM.LOG* beside it
hivexget SYSTEM '\Select' Current                                # which control set is active: ‹__›
hivexget SYSTEM '\ControlSet00‹n›\Control\Session Manager\Memory Management\PrefetchParameters' EnablePrefetcher
```

**Decision:**

- Value 1 or 3 plus a populated folder: continue.
- Value 0 or 2: stop and re-triage, because app-launch tracing is off. Chrome's execution then becomes *unsupported*, not *refuted*.
- One wiki states Prefetch is disabled by default on SSDs. [Unverified] I do not know whether this VM's virtual disk triggers that, so the registry value, not the hardware guess, decides. [forensics](https://forensics.wiki/prefetch)

**Step 2, parse Prefetch.**

```bash
mkdir -p pf
grep -iE '^r/r [0-9]+-[0-9]+-[0-9]+:\s+Windows/Prefetch/[^/]+\.pf$' /tmp/fls_all.txt | \
while IFS= read -r line; do e=${line#r/r }; e=${e%%-*}; n=${line##*/}; icat -o $OFF /mnt/ewf/ewf1 "$e" > "pf/$n"; done
dotnet PECmd.dll -d pf --csv out --csvf pf.csv      # Eric Zimmerman PECmd, free, .NET; record --version
head -1 out/pf*.csv | tr ',' '\n' | nl             # find the columns yourself
```

[Unverified] Whether PECmd needs the .NET 10 runtime or a different one depends on your download, so check its README. The README says to run it as `dotnet PECmd.dll` on Linux. It documents a `PathValidated` column that tells you whether the executable's path matches the prefetch hash. [githubusercontent](https://raw.githubusercontent.com/EricZimmerman/PECmd/master/README.md)[githubusercontent](https://raw.githubusercontent.com/EricZimmerman/PECmd/master/README.md)

**Free alternative (labeled):** `sccainfo pf/‹file›.pf` from `libscca-utils`. Debian lists that package with `/usr/bin/sccainfo`. I have not verified its output labels. [debian](https://packages.debian.org/ru/trixie/arm64/libscca-utils/filelist)

**Record:**

| Field | Value |
| --- | --- |
| ExecutableName | ‹__› |
| RunCount | ‹__› |
| LastRun (UTC) | ‹__› |
| PathValidated | ‹__› |

**Prefetch limits on Windows 7:**

- It holds one last-run time. If Chrome ran on both 2015-03-23 and 2015-03-24, only the later one is embedded. The run count then tells you "more than once", not when.
- First-run time comes from the `.pf` creation time minus about ten seconds, per the SANS note cited earlier.
- Check that creation time with `istat` ($SI against $FN, the ch03.it03 habit). A mismatch means the number is suspect.
- A re-created `.pf` resets "first run", so the claim becomes "no earlier than". [Inference]

**Step 3, ShimCache as support, never as proof.**

```bash
dotnet AppCompatCacheParser.dll -f SYSTEM --csv out --csvf shim.csv      # [Unverified] exact invocation
grep -i chrome out/shim.csv
```

The parser's documented columns include ControlSet, CacheEntryPosition (most recently added first), Path, LastModifiedTimeUTC and an Executed column. For Windows 7 that Executed value is derived from an insertion flag of 0x2. Other write-ups describe that flag as an indication of execution, not a definitive one. Treat it as a hint that earns a row in the ledger, not a verdict. [AppCompatCache 2026.10.3 +2](https://www.nuget.org/packages/AppCompatCache/)

The tool refuses a dirty hive without its transaction logs unless you pass `--nl`. That is why you exported the `SYSTEM.LOG*` files in Step 1. If you must use `--nl`, record that the hive may be stale. [nuget](https://feed.nuget.org/packages/AppCompatCache/2026.10.1)

**Failed path, a wrong hypothesis to kill:** H1: "A ShimCache row means that program ran." Take every ShimCache path from user-writable or removable locations and look for its `.pf`.

- **Killed when:** Prefetch is enabled (value 1 or 3), the `.pf` folder is below its cap, and no `.pf` or deleted `.pf` exists for that executable name. A run count of zero is also not a launch witness, and I [Unverified] cannot name the mechanism that produces it.
- **Not killed when:** Prefetch was off or full. Then H1 is simply untested.

> [!question] Faded Step (Step 4, Amcache absence)  
> Hypothetical premise, not from the image: you list `Windows/AppCompat/Programs/` with `fls -o $OFF -r -p` and it contains only `RecentFileCache.bcf`, with no `Amcache.hve`. Write the one-sentence absence entry for your ledger, including its search scope, and say what this result does to claim C1.

> [!check]- Answer & Why  
> **Entry:** "No `Amcache.hve` found. Searched: the NTFS partition at sector ‹OFF› of the E01 set, the `\Windows\AppCompat\Programs` directory, allocated and deleted directory entries listed by `fls`. Not searched: unallocated-space carving, shadow copies, other partitions."  
> **Effect on C1:** none. Amcache never supported launch, so losing it removes only a presence cross-check. [Inference] The pattern fits an unpatched Windows 7: Amcache.hve arrived on Windows 7 only with an update. A scoped absence is a result, but "not found in these places" is not "never existed". [cyber](https://cyber.gouv.fr/sites/default/files/2019/01/anssi-coriin_2019-analysis_amcache.pdf)

**Misconception repair:**

- **"ShimCache proves execution."** It records that Windows' compatibility layer *saw* the file. The file's last-modified date, not a last-executed time, is what Windows 7 and later store. Files merely visible in Explorer also get entries. [infosecinstitute](https://infosecinstitute.com/resources/digital-forensics/understanding-critical-windows-artifacts-and-their-relevance-during-investigation-part-2/)
- **"Prefetch exists on every Windows system."** It exists only if it is enabled, has room, and the record survived. The Microsoft setting table shows a 0 state that turns it off. Windows 8 and newer raise the cap to 1,024. [sans](https://isc.sans.edu/diary/Forensic+Value+of+Prefetch/29168/)

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> Hypothetical premises, not tool output from the image. On a Windows 7 PC an analyst finds a ShimCache row for `E:\tools\sync.exe` with `LastModifiedTimeUTC` = 2015-03-25 02:10 and Executed = true. Prefetch is enabled (value 3), the Prefetch folder holds 40 `.pf` files, none for `SYNC.EXE`, and no deleted `.pf` entries exist. No `Amcache.hve` is present. The analyst writes: "sync.exe was executed at 02:10 UTC on 2015-03-25." Rewrite this as ledger rows, each with a status (observed, inferred or unsupported), its supporting artifact and its falsifying artifact. Explain the causal reason for each downgrade.

> [!check]- Answer & Why  
> **Row 1 (observed):** "The compatibility cache listed `E:\tools\sync.exe`, whose file last-modified time was 02:10." Support: the ShimCache row. Falsifier: a re-parse with transaction logs replayed showing the row absent.  
> **Row 2 (unsupported or contradicted):** "sync.exe executed on this PC." The 02:10 is the *file's* modification time, not a launch time. The flag is a hint, not proof. Prefetch is enabled with 40 of 128 slots used and has no `.pf`, no deleted `.pf` either, so this is a real negative from a witness that could have spoken. Support: the Executed flag only. Falsifier: the missing `.pf`.  
> **Row 3 (inferred):** "The file was visible to this system, for example browsed in Explorer." This is consistent with ShimCache's documented triggers. Falsifier: any launch record found elsewhere.  
> **Row 4 (scoped absence):** "No `.pf` for `SYNC.EXE` in allocated or deleted entries at `\Windows\Prefetch`."  
> **Why:** the time is a file property, the flag is only a hint, and the `.pf` absence counts because Prefetch was on and had room.

### Retention Anchors

**Core primitives:**

- A record witnesses only its trigger.
- Prefetch gives launch count and a last launch (Win7: one time).
- ShimCache gives path plus the file's own mtime.
- Amcache gives presence or inventory, and exists on Win7 only if patched.

**Causal edges:**

- Launch → prefetcher watches about ten seconds → `.pf`.
- Launch or Explorer view → compat check → ShimCache in RAM → flushed to the SYSTEM hive at shutdown.
- The embedded last-run, `.pf` creation time and $SI/$FN disagree → distrust the timestamp.

**Boundary conditions:**

- `EnablePrefetcher` of 0 or 2, a full cap (128 on Win7), eviction or deletion means the absence is *unsupported*, not *refuted*.
- A dirty hive means replay the logs or flag the result as possibly stale.
- No clean shutdown means ShimCache may lack recent entries.
- Absence statements need a search scope.
- Stop and re-triage at 60 minutes, or when Prefetch is off.

**Next:** ch05.it01 (Browser Artifacts in SQLite).

## Chapter 4 Synthesis: Windows User-Activity Artifacts

This chapter builds one chain: trust the hive, then place a device, then tie it to files and folders, then show what ran. Each artifact witnesses only its own trigger, so every conclusion has to say what it supports and what it leaves **unsupported**.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  H["Unit 1 - Hive on disk: key = one timestamp, value = none. Dirty = seq1 not equal seq2, so replay logs on a copy first"]
  D["Unit 2 - Device evidence: USBSTOR (model + serial), setupapi (install time, local text), MountedDevices (letter, latest only)"]
  L["Drive letter = the bridge between device evidence and file evidence"]
  S["Unit 3 - Shell interaction: LNK, Jump List, ShellBag. Volume serial is not the USBSTOR serial"]
  E["Unit 4 - Execution: Prefetch, ShimCache, Amcache. Each witnesses only its trigger"]
  T["Three clocks: FILETIME UTC, local text, none. Convert before comparing"]
  C["Claim ladder: connected, then opened or browsed, then executed, then copied or read (unsupported without other evidence)"]
  G["Absence is scoped: unsupported, not refuted, until files, hives, settings and dates are named"]
  N["Next: ch05.it01 Browser Artifacts in SQLite"]

  H -->|"trustworthy hives feed"| D
  H -->|"NTUSER.DAT and UsrClass.dat hold ShellBags"| S
  H -->|"SYSTEM hive holds ShimCache, flushed at shutdown"| E
  D -->|"letter assignment"| L
  L -->|"ties LNK drive letter and type to a device"| S
  S -->|"a viewer or tool launch corroborates"| E
  T -.-> D
  T -.-> S
  T -.-> E
  D --> C
  S --> C
  E --> C
  C -->|"gaps in the ladder"| G
  G -->|"search scope plus next artifact source"| N
```

### Side-by-Side Discrimination Table

**Artifact-level contrast**

| Artifact | Answers | Clock | Does NOT show | If absent or odd |
| --- | --- | --- | --- | --- |
| Registry key time | A change happened under this key by then | FILETIME UTC | Which value changed, or who did it | A later rewrite moves it forward. It is a bound, not a date for each value. |
| Registry value | Stored data (serial, path, order) | None | When it was written | A dirty hive may show a stale tree. Replay first. |
| USBSTOR | Device model and serial (or a Windows-made ID) | Key time, UTC | Copying, or which files | A Windows-generated ID is not a hardware serial. |
| MountedDevices | Letter-to-device mapping | None | When the letter was assigned, or earlier letters | Keeps only the latest assignment. |
| setupapi log | First install time of the device | Local text | Later connections | Absence only covers the log files you searched. |
| LNK | Shell opened a target via a shortcut. Embeds path, volume type and serial, size, times | UTC, with a FAT local-time target stamp | Content was read or copied | Survives deletion of the target or removal of the device. A missing LNK is a scoped result. |
| Jump List | Per-application recent items, with a `DestList` index | Per entry | Same limit as LNK | Scoped by application, user and date. |
| ShellBag | A folder was browsed | Key time, UTC | Which files were opened | Scoped by which hive (`UsrClass.dat`, `NTUSER.DAT`) you read. |
| Prefetch | Launch count and last launch (Win7: one time) | Embedded time plus `.pf` file times | That a missing `.pf` means no run | `EnablePrefetcher` of 0 or 2, a full cap (128 on Win7), eviction or deletion all make absence unsupported. |
| ShimCache | Path plus the file's own mtime | The mtime, not the run time | Execution | In RAM until flushed at shutdown, so a crash may lose recent entries. |
| Amcache | Presence or inventory | Varies | Execution | On Win7 it exists only if patched. Absence there is meaningless. |

**Confusable pairs: when to use A vs B**

| Pair | Use A when | Use B when | Failure mode |
| --- | --- | --- | --- |
| USBSTOR serial vs volume serial | You identify the hardware | You match an LNK's volume (4 bytes, set at format) | Treating them as the same value. A mismatch can mean a different device or a reformat. Record it. |
| Key time vs setupapi section start | You need a bound on registry change | You need a first-install anchor | Reading a rewritten key time as first connection. |
| LNK vs ShellBag | You need a specific file | You need a browsed folder | Reading a ShellBag as a file open. |
| Prefetch vs ShimCache | You need launch count or last launch | You need path and file mtime | Reading the ShimCache time as when it ran. |
| Unsupported vs refuted | The check was limited (off, capped, dirty, unflushed) | The check was complete and covered the scope | Writing "never happened" from a limited check. |
| Replay vs raw read | The header is dirty | The header is clean (seq1 = seq2) | Reading the lagging primary file and getting a stale tree. |
| Local vs UTC | Reading setupapi or a FAT target time | Reading FILETIME | Calling an expected offset "tampering". |

### Interleaved Practice Set

> [!question]  
> **Problem 1 (time and trust).** You pull a `SYSTEM` hive and see a USBSTOR key last-written at 06:40 UTC. The setupapi log has a section for the same device starting at 14:35 local time. The machine is set to UTC+8. The hive header shows seq1 ≠ seq2.  
> (a) What must you do before relying on the hive? (b) Which time do you report as first install, and why? (c) Does the 06:40 key time tell you which value changed?

> [!check]- Answer & Why  
> (a) The header is dirty, so the primary file lags the write-ahead log. Replay the logs on a copy and read the result, not the raw file. *(it01)*  
> (b) Convert 14:35 local at UTC+8 to 06:35 UTC. The setupapi section start is your first-install anchor because later rewrites move key stamps forward but not the log's section start. *(it02)*  
> (c) No. A key has one timestamp and values have none, so 06:40 only bounds a change under that key. Here it is not earlier than the log, which is consistent. Two different files, key time and log time zone, agree, and that agreement is the evidence. The five-minute gap fits a later rewrite, but the key time alone cannot prove which. *(it01, it02)*

> [!question]  
> **Problem 2 (bridging evidence).** A Recent LNK points to `E:\Q3_payroll.xlsx`. It records a removable drive type and volume serial `A1B2-C3D4`, and the target's mtime reads 07:20 UTC. A directory listing of the FAT-formatted stick shows that file at 15:20. USBSTOR lists two devices. MountedDevices maps `E:` to one of them today.  
> (a) Is the 8-hour gap tampering? (b) Can you name the device from the volume serial in the LNK? (c) How far does the MountedDevices mapping get you? (d) What may you claim about the file?

> [!check]- Answer & Why  
> (a) No. FAT stores local time and the LNK stores UTC, so an offset matching the machine's UTC+8 is expected, not tampering. *(it03)*  
> (b) Not directly. The volume serial is set at format and is a different value from the USBSTOR hardware serial. The bridges are the drive letter and reading the stick's boot sector. A mismatch could mean a different device or a reformat, so record it without over-interpreting. *(it03)*  
> (c) Only partly. MountedDevices keeps just the latest letter assignment, so `E:` today may not be `E:` when the LNK was written. It is a lead, not proof. *(it02)*  
> (d) The Shell opened that file through a shortcut, and the removable drive type makes USBSTOR the right corroboration. LNK does not prove the content was read or copied, so exfiltration stays **unsupported**. *(it03)*

> [!question]  
> **Problem 3 (absence).** On a Win7 machine you find no `.pf` file for `tool.exe`. The Prefetch folder holds 128 files. The ShimCache lists `tool.exe` with a file mtime of last March. Amcache has no entry. A colleague writes "tool.exe never ran."  
> What can you actually say, and what would you check next?

> [!check]- Answer & Why  
> The statement is **unsupported**, not refuted, for four reasons:
>
> - **Prefetch cap:** a full 128-file cap means eviction could have removed the `.pf`. Check `EnablePrefetcher` too, since 0 or 2 also explains a missing file.
> - **ShimCache:** it records a compatibility check, possibly from an Explorer view. The time shown is the file's mtime, not a run time. It is not proof of execution either way.
> - **Amcache:** on Win7 it exists only if patched, so its absence says nothing.
> - **Dirty hive:** if the `SYSTEM` hive is dirty, replay the logs or flag the result as possibly stale.
>
> A defensible note scopes the absence: "no `.pf` in this folder, at this cap, with this setting." *(it04, it01)*

> [!question]  
> **Problem 4 (crash and contradiction).** A user pulled the power at 10:00. Prefetch shows `tool.exe` launched once at 09:50. The ShimCache in the `SYSTEM` hive has no `tool.exe` entry. An analyst concludes the Prefetch time is fake.  
> Is it? What explains the gap, and what would make you distrust the Prefetch time?

> [!check]- Answer & Why  
> Not necessarily. After a launch the prefetcher watches for about ten seconds and then writes the `.pf`, so it was on disk long before 10:00. ShimCache entries live in RAM and are flushed to the hive at shutdown, so with no clean shutdown it may lack recent entries. Its absence is unsupported, not refuted. Distrust the Prefetch time if the embedded last-run, the `.pf` creation time and the $SI/$FN timestamps disagree with each other. Also check whether the `SYSTEM` hive is dirty before reading it at all. *(it04, it01)*

### Novel Transfer Challenge

> [!question]  
> A manager says an employee copied design files to a USB stick. You find:
>
> - A Recent LNK for `D:\design_v7.dwg`. Its drive type is CD-ROM and its volume serial matches no known device.
> - ShellBags show the user browsed `D:\` in `UsrClass.dat`.
> - Prefetch shows a CAD viewer launched twice, last at 16:10.
> - The `SYSTEM` hive is dirty, and USBSTOR shows no device in the unreplayed copy.
>
> Which statements can you support, which are unsupported, and what would you do next?

> [!check]- Answer & Why  
> **Supported:**
>
> - The Shell interacted with `design_v7.dwg` on a volume the LNK typed as CD-ROM.
> - The folder `D:\` was browsed.
> - The CAD viewer launched twice, last at 16:10. This corroborates but does not prove that this viewer opened this file.
>
> **Unsupported:**
>
> - That a USB stick was used for this file. The LNK's drive type points to an optical volume, and USBSTOR would not record a CD-ROM anyway. The empty USBSTOR also comes from a dirty hive, so it is neither a refutation nor a confirmation. A different USB device could still exist elsewhere.
> - That the file was read, copied or exfiltrated. None of LNK, ShellBag or Prefetch shows content access or copying. Optical media and remote shares need their own evidence.
>
> **Next steps:**
>
> 1. Replay the `SYSTEM` hive logs on a copy and recheck USBSTOR, setupapi and ShimCache. Scope any remaining absence to the files and hives you searched.
> 2. Record the volume serial mismatch and check it against the disc if you have it. If the serial matches no known device after 10 minutes, stop and re-triage instead of forcing a match.
> 3. Convert all clocks to UTC (setupapi local text, FAT-style times, FILETIME) and build a single timeline.
> 4. Look at other evidence for any claim about copying, and carry the open question into ch05.it01 (browser artifacts).
>
> *(it01 replay and trust, it02 USBSTOR scope, it03 drive-type routing and boundaries, it04 trigger-only execution)*


# Exfiltration Channels on Disk

## Browser Artifacts in SQLite, Including WAL and Freelist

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

## Email and Cloud-Sync Client Artifacts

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

## Event Logs and the USN Change Journal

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
awk -F'\t' '$2>="<window-start-UTC>" && $2<="<window-end-UTC>"' usn.tsv | grep FILE_CREATE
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

## Anti-Forensics Residue and Coverage Windows

## Anti-Forensics Residue and Coverage Windows

### Advance Organizer

**Where you are.** Chapter 5 (Exfiltration Channels on Disk), Unit 22. Earlier units gave you the pieces. Event logs and the USN change journal recorded *what happened and when* on an NTFS volume (ch05.it03). Prefetch and ShimCache showed *which programs ran* (ch04.it04). Disagreement between `$STANDARD_INFORMATION` and `$FILE_NAME` timestamps exposed tampered times (ch03.it03).

**The problem.** The question is "what did the user exfiltrate, and when?" Then you find that someone cleared logs or ran a *wiper*, a program that overwrites a file's contents before deleting it. Two bad reactions are common:

1. "Everything is gone, so I can't say anything."
2. "Everything is gone, so the user was hiding something."

Both are wrong. This unit teaches the correct sequence: **search for residue first**, then **state the window where your evidence exists** and where it cannot speak.

**Three new ideas** (pre-trained here, used below):

- **Log-clear marker and wiper trace.** A *clear* empties an event log. Windows usually writes one record announcing it, and that record is the *marker*. A wiper leaves *traces*: its own execution record, renamed or deleted file entries, and settings it saved.
- **What survives wiping.** Wiping targets one artifact at a time. Prefetch, the USN journal, and the registry are written by other parts of Windows, so a wipe aimed at files or logs usually misses them.
- **Coverage window statement.** One sentence per evidence source: the time span it can speak about, the event types it would have recorded, and the known holes inside it.

> [!info] Environment, artifact, timebox  
> **Base image:** Kali rolling. **Packages:** `ewf-tools`, `sleuthkit`, `libscca-utils`, `libevtx-utils`, `reglookup`. After installing, record versions with `dpkg -s ewf-tools sleuthkit libscca-utils libevtx-utils reglookup | grep -E '^(Package|Version)'`.  
> **Artifact:** the NIST CFReDS *Data Leakage Case* PC image (retired, publicly archived at cfreds-archive.nist.gov; verify against the published hash).  
> **Timebox:** 75 minutes for a novice. **Stop and re-triage if** Prefetch, USN, and registry searches have all returned nothing by minute 45: record the window as *uncovered* and move on.  
> **Provenance:** command blocks below give the exact commands and the *shape* of the output. Values come from your own run, so record them. If your output differs from the stated shape, your output wins and my description is what needs correcting.

### Entry Prediction

> [!question] Entry Prediction  
> You open `Security.evtx` from a Windows PC. Its very first record is a "log was cleared" event stamped at time $T$. Before touching any other artifact, predict: (a) can this file tell you anything about what happened *before* $T$? (b) Name two *other* artifacts, not event logs, that could still hold evidence from before $T$. (c) Does the clear prove the user was hiding exfiltration?

> [!check]- Answer & Why  
> (a) No. A clear removes the earlier records from that file, so the file's own window starts at $T$. (b) Any two of: Prefetch files, the USN change journal, registry keys such as USBSTOR, deleted-but-present MFT entries. They are written by different Windows components and a log clear does not touch them. (c) No. A clear proves a clear happened. Who did it, and why, are separate claims that need their own artifacts. The rest of the unit builds the procedure for checking.

### Concrete-to-Abstract Model

**Concrete case.** The case documentation's scenario timeline says that on its final day the suspect searched for anti-forensic tools, installed Eraser and CCleaner, then ran Eraser to wipe a Desktop\temp directory of practice files (one executable, eight images). That timeline is the *answer key*. Use it only to grade a claim after you have committed to it. Its clock times are the scenario's own and are not guaranteed to be UTC. Read the timezone from the SYSTEM hive before comparing them with EVTX or Prefetch times, which are UTC. [scribd](https://www.scribd.com/document/518447859/leakage-answers)

**Structure.** Each artifact is a lane on a time axis. A wipe or clear is a vertical cut. Each lane has a different relationship to the cut.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 660 270" role="img" aria-labelledby="t1" font-family="sans-serif" font-size="12">  
<title id="t1">Coverage lanes per artifact around a wipe event W (svg_diagram) — schematic, not CFReDS data</title>  
<rect x="190" y="30" width="150" height="190" fill="none" stroke="currentColor" stroke-dasharray="4 3" />  
<text x="195" y="44" fill="currentColor">E: window you are asked about</text>  
<line x1="340" y1="30" x2="340" y2="225" stroke="currentColor" stroke-width="2" />  
<text x="344" y="44" fill="currentColor">W: clear / wipe</text>  
<text x="10" y="82" fill="currentColor">Security.evtx</text>  
<rect x="340" y="68" width="300" height="20" fill="currentColor" fill-opacity="0.25" stroke="currentColor" />  
<text x="345" y="102" fill="currentColor" font-size="11">starts at the clear marker; silent over E</text>  
<text x="10" y="132" fill="currentColor">USN journal</text>  
<rect x="205" y="118" width="435" height="20" fill="currentColor" fill-opacity="0.25" stroke="currentColor" />  
<text x="210" y="152" fill="currentColor" font-size="11">oldest surviving record sets the left edge; covers E here</text>  
<text x="10" y="182" fill="currentColor">Prefetch (.pf)</text>  
<circle cx="430" cy="178" r="5" fill="currentColor" /><circle cx="520" cy="178" r="5" fill="currentColor" />  
<text x="400" y="198" fill="currentColor" font-size="11">wiper's own run times, after W</text>  
<text x="10" y="232" fill="currentColor">Registry key</text>  
<circle cx="470" cy="228" r="5" fill="currentColor" />  
<text x="380" y="250" fill="currentColor" font-size="11">last-write time of wiper's key</text>  
<line x1="150" y1="262" x2="650" y2="262" stroke="currentColor" /><text x="620" y="258" fill="currentColor">time →</text>  
</svg>

**Invariant.** *A source can support "X did not happen" only inside the interval where it would have recorded X.* Outside that interval the status is **unsupported**, not "false".

### Worked → Faded Practice + Misconception Repair

#### Worked example: the clear marker and the wiper's own trace

**Claim to test (one sentence):** "Eraser ran on this PC, and the Security log cannot speak about events before time $T$."

**Step 1: attach read-only and verify.** *Decision:* use `ewfmount`, which exposes an E01 as a read-only raw device, so nothing can write to evidence. *Rejected:* a normal mount, because it risks timestamp and journal writes.

```bash
# Base: Kali rolling; ewf-tools, sleuthkit (versions: record yours)
sudo mkdir -p /mnt/ewf
sudo ewfmount cfreds_2015_data_leakage_pc.E01 /mnt/ewf   # first segment; the rest are found automatically
ewfverify cfreds_2015_data_leakage_pc.E01                # compare reported hash to NIST's published hash
IMG=/mnt/ewf/ewf1
mmls "$IMG"
```

*Observed (you record):* `ewfverify` ends with a success line and a hash. `mmls` prints a partition table. Set `OFF` to the **Start** sector of the large NTFS partition.

**Step 2: cheapest discriminating artifact first, Prefetch names.** *Why:* one listing command answers "did a wiper ever run?" with no parsing. *Rejected:* building a full timeline first (large event volume, and it answers a broader question) and carving the log (answers a different question).

```bash
OFF=<start sector from mmls>
fls -r -p -o "$OFF" "$IMG" | grep -i '\.pf$'
```

*Observed shape:* lines like `r/r <MFT>-128-<id>: Windows/Prefetch/<NAME>.EXE-<8 hex>.pf`. Look for `ERASER`, `CCLEANER`, and any other wiper names. Then parse one:

```bash
icat -o "$OFF" "$IMG" <MFT>-128-<id> > eraser.pf
sccainfo eraser.pf     # libscca-utils; reports executable name, run count, last run time(s)
```

*Observed shape:* executable name, a run count, and at least one last-run time (UTC).

**Step 3: read the clear marker and measure the log's own window.** *Why:* the first record of a cleared Security log is the clear event itself. Event 1102 is logged in the Security log, and event 104 goes in the System log when other logs are cleared. Both name the account that cleared.

```bash
fls -r -p -o "$OFF" "$IMG" | grep -i 'winevt/Logs/Security.evtx'
icat -o "$OFF" "$IMG" <MFT>-128-<id> > Security.evtx
evtxexport -f xml Security.evtx > sec.xml
grep -oE 'SystemTime="[^"]*"' sec.xml | sort | sed -n '1p;$p'     # earliest and latest record
grep -cE '<EventID[^>]*>1102<' sec.xml                             # count of clear markers
```

*Observed (you record):* two timestamps (the file's coverage window) and a count. If `grep` finds nothing, run `evtxexport Security.evtx | head -40` to see the actual field format and adjust the patterns. That is the runnable check.

**Step 4: write the claim, its support, and its falsifier.**

| Part | Content |
| --- | --- |
| Claim | Eraser executed at least once, last at $T_p$ (UTC). |
| Supports | The `.pf` file's run count and last-run time. |
| Falsifies | USN records for that `.pf` file, if the journal covers $T_p$, showing no write activity near $T_p$. |
| Status | *observed* for "ran". *Unsupported* for "what it wiped" until a task or configuration artifact or USN renames name targets. |

> [!warning] Failed path: "logs cleared, so the user hid the exfiltration"  
> **Hypothesis H0:** a clear marker exists, so the user cleared the log to hide exfiltration. **Evidence that kills it:** (1) the marker's account and logon session are a system or service account, not the suspect's session. (2) Clears recur at regular intervals, which suggests a scheduled archive-and-clear job. (3) The marker's time precedes the first exfiltration artifact, so it cannot have hidden what had not yet happened. (4) Archive files (`Archive-Security-*.evtx`) exist beside the live log and still cover the window. Check all four before writing a motive. Without them, the supportable sentence is only "the Security log was cleared at $T$ by account $A$".

> [!question] Faded step: USN journal  
> You must decide whether the USN journal covers the exfiltration window. The journal is circular, so old records are overwritten. Fill the blanks: (1) which USN record bounds the left edge of the window? (2) How do you triage cheaply for wiper-style renames before running a full parser?
>
> 
>
```bash
# Base: Kali rolling; sleuthkit, binutils (strings)
fls -r -p -o "$OFF" "$IMG" | grep -F 'UsnJrnl'
istat -o "$OFF" "$IMG" <MFT>-128-<id>        # check size first: the sparse zero prefix is normal
icat  -o "$OFF" "$IMG" <MFT>-128-<id> > usnj.bin
strings -el -n 6 usnj.bin | grep -iE '<name hints>'    # UTF-16LE file names
```
>
> Full parse with flags and timestamps: `MFTECmd` (free, needs a .NET runtime; not an apt package). Label your own run accordingly.

> [!check]- Answer & Why  
> (1) The **oldest surviving USN record** sets the left edge: the journal wraps, so nothing before it can be claimed. (2) `strings -el` pulls UTF-16 names, so you can ask "do the target names or wiper-style renamed names appear?" in seconds. It loses reason flags and times, so it is triage only. Wiping shows up as `RENAME_OLD_NAME` (0x1000), `RENAME_NEW_NAME` (0x2000), `DATA_OVERWRITE` (0x1), and `FILE_DELETE` (0x200) reasons on the same file reference. Run the parser to get them. If the journal's oldest record is later than the exfiltration window, record that window as **uncovered by USN**.

**Lab extension (15 minutes).** Two more residue searches. Extract the user's `NTUSER.DAT` with `fls -r -p ... | grep -i 'NTUSER.DAT$'` and `icat`, then run `reglookup -H -p /Software NTUSER.DAT | grep -iE 'eraser|ccleaner|piriform'`. The last column is the key's last-write time. Then list deleted MFT entries under the wiped folder with `fls -r -d -p -o ''$OFF" "$IMG" | grep -i 'temp'`. Record the names you see, and whether they look renamed.

#### Misconception repair

| Misconception | Refutation |
| --- | --- |
| "Cleared logs mean nothing else survives." | A clear acts on one file. Prefetch, USN, and registry are written by separate components. Steps 2 and 3 found a wiper's run record without needing any event log. Deleting residue also creates residue: an NTFS delete produces its own USN record. |
| "Missing evidence is evidence of intent." | Absence shows only that something was *not recorded*, for a reason you have not yet ruled out (rotation, journal wrap, audit settings, a disabled Prefetch). Intent needs an affirmative artifact, such as a saved task naming specific targets, and is still an *inference*. |

### Exit Check (Production & Transfer)

> [!question] Exit check 1: causal explanation  
> In two or three sentences, explain why a log clear and a wiper run leave *different* residue, and why the USN journal can cover a window the Security log cannot.

> [!check]- Answer & Why  
> The two actions act on different objects. A clear removes records from one event-log file, and Windows writes a marker as the new file's first record. A wiper acts on files, and the file system and OS record that activity elsewhere: the USN journal logs renames and deletes, Prefetch logs the program's run, and the registry logs its settings. The journal's window depends on its own wrap point, not on the log's clear time. So it can extend earlier than the clear.

> [!question] Exit check 2: transfer  
> On the CFReDS PC you find `ERASER` Prefetch entries but **no** 1102 or 104 events in any log. The USN journal's oldest record is *after* the exfiltration day. Write the coverage window statement for the question "was the secret file copied to USB on the exfiltration day?", and give a status for each of: (i) Eraser ran, (ii) logs were not cleared, (iii) the user wiped evidence of the copy, (iv) the user intended to hide the copy.

> [!check]- Answer & Why  
> **Statement:** the USN journal cannot speak about the exfiltration day (its oldest record is later), and the event logs contain no clear marker, so their silence on that day reflects what the audit settings recorded, not a clear. USB evidence must come from registry and log artifacts outside both windows (USBSTOR, MountedDevices, `setupapi.dev.log`, LNK, ShellBags). **Statuses:** (i) *observed* (Prefetch). (ii) *observed, scoped*: no marker in the logs searched; state the search scope. (iii) *unsupported*: Eraser ran, but no artifact links its targets to the copied files, and the USN window does not cover it. (iv) *unsupported*: intent is never read from a tool run or from missing data.

### Retention Anchors

**Core primitives**

- **Clear marker:** 1102 (Security log) or 104 (System log, for other logs); the clearing account is recorded.
- **Wiper trace:** Prefetch `.pf`, USN rename/delete records, deleted MFT entries, registry key and last-write time, the tool's saved configuration.
- **Coverage window statement:** source, span, event types it would record, known holes, and what its silence means.

**Causal edges**

- A clear acts on one log file, so artifacts from other components survive it.
- Wiping a file creates rename, overwrite, and delete records in the journal and MFT.
- Deleting residue creates new residue (USN delete).
- The journal's oldest record, and the first record of a log, set the left edge of each window.

**Boundary conditions**

- Prefetch can be disabled, so its absence is a scoped absence (record why you believe Prefetch was or was not enabled).
- The USN window can be shorter than the logs' window; check both.
- A dirty hive needs its transaction log replayed before you trust a registry absence.
- If no residue exists after a timeboxed search, the window is **uncovered**, and uncovered is a finding.

## Chapter 5 Synthesis: Exfiltration Channels on Disk

This chapter has one rule underneath it. **Every artifact speaks about one narrow thing, inside a window you must be able to state.** Browser history speaks about page loads. Email and sync clients speak about local submission and local copies. The USN journal and event logs speak about changes on one volume and one audit policy. Anti-forensics residue and coverage windows tell you where those voices go silent. The practice below makes you switch between these on purpose, because real cases never arrive sorted by unit.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    Q["Question: did data leave, and by what channel?"]

    subgraph U1["ch05.it01 Browser SQLite"]
        B1["Commit to WAL frame"] --> B2["Checkpoint to main file"]
        B3["DELETE releases cell or page"] --> B4["Freelist may keep old bytes"]
        B5["urls and visits: page LOADED"]
    end

    subgraph U2["ch05.it02 Email and Cloud-Sync"]
        E1["Send writes local copy: Sent Items = SUBMISSION"]
        E2["Copy into sync folder: local_entry created"]
        E3["Upload is a LATER separate record: mapping to cloud_entry"]
    end

    subgraph U3["ch05.it03 USN journal and EVTX"]
        J1["USN record: file identity, UTC, reason bitmask"]
        J2["Journal is bounded: oldest record = left edge"]
        J3["Audit policy off = no event written"]
    end

    subgraph U4["ch05.it04 Anti-forensics and coverage"]
        A1["Clear marker 1102 or 104: acts on ONE log"]
        A2["Wiper leaves rename, overwrite, delete records, Prefetch, registry"]
        A3["Coverage window: source, span, event types, holes"]
    end

    Q --> B5
    Q --> E1
    Q --> E2
    Q --> J1

    B5 -. "page load is not a file send" .-> L
    E1 -. "submission is not delivery" .-> L
    E2 -. "local copy is not upload" .-> L
    J1 -. "same-volume changes only, no reads, no removable-media copy record" .-> L

    A1 -->|"other components survive"| A2
    A2 -->|"deleting residue makes new residue"| J1
    J2 --> A3
    J3 --> A3
    B4 --> A3
    A3 -->|"no residue after timeboxed search"| UNC["Window is UNCOVERED: a finding"]

    L["Claim-support-falsifier ledger (ch00.it04)"]
    A3 --> L
    L --> S["Status: observed, inferred, or unsupported, with search scope"]
    UNC --> S
```

### Side-by-Side Discrimination Table

| Confusable pair | Use A when... | Use B when... | Failure mode if you mix them up |
| --- | --- | --- | --- |
| **Page loaded** (browser `visits`) vs **file sent** | You can show a URL was loaded and when | You have a transfer artifact (client record, upload evidence, log) | Writing "user uploaded X" from history alone. History never proves a send, so this is a claim without support |
| **WAL** vs **freelist** | You want the newest committed changes not yet merged into the main file | You want released pages that may still hold old bytes | Copying only the db file misses WAL frames. Searching only live rows misses freelist remnants |
| **Sent Items** (submission) vs **delivery** | The PST shows a message was handed off from this client | You have evidence from outside the client (server or recipient side) | Reporting "recipient received it" from a local folder |
| **`local_entry`** vs **`cloud_entry`** (via `mapping`) | A file was copied into the sync folder and a local record exists | The chain reaches a `cloud_entry`, and the file MD5 matches the checksum column | Reporting a sync-folder copy as an upload. Upload is a later, separately recorded step |
| **Absent row** vs **absent action** | You can name the sidecars, free space, and browsers/clients searched | Never, without that scope | "No row, so it never happened." A deletion or sync can remove rows, so the absence only describes your search |
| **Missing EVTX event** vs **action did not occur** | You know the audit policy was on for that event ID | Policy was off or unknown | A missing event may describe the policy, not the user's action |
| **Log clear marker 1102** vs **104** | Security log was cleared | A log other than Security was cleared (System log carries 104) | Searching the wrong log for the marker. Either way the clearing account is recorded |
| **USN record** vs **EVTX event** | You need file identity, parent, UTC time, and a reason bitmask for a change on this volume | You need an audited, numbered event (policy permitting) | Expecting reads or removable-media copies in the journal. It records neither |
| **Sequence match** vs **sequence mismatch** | MFT entry and sequence both match | Sequence differs from the file you are tracking | The slot was reused, so the record belongs to a different file |
| **Unsupported** vs **uncovered** | A claim has no artifact backing it inside a covered window | No residue exists after a timeboxed search and the window itself has holes | Treating "we found nothing" as "nothing happened" instead of writing "uncovered" as a finding |
| **Chrome time** vs **Firefox time** | WebKit microseconds since 1601: divide by 1,000,000, subtract 11644473600 | Unix microseconds | Wrong epoch produces impossible dates (e.g. 2384), which means stop and re-triage |

### Interleaved Practice Set

> [!question]  
> **Problem 1: The tidy copy.** A teammate hands you a Chrome `History` file copied off a suspect laptop. The profile directory also held a `-wal` file, but it was not copied. The teammate reports: "No visit to any webmail or file-sharing site. The user never used one." Another teammate opens the copy directly in a SQLite tool to check. List every problem with this workflow, and rewrite the absence statement so it is defensible.

> [!check]- Answer & Why  
> **Problems:**
>
> 1. **Missing sidecar.** The `-wal` holds the newest committed changes not yet merged into the main file. A db-only copy misses un-merged frames, so recent visits may be invisible.
> 2. **No hash first.** Opening a copy that has a WAL can change it, so the evidence should have been hashed first and the work done on a copy.
> 3. **Unlisted profile directory.** 2015-era Chrome may use `History-journal` instead of `-wal` [Inference], so list the whole profile directory before deciding which sidecars exist.
> 4. **Unscoped absence.** Free space (freelist) was not searched, and other browsers were not covered.
> 5. **Wrong claim type even if a visit were found.** History proves a page loaded, never that a file was sent.
>
> **Defensible rewrite:** "In the live rows of the Chrome `History` database plus its `-wal` sidecar (hash recorded before work), and after searching freelist pages, no visit to a webmail or file-sharing URL was found. Other browsers and profiles were not examined. Status: unsupported (searched, with scope), not 'did not happen'."

> [!question]  
> **Problem 2: The impossible date.** A Chrome `visits` value reads `13300000000000000`. Your tool treated it as Unix seconds-style time after dividing by 1,000,000 and printed a date in the 24th century (about 2391). Meanwhile the USN journal, in UTC, shows a related file was renamed on 2022-06-18. (a) What went wrong? (b) What is the correct conversion, and what UTC time results? (c) Does the matching date prove the file in that rename was sent anywhere?

> [!check]- Answer & Why  
> **(a)** Wrong epoch. Chrome time is WebKit microseconds since 1601, not Unix. An impossible date is the signal to stop and re-triage the epoch rather than "explain" it.
>
> **(b)** Divide by 1,000,000: 13,300,000,000 seconds. Subtract 11,644,473,600: 1,655,526,400 Unix seconds. That is 2022-06-18 04:26:40 UTC [Verified by arithmetic from the stated formula]. This lines up with the journal's UTC date, which is why you should still record the measured offset and error bound if anyone tells the story in local time.
>
> **(c)** No. History proves a page loaded, and the journal records changes on its own volume, never reads or transfers. Two artifacts agreeing on a date makes a *timeline*, not a *transfer*. The ledger status for "file was sent" stays inferred at best until a transfer artifact is found.

> [!question]  
> **Problem 3: Copied but was it uploaded?** In a cloud-sync client database, you find a `local_entry` for `Q3_payroll.xlsx`, created when the file was copied into the sync folder. There is no `mapping` row and no `cloud_entry`. The USN journal's first record is dated *after* the copy. A manager says: "So it was never uploaded, and we can't say when it was copied." Evaluate this and write the ledger rows.

> [!check]- Answer & Why  
> **Evaluation:** The manager is half right and half over-reaching.
>
> - `local_entry` shows a local record from copying into the sync folder. Upload is a later, separately recorded step, so no `cloud_entry` means the *client* shows no completed upload. Client rows never prove server state, and a deletion or sync could have removed rows, so even this is scoped.
> - The journal's first record sets the left edge of what it can speak about. The copy predates that edge, so the journal is silent about the copy. The client's `local_entry` timestamp is the only support for "when."
>
> **Ledger rows:**
>
| Claim | Supporting artifact | Falsifying artifact | Status | Search scope |
| --- | --- | --- | --- | --- |
| The file was copied into the sync folder | `local_entry` row | Evidence the row was created by some other process | Observed (client record) | Sync client DB with sidecars |
| The file was uploaded to the cloud | None found | A `mapping`/`cloud_entry` chain with MD5 matching the checksum column | Unsupported (not shown in this DB) | Same DB; server not examined |
| When the copy happened, per the journal | None possible | n/a | Uncovered: journal window starts after the event | USN `$UsnJrnl:$J`, first record dated after copy |

> [!question]  
> **Problem 4: "The logs were wiped, so there is nothing."** A Windows 7 image shows Security event 1102 on Tuesday, recorded with the clearing account. The user's lawyer argues that clearing the logs destroyed all evidence of exfiltration. You also find a Prefetch `.pf` file for a disk-wiping tool, and the USN journal's first record is the Monday before. (a) Why is the lawyer's claim too broad? (b) What would you search next? (c) What would make you declare a window uncovered?

> [!check]- Answer & Why  
> **(a)** A clear acts on one log file. Artifacts from other components (USN journal, Prefetch, registry, MFT, browser and client databases) survive it. Also, the 1102 marker itself is evidence, and it names the account that cleared the log.
>
> **(b)** Look for the wiper's footprint: USN rename, overwrite, and delete records for the targeted files, deleted MFT entries, the tool's registry key and last-write time (replay the transaction log first if the hive is dirty), and its saved configuration. Remember that deleting residue creates new residue. Windows 7 writes V2 USN records, so confirm the major version is 2 before trusting your decoder.
>
> **(c)** If, after a timeboxed search, no residue exists and the covering sources have holes (journal left edge, Prefetch possibly disabled, audit policy unknown), the window is **uncovered**, and you report that as a finding. Do not report it as "nothing happened."

### Novel Transfer Challenge

> [!question]  
> **Unfamiliar channel: a desktop chat client.** You receive a Windows 7 image. The employee installed a chat app, "Pigeon," that you have never analyzed. The case question: *"Did the employee send the customer list `clients.zip` to an outside contact on or about the 14th?"*
>
> What you find:
>
> - Pigeon stores messages in a SQLite database. Its profile directory contains the database and a `-wal` file.
> - A message row, dated the 14th, references an attachment named `clients.zip`. The message has a "sent" flag but no "delivered" or "read" column.
> - The USN journal contains an OLD/NEW rename pair, `clients.zip` → `x.dat`, on the 15th. The journal's first record is dated the 13th.
> - The Security log was cleared on the 16th (event 1102).
> - Windows Prefetch has no entry for Pigeon's executable, but you cannot tell whether Prefetch was enabled.
> - The scenario script given to you for the exercise says "the employee sent the file."
>
> Describe your analysis plan, then write the ledger rows (claim, support, falsifier, status, scope) and a coverage window statement for the USN journal.

> [!check]- Answer & Why  
> **Plan, applying each unit's rule to an unknown app:**
>
> 1. **Preserve first** (ch05.it01): hash the database and `-wal`, then work on a copy that includes the sidecar. List the whole profile directory before deciding which sidecars exist. Check the app's timestamp epoch with a known row before trusting any date (an impossible year means re-triage). Search freelist pages for remnants. The app's `secure_delete` behavior is not stored in the database file [Inference], so absence of remnants proves little.
> 2. **Classify what the message row can say** (ch05.it02): a "sent" flag is the same kind of claim as Sent Items, which is *submission*, not delivery. Without a delivery or server-side artifact, "the contact received it" is unsupported.
> 3. **Match the file to the attachment** (ch05.it02): compare the attachment's hash (MD5 or whatever checksum the app stores) against the file's hash. The filename alone does not tie the message to this file.
> 4. **Use the journal for local file history** (ch05.it03): the rename `clients.zip` → `x.dat` on the 15th is a *local change* and tells you the file existed and was renamed. It does not record reads or transfers. Check the sequence number so you know the record belongs to *this* file and not a reused slot. The first record is the 13th, so the journal can speak about the 14th and 15th, and the event is inside its window.
> 5. **Treat the clear and the missing Prefetch as coverage questions** (ch05.it04): the 1102 on the 16th is a marker (note the clearing account) that tells you Security-log events about the 14th are gone, but it does not touch the Pigeon database, the journal, or registry. Prefetch's absence is a *scoped* absence, so record why you believe it was or was not enabled. If you cannot determine it, say so. A rename to an innocuous extension after sending suggests concealment, but that is an inference about intent, not an observation. Label it [Inference].
> 6. **The scenario script is ground truth for the exercise, never evidence.** Do not cite it in the ledger as support.
>
> **Ledger rows:**
>
| Claim | Supporting artifact | Falsifying artifact | Status | Search scope |
| --- | --- | --- | --- | --- |
| A message referencing `clients.zip` was submitted via Pigeon on the 14th | Message row with sent flag, in db plus `-wal` | A different epoch or a draft-state row | Observed | Pigeon db with sidecar; freelist searched |
| The attachment is the same file as `clients.zip` on disk | Attachment hash equals file hash (if it matches) | Hash mismatch | Inferred until the hashes are compared, then observed | Same db; file on the image |
| The recipient received the file | None | Server or recipient-side records | Unsupported | Client rows never prove server state |
| `clients.zip` was renamed to `x.dat` on the 15th | USN OLD/NEW pair, UTC, matching MFT entry and sequence | Sequence mismatch | Observed | `$UsnJrnl:$J`, V2 records |
| The rename was an attempt to conceal | Timing after the send | Benign explanation (an admin tool, an automated rename) | Inferred [Inference] | Local volume only |
| Security log shows who sent the file | None | n/a | Unsupported (cleared by 1102) | Security log |
>
> **USN coverage window statement:** *Source:* `$UsnJrnl:$J` on the system volume, V2 records. *Span:* first record on the 13th through the end of the image. *Would record:* creates, renames, deletes, and overwrites with reason bits for files on this volume, in UTC. *Known holes:* it records no reads and no copies to removable media, it covers only this volume, and it says nothing before the 13th. *What its silence means:* absence of a record in the span means no logged change to that file on this volume, nothing about transfers or about events before the 13th.
>
> **Why this works:** no step needed to know Pigeon's internals. Each artifact was assigned the narrow thing it can speak about (submission, local change, policy-dependent events), each absence was scoped, and the conclusion the case question wants (that the recipient received the customer list) stays honestly **unsupported** rather than being filled in from the script.


# Linux and Server-Side Evidence

## Login Records: auth logs, journald, wtmp/btmp

## Login Records: auth logs, journald, wtmp/btmp

### Advance Organizer

**Where you are.** Chapter 6 moves from Windows evidence (registry, event logs, USN journal) to Linux servers. This unit covers the first question an investigator asks of a server: *who logged in, from where, and when?*

**Prerequisites, one sentence each:**

- *ext4 inodes and journal (ch02.it03):* deleting a file unlinks its name, and the old data may survive on disk. This matters because log rotation deletes old log files.
- *Hexdump and struct layout (CTF 01):* a binary record is bytes at fixed offsets, and you decode them by offset, width, and byte order.
- *Read-level Python:* you only need to read a 12-line script, not write one.

**New concepts (three):**

1. **Text log vs binary log.** A text log stores one event per line, so you can `grep` it. A binary log stores structured bytes that need a parser.
2. **The utmp record.** `wtmp` and `btmp` are arrays of identical 384-byte records.
3. **Rotation and retention.** Old logs are renamed and eventually deleted, so every log has a *coverage window*, the span of time it can actually speak about.

**Problem solved.** You must produce claims of the form "alice logged in at 09:14:02" and also say when silence in a log means "no login" versus "log not kept."

> [!warning] Provenance (read this first)  
> **Observed** items come from commands I ran in this session. The sandbox was **Ubuntu 24.04.5**, not Debian or Kali, with `util-linux 2.39.3` (`last`, `lastb`) and `python3 3.12.3`. Everything here is free software.
>
> - The worked-example files are **synthetic training files I built and executed**. They are not extracted from an archived image, because my sandbox has no network.
> - [Unverified] I did not run this on Debian stable. [Inference] The record layout should match, since it is defined by the C library on x86-64, but confirm with the size check below.
> - Real archived practice targets are listed at the end. [Unverified] I cannot confirm what login records each one retains.

> [!question] Entry Prediction  
> A server's `wtmp` begins on March 5. The only `auth.log` you have starts on March 7. You `grep` it for a March 5 login by `alice` and find nothing. Can you write "alice did not log in on March 5"? Commit to yes or no and give one reason.
>
> > [!check]- Answer & Why  
> > **No.** The file's first line is March 7, so it cannot speak about March 5 at all. Nothing matched because the file's coverage window starts after the event, not because the event didn't happen. You will see this exact failure reproduced below.

### Concrete-to-Abstract Model

**Concrete case.** Two kinds of evidence record the same SSH login, and they are written by different programs:

| Source | Form | Time stored as | Answers |
| --- | --- | --- | --- |
| `/var/log/auth.log` | text, one line per event | local time, no year, second resolution | what authentication happened |
| systemd journal (journald) | binary, read with `journalctl` | microsecond timestamp | same events plus metadata |
| `/var/log/wtmp` | binary array of records | epoch seconds (UTC) | who was logged in, when, from where |
| `/var/log/btmp` | binary, same layout as wtmp | epoch seconds | failed login attempts |

[Inference] Debian stable may ship no `auth.log` at all if rsyslog isn't installed, and rely on the journal instead. [Unverified] The journal may also live only in RAM unless a `/var/log/journal` directory exists, which would leave nothing on a disk image. Check each image rather than assuming.

**Representational step: one 384-byte record.** I verified these offsets by building a file with them and confirming that `last` decoded it correctly.

| Offset | Width | Field | Meaning |
| --- | --- | --- | --- |
| 0 | 2 | `ut_type` | 2 = boot, 7 = login, 8 = logout |
| 2 | 2 | padding | ignore |
| 4 | 4 | `ut_pid` | process ID of the session |
| 8 | 32 | `ut_line` | terminal, e.g. `pts/0` |
| 40 | 4 | `ut_id` | short terminal ID |
| 44 | 32 | `ut_user` | username |
| 76 | 256 | `ut_host` | remote host |
| 332 | 4 | exit status | two 2-byte halves |
| 336 | 4 | session | session ID |
| 340 | 4 | `tv_sec` | **epoch seconds** |
| 344 | 4 | `tv_usec` | microseconds |
| 348 | 16 | `ut_addr_v6` | address; an IPv4 address fills the first 4 bytes |
| 364 | 20 | unused | padding to 384 |

```mermaid
flowchart LR
  A["wtmp record type 7<br/>user, pid, host, tv_sec"] -->|"match user + source IP + time"| C{"Claim: alice logged in"}
  B["auth.log line 'Accepted ...'<br/>local time, sshd pid"] -->|"same second, same IP"| C
  D["coverage window<br/>of each source"] -->|"bounds what silence means"| C
  E["rotation / retention policy"] -->|"sets the window"| D
```

**Invariant.** `file size ÷ 384` must be a whole number of records. Each source has a coverage window set by rotation. A claim needs a supporting artifact, a falsifying artifact, and a window statement.

### Worked → Faded Practice + Misconception Repair

**Worked example.** The claim is: *alice logged in over SSH from 203.0.113.50 at 09:14:02 UTC on 2024-03-05 and left at 09:41:30.* Addresses use the reserved documentation range, and the files are synthetic.

**Step 1: cheapest discriminating artifact first, the size check.** Alternatives rejected: parsing first, which could mislead on a truncated file.

```bash
# Ubuntu 24.04.5 (Debian not tested), coreutils
s=$(stat -c %s wtmp); echo "size=$s mod384=$((s%384))"
```

Observed: `size=1152 mod384=0`. That is 3 records, so we proceed.

**Step 2: parse the binary yourself.** Alternative rejected: trusting only `last`, because two independent parsers catch decoding errors.

```python
# parse.py — python3 3.12.3, stdlib only
import struct,sys,time,socket
FMT='<h2xi32s4s32s256shhiii4I20x'; N=struct.calcsize(FMT)   # N = 384
d=open(sys.argv[1],'rb').read()
print("size",len(d),"rec",N,"mod",len(d)%N)
for i in range(0,len(d),N):
    t,pid,line,idf,user,host,et,ex,sess,sec,usec,a0,a1,a2,a3=struct.unpack(FMT,d[i:i+N])
    c=lambda b:b.split(b'\0')[0].decode()
    print(i//N,t,pid,c(line),c(user),c(host),
          time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime(sec)),
          socket.inet_ntoa(struct.pack('<I',a0)))
```

`<` means little-endian with no hidden padding. `h` is a 2-byte integer, `i` a 4-byte integer, `32s` 32 raw bytes, and `2x` two skipped bytes. Observed output of `python3 parse.py wtmp`:

```
0 2 0 ~ reboot 6.1.0-18-amd64 2024-03-05 08:00:00 0.0.0.0
1 7 1234 pts/0 alice 203.0.113.50 2024-03-05 09:14:02 203.0.113.50
2 8 1234 pts/0   2024-03-05 09:41:30 0.0.0.0
```

Record 1 is the login (type 7). Record 2 is the logout (type 8) with the **same pid 1234**, which is how a logout pairs to its login.

**Step 3: second parser.**

```bash
TZ=UTC last -f wtmp -F -a      # util-linux 2.39.3
```

Observed: `alice pts/0 Tue Mar 5 09:14:02 2024 - Tue Mar 5 09:41:30 2024 (00:27) 203.0.113.50`, and the last line `wtmp begins Tue Mar 5 08:00:00 2024`. `last` converts to your local zone, so `TZ=UTC` matters.

**Step 4: correlate to the text log.** Observed in my synthetic `auth.log.1`: `Mar 5 09:14:02 host sshd[1234]: Accepted password for alice from 203.0.113.50 port 51234 ssh2`. The time, user, IP, and pid all match. [Inference] On real systems the pid in the log line and in `wtmp` often match but are not guaranteed to, so treat time + user + IP as the key and pid as a bonus.

**Step 5: state the window.** `wtmp begins 08:00:00 on Mar 5`, so `wtmp` covers the login.

| Claim | Supported by | Would be falsified by | Status |
| --- | --- | --- | --- |
| alice logged in from 203.0.113.50 at 09:14:02 | wtmp record 1 + auth.log line | a wtmp type 7 with a different IP, or no matching log line while the log covers that second | **observed** |
| session lasted 27 min | wtmp record 2, same pid | an unpaired or mismatched logout | **observed** |
| alice used the password | "Accepted password" line | a different method in the log | **observed** (text-log level) |

Stop and re-triage if `size mod 384 ≠ 0`, or the first record's date is implausible. Novice timebox for this procedure: 75 minutes (10 orient, 20 parse, 15 correlate, 15 coverage, 15 write claims).

> [!question] Faded Step  
> Without running anything, compute the byte offset of record 2's `tv_sec` (the logout time) in `wtmp`. Then say what the 4 bytes mean, given that `xxd` shows `cae8 e665` there.
>
> > [!check]- Answer & Why  
> > Record 2 starts at $2 \times 384 = 768$. `tv_sec` sits 340 bytes into a record, so the offset is $768 + 340 = 1108$. The bytes are little-endian, so reverse them to `65 e6 e8 ca`, which is 1709631690, or 2024-03-05 09:41:30 UTC. I checked this: `xxd -s 1108 -l 4 wtmp` printed `cae8 e665`. Reading little-endian backwards is the step people forget.

**The failed path: "no login line means no login."** The hypothesis is that no `Accepted ... alice` line proves no login. I ran the test in two states:

```bash
grep -h "Accepted.*alice" auth.log auth.log.1     # both files present
```

Observed: it prints the 09:14:02 line. After deleting `auth.log.1` (simulating retention dropping the oldest file), the same `grep` on `auth.log` printed nothing, with `exit=1`, and `head -1 auth.log` showed a `Mar 7` line. The login is still in `wtmp`. The hypothesis dies because the log's window starts on Mar 7. Recoverable deleted files fall back to your ext4 inode skills, but [Speculation] recovery is not guaranteed, so scope the absence: "no match in files present, window Mar 7 onward."

**Misconception repair: "wtmp and auth.log always agree."** They are written by different programs at different moments, so disagreement is itself evidence. I zeroed record 1 (`dd if=/dev/zero ... seek=1 count=1 conv=notrunc`) and re-ran. Observed:

```
1 0 0    1970-01-01 00:00:00 0.0.0.0
```

`last -f wtmp.edit` then showed only the reboot, with no error, and the size check still passed (`mod 384 = 0`). Record 2, the logout for pid 1234, remains as an **orphan with no login**.

**Misconception repair: "Linux text logs are tamper-proof."** I only demonstrated editing `wtmp`, not `auth.log`. [Inference] Root can edit any plain-text file with an ordinary editor, so a missing or altered line is possible, and the cross-check is what exposes it. Disagreement between sources, such as an orphan logout or a log line with no `wtmp` record, is an indicator, not proof of tampering.

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Causal explanation  
> Using the zeroed-record result, explain why `last` showed no login and why the size check did not catch it. Then write one claim about alice with a status, and name the artifact that would falsify it.
>
> > [!check]- Answer & Why  
> > A zeroed record has `ut_type` 0, which `last` does not treat as a login, so it silently drops it. Zeroing doesn't change file length, so the 384-multiple check passes. A defensible claim is: *"alice logged in from 203.0.113.50 at 09:14:02 UTC on Mar 5"* with status **observed** from the `auth.log.1` line, plus the **inferred** note that `wtmp` was altered, because an orphan type-8 record for pid 1234 has no login partner. The falsifying artifact would be a surviving type-7 record, or a second log source showing no such login. The size check proves nothing about content.

> [!question] Exit Check 2: Novel application  
> On a different image, `lastb` shows no failed attempts. Write the absence statement and list the three checks that decide whether it means anything.
>
> > [!check]- Answer & Why  
> > A scoped statement: *"No failed-login records in the `btmp` present at [path], covering [first record date] to [file end]."* The checks are: (1) does `btmp` exist at all and pass the size-multiple check; (2) what is its earliest timestamp, i.e. its coverage window; (3) was an older `btmp` rotated away. Check the rotation policy on the image (logrotate's `rotate` directive) rather than assuming. [Inference] Silence is only meaningful *inside* the window.

### Retention Anchors

- **Primitives:** `wtmp`/`btmp` are arrays of 384-byte records; type 7 is login, type 8 is logout; `tv_sec` is little-endian epoch UTC; auth.log is local time with no year.
- **Causal edges:** rotation → shorter window → silence is ambiguous; separate programs write separate logs → disagreement is data; same size is not same content.
- **Boundary conditions:** [Inference] the 384-byte layout applies to x86-64 glibc; other platforms differ, so re-triage when `size mod 384 ≠ 0`. Timebox 75 minutes for this procedure.
- **Rule:** every finding needs a claim, a supporting artifact, a falsifying artifact, and a window.

**Practice artifacts (retired and public).** Dr. Ali Hadi's HDFS Cluster Breach image was presented at OSDFCon 2019 and ships as an EnCase (E01) image. Attach it read-only (for example with `ewfmount`) before you mount anything. The Sleuth Kit case studies include the Honeynet Scan of the Month #29 Linux VMware challenge from September 2003. [Unverified] I could not confirm which of these retain `wtmp`, `btmp`, or `auth.log`, so each needs the size check and the coverage statement first. [blogspot](https://digitalinvestigator.blogspot.com/2023/09/linux-server-forensics-dr-ali-hadi-hdfs_13.html)[sleuthkit](https://wiki.sleuthkit.org/Case-Studies)

**Next:** ch06.it02, Shell History and Persistence Traces.

## Shell History and Persistence Traces

## Shell History and Persistence Traces

### Advance Organizer

**Where you are:** Chapter 6, Linux and Server-Side Evidence. In ch06.it01 you read login records (auth.log, journald, wtmp/btmp) to learn *who was logged in and when*. This unit asks the next question: *what did they do, and did they leave anything that survives a reboot?*

**The problem:** An investigator opens `~/.bash_history`, sees no `scp` line, and writes "no exfiltration". That sentence is a claim the file cannot support. You will learn exactly what a missing history line can and cannot mean, and which other places to check for the same time window.

**New terms, defined once:**

- **bash history:** bash keeps typed commands in memory and, by default, writes them to `~/.bash_history` only when the shell exits.
- **HISTSIZE / HISTFILESIZE:** caps on how many lines bash keeps in memory and in the file. Lines beyond the file cap are deleted from the file.
- **HISTCONTROL:** a setting that makes bash skip some lines, such as ones that start with a space.
- **cron:** the scheduler that runs commands on a timetable.
- **systemd unit:** a small config file telling the init system to start a program at boot or on demand.
- **authorized_keys:** a file listing SSH public keys that may log in as that user without a password.

**Build environment:** Ubuntu 24.04.5 container, bash 5.2.21, coreutils 9.4, findutils 4.9.0. Debian 12 ships bash 5.2.15 [Inference: same behavior, re-run on your own Debian to confirm].

> [!question] Entry Prediction  
> A user opens a terminal and types three commands. The terminal process is then killed with `kill -9` (an uncatchable signal). Before this session `~/.bash_history` did not exist. How many of the three commands will it contain, and why?
>
> > [!check]- Answer & Why  
> > **Zero, and the file will not exist at all.** bash holds the three lines in memory and writes them at exit. SIGKILL cannot be caught, so the exit code path never runs. Observed in the lab below (case B). A missing file here is therefore compatible with a session in which commands were run.

---

### Concrete-to-Abstract Model

**Concrete case: the lab.** Every command below was run in this unit's build container; the output is pasted as observed. Setup: `bash --norc -i` reads piped lines as an interactive shell, with `HISTFILE` pointed at a scratch file.

```bash
# Debian-family base; bash 5.2.21. Observed output follows each block.
printf 'echo one\necho two\nexit\n' | HISTFILE=/tmp/lab/hA bash --norc -i >/dev/null 2>&1; cat /tmp/lab/hA
# echo one
# echo two
# exit

printf 'echo one\necho two\nkill -9 $$\n' | HISTFILE=/tmp/lab/hB bash --norc -i >/dev/null 2>&1; ls /tmp/lab/hB
# ls: cannot access '/tmp/lab/hB': No such file or directory

printf 'echo one\necho two\nkill -HUP $$\n' | HISTFILE=/tmp/lab/hC bash --norc -i >/dev/null 2>&1; cat /tmp/lab/hC
# echo one
# echo two
# kill -HUP $$
```

**Reading the result:** a clean `exit` (A) and a hangup signal (C, what usually happens when a terminal window closes) both save the history. SIGKILL (B) saves nothing.

**Structural model (diagram):**

```mermaid
flowchart TD
  T["User types command"] --> M["In-memory history list (capped by HISTSIZE)"]
  M --> F{"HISTCONTROL filter"}
  F -- "dropped: leading space / duplicate" --> X["Never stored anywhere"]
  F -- "kept" --> M
  M --> E{"How does the shell end?"}
  E -- "exit, EOF, SIGHUP" --> W["Write to HISTFILE, then trim to HISTFILESIZE"]
  E -- "SIGKILL, crash, power loss" --> L["Memory lost, file unchanged"]
  M --> O{"HISTFILE unset or /dev/null?"}
  O -- "yes" --> L
  W --> D["File mtime = time of last write at exit"]
```

**The invariant:** `.bash_history` is *a record of what survived to a clean-ish exit, filtered by settings the user controls*. It is evidence of what was run. It is never evidence of what was *not* run.

---

### Worked -> Faded Practice + Misconception Repair

**Step 1: Test every way a line can go missing.** Each row is a separate observed run in the same container.

| Case | What was done | Observed result |
| --- | --- | --- |
| D | `HISTCONTROL=ignoreboth`; typed `echo visible`,  `echo hidden-leading-space`, `echo dup` twice | File holds `echo visible`, `echo dup`, `exit`. The space-led line and the second duplicate are absent. |
| E | Pre-seeded 5 lines, `HISTFILESIZE=3`, ran 1 command + exit | File now holds only `old5`, `echo new`, `exit`. Four old lines destroyed. |
| F | Ran `unset HISTFILE` mid-session | No file created. |
| F2 | Seeded file (mtime 2020-01-01), set `HISTFILE=/dev/null` mid-session | File unchanged, mtime still 2020-01-01. |
| G | `HISTTIMEFORMAT='%F %T '` | File gains `#1796409418` lines before each command, which is 2026-12-04T18:36:58Z. |
| J | `bash -c 'echo noninteractive'` | No history file created. |
| H | Two overlapping sessions | Lines appear in **exit order**, not start order. |

**Why it matters (the decision):** each row is a different *way a command can be absent*. Row G is the only case where the file carries its own timestamps, and only if `HISTTIMEFORMAT` was set *before* the commands ran. Without it, the file has no per-command times, so the file's mtime is your only clock, and it records only the *last* write.

**Rejected alternative:** reading the file as a complete command log. Rows B, D, E, F, F2 and J each kill that reading.

**Failed path, named:** *"Not in .bash_history, so never run."* This is killed by any single row above. It is also killed by evidence outside the file: a `.bash_history` whose mtime predates the incident window cannot describe that window at all.

> [!question] Faded Step  
> The file `/home/alice/.bash_history` has mtime `2026-11-18 09:02:00 UTC` and contains one line, `ls`. The incident window is `2026-11-20 14:00–15:00 UTC`. Write **one claim sentence** you *can* defend about alice's shell activity in the window, and say whether its status is observed, inferred, or unsupported.
>
> > [!check]- Answer & Why  
> > **Defensible:** "The history file was last written on 2026-11-18 09:02 UTC, before the window; it contains no record of any command in the window." Status: **observed**, with scope "this file, this image".  
> > **Not defensible:** "alice ran nothing in the window." Status: **unsupported**. The last write predates the window, so any session in it either has not been flushed, was killed, or bypassed the file (rows B, F2, J). Failing to find a record is a result about the *file*, not about the *user*. This is the re-triage trigger.

---

**Step 2: Sweep persistence locations for the same window.** If history cannot speak for the window, look at what the user could have *left behind*. On Debian-family systems, the usual places are:

| Mechanism | Location (Debian) |
| --- | --- |
| cron, system | `/etc/crontab`, `/etc/cron.d/*`, `/etc/cron.{hourly,daily,weekly,monthly}/` |
| cron, per user | `/var/spool/cron/crontabs/<user>` |
| systemd, admin units | `/etc/systemd/system/` |
| systemd, user units | `~/.config/systemd/user/` |
| SSH keys | `~/.ssh/authorized_keys` (verify `AuthorizedKeysFile` in `/etc/ssh/sshd_config`) |

**Lab fixture, labelled as such:** I built a small tree under `/tmp/lab/root` and set file times with `touch -d`. This is **a teaching fixture, not the case image**. It mirrors the layout above so the command is runnable now.

```bash
# Debian-family base; findutils 4.9.0; TZ=UTC set so output is not silently local time.
export TZ=UTC
find root -type f -newermt '2026-11-20 14:00:00' ! -newermt '2026-11-20 15:00:00' \
     -printf '%TY-%Tm-%Td %TTZ  %p\n' | sort
# 2026-11-20 14:22:10.0000000000Z  root/etc/cron.d/sysstat-x
# 2026-11-20 14:22:10.0000000000Z  root/home/alice/.ssh/authorized_keys
# 2026-11-20 14:23:41.0000000000Z  root/etc/systemd/system/updater.service
```

**Decision rationale:** `find -newermt` is the cheapest discriminating step (it needs no parser and finishes in seconds). It is the time-window pivot you already know from the timeline units, applied to *directories chosen by mechanism* instead of the whole disk.

**Rejected alternative:** building a full super-timeline first. That is the right tool when you have no suspect location; here you have five named ones.

**Negative evidence, with scope:**

```bash
ls -A root/var/spool/cron/crontabs | wc -l
# 0
```

Entry: "No per-user crontab files exist in `/var/spool/cron/crontabs` in this fixture." The scope is one directory in one tree. It does not say "no cron persistence". Cron has other locations (see the table), so this absence remains scoped.

**Fixture limitation, stated plainly:** `ssh-keygen` was not installed in the build container, so I did **not** run a key-fingerprint step and `authorized_keys` here is an empty file. On a real image, `ssh-keygen -lf authorized_keys` (package `openssh-client`) prints each key's fingerprint, which you can pivot against sshd "Accepted publickey" lines in the auth log from ch06.it01 [Unverified here: not run in this lab].

---

**Step 3: Put each finding in the ledger (spiral to ch00.it04).**

| Claim (one sentence) | Supporting artifact | Falsifying artifact | Status |
| --- | --- | --- | --- |
| `updater.service` was written or modified at 14:23:41Z | `find` output, file mtime | `-printf '%C'` ctime or `$FILE_NAME` time disagreeing with mtime (mtime is user-settable) | observed |
| `updater.service` **ran** | none yet | absence of any journald record of the unit starting | unsupported |
| `updater.service` was **enabled** for boot | none yet | no symlink under `multi-user.target.wants/` | unsupported |
| alice ran no command in the window | none | the history file's own mtime predates the window | unsupported |

**Stated for the lab itself:** I created these mtimes with `touch -d`. That demonstrates the point in your concept list that timestamps are writable from user-mode, so an mtime alone is the weakest form of support. Cross-check ctime (the kernel updates it when metadata changes) and the journal.

> [!question] Faded Step 2  
> The sweep shows `/etc/cron.d/sysstat-x` and `authorized_keys` both modified at exactly `14:22:10Z`, the same second. Name one inference this supports and one it does not.
>
> > [!check]- Answer & Why  
> > **Supports (inferred):** the two files were probably touched by one actor, script or session in one operation. Identical-second mtimes on two unrelated files are unlikely to be coincidence.  
> > **Does not support:** that the actor was *alice*, or that the content is malicious. Neither mtime names a user. That needs the auth record for the matching session (ch06.it01) plus the file contents.

---

**Misconception repair.**

| Misconception | Evidence that kills it |
| --- | --- |
| "bash_history records every command" | B (SIGKILL), D (HISTCONTROL), E (truncation), F/F2 (HISTFILE override), J (non-interactive) |
| "No history file means no shell access" | B and F: a session ran commands and **no file exists afterward** |

**Procedure card (timebox for a novice: 60 min):**

1. History file: `stat` mtime, read contents, check for `#epoch` lines. (10 min)
2. Persistence sweep of the five locations with `find -newermt`. (15 min)
3. Open each hit and read it; record the fingerprint or `ExecStart` target. (10 min)
4. Pivot to the ch06.it01 auth records for the same window. (15 min)
5. Write ledger rows; mark unsupported ones as unsupported. (10 min)

**Stop and re-triage if:** the history mtime predates the window (go straight to step 2, do not keep reading history), or step 1 has used 15 minutes.

---

### Exit Check (Production & Transfer)

> [!question]  
> **Part 1 (causal):** Explain in two sentences why a session that runs `scp` can leave no `scp` line in `.bash_history`, naming two independent mechanisms.
>
> **Part 2 (transfer):** On a different retired Linux image, the question is "what was exfiltrated between 02:00 and 03:00 UTC?". You find `.bash_history` last modified at 01:10 UTC, with no `scp`, `curl` or `rsync` lines, and `/var/spool/cron/crontabs/` contains a file modified at 02:31 UTC. Write the one claim you may state about shell history, and the next artifact you check.
>
> > [!check]- Answer & Why  
> > **Part 1:** bash writes history only at clean exit, so a killed or crashed shell (SIGKILL, power loss) never flushes its memory list. Separately, `HISTCONTROL=ignorespace` or `HISTFILE=/dev/null` (or unsetting it) can stop the line ever reaching the file. Non-interactive `bash -c` sessions never create history at all.  
> > **Part 2:** State: "The history file was last written at 01:10 UTC, before the window, and holds no transfer command; it cannot speak to 02:00–03:00." Status: observed, scoped to that file. Do **not** write "no exfiltration via shell". Next, open the crontab file and read its command, then check the auth records from ch06.it01 for the session around 02:31 UTC. The 02:31 crontab is a persistence trace with an unknown payload. Its content, not its existence, decides whether it relates to exfiltration.

---

### Retention Anchors

**Core primitives**

- History is in memory first and reaches `.bash_history` at exit, filtered and trimmed by user-controlled settings.
- File mtime = last write, not each command's time. Per-command times exist only if `HISTTIMEFORMAT` was set beforehand.
- Persistence lives in named places: cron, systemd units, `authorized_keys`.

**Causal edges**

- SIGKILL, crash or override of `HISTFILE` → memory lost → *no line, no file*.
- `HISTFILESIZE` smaller than the file → old lines destroyed on the next write.
- Two overlapping sessions → file order = exit order, not start order.
- History mtime predates window → pivot to persistence + auth, not more history reading.

**Boundary conditions**

- Observed on bash 5.2.21 / Ubuntu 24.04.5; re-run on your target's bash version.
- The persistence times above come from a constructed fixture; on a real image, record your own output and cross-check mtime against ctime.
- `ssh-keygen` fingerprinting and SSH remote-command history were **not tested** here.
- Absence is always scoped: "not in this file, this directory, this image".

## Web and Server Access Logs as Exfiltration Evidence

## Web and Server Access Logs as Exfiltration Evidence

### Advance Organizer

**Where you are.** Chapter 6, unit 25 of 38. In ch06.it01 you read login records (auth logs, journald, wtmp/btmp) to answer *who got in, and when*. This unit answers the next question: *what did the server send back, to whom, and how many bytes?*

**HTTP refresher (one sentence each).** A client sends a *request line* (`METHOD PATH VERSION`) plus headers. The server answers with a three-digit *status code* and a body. A web server's **access log** is a text file with one row per request it has finished answering.

**Problem solved.** You are handed a disk image and asked, "what did the attacker take, and when?" The access log can give a *ceiling* on what left the server, but it can never prove what the client kept. This unit teaches you to compute that ceiling, state its caveats, and name what the log cannot support.

**Three new ideas (defined where first used):**

1. The **bytes-sent field** as size evidence.
2. **Status 200 vs 206** and Range requests.
3. **Proxy headers and the log's time zone.**

**The artifact.** This is Ali Hadi's Challenge #1, "Web Server Case," a retired public dataset: a company's web server was breached through its website, and the case files are archived on archive.org (`dfir-case1`). The Apache log sits at `/xampp/apache/logs/access.log` inside the image. The site is DVWA (Damn Vulnerable Web Application, a training site with deliberate flaws), including a page that reads files from the server's own disk (a *local file inclusion*, or LFI, flaw). [website/dfir.html at main · ashemery/website · GitHub +2](https://github.com/ashemery/website/blob/main/dfir.html)

> [!warning] Provenance of outputs in this unit  
> I did not run these commands against the image while authoring. The only case-specific numbers and rows quoted here come from public write-ups, each cited. Everywhere else the output is marked **RECORD**: you run the command and write down what you see. That keeps every output in your notes real.

> [!question] Entry Prediction  
> In this case the attacker used the LFI page to read a file from the server's disk. The log row for that request says status `200` and a size of `B` bytes. Predict: is `B` the size of the file the attacker read? Commit to yes or no, and give one reason.

> [!check]- Answer & Why  
> **No, not directly.** The LFI page does not send the file as a download. It pastes the file's text *inside its own HTML page*, so the response is a fixed amount of page markup (headers, menus, footer) plus the file's content. The `B` in the row counts all of it. `B` therefore overstates the file's size by the page overhead. You can estimate that overhead from a request that read a file of known size, which is how the model below works.

### Concrete-to-Abstract Model

**Concrete case.** One public write-up shows an early row where the client's user-agent string identifies *sqlmap* (an automated SQL-injection tool). It requests the `/dvwa/vulnerabilities/sqli/` page, at 11:15:40 in the write-up's timeline, with status 302 and a size field of 1. Two things follow. A request line does not mean "a file left," because this row's response was a redirect with a size of 1. And the time on that row is in whatever zone the server's clock was set to (more below). [blogspot](https://betweentwodfirns.blogspot.com/2017/03/)

**The fields you will use.** Format template with placeholders (not case data):

```plaintext
CLIENT - - [DD/Mon/YYYY:HH:MM:SS ±ZZZZ] "METHOD PATH HTTP/x.y" STATUS BYTES "REFERER" "USER-AGENT"
```

With awk's default whitespace splitting, `$1` is the client address, `$4` the time, `$5` the zone offset (with a trailing `]`), `$6` the method, `$7` the path plus query string, `$9` the status and `$10` the bytes. This fits Apache's *combined* format.

**Structural diagram.**

```mermaid
flowchart TD
    A["One access-log row"] --> B{"Status code"}
    B -->|"200"| C["BYTES = body bytes the server wrote for this response"]
    B -->|"206"| D["BYTES = one slice of the object, chosen by a Range request"]
    B -->|"304 or HEAD"| E["BYTES is 0 or dash: no body sent"]
    B -->|"4xx or 5xx"| F["BYTES = small error page"]
    C --> G["Ceiling on content = BYTES minus page overhead"]
    D --> H["Need Range header to place the slice - not in default log"]
    G --> I["Falsifiers: baseline read, file size on disk, compression, proxy"]
    H --> I
```

**What each status does to the bytes field:**

| Status | Meaning | What `BYTES` measures | What you may NOT conclude |
| --- | --- | --- | --- |
| 200 | Normal reply | Body bytes written for this one response | That the client received all of them, or that the file's own size equals it |
| 206 | Partial Content: the client sent a *Range* header asking for a byte slice | The size of that slice only | That summing slices rebuilds the file (slices can overlap, repeat, or leave gaps) |
| 304 | Not Modified: client already holds a copy | Zero or `-` | That anything was transferred |
| 4xx/5xx | Error | A small error page | That nothing sensitive leaked (error text can leak) |

**Invariant.** A row bounds what the *server wrote* into *one* response. It never proves what any client kept. A *set* of rows bounds a transfer only if you can show the rows are non-overlapping, complete, and about the same object.

### Worked → Faded Practice + Misconception Repair

**Decision up front (cheapest discriminating artifact first).** The question is "how much left, when?" Counting requests answers a different question, namely who is noisy. **Chosen:** group by client, path and status, and sum the bytes. **Rejected:** counting requests per client. One write-up reports the attacker address `192.168.56.102` making 4398 requests. Because sqlmap sends thousands of tiny probes, that count tells you the tool was noisy, not that much data left. Also rejected: `grep 200`, which also matches `200` inside a path or inside a byte count. Use field positions instead. [medium](https://ondiongge.medium.com/digital-forensic-ashemery-challenge-1-web-server-case-557eda26d41f)

**Timebox: 75 minutes for a novice.** Re-triage if the log's time zone cannot be established (Step 3).

**Environment.** Base image: `debian:stable-slim` (or any Debian stable). Install:

```bash
apt-get update && apt-get install -y gawk coreutils sleuthkit
awk --version | head -1; fls -V
```

**RECORD:** your gawk and Sleuth Kit versions. (Debian's default `awk` is mawk. Install `gawk` explicitly so everyone runs the same tool.) The image is published with hashes, so run `sha256sum` or `md5sum` on your download and compare against the published hash file before trusting it.

#### Step 1: Extract the log (≈20 min)

The write-ups open the image in FTK Imager (a licensed tool). The free equivalent is The Sleuth Kit, the package `sleuthkit` on Debian:

```bash
mmls image.dd                       # RECORD: the NTFS partition's start sector
fls -o <START_SECTOR> -r image.dd | grep -i access.log   # RECORD: the inode of \xampp\apache\logs\access.log
icat -o <START_SECTOR> image.dd <INODE> > access.log
```

If your download is an E01 file, mount it read-only with `ewfmount` (package `ewf-tools`) first and point the commands at the exposed raw file. Also `fls | grep` for other Apache logs (rotated copies, `error.log`) and record what you find. That list is your *rotation scope*.

**Stop and re-triage if** `icat` gives an empty or zero-length file after 20 minutes. Re-check the partition offset.

#### Step 2: Coverage window and sanity checks (≈10 min)

```bash
wc -l access.log
head -1 access.log; tail -1 access.log          # coverage window = these two timestamps
awk '{print $9}' access.log | sort | uniq -c | sort -nr
awk 'NF<10' access.log | wc -l                  # rows that break the field positions
awk '$1=="192.168.56.102"' access.log | wc -l   # checkpoint against the published figure
```

**RECORD** all outputs. If you have the same file, the last count should equal the published 4398. A mismatch means a different file or a field error, so stop and fix that first. (The address `192.168.56.x` is a private lab range, which fits a direct connection with no proxy in front. [Inference] Step 3 tests it.)

> [!info] Two facts about row order  
> Apache's `%t` field records when the request was *received*, but a row is written when the response *finishes*. File order is therefore completion order, so sort by time before building a timeline.

#### Step 3: Establish the log's time zone (≈20 min)

Apache writes `%t` in the *server's local time* with a numeric offset, so the offset in `$5` tells you the zone the server clock was using. Convert with $t_{UTC} = t_{local} - \text{offset}$. A public write-up pivots on an account creation at about 09:00 UTC on 2 September 2015, yet the rows it cites sit at 11:15 and 11:25. [Inference] That gap *could* be a two-hour local offset, but verify it rather than assume. [blogspot](https://betweentwodfirns.blogspot.com/2017/03/)

Independent anchor: NTFS stores times in UTC. `access.log`'s own modified time must be at or just after its last row's timestamp, because Apache appends a row and the file's modified time follows.

```bash
istat -z UTC -o <START_SECTOR> image.dd <INODE>   # RECORD: $STANDARD_INFORMATION "File Modified"
tail -1 access.log | awk '{print $4, $5}'         # RECORD: last row's local time and offset
```

The difference should be small and close to the offset in `$5`. Offsets come in 15-, 30- and 60-minute steps, so round to the nearest plausible one. That also bounds your clock-skew error.

**Stop and re-triage if** after 30 minutes the anchor and the offset disagree by more than a few minutes. Then report all times as "local, offset unverified" and do not merge them with UTC artifacts.

#### Step 4: Group by client, path and status (≈15 min)

```bash
awk '{ split($7,p,"?"); k=$1"\t"p[1]"\t"$9; n[k]++; b[k]+=$10 }
     END { for (k in n) printf "%s\t%d\t%d\n", k, n[k], b[k] }' access.log \
| sort -t$'\t' -k5,5nr | head -20
```

Here `$10` can be `-` (no body), which awk treats as 0. The output columns are client, path, status, request count, summed bytes. **RECORD:** the top rows by bytes. Compare this to the top rows by request count, and write one sentence on how they differ.

**Stop and re-triage if** the sum of the byte column is dominated by one row you cannot explain. Open that row's raw line before building on it.

#### Step 5: Partial-content test and the LFI baseline (≈10 min)

```bash
awk '$9==206' access.log | wc -l                  # RECORD
grep -i 'data.txt' access.log                     # RECORD: baseline row(s)
```

One write-up says the attacker used LFI at `/dvwa/vulnerabilities/fi/` to read files, including `data.txt`, which contains "Hello". A 5-byte file gives you the page's overhead. Model: if a row's size is $b = h + c$ (overhead $h$ plus content $c$) and the baseline is $b_0 = h + 5$, then [blogspot](https://betweentwodfirns.blogspot.com/2017/03/ashemerycom-challenge-1-web-server-case.html)

$$
c \approx b - b_0 + 5
$$

> [!question] Faded Step  
> Your command in Step 5 prints `0` for the 206 count. Write (a) the exact sentence you put in your findings, and (b) one thing that would still make "no partial downloads" wrong. Then say what you would check to confirm the baseline model is sound.

> [!check]- Answer & Why  
> (a) "No rows with status 206 in `access.log` (coverage: first-to-last timestamp from Step 2; rotation scope: only the Apache log files listed in Step 1)." This is a *scoped absence* and a real result. (b) A file could have been fetched in chunks by other means, or served by a different virtual host or a rotated log you did not find, so the absence covers only the scope you searched. To check the baseline: find a *second* LFI row for another small file whose size you know. If $h$ is constant, its row size differs from the first baseline by exactly the length difference. Compression or dynamic tokens in the page would break this, and then the model is falsified and you drop to "at most $b$ bytes."

#### The failed path

**Wrong hypothesis:** "Every `200` row means the full file left the server." **Killed by:** the LFI rows. Their size includes page markup, and for a `.php` target the server would *execute* the file rather than paste its source. In both cases `BYTES` is not the file's size. A `206` row would kill the hypothesis from the other side, since it is only a slice. Neither the 206 count nor the baseline can be asserted from memory, so you take them from your own Step 5 record.

#### Misconception repair

| Misconception | Refutation from the artifact |
| --- | --- |
| "Each request line equals one complete file transfer." | The `302` row above has a size of 1. A `206` row is a slice. A `200` row on a page that includes a file contains markup plus content. A row is one *response*, not one file. |
| "Access logs record request bodies." | One write-up notes that the POST requests to `/dvwa/vulnerabilities/exec/` show no parameters in the log. The log keeps the request line (so a GET's query string is visible), not the POST body. The case ships a memory image that can fill such gaps. That is a different artifact class, covered later, and it is not used here. [blogspot](https://betweentwodfirns.blogspot.com/2017/03/ashemerycom-challenge-1-web-server-case.html) |

#### Step 6: Write the finding as a claim

| Item | Content |
| --- | --- |
| **Claim** (one sentence) | "Between $T_1$ and $T_2$ (UTC), client `192.168.56.102` caused the server to send at most $N$ bytes of file content through `/dvwa/vulnerabilities/fi/`." |
| **Supporting artifacts** | The specific rows, the Step 3 offset derivation, the baseline row |
| **Falsifying artifacts** | A 206 row for the same path; a second baseline that breaks the model; the target file's real size from `istat`; a compressed response; a proxy in front (the client column would then show the proxy, not the attacker) |
| **Status** | Row existence and bytes: *observed*. Content size: *inferred*. Receipt by the attacker, or what the content was: *unsupported* (no packet capture, and the body is not in the log) |

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Causal explanation  
> In two or three sentences, explain why summing the `BYTES` column over rows for one path gives a figure that can be wrong in both directions as an estimate of the file size.

> [!check]- Answer & Why  
> It can be *too high* when responses include page markup (the LFI page) or when overlapping 206 slices count the same bytes twice. It can be *too low* when the log lacks rows (rotation, another virtual host) or when a connection dropped partway. The column measures what the server wrote per response, so you must show the rows are complete, non-overlapping and about the same object before treating the sum as a file size.

> [!question] Exit Check 2: Novel application  
> *Practice scenario, with symbols only (no real data).* A different Debian server sits behind a reverse proxy (a program that forwards visitors' requests to it). Its access log shows three rows for `/backup.tar.gz`, all with status `206`, bytes $b_1, b_2, b_3$, and `istat` gives the file's on-disk size $S$, with $b_1 + b_2 + b_3 = S$. All three rows show the same client address, which is the proxy's own. The log's offset field reads `+0000`. (a) What can you claim? (b) What can you not? (c) Which extra evidence would you ask for?

> [!check]- Answer & Why  
> (a) *Observed:* three partial responses for that path, whose sizes sum to $S$. *Inferred (weakly):* that a client may have fetched the whole file in pieces. (b) You cannot claim the file was fully received. Overlapping or repeated ranges can sum to $S$ without covering every byte, and the default log does not record which range was asked. You also cannot name the real client, since the column shows the proxy. Nor can you read `+0000` as proof of UTC. It states only the offset the server used, and the proxy's log may use a different zone. (c) The proxy's own log, or the `X-Forwarded-For` header if it was logged (the header a proxy uses to pass on the real visitor's address, which a client can also forge), and a log format that records the Range header. Client-side evidence, such as a browser's downloads table from ch05.it01, would test receipt.

### Retention Anchors

- **Core primitives:** the access-log row; the bytes-sent field (body bytes of one response, `-` when none); status code; the zone offset in `%t`; coverage window; scoped absence.
- **Causal edges:**
  - Status 206 comes from a Range request, so the bytes cover one slice.
  - An LFI page pastes a file into its HTML, so bytes = overhead + content, and a baseline read lets you subtract the overhead.
  - `%t` is local server time, so you need an offset before merging with UTC artifacts, and NTFS's UTC modified time on the log file gives an independent anchor.
  - A proxy hides the real client address, so the client column is evidence about the proxy until an `X-Forwarded-For` header or the proxy's own log says otherwise.
- **Boundary conditions:**
  - Default combined format omits request bodies and the Range header.
  - Compression changes the byte count.
  - Rotation limits what the log covers.
  - A log row proves the server sent bytes, never that anyone received or kept them.
  - Every finding has a claim, a supporting artifact and a falsifier, and "no 206 rows in this scope" is a result.

## Chapter 6 Synthesis: Linux and Server-Side Evidence

This chapter's three units all teach one habit: say exactly what an artifact shows, what it can't show, and over what time window. Use the map to see how the pieces connect, the table to avoid mixing up lookalikes, and the practice set to rehearse them together.

### Cross-Unit Mental Model Map

```mermaid
graph TD
  subgraph SRC["Evidence sources"]
    W["wtmp / btmp: 384-byte records, type 7 login, type 8 logout, tv_sec UTC"]
    A["auth.log: local time, no year"]
    H[".bash_history: written at shell exit"]
    P["Persistence: cron, systemd units, authorized_keys"]
    L["Access log: %t local time, status, bytes sent"]
  end

  R["Rotation / retention"] -->|"shrinks"| CW["Coverage window"]
  CW -->|"so"| SIL["Silence is ambiguous"]

  W -->|"size mod 384 not 0"| RT["Re-triage layout: 384 bytes is the x86-64 glibc assumption"]
  W --> TZ["Time normalization: need zone offset and year"]
  A --> TZ
  L --> TZ
  TZ -->|"anchor with an independent artifact"| TL["Merged UTC timeline"]

  W -->|"separate programs write separate logs"| DIS["Disagreement between logs is data"]
  A --> DIS

  H -->|"SIGKILL, crash, HISTFILE override, HISTFILESIZE trim"| NOLINE["No line, no file"]
  H -->|"mtime predates window"| PIV["Pivot to persistence and auth logs"]
  PIV --> P
  P -->|"cross-check mtime against ctime"| TL

  L -->|"206 = Range request"| SLICE["Bytes cover one slice"]
  L -->|"LFI page: overhead + content"| BASE["Subtract baseline overhead"]
  L -->|"proxy in front"| PROXY["Client column describes the proxy until XFF or proxy log says otherwise"]
  L -->|"row proves server sent"| NOREC["Not proof of receipt or retention"]

  SIL --> SCOPE["Scoped absence: not in this file, directory, image, window"]
  NOLINE --> SCOPE
  DIS --> RULE["Finding = claim + supporting artifact + falsifying artifact + window"]
  TL --> RULE
  SLICE --> RULE
  BASE --> RULE
  PROXY --> RULE
  NOREC --> RULE
  SCOPE --> RULE
```

### Side-by-Side Discrimination Table

| Confusable pair | Use A when... | Use B when... | Failure mode if confused |
| --- | --- | --- | --- |
| **wtmp vs btmp** | You want completed logins and logouts (type 7 login, type 8 logout). | You want failed login attempts. | Treating a quiet btmp as "no attacks" without checking rotation and coverage. |
| **Binary timestamp vs auth.log timestamp** | The record is a binary `tv_sec`: little-endian epoch, UTC, year implied. | The record is an auth.log line: local time, no year, no zone. | Merging the two without a zone offset and year, which shifts events by hours or a whole year. |
| **History file mtime vs per-command time** | You need to know when the file was last written, which is roughly when a shell exited. | Per-command times exist only if `HISTTIMEFORMAT` was set beforehand. | Reading mtime as "when the commands ran" or inventing a timeline from it. |
| **Empty history vs scoped absence** | You can name the scope: "not in this file for this user as of its last write". | You'd be claiming no commands were run, which the artifact can't support. | Concluding "no activity" when SIGKILL, a crash or a `HISTFILE` override may have lost the in-memory history. |
| **Status 200 vs 206** | A 200 row's bytes are the whole response body, possibly with page overhead. | A 206 row came from a Range request, so its bytes are one slice. | Reading one 206 row as the whole file, or summing 206 rows without caveats. |
| **Client column vs real client** | No proxy sits in front, so the address is the connecting host. | A proxy exists, so the address is evidence about the proxy until `X-Forwarded-For` or the proxy's log says otherwise. | Attributing the activity to the proxy's address, or to the wrong host. |
| **Row says "sent" vs "received"** | You're stating what the server transmitted. | You'd need client-side or network evidence to say it arrived or was kept. | Claiming exfiltration succeeded from the access log alone. |
| **Same size vs same content** | You're doing a quick sanity check on layout (is `size mod 384 = 0`?). | You need to know two copies are identical, so compare hashes or records. | Calling two files "identical" because their byte counts match. |
| **mtime vs ctime (persistence files)** | You want the last content write as the file claims it. | You want the metadata-change time as a cross-check against mtime. | Trusting one timestamp. [Inference] A mismatch is a lead to record and investigate, not proof by itself. |

### Interleaved Practice Set

**Procedure reminders.** Timebox the procedure to 75 minutes. Run the `size mod 384` check and write a coverage statement before reading any record. The Hadi HDFS image and Honeynet SotM #29 are public practice sources, but [Unverified] I could not confirm which of them retain `wtmp`, `btmp` or `auth.log`, so check each one first. Attach E01 images read-only, for example with `ewfmount`.

> [!question] **Problem 1: One login, three clocks**  
> You have three artifacts from one server:
>
> - A `wtmp` type 7 record for user `deploy` with `tv_sec = 1700000000`.
> - An auth.log line: `Nov 15 06:13:20 srv sshd[812]: Accepted publickey for deploy from 203.0.113.9`.
> - An access-log row timestamped `[15/Nov/2023:06:12:58 +0800]`.
>
> (a) Can you tie the auth.log line to the `wtmp` record? What do you need to assume? (b) Where does the year in your merged timeline come from? (c) What does the access-log row tell you about ordering? (d) Write the falsifier.

> [!check]- Answer & Why  
> **(a)** Yes, with a stated assumption. `tv_sec = 1700000000` is 2023-11-14 22:13:20 UTC. The auth.log time is local, so it only matches if the server's offset is +0800: 06:13:20 local is 22:13:20 UTC. The access log's `%t` shows +0800, which gives an independent offset. [Inference] Assuming the same host clock setting applies to auth.log is reasonable but still an assumption, so state it.
>
> **(b)** auth.log has no year, so the year comes from the other artifacts (`wtmp`'s epoch value and the access log's `%t`). It is never read from auth.log itself.
>
> **(c)** 06:12:58 +0800 is 22:12:58 UTC, 22 seconds before the login. That is an ordering observation only. It doesn't show the same actor made both events.
>
> **(d)** Claim: `deploy` logged in over SSH at 22:13:20 UTC on 14 Nov 2023. Support: `wtmp` type 7 plus the auth.log line. Falsifier: evidence that auth.log's clock is not at +0800, because then the times don't match, or a `wtmp` copy whose record for that second differs. Window: the first-to-last record of each retained file.
>
> **Why:** it combines the timestamp rules from the login unit with the `%t` offset from the web-log unit.

> [!question] **Problem 2: "The attacker never typed a command"**  
> A colleague reports that `/home/deploy/.bash_history` has 40 old lines, none relevant, and its mtime is three weeks before the incident window. They conclude no commands were run. `HISTTIMEFORMAT` status is unknown. What can you actually claim, and where do you go next?

> [!check]- Answer & Why  
> **Supportable claim:** "No relevant commands appear in this file, for this user, as of its last write." That is a scoped absence.
>
> **Why the broader claim fails:** history lives in memory first and reaches the file at shell exit. A SIGKILL, a crash or a `HISTFILE` override means no line and no file. A `HISTFILESIZE` smaller than the file can also destroy old lines on the next write. Without `HISTTIMEFORMAT`, there are no per-command times to anchor anything.
>
> **Next:** the mtime predates the window, so pivot rather than re-reading history. Check the named persistence places (cron, systemd units, `authorized_keys`) and record each file's mtime against its ctime. Check `wtmp` and auth.log for logins and logouts by that user in the window.
>
> **Falsifier for "no commands run":** a persistence artifact created in the window, or a login for `deploy` in the window.

> [!question] **Problem 3: How much left the web server, and to whom?**  
> Two access-log rows, default combined format, from a PHP page that pastes files into its HTML:
>
> - `10.0.0.5 ... "GET /view.php?page=notes HTTP/1.1" 200 1350` where `notes` is a 10-byte file.
> - `10.0.0.5 ... "GET /view.php?page=../../../srv/data/export.csv HTTP/1.1" 200 5350`.
>
> (a) Estimate the size of the file read. (b) What assumption does that estimate need? (c) Can you say who received the data, or that it was kept?

> [!check]- Answer & Why  
> **(a)** The baseline row gives overhead of 1,350 − 10 = 1,340 bytes. The second row's content is about 5,350 − 1,340 = **4,010 bytes**.
>
> **(b)** It assumes the same page template and no compression, since compression changes the byte count. It also assumes both rows are real full responses (status 200, not a Range slice).
>
> **(c)** No. A row proves the server sent bytes, never that anyone received or kept them. `10.0.0.5` is a client column value, and if a proxy sits in front, it describes the proxy. [Inference] A private address makes a proxy plausible, so look for `X-Forwarded-For` or the proxy's own log.
>
> **Why:** it applies "bytes = overhead + content" together with the proxy and receipt limits.

> [!question] **Problem 4: Silent btmp, same-size wtmp**  
> From a practice image you copy out `btmp` (1,000 bytes) and `wtmp` (1,920 bytes). A backup `wtmp` is also 1,920 bytes. You find no btmp record for the suspect IP and a teammate wants to write "no brute-force activity; the two wtmp copies are identical." Evaluate the claims.

> [!check]- Answer & Why  
> **btmp:** 1,000 mod 384 = 232, which is not 0, so re-triage. [Inference] The 384-byte layout is for x86-64 glibc, so the platform may differ, and truncation or corruption is also possible. Don't parse records until you've resolved this. `wtmp`'s 1,920 bytes is 5 × 384, so the layout check passes.
>
> **Silence:** rotation → shorter window → silence is ambiguous. State the coverage window (first and last record, plus rotated files you found) and write "no btmp record for this IP in this file and window."
>
> **"Identical" copies:** same size is not same content. Hash both files or compare record by record. If they differ, the difference is data.
>
> **Why:** it links the size check, the rotation causal edge and the "same size ≠ same content" edge.

### Novel Transfer Challenge

> [!question] **File-share server: build one defensible finding**  
> You are given a Linux server that shares a data folder over a web server (unfamiliar to you, but its log uses the default combined format with `%t` showing `+0800`). Artifacts:
>
> - **Access log** (oldest retained row `15/Nov/2023:06:00:03 +0800`, older logs rotated away): five rows from `10.0.0.5` for `GET /share/db_dump.tar.gz`, all status 206. Bytes sent: 1,048,576 four times and 524,288 once, between 06:41:02 and 06:41:09.
> - **On disk:** `db_dump.tar.gz` is 4,718,592 bytes.
> - **`wtmp`:** 2,304 bytes. It has a type 7 record for `admin` at `tv_sec = 1700000000`. auth.log has `Nov 15 06:13:20 ... Accepted password for admin`.
> - **`/home/admin/.bash_history`:** no relevant lines, mtime three weeks before the incident.
> - **A cron file:** mtime 06:00 on 15 Nov (local), ctime two days later.
>
> Task: (a) Write the strongest supportable finding as claim, supporting artifact, falsifying artifact and window. (b) List three things you cannot claim. (c) Give two next steps.

> [!check]- Answer & Why  
> **(a) Finding**
>
> - **Claim:** In the retained log window, the web server sent `db_dump.tar.gz` to client address `10.0.0.5` in five partial responses totaling 4,718,592 bytes (4 × 1,048,576 + 524,288), which equals the file's size on disk. That is consistent with one full read in non-overlapping slices.
> - **Support:** the five 206 rows, and the on-disk size. Each 206 row covers one slice, and the sum matches.
> - **Falsifier:** proxy or `X-Forwarded-For` evidence showing `10.0.0.5` is not the requesting client, or evidence the file's size or content differed at transfer time. Also any Range information showing overlapping slices, because the default format omits the Range header, so overlap can't be ruled out from this log alone.
> - **Window:** from `15/Nov/2023:06:00:03 +0800` (06:00:03 local, 22:00:03 UTC on 14 Nov) to the last retained row. Rotation means earlier requests are unknown.
>
> **Corroboration, not proof:** the `wtmp` record (22:13:20 UTC) and auth.log (06:13:20 local) agree under a +0800 offset. The 206 rows at 06:41 local follow the login by about 28 minutes. That is consistent ordering, but it doesn't show the same actor.
>
> **(b) Cannot claim**
>
> 1. That `admin` (or any person) downloaded the file: the client column may be a proxy, and a login before the transfer doesn't link the two.
> 2. That the data was received or kept: the log proves sending only.
> 3. That no commands were run, or that nothing happened before the window: history is a scoped absence, and rotation makes silence ambiguous. (A fourth: that the cron file is malicious, because a mtime/ctime mismatch is a lead only.)
>
> **(c) Next steps**
>
> 1. Get the proxy's log or an `X-Forwarded-For` field to resolve who `10.0.0.5` represents. Also look for older rotated logs to extend the window.
> 2. Pivot from the stale history to persistence: inspect cron, systemd units and `authorized_keys`, recording mtime against ctime. Hash the `wtmp` copies you hold, since the 2,304-byte size is 6 × 384 and passes the layout check but says nothing about content.
>
> **Why:** it needs the wtmp/auth.log time rules, the scoped-absence logic from shell history and persistence, and the 206, proxy and "sent, not received" limits from the web-log unit, all within one finding that has a claim, a falsifier and a window.


# Memory Forensics I: Operated Memory Model and Process Lists

## Operated Virtual Memory: Maps, Translation, and What a Dump Is

## Operated Virtual Memory: Maps, Translation, and What a Dump Is

**CTF 04 · Ch 7/10 · Unit 26/38 (ch07.it01)** · Timebox: **75 min** · Prerequisites: basic Linux shell (pipes, `grep`, `cd`, `ls`), and enough Python to read and audit a short script.

> **Provenance.** Output labelled *observed* was captured on **Ubuntu 24.04.5 (Debian-derived), not Debian stable**, kernel `6.18.44-fc-v1252`, x86-64, in a virtual machine, as root. These steps have not been run on Debian. Your addresses, process IDs and frame numbers will differ. The public sample image in the last lab was **not** downloaded or run.

### Advance Organizer

So far your evidence has mostly come from storage: partitions, file records, logs, databases. This chapter moves to **RAM**, the working memory that programs use while running. A **memory image** (or **dump**) is a file holding a copy of that RAM.

The problem to solve: you find an interesting string at some position in a dump. What does the position tell you? To answer, you first need to see how a running program's addresses relate to RAM.

| Term | Plain meaning |
| --- | --- |
| Process | One running program, identified by a number (PID) |
| Address | A numbered byte position, written in hexadecimal (`0x…`) |
| Virtual address | The address the program uses. It is private to that process |
| Physical address | The position in RAM (in a virtual machine, the RAM the guest sees) |
| Page / frame | A 4096-byte (`0x1000`) block of virtual space / of physical RAM |
| PFN | Page frame number: which frame. Frame start = PFN × 4096 |
| Mapping | A continuous range of virtual addresses with the same permissions and source |
| Anonymous / file-backed | Memory with no file behind it / memory showing a file's contents |
| Heap / stack | Two traditional areas for a program's working data and its call and startup data |
| Page cache | Frames where the kernel keeps file contents |

**New ideas in this unit:** mapping layout, address translation, memory image as a copy of physical RAM, and (as support) the page cache.

| Timebox | Minutes | Stop and re-triage if |
| --- | --- | --- |
| Predict and set up | 10 | `holder.py` prints no PID line |
| Maps and reading memory | 20 | You cannot say which mapping type holds a hit |
| Translation | 20 | Every PFN is `0x0` (you are not privileged enough) |
| Contrasting cases | 10 | Output contradicts the model and you cannot say why |
| Sample image | 10 | The archive will not download |
| Exit check | 5 | You are re-reading instead of answering |

> [!question] Entry Prediction  
> A program receives the text `CTF04-MARK-7f3a9c` on its command line. It also writes that text into 8 consecutive virtual pages, in the page order 5, 2, 7, 0, 3, 6, 1, 4. It writes the text to a file and maps that file.
>
> Write down: (1) how many places you expect to find the text in this one process, (2) which mapping labels will hold it, and (3) whether the 8 pages will sit in 8 neighbouring frames, in page order.

> [!check]- Answer & Why  
> In the observed run: (1) **14** places. (2) Unlabelled anonymous mappings, the mapped file and `[stack]`, with **none in `[heap]`**. (3) The frames were neighbours as a set, but **not in page order**.
>
> You write a string once in source code, but the running system can hold many copies. Where each lands depends on how the memory was obtained, not on what the bytes mean.

### Intuition to Formalism (Concreteness Fading)

#### Concrete: build the target

**Decision.** *Trigger:* you need ground truth, meaning bytes you placed yourself. *Chosen:* a small live process you control. *Rejected:* diagrams alone (you never operate paging); starting with an unknown dump (you cannot tell whether your reasoning is wrong).

Use a disposable Debian VM and a root shell (`sudo -i`). Reading another process's memory and seeing real PFNs both need privilege. A container may block these even as "root".

```bash
# Base: Debian stable intended. Record YOUR versions.
head -1 /etc/os-release; uname -r; python3 --version
dpkg-query -W coreutils grep util-linux python3 libc6
mkdir -p ~/ctf04-ch07 && cd ~/ctf04-ch07
```

Observed on the capture machine (values only): Ubuntu 24.04.5, `python3.12 3.12.3-1ubuntu0.17`, `coreutils 9.4-3ubuntu6.3`, `grep 3.11-4build1`, `util-linux 2.39.3-9ubuntu6.6`, `libc6 2.39-0ubuntu8.12`. All Python below ran as `/usr/bin/python3.12`; the third-party packages needed are none.

Save as `holder.py`:

```python
#!/usr/bin/env python3
"""Put one marker in several kinds of memory, then wait to be examined."""
import ctypes, mmap, os, signal, sys

marker = sys.argv[1].encode()
PAGE = mmap.PAGESIZE

# Eight virtually consecutive private pages, written in a deliberately odd order
anon = mmap.mmap(-1, 8 * PAGE, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
for step, page in enumerate([5, 2, 7, 0, 3, 6, 1, 4]):
    rec = marker + b"|page=%d|step=%d" % (page, step)
    anon[page * PAGE : page * PAGE + len(rec)] = rec
base = ctypes.addressof(ctypes.c_char.from_buffer(anon))

# The same bytes once more, arriving through a file
with open("marker.txt", "wb") as f:
    f.write(marker + b"\n")
fd = os.open("marker.txt", os.O_RDONLY)
view = mmap.mmap(fd, 0, prot=mmap.PROT_READ)
_ = view[0]                                   # touch it
view_addr_line = [l for l in open("/proc/self/maps") if "marker.txt" in l]  # unused

signal.signal(signal.SIGUSR1, lambda *a: None)
child = os.fork()
if child == 0:
    signal.pause()                            # wait for SIGUSR1
    anon[0:5] = b"CHILD"                      # child writes to page 0
    signal.pause()
else:
    print(f"parent={os.getpid()} child={child} anon_base={base:#x}", flush=True)
    signal.pause()
```

**Audit it:** `mmap(-1, …)` asks for anonymous memory. `fork` makes a child process that starts with the same view of memory. `pause` parks each process so you can examine it.

#### Concrete: read the mappings

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3 · coreutils 9.4
python3 holder.py CTF04-MARK-7f3a9c > holder.out &
sleep 1; cat holder.out
P=$(sed -E 's/parent=([0-9]+).*/\1/' holder.out)
C=$(sed -E 's/.*child=([0-9]+).*/\1/' holder.out)
B=$(sed -E 's/.*anon_base=//' holder.out)
cat /proc/$P/maps
```

Observed (lines selected by hand, spacing compressed):

```text
parent=309 child=311 anon_base=0x7fd3000c9000

00400000-00420000         r--p 00000000 fe:00 85      /usr/bin/python3.12
00420000-00703000         r-xp 00020000 fe:00 85      /usr/bin/python3.12
00a29000-00ba7000         rw-p 00628000 fe:00 85      /usr/bin/python3.12
19234000-193bd000         rw-p 00000000 00:00 0       [heap]
7fd2ffc00000-7fd2ffe00000 rw-p 00000000 00:00 0
7fd3000c9000-7fd3000d1000 rw-p 00000000 00:00 0
7fd3002ae000-7fd3002af000 r--s 00000000 fe:00 811445  /root/ctf04-ch07/marker.txt
7ffc36474000-7ffc36499000 rw-p 00000000 00:00 0       [stack]
```

Columns: address range (end not included), permissions (`r` read, `w` write, `x` execute, `p` private, `s` shared), offset into the file, device, inode, name.

| What you see | Mapping type |
| --- | --- |
| A path and a non-zero inode | File-backed |
| `[heap]`, `[stack]` | Anonymous, labelled by the kernel |
| Inode 0 and no name | Anonymous, unlabelled |

#### Concrete: read a known string through `/proc/PID/mem`

`/proc/PID/mem` is a file-like window onto the process. You seek to a **virtual** address and read. `maps` tells you which addresses are valid.

**Decision.** *Chosen:* `maps` then `mem`, which shows each step and does not require attaching a debugger by hand. *Rejected:* a debugger such as `gdb`, which stops the target and hides the address arithmetic you are learning.

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3
# Page 5 of the buffer starts 5 * 4096 bytes after its base
python3 -c "
f=open('/proc/$P/mem','rb',0); f.seek($B+5*4096); print(f.read(31))"
```

Observed:

```text
b'CTF04-MARK-7f3a9c|page=5|step=0'
```

Now search **every readable mapping**. Save as `scan.py`:

```python
#!/usr/bin/env python3
"""Find a byte string in every readable mapping of one live process."""
import struct, sys

pid, needle = int(sys.argv[1]), sys.argv[2].encode()
PAGE = 4096
mem = open(f"/proc/{pid}/mem", "rb", 0)
pagemap = open(f"/proc/{pid}/pagemap", "rb", 0)
searched, unread = 0, []

for line in open(f"/proc/{pid}/maps"):
    f = line.split(maxsplit=5)
    lo, hi = (int(x, 16) for x in f[0].split("-"))
    perms, name = f[1], f[5].strip() if len(f) > 5 else "(anonymous)"
    if "r" not in perms:
        unread.append(f"{name} {perms}"); continue
    try:
        mem.seek(lo)
        buf = mem.read(hi - lo)
    except (OSError, OverflowError, ValueError) as e:
        unread.append(f"{name} {type(e).__name__}"); continue
    searched += 1
    if len(buf) != hi - lo:
        unread.append(f"{name} short read")
    i = buf.find(needle)
    while i != -1:
        va = lo + i
        pagemap.seek(va // PAGE * 8)
        e, = struct.unpack("<Q", pagemap.read(8))
        pfn = e & ((1 << 55) - 1)
        phys = f"{pfn * PAGE + va % PAGE:#x}" if (e >> 63) and pfn else "n/a"
        print(f"va={va:#x} {perms} phys={phys:<12} {name}")
        i = buf.find(needle, i + 1)

print(f"searched {searched} mappings; not (fully) read: {unread}")
```

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3
python3 scan.py $P CTF04-MARK-7f3a9c
```

Observed:

```text
va=0x7fd2ffc489d0 rw-p phys=0x120a949d0  (anonymous)
va=0x7fd2ffc53350 rw-p phys=0x11bbe3350  (anonymous)
va=0x7fd2ffdad998 rw-p phys=0x120868998  (anonymous)
va=0x7fd2ffdaead8 rw-p phys=0x12086cad8  (anonymous)
va=0x7fd3000c9000 rw-p phys=0x120913000  (anonymous)
va=0x7fd3000ca000 rw-p phys=0x120916000  (anonymous)
va=0x7fd3000cb000 rw-p phys=0x120911000  (anonymous)
va=0x7fd3000cc000 rw-p phys=0x120914000  (anonymous)
va=0x7fd3000cd000 rw-p phys=0x120917000  (anonymous)
va=0x7fd3000ce000 rw-p phys=0x120910000  (anonymous)
va=0x7fd3000cf000 rw-p phys=0x120915000  (anonymous)
va=0x7fd3000d0000 rw-p phys=0x120912000  (anonymous)
va=0x7fd3002ae000 r--s phys=0x107991000  /root/ctf04-ch07/marker.txt
va=0x7ffc364942d6 rw-p phys=0x11d0a72d6  [stack]
searched 58 mappings; not (fully) read: ['[vvar] OSError', '[vvar_vclock] OSError', '[vsyscall] --xp']
```

**Negative evidence is a result.** Write it with its scope:

> No ASCII match for `CTF04-MARK-7f3a9c` in `[heap]` of PID 309 at the time of the scan. 58 mappings searched; `[vvar]`, `[vvar_vclock]` and `[vsyscall]` not read. Child process, other encodings and matches straddling two mappings not covered.

"The text is on the heap because programs keep strings there" is falsified for this run. [Inference] The four hits in the large anonymous mapping are copies held by the Python interpreter's own memory manager; the scan shows where they are, not which object made them.

#### Representational: translate virtual to physical

The processor cannot use a virtual address directly on RAM. For each process the kernel maintains **page tables**: lookup tables that say which frame, if any, holds each virtual page.

Split an address into two parts. Only the first is translated:

| Step | Worked value (first hit above) | Why |
| --- | --- | --- |
| Virtual address | `0x7fd2ffc489d0` | What the program uses |
| In-page offset (last 3 hex digits) | `0x9d0` | 4096 = `0x1000`; position inside a page is unchanged |
| Virtual page number (the rest) | `0x7fd2ffc48` | This is what gets looked up |
| PFN from the lookup | `0x120a94` | Chosen by the kernel |
| Physical address | `0x120a94` followed by `9d0` = `0x120a949d0` | PFN × 4096 + offset |

On common x86-64 systems the lookup is a tree of four table levels, each indexed by 9 bits of the virtual page number (some hardware uses five). For `0x7fd3000c9000` the indices are 255, 332, 0, 201, with offset 0. That split is arithmetic; you did not observe the tables themselves. `/proc/PID/pagemap` gives you only the **result**: one 8-byte entry per virtual page.

Save as `xlate.py`:

```python
#!/usr/bin/env python3
"""Translate virtual addresses of one process using /proc/PID/pagemap."""
import struct, sys

pid = int(sys.argv[1])
with open(f"/proc/{pid}/pagemap", "rb", 0) as pm:
    for arg in sys.argv[2:]:
        va = int(arg, 16)
        pm.seek(va // 4096 * 8)
        e, = struct.unpack("<Q", pm.read(8))
        present, swapped = e >> 63 & 1, e >> 62 & 1
        pfn = e & ((1 << 55) - 1) if present else 0
        phys = f"{pfn * 4096 + va % 4096:#x}" if pfn else "n/a"
        print(f"va={va:#x} present={present} swapped={swapped} pfn={pfn:#x} phys={phys}")
```

Bit 63 means present in RAM, bit 62 means swapped out to disk, and bits 0–54 hold the PFN when present.

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3
A=$(python3 -c "print(' '.join(hex($B+i*4096) for i in range(8)))")
python3 xlate.py $P $A
```

Observed:

```text
va=0x7fd3000c9000 present=1 swapped=0 pfn=0x120913 phys=0x120913000
va=0x7fd3000ca000 present=1 swapped=0 pfn=0x120916 phys=0x120916000
va=0x7fd3000cb000 present=1 swapped=0 pfn=0x120911 phys=0x120911000
va=0x7fd3000cc000 present=1 swapped=0 pfn=0x120914 phys=0x120914000
va=0x7fd3000cd000 present=1 swapped=0 pfn=0x120917 phys=0x120917000
va=0x7fd3000ce000 present=1 swapped=0 pfn=0x120910 phys=0x120910000
va=0x7fd3000cf000 present=1 swapped=0 pfn=0x120915 phys=0x120915000
va=0x7fd3000d0000 present=1 swapped=0 pfn=0x120912 phys=0x120912000
```

#### The trap: one run would have fooled you

Sort the pages by physical frame and read off the order in which they were written. Run 2 is a second launch of the same program.

| Position in RAM (low → high) | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Run 1: virtual page | 5 | 2 | 7 | 0 | 3 | 6 | 1 | 4 |
| Run 1: write step | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
| Run 2: virtual page | 3 | 6 | 1 | 4 | 5 | 2 | 7 | 0 |
| Run 2: write step | **4** | **5** | **6** | **7** | **0** | **1** | **2** | **3** |

Run 2 frames were `0x1214d8`–`0x1214da` and `0x1214dc` (steps 4–7), then `0x12151c`–`0x12151f` (steps 0–3).

In run 1, physical order matched write order exactly. In run 2, the **later** writes sit at **lower** addresses. Neither run followed virtual page order. Local runs of order can appear, but an offset is not a timestamp.

#### Abstract: the invariant

```mermaid
flowchart LR
  subgraph PARENT["Parent 309: virtual"]
    P0["0x7fd3000c9000"]
    P1["0x7fd3000ca000"]
    P2["0x7fd3000cb000"]
  end
  subgraph CHILD["Child 311: virtual, after its write"]
    C0["0x7fd3000c9000"]
  end
  subgraph RAM["Physical frames, in address order"]
    F0["0x107991: page cache of marker.txt"]
    F1["0x11fb70: holds CHILD-MARK"]
    F2["0x120911"]
    F3["0x120913: holds CTF04-MARK"]
    F4["0x120916"]
  end
  subgraph OTHER["Two later processes: virtual"]
    S1["PID 356 view of marker.txt"]
    S2["PID 357 view of marker.txt"]
  end
  P0 --> F3
  P1 --> F4
  P2 --> F2
  C0 --> F1
  S1 --> F0
  S2 --> F0
```

1. A virtual address means something only **together with a process**.
2. Translation works **page by page**. Neighbouring virtual pages need not be neighbouring frames.
3. A physical-memory image copies **RAM frames**. It is organised by physical location, not by process, filename or time.

### First-Principles Mechanism & Misconceptions

**Why translate at all?** It lets each process have its own private address space, lets the kernel place data in any free frame, lets processes share a frame, and lets a page be promised before any frame is assigned.

**Why many copies?** Data is moved by copying. In this run the same text existed as the startup argument on the stack, as interpreter-held copies, as 8 buffer writes and as file contents in the page cache: 14 hits in 14 different frames.

You can check the stack hit rather than assume it. The kernel records where a process's argument strings begin and end:

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3
# Run against a live holder.py
python3 -c "
f=open('/proc/$P/stat').read().rsplit(')',1)[1].split()
s,e=int(f[45]),int(f[46]); print('arg_start',hex(s),'arg_end',hex(e))
"
python3 scan.py $P CTF04-MARK-7f3a9c | grep -F '[stack]'
```

Observed (a separate launch, started as `/usr/bin/python3.12`):

```text
arg_start 0x7ffffb26e2b8 arg_end 0x7ffffb26e2e8
va=0x7ffffb26e2d6 rw-p phys=0x11cde92d6  [stack]
```

The hit is `0x1e` = 30 bytes past the start: `/usr/bin/python3.12` plus its zero byte is 20, and `holder.py` plus its zero byte is 10.

#### Misconception 1: "Virtual addresses are offsets in the dump"

> [!question] Predict  
> You read page 0 at virtual address `0x7fd3000c9000`. If you open a physical image at file offset `0x7fd3000c9000`, will you find the marker?

> [!check]- Answer & Why  
> **Refute:** no. That number is about 140 TB; the machine had about 8 GB of RAM. The page was in frame `0x120913`, physical address `0x120913000`.
>
> **Repair:** virtual address → (this process's page tables) → physical address → (the image's layout) → file offset. These are two separate steps.

The second step matters even on a simple machine, because physical address space has **holes**:

```bash
# Base: Ubuntu 24.04 (not Debian) · grep 3.11 · run as root
grep -i 'system ram' /proc/iomem
```

Observed:

```text
00001000-0009fbff : System RAM
00100000-bfffffff : System RAM
100000000-23fffffff : System RAM
```

An image file may record such holes in different ways. So **do not assume file offset = physical address** until you know the layout. That is the next unit's job.

#### Misconception 2: "Memory contents are in time order"

> [!question] Predict  
> In a dump, string A is at a lower offset than string B. Was A written first?

> [!check]- Answer & Why  
> **Refute:** unknown. Run 2 above put steps 4–7 below steps 0–3.
>
> **Repair:** time needs its own evidence, such as a timestamp stored in the data itself or an outside record. Position alone supports no ordering claim.

#### The failed path: "A dump is a file-system-like listing"

**Wrong hypothesis:** "The dump lists processes the way a directory lists files. Find the process, and its memory follows as one block."

**Evidence that kills it:** one process's 14 hits spread from frame `0x107991` to `0x120a94`; 8 consecutive virtual pages landed in shuffled frames; one frame served two different processes.

**Correction:** storage has directory entries and metadata records that you follow. A physical copy of RAM is just frames. Structure has to be **reconstructed** from data inside it; how comes in later units.

#### Boundary conditions

| Condition | What it means for your claim |
| --- | --- |
| Page never touched | No frame of its own, so nothing of it to copy |
| Page swapped to disk | Not in RAM. The capture machine had no swap, so this was not observed |
| One `maps` line | Not necessarily one allocation. In run 2 the 8-page buffer sat inside a 21-page line |
| Reading through `mem` | Can change what is in RAM (next section) |
| Virtual machine | "Physical" means the guest's view of RAM |
| String not found | Absent *in the searched ranges and encodings* only |

**Stop and re-triage if** you cannot name the mapping type of a hit from its `maps` line. Spend 5 minutes matching the address to a range by hand before running anything else.

### Contrasting Cases

#### A. Same virtual address, different frames

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3 · holder from run 1
python3 xlate.py $P $B; python3 xlate.py $C $B
kill -USR1 $C; sleep 1
python3 xlate.py $P $B; python3 xlate.py $C $B
python3 -c "
for p in ($P,$C):
    f=open(f'/proc/{p}/mem','rb',0); f.seek($B); print(p, f.read(17))"
```

Observed:

```text
va=0x7fd3000c9000 present=1 swapped=0 pfn=0x120913 phys=0x120913000
va=0x7fd3000c9000 present=1 swapped=0 pfn=0x120913 phys=0x120913000
va=0x7fd3000c9000 present=1 swapped=0 pfn=0x120913 phys=0x120913000
va=0x7fd3000c9000 present=1 swapped=0 pfn=0x11fb70 phys=0x11fb70000
309 b'CTF04-MARK-7f3a9c'
311 b'CHILD-MARK-7f3a9c'
```

Parent and child first shared a frame. When the child wrote, the kernel gave it a private copy (called **copy-on-write**).

#### B. Different virtual addresses, same frame

Save as `share.py`:

```python
#!/usr/bin/env python3
"""Map an existing file read-only, report the frame behind its first page."""
import ctypes, mmap, os, struct

fd = os.open("marker.txt", os.O_RDONLY)
m = mmap.mmap(fd, 0, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ | mmap.PROT_WRITE)
first = m[0]                                   # touch, never write
va = ctypes.addressof(ctypes.c_char.from_buffer(m))
with open("/proc/self/pagemap", "rb", 0) as pm:
    pm.seek(va // 4096 * 8)
    e, = struct.unpack("<Q", pm.read(8))
print(f"pid={os.getpid()} va={va:#x} file_backed={e >> 61 & 1} pfn={e & ((1 << 55) - 1):#x}")
```

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3
python3 share.py; python3 share.py
```

Observed:

```text
pid=356 va=0x7fade2f1e000 file_backed=1 pfn=0x107991
pid=357 va=0x7ff913cf8000 file_backed=1 pfn=0x107991
```

Both point at the page-cache frame for the file.

#### C. Mapped, but no frame yet

Save as `lazy.py`:

```python
#!/usr/bin/env python3
"""Mapped is not the same as backed by a frame."""
import ctypes, mmap, struct

m = mmap.mmap(-1, 2 * 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
base = ctypes.addressof(ctypes.c_char.from_buffer(m))

def show(label):
    with open("/proc/self/pagemap", "rb", 0) as pm:
        pm.seek(base // 4096 * 8)
        e0, e1 = struct.unpack("<2Q", pm.read(16))
    print(f"{label:<28} page0 present={e0 >> 63}  page1 present={e1 >> 63}")

show("just mapped")
m[0] = 1
show("after writing page 0")
with open("/proc/self/mem", "rb", 0) as mem:
    mem.seek(base + 4096)
    print("page1 bytes via mem:", mem.read(8))
show("after reading page 1 via mem")
```

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3
python3 lazy.py
```

Observed:

```text
just mapped                  page0 present=0  page1 present=0
after writing page 0         page0 present=1  page1 present=0
page1 bytes via mem: b'\x00\x00\x00\x00\x00\x00\x00\x00'
after reading page 1 via mem page0 present=1  page1 present=1
```

The read itself made page 1 present. **Your instrument can disturb the thing measured.** `scan.py` reads every readable mapping, so it can do this too.

#### Non-example: a zero that is not "frame zero"

```bash
# Base: Ubuntu 24.04 (not Debian) · util-linux 2.39.3 · python3.12 3.12.3
setpriv --reuid=65534 --regid=65534 --clear-groups python3 -c "
import struct,ctypes,mmap
m=mmap.mmap(-1,4096); m[0]=1
b=ctypes.addressof(ctypes.c_char.from_buffer(m))
f=open('/proc/self/pagemap','rb',0); f.seek(b//4096*8); e,=struct.unpack('<Q',f.read(8))
print('uid 65534: present=',e>>63,' pfn=',hex(e&((1<<55)-1)))
"
```

Observed:

```text
uid 65534: present= 1  pfn= 0x0
```

The page is present, but the kernel hides the PFN from users without the `CAP_SYS_ADMIN` privilege. This is **withheld data**, not a location. Clean up your holder processes with `kill $C $P`.

#### Faded example: a public sample image

**Artifact:** the **Cridex** sample (Windows XP SP2, 32-bit), listed on the [Volatility Foundation Memory Samples page](https://www.github.com/volatilityfoundation/volatility/wiki/Memory-Samples) with a download at `http://files.sempersecurus.org/dumps/cridex_memdump.zip`.

> **Handling.** This is an image of a malware-infected machine. Keep it in an isolated VM, in its own empty directory, and execute nothing from it. The link is old, third-party and plain HTTP, and its availability was not checked. Record your download's SHA-256.

**Decision.** *Trigger:* you have a dump and a known string. *Chosen:* a raw byte search that reports offsets. *Rejected for now:* Volatility analysis commands (next units); treating the offset as an address inside a process.

Save as `findoff.py`:

```python
#!/usr/bin/env python3
"""Report every file offset of a string, as ASCII and as UTF-16LE."""
import mmap, sys

path, text = sys.argv[1], sys.argv[2]
with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
    print(f"size={len(m)} bytes")
    for enc in ("ascii", "utf-16-le"):
        needle, hits = text.encode(enc), []
        i = m.find(needle)
        while i != -1:
            hits.append(i)
            i = m.find(needle, i + 1)
        print(f"{enc}: {len(hits)} hit(s)")
        for h in hits[:10]:
            print(f"  offset={h:#x} page={h // 4096:#x} in_page={h % 4096:#x}")
```

First, a plumbing test on your own file (this is **not** the sample):

```bash
# Base: Ubuntu 24.04 (not Debian) · python3.12 3.12.3
python3 findoff.py marker.txt CTF04-MARK-7f3a9c
```

Observed:

```text
size=18 bytes
ascii: 1 hit(s)
  offset=0x0 page=0x0 in_page=0x0
utf-16-le: 0 hit(s)
```

Then the sample. Set `IMG` to the extracted image's full path:

```bash
# Base: Debian stable · python3 (record version) · OUTPUT NOT CAPTURED
sha256sum "$IMG"
python3 -I ~/ctf04-ch07/findoff.py "$IMG" explorer.exe
```

> [!question] Faded steps: predict before running, then fill in
>
> 1. Expected number of hits (none, one, or many), and why?
> 2. Do the first 10 hits sit in neighbouring pages?
> 3. For one hit, what is the claim, its support, and its falsifier?
> 4. What can you **not** conclude?

> [!check]- Answer & Why
>
> 1. [Inference] Many: a Windows program name is likely to be held in several places, in ASCII and in two-byte UTF-16LE. This is a prediction; trust your output over it.
> 2. No contiguity should be assumed. Record the `page=` values and see.
> 3. Claim: "the bytes of `explorer.exe` occur at file offset O of the image with SHA-256 H." Support: your command and output. Falsifier: re-reading offset O of that same file gives different bytes.
> 4. Which process holds it, its virtual address, when it was written, whether a program of that name was running, or whether file offset O equals a physical address. `page=` here is a 4096-byte **file** block, not a confirmed PFN.

**Stop and re-triage if** the download or extraction is not working after 10 minutes. Do not hunt for random mirrors; skip the sample and note it as not examined.

#### Findings ledger

| Claim (live run 1) | Supporting artifact | Would falsify it | Status |
| --- | --- | --- | --- |
| PID 309 held the marker in `[stack]` | `scan.py` hit at `0x7ffc364942d6` | Re-read of that address on the same live process, unchanged, lacks the bytes | Observed |
| Buffer pages 0–7 were not in frame order | `xlate.py` output | PFNs rising in page order | Observed |
| Interpreter made the 4 other anonymous copies | Hits in an unlabelled mapping | Tracing shows another writer | Inferred |
| Marker was never in `[heap]` | One scan found none | A heap hit at any other moment | **Unsupported** (only "not found at scan time") |

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Without looking: a process has virtual address `0x7f14cb213abc`, and its page is in frame `0x12151f`. Give the physical address and explain which part was translated.

> [!check]- Answer & Why  
> `0x12151fabc`. The last three hex digits, `abc`, are the position within the 4096-byte page and are unchanged. The virtual page number `0x7f14cb213` is looked up in that process's page tables and replaced by the PFN `0x12151f`.

> [!question] 2. Discrimination  
> Which is true of each? (a) Two processes show the same virtual address. (b) Two processes show the same PFN. (c) `present=1 pfn=0x0` for an unprivileged user.

> [!check]- Answer & Why  
> (a) Says nothing about sharing: each address is interpreted through its own page tables. (b) They point at the same frame at that moment, hence the same bytes. (c) The PFN is withheld; it does not locate the page.

> [!question] 3. Novel transfer  
> Suppose an image is made by joining the three `System RAM` ranges above end to end with no padding. At what file offset is physical address `0x120913000`?

> [!check]- Answer & Why  
> Range 1 length: `0x9fbff − 0x1000 + 1 = 0x9ec00`. Range 2 length: `0xbff00000`. Position inside range 3: `0x120913000 − 0x100000000 = 0x20913000`. Sum: `0x9ec00 + 0xbff00000 + 0x20913000 = 0xE08B1C00`.
>
> The offset differs from the address by about 1 GiB. The layout here is hypothetical; the point is that you must know it before converting.

> [!question] 4. Negative evidence  
> A teammate searches a dump for a password in ASCII, finds nothing, and writes "the password was never in memory." Repair the statement.

> [!check]- Answer & Why  
> "No ASCII match for the password in this image (hash, size, tool recorded)." It does not cover other encodings, copies split across non-neighbouring frames, data swapped to disk, data no longer in RAM when copied, or moments before the copy was made.

> [!question] 5. Spiral link (ch01.it01)  
> You turned an LBA into a disk byte offset by multiplying by the sector size. What is the memory counterpart, and where does the analogy break?

> [!check]- Answer & Why  
> PFN × 4096 + in-page offset = physical address, just as LBA × sector size gives a byte offset (512 bytes in your MBR exercise). It breaks in two places. An MBR partition is one contiguous run described by a start and a count, while a process's virtual range is translated page by page. And a physical address becomes a **file** offset only once you know the image layout, much as a partition-relative sector needs the partition's start added.

> [!question] 6. Production  
> From memory, list the steps to go from "a live PID and a known string" to "its physical address", with the file used at each step.

> [!check]- Answer & Why  
> (1) `/proc/PID/maps`: find readable ranges. (2) `/proc/PID/mem`: seek to each range and search, giving virtual addresses. (3) `/proc/PID/pagemap`: seek to (address ÷ 4096) × 8, check bit 63, take bits 0–54. (4) PFN × 4096 + (address mod 4096). Needs privilege, and the result holds only for that moment.

### Retention Anchors

**Primitives**

- `maps` = which virtual ranges exist. `mem` = their bytes. `pagemap` = which frame, if any.
- Physical address = PFN × 4096 + in-page offset.
- A physical-memory image is a copy of RAM, organised by location.

**Causal edges**

- Per-process page tables → same virtual address can mean different frames.
- Page-by-page placement → neighbouring virtual data can be scattered.
- Copying and the page cache → one string, many physical locations (and sometimes one frame, many processes).
- No frame in RAM → nothing there to copy.

**Refuted**

- "Virtual address = dump offset."
- "Lower offset = earlier."
- "A dump is a directory-like listing."
- "Strings live on the heap."
- "Not found = never existed."

**Sources**

- [Linux kernel: pagemap (v6.18)](https://www.kernel.org/doc/html/v6.18/admin-guide/mm/pagemap.html)
- [Linux kernel: Yama ptrace scope](https://docs.kernel.org/admin-guide/LSM/Yama.html)
- [Volatility Foundation: Memory Samples](https://www.github.com/volatilityfoundation/volatility/wiki/Memory-Samples)
- [Debian 13.8 release announcement](https://www.debian.org/News/2026/20261121) (current Debian stable point release found; not the capture system)

**Next:** ch07.it02, acquisition, image formats and Volatility 3 symbols.

## Acquisition, Image Formats, and Volatility 3 Symbols

## Acquisition, Image Formats, and Volatility 3 Symbols

### Advance Organizer

**Goal.** Given a memory file you have never seen, do three things before you answer the case question:

1. Name its container format.
2. State how far "one moment in time" can be trusted.
3. Get an *info* plugin to complete under Volatility 3, or show that it cannot and switch tools.

**Refreshers.**

- **ch07.it01:** A dump is a copy of *physical* RAM. To see a process's virtual view you translate addresses through page tables, whose root is the DTB (directory table base).
- **ch00.it01:** Evidence is hashed first and handled read-only, so analysis never writes to the original.

**Three new ideas.**

1. **Image format:** how the dump is laid out in the file (raw, vmem, LiME, crash dump).
2. **Acquisition smear and capture-time anchor:** a live copy is taken over a span of time, and you record that span.
3. **Symbol table (ISF) and banner matching:** the lookup data that tells the tool where the OS keeps its structures.

**Applies when:** every memory case, as the first procedure, before any plugin that answers a question about the system.  
**Timebox (novice):** 60 min. **Stop and re-triage if** no symbol match appears by minute 20.

> [!warning] Provenance of outputs in this unit  
> I did not execute these commands while writing. Every "Observed" line is attributed to a named public source. Where I have no such source, the block says "record yours". Nothing here is an invented tool output.

---

> [!question] Entry Prediction  
> You are handed `cridex.vmem` and told "list the running processes." Before reading on, predict:  
> (1) What is your first command, and why is it not a process-listing plugin?  
> (2) If the file came from a machine that was running during capture, is it a consistent picture of one instant?

> [!check]- Answer & Why  
> (1) Your first commands are hash, format check, then an *info* plugin. A process-listing plugin has to read kernel structures, and it can only do that if it knows their layout. That knowledge comes from a symbol table matched to this exact OS build. Without a match the plugin fails, and a failure can look like "nothing found".  
> (2) Not necessarily. A live copy reads pages over a span of time while the OS keeps changing them. Whether a pause-based capture avoids that depends on the method, which is why you record it.

---

### Conceptual Why + Worked Example

#### Concept 1: Image format (what the file physically is)

**Concrete.** A dump is a photocopy of a very long shelf of numbered boxes. Some copiers add a cover sheet describing the shelf, and some add nothing.

**Representational.**

| Format | Layout on disk | Cheapest way to recognise it | Typical producer |
| --- | --- | --- | --- |
| Raw | Bytes are physical memory. File offset = physical address if no gaps were skipped | No magic number (a fixed identifying byte string); that absence is the clue | dd-style tools |
| vmem | Raw guest RAM, with a metadata sidecar (`.vmss`/`.vmsn`) | Extension plus sidecar files in the same folder | VMware suspend/snapshot |
| LiME | Repeating *32-byte header + range bytes*; header starts with magic `45 4d 69 4c` ("EMiL") | First 4 bytes | LiME kernel module (Linux, open source) |
| Windows crash dump | Header, then page data | ASCII `PAGEDUMP` (32-bit) or `PAGEDU64` (64-bit) at offset 0 | Windows crash/full-dump tools |

Volatility 3 knows the VMware sidecar convention. Public lab output shows it warning when no metadata file sits beside a `.vmem`: Volatility 3 prints a warning that no metadata file was found alongside the VMEM file. Treat that warning as information about your *evidence folder*, not as a crash. [tryhackme](https://tryhackme.com/room/volatilityessentials)

**Abstract rule.** Identify the container before the contents. Use sidecar files, then the first 16 bytes (hexdump skills from CTF 01). Record the absence of a magic as a *scoped* result: "no LiME or crash magic in bytes 0–15."

#### Concept 2: Acquisition smear and the capture-time anchor

**Concrete.** Scan a page on a slow flatbed scanner while someone keeps writing on it. The top of the scan shows the page as it was early on, and the bottom shows it later. No instant matches the whole image.

**Representational.** The OS is still running while a live copy reads pages in order:

| Moment | What the copier reads | What the OS does meanwhile |
| --- | --- | --- |
| $t_1$ | Page A: a table listing 10 items | — |
| between | — | Creates an 11th item; updates page A and writes page B |
| $t_3$ | Page B: details of the 11th item | — |

The copy holds the 10-item table *and* the 11th item's details. The two pages never coexisted in that state, so any link between them is untrustworthy.

**Abstract rule.** A live capture covers an interval $[t_{start}, t_{end}]$, not a point. A hypervisor *pause* (VMware suspend) freezes the guest. An *in-guest* tool (LiME, WinPmem) runs inside the system it is copying. The **capture-time anchor** is what you write at acquisition: tool and version, method, start and end, which clock was used, and its measured offset from UTC (clock skew as a bounded error, from earlier chapters).

> [!note] No anchor, no timing claim  
> I found no record in the sources I retrieved of how `cridex.vmem` was captured. [Unverified] Without that record, "consistent instant" is **unsupported** for this file, and you must not assume it.

#### Concept 3: Symbol tables (ISF) and banner matching

**Concrete.** Every street map has coordinates, but they only help if the map is of *your* city.

**Representational.** CTF 01 taught you that struct field offsets sit at fixed byte positions *for one compiled layout*. A different OS build moves them. An **ISF** (Intermediate Symbol Format) file is a JSON description of one build: struct sizes and field offsets, base types, enums, and named symbol addresses. The match key differs by OS:

| OS | Key Volatility 3 uses | ISF location pattern |
| --- | --- | --- |
| Windows | PDB (Microsoft debug-symbol file) name + GUID + age of the kernel found in the dump | `symbols/windows/<pdbname>/<GUID>-<age>.json.xz` |
| Linux / macOS | **Banner**: the kernel's version string found in memory (the `banners.Banners` plugin prints it) | ISF built for that exact kernel, usually with `dwarf2json` |

A public JPCERT/CC walkthrough shows the Windows pattern. It places the converted symbol file under a `ntkrnlmp.pdb` folder inside the symbols directory, then runs `windows.info` with a `-s` option pointing at the symbol directory. The official PyPI page also says to run `windows.info` first to confirm Volatility supports the sample, and it links an official Windows symbol pack. [jpcert](https://blogs.jpcert.or.jp/en/2021/09/volatility3_offline.html)[pypi](https://www.pypi.org/project/volatility3)

**Abstract rule.** Same OS family is not enough. The identifier must match the *build*. If it does not, plugins that read kernel structures cannot run.

---

#### Worked Example: `cridex.vmem`

**Artifact:** `cridex.vmem`, the Windows XP "Malware – Cridex" sample. It is distributed through the Volatility Foundation's Memory-Samples wiki page, under the "Malware - Cridex" description.  
**Environment:** Kali rolling. **Chosen:** info plugin first. **Rejected:** guessing a profile. [packtpub](https://subscription.packtpub.com/book/security/9781788625005/7/ch07lvl1sec48/downloading-test-images-for-use-with-volatility)

```mermaid
flowchart TD
  A["Dump + question"] --> B["Hash, set read-only, log it"]
  B --> C["Format check: sidecar files, first 16 bytes"]
  C --> D["Run info plugin"]
  D -->|"prints kernel base and DTB"| E["Symbols matched: record OS and build"]
  D -->|"Unsatisfied requirement ... symbols"| F["Obtain or build ISF for the exact identifier"]
  F -->|"match before minute 20"| E
  F -->|"no match at minute 20"| G["Re-triage: Volatility 2.6 in labeled Py2.7 container"]
  E --> H["Content plugins allowed; absence claims only from completed runs"]
  G --> H
```

**Step 1: Preserve** *(triggered by: new evidence file; rejected: opening it in any tool first)*

```bash
# Base: Kali rolling | Package: coreutils (preinstalled)
mkdir -p ~/ctf04/cridex && cd ~/ctf04/cridex
# Put cridex.vmem here. If it arrives zipped, unzip first and hash the extracted file.
chmod a-w cridex.vmem
sha256sum cridex.vmem | tee cridex.vmem.sha256
ls -l
```

Observed: record yours. I did not compute a hash and will not print one. The `ls -l` also shows whether `.vmss`/`.vmsn` sidecars exist.  
*Why:* Any later claim cites "image with hash H". Without H it cannot be defended (ch00.it01).

**Step 2: Format check** *(cheapest discriminating artifact; rejected: running the heavy tool to find out)*

```bash
# Base: Kali rolling | Package: xxd (vim-common)
xxd -l 16 cridex.vmem
```

Observed: record yours.  
Log it as: "bytes 0–15 contain neither `45 4d 69 4c` nor `PAGEDUMP`/`PAGEDU64`, so it is raw-style." Add the scope: "no deeper search was made."

**Step 3: Install and run the info plugin** *(triggered by: Windows suspected; rejected: guessing a profile)*

```bash
# Base: Kali rolling | Package: volatility3 from PyPI (record the version you get)
python3 -m venv ~/venv-vol3 && . ~/venv-vol3/bin/activate
pip install volatility3
pip show volatility3 | sed -n '1,2p'        # records Name and Version
vol -f ~/ctf04/cridex/cridex.vmem windows.info
```

Observed (public write-up, not mine): a TryHackMe walkthrough ran `windows.info` on `cridex.vmem` under Volatility 3 and recorded Kernel Base 0x804d7000 and DTB 0x2fe000.  
*Why this plugin first:* It succeeds only if symbols resolve, so it doubles as a support test. "Kernel Base" is where the OS kernel is loaded. The DTB is the page-table root from ch07.it01.  
*Why not guess a profile:* Volatility 2 used profiles, and its own imageinfo output is a ranked suggestion, as Step 5 shows. In Volatility 3, symbols are the mechanism, and the info plugin tells you whether they matched. [github](https://0xskar.github.io/posts/TryHackMe-Volatility)

**Step 4 (branch): No match, so supply symbols** *(triggered by: "Unsatisfied requirement … nt_symbols")*

```bash
# Option A (needs internet; official pack from the PyPI page)
mkdir -p ~/vol3-symbols && cd ~/vol3-symbols
wget https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip
unzip -q windows.zip     # [Unverified: check that a windows/ subtree appears and covers your build]
vol -s ~/vol3-symbols -vvv -f ~/ctf04/cridex/cridex.vmem windows.info
```

Option B is to convert the PDB yourself. Do not type the converter command from memory. `-vvv` makes Volatility 3 print the exact `pdbconv` command with the right GUID, which you then copy.  
*Network note:* On a Windows image, Volatility 3 may contact Microsoft's symbol server with the kernel's identifier. A university lab transcript shows verbose output of an attempted PDB download from msdl.microsoft.com. On a real case, check policy before letting that happen. Air-gapped machines need the pack or a pre-converted file.  
**Gate:** If no symbol match by minute 20, go to Step 5. [unizar](https://webdiis.unizar.es/~ricardo/cyb1-jss-25/laboratories/4-plugin-development.pdf)

**Step 5 (fallback): Volatility 2.6 in a labeled legacy container** *(triggered by: gate reached, OS too old or no ISF available)*

```bash
# Base: Docker Hub python:2.7 (LEGACY, Python 2.7, end-of-life; evidence mounted read-only)
docker run --rm -it -v "$HOME/ctf04/cridex:/evidence:ro" python:2.7 bash
# inside the container:
git clone --branch 2.6.1 https://github.com/volatilityfoundation/volatility.git /vol2
#   [Unverified: tag name; use the project's 2.6.1 release archive if the tag is absent]
cd /vol2 && python2.7 vol.py -f /evidence/cridex.vmem imageinfo
```

Observed (public write-ups): imageinfo on this file suggests WinXPSP2x86 or WinXPSP3x86, instantiated with WinXPSP2x86. Another write-up on the same file also lists a PAE address space, DTB 0x2fe000, KDBG 0x80545ae0, and an "Image Type (Service Pack)" of 3.  
*Why the profile is not trusted yet:* The suggestion says SP2 or SP3, and the service-pack field says 3. That is a ranked heuristic. Confirm it with a plugin that *completes*: [github](https://lougerard.github.io/me/posts/THM-bpvolatility)[github](https://github.com/LaGelee/Writeups-for-all/blob/main/TryHackMe/THM_Volatility_WALKTHROUGH_WRITEUP.md)

```bash
python2.7 vol.py -f /evidence/cridex.vmem --profile=WinXPSP2x86 pslist
```

Observed: a public walkthrough shows this run printing the column header Offset(V), Name, PID, PPID, Thds, Hnds, Sess, followed by rows. Reading those rows is the next unit's job. [medium](https://medium.com/@zemelusa/first-steps-to-volatile-memory-analysis-dcbd4d2d56a1)

**Step 6: Write findings as claim, support, falsifier, status**

| Claim (one sentence) | Supporting artifact | Falsifying artifact | Status you may assign |
| --- | --- | --- | --- |
| The file is raw-style, with no LiME or crash header | `xxd` bytes 0–15 (scope: first 16 bytes only) | `45 4d 69 4c` or `PAGEDUMP`/`PAGEDU64` at offset 0 | Observed, after your run |
| The guest is 32-bit Windows XP with PAE | Your `windows.info` or `imageinfo` output; public write-ups agree | A different architecture or NT version in your own output | Inferred until your run completes, then observed |
| The capture is one consistent instant | None retrieved | Any acquisition note showing a live in-guest method | **Unsupported** (no capture-time anchor) |

---

### Faded Example

A real public transcript from the JPCERT/CC blog (sample `test.mem`) hits the symbol failure and prints a hint:

```plaintext
Unsatisfied requirement plugins.Info.nt_symbols: Windows kernel symbols
...
The symbols can be downloaded later using pdbconv.py -p ntkrnlmp.pdb -g 15B12C74F0E177581B6B27DD4C5022C21
```

The same post shows a resulting file named 15B12C74F0E177581B6B27DD4C5022C2-1.json.xz stored under `symbol-dir/windows/ntkrnlmp.pdb/`, used by running `windows.info` with `-s symbols-dir`. [jpcert](https://blogs.jpcert.or.jp/en/2021/09/volatility3_offline.html)

Fill in the blanks:

1. The `-g` value is GUID + age run together. The GUID is ______ and the age is ______.
2. The destination file path (relative to the symbols directory) is ______.
3. The command to retry is ______.
4. The log entry for the failed first run reads ______ (claim, status, what would change it).

> [!question] Your turn  
> Complete 1–4 on paper before opening the answer.

> [!check]- Answer & Why
>
> 1. GUID = `15B12C74F0E177581B6B27DD4C5022C2` (32 hex digits), age = `1`.
> 2. `windows/ntkrnlmp.pdb/15B12C74F0E177581B6B27DD4C5022C2-1.json.xz`. The filename must carry the identifier exactly. [Inference] Volatility 3 selects by identifier, not by "closest build".
> 3. `vol -s symbols-dir -f test.mem windows.info`.
> 4. "Claim: this image's kernel build could not be identified. Status: unsupported. Support: stderr showing the unsatisfied nt_symbols requirement. Falsified by: a completed `windows.info` run with the symbol directory." The failed run is a fact about your tooling, not about the image.

---

### Boundary Conditions & Failure Modes

**Named wrong hypothesis (failed path).** *"The plugin returned nothing, so the process is absent."*

- **Killing evidence:** The stderr contains "Unsatisfied requirement … Windows kernel symbols". The plugin never ran against the kernel, so it could not have looked for anything.
- **Misconception corrected:** "Any Volatility plugin runs on any image without symbols."
- **Rule:** An absence statement needs a *completed* run, the image hash, the symbol identifier, and the search scope. "Not listed by plugin P, run X, image hash H, symbols S" is a result. An error is not.

| Situation | Why the procedure breaks | Action |
| --- | --- | --- |
| Near-miss build (wrong GUID or banner) | No exact ISF, so requirements stay unsatisfied | Get the exact identifier from `-vvv` or the banner |
| `.vmem` with no sidecar | Vol 3 warns about missing metadata (see above) | Look for `.vmss`/`.vmsn`; note it in the log |
| Old OS, missing symbols, or no Vol 3 equivalent | Not every Volatility 2 capability exists in 3 | Labeled Vol 2.6 container after the minute-20 gate |
| Live in-guest capture | Smear cannot be removed afterwards | Carry an interval, not a point, into every later claim |
| `imageinfo` suggests two profiles | It is a ranked heuristic | Confirm with a plugin that completes |

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem A (unassisted)  
> A public university lab runs `vol3 -f alina1G.elf windows.info` under Volatility 3 1.0.1. The output shows an "Automagic exception" about an offset outside the buffer boundaries, then "Unsatisfied requirement plugins.Info.nt_symbols". A teammate wants to report "no suspicious process is present." (a) What is the status of that claim? (b) What do you do in the first 20 minutes?

> [!check]- Answer & Why  
> (a) **Unsupported.** The lab shows exactly this failure, and its verbose rerun attempts a symbol download from Microsoft's server. No content plugin has completed, so nothing was searched. [Inference] The "automagic exception" is the kernel scan failing partway, a symptom of the missing symbols rather than evidence about the image.  
> (b) Hash and set read-only, record the format (`.elf` is a fifth container shape, so apply the same first-bytes and sidecar method), rerun with `-vvv`, and copy the printed identifier. The lab's fix was to convert the matching PDB and place the resulting `.json.xz` under `windows/ntkrnlmp.pdb/` in the symbols directory, after which `windows.info` succeeds. If that fails by minute 20, re-triage to the Vol 2.6 container. [unizar](https://webdiis.unizar.es/~ricardo/cyb1-jss-25/laboratories/4-plugin-development.pdf)[unizar](https://webdiis.unizar.es/~ricardo/sbc-2022/malware-memory-forensics/laboratories/lab3_plugin_development.pdf)

> [!question] Problem B (transfer: Linux image)  
> You receive a LiME file from a running Linux server. A Volatility 3 log shows a Linux plugin with "Symbol table requirement not yet fulfilled: …kernel.symbol_table_name". (a) Which key do you match, and how do you find it? (b) What must the capture-time anchor contain? (c) A colleague writes "no connection existed at 14:02:00 exactly." Is that allowed?

> [!check]- Answer & Why  
> (a) A public Volatility 3 debug log shows a symbol-table requirement for a Linux plugin reported as not yet fulfilled. For Linux the key is the kernel **banner**. Run `banners.Banners`, then obtain or build an ISF for that exact kernel (`dwarf2json` against matching debug symbols). [Unverified] Community ISF collections exist, so check coverage for that build. A public gist also shows a Linux plugin failing on `kernel.layer_name` alongside `symbol_table_name` (its output lists both requirements as unsatisfied). [Inference] On Linux, address translation also depends on the symbols, so both can fail together.  
> (b) Tool and version, the in-guest method (so the system ran during copying), start and end times, the clock used, and its offset from UTC. First check that the file begins `45 4d 69 4c`.  
> (c) **Not allowed.** A live in-guest capture is a smeared interval. Allowed wording: "Not observed in this image, interval $[t_{start}, t_{end}]$, per plugin P run Y, symbols S." Even that holds only for plugins that completed. [github](https://www.github.com/volatilityfoundation/volatility/issues/862)[github](https://gist.github.com/dciftci)

---

### Retention Anchors

**Decision triggers**

- New dump → hash, `chmod a-w`, log. Then check sidecars and the first 16 bytes.
- Windows suspected → `windows.info` first. Linux suspected → `banners.Banners` first.
- "Unsatisfied requirement …" → supply or build the exact ISF. Start your 20-minute gate when this first appears.
- Gate reached → labeled Vol 2.6 container, then confirm the profile with a completed plugin.

**Invariants**

- Identify the container, then the OS build, then run content plugins.
- Every finding has one sentence, a supporting artifact, a falsifying artifact, and a status (observed / inferred / unsupported).
- A live capture is an interval. With no anchor recorded, say "unknown".

**Error traps**

- Reading a failed run as an empty result.
- Treating `imageinfo`'s suggestion as a fact.
- Assuming "same OS" means "same build" for symbols.
- Assuming a `.vmem` is consistent without knowing it was paused.
- Letting Volatility 3 fetch symbols from the internet on a real case without checking policy.

**Forward link:** ch07.it03 compares ways of enumerating processes. It assumes you now have a completed info run, a recorded symbol identifier, and a capture-time anchor (or an explicit "unknown").

## Process Enumeration: pslist vs psscan vs pstree

## Process Enumeration: pslist vs psscan vs pstree

### Advance Organizer

**Where you are.** Unit 28 of 38, Memory Forensics I. In the last unit you captured a memory image and matched it to the right symbol tables (ISF), so Volatility 3 can read kernel structures. Now you ask the first real question of any memory case: **which programs were running?**

**New words, defined before use:**

- **Process:** one running instance of a program. It has a **PID** (process ID) and a **PPID** (the PID of the process that started it).
- **EPROCESS:** the kernel's own record for one process. Every plugin below is a different way of finding these records.
- **Linked-list walking:** Windows chains EPROCESS records together, each pointing to the next. `pslist` starts at the list head and follows the pointers.
- **Pool scanning:** the kernel allocates records from a region called the pool, and each allocation carries a short tag. `psscan` ignores the pointers and sweeps memory looking for that tag.
- **ExitTime:** a timestamp in the record, set when the process ends. An empty ExitTime means the record never saw an exit.

**Problem solved.** Two plugins can disagree, and the disagreement has more than one cause. You will learn to read that disagreement, plus one more signal, the parent-child edge in `pstree`, without jumping to "malware."

> [!question] Entry Prediction  
> `psscan` lists a process that `pslist` does not. Name **two different explanations**, and one **field in that record** that separates them. Commit before opening the answer.

> [!check]- Answer & Why  
> Explanation A: the process **terminated**, but its record had not been freed yet. Explanation B: the record was **unlinked or hidden** from the list while the process was still live. The field is **ExitTime**. Set means A. Empty is a candidate for B, and needs a second artifact.  
> The Volatility reference says `psscan` can find processes that previously terminated as well as ones hidden or unlinked by a rootkit. It also says a non-empty exit time is a sign a process may no longer be active. Since one plugin output has two causes, you need a field that separates them. Otherwise "not in pslist" proves nothing. [github](https://github.com/volatilityfoundation/volatility/wiki/Command%20Reference)

### Concrete-to-Abstract Model

**Provenance, read first.** The checks below are what I did and did not do.

- *Verified by me:* I installed `volatility3` from PyPI in a sandbox, not Kali. `vol -h` printed `Volatility 3 Framework 2.28.2`. In that version's source, `windows.pslist`, `windows.psscan` and `windows.pstree` all expose PID, PPID, ImageFileName, CreateTime and ExitTime. I also read this docstring in the pslist code: it warns that terminated processes can remain in the process list because of smear or handle leaks.
- *Not verified by me:* I could not download `cridex.vmem`, so I never ran Volatility 3 on it. Every "observed output" below is **published third-party output** (mostly Volatility 2.6.1) with its source named. Record your own run in your notes before trusting mine.

**Concrete case: cridex.vmem.** This is a public RAM image of a Windows XP machine infected with the Cridex banking trojan, acquired 2012-07-22. The dataset card gives its size as 536,870,912 bytes and its SHA-256 as 02a63be2…7e8d, and traces it to the Volatility Foundation samples. Run `sha256sum` and compare, using the hash as your integrity witness. [huggingface](https://huggingface.co/datasets/jhenning/dfir-validation-data)

Published `pslist` rows, tail of the listing, columns trimmed. Source: a TryHackMe writeup running Volatility 2.6.1 with profile WinXPSP2x86. [github](https://github.com/LaGelee/Writeups-for-all/blob/main/TryHackMe/THM_Volatility_WALKTHROUGH_WRITEUP.md)

| Name | PID | PPID | Thds | Start (UTC) |
| --- | --- | --- | --- | --- |
| svchost.exe | 1220 | 652 | 15 | 2012-07-22 02:42:35 |
| explorer.exe | 1484 | 1464 | 17 | 2012-07-22 02:42:36 |
| spoolsv.exe | 1512 | 652 | 14 | 2012-07-22 02:42:36 |
| reader_sl.exe | 1640 | 1484 | 5 | 2012-07-22 02:42:36 |
| alg.exe | 788 | 652 | 7 | 2012-07-22 02:43:01 |
| wuauclt.exe | 1136 | 1004 | 8 | 2012-07-22 02:43:46 |

**Representational model.** Two finders look at the same kernel memory by different routes.

```mermaid
flowchart TD
  A[Run pslist and psscan, compare PID sets] --> B{Same PIDs in both?}
  B -- same --> C[No list-level difference. Re-triage: evidence beyond the lists]
  B -- psscan-only row --> D{ExitTime set on that record?}
  D -- set --> E[Terminated, record not yet freed]
  D -- empty --> F[Candidate hidden or unlinked. Needs a second artifact]
  B -- pslist-only row --> G[Pool tag damaged or smear. Inference: verify]
  B -- pslist row with ExitTime --> H[Terminated but still linked]
```

**Invariant.** `pslist` answers "what does the kernel's chain say?" `psscan` answers "what record-shaped objects remain in memory?" Neither answers "what was running?" ExitTime is what turns a difference into a decision.

### Worked → Faded Practice + Misconception Repair

> **Decision card (Kali rolling, Volatility 3).** *Triggering artifact:* you need the process inventory of an unknown image. *Chosen:* `psscan` compared against `pslist`, then an ExitTime check on every disagreement. *Rejected:* `pslist` alone. Reason: the Volatility reference says `pslist` does not detect hidden or unlinked processes, so one plugin cannot show you its own blind spot. *Timebox:* 60 minutes for a novice. *Stop and re-triage if:* both lists agree and a process still seems suspicious. Then move to network and command-line evidence (later units). Also stop at 15 minutes if the symbol step from ch07.it02 fails. [github](https://github.com/volatilityfoundation/volatility/wiki/Command%20Reference)

```bash
# Base image: Kali rolling (assumed). I did NOT run this on Kali or on the sample.
python3 -m venv ~/v3 && . ~/v3/bin/activate && pip install volatility3
vol -h | head -1      # observed by me (sandbox): Volatility 3 Framework 2.28.2
sha256sum cridex.vmem # compare with the dataset card's hash above
vol -f cridex.vmem windows.pslist  > pslist.txt
vol -f cridex.vmem windows.psscan  > psscan.txt
vol -f cridex.vmem windows.pstree  > pstree.txt
for f in pslist psscan; do awk '$1 ~ /^[0-9]+$/ {print $1}' $f.txt | sort -n > $f.pids; done
comm -3 pslist.pids psscan.pids   # empty output = identical PID sets
```

The `awk` line assumes PID is the first column, which I believe is true but have not checked on this image. The `comm` result for cridex is **[Unverified by me]**. The published expectation is an empty diff. One writeup reports no False flags in the pslist or psscan columns of `psxview`. Free equivalent if Volatility 3 cannot read this XP image: Volatility 2 (archived May 2025, needs Python 2). Label any output from it as Volatility 2. [hawaii](https://westoahu.hawaii.edu/cyber/?p=10167)

**Worked example, step by step.**

1. *Observe:* the lists agree, so the diff is empty (published). Hypothesis "a hidden process exists" gets no support at the list level.
2. *Read the parent edge:* `reader_sl.exe` (1640) has PPID 1484, which is `explorer.exe`. Explorer is the normal parent of programs a user or the desktop launches, so the edge is **plausible** [Inference: general Windows knowledge].
3. *Check timing:* parent and child start in the same second (02:42:36). A child cannot start before its parent, and this fits.
4. *Write the ledger line:* "`reader_sl.exe` is a child of `explorer.exe`" is *observed*. "This process is malicious" is *unsupported*.

**The failed path, with evidence.** One published writeup claims `psxview` showed `reader_sl.exe` hidden from the standard process list. That is the claim. But the same process is a row in `pslist` (PID 1640), and the published `psxview` row shows True in every column. A process that appears in the list is, by definition, not hidden from it. The suspicion came from reading the name, not the evidence. [medium](https://medium.com/@dorathychristopher/memory-forensics-investigation-4a438971addd)[github](https://github.com/LaGelee/Writeups-for-all/blob/main/TryHackMe/THM_Volatility_WALKTHROUGH_WRITEUP.md)

**Claim, support and falsifier ledger** (spiral from ch00.it04):

| Claim (one sentence) | Supporting artifact | Falsifying artifact | Status |
| --- | --- | --- | --- |
| `reader_sl.exe` is linked in the active list | pslist row, PID 1640 | row absent in your own run | observed (published) |
| psscan finds no process that pslist lacks | `comm` diff empty | any PID printed by `comm` | observed within scope: these two plugins, this image |
| No process in the image is hidden | none | a record with its pool tag overwritten | unsupported |

The last row is a scoped absence. The Volatility reference notes that a rootkit can still evade pool-tag scanning by overwriting the tag values. "psscan found nothing extra" is a result. "Nothing is hidden" is not. [github](https://github.com/volatilityfoundation/volatility/wiki/Command%20Reference)

> [!question] Faded step (published rows, Volatility 2.4, `win7_trial_64bit.raw`, columns trimmed)  
> `regsvr32.exe`, PID 1180, PPID 1652, Thds 0, Start `2012-02-22 20:03:05`, Exit `2012-02-22 20:03:08`. It is **in `pslist`**. Is it running? What does the Exit field tell you, and what does it do to the claim "in pslist means running"?

> [!check]- Answer & Why  
> It is not running. The Exit field is set, so it ran about 3 seconds (compare two times in the **same row** only). Its thread count is 0. The reference page uses this very row as an example of a terminated process that is still in the "active" list. Presence in `pslist` is a statement about the chain, not about whether the process is alive. Use ExitTime, not list membership, to decide. [github](https://github.com/volatilityfoundation/volatility/wiki/Command%20Reference)

> [!question] Faded step 2 (lab, you record the result)  
> `explorer.exe` (1484) has PPID 1464, and 1464 is not among the published rows. Before writing "parent missing," run `windows.psscan` and search for PID 1464. State what each outcome (found with ExitTime, found without, not found) would let you claim. I have not seen this output; the result is yours.

> [!check]- Answer & Why  
> Found with ExitTime set: the parent exited before capture (supports "terminated parent"). Found with empty ExitTime: a live-looking record missing from the chain, which is a hidden-candidate and needs a second artifact. Not found: you may write only "no record of PID 1464 found by pslist or psscan," scoped to those two plugins. The record could have been overwritten, which is a different cause than never existing. Treating a missing parent as automatic evidence of malice is the same error as the name-based suspicion above.

**Misconceptions repaired.**

- *"Absence from pslist proves a process was hidden."* False twice over. Terminated processes can be unlinked, and terminated ones can stay linked.
- *"A suspicious process name proves malice."* False. Parent-child reading **raises a question**. It never answers it. Compare a published edge from the same wiki image: `rundll32.exe` 2016 under `svchost.exe` 568. That is worth a ledger line, not a verdict [Inference].

### Exit Check (Production & Transfer)

> [!question] Production  
> In your own words, why can `pslist` and `psscan` disagree, and why is ExitTime the tie-breaker? Then: in an image you have never seen, `pslist` and `psscan` return identical PID sets, yet one process still looks wrong. State two things you may claim and one thing you may not.

> [!check]- Answer & Why  
> They disagree because one follows pointers (editable by a rootkit, left stale by terminated processes) and the other recognizes record shapes (finds leftovers and unlinked records, but can be fooled by overwritten tags). ExitTime separates "ended" from "still live but missing."  
> You may claim: (1) the two enumeration methods agree on the PID set; (2) the parent-child edge and start times as observed facts. You may **not** claim "nothing is hidden" or "this process is benign or malicious." Then re-triage to evidence beyond the lists, per the timebox rule.

> [!question] Transfer  
> A new image gives a `psscan` row `svchost.exe`, PID 3300, with empty ExitTime, absent from `pslist`. Its PPID is a PID that appears in neither list. List the two ledger claims you can write now, and the artifact that would falsify the more serious one.

> [!check]- Answer & Why  
> Claims: (1) "PID 3300 appears in psscan but not pslist" (observed). (2) "PID 3300's record shows no exit" (observed). A serious claim, "PID 3300 was hidden while running," is only *inferred*. Falsifier: a second artifact showing that the record is stale. A missing parent also fits a harmless story. The empty ExitTime makes it a candidate, not a finding.

### Retention Anchors

- **Primitives:** pslist = walk the chain. psscan = scan memory for process records. pstree = the same chain data, arranged by PPID. ExitTime = the record's own statement that the process ended.
- **Causal edges:** a terminated process may stay linked (pslist shows it with ExitTime). It may be unlinked but still scannable (psscan shows it). A hidden live process is the candidate that remains after both checks.
- **Boundary conditions:** identical lists prove list agreement, not absence of hiding. A plausible parent edge proves nothing about intent. Every ledger line needs both a supporting and a falsifying artifact, plus a status of observed, inferred or unsupported.
- **Time rule:** 60 minutes. If both lists agree and the process still seems suspicious, go to network and command-line evidence (next unit onward).

## Network, Handles, and File Objects in Memory

## Network, Handles, and File Objects in Memory

### Advance Organizer

**Where you are.** This is Chapter 7, unit 29 of 38. In ch07.it03 you learned that `pslist` walks the kernel's live process list while `psscan` scans raw memory for process records. A process that has exited or been unlinked can therefore appear in one and not the other. You also know network layering: a TCP connection is two (address, port) endpoints plus a protocol. This unit applies the same walk-versus-scan idea to network records, then adds two more kinds of kernel record.

**The problem.** The case question is "what did the user exfiltrate, and when?" A memory image holds *records of kernel objects*, not a transcript. For each record you must say which sentence it supports and which it cannot.

**Three new terms** (all defined here, in plain words):

- **Connection entry / socket entry.** A kernel record of a network endpoint. A *socket* is an endpoint a program created. A *connection* is a socket joined to one specific remote address. Both carry fields such as addresses, ports, and the owning process ID (PID).
- **Handle.** A small number a process uses to refer to a kernel object it has open (a file, a registry key, a socket). Each process has a *handle table*, and `Hnds` in `pslist` counts its entries.
- **File object.** The kernel's in-memory record that some code opened a path. It holds the name, access flags, and counters. It does not hold the file's contents.

> [!warning] Provenance and environment (read before running anything)  
> **Artifact:** `cridex.vmem`, a retired public Volatility Foundation sample of a Cridex trojan infection. Per `imageinfo`, the suggested profiles are WinXPSP2x86 and WinXPSP3x86, so this is Windows XP.  
> **Plan change, with evidence.** The planned tool was `netscan`. A public notes file on this same image records that `netscan` is not supported on this XP profile. A Volatility 3 walkthrough reaches the same dead end after `windows.info` succeeds on the image. The version table in the Volatility 3 v1.0.0 `netscan` source excerpt starts at Windows Vista builds. The same technique (scan memory for network records) is exposed on XP as `connscan` and `sockets` in Volatility 2.6.x.  
> **I did not execute these commands.** Every output block below is quoted from a public write-up of this same image, with the source named. Re-run each command and diff it against the quote. Record the version banner your tool prints.  
> **Timebox:** 60 minutes for a novice. Stop-and-re-triage conditions are given per step. [first steps to volatile memory analysis dcbd4d2d56a1 +3](https://medium.com/@zemelusa/first-steps-to-volatile-memory-analysis-dcbd4d2d56a1)

> [!question] Entry Prediction  
> On `cridex.vmem`, a scan for TCP connection records finds **two** entries, both owned by PID 1484, on local ports 1037 and 1038. A walk of the live connection list shows only **one** (port 1038). Predict which explanation is most likely, and what you would check next:  
> (a) one connection closed, but its record still sits in memory;  
> (b) the scan double-counted one connection;  
> (c) malware hid one connection from the list.

> [!check]- Answer & Why  
> **(a) is the leading hypothesis, and its status is *inferred*, not observed.** It is the same pattern as `psscan` finding a process `pslist` misses. A scan reads raw memory, which can still hold a record the kernel has stopped listing. (b) is unlikely because the two entries differ in local port and remote IP. (c) produces the same list-versus-scan pattern, so the two outputs alone cannot exclude it. The next check is whether any other structure (the socket list, process records) disagrees with the live list.

---

### Concrete-to-Abstract Model

**Concrete case.** Here is what each plugin printed for `cridex.vmem`, with `Hnds` taken from `pslist`.

The `connscan` run prints two connection rows with the columns Offset(P), Local Address, Remote Address, and Pid. [scribd](https://www.scribd.com/document/432497071/Cridex-Malware-Memory-Analysis)

```text
# Kali rolling | Volatility 2.6.x (Python 2) | quoted from a public write-up, not re-run here
$ python2 vol.py -f cridex.vmem --profile=WinXPSP2x86 connscan
Offset(P)  Local Address             Remote Address            Pid
---------- ------------------------- ------------------------- ---
0x02087620 172.16.112.128:1038       41.168.5.140:8080         1484
0x023a8008 172.16.112.128:1037       125.19.103.198:8080       1484
```

The `pslist` run in a public walkthrough shows the owner as explorer.exe, PID 1484, parent 1464, 415 handles, start 2012-07-22 02:42:36 UTC. [github](https://github.com/LaGelee/Writeups-for-all/blob/main/TryHackMe/THM_Volatility_WALKTHROUGH_WRITEUP.md)

```text
$ python2 vol.py -f cridex.vmem --profile=WinXPSP2x86 pslist     (selected rows; Hnds is column 6)
0x821dea70 explorer.exe  1484 1464 17 415 0 0 2012-07-22 02:42:36 UTC+0000
0x81e7bda0 reader_sl.exe 1640 1484  5  39 0 0 2012-07-22 02:42:36 UTC+0000
```

The `sockets` listing includes a row for PID 1484 on port 1038, protocol 6 (TCP). The retrieved copy cut off its Create Time column, so I do not reproduce a value for it. [medium](https://medium.com/@zemelusa/first-steps-to-volatile-memory-analysis-dcbd4d2d56a1)

```text
0x82240d08     1484   1038      6 TCP             0.0.0.0
```

**Representational model.** Each box is a separate kernel record. Dashed arrows point at things the records do not contain.

```mermaid
flowchart LR
  P["Process record<br/>explorer.exe PID 1484<br/>start 02:42:36 UTC"]
  C["Connection entry<br/>172.16.112.128:1038 to 41.168.5.140:8080<br/>owner PID 1484"]
  S["Socket entry<br/>PID 1484 port 1038 TCP<br/>has a Create Time column"]
  H["Handle table<br/>415 entries"]
  F["File object<br/>path + access flags + counters"]
  X1["Bytes sent / payload"]
  X2["Disk presence / who opened / when"]
  P -->|"PID field names owner"| C
  P -->|"PID field names owner"| S
  P -->|"holds"| H
  H -->|"points at open objects"| F
  C -.->|"not stored"| X1
  F -.->|"not stored"| X2
```

**Abstract invariant.** A kernel-record listing proves that *a record with those field values existed in RAM*. Every claim beyond the printed fields (bytes moved, content, intent, disk presence, a person) needs a different artifact.

---

### Worked -> Faded Practice + Misconception Repair

#### Worked example: attribute the connection (≈ 35 min)

**Step 1: fix the OS before choosing a plugin (≈ 5 min).** Run `imageinfo`. The write-up output reports DTB 0x2fe000 and KDBG 0x80545ae0 alongside the XP profile suggestion. Those are the same values quoted in the profile line above. With Volatility 3, `windows.info` also works here. Its reported kernel base is 0x804d7000 with Is64Bit False and IsPAE True. [medium](https://medium.com/@zemelusa/first-steps-to-volatile-memory-analysis-dcbd4d2d56a1)[github](https://0xskar.github.io/posts/TryHackMe-Volatility)

- **Decision:** XP means the XP-era scan plugins (`connscan`, `sockets`).
- **Rejected:** `netscan`, which is unsupported on this OS (see the provenance note).
- **Rejected:** searching raw bytes for the IP address. That shows the address is present somewhere but gives no owner. An IP is also not a hostname: the entry holds the address, not the name DNS resolved. Naming the server needs a DNS or log artifact.
- **Stop and re-triage if:** the tool prints an unsupported-OS or symbol-download error and ten minutes have passed. Switch plugin family. Do not fight symbols.

**Step 2: scan for connection records (≈ 5 min).** The `connscan` output is above: two rows, one owner PID.

**Step 3: list-walk versus scan (≈ 5 min).** One public analysis runs `connections` and `connscan` together because `connscan` also surfaces artifacts of earlier connections. The notes file on this image reports that `connections` shows only a single entry, local port 1038 and PID 1484. I have not seen that command's verbatim output. Re-run it. [blogspot](https://sempersecurus.blogspot.it/2012/08/cridex-analysis-using-volatility.html)[github](https://github.com/RossCampbellDev/Volatility/blob/main/cridexvmem.md)

- **Inference:** the 1037 entry is a leftover record.
- **Why only "inferred":** the `connscan` columns include no state field, so the output never says "closed".

**Step 4: attach process and time (≈ 10 min).**

- The owner is explorer.exe, started 02:42:36 UTC (`pslist` row above).
- Check `psscan` as well. One analysis reports no discrepancy between `pslist` and `psscan`, and notes that parent 1464 appears in neither. Agreement lowers, but does not remove, the chance that PID 1484 is a reused number. [blogspot](https://sempersecurus.blogspot.it/2012/08/cridex-analysis-using-volatility.html)
- `connscan` prints **no time column**. The only time fields available are the owner's start time and the `sockets` Create Time. One analysis reads the port-1038 socket as created roughly two minutes after the process started. That is secondhand, so re-read the column yourself. [sempersecurus](http://www.sempersecurus.org/2012/08/cridex-analysis-using-volatility.html)
- **[Inference]** The `sockets` row shows local address 0.0.0.0 while `connscan` shows 172.16.112.128. That fits the two records capturing different moments: the socket as first bound, the connection once joined to a remote peer. It would explain why a socket time is not a connection time.
- **Stop and re-triage if:** the owner PID shows an exit time, or appears only in `psscan`. Treat the entry as possibly stale or PID-reused, downgrade every owner claim to *inferred*, and stop searching for times.

**Step 5: write the ledger.** Every finding is a claim, its supporting artifact, and its falsifier.

| # | Claim (one sentence) | Status | Supporting artifact | Falsifying artifact |
| --- | --- | --- | --- | --- |
| 1 | A process record explorer.exe PID 1484, start 02:42:36 UTC, exists. | observed | `pslist` row 0x821dea70 | `psscan` showing PID 1484 only as a different or exited image |
| 2 | A connection entry 172.16.112.128:1038 → 41.168.5.140:8080 names PID 1484. | observed | `connscan` row 0x02087620 | none for existence; a reused PID would falsify "owner is explorer.exe" |
| 3 | Entry 1037 → 125.19.103.198:8080 is not a live connection. | inferred | in `connscan`, absent from the `connections` list (reported) | a `connections` row for 1037 |
| 4 | These connections began no earlier than 02:42:36 UTC. | inferred | owner start in `pslist` | a socket Create Time earlier than the owner start |
| 5 | Data was sent to 41.168.5.140. | unsupported | none | needs a byte or content artifact; the row has no such field |
| 6 | The user exfiltrated data. | unsupported | none | needs account, intent, and content artifacts |

**Scoped absence entry.** *Not found: any byte-count or payload field, in the columns printed by `connscan` and `sockets` on `cridex.vmem` (Volatility 2.6.x, as quoted).* This means those records have no such field. It does **not** mean zero bytes moved.

**Spiral link.** In ch06.it03, a web or proxy log row carried a bytes-sent field, which counted as size evidence. A memory connection entry has no equivalent. The two artifacts answer different questions.

#### Failed path (killed on purpose)

**Wrong hypothesis:** "A connection entry means data was sent." **Killed by:** the entry's four printed columns (offset, local, remote, PID) contain no counter, and the socket row has none either. A connection record can describe a connection that was set up and never carried a payload. Existence of the record is all it shows.

> [!question] Faded Step 1  
> A teammate writes: "Memory shows the user's browser sent customer data to 125.19.103.198 at 02:43." Using only the ledger above, rewrite this as (i) the strongest supported sentence, and (ii) what the original gets wrong in three places.

> [!check]- Answer & Why  
> **(i)** "A connection entry to 125.19.103.198:8080 names PID 1484 (explorer.exe, started 02:42:36 UTC) as owner; the entry appears stale." **(ii)** First, the owner is explorer.exe, not a "browser". Second, no data or customer content is shown, because the record has no payload field. Third, "02:43" has no source: `connscan` prints no time, and the only bound is "not before 02:42:36". Each correction removes a claim the artifact cannot carry.

#### Handles and file objects (≈ 15 min)

**Handles.** The `Hnds` column gives the size of each process's handle table: 415 entries for explorer.exe, 39 for reader_sl.exe. An analyst on this image used the `handles` command with a type filter (Mutant) for PIDs 1484 and 1640. Use `-t File` for files: [blogspot](https://sempersecurus.blogspot.it/2012/08/cridex-analysis-using-volatility.html)

```text
# Kali rolling | Volatility 2.6.x
$ python2 vol.py -f cridex.vmem --profile=WinXPSP2x86 handles -p 1484 -t File
# Observed output: [Unverified] — I have no verifiable output for this exact run. Record yours and keep it in the ledger.
```

A handle row links a *who* (the process) to a *what* (the object). A handle-table entry carries no timestamp. That limit decides everything below.

**filescan.** `filescan` scans memory for file objects, whether or not any process currently holds them open. The following is a real row from a retired public CTF image (Windows XP SP3 x86), showing a hit for a file named flag.img under an Administrator profile path. [github](https://s1lenc3-chenmo.github.io/2020/03/11/%E9%AB%98%E6%A0%A1%E6%88%98%E5%BD%B9CTF%E9%83%A8%E5%88%86writeup/)

```text
# Kali rolling | Volatility 2.6.x | quoted from a public CTF write-up
$ volatility -f data.vmem --profile=WinXPSP3x86 filescan | grep flag
0x0000000001155f90      1      0 R--rwd \Device\HarddiskVolume1\Documents and Settings\Administrator\flag.img
```

The columns are physical offset, pointer count (`#Ptr`), handle count (`#Hnd`), access and sharing flags, then the path. `#Hnd` is 0, so no process held it open at that moment. The path begins `\Device\HarddiskVolume1`, which is the kernel's device name, not a drive letter. One write-up treats that device as the C: drive. That mapping is system-specific. You confirmed it with MountedDevices earlier in this course. [leetdev](https://leetdev.net/blog/post/btlo-memory-analysis-ransomware-writeups)

> [!question] Faded Step 2  
> Fill in the blanks for the row above. **Claim:** "A file object named ___ existed in kernel memory." **Status:** ___. Then give the status of each of these, with one falsifying or missing artifact each: (a) the file exists on disk now; (b) the user Administrator opened it.

> [!check]- Answer & Why  
> **First claim:** `...\Administrator\flag.img` existed as a file object; status *observed*. **(a) unsupported.** A file object proves an open request named that path during this boot. It says nothing about the file system's state now. You would check the MFT or a directory listing from the disk image. **(b) unsupported.** The row has no handle owner (`#Hnd` is 0), no time, and no account. A service, scanner, or indexer can create the same object. You would need an open handle plus a user-attributed artifact.

#### Misconception repair

**"A netscan entry shows what data moved."** Refuted by the ledger: the entry stores endpoints, PID, and a record's existence. Content and size live in other artifacts: server logs with bytes-sent, packet captures, or proxy logs.

**"A filescan hit means the user opened the file."** Refuted by Faded Step 2: no timestamp, no account, and the handle count was 0. The hit is evidence about a *path name in a kernel record*.

---

### Exit Check (Production & Transfer)

> [!question] Exit Check 1 (causal explanation)  
> In one paragraph, explain why a `connscan` row plus a `pslist` row can support the sentence "PID 1484 owned a connection to 41.168.5.140:8080" but cannot support "explorer.exe sent data to 41.168.5.140 at 02:43". Name the missing field for each half.

> [!check]- Answer & Why  
> The first sentence uses fields that are printed: the owner PID in the connection row and the process name in the process row. The second needs a **byte or content field** (absent from the connection record) and a **time field** (absent from `connscan` on XP). The only time on hand is the owner's start, which is a lower bound, not an event time. Joining records by PID gives attribution. It cannot create fields the records lack.

> [!question] Exit Check 2 (transfer to a different retired image)  
> A Honeynet Project write-up on `Bob.vmem` lists `pslist` and `sockets` output. Its `sockets` rows for PID 880 show ports 1185 and 30301, both TCP (6), created Sat Feb 27 20:12:36 2010, while `pslist` shows svchost.exe 880 started Fri Feb 26 03:34:07 2010. Neither time carries a timezone label. (1) State the strongest supported claim about when those sockets were created. (2) Can you say the process "started communicating" at 20:12:36? (3) Can you convert to UTC? [muni](https://dior.ics.muni.cz/~valor/pv204/bob-vmem-analysis.pdf)

> [!check]- Answer & Why  
> **(1)** Two TCP socket records owned by PID 880 carry Create Time 20:12:36 on Feb 27 in the tool's printed clock, about 41 hours after the owner started. **(2) No.** The Create Time belongs to the *socket*, and a socket's creation is not the first byte or the moment of connection. A long-running process can create new sockets any time. **(3) No.** The output has no timezone label, so any conversion is a guess. Timezone handling needs a labelled source, as with the UTC+0000 suffix on the Cridex rows.

---

### Retention Anchors

**Core primitives**

- A connection or socket entry is a kernel record: endpoints, PID, and sometimes a Create Time. It holds no payload.
- A handle links a process to an open kernel object. Handle-table entries carry no timestamp.
- A file object records an opened path: name, flags, counters. It holds no contents and no time.
- Time fields differ per plugin. XP `connscan` has none, and `sockets` has a socket Create Time.

**Causal edges**

- The PID field joins connection, socket, and process records into an attribution chain.
- Walking the live list versus scanning raw memory is the same method as `pslist` versus `psscan`, and a disagreement points to a stale or unlisted record.
- The OS version decides which scan plugin family applies. `netscan` targets Vista and later.

**Boundary conditions**

- Stale entries and reused PIDs lower the status of an owner claim to *inferred*. Re-triage when the owner has exited.
- A socket time is not a connection time and not a data time.
- No byte field means "unknown", never "nothing was sent". Absence is scoped to the columns you read.
- Filescan evidence never shows disk presence, user access, or content.

## Chapter 7 Synthesis: Memory Forensics I: Operated Memory Model and Process Lists

This sheet ties the four units together. The thread running through all of them: **a dump is a copy of RAM organised by location, every plugin reads a specific kind of kernel record, and every claim must be scoped to what that record actually says.**

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    subgraph U1["Unit 1: Memory model"]
        A["Per-process page tables"] --> B["Same virtual address can mean different frames"]
        A --> C["Page-by-page placement scatters neighbouring data"]
        D["Copying and page cache"] --> E["One string, many physical locations"]
        F["No frame in RAM"] --> G["Nothing there to copy"]
        B --> H["Dump = copy of RAM organised by location"]
        C --> H
        E --> H
        G --> H
    end

    subgraph U2["Unit 2: Acquisition and symbols"]
        H --> I["Hash, chmod a-w, log"]
        I --> J["Check sidecars and first 16 bytes"]
        J --> K["Identify container, then OS build"]
        K --> L["windows.info or banners.Banners"]
        L --> M["Exact ISF supplied or built"]
        M --> N["Content plugins can run"]
        J --> T["Capture is an interval: record anchor or say unknown"]
    end

    subgraph U3["Unit 3: Process lists"]
        N --> O["pslist: walk the chain"]
        N --> P["psscan: scan for process records"]
        O --> Q["pstree: same chain data arranged by PPID"]
        O --> R["Compare lists: terminated, unlinked, or hidden candidate"]
        P --> R
    end

    subgraph U4["Unit 4: Network, handles, files"]
        N --> S["Connection, socket, handle, file records"]
        R --> V["PID joins records into attribution chain"]
        S --> V
        V --> W["Stale entry or reused PID: owner claim only inferred"]
    end

    T --> X["Time claims limited to the record's own fields"]
    W --> Y["Findings ledger: sentence, supporting artifact, falsifying artifact, status"]
    X --> Y
    R --> Y
    Y --> Z["Status: observed, inferred, or unsupported"]

    H -. "refutes: virtual address equals dump offset" .-> B
    M -. "failed run is not an empty result" .-> N
```

**How to read it:** Unit 1 explains *what the bytes are*. Unit 2 gets you *permission to interpret them* (right container, right build, right symbols). Units 3 and 4 are *two families of kernel records* joined by PID. The ledger at the bottom is where every claim has to pass through.

### Side-by-Side Discrimination Table

| Contrast | Use A when… | Use B when… | Failure mode if you mix them up |
| --- | --- | --- | --- |
| **`maps` vs `mem` vs `pagemap`** (live process view) | `maps`: you need to know which virtual ranges exist. | `mem`: you need the bytes in those ranges. `pagemap`: you need to know which frame, if any, backs a page. | Treating a `maps` range as proof that bytes are in RAM. A page with no frame has nothing to copy into a dump. |
| **Virtual address vs dump offset** | Virtual address: location inside one process's view. | Dump offset: position in a physical-memory image, organised by location. | Believing "virtual address = dump offset", or "lower offset = earlier". Offsets say where, not when. |
| **One hit vs all hits** | A single string hit tells you the string exists somewhere in RAM. | Many hits are expected because of copying and the page cache. | Assuming a string "lives on the heap" or belongs to the process you guessed. "Not found" never means "never existed". |
| **Windows first step vs Linux first step** | Windows suspected: `windows.info`. | Linux suspected: `banners.Banners`. | Running content plugins before identifying the OS build, then misreading the failure. |
| **Failed run vs empty result** | Empty result: the plugin completed and found nothing in the columns it reads. | "Unsatisfied requirement …": the run failed, and symbols are missing. | Reading a failed run as "nothing there". |
| **Suggestion vs confirmation** (Vol 2.6 fallback) | A completed plugin run confirms the profile. | `imageinfo`'s suggestion is only a hint. | Treating a suggestion as a fact. Also assuming "same OS" means "same build" for symbols. |
| **`pslist` vs `psscan`** | `pslist` walks the linked chain, so it shows what the OS still lists. | `psscan` scans memory for process records, so it can find unlinked or terminated ones. | Trusting one list alone. Only the candidate left after *both* checks is a hidden live process. |
| **`pslist` vs `pstree`** | `pslist` for the flat list of records. | `pstree` for the same chain data arranged by PPID. | Treating `pstree` as new evidence. It is a re-arrangement. A plausible parent proves nothing about intent. |
| **ExitTime vs absence from a list** | ExitTime: the record's own statement that the process ended. | Missing from `pslist` but present in `psscan`: unlinked but still scannable. | Calling any `psscan`-only process "hidden malware". Check ExitTime first. |
| **Connection/socket entry vs handle vs file object** | Connection or socket: endpoints, PID, sometimes a Create Time. | Handle: links a process to an open object (no timestamp). File object: an opened path with flags and counters. | Expecting payload, contents, or timestamps that these records do not hold. |
| **`netscan` vs `connscan` vs `sockets`** | `netscan` targets Vista and later. | XP: `connscan` (no time field) and `sockets` (socket Create Time). | Using the wrong plugin family for the OS build, or treating a socket time as a connection time or data time. |
| **Observed vs inferred vs unsupported** | Observed: the artifact says it directly. | Inferred: it follows from a join, such as PID. Unsupported: nothing in the artifacts backs it. | A stale entry or reused PID quietly upgrading an "inferred" owner claim to "observed". |

### Interleaved Practice Set

> [!question]  
> **Problem 1: The "empty" dump**  
> A colleague sends `case-114.raw` with no notes. You skip straight to a process listing and get "Unsatisfied requirement …". You write in your report: "No processes found in memory." Describe (a) everything wrong with that sentence and (b) what you should have done, in order, from the moment the file arrived.

> [!check]- Answer & Why
>
> - **(a) What's wrong:**
>   - The run *failed*; it did not complete and return nothing. A failed run says nothing about the dump's contents.
>   - Nobody identified the container or OS build first, so the symbols requirement was never satisfied.
>   - The sentence has no supporting artifact, no falsifying artifact, and no status. As written it is *unsupported*.
> - **(b) Correct order:**
>   1. Hash the file, `chmod a-w`, and log it.
>   2. Check for sidecar files and read the first 16 bytes to identify the container.
>   3. Run `windows.info` if Windows is suspected, or `banners.Banners` if Linux is suspected.
>   4. On "Unsatisfied requirement …", supply or build the **exact** ISF for that build and start your 20-minute gate.
>   5. If the gate is reached without success, fall back to a labeled Vol 2.6 container, and confirm the profile with a completed plugin (not `imageinfo`'s suggestion alone).
>   6. Only then run content plugins, and record a capture-time anchor or write "unknown".
> - **Why:** Identify the container, then the OS build, then run content plugins. Skipping the order converts a symbols problem into a false forensic claim.

> [!question]  
> **Problem 2: The string at 0x1a2b3c4**  
> A string search over a physical-memory image finds `http://203.0.113.50/stage2` at dump offset `0x1a2b3c4`, and another copy at a higher offset. A teammate writes: "The process's heap pointer was 0x1a2b3c4. The URL was in PID 880's heap, and the higher-offset copy is the later one." Which parts of this claim can you accept? What would you need before attributing the string to PID 880?

> [!check]- Answer & Why
>
> - **Accept:** The string exists in RAM at those two offsets. That is the *observed* part.
> - **Reject:**
>   - "Heap pointer = dump offset." A virtual address is not a dump offset. Per-process page tables map virtual addresses to physical frames, and the dump is organised by physical location.
>   - "Higher offset = later." Lower or higher offset says nothing about time.
>   - "In PID 880's heap." Strings do not necessarily live on the heap. Copying and the page cache mean one string can sit in many physical places, and sometimes one frame is shared by many processes.
> - **To attribute to PID 880 you would need** a process-aware artifact, such as a connection or handle record carrying PID 880. Even then, the PID join gives you an *inferred* owner, not an observed one.
> - **Why:** Two hits do not give you provenance or order. Both come from the memory model, not from the string.

> [!question]  
> **Problem 3: The PID that only one scan can see**  
> On a Windows 7 image, `pslist` shows no `updater.exe`, but `psscan` shows `updater.exe` (PID 1234) with an ExitTime. `netscan` shows a connection to an external address owned by PID 1234. The report draft says: "Hidden malware, unlinked from the process list, beaconed out." Assess each part of that sentence and write replacement ledger lines.

> [!check]- Answer & Why
>
> - **"Hidden":** Not supported as written. The record has an ExitTime, which is the record's own statement that the process ended. A terminated process can be unlinked yet still scannable, so `psscan`-only plus ExitTime fits "terminated", not "hidden live". A hidden live process is the candidate that remains after both checks, and this one doesn't qualify.
> - **"Beaconed out":** A connection record holds endpoints, PID, and sometimes a Create Time. It holds no payload and says nothing about repetition, so "beaconed" is unsupported.
> - **Owner:** The PID join makes ownership *inferred*. A stale entry or a reused PID could mean this connection record belongs to a different or earlier process. With the owner exited, re-triage.
> - **Plugin choice:** `netscan` is the correct family for Windows 7, since it targets Vista and later. XP would use `connscan` (no time) and `sockets`.
> - **Replacement ledger lines:**
>   1. *Observed:* `psscan` has a record for `updater.exe`, PID 1234, with an ExitTime. Falsifier: the same PID/record appears in `pslist` without an ExitTime.
>   2. *Observed:* `netscan` has a connection entry carrying PID 1234. Falsifier: the entry's PID or endpoints differ on re-check.
>   3. *Inferred:* the connection belonged to `updater.exe`. Falsifier: evidence of PID reuse or a different owner.
>   4. *Unsupported:* "hidden" and "beaconed".

> [!question]  
> **Problem 4: "Both lists agree, so it's clean"**  
> You compare `pslist` and `psscan` for a suspicious `svc_helper.exe`. Both show it, and `pstree` shows a perfectly ordinary parent. You've spent 60 minutes. `filescan` also shows a file object with the path `C:\Users\dana\Documents\payroll.xlsx` linked to the process. Your teammate concludes: "Not malicious (lists agree, parent normal), but it opened payroll.xlsx, so Dana's file was accessed and is on disk." Evaluate both conclusions and say what you do next.

> [!check]- Answer & Why
>
> - **"Not malicious":** Identical lists prove *list agreement*, not absence of hiding. A plausible parent edge proves nothing about intent. `pstree` reuses the same chain data, so it is no new evidence.
> - **"Opened payroll.xlsx … Dana's file was accessed and is on disk":** A file object records an opened path: name, flags, counters. It holds no contents and no time. It never shows disk presence, user access, or content. At most you can say a record of that path exists. Whether it ties to this process is *inferred* through the handle/PID link.
> - **Next step:** You've hit the 60-minute time rule: lists agree and the process still seems suspicious, so move to network and command-line evidence (the next unit onward). Record the claim as *unsupported* until then.
> - **Why:** Each plugin family answers a narrow question. Absence and presence are scoped to the columns you read.

### Novel Transfer Challenge

> [!question]  
> **Scenario: "Confirm the callback at 09:40"**  
> You get `ir-box.vmem` from a hypervisor admin. There are no sidecar files, no capture notes, and no organisation policy approving symbol downloads. The request: *"Someone says a rogue `updater.exe` phoned home to 203.0.113.9 at 09:40. Confirm it."*
>
> You work through it and find:
>
> - `windows.info` first fails with "Unsatisfied requirement …".
> - After you supply the exact ISF, it completes, and the dump is Windows 7.
> - `pslist` and `pstree` do not show `updater.exe`. `psscan` shows `updater.exe`, PID 2210, with ExitTime 09:12.
> - `netscan` shows a connection entry to 203.0.113.9 with PID 2210 and no byte counts. It also shows a Create Time of 09:38.
> - You don't know whether the VM was paused when the `.vmem` was written.
>
> Write (a) your acquisition and setup steps, (b) three ledger lines with supporting artifact, falsifying artifact, and status, and (c) the one-sentence answer you would give the requester.

> [!check]- Answer & Why
>
> - **(a) Steps, in order:**
>   1. Hash the file, `chmod a-w`, and log it.
>   2. Look for sidecars (none) and check the first 16 bytes to identify the container.
>   3. Run `windows.info` (Windows suspected). Treat "Unsatisfied requirement …" as a failed run, not an empty result, and start the 20-minute gate.
>   4. Supply or build the exact ISF, and do not let Volatility 3 fetch symbols from the internet because no policy approval exists. This confirms the OS build and unlocks content plugins.
>   5. Record that you don't know whether the VM was paused. A `.vmem` is not assumed consistent without that knowledge, and a live capture is an interval, so the capture-time anchor is "unknown".
>   6. Run `pslist`, `psscan`, and `pstree`, then `netscan` (correct family for Windows 7).
> - **(b) Ledger lines:**
>   1. *Observed:* `psscan` has an `updater.exe` record, PID 2210, with ExitTime 09:12, absent from `pslist`/`pstree`. Falsifier: the record appears in `pslist` without an ExitTime, or the ExitTime differs on re-check.
>   2. *Observed:* `netscan` has a connection entry to 203.0.113.9, PID 2210, Create Time 09:38, with no byte fields. Falsifier: re-running shows a different PID or endpoint.
>   3. *Unsupported:* "`updater.exe` phoned home at 09:40" and "data was sent". Falsifier would be any record tying a live PID 2210 `updater.exe` to that endpoint at 09:40, plus an artifact with transferred bytes.
> - **(c) Answer to the requester:** "Memory shows an `updater.exe` record (PID 2210) that had already ended at 09:12, and a connection entry to 203.0.113.9 carrying that PID with a Create Time of 09:38. That does not confirm a 09:40 callback or any data sent, because the record's times and the owner link point to a stale or reused-PID entry, the connection record carries no payload or byte data, and capture time is unknown."
> - **Why this is the right shape:**
>   - Setup comes first because symbols gate every plugin.
>   - ExitTime before the connection's Create Time means the owner claim is only *inferred*: a stale entry or a reused PID would produce the same view.
>   - A socket or connection Create Time is not a data time.
>   - No byte field means "unknown", never "nothing was sent", and absence is scoped to the columns you read.
>   - `psscan`-only plus ExitTime points to a terminated process, not a hidden live one.
>   - The next move is command-line and further network evidence rather than adding certainty the records don't hold.


# Memory Forensics II: Exfiltration Evidence and Triage

## Command Lines and Console History in Memory

## Command Lines and Console History in Memory

### Advance Organizer

**Where you are.** This is Chapter 8, unit 30 of 38. Two earlier units set up the same trap. In ch07.it04, `filescan` and handle listings proved a process held a file object open, but not what the file contained. In ch06.it02, bash writes `~/.bash_history` only when the session exits, so a live session's commands exist on disk nowhere yet. Both teach that a record of *something* is not a record of *who did what*.

**The problem.** You have a RAM image and the question "what did the user run?" This unit adds three ideas:

1. **Cmdline and console buffers.** A *command line* is the text a process was launched with. Windows stores it in a per-process record called the **PEB** (Process Environment Block, the startup details the OS keeps for each process). A *console* is a text window such as `cmd.exe`'s. On Windows 7 and later, a helper process called `conhost.exe` holds that window's text. It keeps two buffers. The *command-history buffer* is the list of lines submitted at the prompt, the thing the Up-arrow recalls. The *screen buffer* is the grid of text the window shows, which includes program output.
2. **String-to-process attribution.** You turn "this text sits at file offset N" into "this text sits at virtual address V inside process P", or into "no process maps it".
3. **Residue in freed pages.** A *page* is a 4096-byte block of RAM. When the OS releases a page, its old bytes stay until something overwrites them. A string there has no owner, and that makes it residue.

> [!warning] Provenance of every output in this unit  
> This unit did not execute the commands below. Lines marked **[published]** are quoted from public write-ups of the retired MemLabs Lab 1 image, which used Volatility 2.6 (`python2 vol.py`). Volatility 3 outputs are **not** reproduced. For those commands you get the column layout (read from plugin source) and a blank Run Log line to fill from your own run. Nothing here needs hardware or a licensed tool. Both Volatility generations are free software.

| Item | Value |
| --- | --- |
| Base image | Kali rolling (Debian-based) |
| Packages | `volatility3`, `binutils` (provides `strings`), `coreutils` (`base64`, `printf`, `sha256sum`). Record versions with `apt-cache policy volatility3` and `strings --version | head -1`. Whether Kali's package carries your needed version is **[Unverified]**. |
| Artifact | MemLabs Lab 1 "Beginner's Luck" (`MemoryDump_Lab1.raw`). The MemLabs challenge repository lists it as an easy lab, and the write-ups use the Win7SP1x64 profile. |
| Timebox (novice) | 60 min total: 10 setup and hash, 10 processes and command lines, 15 console plugins, 20 string attribution, 5 ledger [github](https://www.github.com/teambi0s/MemLabs)[gitbook](https://neerajcysec.gitbook.io/notes/memory-forensics/challenges/memlabs/lab-1-beginners-luck) |

> [!question] Entry Prediction  
> You run `strings -a -td` on a memory dump and `grep` for a command someone is accused of typing. You get five hits. **Predict:** how many of the five can the `strings` output alone attribute to a process, and where else could such text live besides "the user typed it"?

> [!check]- Answer & Why  
> **Zero.** Each line of `strings` output holds only a file offset and the text. Ownership lives in page tables, which map each process's virtual addresses to physical pages, and `strings` never reads them. Besides the console history buffer, the same text could sit in a console's screen buffer (program output), in another process's `PEB` command line, in an editor or browser that displayed the command, in file-cache pages, or in freed pages. That is why this unit relies on plugin output, which keeps the owner, over raw `strings`.

### Concrete-to-Abstract Model

#### Concrete: three sources, one real console

Volatility 3 ships plugins for each source, including `windows.cmdline`, `windows.cmdscan` and `windows.consoles`. The two console plugins search for `conhost.exe` in the process list. [readthedocs](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.windows.html)[readthedocs](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/plugins/windows/cmdscan.html)

| Source | Plugin | Parses | A row means |
| --- | --- | --- | --- |
| Launch text | `windows.cmdline` | each process's `PEB` command-line field | This process was started with these arguments. (Output columns are likely PID, Process, Args **[Unverified]**.) |
| Typed history | `windows.cmdscan` | command-history structures in `conhost.exe` | A line was submitted at a console prompt. |
| Screen text | `windows.consoles` | the console's information structure, including the screen buffer | This text appeared in the window. It can be typed input or program output. |

**Published observations on Lab 1** (Volatility 2.6, same plugin family):

- `consoles` shows the typed command as well as the I/O buffer, and `St4G3$1` appears as a command followed by a string printed to the console. Another write-up gives the prompt line as `C:\Users\SmartNet>St4G3$1`, with base64-looking text nearby. [gitbook](https://neerajcysec.gitbook.io/notes/memory-forensics/challenges/memlabs/lab-1-beginners-luck)[blogspot](https://forensic8or.blogspot.com/2020/06/memlabs-lab-1-beginners-luck-easy.html)
- In `cmdscan`, `Cmd #0` is `St4G3$1`, which is not a built-in Windows command. [ithome](https://ithelp.ithome.com.tw/articles/10392295)
- Decoding that text gives `flag{th1s_1s_th3_1st_st4g3!!}`. [github](https://thelocalh0st.github.io/posts/memlabs1)

#### Representational: from a `strings` hit to an owner

```mermaid
flowchart TD
  A["strings hit: decimal file offset N + text"] --> B["page frame = N shifted right 12 bits"]
  B --> C{"Does any process the plugin could list-walk map that frame?"}
  C -- "yes" --> D["Result: Process PID : page virtual address"]
  C -- "no" --> E["Result: FREE MEMORY, residue with no owner (check psscan before trusting this)"]
  D --> F{"Is the PID conhost.exe?"}
  F -- "yes" --> G["Candidate console text: confirm with cmdscan and consoles"]
  F -- "no" --> H["Text exists in that process only; not a typed-command record"]
```

`windows.strings` reads output from the `strings` command and indicates which process(es) each string belongs to. It expects lines of a number followed by the text, which is what `strings -td` prints. In older source trees an unmapped page is reported as `FREE MEMORY`. Check your version's wording **[Unverified for current releases]**. [Source code for +2](https://foobarv3.readthedocs.io/en/latest/_modules/volatility/plugins/windows/strings.html)

#### Abstract: the invariant

> **A string is worth exactly what the weakest structure you can prove contains it is worth.**

| Where the string is proven to sit | Status you may write | What you may *not* write |
| --- | --- | --- |
| Command-history buffer of `conhost.exe` | observed: a line was submitted at that console | that a human typed it (paste or API injection looks the same); that it ran successfully |
| Screen buffer only | observed: text appeared on that window | that anyone typed it |
| `PEB` command line of process P | observed: P's launch arguments | that P's arguments are unaltered (a process can rewrite its own copy **[Inference]**) |
| Mapped to process P, no known structure | observed: present in P's address space | anything about typing |
| `FREE MEMORY` | observed: present at offset N | owner, author, or time |

None of these outputs carries a wall-clock time in the published Lab 1 results, only entry numbers like `Cmd #0`. Treat order as the only timing **[Inference]**. For "when", all you can add is the console process's creation time from `pslist`, which is the earliest the entries could exist.

### Worked -> Faded Practice + Misconception Repair

#### Worked example: Lab 1, `St4G3$1`

**Claim (one testable sentence):** "`St4G3$1` was submitted at a `cmd.exe` prompt, and the base64 text near it on screen is its output, not further typing."

**Step 1. Fix the image (5 min).**

```bash
# Base image: Kali rolling | Package: coreutils (sha256sum)
# Observed output: not captured here; record yours in the Run Log
sha256sum MemoryDump_Lab1.raw
```

*Decision:* hash first so every later claim names the exact bytes it came from. *Rejected:* skipping it. A re-downloaded image could differ silently.

**Step 2. Confirm symbols resolve (5 min).**

```bash
# Base image: Kali rolling | Package: volatility3 (record version)
# Observed output: not captured here; Run Log
vol -f MemoryDump_Lab1.raw windows.info
```

*Stop and re-triage if* it errors on symbols. Win7 support depends on the symbol tables your install has, which is **[Unverified]**. Switch to Step 4b. This is a tool limit, not evidence.

**Step 3. Processes and launch text (10 min).**

```bash
# Base image: Kali rolling | Package: volatility3
# Observed output: not captured here; Run Log
vol -f MemoryDump_Lab1.raw windows.pslist
vol -f MemoryDump_Lab1.raw windows.cmdline
```

Note the PIDs of `cmd.exe` and `conhost.exe`. The write-ups also flag `mspaint.exe` (PID 2424), but it is not part of this claim. *Rejected for now:* `psscan`. It costs more, and you only need it if `cmd.exe` is missing from `pslist` (an unlinked process). [github](https://thelocalh0st.github.io/posts/memlabs1)

**Step 4a. Console history (15 min).**

```bash
# Base image: Kali rolling | Package: volatility3
# Observed output: not captured here; Run Log
vol -f MemoryDump_Lab1.raw windows.cmdscan
vol -f MemoryDump_Lab1.raw windows.consoles
```

*Stop and re-triage if* either prints nothing. Write: "windows.cmdscan (version X) found no history in conhost.exe PID n on this image. Scope: this plugin and version only." That sentence is a result about your tool, not about the user.

**Step 4b. Free fallback: Volatility 2.6 (needs Python 2).**

```bash
# Base image: Kali rolling | Package: volatility 2.6 (GPL), python2
# Observed output: [published] cmdscan lists Cmd #0 = St4G3$1;
#   consoles shows  C:\Users\SmartNet>St4G3$1  then base64-looking text
python2 vol.py -f MemoryDump_Lab1.raw --profile=Win7SP1x64 cmdscan
python2 vol.py -f MemoryDump_Lab1.raw --profile=Win7SP1x64 consoles
```

**Step 5. Decode (2 min).**

```bash
# Base image: Kali rolling | Package: coreutils (base64)
# Observed output: [published], and hand-checkable
echo ZmxhZ3t0aDFzXzFzX3RoM18xc3Rfc3Q0ZzMhIX0= | base64 -d
# flag{th1s_1s_th3_1st_st4g3!!}
```

**Step 6. Attribute with `strings` (20 min).** The console structures store 16-bit characters, so you need two passes. `-e l` means 16-bit little-endian.

```bash
# Base image: Kali rolling | Package: binutils (strings), volatility3
# Observed output: not captured here; Run Log
strings -a -td MemoryDump_Lab1.raw > s8.txt
strings -a -td -e l MemoryDump_Lab1.raw > s16.txt
cat s8.txt s16.txt | grep -F 'St4G3' > hits.txt
vol -f MemoryDump_Lab1.raw windows.strings --strings-file hits.txt
```

The plugin's columns are String, Physical Address, Result. *Decision:* pre-filter with `grep` so the plugin maps a handful of lines, not gigabytes. *Rejected:* `grep` of `strings` alone, because it loses the owner. File offset equals physical address only for a flat raw image like this one. For other containers, verify first **[Unverified]**.

*Stop and re-triage if* the plugin runs longer than 10 minutes, or if a hit's Result names no process. In the second case, stop hunting for an owner and classify the hit as unattributed residue (see the ledger).

**Page arithmetic.** For offset $N$, frame $=\lfloor N/4096 \rfloor$ and in-page offset $= N \bmod 4096$. In the source trees I read, the printed virtual address is the page base, so add the in-page offset yourself **[check your version]**.

```bash
# Arithmetic drill (made-up number, not tool output)
printf '%#x\n' 74565
# 0x12345   -> frame 0x12, in-page offset 0x345
```

**Step 7. Write the ledger (5 min).**

| Claim | Supports | Would falsify | Status | Scope |
| --- | --- | --- | --- | --- |
| A line `St4G3$1` was submitted at a console prompt | `cmdscan` `Cmd #0` [published] | your own `cmdscan` run lacks it | observed (re-observe on your run) | this image, conhost PID from Step 3 |
| The base64 text is output | it appears in `consoles` beside the command | it also appears as its own `cmdscan` entry, meaning it was entered as input | inferred | same |
| The user typed it personally | nothing in these structures records the input source | n/a | unsupported | n/a |
| No other commands were run | nothing | n/a | unsupported. The only supportable line is "no further `cmdscan` entries for that conhost PID". | that plugin, that image |

**The disk comparison.** `cmd.exe` writes no history file to disk, so memory is the only witness. Say that explicitly. For Linux, `~/.bash_history` is written at exit, so an empty file with a live session proves nothing.

#### Failed path

**Wrong hypothesis:** "The base64 string is in the dump, therefore the user typed it." **Killed by:** the buffer split. `St4G3$1` is the typed command and a string was printed to the console afterward, so one console holds typed input and program output side by side. A bare `strings` hit would look identical for both. Any hit whose Result is `FREE MEMORY` kills the hypothesis a second way, because no live process owns it. [gitbook](https://neerajcysec.gitbook.io/notes/memory-forensics/challenges/memlabs/lab-1-beginners-luck)

#### Faded practice

> [!question] Faded Step 1  
> In Step 6, the Result column for one hit reads `FREE MEMORY`. Write its ledger row (claim, status, falsifier) and the next action.

> [!check]- Answer & Why  
> **Claim:** the text exists at physical offset N in a page that no process the plugin could list-walk maps. **Status:** observed. "Typed by the user" is unsupported. **Falsifier of "no owner":** run `psscan`. The plugin builds its map from processes found by list-walking, so a process unlinked from that list would also yield `FREE MEMORY`. **Next action:** if `psscan` shows no extra process, record it as unattributed residue and move on. Residue has no structure to parse, so more time buys nothing.

> [!question] Faded Step 2  
> A hit's Result is `Process <conhost PID>:<page address>`. Which artifact upgrades "present in conhost's address space" to "submitted as a command", and which result means it was only output?

> [!check]- Answer & Why  
> Upgrade: the same text appears in `cmdscan`, the command-history list. The strings mapping only says the page belongs to conhost, and conhost also holds the screen buffer. If the text appears in `consoles` but not in `cmdscan`, status stays "appeared on screen", which is consistent with output.

> [!question] Faded Step 3  
> `strings -td` reports offset 0x2F4A8. Give the page frame and the in-page offset.

> [!check]- Answer & Why  
> Frame $=$ 0x2F4A8 shifted right 12 bits $=$ 0x2F. In-page offset $=$ the low 12 bits $=$ 0x4A8. A page is 0x1000 bytes, so the last three hex digits are the position inside the page.

#### Misconception repair

| Misconception | Why it feels true | What kills it | Repair rule |
| --- | --- | --- | --- |
| Every string in a dump was typed by the user | `strings` shows the text exactly as typed | Screen buffers hold program output ([Lab 1 base64](#worked-example-lab-1-st4g31)). Other processes and freed pages hold text too. | Ask which structure holds it. If none, it is residue. |
| Memory has a full command history | the history list looks complete | Once the command count is reached, the oldest commands are cycled out. History is per console, covers only console input, and dies with its console. Commands launched from a GUI or run by a scheduled task never enter it. | Write an absence statement with scope instead of "no other commands". [readthedocs](https://volatility3.readthedocs.io/en/latest/volatility3.framework.symbols.windows.extensions.consoles.html) |

### Exit Check (Production & Transfer)

> [!question] Exit Check 1 (cause)  
> In two sentences, explain why the plugin route (`cmdscan`/`consoles`, then `windows.strings`) beats `grep` of `strings` output for the question "what did the user type?"

> [!check]- Answer & Why  
> `strings` yields a file offset and text but no owner, and the same text can sit in a history buffer, a screen buffer, another process, or freed pages. The plugins parse known structures, and `windows.strings` maps pages through page tables. That is what lets you assign a status.

> [!question] Exit Check 2 (transfer)  
> On a Linux image, a suspect's terminal session was still open at capture and `~/.bash_history` is empty. (a) What could memory give you that the file cannot, and why? (b) Which conclusion must you not draw from the empty file? (c) A hit maps to no process. What do you write?

> [!check]- Answer & Why  
> (a) Bash keeps commands in its own memory and writes them to the file only at session exit, so RAM can hold commands the disk lacks. (b) You must not conclude that no commands were run. Empty at capture time says nothing about the live session, and `HISTSIZE` or `HISTCONTROL` settings can also truncate or suppress entries. (c) "Text present at offset N; no process maps that page. Status: observed. Owner, author and time: unsupported." Add the scope: tool, version, and whether the process list included unlinked processes.

### Retention Anchors

- **Primitives.**
  - `cmdline` is the launch text of a process, stored in its `PEB`.
  - The history buffer holds submitted lines. The screen buffer holds typed lines plus output.
  - A strings hit becomes a (process, virtual address) pair through page tables, or `FREE MEMORY`.
- **Causal edges.**
  - Typed lines go into the history buffer. Program output goes only to the screen buffer.
  - Freed pages keep old bytes until reuse, so text can outlive its owner.
  - The plugin maps from list-walked processes, so an unlinked process can masquerade as `FREE MEMORY`.
- **Boundary conditions.**
  - History is bounded per console, loses the oldest entries, and has no wall-clock time in the published output.
  - Empty plugin output is a statement about your tool, not about the user.
  - Raw `strings` offsets equal physical addresses only for flat raw images.
  - Every ledger row needs a supporting artifact, a falsifying artifact, a status, and a scope.
- **Run Log (fill in).** Image SHA-256: ___ · `volatility3` version: ___ · `strings` version: ___ · conhost PID: ___ · hits mapped / residue: ___ / ___
- **Next.** ch08.it02 asks a different question of process memory: injected code, using `malfind`.

## Injected-Code Triage with malfind

## Injected-Code Triage with malfind

### Advance Organizer

**Where you are.** Chapter 8 of 10 (Memory Forensics II), unit 31 of 38. The chapter question is "what did the user exfiltrate, and when?" A process list says which programs were running. It does not say whether a trusted program such as `explorer.exe` was carrying someone else's code. *Injected code* is code one program writes into another running program's RAM, so its activity carries the host's name.

**Two refreshers.**

- **ch07.it03:** `pslist` walks the kernel's linked list of processes, while `psscan` scans raw RAM for process structures, so `psscan` finds processes `pslist` misses.
- **ch07.it01:** a process's address space is a set of regions (Linux shows them as `/proc/PID/maps` lines), and a memory image is a physical-RAM copy that must be translated back into those regions.

**Three new ideas (budget 3 of 4).**

1. *VAD protection flags.* A **VAD** (Virtual Address Descriptor) is Windows' kernel record for one region of a process's address space, the counterpart of one `maps` line. It stores the region's start, end, access rights, and whether a file backs it.
2. *MZ-header and shellcode heuristics.* These are quick looks at a region's first bytes.
3. *False-positive classes.* These are benign things that trip the same detector.

**Problem solved.** `malfind` prints a lead, not a verdict. You will learn to turn a lead into a claim with a supporting artifact, a falsifying artifact, and a status.

**Timebox: 75 min for a novice.** Stop and re-triage if the dumped region still shows no recognizable structure after 20 minutes. Then stop reading bytes and use the owner evidence from the table below.

> [!warning] Provenance of every output below  
> I could not run Volatility against the sample images in this authoring environment. Outputs shown are quoted from public archives: the Volatility Foundation wiki's `zeus.vmem` run (Volatility **2.4**) and the Foundation's Poison Ivy post. Where I derive something from them, it is tagged `[Inference]`. Version-specific details I could not verify are tagged `[Unverified]`. For your Kali run, record your own output and compare. Do not assume mine.

> [!question] Entry Prediction  
> `malfind` flags regions that are private (not file-backed), writable, and executable. You are an attacker who has already written code into a victim process and want `malfind` to report nothing. Which single property would you change *after* writing, and what does that tell you about the phrase "malfind found nothing"? Answer in one sentence before opening the check.

> [!check]- Answer & Why  
> Change the protection from read+write+execute to **read+execute**. The OS lets a process do this to its own memory after writing, and the code still runs. A detector keyed on "writable and executable" then no longer matches. So "nothing found" covers only regions that were still writable+executable *when the RAM was captured*. It is a scoped absence, not a clean bill. The mirror image also holds. Legitimate JIT engines (which compile code at run time) often *keep* regions writable and executable, so hits can be benign. Both directions say the same thing: the permission bits are evidence about *mechanics*, not *intent*.

### Concrete-to-Abstract Model

**Concrete: a real hit.** The Volatility Foundation's own `malfind` documentation shows a run against `zeus.vmem` (a Zeus banking-trojan sample, listed on the Foundation's Memory-Samples wiki page). It reports two regions in explorer.exe PID 1724, both PAGE_EXECUTE_READWRITE: one at 0x1600000 starting with b8 35 00 00 00 e9..., one at 0x15d0000 starting with 4d 5a. I trimmed repeated lines: [github](https://www.github.com/volatilityfoundation/volatility/wiki/Command-Reference-Mal)

```text
# Source: Volatility Foundation wiki, Command-Reference-Mal (Volatility 2.4). Not run by me.
Process: explorer.exe Pid: 1724 Address: 0x1600000
Vad Tag: VadS Protection: PAGE_EXECUTE_READWRITE
Flags: CommitCharge: 1, MemCommit: 1, PrivateMemory: 1, Protection: 6
0x01600000  b8 35 00 00 00 e9 cd d7 30 7b b8 91 00 00 00 e9   .5......0{......

Vad Tag: VadS Protection: PAGE_EXECUTE_READWRITE
Flags: CommitCharge: 38, MemCommit: 1, PrivateMemory: 1, Protection: 6
0x015d0000  4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00   MZ..............
```

**Representational: reading the fields.**

| Field | Meaning | Value here |
| --- | --- | --- |
| `Address` / `Start VPN` | Region start in the process's virtual space | `0x1600000`, `0x15d0000` |
| `Vad Tag: VadS`, `PrivateMemory: 1` | Not backed by a file on disk | private |
| `Protection` | Access rights: read, write, execute | `PAGE_EXECUTE_READWRITE` |
| `Protection: 6` | The same right in the VAD's internal numbering (the output pairs 6 with this name) | 6 |
| `CommitCharge` | Pages actually committed (1 page = 4096 bytes) | 1 and 38 (≈152 KiB) |
| Hex line | First bytes of the region | see above |

Normal program code is mapped from a file as read+execute, and normal data is read+write with no execute. A *private* region that is writable *and* executable is where something wrote code at run time. That is the only thing `malfind` asserts.

**Structural view: decide from three axes, after you have preserved the bytes.**

```mermaid
flowchart TD
  A["malfind hit: PID, address range, tag, protection"] --> B["Dump region and hash it (bytes now fixed)"]
  B --> C{"Protection: private and writable+executable?"}
  C -- "no" --> X["Not this plugin's class: record scope, move on"]
  C -- "yes" --> D{"Content: first bytes"}
  D -- "MZ and coherent DOS header" --> E["Structured PE: strong candidate"]
  D -- "plausible machine code, no MZ" --> F["Stub or fragment: class unknown"]
  D -- "zeros or data-like" --> G["Permission alone: weak"]
  E --> H{"Owner: does this process legitimately generate code?"}
  F --> H
  G --> H
  H -- "no JIT, .NET or Java loaded" --> I["Claim: injected code. Status: inferred"]
  H -- "JIT runtime loaded" --> J["False-positive class not excluded: need a second artifact"]
```

**Invariant.** A `malfind` hit is a lead that becomes a claim only when protection, content, and owner agree. Each axis has an artifact that can overturn it, as the table shows.

| Axis | Cheapest artifact | Can support | Falsifier |
| --- | --- | --- | --- |
| Protection | `malfind` header line | Region was private and writable+executable at capture | File-backed, or not executable |
| Content | First 64 bytes, then the dump | PE, stub, or fragment | All zeros, or matches a runtime's JIT pattern |
| Owner | Process name, parent, loaded modules | Whether the host legitimately writes code | A JIT or .NET runtime is loaded |

### Worked → Faded Practice + Misconception Repair

**Setup (10 min).** Download `zeus.vmem` from the Volatility Foundation's Memory-Samples wiki page, then run:

```bash
# base: Kali rolling | pkg: volatility3 from the Kali archive | observed output: none captured by me
sudo apt update && sudo apt install -y volatility3
vol --version              # record the printed version here: ________
                           # [Unverified] the entry point may be vol, vol3 or volatility3: run `which vol vol3 volatility3`
sha256sum zeus.vmem | tee zeus.vmem.sha256   # integrity witness before any analysis
vol -f zeus.vmem windows.pslist | grep -i explorer   # find the PID; the wiki run used 1724
```

*Free-equivalent note:* Volatility 2.x (also free) printed the output quoted above. Its labels differ: `Address` instead of `Start VPN`, and no `Notes` column in my recollection `[Unverified]`. If Volatility 3 cannot resolve symbols for this old Windows XP-era image, use Volatility 2 and label the output as such.

**Worked example: hit #2 (the MZ region), with the reasoning.**

1. **Write the claim as one sentence:** "A region of explorer.exe (PID 1724) contains a Portable Executable (PE) file that was written into private memory at run time." *Why first:* it tells you what would count as a falsifier.
2. **Protection axis.** `VadS`, `PrivateMemory: 1`, execute+read+write. No file backs it, so it is not a normal loaded module.
3. **Content axis.** Split `4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00` into little-endian 16-bit fields, as in CTF 01's struct reading:
   - `4d5a` is `MZ`, the PE signature.
   - `9000` is 0x0090 and `0300` is 0x0003.
   - `0000` is 0x0000, `0400` is 0x0004, `0000` is 0x0000.
   - `ffff` is 0xFFFF and `0000` is 0x0000.

   These match the usual layout of the old DOS header at the start of a PE: last-page byte count, page count, relocation count, header size in paragraphs, minimum and maximum extra paragraphs, initial stack segment. Two stray bytes do not look like that. A coherent header does. `CommitCharge: 38` also matches a whole executable (≈152 KiB), not a one-page stub.
4. **Dump and hash before judging:**

```bash
# base: Kali rolling | pkg: volatility3 | observed output: none captured by me
mkdir -p out && vol -o out -f zeus.vmem windows.malfind --pid 1724 --dump
ls -l out/                        # dump filenames embed PID and address range [Unverified: confirm in your version]
sha256sum out/*.dmp | tee out/SHA256SUMS
xxd out/<the-0x15d0000-file> | head -4   # expect 4d 5a at offset 0; record what you actually see
```

*Chosen:* dump and hash first, because the hash pins the exact bytes your claim refers to. *Rejected:* trusting the plugin's label (it states a heuristic, not a finding), and running `strings` over the whole process first (slow, noisy, and not the cheapest discriminating artifact).  
5. **Owner axis.** `explorer.exe` is the Windows shell and does not host a JIT by default `[Inference]`. Confirm with `vol -f zeus.vmem windows.dlllist --pid 1724` and look for .NET or Java runtime DLLs. Their absence lowers the false-positive risk but does not remove it, because shell extensions can load runtimes.  
6. **Status.** Protection and bytes are *observed* (in the cited run). "Injected PE" is *inferred*. "It is Zeus" is *unsupported* by this output. The family label comes from the image's published provenance. Who injected it, and when, is also unsupported, because `malfind` records neither.

> [!question] Faded step: decode hit #1 (no MZ)  
> The first region starts `b8 35 00 00 00 | e9 cd d7 30 7b`. (a) Decode both instructions: `b8` is `mov eax, imm32` and `e9` is `jmp rel32`, a jump relative to the *next* instruction. (b) Compute the jump target. The region starts at `0x01600000`, and `e9` sits at offset 5 with length 5. (c) State a status and one falsifying artifact.

> [!check]- Answer & Why  
> **(a)** `mov eax, 0x35`, then `jmp` with rel32 bytes `cd d7 30 7b`, which read little-endian as `0x7b30d7cd`.  
> **(b)** The next instruction is at offset 10, so the base is `0x1600000 + 0xA = 0x160000a`. Target = `0x160000a + 0x7b30d7cd = 0x7c90d7d7`.  
> **(c)** `[Inference]` Windows XP (32-bit) normally loads `ntdll.dll` near `0x7c900000`. A `mov eax, <number>` at the start of a function is the typical opening of an ntdll system-call stub. The code jumps to 5 bytes past `0x7c90d7d2`, which is exactly the length of the instruction it copied. So this looks like an **inline-hook trampoline**: the malware overwrote the first bytes of a system function with a jump to its own code, and saved the displaced instruction here plus a jump back. The second stub at offset 10 (`b8 91 00 00 00 e9`) fits the same pattern. **Status: inferred.** **Falsifier:** `windows.dlllist --pid 1724` shows `ntdll.dll` whose base and size do *not* contain `0x7c90d7d2`. This region has no MZ header and is still code, which is why "no MZ" never clears a hit.

**Misconception repair.**

- **"A malfind hit is a verdict."** *Failed path:* the hypothesis "every hit is malware" is killed by documented benign producers. MemProcFS's detection docs rate its equivalent private-RWX check as a medium false-positive risk, noting JIT-heavy processes make such memory common. The Quincy research paper describes malfind as suffering from a high false-positive rate. Course notes from Sam Bowne also list .NET JIT output as a known false-positive source. I am citing documentation here, not an archived image with a browser-JIT hit, because I found none. Make your own in 20 minutes: boot a clean Windows VM, open a browser and a .NET app, capture RAM, and run `malfind`. Expect hits whose bytes look like the no-MZ stub above. Then use the owner axis to separate them. [github.com +2](https://github.com/ufrisk/MemProcFS/wiki/FS_FindEvil/7fa9a2596b5d6d04cedb9d6da8be8e6bb8d81d90)
- **"Malware always has an MZ header in memory."** Hit #1 above has none and is still code. Injected PEs can also have their headers overwritten after loading. `[Inference]` Forrest Orr's Moneta research on legitimate dynamic code allocation, false positives, and stealth is one place this evasion is discussed. [cyberark](https://www.cyberark.com/resources/threat-research/masking-malicious-memory-artifacts-part-ii-insights-from-moneta)

**Negative evidence, deliberately.** A scoped absence entry reads: "No region that is private and writable+executable with non-zero first page, in PIDs walked by `pslist`, in image SHA-256 `…`, by `malfind` version `…`." Its blind spots follow from the earlier units:

- Regions flipped to read+execute (see the entry prediction).
- Processes unlinked from the list (`psscan` can see them; `malfind` walks the list in the versions I know `[Unverified]`).
- Pages swapped out to disk, which a physical-RAM copy does not contain.

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: transfer to a new real image  
> In the Foundation's Poison Ivy sample, `explorer.exe` (PID 1096) had 20+ memory segments that `malfind` flagged, mostly beginning with function prologues such as PUSH EBX or PUSH EBP. One hit begins `55 8b ec 81 c4 d4 fe ff ff 56 8b 75 08 6a 00 6a`, and another begins `00 11 42 ab 71 07 4a ab 71 2b 3e ab 71 27 4c ab`. (a) Decode the first four instructions of the first hit. (b) Write the claim, one supporting artifact, one falsifying artifact, and a status. (c) What can you say about the second hit from those 16 bytes? [volatilityfoundation](https://volatilityfoundation.org/reverse-engineering-poison-ivys-injected-code-fragments/)

> [!check]- Answer & Why  
> **(a)** `55` is `push ebp`, `8b ec` is `mov ebp, esp`, and `81 c4 d4 fe ff ff` is `add esp, 0xfffffed4`, which is `sub esp, 300`. That is a standard function prologue reserving a 300-byte stack frame, so this hit is a code *fragment*, not a whole PE.  
> **(b)** Claim: "explorer.exe PID 1096 contains code that was written into it at run time." Supporting: the private RWX regions with prologue bytes. Falsifying: an owner check showing a JIT runtime loaded, or regions that turn out to be file-backed. Status: **inferred**. Twenty-plus hits from one process are one finding with many fragments, not twenty findings.  
> **(c)** Almost nothing. Those bytes do not look like a prologue and may be data. Protection says the region *could* hold code, not that it does. Status: **unsupported** until you dump it, hash it, and look at more than 16 bytes.

> [!question] Exit Check 2: production  
> You ran `malfind` over every PID in `pslist` for an image and PID 1484 produced no output. Write the one-line scoped absence entry, and name two reasons it does not prove PID 1484 is clean.

> [!check]- Answer & Why  
> Entry: "No private, writable+executable region with a non-zero first page was reported by `malfind` (version recorded) for PID 1484, among processes walked by `pslist`, in image SHA-256 `…`." It is not proof of cleanliness for two of three reasons. Code can be flipped to read+execute after writing, so it is no longer writable+executable at capture. Pages can be swapped out and absent from the RAM copy. (A third reason: if 1484 were unlinked from the list, `malfind` would not have scanned it at all.) The entry names the scope so a reader can see exactly which questions it answers.

### Retention Anchors

- **Primitives:** VAD (region record); private vs file-backed; read/write/execute flags; MZ plus DOS-header coherence; stub or fragment vs whole PE; owner (what the host legitimately does).
- **Causal edges:**
  - Runtime-written code needs a writable region.
  - A region that is writable and executable and private is the signature `malfind` can see.
  - JIT engines and injectors produce the same signature, so protection cannot separate them.
  - Content and owner break the tie.
  - Dump and hash fixes the bytes your claim refers to.
- **Boundary conditions:**
  - `malfind` is blind to regions flipped to read+execute, to unlinked processes, and to non-resident pages.
  - "No MZ" never clears a hit, and "MZ" never proves malice.
  - Family names and timing are unsupported by this plugin alone.
- **Stop-and-re-triage:** 20 minutes with no recognizable structure in the dump, then switch to owner evidence (process, parent, command line, network). 75 minutes is the whole-unit timebox.
- **Spiral links:** the VAD is the Windows counterpart of the `maps` line from ch07.it01. `malfind`'s coverage is inherited from the process walk of ch07.it03.
- **Next:** ch08.it03, Extracting Files and Registry from Memory.

## Extracting Files and Registry from Memory; Disk Cross-Checks

## Extracting Files and Registry from Memory; Disk Cross-Checks

### Advance Organizer

**Goal.** Pull a file and a registry value out of a memory image, then decide whether what you pulled out is the real thing. The skill is deciding what you may claim from the extraction, not running the plugin.

**Use this when** a case question ("what did the user exfiltrate?") needs file content or registry state, and the only place it might survive is RAM, or RAM plus a disk image of the same machine.

**Refreshers:**

- **ch07.it04:** `filescan` lists *file objects* (the kernel's record that a file was opened). A listing is evidence that a file object existed, not evidence of its content.
- **ch04.it01:** a registry hive is a database file on disk made of keys and values, with a last-write time on each key.
- **ch02.it04:** recovery from disk works from metadata, and carving works from signatures. Here a third source appears: file pieces still sitting in RAM.

**New in this unit:**

1. `dumpfiles` and cached-page completeness.
2. `hivelist` and `printkey` on in-memory hives.
3. Hash comparison against a disk copy.

> **Provenance.** I checked plugin names and options (`--pid`, `--virtaddr`, `--physaddr`; `.dat`, `.img` and `.vacb` outputs) against the Volatility 3 `dumpfiles` source on readthedocs. I did **not** run any command below while writing, so no tool output is reproduced. Blocks that show output are marked "expected by construction", and the rest give an **Observed** slot for you to fill. Your recorded output is the evidence.

> [!question] Entry Prediction  
> `windows.dumpfiles` finishes and writes a 1.2 MB file. `ls` on the disk image shows the original is also 1.2 MB, but the two SHA-256 values differ. List every explanation you can think of before opening the answer.
>
> > [!check]- Answer & Why  
> > There are at least four. (1) Some pages were never in the cache, so the dump has holes. (2) The dump has the right size but wrong content: size alone proves nothing. (3) Memory held a newer, not-yet-written version than the disk. (4) You dumped the wrong kind of cache object (`.img` of an executable is laid out by sections, not as the disk file). The naive step, "same name and size, so same file", cannot tell these apart. The hash only says *different*, and a page-by-page comparison says *where*.

### Conceptual Why + Worked Example

#### Why the dump can be partial

**Concrete.** Windows keeps pieces of files it has read or written in RAM, so it does not go back to the disk each time. Each piece is a **page**: a 4096-byte chunk, the unit the OS manages memory in. A file you opened but only partly read leaves only some pages cached.

**Representational.** An 8-page file, where the cache holds pages 0–2 and 5:

| Page | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| In RAM at acquisition | yes | yes | yes | no | no | yes | no | no |
| Dump content | data | data | data | zeros | zeros | data | zeros | (missing) |

The "zeros" are holes where `dumpfiles` had nothing to write. [Inference from the plugin source, which carves available pages from the memory layer and writes them at their file offsets; confirm on your copy with the toy test below.] Trailing missing pages can also make the output *shorter* than the original.

**Abstract rule.** `dumpfiles` returns *the cached portion*. A dumped file is a claim about some pages, and the hash comparison decides how many.

```mermaid
flowchart TD
  A[filescan: file object found] --> B[dumpfiles on that offset]
  B -->|Error dumping file / nothing written| C[Scoped absence: no cached pages for this object]
  B -->|file written| D[sha256 + count all-zero pages]
  D --> E{Disk copy available?}
  E -->|yes| F[pagediff dump vs disk]
  E -->|no| G[Format integrity witness, claims limited to what it proves]
  F -->|all pages match, same length| H[Observed: identical bytes]
  F -->|zero gaps or short dump| I[Observed: partial; claim only matching pages]
  F -->|non-zero pages differ| J[Observed: differ; cause is Inference]
```

#### Step 0: Build and test the comparison instrument

Test the instrument before trusting it on evidence.

```bash
# Base: Kali rolling | python3 from the distro (record: python3 --version)
# Observed: yours. Expected by construction (not a tool observation) is shown after the command.
cat > pagediff.py <<'EOF'
import sys
P = 4096
d, k = open(sys.argv[1], "rb"), open(sys.argv[2], "rb")
c = dict(match=0, gap=0, differ=0, dump_only=0, past_dump_end=0)
i = 0
while True:
    a, b = d.read(P), k.read(P)
    if not b: break                        # disk file exhausted
    if not a: c["past_dump_end"] += 1      # dump shorter than disk
    elif a == b: c["match"] += 1          # includes legitimately-zero pages
    elif not any(a): c["gap"] += 1        # dump page all zero, disk page not
    elif not any(b): c["dump_only"] += 1  # disk page zero, dump page not
    else: c["differ"] += 1
    i += 1
print(c, "pages:", i)
EOF
python3 - <<'EOF'
P=4096
disk=b"".join(bytes([n])*P for n in (1,2,3,4,5))
dump=bytes([1])*P + bytes(P) + bytes([3])*P + bytes([9])*P + bytes([5])*P
open("toy_disk.bin","wb").write(disk); open("toy_dump.bin","wb").write(dump)
EOF
python3 pagediff.py toy_dump.bin toy_disk.bin
# Expected by construction: {'match': 3, 'gap': 1, 'differ': 1, 'dump_only': 0, 'past_dump_end': 0} pages: 5
```

If your output differs from that line, the script is wrong. Fix it before it touches evidence. Here the gap rate is 1/5 = 20%, which is above this unit's 10% re-triage line.

#### Worked example A: extract a file (MemLabs Lab 1)

**Artifact:** MemLabs Lab 1, `MemoryDump_Lab1.raw`, a public retired Windows 7 image from the MemLabs project. I did not verify its hash or exact contents here, so record the SHA-256 of your download first. Published write-ups for this lab extract an archive named `Important.rar`. **[Unverified from memory: confirm that the name appears in your own `filescan` output.]** There is no flag or answer in this unit.

**Step 1: list before dumping.** The cheapest discriminating artifact is the listing, because it changes no state and costs seconds.

```bash
# Base: Kali rolling | package: volatility3 (record: apt-cache policy volatility3)
# First run fetches Windows symbols (needs network once). If `vol` is absent, use `python3 vol.py` from a git checkout.
sha256sum MemoryDump_Lab1.raw
vol -f MemoryDump_Lab1.raw windows.filescan > filescan.txt
grep -i 'important' filescan.txt
# Observed: record the line(s): offset column, then path. Zero lines is a result too (see Boundary Conditions).
```

*Rejected:* carving with `strings` or `photorec` on the raw image. Cached pages of one file are scattered through physical memory, so signature carving would find a header but not stitch the file. `dumpfiles` walks the kernel's own page records.

**Step 2: dump from the listed offset.** `filescan` is a scan of physical memory, so its offset is most likely *physical*. Use `--physaddr` first, and fall back to `--virtaddr` if nothing is written. [Inference: CrowdStrike's SuperMem notes report that `filescan` offsets are sometimes physical on older Windows, with no flag saying which.]

```bash
mkdir -p dumps
vol -f MemoryDump_Lab1.raw -o dumps windows.dumpfiles --physaddr 0x<OFFSET_FROM_FILESCAN>
ls -l dumps/
# Observed: each row shows a cache type (DataSectionObject / ImageSectionObject / SharedCacheMap),
# the offset, the file name, and an output file ending .dat / .img / .vacb. "Error dumping file" = nothing written.
```

A single file object can yield several outputs. Treat each as a separate piece of evidence, and never merge them by assumption.

**Step 3: hash and count zero pages.** Without a disk copy, an all-zero page is ambiguous: it is either a hole or genuine zero data.

```bash
sha256sum dumps/file.*.Important.rar.*.dat
python3 - <<'EOF'
import glob
for f in glob.glob("dumps/*Important*.dat"):
    d=open(f,"rb").read(); n=len(d)//4096 + (len(d)%4096>0)
    z=sum(1 for i in range(n) if not any(d[i*4096:(i+1)*4096]))
    print(f, len(d), "pages:", n, "all-zero pages:", z)
EOF
# Observed: yours. If zero pages / total pages > 10%, stop and re-triage (see timebox).
```

**Step 4: state the claim with its falsifier.** Do this *before* you call the file recovered.

- **Claim:** "The cached portion of the file object at offset X contains N matching pages and Z zero pages."
- **Supports:** your hash and zero-page count. **Falsifies:** a disk or archive copy whose pages disagree.
- **Status:** *observed* for the counts. Any statement about the *whole* file is *unsupported* until step 5.

**Step 5: get an independent test of completeness.** For an archive, use the format's own checksums. Free equivalent for a licensed tool: `7z t` from `p7zip-full` instead of non-free `unrar`. If the archive's data blocks are encrypted, testing needs the password, so check how far a header listing gets you. Where a disk copy exists, pull the same file with `icat` and run `pagediff.py` (worked example B uses this path).

#### Worked example B: in-memory registry versus the disk hive

**Concept.** Windows changes a hive's data in memory first and writes it to disk later, through the lazy flush and the `.LOG1`/`.LOG2` transaction logs. Some keys are *volatile* and never reach the disk at all. So the in-memory hive and the file on disk can legitimately differ.

**Artifact: self-built control pair** (labeled, because I verified no free public paired memory-and-disk set). Use a Windows evaluation VM in VMware Workstation (free for personal use as of my knowledge) or similar. Suspending the VM gives a `.vmem` (raw RAM) next to the `.vmdk` disk. This stage needs hardware-class tooling, which is why it is the free equivalent.

```powershell
# Guest: Windows eval VM, PowerShell. Ground truth is whatever YOU observe here.
$f="$env:USERPROFILE\Documents\control.bin"
$b=New-Object byte[] (8MB); (New-Object Random).NextBytes($b); [IO.File]::WriteAllBytes($f,$b)
(Get-FileHash $f -Algorithm SHA256).Hash          # record: ground-truth hash
# Reboot so the cache starts empty, then read only the first 1 MB:
$fs=[IO.File]::OpenRead($f); $buf=New-Object byte[] (1MB); $null=$fs.Read($buf,0,$buf.Length); $fs.Close()
New-Item HKCU:\Software\CtfControl -Force | Out-Null
Set-ItemProperty HKCU:\Software\CtfControl -Name Marker -Value "v1"
# wait a minute or two, then:
Set-ItemProperty HKCU:\Software\CtfControl -Name Marker -Value "v2"
# Suspend the VM immediately.
```

[Inference, not observed: you should see mostly the first megabyte of `control.bin` cached, possibly plus read-ahead, and `Marker` may read `v2` in memory but `v1` on disk. Your results decide.]

**Memory side:**

```bash
# Base: Kali rolling | volatility3 | Observed: record yours.
vol -f guest.vmem windows.registry.hivelist
#   -> find the NTUSER.DAT row; note its virtual offset (the user's hive path is in the same row)
vol -f guest.vmem windows.registry.printkey --offset 0x<HIVE_OFFSET> --key "Software\CtfControl"
#   -> record Last Write Time, Name, Data, and the Volatile column
```

**Disk side:**

```bash
# Base: Kali rolling | sleuthkit (record: fls -V) and reglookup (apt)
# Observed: record yours. Confirm flags with `reglookup -h` before trusting my invocation below.
fls -r -o <PART_START_SECTOR> guest-flat.vmdk | grep -i NTUSER.DAT   # note the inode
icat -o <PART_START_SECTOR> guest-flat.vmdk <INODE> > NTUSER_disk.dat
reglookup -p "/Software/CtfControl" NTUSER_disk.dat
```

**Decision.** For files, use a hash and page comparison. For registry, compare key by key and value by value, plus the last-write time. A hash of a hive tells you nothing here because the in-memory hive is not one contiguous file. *Rejected:* dumping the whole hive from memory and diffing it with the disk hive, because paged-out cells and flush state make the bytes differ for reasons unrelated to your question.

If memory shows `v2` and disk shows `v1`, there are three candidate explanations, and each has a different falsifier:

| Explanation | Falsified by |
| --- | --- |
| Memory is newer (the change not yet flushed) | The `.LOG1`/`.LOG2` already contain `v2` and the disk reader ignored them |
| Your disk reader did not replay the logs (the hive is dirty) | A log-aware reader (free: Eric Zimmerman's `rla`, which needs .NET) showing `v1` even after replay |
| The memory page was stale or misread | A second `printkey` with the key's last-write time disagreeing with the value timing |

### Faded Example

*Constructed teaching data, not a tool observation.* A disk file has 6 pages (24,576 bytes). `pagediff.py` printed:

`{'match': 4, 'gap': 0, 'differ': 0, 'dump_only': 0, 'past_dump_end': 2} pages: 6`

The whole-file SHA-256 values differ. Steps 1–2 are done for you:

1. **Gap rate, counting the missing tail as a gap:** 2/6 ≈ 33%, which is above the 10% line.
2. **Do any present pages disagree?** No (`differ` = 0).

> [!question] Complete steps 3 and 4  
> **Step 3.** Write one testable sentence for what you may claim about the dump, and its status. **Step 4.** Name the artifact that would raise the claim to the whole file, and the artifact that would falsify it.
>
> > [!check]- Answer & Why  
> > **Step 3.** Claim: "The first 16,384 bytes of the dump equal the first 16,384 bytes of the disk file." Status: *observed*. Any claim that the dump holds the whole file is *unsupported*, because pages 5–6 are not in the dump. The hashes differ even though no present page differs, which is the trap: a zero `differ` count does not mean "complete". **Step 4.** Raising it: a complete disk copy of the same file, or the missing pages from a second cache object (`.vacb` or another file object for the same path). Falsifying the matching-prefix claim: a disk page in the first four that differs on re-read. Re-triage trigger fired (33% > 10%), so go to the disk copy for content and keep memory as evidence that the file was cached.

### Boundary Conditions & Failure Modes

| Situation | What breaks | What to do |
| --- | --- | --- |
| `dumpfiles` writes "Error dumping file" or nothing | No cached pages reachable for that object | Write a scoped absence: "no cached pages for object at X in image H using volatility3 vA.B.C". It is not a claim that the file never existed. |
| Zero pages with no disk copy | A zero page is ambiguous (hole or real zero data) | Report the count. Do not call it a gap or real data. |
| Executable dumped as `.img` | Section layout is not the disk byte layout, so a hash mismatch is expected | Compare the `.dat` copy if present, or compare PE section contents, not the raw file. |
| Dump length ≠ disk length | `pagediff.py` stops at the disk end, so a longer dump hides surplus bytes | Check sizes first; treat the extra bytes as unexplained. |
| Disk hive is dirty | Your reader shows pre-log state | Replay the logs before calling it a disagreement. |
| Volatile key absent on disk | Expected, not tampering | Check the `Volatile` column. |
| Paged-out hive cells | `printkey` returns errors or partial subkeys | Report the unreadable region as a limit of this extraction. |

**Failed path (named).** *"`dumpfiles` returned the file, so it was complete."* What kills it:

- The toy run shows a dump with a zero hole that looks like a valid file.
- The faded example shows a short dump with `differ` = 0 and different hashes.
- A completeness test (hash, page comparison, or format check) is the only valid evidence of completeness.

**Timebox for a novice: 75 minutes.** 15 for setup and symbols, 20 for filescan, dump and hashing, 15 for `pagediff`, 15 for registry, 10 for the write-up. **Stop and re-triage if zero-filled gaps exceed 10 percent** (including a short dump). Then:

1. Try other cache objects for the same path (`.vacb`, a second file object).
2. Take content from the disk copy via `icat`.
3. Downgrade the memory claim to "file object existed and N pages were cached".

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> You have `case.raw` (memory) and `disk.E01`. A filescan hit shows `\Users\sam\Documents\q3.xlsx`. `dumpfiles` writes a `.dat` and a `.vacb` for it, with different sizes. A teammate says: "Same name, it's in memory, so Sam still had the whole spreadsheet at the time." Write the exact sequence of commands you would run (tools, not outputs), and write the one-sentence claim you can defend, its falsifier, and its status. Then state one thing you must **not** claim.
>
> > [!check]- Answer & Why  
> > **Sequence.** `sha256sum` on `case.raw` and `disk.E01` (record both); `fls -r` and `icat` to pull `q3.xlsx` from disk; `sha256sum` on the disk copy and each dump output; `pagediff.py` for each dump (`.dat` and `.vacb` separately, since they can cover different pages); zero-page count on each. **Claim:** "The `.dat` output holds N pages byte-identical to the disk file, the `.vacb` holds M, and K pages are zero-filled in each." Status: *observed*. **Falsifier:** any disk page that disagrees with a present dump page. **Must not claim:** possession of the whole file in memory, or the user's *intent* or *time* from cached pages. If gaps exceed 10%, re-triage to disk-based content. If `pagediff` shows `differ` > 0, the cause (newer in-memory data versus an older disk copy) is *inferred*, not observed.

> [!question] Transfer: registry  
> `printkey` on a user's `NTUSER.DAT` hive in memory shows a `RunMRU` entry that `reglookup` on the disk hive does **not** show. Write the claim, the supporting artifact, the falsifying artifact, and the status. Then name two explanations that do *not* involve tampering.
>
> > [!check]- Answer & Why  
> > **Claim:** "At the moment this image was taken, the in-memory hive held a `RunMRU` entry that the on-disk hive, as read by `reglookup`, does not hold." **Supports:** your `printkey` line (offset, value, last-write time) and the `reglookup` run with its scope. **Falsifies:** a log-replayed read of the disk hive showing the entry. **Status:** *observed* for each side separately; *inferred* for any cause. Non-tampering explanations: (1) the change was still in memory or in `.LOG1`/`.LOG2` and had not reached the main hive file; (2) your disk reader did not replay the logs. A third, if the Volatile column says `True`: the key is volatile and never has a disk copy.

### Retention Anchors

**Decision triggers**

- `filescan` hit, then `dumpfiles`, then hash plus zero-page count, *before* any "we have the file" sentence.
- Disk copy available → `pagediff`. None available → a format integrity check, and a narrower claim.
- Registry question → compare key and value, with the last-write time, and read the `Volatile` column.

**Invariants**

- A cached page proves the page was in RAM, not that the file was complete.
- Memory and disk are two copies taken at different moments, so differences need explaining, not assuming.
- "Nothing written" is a result when it carries its scope (image hash, tool and version, offset).

**Common error traps**

- "Returned a file, so complete" (the failed path).
- Treating `.img` as the disk bytes of an executable.
- Counting zero pages as holes with no disk copy to prove it.
- Hashing a hive instead of comparing values.
- Reading a hive mismatch as tampering before checking logs and volatility.

## Memory Timelines and Their Limits

## Memory Timelines and Their Limits

### Advance Organizer

**Where you are.** Chapter 8 of 10, Memory Forensics II. You can already list processes, read command lines, and pull files and registry hives out of a memory image (ch08.it01 showed what was typed or launched in live processes; ch08.it03 showed how to extract content and cross-check it against a disk copy). From ch03.it04 you know how a super-timeline sorts many sources into one time-ordered list and how to pivot on a time window.

**The problem this unit solves.** The question is "what did the user exfiltrate, and when?" and the only evidence is a memory dump. A disk timeline can reach back months. A memory dump is a copy of RAM (the computer's working memory) taken at one instant, so it holds only what was still alive at that instant. Reading it as a history will make you say things the evidence cannot support.

**Three new ideas** (all defined below):

- **Memory-derived time anchor:** a timestamp you read out of the dump that you can pin events to.
- **Capture time as the upper bound:** nothing in the image can have happened after the moment of capture.
- **Coverage limit of a snapshot:** the span of time the image can speak about at all, and the span where it is silent.

**Artifact for this unit:** `cridex.vmem`, a retired, publicly archived Windows XP memory image from the Volatility Foundation's public sample set. It contains the Cridex banking-trojan infection, so it is a safe, legal practice target.

> [!question] Entry Prediction  
> You have `cridex.vmem`. A colleague says: "The dump proves the user's session started sending data out at about 02:43." Before reading on, commit to an answer. (1) What single timestamp must you establish first, and why that one? (2) What is the strongest statement you could defend about when a network connection in the dump was opened?
>
> > [!check]- Answer & Why  
> > (1) The **capture time**, the moment the RAM copy was taken. It is the one timestamp that bounds every other row from above, and it is the cheapest to read. Every later judgement ("was this recent?", "is this inside coverage?") is measured against it.  
> > (2) Only an interval: *after the owning process was created, and no later than capture*. Memory structures for connections on this OS carry no creation time of their own (shown below), so a point time like "02:43" would be invented precision. If your answer was a single time, that is the habit this unit repairs.

---

### Concrete-to-Abstract Model

#### Concrete: the first three readings on Cridex

Plain-language terms first:

- **Process:** a running program. The OS keeps a small record for each one, including the time it was created.
- **Guest clock:** the clock inside the machine that was running when RAM was copied. Every time in a memory image is a reading of this clock, so it can be wrong (clock skew, from ch00.it02, is bounded but real).
- **Snapshot:** one instant, not a recording.

**Cheapest discriminating artifact first.** Of everything in the dump, the capture time costs one command and constrains every other row, so you read it first.

```bash
# Base image: Kali rolling (Debian-based). Package: volatility3 from the Kali repo (free).
# Entry point is `vol` on Kali packages; `vol3` on pip installs. Check: which vol vol3
# Record the version you ran (do not trust memory): vol --help | head -n 3
sha256sum cridex.vmem | tee cridex.sha256     # integrity witness, record it before analysis
vol -f cridex.vmem windows.info               # prints a SystemTime row among kernel details
```

**Reference value, with the status stated honestly.** The public Cridex walkthroughs for Volatility 2 report the image date/time as **2012-07-22 02:45:08 UTC**. Volatility 3 prints the same underlying value under the field name `SystemTime`. I did not re-run this in this session. [Unverified] Your own run is the observation; write down what you see, and if it differs from the reference, trust your run and note the difference.

**Process creation times** come from a different place: the process record itself.

```bash
# Same image/package as above.
vol -f cridex.vmem windows.pslist             # CreateTime column = kernel-written at process creation
vol -f cridex.vmem windows.psscan             # pool-scan view; use it if pslist misses entries (ch08 earlier units)
```

Reference rows from public Cridex walkthroughs (same caveat, [Unverified], re-run to confirm):

| Process | PID | Created (UTC, reference) |
| --- | --- | --- |
| explorer.exe | 1484 | 2012-07-22 02:42:36 |
| reader_sl.exe | 1640 | 2012-07-22 02:42:36 |
| alg.exe | 788 | 2012-07-22 02:43:01 |
| wuauclt.exe | 1136 | 2012-07-22 02:43:46 |
| wuauclt.exe | 1588 | 2012-07-22 02:44:01 |

> **Plugin-support check before you read any silence.** Network plugins are written for specific Windows generations. `windows.netscan` targets Vista and newer pool structures, and Cridex is Windows XP. [Unverified] I have not confirmed whether your Volatility 3 build parses XP connections. If it prints nothing, that is a statement about the plugin, not about the machine. The public Cridex walkthroughs used Volatility 2's `connscan` and `connections` for this image, and those are the free equivalent (Volatility 2 needs Python 2; it is not a Kali-packaged tool, so check availability before planning around it). The reference result: **PID 1484 (explorer.exe) owns connections to two remote endpoints on port 8080.** [Unverified: recalled from public walkthroughs; confirm with your own run.]

#### Representational: what the image can and cannot see

```mermaid
flowchart LR
    A["Before earliest surviving creation time<br/>SILENT: no live object, no coverage"] --> B["02:42:36<br/>explorer.exe 1484 created<br/>(kernel-written record)"]
    B --> C["Connections owned by 1484 exist<br/>NO own timestamp on XP<br/>interval only: after B, up to D"]
    C --> D["02:45:08<br/>CAPTURE TIME<br/>upper bound for every row"]
    D --> E["After capture<br/>IMPOSSIBLE to appear in this image"]
```

Read the diagram as three zones. Left of the first creation time the image is silent. Between the earliest creation time and capture, the image holds live objects whose times you can bound. Right of capture, nothing can be in the image.

#### Abstract: the invariant

For any object $o$ that is still present in the image (live, or leaving a trace such as a stale record):

$$
t_{\text{created}}(o) \;\le\; t_{\text{observable}}(o) \;\le\; T_{\text{capture}}
$$

- The **lower bound** comes from the owning process's creation time (a socket cannot be older than the process that owns it, assuming the owner attribution is right).
- The **upper bound** is always the capture time.
- **Coverage:** for a user session, the image speaks only about the window from its earliest surviving creation time to capture. With the reference values that window is $02{:}45{:}08 - 02{:}42{:}36 = 2\text{ min }32\text{ s} = 152$ s for `explorer.exe`'s life.

**Strings as time anchors, a second kind.** A string inside a process's memory may carry its own time, for example an HTTP `Date:` response header (you know headers from the HTTP unit). That time was set by the *server's* clock when the data was produced, so it bounds when the data could have entered memory: $t_{\text{server}} \lesssim t_{\text{in memory}} \le T_{\text{capture}}$. Two cautions: it says nothing about what the user did with the data, and it inherits the server clock's accuracy. Attribute any such string to a process via its virtual address (from ch08.it01) before you rely on it.

---

### Worked → Faded Practice + Misconception Repair

#### The decision, shown

| Candidate approach | Verdict | Why |
| --- | --- | --- |
| **Anchor on capture time, then bound each row** | **Chosen** | One cheap reading constrains every later claim; matches "cheapest discriminating artifact first". |
| Run the full timeliner and read every row | Rejected as a *first* step | Volume without a frame; you cannot tell which rows are inside coverage. Use it *after* the anchor, with `-r csv` and a time-window filter (the ch03.it04 skill). |
| Treat process order or PID order as history | Rejected | PIDs are reused and the list is only the survivors; order is not a log. |
| Take time from registry hive times extracted from memory | Rejected for this question | Those are disk-state write times, a different question from "what was live and when". |

#### Worked example: from artifacts to defensible claims

**Step 1. Anchor.** `windows.info` gives capture time $T$ = reference 02:45:08. Status: **observed** (it is a guest-clock reading, subject to clock skew).

**Step 2. Creation times.** `pslist` gives `explorer.exe` (1484) created 02:42:36 and `reader_sl.exe` (1640) created 02:42:36. Status: **observed**. Why trustworthy: the kernel writes `CreateTime` when it builds the process record, so user programs cannot set it casually (the same user-mode-versus-kernel writability contrast you drew for NTFS timestamps in the disk units). What can still go wrong: the guest clock itself being wrong, and a recycled record belonging to a different process.

**Step 3. Connections.** The connection structures on this OS show endpoints, state and owning PID, but no time. So the statement is: *a connection owned by PID 1484 existed in the interval [02:42:36, 02:45:08]*. Status: **inferred**, because the lower bound rests on the owner-PID attribution being correct. Falsifier: the PID's process record turning out to be stale or reused. Pool-scan results can include closed or stale entries (from the netscan unit), so "existed" is the strongest verb, not "was open at capture".

**Step 4. The exfiltration question.** "Data was sent" would need payload or byte counts. The structures give neither. Status: **unsupported**. Support would be a buffer residue in a process's memory or a packet capture (a different artifact class); falsifier would be nothing that this image can supply on its own.

**Step 5. Timeline from the five rows plus capture:**

| Time (UTC, guest clock) | Claim | Supporting artifact | Falsifying artifact | Status |
| --- | --- | --- | --- | --- |
| ≤ 02:45:08 | Image was captured no later than this | `windows.info` SystemTime | Evidence the guest clock was changed | observed |
| 02:42:36 | `explorer.exe` 1484 created | `pslist` CreateTime | Stale or recycled record at that PID | observed |
| 02:42:36 | `reader_sl.exe` 1640 created | `pslist` CreateTime | Same | observed |
| 02:42:36 → 02:45:08 | A connection owned by 1484 existed to a remote port 8080 endpoint | Connection structure with owner PID | Owner PID shown wrong or entry stale | inferred |
| Not given | Data left the host | none in memory | A packet capture showing no such traffic | unsupported |
| Before 02:42:36 | Anything about the session | none | none | outside coverage |

#### The failed path

**Wrong hypothesis:** "Nothing about a file upload appears in memory, so no upload occurred."

**Evidence that kills it:** the snapshot is only live state, and here the user-visible session is at most 152 s wide on the reference values. A file uploaded an hour earlier, from a process that has since exited, leaves no live structure. Freed pages may leave residue, but residue is partial and unpredictable. So "found nothing" has to be written as an absence statement *with its scope*: "In `cridex.vmem` (sha256 recorded), captured at 02:45:08, no live record of X was found by plugin P; the image does not cover earlier time."

> [!question] Faded step  
> Using the reference values, state the narrowest interval you can defend for "the connection owned by PID 1484 existed", and give its status. Then say what one new fact would let you shrink the interval from the left.
>
> > [!check]- Answer & Why  
> > Interval: 02:42:36 to 02:45:08 (152 s wide). Status: inferred (it depends on the owner-PID attribution). The interval's right edge is the capture time. Its left edge is the owning process's creation time, because a socket cannot predate its owner. To shrink it from the left you need a timestamp on the connection itself, for example a creation field on a newer Windows version (the netscan structures on Vista and newer carry one) or a time-carrying string attributed to that process. Neither is available on this XP image, which is why the honest answer is an interval, not a moment.

#### Misconception repair

| Misconception | Why it fails |
| --- | --- |
| "Memory covers the whole session history." | RAM holds what is alive or not yet overwritten. Exited processes and closed connections vanish or decay. The image covers a window ending at capture, and the left edge is the earliest surviving record, not the start of the user's activity. |
| "Memory times are as reliable as filesystem times." | Both come from the guest clock, but they differ in three ways. Filesystem times persist for months and can be cross-checked by several attributes (the SI/FN contrast). Memory times are sparse (some structures, like XP connections, carry none) and are overwritten as pages are reused. And the capture-time anchor depends on how the image was taken: for a suspended-VM file like `.vmem` the machine was paused, so smearing is likely small [Inference], but you should still state the acquisition method. |

---

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Causal explanation  
> In two or three sentences, explain why the capture time is an *upper bound* for every timestamp-derived claim from a memory image, and why that makes "nothing found" a coverage-limited result.
>
> > [!check]- Answer & Why  
> > A memory image is a copy of RAM made at one instant, so every structure in it was written by or before that instant; nothing from after capture can exist in it. Absence therefore only means "not live (or not recoverable) by capture time", and it says nothing about earlier moments the live state no longer reflects. A defensible "nothing found" names the image, the capture time, the plugin used, and the span that was not covered.

> [!question] Exit Check 2: Novel application (reasoning exercise, schematic values, not tool output)  
> You are given a different Windows 10 memory image captured at time $T$. The question is whether the user exfiltrated a file at some time last week. `windows.netscan` lists no connections to the suspect host, and the earliest process creation time in the image is 11 days before $T$ for a long-running service. You also find a user-session process created 90 minutes before $T$. Write the status for the claim "no exfiltration to that host last week", and one sentence on what the process times tell you about coverage.
>
> > [!check]- Answer & Why  
> > Status: **unsupported** (not "refuted"). The scope sentence is: "In this image (hash recorded), captured at $T$, netscan found no connection to the host; the user session visible in memory started 90 minutes before $T$, so last week is outside what it can show." The long-running service's creation time is not the user session's coverage; use the creation time of the processes relevant to the question. A claim can be strengthened only by an artifact class with a longer reach, such as a disk-side record or a log, which is where the next chapter goes.

---

### Retention Anchors

**Core primitives**

- Capture time (`windows.info` SystemTime) is read first and bounds every row from above.
- Creation times (`pslist`/`psscan` CreateTime) are kernel-written lower bounds for what a process owns.
- String-embedded times bound when data could have entered memory, subject to the other clock's accuracy.
- Claim form: one sentence, supporting artifact, falsifying artifact, status (observed / inferred / unsupported).

**Causal edges**

- A socket cannot predate its owning process, so owner creation time gives the left edge of the interval.
- Capture is one instant, so nothing later can appear, which fixes the right edge.
- Exited or freed objects leave no reliable live record, so the left edge of coverage is the earliest surviving record, not the start of the activity.

**Boundary conditions**

- All times are guest-clock readings; clock skew still applies.
- Some structures carry no time (XP connections), so intervals, not points.
- Read a plugin's OS support before reading its silence.
- Timebox: 60 minutes. Re-triage if the capture time cannot be established within about 15 minutes (check symbol/banner match from ch07.it02, then try the Volatility 2 fallback); without the anchor, no row can be bounded and you should not publish a timeline.

**Spiral links:** `timeliner` output is the memory-side sibling of the plaso pivoting in ch03.it04; Volatility 3 needs a symbol table that matches the kernel banner (ch07.it02); FILETIME values shown as UTC come from the epoch and zone rules of ch00.it02.

## Chapter 8 Synthesis: Memory Forensics II: Exfiltration Evidence and Triage

This chapter has one habit running through all four units: **a finding is only as strong as its scope.** Every tool answers a narrow question. Your job is to say exactly what it answered, what it could not see, and what would prove you wrong.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    IMG["Memory image: record SHA-256 first"] --> INFO["windows.info SystemTime: the right edge of every row"]
    IMG --> WALK["Process walk: pslist and psscan"]
    IMG --> STR["strings hit: raw text with an offset"]

    WALK --> CMD["cmdline in PEB: how a process was launched"]
    WALK --> CON["conhost buffers"]
    CON --> HIST["History buffer: submitted lines only, bounded, no wall-clock time"]
    CON --> SCR["Screen buffer: typed lines plus output"]

    STR --> PT["Page tables"]
    PT --> MAPPED["Process plus virtual address"]
    PT --> FREE["FREE MEMORY: freed residue or unlinked owner"]
    FREE -. "check psscan for a hidden owner" .-> WALK

    WALK --> VAD["VAD regions"]
    VAD --> RWX["Private + read/write/execute: what malfind sees"]
    RWX --> TIE["Content and owner break the tie: MZ, stub, host, parent, network"]
    TIE --> DUMP["Dump and hash the region"]

    IMG --> FS["filescan hit"]
    FS --> DF["dumpfiles"]
    DF --> HZ["Hash plus zero-page count"]
    HZ --> DISK{"Disk copy available?"}
    DISK -->|yes| PD["pagediff against disk"]
    DISK -->|no| FMT["Format integrity check and a narrower claim"]

    IMG --> REG["Registry: compare key and value, last-write time, Volatile column"]

    WALK --> CT["CreateTime: left edge for what a process owns"]
    INFO --> INT["Time interval, never a made-up point"]
    CT --> INT

    CMD --> LEDGER["Ledger row: claim, supporting artifact, falsifying artifact, status, scope"]
    HIST --> LEDGER
    MAPPED --> LEDGER
    FREE --> LEDGER
    DUMP --> LEDGER
    HZ --> LEDGER
    PD --> LEDGER
    FMT --> LEDGER
    REG --> LEDGER
    INT --> LEDGER
```

**How to read the map**

- **Everything starts at the image.** Hash it, then anchor time with `windows.info` before you trust any other row.
- **The process walk feeds almost everything.** Command lines, console history, `malfind`, and creation times all depend on it, so an unlinked process weakens all of them at once.
- **Every path ends in the ledger.** A finding that cannot name its falsifier and its scope is not finished.

### Side-by-Side Discrimination Table

| Pair | Use A when... | Use B when... | Failure mode to avoid |
| --- | --- | --- | --- |
| **`cmdline` vs history buffer** | You need how a process was *launched* (stored in the `PEB`). | You need lines a person *submitted* at a console prompt (conhost). | Treating a launch string as proof someone typed it, or expecting history to hold old, evicted lines. |
| **History buffer vs screen buffer** | You want only submitted input. | You want typed lines *plus* program output. | Quoting output as if the user typed it. Output goes only to the screen buffer. |
| **Strings hit mapped to a process vs `FREE MEMORY`** | The hit maps to a (process, virtual address) pair. You can name an owner. | The page is freed or the owner is unlinked. You can only say the text existed in RAM. | Naming an owner for residue. Also forgetting the plugin maps from list-walked processes, so an unlinked process can *look* like `FREE MEMORY`. |
| **`malfind` hit vs `malfind` silence** | A private, writable and executable region is flagged. It is a lead, not a verdict. | Nothing flagged. That only says "no region matched *this plugin's* view". | "Silence means clean." `malfind` is blind to read+execute flips, unlinked processes, and non-resident pages. |
| **MZ present vs no MZ** | MZ plus a coherent DOS header suggests a PE. Judge whole PE vs stub or fragment. | No MZ tells you the region is not a PE *at the start*. | "No MZ clears it" and "MZ proves malice" are both wrong. JIT engines and injectors look alike, so content and owner decide. |
| **Dumped file vs complete file** | `dumpfiles` returned bytes, then hash and count zero pages. | You have a disk copy, so use `pagediff`. | "It returned a file, so we have it." A cached page proves the page was in RAM, not that the file was whole. |
| **Memory copy vs disk copy** | You want what was cached in RAM at capture. | You want what was stored on disk at another moment. | Assuming they should match. They are two copies at two moments, so explain differences before blaming anyone. |
| **Registry: key/value compare vs hashing a hive** | You compare a specific key and value, with last-write time and the `Volatile` column. | (Almost never.) Hashing a hive says little about one value. | Calling a mismatch "tampering" before checking logs and volatile data. |
| **Capture time vs creation time vs embedded string time** | Capture time is the hard upper bound on every row. | Creation times are lower bounds for what a process owns. String times bound when data *could* have entered memory. | Publishing a single point in time. Without the capture anchor you cannot bound any row, so you should not publish a timeline. |
| **Raw `strings` offset vs physical address** | Treat them as equal only for a flat raw image. | For anything else, map through the tool that knows the layout. | Quoting an offset as an address on a non-flat image. |

### Interleaved Practice Set

> [!question] **Problem 1: The orphan archive name**  
> You run `strings` on a flat raw image and find `C:\Users\dana\Desktop\q3_clients.zip` in a line that looks like a command. Mapping through page tables, the hit lands in `FREE MEMORY`. `windows.info` shows a capture time of 14:40 (guest clock). The history buffer from the only conhost is empty, and the plugin output for that console shows no lines.
>
> 1. What can you honestly say about who typed it?
> 2. What should you check before settling on "residue"?
> 3. Write the one-sentence claim and its status.

> [!check]- Answer & Why
>
> 1. **You cannot name a typist or an owning process.** `FREE MEMORY` means the bytes were there, but freed pages keep old bytes until reuse, so text can outlive its owner. Empty history output is a statement about *your tool's view*, not about the user.
> 2. **Check `psscan` for an unlinked or exited process that could own the page.** The mapping runs from list-walked processes, so an unlinked process can masquerade as `FREE MEMORY`. Also confirm the offset-to-address reading is valid. Offsets equal physical addresses only because this image is flat raw.
> 3. Example: *"The string `q3_clients.zip` existed in a freed page at capture time; no live process owns it."* Status: **observed** for existence, **unsupported** for who typed it or whether the archive was ever created. Falsifier: a `psscan` or `filescan` result tying it to a specific process or file. Scope: image hash, tool and version, the offset.

> [!question] **Problem 2: The tempting red flag**  
> `malfind` flags a private region with read, write, and execute flags in a long-running browser process. The first bytes are not `MZ`. A teammate says, "No MZ, so it's just the browser's JIT. Close it." Another says, "RWX in a browser? That's injected malware."
>
> 1. Which teammate is right?
> 2. What do you do next, in what order, and when do you stop and change approach?

> [!check]- Answer & Why
>
> 1. **Neither has earned the conclusion.** JIT engines and injectors produce the *same* signature, so protection flags cannot separate them. "No MZ" never clears a hit, and a flagged region never proves malice.
> 2. Dump the region and hash it, so your claim points at fixed bytes. Then look at content (any recognizable structure, stub or fragment vs whole PE) and **owner** evidence: what the host legitimately does, its parent, its command line, its network activity. If **20 minutes** of looking at the dump show no recognizable structure, stop staring at bytes and switch to owner evidence. Keep the whole unit within its **75-minute** timebox. Status stays **inferred** until content or owner evidence tips it.

> [!question] **Problem 3: The file that "came back"**  
> `filescan` finds `C:\Staging\bundle.7z`. `dumpfiles` extracts it. A colleague writes in the report: "We recovered the exfiltrated archive." You hash the output and notice about a third of its pages are zero-filled. There is no disk image for this host.
>
> 1. What is wrong with the sentence?
> 2. With no disk copy, can you call the zero pages "holes in the file"?
> 3. What is the strongest claim you *can* make?

> [!check]- Answer & Why
>
> 1. **A returned file is not a complete file.** A cached page proves that page was in RAM, not that the file was complete. Nothing yet connects this file to *exfiltration* either, since that needs a network or process link, which is a different artifact.
> 2. **No.** Counting zero pages as holes with no disk copy to prove it is an error. Zero pages could be uncached data, not missing content. Do a format integrity check on what you have and narrow the claim.
> 3. Example: *"A file named `bundle.7z` was present in the file cache at capture; N of M pages recovered, hash X."* Status: **observed** for presence and hash, **unsupported** for completeness and for exfiltration. If a disk copy later appears, `pagediff` can upgrade the completeness claim.

> [!question] **Problem 4: Pinning down "when"**  
> An investigator writes: "The upload happened at 14:10." Their evidence: a socket to an external address owned by a process whose `CreateTime` is 14:02, a console history line showing an upload command (no time on it), and `windows.info` SystemTime of 14:40. Separately, a Run key value in a registry hive from memory differs from the disk copy's value, and a teammate says "someone tampered with it."
>
> 1. What interval can you actually support?
> 2. What do you say about the 14:10 claim?
> 3. What should you check before the "tampering" claim goes in the ledger?

> [!check]- Answer & Why
>
> 1. **Between 14:02 and 14:40 (guest clock).** A socket cannot predate its owning process, so the creation time is the left edge. Capture is one instant, so nothing later can appear, which is the right edge. Clock skew still applies, because every time is a guest-clock reading.
> 2. **14:10 is unsupported.** History has no wall-clock time in the published output. Nothing here pins the point inside the interval. Rewrite it as an interval and say the point is not determined. Also remember the left edge of coverage is the earliest *surviving* record, since exited or freed objects leave no reliable live record.
> 3. **Check logs and volatility first.** Memory and disk are copies taken at different moments, so a difference needs explaining, not assuming. Compare the key and value with last-write time, and read the `Volatile` column. A mismatch alone is **not** evidence of tampering.

### Novel Transfer Challenge

> [!question] **Triage ticket: "Did Priya's laptop leak the pricing sheet?"**  
> You have one flat raw memory image from a Windows laptop (hash recorded), plus a brief from the helpdesk. Facts you gather:
>
> - `windows.info` SystemTime: 09:55 (guest clock).
> - `pslist` shows a `sync_agent.exe` created at 09:20. `psscan` shows one extra terminated entry for `zip_helper.exe`, with a CreateTime of 09:31 and an exit time before capture.
> - A strings hit for `pricing_2026.xlsx` maps to `FREE MEMORY`.
> - `filescan` finds `pricing_2026.xlsx`. `dumpfiles` returns it, but about half its pages are zero-filled. No disk image exists.
> - `malfind` returns nothing for `sync_agent.exe`.
> - A network connection from `sync_agent.exe` to an external address is present.
>
> Write **three ledger rows** (claim, supporting artifact, falsifying artifact, status, scope) that you can defend, and name the **one next step** that would most improve the weakest conclusion.

> [!check]- Answer & Why  
> **Row 1: Timing of the connection.**
>
> - *Claim:* `sync_agent.exe` held an external connection at some point between 09:20 and 09:55 (guest clock).
> - *Supporting:* the connection record, `sync_agent.exe` CreateTime 09:20, `windows.info` 09:55.
> - *Falsifying:* evidence the owner is a different process, or a skewed guest clock.
> - *Status:* observed (connection exists); the interval is inferred. *Scope:* this image hash, tool and versions. The left edge is the earliest surviving record, so earlier activity is not excluded.
>
> **Row 2: The spreadsheet in memory.**
>
> - *Claim:* `pricing_2026.xlsx` was in the file cache at capture, with about half its pages recovered.
> - *Supporting:* `filescan` hit, `dumpfiles` output, hash, zero-page count.
> - *Falsifying:* a disk copy or integrity check showing the file is complete, or a different file at that path.
> - *Status:* observed (presence and recovered pages); **unsupported** for completeness. Without a disk copy, zero pages are not proven holes. *Scope:* image hash, tools, offsets.
>
> **Row 3: Link between the file and the upload.**
>
> - *Claim:* **No supported link** between `pricing_2026.xlsx` and the external connection. The strings residue is in `FREE MEMORY` with no live owner, and the extra `psscan` entry (`zip_helper.exe`, 09:31, exited) is a *candidate* owner only.
> - *Supporting:* the `FREE MEMORY` mapping and the `psscan`-only entry. *Falsifying:* page-table evidence tying that residue to `zip_helper.exe`, or command-line or console evidence naming both.
> - *Status:* **unsupported**. The `malfind` silence for `sync_agent.exe` says only that `malfind` found no matching region, and it is blind to unlinked processes and non-resident pages. It does not clear anything.
>
> **Weakest conclusion and best next step:** the file-to-upload link. Check whether the `psscan` entry for `zip_helper.exe` can be dumped or mapped (cmdline, handles, or the residue page's owner). Evidence tying that process to both the spreadsheet and the 09:20-to-09:55 window would upgrade Row 3. If it cannot be recovered, say so in the report and keep it unsupported. Then request the disk copy so `pagediff` can resolve completeness.


# Defensible Reporting and Unaided Capstones

## Independence and Corroboration of Evidence

## Independence and Corroboration of Evidence

> **Provenance note (read once).** Every fact about the case below (devices, paths, times) comes from NIST's published CFReDS Data Leakage Case scenario and answer key. The key states what the simulated user did, which is ground truth for the exercise, not something your tools will print. I did not run tools against the images while writing this unit. Each command block gives the exact command, the package, what to read, and an `Observed:` line for you to fill in. Nothing here is a captured output, and I will not invent one.

### Advance Organizer

**Where this fits.** You can already read single artifacts: LNK shortcut files, Jump Lists, ShellBags (ch04.it03), and email and sync-client stores (ch05.it02). You also know the ledger row: *claim, supporting artifact, falsifying artifact, status* (ch00.it04).

**The problem.** A report that says "the user copied the secret files" gets challenged with "how sure are you?" Many analysts answer by counting: "three artifacts agree." This unit replaces counting with a better question: **how many separate things had to go right (or wrong) for these artifacts to exist?**

**Setting.** The case is the NIST CFReDS Data Leakage Case. The scenario describes a Windows 7 Ultimate SP1 PC and a 4 GB exFAT USB drive called RM#1. It also describes a 4 GB FAT32 USB drive (RM#2) and a CD-R (RM#3), all imaged in E01 format, converted from VMDK. The key says that on 2023-03-23... [nist](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html)

Correction on the date: the key places the activity on **2015-03-23**, and I use that date throughout. The key says RM#1 was connected at 14:31, a search for "secret" ran at 14:36, and confidential files were copied from RM#1 to \Desktop\S data on the PC at 14:39. It also lists an email from the informant's NIST address to the conspirator's address at 14:44 reading "Successfully secured." [scribd](https://www.scribd.com/document/518447859/leakage-answers)[nist](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)

**Environment and budget.** Kali rolling, packages `ewf-tools`, `sleuthkit`, `liblnk-utils`. Timebox: **60 minutes** for a novice.

**Stop and re-triage if** you finish grouping and no two artifacts for your claim are causally independent. Then the claim is single-source, so downgrade its status and go find a second recorder instead of polishing the first.

> [!question] Entry Prediction  
> Your ledger says "file X was opened at 14:39." Three artifacts agree: a LNK file in the user's Recent folder, a Jump List entry, and a second parse of the same LNK with a different tool. How many *independent* confirmations do you have? Commit to a number before opening the answer.
>
> > [!check]- Answer & Why  
> > **One at most.** The second parse reads the same bytes, so it is duplication. The Jump List entry is, on current understanding, written by the same Windows shell "recent document" mechanism that creates the LNK, so one user action produced both. Three artifacts, one source. Counting copies of a record tells you how many times it was copied, not how often it was witnessed.

### Intuition to Formalism (Concreteness Fading)

#### Concrete: three witnesses and one rumor

Imagine three people say the bank was robbed at noon. You find all three heard it from the same neighbor. You have **one witness and two echoes**. If the neighbor misread the clock, all three are wrong together.

Now suppose a security camera, a till log, and the neighbor all agree. They are separate recorders, and a mistake in one does not automatically infect the others. That is **corroboration**.

#### Representational: group by causal source

Draw an arrow from each real-world **event** to the **recorder** (the system component that writes the artifact), then to the artifact.

```mermaid
flowchart LR
  E1["Event: user opens a file in Explorer"] --> R1["Shell recent-documents recorder"]
  R1 --> A1["LNK in Recent"]
  R1 --> A2["Jump List entry"]
  E2["Event: file is copied onto the PC"] --> R2["NTFS metadata recorder"]
  R2 --> A3["MFT record: born time of the copy"]
  E2 --> R3["NTFS change-journal recorder"]
  R3 --> A4["USN create record"]
  E3["Event: mail is sent"] --> R4["Mail client and mail server"]
  R4 --> A5["Sent Items stamp - PC clock"]
  R4 --> A6["Received header - server clock"]
```

#### Abstract: the invariant rule

> **Rule 1 (independence).** Two artifacts are *derived* if they come from the same recorder reacting to the same event. They count as **one**. They are *independent* if different recorders wrote them, so a bug, tamper, or loss in one need not touch the other.
>
> **Rule 2 (corroboration).** Corroboration = the number of independent recorders whose artifacts the claim *causes*. Report that number, not the artifact count.
>
> **Rule 3 (off-claim).** An independent artifact about a *different* event (the 14:44 email) corroborates a neighboring claim (someone was at the keyboard), not the claim in your row.

### First-Principles Mechanism & Misconceptions

**Why the shell pair is one source.** When a person opens a document through Explorer or an Open dialog, Windows is told "this document was used," and the Recent shortcut and the Jump List are both consequences of that notification. [Inference: the exact internal call path is not something you can see in the image; what you can verify is that both artifacts appear together on file-open.] Until you can show a case where one exists without the other for the same action, treat them as one group.

**Same operation, different recorders.** The copy creates a new file. NTFS writes the new MFT record (born time) and, separately, a USN change-journal record. A timestamp-editing tool that works through user-mode APIs (established in ch03) alters the MFT time but does not rewrite the journal. So the two are different recorders, good insurance against *tampering with one structure*. They do not protect you if the operation itself was misidentified, because both would then be wrong together. State that limit in the ledger.

**Why disagreement is not automatically a lie.** Two clocks, two storage formats, and two meanings of "time" (born vs modified) all produce honest differences. The expected difference is:

$$
E = \text{zone offset} + |\delta| + \rho
$$

Here $\delta$ is the measured clock skew between the two clocks, and $\rho$ is the coarser of the two timestamp resolutions (FAT modified time is 2 seconds). A disagreement is a **real contradiction** only if the observed gap exceeds $E$.

> [!question] Misconception 1: "More artifacts always means stronger evidence."  
> **Predict:** An analyst lists seven artifacts for "user opened file X." Does that beat an analyst with two? Decide what you need to know first.
>
> > [!check]- Answer & Why  
> > **Refute:** Seven artifacts from one recorder are one witness repeated seven times. Two artifacts from different recorders beat them.  
> > **Repair:** Before counting, tag each artifact with its recorder. The failed path in this unit is "three artifacts agree so it is certain." It dies the moment the recorder column shows one entry.

> [!question] Misconception 2: "A contradiction means one source is wrong."  
> **Predict:** The key's 14:44 email time and a mail-server header disagree by a few seconds. Which one is lying?
>
> > [!check]- Answer & Why  
> > **Refute:** Probably neither. They were written by different clocks, and a few seconds of mail transit delay is expected.  
> > **Repair:** Compute $E$ first. If the gap is within $E$, there is no contradiction. If it exceeds $E$, there are still more candidates than "one source is wrong": wrong event matched, wrong zone label, or tampering.

### Worked Example: one ledger row, grouped by cause

**Claim (one testable sentence):** *On 2015-03-23 at about 14:39, files from RM#1's `Secret Project Data` folder were copied to `\Desktop\S data` on the PC.*

**Commands.** Base image: Kali rolling.

```bash
sudo apt update && sudo apt install -y ewf-tools sleuthkit liblnk-utils
dpkg -s ewf-tools sleuthkit liblnk-utils | grep -E '^(Package|Version)'
# Observed: <record the three versions here>

ewfverify <your-downloaded-pc-image>.E01      # integrity witness first
# Observed: <acquisition hash vs verification hash: match / no match>

mkdir -p /mnt/ewf && ewfmount <your-downloaded-pc-image>.E01 /mnt/ewf
mmls /mnt/ewf/ewf1                            # prints MBR partition entries
# Observed: <NTFS partition START sector>

fls -r -o <START> /mnt/ewf/ewf1 | grep -i 'S data'
# Observed: <MFT entry numbers of the copied files>
```

**Decisions and rejected alternatives**

| Step | Why this | Rejected |
| --- | --- | --- |
| `ewfverify` first | Hash is the integrity witness for everything after | Starting analysis unverified |
| `fls` on the raw image | Reads metadata without mounting, so nothing is written | Mounting the NTFS volume (risk of altered state) |
| Look for the destination folder first | Cheapest discriminating artifact: either copies exist or they do not | Parsing every LNK on the system |

**The ledger, with a new "recorder" column**

| Artifact | Recorder | Supports claim? | Status |
| --- | --- | --- | --- |
| LNK in Recent, plus Jump List entry | Shell recent-documents | Only that a file was **opened**, not copied | observed (opened), inferred (copy) |
| Born time of the destination file (MFT) | NTFS metadata | Yes: new file created on the PC | observed once read |
| USN create record for the same name | NTFS journal | Yes, if journal covers 03-23 | observed or unsupported (journal wrapped) |
| Device first-connect for RM#1 (setupapi log) | Driver install log | Device was present before 14:39 | observed once read |

**Count.** LNK + Jump List = 1 group. MFT, USN, and setupapi are three more recorders, so up to **4 groups**. Only MFT and USN speak directly to the copy. The others support "opened" and "device present."

**Falsifier for the row:** a born time on the destination files *before* 03-23, or an RM#1 first-connect time *after* 14:39.

> [!question] Faded Step 1  
> A teammate adds the Sent-Items email "Successfully secured." as a fifth supporter of the copy claim. Do you accept it? Say what the email corroborates instead.
>
> > [!check]- Answer & Why  
> > **Reject it for this row.** It comes from a different recorder, but it is about a different event (Rule 3). It supports "the user was at the machine around 14:44," which is a useful neighbor claim and does not change the copy row's count.

### Resolving a contradiction with a measured skew

**Concrete setup (method, with ILLUSTRATIVE numbers).** You have one mail message with two stamps from two clocks: the Sent Items time from the PC's clock, $t_c$, and the Received header from the mail server's clock, $t_s$. The numbers below are **made up to show the arithmetic; they are not read from the image.** Replace them with what you observe.

1. Observed gap: $\Delta = t_s - t_c$. Illustratively, $t_c = 14{:}44{:}10$ and $t_s = 14{:}44{:}13$, so $\Delta = 3\text{ s}$.
2. Transit delay $d \ge 0$ is the time the message spent moving. Then $\Delta = \delta + d$, so **$\delta \le \Delta$**: the skew cannot exceed the gap.
3. Set $|\delta| \le 3\text{ s}$ as the measured bound. This is bounded, not exact.
4. A different gap between the same two clocks is a contradiction only if it exceeds $E = |\delta| + \rho$.

> [!question] Faded Step 2  
> Using the illustrative numbers, a second PC-clock event and server-clock event that *should* coincide differ by 40 minutes, with zone offset 0 and $\rho = 2\text{ s}$. Is that a contradiction?
>
> > [!check]- Answer & Why  
> > **Yes.** $E = 3 + 2 = 5\text{ s}$, and 40 minutes is far beyond it. Skew cannot explain it, so look for a wrong zone label, the wrong event pair, or tampering. [Check the zone first: the key does not state its time zone, and I treat the stamps as the scenario's own clock, which is [Unverified].]

> [!question] Faded Step 3  
> Same setup, but the gap is exactly 5 hours and $E \approx 5\text{ s}$ without the zone term. Which cause do you test first, and why?
>
> > [!check]- Answer & Why  
> > **Zone offset first.** A whole-hour gap is the signature of one side stored as local time and the other as UTC (the FAT-vs-NTFS storage difference you learned in ch00.it02), not of a drifting clock. Convert, recompute $E$, and only then ask whether a residual remains.

### Contrasting Cases

| Case | Artifacts | Verdict | Why |
| --- | --- | --- | --- |
| **A: derived pair** | LNK + Jump List for one open | 1 source | Same shell recorder, same event |
| **B: independent pair** | MFT born time + USN create for the copy | 2 recorders, 1 event | Different structures, different tamper paths; shared operation noted |
| **C: independent, off-claim** | Copy row + sent-email stamp | Independent, different claim | Corroborates presence, not the copy |
| **Non-example** | Same LNK read with two tools | 0 added | Duplication of one record |

For LNK files, `lnkinfo <file>.lnk` prints the target's timestamps. Read the zone label on each printed line and do not assume it. `Observed:` <record here>.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> State Rule 1 in one sentence, and say why "three artifacts agree" fails it.
>
> > [!check]- Answer & Why  
> > Artifacts are derived if the same recorder wrote them for the same event, and independent only if one can fail without the other. "Three agree" fails because the three may be one recorder's output, so they share one failure.

> [!question] 2. Discrimination  
> Classify each pair as derived, independent on the same claim, or independent off-claim: (a) LNK + Jump List for the same open; (b) MFT born time + USN create for a copy; (c) USB first-connect log + the 14:44 email.
>
> > [!check]- Answer & Why  
> > (a) derived. (b) independent recorders for the same claim, with the shared NTFS operation caveat. (c) independent but off-claim: device presence and email send do not witness the same event.

> [!question] 3. Novel transfer  
> A destination file's modified time on the PC is 14:20, but the key says the copy happened at 14:39. Contradiction?
>
> > [!check]- Answer & Why  
> > **Not necessarily.** A copy keeps the source's modified time and gets a new born time (copy-vs-move semantics). Compare *born* time to 14:39. A modified time earlier than the copy is expected, and calling it a contradiction compares the wrong fields.

> [!question] 4. Spiral link (ch00.it04, ch04.it03, ch00.it02)  
> Add the two columns this unit introduced to the ledger row, and say what each one prevents.
>
> > [!check]- Answer & Why  
> > A **recorder** column prevents counting copies as witnesses (ch04.it03's LNK and Jump List land in one cell). An **expected-gap $E$** column (zone + skew + resolution, from ch00.it02) prevents calling an honest clock or format difference a contradiction. Both feed the ledger's status: observed, inferred, or unsupported.

### Retention Anchors

- **Primitives:** event → recorder → artifact; independent = can fail without the other; derived = same recorder, same event.
- **Causal edges:** the shell recorder yields LNK and Jump List together; NTFS yields the MFT time and the USN record; separate clocks yield separate stamps.
- **Counting rule:** report independent recorders per claim, not artifacts.
- **Contradiction rule:** real only when the gap exceeds $E = \text{zone offset} + |\delta| + \rho$.
- **Refuted:** "more artifacts always means stronger evidence" (copies aren't witnesses); "a contradiction means one source is wrong" (check the expected gap first).
- **Stop and re-triage:** no two causally independent artifacts for the claim after 60 minutes → downgrade the status and find a second recorder.

## Negative Evidence and Coverage Statements

## Negative Evidence and Coverage Statements

### Advance Organizer

**Where you are:** Chapter 9, the reporting chapter. You have spent eight chapters learning where evidence lives. This unit is about what to write when a search comes back empty.

**What you already hold (one line each):**

- *Anti-forensics residue (ch05.it04):* wiping and log clearing leave traces, and every log has a coverage window, the span of time it actually holds.
- *Deletion and carving (ch02.it04):* deleting a file changes metadata, not content, so absence of a directory entry does not mean absence of data.
- *Memory timelines (ch08.it04):* a RAM image is a snapshot, and its capture time is the upper bound for everything in it.

**The problem this unit solves:** "Nothing found" is not a result. It is silence, and silence has at least five different causes, which support very different conclusions. Today you learn to write an absence so a reviewer can tell which cause you mean.

**Three new ideas (budget: 4):**

1. **Absence taxonomy:** five causes of an empty search.
2. **Coverage window statement:** the earliest and latest time the source can actually speak about.
3. **Scoped "nothing found" entry:** the fixed form that carries (1) and (2).

**Timebox:** 45 minutes for the full unit, including both labs. Per-step limits are in the procedure. **Re-triage if** you cannot assign one of the five causes to an absence within 10 minutes. Write it as unclassified and move on.

> [!question] Entry Prediction  
> You parse the NTFS change journal (the USN journal, a log of file create/delete/rename events) from a Windows disk. You search for any record mentioning `secret.docx` and get **zero rows**. The user's suspected deletion happened on a day you will call Day 5. What single piece of information, which you have not looked at yet, decides whether "zero rows" means "never deleted"? Commit to a one-sentence answer before opening the check.
>
> > [!check]- Answer & Why  
> > The **earliest record the journal still holds** (its coverage start). The journal is a fixed-capacity log that discards its oldest entries as new ones arrive. If its first surviving record is dated *after* Day 5, the deletion could have been recorded and later discarded, so zero rows says nothing about Day 5. If the journal starts before Day 5 and runs past it, zero rows is meaningful. The search result is identical in both cases. Only the window separates them.

### Concrete-to-Abstract Model

**Concrete case.** Three real, public practice artifacts anchor this unit:

- The **NIST CFReDS "Data Leakage Case"** Windows 7 disk image (NIST's public forensic-training corpus, scenario year 2015).
- The **cridex.vmem** Windows XP memory sample, listed on the Volatility Foundation "Memory Samples" wiki page.

Both are retired training artifacts, not live competitions. Hash each download and record the hash before you start (the integrity-witness habit from earlier chapters).

**Representational model.** Every empty search passes four gates, in this order. The first gate that fails names the cause.

```mermaid
flowchart TD
  S[Search returned nothing] --> G1{Did I acquire the source that would hold this?}
  G1 -- no --> C1[NOT COLLECTED]
  G1 -- yes --> G2{Did my tool read that data completely and correctly?}
  G2 -- no --> C2[NOT PARSED]
  G2 -- yes --> G3{Was this event type being recorded at all? auditing on, feature enabled}
  G3 -- no --> C3[NOT RECORDED]
  G3 -- yes --> G4{Does the surviving window cover the event time?}
  G4 -- no --> C4[OVERWRITTEN]
  G4 -- yes --> C5[NOT PRESENT in this source and window]
```

The five causes, with one plain example each:

| Cause | Plain meaning | Example from earlier chapters |
| --- | --- | --- |
| **Not collected** | The source exists but you do not have it | No RAM image was taken; only the disk was imaged |
| **Not parsed** | The data is in your hands but your tool did not read it | Registry hive with unreplayed `.LOG1/.LOG2` transaction logs; a tool that fails with missing symbols |
| **Not recorded** | The system never wrote this event down | Audit policy off; access times suppressed; bash history written only at clean session exit |
| **Overwritten** | It was recorded, then destroyed or aged out | Journal wrap-around; log rotation; reused clusters; wiped records |
| **Not present** | Source collected, read fully, recording was on, window covers the time, and the record is still absent | The only cause that supports "it did not happen here" |

**Invariant.** Absence supports non-occurrence only to the degree that the source would have recorded the event if it happened. Let $m = P(\text{no record} \mid \text{event occurred})$ be the source's miss rate for this event. A small $m$ makes absence strong evidence. A large $m$ makes it nearly worthless. The coverage window and the taxonomy together estimate $m$ without pretending to compute it.

### Worked Example: A Memory Absence (cridex.vmem)

**Question to test:** *"No command shell (`cmd.exe`) was running when RAM was captured."* This is a claim in the form you already know, one testable sentence.

- **Supporting artifact:** `cmd.exe` absent from both process listings.
- **Falsifying artifact:** any process record named `cmd.exe`, live or exited.

**Environment.** Kali rolling. The sample is Windows XP SP2 x86. Volatility 3 may fail to identify it, because it needs matching symbol tables (ISF) that must be fetched online or supplied. A failure there is a *not parsed* result, not an empty one. The free equivalent is Volatility 2.6, which needs Python 2 and is best run from a container or a pinned release. Record the version from `--info`. I did not execute these commands while writing this unit, so the run-log below leaves the observed fields blank on purpose. Fill them in yourself.

```bash
# Step 1 (3 min): integrity witness, then work read-only
sha256sum cridex.vmem | tee cridex.sha256

# Step 2 (5 min): cheapest discriminating artifact first: the linked-list walk
vol.py -f cridex.vmem --profile=WinXPSP2x86 pslist | tee pslist.txt
wc -l pslist.txt            # MUST be > 2 (header lines) or the tool failed
grep -ci 'cmd.exe' pslist.txt

# Step 3 (5 min): pool scan for unlinked or exited processes
vol.py -f cridex.vmem --profile=WinXPSP2x86 psscan | tee psscan.txt
wc -l psscan.txt
grep -ci 'cmd.exe' psscan.txt
```

**Run-log (fill with your own observations):**

| Step | Observed output | Your value |
| --- | --- | --- |
| `wc -l pslist.txt` | line count above header | ______ |
| `grep -ci` on pslist | match count | ______ |
| `wc -l psscan.txt` | line count | ______ |
| `grep -ci` on psscan | match count | ______ |

**Expected shape [Unverified against your copy; compare with public walkthroughs of this sample]:** an ordinary XP process set (System, `smss.exe`, `csrss.exe`, `winlogon.exe`, `services.exe`, `lsass.exe`, several `svchost.exe`, `explorer.exe`, `reader_sl.exe`, and others). Your own counts decide the entry.

**Why each decision:**

1. **`wc -l` before `grep`:** `grep -c` prints `0` for "no match" and also for "the upstream tool crashed and printed nothing". Without the line count, a tool failure looks identical to a clean negative.
2. **`psscan` after `pslist`:** `pslist` follows a linked list, which malware can unlink from. `psscan` scans raw memory for process structures, so it also catches unlinked and exited processes. One method is not enough to state absence.
3. **Rejected: `strings cridex.vmem | grep cmd.exe`.** Text hits in freed pages and cached files are residue, not processes. A hit proves the text existed, not that a shell ran.

**The scoped entry (assuming both counts are 0):**

```text
LOOKED FOR : A running or exited cmd.exe process
WHERE      : cridex.vmem, process structures (list walk + pool scan)
HOW        : Volatility 2.6 pslist, then psscan; each output confirmed non-empty
WINDOW     : Capture instant only. A snapshot has no history before it.
RESULT     : 0 matches in both
CLASS      : NOT PRESENT in live/recoverable structures at capture.
             Cannot exclude OVERWRITTEN: a shell that exited long before
             capture may have had its structure reused.
STRENGTH   : Supports "no shell was live at capture." Does not support
             "no shell ever ran."
```

> [!question] Faded Step: The Disk Side (symbols, not invented output)  
> On the CFReDS Windows 7 image you extract the USN journal's data stream and parse it. A search for the filename in question returns 0 rows. Schematically: the lowest surviving record number is $N > 0$, its time is $T_{first}$, and the event you care about happened at $T_{event} < T_{first}$. The tool ran without errors and printed rows for other files. Fill in each field of the entry: CLASS, WINDOW, and STRENGTH. Also say what extra artifact could tell you whether older records once existed.
>
> > [!check]- Answer & Why  
> > **WINDOW:** $T_{first}$ to the last surviving record's time. $T_{event}$ lies *before* it, outside coverage.  
> > **CLASS:** **Overwritten** (or, if no earlier records ever existed, *not recorded*). The tool read the data fine, so it is not "not parsed", and the journal exists, so it is not "not collected".  
> > **STRENGTH:** None for the claim "the file was not deleted at $T_{event}$."  
> > **Distinguishing artifact:** an NTFS journal record's number is its offset in the journal stream. A first surviving record at $N > 0$ means the journal had already written past that point, which is consistent with earlier space being discarded **[Inference]**. A brand-new journal would start near 0. Neither proves what happened to the file. They tell you whether the gap is aging out or a late start.

### Misconception Repair and the Failed Path

**Failed hypothesis (named and killed):** *"Nothing in the journal, so the file was never deleted."*

**Evidence that kills it:** the coverage start is after the event ($T_{event} < T_{first}$ in the fade above). The journal cannot testify about a period it no longer holds.

| Misconception | Why it fails | Repair |
| --- | --- | --- |
| "Absence of evidence is evidence of absence." | Only true when $m$ is small, meaning the source would very likely have recorded the event. A source that was off, truncated, unread, or never acquired is blind to the event. | Run the four gates before you let absence support anything. |
| "A negative result needs no scope." | An unscoped "nothing found" cannot be rechecked or falsified. A reviewer cannot tell a thorough search from a typo in a grep. | Every absence names where, how, and over what window. |

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In two or three sentences, explain why "zero matches" can mean five different things, and why the coverage window changes the strength of the conclusion without changing the search result.
>
> > [!check]- Answer & Why  
> > A search only reports matches against whatever the source still holds and your tool successfully read. The cause of an empty result may be that the source was never acquired, was read badly, never logged the event, lost the record, or truly never contained it. The window sets the range of time the source can speak about. An event outside the window cannot be confirmed or denied, however clean the search. So the same zero rows is strong evidence inside coverage and no evidence outside it.

> [!question] Novel application  
> You hold a Linux server image. A user's `~/.bash_history` has no `scp` command, and you are asked whether the user copied data out with `scp`. List every reason from the five-cause taxonomy that the empty result might arise, name the artifact that would help you tell each apart, and say which single cause is the only one that would support "no `scp` was typed in a logged shell."
>
> > [!check]- Answer & Why
> >
> > - **Not recorded:** bash writes history at *session exit*. A shell that was killed, or one still open at acquisition, never flushed. Also check for `HISTSIZE=0`, `HISTCONTROL=ignorespace` with leading-space commands, or `unset HISTFILE` in the shell's rc files.
> > - **Overwritten:** the history file is truncated at `HISTSIZE`, so old lines drop off. Look at the line count against the configured limit, and at file timestamps.
> > - **Not collected:** `scp` may have run from a different account, host, or a cloud shell whose history you do not hold. Check other users' home directories and other devices in scope.
> > - **Not parsed:** history may sit in a non-default file (`HISTFILE` set elsewhere) or be shell-specific (zsh uses its own file). Confirm you read the right file.
> > - **Not present:** only if the right file was read, the shell would have flushed and kept the line, no truncation applies, and the history simply lacks `scp`. Even then it supports only "not typed in this logged shell", not "no copy happened", since `scp` can run from a script or a different tool.
> >
> > Timebox: 10 minutes. Re-triage if two of the five stay unresolved. Write the entry anyway and mark those causes as unexcluded.

### Retention Anchors

**Core primitives:**

- **Absence taxonomy:** not present, not recorded, overwritten, not collected, not parsed.
- **Coverage window statement:** the earliest and latest time the source can speak about.
- **Scoped "nothing found" entry:** looked for, where, how, window, result, class, strength.

**Causal edges:**

- Source never acquired leads to not collected.
- Tool error or missing symbols or unreplayed logs lead to not parsed.
- Feature or auditing off leads to not recorded.
- Log capacity and age-out lead to overwritten, and move the coverage start past the event.
- All four gates passed leads to not present, the only class that supports non-occurrence, and only within scope.

**Boundary conditions:**

- A memory snapshot has no history before capture time, so its absences are always window-bounded.
- A clean search over unread data is a failed search, not a negative result. Always confirm the tool printed rows first.
- A classification you cannot make within the timebox is written as unclassified, not guessed.

**Next:** ch09.it03 puts entries like these into a written timeline.

## Writing the Cited Timeline with a Cannot-Support Section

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

## Unaided Capstone I: Disk-Only Exfiltration Question

## Unaided Capstone I: Disk-Only Exfiltration Question

### Advance Organizer

**Goal.** You receive one disk image and one question: *what did the user exfiltrate, and when, and by what channel?* You produce a **ledger**, a table where each row is one testable claim with its supporting artifact, its falsifying artifact, a status, and a reproducible citation. You also write a **Cannot-Support section** listing what the evidence does not establish. No walkthrough is provided past the intake steps.

**Two skills this unit introduces:**

- **Full-case triage under a timebox.** You spend a fixed budget on the cheapest probes that separate the possible channels, instead of parsing everything.
- **Unassisted ledger production.** You choose tools, run them, and defend every row yourself.

**Prerequisites, one sentence each:**

- *ch09.it03:* A timeline row is a UTC-normalised event with a citation, and every report ends with a Cannot-Support section.
- *ch05.it04:* Wipers and log clears leave residue (Prefetch, USN, registry), and every log has a coverage window outside which silence means nothing.
- *ch04.it04:* Prefetch gives run counts and times, ShimCache gives presence rather than execution, and Amcache gives first-seen.

**Terms used here.** A *channel* is a route by which data left the machine (USB stick, email, cloud sync, network share). A *falsifier* is an artifact whose content would prove your claim wrong if you found it. *Triage* means ordering work so the cheapest test that separates the hypotheses runs first.

**Artifact (retired, public).** NIST CFReDS Data Leakage Case, PC image. The archive page lists a raw image (`pc.7z.001` to `.003`, converted from a VMDK, imaged with FTK Imager 3.4.0.1) and an EnCase image (`pc.E01` to `.E04`, EnCase Imager 7.10.00.103). The archive is at `cfreds-archive.nist.gov/data_leakage_case/`.

**Scope.** Disk only. Use the PC image and nothing else. The case also ships removable-media images (RM#1 to RM#3). They are out of scope here, so what they contain is not something you may claim.

**Environment.** Kali rolling. Tools are your choice, and you record each tool's version in every citation.

**Timebox: 3 hours.** Re-triage at 45 minutes if no supported claim exists.

> [!warning] Provenance of command blocks  
> I did not execute these commands against the image while writing this unit. Where a block shows an expected value, it is either a value NIST publishes or the result of arithmetic. Everything else says **Record:**, meaning you capture the output yourself. I do not print tool output I did not observe.

---

> [!question] Entry Prediction  
> You have 3 hours and a 20 GiB image. Plan A runs every parser you know (plaso, registry, browser, mail, EVTX) and then reads the combined output. Plan B probes one channel at a time with the cheapest discriminating artifact and writes a ledger row as soon as a probe resolves. Predict which plan is more likely to produce a defensible report, and where Plan A breaks. Then predict whether your report must answer every question the case poses.

> [!check]- Answer & Why  
> Plan B is the better plan. Plan A produces event volume (the super-timeline can hold millions of rows) without a claim to test it against. You end up reading until time runs out and then writing conclusions that the output suggests, not conclusions you tested. Plan B forces a claim first, so each probe is chosen to separate hypotheses.
>
> Your report does **not** need to answer every question. A question you cannot support belongs in the Cannot-Support section with a reason. A report that says "unsupported, because X was not recoverable" is more defensible than one that fills the gap with an inference stated as fact.

---

### Conceptual Why + Worked Example

#### Why cheapest-first, claim-first works

Disk evidence is cheap to collect and expensive to interpret. Every artifact answers a narrow question: USBSTOR says a device *was attached*, a Prefetch file says a program *ran*, a mailbox says a message *existed locally*. A claim is defensible only when you state it as one sentence, name what supports it, and name what would have contradicted it. Choosing the probe from the claim is what keeps triage cheap. Choosing the claim from whatever the parsers emit is how reports get over-confident.

```mermaid
flowchart TD
  A["Intake: verify hash, attach read-only"] --> B["Frame question as candidate channels"]
  B --> C["Probe cheapest artifact per channel"]
  C --> D{"Supported claim within 45 min?"}
  D -- "yes" --> E["Write ledger row: claim, support, falsifier, status"]
  D -- "no" --> F["Re-triage: widen window, switch channel, log what was not parsed"]
  F --> C
  E --> G{"More channels or time left?"}
  G -- "yes" --> C
  G -- "no" --> H["Cannot-Support section"]
  H --> I["Freeze ledger, then compare to published key"]
```

#### Worked Example A: intake, with the reasoning

**Step 1: verify the download before anything else.** If the bytes you hold differ from the bytes NIST published, every citation you write is about a different object. NIST publishes SHA-1 for each part of the archive.

```bash
# Base: Kali rolling. Package: coreutils (sha1sum). Version: record `sha1sum --version`.
sha1sum cfreds_2015_data_leakage_pc.7z.001 \
        cfreds_2015_data_leakage_pc.7z.002 \
        cfreds_2015_data_leakage_pc.7z.003
# Expected (NIST archive, hash_values page):
# f07632faa66a47088deb07bdb45cc568e4bf650b  ...7z.001
# 5dee46abf6fa833268e5ae199a13854ccf42689b  ...7z.002
# 1687686f819092e05047f195f102d8fa0c38ed66  ...7z.003
# Record: your three values. Any mismatch means stop and re-download.
```

*Rejected alternative:* trusting the 7-Zip extraction to fail loudly on corruption. A damaged part can still extract and leave you with a subtly wrong image, so the hash comes first.

**Step 2: extract, then sanity-check the size by arithmetic.** An E01-derived report from a third party lists 41,943,040 sectors of 512 bytes. The raw image should therefore be:

$$
41{,}943{,}040 \times 512 = 21{,}474{,}836{,}480 \text{ bytes} = 20 \times 2^{30} = 20\ \text{GiB}
$$

```bash
# Base: Kali rolling. Package: 7zip (older images: p7zip-full). Version: record `7z` banner.
7z x cfreds_2015_data_leakage_pc.7z.001
stat -c '%s' cfreds_2015_data_leakage_pc.dd
# Expected [Inference]: 21474836480, consistent with two third-party notes
# (a 20480 MB source size and "approximately 21 GB" for the .dd).
# Record: your value. If it differs, that is a finding, not a reason to proceed.
```

**Step 3: hash your own image and make it your citation identity.** NIST does not publish a hash I can quote for the extracted `.dd`, so the value you compute is the identifier in every citation. Use the raw image consistently, and do not mix `.dd` and `.E01` in one ledger.

```bash
# Base: Kali rolling. Package: coreutils (sha256sum).
sha256sum cfreds_2015_data_leakage_pc.dd
# Record: your SHA-256. Paste into every citation.
```

**Step 4: attach read-only and read the partition table.**

```bash
# Base: Kali rolling. Packages: util-linux (losetup), sleuthkit (mmls, fsstat). Record `mmls -V`.
sudo losetup --read-only --find --show --partscan cfreds_2015_data_leakage_pc.dd
mmls cfreds_2015_data_leakage_pc.dd
# Record: the loop device name, each partition's start sector and type,
# and fsstat output for the partition holding Windows.
```

The read-only flag matters because a writable attach lets the OS update metadata on the evidence, which undermines your hash witness.

#### Worked Example B: one complete ledger row

A row is only done when all fields are filled. This row is about the image itself, which is something you can verify now.

| Field | Content |
| --- | --- |
| **ID** | L0 |
| **Claim (one sentence)** | The analysed image is a 20 GiB raw disk with 512-byte sectors. |
| **Status** | observed |
| **Supporting artifact** | `stat -c '%s'` output equals 21,474,836,480, and the sector arithmetic above reproduces it. |
| **Falsifying artifact** | A different byte size (truncated or wrong extraction), or `mmls` reporting a total sector count inconsistent with the file size. |
| **Citation** | image SHA-256 (yours), `stat` (coreutils, version recorded), command as run |
| **Scope** | Applies to this extraction only. |

Every later row follows this shape. Rows about time add a UTC column and the time-zone source.

---

#### Worked Example C: from channels to cheapest probes

The artifact *triggers* the technique, so decide by what you can cheaply test first. This table covers the channels in a disk-only PC question. It names what you probe first and what would kill the claim, but it contains no findings.

| Candidate channel | Cheapest discriminating probe | Falsifier for "this channel was used" | Why not start with the expensive option |
| --- | --- | --- | --- |
| USB mass storage | `SYSTEM` hive: USBSTOR serial records | No USBSTOR records for any device (scoped absence; check for a dirty hive first) | A full super-timeline buries the few device events |
| Email | Mailbox store and attachment evidence for the installed client; browser History if it was webmail | No sent item or attachment name in the stores you parsed (state which) | Carving is slow and answers "existed", not "sent" |
| Cloud or web upload | Sync-client database and queue; browser History visits and downloads | No client install or queue entry; no relevant visits in the History window | Recovering client binaries tells you nothing about use |
| Network share | LNK targets and ShellBags for network paths | No network-path targets in LNK or ShellBags | Raw string search on 20 GiB is noisy |
| Optical media | None in this course's artifact set discriminates it cheaply | n/a | If you do not test it, it goes in Cannot-Support as **not parsed** |

**Time zone comes before any timeline row.** Read `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`, record the value and its source, and only then normalise to UTC. Record any key last-write time separately from the setting itself.

---

#### Worked Example D: the failed path

**Hypothesis H0 (a natural first guess).** "The most recently first-connected device in USBSTOR is the exfiltration device, so copying happened at its first-connect time."

**Why it is tempting.** It uses the cheapest artifact and yields a clean timestamp.

**Falsifier chosen in advance.** The first-connect time (from `setupapi.dev.log`) records when the device *attached*. File-level evidence records when files were *touched*: LNK files and Jump Lists referencing that volume's serial and drive type, ShellBags for its folders, and USN reason flags on files that moved. H0 is tested by lining those up:

| Outcome of the test | What dies | What you may write instead |
| --- | --- | --- |
| File-level evidence on that volume at times other than first-connect | The "copy at first-connect" claim | "Files from the volume were accessed at T (UTC)" |
| No file-level evidence at all | The transfer claim | Observed: device attached at T. **Unsupported:** any file was copied |

**Misconception corrected.** Device presence is not data transfer. If your own first hypothesis dies, write it into the ledger as *killed*, naming the artifact that killed it. That entry is evidence of method, not an error.

---

### Faded Example

Fill in the blanks for the cloud-channel row before opening the answer.

| Field | Content |
| --- | --- |
| Claim | A file named F was queued for upload by a cloud sync client on this PC. |
| Cheapest probe | **(1) ?** |
| Hypothetical finding | The client's local database lists F in its queue table as *uploaded*. |
| Falsifier | **(2) ?** |
| Status | **(3) ?** |
| Cannot-Support entry | **(4) ?** |

> [!question]  
> Complete fields (1) to (4). Then say whether "the file reached the cloud account" can be stated as observed.

> [!check]- Answer & Why
>
> 1. **Probe:** the sync client's local database and queue state, because it names files and states in one read, with no need to parse the whole disk.
> 2. **Falsifier:** no client install or profile, no queue row for F, or a queue state of *failed* or *pending* with no completion record. Also check whether the database was cleaned (log-clear markers, wiper traces).
> 3. **Status:** a database row is **observed**. "F was uploaded" is **inferred** at best, because a local record is not server truth.
> 4. **Cannot-Support:** whether the server received or still holds the file's content, whether anyone else accessed it, and which account the client was authenticated to unless the database says so.
>
> The upload claim cannot be stated as observed, because the evidence lives on the sender's machine and the receiving end is out of scope for a disk-only case.

---

### Boundary Conditions & Failure Modes

| Failure | Trigger | What to do |
| --- | --- | --- |
| Hash mismatch | Step 1 values differ from NIST's | Stop and re-download. Nothing downstream is citable. |
| Dirty registry hive | `.LOG1`/`.LOG2` newer than the hive | Replay the logs or note stale-hive risk in the row's Scope. |
| No supported claim at 45 min | Ledger has only `unsupported` rows | Re-triage: switch channel, narrow with a time-window pivot, and log what you skipped as **not parsed**. |
| Event flood | Plaso output is too big to read | Return to claim-first. Filter by the window your probes already established. |
| Artifact conflict | Two artifacts disagree on a time | Record both, state the bounded skew, and downgrade the status. Do not pick one silently. |
| Converted image | Raw image was converted from a VMDK | Do not claim anything about the original acquisition process. Cite only what the file shows. |
| Answer-key pressure | Published answer lists an action you cannot see | List it under Cannot-Support with the reason. |

> [!tip] Answer key policy  
> NIST publishes `leakage-answers.pdf`. Do not open it until your ledger is frozen. The key describes what the scenario authors did, which may exceed what disk evidence can support. After freezing, compare row by row. A disagreement means re-test that row, not edit it to match. A key item you could not support stays in Cannot-Support, with your reason.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Part 1: the capstone (unassisted).** Using only the PC image, answer: *what did the user exfiltrate, and when, and by what channel?* Deliver:
>
> 1. An integrity block (published hashes, your SHA-256, tool versions).
> 2. A ledger with at least one row per channel you tested. Each row has a one-sentence claim, status, supporting and falsifying artifact, and citation (image hash, path or inode, tool and version, command).
> 3. A UTC-normalised timeline table with the time-zone source stated.
> 4. One **killed hypothesis** with the artifact that killed it.
> 5. A Cannot-Support section using the absence taxonomy: not present, not recorded, overwritten, not collected, not parsed. Each "nothing found" entry states its search scope.
>
> Stop at 3 hours. Re-triage at 45 minutes if you have no supported claim.
>
> **Part 2: transfer.** Same image, different question: *"Did the user try to hide or destroy evidence, and when?"* Name your first two probes, one falsifier for each, and the status ceiling for a wiper-tool trace found in Prefetch.

> [!check]- Answer & Why  
> **Part 1 rubric.** Grade on defensibility, not on matching the key:
>
> - Every claim is one testable sentence with a falsifier that was actually tried.
> - Statuses are honest: observed only for what an artifact directly shows, inferred for what follows from it, unsupported for the rest.
> - Citations let a stranger reproduce the result from the image hash.
> - Timeline times are UTC, with the time-zone value and its source recorded.
> - Absence entries carry scope, such as "no USBSTOR serials in the SYSTEM hive at this path, logs replayed".
> - The killed hypothesis is named with its killer.
> - Cannot-Support lists at least the unparsed channels and the limits of local records.
>
> A report that answers fewer questions but defends each claim passes. A report that matches the key with undefended rows does not.
>
> **Part 2.** Good first probes are the event-log clear markers (EVTX clear event, if audit settings allowed it) and Prefetch for wiper-tool names, because both are cheap and discriminating. The falsifiers are an intact log with no clear marker in the coverage window, and no Prefetch file for any wiper name. Prefetch is **observed** for "the tool ran at these times" and no higher. It does not show what was wiped. The ceiling for "evidence was destroyed" is **inferred**, and its scope is the coverage window of the surviving logs. USN and registry residue can survive wiping and may bound the activity independently.

---

### Retention Anchors

**Decision triggers**

- A question of the form "what, when, how" means decompose it into channels, then probe cheapest-first.
- No supported claim at 45 minutes means re-triage. Do not parse more.
- A timestamp you intend to publish means time zone and UTC conversion first.

**Invariants**

- Every row has a claim, a supporting artifact, a falsifier, a status, and a citation.
- Hash first, read-only attach, one image identity throughout.
- "Nothing found" is a result only with a scope attached.

**Common error traps**

- Treating device attach time as copy time.
- Treating a local queue or sent record as proof of receipt.
- Matching the published key instead of defending the rows.
- Filling gaps from the scenario text.
- Running every parser before stating a claim.

## Unaided Capstone II: Disk, Memory, and Network Corroboration

## Unaided Capstone II: Disk, Memory, and Network Corroboration

### Advance Organizer

**Goal.** You get the retired public case DFIR Madness *Case 001: The Stolen Szechuan Sauce*, which has two disk images, two memory dumps and one packet capture. You answer "what left the victim network, and when?" with a UTC timeline in which:

- every row cites its artifact,
- at least one cross-source time discrepancy is resolved on measured evidence, and
- every conclusion the evidence cannot carry is written down as unsupported.

You do the capstone unaided. This unit teaches the two moves it depends on, works one slice, and then hands over.

**Refreshers (one sentence each).**

- *Capstone I (ch09.it04):* a finding is one testable sentence, the artifact that supports it, the artifact that would falsify it, and a status of observed, inferred or unsupported.
- *Memory timelines (ch08.it04):* a memory image is one snapshot, so its capture time is the upper bound for everything inside it.
- *Server access logs (ch06.it03):* a log's time zone and its bytes-sent field are claims to check, not facts.

**Two new ideas.** A *recorder* is any system that writes timestamps.

1. **Cross-source correlation:** match one real-world event that two independent recorders each saw (for example "the payload was downloaded"). You pair the two records. You do not merge two timelines by sorting them.
2. **Skew reconciliation:** estimate how far one recorder's clock sits from another's, as an interval with stated limits, using event pairs whose cause-and-effect order you know. Then apply a correction, or refuse to.

| Source | Recorder's clock | Can say | Cannot say |
| --- | --- | --- | --- |
| Packet capture (edge sensor) | Sensor clock, stored as UTC | Which IPs exchanged how many bytes, and when | Whether a file was saved, which process, or the content if encrypted |
| Disk image | Host clock, NTFS FILETIME (UTC) | A file or log record exists, with its times | What crossed the wire |
| Memory image | Host clock at capture | Processes, sockets and injected regions at one instant | Anything about the span before or after that instant |

**Environment and honesty note.** Base image is Kali rolling. Artifact is the public, retired Case 001, which the case site lists as `case001-pcap.zip`, `DC01-E01.zip`, `DC01-memory.zip`, `DESKTOP-E01.zip` and `DESKTOP-SDN1RPT-memory.zip` (the same file list appears in a public write-up). I wrote this unit without a lab VM, so **I have not run any command below and I show no tool output as observed**. Every number from the case comes from a named public write-up. Treat those numbers as leads to re-derive from the primary artifacts, because a write-up is a derived source, not evidence. [iblue](https://www.iblue.team/ctf-challenges/dfir-madness-ctf-challenges/case-001-szechuan-sauce)

**Timebox: 4 hours for a novice.**

| Block | Task |
| --- | --- |
| 0:00–0:20 | Intake: hash, record tool versions, write the question as a claim |
| 0:20–1:00 | Anchor hunt |
| **1:00** | **Re-triage trigger** |
| 1:00–2:45 | Per-source timelines in UTC |
| 2:45–3:30 | Reconcile and corroborate |
| 3:30–4:00 | Ledger and cannot-support section |

**Stop and re-triage if** at 60 minutes you have no event pair that spans two sources. Do not keep building timelines. Go to the Boundary Conditions section and pick a fallback anchor.

> [!question] Entry Prediction  
> You build a quick timeline by sorting three records together:
>
> - the packet capture shows the RDP brute-force succeeding at 02:21:47 and the payload download at 02:24:06 (both UTC),
> - a disk record shows `coreupdater.exe` created at 02:24:12,
> - a Windows logon record from the same host is displayed as 03:21:46.
>
> What does the sorted timeline claim about the order of logon and payload? Do you trust it?
>
> > [!check]- Answer & Why  
> > The sorted timeline puts the successful logon about 57 minutes **after** the payload landed. The download happened over an already-open remote session, so a logon had to come first. An impossible order is a signal that two records are in different time frames. It is not a discovery about the attacker. Merging without skew correction manufactures a false story, and the rest of this unit is the method for catching it.

### Conceptual Why + Worked Example

#### Why pairing beats merging

Each recorder timestamps with its own clock and its own zone convention. Sorting records from different recorders only works if every clock agrees, and that is exactly what you cannot assume. A pair does not assume it. A pair is two records of one event, so the difference between their stamps measures the clocks, not the world.

Packet captures are the easiest recorder to anchor on. Common capture formats such as libpcap store packet times as UTC, so the sensor is your reference clock unless something contradicts it. Disk and memory timestamps are host-clock readings, and the host's zone setting can be wrong without changing what NTFS stores. [ibm](https://publib.boulder.ibm.com/httpserv/cookbook/Major_Tools-Wireshark.html)

Treat skew as a measurable interval. Let $s_H$ be the host clock's error and treat the sensor as correct.

- If network event $A$ causes host event $B$ (a download causes a file to be created), then $h_B - n_A = (t_B - t_A) + s_H \ge s_H$. This gives an **upper bound**:

$$
s_H \le h_B - n_A
$$

- If host event $H$ causes later network event $N$ (a service install precedes a reconnect), the same algebra gives a **lower bound**:

$$
s_H \ge h_H - n_N
$$

One pair gives one side of the interval. Two opposing pairs bound the skew from both sides. Your interval is only as sound as your belief that each pair really is cause and effect.

```mermaid
flowchart TD
  N["Packet capture<br/>sensor clock, UTC epoch"] --> E1["Event: GET of payload"]
  D["Disk image<br/>host clock, FILETIME UTC"] --> E2["Event: file created"]
  M["Memory image<br/>host clock at capture"] --> E3["Event: socket and process state"]
  E1 --> P{"Event pair<br/>known causal order"}
  E2 --> P
  E3 --> P
  P --> B["Skew bound<br/>interval with stated limits"]
  B --> U["UTC-normalised ledger<br/>cited rows, status, falsifier"]
  U --> C["Cannot-support section<br/>scoped absences"]
```

#### Worked example, step W0: lab setup

```bash
# Base image: Kali rolling. Not executed by the author. Record YOUR output.
sudo apt-get install -y sleuthkit ewf-tools tshark wireshark-common volatility3 plaso
apt-cache policy sleuthkit ewf-tools tshark volatility3 plaso   # write down each "Installed:" version
sha256sum case001-pcap.zip DC01-E01.zip DC01-memory.zip         # baseline from receipt
dpkg -L volatility3 | grep bin    # the Volatility 3 entry point name varies by packaging
```

- **Free versus licensed.** The public write-ups used Magnet AXIOM (licensed) and CapLoader (licensed with a trial). The free equivalents here are Plaso and TSK for AXIOM, and tshark for CapLoader.
- **Symbol packs.** Volatility 3 normally downloads Windows symbol tables on first use. If your VM is offline, pre-stage the symbol pack.
- **Hashes.** I could not verify that the case site publishes official hashes for these files [Unverified]. Your hash is a baseline from the moment you received them.

#### Worked example, step W1: start with the cheapest discriminating artifact

**Decision.** Start with the packet capture. It needs no mounting and no symbol resolution, and its clock is the reference.

- **Rejected:** start with a full Plaso supertimeline. One published research deck on this case reports a Plaso-derived dataset of more than 1.2 million rows before filtering. That is too many rows to read before you know which hour matters. [upjs](https://s.ics.upjs.sk/~sophia_petra_krisakova/files/PP-predbezne%20vysledky2.pdf)
- **Rejected:** start with memory. It is slower to set up and it is one instant.

```bash
capinfos -a -e case001.pcap    # earliest and latest packet time; use your unzipped file's name
tshark -r case001.pcap -Y 'http.request && ip.addr==194.61.24.102' \
  -T fields -e frame.time_epoch -e ip.src -e ip.dst -e http.host -e http.request.uri
date -u -d @<epoch> +%FT%TZ    # convert each epoch yourself; do not trust a display setting
```

Reference timeline from a public pcap walkthrough by Netresec, which states it is in UTC, for your own capture to reproduce:

| UTC | Event (per the walkthrough) |
| --- | --- |
| 02:21:47 | RDP brute force against DC01 succeeds |
| 02:22:08 | First RDP session from the attacker IP, 9 seconds |
| 02:22:36 | Second RDP session, about 30 minutes |
| 02:24:06 | DC01 downloads `coreupdater.exe` from 194.61.24.102 using IE11 |
| 02:25:18 | DC01 opens a Meterpreter `reverse_tcp` flow to 203.78.103.109 |

These times, the IPs and the IE11 identification come from the Netresec timeline. [securityboulevard](https://securityboulevard.com/2021/07/walkthrough-of-dfir-madness-pcap)

#### Worked example, steps W2 to W4: bound the skew

**W2. Find the host-side twin of the download.** The public write-up reports that the MFT shows the file appearing at 02:24:12 and a service install at 02:27:49. [gitlab](https://g4rud4.gitlab.io/2023/Case-001-DFIR-Madness-The-Stolen-Szechuan-Sauce/)

```bash
ewfmount <segment>.E01 /mnt/ewf && mmls /mnt/ewf/ewf1       # find the NTFS partition start sector
fls -r -m C: -o <start_sector> /mnt/ewf/ewf1 > dc01.body
mactime -b dc01.body -z UTC -d -y 2020-09-19..2020-09-20 | grep -i coreupdater
```

Confirm with `istat` that the creation time comes from the standard-information attribute and that the filename attribute agrees (refresher: they can disagree, and disagreement is a signal).

**W3. Compute the bounds.**

- Pair 1 is network cause, host effect: the GET at 02:24:06 and the file creation at 02:24:12 give $s_H \le +6$ s.
- Pair 2 is host cause, network effect: the service install at 02:27:49 and the 02:29:49 Meterpreter reconnect give $s_H \ge -120$ s. The reconnect time is one of the flow starts in Netresec's timeline (re-established at 02:29:49). [securityboulevard](https://securityboulevard.com/2021/07/walkthrough-of-dfir-madness-pcap)
- **Result:** $-120\ \text{s} \le s_H \le +6\ \text{s}$.
- **[Inference]** Pair 2 assumes the service start caused the reconnect. The attacker could simply have re-run the program. If so, treat the lower bound as unestablished and say so.

**W4. Apply the whole-hour test.** Compare three write-up logoff times against the pcap session ends (start plus duration):

| Pcap session end (UTC) | Write-up logoff time | Difference |
| --- | --- | --- |
| 02:22:08 + 9 s = 02:22:17 | 03:22:20 | 3603 s |
| 02:22:36 + 30 min ≈ 02:52:36 (±30 s, rounded duration) | 03:52:46 | ≈3610 s |
| 02:56:03 + 1 min 38 s = 02:57:41 | 03:57:40 | 3599 s |

Matching sessions to logoffs by order is [Inference]. The logoff times are the ones the write-up lists as user-initiated. [gitlab](https://g4rud4.gitlab.io/2023/Case-001-DFIR-Madness-The-Stolen-Szechuan-Sauce/)

**Decision rule (heuristic).** An offset of almost exactly 3600 s, with a spread of seconds, points to a zone or frame error. A clock that is wrong by arbitrary seconds or minutes looks like W3's tight interval instead.

Three published offsets for the same host should make you distrust any printed offset:

- AXIOM shows UTC−8. [iblue](https://www.iblue.team/ctf-challenges/dfir-madness-ctf-challenges/case-001-szechuan-sauce)
- The write-up's answer says Pacific (UTC−7). [gitlab](https://g4rud4.gitlab.io/2023/Case-001-DFIR-Madness-The-Stolen-Szechuan-Sauce/)
- The case note places the incident in Colorado (UTC−6). [gitlab](https://g4rud4.gitlab.io/2023/Case-001-DFIR-Madness-The-Stolen-Szechuan-Sauce/)

The artifact is the SYSTEM hive's time-zone key (`TimeZoneKeyName`, `Bias`, `ActiveTimeBias`). Read it yourself.

#### Worked example, steps W5 and W6: the failed path and the ledger

**W5. Failed hypothesis (record it, then kill it).**

- **H-wrong:** "The payload was already on DC01 before the attacker's logon was recorded, so there was an earlier foothold."
- **What supports it:** the naive sort, with the logon at 03:21:46 and the file at 02:24:12.
- **Killing evidence, from a second source:** the pcap shows the download as a GET from DC01 to the attacker's server (client identified as IE11) during an RDP session that had already started at 02:22:36. W4's whole-hour offset explains the apparent order. The logon times in that write-up sit in a different frame from its disk and pcap times.
- **Misconception corrected:** sources recorded under different time conventions cannot be merged without skew correction.

**W6. Seed ledger rows** (status per Capstone I):

| Claim (one sentence) | Status | Supports | Falsifier |
| --- | --- | --- | --- |
| DC01 fetched `coreupdater.exe` from 194.61.24.102 at about 02:24:06 UTC | observed (pcap) | HTTP request in `case001.pcap` | No such request in the capture window |
| A file with that name was created on DC01 within seconds after the fetch | observed (disk) after you reproduce W2 | MFT record, creation time | Creation time outside the bound |
| The file was **saved** by that download | inferred | Timing pair plus matching hash | Different hash, or a different creation path |
| The pcap shows the file was written to disk | **unsupported** | Nothing | The pcap shows bytes on the wire, not a save |

For the hash check: Netresec lists the payload's MD5 as eed41b4500e473f97c50c7385ef5e374. Export the HTTP object from the pcap with tshark `--export-objects`, `icat` the file from the image, and compare MD5s. This is a corroboration, because the pcap and the disk image are independent recorders. [securityboulevard](https://securityboulevard.com/2021/07/walkthrough-of-dfir-madness-pcap)

### Faded Example

**Slice: command-and-control sessions versus the memory snapshot.** The pcap gives three DC01 flows to 203.78.103.109 (start times 02:25:18, 02:29:49 and 02:56:38, with durations of about 4 minutes, 23 minutes and 2 hours 42 minutes). Netresec's durations are rounded to the minute. Your job is to use the memory dump's capture time as an anchor. [securityboulevard](https://securityboulevard.com/2021/07/walkthrough-of-dfir-madness-pcap)

```bash
vol -f citadeldc01.mem windows.info                           # find SystemTime; your entry point name may differ
vol -f citadeldc01.mem windows.netscan | grep 203.78.103.109   # state, owner PID, created time
```

- **Step 1 (given):** record SystemTime from the memory image as $T_{mem}$, in UTC.
- **Step 2 (given):** list every netscan row for 203.78.103.109 with its state, owner PID and created time.
- **Step 3 (you):** compute the three flow end times, and the gaps between flows.
- **Step 4 (you):** if netscan shows a connection as ESTABLISHED, what must be true of the pcap flows at $T_{mem}$? Write the prediction, then say what each outcome (pass or fail) means.
- **Step 5 (you):** a netscan row has state CLOSED, and its created time matches a pcap flow start within a few seconds. What status do you give "a connection to that IP began at that time," and what status do you give "process X owned it"?

> [!question] Fill in steps 3 to 5, then open the answer.
>
> > [!check]- Answer & Why  
> > **Step 3.** The flows end at about 02:29:18, 02:52:49 and 05:38:38 (each ±1 minute from rounding). The gap before the second flow is about 31 seconds, so the reconnect was quick.
> >
> > **Step 4.** If netscan says ESTABLISHED at $T_{mem}$, some pcap flow should be open at $T_{mem}$ (within your skew bound). If one is, that supports your frame for the memory image. If none is, you have a **contradiction to resolve**, not a verdict. Three suspects remain, each testable:
> >
> > - a stale netscan entry (the memory structure lingered after the close),
> > - a wrong time frame for the memory image,
> > - a gap in the sensor's coverage.
> >
> > The test is one-directional: a pass supports, and a fail only opens an investigation.
> >
> > **Step 5.** "A connection to that IP began at that time" is **observed** from two independent recorders (strongest corroboration). "Process X owned it" is **memory-only** and stays at observed-in-memory, because the pcap cannot name a process. The public write-up also reports injection into `spoolsv.exe`, so write the claim about the owning PID and check which image that PID maps to. Do not assume it is `coreupdater.exe`.

### Boundary Conditions & Failure Modes

**Re-triage fallbacks if there is no anchor at 60 minutes.**

1. Use any object whose hash appears in two sources (the payload in the pcap and on disk).
2. Compare $T_{mem}$ with the pcap's last packet time (`capinfos -e`) to see if they bracket the same period.
3. If still nothing, write "no common anchor", and downgrade every cross-source ordering to *unordered*. That is a legitimate result.

| Situation | Symptom | What to do |
| --- | --- | --- |
| Two host artifacts agree | EVTX and USN both say the same time | They share one clock. Agreement does not validate the clock. Count them as one source family. |
| Residual offset over 5 minutes | Pairs disagree by minutes, not seconds | Check zone and frame first, then suspect the clock. Do not hand-edit timestamps. |
| Memory hash differs from disk copy | In-memory image has relocations and altered sections | Do not expect a byte match. Compare the on-disk file with the pcap-carved object, and use memory for name, path and PID. |
| Netscan shows ESTABLISHED, pcap shows no open flow | Contradiction | See Faded Example, step 4. |
| Encrypted channel | The pcap shows volume and timing, not payload | Content claims are unsupported unless you recover keys or decrypted bytes. |
| Each host has its own clock | A bound measured on DC01 is applied to the Desktop | Never transfer one host's skew bound to another host. |
| A write-up mixes time frames | One report lists logons in one hour and file times in another | Cite the primary artifact, not the report. |
| Last-access timestamps | "Last access" cited as proof of reading | Read the registry's last-access-update setting. If updates are disabled, treat that timestamp as unreliable. |

**Misconception to refute: "the network capture shows what happened on the host."** The pcap shows that bytes moved between two addresses, how many, and when. It cannot show the file's path, whether it was saved, or whether it ran. Those claims need disk or memory.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (the capstone, 4 hours)  
> Question: **What did the attacker take from the victim network, and when?**
>
> Produce a ledger with:
>
> 1. a UTC-normalised timeline table, every row cited in the format image hash, path or inode, tool and version, and command;
> 2. at least one cross-source time discrepancy resolved by measurement, with the interval and the pair you used;
> 3. a **coverage statement per source** (what window it covers, what it cannot see);
> 4. a **cannot-support section** with at least four scoped entries (for example "no evidence of X in the capture window of `case001.pcap`, parsed with tshark, version Y");
> 5. at least one hypothesis you wrote down and killed with a second source.
>
> > [!check]- Answer & Why  
> > There is no single flag, so the check is a rubric. Do not match your numbers to a write-up. Write-ups are leads, and the case's own source material may carry details they omit.
> >
> > **Leads reported by public write-ups, to re-derive:**
> >
> > - The write-up says the Szechuan sauce file's last-access time is 02:32:21 UTC, and that archives named `Secret.zip` and `loot.zip` were created and later deleted.
> > - The pcap walkthrough shows DC01 holding Meterpreter flows to 203.78.103.109 across the whole window.
> >
> > **What a defensible ledger must conclude from those leads:**
> >
> > - A last-access time shows a file was opened or read at some moment. It does not show that the file left the network.
> > - Zip creation and deletion in the USN journal shows staging. It does not show the contents were transferred.
> > - The pcap supplies timing and volume to the C2 IP. It supplies content only if you can decrypt it.
> > - The exfil claim is therefore **inferred**, not observed, unless you can tie bytes to a file.
> >
> > **Unsupported-by-default entries:** which file left, in what order, whether the zip contents match the staged files, anything about channels outside the capture window, and any ordering of events closer together than your skew interval. (The write-up lists a "data accessed" time of 02:32:39 only 18 seconds after the 02:32:21 last-access time. Unless your interval is tighter than that, you cannot assert their order.)
> >
> > **Why the rubric:** a ledger that states what the evidence cannot support is the product. A ledger that overreaches is a failure even if its flag-like answer is "right." [gitlab](https://g4rud4.gitlab.io/2023/Case-001-DFIR-Madness-The-Stolen-Szechuan-Sauce/)[securityboulevard](https://securityboulevard.com/2021/07/walkthrough-of-dfir-madness-pcap)

> [!question] Transfer: the Desktop side  
> The write-up reports a successful logon on the Desktop at 02:28:21, labelled logon type 3 (a network logon). The pcap walkthrough shows the DC01-to-Desktop RDP connection starting at 02:35:55 (and the Desktop's own payload download at 02:39:58). Are the logon and the RDP session the same event? Use the Desktop's own evidence to decide.  
> [securityboulevard](https://securityboulevard.com/2021/07/walkthrough-of-dfir-madness-pcap)
>
> > [!check]- Answer & Why  
> > **Measure the Desktop's skew bound separately.** Use the pair "Edge download in the pcap at 02:39:58" versus the earliest Desktop-side artifact for that file (disk record or browser cache). DC01's bound does not transfer, because the Desktop is a separate recorder.
> >
> > **Then decide.**
> >
> > - If the Desktop bound is seconds to a minute or two, the 7.5-minute gap (02:35:55 minus 02:28:21 = 454 s) is too large for skew. The two records are **different events**.
> > - Check the logon type and the source IP in the logon record. Type 3 is a network logon, whereas an RDP interactive session should produce a type 10 (RemoteInteractive) logon.
> > - To corroborate the RDP claim host-side, look for a type 10 logon near 02:35:55.
> >
> > **Status.** "The attacker pivoted to the Desktop over RDP at about 02:35:55 UTC" is **observed (network)**. The host-side confirmation is **unsupported** until you find the type 10 logon. The write-up's earlier timing is a separate network logon, or an unexplained discrepancy. It is not evidence for the RDP start.

### Retention Anchors

**Decision triggers**

- A whole-hour offset (±seconds) between two sources: check zone and frame first, clock second.
- Two artifacts agree and share a clock: count them as one source family, not as corroboration.
- Netscan ESTABLISHED with no open pcap flow: record a contradiction and test the three suspects (stale entry, wrong frame, sensor gap).
- No event pair across sources at 60 minutes: use a fallback anchor, or declare "no common anchor" and mark cross-source order as unordered.

**Invariants**

- The pcap is your reference clock only because capture formats store UTC. A printed offset anywhere else is a claim until the artifact (such as the time-zone key) confirms it.
- Each host is its own recorder and needs its own skew bound.
- Skew is an interval from event pairs. It is never a single number copied from another report.
- Network shows movement, disk shows persistence, memory shows state at one instant. None substitutes for another.
- Every ledger row carries its supporting artifact and the artifact that would falsify it.

**Error traps**

- Sorting merged timelines and reading the order as history.
- Citing a write-up's timestamp as evidence instead of re-deriving it.
- Treating a last-access time as proof of copying, or a zip in the USN journal as proof of transfer.
- Assuming a memory-resident image hashes like its disk copy.
- Applying DC01's skew bound to the Desktop.
- Writing "nothing found" without naming the source, the window and the tool version.

## Chapter 9 Synthesis: Defensible Reporting and Unaided Capstones

The chapter comes down to one habit: **never claim more than your recorders, clocks and coverage can carry.**

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    Q["Case question: what, when, how"] --> D["Decompose into claims and channels"]
    D --> H["Hash image data, attach read-only"]
    H --> P["Probe cheapest source first"]
    P --> F{"Artifact found?"}

    F -- "No" --> G["Check gates: collected, parsed, recorded, retained"]
    G --> A["Classify absence, or write unclassified"]
    A --> W["Scoped nothing-found entry with coverage window"]

    F -- "Yes" --> R["Identify the recorder"]
    R --> I{"Can the two recorders fail independently?"}
    I -- "No" --> ONE["Count as one source family"]
    I -- "Yes" --> TWO["Count as corroboration for this claim"]

    ONE --> T["Convert to UTC once, keep local value"]
    TWO --> T
    T --> S["Bound each host's skew from event pairs"]
    S --> C{"Gap beyond what zone, skew and resolution explain?"}
    C -- "Yes" --> X["Record contradiction, test suspects"]
    C -- "No" --> OK["Consistent within bounds"]

    X --> L["Ledger row: claim, citation, falsifier, status"]
    OK --> L
    W --> N["Cannot-support section"]
    L --> N
    N --> REP["Defensible report"]

    P -. "Timebox hit without support" .-> RT["Re-triage and downgrade"]
    RT --> D
```

### Side-by-Side Discrimination Table

| Confusable pair | Use A when | Use B when | Failure if you mix them up |
| --- | --- | --- | --- |
| **A: Independent** vs **B: Derived** | One recorder can fail while the other still records | Both come from the same recorder and event (LNK + Jump List) | Copies get counted as witnesses |
| **A: Zone offset** vs **B: Clock skew** | The difference comes from how time is *displayed or stored* | The machine's clock is actually fast or slow | A format problem is reported as tampering, or real skew is hidden |
| **A: Contradiction** vs **B: Expected gap** | A residual remains after UTC conversion, skew and resolution | Those factors explain the whole difference | False alarms, or real conflicts explained away |
| **A: Citation** vs **B: Falsifier** | You are saying where the evidence is and how to reproduce it | You are saying what finding would prove the claim wrong | A reproducible row that was never tested |
| **A: Observed** vs **B: Inferred** | The artifact directly records the claimed event | You reason from artifacts to an event none of them records | A story is presented as fact |
| **A: Inferred** vs **B: Unsupported** | Evidence makes the claim reasonable, and you state the reasoning | Evidence does not reach the claim | Guesses enter the findings |
| **A: Image data hash** vs **B: Container file hash** | Identifying the evidence itself | Checking that one particular `.E01` file transferred intact | Citations point to the packaging, not the evidence |
| **A: Local action** vs **B: Remote receipt** | The record shows queueing, creating or sending | A record from the receiving side or equivalent proof shows arrival | "Queued" becomes "uploaded" |

**Absence classes**

| Class | Use when | What you may conclude |
| --- | --- | --- |
| **Not present** | Collected, parsed, recorded and retained all pass | Supports non-occurrence, only within scope |
| **Not recorded** | The feature or auditing was off | Nothing about occurrence |
| **Overwritten** | Capacity or age-out moved coverage past the event | Nothing about the lost period |
| **Not collected** | The source was never acquired | Nothing; name the missing source |
| **Not parsed** | Tool error, missing symbols or unreplayed logs | Nothing; the search failed |
| *Unclassified* (holding label) | You cannot decide within the timebox | Nothing; state what would settle it |

**A caution about $E = \text{zone offset} + |\delta| + \rho$:** convert to UTC first, so the zone term drops out, then compare what remains with $|\delta| + \rho$. A zone offset is a specific shift, not spare tolerance. An 8-hour offset does not excuse a random 3-hour gap.

### Interleaved Practice Set

> [!question] Problem 1: The confident row  
> A draft ledger says: *"`pricing.xlsx` was exfiltrated to USB. Strength: high (LNK and Jump List agree)."* Both artifacts show the file opened from `E:\`. There are no Security 4663 events, and you confirm object-access auditing was disabled. The analyst adds: "No audit events, so nobody else touched it."
>
> 1. How many independent recorders support the open?
> 2. What status does "exfiltrated" get?
> 3. Classify the missing 4663 events.
> 4. Rewrite the claim.

> [!check]- Answer & Why
>
> 1. **One.** The Windows shell produced both the LNK and the Jump List entry.
> 2. **Unsupported.** Opening a file from `E:\` does not show where it came from or that it left anyone's control.
> 3. **Not recorded.** Auditing was off, so the silence says nothing about who accessed the file.
> 4. *"The shell recorded `pricing.xlsx` being opened from a path on `E:\` (observed; one recorder). Copying from the host and transfer to another party are not established."*
>
> **Falsifier example:** parsing shows the LNK target is a different path or volume from the one claimed.  
> **Next probe:** confirm what device `E:` was, and examine that device's file system if you can acquire it. A device attach record would support attachment, not copying.

> [!question] Problem 2: Five hours apart  
> A workstation artifact shows a transfer starting at `14:07:14` local. The workstation's time-zone key shows UTC−05:00 in effect. The pcap shows the matching flow starting at `19:05:10Z`. From *other* event pairs, this workstation's skew (host minus pcap) is +120 to +126 s. DC01's skew is +2 s. Take $\rho = 2$ s.
>
> Analyst A says the sources conflict by nearly five hours. Analyst B applies DC01's skew and says 122 s is unexplained. Who is right?

> [!check]- Answer & Why  
> **Neither.**
>
> - Convert once: `14:07:14` at UTC−05:00 is `19:07:14Z`.
> - Apply the workstation's own bound: $19{:}07{:}14 - [120, 126]\text{ s} = [19{:}05{:}08,\ 19{:}05{:}14]$.
> - The flow start, `19:05:10Z`, falls inside that interval. There is **no contradiction**.
>
> A skipped the zone conversion. B borrowed another host's clock.
>
> The skew had to come from *other* event pairs. Deriving it from the pair you are testing would force them to agree.
>
> Agreement on time also does not identify the content. If the flow is encrypted, the pcap shows that bytes moved, not which file they were.

> [!question] Problem 3: The silent capture  
> A memory image taken at `11:25Z` shows an ESTABLISHED connection with a creation time of `11:12Z`. The supplied pcap covers `09:10Z–11:00Z` and has no such flow. You do not know whether the sensor stopped at 11:00 or someone trimmed the file before giving it to you.
>
> A draft says: *"The pcap proves the connection never happened."* Correct it and write the scoped entry.

> [!check]- Answer & Why  
> The pcap **cannot speak about 11:12Z**. It is outside the coverage window, so this is not a contradiction between the two sources.
>
| Field | Entry |
| --- | --- |
| Looked for | Flow matching the memory connection's addresses and ports |
| Where | Supplied pcap, identified by hash |
| How | Named tool and version, exact filter, after confirming it prints rows |
| Window | `09:10Z–11:00Z` |
| Result | No matching flow in the supplied file |
| Class | **Unclassified** between not recorded (sensor stopped) and not collected (later data not supplied) |
| Strength | None for non-occurrence at `11:12Z` |
>
> **What would settle it:** sensor configuration or logs, or the untrimmed capture.
>
> The netscan result is still evidence of state recovered from memory. It does not show that any particular data moved. Also check the entry's frame and possible staleness before relying on its state or time.

> [!question] Problem 4: Repair the finding  
> *"10:14: User uploaded `design.zip` to cloud storage. Status: observed. Evidence: USN record of the zip being created; sync client `CREATE` entry; timestamp copied from an online write-up. Evidence hash: SHA-256 of `laptop.E01`."*
>
> Identify the defects, then state what can be claimed.

> [!check]- Answer & Why  
> **Defects**
>
> 1. A zip creation and a sync `CREATE` do not show a completed upload.
> 2. "User" attributes the action to a person without support.
> 3. `10:14` has no zone or UTC conversion.
> 4. A write-up's timestamp is not evidence. Re-derive it from the image.
> 5. The container file was hashed instead of the evidence data inside it.
> 6. The citation lacks path or inode, tool and version, and command.
> 7. There is no falsifier.
>
> **Defensible version:** *"`design.zip` was created on the volume, and the sync client recorded a `CREATE` entry for it (observed). Queueing for upload is at most inferred, depending on what `CREATE` means for this client. Receipt by the cloud service is unsupported."*
>
> NTFS and the sync client are different writers, so they can corroborate that the file appeared locally. They do not add up to proof of upload. Provider-side records would be the next source to request.

### Novel Transfer Challenge

> [!question] The print room  
> You are asked: **"Did Jdoe print the confidential bid and take it?"** None of these sources is a standard disk-forensics artifact from this chapter.
>
| Source | What it shows |
| --- | --- |
| Print server `page_log` | Job 5521, account `jdoe`, `bid_final.pdf`, 12 pages, `18:42:10 +0800` |
| Print server access log | The same job submission |
| Printer's internal log | Job 5521, `jdoe`, `bid_final.pdf`, 12 pages printed, `10:40:37` (no zone shown) |
| Door controller | Jdoe's badge entered the print room at `18:15` local (UTC+08:00); there is no exit reader |
| Camera recorder | Keeps 7 days; you asked 12 days after the event |
>
> Other jobs give printer-minus-server differences of −96 to −93 s, after the server time is converted to UTC. The server's time synchronization has been verified. The printer receives the account name and file name from the server's job header. The door controller's clock has not been checked.
>
> Produce: (a) the source independence analysis, (b) the time check, (c) a status for each sub-claim, and (d) a cannot-support section.

> [!check]- Answer & Why  
> **(a) Independence depends on the claim, even field by field**
>
> - The server's two logs are **one source family**.
> - For *"a 12-page job physically printed"*, the printer adds its own observation of the output.
> - For *account name and file name*, the printer only repeats what the server sent. Those fields are **derived**.
>
> **(b) Time check**
>
> - Server: `18:42:10 +0800` = `10:42:10Z`.
> - Printer minus server: `10:40:37 − 10:42:10` = **−93 s**, within the measured bound.
> - The event pairs show the printer's clock is effectively on a UTC frame and running behind. This is not a contradiction.
> - The door controller has **no skew bound**. Its nominal time is about 27 minutes earlier, but state that cross-source ordering as unverified.
>
> **(c) Status by sub-claim**
>
| Sub-claim | Status | Basis | Falsifier |
| --- | --- | --- | --- |
| A job labelled `bid_final.pdf` was submitted under account `jdoe` | Observed | Server (one source family) | Server records show job 5521 has a different account or file |
| A 12-page job 5521 was printed | Observed | Server and printer | Printer data shows the job was cancelled or produced no pages |
| The pages held the confidential bid's content | Inferred | File name and page count | Recovered spool data has different content |
| Jdoe personally submitted the job | Unsupported | An account name is not a person | Not yet a claim; needs authentication and workstation evidence |
| Jdoe collected and removed the pages | Unsupported | Badge entry does not show collection or removal | Not yet a claim; needs direct evidence of collection |
>
> **(d) Cannot support**
>
> - Who was at the keyboard.
> - Who held the badge, or whether that person was still in the room at print time.
> - Who collected the pages, or whether they left the building.
> - Anything from camera footage. Class: **overwritten**, based on 7-day retention and a request after 12 days. This neither places Jdoe there nor clears Jdoe.
>
> Each final row still needs its full citation. For log exports, give the evidence data hash, path, tool and version, and command or export method.
>
> **Report sentence:** *"Records show a 12-page job, labelled `bid_final.pdf` and submitted under account `jdoe`, was printed. The examined evidence does not establish who submitted or collected it."*

