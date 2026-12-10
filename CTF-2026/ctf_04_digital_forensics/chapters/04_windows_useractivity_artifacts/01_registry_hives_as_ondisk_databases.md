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
