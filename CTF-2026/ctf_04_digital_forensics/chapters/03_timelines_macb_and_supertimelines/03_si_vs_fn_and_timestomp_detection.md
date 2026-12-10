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
# headed "$STANDARD_INFORMATION'' and ''$FILE_NAME", each with Created, File Modified,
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
