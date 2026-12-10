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
