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
