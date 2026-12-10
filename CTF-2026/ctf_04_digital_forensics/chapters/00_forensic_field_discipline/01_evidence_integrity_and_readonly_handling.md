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
