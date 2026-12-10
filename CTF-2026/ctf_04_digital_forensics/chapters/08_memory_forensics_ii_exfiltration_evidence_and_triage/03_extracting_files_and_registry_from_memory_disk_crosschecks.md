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
$f=''$env:USERPROFILE\Documents\control.bin"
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
