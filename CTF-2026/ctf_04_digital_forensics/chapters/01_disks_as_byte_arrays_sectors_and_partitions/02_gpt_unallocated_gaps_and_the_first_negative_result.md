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
  [ "$g'' = ''$z" ] && r="MATCH (all zero)" || r="DIFFER (non-zero content)"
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
| awk -v z=076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560 '$2!=z{print ''nonzero LBA'',$1,$2}'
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
