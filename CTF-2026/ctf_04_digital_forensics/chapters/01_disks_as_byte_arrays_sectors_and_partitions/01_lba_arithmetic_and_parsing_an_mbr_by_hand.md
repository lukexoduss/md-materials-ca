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
