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
