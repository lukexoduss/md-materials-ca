---
deck: Tech::CA-CTF::ctf_04_digital_forensics
tags: [weave, ch01]
status: draft
---

<!-- anki-mod: 1796868301 -->
<!-- anki-hash: 1ac3cba41c -->
<!-- anki-id: 1796868301459 -->
<!-- status: approved -->
[Ch1 / Raw Image Triage]  
Q: You hold a raw disk image and a tool asks for an offset. What do you do first, and why?  
A: Dump sector 0 (`xxd -s 0x1b0 -l 0x50`) before touching any tool.  
Extra: The partition table is the ground truth that every tool's offsets are derived from, so reading it first lets you verify what the tools tell you.
---
<!-- anki-mod: 1796868301 -->
<!-- anki-hash: 300727fe41 -->
<!-- anki-id: 1796868301593 -->
<!-- status: approved -->
[Ch1 / LBA Arithmetic]  
Q: Why confirm the sector size with `mmls` before computing `byte = LBA × 512`?  
A: The 512 is an assumption. On a 4096-byte-sector disk the same LBA lands at 8× the byte offset, so a hard-coded 512 puts you at the wrong place.  
Extra: The invariant is `byte = LBA × sector_size`, and 512 is only the common value.
---
<!-- anki-mod: 1796868301 -->
<!-- anki-hash: 2fb755f233 -->
<!-- anki-id: 1796868301748 -->
<!-- status: approved -->
[Ch1 / Units Trap]  
Q: Partition 1 starts at sector 63. Which unit does `mount -o offset=` take, and which does Sleuth Kit `-o` take?  
A: `mount` takes bytes (63 × 512 = 32,256). Sleuth Kit `-o` takes sectors (63).  
Extra: Passing 63 to `mount` or 32,256 to Sleuth Kit fails or lands in the wrong place, so check the unit each tool expects.
---
<!-- anki-mod: 1796868301 -->
<!-- anki-hash: 3649ebfc4d -->
<!-- anki-id: 1796868301889 -->
<!-- status: approved -->
[Ch1 / Little-Endian Decoding]  
Q: The start-LBA field reads `00 08 00 00`. What is the byte offset of the partition, assuming 512-byte sectors?  
A: Reverse the bytes to get 0x00000800 = 2048. The byte offset is 2048 × 512 = 1,048,576.  
Extra: Reading the bytes left to right as 0x00080000 would put you 512× too far in.
---
<!-- anki-mod: 1796868302 -->
<!-- anki-hash: 813dabbcba -->
<!-- anki-id: 1796868302017 -->
<!-- status: approved -->
[Ch1 / Little-Endian Decoding]  
Q: Why is `3f 00 00 00` the value 63 and not 0x3f000000?  
A: MBR integers are stored little-endian, with the least significant byte first, so you reverse the bytes before reading them.  
Extra: The pattern of one meaningful byte followed by zeros is the quick hint that a small number is stored this way.
---
<!-- anki-mod: 1796868302 -->
<!-- anki-hash: 449589e771 -->
<!-- anki-id: 1796868302161 -->
<!-- status: approved -->
[Ch1 / Partition Extent]  
Q: A partition has start LBA 2048 and count 1000. What is its last sector, and why isn't it 3048?  
A: 3047. The count includes the start sector, so `end = start + count − 1`.  
Extra: Forgetting the −1 makes you overrun by one sector, which can bleed into the next partition or into a gap.
---
<!-- anki-mod: 1796868302 -->
<!-- anki-hash: fb8e7db740 -->
<!-- anki-id: 1796868302304 -->
<!-- status: approved -->
[Ch1 / MBR Entry Layout]  
Q: Where in the file are the type byte, start LBA, and sector count of MBR partition entry 3?  
A: Entry 3 begins at 0x1BE + 32 = 0x1DE. The type byte is at 0x1E2, the start LBA at 0x1E6, and the count at 0x1EA.  
Extra: Use the general rule `entry n = 0x1BE + 16(n−1)`, with the type at +4, the start at +8, and the count at +12.
---
<!-- anki-mod: 1796868302 -->
<!-- anki-hash: d9d6d6b9d8 -->
<!-- anki-id: 1796868302473 -->
<!-- status: approved -->
[Ch1 / MBR Hexdump Window]  
Q: Why does `xxd -s 0x1b0 -l 0x50` cover exactly what you need from sector 0?  
A: 0x1B0 + 0x50 = 0x200, the end of the sector. The window holds 14 bytes before the table, the four 16-byte entries (64 bytes), and the 2-byte `55 AA` signature.  
Extra: Because the window ends on the sector boundary, nothing relevant is cut off.
---
<!-- anki-mod: 1796868302 -->
<!-- anki-hash: a5aeb957bc -->
<!-- anki-id: 1796868302626 -->
<!-- status: approved -->
[Ch1 / Sanity Check Invariant]  
Q: Your decoded entry gives `start + count` larger than the image's total sectors. What are the most likely explanations?  
A: One of three: you misdecoded the entry (endianness or offset), the image is truncated, or the sector size is wrong. A tampered or bogus table is also possible.  
Extra: `start + count ≤ image sectors` must always hold, so a failure means something upstream is wrong. Don't proceed to mount.
---
<!-- anki-mod: 1796868302 -->
<!-- anki-hash: 2ee06e5f37 -->
<!-- anki-id: 1796868302789 -->
<!-- status: approved -->
[Ch1 / Tool Disagreement]  
Q: `mmls` and another tool report different start sectors. What do you do, and why?  
A: Decode the 16-byte entry by hand and use its values to decide.  
Extra: The raw bytes are ground truth, and each tool is an interpretation of them with its own assumptions about units and sector size.
---
<!-- anki-mod: 1796868302 -->
<!-- anki-hash: e1aedbabd9 -->
<!-- anki-id: 1796868302911 -->
<!-- status: approved -->
[Ch1 / Partition Count Claims]  
Q: "It mounted cleanly, so the disk is one big partition." Why is that inference invalid?  
A: A mount touches only the one byte range you pointed it at. Entries 2–4 may still describe other partitions you never looked at.  
Extra: Read all four entries before making any claim about how many partitions exist.
---
<!-- anki-mod: 1796868303 -->
<!-- anki-hash: 65d35e3fad -->
<!-- anki-id: 1796868303033 -->
<!-- status: approved -->
[Ch1 / GPT Protective MBR]  
Q: Why does a GPT disk carry a protective MBR with a type `ee` entry starting at LBA 1?  
A: It makes the disk look fully occupied to legacy MBR-only tools, so they won't treat the space as free and overwrite it.  
Extra: The MBR is a decoy for these tools, and the real layout is in the GPT header and entry array, so don't count partitions from it.
---
<!-- anki-mod: 1796868303 -->
<!-- anki-hash: 6a7e8f5b9a -->
<!-- anki-id: 1796868303163 -->
<!-- status: approved -->
[Ch1 / GPT Layout]  
Q: Where are the primary GPT header, the entry array, and the backup header?  
A: The primary header is at LBA 1. The entry array is 32 sectors starting at LBA 2 (typical 128-entry layout). The backup header is at the last LBA of the disk.  
Extra: The mirror at the end lets a damaged primary be recovered, and it also gives you a second copy to compare against.
---
<!-- anki-mod: 1796868303 -->
<!-- anki-hash: 4bbb540ea6 -->
<!-- anki-id: 1796868303293 -->
<!-- status: approved -->
[Ch1 / GPT Usable Range]  
Q: Why bound a gap analysis with the GPT header's FirstUsable and LastUsable instead of a tool's final "Unallocated" row?  
A: The tool's last Unallocated row also contains the backup GPT, so it reaches past LastUsable and includes sectors that aren't gap.  
Extra: The header's usable range is the authoritative boundary for where partitions, and therefore gaps, can exist.
---
<!-- anki-mod: 1796868303 -->
<!-- anki-hash: d0d24ed077 -->
<!-- anki-id: 1796868303424 -->
<!-- status: approved -->
[Ch1 / GPT Usable Range]  
Q: A tool lists Unallocated up to the last LBA of a 512-byte-sector disk. Which sectors at the tail should you exclude from a zero-hash test, and what bounds them?  
A: The final sectors that hold the backup entry array and backup header. LastUsable in the primary header marks where usable space ends, and in the typical layout that is the last LBA minus 33.  
Extra: Hashing backup-GPT sectors as "gap" would give a false non-zero result.
---
<!-- anki-mod: 1796868304 -->
<!-- anki-hash: f8150c6656 -->
<!-- anki-id: 1796868304360 -->
<!-- status: approved -->
[Ch1 / Gap Definition]  
Q: In GPT terms, what is an unallocated gap, and how do you test its content?  
A: A gap is any sector inside the usable range that no partition entry covers. You test its content by comparing its hash against the hash of an all-zero run of the same length.  
Extra: The causal chain is that the header range bounds the gaps, the entries carve them out, and the hash comparison reads them.
---
<!-- anki-mod: 1796868304 -->
<!-- anki-hash: 9b9bf993e1 -->
<!-- anki-id: 1796868304486 -->
<!-- status: approved -->
[Ch1 / Negative Results]  
Q: A gap hashes as all zeros. Why can't you conclude that no data was ever there?  
A: Zeros only show the current content. Data could have been wiped, overwritten, or discarded before the image was taken.  
Extra: A zero-read is only a claim about this image, at this time, over this range.
---
<!-- anki-mod: 1796868304 -->
<!-- anki-hash: 4e4e3c7ee0 -->
<!-- anki-id: 1796868304620 -->
<!-- status: approved -->
[Ch1 / Negative Results]  
Q: How should you phrase a zero-hash result so it's a defensible claim?  
A: State its scope: "LBAs X–Y of image `<hash>` read as all zeros at acquisition."  
Extra: A negative result that omits its image, range, and time is an overreach, and it will be challenged.
---
<!-- anki-mod: 1796868304 -->
<!-- anki-hash: 1620c775bb -->
<!-- anki-id: 1796868304738 -->
<!-- status: approved -->
[Ch1 / GPT Integrity]  
Q: The primary and backup GPT headers or arrays disagree. Do you pick the one that looks right?  
A: No. Stop and escalate.  
Extra: A mismatch could mean damage, an interrupted resize, or tampering, and choosing silently builds every later finding on an unverified layout.
