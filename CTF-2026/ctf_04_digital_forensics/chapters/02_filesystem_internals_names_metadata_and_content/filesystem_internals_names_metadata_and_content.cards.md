---
deck: Tech::CA-CTF::ctf_04_digital_forensics
tags: [weave, ch02]
status: draft
---

<!-- anki-mod: 1796868304 -->
<!-- anki-hash: c1863cecae -->
<!-- anki-id: 1796868304860 -->
<!-- status: approved -->
[Ch2 / Name → Record → Data]  
Q: Why can a directory entry be marked not-in-use while the file's content bytes are still readable?  
A: Name, metadata record and content are separate hops, and each can be marked not-in-use without the next hop changing.  
Extra: The chain is name → record number → record → content locations → bytes, so clearing one link doesn't touch the rest.
---
<!-- anki-mod: 1796868304 -->
<!-- anki-hash: eeac41ad7d -->
<!-- anki-id: 1796868304988 -->
<!-- status: approved -->
[Ch2 / Name → Record → Data]  
Q: `fls` gives you a record number. Which tool do you run before `icat`, and why?  
A: `istat`, to read that one record (size, content locations, in-use flag) before extracting bytes.  
Extra: This lets you run size and header checks on the `icat` output instead of trusting it blindly.
---
<!-- anki-mod: 1796868305 -->
<!-- anki-hash: 9abe8168c0 -->
<!-- anki-id: 1796868305118 -->
<!-- status: approved -->
[Ch2 / Name → Record → Data]  
Q: Someone says "deleting a file zeroes its content." What is the correct forensic response?  
A: A universal claim falls to one counterexample, so you test survival per file rather than assuming it.  
Extra: Run a control first, then log each result as observed, inferred or unsupported.
---
<!-- anki-mod: 1796868305 -->
<!-- anki-hash: a861122dec -->
<!-- anki-id: 1796868305234 -->
<!-- status: approved -->
[Ch2 / Name → Record → Data]  
Q: `fls` lists a deleted name with a record number, but `icat` returns nothing useful. Which hops could have failed, and how do you tell them apart?  
A: The record may have been reused or cleared, or its content locations or size may be empty. Run `istat` on the record to see which.  
Extra: `fls` only proves the name hop. Bytes are reached only if the record and its content locations survived.
---
<!-- anki-mod: 1796868305 -->
<!-- anki-hash: 1f510534bc -->
<!-- anki-id: 1796868305361 -->
<!-- status: approved -->
[Ch2 / NTFS MFT Record Anatomy]  
Q: Your raw MFT record has no `FILE` signature, or the fixup values don't match. What do you do?  
A: Stop decoding and re-triage the record.  
Extra: Decoding past a bad signature or fixup mismatch yields confident-looking nonsense.
---
<!-- anki-mod: 1796868305 -->
<!-- anki-hash: bf140e0a26 -->
<!-- anki-id: 1796868305491 -->
<!-- status: approved -->
[Ch2 / NTFS MFT Record Anatomy]  
Q: Why must you undo fixups before decoding bytes near the end of each sector in an MFT record?  
A: On write, NTFS replaces the last two bytes of each sector with a check value and stores the originals in the fixup array.  
Extra: Until you restore them, those positions hold check values, not real field data.
---
<!-- anki-mod: 1796868305 -->
<!-- anki-hash: 69b3c4bc8c -->
<!-- anki-id: 1796868305617 -->
<!-- status: approved -->
[Ch2 / NTFS MFT Record Anatomy]  
Q: Why does a file reference carry a sequence number next to the 6-byte record number?  
A: When an MFT slot is reused its sequence number increments, so old references to that slot no longer match.  
Extra: This lets a reference detect that the slot now holds something else.
---
<!-- anki-mod: 1796868305 -->
<!-- anki-hash: a0a4b9969e -->
<!-- anki-id: 1796868305747 -->
<!-- status: approved -->
[Ch2 / NTFS MFT Record Anatomy]  
Q: A reference's sequence number doesn't match the record's current one. What may you conclude, and what may you not?  
A: You may conclude the reference is stale because the slot was reused. You may not conclude who or what the earlier occupant was.  
Extra: A sequence mismatch shows staleness only, not the identity of the earlier occupant.
---
<!-- anki-mod: 1796868305 -->
<!-- anki-hash: 77df9f1a86 -->
<!-- anki-id: 1796868305872 -->
<!-- status: approved -->
[Ch2 / NTFS MFT Record Anatomy]  
Q: Contrast resident and non-resident `$DATA`: where do the file's bytes live in each?  
A: Resident: inside the MFT record itself. Non-resident: elsewhere on the volume, with the record holding a map to them.  
Extra: This changes where you look for content: in the record's own bytes, or at the mapped clusters.
---
<!-- anki-mod: 1796868306 -->
<!-- anki-hash: 0b34b18959 -->
<!-- anki-id: 1796868306008 -->
<!-- status: approved -->
[Ch2 / NTFS MFT Record Anatomy]  
Q: Is there a fixed file-size cutoff below which `$DATA` is resident?  
A: No. Residency depends on how much free room the record has.  
Extra: Don't predict residency from file size alone. Read the resident/non-resident byte in the attribute.
---
<!-- anki-mod: 1796868306 -->
<!-- anki-hash: 7d7de5d938 -->
<!-- anki-id: 1796868306135 -->
<!-- status: approved -->
[Ch2 / NTFS MFT Record Anatomy]  
Q: Given a raw MFT record, how do you walk from one attribute to the next, and when do you stop?  
A: Read each attribute's type and length, advance by that length, and stop at the end marker `FF FF FF FF`.  
Extra: Each attribute begins with type, length and a resident/non-resident byte, so the walk needs no external index.
---
<!-- anki-mod: 1796868306 -->
<!-- anki-hash: d4ebe155b7 -->
<!-- anki-id: 1796868306266 -->
<!-- status: approved -->
[Ch2 / NTFS MFT Record Anatomy]  
Q: A decoded synthetic MFT specimen looks perfect. Why can't its values go in your lab log as findings?  
A: Synthetic specimens are for decoding practice only, and the log must hold observed output from the real image.  
Extra: Findings must come from the evidence, otherwise the log is no longer a record of what you observed.
---
<!-- anki-mod: 1796868306 -->
<!-- anki-hash: f00f30d2d5 -->
<!-- anki-id: 1796868306381 -->
<!-- status: approved -->
[Ch2 / ext4 Inodes, Extents, and the Journal]  
Q: When the last link to an ext4 file is removed, which stores does deletion edit, and which does it leave alone?  
A: It edits the name (directory entry) and the inode (size, links and extent entries cleared, `dtime` set), and frees the blocks in the bitmap. The data blocks themselves are not rewritten.  
Extra: Name, inode and data are three separate stores, so the content bytes remain until the blocks are reallocated.
---
<!-- anki-mod: 1796868306 -->
<!-- anki-hash: 1d2dbd8353 -->
<!-- anki-id: 1796868306509 -->
<!-- status: approved -->
[Ch2 / ext4 Inodes, Extents, and the Journal]  
Q: What does one 12-byte ext4 extent entry encode?  
A: The logical start, the length, and the 48-bit physical start block, little-endian.  
Extra: It follows the extent header, which starts with `0a f3`, so these entries are the inode's only map from file offset to disk blocks.
---
<!-- anki-mod: 1796868306 -->
<!-- anki-hash: cb6e7eb7eb -->
<!-- anki-id: 1796868306633 -->
<!-- status: approved -->
[Ch2 / ext4 Inodes, Extents, and the Journal]  
Q: `istat` on a deleted ext4 inode shows a bare record with no extents. Where could a link from file to data still come from?  
A: Only from an older logged copy of the inode block in the journal. Without one, the bytes may remain but nothing ties them to the file.  
Extra: With no journal copy there is no inode-to-block link, so any carved match is a guess about ownership.
---
<!-- anki-mod: 1796868306 -->
<!-- anki-hash: 92ca661daf -->
<!-- anki-id: 1796868306765 -->
<!-- status: approved -->
[Ch2 / ext4 Inodes, Extents, and the Journal]  
Q: What does a jbd2 transaction in the ring actually store: actions, file content, or metadata block images?  
A: Metadata block images, bracketed as descriptor → block images → commit.  
Extra: It records the state of metadata blocks, not the operations that produced them and not file content.
---
<!-- anki-mod: 1796868306 -->
<!-- anki-hash: d4e422eb0c -->
<!-- anki-id: 1796868306902 -->
<!-- status: approved -->
[Ch2 / ext4 Inodes, Extents, and the Journal]  
Q: Why can the journal "show" a deletion only by comparing two logged copies of the same block?  
A: It holds block images rather than actions, so the deletion is visible only as a difference between the before and after images.  
Extra: A single copy gives you a state, not an event.
---
<!-- anki-mod: 1796868307 -->
<!-- anki-hash: 7c2fdcccf5 -->
<!-- anki-id: 1796868307046 -->
<!-- status: approved -->
[Ch2 / ext4 Inodes, Extents, and the Journal]  
Q: How long does an older logged copy of a metadata block persist in the journal?  
A: Only until later transactions overwrite that part of the ring.  
Extra: Journal evidence is time-limited, so a busy filesystem may have already lost it.
---
<!-- anki-mod: 1796868307 -->
<!-- anki-hash: 085a5255de -->
<!-- anki-id: 1796868307164 -->
<!-- status: approved -->
[Ch2 / ext4 Inodes, Extents, and the Journal]  
Q: You searched the journal and found nothing. What must the log entry include for that to be a valid claim?  
A: The search scope: which journal, how many blocks, and what tool scanned it.  
Extra: Without scope, "nothing in the journal" reads as proof of absence when it is only a limited negative.
---
<!-- anki-mod: 1796868307 -->
<!-- anki-hash: f2a7c25cbe -->
<!-- anki-id: 1796868307293 -->
<!-- status: approved -->
[Ch2 / ext4 Inodes, Extents, and the Journal]  
Q: Why re-test the lab's ext4 deletion behavior on the evidence's own kernel?  
A: The behavior was observed on one kernel and one set of ext4 settings (1 KiB blocks, `journal_64bit`, checksum v3), and other versions or settings may differ.  
Extra: Treat lab results as hypotheses for the evidence, and verify tool labels against the bytes.
---
<!-- anki-mod: 1796868307 -->
<!-- anki-hash: 74c1fe0bd4 -->
<!-- anki-id: 1796868307418 -->
<!-- status: approved -->
[Ch2 / Deletion, Recovery, Carving, and Slack]  
Q: Deleted file, and its metadata record is still present. Recover by metadata or by carving first?  
A: Metadata first: record → cluster list → bytes. Carve only when the record is gone.  
Extra: Metadata recovery keeps the name, times and exact cluster mapping, which carving cannot give you.
---
<!-- anki-mod: 1796868307 -->
<!-- anki-hash: e759d8c2c5 -->
<!-- anki-id: 1796868307544 -->
<!-- status: approved -->
[Ch2 / Deletion, Recovery, Carving, and Slack]  
Q: A recovered file's hash doesn't match the expected value. What do you suspect first, and why?  
A: Cluster reuse: the clusters may have been overwritten, so the recovered bytes may be mixed.  
Extra: Deletion only clears the allocated flag, so the record can survive after the clusters it points to are reused.
---
<!-- anki-mod: 1796868307 -->
<!-- anki-hash: 6dabbcde6e -->
<!-- anki-id: 1796868307663 -->
<!-- status: approved -->
[Ch2 / Deletion, Recovery, Carving, and Slack]  
Q: What can signature carving never tell you about the file it finds?  
A: Its name and its times.  
Extra: Carving works from bytes to a guessed file type, so the record that held names and times is not involved.
---
<!-- anki-mod: 1796868307 -->
<!-- anki-hash: 3516494c15 -->
<!-- anki-id: 1796868307799 -->
<!-- status: approved -->
[Ch2 / Deletion, Recovery, Carving, and Slack]  
Q: Contrast file slack with an overwritten cluster.  
A: Slack is the unused tail of a still-allocated cluster. An overwritten cluster was freed and then reused, so its old content is partly or wholly replaced.  
Extra: Slack can hold leftover bytes beside live data. Overwriting destroys the link between the record and its original content.
---
<!-- anki-mod: 1796868307 -->
<!-- anki-hash: bb587e7a92 -->
<!-- anki-id: 1796868307911 -->
<!-- status: approved -->
[Ch2 / Deletion, Recovery, Carving, and Slack]  
Q: You recovered a deleted file. What does that prove, and what does it not?  
A: It proves the file existed and its content or metadata survived. It does not identify a deleting user.  
Extra: Recovery shows existence, not who acted or why.
---
<!-- anki-mod: 1796868308 -->
<!-- anki-hash: f986f8c9b4 -->
<!-- anki-id: 1796868308046 -->
<!-- status: approved -->
[Ch2 / Deletion, Recovery, Carving, and Slack]  
Q: Why check `(realloc)` in `fls` output before trusting a deleted name?  
A: It means the record has been reallocated, so the name may now point at a record belonging to something else.  
Extra: The name → record hop can still resolve after the record has been reused by another file.
---
<!-- anki-mod: 1796868308 -->
<!-- anki-hash: 94f6c0f62f -->
<!-- anki-id: 1796868308165 -->
<!-- status: approved -->
[Ch2 / Deletion, Recovery, Carving, and Slack]  
Q: Your carve of the unallocated space found nothing. What shape should the log entry take?  
A: "Not found," plus where you searched, how you searched, and what was not covered.  
Extra: Absence means "not in this scope," not "never existed."
---
<!-- anki-mod: 1796868308 -->
<!-- anki-hash: 9b2f81ee96 -->
<!-- anki-id: 1796868308286 -->
<!-- status: approved -->
[Ch2 / Deletion, Recovery, Carving, and Slack → Ch3 spiral]  
Q: Why should you quote recovered timestamps as "recorded values" until ch03.it01?  
A: A recovered record gives you the values, but what each timestamp field means (MACB semantics) is not yet established.  
Extra: Reading meaning into the values early risks stating behaviour you haven't yet supported.
