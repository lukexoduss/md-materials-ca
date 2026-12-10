---
deck: Tech::CA-CTF::ctf_01_bytes_encodings_file_formats
tags: [weave, ch05]
status: draft
---

<!-- anki-mod: 1796868189 -->
<!-- anki-hash: 0499bfc95d -->
<!-- anki-id: 1796868189617 -->
<!-- status: approved -->
Q: [Ch05 / Header Repair Triage] The first 8 bytes of a file already match the PNG signature, but the extension is `.dat`. What is the repair?  
A: Rename only. No bytes change.  
Extra: The signature is correct, so the damage is the label, not the content. Patching would only risk introducing errors.
---
<!-- anki-mod: 1796868189 -->
<!-- anki-hash: 61d9cf8cec -->
<!-- anki-id: 1796868189832 -->
<!-- status: approved -->
Q: [Ch05 / Header Repair Triage] The first 8 bytes are wrong, but the last 12 bytes are an intact `IEND` chunk. Do you rename, patch the header, or rebuild the file?  
A: Patch the header. The file is corrupt, not mislabelled.  
Extra: An intact trailer shows the body survived. The damage is localized at the front, so a spec-known byte patch is enough.
---
<!-- anki-mod: 1796868190 -->
<!-- anki-hash: ad382b879a -->
<!-- anki-id: 1796868190073 -->
<!-- status: approved -->
Q: [Ch05 / Rename vs Patch] How do you prove that a rename changed only the name and not the file's bytes?  
A: Run `cmp` between the original and renamed file. It should report no difference.  
Extra: A rename touches only the directory entry. Any byte difference means something other than a rename happened.
---
<!-- anki-mod: 1796868190 -->
<!-- anki-hash: 5c91bc6e0a -->
<!-- anki-id: 1796868190271 -->
<!-- status: approved -->
Q: [Ch05 / Same-Length Patching] Why does a header patch with `dd` need `conv=notrunc`?  
A: Without it, `dd` truncates the output file after the bytes it writes, which destroys the rest of the file.  
Extra: The invariant is that a patch keeps the file the same length. The Python equivalent is a same-length `bytearray` slice assignment.
---
<!-- anki-mod: 1796868190 -->
<!-- anki-hash: 5fa9cbdf62 -->
<!-- anki-id: 1796868190536 -->
<!-- status: approved -->
Q: [Ch05 / Error Trap] Why is changing the extension from `.bin` to `.png` not "fixing" a file?  
A: The extension is only a label. The decoder reads the bytes, so a broken structure stays broken after the rename.  
Extra: Fixing means making the bytes parse. That is why the walker, not the filename, decides success.
---
<!-- anki-mod: 1796868190 -->
<!-- anki-hash: 58c78add28 -->
<!-- anki-id: 1796868190758 -->
<!-- status: approved -->
Q: [Ch05 / file vs Walker] `file` reports `PNG image data` but the chunk walker finds a BAD chunk. Which do you trust, and why?  
A: The walker. `file` checks only the signature and the first few fields, not the whole chunk structure or CRCs.  
Extra: `file` can say PNG while the structure is broken, so the walker gets the last word.
---
<!-- anki-mod: 1796868190 -->
<!-- anki-hash: b84be33ed0 -->
<!-- anki-id: 1796868190951 -->
<!-- status: approved -->
Q: [Ch05 / Stop Rule] `file` says `data` and the walker stops early, even after a few header patches. What does the unit tell you to do?  
A: Stop at 3 patches and move on to ch05.it04 (resync on damaged chunk tables).  
Extra: Needing more than a handful of byte changes means the damage isn't a simple header fault, and further patching drifts into guessing.
---
<!-- anki-mod: 1796868191 -->
<!-- anki-hash: 997628f8e0 -->
<!-- anki-id: 1796868191195 -->
<!-- status: approved -->
Q: [Ch05 / Scope Boundary] You are about to patch a byte whose correct value you can't derive from the spec or from other bytes in the file. What does that mean?  
A: You have left minimal-edit repair. A guess is not a spec-known patch.  
Extra: Repair means a handful of spec-known bytes. Anything beyond that is rewriting, and nothing validates it.
---
<!-- anki-mod: 1796868191 -->
<!-- anki-hash: 92ceff748f -->
<!-- anki-id: 1796868191447 -->
<!-- status: approved -->
Q: [Ch05 / Hand vs Tool Ledger] Why repair once with `dd` by hand even if an auto-repair tool is faster?  
A: The hand repair forces you to see exactly what was wrong. The tool is faster but explains less.  
Extra: The goal is knowing what the tool should have done, so you can recognize when it did the wrong thing.
---
<!-- anki-mod: 1796868191 -->
<!-- anki-hash: c54698bd7b -->
<!-- anki-id: 1796868191729 -->
<!-- status: approved -->
Q: [Ch05 / CRC as Oracle] A PNG's IHDR chunk is the only BAD chunk, and its stored CRC bytes look intact. How do you use that CRC?  
A: Treat the stored CRC as the target. Brute-force candidate values of the changed field until the computed CRC matches it.  
Extra: The stored CRC records the CRC of the original data, so it acts as an oracle for the right answer.
---
<!-- anki-mod: 1796868192 -->
<!-- anki-hash: eaa281654f -->
<!-- anki-id: 1796868192128 -->
<!-- status: approved -->
Q: [Ch05 / CRC Reading] In the walker output, `computed` ≠ `expected`. Which value is your search target?  
A: `expected`, the CRC stored in the file.  
Extra: `computed` comes from the damaged bytes and will keep changing as you edit. The stored value is the fixed point you search toward.
---
<!-- anki-mod: 1796868192 -->
<!-- anki-hash: 2af3c882bd -->
<!-- anki-id: 1796868192312 -->
<!-- status: approved -->
Q: [Ch05 / CRC Coverage] Which bytes does a PNG chunk CRC cover, and how many is that for IHDR?  
A: Chunk type plus chunk data, 17 bytes for IHDR (4 type + 13 data). It does not cover the length field.  
Extra: Getting the coverage wrong makes every candidate fail, so a correct search fails and looks like unrecoverable damage.
---
<!-- anki-mod: 1796868192 -->
<!-- anki-hash: 86d6f0e3fb -->
<!-- anki-id: 1796868192521 -->
<!-- status: approved -->
Q: [Ch05 / Search Cost] Why is brute-forcing a tampered width/height field cheap?  
A: Each CRC takes about 0.17 µs, so 4,096 candidates take milliseconds and 16.7 million take seconds.  
Extra: Cost scales with candidate count, so size the search to the plausible range of the field.
---
<!-- anki-mod: 1796868192 -->
<!-- anki-hash: e71be106a0 -->
<!-- anki-id: 1796868192700 -->
<!-- status: approved -->
Q: [Ch05 / Search Cutoff] You searched widths up to 65,535 against the stored CRC and found no hit. What next?  
A: Stop and re-triage. The CRC field itself, or a different field, may be what's damaged.  
Extra: The oracle only works if the stored CRC is trustworthy. A miss over the full plausible range points to a wrong assumption, not a bigger search.
---
<!-- anki-mod: 1796868192 -->
<!-- anki-hash: c4f011232a -->
<!-- anki-id: 1796868192888 -->
<!-- status: approved -->
Q: [Ch05 / CRC Match Meaning] A candidate width matches the stored IHDR CRC. What does that prove, and what does it not?  
A: It proves the header bytes. It does not prove the image content is intact.  
Extra: The CRC covers only that chunk, so validate the pixel data separately, for example by decompressing IDAT and checking the raw size.
---
<!-- anki-mod: 1796868193 -->
<!-- anki-hash: 0f49527079 -->
<!-- anki-id: 1796868193149 -->
<!-- status: approved -->
Q: [Ch05 / Error Trap] Why is patching the CRC bytes to make the tool go green the wrong fix for a BAD IHDR?  
A: It hides the tamper instead of repairing it. The header data stays wrong while the check passes.  
Extra: The CRC is evidence, not the fault. Fix the data until the stored CRC matches.
---
<!-- anki-mod: 1796868193 -->
<!-- anki-hash: 43911ec0da -->
<!-- anki-id: 1796868193459 -->
<!-- status: approved -->
Q: [Ch05 / Tooling Trap] Why can `printf '\x..'` silently write wrong bytes when you patch a header?  
A: Under `dash`, `printf` doesn't interpret `\x` escapes, so literal text gets written. Use `xxd -r -p` and check `dd`'s reported byte count.  
Extra: A patch that writes the wrong number of bytes looks like success unless you check the count.
---
<!-- anki-mod: 1796868193 -->
<!-- anki-hash: 3172914fcd -->
<!-- anki-id: 1796868193638 -->
<!-- status: approved -->
Q: [Ch05 / Skew Misdiagnosis] A recovered PNG looks skewed. Why is "the width is wrong" not a safe conclusion?  
A: A skew shows the row length is wrong, but a bad width isn't the only possible cause. The stored CRC match is what confirms the field.  
Extra: Judging by the picture tempts you to change the wrong field. Let the CRC oracle decide.
---
<!-- anki-mod: 1796868193 -->
<!-- anki-hash: 6c70340d75 -->
<!-- anki-id: 1796868193813 -->
<!-- status: approved -->
Q: [Ch05 / Truncation Primitives] Which `wbits` value does `zlib.decompressobj` need for a gzip frame, and which for ZIP's raw DEFLATE?  
A: `wbits=31` for gzip, `wbits=-15` for raw DEFLATE.  
Extra: The wrong value raises an error instead of returning partial output, which is the signature of a wrong frame.
---
<!-- anki-mod: 1796868193 -->
<!-- anki-hash: 44b55e7186 -->
<!-- anki-id: 1796868193958 -->
<!-- status: approved -->
Q: [Ch05 / Truncation Causality] Why does a truncated DEFLATE stream still yield usable output?  
A: DEFLATE is read front to back, so a cut stream decodes to an exact prefix of the original (24,455 bytes at a 70% cut).  
Extra: Only the data after the cut is lost, and no tool can return it.
---
<!-- anki-mod: 1796868195 -->
<!-- anki-hash: bba26995ed -->
<!-- anki-id: 1796868195780 -->
<!-- status: approved -->
Q: [Ch05 / Truncation Causality] A gzip file's trailer is cut off. What did you lose: data or verification?  
A: Verification: the CRC32 and ISIZE checks. The compressed data before the cut is still readable.  
Extra: The gzip trailer and the ZIP central directory both sit at the end and only verify or index. Losing them loses checks, not data.
---
<!-- anki-mod: 1796868196 -->
<!-- anki-hash: 42d5d50205 -->
<!-- anki-id: 1796868196000 -->
<!-- status: approved -->
Q: [Ch05 / Partial Decode Reading] Decoding a deliberately partial gzip member reports `crc_ok=False`. Is that corruption?  
A: No. It is the expected result, because the CRC covers the full stream you didn't have.  
Extra: Judge success by your flag-format regex, not by CRC validity.
---
<!-- anki-mod: 1796868196 -->
<!-- anki-hash: 7cf7d69854 -->
<!-- anki-id: 1796868196321 -->
<!-- status: approved -->
Q: [Ch05 / file(1) Trap] On a truncated gzip, `file(1)` reports a size of 301112840. Why shouldn't you trust it?  
A: The ISIZE field it reads is the last 4 bytes of the file. After truncation those are arbitrary compressed bytes.  
Extra: Never trust size fields after damage, since they live in the trailer you may no longer have.
---
<!-- anki-mod: 1796868196 -->
<!-- anki-hash: 2b1130b787 -->
<!-- anki-id: 1796868196483 -->
<!-- status: approved -->
Q: [Ch05 / ZIP Recovery] The central directory of a ZIP is lost. Why can you still recover files?  
A: The central directory only indexes what the local headers (`50 4B 03 04`) already say, so you can scan the file for those signatures.  
Extra: A local header is 30 fixed bytes, then name, extra, and data.
---
<!-- anki-mod: 1796868196 -->
<!-- anki-hash: a4e8a1aec8 -->
<!-- anki-id: 1796868196662 -->
<!-- status: approved -->
Q: [Ch05 / ZIP Boundary] When can't you just jump from one ZIP local header to the next using `csize`?  
A: When flag bit 3 (`0x08`) is set, the local header's sizes are zeroed, so `csize` is unreliable.  
Extra: Sizes are then stored in a data descriptor after the data, so you must find the end of each member by decoding or by scanning for the next signature.
---
<!-- anki-mod: 1796868196 -->
<!-- anki-hash: cc68dee720 -->
<!-- anki-id: 1796868196853 -->
<!-- status: approved -->
Q: [Ch05 / Truncation Diagnosis] A decode attempt gives zero output and no error. What is wrong, versus when it gives zero output plus an error?  
A: Silent zero output means too little input was supplied. An error plus zero output means a wrong frame or format.  
Extra: Different symptoms point to different fixes: feed more bytes, or go back to identify the frame.
---
<!-- anki-mod: 1796868197 -->
<!-- anki-hash: 59938ce117 -->
<!-- anki-id: 1796868197066 -->
<!-- status: approved -->
Q: [Ch05 / Re-triage Rule] The first 1 KB of a truncated stream fails to decode. Where do you go?  
A: Stop and re-triage, back to ch03.it03 (frame identification).  
Extra: A failure that early means the break is near the start or you picked the wrong frame. It is not a normal end-of-file truncation.
---
<!-- anki-mod: 1796868197 -->
<!-- anki-hash: ca9116bb77 -->
<!-- anki-id: 1796868197238 -->
<!-- status: approved -->
Q: [Ch05 / Resync Trigger] While walking PNG chunks, `8 + length + 4` for a chunk exceeds the bytes left in the file. What does that tell you?  
A: The length field is false, so you should resync by scanning for chunk tags.  
Extra: A chunk can't claim more bytes than exist, so a length that overshoots the file marks a corrupted chunk table.
---
<!-- anki-mod: 1796868197 -->
<!-- anki-hash: ae8e6d154e -->
<!-- anki-id: 1796868197413 -->
<!-- status: approved -->
Q: [Ch05 / Resync Causality] Why can a corrupted chunk length still leave a valid CRC on the data?  
A: The CRC covers chunk type plus data, not the length field, so damage to the length doesn't invalidate it.  
Extra: A valid CRC at the true boundary confirms you found the real chunk after resyncing.
---
<!-- anki-mod: 1796868197 -->
<!-- anki-hash: 99eac60c1f -->
<!-- anki-id: 1796868197581 -->
<!-- status: approved -->
Q: [Ch05 / Resync Boundaries] After finding an `IDAT` tag by scanning, where does its payload start and end?  
A: It runs from `tag+4` to `next_tag-8`.  
Extra: Skip the 4-byte tag at the start, and skip the 4-byte CRC plus the 4-byte next length field at the end. Off-by-four on the tag is the common slip.
---
<!-- anki-mod: 1796868197 -->
<!-- anki-hash: c0ecc4d9dc -->
<!-- anki-id: 1796868197763 -->
<!-- status: approved -->
Q: [Ch05 / Resync zlib] After resync, zlib reports `incorrect data check`, or the pixels look wrong. Where do you look first?  
A: At the chunk boundaries, since a mis-sliced payload corrupts the stream. The pixel data may be fine.  
Extra: Boundary errors produce plausible-looking decode failures, so check the slicing before blaming the data.
---
<!-- anki-mod: 1796868197 -->
<!-- anki-hash: 78d963a297 -->
<!-- anki-id: 1796868197941 -->
<!-- status: approved -->
Q: [Ch05 / IDAT Stream] Decompressing only the first `IDAT` gave 119,944 of 281,970 bytes with `eof = False`. What was missing?  
A: The other `IDAT` payloads. All of them are concatenated into one zlib stream.  
Extra: `eof = False` means the stream hadn't reached its end marker. Join all `IDAT` data before decoding.
---
<!-- anki-mod: 1796868198 -->
<!-- anki-hash: bed2bb066d -->
<!-- anki-id: 1796868198118 -->
<!-- status: approved -->
Q: [Ch05 / Validation Math] How do you compute the raw size a PNG's decompressed IDAT stream should have?  
A: `height × (1 + width × bytes_per_pixel)`. In this case that is 281,970.  
Extra: The `1` is the per-row filter byte. A match with the decompressed length is an independent check that doesn't rely on `file(1)` or a library saying "OK".
---
<!-- anki-mod: 1796868198 -->
<!-- anki-hash: 1f6d8062cd -->
<!-- anki-id: 1796868198349 -->
<!-- status: approved -->
Q: [Ch05 / Resync Boundary] A damaged PNG has no `IEND` chunk. What do you use as the end of the last `IDAT` payload?  
A: The end of the file.  
Extra: `IEND` can be lost with the tail. Assuming it exists makes the slice stop at the wrong place.
---
<!-- anki-mod: 1796868198 -->
<!-- anki-hash: 1fe629513d -->
<!-- anki-id: 1796868198598 -->
<!-- status: approved -->
Q: [Ch05 / Resync Stop Rule] You resynced by tag scanning and found no `IDAT` hit. What now?  
A: Stop and re-triage. The file may not be PNG, or the damage is outside this unit's scope.  
Extra: Scanning needs a tag to find. No hit means the premise is wrong, not that you should scan harder.
---
<!-- anki-mod: 1796868198 -->
<!-- anki-hash: 3661fd4030 -->
<!-- anki-id: 1796868198850 -->
<!-- status: approved -->
Q: [Ch05 / Transfer] A challenge file `chal.png` has a correct 8-byte signature, `file` says PNG, but viewers show garbage and the walker reports `IDAT` CRC BAD. Which repair family does this fall into?  
A: Not mislabelled and not a header problem. It is a chunk-table or data damage case, so resync and CRC-check the IDAT boundaries.  
Extra: A correct signature rules out rename and header patch. The BAD chunk points to the chunk-level tools in it02 and it04.
---
<!-- anki-mod: 1796868199 -->
<!-- anki-hash: 063bcdfe0d -->
<!-- anki-id: 1796868199086 -->
<!-- status: approved -->
Q: [Ch05 / Transfer] You have a 10 MB `.gz` cut off at 60% that contains a flag. What is your first move, and what limits your result?  
A: Decode with `zlib.decompressobj(wbits=31)` and regex the output for the flag format. The limit is that data in the lost 40% is gone.  
Extra: If the flag sits in the first 60% you recover it. If it sits after the cut, no tool can return it.
