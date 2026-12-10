---
deck: Tech::CA-CTF::ctf_03_steganography_media_forensics
tags: [weave, ch02]
status: draft
---

<!-- anki-mod: 1796868274 -->
<!-- anki-hash: 67da48b203 -->
<!-- anki-id: 1796868274771 -->
<!-- status: approved -->
Q: [Ch02 / PNG Chunks] The walker's total equals the file size and no ancillary chunk has non-trivial text. What is the correct next move?  
A: Stop and re-triage: this container route is exhausted, so pick a different probe instead of re-running the same walk.  
Extra: Past the 30-minute novice timebox, repeating the same accounting yields no new information.
---
<!-- anki-mod: 1796868274 -->
<!-- anki-hash: 52e4922401 -->
<!-- anki-id: 1796868274981 -->
<!-- status: approved -->
Q: [Ch02 / PNG Chunks] Why does `strings` miss a `zTXt` payload that the chunk walker's decoder recovers?  
A: `zTXt` text is deflate-compressed, so on disk it looks like high-entropy noise with no printable runs.  
Extra: The walker inflates the data; `strings` only scans raw bytes for printable runs.
---
<!-- anki-mod: 1796868275 -->
<!-- anki-hash: 5a8f5a71c4 -->
<!-- anki-id: 1796868275221 -->
<!-- status: approved -->
Q: [Ch02 / PNG Chunks] A decoder ignores bytes after IEND. Why is it wrong to conclude those bytes are garbage?  
A: Ignoring is a decoder policy, not a statement about content. A magic-byte hit at the start of the remainder shows they have structure.  
Extra: Trailing bytes are first located and identified here; extraction is the next unit's job.
---
<!-- anki-mod: 1796868275 -->
<!-- anki-hash: be682f943d -->
<!-- anki-id: 1796868275456 -->
<!-- status: approved -->
Q: [Ch02 / PNG Chunks] The walker reports `crc=BAD` on a chunk. Is that a conclusion or a ledger note at this stage?  
A: A ledger note: record the offset and chunk type, and keep accounting.  
Extra: A bad CRC could be corruption or tampering, and a single walk cannot tell which.
---
<!-- anki-mod: 1796868275 -->
<!-- anki-hash: d0b6f9c851 -->
<!-- anki-id: 1796868275649 -->
<!-- status: approved -->
Q: [Ch02 / PNG Chunks] What does a null result from the PNG walk actually cover?  
A: Only the probes you ran: it says nothing about pixel contents or walker blind spots such as an unread `iTXt`.  
Extra: Log it as "probes X, Y found nothing", never as "no hidden data".
---
<!-- anki-mod: 1796868275 -->
<!-- anki-hash: f7eafda595 -->
<!-- anki-id: 1796868275856 -->
<!-- status: approved -->
Q: [Ch02 / JPEG Segments] How does a JPEG walker hop from one segment to the next without inspecting segment data?  
A: Read the 2-byte big-endian length $L$ after the marker. $L$ counts itself, so the next marker sits at the segment start + 2 + $L$.  
Extra: Because $L$ includes its own 2 bytes, forgetting that makes every hop land 2 bytes off.
---
<!-- anki-mod: 1796868276 -->
<!-- anki-hash: a36ae5f87f -->
<!-- anki-id: 1796868276010 -->
<!-- status: approved -->
Q: [Ch02 / JPEG Segments] Why must a JPEG walker treat the entropy-coded scan after SOS differently from other segments?  
A: The scan has no length field, so you cannot hop over it. You must scan forward for the next real marker.  
Extra: Every other segment is length-prefixed, which is why SOS is where simple hopping stops.
---
<!-- anki-mod: 1796868276 -->
<!-- anki-hash: f2939b0e39 -->
<!-- anki-id: 1796868276165 -->
<!-- status: approved -->
Q: [Ch02 / JPEG Segments] A flat search for `FF D9` finds a hit well before the structural EOI. What does that hit tell you?  
A: It is a candidate only. A hit *inside* a length hop is data, likely the EXIF thumbnail's own EOI, so the structure walk decides.  
Extra: A flat search ignores hops, so it can nominate but never decide.
---
<!-- anki-mod: 1796868276 -->
<!-- anki-hash: 4ff59ba706 -->
<!-- anki-id: 1796868276327 -->
<!-- status: approved -->
Q: [Ch02 / JPEG Segments] Why does an EXIF APP1 segment contain its own SOI and EOI markers?  
A: EXIF stores its thumbnail as a complete embedded JPEG, so those markers are a second image's boundaries, not the main image's.  
Extra: Boundary markers inside a hop belong to the nested image.
---
<!-- anki-mod: 1796868276 -->
<!-- anki-hash: 30be8b9509 -->
<!-- anki-id: 1796868276540 -->
<!-- status: approved -->
Q: [Ch02 / JPEG Segments] The structural EOI offset equals the file size. Can you stop analyzing the container?  
A: Not yet: nothing follows the image, but APP and COM segments may carry readable data, so read them first.  
Extra: Capacity to hide data is not content; reading the segments is what tells you which.
---
<!-- anki-mod: 1796868276 -->
<!-- anki-hash: 78ff323d9f -->
<!-- anki-id: 1796868276690 -->
<!-- status: approved -->
Q: [Ch02 / JPEG Segments] The walker's `assert` fires at a position where a marker should be. What does it mean and what do you do?  
A: The byte there isn't `FF`, so the structure is damaged or the file isn't a plain JPEG. Record the offset.  
Extra: The failure offset is itself a finding, since it marks where the layout stops matching the spec.
---
<!-- anki-mod: 1796868276 -->
<!-- anki-hash: 571ea9860a -->
<!-- anki-id: 1796868276982 -->
<!-- status: approved -->
Q: [Ch02 / Contrast] PNG finds its logical end with IEND and JPEG with EOI. What is the shared technique, and what differs?  
A: Both walk length fields from the front to land on the terminator. PNG hops 4-byte-length chunks; JPEG hops 2-byte-length segments and must scan through the unlengthed entropy data.  
Extra: The scan data is the one place JPEG forces a content-dependent search.
---
<!-- anki-mod: 1796868277 -->
<!-- anki-hash: 9af1347dd1 -->
<!-- anki-id: 1796868277192 -->
<!-- status: approved -->
Q: [Ch02 / ZIP Polyglots] Why can one file be a valid PNG and a valid ZIP at once?  
A: Parsers anchor at opposite ends. PNG readers start at the front signature, while ZIP readers locate the EOCD record near the end.  
Extra: Neither parser needs the other's region to be valid.
---
<!-- anki-mod: 1796868277 -->
<!-- anki-hash: cc1b210bcf -->
<!-- anki-id: 1796868277358 -->
<!-- status: approved -->
Q: [Ch02 / ZIP Polyglots] Why does a prefix prepended to a ZIP not require stripping before `unzip` works?  
A: ZIP offsets are archive-relative and the reader anchors at EOCD, so only one subtraction changes: $\text{eocd\_pos} - \text{cd\_size} - \text{cd\_offset}$ gives the prefix length.  
Extra: Observed: 253 − 78 − 98 = 77 bytes of prefix.
---
<!-- anki-mod: 1796868277 -->
<!-- anki-hash: 06e711ff70 -->
<!-- anki-id: 1796868277590 -->
<!-- status: approved -->
Q: [Ch02 / ZIP Polyglots] After IEND or FFD9 there is a non-empty remainder. What is the next test, and on what window?  
A: Search for `PK\x05\x06` in the last 64 KiB. If found, run `unzip -l` on the file in place.  
Extra: The EOCD is 22 bytes at the end, with at most a 64 KiB comment after it, so that window bounds the search.
---
<!-- anki-mod: 1796868277 -->
<!-- anki-hash: 4e8a8af0af -->
<!-- anki-id: 1796868277808 -->
<!-- status: approved -->
Q: [Ch02 / ZIP Polyglots] `file` reports PNG, but `unzip -l` lists `note.txt` from the same file. Why does `file` miss the archive?  
A: `file` reads from the front and reports the first matching signature, so a back-anchored second format stays invisible to it.  
Extra: A single-format answer from `file` never rules out a second format at the other end.
---
<!-- anki-mod: 1796868278 -->
<!-- anki-hash: 71ff9785d9 -->
<!-- anki-id: 1796868278002 -->
<!-- status: approved -->
Q: [Ch02 / ZIP Polyglots] Why does a gzip payload appended the same way fail with `not in gzip format`, unlike ZIP?  
A: gzip is front-anchored: the reader expects its magic at byte 0, and the PNG prefix breaks that.  
Extra: Only end-anchored formats like ZIP tolerate a prepended prefix.
---
<!-- anki-mod: 1796868278 -->
<!-- anki-hash: 5fa1db26db -->
<!-- anki-id: 1796868278284 -->
<!-- status: approved -->
Q: [Ch02 / ZIP Polyglots] No EOCD turns up in the last 64 KiB. What do you write in the coverage ledger?  
A: "ZIP/EOCD: absent within 64 KiB", and then re-triage.  
Extra: The entry is bounded by the probe run, so it must not read "no hidden data".
---
<!-- anki-mod: 1796868278 -->
<!-- anki-hash: 0835c56e21 -->
<!-- anki-id: 1796868278480 -->
<!-- status: approved -->
Q: [Ch02 / Carving] A scanner reports a magic-byte hit. What is the first question before carving?  
A: Is that offset inside an already-parsed region? If so it may just be data inside a segment, not a separate file.  
Extra: The 352 carve exiting with code 9 showed that a hit alone does not mean an embedded file.
---
<!-- anki-mod: 1796868278 -->
<!-- anki-hash: 3872c67d66 -->
<!-- anki-id: 1796868278727 -->
<!-- status: approved -->
Q: [Ch02 / Carving] Why derive carve offset and length from the structure walk and, when possible, cross-check with a second route?  
A: The walk gives exact boundaries, and an independent derivation like EOCD arithmetic catches a wrong offset before it is trusted.  
Extra: Two independent routes agreeing is stronger than one route re-run.
---
<!-- anki-mod: 1796868278 -->
<!-- anki-hash: 3d7eba67b4 -->
<!-- anki-id: 1796868278909 -->
<!-- status: approved -->
Q: [Ch02 / Carving] A carved file opens in a viewer. Why is that insufficient to accept it?  
A: Parsers tolerate wrong boundaries: carves B and C had extra bytes and exited 1, yet `zipfile` silently accepted both. Accept only on exit 0, zero warnings, signature at byte 0, and a recorded hash.  
Extra: Opening proves leniency, not correct boundaries.
---
<!-- anki-mod: 1796868279 -->
<!-- anki-hash: f2e8973610 -->
<!-- anki-id: 1796868279072 -->
<!-- status: approved -->
Q: [Ch02 / Carving] A carve fails twice with different tools at the same offset. What do you do next?  
A: Recheck how the offset was derived rather than trying a third tool.  
Extra: Repeated failure at one offset points at the derivation, not the tool.
---
<!-- anki-mod: 1796868279 -->
<!-- anki-hash: 142d6cbe83 -->
<!-- anki-id: 1796868279245 -->
<!-- status: approved -->
Q: [Ch02 / Carving] Why state a one-line reason before running each tool?  
A: It forces you to name the expected information gain per second, so tool use stays hypothesis-driven instead of roulette.  
Extra: A tool with no stated reason cannot be judged afterward as informative or wasted.
---
<!-- anki-mod: 1796868279 -->
<!-- anki-hash: e23196342b -->
<!-- anki-id: 1796868279442 -->
<!-- status: approved -->
Q: [Ch02 / Carving] Why hash the evidence file before and after carving?  
A: Matching hashes prove the analysis never altered the original, so results stay reproducible and defensible.  
Extra: All carving and repair work goes on copies.
---
<!-- anki-mod: 1796868279 -->
<!-- anki-hash: 77b129c5d0 -->
<!-- anki-id: 1796868279627 -->
<!-- status: approved -->
Q: [Ch02 / IHDR Repair] What bytes does a PNG chunk's CRC32 cover?  
A: The 4-byte type plus the data bytes, and never the length field.  
Extra: Including the length when recomputing gives a false mismatch even on a clean chunk.
---
<!-- anki-mod: 1796868279 -->
<!-- anki-hash: 320d46df71 -->
<!-- anki-id: 1796868279801 -->
<!-- status: approved -->
Q: [Ch02 / IHDR Repair] An image looks cropped, or ends in a blank strip. What do you compare, and why not trust the picture?  
A: Compare the inflated size $D$ with $H \times \text{row\_bytes}$. The byte count can disagree with the picture because a shrunken $H$ hides rows that are still in the data.  
Extra: "No visible content below" does not mean no data below.
---
<!-- anki-mod: 1796868279 -->
<!-- anki-hash: d919fb393b -->
<!-- anki-id: 1796868279960 -->
<!-- status: approved -->
Q: [Ch02 / IHDR Repair] What is $D_{\text{expected}}$ for an interlace-0 PNG and what does each term mean?  
A: $D_{\text{expected}} = H \times (1 + \lceil W S B / 8 \rceil)$, where $S$ is samples per pixel and $B$ is bits per sample.  
Extra: The $1$ is each row's filter-type byte, and $WSB/8$ rounds up to whole bytes.
---
<!-- anki-mod: 1796868280 -->
<!-- anki-hash: ff6bec73cb -->
<!-- anki-id: 1796868280127 -->
<!-- status: approved -->
Q: [Ch02 / IHDR Repair] The implied row count $D / \text{row\_bytes}$ is not an integer. What does that suggest?  
A: The width is likely tampered as well as, or instead of, the height.  
Extra: A wrong width changes row_bytes itself, so the division stops landing on whole rows.
---
<!-- anki-mod: 1796868280 -->
<!-- anki-hash: a3a79666f7 -->
<!-- anki-id: 1796868280292 -->
<!-- status: approved -->
Q: [Ch02 / IHDR Repair] Why must you inflate the concatenation of all IDAT chunks, with an output cap, rather than one IDAT?  
A: The deflate stream is split across IDAT chunks, so one chunk alone is incomplete. The cap guards against decompression bombs.  
Extra: Chunk boundaries carry no meaning for the compressed stream.
---
<!-- anki-mod: 1796868280 -->
<!-- anki-hash: 063cf1d581 -->
<!-- anki-id: 1796868280423 -->
<!-- status: approved -->
Q: [Ch02 / IHDR Repair] Why is "fix the CRC to match whatever the header says" a bad repair?  
A: It hides the tamper instead of undoing it: the CRC then validates the tampered fields, and the real dimensions stay wrong.  
Extra: Fix the dimensions using $D$, then recompute the CRC.
---
<!-- anki-mod: 1796868280 -->
<!-- anki-hash: 2c20d50128 -->
<!-- anki-id: 1796868280597 -->
<!-- status: approved -->
Q: [Ch02 / IHDR Repair] The IHDR CRC passes. Why can't you conclude the header is correct?  
A: A passing CRC only proves the header matches its own checksum. An attacker or tool can recompute it after editing.  
Extra: Consistency with $D$ is the independent check.
---
<!-- anki-mod: 1796868280 -->
<!-- anki-hash: cfa9556251 -->
<!-- anki-id: 1796868280791 -->
<!-- status: approved -->
Q: [Ch02 / IHDR Repair] Why verify the byte count `dd` reports when patching a header with `printf '\x..'`?  
A: Under `dash`, `printf` can mishandle `\x` escapes, writing literal text and so the wrong number of bytes.  
Extra: A short or long write silently corrupts the chunk, so check the count before trusting the patch.
---
<!-- anki-mod: 1796868280 -->
<!-- anki-hash: 8963aefda0 -->
<!-- anki-id: 1796868280967 -->
<!-- status: approved -->
Q: [Ch02 / IHDR Repair] When do you stop and re-triage IHDR repair?  
A: When no size-consistent $(W, H)$ pair matches $D$, when the audit hasn't improved after 3 repairs, or at 25 minutes.  
Extra: Each trigger means the tamper model is wrong, not that you need another attempt.
---
<!-- anki-mod: 1796868281 -->
<!-- anki-hash: 194fa13067 -->
<!-- anki-id: 1796868281171 -->
<!-- status: approved -->
Q: [Ch02 / Transfer] You receive an unknown image with a valid signature. In what order do the Chapter 2 audits run, and why that order?  
A: Identify the format, then walk the structure (chunks or segments) to get the logical end, then compare it with the file size and test any remainder for magic bytes, then audit header fields against payload size.  
Extra: Each step produces a number or offset that the next step consumes.
---
<!-- anki-mod: 1796868281 -->
<!-- anki-hash: bd77d03e05 -->
<!-- anki-id: 1796868281327 -->
<!-- status: approved -->
Q: [Ch02 / Transfer] A JPEG has a remainder after its structural EOI. Which PNG and ZIP lessons carry over, and what do you check first?  
A: The same accounting idea applies: the remainder is located by arithmetic. Check for `PK\x05\x06` in the last 64 KiB, since end-anchored formats survive a prefix.  
Extra: A remainder with a magic hit is structure, not garbage.
---
<!-- anki-mod: 1796868281 -->
<!-- anki-hash: 4d086873c6 -->
<!-- anki-id: 1796868281519 -->
<!-- status: approved -->
Q: [Ch02 / Transfer] Why does the Chapter 2 audit habit (state the reason, run the probe, record the output) carry into pixel-level work in ch03?  
A: It keeps every probe tied to a hypothesis and every null result tied to the probes actually run, regardless of the layer being examined.  
Extra: Ch03 moves from container fields to pixel values, but the evidence discipline stays the same.
