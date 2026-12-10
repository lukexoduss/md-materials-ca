---
deck: Tech::CA-CTF::ctf_03_steganography_media_forensics
tags: [weave, ch01]
status: draft
---

<!-- anki-mod: 1796868267 -->
<!-- anki-hash: 4612cb9a4f -->
<!-- anki-id: 1796868267878 -->
<!-- status: approved -->
Q: [Ch1 / Cost-Yield Ordering] What does "gain per second" measure in a fixed sweep?  
A: Ledger rows closed divided by wall-clock seconds.  
Extra: Ranking probes by this ratio, not by power, is what turns a pile of tools into an ordered sweep.
---
<!-- anki-mod: 1796868268 -->
<!-- anki-hash: 7779bfc367 -->
<!-- anki-id: 1796868268049 -->
<!-- status: approved -->
Q: [Ch1 / Cost-Yield Ordering] Probe A closes 6 ledger rows in 3 s, probe B closes 2 rows in 0.5 s, and probe C closes 1 row in 100 s. In what order do you run them?  
A: B (4 rows/s), then A (2 rows/s), then C (0.01 rows/s).  
Extra: Order by rows closed per second, not by total rows closed. A big absolute yield can still lose to a cheap probe.
---
<!-- anki-mod: 1796868268 -->
<!-- anki-hash: b9e8d75c13 -->
<!-- anki-id: 1796868268250 -->
<!-- status: approved -->
Q: [Ch1 / Cost-Yield Ordering] Why do cheap, broad probes run before narrow ones, beyond the time they save?  
A: They also tell you whether a narrow probe applies at all.  
Extra: Narrow probes run only once an artifact triggers them. The broad probe produces that artifact.
---
<!-- anki-mod: 1796868268 -->
<!-- anki-hash: af126188a7 -->
<!-- anki-id: 1796868268447 -->
<!-- status: approved -->
Q: [Ch1 / Cost-Yield Ordering] What is the signature of roulette?  
A: A tool run with no stated reason.  
Extra: The reason ties the run to a ledger row it could close. Without a reason there is no row to close and no way to say what a null result means.
---
<!-- anki-mod: 1796868268 -->
<!-- anki-hash: b275a6901d -->
<!-- anki-id: 1796868268653 -->
<!-- status: approved -->
Q: [Ch1 / Cost-Yield Ordering] "Run the most powerful tool first" vs cost/yield ordering: what did the measured comparison show?  
A: The powerful-first run took 88.26 s with no hit. The cheap probe took 0.037 s and returned the flag.  
Extra: Power describes what a tool can find, not how fast it closes rows on this particular file.
---
<!-- anki-mod: 1796868268 -->
<!-- anki-hash: 30e8d2a548 -->
<!-- anki-id: 1796868268932 -->
<!-- status: approved -->
Q: [Ch1 / Cost-Yield Ordering] What numbers refute "the order of probes doesn't matter"?  
A: The full probe list needs about 153 minutes, but the challenge box allows about 25.  
Extra: Order matters because you cannot finish the list. It decides which probes you reach before time runs out.
---
<!-- anki-mod: 1796868269 -->
<!-- anki-hash: df72ba7027 -->
<!-- anki-id: 1796868269117 -->
<!-- status: approved -->
Q: [Ch1 / Cost-Yield Ordering] Why does hashing the evidence come first, before any probe?  
A: The hash names the copy you hold, so every later observation can be tied to that exact file.  
Extra: Probes that modify or extract can leave you unsure whether a result came from the original or a derivative.
---
<!-- anki-mod: 1796868269 -->
<!-- anki-hash: 1138e8bfd2 -->
<!-- anki-id: 1796868269353 -->
<!-- status: approved -->
Q: [Ch1 / Cost-Yield Ordering] What determines the scan cost of a probe on a given file?  
A: File size.  
Extra: This is why the cost/yield table holds measured cost and not a guess. A probe that is cheap on a 20 KB file can be the 88 s probe on a large one.
---
<!-- anki-mod: 1796868269 -->
<!-- anki-hash: 1c7ac87d2a -->
<!-- anki-id: 1796868269541 -->
<!-- status: approved -->
Q: [Ch1 / Tier 0] You get a new file whose extension says `.png`, but `file` reports a ZIP archive. Which do you follow, and what do you do next?  
A: Follow `file`'s type. Unwrap the archive, then restart Tier 0 on the inner file.  
Extra: The extension is an unverified label. The type verdict decides which later probes apply.
---
<!-- anki-mod: 1796868269 -->
<!-- anki-hash: 05576a3c16 -->
<!-- anki-id: 1796868269693 -->
<!-- status: approved -->
Q: [Ch1 / Tier 0] When a hit looks flag-shaped, what comes before logging it as the answer?  
A: A plausibility check, then logging the supporting artifact.  
Extra: A flag-shaped string can still be noise. The supporting artifact is what makes the row closed and not just suspected.
---
<!-- anki-mod: 1796868269 -->
<!-- anki-hash: b490c3e240 -->
<!-- anki-id: 1796868269889 -->
<!-- status: approved -->
Q: [Ch1 / Tier 0] What is the stop rule for Tier 0?  
A: Stop after 10 minutes, or once `file`, `exiftool`, and `strings` are all empty or consistent, and go to Tier 1.  
Extra: Tier 0 is cheap and broad. Lingering there trades the high-gain rows in Tier 1 for low-gain ones.
---
<!-- anki-mod: 1796868270 -->
<!-- anki-hash: 2aa10785e6 -->
<!-- anki-id: 1796868270075 -->
<!-- status: approved -->
Q: [Ch1 / Tier 0] Why is "`exiftool` found nothing, so the file is clean" a trap?  
A: A missing metadata field says nothing about whether a payload exists elsewhere in the bytes.  
Extra: `garden.jpg` has boring `exiftool` output. The invariant is that a missing field is not a missing payload.
---
<!-- anki-mod: 1796868270 -->
<!-- anki-hash: e04b2d5db7 -->
<!-- anki-id: 1796868270265 -->
<!-- status: approved -->
Q: [Ch1 / Tier 0] `strings` on a file returns 28,584 lines. What should you do instead of reading them?  
A: Raise `-n` (minimum string length) so the output shrinks to what is worth reading.  
Extra: Reading volume is wall-clock cost with almost no yield, which is a bad gain per second.
---
<!-- anki-mod: 1796868270 -->
<!-- anki-hash: 5778127712 -->
<!-- anki-id: 1796868270486 -->
<!-- status: approved -->
Q: [Ch1 / Tier 0] Why does Tier 0 run `strings` a second time with `-e l`?  
A: Default `strings` reads 8-bit text and misses UTF-16LE text.  
Extra: `w64.exe` is the specimen where text only shows up with `-e l`.
---
<!-- anki-mod: 1796868270 -->
<!-- anki-hash: f055b727ec -->
<!-- anki-id: 1796868270726 -->
<!-- status: approved -->
Q: [Ch1 / Tier 0] `-e l` surfaces a UTF-16 hit in `garden.jpg`. How is that different from the `w64.exe` hit?  
A: In `garden.jpg` the hit is punctuation soup, so it is not a lead. In `w64.exe` the hit is real text.  
Extra: `-e l` only widens what you can see. You still judge each hit for plausibility. Matching a pattern does not make a hit evidence.
---
<!-- anki-mod: 1796868270 -->
<!-- anki-hash: dd73004f8d -->
<!-- anki-id: 1796868270918 -->
<!-- status: approved -->
Q: [Ch1 / Tier 0] Why does Tier 0 end up with 298 junk `strings` lines in `sample.bmp` and also in the file with no payload?  
A: Those lines appear whether or not a payload is present, so they carry no information about it.  
Extra: The weirdest-looking output is not automatically the lead. An observation counts only if it differs between payload and no payload.
---
<!-- anki-mod: 1796868271 -->
<!-- anki-hash: 81c7bba8de -->
<!-- anki-id: 1796868271150 -->
<!-- status: approved -->
Q: [Ch1 / Tier 1] How do you compute the "declared end" of a RIFF/WAV file from its size field?  
A: Take the size field value and add 8.  
Extra: The RIFF size excludes the 8 bytes of the `RIFF` tag and the size field itself. The declared end is the offset where the file claims to stop.
---
<!-- anki-mod: 1796868271 -->
<!-- anki-hash: 0d773cd2f5 -->
<!-- anki-id: 1796868271358 -->
<!-- status: approved -->
Q: [Ch1 / Tier 1] What does a remainder of zero vs non-zero mean?  
A: Zero means actual size matches the declared end. Non-zero is an anomaly that needs a hypothesis.  
Extra: Remainder = actual size − declared end. Non-zero does not prove a payload, but it has to be explained before you move on.
---
<!-- anki-mod: 1796868271 -->
<!-- anki-hash: 4000dbb3f7 -->
<!-- anki-id: 1796868271561 -->
<!-- status: approved -->
Q: [Ch1 / Tier 1] A WAV opens and plays perfectly, but its actual size is larger than the declared end. Is the file therefore clean?  
A: No. A successful open tells you nothing about the remainder.  
Extra: Readers stop at the declared length, so bytes after it are never parsed and never complain.
---
<!-- anki-mod: 1796868271 -->
<!-- anki-hash: 1bccf618f8 -->
<!-- anki-id: 1796868271738 -->
<!-- status: approved -->
Q: [Ch1 / Tier 1] Size fields vs the entropy map: what does each do in locating appended data?  
A: Size fields locate the edge exactly. The entropy map confirms it coarsely and describes the kind of data.  
Extra: This is why size fields come first. They give a precise hypothesis, and the entropy map checks it.
---
<!-- anki-mod: 1796868271 -->
<!-- anki-hash: d232ce70df -->
<!-- anki-id: 1796868271988 -->
<!-- status: approved -->
Q: [Ch1 / Tier 1] Why are the random-entropy baselines 7.18, 7.59 and 7.81 for 256, 512 and 1024-byte blocks?  
A: Fewer bytes per block means a lower measured entropy even for truly random data, so the ceiling rises with block size.  
Extra: Compare each block against the baseline for the block size you used. A 7.4 in 256-byte blocks is near random, but a 7.4 in 1024-byte blocks is not.
---
<!-- anki-mod: 1796868273 -->
<!-- anki-hash: a1594ca3c3 -->
<!-- anki-id: 1796868273060 -->
<!-- status: approved -->
Q: [Ch1 / Tier 1] In a WAV whose samples sit around 7.3, a block at offset N drops to about 4.4. What is your hypothesis?  
A: Text-like data was appended or embedded at that point.  
Extra: In these specimens, text sits near 4.4, noisy samples near 7.3 and compressed data near 7.6. Judge against the file's own baseline.
---
<!-- anki-mod: 1796868273 -->
<!-- anki-hash: d8326dc2c8 -->
<!-- anki-id: 1796868273246 -->
<!-- status: approved -->
Q: [Ch1 / Tier 1] Why check the `data` tag at offset 36 before trusting the length at offset 40?  
A: Extra header records can shift the fixed offsets, so offset 40 may not hold the data length.  
Extra: A fixed-offset read assumes a minimal header. Confirm the tag first, then read the length that follows it.
---
<!-- anki-mod: 1796868273 -->
<!-- anki-hash: c948d2b131 -->
<!-- anki-id: 1796868273459 -->
<!-- status: approved -->
Q: [Ch1 / Tier 1] A WAV's data length is 0 or all-ones. How should you treat the declared length?  
A: As untrustworthy. A remainder or a negative remainder may then be benign.  
Extra: [Inference: a documented pattern for streamed WAV output; verify per sample]. Placeholder lengths are written when the size is unknown, so the check has to be re-aimed.
---
<!-- anki-mod: 1796868273 -->
<!-- anki-hash: 72e0c1b4c0 -->
<!-- anki-id: 1796868273672 -->
<!-- status: approved -->
Q: [Ch1 / Tier 1] Why does the entropy map carry little weight for formats whose pixel or sample data is already compressed?  
A: Compressed data is high-entropy by design, so a payload does not stand out from it.  
Extra: These formats get their own end-of-data tests in later units. A payload can also score lower than its surroundings, so judge against the file's own baseline.
---
<!-- anki-mod: 1796868273 -->
<!-- anki-hash: a7acf2ffdf -->
<!-- anki-id: 1796868273855 -->
<!-- status: approved -->
Q: [Ch1 / Null Results] What is the exact claim a null result supports?  
A: Only that no probe fired, bounded by which probes ran and their sensitivity floors.  
Extra: A real probe run honestly still measures one property of the bytes. It cannot rule out hiding places it does not read or signals below its resolution.
---
<!-- anki-mod: 1796868274 -->
<!-- anki-hash: 5f8cfd2274 -->
<!-- anki-id: 1796868274058 -->
<!-- status: approved -->
Q: [Ch1 / Null Results] "Clean first pass means no steganography": what evidence kills it?  
A: `sample.bmp` vs `cover.bmp`: 338 bytes differ, all in the pixel data, and each differs by XOR 1.  
Extra: This is low-bit change that no Tier 0 or Tier 1 probe sees. The tiers were clean and the payload was there.
---
<!-- anki-mod: 1796868274 -->
<!-- anki-hash: 5d8439167c -->
<!-- anki-id: 1796868274258 -->
<!-- status: approved -->
Q: [Ch1 / Null Results] What are the columns of the coverage ledger, and what must be true of it before you stop?  
A: Carrier | probe | observed | status. At least one row must be uncovered, and if none are, you re-triage.  
Extra: A ledger with no uncovered rows means the carrier list is too short, not that the file is clean.
---
<!-- anki-mod: 1796868274 -->
<!-- anki-hash: f490eef288 -->
<!-- anki-id: 1796868274425 -->
<!-- status: approved -->
Q: [Ch1 / Null Results] A branch table replaces habit. What does each of its rows map?  
A: A probe result to the next step.  
Extra: It keeps the next probe tied to what was just observed, so each run has a stated reason and fills a ledger row.
---
<!-- anki-mod: 1796868274 -->
<!-- anki-hash: 8d8cafe6f6 -->
<!-- anki-id: 1796868274612 -->
<!-- status: approved -->
Q: [Ch1 / Null Results] You finish Tier 0 and Tier 1 and every ledger row is covered and clean, but you have no flag. What do you do?  
A: Re-triage: reconsider the carriers, because some place a payload could hide is not on the ledger.  
Extra: The ledger is only as complete as your carrier list. Covered rows show where you looked, not that nothing is there.
