---
deck: Tech::CA-CTF::ctf_03_steganography_media_forensics
tags: [weave, ch07]
status: draft
---

<!-- anki-mod: 1796868292 -->
<!-- anki-hash: a45ea95ed6 -->
<!-- anki-id: 1796868292101 -->
<!-- status: approved -->
Q: [Ch7 / Sweep Table] Why does a sweep-table row carry a *rejected alternative* in addition to its trigger and reason?  
A: It records which nearby tool you chose not to run and why, so the choice is auditable and reversible.  
Extra: Without it, a skipped row can't be told apart from a forgotten one when you write the bounded null statement.
---
<!-- anki-mod: 1796868292 -->
<!-- anki-hash: 15b7bc06a7 -->
<!-- anki-id: 1796868292251 -->
<!-- status: approved -->
Q: [Ch7 / Sweep Table] Two applicable rows are on the table, a cheap low-yield one and a costly high-yield one. What does the rule g = y/c tell you to run next?  
A: Whichever has the higher yield per unit cost, which is not automatically the cheaper one.  
Extra: "Cheapest first" is only a proxy; a row with c small but y near zero loses to a pricier row with a strong trigger.
---
<!-- anki-mod: 1796868292 -->
<!-- anki-hash: 62e1f8ef2e -->
<!-- anki-id: 1796868292427 -->
<!-- status: approved -->
Q: [Ch7 / Sweep Table] Why must the reason line be written *before* the tool runs and not afterwards?  
A: A reason written after the output is rationalised from the result, so it can't discipline tool choice.  
Extra: Pre-committing the reason is what separates a sweep from tool roulette.
---
<!-- anki-mod: 1796868292 -->
<!-- anki-hash: 6dd096aa98 -->
<!-- anki-id: 1796868292568 -->
<!-- status: approved -->
Q: [Ch7 / Sweep Table] Why does the fixed sweep order put the cheap universal prefix before any expensive row?  
A: The prefix establishes the file type (U1), and the type decides which expensive rows are applicable at all.  
Extra: Running an expensive row before typing the file risks paying full cost for a row with no valid input.
---
<!-- anki-mod: 1796868292 -->
<!-- anki-hash: 5430985510 -->
<!-- anki-id: 1796868292696 -->
<!-- status: approved -->
Q: [Ch7 / Sweep Table] A teammate proposes one universal tool order for every media type. Give the concrete counterexample.  
A: A spectrogram row has nothing to operate on when the file is a PDF, so it can't sit at a fixed position for all types.  
Extra: Hence the shape: shared prefix U0–U4, then a block matched to the type, then G1, then N1.
---
<!-- anki-mod: 1796868292 -->
<!-- anki-hash: 4312b34b17 -->
<!-- anki-id: 1796868292814 -->
<!-- status: approved -->
Q: [Ch7 / Sweep Table] Contrast: does adding more rows to the sweep make it better or worse, and why?  
A: Past the applicable rows it makes it worse, since each extra row adds cost and more chances of false leads.  
Extra: A good sweep ends early on a met stop condition; length is not a quality measure.
---
<!-- anki-mod: 1796868292 -->
<!-- anki-hash: b84b79ec98 -->
<!-- anki-id: 1796868292935 -->
<!-- status: approved -->
Q: [Ch7 / Stop Conditions] Why does each row need both a stop condition *and* a plausibility check?  
A: The stop condition ends the sweep on a real payload, and the plausibility check keeps a false positive from ending it.  
Extra: Stop alone can terminate on noise that happens to match a signature; plausibility alone never terminates.
---
<!-- anki-mod: 1796868293 -->
<!-- anki-hash: 3a6275cdfc -->
<!-- anki-id: 1796868293063 -->
<!-- status: approved -->
Q: [Ch7 / Sweep Table] What makes the N1 null statement a *bounded* claim instead of "nothing here"?  
A: It lists only the probes that were actually run within their timeboxes, so it asserts "nothing found by these", not "nothing exists".  
Extra: Bounded rows are what make bounded nulls possible; unbounded rows can't be reported honestly.
---
<!-- anki-mod: 1796868293 -->
<!-- anki-hash: 796f32f64d -->
<!-- anki-id: 1796868293200 -->
<!-- status: approved -->
Q: [Ch7 / Dispatch] A new file appears mid-sweep. What is the order of operations before any tool touches it, and why that order?  
A: Hash it, check the ledger, then dispatch; the ledger check needs the hash and must sit in front of dispatch.  
Extra: Dispatching first would let a repeat artifact consume budget before the loop is noticed.
---
<!-- anki-mod: 1796868293 -->
<!-- anki-hash: 83d869ee37 -->
<!-- anki-id: 1796868293343 -->
<!-- status: approved -->
Q: [Ch7 / Dispatch] `file` reports one type and the extension claims another. Which do you trust, and why?  
A: `file`, because it reads content signatures while the extension is just an attacker- or author-controlled label.  
Extra: The mismatch itself is worth logging as a lead.
---
<!-- anki-mod: 1796868293 -->
<!-- anki-hash: 8e12ed7f01 -->
<!-- anki-id: 1796868293462 -->
<!-- status: approved -->
Q: [Ch7 / Nested Carriers] `unzip` succeeds on a file. Why is that not enough to count a nested layer?  
A: A signature hit or a partial success can be spurious; a layer counts only after a full re-parse validates it.  
Extra: Counting unvalidated layers inflates depth and burns the cap on phantom progress.
---
<!-- anki-mod: 1796868293 -->
<!-- anki-hash: 3857a8b08b -->
<!-- anki-id: 1796868293600 -->
<!-- status: approved -->
Q: [Ch7 / Nested Carriers] Contrast the *cap* with the *ledger*. What does each guard against?  
A: The cap bounds your budget (depth), and the ledger of hashes proves a loop (repeat).  
Extra: The cap can't detect a cycle that stays under depth 3, and the ledger can't stop a long non-repeating chain.
---
<!-- anki-mod: 1796868293 -->
<!-- anki-hash: a8f9bd8923 -->
<!-- anki-id: 1796868293734 -->
<!-- status: approved -->
Q: [Ch7 / Nested Carriers] Why is comparing a new artifact's hash only to its parent's hash insufficient loop detection?  
A: A cycle can span more than one step (A → B → A), so the hash has to be checked against every earlier entry in the ledger.  
Extra: Parent-only comparison catches self-extraction but misses longer loops.
---
<!-- anki-mod: 1796868293 -->
<!-- anki-hash: 2bbf9494bb -->
<!-- anki-id: 1796868293858 -->
<!-- status: approved -->
Q: [Ch7 / Nested Carriers] The cap is reached and you're tempted to raise it. What must exist before you may?  
A: A stated reason, such as a specific signal that deeper layers are real; the cap is a budget, not a suggestion.  
Extra: Otherwise stop and re-triage, since raising it silently turns a bounded sweep into an open-ended one.
---
<!-- anki-mod: 1796868294 -->
<!-- anki-hash: bdbef6313a -->
<!-- anki-id: 1796868294007 -->
<!-- status: approved -->
Q: [Ch7 / Triage] The container is a known format. What check comes before running any generic scanner, and what is it hunting for?  
A: Compare the declared end of the format with the actual file size, looking for trailing or appended data.  
Extra: A PNG with bytes past its IEND chunk is the canonical case; a scanner may never mention it.
---
<!-- anki-mod: 1796868294 -->
<!-- anki-hash: 2c3ceec68d -->
<!-- anki-id: 1796868294490 -->
<!-- status: approved -->
Q: [Ch7 / Triage] Why is the bounded LSB grid with a magic-byte oracle skipped for a lossy JPEG?  
A: JPEG lossy compression doesn't preserve pixel-domain LSBs, so there is no stable pixel channel to read.  
Extra: The grid applies to lossless pixels with a covered parse; JPEG needs different rows.
---
<!-- anki-mod: 1796868294 -->
<!-- anki-hash: b012d744ff -->
<!-- anki-id: 1796868294616 -->
<!-- status: approved -->
Q: [Ch7 / Triage] `binwalk` returns nothing. Why can't you conclude the file is clean?  
A: It only recognises known signatures, so unsigned, encrypted, or structurally hidden data won't appear.  
Extra: Record the null as "no signature hits", bounded by the probes run (N1).
---
<!-- anki-mod: 1796868294 -->
<!-- anki-hash: 3aeba335ea -->
<!-- anki-id: 1796868294757 -->
<!-- status: approved -->
Q: [Ch7 / Write-up] The flag appeared, but some rows in the sweep were pointless. What do you do in the write-up?  
A: Mark the wasted rows and list the dead ends (e.g. H1 and H2) even though they failed.  
Extra: "The flag appeared, so the process was fine" hides the cost data that improves the next sweep.
---
<!-- anki-mod: 1796868294 -->
<!-- anki-hash: c978d18fdf -->
<!-- anki-id: 1796868294893 -->
<!-- status: approved -->
Q: [Ch7 / Write-up] Why record your own tool versions instead of assuming they match the reference image?  
A: Output formats and signature coverage differ between versions, so results may not reproduce otherwise.  
Extra: The recorded version is part of what makes a bounded null statement checkable.
---
<!-- anki-mod: 1796868295 -->
<!-- anki-hash: 5491ace0b2 -->
<!-- anki-id: 1796868295007 -->
<!-- status: approved -->
Q: [Ch7 / Safety] An extracted payload turns out to be an executable-looking file. What is the invariant for handling it?  
A: Nothing extracted is executed; you hash it, check whether it is a carrier, and analyse it statically.  
Extra: Extraction is read-only forensics; running a payload changes the evidence and risks the host.
---
<!-- anki-mod: 1796868295 -->
<!-- anki-hash: 23b5df16f9 -->
<!-- anki-id: 1796868295138 -->
<!-- status: approved -->
Q: [Ch7 / Extractors] Which byte order do PNG fields and WAV (RIFF) fields use, and what happens if you swap them in a `struct` format?  
A: PNG is big-endian (`>`) and WAV is little-endian (`<`); swapping yields wildly wrong lengths and sizes.  
Extra: A wrong length then misaligns every later chunk, so the parse falls apart rather than failing quietly.
---
<!-- anki-mod: 1796868295 -->
<!-- anki-hash: 2b299b3c9e -->
<!-- anki-id: 1796868295277 -->
<!-- status: approved -->
Q: [Ch7 / Extractors] A PNG chunk has data length 13. How many bytes does the whole chunk occupy, and what does its CRC cover?  
A: 4 + 4 + 13 + 4 = 25 bytes, and the CRC covers the type plus the data (not the length).  
Extra: Excluding the length field from the CRC is what lets you validate a chunk after reading just its type and data.
---
<!-- anki-mod: 1796868295 -->
<!-- anki-hash: 16a133cdbd -->
<!-- anki-id: 1796868295413 -->
<!-- status: approved -->
Q: [Ch7 / Extractors] A RIFF chunk declares length 5. How many bytes does it occupy, and why?  
A: 8 + 5 + 1 = 14 bytes, since odd-length chunks carry one pad byte.  
Extra: Forgetting the pad byte shifts the next chunk header by one and corrupts the rest of the walk.
---
<!-- anki-mod: 1796868295 -->
<!-- anki-hash: 5938a461bd -->
<!-- anki-id: 1796868295552 -->
<!-- status: approved -->
Q: [Ch7 / Known-Answer Tests] Your extractor passes its known-answer test. What does that prove, and what does it *not* prove?  
A: It proves your code does what you meant on the fixture; it says nothing about whether your assumptions about the real carrier hold.  
Extra: Fixture and real file can differ in a field you assumed, so the test is a floor, not a guarantee.
---
<!-- anki-mod: 1796868295 -->
<!-- anki-hash: 0b0eb0abd2 -->
<!-- anki-id: 1796868295698 -->
<!-- status: approved -->
Q: [Ch7 / Extractors] A chunk walker finishes with `N of N` bytes accounted for. What does that mean, and what would a remainder mean?  
A: Every byte is covered by a parsed structure; a remainder is unexplained data and counts as evidence.  
Extra: The remainder is the cheapest way to find trailing payloads the parse model never saw.
---
<!-- anki-mod: 1796868295 -->
<!-- anki-hash: 7c13391154 -->
<!-- anki-id: 1796868295852 -->
<!-- status: approved -->
Q: [Ch7 / Extractors] Your LSB extractor outputs `\x12\x96` where you expected text. Is this a new finding? What is the likely cause?  
A: No, it is a bit-order bug: reversing the bits of 0x12 and 0x96 gives 0x48 and 0x69, "Hi", so the packing order is flipped.  
Extra: Flip MSB-first versus LSB-first before theorising about a hidden second layer.
---
<!-- anki-mod: 1796868295 -->
<!-- anki-hash: 103c39e63c -->
<!-- anki-id: 1796868295990 -->
<!-- status: approved -->
Q: [Ch7 / Extractors] A chunk reports `crc_ok=False`. Why is that not proof of a hidden payload?  
A: A bad CRC shows only that the chunk was altered or corrupted, which is tamper evidence and nothing more.  
Extra: Treat it as a lead to investigate, then validate any claimed payload by its own re-parse.
---
<!-- anki-mod: 1796868296 -->
<!-- anki-hash: c62922f31c -->
<!-- anki-id: 1796868296128 -->
<!-- status: approved -->
Q: [Ch7 / Unaided Production] You recognise your extractor code on re-reading it. Why does that not count as being able to write it?  
A: Recognition is easy; only a passing blank-file run shows you can produce it from memory.  
Extra: Wanting to "just re-read the unit" is a warning sign; re-derive from a hexdump of the fixture instead.
---
<!-- anki-mod: 1796868296 -->
<!-- anki-hash: bd3000cec5 -->
<!-- anki-id: 1796868296272 -->
<!-- status: approved -->
Q: [Ch7 / Unaided Production] The same known-answer test fails a second time. What is the correct move?  
A: Stop retyping and return to the source unit to find the misunderstanding.  
Extra: Repeated blind retries only mask a wrong model of the format.
---
<!-- anki-mod: 1796868296 -->
<!-- anki-hash: d4add8d93c -->
<!-- anki-id: 1796868296394 -->
<!-- status: approved -->
Q: [Ch7 / Unaided Production] An extractor's output "looks close" to the expected answer. Do you accept it?  
A: No, a known-answer test requires an exact match, so any mismatch is a bug.  
Extra: Near-misses are usually off-by-one, endianness, or bit-order errors that will corrupt real evidence.
---
<!-- anki-mod: 1796868296 -->
<!-- anki-hash: 73969c6ece -->
<!-- anki-id: 1796868296509 -->
<!-- status: approved -->
Q: [Ch7 / Transfer] You are handed an unknown file with no hints. Give your first two rows and the discipline attached to each.  
A: Run `file`, then `exiftool`, with a stated reason written before each run.  
Extra: The first two rows are the cheap prefix that types the container and sets which blocks apply.
