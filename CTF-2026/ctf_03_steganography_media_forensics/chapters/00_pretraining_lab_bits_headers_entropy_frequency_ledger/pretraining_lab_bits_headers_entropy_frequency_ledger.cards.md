---
deck: Tech::CA-CTF::ctf_03_steganography_media_forensics
tags: [weave, ch00]
status: draft
---

<!-- anki-mod: 1796868260 -->
<!-- anki-hash: 5d0a02ba42 -->
<!-- anki-id: 1796868260558 -->
<!-- status: approved -->
Q: [Ch00 / Evidence-Safe Lab] Why does a "read-only" analysis tool not make it safe to skip hashing the evidence?  
A: "Read-only" describes what the tool is designed to do, not what is guaranteed. Only an identical before/after `sha256` shows the evidence is unchanged.  
Extra: Tools can write sidecar files, update timestamps, or fail mid-run. The hash is the check that doesn't depend on trusting the tool.
---
<!-- anki-mod: 1796868260 -->
<!-- anki-hash: cbd3d40115 -->
<!-- anki-id: 1796868260768 -->
<!-- status: approved -->
Q: [Ch00 / Evidence-Safe Lab] You're about to run a tool on a sample for the first time. What is the first action, and from where?  
A: Hash the original with `sha256`, on the host, before anything touches it.  
Extra: Hashing a copy inside a container proves nothing about the original you were handed.
---
<!-- anki-mod: 1796868260 -->
<!-- anki-hash: 3792053416 -->
<!-- anki-id: 1796868260939 -->
<!-- status: approved -->
Q: [Ch00 / Evidence-Safe Lab] Contrast: what does a matching before/after hash prove, and what does it not prove?  
A: It proves the evidence bytes were not modified. It says nothing about whether your analysis conclusions are correct.  
Extra: Integrity and correctness are separate claims. The hypothesis ledger handles the second one.
---
<!-- anki-mod: 1796868261 -->
<!-- anki-hash: 551c4fde2f -->
<!-- anki-id: 1796868261080 -->
<!-- status: approved -->
Q: [Ch00 / Evidence-Safe Lab] Why mount evidence `:ro` and keep output in a separate folder, instead of relying on the hash check alone?  
A: `:ro` prevents the change, and the hash only detects it afterward. A separate output folder keeps your artifacts from mixing with, or overwriting, the evidence.  
Extra: Prevention plus detection is cheaper than discovering corrupted evidence after hours of work.
---
<!-- anki-mod: 1796868261 -->
<!-- anki-hash: e598f36a81 -->
<!-- anki-id: 1796868261215 -->
<!-- status: approved -->
Q: [Ch00 / Evidence-Safe Lab] Why pin a base image by digest and then pin package versions found with `apt-cache policy`?  
A: The digest fixes the exact image contents, since tags can move. The `apt-cache policy` versions fix what you actually saw available in that release.  
Extra: Package names and versions differ across distros and releases. Copying them from elsewhere breaks the build or the reproducibility.
---
<!-- anki-mod: 1796868261 -->
<!-- anki-hash: 02ef6675fa -->
<!-- anki-id: 1796868261364 -->
<!-- status: approved -->
Q: [Ch00 / Evidence-Safe Lab] Transfer: a write-up says "tool X v2.1 found the payload" but your transcript only shows the command and the output. What is missing, and why does it matter?  
A: The version was never observed on screen, so the transcript can't support it. A "version" you never saw is an unverified claim.  
Extra: A valid transcript holds image digest, package versions, the WHY line, the command, and the observed output, all captured rather than recalled.
---
<!-- anki-mod: 1796868261 -->
<!-- anki-hash: ecac363229 -->
<!-- anki-id: 1796868261587 -->
<!-- status: approved -->
Q: [Ch00 / Evidence-Safe Lab] Your lab setup has passed 10 minutes with no progress. What is the first thing to check?  
A: Mirror and network settings, before swapping or changing tools.  
Extra: Setup stalls are usually a mirror or network problem. Changing tools in that case adds variables without fixing anything.
---
<!-- anki-mod: 1796868261 -->
<!-- anki-hash: 7c3a0e292f -->
<!-- anki-id: 1796868261807 -->
<!-- status: approved -->
Q: [Ch00 / Bit Masks] You need bit k of a byte `x`. What expression gives it, and why does it work?  
A: `(x >> k) & 1`.  
Extra: The shift moves bit k into position 0, and `& 1` discards everything else, so the result is exactly 0 or 1.
---
<!-- anki-mod: 1796868261 -->
<!-- anki-hash: 387ad3d474 -->
<!-- anki-id: 1796868261966 -->
<!-- status: approved -->
Q: [Ch00 / Bit Masks] Contrast `(x >> k) & 1` with `x & (1 \<\< k)`. What values can each return?  
A: The first returns 0 or 1. The second returns 0 or 2^k.  
Extra: Reading a 4, 16, or 128 from the masked form is normal and does not signal an error. It just means you forgot the shift.
---
<!-- anki-mod: 1796868262 -->
<!-- anki-hash: e1531c4859 -->
<!-- anki-id: 1796868262105 -->
<!-- status: approved -->
Q: [Ch00 / Bit Masks] How are bit positions numbered, and what is the weight of position k?  
A: Position 0 is the rightmost bit, and the weight of position k is 2^k.  
Extra: Counting from the left, or starting at 1, is the standard off-by-one trap in bit-plane work.
---
<!-- anki-mod: 1796868262 -->
<!-- anki-hash: 12817fb55c -->
<!-- anki-id: 1796868262306 -->
<!-- status: approved -->
Q: [Ch00 / Bit Masks] Worked: x = 0b10110100 (180). What is bit 2 via shift-and-mask, and what does `x & (1 << 2)` return?  
A: `(x \>\> 2) & 1` = 1, and `x & (1 << 2)` = 4.  
Extra: 180 = 128+32+16+4, so bit 2 is set. The masked form returns the weight 4, not 1.
---
<!-- anki-mod: 1796868262 -->
<!-- anki-hash: a95d6e1e47 -->
<!-- anki-id: 1796868262455 -->
<!-- status: approved -->
Q: [Ch00 / Bit Planes] Why does flipping a pixel's LSB change the value by at most 1, while flipping its MSB changes it by 128?  
A: Position 0 has weight 2^0 = 1 and position 7 has weight 2^7 = 128, on a 0–255 scale.  
Extra: This is why LSB changes are visually negligible and why LSB planes are the common hiding spot.
---
<!-- anki-mod: 1796868262 -->
<!-- anki-hash: eafe362632 -->
<!-- anki-id: 1796868262588 -->
<!-- status: approved -->
Q: [Ch00 / Bit Planes] Why does the order in which you pack a bit stream into bytes matter?  
A: The same bits packed MSB-first or LSB-first produce different bytes.  
Extra: Example: the stream 01000001 packs MSB-first to 65 ('A') and LSB-first to 130 (0x82).
---
<!-- anki-mod: 1796868262 -->
<!-- anki-hash: 79ab657e5a -->
<!-- anki-id: 1796868262717 -->
<!-- status: approved -->
Q: [Ch00 / Bit Planes] You have a bit stream and don't know its packing order. What should you do before trusting either result?  
A: Pack both ways and compare each against a known answer.  
Extra: "That's how everyone does it" is an assumption, not a check. A known-answer test is the only evidence.
---
<!-- anki-mod: 1796868262 -->
<!-- anki-hash: bdf4aba4cc -->
<!-- anki-id: 1796868262849 -->
<!-- status: approved -->
Q: [Ch00 / Bit Planes] Why test your bit packer on at least 2 bytes instead of 1?  
A: A shift or ordering bug in the second byte never shows up in a 1-byte test.  
Extra: If packing fails 3 times, stop and work 2 bytes out on paper rather than keep tweaking code.
---
<!-- anki-mod: 1796868262 -->
<!-- anki-hash: b7487262b4 -->
<!-- anki-id: 1796868262997 -->
<!-- status: approved -->
Q: [Ch00 / Bit Planes] You extracted a bit plane and got readable-looking output. Does that prove the plane holds a hidden message?  
A: No. Being able to extract a plane only shows the plane exists, not that it carries a message.  
Extra: Compare the result against a baseline before calling it a message. This is the same discipline the hypothesis ledger enforces.
---
<!-- anki-mod: 1796868263 -->
<!-- anki-hash: cb9dd02684 -->
<!-- anki-id: 1796868263129 -->
<!-- status: approved -->
Q: [Ch00 / Binary Headers] Contrast PNG and WAV byte order, and what is the first rule for reading integers from their headers?  
A: PNG is big-endian and WAV is little-endian, so choose the byte order explicitly (`>` or `<`) for each read.  
Extra: Reading numbers "as printed" ignores the format's byte order and gives wrong values.
---
<!-- anki-mod: 1796868263 -->
<!-- anki-hash: ce500b1bfd -->
<!-- anki-id: 1796868263302 -->
<!-- status: approved -->
Q: [Ch00 / Binary Headers] Does a PNG chunk's length field include the length, type, and CRC bytes?  
A: No. It counts the chunk's data bytes only.  
Extra: A whole chunk on disk is therefore length + 12 bytes (4 length, 4 type, 4 CRC), assuming the standard layout.
---
<!-- anki-mod: 1796868263 -->
<!-- anki-hash: 55b5851b7c -->
<!-- anki-id: 1796868263973 -->
<!-- status: approved -->
Q: [Ch00 / Binary Headers] WAV chunk sizes count data only. What extra rule applies when the data length is odd?  
A: A pad byte follows the chunk, but it is not counted in the size field.  
Extra: Forgetting the pad makes every subsequent chunk offset land one byte early.
---
<!-- anki-mod: 1796868264 -->
<!-- anki-hash: 54ae5d148f -->
<!-- anki-id: 1796868264126 -->
<!-- status: approved -->
Q: [Ch00 / Binary Headers] How do you sanity-check a WAV header using only its own fields?  
A: Byte rate should equal sample rate × channels × bits-per-sample / 8.  
Extra: If the arithmetic fails, you probably have the wrong byte order, wrong offset, or a malformed or tampered header.
---
<!-- anki-mod: 1796868264 -->
<!-- anki-hash: a25cf3ddcc -->
<!-- anki-id: 1796868264273 -->
<!-- status: approved -->
Q: [Ch00 / Binary Headers] Your predicted header field offset is wrong. What is the escalation rule?  
A: Wrong once: recheck the byte order. Wrong twice: stop and re-triage.  
Extra: A second miss usually means the format assumption is wrong, not the arithmetic.
---
<!-- anki-mod: 1796868264 -->
<!-- anki-hash: 7c22fc9d6e -->
<!-- anki-id: 1796868264399 -->
<!-- status: approved -->
Q: [Ch00 / Binary Headers] Why write your offset predictions before running the header walker?  
A: Running the walker first removes your only feedback signal, because you can no longer tell whether you understood the format or just read the answer.  
Extra: The prediction/outcome gap is what makes this a learning exercise.
---
<!-- anki-mod: 1796868264 -->
<!-- anki-hash: 19aa0f7c8c -->
<!-- anki-id: 1796868264562 -->
<!-- status: approved -->
Q: [Ch00 / Entropy] What is the expected count of each byte value in a flat (uniform) file of n bytes, and what do you compare it to?  
A: n/256 per value, compared against your observed tally for that value.  
Extra: For a 4096-byte flat file that is 16 per value. Lopsided observed counts signal redundancy.
---
<!-- anki-mod: 1796868264 -->
<!-- anki-hash: 38ea6280c5 -->
<!-- anki-id: 1796868264700 -->
<!-- status: approved -->
Q: [Ch00 / Entropy] Why does compressed data look like random data under a byte-frequency histogram?  
A: Compression removes redundancy, which flattens the byte counts and pushes entropy toward 8 bits per byte.  
Extra: Entropy measures how lopsided the counts are, not whether the file is meaningful.
---
<!-- anki-mod: 1796868264 -->
<!-- anki-hash: b9337b43be -->
<!-- anki-id: 1796868264888 -->
<!-- status: approved -->
Q: [Ch00 / Entropy] A slice scores entropy 7.99. Can you call it encrypted?  
A: No. High entropy cannot separate compressed from encrypted (or random) data.  
Extra: Other evidence is needed, such as headers, structure, or a known format. Do not call "encrypted" from this number alone.
---
<!-- anki-mod: 1796868265 -->
<!-- anki-hash: af0d04aaac -->
<!-- anki-id: 1796868265031 -->
<!-- status: approved -->
Q: [Ch00 / Entropy] Why must you report entropy for a specific slice rather than for "the file"?  
A: Entropy belongs to the bytes you measured, and a file can mix structured and compressed regions.  
Extra: A PNG sample ranged from about 7.3 to about 8 (observed 7.3285 and 7.9971). Those are observations from one Ubuntu 24.04.5 sandbox, not universal constants.
---
<!-- anki-mod: 1796868265 -->
<!-- anki-hash: 35bb702587 -->
<!-- anki-id: 1796868265177 -->
<!-- status: approved -->
Q: [Ch00 / Entropy] Why can a small sample never reach entropy 8, even if its bytes are random?  
A: Entropy is capped at log2(m) for m bytes, so small samples sag below 8.  
Extra: For example, 16 bytes cap at 4 bits per byte. This is why the working threshold applies only to slices of at least 4 KiB.
---
<!-- anki-mod: 1796868265 -->
<!-- anki-hash: de7044dd63 -->
<!-- anki-id: 1796868265330 -->
<!-- status: approved -->
Q: [Ch00 / Entropy] State the working entropy thresholds from this chapter and their status.  
A: On at least 4 KiB: ≥ 7.9 means compressed or random-like, ≤ 6 means structured, and in between means no call.  
Extra: These are a working convention, not a law. Re-run on your own lab and record your own numbers in your transcript.
---
<!-- anki-mod: 1796868265 -->
<!-- anki-hash: 529f0b40c9 -->
<!-- anki-id: 1796868265487 -->
<!-- status: approved -->
Q: [Ch00 / Frequency] What is the Nyquist ceiling for sample rate sr, and why does it exist?  
A: sr/2. You need at least 2 samples per wiggle to represent a frequency.  
Extra: Anything higher than the ceiling folds back to |f − sr·round(f/sr)|.
---
<!-- anki-mod: 1796868265 -->
<!-- anki-hash: d7c774f0f5 -->
<!-- anki-id: 1796868265622 -->
<!-- status: approved -->
Q: [Ch00 / Frequency] Worked: a 30 kHz tone is sampled at 44.1 kHz. What frequency appears, and why?  
A: 14.1 kHz.  
Extra: The ceiling is 22.05 kHz, so 30 kHz folds to |30000 − 44100·round(30000/44100)| = |30000 − 44100| = 14100 Hz.
---
<!-- anki-mod: 1796868265 -->
<!-- anki-hash: 572d5157ab -->
<!-- anki-id: 1796868265772 -->
<!-- status: approved -->
Q: [Ch00 / Frequency] Where is the sample rate stored in a canonical WAV header, and how is it read?  
A: At offset 24, as a little-endian 32-bit integer.  
Extra: This assumes the standard 44-byte PCM header layout. Check the chunk layout before trusting the offset in a non-canonical file.
---
<!-- anki-mod: 1796868265 -->
<!-- anki-hash: a59f9ed7e1 -->
<!-- anki-id: 1796868265945 -->
<!-- status: approved -->
Q: [Ch00 / Frequency] Contrast what increasing the FFT window size N does to frequency resolution versus time resolution.  
A: Larger N gives finer frequency resolution (bin width sr/N) and coarser time resolution (window duration N/sr).  
Extra: Example: sr = 44100 and N = 1024 gives about 43 Hz bins and about 23 ms windows.
---
<!-- anki-mod: 1796868266 -->
<!-- anki-hash: cd32d6853b -->
<!-- anki-id: 1796868266080 -->
<!-- status: approved -->
Q: [Ch00 / Frequency] Misconception check: "A spectrogram is an image stored inside the WAV file." What evidence refutes it?  
A: Changing the spectrogram settings changes the picture (`identical pixels: False`) while the WAV `sha256` stays unchanged.  
Extra: The spectrogram is computed from the samples with your settings. The file is never altered.
---
<!-- anki-mod: 1796868266 -->
<!-- anki-hash: 46ab28d70f -->
<!-- anki-id: 1796868266241 -->
<!-- status: approved -->
Q: [Ch00 / Frequency] Misconception check: does a higher sample rate mean louder or clearer audio?  
A: No. It raises the frequency ceiling and the sample count, while loudness lives in the sample values.  
Extra: A 96 kHz file can be quieter than a 44.1 kHz one.
---
<!-- anki-mod: 1796868266 -->
<!-- anki-hash: ce077f2d69 -->
<!-- anki-id: 1796868266398 -->
<!-- status: approved -->
Q: [Ch00 / Frequency] Transfer: a carrier might hide data as chosen tones or shapes, or in low bits of samples. Which lens goes with which?  
A: Chosen tones or shapes call for the spectrogram. Low-bit embedding calls for bit planes.  
Extra: The carrier decides the lens. Picking the wrong one hides a payload the other lens would show.
---
<!-- anki-mod: 1796868266 -->
<!-- anki-hash: 0bd2bdc417 -->
<!-- anki-id: 1796868266569 -->
<!-- status: approved -->
Q: [Ch00 / Frequency] Your predicted spectrogram line positions are off by more than 2× from the confirmed ones. What do you check first?  
A: Axis units (Hz vs kHz, bin index vs frequency), before re-triaging the whole hypothesis.  
Extra: A factor-of-2-or-more error usually comes from units or the sr/N conversion, not from a wrong hypothesis.
---
<!-- anki-mod: 1796868266 -->
<!-- anki-hash: e39c89e50e -->
<!-- anki-id: 1796868266730 -->
<!-- status: approved -->
Q: [Ch00 / Hypothesis Ledger] What five things must every ledger row have, and when are they written?  
A: A claim, a reason, a confirm artifact, a falsify artifact, and a timebox, all written before the run.  
Extra: Writing them afterward lets the result shape the criteria, which defeats the purpose.
---
<!-- anki-mod: 1796868266 -->
<!-- anki-hash: 157ddb3aba -->
<!-- anki-id: 1796868266928 -->
<!-- status: approved -->
Q: [Ch00 / Hypothesis Ledger] Where should a decision threshold come from, and where must it never come from?  
A: From a baseline (here 0.383 for random bytes), never from the result you just observed.  
Extra: My inference, not stated in the unit: 0.383 matches 98/256, the share of byte values that are printable ASCII or tab/LF/CR. Verify that against your own transcript before relying on it.
---
<!-- anki-mod: 1796868267 -->
<!-- anki-hash: ff51b39829 -->
<!-- anki-id: 1796868267102 -->
<!-- status: approved -->
Q: [Ch00 / Hypothesis Ledger] A tool prints letters from a bit plane. Why is "we have text" not yet a valid conclusion?  
A: The output has to be compared against the baseline threshold, because random bytes also yield letters by chance.  
Extra: A claim of text needs a measured rate that clearly exceeds the random-byte baseline.
---
<!-- anki-mod: 1796868267 -->
<!-- anki-hash: 6cfdd3eeea -->
<!-- anki-id: 1796868267309 -->
<!-- status: approved -->
Q: [Ch00 / Hypothesis Ledger] Contrast eight ledger rows without falsifiers against three rows with them.  
A: Three rows with falsifiers teach more, because each outcome rules something in or out.  
Extra: "More tools" is not "more thorough" if no result can say a hypothesis is wrong.
---
<!-- anki-mod: 1796868267 -->
<!-- anki-hash: 889dfba70b -->
<!-- anki-id: 1796868267501 -->
<!-- status: approved -->
Q: [Ch00 / Hypothesis Ledger] H2 and H3 failed to parse a bit plane and H4 succeeded on the same plane. What does that teach?  
A: One failed parse is not proof the payload is absent. The packing or parsing hypothesis may be wrong while the plane is fine.  
Extra: Fail a parser hypothesis, not the plane, until the falsify artifact says the payload itself is excluded.
---
<!-- anki-mod: 1796868267 -->
<!-- anki-hash: cc343dfb2c -->
<!-- anki-id: 1796868267676 -->
<!-- status: approved -->
Q: [Ch00 / Hypothesis Ledger] When must you stop and re-triage instead of running another tool?  
A: When two rows have no falsifier, or when a timebox is spent.  
Extra: Output in the unresolved band calls for a sharper row, not a rounder number.
