---
deck: Tech::CA-CTF::ctf_02_cryptography
tags: [weave, ch01]
status: draft
---

<!-- anki-mod: 1796868212 -->
<!-- anki-hash: 3d3f8b1b86 -->
<!-- anki-id: 1796868212854 -->
<!-- status: approved -->
Q: [Ch01 / Encoding vs Encryption] What single question separates encoding from encryption when you meet an unreadable artifact?  
A: Does reversing it require a secret key?  
Extra: Encoding's recipe is public, so anyone can reverse it. Encryption needs a key to reach readable data.
---
<!-- anki-mod: 1796868213 -->
<!-- anki-hash: 23eb841c2d -->
<!-- anki-id: 1796868213009 -->
<!-- status: approved -->
Q: [Ch01 / Encoding] Why can anyone reverse a base64 string without a secret?  
A: Its alphabet is public, so there is nothing secret to hold back.  
Extra: Public alphabet → no secret → reversible by anyone.
---
<!-- anki-mod: 1796868213 -->
<!-- anki-hash: 0281d25c55 -->
<!-- anki-id: 1796868213152 -->
<!-- status: approved -->
Q: [Ch01 / Refuted Misconception] A blob looks like gibberish. Why doesn't that show it is encrypted?  
A: Gibberish-looking output can come from a public encoding. Decoding the base64 in Cryptopals S1C1 gives an English sentence with no key.  
Extra: Appearance doesn't tell you whether a key is needed. Test by reversing with public recipes first.
---
<!-- anki-mod: 1796868213 -->
<!-- anki-hash: abd87db1ac -->
<!-- anki-id: 1796868213371 -->
<!-- status: approved -->
Q: [Ch01 / Hash] Why is there no way to "reverse" a hash or digest?  
A: Fixed-size output means information was discarded, so there is nothing to invert.  
Extra: To check a candidate input, re-hash it and compare.
---
<!-- anki-mod: 1796868213 -->
<!-- anki-hash: b42e2756fd -->
<!-- anki-id: 1796868213560 -->
<!-- status: approved -->
Q: [Ch01 / Hash vs Signature] A hash and an authenticity tag/signature both give a short value. What does only the tag give you?  
A: Authenticity. Only a key holder can produce a valid value.  
Extra: Anyone can re-hash and compare, but a tag requires a key to produce, which blocks forgery.
---
<!-- anki-mod: 1796868213 -->
<!-- anki-hash: cde900e788 -->
<!-- anki-id: 1796868213735 -->
<!-- status: approved -->
Q: [Ch01 / Classification] Why is XOR-with-a-key classed as encryption rather than encoding?  
A: Without the key the bytes stay unreadable, so a key is required to reach readable data.  
Extra: Applying the same XOR key again restores the original.
---
<!-- anki-mod: 1796868213 -->
<!-- anki-hash: aa7331cf9a -->
<!-- anki-id: 1796868213923 -->
<!-- status: approved -->
Q: [Ch01 / Procedure] Why does the triage procedure decode first, before classifying?  
A: Decoding is cheap and needs no secret, so it strips public layers before you classify what remains.  
Extra: After decoding, classify by what is needed to reverse or verify the remainder.
---
<!-- anki-mod: 1796868214 -->
<!-- anki-hash: 2521e50f9b -->
<!-- anki-id: 1796868214107 -->
<!-- status: approved -->
Q: [Ch01 / Procedure] What status does your classification of an artifact have until a test confirms it?  
A: Hypothesis.  
Extra: Labeling it a hypothesis keeps you from building on an unconfirmed classification.
---
<!-- anki-mod: 1796868214 -->
<!-- anki-hash: 9d12a5da91 -->
<!-- anki-id: 1796868214302 -->
<!-- status: approved -->
Q: [Ch01 / Stop Rule] You are mid-triage and notice you are trying to "reverse" a fixed-size value. What do you do?  
A: Stop and re-triage, treating it as a hash/digest hypothesis.  
Extra: A fixed-size value has no inverse, so more effort at reversing it can't succeed.
---
<!-- anki-mod: 1796868214 -->
<!-- anki-hash: af26a1e48c -->
<!-- anki-id: 1796868214485 -->
<!-- status: approved -->
Q: [Ch01 / Stop Rule] [Inference] After how many decode layers with nothing readable do you stop and re-triage?  
A: [Inference] After 3 layers.  
Extra: This is a starting threshold, not a verified constant. Replace it with your own logged averages.
---
<!-- anki-mod: 1796868214 -->
<!-- anki-hash: 0677ac0fdb -->
<!-- anki-id: 1796868214703 -->
<!-- status: approved -->
Q: [Ch01 / Measuring Ciphertext] What must you do to the artifact before taking any measurement, and what error does skipping it cause?  
A: Decode it to bytes first. Skipping it means measuring hex characters instead of bytes.  
Extra: Lengths and counts taken on hex text describe the text, not the ciphertext bytes.
---
<!-- anki-mod: 1796868214 -->
<!-- anki-hash: bdff90582b -->
<!-- anki-id: 1796868214941 -->
<!-- status: approved -->
Q: [Ch01 / Measuring Ciphertext · Transfer] A hex string has 64 characters. What length do you report, and can you call it AES output?  
A: 32 bytes (after decoding). No, a round length is not evidence of AES.  
Extra: Divisibility by the block size is necessary for raw block output, not sufficient.
---
<!-- anki-mod: 1796868215 -->
<!-- anki-hash: 05e248374d -->
<!-- anki-id: 1796868215148 -->
<!-- status: approved -->
Q: [Ch01 / Measuring Ciphertext] A ciphertext's byte length is divisible by the block size. What does that establish about raw block output?  
A: It is a necessary condition, so it keeps the hypothesis alive without confirming it.  
Extra: Other things can have such a length, so it can't be sufficient.
---
<!-- anki-mod: 1796868215 -->
<!-- anki-hash: 9af767624d -->
<!-- anki-id: 1796868215341 -->
<!-- status: approved -->
Q: [Ch01 / Measuring Ciphertext] Why is a repeated aligned 16-byte chunk strong evidence?  
A: Under random output, the chance of that repeat is 2^-128.  
Extra: Chance is an unlikely explanation, which leaves a structural cause as the better one.
---
<!-- anki-mod: 1796868215 -->
<!-- anki-hash: cb99393f68 -->
<!-- anki-id: 1796868215511 -->
<!-- status: approved -->
Q: [Ch01 / Measuring Ciphertext · Contrast] Why is "no repeats, so not ECB" an invalid inference?  
A: Zero repeats says nothing in a short sample.  
Extra: A repeat is strong evidence when present. Its absence in a short sample is not strong evidence either way.
---
<!-- anki-mod: 1796868215 -->
<!-- anki-hash: 5eafc98fcc -->
<!-- anki-id: 1796868215696 -->
<!-- status: approved -->
Q: [Ch01 / Measuring Ciphertext] Repeats show up at 8-byte granularity, but 16-byte chunks also repeat. Why is "block size 8" the wrong conclusion?  
A: Identical 16-byte chunks necessarily contain identical 8-byte halves, so the 8-byte repeat is implied by the 16-byte one.  
Extra: Check the larger size too before naming the block size.
---
<!-- anki-mod: 1796868215 -->
<!-- anki-hash: e44be7698b -->
<!-- anki-id: 1796868215851 -->
<!-- status: approved -->
Q: [Ch01 / Measuring Ciphertext] Why must you compute binom(n,2)/256 before running pairs.py?  
A: It gives the random expectation to judge the result against, so you can't rationalize the output after seeing it.  
Extra: A profile only counts as skewed relative to its random expectation.
---
<!-- anki-mod: 1796868216 -->
<!-- anki-hash: 0bfd6e1fe1 -->
<!-- anki-id: 1796868216042 -->
<!-- status: approved -->
Q: [Ch01 / Measuring Ciphertext] A byte profile looks skewed. What do you check before reading anything into it?  
A: Whether repeated chunks caused the skew.  
Extra: Repeats can produce the skew themselves, so reading the profile first can double-count that evidence.
---
<!-- anki-mod: 1796868216 -->
<!-- anki-hash: 5029068d1d -->
<!-- anki-id: 1796868216249 -->
<!-- status: approved -->
Q: [Ch01 / Measuring Ciphertext] After all three measurements, what do you write down for each before concluding?  
A: A row marked supports, rules out, or undecided.  
Extra: Reading all three first and recording a verdict per row stops one striking measurement from dominating.
---
<!-- anki-mod: 1796868216 -->
<!-- anki-hash: 6053f8a62d -->
<!-- anki-id: 1796868216453 -->
<!-- status: approved -->
Q: [Ch01 / Reading Source] What is the first pass over challenge source code, and what comes after it?  
A: A grep pass for randomness, file reads, input, print, and library calls. Then fill the ledger.  
Extra: Grep surfaces where secrets come from and where output leaves, which are the ledger's raw material.
---
<!-- anki-mod: 1796868216 -->
<!-- anki-hash: 626e70dafa -->
<!-- anki-id: 1796868216692 -->
<!-- status: approved -->
Q: [Ch01 / Reading Source] Complete the template: "I choose ___; the server mixes it with hidden ___; I see ___." What do you do if you can't fill all three blanks?  
A: Attacker-controlled input; a hidden value; the leaked output. If a blank stays empty, re-triage.  
Extra: An empty blank means the picture of the attack path is incomplete.
---
<!-- anki-mod: 1796868216 -->
<!-- anki-hash: 71df87b463 -->
<!-- anki-id: 1796868216904 -->
<!-- status: approved -->
Q: [Ch01 / Reading Source · Contrast] How do you decide whether a value is public or hidden?  
A: By visibility, meaning whether the attacker can see it, not by how important it is.  
Extra: An important value that gets printed is public, and a trivial one that never leaves the server is hidden.
---
<!-- anki-mod: 1796868217 -->
<!-- anki-hash: 4431c6e37e -->
<!-- anki-id: 1796868217086 -->
<!-- status: approved -->
Q: [Ch01 / Reading Source · Transfer] The server derives a key from a secret and never prints it. Is the derived key public or hidden?  
A: Hidden.  
Extra: A value derived from a secret stays hidden unless something prints it.
---
<!-- anki-mod: 1796868217 -->
<!-- anki-hash: 6a5f669421 -->
<!-- anki-id: 1796868217271 -->
<!-- status: approved -->
Q: [Ch01 / Reading Source] Why do ciphertext lengths and reply messages get their own ledger rows?  
A: They are outputs the attacker sees, so they count as visible values.  
Extra: Visibility decides the ledger column, and lengths and messages are visible.
---
<!-- anki-mod: 1796868217 -->
<!-- anki-hash: 06e2453a39 -->
<!-- anki-id: 1796868217403 -->
<!-- status: approved -->
Q: [Ch01 / Reading Source · Boundary] The ledger's attacker-controlled or leak column is empty. What may that mean, and what can still leak?  
A: There may be no live oracle. A pure file artifact can still leak through its own contents and size.  
Extra: An empty column doesn't mean the artifact has nothing to learn from.
---
<!-- anki-mod: 1796868217 -->
<!-- anki-hash: a2ae8b7547 -->
<!-- anki-id: 1796868217562 -->
<!-- status: approved -->
Q: [Ch01 / Reading Source] Why trust the code over a banner like "uses Diffie–Hellman"?  
A: A banner is a claim, while the code shows what the program actually does.  
Extra: Believing the banner is a named error trap.
---
<!-- anki-mod: 1796868217 -->
<!-- anki-hash: e1c12788f3 -->
<!-- anki-id: 1796868217711 -->
<!-- status: approved -->
Q: [Ch01 / Reading Source] A library call looks suspicious. What is your first move, and where does your attention go next?  
A: Run a published test vector, then examine the call's arguments.  
Extra: If the library passes its test vector, look at what feeds it before debugging it.
---
<!-- anki-mod: 1796868218 -->
<!-- anki-hash: 09b29cc61f -->
<!-- anki-id: 1796868218450 -->
<!-- status: approved -->
Q: [Ch01 / Reading Source] Why shouldn't you treat a local run driven by placeholder values as the real data?  
A: The placeholders aren't the real values the challenge uses.  
Extra: Conclusions about secrets or lengths drawn from placeholder runs may not hold for the real challenge.
---
<!-- anki-mod: 1796868218 -->
<!-- anki-hash: 870e770eb9 -->
<!-- anki-id: 1796868218661 -->
<!-- status: approved -->
Q: [Ch01 / Triage Card] What is the difference between a primitive and a misuse class, and how do they form a hypothesis?  
A: The primitive is the nameable building block, and the misuse class is how this challenge breaks it. The hypothesis is the pair (primitive, misuse class).  
Extra: Naming only the primitive tells you what it is, not what to try.
---
<!-- anki-mod: 1796868218 -->
<!-- anki-hash: a62cd56dc8 -->
<!-- anki-id: 1796868218853 -->
<!-- status: approved -->
Q: [Ch01 / Triage Card · Transfer] Why can the same primitive lead to different first moves?  
A: Different misuse classes call for different tests. XOR gave three first moves (S1C2, A, B) and AES gave two (S1C7, S1C8).  
Extra: The first move follows from the pair, not from the primitive alone.
---
<!-- anki-mod: 1796868219 -->
<!-- anki-hash: f59a6f375d -->
<!-- anki-id: 1796868219088 -->
<!-- status: approved -->
Q: [Ch01 / Triage Card] Why must the kill test produce different outcomes under H1 and H2?  
A: Otherwise it can't discriminate between them and so can't kill either.  
Extra: Inventory and measures yield the pair, and the pair yields a test whose outcome differs by hypothesis.
---
<!-- anki-mod: 1796868219 -->
<!-- anki-hash: b047d37f74 -->
<!-- anki-id: 1796868219364 -->
<!-- status: approved -->
Q: [Ch01 / Triage Card] The kill test comes back contradicting your hypothesis. What do you do first?  
A: Rewrite the card.  
Extra: A contradicted test, or an expired timebox, sends you back to the card, not to debugging code first.
---
<!-- anki-mod: 1796868220 -->
<!-- anki-hash: 58a1364ea8 -->
<!-- anki-id: 1796868220059 -->
<!-- status: approved -->
Q: [Ch01 / Triage Card · Boundary] A one-guess kill test fails. What has it killed, and what has it not?  
A: It killed that guess but not every variant of the hypothesis.  
Extra: Airtight elimination needs a systematic check (next unit).
---
<!-- anki-mod: 1796868220 -->
<!-- anki-hash: cf3313b7a8 -->
<!-- anki-id: 1796868220381 -->
<!-- status: approved -->
Q: [Ch01 / Triage Card · Boundary] Your result doesn't match the flag format. Is that an error signal?  
A: No.  
Extra: It may be an intermediate result, or the archive may have no flag format.
---
<!-- anki-mod: 1796868220 -->
<!-- anki-hash: 545b43e413 -->
<!-- anki-id: 1796868220525 -->
<!-- status: approved -->
Q: [Ch01 / Triage Card · Boundary] Statistics from short ciphertexts are noisy. How should you report a result, given that 34 bytes gave a strong signal and 74 bytes a weaker one?  
A: Quote the chance bound, not just "looks skewed".  
Extra: The chance bound lets you compare signals across samples of different lengths.
---
<!-- anki-mod: 1796868220 -->
<!-- anki-hash: a60365808f -->
<!-- anki-id: 1796868220663 -->
<!-- status: approved -->
Q: [Ch01 / Triage Card] [Inference] What is the status of the 10-minute-per-artifact timebox, and what should replace it over time?  
A: [Inference] It is a starting value, to be replaced by your own logged averages.  
Extra: All timeboxes in this chapter are starting values, not verified constants.
