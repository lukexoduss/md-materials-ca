---
deck: Tech::CA-CTF::ctf_07_osint_reconnaissance
tags: [weave, ch07]
status: draft
---

<!-- anki-mod: 1796868441 -->
<!-- anki-hash: d5fd90b607 -->
<!-- anki-id: 1796868441103 -->
<!-- status: approved -->
Q: [Ch07 / Writing the finding] Why write the **Answer** line first, before the rest of the report, and check it against the format rule?  
A: The format rule is easiest to violate at the last moment, and a fixed answer string can be compared to it directly.  
Extra: Causal: writing the string first exposes mismatches (e.g. `NotPetya` where the rule wants `Petya`) before you've built the report around the wrong string.
---
<!-- anki-mod: 1796868441 -->
<!-- anki-hash: 85965ba70a -->
<!-- anki-id: 1796868441248 -->
<!-- status: approved -->
Q: [Ch07 / Writing the finding] Why is the bare answer string never enough as a submission record?  
A: It hides the sources, the confidence and the overturn condition, which are exactly what a reader must audit.  
Extra: A reader can't tell a lucky guess from a well-supported finding by looking at the string.
---
<!-- anki-mod: 1796868441 -->
<!-- anki-hash: 31b3262896 -->
<!-- anki-id: 1796868441378 -->
<!-- status: approved -->
Q: [Ch07 / Writing the finding] Contrast: what does the *finding* confidence line measure versus the *answer-string* confidence line?  
A: Finding confidence is how well-supported the claim about the world is. Answer-string confidence is how likely the exact formatted string matches what the scorer accepts.  
Extra: Boundary: a true finding can still produce a rejected string, so one confidence line would blur two different risks.
---
<!-- anki-mod: 1796868441 -->
<!-- anki-hash: afe8d794cf -->
<!-- anki-id: 1796868441525 -->
<!-- status: approved -->
Q: [Ch07 / Writing the finding] An abuse report links to a vendor blog that states the fact. Do these count as two sources?  
A: No. The abuse report is a pointer, so the vendor blog is the only origin and counts as one source.  
Extra: Causal: a second source must carry independent evidence, not repeat or link to the first.
---
<!-- anki-mod: 1796868441 -->
<!-- anki-hash: ed860798ec -->
<!-- anki-id: 1796868441693 -->
<!-- status: approved -->
Q: [Ch07 / Writing the finding] Transfer: two blog posts both paraphrase the same vendor advisory. How many independent sources do you have, and what do you do next?  
A: One, the advisory. Trace both posts to that origin, then look for a different origin for slot two.  
Extra: Agreement between derivatives shows popularity of the claim, not corroboration of it.
---
<!-- anki-mod: 1796868441 -->
<!-- anki-hash: 3791ddd79b -->
<!-- anki-id: 1796868441822 -->
<!-- status: approved -->
Q: [Ch07 / Writing the finding] Slot two of the report is empty after your search. What do you write, and what happens to confidence?  
A: Write "none independent found" and cap the confidence.  
Extra: Boundary: an honest empty slot is auditable, while a padded slot misstates the evidence.
---
<!-- anki-mod: 1796868441 -->
<!-- anki-hash: 9f77bed007 -->
<!-- anki-id: 1796868441955 -->
<!-- status: approved -->
Q: [Ch07 / Writing the finding] Why is a report organised by what the reader must audit rather than by the order you did the work?  
A: A reader needs to verify the claim, and a search-order narrative buries the claim and its support.  
Extra: The skeleton (answer, two sources, confidence, overturn) maps to the questions an auditor asks.
---
<!-- anki-mod: 1796868442 -->
<!-- anki-hash: 037834f0e9 -->
<!-- anki-id: 1796868442120 -->
<!-- status: approved -->
Q: [Ch07 / Writing the finding] A public writeup gives a flag that differs from the challenge text's wording. Which do you trust, and why?  
A: The challenge text. It defines what is asked, and a writeup may answer a different version or format.  
Extra: Error trap: trusting a writeup's flag over the question is the same failure as copying an answer without checking it against the question.
---
<!-- anki-mod: 1796868442 -->
<!-- anki-hash: 31404eb4f6 -->
<!-- anki-id: 1796868442248 -->
<!-- status: approved -->
Q: [Ch07 / Writing the finding] Why does the ledger travel with the report as plain Markdown plus a digest of the file?  
A: Plain Markdown is readable anywhere, and the digest lets a reader verify the ledger wasn't changed after the report was written.  
Extra: Causal: an auditable chain needs both legibility and tamper evidence.
---
<!-- anki-mod: 1796868442 -->
<!-- anki-hash: 65d85b11c9 -->
<!-- anki-id: 1796868442365 -->
<!-- status: approved -->
Q: [Ch07 / Writing the finding] What is wrong with including a target's personal details that the question did not need?  
A: It adds privacy harm with no gain in answer quality, so collect and report only what the question requires.  
Extra: Boundary: relevance to the question, not availability, decides whether a detail belongs in the report.
---
<!-- anki-mod: 1796868442 -->
<!-- anki-hash: 7cb1e73799 -->
<!-- anki-id: 1796868442490 -->
<!-- status: approved -->
Q: [Ch07 / Timed run] Your timebox is spent and the last stretch produced no new elimination. What do you do?  
A: Change method rather than repeat the same calls.  
Extra: Causal: a call that has already yielded nothing is unlikely to yield more, so the budget trigger forces re-triage.
---
<!-- anki-mod: 1796868442 -->
<!-- anki-hash: aec8c5d24a -->
<!-- anki-id: 1796868442618 -->
<!-- status: approved -->
Q: [Ch07 / Timed run] Checking the provided file gives nothing that bears on the question. Where do you go next?  
A: To the visible features of the artifact (what can be seen in it that the question could depend on).  
Extra: The question picks the tools, so an uninformative file check redirects the search rather than ending it.
---
<!-- anki-mod: 1796868442 -->
<!-- anki-hash: ffb3b0077e -->
<!-- anki-id: 1796868442747 -->
<!-- status: approved -->
Q: [Ch07 / Timed run] Contrast: "I always start with these three tools" vs "the question chooses the tools." Which is the sound habit, and why?  
A: The question chooses the tools. A fixed toolkit answers what the toolkit is good at, not what was asked.  
Extra: Fixed starting sets cost budget on checks that cannot bear on the question.
---
<!-- anki-mod: 1796868442 -->
<!-- anki-hash: b4b7eb5672 -->
<!-- anki-id: 1796868442865 -->
<!-- status: approved -->
Q: [Ch07 / Timed run] Two sources give different numbers for the same bridge. What do you check first?  
A: What each source measured (e.g. main span versus total length or a different definition).  
Extra: Boundary: matching numbers can still be different quantities, and mismatching numbers can still both be right.
---
<!-- anki-mod: 1796868442 -->
<!-- anki-hash: d971454379 -->
<!-- anki-id: 1796868442984 -->
<!-- status: approved -->
Q: [Ch07 / Timed run] Transfer: "The number matches, so it must be the same thing." Name the check this skips.  
A: Confirm both numbers describe the same quantity, object and date before treating them as corroboration.  
Extra: A coincidental match between different measures would count as false agreement.
---
<!-- anki-mod: 1796868443 -->
<!-- anki-hash: c01429ed7a -->
<!-- anki-id: 1796868443143 -->
<!-- status: approved -->
Q: [Ch07 / Timed run] The scorer accepts your flag. Why record the accepted flag and the best-supported fact separately?  
A: Acceptance shows only what the scorer takes, not that your reasoning was sound or that the fact is right.  
Extra: Causal: a coarse or wrong-but-accepted answer would otherwise be filed as a verified finding.
---
<!-- anki-mod: 1796868443 -->
<!-- anki-hash: 03cf6bf909 -->
<!-- anki-id: 1796868443294 -->
<!-- status: approved -->
Q: [Ch07 / Timed run] You drop a hypothesis because time ran out, with no evidence against it. How do you log it?  
A: As "parked" with the evidence gathered so far, not "disproved".  
Extra: Boundary: "disproved" claims evidence against the hypothesis, and writing it without that evidence misleads whoever re-triages later.
---
<!-- anki-mod: 1796868443 -->
<!-- anki-hash: 3025ec895a -->
<!-- anki-id: 1796868443417 -->
<!-- status: approved -->
Q: [Ch07 / Timed run] The collection deadline arrives with one source and one unverified claim. What goes in the report?  
A: Report the gap explicitly and cap confidence rather than fill it with a second link.  
Extra: "Time is nearly up, so one source is enough" mistakes speed for sufficiency, and the report must show what is missing.
---
<!-- anki-mod: 1796868443 -->
<!-- anki-hash: 8918c643d1 -->
<!-- anki-id: 1796868443563 -->
<!-- status: approved -->
Q: [Ch07 / Unaided run] What does a Certificate Transparency entry prove, and what can it not prove?  
A: It proves a certificate was issued, so it can name hosts. It cannot prove what content a host served.  
Extra: Causal: CT logs record issuance events, not site behaviour.
---
<!-- anki-mod: 1796868443 -->
<!-- anki-hash: 4034f5a290 -->
<!-- anki-id: 1796868443699 -->
<!-- status: approved -->
Q: [Ch07 / Unaided run] Why does a single archive capture cap confidence at moderate even when the answer looks right?  
A: A capture proves existence at one time, so it is a single path and nothing independent backs it.  
Extra: Boundary: confidence reflects the evidence structure, not how plausible the answer looks.
---
<!-- anki-mod: 1796868443 -->
<!-- anki-hash: d220c91dad -->
<!-- anki-id: 1796868443847 -->
<!-- status: approved -->
Q: [Ch07 / Unaided run] You got the right answer but skipped a check you'd planned. How does the audit row classify this?  
A: As a risky process, not a sound one.  
Extra: Causal: a correct answer with a skipped check shows luck could have produced it, so the skipped check goes in the audit row.
---
<!-- anki-mod: 1796868443 -->
<!-- anki-hash: 0ed8dc68b2 -->
<!-- anki-id: 1796868443964 -->
<!-- status: approved -->
Q: [Ch07 / Unaided run] Why must tool outputs in your ledger be ones you observed yourself?  
A: Output you didn't observe can't be vouched for, so it is labelled Unverified.  
Extra: The ledger's value is that each row reflects something you actually saw.
---
<!-- anki-mod: 1796868444 -->
<!-- anki-hash: 3641a14aff -->
<!-- anki-id: 1796868444089 -->
<!-- status: approved -->
Q: [Ch07 / Unaided run] Why is collection limited to passive methods on a retired challenge's infrastructure?  
A: Its owner may have changed since the challenge ended, so touching it could hit an unrelated party.  
Extra: Boundary: a retired target's address is not a licence to probe it, so use archived and public records only.
---
<!-- anki-mod: 1796868444 -->
<!-- anki-hash: 465f6eb8bf -->
<!-- anki-id: 1796868444218 -->
<!-- status: approved -->
Q: [Ch07 / Unaided run] Why derive the method from the artifact before opening your notes?  
A: Unassisted production tests recall, while recognising a method in notes can feel like skill without being it.  
Extra: Causal: the timed run is meant to expose what you cannot yet produce unaided.
