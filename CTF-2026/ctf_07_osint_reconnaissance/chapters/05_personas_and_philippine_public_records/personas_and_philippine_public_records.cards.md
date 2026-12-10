---
deck: Tech::CA-CTF::ctf_07_osint_reconnaissance
tags: [weave, ch05]
status: draft
---

<!-- anki-mod: 1796868433 -->
<!-- anki-hash: 6a8c4a32cf -->
<!-- anki-id: 1796868433949 -->
<!-- status: approved -->
[Ch05 / Handle pivoting] Why does a "found" result from a username-enumeration tool not count as identity evidence?

A: It only reports that an account exists under that string, not whose account it is.  
Extra: Existence of a record is a lead; ownership needs a discriminating attribute checked against the rival.
---
<!-- anki-mod: 1796868434 -->
<!-- anki-hash: f960c29267 -->
<!-- anki-id: 1796868434078 -->
<!-- status: approved -->
[Ch05 / Handle pivoting] You find a handle in an artifact. What do you do first, before opening any candidate accounts?

A: Name the selector (the handle), then generate pivot variants with a script.  
Extra: Scripting variants keeps the search systematic and reproducible instead of ad hoc clicking.
---
<!-- anki-mod: 1796868434 -->
<!-- anki-hash: e9e1e3fd73 -->
<!-- anki-id: 1796868434237 -->
<!-- status: approved -->
[Ch05 / Handle pivoting] Why must you write the discriminating attribute and its overturn condition before opening candidate profiles?

A: Choosing it after seeing candidates lets you fit the test to the answer you already prefer.  
Extra: A pre-stated overturn condition makes the check falsifiable rather than confirmation-driven.
---
<!-- anki-mod: 1796868434 -->
<!-- anki-hash: 3d6efb8fc6 -->
<!-- anki-id: 1796868434374 -->
<!-- status: approved -->
[Ch05 / Handle pivoting] What makes a hit "diagnostic" rather than merely consistent with your hypothesis?

A: The rival hypothesis would fail the same check.  
Extra: If both hypotheses predict the hit equally, it carries no weight in separating them.
---
<!-- anki-mod: 1796868434 -->
<!-- anki-hash: 749458e51f -->
<!-- anki-id: 1796868434559 -->
<!-- status: approved -->
[Ch05 / Handle pivoting] Contrast: how is a handle-only link graded versus a link resting on weak or movable attributes?

A: Handle-only is Inference at most; a link built on weak or movable attributes stays Unverified.  
Extra: Neither reaches Verified because neither includes a diagnostic attribute the rival would fail.
---
<!-- anki-mod: 1796868434 -->
<!-- anki-hash: b256ed13b6 -->
<!-- anki-id: 1796868434745 -->
<!-- status: approved -->
[Ch05 / Handle pivoting] In the OhSINT case, a profile said the person was in New York while other evidence pointed elsewhere. Why is rejecting the link on that basis a trap?

A: Location is a movable attribute; people travel, so a mismatch does not overturn the link.  
Extra: Reject on immovable or contradicting attributes, not on ones that can legitimately change over time.
---
<!-- anki-mod: 1796868435 -->
<!-- anki-hash: 5089f88a52 -->
<!-- anki-id: 1796868435043 -->
<!-- status: approved -->
[Ch05 / Handle pivoting] During a pivot, you find a phone number tied to the persona. What is the correct action?

A: Stop: using it (login, contact, lookup that requires interaction) is outside passive scope.  
Extra: The course scope is passive collection; anything needing login or contact crosses into active engagement.
---
<!-- anki-mod: 1796868435 -->
<!-- anki-hash: 0edc88649d -->
<!-- anki-id: 1796868435177 -->
<!-- status: approved -->
[Ch05 / Handle pivoting] Transfer: you are tempted to link a real person's accounts across platforms to practice pivoting. Why is that out of bounds?

A: Linking accounts of real, non-consenting people breaches RA 10173 and the course scope.  
Extra: Practice on consenting or fictional personas instead.
---
<!-- anki-mod: 1796868435 -->
<!-- anki-hash: e7beb49ecd -->
<!-- anki-id: 1796868435327 -->
<!-- status: approved -->
[Ch05 / Public profile as evidence] Contrast: self-asserted attribute vs. one written by someone outside the person's control. Which is stronger evidence, and why?

A: The externally written one, because the subject cannot freely edit it to mislead.  
Extra: A self-asserted bio or location is only a claim; third-party records or tags are harder to fabricate.
---
<!-- anki-mod: 1796868435 -->
<!-- anki-hash: b7f79c6e87 -->
<!-- anki-id: 1796868435474 -->
<!-- status: approved -->
[Ch05 / Public profile as evidence] Why decode a Snowflake-style ID to get a timestamp instead of reading the time shown on the page?

A: The ID carries UTC fixed at creation; the on-page time depends on the viewer's display rule.  
Extra: Decoding avoids the viewer-dependent zone that can shift the instant by hours or a whole date.
---
<!-- anki-mod: 1796868435 -->
<!-- anki-hash: 2a20a19774 -->
<!-- anki-id: 1796868435602 -->
<!-- status: approved -->
[Ch05 / Public profile as evidence] What is the correct order for normalising a timestamp in your notes?

A: Record UTC first, then convert to PHT, showing the `+08:00` offset explicitly.  
Extra: UTC is the unambiguous anchor; the shown offset lets anyone re-derive or audit the conversion.
---
<!-- anki-mod: 1796868435 -->
<!-- anki-hash: f20f812f72 -->
<!-- anki-id: 1796868435747 -->
<!-- status: approved -->
[Ch05 / Public profile as evidence] Why can a decoded Snowflake timestamp be plausible yet wrong?

A: Each platform uses its own epoch constant; applying the wrong one yields a believable but incorrect date.  
Extra: Only a cross-check against a capture or displayed dates exposes the error.
---
<!-- anki-mod: 1796868435 -->
<!-- anki-hash: c4ee2f1a15 -->
<!-- anki-id: 1796868435869 -->
<!-- status: approved -->
[Ch05 / Public profile as evidence] An EXIF `DateTimeOriginal` has no `OffsetTimeOriginal`. How should you treat it?

A: As a local clock reading of unknown offset, not as UTC.  
Extra: Without the offset tag you cannot place the instant on the UTC axis without another source for the zone.
---
<!-- anki-mod: 1796868435 -->
<!-- anki-hash: 491cf3f34c -->
<!-- anki-id: 1796868435988 -->
<!-- status: approved -->
[Ch05 / Public profile as evidence] Boundary: when is assuming PHT = UTC+8 unsafe?

A: For historical dates, since PHT was UTC+9 with DST in some periods (e.g., observed in 1990).  
Extra: Verify the date before assuming +8 when the artifact is old.
---
<!-- anki-mod: 1796868436 -->
<!-- anki-hash: 86dcdee5b8 -->
<!-- anki-id: 1796868436110 -->
<!-- status: approved -->
[Ch05 / Public profile as evidence] A post was edited or deleted. When can you still show what it originally said?

A: Only where a capture (archive or screenshot) exists.  
Extra: The platform removal erases the content; the trail survives only in what someone captured earlier.
---
<!-- anki-mod: 1796868436 -->
<!-- anki-hash: 70fdb5cdc2 -->
<!-- anki-id: 1796868436247 -->
<!-- status: approved -->
[Ch05 / PH public records] Why start with the question rather than picking a registry first?

A: Each registry answers a specific kind of question; the question determines which one can hold the answer.  
Extra: Searching the wrong registry yields misses that mean nothing about the actual target.
---
<!-- anki-mod: 1796868436 -->
<!-- anki-hash: 2b82d10155 -->
<!-- anki-id: 1796868436371 -->
<!-- status: approved -->
[Ch05 / PH public records] Transfer: you need to know whether a Philippine corporation exists and who its registered officers are. Which registry, and why?

A: SEC, because corporations are registered there.  
Extra: Entity type picks the cabinet; a corporation is not recorded under DTI.
---
<!-- anki-mod: 1796868436 -->
<!-- anki-hash: 4b14c878f1 -->
<!-- anki-id: 1796868436498 -->
<!-- status: approved -->
[Ch05 / PH public records] Contrast: where do you check a sole proprietor's trade name vs. a corporation's registration?

A: Sole proprietor trade name → DTI; corporation → SEC.  
Extra: The two bodies register different entity types, so a miss in one does not imply nonexistence.
---
<!-- anki-mod: 1796868436 -->
<!-- anki-hash: 7489ac242f -->
<!-- anki-id: 1796868436623 -->
<!-- status: approved -->
[Ch05 / PH public records] Which source answers "did a government agency buy this?" and which answers "how did the Supreme Court rule?"

A: Purchases → PhilGEPS; rulings → SC E-Library.  
Extra: Matching record type to its registry keeps you from searching a cabinet that never held the answer.
---
<!-- anki-mod: 1796868436 -->
<!-- anki-hash: 52aea6157d -->
<!-- anki-id: 1796868436756 -->
<!-- status: approved -->
[Ch05 / PH public records] What does a registry hit tell you, and what does a miss tell you?

A: A hit means a record exists under that string at that time; a miss means only that this search found nothing.  
Extra: Neither is proof of identity or of absence, since the string, spelling, or timing may differ.
---
<!-- anki-mod: 1796868436 -->
<!-- anki-hash: 4144cb13a1 -->
<!-- anki-id: 1796868436883 -->
<!-- status: approved -->
[Ch05 / PH public records] Why pivot on a registration number rather than a name when moving between records?

A: Names collide and vary in spelling; a number identifies one record.  
Extra: This is the registry-side analogue of the handle collision problem.
---
<!-- anki-mod: 1796868437 -->
<!-- anki-hash: 4775d2707c -->
<!-- anki-id: 1796868437010 -->
<!-- status: approved -->
[Ch05 / PH public records] Why is a copy of a government record (e.g., a PDF on a third-party site) only a lead?

A: It is not the registry itself and may be altered, outdated, or incomplete.  
Extra: Confirm against the authoritative registry or record custodian before relying on it.
---
<!-- anki-mod: 1796868437 -->
<!-- anki-hash: f593236dc1 -->
<!-- anki-id: 1796868437147 -->
<!-- status: approved -->
[Ch05 / PH public records] Why write down what you saw and when when using a registry?

A: Access terms, fees, and system contents change, so the observation is only valid as of that moment.  
Extra: A dated note makes your finding reproducible and defensible later.
---
<!-- anki-mod: 1796868437 -->
<!-- anki-hash: 08f2183bdc -->
<!-- anki-id: 1796868437271 -->
<!-- status: approved -->
[Ch05 / PH public records] Practice scenario: a registry record names a real private individual. How do you handle it in this course?

A: Treat it as out of scope unless the individual is a fictional or consenting persona.  
Extra: Public availability of a record does not override RA 10173 or the course's scope limits.
---
<!-- anki-mod: 1796868437 -->
<!-- anki-hash: 2b8f9146cd -->
<!-- anki-id: 1796868437386 -->
<!-- status: approved -->
[Ch05 → Ch06 bridge] You now hold two records that look like they describe one entity. What question does the next chapter raise?

A: How to tell whether they are truly the same entity or two different ones.  
Extra: It extends the handle-collision lesson from accounts to registry records: matching strings is not matching identities.
