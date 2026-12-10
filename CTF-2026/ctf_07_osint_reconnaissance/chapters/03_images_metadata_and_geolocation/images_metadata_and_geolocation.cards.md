---
deck: Tech::CA-CTF::ctf_07_osint_reconnaissance
tags: [weave, ch03]
status: draft
---

<!-- anki-mod: 1796868425 -->
<!-- anki-hash: 6f516fa96e -->
<!-- anki-id: 1796868425270 -->
<!-- status: approved -->
[Ch03 / exiftool: evidential status]  
Q: Three EXIF fields (date, device model, GPS) all agree. Why are they still Unverified?  
A: One file is one source, and every field is self-asserted by the device or editor.  
Extra: Agreement inside one file is not corroboration; you need a second, independent source.
---
<!-- anki-mod: 1796868425 -->
<!-- anki-hash: 657a8faf1b -->
<!-- anki-id: 1796868425386 -->
<!-- status: approved -->
[Ch03 / exiftool: empty output]  
Q: `exiftool` returns no EXIF on your copy. What do you log, and what do you ask next?  
A: Log "no EXIF in this copy," then ask how this copy arrived (which platform or pipeline handled it).  
Extra: Absence describes the copy in hand, not the photographer's intent.
---
<!-- anki-mod: 1796868425 -->
<!-- anki-hash: d16a17c2fc -->
<!-- anki-id: 1796868425518 -->
<!-- status: approved -->
[Ch03 / exiftool: empty-metadata trap]  
Q: Why is "no metadata means someone hid it" the wrong default reading?  
A: Default upload and messaging pipelines usually drop fields without anyone choosing to.  
Extra: Concealment is a rival hypothesis you must support, not the starting assumption.
---
<!-- anki-mod: 1796868425 -->
<!-- anki-hash: e492d63638 -->
<!-- anki-id: 1796868425637 -->
<!-- status: approved -->
[Ch03 / exiftool: survival of fields]  
Q: What actually decides whether metadata survives a copy: re-encoding, or something else?  
A: Whether the pipeline explicitly drops fields. Re-encoding alone doesn't decide it.  
Extra: So you test the copy you have instead of predicting from how it was shared.
---
<!-- anki-mod: 1796868425 -->
<!-- anki-hash: e6658913ca -->
<!-- anki-id: 1796868425758 -->
<!-- status: approved -->
[Ch03 / exiftool: hash mismatch]  
Q: Two copies of a photo have different hashes. Why is that not evidence of tampering?  
A: Re-encoding or field-stripping changes the bytes, so the hashes differ even with no malicious edit.  
Extra: A mismatch says only that the bytes differ; compare visible content to judge sameness.
---
<!-- anki-mod: 1796868425 -->
<!-- anki-hash: 006ac3f85e -->
<!-- anki-id: 1796868425890 -->
<!-- status: approved -->
[Ch03 / exiftool: timestamp]  
Q: What is an EXIF timestamp, if not "when the photo was taken"?  
A: A device clock reading or an editor's choice, i.e. a claim.  
Extra: Clocks drift, time zones get misset, and editors can write any value, so it needs an independent dated source.
---
<!-- anki-mod: 1796868426 -->
<!-- anki-hash: 8899e281b4 -->
<!-- anki-id: 1796868426021 -->
<!-- status: approved -->
[Ch03 / exiftool: workflow transfer]  
Q: A prompt gives you an image and asks when and where it was taken. What do you do before and while running `exiftool -a -G1 -s`?  
A: Hash the file and run exiftool on a copy.  
Extra: The hash fixes the evidence state, and the copy protects the only original from accidental change.
---
<!-- anki-mod: 1796868426 -->
<!-- anki-hash: 31c7d7aac7 -->
<!-- anki-id: 1796868426169 -->
<!-- status: approved -->
[Ch03 / exiftool: legal boundary]  
Q: Which exiftool fields make a private person's photo a personal-information problem under RA 10173, and what is the practical rule?  
A: GPS coordinates, serial numbers, and owner fields; practise only on fictional or consenting subjects.  
Extra: Those fields can identify or locate a real individual, so they are personal information.
---
<!-- anki-mod: 1796868426 -->
<!-- anki-hash: 3738c80ace -->
<!-- anki-id: 1796868426312 -->
<!-- status: approved -->
[Ch03 / reverse search: falsification asymmetry]  
Q: Why can one independent dated appearance falsify "taken during the event," while no result can prove origin?  
A: An earlier dated appearance is a positive fact that contradicts the claim; absence only reflects what the engines indexed.  
Extra: That is why every ledger row ends with an overturn condition.
---
<!-- anki-mod: 1796868426 -->
<!-- anki-hash: 10c7a03994 -->
<!-- anki-id: 1796868426444 -->
<!-- status: approved -->
[Ch03 / reverse search: "original" trap]  
Q: Why is writing "original" because nothing older turned up an error?  
A: Not finding an older copy shows the limits of the search index, not that none exists.  
Extra: At most, record "earliest found so far" with the engines and date searched.
---
<!-- anki-mod: 1796868426 -->
<!-- anki-hash: 727ddcbc73 -->
<!-- anki-id: 1796868426569 -->
<!-- status: approved -->
[Ch03 / reverse search: date types]  
Q: What does a search engine's crawl date establish about an image?  
A: That the image existed by then, which is an upper bound on creation, not the creation date.  
Extra: Crawl date, upload date, and in-image stamp are three different kinds of evidence; never merge them.
---
<!-- anki-mod: 1796868426 -->
<!-- anki-hash: 9b220a3969 -->
<!-- anki-id: 1796868426693 -->
<!-- status: approved -->
[Ch03 / reverse search: TinEye]  
Q: Why is TinEye's "Oldest" sort not the creation date?  
A: It is the oldest copy TinEye has crawled, and earlier uncrawled copies may exist.  
Extra: Treat it as a lead to corroborate on a second engine.
---
<!-- anki-mod: 1796868426 -->
<!-- anki-hash: 992cda4ef8 -->
<!-- anki-id: 1796868426817 -->
<!-- status: approved -->
[Ch03 / reverse search: popularity vs earliest]  
Q: Your best match is a widely shared post about the claimed event. Is that your earliest appearance?  
A: No. The best match is the most popular one, not the earliest. Sort by oldest and keep searching.  
Extra: Viral reposts crowd out the earlier appearances that would falsify the claim.
---
<!-- anki-mod: 1796868426 -->
<!-- anki-hash: a2a04f8a64 -->
<!-- anki-id: 1796868426955 -->
<!-- status: approved -->
[Ch03 / reverse search: caption ordering]  
Q: Why run at least two engines and sort by oldest before reading any caption?  
A: A caption on a matching copy repeats the claim you are testing, and different engines index different corpora.  
Extra: Reading the caption first anchors you on the claim before you have tested it.
---
<!-- anki-mod: 1796868427 -->
<!-- anki-hash: 87a4431865 -->
<!-- anki-id: 1796868427118 -->
<!-- status: approved -->
[Ch03 / reverse search: flipped image]  
Q: Why also search a mirrored version of the image?  
A: Reposts are often flipped, so an unflipped-only search misses them.  
Extra: A missed flipped repost could be exactly the earlier appearance that overturns the claim.
---
<!-- anki-mod: 1796868427 -->
<!-- anki-hash: 54c47c11b1 -->
<!-- anki-id: 1796868427244 -->
<!-- status: approved -->
[Ch03 / reverse search: fingerprint match]  
Q: A candidate has a near-identical fingerprint to your image. What must you do before calling it the same picture?  
A: Name one fixed detail that matches, or reject the candidate.  
Extra: Similar scenes, crops, and edits produce near matches, so a fingerprint score is a lead and not proof.
---
<!-- anki-mod: 1796868427 -->
<!-- anki-hash: efc8b31322 -->
<!-- anki-id: 1796868427357 -->
<!-- status: approved -->
[Ch03 / reverse search: single appearance]  
Q: You have only one dated appearance of the image. What is the strongest label you can give your conclusion?  
A: Inference.  
Extra: One appearance is one source; it needs a second independent one before being stated as fact.
---
<!-- anki-mod: 1796868427 -->
<!-- anki-hash: 45846b85d7 -->
<!-- anki-id: 1796868427484 -->
<!-- status: approved -->
[Ch03 / reverse search: privacy]  
Q: Your image shows a private person's face. What do you avoid when reverse-searching it?  
A: Uploading the uncropped face to a third-party engine.  
Extra: Doing so hands that person's identifiable image to an outside service.
---
<!-- anki-mod: 1796868427 -->
<!-- anki-hash: 8ce790175a -->
<!-- anki-id: 1796868427627 -->
<!-- status: approved -->
[Ch03 / geolocation: ledger first]  
Q: Why write the feature ledger before running any search?  
A: It records what the image shows before search results can anchor or bias you.  
Extra: Features logged first can later serve as independent confirmation of whichever candidate emerges.
---
<!-- anki-mod: 1796868427 -->
<!-- anki-hash: b5312f3827 -->
<!-- anki-id: 1796868427783 -->
<!-- status: approved -->
[Ch03 / geolocation: movable features]  
Q: Plates, car models, and graffiti appear in a photo. How do you use them?  
A: As a prior that shifts probabilities, never as a place.  
Extra: Movable features travel and change, so they can suggest a region but cannot confirm a location.
---
<!-- anki-mod: 1796868427 -->
<!-- anki-hash: e8a36cf6a6 -->
<!-- anki-id: 1796868427950 -->
<!-- status: approved -->
[Ch03 / geolocation: prior vs test]  
Q: Most plates in the photo carry one city's code. Why is that not enough to name the city?  
A: A prior is not a test. The commonest code only tells you where to look first.  
Extra: A test must be a fixed feature that could have contradicted the candidate.
---
<!-- anki-mod: 1796868428 -->
<!-- anki-hash: d9178328fb -->
<!-- anki-id: 1796868428208 -->
<!-- status: approved -->
[Ch03 / geolocation: confirmation]  
Q: Why must a match rest on at least three fixed features you did not use to find the candidate?  
A: Features used in the search are guaranteed to match, so only unused ones can test the candidate.  
Extra: Add two layers (e.g., street-level and satellite imagery) so a single source's error cannot confirm itself.
---
<!-- anki-mod: 1796868428 -->
<!-- anki-hash: c0263fcbe8 -->
<!-- anki-id: 1796868428421 -->
<!-- status: approved -->
[Ch03 / geolocation: landmark trap]  
Q: Why can one distinctive landmark mislead you?  
A: Chains and city-standard fixtures repeat across many places.  
Extra: A second layer of independent features separates the true site from its look-alikes.
---
<!-- anki-mod: 1796868428 -->
<!-- anki-hash: 0ca7e042ae -->
<!-- anki-id: 1796868428689 -->
<!-- status: approved -->
[Ch03 / geolocation: street-level imagery]  
Q: A street-level view disagrees with your photo. What do you check before rejecting the site?  
A: The capture date; then try an older frame.  
Extra: Street-level imagery shows the place on its capture date, not as it is today.
---
<!-- anki-mod: 1796868428 -->
<!-- anki-hash: a772fc53be -->
<!-- anki-id: 1796868428926 -->
<!-- status: approved -->
[Ch03 / geolocation: elimination]  
Q: What must every elimination of a candidate state, and why is "doesn't look right" not enough?  
A: A reason tied to a feature (e.g., driving side contradicts it), so the elimination can be checked.  
Extra: An unstated reason can't be reviewed or reversed if the candidate later reappears.
---
<!-- anki-mod: 1796868429 -->
<!-- anki-hash: db7babc1a6 -->
<!-- anki-id: 1796868429234 -->
<!-- status: approved -->
[Ch03 / geolocation: third-party claims]  
Q: A caption or an AI tool names the location. What label does that claim get?  
A: Inference for a caption, Speculation for an AI tool, until the imagery confirms it on two layers.  
Extra: Neither source gives you evidence you can inspect yourself.
---
<!-- anki-mod: 1796868429 -->
<!-- anki-hash: c98ea8bf5b -->
<!-- anki-id: 1796868429896 -->
<!-- status: approved -->
[Ch03 / geolocation: answer form]  
Q: The question asks for a river name, and you've found coordinates. What do you submit?  
A: The river name, in exactly the form requested.  
Extra: A correct location in the wrong form can still score as wrong.
---
<!-- anki-mod: 1796868430 -->
<!-- anki-hash: bf6d4f7708 -->
<!-- anki-id: 1796868430025 -->
<!-- status: approved -->
[Ch03 / geolocation: ethics boundary]  
Q: You've found a car plate in the photo. What are you allowed to do with it?  
A: Use it as a regional prior only; never trace it to an owner.  
Extra: You locate a scene, not a person, so plate-to-owner lookup is out of scope.
---
<!-- anki-mod: 1796868430 -->
<!-- anki-hash: 7ec8fb6589 -->
<!-- anki-id: 1796868430170 -->
<!-- status: approved -->
[Ch03 / geolocation: reproducibility]  
Q: Why record the retrieval time of every page you rely on, and hash the image?  
A: Pages and imagery change, so you need a fixed record of what you saw and when.  
Extra: A claim you can't re-verify later is weaker than one anchored to a hash and a timestamp.
---
<!-- anki-mod: 1796868430 -->
<!-- anki-hash: e4a4729471 -->
<!-- anki-id: 1796868430300 -->
<!-- status: approved -->
[Ch03 / ledger discipline: transfer]  
Q: What two things must every claim row in the ledger carry beyond the claim itself?  
A: A rival hypothesis and an overturn condition.  
Extra: These make the claim falsifiable, so you test it instead of defending it.
---
<!-- anki-mod: 1796868430 -->
<!-- anki-hash: 58c6456bdb -->
<!-- anki-id: 1796868430436 -->
<!-- status: approved -->
[Ch03 / cross-unit transfer]  
Q: A photo's EXIF says it was taken in Cebu in March 2026, but a reverse search finds the same image dated 2023. How do you rank the two claims?  
A: The independent dated 2023 appearance can falsify the EXIF date, and the EXIF claim stays Unverified.  
Extra: EXIF is self-asserted by one file, while an earlier dated appearance is external evidence that the date claim has to survive.
