---
deck: Tech::CA-CTF::ctf_04_digital_forensics
tags: [weave, ch03]
status: draft
---

<!-- anki-mod: 1796868308 -->
<!-- anki-hash: 33d20a8815 -->
<!-- anki-id: 1796868308419 -->
<!-- status: approved -->
Q: [Ch03 / MACB] A file is renamed within the same volume. Which MACB time changes, and why not M?  
A: Only C.  
Extra: A rename edits metadata (the name entry), not content, and creates no new record, so M and B stay.
---
<!-- anki-mod: 1796868308 -->
<!-- anki-hash: 0a7759b124 -->
<!-- anki-id: 1796868308545 -->
<!-- status: approved -->
Q: [Ch03 / MACB] A scanner touches two files that no user ever opened, and their A values move. What does that do to "A means the user opened it"?  
A: It refutes it. A records any read that the mount policy writes back, whoever or whatever did the reading.  
Extra: Indexers, scanners and backup tools all produce A updates, so A shows access, not intent.
---
<!-- anki-mod: 1796868308 -->
<!-- anki-hash: 19ef7b53c6 -->
<!-- anki-id: 1796868308666 -->
<!-- status: approved -->
Q: [Ch03 / MACB] Under `relatime`, which reads update A, and what does that mean for a file whose A looks old?  
A: Only the first read after a write updates A, so an old A does not show the file went unread.  
Extra: `noatime` never writes A and `strictatime` always does, so you need the mount policy before interpreting A.
---
<!-- anki-mod: 1796868308 -->
<!-- anki-hash: 36baeba725 -->
<!-- anki-id: 1796868308813 -->
<!-- status: approved -->
Q: [Ch03 / MACB] Why does `cp -p` not give the copy the original's B?  
A: B is stamped when a new record is created on the volume, and `cp -p` can restore M and A but cannot backdate record creation.  
Extra: Every copy gets a new B and C, which is why "copy keeps the created time" is false.
---
<!-- anki-mod: 1796868308 -->
<!-- anki-hash: a4dbb3d5df -->
<!-- anki-id: 1796868308963 -->
<!-- status: approved -->
Q: [Ch03 / MACB] A file's B is later than its M. What can you infer, and what can't you?  
A: You can infer the content time was carried in from somewhere else (copy, extraction). You cannot infer the source.  
Extra: Archive extraction produces the same pattern innocently, so the pattern is a lead, not proof.
---
<!-- anki-mod: 1796868309 -->
<!-- anki-hash: 0766ff25ce -->
<!-- anki-id: 1796868309099 -->
<!-- status: approved -->
Q: [Ch03 / MACB] `istat` on an ext4 image shows no `File Created` line. What can you conclude?  
A: Only something about the inode format in this image, not about the file's history.  
Extra: Write it as a scoped absence (this image, this inode format) and do not read it as "no creation time exists".
---
<!-- anki-mod: 1796868309 -->
<!-- anki-hash: 7e43903693 -->
<!-- anki-id: 1796868309236 -->
<!-- status: approved -->
Q: [Ch03 / MACB] A file's M is unchanged but its C is recent. What kind of event fits, and what is ruled out?  
A: A metadata-only change such as a same-volume rename fits. A content write is ruled out.  
Extra: A content write moves both M and C, so C moving alone points away from edits.
---
<!-- anki-mod: 1796868309 -->
<!-- anki-hash: 0c16eb68b5 -->
<!-- anki-id: 1796868309398 -->
<!-- status: approved -->
Q: [Ch03 / Bodyfile+mactime] You hold a filesystem image and must answer "when did X happen across many files." What is the two-stage pipeline?  
A: `fls -m -r -o N` to produce a bodyfile, then `mactime` to render and filter it.  
Extra: Collect epochs once, then slice many times, so each new question costs a re-render instead of a re-collection.
---
<!-- anki-mod: 1796868309 -->
<!-- anki-hash: 6d334e2fef -->
<!-- anki-id: 1796868309511 -->
<!-- status: approved -->
Q: [Ch03 / Bodyfile+mactime] Why must you ask for the machine's time zone before running `fls` on a FAT volume?  
A: FAT stores local time with no zone, so the zone has to be known when the epochs are built.  
Extra: On other filesystems the bodyfile holds true epochs, so a later zone choice changes only display and window.
---
<!-- anki-mod: 1796868309 -->
<!-- anki-hash: f8cd7b457d -->
<!-- anki-id: 1796868309639 -->
<!-- status: approved -->
Q: [Ch03 / Bodyfile+mactime] Explicit UTC needs `-y -z UTC` together. What does each flag contribute?  
A: `-y` labels the output, and `-z` fixes how the date window is read.  
Extra: With only one of them, either the label or the window can silently follow a different zone.
---
<!-- anki-mod: 1796868309 -->
<!-- anki-hash: 5b9e86ea24 -->
<!-- anki-id: 1796868309772 -->
<!-- status: approved -->
Q: [Ch03 / Bodyfile+mactime] Why is reading default `mactime` output as UTC an error?  
A: Default output follows an unstated zone setting, so the times are not labeled UTC.  
Extra: A time written into a report without its zone is not evidence.
---
<!-- anki-mod: 1796868309 -->
<!-- anki-hash: 7457d50812 -->
<!-- anki-id: 1796868309894 -->
<!-- status: approved -->
Q: [Ch03 / Bodyfile+mactime] Why run `mactime -d` before grepping the timeline?  
A: Default output blanks repeated timestamps within a group, so grepped lines lose their time. `-d` gives one delimited row per entry with its time attached.  
Extra: A grep over default output can return a path with no time attached.
---
<!-- anki-mod: 1796868310 -->
<!-- anki-hash: 9630770890 -->
<!-- anki-id: 1796868310011 -->
<!-- status: approved -->
Q: [Ch03 / Bodyfile+mactime] A row shows `0000-00-00`. Why is reading it as 1970 wrong?  
A: It marks an unset or zero timestamp, not an event at the Unix epoch.  
Extra: Treat these rows as missing data and exclude them before drawing time-based conclusions.
---
<!-- anki-mod: 1796868310 -->
<!-- anki-hash: bf86763623 -->
<!-- anki-id: 1796868310140 -->
<!-- status: approved -->
Q: [Ch03 / Bodyfile+mactime] What must "nothing found" include to count as a result?  
A: Its scope: image, offset, tool, time window, and what was excluded.  
Extra: Without scope, a reader cannot tell absence of evidence from an unsearched region.
---
<!-- anki-mod: 1796868310 -->
<!-- anki-hash: 8341460791 -->
<!-- anki-id: 1796868310260 -->
<!-- status: approved -->
Q: [Ch03 / Bodyfile+mactime] Why is a bigger timeline not a better timeline?  
A: More rows without a narrowing question bury the signal and raise review cost.  
Extra: Anchor on a time or path, then slice, instead of widening the collection.
---
<!-- anki-mod: 1796868310 -->
<!-- anki-hash: 66d0b1093a -->
<!-- anki-id: 1796868310389 -->
<!-- status: approved -->
Q: [Ch03 / $SI vs $FN] Why can a user-mode set-times tool alter $SI but typically not $FN?  
A: User-mode set-times calls write only $STANDARD_INFORMATION, while $FILE_NAME is updated by kernel name events (create, rename, move).  
Extra: That asymmetry is why SI/FN disagreement is an indicator of timestomping.
---
<!-- anki-mod: 1796868310 -->
<!-- anki-hash: fe7cbdc009 -->
<!-- anki-id: 1796868310528 -->
<!-- status: approved -->
Q: [Ch03 / $SI vs $FN] In an ordinary edit with no tampering, how do SI Modified and FN Modified compare?  
A: SI Modified is later than FN Modified.  
Extra: Edits update SI but leave FN at its last name event.
---
<!-- anki-mod: 1796868310 -->
<!-- anki-hash: 5b6d26f35b -->
<!-- anki-id: 1796868310672 -->
<!-- status: approved -->
Q: [Ch03 / $SI vs $FN] Why do NTFS timestamps carry seven fractional digits?  
A: One tick is 100 ns, which is 10⁻⁷ s, and FILETIME counts those ticks since 1601-01-01.  
Extra: That precision is what makes a zeroed fraction visible.
---
<!-- anki-mod: 1796868310 -->
<!-- anki-hash: e32051094e -->
<!-- anki-id: 1796868310786 -->
<!-- status: approved -->
Q: [Ch03 / $SI vs $FN] A suspicious file's SI times all end in `.0000000`. When does that mean anything?  
A: Only against a baseline of ordinary files from the same volume.  
Extra: A tool fed whole-second input zeroes the fraction, but a zeroed fraction alone proves nothing without that baseline.
---
<!-- anki-mod: 1796868310 -->
<!-- anki-hash: a19c0a9f21 -->
<!-- anki-id: 1796868310912 -->
<!-- status: approved -->
Q: [Ch03 / $SI vs $FN] Why is SI/FN mismatch an indicator and not proof of tampering?  
A: Archive extraction, copy, and same-volume move each produce mismatches innocently.  
Extra: Look for the pattern that normal operations cannot explain, then state what would falsify your reading.
---
<!-- anki-mod: 1796868311 -->
<!-- anki-hash: 7f8117725a -->
<!-- anki-id: 1796868311050 -->
<!-- status: approved -->
Q: [Ch03 / $SI vs $FN] SI and FN agree on a file. Why isn't that proof it wasn't timestomped?  
A: Raw-disk or kernel-level writers can forge FN as well as SI.  
Extra: Agreement rules out only the user-mode set-times tools.
---
<!-- anki-mod: 1796868311 -->
<!-- anki-hash: 5eb8d2b0d3 -->
<!-- anki-id: 1796868311218 -->
<!-- status: approved -->
Q: [Ch03 / $SI vs $FN] What four parts make up a forensic finding in this course?  
A: The claim, its supporting artifact, its falsifying artifact, and a status (observed / inferred / unsupported).  
Extra: The status keeps what you saw separate from what you concluded.
---
<!-- anki-mod: 1796868311 -->
<!-- anki-hash: 29699a10c8 -->
<!-- anki-id: 1796868311339 -->
<!-- status: approved -->
Q: [Ch03 / plaso] You have a known time or path anchor. How do you set up the plaso run, and why?  
A: Narrow `--parsers` to the relevant ones, then slice around the anchor.  
Extra: Omitting `--parsers` gives a kitchen-sink run that is slow and noisy.
---
<!-- anki-mod: 1796868311 -->
<!-- anki-hash: 50a231bc03 -->
<!-- anki-id: 1796868311463 -->
<!-- status: approved -->
Q: [Ch03 / plaso] You have no anchor. How do you find where to look, and what keeps that from misleading you?  
A: Build a burst histogram, then judge each burst by its paths.  
Extra: A burst shows volume, not intent. Updates and scans create bursts too.
---
<!-- anki-mod: 1796868311 -->
<!-- anki-hash: 9fcd017706 -->
<!-- anki-id: 1796868311586 -->
<!-- status: approved -->
Q: [Ch03 / plaso] Your plaso parse is not done at minute 30. What do you do?  
A: Restrict the parsers and rerun. Do not keep waiting.  
Extra: This is the ch00.it03 timeboxing rule applied to parsing.
---
<!-- anki-mod: 1796868311 -->
<!-- anki-hash: 74599746fe -->
<!-- anki-id: 1796868311722 -->
<!-- status: approved -->
Q: [Ch03 / plaso] Why pin `--output_time_zone UTC` on every call?  
A: Output zone is a per-call setting, so leaving it off lets an implicit default decide the displayed times.  
Extra: plaso stores UTC, so pinning the output makes every slice and report comparable.
---
<!-- anki-mod: 1796868311 -->
<!-- anki-hash: 590a795013 -->
<!-- anki-id: 1796868311839 -->
<!-- status: approved -->
Q: [Ch03 / plaso] The scenario notes say the incident was at 14:00 local. Why is using that as a UTC filter wrong?  
A: The slice would be shifted by the zone offset and could miss or misattribute events.  
Extra: Convert the notes' local time to UTC first, then filter.
---
<!-- anki-mod: 1796868311 -->
<!-- anki-hash: a69c05029a -->
<!-- anki-id: 1796868311956 -->
<!-- status: approved -->
Q: [Ch03 / plaso] Asked about an evidence class you never parsed, what do you report?  
A: A scoped absence: that class was not parsed in this run (parsers, window, image), so you have no result on it.  
Extra: "None found" would claim a search you never ran.
---
<!-- anki-mod: 1796868312 -->
<!-- anki-hash: ff1284492a -->
<!-- anki-id: 1796868312082 -->
<!-- status: approved -->
Q: [Ch03 / plaso] A file in the timeline was born after it was modified. Which claim is supported?  
A: Inferred staging (content was carried in). Exfiltration is not supported.  
Extra: A falsifier is a legitimate archive extraction or copy that produces the same pattern.
---
<!-- anki-mod: 1796868312 -->
<!-- anki-hash: a23d4d3136 -->
<!-- anki-id: 1796868312208 -->
<!-- status: approved -->
Q: [Ch03 / plaso] How does the plaso workflow echo the bodyfile → mactime pipeline?  
A: Both collect into a durable store first, then slice and render from it. plaso's store is richer, since each event carries its source parser.  
Extra: Rendering and filtering never require re-collecting from the image.
