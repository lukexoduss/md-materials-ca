---
deck: Tech::CA-CTF::ctf_00_competition_craft_triage
tags: [weave, ch02]
status: draft
---

<!-- anki-mod: 1796868142 -->
<!-- anki-hash: f7d748f810 -->
<!-- anki-id: 1796868142696 -->
<!-- status: approved -->
Q: [Ch2 / Remote-Service Cues] Why can't a URL or a `host port` alone fix your category label?  
A: The channel only proposes a category. The first artifact (page source, ELF, `file` output) decides.  
Extra: A channel tells you how you reach the thing, not what skill it needs.
---
<!-- anki-mod: 1796868142 -->
<!-- anki-hash: 19a59df3af -->
<!-- anki-id: 1796868142820 -->
<!-- status: approved -->
Q: [Ch2 / Remote-Service Cues] A challenge gives you a URL, but it only serves a file download. Why is "web" the wrong label?  
A: The URL is just a delivery channel. Web needs HTTP-visible state (cookies, headers, page source) to work on, and a bare download has none.  
Extra: Open the downloaded artifact and label by what it is.
---
<!-- anki-mod: 1796868143 -->
<!-- anki-hash: a5a1e409a7 -->
<!-- anki-id: 1796868143000 -->
<!-- status: approved -->
Q: [Ch2 / Remote-Service Cues] Why does `nc host port` alone not make a challenge pwn? Name the counter-case.  
A: A remote socket proves only a socket. In Based the service just wants data converted, with no memory exploitation.  
Extra: Pwn needs the remote host and port plus an ELF. The socket alone is one cue.
---
<!-- anki-mod: 1796868143 -->
<!-- anki-hash: a84716e515 -->
<!-- anki-id: 1796868143176 -->
<!-- status: approved -->
Q: [Ch2 / Remote-Service Cues] Why does pwn require exploiting a program instead of reading a file?  
A: The flag sits on the remote host, and the only way to it is through the running program.  
Extra: That is why "remote host, no ELF" is not pwn, because there is no program to exploit.
---
<!-- anki-mod: 1796868143 -->
<!-- anki-hash: 81e5f4058e -->
<!-- anki-id: 1796868143323 -->
<!-- status: approved -->
Q: [Ch2 / Remote-Service Cues] You have a remote host and port and an attached ELF. That is two pwn cues. What p do you assign, and why not 0.75?  
A: p = 0.5. Cue-counts of 1, 2, and 3 or more map to 0.25, 0.5, and 0.75, so you need a third cue to reach 0.75.  
Extra: Count independent cues, not how confident you feel.
---
<!-- anki-mod: 1796868143 -->
<!-- anki-hash: 629b602cba -->
<!-- anki-id: 1796868143467 -->
<!-- status: approved -->
Q: [Ch2 / Remote-Service Cues] Source-given vs black-box: what separates them, and what does it change about your first artifact?  
A: Source-given means you can read the code, so the code is your first artifact. Black-box means you cannot, so you probe the live behavior first.  
Extra: The same web or pwn label starts with different work depending on which you have.
---
<!-- anki-mod: 1796868143 -->
<!-- anki-hash: c1c0e16084 -->
<!-- anki-id: 1796868143595 -->
<!-- status: approved -->
Q: [Ch2 / Triage Line] Why does the triage line end with a "stop if…" field?  
A: It commits you to a kill criterion before you start, so you are not deciding under sunk cost.  
Extra: Line format: `label | p | first artifact | ≤2 min | pts/min | stop if…`. Chapter 7's autopsy template reuses it.
---
<!-- anki-mod: 1796868143 -->
<!-- anki-hash: f234796a84 -->
<!-- anki-id: 1796868143730 -->
<!-- status: approved -->
Q: [Ch2 / Offline-Artifact Cues] A challenge lists a host and port and also ships a file. Why do you leave the offline family?  
A: A host and port means a running service, which is a remote-family cue. Offline cues describe artifacts with no service behind them.  
Extra: Then classify the file as the first artifact of a remote challenge.
---
<!-- anki-mod: 1796868143 -->
<!-- anki-hash: 4ea721b815 -->
<!-- anki-id: 1796868143870 -->
<!-- status: approved -->
Q: [Ch2 / Offline-Artifact Cues] Reversing vs forensics: how does the question you are answering differ?  
A: Reversing asks for the input that satisfies a program's logic, with no service involved. Forensics asks what is inside a record or image.  
Extra: Both are offline, but one executes logic and the other inspects contents.
---
<!-- anki-mod: 1796868144 -->
<!-- anki-hash: 9b88344175 -->
<!-- anki-id: 1796868144018 -->
<!-- status: approved -->
Q: [Ch2 / Offline-Artifact Cues] Why is "any binary is pwn" wrong?  
A: Format is not task. A binary with no remote host and port is offline logic, which is reversing.  
Extra: The pwn cue is ELF plus a remote host and port, not the ELF alone.
---
<!-- anki-mod: 1796868144 -->
<!-- anki-hash: 3be5ec92a9 -->
<!-- anki-id: 1796868144144 -->
<!-- status: approved -->
Q: [Ch2 / Offline-Artifact Cues] `file` says one thing and the extension says another. Which do you trust, and what is the caveat?  
A: `file` overrides the extension. Its guess for source languages is unreliable, so check it there.  
Extra: `file` reads content signatures, while the extension is just a name anyone can change.
---
<!-- anki-mod: 1796868144 -->
<!-- anki-hash: ba5233cddc -->
<!-- anki-id: 1796868144271 -->
<!-- status: approved -->
Q: [Ch2 / Offline-Artifact Cues] Why can an image with an appended ZIP still open normally as an image?  
A: The ZIP index sits at the end of the file, and the image data starts at the front, so the image still opens as an image.  
Extra: Before suspecting stego, list the file as a container.
---
<!-- anki-mod: 1796868144 -->
<!-- anki-hash: 7c1d37fcac -->
<!-- anki-id: 1796868144390 -->
<!-- status: approved -->
Q: [Ch2 / Offline-Artifact Cues] A signature scan of a file returns many hits. What do you do with them?  
A: Test each one (extract or list it) before believing it.  
Extra: A large number of signature hits is itself a warning that some are coincidental byte patterns.
---
<!-- anki-mod: 1796868144 -->
<!-- anki-hash: 9ff3fcda2b -->
<!-- anki-id: 1796868144532 -->
<!-- status: approved -->
Q: [Ch2 / Offline-Artifact Cues] "Any image hides stego." What should you check first, and why?  
A: Check the file's structure first, such as an appended or embedded container.  
Extra: Structure checks are cheap and rule out the common false positives before you spend time on stego tools.
---
<!-- anki-mod: 1796868144 -->
<!-- anki-hash: ec48323dee -->
<!-- anki-id: 1796868144674 -->
<!-- status: approved -->
Q: [Ch2 / Offline-Artifact Cues] Two minutes in, you see no verb in the task and no shape matches. What do you write down?  
A: "unlabelled" with p(label) at 0.25 or lower, and you move on.  
Extra: Labeling time is capped at 2:00, so an unresolved label is recorded rather than chased.
---
<!-- anki-mod: 1796868144 -->
<!-- anki-hash: 50b1a4e213 -->
<!-- anki-id: 1796868144817 -->
<!-- status: approved -->
Q: [Ch2 / Crypto Cues] Key length equals ciphertext length. What does that imply, and what does it rule out?  
A: It implies a per-letter scheme and rules out a single-shift Caesar.  
Extra: A Caesar needs one shift value, not a key as long as the message.
---
<!-- anki-mod: 1796868144 -->
<!-- anki-hash: fce77b2d4c -->
<!-- anki-id: 1796868144939 -->
<!-- status: approved -->
Q: [Ch2 / Crypto Cues] Why do you verify every decode against a known prefix?  
A: A wrong direction or wrong index gives nonsense output that is easy to mistake for a failed scheme, and a known prefix shows right away whether the decode is correct.  
Extra: Easy1 anchor: subtracting the key from the ciphertext mod 26 yields CRYPTOISFUN.
---
<!-- anki-mod: 1796868145 -->
<!-- anki-hash: fe537d6702 -->
<!-- anki-id: 1796868145060 -->
<!-- status: approved -->
Q: [Ch2 / Crypto Cues] Why does an unbounded search carry the highest kill risk, and who sets its cap?  
A: "Not found" never proves "not findable", so the search has no natural stopping point. You set the cap yourself, and it should be shorter than for bounded categories.  
Extra: A bounded search gives a yes/no per candidate and ends when the candidates run out.
---
<!-- anki-mod: 1796868145 -->
<!-- anki-hash: e618cbc895 -->
<!-- anki-id: 1796868145197 -->
<!-- status: approved -->
Q: [Ch2 / Hardware Cues] Dump file vs simulated device behind a host and port: which family does each belong to?  
A: A dump file is the offline family. A simulated device behind a host and port is the remote family.  
Extra: Label by how you reach the artifact, not by the word "hardware."
---
<!-- anki-mod: 1796868145 -->
<!-- anki-hash: 1a3cee6f12 -->
<!-- anki-id: 1796868145382 -->
<!-- status: approved -->
Q: [Ch2 / Catch-All Cues] When is a challenge a long-shot by the stop rule?  
A: When you find no first probe within 3 minutes, or when it needs a physical device with no published dump (no free equivalent).  
Extra: Either way you have no cheap first action to estimate from.
---
<!-- anki-mod: 1796868145 -->
<!-- anki-hash: 9773560427 -->
<!-- anki-id: 1796868145521 -->
<!-- status: approved -->
Q: [Ch2 / Classifying Under Ambiguity] Primary vs secondary tag: what does each denote?  
A: Primary is the first action you take. Secondary is a second skill you will need to finish the challenge.  
Extra: Tagging a secondary on everything makes the tag meaningless.
---
<!-- anki-mod: 1796868145 -->
<!-- anki-hash: 2896f8b593 -->
<!-- anki-id: 1796868145665 -->
<!-- status: approved -->
Q: [Ch2 / Classifying Under Ambiguity] A challenge ships a capture, archive, or image set. How do you tag it, and what else changes?  
A: Tag the secondary "?" and add minutes.  
Extra: Such bundles usually need an extraction or inspection step in addition to the primary skill, and that step costs time.
---
<!-- anki-mod: 1796868145 -->
<!-- anki-hash: a5c24b90d5 -->
<!-- anki-id: 1796868145839 -->
<!-- status: approved -->
Q: [Ch2 / Classifying Under Ambiguity] Your primary label has p = 0.75 and the text also shows a second-family cue with p = 0.5. What p do you carry?  
A: Multiply to 0.375, then round down on the grid to 0.25.  
Extra: Both skills must succeed, and rounding down keeps the estimate from being optimistic.
---
<!-- anki-mod: 1796868145 -->
<!-- anki-hash: 314afbde5f -->
<!-- anki-id: 1796868145989 -->
<!-- status: approved -->
Q: [Ch2 / Classifying Under Ambiguity] What error does "one label, one skill budgeted" (TFTP) describe?  
A: A challenge that needs two skills gets budgeted for only one, so the minutes estimate is too low.  
Extra: The fix is to tag the needed secondary and add its minutes.
---
<!-- anki-mod: 1796868146 -->
<!-- anki-hash: 6f316f583e -->
<!-- anki-id: 1796868146123 -->
<!-- status: approved -->
Q: [Ch2 / Classifying Under Ambiguity] Why compute a guess's rate before you skip it?  
A: Skipping is only justified if its rate is below the going rate. A skip without the computation is an unexamined guess.  
Extra: Every row should end in a decision against the going rate.
---
<!-- anki-mod: 1796868146 -->
<!-- anki-hash: 71e9421a2d -->
<!-- anki-id: 1796868146262 -->
<!-- status: approved -->
Q: [Ch2 / Classifying Under Ambiguity] What is the interim kill criterion, and why is it measured against your own estimate?  
A: Re-triage when elapsed time reaches 2× your minutes estimate.  
Extra: Tying the trigger to your estimate makes it scale with the challenge instead of using one fixed number.
