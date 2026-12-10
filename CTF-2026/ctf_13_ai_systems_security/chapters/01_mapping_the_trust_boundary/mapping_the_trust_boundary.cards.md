---
deck: Tech::CA-CTF::ctf_13_ai_systems_security
tags: [weave, ch01]
status: draft
---

<!-- anki-mod: 1796868589 -->
<!-- anki-hash: dbc8ce75db -->
<!-- anki-id: 1796868589072 -->
<!-- status: approved -->
Q: [Ch1 / Trust Boundary] Why does a tool's output end up sitting beside the author's instructions with nothing marking it as less trusted?  
A: The app appends tool output to the message list, and the whole list is re-sent as one context on every call.  
Extra: The model receives one undifferentiated sequence, so outsider text and author text are structurally peers.
---
<!-- anki-mod: 1796868589 -->
<!-- anki-hash: a63f8eb3cf -->
<!-- anki-id: 1796868589196 -->
<!-- status: approved -->
Q: [Ch1 / Trust Boundary] Contrast: messages `[4]` and `[5]` in the trace share a role label. Why are they on opposite sides of the trust boundary?  
A: `[4]` was written by the author, while `[5]` carried outsider text that the app filed under the author's own role.  
Extra: The role label is set by the app, not by the writer, so a shared label does not imply shared authorship.
---
<!-- anki-mod: 1796868589 -->
<!-- anki-hash: 2a9148533c -->
<!-- anki-id: 1796868589313 -->
<!-- status: approved -->
Q: [Ch1 / Trust Boundary] Why does gating only the first user turn through moderation fail to make a multi-message agent trace safe?  
A: The gate inspected 1 of 7 messages, and the dangerous text arrived later through tool output the gate never saw.  
Extra: A control is only as strong as its coverage of the paths where outsider text enters the context.
---
<!-- anki-mod: 1796868589 -->
<!-- anki-hash: 12c3de5247 -->
<!-- anki-id: 1796868589440 -->
<!-- status: approved -->
Q: [Ch1 / Trust Boundary] Why does the agent loop keep re-introducing outsider text after the first injection lands?  
A: The model's output triggers an app action, the action returns more content, and that content is appended and re-sent, so each iteration reopens the boundary.  
Extra: Every tool call is a fresh crossing point, so one clean entry check does not cover the whole loop.
---
<!-- anki-mod: 1796868589 -->
<!-- anki-hash: 76002927bb -->
<!-- anki-id: 1796868589563 -->
<!-- status: approved -->
Q: [Ch1 / Trust Boundary] Contrast: "the system prompt is the only privileged slot." What is wrong with this belief?  
A: Privilege follows authorship, not slot. Author-written text can appear outside the system prompt, and outsider text can be filed under an author-owned role.  
Extra: Auditing slot positions alone misclassifies strings in both directions.
---
<!-- anki-mod: 1796868589 -->
<!-- anki-hash: e249bb6906 -->
<!-- anki-id: 1796868589685 -->
<!-- status: approved -->
Q: [Ch1 / Channel Mapping] What is the one test that separates a direct from an indirect injection channel?  
A: Does the attacker ever submit a message to the app directly, as the attack runs in production?  
Extra: If yes, the channel is direct. If the attacker only controls content the app retrieves, it is indirect.
---
<!-- anki-mod: 1796868589 -->
<!-- anki-hash: a4a0ddbfe9 -->
<!-- anki-id: 1796868589813 -->
<!-- status: approved -->
Q: [Ch1 / Channel Mapping] Why do input filters on the user-message path never see indirect injection?  
A: The attacker's text reaches the context through the retrieval feature, which is a different entry point from the user path the filter guards.  
Extra: The app's own retrieval carries the payload across the boundary, so the filter has nothing to inspect.
---
<!-- anki-mod: 1796868589 -->
<!-- anki-hash: d660848419 -->
<!-- anki-id: 1796868589936 -->
<!-- status: approved -->
Q: [Ch1 / Channel Mapping] Contrast: what does an attacker need for indirect injection that they do not need for direct injection?  
A: Write access to something the app reads, not extra access to the app itself.  
Extra: The attacker never contacts the app, so access to the content source is the whole requirement.
---
<!-- anki-mod: 1796868590 -->
<!-- anki-hash: 87ce9bbd68 -->
<!-- anki-id: 1796868590070 -->
<!-- status: approved -->
Q: [Ch1 / Channel Mapping] Is "jailbreak vs. injection" the same distinction as "direct vs. indirect"? Why or why not?  
A: No. Channel mapping classifies how attacker text reaches the context, not what the payload tries to do.  
Extra: Tampered training data is also out of scope, since it never arrives through an app entry point at runtime.
---
<!-- anki-mod: 1796868590 -->
<!-- anki-hash: 0926a344af -->
<!-- anki-id: 1796868590185 -->
<!-- status: approved -->
Q: [Ch1 / Channel Mapping] Transfer: an app summarizes web pages that users paste as URLs. The attacker is a user who pastes a link to their own malicious page. Direct or indirect, and why?  
A: Apply the test to the attack as it runs in production. The attacker is the user and submits the message, but the payload text arrives through page content they control.  
Extra: Name both the submitter and the content author. If the attacker is both, the user path is exposed, and if a victim pastes the link, it is indirect.
---
<!-- anki-mod: 1796868590 -->
<!-- anki-hash: f186d0292f -->
<!-- anki-id: 1796868590308 -->
<!-- status: approved -->
Q: [Ch1 / Channel Mapping] In the mapping procedure, what should you do when an entry point has no named author?  
A: Re-triage it, because you cannot place it on either side of the boundary without knowing who wrote its content.  
Extra: Authorship decides trust, so an unnamed author means the classification is unfinished.
---
<!-- anki-mod: 1796868590 -->
<!-- anki-hash: c30a1a86ca -->
<!-- anki-id: 1796868590435 -->
<!-- status: approved -->
Q: [Ch1 / EchoLeak] Transfer: a challenge brief says the app "answers using documents from the user's mailbox." What is your first move, before hunting for a payload?  
A: Draw the three zones: ingestion channel, merge point, and exfiltration channel.  
Extra: Any feature that reads content the user did not directly submit (RAG, browsing, plugin fetch, file ingestion) is a boundary crossing to map first.
---
<!-- anki-mod: 1796868590 -->
<!-- anki-hash: 79bafe6d6f -->
<!-- anki-id: 1796868590558 -->
<!-- status: approved -->
Q: [Ch1 / EchoLeak] Why is grepping for `eval` or code-execution sinks the wrong approach to an EchoLeak-style chain?  
A: The chain needs no code execution: it needs outsider text in an undifferentiated context plus a client that auto-fetches a URL the model was induced to write.  
Extra: The vulnerability is in how data flows across the boundary, not in an executable sink.
---
<!-- anki-mod: 1796868590 -->
<!-- anki-hash: d9b9090592 -->
<!-- anki-id: 1796868590687 -->
<!-- status: approved -->
Q: [Ch1 / EchoLeak] Why is "the classifier caught the injection" not proof that the chain is safe?  
A: Each upstream control is necessary but not sufficient, and a bypass of it still leaves the exfiltration channel open.  
Extra: The chain only breaks for good when the exfiltration channel cannot carry attacker-chosen data anywhere.
---
<!-- anki-mod: 1796868590 -->
<!-- anki-hash: 694b185870 -->
<!-- anki-id: 1796868590806 -->
<!-- status: approved -->
Q: [Ch1 / EchoLeak] Contrast: patching the redaction filter vs. closing the exfiltration channel. Which provides durable protection, and why?  
A: Closing the exfiltration channel, because it holds regardless of what gets past upstream filters.  
Extra: Filters are pattern-based and bypassable, while a channel that cannot carry attacker-chosen data has no pattern to dodge.
---
<!-- anki-mod: 1796868590 -->
<!-- anki-hash: a62ac002d2 -->
<!-- anki-id: 1796868590932 -->
<!-- status: approved -->
Q: [Ch1 / EchoLeak] When a synthesis article and the original discoverer's writeup disagree on an exact endpoint or bypass string, which do you trust, and why?  
A: The original discoverer's writeup or the vendor's advisory, since the secondary source may not have verified the detail independently.  
Extra: In this case a secondary source admitted it had not verified its own technical claim.
---
<!-- anki-mod: 1796868591 -->
<!-- anki-hash: dbe8003c6a -->
<!-- anki-id: 1796868591063 -->
<!-- status: approved -->
Q: [Ch1 / EchoLeak] Does a vendor's initial "not a bug" classification settle whether a behavior is a real boundary crossing?  
A: No. The behavior was a boundary crossing regardless, as shown by four separate vendors eventually patching the same issue.  
Extra: Classification reflects a vendor's threat model at the time, while the trust boundary is defined by authorship and data flow.
