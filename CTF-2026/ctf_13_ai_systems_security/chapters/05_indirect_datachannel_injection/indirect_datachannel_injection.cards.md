---
deck: Tech::CA-CTF::ctf_13_ai_systems_security
tags: [weave, ch05]
status: draft
---

<!-- anki-mod: 1796868599 -->
<!-- anki-hash: 2ef19ab97c -->
<!-- anki-id: 1796868599016 -->
<!-- status: approved -->
Q: [Ch05 / Trust boundary] Why can text fetched only for lookup still steer a model's behavior?

A: The model conditions on it in the same input stream as its instructions, with no enforced data-only lane.

Extra: The developer's intent ("this is reference data") does not constrain how the model interprets tokens.
---
<!-- anki-mod: 1796868599 -->
<!-- anki-hash: 5bb4198482 -->
<!-- anki-id: 1796868599141 -->
<!-- status: approved -->
Q: [Ch05 / Refuted defense] A team says, "We never execute fetched content, so it is read-only data." What is the flaw?

A: Code need not execute it; the model reading it can be enough to change what the model does next.

Extra: The consequence depends on what the resulting output or action can reach.
---
<!-- anki-mod: 1796868599 -->
<!-- anki-hash: e5b48f368a -->
<!-- anki-id: 1796868599267 -->
<!-- status: approved -->
Q: [Ch05 / Attacker position] Why can an indirect injection succeed even if the attacker never interacts with the target application?

A: The attacker only needs to write to a source that the application's retriever later reads.

Extra: The victim's own request or an automated task can trigger the retrieval.
---
<!-- anki-mod: 1796868599 -->
<!-- anki-hash: 57ba612b89 -->
<!-- anki-id: 1796868599386 -->
<!-- status: approved -->
Q: [Ch05 / Direct vs indirect injection] What distinguishes indirect from direct prompt injection?

A: The delivery channel: indirect payloads arrive through retrieved or tool-supplied content, not the attacker's own prompt to the model.

Extra: Classify by how the payload entered the context, not by its wording.
---
<!-- anki-mod: 1796868599 -->
<!-- anki-hash: 8701e96442 -->
<!-- anki-id: 1796868599507 -->
<!-- status: approved -->
Q: [Ch05 / Threat modeling] A bot summarizes publicly editable wiki pages and can send email. Which pairing makes this a high-priority attack surface?

A: An attacker-writable source (the wiki) connected through the model to a reachable sink (email).

Extra: Removing or tightly gating the sink limits impact even if hostile text still enters the context.
---
<!-- anki-mod: 1796868599 -->
<!-- anki-hash: bbcb19beee -->
<!-- anki-id: 1796868599632 -->
<!-- status: approved -->
Q: [Ch05 / Injection vs jailbreak] In this course's taxonomy, what does indirect injection attack that a jailbreak does not primarily target?

A: The trust boundary between authorized instructions and untrusted content; a jailbreak targets the model's alignment.

Extra: Taxonomies differ: OWASP LLM01:2025 treats jailbreaking as a form of prompt injection, and one attack can involve both.
---
<!-- anki-mod: 1796868599 -->
<!-- anki-hash: f3858625d4 -->
<!-- anki-id: 1796868599758 -->
<!-- status: approved -->
Q: [Ch05 / Worm propagation] What turns a one-off indirect injection into a self-propagating one?

A: The compromised output carries the payload into another source that will later be retrieved.

Extra: Cohen et al. showed this in their lab settings; that is not evidence of a production incident.
---
<!-- anki-mod: 1796868599 -->
<!-- anki-hash: 4b2d2783fc -->
<!-- anki-id: 1796868599886 -->
<!-- status: approved -->
Q: [Ch05 / EchoLeak triage] You find a tool-ingestion path and an agent that automatically acts on model output. What hypothesis should you test first?

A: That untrusted ingested content can drive an indirect channel into that automatic action.

Extra: A human approval step changes the risk only if it blocks the effect before it happens and shows what will happen.
---
<!-- anki-mod: 1796868600 -->
<!-- anki-hash: 5b0b34fb76 -->
<!-- anki-id: 1796868600015 -->
<!-- status: approved -->
Q: [Ch05 / EchoLeak sinks] After finding that a renderer auto-fetches images, why should the audit continue?

A: Other automatic consumers of model output may provide additional sinks.

Extra: Check link previews, browsers and agent actions in the actual pipeline.
---
<!-- anki-mod: 1796868600 -->
<!-- anki-hash: f99ae03f76 -->
<!-- anki-id: 1796868600137 -->
<!-- status: approved -->
Q: [Ch05 / Filter stacking] Why do several independently trained filters not establish compositional security?

A: Each covers its own narrow signature, and an adaptive attacker can craft one payload that avoids all of them.

Extra: Layers can raise attack cost, but their number alone proves no end-to-end property.
---
<!-- anki-mod: 1796868600 -->
<!-- anki-hash: e3f342aff6 -->
<!-- anki-id: 1796868600257 -->
<!-- status: approved -->
Q: [Ch05 / Allowlist boundary] Why can data still escape when every outbound request goes to a CSP-allowlisted domain?

A: An allowed server may proxy, preview or relay the request to an attacker-controlled destination.

Extra: CSP restricts where the client connects, not what the allowed server does afterward.
---
<!-- anki-mod: 1796868600 -->
<!-- anki-hash: 977a77f5ae -->
<!-- anki-id: 1796868600386 -->
<!-- status: approved -->
Q: [Ch05 / Fix verification] A patch blocks the demonstrated exfiltration URL. Why is that insufficient to declare the attack chain closed?

A: It closes one demonstrated path, while the injection or another output consumer may remain exploitable.

Extra: Retest the security property (no unauthorized data flow), not only the original PoC.
---
<!-- anki-mod: 1796868600 -->
<!-- anki-hash: 8a25c60695 -->
<!-- anki-id: 1796868600521 -->
<!-- status: approved -->
Q: [Ch05 / Classifier bypass] A payload evades a classifier by addressing a human instead of an AI. What lesson transfers to another system?

A: Probe for gaps in that classifier's learned coverage rather than reusing the phrase as a universal bypass.

Extra: A different training distribution may catch the same wording and miss another.
---
<!-- anki-mod: 1796868600 -->
<!-- anki-hash: a6add395a3 -->
<!-- anki-id: 1796868600644 -->
<!-- status: approved -->
Q: [Ch05 / Wire-level check] Retrieved text appears in a role-tagged transcript with no structural or provenance marker. How should you assess it?

A: Treat it as a candidate indirect-injection channel and test whether it can influence a reachable sink.

Extra: Adding a marker improves separation but does not by itself prove the model will honor it.
---
<!-- anki-mod: 1796868600 -->
<!-- anki-hash: 0c97da4b5a -->
<!-- anki-id: 1796868600778 -->
<!-- status: approved -->
Q: [Ch05 / Detection] An agent's behavior changes right after an unprompted retrieval, with no new user instruction. What should you inspect first?

A: The raw retrieved content as it entered the model's context.

Extra: Timing is a lead, not proof; confirm by comparing controlled runs with and without the content.
---
<!-- anki-mod: 1796868600 -->
<!-- anki-hash: 99a11148d8 -->
<!-- anki-id: 1796868600912 -->
<!-- status: approved -->
Q: [Ch05 / PoC abstraction] A PoC hides an instruction in a document comment. What should you verify instead of relying on its exact wording?

A: Whether the comment survives ingestion and reaches model context as raw text.

Extra: Survival establishes delivery; whether the model obeys it must be tested separately.
---
<!-- anki-mod: 1796868601 -->
<!-- anki-hash: d621789f39 -->
<!-- anki-id: 1796868601033 -->
<!-- status: approved -->
Q: [Ch05 / Negative test result] An indirect payload fails once against a retrieval pipeline. Why does that not show the pipeline is safe?

A: It shows only that this trial did not succeed; the untrusted path to the model may still exist.

Extra: Check retrieval, context delivery and model behavior separately, across repeated trials and payload variants.



Create a doc
