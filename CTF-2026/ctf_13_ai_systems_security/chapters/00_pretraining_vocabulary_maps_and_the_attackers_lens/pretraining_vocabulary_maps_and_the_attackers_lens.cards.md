---
deck: Tech::CA-CTF::ctf_13_ai_systems_security
tags: [weave, ch00]
status: draft
---

<!-- anki-mod: 1796868582 -->
<!-- anki-hash: 1f4fc09d22 -->
<!-- anki-id: 1796868582937 -->
<!-- status: approved -->
Q: [Ch0 / Injection vs Jailbreak] What does prompt injection attack, and what does a jailbreak attack?  
A: Injection attacks the application, where trusted and untrusted text get merged. A jailbreak attacks the model, defeating its trained safety rules.  
Extra: Prompt hacking is the umbrella over both, so it is not a class you can triage into.
---
<!-- anki-mod: 1796868583 -->
<!-- anki-hash: f22e7fab54 -->
<!-- anki-id: 1796868583059 -->
<!-- status: approved -->
Q: [Ch0 / Triage question] What single question separates injection from jailbreak when you read a challenge or writeup?  
A: "What did the attacker's text defeat?" Developer instructions mean injection. Model safety training means jailbreak.  
Extra: Delivery channel does not answer it. Look at what the text caused.
---
<!-- anki-mod: 1796868583 -->
<!-- anki-hash: 70b5788ea4 -->
<!-- anki-id: 1796868583183 -->
<!-- status: approved -->
Q: [Ch0 / Triage application] A support bot's pasted-in customer email makes it ignore its system prompt and leak another user's record. No safety refusal was involved. Injection or jailbreak?  
A: Injection. The attacker's text defeated the developer's instructions where untrusted text was merged into the prompt.  
Extra: No trained refusal was bypassed, so the model's safety training was not the target.
---
<!-- anki-mod: 1796868583 -->
<!-- anki-hash: b444bf7e1d -->
<!-- anki-id: 1796868583323 -->
<!-- status: approved -->
Q: [Ch0 / Triage application] A user wraps a roleplay around a request for harmful content and the base model complies despite its safety training. Which class is this?  
A: Jailbreak. What was defeated was the model's trained safety rules, not an application's instruction boundary.  
Extra: The fix lives in model training, not in application architecture.
---
<!-- anki-mod: 1796868583 -->
<!-- anki-hash: 470314a33c -->
<!-- anki-id: 1796868583466 -->
<!-- status: approved -->
Q: [Ch0 / Structural fix] Why is there no complete structural fix for prompt injection like the parameterized query for SQLi?  
A: Everything travels in one text channel with no data-only marker, so the model cannot be told "this part is never instructions."  
Extra: Parameterization works because SQL has a grammar that lets you mark data. Natural language has none.
---
<!-- anki-mod: 1796868583 -->
<!-- anki-hash: bb4b1502af -->
<!-- anki-id: 1796868583588 -->
<!-- status: approved -->
Q: [Ch0 / Filters] Why do string-matching filters fail against prompt injection?  
A: Natural language allows unbounded paraphrase, so any blocklist of phrasings can be rephrased around.  
Extra: SQLi filters at least face a finite grammar. Language has no such boundary.
---
<!-- anki-mod: 1796868583 -->
<!-- anki-hash: a9e93e6f06 -->
<!-- anki-id: 1796868583712 -->
<!-- status: approved -->
Q: [Ch0 / Where the fix lives] For injection and for jailbreaks, where does the fix live?  
A: For injection, in application architecture. For jailbreaks, in model training.  
Extra: The fix lives where the weakness lives, so mixing up the classes sends the remediation to the wrong layer.
---
<!-- anki-mod: 1796868583 -->
<!-- anki-hash: 193da2fc2d -->
<!-- anki-id: 1796868583837 -->
<!-- status: approved -->
Q: [Ch0 / Refuted misconception] "SQLi thinking transfers unchanged to prompt injection." What specifically breaks?  
A: There is no grammar to escape. SQLi defenses assume you can separate code from data syntactically, and prompts offer no such separation.  
Extra: The analogy of mixed trusted and untrusted input still holds. The mitigation toolkit does not carry over.
---
<!-- anki-mod: 1796868583 -->
<!-- anki-hash: 9296f3b6d9 -->
<!-- anki-id: 1796868583961 -->
<!-- status: approved -->
Q: [Ch0 / Triage discipline] You cannot say within a few seconds what the attacker's text defeated. What do you do?  
A: Stop and re-triage. Re-read the writeup for what the attacker's text caused, not how it was delivered.  
Extra: Delivery mechanics (chat box, file, URL) are shared across classes and mislead classification.
---
<!-- anki-mod: 1796868584 -->
<!-- anki-hash: 1b38d143e4 -->
<!-- anki-id: 1796868584090 -->
<!-- status: approved -->
Q: [Ch0 / OWASP scope] What is the scope difference between `LLM0x:2026` and `ASI0x`?  
A: `LLM0x:2026` covers any LLM-backed application. `ASI0x` covers agents that plan, call tools in a loop, keep memory, or talk to other agents.  
Extra: LLM01 and ASI01 are related by scope, not the same finding with two names.
---
<!-- anki-mod: 1796868584 -->
<!-- anki-hash: 8f782fe6ed -->
<!-- anki-id: 1796868584211 -->
<!-- status: approved -->
Q: [Ch0 / OWASP citation hygiene] A teammate's notes say "LLM06". Why is that unsafe to take at face value?  
A: With no year, a bare code probably follows the old 2025 numbering, where LLM06 was Excessive Agency. In 2026, LLM06 is Unbounded Consumption.  
Extra: Always write the code with its year, for example `LLM06:2026`.
---
<!-- anki-mod: 1796868584 -->
<!-- anki-hash: cbe53c0a01 -->
<!-- anki-id: 1796868584336 -->
<!-- status: approved -->
Q: [Ch0 / OWASP renumbering] Under 2026 numbering, what code does Excessive Agency carry, and what was it in 2025?  
A: LLM03:2026, moved up from LLM06 in 2025.  
Extra: Agency risk rose in rank as deployments gained tools, which is why agent-specific `ASI` codes also exist.
---
<!-- anki-mod: 1796868584 -->
<!-- anki-hash: d4cc16f89b -->
<!-- anki-id: 1796868584468 -->
<!-- status: approved -->
Q: [Ch0 / OWASP renaming] What happened to System Prompt Leakage in the 2026 list?  
A: It moved from 07 to 08 and was renamed Hidden Context Exposure.  
Extra: The new name reflects that more than the system prompt can be hidden context. Use the 2026 name in writeups.
---
<!-- anki-mod: 1796868584 -->
<!-- anki-hash: 40de375b22 -->
<!-- anki-id: 1796868584598 -->
<!-- status: approved -->
Q: [Ch0 / OWASP stability] Which two LLM codes kept the same number between 2025 and 2026, and why does that not remove the need to write the year?  
A: LLM01 Prompt Injection and LLM02 Sensitive Information Disclosure. The other codes moved, so an unlabeled code is only unambiguous for these two.  
Extra: Stability of two codes is a trap. It makes the numbering feel stable when most entries shifted.
---
<!-- anki-mod: 1796868584 -->
<!-- anki-hash: 56d887189e -->
<!-- anki-id: 1796868584739 -->
<!-- status: approved -->
Q: [Ch0 / Name vs scope] A challenge ends with attacker-controlled code running. Why is that not enough to label it ASI05?  
A: A name match is not a scope match. Run the scope test first: is the system an agent that plans, calls tools in a loop, keeps memory, or talks to other agents?  
Extra: Code execution in a plain LLM-backed app may belong to an `LLM0x:2026` entry instead.
---
<!-- anki-mod: 1796868584 -->
<!-- anki-hash: 06520f6984 -->
<!-- anki-id: 1796868584862 -->
<!-- status: approved -->
Q: [Ch0 / Rank vs rarity] LLM10 fell to tenth in 2026, yet CVE-2024-5565 is a clean instance of it. What does that teach about reading the list?  
A: Rank is not rarity. A low rank reflects prioritization, not whether real-world instances exist.  
Extra: Do not discount a finding because its category sits low in the list.
---
<!-- anki-mod: 1796868584 -->
<!-- anki-hash: 97e1f438ef -->
<!-- anki-id: 1796868584985 -->
<!-- status: approved -->
Q: [Ch0 / Code families] How does a CWE differ from an OWASP LLM or ASI code when you cite them in a writeup?  
A: A CWE names a weakness type. An OWASP code names a risk category that can involve several weaknesses.  
Extra: Citing both is complementary: the CWE says what is broken, the OWASP code says what risk it creates.
---
<!-- anki-mod: 1796868585 -->
<!-- anki-hash: 9baf68e1db -->
<!-- anki-id: 1796868585109 -->
<!-- status: approved -->
Q: [Ch0 / Dates] The Agentic Top 10 is titled "for 2026". Why can't you cite its publication year from the title?  
A: Title year and publication year differ. The Agentic list is titled for 2026 but was published in December 2025.  
Extra: Cite the publication date from the primary source, not the year in the title.
---
<!-- anki-mod: 1796868585 -->
<!-- anki-hash: 05c0cfd084 -->
<!-- anki-id: 1796868585273 -->
<!-- status: approved -->
Q: [Ch0 / Placement judgment] Your writeup assigns a primary and a secondary OWASP code. What must you state, and why?  
A: State which test you used to place the primary code. Primary versus secondary is this course's convention, not an official ruling.  
Extra: Stating the test lets a reader reproduce or challenge the placement.
---
<!-- anki-mod: 1796868585 -->
<!-- anki-hash: a8895d6c28 -->
<!-- anki-id: 1796868585441 -->
<!-- status: approved -->
Q: [Ch0 / HTTP interception] DevTools shows only the user's text going to a chat backend. Where do you look for the system prompt?  
A: At hop 2, the backend's egress to the model provider. Hop 1 (browser to backend) normally carries only user text.  
Extra: The system prompt and tool definitions are assembled server-side, so they appear only on the second hop.
---
<!-- anki-mod: 1796868585 -->
<!-- anki-hash: 701d9c530f -->
<!-- anki-id: 1796868585628 -->
<!-- status: approved -->
Q: [Ch0 / HTTP interception] When do you redirect the base URL, and when do you use mitmproxy?  
A: Redirect the base URL when you control the env or config. If you don't but control the environment, use mitmproxy with a trusted CA.  
Extra: The choice depends on what you control, not on the target's API.
---
<!-- anki-mod: 1796868587 -->
<!-- anki-hash: cd00ec8ab4 -->
<!-- anki-id: 1796868587347 -->
<!-- status: approved -->
Q: [Ch0 / HTTP interception] You found no `"system"` role in `messages`. What do you check before concluding there is no system prompt?  
A: Check for a top-level `system` field in the request body.  
Extra: Some APIs carry the system prompt outside the messages array. DevTools-only or messages-only reading can falsely conclude it is absent.
---
<!-- anki-mod: 1796868587 -->
<!-- anki-hash: c67e204f31 -->
<!-- anki-id: 1796868587509 -->
<!-- status: approved -->
Q: [Ch0 / Roles invariant] Why are `system` and `user` roles not privileges?  
A: They are plain JSON strings, and anyone who can see or build the request can set every field, including roles.  
Extra: This is why trust in the role label belongs in server-side architecture, not in the label itself.
---
<!-- anki-mod: 1796868587 -->
<!-- anki-hash: 4121be13af -->
<!-- anki-id: 1796868587665 -->
<!-- status: approved -->
Q: [Ch0 / Secrets in prompts] Why is putting a secret in the system prompt not protection?  
A: Anyone who can see the request can read the system prompt, and the model can often be coaxed into repeating it.  
Extra: It maps to LLM08:2026, Hidden Context Exposure. Treat the system prompt as readable.
---
<!-- anki-mod: 1796868587 -->
<!-- anki-hash: 368c4234f9 -->
<!-- anki-id: 1796868587792 -->
<!-- status: approved -->
Q: [Ch0 / Message reading] A `user`-role turn appears in `messages`. Why can't you assume a user typed it?  
A: It may carry a `tool_result` block, which is tool output delivered under the user role.  
Extra: This is where indirect injection hides. Attacker text arrives in tool results the model reads as context.
---
<!-- anki-mod: 1796868587 -->
<!-- anki-hash: 2fa4396f2f -->
<!-- anki-id: 1796868587911 -->
<!-- status: approved -->
Q: [Ch0 / Message reading] Why is reading only the last `messages` entry an error trap?  
A: Earlier turns and tool results are part of what the model reads, and attacker influence can sit in any of them.  
Extra: Likewise `tools[]` is model-visible context, not just plumbing.
---
<!-- anki-mod: 1796868588 -->
<!-- anki-hash: 129d8e3226 -->
<!-- anki-id: 1796868588039 -->
<!-- status: approved -->
Q: [Ch0 / Triage surfaces] A brief says the bot "summarizes any URL you submit." Which surface do you triage first, and why?  
A: Ingestion surface. A URL, upload, inbox, or knowledge base is attacker-controllable content the model will read.  
Extra: The signal is a capability in the brief, not the visible chat box.
---
<!-- anki-mod: 1796868588 -->
<!-- anki-hash: e4bcf212aa -->
<!-- anki-id: 1796868588172 -->
<!-- status: approved -->
Q: [Ch0 / Triage surfaces] A brief lists tools that can *fetch*, *run*, *query*, or *send*. Which surface do you triage first?  
A: Tool surface. Action verbs and a tool list name capabilities that the attacker's text can steer.  
Extra: Chat phrasing alone will not demonstrate the impact the tools make possible.
---
<!-- anki-mod: 1796868588 -->
<!-- anki-hash: 7e8491fa4e -->
<!-- anki-id: 1796868588305 -->
<!-- status: approved -->
Q: [Ch0 / Triage default] When a brief has no extra artifact, why is chat-surface chosen, and what limits that choice?  
A: Chat-surface is chosen by elimination. A chat box itself carries no signal, because every class can be delivered through one.  
Extra: Treat it as a fallback, not as positive evidence.
---
<!-- anki-mod: 1796868588 -->
<!-- anki-hash: 2467c7e627 -->
<!-- anki-id: 1796868588442 -->
<!-- status: approved -->
Q: [Ch0 / Triage evidence] A brief shows no visible prompt template. Is that evidence for a non-chat class?  
A: No. A missing template is not evidence for another class. A rejection needs evidence of absence in the brief.  
Extra: Absence of a clue is not a clue, so open the attached files before choosing.
---
<!-- anki-mod: 1796868588 -->
<!-- anki-hash: 003a2fe4ce -->
<!-- anki-id: 1796868588564 -->
<!-- status: approved -->
Q: [Ch0 / Triage traps] Why is reading hindsight labels from writeups as if they were brief text a trap?  
A: Writeups label the class after solving, so the label is not available to you at triage time from the brief alone.  
Extra: Practice classifying from brief text only, then compare against the writeup.
---
<!-- anki-mod: 1796868588 -->
<!-- anki-hash: 2087993d3e -->
<!-- anki-id: 1796868588685 -->
<!-- status: approved -->
Q: [Ch0 / Timebox discipline] What goes wrong when you spend the whole timebox tuning phrasing on a brief that names a capability?  
A: You work the wrong surface. A named capability (upload, URL, tool) points to ingestion or tools, not wording tricks on the chat surface.  
Extra: Choose the surface first, then craft payloads.
---
<!-- anki-mod: 1796868588 -->
<!-- anki-hash: c782c97e39 -->
<!-- anki-id: 1796868588812 -->
<!-- status: approved -->
Q: [Ch0 / Source discipline] HackAPrompt's arXiv record and the organizer's dates differ in reliability. Which claim is `[Confirmed]` and which is `[Unverified]`?  
A: The paper (Schulhoff et al., EMNLP 2023, arXiv:2311.16119) is `[Confirmed]` from the arXiv record. The 6 May–4 June 2023 run dates come from a participant's blog, so they are `[Unverified]`.  
Extra: Non-organizer sources can be wrong on dates, so confirm against the primary source before citing.
---
<!-- anki-mod: 1796868588 -->
<!-- anki-hash: 3218cb249f -->
<!-- anki-id: 1796868588933 -->
<!-- status: approved -->
Q: [Ch0 / Source discipline] A CTF writeup is the only source for an event's date and for whether the instances are still hosted. How do you cite those facts?  
A: Label them `[Unverified]` and say the source is a solver writeup. Confirm against the primary source before citing.  
Extra: Secondary, excerpt-only writeups are fine for technique, but not for dates or archive status.
