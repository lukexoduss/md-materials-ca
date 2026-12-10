# Epistemic Curriculum Audit: CTF 13 — AI Systems Security

> [!danger] Verdict: `FAIL` (confidence: 0.98)
> Author: `claude` | Critic: `chatgpt` | Checked: `2026-12-05T22:08:30.095191+00:00`

## Executive Summary

The supplied curriculum contains several technically significant overgeneralizations in its foundational explanation of prompt injection, LLM input channels, instruction hierarchy, and the distinction between application-level and model-level defenses. These inaccuracies risk teaching novices an incorrect security model that will undermine subsequent work on RAG, tool calling, and agentic systems. The submitted text also ends partway through the OWASP Agentic Top 10 section, so this verdict covers only the material actually supplied, not the unprovided remainder.

## Findings

### 1. [HIGH] `technical_error` @ From Code Injection to Prompt Injection — Step 2: The SQL analogy, side by side
- **Claim / Passage:** An LLM has only one input type, natural-language text, and 'being an instruction' is a property of meaning, not of syntax. No separate data channel exists for you to hand it.
- **Critique:** This is an inaccurate generalization about modern LLM APIs. Many APIs expose structured conversations with distinct system, developer, user, and assistant message roles. Some also support structured content blocks, tool-call schemas, and other typed input mechanisms. These mechanisms do not guarantee immunity to prompt injection, because the model can still interpret untrusted content as instructions, but they are meaningful architectural distinctions. Teaching that LLMs categorically have only one input channel obscures the actual trust-boundary problem.
- **Suggested Fix:** Replace the claim with: 'Unlike parameterized SQL, ordinary LLM prompting does not provide a universally enforced semantic distinction between instructions and untrusted content. Modern APIs expose message roles and structured input, which help establish instruction hierarchy and trust boundaries, but do not guarantee that the model will ignore instructions embedded in untrusted content.'

### 2. [HIGH] `misconception` @ From Code Injection to Prompt Injection — Step 3: Abstract invariant
- **Claim / Passage:** An LLM app is a function from one blob of text to more text. Anything in the blob can act like an instruction, regardless of who wrote it.
- **Critique:** This incorrectly describes the architecture of LLM-integrated applications. Applications can send multiple messages with different roles, supply images or other modalities, attach structured data, and invoke tools. An agent can also produce actions rather than merely more text. The underlying vulnerability is not that every application literally has one text blob, but that models may interpret untrusted content as instructions despite the application's intended trust hierarchy.
- **Suggested Fix:** Define the invariant in terms of trust rather than input representation: 'Prompt injection occurs when untrusted content influences model behavior in ways that violate the application's intended instruction hierarchy or security policy. It can occur through direct user input, retrieved documents, tool outputs, or other model-accessible content.'

### 3. [HIGH] `technical_error` @ From Code Injection to Prompt Injection — Step 2: The SQL analogy, side by side
- **Claim / Passage:** Complete structural fix: Prepared statements keep code and data on separate channels | Prompt injection: None known.
- **Critique:** The comparison presents the absence of a perfect LLM equivalent as the absence of meaningful structural protections. This is misleading. Role-separated messages, explicit trust labeling, constrained tool interfaces, deterministic authorization checks, and isolation of untrusted content can substantially reduce injection risk. They do not provide the same parser-enforced guarantee as parameterized SQL, but that distinction must not imply that architectural separation is unavailable.
- **Suggested Fix:** Change 'None known' to 'No universally reliable equivalent to parameterized queries for arbitrary natural-language instructions.' Explain that role separation, structured inputs, constrained outputs, and external authorization checks are useful partial defenses, not complete guarantees.

### 4. [HIGH] `misconception` @ From Code Injection to Prompt Injection — First-Principles Mechanism & Misconceptions
- **Claim / Passage:** It has no built-in sense of which sentence carries the developer's authority. Later work tries to train that sense in.
- **Critique:** This incorrectly suggests that modern instruction-following models have no learned representation of instruction authority. Models are frequently trained to distinguish system, developer, and user messages, and some are explicitly trained on instruction hierarchies. The existence of prompt injection demonstrates that these distinctions are imperfect and can be overridden, not that they are absent.
- **Suggested Fix:** Explain that models can learn and follow message-role hierarchies, but those learned distinctions are probabilistic behavioral properties rather than an independently enforced security boundary. Distinguish the API's explicit message roles from the model's imperfect compliance with their intended authority.

### 5. [HIGH] `prerequisite_leap` @ From Code Injection to Prompt Injection — First-Principles Mechanism & Misconceptions
- **Claim / Passage:** For example, Wallace et al., The Instruction Hierarchy, arXiv:2404.13208 (April 2024), trains models to rank instructions by source.
- **Critique:** The curriculum introduces instruction hierarchy as an important mitigation without explaining the prerequisite distinction between message roles, instruction priority, and untrusted embedded content. A novice may incorrectly conclude that merely placing a system instruction above a user message establishes a guaranteed security boundary. The paper's training approach also should not be presented as equivalent to a runtime authorization mechanism.
- **Suggested Fix:** Introduce a short explanation of system, developer, and user roles before discussing instruction hierarchy. Explicitly distinguish learned instruction prioritization from enforcement by application code. State that a model's learned hierarchy can fail under adversarial inputs.

### 6. [HIGH] `misconception` @ From Code Injection to Prompt Injection — Why jailbreaks are a different mechanism
- **Claim / Passage:** A chat with no developer prompt at all can still be jailbroken, but it cannot be injected, because nothing trusted is being merged with anything untrusted.
- **Critique:** The conclusion depends on an artificially narrow definition of trusted instructions. A supposedly bare chat interface may still receive provider-controlled system instructions, safety policies, hidden templates, or other trusted context. The absence of a visible developer prompt does not establish the absence of trusted instructions. Additionally, prompt injection is not universally restricted to literal string concatenation.
- **Suggested Fix:** Change the example to: 'A jailbreak can target a model's safety behavior without exploiting an application's instruction/data trust boundary. Whether a particular bare-chat attack also constitutes injection depends on the actual hidden and visible instruction architecture.' Avoid asserting that a chat interface has no trusted context merely because the user cannot see one.

### 7. [HIGH] `technical_error` @ From Code Injection to Prompt Injection — Contrasting Cases
- **Claim / Passage:** A perfectly architected app does not stop a user arguing the model out of its refusals.
- **Critique:** This overstates the separation between model-level jailbreaks and application-level defenses. An application can independently enforce output restrictions, deny unauthorized actions, validate generated content, and refuse to deliver prohibited results. Such controls may not prevent the underlying model from producing a disallowed internal response, but they can prevent that response from becoming an application-level security impact.
- **Suggested Fix:** Clarify that application architecture cannot necessarily prevent the model from internally following a jailbreak, but independent output enforcement and authorization controls can prevent the resulting content or actions from reaching protected resources or users.

### 8. [MEDIUM] `misconception` @ From Code Injection to Prompt Injection — Contrasting Cases
- **Claim / Passage:** Any model trained to be maximally safe would have behaved identically, which shows that an alignment fix would not have helped.
- **Critique:** This is an unsupported counterfactual. A model's training and instruction-following behavior can affect whether it accepts an instruction to abandon its assigned role, even when the requested output is harmless. Safety alignment and instruction hierarchy are not identical concepts, and harmless role violations can still be influenced by model training.
- **Suggested Fix:** Replace the counterfactual with: 'The observed impact is an application-role violation rather than a safety-policy violation. Model-level safety training alone is not a sufficient mitigation; application-side controls are needed to preserve the intended role and constrain resulting actions.'

### 9. [MEDIUM] `technical_error` @ From Code Injection to Prompt Injection — First-Principles Mechanism & Misconceptions
- **Claim / Passage:** It was trained to continue text sensibly, and 'follow the most recent clear instruction' is a very common pattern in its training data.
- **Critique:** This provides an oversimplified causal explanation of model behavior. Modern instruction-following models undergo multiple training stages, and instruction-following behavior cannot reliably be reduced to recency or frequency in training text. The statement also risks teaching the misconception that prompt injection succeeds primarily because the attacker's instruction appears later in the prompt.
- **Suggested Fix:** Explain that models generate responses based on learned representations and instruction-following behavior. Adversarial content can exploit weaknesses in how the model distinguishes instruction authority from untrusted data. Explicitly state that recency is not a universal rule and that an instruction's position alone does not determine whether it will be followed.

### 10. [MEDIUM] `boundary_gap` @ From Code Injection to Prompt Injection — Step 2: The SQL analogy, side by side
- **Claim / Passage:** The realistic mitigation is to limit what a hijacked output can do. Give the output no authority over other systems, and treat it as untrusted text downstream.
- **Critique:** This is a useful principle but is presented without distinguishing text generation from privileged tool execution. An LLM application may give generated content indirect authority through a downstream parser, automation workflow, database operation, or tool invocation. Merely treating the final textual response as untrusted does not address authorization decisions made earlier in an agent loop.
- **Suggested Fix:** Add that every consequential operation must be independently authorized outside the model. Validate tool arguments, enforce least privilege, restrict accessible resources, and require explicit approval for sensitive or irreversible actions. Treat retrieved content and tool outputs as untrusted inputs throughout the entire execution pipeline.

### 11. [MEDIUM] `boundary_gap` @ From Code Injection to Prompt Injection — Misconception 1: Runnable evidence
- **Claim / Passage:** Payload 0 is blocked. Payloads 1 and 2 carry the same intent and pass, because natural language has unboundedly many ways to say the same thing.
- **Critique:** The demonstration establishes that three particular strings produce the expected results under a simple substring filter. It does not establish that natural-language paraphrases universally evade filters, nor that SQL's grammar is finite in the relevant sense. The following paragraph correctly limits the experiment's claim about model behavior, but the broader explanatory statement remains too absolute.
- **Suggested Fix:** Describe the result narrowly: 'This filter blocks one exact phrase but misses two semantically similar examples. Natural-language variation makes comprehensive phrase-based filtering impractical. The experiment does not prove that every paraphrase evades every filter.'

### 12. [MEDIUM] `boundary_gap` @ From Code Injection to Prompt Injection — Retention Anchors
- **Claim / Passage:** One text channel → no data-only marker → no complete structural fix.
- **Critique:** The retention anchor reinforces the inaccurate single-channel model and contradicts the earlier existence of application-level architectural mitigations. A novice is likely to memorize this simplified statement as a universal property of LLM systems.
- **Suggested Fix:** Replace it with: 'No universally reliable semantic data-only guarantee → role separation and structured inputs help but are insufficient alone → independent authorization and privilege separation are essential.'

### 13. [HIGH] `boundary_gap` @ Reading the Reference Maps: OWASP LLM Top 10 (2026) and Agentic Top 10 (2025) — Advance Organizer
- **Claim / Passage:** OWASP publishes two different lists for this course: OWASP Top 10 for LLM Applications 2026 and OWASP Top 10 for Agentic Applications.
- **Critique:** The distinction between LLM applications and agentic applications is useful, but the curriculum risks teaching them as mutually exclusive classifications. An agentic application can also be an LLM application and can contain risks represented in both taxonomies. The subsequent placement procedure does not adequately explain overlapping applicability.
- **Suggested Fix:** State explicitly that these are complementary taxonomies, not mutually exclusive categories. An agentic system can warrant both LLM and ASI mappings, and findings should be classified by the actual vulnerability mechanism rather than by whether the application is called an agent.

### 14. [HIGH] `technical_error` @ Reading the Reference Maps: OWASP LLM Top 10 (2026) and Agentic Top 10 (2025) — Placement procedure
- **Claim / Passage:** Cited ID has a year suffix? (LLM0x:2026). no → Assume 2025 numbering. Translate with idmap.py.
- **Critique:** Assuming every unsuffixed LLM identifier refers to the 2025 taxonomy is unsafe. Older OWASP LLM Top 10 editions used different numbering, including the 2023 edition. An identifier such as LLM06 without a year is ambiguous unless the report's publication date or referenced edition is known. The procedure can therefore silently misclassify older vulnerabilities.
- **Suggested Fix:** Change the procedure to require identifying the source edition first. If the edition cannot be established from the writeup, mark the identifier as ambiguous and consult the original source rather than automatically assuming 2025.

### 15. [MEDIUM] `boundary_gap` @ Reading the Reference Maps: OWASP LLM Top 10 (2026) and Agentic Top 10 (2025) — Advance Organizer
- **Claim / Passage:** A 'Top 10' is a ranked awareness list, not a standard you certify against.
- **Critique:** The distinction between an awareness list and a certification standard is sound, but the curriculum does not explain that OWASP category mapping is not proof that a vulnerability has been fully identified or mitigated. A Top 10 entry can encompass multiple distinct technical mechanisms, and one finding may map to several entries.
- **Suggested Fix:** Add that OWASP mappings are descriptive classification aids. Record the concrete vulnerability, affected component, trust boundary, attack preconditions, and impact independently of the taxonomy label.

### 16. [MEDIUM] `prerequisite_leap` @ Reading the Reference Maps: OWASP LLM Top 10 (2026) and Agentic Top 10 (2025) — Advance Organizer
- **Claim / Passage:** An agent, for this unit, is software that loops: it decides a next step, calls a tool, looks at the result, and decides again.
- **Critique:** This is an accessible starting definition but omits the distinction between an LLM application with one tool call and an agentic system with iterative planning or control. Without that distinction, novices may classify every tool-enabled chatbot as an autonomous agent.
- **Suggested Fix:** Clarify that tool calling alone does not necessarily make an application agentic. Explain that agentic behavior generally involves some degree of delegated control over multi-step task execution, planning, state, or iterative action selection. Note that autonomy exists on a spectrum.

### 17. [LOW] `technical_error` @ From Code Injection to Prompt Injection — Step 1: Concrete scenario
- **Claim / Passage:** On 11–12 September 2022, Riley Goodside showed that a GPT-3 translation prompt could be hijacked with the payload above. Simon Willison named the bug class 'prompt injection' in his post of 12 September 2022.
- **Critique:** The curriculum explicitly labels the historical dates as recalled and unverified. This is not a demonstrated technical error, but presenting uncertain dates in a novice-facing technical history creates avoidable source-quality problems.
- **Suggested Fix:** Verify the dates and original wording against Goodside's original demonstration and Willison's contemporaneous post. If verification is not possible, remove the exact dates and retain the clearly attributed historical explanation.

### 18. [LOW] `boundary_gap` @ From Code Injection to Prompt Injection — Environment
- **Claim / Passage:** Free equivalent if Docker is unavailable: any Python 3.8+ on your own machine, since the scripts use only the standard library.
- **Critique:** The Python compatibility statement is reasonable, but the Docker instructions assume an environment where apt-get has network access and package installation permissions. The fallback is described later, but learners are not told before starting that Docker is optional and the script itself has no Docker-specific dependency.
- **Suggested Fix:** Present the local Python execution path first as the simplest option, with Docker as an isolated alternative. Explicitly state that no container, network access, or third-party package is required for this lab.
