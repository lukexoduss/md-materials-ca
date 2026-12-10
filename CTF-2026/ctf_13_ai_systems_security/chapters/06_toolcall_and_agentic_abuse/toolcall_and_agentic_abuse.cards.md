---
deck: Tech::CA-CTF::ctf_13_ai_systems_security
tags: [weave, ch06]
status: draft
---

<!-- anki-mod: 1796868601 -->
<!-- anki-hash: e6a0529c6a -->
<!-- anki-id: 1796868601165 -->
<!-- status: approved -->
Q: [Ch06 / Agent Goal Hijack] Why does an Agent Goal Hijack cause damage even though the attacker never holds any credentials?  
A: The agent executes the attacker's redirected plan using the agent's own legitimate permissions.  
Extra: The attacker only needs to influence the planner's goal or tool choice through context; the privilege is borrowed from the agent.
---
<!-- anki-mod: 1796868601 -->
<!-- anki-hash: 69bac60776 -->
<!-- anki-id: 1796868601486 -->
<!-- status: approved -->
Q: [Ch06 / Excessive Agency vs Agent Goal Hijack] How does Excessive Agency differ from Agent Goal Hijack in terms of what each one names?  
A: Excessive Agency is the standing condition (too much functionality, permission, or autonomy relative to oversight). Goal Hijack is the attack that exploits it by redirecting the agent.  
Extra: Hijack supplies the trigger; excessive agency determines how bad the outcome is.
---
<!-- anki-mod: 1796868601 -->
<!-- anki-hash: 1c19c318bf -->
<!-- anki-id: 1796868601610 -->
<!-- status: approved -->
Q: [Ch06 / Excessive Agency, causal edge] Trace the chain from untrusted content to realized damage in an agent.  
A: Untrusted content in context → attacker influences the planner's tool/action selection → the highest-blast-radius action reachable from that selection sets the realized damage.  
Extra: Damage is bounded by the worst reachable action, not by what the attacker could write in the content.
---
<!-- anki-mod: 1796868601 -->
<!-- anki-hash: 219b251fbc -->
<!-- anki-id: 1796868601733 -->
<!-- status: approved -->
Q: [Ch06 / Excessive Agency, refuted misconception] Why does "agency risk scales with the number of tools granted" fail, and what rule replaces it?  
A: In the GitHub MCP case, two capabilities (broad cross-repo read plus public PR write) produced the whole incident regardless of the other low-impact tools. Replacement rule: ask what the worst reachable action is, not how many actions exist.  
Extra: Counting tools measures surface area; the incident was determined by the single most dangerous reachable combination.
---
<!-- anki-mod: 1796868601 -->
<!-- anki-hash: bf36ba1454 -->
<!-- anki-id: 1796868601857 -->
<!-- status: approved -->
Q: [Ch06 / Excessive Agency, transfer] You are asked to review an agent that has 15 tools. What is your first audit question?  
A: Which reachable action or combination has the highest blast radius, and can attacker-influenced context reach it?  
Extra: Start from the worst reachable outcome, then check whether the planner's choice can be steered toward it.
---
<!-- anki-mod: 1796868601 -->
<!-- anki-hash: c548a4d0c0 -->
<!-- anki-id: 1796868601989 -->
<!-- status: approved -->
Q: [Ch06 / Code-Execution Chains, decision trigger] What should you do the moment a component is described as "turn text into code, then run it," even for a narrow purpose like "just math"?  
A: Treat it as a code-execution sink until you have personally read the line that runs the code.  
Extra: A narrow stated purpose describes intent, not what the interpreter can actually reach.
---
<!-- anki-mod: 1796868602 -->
<!-- anki-hash: b4185050eb -->
<!-- anki-id: 1796868602119 -->
<!-- status: approved -->
Q: [Ch06 / Code-Execution Chains, invariant] Why can a system prompt or prompt template never fix a code-execution sink?  
A: A prompt is an instruction to the model, not an enforcement mechanism on the interpreter; they are different components.  
Extra: Injected or adversarial text can still make the model emit code, and the interpreter runs whatever it receives.
---
<!-- anki-mod: 1796868602 -->
<!-- anki-hash: 9eda5faa2b -->
<!-- anki-id: 1796868602237 -->
<!-- status: approved -->
Q: [Ch06 / Code-Execution Chains, grammar vs namespace] What is the difference between restricting grammar and restricting namespace, and which one closes a code-execution sink?  
A: Grammar restriction limits the kind of code allowed (statement vs expression, `exec` vs `eval`). Namespace restriction limits which names, modules, and builtins are reachable. Only namespace restriction closes the sink.  
Extra: An expression such as `__import__(...)` is still valid under `eval`, so grammar limits alone leave full reach.
---
<!-- anki-mod: 1796868602 -->
<!-- anki-hash: 76134e4736 -->
<!-- anki-id: 1796868602364 -->
<!-- status: approved -->
Q: [Ch06 / Code-Execution Chains, error trap] Why is a diff that swaps `exec()` for `eval()` not a real fix?  
A: `eval` still executes attacker-influenced expressions, and a single `__import__(...)` expression reaches arbitrary modules.  
Extra: The change narrows grammar but leaves the namespace fully open.
---
<!-- anki-mod: 1796868602 -->
<!-- anki-hash: 1563f23943 -->
<!-- anki-id: 1796868602494 -->
<!-- status: approved -->
Q: [Ch06 / Code-Execution Chains, sibling chains] CVE-2023-29374 and CVE-2023-36095 are four months apart in different LangChain components. What does that teach about patching?  
A: A patch in one chain does not protect sibling chains built on the same design pattern.  
Extra: The shared bug is the design (model output to interpreter, no sandbox), so the same flaw reappears wherever it is repeated.
---
<!-- anki-mod: 1796868602 -->
<!-- anki-hash: 2c0db2a6cc -->
<!-- anki-id: 1796868602613 -->
<!-- status: approved -->
Q: [Ch06 / Code-Execution Chains, transfer] You see model output flowing to an interpreter with no sandbox boundary. How do you classify it, and where must the mitigation live?  
A: It is a remote code execution risk, not a chat-content bug, and the mitigation must sit on the interpreter side (sandbox, namespace restriction), not in the prompt.  
Extra: The pattern to name is model-output-to-interpreter escalation plus a missing sandbox boundary.
---
<!-- anki-mod: 1796868602 -->
<!-- anki-hash: 7227c2fc3d -->
<!-- anki-id: 1796868602735 -->
<!-- status: approved -->
Q: [Ch06 / Lethal Trifecta] What are the three legs of the lethal trifecta, and what is the correct unit of analysis?  
A: Untrusted content in, private data readable, and egress to an attacker-readable place, assessed per context window or session rather than for the whole app.  
Extra: An exfiltration pipeline only matters if all three legs coexist in the same session the injected text can steer.
---
<!-- anki-mod: 1796868602 -->
<!-- anki-hash: 69f03d7ff3 -->
<!-- anki-id: 1796868602863 -->
<!-- status: approved -->
Q: [Ch06 / Lethal Trifecta, causal edge] Why can a chain of individually ordinary tools exfiltrate data when no single tool looks dangerous?  
A: The model follows injected text and composes the tools, so the harm exists only in the combination and no single tool sees the whole chain.  
Extra: Per-tool review misses it; audit combinations within one session.
---
<!-- anki-mod: 1796868602 -->
<!-- anki-hash: 1e8ebe012c -->
<!-- anki-id: 1796868602987 -->
<!-- status: approved -->
Q: [Ch06 / Lethal Trifecta, boundary] Does restricting egress to an allow-listed destination remove the egress leg?  
A: No. An allow-listed destination can still be an attacker-readable place, so it remains a valid egress leg.  
Extra: What matters is whether the attacker can read what lands there, not whether the destination is approved.
---
<!-- anki-mod: 1796868603 -->
<!-- anki-hash: e9f40e8073 -->
<!-- anki-id: 1796868603113 -->
<!-- status: approved -->
Q: [Ch06 / Lethal Trifecta, refuted misconception] Why does "sandbox or remove the scary-looking tool" fail as a trifecta defense, and when does a sandbox actually count?  
A: The risk lives in tool combinations, so removing one tool may leave the other legs intact. A sandbox only counts if it strips a leg from the session.  
Extra: Judge any control by which leg it removes; if it removes none, the pipeline can still complete.
---
<!-- anki-mod: 1796868603 -->
<!-- anki-hash: 7b311ea541 -->
<!-- anki-id: 1796868603235 -->
<!-- status: approved -->
Q: [Ch06 / Lethal Trifecta vs alignment] Why does "aligned models will refuse" not apply to trifecta attacks?  
A: Prompt injection is not jailbreaking: the model is following instructions that appear in its context, so refusal training does not address it.  
Extra: The alignment-fix applicability test fails here because nothing in the injected text looks like a policy violation to the model.
---
<!-- anki-mod: 1796868603 -->
<!-- anki-hash: eeab411a9b -->
<!-- anki-id: 1796868603359 -->
<!-- status: approved -->
Q: [Ch06 / Lethal Trifecta vs state-changing actions] If a session lacks one trifecta leg, why is it still not automatically safe?  
A: State-changing actions are a separate risk axis, so an agent can do harm by acting even when no data can be exfiltrated (the point of Meta's 2025-10-31 Agents Rule of Two).  
Extra: Trifecta absence rules out one exfiltration pattern, not every injection consequence.
