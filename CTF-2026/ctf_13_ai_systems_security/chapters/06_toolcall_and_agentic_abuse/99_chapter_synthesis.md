## Chapter 6 Synthesis: Tool-Call and Agentic Abuse

> **Honesty labels (per your directive):** I cannot independently verify the source pins or claims in the anchors you supplied. I used them as given and did not alter them. The practice scenarios below are constructed by me, not real incidents. [Inference] The reasoning in the answers is my own application of your anchors and is not sourced. Any statement about how LLMs behave is [Inference], based on observed patterns. [Unverified] Your anchor text cuts off mid-row at the "Agents Rule of Two" pin (2025-10-31), so I used only what the anchors say about it: state-changing actions are a separate axis. If you want more on it, please paste the rest of that row.

### Cross-Unit Mental Model Map

Vocabulary used in the map: the **planner** is the part of the agent that decides which tool to call next. **Blast radius** is the worst damage a single action could do. **Sink** is a component where dangerous things happen, such as an interpreter that runs code.

```mermaid
flowchart TD
  X["Excessive Agency (LLM03:2026): too much functionality, permission, or autonomy"] --> D["Set of reachable actions and permissions"]
  U["Untrusted content enters the context window"] --> B["Planner picks tools and actions"]
  B --> C["Agent Goal Hijack (ASI01): goal, plan, or tool choice redirected"]
  C --> D
  D --> E{"Which reachable action has the highest blast radius?"}
  E -->|"An interpreter"| F["Code-execution chain: model output goes to interpreter, leading to RCE"]
  E -->|"Read plus outbound channel"| G["Lethal trifecta: U + P + E leads to exfiltration"]
  E -->|"A state-changing tool"| H["State-change damage, a separate axis from the trifecta"]
  F --> I["Fix on the interpreter side: restrict namespace, add a sandbox boundary"]
  G --> J["Remove a leg: strip U, P, or E"]
  H --> K["Reduce what the action is allowed to do"]
  PR["Prompt, template, or persona instruction"] -.->|"instructs the model, does not enforce on the interpreter"| F
```

How to read it:

1. **Excessive Agency** is the standing condition: how much the agent is allowed to do.
2. **Agent Goal Hijack** is the attack path: untrusted content steers the planner.
3. The two meet at **"which reachable action is worst?"**, which is the repaired rule from Unit 1.
4. That worst action then falls into one of three shapes, and each shape has its fix on a different side of the diagram.

### Side-by-Side Discrimination Table

| Pair (easily confused) | Reach for the **first** when… | Reach for the **second** when… | Failure mode if you mix them up |
| --- | --- | --- | --- |
| **Excessive Agency** vs **Agent Goal Hijack** | You are auditing what the agent *is allowed* to do (tools, permissions, autonomy). [Inference] This is the standing condition. | You are tracing how an attacker *steers* the agent using planted content. [Inference] This is the attack event. | You tighten permissions but never ask where untrusted text enters, or you hunt for injections but never shrink the agent's reach. |
| **Counting tools** vs **Worst reachable action** | (Refuted) never as your risk measure. | Always: ask what the worst reachable action is. | You approve a 15-tool agent because 13 tools are harmless, and miss the two that caused the GitHub MCP incident. |
| **Code-execution sink** vs **Lethal trifecta** | The reachable high-blast-radius action is an interpreter (text turned into code, then run). | Ordinary tools *combine* to leak data: U (untrusted in), P (private readable), E (egress to an attacker-readable place). | You search for a scary-looking tool when the leak comes from a safe-looking combination, or you audit combinations when the real hole is a single `exec`/`eval` line. |
| **Restricting grammar** vs **Restricting namespace** | (Insufficient alone) `exec` to `eval`, statement vs expression. | You control which names, modules, and builtins are reachable. Only this closes a code-execution sink. | You credit an `exec()` to `eval()` diff as "fixed", yet a single `__import__(...)` expression still works. |
| **Prompt/persona instruction** vs **Interpreter-side enforcement** | You want to shape what the model *tends* to write. | You need a guarantee about what can *run*. | You write "only do math" in the prompt and believe the interpreter is restricted. The prompt is an instruction to the model, not a control on the interpreter. |
| **Prompt injection** vs **Jailbreaking** | Hidden instructions arrive inside content the agent reads (web page, email, ticket). | A user directly tries to talk the model out of its rules. | You rely on "aligned models refuse", but the alignment-fix applicability test does not apply to injection. |
| **Sandbox that removes a leg** vs **Sandbox that removes none** | The sandbox strips U, P, or E (for example, no network egress). | The sandbox just wraps the tool while all three legs stay. | You ship a sandboxed interpreter that can still read private files and reach the internet, and the pipeline still completes. |
| **Trifecta complete** vs **Trifecta absent** | All three legs are present in one context window or session. | One or more legs are missing. | You conclude "no trifecta means safe". State-changing actions are a separate axis (Meta, 2025-10-31). |
| **Patched chain** vs **Sibling chain** | You fixed the specific component named in the CVE. | Another component shares the same design pattern. | You assume the April fix covered everything, but CVE-2023-29374 (April) and CVE-2023-36095 (August) are the same bug in two different LangChain components. |

### Interleaved Practice Set

> [!question] **Problem 1 — The "ticket helper"**  
> A company builds an agent with 12 tools. Eleven are low-impact (formatting, date lookup, spell check, and so on). The twelfth is `send_email(to, body)`, which can email any address. The agent also reads (a) incoming customer tickets, which anyone can write, and (b) an internal customer database.  
> (a) The reviewer says "only one tool in twelve is risky, so the risk is small." Which refuted misconception is this, and what question replaces it?  
> (b) Name the three trifecta legs here and say which tool or source supplies each.  
> (c) Name one change that stops this exfiltration pipeline from completing.

> [!check]- Answer & Why  
> **(a)** This is "agency risk scales with the number of tools granted", refuted by the GitHub MCP case. There, exactly two capabilities (broad cross-repo read plus public PR write) produced the whole incident regardless of the other tools. The repaired rule is to ask *what the worst reachable action is*, not how many actions exist.  
> **(b)** **U** (untrusted content in): customer tickets. **P** (private data readable): the internal customer database. **E** (egress to an attacker-readable place): `send_email` to any address. Note that the unit of analysis is one context window or session, so all three must be reachable in the same session.  
> **(c)** Remove any one leg. For example, remove `send_email`'s ability to reach arbitrary addresses (E), stop the agent from reading the database in the same session as ticket text (P), or stop untrusted ticket text from entering that context (U). Caution: "only allow certain destinations" helps only if the allowed destinations are not attacker-readable. An allow-listed destination is still a valid E leg.

> [!question] **Problem 2 — The "just math" fix**  
> A team's calculator component turns the user's question into Python and runs it with `exec()`. After reading about a CVE, a developer (1) changes `exec()` to `eval()` and (2) adds to the system prompt: "You only write arithmetic. Never import anything."  
> (a) Is the component now safe? Explain using the two invariants from the code-execution unit.  
> (b) What is the pattern name to recall, and where must the mitigation live?  
> (c) The team has a second component that "writes a small program to answer the question, then runs it." The developer says, "We already patched that bug." Respond.

> [!check]- Answer & Why  
> **(a)** No. Invariant 1: a system prompt is an *instruction to the model*, never an *enforcement mechanism on the interpreter*, so line (2) restricts nothing that runs. Invariant 2: restricting *grammar* (`exec` to `eval`, statement vs expression) is not restricting *namespace*. The anchors confirm a single `__import__(...)` expression still works under `eval`, so line (1) is the error trap of crediting an `exec` to `eval` diff as "fixed".  
> **(b)** *Model-output-to-interpreter escalation* plus *missing sandbox boundary*. If both are present you are looking at an RCE, not a chat-content bug. The mitigation belongs on the interpreter side of the diagram (which names, modules, and builtins are reachable), never the prompt side.  
> **(c)** Decision trigger: any component whose job is "turn text into code, then run it" is a code-execution sink until you have personally read the line that runs it, however narrow the stated purpose sounds. A patch in one chain does not protect a sibling with the same design pattern. CVE-2023-29374 (April) and CVE-2023-36095 (August) show the same bug, four months apart, in two different LangChain components.

> [!question] **Problem 3 — The sandboxed analyst**  
> An agent browses web pages (any site), can read the user's private files, and has a Python tool. To "be safe", the team runs the Python tool in a sandbox. The sandbox still has outbound internet access, and the user's files are mounted inside it.  
> (a) Does the sandbox count as a mitigation under the trifecta checklist? Why or why not?  
> (b) What *would* count?  
> (c) A teammate says, "Our model is well aligned and will refuse suspicious instructions anyway." Which refuted misconception is this?

> [!check]- Answer & Why  
> **(a)** Not as a trifecta mitigation. A sandbox only counts if it strips a leg. Here U (web pages), P (mounted private files), and E (outbound internet) all remain, so the pipeline can still complete. [Inference] The sandbox may still help with the *code-execution* concern, but that is a different question from the trifecta.  
> **(b)** Anything that removes a leg in the same session: cut outbound network access from the sandbox (E), don't mount private files there (P), or don't let untrusted web content share a session with the other two (U). Remember that one tool can carry multiple legs, so check what the Python tool actually reaches, not just its name.  
> **(c)** "Aligned models refuse." Injection is not jailbreaking, and the alignment-fix applicability test does not apply. Hidden instructions inside content the agent reads are a different problem from a user asking the model to break its rules.

> [!question] **Problem 4 — "No trifecta, so we're fine"**  
> An agent reads inbound customer emails (anyone can write them). It has no access to private data and no outbound messaging. It does have an `issue_refund(order_id, amount)` tool with no upper limit.  
> (a) Is the lethal trifecta complete here?  
> (b) Is the agent therefore safe? Use the chapter's two key ideas to answer.  
> (c) Which OWASP entries from this chapter describe what could go wrong, and how do they differ?

> [!check]- Answer & Why  
> **(a)** No. U is present (inbound emails), but P and E are absent, so the specific exfiltration pipeline cannot complete.  
> **(b)** Not safe. First, "trifecta absent means safe" is a refuted misconception, because state-changing actions are a separate axis (Meta, 2025-10-31). Second, the repaired rule: ask the worst *reachable* action. Untrusted content in context makes the planner's tool selection attacker-influenced, and the highest-blast-radius tool reachable from that selection (an unlimited refund) determines the realized damage. This follows the causal edge from Unit 1.  
> **(c)** **Agent Goal Hijack (ASI01)** is the attack: planted email text redirects the agent's goal, plan, or tool choice while it spends its own legitimate permissions. **Excessive Agency (LLM03:2026)** is the over-grant: an uncapped refund tool is more functionality, permission, or autonomy than oversight supports. [Inference] Fixing the second shrinks what the first can do.

### Novel Transfer Challenge

> [!question] **A meeting-notes assistant (constructed scenario, not a real incident)**  
> A company deploys an assistant that, each morning, (1) reads the day's calendar invites, including the description field, which external attendees can edit; (2) can read documents in the employee's work drive; (3) can post summaries to a team chat channel that includes external guests; and (4) has an "analysis" tool that writes and runs Python to crunch numbers from the documents.  
> Answer in order:
>
> 1. Which trifecta legs are present, and where? Is any tool carrying more than one leg?
> 2. Where does a goal hijack enter, and which reachable action has the highest blast radius?
> 3. A colleague proposes: "Add 'never run code from invites' to the system prompt and sandbox the analysis tool." Evaluate each half.
> 4. What single change would you make first, and what question confirms it worked?

> [!check]- Answer & Why  
> **1.** **U:** calendar invite descriptions, since external attendees can write them. **P:** the work drive documents. **E:** the team chat channel with external guests, which is an attacker-readable place if the attacker is, or can reach, a guest. The analysis tool may add a second path if it has network access. All three sit in one morning session, which is the unit of analysis.  
> **2.** The hijack enters through the invite text, so the planner's tool selection becomes attacker-influenced. Two candidates for highest blast radius: the chat post (exfiltration by composition: no single tool sees the chain, because reading a doc and posting a summary are each ordinary), and the Python tool (the code-execution sink, since "turn text into code, then run it" is a sink until you've read the line that runs it). Which is *worst* depends on facts not given, such as what the interpreter's namespace and network reach are. I cannot verify that from the scenario, so I would ask for it rather than guess.  
> **3.** *Prompt half:* a prompt line is an instruction to the model, not an enforcement mechanism on the interpreter or on the chat tool, so it removes no leg and closes no sink. *Sandbox half:* it counts only if it strips a leg or restricts namespace. A sandbox that can still read the drive and reach the network changes nothing about the trifecta. Also, even a good sandbox on the analysis tool does not touch the chat-post path.  
> **4.** Likely first change: remove a leg in a way that is enforced outside the model. For example, do not let the session that reads external-editable invite text also hold drive-read and external-guest posting, or restrict where the assistant can post. Per the anchors, remove-a-leg works because that pipeline then cannot complete, and an allow-list that still includes an attacker-readable destination does not count. [Inference] Confirming question: "After this change, is there any path in one session where untrusted text, private data, and an attacker-readable destination are all reachable?" Then re-ask the repaired rule: what is the worst reachable action now?
