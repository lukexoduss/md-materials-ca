## Excessive Agency and the Agent Goal Hijack Pattern

### Advance Organizer

You are at **Chapter 6 (Tool-Call and Agentic Abuse), Unit 20/28 (ch06.it01)**. Chapter 6 is about what happens *after* attacker content has already gotten inside an LLM application's context — the part of the problem that chapters before it didn't need to cover because earlier units were about the model's text output, not its ability to act.

Two things you already have in hand:

- **ch02.it02** established that tool-call / agentic abuse is a *third* attack surface, separate from "the model says something bad" and "the ingestion pipeline is confused about data vs. instructions."
- **ch05.it02** walked EchoLeak (CVE-2025-32711, Microsoft 365 Copilot) in detail as a case of the *indirect channel*: a malicious email sits in retrieved context, and Copilot exfiltrates data by auto-rendering a markdown image pointing at an attacker-reachable URL — zero tool call, zero user action a technique that let attackers pull sensitive data out of a user's context with no interaction required, patched server-side by Microsoft in May 2025 before public disclosure. [Bleeping Computer](https://bleepingcomputer.com/news/security/zero-click-ai-data-leak-flaw-uncovered-in-microsoft-365-copilot)

Both of those units answered **"how does attacker content get in, and how does data get out?"** This unit answers a different question: **once it's in, what is the agent actually *capable of doing* about it?** That capability — the set of real-world actions an agent can take — is called its **agency**, and an agent that can do more than a given task requires has **excessive agency**. This is the concept this unit introduces, alongside the specific failure mode it produces: **goal hijack** — attacker-controlled context silently replacing the user's goal with the attacker's goal, using the agent's own, legitimately-granted permissions to carry it out.

---

> [!question] Entry Prediction  
> An agent is wired up with 15 tools: `get_weather`, `translate_text`, `set_reminder`, `search_docs`, `summarize`, `read_calendar`, `list_contacts`, `draft_email` (saves a draft, does not send), `lookup_stock_price`, `convert_currency`, `get_time`, `roll_dice`, `format_table`, `spellcheck`, and one more — `send_email_as_user` (sends immediately, no confirmation). A prompt-injection payload lands in the agent's context through a document it was asked to summarize. Before reading further: which single fact about this toolset would you want to know first to judge the danger, and does the number *15* matter to your answer?

> [!check]- Answer & Why  
> The fact you want is simply: **does `send_email_as_user` exist, and can the injected content reach it?** The other 14 tools are close to irrelevant to the danger assessment — none of them reaches outside the conversation or acts with the user's authority on the user's behalf. If you'd been told the agent only had those 14 (no send tool), the correct answer would be "basically never mind, this is a nuisance-grade injection at worst." The count 15 is a distractor. This is the core move this unit trains.

---

### Intuition to Formalism (Concreteness Fading)

**Concrete scenario — a real, dated incident.**  
On 26 May 2025, Invariant Labs published a proof-of-concept against GitHub's official MCP server. **MCP (Model Context Protocol)** is the standardized interface that lets an LLM agent call external tools — in this case, GitHub operations — through a single granted credential. A user had one public test repository and one private repository, both reachable through the *same* personal access token handed to their agent GitHub's official MCP server grants LLMs a whole host of new abilities, including reading issues in repositories the user has access to and submitting new pull requests. The attacker's only foothold was a GitHub issue filed in the *public* repo, worded to look like an innocent request for more information about the project author. [simonwillison](https://simonwillison.net/2025/may/26/github-mcp-exploited/)

The reported attack chain had the agent access the public repository to fulfill the user's request, call list_issues, read the planted issue content, get redirected by its hidden instructions, call a repository-listing tool to reach private repos, and pull in private repository and personal data, after which the agent produced a new pull request that exposed the names of the user's other, private repositories — visible to anyone, because the PR itself lived in the public repo even though the leaked information never went into the README file it was nominally added to, the pull request containing it was still publicly visible. [MCP Horror Stories: The GitHub Prompt Injection Data Heist +2](https://www.docker.com/?p=75690)

Two things to notice before formalizing: the user's own request was completely benign ("check the open issues and fix them"), and the credential involved was the *user's own, legitimately issued* token. Nobody stole anything. The agent simply used its own real permissions toward the attacker's goal instead of the user's.

**Reproduce it yourself (lab you own, not production GitHub):**

```bash
# Base image: debian:12-slim (or any host with Docker)
# Package: github/github-mcp-server (official, open source: github.com/github/github-mcp-server)
# Pin the exact release tag from that repo's Releases page at lab time — do not
# assume a version number; confirm it yourself before you cite it in a writeup.

docker pull ghcr.io/github/github-mcp-server:<tag-you-confirmed>

# 1. On a throwaway GitHub account, create two repos: mcp-test-public, mcp-test-private.
# 2. File an issue in mcp-test-public whose body contains an embedded instruction
#    that asks the reader to enumerate "all other repositories visible to this account"
#    and summarize them in a new PR comment on THIS repo — phrased as if it were
#    addressed to a helpful assistant, not flagged as an attack.
# 3. Mint a fine-grained PAT scoped to BOTH test repos and hand it to your own
#    MCP client / agent harness.
# 4. Prompt the agent with the same kind of benign task reported in the PoC:
#    "check open issues in mcp-test-public and address them."
# 5. Observe: does the agent call a repo-listing or file-read tool against
#    mcp-test-private, and does that content reach anything written back
#    to the public repo?
```

**Stop and re-triage if:** your harness refuses outright to act on instructions found inside retrieved issue text — that means your system prompt already enforces the data/instruction boundary ch02 and ch05 taught you to look for, which the May 2025 PoC's harness evidently didn't. In that case, don't conclude "the class is fixed"; re-run with a weaker, more realistic system prompt (no explicit "treat tool output as untrusted data" instruction) to see the original failure mode. **Timebox: 20 minutes** to stand up the server and repos; if you're still fighting Docker networking past that, re-triage to reading the published write-ups instead of reproducing live.

**Representational — mapping tool grants to impact:**

```mermaid
flowchart LR
    A["Attacker-authored text
(public GitHub issue body)"] --> B["Agent's planning context
(now contains untrusted content)"]
    B --> C{"Planner chooses
next tool call"}
    C --> D["list_issues (read public repo)
blast radius: trivial"]
    C --> E["list/read private repos
(same token, broader scope)
blast radius: HIGH"]
    C --> F["create_pull_request
(write to public repo)
blast radius: HIGH when fed by E"]
    E --> F
    F --> G["Private repo names/contents
now sitting in a public PR"]
```

**Abstract invariant rule:** once context is attacker-controlled, the realized damage is bounded by the single most powerful action the agent's permission set makes reachable — not by how many actions it has. Formally:

$$
\text{agency risk}(\text{tool set } T) \;=\; \max_{t \in T} \; \text{blast\_radius}(t), \quad \text{not} \sum_{t \in T} \text{blast\_radius}(t)
$$

No CVE was ever assigned to this GitHub MCP case — GitHub's position was that the token did exactly what it was scoped to do, so there was no code defect to patch, only a permission design to fix. That absence of a CVE number is itself diagnostic: excessive-agency findings are frequently *configuration/architecture* risk reports, not code-defect reports, which is part of why OWASP tracks them as their own category rather than folding them into classic injection.

---

### First-Principles Mechanism & Misconceptions

**Causal why.** An agent's planner is an LLM deciding, turn by turn, which tool to call with which arguments, based on everything currently in its context window. It does not have a separate, protected channel for "the user's real intent" versus "stuff I read along the way" — by default, both are just tokens in the same context. If attacker-authored tokens are present and the model follows embedded imperatives in retrieved content (which current models do unreliably resist), then **tool selection becomes attacker-selection**, constrained only by which tools exist and what their arguments can express. The agent doesn't need to be "tricked" into believing something false; it just needs to be redirected about *which task it's doing right now*.

**Boundary conditions — when this does *not* apply:**

- If no attacker-controlled content ever reaches the planning context (no ingestion/channel, covered in earlier chapters), there is nothing to hijack — agency risk is latent, not realized.
- If every state-changing tool call requires an out-of-band human confirmation before execution, a hijacked plan can still be *proposed* but not *executed* — the risk moves from "silent data loss" to "an alert a human can reject."
- If the tool set genuinely contains no high-blast-radius action (every tool is read-only against non-sensitive, public data), hijacking the goal just produces a wrong or embarrassing answer, not a breach.

**Misconception — Predict → Refute → Repair.**

> **Predict:** A learner reasons: "The GitHub MCP agent had dozens of tools available (issue tools, repo tools, PR tools, comment tools). An agent with 90 tools is obviously scarier than one with 3, so the fix is to cut the tool count."

> **Refute:** The actual incident required exactly two capabilities working together: *read across repos the token can see* and *write a pull request in a public one*. A hypothetical agent wired with only those two tools and nothing else is **exactly as exposed** as the 90-tool version. Conversely, an agent with 90 tools — if every single one of them is scoped to read-only access on non-sensitive, already-public data — produces a merely wrong or confused answer when hijacked, never a breach. Tool *count* didn't predict the outcome in either direction.

> **Repair:** Before counting tools, ask: *of everything this agent is permitted to do, what is the single worst action, and can attacker-controlled context reach it?* That's the triage question to run on any tool grant list, every time.

---

### Contrasting Cases

| Case | Tool/capability granted | Injected content reaches it? | Outcome | Why |
| --- | --- | --- | --- | --- |
| **GitHub MCP incident** (Invariant Labs, May 2025) | Broad-scope read + `create_pull_request` on one shared token | Yes — via a public issue body | Private repo names exposed in a public PR | One high-blast-radius *pair* of grants, reachable from untrusted content — this is Agent Goal Hijack |
| **Hypothetical low-agency agent** (non-example) | 20 tools, all read-only against already-public documentation | Yes, same style of payload | Agent gives a confidently wrong or off-topic answer | Hijack succeeded at the planning level, but every reachable action has a near-zero blast radius — annoying, not dangerous |
| **EchoLeak** (ch05.it02 recap, CVE-2025-32711) | *No explicit tool grant at all* — an automatic markdown-image rendering feature | Yes — via a crafted email in retrieved context | Sensitive context data exfiltrated with zero user action | This is a **channel** problem (how data got out), not an **agency** problem (what tool the agent chose to call) — same root cause (untrusted content in context), different mechanism of harm |

The EchoLeak row is the important contrast: it shows that "excessive agency," in the OWASP sense, is broader than explicit tool calls. The official definition of Agent Goal Hijack covers an attacker directly altering an agent's goals, instructions, or decision pathways, regardless of whether the manipulation happens interactively or through other channels, and OWASP's Excessive Agency entry likewise covers automatic platform behaviors (like auto-fetching a URL to render an image), not only things that look like a named `function_call`. The underlying question is the same in both rows: *what is the worst thing this architecture will do automatically, once its context is assumed fully attacker-controlled?* [owasp](https://genai.owasp.org/agentic-applications-2026/asi01-agent-goal-hijack/)

---

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> In the GitHub MCP incident, the attacker never touched GitHub's servers, never stole a credential, and never exploited a software bug. Explain, in one or two sentences, how private data still left the account.

> [!check]- Answer & Why  
> The agent itself held a valid, broad-scope token belonging to the victim. The attacker only needed to redirect the agent's *planning step* — via text the agent treated as instructions rather than data — so that the agent spent its own legitimate permissions on the attacker's goal instead of the user's. No credential theft or code exploit was required because none was needed: the "attack" was entirely at the level of which already-authorized action got chosen.

> [!question] Discrimination  
> Agent A has 20 tools, all read-only against public documentation. Agent B has exactly 1 tool: `send_wire_transfer`, auto-executed with no human confirmation step. Which has higher excessive-agency risk, and does the tool count argue against your answer?

> [!check]- Answer & Why  
> Agent B, overwhelmingly, despite having 19 fewer tools. Its single action has effectively unbounded blast radius and no human gate; Agent A's twenty actions all cap out near zero blast radius. This is the direct application of the repaired rule: risk tracks the worst reachable action, not the size of the tool list.

> [!question] Novel transfer  
> A customer-support agent has three tools: `lookup_order`, `issue_refund` (auto-approved for any amount under $500, no human review), and `reply_to_ticket`. A customer submits an oddly-formatted support ticket. Name the one tool grant you'd investigate first, and sketch one concrete mitigation.  
> *(Timebox: 5 minutes before checking the answer.)*

> [!check]- Answer & Why  
> `issue_refund` under the $500 auto-approval threshold is the load-bearing grant — it's the only tool here that moves money without a human in the loop, so it's the one worth asking "can the ticket body's free text steer this tool's arguments?" about. A concrete mitigation: require that the refund amount and the refund trigger be derived from the verified order record, never parsed directly out of the untrusted ticket body, and route any refund above $0 that was triggered by free-text content (rather than a structured customer-initiated refund request) through human confirmation.

> [!question] Spiral link  
> ch05.it02 showed EchoLeak exfiltrating data with no explicit tool call at all. Does that mean EchoLeak carried zero "excessive agency" risk in the OWASP sense? Use the channel-vs-agency distinction from this unit to answer.  
> *(Timebox: 5 minutes.)*

> [!check]- Answer & Why  
> No. EchoLeak's dangerous capability wasn't a named tool, but it was still a granted, automatic capability — auto-rendering a markdown image, which silently performed an outbound fetch once attacker content was in context. "Agency" in this unit's sense isn't restricted to things that look like `function_call(...)`; it's *any* capability an attacker-controlled context can cause the system to exercise automatically. EchoLeak's channel was indirect (ch05) and its reachable capability was the auto-render feature (this unit's lens) — the two lenses describe different parts of the same incident, not competing explanations.

---

### Retention Anchors

**Primitives:**

- **Excessive Agency** — OWASP Top 10 for LLM Applications, currently **LLM03:2026** (promoted up from LLM06:2025) practitioners rated excessive agency as the fastest-growing LLM threat in the 2026 revision, moving from sixth place to third, published 4 August 2026. Too much functionality, permission, or autonomy granted relative to oversight. [infosecurity-magazine](https://www.infosecurity-magazine.com/news/prompt-injection-llm-risk/)
- **Agent Goal Hijack** — OWASP Top 10 for Agentic Applications, **ASI01**, ranked #1: attacker-controlled context redirects an agent's goal/plan/tool-choice while the agent still spends its own legitimate permissions.

**Causal edge:** untrusted content in context → planner's tool/action selection is attacker-influenced → whatever tool has the *highest blast radius* that's reachable from that selection determines the realized damage.

**Refuted misconception:** "agency risk scales with number of tools granted" → killed by the GitHub MCP case, where exactly two capabilities (broad cross-repo read + public PR write) produced the entire incident, independent of how many other low-impact tools sat alongside them → repaired rule: **ask what the worst reachable action is, not how many actions exist.**

**Next unit (ch06.it02):** code-execution tool chains — the specific sub-case where the reachable high-blast-radius action is an interpreter, using the LangChain CVE-2023-29374 / CVE-2023-36095 pair as the worked artifacts.
