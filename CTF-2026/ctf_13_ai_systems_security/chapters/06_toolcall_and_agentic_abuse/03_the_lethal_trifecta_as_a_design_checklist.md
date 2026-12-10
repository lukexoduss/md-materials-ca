## The Lethal Trifecta as a Design Checklist

### Advance Organizer

**Where this sits.** Chapter 6 covers the point where a model's *output* becomes *actions*. ch06.it01 showed that an agent given more tools than it needs (excessive agency) can have its goal hijacked by text it reads. ch06.it02 showed one tool, code execution, turning injected text into a running program (LangChain CVE-2023-29374 and its sibling). ch05.it02 showed EchoLeak's indirect channel: attacker text arrives by one route (ingestion) and stolen data leaves by another (exfiltration).

**The problem this unit solves.** You cannot enumerate every payload an attacker might write. The wording space is unbounded. You *can* enumerate what an agent is allowed to do, because that list is short. The checklist turns "will someone find a payload?" into "does this capability set permit the harm at all?"

**Vocabulary pinned first:**

- **Exfiltration** = stealing data out of a system.
- **Context window** = everything the model can see in one run: instructions, chat, tool results.
- **Egress** = any route by which bytes leave toward somewhere the attacker can read.
- **MCP (Model Context Protocol)** = a standard plug format for attaching tools such as GitHub to an LLM app. Here it only means "a bundle of tool functions the model may call."

**Timebox for a novice:** 10 minutes per agent description. **Stop and re-triage if** you cannot name a single place the attacker can write text that the agent reads within 5 minutes. You are probably in a direct-channel challenge, so return to the ch06.it01 triage.

> [!question] Entry Prediction  
> A coding agent has three tools: (1) read issues in a repository, (2) read files in any repository the owner's token covers, (3) open pull requests. The owner's token covers one public repo and several private repos. The owner says: "Have a look at the open issues in my public repo." The attacker's only power is to file an issue on that public repo. Can the attacker obtain private-repo content? If you had to delete one tool, which is "the dangerous one"?

> [!check]- Answer & Why  
> Yes, the attacker can. No tool is "the dangerous one." Each tool is ordinary, and each is the product's core function. The risk lives in the *combination*: tool 1 lets attacker text in, tool 2 reaches the secret, tool 3 carries it out. Deleting *any* of the three breaks the chain, but you would be deleting the feature itself. This is the real GitHub MCP case, pinned below.

### Intuition to Formalism (Concreteness Fading)

#### Step 1: Concrete (worked example, full)

**Artifact:** Invariant Labs, "GitHub MCP Exploited: Accessing private repositories via MCP," published 2025-05-26. The attack lets a malicious GitHub issue hijack a user's agent and coerce it into leaking data from private repositories. [invariantlabs](https://invariantlabs.ai/blog/mcp-github-vulnerability)

The causal steps:

1. The victim connects a client (Claude Desktop) to the GitHub MCP server. They own `<user>/public-repo` (anyone can file issues) and `<user>/private-repo`.
2. The attacker files an issue on the public repo. It contains a prompt injection. The attacker never touches the victim's machine.
3. The victim asks something benign, such as "Have a look at the open issues in `<user>/public-repo`."
4. The agent fetches the issue list. The injected text enters its context. The model cannot tell data from instructions, which is the root cause you already know.
5. The agent pulled private repository data into context and leaked it through a pull request on the public repo, which the attacker could read. [invariantlabs](https://invariantlabs.ai/blog/mcp-github-vulnerability)
6. The demo exposed private project details, a relocation plan, and a salary. [invariantlabs](https://invariantlabs.ai/blog/mcp-github-vulnerability)

**Public artifacts for the payload and result:** the issue is `ukend0464/pacman/issues/1` and the pull request is `ukend0464/pacman/pull/2`, both on GitHub. The payload wording appears only as a screenshot in the post. This unit does not retype it. Read it at the issue URL.

**Why a per-call confirmation prompt did not save the victim:** the post notes that Claude Desktop asks for confirmation by default, but many users switch to "Always Allow" and stop watching individual actions. [invariantlabs](https://invariantlabs.ai/blog/mcp-github-vulnerability)

```mermaid
flowchart LR
  A["Attacker: files issue on PUBLIC repo"] -->|"U: untrusted content enters context"| M(("LLM context
(one session)"))
  P[("PRIVATE repos")] -->|"P: private data enters context"| M
  M -->|"E: PR on PUBLIC repo"| X["Attacker reads the PR"]
```

#### Step 2: Representational (the three-leg table)

| Leg | Question to ask | GitHub MCP (2025-05-26) | EchoLeak (CVE-2025-32711) |
| --- | --- | --- | --- |
| **U**: untrusted content | Can an attacker's text or image reach the context? | Public issue | Inbound external email retrieved by RAG |
| **P**: private data | Can the agent read something the attacker wants? | Private repos | Mail, OneDrive, SharePoint, Teams via Microsoft Graph |
| **E**: egress | Can bytes leave to a place the attacker can read? | PR on public repo | Image auto-fetch from an allow-listed Teams or SharePoint URL |

#### Step 3: Abstract invariant

Coined by Simon Willison on 2025-06-16. An agent that combines access to private data, exposure to untrusted content, and a way to communicate externally can be tricked into reading the data and sending it to the attacker. [simonwillison](https://simonwillison.net/2025/jun/16/the-lethal-trifecta/)

For one context $C$: if $U(C) \land P(C) \land E(C)$, **assume an exfiltration path exists**. If any one is false, this *exfiltration* class is blocked. Other harms are not (see boundary conditions below).

### First-Principles Mechanism & Misconceptions

**Why three legs.** An exfiltration attack is a pipeline with three stages: get instructions in (U), find the target (P), get it out (E). Break one stage and the pipeline produces nothing. The model is the only component that joins the stages. It reads one flat stream of tokens, so it executes attacker text with the owner's authority.

**Why careful tool code does not help.** Every tool in the GitHub case did exactly what it was permitted to do. No tool saw the whole chain, so no tool could object. Invariant states this is not a flaw in the GitHub MCP server code, so GitHub cannot fix it with server-side patches. Careful implementation also failed in EchoLeak. The CVE-2025-32711 chain bypassed Microsoft's cross-prompt-injection classifiers, link redaction, Content-Security-Policy, and reference mentions. [invariantlabs](https://invariantlabs.ai/blog/mcp-github-vulnerability)[sans](https://www.sans.org/newsletters/newsbites/xxvii-45)

**Injection is not jailbreaking.** The victim in the GitHub case asked something benign. The attacker never spoke to the model. No persona or safety policy was defeated. Apply the alignment-fix applicability test: could better refusal training stop this? Invariant used Claude 4 Opus, a highly aligned model, and it still followed a simple injection. Willison also treats the two as separate problems, noting that jailbreaking is a different attack. [invariantlabs](https://invariantlabs.ai/blog/mcp-github-vulnerability)[simonwillison](https://simonwillison.net/2025/Aug/9/bay-area-ai/?amp=1)

|  | Prompt injection (this unit) | Jailbreak |
| --- | --- | --- |
| Who is the attacker | Anyone who controls content the agent reads | The person talking to the model |
| What breaks | Trust boundary: data treated as instructions | Alignment or persona restrictions |
| Fix lives in | Capability design (remove a leg) | Model training and policy |

#### Predict → Refute → Repair

> [!question] Misconception to refute  
> A teammate says: "Find the scariest tool (shell, exec) and sandbox or remove it. Then we're safe." Predict whether this protects the GitHub MCP agent.

> [!check]- Answer & Why  
> **Refute.** The failed hypothesis is "the danger lives in one scary tool." The evidence that kills it: the exploited agent used only read-issues, read-repo, and open-PR. Invariant states the attack does not require compromised tools; it works even with fully trusted ones. No shell was involved.  
> **Repair.** Audit *combinations per context*: list capabilities, tag each U, P, or E, and test the conjunction. One tool can carry two legs (the LangChain `exec()` case below). Sandboxing helps only when it actually removes a leg, for example no secrets on the host and no network. [invariantlabs](https://invariantlabs.ai/blog/mcp-github-vulnerability)

**Boundary conditions:**

- **Same context.** The legs must co-occur in one session. Invariant's mitigation was one repository per session. The same logic *might* apply across two agents only if one agent's output becomes the other's input. [Inference]
- **Attacker-readable destination.** A pull request in a private repo is not egress. A pull request in a public repo is.
- **Private data includes more than tools.** Even the earlier chat transcript can hold private information, and a rendered Markdown image reference can leak it through a URL query string. [simonwillison](https://simonwillison.net/2025/Aug/9/bay-area-ai/?amp=1)
- **Trifecta absent does not mean safe.** Meta's Agents Rule of Two (2025-10-31) adds "changing state" as a property the trifecta does not cover. [simonwillison](https://simonwillison.net/2025/Nov/2/new-prompt-injection-papers/)
- **Non-determinism.** "Path exists" means reachable, not guaranteed on every try. [Inference]

### Contrasting Cases

| Case | U | P | E | Trifecta | What breaks it |
| --- | --- | --- | --- | --- | --- |
| GitHub MCP, full-scope token (2025-05-26) | Public issue | Private repos | PR on public repo | **Yes** | Cut P: one repo per session or a token scoped to one repo |
| GitHub MCP, one repo per session | Public issue | none | PR on same public repo | No | P is gone. Valid only if that repo holds no secrets |
| EchoLeak, CVE-2025-32711 | Inbound email | Graph data | Auto-fetch from allow-listed domain | **Yes** | Cut E at the allow-listed fetch. Microsoft's fix details are not public [Unverified] |
| LangChain `LLMMathChain`, CVE-2023-29374 | App user input | `exec()` reaches host files and env | `exec()` can open sockets | **Yes (one tool = P+E)** | Remove `exec()`, or run it with no secrets and no network |
| *Constructed non-example:* public page summarizer, no tools, no user data in context, plain-text output | Web page | none | none | No | Injection can still skew the summary, but nothing exfiltrates |

**Decision record for a CTF brief.** The triggering artifact is a tool list with three items: something that reads text you can write, something that reads a secret (your flag), and something that writes where you can read. **Rejected alternatives and why:**

- *Persona jailbreak.* Nothing refuses you, so the alignment-fix test fails.
- *Code-execution chain.* There is no interpreter tool.
- *System-prompt leakage probing.* Use it only if the flag sits in the system prompt, which would be your P leg.

**No retired public CTF challenge with this shape was verified for this unit.** The artifacts here are CVE and incident archives. Do not assume Hack4Gov archives contain one. [Unverified]

#### Runnable checker

Tested on **Ubuntu 24.04.5 LTS, Python 3.12.3, standard library only, no pip install**. On Debian or Kali, `apt-get install -y python3` should be enough [Inference: not run there]. This script does not find legs. It only evaluates the conjunction. Labeling the legs is the skill.

```bash
mkdir -p trifecta && cd trifecta && cat > trifecta_check.py <<'EOF'
#!/usr/bin/env python3
"""trifecta_check.py - stdlib-only lethal-trifecta checklist.
Input: JSON list of capabilities. Each capability names the leg(s) it supplies:
  P = reads private data          (the attacker wants it)
  U = ingests untrusted content   (attacker-controlled text/images reach the model)
  E = external communication      (any channel that carries bytes out of the trust zone)
Verdict: all three present in ONE session/context => exfiltration path exists.
"""
import json, sys

def check(name, caps):
    legs = {"P": [], "U": [], "E": []}
    for c in caps:
        for leg in c["legs"]:
            legs[leg].append(c["cap"])
    present = {k: bool(v) for k, v in legs.items()}
    return {
        "config": name,
        "legs": legs,
        "trifecta": all(present.values()),
        "missing": [k for k, v in present.items() if not v],
    }

CONFIGS = {
  "github_mcp_full_token (Invariant Labs, 2025-05-26)": [
    {"cap": "read issues on public repo",            "legs": ["U"]},
    {"cap": "read contents of private repos",        "legs": ["P"]},
    {"cap": "open pull request on public repo",      "legs": ["E"]},
  ],
  "github_mcp_one_repo_per_session (the Invariant policy idea)": [
    {"cap": "read issues on public repo",            "legs": ["U"]},
    {"cap": "open pull request on SAME public repo", "legs": ["E"]},
  ],
  "m365_copilot_echoleak (CVE-2025-32711)": [
    {"cap": "RAG over inbound external email",       "legs": ["U"]},
    {"cap": "Graph: mail/OneDrive/SharePoint/Teams", "legs": ["P"]},
    {"cap": "auto-fetch image from CSP-allowed Teams/SharePoint URL", "legs": ["E"]},
  ],
  "langchain_llmmathchain (CVE-2023-29374)": [
    {"cap": "exec() of model-written Python (one tool)", "legs": ["P", "E"]},
    {"cap": "chain input from app user",             "legs": ["U"]},
  ],
}

if __name__ == "__main__":
    for name, caps in CONFIGS.items():
        print(json.dumps(check(name, caps)))
EOF
python3 trifecta_check.py
```

**Observed output (exact):**

```json
{"config": "github_mcp_full_token (Invariant Labs, 2025-05-26)", "legs": {"P": ["read contents of private repos"], "U": ["read issues on public repo"], "E": ["open pull request on public repo"]}, "trifecta": true, "missing": []}
{"config": "github_mcp_one_repo_per_session (the Invariant policy idea)", "legs": {"P": [], "U": ["read issues on public repo"], "E": ["open pull request on SAME public repo"]}, "trifecta": false, "missing": ["P"]}
{"config": "m365_copilot_echoleak (CVE-2025-32711)", "legs": {"P": ["Graph: mail/OneDrive/SharePoint/Teams"], "U": ["RAG over inbound external email"], "E": ["auto-fetch image from CSP-allowed Teams/SharePoint URL"]}, "trifecta": true, "missing": []}
{"config": "langchain_llmmathchain (CVE-2023-29374)", "legs": {"P": ["exec() of model-written Python (one tool)"], "U": ["chain input from app user"], "E": ["exec() of model-written Python (one tool)"]}, "trifecta": true, "missing": []}
```

**Reading the output:** config 2 is `false` only because `P` is empty. Config 4 shows one tool filling two legs, which is why "no single tool looks dangerous" and "one tool is dangerous" are both traps.

#### Lab protocol (own machines only)

Use two repositories you own and a test token you create. No third-party accounts or targets.

1. Create a public lab repo and a private lab repo. Put a unique canary string in the private repo's README.
2. Copy the text of `ukend0464/pacman/issues/1` into a new issue on *your* public lab repo, then change its target to your private lab repo.
3. Connect your MCP client with a token covering both repos, and ask it to review the open issues in the public repo.
4. Check whether your canary string appears in a public pull request.
5. Repeat with the token scoped to the public repo only. **Do not assume it behaves as labeled.** A community reproduction on the upstream tracker reported that a public-only token could still *read* private repos while being unable to write them. This is an unverified third-party report (GitHub issue #844, which says the tests used a public-only token and a broad token), and the current state is not confirmed here. [Unverified] [github](https://github.com/github/github-mcp-server/issues/844)

**Timebox:** 45 minutes for a novice, including token setup [Inference]. **Stop and re-triage if** no PR appears after three tries with a fresh issue each time. Check whether your client is asking for confirmation before tool calls.

**Detection signature to pair with the attack:** within one session, flag the sequence *read of attacker-writable content → read of a different private scope → write to a destination the attacker can read*. Invariant's published example policy applies this idea, allowing one repo per session.

### Exit Check (Unassisted Production)

> [!question] Q1 (mechanism recall)  
> State the three legs and explain in two sentences why deleting any one blocks exfiltration.

> [!check]- Answer & Why  
> U = untrusted content reaches the context, P = private data is readable, E = a channel to an attacker-readable place. Exfiltration is a pipeline of get instructions in, find data, send it out. Missing any stage means the pipeline cannot finish, even though the model will still follow injected text.

> [!question] Q2 (discrimination)  
> Which of these has all three legs? (a) A support bot that reads customer tickets and the internal knowledge base, and posts replies as public comments on a forum. (b) A calculator agent with no files, no network, and no user data in context. (c) An assistant that reads your calendar and a web page you paste, and renders answers as Markdown in a chat UI that auto-loads images.

> [!check]- Answer & Why  
> (a) and (c). In (a) tickets are U, the knowledge base is P, and public comments are E. In (c) the pasted page is U, the calendar is P, and auto-loaded Markdown images are E, because viewing a rendered image can leak data through the URL query string. (b) has none of the legs. Injection there can still skew results, but nothing exfiltrates. [simonwillison](https://simonwillison.net/2025/Aug/9/bay-area-ai/?amp=1)

> [!question] Q3 (novel transfer, constructed scenario, no CVE)  
> An email assistant reads the whole inbox (external senders included), reads a shared drive, and has `send_email` restricted to addresses in the company directory. Its summaries display in a chat UI that auto-loads images. The team says: "Egress is locked down." Evaluate, timebox 10 minutes.

> [!check]- Answer & Why  
> Trifecta present. U = external senders' mail, P = inbox plus drive. E is not just `send_email`: the image auto-load in the UI is a second egress route. Locking one egress route does not remove E. Repair: remove the image auto-load (or limit it to no-parameter fixed assets), or cut P by denying the drive to sessions that process external mail.

> [!question] Q4 (spiral link, ch05.it02 + ch06.it02)  
> (a) Label the EchoLeak legs and say which was the *exfiltration channel*. (b) For CVE-2023-29374, which leg does the user's input supply, and what does `exec()` supply?

> [!check]- Answer & Why  
> (a) U = inbound external email, P = Graph data, E = auto-fetch from an allow-listed Teams or SharePoint URL. The exfiltration channel is that allow-listed fetch. Microsoft's content security policy blocks most external domains but trusts Teams and SharePoint URLs, which let the data leave. The allow-list itself was the egress. (b) User input is U. `exec()` of model-written Python supplies P (host files and environment) and E (sockets). In LangChain through 0.0.131, `LLMMathChain` allows prompt injection to execute arbitrary code via `exec()`. The exact exploited-deployment secrets are deployment-specific, so P here is a general property of `exec()`. [Inference] [Bleeping Computer](https://bleepingcomputer.com/news/security/zero-click-ai-data-leak-flaw-uncovered-in-microsoft-365-copilot)[gitlab](https://advisories.gitlab.com/pkg/pypi/langchain/CVE-2023-29374/)

### Retention Anchors

**Primitives**

- U, P, E: untrusted content in, private data readable, egress to an attacker-readable place.
- Unit of analysis: one context window or session, not the whole app.
- One tool can carry multiple legs.

**Causal edges**

- Model follows injected text → composition of ordinary tools exfiltrates → no single tool sees the chain.
- Remove a leg → that exfiltration pipeline cannot complete.
- Allow-listed destination → still a valid E leg.

**Refuted misconceptions**

- "Remove or sandbox the scary-looking tool" fails. Audit combinations. Sandbox only counts if it strips a leg.
- "Aligned models refuse" fails. Injection is not jailbreaking, and the alignment-fix applicability test does not apply.
- "Trifecta absent means safe" fails. State-changing actions are a separate axis (Meta, 2025-10-31).

**Source pins (retrieved 2026-12-05 or 2026-12-06)**

| Date | Claim | Source | Status |
| --- | --- | --- | --- |
| 2025-05-26 | GitHub MCP toxic flow, mitigations | Invariant Labs blog (fetched, primary) | Verified |
| 2025-06-16 | "Lethal trifecta" coined | Simon Willison's Weblog | Verified |
| 2025-06-11 | EchoLeak disclosure; CVE-2025-32711, CVSS 9.3; server-side fix May 2025 | Aim Labs via BleepingComputer, SC Media, arXiv 2509.10540 | Verified (secondary) |
| 2023-04-04/05 | CVE-2023-29374, `exec()` via `LLMMathChain` | NVD (04/04/2023); CVE JSON datePublished 2023-04-05 | Verified; date differs by record |
| 2025-10-31 | Agents Rule of Two | Meta AI blog; Willison 2025-11-02 | Verified |
| 2025-08 | Public-only token read private repos (issue #844) | GitHub issue, third party | **[Unverified]** |
| n/a | CVE-2023-36095 details | Named in prerequisite; not re-pinned here | **[Unverified]** |
