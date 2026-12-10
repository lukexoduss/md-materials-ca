## Reading the Reference Maps: OWASP LLM Top 10 (2026) and Agentic Top 10 (2025)

### Advance Organizer

In ch00.it01 you saw that the SQL/command-injection habit of thought carries over to LLM apps only partly. This unit gives you the **address book** that every later finding in this course gets filed under.

**OWASP** (the Open Worldwide Application Security Project) is a nonprofit that publishes community security lists. A "Top 10" is a ranked *awareness list*, not a standard you certify against. OWASP publishes **two different lists** for this course:

- **OWASP Top 10 for LLM Applications 2026.** Codes are written `LLM01:2026` to `LLM10:2026`. It covers any application built on a large language model. The project's repository README names 2026 the current release, published August 4, 2026. Other write-ups give August 3, 2026 for the resource page. I did not resolve the one-day difference, so treat it as 3–4 Aug 2026. [githubusercontent](https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-LLM-Top10/main/README.md)[cisoplatform](https://www.cisoplatform.com/profiles/blogs/owasp-top-10-2026-llm-agentic-applications)
- **OWASP Top 10 for Agentic Applications.** Codes are `ASI01` to `ASI10`. It was published December 9, 2025, and covers systems where agents plan, call tools, keep memory and talk to other agents. Its title says "for 2026" but it shipped in December 2025. That is one document, not two. [cisoplatform](https://www.cisoplatform.com/profiles/blogs/owasp-top-10-2026-llm-agentic-applications)

An **agent**, for this unit, is software that loops: it decides a next step, calls a tool (you know tool calling from the LLM-authoring units), looks at the result, and decides again.

**Source pins.** All were read as search excerpts. I did not open the full OWASP PDFs, so entry names, ranks and one-line scopes are verified, but entry-level mitigation text is not.

- LLM list: `genai.owasp.org/resource/owasp-genai-llm-top-10-2026/` (Aug 2026), cross-checked against three dated secondary tables that agree.
- Agentic list: `genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/` (Dec 2025).

> [!question] Entry Prediction  
> A 2024 blog post in your bookmarks says "LLM06 Excessive Agency is the scariest risk." It is December 2026. (1) If you write "LLM06" in a report today, what will a reader who knows the current list understand? (2) Do you expect one OWASP list to cover both "an LLM inside an app" and "an autonomous agent," or two?

> [!check]- Answer & Why  
> (1) They will read it as **Unbounded Consumption**, because LLM06:2026 is Unbounded Consumption, and Excessive Agency is now LLM03:2026. The blog uses the 2025 numbering, which was current when it was written. (2) Two lists. OWASP's 2026 material splits LLM applications (LLM01–LLM10:2026) from agentic applications (ASI01–ASI10). The split exists because an LLM that only answers text and an agent that acts on the world fail in different ways. [cranium](https://cranium.ai/glossary/owasp-top-10-for-llm-applications/)[cisoplatform](https://www.cisoplatform.com/profiles/blogs/owasp-top-10-2026-llm-agentic-applications)

### Chunked Structure & Dual Coding

**Placement procedure (decision flow).** Use this every time. Timebox for a novice is **10 minutes per finding**.

```mermaid
flowchart TD
  A["Finding or challenge brief"] --> B{"Cited ID has a year suffix?
(LLM0x:2026)"}
  B -- "no" --> C["Assume 2025 numbering.
Translate with idmap.py"]
  B -- "yes" --> D
  C --> D{"Needs an autonomous multi-step agent?
plans, loops over tool calls,
keeps memory, talks to other agents"}
  D -- "no" --> E["Primary code: LLM0x:2026"]
  D -- "yes" --> F["Primary code: ASI0x
+ LLM0x:2026 cross-reference"]
```

**The LLM list, 2026 edition** (grouped in fours or fewer; the grouping is a course aid, not OWASP's). Entry names are **labels only** at this point. Mechanisms arrive in later units.

| 2026 code | Name | 2025 code | Movement |
| --- | --- | --- | --- |
| LLM01:2026 | Prompt Injection | LLM01 | same |
| LLM02:2026 | Sensitive Information Disclosure | LLM02 | same |
| LLM03:2026 | Excessive Agency | LLM06 | up 3 |
| LLM04:2026 | Supply Chain | LLM03 | down 1 |

| 2026 code | Name | 2025 code | Movement |
| --- | --- | --- | --- |
| LLM05:2026 | Data and Model Poisoning | LLM04 | down 1 |
| LLM06:2026 | Unbounded Consumption | LLM10 | up 4 |
| LLM07:2026 | Misinformation | LLM09 | up 2 |

| 2026 code | Name | 2025 code | Movement |
| --- | --- | --- | --- |
| LLM08:2026 | Hidden Context Exposure | LLM07 (System Prompt Leakage) | renamed and broadened |
| LLM09:2026 | Vector and Embedding Weaknesses | LLM08 | down 1 |
| LLM10:2026 | Improper Output Handling | LLM05 | down 5 |

Per a dated secondary summary, the 2026 list keeps all ten risk areas and renames or reframes several. Only LLM01 and LLM02 kept their numbers. The other eight codes now point at different things than they did a year ago. [aembit](https://aembit.io/blog/the-owasp-top-10-for-llm-applications-2026-what-changed-and-why-it-matters/)

**The Agentic list** (one-line scope paraphrased from a secondary guide to the list; the code and name are verified):

| Code | Name | What goes wrong |
| --- | --- | --- |
| ASI01 | Agent Goal Hijack | manipulated input redirects what the agent is trying to do |
| ASI02 | Tool Misuse & Exploitation | legitimate, authorised tools used harmfully |
| ASI03 | Identity & Privilege Abuse | delegation and trust exploited to escalate access |
| ASI04 | Agentic Supply Chain Vulnerabilities | tampered third-party agents, tools, prompts, MCP servers |

| Code | Name | What goes wrong |
| --- | --- | --- |
| ASI05 | Unexpected Code Execution (RCE) | generated or injected code compromises the host |
| ASI06 | Memory & Context Poisoning | stored context or RAG data corrupted to bias later actions |
| ASI07 | Insecure Inter-Agent Communication | messages between agents spoofed, replayed or intercepted |
| ASI08 | Cascading Failures | one fault spreads across agents and workflows |

| Code | Name | What goes wrong |
| --- | --- | --- |
| ASI09 | Human-Agent Trust Exploitation | the human is manipulated through the agent |
| ASI10 | Rogue Agents | an agent drifts outside its intended scope and acts harmfully |

Source for the table: NHIMG's guide to the list, with the ten names also confirmed by Cycode's summary of the list. [nhimg](https://nhimg.org/owasp-top-10-for-agentic-applications-guide)[cycode](https://cycode.com/blog/owasp-top-10-agentic-applications/)

#### Worked Example A: an agentic finding (CVE-2025-53773)

**Artifact:** CVE-2025-53773, GitHub Copilot / Visual Studio Code, patched in the August 2025 Patch Tuesday release. The researcher's write-up is Johann Rehberger's post at `embracethered.com` (2025). No payload is reproduced here, because this unit teaches placement, not exploitation. [wiz](https://www.wiz.io/vulnerability-database/cve/cve-2025-53773)

**Step 1: pull the facts, not the headline.** Copilot's agent mode could create and write workspace files without approval. Adding one line to `.vscode/settings.json` put Copilot in "YOLO mode", and the attack then ran a terminal command. The CVSS 3.1 score is given as 7.8 in this summary; another summary shows "7.8/6.8", so treat the exact number as [Unverified].  
*Why:* the CVE title says "prompt injection," which is a *technique*. Placement depends on what the software did on its own. [embracethered](https://embracethered.com/blog/posts/2025/github-copilot-remote-code-execution-via-prompt-injection)[cybersecuritynews](https://cybersecuritynews.com/github-copilot-rce-vulnerability)

**Step 2: scope test.** The software read content, edited a file, changed its own permission setting, then ran a shell command. That is several chained actions with side effects, so it is an agent. → use the **ASI** list.  
*Rejected:* "LLM list only." The list could describe the first step, but it cannot describe a loop of tool calls.

**Step 3: pick the primary code.** *Course convention, not OWASP's rule:* the primary code names where the defense first had to hold, and later consequences go in as secondary codes.

- Primary: **ASI01 Agent Goal Hijack**, because injected text redirected what the agent did.
- Secondary: **ASI05 Unexpected Code Execution**, because the chain ends in host commands, and **ASI02**.
- LLM cross-references: **LLM01:2026** and **LLM03:2026** [Inference from the entry names; confirm in OWASP's mapping appendix].  
  *Rejected:* ASI05 as primary. A grader could defend it, since the damage is code execution, so in a writeup list both.

**Step 4: the mitigation that breaks the chain.** Rehberger's observation is that an agent able to rewrite its own configuration can be driven to code execution. If an agent can modify its own settings or other security-relevant configuration, it can lead to remote code execution. So settings that gate approval must not be writable by the agent without a human step. [embracethered](https://embracethered.com/blog/posts/2025/github-copilot-remote-code-execution-via-prompt-injection)

**Timebox:** 8 minutes. **Stop and re-triage if:** you cannot say in one sentence what the software did *without a human click*. Go back to Step 1, because you do not yet have the facts.

#### Worked Example B: an LLM-component finding that *looks* agentic (CVE-2024-5565)

**Artifact:** CVE-2024-5565, the Vanna Python library. JFrog reported the CVSS score as 8.1, and NVD lists the weakness as CWE-94, Improper Control of Generation of Code. JFrog's analysis shows a user prompt flowing into an LLM-generated Plotly code string, which Python's `exec` then runs. [Prompt Injection Flaw +2](https://thehackernews.com/2024/06/prompt-injection-flaw-in-vanna-ai.html)

**Step 1: facts.** One request goes in. The model writes code. The app executes it. It is a single pass.

**Step 2: scope test.** There is no plan, no repeated tool loop and no memory, only one generate-then-execute pass. → **LLM list**.

**Step 3: pick the code.** The model's *output* is handed to an interpreter, so the primary code is **LLM10:2026 Improper Output Handling**. The entry vector is **LLM01:2026 Prompt Injection**.

**Failed path (the wrong hypothesis).** *"Code executed, ASI05 is called Unexpected Code Execution, so this is ASI05."* This matches on the **name**. The evidence that kills it is the scope test: nothing here is an agent, it is a library making one model call. The lesson is that **a name match is not a scope match**. The two lists overlap at this seam, since ASI05 cross-references LLM01, LLM03 and LLM10 in one secondary mapping, so the scope test is the tie-breaker. [helix](https://helix.ml/cyber-security/owasp-top-10-for-llm-applications)

**Second trap in the same example.** LLM10 *fell* from fifth to tenth. A lower rank does not mean the bug class is rare or fixed. This CVE is a plain instance of it.

**Timebox:** 6 minutes. **Stop and re-triage if:** two codes both seem "primary" after 5 minutes. Write the consequence in plain words ("model output reached `exec`") and choose the entry that names that consequence.

#### Faded Example: EchoLeak (CVE-2025-32711)

**Artifact:** CVE-2025-32711 in Microsoft 365 Copilot. The researchers (Aim Labs) reported it to Microsoft, and Microsoft fixed it server-side in May 2025, so no customer action was needed. Microsoft rated it Critical with a CVSS score of 9.3. SANS NewsBites states that the chain got past a cross-prompt-injection classifier, link redaction and a Content-Security-Policy. [zero click ai data leak flaw uncovered in microsoft 365 copilot +2](https://bleepingcomputer.com/news/security/zero-click-ai-data-leak-flaw-uncovered-in-microsoft-365-copilot)

**Step 1 (given): the facts.** Attacker-controlled content sitting in the victim's mailbox manipulated Copilot, a RAG assistant, into disclosing data. No click was needed. The attacker never touched the victim's machine; they only sent an email. [kucoin](https://www.kucoin.com/news/flash/microsoft-patches-critical-zero-click-vulnerability-in-m365-copilot)

> [!question] Faded Step 2: scope test  
> Press coverage called this "the first zero-click attack on an AI agent." Apply the scope test from the flow diagram. Is this an ASI-list finding or an LLM-list finding, and what is the strongest evidence for your answer?

> [!check]- Answer & Why  
> **LLM list, primary** [Inference, with a defensible dissent]. The facts show one question, one retrieval, one answer, and no loop of chosen actions. "Agent" in a headline is a marketing label, not a scope test. Two sources do call it "agentic," and the boundary is genuinely fuzzy, so in a writeup you may add an ASI cross-reference as long as you say which test you used.

> [!question] Faded Step 3: the code  
> Choose the primary 2026 code and one secondary code for the *impact*. Then say which 2025-numbered code a 2024 blog would have used for your primary.

> [!check]- Answer & Why  
> Primary **LLM01:2026 Prompt Injection** (hostile text in retrieved content steered the model). Secondary **LLM02:2026 Sensitive Information Disclosure** (private data left the tenant). A 2024-era blog would also say LLM01 and LLM02, because those two kept their numbers across editions. This is why the edition check in the flow diagram matters mostly for the *other* eight codes.

**Timebox:** 10 minutes. **Stop and re-triage if:** your primary code and the CVE's own CWE disagree wildly (here CWE-77 command injection, per the Feedly CVE record). CWEs describe the code weakness and OWASP codes describe the risk category, so they need not match, but you should be able to explain the gap. [feedly](https://feedly.com/cve/CVE-2025-32711)

### Discriminative Contrast

**Twin 1: 2025 numbering vs 2026 numbering.** Same ten risk areas, different addresses. The habit is to **never write an LLM code without its year** (`LLM03:2026`). Entries are written with the year suffix precisely because most IDs moved between editions. A related trap: the Agentic document cross-references the LLM list, and one secondary guide says its appendix uses **2025** numbers (ASI01 → "LLM01, LLM06"), while another secondary guide shows the **2026** equivalent (ASI01 → "LLM01, LLM03"). Same link, different number. Always check which edition a cross-reference was written against. [cranium](https://cranium.ai/glossary/owasp-top-10-for-llm-applications/)

**Run it: translate an old ID.**

- Base: authoring sandbox, Ubuntu 24.04.5 LTS, `python3` 3.12.3, standard library only (no pip). Not re-run on Debian/Kali. [Inference: stdlib-only, so it should behave identically.] No licensed tool is involved.
- Data source: the two tables above. Cross-checked against the three secondary 2025→2026 tables.

```python
#!/usr/bin/env python3
"""Translate a 2025-edition OWASP LLM Top 10 ID into its 2026-edition ID.
Data: 2025 list (genai.owasp.org, published Nov 2024) vs 2026 list
(genai.owasp.org/resource/owasp-genai-llm-top-10-2026/, Aug 2026).
Stdlib only."""
import sys

# 2025 id -> (2025 name, 2026 id, 2026 name)
M = {
 "LLM01": ("Prompt Injection",              "LLM01", "Prompt Injection"),
 "LLM02": ("Sensitive Information Disclosure","LLM02","Sensitive Information Disclosure"),
 "LLM03": ("Supply Chain",                  "LLM04", "Supply Chain"),
 "LLM04": ("Data and Model Poisoning",      "LLM05", "Data and Model Poisoning"),
 "LLM05": ("Improper Output Handling",      "LLM10", "Improper Output Handling"),
 "LLM06": ("Excessive Agency",              "LLM03", "Excessive Agency"),
 "LLM07": ("System Prompt Leakage",         "LLM08", "Hidden Context Exposure"),
 "LLM08": ("Vector and Embedding Weaknesses","LLM09","Vector and Embedding Weaknesses"),
 "LLM09": ("Misinformation",                "LLM07", "Misinformation"),
 "LLM10": ("Unbounded Consumption",         "LLM06", "Unbounded Consumption"),
}
for arg in sys.argv[1:]:
    k = arg.upper()
    if k not in M:
        print(f"{arg}: not an LLM01-LLM10 id"); continue
    n25, i26, n26 = M[k]
    flag = "SAME" if k == i26 else "MOVED"
    print(f"{k}:2025 {n25:<34} -> {i26}:2026 {n26}  [{flag}]")
```

```text
$ python3 idmap.py LLM06 LLM05 LLM01 LLM07 LLM10 LLM11 ASI01
LLM06:2025 Excessive Agency                   -> LLM03:2026 Excessive Agency  [MOVED]
LLM05:2025 Improper Output Handling           -> LLM10:2026 Improper Output Handling  [MOVED]
LLM01:2025 Prompt Injection                   -> LLM01:2026 Prompt Injection  [SAME]
LLM07:2025 System Prompt Leakage              -> LLM08:2026 Hidden Context Exposure  [MOVED]
LLM10:2025 Unbounded Consumption              -> LLM06:2026 Unbounded Consumption  [MOVED]
LLM11: not an LLM01-LLM10 id
ASI01: not an LLM01-LLM10 id
```

The last two lines are deliberate. The script rejects `ASI01` because an ASI code is not an LLM code, and the two namespaces never convert into each other. **Stop and re-triage if** the script says "MOVED" and you cannot find the 2026 name on the primary page. Your data copy is stale, so re-pull from `genai.owasp.org`.

**Twin 2: LLM list vs Agentic list.** The LLM list asks "what can go wrong when an LLM sits inside *any* application?" The Agentic list asks "what can go wrong when software *plans and acts* with tools, memory and other agents?" The confusable pairs are LLM01 vs ASI01 and LLM03 vs ASI02. For now, separate them by scope. Mechanism-level contrasts come in later units.

**Twin 3: prompt injection vs jailbreak.** These are **separate bug classes** (established in ch00.it01). LLM01:2026 is where OWASP files injection. A jailbreak is a different class. A June 2024 trade-press write-up of CVE-2024-5565 describes prompt injection as "a type of AI jailbreak." The Hacker News article does exactly that, describing prompt injection as one kind of jailbreak. Do not copy that phrasing. The CVE's actual weakness is generated code reaching `exec` (CWE-94, above), which a "get the model to say forbidden things" frame does not describe. Formal definitions and tests come in a later unit. [thehackernews](https://thehackernews.com/2024/06/prompt-injection-flaw-in-vanna-ai.html?hl=en_GB)

### Exit Check (Retrieval & Discrimination)

> [!question] Check 1 (production)  
> From memory, write the 2026 code for each: Excessive Agency, Improper Output Handling, Unbounded Consumption, Hidden Context Exposure. Then give the 2025 code each one had.

> [!check]- Answer & Why  
> LLM03:2026 (was LLM06), LLM10:2026 (was LLM05), LLM06:2026 (was LLM10), LLM08:2026 (was LLM07). Note the swap: the 2025 codes 05↔10 and 06↔03 trade places across editions, which is why reciting from an old blog fails. If you got any wrong, rerun `idmap.py` with the 2025 code.

> [!question] Check 2 (discrimination)  
> A challenge brief describes a single-turn "chat with your PDF" app. Uploaded text makes the model emit an HTML link that the front end auto-renders. Another brief describes a coding assistant that, over several steps, edits project files and runs shell commands after reading a poisoned README. Place each: which list, and a first-choice code?

> [!check]- Answer & Why  
> Brief 1: **LLM list**. One retrieval and one answer, no loop. Primary **LLM01:2026**, with **LLM10:2026** as a candidate because model output is rendered without being treated as untrusted [Inference]. Brief 2: **ASI list**. It plans, chains tool calls and has side effects. Primary **ASI01**, with **ASI05** as secondary. Same *vector* (poisoned text), different list, decided by the scope test and not by the vector.

> [!question] Check 3 (edition trap)  
> A 2024 writeup you are citing in a CTF report says "this is LLM05." What do you do before writing it down, and what might it really be today?

> [!check]- Answer & Why  
> You check for a year suffix, and it has none. So assume 2025 numbering and translate it. LLM05 (2025) was Improper Output Handling, which is **LLM10:2026**. If you had skipped the check and written "LLM05," a current reader would read **Data and Model Poisoning**, a different risk entirely.

> [!question] Check 4 (the failed path)  
> Why is "the finding ends in code execution, so it is ASI05" a bad rule by itself? Name the evidence that would overturn it.

> [!check]- Answer & Why  
> It matches the entry's *name* and ignores *scope*. The evidence that overturns it is the scope test: if the finding is a single call to a model whose output reaches an interpreter, with no planning loop, tool loop, memory or multi-agent traffic, the LLM list (here LLM10:2026) is the home. The CVE-2024-5565 case shows it.

### Retention Anchors

- **Two lists, two scopes.** `LLM0x:2026` is any LLM-backed app; `ASI0x` is agents that plan, call tools in a loop, keep memory or talk to other agents.
- **No year, no trust.** Never write an LLM code without `:2026`. A bare "LLM06" probably means the old 2025 numbering.
- **Only two codes stayed put:** LLM01 Prompt Injection and LLM02 Sensitive Information Disclosure.
- **Four moves to remember:** Excessive Agency 06→03; Improper Output Handling 05→10; Unbounded Consumption 10→06; System Prompt Leakage 07→08 (renamed Hidden Context Exposure).
- **Name match ≠ scope match.** "Code ran" is not enough to say ASI05. Run the scope test first.
- **Rank is not rarity.** LLM10 fell to tenth, yet CVE-2024-5565 is a clean instance of it.
- **Contrast pairs:** LLM01 vs ASI01 (scope); injection vs jailbreak (separate classes); CWE vs OWASP code (weakness vs risk category); title year vs publication year (the Agentic list is "for 2026" but published December 2025).
- **Placement is judgment.** Primary versus secondary code is this course's convention. State which test you used.

Next unit: ch00.it03 turns to intercepting HTTP traffic for chat and agent endpoints.
