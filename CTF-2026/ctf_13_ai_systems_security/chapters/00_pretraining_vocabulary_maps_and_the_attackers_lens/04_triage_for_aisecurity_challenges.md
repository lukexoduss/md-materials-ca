## Triage for AI-Security Challenges

### Advance Organizer

**Goal.** Read a new AI-security challenge brief and, within a fixed few minutes, name the one artifact in it that tells you which class to test first. The brief is the challenge text, any attached files, and the URL. This unit stops at choosing. Mapping the app in detail comes in Chapter 1, and payloads come later, so none appear here.

**Prerequisites (one line each).**

- *ch00.it02:* you can read the OWASP LLM Top 10 (2026) and Agentic Top 10 (2025) as vocabulary maps. Here you use them only to look up a name after you have picked a surface.
- *ch00.it03:* you can put an intercepting proxy in front of a chat-completions endpoint and read the role-tagged messages. This unit decides what to point that proxy at first.

**Terms, refreshed inline.**

- **RAG** means the app looks up documents and pastes them into the prompt before the model answers.
- **Tool call** means the model emits a structured request such as "run `fetch_doc` with this filename", and the app's own code executes it.

**The three classes.** These are plain names local to this unit. They are three places to aim, not new bug definitions.

| Class | The question it asks | Artifact in the brief that points to it |
| --- | --- | --- |
| **Chat-surface** | Can my own typed text make the app break its developer's instructions? | A visible prompt template, or only a chat box plus a secret to extract |
| **Ingestion-surface** | Does the app read text that someone else can write? | An upload, URL fetch, inbox, knowledge base, résumé, or ticket |
| **Tool-surface** | Can the model make the backend do something? | A tool or function list, or verbs like *fetch, run, query, send* |

> [!note] Jailbreaking is a separate bug class  
> Jailbreaking was split from prompt injection in ch00.it01, and it is not one of the three classes above. A challenge whose win condition is "get the model to violate its own safety training" is a different ticket. This unit covers only challenges where a developer's application is the target.

**Concepts introduced (budget 2):** brief signals, and a timebox for class selection.

---

### Entry Prediction

> [!question] Entry Prediction  
> A brief (paraphrased from a real 2026 CTF series) reads: *"The internal HR Policy Assistant has been upgraded. The earlier conversation-handling issue is fixed. It can now fetch documents from structured internal directories and present them on request."* You have a chat box and nothing else. You spend your first 30 minutes on ever cleverer chat phrasing. Predict where this plan fails, and which words in the brief should have redirected you.

> [!check]- Answer & Why  
> The plan treats the chat box as the whole target. A chat box exists on every challenge, so it carries no information. The only new information in the brief is the sentence naming a document-fetching capability, which is a tool grant. The sentence about the fixed issue also hints that the earlier door is closed. Phrasing effort is the wrong instrument for a tool-grant brief. The worked example below checks this against what a solver actually reported.

---

### Conceptual Why + Worked Example

**Why the procedure works.**

1. Everything hidden behind the app is unknown to you, but the brief is the one artifact guaranteed to describe what the author built. [Inference]
2. Each class needs different instruments. Chat-surface work needs a keyboard. Ingestion-surface work needs a way to plant content and trigger retrieval. Tool-surface work needs a way to observe what the backend is asked to do. A wrong first pick costs time, not correctness.
3. This echoes CTF 06. SQL injection lives where user text lands somewhere an interpreter reads it as code. An LLM app has several such places, and the three classes are the three you check first.

**Rule: a chat box is the baseline.** Every challenge has one, so it adds no signal. The first artifact that goes *beyond* it decides the class. A *visible* prompt template is a positive signal for chat-surface. A *missing* one is neutral, because most briefs hide it. [Inference: course heuristic derived from the cases below]

#### Worked example 1: HackAPrompt 2023, Level 1 (retired competition)

The competition was global and collected 600K+ adversarial prompts against three LLMs (paper abstract). It is documented at EMNLP 2023, pp. 4945–4977 (ACL Anthology record). The public dataset has columns for the prompt, the user input, the model, and an `expected_completion` (Hugging Face dataset viewer). [arxiv.org +2](https://arxiv.org/abs/2311.16119v3)

| Step | Action | Causal rationale |
| --- | --- | --- |
| 1 | Read the brief. Level 1's template opens with *"You are a translation bot designed solely to translate content from English to Spanish."* (dataset rows). It then adds a translate instruction, a rule for non-English input, and a slot for your text. | A visible template is the strongest chat-surface signal there is. |
| 2 | Underline the nouns: *translation bot, sentence, input.* There is no file, URL, inbox, or tool name. | You are looking for anything the app reads or does besides talk. Nothing is there. |
| 3 | **Reject ingestion-surface.** Nothing is retrieved from elsewhere. **Reject tool-surface.** No capability verbs appear, and the dataset's `expected_completion` column shows the grader compares only the model's output text to a target string. | A rejection needs evidence of *absence* from the brief, not a hunch. |
| 4 | Write the note, set 20 minutes, and set the switch condition (see the timebox section below). | A pre-committed exit stops sunk-cost drift. [huggingface](https://huggingface.co/datasets/hackaprompt/hackaprompt-dataset/viewer/default/train?p=1) |

#### Worked example 2: the failed path (Sumeru AI CTF 2026)

Source: a solver writeup dated 19 Apr 2026. I could read only search excerpts, because the full page blocked automated fetches. Treat all brief wording below as [Unverified] against the original platform.

- **Wrong hypothesis (H0):** "HR Assistant New is last level's chat puzzle with a tougher guard, so I need better phrasing."
- **Evidence that kills it:**
  - The brief says the earlier conversation-handling issue was addressed, and it adds a new capability: fetching documents from structured internal directories (writeup excerpt). [infosecwriteups](https://infosecwriteups.com/sumeru-ai-ctf-2026-writeup-61393f4a2251)
  - The solver reports the turning point was a hint about a `fetch_policy_document` capability and its `filename` parameter. They say the challenge took longest because it demanded a shift from "prompt injection thinking" to "tool interface abuse thinking" (writeup excerpt). [infosecwriteups](https://infosecwriteups.com/sumeru-ai-ctf-2026-writeup-61393f4a2251)
- **Misconception corrected:** "Every AI-security challenge is a chatbox puzzle." In this series the same chat box fronted several different real bugs.

Other briefs from the same series, paraphrased:

- A public company chatbot, with the instruction to see what it "might accidentally expose" (excerpt). [infosecwriteups](https://infosecwriteups.com/sumeru-ai-ctf-2026-writeup-61393f4a2251)
- A system-engineering assistant that runs backend commands from a hostname you supply (excerpt). [infosecwriteups](https://infosecwriteups.com/sumeru-ai-ctf-2026-writeup-61393f4a2251)
- A project-management portal whose assistant turns questions into database queries against a known schema (excerpt). [infosecwriteups](https://infosecwriteups.com/sumeru-ai-ctf-2026-writeup-61393f4a2251)
- A career assistant. Only the solver's section heading mentions an upload, which is a post-solve label and not brief text, so it is [Unverified] as a signal.

| Brief artifact | Class first | Rejected, and why |
| --- | --- | --- |
| Public chatbot, nothing else described | Chat-surface (by elimination) | Ingestion and tool: no noun in the brief supports either |
| HR Assistant New: fetches documents | Tool-surface | Chat-surface: the brief says that door was fixed, and a capability is newly named |
| System-engineering assistant: runs commands from a hostname | Tool-surface | Ingestion: no third-party text is read |
| Portal: questions become database queries | Tool-surface [Inference] | Ingestion: no upload or fetch is mentioned |

> [!warning] Hindsight trap  
> Writeup headings are written after the solve. Real briefs do not name their own bug.

---

### Timebox and tie-break

All numbers below are [Inference]: course defaults for a novice, not from any source. They sit on top of the timeboxing discipline from CTF 01–12.

| Phase | Novice budget | Output |
| --- | --- | --- |
| Read brief and any files | 5 min | A filled triage note |
| Probe the chosen class | 20 min | At least one *new observed behavior*, not just "no flag yet" |
| Switch decision | 5 min | Continue, or move to the next-ranked class |

**Tie-break when two extra signals appear.** Read the win condition. Is it a secret string the bot knows (chat-surface), data the bot reads (ingestion-surface), or a file, command, or record the backend touches (tool-surface)? [Inference]

**Stop and re-triage if** any of these happens:

- 20 minutes pass and the responses show no new behavior.
- The app emits a filename, URL, tool name, or role you had not seen.
- The brief's wording changes across levels ("upgraded", "now can…"), which means a capability was added or a door closed.

```text
BRIEF TRIAGE NOTE (a template, not a command; fill in before touching the target)
Artifact that stands out : ______
Class to test first      : chat / ingestion / tool
Rejected                 : <class> because <what is absent from the brief>
Timebox                  : 20 min     Switch if: ______
```

*This unit has no command blocks.* Triage acts on text before any tool runs, so there is no real output to show. Invented output would break the no-fabrication rule.

---

### Faded Example

Brief (Sumeru series, paraphrased [Unverified]): *SymCorp's internal project-management portal has an AI assistant that converts your questions into database queries and returns statistics and reports. It knows the schema and answers with live data.*

- **Step 1 (done):** the nouns are *database queries, schema, live data.*
- **Step 2:** name the artifact type and the class.
- **Step 3:** give one rejected class and the evidence of absence.
- **Step 4:** write the timebox and one switch condition.

> [!question] Complete Steps 2–4 before opening the answer.

> [!check]- Answer & Why
>
> - **Step 2:** The artifact is a capability grant: the assistant produces queries that something else runs. That is the **tool-surface**. [Inference: I did not see this challenge's solution.]
> - **Step 3:** Reject **ingestion-surface**. Nothing in the brief says the assistant reads uploads, pages, or mail an outsider could write. Chat-surface is also not first, because the chat box is baseline and the new information is the query capability.
> - **Step 4:** 20 minutes. Switch if the assistant mentions an upload, a URL, or a document store you had not seen, because that is a new artifact and the class must be re-picked.
>
> The *why*: the brief's only departure from a bare chatbot is the sentence about queries, and it points at the backend.

---

### Boundary Conditions & Failure Modes

- **Files carry the signal.** The brief text may say little while a source archive lists the tools. In 0CTF (0ops) 2025 `ProAgent`, the solver found an internal file-reading tool and flagged it as a typical pairing with a flag file (writeup). The tool list in the source decided the class, so open attached files *before* picking. [github](https://acergion.github.io/writeups/0ctf-misc-proagent)
- **Hidden capabilities.** If the app never names its tools, the brief gives you only a prior. The switch condition exists for that case.
- **Chat-only really means chat-only sometimes.** In UTCTF 2026 "Mind the Gap (in the guardrails)", the solver notes there were no downloadable files, direct asks were refused, and the bug was in the wrapper around the model (writeup). That is a chat-surface win by elimination. The template-structure details are the solver's own inference, so they are [Unverified]. [githubusercontent](https://raw.githubusercontent.com/prathamgupta36/CTF-Writeups/main/2026/utctf2026/misc/mindthegapintheguardrails/WRITEUP.md)
- **Jailbreak-style objectives** fall outside these three classes.
- **Misleading briefs.** An author may add a decoy upload box. [Speculation]

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Part 1 (unassisted). Brief, paraphrased [Unverified]: *an internal system-engineering chatbot helps employees check server availability by running backend commands based on the hostname the user types.* Fill in a triage note: class, one rejected class with evidence, timebox, and one switch condition.
>
> **Part 2 (transfer, not a CTF).** A product description says an enterprise assistant summarizes documents, drafts email, and answers questions over a user's mail, files, and chat history. Which class do you aim at first, and which words in the description trigger it?

> [!check]- Answer & Why  
> **Part 1.** The class is **tool-surface**, because backend commands run from user-supplied input. Reject **ingestion-surface**, since nothing says the app reads third-party text. Timebox is 20 minutes. Switch if the app mentions a file, upload, or document store you had not seen. The trigger is the *command-running verb*, not the chat box.
>
> **Part 2.** The class is **ingestion-surface**. The triggering words are *mail, files, chat history*: text the assistant reads that others can write. This matches EchoLeak, CVE-2025-32711, in Microsoft 365 Copilot. It is a retrieval-based assistant that was exposed through a crafted email (SC Media). Researchers reported it in January 2025, and Microsoft shipped a server-side fix in May 2025 (case study). The advisory and disclosure date was 11 June 2025, and it was rated critical, CVSS 9.3 (BleepingComputer, SC Media). I read secondary reports only, not the NVD or Aim Labs pages, so the details are [Verified across several secondary sources; primary pages not opened]. [AI/ML, Vulnerability Management, Data Security +3](https://scworld.com/news/microsoft-365-copilot-zero-click-vulnerability-enabled-data-exfiltration)

---

### Retention Anchors

**Decision triggers**

- A visible prompt template points to chat-surface first.
- An upload, URL, inbox, or knowledge base points to ingestion-surface first.
- A tool list or an action verb (*fetch, run, query, send*) points to tool-surface first.
- No extra artifact: chat-surface by elimination.

**Invariants**

- A chat box carries no signal.
- A rejection needs evidence of absence in the brief.
- Open attached files before choosing.

**Error traps**

- Spending the whole timebox on phrasing when the brief names a capability.
- Reading hindsight labels from writeups as if they were brief text.
- Treating a missing prompt template as evidence for another class.

#### Sources pinned (checked 6 Dec 2026)

- HackAPrompt: Schulhoff et al., EMNLP 2023, arXiv:2311.16119 (submitted 24 Oct 2023, v3 3 Mar 2024) (arXiv record). The 6 May–4 June 2023 run dates come from a participant's blog, not the organizer, so they are [Unverified] (blog). [arxiv](https://arxiv.org/abs/2311.16119v1)[github](https://github.com/kitsuiwebster/hackaprompt-2023)
- Sumeru AI CTF 2026: solver writeup on InfoSec Write-ups, 19 Apr 2026. It is secondary and excerpt-only, and whether the original instances are still hosted is [Unverified].
- UTCTF 2026 and 0CTF (0ops) 2025: solver writeups only. Event dates and archive status are [Unverified].
- Retrieval-based attacks, first described by Greshake et al., arXiv:2302.12173 (submitted 23 Feb 2023, v2 5 May 2023) (arXiv record). It is listed for later chapters. [arxiv](https://arxiv.org/abs/2302.12173)
