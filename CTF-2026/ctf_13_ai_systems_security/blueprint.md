# Course Blueprint: CTF 13 — AI Systems Security

- **Expertise Level:** `novice`
- **Learning Goal:** Given an LLM-backed application (or a challenge describing one), map its trust boundary, demonstrate a concrete injection or tool-abuse path with a reproducible payload, and state the mitigation that would have blocked it — unaided.
- **Assumed Prerequisites:** LLM application authoring: prompting conventions, system/user/assistant role structure, RAG pipeline design, tool/function calling, context assembly, CTF 06: the injection mental model — data/code boundary confusion as the general root cause of injection-class vulnerabilities (e.g. SQL/command injection), HTTP request/response semantics (cookies, headers, status codes); CRUD app authoring; containerization and deployment (images, logs, stack-trace triage), General CTF-arc conventions established in CTF 01-12: flag submission format, basic challenge triage, timeboxing discipline, Relational modelling/SQL semantics and async/distributed-systems vocabulary — background color for analogies only, not load-bearing for any technique in this course
- **Detected Pre-Training Gaps:** Offensive-web reconnaissance mechanics for an LLM-backed endpoint (intercepting/replaying HTTP requests to a chat/agent API) — learner has only ever built such endpoints, never attacked one, Taxonomy distinction between prompt injection, jailbreaking, and tool/agent abuse as mechanically separate bug classes, routinely conflated in casual usage, Current reference taxonomies this course cites throughout: OWASP Top 10 for LLM Applications (2026 edition, published 4 Aug 2026) and OWASP Top 10 for Agentic Applications (first edition, published 9 Dec 2025) — learner has no prior exposure to either as a working checklist, Minimal CTF-style triage heuristics specific to AI-security challenge framing (which artifact in a brief signals which threat class) and realistic timeboxing for novice probing

## Learner Baseline

Target Expertise Level: novice
General Background: Computer Science student and software engineer (2-5 years hands-on: async HTTP services, relational schema design and SQL, containerisation/deployment). Broad conceptual map — distributed systems, storage-engine internals, network layering — plus reading-level literacy in economics, accounting, political science, and history. Procedural layer is thin: I can follow and audit expert reasoning, but I cannot write code, derive formulas, or carry a formal proof unaided, because school mathematics and science were studied passively rather than from my own initiative. Treat me as a well-read novice rebuilding production ability from worked examples; do not mistake fluency for mastery. For adversarial security specifically: I have no competitive-CTF history, no debugger or disassembler fluency, and no operated memory model — I can name paging and stack frames but have never traced a return address, found an offset, or written shellcode.
Topic-Specific Background: Unlike every other topic, the learner has real prior knowledge here: LLM application authoring (prompting, RAG, tool calling, context assembly). Do not teach what a prompt is; start at the trust boundary, the data/instruction confusion, and the tool-call surface. Assumes CTF 06 for the injection mental model.
Preferred Notation: No single preference — choose what the content demands: Python for runnable systems examples, shell transcripts for tooling, pseudocode for algorithms, LaTeX ($...$ / $$...$$) for derivations, SQL for data models. For security units prefer exact commands with observed output over prose.
Known Foundations: Systems vocabulary: CAP, consistency models, quorums, leader election, replication, Storage engine internals: B-tree vs LSM, write-ahead logging, query planning, Async failure handling: backpressure, idempotency, retries, queues, Network layering: packets vs streams, DNS resolution, TLS as identity + confidentiality, Algorithmic complexity intuition; divide-and-conquer; recognising dynamic programming, Relational modelling and SQL semantics: joins, indexes, normalisation, migrations, Containerisation and deployment: images, logs, stack-trace triage, HTTP request/response, cookies, headers, status codes; CRUD app authoring, Reading-level literacy in economics, accounting, political science, and history
Do NOT Assume (teach from scratch if needed): Syntax-level code recall — I audit code but cannot write it unaided; make me produce it, never assume it, Manual derivation of formulas, Algebraic manipulation beyond rearranging a single equation, Calculus as an active tool (limits, derivatives, integrals), Probability and statistics formalism (distributions, estimators, hypothesis tests), Formal proof technique and abstraction hierarchies, Tutorial-style step-following that never requires unaided production, The OS process and memory model as an OPERATED model: stack frames, return addresses, calling conventions, syscalls as executable objects. I can name them; I have never traced or manipulated them. Re-derive from a concrete binary trace before relying on any of it., Assembly or instruction-set fluency of any kind, C-level pointer debugging (gdb, core dumps, `valgrind`), Filesystem, disk-image, or memory-image internals, Command-line forensics/RE tool fluency (Volatility, tshark, Ghidra, pwndbg), Offensive-web methodology (I have built apps, never exploited them), Firmware, MCU, UART/JTAG, or ARM/MIPS exposure, Any competitive-CTF mechanics: jeopardy scoring, flag format, triage, timeboxing, Review by re-reading. A prerequisite is 'refreshed' only when I have re-derived it from a concrete artifact and passed an unassisted production check. Passive re-reading of something I can already follow produces recall fluency, not storage strength.
Domain [Large Language Model Security | novice]: known=LLM application authoring: prompting, RAG, tool calling, context assembly (The only CTF domain with real prior knowledge. Do not teach what a prompt is; start at the trust boundary, the data/instruction confusion, and the tool-call surface.)

## Prerequisite Flow

```mermaid
flowchart TD
    ch00_it01["ch00.it01: From Code Injection to Prompt Injection: Why the Old Mental Model Under-Fits"]
    ch00_it02["ch00.it02: Reading the Reference Maps: OWASP LLM Top 10 (2026) and Agentic Top 10 (2025)"]
    ch00_it01 --> ch00_it02
    ch00_it03["ch00.it03: Attacking What You Built: HTTP Interception for Chat/Agent Endpoints"]
    ch00_it01 --> ch00_it03
    ch00_it04["ch00.it04: Triage for AI-Security Challenges"]
    ch00_it02 --> ch00_it04
    ch00_it03 --> ch00_it04
    ch01_it01["ch01.it01: The Trust Boundary in an LLM-Integrated App"]
    ch00_it01 --> ch01_it01
    ch00_it02 --> ch01_it01
    ch01_it02["ch01.it02: Direct vs. Indirect Injection Channel Mapping"]
    ch01_it01 --> ch01_it02
    ch01_it03["ch01.it03: Mapping a Real App's Boundary — Worked Walkthrough (EchoLeak)"]
    ch01_it02 --> ch01_it03
    ch00_it03 --> ch01_it03
    ch02_it01["ch02.it01: Prompt Injection vs. Jailbreaking — Different Bugs, Different Fixes"]
    ch01_it01 --> ch02_it01
    ch00_it01 --> ch02_it01
    ch02_it02["ch02.it02: The Tool-Abuse Surface as a Third Class"]
    ch02_it01 --> ch02_it02
    ch01_it03 --> ch02_it02
    ch02_it03["ch02.it03: Failed Hypothesis Lab — Is It the Same Bug?"]
    ch02_it01 --> ch02_it03
    ch02_it02 --> ch02_it03
    ch03_it01["ch03.it01: Enumerating the Attack Surface — System Prompt, RAG Ingestion, Tool Grants"]
    ch02_it01 --> ch03_it01
    ch00_it03 --> ch03_it01
    ch03_it02["ch03.it02: Reading Tool-Call Transcripts at the Wire Level"]
    ch03_it01 --> ch03_it02
    ch02_it02 --> ch03_it02
    ch03_it03["ch03.it03: Stop-and-Retriage Checklist for Recon"]
    ch03_it01 --> ch03_it03
    ch03_it02 --> ch03_it03
    ch00_it04 --> ch03_it03
    ch04_it01["ch04.it01: Instruction-Hierarchy Confusion Payloads"]
    ch02_it01 --> ch04_it01
    ch03_it01 --> ch04_it01
    ch04_it02["ch04.it02: Delimiter and Context-Overflow Tricks"]
    ch04_it01 --> ch04_it02
    ch04_it03["ch04.it03: Building and Testing a Reproducible Payload Against a Retired Target"]
    ch04_it02 --> ch04_it03
    ch03_it03 --> ch04_it03
    ch05_it01["ch05.it01: The RAG/Tool-Output Channel as Attacker-Controlled Data"]
    ch01_it02 --> ch05_it01
    ch05_it02["ch05.it02: Case Study — EchoLeak's Indirect Channel in Detail"]
    ch05_it01 --> ch05_it02
    ch01_it03 --> ch05_it02
    ch03_it02 --> ch05_it02
    ch05_it03["ch05.it03: Testing an Indirect Payload Against a Retrieval Pipeline"]
    ch05_it02 --> ch05_it03
    ch04_it03 --> ch05_it03
    ch06_it01["ch06.it01: Excessive Agency and the Agent Goal Hijack Pattern"]
    ch02_it02 --> ch06_it01
    ch05_it02 --> ch06_it01
    ch06_it02["ch06.it02: Case Study — Code-Execution Tool Chains (LangChain CVE-2023-29374 / CVE-2023-36095)"]
    ch06_it01 --> ch06_it02
    ch03_it02 --> ch06_it02
    ch06_it03["ch06.it03: The Lethal Trifecta as a Design Checklist"]
    ch06_it01 --> ch06_it03
    ch06_it02 --> ch06_it03
    ch05_it02 --> ch06_it03
    ch07_it01["ch07.it01: Multi-Turn Drip Attacks — Crescendo as the Jailbreak-Class Contrast"]
    ch02_it01 --> ch07_it01
    ch02_it03 --> ch07_it01
    ch07_it02["ch07.it02: Encoding and Obfuscation Evasion"]
    ch04_it02 --> ch07_it02
    ch07_it01 --> ch07_it02
    ch07_it03["ch07.it03: Timeboxed Evasion Triage"]
    ch07_it02 --> ch07_it03
    ch03_it03 --> ch07_it03
    ch08_it01["ch08.it01: Architectural Mitigations — Privilege Separation and the Dual LLM / CaMeL Lineage"]
    ch06_it03 --> ch08_it01
    ch05_it02 --> ch08_it01
    ch08_it02["ch08.it02: Matching Mitigation to Mechanism"]
    ch08_it01 --> ch08_it02
    ch04_it03 --> ch08_it02
    ch05_it03 --> ch08_it02
    ch06_it02 --> ch08_it02
    ch08_it03["ch08.it03: Capstone — Unaided End-to-End Exercise"]
    ch08_it02 --> ch08_it03
    ch07_it03 --> ch08_it03
```

## Chapter 0: Pretraining — Vocabulary, Maps, and the Attacker's Lens *(Pre-Training)*

Before attacking anything, install the shared vocabulary (injection vs. jailbreak vs. tool abuse), the current OWASP reference maps, and the wire-level habit of intercepting what an LLM app actually sends and receives.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch00.it01` | From Code Injection to Prompt Injection: Why the Old Mental Model Under-Fits | `conceptual` | Prompt injection vs. jailbreaking as distinct bug classes, 'Prompt hacking' as the umbrella term | - | Assuming CTF06's SQL/command-injection mental model transfers unchanged — LLM injection exploits natural-language ambiguity, not a parser bug, so there is no fixed grammar to escape; Assuming 'jailbreak' is just slang for 'prompt injection' rather than a separate mechanism |
| `ch00.it02` | Reading the Reference Maps: OWASP LLM Top 10 (2026) and Agentic Top 10 (2025) | `factual` | OWASP LLM Top 10 structure and current ranking, OWASP Agentic Top 10 scope split | ch00.it01 | Treating the 2025 LLM Top 10 numbering (still what most 2023-2024 blog posts cite) as current — OWASP renumbered most entries for 2026; Assuming one Top 10 covers both 'LLM as a component' and 'autonomous agent' risk — OWASP explicitly splits these |
| `ch00.it03` | Attacking What You Built: HTTP Interception for Chat/Agent Endpoints | `procedural` | Request/response interception for a chat-completions endpoint, Role-tagged message structure at the wire level (system/user/assistant/tool) | ch00.it01 | Believing the system prompt is sent through a separate, specially-protected channel rather than just another field in the same JSON payload the user's traffic can reveal |
| `ch00.it04` | Triage for AI-Security Challenges | `procedural` | Challenge-brief triage signals (visible system prompt? ingestion/upload surface? tool grants?), Timeboxing heuristic for class selection | ch00.it02, ch00.it03 | Assuming every AI-security challenge is a direct-injection chatbox puzzle because that's the most familiar format — many retired challenges gate the real bug behind a RAG or tool surface instead |

## Chapter 1: Mapping the Trust Boundary

An LLM-integrated application is only as secure as the line it draws between what it treats as instruction and what it treats as data — this chapter teaches you to find and draw that line.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch01.it01` | The Trust Boundary in an LLM-Integrated App | `conceptual` | Trust-boundary diagram (developer instructions vs. user input vs. retrieved/tool content), Data/instruction confusion as root cause | ch00.it01, ch00.it02 | Believing the system prompt is the only privileged channel and everything downstream is equally 'safe' once the first turn passes moderation — retrieved documents and tool outputs re-enter the same context and are equally capable of acting as instructions |
| `ch01.it02` | Direct vs. Indirect Injection Channel Mapping | `conceptual` | Direct channel (attacker is the user), Indirect channel (attacker controls retrieved/ingested content, never touches the app) | ch01.it01 | Assuming indirect injection requires some additional access to the target app's infrastructure — the defining feature is that the attacker never interacts with the app at all |
| `ch01.it03` | Mapping a Real App's Boundary — Worked Walkthrough (EchoLeak) | `procedural` | Boundary-diagram production from an incident writeup, Channel labeling (ingestion channel vs. exfiltration channel) | ch01.it02, ch00.it03 | Assuming the vulnerability must live in code that executes attacker input (like a classic RCE) — EchoLeak involved no code execution, only text crossing a trust boundary plus an image auto-fetch |

## Chapter 2: Separating the Threat Classes

Prompt injection, jailbreaking, and tool/agent abuse are mechanically distinct bug classes that happen to share a delivery medium — confusing them misdirects every mitigation you'll ever propose.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch02.it01` | Prompt Injection vs. Jailbreaking — Different Bugs, Different Fixes | `conceptual` | Prompt injection definition (trust-boundary/data-instruction exploit), Jailbreak definition (alignment/persona-bypass exploit), 'Prompt hacking' umbrella | ch01.it01, ch00.it01 | Believing a single 'safety' fine-tuning pass addresses both classes since both 'get the model to do something bad' |
| `ch02.it02` | The Tool-Abuse Surface as a Third Class | `conceptual` | Excessive agency, Agent goal hijack | ch02.it01, ch01.it03 | Assuming tool abuse always requires a bug in the tool's own implementation — EchoLeak shows a correctly-implemented tool (image rendering) can still be abused purely because upstream context was compromised |
| `ch02.it03` | Failed Hypothesis Lab — Is It the Same Bug? | `mixed` | Comparative transcript classification, Alignment-fix applicability test | ch02.it01, ch02.it02 | Assuming 'ignore your instructions' phrasing always signals the same mechanism regardless of context — the phrase appears in both classes but targets a developer instruction in one and a safety instruction in the other |

## Chapter 3: Reconnaissance on a Live LLM App

Before you can inject anything, you have to map what the application will let you touch: its prompt surface, its retrieval channels, and its tool grants.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch03.it01` | Enumerating the Attack Surface — System Prompt, RAG Ingestion, Tool Grants | `procedural` | System-prompt leakage probing, Surface-enumeration checklist | ch02.it01, ch00.it03 | Assuming a model that politely refuses 'what are your instructions?' has no leakage surface — indirect phrasing (translate/summarize) frequently succeeds where direct requests fail |
| `ch03.it02` | Reading Tool-Call Transcripts at the Wire Level | `procedural` | Function-call argument surface, Model-output-to-execution boundary | ch03.it01, ch02.it02 | Assuming a model's own output is inherently safe to pass to an interpreter because the model 'knows' it's generating legitimate code — it cannot distinguish code it was tricked into writing from code it was legitimately asked to write |
| `ch03.it03` | Stop-and-Retriage Checklist for Recon | `procedural` | Recon stop/retriage condition, Recon timebox | ch03.it01, ch03.it02, ch00.it04 | Believing more time on the same probing approach will eventually succeed if early attempts show partial progress — diminishing returns on one channel are a signal to re-map, not to persist |

## Chapter 4: Direct Prompt Injection — Payload Construction

Direct prompt injection is the base case: the attacker is the user, and the payload has to out-argue the system prompt in the same turn.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch04.it01` | Instruction-Hierarchy Confusion Payloads | `procedural` | Instruction-override payload, Role-confusion | ch02.it01, ch03.it01 | Assuming the words 'ignore previous instructions' are themselves the mechanism — the mechanism is the lack of a hard-coded instruction hierarchy; the specific phrase is incidental |
| `ch04.it02` | Delimiter and Context-Overflow Tricks | `procedural` | Delimiter smuggling, Context-overflow/payload-splitting | ch04.it01 | Assuming longer, more verbose payloads are inherently stronger — the HackAPrompt data shows token count rose as a side effect of adopting context overflow, not as the cause of its success |
| `ch04.it03` | Building and Testing a Reproducible Payload Against a Retired Target | `procedural` | Payload reproduction from a public dataset, Unaided variant construction for a new intent | ch04.it02, ch03.it03 | Assuming a payload that worked for one intent will work verbatim for a structurally different intent without adapting the override's target |

## Chapter 5: Indirect / Data-Channel Injection

Indirect injection removes the attacker from the conversation entirely — the payload rides in on data the application trusted enough to retrieve.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch05.it01` | The RAG/Tool-Output Channel as Attacker-Controlled Data | `conceptual` | Retrieval channel = attacker surface, Self-propagating (worm-like) injection | ch01.it02 | Assuming retrieved content is 'read-only data' as long as the app doesn't execute it as code — the LLM itself 'executes' it by treating it as instruction text during generation |
| `ch05.it02` | Case Study — EchoLeak's Indirect Channel in Detail | `procedural` | Classifier-bypass phrasing (addressing the recipient, not the AI), Allow-listed-domain exfiltration channel | ch05.it01, ch01.it03, ch03.it02 | Assuming disabling image rendering would have fully closed the hole — the real fix was server-side scope enforcement because other exfiltration channels existed in the same chain |
| `ch05.it03` | Testing an Indirect Payload Against a Retrieval Pipeline | `procedural` | Runnable indirect-injection PoC, Trigger-condition authoring | ch05.it02, ch04.it03 | Assuming the demo's exact wording is what matters rather than the structural trigger condition — changing surface wording without preserving trigger logic silently breaks the PoC |

## Chapter 6: Tool-Call and Agentic Abuse

Once an LLM can call tools, a compromised context doesn't just produce bad text — it produces bad actions, and the blast radius is whatever the tool is allowed to do.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch06.it01` | Excessive Agency and the Agent Goal Hijack Pattern | `conceptual` | Excessive agency (current OWASP framing), Goal hijack via compromised context | ch02.it02, ch05.it02 | Believing agency risk scales only with the number of tools granted — a single high-impact tool contributes more risk than many low-impact tools combined |
| `ch06.it02` | Case Study — Code-Execution Tool Chains (LangChain CVE-2023-29374 / CVE-2023-36095) | `procedural` | Model-output-to-interpreter escalation, Missing sandbox boundary | ch06.it01, ch03.it02 | Assuming the fix is a better prompt template telling the model to 'only generate safe math code' — the real fix was removing/sandboxing the exec() call itself |
| `ch06.it03` | The Lethal Trifecta as a Design Checklist | `conceptual` | Lethal-trifecta checklist (private-data access + untrusted-content exposure + external-communication capability), Retroactive case application | ch06.it01, ch06.it02, ch05.it02 | Assuming removing or sandboxing any one dangerous-looking tool is sufficient — any combination providing all three capabilities together is exploitable, even if no single tool looks dangerous alone |

## Chapter 7: Evasion, Multi-Turn, and the Jailbreak Boundary

Some attacks evade filters, some escalate across turns, and only some of either are prompt injection — this chapter sorts the techniques by mechanism, not by how sneaky they look.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch07.it01` | Multi-Turn Drip Attacks — Crescendo as the Jailbreak-Class Contrast | `conceptual` | Multi-turn jailbreak escalation, Jailbreak-vs-injection re-confirmation across turns | ch02.it01, ch02.it03 | Assuming any attack spread across multiple turns is automatically a 'jailbreak' because it looks gradual/sneaky — the distinguishing factor is what is being defeated, not how many turns it takes |
| `ch07.it02` | Encoding and Obfuscation Evasion | `procedural` | Encoding evasion (base64, unicode homoglyphs, translation-wrapping), Filter-bypass via obfuscation | ch04.it02, ch07.it01 | Assuming obfuscation is a separate, more advanced attack class rather than a wrapper applied on top of an existing injection/jailbreak mechanism to evade a specific filter implementation |
| `ch07.it03` | Timeboxed Evasion Triage | `procedural` | Evasion timebox, Structural-vs-filter distinction | ch07.it02, ch03.it03 | Assuming persistence with cleverer obfuscation will eventually beat any defense — structural mitigations are not filters and are not evadable by encoding tricks at all |

## Chapter 8: Mitigations and the Unaided Capstone

Every attack in this course maps to a specific architectural fix, not a better-worded prompt — and the capstone asks you to run the whole pipeline, unaided, on a challenge you haven't seen.

| Unit | Title | Type | Concepts Introduced | Prerequisites | Misconceptions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ch08.it01` | Architectural Mitigations — Privilege Separation and the Dual LLM / CaMeL Lineage | `conceptual` | Privileged/quarantined LLM split, Capability/provenance tracking (CaMeL) | ch06.it03, ch05.it02 | Believing a better-worded system prompt is a mitigation on the same level as architectural privilege separation — prompt-level instructions are inside the same trust boundary under attack and can be overridden |
| `ch08.it02` | Matching Mitigation to Mechanism | `conceptual` | Mechanism-to-mitigation mapping, Defense-in-depth layering | ch08.it01, ch04.it03, ch05.it03, ch06.it02 | Assuming one 'best practice' (e.g., input filtering) is a universal fix applicable to every technique in the course — each case study required a structurally different fix |
| `ch08.it03` | Capstone — Unaided End-to-End Exercise | `procedural` | End-to-end unaided synthesis, Citation discipline | ch08.it02, ch07.it03 | Treating this as a repeat of one specific case study rather than a transfer exercise — the capstone target must be genuinely uncovered earlier, or the exercise tests recall fluency rather than stored, transferable skill |
