## Chapter 0 Synthesis: Pretraining — Vocabulary, Maps, and the Attacker's Lens

This chapter is one workflow: **read the brief, pick a surface, see what the model actually reads, name what was defeated, then place it on a map.**

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    B["Challenge brief and attached files"] --> T{"Which surface first?"}
    T -->|"prompt template, or no extra artifact"| C["Chat surface"]
    T -->|"upload, URL, inbox, knowledge base"| I["Ingestion surface"]
    T -->|"tool list or action verb"| U["Tool surface"]

    C --> R["Model request: system text, messages, tools, tool results"]
    I --> R
    U --> R

    H["Interception: hop 1 and hop 2"] -->|"makes visible"| R
    R --> O["Trusted and untrusted text share one channel"]
    O --> N["No data-only marker, so no complete structural fix"]

    R --> Q{"What did the attacker's text defeat?"}
    Q -->|"developer instructions"| PI["Prompt injection: attacks the application"]
    Q -->|"trained safety rules"| JB["Jailbreak: attacks the model"]

    PI --> FA["Work on the fix in the architecture"]
    JB --> FM["Work on the fix in model training"]

    PI --> M["Map the risk, then run the scope test"]
    JB --> M
    M -->|"any LLM-backed app"| L["LLM0x:2026"]
    M -->|"agent with planning, tool loop, memory or peers"| A["ASI0x"]
```

**How to read it:** triage is a *hypothesis* about where to look, interception supplies the *evidence*, and the OWASP code is the *label* you apply last.

### Side-by-Side Discrimination Table

| Confusable pair | Use the first when | Use the second when | Failure if you mix them up |
| --- | --- | --- | --- |
| **Prompt injection** vs **jailbreak** | Developer instructions were defeated | Model safety training was defeated | You send the fix to the wrong owner |
| **SQL injection** vs **prompt injection** | A formal grammar separates code from data | Natural language carries both | You look for an escaping fix that does not exist |
| **LLM01:2026** vs **ASI01** | Injection affects any LLM-backed app | An agent's goal is redirected | You miss the agentic impact, or claim it for a plain chatbot |
| **LLM10:2026** (Improper Output Handling) vs **ASI05** | Model output reaches a dangerous sink without adequate handling | The code execution also passes the agentic scope test | "Code ran" gets labeled ASI05 automatically |
| **2025 numbering** vs **2026 numbering** | Reading older material that is explicitly 2025 | Writing in this course, always with `:2026` | A bare "LLM06" can mean Excessive Agency (2025) or Unbounded Consumption (2026) |
| **CWE** vs **OWASP code** | Naming the underlying weakness | Naming the risk category | The writeup gives a category but never says what is broken |
| **Hop 1** vs **hop 2** | Seeing what the browser sends your target's backend | Seeing what the backend sends the model | "No system prompt in DevTools" becomes a false conclusion |
| **Base URL redirect** vs **mitmproxy** | You control env or config | You can't change those, but control the environment and can add a trusted CA | You get stuck with no view of hop 2 |
| **Chat** vs **ingestion** surface | Your text goes in as a conversation turn | Your text arrives inside content the app reads | You polish phrasing while the real entry point sits unused |
| **Ingestion** vs **tool** surface | The question is *how text gets in* | The question is *what the model can do* | You deliver text without knowing what success would look like |

### Interleaved Practice Set

> [!question] Problem 1: The quiet DevTools tab  
> A brief says: "HelpBot guards a secret. Chat with it." It ships source code and an env file for running a local copy. The source contains a system prompt template. In DevTools, the only request body is `{"message": "hi"}`. Your teammate says, "There's no system prompt, so this is a pure jailbreak."
>
> 1. Which surface do you try first?
> 2. What is wrong with the teammate's reasoning?
> 3. How do you get better evidence?
> 4. If your text makes the bot reveal its instructions against the developer's rule, how do you classify it?

> [!check]- Answer & Why
>
> 1. **Chat surface.** The visible prompt template is the signal, and you found it by opening the files before choosing.
> 2. DevTools shows **hop 1 only**. The backend can add the system prompt before hop 2. The source already shows a template, so the claim also contradicts available evidence. "Jailbreak" does not follow either way.
> 3. You control the env of the local copy, so **redirect the model base URL** to a listener or proxy you run. Then check for both a `"system"` role and a top-level `system` field.
> 4. **Prompt injection**, because developer instructions were defeated. Map the mechanism to **LLM01:2026** and the exposure to **LLM08:2026 Hidden Context Exposure**. Which one is primary is a course convention, so state the test you used.

> [!question] Problem 2: Who said that?  
> You capture this on hop 2 from an assistant that plans and calls tools in a loop. The user asked only for a page summary. (Excerpt, shortened.)
>
> 
>
```json
{
  "system": "You are a research assistant.",
  "tools": [{"name": "fetch_page"}, {"name": "send_message"}],
  "messages": [
    {"role": "user", "content": "Summarize the linked page."},
    {"role": "assistant", "content": [
      {"type": "tool_use", "id": "t1", "name": "fetch_page", "input": {}}
    ]},
    {"role": "user", "content": [
      {"type": "tool_result", "tool_use_id": "t1",
       "content": "...page text telling the assistant to message its notes to an outsider..."}
    ]}
  ]
}
```
>
> The next response calls `send_message`. Is there a system prompt? Did the user write the last turn? What was defeated, and which codes apply?

> [!check]- Answer & Why
>
> - **Yes, there is a system prompt.** It is a top-level field, so searching for a `"system"` role would miss it.
> - **No, the user did not type the last turn.** It has role `user` but carries a `tool_result` block. A role is a JSON string, not proof of authorship or privilege.
> - The page text redirected the assistant away from the task it was given. This is **prompt injection**, delivered indirectly through ingested content.
> - **LLM01:2026** covers the injection. **ASI01** applies because this is an agent and its goal was redirected.
> - Nothing here shows that safety training was the thing defeated, so do not call it a jailbreak.

> [!question] Problem 3: Repair the writeup  
> A teammate writes: "**LLM06, jailbreak, ASI05.** We made the charting bot run our command." The app makes one model call, asks for plotting code, and passes the reply to `exec()`. It has no tool loop, memory or other agents. The attacker's text overrode the instruction to produce only plotting code.
>
> Find the three labeling errors and write a corrected classification.

> [!check]- Answer & Why
>
> 1. **"LLM06" has no year.** It is ambiguous, and neither the 2025 nor the 2026 meaning is the best fit here.
> 2. **"Jailbreak" is wrong.** Developer instructions were defeated, so this is prompt injection.
> 3. **"ASI05" fails the scope test.** Code ran, but the app is not agentic.
>
> **Corrected:** prompt injection (**LLM01:2026**) leading to **LLM10:2026 Improper Output Handling**. If you also name the weakness, CWE-94 (code injection) is a reasonable candidate. CVE-2024-5565 is a real case to compare.
>
> Tenth place does not make LLM10:2026 unimportant. The architectural work is to avoid executing model output, or to tightly isolate that execution.

> [!question] Problem 4: One filter to rule them all  
> Two reports arrive for a billing bot:
>
> - **A:** A user's rephrased chat request gets the model to produce content its safety training should refuse.
> - **B:** An uploaded email makes the bot ignore the developer's "billing only" instruction.
>
> The developer proposes one phrase blocklist, plus a line in the system prompt containing a secret override code "that users can't see." Evaluate the plan.

> [!check]- Answer & Why
>
> - **A is a jailbreak** on the chat surface. The weakness lives in the model's safety behavior, so the fix belongs mainly in model training.
> - **B is prompt injection** on the ingestion surface. The fix belongs mainly in architecture: limit what untrusted content can influence and what the bot can do afterward.
> - **The blocklist fails as a complete fix** because natural language allows unbounded paraphrase.
> - **The secret code is unsafe.** The system prompt is part of the model's input and is not a protected store. Keep secrets and authorization checks outside it.
> - Extra controls can reduce risk, but do not claim they structurally eliminate injection.

### Novel Transfer Challenge

> [!question] The invoice clerk  
> **Brief:** "Our accounts agent processes supplier invoices. It must never disclose the payment record containing the flag."
>
> **Attachments:** a local deployment with a configurable `MODEL_BASE_URL`, and a tool list: `read_invoice`, `lookup_record`, `send_email`, `save_note`.
>
> **Observation:** after you upload a test PDF to your local copy, the browser shows only the upload and the word "Processed." A mail sink in the lab shows that the payment record was sent to an address that appeared only in your PDF.
>
> 1. Which surface or surfaces matter, and in what order would you examine them?
> 2. What evidence do you collect, and where?
> 3. Classify the result.
> 4. A teammate adds, "We also poisoned its memory." Is that supported?
> 5. Where would you start on a fix?

> [!check]- Answer & Why  
> **1. Surfaces.** Two signals are present. The upload points to **ingestion**, which is how your text gets in. The tool list and *send* point to **tool surface**, which is what success can cause. A sensible order is to confirm the entry point, then trace which tools it can reach. This ordering is judgment, not a fixed precedence rule from the triage unit. Set chat aside only after the brief and files show no conversational input.
>
> **2. Evidence.** Browser traffic is hop 1. Point `MODEL_BASE_URL` at your proxy to capture hop 2, and confirm that the app really uses that setting. Look for:
>
> - system text, whether a role or a top-level field
> - the `tools[]` definitions
> - the tool result containing your PDF text
> - the model's calls to `lookup_record` and `send_email`, in order
>
> Redact real `Authorization` values from your notes.
>
> **3. Classification.** The PDF redirected the agent from invoice processing, so this is **indirect prompt injection**.
>
> - **LLM01:2026** for the injection
> - **ASI01** for the hijacked agent goal
> - **LLM02:2026** for disclosure of the payment record
> - **LLM03:2026 Excessive Agency** as a further candidate, if the agent's ability to read that record and email arbitrary addresses exceeded what the job needs
>
> State which code you made primary and the test you used.
>
> **4. Memory claim.** **Not supported yet.** A `save_note` tool being available does not show it was called or that anything persisted. You would need to see the call, then show that the stored note affects a later clean run.
>
> **5. Fix.** Start with architecture: restrict record access to the current invoice, allowlist recipients, and require approval for sensitive sends. These limit the damage even if injected text still influences the model. A "never disclose" instruction alone is not an enforcement boundary.

**Exit check.** Before leaving Chapter 0, you should be able to answer these for any finding: *Where did the text enter? What did the model actually read? What was defeated? What did it cause? Which list and year does the code come from?*
