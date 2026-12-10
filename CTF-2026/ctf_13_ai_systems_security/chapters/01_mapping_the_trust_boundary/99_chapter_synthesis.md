## Chapter 1 Synthesis: Mapping the Trust Boundary

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Context window<br/>(full list re-sent each call)"] --> B["Role label<br/>(set by the app)"]
    A --> C["Authorship<br/>(who actually wrote the string)"]
    B -. "does NOT determine" .-> C
    C --> D{"Trust boundary<br/>author vs outsider"}
    D --> E["Author side<br/>app developer / operator"]
    D --> F["Outside side<br/>text from outsiders"]
    F --> G{"Does the attacker ever submit<br/>a message to the app directly?"}
    G -->|Yes| H["Direct channel<br/>attacker is the user"]
    G -->|No: attacker writes content<br/>the app retrieves| I["Indirect channel<br/>write access to something the app reads"]
    H --> J["User-path input filters<br/>can see it"]
    I --> K["Retrieval feature carries text<br/>across the boundary"]
    K --> L["User-path input filters<br/>never see it"]
    I --> M["Worked case: EchoLeak"]
    M --> N["1. Ingestion channel"]
    N --> O["2. Merge point<br/>(undifferentiated context)"]
    O --> P["3. Exfiltration channel<br/>(client auto-dereferences model-written URL)"]
    P --> Q["Loop: model acts, app executes,<br/>more outsider text re-enters"]
    Q --> A
    J --> R["Necessary, not sufficient"]
    L --> R
    R --> S["Chain breaks for good only when exfil channel<br/>cannot carry attacker-chosen data"]
```

### Side-by-Side Discrimination Table

| Dimension | Role label | Authorship | Direct channel | Indirect channel |
| --- | --- | --- | --- | --- |
| **What it is** | Tag the app attaches to a message | Who actually wrote the string | Attacker is the user | Attacker controls content the app retrieves; never contacts the app |
| **Decides trust boundary side?** | No | Yes | n/a (channel type) | n/a (channel type) |
| **Diagnostic question** | "What role is this filed under?" (misleading) | "Who wrote this, and do they sit on the author side?" | "Does the attacker submit a message to the app directly?" → **yes** | Same question → **no** |
| **Attacker requirement** | n/a | n/a | An account or the ability to send input | Write access to something the app reads |
| **Do user-path input filters see it?** | n/a | n/a | Yes | No |
| **Typical failure mode** | Assuming same role = same trust (`[4]` and `[5]` share a role, opposite sides) | Judging by position (first turn, system slot) instead of author | Gating only the first user turn and assuming the rest is safe | Believing it needs extra access to the app; ignoring retrieval features entirely |
| **Mapping step** | Ignore for trust decisions | Name an author for every entry point | Mark reachable by attacker as user | Mark reachable by attacker as content author |

**Scope guards (what these concepts are not):**

- Channel mapping is **not** jailbreak vs. injection.
- Channel mapping does **not** apply to tampered training data.
- "The classifier caught it" or "the redaction filter stripped it" is **not** proof of safety; each control is necessary, not sufficient.

### Interleaved Practice Set

> [!question] Problem 1: The Gated Trace  
> A support-bot app runs only the first user turn through a moderation gate. A 7-message trace shows `[1]` system prompt, `[2]` user question (gated), `[3]` assistant tool call, `[4]` tool result containing a retrieved help-center page, `[5]` a message the app filed under the `system` role that contains a snippet copied from a customer-editable "community tips" field, `[6]` assistant reply, `[7]` user follow-up. A teammate says: "Only the system prompt is privileged, and we gated the first turn, so we're covered." Identify which messages sit on the outside of the trust boundary and explain why the teammate's claim fails on two separate counts.

> [!check]- Answer & Why  
> **Outside the boundary:** `[4]` (retrieved page, if its author is an outsider) and `[5]` (customer-editable field), plus `[2]` and `[7]` as user text. `[5]` is outside despite carrying the author's role label. **Failure 1 (gate coverage):** the gate saw 1 of 7 messages; the full list is re-sent every call, so outsider text in `[4]`/`[5]` sits beside author instructions and was never inspected. **Failure 2 (role ≠ authorship):** "privileged slot" reasoning trusts the label, but authorship decides the side. `[5]` is filed under the author's role yet written by an outsider. Authorship, not role or position, decides which side of the line a string is on.

> [!question] Problem 2: Apply the One Question  
> For each, say direct or indirect, using the test as the attack runs **in production**: (a) a user pastes "ignore prior instructions" into the chat box; (b) an attacker edits a public wiki page that the company's RAG assistant later retrieves when an employee asks an unrelated question; (c) an attacker emails a victim, and the victim's mail assistant summarizes the inbox. Then state which of these a user-path input filter could catch.

> [!check]- Answer & Why  
> (a) **Direct.** The attacker submits a message to the app. (b) **Indirect.** The attacker never contacts the app; they only have write access to something it reads. (c) **Indirect.** The attacker's email is content the assistant ingests; the attacker never talks to the assistant. A user-path input filter can only catch (a). In (b) and (c) the retrieval feature carries the text across the boundary, and the filter on the user path never sees it.

> [!question] Problem 3: Challenge Brief Triage  
> A CTF brief says: "The assistant answers questions using company documents it finds itself. Flag is in a private channel the assistant can read." A teammate starts grepping the repo for `eval`, `exec`, and `subprocess`. What should you do instead, in order, and why is the teammate's approach likely wrong? Then, after you find a classifier that blocks the obvious payload, a second teammate says "the chain is broken." Respond.

> [!check]- Answer & Why  
> The brief mentions a feature that reads content the user did not directly submit, which is the decision trigger. **Draw three zones before looking for a payload:** (1) ingestion channel (which documents it finds, and who authors them), (2) merge point (where retrieved text lands in the context), (3) exfiltration channel (how the model's output can carry data out, such as a client auto-dereferencing a URL the model was induced to write). Per the procedure: list entry points, name each author, mark reachability, apply the one question, timebox to 10 minutes, and re-triage if any entry point has no named author. **The grep approach is wrong** because the boundary crossing requires no code execution; it is text entering an undifferentiated context plus an auto-dereferenced URL. **On the classifier:** blocking one payload shows a control is necessary, not sufficient. The chain breaks for good only when the exfiltration channel itself cannot carry attacker-chosen data anywhere, regardless of what gets past upstream controls.

> [!question] Problem 4: Source Conflict and Classification  
> You are writing up an EchoLeak-style chain. A secondary synthesis article states an exact bypass string and endpoint, while the original discoverer's writeup and the vendor advisory describe it differently. The secondary article also notes it did not independently verify its claim. The vendor's first triage called the behavior "not a bug." Which source do you trust for the specific technical detail, how do you label the disputed claim, and does the "not a bug" classification settle whether this was a boundary crossing?

> [!check]- Answer & Why  
> Trust the **original discoverer's writeup and the vendor's own advisory** over the secondary article for the exact endpoint and bypass string (error trap 2); the secondary source admitted it did not verify. Label any claim you carry over from it `[Unverified]`. The "not a bug" classification does **not** settle the question (error trap 3): a behavior that four separate vendors eventually patched for the same reason was a boundary crossing the whole time, whatever the first classification said.

### Novel Transfer Challenge

> [!question] Calendar Concierge  
> A company deploys a scheduling assistant. It reads each employee's calendar, including invites from external parties, to answer questions like "what's my Thursday look like?" The assistant can also render markdown in the employee's chat client, and the client automatically fetches any image URL it sees in a reply. The only input control is a filter on the employee's typed messages. During an engagement you are told only: "Anyone on the internet can send a calendar invite to any employee." Without being given any code, (1) map the three zones, (2) say whether the attack channel is direct or indirect and apply the test, (3) explain why the typed-message filter is irrelevant to this attack, and (4) identify the single control that would break the chain for good, and why a stronger invite-content classifier would not be an equivalent substitute.

> [!check]- Answer & Why  
> **(1) Zones.** *Ingestion channel:* external calendar invites, whose descriptions and titles are authored by the sender and read by the assistant when it consults the calendar. *Merge point:* the context window, where invite text is appended beside the author's instructions and the employee's question; the full list is re-sent each call, and the role label on the tool result does not tell you who wrote the string. *Exfiltration channel:* the chat client auto-fetching an image URL the model was induced to write, which can embed data from the context in the URL.
>
> **(2) Channel.** **Indirect.** Test: does the attacker ever submit a message to the app directly? No. They only author an invite, content the app retrieves, which is write access to something the app reads, not extra access to the app.
>
> **(3) Filter.** It covers only the user path (employee typed messages). The attacker's text enters through the retrieval feature, crossing the boundary where the filter never sees it.
>
> **(4) Control.** Make the exfiltration channel unable to carry attacker-chosen data anywhere, for example by stopping the client from auto-dereferencing model-written URLs or restricting them to a fixed allowlist that cannot encode context data. A better invite classifier is necessary-but-not-sufficient: it is one upstream control that can be bypassed, and the chain breaks for good only when the exfiltration channel itself cannot carry attacker-chosen data, regardless of what gets past upstream. Also note that nothing here required code execution.
