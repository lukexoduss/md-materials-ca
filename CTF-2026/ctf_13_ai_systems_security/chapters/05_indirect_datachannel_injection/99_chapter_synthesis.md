## Chapter 5 Synthesis: Indirect / Data-Channel Injection

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    subgraph U1["Unit 1: Channel as Attacker-Controlled Data"]
        A["Attacker-writable source<br/>(web page, email, doc, tool output)"]
        B["Retriever / tool call fetches it"]
        C["Context assembly flattens<br/>(no data-only lane)"]
    end

    subgraph U3["Unit 3: Testing the Payload"]
        T1["Trigger signal: behavior or style shifts<br/>after an unprompted retrieval/tool call"]
        T2["Structural trigger:<br/>comment in raw retrieved text,<br/>no sanitization in between"]
    end

    subgraph U2["Unit 2: EchoLeak Case Study"]
        F["Stacked filters, each one narrow signature<br/>(not compositional security)"]
        S["Sink: automatic consumer of output<br/>(renderer, browser, agent action)"]
        P["Allowlisted domain with proxy/relay<br/>= exfiltration channel"]
    end

    A --> B --> C
    C --> M["Model conditions on payload<br/>as part of instruction stream"]
    M --> O["Model output"]
    O --> S
    S --> P
    P --> X["Data leaves; attacker never touched the app"]
    O -. "worm: output re-enters another source" .-> A

    T2 -. "what actually makes it work" .-> C
    T1 -. "detection cue" .-> M
    F -. "bypassed by technique, not by phrase" .-> C
    F -. "does not cover" .-> S

    M -. "NOT a jailbreak:<br/>trust-boundary bug, not alignment bypass" .-> J["Jailbreak (separate class)"]

    W["Wire-level check:<br/>raw role-tagged transcript<br/>shows no provenance marker?"] -. "confirms vulnerable" .-> C
```

**How to read it:** The solid path is the attack chain: writable source, retrieval, flat context, model compliance, output reaching a sink, exfiltration. Dotted lines are the analyst's tools and traps: the detection cue (Unit 3), the filter-stacking fallacy and the proxy-allowlist gap (Unit 2), and the invariant that makes the whole chain possible (Unit 1).

---

### Side-by-Side Discrimination Table

| Dimension | **Indirect / data-channel injection** | **Jailbreak** | **Direct prompt injection** |
| --- | --- | --- | --- |
| **Who writes the payload** | A third party who controls a source the pipeline reads | The user in the chat | The user in the chat |
| **What is attacked** | The trust boundary (data treated as instruction) | The model's alignment/refusal behavior | The app's system-prompt intent |
| **Attacker touches the app?** | No | Yes | Yes |
| **Victim** | Often a *different* user whose session ingests the source | Usually the attacker themselves, seeking forbidden output | The app owner |
| **Root cause** | No data-only lane in the model input | Alignment gaps | Same flat input, user-supplied |
| **Key prerequisite** | Writable source **plus** reachable sink | A prompt that wins against training | Access to the input box |
| **Fix direction** | Provenance marking, spotlighting/delimiting, pre-ingestion scanning, constrained sinks | Alignment training, output moderation | Prompt hardening, input handling |
| **Common wrong belief** | "We never execute fetched content, so it's read-only." | "A good filter list stops it." | "The system prompt outranks the user." |

**Confusable pairs inside the chapter**

| Concept A | Concept B | Use A when… | Use B when… | Failure mode of confusing them |
| --- | --- | --- | --- | --- |
| **Source (writable)** | **Sink (reachable)** | Asking *where the payload gets in* | Asking *where the output can do damage* | Securing only one end; you need **both** present to have attack surface |
| **Stacked filters** | **Compositional security** | Describing *what you deployed* | Claiming a guarantee against an informed attacker | Declaring "three filters = secure"; each covers one narrow signature |
| **Domain allowlist / CSP** | **Server behavior control** | Checking "is this the right certificate/host" | Checking "what will this host do with a request I hand it" | Missing that an allowlisted open proxy/preview/relay is an exfiltration channel |
| **Demonstrated channel closed** | **Vulnerability closed** | Reporting the specific PoC is patched | Claiming the chain is cut | Ignoring other unsupervised consumers of model output in the same pipeline |
| **Phrase that worked** | **Technique that transfers** | Documenting one PoC's wording | Generalizing to the next classifier | Treating "addressed to a human" as a universal bypass instead of one classifier's training-distribution gap |
| **Wording of PoC** | **Structural trigger** | Writing a test case | Explaining why it works | Believing exact wording is load-bearing; the trigger is an instruction in raw retrieved text with no sanitization in between |

---

### Interleaved Practice Set

> [!question] **Problem 1: The "read-only" assistant**  
> A team's design doc says: "Our support bot only *reads* knowledge-base articles. It never executes anything it retrieves, so retrieved text can't hurt us." Two weeks after launch, a support engineer notices the bot started ending every answer with a link to an unfamiliar site, right after it pulled a newly edited KB article. (a) Identify what is wrong with the design doc's claim. (b) Name the detection cue that fits this incident. (c) Is this a jailbreak? Justify.

> [!check]- Answer & Why  
> **(a)** The claim is the refuted belief "we never execute fetched content, so it's read-only data." The model has no data-only lane, so retrieved text is read as part of the instruction stream. "Execution" happens in the model's conditioning, not in a code interpreter.
>
> **(b)** The trigger is a behavior/style change right after an *unprompted* retrieval or tool call, not after a user instruction. The newly edited article is the first suspect, since it is an attacker-writable (or at least editable) source.
>
> **(c)** No. A jailbreak attacks alignment, coercing the model past its own refusals. Here the model was handed a forged instruction through a channel it can't distinguish from legitimate context, which is a trust-boundary bug. The fix is provenance and structural separation, not stronger refusal training.

> [!question] **Problem 2: Auditing a pipeline before launch**  
> You review an email-summarizing agent. It ingests inbound mail (anyone can send), builds one prompt, and its Markdown output is rendered in the user's mail client. The vendor says: "We run three independent injection classifiers, and our CSP only allows images from our own CDN." (a) Name the source and the sink. (b) What two separate weaknesses should you probe in the vendor's defenses? (c) What is the first artifact you ask to see to test whether the pipeline marks provenance?

> [!check]- Answer & Why  
> **(a)** Source: inbound email body (attacker-writable by anyone who can send mail). Sink: the rendering client, an automatic consumer of model output. Writable source plus reachable sink equals attack surface, and the attacker never touches the app.
>
> **(b)** First, stacked classifiers each cover a narrow signature; that is not compositional security against an attacker who knows all three. Second, an allowlist answers "is this the right host," not "what will this host do with a request I hand it." If the CDN domain (or any other allowlisted domain) offers a proxy, preview, or relay feature, it could carry data out. Also enumerate *every* automatic consumer of output, since images are not the only thing that auto-fires.
>
> **(c)** The raw role-tagged transcript (wire-level check). If retrieved email content sits in context with no structural or provenance marker distinguishing it from instructions, the pipeline is vulnerable to this class regardless of the classifiers.

> [!question] **Problem 3: "We closed it"**  
> After a researcher reports an exfiltration via auto-loaded images in your RAG chat product, an engineer patches the renderer to block external image URLs and closes the ticket as "chain cut." (a) What error trap is this? (b) What would you ask before accepting closure? (c) The same report notes the attacker's text was phrased as a note "to the human reader." A colleague proposes adding that exact phrase to a blocklist. Why is that insufficient?

> [!check]- Answer & Why  
> **(a)** The error trap of concluding a vulnerability is closed because the *demonstrated* exfiltration channel is closed. The injection channel (writable source into flat context into model compliance) is untouched.
>
> **(b)** What other unsupervised consumers of model output exist in this pipeline? Examples: link rendering, auto-fetched previews, tool/agent actions, anything that makes a request without a human approving it. Also ask whether any allowlisted host could act as a relay.
>
> **(c)** The phrasing exploited one classifier's specific training distribution; the *technique* (reframing the payload so it falls outside what the classifier learned to flag) is what transfers, not the phrase. A blocklist of one phrase patches a PoC, not the class. Real mitigation is structural: provenance marking, delimiting/spotlighting, scanning before ingestion, and constraining sinks.

> [!question] **Problem 4: Writing the test case**  
> You are asked to test whether a documentation-search agent is vulnerable. A teammate drafts a long, carefully worded payload and says "the exact wording is what makes it work, so we need to get it perfect." (a) Correct the teammate. (b) State what the test must establish structurally. (c) What would a *worm* variant require beyond a single injection?

> [!check]- Answer & Why  
> **(a)** The exact wording is not what is load-bearing. The structural trigger is: an instruction-like comment embedded in raw retrieved text, with no sanitization between retrieval and context assembly. Wording variations may matter for one model's compliance rate, but the vulnerability class doesn't depend on a magic phrase.
>
> **(b)** That the payload sits in an attacker-writable source, is fetched by the normal retrieval path, reaches the model flat in context, and produces an observable behavior change or reaches a sink. Note the limit: whether any given model obeys the note must be tested per model, since it was not established generally.
>
> **(c)** The model's output must re-enter another attacker-reachable source (for example, a sent email or a written document that another instance later retrieves). Output hitting a sink that writes back into a source closes the loop. Remember the published self-replication results come from the authors' lab settings, not production incidents.

---

### Novel Transfer Challenge

> [!question] **Scenario: The calendar-invite scheduling agent**  
> A company deploys an assistant that reads each employee's calendar, drafts meeting prep notes, and can auto-accept invites from the same company domain. Prep notes are posted to a team wiki page that *other* employees' assistants also read when preparing for shared meetings. Invite descriptions can be edited by any invitee. A security engineer says: "Calendar entries are structured metadata, not prose. And the assistant has no browser, so there is no exfiltration risk."
>
> Using this chapter, (1) identify every attacker-writable source and every reachable sink; (2) explain whether the "structured metadata" claim holds; (3) explain why "no browser" does not close the chain; (4) describe how a worm-style spread could occur; (5) propose two structural mitigations and one thing you would *not* rely on; (6) state what remains unverified.

> [!check]- Answer & Why  
> **(1) Sources:** the invite description field (editable by any invitee), plus the team wiki page (written by assistants and possibly humans), plus any attached document or linked page the assistant fetches. **Sinks:** the wiki page (output written to a place other agents read), auto-accept action on invites, any calendar edit or message send the agent can perform, and any rendering of the notes in a client that auto-fetches content. The principle: writable source plus reachable sink equals attack surface, and the attacker (an invitee) never touches the assistant itself.
>
> **(2) The metadata claim fails.** The description field is free text that is flattened into the same token stream as everything else. The model input has no data-only lane, so field labels do not create one unless the harness explicitly builds a structural or provenance boundary. This is the refuted "it's just data" belief in a new costume.
>
> **(3) "No browser" only closes one demonstrated-style channel.** Apply the error trap: enumerate *every* automatic consumer of model output. Here, the agent's own actions (auto-accepting invites, editing events, posting to the wiki, messaging) are unsupervised consumers. Exfiltration or damage can occur through those, for instance by embedding sensitive prep-note content in an invite description or wiki page the attacker can read, or by triggering unwanted actions. Closing the image/browser path does not cut the chain.
>
> **(4) Worm spread:** Attacker edits an invite description with an instruction. Victim A's assistant retrieves it while preparing notes, conditions on it, and writes the instruction (or a paraphrase) into the wiki page. Employees B and C's assistants retrieve that wiki page for shared meetings, repeat the behavior into their own outputs (further wiki pages, invites they send or edit), and so on. Output re-entering another attacker-reachable source is the worm edge. Per the chapter's caveat, demonstrated self-replication is from lab settings, so treat this as a plausible design-review hypothesis, not a claim about observed production incidents.
>
> **(5) Mitigations (structural):** (a) Mark provenance and delimit untrusted fields in context assembly (spotlighting/strict delimiting), and scan content before ingestion, so untrusted text is not presented as instruction-equivalent. (b) Constrain sinks: require human confirmation for auto-accept and for any write to shared locations, and restrict what the agent can include in outputs that other agents will read. **Do not rely on:** stacked classifiers or a phrase blocklist alone, since each covers a narrow signature and is not compositional security against an informed attacker; the technique transfers even when a specific wording is blocked.
>
> **(6) Unverified:** whether any specific model deployed here would obey a given payload was not tested, and the worm path is inferred from the chapter's mechanics, not from a demonstrated production exploit. Verification means checking the raw role-tagged transcript for provenance markers and running a controlled test with a benign marker payload.

---

**Next:** ch06.it01, Excessive Agency and the Agent Goal Hijack Pattern in Tool-Call and Agentic Abuse. Carry forward the source/sink framing: once the model can *act*, every tool it can call becomes a sink.
