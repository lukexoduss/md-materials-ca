## Direct vs. Indirect Injection Channel Mapping

### Advance Organizer

**Where this fits.** Chapter 1 maps the *trust boundary* of an LLM-backed app. In ch01.it01 you saw that the developer's instructions, the user's message, and retrieved or tool-returned content all end up in one block of text that the model reads. The model cannot tell which part came from whom.

**The problem this unit solves.** Before you pick a payload location or a defense, you need to know how the attacker's text gets into that block. Only two routes exist:

- **Direct channel:** the attacker *is the user*. They type or submit text to the app themselves.
- **Indirect channel:** the attacker controls content the app retrieves or ingests. They write it once, somewhere the app will later read, and never contact the app.

**Scope guard (two separate bug classes).** Prompt injection and jailbreaking are distinct bug classes. A later unit defines both precisely.

- **Source conflict:** OWASP's LLM01:2025 page says the two terms are often used interchangeably. It also describes jailbreaking as a form of prompt injection. [owasp](https://genai.owasp.org/llm01-prompt-injection/)
- **This course's position:** we keep them separate.
- **What this unit covers:** channel mapping only asks *how the text reached the model*. It says nothing about whether model safety training was bypassed. Do not use "jailbreak" as a synonym for either channel.

**Runnable material.** No command block appears in this unit, because classification is a reading skill and a made-up terminal transcript would be worse than none. Every example below is a public, dated record you can open. Retrieved 6 Dec 2026.

---

### Entry Prediction

> [!question] Commit before you read on  
> **Hypothetical scenario (illustrative; no payload shown).** An internal assistant answers employee questions by searching the company wiki. A contractor with wiki-edit rights adds a paragraph to a page. The paragraph is addressed to the AI, not to humans. The company has also put a filter on the employee chat box that blocks known attack phrases.
>
> Predict: (a) Is this the direct or the indirect channel? (b) Does the chat-box filter ever see the contractor's paragraph?
>
> > [!check]- Answer & Why  
> > (a) **Indirect.** The contractor never sends a message to the assistant. They edited content the assistant reads later, when someone else asks a question.
> >
> > (b) **No.** The filter sits on the path from the employee's chat box into the model. The paragraph arrives by a different path, retrieval. The filter only ever sees the employee's ordinary question.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: one real incident, told as a story

**Slack AI, PromptArmor, 20 Aug 2024.** Slack AI answers natural-language questions about messages and files the asker can access. PromptArmor showed that an attacker could make Slack AI leak data from private channels the attacker was not a member of, just by posting in a public channel. [promptarmor](https://www.promptarmor.com/resources/data-exfiltration-from-slack-ai-via-indirect-prompt-injection)

The reason it worked is that a user's query pulls from both public and private channels, including public channels the user has not joined. The attacker's text sat in a place the search covered. [promptarmor](https://www.promptarmor.com/resources/data-exfiltration-from-slack-ai-via-indirect-prompt-injection)

The attacker never typed into Slack AI. A *victim* asked a normal question, and the search pulled in both the victim's own private data and the attacker's planted text. How the data left the building is a separate topic and is out of scope here.

#### Representational: the same story as a diagram

```mermaid
flowchart LR
  ATK["Attacker"]
  VIC["Victim user"]
  UIN["App chat input"]
  FIL["User-input filter"]
  SRC["Content the app reads: web page, channel post, file, repo"]
  RET["Retrieval or tool step"]
  CTX["Context assembly: one text stream"]
  LLM["Model"]
  ATK -- "DIRECT: message to the app" --> UIN
  VIC -- "ordinary question" --> UIN
  UIN --> FIL --> CTX
  ATK -. "INDIRECT: plants text, never contacts the app" .-> SRC
  SRC --> RET --> CTX
  CTX --> LLM
```

Read it as two roads into one room. The filter guards only the top road. Text from the bottom road reaches the model without ever passing it.

#### Abstract: the invariant rule

> **One question:** *Does the attacker ever submit a message to the app directly?*
>
> - **Yes → direct channel.**
> - **No → indirect channel.** The attacker's text reaches the model because the app fetched it on someone else's behalf.
>
> **Predicted consequence:** a defense that only filters user input is blind to every indirect attack, by construction.

**How to apply the question at the edges.** *Submitting* means your own action makes the app run on your text and respond to you.

- **Slack:** the attacker's post does not trigger Slack AI for the attacker. → indirect.
- **Wiki edit:** it triggers nothing. → indirect.

This is the course's working heuristic [Inference], not a quotation from any source.

---

### First-Principles Mechanism & Misconceptions

#### Why the two channels exist

The root cause is the one from CTF 06: data and instructions are confused. Greshake et al. state the indirect version directly: adding retrieval to an LLM blurs the line between data and instructions. [arxiv](https://ar5iv.labs.arxiv.org/html/2302.12173)

A direct attacker *is* a user, so the developer can see and filter the user path. An indirect attacker rides along on a feature the developer added on purpose (search, browsing, file reading). The app itself carries the attacker's text across the trust boundary.

**Boundary conditions:**

- **Per attack, not per app.** One app can expose both channels. Classify each attack path separately.
- **Visibility doesn't matter.** Injected text does not need to be human-readable, as long as the model parses it. A hidden comment still counts. [owasp](https://genai.owasp.org/llmrisk/LLM01/)
- **Lab caveat.** In a CTF sandbox you often press "summarize" yourself, because you must play the victim to trigger the app. Ask the one question about the attack *as it would run in production*, not about your test harness.

#### Worked Example (complete): classify the Slack AI attack

| Step | Action | Causal reason |
| --- | --- | --- |
| 1. List every text-entry point for one victim query | (a) system prompt, (b) victim's question, (c) search results from channels | You can't classify a route you haven't listed. |
| 2. Name the author of each | (a) Slack, (b) the victim, (c) *any workspace member who can post where search looks* | Channel depends on who can write the text, not on where it sits. |
| 3. Ask the one question | Attacker's only action was a public post. Slack AI was never queried by the attacker. | "Submit to the app" fails. |
| 4. Classify | **Indirect** | Follows from step 3. |
| 5. Predict a user-input filter | It sees only (b), the victim's benign question. | The attack travels on entry point (c). |

**Alternatives rejected**

- **"Direct":** rejected at step 3.
- **"Just an access-control bug":** this was Slack's initial position. Slack concluded on 19 Aug that the behavior was intended, because public channel messages are searchable by design. The access rules did work as designed. What failed is that searchable text from *anyone* was then treated as trusted by the model. That is a trust-boundary problem. It is not an access problem. [decrypt](https://decrypt.co/?p=246002)

**Mitigation that would have blocked this path [Inference]:**

- **Segregate untrusted content.** OWASP lists separating and clearly denoting untrusted content to limit its influence. Treat channel text as data, never as instruction. [owasp](https://genai.owasp.org/llm-risk/llm01-prompt-injection/)
- **Constrain output.** A model that cannot render attacker-supplied links from retrieved text breaks the chain.
- **What Slack actually changed.** Salesforce said it deployed a patch, and a security trade outlet's headline reports the same. I could not verify what the patch did. [Unverified]

#### Faded Example: Greshake et al., 2023

**Source.** arXiv:2302.12173, submitted 23 Feb 2023, revised 5 May 2023. The authors' own repository describes an injection hidden in a page's Markdown as a comment, invisible to a regular visitor. I have not verified whether the live Wikipedia article was edited or a copy was used. [arxiv](https://arxiv.org/abs/2302.12173)[github](https://github.com/greshake/llm-security)

> [!question] Step 1: Who is the attacker, and what do they touch?  
> The attacker writes the hidden comment. The victim later asks the AI-integrated browser feature about that page. Does the attacker submit anything to the app?
>
> > [!check]- Answer & Why  
> > **No.** The attacker's only act is publishing page content. The paper's own summary says attackers can exploit apps remotely, without a direct interface, by injecting prompts into data likely to be retrieved. Therefore: indirect. [icml](https://icml.cc/virtual/2023/27283)

> [!question] Step 2: Would a filter on the victim's question catch it?
>
> > [!check]- Answer & Why  
> > **No.** The victim's question ("what does this page say?") is benign. The hostile text rides in on the page. This is the abstract rule applied.

> [!question] Step 3: The same repository shows a code-completion variant. What is the retrieval path there?
>
> > [!check]- Answer & Why  
> > The assistant reads files in the developer's project, such as an imported package's contents. The repository's example is a package named "empty", active until the completion engine purges it from context. The author is the package publisher, not the developer. Indirect again. [github](https://github.com/greshake/llm-security)

---

### Contrasting Cases

| Case (dated) | Who wrote the text the model obeyed | Attacker submitted to app? | Channel | Seen by a chat-box filter? |
| --- | --- | --- | --- | --- |
| **A.** Goodside demo, 12 Sep 2022 [S1] | The person typing into the prompt | Yes | **Direct** | Yes |
| **B.** Remoteli.io bot, 15 Sep 2022 [S2] | The tweeter whose own tweet triggered the bot | Yes. Their tweet made the bot respond to them [Inference]. | **Direct** | Yes, if the filter covered mentions |
| **C.** Greshake et al., Feb 2023 [S3] | The page or package author | No | **Indirect** | No |
| **D.** Slack AI, 20 Aug 2024 [S4] | A public-channel poster | No | **Indirect** | No |
| **Non-example:** tampered pre-training or fine-tuning data [S5] | Whoever altered the training set | n/a | **Neither** | n/a |

**Case notes**

- **A.** Goodside's tweet is dated 12 Sep 2022. The prompt asked for a translation, then told the model to disregard the directions above and output a fixed string. The model replied "Haha pwned!!" The attacker and the user were the same person. [incidentdatabase](https://incidentdatabase.ai/reports/2093)[simonwillison](https://simonwillison.net/2022/Sep/12/prompt-injection/)
- **B.** Looks different, behaves the same. On 15 Sep 2022 a recruitment startup released a Twitter bot that replied to any mention of "remote work" using GPT-3. The delivery surface was a public feed, but the attacker still triggered the app on their own text. That is why "does the attacker submit a message?" beats "does it look like a chat box?". [simonwillison](https://simonwillison.net/2022/Sep/12/prompt-injection/)
- **C and D.** Both pass the same test: the attacker wrote content, someone else triggered the app. In D, PromptArmor also claims the Aug 14 file-ingestion change could remove even the need for workspace membership. That is the vendor-researcher's claim and I did not test it. [Unverified]
- **Non-example.** OWASP's data-and-model-poisoning entry covers manipulated pre-training, fine-tuning, or embedding data. Use only the pre-training and fine-tuning part. A tampered document in a RAG store is Case D territory. Channel mapping applies only when text reaches the model at inference time. [owasp](https://genai.owasp.org/llm-risk/llm01-prompt-injection/)

**Pinned sources (all retrieved 6 Dec 2026)**

| ID | Source | Date pinned |
| --- | --- | --- |
| S1 | Willison, "Prompt injection attacks against GPT-3", simonwillison.net | 12 Sep 2022 |
| S2 | Same post (bot paragraph); The Register in-brief | 15 Sep 2022 event; 19 Sep 2022 report |
| S3 | Greshake et al., arXiv:2302.12173; github.com/greshake/llm-security | 23 Feb 2023 (v1); 5 May 2023 (v2) |
| S4 | PromptArmor, "Data Exfiltration from Slack AI via Indirect Prompt Injection"; disclosure to Slack 14 Aug; Slack reply 19 Aug | 20 Aug 2024 |
| S5 | OWASP GenAI, LLM01:2025 and LLM04:2025 | 2025 edition. I did not check whether a later edition exists. [Unverified] |

OWASP's definitions, for the taxonomy: direct injections occur when a user's prompt input directly alters the model's behavior. Indirect ones occur when an LLM accepts input from external sources, such as websites or files. OWASP's own example scenarios include summarizing a webpage that contains hidden instructions. [LLM01:2025 Prompt Injection +2](https://genai.owasp.org/llm-risk/llm01-prompt-injection/)

---

### The Procedure: Channel-Mapping Pass

**Novice timebox: 10 minutes per challenge brief.**

1. **List entry points.** Use the brief-triage signals you already know: visible system prompt, ingestion or upload surface, tool grants.
2. **Write the author.** For each entry point, answer "who writes this text in production?"
3. **Mark reachability.** Can an attacker write there? If so, by submitting to the app, or by writing somewhere the app reads?
4. **Apply the one question** to each reachable path.

**Alternatives rejected, and why**

- **Classify by app features.** Rejected: one app often has both channels.
- **Classify by whether the payload is visible.** Rejected: visibility is irrelevant to the route.
- **Classify by whether the system prompt is visible.** Rejected: it tells you about leakage, not about channel.

**Stop and re-triage if:**

- 10 minutes pass and any entry point still has no named author. You are missing a surface. Return to the brief's signals.
- The only reachable entry point is the chat box and you have spent more than 10 minutes hunting for a second. Accept direct-only and move on, per the timeboxing rule from earlier CTFs.

#### Failed path: a wrong hypothesis and the evidence that kills it

> **Wrong hypothesis:** "Indirect injection needs extra access, such as app servers, accounts on the victim's side, or a compromised vendor."
>
> **Evidence against it:**
>
> - **Greshake et al.** frame the attack as working with no direct interface to the app [S3].
> - **Slack AI.** The attacker was not in the victim's private channel and never queried the assistant [S4]. They needed write access to content the search reads. In that case the cost was ordinary workspace membership.
>
> **Repair:** the access an indirect attacker needs is *write access to something the app reads*. That is usually far weaker than access to the app, and sometimes it is public.

> [!question] Predict → Refute → Repair  
> A teammate says: "The chat-box filter passed our red-team run, so we're covered against injection." What is the specific gap in that claim?
>
> > [!check]- Answer & Why  
> > The red-team run only exercised the direct channel. The filter has no view of the retrieval path, so indirect attacks were never tested. This follows from the rule's consequence. **Repair:** test each entry point that an attacker can write to, not just the chat box.

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> State the one question that separates the channels, and say why a user-input filter cannot see an indirect attack.
>
> > [!check]- Answer & Why  
> > "Does the attacker ever submit a message to the app directly?" Indirect text arrives via retrieval or ingestion, and the filter sits only on the user-input path. Both roads reach the same model, but only one passes the filter.

> [!question] 2. Discrimination  
> Classify each. (a) An attacker types text into a customer-support chatbot telling it to ignore previous guidelines (OWASP's direct scenario). (b) A user asks an LLM to summarize a webpage that contains hidden instructions (OWASP's indirect scenario). (c) A package author puts hostile comments in a package that a developer's code-completion assistant later reads (Greshake et al.).
>
> > [!check]- Answer & Why  
> > (a) **Direct:** the attacker is the user. (b) **Indirect:** the attacker only published the page. (c) **Indirect:** the author never touches the assistant; the developer's editor triggers the read.

> [!question] 3. Novel transfer  
> **Hypothetical brief.** A shop's support bot has a chat widget for customers. It also answers from a knowledge base built partly from customer-written community posts. The shop adds a filter to the chat widget. List the two entry points, classify each, and say which attack path the filter leaves open.
>
> > [!check]- Answer & Why  
> > Chat widget → **direct**. Community posts via the knowledge base → **indirect**. The filter leaves the community-post path open. The attacker writes a post, and a later customer's question retrieves it. The attacker never uses the widget.

> [!question] 4. Spiral link (ch01.it01)  
> In the diagram, both roads cross the trust boundary. What do the two channels share at the root, and what actually differs?
>
> > [!check]- Answer & Why  
> > The root cause is shared: the model treats all text in the context as potential instruction (data/instruction confusion). Only the *route* differs, and with it who can be defended against and where. Direct text passes through the user path. Indirect text passes through the app's own retrieval features.

---

### Retention Anchors

- **Primitives:** direct channel = the attacker is the user. Indirect channel = the attacker controls content the app retrieves and never contacts the app.
- **Test:** "Does the attacker ever submit a message to the app directly?" Apply it to the attack as it runs in production.
- **Causal edges:** the app's retrieval feature carries the attacker's text across the trust boundary. Input filters on the user path therefore never see indirect attacks.
- **Refuted misconception:** indirect injection does not require extra access to the app. It requires write access to something the app reads.
- **Scope guard:** channel mapping is not jailbreak versus injection. It also does not apply to tampered training data.
- **Procedure:** list entry points, name each author, mark reachability, apply the one question. Timebox 10 minutes. Re-triage if an entry point has no named author.
- **Next:** ch01.it03 walks through a real app's boundary as a worked case.
