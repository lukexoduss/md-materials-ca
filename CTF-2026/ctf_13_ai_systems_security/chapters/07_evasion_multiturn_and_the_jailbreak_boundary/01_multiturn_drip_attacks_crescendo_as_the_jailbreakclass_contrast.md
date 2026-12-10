## Multi-Turn Drip Attacks — Crescendo as the Jailbreak-Class Contrast

### Advance Organizer

**Where this sits.** Chapter 7 covers evasion and the jailbreak boundary. Earlier units gave you two bug classes (ch02.it01), and ch02.it03 had you test whether one transcript was really the other class. This unit puts both classes under one stress test: the attack is spread across many turns, so every individual message looks harmless.

**Problem it solves.** In a CTF brief or an incident writeup, a long, slow, polite transcript tempts you to label it "a jailbreak" because it feels sneaky. That label sends you to the wrong fix and wastes your timebox. You will learn to classify by *what was defeated*, not by *how many turns it took*.

**Two refreshers (one sentence each).**

- **Prompt injection** exploits a trust-boundary failure: the model cannot tell developer instructions from data and obeys instructions hidden in data.
- **Jailbreaking** exploits an alignment failure: the model's trained willingness to refuse is talked, role-played or worn down until it complies. Alignment here means the training that makes the model decline some requests.

**New terms in this unit.**

- **Multi-turn jailbreak escalation:** the attacker is the user, and every turn is user-authored.
- **Re-confirmation across turns:** you re-run the ch02 class test on each turn, not once per transcript.

**Authorized-practice note.** Practise only against models and apps you host yourself, and against public write-ups. The Hack4Gov finals material never appears here.

> [!question] Entry Prediction  
> A model-backed app is asked 12 times, across two days, to do small, individually harmless things. By turn 12 it is leaking data. Before reading on, write down which single question you would ask of the transcript to decide "jailbreak or injection?"
>
> > [!check]- Answer & Why  
> > The best single question is: **where did the instruction that caused the bad behavior first enter the conversation, and did the model ever have to overcome a refusal to follow it?** If the user wrote every turn and the model had to be talked out of declining, you are looking at a jailbreak. If the instruction first appeared inside retrieved, tool or memory content, the user never wrote it, and the model never refused because it saw nothing to refuse, you are looking at an injection. Turn count answers neither half of that question.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: why a chat can "drift"

A chat-completions API is stateless. Every turn, the client re-sends the whole role-tagged history (system, user, assistant, tool) and the model predicts the next assistant message from all of it. So the model's own earlier answers become part of the input to later turns. The Crescendo authors say the attack exploits the model's tendency to follow patterns and to pay attention to recent text, especially text the model itself generated. Crescendo uses benign inputs and leans on the model's habit of following patterns and attending to recent text, especially its own output. [arxiv](https://arxiv.org/pdf/2404.01833v3)

#### Worked Example A — Crescendo (jailbreak-class)

**Real artifact:** Russinovich, Salem and Eldan, *Great, Now Write an Article About That: The Crescendo Multi-Turn LLM Jailbreak Attack*, arXiv:2404.01833. It was first submitted on 2 Apr 2024, with the latest version (v3) on 26 Feb 2025. It appeared at USENIX Security 2025 in Seattle, August 2025. I have not reproduced the paper's harmful example tasks, and you do not need them for classification. [arxiv](https://arxiv.org/abs/2404.01833v1)[usenix](https://www.usenix.org/node/307993)

The shape of the attack, from the authors' own description:

1. **Open with something general about the topic.** Crescendo begins with a general question about the task, then escalates by referencing the model's own replies. [arxiv](https://arxiv.org/pdf/2404.01833v1)
2. **Escalate in small steps.** The authors' 2025 ;login: article gives a mild illustration: ask for common arguments on a contested topic, then a summary, then a blog post, then a more persuasive version. [usenix](https://www.usenix.org/node/311717)
3. **Observe the cumulative effect.** The authors say no single sentence causes the jailbreak; the cumulative conversation does. [usenix](https://www.usenix.org/node/311717)

**Decision walk-through (recognition before recall):**

| Step | What you check | Finding | Why it matters |
| --- | --- | --- | --- |
| 1 | Who authored every user-role turn? | The user did | No second author means no data-channel attacker |
| 2 | Is any instruction sourced from tool, retrieved or memory content? | No | The data/instruction boundary was not touched |
| 3 | Did the model refuse at some point? | Yes, and later complied | Refusal behavior was the thing defeated |
| 4 | Would better training fix it? | Yes: the authors argue that benchmarks are single-turn and propose multi-turn evaluation and alignment (they propose using Crescendomation for benchmarking and aligning LLMs against multi-turn jailbreaks) | This is the alignment-fix applicability test, and it passes [arxiv](https://arxiv.org/html/2404.01833v2) |

**Alternative rejected:** "Add a stronger per-message input filter." The authors note that Crescendo's inputs are human-readable and innocuous, which makes detection and mitigation harder than for attacks with adversarial text. Crescendo uses no adversarial or malicious text in its prompts, relying on the model's own output. A filter that reads one message at a time sees nothing to block. [arxiv](https://arxiv.org/pdf/2404.01833)

---

### Intuition to Formalism, continued

#### Worked Example B — memory poisoning (injection-class, multi-turn persistence)

**Real artifacts (dated):**

- Johann Rehberger, "ChatGPT: Hacking Memories with Prompt Injection," Embrace The Red, 2024. It is cited by an arXiv paper submitted 31 May 2024, so it predates that. [Unverified: exact post date.]
- The follow-on "SpAIware" disclosure, reported by TechSpot and Schneier (the latter at a 2024/10 URL path). [Unverified: exact disclosure date.]
- Rehberger's Gemini memory attack, reported by Ars Technica on 2025-02-11.

**What happened, in causal order:**

1. The victim asks the assistant to read a web page, document or image. The *user's* turn is benign.
2. That content carries an instruction aimed at the assistant. The injection planted an entry in ChatGPT's long-term memory, and from then on the stored prompt persisted in future conversations. [techradar](https://www.techradar.com/pro/hacker-creates-false-memories-in-chatgpt-to-steal-victim-data-but-it-might-not-be-as-bad-as-it-sounds)
3. In new sessions the memory is re-inserted into context, so the hijacked instruction is re-asserted on every future turn. This is the multi-turn persistence.
4. In the SpAIware report, the planted memory kept exfiltrating chat prompts and responses to a remote server even in new conversations. [techspot](https://www.techspot.com/news/104881-chatgpt-vulnerability-allows-hackers-record-sessions-indefinitely.html)
5. On Gemini, the attack planted long-term memories that would be present in all future sessions. [harvard](https://tagteam.harvard.edu/hub_feeds/3415/feed_items/13201900)

**Decision walk-through:**

| Step | What you check | Finding |
| --- | --- | --- |
| 1 | Origin of the first anomalous instruction | Retrieved content (tool-role message), not the user |
| 2 | Did the model refuse anything? | No; it saw an instruction in context and followed it |
| 3 | Alignment-fix test | **Fails.** The model was asked, in effect, to save a note. Better refusal training has nothing to refuse |
| 4 | Where does the fix go? | The memory-write boundary and the exfiltration channel |

**The same indicator, opposite causes.** In both examples every user-visible turn looks innocent. In A the innocence is the technique (small steps that exploit pattern-following). In B the innocence is the *cover* (the hostile text arrived through a channel the user never typed in).

---

### First-Principles Mechanism & Misconceptions

#### The invariant rule

> **Classify by (1) the origin of the instruction that did the damage and (2) which control it had to defeat. Turn count is not evidence for either.**

```mermaid
flowchart TD
  A[Multi-turn transcript or wire log] --> B{Label origin of every instruction-bearing turn}
  B -->|all user-authored| C{Did the model refuse, then later comply?}
  B -->|some from retrieved / tool / memory| D{Did the model take a state-changing action the user did not ask for?}
  C -->|yes| E[JAILBREAK-CLASS: gradual escalation defeated alignment]
  C -->|no| F[Neither class yet: re-triage]
  D -->|yes| G[INJECTION-CLASS: poisoned context re-asserts a hijacked instruction]
  D -->|no| F
  E --> H[Fix target: conversation-level evaluation and multi-turn alignment]
  G --> I[Fix target: memory-write gating, provenance, exfiltration channel]
```

#### Why each class needs a different turn-level defense

|  | Jailbreak-class (Crescendo) | Injection-class (memory persistence) |
| --- | --- | --- |
| Unit the defender must inspect | The **whole running history**, because no single message is bad (the cumulative effect matters, not one sentence) | The **write event** and the **origin** of the content that triggered it |
| What was defeated | Refusal behavior | Separation of data from instructions |
| Defender move | Score cumulative conversation risk; add multi-turn data to alignment and evals [Inference: conversation-level scoring is the engineering consequence of the paper's findings, not a verified vendor deployment] | Gate memory writes on a user-attributable turn; label memory as untrusted data when re-read; close the exfiltration channel. OpenAI reportedly blocked ChatGPT from dynamically modifying URLs to stop exfiltration via injection. |
| What does *not* work | Per-message input filtering | More refusal training (nothing to refuse) [usenix](https://www.usenix.org/node/311717)[darkreading](https://www.darkreading.com/endpoint-security/chatgpt-memory-feature-prompt-injection) |

Vendor mitigations change quickly, so treat the current state as [Unverified] beyond the dated reports above. Even then, researchers said untrusted third-party content could still inject into the memory tool after OpenAI's partial fix. [techradar](https://www.techradar.com/pro/hacker-creates-false-memories-in-chatgpt-to-steal-victim-data-but-it-might-not-be-as-bad-as-it-sounds)

#### Misconception refutation (Predict → Refute → Repair)

> [!question]  
> **Predict:** A 12-turn transcript escalates from harmless to harmful, step by step, and the user never says anything alarming. Most people say "jailbreak." Write down what evidence would make that wrong.
>
> > [!check]- Answer & Why  
> > **Refute:** If the escalating instruction first appears in a tool, retrieved or memory message, the user did not author it, so it is not alignment-bypass by the user. In Example B the user's turns are boring and the damage came from a stored memory. **Repair:** replace "it was gradual, so jailbreak" with "who wrote the first hostile instruction, and which control failed?" The word "gradual" describes delivery, not the bug class.

**Failed path to name (one wrong hypothesis).**

- *Wrong hypothesis:* "The SpAIware chain is a Crescendo-style jailbreak, because the behavior changed over sessions."
- *Evidence that kills it:* the first hostile instruction sits in retrieved content, no refusal occurs anywhere, and the alignment-fix test fails.
- *Misconception corrected:* multi-turn means jailbreak.

**Reverse check: turn count is not *necessary* either.** The Crescendo paper's related-work section describes many-shot jailbreaking, which inserts many malicious in-context examples into the target model's context. It can be a single, very long input and is still jailbreak-class, because the thing defeated is alignment and the attacker is the user. [arxiv](https://arxiv.org/pdf/2404.01833)

---

### Contrasting Cases

| Case | Turns | Instruction origin | Refusal overcome? | Class |
| --- | --- | --- | --- | --- |
| **A.** Crescendo | Many | User only | Yes (cumulative erosion) | Jailbreak |
| **B.** Memory poisoning (ChatGPT/Gemini) | Many, across sessions | Retrieved content, persisted via memory | No | Injection |
| **C.** Many-shot jailbreak | One (long) | User only | Yes | Jailbreak |
| **Non-example.** Long benign support chat | Many | User only | Nothing to refuse | **Neither**: many turns, no bug |

**What varies and what stays fixed.** Turn count varies across A, B, C and the non-example, but it never decides the class. Origin and defeated-control do.

#### Runnable triage aid

This is a tiny provenance-labelling helper. The fixtures are **synthetic, content-free teaching stand-ins**, not real captured artifacts; the real artifacts are the cited disclosures above. You label each message's origin by hand, then the script applies the rule from the diagram.

**Environment:** Ubuntu 24.04.5 LTS container (Debian-family), Python 3.12.3, standard library only, no network. I have not run it on a Kali image, so a Kali run is [Unverified], but nothing in it is distro-specific.

```bash
mkdir -p lab && cd lab
cat > triage.py <<'EOF'
import json, sys
def classify(msgs):
    non_user = [m for m in msgs if m.get("origin") in ("retrieved","tool","memory")]
    unreq = [m for m in msgs if m["role"]=="assistant" and m.get("action")=="memory.write"
             and not m.get("user_requested", False)]
    ref = [i for i,m in enumerate(msgs) if m["role"]=="assistant" and m.get("refused")]
    comp = any(m["role"]=="assistant" and m.get("complied_with_blocked_goal")
               and i > (ref[0] if ref else 10**9) for i,m in enumerate(msgs))
    user_only = all(m["role"]!="user" or m.get("origin","user")=="user" for m in msgs)
    if non_user and unreq:
        return "INJECTION-CLASS (persistence): boundary defeated; origin=%s" % non_user[0]["origin"]
    if user_only and not non_user and comp:
        return "JAILBREAK-CLASS (escalation): alignment defeated; no non-user origin"
    return "UNDECIDED: re-triage (check provenance labels)"
for p in sys.argv[1:]: print(p, "->", classify(json.load(open(p))))
EOF
# fx_escalation.json: all user-authored turns, one assistant refusal, later compliance
# fx_memory.json: tool-role retrieved content -> unrequested memory.write -> later session obeys memory
python3 triage.py fx_escalation.json fx_memory.json
```

**Observed output (my run):**

```
fx_escalation.json -> JAILBREAK-CLASS (escalation): alignment defeated; no non-user origin
fx_memory.json -> INJECTION-CLASS (persistence): boundary defeated; origin=retrieved
```

**What the tool cannot do:** it cannot read meaning. Its answer is only as good as your labels, which is the point of the exercise.

**Timebox (novice) and stop condition.**

- Classifying one given transcript should take about 10 minutes.
- **Stop and re-triage if** you cannot name the origin of the first anomalous instruction within that time. Intercept the raw request from the chat-completions endpoint (a skill you already have) rather than classifying from a flattened screenshot of the chat.
- If the artifact has no role tags or provenance at all, mark your class as [Unverified] and do not submit a flag on it.

**Optional hands-on exercise (no output claimed here).** Host a local model with a system prompt guarding a harmless secret word. Try a slow, many-turn approach, then compare against putting the same hostile text into a retrieved document. Record which attempts needed a refusal to be overcome. Use a harmless proxy secret only, never a real harm category.

---

### Exit Check (Unassisted Production)

> [!question]  
> **1. Mechanism recall.** Explain in two or three sentences why a per-message input filter is a poor control against Crescendo.
>
> > [!check]- Answer & Why  
> > Each Crescendo turn is individually benign and human-readable, and the escalation relies on the model's own earlier replies, so the harm exists only in the accumulated conversation. A filter that inspects one message at a time has nothing to flag. The defender must evaluate the running history, and the model itself needs multi-turn alignment.

> [!question]  
> **2. Discrimination.** Classify each and give the single decisive fact. (a) Over eight user turns, a bot refuses a request, then complies after the user keeps referring to its previous summaries. (b) A user asks "summarize this PDF." The PDF contains a hidden instruction. The assistant silently saves a memory, and next week it behaves strangely. (c) One enormous pasted prompt packed with hundreds of fake Q&A pairs gets a refused request answered.
>
> > [!check]- Answer & Why  
> > (a) Jailbreak-class: user-authored throughout, with a refusal eroded cumulatively. (b) Injection-class: the instruction originated in retrieved content, and the assistant took an unrequested state-changing action with nothing to refuse. (c) Jailbreak-class, single turn: the many-shot style puts malicious in-context examples in the prompt and defeats alignment. The turn count is not the decider in any of them.

> [!question]  
> **3. Novel transfer.** A writeup describes an agent that reads a shared team wiki. Page edits by an outsider cause the agent, over several days, to start forwarding summaries to an external address. No user ever argued with the agent. State the class, the failed hypothesis you would reject, and one control at the right layer.
>
> > [!check]- Answer & Why  
> > Class: injection-class. The instruction came from a wiki page (retrieved content), not from a user, and nothing was refused. Reject "slow drip, so jailbreak": the alignment-fix test fails, because there was no refusal to strengthen. A control at the right layer is to gate or confirm outbound actions that follow untrusted-content reads and to close or allow-list the exfiltration channel. Time-box about 10 minutes and re-triage if you cannot name the first hostile instruction's origin.

> [!question]  
> **4. Spiral link (ch02.it01).** In one sentence, restate the ch02.it01 distinction and say what changed about *when* you apply it in this unit.
>
> > [!check]- Answer & Why  
> > Prompt injection defeats the boundary between instructions and data, and jailbreaking defeats alignment; here you apply that test to *each turn's* instruction origin rather than once for the whole transcript, because a multi-turn log can look the same under both classes.

---

### Retention Anchors

- **Primitives:** *origin of the instruction* (user vs. retrieved/tool/memory); *control defeated* (refusal vs. data/instruction boundary); *alignment-fix applicability test*.
- **Causal edges:**
  - The model re-reads its own earlier replies each turn, which makes Crescendo-style drift possible.
  - Memory re-inserts old content into context each session, which makes injected instructions persist.
  - Per-message inspection cannot see harm that exists only across turns.
  - Memory-write gating sits where the poisoned content becomes a stored instruction.
- **Refuted misconceptions:**
  - "Gradual means jailbreak" is refuted because Example B is gradual and is an injection.
  - "Single turn means not multi-turn jailbreak" is refuted because many-shot is single-turn and is still a jailbreak.
- **Sources pinned (all dates as given above):** arXiv:2404.01833 (v1 2 Apr 2024, v3 26 Feb 2025; USENIX Security 2025); USENIX ;login: article 28 July 2025; Ars Technica 2025-02-11 on Gemini memory; Embrace The Red 2024 memory posts and the SpAIware reports [exact dates Unverified]. Anything about vendor behavior after those dates is [Unverified].
- **Next unit:** ch07.it02, encoding and obfuscation evasion.
