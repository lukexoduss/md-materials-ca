## The Data Privacy Act boundary and passive collection

### Advance Organizer

**Where you are:** Chapter 0 (Rules, Ledger, Lab), the first unit of CTF 07. You already know how to timebox and stop to re-triage (CTF 00), and how DNS, TLS and HTTP requests work. This unit adds one thing: a gate you pass before any collection step.

**Problem solved:** OSINT (open-source intelligence, meaning answers built from information anyone can reach) invites a bad habit: "it's visible, so I can take it." In the Philippines that habit collides with Republic Act No. 10173, the Data Privacy Act of 2012 (DPA). Separately, a CTF's rules can forbid steps that are perfectly legal.

**Artifacts for this unit.** I'm not citing a CTF challenge, because this unit is about when you may start one. The real artifacts are the legal texts, published by the National Privacy Commission (NPC):

- The Act: <https://www.privacy.gov.ph/data-privacy-act/>
- The Implementing Rules and Regulations (IRR): <https://privacy.gov.ph/wp-content/uploads/2023/06/IRR_RA-10173-as-amended.pdf>

The personas below are fictional and written for this unit. **This is not legal advice.** It is a working vocabulary for deciding in-scope or out-of-scope. For a legal question about a real situation, ask a lawyer or the NPC.

**Timebox (novice):** about 25 minutes to read and do the checks. Applying the gate to one step should take 2 minutes or less.

**Stop and re-triage if:** you cannot classify a step within 2 minutes, or the "persona" turns out to be a real person who has not agreed to be a target. Do not collect. Re-read the challenge rules or ask the organizer.

> [!question] Entry Prediction  
> A teammate says: "The profile is public, so collecting it is legal and fine for a CTF." Commit to a prediction: which part of that sentence is the weakest link, "public means legal" or "a CTF makes it fine"? Or are both weak?

> [!check]- Answer & Why  
> Both are weak, for different reasons.
>
> - **"Public means legal":** the DPA's definitions turn on whether a person is identifiable, not on whether the page was public. As I read the Act, "visible to anyone" is not a general exemption from its rules. [Inference]
> - **"A CTF makes it fine":** a CTF is a game with organizer rules. It does not give a real, non-consenting person's data a different legal status.
>
> The gate below treats them as two separate checks, so passing one never excuses skipping the other.

---

### Concrete-to-Abstract Model

**Concrete case (fictional, written for this unit).** A challenge prompt says: *"Persona: Juan Katipunan, treasurer of the fictional municipality of Bayan ng Alon. Question: which firm supplied the municipality's office laptops?"* Organizers created both the person and the town, so nobody can be harmed. You are about to try five steps.

| # | Proposed step | Reaches the target's systems or notifies the target? | Class |
| --- | --- | --- | --- |
| 1 | Read the PDF the organizer attached | No | Passive |
| 2 | Search his name in a public search engine | No | Passive |
| 3 | Click "Add friend" on his fictional profile | Yes, he is notified | Active |
| 4 | Guess `/admin` on the fictional town's website | Yes, their server logs it | Active |
| 5 | Find the home address of the *real* mayor of a real town the prompt mentions | Depends, but the subject is real | Out of scope regardless |

**Vocabulary, introduced one term at a time:**

- **Passive collection:** you get information without any action reaching systems the target controls, and without the target being notified. An example is reading a third-party search index or an archived copy. **Active collection:** anything that does reach them, such as a request to their server (it appears in their access log) or a friend request. A DNS lookup your resolver forwards to the target's authoritative server reaches their infrastructure, so treat it as active-adjacent. [Inference]
- **Personal information** (Section 3(g) of the Act): information from which a person's identity is apparent, or which becomes identifying when combined with other information. It does not have to be secret.
- **Sensitive personal information** (Section 3(l)): a more protected subset. As I read it, it includes age, marital status, education, health, religious or political affiliation, and government-issued identifiers such as ID and tax numbers. A birth date or a school is therefore sensitive, which surprises most novices.

**Structural model:**

```mermaid
flowchart TD
    A["Proposed collection step"] --> B{"Subject is fictional, consenting, or only an organization or artifact?"}
    B -- "No: real, non-consenting person" --> X["OUT OF SCOPE: stop"]
    B -- "Yes" --> C{"Challenge is retired and rules allow this kind of step?"}
    C -- "No" --> X
    C -- "Yes" --> D{"Does any action reach target-controlled systems or notify the target?"}
    D -- "Yes: active" --> E{"Do the rules explicitly authorize it?"}
    E -- "No" --> X
    E -- "Yes" --> F
    D -- "No: passive" --> F["Name the data type: personal or sensitive. State the purpose. Take only what the question needs."]
    F --> G["IN SCOPE: proceed inside the timebox"]
```

**Invariant:** a step is in scope only if the subject is fictional or consenting, the challenge is retired, any active step is explicitly authorized, and the data taken is limited to what the question needs.

**Why the last box exists.** Section 11 of the Act and Section 18 of the IRR set three principles: **transparency** (the person can know what is done with their data), **legitimate purpose** (a declared, lawful reason), and **proportionality** (only data that is adequate, relevant and necessary, and no more). "Lawful, proportionate, purpose-bound processing" is the shorthand for them. The Act also counts "processing" broadly. It covers collecting, recording, storing, retrieving, consulting and using, so even a quick lookup is processing.

---

### Worked -> Faded Practice + Misconception Repair

**Worked example: steps 2 and 5 from the table, with reasons.**

1. **Step 2, subject check.** Juan is fictional, so the "real person" branch does not trigger. *Why first:* a failure here makes every later check irrelevant.
2. **Step 2, scope check.** The challenge is retired and the rules allow public search. *Alternative rejected:* "check only the site's terms of service." Those govern the site, not the CTF's rules or the DPA.
3. **Step 2, passive or active.** A search engine query reaches the search engine, not Juan's systems, so it is passive.
4. **Step 2, data type and purpose.** The question asks for a laptop supplier, so the purpose is "answer the supplier question." Juan's birth date is out of reach of that purpose, so you do not collect it even if you see it. *Why:* proportionality means taking only what the question needs, and it builds the habit before you handle real organizations.
5. **Step 5, same gate.** The subject is a real mayor. Section 4(a) of the Act excludes certain information about government officers and employees (name, title, business address, position-related details) from the Act's coverage. A *home address* is not position-related information, so that exclusion does not reach it. [Inference: read Section 4 yourself before relying on this.] The challenge also did not consent on the mayor's behalf. The gate stops here.

**Failed path (wrong hypothesis).** *"Anything on a public website is passive."* The evidence against it:

- Thinkst's Canarytokens (<https://canarytokens.org>) are real, free tripwire links. When anyone opens one, the owner is alerted. A "public" link you were handed can tell the owner you opened it.
- LinkedIn's profile-viewer feature can show the person who viewed them, depending on account settings.

This corrects the misconception that "visible" means "unobserved." The wrong answer from *what the action does* ("it's only reading") is caught by a second question, *what can the owner see?*

> [!question] Faded Step  
> A retired challenge prompt gives a Telegram username and says: "Find which city this streamer lives in." You cannot tell whether the streamer agreed to take part. Run the gate on this step and state the result, the DPA concept involved, and what you would do.

> [!check]- Answer & Why  
> **Out of scope until the subject is shown to be fictional or consenting.** Box 1 fails: a real, possibly non-consenting person. A city of residence also points toward a person's home, which is personal information. The step may be passive, but passive does not rescue a failed subject check. What you do: re-read the challenge rules for a consent statement. If you cannot find one in 2 minutes, stop and re-triage.

**Misconception repair:**

- *"Anything publicly visible is free to collect and use for any purpose."* Refuted by the purpose and proportionality principles. Visibility affects whether you can reach the data. It does not decide whether collecting and using it is lawful.
- *"A CTF framing makes any real private person a fair target."* Refuted by the subject check. The CTF is a game with rules, and no rule can grant consent on a stranger's behalf.

---

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> **Explain:** in two sentences, say why a *passive* step can still be out of scope. **Apply:** an archived write-up of a retired challenge describes a "leaked class photo." The task is to find one pictured person's birth date and school. You don't know whether the pictured people are fictional. Classify the step, name the DPA concept it touches, and decide in or out of scope.

> [!check]- Answer & Why  
> **Explain:** passive versus active only tells you whether the target can observe you. Scope also depends on who the subject is and what the rules and the DPA allow, so a passive step against a real, non-consenting person still fails the subject check.
>
> **Apply:** the step is passive, because reading an archived image reaches no target system. Birth date and education are *sensitive personal information* under Section 3(l), so the concept touched is sensitive personal information plus proportionality (the question should not need it). Verdict: **out of scope** until the archive's text shows the people are fictional or consenting. If it does, collect only what the answer requires. You cannot tell from the prompt, so the gate defaults to stopping.

---

### Retention Anchors

- **Core primitives:** personal information (identifiable), sensitive personal information (a protected subset that includes age and education), passive and active collection, the lawful, proportionate, purpose-bound principles, and CTF scope (retired challenges, fictional or consenting personas).
- **Causal edges:** visibility does not remove the DPA principles, so you still need a purpose. Active actions reach the target, so they need explicit authorization. Fictional or consenting subjects are what make practice safe, so a failed subject check stops everything.
- **Boundary conditions:** Section 4(a) narrows the DPA for position-related details of government officers and employees. It does not cover their private lives. Public archives and registries (the SEC, PhilGEPS procurement and COA audit reports come later in this course) still contain names of real people. The gate still applies to the people in them. This unit is not legal advice.
