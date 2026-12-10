# CTF 07 — OSINT & Reconnaissance

## Syllabus

### Rules, Ledger, Lab
- The Data Privacy Act boundary and passive collection
- The evidence ledger and claim-status labels
- A reproducible, non-contacting collection environment

### From Question to Plan
- Decomposing a question into answerable sub-questions
- Competing hypotheses and overturn conditions
- Timeboxes, re-triage triggers, and answer formats

### Search Craft and Archives
- Search operators written from the artifact
- Web archives and what a capture can and cannot show

### Images, Metadata, and Geolocation
- File metadata with exiftool, and when it lies
- Reverse image search and provenance
- Geolocation by feature extraction and elimination

### Infrastructure Reconnaissance
- Registration records: WHOIS, RDAP, and redaction
- Certificate transparency and passive DNS
- Attribution from shared infrastructure, and the co-tenancy trap

### Personas and Philippine Public Records
- Handle pivoting and identity collision
- A public profile as evidence: self-asserted claims and time zones
- Philippine public registries mapped to the questions they answer

### Corroboration, Confidence, and Failure Modes
- Source independence and circular reporting
- Stating confidence and the overturn condition
- Failure-mode matrix: where each method is wrong and what catches it

### Timed Integration
- Writing the finding: answer, two sources, confidence, overturn
- Guided timed run on a retired challenge
- Unaided timed run and wrong-answer audit

---

# Rules, Ledger, Lab

## The Data Privacy Act boundary and passive collection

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

## The evidence ledger and claim-status labels

## The evidence ledger and claim-status labels

### Advance Organizer

**Goal.** By the end you can turn any finding into one row of a Markdown ledger. You can give it one of four status labels using only the evidence in the row. You can also say in one sentence why a row is *Inference* and not *Confirmed*.

**Refresher (ch00.it01).** Collection in this course is passive (you read public pages and never touch the target), has a stated purpose, and uses only retired challenges or fictional or consenting personas, within the Data Privacy Act (RA 10173) boundary.

**Three new terms, defined now:**

- A **ledger row** is one line in a notes file with four fields: the *claim* (one sentence), the *source URL*, the *retrieval time* (when you opened the page, in UTC), and the *capture artifact* (a saved copy of the page plus a fingerprint of that copy).
- A **status label** says how well the evidence behind a claim holds up: **Confirmed**, **Inference**, **Speculation**, or **Unverified**.
- **Capture at collection time** means you save the evidence at the moment you read it. Doing it later means saving a different page.

**Use it** whenever you are about to rely on a finding: before you write it in notes, and before you submit an answer.

**Timebox for a novice:** 25 minutes for one question with about four sources, and at most 5 minutes per source, capture included.

**Stop and re-triage if** either of these happens (CTF 00 discipline):

- At minute 10 you still have no second source with a different origin. Mark the answer Unverified, write down what you would need, and re-triage.
- A page will not save in 5 minutes. Record "capture failed". The row is Unverified, and you move on.

### Entry Prediction

> [!question] Entry Prediction  
> Question: "Is upgrading to Log4j 2.15.0 enough to stop Log4Shell (CVE-2021-44228)?" Suppose the only page you read was a note from the week 2.15.0 shipped, telling people to upgrade to 2.15.0. You bookmark it and tell your team "yes." Predict **two separate ways** this goes wrong when a teammate asks, two weeks later, "what did you base that on?"

> [!check]- Answer & Why
>
> 1. **The bookmark stores an address, not what the page said.** Pages get edited. NVD's own entry for the follow-up flaw, CVE-2021-45046, lists several revisions made by the Apache Software Foundation. You cannot show what you saw on the day.
> 2. **One source, read at one moment, set the answer.** The "yes" turned out to be wrong, as the worked example shows. A single source, with no retrieval time on it, gave you no way to notice.  
>    [nist](https://nvd.nist.gov/vuln/detail/CVE-2021-45046)  
>    Bookmarking is not recording, because a record lets someone else check what you saw.

### Conceptual Why + Worked Example

**Why a ledger, and why these choices.** The trigger is the moment you find a claim you would rely on. Three alternatives fail:

| Alternative | Why rejected |
| --- | --- |
| Bookmark list | Stores the address only. Content can change under it. |
| Pasting text into notes | Loses where, when, and the surrounding page. Anyone can doubt it. |
| Screenshot alone | Not searchable and easy to dispute. Fine as a backup, weak as the main copy. |

The chosen method is a saved copy (a browser "Save as" or "Print to PDF") plus a SHA-256 hash of that file. A **hash** is a fixed-length fingerprint of a file's bytes. Change one character and the fingerprint changes. A hash proves *your copy* is unchanged. It says nothing about whether the page was true.

**Runnable capture check.** Observed in a Linux lab container (Ubuntu 24.04.5, `sha256sum` from GNU coreutils 9.4). Debian and Kali ship the same GNU tool, but I did not observe their version here `[Unverified]`. The file is a stand-in, not evidence.

```bash
mkdir -p ledger-demo/captures && cd ledger-demo
printf 'demo capture: NOT evidence, a stand-in file\n' > captures/L01_demo.txt
sha256sum captures/L01_demo.txt | tee captures/L01_demo.txt.sha256
date -u +%Y-%m-%dT%H:%MZ
sha256sum -c captures/L01_demo.txt.sha256
```

Observed output (the date line changes every run):

```text
d4decdb66f9840d576197d3ecd3b7b8d3482ae5285e5b81226aa4222c0337183  captures/L01_demo.txt
2026-12-05T02:55Z
captures/L01_demo.txt: OK
```

Now alter the file and re-check:

```bash
printf 'demo capture: NOT evidence, a stand-in file (edited)\n' > captures/L01_demo.txt
sha256sum -c captures/L01_demo.txt.sha256; echo "exit=$?"
```

```text
captures/L01_demo.txt: FAILED
sha256sum: WARNING: 1 computed checksum did NOT match
exit=1
```

The check fails loudly on any edit. That is what you want from an evidence file.

#### Worked example: building the ledger (Log4Shell trail)

**Artifact:** the public advisory trail for CVE-2021-44228 and CVE-2021-45046. It is a retired, heavily documented case with a known correction.

**Step 1: name the tempting wrong hypothesis.** H: "2.15.0 is a complete fix." It is tempting because 2.15.0 was released the week before to address CVE-2021-44228. Any page from that week would support H. The next steps test it. [darkreading](https://www.darkreading.com/application-security/original-fix-for-log4j-flaw-fails-to-fully-protect-against-dos-attacks-data-theft)

**Step 2: row L01, the project's own statement.** Apache says the 2.15.0 fix was incomplete in certain non-default configurations and could allow a denial-of-service attack, and that 2.16.0 addresses it. This kills H. [apache](https://blogsarchive.apache.org/foundation/entry/apache-log4j-cves)

Write each claim as "Source says X", narrowly. Someone else can check that sentence against your saved copy.

**Step 3: row L02, a second page that agrees.** A SANS Internet Storm Center diary says 2.15.0 and earlier mitigations do not fully close the hole. It also says it is relaying a new Apache Log4j security bulletin. [sans](https://isc.sans.edu/diary/Log4j+2150+and+previously+suggested+mitigations+may+not+be+enough/28134)[sans](https://isc.sans.edu/diary/Log4j+2150+and+previously+suggested+mitigations+may+not+be+enough/28134)

So L02 has the same **origin** as L01 (origin = where a claim first came from). Two pages that agree because one copied the other are one witness, not two.

**Step 4: row L03, a different origin.** Praetorian's researcher reports a bypass of the 2.15.0 localhost restriction, letting environment variables leak over DNS on hosts affected by CVE-2021-45046. This is a separate party's finding, reported secondhand by Dark Reading. The weak link is that it is secondhand. [darkreading](https://www.darkreading.com/application-security/original-fix-for-log4j-flaw-fails-to-fully-protect-against-dos-attacks-data-theft)

**Step 5: row L04, the registry entry.** NVD's current text for CVE-2021-45046 says the flaw can produce an information leak and remote code execution in some environments, and 2.16.0 (Java 8) and 2.12.2 (Java 7) fix it. The page notes the entry was modified by the Apache Software Foundation, so its origin is Apache, not an independent test. [nist](https://nvd.nist.gov/vuln/detail/cve-2021-45046)[nist](https://nvd.nist.gov/vuln/detail/cve-2021-45046)

### Worked Example: the ledger and the labels

Honesty note: the author read these sources as search-result text on 2026-12-05 and did not save the pages. The table shows a completed run, with the statuses you would get *if* each page were saved as named.

| ID | Claim | Source URL | Retrieved (UTC) | Capture | Status | Why |
| --- | --- | --- | --- | --- | --- | --- |
| L01 | Apache says 2.15.0's fix was incomplete in non-default configs (DoS); 2.16.0 addresses it | blogsarchive.apache.org/foundation/entry/apache-log4j-cves | 2026-12-05 | `captures/L01_apache.pdf` + `.sha256` | Unverified | One origin (Apache). |
| L02 | SANS ISC (14 Dec 2021) says 2.15.0 is not enough | isc.sans.edu/diary/28134 | 2026-12-05 | `captures/L02_sans.pdf` | Unverified | Relays Apache, so same origin as L01. |
| L03 | Praetorian (via Dark Reading) says 2.15.0 hosts can leak env vars via DNS | darkreading.com/application-security/original-fix-for-log4j-flaw-fails-to-fully-protect-against-dos-attacks-data-theft | 2026-12-05 | `captures/L03_dr.pdf` | Unverified | One origin (Praetorian), secondhand. |
| L04 | NVD says CVE-2021-45046 allows info leak and RCE in some environments | nvd.nist.gov/vuln/detail/CVE-2021-45046 | 2026-12-05 | `captures/L04_nvd.pdf` | Unverified | Origin is Apache's CVE record. |

Retrieval time has date resolution here only because the author did not note minutes. You should record `YYYY-MM-DDTHH:MMZ`.

Next come the **answer rows**. These are claims you actually report, and each lists the rows it rests on.

| ID | Claim | Depends on | Status | Why |
| --- | --- | --- | --- | --- |
| R1 | 2.15.0 alone was not a complete fix. | L01, L03 | **Confirmed** | Two different origins (Apache, Praetorian) each state it directly. |
| R2 | The leftover gap is a denial of service *only*. | L01, L02 | **Inference** (struck through) | No source says "only." L02 is not independent. L03 and L04 contradict it. |
| R3 | The gap includes an information leak, not just DoS. | L03, L04 | **Confirmed** | Praetorian and Apache's CVE record are different origins. |

**Answer, with confidence.** No. Upgrading to 2.15.0 alone was not enough (R1), and the gap was more than a denial of service (R3). Confidence is high on R1 and R3 because two origins state them directly. The recommended fix, 2.16.0 (Java 8), rests on Apache's own records, so its row is Unverified but the authority is the vendor. I read only this CVE pair. Later Log4j advisories may exist `[Unverified]`, and any of them could change this answer.

Keep the struck-through row R2 and list the rows that killed it. The four labels describe *how a claim is supported*, not whether it survived.

```mermaid
flowchart TD
  A[New finding] --> B{Does a captured source state the claim directly?}
  B -- No --> C{Does it follow from rows already in the ledger?}
  C -- Yes --> D[Inference: list the premise row IDs]
  C -- No --> E[Speculation]
  B -- Yes --> F{Second captured source with a different origin?}
  F -- No --> G[Unverified]
  F -- Yes --> H[Confirmed]
```

### Faded Example

**Question:** "Does setting the `formatMsgNoLookups` option to `true` protect against CVE-2021-45046?" Fill the missing parts, then open the key.

Three rows are given:

| ID | Claim | Source | Status |
| --- | --- | --- | --- |
| F1 | Apache says earlier mitigations, such as setting `log4j2.formatMsgNoLookups` to true, do **not** mitigate this specific CVE | blogsarchive.apache.org/foundation/entry/apache-log4j-cves | Unverified (one origin) |
| F2 | SANS ISC quotes Apache's advisory that other code paths still allow lookups; the flag is "not considered fully effective" | isc.sans.edu/diary/Log4j+2150+and+previously+suggested+mitigations+may+not+be+enough/28134 | **(you)** |
| F3 | Red Hat says the CVE-2021-44228 mitigation does not help "in most cases," and spells the property `log4j2.noFormatMsgLookup` | access.redhat.com/security/cve/CVE-2021-45046 | **(you)** |

> [!question] Fill in  
> (a) Give F2 and F3 a status and a one-line reason. (b) How many origins do you have? (c) Write the answer with confidence. (d) What do you do about the different spelling in F3?

> [!check]- Answer & Why  
> (a) **F2: Unverified.** It says it is quoting Apache's advisory, so it has the same origin as F1. **F3: Unverified.** Red Hat states that it matched Apache's CVSS score, so its analysis leans on Apache's. Its "in most cases" is also weaker than Apache's flat statement. I would treat it as derived `[Inference]`.  
> [redhat](https://access.redhat.com/security/cve/CVE-2021-45046)  
> (b) Effectively **one origin** (Apache), seen through three pages.
>
> (c) "No, that setting is not sufficient. Confidence high, because the maintainer states it directly and nothing contradicts it. Status stays Unverified. An independent technical write-up would upgrade it." The SANS and Debian tracker pages both link a LunaSec post for this, which I have not read `[Unverified]`.
>
> (d) **Record the discrepancy as a note. Do not silently correct it.** Apache and the SANS quote use `formatMsgNoLookups`, and only Red Hat differs. It probably reflects a transcription slip `[Inference]`. It does not change the answer, but your ledger should show you noticed.

### Boundary Conditions & Failure Modes

**1. Counting one origin twice.** Three pages can trace to one record. Count *origins*, not pages.

**2. Pages change.** The saved copy is the version you read. If a revised page differs from your copy, the retrieval time and hash explain why, and neither is "wrong."

**3. A hash proves integrity only.** It does not prove the claim is true.

**4. A strong Inference is still an Inference.** R2 felt strong: Apache said "DoS," SANS agreed, and the phrase "only" slid in. Strength of feeling is not evidence. The label stays Inference until a source states the claim and a second origin does too.

**5. Matching on a name instead of an identifier.** In registries, a name can be shared by different entities. A row that says "same entity" should cite an identifier, such as a registration number, from both records. Otherwise it is an Inference.

**6. People and the Data Privacy Act.** A capture is a stored copy, and storing personal data is processing under RA 10173. For ledger rows that touch a person:

- Record only what the question needs.
- Never record sensitive personal information (e.g., government-issued ID numbers) even if visible on the page.
- Treat "public" as "readable," not as "free to reuse."
- In this course, personas are fictional or consenting. Delete captures at the end of the lab.

**PH sources, paired with the question they answer:**

| Question | Source type | Note |
| --- | --- | --- |
| Is this business a registered corporation, and what is its status? | SEC company registry | Guides disagree on portal names: i-View and eFAST, CRS. Treat any list as `[Unverified]` and open sec.gov.ph that day. Your row records the URL you *actually opened*. |
| Has this supplier received government contracts? | PhilGEPS award notices | PhilGEPS provides an Award Notices list for awarded contracts. Those pages are paginated, which is slow to read. [Verifying Company Registration with the SEC in the Philippines +2](https://www.respicio.ph/commentaries/verify-company-registration-on-sec-philippines) |

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Question: "Did CVE-2021-45046 allow remote code execution?" You have four findings:  
> (A) NVD's description says RCE in some environments, and the page says Apache modified it.  
> (B) Red Hat's page says RCE in a limited number of environments and says it matched Apache's score.  
> (C) A security vendor's vulnerability-database page describing RCE, worded much like NVD.  
> (D) A teammate says "everyone knows it's RCE."
>
> Write a ledger status and a reason for each. Then give a final answer with confidence and say what you would fetch next.

> [!check]- Answer & Why  
> **A: Unverified.** Its origin is Apache's CVE record. **B: Unverified.** It rates impact itself but leans on Apache's scoring, so it is not demonstrably independent `[Inference]`. Red Hat's text says RCE in a limited number of environments. **C: Unverified.** It describes info leak and RCE in some environments with local code execution in all, which tracks NVD's wording, so it is likely derived `[Inference]`. **D: Speculation.** No source, no premises.  
> [redhat](https://access.redhat.com/security/cve/CVE-2021-45046)[sentinelone](https://www.sentinelone.com/vulnerability-database/cve-2021-45046/)  
> Final: "Probably yes, in some environments. Confidence moderate-to-high: the authority says it directly and three pages agree. Status: Unverified, because it is one origin." Fetch next an independent technical write-up (e.g., the LunaSec post linked from SANS, not read here) and capture it. Three pages do not equal three sources.

> [!question] Transfer  
> Practice persona (**fictional**, no real registry entry exists): "Kuya Ben's Lugawan." You find a business-registry listing with the same trade name, in a different city from the one in your challenge prompt. A teammate writes: "Same business, Confirmed." What status is right, and what single change would let you upgrade it?

> [!check]- Answer & Why  
> **Inference.** The match rests on a name alone, and the city mismatch points the other way. The claim "same entity" is not stated by any source. It is derived from similar-looking names. To upgrade, find an identifier (e.g., a registration number) present in *two* independent records for the same entity, capture both, and match on it. Two records with the same name are weaker than one identifier match.

### Retention Anchors

**Decision triggers**

- About to rely on a finding → write the row and capture the page *now*.
- A source agrees with another → check whether it copies it (same origin).
- A claim feels obvious but no source states it → it is Inference or Speculation.

**Invariants**

- Every row has a claim, a source URL, a retrieval time, and a capture artifact.
- Confirmed needs two captured sources with different origins, each stating the claim directly.
- Inference always lists its premise rows. Never delete a struck row. Cite what killed it.

**Common error traps**

- Bookmarks are not records.
- Three pages are not three origins.
- A strong Inference never becomes Confirmed by feeling stronger.
- A hash proves your copy is unchanged, not that the page was true.

## A reproducible, non-contacting collection environment

## A reproducible, non-contacting collection environment

### Advance Organizer

**Goal.** By the end you can build a lab, run a command in it, and save the command and its output as a ledger artifact. You can also predict which of your actions the target could see.

**Prerequisites, one line each.**

- **ch00.it01:** Public availability is not permission. Under the Data Privacy Act (RA 10173), collecting about real people must be lawful, proportionate and tied to a purpose, and passive collection (reading what is already public without touching the target) is the default.
- **ch00.it02:** Every claim gets a ledger row (claim, source URL, retrieval time, capture artifact) and a status label: Confirmed, Inference, Speculation or Unverified.

**Plain-language terms.**

- **Container:** a sealed, throwaway mini-computer running on your machine. When you close it, it is deleted.
- **Image:** the frozen recipe a container starts from. If two people start from the same image, they get the same tools.
- **Pinned:** you wrote down exactly which image and tool versions you used, so you can rebuild the same setup later.
- **Transcript:** a saved text copy of a command, everything it printed, and when it ran.
- **Clean browser profile:** a browser configuration with no logins, history or saved passwords.

**"Non-contacting" means** that building the lab and analysing saved captures send nothing to any target. Only collection steps do, and they are deliberate and logged.

**When this applies.** Use it before every session in this course. Scope stays as in CTF 00: retired challenges, fictional personas and consenting personas only.

**Timebox for a novice.** First build is 45 minutes. Later sessions take 5 minutes to start.

- **Stop and re-triage if** any single step passes 15 minutes, or the same error appears twice. Capture the error (the wrapper below does this), then change your approach instead of retrying.

> [!question] Entry Prediction  
> You open a private/incognito window in your everyday browser. You are still signed in to your personal social account in that browser's other windows. You search a fictional persona's name, click the result, and view the persona's profile page.  
> (a) Is this anonymous? (b) Name two parties other than you who can learn something. (c) What is the one thing incognito mode actually changes?

> [!check]- Answer & Why  
> (a) No. Incognito stops *your own browser* from saving history and cookies after the window closes. It does not change where your traffic goes or who receives it.  
> (b) The site's web server logs your network address, browser identifier and the time. Your network operator (home ISP, school, employer) sees that you connected. If you sign in to a platform inside that window, the platform knows exactly who you are, and some platforms show profile viewers to the profile owner, depending on the feature and settings.  
> (c) It changes what is stored locally. That is why incognito helps you avoid contaminating your own history, and why it does nothing for the target's view of you.  
> This is the misconception to drop: private browsing is not anonymity, and viewing from a logged-in account is not harmless, because you have just attached your identity to the visit.

### Conceptual Why + Worked Example

#### Why three pieces

| Problem | What goes wrong | Piece that fixes it |
| --- | --- | --- |
| "It worked last week" | Tools drift and settings accumulate, so you cannot reproduce a result | Disposable container from a pinned image |
| "I was logged in as myself" | Your accounts, cookies and history shape results and tip off the target | Clean browser profile, no logged-in accounts |
| "I saw it, trust me" | A claim without a saved artifact is unverifiable, even to you | Command transcript plus hash, referenced from the ledger |

#### Which actions leave a trace the target could see

| Action | Target's web server sees you? | Who else sees | Why |
| --- | --- | --- | --- |
| Typing the persona's name into a search engine | No | The search engine, your network | You are talking to the engine, not the target |
| Clicking through to the target's page | **Yes**: address, browser identifier, time, path | Hosting or CDN provider | This is an HTTP request/response to their server |
| DNS lookup of the target's domain | Indirectly. The target's authoritative DNS server sees the *resolver's* address, usually not yours | Your resolver's operator | The resolver asks the authoritative server on your behalf |
| Viewing a profile while logged in | The platform knows who you are, and may show the owner | The platform | Your account is attached to the request |
| Opening a saved copy inside a no-network container | **No** | Nobody | No packets leave |

```mermaid
flowchart LR
  subgraph HOST["Your host machine"]
    EV[("Evidence folder: transcripts, hashes, ledger")]
    subgraph CT["Disposable container, pinned image"]
      LRW["lr wrapper: command + output + exit code + hash"]
    end
    BR["Clean browser profile, no logged-in accounts"]
  end
  LRW -->|"writes (survives container deletion)"| EV
  LRW -.->|"collection mode only"| RES["DNS resolver"]
  RES --> AUTH["Target's authoritative DNS server"]
  LRW -.->|"HTTP request: target sees address, browser id, time"| WEB["Target web server"]
  BR -.->|"same trace as any HTTP request"| WEB
```

*(Solid arrow = stays on your machine. Dotted arrows = contact someone else.)*

#### Worked example: build, run, capture, read

**Artifact note.** This unit touches no challenge target. The retired challenges start in later units. The target here is `example.com`, a name IANA reserves for documentation (RFC 2606), so a test against it harms nobody. The transcripts below are real runs, not mock-ups.

**Environment honesty.** I ran the outputs below in an **Ubuntu 24.04.5 LTS** container with **outbound network disabled**, not Debian/Kali. Commands marked *not run here* are ones I did not execute. Your version strings will differ, which is the reason you record them.

**Step 1: pin the image.**

- **Trigger:** you need to be able to say "same setup" next week.
- **Rejected:** your everyday OS (mixes accounts and drifting tools), a long-lived VM (collects state you cannot account for), and a `latest` tag (it moves).

```bash
# Base image: debian:stable-slim   (free equivalent of Docker: Podman, same flags)
# NOT RUN HERE: record your own output
docker pull debian:stable-slim
docker image inspect --format '{{index .RepoDigests 0}}' debian:stable-slim
# expected shape: debian@sha256:<64 hex characters>  <- write this down
```

**Step 2: build the lab image once, then reuse it.** The built image is your pin.

```dockerfile
# Dockerfile. NOT RUN HERE
FROM debian@sha256:<digest-you-recorded>
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates
```

```bash
# NOT RUN HERE
docker build -t osint-lab:01 .
docker image inspect --format '{{.Id}}' osint-lab:01   # record this ID
```

Why `ca-certificates`: it ships the list of certificate authorities `curl` uses to check a server's certificate (CTF 00: a certificate is an identity claim, and something must vouch for it).

**Step 3: start two modes.**

```bash
mkdir -p "$HOME/osint-evidence"
# Analysis mode: no network at all
docker run --rm -it --network none -v "$HOME/osint-evidence:/evidence" osint-lab:01 bash
# Collection mode: network on, only when you mean to contact something
docker run --rm -it -v "$HOME/osint-evidence:/evidence" osint-lab:01 bash
```

`--rm` deletes the container on exit. The `-v` mount keeps `/evidence` on your host, so the lab is disposable but the evidence is not.

> The failure in Step 5 is exactly what network-off analysis mode feels like. My authoring container had no network.

### Worked Example, continued: the wrapper and the run

**Step 4: the capture wrapper `lr`.** (Observed in Ubuntu 24.04.5, bash 5.2.21, coreutils 9.4)

```bash
#!/usr/bin/env bash
# lr: run a command; save command, times, stdout+stderr, exit code; hash the file
EV="${EVIDENCE_DIR:-/evidence}"
out="$EV/run-$(date -u +%Y%m%dT%H%M%SZ).txt"
{
  echo "# started: $(date -u +%FT%TZ)"
  echo "# host: $(uname -sr)"
  echo "# cmd: $*"
  "$@" 2>&1
  echo "# exit: $?"
  echo "# ended: $(date -u +%FT%TZ)"
} | tee "$out"
sha256sum "$out'' | tee -a ''$EV/hashes.txt"
```

- **Why `2>&1`:** it folds error messages into the saved file, because failures are evidence too.
- **Why the hash:** if the file changes later, the hash will not match.
- **Why `-u`:** UTC timestamps avoid time-zone arguments later.

**Step 5: run against the target and read the result.** (Observed)

```text
$ lr curl -sS -m 5 -I https://example.com
# started: 2026-12-05T11:11:02Z
# host: Linux 6.18.44-fc-v1252
# cmd: curl -sS -m 5 -I https://example.com
curl: (6) Could not resolve host: example.com
# exit: 6
# ended: 2026-12-05T11:11:02Z
cbb09f69944ecfedd41e540ebe3b695aa86fefffd86b152b1c2a5c80a8b5c3ac  /tmp/lab/evidence/run-20261205T111102Z.txt
```

Reading it: `curl` exit code 6 means it could not turn the name into an address. That is a DNS-stage failure (CTF 00), so **no HTTP request was ever sent and there is no status code to read**. Your own hash will differ, because the timestamps are inside the file.

> [!warning] Failed path: the tempting wrong reading  
> **Wrong reading:** "example.com is down or does not exist."  
> **Evidence that kills it:**
>
> 1. Run the same way, `example.org` also failed: `curl: (6) Could not resolve host: example.org`, exit 6. Two unrelated names failing identically points at the environment, not at either site.
> 2. `/etc/resolv.conf` listed `nameserver 8.8.8.8` and `8.8.4.4`. A resolver is configured, so the path to it is the problem.
> 3. A control, `getent hosts localhost`, worked: `127.0.0.1 localhost`. Local lookup works and outside lookup does not.
>
> **Decision:** one probe is a lead, not a finding. Corroborate with an independent probe before claiming anything about the target.

Note that items 1 and 2 were run *before* I wrapped commands in `lr`. In a real ledger, a result not captured through `lr` or a screenshot is not yet evidence.

**Step 6: what did that command leave for the target?** No request reached `example.com`'s web server, so it logged nothing. Whether a DNS query left the container is **not shown by the transcript**: [Unverified]. Do not claim either way.

**Step 7: ledger rows.**

| ID | Claim | Source URL | Retrieved (UTC) | Capture artifact | Status |
| --- | --- | --- | --- | --- | --- |
| L1 | In this container, `curl -I https://example.com` failed with exit 6 "Could not resolve host" | <https://example.com> (attempted) | 2026-12-05T11:11:02Z | `run-20261205T111102Z.txt`, sha256 `cbb09f69…c3ac` | **Confirmed** (about the container only) |
| L2 | The lab had no working outbound name resolution at that time | (same) | (same) | L1 plus the uncaptured `example.org` and `resolv.conf` observations | **Inference** |
| L3 | example.com is offline | <https://example.com> | n/a | none | **Speculation**, killed by the failed-path evidence |

**Step 8: verify integrity.** (Observed)

```text
$ sha256sum -c hashes.txt
run-20261205T111102Z.txt: OK
run-20261205T111103Z.txt: OK
```

I also checked the failure mode. After appending one character to a saved transcript, `sha256sum -c` reported `FAILED` and exited 1.

### Faded Example

You ran a control through `lr`. This is the real saved transcript:

```text
# started: 2026-12-05T11:11:03Z
# host: Linux 6.18.44-fc-v1252
# cmd: getent hosts localhost
127.0.0.1       localhost
# exit: 0
# ended: 2026-12-05T11:11:03Z
209b74dcc6de5b2b74b315bb6a937ec91b6182ee6421cb031c4e908f03dafd0a  .../run-20261205T111103Z.txt
```

> [!question]  
> Fill in the ledger row L4:
>
> - **Claim:** ______ (narrow: state only what the transcript shows)
> - **Source URL:** ______
> - **Retrieved (UTC):** ______
> - **Capture artifact:** ______
> - **Status:** ______
>
> Then answer: (b) Did this command leave a trace the target could see? (c) What does it *not* tell you about `example.com`?

> [!check]- Answer & Why
>
> - **Claim:** In the lab container, the name `localhost` resolved to `127.0.0.1`. Keep it this narrow, because the transcript shows nothing more.
> - **Source URL:** none. It is a local command, so write "local command, no URL" and rely on the capture artifact.
> - **Retrieved:** 2026-12-05T11:11:03Z (copy it from the transcript, not from memory).
> - **Capture:** `run-20261205T111103Z.txt`, sha256 `209b74dc…fd0a`.
> - **Status:** Confirmed, since the transcript directly shows it.
> - **(b)** No. `localhost` is answered on the machine, so nothing was sent to any target.
> - **(c)** Nothing. It is a *control*. Its value is that it shows the lab's local tools work while outside lookups fail, which is what isolates the fault to the network path. A control is not a finding about the target.

### Boundary Conditions & Failure Modes

- **A transcript proves what your terminal saw, not what is true.** A different resolver, proxy or region can show different results. Record the path you used.
- **Pipelines hide exit codes.** In my first test, `curl --version | head -1; echo $?` printed `0` because that `$?` belongs to `head`, not `curl`. Run the command bare (as `lr` does) or use `set -o pipefail` (Bash's "fail if any step failed" setting).
- **`> file` captures only stdout.** Error messages travel on a separate stream, `stderr`, so they would be missing. That is why `lr` uses `2>&1`.
- **The `# host:` line is the host's kernel**, not your Debian/Kali image. Containers share the host kernel. Identify your image from `/etc/os-release` and the recorded image ID.
- **A clean profile hides your accounts, not your address.** A VPN shifts what the target sees but also shifts trust to the VPN operator, and it does not make unlawful processing lawful.
- **Hardware or licensed tools:** a GUI browser inside a container is awkward. The free equivalent is a separate Firefox profile on the host with no logins. Create it with `firefox-esr --no-remote --profile /tmp/osint-profile-01` (*not run here*) and confirm it is signed out of everything before use. Use Firefox's built-in screenshot tool for captures and hash the saved file.
- **Data Privacy Act boundary.** The moment a transcript or screenshot contains a real person's details, *you* are holding personal information. This is the reason CTF scope is retired, fictional or consenting personas only. Even then, keep the lab purpose-bound: store only what the ledger row needs, keep the evidence folder access-restricted, and delete raw captures when the exercise ends. The National Privacy Commission is the Philippine regulator, and "it was public" is not a legal basis for processing. Philippine registry, procurement and election records come later in the course under these same rules.
- **Re-triage if:** a pull or install exceeds 15 minutes, names will not resolve in collection mode (compare localhost against two unrelated names, then check which mode you started in), or the same error appears twice.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Problem.** A teammate reports: "I ran `curl -sS -I https://example.com > evidence.txt`. The file is empty, so the site returned nothing."  
> (a) Why is the file empty even if `curl` printed an error on screen?  
> (b) What would you change?  
> (c) What status label does "the site returned nothing" deserve, and why?

> [!check]- Answer & Why  
> (a) `>` redirects only stdout. `curl` writes its error message to stderr, which still prints on screen but never reaches the file.  
> (b) Use the wrapper (`lr curl …`): it merges stderr, adds the command, timestamps and exit code, and hashes the file.  
> (c) **Unverified.** An empty file with no exit code and no error text cannot separate "the site sent nothing" from "the request failed before it was sent." As in the worked example, an exit code and the error line are what tell you which stage failed.

> [!question]  
> **Transfer.** In a later unit, a retired challenge points you to a government portal (the kind that publishes company or procurement records). To read the record, the portal asks you to sign in or create an account. You are in your clean lab. What do you do, and what traces would the choices leave?

> [!check]- Answer & Why  
> **Stop and re-triage first.** Creating an account is a *different kind of action* from reading a page. It ties an identity to your visits, it may mean agreeing to terms, and it may mean giving real personal data. None of that is covered by "passive collection of a public page."
>
> 1. Re-read the challenge prompt and scope. Does it authorise an account, or provide one?
> 2. If the challenge or its instructions provide a lab account, use it inside the clean profile only.
> 3. If not, do **not** register with your personal details or sign in with your everyday account. Record the blocker in the ledger as **Unverified** and ask your instructor or the challenge notes.
>
> Either way, the portal's operator now logs your visit, which is exactly what "passive" does not do. Whether a given portal requires sign-in must be checked per portal, since access rules differ.

### Retention Anchors

**Decision triggers**

- About to touch a named target → am I in collection mode on purpose, and is it in scope?
- About to open a page → clean profile, no logged-in accounts, scope check.
- Got a result → capture it (transcript plus hash, or screenshot plus hash) *before* interpreting it.
- A single probe failed → run an independent control before claiming anything about the target.

**Invariants**

- The container is disposable and the evidence folder is not.
- Every Confirmed ledger row points at an artifact whose hash you can re-check.
- A capture shows what your path saw at that moment, nothing broader.

**Common error traps**

- "Incognito means anonymous." It does not: it only stops local storage.
- "A logged-in view is harmless." It ties your identity to the visit.
- "`latest` is fine." It moves, so pin by digest or built-image ID.
- Redirecting only stdout, or reading `$?` after a pipe, loses the failure you most need.
- "One failed load means the site is down." Probe a second name and a local control first.

**Spiral links.** Passive collection (ch00.it01) is now something you can *observe* in the trace table. The evidence ledger (ch00.it02) now has a real artifact column that you fill with a transcript and hash.

**Next:** ch01.it01 breaks one large question into smaller pieces you can check one at a time, using the lab you just built.

## Chapter 0 Synthesis: Rules, Ledger, Lab

This chapter gave you three connected habits. The **Rules** decide whether you may look at a subject at all. The **Lab** decides how you look without being seen or leaving your own traces. The **Ledger** decides what you are allowed to say about what you saw. If any one of them is missing, the other two stop being trustworthy.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Candidate subject<br/>(person, page, handle)"] --> B{"Scope gate<br/>retired challenge, fictional<br/>or consenting persona?"}
    B -- "No / unsure" --> STOP["STOP<br/>no collection at all"]
    B -- "Yes" --> C{"Purpose stated?<br/>lawful, proportionate,<br/>purpose-bound (DPA)"}
    C -- "No" --> STOP
    C -- "Yes" --> D{"Passive or active?"}
    D -- "Active: reaches the target" --> E["Needs explicit<br/>authorization"]
    D -- "Passive: observe only" --> F["Lab: disposable container,<br/>clean profile, no logins,<br/>pinned image"]
    E -- "Authorized" --> F
    E -- "Not authorized" --> STOP
    F --> G["Capture first:<br/>transcript + hash<br/>or screenshot + hash"]
    G --> H["Ledger row:<br/>claim, source URL,<br/>retrieval time, artifact"]
    H --> I{"Two captured sources,<br/>different origins,<br/>each states claim directly?"}
    I -- "Yes" --> J["Confirmed"]
    I -- "No, but premises listed" --> K["Inference<br/>(lists premise rows)"]
    I -- "No premises" --> L["Speculation"]
    H -. "Source later killed" .-> M["Strike the row,<br/>cite what killed it,<br/>never delete"]
    F -. "Single probe failed" .-> N["Run second name +<br/>local control before<br/>claiming anything"]
    N --> G
```

Read the map left to right. The gates come before the lab, and the lab comes before the ledger. Capturing comes before interpreting, and a status label is only assigned after a row exists.

### Side-by-Side Discrimination Table

| Pair | Use the first when… | Use the second when… | Failure mode if confused |
| --- | --- | --- | --- |
| **Personal information vs. sensitive personal information** | A detail identifies someone (name, handle, workplace) | The detail is in the protected subset (e.g., age, education) | Treating sensitive details like ordinary ones, or assuming "visible" means "free to use" |
| **Passive vs. active collection** | You only observe what is already published, without touching the target | Your action reaches the target (login, form submission, probing) and you have explicit authorization | Believing a "harmless" probe is passive, which causes unauthorized contact |
| **Section 4(a) position-related details vs. private life** | The detail concerns a government officer's or employee's position or function | The detail concerns their private life | Stretching the Section 4(a) narrowing to cover private details of the person |
| **Public archive record vs. permission to collect** | You are reading a registry or archive entry for a stated, in-scope purpose | You are tempted to collect because the record is "already public" | Forgetting that real people named in public archives are still covered by the gate |
| **Confirmed vs. Inference** | Two captured sources with different origins each state the claim directly | The claim follows from listed premise rows but no source states it | Promoting a strong Inference because it *feels* certain |
| **Inference vs. Speculation** | You can list the premise rows behind the claim | The claim feels obvious but has no premises and no source | Writing Speculation as Inference, which hides the missing support |
| **Three pages vs. three origins** | Sources trace back independently | Sources copy or republish each other | Counting copies as corroboration and reaching Confirmed too early |
| **Bookmark vs. capture artifact** | You need a record that proves what you saw | You only want to find the page again | Relying on a bookmark, which leaves no evidence if the page changes |
| **Incognito vs. disposable container** | You only want local storage not to persist | You want isolation, reproducibility, and a clean profile | Treating incognito as anonymity |
| **Hash vs. truth** | You need to show your copy has not changed | You need to know whether the content was accurate | Claiming a hash validates the claim, when it only proves the copy is intact |
| **Pinning by digest vs. `latest`** | You need the same environment on every run | You accept that the image may change | Results that cannot be reproduced because `latest` moved |
| **One failed probe vs. a down site** | You have a second name and a local control that agree | You have only a single failed load | Claiming something about the target based on a fault in your own path |

### Interleaved Practice Set

> [!question]  
> **Problem 1.** You are working a retired CTF challenge. A forum post gives a persona's alias, and a second blog post gives the same biographical details word for word. You screenshot both and are about to record the claim as Confirmed. What should you check first, and what status are you allowed to write if the check fails?

> [!check]- Answer & Why  
> Check whether the two sources share an **origin** (the blog may simply copy the forum post). Three pages are not three origins. If they are the same origin, only one independent source exists, so the row cannot be Confirmed. Without a second independent source stating the claim directly, the row cannot be Confirmed. If you can list premise rows that support it, mark it **Inference** with those rows named. If no premises support it, it is **Speculation**. The screenshots are still worth keeping (with hashes), but they only show what each page said, not that it was true.

> [!question]  
> **Problem 2.** Your scripted page fetch against a persona's site times out. You note in your log "site is down" and move on. Separately, you realize the container was launched with an image tagged `latest` and you were logged into your personal account in the browser profile. List everything wrong with this workflow, and say what you would do before claiming anything about the site.

> [!check]- Answer & Why  
> Three problems: (1) **One failed load does not mean the site is down.** Probe a second name for the target and run an independent local control (e.g., confirm your own path reaches something known-good) before claiming anything. (2) **`latest` moves**, so the environment is not reproducible. Pin by digest or built-image ID. (3) **A logged-in view is not harmless.** It ties your identity to the visit, and a logged-in session also breaks the clean-profile rule. Also, if the script only redirected stdout, or you read `$?` after a pipe, you may have lost the real failure. Capture the result (transcript plus hash) *before* interpreting it.

> [!question]  
> **Problem 3.** A public procurement registry lists a municipal employee's full name, office role, and (in a footnote) their home barangay and age. You want to add all of it to your ledger for a practice exercise on a real, current office. Which gates apply, and what can you record?

> [!check]- Answer & Why  
> The **scope gate fails first**: CTF scope means retired challenges and fictional or consenting personas, and a real current employee is none of those. A failed subject check stops everything. That the details are visible in a public registry does not remove the DPA principles, so you would still need a lawful, proportionate, purpose-bound reason. Section 4(a) narrows the DPA for **position-related** details of government employees, but it does not reach their private life, and a home barangay and age are not position-related. Age is also in the **sensitive** subset. So you do not collect this in a practice exercise. Use a fictional or consenting persona with the same structure instead. (This is not legal advice.)

> [!question]  
> **Problem 4.** You hold three ledger rows for a fictional persona. Row A: a captured profile page says the persona works at "Northgate Logistics." Row B: a captured job listing from the same company site says Northgate is hiring in the persona's city. Your note says "Persona lives in that city." No source states that. You also want to open the persona's contact form to see whether it confirms the address. What are the correct status for the note, and the right decision about the contact form?

> [!check]- Answer & Why  
> The note is an **Inference**, not Confirmed. No source states it directly, so it must list its premise rows (A and B). It stays an Inference however strong it feels. Rows A and B also need checking for origin, because the job listing and profile may both come from the company. Submitting a contact form is an **active** action that reaches the target. It needs **explicit authorization**, so unless the exercise explicitly authorizes it, you do not do it. Keep collecting passively and capture before interpreting.

### Novel Transfer Challenge

> [!question]  
> You are given a new practice case: a consenting volunteer ("Persona K") has agreed to be your OSINT subject. Your task is to establish where K's hobby club meets. You find (1) a club newsletter PDF, (2) a social media post by the club repeating the same location, and (3) a photo caption on a site that links back to that same newsletter. Midway through, your first attempt to load the club site fails.
>
> Walk through how you would proceed, in order: what you check before you start, how you set up and run collection, what you do about the failed load, how you record the three findings, and what status you can honestly give the meeting location. Then say what additional step could legitimately upgrade it, and what would NOT.

> [!check]- Answer & Why  
> **Before starting:** Run the scope gate. K is a consenting persona, so the subject check passes. Write down a purpose (establish the club meeting location for the exercise) so the collection is lawful, proportionate, and purpose-bound. Stay **passive**: no messaging the club, no forms, no friend requests. Anything active would need explicit authorization, and a failed subject check would stop everything.
>
> **Setup and collection:** Use a disposable container pinned by digest or built-image ID (not `latest`), with a clean profile and no logged-in accounts. Incognito alone is not enough. Keep the evidence folder outside the disposable container. Capture each result (transcript plus hash, or screenshot plus hash) *before* interpreting it.
>
> **The failed load:** Do not write "site is down." Probe a second name for the site and run a local control. Check that you redirected stderr as well as stdout, and that you read the exit status before any pipe. Only after the control passes and the second name also fails can you say something about the site, and even then it only describes what your path saw at that moment.
>
> **Recording:** One row per claim, each with a claim, source URL, retrieval time, and capture artifact. The three findings are not three origins: the social post repeats the newsletter, and the caption links back to it. So you have effectively **one origin** (the newsletter), and the location cannot be Confirmed. It can be recorded as a single-source claim (or an **Inference** if you reason from listed premise rows, such as the newsletter plus the caption). Do not use Speculation, since a source does state it.
>
> **What upgrades it:** A second captured source with a **different origin** that states the location directly, for example an independent listing by the venue itself, or an authorized statement from K. Two captured sources with different origins, each stating the claim directly, is the Confirmed standard. What would NOT upgrade it: more pages that copy the newsletter, a stronger feeling that it is right, or a hash on the newsletter (a hash only proves your copy is unchanged, not that the page was true). If a source later proves wrong, strike the row, cite what killed it, and never delete it.


# From Question to Plan

## Decomposing a question into answerable sub-questions

## Decomposing a question into answerable sub-questions

### Advance Organizer

**Goal.** Turn a challenge prompt into a written plan before you open any site or tool. The plan has three parts: one sentence describing what a finished answer looks like, a small tree of sub-questions, and for each leaf the *observable* (something you can see on screen or in a file) that settles it.

**Refresher (ch00.it02).** Every claim you collect goes in a ledger row with the claim, source URL, retrieval time and capture artifact. Each claim carries one status label: Confirmed, Inference, Speculation or Unverified.

**Use this** right after reading a prompt and before opening a browser. **Skip it** when the prompt hands you a file whose type you already know; go to CTF 00 triage instead.

**Timebox (novice):** 15 minutes to write the plan, planning time only. Stop and re-triage (CTF 00) if 15 minutes pass and any leaf still has no observable.

| New term | Plain meaning |
| --- | --- |
| **Answerable question** | A question whose finished answer has a written shape (what kind of thing, where it lives, how you would know it is right). |
| **Sub-question tree** | The root question split until every leaf can be settled by one observation. |
| **Stop condition** | A sentence written *before* collecting anything that says which filled-in ledger state ends work on a leaf, and on the whole question. |

> [!question] Entry Prediction  
> A prompt says, in the past tense, that its author thought there was something interesting on a website. It gives one URL and nothing else. A beginner opens the URL. Predict (a) what they do for the next 20 minutes and (b) which part of the prompt they skipped.

> [!check]- Answer & Why  
> **(a)** They read the page source, click around, try `robots.txt` and follow any username or link they find. Habit pushes them this way. In the same event, a different task (Mr. Robot) was solved by reading a file on the live site. The same writeup reports that task's answer sat in the live site's robots.txt file. One author of this very task reports that a username in the page source led to a Twitter account, and it turned out to be a rabbit hole. (A rabbit hole is a lead that looks promising and consumes time without answering the question.)  
> [ctftime](https://ctftime.org/writeup/21437)[ctftime](https://ctftime.org/writeup/21577)  
> **(b)** The tense. The prompt asks about a past state of the site, and the live site only shows the present. Choosing where to look before writing what you are looking for is the failure this unit corrects.

### Conceptual Why + Worked Example

**Concrete.** At a lost-property desk, "find my bag" cannot be finished. "A black bag, red tag number 41, on shelf C" can: you walk to shelf C and either see it or do not. The second sentence has an answer form and an observable.

**Representational.** The task below is NahamCon CTF 2020 "Time Keeper", a retired OSINT challenge. Here is its plan as a tree.

```mermaid
graph TD
  Q0["q0 ROOT: which string does the prompt want?<br/>ANSWER FORM: one text string, copied verbatim, from a page or file the domain served at some time"]
  Q1["q1 live site holds it?<br/>OBS: a match, or a logged list of live URLs read with no match"]
  Q2["q2 did the site serve different content earlier?<br/>OBS: a dated archived copy whose text differs from the live page"]
  Q3["q3 which paths in that copy are gone from the live site?<br/>OBS: HTTP 404 on the live URL of a path the copy names"]
  Q4["q4 does an archived copy of that path hold the string?<br/>OBS: a dated copy containing the string"]
  Q0 --> Q1
  Q0 --> Q2
  Q2 -->|"names paths"| Q3
  Q3 -->|"path returns 404"| Q4
  Q1 -.->|"bounded: one logged negative, then stop"| N["negative recorded"]
```

**Abstract.** Three rules. First, write the answer form: kind of thing, where it lives, how you would know it is right. Second, split until each leaf needs *one* observation. Third, write each stop condition now, while you are not yet emotionally invested in a lead.

**Why this refutes two beginner beliefs:**

- *"Pick tools first and see what turns up."* A tool returns whatever it returns, and you have no way to tell whether it answered anything. An observable written beforehand tells you.
- *"A broader question gives a better investigation."* "Find everything about the site" has no filled-in state, so finishing becomes a feeling. The checker run below shows this mechanically.

#### Worked example: Time Keeper

**Step 1. Copy the prompt exactly into the ledger header.** Do not paraphrase it while you work. Paraphrase is where cues get lost.

**Step 2. Underline the cues** (CTF 00 reading discipline).

| Cue in prompt | What it tells you |
| --- | --- |
| The prompt's own words, "I thought there was", are in the past tense | The target is a *past* state of the site, so something has changed since. |
| One URL, "this website" | Scope is one domain. |
| "Find the interesting stuff" | The answer is a thing found, which becomes the answer form below. [ctftime](https://ctftime.org/writeup/21437) |

**Step 3. Write the answer form.** "One text string, copied character for character, from a page or file the domain served at some point." A good test is whether two people looking at the same artifact would agree the answer is filled in.

**Step 4. Split into leaves** (diagram above). Each leaf is one observation, ordered cheapest-first. Dependencies are explicit: q3 needs q2's copy, q4 needs q3's path.

**Step 5. Write stop conditions** as evidence states, not clock times. For example, q1 stops when "a match is recorded, or the live URLs read are exhausted and logged as a negative".

**Step 6. Validate the plan mechanically.** The two files are `plan.json` and `check_plan.py`.

```json
{
  "root": "q0",
  "nodes": [
    {"id": "q0", "parent": null,
     "question": "Which string does the Time Keeper prompt for https://apporima.com/ want?",
     "answer_form": "one text string copied character for character from a page or file apporima.com served at some point",
     "stop": "answer_form filled + 2 ledger rows from independent sources + confidence label written"},
    {"id": "q1", "parent": "q0",
     "question": "Does the live site hold a string of that form?",
     "observable": "a matching string on a live page, OR a ledger row listing every live URL read and 'no match'",
     "stop": "match recorded, or the listed live URLs are exhausted and logged as a negative"},
    {"id": "q2", "parent": "q0",
     "question": "Did the site serve different content earlier?",
     "observable": "an archived copy of the front page, with a capture date before today, whose text differs from the live front page",
     "stop": "one dated archived copy saved, or the archive lists no earlier copy"},
    {"id": "q3", "parent": "q0",
     "question": "Which paths does the earlier copy name that the live site no longer serves?",
     "observable": "a path named in the earlier copy whose live URL returns HTTP 404",
     "stop": "one path with a recorded 404, or every named path returns 200"},
    {"id": "q4", "parent": "q0",
     "question": "Does an archived copy of that path hold a string of the answer form?",
     "observable": "a dated archived copy of the path containing the string",
     "stop": "string saved in a ledger row, or no archived copy of the path exists"}
  ]
}
```

```python
import json, sys
VAGUE = ("look into", "research", "investigate", "explore", "check out", "see what")
plan = json.load(open(sys.argv[1]))
nodes = {n["id"]: n for n in plan["nodes"]}
parents = {n["parent"] for n in plan["nodes"]}
bad = 0
for n in plan["nodes"]:
    if n["id"] in parents:
        continue                      # only leaves need an observable
    problems = []
    obs = n.get("observable", "").strip()
    if not obs: problems.append("missing observable")
    if any(v in obs.lower() for v in VAGUE): problems.append("vague verb in observable")
    if not n.get("stop", "").strip(): problems.append("missing stop")
    bad += bool(problems)
    print(json.dumps({"id": n["id"], "ok": not problems, "problems": problems}))
print(json.dumps({"leaves_failing": bad}))
sys.exit(1 if bad else 0)
```

```bash
# Base image: Debian 12 or Kali rolling container (CTF 00 baseline). Package: python3, stdlib only, no install.
# OBSERVED on Ubuntu 24.04.5 with Python 3.12.3, not on Debian/Kali. [Inference] Same stdlib behaviour there.
python3 check_plan.py plan.json; echo "exit=$?"
# --- broken variant: q2 observable replaced with "look into the site's history", q3 stop deleted ---
python3 check_plan.py plan_bad.json; echo "exit=$?"
```

Observed output:

```
{"id": "q1", "ok": true, "problems": []}
{"id": "q2", "ok": true, "problems": []}
{"id": "q3", "ok": true, "problems": []}
{"id": "q4", "ok": true, "problems": []}
{"leaves_failing": 0}
exit=0
{"id": "q1", "ok": true, "problems": []}
{"id": "q2", "ok": false, "problems": ["vague verb in observable"]}
{"id": "q3", "ok": false, "problems": ["missing stop"]}
{"id": "q4", "ok": true, "problems": []}
{"leaves_failing": 2}
exit=1
```

The broken variant is the "broader question" misconception in miniature. "Look into the site's history" cannot be seen finishing.

**Step 7. Only now choose tools, one per leaf.** q2 and q4 use an archive of dated page copies, and the writeups used the Internet Archive's Wayback Machine. q3 uses the HTTP status of a live URL (CTF 00). Each tool is named *by the question it answers*, never as a site to "check".

> **Replay mode.** This host is a 2020 challenge domain that may have changed hands since [Inference]. This manual does not ask you to contact it. q1 and q3 are answered from the writeups' recorded observations and labeled Unverified.

**Step 8. What the writeups report** (three independent authors, none primary):

- The intended route goes through the archive: a blog post in an April 2020 capture is missing from the newest version and points to a `/flag.txt` file. That file gives a 404 on the live site, but an archived capture holds the answer. [gitbook](https://the-winrars.gitbook.io/writeups/2020-writeups/nahamconctf/web/time-keeper)
- A second writeup agrees that the live version lacks that first blog post and that `/flag.txt` returns a 404 there. [ctftime](https://ctftime.org/writeup/21437)
- A third reaches the same file by changing the URL inside the older snapshot. [ctftime](https://ctftime.org/writeup/21577)

| Claim | Source | Retrieved | Capture | Status |
| --- | --- | --- | --- | --- |
| Earlier copy is dated 18 Apr 2020 | one writeup, which lists a single older version dated 18 April; another, which lists two captures (9 May and 18 April) | 2026-12-04 | none saved | Unverified |
| Earlier copy is dated 13 Apr 2020 | a third writeup says 13 April | 2026-12-04 | none saved | Unverified (conflicts) |
| Live `/flag.txt` returns 404 | the second writeup | 2026-12-04 | none saved | Unverified [ctftime.org +3](https://ctftime.org/writeup/21437) |

The date row is the corroboration lesson in small. A reader who trusted only the third writeup would record the wrong capture date. The snapshot link printed in the first writeup carries 20200418 in its path, which supports 18 April, and the method and result agree across all three. Confidence: high that the method is right [Inference]; the exact date stays Unverified until you open the archive yourself. [ctftime](https://ctftime.org/writeup/21627)

#### The failed path

**Wrong first guess:** "The answer is on the live site."

**Evidence that kills it:** the past-tense cue, the live `/flag.txt` 404, and one author's report of losing time on a username that led nowhere.

**Why the plan survives it:** the live site is still allowed, as q1, a *bounded* leaf with a stop condition. The error was never "looking at the live site". It was looking with no stop condition.

#### Decision table (recognition before recall)

| Artifact that triggers it | Action | Alternative rejected | Why rejected |
| --- | --- | --- | --- |
| Past tense about a website | Add a leaf about *earlier* states | Deep-crawl the live site | The live site only shows what the author left in place. |
| One URL given | Scope = that domain | Probe neighbouring hosts | Active collection, outside the prompt's scope. |
| A handle given, no real name | One leaf per platform | Search for a real-world person | A CTF persona has no one to find, and a real person's data raises the privacy boundary below. |

### Faded Example

Prompt (retired, same event, paraphrased): you are given a username, `NahamConTron`, a CTF persona, and asked to track down that account. The writeup used a username-search tool that found six matching accounts, and the answer was in the description of one of them. [ctftime](https://ctftime.org/writeup/21437)

Given: **answer form** = one text string copied verbatim from a public profile page the handle controls. **q1** = which sites hold a profile under this exact handle? **q1 observable** = the profile URL returns a page (HTTP 200) while a made-up *control* handle on the same site returns 404. (A control is a handle you know does not exist; it shows what "absent" looks like on that site.)

```bash
# Base image: Debian 12 or Kali rolling container. Package: curl (apt install curl).
# OBSERVED on Ubuntu 24.04.5, curl 8.5.0, at 2026-12-04T20:50Z; not on Debian/Kali. [Inference] Same output there.
# The API line depends on your IP's rate limit; you may see 200.
curl -s -o /dev/null -w "api_user  %{http_code}\n" https://api.github.com/users/NahamConTron
curl -s -o /dev/null -w "profile   %{http_code}\n" https://github.com/NahamConTron
curl -s -o /dev/null -w "control   %{http_code}\n" https://github.com/nahamcontron-zz-no-such-handle-9f3a1c
curl -s https://api.github.com/users/NahamConTron | python3 -c "import sys,json; print(json.load(sys.stdin)['message'][:23])"
```

Observed output:

```
api_user  403
profile   200
control   404
API rate limit exceeded
```

> [!question]  
> (1) Does the first line mean the handle does not exist? What goes in the ledger for the GitHub row? (2) Write the q2 observable and its stop condition. (3) Write the root stop condition.

> [!check]- Answer & Why  
> **(1)** No. The 403 body says the request was rate-limited, so it says nothing about the handle. This is the "single source gives a wrong answer" case: a status code alone misleads, and a second route (the profile page) with a control (404) catches it. The profile page's 200 plus the control's 404 supports "a page exists under this handle". Ledger status: Confirmed for that narrow claim, with the capture saved. The API and the profile page are two routes into one provider, so they check each other's *availability*, not each other's truth. Also note that I did not check that today's account is the one the 2020 writeup describes.
>
> **(2)** q2 asks which of those profiles carries a string of the answer form. Observable: profile text, saved as a copy, containing the string. Stop: one profile with the string saved, or every profile from q1 read and logged as no match.
>
> **(3)** Answer form filled, plus two ledger rows from sources that do not share an origin (here the profile copy plus an independent writeup), plus a stated confidence.

### Boundary Conditions & Failure Modes

| Failure | Symptom | Fix |
| --- | --- | --- |
| Leaf with no observable | The checker flags it; or "I'll know it when I see it" | Rewrite until two people would agree the leaf is settled. |
| Prompt and reward disagree | The prompt says "find the server" but the answer lives *on* it | Re-read for the answer it wants and put that in the answer form. See Exit Check 1. |
| Answer sits behind an active step | Reaching it means authenticating to or touching a host | Mark the leaf ACTIVE; stop unless the event rules put the host in scope. |
| Tree keeps growing | A fifth, sixth leaf appears mid-work | Stop and re-triage; you are widening the question. |
| Absence read as non-existence | One source lacks a record | The negative must be logged, and a second source consulted. |

#### Philippine sources, each tied to the question it answers

| Question | Source | What it can and cannot settle |
| --- | --- | --- |
| Was a project tendered or awarded? | PhilGEPS. Government procuring entities are required to post opportunities, notices, awards and contracts there. Agencies submit the bid and award notices, and the system keeps the records. | Settles that a notice was posted. It does not settle that the agency's other records agree with it. |
| Did the agency itself disclose awards? | The agency's own transparency page | Can be incomplete. In one investigation, an agency's site had notices of bid but no notices of award, and PhilGEPS showed documents for seven contracts. One source alone would have given the wrong answer. |
| Was posting actually done? | State audit findings (COA). One audit flagged a city that could not show its award notices and contracts were posted on PhilGEPS, on its site or in a conspicuous place. | Independent of the agency, which makes it a stronger second source than the agency's own website. [CONTACT: | +3](https://elibrary.judiciary.gov.ph/thebookshelf/showdocs/6/36523) |

The agency site and PhilGEPS share an origin, since the agency supplies both. That makes them *weakly* independent. An auditor's finding does not share that origin.

#### Data Privacy Act boundary

RA 10173 is the Philippine Data Privacy Act. Section 11 allows processing of personal information when it complies with the Act and with other laws permitting public disclosure, and when it follows the principles of transparency, legitimate purpose and proportionality. The National Privacy Commission describes the Act as promoting responsible, lawful use of personal information, not as a bar on all access. The rules for this manual are: [privacy](https://www.privacy.gov.ph/wp-content/uploads/2022/01/DPO19-DPA_inREALESTATESECTOR.pdf)[privacy](https://privacy.gov.ph/?p=3485)

- In CTF 07, targets are retired challenges and fictional or consenting personas only.
- Procurement records name firms. A sole proprietorship is a natural person, so its owner's details are personal information and stay purpose-bound.
- Collect nothing in a sensitive category.
- A record being public is not a purpose. Write the purpose in the ledger header before collecting.

This is course policy, not legal advice, and I am not a lawyer.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Problem (retired challenge).** The Tron task, paraphrased: the same persona is "up to more shenanigans", and you are asked to find his server. (a) Write the answer form. (b) Write at least three leaves with observables. (c) Mark each leaf passive or ACTIVE. (d) Name the wrong first guess one author reports.

> [!check]- Answer & Why  
> **(a)** One text string (the flag), not an address. The writeup reports the repository for this persona held a shell-history file naming a host and port, and the flag sat on that server. Reading "find his server" as the answer form would stop you one step early.  
> [ctftime](https://ctftime.org/writeup/21437)  
> **(b)/(c)** q1: which public accounts share the handle (observable: profile pages returning 200 with a control returning 404). **Passive.** q2: which of them hold files naming a host (observable: a file in a public repository containing a host and port). **Passive.** q3: what the host holds (observable: a flag string on that host). **ACTIVE**, because it means connecting to and authenticating on a host. Stop after q2. The host is retired infrastructure, so this manual does not ask you to touch it.
>
> **(d)** One author spent a long time believing the task was about an internet-device search engine (Shodan). That is tool-first thinking: the handle was already in hand, and the answer was in an account that handle controlled. [ctftime](https://ctftime.org/writeup/21575)

> [!question]  
> **Transfer (real PH records question).** An agency's website lists notices of bid for a set of projects but no notices of award. A reader concludes "no contracts were awarded". Write the answer form, two or three leaves with observables, and a root stop condition. Say which two sources you would want and why they are not fully independent. State the Data Privacy Act check.

> [!check]- Answer & Why  
> **Answer form:** for each project, an award notice with reference number, date, awardee as registered, and amount, *or* a logged "no award notice found in sources X and Y".
>
> **Leaves:** q1: does the agency's page list award notices (observable: the list, saved). q2: does PhilGEPS's award-notice list show entries for the same project references (observable: saved list pages). q3: does any audit finding mention posting for these projects (observable: a dated report passage, saved).
>
> **Root stop:** every project reference has either a saved award notice or a logged negative from at least two sources, with a stated confidence.
>
> **Independence:** the agency site and PhilGEPS both originate with the agency, so they are weakly independent. The audit source is independent of the agency. The real case above shows why: the agency site alone gave the wrong answer.
>
> **DPA check:** the purpose is verifying public-procurement posting. The records concern agencies and firms, but where an awardee is a sole proprietor, treat the name as personal information, collect only what the answer form needs, and do not build a profile of the owner.

### Retention Anchors

**Decision triggers**

- Prompt read, no browser open yet → write the answer form first.
- A leaf you cannot describe seeing → rewrite it, or drop it.
- A single status code or single page is "the answer" → find a control or a second route before writing Confirmed.

**Invariants**

- Every leaf has an observable and a stop condition, written before collection.
- Stop conditions are evidence states. The clock comes from the CTF 00 timebox.
- Live requests go only to in-scope, non-retired targets.

**Common error traps**

- Tool-first start: Shodan for a persona whose handle was already in hand.
- Mistaking the live site for the whole history of the site.
- Reading a 403 as "no such user".
- Taking an agency website's silence as proof that nothing happened.

## Competing hypotheses and overturn conditions

## Competing hypotheses and overturn conditions

### Advance Organizer

In ch01.it01 you learned to split a big question into sub-questions that each have an observable answer. This unit covers what to do with one sub-question once you have it.

The problem it solves is the first plausible guess. Most OSINT mistakes come from picking an answer early and then collecting only the things that agree with it. This unit gives you a three-step habit:

1. Write down at least two **competing hypotheses**. A hypothesis here is a possible answer that could turn out true.
2. Choose **diagnostic evidence**. This is an observation that would look different under different hypotheses. Evidence that fits every hypothesis does not help you choose.
3. Write the **overturn condition** for your leading hypothesis. This is the specific finding that would make you abandon it.

This unit has a limit. It does not teach how to pick which source to consult or how much time to spend per sub-question. Those come in ch01.it03. Here you only use the single timebox you already know from CTF 00.

> [!question] Entry Prediction  
> A teammate looks at a fresh container and says: "We're on Debian. `/etc/debian_version` exists, and `dpkg` calls itself a Debian program." Three files agree. Before reading on, predict: does a third agreeing file make the claim safer, and what single observation could still break it?
>
> > [!check]- Answer & Why  
> > Agreement among files that all come from the same packaging family adds little. Ubuntu, Kali and Debian all carry the same Debian-derived tools, so these files would exist under every hypothesis. The claim is only as safe as the best observation that would have looked different if it were false. You will see exactly this case with real output below.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: a worked example you can reproduce in two minutes

**Question (answerable form):** "Which Linux distribution is this container?" The answer is a single name read from the system.

**Timebox:** 5 minutes. **Stop and re-triage if:** you are still reading package trivia after 5 minutes without having found a line where the system names itself.

**Environment, stated honestly.** The authoring sandbox was Ubuntu 24.04.5 LTS (kernel `Linux 6.18.44-fc-v1252`), not the Debian/Kali image the course uses. No package install was needed. `cat`, `ls` and `uname` are in coreutils, and `dpkg` 1.22.6 and `apt` 2.8.4 shipped with the image. Run the same commands in your Debian/Kali container and capture your own transcript. Your output will differ, and that difference is the point of the exercise. No outbound network access was available in the sandbox, so this example uses only local files.

```bash
# Base image: Ubuntu 24.04.5 LTS (authoring sandbox). Learners: Debian/Kali container.
cat /etc/os-release
cat /etc/debian_version
dpkg --version | head -1
apt --version
ls /etc/kali* 2>&1
cat /etc/apt/sources.list.d/* 2>/dev/null | head -8
```

Observed output (excerpt; the omitted lines are URLs and a logo name):

```text
PRETTY_NAME="Ubuntu 24.04.5 LTS"
ID=ubuntu
ID_LIKE=debian
VERSION_CODENAME=noble
trixie/sid
Debian 'dpkg' package management program version 1.22.6 (amd64).
apt 2.8.4 (amd64)
ls: cannot access '/etc/kali*': No such file or directory
## Ubuntu distribution repository
```

This is a representational table of the same facts. It shows which hypotheses each observation separates:

| Observation | H1: Debian | H2: Ubuntu | H3: Kali | Diagnostic? |
| --- | --- | --- | --- | --- |
| `/etc/debian_version` = `trixie/sid` | fits | fits (present here) | fits | No, fits all three |
| `dpkg` banner says "Debian" | fits | fits | fits | No, fits all three |
| `apt` present | fits | fits | fits | No, fits all three |
| `ID=ubuntu` in `/etc/os-release` | contradicts | fits | contradicts | **Yes** |
| apt sources header says "Ubuntu distribution repository" | contradicts | fits | contradicts | **Yes**, and from a different file |

**The decision.** The first three rows are consistent with Debian. They would be there under all three hypotheses, so they are not diagnostic. The `ID=` line is where the system declares its own identity, so it separates the hypotheses. The apt sources file backs it up from a different place.

**The failed path.** The wrong hypothesis was "Debian". It was supported by three observations and killed by one. The `ID=ubuntu` line is the evidence that kills it, and it corrects the misconception that more agreement equals proof.

**The overturn condition for "Ubuntu".** The claim would fail if `ID=` said `debian` while the apt sources named Debian mirrors. That would suggest someone had edited the identity line by hand. In that case you would stop and re-triage rather than choose a side.

Here is the same finding as a ledger row, using the format from ch00.it02:

| Claim | Source | Retrieval time | Capture artifact | Status |
| --- | --- | --- | --- | --- |
| This container is Ubuntu 24.04.5 LTS | local `/etc/os-release` and `/etc/apt/sources.list.d/*` | your `date -u` output | saved transcript | Confirmed |

#### Representational: the loop as a diagram

```mermaid
flowchart TD
  Q["Sub-question with observable answer"] --> H["List 2+ hypotheses"]
  H --> D["Pick observation that separates them (diagnostic evidence)"]
  D --> O["Write overturn condition for the leading hypothesis"]
  O --> C["Collect and capture"]
  C --> R{"Did the observation fit only one hypothesis?"}
  R -- "Yes" --> L["Lead hypothesis survives; ledger row"]
  R -- "No: fits several" --> D
  R -- "Overturn condition met" --> H
```

#### Abstract: the invariant

- A hypothesis is only worth keeping if some observation could contradict it.
- Evidence is diagnostic to the degree that its likelihood differs across hypotheses.
- Independent sources fail for different reasons. Files written by the same installer, or pages that copy each other, count as one source.

#### Faded example (you complete the steps)

You are asked: "Is this container's package manager from the Red Hat family?" You ran `apt --version` and it printed a version.

> [!question]  
> Step 1: What are your two hypotheses? Step 2: Is `apt --version` diagnostic?
>
> > [!check]- Answer & Why  
> > H1: Debian family, which uses `apt`. H2: Red Hat family, which uses `dnf`/`yum`/`rpm`. `apt` working fits H1 and is unlikely under H2, so here it is diagnostic. Diagnostic-ness depends on the hypotheses you wrote. In the Debian/Ubuntu/Kali case above, `apt` was useless. Here it separates the two.

> [!question]  
> Step 3: Write one overturn condition for H1.
>
> > [!check]- Answer & Why  
> > For example: "`/etc/os-release` has `ID_LIKE` containing `rhel` or `fedora`, and `dnf` or `rpm` is installed and `apt` is only a stub." An overturn condition is specific and observable, and names a source you can actually read.

---

### First-Principles Mechanism & Misconceptions

**Why the habit works.** You can only observe what exists in the world. Each observation has a likelihood under each hypothesis. If the likelihood is the same everywhere, the observation tells you nothing about which hypothesis is true. It only tells you the situation is not impossible. Writing the hypotheses and overturn condition first forces you to look for observations that could say "no" to your favorite.

**Boundary conditions.**

- Two hypotheses is the minimum. If you cannot think of a second, you do not yet understand the question.
- A hypothesis you cannot test inside the timebox is a [Speculation]. Label it and move on.
- Absence of evidence is weak. A missing `/etc/kali*` does not kill Kali, because you do not know that every Kali has such a file [Unverified].

**Misconception 1: "Collect support for the first plausible guess."**

> [!question]  
> Predict: you start with "it's Debian" and keep looking for Debian-looking files. What happens?
>
> > [!check]- Answer & Why  
> > **Predict:** you will find many, because every file on a Debian-family system looks Debian-ish. **Refute:** in the example, three Debian-looking files coexisted with a system that is Ubuntu. **Repair:** write H2 and H3 before opening any file, then open the file where the system states its own identity.

**Misconception 2: "More consistent evidence adds up to proof."**

> [!question]  
> Predict: does a fourth Debian-looking file make "Debian" more likely?
>
> > [!check]- Answer & Why  
> > Only if it would look different under Ubuntu or Kali. `dpkg`, `apt` and `/etc/debian_version` all derive from one packaging lineage, so they are one source of support, not three. **Repair:** count independent sources, meaning sources that would fail for different reasons, and prefer one that could have said "no".

---

### Contrasting Cases

The same habit applies to Philippine records. The cases below are method templates. `<TARGET_NAME>` stands for the consenting or fictional persona or business in your challenge. No outputs are shown because none were captured here. Record only what the live page shows, with a capture.

|  | Case A: Registered entity type | Case B: Same name, same entity? | Non-example: Hunting for confirmation |
| --- | --- | --- | --- |
| Question | Is `<TARGET_NAME>` a sole proprietorship, a corporation, or a cooperative? | Are two records with the same common Filipino name the same person? | "Show me that `<TARGET_NAME>` is a corporation." |
| Hypotheses | H1 sole proprietorship (DTI business-name registration); H2 corporation or partnership (SEC); H3 cooperative (CDA) | H1 same person; H2 two different people with a common name | Only H2, never tested |
| Separating observation | Which registry has a record whose registered name matches your target exactly | A second attribute that differs between the two candidates, such as a stated location or role, without copying sensitive details | None, because H1 and H3 were never looked up |
| Overturn condition | The DTI record shows an owner who is not your target | The second attribute contradicts across the two records | Cannot be written |
| Where it can go wrong | A near-match name on the wrong registry | Generic name overlap | Finds an SEC record by loose name and treats it as the answer |

**Registries, each tied to its question.** Use DTI for sole-proprietorship business names, SEC for corporations and partnerships, and CDA for cooperatives. For "did this supplier win a government contract?", use PhilGEPS (the government procurement portal), and treat an award notice naming the exact entity as the observation. Portal names, free versus paid access and search fields change over time [Unverified]. Record the URL you actually used and a capture, not what you remember.

**Data Privacy Act boundary (RA 10173).** Names, addresses and birth dates are *personal information*. Government-issued identifiers (such as SSS or TIN numbers), health records and similar are *sensitive personal information*, which carries stricter rules. Keep your collection lawful, proportionate and purpose-bound. In CTF work, stay with retired challenges and fictional or consenting personas, as established in CTF 00. If you see a sensitive identifier, write "present, not copied" in the ledger and move on.

**Timebox:** 15 minutes for one entity-type question. **Stop and re-triage if:** you have a record that matches only loosely and no second observation after 15 minutes. Write the status as Unverified and report which hypotheses remain open.

---

### Exit Check (Unassisted Production)

> [!question]  
> **Mechanism recall.** In your own words: what makes evidence diagnostic, and why is "three Debian-looking files" not three pieces of proof?
>
> > [!check]- Answer & Why  
> > Evidence is diagnostic when it looks different under different hypotheses. The three files were all explained equally well by Debian, Ubuntu and Kali because they share a packaging lineage. They are one source of support that fits every hypothesis, and so they do not separate any of them.

> [!question]  
> **Discrimination.** For "Is this process running as root?", you list H1 root and H2 non-root. You run `whoami`. Is that diagnostic? Write one overturn condition for H1.
>
> > [!check]- Answer & Why  
> > Yes, because it prints `root` under H1 and something else under H2. An overturn condition for H1: `id -u` prints anything other than `0`. The two commands read the same fact, so they corroborate weakly. A second, truly independent observation would be a file you can write only as root.

> [!question]  
> **Novel transfer.** Your challenge names a Philippine business as the target and asks whether it holds a procurement award. Write two hypotheses, the separating observation, and an overturn condition. State the timebox and what you will *not* copy into the ledger.
>
> > [!check]- Answer & Why  
> > H1: the entity won a government award. H2: a similarly named entity won it, and your target did not. The separating observation is an award notice naming the exact registered entity. This works only if you first confirm the entity's registered name with the correct registry. Overturn: the award names a different registered name or a different owner. Timebox: 15 minutes, then stop and re-triage. Do not copy sensitive identifiers. Write "present, not copied".

> [!question]  
> **Spiral link.** Your ledger row for the container example has status "Confirmed". Under what circumstance would you downgrade it to "Inference", and which earlier skill from ch01.it01 helps you notice?
>
> > [!check]- Answer & Why  
> > If `ID=` and the apt sources disagreed, you would no longer have two supporting observations, and the claim would be an Inference at best. The decomposition skill from ch01.it01 helps because "which distribution is this?" splits into "what does the system say about itself?" and "does a separate source corroborate that?". Each sub-question has its own answerable form.

---

### Retention Anchors

- **Primitives:** competing hypotheses (at least two); diagnostic evidence (distinguishes hypotheses); overturn condition (a specific, observable finding).
- **Causal edges:** a hypothesis with no possible contradiction teaches nothing. Evidence that fits all hypotheses leaves you where you started. Sources from the same lineage count as one.
- **Refuted misconceptions:** collecting support for the first guess finds support for any guess. More consistent evidence is not proof. Three Debian-looking files coexisted with an Ubuntu container.
- **Habit:** write H1, H2 and the overturn condition before opening any source. Record it in the ledger with the exact URL or path, retrieval time and capture. Mark Unverified when you cannot separate them in time.

## Timeboxes, re-triage triggers, and answer formats

## Timeboxes, re-triage triggers, and answer formats

### Advance Organizer

**Goal.** Split a stated timebox across sub-questions, name the observable event that forces a change of plan, and turn a finding into the exact answer string without losing the record of where it came from.

**Prerequisites**

- **ch01.it01:** break a question into sub-questions that each have an observable answer and a stop condition.
- **ch01.it02:** hold competing hypotheses, look for evidence that separates them, and state what would overturn your choice.

**When this applies:** any task with a time limit and a required answer form.

**Terms used here**

| Term | Plain meaning |
| --- | --- |
| Flag | The string a challenge scorer accepts, often shaped like `DUCTF{...}` |
| Repository, commit | A versioned folder of files, and the ID of one exact version |
| `sha256sum` | Prints a fingerprint of a file; a changed file gives a different fingerprint |
| `curl`, `jq` | Download a URL; pick fields out of structured JSON text |
| Shape check | A text pattern that tests whether a string has the allowed form |
| Cut (truncate) | Drop extra digits without rounding |

**Environment actually used.** All command output below was observed on **Ubuntu 24.04.5 LTS** (Debian-derived), **not** on a Debian or Kali image, because the authoring sandbox could not reach Debian mirrors or Docker Hub.

Packages: `bash 5.2.21-2ubuntu4`, `coreutils 9.4-3ubuntu6.3`, `curl 8.5.0-2ubuntu10.16`, `grep 3.11-4build1`, `jq 1.7.1-3ubuntu0.24.04.2`, `sed 4.9-2ubuntu0.24.04.1`.

A suggested learner setup is `docker run --rm -it debian:bookworm bash`, then `apt-get update && apt-get install -y curl jq ca-certificates`. `[Unverified]`: neither this setup nor the commands below were run on Debian.

> [!question] Entry Prediction  
> A challenge asks for a bridge's main span "to the nearest metre". You have 20 minutes. At minute 7, a tidy engineering database shows "main span 184.4 m". Predict what string you would submit, and name two ways this could still be wrong.

> [!check]- Answer & Why  
> The naive string ends in `184m`. It can be wrong because (1) the source's number may be wrong or measured differently, and (2) a correctly shaped string says nothing about truth. In the worked example, `184m` is rejected. A decimal point makes a figure look precise; it does not show the figure is accurate.

### Conceptual Why + Worked Example

#### Three new ideas

**1. Per-sub-question time budget.** A single 20-minute timebox lets the first hard sub-question eat all 20. Give each sub-question its own minutes, and hold some back for formatting and checking. A reserve of about 15–30% is a starting rule of thumb `[Inference]`, not a standard; adjust it from your own records.

**2. Stop-and-re-triage trigger.** An observable event, written **before** you start, that forces you to change the plan.

| Control | Question it answers | Example |
| --- | --- | --- |
| Stop condition | Am I done? | Two independent origins state the same labelled figure |
| Re-triage trigger | Is my plan failing? | 5 minutes and no page labels a figure "main span" |
| Overturn condition | What would show my answer is wrong? | The owner's engineering drawing shows another span |

"I feel close" is not a trigger or a reason to continue. It is not observable, and it feels the same whether you are one step away or in a rabbit hole.

**3. Finding-to-format mapping.** The **finding** is what the source says. The **answer string** is what the prompt wants. Record both, plus each change between them: wrapper, field order, units, decimals, separators, capital letters.

```mermaid
flowchart TD
    A["Write format spec, budget, triggers"] --> B["Work one sub-question"]
    B --> C{"Next step collects data on a non-consenting real person?"}
    C -- "yes" --> X["Stop now, whatever the clock says"]
    C -- "no" --> D{"Stop condition met?"}
    D -- "yes" --> E["Add ledger row, go to next sub-question"]
    D -- "no" --> F{"Budget spent or trigger observed?"}
    F -- "no" --> B
    F -- "yes" --> G["Re-triage: change source type, reorder, or abandon"]
    G --> B
    E --> H["Map finding to answer string"]
    H --> I["Check form, then check evidence, then report"]
```

#### Worked example: DownUnderCTF 2021, "Get over it!" (retired)

**Step 0. Read the prompt for the answer it wants** (1 file, about 3 minutes).

Base: Ubuntu 24.04.5 (not Debian/Kali) · curl 8.5.0, coreutils 9.4, sed 4.9

```bash
BASE=https://raw.githubusercontent.com/DownUnderCTF/Challenges_2021_Public/e29fbc5bed67550d6f85bc74c63a4712f764b34a/osint
curl -fsSL "$BASE/get-over-it/challenge.yml" -o bridge.yml
sha256sum bridge.yml
sed -n '/^description:/,/Author:/p' bridge.yml
```

Observed:

```text
4dbdb16780b2125ab003b1f7fd74b715ea54f0e5b67624cef81e4ac253ac6911  bridge.yml
description: >
  "Bridget loves bridges, this one is her favourite."

  What is the name of it and the length of its main span to the nearest metre?

  Flag format; `DUCTF{bridge_name-#m}`

  Author: QUTWH
```

The command stops before the accepted answers, which sit lower in the same file. Do not read them until you have committed.

**Format spec:** `DUCTF{` + name + `-` + whole number + `m}`. The underscore in `bridge_name` suggests underscores replace spaces `[Inference]`.

#### Step 1. Sub-questions, budget, triggers

The **main span** is the longest stretch of deck between main supports.

| Sub-question | Minutes | Re-triage if |
| --- | --- | --- |
| Q0: What string is wanted? | 3 | Any field of the format is still unexplained |
| Q1: Which bridge? | 0 (given) | Later evidence contradicts the identity |
| Q2a: First figure labelled "main span" | 5 | No labelled figure by minute 5: change source type |
| Q2b: Second independent origin | 6 | Figures disagree: stop collecting similar pages |
| Q3: Format and check | 3 | The string fails the shape check |
| Reserve | 3 | Reserve is used up: report with lower confidence |
| **Total** | **20** |  |

Q1 is handed to you: the repository's solver write-up names the **Eleanor Schonell Bridge** (Brisbane). Identifying a bridge from a photo is taught later. These minutes are a plan for a novice, not a measured solve time.

#### Step 2. Collect, and watch for the wrong hypothesis

| Origin | What it states | Use |
| --- | --- | --- |
| [SYSTRA](https://www.systra.com/australia/project/eleanor-schonell-bridge/) | Main span 183 m; side spans 30 m and 73 m | Supports H183 |
| [Denton Corker Marshall](https://dentoncorkermarshall.com/projects/eleanor-schonell-bridge/) | Main span 185 m | Supports H185 |
| [Structurae](https://structurae.net/en/structures/eleanor-schonell-bridge) | Main span 184.4 m; its notes also mention a 114 m span | The wrong path |
| [Wikipedia](https://en.wikipedia.org/wiki/Eleanor_Schonell_Bridge) | **Deck** 185 m, no source cited for that sentence | Rejected: different label |

SYSTRA states that it (then IBT) was the "Bridge Design Consultant." A second SYSTRA page repeating 183 m would add **no** independent support. [systra](https://www.systra.com/australia/project/eleanor-schonell-bridge/)

**Failed path.** Hypothesis: "the database with the most decimal places is the most accurate, so the answer is 184." The evidence against it comes in Step 4. Two warnings are already visible: no other origin in the table states 184.4, and the same Structurae page carries an unexplained 114 m figure.

**Rabbit hole to refuse:** working out where 114 m came from. No sub-question needs it.

**Re-triage fires:** the figures disagree.

- **Rejected move:** collect ten more pages and take the majority. Pages copy one another, so count origins, not pages.
- **Chosen move:** ask who produced each figure, what their role was, and whether the label matches the question.

**Decision:** prefer **183**, because that origin states a design role and gives the neighbouring spans. Keep **185** as the live alternative. Why the two differ (for example, different measuring points) is `[Speculation]`.

#### Step 3. Map the finding to the string

Base: Ubuntu 24.04.5 (not Debian/Kali) · bash 5.2.21, grep 3.11

```bash
printf '%.0f\n' 184.4
for s in 'DUCTF{Eleanor_Schonell-184m}' 'DUCTF{Eleanor_Schonell-185m}' \
         'DUCTF{Eleanor_Schonell-184.4m}' 'DUCTF{Eleanor Schonell-185m}'; do
  if printf '%s\n' "$s'' | grep -Eq '^DUCTF\{[A-Za-z_]+-[0-9]+m\}$'
  then echo "shape-ok   $s''; else echo ''shape-BAD  $s"; fi
done
```

Observed:

```text
184
shape-ok   DUCTF{Eleanor_Schonell-184m}
shape-ok   DUCTF{Eleanor_Schonell-185m}
shape-BAD  DUCTF{Eleanor_Schonell-184.4m}
shape-BAD  DUCTF{Eleanor Schonell-185m}
```

The pattern reads: `DUCTF{`, then letters or underscores, a hyphen, digits, `m}`. It catches a stray space or decimal. It **passes the wrong number**.

#### Step 4. Check against the retired scorer list

Only a retired challenge lets you do this. In a live event you have your evidence and perhaps limited submissions.

Base: Ubuntu 24.04.5 (not Debian/Kali) · bash 5.2.21, grep 3.11

```bash
for s in 'DUCTF{Eleanor_Schonell-183m}' 'DUCTF{Eleanor_Schonell-184m}' \
         'DUCTF{Eleanor_Schonell-185m}'; do
  if grep -qiF "\"$s\"" bridge.yml
  then echo "accepted  $s''; else echo ''REJECTED  $s"; fi
done
```

Observed:

```text
accepted  DUCTF{Eleanor_Schonell-183m}
REJECTED  DUCTF{Eleanor_Schonell-184m}
accepted  DUCTF{Eleanor_Schonell-185m}
```

`184m` was flag-shaped and rejected. The organisers accept two lengths, so "accepted" does not settle which one is physically right.

#### Step 5. Report with the trail intact

- **Answer:** `DUCTF{Eleanor_Schonell-183m}`
- **Confidence:** moderate that the span is in the 183–185 m range (two different organisations); low to moderate for exactly 183, which rests on one origin here `[Inference]`.
- **Overturn:** an as-built drawing or bridge-owner engineering record giving another pylon-to-pylon (support tower) distance.
- **Not met:** the integer 183 does **not** have two independent sources. Say so; do not borrow 185's page to prop it up.

All rows retrieved 2026-12-05, 04:51–04:55 (+08:00).

| Claim | Source | Capture artifact | Status |
| --- | --- | --- | --- |
| Format is `DUCTF{bridge_name-#m}` | Pinned `challenge.yml` above | Saved file, sha256 `4dbdb167…` | Confirmed |
| SYSTRA publishes 183 m | SYSTRA link above | None taken; capture it yourself | Confirmed (page says it) |
| DCM publishes 185 m | DCM link above | None taken; capture it yourself | Confirmed (page says it) |
| Main span is 183 m | Derived from the rows above | Not applicable | Inference |
| Photo shows this bridge | Repository write-up | Not saved | Unverified by us |

### Faded Example

**DownUnderCTF 2021, "Heart of the nation" (retired).** The location is already found. The repository's write-up reports map coordinates `-35.306943, 149.120724`. The first is **latitude** (north–south position), the second **longitude** (east–west).

**Timebox:** 12 minutes: read both specs (4), format (4), reserve (4).

Base: Ubuntu 24.04.5 (not Debian/Kali) · curl 8.5.0, coreutils 9.4, grep 3.11

```bash
BASE=https://raw.githubusercontent.com/DownUnderCTF/Challenges_2021_Public/e29fbc5bed67550d6f85bc74c63a4712f764b34a/osint/Heart-of-the-nation
curl -fsSL "$BASE/challenge.yml" -o heart.yml
curl -fsSL "$BASE/README.md" -o heart-readme.md
sha256sum heart.yml heart-readme.md
grep -n 'Flag format' heart-readme.md heart.yml
grep -n 'three decimal places' heart.yml
```

Observed:

```text
c6afb007e98f47e7bbe606588c6c7beaea2a00cdab4c49b0397f431c3c52393a  heart.yml
862224db2274c838e40b8890c1999f2be4f5444f837975484f95e07c6bb8f9bc  heart-readme.md
heart-readme.md:13:Flag format is DUCTF{lon,lat}
heart.yml:10:  Flag format is DUCTF{lat,lon}
8:  We believe this is one of their meeting places, can you help us find the location of the photo to three decimal places?
```

Base: Ubuntu 24.04.5 (not Debian/Kali) · bash 5.2.21, sed 4.9

```bash
for v in -35.306943 149.120724; do
  rounded=$(printf '\%.3f' ''$v")
  cut=$(printf '\%s' ''$v" | sed -E 's/(\.[0-9]{3})[0-9]*$/\1/')
  echo "$v  rounded=$rounded  cut=$cut"
done
```

Observed:

```text
-35.306943  rounded=-35.307  cut=-35.306
149.120724  rounded=149.121  cut=149.120
```

> [!question] Fill the missing steps
>
> 1. The two files conflict. Which order do you submit first, and why? `____`
> 2. Write your first answer string. `DUCTF{____,____}`
> 3. Write the re-triage trigger for a rejected submission. `____`
> 4. Write the ledger claim that keeps the raw finding separate from the string. `____`

> [!check]- Answer & Why
>
> 1. **Latitude, longitude first.** `challenge.yml` holds the description the challenge was configured with; that this is what players saw is `[Inference]`. Note the conflict in your record.
> 2. A reasonable first try is `DUCTF{-35.307,149.121}`, because "to three decimal places" normally means rounding. **It is not in the accepted list.**
> 3. "After one rejection, do not alter digits at random. Recheck order, rounding versus cutting, sign and spacing, changing one named assumption per attempt." Also check the event's submission limit.
> 4. "Write-up reports -35.306943, 149.120724; submitted form cuts to three places."
>
> Base: Ubuntu 24.04.5 (not Debian/Kali) · sed 4.9
>
> 
>
```bash
sed -n '/^flags:/,$p' heart.yml
```
>
> Observed:
>
> 
>
```text
flags:
  - DUCTF{-35.306,149.120}
  - DUCTF{-35.306, 149.120}
  - DUCTF{149.120,-35.306}
  - DUCTF{149.120, -35.306}
```
>
> **Why:** both orders and both spacings are accepted, but only the **cut** digits. Correct research plus the usual rounding rule still fails here. That the organisers cut deliberately is `[Inference]`. The trailing zero in `149.120` is part of the string.

### Boundary Conditions & Failure Modes

| Breaks when | What you see | Response |
| --- | --- | --- |
| Budgets are written after starting | Minutes stretch to fit what you already did | Write them first; record overruns |
| A trigger is a feeling | "Almost there" repeats | Restate it as minutes or an observation |
| Sources agree on the wrong event | Same date, different meaning | Check the label, not only the value |
| One origin is all that exists | Other pages repeat one record | Report one source; lower or narrow the claim |
| The prompt contradicts itself | Two format specs | Record both, state your choice, test one change at a time |

#### The Data Privacy Act boundary (RA 10173)

This trigger overrides the clock. Collecting is itself processing under the Act, so "I only looked it up and saved it" is not outside it. [privacy](https://privacy.gov.ph/wp-content/uploads/2017/03/DPA-of-2012.pdf)

- Processing must satisfy transparency, legitimate purpose and proportionality (Sec. 11) and have a lawful basis (Sec. 12). Sensitive personal information is prohibited unless a listed case applies (Sec. 13). See the [statute](https://privacy.gov.ph/wp-content/uploads/2017/03/DPA-of-2012.pdf).
- Section 4 exceptions cover specified information, such as government officers' position-related details. Do not read one as clearance to profile that person generally. [privacy](https://privacy.gov.ph/wp-content/uploads/2017/03/DPA-of-2012.pdf)
- [NPC Advisory 2026-01](https://privacy.gov.ph/wp-content/uploads/2026/04/SGD_A_1.pdf), dated 13 April 2026, covers scraping. A news report says it defines scraping as automated or manual extraction and that public availability is not blanket consent. The full advisory could not be opened for this unit; read it before relying on details. [newsbytes](https://newsbytes.ph/2026/04/28/npc-issues-guidelines-on-scraping-of-publicly-available-personal-data/)

**Course rule, stricter than a legal minimum:** retired challenges and fictional or consenting personas only. This is study guidance, not legal advice.

#### Philippine sources, chosen by question

| Question | Start here | Corroborate with | What the first source may not settle |
| --- | --- | --- | --- |
| What does an Act say, and when was it approved? | [Official Gazette](https://www.officialgazette.gov.ph/2012/08/15/republic-act-no-10173/) (link is RA 10173) | [Senate legislative library](https://ldr.senate.gov.ph/subject/data-privacy-act-of-2012) | The date it took effect |
| What has the privacy regulator issued? | [NPC advisories and circulars](https://privacy.gov.ph/pips-and-pics/advisories-circulars/) | The issuance itself, not only a summary | How it applies to your facts |
| Was a government procurement posted or awarded? | PhilGEPS (the government procurement system) | The procuring agency's own notice or award record | Whether goods were delivered or paid |

PhilGEPS has been moving off version 1.5 in batches during 2026, so a "no result" on one version is a re-triage trigger, not proof that no notice exists. [ps-philgeps](https://ps-philgeps.gov.ph/home/index.php/about-ps/news/8704-psadvisory-2026-19-reminder-on-the-decommissioning-of-philgeps-1-5-for-batch-3-item-no-1-call-for-participation-in-the-ebidding-online-seminar)

### Exit Check (Unassisted Problem & Transfer)

For each problem, write the format spec, per-sub-question budget, one trigger, answer, confidence and overturn condition **before** opening the key.

> [!question] A. Unassisted: CVE-2021-44228 (12 minutes)  
> A **CVE** is a public ID for a software flaw; this one is the 2021 Log4j flaw ("Log4Shell"). **On what date was its CVE record first published? Answer as `DD-MM-YY`.**
>
> Artifacts: the [CVE record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2021/44xxx/CVE-2021-44228.json), and CISA's [Known Exploited Vulnerabilities (KEV) list](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json), a US government list of flaws seen in real attacks. Decide whether the second corroborates your claim.

> [!check]- Answer & Why  
> Base: Ubuntu 24.04.5 (not Debian/Kali) · curl 8.5.0, jq 1.7.1, coreutils 9.4, grep 3.11
>
> 
>
```bash
curl -fsSL https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2021/44xxx/CVE-2021-44228.json -o cve.json
curl -fsSL https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json -o kev.json
sha256sum cve.json kev.json
grep -m3 -n '"date' cve.json
jq -c '.cveMetadata | {dateReserved, datePublished, dateUpdated}' cve.json
jq -c '.vulnerabilities[] | select(.cveID=="CVE-2021-44228") | {dateAdded, dueDate}' kev.json
jq -r '.catalogVersion' kev.json
date -u -d "$(jq -r .cveMetadata.datePublished cve.json)" +%d-%m-%y
```
>
> Observed 2026-12-05 (these two files can change, so your fingerprints may differ):
>
> 
>
```text
3339a1f92543f173c820b6037b6cbc4e008723d5ef545be9f073029e871e8d28  cve.json
7c7386ea07bfd9704f802f930eec81bf14f70f3f103cd441f1c9e14e60b2a27e  kev.json
9:        "dateUpdated": "2025-10-21T23:25:23.121Z",
10:        "dateReserved": "2021-11-26T00:00:00.000Z",
11:        "datePublished": "2021-12-10T00:00:00.000Z"
{"dateReserved":"2021-11-26T00:00:00.000Z","datePublished":"2021-12-10T00:00:00.000Z","dateUpdated":"2025-10-21T23:25:23.121Z"}
{"dateAdded":"2021-12-10","dueDate":"2021-12-24"}
2026.12.03
10-12-21
```
>
> **Answer:** `10-12-21`.
>
> **Why:** the field must be `datePublished`. The first date-like line is the 2025 update, and the next is the reservation of the ID. Both are date-shaped and wrong. KEV's `dateAdded` has the same value but records a **different event**, so it does not independently confirm publication.
>
> **Confidence:** high that the record's field says 10 December 2021. This answer has one origin, so the two-source bar is not met; state that. **Overturn:** the CVE Program correcting `datePublished`.
>
> **Sample budget:** format 2, find field 4, test second source 4, reserve 2. **Trigger:** more than one date field fits your wording, so reread the question and field names.

> [!question] B. Transfer: when did RA 10173 take effect? (20 minutes)  
> Answer as `YYYY-MM-DD`. Two government pages show **15 August 2012**. Is that your answer? Find the rule that sets effectivity, then the event that starts its count.

> [!check]- Answer & Why  
> **Answer:** `2012-09-08`.
>
> 15 August is the **approval** date. Section 45 of the [statute](https://privacy.gov.ph/wp-content/uploads/2017/03/DPA-of-2012.pdf) says it takes effect fifteen days after publication in at least two national newspapers. [LexRex](https://lexrex.ph/data-privacy-act/), a private legal site, lists Manila Bulletin; Philippine Star, August 24, 2012.  
> [privacy](https://privacy.gov.ph/wp-content/uploads/2017/03/DPA-of-2012.pdf)[lexrex](https://lexrex.ph/data-privacy-act/)  
> Base: Ubuntu 24.04.5 (not Debian/Kali) · coreutils 9.4
>
> 
>
```bash
date -u -d '2012-08-24 +15 days' +%F
date -u -d '2012-08-15 +15 days' +%F
```
>
> Observed:
>
> 
>
```text
2012-09-08
2012-08-30
```
>
> The second line is the failed path: right arithmetic, wrong starting event. A separate [policy tracker](https://digitalpolicyalert.org/change/10728) reports in force on 8 September 2012.  
> [digitalpolicyalert](https://digitalpolicyalert.org/change/10728)  
> **Confidence:** high, not certain. The computed date and the tracker agree, but the tracker's own upstream source was not checked, and the newspaper issues were not inspected. **Overturn:** the newspaper issues showing that the second required publication happened on another date.
>
> **Sample budget:** format 2, effectivity rule 5, publication event 7, second origin 3, reserve 3. **Trigger:** every source you hold gives only an approval date, so stop collecting those and search for the effectivity clause and publication record.

### Retention Anchors

**Decision triggers**

- Budget spent with no diagnostic evidence → change source type, reorder or abandon.
- Sources disagree → compare origin, role and label; do not vote by page count.
- Sources agree → check they describe the **same event** and do not share one origin.
- One rejection → change one named assumption.
- Next step touches a real, non-consenting person's data → stop.

**Invariants**

- Budget and triggers are written before the work.
- Raw finding, transformation and answer string stay as separate records.
- A shape check tests form; evidence tests truth; a scorer tests acceptance.

**Where each method gave, or allowed, a wrong answer**

| Method or shortcut | Wrong result | What caught it |
| --- | --- | --- |
| Take the first figure found within budget | A path to `184m` | Other origins, then the retired scorer list |
| Rely on agreeing dates | Approval date given as effectivity | Section 45 and the publication date |
| Rely on the shape check | `184m` passes | The retired scorer list |
| Apply the usual rounding rule | `-35.307,149.121` | The retired scorer list |

**Error traps**

- "I'm close, so I should continue." Ask which observable says so.
- "It looks like a flag, so I'm done." Check the field, event, format, ledger and confidence.

**Next:** ch02.it01, writing searches from the artifact in front of you.

## Chapter 1 Synthesis: From Question to Plan

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    Q["Prompt read, no browser open"] --> F["Write the answer form"]
    F --> L["Decompose into leaf sub-questions"]
    L --> O["Give each leaf an observable and a stop condition"]
    O --> H["Write H1, H2 and the overturn condition"]
    H --> B["Set the timebox and re-triage triggers"]
    B --> S{"Target in scope, not retired, and no real non-consenting person's data?"}
    S -- "No" --> X["Stop"]
    S -- "Yes" --> C["Collect, and log exact URL or path, retrieval time, capture"]
    C --> D{"Does the finding distinguish H1 from H2?"}
    D -- "No" --> T{"Budget spent or trigger fired?"}
    T -- "No" --> C
    T -- "Yes" --> R["Change source type, reorder or abandon"]
    R -- "Continue" --> S
    R -- "Cannot separate in time" --> U["Mark Unverified"]
    D -- "Yes" --> V{"Stop condition met, with control or second route?"}
    V -- "No" --> T
    V -- "Yes" --> A["Keep raw finding, transformation and answer string separate"]
    A --> K["Check field, event, format, ledger and confidence"]
    K --> SUB["Submit"]
    SUB -- "Rejected" --> N["Change one named assumption"]
    N --> H
```

### Side-by-Side Discrimination Table

| Confusable pair | Use the first when | Use the second when | Failure if confused |
| --- | --- | --- | --- |
| **Observable** vs **stop condition** | Naming what you expect to see for a leaf | Stating which evidence state ends work on that leaf | You see something relevant and quit before it settles the leaf |
| **Stop condition** vs **timebox** | Deciding whether the evidence is enough | Deciding how long to spend before re-triage | "Time is up" gets recorded as "answer found" |
| **Stop condition** vs **overturn condition** | Defining when a leaf is finished | Defining which finding would defeat a hypothesis | You gather support and never look for contradiction |
| **Consistent** vs **diagnostic** evidence | The finding fits a hypothesis (context only) | The finding separates H1 from H2 | A pile of consistent findings feels like proof |
| **Control** vs **second route** | Testing what a response means, using a case with a known result | Reaching the same fact through a different origin | A 403 is read as absence, or one source is checked twice |
| **Agreeing** vs **independent** sources | Pages report the same value | Their origins are separate and they describe the same event | Copies of one announcement are counted as several votes |
| **Current page** vs **archived history** | Asking what the site shows now | Asking what it showed at an earlier time | The live site is mistaken for the whole history |
| **Silence** vs **evidence of absence** | A source says nothing (record only that) | A source that would have to show the event, if it happened, demonstrably does not | "Not on the website" becomes "did not happen" |
| **Shape check** vs **truth** vs **acceptance** | Testing the answer's form | Testing it with evidence; a scorer separately tests acceptance | A well-formed wrong answer is submitted |
| **Confirmed** vs **Unverified** | The stop condition is met and a control or second route holds | The hypotheses cannot yet be separated | A guess enters the ledger as fact |

### Interleaved Practice Set

> [!question] Problem 1: The Moved Documentation  
> A challenge asks: "On what date did the fictional project `lanternfish` stop serving its docs from the old host? Answer as `YYYY-MM-DD`." You have:
>
> - **(a)** A project blog post dated 2026-03-02: "Our docs are moving to a new host."
> - **(b)** An archive capture from 2026-03-05 showing full docs on the old host, with no redirect.
> - **(c)** The new host serving the docs today.
>
> H1 is "the old host stopped on 2026-03-02". H2 is "it stopped later". Which findings are diagnostic, what would settle the leaf, and what is the current label?

> [!check]- Answer & Why
>
> - **(a) is not diagnostic.** It announces a move and fits both H1 and H2. Its date is the date of the post, not necessarily of the cutover.
> - **(b) is diagnostic.** It counts against H1, provided the capture really reflects the old host on 5 March.
> - **(c) is not diagnostic.** It describes the present and fits any cutover date.
> - **What would settle it:** an observable tied to the cutover itself, such as a dated deployment change or an operator note stating that the old host was switched off. The first capture showing a redirect or failure gives only a latest possible date, not the exact day.
> - **Label:** Unverified. Weakening H1 does not supply the date H2 needs.

> [!question] Problem 2: The Closed Door  
> An in-scope, non-retired challenge forum returns **403** for the profile of the persona `quartz_heron`. A teammate writes "No such user: Confirmed." What is wrong, and what do you do next?

> [!check]- Answer & Why  
> A 403 says the request was refused. It does not say the user is absent. The leaf needs controls before that response means anything.
>
> Request one profile **known to exist** and one random handle that should not exist, under the same conditions.
>
| Known | Random | Target | Reading |
| --- | --- | --- | --- |
| 403 | 403 | 403 | Not diagnostic. Change source type. |
| 200 | 404 | 403 | The target is treated differently from a missing user. This suggests a restricted or special page, but does not confirm why. |
| 200 | 403 | 403 | The 403 does not separate "missing" from "restricted". Find a second route. |
>
> Do not try to get around the refusal. Correct the ledger entry to Unverified, and record each URL, retrieval time and capture.

> [!question] Problem 3: Three Pages, One Date  
> A challenge asks: "When did Ordinance 12 of the fictional town of Port Amihan take effect? Answer as `YYYY-MM-DD`." Three news pages say `2024-06-14`, all repeating one press release. The ordinance says it was approved on 14 June 2024 and takes effect "on the fifteenth day after publication". A publication notice is dated 20 June 2024. The answer box accepts `2024-06-14` as correctly formatted. What do you submit?

> [!check]- Answer & Why  
> Submit **`2024-07-05`**.
>
> - **Raw findings:** approval on 2024-06-14, publication on 2024-06-20, and the effectivity clause.
> - **Transformation:** 20 June + 15 days = 5 July, since 10 days remain in June and 5 fall in July.
> - **Answer string:** `2024-07-05`.
>
> The three pages share one origin, so they count once. They also describe a different event (approval) from the one asked (effectivity). Passing the shape check shows only that the string looks like a date.
>
> **Overturn condition:** an earlier valid publication, or an amendment changing the effectivity clause.

> [!question] Problem 4: Almost There  
> Your timebox for finding when a challenge persona created an account has expired. You have five profile mirrors showing the same bio, none with a creation date. A teammate says, "We're close. Try five more mirrors, and submit a few likely years while we wait." How do you respond?

> [!check]- Answer & Why
>
> - **Ask which observable says you are close.** None of the five mirrors carries a creation date, the thing the leaf requires.
> - **Treat the mirrors as one lineage** if they copy the same profile. More copies add no diagnostic power.
> - **Fire the trigger.** Change source type (for example, to an in-scope archived capture or dated account activity), reorder the leaves, or abandon.
> - **Read the new source correctly.** The earliest capture or post shows the account existed **by** that time. It does not show when it was created.
> - **Do not spray years.** A scorer tests acceptance, not why something is true. After any rejection, change one named assumption.

### Novel Transfer Challenge

> [!question] The Silent Sky Camera  
> A CTF-built, in-scope, non-retired site for the fictional Mt. Kalis Observatory once published sky camera images. The challenge asks: "What was the last month in which the camera produced an image? Submit as `flag{YYYY-MM}`." Your timebox comes from CTF 00.
>
| ID | Finding |
| --- | --- |
| A | The camera page returns 404 today. |
| B | A page capture from 2025-02-10 shows an image stamped 2025-02-10. |
| C | A page capture from 2025-06-18 shows an image stamped 2025-03-27. |
| D | An operator post dated 2025-04-15 says the camera "has been offline since last month". |
| E | Two aggregator pages say "offline April 2025", both citing D. |
| F | A comment links to what appears to be a volunteer's real personal social account. |
>
> Produce: **(1)** a leaf with its observable and stop condition, **(2)** H1, H2 and an overturn condition, **(3)** an evaluation of each finding, and **(4)** the answer and label.

> [!check]- Answer & Why  
> **1. Leaf**
>
> - **Question:** What is the date of the latest image the camera produced?
> - **Observable:** a camera-generated timestamp, or an operator statement dating the outage.
> - **Stop condition:** two separate origins place the last image in the same month, and no later image appears in the sources checked.
>
> **2. Hypotheses**
>
> - **H1:** the last images were produced in March 2025.
> - **H2:** images continued into April 2025 or later.
> - **Overturn H1:** any genuine camera image stamped April 2025 or later.
>
> **3. Findings**
>
| ID | Value | Reason |
| --- | --- | --- |
| A | Not diagnostic | Present state does not date the stop. |
| B | Control | Shows that, at least once, the page displayed an image from the capture date. |
| C | Supports H1, with a check | A June page showing a March image suggests nothing newer replaced it. Verify when the **image file itself** was captured, because an archive replay can combine items from different dates. |
| D | Diagnostic | "Last month" relative to 15 April means March. It is a statement separate from the image stamp. |
| E | No added support | Same lineage as D. "April" appears to confuse the posting month with the outage month. |
| F | Stop | Do not open or investigate a real, non-consenting person's account. |
>
> **4. Answer**
>
> - **Raw findings:** image stamp 2025-03-27, and the operator's "since last month" dated 2025-04-15.
> - **Transformation:** both place the stop in March 2025.
> - **Answer string:** `flag{2025-03}`.
> - **Label:** Confirmed if the image capture check in C is consistent and no later image turns up, because C and D are then separate routes. If the image's capture time cannot be checked, record that limit and keep the claim Unverified until another route settles it.
>
> A scorer's acceptance would not replace this evidence record. If the answer is rejected, change one named assumption, starting with whether the question counts the last **image** or the announced outage the same way you did.


# Search Craft and Archives

## Search operators written from the artifact

## Search operators written from the artifact

### Advance Organizer

**Goal.** You are handed an artifact, for example a username on a challenge prompt, and a question. You write a search query that would behave *differently* depending on which of two explanations is true. You then run it, read the result, and record what it proved and what it did not.

**Prerequisites (refresher).** From ch01.it02: a *competing hypothesis* is a rival explanation, and an *overturn condition* is the observation that would force you to drop your current answer. This unit uses both in every query you write.

**Terms you need first.**

| Term | Plain meaning |
| --- | --- |
| Handle | A username, e.g. `EddKing6`. |
| Search engine's index | The engine's own stored copy of pages it has crawled. It searches that copy, not the live web. |
| Operator | A short prefix or symbol that changes how the engine matches. It is not a magic word. |
| Quoted phrase | Text inside `" "`. It asks for those words together, in that order. |
| `site:` | Only results from one domain, e.g. `site:github.com`. |
| `filetype:` | Only files with one extension, e.g. `filetype:pdf`. |
| `intitle:` | The word must appear in the page title. |

**When this applies.** You hold an exact string and must find where else it appears. Timebox for a novice is **25 minutes total, 5 minutes per sub-question**. **Stop and re-triage if** after 5 minutes and 3 reformulations no result contains both your exact string and one second attribute of the target. At that point change the hypothesis, not the operator.

**Scope.** Worked examples use a retired challenge and a challenge-authored persona only. See the Data Privacy Act boundary in the Boundary Conditions section.

---

> [!question] Entry Prediction  
> You search `EddKing6` with no quotes, then `"EddKing6"` with quotes. Predict two things before reading on:
>
> 1. Could the quoted search still return pages that do not contain `EddKing6`?
> 2. If a quoted search returns zero results, what are you entitled to conclude?

> [!check]- Answer & Why
>
> 1. **Yes.** In the run reported below, the quoted query returned pages about "Edward King", "Eddie King" and unrelated usernames. None of the excerpts shown contained the exact handle. A quote is a request the engine may loosen, not a guarantee. [Confirmed for the tool I used; not claimed for every engine]
> 2. Only that **this engine's index has no match for that string right now**. It does not mean the thing does not exist. The engine may not have crawled the page, the page may be private or gone, or the string may be spelled differently there. Zero results is a coverage fact, not an existence fact.

---

### Conceptual Why + Worked Example

**Why a query can be a test.** A query is a question put to a stored copy of the web. A good question is one where the two hypotheses predict different answers. Compare two queries:

- "Edd King CISO" asks for anything vaguely about a person with that name. Both hypotheses predict results, so nothing is learned.
- `"eddking6" site:github.com` asks whether that *exact string* appears on a platform where handles sit in the URL. The hypothesis "this handle belongs to one persona" predicts a hit. The hypothesis "this string is just noise" predicts silence or look-alikes.

The diagnostic result is a page with the exact handle **plus a second attribute**. A page with only a similar name is consistent with both hypotheses.

```mermaid
flowchart TD
  A["Artifact: exact string"] --> B["Name H1 and H2"]
  B --> C["Write the query H1 and H2 answer differently"]
  C --> D{"Result has exact string AND a second attribute?"}
  D -->|yes| E["Ledger row, status Inference"]
  D -->|no| F["Reformulate once, then try a second engine, then re-triage"]
  E --> G["Find a second, separate path to the same claim"]
  G --> H["Confirmed, or write the overturn condition"]
```

#### Worked example: UTCTF 2022, "OSINT Full" (retired)

**Real artifact.** CTFtime task 19318, UTCTF 2022, category misc/OSINT. The prompt gives only the username `EddKing6` and asks for six facts: dog's name, favourite game, alma mater, role, favourite food and email. It states that the email contains the strings "blob" and "corp", and that Deviant Art and Soundcloud are out of scope. Two public writeups exist (CTFtime writeups 32498 and 32559). Source: <https://ctftime.org/task/19318>. The final step of the challenge is an email exchange with an organizer-run mailbox, and this unit does not teach it.

**Step 1: read the prompt for the answer form (CTF 00).** The answers are six fields. Two scope lines tell you where *not* to look. Reading them costs nothing and saves time.

**Step 2: name the hypotheses.**

- **H1:** `EddKing6` is one persona's handle, reused across platforms.
- **H2:** it is a common-enough string that results will be strangers.

**Step 3: write the queries, with the alternative rejected for each.**

| Query | Artifact feature that triggers it | Alternative rejected, and why |
| --- | --- | --- |
| `"EddKing6"` | One unbroken token: handles are not words | Unquoted `EddKing6`: the engine may tokenise or loosen it, so you cannot tell H1 from H2. |
| `"eddking6" site:github.com` | Prompt hints at a developer persona; GitHub puts handles in the URL | Skipping `site:`: the first query's result list is too wide to read in 5 minutes. |
| `"blob corp" CISO site:linkedin.com/in` | A second attribute ("blob", "corp") given by the prompt | Guessing `linkedin.com/in/eddking6` directly: it can hit, but a guess is not a search, and a page at that path proves nothing about *who* it is. |

One writeup used the unquoted bag of words `eddking linkedin ciso blob corp`. It worked because the persona is distinctive and the solver had already collected "blob corp" and "CISO" from other pages. As a default method it is rejected: it cannot discriminate H1 from H2.

**Step 4: observed results.** Run on 2026-12-05 with the assistant's `web_search` tool in standard mode. This is **not Google or DuckDuckGo**; label any rerun with your own engine and time. Query: `"EddKing6"`.

| Observation | Meaning |
| --- | --- |
| Returned the CTFtime task page and both writeups | Pages *about* the persona, not the persona's accounts. |
| Returned an IMDb page for "Edward Franklin King, born 1985", and a biography page for an actor "Eddie King", graduate of Carnegie-Mellon | Look-alike names, no handle in the excerpts. |
| Returned several Scratch user pages such as "Edking101" | Look-alike usernames. |
| None of the three account URLs from the 2022 writeup appeared in the returned results | See the engine disagreement section below. |

**Step 5: ledger rows.**

| Claim | Source | Retrieved | Capture | Status |
| --- | --- | --- | --- | --- |
| Handle appears on GitHub, Twitter and LinkedIn | Writeups 32498 and 32559 | 2026-12-05 | None; I did not capture the live pages | [Confirmed] that two solvers report it; [Unverified] that the accounts exist today |
| Alma mater is Texas A&M University | Same two writeups, reached by different routes | 2026-12-05 | None | [Inference], high confidence it is the intended answer |
| "Eddie King, Carnegie-Mellon" is the target | IMDb-hosted bio | 2026-12-05 | None | Rejected: no handle, no blob corp, no CISO |

**Confidence and overturn.** Confidence is high that Texas A&M is the intended answer, but moderate on independence. The two solvers took different routes: one ran a DuckDuckGo-style search, the other typed the profile URL. That is independent *collection*. All the pages, however, were authored by the same persona controller, so agreement shows the accounts belong together, not that the content is true. **What would overturn it:** a capture of the LinkedIn page showing a different school, or evidence that the handle changed hands after 2022.

---

### Engine disagreement on the same query

The 2022 writeup says a quoted `"EddKing6"` on DuckDuckGo returned the GitHub profile, the Twitter profile and the `DogFeedScheduler` repository. The 2026 run above returned none of those three URLs. Two things changed at once: the engine and the date. So you cannot attribute the gap to either.

**Expected causes, none of which means someone is wrong.** [Inference] Engines crawl different pages, refresh at different times, rank differently, honour quotes with different strictness, and support different operators. Accounts may also have been deleted or renamed since 2022. Disagreement is information about **coverage**, not about truth. The practice is to run the same query on at least two engines and log both lists, including the empty ones.

**Calibrate before you trust an operator.** Test it on a page you know exists. `site:ctftime.org "OSINT Full"` should surface the page at <https://ctftime.org/task/19318>. If it does not, the operator or the index is the problem, not your target. [Unverified: I did not run this on a live engine; do it yourself and record the result.]

---

### Runnable local analogue: phrase versus bag of words

A search engine is a big index. `grep` over a captured file shows the same logic at a size you can inspect.

**Base image.** Observed on Ubuntu 24.04.5 LTS, because that was the sandbox available. Package `grep` (GNU grep) 3.11 and `sha256sum` (GNU coreutils) 9.4. Debian/Kali output is expected to be identical [Unverified: not run there]. The file is a four-line teaching corpus I wrote. It is **not** an artifact from a challenge.

```bash
mkdir -p /tmp/ch02it01 && cd /tmp/ch02it01
printf '%s\n' 'Edd King - CISO, Blob Corp' 'Eddie King - actor, stage and screen' \
  'Edward King - sound department' 'eddking6 - handle only, no surname' > toy_corpus.txt
grep -i -c 'king' toy_corpus.txt          # bag of words
grep -i -F -c 'eddking6' toy_corpus.txt   # exact phrase
grep -i -F -n 'blob corp' toy_corpus.txt  # exact phrase, with line number
sha256sum toy_corpus.txt                  # capture at collection time
date -u +%Y-%m-%dT%H:%MZ
```

**Observed output.**

```text
4
1
1:Edd King - CISO, Blob Corp
febe5004fae30eae37c6ce89f47d096eddd3bd333444588040448fbdfadfa3eb  toy_corpus.txt
2026-12-04T20:49Z
```

The bag-of-words match returns all 4 lines, so it discriminates nothing. The exact phrase returns 1. The only line containing the second attribute is line 1 of `/tmp/ch02it01/toy_corpus.txt`. The hash and the UTC time are the ledger's capture fields.

---

### Faded Example

Same persona, one hop faded. You hold: handle `EddKing6`, role "CISO", company string "blob corp". You still need the alma mater.

> [!question] Fill the four blanks
>
> 1. Name H1 and H2 for this hop.
> 2. Write one query using `site:` and a quoted phrase.
> 3. Name one alternative query you reject, and why.
> 4. Write the overturn condition.

> [!check]- Answer & Why
>
> 1. **H1:** the LinkedIn profile for this handle is the persona. **H2:** it is a different person whose handle collides.
> 2. `"blob corp" CISO site:linkedin.com/in`. The quote makes the company one unit, and `site:` limits the results to profile pages. A hit that lists *both* blob corp and CISO is diagnostic of H1.
> 3. A query on the name alone (`"Edd King" university`). It returns every Edd King, which includes the actor with a different university, so H1 and H2 both predict results.
> 4. A profile showing the same handle but no blob corp or CISO, or a capture showing a different school, would overturn H1. The alma mater is then recorded as Unverified.

---

### Boundary Conditions & Failure Modes

**Failed path, named.** *Wrong hypothesis:* "The Eddie King actor page is our target because it came up for the query." *Evidence that kills it:* the excerpts contain no handle, no blob corp and no CISO, and the school (Carnegie-Mellon) conflicts with what both solvers found (Texas A&M). *Misconception corrected:* that **page-one rank signals reliability**. A rank reflects the engine's scoring of text similarity, not whether the page is about your target. [Inference from the observed result list, which I read only as excerpts]

**Where the method gives a wrong answer and corroboration catches it.** The look-alike hits above are the case. A quoted handle query alone put strangers next to the target. Only the second attribute and the second route separated them.

**Misconception corrected: no results.** If a quote returns nothing, change one thing: the operator, the spelling, or the engine. Do not conclude absence. If three changes fail inside the 5-minute sub-question budget, trigger stop-and-re-triage.

**Operator limits.**

- Support and exact behaviour differ by engine. [Unverified per engine; test with a known page]
- `filetype:` finds only what the engine indexed, not everything on a site.
- Operators narrow what you see. They never prove something is absent.

#### PH-specific sources: question first, then the query

Each row names the question it answers and the way it can mislead. Coverage by general engines is [Unverified] in every case, so a miss sends you to the source's own search page, not to a conclusion.

| Question | Query shape | Source | Wrong-answer risk |
| --- | --- | --- | --- |
| Did an LGU report an audit finding on item X? | `site:coa.gov.ph filetype:pdf "Annual Audit Report" "<LGU>"` | Commission on Audit | Same-name municipalities exist in several provinces (e.g., Santa Cruz). Check the province field inside the document. |
| Was a contract awarded for project Y? | `site:philgeps.gov.ph "<project title phrase>"` | PhilGEPS | Notices may sit behind the portal's own search. A miss is a coverage fact. |
| What does RA 10173 say? | `site:officialgazette.gov.ph intitle:"Data Privacy Act"` | Official Gazette | Title wording varies. Compare with the text on the National Privacy Commission site. |
| Who signed or sponsored measure Z? | `site:<lgu>.gov.ph filetype:pdf "<ordinance title>"` | LGU website | Draft versus enacted text. Corroborate with a second document. |

These rows are query templates, not observed output. For a PH-style case on the wrong-answer rule: a query for "Santa Cruz" plus "Annual Audit Report" can hit the wrong province's report. It is caught only when you corroborate with a province-level identifier on the page. This is an illustration, not a retired-challenge result.

**Data Privacy Act boundary (RA 10173).** You already know personal versus sensitive personal information. Three working limits follow from the law's principles of transparency, legitimate purpose and proportionality [Confirmed that these are its general privacy principles; this is not legal advice]:

- In this course, real-person practice is **off**: only retired challenges and fictional or consenting personas.
- "Publicly findable" does not equal "free to collect and combine". Purpose still binds you.
- Procurement and audit records concern the use of public funds. Stay on the document and the question asked, and do not pivot to a private person's family, address or accounts. [Inference]

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> From the observed result list above, you have three candidates: (a) the IMDb "Edward Franklin King, born 1985"; (b) the actor "Eddie King, Carnegie-Mellon"; (c) the CTFtime writeups.
>
> 1. Which candidates can be eliminated for the question "alma mater of the handle EddKing6", and what is the single diagnostic feature?
> 2. The 2022 solver got the account URLs and you did not. Write the one sentence you would put in the ledger, with a status label.
> 3. Write one query that would discriminate H1 from H2 on GitHub only.

> [!check]- Answer & Why
>
> 1. Eliminate (a) and (b): their excerpts contain no handle, no blob corp and no CISO, and (b)'s school conflicts with the two solvers' answer. The diagnostic feature is the exact handle together with a second attribute, which look-alike names lack. (c) is not a candidate either: writeups are secondary sources about the persona, not the persona's own pages.
> 2. "Two writeups report GitHub, Twitter and LinkedIn pages for the handle; none of those URLs appeared in a 2026-12-05 `web_search` run; the live state is **[Unverified]**." The label is Unverified because the difference could be engine, time or removal.
> 3. `"eddking6" site:github.com`. H1 predicts a profile or repository path containing the handle. H2 predicts silence or paths with different handles.

> [!question] Transfer problem (novel case)  
> You are practising on a fictional LGU in a course exercise. The query `"Santa Cruz" "Annual Audit Report" site:coa.gov.ph filetype:pdf` returns a report. State (1) the two hypotheses, (2) the second attribute you would require before logging it, and (3) what a zero-result outcome does and does not tell you.

> [!check]- Answer & Why
>
> 1. **H1:** the report is for the intended Santa Cruz. **H2:** it is for another municipality with the same name, in a different province.
> 2. A province-level identifier on the page body (province name or equivalent code), matching the exercise brief. A matching name alone is consistent with both hypotheses.
> 3. It tells you that this engine, today, matched nothing for that exact combination. It does not tell you the report does not exist. Next step: change one thing (spelling, a looser phrase, a second engine, the source's own search page) before the 5-minute stop-and-re-triage trigger fires.

---

### Retention Anchors

**Decision triggers.**

- An exact string on an artifact: quote it and add `site:` for the platform you suspect.
- A result with only a similar name: do not log it as the target. Look for the second attribute.
- Zero results: change one thing. After three changes, re-triage.
- Two engines disagree: record both lists. Do not pick the one you prefer.

**Invariants.**

- Every query names the two hypotheses it separates.
- A ledger row carries claim, URL, retrieval time, capture, status.
- Two agreeing pages by one author prove the accounts belong together, not that the content is true.

**Common error traps.**

- Reading rank as reliability.
- Reading "no results" as "does not exist".
- Using an unquoted bag of words as the default.
- Trusting an operator you have not tested on a known page.

> [!note] Authoring decisions for the reviewer
>
> 1. **Base image.** The sandbox was Ubuntu 24.04.5, not Debian/Kali, so the local `grep` block is labelled as observed there only. *Recommendation:* rerun it in a pinned Kali container before release.
> 2. **Search-engine output.** The observed result list came from the assistant's `web_search` tool, not Google or DuckDuckGo, and I could not fetch the live GitHub or LinkedIn pages. *Recommendation:* keep the Unverified labels and have learners log their own engine and time.
> 3. **The challenge's email step.** The retired challenge ends with a phishing-style email. *Recommendation:* keep it out of the unit, as written; the unit stops at a corroborated answer.

## Web archives and what a capture can and cannot show

## Web archives and what a capture can and cannot show

### Advance Organizer

**Where you are.** This is Chapter 2 (Search Craft and Archives), unit 8. In ch02.it01 you wrote search operators (quoted phrases, `site:`, `filetype:`, `intitle:`) straight from the artifact in front of you, and treated each query as a hypothesis test. In ch00.it02 you learned the ledger: one row per claim (claim, source URL, retrieval time, capture artifact) plus a status label (Confirmed / Inference / Speculation / Unverified).

**The problem.** A search engine shows the web as it is today. Many questions are about an earlier time: was this page up before the contract was signed, did the agency post that notice before the deadline? A **web archive** answers by running a **crawler** (a program that fetches pages automatically) and storing what each server sent back. Each stored copy is a **capture**, also called a snapshot. Captures look like photographs of the past, so people over-read them.

**Three ideas this unit adds:**

1. The *capture timestamp* is not the *publication date*.
2. Archives have *gaps and exclusions*. Absence from an archive proves little.
3. A capture shows that something *existed at a URL at a time*. It does not show who wrote it.

**Timebox (novice).** 20 minutes for one full pass: 5 to retrieve, 5 to decode and log, 10 to find a second collector.  
**Stop and re-triage if** the retrieval step has failed twice or passed 5 minutes (read stderr and the HTTP status first), or the second collector has produced nothing at 10 minutes. In the second case, log the claim at its current status and move on.

> [!question] Entry Prediction  
> A blog post shows the line "Posted: 12 May 2014". A web-archive capture of that page carries the stamp `20140603101500`. Which of these can you state without further evidence?  
> (a) The post was published on 3 June 2014.  
> (b) The page existed at that URL no later than 3 June 2014.  
> (c) The blog's owner wrote the post.  
> (d) Nothing about the post was edited between 12 May and 3 June.  
> Commit to your answer before opening the check.

> [!check]- Answer & Why  
> Only (b), and even that is limited to what the crawler received at that moment. The stamp records when the crawler fetched the page, not when anyone wrote it, so (a) fails. A capture is a record of what a server returned, not of who controlled the server or typed the text, so (c) fails. One capture is one moment, so (d) fails: edits before or after it are invisible. The "Posted" line is a date typed by whoever controls the page, so it needs its own corroboration.

### Concrete-to-Abstract Model

#### Concrete: one real capture row

The Internet Archive publishes a documented example query against its own capture index. The CDX index is a table with one row per capture. The documented columns are `urlkey, timestamp, original, mimetype, statuscode, digest, length`. The README lists exactly those seven public fields and shows a first row for archive.org stamped 19970126045828. [github](https://github.com/internetarchive/wayback/blob/ARI-4010/wayback-cdx-server/README.md)

**Environment:** `debian:12` (bookworm) container, network on, `curl` 7.88.1 as packaged by Debian 12 (confirm with `curl --version`).

```bash
apt-get update && apt-get install -y curl ca-certificates
curl --version | head -1
curl -sL 'http://web.archive.org/cdx/search/cdx?url=archive.org&output=json&limit=3' -o cdx.json
sha256sum cdx.json
cat cdx.json
```

**Observed output.** I did not run this in the authoring environment, which had no network access. The row below is the one the Internet Archive's own README publishes for this exact query; I am not reproducing rows 2 and 3 because I have no verified copy of them. **Your run is the observation.** Paste your own output and hash into the ledger, and if your first row differs, that difference is a finding to log.

```json
["org,archive)/", "19970126045828", "http://www.archive.org:80/", "text/html", "200", "Q4YULN754FHV2U6Q5JUT6Q2P57WEWNNY", "1415"]
```

| Field | Value | Reads as |
| --- | --- | --- |
| `timestamp` | `19970126045828` | `YYYYMMDDhhmmss` in UTC: 1997-01-26 04:58:28 UTC, which is 12:58:28 in Manila (UTC+8). This is when the crawler fetched, not when the page was written. |
| `original` | `http://www.archive.org:80/` | The exact URL fetched, including the default port. |
| `statuscode` | `200` | The server answered "OK" (HTTP status codes, CTF 00). |
| `digest` | `Q4YULN…` | A content fingerprint. It helps spot identical copies, not prove authenticity. |
| `length` | `1415` | Size of the stored record. |

#### Abstract: three clocks and the invariant

Every archived page involves several moments, and a capture records only one of them.

```mermaid
flowchart LR
  A["Author writes page<br/>time P (unknown)"] --> S["Server serves URL"]
  S -->|"crawler GET at time C"| W["Archive stores HTML<br/>CDX timestamp = C"]
  S -->|"crawler GET at later time C2"| W2["Archive stores image or CSS<br/>own timestamp = C2"]
  W --> R["You replay at time R (today)"]
  W2 --> R
  R --> OK["Supported: URL returned this content to a crawler by C"]
  R --> NO["Not supported: written at P / written by whom / all parts seen together"]
```

**Invariant:** *A capture is evidence that a server returned some bytes for a URL to a crawler at time C. P, the author, and the page as one visitor saw it all need other evidence.*

#### The same trap in a Philippine record

Take a procurement notice on a local government's transparency page. Three clocks apply: the award date written in the document, the date the portal says it was posted, and the crawler's capture time C. They can differ by weeks, and the capture stamp is in UTC. A post made at 07:00 Manila time on 10 March carries a UTC time of 23:00 on 9 March, so the calendar date can flip. Convert before you compare.

### Worked -> Faded Practice + Misconception Repair

#### Worked example: three claims from one row

**Decision first.** The artifact is a URL plus a "when" question, so I query the CDX index (a table of every capture, with status codes) before opening any calendar view.

| Route | Verdict | Why |
| --- | --- | --- |
| Browse the archive's calendar UI | Rejected as first step | It shows one nearest capture and hides status codes and gaps. It is useful later, for viewing. |
| **CDX query** | **Chosen** | It lists every capture with timestamp and status, so gaps become visible. It is passive: you read an existing index. |
| "Save Page Now" | Rejected | It makes the archive fetch the target now. That proves only the present, and it is active collection against the target. |

**Ledger rows from the single row above.** I label each claim separately:

| Claim | Source | Retrieval time | Capture artifact | Status |
| --- | --- | --- | --- | --- |
| The archive's index records a 200 capture of `http://www.archive.org:80/` at 1997-01-26 04:58:28 UTC | CDX query URL above | your UTC time | `cdx.json` + its SHA-256 + transcript | Confirmed (it is a record we observed) |
| The page was being served by that date | same | same | same | Inference (one collector; the archive is vouching for itself) |
| The page was first published or authored on that date | none | n/a | n/a | Unverified (nothing supports it) |

**Failed path (the wrong hypothesis):** "The earliest capture is the publication date." The timestamp is C, the crawler's visit. The page may have existed before the first visit, and the first visit may never have been indexed. To prove a gap you need a second collector, and independence means a *different* collector, because one archive corroborating itself is one source. Search with a quoted phrase copied from the capture, narrowed with `site:`, then run it on two engines and note where they disagree. A second archive, such as archive.today, is an independent crawl.

**Overturn condition for the Inference:** a capture or document showing the URL returned different content, a 404, or a redirect at that time.

#### Faded step 1

> [!question] Faded step: write the query  
> Using the README's documented parameters (`from=`, `to=` are inclusive and take 1 to 14 digits; `filter=` selects on a field; `!` negates), write the query URL that returns at most 5 captures of `archive.org` from calendar year 1997 whose status code is 200. Then say what a row with status `404` would and would not tell you.

> [!check]- Answer & Why  
> `http://web.archive.org/cdx/search/cdx?url=archive.org&output=json&from=1997&to=1997&filter=statuscode:200&limit=5`. The README documents `from`/`to` as inclusive 1 to 14 digit stamps, so `1997` spans the whole year, and `filter=!statuscode:200` is its documented negated form, so the positive form follows. I could not retrieve its output here; log whatever you get. A `404` row shows the server told the crawler "not found" at that moment. That is evidence the page was absent at that URL then, not evidence it was deleted deliberately or who removed it. It also says nothing about other URLs the same content might have lived at.

#### Faded step 2: gaps, with data

> [!question] Faded step: how complete is the archive?  
> A teammate says "if it isn't in the Wayback Machine, it was never online." Give the factual rebuttal, and name two causes of gaps that no query can detect.

> [!check]- Answer & Why  
> A 2011 study reported that between 35% and 90% of sampled URIs had at least one archived copy, depending on how they were sampled. So the answer to "is everything archived?" depends on the sample, and none of the samples reaches 100%. Two undetectable causes: the crawler never visited, or content sat behind a login or generated by scripts the crawler did not run. Owner-requested exclusion is a third cause, and its current rules should be checked at the archive rather than assumed. In all of these the index simply has no row, so absence is a gap, not a negative finding. [springerprofessional](https://www.springerprofessional.de/doi/pdf/10.1145/1998076.1998100)

#### Misconception repair

**"An archived page proves the subject wrote it."** The capture shows what a URL returned at C. It does not show who controlled the URL. Comment sections, guest posts, shared hosting and defaced sites all produce captures of text the named person never typed, and the same URL can serve different owners at different times. The capture is a clue to follow, never a byline.

**"The Wayback Machine contains everything that was ever online."** Refuted by the coverage range above.

**"If it replays, I saw what a visitor saw."** A replayed page is assembled from many captures. A study of 82,425 composite pages found only 38.7% were temporally coherent, and only 17.9% (about one in five) were both coherent and fully recomposable. Later work on archived Twitter pages found that mixing captures can replay pages that never existed on the live web. Check: in the browser's developer tools (Network tab), read the 14-digit stamps in the embedded image and style-sheet URLs. If they differ from the page's stamp, the screen is a composite and the only dependable timestamp is the HTML capture's own row. Also note that hashing a replayed page is not proof it is unaltered, as a 2023 PLOS ONE paper argues about hashes and archived-web fixity. [blogspot](https://ws-dl.blogspot.com/2015/12/2015-12-08-evaluating-temporal.html)[arxiv](https://ar5iv.arxiv.org/html/2108.12092)

#### Source questions in the Philippines, and the privacy boundary

Start from the question; the site only supplies the answer.

| Question | Where to look | What an archive adds | What it cannot show |
| --- | --- | --- | --- |
| Was a notice of award posted before date D? | PhilGEPS (national procurement portal) and the LGU's own transparency page | A dated capture of the LGU page | Who wrote it; edits between captures |
| Who filed for office Y in a given election? | COMELEC publications | Earlier versions of candidate lists | Whether a list was final |
| Did a business or corporation exist on date D? | DTI business-name registry (sole proprietors); SEC public company search (corporations; confirm the current lookup name) | An older view of a changed record | Ownership beyond what the record states |
| What did a law or bill say? | Official Gazette; Congress sites | The text as published at C | Later amendments |

These records need the reading-level accounting and political-science literacy from earlier units. Access rules to officials' asset declarations (SALNs) have shifted over time, so check current rules before relying on a path [Unverified in this session].

**Data Privacy Act boundary (RA 10173; regulator: National Privacy Commission).** Public availability does not make personal information free to process for any purpose. Once you save a capture of a private individual's page into a ledger, that is processing of personal information, and the lawful, proportionate, purpose-bound test applies. Sensitive personal information (health, government IDs and similar) carries a higher bar. At reading level, the Act's Section 4 excludes information about government officials that relates to their position or functions; it does not cover their private lives. This is not legal advice, so read the statute text. **For CTF work the boundary is simpler: retired challenges, fictional personas, or people who have consented. No real private individuals.**

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In two or three sentences, explain why a capture timestamp can only ever be an upper bound on when a page existed, and why a second *independent collector* raises confidence about existence but still not about authorship.

> [!check]- Answer & Why  
> The timestamp is the moment the crawler fetched the page, and a page can exist before any crawler visits, so the stamp says "existed by C", never "created at C". A second independent collector reduces the chance that one archive's error or gap misled you, because two unrelated crawls had to see the same thing. But both crawls only record what the server returned, so neither says who typed it. Authorship needs evidence from outside the capture, and the status stays Inference until then.

> [!question] Novel application (constructed scenario; no real artifact)  
> Fictional, consenting persona "Lando Reyes" runs a blog. Archive A captured a post on 2019-03-02 (UTC). Archive B, an independent collector, captured the same URL on 2019-03-09 (UTC). The post displays "Posted: 2018-11-20" and no byline. A teammate wants to log "Lando wrote this on 20 Nov 2018." Write the ledger statuses for (1) the post existed by 2 March, (2) it existed by 9 March, (3) it was posted on 20 Nov 2018, (4) Lando authored it. Then state your confidence and what would overturn it.

> [!check]- Answer & Why  
> (2) Confirmed: two independent collectors both saw it by 9 March, so that is the earliest date both support. (1) Inference: only Archive A supports it. (3) Unverified: the date is typed on the page by whoever controls it, and no independent source supports it. (4) Speculation or Unverified: the capture says nothing about who controlled the blog, and the teammate's claim stacks a date and an author on a single clue. Overall confidence: high for "existed by 9 March", low for the rest. Overturn conditions: an earlier capture showing different or absent text, a 404 in the supposed window, evidence of guest or shared authorship, or a conflicting capture of the same URL from a third source. Also convert time zones before comparing any local-time date against these UTC stamps.

### Retention Anchors

- **Core primitives:** capture; capture timestamp C (UTC, 14 digits); CDX row (`timestamp`, `original`, `statuscode`, `digest`); independent collector; ledger row with a separate status per derived claim.
- **Causal edges:** the crawler's fetch time sets C, so C bounds existence from above and never fixes P. Replay assembles many captures, so a screen can show a page no visitor saw. Archive-only corroboration is one source, because one collector is vouching for itself. Absence of a row comes from gaps and exclusions, so it is not a negative finding.
- **Boundary conditions:** querying the index is passive; Save Page Now is active. Timestamps are UTC, so convert before comparing with Manila dates. The privacy boundary is the DPA's lawful, proportionate, purpose-bound test, and in CTF work only fictional or consenting personas.
- **Stop-and-re-triage reminder:** 5 minutes to retrieve, 10 to find the second collector, then log what you have and move on.
- **Next unit:** a different kind of timestamp, stored inside files, and the same discipline for it.

## Chapter 2 Synthesis: Search Craft and Archives

This chapter gave you two ways of getting evidence: searching for it and retrieving archived captures of it. Both end the same way, in a ledger row. Search results and captures are only leads until the row records what they do and do not support.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Artifact with an exact string"] --> B["Name the two hypotheses the query separates"]
    B --> C["Quoted string plus site: for the suspected platform"]
    C --> T["Test the operator on a known page first"]
    T --> D{"What came back?"}
    D -->|"Similar name only"| E["Candidate, not the target. Find a second attribute"]
    D -->|"Zero results"| F["Change one thing. After three changes, re-triage"]
    D -->|"Two engines disagree"| G["Record both lists. Do not pick one"]
    E --> H["Live page found, or a page that has gone"]
    F --> H
    G --> H
    H --> I["Query the CDX index (passive)"]
    I --> J["CDX row: timestamp C, original, statuscode, digest"]
    J --> K["C is the crawler fetch time, in UTC"]
    K --> L["C bounds existence from above. It never fixes publication time P"]
    J --> M["Replay stitches many captures into one screen"]
    J --> N["No row means gaps or exclusions, not a negative finding"]
    L --> O["Need an independent collector. Archive-only is one source"]
    M --> O
    N --> O
    H --> P["Two agreeing pages by one author"]
    P --> Q["Proves the accounts belong together, not that the content is true"]
    O --> R["Ledger row: claim, URL, retrieval time, capture, status per derived claim"]
    Q --> R
    R --> S["Stop-and-re-triage timers: 5 min to retrieve, 10 min for a second collector"]
```

Two things to notice in the map. First, every branch of the search half ends at the ledger, so a search result never goes straight into a conclusion. Second, the archive half adds one more rule: a capture timestamp answers "no later than when?", and a ledger row has to say that.

### Side-by-Side Discrimination Table

| Pair | Use A when | Use B when | Failure mode of confusing them |
| --- | --- | --- | --- |
| **Quoted exact string** vs **unquoted bag of words** | The artifact gives you a literal string (a handle, a filename, a phrase). Quote it. | You are exploring and have no literal string. Treat it as a weak, exploratory query. | An unquoted default returns pages that mention the words separately, so you read noise as signal. |
| **`site:` scoped query** vs **unscoped query** | You suspect a specific platform. Add `site:` to cut the result space. | You do not yet know where the string lives. | Scoping to the wrong platform returns zero results, and you read that as "does not exist". |
| **Name match** vs **attribute match** | A second attribute (location, image, linked handle) agrees with the artifact. | Only the name agrees. Log it as a candidate. | You log a similar-name result as the target. |
| **Rank** vs **reliability** | You want to know which result the engine surfaced first. | You want to know which result is trustworthy. Check the page itself and a second source. | You trust the top result because it is top. |
| **Zero results** vs **does not exist** | A query returned nothing. Change one thing, and re-triage after three changes. | You have tested the operator, tried other engines, and found a second collector with the same gap. | "No results" becomes a negative finding. |
| **Capture time C** vs **publication time P** | You need the latest moment the page could have existed. | You need when it was first published. C cannot tell you. | You write "posted on" a date that is only a crawl date. |
| **Archive-only** vs **independent collector** | You have one archive's capture. Log it as a single source. | A second collector that does not depend on the first agrees. | One collector vouching for itself gets logged as corroborated. |
| **Querying the CDX index (passive)** vs **Save Page Now (active)** | You are looking at what already exists. | You deliberately create a new capture. It is an action, so it needs your scope and permission. | You trigger a capture without meaning to and change the evidence trail. |
| **Same-author agreement** vs **content truth** | Two pages by one author agree. This links the accounts to each other. | You need the content to be true. Find a source the author does not control. | Agreement between one person's pages gets read as verification of what they say. |

### Interleaved Practice Set

> [!question] Problem 1: The similar name  
> A fictional persona's screenshot shows the handle `mira_tan_demo`. You run an unquoted search for `mira tan demo` and the top result is a profile called "Mira Tan" on a professional networking site, in a city that appears nowhere in your artifact. A teammate says, "Top result, matching name. Log it as the target."
>
> What do you do before logging anything, and what would your next query look like?
>
> > [!check]- Answer & Why  
> > Do not log it as the target. Two traps are in play: reading rank as reliability, and logging a similar name as the target. Treat the profile as a candidate and look for a second attribute, such as a matching avatar, a linked handle, or the same location, before upgrading it.
> >
> > The next query should be quoted and scoped: `"mira_tan_demo" site:` plus the platform you suspect. It should name the two hypotheses it separates, for example "the handle exists on this platform" versus "it does not". Test the operator on a page you know contains a string before trusting an empty result.

> [!question] Problem 2: The tidy timestamp  
> A CDX row reads `20240315221530 | https://example.test/blog/hello | 200 | <digest>`. A learner writes in the ledger: "Posted 15 March 2024." Another learner says the page "did not exist before this" because the archive has no earlier rows.
>
> (a) Convert the timestamp to a Manila date and time. (b) What is wrong with each learner's claim?
>
> > [!check]- Answer & Why  
> > (a) The timestamp is UTC: 2024-03-15 22:15:30. Manila is UTC+8, so it reads **16 March 2024, 06:15:30** in Manila. Convert before comparing with any local date.
> >
> > (b) The first claim confuses C with P. The crawler's fetch time sets C, and C only bounds existence from above, so the page existed no later than that moment. Publication could be much earlier. The second claim reads absence of rows as a negative finding. Missing rows come from crawl gaps and exclusions, so the lack of an earlier row proves nothing about the page's history. Log the claims separately: "existed by 2024-03-15 22:15:30 UTC" is supported by one collector, and "did not exist earlier" has no support.

> [!question] Problem 3: Two engines, one author  
> You search the same quoted string in two engines. Engine A returns a personal blog and a code-hosting repo. Engine B returns the same repo and a forum post. A teammate wants to keep only Engine A's list because "it found the blog." Later you find that the blog and the repo are both run by the same author, and they describe the same project in the same way. The teammate says the project details are now "confirmed by two sources."
>
> What do you record, and is the teammate right?
>
> > [!check]- Answer & Why  
> > Record **both** lists. When two engines disagree, you do not pick the one you prefer, and the forum post found only by Engine B is a lead you would lose by discarding it.
> >
> > The teammate is wrong. Two agreeing pages by one author prove that the accounts belong together, not that the content is true. That is one source seen twice. To corroborate the project details you need a source the author does not control, such as the forum post if its author is someone else. Log the account link and the project details as separate claims with separate statuses.

> [!question] Problem 4: The silent query  
> You run a quoted, `site:`-scoped query for a handle and get zero results. You change the platform name in `site:`, still zero. You swap the handle for a variant spelling, still zero. You switch engines, still zero. Four minutes in, you are tempted to press Save Page Now on a profile URL you guessed, "just to see".
>
> What is the right move, and what is the risk in the tempting one?
>
> > [!check]- Answer & Why  
> > You have already made three changes, so **re-triage**: stop and reconsider the plan. You have not yet shown that the operator works, so test it on a known page that contains a known string. If it fails there, your zero results were a tool problem. If it works, your hypothesis about the handle may be wrong. Log the null honestly as "not found with these queries on this engine at this time", not as "does not exist".
> >
> > Save Page Now is active: it creates a new capture and acts on a guessed URL. Querying the index is passive. In CTF work, stay within fictional or consenting personas, and under the DPA's lawful, proportionate, purpose-bound test an unneeded capture is not justified. Querying the CDX index for the URL is the passive step to take first.

### Novel Transfer Challenge

> [!question] The edited announcement  
> You are working on a practice case about a fictional community group, the "Harbour Lane Cycling Club". A fictional organiser has posted that the club's founder, "R. Dela Cruz" (a fictional name), was erased from the group's old forum announcement "after 2 June 2024, to hide his role". You have not used this forum before. You query the CDX index for the announcement's URL and get three rows:
>
| timestamp | original | statuscode | digest |
| --- | --- | --- | --- |
| 20240528031200 | `https://forum.example/t/412` | 200 | `AAAA…` |
| 20240602142500 | `https://forum.example/t/412` | 200 | `BBBB…` |
| 20240610090000 | `https://forum.example/t/412` | 404 | `CCCC…` |
>
> On the replay of the second capture, the founder's name is missing from the post, but the page's images and styling look like the first capture's.
>
> Split the organiser's post into the separate claims a ledger would hold, give each a status with its reason, and say what you would do next within the time limits.
>
> > [!check]- Answer & Why  
> > **Claim 1: the page's content differed between 28 May and 2 June.** The two 200 rows have different digests, which says some bytes changed. It does not say what changed, because a digest also changes when a sidebar or a date widget changes. Compare the captured text of the two captures directly. Status: supported as "different", **single-source** (one collector), and not yet supported as "the name was removed".
> >
> > **Claim 2: the name was removed, and when.** Compare the text itself, not the replay. Replay assembles many captures, so the images and styling you see may come from other times, and the screen may show a page no visitor saw. If the text comparison shows the name gone in the second capture, the change happened **no later than** `20240602142500` UTC, which is 2 June, 22:25 in Manila. C bounds from above, so this does not show the edit happened "after 2 June". The first capture is the earlier bound: the name was there, in that capture, at `20240528031200` UTC (11:12 Manila, 28 May). The edit lies somewhere between the two captures. Status: single-source until a second collector agrees.
> >
> > **Claim 3: the page was deleted.** The 404 at `20240610090000` UTC shows that the crawler got a 404 at that fetch. It does not prove deletion: the page could have moved, been blocked, or been temporarily unavailable. Status: **not supported** as "deleted". Absence of later 200 rows would not support it either, because it comes from gaps and exclusions.
> >
> > **Claim 4: the removal was "to hide his role".** Nothing in a capture can show motive. Status: **not established**. Also, the organiser's post and the forum thread are separate sources. If they are both by the same person, their agreement proves only that the accounts belong together.
> >
> > **Next steps.** Spend about 5 minutes retrieving and comparing the two captures' text. Then spend up to 10 minutes finding an independent collector: a second archive, a cached copy, or a quote of the thread elsewhere. Search for it with a quoted exact string and `site:`, after testing the operator on a known page. Log whatever you have at that point and move on. Do not use Save Page Now, since querying the index is passive and sufficient here, and keep the work to fictional or consenting personas.


# Images, Metadata, and Geolocation

## File metadata with exiftool, and when it lies

## File metadata with exiftool, and when it lies

### Advance Organizer

**Goal.** Run `exiftool` on an image, read what it says, and say what the metadata *claims* versus what you can *confirm*. Predict which fields survive a re-upload, and name one independent observation that catches a wrong answer.

**Prerequisites (one-line refreshers).**

- *ch00.it03:* you work in a disposable Debian/Kali container with pinned tool versions, so every command is reproducible and nothing touches the target.
- *ch01.it02:* you hold at least two competing hypotheses and write down the evidence that would overturn your favorite.

**Use this procedure when** the question involves an image file and asks *when*, *with what device*, or *where* it was taken.

**Timebox for a novice:** 20 minutes per image. **Stop and re-triage if:**

- 10 minutes pass and you have no ledger row for the file, or
- `exiftool` prints almost nothing. Empty output is a finding, not a puzzle to burn an hour on. Switch to the provenance question: where did this copy come from?

**Scope and law.** Use only retired CTF images and fictional or consenting personas. Camera coordinates can be the location of a person's home, and the owner or serial-number fields can identify a person. These are personal information under RA 10173 (the Data Privacy Act). If a retired challenge file exposes a real private person's details, stop pursuing them and redact the value in your ledger.

> [!question] Entry Prediction  
> You download a photo from a news site and run `exiftool` on it. It prints no GPS, no camera model, and no capture time. A teammate says: "Someone scrubbed this, so the location must be sensitive. Dig harder." Is that a safe conclusion?

> [!check]- Answer & Why  
> No. Missing metadata is the *default outcome* of most publishing pipelines, not evidence of a cover-up. Many sites and platforms re-encode images and drop EXIF to save bytes and protect users. The section below shows this with observed output. Absence tells you almost nothing about intent. Presence is also only a claim, as the edited-copy example shows.

---

### Conceptual Why + Worked Example

#### Three ideas, in plain words

**EXIF** (Exchangeable Image File Format) is a block of labelled fields stored *inside* the image file, next to the pixels. A camera or phone writes it when you press the shutter. A field is a name-and-value pair, like `Make: LabCam`.

| Field group | What it claims | Read it as |
| --- | --- | --- |
| **Capture time**: `DateTimeOriginal` | The camera clock's reading at the shutter press | "The device's clock said this." It carries no time zone here (zone handling is a later unit). |
| `CreateDate` / `ModifyDate` | When the image was digitized / when software last wrote the file | A `ModifyDate` that differs from capture time is normal for any edited photo. It is a flag, not proof of tampering. |
| **Device**: `Make`, `Model`, `Software`, serial numbers | What produced or last wrote the file | `Software` naming an editor or script means something other than the camera touched the file. |
| **GPS**: latitude, longitude (degrees, minutes, seconds) | Where the device *thought* it was | A position fix. It can be stale, or absent, or edited. |

**Platform metadata stripping** means a site deliberately deletes these fields when you upload. The fields were never part of what makes the picture. They are a separate block, so a pipeline can drop them without changing what you see.

**Metadata is self-asserted and editable.** It is text written by the camera and rewritable by anyone with a free tool. That makes it a *claim*, the same weight as a persona's own bio. Under your ledger labels it starts at **Unverified** until something independent supports it.

#### How the fields travel

```mermaid
flowchart LR
  A["Device writes file<br/>EXIF: time, device, GPS"] --> B{"What happens<br/>between the photographer<br/>and you?"}
  B -->|"pipeline drops EXIF<br/>(observed: Pillow save without exif, convert -strip)"| C["Copy with no EXIF"]
  B -->|"pipeline keeps EXIF<br/>(observed: convert -resize)"| D["Copy with EXIF intact"]
  B -->|"someone rewrites tags"| E["Copy whose EXIF says<br/>what the editor chose"]
  C --> F["Absence = default outcome,<br/>not evidence of hiding"]
  D --> G["Presence = a claim,<br/>not proof"]
  E --> G
```

#### Worked example (lab artifact)

> **Honest label on the artifact.** I could not run `exiftool` or fetch archived challenge files in my authoring environment (no network, tool not installed). So the observed values below come from a **synthetic lab image I generated**, read back with Python/Pillow and ImageMagick. These are the only tools I ran. The `exiftool` commands are correct usage but are **not executed by me**. Record your own output. In the Exit Check you repeat the drill on one retired-challenge image, which is what makes this unit count.

**Step 1. Collect safely (decision: work on a copy, hash first).** Environment: `debian:12` or `kali-rolling`, package `libimage-exiftool-perl`. Run `exiftool -ver` and write the version in your ledger.

```bash
apt-get update && apt-get install -y libimage-exiftool-perl
cp case.jpg work.jpg
sha256sum case.jpg work.jpg | tee hashes.txt
exiftool -a -G1 -s work.jpg | tee work.exif.txt
```

*Why each flag:* `-a` shows duplicate tags, `-G1` prints which group each field came from, `-s` prints short tag names you can paste into a ledger. Reading does not modify the file, but copy anyway because write commands do.

*Alternatives rejected:*

- `strings`: finds text but not field structure.
- `file`: names the type only.
- `identify -verbose` (ImageMagick): partial coverage.
- Online EXIF viewers: they require uploading the image to a third party, which breaks your non-contacting setup and can leak the file.

**Step 2. Build the lab sample and read it back (observed).** Environment of observation: Ubuntu 24.04, Python 3, Pillow 13.0.0.

```python
from PIL import Image, ExifTags
img = Image.new("RGB",(320,240),(90,140,200))
ex = Image.Exif()
ex[0x010F]="LabCam"; ex[0x0110]="Model-1"; ex[0x0131]="lab-script"
ex[0x0132]="2020:01:01 10:00:00"
sub = ex.get_ifd(0x8769); sub[0x9003]="2020:01:01 10:00:00"; ex[0x8769]=sub
gps = ex.get_ifd(0x8825)
gps[1]="N"; gps[2]=(14.0,35.0,0.0); gps[3]="E"; gps[4]=(120.0,58.0,0.0)
ex[0x8825]=gps
img.save("original.jpg", exif=ex)
```

If you prefer to stay inside the container with `exiftool` only, this is the equivalent (not run by me):

```bash
exiftool -Make=LabCam -Model=Model-1 -DateTimeOriginal="2020:01:01 10:00:00" \
  -GPSLatitudeRef=N -GPSLatitude=14.5833 -GPSLongitudeRef=E -GPSLongitude=120.9667 blank.jpg
```

**Observed read-back of `original.jpg`:**

```
Make: LabCam | Model: Model-1 | Software: lab-script
DateTime: 2020:01:01 10:00:00 | DateTimeOriginal: 2020:01:01 10:00:00
GPSLatitude: (14.0, 35.0, 0.0) N | GPSLongitude: (120.0, 58.0, 0.0) E
```

The GPS values are degrees, minutes, seconds. Convert: $14 + \tfrac{35}{60} + \tfrac{0}{3600} \approx 14.5833$ and $120 + \tfrac{58}{60} \approx 120.9667$. That is a point in the Metro Manila area. This is a **claim** about a synthetic image, not a place anyone stood.

**Step 3. Simulate three pipelines (observed).**

| Copy | How it was made | Fields remaining |
| --- | --- | --- |
| `reuploaded.jpg` | Re-saved with Pillow, no `exif=` argument | **None.** Read-back was an empty dictionary. |
| `resized_keep.jpg` | `convert original.jpg -resize 50%`  (ImageMagick 6.9.12-98) | **Kept.** Make, Model, Software, GPS and capture time all present, at 160×120. |
| `resized_strip.jpg` | `convert original.jpg -resize 50% -strip` | **None.** No EXIF fields, no GPS, no capture time. |

All three files have different SHA-256 hashes from the original, so a hash match only proves a byte-identical copy. A re-encoded copy will never match.

**What this teaches:** re-encoding or resizing does *not* automatically remove EXIF. Whether the fields survive depends on whether the pipeline *explicitly drops* them. That is a policy choice by whoever runs the pipeline, so you cannot predict it from "it was resized". You test it on the copy you actually have.

---

#### The failed path: a wrong hypothesis, killed

I then edited the lab image's tags (capture time to `2015:06:30 23:59:59`, GPS to $48 + \tfrac{51}{60} + \tfrac{30}{3600} \approx 48.8583$, $2 + \tfrac{17}{60} + \tfrac{40}{3600} \approx 2.2944$). **Observed read-back of `edited.jpg`:**

```
DateTime: 2020:01:01 10:00:00        DateTimeOriginal: 2015:06:30 23:59:59
Software: lab-script   Make: LabCam   GPS: 48°51'30" N, 2°17'40" E
```

|  | Hypothesis | Evidence for | Evidence against |
| --- | --- | --- | --- |
| **H1** (wrong) | "This image was taken on 2015-06-30 at those coordinates." | The fields say so. | `DateTime` still reads 2020 and `Software` names a script, so something other than a camera wrote this file after capture. |
| **H2** | "The fields were edited." | The two timestamps disagree, and `Software` is not camera firmware. | A careful forger fixes all fields together, so H2 is not proven by this alone. |

**Misconception corrected:** EXIF is not ground truth. Note the limit of the internal check: a competent editor leaves no disagreement, so *internal consistency does not confirm a claim*. You need something outside the file.

**Independent observation that catches it:** a third-party, *dated* copy of the **same file** that existed before the claimed capture time. If a snapshot or page captured earlier than the EXIF time contains an image with the same hash, the EXIF time is wrong. Remember from earlier units that a snapshot proves existence *at that capture time*, not authorship. For coordinates, the equivalent check is the persona's or challenge's own stated location, which must agree with the GPS or the GPS drops to **Unverified**. Checks that use what the picture itself shows come in later units.

**Wrong-by-accident cases (no forger needed):** a camera clock that was never set can write a default date, and a phone can report a stale or cached position. Both are honest errors with the same effect on your answer.

---

### Faded Example

Use the **observed `edited.jpg` read-back above** and write the ledger for the capture-time claim. Fill the blanks.

| Step | Your move |
| --- | --- |
| 1. Claim | Capture time is 2015-06-30 23:59:59 |
| 2. Source & capture artifact | `work.exif.txt` and `hashes.txt`, plus retrieval time |
| 3. Status label | `____` |
| 4. Competing hypothesis | `____` |
| 5. Overturn condition | `____` |
| 6. What I will not claim | `____` |

> [!question]  
> Fill rows 3 to 6, with one sentence each.

> [!check]- Answer & Why  
> 3. **Unverified.** One self-asserted source, with no corroboration yet.  
> 4. The fields were rewritten after capture. Support: `ModifyDate`/`DateTime` is later than the claimed capture time, and `Software` names a script rather than camera firmware.  
> 5. A dated third-party copy with the **same hash** from *before* 2015-06-30 would overturn the time claim. A second independent source placing the persona elsewhere would overturn the GPS claim.  
> 6. That the *photographer* was at those coordinates, or that the image was *authored* then. Metadata at best supports "this file says so", and the status stays **Unverified** until the independent observation exists.
>
> The point of the exercise is the pairing: every claim row gets a rival and an overturn condition (ch01.it02), and the label only moves when independent evidence arrives (ch00.it02).

---

### Boundary Conditions & Failure Modes

| Situation | What goes wrong | Do instead |
| --- | --- | --- |
| Empty `exiftool` output | You infer "scrubbed" or "hidden." | Record "no EXIF present in this copy" as a **Confirmed** fact about the copy, then ask where the copy came from. |
| Multiple copies of one image | The copy you hold may be the stripped one, not the original. | Hash every copy and log which one you read. |
| Timestamps agree, GPS present | Looks airtight, so you stop. | Agreement within one file is still **one** source. |
| Self-hosted vs platform-hosted | Wrong expectation of survival. | **PH angle:** agency press pages and regional news sites that host their own images may keep fields, while images re-encoded through social media pages usually do not. **[Unverified]** for any specific site. Test each copy you hold. |
| Embedded thumbnail | A cropped image can carry a thumbnail of the *uncropped* original. | Check `exiftool -a -G1 -ThumbnailImage`. If present, extract and treat as a lead, **Unverified**. |
| Real private person's data surfaces | Collection exceeds your purpose. | Redact it in the ledger, stop that line of work, and note it. RA 10173 expects processing to be lawful, proportionate, and tied to a stated purpose. |

A well-known public example of metadata surviving a self-hosted publish is the 2012 Vice photo of John McAfee, widely reported to have carried GPS coordinates in its EXIF. I haven't re-verified it here; treat it as background, not as an artifact to cite.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Unassisted problem (15 min).** In a clean Debian/Kali container with `libimage-exiftool-perl` installed, take one *retired* CTF image you are permitted to use (or your own consenting photo). Make two copies: one resized with `convert ... -resize 50%` and one with `-strip` added. **First write your prediction** for which of capture time, device, and GPS survive in each. Then run `exiftool -a -G1 -s` on all three. Write one ledger row for the capture-time claim, with a status label, a rival hypothesis, and an overturn condition.
>
> **Transfer.** A challenge gives you a single image whose EXIF GPS says one city, while the challenge text says the photographer lives in another. `DateTime` and `DateTimeOriginal` agree and `Software` is a camera firmware string. Which do you trust, what status does each claim get, and what is your next step?

> [!check]- Answer & Why  
> **Unassisted problem.** Expected outcome by observed behaviour: the plain resize keeps the fields and `-strip` removes them. Because it depends on the tool's defaults, check against your own output and update your prediction if it surprises you. Your ledger row should read: claim, source `work.exif.txt`, retrieval time, hash, **Unverified**, rival "tags edited after capture," overturn condition "a dated, same-hash copy before the claimed time."
>
> **Transfer.** Trust neither automatically. The GPS is **Unverified**, and the challenge text's location is also a self-asserted claim. Two conflicting claims is the case for competing hypotheses: (a) the GPS is real and the text is wrong, (b) the text is right and the GPS was edited or stale. Agreement between `DateTime` and `DateTimeOriginal` and a camera-style `Software` string makes (b) *slightly* less likely but does not exclude a careful edit. The next step is to find a **second independent source** for either location (a dated third-party copy of the same file, or a record outside the file), within your remaining timebox. If none appears in time, state your answer with low confidence and list what would overturn it.

---

### Retention Anchors

**Decision triggers**

- Image in the prompt asks about *when / device / where* → run `exiftool -a -G1 -s` on a **copy**, after hashing.
- Output empty → log "no EXIF in this copy," then ask how this copy arrived.
- Output present → label every field **Unverified** until independently supported.
- Ten minutes with no ledger row → stop and re-triage.

**Invariants**

- Metadata is a self-asserted claim, never ground truth.
- Survival depends on whether a pipeline explicitly drops fields, not on re-encoding alone. Test the copy you have.
- One file is one source, however many fields agree.
- Every claim row carries a rival hypothesis and an overturn condition.

**Common error traps**

- "No metadata means someone hid it." It usually means a default pipeline dropped it.
- "The timestamp is the truth." It is the device's clock reading, or an editor's choice.
- Treating a hash mismatch between copies as tampering. Re-encoding always changes the hash.
- Forgetting RA 10173: coordinates, serial numbers, and owner fields of a private person are personal information, so keep to fictional or consenting subjects.

## Reverse image search and provenance

## Reverse image search and provenance

### Advance Organizer

**Goal.** You are handed an image attached to a claim ("this shows X, taken at Y"). Within a 25-minute box, you will find the earliest dated appearance of the image across at least two engines. You will reject look-alike matches by naming the detail that differs. You will write a status label (Confirmed / Inference / Speculation / Unverified) and the one finding that would overturn it.

**Two refreshers.**

- **ch03.it01:** metadata inside a file (capture time, device, GPS) is self-asserted and editable, and platforms often strip it. It is a lead, never proof.
- **ch00.it01:** an image in which a living person is identifiable is, in general, personal information under RA 10173. Collection must be lawful, proportionate and purpose-bound, and in this course only retired challenges and fictional or consenting personas are in scope.

**Terms you will meet (defined once, used throughout).**

- **Reverse image search:** you give an engine a picture instead of words, and it returns pages containing the same or similar pictures.
- **Perceptual fingerprint:** a short number summarising what an image *looks like*, not its exact bytes. A resized or recompressed copy gets nearly the same number. TinEye describes computing such a fingerprint for your image and comparing it with the fingerprints of every other image in its index. [mozilla](https://addons.mozilla.org/en-US/firefox/addon/8922)
- **Indexed / crawl date:** an engine's crawler found and recorded a page. The crawl date is when the crawler first saw it, not when the image was made.

**When this applies.** Use it whenever an image arrives with a claim about *what event, when, or where*. Skip it when the question is purely about a person's identity (a later topic, and a privacy hazard).

**Timebox (novice).** 25 minutes per image: 10 for engines, 5 for the same-photo check, 5 for dating, 5 for the ledger.

**Stop and re-triage if:** three engines and 10 minutes give no candidate older than the claim. Do not write "original." Crop to the main subject and retry once (5 minutes). Then record **Unverified** and move to the next sub-question.

> [!question] Entry Prediction  
> During Hurricane Sandy (October 2012) you receive a photo of a huge dark storm cloud behind the Statue of Liberty. You upload it to one engine. The top result is a news article about Sandy showing the same picture. Is that the origin of the image? What do you do next?
>
> > [!check]- Answer & Why  
> > No. The top result is the most *visible* copy, and it sits on a page about the very event the claim names, so it only confirms the claim's own story. Snopes traced the viral picture to a digital merge of a Statue of Liberty photo with a separate photo of a Nebraska supercell thunderstorm taken by Mike Hollingshead on 28 May 2004. That composite was shared tens of thousands of times and kept being shared as real. Next step: look for *older* dated copies, not more copies of the popular one. [snopes](https://www.snopes.com/fact-check/the-imperfect-storm/)[fox13now](https://www.fox13now.com/2012/10/29/incredible-photo-of-sandy-behind-statue-of-liberty-its-fake)

### Conceptual Why + Worked Example

**Why the procedure works.** Three facts drive every step:

1. Engines match fingerprints, not captions. They find pictures, but they cannot tell you whether the caption is true.
2. Engines rank by their own relevance rules, so the top result is not the earliest one. TinEye offers a sort called Oldest, but that sort uses the date TinEye first found a copy, not the photographer's publication date, so the oldest indexed result is not necessarily the source. [eagle](https://en.eagle.cool/blog/post/find-image-source)
3. Falsifying is cheap and proving is expensive. **One** dated appearance *before* the claimed event kills "this was taken during the event." Proving "this is the original" needs authorship evidence that a search rarely gives you.

So "earliest appearance" and "most popular appearance" are different things, and neither is the origin. Coverage also differs by engine. One practical guide notes that services index different images, and gave an example where Bing guessed a wrong subject for the same photo and returned look-alike scenery. That is why you use at least two engines. [eagle](https://en.eagle.cool/blog/post/find-image-source)

```mermaid
flowchart TD
  A[Image plus a claim about what, when, where] --> B[Preserve - save file, sha256, screenshot the post]
  B --> C[Run 2 or more engines, sort by Oldest where offered]
  C --> D{Candidate - same photo or look-alike?}
  D -->|look-alike| E[Reject and name the discriminating detail]
  D -->|same photo| F[Classify each date - crawl, upload, in-image stamp]
  F --> G{Dated copy before the claimed event?}
  G -->|yes, two independent copies| H[Confirmed - not new]
  G -->|yes, only one copy| I[Inference - not new]
  G -->|none found| J[Unverified - absence is not originality]
  H --> K[Write the overturn condition in the ledger]
  I --> K
  J --> K
```

#### Worked example: Typhoon Rolly, November 2020 (real, publicly archived fact-check)

**Artifact.** Super Typhoon Rolly (Goni) made landfall on 1 November 2020. Facebook users then posted photos, captioned "prayfor #Bicol," allegedly showing its destruction. VERA Files found that only one of the images actually showed Rolly's aftermath. [verafiles](https://verafiles.org/articles/vera-files-fact-check-photos-typhoons-reming-and-yolanda-aft')

**Sub-question (answerable form):** "Was this photograph taken during Rolly? Give the earliest dated appearance."

**Competing hypotheses.**

- **H1:** new, from Rolly.
- **H2:** older, from another storm.
- **H3:** composite.
- **H4:** a look-alike confusion. Mud-and-debris scenes from different storms resemble each other.

> **Reproducibility note.** Engine result screens change over time, so I do not reproduce them. Everything below about what the engines and archives showed comes from VERA Files' published report, and I opened that report, not the archives. In your ledger those rows stay **Secondary** until you capture the pages yourself.

| Step | Action | Decision and rationale |
| --- | --- | --- |
| 1. Preserve | Save the image, run `sha256sum`, screenshot the post (clean browser profile, no logged-in accounts) | Capture at collection time. The post may be deleted. |
| 2. Search | Run Google Lens, TinEye (sort **Oldest**), Bing, Yandex. Record engine, time, and the oldest dated candidate | Rejected: one engine, because silence from one index proves nothing. Rejected: keyword search on the caption, because the caption is the claim being tested. |
| 3. Triage candidates | For each candidate, ask "same photograph or look-alike?" and name a fixed detail (see lab below) | Reming and Rolly damage look alike, so H4 is live. |
| 4. Classify dates | Label each date as upload, crawl, or in-image stamp | They are different kinds of evidence (ch02.it02, ch03.it01). |

**Photo A (house submerged in mud near Mayon Volcano).**

- VERA found it had been online for at least ten years, hosted by a DILG site and by Bicol Home Page. [verafiles](https://verafiles.org/articles/vera-files-fact-check-photos-typhoons-reming-and-yolanda-aft')
- Metadata from both copies, read with FotoForensics, gave a shot date of 4 December 2006. Bicol Home Page described it as Typhoon Reming's aftermath, and Reming made landfall on 30 November 2006. [verafiles](https://verafiles.org/articles/vera-files-fact-check-photos-typhoons-reming-and-yolanda-aft')
- Two independent publishers, both older than Rolly by roughly a decade, make this **Confirmed (not from Rolly)**.
- The shot date of 4 December 2006 is only **Inference**, because it is self-asserted metadata (ch03.it01).

**Photo B (muddy creek with fallen wires).**

- The image carries a burned-in stamp reading "2006 12 2." Its earliest traceable copy is an archived Panoramio post (a now-defunct photo-sharing site) uploaded on 1 November 2007 by a user named "epinito," titled "Devastation of Super Typhoon Reming (Durian)." [verafiles](https://verafiles.org/articles/vera-files-fact-check-photos-typhoons-reming-and-yolanda-aft')
- One archived upload plus a self-asserted stamp gives only **Inference (predates Rolly)**.
- An archive capture shows *existence at a time*, not authorship. "epinito" is the earliest *uploader*, not a proven photographer. Authorship for B stays **Unverified**.

**The failed path.**

- **Wrong hypothesis:** "These posts appeared within hours of landfall and the scene fits Bicol, so H1 holds."
- **Killer evidence:** dated copies from 2007 and earlier.
- **Misconception corrected:** a plausible look and fast posting do not make an image new.

#### Look-alike lab: runnable, with observed output

Engines do not expose their numbers, so this lab models the *behaviour*. It also lets you test a candidate you have saved.

- **Base image:** Ubuntu 24.04.5 LTS, the sandbox where I ran it. Your CTF 00 lab is Debian/Kali. These are pure-Python wheels, so I expect the same commands to work there. [Inference] Your hash values may differ slightly if your JPEG decoder differs. If they do, record yours.
- **Packages:** `pillow==11.1.0`, `imagehash==4.3.2`, `scikit-image==0.25.2`. These pulled in numpy 2.5.5 and scipy 1.18.1.
- **Samples (not a challenge, labelled as such):** scikit-image's bundled `chelsea` (a cat photo, CC0, Stefan van der Walt) and `coffee` (CC0, Rachel Michetti). Per their docstrings, both carry no copyright restrictions.

```bash
python3 -m venv /tmp/lab && . /tmp/lab/bin/activate
pip install "pillow==11.1.0" "imagehash==4.3.2" "scikit-image==0.25.2"
cat > phash_lab.py <<'EOF'
import hashlib, io
from PIL import Image, ImageOps
import imagehash
import skimage.data as d

def sha(b): return hashlib.sha256(b).hexdigest()[:16]
def png_bytes(im):
    b = io.BytesIO(); im.save(b, "PNG"); return b.getvalue()

orig  = Image.fromarray(d.chelsea())
other = Image.fromarray(d.coffee())
small = orig.resize((orig.width//2, orig.height//2))
b = io.BytesIO(); small.save(b, "JPEG", quality=50); b.seek(0)
laundered = Image.open(b).convert("RGB")
mirrored  = ImageOps.mirror(orig)
edited    = orig.copy(); edited.paste((128,128,128), (300, 200, 345, 230))

cands = [("orig", orig), ("laundered(50%,JPEG q50)", laundered),
         ("mirrored", mirrored), ("edited(grey block)", edited),
         ("different photo (coffee)", other)]
ho = {n: (imagehash.phash(i), imagehash.dhash(i)) for n, i in cands}
print(f"{'candidate':28s} {'sha256[:16]':18s} {'pHash dist':>10s} {'dHash dist':>10s}")
for n, i in cands:
    p, dh = ho[n]
    print(f"{n:28s} {sha(png_bytes(i)):18s} {ho['orig'][0]-p:>10d} {ho['orig'][1]-dh:>10d}")
EOF
python3 phash_lab.py
```

Observed output:

```
candidate                    sha256[:16]        pHash dist dHash dist
orig                         9540e8d656047041            0          0
laundered(50%,JPEG q50)      c09011d5a5d08e3b            0          0
mirrored                     10de73e338d9ce50           30         33
edited(grey block)           946bd7f36f929970            2          0
different photo (coffee)     1b334876bab6bccd           30         38
```

**How to read it.** "Dist" is the number of differing bits out of 64, so 0 means identical fingerprints.

| Row | What it shows | Consequence |
| --- | --- | --- |
| laundered | The byte-level SHA-256 changed completely, but the fingerprint distance is 0 | This is why engines use perceptual fingerprints: platforms resize and recompress constantly |
| edited | Distance 2 and 0 despite a changed region | **Look-alike false match:** "near-identical" does not mean "same picture." You need a named discriminating detail |
| mirrored | Distance 30, the same as the unrelated coffee photo | A flipped copy can look "different" to a fingerprint. Search the flipped version too |

**Real-world mirror case.** VERA Files traced a landslide clip that circulated as Philippine typhoon footage to an Indonesian Facebook upload dated 21 June 2016. The circulating reel had been cropped and mirrored. [verafiles](https://verafiles.org/articles/vera-files-fact-check-fb-reel-of-a-landslide-not-in-the-philippines)

### Faded Example

Another Sandy-week image, a wave towering over the Statue of Liberty. Fill the blanks, then open the answer.

> [!question] Complete the ledger row  
> Claim: "Storm surge hitting the Statue of Liberty during Sandy."
>
| Field | Your entry |
| --- | --- |
| Hypotheses | H1 new / H2 recycled / H3 ___ |
| Diagnostic evidence | A dated source *before* ___ |
| Date type of that source | ___ (upload / crawl / stamp) |
| Independent sources found | NPR and Snopes. Are they independent of each other? ___ |
| Status | ___ |
| Overturn condition | ___ |
>
> > [!check]- Answer & Why
> >
> > - **H3:** composite or staged scene. The evidence points elsewhere, but you list it so it is tested rather than ignored.
> > - **Diagnostic evidence:** a dated source before 29 October 2012 showing the same frame.
> > - **Date type:** a film-industry attribution, not a crawl date. Snopes calls the image a promotional still from the 2004 film *The Day After Tomorrow*, and NPR likewise described it as a still from that film.
> > - **Independence:** partly. Two outlets agreeing is weaker if one copied the other, so record that you have not shown they investigated separately. Cite Snopes as primary reasoning and NPR as a consistent second.
> > - **Status:** **Confirmed (not a Sandy photograph)** if you can retrieve a pre-2012 film still of the same frame yourself. Otherwise **Inference**, because you are relying on reports.
> > - **Overturn condition:** a verified photographer's original dated during Sandy that matches the frame. A film still cannot be a Sandy photograph, so this condition is very unlikely, and writing it down is still mandatory. [snopes](https://www.snopes.com/fact-check/the-imperfect-storm/)[NPR](https://www.npr.org/2012/10/30/163981223/social-media-thrived-during-sandys-worst)

### Boundary Conditions & Failure Modes

**1. "No match means it is original."**

- In a Typhoon Ulysses fact-check, VERA Files traced the flooded-Cagayan photo to a Facebook post dated 6 December 2019 from the Cagayan Provincial Information Office. The companion "before" photo could not be traced via online search. [verafiles](https://verafiles.org/?p=63642)
- The claim collapsed because of the *traced* image. The untraced one proves nothing either way.
- Rule: silence is **Unverified**, never "original."

**2. The caption on a matching copy can be wrong while the pixels match.**

- Snopes notes the Hollingshead supercell photo has circulated many times as showing a variety of different storms around the world. [snopes](https://www.snopes.com/fact-check/the-imperfect-storm/)
- Your engine will correctly return many copies, each with a different false story.
- Corroboration catches this. Trust the photographer's dated original and the independent fact-check, not the caption.

**3. Look-alikes in both directions.**

- A hash-near match with one changed detail (lab "edited") is a false "same."
- A mirrored or cropped copy is a false "different."
- The discriminating-detail test, with the local diff below, is how you decide.

**4. Date-type confusion.**

- Crawl date, upload date and in-image stamp answer different questions.
- Only an upload or publication date from an independent third party can falsify "new."

**Local diff: finding the changed detail.**

Same environment as above. You hold a half-size, JPEG q50 copy of the *edited* image, and you compare it with the candidate original.

```python
import io
from PIL import Image, ImageFilter
import numpy as np
import skimage.data as d

orig = Image.fromarray(d.chelsea())
edited = orig.copy(); edited.paste((128,128,128), (300, 200, 345, 230))
small = edited.resize((edited.width//2, edited.height//2))
b = io.BytesIO(); small.save(b, "JPEG", quality=50); b.seek(0)
held = Image.open(b).convert("RGB").resize(orig.size)

g1 = orig.convert("L").filter(ImageFilter.GaussianBlur(3))
g2 = held.convert("L").filter(ImageFilter.GaussianBlur(3))
diff = np.abs(np.asarray(g1, dtype=int) - np.asarray(g2, dtype=int))
for t in (60, 40, 25, 15, 10):
    ys, xs = np.where(diff > t)
    print(f"threshold {t}: pixels={len(xs)}",
          (int(xs.min()), int(ys.min()), int(xs.max()), int(ys.max())) if len(xs) else "none")
```

Observed output:

```
threshold 60: pixels=0 none
threshold 40: pixels=0 none
threshold 25: pixels=55 (305, 202, 330, 226)
threshold 15: pixels=553 (300, 199, 333, 230)
threshold 10: pixels=726 (299, 198, 335, 231)
```

The true edit was the box (300, 200, 345, 230). A strict threshold found nothing, because the overwritten area averaged RGB about (146, 109, 77), close in brightness to the grey patch. This is a second failure path. "No difference found" at one threshold is not "no difference." Lower the threshold before concluding the images are the same. If a low threshold lights up the whole frame, you have found noise, not a detail.

**5. The Data Privacy Act boundary for images of private individuals.**

- Uploading an image to an engine is a disclosure to a third party. Assume the engine may retain it, and check its terms. [Unverified: policies vary]
- A face of an identifiable private person is, in general, personal information. Images that reveal things like health or children may be sensitive personal information. [Inference, not legal advice]
- **Proportionality:** crop to the minimum region the question needs and drop bystander faces. In this course, search only retired-challenge images or fictional or consenting personas.
- **Purpose-bound:** the question is "when did this scene first appear?" It is not "who is this person?"
- Practical note: many of VERA's Philippine cases involve disaster images. One typhoon fact-check traced photos to a 151-photo Facebook album published by an Iligan native on 17 December 2011. Albums like this can contain identifiable people. Record the page and date, not extra detail about the individuals. [verafiles](https://verafiles.org/?p=64681)

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (Typhoon Odette, December 2021)  
> Facebook posts claim photos show damage from Typhoon Odette. A reverse search leads to a Facebook album published on 17 December 2011 by an Iligan native. It has 151 photos about Tropical Storm Sendong.  
> (a) What status do you give "these photos are from Odette"?  
> (b) What status do you give "these photos are from Sendong"?  
> (c) Does the album's uploader count as the photographer?  
> (d) What second source would you seek?
>
> > [!check]- Answer & Why  
> > VERA Files concluded that the photos were ten years old and showed Sendong's aftermath. The original photos were traced to the 2011 album.
> >
> > - **(a)** False, so write it as **Confirmed (not from Odette)** only if you retrieve the album page or an equivalent yourself. A second independent dated copy would make that robust. Until then it is **Inference**, resting on a secondary report.
> > - **(b)** **Inference.** A 2011 upload with a Sendong description supports it, but the uploader's own caption is self-asserted.
> > - **(c)** **Unverified.** An album shows existence at a time, not authorship (ch02.it02).
> > - **(d)** An independent publication, such as local news from December 2011, or a photographer's statement. [verafiles](https://verafiles.org/articles/vera-files-fact-check-10-year-old-photos-falsely-passed-effe)[verafiles](https://verafiles.org/?p=64681)

> [!question] Transfer case: the one genuine Rolly photo  
> In the same Rolly fact-check, one image was real. It was first uploaded by the Be An INQUIRER Twitter account just a few hours before the false posts. Suppose your engines find no older copy of it. Write its status and overturn condition. Does "no older copy found" make it original?  
> [verafiles](https://verafiles.org/articles/vera-files-fact-check-photos-typhoons-reming-and-yolanda-aft')
>
> > [!check]- Answer & Why  
> > "No older copy" does not make it original, since silence is never evidence (Boundary 1). What *supports* the claim is a dated, third-party first appearance from an outlet that publishes citizen photos. That is consistent with "taken during Rolly." Status: **Inference** from one source, upgraded toward **Confirmed** by a second independent account of the same scene or by the uploader's own capture information (checked with exiftool, noting that it is self-asserted). Overturn condition: any dated copy from before 1 November 2020, or a duplicate with a different earlier caption.

### Retention Anchors

**Decision triggers**

- Image plus a claim: run at least two engines and sort by oldest *before* reading any caption.
- Best match is a post about the claimed event: treat it as most popular, not earliest, and keep searching.
- Only one dated appearance: **Inference** at most.
- A candidate looks right: name one fixed detail that matches, or reject it.

**Invariants**

- One independent dated appearance before the event can falsify "taken during the event."
- Nothing found proves origin or authorship.
- Crawl date, upload date and in-image stamp are three different kinds of evidence.
- Every ledger row ends with an overturn condition.

**Error traps**

- Trusting the caption on a matching copy.
- Reading TinEye's Oldest as the creation date.
- Writing "original" because nothing older was found.
- Treating a near-identical fingerprint as proof of the same picture.
- Searching only the unflipped image.
- Uploading a private person's uncropped face to a third-party engine.

**Next unit:** working out where a photo was taken from what is visible inside it.

## Geolocation by feature extraction and elimination

Weighing whether to search for a real challenge

Searched the webBellingcat geolocation challenge walkthrough answer how we solved

Prüfung der Fahrzeugkennzeichen als Ausschlussverfahren

Fetched: Bellingcat - Urban Exploration - Name that street! - Write-up | OSINT Starter Pack<https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/name-that-street>

Building a structured geolocation lesson with worked and exit examples

Fetched: Bellingcat - Urban Exploration - What a Dump! - Write-up | OSINT Starter Pack<https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/what-a-dump/>

Planning how to organize the examples and avoiding certain terms

Fetched: Bellingcat | OSINT Starter Pack<https://osint-starter.pages.dev/challenges/bellingcat/>

Searching for a cross-layer source on the Globetrotters.

Fetched: Bellingcat - Natural Wonders - Up The Creek - Write-up | OSINT Starter Pack<https://osint-starter.pages.dev/challenges/bellingcat/natural-wonders/up-the-creek>

Drafting the layered verification and its overturn conditions

## Geolocation by feature extraction and elimination

### Advance Organizer

**Goal.** Given a retired challenge image and a question whose answer is a place (a street name, a river name, or coordinates), you will produce the answer in the requested format. It must be checked on two imagery layers, carry a status label, state your confidence, and name what would overturn it, all inside a timebox.

**Prerequisites, one line each.**

- *Reverse image search (ch03.it02)* finds where else an image appeared. The earliest appearance is not the most popular one, and a look-alike is not a match.
- *Competing hypotheses (ch01.it02)* means you write at least two explanations and look for diagnostic evidence, which is evidence that would differ between them.

**Three terms, defined before use.**

- **Feature extraction:** reading the image like a witness statement. You write down every observable detail (sign language, plates, road paint, plants, building shapes) as a separate row, before you search anything.
- **Elimination:** for each feature, you say which places it rules out or makes unlikely, and why. You do not search for "where is this?" until the list is written.
- **Cross-layer verification:** a candidate must match on two different kinds of imagery. The first is a top-down aerial or satellite image, which shows layout. The second is street-level imagery, which is photos taken from a vehicle on the road (for example Google Street View) and shows facades and street furniture.

**Timebox for a novice, street scene: 30 minutes.**

| Sub-question | Budget | Stop and re-triage if |
| --- | --- | --- |
| Capture and feature ledger | 7 min | the ledger has fewer than 6 rows. Look again at corners, signs and the ground. |
| Region-level hypothesis | 8 min | you have no region-level hypothesis. Switch feature class instead of staring at the same sign. |
| Candidate search and layer 1 | 10 min | 2 candidates fail layer 1. Go back to elimination and re-read your reasons. |
| Layer 2, answer, confidence | 5 min | two candidates survive. Report both and name the feature that would split them. |

**Scope.** Retired challenges and consenting or fictional subjects only. Bellingcat's *December Daily* set is **live** as of 5 December 2026. Do not work it with this method or look up its answers. Use the archived puzzles named below.

---

### Capture before you analyse

Run this in a disposable container. The downloaded image goes into the container and nothing else is mounted. Download it in your clean browser profile.

```bash
# Base image: debian:bookworm (Debian 12). Kali alternative: kalilinux/kali-rolling.
# Package: libimage-exiftool-perl (provides `exiftool`). Free, no licence needed.
apt-get update && apt-get install -y --no-install-recommends libimage-exiftool-perl ca-certificates
exiftool -ver                                   # record this version in your ledger
apt-cache policy libimage-exiftool-perl | sed -n '1,3p'
sha256sum name-that-street.png                  # your saved copy of the challenge image
exiftool -a -G1 -s name-that-street.png         # list every metadata field present
```

**Author status: not executed in this build.** The authoring sandbox had no network, so there is no observed output to show. Do not read this block as a transcript. Save your own stdout to `capture.txt` and paste it into your ledger.

What to expect is a prediction, not an observation. A challenge built to be solved visually normally carries no GPS tags. If you do find GPS tags, they are self-asserted and editable, so they are Unverified until two layers agree.

---

> [!question] Entry Prediction  
> A retired-challenge photo shows a street with five parked cars whose plates are legible, one shop sign, and a blue parking sign. A learner types the shop name into a map search. The first result is a street in the city where that shop chain is best known. They write that street as their answer.
>
> In two sentences: (1) why could this be wrong even if it turns out correct, and (2) what is the smallest extra step that fixes the weakness?

> [!check]- Answer & Why  
> (1) A name search returns places that *have that name*, not places that *match the photo*. Chains repeat. The write-up for this puzzle reports the sign's brand in three German cities, so the first search hit is a ranking accident, not evidence. A correct answer reached this way would be luck.  
> (2) Check the candidate on a second layer against at least three fixed features that you did *not* use to find it. Using the same sign to find and to confirm is circular. Features you found the candidate with cannot also confirm it.

---

### Conceptual Why + Worked Example

#### Concrete: what the photo gives you

The archived puzzle is Bellingcat's *Urban Exploration → Name that street!* (author: Kolina Koltai). The question is "What is the name of this street?", so the answer is a street name. The published write-up is at `https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/name-that-street/`. The challenge site is `https://challenge.bellingcat.com/`.

**Provenance note.** The author read the published write-up and did not re-render the imagery. Your first job is to repeat every imagery claim yourself. Treat each claim below as a hypothesis until you have a capture of it.

Features the write-up reports, one row each. Reach says how small an area the feature can narrow things to.

| # | Feature | Reach | Fixed or movable |
| --- | --- | --- | --- |
| 1 | Plates with a "D" country marker | country | movable (cars travel) |
| 2 | Five readable area codes: OF, WI ×2, HG, GG | region | movable |
| 3 | Shop sign JP STOFFE | city, weak | fixed but chain-like |
| 4 | Mansard roof on the right; glass-and-concrete façades on the left | site | fixed |
| 5 | Blue "P" parking sign, double-lamp streetlight | city-standard | fixed |
| 6 | Wooden construction fence with graffiti | site, short-lived | **temporary** |

**Fixed or movable** matters because a car can be driven anywhere. Plates say where cars are *registered*, not where this street is. A fence or graffiti can disappear within months.

#### Representation: the elimination chain

```mermaid
flowchart TD
A["Capture image and hash"] --> B["List features: reach, fixed or movable"]
B --> C["Eliminate regions, one stated reason each"]
C --> D{"Region hypothesis within 8 min?"}
D -- no --> R["Re-triage: switch feature class"]
R --> B
D -- yes --> E["Search candidates inside the region only"]
E --> F["Layer 1: satellite layout match"]
F --> G{"3 or more fixed features match?"}
G -- no --> X["Drop candidate, record why"]
X --> E
G -- yes --> H["Layer 2: street-level match, read capture date"]
H --> I["Answer in requested format, confidence, overturn condition"]
```

#### The worked steps, with the decision shown

| Step | Artifact that triggers it | Action | Alternatives rejected, and why | Result and status |
| --- | --- | --- | --- | --- |
| 1 (4 min) | Plates show "D" | Check country. | Not a country-wide reverse image search: nothing here is unique yet. | Germany, **Inference**. The sign text is also German-language, so two features agree. |
| 2 (5 min) | Five plates | Read each area code against a public list of German codes. | Not "pick the most frequent code". That treats a prior as a test. | Codes OF, WI, WI, HG, GG all lie in Hesse. The write-up concludes the street is probably in southern Hesse around Frankfurt. **Inference**. |
| 3 (6 min) | Sign JP STOFFE | Search it inside Hesse. | Not a whole-Germany search, because the plates already narrowed the region. | The write-up reports the brand in three German cities, including Frankfurt. **Candidate**, not a result. |
| 4 (5 min) | Candidate street | Layer 1 (aerial): look for the layout. | Not street-level first. Facades are easy to confuse, but layout is harder to fake. | The write-up reports a matching construction zone, a small-domed building and perpendicular parking. |
| 5 (5 min) | Same candidate | Layer 2 (street-level). Use features you did not search with. | Not the sign again: that would be circular. | The write-up reports a matching double-lamp streetlight and blue P sign, and names the street as Stiftstraße (no. 26), Frankfurt am Main. |
| 6 (2 min) | Question asks for a street name | Map the finding to the requested form. | Not coordinates or a house number. The prompt did not ask for them. | **Answer in the requested form:** the street name. Status: **Confirmed on two layers**. [name that street +3](https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/name-that-street) |

**Confidence and overturn.** High for the street name. A house number is weaker, so label it **Inference**. This would overturn the answer:

- another Hesse street with the same shop and the same layout, or
- dated imagery showing the small-domed building did not exist when the photo was taken.

The write-up itself says the two views show the same location from different perspectives at different points in time. That is exactly where an age mismatch could hide, so read the capture date. [pages](https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/name-that-street)

#### Abstract: the rule

Each fixed feature shrinks the possible places. Suppose three features each match 1 in 10 streets in a city and were truly unrelated. Then the chance that a *wrong* street matches all three is $0.1^3 = 0.001$. They are not unrelated. City-standard fixtures such as blue parking signs and lamp styles repeat across a whole city, so treat that number as an optimistic ceiling on confidence.

---

#### The failed path: "Wiesbaden is the answer"

The wrong hypothesis is **H-W: the street is in Wiesbaden, because WI is the only code that appears twice.**

- **Why it is tempting:** it is the most frequent plate code, and counting feels like evidence.
- **What kills it:** the five codes come from four different districts, and a 2-of-5 plurality is not a majority. None of the five readable plates is Frankfurt's own code (F), yet the five codes surround Frankfurt's urban area. A cluster points at the middle of the cluster, not at its most frequent member. The kill shot is positive: Frankfurt matches layout and furniture on two layers. Wiesbaden has no match on record.
- **Misconceptions corrected:** *"One distinctive landmark is enough."* The sign JP STOFFE found a shop, but the shop exists in three cities per the write-up. *"Plates name the city."* They are a movable prior.

> [!question] Check: which row would you distrust first?  
> In the six-row feature table above, which single row is most likely to have *changed* between the photo being taken and today, and what would you do about it?

> [!check]- Answer & Why  
> Row 6, the construction fence and graffiti. Temporary features are the first to vanish, so a clean Street View of the right street can show no fence at all. You do not reject the candidate on that basis. You match the fixed features (rows 4 and 5) and use the missing fence as a clue to the *age* of the capture.

---

### Faded Example

The archived puzzle is Bellingcat's *Urban Exploration → What a Dump!* (author: Jake Godin). The write-up is at `https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/what-a-dump/`. The question asks where the photographer stood, in decimal latitude and longitude to three decimals. That is a coordinate answer, not a street name. [pages](https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/what-a-dump/)

**Budget:** 20 minutes. **Stop and re-triage if:** 8 minutes pass with no region-level hypothesis.

**Features reported in the write-up:**

- a graffiti-covered green dumpster with a "Waste Management" logo
- visible text "Howard U" and "Guilt Parade"
- brick and metal-sided industrial buildings with roll-up doors
- cracked pavement

**Steps 1 and 2 are given.**

1. Features listed (above).
2. *"Howard U" reads like a university reference, so the hypothesis is that the city is Washington, D.C.* Status: **Inference**.

**Steps 3 to 5 are yours. Fill each blank before opening the key.**  
3. Classify each feature by reach (country, city, site, none). For the "Waste Management" logo, which reach would you assign, and why? ______  
4. A reverse image search returns a social post whose caption names a neighbourhood. What status label does the *caption* get, and what would upgrade it? ______  
5. The candidate alley looks "almost" like the photo, but some buildings differ. What do you do next, and what question does the answer to that depend on? ______

> [!question] Faded steps 3–5  
> Fill in blanks 3, 4 and 5 above in your own words, then open the key.

> [!check]- Answer & Why  
> **3.** The "Waste Management" logo has no useful reach. A company logo does not help find where the photo was taken, because the company operates widely. It is consistent with many places, so it is not diagnostic. "Howard U" and "Guilt Parade" are painted or posted text, which means movable and self-asserted. They are weak evidence for a city, not a site.
>
> **4.** The caption is third-party and self-asserted, so it is **Inference** at best. The write-up reports two posts, an Instagram post from 22 September 2023 and a Facebook post from 27 August 2021, both showing a similar alley. The capture date of the posts is not the capture date of your photo. Matching on imagery layers upgrades it.  
> [pages](https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/what-a-dump/)  
> **5.** Do not drop the candidate. The write-up reports that the alley on Morse Street Alley seemed to match with some architectural differences, and that checking Street View from 2018 resolved the match. The decision hinges on *when* each image was taken. A mismatch with the *newest* imagery does not eliminate a place. It sends you to an *older* capture.  
> [pages](https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/what-a-dump/)  
> **Answer in the requested format:** decimal coordinates of 38.910, -76.998. Confidence is high for the alley area. The exact standing point is **Inference** until you align the photo's angle against the alley.  
> [pages](https://osint-starter.pages.dev/challenges/bellingcat/urban-exploration/what-a-dump/)  
> **Overturn condition:** an older capture showing different buildings that cannot be reconciled with the photo.

---

### PH-specific cues, read with care

A cue's reach depends on the country. These are the cues to know for Philippine scenes.

| Cue | What it supports | Reach | Caution |
| --- | --- | --- | --- |
| Traffic drives on the right | rules out left-driving countries | weak | most of the world drives on the right |
| Plate layout | country and era | country | Letter blocks are serial series, so do **not** treat letters as a region code unless you have verified an allocation table. [Unverified] |
| "Brgy." (barangay) roadside markers | Philippines, administrative unit | country, strong | The unit is the smallest local government division. A name still repeats across provinces. |
| Kilometre posts | distance from Kilometer Zero in Manila along a national road | a *distance*, not a point | "KM 84" fits many roads. Add the route and direction. |
| Fast-food and store chains | consumer environment | weak | Chains are also abroad, for example Jollibee outside the Philippines. A diaspora storefront can carry Filipino text too. |
| Dense overhead wiring on poles | built environment type | weak | Common across many countries. |

**Sources, each with the question it answers:**

- *Which municipalities and barangays exist inside this province, so I can test a sign's name?* → the Philippine Standard Geographic Code list from the Philippine Statistics Authority (PSA).
- *What does official base mapping show here?* → NAMRIA, the national mapping agency. [Verify the current geoportal address, availability and licence at time of use.]
- *What did this place look like earlier?* → a dated satellite history layer, plus crowd-sourced street-level imagery such as Mapillary as a second provider. Different providers reduce the chance that one vendor's quirks mislead you.

**Age of street-level capture.** Coverage in the Philippines varies by area and by year, so read the displayed capture date for every frame you use. [Inference] A capture from before a typhoon, flood or construction can show buildings that no longer exist. A capture from after can show ones the photographer never saw.

> **Data Privacy Act (RA 10173) boundary.** Geolocating a *scene* is different from locating a *person*. A photo of a private individual's home, or a plate that can lead to an owner, becomes personal information once you tie it to who lives or drives there. Processing must stay lawful, proportionate and tied to a stated purpose.
>
> For this unit: work retired challenges and consenting or fictional subjects only. Read plates for region and era, never for an owner. If an image shows a private person, stop at the neighbourhood level and do not publish a house.

---

### Boundary Conditions & Failure Modes

| Failure | Trigger | What catches it |
| --- | --- | --- |
| **Look-alike match** | A street with the same city-standard fixtures (blue P sign, lamp style) | Require at least 3 fixed features that were *not* used to find the candidate, on both layers. |
| **Stale street-level** | Street View shows buildings the photo does not | Read the capture date, then try an older capture or a dated satellite history. Compare capture date with your photo's likely date. |
| **Movable feature mistaken for a place** | Plates, parked cars, signs on vehicles | Treat as a prior only. Look for clusters, not single plates. |
| **Chain sign** | One shop name, many branches | The brand's branch list is a *candidate list*, not an answer. The same sign cannot also be your confirmation. |
| **Mirrored or cropped image** | Text looks reversed or cut | Flip it. Re-read all text. |
| **LLM-assisted guess** | An AI tool names a place | Label **Speculation** until two layers confirm. Bellingcat's own October 2026 benchmark found models improved but that humans remain key. [bellingcat](https://www.bellingcat.com/resources/how-tos/2026/10/22/can-llms-supercharge-geolocations-our-tests-show-big-improvements-but-humans-remain-key/) |

**Timebox breaker.** If two candidates survive at minute 25, report both and name the single feature that would split them.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (25 minutes)  
> Open the archived Bellingcat puzzle *Natural Wonders → Up The Creek* (author: Kolina Koltai) from `https://challenge.bellingcat.com/`. It is an aerial photograph of a meandering river. The question asks for the river's **name, without the word "River"**.
>
> **Do not open the write-up first.** Produce: (1) your feature ledger with reach and a status label for each row, (2) the answer in the requested form, (3) a match on at least two layers, (4) confidence, and (5) an overturn condition.
>
> If you are stuck at minute 12, re-triage. Say which feature class you will switch to.

> [!check]- Answer & Why  
> **Answer:** The Snoqualmie River, in Washington State, USA.  
> [pages](https://osint-starter.pages.dev/challenges/bellingcat/natural-wonders/up-the-creek)  
> **Features that matter:**
>
> - Sharp oxbow-like bends, cultivated farmland, a white bridge at one bend, forest, and a mountain range in the haze.
> - The meanders alone are **not diagnostic**: many lowland rivers look this way. The white bridge at a bend is the feature that survives checking.  
>   [pages](https://osint-starter.pages.dev/challenges/bellingcat/natural-wonders/up-the-creek)  
>   **Path:** A reverse image search returned an article image of the same landscape that named the Snoqualmie Valley. A satellite check near the town of Novelty then showed the same bend pattern, field layout and a white bridge near NE 124th Street.  
>   [pages](https://osint-starter.pages.dev/challenges/bellingcat/natural-wonders/up-the-creek)  
>   **Status and confidence:**
> - The article's caption is third-party and self-asserted, so it stays **Inference** until the satellite layer confirms it.
> - After the match it is **Confirmed on two layers**.
> - Confidence is high for the river and moderate for the exact standing point of the photographer.
>
> **Overturn condition:** a second river bend with the same bridge and field layout, or dated imagery showing the bridge was built after the photo was taken.
>
> **Why this is the right method:** look-alike rivers are the trap. The reverse image search proposes. The satellite match tests. Only a layout that fits in a place the search did not name can reject the proposal.

> [!question] Transfer case (constructed drill, not a real photograph)  
> The features below are a *constructed* list. They stand in for no real place, so they are stimuli, not evidence. A trainee reports:
>
> 1. Traffic on the right with a yellow centre line.
> 2. A roadside marker reading "Brgy." followed by an unreadable name.
> 3. A Jollibee branch across the road.
> 4. A kilometre post reading "KM 84", with no route number visible.
> 5. Street-level imagery for this road exists, dated 2015. Recent satellite imagery shows a new overpass at the junction. The photo itself shows no overpass.
>
> Answer: (a) Rank features 1–3 by how strongly they support "Philippines". (b) What does feature 4 fix, and what does it leave open? (c) The 2015 street-level frame lacks the overpass. Does that eliminate this junction, and what does it suggest about the photo's date? (d) Write the confidence statement and an overturn condition.

> [!check]- Answer & Why  
> **(a)** Strongest first: feature 2, then 3, then 1. The "Brgy." marker is Philippine administrative vocabulary, so it is the most specific cue. [Inference] Jollibee is common in the Philippines but also operates abroad, so it supports the hypothesis without excluding other countries. Right-hand traffic excludes almost nothing.
>
> **(b)** It fixes a *distance*, about 84 km by road from Kilometer Zero in Manila along a national road. It leaves open *which road and which direction*, because several roads radiate from Manila. It is a ring-like constraint, not a point.
>
> **(c)** No. A 2015 frame is expected to differ from recent satellite imagery. The photo shows no overpass, so the photo most likely predates the overpass. That is a dating clue, so the photo is older than the satellite frame. Reject a candidate only if fixed features other than the overpass fail to match.
>
> **(d)** *Example statement:* "Philippines, [Inference], on the barangay marker and branch. A road about 84 km from Manila, [Inference]. No site-level answer yet." *Overturn:* a Filipino-language or "Brgy." marker in a diaspora community abroad, or a km post whose count starts from a different origin on that route. Next step: find the road list that matches KM 84, then test layout on satellite before street-level.

---

### Retention Anchors

**Decision triggers**

- Photo in hand, no region → write the feature ledger *before* any search.
- A feature that is movable (plates, cars, graffiti) → treat it as a prior, never as a place.
- A candidate found by sign or search → confirm it with features you did not search with.
- Street-level mismatch → read the capture date and try an older frame before rejecting.
- The question asks for coordinates, a street, or a river name → answer in exactly that form.

**Invariants**

- Every elimination states a reason. "Doesn't look right" is not a reason.
- A match needs two layers, and at least three fixed features that were not used to find it.
- Capture the image and a hash before analysing, and record the retrieval time of every page you rely on.
- Third-party captions are **Inference** until the imagery confirms them.
- You locate a scene, not a person. Plates are never traced to owners.

**Common error traps**

- "One distinctive landmark fixes the location" → chains and city-standard fixtures repeat. Corrected by the second layer.
- "Street-level imagery shows the place as it is now" → it shows the place on the capture date. Corrected by reading the date.
- "The most frequent plate code is the city" → a prior is not a test.
- "An AI tool named it, so it's solved" → **Speculation** until verified on two layers.

## Chapter 3 Synthesis: Images, Metadata, and Geolocation

This chapter gave you three tools for one job: deciding what an image can honestly support as evidence. Metadata tells you what the file *claims*. Reverse image search tells you where the picture *appeared and when*. Feature extraction tells you what the *scene itself* shows. None of them proves anything alone, and each one feeds the claim ledger.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Image arrives with a claim"] --> B["Hash it, work on a copy"]
    B --> C["exiftool: what the file asserts"]
    B --> D["Reverse search: where and when it appeared"]
    B --> E["Feature ledger: what is visible in the scene"]

    C --> C1["Fields present: label all Unverified"]
    C --> C2["Output empty: log it, ask how this copy arrived"]
    C2 --> D

    D --> D1["Oldest independent dated appearance can falsify the claim"]
    D --> D2["Nothing found: proves nothing about origin"]

    E --> E1["Movable features give priors only"]
    E --> E2["Candidate from a sign, search or AI tool"]
    E1 --> E2
    E2 --> E3["Confirm with 3+ fixed features not used to find it, on two layers"]

    C1 --> L["Ledger row: claim, rival hypothesis, overturn condition"]
    D1 --> L
    D2 --> L
    E3 --> L
    L --> R["Label: Fact, Inference or Speculation"]
    R --> T["Ten minutes with no row: stop and re-triage"]
```

Read the map from top to bottom. Every branch ends at the ledger because every tool produces a *claim about the image*, and a claim is only as strong as the independent support behind it. The empty-metadata branch loops into reverse search because "how did this copy arrive?" is a provenance question.

### Side-by-Side Discrimination Table

| Confusable pair | Use A when... | Use B when... | Failure mode if you mix them up |
| --- | --- | --- | --- |
| **exiftool fields** vs **reverse-search dates** | You want what the *file* says about its device, time or place (always Unverified) | You want *independent* evidence of when the picture existed publicly | Treating one file's internal fields as a second source, when one file is one source |
| **Empty metadata** vs **"stripped on purpose"** | Output is empty: log "no EXIF in this copy" and ask how the copy travelled | You have separate evidence of deliberate editing | Assuming a cover-up when a default upload pipeline dropped the fields |
| **Hash mismatch** vs **tampering** | Same copy, hash changed: investigate | Different copies of the "same" photo: expect different hashes, since re-encoding always changes them | Calling a re-saved copy "doctored" |
| **Crawl date** vs **upload date** vs **in-image stamp** | Crawl date: the engine saw it *no later than* this | Upload date: a page claims it was posted then. In-image stamp: a device clock or editor's choice | Reading TinEye's "Oldest" as the creation date, or the stamp as truth |
| **Most popular match** vs **earliest match** | Popular: shows who shared it widely | Earliest: sort by oldest *before* reading captions | Stopping at a news post about the claimed event |
| **Movable feature (prior)** vs **fixed feature (test)** | Plates, cars, graffiti: narrow the region, never name a place | Building shapes, road layout, river bends, skyline: can confirm a place | "The most common plate code is the city" |
| **Candidate found by search** vs **candidate confirmed** | You found it using a sign or a search | You matched it using features you did *not* search with | Chains and city-standard fixtures repeat, so one landmark can mislead |
| **Street-level imagery now** vs **on capture date** | You want to know the place as it was on a given date | You need to compare with an older frame | Rejecting the right place because the street was rebuilt |
| **Inference** vs **Speculation** | Inference: one dated appearance or a caption awaiting imagery confirmation | Speculation: an AI tool's guess, or a single unverified resemblance | Writing "original" because nothing older was found |

### Interleaved Practice Set

> [!question] Problem 1: The empty file  
> A fictional practice image arrives in your exercise prompt with the caption "Taken at 2 pm yesterday during the flood." You hash it, copy it and run `exiftool -a -G1 -s`. The output is empty. A teammate says, "Someone scrubbed it, so it's suspicious." What do you do next, and what do you write in the ledger?

> [!check]- Answer & Why  
> **Next steps:**
>
> 1. Log "no EXIF in this copy" and ask how this copy arrived. A chat app, social platform or screenshot would have dropped the fields by default.
> 2. Move to provenance. Run at least two reverse-search engines and sort by oldest *before* reading any caption, including the one you were given.
>
> **Ledger row:** Claim: "taken yesterday, 2 pm, during the flood." Status: untested, not "suspicious." Rival hypothesis: it is an older image reposted. Overturn condition: one independent dated appearance before the flood falsifies the claim.
>
> **Why:** Empty metadata usually means a default pipeline dropped the fields. It does not mean someone hid them. The metadata branch and the provenance branch link here, because "how did this copy arrive?" is the bridge between them.

> [!question] Problem 2: Three fields agree  
> Another fictional image does have metadata. `DateTimeOriginal`, a GPS pair and a camera model all match the claim "photographed at Pier X on 3 March." A teammate says, "Three fields agree, so it's confirmed." You then run a reverse search and TinEye's Oldest result shows the same picture on a page crawled in January of that year. Also, your copy's hash differs from the copy on that page. Evaluate each point.

> [!check]- Answer & Why
>
> - **Three agreeing fields:** these are still one source. They are one file's self-asserted claims, so all are **Unverified**. A device clock reading or an editor's choice can produce all three.
> - **The January result:** "Oldest" is a crawl date, not a creation date, so do not write "created in January." But a crawl date means the picture existed publicly *no later than* that date. If you verify that appearance independently, it can falsify "taken on 3 March." Record it as an Inference-level challenge to the claim until the page's date is confirmed.
> - **The hash mismatch:** this is expected. Two different copies that have been re-encoded will have different hashes, so it is not evidence of tampering.
>
> **Ledger row:** Rival hypothesis: older image, metadata edited or clock wrong. Overturn condition: the January page is shown to be mis-dated or to be a different picture.

> [!question] Problem 3: The tidy match  
> You have a fictional street photo with no region given. It shows a pharmacy sign from a national chain, a jeepney-style vehicle and a plate fragment. You write the feature ledger, search the chain's name, and find a branch in a city. A blog post captions a similar photo with the same city. Street-level imagery of that branch shows a different building facade. A colleague says, "Rejected, it doesn't look right." What is the correct handling?

> [!check]- Answer & Why
>
> - **The chain sign:** chains repeat, so it is a candidate generator, not a location.
> - **The vehicle and plate fragment:** these are movable, so they are priors only. They can raise a region's likelihood but never name a place.
> - **The blog caption:** it is third-party, so it is **Inference** until the imagery confirms it.
> - **"Doesn't look right":** this is not a valid elimination, because every elimination needs a stated reason. Read the street-level **capture date** and try an older frame, since the facade may have changed.
> - **To confirm:** match at least three fixed features you did *not* use to find it (for example roofline, road geometry, a distant structure), on two layers such as street-level and satellite.
>
> Also, you are locating a scene. Do not trace the plate to an owner.

> [!question] Problem 4: Twelve minutes, no row  
> You are twelve minutes into a practice case. You have run several searches, an AI tool has suggested a city with great confidence, and your ledger is empty. The photo shows a bystander's face clearly, and you are about to upload the whole uncropped image to a third-party search engine. The question asks for a **street name**. What should you do?

> [!check]- Answer & Why
>
> - **Stop and re-triage.** Ten minutes with no ledger row is the trigger. Write the feature ledger *before* more searching.
> - **The AI tool's answer** is **Speculation** until verified on two layers with three fixed features you did not use to find it.
> - **Do not upload the uncropped face.** Crop to the scene features before using any third-party engine. Coordinates, serial numbers, owner fields and faces of private persons are personal information under RA 10173, so keep practice to fictional or consenting subjects.
> - **Answer in the form asked.** The question wants a street name, so a city is not an answer. If you can only support the city, say so and label it as such.

### Novel Transfer Challenge

> [!question] The screenshot of a post  
> In a practice exercise, a teammate sends a **screenshot** of a social-media post. It shows a photo of a harbour at dusk with the claim: "Filmed at Harbour Y this morning." The screenshot has no visible watermark. The team lead asks for a plan you can complete in 30 minutes and wants a clear statement of what you can and cannot conclude. Describe your first three actions, what each could show, what would count as confirming the claim, and how you would label your findings. Assume every person pictured is fictional or has consented.

> [!check]- Answer & Why  
> **Action 1: Hash, copy, then exiftool.** Hash the screenshot and work on a copy. Whatever metadata exists describes the *screenshot file* (the capturing device and time of the screenshot), not the original photo. Even if fields are present, they are Unverified and say nothing about when the harbour photo was taken. If output is empty, log it and note that a screenshot is exactly how fields get lost.
>
> **Action 2: Reverse search on the photo area.** Crop out the post's interface elements and run at least two engines, including a flipped version, and sort by oldest before reading any caption. An independent dated appearance before "this morning" would falsify the claim. If nothing turns up, you have found nothing, which does not prove the photo is original. The post's own timestamp and the engines' crawl dates are different kinds of evidence, so record them separately.
>
> **Action 3: Feature ledger, then elimination.** Before any search, list fixed features (breakwater shape, crane positions, shoreline curve, distant hills) and separate them from movable ones (boats, vehicles, signage on temporary banners). Movable features give priors only. Generate candidates, then confirm one using at least three fixed features you did not search with, on two layers, reading the street-level or satellite capture date.
>
> **What would confirm the claim:** location and time are separate claims. The scene can be matched to Harbour Y by fixed features on two layers. The "this morning" timing can only be supported, never proven, by absence of earlier appearances plus consistent conditions such as light direction. It can be falsified by one dated earlier appearance.
>
> **Labels:** a verified two-layer match is a supported location finding. The timing stays **Inference** at best. The post's caption, any AI suggestion and any resemblance on a single feature stay **Speculation** or **Inference** until verified. Each ledger row carries a rival hypothesis (older photo, different harbour) and an overturn condition.


# Infrastructure Reconnaissance

## Registration records: WHOIS, RDAP, and redaction

## Registration records: WHOIS, RDAP, and redaction

### Advance Organizer

**Goal.** Pull the public registration record for a domain name. Read the fields that survive privacy redaction. Write down, in ledger form, what the record proves and what it cannot.

**When this applies.** A challenge or case gives you a domain name and asks "who is behind this?" or "how old is this?". This is the first infrastructure step. It queries a public registry, not the target's own servers.

**Two refreshers.**

- *ch00.it03:* run everything in your disposable Debian/Kali container, so the command transcript is your evidence.
- *ch00.it01:* a registry lookup is passive collection. A registrant who is an individual still carries personal information under RA 10173, so you collect only the fields the question needs.

**Three new ideas, three look-alike words:**

| Word | Plain meaning | Analogy |
| --- | --- | --- |
| **Registry** | The organisation that runs the master database for one top-level domain (TLD: the last label, such as `.com` or `.ph`) | The land titles office |
| **Registrar** | A retail company that rents names to customers and reports to the registry | The agent who files your paperwork |
| **Registrant** | The party the name is registered to | The name on the paperwork, which may not be the person living in the house |

**Two protocols.**

- **WHOIS** is the old protocol. It uses a plain-text connection on "port 43" (a numbered door on a server) and returns free text with no fixed layout.
- **RDAP** is the newer protocol. It uses ordinary HTTPS and returns JSON, which is labelled key–value data that tools can read reliably.

> [!warning] Timebox  
> **Novice budget: 15 minutes for one domain.** Stop and re-triage if you have no registry record saved after **5 minutes**. Typical causes: the wrong server for that TLD, an HTTP 429 rate limit, or a TLD that publishes no RDAP. Change method (see Boundary Conditions) instead of retrying the same query.

> [!note] Provenance legend (used throughout)  
> **[Captured]** means the author retrieved the output from a public page on 2026-12-05. **[You capture]** means the author could not run the command in this environment, so you run it and your transcript is the record. Nothing below is invented. Where a value is not known, it is marked as such.

---

> [!question] Entry Prediction  
> You look up a domain and the registrant fields read "redacted". A teammate says: "Dead end, the registrant is hidden. And if it *had* shown a company name, that company would be the one running the site."  
> Predict: (1) Is the redacted record worthless? (2) Is the second half of the claim safe?
>
> > [!check]- Answer & Why  
> > Both halves are wrong. (1) Redaction removes *personal contact fields*. Dates, the registrar, name servers and status codes remain, and those answer "how old?", "where was it rented?", "who answers DNS for it?" (2) A registrant is whoever the name is registered *to*. That can be a company, an agency that registered on someone's behalf, a privacy service, or the registrar itself. It is a legal paperwork fact, not proof of who runs the site.

### Conceptual Why + Worked Example

**Why these steps work.** A domain name is rented, not owned. Every rental is recorded in the registry's database. A public lookup shows a slice of that record. Since 2018 privacy pressure (GDPR), most registrars hide the personal slice, so registrant name, email, phone and address are redacted for most domains, though the data still exists inside the registry's records. The non-personal slice stays public, so the method is: ask the *authoritative* registry, read the surviving fields, and record each as a claim with a status label. [whoisxmlapi](https://whois.whoisxmlapi.com/rdap-endpoint-lookup)

```mermaid
flowchart TD
  Q["Question: who is behind example.com?"] --> B["Step 1: which server is authoritative for .com?<br/>(IANA bootstrap list)"]
  B --> REG["Registry (Verisign for .com)<br/>holds: name, status, dates, name servers, registrar"]
  REG --> REC["Public RDAP record (JSON)"]
  REG -. "personal contact data<br/>at registrar/registry, redacted for most names" .-> RED["Not public"]
  REC --> L["Ledger rows: claim, URL, time, capture, status"]
  L --> V["Second look before any label above Inference"]
```

**Decision table.** Each row shows the trigger and the alternatives rejected.

| Option | Verdict | Why |
| --- | --- | --- |
| Registrar's web lookup page | Rejected | Layout differs per site and the output is hard to capture as a file |
| Port-43 `whois` client | Kept as fallback | Needed when a TLD publishes no RDAP, but output has no fixed format |
| **RDAP via `curl` (free)** | **Chosen for `.com`** | Defined field names; the capture is a saved file plus a hash |
| Commercial WHOIS-history service (licensed) | Rejected | Licensed. It can surface old personal data, which fails the proportionality test from ch00.it01. No free equivalent is needed for this unit. |

**Step 1: setup.** The Debian package tracker lists `whois` 5.6.3 for the stable release, while oldstable carries 5.5.17. [debian](https://tracker.debian.org/pkg/whois)

```bash
# Base image: debian:trixie (Debian 13) disposable container; pinned tools: whois 5.6.3 (tracker), curl, jq
apt-get update && apt-get install -y whois curl jq
dpkg-query -W whois curl jq        # record these lines in your transcript
```

*Observed output:* **[You capture]**. The package versions your mirror serves are the pin of record.

**Step 2: find the authoritative server.** IANA publishes a bootstrap list that maps each TLD to its RDAP server. For `.com`, Verisign's RDAP service is the authoritative one, at the base URL `https://rdap.verisign.com/com/v1/`. The base URL plus `/domain/<name>` forms the query. [verisign](https://www.verisign.com/en_US/domain-names/registration-data-access-protocol/index.xhtml)

**Step 3: capture before you read.** Save the raw bytes, then hash them (the "capture at collection time" rule).

```bash
mkdir -p ~/ledger && cd ~/ledger
curl -sS -o rdap-example.com.json -D rdap-example.com.headers \
  https://rdap.verisign.com/com/v1/domain/example.com
sha256sum rdap-example.com.json | tee rdap-example.com.sha256
date -u +%Y-%m-%dT%H:%M:%SZ | tee rdap-example.com.retrieved
```

*Observed output:* **[You capture]**. If `curl` returns HTTP 429, you have hit a rate limit. A rate-limited server tells you to back off and retry later, so wait rather than hammering it. [github](https://github.com/letstool/http2rdap)

`example.com` is the domain IANA reserves for documentation. It is a public sample built to be looked up, so no real person's data is involved.

**Step 4: read the fields.**

```bash
jq '{name: .ldhName, status, events,
     nameservers: [.nameservers[].ldhName],
     signed: .secureDNS.delegationSigned,
     registrar_id: (.entities[] | select(.roles | index("registrar")) | .handle),
     roles_present: [.entities[].roles[]]}' rdap-example.com.json
```

**[Captured]** The values below come from a third-party page that reproduces Verisign's response for `example.com`. Your live run will have the same keys. The values may differ. [whoisxmlapi](https://whois.whoisxmlapi.com/rdap-endpoint-lookup)

| Field | Value in that capture | What it proves |
| --- | --- | --- |
| `ldhName` | `EXAMPLE.COM` | The name queried, in standard form |
| `registration` event | `1995-08-14T04:00:00Z` | Creation date, and the oldest the name can be. Copy date strings exactly. |
| `last update of RDAP database` | `2026-07-01T03:56:27Z` | **How old this snapshot is.** It dates the copy, not the domain. |
| `expiration` event | `2026-08-13T04:00:00Z` | A date earlier than today (2026-12-05) means: re-pull live before trusting it |
| Registrar entity | handle `376`, name `RESERVED-Internet Assigned Numbers Authority` | Where the name is rented. Here it is a reserved placeholder, not a shop. |
| `status` | three "client … prohibited" codes | Locks that block deletion, transfer and update |
| Name servers | `ELLIOTT.NS.CLOUDFLARE.COM`, `HERA.NS.CLOUDFLARE.COM` | Who *answers DNS* for the name |
| `roles_present` | registrar, plus a nested abuse contact whose name, phone and email are empty strings | **No registrant role appears at all** |

Two kinds of "nothing" show up here. The registrant role is *absent*. The abuse contact is *present but blank*. Neither tells you the registry holds no data. It tells you the public view omits it.

**Step 5: registry vs registrar data.** The registrar entity in this record contains only a handle, a name and blank contact slots. That matches the "thin" model, where the registry stores the domain, name servers, dates and registrar, while contact detail lives at the registrar. `.com` is a thin registry, which is why the record has no registrant. [Unverified for `.ph`: step 7 shows how to check.]

**Step 6: the failed path, and the corroboration that catches it.**

> **Wrong hypothesis (H1):** "The name servers identify who runs the site, so reading the record names the operator."  
> **Evidence that kills it:** two captures of the *same* Verisign record disagree on name servers. The Cloudflare capture above lists `ELLIOTT`/`HERA`. A second capture in a software project's documentation lists `a.iana-servers.net` and `b.iana-servers.net`, with DNS signing off. Creation date `1995-08-14T04:00:00Z` and the expiry string are the same in both. The registrar is the reserved IANA entry in the capture that includes it.  
> **What it corrects:** name servers *move*. They identify a DNS host, not a person. And the first capture you find may be stale. [github](https://github.com/letstool/http2rdap)

Only the first capture carries an internal timestamp, so the other capture is undated. Which one is current is **Unverified** until you pull it live. This is why Step 3 saves a time and a hash.

| # | Claim | Source URL | Retrieved | Capture | Status |
| --- | --- | --- | --- | --- | --- |
| 1 | `example.com` created `1995-08-14T04:00:00Z` | `https://rdap.verisign.com/com/v1/domain/example.com` | author 2026-12-05 via two reproductions; yours: `.retrieved` | yours: `rdap-example.com.json` + sha256 | Inference until your live pull matches |
| 2 | Registrar ID is 376 (reserved IANA entry) | same | same | same | Inference, then Confirmed on your pull |
| 3 | Name servers are Cloudflare's | same | same | same | Unverified: the two captures conflict |
| 4 | The registrant is X | none | none | none | **Not claimable:** the record has no registrant role |

**Overturn condition for row 1:** a live pull whose `registration` event differs from `1995-08-14T04:00:00Z`.

**Step 7: the same question for a `.ph` name.** For Philippine names, the TLD-level record sits in IANA's root zone database. **[Captured]** (contact blocks and addresses omitted on purpose, because proportionality applies even to organisations):

```bash
# Base image: debian:trixie; package: whois 5.6.3
whois -h whois.iana.org ph
```

```text
domain:       PH
organisation: PH Domain Foundation
nserver:      1.NS.PH <addresses omitted>
whois:
status:       ACTIVE
remarks:      Registration information: http://dot.ph
created:      1990-09-14
changed:      2026-08-05
```

*Observed output:* the excerpt above is from IANA's web gateway to the same record, which is a front end to that server. Your own transcript is the record of use. Your `changed:` line may differ.

Three things to read. IANA names PH Domain Foundation as the organisation, shows 1990-09-14 as the creation date, and leaves the `whois:` line empty. That blank line means IANA lists *no* port-43 server for `.ph`. Separately, Wikipedia says dotPH Domains Inc. is the official registry operating `.ph`, `.com.ph`, `.net.ph` and `.org.ph`. The sponsor named at IANA and the operator named by Wikipedia are different organisations, and how they relate is [Unverified]. [iana](https://www.iana.org/whois?q=ph)[Wikipedia](https://www.wikipedia.org/wiki/.ph)

Now the disagreement. Three directory pages give three answers for the `.ph` WHOIS server: `whois.dot.ph`, `whois.nic.ph`, and "no official server". The method "ask a directory site" gives the wrong answer at least twice here. Corroborating against IANA, the source that owns the TLD's published details, catches it. All three claims stay **Unverified**. IANA's blank line is **Confirmed** once your transcript reproduces it. [domaindetails.com +2](https://domaindetails.com/tlds/ph)

### Faded Example

**Question:** For a `.ph` domain, what is your next step to find registration data, and what labels do your claims get?

**Step 1 (done):** `whois -h whois.iana.org ph` returned the record above, with a blank `whois:` line. Sponsor: PH Domain Foundation.

**Step 2 (done):** Three directory sites name three different WHOIS servers. None is IANA.

**Step 3 (yours):** Which label does each directory claim get, and why?

**Step 4 (yours):** Before querying any server a directory named, which file or list do you check for an RDAP route to `.ph`? Write the command.

**Step 5 (yours):** One overturn condition for the claim "IANA lists no WHOIS server for `.ph`".

> [!question] Fill Steps 3–5, then open the answer
>
> > [!check]- Answer & Why  
> > **3.** All three directory claims are **Unverified**. They disagree with each other and none comes from the owner of the TLD's published details. Agreement among sites that copy one another would not fix that.  
> > **4.** The IANA bootstrap file, which maps TLDs to RDAP servers: `curl -s https://data.iana.org/rdap/dns.json | jq '.services[] | select(.[0] | index("ph"))'`. A match returns the server entry. No match returns nothing. The author did not retrieve this file, so whether `.ph` has an RDAP entry is **Unverified**. Many country-code TLDs offer only WHOIS, so a "no match" result would be unsurprising. It would not be a failure.  
> > **5.** Overturn: a later IANA pull showing a non-empty `whois:` line. This is why the capture records its retrieval time, since the record's `changed:` date shows it is edited over time. [whoisxmlapi](https://whois.whoisxmlapi.com/rdap-endpoint-lookup)

### Boundary Conditions & Failure Modes

| Failure | Symptom | Response |
| --- | --- | --- |
| **Stale copy** | Record has an expiry before today, or two copies disagree | Re-pull live. Trust the internal "last update" event only as snapshot age. |
| **No RDAP for the TLD** | Bootstrap has no entry (common for country-code TLDs) | Fall back to port-43 `whois` *only if IANA lists a server*. Otherwise stop and log it. |
| **Rate limit (HTTP 429)** | Server refuses repeated queries | Back off; do not loop |
| **Proxy registrant** | Registrant is a privacy service, not a person | Report it as a *proxy*. The real customer is not in the public record. |
| **Registrant ≠ operator** | A company name appears | It is paperwork. An agency, a registrar or a family member may hold the name for someone else. |
| **Un-redacting** | Temptation to use licensed history data | Out of scope. It fails the lawful, proportionate, purpose-bound test, and a CTF does not need it. |
| **Scope** | A real person's domain | CTF scope is retired challenges and fictional or consenting personas only. Stop. |

**Not covered here:** how registry data connects to certificates, history of DNS, or hosting. Those are the next units.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (15 minutes)  
> In your container, pull the RDAP record for `example.net` (the sibling reserved sample). Save and hash the capture. Produce three ledger rows with status labels, plus one overturn condition. Name two fields you expect to match `example.com`'s record in *kind*, and one you would *not* put a label above Inference on.
>
> > [!check]- Answer & Why  
> > The base URL is `https://rdap.verisign.com/net/v1/`, because Verisign serves `.net` as well as `.com`. The author did not retrieve `example.net`, so no values are given; your capture supplies them. Expect the same *kinds* of field: registrar entity, events, status codes, name servers. Creation date and registrar ID are slow-changing, so they suit rows labelled Confirmed after a live pull. The name servers are the field to hold at Inference or Unverified, per the failed path. The overturn condition names a specific differing value on a later pull. A claim of "registrant" would be wrong whatever you find, because the thin record has no registrant role to cite. [verisign](https://www.verisign.com/en_US/domain-names/registration-data-access-protocol/index.xhtml)

> [!question] Transfer: a novel case  
> A practice prompt says: "The flag is the name of the person who runs the site." Your RDAP pull shows a registrant organisation: a small web-design company. What label does "that company's owner runs the site" get, and what diagnostic evidence would you need to change it?
>
> > [!check]- Answer & Why  
> > **Inference** at best, and the claim "operator = this owner" is **Speculation** as stated. A design company typically registers names on behalf of clients, so the registrant being the agency fits both "agency runs the site" and "agency registered it for a client". Diagnostic evidence must *separate* those: for example, an earlier or later record showing a different registrant, or the site's own pages naming who operates it. Also check the requested answer format first (the ch00 habit). The prompt may want an organisation name, not a person. Because individuals' data carries RA 10173 weight, record only the field the question needs.

### Retention Anchors

**Decision triggers**

- Given a domain → get the **authoritative** server first (IANA bootstrap or root record), then query. Save and hash before reading.
- See "redacted" → read dates, registrar, status and name servers. Do not stop.
- See a registrant name → label it *registrant*, never *operator*.

**Invariants**

- A record is a **claim at a capture time**. Date it, and re-pull live before anything above Inference.
- The registry says who rents the name. It cannot say who is behind it.
- Absent is not blank, and blank is not empty at the registry.

**Common error traps**

- Trusting a directory site's WHOIS server over IANA's own record.
- Treating name servers as ownership.
- Quoting a snapshot's expiry date as current.
- Reaching for licensed history to un-redact a person's data.

## Certificate transparency and passive DNS

## Certificate transparency and passive DNS

### Advance Organizer

**Goal.** Given a parent domain and a question like "what hostnames exist under it?", produce a list of candidate subdomains from two sources that never contact the target. Label every candidate a **lead**, say what each source cannot prove, and stop inside a timebox.

**Refresher (ch04.it01).** A WHOIS/RDAP record tells you who registered a domain and when, but registrars often redact it. It describes the *registered* name (`example.ph`). It does not list the hostnames *under* it (`vpn.example.ph`).

**Terms, pre-trained.**

- **Subdomain**: a name added to the left of a registered domain, such as `vpn.example.ph`.
- **Certificate transparency (CT) log**: a public, append-only list of certificates that certificate authorities (CAs) have issued. Anyone can read it.
- **SAN (Subject Alternative Name)**: the list of hostnames a certificate claims. One certificate can name many hosts.
- **Passive DNS**: a database of DNS answers that sensors saw while watching ordinary resolver traffic, stored with first-seen and last-seen times. You query the database, not the target.

**When it applies.** The question is "what names exist or existed under X?" and you want to avoid sending the target a single packet.

**Novice timebox: 30 minutes total.** Spend 10 on CT, 10 on passive DNS, and 10 on corroboration and the ledger.

**Stop and re-triage if:**

- 15 minutes pass with no candidate beyond the parent domain.
- Your only support for a candidate is one source.
- You catch yourself typing `dig @<target's name server>` (see Boundary Conditions).

> [!question] Entry Prediction  
> A retired CTF prompt says: *"We forgot what our secret domain name was… it starts with `6a..`. Hint: the domain name is not bruteforcable."* You know the parent domain, `jctf.pro`. Before reading on, predict two things: (1) why does guessing names with `dig` fail, and (2) which public record might still contain the name?
>
> > [!check]- Answer & Why  
> > (1) The unknown part is a long label, 48 hex characters in the real challenge. With only the first 2 characters known, 46 unknown hex digits give $16^{46} = 2^{184}$ possibilities, so no wordlist or brute force can cover it. (2) A CA must log a certificate for that hostname, and CT logs are public. They are the one place a name can be *listed* without anyone having to guess it.

### Conceptual Why + Worked Example

**Why CT works.** Browsers distrust certificates that cannot be shown to be in public logs. A CA therefore submits each certificate and the log returns a signed receipt. Whoever deploys `secret.example.ph` with a public certificate has also published that name, usually without noticing. The diagram below shows the flow. No arrow reaches the target's servers.

```mermaid
flowchart LR
  O[Site owner requests certificate for a name] --> CA[CA issues certificate]
  CA --> L[Public CT log appends entry]
  L --> S[Search index such as crt.sh]
  S --> Y[You read: names, issuer, dates]
  R[Ordinary resolver traffic] --> P[Passive DNS sensor stores answers with first/last seen]
  P --> Y
  T[Target web server and name servers]
  Y -. you never contact .-> T
```

**Worked example: justCTF 2020, "Forgotten name" (retired; CTFtime task 14635).** Source: terjanq's writeup at <https://ctftime.org/writeup/25870>, retrieved 2026-12-05.

1. **Read the prompt for the answer it wants.** The answer form is a hostname beginning `6a`. [Confirmed: prompt text in the writeup.]
2. **Choose the technique, with the alternatives rejected.**
   - *Brute-force the label.* Rejected: the $2^{184}$ arithmetic above, and the hint says not to.
   - *WHOIS/RDAP.* Rejected: it describes `jctf.pro`, not hostnames below it.
   - *CT search.* **Chosen.** The trigger artifact is that other challenges from that CTF were hosted under `*.*.jctf.pro`, so a family of names under a known parent exists. [Confirmed: writeup.]
3. **Run the query.** Everything here is **base image Kali (kali-rolling), package `curl`, plus `jq`**. I could not run it successfully in my authoring sandbox, so no result rows are shown.

   

   ```bash
   # Base image: kali-rolling container. Packages: curl, jq. Record `curl --version | head -1` and `jq --version`.
   curl -s 'https://crt.sh/?q=%25.jctf.pro&output=json' | jq -r '.[].name_value' | sort -u
   ```

   Observed in my sandbox (Ubuntu 24.04.5, not Kali; curl 8.5.0; jq not installed): `curl: (6) Could not resolve host: crt.sh`. The sandbox blocks that host. Run this yourself and keep your own transcript. `%25` is a URL-encoded `%`, the wildcard crt.sh uses for "any label here". If your container also fails to resolve `crt.sh`, you have hit the stop-and-re-triage trigger. Check your container's DNS before suspecting the technique.
4. **Read the finding.** The writeup reports a listed name of the form `<48 hex characters>.web.jctf.pro`. [Confirmed: writeup. Not re-observed by me.]
5. **Decode.** Observed in my sandbox:

   

   ```bash
   # Base image: Ubuntu 24.04.5 (Debian-family; Kali equivalent: package `xxd`). xxd 2023-10-25, Python 3.12.3.
   L=6a7573744354467b633372545f6c34616b735f6f3070737d
   echo -n "$L" | wc -c          # 48
   echo -n "$L" | xxd -r -p      # justCTF{c3rT_l4aks_o0ps}
   echo -n "$L" | xxd -r -p | wc -c   # 24
   ```

   Each pair of hex digits is one byte, so 48 characters decode to 24 bytes, and `6a` is `j`. That is why the prompt's "starts with `6a`" works as a cue.
6. **Write the ledger row.**

| Claim | Source URL | Retrieved | Capture artifact | Status |
| --- | --- | --- | --- | --- |
| A CT listing for `jctf.pro` contained the hex-label hostname | <https://ctftime.org/writeup/25870> | 2026-12-05 | none saved | [Unverified]: I read the writeup and did not re-query crt.sh |

   On a live task you would save your own crt.sh result page, a hash of it, and the transcript.

### Faded Example

**Case: DEF CON CTF Quals 2019, "Can't Even Unplug It" (retired, solved offline).** Source: <https://oooverflow.io/archive/c/cant_even_unplug_it/>, retrieved 2026-12-05. The description says the team deployed a site on a `military-grade-secrets.dev` subdomain and got a certificate. The boss then wanted another name and finally "unplugged" the server. The archive's own notes say the *first* domain names are recoverable only via certificate transparency, and Hint 2 points to "a very reliable Internet time machine".

> [!question]  
> Fill in the four blanks, then check.
>
> 1. The first query is a CT search for ______ (what exact name pattern?).
> 2. A teammate says: "The certificate exists, so I'll just open the site." Why does that fail here? ______
> 3. The second source that corroborates content existed at some time is ______.
> 4. Write the status label for "the site was publicly reachable at some point" and one overturn condition. ______
>
> > [!check]- Answer & Why
> >
> > 1. A wildcard search on the parent: `%.military-grade-secrets.dev`. Subdomains are what you lack, so you search the parent.
> > 2. The server was unplugged. A certificate listing records that a name was *issued*, not that anything answers there now. This is the misconception the unit refutes.
> > 3. The Internet Archive's Wayback Machine. A capture proves a page existed at a time. It does not prove who wrote it (an archived page shows existence, not authorship).
> > 4. For example: **[Inference]** the site was reachable at some point, supported by a CT entry plus an archive capture. Overturn if the capture's recorded URL turns out to be a different name than the CT entry, because then the two sources describe different hosts.

### Boundary Conditions & Failure Modes

> [!warning] The failed path, named  
> **Wrong hypothesis: "A certificate for a name means a service is running there now."** The DEF CON 2019 case kills it. The names came from CT, the server was gone, and the content came only from an archive. A CT row records *issuance* (issuer, validity dates, log entry time). It never records a live service.

| Failure | Why it happens | What to do |
| --- | --- | --- |
| Wildcard certificate (`*.example.ph`) | One certificate covers every label, so no individual subdomain is named | Treat absence as *unknown*. Look at passive DNS instead. |
| Name missing from CT | Internal CAs, plain HTTP, and non-web services have no public certificate | Absent from CT does not mean the name does not exist. |
| Many names in one certificate | A SAN list can bundle unrelated hosts | Label each name a lead. Do not assume one organisation runs them all. |
| Passive DNS gap | Sensors only see traffic they sit on; a name nobody queried is not recorded | Treat the database as a sample, not a census. |
| Direct query to the target's name servers | `dig @ns1.<target>` and wordlist guessing send the target traffic its operator can log | That is **active** collection. Querying only through CT and passive DNS keeps you passive. |

**Second misconception: "any DNS query to the target's name servers is passive."** It is not. If you ask the target's own authoritative server, they see your address. A query through a public resolver reaches that server from the *resolver's* address. [Inference: general DNS behaviour; I did not test it here.] Brute-forcing names is still a stream of queries about the target. Keep it out of this procedure.

**Passive DNS access.** Every passive DNS service I know of needs an account or an application. [Unverified: current terms, check each provider.] That conflicts with the clean-browser-profile rule from earlier units. Use a dedicated research account that is not your personal one, and record it in the ledger.

**Data Privacy Act boundary (RA 10173).** Spiral from ch00.it01.

- A hostname for an organisation is normally not personal information.
- A hostname can embed a person's name, and certificate or passive DNS history can carry an email address. Those become personal information.
- Keep collection lawful, proportionate and tied to the stated CTF purpose, and stop at the leads. [Inference: not legal advice.]
- Run this only on retired challenge domains or domains you own or have written authority over. That includes a `.gov.ph` project domain.

**PH-specific sources, tied to the question each answers.**

| Question | Source | What it cannot tell you |
| --- | --- | --- |
| Who administers the parent? | `.gov.ph` registration has been handled by DICT since 3 Feb 2020, at dns.gov.ph [Confirmed: DOST-ASTI notice]. `.ph` is run by DotPH and the PH Domain Foundation [Confirmed: IANA record]. | The subdomains beneath it |
| What names were issued certificates? | CT search (this unit) | Whether any is live |
| Which names resolved, and when? | Passive DNS (this unit) | Content; names nobody queried |
| What did a page show then? | Archive captures | Authorship |

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Problem (SunshineCTF 2022, "Transparency", retired).** Prompt: *"…look where you might look at the cryptographic history of the sunshinectf.org domain! There's a Yeti in one and a Nimbus in another!"*  
> Source: <https://ctftime.org/writeup/36003>. Unassisted, write:  
> (a) the first query and what it searches;  
> (b) what "a Yeti in one and a Nimbus in another" plausibly refers to;  
> (c) the stop-and-re-triage condition and timebox.
>
> **Transfer.** A teammate writes: "crt.sh shows a certificate for `vpn.<domain>` issued last week, so their VPN is up." Reply with a status label, one second source you would use without touching the target, and an overturn condition.
>
> > [!check]- Answer & Why  
> > **(a)** A CT search on `sunshinectf.org` that returns every logged certificate for the name over time. The prompt's "cryptographic history" means the history of certificates. The writeup reports the flag in the identifiers of the certificate dated 18 November. [Confirmed: writeup. Not re-observed by me.]  
> > **(b)** [Inference] Yeti and Nimbus read as the names of CT logs. A certificate can be logged in more than one, so the same entry shows up in several places. [Unverified: I have not checked the logs' current status.]  
> > **(c)** Timebox about 15 minutes. If the first page of results gives no certificate with an unusual identifier, re-read the prompt and the listing's date range before widening the search.  
> > **Transfer:** Label it **[Inference]**, not [Confirmed]. Issuance does not mean the VPN is up. Corroborate with passive DNS first-seen and last-seen times for that name, or an archive capture. Overturn if passive DNS shows the name never resolved, or last resolved before the certificate was issued. Note that an *absent* passive DNS record would only be a sampling gap, not proof either way.

### Retention Anchors

**Decision triggers**

- Question is "what names exist under X?" → CT search on the parent first.
- Candidate found → label it a lead and find a second source before any stronger claim.
- A tool wants to contact the target's name servers → stop. That is active.

**Invariants**

- A CT row is a record of issuance at a time, not a service now.
- Passive DNS is a sample with first-seen/last-seen times.
- Every claim gets a ledger row with a status label.

**Error traps**

- Treating a wildcard as "no subdomains".
- Treating absence from CT or passive DNS as non-existence.
- Writing [Confirmed] for something you only read in a writeup.

*Next: ch04.it03 asks what you may and may not conclude when two names turn out to share infrastructure.*

## Attribution from shared infrastructure, and the co-tenancy trap

## Attribution from shared infrastructure, and the co-tenancy trap

### Advance Organizer

**Where this fits.** Chapter 4 teaches you to learn about a target from its infrastructure without touching it. Registration records (ch04.it01) and certificate transparency plus passive DNS (ch04.it02) gave you names and history. This unit adds the layer underneath: the numbered network address a name resolves to, and who runs the network around it.

**The problem it solves.** CTF questions often ask "who runs this site?" or "are these two sites related?" The tempting shortcut is "same IP, same owner." That shortcut is wrong often enough to cost you a flag and a false claim in a real report.

**Refresher (ch04.it02):** certificate transparency logs and passive DNS history let you find names and past resolutions without contacting the target. Both are evidence about *names*. This unit is about *addresses*.

**Three terms, defined once:**

- **IP address:** the numbered address a DNS answer gives you, such as `216.90.108.31`.
- **ASN (Autonomous System Number) and BGP prefix:** an ASN is the ID of one organisation's network as seen by the internet's routing system. A BGP prefix is a block of addresses, written like `216.90.108.0/24`, that the ASN announces as "reach these through me." The `/24` is CIDR notation for the block's size.
- **Co-tenancy:** many unrelated customers served from the same address or the same machine.

> [!warning] Provenance and what was not run  
> I could not reach a retired CTF archive I could verify for this topic. This unit therefore uses publicly published vendor reference data (Team Cymru's documentation example and Cloudflare's published IP ranges) and public lookup pages. The `whois`/`dig` commands below are the ones you run yourself. Their "observed output" is either quoted from the vendor's own documentation or from the offline Python check I ran (Ubuntu 24.04, Python 3.12.3). Where I did not observe output, the block says "your transcript". Do not paste someone else's output into your ledger as if you collected it. Capture your own.

> [!question] Entry Prediction  
> Two hostnames each resolve to an address inside AS13335, which belongs to Cloudflare. Before reading on, write down (a) whether that supports "the same person runs both sites," and (b) what the address would have to be for it to support that claim.
>
> > [!check]- Answer & Why  
> > (a) It does not support common ownership. The address belongs to Cloudflare's network, and Cloudflare fronts a huge number of unrelated customers. The IP tells you who runs the *network path*, not who runs the *site*. (b) You would need the address to sit in space that a single organisation runs and uses only for itself, plus other evidence (registration, certificates, content) that does not come from the IP at all. Even then, the IP only supports "this organisation runs this network," not "this person wrote this site."

### Intuition to Formalism (Concreteness Fading)

**Concrete.** An IP address is a street address. A single-owner house has one household at its address. A hosting provider is an apartment tower with hundreds of tenants at one street number. A content delivery network (CDN, a company that sits in front of websites and relays their traffic) is a giant postal sorting depot. Mail for thousands of unrelated businesses is handed to you at the depot's door, and the depot knows where each business really lives. You do not.

Learning that two businesses use "the same address" tells you almost nothing when the address is a tower or a depot.

**Representational.** Here is how an address maps up to a network owner, and where the trail stops:

```mermaid
flowchart LR
  H[Hostname] -->|DNS A record| IP[IP address]
  IP -->|longest matching prefix| P[BGP prefix]
  P -->|announced by| A[ASN and org name]
  A -->|runs the network| N{What kind of network?}
  N -->|self-operated| O1[Weak hint about the operator of the IP]
  N -->|hosting provider| O2[Many unrelated tenants]
  N -->|CDN edge| O3[Origin server hidden behind it]
  O2 --> X[STOP: ownership of the site is not shown by the IP]
  O3 --> X
```

Both unattributable branches end at the same stop. The IP to ASN step is a lookup, not a conclusion.

**Abstract invariant.** An IP address supports a claim about *whoever runs the network that address sits in*. It supports a claim about *whoever operates a particular site* only when diagnostic evidence from outside the IP (evidence that separates "same operator" from "same landlord") agrees.

**Infrastructure pivot vs attribution.** A *pivot* is using one infrastructure fact (an IP) to find other things connected to it, such as other hostnames. Pivoting produces *leads*. *Attribution* is a claim about who is responsible. A pivot result is never an attribution by itself.

### Worked Example: Reading an address that points at a CDN

**Question (answerable form):** "Do the hostnames on these two bgp.he.net records plausibly share an operator, yes or no, with a status label?" **Timebox:** 15 minutes for a novice. **Stop and re-triage if** any single step passes 6 minutes, or if step 3 shows a CDN range (then the IP route is closed and you switch to diagnostic evidence from step 5).

**Artifacts (public records, read-only; hostnames omitted because they add nothing and these are not CTF targets):**

- Record 1 (bgp.he.net DNS page): addresses `104.26.8.18`, `104.26.9.18` and `172.67.70.179`, with `104.26.8.18` mapped to prefix `104.26.0.0/20`, origin AS13335 Cloudflare, Inc.
- Record 2 (bgp.he.net DNS page): addresses `104.21.12.32` and `172.67.131.237`, mapped to AS13335 Cloudflare, Inc.

**Step 1. Resolve and record the address.** Alternative rejected: guessing from the page's look. A site's appearance is not infrastructure evidence.

**Step 2. Map each address to prefix and ASN.** Run it yourself in a disposable container:

```bash
# Base image: debian:bookworm (or kali-rolling), run as: docker run --rm -it debian:bookworm bash
apt-get update && apt-get install -y whois bind9-dnsutils python3
dpkg-query -W whois bind9-dnsutils python3     # record the versions you got in your ledger
whois -h whois.cymru.com " -v 216.90.108.31"   # Team Cymru's own documented example IP
```

**Observed output (quoted from Team Cymru's published documentation, not collected by me):**

```
AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name
23028 | 216.90.108.31 | 216.90.108.0/24 | US | arin | 1998-09-25 | TEAM-CYMRU - Team Cymru Inc., US
```

**Your transcript:** run the same command on `104.26.8.18` and paste your output. The leading space inside the quotes stops your local `whois` client from swallowing the flags. Needs outbound TCP 43 to `whois.cymru.com`. If your network blocks it, the same service answers over DNS: `dig +short 18.8.26.104.origin.asn.cymru.com TXT` (octets reversed, per the vendor's documented form). Free tools only, no licence needed.

**Step 3. Test the range against what the network owner publishes.** Alternative rejected: trusting an ASN *name* alone. An ASN lookup answers "who announces this," but Cloudflare publishes its own address list, which is stronger. I took the ranges from cloudflare.com/ips (page marked "Last updated: Sep 28, 2023"; [Unverified] whether it has changed since, so re-fetch it for any real use) and ran an offline membership check:

```bash
# Base: any Debian/Kali container with python3 (author ran on Ubuntu 24.04, Python 3.12.3; stdlib only, same result elsewhere)
python3 /tmp/cf_check.py
```

**Observed output:**

```
104.26.8.18     in_published_cloudflare_range=True 104.24.0.0/14
104.21.12.32    in_published_cloudflare_range=True 104.16.0.0/13
172.67.70.179   in_published_cloudflare_range=True 172.64.0.0/13
172.67.131.237  in_published_cloudflare_range=True 172.64.0.0/13
216.90.108.31   in_published_cloudflare_range=False
```

The script is just `ipaddress.ip_address(a) in ipaddress.ip_network(cidr)` over the 15 published IPv4 ranges. All four addresses from the two records sit in Cloudflare edge space, so these are Cloudflare's addresses, not the sites' own. The `216.90.108.31` row is your control: it correctly fails.

**Step 4. Name the competing hypotheses.**

- **H1:** one operator runs both sites.
- **H2:** two unrelated Cloudflare customers.
- **H3:** related sites using the same CDN by habit.

The IP evidence fits all three equally, so it is not diagnostic.

**Step 5. Seek diagnostic evidence, not more IPs.** These come from a different path than the address itself:

- the registrant data in RDAP, if not redacted (ch04.it01);
- certificate names in CT logs (ch04.it02);
- content and contact strings you can capture and hash.

**Caution on certificates:** historically, Cloudflare's shared certificates listed many unrelated customers' hostnames in one certificate. A shared certificate is only diagnostic if you check it was not a pooled CDN certificate. [Inference, from long-standing CDN practice; verify the certificate's issuer and subject in your own capture.]

**The failed path.** The wrong hypothesis was: "both resolve into AS13335, so they are one operator." The evidence that kills it is step 3: the addresses are in the CDN's own published ranges, so the match reflects the CDN's customer base, not the sites' ownership. It corrects the misconception "same IP, same owner."

**Status for this question:** same operator = **Unverified** (no diagnostic evidence collected). Overturn condition: a certificate or registration record that names the same non-CDN party for both.

### First-Principles Mechanism & Misconceptions

**Why it works this way.** DNS answers are cheap to point anywhere. One IP can serve many hostnames because the web server reads the requested name from the HTTP request (the `Host` header) or the TLS handshake (the name the client asks for) and picks the right site. That is the mechanism of shared hosting and CDNs. The address says "this machine or network"; the name says "which site." One address, many names, many owners.

**A second wrinkle: ASN data can disagree with itself.** The same bgp.he.net record for `172.67.70.179` shows prefix `172.67.64.0/20` under AS13335 *and* the broader `172.67.0.0/16` under a different AS (AS52925). [Inference] Routing uses the most specific matching prefix, so the narrower one wins. Both answers appear in data sources, so always record which prefix you used.

> [!question] Misconception 1: Predict  
> Someone says: "Reverse-IP lookup (a service that lists every hostname seen on an IP) returned 40 domains for this address, so all 40 are run by our target." Predict what is wrong.
>
> > [!check]- Answer & Why (Refute → Repair)  
> > **Refute:** the list proves only that those names were seen resolving to that address. On shared hosting or a CDN, the 40 can be 40 customers. **Repair:** first check the prefix and ASN to learn what kind of network it is. If it is a CDN range or a hosting provider, treat the list as a set of *leads* and demand diagnostic evidence per name.

> [!question] Misconception 2: Predict  
> "The site is behind a CDN, but the CDN address tells us the server is in the country the CDN's address maps to." Predict what is wrong.
>
> > [!check]- Answer & Why (Refute → Repair)  
> > **Refute:** a CDN address is the *edge* (the relay that answers visitors). The *origin server* behind it can be anywhere, and the CDN exists to hide it. **Repair:** do not place or attribute the origin from an edge address. Look for the origin from non-edge evidence (historic DNS, certificates), and label any such finding **Inference** until corroborated.

**Boundary conditions.** The IP-to-ASN lookup is solid for "who announces this block." It is weak for "who runs the site." It fails entirely against a CDN edge for origin discovery.

**Philippine boundary and the Data Privacy Act.** Philippine address space is allocated through APNIC (the regional registry for Asia-Pacific), so expect `apnic` in the registry column rather than `arin`. A residential subscriber's IP can count as personal information under RA 10173 when it can be tied to an identifiable person. Mapping an address to an ISP's ASN is a lawful, proportionate step for a stated purpose. Trying to resolve an address to an individual subscriber is not something an open-source method can or should do. Only the ISP holds that, and it is released through lawful process. In this course, work only with retired challenges and fictional or consenting personas, and stop at the network owner.

### Contrasting Cases

| Case | Artifact | What the IP supports | What it does not |
| --- | --- | --- | --- |
| **Self-operated network** (real) | `216.90.108.31` → AS23028, prefix `216.90.108.0/24`, TEAM-CYMRU, allocated 1998-09-25 (Team Cymru's documented example) | The organisation named announces this block; a weak hint that it runs hosts here | That any given site on it is theirs if they lease space |
| **CDN edge** (real) | `104.26.8.18`, `104.21.12.32` → Cloudflare's published ranges (offline check above) | The address is a Cloudflare edge | Anything about the origin or the site's operator |
| **Shared hosting provider** (pattern, no specific data) | One address, a hosting provider's ASN, many hostnames in a reverse-IP list | That all those names were served from this provider | Common ownership of the names |
| **Non-example** | Reverse-IP list used as a roster of "the target's sites" | Nothing: this is a lead list | Attribution |

**What varies:** who owns the address block and what the block is used for. **What stays fixed:** the IP never names the site's operator. Only evidence that does not come from the IP can.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> In your own words, explain why two unrelated sites can legitimately resolve to the same IP, and name the two request-level fields a server uses to tell them apart.
>
> > [!check]- Answer & Why  
> > A server (or CDN edge) can host many sites on one address and choose which to serve using the name in the HTTP `Host` header and the name in the TLS handshake. The address names the machine or network, not the site. Without that selection step, shared hosting and CDNs could not exist.

> [!question] 2. Discrimination  
> You get these two findings. Which supports common ownership of two sites, and which only supports "same landlord"? (a) Both hostnames resolve into the same hosting provider's `/24`. (b) Both hostnames appear in one non-pooled certificate requested by one organisation, and an unredacted registration record names that organisation for both.
>
> > [!check]- Answer & Why  
> > (a) is only "same landlord": a hosting provider's block holds many tenants. (b) is diagnostic evidence from paths other than the IP, and it supports common control, though you should still verify the certificate was not a pooled CDN one. The difference is whether the evidence could look different if the sites had different owners.

> [!question] 3. Novel transfer  
> A Philippine ISP's customer address maps to `apnic`, an ASN, and a /22 block. A teammate proposes "find who the subscriber is." State what you can claim, what you cannot, and the Data Privacy Act reason.
>
> > [!check]- Answer & Why  
> > You can claim the address sits in a named ISP's network (**Confirmed** at the ASN level, via the prefix you recorded). You cannot claim anything about an individual: the ISP alone holds subscriber records, released through lawful process. Pursuing it would be collection beyond a lawful, proportionate, purpose-bound need and risks processing personal information of a real person. In a CTF, use only fictional or consenting personas.

> [!question] 4. Spiral link (ch01.it02, ch04.it01, ch04.it02)  
> Write the competing hypotheses and one overturn condition for "Site A and Site B are run by the same person," given both sit behind the same CDN. Name which earlier chapter-4 evidence would be diagnostic.
>
> > [!check]- Answer & Why  
> > H1: same operator. H2: unrelated customers of the same CDN. H3: related by habit but different operators. Overturn: an unredacted RDAP registrant, or a non-pooled certificate, naming different organisations for the two. RDAP (ch04.it01) and certificate transparency (ch04.it02) are diagnostic because they come from a different collection path than the address.

### Retention Anchors

- **Primitives:** IP → prefix → ASN → network owner. Each hop is a lookup; none is a verdict.
- **Causal edge:** one address serves many names (via `Host` and TLS name), so the address cannot identify the site's operator.
- **Edge ≠ origin:** a CDN address is the relay; the origin is hidden by design.
- **Pivot ≠ attribution:** a reverse-IP list is a set of leads.
- **Refuted:** "same IP means same owner" and "a CDN address reveals the origin."
- **Control habit:** always run a known non-match through the same check (here `216.90.108.31` correctly returns `False`).
- **Ledger row to write:** claim, source URL, retrieval time, capture artifact (transcript, hash), status label. Record the prefix you used and the published-range page date.
- **Stop and re-triage:** any step beyond 6 minutes, or a CDN/hosting range at step 3.

## Chapter 4 Synthesis: Infrastructure Reconnaissance

This chapter has one habit running through all three units: **every lookup returns a claim captured at a time, and no single claim is a verdict.** Registration records, certificate rows, passive DNS samples and IP-to-ASN hops each narrow the search. None of them names the person behind the infrastructure.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    D["Target domain"] --> B["IANA bootstrap or root record: find the authoritative server"]
    B --> R["WHOIS / RDAP record: save and hash before reading"]
    R --> RED{"Registrant redacted?"}
    RED -->|"yes"| F["Read dates, registrar, status, name servers"]
    RED -->|"no"| L1["Label the name: registrant, never operator"]
    F --> L1
    L1 --> CLAIM1["Claim = record at a capture time. Registry says who rents the name, not who is behind it"]

    D --> CT["CT search on the parent domain"]
    CT --> NAMES["Candidate names = leads: issuance records, not live services"]
    D --> PDNS["Passive DNS: sampled, with first-seen / last-seen"]
    NAMES --> SECOND["Find a second source before any stronger claim"]
    PDNS --> SECOND
    SECOND --> IP["Resolved IP address"]

    IP --> HOP["IP to prefix to ASN to network owner: each hop is a lookup, none is a verdict"]
    HOP --> CO{"Shared or CDN range?"}
    CO -->|"one IP serves many names via Host and TLS name"| PIV["Reverse-IP list = pivot leads, not attribution"]
    CO -->|"CDN address"| EDGE["Edge is the relay. Origin is hidden by design"]
    PIV --> CTRL["Run a known non-match through the same check"]
    EDGE --> CTRL

    CLAIM1 --> LEDGER["Ledger row: claim, source URL, retrieval time, capture artifact, status label"]
    SECOND --> LEDGER
    CTRL --> LEDGER
    LEDGER --> LIVE["Re-pull live before anything above Inference"]
    NS["Tool wants to contact the target's name servers"] -.->|"STOP: that is active"| CT
```

**How to read it:** the three branches (registration, names, hosting) are separate evidence streams. They only meet at the ledger, and each carries its own limits with it. The registration branch caps at "who rents the name", the names branch caps at "this name was issued or seen", and the hosting branch caps at "this network carries it". Joining them for a stronger claim requires a second independent source and a live re-pull.

### Side-by-Side Discrimination Table

| Confusable pair | Use **A** when… | Use **B** when… | Failure mode if you swap them |
| --- | --- | --- | --- |
| **Registrant** vs **operator** | A name appears in a registration record. Write *registrant*. | You have independent evidence of who runs the service (not the registry). | Treating the person who rents a name as the person running the site. |
| **Authoritative server** vs **directory site's WHOIS server** | You start any lookup: go to IANA's bootstrap or root record first. | Only as a convenience cross-check, never as the source of record. | Trusting a directory site's WHOIS server over IANA's own record. |
| **Redacted** vs **stop** | A field is redacted: keep reading dates, registrar, status, name servers. | You have read all the unredacted fields and logged them. | Stopping at "redacted" and losing the usable fields. Or buying licensed history to un-redact a person's data. |
| **Absent** vs **blank** vs **empty** | A field is *absent* from the record (not returned). | A field is *blank* in the response. Note that blank is not empty at the registry. | Reading "no value shown" as "nothing registered". |
| **Name server** vs **ownership** | You want to know who handles DNS for the name. | Never. Name servers are not an ownership signal. | Equating a DNS provider with the owner of the domain. |
| **CT row** vs **live service** | You want to know what names have had certificates issued under a parent. | You have a current, second-source observation that the host answers. | Reading a historical issuance as "this service is up now". |
| **CT / passive DNS (passive)** vs **contacting name servers (active)** | You search logs or sampled datasets without touching the target's infrastructure. | Only with explicit authorization and a changed scope. A tool that wants to query the target's name servers is active, so stop. | Quietly crossing from passive to active reconnaissance. |
| **Wildcard certificate** vs **"no subdomains"** | You see `*.example` in CT: the subdomains are hidden, not absent. | You have positive evidence (other sources) that none exist. | Treating a wildcard as "no subdomains", or absence from CT or passive DNS as non-existence. |
| **Lead** vs **Confirmed** | A candidate came from one source or a writeup. Label it a lead. | A claim you observed yourself and reproduced with a capture artifact. | Writing [Confirmed] for something you only read in a writeup. |
| **Edge address** vs **origin address** | The IP belongs to a CDN or hosting range: it is the relay. | You have evidence of the origin from outside the CDN path. | Believing a CDN address reveals the origin. |
| **Pivot** vs **attribution** | You list other names on an IP (reverse-IP) to generate leads. | You have corroboration beyond co-hosting that links the operators. | "Same IP means same owner" (the co-tenancy trap). |
| **Snapshot** vs **current** | You need a dated claim for the ledger: record the capture time. | You need a present-tense statement: re-pull live first. | Quoting a snapshot's expiry date as current. |

### Interleaved Practice Set

> [!question] **Problem 1: The tidy-looking handoff**  
> A teammate hands you notes on `shop-example.test`. They wrote: *"WHOIS registrant is REDACTED, so it is a dead end. Name servers are at a large CDN/DNS provider, so the CDN company owns the domain. The IP is in that provider's range, so the origin server is that IP."*  
> Identify every reasoning error, and say what you would do instead as your first three moves.

> [!check]- Answer & Why  
> **Errors (three, one per unit idea):**
>
> 1. *"Redacted = dead end."* Redaction hides personal fields only. Dates, registrar, status and name servers are still readable and still useful.
> 2. *"Name servers = owner."* Name servers show who handles DNS, not who owns the name. The registry says who rents the name, and it cannot say who is behind it.
> 3. *"CDN IP = origin."* A CDN address is the edge (the relay). The origin is hidden by design, so this IP cannot identify the operator or the origin.
>
> **First three moves:**
>
> 1. Get the authoritative server from IANA's bootstrap or root record, query it, and save and hash the response before reading it.
> 2. Read the unredacted fields (dates, registrar, status, name servers) and log them as a dated claim, with any named party labelled *registrant*.
> 3. Run a CT search on the parent domain for candidate names, and label whatever you find a lead.
>
> **Why:** each wrong conclusion treats a lookup result as a verdict. The correct approach keeps every result at the level of claim it supports.

> [!question] **Problem 2: Old certificate, new confidence**  
> CT shows a certificate for `vpn.corp-example.test` issued 14 months ago. A passive DNS sample shows that name resolving, with a *last-seen* date 9 months ago. Your colleague wants to write in the report: *"[Confirmed] Company runs a live VPN gateway at this name."* The same search also shows a wildcard certificate for `*.corp-example.test`, and they add: *"so there are no other subdomains."*  
> What status label do the two findings deserve, and what would you need before upgrading either claim?

> [!check]- Answer & Why  
> **VPN claim:** label it [Lead] (at best a dated observation). A CT row records issuance at a time, not a service now. Passive DNS is a sample with first-seen and last-seen times, and the last-seen date is 9 months old. Neither shows the host is up today.  
> **Upgrade path:** find a second, independent source, then re-pull live (within scope and still passive where required) before claiming anything above Inference. Record the capture artifact and retrieval time in the ledger.  
> **Wildcard claim:** wrong. A wildcard certificate means individual names are not listed in CT. It says nothing about whether subdomains exist, and absence from CT or passive DNS is not non-existence.  
> **Why:** the common thread is that indirect records have blind spots. Silence in a dataset is not evidence of absence.

> [!question] **Problem 3: Forty neighbours**  
> You resolve a suspect domain to one IP. A reverse-IP lookup lists 40 domains, one of which belongs to a company you were told is "connected" to the suspect. Your draft ledger row says: *"Suspect and Company share an IP, therefore the same operator. [Confirmed]."*  
> You also saved a registration record's expiry date from your notes last week and plan to write "expires next month."  
> (a) Fix the ledger row. (b) Fix the expiry statement. (c) What control would you run before trusting your prefix check, and what should it return?

> [!check]- Answer & Why  
> **(a)** Rewrite as a lead: the two names co-resolve to one address, which is a pivot, not attribution. One address serves many names (selected by the `Host` header and TLS name), so the address cannot identify the operator. Set the status to [Lead], and find corroboration beyond co-hosting. Record claim, source URL, retrieval time, capture artifact (transcript, hash), the prefix you used, and the date of the published-range page.  
> **(b)** A snapshot is a claim at a capture time. Re-pull the record live, then write the expiry date with its new retrieval time. Until then, say "as of [capture date], the record showed…".  
> **(c)** Run a known non-match through the same prefix-membership check. In this chapter's example, `216.90.108.31` correctly returns `False`. If a control that should fail returns `True`, your check is broken and every positive result is suspect.  
> **Why:** co-tenancy produces many false links, and stale data produces false facts. Controls and dating are the two cheap defenses.

> [!question] **Problem 4: The helpful tool**  
> You paste a domain into a recon tool. Its "full discovery" mode would contact the target's own name servers to enumerate names, and it also offers a one-click "unmask owner" button that buys licensed historical WHOIS records.  
> (a) What do you do about each feature? (b) You hit step 3 of your triage and the IP sits inside a CDN range, and you are now 8 minutes into that step. What does the chapter's rule say?

> [!check]- Answer & Why  
> **(a) Name-server enumeration:** stop. A tool that wants to contact the target's name servers is active, and this chapter's work is passive. Use CT search on the parent and passive DNS instead.  
> **(a) "Unmask owner":** do not use licensed history to un-redact a person's data. Redaction is a deliberate protection, and the registry cannot name who is behind a domain anyway. Work with the unredacted fields (dates, registrar, status, name servers) and independent evidence.  
> **(b)** Stop and re-triage. The rule is: any step beyond 6 minutes, or a CDN/hosting range at step 3, triggers re-triage. Here both conditions hold. Log what you have as leads, note that the edge is not the origin, and choose a different pivot.  
> **Why:** the speed a tool offers is not worth breaking scope or privacy boundaries. Time-boxes and stop triggers keep you from sinking effort into a dead pivot.

### Novel Transfer Challenge

> [!question] **Scenario: The pop-up charity**  
> You are asked to assess `relief-fund-example.test`, a donation site that appeared two weeks ago and is being shared on social media. You have 20 minutes, no authorization to touch the site or its infrastructure beyond passive sources, and you must hand over a ledger of what is and is not supported.  
> What you find:
>
> - The authoritative registration record (pulled from IANA's pointer, saved and hashed) shows a registrar, a creation date 16 days ago, a status, two name servers at a hosting company, and a redacted registrant.
> - CT shows two certificates for the parent: one for `relief-fund-example.test`, one for `donate.relief-fund-example.test`. Both were issued 15 days ago.
> - Passive DNS shows both names resolving to one IP (first seen 15 days ago, last seen 3 days ago).
> - That IP's prefix belongs to a mass-hosting provider. A reverse-IP list shows 200+ unrelated names, including two that imitate well-known charities.
> - A blog post you found says "the same gang runs all the fake charity sites on this host."
>
> Write the ledger: at least five rows, each with a claim, a status label ([Lead], [Inference] or [Confirmed]), and the evidence limit. Then state in two sentences what you may and may not conclude about *who runs the site*.

> [!check]- Answer & Why  
> **Ledger (example answer):**
>
| # | Claim | Status | Source / capture | Limit |
| --- | --- | --- | --- | --- |
| 1 | The domain was created 16 days ago, with the listed registrar, status and name servers. | [Confirmed] (for the capture time) | Authoritative record via IANA pointer; saved and hashed; retrieval time logged | A claim at a capture time. Re-pull live before stating present status. |
| 2 | The registrant is redacted. | [Confirmed] (as a fact about the record) | Same record | Redaction hides identity, and the registry cannot name who is behind the site anyway. Do not label any later name *operator*. |
| 3 | Certificates were issued for the parent and `donate.` 15 days ago. | [Confirmed] (as issuance records) | CT search results saved | Issuance is not a live service. Absence of other names is not non-existence. |
| 4 | Both names resolved to one IP between 15 and 3 days ago. | [Inference] | Passive DNS sample with first/last seen | A sample, not complete. It says nothing about now without a live re-pull. |
| 5 | The IP sits in a mass-hosting provider's prefix. | [Inference] | IP to prefix to ASN lookup; prefix and published-range page date recorded; known non-match control returned False | Network owner is not site operator. |
| 6 | Two imitation-charity names share the IP. | [Lead] | Reverse-IP list | A pivot from co-tenancy. The address serves many names, so this proves nothing about common operators. |
| 7 | "The same gang runs all fake charity sites on this host." | [Lead] (unverified secondary) | Blog post, URL and retrieval time | Read in a writeup, not observed. Never write [Confirmed] for it. |
>
> **Conclusion (two sentences):** You may state that the domain is new, was certificated within a day of registration, resolved to a shared mass-hosting address, and has a redacted registrant. You may not state who runs it, that it is linked to the imitation sites, or that it is live now, because the registry shows only who rents the name, shared-hosting adjacency is a lead and not attribution, and every dated record needs a live re-pull before anything above Inference.
>
> **Why this works:** it uses all three units in one pass. It starts from the authoritative record and reads past the redaction. It treats CT and passive DNS as dated, incomplete leads, and it handles the shared IP as a pivot rather than a verdict. It stays passive throughout, and the ledger keeps each claim at the level of evidence behind it.


# Personas and Philippine Public Records

## Handle pivoting and identity collision

## Handle pivoting and identity collision

### Advance Organizer

**Goal.** Start from one string you found inside an artifact, turn it into a short list of searches, and decide which hits are the same person and which are a different person who happens to use the same string. Every accepted link gets a ledger status.

**Three new terms.**

- A **selector** is a value that points at a person or account: a handle (username), an email pattern such as `firstname.lastname@`, or a phone number. In the Philippines that last one looks like `+63 9XX XXX XXXX`.
- A **pivot** is a new query built from one selector, to find where else it appears.
- An **identity collision** is when the same selector belongs to two different people. Common names and handles collide constantly.

**Prerequisites in one line each.**

- Competing hypotheses and overturn conditions (ch01.it02): write down what else could explain the evidence, and what observation would kill your answer.
- Passive collection and the Data Privacy Act boundary (ch00.it01): read only what is public, and work on fictional or consenting personas.
- The evidence ledger and its status labels (ch00.it02): claim, source URL, retrieval time, capture, and Confirmed / Inference / Speculation / Unverified.

**Use this when** an artifact hands you a string, such as an image field, a profile, or a challenge prompt, and the question asks about "the person behind it".

**Timebox for a novice: 25 minutes per handle.** About 5 to anchor and generate pivots, 10 to collect and capture, and 10 for the collision test and ledger.

**Stop and re-triage if:**

- 8 minutes pass and you have nothing beyond the anchor.
- More than 5 candidate accounts appear, because the collision surface has outgrown the question.
- Any step needs a login, a message to someone, or a follow request. That is active collection, so stop.

**Artifact used.** The TryHackMe **OhSINT** room. It is a free, permanent training room built around a fictional persona, not a live competition. Public write-ups agree on its starting point: the task file is a standard Windows XP wallpaper image, and its Copyright field holds a username, the handle the persona reuses across the internet. [dev](https://dev.to/kkaosninja/tryhackme-ohsint-room-walkthrough-j32)[cipherssecurity](https://cipherssecurity.com/?p=19938)

I could not load the live accounts from my environment. Everything I attribute to the room is labelled `[Unverified here]`. Open the accounts yourself, capture them, and let your capture override anything I say.

---

> [!question] Entry Prediction  
> You read the handle `OWoodflint` from an image and search it. A second platform has an account `owoodflint` with a few posts. A teammate says "same handle, so same person, log it as Confirmed."  
> Name two ways this could be wrong that the teammate has not ruled out.

> [!check]- Answer & Why
>
> 1. **The two accounts may belong to different people.** Each platform keeps its own list of names, and whoever registers an unclaimed name first owns it. Nothing links an `owoodflint` on one site to an `owoodflint` on another.
> 2. **Your search string is a guess about structure.** A handle built as initial + surname (`o` + `woodflint`) is a pattern many people share, so it is *more* likely to collide, not less.
>
> A match on the string alone shows that two accounts share a string. It does not tell you the person is the same. In this unit the highest status a handle-only match can earn is **Inference**.

---

### Conceptual Why + Worked Example

**Why the procedure works.** A handle is a name tag, not an identity. You treat "same person" as one hypothesis and "different person, same string" as its rival (ch01.it02). Then you choose evidence that **distinguishes** them. Evidence that fits both rivals, like a shared string, proves nothing.

```mermaid
flowchart TD
  A["Anchor artifact<br/>(image field, profile, prompt)"] --> B["Selector<br/>(handle / email pattern / phone)"]
  B --> C["Pivot queries<br/>(quoted, site:, intitle:)"]
  C --> D["Candidate accounts"]
  B --> E["Write discriminating attribute<br/>BEFORE opening candidates"]
  D --> F{"Does the attribute<br/>distinguish same-person<br/>from other-person?"}
  E --> F
  F -->|"matches, hard to share by chance"| G["Link: Inference<br/>(+ overturn condition)"]
  F -->|"contradicts a stable attribute"| H["Reject: collision"]
  F -->|"only weak or movable attributes"| I["Unverified"]
```

**Worked example: OhSINT, one handle.**

**Step 1. Anchor the selector in a capture.**  
Why: the string must come from the artifact, and you must be able to show where. Per the published write-ups, the room's handle sits in the image's Copyright field.

```bash
# Base: Kali or Debian container. Install: sudo apt install libimage-exiftool-perl
# Record the version in your transcript: exiftool -ver
# IMG = the task file you downloaded from Task 1 (use whatever name it has)
exiftool -Copyright "$IMG"
```

Reported output in public write-ups: the field reads `OWoodflint`. [Unverified here: I did not run this on the file. Your transcript is the evidence.] Write-ups report that searching this name turns up three profiles: Twitter, GitHub and a personal blog. [dev](https://dev.to/christinecdev/ohsint-complete-ctf-writeup-for-try-hack-me-beginners-2a4p)

Rejected alternative: treat the Copyright string as a real photographer's name. EXIF fields are self-asserted and editable, so it is only a string the file carries. Ledger status: Confirmed that the file carries it, with a capture of the field. Whether it names a person stays Unverified.

**Step 2. Generate pivots with a script, not by memory.**  
Why: typing variants by hand drifts, and you cannot reproduce it later.

```bash
#!/usr/bin/env bash
# pivots.sh HANDLE -> distinct query strings to TYPE into a search engine by hand
h="$1"
low=$(printf '\%s' ''$h" | tr '[:upper:]' '[:lower:]')           # handles are usually case-insensitive
guess=$(printf '\%s' ''$low" | sed -E 's/^(.)(.{3,})$/\1.\2/')   # HYPOTHESIS: initial + surname
{
  printf '"%s"\n' "$low"
  printf '"%s"\n' "$guess"
  printf '"%s" site:github.com\n' "$low"
  printf '"%s" site:x.com\n' "$low"
  printf '"%s" intitle:"%s"\n' "$low'' ''$low"
} | sort -u
```

Observed (Ubuntu 24.04.5 container, GNU bash 5.2.21, GNU sed 4.9, coreutils 9.4). I did not run it on Kali itself. The script uses only shell builtins and coreutils, so a Debian or Kali image should print the same lines; if yours differs, trust yours.

```text
$ ./pivots.sh OWoodflint
"o.woodflint"
"owoodflint"
"owoodflint" intitle:"owoodflint"
"owoodflint" site:github.com
"owoodflint" site:x.com
```

The second line is a guess that the handle means "O. Woodflint". That guess is a hypothesis, not a finding. The quoted-phrase and `site:` operators come from ch02.it01: write them from the artifact, and each query tests one hypothesis. The script prints query text only and sends nothing to anyone, which keeps this step passive. Rejected alternative: run a tool that fires requests at hundreds of sites. That adds dozens of candidates and so more collisions, and its "found" results come from the next step's weakness.

**Step 3. Write the discriminating attribute before opening candidates.**  
Why: if you look first, you will unconsciously choose whatever attribute fits.

Ranking by how easily a stranger could also show the attribute:

- **Weak:** avatar, display name, bio wording, current city.
- **Strong:** a link that two profiles both point to, or a rare string the artifact itself carries.

Pre-register a pair: *"if the Twitter and blog accounts link to each other, same person; if neither mentions the other, stay Unverified."*

---

### Faded Example

> [!question] Fill the missing steps  
> Use the OhSINT facts reported by public write-ups. A tweet by the persona gives a Wi-Fi access point identifier (BSSID) that a geolocation database places in London, and the blog says the persona is in New York. The room's own question treats New York as a holiday. [Unverified here: I did not load either account.]  
> [medium](https://medium.com/@aathilducky/digital-forensics-exploring-ohsint-techniques-a-tryhackme-room-walkthrough-b2af1fe2c293)  
> A student writes: *"Twitter says London, blog says New York, so they are different people. Collision, reject."*
>
> Fill in:  
> (a) What kind of attribute is "current city"?  
> (b) What status does the rejection deserve?  
> (c) What would you check instead, and what would overturn a same-person link?

> [!check]- Answer & Why  
> (a) **Weak and movable.** People travel, so a different city is *consistent with* both rivals. It does not distinguish them, so it cannot be diagnostic evidence.  
> (b) **Unverified, not "reject".** The student treated a non-diagnostic fact as diagnostic. This is the failed path of this unit: a real artifact where a location mismatch looks like a collision and is not one.  
> (c) Check for **reciprocal links** between the accounts, or a shared contact string. Write the overturn condition up front: "if the blog states a stable fact about the person that the Twitter account directly contradicts (not merely a different place), reject." Without a hit on that test, the link stays **Inference**.

---

### Boundary Conditions & Failure Modes

**Failed path, stated plainly.**

- **Wrong hypothesis:** "The same username on two platforms means the same person."
- **What kills it:** a stable, hard-to-share attribute that disagrees between the two accounts.
- **Misconception corrected:** a unique-looking handle cannot collide.

Platform namespaces are separate, and anyone may take a free name. People also build handles from the same recipe (initial + surname), and impersonators copy handles on purpose. Distinctiveness lowers the odds of a collision but never makes it impossible.

| Situation | What breaks | Catch |
| --- | --- | --- |
| Common Filipino name pattern (`msantos`, `jreyes`, `jdelacruz`) | Hundreds of unrelated holders | Require a stable attribute, not a name match |
| Tool says "found" | The tool checks that a page responds, not whose it is. Some sites answer 200 OK for names that do not exist (WhatsMyName's data file records per-site expected status codes and strings for exactly this reason) | Request a nonsense name on the same site; if that also "exists", the signal is worthless |
| Over-correction | Rejecting a true link on a movable attribute (the New York case) | Reject only on stable contradictions |
| Phone number as selector | Highest sensitivity: it ties a person to a contact channel | Search passively; never call, message or run apps that notify the owner |

**Data Privacy Act boundary (RA 10173).** A handle you can tie to a living person is personal information, and a phone number often more so. Linking accounts into one profile is processing. It must be lawful, proportionate and tied to a stated purpose, as in ch00.it01. In this course that means fictional or consenting personas only. Welding two real people into one record also fails the Act's expectation that personal data be accurate, so a collision is a harm and not just an error. The National Privacy Commission is the regulator.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (constructed scenario, no tool output)  
> Anchor: the OhSINT Copyright string, `owoodflint`. You find a fourth account, `owoodflint`, on a photo-sharing site. Its bio says "London". It has no links to the other three accounts.
>
> 1. Write the discriminating attribute you would use.
> 2. Give the ledger status for "this account is the persona".
> 3. State an overturn condition.

> [!check]- Answer & Why
>
> 1. A **reciprocal link or shared contact string** with an account already tied to the anchor. "London" is weak, since many people live there and the persona's own location is only a movable attribute.
> 2. **Inference at most, more likely Unverified.** The handle matches and a weak attribute matches, but nothing separates same-person from other-person. This unit does not let you reach Confirmed on that.
> 3. "If any account already tied to the anchor states a stable fact (a name, a long-held interest) that the photo account contradicts, reject." Add a time budget: 5 minutes for this account, then re-triage.

> [!question] Transfer (constructed Philippine scenario, no tool output)  
> A fictional-persona prompt gives the handle `msantos88`. Platform A shows "Cebu City" and a dog photo. Platform B shows "Quezon City" and no photo. Neither account links to the other, and the challenge asks for "the persona's home city".  
> What do you do, and what do you log?

> [!check]- Answer & Why  
> **Do not answer yet.** Santos is among the most common Filipino surnames, so collision risk is high.
>
> - Both cities are movable attributes and the two accounts do not link, so "same person" is **Unverified**.
> - Log each account as its own row with its own capture.
> - Look for one hard-to-share attribute: a reciprocal link, or a string present in the challenge prompt itself.
> - Re-triage at 10 minutes. If none appears, report that the prompt does not support a single home city, rather than choosing the first match.

---

### Retention Anchors

**Decision triggers.**

- One string from an artifact → name the selector, then generate pivots with a script.
- Before opening candidates → write the discriminating attribute and its overturn condition.
- A phone number, or anything needing login or contact → stop, because it is outside passive scope.

**Invariants.**

- A shared string never distinguishes same person from other person.
- A hit counts as diagnostic only if the rival hypothesis would fail the same check.
- In this unit, a handle-only link is Inference at most, and a link built on weak or movable attributes stays Unverified.

**Common traps.**

- Treating a "found" tool result as identity.
- Picking the discriminator after you have seen the candidates.
- Rejecting a link because of a movable attribute (the OhSINT New York case).
- Linking accounts of real, non-consenting people, which breaches RA 10173 and the course scope.

**Next:** ch05.it02, a public profile as evidence.

## A public profile as evidence: self-asserted claims and time zones

## A public profile as evidence: self-asserted claims and time zones

### Advance Organizer

**Where you are.** Chapter 5 is about personas and Philippine public records. Unit 15 (ch05.it01) taught you to pivot from one handle to new queries and to guard against identity collision, where two people share a name or handle. This unit asks a narrower question: once you have a profile page or a post, what is it actually evidence *of*?

**Two refreshers.**

- *Handle pivoting (ch05.it01):* a handle is a selector, and finding the same string elsewhere proves only that the string matches.
- *Web archives (ch02.it02):* an archived capture shows that a page existed at a time, not who wrote it.

**The problem this unit solves.** A profile mixes two kinds of statements, and a timestamp on a post can be read in several different clocks. Novices tend to copy both into the ledger as facts. By the end you will:

1. Label each attribute by *who wrote it* (self-asserted vs. written by someone outside the person's control).
2. Convert any timestamp to UTC and PHT with the offset written out.
3. Say which platform conventions make that conversion ambiguous.
4. Treat edited or deleted content as something with an archive trail.

**Timebox (novice).** About 25 minutes for the worked example and exit check. **Stop and re-triage if** you have spent more than 10 minutes on a single timestamp. You are probably hunting for a "true" time when the question only needs a bound (before X / after Y).

**Scope reminder.** Retired and public artifacts, plus fictional or consenting personas only. Everything below uses a public institutional account's tweet, never a private individual.

> [!question] Entry Prediction  
> A tweet's page shows "12:07 PM · Jun 28, 2022". You are in Manila. Before reading on, predict: (a) is "12:07 PM" a UTC time? (b) What single piece of information would settle what clock it is in?
>
> > [!check]- Answer & Why  
> > (a) Not safely. The displayed time depends on the platform's display rule (often the viewer's own clock setting), so "12:07 PM" alone has no zone attached. (b) The offset, or an underlying value that carries no zone ambiguity. This unit's main example uses the second: the tweet ID itself encodes UTC.

---

### Concrete-to-Abstract Model

#### Concrete case: one public tweet, three readings

The artifact is a public tweet by the @Wikipedia account with ID `1541815603606036480`. Wikipedia's *Snowflake ID* article documents this exact ID and states that it decodes to **June 28, 2022, 16:07:40.105 UTC**. I did not take that on trust: I re-ran the arithmetic.

**Environment actually used:** Ubuntu 24.04.5 LTS container (not Debian/Kali), Python 3.12.3, standard library only (`datetime`, `zoneinfo`). Nothing here is distro-specific, so the same script should run in a Debian/Kali container. *[Inference: I did not run it there.]* Free tool, no license needed.

Twitter/X IDs created after November 2010 pack a creation time into their top bits. Per the documentation I checked, the creation time in milliseconds is `(id >> 22) + 1288834974657`. Here `>> 22` means "drop the lowest 22 binary digits"; those digits hold a machine number and a counter, not time.

```python
# Ubuntu 24.04.5 / Python 3.12.3 (stdlib only)
from datetime import datetime, timezone
from zoneinfo import ZoneInfo
TW = 1288834974657
tid = 1541815603606036480
ms = (tid >> 22) + TW
u = datetime.fromtimestamp(ms/1000, tz=timezone.utc)
print(u.isoformat(timespec="milliseconds"))
print(u.astimezone(ZoneInfo("Asia/Manila")).isoformat(timespec="milliseconds"))
```

Observed output:

```text
tid>>22 = 367597485448
epoch ms = 1656432460105
UTC  : 2022-06-28T16:07:40.105+00:00
PHT  : 2022-06-29T00:07:40.105+08:00
America/New_York : 2022-06-28T12:07:40-04:00
```

Read the PHT line carefully: the **calendar date changes**. 16:07 UTC on the 28th is just after midnight on the **29th** in Manila. A ledger row that records only "Jun 28" would be wrong for a Manila reader.

#### Structural model

The same instant exists in several renderings. Only some come with a zone attached.

```mermaid
flowchart TD
    A["Instant of creation (one real moment)"] --> B["Platform stores it as UTC"]
    B --> C["Tweet ID: UTC embedded, no display rule"]
    B --> D["Web page: rendered by a display rule"]
    D --> E["Viewer-local clock, zone often not shown"]
    A --> F["Person types a bio: 'based in Manila'"]
    F --> G["Self-asserted: person is the only author"]
    C --> H["Ledger: UTC and PHT with offset written out"]
    E --> I["Ledger: 'displayed time' plus unknown zone"]
```

#### Invariant (the rule to carry)

> **Every attribute has an author. Every timestamp has a clock.** Ledger the author and the clock, or the row is incomplete.

Three terms, defined once:

| Term | Meaning | Example here |
| --- | --- | --- |
| **Self-asserted attribute** | The person typed it and can change it any time | Bio text, "Location" field, "joined" claims in a post |
| **Platform- or third-party-written attribute** | Written by a system or party other than the person | The creation time inside a tweet ID; a Wayback capture timestamp |
| **Timestamp normalisation** | Converting a displayed or stored time to UTC and PHT, with the offset shown | `2022-06-28T16:07:40Z` → `2022-06-29T00:07:40+08:00` |

PHT means Philippine Time, UTC+8. Always write the `+08:00` rather than relying on the abbreviation (see the trap below).

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: timestamps from three sources

**Question (answerable):** "At what UTC instant was tweet `1541815603606036480` created, and what is that in PHT?" **Stop condition:** one UTC value with millisecond precision, one PHT value with `+08:00`, both in the ledger with the command transcript.

**Decision trail (recognition before recall):**

- *Trigger artifact:* a long numeric tweet ID in the URL. Because the ID embeds UTC, the stored ID beats reading the on-page clock.
- *Alternative rejected 1:* trust the on-page "12:07 PM" text. Rejected because no zone is attached and the display rule is the platform's choice.
- *Alternative rejected 2:* an online "tweet ID to date" website. Rejected here because the container command is reproducible and leaves a transcript. A website can be used later as a cross-check.
- *Capture:* save the command transcript and the tweet page capture (screenshot or saved copy) as the ledger's capture artifact.

**Ledger row (using the established format):**

| Claim | Source URL | Retrieval time | Capture artifact | Status |
| --- | --- | --- | --- | --- |
| Tweet created 2022-06-28T16:07:40.105Z (= 2022-06-29T00:07:40.105+08:00) | Wikipedia "Snowflake ID" article, plus own decode transcript | (write your own UTC retrieval time) | decode transcript + saved copy | Confirmed (arithmetic reproduced; the article states the same value) |

**Two more clocks you will meet.**

1. **Wayback capture timestamps** are 14 digits, `YYYYMMDDhhmmss`, and are UTC. I confirmed this in the Wayback API help page and in Wikipedia's Wayback help. Documentation's example `20060101064348` converts (observed) to `2006-01-01T06:43:48+00:00`, which is `2006-01-01T14:43:48+08:00` in Manila.
2. **EXIF capture time** (from ch03.it01) is stored as a clock reading with *no zone*. The newer `OffsetTimeOriginal` tag, added in Exif 2.31 in 2016, can record one, but older devices omit it. For a camera that wrote `2026:03:29 16:52:55` with `OffsetTimeOriginal` of `+01:00`, the UTC instant is `15:52:55`, and in PHT it is `23:52:55` (observed arithmetic, using example values from a public bug report). If the offset tag is absent, do not assume UTC. The value is the device's local clock, which may also be wrong or edited.

#### The failed path (wrong hypothesis, killed by evidence)

**Wrong hypothesis:** "The time shown on a post is UTC."

Suppose a screenshot shows "12:07 PM" for this tweet. A learner who assumes UTC records 12:07 UTC. The decode says 16:07:40 UTC. The 4-hour gap is exactly the New York summer offset (my conversion above printed `12:07:40-04:00`). The decoded ID kills the hypothesis because the ID contains no display rule. *[Inference: this assumes the web page shows the viewer's local time. The screenshot is a constructed illustration, not a captured one. Confirm the display rule yourself in a clean browser profile before relying on it.]*

**A second failure, in the method itself.** Apply the wrong platform constant. Discord also uses snowflakes, but with a different epoch (1420070400000, per Wikipedia). Using it on the same tweet ID gives (observed):

```text
WRONG(discord epoch) UTC: 2026-08-25T14:24:45.448+00:00
```

That is a perfectly plausible date, earlier than today's date of 2026-12-05, and nothing in the output warns you. The cross-check that catches it is the platform's own displayed date and the archive capture date: a post cannot be captured by an archive before it exists, so a decoded creation time later than the earliest known capture is impossible. A plausible-looking answer is not a verified one.

**Traps that make the conversion ambiguous (platform conventions):**

- **Abbreviations collide.** In my container, the same instant printed as `PST (+0800)` for Asia/Manila and `PDT (-0700)` for America/Los_Angeles. `PST` is also the tz database's label for Philippine time while also meaning Pacific Standard Time in the US. Always use the numeric offset.
- **PHT is not always UTC+8.** In the container's tz database, Manila shows `PDT (+0900)` on 1990-06-01 through 06-04 and mid-July 1990, with daylight saving in effect. Today Manila is UTC+8 all year. For old records, check the date before assuming +8. *[Inference: I verified only the dates I sampled, not the full list of historical transitions.]*
- **Date rollover.** UTC to PHT can move the date forward by one day, as the example showed.

#### Edited or deleted content and its archive trail

If a bio line or post changed, an archive capture gives a time-bounded snapshot. A capture at time T1 shows the text existed at T1, and a later capture at T2 without it shows it was gone by T2. What happened between T1 and T2 is not visible, and capture gaps mean "no capture" is not "never existed". An archived page shows existence at a time, not authorship (ch02.it02).

**Misconception repair #1: "A profile's bio or location is a fact about the person."** It is a *claim by the person*, editable at any moment, with no check required. It becomes evidence of where the person *says* they are, and only supports a "where are they" conclusion if something outside the person's control agrees.

> [!question] Faded Step  
> You find a profile whose bio says "Manila" and a post whose ID decodes to `2022-06-28T21:30:00Z`. A colleague writes in the ledger: "Posted at 21:30 PHT, so the person was awake at 9:30 PM local." Find the error, and write the corrected PHT time.
>
> > [!check]- Answer & Why  
> > The decoded value is **UTC**, so the colleague skipped the conversion. Add 8 hours: 21:30Z becomes **05:30 PHT on 2022-06-29**, an early-morning time, not 9:30 PM. The row should also say "bio location is self-asserted", since the post time does not confirm the bio. [Inference: the post time only suggests a sleep/wake pattern if the person is actually in UTC+8, which the bio alone cannot establish.]

#### Data Privacy Act boundary (Philippine context)

A bio location and a post time about a *private individual* are personal information under RA 10173 (the Data Privacy Act). Processing must be lawful, proportionate, and tied to a purpose. In this course that means consenting or fictional personas only. If a CTF prompt points to a real private person, stop and re-triage rather than continue.

**Misconception repair #2: "The time shown on a post is UTC."** See the failed path above. Displayed times follow a display rule; stored platform values are UTC.

---

### Exit Check (Production & Transfer)

> [!question] Production  
> In two or three sentences, explain why the ledger row for a post time must include both a UTC value and an offset, and name one platform convention that makes the offset ambiguous.
>
> > [!check]- Answer & Why  
> > UTC is the only form with a fixed meaning. The offset shows how the PHT value was derived, so a reader can check it. Ambiguity examples: the abbreviation `PST` is used for both Philippine and Pacific time; displayed on-page times follow the platform's display rule; EXIF capture times often have no zone at all. Any one is acceptable.

> [!question] Transfer  
> A saved Wayback URL contains `/web/20260926025815/`. (a) Convert the capture time to PHT with the offset. (b) The captured page shows a bio saying "Manila". List which parts of the capture are self-asserted and which are written by someone else. (c) Give one condition that would make you stop and re-triage.
>
> > [!check]- Answer & Why  
> > (a) The 14-digit stamp is UTC, so 2026-09-26 02:58:15 UTC becomes **2026-09-26 10:58:15 +08:00**. (b) Self-asserted: the bio text "Manila". Written by someone other than the person: the capture timestamp (set by the archive). The capture shows the bio *existed* at that time, not that it was true or who wrote it. (c) Example: 10 minutes spent on one timestamp, or the prompt turning out to concern a real private individual. Either triggers stop-and-re-triage.

---

### Retention Anchors

**Core primitives**

- Self-asserted attribute vs. attribute written by someone outside the person's control.
- Timestamp normalisation: UTC first, then PHT with the `+08:00` shown.
- Edited or deleted content leaves a trail only where a capture exists.

**Causal edges**

- Platform stores UTC → the ID carries UTC → decoding it avoids the display rule.
- Display rule depends on viewer → on-page time has no fixed zone → misreading it shifts the instant by hours or a whole date.
- Wrong platform constant → plausible but wrong date → only a cross-check against capture or displayed dates exposes it.

**Boundary conditions**

- Snowflake decoding applies to the platforms and epochs documented for it; other platforms use other constants.
- PHT was UTC+9 with DST in some historical periods (observed in 1990); verify the date before assuming +8.
- EXIF times without `OffsetTimeOriginal` are local clock readings, not UTC.
- Real private individuals are out of scope (RA 10173); use consenting or fictional personas.

**Limits of this unit's sources:** the worked artifact is a documented public tweet, not a retired CTF challenge, and I did not locate a retired challenge using this exact timestamp mechanic. The next unit (ch05.it03) maps Philippine public registries to the questions they answer.

## Philippine public registries mapped to the questions they answer

## Philippine public registries mapped to the questions they answer

### Advance Organizer

Picture five filing cabinets in five different buildings. Each holds one kind of paper, and none of them holds the others'. Earlier units taught you to pivot from a handle or a name to new searches. This unit changes the starting point: instead of asking "where can I search?", you ask "what kind of paper would answer my question, and which cabinet keeps it?"

Three quick refreshers:

- **ch01.it01:** a question must be cut into sub-questions whose answers you could actually observe.
- **ch05.it01:** a name or handle shared by several people can send you down the wrong person's trail (identity collision).
- **ch00.it01:** information about an identifiable person is protected by the Data Privacy Act (RA 10173). Collect passively, for a stated and proportionate purpose.

> [!question] Entry Prediction  
> A challenge prompt says: "Find out who supplied the generator for a municipal hall." (1) What kind of record would hold the supplier's name? (2) If your first search finds nothing, what do you *not* yet know?

> [!check]- Answer & Why  
> (1) A government purchase record. In the Philippines that means the procurement portal, PhilGEPS, not a company registry and not a news site. (2) You don't know that no purchase happened. You only know that this search, in this system, with this wording, on this day found nothing. The rest of the unit explains why that gap is real.

### Chunked Structure & Dual Coding

**Group A: questions about organisations and purchases**

| Question in the prompt | Registry | A hit shows | A miss does *not* show | Wrong-answer case → what catches it |
| --- | --- | --- | --- | --- |
| Is "X Trading Inc." a registered company? What is its number and status? | **SEC** (Securities and Exchange Commission) | A record under that registered name, as of the SEC's last update | That the entity doesn't exist. It could be a sole proprietorship, a cooperative, or filed under a different name. | A name search finds a similar name that belongs to a different company → compare the SEC registration *number*, not the name. |
| Is "X Hardware" a sole proprietor's trade name? | **DTI** BNRS (Business Name Registration System) | A business-name registration with scope and validity | Non-existence. Registrations last five years, and old ones drop out of what DTI will release. | An expired name looks like "never existed" → check validity dates and whether another registrar applies. |
| Did agency Y award a contract, to whom, and how? | **PhilGEPS** (government procurement portal) | A posting exists | That no contract exists. Postings can be late, missing, or in the other system. | Empty search read as "no deal" → search both system generations and look for audit findings. |

**Group B: questions about rulings and rules**

| Question | Registry | A hit shows | A miss does *not* show |
| --- | --- | --- | --- |
| Has the Supreme Court ruled on this entity or issue? | **SC E-Library** | A decision exists with that caption | That no court has ever handled it. Trial-level case files aren't here. |
| What did this law or rule say, and when was it published? | **Official Gazette** (government's official journal) and E-Library laws | Text and publication | Whether anyone follows or enforces it. |

```mermaid
flowchart TD
  Q["Challenge prompt"] --> SUB["Cut into answerable sub-questions"]
  SUB --> T{"What is the subject?"}
  T -->|"Company or partnership"| SEC["SEC records"]
  T -->|"Sole proprietor trade name"| DTI["DTI BNRS"]
  T -->|"Government purchase or award"| PG["PhilGEPS: modernized system and legacy 1.5"]
  T -->|"Court ruling"| SC["SC E-Library"]
  T -->|"Law or rule text"| OG["Official Gazette"]
  T -->|"Named private individual"| STOP["Stop: out of CTF scope unless fictional or consenting persona"]
  SEC --> L["Ledger row: claim, URL, retrieval time, capture"]
  DTI --> L
  PG --> L
  SC --> L
  OG --> L
```

**Access conditions (seen 5 Dec 2026 through web search, not by logging in; re-verify at time of use)**

- **SEC:** The SEC Express service sells plain and certified copies of Articles, by-laws, General Information Sheets (the yearly form listing directors and officers), and similar filings. Copies can be requested online, by phone, or by appointment, and the delivery provider adds its own fees. Its own advisories show 2026 fee and watermark changes, so prices and formats move. The SEC has also publicly warned against a resale site, companieshouse.ph, and recommends official copies only through SEC Express. A law-firm guide says the eSPARC name search needs no login (secondary source, [Unverified] on the SEC's own page). The same guidance separates checking whether a proposed *name* is taken from approving a company's *registration*. [sec.gov.ph +3](https://sec.gov.ph/?p=106)
- **DTI BNRS:** It is a portal for registering business names of sole proprietors. A registration lasts five years. DTI told an FOI requester it can only provide data on names registered in the past five years. [BNRS NEXT GEN +2](https://www.bnrs.dti.gov.ph/about)
- **PhilGEPS:** Sources disagree on whether browsing needs registration. One aggregator says no (secondary), while a procurement-watchdog report describes account-based lists (older). Mark this [Unverified] and test it yourself. The system is also changing, which the failed-path section below uses. [openopps](https://openopps.com/sources/philippines-philgeps/)[pcij](https://pcij.org/?p=1467)
- **SC E-Library:** It opened free to the public in April 2019 and covers decisions from 1901 onward. [inquirer](https://newsinfo.inquirer.net/1105786/supreme-court-e-library-now-accessible-to-public)
- **Official Gazette:** The implementing rules of RA 12009 (the procurement law) were published there on 10 February 2025. [dbm](https://www.dbm.gov.ph/index.php/management-2/3212-irr-of-new-govt-procurement-act-now-published)

#### Worked example (complete): reading a real case file

**Artifact:** National Privacy Commission (NPC) Order, CID CDO 22-001, 22 September 2022, a public government case file. **Scope note:** I found no retired public CTF challenge that exercises these registries, so this unit uses archived government documents as its artifacts [Unverified: none located]. **Timebox:** 20 minutes for a novice. **Stop and re-triage if:** at minute 10 you cannot name the registry the order says the data came from. Re-read the first page for the answer form.

**Step 1: pick out the vocabulary.** The order lists what a copy-site displayed for each business: name, status, entity type, business scope, business territory, certificate number (BNN), registration date, and the owner's or director's name and designation. The words *scope*, *territory*, and *BNN* are the trigger. They are DTI's vocabulary for sole-proprietor names, and the order itself names DTI's BNRS as the source. [privacy](https://privacy.gov.ph/wp-content/uploads/2023/05/CID-CDO-22-001-09.22.2022_CID-vs-PH-check_Order-Final.pdf)

**Step 2: reject the alternatives, with reasons.**

- *SEC:* it registers corporations and partnerships. Sole proprietorships are checked at DTI instead (secondary source). [lawyer-philippines](https://www.lawyer-philippines.com/articles/checking-sec-registration-of-companies-in-the-philippines)
- *The copy-site:* DTI said it had no agreement with the site and had not authorised publishing those fields. The site also had blank contact fields anyone could fill in, so some of what it showed was unvouched. A copy is a lead, not a registry. [privacy](https://privacy.gov.ph/wp-content/uploads/2023/05/CID-CDO-22-001-09.22.2022_CID-vs-PH-check_Order-Final.pdf)
- *A "people search" site:* it targets individuals, which Step 4 rules out.

**Step 3: what hit and miss mean.** A hit at BNRS shows a name registration existed with that status. A miss may only reflect the five-year limit above.

**Step 4: the Data Privacy Act line.** The NPC treated the displayed names and details as personal information. Notice what the order did *not* say. It did not say reading DTI's page was unlawful. It acted because the copier collected and displayed the data with no stated purpose, no privacy notice, and no way for people to ask for removal. Purpose-bound, proportionate handling is the same standard you work under. In CTF scope, an owner's name is usable only if that owner is a fictional or consenting persona. Otherwise: stop, log "out of scope", and do not pivot. [privacy](https://privacy.gov.ph/wp-content/uploads/2023/05/CID-CDO-22-001-09.22.2022_CID-vs-PH-check_Order-Final.pdf)[privacy](https://privacy.gov.ph/wp-content/uploads/2023/05/CID-CDO-22-001-09.22.2022_CID-vs-PH-check_Order-Final.pdf)

**Step 5: log it.** Claim: "NPC issued a cease-and-desist against a site copying DTI BNRS data." Status: **Confirmed** (the order is the primary document). Here is the capture mechanics, run offline:

```bash
# Base image: Ubuntu 24.04.5 LTS container (the only one available while writing; your Debian/Kali image
# will print a different timestamp and hash). Package: coreutils 9.4 (sha256sum, date).
# This container could not resolve privacy.gov.ph (observed: "curl: (6) Could not resolve host"),
# so the file hashed here is a two-line stand-in. In your container, hash the saved PDF or screenshot.
UTC=$(date -u +''\%Y-\%m-\%d \%H:\%M:\%S UTC''); echo ''retrieved_utc: $UTC"
echo "retrieved_pht: $(TZ=Asia/Manila date -d ''$UTC" +"%Y-%m-%d %H:%M:%S %Z%z")"
sha256sum row.txt
```

Observed output:

```
retrieved_utc: 2026-12-05 03:07:39 UTC
retrieved_pht: 2026-12-05 11:07:39 PST+0800
67ceb72c642aa30c70a1d99479f45ffad3d8bc9471ef4e37c6b3f0b89d4880d1  row.txt
```

Look at `PST`. Here it means Philippine Standard Time, but the same letters mean Pacific time elsewhere. Always record the numeric offset (+0800). **Stop and re-triage if** this takes more than 5 minutes.

#### Faded example: a purchase that "isn't there"

**Prompt:** a municipal hall's generator purchase should be on PhilGEPS, but your title search returns no award notice. **Timebox:** 15 minutes. **Stop and re-triage if** two exact-title searches and one reworded search find nothing.

**Step 1 (given):** a government purchase points to PhilGEPS. RA 12009 makes it the single portal, and the procurement board approved decommissioning the old PhilGEPS 1.5 in favour of the modernized system on a staggered schedule, with 1 March 2026 as the date after which no new opportunities may be posted in 1.5. [gppb](https://www.gppb.gov.ph/wp-content/uploads/2025/11/GPPB_Resolution_No._09-2025.pdf)

> [!question] Step 2 (try it): Give two reasons for an empty result that don't mean "no purchase happened".

> [!check]- Answer & Why  
> (a) *System split:* depending on the posting date, the record may sit in the modernized system or the legacy one. The board's own dates are "indicative" and adjustable, so check the current state [Unverified for today]. (b) *Missing or late posting:* COA, the state auditor, reported a city government failing to show proof that notices of award and contracts for four emergency-repair contracts were posted on PhilGEPS or elsewhere. A third reason is a title search that is too narrow. Each reason makes an empty result silent about the purchase itself. [sunstar](https://www.sunstar.com.ph/cebu/carcar-city-fails-to-post-records-for-p36m-repair-deals-after-odette)

> [!question] Step 3 (try it): What status label does "no award notice found" get, and what would overturn it?

> [!check]- Answer & Why  
> **Unverified**, not "Confirmed absent". It would be overturned by finding an award under a different title or in the other system, or by a procuring entity's own transparency page listing it. The label has to match what you did, which was one search of one place.

### Discriminative Contrast

| Confusable twins | The test that separates them |
| --- | --- |
| SEC *name search* vs SEC *company record* | A name search says whether a name is taken. A record (number, status, filings) says an entity exists. Pivot on the number. |
| SEC vs DTI | Corporation or partnership → SEC. Sole proprietor's trade name → DTI. A DTI hit can't appear in SEC, and the reverse also holds. |
| A PhilGEPS posting vs a real procurement | A posting is the agency's report of a purchase. The purchase can exist without a findable posting. |
| A same-name hit vs the same entity | SEC, DTI and court records are keyed on numbers and captions, not on a name string. In *Philips Export B.V. v. Court of Appeals* (G.R. No. 96161, 21 Feb 1992), a company registered at the SEC in 1982 as "Standard Philips Corporation" was challenged by the Philips group. The Supreme Court ordered the word "Philips" removed from its articles. That case was about whether two separate entities' names were confusingly alike, which is the opposite of proving they were one entity. [jur](https://jur.ph/jurisprudence/digest/philips-export-b-v-v-court-of-appeals)[batas](https://batas.org/2024/01/27/g-r-no-96161-february-21-1992-case-brief-digest/?pdf=69494) |

**The failed path, with evidence:**

| Wrong hypothesis | Evidence that kills it | Misconception corrected |
| --- | --- | --- |
| "No SEC or PhilGEPS hit means it doesn't exist" | DTI, not SEC, holds sole-proprietor names. DTI releases only recent registrations. PhilGEPS postings can be missing or in the other system. | No registry hit means the entity does not exist. |
| "An officer's name matches my persona's name, so it's the same person" | The record fields in the NPC order carry a name and designation, with nothing that tells two same-named people apart. Same-name pairs in registries exist (Philips). | An officer's name matching the persona's name means it is the same person. |

Both rows are formalised in ch06 as a method-by-method failure matrix. For now, treat every hit as "a record exists under this string" and every miss as "this search found nothing."

### Exit Check (Retrieval & Discrimination)

> [!question] 1. A record shows "Business Scope: Municipal", "Business Territory", and a "Certificate No./BNN". Which registry produced it, and could an SEC search find the same business?

> [!check]- Answer & Why  
> DTI BNRS. Those fields are DTI's vocabulary for sole-proprietor names. An SEC search would likely miss it, because SEC covers corporations and partnerships. A miss there is expected and says nothing about the business.

> [!question] 2. Your persona is fictional: "Mara Santos". A registry search for that name returns a sole proprietor with the same name and her address. What do you do?

> [!check]- Answer & Why  
> Stop. You've found a real person who isn't your persona, and a CTF is limited to fictional or consenting personas. Log "identity collision, out of scope" in the ledger, do not pivot on her details, and re-triage using sources about the persona's own made-up footprint.

> [!question] 3. Write one sentence saying what "no PhilGEPS award notice found" proves and one saying what it does not.

> [!check]- Answer & Why  
> It shows that this search, in this system, on this date, found no notice. It does not show that no contract exists, since the record may sit in the other system, be posted late, or be missing. Writing the limit on the claim is what keeps it honest.

> [!question] 4. A Supreme Court E-Library search returns a case captioned with a company name identical to your target's. What have you learned about your target?

> [!check]- Answer & Why  
> Only that a case exists with that caption. Identical names can belong to different entities, as the Philips litigation shows. Confirm by comparing numbers or other identifiers before treating the case as about your target.

### Retention Anchors

- Question first, registry second.
- Entity type picks the cabinet. Company → SEC. Sole proprietor trade name → DTI. Purchase → PhilGEPS. Ruling → SC E-Library. Law text → Official Gazette.
- A hit means "a record exists under this string at this time." A miss means "this search found nothing."
- Pivot on a number, not a name.
- A copy of a government record is a lead, not a registry.
- A record naming a real individual is out of scope unless the individual is a fictional or consenting persona.
- Access terms, fees, and systems change. Write down what you saw and when.
- Next unit (ch06.it01): once you hold two records, how do you tell whether they are really two?

## Chapter 5 Synthesis: Personas and Philippine Public Records

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Scope gate: fictional or consenting persona only (RA 10173); no login, no contact, no phone"] --> B["One string from an artifact"]
    B --> C["Name the selector, generate pivots with a script"]
    C --> D["Write discriminating attribute + overturn condition BEFORE opening candidates"]
    D --> E{"Would the rival hypothesis fail the same check?"}
    E -->|"Yes, diagnostic"| F["Link graded by evidence strength"]
    E -->|"No, shared string or movable attribute"| G["Handle-only: Inference at most / weak: Unverified"]
    F --> H["Public profile as evidence"]
    G --> H
    H --> I["Self-asserted claim vs third-party-written attribute"]
    H --> J["Timestamps: decode or read in UTC, then convert to PHT +08:00"]
    I --> K["Ask a question, then pick the registry by entity type"]
    J --> K
    K --> L["Company: SEC | Sole proprietor trade name: DTI | Purchase: PhilGEPS | Ruling: SC E-Library | Law text: Official Gazette"]
    L --> M["Hit = a record exists under this string at this time; Miss = this search found nothing"]
    M --> N["Pivot on a number, not a name; a copy of a record is a lead, not a registry"]
    N --> O["Record what you saw and when"]
    O --> P["Next: ch06.it01, are two records really two?"]
```

### Side-by-Side Discrimination Table

| Confusable pair | Reach for A when | Reach for B when | Failure mode if confused |
| --- | --- | --- | --- |
| **Shared string** vs **same person** | A: you only need a *pivot*, a lead to generate candidates. | B: you have a discriminating attribute that the rival hypothesis would fail. | A handle-only match gets treated as identity. The best it earns is Inference. |
| **Discriminating attribute** vs **weak or movable attribute** | A: the attribute is hard for the other person to share (it can overturn the link). | B: never use it as the sole basis, since location or interests can change or coincide. | Unverified links get promoted, or a true link gets rejected on a movable attribute (the OhSINT New York case). |
| **Discriminator chosen before** vs **after** seeing candidates | A: always. Write it, plus its overturn condition, before opening anything. | B: never. | You pick whatever fits the candidate you already like, so the check can't fail. |
| **Self-asserted** vs **third-party-written** attribute | A: bio, "about" text and claims are leads about what the persona *says*. | B: attributes written by someone outside the persona's control carry more weight as corroboration. | A claim is treated as a fact. |
| **UTC** vs **PHT** vs **on-page time** | A: UTC first, as the platform stores it or an ID carries it. Then convert to PHT, showing `+08:00`. | B: on-page relative or local times depend on the viewer and have no fixed zone. | The instant shifts by hours or a whole date. A wrong platform constant gives a plausible but wrong date. |
| **EXIF time with offset** vs **without** | A: `OffsetTimeOriginal` is present, so the instant can be anchored. | B: no offset means a local clock reading, not UTC. | A camera's local time is read as UTC. |
| **Registry hit** vs **registry miss** | A: "a record exists under this string at this time." | B: "this search found nothing." It is not "this entity does not exist." | A miss is read as proof of non-existence, or a hit as proof of identity. |
| **Registry** vs **copy of a government record** | A: the official registry (SEC, DTI, PhilGEPS, SC E-Library, Official Gazette). | B: a mirror, blog or screenshot is only a lead to confirm at the registry. | A copy is cited as the source. |
| **Pivot on a number** vs **pivot on a name** | A: a registration or reference number is a stable key. | B: a name is a fallback, and name matches collide. | Identity collision across similarly named entities. |
| **Passive collection** vs **contact or login** | A: public, no-login lookups only. | B: phone numbers, logins and contact are outside scope, so stop. | The scope and RA 10173 line is crossed. |

### Interleaved Practice Set

> [!question] **Problem 1: A handle and a screenshot**  
> Your fictional persona's profile lists the handle `kape_at_code`. A script turns it into candidate accounts on four other sites, and one has the same handle. A teammate attaches a screenshot of that account's post showing "posted 3 hours ago" and says, "Same person, case closed." Before opening anything else, what do you do, and how do you grade the link?

> [!check]- Answer & Why  
> **Do this:**
>
> 1. Name the selector: the handle string.
> 2. Write the discriminating attribute and what would overturn the link, before looking at the candidates. For example, an attribute the persona controls elsewhere that a stranger with the same handle would not share.
> 3. Treat the screenshot's "3 hours ago" as unusable for timing. On-page time depends on the viewer and has no fixed zone, so find a stored timestamp (UTC) and then convert to PHT.
>
> **Grade:** until a diagnostic check passes, the link is **Inference at most**, because a shared string never separates same person from other person. If the only supporting attributes are weak or movable, it stays **Unverified**.
>
> **Why:** this combines the handle-collision invariant (units 1–2) with the display-rule problem (unit 2). Both are traps of treating a visible surface as an identity or a fixed fact.

> [!question] **Problem 2: Choosing the cabinet**  
> A fictional persona, "Aling Rosa's Carinderia," advertises on its page, "We are a registered company." You want to check this claim. A second fictional entity, "Pilipinas Data Works Inc.," claims to have sold services to a government agency. For each, which registry answers the question? Your SEC search for the carinderia returns nothing. What may you conclude?

> [!check]- Answer & Why
>
> - **Carinderia:** it reads like a sole proprietor trade name, so the entity type points to **DTI**, not SEC. The claim "registered company" is also self-asserted, so it is a lead about what the persona says.
> - **Data Works Inc.:** being a company points to **SEC** for existence. The purchase claim points to **PhilGEPS**, because a purchase is a procurement question.
> - **The SEC miss:** it only means *this search found nothing* (under this string, at this time). It does not mean the carinderia doesn't exist, and it doesn't refute the claim, because the SEC was the wrong cabinet for a sole proprietor.
>
> **Why:** this follows the registry rule "question first, registry second; entity type picks the cabinet" and the hit/miss semantics. The self-asserted-versus-third-party distinction from unit 2 explains why the advertisement is only a claim.

> [!question] **Problem 3: Moved location**  
> You hold two candidate profiles for a fictional persona. Profile X says "Manila" like your persona, but shares only the handle. Profile Y says "New York," but its content is written in a style and links to resources unique to your persona. A teammate says, "Reject Y, wrong city." Evaluate this.

> [!check]- Answer & Why  
> Don't reject Y on location alone. Location is a **movable attribute**, and rejecting a link because of one is the OhSINT New York trap. X's matching city plus a shared handle is a weak basis, so X is at most **Inference** and may remain **Unverified** if its other support is weak.
>
> What matters is whether the rival hypothesis would fail the same check. Write the discriminator and overturn condition *first*. If you only choose them after seeing X and Y, you will pick whichever fits the profile you like.
>
> **Why:** this ties handle collision (unit 1) to the idea that self-asserted attributes (a bio saying a city) are weaker than attributes outside the persona's control (unit 2).

> [!question] **Problem 4: The helpful phone number**  
> A PhilGEPS record you found for a fictional supplier lists a phone number. A teammate suggests calling to confirm the supplier exists. Separately, you note that a photo from the supplier's page has an EXIF time of `2021-06-14 09:30:00` with no `OffsetTimeOriginal`. What do you do about each?

> [!check]- Answer & Why
>
> - **Phone number:** stop. Anything needing contact is outside passive scope, so you do not call. Confirm existence via other public registry searches by number, such as an SEC lookup. Treat any copy you find elsewhere as a lead, not a registry.
> - **EXIF time:** without `OffsetTimeOriginal` it is a **local clock reading, not UTC**. Don't convert it as if it were UTC. Record it as a local time, and look for a stored UTC timestamp or a capture to anchor it. For dates, verify before assuming +8 (PHT was UTC+9 with DST in some historical periods, observed in 1990). The 2021 date makes that moot here, but the habit stays.
> - Write down what you saw and when, because access terms, fees and systems change.
>
> **Why:** this blends the scope decision trigger (unit 1), EXIF/time-zone boundary conditions (unit 2) and the registry habits (unit 3).

### Novel Transfer Challenge

> [!question] **The Barangay Supplier Post**  
> A fictional challenge artifact is a screenshot of a social post by the persona `@lakan_ops` of the fictional "Lakan Fabrication Inc." The post says, "Our contract was awarded this week, thanks to everyone!" The platform's post link contains a long numeric ID, and the platform documents that its IDs embed a UTC time. A second account with the handle `lakan_ops` appears on another site, with no stated location. A teammate wants to (a) call the number in the bio to confirm, (b) say the second account is the same person, and (c) read the on-page "Tuesday, 4:10 PM" as the time of the award.
>
> Plan the investigation: what do you do, in what order, and how do you grade each of the teammate's three claims? Note any limit on what you can assume.

> [!check]- Answer & Why  
> **Plan, in order:**
>
> 1. **Scope gate:** the persona is fictional, so it's in scope. Real, non-consenting people would not be (RA 10173). Calling the number requires contact, so **(a) is out**. Stop.
> 2. **Selector:** the handle `lakan_ops`. Generate pivots with a script, then write the discriminating attribute and overturn condition *before* opening candidates.
> 3. **Second account (b):** a shared handle alone is **Inference at most**. With no location stated, and location being movable anyway, it can't discriminate. It stays Inference or **Unverified** until a diagnostic attribute passes that the rival hypothesis would fail.
> 4. **Time (c):** the on-page "Tuesday, 4:10 PM" depends on the viewer, so it has no fixed zone and can't date the award. Decode the UTC time from the ID *only if* the platform's documented constant and epoch apply. Then convert to PHT and show `+08:00`. Cross-check against a capture or displayed dates, because a wrong platform constant gives a plausible but wrong date. Also, the post's claim is self-asserted.
> 5. **Registry questions:** company existence → **SEC** (it is an Inc.). The "contract awarded" claim → **PhilGEPS**, since it is a purchase. Pivot on a number once you have one (a registration or reference number) rather than the name. Any copy elsewhere is a lead, not a registry.
> 6. **Interpreting results:** a hit means a record exists under that string at this time. A miss means only that this search found nothing. Record what you saw and when.
>
> **Grades:** (a) refused, outside scope. (b) Inference/Unverified. (c) Not valid as stated, because it must be rebuilt from UTC (if decodable) and converted to PHT. The "awarded this week" claim stays an unconfirmed self-assertion until the PhilGEPS record supports it.
>
> **Limit:** snowflake-style decoding applies only to the platforms and epochs documented for it. This plan relies on the artifact stating that the platform documents it, and does not assume it for other platforms. The earlier worked time artifact was a documented public post, not a retired challenge, so treat this as an unfamiliar case rather than a known pattern.
>
> **Why:** this synthesizes scope and handle collision (unit 1), timestamp normalisation and self-asserted claims (unit 2) and the question-first registry mapping (unit 3). Next: ch06.it01, once you hold two records, how do you tell whether they are really two?


# Corroboration, Confidence, and Failure Modes

## Source independence and circular reporting

## Source independence and circular reporting

### Advance Organizer

You can already search, read web archives, run a reverse image search and query registries. Those methods **find** pages that support an answer. This unit tests whether two of those pages really give you **two** pieces of support.

Terms used below:

| Term | Plain meaning |
| --- | --- |
| **Claim** | One checkable statement, such as "coatis are also called Brazilian aardvarks" |
| **Upstream** | Where a source got the claim |
| **Origin** | The first point in that chain: an observation, record or invention not copied from anyone |
| **Collection path** | The route by which the fact reached the source |
| **Press release / commissioned report** | Material an organisation hands to the media, which many outlets may then rewrite |

> **Evidence base:** the main case is a **retired, publicly documented real-world incident, not a CTF challenge**. It involves a false animal nickname, so you can practise the method without investigating a target person.

### Entry Prediction

> [!question] Commit before reading on  
> In June 2010, *The Independent*, the *Daily Express* and the trade publication *Vet Times* all called the coati (a raccoon relative) a "Brazilian aardvark". All three are separately run publications.
>
> How many independent sources do you have for that nickname: 3, 2, 1, or "cannot tell yet"? Write down what you would need to see.

> [!check]- Answer & Why  
> With only the three names and dates, the answer is **cannot tell yet**. Separate owners show that there are three publishers. They do not show three collection paths. After tracing, the evidence points to one shared upstream, partly by inference.

### Intuition to Formalism (Concreteness Fading)

#### Concrete: what happened

1. **12 July 2008:** an edit to the English Wikipedia article "Coati" added "Brazilian Aardvarks" to its list of alternative names.
2. The editor, then a student, later told *The New Yorker* (2014) that he had made the name up.
3. **June 2010:** the name appeared in British coverage of exotic animals living wild.
4. Wikipedia's claim later cited a 2010 newspaper article (the *Telegraph*) as its evidence.

Step 4 closes a loop: Wikipedia feeds the press, then the press is cited to support Wikipedia. This is **circular reporting**. The path of footnotes you follow from one source to the next is a **citation chain**. A chain can also be hidden, when a writer copies without citing.

#### Representational: the chain

Arrows point from a source to what it relies on. Dashed arrows are inferences. The last arrow shows the loop closing.

```mermaid
flowchart TD
    V["Vet Times<br/>22 Jun 2010"] -->|"names as source"| R["Eden Wildlife Report<br/>2010"]
    E["Daily Express<br/>21 Jun 2010"] -.->|"inferred"| R
    I["The Independent<br/>21 Jun 2010"] -.->|"inferred"| R
    R -.->|"inferred"| W["Wikipedia coati edit<br/>12 Jul 2008"]
    T["Telegraph article<br/>2010"] -.->|"inferred"| W
    F["Footnote later added<br/>to that Wikipedia claim"] -->|"cites"| T
    W -->|"claim now supported by"| F
```

#### Abstract: the rule

Let $U_c(A)$ be source A together with everything upstream of it **for claim c**.

$$
\text{Independent}(A,B;c) \iff \text{both chains reach a traced origin, and } U_c(A)\cap U_c(B)=\varnothing
$$

This gives three possible verdicts:

| Verdict | What you found |
| --- | --- |
| **DEPENDENT** | The chains meet at any point, including when A copies B |
| **INDEPENDENT** | Both chains reach origins and never meet |
| **UNDETERMINED** | No meeting point found, but at least one chain has no traced origin |

"I found no link" belongs in the third row, not the second.

### First-Principles Mechanism & Misconceptions

#### Why copies add nothing

A second source helps because it has a chance to **disagree** if the first is wrong. A copy has little or no such chance: if the upstream is wrong, the copy repeats the error. Ten copies still depend on one original act of observing, recording or inventing.

Independence also belongs to a **claim**, not to a pair of websites. One article may contain its own interview (a new path) and a background fact lifted from Wikipedia (an old path).

#### Worked example: trace before counting

**Trigger:** several pages agree on an unusual detail.

| Rejected shortcut | Why it fails |
| --- | --- |
| Count search hits | Counts copies |
| Pick the most reputable outlet | Reputation does not reveal where this fact came from |
| Order by publication date | Earlier does not prove that later copied it |
| Compare sentence wording only | A rewrite can change every sentence and keep the same source |

**Step 1. Fix the claim.** "Coatis are also known as Brazilian aardvarks." *Why:* tracing "the article" as a whole mixes several chains.

**Step 2. Record what each source shows.**

| Source | Relevant content | How it was read for this unit (5 Dec 2026, PHT) |
| --- | --- | --- |
| *Vet Times* | "Coati (AKA the Brazilian aardvark) 10+ Cumbria"; names the Eden Wildlife Report, commissioned for the Eden TV channel | PDF opened directly |
| *Daily Express* | "There are also about 10 Brazilian aardvark in Cumbria" | Quotation in a Wikipedia reference note; article not opened |
| *The Independent* | "Coati (also known as the Brazilian aardvark): Cumbria" | Quotation on a Wiktionary citations page; article not opened |

These are research notes, not a finished evidence capture. In your own ledger, open each original or archived copy and save and hash it.

**Step 3. Follow attribution.** *Vet Times* names the report. Status: **Confirmed** that it attributes its material there. *Why:* a stated source is direct evidence of the path.

**Step 4. Where attribution is not visible, compare unusual details.** The *Express* has the same odd nickname, count and county, in the same week. Status of "*Express* relied on the report": **Inference**. *Why:* the match is hard to explain by separate observation, but I have not read a statement of derivation.

**Step 5. Go past the first shared node.** The report is not necessarily the origin. The 2008 edit is earlier, and the reporting on this case found no use of the name before it. Status of "report took the name from that chain": **Inference**. *Why:* "none found earlier" is a negative search result, and I have not read the report itself.

#### Run the independence test

This script follows your recorded "got it from" links. **It does not discover or verify them.** You supply them; it checks whether the two chains meet.

- **Target base:** Debian 12 or Kali, package `mawk` (`apt-get update && apt-get install -y mawk`)
- **Actually observed on:** Ubuntu 24.04, `mawk 1.3.4.20240123-1build1`. **Not run on Debian or Kali**, because no such image could be obtained here. Record your own `dpkg -l mawk`.
- **Cost:** free

```bash
# columns: source, its upstream, status of that link
printf '%s\t%s\t%s\n' \
 wp-edit-2008     ORIGIN       Confirmed \
 vettimes-2010    eden-report  Confirmed \
 express-2010     eden-report  Inference \
 independent-2010 eden-report  Inference \
 eden-report      wp-edit-2008 Inference > edges.tsv

cat > indep.awk <<'EOF'
BEGIN { FS = "\t" }
$3 == ''Confirmed'' || ($3 == "Inference" && inf) { up[$1] = up[$1] " " $2 }
function walk(n, s,    i, k, p) {
    if ((s, n) in seen) return          # guards against citation loops
    seen[s, n] = 1
    path[s] = path[s] " " n
    if (!(n in up)) { dangling[s] = 1; return }
    k = split(up[n], p, " ")
    for (i = 1; i <= k; i++)
        if (p[i] == "ORIGIN") rooted[s] = 1
        else walk(p[i], s)
}
END {
    walk(a, "A"); walk(b, "B")
    print "A:" path["A"]; print "B:" path["B"]
    k = split(path["A"], p, " ")
    for (i = 1; i <= k; i++) if (("B", p[i]) in seen) shared = shared " " p[i]
    if (shared != "") print "DEPENDENT, shared:" shared
    else if (dangling["A"] || dangling["B"] || !rooted["A"] || !rooted["B"])
        print "UNDETERMINED, a chain has no traced origin"
    else print "INDEPENDENT on the recorded edges"
}
EOF

for inf in 0 1; do
  echo "--- inf=$inf"
  awk -v a=vettimes-2010 -v b=express-2010 -v inf=$inf -f indep.awk edges.tsv
done
```

Observed program output (the `--- inf=` separator lines are omitted):

```text
A: vettimes-2010 eden-report
B: express-2010
UNDETERMINED, a chain has no traced origin
A: vettimes-2010 eden-report wp-edit-2008
B: express-2010 eden-report wp-edit-2008
DEPENDENT, shared: eden-report wp-edit-2008
```

`inf=0` uses only Confirmed links. `inf=1` also uses inferred ones. The honest report is: "Dependence is an **Inference**. On confirmed links alone it is undetermined. Either way, I cannot count these as two independent sources."

The `ORIGIN` row rests on the editor's account as reported by others, so keep that attribution in your ledger.

#### The failed path

**Wrong hypothesis:** "Several publications used the name in June 2010, so it is an established name, confirmed independently of Wikipedia."

**Evidence that kills the independence argument:** the 2008 edit predates the coverage; *Vet Times* names a single report; and the *Express* repeats that report's nickname, count and county.

**What it corrects:** agreement measures independence only after you know how each source came to agree.

#### Misconception 1: "Two websites saying the same thing are two sources"

- **Predict:** two sites state an identical, unusual figure. Is that stronger than one?
- **Refute:** the *Express* and *Vet Times* case shows two publishers leading back to the same material.
- **Repair:** count **traced, separate origins**, not websites.

#### Misconception 2: "A reputable outlet needs no corroboration"

- **Predict:** a major newspaper's obituary quotes a composer. Can you accept the quote as his?
- **Refute:** after composer Maurice Jarre died in March 2009, a university student added an invented quote to Jarre's Wikipedia article. It appeared in obituaries including the *Guardian*'s and the London *Independent*'s. The *Guardian* later published a correction. According to the *Irish Times*, corrections followed only after the student contacted newspapers.
- **Repair:** reputation can be a reason to read a source early. You still ask where **this particular fact** came from. A correction is also worth looking for.

#### Timebox, stop rule and privacy boundary

**Novice timebox:** 15 minutes per pair of sources: 2 to fix the claim, 10 to trace, 3 to record the verdict.

**Stop and re-triage if:**

- After 10 minutes a chain still has no origin. Mark it UNDETERMINED and look for a source with a different collection path.
- Both chains hit the same node. Stop counting them as two; further downstream copies will not help.
- The next step would require identifying or profiling a private person. Stop unless it is necessary, lawful and proportionate to your stated purpose.

**Data Privacy Act (RA 10173):** testing independence does not give you permission to collect more personal information. Here, the claim can be traced without pivoting on the editor's network address or accounts, even though an edit history can expose such details. The students in both cases are described by role, because their names add nothing to this lesson.

### Contrasting Cases

#### Case A: dependent, Philippine example

The poem *Sa Aking Mga Kabata* is popularly attributed to José Rizal as a childhood work. Its earliest known publication is a 1906 book by Hermenegildo Cruz, after Rizal's death. The stated chain runs:

**Rizal (alleged) → Saturnino Raselis (alleged) → Gabriel Beato Francisco → Cruz → later reprints**

A textbook and a website that both rely on Cruz are **one** path, however many decades separate them. No manuscript in Rizal's hand is known. Historians have disputed the attribution; Ramon Guillermo (2021) found no evidence that Raselis existed and proposed Francisco as the likely author, while noting that the case for him may not yet be very strong. Showing that support is thin does **not** by itself show who wrote the poem.

#### Case B: separate paths, same 2009 incident

**Claim:** the Jarre text was added to Wikipedia after his death.

- **Path 1:** the student's own account.
- **Path 2:** Wikipedia's revision history, the site's timestamped log of edits, which the *Irish Times* reported as showing the insertions.

One comes from a participant; the other from a system record. For the timing claim, these are separate paths. Two newspapers retelling the student's account would not be. In your own work, open the revision log yourself; a newspaper's description of it is a step removed.

#### Case C: Philippine registries (patterns, not real findings)

| Pair | Claim | Verdict and reason |
| --- | --- | --- |
| SEC record + company website repeating its filed address | "The company operates at this address" | **Dependent:** both statements come from the company |
| PhilGEPS notice + aggregator repost of it | "This procurement was posted" | **Dependent:** the repost copies the notice |
| SEC record + your lawful, in-scope observation from public street-level imagery of company signage | "The company had a presence at this address" | **Potentially independent:** filing and imagery are different paths, but check dates and entity identity |

#### Non-example: this is not corroboration

A live page plus its web-archive capture is **one source at two times**. The capture can show that the text existed then. It does not give the text a second origin.

### Exit Check (Unassisted Production)

> [!question] Faded example  
> Add *The Independent* to the trace. Compare it with the *Express*. Which links would you record, with what status? What verdicts do you expect with `inf=0` and `inf=1`?

> [!check]- Answer & Why  
> Record `independent-2010 → eden-report` as **Inference**: the nickname and county match, but this unit's evidence includes no statement of derivation from the article itself. The count is not in the quoted caption, so this match is weaker than the *Express* match.
>
> With `inf=0`: **UNDETERMINED**, because neither newspaper has a confirmed upstream link. With `inf=1`: **DEPENDENT**, sharing `eden-report` and `wp-edit-2008`. Reading the full article could change the recorded links.
>
> Run it with `a=express-2010 b=independent-2010`.

> [!question] Mechanism recall  
> Why can a copy not corroborate its upstream? Why is "no shared node found" not enough for INDEPENDENT?

> [!check]- Answer & Why  
> A copy inherits the upstream's error, so it offers no separate chance to expose it. Missing a shared node may only mean that a chain is untraced. Independence needs both chains to reach origins without meeting.

> [!question] Discrimination  
> Article A cites Wikipedia for a person's founding year of a business. Article B is on a different news site, has different wording and cites nothing. Are they independent?

> [!check]- Answer & Why  
> **UNDETERMINED** on these facts. Different wording and ownership do not trace B. Look for an interview, a record or a stated source. Also check what the date means: a registration date and a claimed founding date answer different questions.

> [!question] Novel transfer (hypothetical)  
> A challenge asks where a photo was taken. A blog and a social post both name the same town beside the same image. A reverse image search shows that the post appeared earlier. What do you do?

> [!check]- Answer & Why  
> Treat the location labels as possibly one chain; "earlier" alone neither proves copying nor makes the post the origin. Then use a different path: extract signs, road markings or vegetation and verify the place against satellite and street-level imagery. Matching pixels corroborate that the image was reused, not that its caption is true.

> [!question] Spiral link: archives and registries  
> You have a company's "About" page, an archived copy of it, and a news profile quoting its press release. All give the same founding year. How many origins have you shown for the year?

> [!check]- Answer & Why  
> At most **one company-controlled origin**, if the page and release carry the company's own statement. The archive is the same page at another time. A registry might establish a registration date, which may differ from the founding year. Its self-filed fields may also lead back to the company.

### Retention Anchors

**Primitives**

- **Independent source:** a distinct collection path to the same claim.
- **Circular reporting:** a claim returns, through other sources, to support itself.
- **Independence test:** fix the claim, trace both chains, then check origins and shared nodes.

**Causal edges**

- Shared upstream → shared error → agreement adds no independent check.
- Untraced chain → UNDETERMINED.
- Press or reference-work repetition → looks like wider support, even when no new evidence exists.

**Refuted**

- "Two websites means two sources."
- "A reputable outlet needs no corroboration."
- "A later copy or archive capture is a second witness to the fact."

**One-line field habit:** *Where did each one get this?*

### Sources

- [Vet Times, 22 June 2010 coverage of the Eden Wildlife Report (PDF)](https://www.vettimes.co.uk/app/uploads/wp-post-to-pdf-enhanced-cache/1/scorpions-wild-cats-and-parakeets-on-the-loose-in-great-britain.pdf)
- [Wiktionary: citations for "Brazilian aardvark"](https://en.m.wiktionary.org/wiki/Citations:Brazilian_aardvark)
- [Wikipedia: Brazilian aardvark](https://en.wikipedia.org/wiki/Brazilian_aardvark)
- [The Dish: excerpt of *The New Yorker*, "How a Raccoon Became an Aardvark"](https://dish.andrewsullivan.com/2014/05/26/the-invention-of-the-brazilian-aardvark) (the full original was not opened)
- [Irish Times: the Jarre quote hoax](https://www.irishtimes.com/news/student-s-wikipedia-hoax-quote-used-worldwide-in-newspaper-obituaries-1.759391)
- [Columbia Journalism Review: the *Guardian* correction](https://www.cjr.org/behind_the_news/the_wikiback_effect.php)
- [Wikipedia: Sa Aking Mga Kabata](https://en.wikipedia.org/wiki/Sa_Aking_Mga_Kabata)
- [Inquirer: "Did young Rizal really write poem for children?"](https://newsinfo.inquirer.net/45479/did-young-rizal-really-write-poem-for-children)
- [Guillermo, *Humanities Diliman* 18:2 (2021)](https://journals.upd.edu.ph/index.php/humanitiesdiliman/article/download/8532/7470)

## Stating confidence and the overturn condition

## Stating confidence and the overturn condition

### Advance Organizer

**Goal.** For one claim, write down (1) a confidence label of low, moderate or high, with the criteria it met, and (2) one observation that would lower it. You do this inside a timebox.

**Where this fits.** You run this after you have a candidate answer and at least one source, and before you commit the answer. It applies to coordinates, registry facts, and "who or what is behind this" claims alike.

**Quick refreshers.**

- *Independent source (ch06.it01):* a source with its own collection path to the fact. If you trace two sources back and they share an origin, they count as one.
- *Competing hypotheses and the overturn condition (ch01.it02):* the answers you must rule out, and the observation that would change your mind.

**Three new terms, defined now.**

- **Ordinal confidence.** Ordered labels (low < moderate < high) with *no numbers between them*. You do not write "80%". Each label has written criteria, so two people applying the same criteria to the same ledger get the same label.
- **Source reliability vs. information credibility.** *Reliability* rates the source's kind and track record. *Credibility* rates this specific piece of information. A reliable source can carry a wrong item, and a shaky source can carry a right one, so you rate them separately.
- **Overturn condition as a testable observation.** A sentence that names where you would look, what you would see, and the label you would drop to.

**Timebox for a novice:** about 15 minutes per claim (breakdown in the Worked Example).

> [!question] Entry Prediction  
> Two solvers both answer "the photo was taken in Budapest."
>
> - **Solver A** has one reverse-image result. It feels certain.
> - **Solver B** has an image-search lead and a map-imagery match, and feels unsure about both.
>
> Who should write the higher confidence label, and what would you check to decide?
>
> > [!check]- Answer & Why  
> > **Solver B**, provided the two sources have different origins. The label is computed from the structure of the evidence: how many distinct collection paths there are, whether they separate the competing answers, and whether any is contradicted. It is not computed from how sure the solver feels. Solver A's single path is the naive step that fails: a strong feeling replaces a check. The check is to trace each source to its origin and count the distinct origins.

### Conceptual Why + Worked Example

#### Why the label cannot be a feeling

Feeling is private and cannot be audited. Evidence structure can. Your reader (a teammate, a judge, you in an hour) needs the *reasons* for the label. High does not mean certain. It means that being wrong would require several independent things to have failed at once, and the overturn condition says what that failure would look like.

#### The written rubric

| Label | All of these must hold |
| --- | --- |
| **low** | Anything weaker: one origin that is not diagnostic, origins that are not independent, a source contradicted and unresolved, or reliability untested. |
| **moderate** | Either two or more independent origins that agree but are *not shown* to be diagnostic, or one origin that *is* diagnostic with reliability at least mixed. Nothing contradicted. |
| **high** | Two or more independent origins, and a recorded feature that separates the competing hypotheses (diagnostic evidence). Credibility is corroborated, the weakest source is at least mixed, and the status is Confirmed. |

**Reliability scale:** *proven* (a known production path and a track record for this kind of question), *mixed* (made by interested or anonymous parties, or editable), *untested*.  
**Credibility scale:** *corroborated*, *uncorroborated*, *contradicted*.

Confidence attaches to **a claim at a stated precision**. "Budapest" and "within 111 m of these coordinates" are different claims and can carry different labels.

```mermaid
flowchart TD
  A["Claim plus stated precision"] --> B["List each source used"]
  B --> C["Trace each source to its origin"]
  C --> D{"Distinct origins?"}
  D -->|"0 or 1"| E["low; moderate only if that one source is diagnostic and not untested"]
  D -->|"2 or more"| F{"Do the sources separate the competing hypothesis?"}
  F -->|"No, only consistent"| G["moderate"]
  F -->|"Yes, feature recorded"| H["high, if none contradicted"]
  E --> I["Write overturn: If observation, then lower label"]
  G --> I
  H --> I
```

#### Worked example: HSCTF 8 `geographic-mapping-2`, picture 3

**Artifact.** This is a retired challenge, archived with a public writeup at `https://ctftime.org/writeup/29025`. The challenge files are `picture2_1.png`, `picture2_2.png` and `picture2_3.png`. I am working from the writeup's description. I have not reproduced the image, and the writeup says picture 3 carries a lot of visible text. The writeup reports that searching the two text strings "Ruta 40" and "Cervesa Alpha" surfaced a TripAdvisor listing for the restaurant, and that Street View was then used to validate the location, giving 42.569,1.489. [ctftime](https://ctftime.org/writeup/29025)

**Step 1: Read the prompt for the answer it wants (2 min).** The challenge asks for coordinates to three decimals and notes that this is a range of roughly 111 meters. So the claim is: *"Picture 3 was taken at 42.569,1.489, ±~111 m."* The label will attach to that precision. [ctftime](https://ctftime.org/writeup/29025)

**Step 2: Choose the first method from the artifact (decision).** The artifact has readable text. Text gives you an exact string to search. The alternative, reverse-image search (what picture 1 needed), returns *look-alikes*, which are weaker because similarity is not identity. I reject it here as the first move because a quoted-phrase query is a sharper hypothesis test: a hit that matches both strings is far more specific than a hit that merely looks alike.

**Step 3: List sources and rate them (3 min).**

| Id | Source | Origin (who produced the fact) | Reliability | Credibility of this item |
| --- | --- | --- | --- | --- |
| S1 | The challenge photo | The challenge author | n/a | It supplied the selectors and cannot corroborate its own location. |
| S2 | TripAdvisor listing | Business- and user-submitted listing data | mixed | uncorroborated until S3 |
| S3 | Street View frame at the coordinate | A camera capture, an unrelated collection path | mixed (for the pair, weakest is S2) | corroborates S2 if it matches |

**Step 4: Apply the independence test (2 min).** Trace S2 and S3 to their origins. S2 comes from listing submissions and S3 from a camera capture, so they have **two distinct origins**. S1 is the subject being located, not a source about itself.

**Step 5: Check whether the pair is diagnostic (3 min).** The competing hypothesis is a *different venue with a similar name*. Street View separates the two hypotheses **only if** you match something other than the name: shopfront shape, neighbouring signs, street layout. The writeup says Street View was used to validate but does not say what matched. So from the writeup alone, `diag = no`.

**Step 6: Rate and write the overturn condition (3 min).** Two independent origins, not shown diagnostic, nothing contradicted: **moderate**. The overturn condition is *"If the Street View frame at that coordinate shows a different shopfront from the photo, then low."* In a live run you would record the matched non-name feature, flip `diag` to `yes`, and the rubric would then permit **high**.

#### Runnable check: a ledger linter

The ledger keeps its first four columns from ch00.it02 (claim, source URL, retrieval time, capture artifact). The linter covers only the judgment columns, keyed by the same row id. It refuses to let a label outrun its criteria. It checks the *shape* of the overturn condition, not whether it is true.

**Base image:** `debian:12` or `kali-rolling`. **Package:** `mawk` (the default `awk`) or any POSIX awk; the script uses no extensions. **Observed on:** Ubuntu 24.04.5 LTS with `mawk 1.3.4 20240123`. I did not run it on a Debian or Kali image here, so treat the output on those images as [Unverified]. No licensed tools are needed.

```bash
awk --version | head -1        # record the version in your transcript
printf 'id\tclaim\tstatus\tindep\tdiag\tweakest_rel\tcred\tconf\toverturn\n' > conf.tsv
printf 'P3-venue\tPicture 3 shows the Ruta 40 venue at 42.569,1.489 (+-111 m)\tInference\t2\tno\tmixed\tcorroborated\tmoderate\tIf the Street View frame at that coordinate shows a different shopfront from the photo, then low\n' >> conf.tsv
printf 'P1-lead\tPicture 1 was taken in Hungary\tUnverified\t1\tno\tmixed\tuncorroborated\thigh\tIf something new comes up\n' >> conf.tsv
printf 'P1-lead2\tPicture 1 was taken in Hungary\tUnverified\t1\tno\tmixed\tuncorroborated\tlow\tIf the Maps view of the river and buildings in Budapest does not match the photo layout, then low; if it matches, then moderate\n' >> conf.tsv

cat > lint.awk <<'EOF'
BEGIN{FS="\t"}
NR==1{next}
{
  bad=""
  if ($8!=''low'' && $8!="moderate" && $8!="high") bad=bad " conf-not-on-scale"
  if ($8==''high'' && !($4>=2 && $5==''yes'' && $7=="corroborated" && $3==''Confirmed'' && $6!="untested")) bad=bad " high-criteria-unmet"
  if ($8==''moderate'' && !(($4>=2 || ($4==1 && $5=="yes")) && $7!="contradicted")) bad=bad " moderate-criteria-unmet"
  if ($9 !~ /^If .+, then (low|moderate|high)/) bad=bad " overturn-not-testable-shape"
  print $1 "\t" (bad=="" ? "OK" : "FAIL:" bad)
}
EOF
awk -f lint.awk conf.tsv
```

Observed output (first line is the version string from `awk --version`; the table is tab-separated):

```text
mawk 1.3.4 20240123
P3-venue	OK
P1-lead	FAIL: high-criteria-unmet overturn-not-testable-shape
P1-lead2	OK
```

The awk script exits 0 even on `FAIL`, so read the lines. It only blocks *over*-claiming, so you must still judge under-claiming yourself.

#### The failed path (and the misconception it corrects)

`P1-lead` is the row you write when you copy your feeling into the label. Picture 1 in the same challenge is the case. The writeup's first lead was a look-alike image tied to a video whose title was in Hungarian. [ctftime](https://ctftime.org/writeup/29025)

**The wrong hypothesis:** *"The Hungarian-titled video shows the same place, so the photo was taken in Hungary."* The writeup does not record anyone adopting it. It is the shortcut the evidence has to rule out.

**The evidence that kills it as a sufficient basis:** the title's language tells you what language the uploader writes in, not where a picture was taken. One engine result is one origin, and it is a look-alike, not a match. The lint run shows the row failing at `high`. The honest row is `P1-lead2`: low, with a testable overturn condition.

> [!warning] Two sentences you will be tempted to write  
> *"I'm confident it's right."* That is a feeling, not a label. *"High, so it's certain."* High means being wrong would take several independent failures, and it never means zero. That is why every row, including a high one, carries an overturn condition.

#### Timebox and re-triage

| Step | Novice time |
| --- | --- |
| State claim + precision | 2 min |
| List sources, trace origins | 5 min |
| Rate, check diagnostic | 3 min |
| Write overturn, run lint | 3–5 min |
| **Total** | **≈15 min per claim** |

**Stop and re-triage if:** at 10 minutes you still hold only one origin. Write `low` with its overturn condition and hand the sub-question back to triage. Do not spend the remaining time making a weak label sound strong.

### Faded Example

Same challenge, picture 1. The writeup reports that Google Images turned up a look-alike tied to a Hungarian-titled video, that adding "Hungary" to the query surfaced another similar image taken at Budapest, and that the exact spot was then found on Google Maps using the river and the buildings, giving 47.504,19.045. [ctftime](https://ctftime.org/writeup/29025)

Partial ledger. Fill the blanks.

| Lead | Origin | Who asserted the location | Reliability | Credibility |
| --- | --- | --- | --- | --- |
| L1 Hungarian-titled look-alike | Engine's index of crawled pages | Uploader's title (a language, not a place) | ___ | ___ |
| L2 look-alike "taken at Budapest" | Engine's index of crawled pages | Uploader's caption | mixed | ___ |
| L3 Maps match: river and buildings | Map data, compared by you | You | ___ | ___ |

> [!question] Fading step A: count the origins  
> How many **distinct origins** do L1, L2 and L3 give, and which pairs fail the independence test?
>
> > [!check]- Answer & Why  
> > **Two distinct origins.** L1 and L2 both come out of the engine's index of crawled web images, so they are one collection path: similarity matching over other people's uploads. L3 is map data compared by you, which is separate. The L1/L2 pair fails the independence test because finding two look-alikes does not give a second path; it gives the same path twice. L1 is also only a language hint, so its reliability for a *location* claim is `untested`.

> [!question] Fading step B: label and overturn  
> Give a label for **(i)** "the photo is in Budapest" and **(ii)** "the photo is at 47.504,19.045 within ~111 m". Then write an overturn condition for (ii) that passes the lint's shape check.
>
> > [!check]- Answer & Why  
> > **(i) High, conditional on one thing you must record.** There are two origins (engine look-alike with an uploader's "Budapest" label, and your map match), and nothing is contradicted. The map match is diagnostic only if you write down a matched *feature*, such as a specific building outline together with the river bend, because "a river" alone fits many cities. **(ii) Moderate.** The map match supports the area, but the writeup shows no independent check of the *exact vantage point* to ~111 m, such as a street-level frame, so the precision claim is not shown diagnostic. **Overturn for (ii):** *"If the building outlines along the river in Maps at 47.504,19.045 do not match the photo's skyline when viewed from the same bank, then low."* It names where to look, what you would see, and the label you would drop to.

### Boundary Conditions & Failure Modes

**1. Two sources, one origin.** If tracing both leads to the same producer, count one. This is the circular-reporting case (ch06.it01). Fix: write the origin in its own column before you count.

**2. A label with no testable overturn condition.** "If I find something new" cannot be observed. Fix: name the place, the observation and the drop.

**3. Same name, different entity.** A text match proves the strings match, not that the entities do. This is why Street View was only diagnostic if something *other than the name* matched.

**4. Precision mismatch.** A source good enough for "Budapest" may not be good enough for "within 111 m." Rate each claim at its own precision.

#### Philippine sources and the Data Privacy Act ceiling

Each registry answers one question and cannot prove another. Never use one without the question it answers.

| Question | Registry | What it cannot prove |
| --- | --- | --- |
| Is this corporation registered, under what name? | **SEC** corporate records | That a same-named entity elsewhere is this one; records can lag changes. |
| Is this business name registered for a sole proprietor? | **DTI** business name records | Who actually operates it today. |
| Did this entity bid or win a government contract? | **PhilGEPS** procurement | That the supplier profile is independent of the SEC record. Check whether it was built from the same certificate; if so, it is one origin [Inference]. |
| What did a court decide? | **Supreme Court** decisions | Anything about people outside the case; names can collide. |
| What was officially published? | **Official Gazette** | That a notice is the current state of affairs. |

**Data Privacy Act (RA 10173).** *Personal information* identifies a person. *Sensitive personal information* (for example health, government-issued ID numbers, or proceedings for offenses) carries stricter rules. Processing must be lawful, proportionate and tied to a stated purpose. In this course that means **fictional or consenting personas only**.

**The confidence ceiling rule:** if the only way to move from moderate to high is to collect more personal information about an individual than the stated purpose needs, **stop and report the current label.** Effort does not override the ceiling, and a record being public does not make the purpose irrelevant. This is a course boundary, not legal advice; ask your organiser or a lawyer about real engagements.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem (unassisted)  
> **Claim:** "Picture 2 of HSCTF 8 `geographic-mapping-2` is at 53.62, 11.41." The writeup says to crop to the right part of the image, where the modern-art-like object is most identifiable (an uncropped query was read as a generic fence). It then searched the crop with the keyword "castle" because a castle is visible in the background, found similar images with locations, and confirmed the spot in Maps satellite view. The challenge asks for **two decimals** for this picture. Fill in a ledger row: `indep`, `diag`, `weakest_rel`, `cred`, `conf`, and an overturn condition that passes the lint. Then say what changes if the challenge had demanded three decimals.  
> [ctftime](https://ctftime.org/writeup/29025)
>
> > [!check]- Answer & Why  
> > **Origins:** the engine's similar-image locations (third-party uploader labels, reliability mixed) and the satellite imagery you compared yourself, so `indep = 2` and `cred = corroborated`. **Diagnostic:** at two decimals (~1.1 km) a large, unique landmark is *enough*. If you record that the castle's position relative to the art piece matches the photo, then `diag = yes` and **high** is allowed. If you only note "looked similar," then `diag = no` and the label is **moderate**. **Overturn:** *"If the castle in satellite view lies on the opposite side of the art piece from where it appears in the photo, then low."* **At three decimals (~111 m)**, a landmark seen from afar no longer pins the vantage point, so you would need a street-level frame to keep `diag = yes`, or you drop to moderate. Diagnostic-ness depends on the precision of the claim, so the same evidence supports different labels at different precisions.

> [!question] Transfer: a Philippine registry case (template, not a real entity)  
> A fictional "Company X" appears in an SEC corporate record. A PhilGEPS supplier profile has the **same name** and lists an award. Your question: *"Did the SEC-registered Company X win this award?"* How many independent origins do you have, what label is defensible, and what is your overturn condition? Which Data Privacy Act issue, if any, stops you from raising it?
>
> > [!check]- Answer & Why  
> > **Origins:** possibly one. If the PhilGEPS profile was built from the same registration documents, it is the SEC record echoed back, and the independence test fails [Inference; verify by checking which registration identifier or document the profile displays]. A shared name proves strings match, not that the entities match, so the pair is **not diagnostic** and the defensible label is **low to moderate**. **To reach high** you need a *distinguishing identifier* (a registration number or registered address, if displayed) that matches across both records, plus an independent third source. **Overturn:** *"If the identifier shown on the PhilGEPS profile differs from the one on the SEC record, then low."* **DPA:** if the owners or officers are individuals and you would have to gather their personal details to break the tie, you stop at the current label unless they are consenting personas or your organiser has defined that as in scope.

### Retention Anchors

**Decision triggers**

- Candidate answer in hand: trace each source to its origin, then count distinct origins before you write a label.
- Two origins: ask whether you can *name a recorded feature* that separates the competing hypotheses. If you cannot, the label is moderate at most.
- Label written: write the overturn condition as *If [where + what you'd see], then [label]*, and run the lint.
- One origin at 10 minutes: write low plus its overturn, then re-triage.

**Invariants**

- The label is computed from criteria, never from how sure you feel.
- High means "wrong only if several independent things failed", never "certain."
- Reliability rates the source, credibility rates the item, and they are separate columns.
- Confidence attaches to a claim at a stated precision.
- Every row, including high, carries an overturn condition.

**Error traps**

- Counting two look-alike hits as two sources.
- Reading a title's language, or a matching name, as a location or an identity.
- Writing "if something new comes up" as an overturn condition.
- Chasing high by collecting more personal information than the stated purpose allows.

**Spiral links:** the ledger and status labels (ch00.it02) gain judgment columns here. The overturn condition (ch01.it02) now has a required testable shape. The independence test (ch06.it01) is the first input to the label.

## Failure-mode matrix: where each method is wrong and what catches it

## Failure-mode matrix: where each method is wrong and what catches it

### Advance Organizer

**Where you are.** This is Chapter 6, unit 20 of 23. You can already run seven kinds of collection: search operators, archives, file metadata, reverse image search, WHOIS/DNS, handle pivots, and registries. This unit asks the opposite question for each one: **when does it hand you a wrong answer, and what do you check next?**

**Four things you already have:**

- *Overturn condition (ch06.it02):* you state confidence as low, moderate, or high, and write the observation that would change your answer.
- *File metadata (ch03.it01):* fields like camera, capture time, and GPS are the file describing itself, and anyone can edit them.
- *Shared infrastructure (ch04.it03):* an IP address or CDN can sit in front of many unrelated sites, so a link between infrastructure and a person is not ownership.
- *Identity collision (ch05.it01):* a handle or name that matches in two places may belong to two different people.

**Three new ideas:**

- **Decoy (planted or staged artifact):** content placed so that a collector will find it and believe it. The author may be the target, an adversary, or a challenge designer.
- **Stale-data failure:** the source was once correct, but the world or the source's own record moved on and you read the old state as the current one.
- **Failure-case / check pair:** for each method, one concrete case where it returns a wrong answer, paired with the second check that exposes it.

**Timebox for a novice:** 45 minutes. That is about 10 minutes on the matrix, 20 on the bench run, and 15 on the exit check.

**Stop and re-triage if** you have spent 10 minutes on a single matrix row, or a bench command errors twice. Read the observed transcript instead and move on.

> [!question] Entry Prediction  
> A target wants to mislead you using *only* the metadata inside a photo file. (1) What would they have to do? (2) Would the file itself show you the deception? Commit to an answer before opening the check.

> [!check]- Answer & Why  
> (1) They only have to rewrite the fields (camera, time, GPS). The file stores them as plain values, with no signature to break. (2) Usually no. A faked field looks identical to a real one because the file is the only witness for its own contents. Only a check that comes from *outside* the file can contradict it. You will see this happen in the bench run below.

### Concrete-to-Abstract Model

**Concrete case.** In April 2016, journalist Kashmir Hill reported that a commercial IP-geolocation database, MaxMind's, had mapped about 600 million IP addresses to one house in rural Kansas. The reason was a design default. When the database knew only that an address was somewhere in the US, it pointed to the center of the country. For years, people chasing scammers and stolen devices arrived at that property, including police. The tool did not malfunction. It answered a question it could not really answer, with a precise-looking coordinate. [The Country +2](https://www.nzherald.co.nz/the-country/news/how-a-quiet-us-home-wound-up-with-600-million-ip-addresses-and-a-world-of-trouble/BRXF7QZJMVPO4ZVOX6XBTNMRZM)

**Representational view.** Every method returns a *claim* with an origin. The claim fails in a small number of ways, and each failure points to a different second check.

```mermaid
flowchart TD
  A["Method returns a claim"] --> B{"Who or what produced the claim?"}
  B -->|"Target or adversary"| C["Decoy risk: planted or staged artifact"]
  B -->|"Database or registry"| D{"How old is the data?"}
  B -->|"Match by name, handle or face"| E["Collision risk: label matched, entity not"]
  D -->|"Unknown or older than the event"| F["Stale-data risk"]
  D -->|"Known and current"| G["Still check defaults and false precision"]
  C --> H["Second path: different origin AND different failure mode"]
  E --> H
  F --> H
  G --> H
  H --> I["Paths agree: raise confidence one step"]
  H --> J["Paths disagree: log both, find the weaker origin"]
```

**Invariant.** A second source corroborates only if its *origin* and its *way of failing* both differ from the first. Two fields in the same file, or two sites quoting the same post, are one source counted twice.

#### The matrix

| Method | Case where it is wrong | Why | Check that catches it | Anchor |
| --- | --- | --- | --- | --- |
| Search operators | A quoted phrase returns many hits, all copies of one post, or a snippet of text since edited | Circular origin; stale index | Trace each hit to its origin; compare against capture date | Pattern (no archived case chosen); exit-check practice |
| Archive snapshot | Reader infers the owner wrote what the snapshot shows | Shows existence at a time, not authorship; gaps | Second capture path plus a third-party attribute | Pattern |
| File metadata | Camera, time, GPS all agree and all were typed by hand | Self-asserted, so decoy | Scene check outside the file (landmarks, shadows, satellite vs street) | Bench run below; MH17 imagery |
| Reverse image | Earliest or most popular hit is a re-upload or a look-alike | Visual match, not same source | Non-visual attribute: dated third-party record | Pattern |
| WHOIS / DNS / IP | An IP "located" at a house; a shared host blamed for a tenant | Database default; co-tenancy | Block holder via RDAP and hosting ASN; look for many unrelated IPs at one coordinate | Kansas case above |
| Handle or name pivot | Same name, different person | Identity collision | Third-party attribute plus a second, unshared selector | Tripathi case below |
| Registry | "No record" read as "never existed"; same name read as same entity | Stale or lapsed record; scope | A different registry covering the same entity, plus date fields | DTI business-name rules below |

> [!warning] Philippine Data Privacy Act boundary (RA 10173)  
> A registry row that names a person, such as a sole proprietor's business-name record, is **personal information**. It does not become free to compile because it is "public". Processing must still have a legitimate purpose, be transparent, and be proportionate. In this course you work on retired challenges and on fictional or consenting personas only. Nothing here asks you to look up a real private individual. Sensitive personal information (health, government IDs, and similar) stays out of any ledger.

### Worked → Faded Practice + Misconception Repair

#### Worked example A: a decoy image (real, archived, retired)

**Artifact.** On 21 July 2014, the Russian Ministry of Defence presented satellite images at a press briefing about the MH17 shootdown. In May 2015, Bellingcat published a forensic analysis of them. [slideshare](https://www.slideshare.net/slideshow/forensic-analysis-ofsatelliteimagesen/48885382)[bellingcat](https://www.bellingcat.com/news/uk-and-europe/2015/05/31/mh17-forensic-analysis-of-satellite-images-released-by-the-russian-ministry-of-defence)

**Step 1, read the file's own claims.** Bellingcat reported that metadata tags showed the images had been edited and compressed in Adobe Photoshop CS5. [themoscowtimes](https://www.themoscowtimes.com/archive/report-russias-defense-ministry-doctored-mh17-satellite-images)

- *Wrong hypothesis:* "The Photoshop tag proves the scene was fabricated."
- *What kills it:* the tag shows only that the file passed through that program. Cropping and recompression would leave the same tag. It proves a path, not a falsehood.
- *Alternative rejected:* stopping at the tag and publishing "doctored" would have been a metadata-only conclusion, and metadata is self-asserted.

**Step 2, move to a check outside the file.** The stronger line of evidence compared ground features in the MoD images against dated imagery collected separately. Bellingcat matched the size of a pool and crop patterns to Google Earth images from about a month earlier. Later, Bellingcat bought DigitalGlobe imagery of 17 July 2014, collected at 11:08 a.m. local time, and found clear discrepancies with the MoD image. [themoscowtimes](https://www.themoscowtimes.com/archive/report-russias-defense-ministry-doctored-mh17-satellite-images)[bellingcat](https://www.bellingcat.com/news/europe/2015/06/12/july-17-imagery-mod-comparison/)

**Step 3, test your own independence.** Google Earth and a purchased commercial image may share an upstream satellite provider. Trace each to its origin before counting them as two. [Unverified for this case: I did not trace the provider overlap.]

**Step 4, note contested method.** One image-forensics specialist publicly called parts of the report's image analysis a "how to not do image analysis". That is why the date conclusion should rest on comparison with dated outside imagery, not on error-level analysis or the tag alone. [Inference: my reading of which evidence carried the conclusion.] [bellingcat](https://www.bellingcat.com/news/uk-and-europe/2015/05/31/mh17-forensic-analysis-of-satellite-images-released-by-the-russian-ministry-of-defence)

**Ledger rows** (what I could honestly record from this authoring session):

| Claim | Source URL | Retrieved | Capture | Status |
| --- | --- | --- | --- | --- |
| MoD images misdated and edited | bellingcat.com/news/2015/05/31/mh17-forensic-analysis-of-satellite-images-released-by-the-russian-ministry-of-defence | 2026-12-05, search snippets only | None. Save the full report yourself | Unverified until you read the primary |
| 17 July imagery contradicts MoD image | bellingcat.com/news/europe/2015/06/12/july-17-imagery-mod-comparison/ | 2026-12-05, snippet only | None | Unverified until read |

**Confidence, as a learner reading secondhand:** low to moderate, because you have read reporting *about* the analysis. **Overturn condition:** an independently sourced, dated image from 14 or 17 July showing the same pool and field state as the MoD image.

**Timebox:** 25 minutes to read the primary report and fill the ledger. **Stop and re-triage if** you cannot trace both imagery sources to an origin in 10 minutes. Then label that row Inference.

#### Worked example B: a decoy you can build (bench demonstration)

This is a bench demonstration, **not a retired challenge**. It exists only to show the mechanism, and it makes no claim about any real person.

**Environment.** Ubuntu 24.04.5 LTS container (Debian family), Python 3, Pillow 13.0.0, ImageMagick 6.9.12-98, all as observed. The course tool is `exiftool` (Debian/Kali package `libimage-exiftool-perl`). It was not installed in my sandbox, so I used Pillow, the free equivalent, to write and read the fields. `exiftool -G -a staged.jpg` is therefore **[Unverified: not run here]**.

```bash
mkdir -p /tmp/demo && cd /tmp/demo
python3 - <<'EOF'
from PIL import Image
from PIL.ExifTags import Base, GPS, IFD
img = Image.new("RGB", (64, 64), "gray")
ex = Image.Exif()
ex[Base.Make] = "Canon"
ex[Base.Model] = "Canon EOS 5D"
ex[Base.DateTime] = "2015:01:01 08:00:00"
sub = ex.get_ifd(IFD.Exif)
sub[Base.DateTimeOriginal.value] = "2015:01:01 08:00:00"
gps = ex.get_ifd(IFD.GPSInfo)
gps[GPS.GPSLatitudeRef] = "N";  gps[GPS.GPSLatitude] = (14.0, 35.0, 0.0)
gps[GPS.GPSLongitudeRef] = "E"; gps[GPS.GPSLongitude] = (120.0, 59.0, 0.0)
img.save("staged.jpg", exif=ex)
EOF
sha256sum staged.jpg
python3 - <<'EOF'
from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS, IFD
e = Image.open("/tmp/demo/staged.jpg").getexif()
for k,v in e.items():
    if k in TAGS: print("IFD0", TAGS[k], v)
for k,v in e.get_ifd(IFD.Exif).items(): print("Exif", TAGS.get(k,k), v)
for k,v in e.get_ifd(IFD.GPSInfo).items(): print("GPS", GPSTAGS.get(k,k), v)
EOF
convert staged.jpg -strip stripped.jpg
python3 -c "from PIL import Image; print('EXIF fields after strip:', len(Image.open('/tmp/demo/stripped.jpg').getexif()))"
```

Observed output:

```text
c6e3db605a1cd11423ae688df721412d22f9a191fe2b7c24dac1cc278491870b  staged.jpg
IFD0 GPSInfo 152
IFD0 ExifOffset 114
IFD0 Make Canon
IFD0 Model Canon EOS 5D
IFD0 DateTime 2015:01:01 08:00:00
Exif DateTimeOriginal 2015:01:01 08:00:00
GPS GPSLatitudeRef N
GPS GPSLatitude (14.0, 35.0, 0.0)
GPS GPSLongitudeRef E
GPS GPSLongitude (120.0, 59.0, 0.0)
EXIF fields after strip: 0
```

**What this shows.**

- Camera, capture time, and a Metro Manila coordinate all agree, and every value was typed by hand. **Wrong hypothesis of this unit: "fields that agree with each other corroborate each other."** The file is internally consistent and entirely fake. Agreement inside one source is not independence.
- Stripping left zero fields. A platform that strips metadata gives you no evidence either way, so "no EXIF" proves nothing.
- Your hash will differ from mine, because it depends on library versions. Do not try to match it.

**Stale-time trap, same environment:**

```bash
TZ=Asia/Manila date -d '2024-03-09 16:30:00 UTC' '+%F %T %Z (%z)'
```

```text
2024-03-10 00:30:00 PST (+0800)
```

A post shown as 9 March, 16:30 UTC (a Saturday) is 00:30 on Sunday 10 March in the Philippines. Here `PST` is the tz database's abbreviation for Philippine Standard Time, not US Pacific. "Posted on 9 March" is true in UTC and false locally.

**Timebox:** 15 minutes. **Stop and re-triage if** `Image.Exif` or `get_ifd` raises an error. Your Pillow is probably older, so read the transcript above instead of debugging.

#### Faded step

> [!question] Fill in the Kansas row  
> A log claims an IP address "is at 38°N 97°W" per a commercial geolocation database. Write: (a) the origin of the claim, (b) the failure lens, (c) one second path that is independent, (d) a status label and an overturn condition written as an observation.

> [!check]- Answer & Why  
> (a) A commercial database's estimate, not the subscriber or the network operator. (b) False precision from a default placeholder, plus the infrastructure-vs-attribution trap. (c) The RDAP record for the IP block (holder, country, network) and the hosting ASN. These come from the registry that allocated the address, so the origin and the way of failing both differ. A second diagnostic: check whether *many unrelated* IPs resolve to the identical coordinate, which is the tell. (d) Inference at best, likely Unverified, since a database coordinate is one claim. Overturn: RDAP shows the block belongs to a hosting or CDN network, or unrelated addresses share the exact coordinate. Even after MaxMind moved its default point to a lake, reportedly customers do not often update their data, so stale copies of the old coordinate can persist. [muckrock](https://cdn.muckrock.com/outbound_composer_attachments/hexadecim8/106799/Kansas_couple_sues_IP_mapping_firm_for_turning_their_life_into_a_digital_hell__Ars_Technica.pdf)

#### Misconception repair

| Belief | What kills it | Evidence |
| --- | --- | --- |
| "Targets never plant or leave misleading information." | A decoy needs no tool; it needs only a collector who accepts it. | The MoD imagery above; `staged.jpg` |
| "Only tool bugs cause wrong answers." | The database worked as designed and returned its default. The method was wrong, not the software. | Kansas case |
| "A sound method means a correct answer." | A name spread as an identity claim: a Reddit user asked whether a missing student was a bombing suspect, and the claim was false and led Reddit to apologize to the family. The authoritative identification came from outside the crowd, once the actual suspect was identified and caught by law enforcement. | Tripathi case [cacm.acm.org +2](https://cacm.acm.org/?p=224907) |

> [!warning]  
> The Tripathi case is a cautionary record of harm to a real family. Study it as a failure of independent checking, and never as a template for targeting a real person.

#### PH registry: stale data in practice

The DTI Business Name Registration System covers sole-proprietorship names. Its own FAQ states a registration is valid for five years from the date of registration, and a name is registered at a stated territorial scope (barangay, city or municipality, regional, or national). A DTI notice also says it can only provide data on business names registered within the past five years. [dti](https://bnrs.dti.gov.ph/index.php/faq)[foi](https://foi.gov.ph/agencies/dti/executive)

**Question this registry answers:** "Is there a registered sole-proprietorship name, at what scope, and is the registration current?" It cannot answer "does this business exist?" A lapsed name, a corporation (registered with the SEC instead), or a different scope each produces a silent miss. [Unverified: check the live portal for which fields are public today.]

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In worked example B, the camera, timestamp, and GPS all agree. A teammate says, "Three fields agree, so confidence is high." Explain what is wrong with that reasoning, using the terms *origin* and *independence*.

> [!check]- Answer & Why  
> The three fields have one origin: the file describing itself, and here one author typed them all. Agreement among fields that share an origin does not test that origin. It is one claim counted three times, so it is not independent corroboration. Confidence stays low until a path with a different origin and a different way of failing (a scene check against satellite and street imagery, a dated outside record of the photo) agrees with it.

> [!question] Novice transfer, fictional persona  
> A *fictional, consenting* persona in a practice challenge claims to run "Marikit Test Bakery" (invented). A BNRS-style name search returns no active record. A teammate writes: "No such business. Confidence: high." (1) Name the failure mode. (2) Give two independent checks. (3) Give a status label and an overturn condition. (4) State your timebox and re-triage trigger.

> [!check]- Answer & Why  
> (1) Stale or lapsed data, plus scope. Absence from one registry is a silent miss, not proof of non-existence: a registration lapses after five years, the name may sit at a different scope, or the entity may be a corporation that would appear at the SEC instead. (2) Check the SEC for a corporate record, and look for procurement awards (PhilGEPS) or archived copies of the persona's own page with capture dates. Each has a different origin from the DTI search. (3) Status: **Unverified**, ordinal confidence **low**. Overturn: any dated record of the business, in any of those paths, from after the DTI search's cut-off. (4) A realistic novice box is 20 minutes, 10 per path. **Re-triage if** neither path yields a dated record in the time: stop and log the row as Unverified rather than searching longer. Stay inside the fictional or consenting persona. Do not run the same query on a real individual.

### Retention Anchors

- **Core primitives:** a claim has an origin; a failure has one of a few lenses (decoy, stale, collision, false precision); a second path counts only if its origin *and* failure mode differ.
- **Per-method pairs:** metadata fails by self-assertion, so check the scene; IP location fails by default placeholder, so check the block holder; name or handle fails by collision, so check a third-party attribute; registry fails by lapse and scope, so check a different registry.
- **Causal edges:** self-asserted fields cause decoys to be undetectable inside the file; unknown data age causes stale-data failures; label matching causes collisions; a shared upstream provider causes fake independence.
- **Boundary conditions:** this matrix describes failure shapes, not a complete list of sources. Several rows rest on patterns, not archived cases, and are labeled so. Everything here stays within retired material and fictional or consenting personas, and any registry row about a person is bounded by RA 10173.

## Chapter 6 Synthesis: Corroboration, Confidence, and Failure Modes

All scenarios below use retired material or fictional or consenting personas. Any registry row about a person stays inside RA 10173 (collect only what the stated purpose needs).

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Claim, written at a stated precision"] --> B["Trace each source to its origin<br/>Where did each one get this?"]
    B --> C{"Shared upstream or<br/>circular chain?"}
    C -- "chain not traced" --> U["UNDETERMINED<br/>(no independence credit)"]
    C -- "yes" --> D["Agreement adds no check<br/>count collapses to 1 origin"]
    C -- "no" --> E["Count distinct origins"]
    D --> F
    E --> F["Failure-mode matrix:<br/>do the paths also differ in failure lens?<br/>decoy / stale / collision / false precision"]
    F --> G["Label computed from criteria<br/>low / moderate / high"]
    R["Reliability (source) and<br/>credibility (item) kept as separate columns"] --> G
    G --> H["Overturn condition<br/>If where + what you would see, then label"]
    H --> I["Run the lint on the overturn condition"]
    I --> J["Ledger row: claim, precision, label, overturn"]
    U --> J
    P["Boundary: retired material, fictional or consenting personas,<br/>RA 10173 for person-related registry rows"] -.-> F
```

Read the map top to bottom. Independence feeds the count, the failure-mode matrix tests whether the paths can fail together, the label is computed from both, and the overturn condition makes the label testable.

### Side-by-Side Discrimination Table

| Confusable pair | Use A when… | Use B when… | Typical failure | What catches it |
| --- | --- | --- | --- | --- |
| **Independent source** vs **look-alike hit** | A distinct collection path reaches the same claim | Another page or site repeats the claim | "Two websites means two sources" | Trace both chains; check origins and shared nodes |
| **Circular reporting** vs **real corroboration** | You see the claim loop back through other sources to itself | Separate origins, each with its own evidence | Press or reference-work repetition looks like wider support | Find the earliest appearance; ask what each source actually saw |
| **Reliability** vs **credibility** | Rating the *source* (track record) | Rating the *item* (plausible, checkable here) | A reputable outlet "needs no corroboration" | Keep two columns; one never fills in the other |
| **UNDETERMINED** vs **low** | You have not traced the chain, so independence is unknown | You traced it and found one origin, or weak support | Treating an untraced chain as a second source | Trace first, then label |
| **Moderate** vs **high** | Two origins, but you cannot name a recorded feature that separates the competing hypotheses | Several independent things would all have to fail for you to be wrong | Chasing high by collecting more personal data than the purpose allows | Criteria, not feeling; high still carries an overturn condition |
| **Decoy** (metadata) vs **false precision** (IP location) | A self-asserted field can be planted | A lookup returns an exact-looking point that is only a placeholder for a wider area | Trusting the field or the dot on the map | Check the scene (metadata); check the block holder (IP) |
| **Stale** (registry) vs **collision** (name or handle) | Data age is unknown, or the registry's scope is narrow | Two things share a label | Lapsed record read as current; matching name read as identity | Check a different registry; check a third-party attribute |
| **Archive capture or later copy** vs **second witness** | It shows when a claim appeared | It repeats the claim | A copy treated as another observation of the fact | Ask what the copy observed rather than copied |

**Field habit:** *Where did each one get this?* Ask it before you count anything.

**Overturn lint (quick check):** it names a place (where), names something observable (what you'd see), and names the resulting label. "If something new comes up" fails all three.

### Interleaved Practice Set

> [!question]  
> **Problem 1.** In a retired practice challenge, the fictional persona "Kapitan Ilo" posts a photo. A candidate answer says it was taken at "Pier 9." The file's GPS field says Pier 9. Two fan pages say Pier 9, and both link to the persona's original post. Your teammate writes "high, three sources agree."
>
> Count the distinct origins, state the label, and write the overturn condition in the required shape.

> [!check]- Answer & Why  
> **Origins: one.** The GPS field is self-asserted by whoever made the file, and both fan pages trace back to the same post. Shared upstream means a shared error, so agreement adds no independent check. The GPS field and the post also share a failure lens (decoy), so even counting them separately would not give two paths with different failure modes.
>
> **Label: low** at "Pier 9" precision. Nothing has yet checked the scene itself.
>
> **Overturn condition (example):** *If the pier's recorded layout (breakwater shape, crane positions) in a dated third-party image shows a different pier than the photo's background, then reject Pier 9. If it matches, then moderate.*
>
> Why this works: it names where (a third-party image of the pier), what you'd see (a layout match or mismatch), and the resulting label.

> [!question]  
> **Problem 2.** A consenting CTF participant's fictional persona is "nightowl_fic." You find the same handle on two platforms. Both have a similar avatar style. Your draft ledger row reads: "Same person, high." The stated purpose is only to decide which of the two accounts belongs to the persona. A teammate suggests also looking up the persona's home address "to be sure."
>
> What is wrong with the row, what would you do instead, and what do you do about the address idea?

> [!check]- Answer & Why  
> **Problem with the row:** two look-alike hits are not two sources. A matching handle is a label match, so the failure lens is collision, and the avatar style is too weak to separate the hypotheses. Writing "high" here reflects confidence, not criteria.
>
> **Fix:** label it **low** for now. Check a third-party attribute, such as the organizer's own published roster listing the handle, or a link back from a page the persona does not run. If the roster names one of the two accounts, move to **moderate**. If it names a different handle, reject the match.
>
> **Overturn condition (example):** *If the organizer's roster lists a different handle for the persona, then reject this account.*
>
> **The address idea:** decline it. It is chasing high by collecting more personal information than the stated purpose allows, and the question can be answered without it. This also respects RA 10173.

> [!question]  
> **Problem 3.** Two IP-lookup sites both return the same coordinates for an address, in the middle of a city, and both say that city. A teammate says the agreement proves the city. How do you read this? Which failure lenses apply, how would you word the claim, and what do you check?

> [!check]- Answer & Why  
> **Lenses:**
>
> - **False precision.** An exact-looking dot can be a default placeholder for a much wider area, so it may not mean a street or even a city.
> - **Shared upstream.** Lookup sites can draw on the same underlying data, and until you trace that, treat their independence as **UNDETERMINED**.
> - **Stale.** The age of the data is unknown, and blocks change hands.
>
> **Claim wording:** state the precision you can defend (for example, country or region) and keep the label **low** until the upstream is traced.
>
> **Check:** the block holder, meaning who the address block is registered to and where. That is a different origin with a different failure mode.
>
> **Overturn condition (example):** *If the block-holder record shows an operator registered in another country, then reject the city-level claim.*

> [!question]  
> **Problem 4.** A reference page states a nickname for a public figure, with no source for months. Later, newspapers print the nickname. Then the reference page adds those newspaper articles as its citations. Someone argues, "Now it has press support, and there's an archive copy of the page too, so that's three witnesses." After ten minutes you have traced only that chain.
>
> What is the independence verdict, what do you write at the ten-minute mark, and what would change it?

> [!check]- Answer & Why  
> **Verdict:** circular reporting. The claim returns through other sources to support itself, and press repetition makes it look like wider support when no new evidence exists. A later copy or archive capture shows *when* the claim appeared, not that it is true. This is the pattern documented in the Jarre quote and "Brazilian aardvark" cases in the sources.
>
> **At 10 minutes:** one origin, so write **low** plus its overturn condition, then re-triage.
>
> **Overturn condition (example):** *If a primary record dated before the first appearance (an original interview recording or document) contains the nickname, then moderate. If none exists, then stay low.*
>
> The label comes from counting origins, not from how reputable the newspapers are. A reputable outlet still needs the origin traced.

### Novel Transfer Challenge

> [!question]  
> **Retired fictional challenge, "Lantern Night."** The persona is a fictional production company's mascot, and the participants consented. The question is: *at city precision, where was the featured photo taken?*
>
> Your notes contain:
>
> 1. The file's GPS field points to Cebu City's port area.
> 2. Two fan-wiki pages say "Cebu." Both link to the mascot's original post.
> 3. A business registry lists the fictional production company at an address in Cebu, last updated in 2019.
> 4. The post's caption is written in Tagalog.
> 5. In the photo, a ferry livery and part of a breakwater are visible, but you have not compared them to anything.
>
> For each numbered item, name the failure lens (or say it speaks to nothing). Then count origins about *the photo's location*, give a label with its precision, write the overturn condition, and name the single next check.

> [!check]- Answer & Why  
> **Item by item:**
>
> 1. **Decoy.** It is a self-asserted file field.
> 2. **Shared upstream.** Both pages trace to the same post, so they add no independent check.
> 3. **Stale, and scope.** The registry says where the *company* is registered, not where the *photo* was taken, and it is dated 2019. Different origin, but it does not speak to this claim.
> 4. **Nothing about location.** A caption's language is not a location, so do not read it as one.
> 5. **Untested.** It is the only item that could separate competing locations, but it has not been compared to anything yet.
>
> **Origins about the photo's location: one**, the uploader's own assertion (items 1 and 2 collapse into it).
>
> **Label: low** at "Cebu City port area" precision. Two origins with different failure modes would be needed for moderate, and only a nameable recorded feature that separates the hypotheses could support more.
>
> **Overturn condition:** *If the breakwater shape and ferry livery in a dated third-party image of the Cebu port match the photo's background, then moderate. If they match a different port's layout, then reject Cebu.*
>
> **Next check:** compare item 5 against an independent, dated image of the candidate port. The scene is the one path that does not rely on what the uploader says about it.
>
> **What this synthesizes:** tracing origins and spotting shared upstream, keeping reliability apart from credibility, matching a method to its failure lens (decoy for metadata, stale and scope for the registry), computing the label from criteria, and writing a testable overturn condition.


# Timed Integration

## Writing the finding: answer, two sources, confidence, overturn

## Writing the finding: answer, two sources, confidence, overturn

### Advance Organizer

**Goal.** Turn a finished evidence ledger into a one-page finding that a stranger can audit without asking you anything. The same page gives you the exact string the challenge wants.

**You already have two things this unit builds on.**

- The ledger row (claim, source URL, retrieval time, capture artifact, status label) from ch00.it02.
- Stating confidence and an overturn condition from ch06.it02: confidence is a written level, and the overturn is an observation someone could go and make.

**Three new things (the whole budget):**

1. The **finding report skeleton**: answer, two independent sources, confidence, overturn condition.
2. The **portable Markdown ledger export**: the ledger as plain text, so it survives copy/paste into any note app.
3. **Mapping the report to the requested answer format**: the last step, where a correct finding can still produce a wrong string.

**When to use it.** Use it once collection and corroboration are done and you are about to submit. Timebox for a novice: **15 minutes** to write from a complete ledger. If a section cannot be filled honestly, the problem is upstream (see Boundary Conditions).

> [!question] Entry Prediction  
> You have solved a challenge and typed the answer into the box. A teammate says: "Write it up so I can check it." You write, in order: what you searched first, what you searched second, and so on, ending with the answer. Name two things a checker could **not** do with this write-up.

> [!check]- Answer & Why  
> The checker cannot (1) tell which sources *support* the answer, because they are buried in the story. The checker also cannot (2) tell what would change your mind, because a story of what you did never states it. A chronological narrative records your path, not the claim's support. A reader has to reconstruct the support from the path, and that is the "questions" you were trying to avoid. The skeleton below is organised by what the **reader needs to audit**, not by what you did.

---

### Conceptual Why + Worked Example

**Why the skeleton has exactly these parts.** A finding is a claim someone else must be able to attack. Each part answers one attack:

| Reader's attack | Skeleton part that answers it |
| --- | --- |
| "What exactly are you claiming?" | **Answer** (one line, in the requested format) |
| "Says who?" | **Two independent sources** (distinct collection paths, each traced to its origin) |
| "How sure, and why?" | **Confidence** (low / moderate / high, with the criterion written next to it) |
| "What would prove you wrong?" | **Overturn** (a testable observation, not "new information") |
| "Can I check the rows myself?" | **Ledger export** (every row, portable) |

**The case.** picoCTF 2023, General Skills, *money-ware* (100 points). The challenge tells you a friend has been asked to pay bitcoin to 1Mz7153HMuxXTuR2R1t78mGSdzaAtNbBWX and asks which malware is responsible. The description gives the answer form as picoCTF{Malwarename}, with the first letter capitalised and the rest lowercase. The competition is over and the challenge is widely written up, so it qualifies as retired and archived. [hackmd](https://hackmd.io/@nabilmuafa/ryanc7Vg3)[dev](https://dev.to/brunoblaise/money-ware-picoctf-2023-2haj)

**Step 1: Read the question for the answer it wants (ch01.it03).** The wanted answer is a malware name. It must fit a case rule. Write that rule into your report *first*, because every later step is judged against it.

**Step 2: Check the ledger for a sourcing problem before writing anything.** The lookup route most player writeups follow is: put the address into a crypto-abuse database, then follow a link in one report. One writeup found the last report row linking to an Avira blog about Petya. That route is **one chain**: a user report pointing at a vendor article. It is a pointer, not corroboration, so the ledger needs paths that reach the address by different means. Rejected alternative: citing the abuse database as "source one" and Avira as "source two". They share an origin, so counting them as two inflates confidence. [hackmd](https://hackmd.io/@nabilmuafa/ryanc7Vg3)

**Step 3: Pick two sources by collection path, not by count.** Three real candidates exist, and each reached the address differently:

- A SANS ISC diarist infected lab hosts with the new sample and published the ransom note, which carries the address. That is *dynamic*: the note on screen. [sans](https://isc.sans.edu/forums/diary/Checking%20out%20the%20new%20Petya%20variant/22562)
- Other analysts quote the same address from the note. Skip these; they add count, not a new path. [cryptoid](https://cryptoid.com.br/?p=26471)[anomali](https://www.anomali.com/blog/petya-notpetya-petrwrap)
- Dr.Web's entry shows the address as a string inside the sample's own code structure, with a comment contrasting it with the old Petya. That is *static*: the binary, not the screen. [drweb](https://vms.drweb.com/virus/?i=15449021)

Source one = the SANS lab run (L2). Source two = the Dr.Web static entry (L4). L3 is a spare. A note on a screen and a string in a binary are different collection paths to the same fact, so one cannot be a copy of the other.

**Step 4: Run the export.** Environment: **Ubuntu 24.04.5 LTS container** (Debian-family; I could not test on Debian 12 or Kali here, so treat those as expected but `[Unverified]`). Packages: `mawk 1.3.4.20240123-1build1`, `coreutils 9.4-3ubuntu6.3`. The ledger is a tab-separated file, then one `awk` pass turns it into a Markdown table. Free equivalent note: nothing licensed is needed.

```bash
sha256sum ledger.tsv
awk -F'\t' 'BEGIN{print "| id | claim | source | retrieved (UTC date) | capture | status | path to the fact |"; print "|---|---|---|---|---|---|---|"} {gsub(/\|/,"\\|",$2); printf ''| \%s | \%s | <\%s> | \%s | \%s | \%s | \%s |\n'',$1,$2,$3,$4,$5,$6,$7}' ledger.tsv > ledger.md
wc -l ledger.tsv ledger.md
```

Observed output (header and two rows shown; the file has 6 data rows plus 2 header lines):

```text
928b7b3f2779094c2f030412c25ddad5e979ab3b062d3f409b4afee125c7691d  ledger.tsv
| id | claim | source | retrieved (UTC date) | capture | status | path to the fact |
|---|---|---|---|---|---|---|
| L1 | Challenge asks which malware a victim is paying; answer form is picoCTF{Malwarename}, first letter capital, rest lowercase | <https://dev.to/brunoblaise/money-ware-picoctf-2023-2haj> | 2026-12-04 | SNIPPET | Confirmed | challenge text, quoted by writeup |
| L2 | Address 1Mz7153HMuxXTuR2R1t78mGSdzaAtNbBWX appears in the ransom note of a lab-run sample of the 27 June 2017 Petya variant | <https://isc.sans.edu/forums/diary/Checking%20out%20the%20new%20Petya%20variant/22562> | 2026-12-04 | SNIPPET | Confirmed | first-hand: sample run in lab, note on screen |
   6 ledger.tsv
   8 ledger.md
```

**Read this ledger critically.** The `capture` column says `SNIPPET`, not a saved file and hash. I built these rows from search-result snippets, so they are weaker than your rows should be. In your own ledger that column names a saved copy and its `sha256sum`. Here it is why every status is only as strong as a snippet, and why L6 stays `Unverified`. The retrieval date is the container's UTC date; in Manila that moment was already 2026-12-05 (UTC+8).

---

**Step 5: Write the one-page finding.** This is the deliverable. Everything above compresses into it.

```markdown
# Finding: money-ware (picoCTF 2023, General Skills)

**Question.** Which malware is tied to bitcoin address 1Mz7153HMuxXTuR2R1t78mGSdzaAtNbBWX?
**Timebox.** 15 min writing from a complete ledger.

## Answer
Petya (the 27 June 2017 "Petya-like" outbreak, also called NotPetya)
Submit as: `picoCTF{Petya}`   <- mapping below

## Two independent sources
1. L2, SANS ISC diary: sample run in a lab; address shown in the ransom note. (dynamic)
2. L4, Dr.Web entry: address is a string in the sample's own code. (static)
Spare: L3, vendor analysis of the same outbreak.
Not counted: abuse-database report -> Avira article (one chain, a pointer).

## Confidence
- Family claim: **high.** Criterion: two first-hand sources by different
  paths (note on screen, string in binary) plus one spare, no shared origin.
- Answer-string claim: **moderate.** Criterion: the case rule is in the
  challenge text (L1), but writeups split on `Petya`/`petya` (L6) and I did
  not test the checker.

## Overturn
- Family: a dated capture of this address in the note or code of a sample
  from a different family, from before 27 June 2017.
- String: the checker rejecting `picoCTF{Petya}` but accepting another case.

## Answer-format mapping
Challenge rule (L1): first letter capital, rest lowercase.
  Petya      -> fits
  petya      -> fails "first letter capital"
  NotPetya   -> fails "rest lowercase"   (second capital P)

## Handling
No personal data used. The ransom note's contact email is deliberately
omitted: not needed for the question (RA 10173: legitimate purpose, proportionality).

## Ledger
(paste ledger.md here; ledger digest sha256: 928b7b3f…691d)
```

**Why each choice.**

- *The answer comes first*, with the submit string on its own line, because the reader's first question is "what are you claiming?".
- *"Not counted" is written down.* It shows the independence test was run, not assumed.
- *Two confidence lines.* Source reliability and information credibility are different judgements. The family claim is strong; the exact-string claim is weaker.
- *The wrong hypothesis is on the page.* Someone who sees "NotPetya" in recent writing will guess it. One 2017 vendor post says it is "not, as originally reported, Petya", and another vendor calls it Petna, a Petya-based malware, so the naming really is split. The format rule kills that guess: `NotPetya` has a second capital. Every one of the five player writeups I read uses Petya or petya, none uses NotPetya. [gigamon](https://blog.gigamon.com/2017/06/28/notpetya-what-we-know-so-far)[avast](https://blog.avast.com/things-we-have-learned-about-petna-the-petya-based-malware)
- *The mapping is its own section*, because this is where finding and answer come apart.

---

### Faded Example

**Case.** picoCTF 2023 *who is it*. The flag form is picoCTF{FirstnameLastname}. The hint points you at the IP address in the sender's file, and only one IP appears in the file. One writeup then ran a whois lookup on ARIN, which showed a "person:" contact at a hosting company. I am deliberately **not** printing the name: it is a real individual's name in a registry record, and your report should treat it that way. [picoctf writeup introductory osint and web hacking e1b90cf4b64 +2](https://infosecwriteups.com/picoctf-writeup-introductory-osint-and-web-hacking-e1b90cf4b64)

Your ledger has two rows. Fill in the report.

| id | claim | capture | status |
| --- | --- | --- | --- |
| R1 | The only IP in the provided email file is `<ip>` | saved file + sha256 | Confirmed |
| R2 | Registry record for `<ip>` lists hosting company `<H>` with contact `<Given> <Family>` | saved whois text + sha256 | Confirmed |

> [!question] Faded steps  
> **(a)** Are R1 and R2 "two independent sources" for the claim that the contact is the answer? **(b)** Write the confidence line. **(c)** Write one overturn condition as a testable observation. **(d)** Map the name to the answer format. **(e)** Write the Handling line.

> [!check]- Answer & Why  
> **(a) No.** R1 says where the mail's IP is. R2 says who the registry lists for that IP. They are two links in one chain, not two paths to the same fact, so the second-source slot reads: *"none independent found; a second registry view of the same record shares its origin."* Do not pad it.  
> **(b)** Moderate. Criterion: one origin (the regional registry record), no independent confirmation, but the answer form is defined by the challenge so the string itself is not in doubt.  
> **(c)** "The registry record for `<ip>` shows a different contact when re-queried." That is something someone can go and see. "Better information appears" is not.  
> **(d)** Remove the space, keep both capitals: `picoCTF{GivenFamily}`. The format rule is the source of truth, not the record's own layout.  
> **(e)** "Personal information (a named individual) appears because the answer format requires it. The company address in the same record is omitted: not needed for the question."  
> **Real-work note:** in a real case, a registry contact for an address block is infrastructure, not the person who sent the mail (infrastructure pivot vs attribution). The challenge makes the contact name *the* answer; real work does not.

---

### Boundary Conditions & Failure Modes

**1. Fewer than two independent sources.** Write the empty slot. Capping confidence at moderate or low is a correct report. A padded report is a wrong one.

**2. A method that returns nothing.** One writeup reports that searching the address on VirusTotal returned no results. `[Unverified]` today, I did not re-run it. The failure it models: "no hit" is not "no link". The corroborating check that catches it is the second path (a different tool class entirely, like a blockchain explorer or a search for the exact string). [infosecwriteups](https://infosecwriteups.com/picoctf-writeup-introductory-osint-and-web-hacking-e1b90cf4b64)

**3. A source that alters the selector.** Bitcoin addresses are case-sensitive. One vendor page prints this address with different capitalisation, and another lists it fully lowercased. Copying from either would search for a different string. Copy the identifier from the most primary source, then compare it character by character against a second. [cyren](https://www.cyren.com/?p=3845)[netskope](https://www.netskope.com/blog/petya-wormed-ransomware-causes-havoc)

**4. The right finding, the wrong string.** One writeup reports the flag as `picoCTF{petya}` while another reports `picoCTF{Petya}`, and the challenge text asks for a capital first letter. Writeups are secondary sources, and the checker may be case-insensitive (`[Unverified]`). Trust the spec in the challenge text, and say in the report that you did. [dev](https://dev.to/brunoblaise/money-ware-picoctf-2023-2haj)[hackmd](https://hackmd.io/@nabilmuafa/ryanc7Vg3)

**5. A report that carries data it does not need.** RA 10173 (the Data Privacy Act of 2012) asks that processing be for a legitimate purpose and proportionate to it. If the question is answered by a company name, the registrant's home address in the same record stays out of the report.

**When a question touches Philippine records**, the report's Handling line should also state which registry answered what, and what it cannot prove:

| Question | Record class | What it cannot prove |
| --- | --- | --- |
| Is this a registered corporation? | SEC corporate records | Same name is not same entity; update lag |
| Is this a registered business name? | DTI business-name records | Same name is not same entity; update lag |
| Who was awarded a government contract? | PhilGEPS procurement records | That the awardee is the entity you think it is |
| What did a court decide? | Supreme Court decisions | Anything after the decision date |
| What was published as law or order? | Official Gazette | Whether it was later amended |

**Stop and re-triage if:** at minute 10 the Sources section has fewer than two rows that pass the independence test. That is a collection gap, not a writing problem. Either run one targeted query for a different path, or accept "moderate/low" and write it down. Do not spend the other five minutes polishing.

```mermaid
flowchart LR
  L[Ledger rows] --> I{Independence test: trace each source to its origin}
  I -- 2 distinct paths --> S[Two sources section]
  I -- 1 path or a chain --> E[Empty slot, confidence capped]
  S --> C[Confidence with written criterion]
  E --> C
  C --> O[Overturn condition]
  O --> A[Answer line]
  R[Challenge format rule] --> M{Mapping check}
  A --> M
  M -- fits --> F[Submit string]
  M -- fails --> X[Fix the string, not the finding]
```

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> A teammate's *money-ware* write-up reads: "Googled the address, clicked the bitcoin abuse page, saw a link to Avira, answer is `picoCTF{petya}`." In three lines, say what is missing from the skeleton, then rewrite the **Answer** and **Two independent sources** sections using only ledger rows L1 to L6.

> [!check]- Answer & Why  
> Missing: no second source (the route is one chain), no confidence, no overturn, no mapping to the case rule, and an answer string that fails the rule in L1. **Rewrite:** *Answer:* Petya, submit `picoCTF{Petya}`. *Sources:* (1) L2, SANS lab run showing the note; (2) L4, Dr.Web static string; spare L3; not counted: abuse report to Avira. The fix is structural: each defect maps to one missing section, which is why the skeleton audits faster than prose.

> [!question] Transfer (schematic, placeholders only, no real entity)  
> A question asks whether a government contract awardee, "Company A", is the same entity as a corporation "Company A" found in SEC corporate records. Your ledger has two rows: a PhilGEPS notice naming Company A, and an SEC record with the same name. Write the **Confidence** line and one **Overturn** line, and say what the Handling line must state about the data.

> [!check]- Answer & Why  
> **Confidence: low to moderate.** Criterion: two records, but the only link between them is the name, and same name is not same entity. Both records are also registry data, so they are two *record classes*, not two independent confirmations of identity. **Overturn:** "the SEC record shows a different registered address or officers than the PhilGEPS notice lists for the awardee." That is checkable by reading both records. **Handling:** name the record classes used, state that individuals' names (officers) are personal information under RA 10173 and appear only if the question needs them. Real practice uses retired, fictional or consenting data only.

---

### Retention Anchors

**Decision triggers**

- About to submit → write the **Answer** line first, then check it against the format rule.
- A second source "agrees" → trace both to their origin before counting them.
- Slot two is empty → write "none independent found" and cap confidence.

**Invariants**

- A report is organised by what the reader must audit, not by what you did.
- The answer string alone is never enough: it hides the sources, the confidence and the overturn.
- Finding and answer string get separate confidence lines.
- The ledger travels with the report as plain Markdown, with a digest of the file.

**Error traps**

- Narrating your search order instead of stating the claim.
- Counting a pointer (abuse report to vendor blog) as a source.
- Trusting a writeup's flag over the challenge text.
- Using the newest name (`NotPetya`) when the format rule excludes it.
- Carrying personal data the question did not need.

**Spiral links.** The ledger row and status labels (ch00.it02) feed the sources section. Timeboxes, re-triage triggers and answer formats (ch01.it03) set the 15 minutes and the mapping step. Confidence and the overturn condition (ch06.it02) are two of the four skeleton parts. Next unit, ch07.it02: a guided timed run on a retired challenge.

## Guided timed run on a retired challenge

I'm picking a real retired challenge for the worked example from DownUnderCTF 2021's public OSINT set, then I'll run every command I quote against its files.

Read 2 files, searched the web, ran 4 commands

+1

![](/api/44dfa0f3-9fb0-4df3-8623-e9c8479419f8/files/83a3c646-a231-5549-b22c-f278582c0fd8/thumbnail)

![](/api/44dfa0f3-9fb0-4df3-8623-e9c8479419f8/files/d402358d-4d42-5d36-bc1e-4ad4b86fab45/thumbnail)

The challenge image is in hand and checked. I'm now reading independent sources for the bridge's span length, which appear to disagree.

Read 14 pages, searched the web, 2 failed

Eleanor Schonell Bridge Brisbane pylons

[Results from the web](https://support.claude.com/en/articles/13641943-visual-and-interactive-content)

![Image of Aerial view between structural pylons of the Eleanor Schonell ...](https://www.austockphoto.com.au/imgcache/uploads/photos/compressed/aerial-view-between-structural-pylons-of-the-eleanor-schonell-bridge-looking-at-the-brisba-austockphoto-000257062.jpg)

austockphoto.com.au

![Image of Aerial view between structural pylons of the Eleanor Schonell ...](https://www.austockphoto.com.au/imgcache/uploads/photos/compressed/aerial-view-between-structural-pylons-of-the-eleanor-schonell-bridge-looking-at-the-brisba-austockphoto-000257063.jpg)

austockphoto.com.au

![Eleanor Schonell Bridge | Brisbane Wiki | Fandom](https://static.wikia.nocookie.net/brisbaneqld/images/b/b3/Eleanor_Schonell_Bridge%2C_Brisbane2.jpg/revision/latest?cb=20210404091057)

+1brisbaneqld.fandom.com

ANZAC Bridge Sydney cable-stayed

[Results from the web](https://support.claude.com/en/articles/13641943-visual-and-interactive-content)

![Cable Stayed Bridge Australia at Frank Mauricio blog](https://4.bp.blogspot.com/_YGN3l86nWKw/TI2lZ7vJmRI/AAAAAAAAFqY/jyvZMNhn-ZE/s1600/Anzac+Bridge.JPG)

storage.googleapis.com

![Anzac Bridge Sydney – Australia's Longest Cable Stayed Bridge](https://www.freyssinet.com.au/wp-content/uploads/sites/30/2025/06/Main-cover-38.png)

freyssinet.com.au

![ANZAC Bridge: stay cable monitoring](https://www.sixense-group.com/wp-content/uploads/2020/12/anzac-bridge-australia.jpg)

sixense-group.com

Sources for the bridge and a second challenge (a railway station) are gathered. A last round of checks, then I'll write the unit.

Read 4 pages, searched the web, ran 2 commands

One more source check: the two obvious references for the railway station cite each other, so I'm looking for a separate one.

Read 2 pages, searched the web, 1 failed

## Guided timed run on a retired challenge

### Advance Organizer

**Goal.** Take one artifact and one question to a reported answer inside a timebox. Show two independent sources, a confidence level, and what would overturn the answer.

**What you already have**

- **ch07.it01:** a finding states the answer, two sources, confidence and an overturn condition.
- **ch01.it03:** every sub-question gets a time budget, a re-triage trigger and a required answer format.
- **ch02.it01:** search queries come from what you see in the artifact.
- **ch03.it03:** geolocation lists features, then eliminates candidates.
- **ch04.it03:** a shared attribute does not prove two things are the same.

**New here:** the full loop under one timebox, the mid-run re-triage decision, and logging a wrong hypothesis with the evidence that killed it.

**Use this when** a prompt asks for a specific fact and you have limited time.

**Terms**

| Term | Meaning |
| --- | --- |
| Flag | The exact string the challenge accepts |
| Scorer | Whatever checks your flag |
| Hypothesis | A guess that evidence could prove wrong |
| EXIF | Information stored inside an image file, such as camera time or GPS |
| Cable-stayed bridge | A deck held up by straight cables running directly to towers |
| Pylon | One of those towers |
| Main span | The longest stretch of deck between main supports (not the whole bridge length) |

**Scope and privacy.** Both challenges are retired (DownUnderCTF 2021, public archive). They ask about structures, and the names in the story are fiction. Do not look up challenge authors, photographers or bystanders. Under the Data Privacy Act (RA 10173), processing needs a lawful, proportionate purpose, and neither question needs personal information.

```mermaid
flowchart TD
    P["Plan: sub-questions, stop conditions, budgets"] --> C["Collect: one check for one sub-question"]
    C --> T{"Re-triage trigger fired?"}
    T -- "yes" --> R["Log what you drop and why, change method"]
    R --> C
    T -- "no" --> S{"Stop condition met?"}
    S -- "no" --> C
    S -- "yes" --> V{"Second source traced to a separate origin?"}
    V -- "no, or conflict" --> R
    V -- "yes" --> F["Report"]
    R -- "time is up" --> L["Report at lower confidence, name the gap"]
```

> [!question] Entry Prediction  
> The prompt gives a photo of a bridge and asks for its name and main span to the nearest metre. A teammate says: "Run the usual order: metadata, reverse image search, web search. Take the first span figure you see." Predict two places this fails.

> [!check]- Answer & Why
>
> 1. **The order ignores the question.** Metadata can answer "when" or "where" if it survives. It is unlikely to hold an engineering dimension. Run it as a short check, not a stage you must finish.
> 2. **The first figure may be contested.** Published dimensions can differ by source and by what was measured. One source gives you a number but no way to see the disagreement.

### Conceptual Why + Worked Example

**Why the loop works.** Planning turns a prompt into questions with visible end points. A budget stops one dead end from eating the run. A second source tests the answer along a different path. The report keeps what you know separate from what you submit.

**Challenge: "Get over it!"** (tagged easy). The prompt:

> "Bridget loves bridges, this one is her favourite." What is the name of it and the length of its main span to the nearest metre?

Flag format: `DUCTF{bridge_name-#m}`

**How to read this example.** It is a reconstruction. I saw the answer file and writeups while preparing it, so it is not a blind run. The budgets are planning estimates for a novice **[Inference]**, not measured times.

#### Plan (minutes 0–3)

| Stage | Window | Stop when | Stop and re-triage if |
| --- | --- | --- | --- |
| Plan | 0–3 | Two sub-questions written | You cannot say what an answer looks like |
| File check | 3–8 | You know whether the file gives a location or name | No usable field by minute 8 |
| SQ1: which bridge? | 8–18 | One candidate survives feature comparison | 5 minutes with no new elimination |
| SQ2: main span? | 18–30 | Two separate origins read | Sources conflict, or repeat each other |
| Report | 30–35 | Four report parts written | Minute 30 arrives: stop collecting |

#### Setup

**Bench note.** All output below is from **Ubuntu 24.04.5 LTS**, which is Debian-derived but is not Debian or Kali. This account's network settings refused the Debian image download. Versions used:

- git 2.43.0 (`1:2.43.0-1ubuntu7.4`)
- coreutils 9.4 (`9.4-3ubuntu6.3`)
- Python 3.13.18 and Pillow 13.0.0 (installed under `/usr/local`, not distro packages)

`exiftool` was not installed, so I did not use it. The Debian packages `git coreutils python3 python3-pil` should cover these steps, but that is untested. To allow installs, update your network settings; a new chat picks up the change.

Fetch only the two images. The same archive folders hold answer files and writeups, so do not browse them yet.

```bash
git clone -q --filter=blob:none --no-checkout https://github.com/DownUnderCTF/Challenges_2021_Public.git ductf && cd ductf
git sparse-checkout set --no-cone '/osint/get-over-it/challenge/get-over-it.jpg' '/osint/(back)-On-the-rails/challenge/image.png'
git checkout -q e29fbc5bed67550d6f85bc74c63a4712f764b34a
git rev-parse --short HEAD
find osint -type f | sort
```

Observed:

```text
e29fbc5
osint/(back)-On-the-rails/challenge/image.png
osint/get-over-it/challenge/get-over-it.jpg
```

#### Step 1: Cheap file check (minutes 3–8)

**Trigger:** you were handed an original-looking file. **Rejected for now:** hidden-data (steganography) tools, because nothing yet points to hidden content.

Same environment as above (coreutils 9.4, Python 3.13.18, Pillow 13.0.0):

```bash
sha256sum osint/get-over-it/challenge/get-over-it.jpg
cat > ../exif.py <<'EOF'
import sys
from PIL import Image
im = Image.open(sys.argv[1])
ex = im.getexif()
print("size:", im.size)
print("GPS entries:", len(ex.get_ifd(0x8825)))
print("DateTime tags:", [t for t in (306, 36867) if t in ex or t in ex.get_ifd(0x8769)])
c = ex.get(0x9C9C)  # XPComment, stored as UTF-16LE bytes
print("XPComment:", c.decode("utf-16-le").rstrip("\0") if c else None)
EOF
python3 -I ../exif.py osint/get-over-it/challenge/get-over-it.jpg
```

Observed:

```text
dd73ba4e269295be9f5aadeda4ff835ed49b03616b5e8c103bd9a88b4cc42b9f  osint/get-over-it/challenge/get-over-it.jpg
size: (2268, 4032)
GPS entries: 0
DateTime tags: []
XPComment: TRY HARDER!
```

The script is saved outside the downloaded folder, and `-I` stops Python loading code planted beside your files.

The archive's README lists a different hash (beginning `5F3936B6`) for this file. The cause is unknown. Log the mismatch and record the hash of what you actually analysed.

#### Mid-run re-triage: leave the file

`XPComment` is a free-text comment that anyone can edit. "TRY HARDER!" invites the hypothesis **"the answer is hidden inside the file."**

**Decision at minute 8:** park it. There is no GPS, no timestamp and no pointer to a payload, while the picture itself shows a distinctive structure. This does **not** prove the file hides nothing. It means that path has not earned more time.

#### Step 2: Identify the bridge (minutes 8–18)

**Features visible in the photo:**

- Two pylon positions, each a pair of tall, slender columns
- Straight cables running from the columns to the deck
- What looks like a curved canopy structure on the deck **[Inference]**
- A wide river with treed banks

**Queries:** `cable-stayed bridge Australia`, then a list of Australian cable-stayed bridges. The organiser's country only sets where to look first. It is not evidence.

| Candidate | Check | Result |
| --- | --- | --- |
| ANZAC Bridge, Sydney | 345 m main span, eight traffic lanes; compare pylon shape with the photo | The archived writeup's first candidate, which its author rejected |
| Kangaroo Point Bridge, Brisbane | Single mast; the photo has two pylon positions | Reject. It also opened in December 2024, after the challenge |
| Eleanor Schonell Bridge, Brisbane | Two towers, cable-stayed, over the Brisbane River; buses, walkers and cyclists only | Keep |

The writeup also records that its author's reverse image search failed.

**Your check:** open a reference photo of the surviving candidate, compare all four features, and capture it. I did not do that side-by-side comparison, so my identification stays **Inference** until the scorer step.

#### Step 3: Get the span, then try to break it (minutes 18–30)

| Source | Main span | Origin note |
| --- | --- | --- |
| [SYSTRA](https://www.systra.com/australia/project/eleanor-schonell-bridge/) (design consultant; [second page](https://www.systra.com/ibt/project/eleanor-schonell-bridge-brisbane-australia/)) | 183 m | Two pages, **one** origin |
| [Denton Corker Marshall](https://dentoncorkermarshall.com/projects/eleanor-schonell-bridge/) (architecture firm) | 185 m | Separate publisher, same project |
| [2006 Austroads conference paper, abstract](https://trid.trb.org/View/810548) | 184 m | Donnelly, Selby-Smith and O'Brien |
| [Structurae](https://structurae.net/en/structures/eleanor-schonell-bridge) (structures database) | 184.4 m | Cites a 2006 trade journal; its notes also mention a 114 m span |
| [Wikipedia](https://en.wikipedia.org/wiki/Eleanor_Schonell_Bridge) | Not stated | Gives a **deck** length of 185 m, a differently named quantity |

Two traps appear here:

- **A matching number for a different quantity is not corroboration.** Wikipedia's 185 m does not confirm a 185 m main span.
- **A shared number is the co-tenancy trap again.** A [list of Brisbane River bridges](https://en.wikipedia.org/wiki/Bridges_over_the_Brisbane_River) gives Kangaroo Point a 183 m main span too. Searching by the number can land on the wrong bridge.

#### The wrong hypothesis

> **H1:** "The paper says 184 and Structurae says 184.4. Two publishers agree, so the flag is 184."

Test it only after your answer is written. This checker stands in for the competition scoreboard. It reads the archived answer file without placing it in your folder (it needs network access).

Same environment (git 2.43.0, Python 3.13.18):

```bash
cat > ../submit.py <<'EOF'
import re, subprocess, sys
REV = "e29fbc5bed67550d6f85bc74c63a4712f764b34a"
folder, *guesses = sys.argv[1:]
ref = f"{REV}:osint/{folder}/challenge.yml"
yml = subprocess.run(["git", "show", ref], capture_output=True, text=True, check=True).stdout
accepted = {f.lower() for f in re.findall(r'content:\s*"([^"]+)"', yml)}
for guess in guesses:
    print(guess, "->", "ACCEPTED" if guess.lower() in accepted else "REJECTED")
EOF
python3 -I ../submit.py get-over-it 'DUCTF{Eleanor_Schonell_Bridge-184m}' 'DUCTF{Eleanor_Schonell_Bridge-183m}' 'DUCTF{Eleanor_Schonell_Bridge-185m}'
```

Observed:

```text
DUCTF{Eleanor_Schonell_Bridge-184m} -> REJECTED
DUCTF{Eleanor_Schonell_Bridge-183m} -> ACCEPTED
DUCTF{Eleanor_Schonell_Bridge-185m} -> ACCEPTED
```

**What this kills:** "184 is an accepted flag." **What it does not show:** that 184 m is physically wrong. The scorer reflects what the challenge accepts, not a survey of the bridge. Corroborating a fact and matching an answer format are separate steps.

#### Report (minutes 30–35)

Confidence criteria:

- **High:** two independent origins support exactly the claim, with no open conflict.
- **Moderate:** two or more origins support it, but independence or one check is unsettled.
- **Low:** the exact value rests on one origin, or origins disagree on it.

| Report part | Entry |
| --- | --- |
| Answer | Eleanor Schonell Bridge; submit `DUCTF{Eleanor_Schonell_Bridge-183m}` |
| Two sources | SYSTRA (183 m) and Denton Corker Marshall (185 m). Both support the bridge and a span near 184 m; they **disagree** on the integer |
| Confidence: name | Moderate until the photo comparison is captured |
| Confidence: span of 183–185 m | Moderate: sources may share one project document **[Inference]** |
| Confidence: exactly 183 m | Low: one origin. Chosen because the design consultant is closest to the dimension |
| Overturn | A design or as-built drawing dimensioning the main span outside 183–185 m, or settling a different integer; a reference photo whose pylons or deck do not match |

Portable ledger. Retrieval was about 05:00 PHT on 2026-12-05. I read the pages through a summarising fetch tool and saved **no captures**, so open and capture them yourself.

```markdown
| Claim | Source | Retrieved (PHT) | Capture | Status |
|---|---|---|---|---|
| Image analysed has SHA-256 dd73ba4e…2b9f | local file | 2026-12-05 | hash | Confirmed |
| README hash differs from file | archive README | 2026-12-05 | none | Confirmed |
| Main span 183 m | systra.com | 2026-12-05 05:00 | none | Unverified until captured |
| Main span 185 m | dentoncorkermarshall.com | 2026-12-05 05:00 | none | Unverified until captured |
| Photo shows Eleanor Schonell Bridge | feature match | 2026-12-05 | challenge image | Inference |
```

Run log:

| Decision point | Dropped | Evidence | Switched to |
| --- | --- | --- | --- |
| File check | "Answer is in the file" (parked, not disproved) | No GPS, time or pointer | Visible features |
| Candidate list | Kangaroo Point | Single mast | Two-tower candidate |
| Scorer | "184 is the flag" | `REJECTED` | Source closest to the design |

### Faded Example

**Challenge: "(back) On the rails"** (tagged easy). Same archive; you already fetched the image. Total budget: **25 minutes**.

> This text was sent shortly before we lost track of one of the suspects, with an image attached… "I might have ended up catching the wrong train again. Though I think I'm still in Australia this time… I managed to snap a picture before we went past this station… you have any ideas where I might be?"

The task is to name the station, with spaces replaced by underscores. An earlier challenge in this series establishes that the suspect is in **Victoria**; you may use that.

> [!question] Fill the blanks
>
| Stage | Help given | You supply |
| --- | --- | --- |
| Plan (0–3) | SQ1: which station? | Stop condition, plus a second sub-question that tests the match |
| File check (3–5) | Run `python3 -I ../exif.py 'osint/(back)-On-the-rails/challenge/image.png'` | Predicted output, and your decision after seeing it |
| Features (5–10) | Look at both platforms and above the track | Three discriminating features and two queries |
| Identify (10–18) | None | One wrong candidate and the evidence against it |
| Corroborate (18–22) | None | Two sources, each traced to its origin |
| Report (22–25) | None | Answer, confidence, overturn condition, re-triage trigger you used |

> [!check]- Answer & Why  
> **Plan.** Stop when one station matches the structures in the photo. SQ2: does a separately produced source show or describe the same features and condition?
>
> **File check** (observed; Python 3.13.18, Pillow 13.0.0, Ubuntu 24.04.5):
>
> 
>
```text
size: (1701, 843)
GPS entries: 0
DateTime tags: []
XPComment: None
```
>
> Leave metadata at once. The question must be answered from the scene.
>
> **Features.** A footbridge with stairs over the tracks; a graffitied building on an overgrown platform; overhead electric wiring. Example queries: `abandoned railway station Victoria footbridge` and `disused station graffiti signal box Melbourne`.
>
> **Wrong candidate.** "Dandenong", a nearby major station. A busy in-service station fits poorly with an overgrown platform **[Inference]**. After writing the report:
>
> 
>
```bash
python3 -I ../submit.py '(back)-On-the-rails' 'DUCTF{general_motors_station}' 'DUCTF{dandenong_station}'
```
>
> 
>
```text
DUCTF{general_motors_station} -> ACCEPTED
DUCTF{dandenong_station} -> REJECTED
```
>
> **Sources.**
>
> - [Victorian Railway Stations: General Motors](https://www.vicrailstations.com/Orbost/General_Motors/General_Motors.html) describes a disused footbridge and a former signal box.
> - [Wikipedia](https://en.wikipedia.org/wiki/General_Motors_railway_station) agrees, but **cites that same site**. Do not count the pair as two independent sources.
> - [Dandenong Star Journal, 2015](https://dandenong.starcommunity.com.au/news/2015-10-16/push-to-re-open-gm-station) calls the station disused and closed in July 2002. It supports the condition, not the visual match.
> - [VICSIG](https://vicsig.net/infrastructure/location/General-Motors) is a lead to open yourself. The site's rules blocked my fetch, so I have not read it.
>
> **Report.** General Motors station, Dandenong South. Confidence **moderate**: features agree with a text description, but I did not compare reference photos or establish a second independent visual source. **Overturn:** dated photos showing a different footbridge or building layout, or another closed station matching all three features better.

### Boundary Conditions & Failure Modes

| What breaks | What you see | What to do |
| --- | --- | --- |
| Tool order treated as fixed | Time spent on checks that cannot answer the question | Choose each check by sub-question. A "where was this taken" prompt with surviving GPS makes metadata a strong first move, still to be checked against the scene |
| Deadline arrives with one source | Pressure to call it confirmed | Submit if you wish, but report **low** confidence and name the missing source. Finishing on time does not create corroboration |
| Sources disagree | Several plausible integers | Report the range, then separately explain which value you submit |
| Planted or editable text | A comment that steers you | Treat it as a lead with a time cap |
| Writeups appear in search results | The answer arrives before your evidence | Note the exposure; do not count a writeup or answer key as a source; do not call the run blind |
| World changed since the challenge | New bridge, renovated or demolished station | Check dates and archived copies |
| Search drifts toward a person | Profiles, home addresses, private accounts | Stop. The question does not authorise it |

### Exit Check (Unassisted Problem & Transfer)

Allow 15 minutes. Both scenarios below are invented for practice; they are not real findings.

> [!question] Problem 1: minute 28 of 35  
> You need the opening year of a structure. Site A says one year and gives no source. Site B says the same year and links to A. An official-looking project page says a year later. What do you do now, and what do you report?

> [!check]- Answer & Why
>
> - **A and B are one origin**, because B depends on A. This is circular reporting.
> - **Re-triage immediately:** two minutes remain before collection stops. Check what each date means. "Construction completed", "ceremony" and "opened to traffic" can be different events.
> - **Report** both years, say which one you submit and why, and mark the exact year **low** confidence.
> - **Overturn:** a dated contemporaneous record of the event the question asks about.
>
> Majority voting would count a copy as a witness.

> [!question] Problem 2 (transfer): a Philippine project billboard  
> A fictional CTF gives a photo of a flood-control project billboard naming the fictional contractor "Halimbawa Builders", a project title, a peso figure and an engineer's name. It asks: **"What was the awarded contract amount?"**
>
> Write your sub-questions, a 25-minute budget, two sources, one re-triage trigger, one likely wrong hypothesis with the evidence that would kill it, an overturn condition and the privacy boundary.

> [!check]- Answer & Why  
> **Sub-questions and budget.** Plan (3 min); identify the exact project and procuring agency (7 min); find the awarded amount (7 min); corroborate (5 min); report (3 min).
>
> **Sources.**
>
> - The PhilGEPS (government procurement system) award record for that project.
> - A separately produced record, such as a Commission on Audit report that states the contract amount, if one covers it.
> - An agency post or news story copying the award notice is the same origin. SEC or DTI records can show that a business is registered, not what this contract was worth.
>
> **Re-triage trigger.** No matching record after 7 minutes: change from contractor name to project title, location, agency or year. Check name variants without assuming similar names mean the same entity.
>
> **Wrong hypothesis.** "The billboard figure is the awarded amount." It may be the **Approved Budget for the Contract** (the ceiling set before bidding) or another figure. An award record showing a different awarded amount for the same project kills it. This is the deck-length versus main-span trap.
>
> **Overturn.** A later official record correcting the award for the same project. A variation order (an approved change after award) may change the current contract value without changing the original award.
>
> **If no second source exists:** report one source, low or moderate confidence by your written criteria, and say what is missing.
>
> **Privacy.** The amount does not require the engineer's contact details, address, social accounts or family. Do not collect them, and mask unneeded personal details in shared captures. A public billboard does not remove RA 10173 limits.

### Retention Anchors

**Decision triggers**

- Budget spent with no new elimination → change method.
- File check yields nothing that bears on the question → go to visible features.
- Second source cites the first → find another origin.
- Sources disagree → check what each measured.
- Collection deadline reached → report the gap.

**Invariants**

- The question chooses the tools.
- Two links are not necessarily two sources.
- Confidence attaches to each claim, not to the whole run.
- The accepted flag and the best-supported fact are recorded separately.
- Every dropped hypothesis is logged with its evidence, and "parked" is not written as "disproved".

**Error traps**

- "I always start with these three tools."
- "Time is nearly up, so one source is enough."
- "The number matches, so it must be the same thing."
- "The scorer accepted it, so my reasoning was sound."

**Sources:** [DownUnderCTF 2021 public archive](https://github.com/DownUnderCTF/Challenges_2021_Public) · [ANZAC Bridge, NSW heritage record](https://apps.environment.nsw.gov.au/dpcheritageapp/ViewHeritageItemDetails.aspx?ID=4305018) · [ANZAC Bridge, Wikipedia](https://en.wikipedia.org/wiki/Anzac_Bridge) · [Kangaroo Point Green Bridge, Wikipedia](https://en.wikipedia.org/wiki/Kangaroo_Point_Green_Bridge). Bridge-span sources are linked in the Step 3 table, and station sources are inside the faded-example answer to avoid spoilers.

## Unaided timed run and wrong-answer audit

## Unaided timed run and wrong-answer audit

### Advance Organizer

**Where you are.** This is the last timed unit of CTF 07 (OSINT and reconnaissance). In ch07.it02 you ran a retired challenge with a coach's hints. In ch06.it03 you built the failure-mode matrix, a table of where each method gives a wrong answer and which second check catches it. In ch07.it01 you learned the report skeleton: answer, two independent sources, confidence, overturn condition.

**The problem this unit solves.** A guided run proves you can follow instructions. It does not prove you can start from a blank page. So you will do the following:

1. Run a different retired challenge with no hints and a 25-minute timebox.
2. Audit that run against the matrix.
3. Name which of your own methods would most likely have misled you.

You will also practise **re-deriving a method from an artifact**. That means reading the challenge text and deciding "this clue means method X" from the clue itself, not by flipping through notes.

> [!question] Entry Prediction  
> You will run a challenge whose text mentions a certificate and "an Internet time machine." Before reading further, predict which step of your plan is most likely to give you a *plausible but wrong* answer, and why. Commit to one step.

> [!check]- Answer & Why  
> The most likely culprit is reading a hostname list as if it were a content list. A certificate log shows that a name was *issued* a certificate. It does not show that anything was ever *served* at that name, or what it said. If you pick the most prominent or most recent name and go straight to its archive page, you can get a confident-looking dead end. Corroboration here means testing each candidate name against a second, differently collected source (an archive capture) before you commit.

---

### Concrete-to-Abstract Model

**The grounded case.** The challenge is `cant_even_unplug_it` from DEF CON CTF Qualifier 2019, now retired and publicly archived by its organisers at the OOO archive. The prompt describes a team that deployed a site on a subdomain of military-grade-secrets.dev, obtained a certificate, then switched to new names and unplugged the server. The archive lists it as solved offline, with no server component, and 390 teams solved it. [oooverflow](https://oooverflow.io/archive/c/cant_even_unplug_it/)[oooverflow](https://oooverflow.io/archive/c/cant_even_unplug_it/)

**Scope rule for this unit.** Query only public logs and archives (passive collection). Never connect to anything under that domain. Retired challenge infrastructure may now belong to someone else, so treat who owns it today as [Unverified]. Fetching an archived copy touches the archive, not the target.

**Structural picture.**

```mermaid
graph TD
  A[Read prompt: what answer form is wanted?] --> B[Plan: sub-questions, stop condition, time budgets]
  B --> C[Collect passively: certificate log, then archive]
  C --> D{Minute 15: any candidate answer?}
  D -- no --> E[Re-triage: log the dead hypothesis, change method]
  E --> C
  D -- yes --> F[Corroborate: second independent collection path]
  F --> G[Report: answer, 2 sources, confidence, overturn condition]
  G --> H[Audit: one matrix row per method used]
  H --> I[Name the method that would most likely have misled me]
```

**The invariant.** Every claim in your report carries four things: a collection path, a capture you can re-open, the matrix row for the method that produced it, and the failure case you checked it against. If any of the four is missing, the claim is a Speculation or Unverified label, not a finding.

**Timebox for a novice (25 minutes total).**

| Minutes | Phase | Stop and re-triage if |
| --- | --- | --- |
| 0–3 | Plan: what answer form, which sub-questions | You cannot state the answer's *shape* (flag format, a hostname, a date) |
| 3–15 | Collect | Two attempts at the same source fail or time out. Switch source; do not retry a third time |
| 15–21 | Corroborate | No candidate by minute 15. Log the dead hypothesis and re-plan |
| 21–25 | Report and ledger | You are still collecting. Stop and report with a lowered confidence |

---

### Worked → Faded Practice + Misconception Repair

#### Worked example: a pre-run audit of the plan

You run this audit *before* collecting, by reading the artifact (the prompt) for clues. Each row shows the clue, the method it triggers, the alternative rejected, the failure case, and the catching check.

| Clue in the prompt | Method it triggers | Alternative rejected, and why | Where it can mislead | Check that catches it |
| --- | --- | --- | --- | --- |
| A *certificate* was obtained for a *subdomain* | Certificate transparency (CT) log search. CT is a public, append-only list of certificates that certificate authorities issue | WHOIS/RDAP: shows the registrant of the domain, not its subdomains. Subdomain brute-forcing: it touches the target and is unnecessary | A log entry proves issuance, not that content was served; a name may never have hosted anything | Test every candidate name against an archive index; keep only names with a capture |
| The server is "unplugged" but "can't keep it secret" | Web archive lookup | Live fetch: the server is gone and the domain may be someone else's now | An archive shows existence at a time, not authorship. Captures can be missing or evicted. | A second, separately run archive, or a second capture time |
| Several *names* were set up ("first" vs "new") | Compare names by issuance time | Picking the newest name: the loudest name is not necessarily the one that carried the content | Newest ≠ right | Order by issuance time; the archive hint stresses the *first* names ([Inference] the content lives under an earlier name) |

The prompt's own hint adds the key warning: some caches may have been evicted, but a very reliable "Internet time machine" exists. That is why the archive step comes with a specific failure to expect. [oooverflow](https://oooverflow.io/archive/c/cant_even_unplug_it/)

**The wrong hypothesis for this unit:** "The newest hostname in the log is the one that held the page." The prompt's wording kills it: the only way someone could learn the *first* domain names is certificate transparency. That sentence points at earlier names. The archive check settles it: a name with no capture before the unplug cannot carry the answer. [oooverflow](https://oooverflow.io/archive/c/cant_even_unplug_it/)

**Commands (all passive).** Base image: `debian:12`. Packages: `curl`, `jq`, `ca-certificates` from the Debian repositories. I have not executed these for this unit, so I am not printing any output. The observed output is your own run, and you paste it into your ledger.

```bash
# Host: docker run --rm -it debian:12 bash
apt-get update && apt-get install -y --no-install-recommends curl jq ca-certificates
curl --version | head -n1; jq --version
dpkg -s curl jq | grep -E '^(Package|Version)'      # pin: copy these lines into your ledger
```

```bash
# 1. Certificate log: all names under the domain (URL-encoded %. wildcard)
curl -sS --max-time 30 'https://crt.sh/?q=%25.military-grade-secrets.dev&output=json' -o ct.json
sha256sum ct.json                                    # capture: hash at collection time
jq -r '.[] | [.id, .not_before, .entry_timestamp, .name_value] | @tsv' ct.json | sort -u
# Observed output: yours. Record UTC, then PHT (UTC+8), in the ledger row.
```

```bash
# 2. Archive index for ONE hostname you read from ct.json (replace HOST)
curl -sS --max-time 30 'https://web.archive.org/cdx/search/cdx?url=HOST&matchType=host&output=json&collapse=urlkey&limit=20' -o cdx.json
jq . cdx.json
# Observed output: yours. First row is the header; timestamps are YYYYMMDDhhmmss in UTC.
```

If crt.sh times out twice, stop retrying. The archive notes that Google's and Facebook's CT interfaces also exist. Their current availability is [Unverified], so check before relying on them. The re-triage rule is to switch source, not to repeat the call. [oooverflow](https://oooverflow.io/archive/c/cant_even_unplug_it/)

#### Faded step

> [!question] Faded Step  
> You find a capture whose page contains the answer string. One archive holds it. Complete the audit row: (a) which matrix row did you use, (b) what is its failure case, (c) what check do you still owe before writing "high" confidence?

> [!check]- Answer & Why  
> (a) The web-archive row. (b) An archived page shows existence at a time, not authorship, and a single archive is a single collection path, so one crawler's error or an edited capture goes undetected. (c) Find the same string through a *different* path: another archive's capture of the same URL, or the same capture re-fetched in raw form and hashed. Until then the honest label is **moderate**. The CT log corroborates that the *name existed*; it does not corroborate the *content*. The archive itself says the site can be found in many archives, which is your cue to look at a second one. [oooverflow](https://oooverflow.io/archive/c/cant_even_unplug_it/)

#### Misconception repair

| Misconception | Why it fails | Replacement rule |
| --- | --- | --- |
| "Re-reading my notes counts as review" | Notes are recognition. They feel familiar, but you never test whether you can *produce* the method from a clue | Close the notes, read the artifact, write the method choice first, *then* check against notes |
| "A correct answer means the process was sound" | You can reach a right answer through a single source, a lucky guess at the newest name, or a capture you could not reproduce | Audit the process rows. A correct answer with a missing check is still a risky process |

---

### Exit Check (Production & Transfer)

**Post-run audit procedure (10 minutes, after the report).** For each method you used, write four cells: matrix row, failure case, check you *actually performed*, check you *skipped*. Then pick the single method most likely to have misled you, and say what observation would have exposed it.

> [!question] Exit Check 1: Causal explanation  
> Your report says: "Answer found in an archive capture; the CT log confirms the hostname; confidence high." Explain why "high" is not yet earned, and name the exact observation that would earn it.

> [!check]- Answer & Why  
> The two sources do not corroborate the *same fact*. The CT log supports "this name existed and had a certificate," while the archive supports "this content appeared at this URL." Neither independently supports the answer string. To earn "high," a second path must carry the answer string itself, for example a second archive's capture. Without that, the report should read "moderate," and the overturn condition should be written as a testable observation, such as "a second archive capture at the same URL contains a different string."

> [!question] Exit Check 2: Novel application  
> A different retired challenge, NahamCon CTF 2020 "New Years Resolution," points players to the DNS information of jh2i.com. Without opening any notes, (a) name the matrix row, (b) state one way DNS answers can be wrong, and (c) give the corroborating check. Whether that domain still resolves as it did in 2020 is [Unverified]. [ctftime](https://ctftime.org/writeup/21448)

> [!check]- Answer & Why  
> (a) DNS resolution (records, resolvers, authoritative servers). (b) The answer can be stale or resolver-dependent: a caching resolver may return old records, and the domain's current owner may have changed the records since the challenge ended. (c) Query two different resolvers, and the authoritative server for the zone, record the retrieval time in UTC and PHT, and treat disagreement as a signal to log, not to average away. The challenge's own frame (a retired CTF) means the date of retrieval matters more than the answer's persistence.

**Philippine-specific rows for your matrix.** The unit's challenge uses no Philippine entity, but your matrix must include these rows, each tied to the question it answers:

| Question | Source | Wrong case | Check |
| --- | --- | --- | --- |
| Is this corporation registered, and what do its filings say? | SEC corporate records | Same name is not the same entity; filings lag events | Match a second identifier (registration number, address), then a second source |
| Is this business name registered, and to whom? | DTI business name records | Same name, different owner | Match registration number and date |
| Did an agency award this contract to this supplier? | PhilGEPS procurement records | Update lag; a notice is not a delivery | Cross-check the awarding agency's own publication |
| Did the Court rule on this matter? | Supreme Court decisions | Similar case names, different cases | Match docket number and date |
| Was this law or issuance published? | Official Gazette | Publication date ≠ effectivity | Read the effectivity clause |

I deliberately name no real person or business in these rows. That is the Data Privacy Act boundary: under RA 10173, personal information (identifies a person) and sensitive personal information (such as health, government-issued identifiers, and similar categories) get legal protection. Your processing must be lawful, proportionate, and tied to a stated purpose. In this course, that means you practise only on retired challenges and on fictional or consenting personas. Whether a record is public does not make collecting it about a real individual proportionate.

---

### Retention Anchors

**Core primitives**

- Unassisted production beats recognition: derive the method from the artifact first, check notes second.
- Report skeleton: answer, two independent sources, confidence, overturn condition.
- Audit row: matrix row, failure case, check performed, check skipped.

**Causal edges**

- A CT entry proves issuance, so it can name hosts but not content.
- An archive capture proves existence at a time, so a single capture is a single path.
- A single path caps confidence at moderate, whatever the answer looks like.
- A correct answer plus a skipped check marks a risky process, not a sound one.

**Boundary conditions**

- Passive collection only. Never touch retired challenge infrastructure, since its owner may have changed.
- If you are stuck, the timebox forces a re-triage: log the dead hypothesis and change method; do not repeat a failing call.
- Tool outputs in your ledger must be *yours*. Unobserved output is Unverified.
- Swap-in alternatives if ch07.it02 already used this challenge: NahamCon 2020 "New Years Resolution," or the 2022 NahamCon OSINT challenge solved with `whois` on keebersecuritygroup.com (current WHOIS may differ from 2022). [infosecwriteups](https://infosecwriteups.com/approaching-ctf-osint-challenges-learn-by-example-b92be1dddc8d)

## Chapter 7 Synthesis: Timed Integration

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    Q["Question and format rule"] --> M["Choose method from the artifact"]
    T["Timebox"] --> M
    M --> C["Passive collection"]
    C --> L["Ledger row: your own observed output"]
    L --> E{"New elimination within budget?"}
    E -- "No" --> R["Re-triage: log hypothesis, change method"]
    R --> M
    E -- "Yes" --> I["Trace each source to its origin"]
    C --> D{"Collection deadline reached?"}
    D -- "Yes" --> G["Report the gap"]
    I --> N{"Two independent origins?"}
    N -- "Yes" --> K["Confidence per claim"]
    N -- "No" --> P["Write 'none independent found' and cap confidence"]
    P --> K
    G --> K
    K --> O["Overturn condition"]
    O --> W["Report: answer, sources, confidence, overturn"]
    Q --> S["Map finding to answer string"]
    W --> S
    S --> A["Audit: failure case, check performed, check skipped"]
    A -. "Adjusts the next run" .-> M
```

**How to read it:** the question controls two things, how you search and how you format the answer. The timebox controls when you stop using a method. Source independence limits how confident you may be. The audit examines the process even when the answer was accepted.

### Side-by-Side Discrimination Table

| Confusable pair | Use the first when | Use the second when | Failure if confused |
| --- | --- | --- | --- |
| **Finding** vs **answer string** | Stating what the evidence supports about the world | Converting that finding into the required format | A correctly formatted string hides weak evidence, or a good finding is submitted in the wrong form |
| **Accepted flag** vs **best-supported fact** | Recording what the scorer took | Recording what your sources support | You treat acceptance as proof of your reasoning |
| **Independent source** vs **pointer or echo** | It reaches the claim from a separate origin | It cites, copies or links to another source | One origin is counted twice and confidence is inflated |
| **Parked** vs **disproved** | You stopped pursuing a hypothesis without ruling it out | Logged evidence rules it out | A live explanation disappears from the report |
| **Re-triage** vs **report the gap** | A method's budget is spent with no new elimination, and run time remains | The collection deadline has arrived | You repeat a failing call, or fill the gap with a guess |
| **CT log entry** vs **archive capture** | You need evidence that a certificate was issued for a name | You need evidence that something existed at a captured time | A hostname is reported as if its page content had been seen |
| **Confidence** vs **overturn condition** | Saying how strongly the evidence supports a claim now | Naming the observation that would change the claim | "Moderate" gives the reader nothing to test |
| **Source disagreement** vs **different measurements** | Both describe the same quantity and give different values | They measure different events, spans or definitions | You discard a correct source, or merge two unlike numbers |
| **Correct outcome** vs **sound process** | Judging whether the answer matched | Judging whether the necessary checks were done | A lucky shortcut becomes a habit |

### Interleaved Practice Set

All names and records below are invented for practice.

> [!question] Problem 1: Four pages, how many sources?  
> The challenge asks: "In what year did the Larkspur footbridge open to the public? Format: `flag{YYYY}`."
>
> - An encyclopedia page says it opened in 2014 and cites a council news release.
> - A travel blog says 2014 and links to the encyclopedia page.
> - The council news release, dated 2014, announces the public opening that week.
> - An engineering firm's project sheet says "completed 2013."
>
> How many independent origins support 2014? Is 2013 a contradiction? Write the answer line and the confidence.

> [!check]- Answer & Why  
> **Origins for 2014:** one. The blog points to the encyclopedia, which points to the council release.
>
> **2013:** not a contradiction on this evidence. "Completed" and "opened to the public" are different events.
>
> **Answer:** `flag{2014}`
>
> **Source 1:** council news release. **Source 2:** none independent found.
>
> **Confidence:** moderate. The release is close to the event, but it is a single path.
>
> **Overturn:** a dated record from a separate origin showing that public access began in another year.

> [!question] Problem 2: The staging host  
> With 4 minutes left, your notes read:
>
> - A CT search shows a certificate issued for `staging.example.org`.
> - You wrote: "Staging portal had a public login page. Confidence: high."
> - You have run the same archive lookup five times and received an error each time.
>
> The challenge asks only for the staging hostname. What is wrong, and what do you do next?

> [!check]- Answer & Why
>
> - **Overclaim:** a CT entry proves issuance for a name. It does not show that a host was live or what it served. Delete the login page claim.
> - **Repeated failing call:** the budget is being spent with no new elimination. Log the failed lookup and change method, or move to writing.
> - **Do not visit the host to find out.** Collection stays passive.
> - **A lookup error is not a negative result.** It does not show that no capture exists. Mark the page-content hypothesis Unverified and parked.
>
> **Report:** the answer is `staging.example.org`, supported by the CT entry, with no independent second source found. Confidence is moderate at most that this is the staging hostname, since the "staging" role is read from the name itself. A record from the organisation assigning staging to a different host would overturn it.

> [!question] Problem 3: Accepted, but should you be satisfied?  
> Your flag was accepted. Your ledger shows one archive capture, plus a `whois` output that you copied from someone's writeup without running it. Your report says "confidence: high."
>
> Fix the report and write one audit row.

> [!check]- Answer & Why  
> **Fixes**
>
> - The copied `whois` output is not your observation. Mark it **Unverified** and do not count it as a source.
> - One capture is a single path. Lower the confidence to **moderate** at most.
> - Record "flag accepted" separately from the best-supported fact.
>
> **Audit row**
>
| Matrix row | Failure case | Check performed | Check skipped |
| --- | --- | --- | --- |
| Source independence | One path reported as high confidence | Read one archive capture | Looking for a second, separate origin and running the lookup myself |
>
> **Why:** acceptance tells you the string matched. It does not show that the process would work on the next challenge.

> [!question] Problem 4: Repair the report  
> The format rule says: "Give the vessel's name **at the time of the incident**."
>
> A teammate submits: "First I searched images, then I checked a forum, then I found the ship is now called *Northern Tern*. Two websites agree (one is quoting the other). The captain's home town is also listed on his social profile. Answer: Northern Tern."
>
> An official incident bulletin that you have read yourself names the vessel *Grey Plover* on that date. Rewrite the report.

> [!check]- Answer & Why  
> **Answer:** *Grey Plover*
>
> **Claim:** the vessel was named *Grey Plover* at the time of the incident. It was later reported as *Northern Tern*.
>
> **Source 1:** official incident bulletin. **Source 2:** none independent found.
>
> **Confidence in the finding:** moderate (single path).
>
> **Confidence in the answer string:** moderate. It follows the "at the time" rule, but the exact accepted spelling or prefix is untested.
>
> **Overturn:** a corrected bulletin, or a separate record from that date giving a different name.
>
> **Removed:** the search narrative, the quoted website counted as a second source, and the captain's home town, which the question did not need.
>
> The rename itself is still a separate claim. State its source, or mark it Unverified. Attach the plain Markdown ledger and a digest of that file.

### Novel Transfer Challenge

> [!question] Is the flood photo current?  
> A community newsletter asks you whether a circulating photo shows "last week's flood on Mill Street." You have 20 minutes. Respond with one of `CURRENT`, `NOT CURRENT` or `UNDETERMINED`.
>
> At the deadline you have personally observed the following:
>
> 1. The image file carries no useful metadata.
> 2. A reverse image search finds many recent reposts, all crediting the same post from last week.
> 3. An archive capture dated two years ago shows a page with this same image, and the image itself loads from that capture date.
> 4. A shop sign in the photo matches a Mill Street business that a local directory lists as closed 18 months ago.
> 5. You have not identified who took the photo.
>
> Write the report. Separate your claims, count origins carefully, and say what would overturn you.

> [!check]- Answer & Why  
> **Answer:** `NOT CURRENT`
>
| Claim | Support | Confidence |
| --- | --- | --- |
| The photo was not taken last week | Archive capture of the image from two years ago | Moderate |
| The photo shows Mill Street | Shop sign matched to a directory listing | Moderate at most |
| When the photo was taken | Only "no later than the capture date" | That bound: moderate. Exact date: unknown |
| Who took it | Not established | Gap, not needed for the question |
>
> **Source 1:** the archive capture.
>
> **Source 2 for the date claim:** none independent found.
>
> **Overturn:** evidence that the archived page's image was added or replaced after the capture date, or that the archived image is a different photo from the circulating one.
>
> **Why**
>
> - **Reposts:** many copies crediting one post are one origin, and they cannot cancel an earlier capture.
> - **Empty metadata:** it bears on nothing, so you move to visible features. It is not evidence of fakery.
> - **Shop sign:** it helps with place, not date. Signs can stay up after a business closes, and the photo could predate the closure. It is consistent with an old photo but does not independently prove one.
> - **Single path:** the logic "it existed two years ago, so it is not from last week" is tight, but it depends entirely on one capture. Confidence stays moderate.
> - **Gap:** the photographer is unidentified. Report that and stop, since finding a person is not required.
> - **Scope:** `NOT CURRENT` says nothing about whether Mill Street flooded last week. That is a different claim, and you have not tested it.

