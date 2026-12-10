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
