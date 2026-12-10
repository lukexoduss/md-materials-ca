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
