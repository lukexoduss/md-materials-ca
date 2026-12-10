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
