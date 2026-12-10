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
