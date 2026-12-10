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
